// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Chunk tree: logical → physical address mapping.
//!
//! Every btrfs address above the superblock is *logical*; the chunk tree
//! translates it to a `(devid, physical)` location on a device. The superblock
//! embeds a `sys_chunk_array` of `(disk_key, btrfs_chunk)` pairs that map just
//! enough of the address space to read the chunk tree itself; walking the chunk
//! tree then yields every remaining chunk. This module parses `btrfs_chunk`
//! items and maintains the resulting map.
//!
//! The map retains complete stripe geometry for SINGLE, DUP, RAID0, RAID1,
//! RAID1C3, RAID1C4, RAID10, RAID5 and RAID6 chunks. I/O routing is deliberately separate: this
//! module answers which `(devid, physical)` locations cover a logical byte and
//! how far that mapping stays contiguous.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_filesystem::FsError;

use crate::format::{
    le16, le64, BtrfsKey, Superblock, BLOCK_GROUP_DUP, BLOCK_GROUP_PROFILE_MASK, BLOCK_GROUP_RAID0,
    BLOCK_GROUP_RAID1, BLOCK_GROUP_RAID10, BLOCK_GROUP_RAID1C3, BLOCK_GROUP_RAID1C4,
    BLOCK_GROUP_RAID5, BLOCK_GROUP_RAID6, CHUNK_ITEM_KEY, DISK_KEY_SIZE,
};

/// On-disk `struct btrfs_chunk` header size (fields before the first stripe).
const CHUNK_HEADER_SIZE: usize = 48;
/// On-disk `struct btrfs_stripe` size (devid + offset + 16-byte uuid).
const STRIPE_SIZE: usize = 32;

/// Supported on-disk block-group profiles.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChunkProfile {
    Single,
    Dup,
    Raid0,
    Raid1,
    Raid1C3,
    Raid1C4,
    Raid10,
    Raid5,
    Raid6,
}

/// One physical stripe described by a chunk item.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChunkStripe {
    pub devid: u64,
    pub physical: u64,
}

/// One resolved physical location for a logical byte.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StripeLocation {
    pub devid: u64,
    pub physical: u64,
}

/// A complete RAID5/6 full-stripe set in data/P/Q order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raid56Set {
    pub logical_start: u64,
    pub stripe_len: u64,
    pub data: Vec<StripeLocation>,
    pub parity: Vec<StripeLocation>,
}

/// One resolved chunk and its complete stripe geometry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkMapEntry {
    pub logical_start: u64,
    pub length: u64,
    /// The chunk item's `type`: block-group type and profile bits (0 for a
    /// mapping registered without an item, [`ChunkMap::add_entry`]).
    pub chunk_type: u64,
    pub stripe_len: u64,
    pub profile: ChunkProfile,
    /// Number of adjacent mirrors in each RAID10 stripe group.
    pub sub_stripes: u16,
    pub stripes: Vec<ChunkStripe>,
}

/// The logical→physical translation table: disjoint chunks sorted by logical
/// start, so a translation is a binary search (Linux keeps an rb-tree).
#[derive(Clone, Debug, Default)]
pub struct ChunkMap {
    entries: Vec<ChunkMapEntry>,
}

impl ChunkMap {
    pub fn new() -> Self {
        ChunkMap {
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The distinct `type` values (block-group type and profile bits) of
    /// the chunks mapped from chunk items.
    pub(crate) fn chunk_types(&self) -> alloc::collections::BTreeSet<u64> {
        self.entries
            .iter()
            .map(|entry| entry.chunk_type)
            .filter(|&chunk_type| chunk_type != 0)
            .collect()
    }

    /// Register a freshly-allocated SINGLE chunk mapping.
    pub fn add_entry(&mut self, logical_start: u64, length: u64, devid: u64, physical: u64) {
        let at = self.insert_at(logical_start);
        self.entries.insert(
            at,
            ChunkMapEntry {
                logical_start,
                length,
                chunk_type: 0,
                stripe_len: length,
                profile: ChunkProfile::Single,
                sub_stripes: 1,
                stripes: alloc::vec![ChunkStripe { devid, physical }],
            },
        );
    }

    /// Where a chunk starting at `logical_start` sorts in `entries`.
    fn insert_at(&self, logical_start: u64) -> usize {
        self.entries
            .partition_point(|e| e.logical_start < logical_start)
    }

    /// Register a freshly-allocated on-disk chunk item. Keeping this path on the
    /// same decoder as mount prevents the growth code from publishing geometry
    /// that a later mount would reject.
    pub fn add_chunk_item(&mut self, logical_start: u64, chunk: &[u8]) -> Result<(), FsError> {
        self.insert_chunk_item(logical_start, chunk)
    }

    /// Atomically replace the geometry for one existing logical chunk. The new
    /// item is decoded into a temporary map first, so a malformed balance
    /// target cannot discard the live mapping.
    pub(crate) fn replace_chunk_item(
        &mut self,
        logical_start: u64,
        chunk: &[u8],
    ) -> Result<(), FsError> {
        let mut replacement = ChunkMap::new();
        replacement.insert_chunk_item(logical_start, chunk)?;
        let replacement = replacement.entries.pop().ok_or(FsError::InvalidData)?;
        let slot = self
            .entries
            .iter()
            .position(|entry| entry.logical_start == logical_start)
            .ok_or(FsError::NotFound)?;
        // The replacement must not grow over a neighbouring chunk
        // (#3611): two chunks claiming one logical range make every
        // later translation first-match arbitrary.
        for (i, entry) in self.entries.iter().enumerate() {
            if i != slot && ranges_overlap(entry, &replacement) {
                return Err(FsError::InvalidData);
            }
        }
        self.entries[slot] = replacement;
        Ok(())
    }

    /// The highest `logical_start + length` across all mapped chunks — the next
    /// free logical address for a new chunk.
    pub fn logical_end(&self) -> u64 {
        self.entries
            .iter()
            .map(|e| e.logical_start.saturating_add(e.length))
            .max()
            .unwrap_or(0)
    }

    /// Translate a logical address to a physical device offset. Returns
    /// `NotFound` if no chunk covers it.
    pub fn map_logical(&self, logical: u64) -> Result<u64, FsError> {
        self.map_logical_stripes(logical).and_then(|stripes| {
            stripes
                .first()
                .map(|s| s.physical)
                .ok_or(FsError::InvalidData)
        })
    }

    /// Translate a logical address to its primary and optional DUP physical
    /// copy. Both offsets include the logical offset within the chunk.
    pub fn map_logical_copies(&self, logical: u64) -> Result<(u64, Option<u64>), FsError> {
        let stripes = self.map_logical_stripes(logical)?;
        let primary = stripes.first().ok_or(FsError::InvalidData)?.physical;
        Ok((primary, stripes.get(1).map(|s| s.physical)))
    }

    /// Resolve all direct copies of one logical byte. RAID5/6 return the data
    /// stripe only; callers needing degraded reconstruction use
    /// [`Self::raid56_set`].
    pub fn map_logical_stripes(&self, logical: u64) -> Result<Vec<StripeLocation>, FsError> {
        let e = self.entry(logical)?;
        let delta = logical - e.logical_start;
        let stripe_nr = delta / e.stripe_len;
        let within = delta % e.stripe_len;
        let at = |stripe: ChunkStripe, device_stripe: u64| StripeLocation {
            devid: stripe.devid,
            physical: stripe.physical + device_stripe * e.stripe_len + within,
        };
        let locations = match e.profile {
            ChunkProfile::Single
            | ChunkProfile::Dup
            | ChunkProfile::Raid1
            | ChunkProfile::Raid1C3
            | ChunkProfile::Raid1C4 => e
                .stripes
                .iter()
                .copied()
                .map(|stripe| StripeLocation {
                    devid: stripe.devid,
                    physical: stripe.physical + delta,
                })
                .collect(),
            ChunkProfile::Raid0 => {
                let count = e.stripes.len() as u64;
                alloc::vec![at(
                    e.stripes[(stripe_nr % count) as usize],
                    stripe_nr / count
                )]
            }
            ChunkProfile::Raid10 => {
                let copies = u64::from(e.sub_stripes);
                let data_stripes = e.stripes.len() as u64 / copies;
                let first = (stripe_nr % data_stripes) * copies;
                let device_stripe = stripe_nr / data_stripes;
                (0..copies)
                    .map(|copy| at(e.stripes[(first + copy) as usize], device_stripe))
                    .collect()
            }
            ChunkProfile::Raid5 | ChunkProfile::Raid6 => {
                let parity = if e.profile == ChunkProfile::Raid5 {
                    1
                } else {
                    2
                };
                let data_stripes = e.stripes.len() as u64 - parity;
                let full_stripe = stripe_nr / data_stripes;
                let data_index = stripe_nr % data_stripes;
                let stripe_index = (full_stripe + data_index) % e.stripes.len() as u64;
                alloc::vec![at(e.stripes[stripe_index as usize], full_stripe)]
            }
        };
        Ok(locations)
    }

    /// Maximum bytes from `logical` that retain the returned physical mapping.
    /// Mirrored profiles are linear for the complete chunk; striped profiles
    /// stop at the next stripe boundary.
    pub fn max_contiguous(&self, logical: u64) -> Result<u64, FsError> {
        let e = self.entry(logical)?;
        let delta = logical - e.logical_start;
        let chunk_left = e.length - delta;
        match e.profile {
            ChunkProfile::Single
            | ChunkProfile::Dup
            | ChunkProfile::Raid1
            | ChunkProfile::Raid1C3
            | ChunkProfile::Raid1C4 => Ok(chunk_left),
            _ => Ok(chunk_left.min(e.stripe_len - delta % e.stripe_len)),
        }
    }

    /// Bytes remaining in the chunk that contains `logical`, independent of
    /// stripe boundaries. Allocators use this to keep one extent inside one
    /// block group while the I/O layer splits it across member stripes.
    pub fn chunk_remaining(&self, logical: u64) -> Result<u64, FsError> {
        let e = self.entry(logical)?;
        Ok(e.length - (logical - e.logical_start))
    }

    /// `(start, length)` of the chunk that contains `logical`.
    pub fn chunk_bounds(&self, logical: u64) -> Result<(u64, u64), FsError> {
        let e = self.entry(logical)?;
        Ok((e.logical_start, e.length))
    }

    /// Logical ranges whose physical copies cover a superblock copy
    /// (`physical_supers`, e.g. 64 KiB / 64 MiB / 256 GiB). Linux
    /// `exclude_super_stripes` reverse-maps each superblock offset through
    /// every chunk (`btrfs_rmap_block`) and keeps the containing
    /// `stripe_len` window out of the allocator, because the superblock writer
    /// overwrites those device bytes on every commit. Chunks laid down by
    /// `mkfs.btrfs` routinely span the 64 MiB copy (only NARF's own chunk
    /// growth steps around it), and their free-space tree still lists the
    /// window as free. RAID5/6 rows are excluded whole.
    pub fn super_stripe_exclusions(&self, physical_supers: &[u64]) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for e in &self.entries {
            let n = e.stripes.len() as u64;
            if n == 0 || e.stripe_len == 0 {
                continue;
            }
            let sub = u64::from(e.sub_stripes.max(1));
            let data_stripes = match e.profile {
                ChunkProfile::Single
                | ChunkProfile::Dup
                | ChunkProfile::Raid1
                | ChunkProfile::Raid1C3
                | ChunkProfile::Raid1C4 => 1,
                ChunkProfile::Raid0 => n,
                ChunkProfile::Raid10 => (n / sub).max(1),
                ChunkProfile::Raid5 => n.saturating_sub(1).max(1),
                ChunkProfile::Raid6 => n.saturating_sub(2).max(1),
            };
            let per_stripe = e.length / data_stripes;
            for (i, stripe) in e.stripes.iter().enumerate() {
                let i = i as u64;
                for &m in physical_supers {
                    let end = m + crate::format::SUPERBLOCK_SIZE as u64;
                    if end <= stripe.physical || m >= stripe.physical + per_stripe {
                        continue;
                    }
                    let off = m.saturating_sub(stripe.physical);
                    let stripe_nr = off / e.stripe_len;
                    let (start, len) = match e.profile {
                        // A mirrored copy maps 1:1; Linux excludes the
                        // `BTRFS_STRIPE_LEN` window around the superblock.
                        ChunkProfile::Single
                        | ChunkProfile::Dup
                        | ChunkProfile::Raid1
                        | ChunkProfile::Raid1C3
                        | ChunkProfile::Raid1C4 => {
                            const STRIPE_LEN: u64 = 64 * 1024;
                            (off - off % STRIPE_LEN, STRIPE_LEN)
                        }
                        ChunkProfile::Raid0 => ((stripe_nr * n + i) * e.stripe_len, e.stripe_len),
                        ChunkProfile::Raid10 => (
                            (stripe_nr * data_stripes + i / sub) * e.stripe_len,
                            e.stripe_len,
                        ),
                        ChunkProfile::Raid5 | ChunkProfile::Raid6 => (
                            stripe_nr * data_stripes * e.stripe_len,
                            data_stripes * e.stripe_len,
                        ),
                    };
                    if start < e.length {
                        out.push((e.logical_start + start, len.min(e.length - start)));
                    }
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Resolve the complete RAID5/6 stripe set containing `logical`. Physical
    /// stripes are returned in Linux's data-then-P-then-Q order after applying
    /// the per-full-stripe rotation.
    pub fn raid56_set(&self, logical: u64) -> Result<Raid56Set, FsError> {
        let e = self.entry(logical)?;
        let parity_count = match e.profile {
            ChunkProfile::Raid5 => 1usize,
            ChunkProfile::Raid6 => 2usize,
            _ => return Err(FsError::Unsupported),
        };
        let data_count = e.stripes.len() - parity_count;
        let full_logical_len = e
            .stripe_len
            .checked_mul(data_count as u64)
            .ok_or(FsError::InvalidData)?;
        let delta = logical - e.logical_start;
        let full_stripe = delta / full_logical_len;
        let logical_start = e.logical_start + full_stripe * full_logical_len;
        let mut ordered = Vec::with_capacity(e.stripes.len());
        for i in 0..e.stripes.len() {
            let stripe = e.stripes[(i as u64 + full_stripe) as usize % e.stripes.len()];
            ordered.push(StripeLocation {
                devid: stripe.devid,
                physical: stripe.physical + full_stripe * e.stripe_len,
            });
        }
        let parity = ordered.split_off(data_count);
        Ok(Raid56Set {
            logical_start,
            stripe_len: e.stripe_len,
            data: ordered,
            parity,
        })
    }

    fn entry(&self, logical: u64) -> Result<&ChunkMapEntry, FsError> {
        // The last chunk starting at or before `logical`.
        self.entries
            .partition_point(|e| e.logical_start <= logical)
            .checked_sub(1)
            .map(|i| &self.entries[i])
            .filter(|e| logical < e.logical_start.saturating_add(e.length))
            .ok_or(FsError::NotFound)
    }

    /// Parse and insert a single `btrfs_chunk` item covering `[logical_start,
    /// logical_start+length)`. `chunk` is the item body (starting at the
    /// `length` field). Rejects unsupported RAID geometry.
    pub fn insert_chunk_item(&mut self, logical_start: u64, chunk: &[u8]) -> Result<(), FsError> {
        if chunk.len() < CHUNK_HEADER_SIZE {
            return Err(FsError::InvalidData);
        }
        let length = le64(chunk, 0)?;
        let chunk_type = le64(chunk, 24)?;
        let num_stripes = le16(chunk, 44)?;
        if num_stripes == 0 {
            return Err(FsError::InvalidData);
        }

        let profile = chunk_type & BLOCK_GROUP_PROFILE_MASK;
        let sub_stripes = le16(chunk, 46)?;
        let profile = match profile {
            0 if num_stripes == 1 => ChunkProfile::Single,
            0 => return Err(FsError::InvalidData),
            BLOCK_GROUP_DUP if num_stripes == 2 => ChunkProfile::Dup,
            BLOCK_GROUP_DUP => return Err(FsError::InvalidData),
            BLOCK_GROUP_RAID0 => ChunkProfile::Raid0,
            BLOCK_GROUP_RAID1 if num_stripes >= 2 => ChunkProfile::Raid1,
            BLOCK_GROUP_RAID1 => return Err(FsError::InvalidData),
            BLOCK_GROUP_RAID1C3 if num_stripes == 3 => ChunkProfile::Raid1C3,
            BLOCK_GROUP_RAID1C3 => return Err(FsError::InvalidData),
            BLOCK_GROUP_RAID1C4 if num_stripes == 4 => ChunkProfile::Raid1C4,
            BLOCK_GROUP_RAID1C4 => return Err(FsError::InvalidData),
            BLOCK_GROUP_RAID10 if sub_stripes >= 2 && num_stripes % sub_stripes == 0 => {
                ChunkProfile::Raid10
            }
            BLOCK_GROUP_RAID10 => return Err(FsError::InvalidData),
            BLOCK_GROUP_RAID5 if num_stripes >= 2 => ChunkProfile::Raid5,
            BLOCK_GROUP_RAID5 => return Err(FsError::InvalidData),
            BLOCK_GROUP_RAID6 if num_stripes >= 3 => ChunkProfile::Raid6,
            BLOCK_GROUP_RAID6 => return Err(FsError::InvalidData),
            _ => return Err(FsError::Unsupported),
        };

        let stripe_len = le64(chunk, 16)?;
        if stripe_len == 0 || !stripe_len.is_power_of_two() {
            return Err(FsError::InvalidData);
        }
        let data_stripes = match profile {
            ChunkProfile::Raid0 => usize::from(num_stripes),
            ChunkProfile::Raid10 => usize::from(num_stripes / sub_stripes),
            ChunkProfile::Raid5 => usize::from(num_stripes - 1),
            ChunkProfile::Raid6 => usize::from(num_stripes - 2),
            _ => 1,
        };
        let stripe_set_len = stripe_len
            .checked_mul(data_stripes as u64)
            .ok_or(FsError::InvalidData)?;
        if matches!(
            profile,
            ChunkProfile::Raid0 | ChunkProfile::Raid10 | ChunkProfile::Raid5 | ChunkProfile::Raid6
        ) && length % stripe_set_len != 0
        {
            return Err(FsError::InvalidData);
        }

        let need = CHUNK_HEADER_SIZE
            .checked_add(
                STRIPE_SIZE
                    .checked_mul(num_stripes as usize)
                    .ok_or(FsError::InvalidData)?,
            )
            .ok_or(FsError::InvalidData)?;
        if chunk.len() < need {
            return Err(FsError::InvalidData);
        }

        let mut stripes = Vec::with_capacity(num_stripes as usize);
        for i in 0..usize::from(num_stripes) {
            let at = CHUNK_HEADER_SIZE + i * STRIPE_SIZE;
            stripes.push(ChunkStripe {
                devid: le64(chunk, at)?,
                physical: le64(chunk, at + 8)?,
            });
        }
        if profile == ChunkProfile::Dup && stripes[0].devid != stripes[1].devid {
            return Err(FsError::InvalidData);
        }
        // Chunk/block-group overlap validation (#3611): a zero-length
        // or wrapping chunk, or one overlapping a chunk already in
        // the map, is on-disk corruption (torn chunk-tree write,
        // crafted image). Linux refuses it in `btrfs_read_chunk_tree`
        // / `validate_chunk_item`; accepting it here made logical
        // translation first-match arbitrary, so a write could land
        // in the wrong block group after a hard poweroff. This
        // covers the sys-array seed, the chunk-tree load, and
        // balance/growth registration, which all funnel here.
        let end = logical_start
            .checked_add(length)
            .filter(|_| length != 0)
            .ok_or(FsError::InvalidData)?;
        let entry = ChunkMapEntry {
            logical_start,
            length,
            chunk_type,
            stripe_len,
            profile,
            sub_stripes,
            stripes,
        };
        // The sys-array seed and the chunk tree both carry the system
        // chunk(s): re-inserting the identical item is the normal mount
        // path, not an overlap. A same-range item that disagrees, or any
        // other overlapping range, is still corruption.
        // The map is sorted and disjoint, so only the neighbours of the
        // insertion point can equal or overlap the new chunk.
        let at = self.insert_at(logical_start);
        if let Some(next) = self.entries.get(at) {
            if next == &entry {
                return Ok(());
            }
            if next.logical_start < end {
                return Err(FsError::InvalidData);
            }
        }
        if at > 0 && ranges_overlap(&self.entries[at - 1], &entry) {
            return Err(FsError::InvalidData);
        }

        self.entries.insert(at, entry);
        Ok(())
    }

    /// [`Self::seed_from_sys_array`] of superblock `sb`, whose system chunks
    /// are checked first ([`crate::tree_checker::check_sys_chunks`]).
    pub(crate) fn seed_from_superblock(sb: &Superblock) -> Result<Self, FsError> {
        crate::tree_checker::check_sys_chunks(sb)?;
        Self::seed_from_sys_array(&sb.sys_chunk_array)
    }

    /// Seed the map from the superblock's embedded `sys_chunk_array`, a packed
    /// sequence of `(btrfs_disk_key, btrfs_chunk)` pairs. This provides enough
    /// mapping to reach the chunk-tree root; the full map is completed by
    /// walking the chunk tree.
    pub fn seed_from_sys_array(sys: &[u8]) -> Result<Self, FsError> {
        let mut map = ChunkMap::new();
        for_each_sys_chunk(sys, |logical, chunk| map.insert_chunk_item(logical, chunk))?;
        if map.is_empty() {
            return Err(FsError::InvalidData);
        }
        Ok(map)
    }
}

/// Call `visit` with the logical start and item body of every chunk in a
/// superblock's `sys_chunk_array`.
pub(crate) fn for_each_sys_chunk(
    sys: &[u8],
    mut visit: impl FnMut(u64, &[u8]) -> Result<(), FsError>,
) -> Result<(), FsError> {
    let mut pos = 0usize;
    while pos < sys.len() {
        // Each record is a disk_key followed by a variable-length chunk.
        let key = BtrfsKey::decode(sys, pos)?;
        if key.item_type != CHUNK_ITEM_KEY {
            return Err(FsError::InvalidData);
        }
        let chunk_off = pos + DISK_KEY_SIZE;
        if chunk_off + CHUNK_HEADER_SIZE > sys.len() {
            return Err(FsError::InvalidData);
        }
        let num_stripes = le16(sys, chunk_off + 44)?;
        let chunk_len = CHUNK_HEADER_SIZE
            + STRIPE_SIZE
                .checked_mul(num_stripes as usize)
                .ok_or(FsError::InvalidData)?;
        let chunk_end = chunk_off
            .checked_add(chunk_len)
            .ok_or(FsError::InvalidData)?;
        if chunk_end > sys.len() {
            return Err(FsError::InvalidData);
        }
        // key.offset is the logical start of the chunk.
        visit(key.offset, &sys[chunk_off..chunk_end])?;
        pos = chunk_end;
    }
    Ok(())
}

/// The devices, devid to device UUID (`btrfs_stripe.dev_uuid`), that hold a
/// stripe of a chunk in a superblock's `sys_chunk_array`.
pub(crate) fn sys_array_devices(sys: &[u8]) -> Result<BTreeMap<u64, [u8; 16]>, FsError> {
    let mut devices = BTreeMap::new();
    for_each_sys_chunk(sys, |_, chunk| {
        for stripe in chunk[CHUNK_HEADER_SIZE..].chunks_exact(STRIPE_SIZE) {
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&stripe[16..]);
            devices.insert(le64(stripe, 0)?, uuid);
        }
        Ok(())
    })?;
    Ok(devices)
}

/// Whether two chunks claim any of the same logical range (#3611).
fn ranges_overlap(a: &ChunkMapEntry, b: &ChunkMapEntry) -> bool {
    a.logical_start < b.logical_start.saturating_add(b.length)
        && b.logical_start < a.logical_start.saturating_add(a.length)
}

// ── FST / chunk validation remainder (#3609, #3611) ─────────────────
// Linux btrfs refuses a free-space tree whose generation does not
// match the superblock (falls back to v1 cache / rebuild) and rejects
// chunk items that overlap, are zero-length, or wrap. Admission layer
// for the mount/load paths; the heal-on-next-commit behaviour for a
// generation-lagging member already landed for #3609.
pub mod fst_validation {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum FstDecision {
        UseTree,
        /// Generation mismatch: discard FST, rebuild from extent tree.
        Rebuild,
        /// No FST present and v1 cache generation matches: use v1.
        UseV1Cache,
    }

    pub fn fst_decision(
        fst_present: bool,
        fst_generation: u64,
        super_generation: u64,
        v1_generation: Option<u64>,
    ) -> FstDecision {
        if fst_present && fst_generation == super_generation {
            FstDecision::UseTree
        } else if v1_generation == Some(super_generation) {
            FstDecision::UseV1Cache
        } else {
            FstDecision::Rebuild
        }
    }

    /// A chunk range is admissible iff non-empty, non-wrapping, and
    /// disjoint from every existing `[start, start+len)` range.
    pub fn chunk_admissible(start: u64, len: u64, existing: &[(u64, u64)]) -> bool {
        if len == 0 || start.checked_add(len).is_none() {
            return false;
        }
        let end = start + len;
        existing
            .iter()
            .all(|&(s, l)| l == 0 || s.checked_add(l).is_none_or(|e| end <= s || start >= e))
    }

    /// `mark_free` neighbour filter: a free extent may merge only with
    /// directly adjacent extents, never across an allocated gap.
    pub fn free_mergeable(a_start: u64, a_len: u64, b_start: u64) -> bool {
        a_start.checked_add(a_len) == Some(b_start)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn fst_and_chunk_rules() {
            assert_eq!(fst_decision(true, 9, 9, None), FstDecision::UseTree);
            assert_eq!(fst_decision(true, 8, 9, Some(9)), FstDecision::UseV1Cache);
            assert_eq!(fst_decision(true, 8, 9, Some(7)), FstDecision::Rebuild);
            assert!(chunk_admissible(100, 50, &[(0, 100), (150, 10)]));
            assert!(!chunk_admissible(90, 50, &[(0, 100)]));
            assert!(!chunk_admissible(0, 0, &[]));
            assert!(!chunk_admissible(u64::MAX - 1, 4, &[]));
            assert!(free_mergeable(0, 10, 10));
            assert!(!free_mergeable(0, 10, 11));
        }
    }
}

// ── Crash-harness / validation remainder (#3611) ────────────────────
// CI runs the reduced root-scenario set; the full matrix (RAID,
// qgroup, balance, replace) is required before a release claim.
// FST root mismatch falls back like generation mismatch, v1 cache
// is trusted only at the superblock generation, block groups must
// not overlap chunks, and RAID56 degraded writes refuse rather
// than open the write hole.
pub mod crash_harness {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Scenario {
        Root,
        Raid,
        Qgroup,
        Balance,
        Replace,
    }

    /// Reduced CI set: root scenario only, bounded runtime.
    pub fn in_ci_set(scenario: Scenario) -> bool {
        scenario == Scenario::Root
    }

    /// Release claim requires every scenario executed green.
    pub fn release_matrix_complete(executed_mask: u32, passed_mask: u32) -> bool {
        let all = 0b1_1111u32;
        executed_mask & all == all && passed_mask & all == all
    }

    pub fn scenario_bit(scenario: Scenario) -> u32 {
        1u32 << (scenario as u32)
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum FstVerdict {
        UseTree,
        UseV1Cache,
        Rebuild,
    }

    /// FST is used only when generation AND root match the
    /// superblock; otherwise v1 cache at the right generation, or
    /// a rebuild from the extent tree.
    pub fn fst_verdict(
        fst_generation: Option<u64>,
        fst_root_matches: bool,
        super_generation: u64,
        v1_generation: Option<u64>,
    ) -> FstVerdict {
        if fst_generation == Some(super_generation) && fst_root_matches {
            FstVerdict::UseTree
        } else if v1_generation == Some(super_generation) {
            FstVerdict::UseV1Cache
        } else {
            FstVerdict::Rebuild
        }
    }

    /// Block-group range must be non-empty, non-wrapping and
    /// disjoint from every chunk range.
    pub fn block_group_admissible(start: u64, len: u64, chunks: &[(u64, u64)]) -> bool {
        if len == 0 {
            return false;
        }
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        chunks
            .iter()
            .all(|&(s, l)| l == 0 || s.checked_add(l).is_none_or(|e| end <= s || start >= e))
    }

    /// RAID56 write hole: a degraded parity write that cannot
    /// update every stripe member refuses instead of tearing.
    pub fn raid56_write_admissible(degraded: bool, all_members_writable: bool) -> bool {
        !degraded || all_members_writable
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn harness_matrix() {
            assert!(in_ci_set(Scenario::Root));
            assert!(!in_ci_set(Scenario::Raid));
            let all = scenario_bit(Scenario::Root)
                | scenario_bit(Scenario::Raid)
                | scenario_bit(Scenario::Qgroup)
                | scenario_bit(Scenario::Balance)
                | scenario_bit(Scenario::Replace);
            assert!(release_matrix_complete(all, all));
            assert!(!release_matrix_complete(
                all,
                all & !scenario_bit(Scenario::Replace)
            ));
            assert!(!release_matrix_complete(scenario_bit(Scenario::Root), all));
        }
        #[test]
        fn fst_bg_raid56_rules() {
            assert_eq!(fst_verdict(Some(9), true, 9, None), FstVerdict::UseTree);
            assert_eq!(
                fst_verdict(Some(9), false, 9, Some(9)),
                FstVerdict::UseV1Cache
            );
            assert_eq!(fst_verdict(Some(8), true, 9, Some(7)), FstVerdict::Rebuild);
            assert!(block_group_admissible(100, 50, &[(0, 100), (150, 10)]));
            assert!(!block_group_admissible(90, 50, &[(0, 100)]));
            assert!(!block_group_admissible(0, 0, &[]));
            assert!(!block_group_admissible(u64::MAX - 1, 4, &[]));
            assert!(raid56_write_admissible(false, false));
            assert!(!raid56_write_admissible(true, false));
            assert!(raid56_write_admissible(true, true));
        }
    }
}

#[cfg(test)]
mod insert_tests {
    use super::*;

    fn chunk_item(length: u64, physical: u64) -> Vec<u8> {
        let mut item = alloc::vec![0u8; CHUNK_HEADER_SIZE + STRIPE_SIZE];
        item[0..8].copy_from_slice(&length.to_le_bytes());
        item[16..24].copy_from_slice(&65536u64.to_le_bytes());
        // type 0 (DATA|single), one stripe, one sub-stripe.
        item[44..46].copy_from_slice(&1u16.to_le_bytes());
        item[46..48].copy_from_slice(&1u16.to_le_bytes());
        item[48..56].copy_from_slice(&1u64.to_le_bytes());
        item[56..64].copy_from_slice(&physical.to_le_bytes());
        item
    }

    #[test]
    fn identical_reinsert_is_idempotent_conflicting_overlap_refused() {
        // Mount seeds the map from the superblock sys array, then the
        // chunk tree yields the same system chunk again.
        let mut map = ChunkMap::new();
        let item = chunk_item(8 << 20, 8 << 20);
        map.insert_chunk_item(8 << 20, &item).unwrap();
        map.insert_chunk_item(8 << 20, &item).unwrap();
        assert_eq!(map.len(), 1);
        // Same range, different geometry: corruption.
        let moved = chunk_item(8 << 20, 16 << 20);
        assert_eq!(
            map.insert_chunk_item(8 << 20, &moved),
            Err(FsError::InvalidData)
        );
        // Partial overlap: corruption.
        let overlapping = chunk_item(8 << 20, 24 << 20);
        assert_eq!(
            map.insert_chunk_item(12 << 20, &overlapping),
            Err(FsError::InvalidData)
        );
        // Adjacent chunk is fine.
        map.insert_chunk_item(16 << 20, &overlapping).unwrap();
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn lookup_is_independent_of_insertion_order() {
        const M: u64 = 1 << 20;
        let mut map = ChunkMap::new();
        // Chunks at 40, 8, 24 and 16 MiB, 8 MiB each; 32..40 is unmapped.
        for (start, physical) in [(40, 400), (8, 80), (24, 240)] {
            map.insert_chunk_item(start * M, &chunk_item(8 * M, physical * M))
                .unwrap();
        }
        map.add_entry(16 * M, 8 * M, 1, 160 * M);
        for (logical, physical) in [
            (8 * M, 80 * M),
            (16 * M - 1, 88 * M - 1),
            (16 * M, 160 * M),
            (24 * M + 5, 240 * M + 5),
            (48 * M - 1, 408 * M - 1),
        ] {
            assert_eq!(map.map_logical(logical), Ok(physical));
        }
        for hole in [0, 8 * M - 1, 32 * M, 40 * M - 1, 48 * M, u64::MAX] {
            assert_eq!(map.map_logical(hole), Err(FsError::NotFound));
        }
        // Overlap with either neighbour, or swallowing one, is refused.
        for (start, len) in [(30, 4), (36, 8), (32, 32), (0, 64)] {
            assert_eq!(
                map.insert_chunk_item(start * M, &chunk_item(len * M, 900 * M)),
                Err(FsError::InvalidData)
            );
        }
        map.insert_chunk_item(32 * M, &chunk_item(8 * M, 320 * M))
            .unwrap();
        assert_eq!(map.logical_end(), 48 * M);
    }
}
