// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ext4 extent tree (replaces ext2/3 indirect-block addressing).
//!
//! ext4 stores a file's logical→physical block map as a tree of
//! **extents**. The tree's root sits in the inode's i_block[60]
//! area (the same 60-byte region ext2 used for the indirect-block
//! pointer table); for files larger than ~4 contiguous extents,
//! the root holds index entries pointing to deeper extent blocks.
//!
//! Layout (every extent / index node starts with a 12-byte
//! `ExtentHeader`):
//!
//! ```text
//!   bytes 0..2  eh_magic       = 0xF30A
//!   bytes 2..4  eh_entries     — number of entries that follow
//!   bytes 4..6  eh_max         — capacity of this node
//!   bytes 6..8  eh_depth       — 0 = leaf, >0 = index
//!   bytes 8..12 eh_generation
//! ```
//!
//! Followed by `eh_entries` x 12-byte entries:
//!
//! - **Leaf** (eh_depth == 0): `ExtentLeaf { ee_block:u32,
//!   ee_len:u16, ee_start_hi:u16, ee_start_lo:u32 }` — maps
//!   `[ee_block..ee_block+ee_len)` logical → contiguous
//!   `[start..start+ee_len)` physical (48-bit phys).
//! - **Index** (eh_depth > 0): `ExtentIndex { ei_block:u32,
//!   ei_leaf_lo:u32, ei_leaf_hi:u16, ei_unused:u16 }` — points
//!   at a child extent-block whose first leaf entry covers
//!   `ei_block`.
//!
//! Linux reference: `fs/ext4/extents.c`. Post 2026-05-20 GPL
//! relicense — direct citation allowed.

extern crate alloc;

use alloc::vec::Vec;

/// Magic value at offset 0 of every extent header. Reject the
/// extent tree (treat the inode as "no blocks") on mismatch.
pub const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

/// Decoded extent header (12 bytes on disk).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtentHeader {
    pub magic: u16,
    pub entries: u16,
    pub max: u16,
    /// 0 = leaf node carrying `ExtentLeaf` entries;
    /// >0 = index node carrying `ExtentIndex` entries.
    pub depth: u16,
    pub generation: u32,
}

impl ExtentHeader {
    pub const LEN: usize = 12;

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN {
            return None;
        }
        let magic = u16::from_le_bytes([buf[0], buf[1]]);
        if magic != EXT4_EXTENT_MAGIC {
            return None;
        }
        Some(Self {
            magic,
            entries: u16::from_le_bytes([buf[2], buf[3]]),
            max: u16::from_le_bytes([buf[4], buf[5]]),
            depth: u16::from_le_bytes([buf[6], buf[7]]),
            generation: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        })
    }

    pub fn is_leaf(&self) -> bool {
        self.depth == 0
    }
}

/// Leaf extent — maps logical block range to contiguous physical.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtentLeaf {
    /// First logical block this extent covers.
    pub logical: u32,
    /// Length in blocks. `ee_len > 32768` marks an "uninitialized extent"
    /// (caller reads as zero) whose real length is `ee_len - 32768`; a value
    /// of *exactly* 32768 is a max-length INITIALIZED extent. See `parse`.
    pub len: u16,
    /// Whether the extent is marked uninitialized.
    pub is_uninitialized: bool,
    /// First physical block (48-bit; the high 16 bits live in
    /// `ee_start_hi`, the low 32 in `ee_start_lo`).
    pub physical: u64,
}

impl ExtentLeaf {
    pub const LEN: usize = 12;

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN {
            return None;
        }
        let raw_len = u16::from_le_bytes([buf[4], buf[5]]);
        // ext4 (fs/ext4/ext4_extents.h): EXT_INIT_MAX_LEN = 32768. An extent is
        // uninitialized only when ee_len > 32768 (real length = ee_len - 32768);
        // ee_len <= 32768 is INITIALIZED with that exact length. ee_len == 32768
        // is therefore a max-length *initialized* extent — masking bit 15 here
        // wrongly zeroed a 128 MiB initialized run (block 0 of a 32768-block
        // extent read as a hole → "invalid ELF header" loading a large .so).
        let is_uninit = raw_len > 0x8000;
        let len = if is_uninit { raw_len - 0x8000 } else { raw_len };
        Some(Self {
            logical: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            len,
            is_uninitialized: is_uninit,
            physical: ((u16::from_le_bytes([buf[6], buf[7]]) as u64) << 32)
                | u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as u64,
        })
    }

    /// True iff `logical_block` falls within this extent.
    pub fn covers(&self, logical_block: u32) -> bool {
        // In u64: an extent may end exactly at 2^32 (`ee_block = 2^32 - 1`,
        // `ee_len = 1`), which overflows u32.
        logical_block >= self.logical
            && u64::from(logical_block) < u64::from(self.logical) + u64::from(self.len)
    }

    /// Physical block backing the given logical block, or None if
    /// this extent doesn't cover it.
    pub fn translate(&self, logical_block: u32) -> Option<u64> {
        if !self.covers(logical_block) {
            return None;
        }
        Some(self.physical + (logical_block - self.logical) as u64)
    }
}

/// Index entry — points at a child extent node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtentIndex {
    /// First logical block the child subtree covers.
    pub logical: u32,
    /// Block number of the child extent node (48-bit).
    pub leaf: u64,
}

impl ExtentIndex {
    pub const LEN: usize = 12;

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN {
            return None;
        }
        Some(Self {
            logical: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            leaf: (u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64)
                | ((u16::from_le_bytes([buf[8], buf[9]]) as u64) << 32),
        })
    }
}

/// Result of an extent-tree lookup.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LookupOutcome {
    /// Logical block maps to this physical block. The high bit of
    /// `is_uninitialized` is propagated so the caller can return
    /// zeros for sparse-file extent regions instead of reading
    /// stale on-disk data.
    Mapped {
        physical: u64,
        is_uninitialized: bool,
    },
    /// Logical block is past the file's last extent (sparse hole or
    /// past EOF). Caller returns zeros for reads.
    Hole,
    /// Tree is malformed at this node. The caller should treat the
    /// whole inode as broken rather than silently mismap data.
    Corrupt,
    /// Logical block falls inside an index entry whose child block
    /// hasn't been read yet. Caller fetches the indicated phys
    /// block and recurses.
    DeeperLookupRequired {
        child_block: u64,
        /// The chosen index entry's `ei_block`, which the child's first
        /// entry must equal (`__ext4_ext_check`).
        key: u32,
    },
}

/// `EXT4_MAX_EXTENT_DEPTH`.
pub const MAX_EXTENT_DEPTH: u16 = 5;

/// `eh_max` of the root node held in the inode's 60-byte `i_block`.
pub const ROOT_MAX_ENTRIES: u16 = 4;

/// One run of the system zone `ext4_setup_system_zone` builds: blocks
/// `[start, start + count)` hold filesystem metadata (`ino` 0) or the
/// journal inode's data (`ino` its number).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZoneRange {
    pub start: u64,
    pub count: u64,
    pub ino: u32,
}

/// What [`check_node`] measures a node against: where blocks may lie and
/// how many entries a non-root node holds.
#[derive(Clone, Debug)]
pub struct NodeLimits {
    pub first_data: u64,
    pub total: u64,
    pub block_max: u16,
    /// The system zone, sorted and disjoint (empty when not built).
    pub zone: alloc::sync::Arc<Vec<ZoneRange>>,
    /// The inode whose tree is checked: its own system-zone blocks (the
    /// journal's) are valid for it.
    pub ino: u32,
}

impl NodeLimits {
    /// `ext4_sb_block_valid`: `[start, start + count)` lies past
    /// `s_first_data_block`, inside `s_blocks_count`, and outside the
    /// system zone except for runs that belong to this inode.
    pub fn block_valid(&self, start: u64, count: u64) -> bool {
        let Some(end) = start.checked_add(count) else {
            return false;
        };
        if start <= self.first_data || end > self.total {
            return false;
        }
        let first = self.zone.partition_point(|r| r.start + r.count <= start);
        self.zone[first..]
            .iter()
            .take_while(|r| r.start < end)
            .all(|r| self.ino != 0 && r.ino == self.ino)
    }
}

/// Add `[start, start + count)` for `ino` to a system zone being built
/// (`add_system_zone`): runs of the same owner that touch or overlap are
/// merged; a run that overlaps another owner's is EFSCORRUPTED (`None`).
pub fn zone_add(zone: &mut Vec<ZoneRange>, start: u64, count: u64, ino: u32) -> Option<()> {
    if count == 0 {
        return Some(());
    }
    let mut new = ZoneRange { start, count, ino };
    let end = start.checked_add(count)?;
    // Runs that touch or overlap the new one.
    let lo = zone.partition_point(|r| r.start + r.count < start);
    let mut hi = lo;
    while hi < zone.len() && zone[hi].start <= end {
        let r = zone[hi];
        let overlaps = r.start < end && start < r.start + r.count;
        if r.ino != ino {
            if overlaps {
                return None;
            }
            hi += 1;
            continue;
        }
        let new_end = (new.start + new.count).max(r.start + r.count);
        new.start = new.start.min(r.start);
        new.count = new_end - new.start;
        hi += 1;
    }
    // Keep runs of other owners that only touch the new run.
    let kept: Vec<ZoneRange> = zone[lo..hi]
        .iter()
        .copied()
        .filter(|r| r.ino != ino)
        .collect();
    zone.splice(lo..hi, core::iter::empty());
    for r in kept.into_iter().chain(core::iter::once(new)) {
        let at = zone.partition_point(|x| x.start < r.start);
        zone.insert(at, r);
    }
    Some(())
}

/// `__ext4_ext_check` for one node, without the tail checksum: magic,
/// the expected depth (at most [`MAX_EXTENT_DEPTH`]), an `eh_max` the
/// node can hold, `eh_entries` within it, no empty index node, entries
/// nonempty, in order and inside the filesystem (`ext4_valid_extent`,
/// `ext4_valid_extent_idx`, `ext4_valid_extent_entries`), and a first key
/// equal to the parent's index key. `parent_key` is `None` for the root.
pub fn check_node(
    bytes: &[u8],
    depth: u16,
    parent_key: Option<u32>,
    limits: &NodeLimits,
) -> Option<ExtentHeader> {
    let hdr = ExtentHeader::parse(bytes)?;
    let cap = if parent_key.is_none() {
        ROOT_MAX_ENTRIES
    } else {
        limits.block_max
    };
    if hdr.depth != depth
        || depth > MAX_EXTENT_DEPTH
        || hdr.max == 0
        || hdr.max > cap
        || hdr.entries > hdr.max
        || (hdr.entries == 0 && depth > 0)
        || ExtentHeader::LEN + usize::from(hdr.entries) * 12 > bytes.len()
    {
        return None;
    }
    // `ext4_valid_extent` / `ext4_valid_extent_idx`: `ext4_inode_block_valid`.
    let inside = |start: u64, len: u64| limits.block_valid(start, len);
    let mut next = 0u64;
    let mut first = None;
    for i in 0..usize::from(hdr.entries) {
        let entry = &bytes[ExtentHeader::LEN + i * 12..ExtentHeader::LEN + (i + 1) * 12];
        let start = if hdr.is_leaf() {
            let e = ExtentLeaf::parse(entry)?;
            let (start, len) = (u64::from(e.logical), u64::from(e.len));
            if len == 0 || start + len > 1 << 32 || start < next || !inside(e.physical, len) {
                return None;
            }
            next = start + len;
            e.logical
        } else {
            let idx = ExtentIndex::parse(entry)?;
            if u64::from(idx.logical) < next || !inside(idx.leaf, 1) {
                return None;
            }
            next = u64::from(idx.logical) + 1;
            idx.logical
        };
        first.get_or_insert(start);
    }
    if let (Some(key), Some(first)) = (parent_key, first) {
        if key != first {
            return None;
        }
    }
    Some(hdr)
}

/// A checked root-to-leaf lookup: [`lookup_in_node`] on each node only
/// after [`check_node`] accepts it, with the depth and first key each
/// child must have. The read-side counterpart of the write path's
/// `extent_path`; the tail checksum of non-root nodes is not checked here.
#[derive(Debug)]
pub struct ExtentWalk {
    limits: NodeLimits,
    /// Depth and parent key the next (child) node must have.
    next: Option<(u16, u32)>,
}

impl ExtentWalk {
    pub fn new(limits: NodeLimits) -> Self {
        Self { limits, next: None }
    }

    /// Look `logical_block` up in `buf`, the root on the first call and
    /// then each child the previous step named.
    pub fn step(&mut self, buf: &[u8], logical_block: u32) -> LookupOutcome {
        let (depth, key) = match self.next {
            Some((depth, key)) => (depth, Some(key)),
            None => match ExtentHeader::parse(buf) {
                Some(hdr) => (hdr.depth, None),
                None => return LookupOutcome::Corrupt,
            },
        };
        let Some(hdr) = check_node(buf, depth, key, &self.limits) else {
            return LookupOutcome::Corrupt;
        };
        let outcome = lookup_in_node(buf, logical_block);
        if let LookupOutcome::DeeperLookupRequired { key, .. } = outcome {
            self.next = Some((hdr.depth - 1, key));
        }
        outcome
    }
}

/// Walk one extent-tree node (`buf` = 12-byte header + N entries).
/// For a leaf node, returns `Mapped` / `Hole` / `Corrupt` directly.
/// For an index node, returns `DeeperLookupRequired { child_block }`
/// naming the next block the caller should read + re-call this
/// function on. Walk terminates when a leaf returns Mapped or Hole.
pub fn lookup_in_node(buf: &[u8], logical_block: u32) -> LookupOutcome {
    let header = match ExtentHeader::parse(buf) {
        Some(h) => h,
        None => return LookupOutcome::Corrupt,
    };
    if header.entries as usize * 12 + ExtentHeader::LEN > buf.len() {
        return LookupOutcome::Corrupt;
    }
    let entries_start = ExtentHeader::LEN;
    if header.is_leaf() {
        // Find the extent that covers logical_block. Extents are
        // stored in increasing logical-block order so a linear scan
        // is fine (eh_entries ≤ eh_max ≤ ~340 for a 4-KiB block).
        for i in 0..header.entries as usize {
            let off = entries_start + i * ExtentLeaf::LEN;
            let leaf = match ExtentLeaf::parse(&buf[off..off + ExtentLeaf::LEN]) {
                Some(l) => l,
                None => return LookupOutcome::Corrupt,
            };
            if let Some(physical) = leaf.translate(logical_block) {
                return LookupOutcome::Mapped {
                    physical,
                    is_uninitialized: leaf.is_uninitialized,
                };
            }
            // Stop searching when the next leaf's logical is > us
            // (sparse file — logical_block falls in a hole between
            // extents).
            if leaf.logical > logical_block {
                return LookupOutcome::Hole;
            }
        }
        // Past the last extent.
        LookupOutcome::Hole
    } else {
        // Index node: find the index whose logical <= logical_block
        // and whose successor's logical > logical_block.
        let mut chosen: Option<ExtentIndex> = None;
        for i in 0..header.entries as usize {
            let off = entries_start + i * ExtentIndex::LEN;
            let idx = match ExtentIndex::parse(&buf[off..off + ExtentIndex::LEN]) {
                Some(i) => i,
                None => return LookupOutcome::Corrupt,
            };
            if idx.logical > logical_block {
                break;
            }
            chosen = Some(idx);
        }
        match chosen {
            Some(idx) => LookupOutcome::DeeperLookupRequired {
                child_block: idx.leaf,
                key: idx.logical,
            },
            None => LookupOutcome::Hole,
        }
    }
}

/// Walk every leaf extent under `buf` and collect (logical, physical,
/// len, is_uninitialized) tuples. Diagnostic / fsck-style helper —
/// the lookup path uses `lookup_in_node` instead because that's
/// O(log n) for depth-aware walks. This is a full O(n) tree walk
/// that needs a caller-supplied block-fetch callback to descend.
pub fn iter_leaf_extents(
    root_buf: &[u8],
    mut fetch_block: impl FnMut(u64) -> Option<Vec<u8>>,
) -> Vec<ExtentLeaf> {
    let mut out = Vec::new();
    // Each node carries the depth it must have: the root its own (at most
    // `MAX_EXTENT_DEPTH`), a child one less than its parent. A node that
    // disagrees is skipped, so an index that points back up the tree (a
    // cycle) cannot make the walk loop.
    let root_depth = match ExtentHeader::parse(root_buf) {
        Some(h) if h.depth <= MAX_EXTENT_DEPTH => h.depth,
        _ => return out,
    };
    let mut stack: Vec<(Vec<u8>, u16)> = alloc::vec![(root_buf.to_vec(), root_depth)];
    while let Some((buf, depth)) = stack.pop() {
        let header = match ExtentHeader::parse(&buf) {
            Some(h) if h.depth == depth => h,
            _ => continue,
        };
        let entries_start = ExtentHeader::LEN;
        for i in 0..header.entries as usize {
            let off = entries_start + i * 12;
            if off + 12 > buf.len() {
                break;
            }
            if header.is_leaf() {
                if let Some(leaf) = ExtentLeaf::parse(&buf[off..off + 12]) {
                    out.push(leaf);
                }
            } else if let Some(idx) = ExtentIndex::parse(&buf[off..off + 12]) {
                if let Some(child) = fetch_block(idx.leaf) {
                    stack.push((child, depth - 1));
                }
            }
        }
    }
    out
}
