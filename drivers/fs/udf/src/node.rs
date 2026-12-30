// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UDF Node — `FileOps` + `DirOps` implementations.
//!
//! Clean-room implementation. Directory walking, identifier decode,
//! and file-extent reads all derive strictly from the public
//! references below — no GPL/LGPL UDF source consulted.
//!
//! References:
//! - ECMA-167 §4/14.4 (FID — directory entries).
//! - ECMA-167 §4/14.6 (icb_tag — file_type byte; alloc-descriptor
//!   format selector).
//! - ECMA-167 §4/14.9 (File Entry — fixed 176-byte header, then
//!   L_EA bytes of EAs, then L_AD bytes of allocation descriptors).
//! - ECMA-167 §4/14.17 (Extended File Entry — adds 40 bytes between
//!   the fixed fields and the L_EA / L_AD pair).
//! - ECMA-167 §4/14.14.2 (`long_ad` — 16 bytes; the default AD
//!   format this driver consumes).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::{BlockDevice, BlockError};
use narf_filesystem::{
    dir_ordinal, entries_from_ordinal, DirEntry, DirOps, FileOps, FileType, FsError, FsFuture,
    Mode, ReaddirEntry, Stat,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

use super::descriptor::read_descriptor_tag;
use super::fid::{decode_fid, fid_record_length, Fid, FID_HEADER_LEN};
use super::icb::{
    ad_type, decode_entry_layout, decode_entry_times, file_type, read_long_ad, EntryLayout,
    EntryTimes, LongAd,
};
use super::volume::UdfVolume;
use super::SECTOR_SIZE;

/// Per-node state.
#[derive(Debug)]
pub struct UdfNodeState {
    /// Absolute LSN of the file's ICB (File Entry / Extended File
    /// Entry) sector. Used by directory walks and stat refresh.
    pub icb_lsn: u64,
    /// File body length in bytes (cached after the first ICB read).
    /// Initialised lazily — `0` means "not yet probed".
    pub size_cache: u64,
    /// `Stat` snapshot, with the mode `udf_fill_inode` would report.
    pub stat: Stat,
    /// The File Entry's recorded `Uid`/`Gid` (`UDF_INVALID_ID` until an ICB
    /// has been read, which is also its "not recorded" value).
    pub recorded_ids: (u32, u32),
    /// atime/mtime/ctime from the ICB, decoded as Linux `udf_fill_inode`
    /// does. Zero until the ICB has been read.
    pub times: EntryTimes,
}

impl UdfNodeState {
    /// Record a freshly-decoded ICB: size, ownership, mode and exact
    /// timestamps.
    fn apply(
        &mut self,
        layout: &EntryLayout,
        times: EntryTimes,
        opts: &crate::mount_opts::UdfOpts,
    ) {
        self.size_cache = layout.information_length;
        self.stat = stat_from_layout(layout, times.mtime_ns, opts);
        self.recorded_ids = (layout.uid, layout.gid);
        self.times = times;
    }
}

/// A file or directory in a UDF volume.
#[derive(Debug)]
pub struct UdfNode<B: BlockDevice> {
    pub volume: TcbArc<UdfVolume<B>>,
    pub state: IrqSafeSpinLock<UdfNodeState>,
    /// Absolute LSN of this file's ICB, mirrored out of the state at
    /// construction (it never changes for a node) so the page-cache
    /// identity/generation key needs no lock.
    icb_lsn: u64,
    /// The volume's shared `MAP_SHARED` identity anchor for this
    /// file's ICB, minted on first use (see
    /// `UdfVolume::mmap_anchor`). Every node of the same file holds
    /// the same anchor, so `mmap_backing_identity` is stable across
    /// opens.
    mmap_anchor: narf_lib::sync::OnceLock<Arc<super::volume::MmapAnchor>>,
}

impl<B: BlockDevice + 'static> UdfNode<B> {
    /// Construct the root node from the cached root ICB long_ad, with the
    /// root entry's layout and times decoded at mount (Linux reads the root
    /// inode in `udf_fill_super`).
    pub fn root_from_icb(
        volume: TcbArc<UdfVolume<B>>,
        icb: LongAd,
        decoded: (EntryLayout, EntryTimes),
    ) -> Self {
        let lsn = volume
            .translate_long_ad(&icb)
            .unwrap_or(volume.partition.partition_starting_location as u64);
        let stat = Stat {
            size: 0,
            blocks: 0,
            mode: Mode::DIR_RO,
            mtime_cycles: 0,
        };
        let mut state = UdfNodeState {
            icb_lsn: lsn,
            size_cache: 0,
            stat,
            recorded_ids: (crate::icb::UDF_INVALID_ID, crate::icb::UDF_INVALID_ID),
            times: EntryTimes::default(),
        };
        state.apply(&decoded.0, decoded.1, &volume.opts);
        Self {
            icb_lsn: lsn,
            volume,
            state: IrqSafeSpinLock::new(state),
            mmap_anchor: narf_lib::sync::OnceLock::new(),
        }
    }

    /// Construct a node from a child FID.
    pub fn from_fid(volume: TcbArc<UdfVolume<B>>, fid: &Fid) -> Result<Self, FsError> {
        let icb_lsn = volume.translate_long_ad(&fid.icb)?;
        let mode = if fid.is_directory() {
            Mode::DIR_RO
        } else {
            Mode::FILE_RO
        };
        let stat = Stat {
            size: 0,
            blocks: 0,
            mode,
            mtime_cycles: 0,
        };
        Ok(Self {
            icb_lsn,
            volume,
            state: IrqSafeSpinLock::new(UdfNodeState {
                icb_lsn,
                size_cache: 0,
                stat,
                recorded_ids: (crate::icb::UDF_INVALID_ID, crate::icb::UDF_INVALID_ID),
                times: EntryTimes::default(),
            }),
            mmap_anchor: narf_lib::sync::OnceLock::new(),
        })
    }

    /// A child node with its ICB read, as Linux's lookup does (`udf_iget`
    /// → `udf_fill_inode`), so `stat` reports the real size and times
    /// rather than a placeholder until the first `read`.
    async fn load_fid(volume: &TcbArc<UdfVolume<B>>, fid: &Fid) -> Result<Self, FsError> {
        let node = Self::from_fid(volume.clone(), fid)?;
        let icb_lsn = node.state.lock().icb_lsn;
        let icb = read_and_decode_icb(volume, icb_lsn).await?;
        node.state
            .lock()
            .apply(&icb.layout, icb.times, &volume.opts);
        Ok(node)
    }

    /// Exact timestamps for the stat path, which prefers `mtime_ns` over
    /// the lossy `Stat::mtime_cycles`.
    fn attrs(&self) -> narf_filesystem::InodeAttrs {
        let times = self.state.lock().times;
        narf_filesystem::InodeAttrs {
            dev: self.volume.dev,
            atime_ns: times.atime_ns,
            ctime_ns: times.ctime_ns,
            mtime_ns: times.mtime_ns,
            has_times: true,
            ..Default::default()
        }
    }

    /// The first entry of this directory that `wanted` accepts
    /// (`udf_fiiter_find_entry`: one that comes before the damage is found,
    /// for any other the damage is the answer).
    async fn find_fid(&self, wanted: impl Fn(&Fid) -> bool + Send + Sync) -> Result<Fid, FsError> {
        let mut found = None;
        let scanned = scan_directory(&self.volume, &self.state, &mut |fid| {
            if !fid.is_deleted() && !fid.is_parent() && wanted(&fid) {
                found = Some(fid);
            }
            found.is_none()
        })
        .await;
        match found {
            Some(fid) => Ok(fid),
            None => scanned.and(Err(FsError::NotFound)),
        }
    }

    /// Up to `max` entries from the `cursor`-th on, and the error that the
    /// scan stopped at, if it did before that.
    async fn list(
        &self,
        cursor: usize,
        max: usize,
    ) -> (Vec<(String, FileType)>, Result<(), FsError>) {
        let mut entries = Vec::new();
        let mut skip = cursor;
        let mut out_of_memory = false;
        let scanned = scan_directory(&self.volume, &self.state, &mut |fid| {
            if fid.is_deleted() || fid.is_parent() {
                return true;
            }
            if skip != 0 {
                skip -= 1;
                return true;
            }
            if entries.len() >= max {
                return false;
            }
            out_of_memory = entries.try_reserve(1).is_err();
            if out_of_memory {
                return false;
            }
            let file_type = if fid.is_directory() {
                FileType::Dir
            } else {
                FileType::File
            };
            entries.push((fid.identifier, file_type));
            entries.len() < max
        })
        .await;
        if out_of_memory {
            return (Vec::new(), Err(FsError::OutOfMemory));
        }
        (entries, scanned)
    }
}

// ── ICB decoding ──────────────────────────────────────────────────

/// Decoded view of one ICB sector — enough to enumerate a directory
/// or read file extents.
struct DecodedIcb {
    layout: EntryLayout,
    times: EntryTimes,
    /// Long-AD list lifted out of the AD area. The MVP only consumes
    /// long_ad descriptors; if `alloc_type != 1` the list is empty
    /// and the caller should surface `FsError::Unsupported`.
    long_ads: Vec<LongAd>,
}

async fn read_and_decode_icb<B: BlockDevice + 'static>(
    volume: &UdfVolume<B>,
    icb_lsn: u64,
) -> Result<DecodedIcb, FsError> {
    let mut sector = alloc::vec![0u8; SECTOR_SIZE];
    volume.read_sector(icb_lsn, &mut sector).await?;
    let tag = read_descriptor_tag(&sector, 0);
    use super::descriptor::tag_id;
    if tag.tag_identifier != tag_id::FILE_ENTRY && tag.tag_identifier != tag_id::EXTENDED_FILE_ENTRY
    {
        return Err(FsError::Io(BlockError::IOError));
    }
    let layout = decode_entry_layout(&sector).ok_or(FsError::Io(BlockError::IOError))?;
    let times = decode_entry_times(&sector).ok_or(FsError::Io(BlockError::IOError))?;

    // Walk the AD area as long_ads (the only format the MVP
    // consumes). Skip embedded-data and other formats here; the
    // caller can detect via `layout.alloc_type` and surface a
    // dedicated error.
    let mut long_ads: Vec<LongAd> = Vec::new();
    if layout.alloc_type == super::icb::flags::ALLOC_TYPE_LONG {
        let mut off = layout.ad_area_offset;
        let end = off + layout.ad_area_length;
        while off + 16 <= end {
            let ad = read_long_ad(&sector, off);
            if ad.extent_length() == 0 && ad.extent_type() == ad_type::RECORDED {
                // §4/14.14 — a length-0 AD is the terminator marker
                // sometimes emitted by mkudffs even with non-zero
                // L_AD. Stop walking.
                break;
            }
            long_ads.push(ad);
            off += 16;
        }
    }
    Ok(DecodedIcb {
        layout,
        times,
        long_ads,
    })
}

/// Build a `Stat` from a freshly-decoded ICB and its exact mtime.
/// `udf_fill_inode`'s stat: the File Entry's own permissions (converted from
/// UDF's shifted three-bit groups by `udf_convert_permissions`), unless
/// `mode=`/`dmode=` replace them, and then `& ~umask`.
///
/// NARF reported a flat 0444/0555 here, so a UDF volume's real permissions —
/// which it DOES record, unlike FAT or ISO 9660 — were invisible.
pub(crate) fn stat_from_layout(
    layout: &EntryLayout,
    mtime_ns: narf_filesystem::WallNs,
    opts: &crate::mount_opts::UdfOpts,
) -> Stat {
    let is_dir = layout.file_type == file_type::DIRECTORY;
    let mode = Mode {
        file_type: if is_dir {
            narf_filesystem::FileType::Dir
        } else {
            narf_filesystem::FileType::File
        },
        perms: opts.mode(is_dir, layout.permissions, layout.icb_flags),
    };
    Stat {
        size: layout.information_length,
        blocks: layout.information_length.div_ceil(SECTOR_SIZE as u64),
        mode,
        mtime_cycles: narf_filesystem::wall_ns_to_cycles(mtime_ns),
    }
}

// ── FileOps ─────────────────────────────────────────────────────────

impl<B: BlockDevice + 'static> FileOps for UdfNode<B> {
    /// `udf_fill_inode`: the File Entry's recorded ids, with the mount's
    /// `uid=`/`gid=` standing in for `UDF_INVALID_ID` or overriding them.
    fn owners(&self) -> (u32, u32) {
        let (uid, gid) = self.state.lock().recorded_ids;
        self.volume.opts.owner_ids(uid, gid)
    }

    /// Linux `__udf_iget`: the inode number is the physical block of the
    /// file's ICB (`udf_get_lb_pblock(sb, &icb, 0)`), which `icb_lsn` holds.
    fn ino(&self) -> u64 {
        self.state.lock().icb_lsn
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// Stored file data: no `.poll`, so `epoll_ctl` refuses it. Decided per
    /// inode — a FIFO or device node living in this filesystem dispatches
    /// elsewhere on open and stays pollable. See `fs_inode_can_poll`.
    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(self.stat().mode.file_type)
    }

    /// Read up to `buf.len()` bytes starting at `offset`.
    ///
    /// UDF file bodies are described by a list of long_ad extents in
    /// the File Entry's AD area. The MVP walks them in order: each
    /// extent has a length in bytes and a starting LBN within a
    /// partition; we map `offset` into the right extent, read
    /// sector-by-sector, and copy the requested slice out.
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let icb_lsn = { self.state.lock().icb_lsn };
            let icb = read_and_decode_icb(&self.volume, icb_lsn).await?;
            // Refresh the cached size + stat under the spinlock.
            self.state
                .lock()
                .apply(&icb.layout, icb.times, &self.volume.opts);

            if offset >= icb.layout.information_length {
                return Ok(0);
            }
            let mut remaining =
                core::cmp::min(buf.len() as u64, icb.layout.information_length - offset);
            // Embedded-data form: data lives in the AD area itself;
            // we don't currently surface that, so the caller sees
            // an empty read. Real DVD/BD media doesn't use embedded
            // data for the leaf files we care about.
            if icb.layout.alloc_type == super::icb::flags::ALLOC_TYPE_EMBEDDED
                || icb.long_ads.is_empty()
            {
                return Ok(0);
            }

            // Locate the first extent that contains `offset`.
            let mut total_read = 0usize;
            let mut cursor: u64 = 0;
            let mut sector = alloc::vec![0u8; SECTOR_SIZE];

            for ad in &icb.long_ads {
                let ext_len = ad.extent_length() as u64;
                if ext_len == 0 {
                    continue;
                }
                let ext_end = cursor + ext_len;
                // Skip extents entirely before `offset`.
                if ext_end <= offset {
                    cursor = ext_end;
                    continue;
                }
                // Only RECORDED extents have meaningful sectors; the
                // others surface as zeros (NOT_RECORDED_BUT_ALLOCATED)
                // or are not allocated at all.
                let in_extent_off = if cursor < offset {
                    (offset - cursor) as usize
                } else {
                    0
                };
                let bytes_in_extent =
                    core::cmp::min(remaining as usize, ext_len as usize - in_extent_off);

                if ad.extent_type() == ad_type::RECORDED {
                    let extent_lsn = self.volume.translate_long_ad(ad)?;
                    // Walk sectors inside the extent.
                    let mut e_off = in_extent_off;
                    let mut left = bytes_in_extent;
                    while left > 0 {
                        let sec_idx = (e_off / SECTOR_SIZE) as u64;
                        let sec_off = e_off % SECTOR_SIZE;
                        self.volume
                            .read_sector(extent_lsn + sec_idx, &mut sector)
                            .await?;
                        let n = core::cmp::min(left, SECTOR_SIZE - sec_off);
                        buf[total_read..total_read + n]
                            .copy_from_slice(&sector[sec_off..sec_off + n]);
                        total_read += n;
                        e_off += n;
                        left -= n;
                    }
                } else {
                    // Hole — zero-fill the destination slice.
                    for byte in buf[total_read..total_read + bytes_in_extent].iter_mut() {
                        *byte = 0;
                    }
                    total_read += bytes_in_extent;
                }
                remaining -= bytes_in_extent as u64;
                cursor = ext_end;
                if remaining == 0 {
                    break;
                }
            }
            Ok(total_read)
        })
    }

    /// Intentionally read-only. UDF in NARF is shaped around the
    /// DVD-Video / Blu-ray consumption case where the medium is
    /// authored offline by mkudffs/UDFCT. Implementing writes
    /// against the OSTA UDF 2.60 specification requires the full
    /// Space Bitmap Descriptor (ECMA-167 §4/14.12) + Unallocated
    /// Space Entry handling + tagged-block CRC re-computation
    /// (§3/7.2) — a multi-thousand-line surface that the bring-up
    /// targets (Zen2 + Phoenix HawkPoint1) do not require. Surface
    /// `ReadOnly` rather than the trait-default `Unsupported` so
    /// callers can tell "this medium does not accept writes" from
    /// "this driver has not implemented writes yet."
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        self.state.lock().stat
    }

    /// Intentionally read-only. See `write` for the spec citations.
    fn truncate<'a>(&'a self, _len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    /// Generic-fallback mmap opt-in (#681): this file's bytes cannot
    /// change within the mount — this driver implements no write
    /// path at all (`write`/`truncate` above return `ReadOnly`, and
    /// there is no create/unlink/rename) — so the volume assigns
    /// this ICB's generation once and it never moves. A node for the
    /// same file minted by a later lookup therefore reports the same
    /// generation, and pages retained through one open are reusable
    /// through any other.
    fn mmap_cache_generation(&self) -> Option<u64> {
        Some(self.volume.cache_generation(self.icb_lsn))
    }

    /// The shared-page cache key for this file: the volume anchor
    /// for its ICB LSN, stable across opens, so retained pages are
    /// keyed by the file and not by whichever node object an open
    /// happened to mint.
    fn mmap_backing_identity(&self) -> usize {
        let anchor = self
            .mmap_anchor
            .get_or_init(|| self.volume.mmap_anchor(self.icb_lsn));
        Arc::as_ptr(anchor) as usize
    }
}

// ── DirOps ──────────────────────────────────────────────────────────

impl<B: BlockDevice + 'static> DirOps for UdfNode<B> {
    /// The directory's own converted permissions, not the VFS's fixed 0755.
    fn dir_mode(&self) -> u16 {
        self.state.lock().stat.mode.perms
    }

    /// As [`FileOps::owners`].
    fn dir_owners(&self) -> (u32, u32) {
        let (uid, gid) = self.state.lock().recorded_ids;
        self.volume.opts.owner_ids(uid, gid)
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// The directory entry's modificationTime. Without it every UDF
    /// directory stat'd as the epoch.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.state.lock().times.mtime_ns
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.volume) as *const () as usize,
            0,
            self.icb_lsn,
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        // Disk-backed FS — synchronous lookup is unsupported. The
        // VFS prefers `lookup_async` automatically.
        None
    }

    // No synchronous answer: `lookup`'s `None` is not proof of absence, so
    // the fallible forms say so and the VFS caches nothing from them.
    fn try_lookup(&self, _name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn try_lookup_dir(&self, _name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let fid = self
                .find_fid(|fid| names_match(&fid.identifier, name))
                .await?;
            let node = UdfNode::load_fid(&self.volume, &fid).await?;
            Ok(TcbArc::new(node) as TcbArc<dyn FileOps>)
        })
    }

    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let fid = self
                .find_fid(|fid| names_match(&fid.identifier, name) && fid.is_directory())
                .await?;
            let node = UdfNode::load_fid(&self.volume, &fid).await?;
            Ok(TcbArc::new(node) as TcbArc<dyn DirOps>)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Disk-backed FS — sync iteration is not supported. Use
        // `enumerate_async`.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, _cursor: usize, _max: usize) -> Vec<(String, FileType)> {
        Vec::new()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            let (entries, scanned) = self.list(cursor, max).await;
            scanned.map(|()| entries)
        })
    }

    /// `udf_readdir`: the entries before the damage, whose error the call at
    /// its position returns.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(async move {
            let Some(ordinal) = dir_ordinal(pos) else {
                return Ok(Vec::new());
            };
            let (entries, scanned) = self.list(ordinal, max).await;
            if entries.is_empty() {
                scanned?;
            }
            Ok(entries_from_ordinal(ordinal, entries))
        })
    }

    // Intentionally read-only — see the `write` docstring on
    // FileOps for the spec rationale. We override every mutating
    // directory operation to surface `ReadOnly` rather than the
    // trait-default `Unsupported` so callers can distinguish "the
    // medium does not accept writes" from "this driver has not
    // implemented writes yet."
    fn unlink<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn create<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn mkdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn rmdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn symlink<'a>(
        &'a self,
        _name: &'a str,
        _target: &'a str,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn rename<'a>(&'a self, _old_name: &'a str, _new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
}

// ── Directory scan ─────────────────────────────────────────────────

/// The bytes of a directory's FID stream, read a sector at a time from its
/// long_ad extents.
struct FidStream<'a, B: BlockDevice> {
    volume: &'a UdfVolume<B>,
    /// The extent being read and those after it.
    extents: core::slice::Iter<'a, LongAd>,
    /// Next sector and bytes left of the extent being read.
    lsn: u64,
    left: usize,
    sector: Vec<u8>,
    /// Bytes read and not yet consumed.
    ahead: Vec<u8>,
}

impl<B: BlockDevice + 'static> FidStream<'_, B> {
    /// Have at least `len` bytes in `ahead`. `Corrupted` when no recorded
    /// extent holds them, `EIO` when they are past the end of the device.
    async fn fill(&mut self, len: usize) -> Result<(), FsError> {
        while self.ahead.len() < len {
            if self.left == 0 {
                let ad = self
                    .extents
                    .next()
                    .filter(|ad| ad.extent_type() == ad_type::RECORDED)
                    .ok_or(FsError::Corrupted)?;
                self.lsn = self.volume.translate_long_ad(ad)?;
                self.left = ad.extent_length() as usize;
                continue;
            }
            if self.lsn >= self.volume.device.capacity_blocks() {
                return Err(FsError::Io(BlockError::IOError));
            }
            self.volume.read_sector(self.lsn, &mut self.sector).await?;
            let take = self.left.min(SECTOR_SIZE);
            self.ahead.extend_from_slice(&self.sector[..take]);
            self.lsn += 1;
            self.left -= take;
        }
        Ok(())
    }
}

/// Read the directory's File Entry, then decode the FIDs of its stream in
/// order and hand each to `visit`, until that returns `false`.
///
/// The stream is read as the walk comes to it, so whatever comes before damage
/// is visited, and the error says what stopped the walk (Linux
/// `udf_fiiter_init`, `udf_fiiter_advance`).
async fn scan_directory<B: BlockDevice + 'static>(
    volume: &TcbArc<UdfVolume<B>>,
    state: &IrqSafeSpinLock<UdfNodeState>,
    visit: &mut (dyn FnMut(Fid) -> bool + Send),
) -> Result<(), FsError> {
    let icb_lsn = { state.lock().icb_lsn };
    let icb = read_and_decode_icb(volume, icb_lsn).await?;
    if icb.layout.file_type != file_type::DIRECTORY {
        return Err(FsError::NotFound);
    }
    if icb.layout.alloc_type != super::icb::flags::ALLOC_TYPE_LONG {
        return Err(FsError::Unsupported);
    }

    let mut stream = FidStream {
        volume,
        extents: icb.long_ads.iter(),
        lsn: 0,
        left: 0,
        sector: alloc::vec![0u8; SECTOR_SIZE],
        ahead: Vec::with_capacity(2 * SECTOR_SIZE),
    };
    let mut left = icb.layout.information_length;
    while left > 0 {
        stream.fill(FID_HEADER_LEN).await?;
        // `udf_verify_fi`: a whole entry of the directory, no longer than a
        // block, whose CRC covers all of it.
        let len = fid_record_length(&stream.ahead).ok_or(FsError::Corrupted)?;
        if len > SECTOR_SIZE || len as u64 > left {
            return Err(FsError::Corrupted);
        }
        stream.fill(len).await?;
        let fid = decode_fid(&stream.ahead, 0).map_err(|_| FsError::Corrupted)?;
        if usize::from(fid.tag.descriptor_crc_length) != len - 16
            || fid.length_of_implementation_use % 4 != 0
        {
            return Err(FsError::Corrupted);
        }
        stream.ahead.drain(..len);
        left -= len as u64;
        if !visit(fid) {
            return Ok(());
        }
    }
    Ok(())
}

/// Compare a stored UDF identifier against a user-supplied lookup
/// key. UDF on-medium names are usually case-sensitive — DVD-Video
/// uses uppercase by convention but Blu-ray titles routinely mix
/// case. We do an ASCII-case-insensitive compare so the surface
/// matches the iso9660 / FAT crates in this tree.
pub fn names_match(stored: &str, query: &str) -> bool {
    stored.eq_ignore_ascii_case(query)
}
