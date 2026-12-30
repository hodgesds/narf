// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux sources (v7.1-rc5):
// - fs/fat/inode.c (fat_get_block, fat_add_cluster) and fs/fat/cache.c
//   (fat_get_mapped_cluster): map a file range onto physically contiguous
//   clusters so the block layer moves it in one request.
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/inode.c
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/cache.c
// - fs/fat/file.c (fat_truncate_blocks, fat_free, fat_cont_expand)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/file.c
// - fs/fat/dir.c (fat_alloc_new_dir, fat_add_new_entries,
//   fat_zeroed_cluster): a new directory cluster is zeroed before it is
//   linked in or named.
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/dir.c

//! FAT Node and Directory/File Operations.
//!
//! Directory scanning (SFN + LFN reassembly, checksum gating, 0xE5/0x00
//! sentinels), entry creation/deletion, "." and ".." emission during
//! mkdir, and rename slot-reuse are derived from the public Microsoft /
//! UEFI / OSDev references. The data path's merging of physically
//! contiguous clusters into one request follows Linux's `fs/fat` (see the
//! header above). No LGPL FatFs source was consulted.
//!
//! References:
//! - Microsoft FAT File System Specification (FATGEN v1.03):
//!   §6 Directory Structure (32-byte SFN entry layout, attribute
//!   bits, first-cluster split, file-size field).
//!   §7 Long File Names (LFN entry layout, ord byte + 0x40 last-
//!   entry mask, LFN-to-SFN checksum algorithm pseudocode on p.28).
//!   <https://download.microsoft.com/download/7/0/3/70320475-7281-420b-8594-531a7bc86e42/fatgen103.pdf>
//! - UEFI Specification v2.10 §13.3.
//!   <https://uefi.org/specs/UEFI/2.10/13_Protocols_Media_Access.html#file-system-format>
//! - OSDev Wiki, "FAT — Reading the Boot Sector / Directory Table".
//!   <https://wiki.osdev.org/FAT>

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat, WallNs};
use narf_lib::mutex::MutexGuard;
use narf_lib::sync::IrqSafeSpinLock;

use super::dir::{
    attr, calculate_checksum, DirEntry as RawDirEntry, FatTimes, LfnEntry, LFN_ENTRY_LAST_MASK,
};
use super::volume::{EntryLocator, FatVolume};
use narf_lib::tcb_arena::TcbArc;

#[derive(Debug, Copy, Clone)]
pub struct FatNodeState {
    pub first_cluster: u32,
    /// Without the modification time, which is with the file's other times
    /// ([`FatNode::times`]).
    pub stat: Stat,
    /// A directory-entry write failed after size/head were published
    /// in memory; fsync / same-length truncate must resubmit it
    /// before reporting durability (#3687).
    pub metadata_dirty: bool,
}

/// One previously traversed link in this open file's chain.
#[derive(Clone, Copy, Debug)]
struct ChainPosition {
    head: u32,
    index: u64,
    cluster: u32,
    generation: u64,
}

impl ChainPosition {
    fn advance(&mut self, next: u32) {
        self.index += 1;
        self.cluster = next;
    }
}

#[derive(Debug)]
pub struct FatNode<B: BlockDevice> {
    pub volume: TcbArc<FatVolume<B>>,
    dcache_cluster: u32,
    /// Shared with the file's other nodes (see [`EntryLocator`]).
    pub state: Arc<IrqSafeSpinLock<FatNodeState>>,
    position: IrqSafeSpinLock<Option<ChainPosition>>,
    /// Shared locator for this file's directory entry — `(LBA,
    /// offset in sector)` as currently keyed on the volume — or
    /// `None` for the root. Shared across every node of the file and
    /// re-keyed by `rename` / detached by `unlink`, so a metadata
    /// sync never stamps a slot the entry has moved away from (#697).
    entry_locator: Option<Arc<EntryLocator>>,
}

const DIR_ENTRY_SIZE: usize = 32;
const SFN_LEN: usize = 11;

// ── Directory scanner ──────────────────────────────────────────────

/// Walks a FAT directory chain entry-by-entry, reassembling LFN
/// runs into UTF-8 names. The scanner owns a heap-allocated sector
/// buffer (re-loaded from disk via `volume.read_sector` whenever
/// the cursor crosses a sector boundary) — no raw `phys_addr`
/// access leaks out of `volume.rs`.
struct DirectoryScanner<B: BlockDevice> {
    volume: TcbArc<FatVolume<B>>,
    /// Current cluster (or 0 for the FAT12/16 fixed root region).
    current_cluster: Option<u32>,
    sector_in_cluster: u32,
    entry_in_sector: u32,
    /// Last sector loaded from disk; `None` until the first read.
    sector: Option<(u64, Vec<u8>)>,
    /// Reassembly buffer for the active LFN run (max 255 chars,
    /// rounded up to 256 for slot math).
    lfn_buffer: [u16; 256],
    lfn_len: usize,
    lfn_checksum: u8,
    /// Slots of the LFN run being reassembled, and of the run that
    /// preceded the entry `next` returned last (#3687): unlink /
    /// rmdir / rename must tombstone the whole run, not just the SFN.
    lfn_run: Vec<(u64, usize)>,
    last_lfn_run: Vec<(u64, usize)>,
    /// Cluster hops taken; a torn FAT can make a directory chain
    /// cyclic, and an unbounded walk would hang lookup/readdir.
    cluster_hops: u32,
    /// Byte offset in the directory of the next slot to examine; just past
    /// the short entry of the entry [`Self::next`] returned last.
    pos: u64,
}

impl<B: BlockDevice + 'static> DirectoryScanner<B> {
    fn new(volume: TcbArc<FatVolume<B>>, first_cluster: u32) -> Self {
        Self {
            volume,
            current_cluster: Some(first_cluster),
            sector_in_cluster: 0,
            entry_in_sector: 0,
            sector: None,
            lfn_buffer: [0; 256],
            lfn_len: 0,
            lfn_checksum: 0,
            lfn_run: Vec::new(),
            last_lfn_run: Vec::new(),
            cluster_hops: 0,
            pos: 0,
        }
    }

    /// Continue the scan at byte offset `pos` of the directory, which must be
    /// a slot boundary. A position past the end of the directory's chain
    /// leaves the scanner exhausted.
    async fn seek(&mut self, pos: u64) -> Result<(), FsError> {
        let bps = self.volume.bpb.bytes_per_sec as u64;
        let cluster_bytes = bps * self.volume.bpb.sec_per_clus as u64;
        let mut within = pos;
        if let Some(mut cluster) = self.current_cluster.filter(|cluster| *cluster != 0) {
            // A cluster-chained directory: follow the chain to the cluster
            // holding `pos`.
            let mut hops = pos / cluster_bytes;
            within = pos % cluster_bytes;
            if hops > u64::from(self.volume.total_data_clusters()) + 2 {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            while hops > 0 {
                match self.volume.next_cluster(cluster).await? {
                    super::fat::FatEntry::Next(next) => cluster = next,
                    _ => {
                        self.current_cluster = None;
                        return Ok(());
                    }
                }
                hops -= 1;
            }
            self.current_cluster = Some(cluster);
        }
        // The FAT12/16 fixed root is one run of sectors; `current_lba` ends
        // the scan past it.
        self.sector_in_cluster = u32::try_from(within / bps).map_err(|_| FsError::InvalidPath)?;
        self.entry_in_sector = ((within % bps) / DIR_ENTRY_SIZE as u64) as u32;
        self.sector = None;
        self.lfn_len = 0;
        self.pos = pos;
        Ok(())
    }

    /// See [`Self::pos`].
    fn pos(&self) -> u64 {
        self.pos
    }

    fn last_lfn_run(&self) -> &[(u64, usize)] {
        &self.last_lfn_run
    }

    /// LBA of the sector currently being scanned.
    fn current_lba(&self) -> Option<u64> {
        let cluster = self.current_cluster?;
        let lbs = self.volume.bpb.bytes_per_sec as u64;
        let _ = lbs;
        if cluster == 0 {
            // FAT12/16 fixed root.
            let root_dir_sectors = (self.volume.bpb.root_ent_cnt as u32 * 32)
                .div_ceil(self.volume.bpb.bytes_per_sec as u32);
            if self.sector_in_cluster >= root_dir_sectors {
                return None;
            }
            let fat_sz = self.volume.bpb.fat_size(self.volume.fat32_ext.as_ref());
            let first_root_sec =
                self.volume.bpb.rsvd_sec_cnt as u32 + (self.volume.bpb.num_fats as u32 * fat_sz);
            Some(first_root_sec as u64 + self.sector_in_cluster as u64)
        } else {
            Some(
                self.volume.first_sector_of_cluster(cluster) as u64 + self.sector_in_cluster as u64,
            )
        }
    }

    async fn ensure_sector_loaded(&mut self, lba: u64) -> Result<(), FsError> {
        // A directory's first cluster and every link of its chain come from
        // the disk: one that numbers no data cluster is `-EIO`, as from
        // `fat_get_cluster`.
        if let Some(cluster) = self.current_cluster.filter(|cluster| *cluster != 0) {
            if !self.volume.valid_entry(cluster) {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
        }
        let lbs = self.volume.bpb.bytes_per_sec as usize;
        let need_load = !matches!(self.sector, Some((cached, _)) if cached == lba);
        if need_load {
            let mut buf = vec![0u8; lbs];
            self.volume.read_sector(lba, &mut buf).await?;
            self.sector = Some((lba, buf));
        }
        Ok(())
    }

    async fn next(&mut self) -> Result<Option<(String, RawDirEntry, u64, usize)>, FsError> {
        loop {
            let lba = match self.current_lba() {
                Some(l) => l,
                None => return Ok(None),
            };
            self.ensure_sector_loaded(lba).await?;

            let entries_per_sector = (self.volume.bpb.bytes_per_sec as u32) / DIR_ENTRY_SIZE as u32;
            while self.entry_in_sector < entries_per_sector {
                let offset = (self.entry_in_sector as usize) * DIR_ENTRY_SIZE;
                let entry = read_dir_entry(&self.sector.as_ref().unwrap().1, offset);

                if entry.is_end() {
                    return Ok(None);
                }
                self.pos += DIR_ENTRY_SIZE as u64;
                if entry.is_free() {
                    self.lfn_len = 0;
                    self.lfn_run.clear();
                    self.entry_in_sector += 1;
                    continue;
                }
                if entry.is_lfn() {
                    let lfn = read_lfn_entry(&self.sector.as_ref().unwrap().1, offset);
                    let ord = lfn.ord;
                    let is_last = (ord & LFN_ENTRY_LAST_MASK) != 0;
                    if is_last {
                        self.lfn_len = 0;
                        self.lfn_checksum = lfn.chksum;
                        self.lfn_run.clear();
                    } else if lfn.chksum != self.lfn_checksum {
                        self.lfn_len = 0;
                        self.lfn_run.clear();
                    }
                    self.lfn_run.push((lba, offset));

                    let index = (ord & !LFN_ENTRY_LAST_MASK) as usize;
                    if index > 0 && index <= 20 {
                        let pos = (index - 1) * 13;
                        let len = lfn.extract_name(&mut self.lfn_buffer[pos..pos + 13]);
                        if is_last {
                            self.lfn_len = pos + len;
                        }
                    }
                    self.entry_in_sector += 1;
                    continue;
                }
                if (entry.attr & attr::VOLUME_ID) != 0 {
                    self.lfn_len = 0;
                    self.lfn_run.clear();
                    self.entry_in_sector += 1;
                    continue;
                }

                // SFN entry — reassemble the displayable name.
                let name =
                    if self.lfn_len > 0 && calculate_checksum(&entry.name) == self.lfn_checksum {
                        String::from_utf16_lossy(&self.lfn_buffer[..self.lfn_len])
                    } else {
                        sfn_to_string(&entry.name)
                    };
                self.last_lfn_run =
                    if self.lfn_len > 0 && calculate_checksum(&entry.name) == self.lfn_checksum {
                        core::mem::take(&mut self.lfn_run)
                    } else {
                        self.lfn_run.clear();
                        Vec::new()
                    };
                self.lfn_len = 0;
                self.entry_in_sector += 1;
                return Ok(Some((name, entry, lba, offset)));
            }

            // Sector exhausted — advance.
            self.entry_in_sector = 0;
            self.sector_in_cluster += 1;
            if let Some(cluster) = self.current_cluster {
                if cluster != 0 && self.sector_in_cluster >= self.volume.bpb.sec_per_clus as u32 {
                    self.sector_in_cluster = 0;
                    match self.volume.next_cluster(cluster).await? {
                        super::fat::FatEntry::Next(next) => {
                            self.cluster_hops += 1;
                            if self.cluster_hops > self.volume.total_data_clusters() + 2 {
                                return Err(FsError::Io(narf_block::BlockError::IOError));
                            }
                            self.current_cluster = Some(next);
                        }
                        _ => self.current_cluster = None,
                    }
                }
            }
            self.sector = None;
        }
    }
}

// ── Byte-layout helpers ─────────────────────────────────────────────

/// `current_time`.
fn now_ns() -> WallNs {
    narf_time::now_wall().as_nanos()
}

pub(crate) fn read_dir_entry(buf: &[u8], offset: usize) -> RawDirEntry {
    debug_assert!(offset + DIR_ENTRY_SIZE <= buf.len());
    // SAFETY: `RawDirEntry` is `#[repr(C, packed)]` with a 32-byte
    // layout that exactly matches the on-disk format (FATGEN §6).
    // The buffer is a freshly-read sector copy we own; the preceding
    // debug_assert plus the caller's bound (offset < entries_per_sector
    // * 32 <= buf.len()) guarantees `offset + 32 <= buf.len()`, so the
    // unaligned 32-byte read stays in-bounds, and read_unaligned tolerates
    // the packed layout's lack of alignment.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe { core::ptr::read_unaligned(buf.as_ptr().add(offset) as *const RawDirEntry) }
}

fn read_lfn_entry(buf: &[u8], offset: usize) -> LfnEntry {
    debug_assert!(offset + DIR_ENTRY_SIZE <= buf.len());
    // SAFETY: `LfnEntry` is `#[repr(C, packed)]`, also 32 bytes;
    // we only call this after `RawDirEntry::is_lfn()` returns true
    // for the same offset, so the bytes really do encode an LFN
    // entry per FATGEN §7.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe { core::ptr::read_unaligned(buf.as_ptr().add(offset) as *const LfnEntry) }
}

pub(crate) fn write_dir_entry(buf: &mut [u8], offset: usize, entry: &RawDirEntry) {
    debug_assert!(offset + DIR_ENTRY_SIZE <= buf.len());
    // SAFETY: same packed-layout argument as `read_dir_entry`.
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr().add(offset) as *mut RawDirEntry, *entry);
    }
}

fn write_lfn_entry(buf: &mut [u8], offset: usize, entry: &LfnEntry) {
    debug_assert!(offset + DIR_ENTRY_SIZE <= buf.len());
    // SAFETY: same packed-layout argument as `read_lfn_entry`.
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr().add(offset) as *mut LfnEntry, *entry);
    }
}

fn sfn_to_string(name: &[u8; SFN_LEN]) -> String {
    let mut s = String::new();
    let mut name_len = 8;
    while name_len > 0 && name[name_len - 1] == b' ' {
        name_len -= 1;
    }
    for &b in &name[0..name_len] {
        s.push(b as char);
    }
    let mut ext_len = 3;
    while ext_len > 0 && name[8 + ext_len - 1] == b' ' {
        ext_len -= 1;
    }
    if ext_len > 0 {
        s.push('.');
        for &b in &name[8..8 + ext_len] {
            s.push(b as char);
        }
    }
    s
}

// ── Per-entry write enum (avoids transmute between RawDirEntry/LfnEntry) ──

#[derive(Copy, Clone)]
enum DirSlotWrite {
    Sfn(RawDirEntry),
    Lfn(LfnEntry),
}

impl<B: BlockDevice + 'static> FatNode<B> {
    pub fn new(
        volume: TcbArc<FatVolume<B>>,
        first_cluster: u32,
        stat: Stat,
        times: FatTimes,
        entry_location: Option<(u64, usize)>,
    ) -> Self {
        let file = FatNodeState {
            first_cluster,
            stat,
            metadata_dirty: false,
        };
        // Resolve the shared locator while the volume is at hand:
        // all nodes minted for one entry share it (see EntryLocator).
        let entry_locator =
            entry_location.map(|(lba, offset)| volume.entry_locator(lba, offset, file, times));
        Self {
            volume,
            dcache_cluster: first_cluster,
            state: match &entry_locator {
                Some(locator) => locator.file(),
                None => Arc::new(IrqSafeSpinLock::new(file)),
            },
            entry_locator,
            position: IrqSafeSpinLock::new(None),
        }
    }

    /// Whether this file or directory was removed (`IS_DEADDIR`).
    fn is_removed(&self) -> bool {
        (self.entry_locator.as_ref()).is_some_and(|locator| locator.is_removed())
    }

    /// Before the names in this directory are looked at or changed. One that
    /// was removed while it is open has none any more, and gets none. Whoever
    /// changes one holds `names`.
    fn live_dir(&self) -> Result<(), FsError> {
        if self.is_removed() {
            return Err(FsError::NotFound);
        }
        Ok(())
    }

    /// Seek from a known cluster on a forward access. The saved generation
    /// dates from before the walk, so an overlapping link change also
    /// invalidates results published by a late-finishing reader or writer.
    async fn seek_cluster(
        &self,
        head: u32,
        index: u64,
        grow: bool,
    ) -> Result<ChainPosition, FsError> {
        let max_clusters = u64::from(self.volume.total_data_clusters()) + 2;
        let generation = self.volume.chain_generation();
        let cached = *self.position.lock();
        let mut pos = cached
            .filter(|pos| {
                pos.generation == generation
                    && pos.head == head
                    && pos.index <= index.min(max_clusters)
            })
            .unwrap_or(ChainPosition {
                head,
                index: 0,
                cluster: head,
                generation,
            });
        while pos.index < index {
            let next = match self.volume.next_cluster(pos.cluster).await? {
                super::fat::FatEntry::Next(next) => next,
                super::fat::FatEntry::EndOfChain if grow => {
                    self.append_cluster(pos.cluster).await?
                }
                _ => return Err(FsError::Io(narf_block::BlockError::IOError)),
            };
            pos.advance(next);
            if pos.index > max_clusters {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
        }
        Ok(pos)
    }

    async fn append_cluster(&self, tail: u32) -> Result<u32, FsError> {
        let next = self.volume.allocate_cluster().await?;
        self.volume.update_fat_entry(tail, next).await?;
        Ok(next)
    }

    /// Device plus exact times; ctime is mtime (one shared on-disk field).
    fn attrs(&self) -> narf_filesystem::InodeAttrs {
        let t = self.times();
        narf_filesystem::InodeAttrs {
            dev: self.volume.dev,
            atime_ns: t.atime_ns.into(),
            ctime_ns: t.mtime_ns.into(),
            mtime_ns: t.mtime_ns.into(),
            has_times: true,
            // `drop_nlink`. The links that it had are not tracked.
            tracked: self.is_removed(),
            nlink: 0,
            ..Default::default()
        }
    }

    fn times_from_entry(&self, entry: &RawDirEntry) -> FatTimes {
        FatTimes::from_entry(entry, self.volume.tz_offset_secs)
    }

    /// `st_ino`. Linux (fs/fat/inode.c) numbers the root
    /// `MSDOS_ROOT_INO` = 1 and finds every other inode by `i_pos`, the
    /// position of its 32-byte directory entry on disk
    /// (`fat_make_i_pos`: `b_blocknr << dir_per_block_bits | entry index`),
    /// handing it an `iunique` number while the inode stays cached. NARF
    /// has no inode cache to keep an `iunique` number stable across
    /// lookups, so it reports `i_pos` itself: unique per entry on the
    /// volume, never 0 or 1 (sector 0 is the boot sector, never a
    /// directory), and the same on every lookup. A file that is removed while
    /// it is open gets another number (`FatVolume::file_ino`).
    pub fn inode_number(&self) -> u64 {
        const MSDOS_ROOT_INO: u64 = 1;
        match &self.entry_locator {
            None => MSDOS_ROOT_INO,
            Some(locator) => self.volume.file_ino(locator),
        }
    }

    /// The slot of a directory entry can move with a rename, and another file
    /// can get it. The locator belongs to the file, whichever slot it is in.
    fn key(&self) -> narf_filesystem::InodeKey {
        use narf_filesystem::InodeKey;
        InodeKey {
            dev: 0,
            space: (self.entry_locator.as_ref()).map_or(0, |locator| {
                InodeKey::stand_in([Arc::as_ptr(locator) as usize as u64, 0, 0])
            }),
            ino: 1,
        }
    }

    /// `fat_fill_inode`'s mode: `fat_make_mode(sbi, de->attr, S_IRWXUGO)`
    /// for a directory, and the same for a file except under `showexec`,
    /// where a non-executable 8.3 extension starts at `S_IRUGO|S_IWUGO`.
    ///
    /// This used to be a flat 0666, or 0444 for ATTR_RO, for files and
    /// directories alike: no `umask`, `dmask` or `fmask` reached a mode bit,
    /// because the driver refused every mount option that could carry one.
    fn mode_from_entry(&self, entry: &RawDirEntry) -> u16 {
        let is_dir = entry.is_directory();
        let exec_ext = crate::mount_opts::FatOpts::exec_extension(&entry.name[8..11]);
        self.volume
            .opts
            .make_mode(entry.attr & attr::READ_ONLY != 0, is_dir, exec_ext)
    }

    fn stat_from_entry(&self, entry: &RawDirEntry) -> Stat {
        let sector_size = self.volume.bpb.bytes_per_sec as u64;
        Stat {
            size: entry.file_size as u64,
            blocks: (entry.file_size as u64).div_ceil(sector_size),
            mode: Mode {
                file_type: if entry.is_directory() {
                    FileType::Dir
                } else {
                    FileType::File
                },
                perms: self.mode_from_entry(entry),
            },
            mtime_cycles: narf_time::ns_to_cycles(self.times_from_entry(entry).mtime_ns),
        }
    }

    /// This file's locator if its pages can be retained: that of a regular
    /// file. Directories stay on the conservative map-lifetime-only cache
    /// behaviour, and so does the root, which has no locator to key a
    /// generation on.
    fn cached_file(&self) -> Option<&Arc<EntryLocator>> {
        (self.entry_locator.as_ref())
            .filter(|_| self.state.lock().stat.mode.file_type == FileType::File)
    }

    /// Bump this file's volume generation ahead of a content mutation
    /// (`write`, `truncate`). Bumping *before* the bytes move covers
    /// partial mutations that end in an error; a spurious bump only
    /// costs a retained page its reuse, never correctness.
    fn note_content_mutation(&self) {
        if let Some(locator) = self.cached_file() {
            self.volume.bump_file_generation(locator);
        }
    }

    pub async fn truncate_async(&self, len: u64) -> Result<(), FsError> {
        // The directory entry's size field is u32; a larger len would
        // wrap on disk while the chain kept growing (#3687).
        if len > u64::from(u32::MAX) {
            return Err(FsError::FileTooLarge);
        }
        let (old_size, old_blocks, head_before) = {
            let g = self.state.lock();
            (g.stat.size, g.stat.blocks, g.first_cluster)
        };
        if len == old_size {
            // A previous shrink/grow may have published this size in
            // memory and then failed the directory write; resubmit the
            // entry so a retry (or fsync, below) can repair it (#3687).
            if self.state.lock().metadata_dirty {
                self.volume.writeback_fat().await?;
                self.sync_metadata().await?;
            }
            // As ftruncate(2) and O_TRUNC, which ask for it. LINUX-GAP:
            // truncate(2) of an empty file does not, and is not told apart.
            self.modified();
            return Ok(());
        }
        self.note_content_mutation();
        self.modified();

        if len < old_size {
            // Publish the new EOF and revoke every installed PTE past it
            // before the cluster chain is freed — the ordering ext2's
            // truncate uses. Without the revoke, an already-mapped page
            // keeps serving a cluster that is about to be freed and
            // reused instead of faulting SIGBUS.
            {
                let mut g = self.state.lock();
                g.stat.size = len;
                g.stat.blocks = len.div_ceil(self.volume.bpb.bytes_per_sec as u64);
            }
            if let Err(error) = narf_filesystem::unmap_mapping_range(self, len) {
                let mut g = self.state.lock();
                g.stat.size = old_size;
                g.stat.blocks = old_blocks;
                return Err(error);
            }
        }

        if len < old_size {
            // Power-off ordering (#3687): the shrunken entry must be
            // durable before any cluster it used to reference is freed.
            // Freeing first leaves, after a crash, an entry with the old
            // size/head pointing into freed (then reallocatable)
            // clusters. Publish size (and head=0 for truncate-to-0),
            // submit the entry, and flush the device cache as the
            // barrier; only then cut/free the chain. The final
            // writeback+sync_metadata below re-stamps the same entry.
            let old_head = self.state.lock().first_cluster;
            if len == 0 {
                self.state.lock().first_cluster = 0;
            }
            if let Err(error) = self.sync_metadata().await {
                self.state.lock().first_cluster = old_head;
                return Err(error);
            }
            self.volume.commit().await?;
            if len == 0 {
                // free_clusters_past reads the head from state; restore
                // it for the free, which clears it again.
                self.state.lock().first_cluster = old_head;
            }
            self.free_clusters_past(len).await?;
        }

        if len > old_size {
            // Grow (#692): publishing the larger size alone leaves
            // the chain shorter than i_size, and `read`'s cluster
            // walk then falls off the end of the chain with EIO
            // inside the grown range. Linux FAT extends the chain on
            // grow and the new range reads as zeros, so extend the
            // chain to cover `len` and zero [old_size, len) —
            // including the tail of the boundary cluster past the old
            // EOF and any cluster recycled from a just-freed range,
            // whose on-disk bytes are the pre-shrink contents. A
            // failure mid-extension leaves the size unpublished and
            // frees what the extension linked past it, as Linux's
            // `fat_cont_expand` does through `fat_write_failed`.
            if let Err(error) = self.extend_chain_and_zero(old_size, len).await {
                self.write_failed(old_size, head_before).await;
                return Err(error);
            }
        }

        {
            let mut g = self.state.lock();
            g.stat.size = len;
            g.stat.blocks = len.div_ceil(self.volume.bpb.bytes_per_sec as u64);
        }
        // The changed FAT goes out before the entry that describes it.
        self.volume.writeback_fat().await?;
        self.sync_metadata().await?;
        Ok(())
    }

    /// Free every cluster of this file past its first `len` bytes, ending
    /// the chain at the cluster holding byte `len - 1`; `len == 0` frees
    /// the whole chain and clears the head. Linux `fat_truncate_blocks` →
    /// `fat_free`. The caller publishes the size and the entry.
    async fn free_clusters_past(&self, len: u64) -> Result<(), FsError> {
        let mut cluster = self.state.lock().first_cluster;
        if cluster < 2 {
            return Ok(());
        }
        let bytes_per_cluster =
            self.volume.bpb.bytes_per_sec as u64 * self.volume.bpb.sec_per_clus as u64;
        let last_cluster_index = if len == 0 {
            0
        } else {
            (len - 1) / bytes_per_cluster
        };

        let mut clusters_walked = 0;
        let max_clusters = self.volume.total_data_clusters() + 2;
        for _ in 0..last_cluster_index {
            match self.volume.next_cluster(cluster).await? {
                super::fat::FatEntry::Next(next) => cluster = next,
                _ => break,
            }
            clusters_walked += 1;
            if clusters_walked > max_clusters {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
        }

        let first_to_free = if len == 0 {
            let mut g = self.state.lock();
            let f = g.first_cluster;
            g.first_cluster = 0;
            f
        } else {
            match self.volume.next_cluster(cluster).await? {
                super::fat::FatEntry::Next(next) => {
                    let eoc = match self.volume.version {
                        super::FatVersion::Fat12 => 0x0FFF,
                        super::FatVersion::Fat16 => 0xFFFF,
                        super::FatVersion::Fat32 => 0x0FFF_FFFF,
                    };
                    self.volume.update_fat_entry(cluster, eoc).await?;
                    next
                }
                _ => 0,
            }
        };

        // `fat_free_clusters`: frees the rest of the chain in the cached
        // FAT and returns the clusters to the free count.
        if first_to_free >= 2 {
            self.volume.free_chain(first_to_free).await?;
        }
        Ok(())
    }

    /// Linux `fat_write_failed`: a write or grow that failed partway may
    /// have linked clusters past `keep`, the size that stands after it.
    /// For an empty file that includes the head, which the entry is only
    /// stamped with once the operation succeeds. Free them so they do not
    /// leak. Best effort, as in Linux: the caller reports its own error or
    /// short count. If `head_before`, the head before the operation, was
    /// already on disk and is now gone, the entry is written before the
    /// freed FAT entries can be. This relies on the single writer per file
    /// that the spec (§4 Concurrency) states: a concurrent writer could
    /// be extending the same chain past `keep`.
    async fn write_failed(&self, keep: u64, head_before: u32) {
        *self.position.lock() = None;
        if self.free_clusters_past(keep).await.is_err() {
            return;
        }
        let head_cleared = self.state.lock().first_cluster == 0;
        if head_before >= 2 && head_cleared {
            let _ = self.sync_metadata().await;
        }
    }

    /// The allocation and data transfer of `write`: the head of an empty
    /// file, the chain through `offset`, then the data, extending the
    /// chain as it goes. `written` counts the bytes that reached the
    /// device, so a caller can still report them when a later step fails
    /// (`generic_perform_write` returns the bytes copied before an
    /// error). Returns the position of the cluster holding the last byte
    /// written.
    async fn write_clusters(
        &self,
        offset: u64,
        buf: &[u8],
        written: &mut usize,
    ) -> Result<ChainPosition, FsError> {
        let mut remaining = buf.len();
        let lbs = self.volume.bpb.bytes_per_sec as usize;
        let bytes_per_cluster = lbs * self.volume.bpb.sec_per_clus as usize;

        let mut cluster = {
            let g = self.state.lock();
            g.first_cluster
        };
        if cluster == 0 && remaining > 0 {
            // The entry is stamped with the head once the write is done
            // (the size grows from 0, so the final `sync_metadata`
            // always runs), after the FAT that marks it in use. A write
            // that fails first frees it again (`write_failed`).
            let new_clus = self.volume.allocate_cluster().await?;
            {
                let mut g = self.state.lock();
                g.first_cluster = new_clus;
            }
            cluster = new_clus;
        }

        let cluster_index = offset / bytes_per_cluster as u64;
        let mut cluster_offset = (offset % bytes_per_cluster as u64) as usize;
        let mut pos = self.seek_cluster(cluster, cluster_index, true).await?;
        let max_io = self.volume.max_io_bytes().await;

        let mut sector = vec![0u8; lbs];
        while remaining > 0 {
            // The head and the links of the chain come from the disk.
            if !self.volume.valid_entry(pos.cluster) {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            let lba = self.volume.first_sector_of_cluster(pos.cluster) as u64
                + (cluster_offset / lbs) as u64;
            let sector_offset = cluster_offset % lbs;
            let n = if sector_offset == 0 && remaining >= lbs {
                // Whole sectors over the physically contiguous clusters
                // from here, extending the chain as `fat_get_block`
                // does; a fresh cluster is usually `prev_free + 1`,
                // so an append stays one run.
                let whole = remaining / lbs * lbs;
                let mut span = bytes_per_cluster - cluster_offset;
                let mut tail = pos.cluster;
                while span < whole.min(max_io) {
                    let next = match self.volume.next_cluster(tail).await? {
                        super::fat::FatEntry::Next(next) => next,
                        super::fat::FatEntry::EndOfChain => self.append_cluster(tail).await?,
                        _ => break,
                    };
                    if next != tail + 1 || !self.volume.valid_entry(next) {
                        break;
                    }
                    tail = next;
                    span += bytes_per_cluster;
                }
                let data = &buf[*written..*written + whole.min(span)];
                self.volume.write_file_sectors(lba, data).await?
            } else {
                // Serialize partial-sector read/modify/write with the
                // other metadata and data patches on this volume.
                let _rmw = self.volume.rmw.lock().await;
                let n = remaining.min(lbs - sector_offset);
                self.volume.read_sector(lba, &mut sector).await?;
                sector[sector_offset..sector_offset + n]
                    .copy_from_slice(&buf[*written..*written + n]);
                self.volume.write_sector(lba, &sector).await?;
                n
            };
            *written += n;
            remaining -= n;
            cluster_offset += n;
            // Step onto the cluster holding the last byte written; every
            // cluster crossed was found contiguous above.
            while cluster_offset > bytes_per_cluster {
                pos.advance(pos.cluster + 1);
                cluster_offset -= bytes_per_cluster;
            }
            if remaining > 0 && cluster_offset == bytes_per_cluster {
                match self.volume.next_cluster(pos.cluster).await? {
                    super::fat::FatEntry::Next(next) => {
                        pos.advance(next);
                        cluster_offset = 0;
                    }
                    super::fat::FatEntry::EndOfChain => {
                        let next = self.append_cluster(pos.cluster).await?;
                        pos.advance(next);
                        cluster_offset = 0;
                    }
                    _ => break,
                }
            }
        }
        Ok(pos)
    }

    /// Extend this file's cluster chain so it covers `len` bytes,
    /// zeroing every byte in `[old_size, len)`. Allocation mirrors
    /// `write`'s walk: follow `Next`, and on `EndOfChain` allocate a
    /// fresh cluster and link it in. Used only by the grow branch of
    /// `truncate_async`; `old_size` is the size before the grow and
    /// the caller publishes the new size only after this succeeds.
    async fn extend_chain_and_zero(&self, old_size: u64, len: u64) -> Result<(), FsError> {
        let lbs = self.volume.bpb.bytes_per_sec as u64;
        let bytes_per_cluster = lbs * self.volume.bpb.sec_per_clus as u64;
        let io_err = || FsError::Io(narf_block::BlockError::IOError);

        let mut cluster = {
            let g = self.state.lock();
            g.first_cluster
        };
        if cluster == 0 {
            // Empty file: allocate the head cluster, as `write` does.
            let new_clus = self.volume.allocate_cluster().await?;
            {
                let mut g = self.state.lock();
                g.first_cluster = new_clus;
            }
            cluster = new_clus;
        }

        // Walk to the cluster holding the first grown byte. A chain
        // left shorter than `old_size` by an earlier desync (or by
        // the pre-#692 grow path on an existing image) is extended
        // on the way, exactly as `write` extends it.
        let start_index = old_size / bytes_per_cluster;
        let max_clusters = self.volume.total_data_clusters() + 2;
        let mut walked = 0;
        for _ in 0..start_index {
            match self.volume.next_cluster(cluster).await? {
                super::fat::FatEntry::Next(next) => cluster = next,
                super::fat::FatEntry::EndOfChain => {
                    let next = self.volume.allocate_cluster().await?;
                    self.volume.update_fat_entry(cluster, next).await?;
                    cluster = next;
                }
                _ => return Err(io_err()),
            }
            walked += 1;
            if walked > max_clusters {
                return Err(io_err());
            }
        }

        // Zero [old_size, len). Partial sectors at the range edges are
        // read-modify-written so live bytes before `old_size` in the
        // first sector survive; the whole sectors of a cluster inside the
        // range are written from the zero buffer in one request.
        let zeros = vec![0u8; bytes_per_cluster as usize];
        let mut sector = vec![0u8; lbs as usize];
        let mut pos = old_size;
        let mut cluster_offset = old_size % bytes_per_cluster;
        while pos < len {
            // The head and the links of the chain come from the disk.
            if !self.volume.valid_entry(cluster) {
                return Err(io_err());
            }
            let lba_start = self.volume.first_sector_of_cluster(cluster) as u64;
            let mut sector_in_cluster = (cluster_offset / lbs) as u32;
            let mut sector_offset = (cluster_offset % lbs) as usize;
            while sector_in_cluster < self.volume.bpb.sec_per_clus as u32 && pos < len {
                let lba = lba_start + sector_in_cluster as u64;
                let mut n = core::cmp::min(len - pos, lbs - sector_offset as u64) as usize;
                if n == lbs as usize {
                    let sectors = (u64::from(self.volume.bpb.sec_per_clus)
                        - u64::from(sector_in_cluster))
                    .min((len - pos) / lbs) as usize;
                    n = self
                        .volume
                        .write_file_sectors(lba, &zeros[..sectors * lbs as usize])
                        .await?;
                } else {
                    // Partial edge sector of the zeroed range —
                    // read-modify-write, serialised by the RMW
                    // mutex (#1996) like `write`'s partial branch:
                    // a data write racing this zero-fill on the
                    // same sector would otherwise clobber the
                    // zeroed slice (or vice versa).
                    let _rmw = self.volume.rmw.lock().await;
                    self.volume.read_sector(lba, &mut sector).await?;
                    sector[sector_offset..sector_offset + n].fill(0);
                    self.volume.write_sector(lba, &sector).await?;
                }
                pos += n as u64;
                sector_in_cluster += n.div_ceil(lbs as usize) as u32;
                sector_offset = 0;
            }
            if pos < len {
                match self.volume.next_cluster(cluster).await? {
                    super::fat::FatEntry::Next(next) => {
                        cluster = next;
                    }
                    super::fat::FatEntry::EndOfChain => {
                        let next = self.volume.allocate_cluster().await?;
                        self.volume.update_fat_entry(cluster, next).await?;
                        cluster = next;
                    }
                    _ => return Err(io_err()),
                }
                cluster_offset = 0;
            }
        }
        Ok(())
    }

    fn generate_lfn_entries(&self, name: &str, sfn_checksum: u8) -> Vec<LfnEntry> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let n_entries = utf16.len().div_ceil(13);
        let mut entries = Vec::with_capacity(n_entries);

        for i in 0..n_entries {
            let ord = (i + 1) as u8;
            let mut lfn = LfnEntry {
                ord: if i == n_entries - 1 {
                    ord | LFN_ENTRY_LAST_MASK
                } else {
                    ord
                },
                name1: [0xFFFF; 5],
                attr: attr::LONG_NAME,
                type_res: 0,
                chksum: sfn_checksum,
                name2: [0xFFFF; 6],
                fst_clus_lo: 0,
                name3: [0xFFFF; 2],
            };

            let mut current = i * 13;
            for j in 0..5 {
                if current < utf16.len() {
                    lfn.name1[j] = utf16[current];
                    current += 1;
                } else if current == utf16.len() {
                    lfn.name1[j] = 0;
                    current += 1;
                }
            }
            for j in 0..6 {
                if current < utf16.len() {
                    lfn.name2[j] = utf16[current];
                    current += 1;
                } else if current == utf16.len() {
                    lfn.name2[j] = 0;
                    current += 1;
                }
            }
            for j in 0..2 {
                if current < utf16.len() {
                    lfn.name3[j] = utf16[current];
                    current += 1;
                } else if current == utf16.len() {
                    lfn.name3[j] = 0;
                    current += 1;
                }
            }
            entries.push(lfn);
        }
        entries.reverse();
        entries
    }

    fn generate_sfn(&self, name: &str) -> [u8; SFN_LEN] {
        let mut sfn = [b' '; SFN_LEN];
        let mut parts = name.splitn(2, '.');
        let base = parts.next().unwrap_or("");
        let ext = parts.next().unwrap_or("");

        let is_valid_sfn_char =
            |c: u8| -> bool { c.is_ascii_alphanumeric() || b"$%'-_@~`!()^{}#&".contains(&c) };

        let mut base_idx = 0;
        for &b in base.as_bytes() {
            if base_idx >= 8 {
                break;
            }
            if is_valid_sfn_char(b) {
                sfn[base_idx] = b.to_ascii_uppercase();
                base_idx += 1;
            }
        }
        let mut ext_idx = 0;
        for &b in ext.as_bytes() {
            if ext_idx >= 3 {
                break;
            }
            if is_valid_sfn_char(b) {
                sfn[8 + ext_idx] = b.to_ascii_uppercase();
                ext_idx += 1;
            }
        }
        sfn
    }

    fn needs_lfn(&self, name: &str) -> bool {
        let mut parts = name.splitn(2, '.');
        let base = parts.next().unwrap_or("");
        let ext = parts.next().unwrap_or("");

        if base.len() > 8 || ext.len() > 3 {
            return true;
        }
        let is_sfn_char = |c: char| -> bool {
            c.is_ascii_uppercase() || c.is_ascii_digit() || "$%'-_@~`!()^{}#&".contains(c)
        };
        for c in base.chars() {
            if !is_sfn_char(c) {
                return true;
            }
        }
        for c in ext.chars() {
            if !is_sfn_char(c) {
                return true;
            }
        }
        false
    }

    /// `fat_write_inode`: the size, the first cluster and the times go into the
    /// directory entry. A file without one has nowhere to put them.
    pub async fn sync_metadata(&self) -> Result<(), FsError> {
        let Some(locator) = &self.entry_locator else {
            return Ok(());
        };
        if locator.get().is_none() {
            return Ok(());
        }
        self.state.lock().metadata_dirty = true;
        self.volume
            .update_entry(locator, |entry| {
                let g = self.state.lock();
                entry.file_size = g.stat.size as u32;
                entry.fst_clus_lo = (g.first_cluster & 0xFFFF) as u16;
                entry.fst_clus_hi = (g.first_cluster >> 16) as u16;
            })
            .await?;
        self.state.lock().metadata_dirty = false;
        Ok(())
    }

    /// The times, which every node of the file shares. Those of the root,
    /// which has no entry, are always 0 (`fat_truncate_time`).
    fn times(&self) -> FatTimes {
        self.entry_locator
            .as_ref()
            .map_or_else(FatTimes::default, |locator| locator.times())
    }

    fn set_times_of(&self, atime: Option<WallNs>, mtime: Option<WallNs>) {
        if let Some(locator) = &self.entry_locator {
            self.volume.set_times(locator, atime, mtime);
        }
    }

    /// The contents changed now: `file_update_time`, or for a directory that
    /// got an entry `vfat_add_entry`. ctime is the same field.
    fn modified(&self) {
        self.set_times_of(None, Some(now_ns()));
    }

    /// The directory lost an entry (`fat_remove_entries`).
    fn entry_removed(&self) {
        let now = now_ns();
        self.set_times_of(Some(now), Some(now));
    }

    /// Write a contiguous run of directory slot entries starting at
    /// `(lba, offset)`. The runs come from `create` / `mkdir` which
    /// build them as `DirSlotWrite::{Lfn, Sfn}`.
    async fn write_dir_slots(
        &self,
        lba: u64,
        offset: usize,
        entries: &[DirSlotWrite],
    ) -> Result<(), FsError> {
        // Read-modify-write of directory sectors (#1996): each
        // sector is read, patched with one or more 32-byte slots,
        // and written back, so the whole run is serialised by the
        // RMW mutex — a concurrent slot write or metadata sync on
        // the same sector would otherwise clobber the slots this
        // run just patched.
        let _rmw = self.volume.rmw.lock().await;
        self.write_dir_slots_locked(lba, offset, entries).await
    }

    /// [`Self::write_dir_slots`] for a caller that holds `rmw`.
    async fn write_dir_slots_locked(
        &self,
        lba: u64,
        offset: usize,
        entries: &[DirSlotWrite],
    ) -> Result<(), FsError> {
        let lbs = self.volume.bpb.bytes_per_sec as usize;
        let mut current_lba = lba;
        let mut current_offset = offset;
        let mut sector: Option<Vec<u8>> = None;
        let mut sector_lba: u64 = 0;

        for slot in entries {
            if current_offset >= lbs {
                if let Some(buf) = sector.take() {
                    self.volume.write_sector(sector_lba, &buf).await?;
                }
                current_lba += 1;
                current_offset = 0;
            }
            if sector.is_none() {
                let mut buf = vec![0u8; lbs];
                self.volume.read_sector(current_lba, &mut buf).await?;
                sector = Some(buf);
                sector_lba = current_lba;
            }
            let buf = sector.as_mut().unwrap();
            match slot {
                DirSlotWrite::Sfn(e) => write_dir_entry(buf, current_offset, e),
                DirSlotWrite::Lfn(e) => write_lfn_entry(buf, current_offset, e),
            }
            current_offset += DIR_ENTRY_SIZE;
        }
        if let Some(buf) = sector.take() {
            self.volume.write_sector(sector_lba, &buf).await?;
        }
        Ok(())
    }

    /// Locate `n` consecutive free directory slots in this dir. If
    /// the chain is full and we're on a non-fixed-root dir, allocate
    /// + zero a new cluster and link it in.
    async fn find_free_slots(&self, n: u32) -> Result<(u64, usize), FsError> {
        let mut scanner = DirectoryScanner::new(self.volume.clone(), {
            let g = self.state.lock();
            g.first_cluster
        });
        let lbs = self.volume.bpb.bytes_per_sec as usize;
        let entries_per_sector = (lbs / DIR_ENTRY_SIZE) as u32;

        let mut contiguous_found: u32 = 0;
        let mut first_lba: u64 = 0;
        let mut first_offset: usize = 0;

        while let Some(lba) = scanner.current_lba() {
            scanner.ensure_sector_loaded(lba).await?;

            while scanner.entry_in_sector < entries_per_sector {
                let offset = scanner.entry_in_sector as usize * DIR_ENTRY_SIZE;
                let entry = read_dir_entry(&scanner.sector.as_ref().unwrap().1, offset);

                if entry.is_free() || entry.is_end() {
                    if contiguous_found == 0 {
                        first_lba = lba;
                        first_offset = offset;
                    }
                    contiguous_found += 1;
                    if contiguous_found >= n {
                        return Ok((first_lba, first_offset));
                    }
                } else {
                    contiguous_found = 0;
                }
                scanner.entry_in_sector += 1;
            }

            scanner.entry_in_sector = 0;
            scanner.sector_in_cluster += 1;
            if let Some(cluster) = scanner.current_cluster {
                if cluster != 0 && scanner.sector_in_cluster >= self.volume.bpb.sec_per_clus as u32
                {
                    scanner.sector_in_cluster = 0;
                    match self.volume.next_cluster(cluster).await? {
                        super::fat::FatEntry::Next(next) => {
                            scanner.cluster_hops += 1;
                            if scanner.cluster_hops > self.volume.total_data_clusters() + 2 {
                                return Err(FsError::Io(narf_block::BlockError::IOError));
                            }
                            scanner.current_cluster = Some(next);
                        }
                        super::fat::FatEntry::EndOfChain => {
                            // Extend the directory by one cluster, zeroed
                            // before it is linked in (`fat_add_new_entries`:
                            // `fat_zeroed_cluster`, then `fat_chain_add`).
                            let next = self.volume.allocate_cluster().await?;
                            let start_lba = self.volume.first_sector_of_cluster(next) as u64;
                            let zero = vec![0u8; lbs * usize::from(self.volume.bpb.sec_per_clus)];
                            self.write_cluster_bytes(start_lba, &zero).await?;
                            self.volume.update_fat_entry(cluster, next).await?;
                            self.volume.writeback_fat().await?;
                            scanner.current_cluster = Some(next);
                        }
                        _ => scanner.current_cluster = None,
                    }
                }
            }
            scanner.sector = None;
        }
        Err(FsError::NoSpace)
    }

    /// Build the SFN + (optional) LFN slot run for a new entry.
    fn build_slot_run(&self, name: &str, sfn_template: RawDirEntry) -> Vec<DirSlotWrite> {
        let sfn = self.generate_sfn(name);
        let mut sfn_entry = sfn_template;
        sfn_entry.name = sfn;

        let mut slots: Vec<DirSlotWrite> = Vec::new();
        if self.needs_lfn(name) {
            let chksum = calculate_checksum(&sfn);
            for lfn in self.generate_lfn_entries(name, chksum) {
                slots.push(DirSlotWrite::Lfn(lfn));
            }
        }
        slots.push(DirSlotWrite::Sfn(sfn_entry));
        slots
    }

    /// Tombstone a directory slot at `(lba, offset)` by writing
    /// 0xE5 to its first byte. Callers that built an LFN run before
    /// the SFN need to walk back and tombstone every preceding LFN
    /// slot — this helper handles a single slot.
    async fn tombstone_slot(&self, lba: u64, offset: usize) -> Result<(), FsError> {
        // Single-byte read-modify-write of a directory sector
        // (#1996): serialised by the RMW mutex like
        // `sync_metadata`, so a tombstone racing a metadata sync
        // or a slot write on the same sector cannot clobber it.
        let _rmw = self.volume.rmw.lock().await;
        self.tombstone_slot_locked(lba, offset).await.map(drop)
    }

    /// [`Self::tombstone_slot`] for a caller that holds `rmw`. Returns what was
    /// in the slot.
    async fn tombstone_slot_locked(&self, lba: u64, offset: usize) -> Result<RawDirEntry, FsError> {
        let lbs = self.volume.bpb.bytes_per_sec as usize;
        let mut sector = vec![0u8; lbs];
        self.volume.read_sector(lba, &mut sector).await?;
        let last = read_dir_entry(&sector, offset);
        sector[offset] = 0xE5;
        self.volume.write_sector(lba, &sector).await?;
        Ok(last)
    }

    /// Tombstone a whole entry: SFN first (a crash then leaves
    /// orphan LFNs, never a live nameless SFN), then its LFN run
    /// (#3687). Previously only the SFN was marked, leaking the LFN
    /// slots forever and risking a wrong-name resurrection when a
    /// later SFN with a matching checksum landed after the orphans.
    ///
    /// The file is gone from the slot before another can get it: its locator is
    /// detached with the SFN, with the times of its removal at `removed`, and
    /// its generation is over.
    ///
    /// Returns the file, for [`Self::let_go`].
    async fn remove_entry(
        &self,
        lba: u64,
        offset: usize,
        lfn_run: &[(u64, usize)],
        removed: Option<WallNs>,
    ) -> Result<Arc<EntryLocator>, FsError> {
        let file = {
            let _rmw = self.volume.rmw.lock().await;
            let last = self.tombstone_slot_locked(lba, offset).await?;
            // The slot's next tenant must not find the pages of this file.
            self.volume.bump_cache_generation(lba, offset);
            // A still-open node must never stamp metadata into this slot's
            // next tenant (#697).
            let first_cluster = last.first_cluster(self.volume.version);
            let file = self.volume.detach_entry_locator(
                (lba, offset),
                FatNodeState {
                    first_cluster,
                    stat: self.stat_from_entry(&last),
                    metadata_dirty: false,
                },
                self.times_from_entry(&last),
                removed,
            );
            if last.is_directory() {
                // `shrink_dcache_parent`: what was looked up in the directory
                // holds a node of it.
                let dir = Self {
                    volume: self.volume.clone(),
                    dcache_cluster: first_cluster,
                    state: file.file(),
                    entry_locator: Some(Arc::clone(&file)),
                    position: IrqSafeSpinLock::new(None),
                };
                drop(narf_filesystem::begin_path_mutation(&dir, &[]));
            }
            file
        };
        self.tombstone_run(lfn_run).await;
        self.entry_removed();
        Ok(file)
    }

    /// Tombstone the long name of an entry that is gone. A slot that cannot be
    /// written stays, and the file is gone all the same (`fat_remove_entries`).
    async fn tombstone_run(&self, lfn_run: &[(u64, usize)]) {
        for &(l, o) in lfn_run.iter().rev() {
            if self.tombstone_slot(l, o).await.is_err() {
                break;
            }
        }
    }

    /// Let go of a file whose entry is gone. Its clusters are free now if
    /// nothing else has it: an open file, or a dentry until its grace period
    /// ends. Names can come and go meanwhile, as in `fat_evict_inode`.
    async fn let_go(&self, file: Option<Arc<EntryLocator>>, names: MutexGuard<'_, ()>) {
        drop(names);
        drop(file);
        self.volume.free_removed().await;
    }

    /// Write `bytes` (whole sectors of one cluster) from `lba` on, as few
    /// requests as the volume's I/O buffer allows.
    async fn write_cluster_bytes(&self, lba: u64, bytes: &[u8]) -> Result<(), FsError> {
        let lbs = self.volume.bpb.bytes_per_sec as usize;
        let mut done = 0;
        while done < bytes.len() {
            done += self
                .volume
                .write_file_sectors(lba + (done / lbs) as u64, &bytes[done..])
                .await?;
        }
        Ok(())
    }
}

impl<B: BlockDevice + 'static> FileOps for FatNode<B> {
    /// `flush` mount option: Linux syncs the file on close
    /// (`fat_file_release` under `sbi->options.flush`) so removable
    /// media can be pulled sooner. The option was accepted and
    /// ignored (#3687); now a close under `flush` runs the same
    /// metadata-resubmit + volume sync as fsync. Without the option
    /// this is the default no-op and `has_flush` keeps close from
    /// polling it.
    fn flush<'a>(&'a self, _lock_owner: u64) -> FsFuture<'a, ()> {
        if !self.volume.opts.flush {
            return Box::pin(async { Ok(()) });
        }
        Box::pin(narf_memory::context::nofs(async move {
            if self.state.lock().metadata_dirty {
                self.sync_metadata().await?;
            }
            self.volume.sync().await
        }))
    }

    fn has_flush(&self) -> bool {
        self.volume.opts.flush
    }

    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        // Resubmit the directory entry before the volume flush: an
        // earlier grow/shrink may have published size/head in memory
        // and failed the entry write, and a bare volume sync would
        // then make the stale entry durable while reporting success
        // (#3687). Detached (unlinked) nodes no-op in sync_metadata.
        Box::pin(narf_memory::context::nofs(async move {
            if self.state.lock().metadata_dirty {
                self.sync_metadata().await?;
            }
            self.volume.sync().await
        }))
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(self.volume.sync_fs()))
    }

    fn ino(&self) -> u64 {
        self.inode_number()
    }

    fn inode_key(&self) -> narf_filesystem::InodeKey {
        self.key()
    }

    /// `fat_fill_inode`: `inode->i_uid = sbi->options.fs_uid; i_gid =
    /// sbi->options.fs_gid`. FAT stores no owner, so the mount's — the
    /// mounting task's unless `uid=`/`gid=` said otherwise. Reporting root
    /// for every file (the trait default) made a `uid=1000` mount of a
    /// removable disk unusable by the user who mounted it.
    fn owners(&self) -> (u32, u32) {
        (self.volume.opts.owners.uid, self.volume.opts.owners.gid)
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

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(narf_memory::context::nofs(async move {
            let (size, cluster) = {
                let g = self.state.lock();
                (g.stat.size, g.first_cluster)
            };
            if offset >= size {
                return Ok(0);
            }
            let mut remaining = core::cmp::min(buf.len() as u64, size - offset) as usize;
            let mut total_read = 0usize;

            let lbs = self.volume.bpb.bytes_per_sec as usize;
            let bytes_per_cluster = lbs * self.volume.bpb.sec_per_clus as usize;
            let cluster_index = offset / bytes_per_cluster as u64;
            let mut cluster_offset = (offset % bytes_per_cluster as u64) as usize;

            let mut pos = self.seek_cluster(cluster, cluster_index, false).await?;
            let max_io = self.volume.max_io_bytes().await;
            while remaining > 0 {
                // The head and the links of the chain come from the disk.
                if !self.volume.valid_entry(pos.cluster) {
                    return Err(FsError::Io(narf_block::BlockError::IOError));
                }
                // The physically contiguous clusters from here, as far as
                // this read and one request reach (`fat_get_mapped_cluster`
                // mapping a run the block layer moves in one bio).
                let mut span = bytes_per_cluster - cluster_offset;
                let mut tail = pos.cluster;
                while span < remaining.min(max_io) {
                    match self.volume.next_cluster(tail).await? {
                        super::fat::FatEntry::Next(next)
                            if next == tail + 1 && self.volume.valid_entry(next) =>
                        {
                            tail = next;
                            span += bytes_per_cluster;
                        }
                        _ => break,
                    }
                }
                let lba = self.volume.first_sector_of_cluster(pos.cluster) as u64
                    + (cluster_offset / lbs) as u64;
                let want = remaining.min(span);
                let n = self
                    .volume
                    .read_file_sectors(
                        lba,
                        cluster_offset % lbs,
                        &mut buf[total_read..total_read + want],
                    )
                    .await?;
                total_read += n;
                remaining -= n;
                cluster_offset += n;
                // Step onto the cluster holding the last byte read; every
                // cluster crossed was found contiguous above.
                while cluster_offset > bytes_per_cluster {
                    pos.advance(pos.cluster + 1);
                    cluster_offset -= bytes_per_cluster;
                }
                if remaining > 0 && cluster_offset == bytes_per_cluster {
                    match self.volume.next_cluster(pos.cluster).await? {
                        super::fat::FatEntry::Next(next) => {
                            pos.advance(next);
                            cluster_offset = 0;
                        }
                        _ => break,
                    }
                }
            }
            if total_read > 0 {
                *self.position.lock() = Some(pos);
            }
            Ok(total_read)
        }))
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(narf_memory::context::nofs(async move {
            if offset.saturating_add(buf.len() as u64) > u64::from(u32::MAX) {
                return Err(FsError::FileTooLarge);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            self.note_content_mutation();
            self.modified();
            let head_before = self.state.lock().first_cluster;
            let mut total_written = 0usize;
            let pos = match self.write_clusters(offset, buf, &mut total_written).await {
                Ok(pos) => Some(pos),
                Err(error) => {
                    // `fat_write_failed`: drop what this write linked past
                    // the size that stands, its own landed bytes included.
                    let size = self.state.lock().stat.size;
                    let keep = if total_written == 0 {
                        size
                    } else {
                        size.max(offset + total_written as u64)
                    };
                    self.write_failed(keep, head_before).await;
                    if total_written == 0 {
                        return Err(error);
                    }
                    // `generic_perform_write`: report the bytes that
                    // landed; the caller's next write sees the error.
                    None
                }
            };

            // The FAT this write changed goes out before the entry that
            // points into it.
            self.volume.writeback_fat().await?;
            let new_size_needed = {
                let g = self.state.lock();
                offset + total_written as u64 > g.stat.size
            };
            if new_size_needed {
                {
                    let mut g = self.state.lock();
                    g.stat.size = offset + total_written as u64;
                    g.stat.blocks = g.stat.size.div_ceil(self.volume.bpb.bytes_per_sec as u64);
                }
                self.sync_metadata().await?;
            }
            if let Some(pos) = pos.filter(|_| total_written > 0) {
                *self.position.lock() = Some(pos);
            }
            Ok(total_written)
        }))
    }

    fn stat(&self) -> Stat {
        let stat = self.state.lock().stat;
        Stat {
            mtime_cycles: narf_time::ns_to_cycles(self.times().mtime_ns),
            ..stat
        }
    }

    // `fat_update_time`. A directory keeps its access time (`SB_NODIRATIME`).
    // The access date has a day, so a file that was read today is not written
    // again.
    fn atime_needs_update(&self, relatime: bool) -> bool {
        let times = self.times();
        let (atime, mtime) = (times.atime_ns.into(), times.mtime_ns.into());
        let now = now_ns();
        narf_filesystem::atime::needs_update(relatime, atime, mtime, mtime, now)
            && FatTimes::atime_of(now, self.volume.tz_offset_secs) != times.atime_ns
    }

    fn update_atime(&self) {
        self.set_times_of(Some(now_ns()), None);
    }

    /// `fat_setattr` with times.
    fn set_times(&self, atime_ns: Option<WallNs>, mtime_ns: Option<WallNs>) -> Result<(), FsError> {
        self.set_times_of(atime_ns, mtime_ns);
        Ok(())
    }

    fn allow_utime(&self) -> u16 {
        self.volume.opts.allow_utime()
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            self.truncate_async(len).await
        }))
    }

    /// Generic-fallback mmap opt-in: this file's bytes change only
    /// through `write` and `truncate`, and each of those bumps the
    /// volume generation keyed by this file's directory-entry
    /// position — see `FatVolume::cache_generations`. A node for the
    /// same file minted by a later lookup therefore reports the same
    /// generation, and a mutation through any one open invalidates
    /// pages retained through any other. `unlink` gives the file that
    /// is still open a generation of its own.
    fn mmap_cache_generation(&self) -> Option<u64> {
        self.cached_file()
            .map(|locator| self.volume.file_generation(locator))
    }

    /// The shared-page cache key for this file: its locator, which
    /// every open shares and which stays the file's through a rename
    /// or its removal, so retained pages are keyed by the file and
    /// not by whichever node object an open happened to mint, nor by
    /// a slot that another file can get. The root has none; it keeps
    /// the default per-object identity, which is safe because it
    /// reports no cache generation and never enters the retained set.
    fn mmap_backing_identity(&self) -> usize {
        match &self.entry_locator {
            Some(locator) => Arc::as_ptr(locator) as usize,
            None => self as *const Self as *const () as usize,
        }
    }
}

impl<B: BlockDevice + 'static> DirOps for FatNode<B> {
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(self.volume.sync()))
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(self.volume.sync_fs()))
    }

    fn ino(&self) -> u64 {
        self.inode_number()
    }

    fn inode_key(&self) -> narf_filesystem::InodeKey {
        self.key()
    }

    /// The directory's own `fat_make_mode(..., S_IRWXUGO)` — `dmask`, not
    /// the VFS's fixed 0755.
    fn dir_mode(&self) -> u16 {
        self.state.lock().stat.mode.perms
    }

    /// As [`FileOps::owners`]: the mount's ids.
    fn dir_owners(&self) -> (u32, u32) {
        (self.volume.opts.owners.uid, self.volume.opts.owners.gid)
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// The directory entry's write date/time, exactly (2 s resolution);
    /// the root has no entry and is the epoch, as on Linux.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.times().mtime_ns.into()
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        FileOps::set_times_async(self, atime_ns, mtime_ns)
    }

    fn dir_allow_utime(&self) -> u16 {
        self.volume.opts.allow_utime()
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.volume) as *const () as usize,
            0,
            u64::from(self.dcache_cluster),
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn dcache_case_insensitive(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        // FAT lookups are inherently async (sector reads). The
        // sync API is unsupported here — the VFS prefers
        // `lookup_async` automatically.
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
        Box::pin(narf_memory::context::nofs(async move {
            let _names = self.volume.names.lock().await;
            self.live_dir()?;
            let mut scanner = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            while let Some((found, entry, lba, offset)) = scanner.next().await? {
                if found.eq_ignore_ascii_case(name) {
                    let stat = self.stat_from_entry(&entry);
                    return Ok(TcbArc::new(FatNode::new(
                        self.volume.clone(),
                        entry.first_cluster(self.volume.version),
                        stat,
                        self.times_from_entry(&entry),
                        Some((lba, offset)),
                    )) as TcbArc<dyn FileOps>);
                }
            }
            Err(FsError::NotFound)
        }))
    }

    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(narf_memory::context::nofs(async move {
            let _names = self.volume.names.lock().await;
            self.live_dir()?;
            let mut scanner = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            while let Some((found, entry, lba, offset)) = scanner.next().await? {
                if found.eq_ignore_ascii_case(name) && entry.is_directory() {
                    let stat = self.stat_from_entry(&entry);
                    return Ok(TcbArc::new(FatNode::new(
                        self.volume.clone(),
                        entry.first_cluster(self.volume.version),
                        stat,
                        self.times_from_entry(&entry),
                        Some((lba, offset)),
                    )) as TcbArc<dyn DirOps>);
                }
            }
            Err(FsError::NotFound)
        }))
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
        Box::pin(narf_memory::context::nofs(async move {
            self.live_dir()?;
            let mut scanner = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            let mut out = Vec::new();
            let mut count = 0;
            while let Some((name, entry, _, _)) = scanner.next().await? {
                if count >= cursor {
                    let ft = if entry.is_directory() {
                        FileType::Dir
                    } else {
                        FileType::File
                    };
                    out.push((name, ft));
                    if out.len() >= max {
                        break;
                    }
                }
                count += 1;
            }
            Ok(out)
        }))
    }

    /// `fat_readdir`: an entry's position is the byte offset of its first
    /// slot in the directory and its `next` the offset just past its short
    /// entry (`ctx->pos = cpos`). Unlink only marks the entry's slots
    /// deleted and create fills free slots in place, so no other entry ever
    /// moves and the offsets survive any change between two reads. The
    /// listing starts at byte 0 for `DIR_POS_FIRST` (the root's
    /// `fake_offset`; a subdirectory's on-disk `.` and `..` lead it there);
    /// any later position must be slot-aligned, or the read fails with
    /// ENOENT as Linux's does.
    fn readdir_async<'a>(
        &'a self,
        pos: u64,
        max: usize,
    ) -> FsFuture<'a, Vec<narf_filesystem::ReaddirEntry>> {
        Box::pin(narf_memory::context::nofs(async move {
            self.live_dir()?;
            let start = if pos <= narf_filesystem::DIR_POS_FIRST {
                0
            } else if pos % DIR_ENTRY_SIZE as u64 != 0 {
                return Err(FsError::NotFound);
            } else {
                pos
            };
            if start >= narf_filesystem::DIR_POS_MAX {
                return Ok(Vec::new());
            }
            let mut scanner = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            scanner.seek(start).await?;
            let mut out = Vec::new();
            while out.len() < max {
                let Some((name, entry, _, _)) = scanner.next().await? else {
                    break;
                };
                let file_type = if entry.is_directory() {
                    FileType::Dir
                } else {
                    FileType::File
                };
                out.push(narf_filesystem::ReaddirEntry {
                    name,
                    file_type,
                    next: scanner.pos(),
                });
            }
            Ok(out)
        }))
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let _names = self.volume.names.lock().await;
            self.live_dir()?;
            let now = now_ns();
            let template = RawDirEntry::made_at(attr::ARCHIVE, now, self.volume.tz_offset_secs);
            let made = RawDirEntry {
                name: self.generate_sfn(name),
                ..template
            };
            let slots = self.build_slot_run(name, template);
            let (lba, offset) = self.find_free_slots(slots.len() as u32).await?;
            self.write_dir_slots(lba, offset, &slots).await?;
            self.set_times_of(None, Some(now));

            // The SFN slot is the LAST one written; locate it for
            // the new node's `entry_location`.
            let sfn_index = slots.len() - 1;
            let sfn_byte_offset = offset + sfn_index * DIR_ENTRY_SIZE;
            let lbs = self.volume.bpb.bytes_per_sec as usize;
            let sfn_lba = lba + (sfn_byte_offset / lbs) as u64;
            let sfn_off_in_sector = sfn_byte_offset % lbs;

            // The slot has a new occupant: issue its instance
            // generation before the file can be opened by anyone, so
            // pages a previous tenant of this slot left in the shared
            // page cache can never validate against the new file.
            self.volume
                .bump_cache_generation(sfn_lba, sfn_off_in_sector);

            Ok(TcbArc::new(FatNode::new(
                self.volume.clone(),
                0,
                self.stat_from_entry(&made),
                self.times_from_entry(&template),
                Some((sfn_lba, sfn_off_in_sector)),
            )) as TcbArc<dyn FileOps>)
        }))
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let _names = self.volume.names.lock().await;
            self.live_dir()?;
            let new_clus = self.volume.allocate_cluster().await?;
            let lbs = self.volume.bpb.bytes_per_sec as usize;
            let now = now_ns();
            let template = RawDirEntry {
                fst_clus_hi: (new_clus >> 16) as u16,
                fst_clus_lo: (new_clus & 0xFFFF) as u16,
                ..RawDirEntry::made_at(attr::DIRECTORY, now, self.volume.tz_offset_secs)
            };
            // Initialise "." and ".." in the new directory's first
            // cluster and zero the rest of it, so old tenant bytes don't
            // masquerade as live entries (`fat_alloc_new_dir`), all
            // before the entry naming the directory is written.
            let mut first_cluster = vec![0u8; lbs * usize::from(self.volume.bpb.sec_per_clus)];
            let dot = RawDirEntry {
                name: *b".          ",
                ..template
            };
            let dotdot_clus = {
                let g = self.state.lock();
                g.first_cluster
            };
            let dotdot = RawDirEntry {
                name: *b"..         ",
                fst_clus_hi: (dotdot_clus >> 16) as u16,
                fst_clus_lo: (dotdot_clus & 0xFFFF) as u16,
                ..template
            };
            write_dir_entry(&mut first_cluster, 0, &dot);
            write_dir_entry(&mut first_cluster, DIR_ENTRY_SIZE, &dotdot);

            let start_lba = self.volume.first_sector_of_cluster(new_clus) as u64;
            self.write_cluster_bytes(start_lba, &first_cluster).await?;
            self.volume.writeback_fat().await?;

            let slots = self.build_slot_run(name, template);
            let (lba, offset) = self.find_free_slots(slots.len() as u32).await?;
            self.write_dir_slots(lba, offset, &slots).await?;
            self.set_times_of(None, Some(now));

            let sfn_index = slots.len() - 1;
            let sfn_byte_offset = offset + sfn_index * DIR_ENTRY_SIZE;
            let sfn_lba = lba + (sfn_byte_offset / lbs) as u64;
            let sfn_off_in_sector = sfn_byte_offset % lbs;

            Ok(TcbArc::new(FatNode::new(
                self.volume.clone(),
                new_clus,
                self.stat_from_entry(&template),
                self.times_from_entry(&template),
                Some((sfn_lba, sfn_off_in_sector)),
            )) as TcbArc<dyn DirOps>)
        }))
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let names = self.volume.names.lock().await;
            self.live_dir()?;
            let mut scanner = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            while let Some((found, entry, lba, offset)) = scanner.next().await? {
                if found.eq_ignore_ascii_case(name) {
                    if entry.is_directory() {
                        return Err(FsError::InvalidPath);
                    }
                    let lfn_run = scanner.last_lfn_run().to_vec();
                    let file = self
                        .remove_entry(lba, offset, &lfn_run, Some(now_ns()))
                        .await?;
                    self.let_go(Some(file), names).await;
                    return Ok(());
                }
            }
            Err(FsError::NotFound)
        }))
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let names = self.volume.names.lock().await;
            self.live_dir()?;
            let mut scanner = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            while let Some((found, entry, lba, offset)) = scanner.next().await? {
                if found.eq_ignore_ascii_case(name) {
                    if !entry.is_directory() {
                        return Err(FsError::InvalidPath);
                    }
                    let mut sub = DirectoryScanner::new(
                        self.volume.clone(),
                        entry.first_cluster(self.volume.version),
                    );
                    while let Some((n, _, _, _)) = sub.next().await? {
                        if n != "." && n != ".." {
                            return Err(FsError::Busy);
                        }
                    }
                    let lfn_run = scanner.last_lfn_run().to_vec();
                    let file = self
                        .remove_entry(lba, offset, &lfn_run, Some(now_ns()))
                        .await?;
                    self.let_go(Some(file), names).await;
                    return Ok(());
                }
            }
            Err(FsError::NotFound)
        }))
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name, new_name]);
            let names = self.volume.names.lock().await;
            self.live_dir()?;
            // Locate source.
            let mut scanner = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            let mut src = None;
            while let Some((n, entry, lba, offset)) = scanner.next().await? {
                if n.eq_ignore_ascii_case(old_name) {
                    src = Some((entry, lba, offset, scanner.last_lfn_run().to_vec()));
                    break;
                }
            }
            let (entry, old_lba, old_offset, old_lfn_run) = src.ok_or(FsError::NotFound)?;

            // Locate the destination, if any. Linux rename(2) replaces
            // it: a file replaces a file, a directory replaces an empty
            // directory, and the type mismatches are refused
            // (EISDIR/ENOTDIR, ENOTEMPTY for a non-empty directory).
            // This used to refuse every existing destination with
            // Busy, so `mv` onto an existing FAT file always failed
            // (#3687).
            let mut check = DirectoryScanner::new(self.volume.clone(), {
                let g = self.state.lock();
                g.first_cluster
            });
            let mut dst = None;
            while let Some((n, dst_entry, dst_lba, dst_offset)) = check.next().await? {
                if n.eq_ignore_ascii_case(new_name) {
                    dst = Some((
                        dst_entry,
                        dst_lba,
                        dst_offset,
                        check.last_lfn_run().to_vec(),
                    ));
                    break;
                }
            }
            if let Some((dst_entry, dst_lba, dst_offset, _)) = &dst {
                if *dst_lba == old_lba && *dst_offset == old_offset {
                    // Renaming a name onto itself (possibly a case-only
                    // change, which FAT cannot represent distinctly):
                    // Linux succeeds without touching anything.
                    return Ok(());
                }
                match (entry.is_directory(), dst_entry.is_directory()) {
                    (false, true) => return Err(FsError::IsADirectory),
                    (true, false) => return Err(FsError::InvalidPath),
                    (true, true) => {
                        let mut sub = DirectoryScanner::new(
                            self.volume.clone(),
                            dst_entry.first_cluster(self.volume.version),
                        );
                        while let Some((n, _, _, _)) = sub.next().await? {
                            if n != "." && n != ".." {
                                return Err(FsError::Busy);
                            }
                        }
                    }
                    (false, false) => {}
                }
            }

            // Reserve a new slot run (LFN + SFN if needed) and
            // write it. Renaming preserves the first-cluster / file-
            // size / attribute fields.
            let new_sfn = self.generate_sfn(new_name);
            let mut slots: Vec<DirSlotWrite> = Vec::new();
            if self.needs_lfn(new_name) {
                let chksum = calculate_checksum(&new_sfn);
                for lfn in self.generate_lfn_entries(new_name, chksum) {
                    slots.push(DirSlotWrite::Lfn(lfn));
                }
            }
            let (new_lba, new_offset) = self.find_free_slots(slots.len() as u32 + 1).await?;
            // The SFN slot is the last of the run; its position is
            // the moved file's new generation/identity key.
            let sfn_byte_offset = new_offset + slots.len() * DIR_ENTRY_SIZE;
            let lbs = self.volume.bpb.bytes_per_sec as usize;
            let new_sfn_lba = new_lba + (sfn_byte_offset / lbs) as u64;
            let new_sfn_offset = sfn_byte_offset % lbs;
            {
                let _rmw = self.volume.rmw.lock().await;
                // The entry as it is now: a write may have changed its size or
                // its times since the scan. From here on it cannot, until the
                // file's nodes know the new slot, and nobody can get the old
                // one before that (#697).
                let mut sector = vec![0u8; lbs];
                self.volume.read_sector(old_lba, &mut sector).await?;
                let now = read_dir_entry(&sector, old_offset);
                if now.name != entry.name {
                    return Err(FsError::NotFound);
                }
                slots.push(DirSlotWrite::Sfn(RawDirEntry {
                    name: new_sfn,
                    ..now
                }));
                self.write_dir_slots_locked(new_lba, new_offset, &slots)
                    .await?;
                self.tombstone_slot_locked(old_lba, old_offset).await?;
                // Occupant changes on both slots. The source slot is now
                // vacant: pages the moved file retained under it must not
                // validate against a later tenant, nor against the moved
                // file's still-open nodes (which keep keying by the
                // source slot) once the slot is reused. The destination
                // slot's earlier history must not validate against the
                // moved file. Both bumps are fail-safe in the spurious
                // direction only: they can retire the moved file's own
                // retained pages, never cross-serve another file's.
                self.volume.bump_cache_generation(old_lba, old_offset);
                self.volume
                    .bump_cache_generation(new_sfn_lba, new_sfn_offset);
                self.volume
                    .move_entry_locator((old_lba, old_offset), (new_sfn_lba, new_sfn_offset));
            }
            self.tombstone_run(&old_lfn_run).await;
            // The replaced destination goes only after the new entry
            // is written, so a failure above loses neither name. The
            // brief duplicate-name window is the rename duplicate
            // window FAT already has without a journal (#3687).
            let mut replaced = None;
            if let Some((_, dst_lba, dst_offset, dst_lfn_run)) = dst {
                replaced = Some(
                    self.remove_entry(dst_lba, dst_offset, &dst_lfn_run, None)
                        .await?,
                );
            }
            self.entry_removed();
            self.let_go(replaced, names).await;
            Ok(())
        }))
    }
}
