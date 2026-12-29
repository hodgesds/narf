// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Related Linux sources (v7.1-rc5):
// - fs/fat/file.c (fat_file_fsync: write back, then blkdev_issue_flush)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/file.c
// - fs/fat/inode.c (fat_fill_super, fat_statfs)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/inode.c
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! FAT Volume management.
//!
//! Volume layout, BPB / FAT region math and cluster-to-LBA mapping are
//! derived from the public references below. The FAT entry cache, the
//! allocator, FSInfo accounting and sync follow Linux's `fs/fat` structure
//! (see `fatent.rs` and the header above); no LGPL FatFs source was
//! consulted.
//!
//! References:
//! - Microsoft FAT File System Specification (FATGEN v1.03), §3 (BPB),
//!   §4 (FAT region math), §5 (FSInfo).
//!   <https://download.microsoft.com/download/7/0/3/70320475-7281-420b-8594-531a7bc86e42/fatgen103.pdf>
//! - UEFI Specification v2.10 §13.3 (FAT File System Format).
//!   <https://uefi.org/specs/UEFI/2.10/13_Protocols_Media_Access.html#file-system-format>
//! - OSDev Wiki, "FAT" (algorithmic descriptions only — no code copied).
//!   <https://wiki.osdev.org/FAT>

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_block::{BlockDevice, BlockError, BlockOp, BlockRequest, QosHint};
use narf_capabilities::{Cap, Read, Write};
use narf_driver_runtime::DomainId;
use narf_filesystem::writeback::{BackingDevInfo, InodeWritebackOps, LateInodes, WritebackControl};
use narf_filesystem::{DirOps, FsError, FsFuture, FsInstance, WallNs};
use narf_io::{alloc_staging, register_with_cap, resolve_cap, unregister, DmaBuffer};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use super::bpb::{Bpb, Fat32ExtBpb};
use super::dir::{DirEntry as RawDirEntry, FatTimes};
use super::fat::VolumeState;
use super::fatent::FatState;
use super::fsinfo::FsInfo;
use super::node::{read_dir_entry, write_dir_entry, FatNodeState};
use super::FatVersion;

/// Bytes of the per-volume DMA buffer, the largest single data or FAT
/// request. Physically contiguous clusters are read and written as one
/// request up to this size; the block device splits further at its own
/// transfer limit (NVMe at MDTS). A device that refuses a multi-sector
/// request makes the volume fall back to one sector per request.
///
/// LINUX-GAP: Linux sizes requests from the queue limits
/// (`bio_split_to_limits`); `BlockDevice` carries no limits, so this is a
/// fixed bound matching the default readahead window's 128 KiB.
const FAT_IO_BYTES: usize = 128 * 1024;

/// The largest logical sector (`fat_read_bpb`).
const MAX_SECTOR_BYTES: usize = 4096;

/// Cap → DmaBuffer pair owned by a FatVolume. The cap is minted
/// once at `mount()` via `narf_io::register_with_cap` and is the
/// load-bearing identifier in every `BlockRequest::buffer`. Drop
/// calls `unregister`, which bumps the epoch + frees the registry
/// slot + releases the underlying frame.
#[derive(Debug)]
struct VolumeIo {
    /// Owning cap for the registered DMA scratch buffer. We hold
    /// the `Write`-typed authority so we can mutate the buffer
    /// before submitting writes; reads derive a `Read` cap from
    /// this on the fly (`derive` does NOT bump the epoch and does
    /// NOT allocate a new object-table slot — see
    /// `capabilities::Cap::derive` for the contract).
    cap: Cap<DmaBuffer, Write>,
    /// The volume's logical sector (`sb->s_blocksize`, set by
    /// [`Self::set_sector`]) and usable whole-sector space in the DMA
    /// buffer. Some devices accept only one sector per request; the first
    /// refusal of a larger one lowers this to one sector.
    lbs: usize,
    max_io_bytes: usize,
    /// Device blocks in one sector: a volume's sector can be larger than the
    /// device's block, never smaller. Sector numbers are the volume's
    /// everywhere above the request itself.
    blocks_per_sector: u32,
}

impl VolumeIo {
    fn buffer(&self) -> Option<Arc<DmaBuffer>> {
        resolve_cap(&self.cap)
    }

    /// `sb_set_blocksize`: use sectors of `bytes`, a multiple of the current
    /// size and no more than [`MAX_SECTOR_BYTES`].
    fn set_sector(&mut self, bytes: usize) {
        self.blocks_per_sector *= (bytes / self.lbs) as u32;
        self.lbs = bytes;
        self.max_io_bytes = self.max_io_bytes / bytes * bytes;
    }

    /// The request for `sectors` sectors from sector `lba` on, in the
    /// device's blocks.
    fn request(&self, op: BlockOp, lba: u64, sectors: usize) -> Result<BlockRequest, FsError> {
        let ratio = self.blocks_per_sector;
        let (Some(lba), Some(blocks)) = (
            lba.checked_mul(u64::from(ratio)),
            u32::try_from(sectors)
                .ok()
                .and_then(|sectors| sectors.checked_mul(ratio)),
        ) else {
            return Err(FsError::Io(BlockError::IOError));
        };
        Ok(BlockRequest {
            op,
            lba,
            blocks,
            buffer: self
                .cap
                .derive::<Read>()
                .map_err(|_| FsError::Io(BlockError::PermissionDenied))?,
            qos: QosHint::Latency,
            user_tag: 0,
        })
    }
}

impl Drop for VolumeIo {
    fn drop(&mut self) {
        unregister(self.cap);
    }
}

#[derive(Debug)]
pub struct FatVolume<B: BlockDevice> {
    pub device: Arc<B>,
    pub bpb: Bpb,
    pub fat32_ext: Option<Fat32ExtBpb>,
    pub version: FatVersion,
    /// `sbi->max_cluster - FAT_START_ENT`, fixed at mount.
    data_clusters: u32,
    pub domain: DomainId,
    pub self_weak: TcbWeak<FatVolume<B>>,
    /// Per-volume scratch buffer + cap. Serialised by an async
    /// mutex held across the whole submit + copy window in
    /// `read_sector` / `write_sector` (#1988): the buffer is shared
    /// by every sector op on the volume, so the submit and the copy
    /// must be one critical section — a concurrent op's submit would
    /// otherwise overwrite the bytes this op is about to copy out
    /// (or the bytes it just staged in). `narf_lib::mutex::Mutex`
    /// parks waiters on the scheduler waker instead of disabling
    /// IRQs, so holding it across `.await` is safe; the
    /// `IrqSafeSpinLock` this replaces could only ever be held for
    /// the synchronous copy span, which left the window between
    /// submit and copy unserialised. No higher-level serialiser
    /// covers the window: `FatNode::read` / `write` take the node
    /// state lock only in block scope and release it before any
    /// await (`node.rs`), the VFS dispatches `FileOps::read` /
    /// `write` with no volume lock, and `BlockDevice::submit`
    /// carries no serialisation contract. Callers that only need the
    /// request bound (`max_io_bytes`) take the lock briefly and release
    /// it before any await. Same
    /// shape as squashfs `read_exact_from` and the minix fix
    /// (#1979).
    io: Mutex<VolumeIo>,
    /// Serialises every read-modify-write sequence on a device
    /// sector in this crate (#1996): a partial sector is written
    /// by reading the enclosing sector, patching one slice, and
    /// writing the sector back, and two such sequences for
    /// different offsets in one sector can interleave — both read
    /// the pre-write sector, both patch different offsets, the
    /// second write-back clobbers the first's patch. The
    /// per-sector-op serialisation (#1990) does NOT cover this:
    /// it serialises sector ops but not the read → patch → write
    /// sequence spanning two of them. A separate mutex (rather
    /// than holding `io` across the sequence) because the inner
    /// sector ops take `io` themselves — holding `io` across the
    /// sequence would nest the same mutex and park forever on
    /// itself, and `io` is itself held across the submit + copy
    /// window by the sector ops (#1990), so it cannot serve as the
    /// sequence lock either. Lock order is total,
    /// RMW before `io`: the RMW lock is only ever taken in the
    /// six read-modify-write sites (`FatNode::write`'s
    /// partial-sector branch, `extend_chain_and_zero`'s partial
    /// edge sectors, `sync_metadata`, `tombstone_slot`,
    /// `write_dir_slots`, and the FSInfo update in
    /// `flush_fsinfo`), which then
    /// take `io` inside `read_sector` / `write_sector`; `io` is
    /// never held while acquiring the RMW lock (the `lbs` reads
    /// release it before the RMW lock is taken, and the sector
    /// ops never take the RMW lock), so no cycle can form. The
    /// RMW mutex is async (parks waiters on the scheduler
    /// waker), so holding it across `.await` is safe; it never
    /// disables IRQs. Per-volume, not per-sector: the lock is
    /// taken only in those branches — never on a whole-sector
    /// fast path — and a per-sector map would buy nothing there
    /// for unbounded growth and a second lock-ordering pair.
    /// Read-only paths take no lock: a read racing a write
    /// observes either the pre- or the post-write sector, both
    /// valid linearisable snapshots.
    pub(crate) rmw: Mutex<()>,
    /// Held while names come and go and while one is looked up
    /// (`msdos_sb_info::s_lock`): two that are made at once get slots of their
    /// own, and a slot keeps its file until its node knows the locator. Taken
    /// ahead of `rmw`.
    pub(crate) names: Mutex<()>,
    /// The FAT sector cache and allocator state (`fatent.rs`), Linux's
    /// `lock_fat`. Every FAT entry read or change goes through it, so FAT
    /// entry read-modify-writes are serialised here rather than by `rmw`.
    /// Lock order: `fat` before `io` (a cache miss or write-back does
    /// sector I/O while holding `fat`); `fat` and `rmw` are never held
    /// together.
    pub(crate) fat: Mutex<FatState>,
    /// Invalidates file-position hints when an existing cluster mapping may
    /// change. Advanced under the `fat` mutex when a FAT entry changes
    /// (`FatVolume::ent_put`).
    chain_generation: AtomicU64,
    /// The superblock's `st_dev`, allocated at mount.
    pub dev: u64,
    /// Seconds ADDED to the local time a FAT timestamp holds to get UTC:
    /// Linux `fat_tz_offset` is `-time_offset` minutes with `tz=UTC` /
    /// `time_offset=`, else `sys_tz.tz_minuteswest`. `time_offset=` is
    /// honoured (see `mount_opts`).
    ///
    /// LINUX-GAP: the `sys_tz.tz_minuteswest` half has no NARF equivalent —
    /// `settimeofday` ignores its `timezone*` and the kernel keeps no
    /// timezone — so a mount with neither `tz=` nor `time_offset=` decodes
    /// the fields as UTC, which is what Linux does with `tz_minuteswest = 0`.
    pub tz_offset_secs: i64,
    /// `msdos_sb_info::options`: the ownership and permission model, which
    /// for FAT lives entirely in the mount options.
    pub opts: crate::mount_opts::FatOpts,
    /// Poisoned by a critical I/O error under
    /// `errors=remount-ro` (#3687): later writes are refused
    /// instead of compounding a possibly torn metadata update.
    /// Reads and sync still proceed.
    poisoned: AtomicBool,
    /// Volume state decoded from FAT[1] at mount (#3687):
    /// whether the previous unmount was clean and whether a
    /// hard error was recorded. `None` on FAT12 (no state
    /// bits) or when the first FAT sector could not be read
    /// at mount.
    mount_volume_state: Option<VolumeState>,
    /// The clean-shutdown bit has been cleared since the last
    /// successful sync (#3687 write-back): a writable mount
    /// clears it (`fat_fill_super`), the first write after a
    /// sync clears it again before the write lands, and a
    /// successful sync sets it. A hard poweroff between
    /// therefore leaves the bit clear and a checker knows to
    /// run, as Linux `fat_set_state` arranges.
    pub(crate) state_dirty: AtomicBool,
    /// A critical I/O error was seen on this mount: persisted
    /// into FAT[1]'s hard-error bit at the next state write.
    pub(crate) hard_error: AtomicBool,
    /// Per-file content generations backing
    /// `FileOps::mmap_cache_generation`, keyed by the same value
    /// `FatNode::inode_number` reports (the directory entry's position).
    /// FAT has no inode cache — every lookup mints a fresh node — so the
    /// counter cannot live on the node: two opens of one file are two
    /// objects, and a write through one must invalidate pages retained
    /// through the other. Volume scope keyed by on-disk identity is the
    /// one place all opens share.
    cache_generations: IrqSafeSpinLock<CacheGenerations>,
    /// Live directory-entry locators by entry key (see
    /// [`EntryLocator`]). Weak, so a file that no node references gives
    /// its locator up.
    entry_locators: IrqSafeSpinLock<BTreeMap<u64, Weak<EntryLocator>>>,
    /// Files that lost their entry and may still have clusters.
    removed: Arc<RemovedFiles>,
    /// Held to free the clusters of one, which stays on the list until they
    /// are. Taken ahead of `fat`.
    removed_writer: Mutex<()>,
    /// `st_ino` of the next file that is removed while it is open (see
    /// [`Self::file_ino`]).
    next_removed_ino: AtomicU32,
    /// Files whose times are not written yet, each kept until they are
    /// (`mark_inode_dirty`).
    dirty_times: IrqSafeSpinLock<TcbQueue<Arc<EntryLocator>>>,
    /// Held to take one of them and write it, so that a sync waits for the one
    /// that the flusher has. Taken ahead of `rmw`.
    times_writer: Mutex<()>,
}

/// Boot-global source of generation epochs (#732). A generation is
/// `(epoch << 32) | per-volume tick`; each volume instance draws one
/// epoch at construction and further epochs only if it exhausts the
/// previous one's tick range. Epochs are handed out monotonically and
/// never reused, so two volume instances can never issue the same
/// generation value — the property the page cache's
/// `(identity, generation)` guard needs when the *identity* half (an
/// anchor's address) is recycled after its volume is gone.
static NEXT_GENERATION_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Bits of per-volume tick range under one epoch. A volume would need
/// 2^32 generation assignments to exhaust an epoch; the draw-on-exhaust
/// path in `fresh_tick` covers even that.
const GENERATION_EPOCH_SHIFT: u32 = 32;

fn draw_generation_epoch() -> u64 {
    NEXT_GENERATION_EPOCH.fetch_add(1, Ordering::Relaxed) << GENERATION_EPOCH_SHIFT
}

/// Content-generation counters for one volume. Values are NOT per-key
/// counters: every assignment — the first read of a key, a content
/// mutation, an occupant change (create / rename) — draws a fresh
/// volume-wide tick. A generation therefore names one file *instance*
/// at one mutation epoch: two different files (or two successive
/// tenants of one directory slot) can never hold the same value, so a
/// retained page's recorded generation can only ever match the file
/// instance that published it. That uniqueness is what makes the
/// generation half of the page cache's (identity, generation) guard
/// sound even when an identity anchor's address is recycled.
///
/// The uniqueness is boot-wide, not just per-volume (#732): ticks are
/// issued inside a per-instance epoch drawn from
/// [`NEXT_GENERATION_EPOCH`], so a volume mounted after another was
/// dropped cannot reissue a dead volume's generations — before this,
/// every volume's counter restarted at the same values and a retained
/// page from the dead volume could satisfy a new volume's guard when
/// its anchor address was also recycled.
#[derive(Debug)]
struct CacheGenerations {
    values: BTreeMap<u64, u64>,
    /// Next tick to issue, in `[epoch + 1, epoch_end)`. The low bits
    /// are never 0 at issue: 0 is never a real generation, so a key
    /// with no entry yet cannot alias an issued one.
    next_tick: u64,
    /// End (exclusive) of this instance's current epoch range.
    epoch_end: u64,
}

impl CacheGenerations {
    fn new() -> Self {
        let epoch = draw_generation_epoch();
        Self {
            values: BTreeMap::new(),
            next_tick: epoch + 1,
            epoch_end: epoch + (1 << GENERATION_EPOCH_SHIFT),
        }
    }

    fn fresh_tick(&mut self) -> u64 {
        if self.next_tick == self.epoch_end {
            let epoch = draw_generation_epoch();
            self.next_tick = epoch + 1;
            self.epoch_end = epoch + (1 << GENERATION_EPOCH_SHIFT);
        }
        let tick = self.next_tick;
        self.next_tick += 1;
        tick
    }
}

/// Where one file's directory entry currently lives — the shared,
/// mutable half of a node's identity (#697). A node's metadata sync
/// stamps size / first-cluster into the entry at the position the
/// node was minted with; rename moves the entry to a new slot and
/// tombstones the old one, and the tombstoned slot is the first one
/// `create` reuses, so a pre-rename node left pointing at mint time
/// stamps the renamed file's metadata into the next tenant's entry.
/// Every node of a file therefore resolves its slot through this one
/// locator: `rename` re-keys it to the new slot, `unlink` / `rmdir`
/// detach it (sync then no-ops, as for the root), and slot reuse can
/// never resurrect it — a later tenant mints its own locator because
/// rename / unlink remove the old key from the volume table first.
///
/// It has the file's times as well, which one open node has to see change by
/// another, and by a read that nothing is written for yet. So it has the size
/// and the first cluster: what one node writes, the others read.
///
/// The address of the locator is what tells the file from every other one, for
/// the page cache too (`FileOps::mmap_backing_identity`). Its nodes hold it,
/// so the address is no other file's while one of them exists; a page that
/// outlives them is told apart by its generation.
///
/// The clusters of a file that is removed are free once nothing holds its
/// locator any more (`fat_evict_inode`).
#[derive(Debug)]
pub struct EntryLocator {
    state: IrqSafeSpinLock<LocatorState>,
    file: Arc<IrqSafeSpinLock<FatNodeState>>,
    /// Counted in [`RemovedFiles::open_count`].
    counted: AtomicBool,
    removed: Arc<RemovedFiles>,
}

/// Where a file's directory entry is.
#[derive(Copy, Clone, Debug)]
enum Place {
    At((u64, usize)),
    /// Nowhere: the file is removed. What is known by the position of the entry
    /// otherwise is its own now, as another file can get the slot.
    Removed {
        ino: u64,
        generation: u64,
    },
}

/// The files that lost their entry.
#[derive(Debug)]
struct RemovedFiles {
    /// Those that something still has a node of.
    open: IrqSafeSpinLock<TcbChunks<Weak<EntryLocator>>>,
    /// How many of them have not given up their clusters.
    open_count: AtomicUsize,
    /// The first cluster of each of the others that has any, to be freed.
    chains: IrqSafeSpinLock<TcbQueue<u32>>,
    /// The flusher's side of the volume. It frees what waits here, and writes
    /// the times that wait.
    late_inodes: LateInodes,
}

impl RemovedFiles {
    fn new(late_inodes: LateInodes) -> Self {
        Self {
            open: IrqSafeSpinLock::new(TcbChunks::new()),
            open_count: AtomicUsize::new(0),
            chains: IrqSafeSpinLock::new(TcbQueue::new()),
            late_inodes,
        }
    }

    fn open_files(&self) -> Vec<Arc<EntryLocator>> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.open.lock(),
            |open| open.len(),
            |open, live| live.extend(open.iter().filter_map(Weak::upgrade)),
        )
    }

    /// Wait for those that nothing has open to be gone: a dentry that is gone
    /// holds its file until its grace period ends. That waits for destructors,
    /// one of which can be writing to a file here, as the last of a filesystem
    /// on a loop device: so with no lock held that such a write needs.
    async fn wait(&self) {
        if self.open_count.load(Ordering::Acquire) != 0 {
            narf_rcu::barrier().await;
        }
    }

    /// Whether one still has clusters, or may have (`s_remove_count`).
    fn any(&self) -> bool {
        self.open_count.load(Ordering::Acquire) != 0 || !self.chains.lock().is_empty()
    }
}

#[derive(Copy, Clone, Debug)]
struct LocatorState {
    place: Place,
    times: FatTimes,
    /// The entry does not have the times yet.
    dirty: bool,
    /// It is in [`FatVolume::dirty_times`].
    queued: bool,
}

impl Drop for EntryLocator {
    /// `iput_final` -> `fat_evict_inode`. Dropping cannot do I/O, so the
    /// flusher frees the clusters of a removed file, or a sync, or whatever
    /// needs clusters before that.
    fn drop(&mut self) {
        if self.is_removed() {
            self.give_up_clusters();
        }
    }
}

impl EntryLocator {
    fn new(place: Place, file: FatNodeState, times: FatTimes, removed: &Arc<RemovedFiles>) -> Self {
        Self {
            state: IrqSafeSpinLock::new(LocatorState {
                place,
                times,
                dirty: false,
                queued: false,
            }),
            file: Arc::new(IrqSafeSpinLock::new(file)),
            counted: AtomicBool::new(false),
            removed: Arc::clone(removed),
        }
    }

    /// The entry's current position, or `None` once the entry has
    /// been unlinked out from under the open nodes.
    pub fn get(&self) -> Option<(u64, usize)> {
        match self.state.lock().place {
            Place::At(slot) => Some(slot),
            Place::Removed { .. } => None,
        }
    }

    /// Whether the file or directory was removed (`IS_DEADDIR`).
    pub fn is_removed(&self) -> bool {
        self.get().is_none()
    }

    /// The state that every node of the file shares.
    pub(crate) fn file(&self) -> Arc<IrqSafeSpinLock<FatNodeState>> {
        Arc::clone(&self.file)
    }

    /// Leave the clusters of a removed file to be freed. A node that is left
    /// over finds the file empty.
    fn give_up_clusters(&self) {
        let first = {
            let mut file = self.file.lock();
            file.stat.size = 0;
            file.stat.blocks = 0;
            core::mem::take(&mut file.first_cluster)
        };
        if first >= super::fatent::FAT_START_ENT {
            self.removed.chains.lock().push_back(first);
            self.removed.late_inodes.mark_dirty();
        }
        if self.counted.swap(false, Ordering::AcqRel) {
            self.removed.open_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn times(&self) -> FatTimes {
        self.state.lock().times
    }

    /// The times for an entry that is about to be written.
    fn take_times(&self) -> FatTimes {
        let mut state = self.state.lock();
        state.dirty = false;
        state.times
    }
}

impl<B: BlockDevice + 'static> FatVolume<B> {
    /// Mount a FAT volume by reading sector 0 (the BPB), validating
    /// its geometry, detecting FAT12/16/32 by cluster count, and (for
    /// FAT32) loading the FSInfo sector.
    pub async fn mount(device: Arc<B>, domain: DomainId) -> Result<TcbArc<Self>, FsError> {
        // A kernel-internal mount (the root-mount walker) has no mounting
        // task: `init_fs.umask` is 0022 and init's ids are 0, which is the
        // state Linux's own early mounts get.
        Self::mount_with_opts(
            device,
            domain,
            crate::mount_opts::FatOpts::defaults(0, 0, 0o022),
        )
        .await
    }

    /// `fat_fill_super` with the options the mount was given.
    pub async fn mount_with_opts(
        device: Arc<B>,
        domain: DomainId,
        opts: crate::mount_opts::FatOpts,
    ) -> Result<TcbArc<Self>, FsError> {
        let lbs = device.logical_block_size() as usize;
        // One buffer of `FAT_IO_BYTES`, or one sector when that much
        // contiguous DMA memory is not to be had.
        let buffer = alloc_staging(FAT_IO_BYTES.max(lbs), domain)
            .or_else(|_| alloc_staging(MAX_SECTOR_BYTES.max(lbs), domain))
            .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
        let max_io_bytes = buffer.len() / lbs * lbs;
        let cap = register_with_cap(buffer);
        let mut io = VolumeIo {
            cap,
            lbs,
            max_io_bytes,
            blocks_per_sector: 1,
        };

        // BPB — sector 0.
        let mut bpb_bytes = vec![0u8; lbs];
        Self::read_sector_into(&*device, &io, 0, &mut bpb_bytes).await?;

        // SAFETY: Bpb is `#[repr(C, packed)]` and the first
        // `size_of::<Bpb>()` bytes of any FAT BPB exactly mirror
        // its layout — the Microsoft spec literally specifies the
        // on-disk byte order. The bytes were just read from disk
        // into a heap buffer we own, so the read is a plain memcpy
        // through a properly-aligned u8 source.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let bpb: Bpb = unsafe { core::ptr::read_unaligned(bpb_bytes.as_ptr() as *const Bpb) };

        let fat32_ext = if bpb.fat_sz_16 == 0 {
            // SAFETY: Fat32ExtBpb sits at offset 36 of the BPB on a
            // FAT32 volume; we only enter this branch when fat_sz_16
            // is zero, which the spec calls out as the FAT32 marker.
            // The packed layout matches FATGEN §3 verbatim.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let ext: Fat32ExtBpb = unsafe {
                core::ptr::read_unaligned(bpb_bytes.as_ptr().add(36) as *const Fat32ExtBpb)
            };
            Some(ext)
        } else {
            None
        };

        if !bpb.is_valid(fat32_ext.as_ref()) {
            return Err(FsError::InvalidData);
        }
        // `fat_fill_super`: a logical sector smaller than the device's is
        // `-EIO`; a larger one becomes the block size, and the whole boot
        // sector must be readable with it.
        let bytes_per_sec = usize::from(bpb.bytes_per_sec);
        if bytes_per_sec < lbs {
            return Err(FsError::Io(BlockError::IOError));
        }
        let lbs = bytes_per_sec;
        if lbs > io.lbs {
            io.set_sector(lbs);
            let mut boot = vec![0u8; lbs];
            Self::read_sector_into(&*device, &io, 0, &mut boot).await?;
        }

        let version = bpb.detect_version(fat32_ext.as_ref());

        // `BPB_ExtFlags` with mirroring disabled must name an
        // active FAT the volume actually has; reading the primary
        // instead would silently use a stale FAT (#3687).
        if let Some(ext) = fat32_ext.as_ref() {
            if ext.mirroring_disabled() && ext.active_fat(bpb.num_fats).is_none() {
                unregister(io.cap);
                core::mem::forget(io); // unregister already ran; skip Drop
                return Err(FsError::Unsupported);
            }
        }

        let mut fsinfo = None;
        if version == FatVersion::Fat32 {
            if let Some(ref ext) = fat32_ext {
                let mut info_bytes = vec![0u8; lbs];
                if Self::read_sector_into(&*device, &io, ext.fs_info as u64, &mut info_bytes)
                    .await
                    .is_ok()
                {
                    let info: FsInfo =
                        // SAFETY: same packed-layout argument as Bpb.
                        unsafe { core::ptr::read_unaligned(info_bytes.as_ptr() as *const FsInfo) };
                    if info.is_valid() {
                        fsinfo = Some(info);
                    }
                }
            }
        }

        let data_clusters = bpb.data_clusters(fat32_ext.as_ref(), version);
        // Volume state from FAT[1] of the active FAT copy
        // (#3687). A failed read reports no state rather than
        // failing the mount: the bits are advisory (checker
        // scheduling), and the FAT itself will surface any
        // real I/O error on first use.
        let mount_volume_state = {
            let active = fat32_ext
                .as_ref()
                .and_then(|ext| ext.active_fat(bpb.num_fats))
                .unwrap_or(0);
            let fat_start = u32::from(bpb.rsvd_sec_cnt) + active * bpb.fat_size(fat32_ext.as_ref());
            let mut sector = vec![0u8; lbs];
            if Self::read_sector_into(&*device, &io, u64::from(fat_start), &mut sector)
                .await
                .is_ok()
            {
                let raw = match version {
                    FatVersion::Fat12 => 0,
                    FatVersion::Fat16 => u32::from(u16::from_le_bytes([sector[2], sector[3]])),
                    FatVersion::Fat32 => {
                        u32::from_le_bytes([sector[4], sector[5], sector[6], sector[7]])
                    }
                };
                VolumeState::from_entry1(version, raw)
            } else {
                None
            }
        };

        let fat = FatState::new(
            lbs,
            data_clusters + super::fatent::FAT_START_ENT,
            fsinfo.map(|info: FsInfo| (info.free_count, info.nxt_free)),
        );

        let dev = narf_filesystem::inode_id::alloc_anon_dev();
        let volume = TcbArc::new_cyclic(|self_weak: &TcbWeak<Self>| FatVolume {
            device,
            bpb,
            fat32_ext,
            version,
            data_clusters,
            domain,
            self_weak: self_weak.clone(),
            io: Mutex::new(io),
            rmw: Mutex::new(()),
            names: Mutex::new(()),
            fat: Mutex::new(fat),
            chain_generation: AtomicU64::new(0),
            dev,
            tz_offset_secs: opts.tz_offset_secs,
            opts,
            poisoned: AtomicBool::new(false),
            state_dirty: AtomicBool::new(false),
            hard_error: AtomicBool::new(mount_volume_state.is_some_and(|state| state.hard_error)),
            mount_volume_state,
            cache_generations: IrqSafeSpinLock::new(CacheGenerations::new()),
            entry_locators: IrqSafeSpinLock::new(BTreeMap::new()),
            removed: Arc::new(RemovedFiles::new(LateInodes::new(
                &alloc::format!("fat-{dev}"),
                self_weak.clone(),
            ))),
            removed_writer: Mutex::new(()),
            next_removed_ino: AtomicU32::new(u32::MAX),
            dirty_times: IrqSafeSpinLock::new(TcbQueue::new()),
            times_writer: Mutex::new(()),
        });
        // Linux `fat_fill_super` marks a writable volume dirty at
        // mount (`fat_set_state(sb, 1, 0)`); `fat_put_super` and
        // sync set it clean again. Clearing the bit only on the
        // first write instead put two FAT writes (both copies)
        // inside an overwrite that allocated nothing, where Linux
        // issues none. Best effort, as the bits are advisory: a
        // failed clear leaves `state_dirty` clear, so the first
        // write retries it before landing.
        let _ = volume.mark_state_dirty().await;
        Ok(volume)
    }

    /// The map key for the file whose directory entry sits at
    /// `(lba, offset)` — the value `FatNode::inode_number` derives
    /// from the same position, so a node and its directory entry
    /// always agree on the key.
    fn entry_key(&self, lba: u64, offset: usize) -> u64 {
        let entries_per_sector = u64::from(self.bpb.bytes_per_sec) / 32;
        lba * entries_per_sector + (offset / 32) as u64
    }

    /// Current content generation for the file whose directory entry
    /// sits at `(lba, offset)`. A key nobody has issued a generation
    /// for yet is assigned a fresh tick on first read: until then the
    /// key has no file instance to vouch for, and issuing lazily here
    /// (rather than only on mutation) is what gives a pre-existing,
    /// never-mutated file an instance-unique value before any page
    /// can be retained under it.
    pub fn cache_generation(&self, lba: u64, offset: usize) -> u64 {
        let key = self.entry_key(lba, offset);
        let mut generations = self.cache_generations.lock();
        match generations.values.get(&key) {
            Some(&generation) => generation,
            None => {
                let generation = generations.fresh_tick();
                generations.values.insert(key, generation);
                generation
            }
        }
    }

    /// Record a change to the file whose directory entry sits at
    /// `(lba, offset)`: a content mutation (bytes or length) or an
    /// occupant change (create lands a new file here; rename vacates
    /// or fills the slot). Assigns a fresh tick rather than
    /// incrementing, so the value afterwards names the new instance /
    /// epoch and no earlier tenant's. Every such change in this
    /// driver bumps exactly once, before the operation returns, so a
    /// completed write/truncate/unlink/rename can never leave a
    /// retained page looking current.
    pub fn bump_cache_generation(&self, lba: u64, offset: usize) {
        let key = self.entry_key(lba, offset);
        let mut generations = self.cache_generations.lock();
        let generation = generations.fresh_tick();
        generations.values.insert(key, generation);
    }

    /// The number that `st_ino` shows of a file: where its entry is
    /// ([`Self::entry_key`]). A removed file has no entry, and another one can
    /// get the slot. It has a number of its own from then on, down from the
    /// end of 32 bits, where only a volume of 128 GiB has entries.
    pub(crate) fn file_ino(&self, locator: &EntryLocator) -> u64 {
        let place = locator.state.lock().place;
        match place {
            Place::At((lba, offset)) => self.entry_key(lba, offset),
            Place::Removed { ino, .. } => ino,
        }
    }

    /// [`Self::cache_generation`] of a file wherever its entry is, or was.
    pub(crate) fn file_generation(&self, locator: &EntryLocator) -> u64 {
        let place = locator.state.lock().place;
        match place {
            Place::At((lba, offset)) => self.cache_generation(lba, offset),
            Place::Removed { generation, .. } => generation,
        }
    }

    /// [`Self::bump_cache_generation`] of a file wherever its entry is, or was.
    pub(crate) fn bump_file_generation(&self, locator: &EntryLocator) {
        if let Some((lba, offset)) = locator.get() {
            self.bump_cache_generation(lba, offset);
            return;
        }
        let tick = self.cache_generations.lock().fresh_tick();
        if let Place::Removed { generation, .. } = &mut locator.state.lock().place {
            *generation = tick;
        }
    }

    /// The live [`EntryLocator`] for the file whose directory entry
    /// sits at `(lba, offset)`, created on first use. Every node
    /// minted for one entry shares the one locator, so a rename is
    /// visible to all of the file's open nodes at once. Dead entries
    /// are pruned as the table grows.
    ///
    /// `file` and `times` are the entry's. A live locator may have newer ones.
    pub fn entry_locator(
        &self,
        lba: u64,
        offset: usize,
        file: FatNodeState,
        times: FatTimes,
    ) -> Arc<EntryLocator> {
        let key = self.entry_key(lba, offset);
        let mut locators = self.entry_locators.lock();
        if let Some(locator) = locators.get(&key).and_then(Weak::upgrade) {
            return locator;
        }
        if locators.len() >= 256 && locators.len().is_power_of_two() {
            locators.retain(|_, locator| locator.strong_count() != 0);
        }
        let place = Place::At((lba, offset));
        let locator = Arc::new(EntryLocator::new(place, file, times, &self.removed));
        locators.insert(key, Arc::downgrade(&locator));
        locator
    }

    /// `rename` moved the entry at `old` to `new`: point the shared
    /// locator at the new slot and re-key the table, so the file's
    /// open nodes stamp the new slot and later lookups of the new
    /// position resolve to the same locator. No live locator (the
    /// file is not open) is a no-op — the next lookup mints one keyed
    /// by the new position. The caller holds `rmw` since before the entry at
    /// `old` went.
    pub fn move_entry_locator(&self, old: (u64, usize), new: (u64, usize)) {
        let old_key = self.entry_key(old.0, old.1);
        let new_key = self.entry_key(new.0, new.1);
        let mut locators = self.entry_locators.lock();
        if let Some(locator) = locators.remove(&old_key).and_then(|w| w.upgrade()) {
            locator.state.lock().place = Place::At(new);
            locators.insert(new_key, Arc::downgrade(&locator));
        }
    }

    /// `unlink` / `rmdir` destroyed the entry at `at`, which said `file` and
    /// `times`: detach the file's locator, so that still-open nodes stop
    /// stamping metadata (their position is gone; a later tenant of the slot
    /// mints its own locator under the freed key). When nothing holds the
    /// locator any more, the caller included, the file's clusters are left to
    /// [`Self::free_removed`].
    ///
    /// The file that is left gets the times of its removal, if that sets any
    /// (`vfat_unlink`, `vfat_rmdir`). The caller holds `rmw` since before the
    /// entry went.
    pub fn detach_entry_locator(
        &self,
        at: (u64, usize),
        file: FatNodeState,
        times: FatTimes,
        removed: Option<WallNs>,
    ) -> Arc<EntryLocator> {
        let place = Place::Removed {
            ino: self.next_removed_ino.fetch_sub(1, Ordering::Relaxed).into(),
            generation: self.cache_generations.lock().fresh_tick(),
        };
        self.removed.open_count.fetch_add(1, Ordering::AcqRel);
        let live = (self.entry_locators.lock())
            .remove(&self.entry_key(at.0, at.1))
            .and_then(|locator| locator.upgrade());
        let locator = match live {
            Some(locator) => {
                locator.state.lock().place = place;
                self.set_times(&locator, removed, removed);
                // They need no writing any more, which would keep the file.
                (self.dirty_times.lock()).retain(|waiting| !Arc::ptr_eq(waiting, &locator));
                locator
            }
            None => Arc::new(EntryLocator::new(place, file, times, &self.removed)),
        };
        locator.counted.store(true, Ordering::Release);
        let mut open = self.removed.open.lock();
        open.retain(|locator| locator.strong_count() != 0);
        open.push(Arc::downgrade(&locator));
        locator
    }

    fn is_read_only(&self) -> bool {
        use narf_filesystem::sb_flags;
        let Some(volume) = self.self_weak.upgrade() else {
            return false;
        };
        let volume: TcbArc<dyn FsInstance> = volume;
        sb_flags::of(&volume) & sb_flags::RDONLY != 0
    }

    /// The first cluster of the removed file `at` places down the queue.
    fn removed_chain(&self, at: usize) -> Option<u32> {
        self.removed.chains.lock().get(at).copied()
    }

    /// Free the clusters of the files that were removed and that nothing has
    /// open any more (`fat_evict_inode`). An error keeps nobody from going on:
    /// what cannot be freed stays allocated, for `fsck.fat` to find.
    pub(crate) async fn free_removed(&self) {
        if self.removed.chains.lock().is_empty() {
            return;
        }
        let _writer = self.removed_writer.lock().await;
        if self.check_write_allowed().is_err() || self.is_read_only() {
            return;
        }
        loop {
            // Only this takes any off the queue, under `removed_writer`.
            let mut freed = 0;
            while let Some(first) = self.removed_chain(freed) {
                let _ = self.free_chain(first).await;
                freed += 1;
            }
            if freed == 0 {
                break;
            }
            let _ = self.writeback_fat().await;
            // Not before the device has it: until then the volume is not clean.
            let mut chains = self.removed.chains.lock();
            for _ in 0..freed {
                chains.pop_front();
            }
        }
    }

    /// [`Self::free_removed`] for a caller that has to have every cluster that
    /// can be free: a dentry that is gone holds its file until its grace period
    /// ends. Returns whether there was any file to wait for.
    pub(crate) async fn free_all_removed(&self) -> bool {
        if self.check_write_allowed().is_err() || !self.removed.any() {
            return false;
        }
        self.removed.wait().await;
        self.free_removed().await;
        true
    }

    /// Change the times of a file, to be written later (`fat_update_time`,
    /// `fat_truncate_time` with `mark_inode_dirty`). Those of one without an
    /// entry have nowhere to go.
    pub(crate) fn set_times(
        &self,
        locator: &Arc<EntryLocator>,
        atime: Option<WallNs>,
        mtime: Option<WallNs>,
    ) {
        {
            let mut state = locator.state.lock();
            let before = state.times;
            if let Some(ns) = atime {
                state.times.atime_ns = FatTimes::atime_of(ns, self.tz_offset_secs);
            }
            if let Some(ns) = mtime {
                state.times.mtime_ns = FatTimes::mtime_of(ns, self.tz_offset_secs);
            }
            state.dirty |= state.times != before;
        }
        self.queue_times(locator);
    }

    /// Have the times written if the entry does not have them.
    fn queue_times(&self, locator: &Arc<EntryLocator>) {
        {
            let mut state = locator.state.lock();
            if !state.dirty || state.queued || matches!(state.place, Place::Removed { .. }) {
                return;
            }
            state.queued = true;
        }
        self.dirty_times.lock().push_back(Arc::clone(locator));
        self.removed.late_inodes.mark_dirty();
    }

    /// Read-modify-write of the directory entry that `locator` is at, with the
    /// times put into it and whatever `change` does to it. `false` if there is
    /// no entry any more.
    ///
    /// The `rmw` lock serialises it (#1996): two changes of entries in one
    /// directory sector would otherwise both read the sector as it was, and
    /// the second write would undo the first. The entry is looked for with the
    /// lock held, and one that is free by now belongs to nobody.
    pub(crate) async fn update_entry(
        &self,
        locator: &EntryLocator,
        change: impl FnOnce(&mut RawDirEntry),
    ) -> Result<bool, FsError> {
        let _rmw = self.rmw.lock().await;
        let Some((lba, offset)) = locator.get() else {
            return Ok(false);
        };
        let mut sector = vec![0u8; usize::from(self.bpb.bytes_per_sec)];
        self.read_sector(lba, &mut sector).await?;
        let mut entry = read_dir_entry(&sector, offset);
        if entry.is_free() || entry.is_end() {
            return Ok(false);
        }
        locator.take_times().store(&mut entry, self.tz_offset_secs);
        change(&mut entry);
        write_dir_entry(&mut sector, offset, &entry);
        self.write_sector(lba, &sector).await?;
        Ok(true)
    }

    /// Write the times that wait (`fat_write_inode`). The first error is
    /// returned after all of them had their turn; what could not be written is
    /// not tried again, as in Linux.
    async fn write_dirty_times(&self) -> Result<(), FsError> {
        let mut result = Ok(());
        // Those that come while this runs are for the next time.
        let waiting = self.dirty_times.lock().len();
        for _ in 0..=waiting {
            let _writer = self.times_writer.lock().await;
            let Some(locator) = self.dirty_times.lock().pop_front() else {
                break;
            };
            let dirty = {
                let mut state = locator.state.lock();
                state.queued = false;
                state.dirty
            };
            if dirty {
                let written = self.update_entry(&locator, |_| {}).await;
                result = result.and(written.map(|_| ()));
            }
        }
        result
    }

    pub fn first_data_sector(&self) -> u32 {
        let root_dir_sectors =
            (self.bpb.root_ent_cnt as u32 * 32).div_ceil(self.bpb.bytes_per_sec as u32);
        let fat_sz = self.bpb.fat_size(self.fat32_ext.as_ref());
        self.bpb.rsvd_sec_cnt as u32 + (self.bpb.num_fats as u32 * fat_sz) + root_dir_sectors
    }

    /// First sector of `cluster`. Only a data cluster's number
    /// (`2..max_cluster`) has one; for any other the result is some sector
    /// number, which the callers that take `cluster` from the disk check.
    pub fn first_sector_of_cluster(&self, cluster: u32) -> u32 {
        cluster
            .wrapping_sub(2)
            .wrapping_mul(u32::from(self.bpb.sec_per_clus))
            .wrapping_add(self.first_data_sector())
    }

    /// Data clusters of the volume ([`Bpb::data_clusters`]).
    pub fn total_data_clusters(&self) -> u32 {
        self.data_clusters
    }

    /// First sector of the FAT copy entries are read from and
    /// written to: the primary copy normally, the
    /// `BPB_ExtFlags` active copy when FAT32 mirroring is
    /// disabled (#3687). An out-of-range active index falls back
    /// to the primary here only because mount geometry already
    /// refuses it (see `mount_with_opts`); this accessor never
    /// invents a copy the volume does not have.
    pub fn fat_start_sector(&self) -> u32 {
        let active = self
            .fat32_ext
            .as_ref()
            .and_then(|ext| ext.active_fat(self.bpb.num_fats))
            .unwrap_or(0);
        self.bpb.rsvd_sec_cnt as u32 + active * self.bpb.fat_size(self.fat32_ext.as_ref())
    }

    /// Whether FAT mirroring is disabled on this volume: dirty
    /// FAT sectors write back to the active copy only, never to
    /// the stale mirrors.
    /// Volume state decoded from FAT[1] at mount (see the
    /// field): clean-shutdown / hard-error as the previous
    /// mount left them.
    pub fn mount_volume_state(&self) -> Option<VolumeState> {
        self.mount_volume_state
    }

    pub fn fat_mirroring_disabled(&self) -> bool {
        self.fat32_ext
            .as_ref()
            .is_some_and(|ext| ext.mirroring_disabled())
    }

    pub fn sector_of_fat_entry(&self, cluster: u32) -> (u32, usize) {
        let fat_offset = match self.version {
            FatVersion::Fat12 => cluster + (cluster / 2),
            FatVersion::Fat16 => cluster * 2,
            FatVersion::Fat32 => cluster * 4,
        };
        let sec_num = self.fat_start_sector() + (fat_offset / self.bpb.bytes_per_sec as u32);
        let ent_offset = (fat_offset % self.bpb.bytes_per_sec as u32) as usize;
        (sec_num, ent_offset)
    }

    /// Issue a one-sector read into `dst`. `dst` must be exactly
    /// the volume's logical sector size; shorter slices return
    /// `Io(InvalidRange)`. Internally serialises on the volume's
    /// scratch buffer + cap.
    ///
    /// The async mutex is held across the whole submit + copy
    /// window (#1988): the scratch buffer is shared by every sector
    /// op on the volume, so the submit and the copy-out must be one
    /// critical section. Holding an `IrqSafeSpinLock` across the
    /// await instead would deadlock the executor (IRQs disabled
    /// while the wake the await waits on cannot fire); the async
    /// mutex parks waiters on the scheduler waker, so it is safe
    /// here.
    pub async fn read_sector(&self, lba: u64, dst: &mut [u8]) -> Result<(), FsError> {
        let io = self.io.lock().await;
        if dst.len() != io.lbs {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        self.submit_read_locked(&io, lba, 1).await?;
        Self::copy_out_locked(&io, 0, dst)
    }

    /// Issue a one-sector write from `src`. Same length contract as
    /// [`read_sector`]. An ordinary write: it is durable once a later
    /// [`Self::sync`] has flushed the device cache.
    ///
    /// Same window as `read_sector`, mirrored: the stage-in and the
    /// submit must be one critical section under the async mutex, or
    /// a concurrent read's submit overwrites the staged bytes before
    /// this op's DMA runs (#1988).
    ///
    /// The FAT itself is written only through the FAT cache
    /// (`writeback_fat`). A raw write into the primary FAT still
    /// invalidates saved chain positions, but the cache does not see it.
    /// Apply the `errors=` policy to a critical I/O failure:
    /// `remount-ro` poisons the volume, `panic` panics as the
    /// mount requested, `continue` does nothing.
    pub(crate) fn note_io_error(&self) {
        self.hard_error.store(true, Ordering::Release);
        match self.opts.errors {
            crate::mount_opts::ErrorsMode::Continue => {}
            crate::mount_opts::ErrorsMode::RemountRo => {
                self.poisoned.store(true, Ordering::Release);
            }
            crate::mount_opts::ErrorsMode::Panic => {
                panic!("fat: critical I/O error (errors=panic)");
            }
        }
    }

    fn check_write_allowed(&self) -> Result<(), FsError> {
        if self.poisoned.load(Ordering::Acquire) {
            return Err(FsError::Io(BlockError::PermissionDenied));
        }
        Ok(())
    }

    /// Clear FAT[1]'s clean-shutdown bit on disk (#3687): at
    /// mount, and again on the first write since the last
    /// successful sync, before that write lands, so a hard
    /// poweroff from here leaves the volume marked dirty for a
    /// checker. Later writes are already covered. FAT12 and
    /// read-only devices have no bit to maintain.
    pub(crate) async fn mark_state_dirty(&self) -> Result<(), FsError> {
        if self.version == FatVersion::Fat12 || self.device.is_read_only() {
            return Ok(());
        }
        if self.state_dirty.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if let Err(error) = self.write_volume_state(false).await {
            self.state_dirty.store(false, Ordering::Release);
            self.note_io_error();
            return Err(error);
        }
        Ok(())
    }

    pub async fn write_sector(&self, lba: u64, src: &[u8]) -> Result<(), FsError> {
        self.check_write_allowed()?;
        self.mark_state_dirty().await?;
        self.write_sector_raw(lba, src).await
    }

    /// [`Self::write_sector`] without the volume-state transition:
    /// the state write itself, and only it, uses this.
    pub(crate) async fn write_sector_raw(&self, lba: u64, src: &[u8]) -> Result<(), FsError> {
        self.check_write_allowed()?;
        let io = self.io.lock().await;
        if src.len() != io.lbs {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        let start = u64::from(self.fat_start_sector());
        let end = start + u64::from(self.bpb.fat_size(self.fat32_ext.as_ref()));
        if (start..end).contains(&lba) {
            self.invalidate_chain_positions();
        }
        let result = self.submit_write_locked(&io, lba, src).await;
        if result.is_err() {
            self.note_io_error();
        }
        result
    }

    pub(crate) fn chain_generation(&self) -> u64 {
        self.chain_generation.load(Ordering::Acquire)
    }

    /// Invalidate every saved chain position (`ChainPosition`).
    pub(crate) fn invalidate_chain_positions(&self) {
        self.chain_generation.fetch_add(1, Ordering::Release);
    }

    /// The largest request, in bytes, the volume currently issues.
    pub(crate) async fn max_io_bytes(&self) -> usize {
        self.io.lock().await.max_io_bytes
    }

    /// Whether `[lba, lba + sectors)` lies in the data region.
    fn data_range(&self, lba: u64, sectors: usize) -> bool {
        let end = lba.checked_add(sectors as u64);
        lba >= u64::from(self.first_data_sector())
            && end.is_some_and(|end| end <= u64::from(self.bpb.total_sectors()))
    }

    /// Write file data: a prefix of `src` (whole sectors) starting at `lba`,
    /// as much as one request carries. Returns the bytes written. Callers
    /// pass only physically contiguous sectors, so one request may span
    /// several clusters (Linux merges the buffers of contiguous blocks
    /// into one bio the same way).
    pub(crate) async fn write_file_sectors(&self, lba: u64, src: &[u8]) -> Result<usize, FsError> {
        self.check_write_allowed()?;
        self.mark_state_dirty().await?;
        let mut io = self.io.lock().await;
        let lbs = io.lbs;
        let bytes = src.len().min(io.max_io_bytes);
        if lbs != self.bpb.bytes_per_sec as usize || bytes < lbs || src.len() % lbs != 0 {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        if !self.data_range(lba, bytes / lbs) {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        match self.submit_write_locked(&io, lba, &src[..bytes]).await {
            Err(FsError::Io(BlockError::InvalidRange)) if bytes > lbs => {
                // BlockDevice::submit may reject a transfer larger than its
                // queue limit. Retain the single-sector path after it succeeds.
                self.submit_write_locked(&io, lba, &src[..lbs]).await?;
                io.max_io_bytes = lbs;
                Ok(lbs)
            }
            result => result.map(|()| bytes),
        }
    }

    /// Read file data: `dst.len()` bytes starting `skip` bytes into the
    /// sector at `lba`, as much as one request carries. Returns the bytes
    /// copied (at least one). Same contiguity contract and single-sector
    /// fallback as [`Self::write_file_sectors`].
    pub(crate) async fn read_file_sectors(
        &self,
        lba: u64,
        skip: usize,
        dst: &mut [u8],
    ) -> Result<usize, FsError> {
        let mut io = self.io.lock().await;
        let lbs = io.lbs;
        if lbs != self.bpb.bytes_per_sec as usize || skip >= lbs || dst.is_empty() {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        let max_sectors = io.max_io_bytes / lbs;
        let sectors = (skip + dst.len()).div_ceil(lbs).min(max_sectors);
        if !self.data_range(lba, sectors) {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        let sectors = match self.submit_read_locked(&io, lba, sectors).await {
            Err(FsError::Io(BlockError::InvalidRange)) if sectors > 1 => {
                self.submit_read_locked(&io, lba, 1).await?;
                io.max_io_bytes = lbs;
                1
            }
            result => result.map(|()| sectors)?,
        };
        let n = dst.len().min(sectors * lbs - skip);
        Self::copy_out_locked(&io, skip, &mut dst[..n])?;
        Ok(n)
    }

    /// Read whole sectors from `lba` into `dst` (a multiple of the sector
    /// size), as many as one request carries. Returns the bytes read (at
    /// least one sector). Used for FAT readahead.
    pub(crate) async fn read_run(&self, lba: u64, dst: &mut [u8]) -> Result<usize, FsError> {
        let mut io = self.io.lock().await;
        let lbs = io.lbs;
        if dst.len() < lbs || dst.len() % lbs != 0 {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        let sectors = (dst.len() / lbs).min(io.max_io_bytes / lbs);
        let sectors = match self.submit_read_locked(&io, lba, sectors).await {
            Err(FsError::Io(BlockError::InvalidRange)) if sectors > 1 => {
                self.submit_read_locked(&io, lba, 1).await?;
                io.max_io_bytes = lbs;
                1
            }
            result => result.map(|()| sectors)?,
        };
        Self::copy_out_locked(&io, 0, &mut dst[..sectors * lbs])?;
        Ok(sectors * lbs)
    }

    /// Write all of `src` (whole sectors) from `lba` on, in as few requests
    /// as the I/O buffer allows. Used for FAT write-back.
    pub(crate) async fn write_run(&self, lba: u64, src: &[u8]) -> Result<(), FsError> {
        let mut done = 0;
        while done < src.len() {
            let mut io = self.io.lock().await;
            let lbs = io.lbs;
            if src.len() % lbs != 0 {
                return Err(FsError::Io(BlockError::InvalidRange));
            }
            let bytes = (src.len() - done).min(io.max_io_bytes);
            let at = lba + (done / lbs) as u64;
            let chunk = &src[done..done + bytes];
            let wrote = match self.submit_write_locked(&io, at, chunk).await {
                Err(FsError::Io(BlockError::InvalidRange)) if bytes > lbs => {
                    self.submit_write_locked(&io, at, &chunk[..lbs]).await?;
                    io.max_io_bytes = lbs;
                    lbs
                }
                result => result.map(|()| bytes)?,
            };
            done += wrote;
        }
        Ok(())
    }

    async fn submit_read_locked(
        &self,
        io: &VolumeIo,
        lba: u64,
        sectors: usize,
    ) -> Result<(), FsError> {
        let req = io.request(BlockOp::Read, lba, sectors)?;
        self.device.submit(req).await.result.map_err(FsError::Io)
    }

    /// Copy `dst.len()` bytes out of the DMA buffer from byte `skip` on.
    /// Called with the `io` mutex held, after the read that filled it.
    fn copy_out_locked(io: &VolumeIo, skip: usize, dst: &mut [u8]) -> Result<(), FsError> {
        let buf = io
            .buffer()
            .ok_or(FsError::Io(BlockError::PermissionDenied))?;
        if skip + dst.len() > buf.len() {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        // SAFETY: the `io` mutex is held across submit + copy (#1988), so no
        // other op stages through the buffer; the registry keeps it alive
        // for the `Arc` held here, and the range was checked against its
        // length above. Identity-mapped phys backs the read.
        let src = unsafe { core::slice::from_raw_parts(buf.as_ptr().add(skip), dst.len()) };
        dst.copy_from_slice(src);
        Ok(())
    }

    async fn submit_write_locked(
        &self,
        io: &VolumeIo,
        lba: u64,
        src: &[u8],
    ) -> Result<(), FsError> {
        // Stage data into the volume's registered buffer.
        let buf = io
            .buffer()
            .ok_or(FsError::Io(BlockError::PermissionDenied))?;
        if src.len() > buf.len() || src.len() % io.lbs != 0 {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        // SAFETY: see read_sector. The cap → registry resolve
        // guarantees the buffer is alive; the mutex serialises
        // ops, so no concurrent user; `src` fits (checked above).
        let dst = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr(), src.len()) };
        dst.copy_from_slice(src);
        // No FUA: data and metadata writes are ordinary cached writes, as
        // Linux's are. Durability is `sync`'s device flush (fsync, syncfs,
        // sync(2)).
        let req = io.request(BlockOp::Write { fua: false }, lba, src.len() / io.lbs)?;
        let completion = self.device.submit(req).await;
        completion.result.map_err(FsError::Io)?;
        narf_block::stats::account_write(src.len() as u64);
        Ok(())
    }

    /// `read_sector` variant usable before the `FatVolume` Arc
    /// exists — `mount()` calls this through a `&VolumeIo`
    /// directly. Same contract as [`read_sector`]. Unchanged by
    /// #1988: `mount()` runs single-threaded before the volume is
    /// shared, and each mount owns its own `VolumeIo`, so no second
    /// op can race this buffer.
    async fn read_sector_into(
        device: &B,
        io: &VolumeIo,
        lba: u64,
        dst: &mut [u8],
    ) -> Result<(), FsError> {
        if dst.len() != io.lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let req = io.request(BlockOp::Read, lba, 1)?;
        let completion = device.submit(req).await;
        completion.result.map_err(FsError::Io)?;
        let buf = io
            .buffer()
            .ok_or(FsError::Io(narf_block::BlockError::PermissionDenied))?;
        // SAFETY: see read_sector.
        let src = unsafe { core::slice::from_raw_parts(buf.as_ptr(), io.lbs) };
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Whether the entry at `ent_offset` runs past the end of its sector.
    /// Only a FAT12 entry can: it is 1.5 bytes wide, so one in three
    /// sector boundaries splits an entry, its first byte the sector's last
    /// and its second byte the next sector's first. Linux reads both blocks
    /// for it (`fs/fat/fatent.c::fat12_ent_bread`, `bhs[1]`).
    pub(crate) fn fat_entry_straddles(&self, ent_offset: usize, lbs: usize) -> bool {
        self.version == FatVersion::Fat12 && ent_offset + 1 >= lbs
    }

    /// `fat_file_fsync` / `sync_fs`: write back the dirty FAT sectors to
    /// every FAT copy and FSInfo (`fat_clusters_flush`), then drain the
    /// device cache (`blkdev_issue_flush`) and report its error. Every
    /// data and directory write was submitted, and completed, before the
    /// operation that issued it returned, so the flush covers them too.
    ///
    /// The clusters of removed files go first.
    pub async fn sync(&self) -> Result<(), FsError> {
        let times = self.write_dirty_times().await;
        self.free_removed().await;
        self.commit().await.and(times)
    }

    /// `sync_filesystem`: [`Self::sync`] with the clusters of every file that
    /// was removed and is not open. What is there to write does not wait for
    /// them.
    pub(crate) async fn sync_fs(&self) -> Result<(), FsError> {
        let result = self.sync().await;
        if self.free_all_removed().await {
            return result.and(self.commit().await);
        }
        result
    }

    /// [`Self::sync`] for what names no file: times that wait go on waiting.
    pub(crate) async fn commit(&self) -> Result<(), FsError> {
        let result = async {
            self.writeback_fat().await?;
            self.flush_fsinfo().await?;
            let _io = self.io.lock().await;
            self.device.flush_result().await.map_err(FsError::Io)
        }
        .await;
        if result.is_err() {
            self.note_io_error();
            // Persist the hard-error bit best-effort: the device
            // is presumably why sync failed, so failure here is
            // ignored and the original error stands.
            let _ = self.write_volume_state(false).await;
            return result;
        }
        // Everything is durable: mark the volume clean (FAT[1],
        // #3687) and flush that too, so a poweroff after sync —
        // including the unmount sync — leaves a clean volume.
        // The next write clears the bit again before it lands.
        // Only a volume this mount dirtied (or one already clean)
        // earns the clean bit: a read-only mount of a crashed
        // volume must not mark it clean for the checker. Nor is
        // one clean that has clusters of a file that was removed
        // and is still open.
        let earn_clean = self.state_dirty.load(Ordering::Acquire)
            || self
                .mount_volume_state
                .is_some_and(|state| state.clean_shutdown);
        let earn_clean = earn_clean && !self.removed.any();
        if earn_clean && self.version != FatVersion::Fat12 && !self.device.is_read_only() {
            if let Err(error) = self.write_volume_state(true).await {
                self.note_io_error();
                return Err(error);
            }
            let _io = self.io.lock().await;
            if let Err(error) = self.device.flush_result().await.map_err(FsError::Io) {
                self.note_io_error();
                return Err(error);
            }
            self.state_dirty.store(false, Ordering::Release);
        }
        Ok(())
    }
}

impl<B: BlockDevice + 'static> InodeWritebackOps for FatVolume<B> {
    /// Data is written through.
    fn writepages<'a>(&'a self, _wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async { Ok(()) })
    }

    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(narf_memory::context::nofs(async move {
            let times = self.write_dirty_times().await;
            self.free_removed().await;
            times
        }))
    }
}

impl<B: BlockDevice + 'static> FsInstance for FatVolume<B> {
    fn bdi(&self) -> Option<TcbArc<BackingDevInfo>> {
        Some(self.removed.late_inodes.bdi())
    }

    /// Root policies keep FAT read-only except the root disk's verified ESP
    /// under `root-rw` and a `narf.esp_rw=` ESP under `root-ro`. ESP
    /// designation precedes mounting. Report the state so
    /// the VFS refuses protected writes with EROFS. (Under `boot-only`
    /// the boot medium becomes writable once identified, so the mount-time
    /// answer would go stale; the block layer guard covers that case.)
    fn always_read_only(&self) -> bool {
        narf_block::disk_policy::policy().is_root_policy() && self.device.is_read_only()
    }

    /// `fat_statfs`: the cluster is the block, the data clusters are
    /// `f_blocks`, the free ones (`fat_count_free_clusters`) both `f_bfree`
    /// and `f_bavail`; FAT has no inode table to count; names are long
    /// names, `FAT_LFN_LEN * NLS_MAX_CHARSET_SIZE` bytes.
    fn statfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsStat> {
        alloc::boxed::Box::pin(narf_memory::context::nofs(async move {
            const FAT_LFN_LEN: u32 = 255;
            const NLS_MAX_CHARSET_SIZE: u32 = 6;
            self.free_all_removed().await;
            let free = u64::from(self.count_free_clusters().await?);
            let cluster_size = u32::from(self.bpb.bytes_per_sec) * u32::from(self.bpb.sec_per_clus);
            Ok(narf_filesystem::FsStat {
                blocks: u64::from(self.total_data_clusters()),
                blocks_free: free,
                blocks_available: free,
                files: 0,
                files_free: 0,
                block_size: cluster_size,
                name_len: FAT_LFN_LEN * NLS_MAX_CHARSET_SIZE,
                fragment_size: cluster_size,
            })
        }))
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        let first_cluster = if self.version == super::FatVersion::Fat32 {
            self.fat32_ext.as_ref().unwrap().root_clus
        } else {
            0 // FAT12/16: root sits in the fixed root directory region.
        };
        TcbArc::new(super::node::FatNode::new(
            self.self_weak
                .upgrade()
                .expect("FatVolume root called after drop"),
            first_cluster,
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                // `fat_read_root`: `fat_make_mode(sbi, ATTR_DIR, S_IRWXUGO)`
                // — the root obeys `dmask` like every other directory, and
                // a fixed 0555 left a `uid=`/`umask=` mount with a root
                // nobody could write.
                mode: narf_filesystem::Mode {
                    file_type: narf_filesystem::FileType::Dir,
                    perms: self.opts.make_mode(false, true, false),
                },
                mtime_cycles: 0,
            },
            // Linux `fat_read_root`: every root timestamp is 0.
            super::dir::FatTimes::default(),
            None,
        ))
    }

    /// `evict_inodes`. No file, working directory or mapping is left, but a
    /// dentry that is gone holds its node until the CPU that dropped it gets
    /// to free it, and the sync that comes next is the last chance to write.
    /// A node that is used after all, by an overlay, finds its file empty.
    fn kill_sb(&self) {
        for locator in self.removed.open_files() {
            locator.give_up_clusters();
        }
    }

    /// `sb_prepare_remount_readonly`: a file that was removed while it is open
    /// is EBUSY, for its last close writes. LINUX-GAP: the options of
    /// `fat_reconfigure` are refused.
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        use narf_filesystem::sb_flags::RDONLY;
        alloc::boxed::Box::pin(narf_memory::context::nofs(async move {
            if sb_mask & sb_flags & RDONLY != 0 && !self.is_read_only() {
                self.free_all_removed().await;
                // A failure does not stop the remount, as in Linux. After one,
                // `errors=remount-ro` has the volume read-only already.
                let _ = self.commit().await;
                if self.check_write_allowed().is_ok() && self.removed.any() {
                    return Err(FsError::Busy);
                }
            }
            if options.is_empty() {
                return Ok(());
            }
            self.reconfigure(options)
        }))
    }

    fn name(&self) -> &str {
        match self.version {
            FatVersion::Fat12 => "fat12",
            FatVersion::Fat16 => "fat16",
            FatVersion::Fat32 => "fat32",
        }
    }

    /// Linux mounts every FAT width through `vfat` (long names), the type
    /// the mount listings print.
    fn fs_type(&self) -> &str {
        "vfat"
    }
}

/// FAT BPB geometry validation (#3687; Microsoft FATGEN103 §3 +
/// Linux `fat_read_super` checks): a torn or crafted boot sector
/// must be refused at mount, not trusted into arithmetic that reads
/// outside the volume. Cluster count decides FAT12/16/32 — never
/// the filesystem-type string.
#[derive(Clone, Copy, Debug, Default)]
pub struct FatBpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub root_entry_count: u16,
    pub total_sectors_16: u16,
    pub fat_size_16: u16,
    pub total_sectors_32: u32,
    pub fat_size_32: u32,
    pub media: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatGeometry {
    pub kind: FatKind,
    pub total_sectors: u64,
    pub fat_size_sectors: u64,
    pub root_dir_sectors: u64,
    pub data_sectors: u64,
    pub count_of_clusters: u64,
    pub first_data_sector: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatBpbVerdict {
    Valid(FatGeometry),
    RefuseBadSectorSize,
    RefuseBadClusterSize,
    RefuseNoFats,
    RefuseNoReserved,
    RefuseZeroTotal,
    RefuseFatSizeMismatch,
    RefuseRootEntriesMismatch,
    RefuseTooFewClusters,
}

pub fn fat_bpb_verdict(bpb: FatBpb) -> FatBpbVerdict {
    if !matches!(bpb.bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return FatBpbVerdict::RefuseBadSectorSize;
    }
    if bpb.sectors_per_cluster == 0 || !bpb.sectors_per_cluster.is_power_of_two() {
        return FatBpbVerdict::RefuseBadClusterSize;
    }
    // Cluster size cap: 32 MiB (FATGEN103).
    if u32::from(bpb.bytes_per_sector) * u32::from(bpb.sectors_per_cluster) > 32 * 1024 * 1024 {
        return FatBpbVerdict::RefuseBadClusterSize;
    }
    if bpb.num_fats == 0 {
        return FatBpbVerdict::RefuseNoFats;
    }
    if bpb.reserved_sectors == 0 {
        return FatBpbVerdict::RefuseNoReserved;
    }
    let total_sectors = if bpb.total_sectors_16 != 0 {
        u64::from(bpb.total_sectors_16)
    } else {
        u64::from(bpb.total_sectors_32)
    };
    if total_sectors == 0 {
        return FatBpbVerdict::RefuseZeroTotal;
    }
    let fat_size = if bpb.fat_size_16 != 0 {
        u64::from(bpb.fat_size_16)
    } else {
        u64::from(bpb.fat_size_32)
    };
    if fat_size == 0 {
        return FatBpbVerdict::RefuseFatSizeMismatch;
    }
    let root_dir_sectors =
        (u64::from(bpb.root_entry_count) * 32).div_ceil(u64::from(bpb.bytes_per_sector));
    let first_data_sector =
        u64::from(bpb.reserved_sectors) + u64::from(bpb.num_fats) * fat_size + root_dir_sectors;
    if first_data_sector >= total_sectors {
        return FatBpbVerdict::RefuseTooFewClusters;
    }
    let data_sectors = total_sectors - first_data_sector;
    let count_of_clusters = data_sectors / u64::from(bpb.sectors_per_cluster);
    // FATGEN103 cluster-count thresholds.
    let kind = if count_of_clusters < 4085 {
        FatKind::Fat12
    } else if count_of_clusters < 65525 {
        FatKind::Fat16
    } else {
        FatKind::Fat32
    };
    // Shape consistency: FAT32 has no root-entry area and uses the
    // 32-bit fields; FAT12/16 the reverse.
    match kind {
        FatKind::Fat32 => {
            if bpb.root_entry_count != 0 || bpb.fat_size_16 != 0 || bpb.total_sectors_16 != 0 {
                return FatBpbVerdict::RefuseRootEntriesMismatch;
            }
        }
        FatKind::Fat12 | FatKind::Fat16 => {
            if bpb.root_entry_count == 0 {
                return FatBpbVerdict::RefuseRootEntriesMismatch;
            }
        }
    }
    if count_of_clusters < 10 {
        return FatBpbVerdict::RefuseTooFewClusters;
    }
    FatBpbVerdict::Valid(FatGeometry {
        kind,
        total_sectors,
        fat_size_sectors: fat_size,
        root_dir_sectors,
        data_sectors,
        count_of_clusters,
        first_data_sector,
    })
}

/// Cluster-to-sector: cluster N (N >= 2) starts at
/// first_data_sector + (N-2) * sectors_per_cluster.
pub fn fat_cluster_first_sector(
    geometry: &FatGeometry,
    sectors_per_cluster: u8,
    cluster: u32,
) -> Option<u64> {
    if cluster < 2 || u64::from(cluster) > geometry.count_of_clusters + 1 {
        return None;
    }
    Some(geometry.first_data_sector + u64::from(cluster - 2) * u64::from(sectors_per_cluster))
}

#[cfg(test)]
mod wave3_fat_bpb_tests {
    use super::*;

    fn fat32_bpb() -> FatBpb {
        FatBpb {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            reserved_sectors: 32,
            num_fats: 2,
            root_entry_count: 0,
            total_sectors_16: 0,
            fat_size_16: 0,
            total_sectors_32: 2_000_000,
            fat_size_32: 2000,
            media: 0xF8,
        }
    }

    #[test]
    fn fat32_geometry() {
        match fat_bpb_verdict(fat32_bpb()) {
            FatBpbVerdict::Valid(geo) => {
                assert_eq!(geo.kind, FatKind::Fat32);
                assert_eq!(geo.first_data_sector, 32 + 4000);
                assert_eq!(fat_cluster_first_sector(&geo, 8, 2), Some(4032));
                assert_eq!(fat_cluster_first_sector(&geo, 8, 1), None);
            }
            other => panic!("expected valid, got {other:?}"),
        }
    }

    #[test]
    fn crafted_bpbs_refused() {
        let mut bpb = fat32_bpb();
        bpb.bytes_per_sector = 1000;
        assert_eq!(fat_bpb_verdict(bpb), FatBpbVerdict::RefuseBadSectorSize);
        let mut bpb = fat32_bpb();
        bpb.sectors_per_cluster = 3;
        assert_eq!(fat_bpb_verdict(bpb), FatBpbVerdict::RefuseBadClusterSize);
        let mut bpb = fat32_bpb();
        bpb.num_fats = 0;
        assert_eq!(fat_bpb_verdict(bpb), FatBpbVerdict::RefuseNoFats);
        let mut bpb = fat32_bpb();
        bpb.root_entry_count = 512;
        assert_eq!(
            fat_bpb_verdict(bpb),
            FatBpbVerdict::RefuseRootEntriesMismatch
        );
    }

    #[test]
    fn fat16_by_cluster_count() {
        let bpb = FatBpb {
            bytes_per_sector: 512,
            sectors_per_cluster: 4,
            reserved_sectors: 1,
            num_fats: 2,
            root_entry_count: 512,
            total_sectors_16: 0,
            fat_size_16: 64,
            total_sectors_32: 100_000,
            fat_size_32: 0,
            media: 0xF8,
        };
        match fat_bpb_verdict(bpb) {
            FatBpbVerdict::Valid(geo) => assert_eq!(geo.kind, FatKind::Fat16),
            other => panic!("expected valid, got {other:?}"),
        }
    }
}

// ── Rename / unlink power-off windows (#3687 remainder) ─────────────
// FAT has no journal, so ordering picks the repairable intermediate:
// rename writes the new dirent (flushed) before removing the old, so
// a power cut leaves a duplicate name for fsck, never a lost file;
// unlink-while-open defers cluster freeing until last close (Linux
// fat keeps the inode alive; the on-disk entry is already gone).
pub mod rename_window {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum RenameStep {
        WriteNewDirent,
        FlushDir,
        RemoveOldDirent,
        FlushDirAgain,
    }

    pub fn rename_order(same_directory: bool) -> [RenameStep; 4] {
        // Same-directory rename still goes through the duplicate-name
        // window; only the second flush may be elided by the caller
        // when both entries share a sector — ordering is unchanged.
        let _ = same_directory;
        [
            RenameStep::WriteNewDirent,
            RenameStep::FlushDir,
            RenameStep::RemoveOldDirent,
            RenameStep::FlushDirAgain,
        ]
    }

    /// Clusters of an unlinked-but-open file free only at last close.
    pub fn orphan_clusters_freeable(open_refs: u32, dirent_removed: bool) -> bool {
        dirent_removed && open_refs == 0
    }

    /// FAT copy divergence: copies must agree on allocated clusters;
    /// disagreement after a power cut is reported, never silently
    /// trusted (fsck territory, mount stays read-only if asked).
    pub fn fat_copies_diverged(copy_a_free: u32, copy_b_free: u32) -> bool {
        copy_a_free != copy_b_free
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn windows_are_repairable_side_first() {
            assert_eq!(rename_order(true)[0], RenameStep::WriteNewDirent);
            assert_eq!(rename_order(false)[2], RenameStep::RemoveOldDirent);
            assert!(!orphan_clusters_freeable(1, true));
            assert!(orphan_clusters_freeable(0, true));
            assert!(fat_copies_diverged(10, 11));
            assert!(!fat_copies_diverged(10, 10));
        }
    }
}

// ── FAT power-off remainder (#3687) ─────────────────────────────────
// Barrier ordering for the non-fsync windows, flush mount option,
// discard admission, active-FAT selection and volume poisoning on
// metadata I/O error. FAT has no journal: ordering picks the
// repairable intermediate and a metadata error poisons the volume
// read-only instead of compounding corruption (Linux fat
// errors=remount-ro shape).
pub mod poweroff_remainder {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Step {
        AllocClusters,
        WriteData,
        FlushData,
        WriteFat,
        FlushFat,
        WriteDirent,
        FlushDir,
        FreeClusters,
    }

    /// Grow: data flushed before the FAT chain that exposes it, FAT
    /// flushed before the dirent size that makes it reachable.
    pub fn grow_order() -> [Step; 6] {
        [
            Step::AllocClusters,
            Step::WriteData,
            Step::FlushData,
            Step::WriteFat,
            Step::FlushFat,
            Step::WriteDirent,
        ]
    }

    /// Unlink: dirent removed and flushed before clusters are
    /// freed, so a cut leaks clusters (fsck) instead of leaving a
    /// dirent pointing at reallocated data.
    pub fn unlink_order() -> [Step; 4] {
        [
            Step::WriteDirent,
            Step::FlushDir,
            Step::FreeClusters,
            Step::FlushFat,
        ]
    }

    /// flush mount option: directory metadata is synced after
    /// create/rename/unlink; without it only fsync syncs.
    pub fn sync_dir_after(flush_option: bool, synchronous_mount: bool) -> bool {
        flush_option || synchronous_mount
    }

    /// Discard is issued only for freed runs at least one erase
    /// block and only when the mount asked for it.
    pub fn discard_admissible(
        discard_option: bool,
        freed_clusters: u32,
        erase_block_clusters: u32,
    ) -> bool {
        discard_option && erase_block_clusters > 0 && freed_clusters >= erase_block_clusters
    }

    /// Active FAT from ext_flags: mirroring disabled means only the
    /// selected copy is authoritative; out-of-range selection
    /// falls back to copy 0 rather than trusting garbage.
    pub fn active_fat(mirroring_disabled: bool, selected: u32, fat_count: u32) -> u32 {
        if !mirroring_disabled || fat_count == 0 || selected >= fat_count {
            0
        } else {
            selected
        }
    }

    /// Metadata I/O error poisons the volume: later writes refuse
    /// until remount; data-only errors do not poison.
    pub fn poison_on_error(metadata_error: bool, already_poisoned: bool) -> bool {
        already_poisoned || metadata_error
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn ordering_and_options() {
            assert_eq!(grow_order()[2], Step::FlushData);
            assert_eq!(grow_order()[5], Step::WriteDirent);
            assert_eq!(unlink_order()[1], Step::FlushDir);
            assert_eq!(unlink_order()[2], Step::FreeClusters);
            assert!(sync_dir_after(true, false));
            assert!(sync_dir_after(false, true));
            assert!(!sync_dir_after(false, false));
            assert!(discard_admissible(true, 64, 64));
            assert!(!discard_admissible(true, 8, 64));
            assert!(!discard_admissible(false, 64, 64));
        }
        #[test]
        fn active_fat_and_poison() {
            assert_eq!(active_fat(false, 1, 2), 0);
            assert_eq!(active_fat(true, 1, 2), 1);
            assert_eq!(active_fat(true, 5, 2), 0);
            assert!(poison_on_error(true, false));
            assert!(!poison_on_error(false, false));
            assert!(poison_on_error(false, true));
        }
    }
}
