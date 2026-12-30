// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! exFAT Volume management.
//!
//! Clean-room. Mount reads sector 0, validates the §3.1.2
//! `EXFAT   ` signature + the §3.1.19 `0xAA55` boot signature,
//! decodes the shift fields, then walks the root directory to find
//! the §7.1 Allocation Bitmap entry and the §7.2 Up-case Table
//! entry. The up-case table is decompressed into memory and cached
//! on the volume so all subsequent lookups can do
//! case-insensitive UTF-16 comparison without re-reading it; the
//! bitmap location is cached for the allocator.
//!
//! A volume whose boot-region checksum does not verify, or that has
//! no allocation bitmap, does not mount; one on a read-only device
//! mounts read-only. On a writable
//! volume the first mutation sets `VolumeDirty` in both boot sectors and flushes before touching
//! anything else; `sync` clears it (and restamps `PercentInUse`)
//! after a flush, so a power cut mid-write leaves the volume
//! marked for fsck instead of silently torn. A volume that was dirty
//! when it was mounted is written too, and stays marked, as on Linux.
//! Allocation zeroes new
//! clusters and flushes before the bitmap/FAT publish them, and
//! freeing happens only after the dirent that referenced the
//! clusters is tombstoned and flushed — a cut leaks clusters, it
//! never dangles a name into freed space.
//!
//! References:
//! - exFAT file system specification (Microsoft, 2019),
//!   §3.1 Main Boot Sector, §3.3 FAT, §6 Directory Structure,
//!   §7.1 Allocation Bitmap, §7.2 Up-case Table.
//!   <https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification>

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_block::{BlockDevice, BlockError, BlockOp, BlockRequest, LbaRange, QosHint};
use narf_capabilities::{Cap, Read, Write};
use narf_driver_runtime::DomainId;
use narf_filesystem::writeback::{BackingDevInfo, InodeWritebackOps, LateInodes, WritebackControl};
use narf_filesystem::{DirOps, FsError, FsFuture, FsInstance};
use narf_io::{alloc_staging, register_with_cap, resolve_cap, unregister, DmaBuffer};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use super::boot::{ExfatBootSector, BOOT_SIGNATURE, FIRST_CLUSTER};
use super::dir::{
    entry_type, AllocationBitmapEntry, ExfatTimes, StreamExtensionEntry, UpcaseTableEntry,
    DIR_ENTRY_SIZE,
};
use super::fat::{self, FatEntry};
use super::node::ExfatNodeState;
use super::upcase::UpcaseTable;

/// The largest sector (§3.1.13).
const MAX_SECTOR_BYTES: usize = 4096;

/// VolumeFlags (§3.1.13): the second of two FATs is the active one.
const ACTIVE_FAT: u16 = 1 << 0;
/// VolumeFlags: the volume was not unmounted after its last change.
const VOLUME_DIRTY: u16 = 1 << 1;

/// How many clusters of a contiguous file are listed on a device that holds
/// fewer: a volume can claim more than its device has.
const MAX_LISTED_PAST_DEVICE: u32 = 1 << 20;

/// Cap → DmaBuffer pair owned by an ExfatVolume. Mirrors the
/// `VolumeIo` pattern from the FAT driver. The cap is minted ONCE
/// at `mount()` via `narf_io::register_with_cap`; never call
/// `Cap::bootstrap_with` from a hot path (per the project's hot-path
/// caveat).
#[derive(Debug)]
struct VolumeIo {
    /// Owning `Write` cap; reads derive a `Read` cap on the fly
    /// (which doesn't bump the registry epoch).
    cap: Cap<DmaBuffer, Write>,
    /// The volume's sector size, which can be larger than the device's block
    /// (`exfat_calibrate_blocksize`). Sector numbers are the volume's
    /// everywhere above the request itself.
    lbs: usize,
    /// Device blocks in one sector.
    blocks_per_sector: u32,
}

impl VolumeIo {
    fn buffer(&self) -> Option<Arc<DmaBuffer>> {
        resolve_cap(&self.cap)
    }

    /// The request for the sector `lba`. `InvalidRange` for one past the end
    /// of `device`: a volume can be longer than the device it is on.
    fn request<B: BlockDevice>(
        &self,
        device: &B,
        op: BlockOp,
        lba: u64,
    ) -> Result<BlockRequest, FsError> {
        let ratio = u64::from(self.blocks_per_sector);
        if lba >= device.capacity_blocks() / ratio {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        Ok(BlockRequest {
            op,
            lba: lba * ratio,
            blocks: self.blocks_per_sector,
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

/// Mounted exFAT volume. All on-disk geometry is decoded once at
/// mount and cached as plain fields; the up-case table is loaded
/// once and shared.
#[derive(Debug)]
pub struct ExfatVolume<B: BlockDevice> {
    pub device: Arc<B>,
    pub boot: ExfatBootSector,
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub bytes_per_cluster: u32,
    /// Heap clusters that lie whole on the device
    /// ([`ExfatBootSector::clusters_on_device`]): a chain is never longer,
    /// and no other cluster is allocated.
    clusters_on_device: u32,
    /// Cached up-case table (decompressed). REQUIRED for correct
    /// case-insensitive name comparison — populated during mount.
    pub upcase: Arc<UpcaseTable>,
    pub domain: DomainId,
    pub self_weak: TcbWeak<ExfatVolume<B>>,
    io: IrqSafeSpinLock<VolumeIo>,
    /// The superblock's `st_dev`, allocated at mount.
    pub dev: u64,
    /// Minutes subtracted from a timestamp WITHOUT a valid UTC-offset
    /// byte (Linux `exfat_tz_offset`), from `time_offset=`.
    ///
    /// LINUX-GAP: `sys_tz` has no NARF equivalent (the kernel keeps no
    /// timezone), so without `time_offset=` such fields decode as UTC —
    /// which is what Linux does with `tz_minuteswest = 0`.
    pub tz_offset_min: i64,
    /// `exfat_sb_info::options`: the ownership and permission model, which
    /// for exFAT lives entirely in the mount options.
    pub opts: crate::mount_opts::ExfatOpts,
    /// The root directory's times: the mount time, as Linux's
    /// `exfat_read_root` stamps it (the root has no file entry).
    pub(crate) root_id: Arc<FileId>,
    /// Serialises every operation that reads or mutates directory
    /// state (lookup, enumerate, read, and all mutators) so a scan
    /// never observes a half-written entry group and two mutators
    /// never interleave bitmap/FAT/dirent updates. Async mutex:
    /// held across block I/O awaits.
    pub write_lock: Mutex<()>,
    /// §7.1 Allocation Bitmap location, cached at mount.
    pub bitmap_first_cluster: u32,
    pub bitmap_len: u64,
    /// Whether the device can be written.
    pub writable: bool,
    /// `errors=remount-ro` poison: set on the first critical I/O
    /// error during a mutation; writes then refuse with `ReadOnly`.
    poisoned: AtomicBool,
    /// Whether this mount has `VolumeDirty` set on disk. Set by
    /// the first mutation, cleared by `sync`.
    dirty_on_disk: AtomicBool,
    /// Whether the volume was dirty when it was mounted: only fsck
    /// clears that (`exfat_sb_info::vol_flags_persistent`).
    mounted_dirty: bool,
    /// Content-generation counters for the generic page cache (the
    /// FAT construction, #668/#681). A key's value is assigned on
    /// first read and bumped ahead of every content mutation of
    /// that entry (write, truncate, unlink, rename, slot reuse),
    /// so retained pages from before a mutation never match.
    /// Volume scope keyed by the entry's slot position outlives the
    /// nodes of a file; one that is removed has its own ([`FileId`]).
    cache_generations: IrqSafeSpinLock<CacheGenerations>,
    /// Which file has its entry at a slot position, for the files that
    /// something holds a node of ([`FileId`]).
    file_ids: IrqSafeSpinLock<BTreeMap<u64, Weak<FileId>>>,
    /// Files that lost their entry and may still have clusters.
    removed: Arc<RemovedFiles>,
    /// `st_ino` of the next file that is removed while it is open (see
    /// [`Place::Removed`]).
    next_removed_ino: AtomicU32,
    /// Files whose times are not written yet, each kept until they are
    /// (`mark_inode_dirty`).
    dirty_times: IrqSafeSpinLock<TcbQueue<Arc<FileId>>>,
    /// The directories that went to another directory since the mount, by first
    /// cluster, each with the `ancestors` of the directory that it is in now.
    /// The list in a node is that of its lookup. Changed under `write_lock`.
    moved_dirs: IrqSafeSpinLock<BTreeMap<u32, Vec<u32>>>,
    /// Volume-wide generation fold (#681): bumping it invalidates
    /// every retained page on the volume at once. Per-file bumps
    /// ([`ExfatVolume::bump_cache_generation`]) are the write
    /// path's normal tool; the epoch remains as the coarse hammer
    /// and is bumped once when the volume first becomes dirty in a
    /// mount, covering any page retained from the read-only phase.
    writable_epoch: AtomicU64,
}

/// Root-directory metadata gathered at mount.
struct RootMetadata {
    upcase: UpcaseTable,
    bitmap: (u32, u64),
}

/// Names one file for as long as something holds this, by its address: the
/// position of the file's entry changes with a rename, and another file can get
/// the old one.
///
/// It has the file's times as well, which one open node has to see change by
/// another, and by a read that nothing is written for yet.
///
/// The clusters of a file that is removed are free once nothing holds this any
/// more (`exfat_evict_inode`).
#[derive(Debug)]
pub(crate) struct FileId {
    state: IrqSafeSpinLock<FileState>,
    /// What its nodes know of it. They read the entry again before they do
    /// anything.
    node: Arc<IrqSafeSpinLock<ExfatNodeState>>,
    /// Counted in [`RemovedFiles::open_count`].
    counted: AtomicBool,
    removed: Arc<RemovedFiles>,
}

/// Where a file's entry is.
#[derive(Copy, Clone, Debug)]
pub(crate) enum Place {
    /// The root has none.
    Root,
    At {
        /// The volume-wide position of its first slot.
        slot: u64,
        home: Home,
    },
    /// Nowhere: the file is removed. What its entry said, and what is known by
    /// the position of the entry, is its own now: another file can get the
    /// slot. Its number counts down from the end of 32 bits, where only a
    /// volume of 128 GiB has entries.
    Removed {
        ino: u64,
        generation: u64,
        stream: Stream,
    },
}

/// What an entry says of the clusters and the attributes of its file.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Stream {
    pub attrs: u16,
    pub first_cluster: u32,
    pub data_length: u64,
    pub valid_data_length: u64,
    pub no_fat_chain: bool,
}

/// The files that lost their entry.
#[derive(Debug)]
struct RemovedFiles {
    /// Those that something still has a node of.
    open: IrqSafeSpinLock<TcbChunks<Weak<FileId>>>,
    /// How many of them have not given up their clusters.
    open_count: AtomicUsize,
    /// The clusters of each of the others that has any, to be freed.
    streams: IrqSafeSpinLock<TcbChunks<Stream>>,
    /// The flusher's side of the volume. It frees what waits here, and writes
    /// the times that wait.
    late_inodes: LateInodes,
}

impl RemovedFiles {
    fn new(late_inodes: LateInodes) -> Self {
        Self {
            open: IrqSafeSpinLock::new(TcbChunks::new()),
            open_count: AtomicUsize::new(0),
            streams: IrqSafeSpinLock::new(TcbChunks::new()),
            late_inodes,
        }
    }

    /// Whether one still has clusters, or may have (`s_remove_count`).
    fn any(&self) -> bool {
        self.open_count.load(Ordering::Acquire) != 0 || !self.streams.lock().is_empty()
    }
}

#[derive(Copy, Clone, Debug)]
struct FileState {
    place: Place,
    times: ExfatTimes,
    /// The entry does not have the times yet.
    dirty: bool,
    /// It is in [`ExfatVolume::dirty_times`].
    queued: bool,
}

/// Where a file's entry is: the stream of its directory, and the index in it.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Home {
    pub first_cluster: u32,
    pub no_fat_chain: bool,
    pub data_length: u64,
    pub index: u32,
}

impl Drop for FileId {
    /// `iput_final` -> `exfat_evict_inode`. Dropping cannot do I/O, so the
    /// flusher frees the clusters of a removed file, or a sync, or whatever
    /// needs clusters before that.
    fn drop(&mut self) {
        if self.is_removed() {
            self.give_up_clusters();
        }
    }
}

impl FileId {
    fn new(
        place: Place,
        node: ExfatNodeState,
        times: ExfatTimes,
        removed: &Arc<RemovedFiles>,
    ) -> Self {
        Self {
            state: IrqSafeSpinLock::new(FileState {
                place,
                times,
                dirty: false,
                queued: false,
            }),
            node: Arc::new(IrqSafeSpinLock::new(node)),
            counted: AtomicBool::new(false),
            removed: Arc::clone(removed),
        }
    }

    /// The state that every node of the file shares.
    pub fn node(&self) -> Arc<IrqSafeSpinLock<ExfatNodeState>> {
        Arc::clone(&self.node)
    }

    pub fn place(&self) -> Place {
        self.state.lock().place
    }

    /// Whether the file or directory was removed (`IS_DEADDIR`).
    pub fn is_removed(&self) -> bool {
        matches!(self.place(), Place::Removed { .. })
    }

    /// What the entry of a removed file would say from now on.
    pub fn set_removed_stream(&self, new: Stream) {
        if let Place::Removed { stream, .. } = &mut self.state.lock().place {
            *stream = new;
        }
    }

    /// Leave the clusters of a removed file to be freed. A node that is left
    /// over finds the file empty.
    fn give_up_clusters(&self) {
        let given = match &mut self.state.lock().place {
            Place::Removed { stream, .. } => {
                let empty = Stream {
                    attrs: stream.attrs,
                    ..Stream::default()
                };
                core::mem::replace(stream, empty)
            }
            _ => return,
        };
        if given.first_cluster >= FIRST_CLUSTER {
            self.removed.streams.lock().push(given);
            self.removed.late_inodes.mark_dirty();
        }
        if self.counted.swap(false, Ordering::AcqRel) {
            self.removed.open_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn times(&self) -> ExfatTimes {
        self.state.lock().times
    }

    pub fn change_times(&self, change: impl FnOnce(&mut ExfatTimes)) {
        let mut state = self.state.lock();
        let before = state.times;
        change(&mut state.times);
        state.dirty |= before.mtime_ns != state.times.mtime_ns
            || before.shown_atime() != state.times.shown_atime();
    }

    /// The times for an entry that is about to be written.
    pub fn take_times(&self) -> ExfatTimes {
        let mut state = self.state.lock();
        state.dirty = false;
        state.times
    }

    /// It was not.
    pub fn times_not_written(&self) {
        self.state.lock().dirty = true;
    }
}

/// Content-generation counters for one volume (the FAT construction).
/// A key's first read draws a fresh volume-wide tick; a mutation of
/// that entry draws another. A generation therefore names one file
/// *instance* at one content version: two different files (or two
/// versions of one file) never hold the same value, so a retained
/// page's recorded generation can only ever match the content that
/// published it.
#[derive(Debug)]
struct CacheGenerations {
    values: BTreeMap<u64, u64>,
    /// Next tick to issue. Starts at 1: 0 is never a real generation,
    /// so a key with no entry yet cannot alias an issued one.
    next_tick: u64,
}

impl CacheGenerations {
    fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            next_tick: 1,
        }
    }

    /// The generation for `key`, assigned on first read.
    fn value(&mut self, key: u64) -> u64 {
        match self.values.get(&key) {
            Some(&generation) => generation,
            None => {
                let generation = self.fresh_tick();
                self.values.insert(key, generation);
                generation
            }
        }
    }

    fn fresh_tick(&mut self) -> u64 {
        let tick = self.next_tick;
        self.next_tick = self.next_tick.wrapping_add(1);
        if self.next_tick == 0 {
            self.next_tick = 1;
        }
        tick
    }
}

impl<B: BlockDevice + 'static> ExfatVolume<B> {
    /// Mount an exFAT volume. Reads sector 0, validates the
    /// signatures, walks the root directory cluster chain to load
    /// the up-case table, and returns a ready-to-use Arc.
    pub async fn mount(device: Arc<B>, domain: DomainId) -> Result<TcbArc<Self>, FsError> {
        // A kernel-internal mount has no mounting task: init's ids and
        // `init_fs.umask`, as Linux's own early mounts get.
        Self::mount_with_opts(
            device,
            domain,
            crate::mount_opts::ExfatOpts::defaults(0, 0, 0o022),
        )
        .await
    }

    /// `exfat_fill_super` with the options the mount was given.
    pub async fn mount_with_opts(
        device: Arc<B>,
        domain: DomainId,
        opts: crate::mount_opts::ExfatOpts,
    ) -> Result<TcbArc<Self>, FsError> {
        let lbs = device.logical_block_size() as usize;
        let buffer = alloc_staging(lbs.max(MAX_SECTOR_BYTES), domain)
            .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
        let cap = register_with_cap(buffer);
        let mut io = VolumeIo {
            cap,
            lbs,
            blocks_per_sector: 1,
        };

        // §3.1 Main Boot Sector.
        let mut boot_bytes = vec![0u8; lbs];
        Self::read_sector_into(&*device, &io, 0, &mut boot_bytes).await?;

        // §3.1.19 — trailing 0xAA55.
        if u16::from_le_bytes([boot_bytes[510], boot_bytes[511]]) != BOOT_SIGNATURE {
            return Err(FsError::InvalidData);
        }

        let boot: ExfatBootSector =
            // SAFETY: `ExfatBootSector` is `#[repr(C, packed)]` and
            // covers the leading bytes of an exFAT main boot sector
            // exactly per §3.1; we just read those bytes off disk into
            // a heap buffer we own.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe { core::ptr::read_unaligned(boot_bytes.as_ptr() as *const ExfatBootSector) };

        if !boot.has_exfat_signature() || !boot.is_zeroed_bpb() {
            return Err(FsError::InvalidData);
        }

        // Of two FATs the first is used and the second written along
        // with it, as on Linux. When VolumeFlags says that the second is
        // the active one, the first has stale chains (#3687): refuse
        // rather than trust them.
        let volume_flags = boot.volume_flags;
        match boot.number_of_fats {
            2 if volume_flags & ACTIVE_FAT != 0 => return Err(FsError::Unsupported),
            1 | 2 => {}
            _ => return Err(FsError::InvalidData),
        }

        if !boot.shifts_in_range() {
            return Err(FsError::InvalidData);
        }

        let bytes_per_sector = boot.bytes_per_sector();
        let sectors_per_cluster = boot.sectors_per_cluster();
        let bytes_per_cluster = boot.bytes_per_cluster();
        if !boot.regions_in_range() {
            return Err(FsError::InvalidData);
        }
        // `exfat_calibrate_blocksize`: a sector smaller than the device's
        // block is `-EIO`; with a larger one the boot sector is read again,
        // whole.
        if (bytes_per_sector as usize) < lbs {
            return Err(FsError::Io(BlockError::IOError));
        }
        if bytes_per_sector as usize > lbs {
            io.blocks_per_sector = (bytes_per_sector as usize / lbs) as u32;
            io.lbs = bytes_per_sector as usize;
            boot_bytes.resize(io.lbs, 0);
            Self::read_sector_into(&*device, &io, 0, &mut boot_bytes).await?;
        }
        let device_sectors = device.capacity_blocks() / u64::from(io.blocks_per_sector);
        let clusters_on_device = boot.clusters_on_device(device_sectors);

        // Verify the boot-region checksum (§3.4), then walk the root
        // directory once to find the up-case table (§7.2) and the
        // allocation bitmap (§7.1).
        Self::verify_boot_checksum(&*device, &io, &boot_bytes).await?;
        let root_meta = Self::load_root_metadata(&*device, &io, &boot).await?;
        let writable = !device.is_read_only();
        let (bitmap_first_cluster, bitmap_len) = root_meta.bitmap;

        let dev = narf_filesystem::inode_id::alloc_anon_dev();
        let now = narf_time::now_wall().as_nanos().max(0) as u64;
        Ok(TcbArc::new_cyclic(|self_weak: &TcbWeak<Self>| {
            let removed = Arc::new(RemovedFiles::new(LateInodes::new(
                &alloc::format!("exfat-{dev}"),
                self_weak.clone(),
            )));
            ExfatVolume {
                device,
                boot,
                bytes_per_sector,
                sectors_per_cluster,
                bytes_per_cluster,
                clusters_on_device,
                upcase: Arc::new(root_meta.upcase),
                domain,
                self_weak: self_weak.clone(),
                io: IrqSafeSpinLock::new(io),
                dev,
                tz_offset_min: opts.tz_offset_min as i64,
                opts,
                root_id: Arc::new(FileId::new(
                    Place::Root,
                    ExfatNodeState::root(boot.first_cluster_of_root_directory, &opts),
                    ExfatTimes::root_at(now),
                    &removed,
                )),
                write_lock: Mutex::new(()),
                bitmap_first_cluster,
                bitmap_len,
                writable,
                poisoned: AtomicBool::new(false),
                dirty_on_disk: AtomicBool::new(false),
                mounted_dirty: volume_flags & VOLUME_DIRTY != 0,
                cache_generations: IrqSafeSpinLock::new(CacheGenerations::new()),
                file_ids: IrqSafeSpinLock::new(BTreeMap::new()),
                removed,
                next_removed_ino: AtomicU32::new(u32::MAX),
                dirty_times: IrqSafeSpinLock::new(TcbQueue::new()),
                moved_dirs: IrqSafeSpinLock::new(BTreeMap::new()),
                writable_epoch: AtomicU64::new(0),
            }
        }))
    }

    /// Drain the device cache (#3687), then — if this mount set
    /// `VolumeDirty` — clear it and restamp `PercentInUse` in both
    /// boot sectors and flush again. All metadata writes are
    /// write-through, so after the first flush the on-disk state
    /// is exactly the in-memory state and the volume is clean; a
    /// later mutation re-sets the dirty bit before touching
    /// anything. A volume that mounted dirty is never marked clean
    /// here: only fsck earns that.
    ///
    /// The clusters of removed files go first.
    ///
    /// The caller holds the write lock.
    pub async fn sync(&self) -> Result<(), FsError> {
        self.free_removed_locked().await;
        // The first error, after all had their turn.
        let mut times = Ok(());
        while let Some(written) = self.write_a_time_locked().await {
            times = times.and(written);
        }
        self.device.flush_result().await.map_err(FsError::Io)?;
        if self.dirty_on_disk.load(Ordering::Relaxed) {
            let percent = match self.count_used_clusters().await {
                Ok(used) if self.boot.cluster_count > 0 => {
                    ((u64::from(used) * 100) / u64::from(self.boot.cluster_count)) as u8
                }
                _ => 0xFF,
            };
            self.write_volume_flags(self.mounted_dirty, percent).await?;
            self.device.flush_result().await.map_err(FsError::Io)?;
            self.dirty_on_disk.store(false, Ordering::Relaxed);
        }
        times
    }

    /// Flush the device cache, reporting failure — the barrier
    /// between publish-order steps.
    pub async fn sync_flush(&self) -> Result<(), FsError> {
        self.device.flush_result().await.map_err(FsError::Io)
    }

    /// `sync_filesystem`: [`Self::sync`] with the clusters of every file that
    /// was removed and is not open. What is there to write does not wait for
    /// them.
    pub(crate) async fn sync_fs(&self) -> Result<(), FsError> {
        let result = {
            let _guard = self.write_lock.lock().await;
            self.sync().await
        };
        if self.wait_removed().await {
            let _guard = self.write_lock.lock().await;
            return result.and(self.sync().await);
        }
        result
    }

    /// Gate every mutation: refuse on a read-only device or an
    /// `errors=remount-ro` poison, and on the first mutation of
    /// the mount set `VolumeDirty` (both boot sectors) and flush
    /// it durable before anything else moves, bumping the writable
    /// epoch so pages retained from the read-only phase cannot be
    /// served against mutated content.
    pub async fn ensure_writable(&self) -> Result<(), FsError> {
        if !self.writable || self.poisoned.load(Ordering::Relaxed) {
            return Err(FsError::ReadOnly);
        }
        if !self.dirty_on_disk.load(Ordering::Relaxed) {
            self.bump_writable_epoch();
            self.write_volume_flags(true, 0xFF).await?;
            self.device.flush_result().await.map_err(FsError::Io)?;
            self.dirty_on_disk.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Stamp `VolumeDirty`/`PercentInUse` into the main and backup
    /// boot sectors (§3.1.13/§3.1.17; both fields are excluded
    /// from the §3.4 boot checksum, so it stays valid).
    async fn write_volume_flags(&self, dirty: bool, percent: u8) -> Result<(), FsError> {
        for lba in [0u64, 12] {
            let mut sector = vec![0u8; self.bytes_per_sector as usize];
            if self.read_sector(lba, &mut sector).await.is_err() {
                if lba == 0 {
                    return Err(FsError::Io(narf_block::BlockError::IOError));
                }
                continue;
            }
            // Only stamp a sector that is recognisably a boot sector.
            if &sector[3..11] != b"EXFAT   " {
                continue;
            }
            let mut flags = u16::from_le_bytes([sector[106], sector[107]]);
            if dirty {
                flags |= VOLUME_DIRTY;
            } else {
                flags &= !VOLUME_DIRTY;
            }
            sector[106..108].copy_from_slice(&flags.to_le_bytes());
            sector[112] = percent;
            self.write_sector(lba, &sector).await?;
        }
        Ok(())
    }

    /// Apply the `errors=` policy to a mutation's result: an I/O
    /// error poisons the volume read-only under `remount-ro` and
    /// panics under `panic`, as Linux's `exfat_error` does. A
    /// cluster past the end of the device (`InvalidRange`) fails
    /// that one operation only: nothing on the disk is damaged.
    pub fn mutation_result<T>(&self, result: Result<T, FsError>) -> Result<T, FsError> {
        if matches!(result, Err(FsError::Io(error)) if error != BlockError::InvalidRange) {
            match self.opts.errors {
                crate::mount_opts::ErrorsPolicy::Panic => {
                    panic!("exfat: critical I/O error (errors=panic)")
                }
                crate::mount_opts::ErrorsPolicy::RemountRo => {
                    self.poisoned.store(true, Ordering::Relaxed);
                }
                crate::mount_opts::ErrorsPolicy::Continue => {}
            }
        }
        result
    }

    /// The page-cache generation for the file whose entry sits at
    /// slot position `key`: the key's current tick (assigned on
    /// first read, bumped ahead of every mutation of that entry),
    /// folded with the volume's writable epoch.
    pub fn cache_generation(&self, key: u64) -> u64 {
        let tick = self.cache_generations.lock().value(key);
        self.fold_epoch(tick)
    }

    fn fold_epoch(&self, tick: u64) -> u64 {
        tick ^ self
            .writable_epoch
            .load(Ordering::Relaxed)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    /// [`Self::cache_generation`] of a file wherever its entry is, or was.
    pub(crate) fn file_generation(&self, id: &FileId) -> u64 {
        match id.place() {
            Place::Root => self.cache_generation(super::node::EXFAT_ROOT_INO),
            Place::At { slot, .. } => self.cache_generation(slot),
            Place::Removed { generation, .. } => self.fold_epoch(generation),
        }
    }

    /// [`Self::bump_cache_generation`] of a file wherever its entry is, or was.
    pub(crate) fn bump_file_generation(&self, id: &FileId) {
        match id.place() {
            Place::Root => {}
            Place::At { slot, .. } => self.bump_cache_generation(slot),
            Place::Removed { .. } => {
                let tick = self.cache_generations.lock().fresh_tick();
                if let Place::Removed { generation, .. } = &mut id.state.lock().place {
                    *generation = tick;
                }
            }
        }
    }

    /// Advance the writable epoch, invalidating every page retained
    /// from this volume at once (#681). Called by
    /// [`ExfatVolume::ensure_writable`] on the first mutation of a
    /// mount; per-file bumps do the rest.
    pub fn bump_writable_epoch(&self) {
        self.writable_epoch.fetch_add(1, Ordering::Relaxed);
    }

    /// Bump one entry's cache generation ahead of a content
    /// mutation (write/truncate/unlink/rename/slot reuse), so
    /// retained pages from before the mutation never match again.
    /// Bumping before the bytes move covers partial mutations that
    /// end in an error; a spurious bump only costs reuse.
    pub fn bump_cache_generation(&self, key: u64) {
        let mut generations = self.cache_generations.lock();
        let tick = generations.fresh_tick();
        generations.values.insert(key, tick);
    }

    /// The live [`FileId`] of the file whose entry sits at slot position
    /// `slot`, created on first use. Dead entries are pruned as the table
    /// grows.
    ///
    /// `node` and `times` are the entry's. A live id may have newer times. The
    /// caller holds the write lock.
    pub(crate) fn file_id(
        &self,
        slot: u64,
        home: Home,
        node: ExfatNodeState,
        times: ExfatTimes,
    ) -> Arc<FileId> {
        let place = Place::At { slot, home };
        let mut ids = self.file_ids.lock();
        if let Some(id) = ids.get(&slot).and_then(Weak::upgrade) {
            id.state.lock().place = place;
            *id.node.lock() = node;
            return id;
        }
        if ids.len() >= 256 && ids.len().is_power_of_two() {
            ids.retain(|_, id| id.strong_count() != 0);
        }
        let id = Arc::new(FileId::new(place, node, times, &self.removed));
        ids.insert(slot, Arc::downgrade(&id));
        id
    }

    /// The entries at the slot positions `moved.0` are written at `moved.1`
    /// instead, which is `moved.2`: a rename moves one, an exchange two. It
    /// was `now` (`simple_rename_timestamp`).
    pub(crate) fn move_file_ids(&self, moved: &[(u64, u64, Home)], now: u64) {
        let mut ids = self.file_ids.lock();
        // Before any is put back: one can go where the other was.
        let taken: Vec<_> = moved.iter().map(|(from, ..)| ids.remove(from)).collect();
        for ((_, to, home), id) in moved.iter().zip(taken) {
            if let Some(id) = id {
                if let Some(id) = id.upgrade() {
                    let mut state = id.state.lock();
                    state.place = Place::At {
                        slot: *to,
                        home: *home,
                    };
                    state.times.ctime_ns = now;
                }
                ids.insert(*to, id);
            }
        }
    }

    /// The file whose entry was at slot position `slot`, and said `stream` and
    /// `times`, is removed. Whoever has it open sees the times of its removal,
    /// if that sets any. When nothing holds its id any more, the caller
    /// included, its clusters are left to [`Self::free_removed_locked`].
    pub(crate) fn forget_file_id(
        &self,
        slot: u64,
        stream: Stream,
        times: ExfatTimes,
        removed: Option<u64>,
    ) -> Arc<FileId> {
        let place = Place::Removed {
            ino: self.next_removed_ino.fetch_sub(1, Ordering::Relaxed).into(),
            generation: self.cache_generations.lock().fresh_tick(),
            stream,
        };
        self.removed.open_count.fetch_add(1, Ordering::AcqRel);
        let live = self.file_ids.lock().remove(&slot);
        let id = match live.and_then(|id| id.upgrade()) {
            Some(id) => {
                {
                    let mut state = id.state.lock();
                    state.place = place;
                    if let Some(now) = removed {
                        state.times.init(now);
                    }
                }
                // They need no writing any more, which would keep the file.
                (self.dirty_times.lock()).retain(|waiting| !Arc::ptr_eq(waiting, &id));
                id
            }
            None => {
                let node = stream.node_state(self.bytes_per_sector, &self.opts);
                Arc::new(FileId::new(place, node, times, &self.removed))
            }
        };
        id.counted.store(true, Ordering::Release);
        let mut open = self.removed.open.lock();
        open.retain(|id| id.strong_count() != 0);
        open.push(Arc::downgrade(&id));
        id
    }

    /// A function of its own so that the queue is not locked over an await.
    fn pop_removed(&self) -> Option<Stream> {
        self.removed.streams.lock().pop()
    }

    fn is_read_only(&self) -> bool {
        use narf_filesystem::sb_flags;
        let Some(volume) = self.self_weak.upgrade() else {
            return false;
        };
        let volume: TcbArc<dyn FsInstance> = volume;
        sb_flags::of(&volume) & sb_flags::RDONLY != 0
    }

    /// Free the clusters of the files that were removed and that nothing has
    /// open any more (`exfat_evict_inode`). An error keeps nobody from going
    /// on, but counts for `errors=`: what cannot be freed stays allocated, for
    /// fsck to find. The caller holds the write lock.
    pub(crate) async fn free_removed_locked(&self) {
        if self.removed.streams.lock().is_empty()
            || self.is_read_only()
            || self.ensure_writable().await.is_err()
        {
            return;
        }
        while let Some(stream) = self.pop_removed() {
            let _ = self.mutation_result(self.free_stream(stream).await);
        }
    }

    async fn free_stream(&self, stream: Stream) -> Result<(), FsError> {
        let chain = self
            .chain_clusters(
                stream.first_cluster,
                stream.no_fat_chain,
                stream.data_length,
            )
            .await?;
        self.free_cluster_list(&chain).await
    }

    /// Wait for the files that are removed and not open to be gone: a dentry
    /// that is gone holds its file until its grace period ends. `false` if there
    /// is no file to wait for, or none whose clusters could be freed.
    ///
    /// Never with the write lock held. This waits for destructors, one of which
    /// can be writing to a file here, as the last of a filesystem on a loop
    /// device.
    pub(crate) async fn wait_removed(&self) -> bool {
        if !self.removed.any() || self.poisoned.load(Ordering::Relaxed) {
            return false;
        }
        if self.removed.open_count.load(Ordering::Acquire) != 0 {
            narf_rcu::barrier().await;
        }
        true
    }

    /// Whether an operation that found no room is to be done again, since a file
    /// that was removed may have given some back. It has changed nothing: each
    /// allocates before it does anything else.
    pub(crate) async fn try_again<T>(&self, result: &Result<T, FsError>) -> bool {
        matches!(result, Err(FsError::NoSpace)) && self.wait_removed().await
    }

    /// Have the times written if the entry does not have them.
    pub(crate) fn queue_times(&self, id: &Arc<FileId>) {
        {
            let mut state = id.state.lock();
            if !state.dirty || state.queued || !matches!(state.place, Place::At { .. }) {
                return;
            }
            state.queued = true;
        }
        self.dirty_times.lock().push_back(Arc::clone(id));
        self.removed.late_inodes.mark_dirty();
    }

    /// Write the times of one of the files that wait for it, if there is one
    /// (`exfat_write_inode`). What cannot be written is not tried again, as in
    /// Linux. The caller holds the write lock.
    async fn write_a_time_locked(&self) -> Option<Result<(), FsError>> {
        let id = self.dirty_times.lock().pop_front()?;
        let due = {
            let mut state = id.state.lock();
            state.queued = false;
            let dirty = core::mem::take(&mut state.dirty);
            match state.place {
                Place::At { home, .. } if dirty => Some((home, state.times)),
                _ => None,
            }
        };
        Some(match (due, self.self_weak.upgrade()) {
            (Some((home, times)), Some(volume)) => {
                super::node::write_times_locked(volume, home, times).await
            }
            _ => Ok(()),
        })
    }

    /// Whether the directory whose `ancestors` are `dir` is now the one at
    /// `cluster` or below it. The caller holds [`Self::write_lock`].
    pub(crate) fn is_within(&self, dir: &[u32], cluster: u32) -> bool {
        let moved = self.moved_dirs.lock();
        let mut chain = dir;
        let mut jumps = moved.len();
        while let Some((at, above)) = chain.split_last() {
            if *at == cluster {
                return true;
            }
            chain = match moved.get(at) {
                // A way up passes a directory once, unless two of them share a
                // cluster on a damaged volume: nothing moves there.
                Some(_) if jumps == 0 => return true,
                Some(now) => {
                    jumps -= 1;
                    now.as_slice()
                }
                None => above,
            };
        }
        false
    }

    /// The directory at `cluster` is now in the one whose `ancestors` are `dir`.
    pub(crate) fn note_moved_dir(&self, cluster: u32, dir: &[u32]) {
        let dir = dir.to_vec();
        self.moved_dirs.lock().insert(cluster, dir);
    }

    /// What was at `cluster` is removed. Another directory may come to be there.
    pub(crate) fn forget_moved_dir(&self, cluster: u32) {
        self.moved_dirs.lock().remove(&cluster);
    }

    /// LBA of the first sector of `cluster` in the cluster heap.
    /// §3.1.8 fixes ClusterHeapOffset and §3.1.10 fixes the first
    /// valid cluster index at 2. For a cluster known to be in the heap, from
    /// [`Self::chain_clusters`] or the allocator; a number from the disk goes
    /// through [`ExfatBootSector::heap_sector`].
    pub fn first_sector_of_cluster(&self, cluster: u32) -> u64 {
        // Not `u64::MAX`: callers add a sector within the cluster.
        self.boot.heap_sector(cluster).unwrap_or(u64::MAX / 2)
    }

    /// Read one sector into `dst`. `dst.len()` must equal the
    /// volume's sector size.
    pub async fn read_sector(&self, lba: u64, dst: &mut [u8]) -> Result<(), FsError> {
        let lbs = self.io.lock().lbs;
        if dst.len() != lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        // Built under the spinlock, which cannot be held across the await.
        let req = self.io.lock().request(&*self.device, BlockOp::Read, lba)?;
        let completion = self.device.submit(req).await;
        completion.result.map_err(FsError::Io)?;

        let buf = self
            .io
            .lock()
            .buffer()
            .ok_or(FsError::Io(narf_block::BlockError::PermissionDenied))?;
        // SAFETY: Same single-CPU cooperative serialisation as the
        // FAT driver's read_sector — outer spinlock guards the
        // bytes for the duration of the copy.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let src = unsafe { core::slice::from_raw_parts(buf.as_ptr(), lbs) };
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Write one sector (LBS bytes) from `src` to `lba`. Inverse
    /// of `read_sector`.
    pub async fn write_sector(&self, lba: u64, src: &[u8]) -> Result<(), FsError> {
        let lbs = self.io.lock().lbs;
        if src.len() != lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let req = self
            .io
            .lock()
            .request(&*self.device, BlockOp::Write { fua: false }, lba)?;
        // Stage into the DMA buffer.
        {
            let buf = self
                .io
                .lock()
                .buffer()
                .ok_or(FsError::Io(narf_block::BlockError::PermissionDenied))?;
            // SAFETY: same single-CPU cooperative serialisation as
            // read_sector.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let dst = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr(), lbs) };
            dst.copy_from_slice(src);
        }
        let completion = self.device.submit(req).await;
        completion.result.map_err(FsError::Io)?;
        narf_block::stats::account_write(lbs as u64);
        Ok(())
    }

    /// Pre-`Arc` variant of `read_sector` — `mount()` calls this
    /// through a `&VolumeIo` directly because the volume Arc
    /// doesn't exist yet.
    async fn read_sector_into(
        device: &B,
        io: &VolumeIo,
        lba: u64,
        dst: &mut [u8],
    ) -> Result<(), FsError> {
        if dst.len() != io.lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let req = io.request(device, BlockOp::Read, lba)?;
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

    /// Look up the next cluster in a chain via the FAT (§3.3). `EIO` when
    /// `cluster`, or the one its entry links to, is not in the heap (Linux
    /// `exfat_ent_get`).
    pub async fn next_cluster(&self, cluster: u32) -> Result<FatEntry, FsError> {
        let io_err = FsError::Io(narf_block::BlockError::IOError);
        if !self.boot.is_heap_cluster(cluster) {
            return Err(io_err);
        }
        let (sector, byte_in_sector) =
            fat::entry_location(self.boot.fat_offset, self.bytes_per_sector, cluster);
        let lbs = self.io.lock().lbs;
        let mut buf = vec![0u8; lbs];
        self.read_sector(sector, &mut buf).await?;
        match fat::parse_entry(&buf, byte_in_sector) {
            FatEntry::Next(next) if !self.boot.is_heap_cluster(next) => Err(io_err),
            entry => Ok(entry),
        }
    }

    /// Read up to `out.len()` bytes from a cluster chain starting
    /// at `start_cluster`, beginning at byte offset `offset` into
    /// the chain. Honours the §7.6.5 NoFatChain flag: if set, the
    /// data is one contiguous extent of `data_length` bytes and
    /// the FAT is not consulted.
    pub async fn read_chain(
        &self,
        start_cluster: u32,
        no_fat_chain: bool,
        data_length: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, FsError> {
        if start_cluster < 2 || offset >= data_length || out.is_empty() {
            return Ok(0);
        }
        let want = (out.len() as u64).min(data_length - offset);
        let mut total: usize = 0;
        let bytes_per_cluster = self.bytes_per_cluster as u64;
        let lbs = self.bytes_per_sector as u64;

        // Cluster index relative to start_cluster.
        let mut cluster_idx_to_skip = offset / bytes_per_cluster;
        let mut byte_in_cluster = offset % bytes_per_cluster;

        // Resolve the starting cluster — for NoFatChain it's just
        // arithmetic; otherwise walk the FAT. No chain is longer than the
        // clusters there are.
        let io_err = || FsError::Io(narf_block::BlockError::IOError);
        if cluster_idx_to_skip >= u64::from(self.clusters_on_device) {
            return Err(io_err());
        }
        let mut current_cluster = if no_fat_chain {
            u32::try_from(cluster_idx_to_skip)
                .ok()
                .and_then(|skip| start_cluster.checked_add(skip))
                .ok_or_else(io_err)?
        } else {
            let mut c = start_cluster;
            for _ in 0..cluster_idx_to_skip {
                match self.next_cluster(c).await? {
                    FatEntry::Next(n) => c = n,
                    _ => return Err(FsError::Io(narf_block::BlockError::IOError)),
                }
            }
            c
        };
        let _ = &mut cluster_idx_to_skip;

        let lbs_us = lbs as usize;
        let mut sector_buf = vec![0u8; lbs_us];
        let mut remaining = want;
        while remaining > 0 {
            let lba_start = self.boot.heap_sector(current_cluster).ok_or_else(io_err)?;
            while byte_in_cluster < bytes_per_cluster && remaining > 0 {
                let sector_in_cluster = byte_in_cluster / lbs;
                let byte_in_sector = (byte_in_cluster % lbs) as usize;
                let lba = lba_start + sector_in_cluster;
                self.read_sector(lba, &mut sector_buf).await?;
                let n = (remaining as usize).min(lbs_us - byte_in_sector);
                out[total..total + n]
                    .copy_from_slice(&sector_buf[byte_in_sector..byte_in_sector + n]);
                total += n;
                remaining -= n as u64;
                byte_in_cluster += n as u64;
            }
            if remaining > 0 {
                byte_in_cluster = 0;
                if no_fat_chain {
                    current_cluster = current_cluster.checked_add(1).ok_or_else(io_err)?;
                } else {
                    match self.next_cluster(current_cluster).await? {
                        FatEntry::Next(n) => current_cluster = n,
                        _ => break,
                    }
                }
            }
        }
        Ok(total)
    }

    /// Walk the root directory at mount time looking for the
    /// up-case table entry (§7.2) and the allocation bitmap entry
    /// (§7.1). A volume with no up-case entry, or whose table does
    /// not verify, gets the recommended table, as with Linux
    /// `exfat_create_upcase_table`: every formatter writes that one,
    /// so the names already there were hashed with it. A volume with
    /// no bitmap is `InvalidData`, and one whose bitmap is too short
    /// for its clusters `EIO` (Linux `exfat_load_bitmap`).
    async fn load_root_metadata(
        device: &B,
        io: &VolumeIo,
        boot: &ExfatBootSector,
    ) -> Result<RootMetadata, FsError> {
        let io_err = || FsError::Io(narf_block::BlockError::IOError);
        let bps = boot.bytes_per_sector();
        let spc = boot.sectors_per_cluster();
        let mut cluster = boot.first_cluster_of_root_directory;
        let lbs = io.lbs;
        let mut sector_buf = vec![0u8; lbs];
        let mut bitmap: Option<(u32, u64)> = None;
        let mut upcase: Option<UpcaseTable> = None;

        // Scan up to a safe bound (both entries sit very early in
        // the root directory on every well-formed exFAT volume).
        // The bound prevents a runaway loop on a corrupt FAT chain.
        const MAX_SECTORS_TO_SCAN: u32 = 1024;
        let mut sectors_scanned: u32 = 0;
        let mut sector_in_cluster: u32 = 0;

        'scan: while sectors_scanned < MAX_SECTORS_TO_SCAN {
            let lba = boot.heap_sector(cluster).ok_or_else(io_err)? + sector_in_cluster as u64;
            Self::read_sector_into(device, io, lba, &mut sector_buf).await?;

            let entries_per_sector = lbs / DIR_ENTRY_SIZE;
            for slot in 0..entries_per_sector {
                let off = slot * DIR_ENTRY_SIZE;
                let etype = sector_buf[off];
                if etype == entry_type::END_OF_DIRECTORY {
                    break 'scan;
                }
                if etype == entry_type::ALLOCATION_BITMAP && bitmap.is_none() {
                    // SAFETY: 32-byte packed layout from §7.1; the
                    // bytes were just read off disk into a heap
                    // buffer we own.
                    // SAFETY: Valid MMIO bounds or trusted driver environment
                    let bm: AllocationBitmapEntry = unsafe {
                        core::ptr::read_unaligned(
                            sector_buf.as_ptr().add(off) as *const AllocationBitmapEntry
                        )
                    };
                    let first = bm.first_cluster;
                    let len = bm.data_length;
                    bitmap = Some((first, len));
                }
                if etype == entry_type::UPCASE_TABLE && upcase.is_none() {
                    // SAFETY: 32-byte packed layout from §7.2; same
                    // argument as the bitmap entry above.
                    // SAFETY: Valid MMIO bounds or trusted driver environment
                    let entry: UpcaseTableEntry = unsafe {
                        core::ptr::read_unaligned(
                            sector_buf.as_ptr().add(off) as *const UpcaseTableEntry
                        )
                    };
                    let first_cluster = entry.first_cluster;
                    let data_length = entry.data_length;
                    let stored_checksum = entry.table_checksum;
                    let table = Self::read_upcase_stream(
                        device,
                        io,
                        boot,
                        first_cluster,
                        data_length,
                        stored_checksum,
                    )
                    .await?;
                    upcase = Some(table.unwrap_or_else(UpcaseTable::recommended));
                }
                if bitmap.is_some() && upcase.is_some() {
                    break 'scan;
                }
            }

            sector_in_cluster += 1;
            sectors_scanned += 1;
            if sector_in_cluster >= spc {
                sector_in_cluster = 0;
                let (fat_sec, fat_off) = fat::entry_location(boot.fat_offset, bps, cluster);
                Self::read_sector_into(device, io, fat_sec, &mut sector_buf).await?;
                match fat::parse_entry(&sector_buf, fat_off) {
                    FatEntry::Next(n) => cluster = n,
                    _ => break,
                }
            }
        }
        let (first, len) = bitmap.ok_or(FsError::InvalidData)?;
        if len < u64::from(boot.cluster_count).div_ceil(8) {
            return Err(io_err());
        }
        Ok(RootMetadata {
            upcase: upcase.unwrap_or_else(UpcaseTable::recommended),
            bitmap: (first, len),
        })
    }

    /// Verify the §3.4 main boot region checksum: the rotate-add
    /// checksum over sectors 0..11 (excluding the VolumeFlags and
    /// PercentInUse bytes of sector 0, which change without
    /// invalidating it) repeated through sector 11. A mismatch
    /// refuses the mount (Linux `exfat_verify_boot_region`).
    async fn verify_boot_checksum(
        device: &B,
        io: &VolumeIo,
        sector0: &[u8],
    ) -> Result<(), FsError> {
        let lbs = io.lbs;
        let mut checksum: u32 = 0;
        let feed = |bytes: &[u8], skip: &[usize], checksum: &mut u32| {
            for (i, &b) in bytes.iter().enumerate() {
                if skip.contains(&i) {
                    continue;
                }
                *checksum = ((*checksum & 1) << 31)
                    .wrapping_add(*checksum >> 1)
                    .wrapping_add(u32::from(b));
            }
        };
        feed(sector0, &[106, 107, 112], &mut checksum);
        let mut buf = vec![0u8; lbs];
        for lba in 1..11u64 {
            Self::read_sector_into(device, io, lba, &mut buf).await?;
            feed(&buf, &[], &mut checksum);
        }
        Self::read_sector_into(device, io, 11, &mut buf).await?;
        buf.chunks_exact(4)
            .all(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == checksum)
            .then_some(())
            .ok_or(FsError::InvalidData)
    }

    /// The up-case table whose stream starts at `start_cluster`, or
    /// `None` when it does not verify ([`UpcaseTable::load`]). (Pre-Arc
    /// helper used at mount time.) No more is read than the longest
    /// table has. A stream that runs past the end of the device is
    /// `EIO`, as is one of no bytes, whose length Linux takes for the
    /// largest there is.
    async fn read_upcase_stream(
        device: &B,
        io: &VolumeIo,
        boot: &ExfatBootSector,
        start_cluster: u32,
        data_length: u64,
        stored_checksum: u32,
    ) -> Result<Option<UpcaseTable>, FsError> {
        let lbs = io.lbs;
        let bps = boot.bytes_per_sector();
        let spc = boot.sectors_per_cluster();
        let device_sectors = device.capacity_blocks() / u64::from(io.blocks_per_sector);
        let last_sector = boot
            .heap_sector(start_cluster)
            .and_then(|first| first.checked_add(data_length.checked_sub(1)? / u64::from(bps)));
        if last_sector.is_none_or(|last| last >= device_sectors) {
            return Err(FsError::Io(BlockError::IOError));
        }
        let data_length = data_length.min(super::upcase::MAX_STREAM_BYTES);
        let mut bytes = vec![0u8; data_length as usize];
        let mut written: u64 = 0;
        let mut cluster = start_cluster;
        let mut sector_buf = vec![0u8; lbs];
        while written < data_length {
            let lba_start = boot
                .heap_sector(cluster)
                .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
            for s in 0..spc as u64 {
                if written >= data_length {
                    break;
                }
                Self::read_sector_into(device, io, lba_start + s, &mut sector_buf).await?;
                let n = ((data_length - written) as usize).min(lbs);
                bytes[written as usize..written as usize + n].copy_from_slice(&sector_buf[..n]);
                written += n as u64;
            }
            if written < data_length {
                let (fat_sec, fat_off) = fat::entry_location(boot.fat_offset, bps, cluster);
                Self::read_sector_into(device, io, fat_sec, &mut sector_buf).await?;
                match fat::parse_entry(&sector_buf, fat_off) {
                    FatEntry::Next(n) => cluster = n,
                    _ => break,
                }
            }
        }
        bytes.truncate(written as usize);
        Ok(UpcaseTable::load(&bytes, stored_checksum))
    }

    // ── Bitmap allocator (§7.1) ─────────────────────────────────

    /// Read one cluster from the cluster heap into `dst`.
    /// `dst.len()` must equal `self.bytes_per_cluster`.
    pub async fn read_cluster(&self, cluster: u32, dst: &mut [u8]) -> Result<(), FsError> {
        if dst.len() != self.bytes_per_cluster as usize {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let lba_start = self
            .boot
            .heap_sector(cluster)
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let lbs = self.bytes_per_sector as usize;
        for s in 0..self.sectors_per_cluster as u64 {
            let off = (s as usize) * lbs;
            self.read_sector(lba_start + s, &mut dst[off..off + lbs])
                .await?;
        }
        Ok(())
    }

    /// Write one cluster from `src` to the cluster heap. Inverse of
    /// `read_cluster`.
    pub async fn write_cluster(&self, cluster: u32, src: &[u8]) -> Result<(), FsError> {
        if src.len() != self.bytes_per_cluster as usize {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let lba_start = self
            .boot
            .heap_sector(cluster)
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let lbs = self.bytes_per_sector as usize;
        for s in 0..self.sectors_per_cluster as u64 {
            let off = (s as usize) * lbs;
            self.write_sector(lba_start + s, &src[off..off + lbs])
                .await?;
        }
        Ok(())
    }

    /// Write a FAT entry — used when extending a cluster chain.
    /// §3.3: each FAT entry is a 4-byte little-endian cluster
    /// number; `value` may be a next-cluster pointer or one of the
    /// §3.3.1 sentinels (`FAT_END_OF_CHAIN`, `FAT_BAD_CLUSTER`). A
    /// second FAT gets the same sector (`exfat_mirror_bh`).
    pub async fn write_fat_entry(&self, cluster: u32, value: u32) -> Result<(), FsError> {
        let (sector, byte_in_sector) =
            fat::entry_location(self.boot.fat_offset, self.bytes_per_sector, cluster);
        let lbs = self.io.lock().lbs;
        let mut buf = vec![0u8; lbs];
        self.read_sector(sector, &mut buf).await?;
        buf[byte_in_sector..byte_in_sector + 4].copy_from_slice(&value.to_le_bytes());
        self.write_sector(sector, &buf).await?;
        if self.boot.number_of_fats == 2 {
            let mirror = sector + u64::from(self.boot.fat_length);
            self.write_sector(mirror, &buf).await?;
        }
        Ok(())
    }

    /// Allocate `n` contiguous clusters from the §7.1 Allocation
    /// Bitmap, mark them used, and return the starting cluster
    /// number. Uses a first-fit scan over the bitmap stream. Sets
    /// the new clusters' FAT entries to either `next` (chain) or
    /// `FAT_END_OF_CHAIN` (last).
    ///
    /// On exFAT bit 0 of the bitmap corresponds to cluster 2 (the
    /// first valid data cluster per §3.1.10). Returns
    /// `FsError::NoSpace` when no run of `n` clusters is free on the
    /// device.
    pub async fn alloc_clusters(&self, n: u32) -> Result<u32, FsError> {
        if n == 0 {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let (bm_first, bm_len) = self
            .locate_bitmap()
            .await?
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let bytes_per_cluster = self.bytes_per_cluster as u64;
        let cluster_count = self.clusters_on_device;
        // Stream the bitmap one cluster at a time.
        let mut buf = vec![0u8; self.bytes_per_cluster as usize];
        let mut run_start: Option<u32> = None;
        let mut run_len: u32 = 0;
        let mut bm_cluster = bm_first;
        let mut bm_off: u64 = 0;
        while bm_off < bm_len {
            self.read_cluster(bm_cluster, &mut buf).await?;
            let to_consume = ((bm_len - bm_off) as usize).min(buf.len());
            for (byte_idx, &byte) in buf.iter().enumerate().take(to_consume) {
                for bit in 0..8u32 {
                    let bit_index = (bm_off as u32 * 8) + byte_idx as u32 * 8 + bit;
                    if bit_index >= cluster_count {
                        break;
                    }
                    let cluster = bit_index + 2; // §3.1.10
                    let used = (byte >> bit) & 1 != 0;
                    if used {
                        run_start = None;
                        run_len = 0;
                    } else {
                        if run_start.is_none() {
                            run_start = Some(cluster);
                        }
                        run_len += 1;
                        if run_len == n {
                            // Found enough. Zero and flush before
                            // the bitmap/FAT publish the run
                            // (write_barrier publish order), then
                            // mark used, chain in the FAT, flush.
                            let start = run_start.unwrap();
                            let zeros = vec![0u8; self.bytes_per_cluster as usize];
                            for i in 0..n {
                                self.write_cluster(start + i, &zeros).await?;
                            }
                            self.device.flush_result().await.map_err(FsError::Io)?;
                            self.set_bitmap_range(bm_first, start, n, true).await?;
                            for i in 0..n {
                                let c = start + i;
                                let v = if i + 1 == n {
                                    fat::FAT_END_OF_CHAIN
                                } else {
                                    start + i + 1
                                };
                                self.write_fat_entry(c, v).await?;
                            }
                            self.device.flush_result().await.map_err(FsError::Io)?;
                            return Ok(start);
                        }
                    }
                }
            }
            bm_off += to_consume as u64;
            // Step to next cluster of the bitmap chain.
            if bm_off < bm_len {
                match self.next_cluster(bm_cluster).await? {
                    FatEntry::Next(c) => bm_cluster = c,
                    _ => return Err(FsError::NoSpace),
                }
            }
            let _ = bytes_per_cluster;
        }
        Err(FsError::NoSpace)
    }

    /// `exfat_count_used_clusters`: the set bits of the §7.1 Allocation
    /// Bitmap, one per heap cluster from cluster 2, streamed a cluster at a
    /// time along the bitmap's chain as `alloc_clusters` reads it.
    pub async fn count_used_clusters(&self) -> Result<u32, FsError> {
        let (bm_first, bm_len) = self
            .locate_bitmap()
            .await?
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let cluster_count = self.boot.cluster_count;
        let mut buf = Vec::new();
        buf.try_reserve_exact(self.bytes_per_cluster as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        buf.resize(self.bytes_per_cluster as usize, 0u8);
        let mut bm_cluster = bm_first;
        let mut bm_off: u64 = 0;
        let mut counted = 0u32;
        let mut used = 0u32;
        while bm_off < bm_len && counted < cluster_count {
            self.read_cluster(bm_cluster, &mut buf).await?;
            let to_consume = ((bm_len - bm_off) as usize).min(buf.len());
            for &byte in &buf[..to_consume] {
                let bits = (cluster_count - counted).min(8);
                let mask = if bits == 8 { 0xff } else { (1u8 << bits) - 1 };
                used += (byte & mask).count_ones();
                counted += bits;
                if counted >= cluster_count {
                    break;
                }
            }
            bm_off += to_consume as u64;
            if bm_off < bm_len && counted < cluster_count {
                match self.next_cluster(bm_cluster).await? {
                    FatEntry::Next(c) => bm_cluster = c,
                    _ => return Err(FsError::Io(narf_block::BlockError::IOError)),
                }
            }
        }
        Ok(used)
    }

    /// Mark a contiguous run of clusters used/free in the
    /// allocation bitmap. The bitmap stream is treated as a flat
    /// byte sequence indexed by `(cluster - 2)`-th bit.
    pub async fn set_bitmap_range(
        &self,
        bm_first_cluster: u32,
        start_cluster: u32,
        n: u32,
        used: bool,
    ) -> Result<(), FsError> {
        if start_cluster < 2 {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        // We do this one byte at a time across the bitmap stream;
        // each cluster of the bitmap holds `bytes_per_cluster` bytes
        // (=8*bytes_per_cluster bits = up to that many clusters
        // represented).
        let bytes_per_cluster = self.bytes_per_cluster as u64;
        for offset in 0..n {
            let bit_index = (start_cluster + offset - 2) as u64;
            let byte_offset = bit_index / 8;
            let bit_in_byte = (bit_index % 8) as u8;
            // Locate which cluster of the bitmap stream holds the
            // byte and at what offset within that cluster.
            let bm_cluster_idx = byte_offset / bytes_per_cluster;
            let off_in_cluster = (byte_offset % bytes_per_cluster) as usize;
            // Walk the bitmap chain to the right cluster.
            let mut current = bm_first_cluster;
            for _ in 0..bm_cluster_idx {
                match self.next_cluster(current).await? {
                    FatEntry::Next(c) => current = c,
                    _ => return Err(FsError::Io(narf_block::BlockError::IOError)),
                }
            }
            let mut buf = vec![0u8; self.bytes_per_cluster as usize];
            self.read_cluster(current, &mut buf).await?;
            if used {
                buf[off_in_cluster] |= 1u8 << bit_in_byte;
            } else {
                buf[off_in_cluster] &= !(1u8 << bit_in_byte);
            }
            self.write_cluster(current, &buf).await?;
        }
        Ok(())
    }

    /// Free a cluster chain starting at `start_cluster`. Walks the
    /// FAT, clearing the bitmap and FAT entry of every cluster in
    /// the chain. Idempotent on already-cleared chains.
    pub async fn free_chain(&self, start_cluster: u32) -> Result<(), FsError> {
        let (bm_first, _bm_len) = self
            .locate_bitmap()
            .await?
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let mut current = start_cluster;
        let mut steps = 0u32;
        loop {
            let next = self.next_cluster(current).await?;
            self.set_bitmap_range(bm_first, current, 1, false).await?;
            self.write_fat_entry(current, 0).await?;
            match next {
                FatEntry::Next(c) => current = c,
                FatEntry::EndOfChain | FatEntry::Free => break,
                FatEntry::Bad | FatEntry::Reserved(_) => break,
            }
            steps += 1;
            // Cap the walk so a corrupt chain doesn't loop forever.
            if steps > self.boot.cluster_count {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
        }
        self.device.flush_result().await.map_err(FsError::Io)
    }

    /// The §7.1 Allocation Bitmap location cached at mount, as
    /// the (first_cluster, data_length) pair the allocator reads.
    pub async fn locate_bitmap(&self) -> Result<Option<(u32, u64)>, FsError> {
        if self.bitmap_first_cluster >= 2 {
            Ok(Some((self.bitmap_first_cluster, self.bitmap_len)))
        } else {
            Ok(None)
        }
    }

    /// The clusters of one stream, in order: the contiguous extent
    /// for a `NoFatChain` stream of `data_length` bytes, otherwise
    /// the FAT chain from `first_cluster` (a zero `data_length`
    /// walks the whole chain, which is how directories and the
    /// root are enumerated). Bounded by the heap clusters the device
    /// holds (a contiguous extent by `MAX_LISTED_PAST_DEVICE`, if
    /// that is more) and range checked, so a corrupt FAT cannot loop
    /// or escape the heap.
    pub async fn chain_clusters(
        &self,
        first_cluster: u32,
        no_fat_chain: bool,
        data_length: u64,
    ) -> Result<Vec<u32>, FsError> {
        let io_err = || FsError::Io(narf_block::BlockError::IOError);
        if first_cluster < 2 {
            return Ok(Vec::new());
        }
        if !self.boot.is_heap_cluster(first_cluster) {
            return Err(io_err());
        }
        let want = data_length.div_ceil(u64::from(self.bytes_per_cluster));
        let mut clusters = Vec::new();
        if no_fat_chain {
            // The clusters from `first_cluster` to the end of the heap. Some
            // can be past the end of the device: they are listed, so that the
            // file can be removed, and are `EIO` to read and write.
            let available = (self.boot.cluster_count - (first_cluster - FIRST_CLUSTER))
                .min(self.clusters_on_device.max(MAX_LISTED_PAST_DEVICE));
            let count = u32::try_from(want.max(1))
                .ok()
                .filter(|&count| count <= available)
                .ok_or_else(io_err)?;
            clusters
                .try_reserve_exact(count as usize)
                .map_err(|_| FsError::OutOfMemory)?;
            clusters.extend((0..count).map(|i| first_cluster + i));
            return Ok(clusters);
        }
        let mut current = first_cluster;
        loop {
            // A chain longer than the heap has a loop in it.
            if clusters.len() >= self.clusters_on_device as usize {
                return Err(io_err());
            }
            clusters.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
            clusters.push(current);
            if data_length != 0 && clusters.len() as u64 >= want {
                break;
            }
            match self.next_cluster(current).await? {
                FatEntry::Next(n) => current = n,
                FatEntry::EndOfChain => break,
                _ => return Err(io_err()),
            }
        }
        Ok(clusters)
    }

    /// Allocate `n` clusters (anywhere in the heap; the returned
    /// list is FAT-chained in order and terminated), zeroed and
    /// flushed before the bitmap and FAT publish them, and flushed
    /// again after — the `write_barrier::publish_order` contract.
    /// The caller links the list into a file/dir chain and only
    /// then publishes the dirent. `NoSpace` allocates nothing; it is
    /// also the answer when the only free clusters are past the end of
    /// the device, where nothing can be stored.
    ///
    /// The caller holds the write lock.
    pub async fn alloc_cluster_list(&self, n: u32) -> Result<Vec<u32>, FsError> {
        self.free_removed_locked().await;
        if n == 0 {
            return Ok(Vec::new());
        }
        let (bm_first, bm_len) = self
            .locate_bitmap()
            .await?
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let cluster_count = self.clusters_on_device;
        let mut free: Vec<u32> = Vec::new();
        let mut buf = vec![0u8; self.bytes_per_cluster as usize];
        let mut bm_cluster = bm_first;
        let mut bm_off: u64 = 0;
        while bm_off < bm_len && (free.len() as u32) < n {
            self.read_cluster(bm_cluster, &mut buf).await?;
            let to_consume = ((bm_len - bm_off) as usize).min(buf.len());
            for (byte_idx, &byte) in buf.iter().enumerate().take(to_consume) {
                if byte == 0xFF {
                    continue;
                }
                for bit in 0..8u32 {
                    let bit_index = (bm_off as u32 * 8) + byte_idx as u32 * 8 + bit;
                    if bit_index >= cluster_count {
                        break;
                    }
                    if (byte >> bit) & 1 == 0 {
                        free.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
                        free.push(bit_index + 2);
                        if free.len() as u32 == n {
                            break;
                        }
                    }
                }
                if free.len() as u32 == n {
                    break;
                }
            }
            bm_off += to_consume as u64;
            if bm_off < bm_len && (free.len() as u32) < n {
                match self.next_cluster(bm_cluster).await? {
                    FatEntry::Next(c) => bm_cluster = c,
                    _ => break,
                }
            }
        }
        if (free.len() as u32) < n {
            return Err(FsError::NoSpace);
        }
        // Zero before publish: a cluster must never become reachable
        // holding a previous owner's bytes.
        let zeros = vec![0u8; self.bytes_per_cluster as usize];
        for &cluster in &free {
            self.write_cluster(cluster, &zeros).await?;
        }
        self.device.flush_result().await.map_err(FsError::Io)?;
        self.set_bitmap_bits(&free, true).await?;
        for (i, &cluster) in free.iter().enumerate() {
            let value = if i + 1 == free.len() {
                fat::FAT_END_OF_CHAIN
            } else {
                free[i + 1]
            };
            self.write_fat_entry(cluster, value).await?;
        }
        self.device.flush_result().await.map_err(FsError::Io)?;
        Ok(free)
    }

    /// Free clusters whose dirent has already been unpublished and
    /// flushed by the caller: clear the bitmap bits and FAT
    /// entries, discard if the mount asked, and flush. A power
    /// cut before this leaks the clusters; it cannot dangle.
    pub async fn free_cluster_list(&self, clusters: &[u32]) -> Result<(), FsError> {
        if clusters.is_empty() {
            return Ok(());
        }
        self.set_bitmap_bits(clusters, false).await?;
        for &cluster in clusters {
            self.write_fat_entry(cluster, fat::FAT_FREE).await?;
        }
        if self.opts.discard {
            let ratio = u64::from(self.io.lock().blocks_per_sector);
            for &cluster in clusters {
                if cluster - FIRST_CLUSTER >= self.clusters_on_device {
                    continue;
                }
                self.device
                    .discard(LbaRange {
                        start: self.first_sector_of_cluster(cluster) * ratio,
                        blocks: u64::from(self.sectors_per_cluster) * ratio,
                    })
                    .await;
            }
        }
        self.device.flush_result().await.map_err(FsError::Io)
    }

    /// Set or clear the bitmap bits for `clusters`, batching by
    /// bitmap cluster so each bitmap cluster is read and written
    /// once however many bits it holds.
    pub async fn set_bitmap_bits(&self, clusters: &[u32], used: bool) -> Result<(), FsError> {
        let (bm_first, _bm_len) = self
            .locate_bitmap()
            .await?
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let bytes_per_cluster = u64::from(self.bytes_per_cluster);
        // Group bit positions by bitmap-stream cluster index.
        let mut groups: Vec<(u64, Vec<u64>)> = Vec::new();
        for &cluster in clusters {
            if cluster < 2 {
                continue;
            }
            let bit_index = u64::from(cluster - 2);
            let bm_idx = (bit_index / 8) / bytes_per_cluster;
            match groups.iter_mut().find(|(idx, _)| *idx == bm_idx) {
                Some((_, bits)) => bits.push(bit_index),
                None => groups.push((bm_idx, vec![bit_index])),
            }
        }
        for (bm_idx, bits) in groups {
            let mut current = bm_first;
            for _ in 0..bm_idx {
                match self.next_cluster(current).await? {
                    FatEntry::Next(c) => current = c,
                    _ => return Err(FsError::Io(narf_block::BlockError::IOError)),
                }
            }
            let mut buf = vec![0u8; self.bytes_per_cluster as usize];
            self.read_cluster(current, &mut buf).await?;
            for bit_index in bits {
                let byte_offset = ((bit_index / 8) % bytes_per_cluster) as usize;
                let bit_in_byte = (bit_index % 8) as u8;
                if used {
                    buf[byte_offset] |= 1u8 << bit_in_byte;
                } else {
                    buf[byte_offset] &= !(1u8 << bit_in_byte);
                }
            }
            self.write_cluster(current, &buf).await?;
        }
        Ok(())
    }

    /// Suppress "unused" lint on `StreamExtensionEntry`'s typed
    /// fields when only used through `read_unaligned`.
    #[allow(dead_code)]
    fn _stream_field_anchor(&self, e: &StreamExtensionEntry) -> u64 {
        e.data_length
    }
}

impl<B: BlockDevice + 'static> InodeWritebackOps for ExfatVolume<B> {
    /// Data is written through.
    fn writepages<'a>(&'a self, _wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async { Ok(()) })
    }

    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(narf_memory::context::nofs(async move {
            let mut result = Ok(());
            // Those that come while this runs are for the next time, and others
            // get their turn between two.
            let waiting = self.dirty_times.lock().len();
            for _ in 0..waiting {
                let _guard = self.write_lock.lock().await;
                let Some(written) = self.write_a_time_locked().await else {
                    break;
                };
                result = result.and(self.mutation_result(written));
            }
            let _guard = self.write_lock.lock().await;
            self.free_removed_locked().await;
            result
        }))
    }
}

impl<B: BlockDevice + 'static> FsInstance for ExfatVolume<B> {
    fn bdi(&self) -> Option<TcbArc<BackingDevInfo>> {
        Some(self.removed.late_inodes.bdi())
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        let first_cluster = self.boot.first_cluster_of_root_directory;
        TcbArc::new(super::node::ExfatNode::new_root(
            self.self_weak
                .upgrade()
                .expect("ExfatVolume::root called after drop"),
            first_cluster,
        ))
    }

    fn name(&self) -> &str {
        "exfat"
    }

    fn always_read_only(&self) -> bool {
        !self.writable
    }

    /// `evict_inodes`. No file, working directory or mapping is left, but a
    /// dentry that is gone holds its node until the CPU that dropped it gets
    /// to free it, and the sync that comes next is the last chance to write.
    /// A node that is used after all, by an overlay, finds its file empty.
    fn kill_sb(&self) {
        let open = narf_lib::sync::snapshot_pre_reserved(
            || self.removed.open.lock(),
            |open| open.len(),
            |open, live| live.extend(open.iter().filter_map(Weak::upgrade)),
        );
        for id in open {
            id.give_up_clusters();
        }
    }

    /// `sb_prepare_remount_readonly`: a file that was removed while it is open
    /// is EBUSY, for its last close writes. LINUX-GAP: the options of
    /// `exfat_reconfigure` are refused.
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        use narf_filesystem::sb_flags::RDONLY;
        alloc::boxed::Box::pin(narf_memory::context::nofs(async move {
            if sb_mask & sb_flags & RDONLY != 0 && !self.is_read_only() {
                self.wait_removed().await;
                let _guard = self.write_lock.lock().await;
                // A failure does not stop the remount, as in Linux. After one,
                // `errors=remount-ro` has the volume read-only already.
                let _ = self.sync().await;
                if !self.poisoned.load(Ordering::Relaxed) && self.removed.any() {
                    return Err(FsError::Busy);
                }
            }
            if options.is_empty() {
                return Ok(());
            }
            self.reconfigure(options)
        }))
    }

    /// `exfat_statfs`: cluster-sized blocks, the heap's clusters, the free
    /// ones by the Allocation Bitmap, no inode table, and
    /// `EXFAT_MAX_FILE_LEN * NLS_MAX_CHARSET_SIZE`-byte names.
    fn statfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsStat> {
        alloc::boxed::Box::pin(narf_memory::context::nofs(async move {
            const EXFAT_MAX_FILE_LEN: u32 = 255;
            const NLS_MAX_CHARSET_SIZE: u32 = 6;
            self.wait_removed().await;
            let _guard = self.write_lock.lock().await;
            self.free_removed_locked().await;
            let blocks = u64::from(self.boot.cluster_count);
            let used = u64::from(self.count_used_clusters().await?);
            let free = blocks.saturating_sub(used);
            Ok(narf_filesystem::FsStat {
                blocks,
                blocks_free: free,
                blocks_available: free,
                files: 0,
                files_free: 0,
                block_size: self.bytes_per_cluster,
                name_len: EXFAT_MAX_FILE_LEN * NLS_MAX_CHARSET_SIZE,
                fragment_size: self.bytes_per_cluster,
            })
        }))
    }
}

// ── exFAT write-path gates (#3687) ──────────────────────────────────
// The write path is wired behind these gates: volume lock held
// (`write_lock`), entry-set and boot checksums verified, barrier
// before the dirent that publishes new data, and allocated
// clusters zeroed before they are reachable. This module is the
// pure record of the order that the allocator follows.
pub mod write_barrier {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Step {
        AllocClusters,
        ZeroClusters,
        WriteData,
        FlushData,
        WriteBitmap,
        WriteFat,
        FlushMetadata,
        WriteDirent,
        FlushDir,
    }

    /// Publish order: zeroed data flushed, allocation metadata
    /// flushed, only then the dirent that makes it reachable.
    pub fn publish_order() -> [Step; 9] {
        [
            Step::AllocClusters,
            Step::ZeroClusters,
            Step::WriteData,
            Step::FlushData,
            Step::WriteBitmap,
            Step::WriteFat,
            Step::FlushMetadata,
            Step::WriteDirent,
            Step::FlushDir,
        ]
    }

    /// free_chain ordering: dirent removal is flushed before the
    /// bitmap/FAT release, so a cut leaks clusters, never dangles.
    pub fn free_order() -> [Step; 4] {
        [
            Step::WriteDirent,
            Step::FlushDir,
            Step::WriteBitmap,
            Step::FlushMetadata,
        ]
    }

    /// NoFatChain files have no FAT chain to walk: freeing uses the
    /// contiguous extent only, and a Bad-cluster marker in the
    /// extent refuses the free instead of clearing it.
    pub fn free_admissible(no_fat_chain: bool, extent_contiguous: bool, bad_marker: bool) -> bool {
        !bad_marker && (!no_fat_chain || extent_contiguous)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn ordering_and_free_rules() {
            assert_eq!(publish_order()[1], Step::ZeroClusters);
            assert_eq!(publish_order()[7], Step::WriteDirent);
            assert_eq!(free_order()[1], Step::FlushDir);
            assert!(free_admissible(true, true, false));
            assert!(!free_admissible(true, false, false));
            assert!(!free_admissible(false, true, true));
            assert!(free_admissible(false, false, false));
        }
    }
}
