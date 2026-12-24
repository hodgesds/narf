// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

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
//! Write support is gated at mount (the `write_barrier` verdict):
//! a volume that is dirty, whose boot-region or up-case checksum
//! does not verify, that has no allocation bitmap, that is longer
//! than its device, or that sits on a read-only device mounts
//! read-only rather than risking further damage. On a writable
//! volume the first mutation sets `VolumeDirty` in both boot sectors and flushes before touching
//! anything else; `sync` clears it (and restamps `PercentInUse`)
//! after a flush, so a power cut mid-write leaves the volume
//! marked for fsck instead of silently torn. Allocation zeroes new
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
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_block::{BlockDevice, BlockOp, BlockRequest, LbaRange, QosHint};
use narf_capabilities::{Cap, Read, Write};
use narf_driver_runtime::DomainId;
use narf_filesystem::{DirOps, FsError, FsInstance};
use narf_io::{alloc_coherent, register_with_cap, resolve_cap, unregister, DmaBuffer};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use super::boot::{ExfatBootSector, BOOT_SIGNATURE, FIRST_CLUSTER};
use super::dir::{
    entry_type, AllocationBitmapEntry, StreamExtensionEntry, UpcaseTableEntry, DIR_ENTRY_SIZE,
};
use super::fat::{self, FatEntry};
use super::upcase::UpcaseTable;

/// Cap → DmaBuffer pair owned by an ExfatVolume. Mirrors the
/// `VolumeIo` pattern from the FAT driver. The cap is minted ONCE
/// at `mount()` via `narf_io::register_with_cap`; never call
/// `Cap::bootstrap` from a hot path (per the project's hot-path
/// caveat).
#[derive(Debug)]
struct VolumeIo {
    /// Owning `Write` cap; reads derive a `Read` cap on the fly
    /// (which doesn't bump the registry epoch).
    cap: Cap<DmaBuffer, Write>,
    lbs: usize,
}

impl VolumeIo {
    fn buffer(&self) -> Option<Arc<DmaBuffer>> {
        resolve_cap(&self.cap)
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
    /// ([`ExfatBootSector::clusters_on_device`]): lists of clusters are never
    /// longer.
    clusters_on_device: u32,
    /// Cached up-case table (decompressed). REQUIRED for correct
    /// case-insensitive name comparison — populated during mount.
    pub upcase: Arc<UpcaseTable>,
    pub domain: DomainId,
    pub self_weak: Weak<ExfatVolume<B>>,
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
    pub root_times: super::dir::ExfatTimes,
    /// Serialises every operation that reads or mutates directory
    /// state (lookup, enumerate, read, and all mutators) so a scan
    /// never observes a half-written entry group and two mutators
    /// never interleave bitmap/FAT/dirent updates. Async mutex:
    /// held across block I/O awaits.
    pub write_lock: Mutex<()>,
    /// §7.1 Allocation Bitmap location, cached at mount.
    pub bitmap_first_cluster: u32,
    pub bitmap_len: u64,
    /// The mount-time `write_barrier` verdict: false mounts the
    /// volume read-only (dirty, checksum failure, no bitmap, a heap
    /// past the end of the device, or a read-only device).
    pub writable: bool,
    /// `errors=remount-ro` poison: set on the first critical I/O
    /// error during a mutation; writes then refuse with `ReadOnly`.
    poisoned: AtomicBool,
    /// Whether this mount has `VolumeDirty` set on disk. Set by
    /// the first mutation, cleared by `sync`.
    dirty_on_disk: AtomicBool,
    /// Content-generation counters for the generic page cache (the
    /// FAT construction, #668/#681). A key's value is assigned on
    /// first read and bumped ahead of every content mutation of
    /// that entry (write, truncate, unlink, rename, slot reuse),
    /// so retained pages from before a mutation never match.
    /// Volume scope keyed by the entry's slot position (the node's
    /// `st_ino`) is the one place all opens of a file share.
    cache_generations: IrqSafeSpinLock<CacheGenerations>,
    /// Live `MAP_SHARED` identity anchors by entry slot position,
    /// the other half of `FileOps::mmap_backing_identity`: the
    /// generic page cache keys retained pages by the anchor's
    /// address, so every open of one file must report the one live
    /// anchor for its entry while any node of the file exists. Weak
    /// so a file no open references gives its anchor up; a later open
    /// mints a fresh one (safe: generations distinguish file
    /// instances even if an anchor address is recycled).
    mmap_anchors: IrqSafeSpinLock<BTreeMap<u64, Weak<MmapAnchor>>>,
    /// Which file has its entry at a slot position, for the files that
    /// something holds a node of ([`FileId`]).
    file_ids: IrqSafeSpinLock<BTreeMap<u64, Weak<FileId>>>,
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
    upcase_checksum_ok: bool,
    bitmap: Option<(u32, u64)>,
}

/// One exFAT file's `MAP_SHARED` identity. Every lookup mints a
/// fresh [`crate::node::ExfatNode`], but `MAP_SHARED` mappings of
/// the same file must share pages across those opens. The address of
/// the single live anchor per entry slot position is what
/// `FileOps::mmap_backing_identity` reports; every node of the file
/// holds it, so it cannot be reused while any mapping exists.
#[derive(Debug)]
pub struct MmapAnchor {
    _key: u64,
}

/// Names one file for as long as something holds this, by its address: the
/// position of the file's entry changes with a rename, and another file can get
/// the old one.
#[derive(Debug)]
pub(crate) struct FileId {
    _slot: u64,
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
                let generation = self.next_tick;
                self.next_tick = self.next_tick.wrapping_add(1);
                if self.next_tick == 0 {
                    self.next_tick = 1;
                }
                self.values.insert(key, generation);
                generation
            }
        }
    }
}

impl<B: BlockDevice + 'static> ExfatVolume<B> {
    /// Mount an exFAT volume. Reads sector 0, validates the
    /// signatures, walks the root directory cluster chain to load
    /// the up-case table, and returns a ready-to-use Arc.
    pub async fn mount(device: Arc<B>, domain: DomainId) -> Result<Arc<Self>, FsError> {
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
    ) -> Result<Arc<Self>, FsError> {
        let lbs = device.logical_block_size() as usize;
        let buffer = alloc_coherent(lbs, domain)
            .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
        let cap = register_with_cap(buffer);
        let io = VolumeIo { cap, lbs };

        // §3.1 Main Boot Sector.
        let mut boot_bytes = vec![0u8; lbs];
        Self::read_sector_into(&*device, &io, 0, &mut boot_bytes).await?;

        // §3.1.19 — trailing 0xAA55.
        if u16::from_le_bytes([boot_bytes[510], boot_bytes[511]]) != BOOT_SIGNATURE {
            unregister(io.cap);
            core::mem::forget(io);
            return Err(FsError::Unsupported);
        }

        let boot: ExfatBootSector =
            // SAFETY: `ExfatBootSector` is `#[repr(C, packed)]` and
            // covers the leading bytes of an exFAT main boot sector
            // exactly per §3.1; we just read those bytes off disk into
            // a heap buffer we own.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe { core::ptr::read_unaligned(boot_bytes.as_ptr() as *const ExfatBootSector) };

        // TexFAT (NumberOfFats=2 / ActiveFat) and MediaFailure are
        // not modelled: reading the first FAT of a TexFAT volume
        // whose active FAT is the second silently yields stale
        // chains (#3687). Refuse rather than trust them. VolumeDirty
        // alone still mounts, but read-only (the write_barrier
        // verdict): a torn volume needs fsck, not more writes, and
        // SetChecksum verification guards torn entry sets on read.
        let volume_flags = boot.volume_flags;
        if boot.number_of_fats != 1 || volume_flags & 0b101 != 0 {
            unregister(io.cap);
            core::mem::forget(io);
            return Err(FsError::Unsupported);
        }

        if !boot.has_exfat_signature() {
            unregister(io.cap);
            core::mem::forget(io);
            return Err(FsError::Unsupported);
        }
        if !boot.shifts_in_range() {
            return Err(FsError::InvalidData);
        }

        // Sanity: bytes-per-sector reported by the boot sector
        // must match what the device returned. Refusing the mount
        // is safer than guessing.
        let bytes_per_sector = boot.bytes_per_sector();
        let sectors_per_cluster = boot.sectors_per_cluster();
        let bytes_per_cluster = boot.bytes_per_cluster();
        if bytes_per_sector as usize != lbs {
            unregister(io.cap);
            core::mem::forget(io);
            return Err(FsError::Unsupported);
        }

        if !boot.regions_in_range() {
            return Err(FsError::InvalidData);
        }
        let clusters_on_device = boot.clusters_on_device(device.capacity_blocks());

        // Walk the root directory once at mount to find the
        // up-case table (§7.2) and the allocation bitmap (§7.1),
        // and verify the boot-region checksum (§3.4). Together
        // with VolumeDirty these decide writability.
        let root_meta = Self::load_root_metadata(&*device, &io, &boot).await?;
        let boot_checksum_ok = Self::verify_boot_checksum(&*device, &io, &boot_bytes).await;
        let volume_dirty = volume_flags & 0x0002 != 0;
        let writable = !volume_dirty
            && root_meta.upcase_checksum_ok
            && boot_checksum_ok
            && root_meta.bitmap.is_some()
            && clusters_on_device == boot.cluster_count
            && !device.is_read_only();
        let (bitmap_first_cluster, bitmap_len) = root_meta.bitmap.unwrap_or((0, 0));

        Ok(Arc::new_cyclic(|self_weak| ExfatVolume {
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
            dev: narf_filesystem::inode_id::alloc_anon_dev(),
            tz_offset_min: opts.tz_offset_min as i64,
            opts,
            root_times: super::dir::ExfatTimes::root_at(
                narf_time::now_wall().as_nanos().max(0) as u64
            ),
            write_lock: Mutex::new(()),
            bitmap_first_cluster,
            bitmap_len,
            writable,
            poisoned: AtomicBool::new(false),
            dirty_on_disk: AtomicBool::new(false),
            cache_generations: IrqSafeSpinLock::new(CacheGenerations::new()),
            mmap_anchors: IrqSafeSpinLock::new(BTreeMap::new()),
            file_ids: IrqSafeSpinLock::new(BTreeMap::new()),
            writable_epoch: AtomicU64::new(0),
        }))
    }

    /// Drain the device cache (#3687), then — if this mount set
    /// `VolumeDirty` — clear it and restamp `PercentInUse` in both
    /// boot sectors and flush again. All metadata writes are
    /// write-through, so after the first flush the on-disk state
    /// is exactly the in-memory state and the volume is clean; a
    /// later mutation re-sets the dirty bit before touching
    /// anything. A volume that mounted dirty (read-only) is never
    /// marked clean here: only fsck earns that.
    pub async fn sync(&self) -> Result<(), FsError> {
        self.device.flush_result().await.map_err(FsError::Io)?;
        if self.dirty_on_disk.load(Ordering::Relaxed) {
            let percent = match self.count_used_clusters().await {
                Ok(used) if self.boot.cluster_count > 0 => {
                    ((u64::from(used) * 100) / u64::from(self.boot.cluster_count)) as u8
                }
                _ => 0xFF,
            };
            self.write_volume_flags(false, percent).await?;
            self.device.flush_result().await.map_err(FsError::Io)?;
            self.dirty_on_disk.store(false, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Flush the device cache, reporting failure — the barrier
    /// between publish-order steps.
    pub async fn sync_flush(&self) -> Result<(), FsError> {
        self.device.flush_result().await.map_err(FsError::Io)
    }

    /// Gate every mutation: refuse on a read-only verdict or an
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
                flags |= 0x0002;
            } else {
                flags &= !0x0002;
            }
            sector[106..108].copy_from_slice(&flags.to_le_bytes());
            sector[112] = percent;
            self.write_sector(lba, &sector).await?;
        }
        Ok(())
    }

    /// Apply the `errors=` policy to a mutation's result: an I/O
    /// error poisons the volume read-only under `remount-ro` and
    /// panics under `panic`, as Linux's `exfat_error` does.
    pub fn mutation_result<T>(&self, result: Result<T, FsError>) -> Result<T, FsError> {
        if let Err(FsError::Io(_)) = result {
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
        tick ^ self
            .writable_epoch
            .load(Ordering::Relaxed)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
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
        let tick = generations.next_tick;
        generations.next_tick = generations.next_tick.wrapping_add(1);
        if generations.next_tick == 0 {
            generations.next_tick = 1;
        }
        generations.values.insert(key, tick);
    }

    /// The live [`FileId`] of the file whose entry sits at slot position
    /// `slot`, created on first use. Dead entries are pruned as the table
    /// grows.
    pub(crate) fn file_id(&self, slot: u64) -> Arc<FileId> {
        let mut ids = self.file_ids.lock();
        if let Some(id) = ids.get(&slot).and_then(Weak::upgrade) {
            return id;
        }
        if ids.len() >= 256 && ids.len().is_power_of_two() {
            ids.retain(|_, id| id.strong_count() != 0);
        }
        let id = Arc::new(FileId { _slot: slot });
        ids.insert(slot, Arc::downgrade(&id));
        id
    }

    /// The entries at the slot positions `moved.0` are written at `moved.1`
    /// instead: a rename moves one, an exchange two.
    pub(crate) fn move_file_ids(&self, moved: &[(u64, u64)]) {
        let mut ids = self.file_ids.lock();
        for (from, to) in moved {
            if let Some(id) = ids.remove(from) {
                ids.insert(*to, id);
            }
        }
    }

    /// The file whose entry was at slot position `slot` is removed.
    pub(crate) fn forget_file_id(&self, slot: u64) {
        self.file_ids.lock().remove(&slot);
    }

    /// The live [`MmapAnchor`] for the file whose entry sits at slot
    /// position `key`, created on first use. Dead entries are pruned
    /// as the table grows.
    pub fn mmap_anchor(&self, key: u64) -> Arc<MmapAnchor> {
        let mut anchors = self.mmap_anchors.lock();
        if let Some(anchor) = anchors.get(&key).and_then(Weak::upgrade) {
            return anchor;
        }
        if anchors.len() >= 256 && anchors.len().is_power_of_two() {
            anchors.retain(|_, anchor| anchor.strong_count() != 0);
        }
        let anchor = Arc::new(MmapAnchor { _key: key });
        anchors.insert(key, Arc::downgrade(&anchor));
        anchor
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

    /// `EIO` for a sector past the end of the device: a volume can be longer
    /// than the device it is on.
    fn sector_on_device(&self, lba: u64) -> Result<(), FsError> {
        if lba >= self.device.capacity_blocks() {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        Ok(())
    }

    /// Read one sector into `dst`. `dst.len()` must equal the
    /// volume's logical block size.
    pub async fn read_sector(&self, lba: u64, dst: &mut [u8]) -> Result<(), FsError> {
        let lbs = self.io.lock().lbs;
        if dst.len() != lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        // Snapshot the cap (it's `Copy`); we cannot hold the
        // spinlock across the await.
        self.sector_on_device(lba)?;
        let cap = { self.io.lock().cap };
        let req = BlockRequest {
            op: BlockOp::Read,
            lba,
            blocks: 1,
            buffer: cap
                .derive::<Read>()
                .map_err(|_| FsError::Io(narf_block::BlockError::PermissionDenied))?,
            qos: QosHint::Latency,
            user_tag: 0,
        };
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
        self.sector_on_device(lba)?;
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
        let cap = { self.io.lock().cap };
        let req = BlockRequest {
            op: BlockOp::Write { fua: false },
            lba,
            blocks: 1,
            buffer: cap
                .derive::<Read>()
                .map_err(|_| FsError::Io(narf_block::BlockError::PermissionDenied))?,
            qos: QosHint::Latency,
            user_tag: 0,
        };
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
        if lba >= device.capacity_blocks() {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        let req = BlockRequest {
            op: BlockOp::Read,
            lba,
            blocks: 1,
            buffer: io
                .cap
                .derive::<Read>()
                .map_err(|_| FsError::Io(narf_block::BlockError::PermissionDenied))?,
            qos: QosHint::Latency,
            user_tag: 0,
        };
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
    /// (§7.1), verifying the up-case table's §7.2.3 checksum. A
    /// volume with no up-case entry falls back to the ASCII-only
    /// table and reports the checksum as failed, which keeps it
    /// read-only: name hashes computed against a guessed table
    /// cannot be trusted for creating entries.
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
        let mut upcase: Option<(UpcaseTable, bool)> = None;

        // Scan up to a safe bound (both entries sit very early in
        // the root directory on every well-formed exFAT volume).
        // The bound prevents a runaway loop on a corrupt FAT chain.
        const MAX_SECTORS_TO_SCAN: u32 = 1024;
        let mut sectors_scanned: u32 = 0;
        let mut sector_in_cluster: u32 = 0;

        while sectors_scanned < MAX_SECTORS_TO_SCAN {
            let lba = boot.heap_sector(cluster).ok_or_else(io_err)? + sector_in_cluster as u64;
            Self::read_sector_into(device, io, lba, &mut sector_buf).await?;

            let entries_per_sector = lbs / DIR_ENTRY_SIZE;
            for slot in 0..entries_per_sector {
                let off = slot * DIR_ENTRY_SIZE;
                let etype = sector_buf[off];
                if etype == entry_type::END_OF_DIRECTORY {
                    let (table, ok) =
                        upcase.unwrap_or_else(|| (UpcaseTable::ascii_fallback(), false));
                    return Ok(RootMetadata {
                        upcase: table,
                        upcase_checksum_ok: ok,
                        bitmap,
                    });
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
                    let (table, ok) = Self::read_upcase_stream(
                        device,
                        io,
                        boot,
                        first_cluster,
                        data_length,
                        stored_checksum,
                    )
                    .await?;
                    upcase = Some((table, ok));
                }
                if bitmap.is_some() {
                    if let Some((table, ok)) = upcase {
                        return Ok(RootMetadata {
                            upcase: table,
                            upcase_checksum_ok: ok,
                            bitmap,
                        });
                    }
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
        let (table, ok) = upcase.unwrap_or_else(|| (UpcaseTable::ascii_fallback(), false));
        Ok(RootMetadata {
            upcase: table,
            upcase_checksum_ok: ok,
            bitmap,
        })
    }

    /// Verify the §3.4 main boot region checksum: the rotate-add
    /// checksum over sectors 0..11 (excluding the VolumeFlags and
    /// PercentInUse bytes of sector 0, which change without
    /// invalidating it) repeated through sector 11. A mismatch
    /// keeps the volume read-only.
    async fn verify_boot_checksum(device: &B, io: &VolumeIo, sector0: &[u8]) -> bool {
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
            if Self::read_sector_into(device, io, lba, &mut buf)
                .await
                .is_err()
            {
                return false;
            }
            feed(&buf, &[], &mut checksum);
        }
        if Self::read_sector_into(device, io, 11, &mut buf)
            .await
            .is_err()
        {
            return false;
        }
        buf.chunks_exact(4)
            .all(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == checksum)
    }

    /// Slurp the up-case table stream from the cluster heap by
    /// walking the FAT, returning the decompressed table and
    /// whether its §7.2.3 checksum matches the entry's stored
    /// value. (Pre-Arc helper used at mount time.) A stream longer than any
    /// table gives the ASCII fallback, as a table that does not verify.
    async fn read_upcase_stream(
        device: &B,
        io: &VolumeIo,
        boot: &ExfatBootSector,
        start_cluster: u32,
        data_length: u64,
        stored_checksum: u32,
    ) -> Result<(UpcaseTable, bool), FsError> {
        let lbs = io.lbs;
        let bps = boot.bytes_per_sector();
        let spc = boot.sectors_per_cluster();
        let bytes_per_cluster = (bps as u64) * (spc as u64);

        if data_length > super::upcase::MAX_STREAM_BYTES {
            return Ok((UpcaseTable::ascii_fallback(), false));
        }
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
            let _ = bytes_per_cluster;
        }
        let ok = super::upcase::upcase_checksum(&bytes) == stored_checksum;
        Ok((UpcaseTable::decompress(&bytes), ok))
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
    /// §3.3.1 sentinels (`FAT_END_OF_CHAIN`, `FAT_BAD_CLUSTER`).
    pub async fn write_fat_entry(&self, cluster: u32, value: u32) -> Result<(), FsError> {
        let (sector, byte_in_sector) =
            fat::entry_location(self.boot.fat_offset, self.bytes_per_sector, cluster);
        let lbs = self.io.lock().lbs;
        let mut buf = vec![0u8; lbs];
        self.read_sector(sector, &mut buf).await?;
        buf[byte_in_sector..byte_in_sector + 4].copy_from_slice(&value.to_le_bytes());
        self.write_sector(sector, &buf).await
    }

    /// Allocate `n` contiguous clusters from the §7.1 Allocation
    /// Bitmap, mark them used, and return the starting cluster
    /// number. Uses a first-fit scan over the bitmap stream. Sets
    /// the new clusters' FAT entries to either `next` (chain) or
    /// `FAT_END_OF_CHAIN` (last).
    ///
    /// On exFAT bit 0 of the bitmap corresponds to cluster 2 (the
    /// first valid data cluster per §3.1.10). Returns
    /// `FsError::NoSpace` when no run of `n` clusters is free.
    pub async fn alloc_clusters(&self, n: u32) -> Result<u32, FsError> {
        if n == 0 {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let (bm_first, bm_len) = self
            .locate_bitmap()
            .await?
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let bytes_per_cluster = self.bytes_per_cluster as u64;
        let cluster_count = self.boot.cluster_count;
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
    /// holds and range checked, so a corrupt FAT cannot loop or
    /// escape the heap.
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
            // The clusters from `first_cluster` to the end of the heap.
            let available = self
                .clusters_on_device
                .saturating_sub(first_cluster - FIRST_CLUSTER);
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
    /// then publishes the dirent. `NoSpace` allocates nothing.
    pub async fn alloc_cluster_list(&self, n: u32) -> Result<Vec<u32>, FsError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let (bm_first, bm_len) = self
            .locate_bitmap()
            .await?
            .ok_or(FsError::Io(narf_block::BlockError::IOError))?;
        let cluster_count = self.boot.cluster_count;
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
            for &cluster in clusters {
                self.device
                    .discard(LbaRange {
                        start: self.first_sector_of_cluster(cluster),
                        blocks: u64::from(self.sectors_per_cluster),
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

impl<B: BlockDevice + 'static> FsInstance for ExfatVolume<B> {
    fn root(&self) -> Arc<dyn DirOps> {
        let first_cluster = self.boot.first_cluster_of_root_directory;
        Arc::new(super::node::ExfatNode::new_root(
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

    /// `exfat_statfs`: cluster-sized blocks, the heap's clusters, the free
    /// ones by the Allocation Bitmap, no inode table, and
    /// `EXFAT_MAX_FILE_LEN * NLS_MAX_CHARSET_SIZE`-byte names.
    fn statfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsStat> {
        alloc::boxed::Box::pin(async move {
            const EXFAT_MAX_FILE_LEN: u32 = 255;
            const NLS_MAX_CHARSET_SIZE: u32 = 6;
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
        })
    }
}

// ── exFAT write-path gates (#3687) ──────────────────────────────────
// The write path is wired behind these gates: volume lock held
// (`write_lock`), dirty/TexFAT state honoured, entry-set, upcase
// and boot checksums verified, barrier before the dirent that
// publishes new data, and allocated clusters zeroed before they
// are reachable. A volume that fails a gate mounts read-only —
// power loss then cannot corrupt through exFAT. This module is
// the pure decision record the mount and allocator follow.
pub mod write_barrier {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct MountFacts {
        pub volume_locked: bool,
        pub volume_dirty: bool,
        pub texfat: bool,
        pub entry_checksum_ok: bool,
        pub upcase_checksum_ok: bool,
        pub boot_checksum_ok: bool,
        pub errors_remount_ro: bool,
        pub had_io_error: bool,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum WriteVerdict {
        Writable,
        ReadOnlyDirty,
        ReadOnlyTexFat,
        ReadOnlyChecksum,
        ReadOnlyError,
        RefuseUnlocked,
    }

    pub fn write_verdict(facts: MountFacts) -> WriteVerdict {
        if !facts.volume_locked {
            return WriteVerdict::RefuseUnlocked;
        }
        if facts.texfat {
            return WriteVerdict::ReadOnlyTexFat;
        }
        if facts.volume_dirty {
            return WriteVerdict::ReadOnlyDirty;
        }
        if !facts.entry_checksum_ok || !facts.upcase_checksum_ok || !facts.boot_checksum_ok {
            return WriteVerdict::ReadOnlyChecksum;
        }
        if facts.errors_remount_ro && facts.had_io_error {
            return WriteVerdict::ReadOnlyError;
        }
        WriteVerdict::Writable
    }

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
        fn ok() -> MountFacts {
            MountFacts {
                volume_locked: true,
                volume_dirty: false,
                texfat: false,
                entry_checksum_ok: true,
                upcase_checksum_ok: true,
                boot_checksum_ok: true,
                errors_remount_ro: true,
                had_io_error: false,
            }
        }
        #[test]
        fn verdict_gates() {
            assert_eq!(write_verdict(ok()), WriteVerdict::Writable);
            let mut f = ok();
            f.volume_locked = false;
            assert_eq!(write_verdict(f), WriteVerdict::RefuseUnlocked);
            f = ok();
            f.texfat = true;
            assert_eq!(write_verdict(f), WriteVerdict::ReadOnlyTexFat);
            f = ok();
            f.volume_dirty = true;
            assert_eq!(write_verdict(f), WriteVerdict::ReadOnlyDirty);
            f = ok();
            f.upcase_checksum_ok = false;
            assert_eq!(write_verdict(f), WriteVerdict::ReadOnlyChecksum);
            f = ok();
            f.had_io_error = true;
            assert_eq!(write_verdict(f), WriteVerdict::ReadOnlyError);
        }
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
