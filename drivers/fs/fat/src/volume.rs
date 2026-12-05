// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FAT Volume management.
//!
//! Clean-room implementation. Volume layout, BPB / FAT region math,
//! cluster-to-LBA mapping, FSInfo accounting, and the cluster-chain
//! allocator/free routines are all derived strictly from the public
//! references below — no GPL fs/fat/* (Linux) or LGPL FatFs sources
//! were consulted while writing this file.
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
use core::sync::atomic::{AtomicU64, Ordering};

use narf_block::{BlockDevice, BlockOp, BlockRequest, QosHint};
use narf_capabilities::{Cap, Read, Write};
use narf_driver_runtime::DomainId;
use narf_filesystem::{DirOps, FsError, FsInstance};
use narf_io::{alloc_coherent, register_with_cap, resolve_cap, unregister, DmaBuffer};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use super::bpb::{Bpb, Fat32ExtBpb};
use super::fsinfo::FsInfo;
use super::FatVersion;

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
    /// Device logical block size and usable whole-sector space in the DMA
    /// buffer. Some devices accept only one sector per request.
    lbs: usize,
    max_write_bytes: usize,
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

#[derive(Debug)]
pub struct FatVolume<B: BlockDevice> {
    pub device: Arc<B>,
    pub bpb: Bpb,
    pub fat32_ext: Option<Fat32ExtBpb>,
    pub fsinfo: IrqSafeSpinLock<Option<FsInfo>>,
    pub version: FatVersion,
    pub domain: DomainId,
    pub self_weak: Weak<FatVolume<B>>,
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
    /// carries no serialisation contract. Callers that only need
    /// `lbs` (`next_cluster` / `update_fat_entry` / `flush_fsinfo`)
    /// take the lock briefly and release it before any await. Same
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
    /// `write_dir_slots`, and `update_fat_entry`), which then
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
    /// Invalidates file-position hints when an existing cluster mapping may
    /// change. Writers advance this under the sector I/O lock before submit.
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
    /// Per-file content generations backing
    /// `FileOps::mmap_cache_generation`, keyed by the same value
    /// `FatNode::inode_number` reports (the directory entry's position).
    /// FAT has no inode cache — every lookup mints a fresh node — so the
    /// counter cannot live on the node: two opens of one file are two
    /// objects, and a write through one must invalidate pages retained
    /// through the other. Volume scope keyed by on-disk identity is the
    /// one place all opens share.
    cache_generations: IrqSafeSpinLock<CacheGenerations>,
    /// Live `MAP_SHARED` identity anchors by entry key, the FAT half of
    /// `FileOps::mmap_backing_identity` (the btrfs construction): the
    /// generic page cache keys retained pages by the anchor's address,
    /// so every open of one file must report the one live anchor for
    /// its entry while any node of the file exists. Weak so a file no
    /// open references gives its anchor up; a later open mints a fresh
    /// one (safe: generations, below, distinguish file instances even
    /// if an anchor address is recycled).
    mmap_anchors: IrqSafeSpinLock<BTreeMap<u64, Weak<MmapAnchor>>>,
    /// Live directory-entry locators by entry key (see
    /// [`EntryLocator`]). Weak for the same reason as `mmap_anchors`:
    /// a file no open node references gives its locator up.
    entry_locators: IrqSafeSpinLock<BTreeMap<u64, Weak<EntryLocator>>>,
    /// `sbi->free_clusters` once `free_clus_valid`: the free clusters
    /// [`FatVolume::count_free_clusters`] found, `None` until a statfs counts
    /// them and again after any FAT entry changes. The first word is bumped
    /// on every change, so a count that raced one is not kept.
    free_clusters: IrqSafeSpinLock<(u64, Option<u32>)>,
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

/// One FAT file's `MAP_SHARED` identity. Every open of a file gets its
/// own [`crate::node::FatNode`], but `MAP_SHARED` mappings of the same
/// file must share pages across those opens. The address of the single
/// live anchor per directory-entry key is what
/// `FileOps::mmap_backing_identity` reports; every node of the file
/// holds it, so it cannot be reused while any open of the file exists.
#[derive(Debug)]
pub struct MmapAnchor {
    /// The directory-entry key (`FatNode::inode_number` value) this
    /// anchor identifies. Carried for debug identity only; the
    /// anchor's address is the identity.
    _key: u64,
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
#[derive(Debug)]
pub struct EntryLocator {
    slot: IrqSafeSpinLock<Option<(u64, usize)>>,
}

impl EntryLocator {
    fn new(slot: (u64, usize)) -> Self {
        Self {
            slot: IrqSafeSpinLock::new(Some(slot)),
        }
    }

    /// The entry's current position, or `None` once the entry has
    /// been unlinked out from under the open nodes.
    pub fn get(&self) -> Option<(u64, usize)> {
        *self.slot.lock()
    }

    fn set(&self, slot: Option<(u64, usize)>) {
        *self.slot.lock() = slot;
    }
}

impl<B: BlockDevice + 'static> FatVolume<B> {
    /// Mount a FAT volume by reading sector 0 (the BPB), validating
    /// the 0xAA55 signature, detecting FAT12/16/32 by cluster
    /// count, and (for FAT32) loading the FSInfo sector.
    pub async fn mount(device: Arc<B>, domain: DomainId) -> Result<Arc<Self>, FsError> {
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
    ) -> Result<Arc<Self>, FsError> {
        let lbs = device.logical_block_size() as usize;
        let buffer = alloc_coherent(lbs, domain)
            .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
        let max_write_bytes = buffer.len() / lbs * lbs;
        let cap = register_with_cap(buffer);
        let io = VolumeIo {
            cap,
            lbs,
            max_write_bytes,
        };

        // BPB — sector 0.
        let mut bpb_bytes = vec![0u8; lbs];
        Self::read_sector_into(&*device, &io, 0, &mut bpb_bytes).await?;

        if u16::from_le_bytes([bpb_bytes[510], bpb_bytes[511]]) != 0xAA55 {
            unregister(io.cap);
            core::mem::forget(io); // unregister already ran; skip Drop
            return Err(FsError::Unsupported);
        }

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

        let version = bpb.detect_version(fat32_ext.as_ref());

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

        Ok(Arc::new_cyclic(|self_weak| FatVolume {
            device,
            bpb,
            fat32_ext,
            fsinfo: IrqSafeSpinLock::new(fsinfo),
            version,
            domain,
            self_weak: self_weak.clone(),
            io: Mutex::new(io),
            rmw: Mutex::new(()),
            chain_generation: AtomicU64::new(0),
            dev: narf_filesystem::inode_id::alloc_anon_dev(),
            tz_offset_secs: opts.tz_offset_secs,
            opts,
            cache_generations: IrqSafeSpinLock::new(CacheGenerations::new()),
            mmap_anchors: IrqSafeSpinLock::new(BTreeMap::new()),
            entry_locators: IrqSafeSpinLock::new(BTreeMap::new()),
            free_clusters: IrqSafeSpinLock::new((0, None)),
        }))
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

    /// The live [`MmapAnchor`] for the file whose directory entry
    /// sits at `(lba, offset)`, created on first use. Dead entries
    /// are pruned as the table grows.
    pub fn mmap_anchor(&self, lba: u64, offset: usize) -> Arc<MmapAnchor> {
        let key = self.entry_key(lba, offset);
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

    /// The live [`EntryLocator`] for the file whose directory entry
    /// sits at `(lba, offset)`, created on first use. Every node
    /// minted for one entry shares the one locator, so a rename is
    /// visible to all of the file's open nodes at once. Dead entries
    /// are pruned as the table grows.
    pub fn entry_locator(&self, lba: u64, offset: usize) -> Arc<EntryLocator> {
        let key = self.entry_key(lba, offset);
        let mut locators = self.entry_locators.lock();
        if let Some(locator) = locators.get(&key).and_then(Weak::upgrade) {
            return locator;
        }
        if locators.len() >= 256 && locators.len().is_power_of_two() {
            locators.retain(|_, locator| locator.strong_count() != 0);
        }
        let locator = Arc::new(EntryLocator::new((lba, offset)));
        locators.insert(key, Arc::downgrade(&locator));
        locator
    }

    /// `rename` moved the entry at `old` to `new`: point the shared
    /// locator at the new slot and re-key the table, so the file's
    /// open nodes stamp the new slot and later lookups of the new
    /// position resolve to the same locator. No live locator (the
    /// file is not open) is a no-op — the next lookup mints one keyed
    /// by the new position.
    pub fn move_entry_locator(&self, old: (u64, usize), new: (u64, usize)) {
        let old_key = self.entry_key(old.0, old.1);
        let new_key = self.entry_key(new.0, new.1);
        let mut locators = self.entry_locators.lock();
        if let Some(locator) = locators.remove(&old_key).and_then(|w| w.upgrade()) {
            locator.set(Some(new));
            locators.insert(new_key, Arc::downgrade(&locator));
        }
    }

    /// `unlink` / `rmdir` destroyed the entry at `at`: detach its
    /// locator so still-open nodes stop stamping metadata (their
    /// position is gone; a later tenant of the slot mints its own
    /// locator under the freed key).
    pub fn detach_entry_locator(&self, at: (u64, usize)) {
        let key = self.entry_key(at.0, at.1);
        let mut locators = self.entry_locators.lock();
        if let Some(locator) = locators.remove(&key).and_then(|w| w.upgrade()) {
            locator.set(None);
        }
    }

    pub fn first_data_sector(&self) -> u32 {
        let root_dir_sectors =
            (self.bpb.root_ent_cnt as u32 * 32).div_ceil(self.bpb.bytes_per_sec as u32);
        let fat_sz = self.bpb.fat_size(self.fat32_ext.as_ref());
        self.bpb.rsvd_sec_cnt as u32 + (self.bpb.num_fats as u32 * fat_sz) + root_dir_sectors
    }

    pub fn first_sector_of_cluster(&self, cluster: u32) -> u32 {
        ((cluster - 2) * self.bpb.sec_per_clus as u32) + self.first_data_sector()
    }

    pub fn total_data_clusters(&self) -> u32 {
        let root_dir_sectors =
            (self.bpb.root_ent_cnt as u32 * 32).div_ceil(self.bpb.bytes_per_sec as u32);
        let fat_sz = self.bpb.fat_size(self.fat32_ext.as_ref());
        let data_sectors = self.bpb.total_sectors()
            - (self.bpb.rsvd_sec_cnt as u32
                + (self.bpb.num_fats as u32 * fat_sz)
                + root_dir_sectors);
        data_sectors / self.bpb.sec_per_clus as u32
    }

    pub fn sector_of_fat_entry(&self, cluster: u32) -> (u32, usize) {
        let fat_offset = match self.version {
            FatVersion::Fat12 => cluster + (cluster / 2),
            FatVersion::Fat16 => cluster * 2,
            FatVersion::Fat32 => cluster * 4,
        };
        let sec_num = self.bpb.rsvd_sec_cnt as u32 + (fat_offset / self.bpb.bytes_per_sec as u32);
        let ent_offset = (fat_offset % self.bpb.bytes_per_sec as u32) as usize;
        (sec_num, ent_offset)
    }

    /// Issue a one-sector read into `dst`. `dst` must be exactly
    /// the device's logical block size; shorter slices return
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
        let lbs = io.lbs;
        if dst.len() != lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let cap = io.cap;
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

        let buf = io
            .buffer()
            .ok_or(FsError::Io(narf_block::BlockError::PermissionDenied))?;
        // SAFETY: the mutex is held across submit + copy, so no
        // other sector op can stage through the shared scratch
        // buffer while this copy runs; the registry holds the only
        // `Arc<DmaBuffer>` outside this clone. Identity-mapped phys
        // backs the read.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let src = unsafe { core::slice::from_raw_parts(buf.as_ptr(), lbs) };
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Issue a one-sector FUA write from `src`. Same length contract
    /// as [`read_sector`].
    ///
    /// Same window as `read_sector`, mirrored: the stage-in and the
    /// submit must be one critical section under the async mutex, or
    /// a concurrent read's submit overwrites the staged bytes before
    /// this op's DMA runs (#1988).
    pub async fn write_sector(&self, lba: u64, src: &[u8]) -> Result<(), FsError> {
        self.submit_sector_write(lba, src, None).await
    }

    pub(crate) fn chain_generation(&self) -> u64 {
        self.chain_generation.load(Ordering::Acquire)
    }

    /// Write a prefix of a cluster's aligned file data. The DMA allocator
    /// rounds even a 512-byte buffer up to a page. Use that space without
    /// increasing the mount's memory requirement.
    pub(crate) async fn write_file_sectors(&self, lba: u64, src: &[u8]) -> Result<usize, FsError> {
        let mut io = self.io.lock().await;
        let lbs = io.lbs;
        let bytes = src.len().min(io.max_write_bytes);
        if lbs != self.bpb.bytes_per_sec as usize || bytes < lbs || !src.len().is_multiple_of(lbs) {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let end = lba.checked_add((bytes / lbs) as u64);
        if lba < u64::from(self.first_data_sector())
            || end.is_none_or(|end| end > u64::from(self.bpb.total_sectors()))
        {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        match self
            .submit_write_locked(&io, lba, &src[..bytes], None)
            .await
        {
            Err(FsError::Io(narf_block::BlockError::InvalidRange)) if bytes > lbs => {
                // BlockDevice::submit may reject a transfer larger than its
                // queue limit. Retain the single-sector path after it succeeds.
                self.submit_write_locked(&io, lba, &src[..lbs], None)
                    .await?;
                io.max_write_bytes = lbs;
                Ok(lbs)
            }
            result => result.map(|()| bytes),
        }
    }

    async fn submit_sector_write(
        &self,
        lba: u64,
        src: &[u8],
        preserves_generation: Option<u64>,
    ) -> Result<(), FsError> {
        let io = self.io.lock().await;
        if src.len() != io.lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        self.submit_write_locked(&io, lba, src, preserves_generation)
            .await
    }

    async fn submit_write_locked(
        &self,
        io: &VolumeIo,
        lba: u64,
        src: &[u8],
        preserves_generation: Option<u64>,
    ) -> Result<(), FsError> {
        // Stage data into the volume's registered buffer.
        let buf = io
            .buffer()
            .ok_or(FsError::Io(narf_block::BlockError::PermissionDenied))?;
        // SAFETY: see read_sector. The cap → registry resolve
        // guarantees the buffer is alive; the mutex serialises
        // ops, so no concurrent user.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        // Both callers bound src to whole sectors fitting this DMA buffer.
        let dst = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr(), src.len()) };
        dst.copy_from_slice(src);
        let cap = io.cap;
        let req = BlockRequest {
            op: BlockOp::Write { fua: true },
            lba,
            blocks: (src.len() / io.lbs) as u32,
            buffer: cap
                .derive::<Read>()
                .map_err(|_| FsError::Io(narf_block::BlockError::PermissionDenied))?,
            qos: QosHint::Latency,
            user_tag: 0,
        };
        // Raw FAT-sector writes always invalidate. A known append or allocation
        // can keep the cursor only if the sector it read was still current.
        let start = u64::from(self.bpb.rsvd_sec_cnt);
        let end = start + u64::from(self.bpb.fat_size(self.fat32_ext.as_ref()));
        if (start..end).contains(&lba) && preserves_generation != Some(self.chain_generation()) {
            self.chain_generation.fetch_add(1, Ordering::Release);
        }
        let completion = self.device.submit(req).await;
        completion.result.map_err(FsError::Io)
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

    /// Whether the entry at `ent_offset` runs past the end of its sector.
    /// Only a FAT12 entry can: it is 1.5 bytes wide, so one in three
    /// sector boundaries splits an entry, its first byte the sector's last
    /// and its second byte the next sector's first. Linux reads both blocks
    /// for it (`fs/fat/fatent.c::fat12_ent_bread`, `bhs[1]`).
    fn fat_entry_straddles(&self, ent_offset: usize, lbs: usize) -> bool {
        self.version == FatVersion::Fat12 && ent_offset + 1 >= lbs
    }

    pub async fn next_cluster(&self, cluster: u32) -> Result<super::fat::FatEntry, FsError> {
        let (sec_num, ent_offset) = self.sector_of_fat_entry(cluster);
        let lbs = self.io.lock().await.lbs;
        let mut buf = vec![0u8; lbs];
        self.read_sector(sec_num as u64, &mut buf).await?;
        if self.fat_entry_straddles(ent_offset, lbs) {
            let mut next = vec![0u8; lbs];
            self.read_sector(sec_num as u64 + 1, &mut next).await?;
            let pair = [buf[ent_offset], next[0]];
            return Ok(super::fat::parse_entry(self.version, cluster, 0, &pair));
        }
        Ok(super::fat::parse_entry(
            self.version,
            cluster,
            ent_offset,
            &buf,
        ))
    }

    pub async fn update_fat_entry(&self, cluster: u32, value: u32) -> Result<(), FsError> {
        let (sec_num, ent_offset) = self.sector_of_fat_entry(cluster);
        let lbs = self.io.lock().await.lbs;
        // Read-modify-write of the FAT sector (#1996): the entry
        // is patched into a sector read from disk and written back
        // to every FAT copy, so two concurrent updates for
        // different entries in one FAT sector would otherwise both
        // read the pre-write sector and the second write-back
        // would clobber the first's entry. The whole sequence is
        // serialised by the RMW mutex; the `lbs` read above
        // releases `io` before the RMW lock is taken, preserving
        // the RMW-before-`io` order (see the field comment).
        let _rmw = self.rmw.lock().await;
        let generation = self.chain_generation();
        let mut buf = vec![0u8; lbs];
        self.read_sector(sec_num as u64, &mut buf).await?;
        // A split FAT12 entry is read-modify-written across both sectors,
        // and both go to every FAT copy (`fat_mirror_bhs`).
        let mut next = None;
        let mut preserves_generation = None;
        if self.fat_entry_straddles(ent_offset, lbs) {
            let mut second = vec![0u8; lbs];
            self.read_sector(sec_num as u64 + 1, &mut second).await?;
            let mut pair = [buf[ent_offset], second[0]];
            super::fat::write_entry(self.version, cluster, 0, &mut pair, value);
            buf[ent_offset] = pair[0];
            second[0] = pair[1];
            next = Some(second);
        } else {
            use super::fat::{parse_entry, FatEntry};
            let old = parse_entry(self.version, cluster, ent_offset, &buf);
            super::fat::write_entry(self.version, cluster, ent_offset, &mut buf, value);
            let new = parse_entry(self.version, cluster, ent_offset, &buf);
            // Allocating a free cluster or appending to a tail preserves every
            // existing logical position. A split FAT12 entry is conservative:
            // its intermediate on-disk value can be observed between writes.
            if matches!(
                (old, new),
                (FatEntry::Free, FatEntry::EndOfChain) | (FatEntry::EndOfChain, FatEntry::Next(_))
            ) {
                preserves_generation = Some(generation);
            }
        }
        let fat_sz = self.bpb.fat_size(self.fat32_ext.as_ref());
        let written: Result<(), FsError> = async {
            for i in 0..self.bpb.num_fats {
                let fat_sec = sec_num + (i as u32 * fat_sz);
                self.submit_sector_write(fat_sec as u64, &buf, preserves_generation)
                    .await?;
                if let Some(second) = &next {
                    self.write_sector(fat_sec as u64 + 1, second).await?;
                }
            }
            Ok(())
        }
        .await;
        // The FAT changed (or may have, partway): the next statfs counts the
        // free clusters again.
        {
            let mut free = self.free_clusters.lock();
            free.0 = free.0.wrapping_add(1);
            free.1 = None;
        }
        written
    }

    /// `fat_count_free_clusters`: every FAT entry from cluster 2 up to the
    /// last data cluster, read a FAT sector at a time. An entry a FAT12
    /// sector boundary splits is read across both sectors.
    pub async fn count_free_clusters(&self) -> Result<u32, FsError> {
        let end = self.total_data_clusters() + 2;
        let lbs = self.io.lock().await.lbs;
        let mut buf = vec![0u8; lbs];
        let mut loaded = None;
        let mut free = 0u32;
        for cluster in 2..end {
            let (sec_num, ent_offset) = self.sector_of_fat_entry(cluster);
            let entry = if self.fat_entry_straddles(ent_offset, lbs) {
                self.next_cluster(cluster).await?
            } else {
                if loaded != Some(sec_num) {
                    self.read_sector(sec_num as u64, &mut buf).await?;
                    loaded = Some(sec_num);
                }
                super::fat::parse_entry(self.version, cluster, ent_offset, &buf)
            };
            if matches!(entry, super::fat::FatEntry::Free) {
                free += 1;
            }
        }
        Ok(free)
    }

    /// The free-cluster count, counted when it is not known
    /// (`fat_statfs`: `if (sbi->free_clusters == -1 || !sbi->free_clus_valid)`).
    async fn free_cluster_count(&self) -> Result<u32, FsError> {
        let (generation, known) = *self.free_clusters.lock();
        if let Some(free) = known {
            return Ok(free);
        }
        let free = self.count_free_clusters().await?;
        let mut slot = self.free_clusters.lock();
        if slot.0 == generation {
            slot.1 = Some(free);
        }
        Ok(free)
    }

    pub async fn allocate_cluster(&self) -> Result<u32, FsError> {
        let hint = {
            let info = self.fsinfo.lock();
            info.as_ref().map(|i| i.nxt_free).unwrap_or(2)
        };
        let mut cluster = if hint >= 2 { hint } else { 2 };
        let total = self.total_data_clusters() + 2;
        let start_cluster = cluster;
        loop {
            match self.next_cluster(cluster).await? {
                super::fat::FatEntry::Free => {
                    let eoc = match self.version {
                        FatVersion::Fat12 => 0x0FFF,
                        FatVersion::Fat16 => 0xFFFF,
                        FatVersion::Fat32 => 0x0FFFFFFF,
                    };
                    self.update_fat_entry(cluster, eoc).await?;
                    {
                        let mut info = self.fsinfo.lock();
                        if let Some(ref mut i) = *info {
                            i.nxt_free = cluster + 1;
                            if i.free_count != 0xFFFFFFFF {
                                i.free_count = i.free_count.saturating_sub(1);
                            }
                        }
                    }
                    self.flush_fsinfo().await?;
                    return Ok(cluster);
                }
                _ => {
                    cluster += 1;
                    if cluster >= total {
                        cluster = 2;
                    }
                    if cluster == start_cluster {
                        return Err(FsError::Busy);
                    }
                }
            }
        }
    }

    pub async fn free_cluster(&self, cluster: u32) -> Result<(), FsError> {
        self.update_fat_entry(cluster, 0).await?;
        {
            let mut info = self.fsinfo.lock();
            if let Some(ref mut i) = *info {
                // 0xFFFFFFFF is the FSInfo "unknown free count" sentinel; a
                // saturating add keeps it pinned at the sentinel and otherwise
                // increments by one.
                i.free_count = i.free_count.saturating_add(1);
                if cluster < i.nxt_free {
                    i.nxt_free = cluster;
                }
            }
        }
        self.flush_fsinfo().await?;
        Ok(())
    }

    /// Writes (including FSInfo updates) complete through FUA sector I/O.
    /// Explicit sync additionally drains the device cache and reports errors.
    pub async fn sync(&self) -> Result<(), FsError> {
        let _io = self.io.lock().await;
        self.device.flush_result().await.map_err(FsError::Io)
    }

    pub async fn flush_fsinfo(&self) -> Result<(), FsError> {
        let lba = if let Some(ref ext) = self.fat32_ext {
            ext.fs_info as u64
        } else {
            return Ok(());
        };
        let lbs = self.io.lock().await.lbs;
        let mut buf: Vec<u8> = vec![0u8; lbs];
        let snapshot = match *self.fsinfo.lock() {
            Some(ref i) => *i,
            None => return Ok(()),
        };
        // SAFETY: FsInfo is `#[repr(C, packed)]` with size <= one
        // sector; the packed layout is the on-disk format. Source
        // is a stack copy we just took, dest is a fresh heap slice.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let info_bytes = unsafe {
            core::slice::from_raw_parts(
                &snapshot as *const FsInfo as *const u8,
                core::mem::size_of::<FsInfo>(),
            )
        };
        let n = info_bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&info_bytes[..n]);
        self.write_sector(lba, &buf).await?;
        Ok(())
    }
}

impl<B: BlockDevice + 'static> FsInstance for FatVolume<B> {
    /// Root policies keep FAT read-only except the root disk's verified ESP
    /// under `root-rw`. ESP designation precedes mounting. Report the state so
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
        alloc::boxed::Box::pin(async move {
            const FAT_LFN_LEN: u32 = 255;
            const NLS_MAX_CHARSET_SIZE: u32 = 6;
            let free = u64::from(self.free_cluster_count().await?);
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
        })
    }

    fn root(&self) -> Arc<dyn DirOps> {
        let first_cluster = if self.version == super::FatVersion::Fat32 {
            self.fat32_ext.as_ref().unwrap().root_clus
        } else {
            0 // FAT12/16: root sits in the fixed root directory region.
        };
        Arc::new(super::node::FatNode::new(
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
