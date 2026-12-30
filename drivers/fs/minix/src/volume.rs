// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! MINIX volume management.
//!
//! Clean-room. Layout / region-math derives from:
//! - Tanenbaum, *Operating Systems: Design and Implementation*
//!   (1st ed., Ch. 5) — defines the block ordering: boot block,
//!   superblock, inode bitmap, zone bitmap, inode table, data
//!   zones; and that the superblock lives at byte offset 1024.
//! - Tanenbaum & Bos, *Modern Operating Systems* (4th ed.), §4.6 —
//!   covers V3 / `s_block_size`.
//!
//! The driver issues **logical-block-sized** reads against the
//! underlying `BlockDevice`. MINIX block size (1 KiB / 4 KiB) is
//! independent of device LBS (512 / 4096); we read enough
//! consecutive sectors to cover one MINIX block.
//!
//! Cap-bound DMA: a single `Cap<DmaBuffer, Write>` is minted at
//! `mount()` and reused for every read. `Cap::bootstrap_with` is never
//! called from a per-call hot path (project memo).
//!
//! Write support: see `alloc_inode` / `alloc_zone` / `write_inode` /
//! `write_block` — bitmap allocator + dirty-write paths, sufficient
//! to land `create`, `mkdir`, `unlink`, `rmdir`, `write`, `truncate`.
//! Bitmap walking matches Linux `fs/minix/bitmap.c`'s find-first-zero
//! scan; the on-disk format is the same byte-level layout Tanenbaum
//! describes.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_block::{BlockDevice, BlockOp, BlockRequest, QosHint};
use narf_capabilities::{Cap, Read, Write};
use narf_driver_runtime::DomainId;
use narf_filesystem::writeback::{BackingDevInfo, InodeWritebackOps, LateInodes, WritebackControl};
use narf_filesystem::{DirOps, FsError, FsFuture, FsInstance};
use narf_io::{alloc_staging, register_with_cap, resolve_cap, unregister, DmaBuffer};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use super::superblock::Superblock;

/// Cap → DmaBuffer pair owned by a MinixVolume. The cap is minted
/// once at `mount()` via `narf_io::register_with_cap` and is the
/// load-bearing identifier in every `BlockRequest::buffer`. Drop
/// calls `unregister`, which bumps the epoch + frees the registry
/// slot + releases the underlying frame.
#[derive(Debug)]
struct VolumeIo {
    /// Owning cap for the registered DMA scratch buffer.
    cap: Cap<DmaBuffer, Write>,
    /// Logical block size of the underlying device — every transfer
    /// is exactly this many bytes.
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

/// Mounted MINIX volume.
#[derive(Debug)]
pub struct MinixVolume<B: BlockDevice> {
    pub device: Arc<B>,
    pub sb: Superblock,
    pub domain: DomainId,
    pub self_weak: TcbWeak<MinixVolume<B>>,
    /// Per-volume scratch buffer + cap. Serialised by an async
    /// mutex held across the whole submit + copy window in
    /// `read_sector` / `write_sector` (#1979): the buffer is shared
    /// by every sector op on the volume, so the submit and the copy
    /// must be one critical section — a concurrent op's submit would
    /// otherwise overwrite the bytes this op is about to copy out
    /// (or the bytes it just staged in). `narf_lib::mutex::Mutex`
    /// parks waiters on the scheduler waker instead of disabling
    /// IRQs, so holding it across `.await` is safe; the
    /// `IrqSafeSpinLock` this replaces could only ever be held for
    /// the synchronous copy span, which left the window between
    /// submit and copy unserialised. No higher-level serialiser
    /// covers the window: `update` does for the operations of a node
    /// alone, the VFS dispatches `FileOps::read` with no
    /// volume lock, and `BlockDevice::submit` carries no
    /// serialisation contract. Callers that only need `lbs`
    /// (`read_block` / `write_block`) take the lock briefly and
    /// release it before any await. Same shape as squashfs
    /// `read_exact_from`.
    io: Mutex<VolumeIo>,
    /// Serialises block-level read-modify-write sequences per volume
    /// (#1998): `write_inode`, `alloc_bitmap_bit`, `free_bitmap_bit`,
    /// and `write_file`'s per-zone span each read a MINIX block,
    /// patch it in memory, and write it back, and two such sequences
    /// for the same block interleave — both read the pre-write block,
    /// both patch different offsets/bits, the second write-back
    /// clobbers the first's update (lost inode update, double bitmap
    /// allocation, lost zone bytes). The guard is held across the
    /// whole read → patch → write, per sequence, and only there.
    /// `narf_lib::mutex::Mutex` parks waiters on the scheduler waker
    /// instead of disabling IRQs, so holding it across `.await` is
    /// safe; an `IrqSafeSpinLock` could never cover an await span.
    ///
    /// Lock order is total, `block_rmw` before `io`: `block_rmw` is
    /// only ever acquired when no other volume lock but `update` is
    /// held (each site takes it as its first lock action), and while it is held
    /// the only other lock acquired is `io`, taken inside
    /// `read_sector` / `write_sector` (across the submit+copy await
    /// span since #1987 turned `io` into an async mutex) — `io` is
    /// never held while acquiring `block_rmw` (every `io`
    /// acquisition is released when its sector op returns). No site calls another
    /// `block_rmw` taker while holding the guard: `write_inode`,
    /// `alloc_bitmap_bit` and `free_bitmap_bit` call only
    /// `read_block` / `write_block` inside the span, and
    /// `write_file` takes the guard strictly after `map_block_alloc`
    /// returns — the map allocates through `alloc_bitmap_bit`,
    /// which takes this same mutex, so holding it across the map
    /// would nest the mutex and park forever. The `root_inode` /
    /// `inode_cells` spinlocks are taken only after the guard is
    /// dropped. No other code takes `block_rmw`, so no cycle can
    /// form. Forward order against the sibling locks: #1994's `rmw`
    /// is taken *inside* `write_block`'s sub-LBS branch, and `io`
    /// (an async mutex since #1987) is taken inside the sector ops
    /// — both are acquired strictly inside calls made while
    /// `block_rmw` is already held, so the order `block_rmw` →
    /// `rmw` → `io` stays total and neither can ever be held while
    /// acquiring `block_rmw`.
    block_rmw: Mutex<()>,
    /// Held by each operation on a node for as long as it uses the inode it
    /// read: a change writes the whole inode back, and a zone that one
    /// operation frees may be another's by the next. Taken before
    /// `block_rmw`, and never while the caller waits for a mapped page.
    update: Mutex<()>,
    /// Inodes without a link, to be freed under `update`.
    orphans: Arc<Orphans>,
    /// Serialises the sub-LBS read-modify-write sequence in
    /// `write_block` (#1989): a MINIX block smaller than LBS is
    /// written by reading the enclosing sector, patching one
    /// block-sized slice, and writing the sector back, and two
    /// such sequences for different blocks in one sector can
    /// interleave — both read the pre-write sector, both patch
    /// different offsets, the second write-back clobbers the
    /// first's patch. The `io` mutex does NOT cover this: it is
    /// held across the submit + copy window *inside* each sector
    /// op, so it serialises sector ops but not the read → patch
    /// → write sequence spanning two of them. A separate mutex
    /// (rather than holding `io` across the sequence) because
    /// the inner sector ops take `io` themselves — holding `io`
    /// across the sequence would nest the same mutex and park
    /// forever on itself. Lock order is total, RMW before `io`:
    /// the RMW lock is only ever taken in `write_block`'s
    /// sub-LBS branch, which then takes `io` inside
    /// `read_sector` / `write_sector`; `io` is never held while
    /// acquiring the RMW lock (the `lbs` read in `write_block`
    /// releases `io` before the RMW lock is taken, and the
    /// sector ops never take the RMW lock), so no cycle can
    /// form. Per-volume, not per-sector: sub-LBS writes only
    /// occur on unusual volumes (e.g. 1 KiB blocks on a 4 KiB
    /// sector device), the lock is taken only in that branch —
    /// never on the `bs >= lbs` fast path — and a per-sector
    /// map would buy nothing on a rare path for unbounded
    /// growth and a second lock-ordering pair.
    rmw: Mutex<()>,
    /// The superblock's `st_dev`, allocated at mount.
    pub dev: u64,
    /// The root directory's inode, read at mount (Linux `minix_fill_super`
    /// does `minix_iget(s, MINIX_ROOT_INO)` and fails the mount without
    /// it) and refreshed by every `write_inode(1, ..)`. `root()` hands it
    /// to the new node so a sync `stat` of the mount root reports the
    /// on-disk mtime instead of an uncached zero.
    root_inode: IrqSafeSpinLock<Option<super::inode::Inode>>,
    /// Per-inode content generations backing
    /// `FileOps::mmap_cache_generation`, keyed by inode number. Nodes
    /// are minted per lookup, so the counter cannot live on the node:
    /// two opens of one file are two objects, and a write through one
    /// must invalidate pages retained through the other. Volume scope
    /// keyed by the inode number is the one place all opens share.
    cache_generations: IrqSafeSpinLock<CacheGenerations>,
    /// Live `MAP_SHARED` identity anchors by inode number, the minix
    /// half of `FileOps::mmap_backing_identity` (the btrfs
    /// construction): the generic page cache keys retained pages by
    /// the anchor's address, so every open of one inode must report
    /// the one live anchor for it while any node of the inode exists.
    /// Weak so an inode no open references gives its anchor up; a
    /// later open mints a fresh one (safe: generations, below,
    /// distinguish file instances even if an anchor address is
    /// recycled).
    mmap_anchors: IrqSafeSpinLock<BTreeMap<u64, Weak<MmapAnchor>>>,
    /// The one cached inode decode per inode number, shared by
    /// every node of the inode (see [`InodeCell`]). Nodes are
    /// minted per lookup, so the decode cannot live on the node:
    /// two opens of one file are two objects, and a size change
    /// through one must be visible to the other — a per-node copy
    /// is never revalidated and goes stale the moment another
    /// open writes or truncates (#962). Weak, like the anchors:
    /// an inode no open references gives its cell up. A freed inode
    /// loses it, so the next one with its number mints a fresh one.
    inode_cells: IrqSafeSpinLock<BTreeMap<u64, Weak<InodeCell>>>,
    /// Inodes that were read and do not have the time of it on disk yet, each
    /// kept until they do (`mark_inode_dirty`).
    read_inodes: IrqSafeSpinLock<TcbQueue<Arc<InodeCell>>>,
    /// Has the flusher write them.
    late_inodes: LateInodes,
}

/// The inodes that lost their last link.
#[derive(Debug)]
struct Orphans {
    /// Those that nothing uses any more, to be freed.
    queue: IrqSafeSpinLock<TcbChunks<(u32, super::inode::Inode)>>,
    /// All that are still allocated, whether they are in use or in the queue
    /// (`s_remove_count`).
    count: AtomicUsize,
}

/// Content-generation counters for one volume. Values are NOT
/// per-inode counters: every assignment — the first read of an inode,
/// a content mutation, a create — draws a fresh volume-wide tick. A
/// generation therefore names one file *instance* at one mutation
/// epoch: two different inodes (or two successive tenants of one
/// recycled inode number) can never hold the same value, so a
/// retained page's recorded generation can only ever match the file
/// instance that published it. That uniqueness is what makes the
/// generation half of the page cache's (identity, generation) guard
/// sound even when an identity anchor's address is recycled.
#[derive(Debug)]
struct CacheGenerations {
    values: BTreeMap<u64, u64>,
    /// Next tick to issue. Starts at 1: 0 is never a real generation,
    /// so an inode with no entry yet cannot alias an issued one.
    next_tick: u64,
}

impl CacheGenerations {
    fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            next_tick: 1,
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

/// One minix inode's `MAP_SHARED` identity. Every open of a file gets
/// its own [`crate::node::MinixNode`], but `MAP_SHARED` mappings of
/// the same inode must share pages across those opens. The address of
/// the single live anchor per inode number is what
/// `FileOps::mmap_backing_identity` reports; every node of the inode
/// holds it, so it cannot be reused while any open of the inode
/// exists.
#[derive(Debug)]
pub struct MmapAnchor {
    /// The inode number this anchor identifies. Carried for debug
    /// identity only; the anchor's address is the identity.
    _ino: u64,
}

/// One minix inode's cached decode, shared by every node of the
/// inode. Where [`MmapAnchor`] shares *identity*, this shares the
/// *metadata*: there is exactly one in-memory copy of the inode per
/// inode number, so a mutation published through any open — or
/// through `MinixVolume::write_inode` directly — is the copy every
/// other open reads. Coherence by construction rather than by
/// invalidation: no per-node snapshot exists that could go stale.
///
/// The lock is held only synchronously to copy the `Copy` inode in
/// or out, never across an await — the same discipline the per-node
/// cache this replaces used.
#[derive(Debug)]
pub struct InodeCell {
    ino: u32,
    state: IrqSafeSpinLock<CellState>,
    /// Its last link went. The number and the zones stay the inode's until
    /// the last node lets go of this cell.
    orphaned: AtomicBool,
    /// It is in the queue, or was.
    queued: AtomicBool,
    /// It never had a link and may get one: made by `O_TMPFILE` without
    /// `O_EXCL`.
    linkable: AtomicBool,
    orphans: Arc<Orphans>,
}

#[derive(Copy, Clone, Debug)]
struct CellState {
    inode: Option<super::inode::Inode>,
    /// When it was last read, if that is after `inode.atime` was taken from
    /// it. It is apart because a read does not wait for a change that has the
    /// inode in hand, and would lose its time to it.
    read_at: Option<u32>,
    /// `read_at` is not on disk yet.
    read_dirty: bool,
    /// It is in [`MinixVolume::read_inodes`].
    listed: bool,
}

impl Drop for InodeCell {
    /// `iput_final` -> `minix_evict_inode`. Dropping cannot do I/O, so the
    /// next change of the volume, or its sync, frees the inode.
    fn drop(&mut self) {
        self.queue_orphan();
    }
}

impl InodeCell {
    fn new(ino: u32, inode: Option<super::inode::Inode>, orphans: &Arc<Orphans>) -> Self {
        Self {
            ino,
            state: IrqSafeSpinLock::new(CellState {
                inode,
                read_at: None,
                read_dirty: false,
                listed: false,
            }),
            orphaned: AtomicBool::new(false),
            queued: AtomicBool::new(false),
            linkable: AtomicBool::new(false),
            orphans: orphans.clone(),
        }
    }

    /// Leave the inode to be freed, if it lost its last link.
    fn queue_orphan(&self) {
        if self.is_orphaned() && !self.queued.swap(true, Ordering::AcqRel) {
            if let Some(inode) = self.get() {
                self.orphans.queue.lock().push((self.ino, inode));
            }
        }
    }

    /// Whether the file or directory was removed (`IS_DEADDIR`).
    pub fn is_orphaned(&self) -> bool {
        self.orphaned.load(Ordering::Acquire)
    }

    /// Whether it may get its first link ([`MinixVolume::hold_unnamed`]).
    pub(crate) fn is_linkable(&self) -> bool {
        self.linkable.load(Ordering::Acquire)
    }

    /// It gets no first link.
    pub(crate) fn forbid_link(&self) {
        self.linkable.store(false, Ordering::Release);
    }

    /// The cached decode, if any node (or `write_inode`) has
    /// published one yet.
    pub fn get(&self) -> Option<super::inode::Inode> {
        let state = *self.state.lock();
        state.inode.map(|inode| super::inode::Inode {
            atime: state.read_at.unwrap_or(inode.atime),
            ..inode
        })
    }

    /// Publish `inode` as the inode's current decode.
    pub fn store(&self, inode: super::inode::Inode) {
        self.state.lock().inode = Some(inode);
    }

    /// The atime is set now, and no read's any more.
    pub fn forget_read(&self) {
        let mut state = self.state.lock();
        state.read_at = None;
        state.read_dirty = false;
    }

    /// The time of the last read, for an inode that is about to be written.
    fn take_read(&self) -> Option<u32> {
        let mut state = self.state.lock();
        state.read_dirty = false;
        state.read_at
    }

    /// Fill the cell from a fresh decode, unless another node
    /// already published one. Used when a node is minted carrying
    /// a decode: the cell's existing contents, when present, are
    /// at least as current (every mutation publishes through
    /// `write_inode` before it completes), so the decode a lookup
    /// just made is only a seed for an empty cell.
    fn seed(&self, inode: super::inode::Inode) {
        let mut state = self.state.lock();
        if state.inode.is_none() {
            state.inode = Some(inode);
        }
    }
}

impl<B: BlockDevice + 'static> MinixVolume<B> {
    /// Mount a MINIX volume. Reads the block at byte offset 1024 of
    /// the device, validates the magic, decodes the superblock, and
    /// returns an Arc-owned volume.
    pub async fn mount(device: Arc<B>, domain: DomainId) -> Result<TcbArc<Self>, FsError> {
        let lbs = device.logical_block_size() as usize;
        if lbs == 0 || 1024 % lbs != 0 && lbs % 1024 != 0 {
            // We support LBS that evenly divides 1024 (e.g. 512) or
            // is a multiple of 1024 (e.g. 4096). Anything else is
            // pathological — a 768-byte sector device would force
            // partial-block reads we'd rather not support.
            return Err(FsError::Unsupported);
        }
        let buffer = alloc_staging(lbs.max(1024), domain)
            .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
        let cap = register_with_cap(buffer);
        let io = VolumeIo { cap, lbs };

        // Superblock lives at byte offset 1024. Read the sector(s)
        // that span it.
        let sb_lba = 1024u64 / lbs as u64;
        let sb_off_in_sector = (1024usize) % lbs;
        // We need at least 28 bytes of superblock; on a 4096-LBS
        // device the whole superblock fits in one sector, on a
        // 512-LBS device it spans 4. Read 1024 bytes (= 2 sectors
        // on a 512-LBS device, or 1 on a 1024+ LBS).
        let sb_bytes = 1024usize;
        let n_sectors = sb_bytes.div_ceil(lbs);
        let mut buf = vec![0u8; n_sectors * lbs];
        for i in 0..n_sectors {
            let offset = i * lbs;
            Self::read_sector_into(
                &*device,
                &io,
                sb_lba + i as u64,
                &mut buf[offset..offset + lbs],
            )
            .await?;
        }
        let sb = match Superblock::decode(&buf, sb_off_in_sector) {
            Some(sb) => sb,
            None => {
                // Drop io explicitly — its Drop will unregister.
                return Err(FsError::InvalidData);
            }
        };
        if !sb.is_valid() {
            return Err(FsError::InvalidData);
        }

        let dev = narf_filesystem::inode_id::alloc_anon_dev();
        let volume = TcbArc::new_cyclic(|self_weak: &TcbWeak<Self>| MinixVolume {
            device,
            sb,
            domain,
            self_weak: self_weak.clone(),
            io: Mutex::new(io),
            block_rmw: Mutex::new(()),
            update: Mutex::new(()),
            orphans: Arc::new(Orphans {
                queue: IrqSafeSpinLock::new(TcbChunks::new()),
                count: AtomicUsize::new(0),
            }),
            rmw: Mutex::new(()),
            dev,
            root_inode: IrqSafeSpinLock::new(None),
            cache_generations: IrqSafeSpinLock::new(CacheGenerations::new()),
            mmap_anchors: IrqSafeSpinLock::new(BTreeMap::new()),
            inode_cells: IrqSafeSpinLock::new(BTreeMap::new()),
            read_inodes: IrqSafeSpinLock::new(TcbQueue::new()),
            late_inodes: LateInodes::new(&alloc::format!("minix-{dev}"), self_weak.clone()),
        });
        let root = volume.read_inode(super::MINIX_ROOT_INO).await?;
        *volume.root_inode.lock() = Some(root);
        Ok(volume)
    }

    /// Current content generation for inode `ino`. An inode nobody
    /// has issued a generation for yet is assigned a fresh tick on
    /// first read: issuing lazily here (rather than only on mutation)
    /// is what gives a pre-existing, never-mutated file an
    /// instance-unique value before any page can be retained under
    /// it.
    pub fn cache_generation(&self, ino: u32) -> u64 {
        let mut generations = self.cache_generations.lock();
        match generations.values.get(&u64::from(ino)) {
            Some(&generation) => generation,
            None => {
                let generation = generations.fresh_tick();
                generations.values.insert(u64::from(ino), generation);
                generation
            }
        }
    }

    /// Record a change to inode `ino`: a content mutation (bytes or
    /// length), a final unlink, or a create landing a new file on a
    /// (possibly recycled) inode number. Assigns a fresh tick rather
    /// than incrementing, so the value afterwards names the new
    /// instance / epoch and no earlier tenant's. Every such change in
    /// this driver bumps exactly once, before the operation returns,
    /// so a completed write/truncate/unlink can never leave a
    /// retained page looking current.
    pub fn bump_cache_generation(&self, ino: u32) {
        let mut generations = self.cache_generations.lock();
        let generation = generations.fresh_tick();
        generations.values.insert(u64::from(ino), generation);
    }

    /// The live [`MmapAnchor`] for inode `ino`, created on first use.
    /// Dead entries are pruned as the table grows.
    pub fn mmap_anchor(&self, ino: u32) -> Arc<MmapAnchor> {
        let key = u64::from(ino);
        let mut anchors = self.mmap_anchors.lock();
        if let Some(anchor) = anchors.get(&key).and_then(Weak::upgrade) {
            return anchor;
        }
        if anchors.len() >= 256 && anchors.len().is_power_of_two() {
            anchors.retain(|_, anchor| anchor.strong_count() != 0);
        }
        let anchor = Arc::new(MmapAnchor { _ino: key });
        anchors.insert(key, Arc::downgrade(&anchor));
        anchor
    }

    /// The live [`InodeCell`] for inode `ino`, created empty on
    /// first use. Dead entries are pruned as the table grows (same
    /// cadence as [`MinixVolume::mmap_anchor`]).
    pub fn inode_cell(&self, ino: u32) -> Arc<InodeCell> {
        let key = u64::from(ino);
        let mut cells = self.inode_cells.lock();
        if let Some(cell) = cells.get(&key).and_then(Weak::upgrade) {
            return cell;
        }
        if cells.len() >= 256 && cells.len().is_power_of_two() {
            cells.retain(|_, cell| cell.strong_count() != 0);
        }
        let cell = Arc::new(InodeCell::new(ino, None, &self.orphans));
        cells.insert(key, Arc::downgrade(&cell));
        cell
    }

    /// The live [`InodeCell`] for inode `ino`, seeded with `inode`
    /// when the cell is newly created or still empty. A cell that
    /// already holds a decode keeps it — see [`InodeCell::seed`].
    pub fn inode_cell_seeded(&self, ino: u32, inode: super::inode::Inode) -> Arc<InodeCell> {
        let key = u64::from(ino);
        let mut cells = self.inode_cells.lock();
        if let Some(cell) = cells.get(&key).and_then(Weak::upgrade) {
            drop(cells);
            cell.seed(inode);
            return cell;
        }
        if cells.len() >= 256 && cells.len().is_power_of_two() {
            cells.retain(|_, cell| cell.strong_count() != 0);
        }
        let cell = Arc::new(InodeCell::new(ino, Some(inode), &self.orphans));
        cells.insert(key, Arc::downgrade(&cell));
        cell
    }

    /// The live [`InodeCell`] for inode `ino`, if one exists —
    /// never creates one. For publishers (write_inode, free_inode)
    /// that must not mint state for an inode nobody holds open.
    fn live_inode_cell(&self, ino: u32) -> Option<Arc<InodeCell>> {
        self.inode_cells
            .lock()
            .get(&u64::from(ino))
            .and_then(Weak::upgrade)
    }

    /// Read one device sector (LBS bytes) into `dst`. `dst.len()`
    /// must equal LBS.
    ///
    /// The async mutex is held across the whole submit + copy
    /// window (#1979): the scratch buffer is shared by every sector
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
        // `Arc<DmaBuffer>` outside this clone.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let src = unsafe { core::slice::from_raw_parts(buf.as_ptr(), lbs) };
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Write one device sector (LBS bytes) from `src`. Inverse of
    /// `read_sector`. `src.len()` must equal LBS.
    ///
    /// Same window as `read_sector`, mirrored: the stage-in and the
    /// submit must be one critical section under the async mutex, or
    /// a concurrent read's submit overwrites the staged bytes before
    /// this op's DMA runs (#1979).
    pub async fn write_sector(&self, lba: u64, src: &[u8]) -> Result<(), FsError> {
        let io = self.io.lock().await;
        let lbs = io.lbs;
        if src.len() != lbs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        // Stage the bytes into the DMA scratch buffer first.
        let buf = io
            .buffer()
            .ok_or(FsError::Io(narf_block::BlockError::PermissionDenied))?;
        // SAFETY: see `read_sector`. The cap → registry resolve
        // guarantees the buffer is alive; the mutex serialises
        // ops, so no concurrent user.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let dst = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr(), lbs) };
        dst.copy_from_slice(src);
        let cap = io.cap;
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

    /// Write one MINIX *block* from `src`. Inverse of `read_block`.
    pub async fn write_block(&self, block_no: u32, src: &[u8]) -> Result<(), FsError> {
        let bs = self.sb.block_size as usize;
        if src.len() != bs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let lbs = self.io.lock().await.lbs;
        let start_lba = block_no as u64 * bs as u64 / lbs as u64;
        if bs >= lbs {
            let n = bs / lbs;
            for i in 0..n {
                let offset = i * lbs;
                self.write_sector(start_lba + i as u64, &src[offset..offset + lbs])
                    .await?;
            }
        } else {
            // MINIX block smaller than LBS — read-modify-write the
            // enclosing device sector. The whole sequence is
            // serialised by the RMW mutex (#1989): without it two
            // concurrent writes to different blocks in one sector
            // both read the pre-write sector and the second
            // write-back clobbers the first's patch. The mutex is
            // separate from `io` — the inner sector ops take `io`
            // themselves, so holding `io` here would deadlock on
            // nesting (see the field comment for the lock-order
            // argument). `read_block`'s sub-LBS branch needs no
            // such lock: it only reads the enclosing sector, so it
            // cannot clobber another writer's patch; a read racing
            // a write observes either the pre- or the post-write
            // sector, both valid linearisable snapshots.
            let _rmw = self.rmw.lock().await;
            let mut sector = vec![0u8; lbs];
            self.read_sector(start_lba, &mut sector).await?;
            let off_in_sector = (block_no as usize * bs) % lbs;
            sector[off_in_sector..off_in_sector + bs].copy_from_slice(src);
            self.write_sector(start_lba, &sector).await?;
        }
        Ok(())
    }

    /// Write one MINIX zone from `src`. Inverse of `read_zone`.
    pub async fn write_zone(&self, zone_no: u32, src: &[u8]) -> Result<(), FsError> {
        let zs = self.sb.zone_size() as usize;
        if src.len() != zs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let blocks_per_zone = (1u32 << self.sb.log_zone_size as u32) as usize;
        let bs = self.sb.block_size as usize;
        for i in 0..blocks_per_zone {
            let block = zone_no
                .checked_mul(blocks_per_zone as u32)
                .and_then(|b| b.checked_add(i as u32))
                .ok_or(FsError::Io(narf_block::BlockError::InvalidRange))?;
            self.write_block(block, &src[i * bs..(i + 1) * bs]).await?;
        }
        Ok(())
    }

    /// Read one MINIX *block* (`sb.block_size` bytes) into `dst`.
    /// `dst.len()` must equal `sb.block_size`. Issues however many
    /// device sector reads are needed to span one MINIX block.
    pub async fn read_block(&self, block_no: u32, dst: &mut [u8]) -> Result<(), FsError> {
        let bs = self.sb.block_size as usize;
        if dst.len() != bs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let lbs = self.io.lock().await.lbs;
        let start_lba = block_no as u64 * bs as u64 / lbs as u64;
        if bs >= lbs {
            // MINIX block is a multiple of LBS: read N sectors.
            let n = bs / lbs;
            for i in 0..n {
                let offset = i * lbs;
                self.read_sector(start_lba + i as u64, &mut dst[offset..offset + lbs])
                    .await?;
            }
        } else {
            // MINIX block is smaller than LBS (e.g. 1 KiB block on
            // 4 KiB sector device): read the enclosing sector, then
            // copy the relevant chunk. This is unusual but the spec
            // allows it for V3-with-large-sector volumes.
            let mut sector = vec![0u8; lbs];
            self.read_sector(start_lba, &mut sector).await?;
            let off_in_sector = (block_no as usize * bs) % lbs;
            dst.copy_from_slice(&sector[off_in_sector..off_in_sector + bs]);
        }
        Ok(())
    }

    /// Read one MINIX zone (`sb.zone_size()` bytes). Identical to
    /// `read_block` when `s_log_zone_size == 0` (always, in
    /// practice).
    pub async fn read_zone(&self, zone_no: u32, dst: &mut [u8]) -> Result<(), FsError> {
        let zs = self.sb.zone_size() as usize;
        if dst.len() != zs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let blocks_per_zone = (1u32 << self.sb.log_zone_size as u32) as usize;
        let bs = self.sb.block_size as usize;
        for i in 0..blocks_per_zone {
            let block = zone_no
                .checked_mul(blocks_per_zone as u32)
                .and_then(|b| b.checked_add(i as u32))
                .ok_or(FsError::Io(narf_block::BlockError::InvalidRange))?;
            self.read_block(block, &mut dst[i * bs..(i + 1) * bs])
                .await?;
        }
        Ok(())
    }

    /// Read inode `ino` (1-based) from the inode table.
    pub async fn read_inode(&self, ino: u32) -> Result<super::inode::Inode, FsError> {
        let (block, off_in_block) = self.sb.inode_location(ino).ok_or(FsError::NotFound)?;
        let bs = self.sb.block_size as usize;
        let mut buf = vec![0u8; bs];
        self.read_block(block, &mut buf).await?;
        super::inode::Inode::decode(self.sb.version, &buf, off_in_block as usize)
            .ok_or(FsError::Io(narf_block::BlockError::IOError))
    }

    /// Resolve `block_in_file` (zone-sized index into the file) to
    /// an absolute zone number, walking the direct / indirect /
    /// double-indirect / triple-indirect tables as needed.
    /// Returns `None` for a hole (zero zone pointer along the path).
    pub async fn map_block(
        &self,
        inode: &super::inode::Inode,
        block_in_file: u32,
    ) -> Result<Option<u32>, FsError> {
        use super::inode::{DBL_SLOT, DIRECT_ZONES, IND_SLOT, TRI_SLOT};
        let zpb = self.sb.zone_ptrs_per_block();
        let direct = DIRECT_ZONES as u32;
        if block_in_file < direct {
            let z = inode.zones[block_in_file as usize];
            return Ok(if z == 0 { None } else { Some(z) });
        }
        let mut idx = block_in_file - direct;

        // Single-indirect.
        if idx < zpb {
            let ind = inode.zones[IND_SLOT];
            if ind == 0 {
                return Ok(None);
            }
            return self.read_zone_ptr(ind, idx).await;
        }
        idx -= zpb;

        // Double-indirect.
        if idx < zpb * zpb {
            let dbl = inode.zones[DBL_SLOT];
            if dbl == 0 {
                return Ok(None);
            }
            let outer = idx / zpb;
            let inner = idx % zpb;
            let mid = match self.read_zone_ptr(dbl, outer).await? {
                Some(m) => m,
                None => return Ok(None),
            };
            return self.read_zone_ptr(mid, inner).await;
        }
        idx -= zpb * zpb;

        // Triple-indirect (V2/V3 only).
        if matches!(self.sb.version, super::MinixVersion::V1) {
            return Ok(None);
        }
        let tri = inode.zones[TRI_SLOT];
        if tri == 0 {
            return Ok(None);
        }
        let outer = idx / (zpb * zpb);
        let mid_idx = (idx / zpb) % zpb;
        let inner = idx % zpb;
        let mid = match self.read_zone_ptr(tri, outer).await? {
            Some(m) => m,
            None => return Ok(None),
        };
        let inner_blk = match self.read_zone_ptr(mid, mid_idx).await? {
            Some(i) => i,
            None => return Ok(None),
        };
        self.read_zone_ptr(inner_blk, inner).await
    }

    /// Read the `idx`-th zone pointer from the indirect block at
    /// `block_no`. Returns `None` if the slot is zero (hole).
    async fn read_zone_ptr(&self, block_no: u32, idx: u32) -> Result<Option<u32>, FsError> {
        let bs = self.sb.block_size as usize;
        let mut buf = vec![0u8; bs];
        self.read_block(block_no, &mut buf).await?;
        let zps = self.sb.zone_ptr_size();
        let off = idx as usize * zps;
        if off + zps > bs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let z = match self.sb.version {
            super::MinixVersion::V1 => u16::from_le_bytes([buf[off], buf[off + 1]]) as u32,
            super::MinixVersion::V2 | super::MinixVersion::V3 => {
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
            }
        };
        Ok(if z == 0 { None } else { Some(z) })
    }

    /// Read up to `dst.len()` bytes from `inode` starting at
    /// `offset`. Holes read back as zero. Returns the number of
    /// bytes read; a return value < `dst.len()` and < remaining file
    /// size is impossible — we always satisfy as much as the file
    /// holds.
    pub async fn read_file(
        &self,
        inode: &super::inode::Inode,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, FsError> {
        let size = inode.size as u64;
        if offset >= size {
            return Ok(0);
        }
        let zs = self.sb.zone_size() as u64;
        let to_read = core::cmp::min(dst.len() as u64, size - offset);
        let mut total = 0usize;
        let mut remaining = to_read as usize;
        let mut cur_off = offset;

        while remaining > 0 {
            let block_in_file = (cur_off / zs) as u32;
            let zone_offset = (cur_off % zs) as usize;
            let n = core::cmp::min(remaining, zs as usize - zone_offset);

            let zone = self.map_block(inode, block_in_file).await?;
            match zone {
                Some(zone_no) => {
                    let mut zbuf = vec![0u8; zs as usize];
                    self.read_zone(zone_no, &mut zbuf).await?;
                    dst[total..total + n].copy_from_slice(&zbuf[zone_offset..zone_offset + n]);
                }
                None => {
                    // Hole — zero-fill.
                    for b in &mut dst[total..total + n] {
                        *b = 0;
                    }
                }
            }
            total += n;
            remaining -= n;
            cur_off += n as u64;
        }
        Ok(total)
    }

    /// Read the full directory contents of `inode` (which must be a
    /// directory) into a `Vec<u8>` and return it. Sized at
    /// `inode.size` bytes. A directory has no holes, so one larger than the
    /// data zones, or than the device, is damaged (`EUCLEAN`).
    pub async fn read_dir_bytes(&self, inode: &super::inode::Inode) -> Result<Vec<u8>, FsError> {
        let zones = u64::from(self.sb.nzones - self.sb.first_data_zone);
        let on_device = self
            .device
            .capacity_blocks()
            .saturating_mul(u64::from(self.device.logical_block_size()));
        let most = (zones * u64::from(self.sb.zone_size())).min(on_device);
        if u64::from(inode.size) > most {
            return Err(FsError::Corrupted);
        }
        let len = inode.size as usize;
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|_| FsError::OutOfMemory)?;
        out.resize(len, 0u8);
        let n = self.read_file(inode, 0, &mut out).await?;
        out.truncate(n);
        Ok(out)
    }

    // ── Write paths ─────────────────────────────────────────────

    /// Write inode `ino` (1-based) back into the inode table.
    ///
    /// The read → encode → write is serialised per volume (#1998):
    /// two concurrent `write_inode`s to different inodes in one
    /// inode-table block would otherwise both read, both encode
    /// different offsets, and the second write-back would clobber
    /// the first's update. The guard is dropped before the
    /// `root_inode` / cell publishes below, which need no cover.
    pub async fn write_inode(&self, ino: u32, inode: &super::inode::Inode) -> Result<(), FsError> {
        let (block, off_in_block) = self.sb.inode_location(ino).ok_or(FsError::NotFound)?;
        let bs = self.sb.block_size as usize;
        let mut buf = vec![0u8; bs];
        let mut inode = *inode;
        if let Some(read_at) = self.live_inode_cell(ino).and_then(|cell| cell.take_read()) {
            inode.atime = read_at;
        }
        {
            let _block_rmw = self.block_rmw.lock().await;
            self.read_block(block, &mut buf).await?;
            inode.encode(self.sb.version, &mut buf, off_in_block as usize);
            self.write_block(block, &buf).await?;
        }
        if ino == super::MINIX_ROOT_INO {
            *self.root_inode.lock() = Some(inode);
        }
        // Publish into the shared cell, so every open of this inode
        // reads the decode just persisted — including writes that
        // bypass the inode's own node (unlink/rmdir publish the
        // victim's decremented link count through here).
        if let Some(cell) = self.live_inode_cell(ino) {
            cell.store(inode);
        }
        Ok(())
    }

    /// Bitmap-allocator helper (Linux `fs/minix/bitmap.c`
    /// `minix_find_first_zero_bit` equivalent).
    ///
    /// Scans a bitmap region (`start_block` for `n_blocks`) for the
    /// first zero bit, sets it, writes the block back, and returns
    /// the (1-based) ordinal of the bit. Returns `FsError::NoSpace`
    /// when every bit is set.
    ///
    /// Bit 0 of the bitmap is reserved (Tanenbaum §5: bitmap counts
    /// from 1 so inode/zone 0 is always "free", which collapses on
    /// the convention "inode 0 / zone 0 means absent"). The MINIX
    /// `mkfs` initialises bit 0 = 1 for that reason; we honour it on
    /// allocation by skipping bit 0 of the first bitmap block.
    ///
    /// The scan → set → write is serialised per volume (#1998): two
    /// concurrent allocations would otherwise both read the same
    /// bitmap block, both find the same first zero bit, and hand the
    /// same inode/zone ordinal out twice. The guard covers the whole
    /// scan loop — the claim is only atomic if no other scan can
    /// interleave between the read of a block and the write-back
    /// that sets the bit.
    async fn alloc_bitmap_bit(
        &self,
        start_block: u32,
        n_blocks: u32,
        max_ordinal: u32,
    ) -> Result<u32, FsError> {
        let _block_rmw = self.block_rmw.lock().await;
        let bs = self.sb.block_size as usize;
        let mut buf = vec![0u8; bs];
        for blk in 0..n_blocks {
            self.read_block(start_block + blk, &mut buf).await?;
            for (byte_idx, byte) in buf.iter_mut().enumerate() {
                if *byte == 0xFF {
                    continue;
                }
                for bit in 0..8u32 {
                    if *byte & (1 << bit) != 0 {
                        continue;
                    }
                    let ordinal = blk * (bs as u32 * 8) + byte_idx as u32 * 8 + bit;
                    if ordinal == 0 {
                        // Reserved per MINIX convention.
                        continue;
                    }
                    if ordinal > max_ordinal {
                        return Err(FsError::NoSpace);
                    }
                    *byte |= 1 << bit;
                    self.write_block(start_block + blk, &buf).await?;
                    return Ok(ordinal);
                }
            }
        }
        Err(FsError::NoSpace)
    }

    /// Bitmap-free helper. Clears the bit corresponding to `ordinal`
    /// in the bitmap region. Idempotent at the byte level; if the bit
    /// was already clear we still write the (unchanged) block back.
    ///
    /// The read → clear → write is serialised per volume (#1998):
    /// a free racing a concurrent alloc (or another free) would
    /// otherwise write back a stale block and clobber the alloc's
    /// set bit — the ordinal stays handed out while its bit reads
    /// clear, so it is handed out a second time.
    async fn free_bitmap_bit(
        &self,
        start_block: u32,
        n_blocks: u32,
        ordinal: u32,
    ) -> Result<(), FsError> {
        let _block_rmw = self.block_rmw.lock().await;
        let bs = self.sb.block_size as usize;
        let bits_per_block = (bs * 8) as u32;
        let blk_offset = ordinal / bits_per_block;
        if blk_offset >= n_blocks {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let bit_within = ordinal % bits_per_block;
        let byte_idx = (bit_within / 8) as usize;
        let bit_idx = bit_within % 8;
        let mut buf = vec![0u8; bs];
        let blk = start_block + blk_offset;
        self.read_block(blk, &mut buf).await?;
        buf[byte_idx] &= !(1u8 << bit_idx);
        self.write_block(blk, &buf).await
    }

    /// `count_free`: the clear bits of every bitmap block holding the first
    /// `numbits` bits, at most `n_blocks` from `start_block`.
    async fn count_free_bits(
        &self,
        start_block: u32,
        n_blocks: u32,
        numbits: u32,
    ) -> Result<u64, FsError> {
        let bs = self.sb.block_size as usize;
        let blocks = numbits.div_ceil(bs as u32 * 8).min(n_blocks);
        let mut buf = vec![0u8; bs];
        let mut free = 0u64;
        for blk in 0..blocks {
            self.read_block(start_block + blk, &mut buf).await?;
            free += buf
                .iter()
                .map(|byte| u64::from(byte.count_zeros()))
                .sum::<u64>();
        }
        Ok(free)
    }

    /// Allocate a fresh inode. Returns the (1-based) inode number.
    pub async fn alloc_inode(&self) -> Result<u32, FsError> {
        let imap_start = self.sb.imap_first_block();
        let n = self.sb.imap_blocks;
        self.alloc_bitmap_bit(imap_start, n, self.sb.ninodes).await
    }

    /// Free inode `ino`, which nothing uses. A node that is left over goes on
    /// with a cell that says so, and the next file of this number has its own.
    pub async fn free_inode(&self, ino: u32) -> Result<(), FsError> {
        let imap_start = self.sb.imap_first_block();
        let n = self.sb.imap_blocks;
        self.inode_cells.lock().remove(&u64::from(ino));
        self.free_bitmap_bit(imap_start, n, ino).await
    }

    /// Keep other operations out while this one looks at an inode.
    pub(crate) async fn lock_reads(&self) -> MutexGuard<'_, ()> {
        self.update.lock().await
    }

    /// Keep other operations out while this one changes the volume, and free
    /// first what was removed and is not open any more.
    pub(crate) async fn lock_updates(&self) -> MutexGuard<'_, ()> {
        let guard = self.update.lock().await;
        self.free_orphans().await;
        guard
    }

    /// The last link of `ino` is gone, as `inode`, already on disk, says. The
    /// inode is freed at once if nothing holds a node of it: an open file, or
    /// a dentry until its grace period ends. The caller holds `update`.
    pub(crate) async fn orphan_inode(&self, ino: u32, inode: super::inode::Inode) {
        // Its times need no writing any more, which would keep it.
        self.read_inodes.lock().retain(|cell| cell.ino != ino);
        let cell = self.inode_cell(ino);
        cell.store(inode);
        self.orphans.count.fetch_add(1, Ordering::AcqRel);
        if cell.orphaned.swap(true, Ordering::AcqRel) {
            // A damaged count of links, less than there were names.
            self.orphans.count.fetch_sub(1, Ordering::AcqRel);
        }
        drop(cell);
        self.free_orphans().await;
    }

    /// `cell`'s inode was made without a link, for `O_TMPFILE`: it is freed
    /// when nothing holds the cell any more. The caller holds `update`.
    pub(crate) fn hold_unnamed(&self, cell: &InodeCell) {
        self.orphans.count.fetch_add(1, Ordering::AcqRel);
        cell.linkable.store(true, Ordering::Release);
        cell.orphaned.store(true, Ordering::Release);
    }

    /// `cell`'s inode, of [`Self::hold_unnamed`], has a name now and stays.
    /// The caller holds `update` and the cell.
    pub(crate) fn keep_named(&self, cell: &InodeCell) {
        cell.linkable.store(false, Ordering::Release);
        if cell.orphaned.swap(false, Ordering::AcqRel) {
            self.orphans.count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// A function of its own so that the queue is not locked over an await.
    fn pop_orphan(&self) -> Option<(u32, super::inode::Inode)> {
        self.orphans.queue.lock().pop()
    }

    /// Free the inodes that wait for it. The caller holds `update`. One that
    /// cannot be freed stays allocated, for `fsck.minix` to find.
    async fn free_orphans(&self) {
        while !self.is_read_only() {
            let Some((ino, inode)) = self.pop_orphan() else {
                break;
            };
            let _ = self.evict_inode(ino, inode).await;
            self.orphans.count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// `minix_evict_inode`: free the zones, then clear and free the inode.
    async fn evict_inode(&self, ino: u32, mut inode: super::inode::Inode) -> Result<(), FsError> {
        use super::inode::mode;
        self.bump_cache_generation(ino);
        // A device inode has its number in `i_zone[0]`, and no zone.
        if !matches!(inode.mode & mode::IFMT, mode::IFCHR | mode::IFBLK) {
            self.truncate_inode(&mut inode).await?;
        }
        // `minix_clear_inode`.
        inode.nlinks = 0;
        inode.mode = 0;
        self.write_inode(ino, &inode).await?;
        self.free_inode(ino).await
    }

    fn is_read_only(&self) -> bool {
        use narf_filesystem::sb_flags;
        let Some(volume) = self.self_weak.upgrade() else {
            return false;
        };
        let volume: TcbArc<dyn FsInstance> = volume;
        sb_flags::of(&volume) & sb_flags::RDONLY != 0
    }

    /// Whether an inode that lost its last link is still allocated
    /// (`s_remove_count`).
    fn has_open_unlinked(&self) -> bool {
        self.orphans.count.load(Ordering::Acquire) != 0
    }

    /// `sync_filesystem`: every write went to the device already, so free what
    /// waits for it, once dentries that are gone have let go of it, and flush
    /// the device's cache.
    pub(crate) async fn sync(&self) -> Result<(), FsError> {
        if self.has_open_unlinked() {
            narf_rcu::sync_async().await;
        }
        let _update = self.lock_updates().await;
        // The first error, after all had their turn.
        let mut times = Ok(());
        while let Some(written) = self.write_a_read_time().await {
            times = times.and(written);
        }
        self.flush().await?;
        times
    }

    /// The inode was read now (`touch_atime`). The flusher or a sync writes it.
    /// V1 has no place for it, so only whoever has the inode open sees it.
    pub(crate) fn inode_read(&self, cell: &Arc<InodeCell>, now: u32) {
        {
            let mut state = cell.state.lock();
            state.read_at = Some(now);
            if self.sb.version == super::MinixVersion::V1 || cell.is_orphaned() {
                return;
            }
            state.read_dirty = true;
            if core::mem::replace(&mut state.listed, true) {
                return;
            }
        }
        self.read_inodes.lock().push_back(Arc::clone(cell));
        self.late_inodes.mark_dirty();
    }

    /// Write one of the inodes that wait for it, if there is one. What cannot be
    /// written is not tried again, as in Linux. The caller holds `update`.
    async fn write_a_read_time(&self) -> Option<Result<(), FsError>> {
        let cell = self.read_inodes.lock().pop_front()?;
        cell.state.lock().listed = false;
        Some(self.write_if_read(&cell).await)
    }

    /// `minix_write_inode` of an inode that was read since the last time. The
    /// caller holds `update`.
    pub(crate) async fn write_if_read(&self, cell: &InodeCell) -> Result<(), FsError> {
        let due = cell.state.lock().read_dirty && !cell.is_orphaned();
        match cell.get() {
            Some(inode) if due => self.write_inode(cell.ino, &inode).await,
            _ => Ok(()),
        }
    }

    /// The inode as whoever has it open sees it, or as it is on disk.
    pub(crate) async fn current_inode(&self, ino: u32) -> Result<super::inode::Inode, FsError> {
        match self.live_inode_cell(ino).and_then(|cell| cell.get()) {
            Some(inode) => Ok(inode),
            None => self.read_inode(ino).await,
        }
    }

    /// `sbi->s_link_max`.
    pub(crate) fn max_links(&self) -> u16 {
        match self.sb.version {
            super::MinixVersion::V1 => 250,
            super::MinixVersion::V2 | super::MinixVersion::V3 => 65530,
        }
    }

    pub(crate) async fn flush(&self) -> Result<(), FsError> {
        self.device.flush_result().await.map_err(FsError::Io)
    }

    /// Allocate a fresh zone. Returns the absolute zone number.
    /// Tanenbaum §5: the zone bitmap is indexed from
    /// `first_data_zone` (bit 0 of the zmap → zone
    /// `first_data_zone`). We expose the absolute zone number so
    /// the inode `zones[]` field can be filled directly.
    pub async fn alloc_zone(&self) -> Result<u32, FsError> {
        let zmap_start = self.sb.zmap_first_block();
        let n = self.sb.zmap_blocks;
        // Max bitmap ordinal = data zones available.
        let max_data_zones = self.sb.nzones.saturating_sub(self.sb.first_data_zone);
        let ordinal = self.alloc_bitmap_bit(zmap_start, n, max_data_zones).await?;
        // Bit `k` → absolute zone `first_data_zone + k - 1` (the
        // "-1" because the bitmap counts from bit 1, with bit 0
        // reserved per convention).
        let abs = self
            .sb
            .first_data_zone
            .checked_add(ordinal - 1)
            .ok_or(FsError::NoSpace)?;
        Ok(abs)
    }

    /// Free zone `zone_no` (absolute zone number). As in
    /// `minix_free_block`, a damaged pointer to no data zone frees
    /// nothing and is no error, so that the zones after it still go.
    pub async fn free_zone(&self, zone_no: u32) -> Result<(), FsError> {
        let zmap_start = self.sb.zmap_first_block();
        let n = self.sb.zmap_blocks;
        if !(self.sb.first_data_zone..self.sb.nzones).contains(&zone_no) {
            return Ok(());
        }
        let ordinal = zone_no - self.sb.first_data_zone + 1;
        self.free_bitmap_bit(zmap_start, n, ordinal).await
    }

    /// Map a file's block-in-file → absolute zone, allocating
    /// zones (and indirect-block pointers) as needed. Used by
    /// `write_file` so writes that extend the file or fill holes
    /// can route data into freshly-allocated zones.
    ///
    /// The `inode` reference is updated in place. The caller is
    /// responsible for persisting the inode via `write_inode`.
    pub async fn map_block_alloc(
        &self,
        inode: &mut super::inode::Inode,
        block_in_file: u32,
    ) -> Result<u32, FsError> {
        use super::inode::{DBL_SLOT, DIRECT_ZONES, IND_SLOT, TRI_SLOT};
        let zpb = self.sb.zone_ptrs_per_block();
        let direct = DIRECT_ZONES as u32;
        if block_in_file < direct {
            if inode.zones[block_in_file as usize] == 0 {
                let z = self.alloc_zone().await?;
                inode.zones[block_in_file as usize] = z;
                // Zero-fill the freshly-allocated zone.
                let zs = self.sb.zone_size() as usize;
                let zeros = vec![0u8; zs];
                self.write_zone(z, &zeros).await?;
            }
            return Ok(inode.zones[block_in_file as usize]);
        }
        let mut idx = block_in_file - direct;
        if idx < zpb {
            if inode.zones[IND_SLOT] == 0 {
                let z = self.alloc_zone().await?;
                inode.zones[IND_SLOT] = z;
                let zs = self.sb.zone_size() as usize;
                let zeros = vec![0u8; zs];
                self.write_zone(z, &zeros).await?;
            }
            return self.alloc_indirect(inode.zones[IND_SLOT], idx).await;
        }
        idx -= zpb;
        if idx < zpb * zpb {
            if inode.zones[DBL_SLOT] == 0 {
                let z = self.alloc_zone().await?;
                inode.zones[DBL_SLOT] = z;
                let zs = self.sb.zone_size() as usize;
                let zeros = vec![0u8; zs];
                self.write_zone(z, &zeros).await?;
            }
            let outer = idx / zpb;
            let inner = idx % zpb;
            let mid_slot = self.alloc_indirect(inode.zones[DBL_SLOT], outer).await?;
            return self.alloc_indirect(mid_slot, inner).await;
        }
        idx -= zpb * zpb;
        if matches!(self.sb.version, super::MinixVersion::V1) {
            return Err(FsError::NoSpace);
        }
        if inode.zones[TRI_SLOT] == 0 {
            let z = self.alloc_zone().await?;
            inode.zones[TRI_SLOT] = z;
            let zs = self.sb.zone_size() as usize;
            let zeros = vec![0u8; zs];
            self.write_zone(z, &zeros).await?;
        }
        let outer = idx / (zpb * zpb);
        let mid_idx = (idx / zpb) % zpb;
        let inner = idx % zpb;
        let mid = self.alloc_indirect(inode.zones[TRI_SLOT], outer).await?;
        let inner_blk = self.alloc_indirect(mid, mid_idx).await?;
        self.alloc_indirect(inner_blk, inner).await
    }

    /// Helper: read/alloc/write one zone pointer at `idx` in
    /// indirect block `block_no`. If the slot is zero, allocates a
    /// fresh zone and writes the pointer back. Returns the resolved
    /// zone number.
    async fn alloc_indirect(&self, block_no: u32, idx: u32) -> Result<u32, FsError> {
        let bs = self.sb.block_size as usize;
        let mut buf = vec![0u8; bs];
        self.read_block(block_no, &mut buf).await?;
        let zps = self.sb.zone_ptr_size();
        let off = idx as usize * zps;
        if off + zps > bs {
            return Err(FsError::Io(narf_block::BlockError::InvalidRange));
        }
        let cur = match self.sb.version {
            super::MinixVersion::V1 => u16::from_le_bytes([buf[off], buf[off + 1]]) as u32,
            super::MinixVersion::V2 | super::MinixVersion::V3 => {
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
            }
        };
        if cur != 0 {
            return Ok(cur);
        }
        let z = self.alloc_zone().await?;
        match self.sb.version {
            super::MinixVersion::V1 => {
                let bytes = (z as u16).to_le_bytes();
                buf[off..off + 2].copy_from_slice(&bytes);
            }
            super::MinixVersion::V2 | super::MinixVersion::V3 => {
                buf[off..off + 4].copy_from_slice(&z.to_le_bytes());
            }
        }
        self.write_block(block_no, &buf).await?;
        // Zero-fill the freshly-allocated zone (it may be used as a
        // data zone or another indirect block).
        let zs = self.sb.zone_size() as usize;
        let zeros = vec![0u8; zs];
        self.write_zone(z, &zeros).await?;
        Ok(z)
    }

    /// Free every zone an inode owns (direct + indirect) and zero
    /// the inode's `zones[]` field. Used by `unlink` / `rmdir` /
    /// `truncate(0)`.
    pub async fn truncate_inode(&self, inode: &mut super::inode::Inode) -> Result<(), FsError> {
        use super::inode::{DBL_SLOT, DIRECT_ZONES, IND_SLOT, TRI_SLOT};
        let zpb = self.sb.zone_ptrs_per_block();

        for i in 0..DIRECT_ZONES {
            let z = inode.zones[i];
            if z != 0 {
                self.free_zone(z).await?;
                inode.zones[i] = 0;
            }
        }
        // Single-indirect.
        let ind = inode.zones[IND_SLOT];
        if ind != 0 {
            self.free_indirect_one(ind, zpb).await?;
            self.free_zone(ind).await?;
            inode.zones[IND_SLOT] = 0;
        }
        // Double-indirect.
        let dbl = inode.zones[DBL_SLOT];
        if dbl != 0 {
            let bs = self.sb.block_size as usize;
            let mut buf = vec![0u8; bs];
            self.read_block(dbl, &mut buf).await?;
            for i in 0..zpb {
                let inner = self.read_indirect_slot(&buf, i);
                if inner != 0 {
                    self.free_indirect_one(inner, zpb).await?;
                    self.free_zone(inner).await?;
                }
            }
            self.free_zone(dbl).await?;
            inode.zones[DBL_SLOT] = 0;
        }
        // Triple-indirect.
        if !matches!(self.sb.version, super::MinixVersion::V1) {
            let tri = inode.zones[TRI_SLOT];
            if tri != 0 {
                let bs = self.sb.block_size as usize;
                let mut buf = vec![0u8; bs];
                self.read_block(tri, &mut buf).await?;
                for i in 0..zpb {
                    let mid = self.read_indirect_slot(&buf, i);
                    if mid != 0 {
                        let mut mbuf = vec![0u8; bs];
                        self.read_block(mid, &mut mbuf).await?;
                        for j in 0..zpb {
                            let inner = self.read_indirect_slot(&mbuf, j);
                            if inner != 0 {
                                self.free_indirect_one(inner, zpb).await?;
                                self.free_zone(inner).await?;
                            }
                        }
                        self.free_zone(mid).await?;
                    }
                }
                self.free_zone(tri).await?;
                inode.zones[TRI_SLOT] = 0;
            }
        }
        inode.size = 0;
        Ok(())
    }

    /// Release the tail of `inode` for a truncate shrink to
    /// `new_size` (issue #844): every zone at file-zone index
    /// `ceil(new_size / zone_size)` or beyond is detached and freed,
    /// and the bytes of the last kept zone past `new_size` are
    /// zeroed on disk. Without this, shrink only moved `i_size` and
    /// a later regrow (a size-only bump) re-served the retained
    /// zones' pre-shrink bytes instead of zeros.
    ///
    /// `inode.size` is deliberately NOT updated here — the caller
    /// commits the new size with its final `write_inode`, last, so
    /// a failure below never leaves a persisted inode claiming a
    /// size whose zones are half-released. The phases are ordered
    /// so every intermediate state is safe:
    ///
    /// 1. **Detach.** Zone pointers at index >= keep are cleared —
    ///    indirect blocks are rewritten on disk as they are
    ///    detached; direct slots and indirect roots are cleared in
    ///    the in-memory inode. Nothing is freed yet, so a failure
    ///    here changes no allocation state (the tail simply reads
    ///    as holes where its pointers were already cleared).
    /// 2. **Persist the detach.** The inode is written back with
    ///    the cleared slots and the OLD size. After this write no
    ///    persisted pointer references a detached zone.
    /// 3. **Free.** Detached zones are released in the zone bitmap
    ///    (contents before the indirect blocks that listed them,
    ///    `truncate_inode`'s order). A failure here can only leak
    ///    zones — marked used but unreferenced — never alias one:
    ///    phase 2 guarantees nothing persisted points at them.
    /// 4. **Zero the partial tail.** The last kept zone's bytes
    ///    past the new EOF are zeroed, so the size-only regrow path
    ///    serves zeros from the retained zone. Done after the frees
    ///    so an abort before this point leaves the kept data —
    ///    including the partial zone — byte-identical.
    ///
    /// On error the caller restores its cached inode to the
    /// pre-truncate copy (as the `unmap_mapping_range` failure path
    /// in `node::truncate` does); the on-disk inode still claims
    /// the old size and every zone it references is still allocated.
    pub async fn truncate_shrink(
        &self,
        ino: u32,
        inode: &mut super::inode::Inode,
        new_size: u64,
    ) -> Result<(), FsError> {
        use super::inode::{DBL_SLOT, DIRECT_ZONES, IND_SLOT, TRI_SLOT};
        if new_size >= u64::from(inode.size) {
            // Not a shrink (the caller routes equality here too):
            // nothing to release.
            return Ok(());
        }
        if new_size == 0 {
            // The caller's len==0 path normally takes
            // `truncate_inode`; keep this entry point total anyway.
            return self.truncate_inode(inode).await;
        }
        let zs = self.sb.zone_size() as u64;
        let keep = new_size.div_ceil(zs) as u32;
        let zpb = self.sb.zone_ptrs_per_block();
        let mut pending_free: Vec<u32> = Vec::new();

        // Phase 1 — detach (see the ordering contract above).
        for i in 0..DIRECT_ZONES {
            if (i as u32) >= keep && inode.zones[i] != 0 {
                pending_free.push(inode.zones[i]);
                inode.zones[i] = 0;
            }
        }
        let ind_base = DIRECT_ZONES as u32;
        let ind = inode.zones[IND_SLOT];
        if ind != 0
            && self
                .detach_indirect_from(ind, ind_base, keep, &mut pending_free)
                .await?
        {
            pending_free.push(ind);
            inode.zones[IND_SLOT] = 0;
        }
        let dbl_base = ind_base + zpb;
        let dbl = inode.zones[DBL_SLOT];
        if dbl != 0
            && self
                .detach_double_from(dbl, dbl_base, keep, &mut pending_free)
                .await?
        {
            pending_free.push(dbl);
            inode.zones[DBL_SLOT] = 0;
        }
        if !matches!(self.sb.version, super::MinixVersion::V1) {
            let tri_base = dbl_base + zpb * zpb;
            let tri = inode.zones[TRI_SLOT];
            if tri != 0
                && self
                    .detach_triple_from(tri, tri_base, keep, &mut pending_free)
                    .await?
            {
                pending_free.push(tri);
                inode.zones[TRI_SLOT] = 0;
            }
        }

        // Phase 2 — persist the detach, old size still in place.
        self.write_inode(ino, inode).await?;

        // Phase 3 — free the detached zones.
        for zone in pending_free {
            self.free_zone(zone).await?;
        }

        // Phase 4 — zero the partial tail of the last kept zone.
        // A hole there has nothing to zero.
        let tail_off = (new_size % zs) as usize;
        if tail_off != 0 {
            if let Some(zone_no) = self.map_block(inode, keep - 1).await? {
                let mut zbuf = vec![0u8; zs as usize];
                self.read_zone(zone_no, &mut zbuf).await?;
                for b in &mut zbuf[tail_off..] {
                    *b = 0;
                }
                self.write_zone(zone_no, &zbuf).await?;
            }
        }
        Ok(())
    }

    /// Detach every zone pointer at file-zone index >= `keep` in
    /// the single-indirect block `block_no`, which covers file-zone
    /// indices `[base, base + zpb)`. Cleared slots are persisted
    /// before returning; detached data zones are pushed to
    /// `pending_free` (the caller frees them only after the whole
    /// detach is persisted). Returns true when the block carries
    /// no live pointer afterwards — every slot is zero — so the
    /// caller may detach the block itself. That is sound even for
    /// slots below `keep`: they were holes, which read as zeros
    /// with or without the block.
    async fn detach_indirect_from(
        &self,
        block_no: u32,
        base: u32,
        keep: u32,
        pending_free: &mut Vec<u32>,
    ) -> Result<bool, FsError> {
        let bs = self.sb.block_size as usize;
        let zpb = self.sb.zone_ptrs_per_block();
        let mut buf = vec![0u8; bs];
        self.read_block(block_no, &mut buf).await?;
        let mut changed = false;
        let mut all_zero = true;
        for i in 0..zpb {
            let z = self.read_indirect_slot(&buf, i);
            if z == 0 {
                continue;
            }
            if base + i >= keep {
                pending_free.push(z);
                self.clear_indirect_slot(&mut buf, i);
                changed = true;
            } else {
                all_zero = false;
            }
        }
        if changed {
            self.write_block(block_no, &buf).await?;
        }
        Ok(all_zero)
    }

    /// Double-indirect half of the shrink detach: `block_no` covers
    /// file-zone indices `[base, base + zpb * zpb)`. Inner blocks
    /// left carrying no live pointer are detached from this block
    /// (and pushed to `pending_free` after their contents, matching
    /// `truncate_inode`'s free order). Returns true when this block
    /// itself carries no live pointer afterwards.
    async fn detach_double_from(
        &self,
        block_no: u32,
        base: u32,
        keep: u32,
        pending_free: &mut Vec<u32>,
    ) -> Result<bool, FsError> {
        let bs = self.sb.block_size as usize;
        let zpb = self.sb.zone_ptrs_per_block();
        let mut buf = vec![0u8; bs];
        self.read_block(block_no, &mut buf).await?;
        let mut changed = false;
        let mut all_zero = true;
        for o in 0..zpb {
            let inner = self.read_indirect_slot(&buf, o);
            if inner == 0 {
                continue;
            }
            if self
                .detach_indirect_from(inner, base + o * zpb, keep, pending_free)
                .await?
            {
                pending_free.push(inner);
                self.clear_indirect_slot(&mut buf, o);
                changed = true;
            } else {
                all_zero = false;
            }
        }
        if changed {
            self.write_block(block_no, &buf).await?;
        }
        Ok(all_zero)
    }

    /// Triple-indirect half of the shrink detach (V2/V3 only):
    /// `block_no` covers file-zone indices
    /// `[base, base + zpb * zpb * zpb)`. Same contract as
    /// [`Self::detach_double_from`], one level up.
    async fn detach_triple_from(
        &self,
        block_no: u32,
        base: u32,
        keep: u32,
        pending_free: &mut Vec<u32>,
    ) -> Result<bool, FsError> {
        let bs = self.sb.block_size as usize;
        let zpb = self.sb.zone_ptrs_per_block();
        let mut buf = vec![0u8; bs];
        self.read_block(block_no, &mut buf).await?;
        let mut changed = false;
        let mut all_zero = true;
        for o in 0..zpb {
            let mid = self.read_indirect_slot(&buf, o);
            if mid == 0 {
                continue;
            }
            if self
                .detach_double_from(mid, base + o * zpb * zpb, keep, pending_free)
                .await?
            {
                pending_free.push(mid);
                self.clear_indirect_slot(&mut buf, o);
                changed = true;
            } else {
                all_zero = false;
            }
        }
        if changed {
            self.write_block(block_no, &buf).await?;
        }
        Ok(all_zero)
    }

    /// Zero the `idx`-th zone pointer in an indirect block buffer
    /// (inverse of the write half of `alloc_indirect`). Width comes
    /// from the superblock, so V1's u16 and V2/V3's u32 pointers are
    /// both covered.
    fn clear_indirect_slot(&self, buf: &mut [u8], idx: u32) {
        let zps = self.sb.zone_ptr_size();
        let off = idx as usize * zps;
        for b in &mut buf[off..off + zps] {
            *b = 0;
        }
    }

    /// Free every zone listed in a single-indirect block (does not
    /// free the indirect block itself — caller does that).
    async fn free_indirect_one(&self, block_no: u32, zpb: u32) -> Result<(), FsError> {
        let bs = self.sb.block_size as usize;
        let mut buf = vec![0u8; bs];
        self.read_block(block_no, &mut buf).await?;
        for i in 0..zpb {
            let z = self.read_indirect_slot(&buf, i);
            if z != 0 {
                self.free_zone(z).await?;
            }
        }
        Ok(())
    }

    fn read_indirect_slot(&self, buf: &[u8], idx: u32) -> u32 {
        let zps = self.sb.zone_ptr_size();
        let off = idx as usize * zps;
        match self.sb.version {
            super::MinixVersion::V1 => u16::from_le_bytes([buf[off], buf[off + 1]]) as u32,
            super::MinixVersion::V2 | super::MinixVersion::V3 => {
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
            }
        }
    }

    /// Write `src` to `inode` starting at `offset`, allocating
    /// zones as needed. Extends the inode's `size` to cover the new
    /// data. Caller is responsible for persisting the inode.
    pub async fn write_file(
        &self,
        inode: &mut super::inode::Inode,
        offset: u64,
        src: &[u8],
    ) -> Result<usize, FsError> {
        let zs = self.sb.zone_size() as u64;
        let mut total = 0usize;
        let mut remaining = src.len();
        let mut cur_off = offset;
        while remaining > 0 {
            let block_in_file = (cur_off / zs) as u32;
            let zone_offset = (cur_off % zs) as usize;
            let n = core::cmp::min(remaining, zs as usize - zone_offset);
            let zone_no = self.map_block_alloc(inode, block_in_file).await?;
            // Read-modify-write the zone unless we're rewriting the whole thing.
            //
            // The zone write is serialised per volume (#1998), one
            // guard per zone iteration, taken AFTER `map_block_alloc`
            // returns: the map allocates through `alloc_bitmap_bit`,
            // which takes this same mutex, so holding it across the
            // map would nest the mutex and park forever. The guard
            // covers the whole-zone branch too — a whole-zone
            // overwrite landing inside a concurrent partial RMW's
            // span would otherwise be clobbered by that span's stale
            // write-back. Only `read_zone` / `write_zone` run inside
            // the span, and neither takes this mutex, so no nesting.
            let mut zbuf = vec![0u8; zs as usize];
            {
                let _block_rmw = self.block_rmw.lock().await;
                if zone_offset != 0 || n != zs as usize {
                    self.read_zone(zone_no, &mut zbuf).await?;
                }
                zbuf[zone_offset..zone_offset + n].copy_from_slice(&src[total..total + n]);
                self.write_zone(zone_no, &zbuf).await?;
            }
            total += n;
            remaining -= n;
            cur_off += n as u64;
        }
        if cur_off > inode.size as u64 {
            inode.size = cur_off as u32;
        }
        Ok(total)
    }

    // Helper used during mount(), before the volume Arc exists.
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
}

impl<B: BlockDevice + 'static> InodeWritebackOps for MinixVolume<B> {
    /// Data is written through.
    fn writepages<'a>(&'a self, _wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async { Ok(()) })
    }

    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            let mut result = Ok(());
            // Those that come while this runs are for the next time, and others
            // get their turn between two.
            let waiting = self.read_inodes.lock().len();
            for _ in 0..waiting {
                let _update = self.lock_updates().await;
                let Some(written) = self.write_a_read_time().await else {
                    break;
                };
                result = result.and(written);
            }
            result
        })
    }
}

impl<B: BlockDevice + 'static> FsInstance for MinixVolume<B> {
    fn bdi(&self) -> Option<TcbArc<BackingDevInfo>> {
        Some(self.late_inodes.bdi())
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        // Root inode in MINIX is #1 — NOT 2 (that's ext2). Tanenbaum
        // §5: inode 0 is reserved (always-free in the bitmap), inode
        // 1 is the root directory.
        let volume = self
            .self_weak
            .upgrade()
            .expect("MinixVolume root called after drop");
        let root_inode = *self.root_inode.lock();
        match root_inode {
            Some(inode) => TcbArc::new(super::node::MinixNode::new_with_inode(
                volume,
                super::MINIX_ROOT_INO,
                inode,
            )),
            None => TcbArc::new(super::node::MinixNode::new(volume, super::MINIX_ROOT_INO)),
        }
    }

    fn name(&self) -> &str {
        match self.sb.version {
            super::MinixVersion::V1 => "minix1",
            super::MinixVersion::V2 => "minix2",
            super::MinixVersion::V3 => "minix3",
        }
    }

    /// Linux's one `minix` type serves every version.
    fn fs_type(&self) -> &str {
        "minix"
    }

    /// `minix_statfs`: the data zones in blocks, the free ones and the free
    /// inodes by their bitmaps (`minix_count_free_blocks`,
    /// `minix_count_free_inodes`), and the version's name length.
    fn statfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsStat> {
        alloc::boxed::Box::pin(async move {
            let _update = self.lock_updates().await;
            let sb = &self.sb;
            let zone_bits = sb.nzones.saturating_sub(sb.first_data_zone) + 1;
            let free_zones = self
                .count_free_bits(sb.zmap_first_block(), sb.zmap_blocks, zone_bits)
                .await?;
            let free_inodes = self
                .count_free_bits(sb.imap_first_block(), sb.imap_blocks, sb.ninodes + 1)
                .await?;
            let zones = u64::from(sb.nzones.saturating_sub(sb.first_data_zone));
            Ok(narf_filesystem::FsStat {
                blocks: zones << sb.log_zone_size,
                blocks_free: free_zones << sb.log_zone_size,
                blocks_available: free_zones << sb.log_zone_size,
                files: u64::from(sb.ninodes),
                files_free: free_inodes,
                block_size: sb.block_size,
                name_len: sb.name_len.bytes() as u32,
                fragment_size: sb.block_size,
            })
        })
    }

    /// `evict_inodes`. No file, working directory or mapping is left, but a
    /// dentry that is gone holds its node until the CPU that dropped it gets
    /// to free it, and the sync that comes next is the last chance to write.
    /// A node that is used after all, by an overlay, finds its file gone.
    fn kill_sb(&self) {
        let cells = narf_lib::sync::snapshot_pre_reserved(
            || self.inode_cells.lock(),
            |cells| cells.len(),
            |cells, live| live.extend(cells.values().filter_map(Weak::upgrade)),
        );
        for cell in cells {
            cell.queue_orphan();
        }
    }

    /// `minix_reconfigure`, after `sb_prepare_remount_readonly`: a file that
    /// was removed while it is open is EBUSY, for its last close writes.
    /// minix has no options, and ignores any. LINUX-GAP: a dentry that
    /// another CPU has yet to free counts as an open file.
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        _options: &'a str,
    ) -> narf_filesystem::FsFuture<'a, ()> {
        use narf_filesystem::sb_flags::RDONLY;
        alloc::boxed::Box::pin(async move {
            if sb_mask & sb_flags & RDONLY != 0 && !self.is_read_only() {
                let _ = self.sync().await;
                if self.has_open_unlinked() {
                    return Err(FsError::Busy);
                }
            }
            Ok(())
        })
    }

    /// `minix_statfs`: `buf->f_type = sb->s_magic`, the on-disk magic, which
    /// also tells the name length apart.
    fn magic(&self) -> u64 {
        use super::{MinixVersion, NameLen};
        use narf_filesystem::super_magic as m;
        match (self.sb.version, self.sb.name_len) {
            (MinixVersion::V1, NameLen::N30) => m::MINIX_SUPER_MAGIC2,
            (MinixVersion::V1, _) => m::MINIX_SUPER_MAGIC,
            (MinixVersion::V2, NameLen::N30) => m::MINIX2_SUPER_MAGIC2,
            (MinixVersion::V2, _) => m::MINIX2_SUPER_MAGIC,
            (MinixVersion::V3, _) => m::MINIX3_SUPER_MAGIC,
        }
    }
}
