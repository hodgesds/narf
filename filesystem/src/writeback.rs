// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002, Linus Torvalds.
// Copyright (C) 1994-1999 Linus Torvalds
// Linux sources for portions of this file:
// - fs/fs-writeback.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fs-writeback.c
//   Original authors: Andrew Morton, Jens Axboe
// - mm/backing-dev.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/mm/backing-dev.c
// - mm/filemap.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/mm/filemap.c
// - mm/page-writeback.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/mm/page-writeback.c
// Related Linux source (v7.1-rc5): fs/sync.c, include/linux/writeback.h,
// include/linux/backing-dev-defs.h, mm/vmscan.c.
// Modified for NARF, 2026-12-09. The dirty-inode lists and their requeue
// rules, the flusher passes, single-inode writeback, the sync entry points
// and the folio accounting are adapted from those files. The inode host
// object, the list representation, the node pin and running a sync pass in
// the caller are NARF's own.

//! Background writeback: Linux `fs/fs-writeback.c` and the `bdi_writeback`
//! half of `mm/backing-dev.c`.
//!
//! Spec: `filesystem/specification/spec.md` §3.7a.
//!
//! A filesystem that buffers `write(2)` in its page cache does no device I/O
//! there: it copies into the cached folio, marks it dirty and returns. The
//! data reaches the device later, from one of:
//!
//!  * the **flusher** of its [`BackingDevInfo`] — delayed work on `bdi_wq`
//!    ([`bdi_wq`]) that writes inodes dirtied more than
//!    `dirty_expire_centisecs` ago every `dirty_writeback_centisecs`, writes
//!    everything while dirty memory is over the background threshold, and
//!    runs when memory reclaim or `sync(2)` asks;
//!  * an integrity sync: `fsync` ([`filemap_write_and_wait_range`]),
//!    `sync`/`syncfs`/unmount ([`sync_inodes_sb`]);
//!  * a writer throttled in [`dirty_throttle::balance_dirty_pages_ratelimited`],
//!    which starts background writeback and waits for it to catch up.
//!
//! # Objects
//!
//! * [`BackingDevInfo`] — one per superblock: Linux `struct
//!   backing_dev_info` and its embedded `struct bdi_writeback` (there is no
//!   cgroup writeback, so each device has exactly one). It owns the dirty
//!   inode lists (`b_dirty`, `b_io`, `b_more_io`), the flusher's delayed
//!   work, the per-CPU `WB_*` counters and the write-bandwidth estimate.
//! * [`WbInode`] — one per in-memory inode: the writeback fields of Linux
//!   `struct inode` (`i_state`, `dirtied_when`, `i_io_list`) and of its
//!   `struct address_space` (`writeback_index`, `AS_EIO`/`AS_ENOSPC`). A
//!   [`crate::FileMapping`] built over it dirties the inode when it dirties
//!   a folio.
//! * [`InodeWritebackOps`] — what the filesystem implements: `->writepages`
//!   and `->write_inode`.
//!
//! # Locks
//!
//! Order: `BackingDevInfo::list_lock` → `WbInode::i_lock` → the page cache's
//! lock. `BackingDevInfo::work_lock` nests inside nothing: it is taken alone
//! around queueing the flusher (Linux `wb->work_lock`).
//! `BackingDevInfo::pass_lock` nests outside them all: it is taken alone,
//! before any other writeback lock, around a whole `wb_writeback` pass, and
//! — unlike the spinlocks — it is held across `.await`s, because a pass
//! awaits device I/O; it is an async [`Mutex`], never taken while another
//! lock is held. The spinlocks are [`IrqSafeSpinLock`]s and none is held
//! across an `.await` or while a filesystem callback runs. There is no lock
//! shared between superblocks on the write path: dirtying a folio takes the
//! page cache lock of its superblock, and the first dirtying of a clean inode
//! takes that superblock's `list_lock`. The global registry ([`BDI_LIST`])
//! is taken only by `sync(2)`, reclaim's flusher wake and (un)mount.
//!
//! # A dirty inode keeps its node
//!
//! Linux never evicts a dirty inode from the inode cache. NARF's filesystem
//! nodes live exactly as long as something references them, so an inode on a
//! writeback list holds a strong reference to its node (`InodeLocked::pin`),
//! dropped when the inode goes clean. An inode with no links left
//! ([`WbInode::clear_nlink`]) is not pinned: Linux `generic_drop_inode`
//! evicts it at the last `iput` and its dirty pages are never written.

pub mod dirty_throttle;

use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering,
};
use core::task::{Context, Poll, Waker};

use narf_lib::mutex::Mutex;
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::{snapshot_pre_reserved, IrqSafeSpinLock, OnceLock};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbChunks;
use narf_lib::waker_list::WakerList;
use narf_memory::memcg::FileUse;
use narf_memory::{SharedAlloc, FRAME_MAX_NUMA_NODES as MAX_NUMA_NODES};
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkFuture, WorkRef, Workqueue};
use narf_time::timer::{jiffies, msecs_to_jiffies, HZ};

use crate::page_cache::{PageCache, PAGE_SIZE};
use crate::tcb_map::{ArenaString, TcbMap};
use crate::{FsError, FsFuture};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

// ── Per-CPU counters (lib/percpu_counter.c) ─────────────────────────────

/// `percpu_counter_batch`: a CPU folds its delta into the shared count once
/// it reaches this many.
pub(crate) const PERCPU_BATCH: i64 = 32;

#[repr(align(64))]
struct CpuCells<const N: usize>([AtomicI64; N]);

impl<const N: usize> CpuCells<N> {
    const ZERO: Self = Self([const { AtomicI64::new(0) }; N]);
}

/// `N` `struct percpu_counter`s sharing one cache line per CPU. An update
/// touches only the updating CPU's line until its delta reaches
/// [`PERCPU_BATCH`]; [`Self::read`] is the cheap approximate value
/// (`percpu_counter_read`) and [`Self::sum`] the exact one
/// (`percpu_counter_sum`).
pub(crate) struct PerCpuCounters<const N: usize> {
    count: [AtomicI64; N],
    cpu: [CpuCells<N>; MAX_CPUS],
}

impl<const N: usize> PerCpuCounters<N> {
    pub(crate) const fn new() -> Self {
        Self {
            count: [const { AtomicI64::new(0) }; N],
            cpu: [CpuCells::<N>::ZERO; MAX_CPUS],
        }
    }

    /// Zeroed counters on the heap, for counters owned by an object: they
    /// are a cache line per CPU, 64 KiB at `MAX_CPUS` = 1024, so they are
    /// never built by value on a kernel stack.
    pub(crate) fn new_boxed() -> Box<Self> {
        let layout = core::alloc::Layout::new::<Self>();
        // SAFETY: `layout` has a non-zero size (the per-CPU cells are cache
        // line aligned). All-zero bytes are `Self::new()`: every field is an
        // `AtomicI64` holding 0.
        unsafe {
            let counters = alloc::alloc::alloc_zeroed(layout).cast::<Self>();
            if counters.is_null() {
                alloc::alloc::handle_alloc_error(layout);
            }
            Box::from_raw(counters)
        }
    }

    /// [`Self::new_boxed`] in shared memory, for counters that are the kernel's and
    /// not those of the domain that happens to make them. `None` without memory.
    fn new_shared() -> Option<Box<Self, SharedAlloc>> {
        let counters = Box::<Self, _>::try_new_zeroed_in(SharedAlloc).ok()?;
        // SAFETY: all-zero bytes are `Self::new()`, as in `new_boxed`.
        Some(unsafe { counters.assume_init() })
    }

    pub(crate) fn add(&self, item: usize, delta: i64) {
        if delta == 0 {
            return;
        }
        let cell = &self.cpu[current_cpu().min(MAX_CPUS - 1)].0[item];
        let now = cell.fetch_add(delta, Ordering::Relaxed) + delta;
        if now >= PERCPU_BATCH || now <= -PERCPU_BATCH {
            let folded = cell.swap(0, Ordering::Relaxed);
            self.count[item].fetch_add(folded, Ordering::Relaxed);
        }
    }

    pub(crate) fn read(&self, item: usize) -> i64 {
        self.count[item].load(Ordering::Relaxed)
    }

    pub(crate) fn read_positive(&self, item: usize) -> u64 {
        self.read(item).max(0) as u64
    }

    pub(crate) fn sum(&self, item: usize) -> i64 {
        let mut total = self.count[item].load(Ordering::Relaxed);
        for cpu in &self.cpu {
            total += cpu.0[item].load(Ordering::Relaxed);
        }
        total
    }

    pub(crate) fn sum_positive(&self, item: usize) -> u64 {
        self.sum(item).max(0) as u64
    }

    /// Move every CPU's pending delta into the shared count. Taken with the
    /// same swap [`Self::add`] folds with, so a concurrent update is counted
    /// once either way.
    fn fold(&self) {
        for cpu in &self.cpu {
            for (item, cell) in cpu.0.iter().enumerate() {
                let pending = cell.swap(0, Ordering::Relaxed);
                if pending != 0 {
                    self.count[item].fetch_add(pending, Ordering::Relaxed);
                }
            }
        }
    }
}

/// The page-cache counters of `enum node_stat_item` this subsystem owns.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum NodeStat {
    /// `NR_FILE_PAGES`: resident page-cache pages.
    FilePages = 0,
    /// `NR_FILE_DIRTY`: dirty, not yet under writeback.
    FileDirty = 1,
    /// `NR_WRITEBACK`: under writeback.
    Writeback = 2,
    /// `NR_DIRTIED`: pages dirtied since boot.
    Dirtied = 3,
    /// `NR_WRITTEN`: pages written back since boot.
    Written = 4,
    /// `NR_FILE_MAPPED`: pages that user mappings hold.
    FileMapped = 5,
}

/// The counters of [`NodeStat`].
const NODE_STAT_ITEMS: usize = 6;

/// The counters of all nodes together.
static NODE_STATS: PerCpuCounters<NODE_STAT_ITEMS> = PerCpuCounters::new();

/// The same for each node but the first (Linux `pgdat->vm_stat`). What they leave of
/// [`NODE_STATS`] is that of node 0, so a machine with one node counts once.
static OTHER_NODES: [OtherNode; MAX_NUMA_NODES] = [const { OtherNode::new() }; MAX_NUMA_NODES];

struct OtherNode {
    /// What was counted before `counters` were there.
    early: [AtomicI64; NODE_STAT_ITEMS],
    /// Shared memory: whoever adds memory makes them, and every domain that has a
    /// page of the node counts in them.
    counters: OnceLock<Box<PerCpuCounters<NODE_STAT_ITEMS>, SharedAlloc>>,
}

impl OtherNode {
    const fn new() -> Self {
        Self {
            early: [const { AtomicI64::new(0) }; NODE_STAT_ITEMS],
            counters: OnceLock::new(),
        }
    }

    fn sum(&self, item: usize) -> i64 {
        let counted = self.counters.get().map_or(0, |counters| counters.sum(item));
        counted + self.early[item].load(Ordering::Relaxed)
    }
}

/// Give `node`, whose memory comes into use, counters for each CPU.
pub(crate) fn init_node_stats(node: usize) {
    let Some(node) = OTHER_NODES.get(node).filter(|_| node != 0) else {
        return;
    };
    if node.counters.get().is_some() {
        return;
    }
    // Without memory for them the node goes on with `early`.
    if let Some(counters) = PerCpuCounters::new_shared() {
        // Whoever comes second has made them in vain.
        drop(node.counters.set(counters));
    }
}

/// `global_node_page_state`: cheap, off by at most a batch per CPU.
pub fn global_node_page_state(item: NodeStat) -> u64 {
    NODE_STATS.read_positive(item as usize)
}

/// `global_node_page_state` with every CPU's pending delta folded in
/// (`node_page_state_snapshot`): exact.
pub fn node_page_state_snapshot(item: NodeStat) -> u64 {
    NODE_STATS.sum_positive(item as usize)
}

/// [`node_page_state_snapshot`] of `node`; `None` for all of them.
pub fn node_page_state_on(node: Option<usize>, item: NodeStat) -> u64 {
    let Some(node) = node else {
        return node_page_state_snapshot(item);
    };
    let item = item as usize;
    let count = if node == 0 {
        let others: i64 = OTHER_NODES[1..].iter().map(|node| node.sum(item)).sum();
        NODE_STATS.sum(item) - others
    } else {
        OTHER_NODES.get(node).map_or(0, |node| node.sum(item))
    };
    count.max(0) as u64
}

/// Fold every CPU's pending node-stat delta into the shared counts, so the
/// cheap [`global_node_page_state`] reads are exact until the next update
/// (Linux `vmstat_refresh`, what a test writes `/proc/sys/vm/stat_refresh`
/// for). For tests whose thresholds sit inside the batching error.
#[doc(hidden)]
pub fn __fold_node_stats() {
    NODE_STATS.fold();
}

/// `mod_node_page_state`: `delta` pages that lie on `node`.
pub(crate) fn node_stat_mod(node: usize, item: NodeStat, delta: i64) {
    let item = item as usize;
    NODE_STATS.add(item, delta);
    if node != 0 {
        let node = &OTHER_NODES[node.min(MAX_NUMA_NODES - 1)];
        match node.counters.get() {
            Some(counters) => counters.add(item, delta),
            None => {
                node.early[item].fetch_add(delta, Ordering::Relaxed);
            }
        }
    }
}

/// `enum wb_stat_item`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum WbStat {
    /// `WB_RECLAIMABLE`: dirty pages of this device.
    Reclaimable = 0,
    /// `WB_WRITEBACK`: pages under writeback to this device.
    Writeback = 1,
    /// `WB_DIRTIED`: pages dirtied against this device since it was registered.
    Dirtied = 2,
    /// `WB_WRITTEN`: pages written to this device since it was registered.
    Written = 3,
}

// ── writeback_control ───────────────────────────────────────────────────

/// `enum writeback_sync_modes`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WbSyncMode {
    /// `WB_SYNC_NONE`: memory cleaning. Skip what is busy, stop at
    /// `nr_to_write`.
    None,
    /// `WB_SYNC_ALL`: data integrity. Write every folio that was dirty when
    /// the pass began and wait for folios already under writeback.
    All,
}

/// `enum wb_reason`: why a flusher pass was asked for. `FsFreeSpace` and
/// `ForkerThread` have no producer yet (a free-space callback, the
/// flusher-thread spawn); they are Linux's variants, kept for parity.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WbReason {
    Background = 0,
    Vmscan = 1,
    Sync = 2,
    Periodic = 3,
    FsFreeSpace = 4,
    ForkerThread = 5,
}

/// `struct writeback_control`: what one `->writepages` call is asked to do.
/// Offsets are bytes and `range_end` is inclusive, as in Linux.
#[derive(Clone, Debug)]
pub struct WritebackControl {
    /// Pages still to write. `->writepages` decrements it per folio written
    /// and, under [`WbSyncMode::None`], stops when it reaches zero.
    pub nr_to_write: i64,
    /// Folios the pass could not write and left dirty.
    pub pages_skipped: i64,
    /// First byte of the range.
    pub range_start: u64,
    /// Last byte of the range, inclusive. `u64::MAX` is the whole file.
    pub range_end: u64,
    pub sync_mode: WbSyncMode,
    /// A periodic pass over inodes older than `dirty_expire_centisecs`.
    pub for_kupdate: bool,
    /// A pass that runs while dirty memory is over the background threshold.
    pub for_background: bool,
    /// Tag the dirty folios first and write only those, so a writer that
    /// keeps dirtying cannot livelock the pass.
    pub tagged_writepages: bool,
    /// Ignore the range: continue from where the last pass over this inode
    /// stopped (`mapping->writeback_index`).
    pub range_cyclic: bool,
    /// Part of `sync(2)`/`syncfs(2)`: the caller waits for all writeback
    /// afterwards, so `->writepages` need not.
    pub for_sync: bool,
}

impl WritebackControl {
    /// An integrity pass over bytes `start..=end`.
    pub fn sync_range(start: u64, end: u64) -> Self {
        Self {
            nr_to_write: i64::MAX,
            pages_skipped: 0,
            range_start: start,
            range_end: end,
            sync_mode: WbSyncMode::All,
            for_kupdate: false,
            for_background: false,
            tagged_writepages: false,
            range_cyclic: false,
            for_sync: false,
        }
    }

    /// A non-blocking pass over bytes `start..=end`.
    pub fn flush_range(start: u64, end: u64) -> Self {
        Self {
            sync_mode: WbSyncMode::None,
            ..Self::sync_range(start, end)
        }
    }
}

// ── What the filesystem implements ──────────────────────────────────────

/// The writeback half of Linux `struct address_space_operations` and
/// `struct super_operations`, implemented by a filesystem's in-memory inode.
pub trait InodeWritebackOps: Send + Sync {
    /// `->writepages`: write dirty folios of this inode's mapping as `wbc`
    /// directs. Walk them with [`crate::FileMapping::writeback_iter`], which
    /// applies the range, `nr_to_write`, sync-mode and tagging rules.
    ///
    /// Called with no writeback lock held. It may run concurrently with
    /// `write(2)` on the same inode and, for different inodes, with itself.
    fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()>;

    /// `->write_inode`: write the inode itself. Called after `->writepages`
    /// when the inode was dirtied with [`I_DIRTY_SYNC`] or
    /// [`I_DIRTY_DATASYNC`]. Under [`WbSyncMode::All`] the inode must be on
    /// stable storage (or in a committed journal transaction) on return.
    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// `page_mkwrite`: a store through a writable shared mapping changed
    /// this inode's data without `write(2)` (Linux `block_page_mkwrite` →
    /// `file_update_time`). Called from the write-notify fault path with an
    /// address-space lock held: take only spinlocks, never wait, never
    /// allocate. The default does nothing; a filesystem with on-disk times
    /// touches them in its cached inode and marks itself [`I_DIRTY_SYNC`]
    /// so `->write_inode` persists them.
    fn note_mapped_store(&self) {}

    /// Whether a store through a mapping must not change this inode's data:
    /// it is an active swap area, whose blocks the cached page no longer
    /// describes (Linux `do_page_mkwrite`'s `IS_SWAPFILE` test), or immutable
    /// (`ext4_page_mkwrite`). The store is then a `SIGBUS`. Called as
    /// [`Self::note_mapped_store`] is.
    fn refuses_mapped_stores(&self) -> bool {
        false
    }
}

/// A weak reference to the arena-backed object implementing
/// [`InodeWritebackOps`] for one inode: a volume, or an inode node
/// itself (ext2/FUSE nodes ride the tree-wide
/// `TcbArc<dyn FileOps>`/`TcbArc<dyn DirOps>` seam, so the node
/// object is arena-backed like every other inode node). The
/// reference is weak: a dirty inode pins its host through
/// [`HostPin`], a clean one does not keep it alive. Clone/drop of
/// either shape touches only the arena refcount block, so it is
/// safe from any domain.
#[derive(Clone)]
pub struct WritebackOpsRef(TcbWeak<dyn InodeWritebackOps>);

impl core::fmt::Debug for WritebackOpsRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WritebackOpsRef(..)")
    }
}

impl<T: InodeWritebackOps + 'static> From<TcbWeak<T>> for WritebackOpsRef {
    fn from(ops: TcbWeak<T>) -> Self {
        let ops: TcbWeak<dyn InodeWritebackOps> = ops;
        Self(ops)
    }
}

impl From<TcbWeak<dyn InodeWritebackOps>> for WritebackOpsRef {
    fn from(ops: TcbWeak<dyn InodeWritebackOps>) -> Self {
        Self(ops)
    }
}

impl WritebackOpsRef {
    fn upgrade(&self) -> Option<HostPin> {
        self.0.upgrade()
    }
}

/// A strong pin on an inode's writeback host, held while the inode
/// is dirty or on a writeback list. See [`WritebackOpsRef`].
type HostPin = TcbArc<dyn InodeWritebackOps>;

// ── i_state ─────────────────────────────────────────────────────────────

/// The inode itself changed in a way `fdatasync` need not write
/// (timestamps).
pub const I_DIRTY_SYNC: u32 = 1 << 0;
/// The inode changed in a way `fdatasync` must write (size, block map).
pub const I_DIRTY_DATASYNC: u32 = 1 << 1;
/// The inode has dirty folios.
pub const I_DIRTY_PAGES: u32 = 1 << 2;
/// The in-memory inode is being torn down.
pub const I_FREEING: u32 = 1 << 5;
/// Writeback of this inode is running.
pub const I_SYNC: u32 = 1 << 7;
/// The inode sits on `b_io` or `b_more_io`.
pub const I_SYNC_QUEUED: u32 = 1 << 16;
pub const I_DIRTY_INODE: u32 = I_DIRTY_SYNC | I_DIRTY_DATASYNC;
pub const I_DIRTY: u32 = I_DIRTY_INODE | I_DIRTY_PAGES;
/// `I_DIRTY_ALL`. There is no lazytime, so no `I_DIRTY_TIME`.
pub const I_DIRTY_ALL: u32 = I_DIRTY;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
enum IoList {
    None = 0,
    Dirty = 1,
    Io = 2,
    MoreIo = 3,
}

struct InodeLocked {
    /// The node, held while the inode is on a writeback list.
    pin: Option<HostPin>,
    /// `i_nlink == 0`: never pinned.
    unlinked: bool,
    /// `AS_ENOSPC`.
    enospc: bool,
    /// `AS_EIO`, with the error that set it.
    eio: Option<FsError>,
}

/// The writeback state of one in-memory inode and its page-cache mapping.
/// See the module docs.
pub struct WbInode {
    bdi: TcbArc<BackingDevInfo>,
    cache: TcbArc<PageCache>,
    fs_id: u32,
    ino: u64,
    ops: WritebackOpsRef,
    /// `inode->i_state`. Written under `i_lock`, read without it.
    i_state: AtomicU32,
    i_lock: IrqSafeSpinLock<InodeLocked>,
    /// `inode->i_io_list`: which list, and the key there. Both under
    /// `bdi.list_lock`.
    io_list: AtomicU8,
    io_seq: AtomicU64,
    /// `inode->dirtied_when`: jiffies of the first dirtying since the inode
    /// was last clean. Written under `i_lock`.
    dirtied_when: AtomicU64,
    /// `mapping->writeback_index`: where a `range_cyclic` pass resumes.
    writeback_index: AtomicU64,
    /// Tasks waiting for `I_SYNC` to clear.
    sync_waiters: WakerList,
}

impl core::fmt::Debug for WbInode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WbInode")
            .field("fs_id", &self.fs_id)
            .field("ino", &self.ino)
            .field("i_state", &self.i_state.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WbInode {
    /// The writeback state for inode `ino` of the superblock `bdi` serves,
    /// whose folios live in `cache` under `(fs_id, ino)`. `ops` is the
    /// filesystem's node. `cache` must be the cache `bdi` is attached to
    /// ([`PageCache::attach_bdi`]).
    pub fn new(
        bdi: &TcbArc<BackingDevInfo>,
        cache: TcbArc<PageCache>,
        fs_id: u32,
        ino: u64,
        ops: impl Into<WritebackOpsRef>,
    ) -> TcbArc<Self> {
        debug_assert!(
            cache.bdi().is_some_and(|b| TcbArc::ptr_eq(b, bdi)),
            "the inode's cache is not attached to its backing device"
        );
        TcbArc::new(Self {
            bdi: bdi.clone(),
            cache,
            fs_id,
            ino,
            ops: ops.into(),
            i_state: AtomicU32::new(0),
            i_lock: IrqSafeSpinLock::new(InodeLocked {
                pin: None,
                unlinked: false,
                enospc: false,
                eio: None,
            }),
            io_list: AtomicU8::new(IoList::None as u8),
            io_seq: AtomicU64::new(0),
            dirtied_when: AtomicU64::new(0),
            writeback_index: AtomicU64::new(0),
            sync_waiters: WakerList::new(),
        })
    }

    pub fn bdi(&self) -> &TcbArc<BackingDevInfo> {
        &self.bdi
    }

    pub(crate) fn cache(&self) -> &TcbArc<PageCache> {
        &self.cache
    }

    pub(crate) fn fs_id(&self) -> u32 {
        self.fs_id
    }

    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// `inode->i_state`.
    pub fn state(&self) -> u32 {
        self.i_state.load(Ordering::SeqCst)
    }

    /// `mapping->writeback_index`, in pages.
    pub(crate) fn writeback_index(&self) -> u64 {
        self.writeback_index.load(Ordering::Relaxed)
    }

    pub(crate) fn set_writeback_index(&self, page: u64) {
        self.writeback_index.store(page, Ordering::Relaxed);
    }

    /// `mapping_tagged(mapping, PAGECACHE_TAG_DIRTY)`.
    pub fn mapping_tagged_dirty(&self) -> bool {
        self.cache.mapping_tagged_dirty(self.fs_id, self.ino)
    }

    /// `mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK)`.
    pub fn mapping_tagged_writeback(&self) -> bool {
        self.cache.mapping_tagged_writeback(self.fs_id, self.ino)
    }

    fn io_list(&self) -> IoList {
        match self.io_list.load(Ordering::Relaxed) {
            1 => IoList::Dirty,
            2 => IoList::Io,
            3 => IoList::MoreIo,
            _ => IoList::None,
        }
    }

    /// `__mark_inode_dirty`: the inode (`I_DIRTY_SYNC`, `I_DIRTY_DATASYNC`)
    /// or its mapping (`I_DIRTY_PAGES`) changed. A clean inode goes to the
    /// head of its device's `b_dirty` stamped with the current time, and the
    /// first one arms the flusher's timer.
    ///
    /// For dirty folios, tag the folio first and call this second: writeback
    /// clears `I_DIRTY_PAGES` and then re-reads the tags, so the opposite
    /// order can lose the inode.
    pub fn mark_dirty(self: &TcbArc<Self>, flags: u32) {
        let flags = flags & I_DIRTY;
        if flags == 0 {
            return;
        }
        if self.i_state.load(Ordering::SeqCst) & flags == flags {
            return;
        }
        {
            let _st = self.i_lock.lock();
            let cur = self.i_state.load(Ordering::SeqCst);
            if cur & flags == flags {
                return;
            }
            self.i_state.fetch_or(flags, Ordering::SeqCst);
            if cur & I_DIRTY != 0 {
                return;
            }
        }
        // It was clean: it belongs on `b_dirty`. `list_lock` nests outside
        // `i_lock`, so retake both, as Linux does.
        let wb = &self.bdi;
        let mut wakeup = false;
        {
            let mut lists = wb.list_lock.lock();
            let mut st = self.i_lock.lock();
            let cur = self.i_state.load(Ordering::SeqCst);
            // Queued for I/O already: it is written from there. Freeing:
            // nothing will write it. Cleaned again meanwhile: nothing to do.
            // Unregistered: the superblock is gone and nothing lists inodes.
            if cur & (I_SYNC_QUEUED | I_FREEING) == 0 && cur & I_DIRTY != 0 && wb.registered() {
                self.dirtied_when.store(jiffies(), Ordering::Relaxed);
                wakeup = wb.io_list_move_locked(&mut lists, self, &mut st, IoList::Dirty);
            }
        }
        if wakeup {
            wb.wakeup_delayed();
        }
    }

    /// `page_mkwrite`: a store through a mapping dirtied this inode's data.
    /// Runs the filesystem's fault-context hook, if the node is still live.
    /// Called with an address-space lock held, so this upgrades the weak
    /// node and nothing else; the hook itself takes only spinlocks.
    pub fn note_mapped_store(&self) {
        if let Some(ops) = self.ops.upgrade() {
            ops.note_mapped_store();
        }
    }

    /// See [`InodeWritebackOps::refuses_mapped_stores`].
    pub fn refuses_mapped_stores(&self) -> bool {
        (self.ops.upgrade()).is_some_and(|ops| ops.refuses_mapped_stores())
    }

    /// The last link to the inode went (`clear_nlink`, or `drop_nlink`
    /// reaching zero). Linux `generic_drop_inode` then evicts it at the last
    /// `iput` instead of keeping it cached for writeback, and its dirty
    /// pages are discarded unwritten; so from here on writeback no longer
    /// keeps the node alive. The node's drop must call [`Self::evict`].
    pub fn clear_nlink(&self) {
        let pin = {
            let mut st = self.i_lock.lock();
            st.unlinked = true;
            st.pin.take()
        };
        // Possibly the last reference to the node: its drop takes the locks
        // released above.
        drop(pin);
    }

    /// An inode without links got one (`inc_nlink`, `linkat` of an
    /// `O_TMPFILE` file): writeback keeps it again while it is dirty.
    pub fn restore_nlink(&self) {
        let _lists = self.bdi.list_lock.lock();
        let mut st = self.i_lock.lock();
        st.unlinked = false;
        if st.pin.is_none() && self.io_list.load(Ordering::Relaxed) != IoList::None as u8 {
            st.pin = self.ops.upgrade();
        }
    }

    /// The writeback half of Linux `evict()`: `inode_io_list_del` and
    /// `truncate_inode_pages_final`. Called from the node's drop, when
    /// nothing can be writing it any more.
    pub fn evict(&self) {
        let pin = {
            let mut lists = self.bdi.list_lock.lock();
            let mut st = self.i_lock.lock();
            self.i_state.fetch_or(I_FREEING, Ordering::SeqCst);
            self.i_state.fetch_and(!I_SYNC_QUEUED, Ordering::SeqCst);
            lists.del(self);
            self.bdi.io_lists_depopulated(&lists);
            st.pin.take()
        };
        drop(pin);
        self.cache.remove_range(self.fs_id, self.ino, 0, u64::MAX);
    }

    /// `mapping_set_error`: a writeback of this mapping failed. The next
    /// integrity sync of it reports the failure, once.
    pub fn set_error(&self, error: FsError) {
        {
            let mut st = self.i_lock.lock();
            if matches!(error, FsError::NoSpace | FsError::QuotaExceeded) {
                st.enospc = true;
            } else if st.eio.is_none() {
                st.eio = Some(error);
            }
        }
        // `errseq_set(&sb->s_wb_err)`.
        let mut sb_err = self.bdi.wb_err.lock();
        if sb_err.is_none() {
            *sb_err = Some(error);
        }
    }

    /// Whether an integrity sync of the inode has something to do: it or a page
    /// of it is dirty or being written, or a failure was not reported yet.
    pub fn owes_sync(&self) -> bool {
        let failed = {
            let st = self.i_lock.lock();
            st.enospc || st.eio.is_some()
        };
        failed
            || self.state() & I_DIRTY != 0
            || self.mapping_tagged_dirty()
            || self.mapping_tagged_writeback()
    }

    /// `filemap_check_errors`: report and clear a recorded writeback
    /// failure, out-of-space first.
    pub fn check_errors(&self) -> Result<(), FsError> {
        let mut st = self.i_lock.lock();
        let enospc = core::mem::take(&mut st.enospc);
        let eio = st.eio.take();
        if enospc {
            return Err(FsError::NoSpace);
        }
        match eio {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// `inode_sync_complete`: writeback of the inode ended.
    fn sync_complete(&self, _st: &mut InodeLocked) -> TcbVec<Waker> {
        self.i_state.fetch_and(!I_SYNC, Ordering::SeqCst);
        self.sync_waiters.take()
    }

    /// `inode->dirtied_when` (tests).
    #[doc(hidden)]
    pub fn __dirtied_when(&self) -> u64 {
        self.dirtied_when.load(Ordering::Relaxed)
    }

    /// Backdate `inode->dirtied_when` by `jiffies` (tests): the inode
    /// becomes that much older for the periodic pass.
    #[doc(hidden)]
    pub fn __age(&self, jiffies: u64) {
        let _st = self.i_lock.lock();
        let when = self.dirtied_when.load(Ordering::Relaxed);
        self.dirtied_when
            .store(when.saturating_sub(jiffies), Ordering::Relaxed);
    }

    /// Whether the inode is on a writeback list (tests).
    #[doc(hidden)]
    pub fn __on_io_list(&self) -> bool {
        let _lists = self.bdi.list_lock.lock();
        self.io_list() != IoList::None
    }
}

/// `inode_wait_for_writeback`: resolves once `I_SYNC` is clear.
struct WaitForSync<'a>(&'a WbInode);

impl Future for WaitForSync<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let syncing = || {
            let _st = self.0.i_lock.lock();
            self.0.i_state.load(Ordering::SeqCst) & I_SYNC != 0
        };
        if !syncing() {
            return Poll::Ready(());
        }
        self.0.sync_waiters.add(cx.waker());
        if syncing() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

// ── bdi_writeback ───────────────────────────────────────────────────────

const WB_REGISTERED: u32 = 1 << 0;
const WB_WRITEBACK_RUNNING: u32 = 1 << 1;
const WB_HAS_DIRTY_IO: u32 = 1 << 2;
const WB_START_ALL: u32 = 1 << 3;

/// `MIN_WRITEBACK_PAGES`: the least one inode is given per turn, 4 MiB.
const MIN_WRITEBACK_PAGES: i64 = 4096 >> (12 - 10);

/// The dirty-inode lists of one device. Each is ordered by a key from one
/// rising counter: the greatest key is the list's head (Linux `list->next`,
/// the most recently queued) and the least its tail (`list->prev`, the next
/// to be written). A move is a removal and an insertion, O(log n).
/// Arena-backed (#5565): dirtying (any domain) inserts,
/// the flusher (workqueue domain) drains.
struct WbLists {
    /// Dirty inodes, by `dirtied_when`.
    b_dirty: TcbMap<u64, TcbArc<WbInode>>,
    /// Inodes a pass is working through.
    b_io: TcbMap<u64, TcbArc<WbInode>>,
    /// Inodes whose turn ran out before their pages did.
    b_more_io: TcbMap<u64, TcbArc<WbInode>>,
    seq: u64,
}

impl WbLists {
    fn list_mut(&mut self, list: IoList) -> Option<&mut TcbMap<u64, TcbArc<WbInode>>> {
        match list {
            IoList::None => None,
            IoList::Dirty => Some(&mut self.b_dirty),
            IoList::Io => Some(&mut self.b_io),
            IoList::MoreIo => Some(&mut self.b_more_io),
        }
    }

    fn is_empty(&self) -> bool {
        self.b_dirty.is_empty() && self.b_io.is_empty() && self.b_more_io.is_empty()
    }

    fn len(&self) -> usize {
        self.b_dirty.len() + self.b_io.len() + self.b_more_io.len()
    }

    /// The next inode to be written of the first list that holds one.
    fn any(&self) -> Option<TcbArc<WbInode>> {
        [&self.b_dirty, &self.b_io, &self.b_more_io]
            .into_iter()
            .find_map(|list| list.values().next())
            .cloned()
    }

    /// `list_del_init(&inode->i_io_list)`.
    fn del(&mut self, inode: &WbInode) -> Option<TcbArc<WbInode>> {
        let seq = inode.io_seq.load(Ordering::Relaxed);
        let removed = self
            .list_mut(inode.io_list())
            .and_then(|list| list.remove(&seq));
        inode.io_list.store(IoList::None as u8, Ordering::Relaxed);
        removed
    }

    /// `list_move(&inode->i_io_list, head)`.
    fn move_to_head(&mut self, inode: &TcbArc<WbInode>, to: IoList) {
        let this = self.del(inode).unwrap_or_else(|| inode.clone());
        self.seq += 1;
        let seq = self.seq;
        inode.io_seq.store(seq, Ordering::Relaxed);
        inode.io_list.store(to as u8, Ordering::Relaxed);
        if let Some(list) = self.list_mut(to) {
            list.insert(seq, this);
        }
    }
}

/// Bandwidth-estimation state, serialised by `BackingDevInfo::bw_lock`
/// (Linux keeps it under `wb->list_lock`).
#[derive(Debug)]
pub(crate) struct WbBandwidth {
    /// `wb->bw_time_stamp`: jiffies of the last update.
    pub(crate) time_stamp: AtomicU64,
    pub(crate) dirtied_stamp: AtomicU64,
    pub(crate) written_stamp: AtomicU64,
    /// `wb->write_bandwidth`: pages per second, raw estimate.
    pub(crate) write_bandwidth: AtomicU64,
    /// `wb->avg_write_bandwidth`: smoothed.
    pub(crate) avg_write_bandwidth: AtomicU64,
    /// `wb->dirty_ratelimit`: pages per second one dirtier is held to.
    pub(crate) dirty_ratelimit: AtomicU64,
    pub(crate) balanced_dirty_ratelimit: AtomicU64,
}

/// A superblock's writeback context: Linux `struct backing_dev_info` and
/// its `struct bdi_writeback`. See the module docs.
pub struct BackingDevInfo {
    name: ArenaString,
    self_weak: TcbWeak<BackingDevInfo>,
    /// `wb->state`.
    state: AtomicU32,
    /// `wb->list_lock`.
    list_lock: IrqSafeSpinLock<WbLists>,
    /// `wb->dwork`: the flusher.
    dwork: DelayedWork,
    /// `wb->work_lock`: queueing the flusher against `unregister`, so
    /// nothing queues `dwork` once the device is no longer registered.
    work_lock: IrqSafeSpinLock<()>,
    /// Serialises `wb_writeback` passes on this device: the flusher's pass,
    /// `writeback_inodes_sb` and `sync_inodes_sb` never interleave. Linux
    /// runs one `wb_writeback_work` at a time on the `wb` work list; without
    /// this, a redirty during a flusher pass stamps the inode with the
    /// current time, past a concurrent sync's cutoff, and the sync returns
    /// with data dirtied before it began still unwritten. An async
    /// [`Mutex`]: a pass awaits device I/O while holding it.
    pass_lock: Mutex<()>,
    /// Whether `dwork` was ever queued, so an unused device is torn down
    /// without waiting for a flusher that never ran.
    dwork_used: AtomicBool,
    /// `wb->stat[]`.
    stats: Box<PerCpuCounters<4>>,
    /// `wb->completions`: this device's share of recent writeout.
    pub(crate) completions: dirty_throttle::FpropLocal,
    pub(crate) bw_lock: IrqSafeSpinLock<()>,
    pub(crate) bw: WbBandwidth,
    /// `wb->dirty_exceeded`.
    pub(crate) dirty_exceeded: AtomicBool,
    /// `wb->last_old_flush`: jiffies of the last periodic pass.
    last_old_flush: AtomicU64,
    /// `wb->start_all_reason`.
    start_all_reason: AtomicU8,
    /// `bdi->last_bdp_sleep`: jiffies when a dirtier last slept in
    /// `balance_dirty_pages` for this device.
    pub(crate) last_bdp_sleep: AtomicU64,
    /// The page cache whose folios this device writes.
    cache: OnceLock<TcbWeak<PageCache>>,
    /// `sb->s_wb_err`: the first data write that failed on this superblock
    /// since `syncfs` last reported one.
    wb_err: IrqSafeSpinLock<Option<FsError>>,
}

impl core::fmt::Debug for BackingDevInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BackingDevInfo")
            .field("name", &self.name)
            .field("state", &self.state.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// `bdi_list`: every registered device. Taken by `sync(2)`, reclaim's
/// flusher wake and (un)mount — never on the write path.
/// Arena-backed (#5565): (un)mount registers from syscall or
/// fs-module domain; sync/reclaim walk it from FRAME/foreign
/// domains. `TcbArc<BackingDevInfo>` payloads are the public
/// escaping-Arc remainder; their lists/name are arena below.
static BDI_LIST: IrqSafeSpinLock<TcbChunks<TcbArc<BackingDevInfo>>> =
    IrqSafeSpinLock::new(TcbChunks::new());

static BDI_WQ: AtomicPtr<Workqueue> = AtomicPtr::new(core::ptr::null_mut());

/// `bdi_wq`: the workqueue every flusher runs on. Writeback is on the
/// memory-reclaim path (`WQ_MEM_RECLAIM`, so a full worker pool cannot stop
/// it) and runs on any CPU (`WQ_UNBOUND`).
pub fn bdi_wq() -> &'static Workqueue {
    use workqueue::{alloc_workqueue, WQ_FREEZABLE, WQ_MEM_RECLAIM, WQ_UNBOUND};
    let p = BDI_WQ.load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: workqueues are never freed.
        return unsafe { &*p };
    }
    let wq = alloc_workqueue("writeback", WQ_MEM_RECLAIM | WQ_UNBOUND | WQ_FREEZABLE, 0);
    match BDI_WQ.compare_exchange(
        core::ptr::null_mut(),
        wq as *const Workqueue as *mut Workqueue,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => wq,
        // SAFETY: as above.
        Err(p) => unsafe { &*p },
    }
}

impl BackingDevInfo {
    /// `bdi_alloc` + `bdi_register`: a writeback context for one superblock.
    /// `name` labels it (the device name). Attach it to the superblock's
    /// page cache with [`PageCache::attach_bdi`] before dirtying anything,
    /// and call [`Self::unregister`] when the superblock goes.
    pub fn register(name: &str) -> TcbArc<Self> {
        let now = jiffies();
        // Shared: the wheel and the workqueue link its work, also when a
        // filesystem module mounts it from its own protection domain.
        let bdi = narf_lib::sync::with_shared_alloc(|| {
            TcbArc::new_cyclic(|self_weak| Self {
                name: ArenaString::copy_from_str(name),
                self_weak: self_weak.clone(),
                state: AtomicU32::new(WB_REGISTERED),
                list_lock: IrqSafeSpinLock::new(WbLists {
                    b_dirty: TcbMap::new(),
                    b_io: TcbMap::new(),
                    b_more_io: TcbMap::new(),
                    seq: 0,
                }),
                dwork: DelayedWork::new(WorkFn::Async(wb_workfn), false),
                work_lock: IrqSafeSpinLock::new(()),
                pass_lock: Mutex::new(()),
                dwork_used: AtomicBool::new(false),
                stats: PerCpuCounters::new_boxed(),
                completions: dirty_throttle::FpropLocal::new(),
                bw_lock: IrqSafeSpinLock::new(()),
                bw: WbBandwidth {
                    time_stamp: AtomicU64::new(now),
                    dirtied_stamp: AtomicU64::new(0),
                    written_stamp: AtomicU64::new(0),
                    write_bandwidth: AtomicU64::new(dirty_throttle::INIT_BW),
                    avg_write_bandwidth: AtomicU64::new(dirty_throttle::INIT_BW),
                    dirty_ratelimit: AtomicU64::new(dirty_throttle::INIT_BW),
                    balanced_dirty_ratelimit: AtomicU64::new(dirty_throttle::INIT_BW),
                },
                dirty_exceeded: AtomicBool::new(false),
                last_old_flush: AtomicU64::new(now),
                start_all_reason: AtomicU8::new(WbReason::Background as u8),
                last_bdp_sleep: AtomicU64::new(0),
                cache: OnceLock::new(),
                wb_err: IrqSafeSpinLock::new(None),
            })
        });
        // The flusher's workqueue exists before anything can be dirtied:
        // the first dirtying may come from a page fault or from reclaim,
        // neither of which may be the one to allocate it.
        let _ = bdi_wq();
        BDI_LIST.lock().push(bdi.clone());
        narf_memory::reclaim::set_flusher_wake_hook(reclaim_wake_flushers);
        narf_memory::reclaim::set_node_files_hook(|node| narf_memory::reclaim::NodeFiles {
            mapped: node_page_state_on(Some(node), NodeStat::FileMapped),
            dirty: node_page_state_on(Some(node), NodeStat::FileDirty),
        });
        dirty_throttle::writeback_set_ratelimit();
        bdi
    }

    /// Detach this device from the flusher: nothing is queued on it
    /// afterwards and inodes still listed are let go (the unmount synced
    /// first; what is left belongs to a filesystem that shut down on an
    /// error). Returns whether this call did the detaching; a second call
    /// does nothing. Idempotent.
    fn detach(&self) -> bool {
        {
            // Make sure nobody queues the flusher from here on.
            let _work = self.work_lock.lock();
            if self.state.fetch_and(!WB_REGISTERED, Ordering::AcqRel) & WB_REGISTERED == 0 {
                return false;
            }
        }
        BDI_LIST
            .lock()
            .retain(|bdi| !core::ptr::eq(TcbArc::as_ptr(bdi), self));
        // One at a time: there can be as many as programs have open or in the
        // caches, and the last reference to a node takes these locks when it goes.
        // Nothing is listed any more once the device is not registered.
        while let Some(let_go) = self.unlist_any() {
            drop(let_go);
        }
        true
    }

    /// Take some inode off the lists, with the node pin it had.
    fn unlist_any(&self) -> Option<(TcbArc<WbInode>, Option<HostPin>)> {
        let mut lists = self.list_lock.lock();
        let Some(inode) = lists.any() else {
            self.io_lists_depopulated(&lists);
            return None;
        };
        let pin = {
            let mut st = inode.i_lock.lock();
            self.io_list_del_locked(&mut lists, &inode, &mut st)
        };
        Some((inode, pin))
    }

    /// `bdi_unregister` → `wb_shutdown` for a caller that cannot wait (a
    /// `Drop`): detach, disarm the flusher's timer, and keep this
    /// allocation alive in a spawned task until a running pass has
    /// returned. Unmount must not use this — it must await
    /// [`Self::unregister_and_wait`] so it does not return while a pass is
    /// still writing.
    pub fn unregister(self: &TcbArc<Self>) {
        if !self.detach() {
            return;
        }
        if self.dwork_used.load(Ordering::Acquire) {
            // Disarm the flusher's timer and take it off the queue now;
            // nothing re-arms it for an unregistered device.
            let _ = workqueue::cancel_delayed_work(&self.dwork);
            // A pass that is running still borrows `dwork` inside this
            // allocation: keep the allocation until it has returned
            // (`cancel_delayed_work_sync` in `wb_shutdown`).
            let this = self.clone();
            narf_scheduler::spawn(async move {
                let _ = workqueue::cancel_delayed_work_sync(&this.dwork).await;
            });
        }
    }

    /// `bdi_unregister` → `wb_shutdown` for the unmount path: detach, then
    /// wait for a flusher pass that is running to return before the caller
    /// drops the superblock (Linux `wb_shutdown` waits for the work the
    /// same way). The caller holds this `Arc` across the wait, so the
    /// allocation cannot go away under the running pass; taking the pass
    /// lock last also waits out a pass driven directly (a test's
    /// `__flusher_pass`), which the workqueue cancel cannot see.
    pub async fn unregister_and_wait(self: &TcbArc<Self>) {
        if !self.detach() {
            return;
        }
        if self.dwork_used.load(Ordering::Acquire) {
            // Disarm the flusher's timer and take it off the queue now;
            // nothing re-arms it for an unregistered device.
            let _ = workqueue::cancel_delayed_work(&self.dwork);
            let _ = workqueue::cancel_delayed_work_sync(&self.dwork).await;
        }
        let _pass = self.pass_lock.lock().await;
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Report and clear a data write error recorded on this superblock: what
    /// `syncfs(2)` returns after its writeback (`sb->s_wb_err`). A write
    /// that fails is also recorded on its inode ([`WbInode::check_errors`]),
    /// for `fsync`.
    pub fn check_errors(&self) -> Result<(), FsError> {
        match self.wb_err.lock().take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(crate) fn set_cache(&self, cache: &TcbArc<PageCache>) -> bool {
        self.cache.set(TcbArc::downgrade(cache)).is_ok()
    }

    fn cache(&self) -> Option<TcbArc<PageCache>> {
        self.cache.get().and_then(TcbWeak::upgrade)
    }

    fn registered(&self) -> bool {
        self.state.load(Ordering::Acquire) & WB_REGISTERED != 0
    }

    /// `wb_has_dirty_io`: some inode is on a writeback list.
    pub fn has_dirty_io(&self) -> bool {
        self.state.load(Ordering::Acquire) & WB_HAS_DIRTY_IO != 0
    }

    /// `writeback_in_progress`: the flusher is in a pass.
    pub fn writeback_in_progress(&self) -> bool {
        self.state.load(Ordering::Acquire) & WB_WRITEBACK_RUNNING != 0
    }

    /// `wb_stat`: cheap, off by at most a batch per CPU.
    pub fn stat(&self, item: WbStat) -> u64 {
        self.stats.read_positive(item as usize)
    }

    /// `wb_stat_sum`: exact.
    pub fn stat_sum(&self, item: WbStat) -> u64 {
        self.stats.sum_positive(item as usize)
    }

    pub(crate) fn stat_mod(&self, item: WbStat, delta: i64) {
        self.stats.add(item as usize, delta);
    }

    /// `bdi->last_bdp_sleep`: jiffies when a dirtier last slept in
    /// `balance_dirty_pages` for this device, 0 if none has.
    pub fn last_bdp_sleep(&self) -> u64 {
        self.last_bdp_sleep.load(Ordering::Relaxed)
    }

    /// `wb->avg_write_bandwidth`, pages per second.
    pub fn avg_write_bandwidth(&self) -> u64 {
        self.bw.avg_write_bandwidth.load(Ordering::Relaxed)
    }

    /// `delayed_work_pending(&wb->dwork)`: a flusher pass is queued or its
    /// timer armed.
    pub fn flusher_pending(&self) -> bool {
        self.dwork.is_pending()
    }

    /// `wb_io_lists_populated`.
    fn io_lists_populated(&self) -> bool {
        self.state.fetch_or(WB_HAS_DIRTY_IO, Ordering::AcqRel) & WB_HAS_DIRTY_IO == 0
    }

    /// `wb_io_lists_depopulated`.
    fn io_lists_depopulated(&self, lists: &WbLists) {
        if lists.is_empty() {
            self.state.fetch_and(!WB_HAS_DIRTY_IO, Ordering::AcqRel);
        }
    }

    /// `inode_io_list_move_locked`: put `inode` at the head of `to`. Returns
    /// whether this was the device's first listed inode, so the caller arms
    /// the flusher. Both locks held. Takes the node pin if the inode has
    /// none.
    fn io_list_move_locked(
        &self,
        lists: &mut WbLists,
        inode: &TcbArc<WbInode>,
        st: &mut InodeLocked,
        to: IoList,
    ) -> bool {
        if st.pin.is_none() && !st.unlinked {
            st.pin = inode.ops.upgrade();
        }
        lists.move_to_head(inode, to);
        self.io_lists_populated()
    }

    /// `inode_cgwb_move_to_attached`: the inode is clean; take it off its
    /// list. Returns the node pin for the caller to drop once both locks are
    /// released.
    #[must_use]
    fn io_list_del_locked(
        &self,
        lists: &mut WbLists,
        inode: &WbInode,
        st: &mut InodeLocked,
    ) -> Option<HostPin> {
        inode.i_state.fetch_and(!I_SYNC_QUEUED, Ordering::SeqCst);
        lists.del(inode);
        self.io_lists_depopulated(lists);
        st.pin.take()
    }

    /// `redirty_tail_locked`: back to `b_dirty`, behind everything dirtied
    /// since, to be retried later.
    #[must_use]
    fn redirty_tail_locked(
        &self,
        lists: &mut WbLists,
        inode: &TcbArc<WbInode>,
        st: &mut InodeLocked,
    ) -> Option<HostPin> {
        inode.i_state.fetch_and(!I_SYNC_QUEUED, Ordering::SeqCst);
        // Being freed, or the superblock is gone: no more list tracking.
        if inode.i_state.load(Ordering::SeqCst) & I_FREEING != 0 || !self.registered() {
            lists.del(inode);
            self.io_lists_depopulated(lists);
            return st.pin.take();
        }
        // Keep `b_dirty` ordered by `dirtied_when`: an inode older than the
        // newest one there takes the current time.
        let newest = lists
            .b_dirty
            .last_key_value()
            .filter(|(_, head)| !TcbArc::ptr_eq(head, inode))
            .map(|(_, head)| head.dirtied_when.load(Ordering::Relaxed));
        if newest.is_some_and(|head| inode.dirtied_when.load(Ordering::Relaxed) < head) {
            inode.dirtied_when.store(jiffies(), Ordering::Relaxed);
        }
        self.io_list_move_locked(lists, inode, st, IoList::Dirty);
        None
    }

    /// `requeue_io`: the inode's turn ran out; it goes round again.
    #[must_use]
    fn requeue_io(
        &self,
        lists: &mut WbLists,
        inode: &TcbArc<WbInode>,
        st: &mut InodeLocked,
    ) -> Option<HostPin> {
        if !self.registered() {
            return self.io_list_del_locked(lists, inode, st);
        }
        self.io_list_move_locked(lists, inode, st, IoList::MoreIo);
        None
    }

    /// `requeue_inode`: after a turn, put the inode where its state says.
    #[must_use]
    fn requeue_inode(
        &self,
        lists: &mut WbLists,
        inode: &TcbArc<WbInode>,
        st: &mut InodeLocked,
        wbc: &WritebackControl,
        dirtied_before: u64,
    ) -> Option<HostPin> {
        let state = inode.i_state.load(Ordering::SeqCst);
        if state & I_FREEING != 0 {
            return None;
        }
        if state & I_DIRTY != 0 && (wbc.sync_mode == WbSyncMode::All || wbc.tagged_writepages) {
            inode.dirtied_when.store(jiffies(), Ordering::Relaxed);
        }
        if wbc.pages_skipped != 0 {
            // Writeback made no progress on something busy. Skip the inode
            // for now.
            return if state & I_DIRTY_ALL != 0 {
                self.redirty_tail_locked(lists, inode, st)
            } else {
                self.io_list_del_locked(lists, inode, st)
            };
        }
        if inode.mapping_tagged_dirty() {
            if wbc.nr_to_write <= 0 && inode.dirtied_when.load(Ordering::Relaxed) <= dirtied_before
            {
                // Slice used up. Queue for the next turn.
                self.requeue_io(lists, inode, st)
            } else {
                // Blocked by something else: delay it rather than spin.
                self.redirty_tail_locked(lists, inode, st)
            }
        } else if state & I_DIRTY != 0 {
            // The filesystem redirtied the inode while writing it.
            self.redirty_tail_locked(lists, inode, st)
        } else {
            self.io_list_del_locked(lists, inode, st)
        }
    }

    /// `move_expired_inodes`: move the inodes of `b_dirty` dirtied at or
    /// before `dirtied_before` to `b_io`, oldest first.
    fn move_expired_inodes(&self, lists: &mut WbLists, dirtied_before: u64) -> usize {
        let mut moved = 0;
        loop {
            let Some((_, inode)) = lists.b_dirty.first_key_value() else {
                break;
            };
            let inode = inode.clone();
            {
                let mut st = inode.i_lock.lock();
                if inode.dirtied_when.load(Ordering::Relaxed) > dirtied_before {
                    break;
                }
                inode.i_state.fetch_or(I_SYNC_QUEUED, Ordering::SeqCst);
                self.io_list_move_locked(lists, &inode, &mut st, IoList::Io);
            }
            moved += 1;
        }
        moved
    }

    /// `queue_io`: `b_more_io` goes round again, ahead of the newly expired.
    fn queue_io(&self, lists: &mut WbLists, dirtied_before: u64) {
        if lists.b_io.is_empty() {
            // `list_splice_init(&wb->b_more_io, &wb->b_io)` onto an empty
            // list: the keys keep their order.
            core::mem::swap(&mut lists.b_io, &mut lists.b_more_io);
            for inode in lists.b_io.values() {
                inode.io_list.store(IoList::Io as u8, Ordering::Relaxed);
            }
        } else {
            while let Some((_, inode)) = lists.b_more_io.pop_first() {
                lists.seq += 1;
                let seq = lists.seq;
                inode.io_seq.store(seq, Ordering::Relaxed);
                inode.io_list.store(IoList::Io as u8, Ordering::Relaxed);
                lists.b_io.insert(seq, inode);
            }
        }
        if self.move_expired_inodes(lists, dirtied_before) != 0 {
            self.io_lists_populated();
        }
    }

    /// `wb_wakeup`: run the flusher now.
    fn wakeup(&self) {
        let _work = self.work_lock.lock();
        if !self.registered() {
            return;
        }
        self.dwork_used.store(true, Ordering::Release);
        // SAFETY: `dwork` lives in this allocation, which `BDI_LIST` holds
        // while the device is registered and `unregister` keeps until the
        // work is neither pending nor running; `work_lock` keeps this from
        // queueing it after `unregister` looked.
        unsafe { workqueue::mod_delayed_work(bdi_wq(), &self.dwork, 0) };
    }

    /// `wb_wakeup_delayed`: run the flusher one writeback interval from now,
    /// unless it is due sooner.
    fn wakeup_delayed(&self) {
        let interval = dirty_throttle::dirty_writeback_interval();
        let _work = self.work_lock.lock();
        if !self.registered() || interval == 0 {
            return;
        }
        self.dwork_used.store(true, Ordering::Release);
        // SAFETY: as `wakeup`.
        unsafe {
            workqueue::queue_delayed_work(bdi_wq(), &self.dwork, msecs_to_jiffies(interval * 10))
        };
    }

    /// `wb_start_writeback`: have the flusher write everything dirty, once.
    pub fn start_writeback(&self, reason: WbReason) {
        if !self.has_dirty_io() {
            return;
        }
        // A request is pending already: one full pass serves both.
        if self.state.load(Ordering::Acquire) & WB_START_ALL != 0
            || self.state.fetch_or(WB_START_ALL, Ordering::AcqRel) & WB_START_ALL != 0
        {
            return;
        }
        self.start_all_reason.store(reason as u8, Ordering::Relaxed);
        self.wakeup();
    }

    /// `wb_start_background_writeback`: have the flusher run until dirty
    /// memory is under the background threshold. The flusher works out what
    /// to do, so this is only a wake.
    pub fn start_background_writeback(&self) {
        self.wakeup();
    }

    /// One flusher pass in the caller, whatever the timer says (tests).
    #[doc(hidden)]
    pub async fn __flusher_pass(self: &TcbArc<Self>) -> i64 {
        wb_do_writeback(self).await
    }

    /// Make the next flusher pass a periodic one (tests): backdate
    /// `wb->last_old_flush` one writeback interval. Not to 0: that is due
    /// only once `jiffies` has passed the interval, which early in a boot
    /// it has not.
    #[doc(hidden)]
    pub fn __expire_periodic_timer(&self) {
        let interval = msecs_to_jiffies(dirty_throttle::dirty_writeback_interval() * 10);
        self.last_old_flush
            .store(jiffies().wrapping_sub(interval), Ordering::Relaxed);
    }

    /// The number of inodes on the writeback lists (tests).
    #[doc(hidden)]
    pub fn __listed_inodes(&self) -> usize {
        self.list_lock.lock().len()
    }
}

/// The flusher's description of one pass (`struct wb_writeback_work`).
#[derive(Debug)]
struct WbWork {
    nr_pages: i64,
    sync_mode: WbSyncMode,
    tagged_writepages: bool,
    for_kupdate: bool,
    range_cyclic: bool,
    for_background: bool,
    for_sync: bool,
}

/// `inode_dirtied_after(inode, dirtied_before)` for the periodic pass.
fn kupdate_cutoff() -> u64 {
    jiffies().saturating_sub(msecs_to_jiffies(
        dirty_throttle::dirty_expire_interval().saturating_mul(10),
    ))
}

/// `writeback_chunk_size`: how many pages one inode gets per turn, so one
/// large file cannot starve the others.
fn writeback_chunk_size(wb: &BackingDevInfo, work: &WbWork) -> i64 {
    // Integrity sync must finish the inode: going round again would let a
    // concurrent writer livelock it.
    if work.sync_mode == WbSyncMode::All || work.tagged_writepages {
        return i64::MAX;
    }
    let pages = (wb.avg_write_bandwidth() / 2)
        .min(dirty_throttle::global_dirty_limit() / dirty_throttle::DIRTY_SCOPE);
    let pages = (pages.min(i64::MAX as u64) as i64).min(work.nr_pages);
    let pages = pages.saturating_add(MIN_WRITEBACK_PAGES);
    pages - pages % MIN_WRITEBACK_PAGES
}

/// `I_SYNC` on an inode, set by whoever made the guard: writeback of the
/// inode is running. A pass that finishes requeues the inode itself and
/// calls [`Self::complete`]. A pass whose future is dropped half-way leaves
/// through `Drop`: the inode goes to `b_more_io` — the "needs another turn"
/// list — or off the lists, if it is clean, and `I_SYNC` is cleared, so
/// nobody waits for ever on writeback nothing is running. Linux has no such
/// exit — a kernel thread in `writeback_single_inode` always returns from
/// it.
///
/// `b_more_io`, not `b_dirty`: a redirty stamps the inode with the current
/// time, and this future runs outside any pass — the pass lock does not
/// cover it — so that stamp could land past a concurrent sync's cutoff and
/// hide data dirtied before that sync from it. `b_more_io` is drained into
/// `b_io` without a cutoff filter (its inodes were already selected for
/// I/O), so the sync that was in flight still writes the inode before it
/// returns, and the inode keeps its original `dirtied_when`, which keeps
/// `b_dirty` ordered by it (see the design note in §3.7a).
struct SyncGuard<'a> {
    inode: &'a TcbArc<WbInode>,
    armed: bool,
}

impl<'a> SyncGuard<'a> {
    fn new(inode: &'a TcbArc<WbInode>) -> Self {
        Self { inode, armed: true }
    }

    /// `inode_sync_complete`, by a pass that requeued the inode under the
    /// locks `st` was taken with. Returns the waiters to wake once they are
    /// released.
    fn complete(mut self, st: &mut InodeLocked) -> TcbVec<Waker> {
        self.armed = false;
        self.inode.sync_complete(st)
    }
}

impl Drop for SyncGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let inode = self.inode;
        let wb = &inode.bdi;
        let (unpin, waiters) = {
            let mut lists = wb.list_lock.lock();
            let mut st = inode.i_lock.lock();
            let state = inode.i_state.load(Ordering::SeqCst);
            let unpin = if state & I_FREEING != 0 {
                None
            } else if state & I_DIRTY_ALL == 0 {
                wb.io_list_del_locked(&mut lists, inode, &mut st)
            } else {
                // Still dirty: another turn, not a redirty — see the
                // struct docs.
                wb.requeue_io(&mut lists, inode, &mut st)
            };
            (unpin, inode.sync_complete(&mut st))
        };
        for waker in waiters {
            waker.wake();
        }
        drop(unpin);
    }
}

/// The inode-dirty bits `__writeback_single_inode` cleared before calling
/// `->write_inode`, put back if that call's future is dropped before it
/// returns: an inode nobody finished writing is still dirty.
struct RedirtyInode<'a> {
    inode: &'a WbInode,
    flags: u32,
}

impl Drop for RedirtyInode<'_> {
    fn drop(&mut self) {
        if self.flags != 0 {
            let _st = self.inode.i_lock.lock();
            self.inode.i_state.fetch_or(self.flags, Ordering::SeqCst);
        }
    }
}

/// How often an integrity pass retries `->writepages` on `OutOfMemory`
/// before giving up: 50 retries, one `HZ/50` sleep each (one second at
/// `HZ = 1000`). Each retry re-tags the folios dirty at the time, so an
/// unbounded retry could keep picking up dirties that arrived after the
/// sync started and never return under sustained OOM plus a sustained
/// writer.
pub(crate) const MAX_OOM_RETRIES: u32 = 50;

/// `do_writepages`.
async fn do_writepages(
    inode: &TcbArc<WbInode>,
    ops: &HostPin,
    wbc: &mut WritebackControl,
) -> Result<(), FsError> {
    if wbc.nr_to_write <= 0 {
        return Ok(());
    }
    let wb = &inode.bdi;
    dirty_throttle::wb_bandwidth_estimate_start(wb);
    let mut retries = 0;
    let result = loop {
        let result = ops.writepages(wbc).await;
        if result != Err(FsError::OutOfMemory) || wbc.sync_mode != WbSyncMode::All {
            break result;
        }
        retries += 1;
        if retries > MAX_OOM_RETRIES {
            // Sustained OOM, not a transient allocation failure: record it
            // so the sync that waited reports it instead of returning
            // success with the data still dirty.
            inode.set_error(FsError::OutOfMemory);
            break result;
        }
        // Integrity writeback cannot give up on a transient allocation
        // failure: let reclaim make progress and retry
        // (`reclaim_throttle(VMSCAN_THROTTLE_WRITEBACK)`, HZ/50).
        narf_time::sleep_jiffies((HZ / 50).max(1)).await;
    };
    // Usually few pages are written by now, since writeback has only been
    // started; update the estimate if the last one is stale.
    if jiffies() > wb.bw.time_stamp.load(Ordering::Relaxed) + dirty_throttle::BANDWIDTH_INTERVAL {
        dirty_throttle::wb_update_bandwidth(wb);
    }
    result
}

/// `__writeback_single_inode`: write the inode's dirty folios, then the
/// inode. The caller set `I_SYNC`.
async fn writeback_single_inode_locked(
    inode: &TcbArc<WbInode>,
    ops: &HostPin,
    wbc: &mut WritebackControl,
) -> Result<(), FsError> {
    let mut result = do_writepages(inode, ops, wbc).await;
    // Wait for the data before writing the inode, so the on-disk size never
    // covers blocks whose contents are still in flight. `sync(2)` waits for
    // everything afterwards instead.
    if wbc.sync_mode == WbSyncMode::All && !wbc.for_sync {
        inode
            .cache
            .wait_writeback_range(inode.fs_id, inode.ino, 0, u64::MAX)
            .await;
        if result.is_ok() {
            result = inode.check_errors();
        }
    }
    // Clear the dirty state before `->write_inode`: a filesystem may redirty
    // the inode while writing it.
    let dirty = {
        let _st = inode.i_lock.lock();
        let dirty = inode.i_state.load(Ordering::SeqCst) & I_DIRTY;
        inode.i_state.fetch_and(!dirty, Ordering::SeqCst);
        // Paired with the unlocked test in `mark_dirty`: a folio tagged
        // before this point is seen here, one tagged after finds
        // `I_DIRTY_PAGES` clear and takes the slow path.
        if inode.mapping_tagged_dirty() {
            inode.i_state.fetch_or(I_DIRTY_PAGES, Ordering::SeqCst);
        }
        dirty
    };
    if dirty & !I_DIRTY_PAGES != 0 {
        let mut pending = RedirtyInode {
            inode,
            flags: dirty & !I_DIRTY_PAGES,
        };
        let wrote = ops.write_inode(wbc).await;
        if let Err(error) = wrote {
            // The inode was not persisted: keep it dirty (the guard
            // redirties on drop, and the caller's requeue puts it back
            // on `b_dirty` for a later pass) and record the error for
            // the next `fsync`/`syncfs`, as a failed page write is
            // recorded. Clearing the dirty state here let a background
            // pass lose a deferred inode (size and block map on a
            // non-journaled ext volume) and a later `fsync` then
            // reported success over metadata that never reached the
            // device.
            inode.set_error(error);
        } else {
            pending.flags = 0;
        }
        if result.is_ok() {
            result = wrote;
        }
    }
    result
}

/// `writeback_single_inode`: write one inode on its own, outside a flusher
/// pass (`write_inode_now`, `sync_inode_metadata`).
async fn writeback_single_inode(
    inode: &TcbArc<WbInode>,
    wbc: &mut WritebackControl,
) -> Result<(), FsError> {
    let ops = loop {
        {
            let _st = inode.i_lock.lock();
            let state = inode.i_state.load(Ordering::SeqCst);
            if state & I_SYNC == 0 {
                // Nothing to do for a clean inode, unless an integrity sync
                // has to wait for writeback somebody else started.
                if state & I_DIRTY_ALL == 0
                    && (wbc.sync_mode != WbSyncMode::All || !inode.mapping_tagged_writeback())
                {
                    return Ok(());
                }
                let Some(ops) = inode.ops.upgrade() else {
                    return Ok(());
                };
                inode.i_state.fetch_or(I_SYNC, Ordering::SeqCst);
                break ops;
            }
            // Writeback is running: memory cleaning leaves it to that one,
            // integrity waits its turn.
            if wbc.sync_mode != WbSyncMode::All {
                return Ok(());
            }
        }
        WaitForSync(inode).await;
    };
    let sync = SyncGuard::new(inode);
    let result = writeback_single_inode_locked(inode, &ops, wbc).await;
    let wb = &inode.bdi;
    let (unpin, waiters) = {
        let mut lists = wb.list_lock.lock();
        let mut st = inode.i_lock.lock();
        let state = inode.i_state.load(Ordering::SeqCst);
        let mut unpin = None;
        if state & I_FREEING == 0 {
            if state & I_DIRTY_ALL == 0 {
                // Clean: off the lists.
                unpin = wb.io_list_del_locked(&mut lists, inode, &mut st);
            } else if state & I_SYNC_QUEUED == 0 {
                // Still dirty and not queued for I/O: another turn, not a
                // redirty — the same cutoff reason as `SyncGuard::drop`
                // (this runs outside any pass too).
                unpin = wb.requeue_io(&mut lists, inode, &mut st);
            }
        }
        (unpin, sync.complete(&mut st))
    };
    for waker in waiters {
        waker.wake();
    }
    drop(unpin);
    drop(ops);
    result
}

/// `writeback_sb_inodes`: give each inode on `b_io` a turn, oldest first.
/// Returns the pages (and cleaned inodes) written.
async fn writeback_sb_inodes(wb: &TcbArc<BackingDevInfo>, work: &mut WbWork) -> i64 {
    enum Pick {
        Empty,
        Again(Option<HostPin>),
        Wait(TcbArc<WbInode>),
        Write(TcbArc<WbInode>, HostPin),
    }
    let mut wbc = WritebackControl {
        nr_to_write: 0,
        pages_skipped: 0,
        range_start: 0,
        range_end: u64::MAX,
        sync_mode: work.sync_mode,
        tagged_writepages: work.tagged_writepages,
        for_kupdate: work.for_kupdate,
        for_background: work.for_background,
        for_sync: work.for_sync,
        range_cyclic: work.range_cyclic,
    };
    let start_time = jiffies();
    let mut total_wrote: i64 = 0;
    let dirtied_before = if work.for_kupdate {
        kupdate_cutoff()
    } else {
        jiffies()
    };
    loop {
        let pick = {
            let mut lists = wb.list_lock.lock();
            match lists.b_io.first_key_value().map(|(_, inode)| inode.clone()) {
                None => Pick::Empty,
                Some(inode) => {
                    let mut st = inode.i_lock.lock();
                    let state = inode.i_state.load(Ordering::SeqCst);
                    if state & I_FREEING != 0 {
                        Pick::Again(wb.redirty_tail_locked(&mut lists, &inode, &mut st))
                    } else if state & I_SYNC != 0 && wbc.sync_mode != WbSyncMode::All {
                        // Somebody is writing it already, and this pass is
                        // not for integrity: move on. It goes to `b_more_io`
                        // so a later integrity pass still waits for it.
                        Pick::Again(wb.requeue_io(&mut lists, &inode, &mut st))
                    } else if state & I_SYNC != 0 {
                        drop(st);
                        Pick::Wait(inode)
                    } else {
                        match st.pin.clone().or_else(|| inode.ops.upgrade()) {
                            Some(ops) => {
                                inode.i_state.fetch_or(I_SYNC, Ordering::SeqCst);
                                drop(st);
                                Pick::Write(inode, ops)
                            }
                            // The node is gone or going: its `evict` drops
                            // the pages.
                            None => Pick::Again(wb.io_list_del_locked(&mut lists, &inode, &mut st)),
                        }
                    }
                }
            }
        };
        let (inode, ops) = match pick {
            Pick::Empty => break,
            Pick::Again(unpin) => {
                drop(unpin);
                continue;
            }
            Pick::Wait(inode) => {
                // An integrity pass must wait for writeback that is running:
                // the pages may have been dirtied after it began.
                WaitForSync(&inode).await;
                continue;
            }
            Pick::Write(inode, ops) => (inode, ops),
        };
        let sync = SyncGuard::new(&inode);
        let write_chunk = writeback_chunk_size(wb, work);
        wbc.nr_to_write = write_chunk;
        wbc.pages_skipped = 0;
        // The result is recorded on the mapping (`mapping_set_error`) for
        // whoever syncs the file; the flusher itself has nobody to tell.
        let _ = writeback_single_inode_locked(&inode, &ops, &mut wbc).await;
        work.nr_pages = work.nr_pages.saturating_sub(write_chunk - wbc.nr_to_write);
        let wrote = (write_chunk - wbc.nr_to_write - wbc.pages_skipped).max(0);
        total_wrote = total_wrote.saturating_add(wrote);
        let (unpin, waiters) = {
            let mut lists = wb.list_lock.lock();
            let mut st = inode.i_lock.lock();
            if inode.i_state.load(Ordering::SeqCst) & I_DIRTY_ALL == 0 {
                total_wrote = total_wrote.saturating_add(1);
            }
            let unpin = wb.requeue_inode(&mut lists, &inode, &mut st, &wbc, dirtied_before);
            (unpin, sync.complete(&mut st))
        };
        for waker in waiters {
            waker.wake();
        }
        drop(unpin);
        drop(ops);
        // Bail out to the caller if something was written: background
        // writeback must recheck its threshold, and a long pass must not
        // hold up a more urgent one.
        if total_wrote != 0 {
            if jiffies() > start_time + HZ / 10 {
                break;
            }
            if work.nr_pages <= 0 {
                break;
            }
        }
    }
    total_wrote
}

/// `wb_writeback`: write inodes of `wb` until `work` is satisfied. Returns
/// the pages written.
async fn wb_writeback(wb: &TcbArc<BackingDevInfo>, work: &mut WbWork) -> i64 {
    let nr_pages = work.nr_pages;
    let mut dirtied_before = jiffies();
    let mut queued = false;
    loop {
        // Stop when the request is satisfied.
        if work.nr_pages <= 0 {
            break;
        }
        // Background writeback stops once dirty memory is under the
        // background threshold.
        if work.for_background && !dirty_throttle::wb_over_bg_thresh(wb) {
            break;
        }
        {
            let mut lists = wb.list_lock.lock();
            if lists.b_io.is_empty() {
                // The periodic pass takes inodes older than the expire
                // interval; background takes everything dirtied up to now. A
                // sync keeps the time it started, so what is dirtied while
                // it runs cannot keep it going for ever.
                if work.for_kupdate {
                    dirtied_before = kupdate_cutoff();
                } else if work.for_background {
                    dirtied_before = jiffies();
                }
                wb.queue_io(&mut lists, dirtied_before);
                queued = true;
            }
        }
        let progress = writeback_sb_inodes(wb, work).await;
        // Something was written: go round, there may be more. Nothing was
        // queued by this call yet: queue and try again.
        if progress != 0 || !queued {
            continue;
        }
        // No more inodes for I/O: done.
        let waiting = {
            let lists = wb.list_lock.lock();
            lists.b_more_io.first_key_value().map(|(_, i)| i.clone())
        };
        let Some(inode) = waiting else {
            break;
        };
        // Nothing was written, yet inodes wait on `b_more_io`: they are
        // being written by somebody else. Wait for the first to finish.
        WaitForSync(&inode).await;
    }
    nr_pages - work.nr_pages
}

/// `get_nr_dirty_pages`: this device's dirty pages plus its dirty inodes,
/// so an inode dirty without a dirty page still gets a pass. Per-device
/// (`WB_RECLAIMABLE`, the exact sum), not the global `NR_FILE_DIRTY`:
/// another device's dirt must not stretch this pass's bound.
fn get_nr_dirty_pages(wb: &BackingDevInfo) -> i64 {
    let inodes = wb.list_lock.lock().len() as u64;
    wb.stat_sum(WbStat::Reclaimable)
        .saturating_add(inodes)
        .min(i64::MAX as u64) as i64
}

/// `wb_check_start_all`: somebody asked for everything to be written.
async fn wb_check_start_all(wb: &TcbArc<BackingDevInfo>) -> i64 {
    if wb.state.load(Ordering::Acquire) & WB_START_ALL == 0 {
        return 0;
    }
    let mut wrote = 0;
    let nr_pages = get_nr_dirty_pages(wb);
    if nr_pages != 0 {
        let mut work = WbWork {
            nr_pages,
            sync_mode: WbSyncMode::None,
            tagged_writepages: false,
            for_kupdate: false,
            range_cyclic: true,
            for_background: false,
            for_sync: false,
        };
        wrote = wb_writeback(wb, &mut work).await;
    }
    wb.state.fetch_and(!WB_START_ALL, Ordering::AcqRel);
    wrote
}

/// `wb_check_old_data_flush`: the periodic (`kupdate`) pass.
async fn wb_check_old_data_flush(wb: &TcbArc<BackingDevInfo>) -> i64 {
    let interval = dirty_throttle::dirty_writeback_interval();
    // Writing 0 to `dirty_writeback_centisecs` disables periodic writeback.
    if interval == 0 {
        return 0;
    }
    // `time_before(jiffies, expired)`, wrap-aware as in Linux: a
    // `last_old_flush` backdated past boot (`__expire_periodic_timer`)
    // still makes the pass due.
    let expired = wb
        .last_old_flush
        .load(Ordering::Relaxed)
        .wrapping_add(msecs_to_jiffies(interval * 10));
    if (jiffies().wrapping_sub(expired) as i64) < 0 {
        return 0;
    }
    wb.last_old_flush.store(jiffies(), Ordering::Relaxed);
    let nr_pages = get_nr_dirty_pages(wb);
    if nr_pages == 0 {
        return 0;
    }
    let mut work = WbWork {
        nr_pages,
        sync_mode: WbSyncMode::None,
        tagged_writepages: false,
        for_kupdate: true,
        range_cyclic: true,
        for_background: false,
        for_sync: false,
    };
    wb_writeback(wb, &mut work).await
}

/// `wb_check_background_flush`.
async fn wb_check_background_flush(wb: &TcbArc<BackingDevInfo>) -> i64 {
    if !dirty_throttle::wb_over_bg_thresh(wb) {
        return 0;
    }
    let mut work = WbWork {
        nr_pages: i64::MAX,
        sync_mode: WbSyncMode::None,
        tagged_writepages: false,
        for_kupdate: false,
        range_cyclic: true,
        for_background: true,
        for_sync: false,
    };
    wb_writeback(wb, &mut work).await
}

/// `wb_do_writeback`: one flusher pass.
async fn wb_do_writeback(wb: &TcbArc<BackingDevInfo>) -> i64 {
    // One pass at a time on this device (Linux: one `wb_writeback_work` at
    // a time on the `wb` work list). A sync pass in the caller and the
    // flusher's pass must not interleave: a redirty during a flusher pass
    // stamps the inode with the current time, past a concurrent sync's
    // cutoff, and the sync would return with data dirtied before it began
    // still unwritten.
    let _pass = wb.pass_lock.lock().await;
    wb.state.fetch_or(WB_WRITEBACK_RUNNING, Ordering::AcqRel);
    let mut wrote = wb_check_start_all(wb).await;
    wrote = wrote.saturating_add(wb_check_old_data_flush(wb).await);
    wrote = wrote.saturating_add(wb_check_background_flush(wb).await);
    wb.state.fetch_and(!WB_WRITEBACK_RUNNING, Ordering::AcqRel);
    wrote
}

/// `wb_workfn`: the flusher. One pass, then it re-arms its timer for the
/// next writeback interval while the device has dirty inodes.
fn wb_workfn(work: WorkRef) -> WorkFuture {
    // SAFETY: only `BackingDevInfo::dwork` runs this function, so the work
    // is the `work` of that `DelayedWork`, and the allocation around it is
    // kept until the work is neither pending nor running (`unregister`).
    let wb = unsafe {
        let dwork = work.delayed() as *const DelayedWork as *const u8;
        &*(dwork.sub(core::mem::offset_of!(BackingDevInfo, dwork)) as *const BackingDevInfo)
    };
    let Some(wb) = wb.self_weak.upgrade() else {
        return narf_scheduler::workqueue::work_future(async {});
    };
    narf_scheduler::workqueue::work_future(async move {
        let _ = wb_do_writeback(&wb).await;
        if wb.has_dirty_io() {
            wb.wakeup_delayed();
        }
    })
}

/// `wakeup_flusher_threads`: have every device write everything dirty —
/// `sync(2)` before it waits, reclaim when it finds only dirty pages, a
/// changed `dirty_writeback_centisecs`.
pub fn wakeup_flusher_threads(reason: WbReason) {
    let devices = snapshot_pre_reserved(
        || BDI_LIST.lock(),
        |list| list.len(),
        |list, devices| devices.extend(list.iter().cloned()),
    );
    for wb in devices {
        wb.start_writeback(reason);
    }
}

/// Reclaim came up short (`mm/vmscan.c`: `wakeup_flusher_threads(
/// WB_REASON_VMSCAN)` when the pages it met were dirty and not queued for
/// I/O). Runs on the reclaim path: it must not allocate, and reclaim may
/// have interrupted a holder of the registry, so that is only tried.
fn reclaim_wake_flushers() {
    // No flusher was ever armed: nothing was ever dirtied, and this path
    // must not be the one to allocate the workqueue.
    if BDI_WQ.load(Ordering::Acquire).is_null()
        || node_page_state_snapshot(NodeStat::FileDirty) == 0
    {
        return;
    }
    let Some(devices) = BDI_LIST.try_lock() else {
        return;
    };
    for wb in devices.iter() {
        wb.start_writeback(WbReason::Vmscan);
    }
}

// ── sync(2), syncfs(2), unmount ─────────────────────────────────────────

/// `wait_sb_inodes`: wait for every folio of the superblock that is under
/// writeback. Errors stay recorded on their mappings for `fsync`.
async fn wait_sb_inodes(wb: &BackingDevInfo) {
    if let Some(cache) = wb.cache() {
        cache.wait_all_writeback().await;
    }
}

/// `writeback_inodes_sb`: start writeback of everything dirty on the
/// superblock, without waiting for the I/O to complete. The first half of
/// Linux `sync_filesystem` — but unlike Linux, which queues the pass to
/// the flusher, this runs the pass in the caller and awaits the submission
/// of the writeback, so `sync_filesystem` effectively runs two passes back
/// to back with `sync_inodes_sb` (which then waits for the I/O).
/// Serialised against the flusher's pass and a sync pass by the per-device
/// pass lock (see `wb_do_writeback`).
pub async fn writeback_inodes_sb(wb: &TcbArc<BackingDevInfo>, _reason: WbReason) {
    if !wb.has_dirty_io() {
        return;
    }
    let _pass = wb.pass_lock.lock().await;
    let mut work = WbWork {
        nr_pages: get_nr_dirty_pages(wb),
        sync_mode: WbSyncMode::None,
        tagged_writepages: true,
        for_kupdate: false,
        range_cyclic: false,
        for_background: false,
        for_sync: false,
    };
    if work.nr_pages != 0 {
        wb_writeback(wb, &mut work).await;
    }
}

/// `sync_inodes_sb`: write every dirty folio and inode of the superblock and
/// wait for the I/O. What was dirty when this was called is on the device
/// when it returns; what is dirtied meanwhile may not be.
///
/// The pass runs in the caller rather than being queued to the flusher and
/// waited for, so `sync(2)` needs no worker to make progress. It is
/// serialised against the flusher's pass by the per-device pass lock
/// (`BackingDevInfo::pass_lock`), not by the lists and `I_SYNC` alone:
/// those let a flusher redirty stamp an inode past this sync's cutoff. The
/// lock is released before waiting for in-flight writeback below: that wait
/// is for folios, not for a pass. Single-inode writeback outside any pass
/// cannot stamp past the cutoff either: its exit paths requeue to
/// `b_more_io` instead of redirtying (see `SyncGuard`).
pub async fn sync_inodes_sb(wb: &TcbArc<BackingDevInfo>) {
    let mut work = WbWork {
        nr_pages: i64::MAX,
        sync_mode: WbSyncMode::All,
        tagged_writepages: false,
        for_kupdate: false,
        range_cyclic: false,
        for_background: false,
        for_sync: true,
    };
    {
        let _pass = wb.pass_lock.lock().await;
        wb_writeback(wb, &mut work).await;
    }
    wait_sb_inodes(wb).await;
}

/// `write_inode_now`: write the inode and its dirty folios now; with `sync`,
/// wait for them.
pub async fn write_inode_now(inode: &TcbArc<WbInode>, sync: bool) -> Result<(), FsError> {
    let mut wbc = if sync {
        WritebackControl::sync_range(0, u64::MAX)
    } else {
        WritebackControl::flush_range(0, u64::MAX)
    };
    writeback_single_inode(inode, &mut wbc).await
}

/// `sync_inode_metadata`: write the inode but none of its folios.
pub async fn sync_inode_metadata(inode: &TcbArc<WbInode>, wait: bool) -> Result<(), FsError> {
    let mut wbc = if wait {
        WritebackControl::sync_range(0, u64::MAX)
    } else {
        WritebackControl::flush_range(0, u64::MAX)
    };
    wbc.nr_to_write = 0;
    writeback_single_inode(inode, &mut wbc).await
}

/// The writeback context of a filesystem that has no dirty pages and writes
/// names and sizes at once, but the times of an inode later, as
/// `mark_inode_dirty` leaves them to the flusher. All its inodes count as one,
/// whose [`InodeWritebackOps::write_inode`] writes every one that waits.
#[derive(Debug)]
pub struct LateInodes {
    bdi: TcbArc<BackingDevInfo>,
    wb: TcbArc<WbInode>,
}

impl LateInodes {
    /// `name` labels the superblock and `ops` is its volume, which has to be
    /// the owner of this: a volume with something to write is kept until it is
    /// written, or [`BackingDevInfo::unregister_and_wait`] lets it go.
    pub fn new(name: &str, ops: impl Into<WritebackOpsRef>) -> Self {
        let bdi = BackingDevInfo::register(name);
        let cache = TcbArc::new(PageCache::new());
        cache.attach_bdi(&bdi);
        let wb = WbInode::new(&bdi, cache, 0, 0, ops);
        Self { bdi, wb }
    }

    /// Some inode waits to be written.
    pub fn mark_dirty(&self) {
        self.wb.mark_dirty(I_DIRTY_SYNC);
    }

    /// For `FsInstance::bdi`.
    pub fn bdi(&self) -> TcbArc<BackingDevInfo> {
        self.bdi.clone()
    }
}

impl Drop for LateInodes {
    fn drop(&mut self) {
        self.bdi.unregister();
    }
}

// ── mm/filemap.c: writing and waiting on one mapping ────────────────────

/// `filemap_fdatawrite_wbc`: start writeback of the mapping as `wbc` says.
pub async fn filemap_fdatawrite_wbc(
    inode: &TcbArc<WbInode>,
    wbc: &mut WritebackControl,
) -> Result<(), FsError> {
    if !inode.mapping_tagged_dirty() {
        return Ok(());
    }
    let Some(ops) = inode.ops.upgrade() else {
        return Ok(());
    };
    do_writepages(inode, &ops, wbc).await
}

/// `filemap_fdatawrite_range`: start integrity writeback of bytes
/// `start..=end`. Does not wait for the I/O.
pub async fn filemap_fdatawrite_range(
    inode: &TcbArc<WbInode>,
    start: u64,
    end: u64,
) -> Result<(), FsError> {
    filemap_fdatawrite_wbc(inode, &mut WritebackControl::sync_range(start, end)).await
}

/// `filemap_flush` over a range: start writeback of bytes `start..=end`
/// without blocking on busy folios (`WB_SYNC_NONE`).
pub async fn filemap_flush_range(
    inode: &TcbArc<WbInode>,
    start: u64,
    end: u64,
) -> Result<(), FsError> {
    filemap_fdatawrite_wbc(inode, &mut WritebackControl::flush_range(start, end)).await
}

/// `filemap_fdatawait_range`: wait for writeback of bytes `start..=end` and
/// report a recorded write error.
pub async fn filemap_fdatawait_range(
    inode: &TcbArc<WbInode>,
    start: u64,
    end: u64,
) -> Result<(), FsError> {
    let page = PAGE_SIZE as u64;
    inode
        .cache
        .wait_writeback_range(
            inode.fs_id,
            inode.ino,
            start / page,
            (end / page).saturating_add(1),
        )
        .await;
    inode.check_errors()
}

/// `filemap_write_and_wait_range`: write bytes `start..=end` of the mapping
/// and wait for them — the data half of `fsync`.
pub async fn filemap_write_and_wait_range(
    inode: &TcbArc<WbInode>,
    start: u64,
    end: u64,
) -> Result<(), FsError> {
    if end < start {
        return Ok(());
    }
    let page = PAGE_SIZE as u64;
    let mut result = filemap_fdatawrite_range(inode, start, end).await;
    // Even after an error the pages may be partly written (out of space),
    // so wait for them. A device error is the exception: it may mean the
    // I/O will never complete.
    if !matches!(result, Err(FsError::Io(_))) {
        inode
            .cache
            .wait_writeback_range(
                inode.fs_id,
                inode.ino,
                start / page,
                (end / page).saturating_add(1),
            )
            .await;
    }
    let recorded = inode.check_errors();
    if result.is_ok() {
        result = recorded;
    }
    result
}

/// `sync_file_range(2)` flag: wait for writeback of the range first.
pub const SYNC_FILE_RANGE_WAIT_BEFORE: u32 = 1;
/// `sync_file_range(2)` flag: start writeback of the range's dirty pages.
pub const SYNC_FILE_RANGE_WRITE: u32 = 2;
/// `sync_file_range(2)` flag: wait for writeback of the range afterwards.
pub const SYNC_FILE_RANGE_WAIT_AFTER: u32 = 4;

/// `fs/sync.c::sync_file_range` for one mapping, over bytes `start..=end`.
/// Writes with [`WbSyncMode::All`] when asked both to write and to wait
/// afterwards (`SYNC_FILE_RANGE_WRITE_AND_WAIT`), else without blocking on
/// busy folios. Writes no metadata.
pub async fn sync_file_range(
    inode: &TcbArc<WbInode>,
    start: u64,
    end: u64,
    flags: u32,
) -> Result<(), FsError> {
    // The syscall handler rejects unknown flags with EINVAL too; the
    // library fn must not silently mask them for its other callers.
    if flags & !(SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER)
        != 0
    {
        return Err(FsError::InvalidData);
    }
    if end < start {
        return Ok(());
    }
    if flags & SYNC_FILE_RANGE_WAIT_BEFORE != 0 {
        filemap_fdatawait_range(inode, start, end).await?;
    }
    if flags & SYNC_FILE_RANGE_WRITE != 0 {
        let write_and_wait =
            SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
        if flags & write_and_wait == write_and_wait {
            filemap_fdatawrite_range(inode, start, end).await?;
        } else {
            filemap_flush_range(inode, start, end).await?;
        }
    }
    if flags & SYNC_FILE_RANGE_WAIT_AFTER != 0 {
        filemap_fdatawait_range(inode, start, end).await?;
    }
    Ok(())
}

// ── Folio accounting (mm/page-writeback.c) ──────────────────────────────

/// The pages of a folio, and the node that they lie on.
#[derive(Copy, Clone, Debug)]
pub(crate) struct FolioPlace {
    pub(crate) node: usize,
    pub(crate) first: narf_memory::PhysAddr,
    pub(crate) pages: usize,
}

impl FolioPlace {
    /// `mod_zone_page_state(.., NR_ZONE_WRITE_PENDING, ..)`: the folio is dirty or being
    /// written, once for each, or with -1 no more.
    fn count_pending(&self, change: i64) {
        narf_memory::vmstat::count_write_pending(self.first, change * self.pages as i64);
    }

    /// `lruvec_stat_mod_folio`: the folio is in `file_use`, or with -1 no more. It counts
    /// on its node, and in the memory cgroup that it is charged to.
    fn count_use(&self, file_use: FileUse, change: i64) {
        let pages = change * self.pages as i64;
        let item = match file_use {
            FileUse::Mapped => NodeStat::FileMapped,
            FileUse::Dirty => NodeStat::FileDirty,
            FileUse::Writeback => NodeStat::Writeback,
            // No page of a file is in the swap cache, which counts for itself, or is shmem.
            FileUse::SwapCached | FileUse::SwapCacheOnly | FileUse::ShmemStays => return,
        };
        node_stat_mod(self.node, item, pages);
        narf_memory::memcg::count_file_use(self.first, file_use, pages);
    }
}

/// `folio_account_dirtied`: a folio of a device's mapping became dirty.
pub(crate) fn account_dirtied(wb: &BackingDevInfo, folio: FolioPlace) {
    let nr = folio.pages as i64;
    folio.count_pending(1);
    folio.count_use(FileUse::Dirty, 1);
    node_stat_mod(folio.node, NodeStat::Dirtied, nr);
    wb.stat_mod(WbStat::Reclaimable, nr);
    wb.stat_mod(WbStat::Dirtied, nr);
    dirty_throttle::task_account_dirtied(nr);
}

/// `folio_account_cleaned`: a dirty folio was dropped without being written
/// (truncation).
pub(crate) fn account_cleaned(wb: &BackingDevInfo, folio: FolioPlace) {
    let nr = folio.pages as i64;
    folio.count_pending(-1);
    folio.count_use(FileUse::Dirty, -1);
    wb.stat_mod(WbStat::Reclaimable, -nr);
}

/// `folio_clear_dirty_for_io`: a dirty folio is about to be written.
pub(crate) fn account_clear_dirty_for_io(wb: &BackingDevInfo, folio: FolioPlace) {
    account_cleaned(wb, folio);
}

/// `__folio_start_writeback`.
pub(crate) fn account_start_writeback(wb: &BackingDevInfo, folio: FolioPlace) {
    let nr = folio.pages as i64;
    folio.count_pending(1);
    folio.count_use(FileUse::Writeback, 1);
    wb.stat_mod(WbStat::Writeback, nr);
}

/// `__folio_end_writeback`.
pub(crate) fn account_end_writeback(wb: &BackingDevInfo, folio: FolioPlace) {
    let nr = folio.pages as i64;
    folio.count_pending(-1);
    folio.count_use(FileUse::Writeback, -1);
    node_stat_mod(folio.node, NodeStat::Written, nr);
    wb.stat_mod(WbStat::Writeback, -nr);
    wb.stat_mod(WbStat::Written, nr);
    dirty_throttle::wb_writeout_add(wb, nr);
}

/// `folio_redirty_for_writepage`: the folio was dirtied again by writeback itself, not by
/// a writer, so its pages do not count as newly dirtied.
pub(crate) fn account_redirtied(wb: &BackingDevInfo, folio: FolioPlace) {
    let nr = folio.pages as i64;
    node_stat_mod(folio.node, NodeStat::Dirtied, -nr);
    wb.stat_mod(WbStat::Dirtied, -nr);
    dirty_throttle::task_account_dirtied(-nr);
}
