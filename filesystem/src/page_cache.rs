// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Unified folio cache — the NARF analogue of Linux `mm/filemap.c`.
//!
//! Spec: `filesystem/specification/spec.md` §3 "Page cache". One tree of
//! folio heads keyed by `(fs_instance, inode, page_offset)`.
//!
//! # The fill protocol lives here, not in filesystems
//!
//! Linux never lets a filesystem publish a page-cache folio by itself:
//! `filemap_read_folio` / `filemap_create_folio` add a *locked, !uptodate*
//! folio to the mapping before the read is issued, concurrent readers find it
//! and sleep on the folio lock, and truncation/invalidation of that index
//! removes the folio so the filler's result never becomes visible. NARF
//! encodes the same protocol in [`PageCache::get_or_fill`]:
//!
//!  1. **lookup** — a resident folio is returned immediately (a hit never
//!     queues behind an unrelated miss);
//!  2. **miss coalescing** — the first miss installs a *fill ticket*
//!     ([`SlotState::Filling`]) for exactly the folio's page range under the
//!     cache lock; later misses on any page of that range park on the ticket
//!     instead of issuing their own device read;
//!  3. **fill** — the caller's async `fill` runs with no cache lock held;
//!  4. **publish** — the folio replaces the ticket only if the ticket is
//!     still the one it installed.
//!
//! Invalidation is **per key**: [`PageCache::invalidate_range`] removes the
//! fill tickets that overlap its range together with the resident folios, so
//! a fill refuses to publish exactly when *its own* pages were written while
//! it read them. A write to any other page leaves the fill alone. Because the
//! ticket is installed before the fill starts its device read, and an
//! invalidation runs after the device write completes, either the fill's read
//! starts after the write (and sees it) or the ticket is gone (and the stale
//! bytes are never cached) — the same argument as Linux's locked-folio /
//! `invalidate_inode_pages2` interplay, with no volume-global generation.
//!
//! # Lock order and reclaim (load-bearing)
//!
//! * `Inner` is an [`IrqSafeSpinLock`]. It is **never held across an
//!   `.await`** (the fill runs unlocked) and **never held while calling a
//!   waker** (waiters are collected under the lock and woken after it drops).
//! * Allocation while `Inner` is held (arena map / deque / waiter-vec
//!   growth) is sound only because `GlobalAlloc` runs no shrinker under a
//!   spinlock: `narf_memory::reclaim::GLOBAL_ALLOC_SHRINKS_UNDER_SPINLOCK` is
//!   `false`, pinned by memory's `smoke_heap_reclaims_nothing_under_a_spinlock`,
//!   and asserted at compile time below. Should that ever change, the
//!   shrinker would re-enter this lock on the same CPU. An allocation that is
//!   made without it may run the shrinker, so none is made while the cache is
//!   in a state that eviction must not see.
//! * As a second, structural guard the shrinker entry points
//!   ([`PageCache::shrink`], [`PageCache::reclaimable`]) only `try_lock` the
//!   cache: a contended (or, hypothetically, re-entered) cache is skipped
//!   rather than deadlocked — the same policy as Linux's `trylock_super` in
//!   `super_cache_scan`.
//! * Folio frames are allocated *outside* the lock (`CacheFolio::alloc_*`),
//!   by the filler, after it owns the ticket.
//! * Eviction unlinks the slot under `Inner` but **drops it outside**:
//!   an evicted folio is solely cache-owned, so dropping it returns its
//!   frames to the buddy (zone locks, slab frees) — work that must not
//!   nest under `Inner` or the registry. Every eviction path
//!   (ceiling/watermark enforcement, `shrink`, `shrink_memcg`) therefore
//!   evicts one folio per lock hold and drops it after unlocking.
//! * Registry order is `PAGE_CACHE_REGISTRY` → `Inner`, but the shrinker
//!   never actually nests them: it snapshots one cache `Arc` at a time
//!   under the registry, releases it, and only then shrinks (or counts)
//!   that cache, so eviction drops and the snapshot's own last-`Arc`
//!   drop both happen with no registry lock held.
//! * `MAPPED_FILE_FOLIOS` never nests with either registry or `Inner`.
//!   A demand-fault answer registers the physical-page identity and acquires
//!   one alias count before returning it to memory; failed publication and
//!   the eventual unmap both use the memory shared-frame release hook. One
//!   strong folio hold spans all aliases, making mapped folios ineligible for
//!   reclaim without putting filesystem types in the memory TCB.
//!
//! # Reclaim
//!
//! Two pressures shrink the cache, both evicting only CLEAN, resident folios
//! via a CLOCK (second-chance approximate-LRU): a hard resident-page ceiling
//! ([`PageCache::with_capacity`]) and a free-memory watermark
//! ([`set_low_watermark_pages`]). Dirty folios still owe a writeback, folios
//! under writeback are being read by the device, and fill tickets own no
//! frame; none of them is ever evicted.
//!
//! # Dirty and writeback state
//!
//! A resident folio carries Linux's `PG_dirty` and `PG_writeback`, and the
//! index keeps the matching tag sets (`PAGECACHE_TAG_DIRTY`,
//! `PAGECACHE_TAG_TOWRITE`, `PAGECACHE_TAG_WRITEBACK`), so a writeback pass
//! finds the next dirty folio of an inode in O(log n) however many clean
//! folios surround it. A cache attached to a [`BackingDevInfo`]
//! ([`PageCache::attach_bdi`]) accounts every transition in the global
//! (`NR_FILE_DIRTY`, `NR_WRITEBACK`, ...) and per-device (`WB_*`) counters
//! the dirty throttle reads; see [`crate::writeback`].
//!
//! A folio handed to a user mapping ([`FileMapping::mmap_frame`]) is dirtied
//! by stores the kernel does not see, so it is tracked the way Linux tracks a
//! shared file folio. Its PTEs carry the write bit only while the folio is
//! dirty ([`mapped_folio_write_enabled`]); the first store to a clean one
//! faults and dirties it ([`mapped_folio_write_fault`], Linux
//! `page_mkwrite`); and writeback, having cleared the dirty flag, has every
//! mapping's PTE re-installed read-only before it reads the bytes
//! ([`install_mkclean_hook`], Linux `folio_mkclean`). The order is what makes
//! this safe without a folio lock: a PTE installed after the flag is cleared
//! is read-only, a store before the write-protect is in the bytes writeback
//! reads, and a store after it faults and dirties the folio again.

use alloc::vec::Vec;
use core::future::Future;
use core::ops::Bound;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::{TcbChunks, TcbMap, TcbSet};

use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

use crate::writeback::{
    self, BackingDevInfo, FolioPlace, NodeStat, WbInode, WbSyncMode, WritebackControl,
    I_DIRTY_PAGES,
};
use crate::FsError;
use narf_memory::memcg::{self, FileReclaimed};
use narf_memory::reclaim::ReclaimCtx;
use narf_memory::vmstat::ReclaimTally;
use narf_memory::workingset;

// Allocation under `Inner` (see the module docs) is only deadlock-free while
// the global allocator runs no shrinker under a spinlock. This is a cross-crate
// invariant: the memory crate owns the behaviour and its test; this crate
// owns the lock that would deadlock.
const _: () = assert!(
    !narf_memory::reclaim::GLOBAL_ALLOC_SHRINKS_UNDER_SPINLOCK,
    "page_cache allocates under its IrqSafeSpinLock; a GlobalAlloc that runs \
     shrinkers there would re-enter PageCache::inner from the shrinker"
);

/// Page size in bytes. 4 KiB is the architectural minimum on both
/// x86_64 and aarch64; huge-page support is a later refinement.
pub const PAGE_SIZE: usize = 4096;

/// Default resident-page ceiling: 32 Ki pages = 128 MiB of cached
/// file data per cache. A hard backstop — watermark reclaim (below)
/// keeps the working set well under this on a healthy system; this
/// only bounds pathological growth if the watermark source is unset.
pub const DEFAULT_MAX_RESIDENT_PAGES: usize = 32 * 1024;

/// Pages reclaimed per insert while under the free-memory watermark.
/// Bounded so a single insert never stalls scanning the whole cache;
/// sustained pressure drains it over successive inserts.
const RECLAIM_BATCH_PAGES: usize = 256;

/// Floor the watermark reclaim will not shrink below, so transient
/// pressure can't empty the cache and destroy the coalescing that
/// makes parallel dynamic-linker reads cheap.
const RECLAIM_FLOOR_PAGES: usize = 256;

/// Process-global default hard-ceiling backstop, in pages, used by
/// caches built with [`PageCache::new`]. Boot sizes this from total
/// RAM (a large fraction) so the cache can grow to use available
/// memory — the free-memory watermark, not this ceiling, is the
/// primary limiter (Linux-shaped). A fixed 128 MiB start keeps a
/// bound before boot wires the RAM-proportional value.
static DEFAULT_CAP_PAGES: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_RESIDENT_PAGES);

/// Set the process-global default hard ceiling (pages) that
/// [`PageCache::new`]-built caches use as their backstop. Boot sizes
/// this from total RAM; a value of 0 makes those caches rely solely
/// on the watermark (no hard ceiling).
pub fn set_default_capacity_pages(pages: usize) {
    DEFAULT_CAP_PAGES.store(pages, Ordering::Relaxed);
}

/// The current process-global default hard ceiling, in pages.
pub fn default_capacity_pages() -> usize {
    DEFAULT_CAP_PAGES.load(Ordering::Relaxed)
}

/// Free-frame low watermark, in pages. When the frame allocator
/// reports fewer free pages than this, inserts reclaim clean pages.
/// 0 disables watermark reclaim (only the hard ceiling applies) — the
/// default until boot wires it via [`set_low_watermark_pages`].
static LOW_WATERMARK_PAGES: AtomicUsize = AtomicUsize::new(0);

/// Set the free-memory low watermark (in pages) that triggers page
/// reclaim. Boot sizes this from total RAM (a small percentage);
/// 0 disables watermark reclaim.
pub fn set_low_watermark_pages(pages: usize) {
    LOW_WATERMARK_PAGES.store(pages, Ordering::Relaxed);
}

/// The current free-memory low watermark, in pages.
pub fn low_watermark_pages() -> usize {
    LOW_WATERMARK_PAGES.load(Ordering::Relaxed)
}

/// Test-injectable free-page source. Production leaves this null and
/// the cache reads the real frame allocator; tests install a closure
/// so they can simulate memory pressure deterministically.
static FREE_PAGES_HOOK: IrqSafeSpinLock<Option<fn() -> usize>> = IrqSafeSpinLock::new(None);

/// Override the free-page source (tests only). `None` restores the
/// real frame-allocator reading.
pub fn set_free_pages_hook(hook: Option<fn() -> usize>) {
    *FREE_PAGES_HOOK.lock() = hook;
}

/// Free frames available, per the injected hook or the real frame
/// allocator. `None` means "unknown" (no reclaim decision is made).
fn free_pages_available() -> Option<usize> {
    let f = *FREE_PAGES_HOOK.lock();
    if let Some(f) = f {
        return Some(f());
    }
    Some(narf_memory::frame_stats().free)
}

// ── Central-reclaim integration (one shrinker for all page caches) ──
//
// Every live page cache registers itself here (a `Weak` so a dropped
// filesystem's cache falls out). A single `page-cache` shrinker is
// registered with `narf_memory::reclaim` the first time any cache
// appears; its count/scan iterate this registry. The scan/count paths
// are allocation-free (snapshot one cache `Arc` at a time, no `Vec`) so
// they are safe to drive from the memory-reclaim path. The registry
// lock is never held across a cache's shrink/count: eviction drops
// return frames to the buddy, and the snapshot `Arc` may be a cache's
// last, so both drops happen after the registry is released. The
// cache-inner side is only ever `try_lock`ed from here.

/// Live page caches, one per mount. Fixed storage, never a heap
/// buffer: registration runs at mount (syscall, or a filesystem
/// module's domain) and the shrinker walks the registry from the
/// reclaim path in whatever domain allocation failed in, so a
/// buffer grown by the mounter would sit in its keyed slab for
/// reclaim to fault on (the shared-allocation sweep). Past the
/// cap a cache is simply not shrinker-registered; its pages are
/// still evicted by its own pressure paths.
pub const MAX_PAGE_CACHES: usize = 128;
static PAGE_CACHE_REGISTRY: IrqSafeSpinLock<[Option<TcbWeak<PageCache>>; MAX_PAGE_CACHES]> =
    IrqSafeSpinLock::new([const { None }; MAX_PAGE_CACHES]);
static SHRINKER_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Physical pages which have been offered by [`FileFolio::mmap_frame`]. A
/// weak identity recognizes the address at the cross-layer retain/release
/// hooks; the first offered alias takes the strong `hold`, and the last PTE
/// release drops it.
struct MappedFileFolio {
    folio: TcbWeak<CacheFolio>,
    hold: Option<TcbArc<CacheFolio>>,
    aliases: usize,
    /// Set when the page was offered through [`FileMapping::mmap_frame`] of
    /// a mapping with writeback: stores to it are tracked.
    owner: Option<MappedOwner>,
}

/// Whose page a mapped folio is, for dirty tracking.
struct MappedOwner {
    mapping: FileMapping,
    /// The file page.
    page: u64,
    /// The file's [`crate::FileOps::mmap_backing_identity`]: what the
    /// reverse map of user mappings is keyed by.
    anchor: usize,
}

/// Arena-backed (#5565): fault/unmap/reclaim touch this from
/// whichever domain is current, so its buffer must never key
/// itself to the domain that offered a folio. The `Arc`/`Weak`
/// folio payloads are the escaping-Arc remainder (public
/// `TcbArc<CacheFolio>` surface); their frames are buddy pages,
/// not slab.
static MAPPED_FILE_FOLIOS: IrqSafeSpinLock<TcbMap<u64, MappedFileFolio>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// Retain a page-cache folio for one shared PTE alias. Returns false when
/// `phys` does not identify a page offered by [`FileFolio::mmap_frame`].
pub fn retain_mapped_folio(phys: u64) -> bool {
    let mut mapped = MAPPED_FILE_FOLIOS.lock();
    let Some(entry) = mapped.get_mut(&phys) else {
        return false;
    };
    let Some(folio) = entry.folio.upgrade() else {
        mapped.remove(&phys);
        return false;
    };
    entry.aliases = entry
        .aliases
        .checked_add(1)
        .expect("mapped file-folio alias count overflowed");
    if entry.hold.is_none() {
        folio.count_mapped(1);
        entry.hold = Some(folio);
    }
    true
}

/// Release one shared PTE alias acquired by [`retain_mapped_folio`].
pub fn release_mapped_folio(phys: u64) -> bool {
    let retired = {
        let mut mapped = MAPPED_FILE_FOLIOS.lock();
        let Some(entry) = mapped.get_mut(&phys) else {
            return false;
        };
        assert!(entry.aliases != 0, "mapped file-folio alias underflow");
        entry.aliases -= 1;
        (entry.aliases == 0).then(|| {
            mapped
                .remove(&phys)
                .expect("mapped file-folio entry disappeared")
        })
    };
    if let Some(folio) = retired.as_ref().and_then(|entry| entry.hold.as_ref()) {
        folio.count_mapped(-1);
    }
    // A last Arc may return buddy frames; never do that under this registry.
    drop(retired);
    true
}

/// Register `cache` with the central memory reclaimer so its clean pages
/// can be shed under pressure. Call once per cache after it is wrapped in
/// its owning `Arc` (e.g. at filesystem mount). Registration allocates
/// (registry push) but happens off the reclaim path.
pub fn register_for_reclaim(cache: &TcbArc<PageCache>) {
    {
        let mut g = PAGE_CACHE_REGISTRY.lock();
        for slot in g.iter_mut() {
            if slot.as_ref().is_some_and(|w| w.strong_count() == 0) {
                *slot = None;
            }
        }
        if let Some(slot) = g.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(TcbArc::downgrade(cache));
        }
    }
    if !SHRINKER_REGISTERED.swap(true, Ordering::AcqRel) {
        workingset::init();
        narf_memory::reclaim::register_shrinker(narf_memory::reclaim::Shrinker {
            name: "page-cache",
            holds: narf_memory::reclaim::Holds::File,
            count: page_cache_shrinker_count,
            scan: page_cache_shrinker_scan,
        });
        narf_memory::memcg::register_file_reclaimer(page_cache_reclaim_memcg);
    }
}

/// Snapshot the cache registered at `index`: outer `None` past the end
/// of the registry, inner `None` for an empty or dead slot. The registry
/// lock is released before the caller touches the cache, so a shrink's
/// eviction drops — and dropping this snapshot itself, which may be the
/// cache's last `Arc` — never nest under the registry. One cache at a
/// time also keeps interrupts from being held off for all of them; a
/// cache that registers or goes away mid-walk may be missed or seen
/// twice, which reclaim tolerates.
fn page_cache_at(index: usize) -> Option<Option<TcbArc<PageCache>>> {
    PAGE_CACHE_REGISTRY
        .lock()
        .get(index)
        .map(|slot| slot.as_ref().and_then(TcbWeak::upgrade))
}

/// The page cache's part of memory-cgroup reclaim: shed clean pages charged to the
/// cgroup of `ctx` and below (0: any). Allocation-free, and does not wait.
fn page_cache_reclaim_memcg(ctx: &ReclaimCtx, priority: u32) -> FileReclaimed {
    page_cache_reclaim(ctx, ctx.target_pages, priority)
}

/// [`page_cache_reclaim_memcg`] for up to `nr` pages, if `ctx` has a node those that
/// lie there.
fn page_cache_reclaim(ctx: &ReclaimCtx, nr: usize, priority: u32) -> FileReclaimed {
    let mut total = FileReclaimed::default();
    let mut index = 0;
    while total.freed < nr {
        let Some(cache) = page_cache_at(index) else {
            break;
        };
        index += 1;
        if let Some(cache) = cache {
            let from_cache = cache.shrink_memcg_for(ctx, nr - total.freed, priority);
            total.freed += from_cache.freed;
            total.dirty |= from_cache.dirty;
        }
    }
    total
}

/// Shrinker `count`: the clean, evictable pages of all live caches; with a node in
/// `ctx`, those that lie there. Allocation-free.
fn page_cache_shrinker_count(ctx: &ReclaimCtx) -> usize {
    let last_try = narf_memory::reclaim::ReclaimFlags::LAST_TRY;
    if ctx.node.is_some() || ctx.flags.contains(last_try) {
        // From the counters: no other node's pages are looked at, and a cache whose
        // lock is taken just now does not read as empty, or a process would be
        // killed although there is cache left. Mapped pages are counted by who
        // unmaps them.
        return clean_pages(ctx.node).saturating_sub(mapped_pages(ctx.node));
    }
    let mut n = 0usize;
    let mut index = 0;
    while let Some(cache) = page_cache_at(index) {
        index += 1;
        if let Some(cache) = cache {
            n = n.saturating_add(cache.reclaimable());
        }
    }
    n
}

/// How many pages of the caches are neither dirty nor being written: on `node`, or
/// on all of them. From the counters.
pub fn clean_pages(node: Option<usize>) -> usize {
    let pages = |item| writeback::node_page_state_on(node, item);
    let busy = pages(NodeStat::FileDirty) + pages(NodeStat::Writeback);
    pages(NodeStat::FilePages).saturating_sub(busy) as usize
}

/// Shrinker `scan`: shed up to `nr` clean pages across live caches, from the node
/// in `ctx` if it names one. Allocation-free (upgrades a `Weak` — no heap — and
/// evicts one folio per cache-lock hold, dropping it outside both locks). The last
/// try before the OOM killer runs goes through all of every cache, and takes
/// pages used lately too.
fn page_cache_shrinker_scan(ctx: &ReclaimCtx, nr: usize) -> usize {
    if ctx
        .flags
        .contains(narf_memory::reclaim::ReclaimFlags::LAST_TRY)
    {
        return page_cache_reclaim(ctx, nr, 0).freed;
    }
    let mut freed = 0usize;
    let mut index = 0;
    while freed < nr {
        let Some(cache) = page_cache_at(index) else {
            break;
        };
        index += 1;
        if let Some(cache) = cache {
            freed = freed.saturating_add(cache.shrink_for(ctx, nr - freed));
        }
    }
    freed
}

/// Cache key: filesystem + inode + page offset (in pages, not
/// bytes). Inode 0 is the filesystem's block-device mapping (Linux's
/// `bdev` inode): metadata keyed by device page.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PageKey {
    pub fs_id: u32,
    pub inode: u64,
    pub page_off: u64,
}

/// No folio could be had for a page that a write needs. Wait until there may be
/// memory for one where the task's memory policy and its memory cgroup allow it, as
/// `filemap_alloc_folio` with `GFP_KERNEL` does. Call it without a spinlock.
/// `false`: give up with [`FsError::OutOfMemory`].
pub fn wait_for_folio(waits: &mut narf_memory::reclaim::PageWaits) -> bool {
    waits.again(CacheFolio::try_alloc_order_zeroed(0).map(drop))
}

/// Whether a kernel thread runs, and not the system call or fault of a program.
fn kernel_thread_runs() -> bool {
    narf_scheduler::stackful::current_user_context().is_null()
}

/// A physically contiguous cache folio containing `2^order` pages.
///
/// The bytes live in buddy frames reached through the kernel direct map,
/// never in the slab heap. Dropping the last reference therefore returns the
/// complete run directly to the buddy allocator. Order zero is the normal
/// base-page case.
///
/// Mutable access (`DerefMut`) exists only while the folio is exclusively
/// owned — i.e. inside a fill, before publication. A published folio is
/// shared through an `Arc` and is read-only through this type.
pub struct CacheFolio {
    frame: narf_memory::PhysFrame,
    order: u8,
    /// Linux `folio_nid`.
    node: u8,
}

impl CacheFolio {
    /// Allocate one zeroed base-page folio, or `None` under memory pressure.
    pub fn alloc_zeroed() -> Option<Self> {
        Self::alloc_order_zeroed(0)
    }

    /// Allocate a zeroed folio containing `2^order` physically contiguous
    /// pages. Higher-order failure is recoverable: callers may retry with a
    /// smaller order or use an uncached bounded buffer.
    pub fn alloc_order_zeroed(order: u8) -> Option<Self> {
        Self::try_alloc_order_zeroed(order).ok()
    }

    /// [`Self::alloc_order_zeroed`], with the reason for a refusal.
    fn try_alloc_order_zeroed(order: u8) -> Result<Self, narf_memory::FrameAllocError> {
        let len = 1usize
            .checked_shl(u32::from(order))
            .and_then(|pages| PAGE_SIZE.checked_mul(pages))
            .ok_or(narf_memory::FrameAllocError::NotSupported)?;
        // A kernel thread reads what it needs to write dirty pages out, and that
        // must not wait for memory: it is what the wait is for.
        let ctx = if order == 0 && kernel_thread_runs() {
            narf_memory::frame::AllocContext::Kernel
        } else {
            narf_memory::frame::AllocContext::KernelAboveMin
        };
        narf_memory::reclaim::make_room_first(narf_memory::reclaim::RoomFor::Cache { order });
        // Page cache is user memory: it is charged to the memory cgroup of the
        // task bringing it in; its final free uncharges that cgroup.
        let frame = narf_memory::alloc_cache_pages(order, ctx)?;
        // SAFETY: the freshly-allocated contiguous run is exclusively owned
        // here and all `len` bytes are reachable through the direct map.
        unsafe {
            core::ptr::write_bytes(frame.start_address().kernel_mut_ptr::<u8>(), 0, len);
        }
        let node = narf_memory::frame::node_for_phys(frame.start_address().raw()) as u8;
        Ok(Self { frame, order, node })
    }

    /// Test-only: pass it off as a folio of `node`.
    #[cfg(feature = "kernel-test")]
    #[doc(hidden)]
    pub(crate) fn __on_node(mut self, node: u8) -> Self {
        self.node = node;
        self
    }

    /// The NUMA node its pages lie on (Linux `folio_nid`).
    pub const fn node(&self) -> usize {
        self.node as usize
    }

    /// Where its pages count.
    fn place(&self) -> FolioPlace {
        FolioPlace {
            node: self.node(),
            first: self.frame.start_address(),
            pages: self.page_count(),
        }
    }

    /// `pages` pages more of it are mapped, or fewer if negative (`NR_FILE_MAPPED`).
    fn count_mapped(&self, pages: i64) {
        writeback::node_stat_mod(self.node(), NodeStat::FileMapped, pages);
        let first = self.frame.start_address();
        memcg::count_file_use(first, memcg::FileUse::Mapped, pages);
    }

    pub const fn order(&self) -> u8 {
        self.order
    }

    pub fn page_count(&self) -> usize {
        1usize << self.order
    }

    pub fn len(&self) -> usize {
        PAGE_SIZE * self.page_count()
    }

    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Turn an exclusively owned (never published) folio into a retained
    /// byte view. Used for private one-off reads that must not enter the
    /// cache, e.g. journal-replay overrides.
    pub fn into_private_slice(self, offset: usize, len: usize) -> Option<FolioSlice> {
        let end = offset.checked_add(len)?;
        if end > self.len() {
            return None;
        }
        Some(FolioSlice {
            data: TcbArc::new(self),
            offset,
            len,
        })
    }
}

impl core::ops::Deref for CacheFolio {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        // SAFETY: the contiguous frame run is owned for this folio's lifetime
        // and is mapped contiguously in the kernel direct map.
        unsafe {
            core::slice::from_raw_parts(self.frame.start_address().kernel_ptr::<u8>(), self.len())
        }
    }
}

impl core::ops::DerefMut for CacheFolio {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: as `Deref`; `&mut self` proves exclusive access before the
        // folio is shared through `Arc`.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.frame.start_address().kernel_mut_ptr::<u8>(),
                self.len(),
            )
        }
    }
}

impl Drop for CacheFolio {
    fn drop(&mut self) {
        // A mapping hold makes final drop impossible while aliases remain.
        // Remove weak registrations left by a fault whose PTE publication
        // failed, so repeated failed faults cannot grow the registry forever.
        let base = self.frame.start_address().raw();
        for page in 0..self.page_count() {
            let phys = base + (page * PAGE_SIZE) as u64;
            let stale = {
                let mut mapped = MAPPED_FILE_FOLIOS.lock();
                if mapped.get(&phys).is_some_and(|entry| entry.aliases == 0) {
                    mapped.remove(&phys)
                } else {
                    None
                }
            };
            // An entry names its mapping, whose cache may go with it: not
            // under the registry lock.
            drop(stale);
        }
        if self.order == 0 {
            narf_memory::free_frame(self.frame);
        } else {
            narf_memory::free_pages(self.frame, self.order);
        }
    }
}

impl core::fmt::Debug for CacheFolio {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CacheFolio")
            .field("frame", &self.frame.number())
            .field("order", &self.order)
            .finish()
    }
}

/// A retained lookup result for the folio containing a requested page.
/// `page_index` is relative to the folio head and makes lookup of tail pages
/// unambiguous without splitting or copying the folio.
#[derive(Clone, Debug)]
pub struct FolioRef {
    base: PageKey,
    data: TcbArc<CacheFolio>,
    page_index: usize,
}

impl FolioRef {
    pub const fn base_key(&self) -> PageKey {
        self.base
    }

    pub const fn page_index(&self) -> usize {
        self.page_index
    }

    pub fn order(&self) -> u8 {
        self.data.order()
    }

    pub fn folio_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Bytes of the base page selected by the lookup key.
    pub fn page_bytes(&self) -> &[u8] {
        let start = self.page_index * PAGE_SIZE;
        &self.data[start..start + PAGE_SIZE]
    }

    /// Retain a bounded byte range within the selected base page.
    pub fn page_slice(&self, offset: usize, len: usize) -> Option<FolioSlice> {
        let end = offset.checked_add(len)?;
        if end > PAGE_SIZE {
            return None;
        }
        Some(FolioSlice {
            data: self.data.clone(),
            offset: self.page_index * PAGE_SIZE + offset,
            len,
        })
    }
}

/// An owned, zero-copy byte view into a retained cache folio.
#[derive(Clone, Debug)]
pub struct FolioSlice {
    data: TcbArc<CacheFolio>,
    offset: usize,
    len: usize,
}

impl FolioSlice {
    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.offset..self.offset + self.len]
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl core::ops::Deref for FolioSlice {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

/// What occupies one folio-head key.
#[derive(Debug)]
enum SlotState {
    /// Uptodate folio.
    Resident {
        folio: TcbArc<CacheFolio>,
        /// `PG_dirty`: the folio owes a writeback.
        dirty: bool,
        /// `PG_writeback`: the folio is being written to the device.
        writeback: bool,
        /// The folio was offered to a user mapping: clearing `dirty` for
        /// writeback must write-protect its PTEs. Stays set once set; a
        /// folio no longer mapped costs one registry lookup per writeback.
        mapped: bool,
        /// Tasks waiting for `writeback` to clear.
        wb_waiters: TcbChunks<Waker>,
    },
    /// A fill is reading this folio's `pages` pages. Linux's locked,
    /// !uptodate folio: concurrent misses on any covered page park in
    /// `waiters`; an invalidation of any covered page removes the ticket.
    Filling {
        ticket: u64,
        pages: usize,
        waiters: TcbChunks<Waker>,
    },
}

#[derive(Debug)]
struct Slot {
    state: SlotState,
    /// CLOCK reference bit: set on every cache hit, cleared when the
    /// clock hand sweeps past. An entry survives an eviction pass iff
    /// it was referenced since the last sweep (second chance).
    referenced: bool,
    /// The number of this folio's entry in [`Inner::clock`], or of the one it
    /// gets once it is filled.
    queued: u64,
}

impl Slot {
    fn pages(&self) -> usize {
        match &self.state {
            SlotState::Resident { folio, .. } => folio.page_count(),
            SlotState::Filling { pages, .. } => *pages,
        }
    }

    /// A pass of reclaim, which `tally` counts for, looks at the folio.
    fn met_by(&self, tally: &mut ReclaimTally) {
        if let SlotState::Resident { folio, dirty, .. } = &self.state {
            let (phys, pages) = (folio.frame.start_address(), folio.page_count());
            tally.scanned(phys, pages);
            if *dirty {
                tally.dirty(phys, pages);
            }
        }
    }

    /// The folio, unless it is still being filled.
    fn folio(&self) -> Option<&CacheFolio> {
        match &self.state {
            SlotState::Resident { folio, .. } => Some(folio.as_ref()),
            SlotState::Filling { .. } => None,
        }
    }

    /// The folio, if a user mapping was offered it.
    fn mapped_folio(&self) -> Option<TcbArc<CacheFolio>> {
        match &self.state {
            SlotState::Resident {
                folio,
                mapped: true,
                ..
            } => Some(TcbArc::clone(folio)),
            _ => None,
        }
    }
}

/// The CLOCK rings of the resident keys, one for each NUMA node, as Linux has a
/// `lruvec` for each: reclaim for a node passes over the pages of that node alone.
///
/// An entry is a key and the number that its slot had when it was queued
/// ([`Slot::queued`]). If the slot has another one now, or is gone, so is that
/// folio: the entry is stale and goes when the hand reaches it, or before
/// ([`Inner::drop_stale_entries`]). So a folio has one entry, on its own node.
#[derive(Debug)]
struct Rings {
    /// By node, up to the highest one that had a folio here.
    nodes: TcbVec<Clock>,
    /// The node that an eviction without a node in mind looks at next.
    next: usize,
}

impl Rings {
    const fn new() -> Self {
        Self {
            nodes: TcbVec::new(),
            next: 0,
        }
    }

    fn push(&mut self, node: usize, key: PageKey, queued: u64) {
        if self.nodes.len() <= node {
            self.nodes.resize_with(node + 1, Clock::new);
        }
        self.nodes[node].push_back((key, queued));
    }

    /// The entries of all nodes, stale ones included.
    fn len(&self) -> usize {
        self.nodes.iter().map(Clock::len).sum()
    }

    /// The rings to look at for `node`; `None` for all.
    fn of(&self, node: Option<usize>) -> core::ops::Range<usize> {
        let end = self.nodes.len();
        match node {
            None => 0..end,
            Some(node) => node.min(end)..(node + 1).min(end),
        }
    }
}

/// Folios that left the cache while user mappings may have them, with the first
/// page of each.
type MappedFolios = Vec<(u64, TcbArc<CacheFolio>)>;

/// A CLOCK ring: a queue in a tree, as it has a row for each folio there is.
#[derive(Debug)]
struct Clock {
    /// By the order they went in.
    rows: TcbMap<u64, (PageKey, u64)>,
    next: u64,
}

impl Clock {
    const fn new() -> Self {
        Self {
            rows: TcbMap::new(),
            next: 0,
        }
    }

    fn len(&self) -> usize {
        self.rows.len()
    }

    fn push_back(&mut self, row: (PageKey, u64)) {
        self.rows.insert(self.next, row);
        self.next += 1;
    }

    fn pop_front(&mut self) -> Option<(PageKey, u64)> {
        self.rows.pop_first().map(|(_, row)| row)
    }

    fn retain(&mut self, mut keep: impl FnMut(&(PageKey, u64)) -> bool) {
        self.rows.retain(|_, row| keep(row));
    }
}

/// Arena-backed throughout (#5565): fills, faults, writeback
/// and reclaim all grow/shrink this index from different
/// domains; no buffer here may key to any of them. Folio
/// payloads are buddy frames behind the public
/// `TcbArc<CacheFolio>` (escaping-Arc remainder).
#[derive(Debug)]
struct Inner {
    folios: TcbMap<PageKey, Slot>,
    /// Resident base pages (fill tickets own no frame and are not counted).
    resident_pages: usize,
    /// CLOCK rings of resident keys. Eviction sweeps one from the front,
    /// giving referenced pages a second chance (bit cleared + requeued)
    /// and evicting the first cold, clean page it meets.
    clock: Rings,
    /// Inserts since the last free-memory watermark probe. The probe
    /// reads the frame allocator (a lock + sum), so it is rate-limited
    /// to once per [`WATERMARK_CHECK_INTERVAL`] inserts.
    since_watermark_check: usize,
    /// `PAGECACHE_TAG_DIRTY`: the heads of the dirty folios.
    dirty: TcbSet<PageKey>,
    /// `PAGECACHE_TAG_TOWRITE`: the folios a tagged writeback pass set out
    /// to write.
    towrite: TcbSet<PageKey>,
    /// `PAGECACHE_TAG_WRITEBACK`: the folios under writeback.
    writeback: TcbSet<PageKey>,
    /// The folio of the last hit. The next ones on it are the same use of it, as when a
    /// file is read in small pieces (`filemap_read` marks a folio once then).
    last_hit: Option<PageKey>,
    /// The number of the cache in the table of pages that reclaim took; 0 before the
    /// first one.
    id: u64,
}

/// The last [`Inner::id`] that was given out.
static LAST_ID: AtomicU64 = AtomicU64::new(0);

/// Folios that a walk of a range looks at under one hold of the cache's lock.
const WALK_STEP: usize = 256;

/// The keys of a range, a step at a time. A program decides how many folios
/// its file has: the cache's lock, which keeps interrupts off, is free between
/// two steps, and what a step needs is allocated then.
struct Walk {
    next: PageKey,
    hi: PageKey,
    /// Those of this step, with room for [`WALK_STEP`].
    keys: Vec<PageKey>,
    /// This step is the last.
    done: bool,
}

impl Walk {
    /// The keys from `lo` to before `hi`.
    fn new(lo: PageKey, hi: PageKey) -> Self {
        Self {
            next: lo,
            hi,
            keys: Vec::with_capacity(WALK_STEP),
            done: false,
        }
    }

    /// Take the step's keys from `range`, the keys from `next` to `hi`.
    fn take<'a>(&mut self, range: impl Iterator<Item = &'a PageKey>) {
        self.keys.extend(range.take(WALK_STEP).copied());
        match self.keys.last() {
            Some(last) if self.keys.len() == WALK_STEP => {
                self.next = PageKey {
                    page_off: last.page_off + 1,
                    ..*last
                };
            }
            _ => self.done = true,
        }
    }
}

/// Why a resident folio left the index, for [`Inner::untag`].
struct Untagged {
    was_dirty: bool,
    waiters: TcbChunks<Waker>,
}

impl Inner {
    const fn new() -> Self {
        Self {
            folios: TcbMap::new(),
            resident_pages: 0,
            clock: Rings::new(),
            since_watermark_check: 0,
            dirty: TcbSet::new(),
            towrite: TcbSet::new(),
            writeback: TcbSet::new(),
            last_hit: None,
            id: 0,
        }
    }

    /// The file of `key`, as [`narf_memory::workingset`] knows it.
    fn file_of(&mut self, key: PageKey) -> workingset::File {
        if self.id == 0 {
            self.id = LAST_ID.fetch_add(1, Ordering::Relaxed) + 1;
        }
        workingset::File::new(self.id, key.fs_id, key.inode)
    }

    /// The folio at `base` was found for a user of it (`folio_mark_accessed`).
    fn mark_accessed(&mut self, base: PageKey, folio: &CacheFolio) {
        if self.last_hit != Some(base) {
            self.last_hit = Some(base);
            narf_memory::active::mark_accessed(folio.frame.start_address(), folio.page_count());
        }
    }

    /// `removed` folios just left the index, and their entries are still in the
    /// rings. Drop stale entries once there are more of them than live ones, with
    /// about as much work as the removal took, so that the rings do not outgrow
    /// the index. Each ring gets its share of the work by its length.
    fn drop_stale_entries(&mut self, removed: usize) {
        const SPARE: usize = 64;
        let entries = self.clock.len();
        if entries <= 2 * self.folios.len() + SPARE {
            return;
        }
        let looks = entries.min(2 * removed + SPARE);
        for ring in &mut self.clock.nodes {
            for _ in 0..(ring.len() * looks).div_ceil(entries) {
                let Some((key, queued)) = ring.pop_front() else {
                    break;
                };
                let slot = self.folios.get(&key);
                if slot.is_some_and(|slot| slot.queued == queued) {
                    ring.push_back((key, queued));
                }
            }
        }
    }

    /// The resident slot at `key` left the index: drop its tags. Returns
    /// whether it was dirty (a cancelled writeback) and the tasks waiting
    /// for its writeback, which the caller wakes once the lock is dropped.
    fn untag(&mut self, key: PageKey, state: SlotState) -> (Option<TcbArc<CacheFolio>>, Untagged) {
        match state {
            SlotState::Resident {
                folio,
                dirty,
                writeback,
                wb_waiters,
                ..
            } => {
                if dirty {
                    self.dirty.remove(&key);
                }
                if writeback {
                    self.writeback.remove(&key);
                }
                if !self.towrite.is_empty() {
                    self.towrite.remove(&key);
                }
                (
                    Some(folio),
                    Untagged {
                        was_dirty: dirty,
                        waiters: wb_waiters,
                    },
                )
            }
            SlotState::Filling { waiters, .. } => (
                None,
                Untagged {
                    was_dirty: false,
                    waiters,
                },
            ),
        }
    }
}

/// The first and last possible keys of `(fs_id, inode)`.
fn inode_bounds(fs_id: u32, inode: u64) -> (PageKey, PageKey) {
    (
        PageKey {
            fs_id,
            inode,
            page_off: 0,
        },
        PageKey {
            fs_id,
            inode,
            page_off: u64::MAX,
        },
    )
}

/// What [`PageCache::writeback_get`] found.
pub(crate) enum WritebackGet {
    /// No folio left to write in the range.
    Done,
    /// The next folio is under writeback and the pass must wait for it.
    Busy(PageKey),
    /// The folio at `key` went from dirty to under writeback. `mapped`: a
    /// user mapping was offered it.
    Got {
        key: PageKey,
        folio: TcbArc<CacheFolio>,
        mapped: bool,
    },
}

/// `folio_mkclean`, as far as this crate can do it: have every user mapping
/// of file page `offset` (bytes) of the file `anchor`, backed by frame
/// `phys`, re-installed from [`mapped_folio_write_enabled`]'s current answer.
static MKCLEAN_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the reverse-map walk [`FileMapping::writeback_iter`] uses to
/// write-protect a mapped folio it is about to write (Linux `folio_mkclean`).
/// `hook(anchor, offset, phys)` must re-install, in every address space that
/// maps byte `offset` of the file whose
/// [`crate::FileOps::mmap_backing_identity`] is `anchor`, the PTE that maps
/// frame `phys`, and invalidate the TLB entries for it, before it returns.
/// The layer that owns the user mappings installs it together with the
/// memory crate's write-notify hooks, which it routes to
/// [`mapped_folio_write_enabled`] and [`mapped_folio_write_fault`].
pub fn install_mkclean_hook(hook: fn(anchor: usize, offset: u64, phys: u64)) {
    MKCLEAN_HOOK.store(hook as usize, Ordering::Release);
}

fn mkclean_hook() -> Option<fn(usize, u64, u64)> {
    let raw = MKCLEAN_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    // SAFETY: only `install_mkclean_hook` stores here, a
    // `fn(usize, u64, u64)`.
    Some(unsafe { core::mem::transmute::<usize, fn(usize, u64, u64)>(raw) })
}

/// `try_to_unmap`, as far as this crate can do it: take the frames `pages`, each
/// with its byte offset in the file `anchor`, out of every user mapping.
static UNMAP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// `hook(anchor, pages)` of [`install_unmap_hook`].
pub type UnmapHook = fn(anchor: usize, pages: &[(u64, u64)]);

/// Install the reverse-map walk [`FileMapping::invalidate_range`] and
/// [`FileMapping::truncate_range`] take pages away from user mappings with, so
/// that the next access faults them in again. `hook(anchor, pages)` is as
/// [`install_mkclean_hook`]'s, with the offsets and frames of several pages.
pub fn install_unmap_hook(hook: UnmapHook) {
    UNMAP_HOOK.store(hook as usize, Ordering::Release);
}

fn unmap_hook() -> Option<UnmapHook> {
    let raw = UNMAP_HOOK.load(Ordering::Acquire);
    // SAFETY: the slot is 0 or holds an `UnmapHook`.
    (raw != 0).then(|| unsafe { core::mem::transmute::<usize, UnmapHook>(raw) })
}

/// Install `hook`, or none, and return the one it replaces (tests).
#[doc(hidden)]
pub fn __swap_unmap_hook(hook: Option<UnmapHook>) -> Option<UnmapHook> {
    let old = unmap_hook();
    UNMAP_HOOK.store(hook.map_or(0, |hook| hook as usize), Ordering::Release);
    old
}

/// The frames that a store found in a user mapping after they had left the
/// cache, for [`unmap_left_pages`]: the anchor, the byte offset in the file, and
/// the frame.
/// Arena-backed (#5565): pushed from fault context in a
/// foreign domain, drained by work/FRAME.
static ORPHANS: IrqSafeSpinLock<TcbSet<(usize, u64, u64)>> = IrqSafeSpinLock::new(TcbSet::new());
/// Whether there are any. Changes under the lock of [`ORPHANS`].
static ORPHANED: AtomicBool = AtomicBool::new(false);
static ORPHAN_WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(unmap_orphans));

/// Have frame `phys`, page `page` of the file `anchor`, taken out of the user
/// mappings. Called with an address-space lock held, which the reverse-map walk
/// takes itself: a page fault does the walk after it, and the work item does it
/// for who else resolves a store.
fn unmap_orphan(anchor: usize, page: u64, phys: u64) {
    if unmap_hook().is_none() {
        return;
    }
    let orphan = (anchor, page * PAGE_SIZE as u64, phys);
    {
        let mut orphans = ORPHANS.lock();
        orphans.insert(orphan);
        ORPHANED.store(true, Ordering::Release);
    }
    // SAFETY: the work is a static.
    unsafe { workqueue::queue_work(workqueue::system_unbound_wq(), &ORPHAN_WORK) };
}

fn unmap_orphans(_: WorkRef) {
    unmap_left_pages();
}

/// Take the pages that [`mapped_folio_write_fault`] found to be out of the cache
/// out of the user mappings. A page fault calls this when it holds no lock any
/// more, before the access is made again: a system call that makes it is not
/// preempted, and a work item may have to wait for this very CPU.
pub fn unmap_left_pages() {
    if !ORPHANED.load(Ordering::Acquire) {
        return;
    }
    let orphans = {
        let mut orphans = ORPHANS.lock();
        ORPHANED.store(false, Ordering::Release);
        core::mem::take(&mut *orphans)
    };
    let Some(hook) = unmap_hook() else {
        return;
    };
    for (anchor, offset, phys) in orphans {
        hook(anchor, &[(offset, phys)]);
    }
}

/// What the registry knows of a tracked mapped frame.
struct TrackedFrame {
    mapping: FileMapping,
    /// The file page.
    page: u64,
    anchor: usize,
    folio: TcbWeak<CacheFolio>,
}

/// The tracked owner of mapped frame `phys`, if it has one.
fn mapped_owner(phys: u64) -> Option<TrackedFrame> {
    let mapped = MAPPED_FILE_FOLIOS.lock();
    let entry = mapped.get(&(phys & !(PAGE_SIZE as u64 - 1)))?;
    let owner = entry.owner.as_ref()?;
    Some(TrackedFrame {
        mapping: owner.mapping.clone(),
        page: owner.page,
        anchor: owner.anchor,
        folio: entry.folio.clone(),
    })
}

/// A clean page of a file that user mappings hold in its cache; see
/// [`mapped_clean_pages`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MappedPage {
    /// The file's [`crate::FileOps::mmap_backing_identity`].
    pub anchor: usize,
    /// Its place in the file, in bytes.
    pub offset: u64,
    /// Its frame.
    pub phys: u64,
}

/// How many pages of the caches are mapped: on `node`, or on all of them. Never
/// waits.
pub fn mapped_pages(node: Option<usize>) -> usize {
    writeback::node_page_state_on(node, NodeStat::FileMapped) as usize
}

/// Whether a user mapping holds the cache's page in frame `phys`.
pub fn is_mapped_page(phys: u64) -> bool {
    MAPPED_FILE_FOLIOS
        .lock()
        .get(&phys)
        .is_some_and(|entry| entry.aliases != 0)
}

/// Clean pages of the caches that are mapped, for reclaim to unmap (Linux
/// `try_to_unmap`); the last unmap makes the page evictable. Looks at up to
/// `pages.len()` mapped pages from frame `from` on, and goes on at the lowest one
/// after the last. Pages that lie on none of `nodes` do not count, and it passes
/// over them a block of memory at a time. Returns how many it put into `pages`, and
/// where to go on. Call it with no lock held.
pub fn mapped_clean_pages(nodes: u64, from: u64, pages: &mut [MappedPage]) -> (usize, u64) {
    let mut found = 0;
    let mut next = from;
    let mut wrapped = false;
    let mut looked = 0;
    while looked < pages.len() {
        // One at a time: a cache's lock never nests in the registry's, and an
        // owner is not dropped under it.
        let (phys, owner) = {
            let mapped = MAPPED_FILE_FOLIOS.lock();
            let mut entry = mapped.range(next..).next();
            if entry.is_none() && !wrapped {
                wrapped = true;
                entry = mapped.iter().next();
            }
            let Some((phys, entry)) = entry.filter(|(phys, _)| !wrapped || **phys < from) else {
                break;
            };
            let node = narf_memory::frame::node_for_phys(*phys);
            if (nodes >> node) & 1 == 0 {
                next = narf_memory::frame::next_memory_block(*phys);
                continue;
            }
            looked += 1;
            let owner = (entry.aliases != 0)
                .then_some(entry.owner.as_ref())
                .flatten()
                .map(|owner| (owner.mapping.clone(), owner.page, owner.anchor));
            (*phys, owner.map(|owner| (owner, entry.folio.clone())))
        };
        next = phys + PAGE_SIZE as u64;
        let Some(((mapping, page, anchor), folio)) = owner else {
            continue;
        };
        if mapping.cache.folio_dirty(mapping.key(page), &folio) == Some(false) {
            pages[found] = MappedPage {
                anchor,
                offset: page * PAGE_SIZE as u64,
                phys,
            };
            found += 1;
        }
    }
    (found, next)
}

/// May a PTE that maps frame `phys` in a writable shared mapping carry the
/// write bit now? `Some(true)` only while the folio is dirty, so the first
/// store to a clean one faults (Linux `vma_wants_writenotify`). `None`: not
/// a page offered through [`FileMapping::mmap_frame`] of a mapping with
/// writeback, so not this cache's to restrict.
///
/// A folio that is not in the cache any more is not to be stored to: nobody
/// would write that back. [`unmap_left_pages`] unmaps it.
///
/// Called by the memory crate's `write_enabled` hook with an address-space
/// lock held: it takes only this crate's spinlocks.
pub fn mapped_folio_write_enabled(phys: u64) -> Option<bool> {
    let owner = mapped_owner(phys)?;
    let key = owner.mapping.key(owner.page);
    let dirty = owner.mapping.cache.folio_dirty(key, &owner.folio);
    // Without the hook nothing could take it out of the mappings.
    Some(dirty.unwrap_or_else(|| unmap_hook().is_none()))
}

/// A store hit a read-only PTE that maps frame `phys` in a writable shared
/// mapping: dirty the folio and its inode (Linux `page_mkwrite` →
/// `folio_mark_dirty`). Returns `false` when `phys` is not a tracked page
/// (see [`mapped_folio_write_enabled`]), or its file refuses the store
/// ([`crate::writeback::InodeWritebackOps::refuses_mapped_stores`]); after `true`
/// that function answers `Some(true)` and the fault path installs the PTE
/// writable, but for a page outside the cache, whose access is made again.
///
/// Called by the memory crate's `write_notify` hook with an address-space
/// lock held: it takes only spinlocks and never waits, so unlike Linux
/// `fault_dirty_shared_page` it does not throttle the dirtier.
pub fn mapped_folio_write_fault(phys: u64) -> bool {
    let Some(owner) = mapped_owner(phys) else {
        return false;
    };
    let mapping = &owner.mapping;
    if (mapping.host()).is_some_and(|host| host.refuses_mapped_stores()) {
        return false;
    }
    if !mapping.dirty_folio(owner.page, Some(&owner.folio)) {
        // Taken out of the cache under the mapping (`do_page_mkwrite` sees
        // another `folio->mapping` and has the access made again). The PTE stays
        // read-only until `unmap_left_pages`, and the next fault finds the page
        // that the file has now.
        unmap_orphan(owner.anchor, owner.page, phys & !(PAGE_SIZE as u64 - 1));
        return true;
    }
    // A store through the mapping changed the file's data without
    // `write(2)`: Linux `page_mkwrite` updates the times. The hook runs
    // in fault context (spinlocks only); the filesystem persists the
    // times through `->write_inode`.
    if let Some(host) = mapping.host() {
        host.note_mapped_store();
    }
    true
}

/// Inserts between free-memory watermark probes. 64 pages (256 KiB of
/// reads) keeps reclaim responsive while making the per-insert cost of
/// the probe negligible.
const WATERMARK_CHECK_INTERVAL: usize = 64;

/// Unified page cache. An arena sorted map of folio heads under a single lock,
/// reclaimed by CLOCK-LRU under a base-page ceiling and a free-memory
/// watermark. See the module docs for the fill protocol and lock order.
#[derive(Debug)]
pub struct PageCache {
    inner: IrqSafeSpinLock<Inner>,
    /// Hard resident-page ceiling backstop. Clean folios are evicted once
    /// their total constituent page count would exceed this.
    max_pages: usize,
    /// Source of unique fill tickets.
    next_ticket: AtomicU64,
    /// The writeback context of the superblock this cache belongs to, once
    /// attached. Dirty and writeback pages are accounted to it.
    bdi: OnceLock<TcbArc<BackingDevInfo>>,
}

/// What a page that is not in the cache yet is made for, which decides whether it may have
/// come back ([`workingset`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MadeFor {
    Reading,
    /// `__GFP_WRITE`, which `FGP_WRITEBEGIN` brings.
    Writing,
}

/// Result of [`PageCache::get_or_fill`].
#[derive(Clone, Debug)]
pub struct Filled {
    folio: FolioRef,
    published: bool,
}

impl Filled {
    /// The folio containing the requested page.
    pub fn folio(&self) -> &FolioRef {
        &self.folio
    }

    pub fn into_folio(self) -> FolioRef {
        self.folio
    }

    /// `true` when the returned folio is the cache's resident copy (a hit,
    /// or a fill that published). `false` when this caller's own fill raced
    /// an invalidation of its range: the bytes are a valid read that
    /// linearises before the invalidating write, but they are private to
    /// this caller and were never cached — they must not be handed out as
    /// the shared copy (e.g. mapped into userspace).
    pub const fn published(&self) -> bool {
        self.published
    }
}

/// How a folio-head key relates to the current index (under `Inner`).
enum Probe {
    Hit(FolioRef),
    Wait {
        head: PageKey,
        ticket: u64,
    },
    Miss,
    /// The requested folio range overlaps a differently-shaped folio or
    /// ticket; the caller cannot cache this range at this order.
    Conflict,
}

impl PageCache {
    pub const fn new() -> Self {
        // `usize::MAX` = "follow the process-global default ceiling"
        // ([`set_default_capacity_pages`]), which boot sizes from RAM so
        // the cache scales with available memory instead of a fixed cap.
        Self::with_capacity(usize::MAX)
    }

    /// Construct a cache with an explicit resident-page ceiling.
    /// `0` is "unbounded" (no hard cap — only watermark reclaim, if a
    /// watermark is set, applies); `usize::MAX` follows the global
    /// default ceiling; any other value is an explicit fixed ceiling.
    pub const fn with_capacity(max_pages: usize) -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Inner::new()),
            max_pages,
            next_ticket: AtomicU64::new(1),
            bdi: OnceLock::new(),
        }
    }

    /// Make `bdi` this cache's writeback context (Linux `super_setup_bdi`):
    /// from now on dirty and writeback folios are accounted to it, and its
    /// `sync` waits on this cache. One cache per device and one device per
    /// cache; returns `false` if either already has a partner. Folios of an
    /// attached cache must be dirtied through a [`FileMapping`] built with
    /// [`FileMapping::with_host`], so their inode is queued for writeback.
    pub fn attach_bdi(self: &TcbArc<Self>, bdi: &TcbArc<BackingDevInfo>) -> bool {
        if self.bdi.get().is_some() || !bdi.set_cache(self) {
            return false;
        }
        self.bdi.set(bdi.clone()).is_ok()
    }

    /// The attached writeback context.
    pub fn bdi(&self) -> Option<&TcbArc<BackingDevInfo>> {
        self.bdi.get()
    }

    /// The head of the slot (resident folio or fill ticket) covering `key`.
    fn containing_key(inner: &Inner, key: PageKey) -> Option<PageKey> {
        let (base, slot) = inner.folios.range(..=key).next_back()?;
        let base = *base;
        if base.fs_id != key.fs_id || base.inode != key.inode {
            return None;
        }
        let pages = u64::try_from(slot.pages()).ok()?;
        (key.page_off < base.page_off.saturating_add(pages)).then_some(base)
    }

    /// A walk over the slots that overlap the pages from `lo` to before `hi`.
    fn walk_folios(&self, lo: PageKey, hi: PageKey) -> Walk {
        let first = Self::containing_key(&self.inner.lock(), lo);
        Walk::new(first.unwrap_or(lo), hi)
    }

    /// Classify a request for the `2^order`-page folio headed at `head`
    /// (naturally aligned) on behalf of the page `want`.
    fn probe(inner: &mut Inner, head: PageKey, pages: u64, want: PageKey) -> Probe {
        if let Some(base) = Self::containing_key(inner, want) {
            let slot = inner
                .folios
                .get_mut(&base)
                .expect("containing key is indexed");
            return match &slot.state {
                SlotState::Resident { folio, .. } => {
                    let folio = folio.clone();
                    slot.referenced = true;
                    inner.mark_accessed(base, &folio);
                    Probe::Hit(FolioRef {
                        base,
                        data: folio,
                        page_index: (want.page_off - base.page_off) as usize,
                    })
                }
                SlotState::Filling { ticket, .. } => Probe::Wait {
                    head: base,
                    ticket: *ticket,
                },
            };
        }
        // Nothing covers `want`; the whole requested folio range must also be
        // free of other heads (a smaller folio inside it, or a larger one
        // starting before it, was handled by `containing_key` above for
        // `want` only).
        let end = head.page_off.saturating_add(pages);
        if Self::containing_key(inner, head).is_some() {
            return Probe::Conflict;
        }
        if inner.folios.range(head..).next().is_some_and(|(k, _)| {
            k.fs_id == head.fs_id && k.inode == head.inode && k.page_off < end
        }) {
            return Probe::Conflict;
        }
        Probe::Miss
    }

    /// Look up the folio containing `key`; returns `None` if the requested
    /// page is not resident (including while it is being filled). A hit sets
    /// the CLOCK reference bit.
    pub fn lookup_folio(&self, key: PageKey) -> Option<FolioRef> {
        let mut g = self.inner.lock();
        // Order zero is the overwhelmingly common case. Keep it to one tree
        // lookup; only a possible higher-order tail pays the predecessor
        // search plus head lookup.
        if let Some(slot) = g.folios.get_mut(&key) {
            if let SlotState::Resident { folio, .. } = &slot.state {
                let folio = folio.clone();
                slot.referenced = true;
                g.mark_accessed(key, &folio);
                return Some(FolioRef {
                    base: key,
                    data: folio,
                    page_index: 0,
                });
            }
            return None;
        }
        let base = Self::containing_key(&g, key)?;
        let slot = g.folios.get_mut(&base)?;
        let SlotState::Resident { folio, .. } = &slot.state else {
            return None;
        };
        let folio = folio.clone();
        slot.referenced = true;
        g.mark_accessed(base, &folio);
        Some(FolioRef {
            base,
            data: folio,
            page_index: usize::try_from(key.page_off - base.page_off).ok()?,
        })
    }

    /// Return the folio containing `key`, filling it on a miss — Linux
    /// `filemap_read_folio` / `filemap_get_pages`.
    ///
    /// `order` is the folio size the caller would fill; the folio head is
    /// `key` rounded down to `2^order` pages. `fill` receives a zeroed,
    /// exclusively owned folio, must populate it, and hands it back. It runs
    /// with no cache lock held and only after this caller owns the fill
    /// ticket, so at most one fill per folio range is in flight; concurrent
    /// callers wait for it and then take the hit (or, if it failed or was
    /// invalidated, retry the protocol themselves).
    ///
    /// Errors: the fill's own error; [`FsError::OutOfMemory`] when no folio
    /// frame can be allocated (callers degrade to a bounded uncached read);
    /// [`FsError::Busy`] when the requested range overlaps a differently
    /// shaped resident folio or ticket.
    pub async fn get_or_fill<F, Fut>(
        &self,
        key: PageKey,
        order: u8,
        fill: F,
    ) -> Result<Filled, FsError>
    where
        F: FnOnce(CacheFolio) -> Fut,
        Fut: Future<Output = Result<CacheFolio, FsError>>,
    {
        self.get_or_fill_for(MadeFor::Reading, key, order, fill)
            .await
    }

    /// [`Self::get_or_fill`], and what the folio is for if it is not there yet.
    async fn get_or_fill_for<F, Fut>(
        &self,
        made_for: MadeFor,
        key: PageKey,
        order: u8,
        fill: F,
    ) -> Result<Filled, FsError>
    where
        F: FnOnce(CacheFolio) -> Fut,
        Fut: Future<Output = Result<CacheFolio, FsError>>,
    {
        let pages = 1u64
            .checked_shl(u32::from(order))
            .ok_or(FsError::InvalidData)?;
        let head = PageKey {
            page_off: key.page_off - key.page_off % pages,
            ..key
        };
        let ticket = loop {
            let probe = {
                let mut g = self.inner.lock();
                match Self::probe(&mut g, head, pages, key) {
                    Probe::Miss => {
                        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
                        g.folios.insert(
                            head,
                            Slot {
                                state: SlotState::Filling {
                                    ticket,
                                    pages: pages as usize,
                                    waiters: TcbChunks::new(),
                                },
                                referenced: false,
                                queued: ticket,
                            },
                        );
                        break ticket;
                    }
                    other => other,
                }
            };
            match probe {
                Probe::Hit(folio) => {
                    return Ok(Filled {
                        folio,
                        published: true,
                    })
                }
                Probe::Wait { head, ticket } => {
                    WaitForFill {
                        cache: self,
                        head,
                        ticket,
                    }
                    .await
                }
                Probe::Conflict => return Err(FsError::Busy),
                Probe::Miss => unreachable!("a miss installs its ticket and breaks"),
            }
        };

        // From here the ticket is ours. Every exit path either publishes or
        // aborts it (the guard's Drop), waking whoever parked on it.
        let guard = FillTicket {
            cache: self,
            head,
            ticket,
        };
        // Not waited for: the caller may hold locks that writeback needs. It goes on
        // without the cache, or waits outside them ([`wait_for_folio`]).
        let folio = CacheFolio::alloc_order_zeroed(order).ok_or(FsError::OutOfMemory)?;
        let folio = TcbArc::new(fill(folio).await?);
        let published = guard.publish(made_for, folio.clone());
        Ok(Filled {
            folio: FolioRef {
                base: head,
                data: folio,
                page_index: (key.page_off - head.page_off) as usize,
            },
            published,
        })
    }

    /// Replace the ticket `ticket` at `head` with `folio`. Returns `false`
    /// (and leaves the index alone) when an invalidation removed the ticket.
    fn publish(
        &self,
        made_for: MadeFor,
        head: PageKey,
        ticket: u64,
        folio: TcbArc<CacheFolio>,
    ) -> bool {
        let page_count = folio.page_count();
        let node = folio.node();
        let waiters;
        {
            let mut g = self.inner.lock();
            let file = g.file_of(head);
            let Some(slot) = g.folios.get_mut(&head) else {
                return false;
            };
            match &mut slot.state {
                SlotState::Filling { ticket: t, .. } if *t == ticket => {}
                _ => return false,
            }
            // Before anybody else can find it (`filemap_add_folio`).
            match made_for {
                MadeFor::Reading => {
                    file.refault(head.page_off, folio.frame.start_address(), page_count);
                }
                // "evicting other data from the working set, only to cache data that will
                // get overwritten with something else, is a waste of memory."
                MadeFor::Writing => {
                    file.forget(head.page_off, head.page_off + page_count as u64);
                }
            }
            let old = core::mem::replace(
                &mut slot.state,
                SlotState::Resident {
                    folio,
                    dirty: false,
                    writeback: false,
                    mapped: false,
                    wb_waiters: TcbChunks::new(),
                },
            );
            waiters = match old {
                SlotState::Filling { waiters, .. } => waiters,
                SlotState::Resident { .. } => unreachable!("checked above"),
            };
            g.clock.push(node, head, ticket);
            g.resident_pages = g.resident_pages.saturating_add(page_count);
            writeback::node_stat_mod(node, NodeStat::FilePages, page_count as i64);
        }
        for w in waiters {
            w.wake();
        }
        // After unlocking: enforcement evicts, and an evicted slot is
        // dropped outside `Inner` (its frames return to the buddy).
        self.enforce_limits(page_count);
        true
    }

    /// Install fill tickets of one page each for the first run of missing pages
    /// in `[first, end)`, at most `most` of them. Returns the first page of the
    /// run and the tickets, none if there is nothing to fill.
    fn start_fills(&self, first: PageKey, end: u64, most: usize) -> (u64, Vec<u64>) {
        let mut tickets = Vec::with_capacity(most.min((end - first.page_off) as usize));
        let mut start = first.page_off;
        let mut g = self.inner.lock();
        for page_off in first.page_off..end {
            let key = PageKey { page_off, ..first };
            if Self::containing_key(&g, key).is_some() {
                if tickets.is_empty() {
                    continue;
                }
                break;
            }
            if tickets.is_empty() {
                start = page_off;
            }
            if tickets.len() == most {
                break;
            }
            let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
            let slot = Slot {
                state: SlotState::Filling {
                    ticket,
                    pages: 1,
                    waiters: TcbChunks::new(),
                },
                referenced: false,
                queued: ticket,
            };
            g.folios.insert(key, slot);
            tickets.push(ticket);
        }
        (start, tickets)
    }

    /// Remove our ticket after a failed or cancelled fill.
    fn abort_fill(&self, head: PageKey, ticket: u64) {
        let waiters = {
            let mut g = self.inner.lock();
            match g.folios.get(&head).map(|slot| &slot.state) {
                Some(SlotState::Filling { ticket: t, .. }) if *t == ticket => {}
                _ => return,
            }
            match g.folios.remove(&head).map(|slot| slot.state) {
                Some(SlotState::Filling { waiters, .. }) => waiters,
                _ => unreachable!("checked above"),
            }
        };
        for w in waiters {
            w.wake();
        }
    }

    /// Insert an already-filled folio whose first page is `key`, bypassing
    /// the fill protocol. Test-only: production fills go through
    /// [`Self::get_or_fill`], which is the only race-free way to publish.
    /// The key must be naturally aligned to the folio's page count and must
    /// not overlap a different resident folio or ticket; returns `false`
    /// without mutation otherwise. An existing resident folio at exactly
    /// `key` is replaced.
    #[doc(hidden)]
    pub fn __insert_folio_for_test(&self, key: PageKey, folio: CacheFolio) -> bool {
        let page_count = folio.page_count();
        let Ok(page_count_u64) = u64::try_from(page_count) else {
            return false;
        };
        if key.page_off % page_count_u64 != 0 {
            return false;
        }
        let Some(end) = key.page_off.checked_add(page_count_u64) else {
            return false;
        };

        let mut g = self.inner.lock();
        let exact = g.folios.get(&key).map(|slot| &slot.state);
        if matches!(exact, Some(SlotState::Filling { .. })) {
            return false;
        }
        let exact_head = exact.is_some();
        if !exact_head && Self::containing_key(&g, key).is_some() {
            return false;
        }
        if page_count > 1 {
            if let Some((next, _)) = g
                .folios
                .range((Bound::Excluded(key), Bound::Unbounded))
                .next()
            {
                let next = *next;
                if next.fs_id == key.fs_id && next.inode == key.inode && next.page_off < end {
                    return false;
                }
            }
        }

        let node = folio.node();
        let folio = TcbArc::new(folio);
        let fresh = SlotState::Resident {
            folio,
            dirty: false,
            writeback: false,
            mapped: false,
            wb_waiters: TcbChunks::new(),
        };
        let mut replaced = None;
        match g.folios.get_mut(&key) {
            Some(slot) => {
                let old_pages = slot.pages();
                let old = core::mem::replace(&mut slot.state, fresh);
                slot.referenced = true;
                g.resident_pages = g
                    .resident_pages
                    .saturating_sub(old_pages)
                    .saturating_add(page_count);
                let untagged = g.untag(key, old);
                if let Some(old) = &untagged.0 {
                    writeback::node_stat_mod(old.node(), NodeStat::FilePages, -(old_pages as i64));
                    if old.node() != node {
                        // Its entry is in the other ring, and stale from now on.
                        let queued = self.next_ticket.fetch_add(1, Ordering::Relaxed);
                        if let Some(slot) = g.folios.get_mut(&key) {
                            slot.queued = queued;
                        }
                        g.clock.push(node, key, queued);
                    }
                }
                writeback::node_stat_mod(node, NodeStat::FilePages, page_count as i64);
                replaced = Some(untagged);
            }
            None => {
                let queued = self.next_ticket.fetch_add(1, Ordering::Relaxed);
                g.folios.insert(
                    key,
                    Slot {
                        state: fresh,
                        referenced: false,
                        queued,
                    },
                );
                g.clock.push(node, key, queued);
                g.resident_pages = g.resident_pages.saturating_add(page_count);
                writeback::node_stat_mod(node, NodeStat::FilePages, page_count as i64);
            }
        }
        drop(g);
        if let Some((old_folio, untagged)) = replaced {
            if let (true, Some(bdi), Some(old)) = (untagged.was_dirty, self.bdi.get(), &old_folio) {
                writeback::account_cleaned(bdi, old.place());
            }
            for waker in untagged.waiters {
                waker.wake();
            }
            drop(old_folio);
        }
        self.enforce_limits(page_count);
        true
    }

    /// Apply the hard ceiling and the free-memory watermark after `added`
    /// pages became resident. Allocation-free; takes `Inner` itself, one
    /// eviction per hold, so each evicted slot drops outside the lock.
    fn enforce_limits(&self, added: usize) {
        // Hard-ceiling backstop. `usize::MAX` follows the RAM-sized global
        // default; `0` means unbounded (watermark reclaim only).
        let cap = if self.max_pages == usize::MAX {
            DEFAULT_CAP_PAGES.load(Ordering::Relaxed)
        } else {
            self.max_pages
        };
        if cap != 0 {
            loop {
                let evicted = {
                    let mut g = self.inner.lock();
                    if g.resident_pages <= cap {
                        break;
                    }
                    Self::evict_one_anywhere(&mut g, usize::MAX)
                };
                // The slot drops here, outside `Inner`: its folio is
                // solely cache-owned, so this returns frames to the buddy.
                let (pages, slot) = evicted;
                drop(slot);
                if pages == 0 {
                    break; // nothing clean to shed
                }
            }
        }

        // Free-memory watermark reclaim (Linux-shaped). Only when a
        // watermark is configured and the allocator is under it. The
        // free-memory probe is rate-limited (it locks the allocator), so
        // it never rides every 4 KiB read — and it runs with no cache
        // lock held, so the allocator locks it takes never nest under
        // `Inner`.
        let low = LOW_WATERMARK_PAGES.load(Ordering::Relaxed);
        let probe = {
            let mut g = self.inner.lock();
            g.since_watermark_check = g.since_watermark_check.saturating_add(added);
            if low > 0 && g.since_watermark_check >= WATERMARK_CHECK_INTERVAL {
                g.since_watermark_check = 0;
                true
            } else {
                false
            }
        };
        if !probe {
            return;
        }
        let Some(free) = free_pages_available() else {
            return;
        };
        if free >= low {
            return;
        }
        let mut shed = 0;
        while shed < RECLAIM_BATCH_PAGES {
            let evicted = {
                let mut g = self.inner.lock();
                if g.resident_pages <= RECLAIM_FLOOR_PAGES {
                    break;
                }
                Self::evict_one_anywhere(&mut g, RECLAIM_BATCH_PAGES - shed)
            };
            let (pages, slot) = evicted;
            drop(slot);
            if pages == 0 {
                break;
            }
            shed += pages;
        }
    }

    /// Whether a slot may be evicted by reclaim at all: a clean folio that
    /// nobody but the cache references. An extra reference means someone is
    /// using the folio *as the cache's copy* — a writer updating it in place,
    /// a reader copying out, a user mapping holding it — and evicting it then
    /// would let the next lookup refill a second, divergent copy of the same
    /// file page (Linux reclaim likewise skips folios whose refcount it
    /// cannot freeze). The count is stable here: every new reference to a
    /// resident folio is cloned out of the index under this same lock.
    fn evictable(slot: &Slot, max_pages: usize) -> bool {
        match &slot.state {
            SlotState::Resident {
                folio,
                dirty,
                writeback,
                ..
            } => {
                !*dirty
                    && !*writeback
                    && folio.page_count() <= max_pages
                    && TcbArc::strong_count(folio) == 1
            }
            SlotState::Filling { .. } => false,
        }
    }

    /// [`Self::evict_one_cold_clean`] for a limit that knows no nodes: the nodes
    /// take turns.
    fn evict_one_anywhere(inner: &mut Inner, max_pages: usize) -> (usize, Option<Slot>) {
        // Nobody is short of memory.
        let mut tally = ReclaimTally::new(&ReclaimCtx::global(max_pages), true);
        let nodes = inner.clock.nodes.len();
        for _ in 0..nodes {
            let node = inner.clock.next % nodes;
            inner.clock.next = node + 1;
            let evicted = Self::evict_one_cold_clean(inner, node, max_pages, &mut tally);
            if evicted.0 != 0 {
                return evicted;
            }
        }
        (0, None)
    }

    /// One CLOCK sweep step on the ring of `node`, which has one: evict a cold,
    /// clean folio. Gives referenced folios a second chance and skips dirty folios
    /// and fill tickets.
    /// Returns the number of constituent pages evicted and the unlinked
    /// slot, which the caller drops after releasing `Inner` — the folio
    /// is solely cache-owned, so dropping it returns its frames to the
    /// buddy and must not nest under the cache lock. A folio larger than
    /// `max_pages` is skipped because reclaim must not split retained data.
    ///
    /// The scan is bounded to a small constant window so eviction stays
    /// O(1) regardless of cache size. Within the window a cold clean page is
    /// preferred; failing that, the first clean page seen is evicted
    /// (recency-approximate, still correctness-preserving).
    fn evict_one_cold_clean(
        inner: &mut Inner,
        node: usize,
        max_pages: usize,
        tally: &mut ReclaimTally,
    ) -> (usize, Option<Slot>) {
        const MAX_SCAN: usize = 128;
        let ring = &mut inner.clock.nodes[node];
        let scan = ring.len().min(MAX_SCAN);
        let mut victim = None;
        let mut fallback_clean: Option<(PageKey, u64)> = None;
        for _ in 0..scan {
            let Some((k, queued)) = ring.pop_front() else {
                break;
            };
            let slot = inner.folios.get_mut(&k);
            let slot = slot.filter(|slot| slot.queued == queued);
            if let Some(slot) = slot.as_deref() {
                slot.met_by(tally);
            }
            match slot {
                // Stale queue entry (removed, or replaced by a later folio or
                // ticket with an entry of its own) — drop it.
                None => {}
                Some(slot) if !Self::evictable(slot, max_pages) => {
                    ring.push_back((k, queued)); // not currently evictable — keep
                }
                Some(slot) => {
                    if !Self::stays(slot, 0) {
                        victim = Some(k); // cold + clean → evict
                        break;
                    }
                    // Second chance: requeue, remember it as a clean fallback
                    // if the window yields no cold page.
                    fallback_clean.get_or_insert((k, queued));
                    ring.push_back((k, queued));
                }
            }
        }
        if victim.is_none() {
            // No cold clean page in the window: evict the first clean one seen
            // (it was requeued, so pull it back out).
            if let Some((k, queued)) = fallback_clean {
                // Queued numbers are unique, so this drops exactly it.
                ring.retain(|&q| q != (k, queued));
                victim = Some(k);
            }
        }
        victim.map_or((0, None), |key| Self::evict(inner, key, tally))
    }

    /// Whether the folio of `slot` has another chance in a pass for the cgroup `memcg` or
    /// for all: it was used since the last sweep, which clears the bit, or it is active.
    fn stays(slot: &mut Slot, memcg: u32) -> bool {
        let active = slot.folio().is_some_and(|folio| {
            let (phys, pages) = (folio.frame.start_address(), folio.page_count());
            narf_memory::active::passes_over(memcg, phys, pages)
        });
        core::mem::take(&mut slot.referenced) || active
    }

    /// The clean folio at `key`, which no ring holds any more, leaves the index
    /// through reclaim: its share of `NR_FILE_PAGES` goes, and a stale to-write tag
    /// with it. Returns its pages and the slot, for the caller to drop once it has
    /// released `Inner`.
    fn evict(inner: &mut Inner, key: PageKey, tally: &mut ReclaimTally) -> (usize, Option<Slot>) {
        let Some(slot) = inner.folios.remove(&key) else {
            return (0, None);
        };
        let pages = slot.pages();
        inner.resident_pages = inner.resident_pages.saturating_sub(pages);
        if !inner.towrite.is_empty() {
            inner.towrite.remove(&key);
        }
        if let Some(folio) = slot.folio() {
            let phys = folio.frame.start_address();
            writeback::node_stat_mod(folio.node(), NodeStat::FilePages, -(pages as i64));
            tally.stolen(phys, pages);
            if tally.makes_room() {
                inner.file_of(key).evicted(key.page_off, phys, pages);
            }
        }
        (pages, Some(slot))
    }

    /// `folio_test_set_dirty` and the dirty tag, with the accounting of
    /// `folio_account_dirtied`. Returns the pages newly dirtied (0 for a
    /// folio that was dirty already), or `None` when no resident folio
    /// covers `key` — or, with `same`, when the folio there is another one.
    fn set_dirty(&self, key: PageKey, same: Option<&TcbWeak<CacheFolio>>) -> Option<usize> {
        // Held until it is counted: that is for the cgroup that its frame is charged to.
        let newly = {
            let mut g = self.inner.lock();
            let base = Self::containing_key(&g, key)?;
            let newly = match g.folios.get_mut(&base).map(|slot| &mut slot.state) {
                Some(SlotState::Resident { folio, dirty, .. }) => {
                    if same.is_some_and(|same| !core::ptr::eq(same.as_ptr(), TcbArc::as_ptr(folio)))
                    {
                        return None;
                    }
                    let newly = (!*dirty).then(|| folio.clone());
                    *dirty = true;
                    newly
                }
                _ => return None,
            };
            if newly.is_some() {
                g.dirty.insert(base);
            }
            newly
        };
        let Some(folio) = newly else {
            return Some(0);
        };
        if let Some(bdi) = self.bdi.get() {
            writeback::account_dirtied(bdi, folio.place());
        }
        let pages = folio.page_count();
        narf_block::stats::account_write((pages * PAGE_SIZE) as u64);
        Some(pages)
    }

    /// Mark the resident folio containing `key` dirty. Returns `false` when
    /// no resident folio covers `key`.
    ///
    /// In a cache attached to a backing device this does not queue the inode
    /// for writeback: dirty file pages through [`FileMapping::mark_dirty`].
    pub fn mark_dirty(&self, key: PageKey) -> bool {
        self.set_dirty(key, None).is_some()
    }

    /// Whether the folio at `key` is `same` and dirty; `None` when it is not
    /// `same` (or not resident).
    fn folio_dirty(&self, key: PageKey, same: &TcbWeak<CacheFolio>) -> Option<bool> {
        let g = self.inner.lock();
        let base = Self::containing_key(&g, key)?;
        match g.folios.get(&base).map(|slot| &slot.state) {
            Some(SlotState::Resident { folio, dirty, .. })
                if core::ptr::eq(same.as_ptr(), TcbArc::as_ptr(folio)) =>
            {
                Some(*dirty)
            }
            _ => None,
        }
    }

    /// Note that the folio `folio` at `key` was offered to a user mapping.
    fn set_mapped(&self, key: PageKey, folio: &TcbArc<CacheFolio>) {
        let mut g = self.inner.lock();
        let Some(base) = Self::containing_key(&g, key) else {
            return;
        };
        if let Some(SlotState::Resident {
            folio: current,
            mapped,
            ..
        }) = g.folios.get_mut(&base).map(|slot| &mut slot.state)
        {
            if TcbArc::ptr_eq(current, folio) {
                *mapped = true;
            }
        }
    }

    /// Collect the dirty folios of `(fs_id, inode)` whose heads lie in pages
    /// `[first_page, end_page)` for writeback, clearing their dirty bit
    /// (Linux `folio_clear_dirty_for_io`). A writeback that fails must
    /// re-mark the folio with [`Self::mark_dirty`].
    ///
    /// The folios are not put under writeback, so nothing can wait for
    /// them and user mappings of them are not write-protected. A filesystem
    /// with a backing device walks its dirty folios with
    /// [`FileMapping::writeback_iter`] instead.
    pub fn take_dirty(
        &self,
        fs_id: u32,
        inode: u64,
        first_page: u64,
        end_page: u64,
    ) -> Vec<(PageKey, FolioRef)> {
        let mut out = Vec::new();
        if first_page >= end_page {
            return out;
        }
        let lo = PageKey {
            fs_id,
            inode,
            page_off: first_page,
        };
        let hi = PageKey {
            fs_id,
            inode,
            page_off: end_page,
        };
        let mut walk = Walk::new(lo, hi);
        while !walk.done {
            out.reserve(WALK_STEP);
            let mut g = self.inner.lock();
            let inner = &mut *g;
            walk.take(inner.dirty.range(walk.next..walk.hi));
            for key in walk.keys.drain(..) {
                inner.dirty.remove(&key);
                inner.towrite.remove(&key);
                if let Some(SlotState::Resident { folio, dirty, .. }) =
                    inner.folios.get_mut(&key).map(|slot| &mut slot.state)
                {
                    if *dirty {
                        *dirty = false;
                        out.push((
                            key,
                            FolioRef {
                                base: key,
                                data: folio.clone(),
                                page_index: 0,
                            },
                        ));
                    }
                }
            }
        }
        if let Some(bdi) = self.bdi.get() {
            for (_, folio) in &out {
                writeback::account_clear_dirty_for_io(bdi, folio.data.place());
            }
        }
        out
    }

    /// `mapping_tagged(mapping, PAGECACHE_TAG_DIRTY)`.
    pub(crate) fn mapping_tagged_dirty(&self, fs_id: u32, inode: u64) -> bool {
        let (lo, hi) = inode_bounds(fs_id, inode);
        self.inner.lock().dirty.range(lo..=hi).next().is_some()
    }

    /// `mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK)`.
    pub(crate) fn mapping_tagged_writeback(&self, fs_id: u32, inode: u64) -> bool {
        let (lo, hi) = inode_bounds(fs_id, inode);
        self.inner.lock().writeback.range(lo..=hi).next().is_some()
    }

    /// Whether any folio of pages `[first_page, end_page)` is under
    /// writeback now. For a caller that waited with
    /// [`Self::wait_writeback_range`] and must re-check under a lock
    /// writeback itself takes before starting a folio, so the wait
    /// cannot be raced by a folio that started after it.
    pub(crate) fn writeback_in_range(
        &self,
        fs_id: u32,
        inode: u64,
        first_page: u64,
        end_page: u64,
    ) -> bool {
        if first_page >= end_page {
            return false;
        }
        let lo = PageKey {
            fs_id,
            inode,
            page_off: first_page,
        };
        let hi = PageKey {
            fs_id,
            inode,
            page_off: end_page - 1,
        };
        let g = self.inner.lock();
        let lo = Self::containing_key(&g, lo).unwrap_or(lo);
        g.writeback.range(lo..=hi).next().is_some()
    }

    /// `tag_pages_for_writeback`: tag the folios of pages `first_page..=
    /// last_page` that are dirty now as the ones a pass will write, so that
    /// folios dirtied while it runs cannot keep it going.
    fn tag_for_writeback(&self, fs_id: u32, inode: u64, first_page: u64, last_page: u64) {
        if first_page > last_page {
            return;
        }
        let lo = PageKey {
            fs_id,
            inode,
            page_off: first_page,
        };
        let hi = PageKey {
            fs_id,
            inode,
            page_off: last_page,
        };
        let mut g = self.inner.lock();
        let lo = Self::containing_key(&g, lo).unwrap_or(lo);
        let inner = &mut *g;
        for key in inner.dirty.range(lo..=hi) {
            inner.towrite.insert(*key);
        }
    }

    /// `writeback_get_folio`: the next folio of pages `from..=last` to
    /// write — tagged to-write if `tagged`, dirty otherwise — moved from
    /// dirty to under writeback (`folio_clear_dirty_for_io` +
    /// `folio_start_writeback`). A folio already under writeback is skipped,
    /// or with `wait` reported so the caller waits and asks again.
    fn writeback_get(
        &self,
        fs_id: u32,
        inode: u64,
        from: u64,
        last: u64,
        tagged: bool,
        wait: bool,
    ) -> WritebackGet {
        if from > last {
            return WritebackGet::Done;
        }
        let hi = PageKey {
            fs_id,
            inode,
            page_off: last,
        };
        let mut next = PageKey {
            fs_id,
            inode,
            page_off: from,
        };
        let got = {
            let mut g = self.inner.lock();
            if let Some(head) = Self::containing_key(&g, next) {
                next = head;
            }
            let inner = &mut *g;
            loop {
                if next > hi {
                    break WritebackGet::Done;
                }
                let tag = if tagged { &inner.towrite } else { &inner.dirty };
                let Some(key) = tag.range(next..=hi).next().copied() else {
                    break WritebackGet::Done;
                };
                let Some(after) = key.page_off.checked_add(1) else {
                    break WritebackGet::Done;
                };
                next.page_off = after;
                match inner.folios.get_mut(&key).map(|slot| &mut slot.state) {
                    Some(SlotState::Resident {
                        folio,
                        dirty,
                        writeback,
                        mapped,
                        ..
                    }) => {
                        if !*dirty {
                            // Written by another pass since it was tagged.
                            inner.towrite.remove(&key);
                            continue;
                        }
                        if *writeback {
                            if wait {
                                break WritebackGet::Busy(key);
                            }
                            continue;
                        }
                        *dirty = false;
                        *writeback = true;
                        let got = WritebackGet::Got {
                            key,
                            folio: folio.clone(),
                            mapped: *mapped,
                        };
                        inner.dirty.remove(&key);
                        inner.towrite.remove(&key);
                        inner.writeback.insert(key);
                        break got;
                    }
                    // A tag without its folio: nothing to write.
                    _ => {
                        inner.dirty.remove(&key);
                        inner.towrite.remove(&key);
                    }
                }
            }
        };
        if let (WritebackGet::Got { folio, .. }, Some(bdi)) = (&got, self.bdi.get()) {
            writeback::account_clear_dirty_for_io(bdi, folio.place());
            writeback::account_start_writeback(bdi, folio.place());
        }
        got
    }

    /// `folio_end_writeback` for the folio [`Self::writeback_get`] returned
    /// at `key`; with `redirty`, `folio_redirty_for_writepage` first. That
    /// gives back the to-write tag too (`folio_start_writeback_keepwrite`):
    /// a sync that tagged the folio must still come to it. A folio
    /// truncated away meanwhile has left its tags and waiters behind
    /// already and only the accounting remains.
    fn writeback_end(&self, key: PageKey, folio: &TcbArc<CacheFolio>, redirty: bool) {
        let mut redirtied = false;
        let waiters = {
            let mut g = self.inner.lock();
            let inner = &mut *g;
            match inner.folios.get_mut(&key).map(|slot| &mut slot.state) {
                Some(SlotState::Resident {
                    folio: current,
                    dirty,
                    writeback,
                    wb_waiters,
                    ..
                }) if TcbArc::ptr_eq(current, folio) => {
                    *writeback = false;
                    if redirty && !*dirty {
                        *dirty = true;
                        redirtied = true;
                    }
                    let waiters = core::mem::take(wb_waiters);
                    inner.writeback.remove(&key);
                    if redirtied {
                        inner.dirty.insert(key);
                    }
                    if redirty {
                        inner.towrite.insert(key);
                    }
                    waiters
                }
                _ => TcbChunks::new(),
            }
        };
        if let Some(bdi) = self.bdi.get() {
            if redirtied {
                // Dirty again, but not newly dirtied by anybody.
                writeback::account_dirtied(bdi, folio.place());
                writeback::account_redirtied(bdi, folio.place());
            }
            writeback::account_end_writeback(bdi, folio.place());
        }
        for waker in waiters {
            waker.wake();
        }
    }

    /// `filemap_fdatawait_range` without the error check: wait until no
    /// folio of pages `[first_page, end_page)` that was under writeback
    /// when its turn came still is.
    pub(crate) async fn wait_writeback_range(
        &self,
        fs_id: u32,
        inode: u64,
        first_page: u64,
        end_page: u64,
    ) {
        if first_page >= end_page {
            return;
        }
        let hi = PageKey {
            fs_id,
            inode,
            page_off: end_page,
        };
        let mut next = PageKey {
            fs_id,
            inode,
            page_off: first_page,
        };
        let mut first = true;
        loop {
            let key = {
                let g = self.inner.lock();
                if core::mem::take(&mut first) {
                    if let Some(head) = Self::containing_key(&g, next) {
                        next = head;
                    }
                }
                if next >= hi {
                    None
                } else {
                    g.writeback.range(next..hi).next().copied()
                }
            };
            let Some(key) = key else {
                return;
            };
            WaitWriteback { cache: self, key }.await;
            let Some(after) = key.page_off.checked_add(1) else {
                return;
            };
            next.page_off = after;
        }
    }

    /// Wait for every folio of this cache that is under writeback (Linux
    /// `wait_sb_inodes`). Folios put under writeback after their place in
    /// the walk was passed are not waited for.
    pub(crate) async fn wait_all_writeback(&self) {
        let mut after: Option<PageKey> = None;
        loop {
            let key = {
                let g = self.inner.lock();
                match after {
                    None => g.writeback.first().copied(),
                    Some(key) => g
                        .writeback
                        .range((Bound::Excluded(key), Bound::Unbounded))
                        .next()
                        .copied(),
                }
            };
            let Some(key) = key else {
                return;
            };
            WaitWriteback { cache: self, key }.await;
            after = Some(key);
        }
    }

    /// Total resident pages.
    pub fn len(&self) -> usize {
        self.inner.lock().resident_pages
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().resident_pages == 0
    }

    /// Number of resident folio heads. Unlike [`Self::len`], this does not
    /// count constituent base pages (nor in-flight fill tickets).
    pub fn folio_count(&self) -> usize {
        self.inner
            .lock()
            .folios
            .values()
            .filter(|slot| matches!(slot.state, SlotState::Resident { .. }))
            .count()
    }

    /// `folio` left the index and is no longer counted. Returns its pages.
    fn account_removed(inner: &mut Inner, folio: &CacheFolio) -> usize {
        let pages = folio.page_count();
        inner.resident_pages = inner.resident_pages.saturating_sub(pages);
        writeback::node_stat_mod(folio.node(), NodeStat::FilePages, -(pages as i64));
        pages
    }

    /// Invalidate every folio and in-flight fill of `(fs_id, inode)` that
    /// overlaps pages `[first_page, end_page)` — Linux
    /// `invalidate_mapping_pages` over the range a direct write just changed
    /// on the device, plus the locked-folio half of the fill protocol: a
    /// fill ticket in the range is removed, so that fill's (possibly
    /// pre-write) bytes are never published, and its waiters retry. A
    /// multi-page folio that straddles either end goes as a whole. Pages
    /// outside the range — and fills of them — are untouched. Dirty folios
    /// and folios under writeback are kept (Linux skips them too). Returns
    /// the number of resident base pages dropped.
    pub fn invalidate_range(
        &self,
        fs_id: u32,
        inode: u64,
        first_page: u64,
        end_page: u64,
    ) -> usize {
        self.invalidate_folios(fs_id, inode, first_page, end_page).0
    }

    /// [`Self::invalidate_range`], and the dropped folios that user mappings were
    /// offered. They are collected as they leave: one that a page fault offers
    /// meanwhile is among them, or that fault finds it gone
    /// ([`FileMapping::mmap_cached_frame`]).
    fn invalidate_folios(
        &self,
        fs_id: u32,
        inode: u64,
        first_page: u64,
        end_page: u64,
    ) -> (usize, MappedFolios) {
        let mut mapped = MappedFolios::new();
        if first_page >= end_page {
            return (0, mapped);
        }
        let lo = PageKey {
            fs_id,
            inode,
            page_off: first_page,
        };
        let hi = PageKey {
            fs_id,
            inode,
            page_off: end_page,
        };
        let mut dropped = 0;
        let mut walk = self.walk_folios(lo, hi);
        while !walk.done {
            let mut wake: Vec<TcbChunks<Waker>> = Vec::with_capacity(WALK_STEP);
            let mut removed: Vec<TcbArc<CacheFolio>> = Vec::with_capacity(WALK_STEP);
            mapped.reserve(WALK_STEP);
            let mut g = self.inner.lock();
            walk.take(g.folios.range(walk.next..walk.hi).map(|(key, _)| key));
            for key in walk.keys.drain(..) {
                let keep = matches!(
                    g.folios.get(&key).map(|slot| &slot.state),
                    Some(
                        SlotState::Resident { dirty: true, .. }
                            | SlotState::Resident {
                                writeback: true,
                                ..
                            }
                    )
                );
                if keep {
                    continue;
                }
                let Some(slot) = g.folios.remove(&key) else {
                    continue;
                };
                mapped.extend(slot.mapped_folio().map(|folio| (key.page_off, folio)));
                let (folio, untagged) = g.untag(key, slot.state);
                if let Some(folio) = folio {
                    dropped += Self::account_removed(&mut g, &folio);
                    removed.push(folio);
                }
                wake.push(untagged.waiters);
            }
            // What reclaim took of the range earlier is not to come back either.
            g.file_of(lo).forget(first_page, end_page);
            g.drop_stale_entries(removed.len());
            drop(g);
            // Frames return to the buddy (when last referenced) outside the lock.
            drop(removed);
            for w in wake.into_iter().flatten() {
                w.wake();
            }
        }
        (dropped, mapped)
    }

    /// Remove EVERY folio (dirty or not) and in-flight fill of
    /// `(fs_id, inode)` overlapping pages `[first_page, end_page)` — Linux
    /// `truncate_inode_pages_range`, for truncation and inode eviction where
    /// the bytes cease to exist. Unlike [`Self::invalidate_range`] nothing is
    /// kept. Callers that may have the pages mapped into userspace must
    /// unmap them first; a removed folio stays alive for whoever still holds
    /// a reference to it. Returns the number of resident base pages dropped.
    ///
    /// A folio under writeback is removed too: its waiters are woken and
    /// the write in flight finishes into blocks the caller may be about to
    /// free. A filesystem that frees blocks here waits for writeback first
    /// ([`FileMapping::wait_writeback_range`]) or excludes it with its own
    /// lock, as Linux `truncate_inode_pages_range` waits on each folio.
    ///
    /// A folio dropped while still dirty is a cancelled writeback: its
    /// bytes never reach disk, so they count in the removing task's
    /// `cancelled_write_bytes` (Linux charges the truncator, per folio, at
    /// page granularity — the cache records dirtiness, not the dirtier).
    /// Truncate/punch callers normally write back first, so this fires
    /// only for pages dirtied after the writeback (a failed write, a
    /// concurrent fault) or dropped at inode eviction without a sync.
    pub fn remove_range(&self, fs_id: u32, inode: u64, first_page: u64, end_page: u64) -> usize {
        self.remove_folios(fs_id, inode, first_page, end_page).0
    }

    /// [`Self::remove_range`], and the folios as [`Self::invalidate_folios`] has
    /// them.
    fn remove_folios(
        &self,
        fs_id: u32,
        inode: u64,
        first_page: u64,
        end_page: u64,
    ) -> (usize, MappedFolios) {
        let mut mapped = MappedFolios::new();
        if first_page >= end_page {
            return (0, mapped);
        }
        let lo = PageKey {
            fs_id,
            inode,
            page_off: first_page,
        };
        let hi = PageKey {
            fs_id,
            inode,
            page_off: end_page,
        };
        let mut dropped = 0;
        let mut cancelled_pages = 0;
        let mut walk = self.walk_folios(lo, hi);
        while !walk.done {
            let mut wake: Vec<TcbChunks<Waker>> = Vec::with_capacity(WALK_STEP);
            let mut removed: Vec<TcbArc<CacheFolio>> = Vec::with_capacity(WALK_STEP);
            mapped.reserve(WALK_STEP);
            let mut g = self.inner.lock();
            walk.take(g.folios.range(walk.next..walk.hi).map(|(key, _)| key));
            for key in walk.keys.drain(..) {
                let Some(slot) = g.folios.remove(&key) else {
                    continue;
                };
                mapped.extend(slot.mapped_folio().map(|folio| (key.page_off, folio)));
                let (folio, untagged) = g.untag(key, slot.state);
                if let Some(folio) = folio {
                    let pages = Self::account_removed(&mut g, &folio);
                    dropped += pages;
                    if untagged.was_dirty {
                        // `folio_account_cleaned`.
                        if let Some(bdi) = self.bdi.get() {
                            writeback::account_cleaned(bdi, folio.place());
                        }
                        cancelled_pages += pages;
                    }
                    removed.push(folio);
                }
                wake.push(untagged.waiters);
            }
            // What reclaim took of the range earlier is not to come back either.
            g.file_of(lo).forget(first_page, end_page);
            g.drop_stale_entries(removed.len());
            drop(g);
            // Frames return to the buddy (when last referenced) outside the lock.
            drop(removed);
            for w in wake.into_iter().flatten() {
                w.wake();
            }
        }
        if cancelled_pages > 0 {
            // Charge the cancellation to the removing task, outside the
            // cache lock: the submitter lookup may take task-table locks.
            if let Some(owner) = narf_block::stats::current_submitter() {
                owner.add_cancelled_write_bytes((cancelled_pages * PAGE_SIZE) as u64);
            }
        }
        (dropped, mapped)
    }

    /// Drop the CLEAN folios of `(fs_id, inode)` overlapping pages
    /// `[first_page, end_page)` that nobody but the cache holds — the
    /// `RWF_DONTCACHE` "dropbehind" (`folio_end_dropbehind` invalidates a
    /// clean folio once its I/O is done, but leaves a mapped one alone).
    /// Dirty, mapped or otherwise referenced folios and fills stay, exactly
    /// as reclaim would leave them. Returns the base pages dropped.
    pub fn drop_clean_range(
        &self,
        fs_id: u32,
        inode: u64,
        first_page: u64,
        end_page: u64,
    ) -> usize {
        if first_page >= end_page {
            return 0;
        }
        let lo = PageKey {
            fs_id,
            inode,
            page_off: first_page,
        };
        let hi = PageKey {
            fs_id,
            inode,
            page_off: end_page,
        };
        let mut dropped = 0;
        let mut walk = self.walk_folios(lo, hi);
        while !walk.done {
            let mut removed: Vec<TcbArc<CacheFolio>> = Vec::with_capacity(WALK_STEP);
            let mut g = self.inner.lock();
            walk.take(g.folios.range(walk.next..walk.hi).map(|(key, _)| key));
            for key in walk.keys.drain(..) {
                let slot = g.folios.get(&key);
                if !slot.is_some_and(|slot| Self::evictable(slot, usize::MAX)) {
                    continue;
                }
                if let Some(SlotState::Resident { folio, .. }) =
                    g.folios.remove(&key).map(|slot| slot.state)
                {
                    dropped += Self::account_removed(&mut g, &folio);
                    removed.push(folio);
                }
            }
            g.drop_stale_entries(removed.len());
            drop(g);
            // Frames return to the buddy outside the lock.
            drop(removed);
        }
        dropped
    }

    /// Invalidate every resident page and in-flight fill.
    pub fn clear(&self) {
        // The whole index at once, for there are as many folios as programs
        // made; what each needs is done with the lock free.
        let mut left = Inner::new();
        {
            let mut inner = self.inner.lock();
            // The files are the same as before.
            left.id = inner.id;
            core::mem::swap(&mut *inner, &mut left);
        }
        for (key, slot) in core::mem::take(&mut left.folios) {
            // The folio's frames return to the buddy here.
            let (folio, untagged) = left.untag(key, slot.state);
            if let Some(folio) = folio {
                Self::account_removed(&mut left, &folio);
                if let (true, Some(bdi)) = (untagged.was_dirty, self.bdi.get()) {
                    writeback::account_cleaned(bdi, folio.place());
                }
            }
            for waiter in untagged.waiters {
                waiter.wake();
            }
        }
    }

    /// Entries of the CLOCK rings, stale ones included.
    #[doc(hidden)]
    pub fn __clock_len_for_test(&self) -> usize {
        self.inner.lock().clock.len()
    }

    /// Number of clean (evictable) resident pages — what this cache can
    /// hand back to memory reclaim without a writeback. This is the
    /// shrinker `count`; a contended cache reports 0 (see module docs).
    pub fn reclaimable(&self) -> usize {
        let Some(g) = self.inner.try_lock() else {
            return 0;
        };
        g.folios
            .values()
            .filter(|slot| Self::evictable(slot, usize::MAX))
            .map(Slot::pages)
            .sum()
    }

    /// Evict up to `nr` clean pages charged to memory cgroup `memcg` or to one
    /// below it (0: to any or none), in CLOCK order, and return the number evicted
    /// and whether there were dirty ones.
    ///
    /// There is no list per cgroup, so the clock hand passes over the pages of
    /// others, which it leaves as they are. It passes over a part of the cache
    /// that grows as `priority` falls to 0, the whole of it, where recent use
    /// no longer spares a page either. The lock is dropped around every
    /// evicted folio's drop, and at least every chunk of the walk.
    pub fn shrink_memcg(&self, memcg: u32, nr: usize, priority: u32) -> FileReclaimed {
        self.shrink_memcg_for(&ReclaimCtx::for_memcg(memcg, nr), nr, priority)
    }

    /// [`Self::shrink_memcg`] for a pass of reclaim, with the cgroup and the node of
    /// `ctx`.
    fn shrink_memcg_for(&self, ctx: &ReclaimCtx, nr: usize, priority: u32) -> FileReclaimed {
        let mut total = FileReclaimed::default();
        let mut tally = ReclaimTally::new(ctx, true);
        let memcg = ctx.memcg as u32;
        let Some(nodes) = self.inner.try_lock().map(|g| g.clock.of(ctx.node)) else {
            return total;
        };
        for node in nodes {
            if total.freed >= nr {
                break;
            }
            let here = self.shrink_ring(node, memcg, nr - total.freed, priority, &mut tally);
            total.freed += here.freed;
            total.dirty |= here.dirty;
        }
        total
    }

    /// [`Self::shrink_memcg`] for the ring of one node.
    fn shrink_ring(
        &self,
        node: usize,
        memcg: u32,
        nr: usize,
        priority: u32,
        tally: &mut ReclaimTally,
    ) -> FileReclaimed {
        /// Entries looked at under one hold of the lock.
        const CHUNK: usize = 512;
        let mut freed = 0;
        let mut dirty = false;
        let mut left = None;
        while freed < nr && left != Some(0) {
            // One eviction per lock hold: the evicted slot is dropped
            // after unlocking, since dropping it returns its frames to
            // the buddy. The scan budget (`left`) and the clock hand
            // persist across holds, so the walk is unchanged.
            let mut evicted = None;
            {
                let Some(mut guard) = self.inner.try_lock() else {
                    break;
                };
                let g = &mut *guard;
                let len = g.clock.nodes.get(node).map_or(0, Clock::len);
                let scan = left.get_or_insert_with(|| {
                    (len >> (2 * priority).min(usize::BITS - 1)).max(len.min(8 * CHUNK))
                });
                for _ in 0..CHUNK.min(*scan) {
                    *scan -= 1;
                    let ring = g.clock.nodes.get_mut(node);
                    let Some((key, queued)) = ring.and_then(Clock::pop_front) else {
                        *scan = 0;
                        break;
                    };
                    let slot = g.folios.get_mut(&key);
                    let Some(slot) = slot.filter(|slot| slot.queued == queued) else {
                        continue; // stale, as in `evict_one_cold_clean`
                    };
                    let SlotState::Resident {
                        folio,
                        dirty: to_write,
                        writeback,
                        ..
                    } = &slot.state
                    else {
                        continue;
                    };
                    let within = |folio: &CacheFolio| {
                        memcg == 0
                            || narf_memory::memcg::frame_within(folio.frame.start_address(), memcg)
                    };
                    let within = within(folio);
                    dirty |= within && (*to_write || *writeback);
                    if within {
                        slot.met_by(tally);
                    }
                    let takes = within && Self::evictable(slot, nr - freed);
                    if takes && (priority == 0 || !Self::stays(slot, memcg)) {
                        let (pages, slot) = Self::evict(g, key, tally);
                        evicted = slot;
                        freed += pages;
                        break;
                    }
                    g.clock.push(node, key, queued);
                }
            }
            drop(evicted);
        }
        FileReclaimed { freed, dirty }
    }

    /// Evict up to `nr` cold, clean pages in CLOCK order and return the
    /// number actually evicted. Dirty pages are never touched. This is the
    /// shrinker `scan`: memory reclaim calls it under pressure. Allocation-
    /// free, and it only `try_lock`s the cache — a contended cache is
    /// skipped this round rather than spun on (see module docs). One
    /// eviction per lock hold, dropped outside the lock: the folio is
    /// solely cache-owned, so its drop returns frames to the buddy.
    pub fn shrink(&self, nr: usize) -> usize {
        self.shrink_for(&ReclaimCtx::global(nr), nr)
    }

    /// [`Self::shrink`] for a pass of reclaim: with a node in `ctx`, the pages that
    /// lie there.
    pub(crate) fn shrink_for(&self, ctx: &ReclaimCtx, nr: usize) -> usize {
        // Dirty or mapped folios in one window say nothing about those behind
        // them. Bounded, since the cache's lock is held per window.
        const MAX_EMPTY_WINDOWS: usize = 16;
        let mut freed = 0;
        let mut tally = ReclaimTally::new(ctx, true);
        let Some(nodes) = self.inner.try_lock().map(|g| g.clock.of(ctx.node)) else {
            return freed;
        };
        for node in nodes {
            let mut windows = None;
            while freed < nr {
                let evicted = {
                    let Some(mut g) = self.inner.try_lock() else {
                        return freed;
                    };
                    let len = g.clock.nodes.get(node).map_or(0, Clock::len);
                    let windows =
                        windows.get_or_insert_with(|| (len / 128 + 1).min(MAX_EMPTY_WINDOWS));
                    if *windows == 0 || len == 0 {
                        break;
                    }
                    let evicted = Self::evict_one_cold_clean(&mut g, node, nr - freed, &mut tally);
                    if evicted.0 == 0 {
                        *windows -= 1;
                    }
                    evicted
                };
                let (pages, slot) = evicted;
                drop(slot);
                freed += pages;
            }
        }
        freed
    }
}

impl Default for PageCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PageCache {
    /// The folios go with the cache: take them out of the global counters.
    fn drop(&mut self) {
        self.clear();
    }
}

/// `folio_wait_writeback`: resolves once the folio at `key` is not under
/// writeback (or is gone). The waker is registered under the lock every
/// writeback transition takes, so a wake cannot be missed.
struct WaitWriteback<'a> {
    cache: &'a PageCache,
    key: PageKey,
}

impl Future for WaitWriteback<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut g = self.cache.inner.lock();
        match g.folios.get_mut(&self.key).map(|slot| &mut slot.state) {
            Some(SlotState::Resident {
                writeback: true,
                wb_waiters,
                ..
            }) => {
                if !wb_waiters.iter().any(|w| w.will_wake(cx.waker())) {
                    wb_waiters.push(cx.waker().clone());
                }
                Poll::Pending
            }
            _ => Poll::Ready(()),
        }
    }
}

/// Owner of one fill ticket. Dropping it without publishing (fill error,
/// allocation failure, or the filling future itself being dropped) removes
/// the ticket and wakes its waiters, so a cancelled fill can never strand
/// them.
struct FillTicket<'a> {
    cache: &'a PageCache,
    head: PageKey,
    ticket: u64,
}

impl FillTicket<'_> {
    fn publish(self, made_for: MadeFor, folio: TcbArc<CacheFolio>) -> bool {
        let this = core::mem::ManuallyDrop::new(self);
        this.cache.publish(made_for, this.head, this.ticket, folio)
    }
}

impl Drop for FillTicket<'_> {
    fn drop(&mut self) {
        self.cache.abort_fill(self.head, self.ticket);
    }
}

/// Parks until fill ticket `ticket` at `head` is published, aborted, or
/// invalidated. Readiness is re-derived from the index on every poll, so a
/// spurious wake is harmless and a missed one is impossible: the waker is
/// registered under the same lock that every ticket transition takes.
struct WaitForFill<'a> {
    cache: &'a PageCache,
    head: PageKey,
    ticket: u64,
}

impl Future for WaitForFill<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut g = self.cache.inner.lock();
        match g.folios.get_mut(&self.head).map(|slot| &mut slot.state) {
            Some(SlotState::Filling {
                ticket, waiters, ..
            }) if *ticket == self.ticket => {
                if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
                    waiters.push(cx.waker().clone());
                }
                Poll::Pending
            }
            _ => Poll::Ready(()),
        }
    }
}

/// One inode's page cache — Linux `struct address_space`: the single set of
/// folios through which `read(2)`, `write(2)` and every `MAP_SHARED` mapping
/// of the inode see its bytes. The filesystem keeps exactly one per
/// in-memory inode.
///
/// Folios here are updated in place (a `write(2)` copies into the cached
/// folio; a user mapping stores into it directly), so this facade never hands
/// out `&[u8]` views: bytes move only by copy through [`FileFolio`].
///
/// Built [`Self::with_host`], the mapping belongs to an inode with
/// writeback state: dirtying a page queues the inode for the flusher, and
/// the filesystem's `->writepages` walks the dirty pages with
/// [`Self::writeback_iter`].
#[derive(Clone, Debug)]
pub struct FileMapping {
    cache: TcbArc<PageCache>,
    fs_id: u32,
    inode: u64,
    /// `mapping->host`, for a mapping whose dirty pages the flusher writes.
    host: Option<TcbArc<WbInode>>,
}

impl FileMapping {
    /// A mapping over `cache` for `inode`, which must not be 0 (the block
    /// device mapping's key). Its dirty pages are written only when the
    /// filesystem collects them itself ([`Self::take_dirty`]).
    pub fn new(cache: TcbArc<PageCache>, fs_id: u32, inode: u64) -> Self {
        assert!(inode != 0, "inode 0 is the block-device mapping");
        Self {
            cache,
            fs_id,
            inode,
            host: None,
        }
    }

    /// The mapping of the inode `host` describes, over the cache, filesystem
    /// id and inode number `host` was created with. Dirtying one of its
    /// pages marks `host` dirty ([`WbInode::mark_dirty`] with
    /// [`I_DIRTY_PAGES`]), so background writeback finds it.
    pub fn with_host(host: TcbArc<WbInode>) -> Self {
        assert!(host.ino() != 0, "inode 0 is the block-device mapping");
        Self {
            cache: host.cache().clone(),
            fs_id: host.fs_id(),
            inode: host.ino(),
            host: Some(host),
        }
    }

    pub fn cache(&self) -> &TcbArc<PageCache> {
        &self.cache
    }

    /// `mapping->host`.
    pub fn host(&self) -> Option<&TcbArc<WbInode>> {
        self.host.as_ref()
    }

    fn key(&self, page: u64) -> PageKey {
        PageKey {
            fs_id: self.fs_id,
            inode: self.inode,
            page_off: page,
        }
    }

    fn wrap(folio: FolioRef, published: bool) -> FileFolio {
        FileFolio {
            page: folio.base.page_off + folio.page_index as u64,
            data: folio.data,
            offset: folio.page_index * PAGE_SIZE,
            published,
        }
    }

    /// File page `page`, read by `fill` on a miss (Linux `filemap_read_folio`
    /// with the filesystem's `->read_folio` as `fill`). See
    /// [`PageCache::get_or_fill`] for the protocol and errors.
    pub async fn get_or_fill<F, Fut>(&self, page: u64, fill: F) -> Result<FileFolio, FsError>
    where
        F: FnOnce(CacheFolio) -> Fut,
        Fut: Future<Output = Result<CacheFolio, FsError>>,
    {
        self.get_or_fill_for(MadeFor::Reading, page, fill).await
    }

    /// [`Self::get_or_fill`] by a write to the page (`FGP_WRITEBEGIN`): one that is made
    /// for that does not count as read again, whatever was there before.
    pub async fn get_or_fill_to_write<F, Fut>(
        &self,
        page: u64,
        fill: F,
    ) -> Result<FileFolio, FsError>
    where
        F: FnOnce(CacheFolio) -> Fut,
        Fut: Future<Output = Result<CacheFolio, FsError>>,
    {
        self.get_or_fill_for(MadeFor::Writing, page, fill).await
    }

    async fn get_or_fill_for<F, Fut>(
        &self,
        made_for: MadeFor,
        page: u64,
        fill: F,
    ) -> Result<FileFolio, FsError>
    where
        F: FnOnce(CacheFolio) -> Fut,
        Fut: Future<Output = Result<CacheFolio, FsError>>,
    {
        let cache = &self.cache;
        let filled = cache.get_or_fill_for(made_for, self.key(page), 0, fill);
        let filled = filled.await?;
        let published = filled.published();
        Ok(Self::wrap(filled.into_folio(), published))
    }

    /// Begin to fill the first run of missing pages in `[first, end)`, at most
    /// `most` of them, from one read of the caller's (Linux `->readahead`, where
    /// the pages are in the mapping, locked, before the read is issued). Whoever
    /// needs one of them waits for it. `None` if no page is missing, or there is
    /// no memory for one.
    pub fn start_fills(&self, first: u64, end: u64, most: usize) -> Option<PageFills> {
        if first >= end || most == 0 {
            return None;
        }
        let (start, tickets) = self.cache.start_fills(self.key(first), end, most);
        let mut fills = PageFills {
            mapping: self.clone(),
            first: start,
            tickets,
            folios: Vec::new(),
            made_for: MadeFor::Reading,
        };
        // The folios come from outside the lock, and those that there is no
        // memory for are left to whoever needs them.
        for _ in 0..fills.tickets.len() {
            match CacheFolio::alloc_zeroed() {
                Some(folio) => fills.folios.push(folio),
                None => break,
            }
        }
        let rest = fills.tickets.split_off(fills.folios.len());
        for (page, ticket) in (fills.end()..).zip(rest) {
            self.cache.abort_fill(self.key(page), ticket);
        }
        (!fills.folios.is_empty()).then_some(fills)
    }

    /// Wait for whoever fills page `page` now. `false` if nobody does.
    pub async fn wait_fill(&self, page: u64) -> bool {
        let filling = {
            let g = self.cache.inner.lock();
            PageCache::containing_key(&g, self.key(page)).and_then(|head| {
                match g.folios.get(&head)?.state {
                    SlotState::Filling { ticket, .. } => Some((head, ticket)),
                    SlotState::Resident { .. } => None,
                }
            })
        };
        let Some((head, ticket)) = filling else {
            return false;
        };
        let cache = &*self.cache;
        WaitForFill {
            cache,
            head,
            ticket,
        }
        .await;
        true
    }

    /// The resident page `page`, without filling.
    pub fn lookup(&self, page: u64) -> Option<FileFolio> {
        self.cache
            .lookup_folio(self.key(page))
            .map(|folio| Self::wrap(folio, true))
    }

    /// Mark the resident page `page` dirty (it owes a writeback and must
    /// not be reclaimed) — Linux `filemap_dirty_folio`: the folio is tagged
    /// and accounted, and a newly dirtied one marks the host inode
    /// [`I_DIRTY_PAGES`]. `false` when the page is not resident.
    ///
    /// A `write(2)` path follows the pages it dirtied with
    /// [`writeback::dirty_throttle::balance_dirty_pages_ratelimited`], once
    /// it holds no lock writeback needs.
    pub fn mark_dirty(&self, page: u64) -> bool {
        self.dirty_folio(page, None)
    }

    /// [`Self::mark_dirty`] of the page `folio`, if it is still the one in the
    /// cache: `false` if another one took its place, which does not have what was
    /// written to this one.
    pub fn mark_folio_dirty(&self, folio: &FileFolio) -> bool {
        self.dirty_folio(folio.page, Some(&TcbArc::downgrade(&folio.data)))
    }

    /// [`Self::mark_dirty`], restricted with `same` to one particular folio.
    fn dirty_folio(&self, page: u64, same: Option<&TcbWeak<CacheFolio>>) -> bool {
        match self.cache.set_dirty(self.key(page), same) {
            None => false,
            Some(newly) => {
                // The folio is tagged before the inode is marked: writeback
                // clears `I_DIRTY_PAGES` and then looks at the tags.
                if newly != 0 {
                    if let Some(host) = &self.host {
                        host.mark_dirty(I_DIRTY_PAGES);
                    }
                }
                true
            }
        }
    }

    /// Offer the published page `folio` of this mapping as `MAP_SHARED`
    /// backing and return its physical address (see
    /// [`FileFolio::mmap_frame`] for the alias it acquires). `anchor` is the
    /// mapped file's [`crate::FileOps::mmap_backing_identity`].
    ///
    /// For a mapping with a host this is Linux's shared file mapping with
    /// dirty accounting: the page is not dirtied here. Its PTE is writable
    /// only while it is dirty, the first store to a clean page dirties it
    /// through the write-notify fault, and writeback write-protects it again
    /// (see the module docs).
    pub fn mmap_frame(&self, folio: &FileFolio, anchor: usize) -> u64 {
        let owner = self.host.as_ref().map(|_| MappedOwner {
            mapping: self.clone(),
            page: folio.page,
            anchor,
        });
        let phys = folio.offer(owner);
        if self.host.is_some() {
            self.cache.set_mapped(self.key(folio.page), &folio.data);
        }
        phys
    }

    /// [`Self::mmap_frame`] for a page fault: `None` if `folio` is not the page in
    /// the cache any more. An invalidation from before the offer did not find it
    /// in the mapping, which would show the old data from then on. One that comes
    /// after it does. Linux holds the folio's lock until the PTE is there.
    pub fn mmap_cached_frame(&self, folio: &FileFolio, anchor: usize) -> Option<u64> {
        let phys = self.mmap_frame(folio, anchor);
        let same = TcbArc::downgrade(&folio.data);
        if self
            .cache
            .folio_dirty(self.key(folio.page), &same)
            .is_some()
        {
            return Some(phys);
        }
        release_mapped_folio(phys);
        None
    }

    /// `writeback_iter`: walk the dirty folios of this mapping that a
    /// `->writepages` call for `wbc` must write. See [`WritebackIter`].
    ///
    /// A mapping without a host inode has no writeback state to walk, so
    /// the iterator is empty — `->writepages` is only ever called on a
    /// hosted mapping, and a caller that walks one without a host has a
    /// bug (the filesystem forgot `with_host`), but it gets no folios
    /// rather than a panic in the writeback path.
    pub fn writeback_iter(&self) -> WritebackIter<'_> {
        WritebackIter {
            mapping: self,
            host: self.host.as_ref(),
            index: 0,
            end: 0,
            handed: None,
            started: false,
            saved_err: None,
            done: false,
        }
    }

    /// `folio_wait_writeback` over pages `[first_page, end_page)`: wait
    /// until none of them is under writeback. For a path about to free the
    /// blocks under those pages, or one that must not change a page while
    /// the device reads it.
    pub async fn wait_writeback_range(&self, first_page: u64, end_page: u64) {
        self.cache
            .wait_writeback_range(self.fs_id, self.inode, first_page, end_page)
            .await;
    }

    /// Whether any page in `[first_page, end_page)` is under writeback
    /// now; see [`PageCache::writeback_in_range`].
    pub fn writeback_in_range(&self, first_page: u64, end_page: u64) -> bool {
        self.cache
            .writeback_in_range(self.fs_id, self.inode, first_page, end_page)
    }

    /// Hand the dirty pages in `[first_page, end_page)` to writeback,
    /// clearing their dirty bits (re-mark on failure).
    pub fn take_dirty(&self, first_page: u64, end_page: u64) -> Vec<FileFolio> {
        self.cache
            .take_dirty(self.fs_id, self.inode, first_page, end_page)
            .into_iter()
            .map(|(_, folio)| Self::wrap(folio, true))
            .collect()
    }

    /// Drop every page from `first_page` on, dirty or not, and void fills of
    /// them — Linux `truncate_inode_pages`. Returns the pages dropped.
    pub fn remove_from(&self, first_page: u64) -> usize {
        self.cache
            .remove_range(self.fs_id, self.inode, first_page, u64::MAX)
    }

    /// Drop the pages `[first_page, end_page)`, dirty or not, and void fills
    /// of them — Linux `truncate_inode_pages_range`, for a hole punched in
    /// the middle of a file. Returns the pages dropped.
    pub fn remove_range(&self, first_page: u64, end_page: u64) -> usize {
        self.cache
            .remove_range(self.fs_id, self.inode, first_page, end_page)
    }

    /// Take `folios`, which are out of the cache, away from user mappings. Call
    /// it without a spinlock.
    fn unmap_folios(folios: &[(u64, TcbArc<CacheFolio>)]) {
        let Some(hook) = unmap_hook().filter(|_| !folios.is_empty()) else {
            return;
        };
        let mut anchor = None;
        let mut pages = Vec::new();
        for (page, folio) in folios {
            let base = folio.frame.start_address().raw();
            for index in 0..folio.page_count() as u64 {
                let phys = base + index * PAGE_SIZE as u64;
                let mapped = MAPPED_FILE_FOLIOS.lock();
                let entry = mapped.get(&phys).filter(|entry| entry.aliases != 0);
                if let Some(owner) = entry.and_then(|entry| entry.owner.as_ref()) {
                    anchor = Some(owner.anchor);
                    pages.push(((page + index) * PAGE_SIZE as u64, phys));
                }
            }
        }
        if let Some(anchor) = anchor {
            hook(anchor, &pages);
        }
    }

    /// The pages `[first_page, end_page)` are out of date: drop the clean ones,
    /// from user mappings too, and void fills of them (Linux
    /// `invalidate_inode_pages2_range`). A page that still owes a writeback, or
    /// is under one, stays, for it is newer than what is written over.
    pub fn invalidate_range(&self, first_page: u64, end_page: u64) -> usize {
        let (dropped, mapped) =
            (self.cache).invalidate_folios(self.fs_id, self.inode, first_page, end_page);
        Self::unmap_folios(&mapped);
        dropped
    }

    /// [`Self::remove_range`] that takes the pages from user mappings too (Linux
    /// `truncate_pagecache_range`).
    pub fn truncate_range(&self, first_page: u64, end_page: u64) -> usize {
        let (dropped, mapped) =
            (self.cache).remove_folios(self.fs_id, self.inode, first_page, end_page);
        Self::unmap_folios(&mapped);
        dropped
    }

    /// Drop the clean, unreferenced pages of `[first_page, end_page)` (see
    /// [`PageCache::drop_clean_range`]): `RWF_DONTCACHE`'s dropbehind.
    pub fn drop_clean_range(&self, first_page: u64, end_page: u64) -> usize {
        self.cache
            .drop_clean_range(self.fs_id, self.inode, first_page, end_page)
    }
}

/// Successive pages of a [`FileMapping`] that one read is to fill
/// ([`FileMapping::start_fills`]). Dropped, it leaves those that it did not
/// publish to the next who needs them.
#[derive(Debug)]
pub struct PageFills {
    mapping: FileMapping,
    first: u64,
    tickets: Vec<u64>,
    folios: Vec<CacheFolio>,
    made_for: MadeFor,
}

impl PageFills {
    /// The pages are for a write, as with [`FileMapping::get_or_fill_to_write`].
    pub fn for_write(mut self) -> Self {
        self.made_for = MadeFor::Writing;
        self
    }

    /// The first page.
    pub fn first(&self) -> u64 {
        self.first
    }

    /// The page after the last.
    pub fn end(&self) -> u64 {
        self.first + self.folios.len() as u64
    }

    /// The bytes of the pages.
    pub fn size(&self) -> usize {
        self.folios.len() * PAGE_SIZE
    }

    /// The read is over and brought `data`. What it does not reach to is zeroes.
    /// A page that was invalidated since the fill began is not published.
    pub fn publish(mut self, data: &[u8]) {
        let first = self.first;
        let folios = core::mem::take(&mut self.folios);
        let tickets = core::mem::take(&mut self.tickets);
        for (index, (mut folio, ticket)) in folios.into_iter().zip(tickets).enumerate() {
            let at = index * PAGE_SIZE;
            if let Some(bytes) = data.get(at..data.len().min(at + PAGE_SIZE)) {
                folio[..bytes.len()].copy_from_slice(bytes);
            }
            let key = self.mapping.key(first + index as u64);
            let cache = &self.mapping.cache;
            cache.publish(self.made_for, key, ticket, TcbArc::new(folio));
        }
    }
}

impl Drop for PageFills {
    fn drop(&mut self) {
        for (page, ticket) in (self.first..).zip(self.tickets.iter().copied()) {
            self.mapping
                .cache
                .abort_fill(self.mapping.key(page), ticket);
        }
    }
}

/// A retained page of a [`FileMapping`]. The bytes are shared with every
/// other reader, writer and mapping of the file and may change at any time,
/// so they are only ever copied: there is no `&[u8]` view of them.
#[derive(Clone, Debug)]
pub struct FileFolio {
    page: u64,
    data: TcbArc<CacheFolio>,
    /// Byte offset of this page within `data`.
    offset: usize,
    published: bool,
}

impl FileFolio {
    /// The file page index.
    pub const fn page(&self) -> u64 {
        self.page
    }

    /// See [`Filled::published`]: `false` means this caller's own fill was
    /// invalidated while it read, so these bytes are a private, uncached
    /// snapshot — fine to return from one `read(2)`, never to update in
    /// place or to map.
    pub const fn published(&self) -> bool {
        self.published
    }

    /// Offer this published cache page as borrowed `MAP_SHARED` backing,
    /// acquire the alias reference consumed by the demand-fault path, and
    /// return its physical address. Memory calls [`release_mapped_folio`] if
    /// publication fails and again when a published PTE is unmapped, keeping
    /// the canonical cache folio alive and unreclaimable for exactly the PTE
    /// lifetime.
    ///
    /// Stores through a mapping made this way are not tracked: the caller
    /// keeps the page dirty itself. A mapping with writeback offers its
    /// pages through [`FileMapping::mmap_frame`].
    pub fn mmap_frame(&self) -> u64 {
        self.offer(None)
    }

    /// [`Self::mmap_frame`], recording `owner` as the page's tracked owner
    /// if it has none yet.
    fn offer(&self, mut owner: Option<MappedOwner>) -> u64 {
        assert!(self.published, "cannot map an unpublished file folio");
        let phys = self.data.frame.start_address().raw() + self.offset as u64;
        let weak = TcbArc::downgrade(&self.data);
        {
            let mut mapped = MAPPED_FILE_FOLIOS.lock();
            match mapped.get_mut(&phys) {
                Some(entry) => {
                    assert!(
                        entry.folio.ptr_eq(&weak),
                        "two live file folios claim one physical page"
                    );
                    entry.aliases = entry
                        .aliases
                        .checked_add(1)
                        .expect("mapped file-folio alias count overflowed");
                    if entry.hold.is_none() {
                        self.data.count_mapped(1);
                        entry.hold = Some(self.data.clone());
                    }
                    if entry.owner.is_none() {
                        entry.owner = owner.take();
                    }
                }
                None => {
                    self.data.count_mapped(1);
                    mapped.insert(
                        phys,
                        MappedFileFolio {
                            folio: weak,
                            hold: Some(self.data.clone()),
                            aliases: 1,
                            owner: owner.take(),
                        },
                    );
                }
            }
        }
        // An owner the entry did not need names its mapping: not dropped
        // under the registry lock.
        drop(owner);
        phys
    }

    fn ptr(&self, offset: usize, len: usize) -> *mut u8 {
        let end = offset.checked_add(len).expect("file folio range overflow");
        assert!(end <= PAGE_SIZE, "file folio access past its page");
        // SAFETY: `data` keeps the frame run alive; `self.offset + end` is
        // within it (one page at a page-aligned offset of the folio).
        unsafe {
            self.data
                .frame
                .start_address()
                .kernel_mut_ptr::<u8>()
                .add(self.offset + offset)
        }
    }

    /// Copy `dst.len()` bytes at `offset` within the page out.
    pub fn read(&self, offset: usize, dst: &mut [u8]) {
        let src = self.ptr(offset, dst.len());
        // SAFETY: `ptr` bounds-checked the range inside the retained frame.
        // The bytes are shared memory (other writers, user mappings): no
        // Rust reference to them exists, and a racing store yields some mix
        // of old and new bytes exactly as on Linux.
        unsafe { core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) }
    }

    /// Copy `src` into the page at `offset` — the in-place update `write(2)`
    /// makes to the cache's copy. Only meaningful on a published folio.
    pub fn write(&self, offset: usize, src: &[u8]) {
        let dst = self.ptr(offset, src.len());
        // SAFETY: as `read`; the caller serialises writers of the file.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) }
        self.written();
    }

    /// The page has new bytes, which a program may run (`flush_dcache_folio`).
    fn written(&self) {
        let phys = self.data.frame.start_address().raw() + self.offset as u64;
        narf_memory::icache::flush_dcache_page(narf_memory::PhysAddr::new(phys));
    }

    /// Zero `len` bytes at `offset` (Linux `folio_zero_range`).
    pub fn zero(&self, offset: usize, len: usize) {
        let dst = self.ptr(offset, len);
        // SAFETY: as `write`.
        unsafe { core::ptr::write_bytes(dst, 0, len) }
        self.written();
    }
}

/// Linux `writeback_iter`: the dirty folios of one mapping that a
/// `->writepages` call must write, in file order.
///
/// ```ignore
/// fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
///     Box::pin(async move {
///         let mut iter = self.mapping.writeback_iter();
///         let mut error = Ok(());
///         while let Some(folio) = iter.next(wbc, &mut error).await {
///             error = self.write_folio(&folio).await;
///             folio.end(error);
///         }
///         error
///     })
/// }
/// ```
///
/// [`Self::next`] applies what `wbc` asks for: the byte range, or with
/// `range_cyclic` the place the last pass stopped; `nr_to_write`; under
/// [`WbSyncMode::All`] or `tagged_writepages`, only the folios dirty when
/// the walk began; and under [`WbSyncMode::All`], waiting for a folio that
/// is already under writeback rather than skipping it.
#[derive(Debug)]
pub struct WritebackIter<'a> {
    mapping: &'a FileMapping,
    host: Option<&'a TcbArc<WbInode>>,
    /// The next page to look at.
    index: u64,
    /// The last page of the walk, inclusive.
    end: u64,
    /// Head page and page count of the folio handed out last, still to be
    /// charged to `nr_to_write`.
    handed: Option<(u64, usize)>,
    started: bool,
    /// The first error of an integrity walk, which goes on to the end.
    saved_err: Option<FsError>,
    done: bool,
}

impl WritebackIter<'_> {
    /// The next folio to write, or `None` when the walk is over.
    ///
    /// `error` carries the result of writing the previous folio in, as
    /// Linux `writeback_iter`'s `*error` does. A memory-cleaning walk
    /// ([`WbSyncMode::None`]) ends at the first error or once `nr_to_write`
    /// is used up; an integrity walk writes every folio it set out to and
    /// keeps the first error. When `None` is returned `error` holds the
    /// result `->writepages` should return.
    ///
    /// The folio returned is under writeback and no longer dirty, and its
    /// user mappings are write-protected. The filesystem writes its bytes —
    /// which `write(2)` may still change, so a filesystem that checksums
    /// data snapshots them first — and then calls [`WritebackFolio::end`],
    /// at once or, to batch folios into one I/O, later.
    pub async fn next(
        &mut self,
        wbc: &mut WritebackControl,
        error: &mut Result<(), FsError>,
    ) -> Option<WritebackFolio> {
        if self.done {
            return None;
        }
        // A mapping without a host inode has no writeback state to walk:
        // the iterator is empty (see `FileMapping::writeback_iter`).
        let host = self.host?;
        let cache = &self.mapping.cache;
        let (fs_id, inode) = (self.mapping.fs_id, self.mapping.inode);
        let integrity = wbc.sync_mode == WbSyncMode::All;
        let tagged = integrity || wbc.tagged_writepages;
        match self.handed.take() {
            Some((head, pages)) => {
                wbc.nr_to_write = wbc.nr_to_write.saturating_sub(pages as i64);
                if integrity {
                    // Keep going until every tagged folio is written, even
                    // past `nr_to_write` or an error; report the first.
                    if let Err(failed) = *error {
                        self.saved_err.get_or_insert(failed);
                    }
                } else if error.is_err() || wbc.nr_to_write <= 0 {
                    if wbc.range_cyclic {
                        host.set_writeback_index(head + pages as u64);
                    }
                    self.done = true;
                    return None;
                }
            }
            None if !self.started => {
                self.started = true;
                *error = Ok(());
                // A cyclic walk continues where the last one stopped and
                // runs to the end of the file; it does not wrap, so a pass
                // never waits on a folio it holds itself.
                if wbc.range_cyclic {
                    self.index = host.writeback_index();
                    self.end = u64::MAX;
                } else {
                    self.index = wbc.range_start / PAGE_SIZE as u64;
                    self.end = wbc.range_end / PAGE_SIZE as u64;
                }
                if tagged {
                    cache.tag_for_writeback(fs_id, inode, self.index, self.end);
                }
            }
            None => {}
        }
        loop {
            match cache.writeback_get(fs_id, inode, self.index, self.end, tagged, integrity) {
                WritebackGet::Done => {
                    if wbc.range_cyclic {
                        host.set_writeback_index(0);
                    }
                    *error = self.saved_err.map_or(Ok(()), Err);
                    self.done = true;
                    return None;
                }
                WritebackGet::Busy(key) => {
                    // `folio_wait_writeback`, then look at it again.
                    WaitWriteback { cache, key }.await;
                    self.index = key.page_off;
                }
                WritebackGet::Got { key, folio, mapped } => {
                    let pages = folio.page_count();
                    self.index = key.page_off.saturating_add(pages as u64);
                    self.handed = Some((key.page_off, pages));
                    let folio = WritebackFolio {
                        mapping: self.mapping.clone(),
                        key,
                        data: folio,
                        mapped,
                        ended: false,
                    };
                    if mapped {
                        folio.mkclean();
                    }
                    return Some(folio);
                }
            }
        }
    }
}

/// A folio under writeback, from [`WritebackIter::next`]: Linux's folio
/// between `folio_start_writeback` and `folio_end_writeback`. Dropped without
/// [`Self::end`] (a cancelled `->writepages`), it is made dirty again.
#[derive(Debug)]
pub struct WritebackFolio {
    mapping: FileMapping,
    key: PageKey,
    data: TcbArc<CacheFolio>,
    mapped: bool,
    ended: bool,
}

impl WritebackFolio {
    /// The first file page of the folio.
    pub fn page(&self) -> u64 {
        self.key.page_off
    }

    /// The number of pages in the folio.
    pub fn pages(&self) -> usize {
        self.data.page_count()
    }

    /// Whether the folio was ever handed to a user mapping
    /// ([`FileMapping::mmap_frame`]), so it may hold bytes stored through
    /// one rather than by `write(2)`. A filesystem that allocates blocks in
    /// `write` still has to allocate under such a folio here, as Linux
    /// `block_page_mkwrite` does at the write fault.
    pub fn mapped(&self) -> bool {
        self.mapped
    }

    /// Page `index` (from 0) of the folio.
    pub fn folio(&self, index: usize) -> FileFolio {
        assert!(index < self.pages(), "page index past the folio");
        FileFolio {
            page: self.key.page_off + index as u64,
            data: self.data.clone(),
            offset: index * PAGE_SIZE,
            published: true,
        }
    }

    /// `folio_mkclean`: the dirty flag is clear, so a PTE installed from
    /// here on is read-only; have the existing ones re-installed. A store
    /// after this faults and dirties the folio again.
    fn mkclean(&self) {
        let Some(hook) = mkclean_hook() else {
            return;
        };
        let base = self.data.frame.start_address().raw();
        for index in 0..self.pages() {
            let phys = base + (index * PAGE_SIZE) as u64;
            let anchor = {
                let mapped = MAPPED_FILE_FOLIOS.lock();
                mapped
                    .get(&phys)
                    .filter(|entry| entry.aliases != 0)
                    .and_then(|entry| entry.owner.as_ref())
                    .map(|owner| owner.anchor)
            };
            if let Some(anchor) = anchor {
                let offset = (self.key.page_off + index as u64) * PAGE_SIZE as u64;
                hook(anchor, offset, phys);
            }
        }
    }

    fn finish(&mut self, redirty: bool) {
        if core::mem::replace(&mut self.ended, true) {
            return;
        }
        self.mapping
            .cache
            .writeback_end(self.key, &self.data, redirty);
        if redirty {
            if let Some(host) = &self.mapping.host {
                host.mark_dirty(I_DIRTY_PAGES);
            }
        }
    }

    /// `folio_end_writeback`: the write of this folio finished with
    /// `result`. A failure is recorded on the mapping (`mapping_set_error`)
    /// for the next `fsync` to report; the folio stays clean, as on Linux —
    /// writeback does not retry a failed write for ever.
    pub fn end(mut self, result: Result<(), FsError>) {
        if let (Err(error), Some(host)) = (result, &self.mapping.host) {
            host.set_error(error);
        }
        self.finish(false);
    }

    /// `folio_redirty_for_writepage`: the folio could not be written now.
    /// It is dirty again, counted in `wbc.pages_skipped`, and a later pass
    /// retries it.
    pub fn redirty(mut self, wbc: &mut WritebackControl) {
        wbc.pages_skipped = wbc.pages_skipped.saturating_add(self.pages() as i64);
        self.finish(true);
    }
}

impl Drop for WritebackFolio {
    fn drop(&mut self) {
        self.finish(true);
    }
}

/// A filesystem's block-device mapping (Linux: the `bdev` inode's
/// `address_space`, inode 0 of [`PageKey`]): metadata blocks keyed by device
/// page. Folios published here are never modified in place — a device write
/// invalidates the pages it covers — so zero-copy `&[u8]` views
/// ([`FolioRef`], [`FolioSlice`]) of them are sound.
#[derive(Clone, Debug)]
pub struct BlockMapping {
    cache: TcbArc<PageCache>,
    fs_id: u32,
}

impl BlockMapping {
    pub fn new(cache: TcbArc<PageCache>, fs_id: u32) -> Self {
        Self { cache, fs_id }
    }

    pub fn cache(&self) -> &TcbArc<PageCache> {
        &self.cache
    }

    fn key(&self, page: u64) -> PageKey {
        PageKey {
            fs_id: self.fs_id,
            inode: 0,
            page_off: page,
        }
    }

    /// The device page `page`, read through `fill` on a miss. See
    /// [`PageCache::get_or_fill`].
    pub async fn get_or_fill<F, Fut>(&self, page: u64, fill: F) -> Result<Filled, FsError>
    where
        F: FnOnce(CacheFolio) -> Fut,
        Fut: Future<Output = Result<CacheFolio, FsError>>,
    {
        self.cache.get_or_fill(self.key(page), 0, fill).await
    }

    /// The resident device page `page`, without filling.
    pub fn lookup(&self, page: u64) -> Option<FolioRef> {
        self.cache.lookup_folio(self.key(page))
    }

    /// The device pages `[first_page, end_page)` changed on disk: drop them
    /// and void any fill of them (see [`PageCache::invalidate_range`]).
    pub fn invalidate(&self, first_page: u64, end_page: u64) -> usize {
        self.cache
            .invalidate_range(self.fs_id, 0, first_page, end_page)
    }
}
