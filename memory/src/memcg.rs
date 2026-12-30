// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/memcontrol.c (try_charge_memcg, reclaim_high,
// __mem_cgroup_try_charge_swap), mm/vmscan.c (try_to_free_mem_cgroup_pages).

//! Reclaim for one memory cgroup, and the swap its pages take.
//!
//! The cgroupfs memory controller owns the hierarchy and the counters; it
//! installs [`MemcgOps`]. This module takes pages back from a cgroup:
//! [`reclaim`] swaps out anonymous memory and drops clean page cache that is
//! charged to the cgroup or to one below it.
//!
//! A charge is made with allocator or address-space locks held, so a charge
//! over a limit cannot reclaim in place. It leaves a request. Once the task has let go
//! of its locks it takes pages back there itself ([`reclaim_where_full`]); if that
//! does not do, it waits for the kswapd of its node, which works the request off
//! ([`take_requests`]) before it completes the task's ticket. Only when that gets
//! nowhere is the cgroup's OOM killer asked, as `try_charge_memcg` does in the order
//! reclaim, retry, OOM.
//!
//! Without the `cgroup` feature nobody installs the operations, and every
//! function here does nothing.

use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use crate::frame::{node_for_phys, MAX_NUMA_NODES, PAGE_SIZE};
use crate::kmem::KernelItem;
use crate::reclaim::{ReclaimCtx, ReclaimFlags, ReclaimTicket};
use crate::vmscan::Reclaimed;
use crate::vmstat::VmEvent;
use crate::PhysAddr;

/// Usage and limits of one cgroup, in bytes; `u64::MAX` is no limit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemcgUsage {
    /// `memory.current`.
    pub current: u64,
    /// `memory.high`.
    pub high: u64,
    /// `memory.max`.
    pub max: u64,
    /// Page cache charged here and below, tmpfs not counted.
    pub file: u64,
}

/// What the memory controller provides. Cgroups go by their
/// [`MemcgId`](crate::cgroup_charge::MemcgId); an id whose cgroup is gone has
/// no usage, members or pages. None of these may sleep, allocate or call back
/// into this module.
#[derive(Debug)]
pub struct MemcgOps {
    /// Whether cgroup `inner` is `outer` or below it.
    pub within: fn(inner: u32, outer: u32) -> bool,
    /// Whether process `pid` is in cgroup `id` or below it.
    pub member: fn(pid: u64, id: u32) -> bool,
    pub usage: fn(id: u32) -> Option<MemcgUsage>,
    /// Charge `bytes` of user memory to `id`, for process `pid` (0 for none):
    /// `Ok(id)`, `Ok(0)` when the cgroup is offline and nothing was charged, or
    /// `Err` with the cgroup whose `memory.max` refused it.
    pub charge: fn(id: u32, bytes: u64, pid: u64) -> Result<u32, u32>,
    /// The cgroup that would refuse process `pid` one more page, being at its
    /// `memory.max`; 0 for none.
    pub full: fn(pid: u64) -> u32,
    /// Charge up to `pages` of swap to `id`; returns how many fit under
    /// `memory.swap.max` there and above.
    pub swap_charge: fn(id: u32, pages: u64) -> u64,
    pub swap_uncharge: fn(id: u32, pages: u64),
    /// Pages of swap `id` may still take; `u64::MAX` without a limit.
    pub swap_room: fn(id: u32) -> u64,
    /// Whether `id`, or a cgroup above it, has used half of its `memory.swap.max` or
    /// `memory.swap.high` (`mem_cgroup_swap_full`). For any context.
    pub swap_full: fn(id: u32) -> bool,
    /// `pages` pages of `id` found no free swap slot (`MEMCG_SWAP_FAIL`).
    pub swap_failed: fn(id: u32, pages: u64),
    /// The cgroup that a socket of process `pid` is charged to; 0 for the root
    /// cgroup and for none. Its id, and those above it, stay its own until
    /// `sock_put`.
    pub sock_get: fn(pid: u64) -> u32,
    /// Undo one `sock_get`. Whether the cgroup has been removed.
    pub sock_put: fn(id: u32) -> bool,
    /// Charge `bytes` of socket memory to `id` and those above it, removed or
    /// not. `Err` has the cgroup whose `memory.max` refused it, which it does
    /// not with `force`. A refusal is no event yet: fewer bytes may fit.
    pub sock_charge: fn(id: u32, bytes: u64, force: bool) -> Result<(), u32>,
    /// `sock_charge` was refused by `id` for good (`MEMCG_MAX`).
    pub sock_refused: fn(id: u32),
    pub sock_uncharge: fn(id: u32, bytes: u64),
    /// Whether reclaim got little from `id`, or from a cgroup above it, within
    /// the last second (`mem_cgroup_under_socket_pressure`).
    pub sock_pressure: fn(id: u32) -> bool,
    /// Reclaim gets little from `id` now (`vmpressure`).
    pub note_sock_pressure: fn(id: u32),
    /// `event` happened to `pages` pages of `id` on `node` (`count_memcg_events`,
    /// `mod_memcg_lruvec_state`). Nothing for one that `memory.stat` does not have.
    pub count_event: fn(id: u32, node: usize, event: VmEvent, pages: u64),
    /// `event` happened `n` times to process `pid` (`count_memcg_event_mm`).
    pub count_task_event: fn(pid: u64, event: VmEvent, n: u64),
    /// `pages` pages of `id` on `node` are in `file_use` now, or with a negative number
    /// they are not any more (`mod_memcg_lruvec_state`).
    pub count_file_use: fn(id: u32, node: usize, file_use: FileUse, pages: i64),
    /// The cgroup that memory of the kernel which process `pid` causes is charged to; 0 for
    /// the root cgroup and for none.
    pub kernel_of: fn(pid: u64) -> u32,
    /// Charge `bytes` of memory of the kernel to `id` and those above it. `Ok(false)`: the
    /// cgroup is gone, and nothing is charged. `Err` has the cgroup whose `memory.max`
    /// refused it, which it does not with `force`. A refusal is no event yet.
    pub kernel_charge: fn(id: u32, bytes: u64, force: bool) -> Result<bool, u32>,
    pub kernel_uncharge: fn(id: u32, bytes: u64),
    /// `bytes` bytes that `id` is charged for hold `item` on `node` now, or with a negative
    /// number they do not any more (`mod_lruvec_page_state`).
    pub count_kernel: fn(id: u32, node: usize, item: KernelItem, bytes: i64),
    /// What `memory.min` and `memory.low` protect of `id` against reclaim for `root`, which
    /// is above it, or 0 for the whole machine (`mem_cgroup_calculate_protection`).
    pub protection: fn(root: u32, id: u32) -> Option<Protection>,
    /// Reclaim takes pages of `id` that its `memory.low` would protect (`MEMCG_LOW`).
    pub note_low: fn(id: u32),
}

/// How much of a cgroup reclaim leaves alone, in pages.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Protection {
    /// `memory.current`.
    pub usage: u64,
    /// `emin`: never taken.
    pub min: u64,
    /// `elow`: taken only when others have nothing left to give.
    pub low: u64,
}

/// What is done with a page of a file, as `memory.stat` tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum FileUse {
    /// `NR_FILE_MAPPED`: a program has it mapped. Pages of shared memory count too.
    Mapped,
    /// `NR_FILE_DIRTY`: the file does not have its bytes yet.
    Dirty,
    /// `NR_WRITEBACK`: it is being written.
    Writeback,
    /// `NR_SWAPCACHE`, which is no page of a file: it is in the swap cache.
    SwapCached,
    /// The same, and nobody has it mapped.
    SwapCacheOnly,
    /// It is of shared memory that never goes to swap
    /// ([`crate::vmstat::NodeItem::ShmemStays`]).
    ShmemStays,
}

static OPS: AtomicPtr<MemcgOps> = AtomicPtr::new(core::ptr::null_mut());

/// Install the controller's operations. Called once, before any memory cgroup
/// can be charged.
pub fn install_memcg_ops(ops: &'static MemcgOps) {
    OPS.store(core::ptr::from_ref(ops).cast_mut(), Ordering::Release);
}

fn ops() -> Option<&'static MemcgOps> {
    // SAFETY: only `install_memcg_ops` stores, and only a `&'static`.
    unsafe { OPS.load(Ordering::Acquire).as_ref() }
}

/// The controller's operations, for [`crate::sock_memcg`].
#[cfg(feature = "cgroup")]
pub(crate) fn installed() -> Option<&'static MemcgOps> {
    ops()
}

/// The cgroup user page `phys` is charged to; 0 for none.
pub(crate) fn of_frame(phys: PhysAddr) -> u32 {
    #[cfg(feature = "cgroup")]
    {
        crate::frame::cow::frame_memcg(phys)
    }
    #[cfg(not(feature = "cgroup"))]
    {
        let _ = phys;
        0
    }
}

/// Whether `phys` is charged to cgroup `id` or to one below it.
pub fn frame_within(phys: PhysAddr, id: u32) -> bool {
    let page = of_frame(phys);
    page != 0 && ops().is_some_and(|ops| (ops.within)(page, id))
}

/// Whether process `pid` is in cgroup `id` or below it.
pub fn is_member(pid: u64, id: u32) -> bool {
    ops().is_some_and(|ops| (ops.member)(pid, id))
}

/// Charge `bytes` to cgroup `id`, see [`MemcgOps::charge`].
#[cfg(feature = "cgroup")]
pub(crate) fn charge(id: u32, bytes: u64, pid: u64) -> Result<u32, u32> {
    match ops() {
        Some(ops) if id != 0 => (ops.charge)(id, bytes, pid),
        _ => Ok(0),
    }
}

// ── Swap accounting ────────────────────────────────────────────────
//
// A page that is swapped out goes on counting, against `memory.swap.max` of
// the cgroup it was charged to. The swap layer records the cgroup beside the
// slot (Linux `swap_cgroup`), so whoever frees the slot, that cgroup gets the
// charge back.

/// Charge up to `pages` of swap to `id`; returns how many fit.
pub(crate) fn swap_charge(id: u32, pages: u64) -> u64 {
    match ops() {
        Some(ops) if id != 0 => (ops.swap_charge)(id, pages),
        _ => pages,
    }
}

pub(crate) fn swap_uncharge(id: u32, pages: u64) {
    if let Some(ops) = ops().filter(|_| id != 0 && pages != 0) {
        (ops.swap_uncharge)(id, pages);
    }
}

pub(crate) fn swap_failed(id: u32, pages: u64) {
    if let Some(ops) = ops().filter(|_| id != 0 && pages != 0) {
        (ops.swap_failed)(id, pages);
    }
}

/// `mem_cgroup_swap_full`, without that of the swap areas.
pub(crate) fn swap_full(id: u32) -> bool {
    ops().is_some_and(|ops| id != 0 && (ops.swap_full)(id))
}

/// `mem_cgroup_get_nr_swap_pages`, without the limit of the swap areas.
fn swap_room(id: u32) -> u64 {
    match ops() {
        Some(ops) if id != 0 => (ops.swap_room)(id),
        _ => u64::MAX,
    }
}

/// [`swap_room`] is not used up.
pub(crate) fn has_swap_room(id: u32) -> bool {
    swap_room(id) != 0
}

/// See [`MemcgOps::protection`]. `None` for `root` itself, which nothing protects from its
/// own reclaim (`mem_cgroup_unprotected`).
pub(crate) fn protection(root: u32, id: u32) -> Option<Protection> {
    ops()
        .filter(|_| id != 0 && id != root)
        .and_then(|ops| (ops.protection)(root, id))
}

/// See [`MemcgOps::note_low`].
pub(crate) fn note_low(id: u32) {
    if let Some(ops) = ops().filter(|_| id != 0) {
        (ops.note_low)(id);
    }
}

/// Which pages page-out may take: those charged to one cgroup and below, or
/// any; and never those of a cgroup that may take no more swap. Remembers the
/// last answer, since neighbouring pages mostly belong together.
pub(crate) struct SwapScope {
    /// 0 is everything.
    root: u32,
    last: Option<(u32, bool)>,
}

impl SwapScope {
    pub(crate) fn new(root: u32) -> Self {
        Self { root, last: None }
    }

    pub(crate) fn takes(&mut self, phys: PhysAddr) -> bool {
        let id = of_frame(phys);
        match self.last {
            Some((last, takes)) if last == id => takes,
            _ => {
                let inside = self.root == 0
                    || (id != 0 && ops().is_some_and(|ops| (ops.within)(id, self.root)));
                let takes = inside && swap_room(id) != 0;
                self.last = Some((id, takes));
                takes
            }
        }
    }
}

// ── Reclaim ────────────────────────────────────────────────────────

/// `shrink_slab_memcg` for the cache of names and inodes, `fn(id, node, priority, may_go)`: put
/// the pressure of a pass at `priority` on what is listed there for cgroup `id`, 0 for the root,
/// on `node` ([`crate::reclaim::shrink_objects`]), or without `may_go` only count what is to be
/// asked for later. Returns how many objects went. Called with no spinlock held.
pub type SlabReclaimer = fn(id: u32, node: usize, priority: u32, may_go: bool) -> u64;

static SLAB_RECLAIMER: AtomicUsize = AtomicUsize::new(0);

/// Install the part of reclaim that the cache of names and inodes has.
pub fn register_slab_reclaimer(reclaimer: SlabReclaimer) {
    SLAB_RECLAIMER.store(reclaimer as usize, Ordering::Release);
}

/// `shrink_slab_memcg`, and for the root, 0, the part of `shrink_slab` that knows cgroups: put
/// the pressure of a pass at `priority` for `ctx` on the objects that are listed for cgroup `id`
/// on `node`, and on no others. Returns how many went.
#[inline(never)]
pub(crate) fn shrink_slab(ctx: &ReclaimCtx, id: u32, node: usize, priority: u32) -> u64 {
    let reclaimer = SLAB_RECLAIMER.load(Ordering::Acquire);
    if reclaimer == 0 || !crate::lru::is_online(id) {
        return 0;
    }
    // SAFETY: stored only by `register_slab_reclaimer`, from a `SlabReclaimer`; the round
    // trip through `usize` keeps the pointer.
    let reclaimer: SlabReclaimer = unsafe { core::mem::transmute(reclaimer) };
    // `super_cache_scan`: the caller may hold locks of a filesystem. And a pass in place for
    // an allocation that failed must not allocate, as this does. For a cgroup at its limit it
    // may: the machine has memory.
    let in_place = ctx.memcg == 0 && ctx.flags.contains(ReclaimFlags::NO_UNMAP);
    let may_go = !in_place && !ctx.flags.contains(ReclaimFlags::NO_FS);
    reclaimer(id, node, priority, may_go)
}

/// `drop_slab` for the objects that are listed for the cgroups and for the root: ask for all of
/// them until few go, or the caller is killed.
pub(crate) fn drop_objects() {
    let ctx = ReclaimCtx::global(0);
    let nodes = crate::frame::online_node_mask() | 1;
    for shift in 0..u64::BITS {
        let mut freed = 0;
        for node in (0..MAX_NUMA_NODES).filter(|node| (nodes >> node) & 1 != 0) {
            if crate::slowpath::reclaimer_is_dying() {
                return;
            }
            for id in core::iter::once(0).chain(crate::lru::Walk::below(0)) {
                freed += shrink_slab(&ctx, id, node, 0);
            }
        }
        if freed >> shift <= 1 {
            break;
        }
    }
}

/// `event` happened to `pages` pages of cgroup `id` on `node`.
pub(crate) fn count_event(id: u32, node: usize, event: VmEvent, pages: u64) {
    if id != 0 && pages != 0 {
        crate::lru::count(id, node, event, pages);
    }
    if let Some(ops) = ops().filter(|_| id != 0 && pages != 0) {
        (ops.count_event)(id, node, event, pages);
    }
}

/// [`count_event`] for the cgroup and the node of the `pages` pages at `phys`, one folio.
pub(crate) fn count_event_at(phys: PhysAddr, event: VmEvent, pages: u64) {
    count_event(of_frame(phys), node_for_phys(phys.raw()), event, pages);
}

/// `count_memcg_event_mm` in `mm_account_fault`: the current task had `count` page faults
/// resolved, `major` if a page had to be read for each. They count for the cgroup that
/// its pages are charged to. For any context.
#[cfg(feature = "cgroup")]
pub fn count_faults(major: bool, count: u64) {
    let (Some(ops), Some(pid)) = (ops(), crate::cgroup_charge::current_charge_pid()) else {
        return;
    };
    (ops.count_task_event)(pid, VmEvent::Pgfault, count);
    if major {
        (ops.count_task_event)(pid, VmEvent::Pgmajfault, count);
    }
}

/// Without memory cgroups there is nowhere to count.
#[cfg(not(feature = "cgroup"))]
pub fn count_faults(_major: bool, _count: u64) {}

/// `lruvec_stat_mod_folio`: `pages` pages of the folio at `phys` are in `file_use` now, or
/// with a negative number they are not any more. They count in the cgroup that the folio is
/// charged to, so call it before the folio is freed. For any context.
pub fn count_file_use(phys: PhysAddr, file_use: FileUse, pages: i64) {
    count_file_use_of(of_frame(phys), node_for_phys(phys.raw()), file_use, pages);
}

/// [`count_file_use`] for pages on `node` that cgroup `id` is charged for.
pub(crate) fn count_file_use_of(id: u32, node: usize, file_use: FileUse, pages: i64) {
    if let Some(ops) = ops().filter(|_| id != 0 && pages != 0) {
        (ops.count_file_use)(id, node, file_use, pages);
    }
}

/// How often reclaim for a cgroup that a program asked for, or needs to lower a limit, may free
/// nothing before it gives up.
pub const MAX_RECLAIM_RETRIES: u32 = 16;
/// Rounds in a row without progress before reclaim that ends in an OOM kill gives up.
const RECLAIM_RETRIES: u32 = 12;
/// The same for reclaim that may as well free nothing.
const BRIEF_RETRIES: u32 = 2;
/// Rounds that may pass in addition while dirty pages are written back, and the
/// milliseconds between them (Linux `VMSCAN_THROTTLE_WRITEBACK` waits up to
/// 100 ms at a time).
const WRITEBACK_RETRIES: u32 = 40;
const WRITEBACK_PAUSE_MS: u64 = 10;
/// Pages a round tries to free at least (Linux `MEMCG_CHARGE_BATCH`), so that a
/// cgroup at its limit does not reclaim for every page.
const RECLAIM_BATCH: usize = 64;
/// Pages a round tries to free at most.
const RECLAIM_ROUND_MAX: usize = 1024;
/// `try_to_free_mem_cgroup_pages`: take about `pages` pages back
/// from cgroup `id` and those below it. Returns how many went, and whether dirty
/// pages are left, which are being written then. `swappiness` is the global one
/// unless given. `flags` say who reclaims, and what it must not do.
///
/// Does I/O, but for [`ReclaimFlags::NO_SWAP`], and may sleep: call it with no lock held.
fn reclaim(id: u32, pages: usize, swappiness: Option<u64>, flags: ReclaimFlags) -> Reclaimed {
    if id == 0 || pages == 0 {
        return Reclaimed::default();
    }
    let swappiness = swappiness.unwrap_or_else(crate::reclaim::swappiness);
    let ctx = ReclaimCtx {
        flags,
        ..ReclaimCtx::for_memcg(id, pages)
    };
    let Reclaimed { freed, dirty } = crate::vmscan::shrink(&ctx, swappiness);
    let dirty = freed < pages && dirty;
    if dirty {
        crate::reclaim::wake_flushers();
    }
    Reclaimed { freed, dirty }
}

/// One pass for a program that asked for it (`MEMCG_RECLAIM_PROACTIVE`), over cgroup `id` and
/// those below it, for `pages` pages or a cluster if that is more, by its own `swappiness` if it
/// gave one. Returns how many went; `None` if the cgroup is gone (`memcg_is_dying`). Does I/O,
/// and may sleep: call it with no lock held.
pub fn reclaim_proactively(id: u32, pages: usize, swappiness: Option<u64>) -> Option<usize> {
    if id == 0 || !crate::lru::is_online(id) {
        return None;
    }
    let pages = pages.max(crate::lru::CLUSTER);
    Some(reclaim(id, pages, swappiness, ReclaimFlags::PROACTIVE).freed)
}

/// One pass for a task that lowered `memory.max` or `memory.high` of cgroup `id`
/// (`memory_max_write`, `memory_high_write`), over it and those below it, for the `pages` pages
/// that it has more than that, or a cluster if that is more. Returns how many went; `None` if
/// the cgroup is gone (`memcg_is_dying`). Does I/O, and may sleep: call it with no lock held.
///
/// If it freed nothing, and met pages that files do not have yet, it waits until some are
/// written.
pub fn reclaim_over_limit(id: u32, pages: usize) -> Option<usize> {
    if id == 0 || !crate::lru::is_online(id) {
        return None;
    }
    let pages = pages.max(crate::lru::CLUSTER);
    let Reclaimed { freed, dirty } = reclaim(id, pages, None, ReclaimFlags::DIRECT);
    note_pressure(id, freed, pages);
    if freed == 0 && dirty {
        let node = crate::frame::local_node();
        crate::reclaim_throttle::wait(node, crate::reclaim_throttle::Reason::Writeback);
    }
    Some(freed)
}

/// `vmpressure_calc_level` past `vmpressure_level_med`, 60%, with what was asked for in place
/// of what was scanned: the sockets of cgroup `id` are told.
fn note_pressure(id: u32, freed: usize, pages: usize) {
    if freed.saturating_mul(100) < pages.saturating_mul(40) {
        if let Some(ops) = ops().filter(|_| id != 0) {
            (ops.note_sock_pressure)(id);
        }
    }
}

/// Reclaim from one cgroup, round by round, until it gets nowhere.
#[derive(Debug)]
pub struct ReclaimRounds {
    id: u32,
    /// Who reclaims, and what it must not do.
    flags: ReclaimFlags,
    /// Rounds without progress that are left, and how many there were.
    left: u32,
    retries: u32,
    /// Rounds that may still pass while pages are written back, however much is
    /// freed in between.
    writeback: u32,
    /// See [`Self::pause_ms`].
    pause: u64,
}

impl ReclaimRounds {
    /// Reclaim from cgroup `id` and those below it, for a task that needs memory
    /// there.
    pub fn new(id: u32) -> Self {
        Self {
            id,
            flags: ReclaimFlags::DIRECT,
            left: RECLAIM_RETRIES,
            retries: RECLAIM_RETRIES,
            writeback: WRITEBACK_RETRIES,
            pause: 0,
        }
    }

    /// [`Self::new`], but soon content with having freed nothing.
    fn brief(id: u32) -> Self {
        Self {
            left: BRIEF_RETRIES,
            retries: BRIEF_RETRIES,
            writeback: 0,
            ..Self::new(id)
        }
    }

    /// The same as reclaim of the kind that `flags` say.
    #[must_use]
    pub fn with_flags(mut self, flags: ReclaimFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Try to free `pages` pages, a bounded number of them at a time. Returns
    /// how many went, or `None` once several rounds in a row freed nothing. Objects in the
    /// caches of the kernel that went are not among them.
    /// Call it with no lock held; it may sleep.
    ///
    /// After a round that freed nothing wait for [`Self::pause_ms`]: the memory
    /// may be busy only for the moment, as while its process forks, while
    /// another reclaimer writes it out, or while it is dirty.
    pub fn round(&mut self, pages: usize) -> Option<usize> {
        let pages = pages.min(RECLAIM_ROUND_MAX);
        let last = self.left == 0 && self.retries == RECLAIM_RETRIES;
        let flags = if last {
            self.flags.union(ReclaimFlags::LAST_TRY)
        } else {
            self.flags
        };
        let Reclaimed { freed, dirty } = reclaim(self.id, pages, None, flags);
        note_pressure(self.id, freed, pages);
        if freed != 0 {
            self.left = self.retries;
            self.pause = 0;
        } else if dirty && self.writeback != 0 {
            self.writeback -= 1;
            self.pause = WRITEBACK_PAUSE_MS;
        } else if self.left == 0 {
            return None;
        } else {
            self.left -= 1;
            self.pause = if 2 * self.left >= self.retries { 1 } else { 5 };
        }
        Some(freed)
    }

    /// Milliseconds to wait after the round just made, 0 if it freed something:
    /// short at first, then long enough for a disk to write some pages.
    pub fn pause_ms(&self) -> u64 {
        self.pause
    }
}

/// Drop some clean page cache of the cgroup that refused a page-cache page
/// of the current task: a task that reads files at its limit reuses its own
/// pages, and names that nobody uses. Does not sleep. Returns the pages freed, and at least 1
/// if there is room for `pages` pages now (`mem_cgroup_margin` in `try_charge_memcg`): objects
/// that went are not among the pages freed.
#[cfg(feature = "cgroup")]
pub(crate) fn reclaim_file_at_limit(id: u32, pages: usize) -> usize {
    let ctx = ReclaimCtx {
        flags: ReclaimFlags::DIRECT
            .union(ReclaimFlags::NO_SWAP)
            .union(ReclaimFlags::NO_UNMAP),
        ..ReclaimCtx::for_memcg(id, pages.max(RECLAIM_BATCH))
    };
    let freed = crate::vmscan::shrink(&ctx, crate::reclaim::swappiness()).freed;
    freed.max(usize::from(has_room(id, pages)))
}

/// The current task was refused a page at the `memory.max` of its cgroup, or of one
/// above it: take pages back there (`try_charge_memcg`). Without `may_swap` only clean
/// pages of files go that nobody has mapped. Returns the pages freed, and at least 1 if
/// there is room for a page now; 0 too when none of these cgroups was full at first. Call it
/// with no spinlock held; it may sleep.
pub(crate) fn reclaim_where_full(may_swap: bool) -> usize {
    #[cfg(feature = "cgroup")]
    {
        let full = crate::cgroup_charge::current_charge_pid()
            .and_then(|pid| ops().map(|ops| (ops.full)(pid)))
            .filter(|id| *id != 0);
        let Some(id) = full else {
            return 0;
        };
        let mut flags = ReclaimFlags::DIRECT;
        if !may_swap {
            // It can hold a lock that who has the page mapped needs.
            flags = flags
                .union(ReclaimFlags::NO_SWAP)
                .union(ReclaimFlags::NO_UNMAP);
        }
        let enters_fs = crate::context::alloc_flags().may_enter_fs();
        if !enters_fs {
            flags = flags.union(ReclaimFlags::NO_FS);
        }
        crate::slowpath::as_reclaim(enters_fs, || {
            let mut rounds = ReclaimRounds::brief(id).with_flags(flags);
            let freed = rounds.round(RECLAIM_BATCH).unwrap_or(0);
            freed.max(usize::from(has_room(id, 1)))
        })
    }
    #[cfg(not(feature = "cgroup"))]
    {
        let _ = may_swap;
        0
    }
}

// ── Requests from charges ──────────────────────────────────────────

/// Requests one node can have pending, each for another cgroup. When all are
/// taken a request is dropped; the next refused charge repeats it.
const REQUEST_SLOTS: usize = 16;

/// Pending requests: the pid in bits 0..36, the pages in 36..46,
/// [`LIMIT`], [`OOM`] and the cgroup in 48..64. 0 is a free slot.
static REQUESTS: [[AtomicU64; REQUEST_SLOTS]; MAX_NUMA_NODES] =
    [const { [const { AtomicU64::new(0) }; REQUEST_SLOTS] }; MAX_NUMA_NODES];

const PID_MASK: u64 = (1 << 36) - 1;
const PAGES_SHIFT: u32 = 36;
const PAGES_MASK: u64 = (1 << 10) - 1;
/// Get under `memory.max`; without it, under `memory.high`.
const LIMIT: u64 = 1 << 46;
/// Ask the OOM killer when reclaim fails.
const OOM: u64 = 1 << 47;
const ID_SHIFT: u32 = 48;

fn queue(node: usize, id: u32, pid: u64, pages: u64, flags: u64) {
    if id == 0 || u64::from(id) > u64::MAX >> ID_SHIFT {
        return;
    }
    let pages = pages.clamp(1, PAGES_MASK);
    let request = (u64::from(id) << ID_SHIFT) | flags | (pages << PAGES_SHIFT) | (pid & PID_MASK);
    for slot in &REQUESTS[node.min(MAX_NUMA_NODES - 1)] {
        let queued = slot.fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
            if pending == 0 {
                return Some(request);
            }
            if pending >> ID_SHIFT != u64::from(id) {
                return None;
            }
            // One request for both: the larger need, and the pid of the one
            // that may end in an OOM kill.
            let more = pages.max((pending >> PAGES_SHIFT) & PAGES_MASK);
            let who = if flags & OOM != 0 { request } else { pending };
            Some(
                (u64::from(id) << ID_SHIFT)
                    | ((pending | request) & (LIMIT | OOM))
                    | (more << PAGES_SHIFT)
                    | (who & PID_MASK),
            )
        });
        if queued.is_ok() {
            return;
        }
    }
}

/// Cgroup `id` refused `pages` pages to `pid` at its `memory.max`: have the
/// kswapd of `node` reclaim there. The ticket completes when that is done.
#[cfg(feature = "cgroup")]
pub(crate) fn request_limit_reclaim(
    node: usize,
    id: u32,
    pid: u64,
    pages: u64,
) -> Option<ReclaimTicket> {
    let node = crate::frame::reclaim_node(node);
    // Before the ticket, whose kswapd cycle works off the request.
    queue(node, id, pid, pages, LIMIT | OOM);
    let ticket = crate::reclaim::request_cycle_ticket(node)?;
    Some(ReclaimTicket {
        memcg: true,
        ..ticket
    })
}

/// [`request_limit_reclaim`] for the current task, if its cgroup is at the limit
/// now: a page of a file or of shared memory was refused, and the error has come
/// through a filesystem, which does not say why.
pub(crate) fn request_reclaim_if_full() -> Option<ReclaimTicket> {
    #[cfg(feature = "cgroup")]
    {
        let pid = crate::cgroup_charge::current_charge_pid()?;
        let id = ops().map(|ops| (ops.full)(pid)).filter(|id| *id != 0)?;
        request_limit_reclaim(crate::frame::local_node(), id, pid, 1)
    }
    #[cfg(not(feature = "cgroup"))]
    None
}

/// A charge that must not fail took cgroup `id` over its `memory.max`: bring it
/// back under, without an OOM kill. Called with any lock held.
pub fn request_overrun_reclaim(id: u32) {
    let node = crate::frame::reclaim_node(crate::frame::local_node());
    queue(node, id, 0, 1, LIMIT);
    let _ = crate::reclaim::request_cycle_ticket(node);
}

/// Cgroup `id` refused `pages` pages to a caller that cannot wait for them, as
/// one with the lock of a socket held: have the kswapd make room, without an
/// OOM kill. Called with any lock held.
#[cfg(feature = "cgroup")]
pub(crate) fn request_room(id: u32, pages: u64) {
    let node = crate::frame::reclaim_node(crate::frame::local_node());
    queue(node, id, 0, pages, LIMIT);
    let _ = crate::reclaim::request_cycle_ticket(node);
}

/// The ticket of the reclaim that a charge over `memory.high` asked for, by the
/// CPU that charged: the ticket's sequence in bits 0..30, its node in 30..36
/// and the pid above. See [`take_high_wait`].
static HIGH_WAITS: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
const WAIT_NODE_SHIFT: u32 = 30;
const WAIT_PID_SHIFT: u32 = 36;

/// A charge for `pid`, or for no process if that is 0, took cgroup `id` `pages`
/// pages over its `memory.high`. Called with any lock held.
pub fn request_high_reclaim(id: u32, pid: u64, pages: u64) {
    let node = crate::frame::reclaim_node(crate::frame::local_node());
    queue(node, id, pid, pages, 0);
    let ticket = crate::reclaim::request_cycle_ticket(node);
    if let Some(ticket) = ticket.filter(|_| pid != 0) {
        let wait = (pid << WAIT_PID_SHIFT)
            | ((ticket.node as u64) << WAIT_NODE_SHIFT)
            | u64::from(ticket.sequence);
        if let Some(slot) = HIGH_WAITS.get(narf_lib::percpu::current_cpu()) {
            slot.store(wait, Ordering::Relaxed);
        }
    }
}

/// The reclaim cycle the current task should wait for before it goes on, because
/// memory it was just given took a cgroup over its `memory.high`
/// (`mem_cgroup_handle_over_high`, which reclaims before the task returns to
/// user mode). A task that changed CPU in between goes on without waiting.
///
/// LINUX-GAP: only page faults wait. A system call that read or wrote files past
/// the mark has the cgroup reclaimed, but goes on. Linux also puts the task to
/// sleep for up to 2 s when reclaim does not get the cgroup, or its swap
/// (`memory.swap.high`), below the mark.
pub fn take_high_wait() -> Option<ReclaimTicket> {
    let slot = HIGH_WAITS.get(narf_lib::percpu::current_cpu())?;
    if slot.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let wait = slot.swap(0, Ordering::Relaxed);
    #[cfg(feature = "cgroup")]
    let pid = crate::cgroup_charge::current_charge_pid()?;
    #[cfg(not(feature = "cgroup"))]
    let pid = 0u64;
    // Only the low bits of the pid fit.
    let same = (wait >> WAIT_PID_SHIFT) == ((pid << WAIT_PID_SHIFT) >> WAIT_PID_SHIFT);
    (wait != 0 && same).then_some(ReclaimTicket {
        node: (wait >> WAIT_NODE_SHIFT) as usize % (1 << (WAIT_PID_SHIFT - WAIT_NODE_SHIFT)),
        sequence: (wait % (1 << WAIT_NODE_SHIFT)) as u32,
        memcg: true,
        constraint: crate::reclaim::Constraint::None,
    })
}

/// Rounds one request may take. kswapd has other work, and a cgroup whose tasks
/// use up what is freed asks again. More than [`RECLAIM_RETRIES`] and
/// [`WRITEBACK_RETRIES`] together.
const REQUEST_ROUNDS: u32 = 64;
/// Pages one round for a request tries to free at most: requests are worked off
/// side by side, and tasks wait for all of them.
const REQUEST_ROUND_MAX: usize = 256;

/// A cgroup's request, being worked off by a kswapd.
#[derive(Debug)]
struct MemcgRequest {
    id: u32,
    #[cfg_attr(not(feature = "cgroup"), allow(dead_code))]
    pid: u64,
    /// The room wanted under `memory.max`, or how much is over `memory.high`.
    pages: u64,
    flags: u64,
    rounds: ReclaimRounds,
    left: u32,
}

/// What became of a round of [`MemcgRequests::step`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemcgStep {
    /// Every request is done with.
    Done,
    /// Pages were freed.
    Freed,
    /// Nothing could be freed just now. Wait that many milliseconds.
    Wait(u64),
}

/// The requests of a node that one kswapd cycle works off. A request made
/// meanwhile is left to the next cycle, for which it wakes the kswapd: tasks
/// wait for this one to end.
#[derive(Debug)]
pub struct MemcgRequests([Option<MemcgRequest>; REQUEST_SLOTS]);

/// Take the pending requests of `node`. Its kswapd works them off before it
/// completes the tickets of the charges that made them.
pub fn take_requests(node: usize) -> MemcgRequests {
    MemcgRequests(core::array::from_fn(|slot| {
        let request = REQUESTS.get(node)?[slot].swap(0, Ordering::AcqRel);
        if request == 0 {
            return None;
        }
        let id = (request >> ID_SHIFT) as u32;
        let flags = request & (LIMIT | OOM);
        Some(MemcgRequest {
            id,
            pid: request & PID_MASK,
            pages: (request >> PAGES_SHIFT) & PAGES_MASK,
            flags,
            rounds: if flags & OOM != 0 {
                ReclaimRounds::new(id)
            } else {
                ReclaimRounds::brief(id)
            }
            .with_flags(ReclaimFlags::KSWAPD),
            left: REQUEST_ROUNDS,
        })
    }))
}

impl MemcgRequests {
    /// One round of reclaim for every request that is not done with. Call it
    /// with no lock held; it may sleep.
    pub fn step(&mut self) -> MemcgStep {
        let mut outcome = MemcgStep::Done;
        for slot in &mut self.0 {
            let Some(request) = slot else {
                continue;
            };
            outcome = match (request.step(), outcome) {
                (MemcgStep::Done, _) => {
                    *slot = None;
                    outcome
                }
                (MemcgStep::Wait(ms), MemcgStep::Wait(other)) => MemcgStep::Wait(ms.min(other)),
                (step, MemcgStep::Done) => step,
                _ => MemcgStep::Freed,
            };
        }
        outcome
    }
}

impl MemcgRequest {
    /// Pages to free until the cgroup is where the request wants it.
    fn missing(&self) -> usize {
        let Some(usage) = ops().and_then(|ops| (ops.usage)(self.id)) else {
            return 0;
        };
        let wanted = self.pages * PAGE_SIZE;
        let over = if self.flags & LIMIT != 0 {
            usage
                .current
                .saturating_add(wanted)
                .saturating_sub(usage.max)
        } else {
            // As much as was charged over the mark; who goes on charging asks
            // again (`reclaim_high`).
            usage.current.saturating_sub(usage.high).min(wanted)
        };
        over.div_ceil(PAGE_SIZE) as usize
    }

    /// One round of reclaim. `Done` when there is room, or when there is nothing
    /// to reclaim and the OOM killer was asked.
    fn step(&mut self) -> MemcgStep {
        let missing = self.missing();
        if missing == 0 || self.left == 0 {
            return MemcgStep::Done;
        }
        self.left -= 1;
        let freed = self
            .rounds
            .round(missing.clamp(RECLAIM_BATCH, REQUEST_ROUND_MAX));
        if self.flags & LIMIT == 0 {
            self.pages = self.pages.saturating_sub(freed.unwrap_or(0) as u64);
        }
        if self.missing() == 0 {
            return MemcgStep::Done;
        }
        match freed {
            Some(0) => MemcgStep::Wait(self.rounds.pause_ms()),
            Some(_) => MemcgStep::Freed,
            None => {
                #[cfg(feature = "cgroup")]
                if self.flags & OOM != 0 {
                    crate::cgroup_charge::request_memcg_oom(self.id, self.pid);
                }
                MemcgStep::Done
            }
        }
    }
}

/// Work off every pending request now. Kernel tests have no kswapd.
#[doc(hidden)]
pub fn __run_requests_for_test() {
    for node in 0..MAX_NUMA_NODES {
        let mut requests = take_requests(node);
        while requests.step() != MemcgStep::Done {}
    }
}

/// Whether cgroup `id` is still at its limit when its OOM kill is due
/// (`mem_cgroup_margin` in `mem_cgroup_out_of_memory`).
#[cfg(feature = "cgroup")]
pub(crate) fn is_at_limit(id: u32) -> bool {
    !has_room(id, 1)
}

/// `mem_cgroup_margin`: whether `pages` pages more fit below the `memory.max` of cgroup `id`.
/// One that is gone has no limit.
#[cfg(feature = "cgroup")]
fn has_room(id: u32, pages: usize) -> bool {
    let bytes = (pages as u64).saturating_mul(PAGE_SIZE);
    ops()
        .and_then(|ops| (ops.usage)(id))
        .is_none_or(|usage| usage.current.saturating_add(bytes) <= usage.max)
}

/// Whether more is charged to cgroup `id` than its `memory.max`.
#[cfg(feature = "cgroup")]
pub(crate) fn is_over_limit(id: u32) -> bool {
    ops()
        .and_then(|ops| (ops.usage)(id))
        .is_some_and(|usage| usage.current > usage.max)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Requests of one cgroup become one, those of different cgroups stay
    /// apart, a full table drops the rest, and one that is made while others are
    /// worked off waits for the next cycle.
    fn smoke_memcg_requests_merge() -> TestResult {
        const NODE: usize = MAX_NUMA_NODES - 1;
        let take = || {
            let requests = take_requests(NODE).0;
            let count = requests.iter().flatten().count();
            (requests, count)
        };
        let _ = take();
        queue(NODE, 7, 0, 9, 0);
        queue(NODE, 7, 42, 3, LIMIT | OOM);
        queue(NODE, 7, 43, 1, 0);
        queue(NODE, 65_535, u64::MAX, u64::MAX, LIMIT);
        let (requests, count) = take();
        let is = |slot: usize, wanted: (u32, u64, u64, u64)| {
            requests[slot]
                .as_ref()
                .is_some_and(|r| (r.id, r.pid, r.pages, r.flags) == wanted)
        };
        if count != 2
            || !is(0, (7, 42, 9, LIMIT | OOM))
            || !is(1, (65_535, PID_MASK, PAGES_MASK, LIMIT))
        {
            return TestResult::Fail("requests were not merged by cgroup");
        }
        queue(NODE, 0, 1, 1, OOM);
        queue(NODE, 65_536, 1, 1, OOM);
        if take().1 != 0 {
            return TestResult::Fail("a request for no cgroup was queued");
        }
        for id in 1..=REQUEST_SLOTS as u32 + 1 {
            queue(NODE, id, 1, 1, OOM);
        }
        let (_, count) = take();
        if count != REQUEST_SLOTS {
            return TestResult::Fail("the table does not hold a request per slot");
        }
        queue(NODE, 7, 1, 1, OOM);
        let mut cycle = take_requests(NODE);
        queue(NODE, 7, 1, 1, OOM);
        // No such cgroup: nothing to do for it.
        if cycle.step() != MemcgStep::Done || take().1 != 1 {
            return TestResult::Fail("a later request joined the cycle under way");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/memcg", smoke_memcg_requests_merge);
}
