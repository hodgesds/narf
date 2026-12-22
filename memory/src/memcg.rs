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
//! over a limit cannot reclaim in place. It leaves a request, and the kswapd of
//! its node works it off ([`take_request`]) before it completes the ticket the
//! faulting task waits on. Only when that gets nowhere is the cgroup's OOM
//! killer asked, as `try_charge_memcg` does in the order reclaim, retry, OOM.
//!
//! Without the `cgroup` feature nobody installs the operations, and every
//! function here does nothing.

use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use crate::frame::{MAX_NUMA_NODES, PAGE_SIZE};
use crate::reclaim::{ReclaimCtx, ReclaimFlags, ReclaimTicket};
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
    /// Charge `bytes` of user memory to `id`: `Ok(id)`, `Ok(0)` when the
    /// cgroup is offline and nothing was charged, or `Err` with the cgroup
    /// whose `memory.max` refused it.
    pub charge: fn(id: u32, bytes: u64) -> Result<u32, u32>,
    /// Charge up to `pages` of swap to `id`; returns how many fit under
    /// `memory.swap.max` there and above.
    pub swap_charge: fn(id: u32, pages: u64) -> u64,
    pub swap_uncharge: fn(id: u32, pages: u64),
    /// Pages of swap `id` may still take; `u64::MAX` without a limit.
    pub swap_room: fn(id: u32) -> u64,
    /// `pages` pages of `id` found no free swap slot (`MEMCG_SWAP_FAIL`).
    pub swap_failed: fn(id: u32, pages: u64),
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

/// Whether `phys` is charged to cgroup `id` or to one below it. For the
/// reclaimers of [`register_file_reclaimer`].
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
pub(crate) fn charge(id: u32, bytes: u64) -> Result<u32, u32> {
    ops().map_or(Ok(0), |ops| (ops.charge)(id, bytes))
}

// ── Swap accounting ────────────────────────────────────────────────
//
// A page that is swapped out goes on counting, against `memory.swap.max` of
// the cgroup it was charged to. The swap layer records the cgroup beside the
// slot (Linux `swap_cgroup`), so whoever frees the slot, that cgroup gets the
// charge back.

/// Charge up to `pages` of swap to `id`; returns how many fit.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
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

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn swap_failed(id: u32, pages: u64) {
    if let Some(ops) = ops().filter(|_| id != 0 && pages != 0) {
        (ops.swap_failed)(id, pages);
    }
}

/// `mem_cgroup_get_nr_swap_pages`, without the limit of the swap areas.
fn swap_room(id: u32) -> u64 {
    match ops() {
        Some(ops) if id != 0 => (ops.swap_room)(id),
        _ => u64::MAX,
    }
}

/// Which pages page-out may take: those charged to one cgroup and below, or
/// any; and never those of a cgroup that may take no more swap. Remembers the
/// last answer, since neighbouring pages mostly belong together.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) struct SwapScope {
    /// 0 is everything.
    root: u32,
    last: Option<(u32, bool)>,
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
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

/// `fn(id, pages, priority) -> freed`: drop up to `pages` clean page-cache
/// pages charged to cgroup `id` and below. See [`reclaim`] for `priority`.
pub type FileReclaimer = fn(id: u32, pages: usize, priority: u32) -> usize;

static FILE_RECLAIMER: AtomicUsize = AtomicUsize::new(0);

/// Install the page cache's part of cgroup reclaim.
pub fn register_file_reclaimer(reclaimer: FileReclaimer) {
    FILE_RECLAIMER.store(reclaimer as usize, Ordering::Release);
}

fn reclaim_file(id: u32, pages: usize, priority: u32) -> usize {
    let reclaimer = FILE_RECLAIMER.load(Ordering::Acquire);
    let has_file = ops()
        .and_then(|ops| (ops.usage)(id))
        .is_some_and(|usage| usage.file != 0);
    if reclaimer == 0 || pages == 0 || !has_file {
        return 0;
    }
    // SAFETY: stored only by `register_file_reclaimer`, from a
    // `FileReclaimer`; the round trip through `usize` keeps the pointer.
    let reclaimer: FileReclaimer = unsafe { core::mem::transmute(reclaimer) };
    reclaimer(id, pages, priority)
}

/// Rounds without progress before reclaim gives up. Each looks at more pages
/// than the one before.
const RECLAIM_RETRIES: u32 = 4;
/// Pages a round tries to free at least (Linux `MEMCG_CHARGE_BATCH`), so that a
/// cgroup at its limit does not reclaim for every page.
const RECLAIM_BATCH: usize = 64;
/// Pages a round tries to free at most.
const RECLAIM_ROUND_MAX: usize = 1024;

/// One pass of `try_to_free_mem_cgroup_pages`: take up to `pages` pages back
/// from cgroup `id` and those below it, and return how many went. `swappiness`
/// is the global one unless given. The lower `priority`, the more pages are
/// looked at; 0 looks at all of them and spares none that was used lately.
///
/// Does I/O and may sleep: call it with no lock held.
fn reclaim(id: u32, pages: usize, swappiness: Option<u64>, priority: u32) -> usize {
    if id == 0 || pages == 0 {
        return 0;
    }
    let swappiness = swappiness.unwrap_or_else(crate::reclaim::swappiness);
    let (_, file_share) = crate::reclaim::split_reclaim_target(pages, swappiness);
    let mut freed = reclaim_file(id, file_share, priority);
    let mut ctx = ReclaimCtx::for_memcg(id, pages.saturating_sub(freed));
    if swappiness == 0 || swap_room(id) == 0 || !crate::swap::has_free_slots() {
        // Pages userspace gave up with MADV_FREE still go.
        ctx.flags = ctx.flags.union(ReclaimFlags::NO_SWAP);
    }
    freed += crate::reclaim::reclaim_anon_pages_ctx(&ctx);
    freed + reclaim_file(id, pages.saturating_sub(freed), priority)
}

/// Reclaim from one cgroup, round by round, until it gets nowhere.
#[derive(Debug)]
pub struct ReclaimRounds {
    id: u32,
    swappiness: Option<u64>,
    retries: u32,
}

impl ReclaimRounds {
    /// Reclaim from cgroup `id` and those below it.
    pub fn new(id: u32, swappiness: Option<u64>) -> Self {
        Self {
            id,
            swappiness,
            retries: RECLAIM_RETRIES,
        }
    }

    /// Try to free `pages` pages, a bounded number of them at a time. Returns
    /// how many went, or `None` once several rounds in a row freed nothing.
    /// Call it with no lock held; it may sleep.
    pub fn round(&mut self, pages: usize) -> Option<usize> {
        let pages = pages.min(RECLAIM_ROUND_MAX);
        let freed = reclaim(self.id, pages, self.swappiness, self.retries);
        if freed != 0 {
            self.retries = RECLAIM_RETRIES;
        } else if self.retries == 0 {
            return None;
        } else {
            self.retries -= 1;
        }
        Some(freed)
    }
}

/// Drop some clean page cache of the cgroup that refused a page-cache page of
/// the current task: a task that reads files at its limit reuses its own
/// pages. Neither sleeps nor allocates.
pub fn reclaim_file_at_limit(id: u32, pages: usize) -> usize {
    reclaim_file(id, pages.max(RECLAIM_BATCH), 0)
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

/// Cgroup `id` refused `pages` pages to `pid` at its `memory.max`. The caller
/// wakes the kswapd of `node`.
#[cfg(feature = "cgroup")]
pub(crate) fn request_limit_reclaim(node: usize, id: u32, pid: u64, pages: u64) {
    queue(node, id, pid, pages, LIMIT | OOM);
}

/// A charge that must not fail took cgroup `id` over its `memory.max`: bring it
/// back under, without an OOM kill. Called with any lock held.
pub fn request_overrun_reclaim(id: u32) {
    let node = crate::frame::local_node();
    queue(node, id, 0, 1, LIMIT);
    crate::reclaim::request_reclaim(node, 1);
}

/// The ticket of the reclaim that a charge over `memory.high` asked for, by the
/// CPU that charged: the ticket's sequence in bits 0..30, its node in 30..36
/// and the pid above. See [`take_high_wait`].
static HIGH_WAITS: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
const WAIT_NODE_SHIFT: u32 = 30;
const WAIT_PID_SHIFT: u32 = 36;

/// A charge for `pid` took cgroup `id` `pages` pages over its `memory.high`.
/// Called with any lock held.
pub fn request_high_reclaim(id: u32, pid: u64, pages: u64) {
    let node = crate::frame::local_node().min(MAX_NUMA_NODES - 1);
    queue(node, id, pid, pages, 0);
    if let Some(ticket) = crate::reclaim::request_reclaim_ticket(node, 1, false) {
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
/// LINUX-GAP: Linux also puts the task to sleep for up to 2 s when reclaim does
/// not get the cgroup, or its swap (`memory.swap.high`), below the mark.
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
    })
}

/// Rounds one request may take. kswapd has other work, and a cgroup whose tasks
/// use up what is freed asks again.
const REQUEST_ROUNDS: u32 = 64;

/// A cgroup's request, being worked off by a kswapd.
#[derive(Debug)]
pub struct MemcgRequest {
    id: u32,
    #[cfg_attr(not(feature = "cgroup"), allow(dead_code))]
    pid: u64,
    pages: u64,
    flags: u64,
    rounds: ReclaimRounds,
    left: u32,
}

/// Take a pending request of `node`. Its kswapd works off all of them before it
/// completes the tickets of the charges that made them.
pub fn take_request(node: usize) -> Option<MemcgRequest> {
    let request = REQUESTS
        .get(node)?
        .iter()
        .map(|slot| slot.swap(0, Ordering::AcqRel))
        .find(|request| *request != 0)?;
    let id = (request >> ID_SHIFT) as u32;
    Some(MemcgRequest {
        id,
        pid: request & PID_MASK,
        pages: (request >> PAGES_SHIFT) & PAGES_MASK,
        flags: request & (LIMIT | OOM),
        rounds: ReclaimRounds::new(id, None),
        left: REQUEST_ROUNDS,
    })
}

impl MemcgRequest {
    /// Pages to free until the cgroup is where the request wants it.
    fn missing(&self) -> usize {
        let Some(usage) = ops().and_then(|ops| (ops.usage)(self.id)) else {
            return 0;
        };
        let over = if self.flags & LIMIT != 0 {
            let wanted = usage.current.saturating_add(self.pages * PAGE_SIZE);
            wanted.saturating_sub(usage.max)
        } else {
            usage.current.saturating_sub(usage.high)
        };
        over.div_ceil(PAGE_SIZE) as usize
    }

    /// One round of reclaim. `false` once the request is done with: there is
    /// room, or there is nothing to reclaim and the OOM killer was asked. Call
    /// it with no lock held; it may sleep.
    pub fn step(&mut self) -> bool {
        let missing = self.missing();
        if missing == 0 || self.left == 0 {
            return false;
        }
        self.left -= 1;
        let progress = self.rounds.round(missing.max(RECLAIM_BATCH));
        if self.missing() == 0 {
            return false;
        }
        if progress.is_none() {
            #[cfg(feature = "cgroup")]
            if self.flags & OOM != 0 {
                crate::cgroup_charge::request_memcg_oom(self.id, self.pid);
            }
            return false;
        }
        true
    }
}

/// Work off every pending request now. Kernel tests have no kswapd.
#[doc(hidden)]
pub fn __run_requests_for_test() {
    for node in 0..MAX_NUMA_NODES {
        while let Some(mut request) = take_request(node) {
            while request.step() {}
        }
    }
}

/// Whether cgroup `id` is still at its limit when its OOM kill is due
/// (`mem_cgroup_margin` in `mem_cgroup_out_of_memory`).
#[cfg(feature = "cgroup")]
pub(crate) fn is_at_limit(id: u32) -> bool {
    ops()
        .and_then(|ops| (ops.usage)(id))
        .is_none_or(|usage| usage.current.saturating_add(PAGE_SIZE) > usage.max)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Requests of one cgroup become one, those of different cgroups stay
    /// apart, and a full table drops the rest.
    fn smoke_memcg_requests_merge() -> TestResult {
        const NODE: usize = MAX_NUMA_NODES - 1;
        while take_request(NODE).is_some() {}
        queue(NODE, 7, 0, 9, 0);
        queue(NODE, 7, 42, 3, LIMIT | OOM);
        queue(NODE, 7, 43, 1, 0);
        queue(NODE, 65_535, u64::MAX, u64::MAX, LIMIT);
        let first = take_request(NODE);
        let second = take_request(NODE);
        let none = take_request(NODE).is_none();
        let merged =
            first.is_some_and(|r| (r.id, r.pid, r.pages, r.flags) == (7, 42, 9, LIMIT | OOM));
        let apart = second.is_some_and(|r| {
            (r.id, r.pid, r.pages, r.flags) == (65_535, PID_MASK, PAGES_MASK, LIMIT)
        });
        if !merged || !apart || !none {
            return TestResult::Fail("requests were not merged by cgroup");
        }
        queue(NODE, 0, 1, 1, OOM);
        queue(NODE, 65_536, 1, 1, OOM);
        if take_request(NODE).is_some() {
            return TestResult::Fail("a request for no cgroup was queued");
        }
        for id in 1..=REQUEST_SLOTS as u32 + 1 {
            queue(NODE, id, 1, 1, OOM);
        }
        let mut taken = 0;
        while take_request(NODE).is_some() {
            taken += 1;
        }
        if taken != REQUEST_SLOTS {
            return TestResult::Fail("the table does not hold a request per slot");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/memcg", smoke_memcg_requests_merge);
}
