// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Anonymous-memory swap reclaim policy — the userspace half of
//! [`narf_memory::reclaim::AnonReclaimer`].
//!
//! `memory` owns the swap machinery (per-address-space page-out via
//! [`AddressSpace::swap_out_reclaim_plan`](narf_memory::address_space::AddressSpace::swap_out_reclaim_plan),
//! the cold-range planner, the watermarks) but cannot enumerate resident user
//! tasks without a dependency cycle. This module supplies a policy that scans
//! resident address spaces for cold private-anonymous ranges and swaps them out
//! toward a page target, and installs it with [`install`]. An out-of-tree crate
//! could register a different policy the same way.

#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicU64, Ordering};

use narf_memory::reclaim::{AnonReclaimer, ReclaimCtx};
#[cfg(target_arch = "x86_64")]
use narf_memory::reclaim::{AnonScan, AnonWalk, ReclaimFlags, KSWAPD_THREADS_MAX};
#[cfg(target_arch = "x86_64")]
use narf_memory::{LateUser, SharedSwapOut, FRAME_MAX_NUMA_NODES as MAX_NUMA_NODES};
use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

/// The default NARF anon-reclaim policy: walk resident user address spaces,
/// swap out their coldest private-anonymous ranges until the target is met.
struct TaskAnonReclaimer;

static TASK_ANON_RECLAIMER: TaskAnonReclaimer = TaskAnonReclaimer;

#[cfg(target_arch = "x86_64")]
impl AnonReclaimer for TaskAnonReclaimer {
    fn reclaim_anon(&self, ctx: &ReclaimCtx) -> usize {
        if ctx.flags.contains(ReclaimFlags::NO_SWAP) {
            // What programs gave up with MADV_FREE, which their address spaces know.
            return reclaim_from_cgroup(ctx);
        }
        if let Some(node) = one_of_several_nodes(ctx) {
            return reclaim_from_node(ctx, node, 0, 1);
        }
        if ctx.memcg != 0 || ctx.flags.contains(ReclaimFlags::LAST_TRY) {
            return reclaim_from_cgroup(ctx);
        }
        self.reclaim_anon_partitioned(ctx, None)
    }

    fn reclaim_anon_worker(&self, ctx: &ReclaimCtx, worker: usize, workers: usize) -> usize {
        if let Some(node) = one_of_several_nodes(ctx) {
            return reclaim_from_node(ctx, node, worker, workers);
        }
        self.reclaim_anon_partitioned(ctx, Some((worker, workers)))
    }
}

/// The node that `ctx` reclaims from, unless it is the only one or the pages of a
/// memory cgroup are wanted: then the address spaces are gone through.
#[cfg(target_arch = "x86_64")]
fn one_of_several_nodes(ctx: &ReclaimCtx) -> Option<usize> {
    let several = narf_memory::online_node_mask().count_ones() > 1;
    ctx.node
        .filter(|node| several && ctx.memcg == 0 && *node < MAX_NUMA_NODES)
}

/// Where the look through the frames of a node goes on, for each worker of its
/// kswapd.
#[cfg(target_arch = "x86_64")]
static NODE_CURSORS: [[AtomicU64; KSWAPD_THREADS_MAX]; MAX_NUMA_NODES] =
    [const { [const { AtomicU64::new(0) }; KSWAPD_THREADS_MAX] }; MAX_NUMA_NODES];

/// Take up to `ctx.target_pages` pages of programs back that lie on `node`, as
/// `worker` of `workers`.
///
/// Linux has a list of them for each node. Here the frames of the node are gone
/// through, a part of them for each call, and the reverse map says whose page a
/// frame holds. So the pages of other nodes cost nothing, and every process gives
/// its share.
#[cfg(target_arch = "x86_64")]
fn reclaim_from_node(ctx: &ReclaimCtx, node: usize, worker: usize, workers: usize) -> usize {
    use narf_memory::PhysAddr;

    /// Frames looked at before what they hold is swapped out.
    const LOOK: usize = 4096;
    /// Frames looked at by one call at least, unless it has its pages before.
    const LEAST: usize = 32 * 1024;
    /// Workers divide the frames by such blocks, so that what is swapped out
    /// together stays together.
    const BLOCK: u64 = 1 << 21;

    let target = ctx.target_pages;
    let last_try = ctx.flags.contains(ReclaimFlags::LAST_TRY);
    let direct = ctx.flags.contains(ReclaimFlags::DIRECT);
    let scan = AnonScan {
        memcg: 0,
        node: Some(node),
        used: last_try,
        max_pages: usize::MAX,
        by: ctx.flags,
    };
    let ranges = narf_memory::frame::node_ranges(node);
    let cursor = &NODE_CURSORS[node][worker.min(KSWAPD_THREADS_MAX - 1)];
    let from = cursor.load(Ordering::Relaxed);
    // Once around, from where the last call stopped.
    let mut frames = (ranges.iter())
        .map(|&(start, end)| (start.max(from), end))
        .chain((ranges.iter()).map(|&(start, end)| (start, end.min(from))))
        .filter(|&(start, end)| start < end)
        .flat_map(|(start, end)| {
            (start / BLOCK..end.div_ceil(BLOCK)).map(move |block| {
                (
                    block,
                    start.max(block * BLOCK),
                    end.min((block + 1) * BLOCK),
                )
            })
        })
        .filter(|&(block, ..)| {
            narf_memory::reclaim::kswapd_worker_owns_addr(block << 12, worker, workers)
        })
        .flat_map(|(_, start, end)| (start..end).step_by(4096));
    let budget = if last_try {
        usize::MAX
    } else if direct {
        LEAST
    } else {
        (narf_memory::node_total(node) / 16).max(LEAST)
    };
    // While nothing was found that is not in use, the look goes on around the
    // node: kswapd takes a call that frees nothing for a sign that it has
    // nothing to give. A task that reclaims itself leaves that to kswapd.
    let swap = !ctx.flags.contains(ReclaimFlags::NO_SWAP) && narf_memory::swap::has_free_slots();
    let whole_node = !direct && narf_memory::swap::has_free_slots();
    // Address spaces that had pages in this call, by root and in order.
    let mut seen: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let mut found: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    let mut pages: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    // Frames that several address spaces share after a fork.
    let mut shared: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let mut of_all = SharedSwapOut::new();
    if found.try_reserve_exact(LOOK).is_err()
        || pages.try_reserve_exact(LOOK).is_err()
        || shared.try_reserve_exact(LOOK).is_err()
    {
        return 0;
    }
    let mut freed = 0usize;
    let mut looked = 0usize;
    while freed < target && (looked < budget || (whole_node && freed == 0)) {
        found.clear();
        shared.clear();
        let mut last = None;
        for phys in frames.by_ref().take(LOOK) {
            looked += 1;
            last = Some(phys);
            let frame = PhysAddr::new(phys);
            if let Some(owner) = narf_memory::rmap::sole_owner(frame) {
                // A fork child that has not touched the page is no owner.
                if swap && narf_memory::frame::cow::count(frame) > 1 {
                    shared.push(phys);
                } else {
                    found.push((owner.root.as_u64(), owner.va.as_u64()));
                }
            } else if swap && narf_memory::rmap::owner_count(frame) > 1 {
                shared.push(phys);
            }
        }
        let Some(last) = last else {
            break;
        };
        cursor.store(last + 4096, Ordering::Relaxed);
        found.sort_unstable();
        for space in found.chunk_by(|a, b| a.0 == b.0) {
            if freed >= target {
                break;
            }
            let root = space[0].0;
            let first = match seen.binary_search(&root) {
                Ok(_) => false,
                Err(at) => {
                    seen.insert(at, root);
                    worker == 0
                }
            };
            pages.clear();
            pages.extend(space.iter().map(|&(_, va)| va));
            freed += swap_out_pages(ctx, scan, root, &pages, target - freed, first);
        }
        freed += of_all.swap_out_frames(&shared, target.saturating_sub(freed), scan);
    }
    drop(of_all);
    if swap && freed < target && worker == 0 && (!direct || last_try) {
        freed += swap_out_unlisted_pages(node, target - freed, scan);
    }
    freed
}

/// Take up to `wanted` pages of `node` that no look through the frames finds: those that a
/// fork left to a process which has not touched them, and that nobody maps, as after the
/// end of its parent.
///
/// That means looking through address spaces, so a call goes through a part of them and
/// the next one goes on there.
#[cfg(target_arch = "x86_64")]
fn swap_out_unlisted_pages(node: usize, wanted: usize, scan: AnonScan) -> usize {
    /// The first task of the next call, for each node.
    static NEXT: [AtomicU64; MAX_NUMA_NODES] = [const { AtomicU64::new(0) }; MAX_NUMA_NODES];

    // By task.
    let mut tasks = crate::task::snapshot_identities();
    let next = NEXT[node].load(Ordering::Relaxed);
    let before = tasks.partition_point(|&(tid, _)| tid < next);
    tasks.rotate_left(before);
    let mut of_all = SharedSwapOut::new();
    let mut seen: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let mut freed = 0;
    for (tid, pid) in tasks {
        if freed >= wanted || of_all.has_asked_enough(&scan) {
            NEXT[node].store(tid, Ordering::Relaxed);
            break;
        }
        if pid == 0 {
            continue;
        }
        let Some(aspace) = narf_scheduler::address_space_of_live(narf_scheduler::TaskId(tid))
            .and_then(|aspace| LateUser::of(&aspace))
        else {
            continue;
        };
        // Threads share one.
        if let Err(at) = seen.binary_search(&aspace.root.as_u64()) {
            seen.insert(at, aspace.root.as_u64());
            freed += of_all.swap_out_unlisted(&aspace, wanted - freed, scan);
        }
    }
    freed
}

/// Take up to `wanted` pages back from the address space with the page tables at
/// `root`: of those at `pages`, in ascending order, the ones that `scan` takes.
/// `first`: nobody has asked yet for what it gave up with MADV_FREE, which means
/// going through all of it.
#[cfg(target_arch = "x86_64")]
fn swap_out_pages(
    ctx: &ReclaimCtx,
    scan: AnonScan,
    root: u64,
    pages: &[u64],
    wanted: usize,
    first: bool,
) -> usize {
    let Some(aspace) =
        narf_memory::migrate::resolve_address_space(narf_memory::PhysAddr::new(root))
            .and_then(|aspace| LateUser::of(&aspace))
    else {
        return 0;
    };
    // As in `reclaim_anon_partitioned`: what costs no write goes first.
    let freed = if first {
        aspace.flush_deferred();
        aspace.discard_lazyfree_pages_for(&ctx.with_target(wanted))
    } else {
        0
    };
    if freed >= wanted || ctx.flags.contains(ReclaimFlags::NO_SWAP) {
        return freed;
    }
    let wanted = wanted - freed;
    let mut candidates = alloc::vec::Vec::new();
    aspace.collect_anon_reclaim_candidates_at(&mut candidates, pages, scan);
    let plan = narf_memory::reclaim::plan_reclaim_ranges(&candidates, wanted, wanted);
    if plan.ranges.is_empty() {
        return freed;
    }
    // SAFETY: `aspace` is a live identity-reachable root pinned by the `Arc`; the
    // executor validates every range against it.
    let report = unsafe { aspace.swap_out_reclaim_plan(&plan, ctx) };
    freed + report.swapped_pages
}

/// Pages of an address space looked at under one hold of its region lock, which
/// keeps interrupts off.
#[cfg(target_arch = "x86_64")]
const CGROUP_SCAN_PAGES: usize = 4096;

/// Take up to `ctx.target_pages` pages back that are charged to the cgroup of
/// `ctx` or to one below it; from everybody without one, for the last try before
/// the OOM killer runs, and for a pass that swaps nothing out and only takes what
/// programs gave up. With a node in `ctx`, only pages that lie there.
///
/// They are mostly those of the cgroup's own processes, which are looked at
/// first. A process that moved away left its pages charged here, and finding
/// them means looking through everybody's memory, so that is kept for the last
/// try.
#[cfg(target_arch = "x86_64")]
fn reclaim_from_cgroup(ctx: &ReclaimCtx) -> usize {
    use narf_memory::reclaim::plan_reclaim_ranges;
    use narf_scheduler::TaskId;

    let memcg = ctx.memcg as u32;
    let target = ctx.target_pages;
    let swap = !ctx.flags.contains(ReclaimFlags::NO_SWAP);
    let last_try = ctx.flags.contains(ReclaimFlags::LAST_TRY);
    let scan = AnonScan {
        memcg,
        node: ctx.node,
        used: last_try,
        max_pages: CGROUP_SCAN_PAGES,
        by: ctx.flags,
    };
    let tasks = crate::task::snapshot_identities();
    // Address spaces that were looked at, by root and in order: threads share
    // one.
    let mut seen: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let mut of_all = SharedSwapOut::new();
    let mut freed = 0usize;
    for members in [true, false] {
        // The second pass goes through everybody else's memory and can only swap
        // it out, so it is kept for the last try.
        if !(members || (last_try && swap && memcg != 0)) {
            break;
        }
        for &(tid, pid) in &tasks {
            if freed >= target {
                return freed;
            }
            // As in `reclaim_anon_partitioned`.
            let member = memcg == 0 || narf_memory::memcg::is_member(pid, memcg);
            if pid == 0 || member != members {
                continue;
            }
            let Some(aspace) = narf_scheduler::address_space_of_live(TaskId(tid))
                .and_then(|aspace| LateUser::of(&aspace))
            else {
                continue;
            };
            let root = aspace.root.as_u64();
            let Err(at) = seen.binary_search(&root) else {
                continue;
            };
            seen.insert(at, root);
            if members {
                aspace.flush_deferred();
                let given_up = aspace.discard_lazyfree_pages_for(&ctx.with_target(target - freed));
                freed = freed.saturating_add(given_up);
            }
            // A part at a time, and all of it once if need be: a second look at
            // a page would find it unused only because the first one was just now.
            let mut walk = AnonWalk::default();
            while swap && freed < target && !walk.done {
                let wanted = target - freed;
                let mut candidates = alloc::vec::Vec::new();
                aspace.collect_anon_reclaim_candidates_in(&mut candidates, wanted, scan, &mut walk);
                let plan = plan_reclaim_ranges(&candidates, wanted, wanted);
                if plan.ranges.is_empty() {
                    continue;
                }
                // SAFETY: `aspace` is a live identity-reachable root pinned by
                // the `Arc`; the executor validates every range against it.
                let report = unsafe { aspace.swap_out_reclaim_plan(&plan, ctx) };
                freed = freed.saturating_add(report.swapped_pages);
            }
            if swap && freed < target {
                freed += of_all.swap_out_of(&aspace, target - freed, scan);
            }
        }
    }
    freed
}

#[cfg(target_arch = "x86_64")]
impl TaskAnonReclaimer {
    /// `partition`: this kswapd worker's (index, count); candidate
    /// ranges are filtered to virtual addresses whose hash bucket
    /// the worker owns, so parallel workers swap disjoint ranges.
    /// Deferred-flush/lazyfree tiers stay leader-only (worker 0 /
    /// unpartitioned) — they are cheap and not range-partitioned.
    fn reclaim_anon_partitioned(
        &self,
        ctx: &ReclaimCtx,
        partition: Option<(usize, usize)>,
    ) -> usize {
        use narf_memory::reclaim::plan_reclaim_ranges;
        use narf_scheduler::TaskId;

        let target_pages = ctx.target_pages;
        let scan = AnonScan {
            by: ctx.flags,
            ..AnonScan::ALL
        };
        let mut freed = 0usize;
        let mut of_all = SharedSwapOut::new();
        for (tid, pid) in crate::task::snapshot_identities() {
            if freed >= target_pages {
                break;
            }
            // Kernel identities have no memory of a program. Init's is like any
            // other, as on Linux.
            if pid == 0 {
                continue;
            }
            // Only user processes have an address space; a kernel task or an
            // already-reaped zombie resolves to None and is skipped.
            // A user reference for the scan (Linux `mmget_not_zero`), which leaves an
            // exit that falls to it to a worker: a space
            // whose last task is gone is being emptied by `exit_mmap` and has
            // nothing left worth swapping.
            let Some(aspace) = narf_scheduler::address_space_of_live(TaskId(tid))
                .and_then(|aspace| LateUser::of(&aspace))
            else {
                continue;
            };
            // Tier zero: drain this space's deferred-flush quarantine — the
            // parked frames are already unmapped and only await their batch
            // invalidation, so under pressure they are the cheapest memory
            // in the system.
            if partition.is_none_or(|(worker, _)| worker == 0) {
                aspace.flush_deferred();
            }
            let remaining = target_pages - freed;
            // First tier: discard still-clean MADV_FREE pages — no IO, no
            // swap requirement, exactly the pages userspace already declared
            // disposable. Linux reclaims lazyfree pages before swapping for
            // the same reason.
            if partition.is_none_or(|(worker, _)| worker == 0) {
                let given_up = aspace.discard_lazyfree_pages_for(&ctx.with_target(remaining));
                freed = freed.saturating_add(given_up);
            }
            if freed >= target_pages {
                break;
            }
            let remaining = target_pages - freed;
            // Collect this space's cold private-anon runs (bounded to what we
            // still need), plan a bounded batch, and execute it. Holding the
            // `Arc` pins the address space so its `Drop` teardown cannot free
            // the same frames concurrently, and the executor validates every
            // range's root against this space.
            let mut candidates = alloc::vec::Vec::new();
            // Collect wider when partitioned: only this worker's
            // bucket share survives the filter below.
            let collect = match partition {
                Some((_, workers)) => remaining.saturating_mul(workers.max(1)),
                None => remaining,
            };
            let mut walk = AnonWalk::default();
            aspace.collect_anon_reclaim_candidates_in(&mut candidates, collect, scan, &mut walk);
            if let Some((worker, workers)) = partition {
                candidates.retain(|c| {
                    narf_memory::reclaim::kswapd_worker_owns_addr(c.base.as_u64(), worker, workers)
                });
            }
            let plan = plan_reclaim_ranges(&candidates, remaining, remaining);
            if !plan.ranges.is_empty() {
                // SAFETY: `aspace` is a live identity-reachable root pinned by the
                // `Arc`; the swap executor's per-page transition table keeps each
                // selected page owned by this space for the transaction even under
                // a concurrent fault on a sibling thread.
                let report = unsafe { aspace.swap_out_reclaim_plan(&plan, ctx) };
                freed = freed.saturating_add(report.swapped_pages);
            }
            // What it shares with others since a fork goes for all of them.
            if freed < target_pages && partition.is_none_or(|(worker, _)| worker == 0) {
                freed += of_all.swap_out_of(&aspace, target_pages - freed, scan);
            }
        }
        freed
    }
}

#[cfg(not(target_arch = "x86_64"))]
impl AnonReclaimer for TaskAnonReclaimer {
    fn reclaim_anon(&self, _ctx: &ReclaimCtx) -> usize {
        // Swap is x86_64-only today; nothing to reclaim elsewhere.
        0
    }
}

/// Install the default anon-reclaim policy into the memory crate. Call once at
/// boot, before kswapd runs.
pub fn install() {
    narf_memory::set_last_user_hook(|| {
        // SAFETY: the work is a static.
        unsafe { workqueue::queue_work(workqueue::system_unbound_wq(), &LAST_USERS) };
    });
    narf_memory::reclaim::register_anon_reclaimer(&TASK_ANON_RECLAIMER);
}

/// Ends the address spaces whose last user was one that reclaimed.
static LAST_USERS: WorkStruct = WorkStruct::new(WorkFn::Sync(put_last_users));

fn put_last_users(_: WorkRef) {
    narf_memory::put_last_users();
}
