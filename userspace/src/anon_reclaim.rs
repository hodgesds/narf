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

use narf_memory::reclaim::{AnonReclaimer, ReclaimCtx};

/// The default NARF anon-reclaim policy: walk resident user address spaces,
/// swap out their coldest private-anonymous ranges until the target is met.
struct TaskAnonReclaimer;

static TASK_ANON_RECLAIMER: TaskAnonReclaimer = TaskAnonReclaimer;

impl AnonReclaimer for TaskAnonReclaimer {
    fn reclaim_anon(&self, ctx: &ReclaimCtx) -> usize {
        // Node/memcg scope is plumbed but not yet applied: the scan
        // still walks every aspace (tracker #3822 remainder).
        self.reclaim_anon_partitioned(ctx.target_pages, None)
    }

    fn reclaim_anon_worker(&self, ctx: &ReclaimCtx, worker: usize, workers: usize) -> usize {
        self.reclaim_anon_partitioned(ctx.target_pages, Some((worker, workers)))
    }
}

impl TaskAnonReclaimer {
    /// `partition`: this kswapd worker's (index, count); candidate
    /// ranges are filtered to virtual addresses whose hash bucket
    /// the worker owns, so parallel workers swap disjoint ranges.
    /// Deferred-flush/lazyfree tiers stay leader-only (worker 0 /
    /// unpartitioned) — they are cheap and not range-partitioned.
    fn reclaim_anon_partitioned(
        &self,
        target_pages: usize,
        partition: Option<(usize, usize)>,
    ) -> usize {
        use narf_scheduler::TaskId;

        // Pages in the swap cache that nobody maps any more go first: their
        // leaves are swap entries already, and the slot of most of them has
        // their contents (the anonymous LRU in Linux has them too). The cache
        // is not range-partitioned, so only the leader worker takes it.
        let mut freed = if partition.is_none_or(|(worker, _)| worker == 0) {
            narf_memory::shrink_swap_cache(target_pages)
        } else {
            0
        };
        for (tid, pid) in crate::task::snapshot_identities() {
            if freed >= target_pages {
                break;
            }
            // Never swap init (pid 1) or kernel identities (pid 0).
            if pid <= 1 {
                continue;
            }
            // Only user processes have an address space; a kernel task or an
            // already-reaped zombie resolves to None and is skipped.
            // A user reference for the scan (Linux `mmget_not_zero`): a space
            // whose last task is gone is being emptied by `exit_mmap` and has
            // nothing left worth swapping.
            let Some(aspace) = narf_scheduler::address_space_of_live(TaskId(tid))
                .and_then(|aspace| aspace.mmget_not_zero())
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
                freed = freed.saturating_add(aspace.discard_lazyfree_pages(remaining));
            }
            if freed >= target_pages {
                break;
            }
            freed = freed.saturating_add(swap_out(&aspace, target_pages - freed, partition));
        }
        freed
    }
}

/// Second tier: swap out the coldest pages of one address space, up to
/// `remaining` of them.
fn swap_out(
    aspace: &narf_memory::AddressSpace,
    remaining: usize,
    partition: Option<(usize, usize)>,
) -> usize {
    use narf_memory::reclaim::plan_reclaim_ranges;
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
    aspace.collect_anon_reclaim_candidates(&mut candidates, collect);
    if let Some((worker, workers)) = partition {
        candidates.retain(|c| {
            narf_memory::reclaim::kswapd_worker_owns_addr(c.base.as_u64(), worker, workers)
        });
    }
    if candidates.is_empty() {
        return 0;
    }
    let plan = plan_reclaim_ranges(&candidates, remaining, remaining);
    if plan.ranges.is_empty() {
        return 0;
    }
    // SAFETY: `aspace` is a live identity-reachable root pinned by the
    // `Arc`; the executor checks each page again under its region lock.
    let report = unsafe { aspace.swap_out_reclaim_plan(&plan) };
    report.swapped_pages
}

/// Install the default anon-reclaim policy into the memory crate. Call once at
/// boot, before kswapd runs.
pub fn install() {
    narf_memory::reclaim::register_anon_reclaimer(&TASK_ANON_RECLAIMER);
}
