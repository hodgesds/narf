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
use narf_memory::reclaim::ReclaimFlags;
use narf_memory::reclaim::{AnonReclaimer, ReclaimCtx};

/// The default NARF anon-reclaim policy: walk resident user address spaces,
/// swap out their coldest private-anonymous ranges until the target is met.
struct TaskAnonReclaimer;

static TASK_ANON_RECLAIMER: TaskAnonReclaimer = TaskAnonReclaimer;

#[cfg(target_arch = "x86_64")]
impl AnonReclaimer for TaskAnonReclaimer {
    fn reclaim_anon(&self, ctx: &ReclaimCtx) -> usize {
        // The node scope is plumbed but not yet applied (tracker #3822
        // remainder).
        if ctx.memcg == 0 {
            return self.reclaim_anon_partitioned(ctx, None, |_| true);
        }
        // The pages of a cgroup are mostly those of its own processes, but a
        // process that moved away left its pages charged here.
        let memcg = ctx.memcg as u32;
        let member = |pid| narf_memory::memcg::is_member(pid, memcg);
        let freed = self.reclaim_anon_partitioned(ctx, None, member);
        let rest = ctx.target_pages.saturating_sub(freed);
        if rest == 0 || ctx.flags.contains(ReclaimFlags::NO_SWAP) {
            return freed;
        }
        freed + self.reclaim_anon_partitioned(&ctx.with_target(rest), None, |pid| !member(pid))
    }

    fn reclaim_anon_worker(&self, ctx: &ReclaimCtx, worker: usize, workers: usize) -> usize {
        self.reclaim_anon_partitioned(ctx, Some((worker, workers)), |_| true)
    }
}

#[cfg(target_arch = "x86_64")]
impl TaskAnonReclaimer {
    /// Reclaim from the processes `whose` accepts, by pid.
    ///
    /// `partition`: this kswapd worker's (index, count); candidate
    /// ranges are filtered to virtual addresses whose hash bucket
    /// the worker owns, so parallel workers swap disjoint ranges.
    /// Deferred-flush/lazyfree tiers stay leader-only (worker 0 /
    /// unpartitioned) — they are cheap and not range-partitioned.
    fn reclaim_anon_partitioned(
        &self,
        ctx: &ReclaimCtx,
        partition: Option<(usize, usize)>,
        whose: impl Fn(u64) -> bool,
    ) -> usize {
        use narf_memory::reclaim::plan_reclaim_ranges;
        use narf_scheduler::TaskId;

        let target_pages = ctx.target_pages;
        let cheap_tiers = partition.is_none_or(|(worker, _)| worker == 0);
        let mut freed = 0usize;
        for (tid, pid) in crate::task::snapshot_identities() {
            if freed >= target_pages {
                break;
            }
            // Never swap init (pid 1) or kernel identities (pid 0).
            if pid <= 1 || !whose(pid) {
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
            // What a process outside the cgroup being reclaimed has unmapped or
            // given up is not looked at.
            let cheap_tiers = cheap_tiers
                && (ctx.memcg == 0 || narf_memory::memcg::is_member(pid, ctx.memcg as u32));
            // Tier zero: drain this space's deferred-flush quarantine — the
            // parked frames are already unmapped and only await their batch
            // invalidation, so under pressure they are the cheapest memory
            // in the system.
            if cheap_tiers {
                aspace.flush_deferred();
            }
            let remaining = target_pages - freed;
            // First tier: discard still-clean MADV_FREE pages — no IO, no
            // swap requirement, exactly the pages userspace already declared
            // disposable. Linux reclaims lazyfree pages before swapping for
            // the same reason.
            if cheap_tiers {
                freed = freed.saturating_add(aspace.discard_lazyfree_pages(remaining));
            }
            if freed >= target_pages {
                break;
            }
            if ctx.flags.contains(ReclaimFlags::NO_SWAP) {
                continue;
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
            aspace.collect_anon_reclaim_candidates_in(&mut candidates, collect, ctx.memcg as u32);
            if let Some((worker, workers)) = partition {
                candidates.retain(|c| {
                    narf_memory::reclaim::kswapd_worker_owns_addr(c.base.as_u64(), worker, workers)
                });
            }
            if candidates.is_empty() {
                continue;
            }
            let plan = plan_reclaim_ranges(&candidates, remaining, remaining);
            if plan.ranges.is_empty() {
                continue;
            }
            // SAFETY: `aspace` is a live identity-reachable root pinned by the
            // `Arc`; the swap executor's per-page transition table keeps each
            // selected page owned by this space for the transaction even under
            // a concurrent fault on a sibling thread.
            let report = unsafe { aspace.swap_out_reclaim_plan(&plan) };
            freed = freed.saturating_add(report.swapped_pages);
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
    narf_memory::reclaim::register_anon_reclaimer(&TASK_ANON_RECLAIMER);
}
