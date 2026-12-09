// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#![no_std]

//! Compile proof that scheduling policy can live in a separate crate.
//!
//! This crate intentionally depends only on `narf-scheduler`'s public API.
//! It cannot name `TaskSlot`, run-queue locks, stack/domain switch state, or
//! architecture context-switch functions.

use narf_scheduler::{
    BudgetEligibility, CpuId, CpuSchedContext, FreqHint, RunQueue, SchedClass, SchedTopology,
    Scheduler, TaskHandle, TaskMeta, TaskQueueEvent, WorkKind, MAX_CPUS,
};

/// Example budget-aware strict-class policy.
///
/// Placement is topology-aware through the scheduler's public API only:
/// [`Scheduler::select_task_rq`] receives the live topology, and this
/// policy prefers a fully idle core in the wakee's own LLC, then the most
/// preferred idle core by asym rank, before falling back to the built-in
/// idle-sibling search. It never names scheduler internals — the same
/// code an out-of-tree policy would write.
#[derive(Copy, Clone, Debug, Default)]
pub struct BudgetAwareClassPolicy;

impl Scheduler for BudgetAwareClassPolicy {
    fn name(&self) -> &'static str {
        "example-budget-aware-class"
    }

    fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        let mut best: Option<(TaskHandle, TaskMeta)> = None;

        for (handle, meta) in queue.iter_meta() {
            if !meta.runnable || meta.budget_state.eligibility == BudgetEligibility::Throttled {
                continue;
            }

            // Policy can inspect work kind and immutable budget/accounting
            // snapshots. The core remains the only component that can charge,
            // throttle, remove a queue slot, or switch its execution context.
            let candidate_rank = effective_rank(&meta);

            let replace = match best {
                None => true,
                Some((_, incumbent)) => {
                    let incumbent_rank = effective_rank(&incumbent);
                    if candidate_rank != incumbent_rank {
                        candidate_rank > incumbent_rank
                    } else if meta.priority != incumbent.priority {
                        meta.priority.raw() < incumbent.priority.raw()
                    } else if meta.class == SchedClass::Realtime
                        && incumbent.class == SchedClass::Realtime
                    {
                        match (meta.deadline_cycles, incumbent.deadline_cycles) {
                            (Some(candidate), Some(current)) => candidate < current,
                            (Some(_), None) => true,
                            _ => false,
                        }
                    } else {
                        false
                    }
                }
            };
            if replace {
                best = Some((handle, meta));
            }
        }

        best.map(|(handle, _)| handle)
    }

    fn select_task_rq(
        &self,
        prev_cpu: CpuId,
        waker_cpu: CpuId,
        is_online: &dyn Fn(CpuId) -> bool,
        is_idle: &dyn Fn(CpuId) -> bool,
        allowed: &dyn Fn(CpuId) -> bool,
        topology: &SchedTopology,
    ) -> Option<CpuId> {
        // Wake-affine first: the waker's CPU when it is idle and shares a
        // cache with the previous CPU — a local enqueue, no IPI.
        if waker_cpu != prev_cpu
            && is_online(waker_cpu)
            && is_idle(waker_cpu)
            && allowed(waker_cpu)
            && shares_llc(topology, waker_cpu.0 as usize, prev_cpu.0 as usize)
        {
            return Some(waker_cpu);
        }
        // Then a fully idle core in the previous CPU's LLC, most preferred
        // first by asym rank: same cache, no SMT contention.
        if let Some(cpu) = best_idle_core_in_llc(topology, prev_cpu, is_online, is_idle, allowed) {
            return Some(cpu);
        }
        // Otherwise the built-in idle-sibling search over the same public
        // surface (LLC, then node, then any CPU).
        topology.select_idle_sibling(prev_cpu, waker_cpu, is_online, is_idle, allowed)
    }

    fn on_tick(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) {
        // The schedutil-hint shape: the policy knows its queue depth,
        // so it states the frequency instead of letting the governor
        // infer it from sampled utilisation. A backlogged CPU wants
        // full frequency; a drained one returns to governor control.
        // This is the same public surface an out-of-tree policy uses —
        // no `power` dependency, no backend knowledge.
        let backlogged = queue.iter_meta().any(|(_, meta)| meta.runnable);
        if backlogged {
            ctx.set_freq_hint(FreqHint::Util(1000));
        } else {
            ctx.clear_freq_hint();
        }
    }

    fn on_task_queue_event(&self, _cpu: CpuId, _event: TaskQueueEvent) {
        // A stateful external policy can maintain its own per-CPU index here.
        // The executor's RunQueue snapshot remains authoritative.
    }
}

fn effective_rank(meta: &TaskMeta) -> u8 {
    let budgeted_softirq_overrun = meta.work_kind == WorkKind::SoftIrq
        && meta.budget.share_ppm < 1_000_000
        && meta.account.overruns != 0;
    meta.class
        .rank()
        .saturating_sub(u8::from(budgeted_softirq_overrun))
}

/// Whether `a` and `b` share a last-level cache (an unknown LLC falls
/// back to the NUMA test, as the built-in search does).
fn shares_llc(topology: &SchedTopology, a: usize, b: usize) -> bool {
    let llc = topology.llc_span(b);
    if llc != 0 && topology.llc_span(a) != 0 {
        llc & (1 << a) != 0
    } else {
        let node = topology.node_span(b);
        node == 0 || node & (1 << a) != 0
    }
}

/// The most preferred fully idle core in `prev_cpu`'s LLC: every thread
/// of the core idle, online, and inside the wakee's affinity. `None`
/// when the LLC holds no fully idle core. Ranked by asym priority when
/// packing is on; without a ranking the first such core in scan order
/// wins.
fn best_idle_core_in_llc(
    topology: &SchedTopology,
    prev_cpu: CpuId,
    is_online: &dyn Fn(CpuId) -> bool,
    is_idle: &dyn Fn(CpuId) -> bool,
    allowed: &dyn Fn(CpuId) -> bool,
) -> Option<CpuId> {
    let prev = prev_cpu.0 as usize;
    let sibling_idle = |cpu: usize| {
        let id = CpuId(cpu as u32);
        !is_online(id) || is_idle(id)
    };
    let mut best: Option<usize> = None;
    let mut span = topology.llc_span(prev) & !(1 << prev);
    while span != 0 {
        let cpu = span.trailing_zeros() as usize;
        span &= span - 1;
        if cpu >= MAX_CPUS || cpu == prev {
            continue;
        }
        let id = CpuId(cpu as u32);
        if !is_online(id) || !allowed(id) || !is_idle(id) {
            continue;
        }
        if !topology.is_core_idle(cpu, &sibling_idle) {
            continue;
        }
        let outranks =
            best.is_none_or(|best| topology.asym_packing() && topology.asym_prefer(cpu, best));
        if best.is_none() || outranks {
            best = Some(cpu);
        }
    }
    best.map(|cpu| CpuId(cpu as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use narf_scheduler::Scheduler;

    /// Fabricated topology, built only through the public API: three
    /// cores on LLC 0, one core on LLC 1, one NUMA node. Core 2 is the
    /// most preferred, core 0 the least.
    fn fabricated() -> SchedTopology {
        let topology = SchedTopology::new();
        for cpu in 0..8usize {
            topology.register(cpu, Some(cpu as u64 / 2), Some(if cpu < 6 { 0 } else { 1 }));
        }
        topology.set_nodes(|cpu| (cpu < 8).then_some(0));
        for cpu in 0..8usize {
            topology.set_core_prio([166, 171, 186, 176][cpu / 2], cpu);
        }
        topology.set_itmt_support();
        topology
    }

    fn place(topology: &SchedTopology, prev: u32, idle: &[u32], allowed: &[u32]) -> Option<u32> {
        let policy = BudgetAwareClassPolicy;
        let is_online = |cpu: CpuId| cpu.0 < 8;
        let is_idle = |cpu: CpuId| idle.contains(&cpu.0);
        let is_allowed = |cpu: CpuId| allowed.contains(&cpu.0);
        policy
            .select_task_rq(
                CpuId(prev),
                CpuId(prev),
                &is_online,
                &is_idle,
                &is_allowed,
                topology,
            )
            .map(|cpu| cpu.0)
    }

    #[test]
    fn topology_queries_name_spans_and_ranking() {
        let topology = fabricated();
        assert_eq!(topology.smt_mask(0), 0b11);
        assert_eq!(topology.llc_span(0), 0b0011_1111);
        assert_eq!(topology.llc_span(6), 0b1100_0000);
        assert_eq!(topology.node_span(0), 0xff);
        assert_eq!(topology.core_prio(4), 186);
        assert!(topology.asym_prefer(4, 2));
        assert!(topology.asym_packing());
        assert_eq!(topology.smt_mask(MAX_CPUS), 0);
    }

    #[test]
    fn placement_prefers_idle_core_in_same_llc() {
        let topology = fabricated();
        // Cores 1 (CPUs 2,3) idle in the same LLC; core 3 (CPUs 6,7)
        // idle in the other LLC — the same-LLC core wins.
        assert_eq!(
            place(&topology, 0, &[2, 3, 6], &[0, 1, 2, 3, 4, 5, 6, 7]),
            Some(2)
        );
    }

    #[test]
    fn placement_prefers_most_preferred_idle_core() {
        let topology = fabricated();
        // Cores 1 and 2 idle in the same LLC; core 2 outranks core 1
        // even though core 1 comes first in scan order.
        assert_eq!(
            place(&topology, 0, &[2, 3, 4, 5], &[0, 1, 2, 3, 4, 5, 6, 7]),
            Some(4)
        );
    }

    #[test]
    fn placement_respects_affinity_and_empty_idle() {
        let topology = fabricated();
        // The best idle core is forbidden; the next-best allowed one wins.
        assert_eq!(
            place(&topology, 0, &[2, 3, 4, 5], &[0, 1, 2, 3, 6, 7]),
            Some(2)
        );
        // Nothing allowed is idle: no placement.
        assert_eq!(place(&topology, 0, &[2, 3], &[0, 1, 6, 7]), None);
        // Nothing idle at all: no placement.
        assert_eq!(place(&topology, 0, &[], &[0, 1, 2, 3, 4, 5, 6, 7]), None);
    }

    #[test]
    fn freq_hint_round_trip_through_public_api() {
        use core::sync::atomic::{AtomicU64, Ordering};
        use narf_scheduler::{set_freq_hint, set_freq_hint_hook, FreqHint};

        static SEEN: AtomicU64 = AtomicU64::new(u64::MAX);
        fn capture(_cpu: CpuId, hint: FreqHint) {
            SEEN.store(
                match hint {
                    FreqHint::Util(u) => u64::from(u),
                    FreqHint::TargetKhz(khz) => (1u64 << 63) | khz,
                    FreqHint::Clear => u64::MAX - 1,
                },
                Ordering::Release,
            );
        }
        set_freq_hint_hook(capture);
        set_freq_hint(CpuId(1), FreqHint::Util(500));
        assert_eq!(SEEN.load(Ordering::Acquire), 500);
        set_freq_hint(CpuId(1), FreqHint::TargetKhz(4_000_000));
        assert_eq!(SEEN.load(Ordering::Acquire), (1u64 << 63) | 4_000_000);
        set_freq_hint(CpuId(1), FreqHint::Clear);
        assert_eq!(SEEN.load(Ordering::Acquire), u64::MAX - 1);
    }
}
