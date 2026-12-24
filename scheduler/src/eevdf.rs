// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Weighted EEVDF policy (nice and cgroup `cpu.weight`) and shared
//! fair wake-preemption decision.
//!
//! Linux `kernel/sched/fair.c` (`calc_delta_fair`, `vruntime_eligible`,
//! `pick_eevdf`, `set_protect_slice`/`protect_slice`, `wakeup_preempt_fair`;
//! `RUN_TO_PARITY` in `kernel/sched/features.h`) charges virtual runtime in
//! inverse proportion to weight, so a task's CPU share tracks its
//! `sched_prio_to_weight` value rather than its nice level merely breaking
//! ties:
//!
//! - charge: `vruntime += elapsed * NICE_0_LOAD / weight`;
//! - virtual deadline: `ve + slice * NICE_0_LOAD / weight`, where `slice` is
//!   the entity's request — a custom `sched_setattr` slice, else the fair
//!   base slice for a user task, else the EEVDF base horizon for a kernel
//!   task (see `user_policy::request_slice_cycles`);
//! - eligibility/lag: `ve` at or below the weight-weighted average virtual
//!   runtime `V = sum(w_i * ve_i) / sum(w_i)` is eligible, with lag
//!   `V - ve`; the pick is the earliest virtual deadline among eligible
//!   entities of the winning budget tier and class;
//! - reweighting preserves lag in real time: the virtual lag scales by
//!   `old_weight / new_weight` ([`reweight_vruntime`]).
//!
//! NARF keeps two adaptations from the equal-weight predecessor. First, the
//! sleeper credit is bounded: a parked task's runtime is frozen, and when it
//! wakes the core places it at most one base slice of *real* credit
//! behind the CPU floor (`vfloor - BASE * NICE_0_LOAD / weight`), where
//! Linux instead places a waking task by the lag it had when it left the
//! queue (`place_entity`). The wake decision applies the same bound to every
//! entity ([`v_eff`]); the pick lets a task that waits for its turn lag
//! further ([`v_queued`]). Second, the protected slice comes before the
//! eligibility drop in the wake decision: with frozen runtimes the service
//! the runner received while its peer slept counts against the runner, so
//! the Linux order would hand the CPU to every waking peer as soon as the
//! runner had run a little longer than it. A fair peer therefore never
//! preempts the runner before its request slice has run, and past the slice
//! the Linux order applies. The price is that a peer Linux would let
//! preempt (one that left the queue with positive lag) waits up to one
//! request slice. A higher class, or a higher realtime priority, preempts
//! at once; that is decided before this rule is consulted. Within a fair
//! class nice is *not* a strict priority: it enters only through weight,
//! so a low-nice peer neither preempts inside the protected slice nor is a
//! high-nice peer ignored — both are weighed by lag and deadline.
//!
//! The entity weight is the nice weight scaled by the hierarchical
//! cgroup `cpu.weight` (`nice_weight * cpu.weight / 100`, fair classes
//! only; RT/DL and the idle class are exempt, as in Linux), carried
//! separately from nice so a weight write never rewrites priority.
//! `cpu.idle` demotes a fair entity below non-idle fair peers in the
//! pick and the wake decision. This is still not Linux's group
//! runqueue hierarchy: there is no per-group runqueue or group lag,
//! the cgroup weight scales the entity directly. The native classes
//! remain strict above the fair group even though Linux folds
//! `SCHED_BATCH`/`SCHED_IDLE` into the fair class (defect 7). Two
//! Linux behaviours are approximated across that strict boundary: the
//! `SCHED_BATCH` wakeup penalty (a batch wakee does not preempt a
//! non-batch runner; a non-batch wakee is not held off by a batch
//! runner's protected slice), and a tiny-share idle bypass so `Idle`
//! work is not strictly starved by fair work.

use crate::affinity::CpuId;
use crate::budget::BudgetEligibility;
use crate::policy::{CpuSchedContext, RunQueue, SchedRow, Scheduler, TaskHandle, WakePreemption};
use crate::priority::{Priority, SchedClass};
use core::sync::atomic::Ordering;

use crate::SchedTopology;
use crate::EEVDF_BASE_SLICE;

/// Weighted EEVDF policy. Zero-sized: all state is core-owned, apart from
/// the per-CPU idle-bypass floor below.
#[derive(Copy, Clone, Debug, Default)]
pub struct EevdfScheduler;

/// `NICE_0_LOAD`: the weight of a nice-0 task, and the scale virtual
/// runtime is charged in.
pub(crate) const NICE0_WEIGHT: u64 = 1024;

/// Floor advance (and idle lag) between idle tiny-share bypasses: 128
/// base slices (~80 ms at the 625 µs horizon), so an idle dispatch is a
/// small fraction of fair service rather than strict starvation.
pub(crate) const IDLE_BYPASS_INTERVAL: u64 = EEVDF_BASE_SLICE * 128;

/// The idle class's virtual-time floor at the last idle bypass pick, per CPU.
static IDLE_BYPASS_FLOOR: [core::sync::atomic::AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Whether an idle candidate with raw `idle_vruntime` is due its
/// tiny-share bypass at floor `vfloor`, given the floor `last_bypass`
/// of the previous bypass on this CPU. Pure for unit testing.
pub(crate) fn idle_bypass_due(vfloor: u64, last_bypass: u64, idle_vruntime: u64) -> bool {
    vfloor.saturating_sub(idle_vruntime) >= IDLE_BYPASS_INTERVAL
        && vfloor.saturating_sub(last_bypass) >= IDLE_BYPASS_INTERVAL
}

/// Test-only: clear the idle-bypass floors with the queue reset.
#[doc(hidden)]
pub(crate) fn __reset_idle_bypass_for_test() {
    for cell in IDLE_BYPASS_FLOOR.iter() {
        cell.store(0, Ordering::Relaxed);
    }
}

/// Linux `load_weight` for an entity: `sched_prio_to_weight[nice]`
/// scaled by the hierarchical cgroup `cpu.weight` for the fair
/// classes (`nice_weight * cpu.weight / 100`, so the default weight
/// 100 is neutral and nice and cgroup weight compose multiplicatively
/// as they do through Linux's group hierarchy), `WEIGHT_IDLEPRIO` for
/// the idle class (a `SCHED_IDLE` task's nice does not move its
/// weight, and `cpu.weight` is a fair-class property), and neutral
/// for realtime and deadline, whose ordering never reads vruntime —
/// charging either at the nice weight its encoded priority would
/// clamp to would bury or credit it on a later demotion to a fair
/// class. RT is likewise exempt from `cpu.weight` in Linux.
#[inline]
pub(crate) fn weight(class: SchedClass, priority: Priority, cgroup_weight: u32) -> u32 {
    match class {
        SchedClass::Idle => crate::pelt::IDLE_POLICY_WEIGHT,
        SchedClass::Realtime | SchedClass::Deadline => NICE0_WEIGHT as u32,
        _ => {
            let base = u64::from(crate::pelt::nice_weight(priority.raw()));
            let scaled = base * u64::from(cgroup_weight.clamp(1, 10_000)) / 100;
            u32::try_from(scaled).unwrap_or(u32::MAX).max(1)
        }
    }
}

/// Linux `calc_delta_fair`: `delta * NICE_0_LOAD / weight`, the virtual
/// runtime a real interval (or a request slice) costs an entity of this
/// weight. A nonzero interval charges at least one virtual cycle, so a
/// high-weight task cannot run forever in sub-quantum polls for free.
#[inline]
pub(crate) fn calc_delta_fair(delta: u64, weight: u32) -> u64 {
    if delta == 0 {
        return 0;
    }
    let scaled = (u128::from(delta) * u128::from(NICE0_WEIGHT)) / u128::from(weight.max(1));
    u64::try_from(scaled).unwrap_or(u64::MAX).max(1)
}

/// Inverse of [`calc_delta_fair`], rounding up: the real interval a virtual
/// advance takes at this weight. Used to turn a virtual wake boundary back
/// into the elapsed-cycles `WakePreemption::After` the core defers to.
#[inline]
fn real_delta(virtual_delta: u128, weight: u32) -> u128 {
    let w = u128::from(weight.max(1));
    (virtual_delta * w).div_ceil(u128::from(NICE0_WEIGHT))
}

/// Effective virtual runtime with the bounded sleeper-credit clamp: at most
/// one base slice of real credit behind the floor, whatever the weight.
#[inline]
pub(crate) fn v_eff(vruntime: u64, vfloor: u64, weight: u32) -> u64 {
    vruntime.max(vfloor.saturating_sub(calc_delta_fair(EEVDF_BASE_SLICE, weight)))
}

/// The most a runnable task may lag its class's floor: twice its request
/// `slice_cycles`, or twice the executor's default slice if that is longer. The
/// size is Linux's, which bounds the lag an entity takes along when it leaves
/// the queue to twice its slice and at least a tick (`update_entity_lag`).
///
/// Tasks that take turns stay well inside this. One that stays runnable while
/// `cpu.idle` or an exhausted `cpu.max` holds it back does not, and would then
/// keep its peers waiting for as long as it was held.
#[inline]
pub(crate) fn lag_limit(slice_cycles: u64, weight: u32) -> u64 {
    let real = slice_cycles.max(crate::stackful::DEFAULT_SLICE_CYCLES);
    calc_delta_fair(real.saturating_mul(2), weight)
}

/// Virtual runtime of a queued entity as the pick sees it: its own, bounded by
/// [`lag_limit`].
///
/// Not [`v_eff`], whose bound is smaller than an ordinary request slice. That
/// one is for a task that slept, and the core has stored it by the time the
/// task is queued. Applied to a task that waits for its turn, it moves the
/// task's deadline along with the floor, so peers with an earlier one keep
/// winning until none of them is eligible: a nice-5 task beside four at nice 0
/// can wait for seconds.
#[inline]
pub(crate) fn v_queued(vruntime: u64, vfloor: u64, weight: u32, slice_cycles: u64) -> u64 {
    vruntime.max(vfloor.saturating_sub(lag_limit(slice_cycles, weight)))
}

/// Virtual deadline of a queued entity, [`v_queued`]` + slice / weight` (Linux
/// `entity_deadline` over the entity's request slice).
#[inline]
pub(crate) fn d_eff(vruntime: u64, vfloor: u64, weight: u32, slice_cycles: u64) -> u64 {
    v_queued(vruntime, vfloor, weight, slice_cycles)
        .saturating_add(calc_delta_fair(slice_cycles, weight))
}

/// Linux `vruntime_eligible` without a rounded average: `ve` is eligible
/// iff `ve * sum(w) <= sum(w * ve)` over its group (lag `V - ve >= 0`).
#[inline]
pub(crate) fn eligible(ve: u64, sum_weighted_ve: u128, sum_weight: u128) -> bool {
    u128::from(ve) * sum_weight <= sum_weighted_ve
}

/// Reweight an entity from `old_weight` to `new_weight` preserving its lag
/// in real time (Linux `reweight_entity` + `place_entity`): the virtual
/// lag against `vfloor` — the core's stand-in for the group average `V` —
/// scales by `old / new`, so the service the entity is owed (or owes)
/// does not change just because its nice did. Positive lag is read through
/// the bounded-credit clamp, so a long sleeper reweights its capped credit,
/// not its frozen runtime; negative lag (debt) is preserved in full.
pub(crate) fn reweight_vruntime(
    vruntime: u64,
    vfloor: u64,
    old_weight: u32,
    new_weight: u32,
) -> u64 {
    if old_weight == new_weight {
        return vruntime;
    }
    let lag = i128::from(vfloor) - i128::from(v_eff(vruntime, vfloor, old_weight));
    place_lag(lag, vfloor, old_weight, new_weight)
}

/// Move an entity from the class whose floor is `from` to the one whose floor
/// is `to`. The two clocks have nothing to do with each other, so only the lag
/// carries over, within one base slice of real time either way, as for a move
/// between CPUs: the runtime of a realtime task may be seconds past its floor,
/// and is no debt to the fair class.
pub(crate) fn rebase_vruntime(
    vruntime: u64,
    from: u64,
    to: u64,
    old_weight: u32,
    new_weight: u32,
) -> u64 {
    let width = calc_delta_fair(EEVDF_BASE_SLICE, old_weight);
    let near = vruntime.clamp(from.saturating_sub(width), from.saturating_add(width));
    place_lag(
        i128::from(from) - i128::from(near),
        to,
        old_weight,
        new_weight,
    )
}

/// The runtime that lags `floor` by `lag`, given at `old_weight`, once the
/// entity has `new_weight`.
fn place_lag(lag: i128, floor: u64, old_weight: u32, new_weight: u32) -> u64 {
    let lag = lag * i128::from(old_weight) / i128::from(new_weight.max(1));
    let placed = i128::from(floor) - lag;
    u64::try_from(placed).unwrap_or(if placed < 0 { 0 } else { u64::MAX })
}

/// Eligibility tier order for a pick: `Eligible` (2) beats `Borrowable` (1);
/// `Throttled` (0) is never dispatchable. Higher is better.
#[inline]
fn tier(e: BudgetEligibility) -> u8 {
    match e {
        BudgetEligibility::Eligible => 2,
        BudgetEligibility::Borrowable => 1,
        BudgetEligibility::Throttled => 0,
    }
}

/// Weighted adaptation of Linux's wake preemption with slice protection.
/// The runner is detached from RunQueue, so include its live runtime
/// explicitly: its virtual clock advances at its own weight, its protected
/// deadline is the one published at dispatch (request slice over weight),
/// and peers are weighed by lag against the weight-weighted average, not
/// counted. Collecting the weighted sums and the earliest eligible peer
/// deadline needs one allocation-free scan. All runtime comparisons use
/// the bounded-credit view of a sleeper ([`v_eff`]).
#[derive(Debug)]
pub(crate) struct FairWake {
    start: u64,
    now: u64,
    deadline: u64,
    elapsed: u64,
    floor: u64,
    weight: u32,
    peer_sum: u128,
    peer_weight: u128,
    peers: u64,
}

impl FairWake {
    pub(crate) fn new(ctx: &CpuSchedContext) -> Self {
        let weight = weight(
            ctx.current.class,
            ctx.current.priority,
            ctx.current.cgroup.weight,
        );
        let ran = calc_delta_fair(ctx.elapsed, weight);
        // A floor within what the runner has run since its dispatch may be one
        // it raised itself, running alone (`crate::advance_lone_vfloor`). To
        // start from there would count that run twice.
        let start = if ctx.vfloor <= ctx.current.vruntime.saturating_add(ran) {
            ctx.current.vruntime
        } else {
            v_eff(ctx.current.vruntime, ctx.vfloor, weight)
        };
        Self {
            start,
            now: start.saturating_add(ran),
            deadline: start
                .saturating_add(ctx.current.vdeadline.saturating_sub(ctx.current.vruntime)),
            elapsed: ctx.elapsed,
            floor: ctx.vfloor,
            weight,
            peer_sum: 0,
            peer_weight: 0,
            peers: 0,
        }
    }

    /// First pass: fold a peer into the weighted sums eligibility is
    /// judged against.
    pub(crate) fn observe(
        &mut self,
        vruntime: u64,
        class: SchedClass,
        priority: Priority,
        cgroup_weight: u32,
    ) {
        let w = weight(class, priority, cgroup_weight);
        let v = v_eff(vruntime, self.floor, w);
        self.peer_sum += u128::from(w) * u128::from(v);
        self.peer_weight += u128::from(w);
        self.peers += 1;
    }

    /// Second pass, once the sums are final: would this peer win the pick
    /// with the runner's slice protected — eligible (lag >= 0 against the
    /// group including the runner at its live clock) with a virtual
    /// deadline no later than the runner's? Eligibility cannot be settled
    /// during the first pass, and the earliest-deadline peer is not
    /// necessarily the eligible one (a high-nice peer can hold the
    /// earliest deadline while sitting above the weighted average a
    /// low-nice peer dominates), so callers scan the queue twice, as the
    /// pick does.
    pub(crate) fn peer_wins(
        &self,
        vruntime: u64,
        class: SchedClass,
        priority: Priority,
        cgroup_weight: u32,
        slice_cycles: u64,
    ) -> bool {
        let w = weight(class, priority, cgroup_weight);
        let v = v_eff(vruntime, self.floor, w);
        let group_sum = self.peer_sum + u128::from(self.weight) * u128::from(self.now);
        let group_weight = self.peer_weight + u128::from(self.weight);
        eligible(v, group_sum, group_weight)
            && v.saturating_add(calc_delta_fair(slice_cycles, w)) <= self.deadline
    }

    pub(crate) fn decision(self, peer_wins: bool) -> WakePreemption {
        self.decision_inner(peer_wins, true)
    }

    /// The same decision without the runner's protected slice: a batch
    /// runner is assumed CPU-intensive, so a non-batch fair wakee that is
    /// eligible with an earlier-or-equal deadline preempts at once instead
    /// of waiting out the slice (the `SCHED_BATCH` wakeup penalty).
    pub(crate) fn decision_unprotected(self, peer_wins: bool) -> WakePreemption {
        self.decision_inner(peer_wins, false)
    }

    fn decision_inner(self, peer_wins: bool, protect: bool) -> WakePreemption {
        if self.peers == 0 {
            return WakePreemption::KeepRunning;
        }
        let now = u128::from(self.now);
        // Linux vruntime_eligible() for the runner, against the peers:
        // now <= (sum(w*ve) + w_cur*now)/(W_peers + w_cur) reduces to
        // now * W_peers <= sum(w*ve), whatever the runner's own weight.
        let ineligible = now * self.peer_weight > self.peer_sum;
        // The runner's protected slice. Linux `set_protect_slice` protects
        // up to the entity's deadline when no shorter slice is queued: the
        // request slice published in `vdeadline` at dispatch.
        //
        // Gaming/latency mode (`PREEMPT_SHORT`, debugfs `sched/features`,
        // DEFAULT OFF): drop the protected slice so an eligible woken peer with
        // an earlier-or-equal virtual deadline preempts at once (Linux
        // `PREEMPT_SHORT`), trading throughput batching for a tight wakeup tail.
        // Off keeps NARF's throughput-favoring default untouched (see
        // `crate::preempt_short_enabled`).
        let protected = protect && self.now < self.deadline && !crate::preempt_short_enabled();
        // Real elapsed at which the protected slice ends, from the virtual
        // remainder at the runner's weight. Strictly past `elapsed`
        // whenever `protected` holds.
        let slice_end = u128::from(self.elapsed)
            + real_delta(
                u128::from(self.deadline - self.now.min(self.deadline)),
                self.weight,
            );
        if ineligible {
            if protected {
                // A peer that slept keeps its frozen runtime, so the runner
                // is behind it as soon as it has run a little longer; that
                // is not service the peer is owed. Look again when the
                // slice ends.
                return WakePreemption::After(slice_end.min(u128::from(u64::MAX)) as u64);
            }
            // Past its slice an ineligible runner yields (`pick_eevdf` drops
            // an ineligible current). The earliest peer is necessarily
            // eligible in this case.
            return WakePreemption::Now;
        }
        // The runner is eligible. A peer takes the CPU past the protected
        // slice only if the pick, with the runner's slice protected, is
        // that peer (`peer_wins`, settled by the caller's second pass).
        if !protected && peer_wins {
            return WakePreemption::Now;
        }

        // With peers stationary, the runner first becomes ineligible one
        // virtual cycle past their weighted average. Inside the protected
        // slice nothing changes before the slice ends: a peer that would
        // win the pick, or a runner that has become ineligible, is looked
        // at again then. Keep the exact boundary for the core's existing
        // deferred check instead of a fixed grace period.
        let average = self.peer_sum / self.peer_weight;
        let mut next = real_delta(
            (average + 1).saturating_sub(u128::from(self.start)),
            self.weight,
        );
        if protected {
            next = if peer_wins {
                slice_end
            } else {
                next.max(slice_end)
            };
        }
        if next > u128::from(self.elapsed) && next <= u128::from(u64::MAX) {
            WakePreemption::After(next as u64)
        } else {
            WakePreemption::KeepRunning
        }
    }
}

/// True if `row` is a dispatchable candidate (runnable, not throttled).
#[inline]
fn candidate(row: &SchedRow) -> bool {
    row.runnable && row.eligibility != BudgetEligibility::Throttled
}

impl Scheduler for EevdfScheduler {
    /// Periodic balance, shared with the class policy: RT push/pull and
    /// fair load balance on the tick (Linux `scheduler_tick` runs both
    /// from the fair and RT classes alike). Without this the boot-default
    /// policy had no periodic balance at all — only idle steal.
    fn on_tick(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) {
        crate::policy::periodic_balance_tick(ctx, queue);
    }

    fn wakeup_preemption(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> WakePreemption {
        let mut fair = FairWake::new(ctx);
        let mut unprotected = false;
        for row in queue.iter_sched() {
            if !candidate(&row) || row.handle.task_id() == ctx.current.id {
                continue;
            }
            if row.class != ctx.current.class {
                if row.class.rank() > ctx.current.class.rank() {
                    return WakePreemption::Now;
                }
                continue;
            }
            if row.class == SchedClass::Realtime {
                if row.priority.raw() < ctx.current.priority.raw() {
                    return WakePreemption::Now;
                }
                continue; // Equal-priority FIFO/RR ordering is core-owned.
            }
            // cpu.idle: a non-idle fair peer preempts an idle-cgroup
            // runner at once; an idle peer is not observed against a
            // non-idle runner.
            if row.cgroup.idle != ctx.current.cgroup.idle {
                if ctx.current.cgroup.idle {
                    return WakePreemption::Now;
                }
                continue;
            }
            // cpu.idle: a non-idle peer preempts an idle-cgroup runner
            // at once; an idle peer is not observed against a non-idle
            // runner. RT is exempt (handled above).
            if row.cgroup.idle != ctx.current.cgroup.idle {
                if ctx.current.cgroup.idle {
                    return WakePreemption::Now;
                }
                continue;
            }
            if row.class == SchedClass::Deadline {
                // Same class: EDF — an earlier absolute deadline
                // preempts. The runner's own deadline is not in the
                // context snapshot, so any DL wakee preempts and the
                // core pick re-orders by deadline.
                return WakePreemption::Now;
            }
            // Same fair class: nice enters through weight alone, so every
            // peer is observed — a higher-nice peer is weighed, not
            // ignored, and a lower-nice peer gets no strict preemption
            // inside the runner's protected slice. The batch exception:
            // a batch wakee does not preempt a non-batch runner, and a
            // non-batch wakee against a batch runner drops the protected
            // slice. Idle/Batch peers are observed like fair peers so a
            // same-class wake preempts past the slice.
            if row.batch && !ctx.current.batch {
                continue;
            }
            fair.observe(row.vruntime, row.class, row.priority, row.cgroup.weight);
            unprotected |= !row.batch && ctx.current.batch;
        }
        let peer_wins = queue.iter_sched().any(|row| {
            candidate(&row)
                && row.handle.task_id() != ctx.current.id
                && row.class == ctx.current.class
                && row.class != SchedClass::Realtime
                && (!row.batch || ctx.current.batch)
                && (!row.cgroup.idle || ctx.current.cgroup.idle)
                && fair.peer_wins(
                    row.vruntime,
                    row.class,
                    row.priority,
                    row.cgroup.weight,
                    row.slice_cycles,
                )
        });
        if unprotected {
            fair.decision_unprotected(peer_wins)
        } else {
            fair.decision(peer_wins)
        }
    }

    fn name(&self) -> &'static str {
        "eevdf"
    }

    fn pick_next(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        // Each class has a floor of its own ([`crate::VFLOOR`]).
        let floors = crate::vfloors(cpu.0 as usize);
        let floor_of = |class: SchedClass| floors[class.rank() as usize];
        // Pass 1: the winning (budget tier, class) group and its weighted
        // virtual-runtime sums. The group only ever improves during the
        // scan, so resetting the sums when it does keeps exactly the
        // final group's entities: the first row of that group is what
        // raised it, and every later row of it accumulates. The
        // earliest-deadline idle candidate is tracked alongside, for the
        // tiny-share bypass below; idle rows sit below the winning fair
        // group, so they are recorded before the group filter.
        let mut group: Option<(u8, u8, bool)> = None;
        let mut group_class: Option<SchedClass> = None;
        let mut sum_weighted_ve: u128 = 0;
        let mut sum_weight: u128 = 0;
        let mut idle: Option<(TaskHandle, u8, u64, i8, u64)> = None;
        for row in queue.iter_sched() {
            if !candidate(&row) {
                continue;
            }
            // Winning group: budget tier, class, then cpu.idle
            // demotion within the class (RT exempt, as in the wake
            // decision and the class policy).
            let key = (
                tier(row.eligibility),
                row.class.rank(),
                row.class == SchedClass::Realtime || !row.cgroup.idle,
            );
            if row.class == SchedClass::Idle {
                let w = weight(row.class, row.priority, row.cgroup.weight);
                let deadline = d_eff(row.vruntime, floor_of(row.class), w, row.slice_cycles);
                let entry = (
                    row.handle,
                    key.0,
                    deadline,
                    row.priority.raw(),
                    row.vruntime,
                );
                if idle.is_none_or(|(_, t, d, p, _)| {
                    entry.1 > t
                        || (entry.1 == t && (deadline < d || (deadline == d && entry.3 < p)))
                }) {
                    idle = Some(entry);
                }
            }
            match group {
                Some(g) if key < g => continue,
                Some(g) if key == g => {}
                _ => {
                    group = Some(key);
                    group_class = Some(row.class);
                    sum_weighted_ve = 0;
                    sum_weight = 0;
                }
            }
            let w = weight(row.class, row.priority, row.cgroup.weight);
            sum_weighted_ve += u128::from(w)
                * u128::from(v_queued(
                    row.vruntime,
                    floor_of(row.class),
                    w,
                    row.slice_cycles,
                ));
            sum_weight += u128::from(w);
        }
        let group = group?;
        // Pass 2: earliest virtual deadline among the group's eligible
        // entities (lag >= 0), nice then cgroup weight as tiebreaks,
        // queue order among equals. An ineligible entity with an early
        // deadline — a high-weight task that has already had its share
        // — does not jump an eligible peer, which is the whole of
        // EEVDF's lag rule.
        let mut best: Option<(TaskHandle, u64, i8, u32)> = None;
        let mut fallback: Option<(TaskHandle, u64, i8, u32)> = None;
        for row in queue.iter_sched() {
            if !candidate(&row)
                || (
                    tier(row.eligibility),
                    row.class.rank(),
                    row.class == SchedClass::Realtime || !row.cgroup.idle,
                ) != group
            {
                continue;
            }
            let w = weight(row.class, row.priority, row.cgroup.weight);
            // DL tasks order by absolute deadline (EDF), not by virtual
            // deadline or lag eligibility; class rank already puts the
            // whole deadline class above RT. Every other class uses the
            // weighted virtual deadline and eligibility below.
            let deadline = if row.class == SchedClass::Deadline {
                row.dl_deadline_cycles.unwrap_or(u64::MAX)
            } else {
                d_eff(row.vruntime, floor_of(row.class), w, row.slice_cycles)
            };
            let entry = (row.handle, deadline, row.priority.raw(), row.cgroup.weight);
            if fallback.is_none_or(|(_, d, p, cw)| {
                deadline < d || (deadline == d && (entry.2 < p || (entry.2 == p && entry.3 > cw)))
            }) {
                fallback = Some(entry);
            }
            if row.class != SchedClass::Deadline
                && !eligible(
                    v_queued(row.vruntime, floor_of(row.class), w, row.slice_cycles),
                    sum_weighted_ve,
                    sum_weight,
                )
            {
                continue;
            }
            if best.is_none_or(|(_, d, p, cw)| {
                deadline < d || (deadline == d && (entry.2 < p || (entry.2 == p && entry.3 > cw)))
            }) {
                best = Some(entry);
            }
        }
        // SCHED_IDLE tiny share: Linux runs idle in the fair class at
        // weight 3 (vs 1024), so it is not strictly starved by normal
        // work. NARF's native classes are strict, so approximate the
        // tiny weight at pick time: an idle task whose raw lag behind
        // the idle class's floor, which fair service moves on as well
        // (`crate::bump_vfloor`), exceeds the bypass interval may jump fair
        // (Default/Batch) work once per interval of floor advance —
        // roughly one dispatch per 128 base slices of fair service.
        // Interactive/RT/DL work is never jumped, and the eligibility
        // tier must match the winning tier.
        if let (Some(winning_class), Some((idle_handle, idle_tier, _, _, idle_vruntime))) =
            (group_class, idle)
        {
            if matches!(winning_class, SchedClass::Default | SchedClass::Batch)
                && idle_tier == group.0
                && IDLE_BYPASS_FLOOR.get(cpu.0 as usize).is_some_and(|cell| {
                    let floor = floor_of(SchedClass::Idle);
                    idle_bypass_due(floor, cell.load(Ordering::Relaxed), idle_vruntime)
                })
            {
                if let Some(cell) = IDLE_BYPASS_FLOOR.get(cpu.0 as usize) {
                    cell.store(floor_of(SchedClass::Idle), Ordering::Relaxed);
                }
                return Some(idle_handle);
            }
        }
        // The minimum-ve entity is always eligible, so `best` is set
        // whenever the group is; the fallback only guards the arithmetic.
        // Core validates the handle and falls back to the top tier if we
        // somehow returned nothing while runnable work exists.
        best.or(fallback).map(|(h, ..)| h).or_else(|| queue.front())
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
        // Shared with the Class policy — see `policy::select_idle_sibling`.
        crate::policy::select_idle_sibling(
            prev_cpu, waker_cpu, is_online, is_idle, allowed, topology,
        )
    }

    fn wakeup_preempt(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> bool {
        self.wakeup_preemption(ctx, queue) == WakePreemption::Now
    }
}
