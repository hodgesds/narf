// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/fair.c
//   Original authors: Ingo Molnar, Peter Zijlstra
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. update_misfit_status, check_misfit_status,
// check_cpu_capacity, should_we_balance, update_sg_lb_stats,
// update_sd_pick_busiest, sched_balance_find_src_group,
// sched_balance_find_src_rq, need_active_balance, find_new_ilb and the order of
// the CPUs in _nohz_idle_balance are adapted from that file, as far as they
// decide about group_misfit_task. The CPU that has the task works out on its own
// tick what the idle CPUs would do, instead of waking one that does it for all.

//! The balance for a task that is too big for the CPU it runs on
//! (`group_misfit_task`).
//!
//! The tick of a CPU notes whether the task that runs there needs a bigger one
//! ([`STATES`], Linux `rq->misfit_task_load`). In Linux the tick then wakes the
//! first idle CPU (`kick_ilb`), which runs a balance pass for every idle one.
//! A pass goes up the domains of its CPU ([`Pass::source`]). In a domain with
//! unequal CPUs it takes the task from the group with the biggest misfit, if
//! its CPU has more to give than any of that group and is on an idle core. The
//! first such CPU gets the task, whether or not a later one is bigger still.
//!
//! Here the tick itself asks for each idle CPU, in Linux's order, whom its pass
//! would take the task from ([`Pass::destination`]). When that is this CPU, the
//! task is pushed there like any other active balance. A CPU that runs out of
//! work asks for itself (`sched_balance_newidle`) and leaves a note with the
//! CPU that has the task, whose next tick answers it.
//!
//! In a domain of equal CPUs, `group_misfit_task` stands for a task that is
//! alone on a CPU of which realtime tasks, interrupts or a frequency limit take
//! more than a seventh (`sched_reduced_capacity`). It goes to a CPU that has as
//! much more left.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::MAX_CPUS;

use super::{capacity_greater, capacity_of, Need, SCHED_CAPACITY_SCALE};
use crate::affinity::{CpuId, CpuSet};
use crate::fork_balance::{
    group_classify, imbalance_pct, Capacities, GroupType, Level, Request, RunQueue, Sums,
};
use crate::topology::SchedTopology;
use crate::uclamp::Fit;
use crate::TaskId;

/// What a CPU's tick says of the task that runs there.
#[repr(align(64))]
struct State {
    /// The task that `load` is of. A task that came after it is not known yet.
    task: AtomicU64,
    /// Linux `rq->misfit_task_load`: zero for a task that fits.
    load: AtomicU64,
    /// The tick does not look for a CPU again before this cycle.
    next: AtomicU64,
    /// A CPU that ran out of work and would take the task, plus one. Written by
    /// that CPU, everything else by this one.
    asked: AtomicU32,
}

static STATES: [State; MAX_CPUS] = [const {
    State {
        task: AtomicU64::new(0),
        load: AtomicU64::new(0),
        next: AtomicU64::new(0),
        asked: AtomicU32::new(0),
    }
}; MAX_CPUS];

/// The CPUs with a misfit: what Linux sets `rd->overloaded` for, so that a CPU
/// that runs out of work has only this to look at while there is none.
static WITH_MISFIT: AtomicCpuMask = AtomicCpuMask::new();
/// Set once a CPU had a misfit, so that nothing has to be cleared before.
static EVER: AtomicBool = AtomicBool::new(false);

/// Linux `check_cpu_capacity`: more than what `pct` allows is taken of a CPU
/// that has `whole`.
const fn reduced(capacity: u64, whole: u64, pct: u64) -> bool {
    capacity * pct < whole * 100
}

/// Linux `update_misfit_status`: whether a task that needs `need` is too big for
/// `cpu`, of which `capacity` is left, and may use a bigger one. `others` are
/// the other CPUs that it may use (`max_allowed_capacity`).
pub(super) fn is_misfit(
    topology: &SchedTopology,
    cpu: usize,
    need: &Need,
    capacity: u64,
    others: &CpuMask,
) -> bool {
    let own = topology.cpu_capacity(cpu);
    own != SCHED_CAPACITY_SCALE
        && topology.fits(cpu, need, capacity) != Fit::Yes
        && others
            .iter()
            .any(|other| topology.cpu_capacity(other) > own)
}

/// The machine as the balance passes of its idle CPUs see it.
pub(super) struct Pass<'a> {
    pub topology: &'a SchedTopology,
    /// The CPUs that have a scheduling domain: active, and not isolated.
    pub domain: CpuMask,
    /// Linux `idle_cpu(cpu)`.
    pub idle: &'a dyn Fn(usize) -> bool,
    /// Whether the CPU, as an SMT sibling, leaves its core idle.
    pub sibling_idle: &'a dyn Fn(usize) -> bool,
    pub run_queue: &'a dyn Fn(usize) -> RunQueue,
    /// Linux `capacity_of(cpu)`.
    pub capacity_of: &'a dyn Fn(usize) -> u64,
    /// Linux `cpu_overutilized(cpu)`, where tasks are placed by energy.
    pub overutilized: Option<&'a dyn Fn(usize) -> bool>,
    /// Linux `cpu_rq(cpu)->misfit_task_load`.
    pub misfit_load: &'a dyn Fn(usize) -> u64,
}

/// Linux `struct sg_lb_stats` of a group, the part that matters here.
struct Group {
    kind: GroupType,
    /// `group_smt_balance`, which comes before a misfit.
    smt_balance: bool,
    /// `group_misfit_task_load`.
    misfit_load: u64,
    /// `sgc->max_capacity`.
    max_capacity: u64,
}

impl Pass<'_> {
    /// The scheduling domains of `cpu`, as fork placement works them out.
    fn domains(&self, cpu: usize) -> Request<'_> {
        Request {
            topology: self.topology,
            domain: self.domain,
            allowed: CpuMask::FULL,
            cpu,
            first: cpu,
            idle_policy: false,
            numa_preferred: None,
            footprint: None,
            size_bias_pct: 0,
            fits: &|_| true,
            run_queue: self.run_queue,
            capacities: Some(Capacities {
                need: Need::unclamped(0),
                capacity_of: self.capacity_of,
            }),
        }
    }

    /// `sd->parent`.
    fn parent(&self, domains: &Request<'_>, cpu: usize, level: Level) -> Option<Level> {
        let below = match level {
            Level::Smt if self.topology.cluster_active() => return Some(Level::Cluster),
            Level::Smt | Level::Cluster => return Some(Level::Llc),
            Level::Llc => return Some(Level::Node),
            Level::Node => self.topology.node_distance(cpu, cpu),
            Level::Numa(distance) => distance,
        };
        let mut nearest: Option<u32> = None;
        domains.each_node(&mut |other, _| {
            let distance = self.topology.node_distance(cpu, other);
            if distance > below && nearest.is_none_or(|nearest| distance < nearest) {
                nearest = Some(distance);
            }
        });
        nearest.map(Level::Numa)
    }

    /// Linux `should_we_balance` of an idle CPU: `dst` is the first CPU of its
    /// group that is on an idle core, or, if there is none, the first idle one.
    fn should_we_balance(&self, dst: usize, level: Level, group: &CpuMask) -> bool {
        let mut idle_smt = None;
        for cpu in group.iter() {
            if !(self.idle)(cpu) {
                continue;
            }
            if level == Level::Smt || self.topology.is_core_idle(cpu, self.sibling_idle) {
                return cpu == dst;
            }
            idle_smt = idle_smt.or(Some(cpu));
        }
        idle_smt == Some(dst)
    }

    /// Whether `group` is the threads of one core (`SD_SHARE_CPUCAPACITY` in
    /// `group->flags`).
    fn is_core(&self, group: &CpuMask) -> bool {
        let first = group.first();
        group.count() > 1
            && first.is_some_and(|first| group.is_subset_of(&self.topology.smt_mask(first)))
    }

    /// Linux `update_sg_lb_stats`.
    #[inline(never)]
    fn stats(&self, group: &CpuMask, level: Level, asym: bool, local: bool) -> Group {
        let mut sums = Sums {
            weight: group.count() as u32,
            ..Sums::default()
        };
        let (mut misfit_load, mut max_capacity) = (0u64, 0u64);
        for cpu in group.iter() {
            let capacity = (self.capacity_of)(cpu);
            sums.capacity += capacity;
            max_capacity = max_capacity.max(capacity);
            let queue = (self.run_queue)(cpu);
            let whole = u64::from(self.topology.cpu_capacity(cpu));
            sums.nr_running = sums.nr_running.saturating_add(queue.nr_running);
            sums.runnable += u64::from(queue.nr_running) * whole;
            sums.util += queue.util.min(whole);
            if local || queue.nr_running == 0 {
                continue;
            }
            let load = if asym {
                (self.misfit_load)(cpu)
            } else if queue.nr_running == 1 && reduced(capacity, whole, imbalance_pct(level)) {
                queue.load
            } else {
                0
            };
            misfit_load = misfit_load.max(load);
        }
        sums.misfit = misfit_load != 0;
        sums.not_overutilized = self
            .overutilized
            .is_some_and(|overutilized| !group.iter().any(overutilized));
        Group {
            kind: group_classify(imbalance_pct(level), &sums),
            smt_balance: !local && self.is_core(group) && sums.nr_running > 1,
            misfit_load,
            max_capacity,
        }
    }

    /// Linux `sched_balance_find_src_group` and `sched_balance_find_src_rq` for
    /// `dst` in its domain at `level`, when the busiest group is one with a
    /// misfit. One that is overloaded, or shares cores while others are idle,
    /// comes first, and has queued tasks to give away or is
    /// [`SchedTopology::active_balance_target`]'s.
    #[inline(never)]
    fn busiest(
        &self,
        domains: &Request<'_>,
        dst: usize,
        level: Level,
        span: &CpuMask,
    ) -> Option<usize> {
        let asym = self.topology.capacities_differ(span);
        let room = (self.capacity_of)(dst);
        // `env->dst_core_idle`: beside a busy thread `dst` may have no more to
        // give than the CPU that has the misfit.
        let core_idle = self.topology.is_core_idle(dst, self.sibling_idle);
        let mut has_spare = true;
        let mut busiest: Option<(u64, CpuMask)> = None;
        let mut covered = CpuMask::EMPTY;
        // The own group is the first one (`sd->groups`).
        for at in span.iter_wrap(dst) {
            if covered.contains(at) {
                continue;
            }
            let group = domains.group_span(at, level) & span;
            covered |= &group;
            let local = group.contains(dst);
            let stats = self.stats(&group, level, asym, local);
            if local {
                has_spare = stats.kind == GroupType::HasSpare;
                continue;
            }
            // `update_sd_pick_busiest`.
            if stats.smt_balance || stats.kind == GroupType::Overloaded {
                return None;
            }
            if stats.kind != GroupType::MisfitTask
                || (asym && !(core_idle && has_spare && capacity_greater(room, stats.max_capacity)))
            {
                continue;
            }
            if busiest
                .as_ref()
                .is_none_or(|(load, _)| stats.misfit_load > *load)
            {
                busiest = Some((stats.misfit_load, group));
            }
        }
        let (_, group) = busiest?;
        match asym {
            true => self.biggest_misfit(room, &group),
            false => self.most_reduced(room, level, &group),
        }
    }

    /// `migrate_misfit`.
    fn biggest_misfit(&self, room: u64, group: &CpuMask) -> Option<usize> {
        let mut biggest: Option<(u64, usize)> = None;
        for cpu in group.iter() {
            let load = (self.misfit_load)(cpu);
            if load <= biggest.map_or(0, |(most, _)| most) {
                continue;
            }
            if (self.run_queue)(cpu).nr_running == 1
                && !capacity_greater(room, (self.capacity_of)(cpu))
            {
                continue;
            }
            biggest = Some((load, cpu));
        }
        biggest.map(|(_, cpu)| cpu)
    }

    /// `migrate_load` away from a CPU with reduced capacity, and what
    /// `need_active_balance` asks for before it moves a task that is alone.
    fn most_reduced(&self, room: u64, level: Level, group: &CpuMask) -> Option<usize> {
        let pct = imbalance_pct(level);
        let mut most: Option<(u64, u64, usize)> = None;
        for cpu in group.iter() {
            let queue = (self.run_queue)(cpu);
            let capacity = (self.capacity_of)(cpu);
            let whole = u64::from(self.topology.cpu_capacity(cpu));
            if queue.nr_running != 1 || !reduced(capacity, whole, pct) {
                continue;
            }
            let (load, than, _) = most.unwrap_or((0, 1, 0));
            if queue.load * than > load * capacity {
                most = Some((queue.load, capacity, cpu));
            }
        }
        most.filter(|&(_, capacity, _)| capacity * pct < room * 100)
            .map(|(_, _, cpu)| cpu)
    }

    /// Linux `sched_balance_domains` for the idle CPU `dst`, or
    /// `sched_balance_newidle` if it has just run out of work: the CPU that it
    /// takes a misfit from.
    pub(super) fn source(&self, dst: usize, newly_idle: bool) -> Option<usize> {
        let domains = self.domains(dst);
        let mut level = Level::Smt;
        loop {
            // `sd_init`: no `SD_BALANCE_NEWIDLE` between nodes that are far.
            if newly_idle
                && matches!(level, Level::Numa(distance)
                    if distance > self.topology.node_reclaim_distance())
            {
                return None;
            }
            let span = domains.span(dst, level);
            let group = domains.group_span(dst, level) & span;
            if group != span {
                // `continue_balancing`: another CPU of the group does it, from
                // here upwards.
                if !newly_idle && !self.should_we_balance(dst, level, &group) {
                    return None;
                }
                let src = self.busiest(&domains, dst, level, &span);
                if src.is_some() {
                    return src;
                }
            }
            level = self.parent(&domains, dst, level)?;
        }
    }

    /// The CPU that takes the task of `src`, which may use the CPUs of
    /// `allowed`. The order is that of `_nohz_idle_balance` on the first CPU of an
    /// idle core, or else the first idle one (`find_new_ilb`): the idle ones after
    /// it, and then itself.
    pub(super) fn destination(&self, src: usize, allowed: &CpuMask) -> Option<usize> {
        let idle = |cpu: usize| cpu != src && (self.idle)(cpu);
        let on_idle_core =
            |cpu: usize| idle(cpu) && self.topology.is_core_idle(cpu, self.sibling_idle);
        let first = (self.domain.iter().find(|&cpu| on_idle_core(cpu)))
            .or_else(|| self.domain.iter().find(|&cpu| idle(cpu)))?;
        let own = (self.capacity_of)(src);
        self.domain.iter_wrap(first + 1).find(|&dst| {
            // Neither kind of misfit goes to a CPU that has no more. Its pass
            // may be for another task, which is that one's to see to.
            allowed.contains(dst)
                && idle(dst)
                && capacity_greater((self.capacity_of)(dst), own)
                && self.source(dst, false) == Some(src)
        })
    }
}

/// The run queue of `cpu`, as [`crate::balance_run_queue`] counts it. Without
/// the budgets, whose locks the tick had better not wait for.
fn run_queue_of(cpu: usize, now: u64) -> RunQueue {
    let scan = crate::BALANCE_QUEUE_SCAN;
    let queued = match crate::READY[cpu].try_lock() {
        // Someone is changing it: busy, for this snapshot.
        None => 1,
        Some(ready) => ready.as_ref().map_or(0, |queue| {
            let runnable = queue
                .iter()
                .take(scan)
                .filter(|slot| slot.awake.executor_runnable());
            runnable.count() + queue.len().saturating_sub(scan)
        }),
    };
    let running = crate::cpu_running_task(CpuId(cpu as u32));
    let (load, util) = crate::pelt::QUEUES[cpu].averages(now);
    RunQueue {
        nr_running: (queued + usize::from(running)).min(u32::MAX as usize) as u32,
        load,
        util,
        ..RunQueue::default()
    }
}

/// Look at the machine for `here`, which runs this. `newly_idle`: it has no
/// task, although it is not in its idle loop yet.
fn with_pass<R>(here: usize, newly_idle: bool, now: u64, f: impl FnOnce(&Pass<'_>) -> R) -> R {
    let idle = |cpu: usize| match cpu == here {
        true => newly_idle,
        false => crate::cpu_available_idle(cpu),
    };
    let sibling_idle = |cpu: usize| !crate::cpu_schedulable(cpu) || idle(cpu);
    let run_queue = |cpu: usize| match cpu == here && newly_idle {
        true => RunQueue::default(),
        false => run_queue_of(cpu, now),
    };
    let overutilized = |cpu: usize| crate::energy::is_overutilized(cpu, now);
    f(&Pass {
        topology: crate::topology::current(),
        domain: crate::isolation::balanced(crate::schedulable_cpu_bits(CpuSet::ALL)),
        idle: &idle,
        sibling_idle: &sibling_idle,
        run_queue: &run_queue,
        capacity_of: &|cpu| capacity_of(cpu, now),
        overutilized: match crate::energy::enabled() {
            true => Some(&overutilized),
            false => None,
        },
        misfit_load: &load_of,
    })
}

/// Whether the running task of `cpu` was a misfit at its last tick.
#[inline]
pub(crate) fn is_marked(cpu: usize) -> bool {
    crate::topology::current().asym_capacity() && load_of(cpu) != 0
}

/// `rq->misfit_task_load`, if the task is still the one that runs there.
fn load_of(cpu: usize) -> u64 {
    let (Some(state), Some(running)) = (STATES.get(cpu), crate::CURRENT_TASK.get(cpu)) else {
        return 0;
    };
    let load = state.load.load(Ordering::Acquire);
    match load != 0 && state.task.load(Ordering::Relaxed) == running.load(Ordering::Relaxed) {
        true => load,
        false => 0,
    }
}

/// The task on `cpu`, this CPU, counts as a misfit with `load`, or not at all.
fn publish(cpu: usize, task: u64, load: u64) {
    let state = &STATES[cpu];
    let before = state.load.load(Ordering::Relaxed);
    if load == 0 && before == 0 {
        return;
    }
    state.task.store(task, Ordering::Relaxed);
    state.load.store(load, Ordering::Release);
    if (before == 0) != (load == 0) {
        WITH_MISFIT.assign(cpu, load != 0, Ordering::Release);
        EVER.store(true, Ordering::Relaxed);
    }
}

/// What the running task needs, and its `task_h_load`. `None` for a task that
/// has no place elsewhere to go to, or that is not an ordinary one.
fn running_task() -> Option<(Need, u64)> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let need = crate::stackful::current_fair_need()?;
        let (load, _) = crate::stackful::current_fair_contribution()?;
        Some((need, load))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

/// `update_misfit_status` on the tick of `cpu`, this CPU. The CPUs that the
/// running task `task` may move to, if it should.
#[inline(never)]
fn update_misfit_status(cpu: usize, task: u64, now: u64) -> Option<CpuMask> {
    let topology = crate::topology::current();
    let own = topology.cpu_capacity(cpu);
    let left = capacity_of(cpu, now);
    let running = running_task().filter(|_| !crate::in_nested_round(cpu));
    let too_big = running.is_some_and(|(need, _)| {
        own != SCHED_CAPACITY_SCALE && topology.fits(cpu, &need, left) != Fit::Yes
    });
    let Some((need, load)) =
        running.filter(|_| too_big || reduced(left, u64::from(own), imbalance_pct(Level::Llc)))
    else {
        publish(cpu, task, 0);
        return None;
    };
    // The registry is what an affinity change updates first. The tick cannot
    // have interrupted a holder on this CPU; a holder elsewhere puts this off.
    let id = TaskId(task);
    let allowed = crate::TASK_AFFINITY[crate::task_affinity_shard(id)]
        .try_lock()?
        .iter()
        .find(|entry| entry.id == id)
        .map_or(CpuMask::EMPTY, |entry| entry.affinity.allowed.mask());
    let online = narf_lib::smp::online_bitmap();
    let others = crate::isolation::balanced((allowed & online).without(cpu));
    let misfit = is_misfit(topology, cpu, &need, left, &others);
    // "Make sure that misfit_task_load will not be null".
    publish(cpu, task, if misfit { load.max(1) } else { 0 });
    (!others.is_empty()).then_some(others)
}

/// The tick's part, on the CPU `cpu` that it interrupted. One load on a machine
/// of equal CPUs.
#[inline]
pub(crate) fn from_tick(cpu: usize) {
    if crate::topology::current().asym_capacity() {
        balance_from_tick(cpu);
    }
}

/// Linux `check_misfit_status` in `nohz_balancer_kick`, and what the passes that
/// it asks for do. Looks for a CPU once per balance interval of the domain, one
/// millisecond for each of its CPUs, and twice that after it found none.
#[inline(never)]
fn balance_from_tick(cpu: usize) {
    let task = crate::CURRENT_TASK[cpu].load(Ordering::Acquire);
    if task == TaskId::NONE.raw() {
        return;
    }
    let now = narf_time::now_cycles();
    let Some(others) = update_misfit_status(cpu, task, now) else {
        return;
    };
    // `busiest->active_balance`: a push is under way.
    if crate::ACTIVE_BALANCE[cpu].push_cpu.load(Ordering::Relaxed) != 0
        || !crate::STEAL_ENABLED.load(Ordering::Acquire)
        || crate::isolation::is_isolated(cpu)
    {
        return;
    }
    // "Migrating misfit tasks from current CPU to CPU with a better fit.
    // Prioritize that over LLC preference." The other kind of move does not come
    // before it (`alb_break_llc`).
    let keeps_cache = |dst: usize| !is_marked(cpu) && crate::cache_aware::push_breaks(cpu, dst);
    let state = &STATES[cpu];
    let asked = match state.asked.load(Ordering::Relaxed) {
        0 => None,
        _ => (state.asked.swap(0, Ordering::Acquire) as usize)
            .checked_sub(1)
            .filter(|&dst| others.contains(dst) && crate::cpu_available_idle(dst)),
    };
    let asked =
        asked.filter(|&dst| with_pass(cpu, false, now, |pass| pass.source(dst, true)) == Some(cpu));
    if let Some(dst) = asked.filter(|&dst| !keeps_cache(dst)) {
        crate::push_misfit(cpu, task, dst);
        return;
    }
    if now < state.next.load(Ordering::Relaxed) {
        return;
    }
    let found = with_pass(cpu, false, now, |pass| pass.destination(cpu, &others));
    let span = crate::topology::current().capacity_span(cpu) & narf_lib::smp::online_bitmap();
    let interval = (span.count() as u64).max(1) * if found.is_some() { 1 } else { 2 };
    let interval = narf_time::ns_to_cycles(interval * 1_000_000);
    state
        .next
        .store(now.saturating_add(interval), Ordering::Relaxed);
    if let Some(dst) = found.filter(|&dst| !keeps_cache(dst)) {
        crate::push_misfit(cpu, task, dst);
    }
}

/// Linux `sched_balance_newidle` on `cpu`, this CPU, which has no task and found
/// none that is queued elsewhere: if its pass would take a misfit, ask the CPU
/// that has it. Two loads while there is none.
#[inline]
pub(crate) fn newly_idle(cpu: usize) {
    if crate::topology::current().asym_capacity() && EVER.load(Ordering::Relaxed) {
        ask_for_misfit(cpu);
    }
}

#[inline(never)]
fn ask_for_misfit(cpu: usize) {
    // `update_misfit_status(NULL, this_rq)`.
    publish(cpu, TaskId::NONE.raw(), 0);
    if WITH_MISFIT.is_empty(Ordering::Acquire) || crate::isolation::is_isolated(cpu) {
        return;
    }
    let now = narf_time::now_cycles();
    if let Some(src) = with_pass(cpu, true, now, |pass| pass.source(cpu, true)) {
        STATES[src].asked.store(cpu as u32 + 1, Ordering::Release);
    }
}

/// Forget every misfit (the smokes' queue reset).
pub(crate) fn reset_for_test() {
    for (cpu, state) in STATES.iter().enumerate() {
        state.task.store(0, Ordering::Relaxed);
        state.load.store(0, Ordering::Relaxed);
        state.next.store(0, Ordering::Relaxed);
        state.asked.store(0, Ordering::Relaxed);
        WITH_MISFIT.clear(cpu, Ordering::Relaxed);
    }
}

/// Whether `cpu` may take a misfit now: it is idle. Unlike for the other pushes
/// its core need not be: among equal CPUs that is no condition, and among unequal
/// ones Linux does not look again once the push is decided. A busy core may
/// refuse the task's `cookie` (`sched_core_cookie_match`).
pub(crate) fn may_take(cpu: usize, cookie: u64) -> bool {
    crate::cpu_available_idle(cpu) && crate::core_sched::fits(cpu, cookie)
}
