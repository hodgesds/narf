// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Copyright (c) 2018-2021, Arm ltd.
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/fair.c
//   Original authors: Ingo Molnar, Peter Zijlstra
// - kernel/sched/topology.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/topology.c
// - kernel/sched/cpufreq_schedutil.c (GPL-2.0), sugov_effective_cpu_perf
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/cpufreq_schedutil.c
// - include/linux/energy_model.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/include/linux/energy_model.h
//   Original authors: Quentin Perret, Lukasz Luba
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. find_energy_efficient_cpu, compute_energy, the
// energy_env functions, cpu_util, effective_cpu_util, util_fits_cpu,
// cpu_overutilized, em_cpu_energy, sched_is_eas_possible and
// build_perf_domains are adapted from those files. A search reads each CPU once
// and works all of a domain out from that. The machine has one root domain, and
// one list of performance domains that is replaced as a whole.

//! Energy aware scheduling: a task that wakes up goes to the CPU where running it
//! costs the least energy.
//!
//! The CPUs of a performance domain ([`PerfDomain`], Linux `struct
//! em_perf_domain`) change their frequency together. Its table says what a unit
//! of work costs at each frequency. `narf_power::energy_model` makes the tables
//! and hands them over ([`set_perf_domains`]).
//!
//! While no CPU is short of capacity, a wake takes the CPU with the most spare
//! capacity of each domain, works out what the machine would use with the task
//! there, and compares that with leaving the task where it was
//! ([`Search::run`], Linux `find_energy_efficient_cpu`). The load balancer keeps
//! out of it: idle CPUs pull no fair tasks. As soon as one CPU is used by more
//! than 80%, the machine is overutilized, and everything goes on as without
//! this module until a balance pass finds that it is over ([`balance`]).
//!
//! That needs CPUs of unequal capacity without SMT, load averages that know the
//! frequency, a governor that follows them on every CPU
//! ([`set_frequency_follows_load`]) and a table for every CPU. The administrator
//! can turn it off (`kernel.sched_energy_aware`). A machine that does not have
//! all of it pays for one relaxed load of a flag ([`enabled`]).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::cpu_capacity::{
    fits_capacity, scale_irq_capacity, scale_rt_capacity, SCHED_CAPACITY_SCALE,
};
use crate::pelt::{Usage, WakeLoad};
use crate::topology::SchedTopology;
use crate::uclamp::{self, Clamp};

#[cfg(feature = "kernel-test")]
pub(crate) mod tests;

const SCALE: u64 = SCHED_CAPACITY_SCALE as u64;

// ── Utilisation clamps ─────────────────────────────────────────────

/// Linux `uclamp_is_used()`.
fn clamps_used() -> bool {
    uclamp::used()
}

/// Linux `uclamp_eff_value(p, UCLAMP_MIN)` and `UCLAMP_MAX`.
fn task_clamps(wakee: &crate::WakeCell) -> (u64, u64) {
    let of = |clamp: Clamp| u64::from(uclamp::eff(wakee, clamp));
    (of(Clamp::Min), of(Clamp::Max))
}

/// Linux `uclamp_rq_get(rq, UCLAMP_MIN)` and `UCLAMP_MAX`.
fn rq_clamps(cpu: usize) -> (u64, u64) {
    let of = |clamp: Clamp| u64::from(uclamp::rq(cpu, clamp));
    (of(Clamp::Min), of(Clamp::Max))
}

/// Linux `uclamp_rq_is_idle(rq)`: no task of the CPU has a say in its clamps.
fn rq_clamps_idle(cpu: usize) -> bool {
    uclamp::rq_is_idle(cpu)
}

// ── The energy model ───────────────────────────────────────────────

/// Linux `struct em_perf_state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerfState {
    /// The capacity of a CPU at this frequency.
    pub performance: u64,
    /// In kHz.
    pub frequency: u64,
    /// What one CPU uses, in microwatts, or in no unit in an artificial model.
    pub power: u64,
    /// What a unit of work costs: `10 * power / performance`.
    pub cost: u64,
    /// `EM_PERF_STATE_INEFFICIENT`: a higher frequency costs no more.
    pub inefficient: bool,
}

/// CPUs whose performance is scaled together, as a wake looks at them (Linux
/// `struct perf_domain` and `struct em_perf_domain`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerfDomain {
    pub cpus: CpuMask,
    /// In ascending order, at least one.
    pub states: TcbVec<PerfState>,
    /// The states that limits leave (`min_perf_state`, `max_perf_state`).
    pub min_state: usize,
    pub max_state: usize,
    /// `EM_PERF_DOMAIN_SKIP_INEFFICIENCIES`.
    pub skip_inefficient: bool,
}

impl PerfDomain {
    /// Linux `em_pd_get_efficient_state`: the lowest state that gives
    /// `max_util`, or else the highest one.
    pub fn efficient_state(&self, max_util: u64) -> Option<&PerfState> {
        let allowed = self.states.get(self.min_state..=self.max_state)?;
        allowed
            .iter()
            .find(|state| {
                state.performance >= max_util && !(self.skip_inefficient && state.inefficient)
            })
            .or(allowed.last())
    }

    /// Linux `em_cpu_energy`: what the domain uses when its busiest CPU is used
    /// by `max_util` and all of them together by `sum_util`. A CPU cannot do
    /// more than `allowed_cpu_cap` now.
    pub fn cpu_energy(&self, max_util: u64, sum_util: u64, allowed_cpu_cap: u64) -> u64 {
        if sum_util == 0 {
            return 0;
        }
        let state = self.efficient_state(max_util.min(allowed_cpu_cap));
        state.map_or(0, |state| state.cost.saturating_mul(sum_util))
    }
}

/// Every performance domain (Linux `rd->pd`).
struct Model {
    domains: TcbVec<PerfDomain>,
}

static MODEL: narf_rcu::Atomic<Model> = narf_rcu::Atomic::null();
/// [`MODEL`] has a domain.
static HAS_MODEL: AtomicBool = AtomicBool::new(false);

/// Linux `sysctl_sched_energy_aware`.
static AWARE: AtomicBool = AtomicBool::new(true);
/// Linux `arch_scale_freq_invariant()`.
static FREQUENCY_INVARIANT: AtomicBool = AtomicBool::new(false);
/// The CPUs whose governor is schedutil (Linux `cpufreq_ready_for_eas`).
static FOLLOWS_LOAD: AtomicCpuMask = AtomicCpuMask::new();

/// Flags that wakes and ticks read and that rarely change, on a line of their
/// own.
#[repr(align(64))]
struct State {
    /// Linux `sched_energy_present`.
    enabled: AtomicBool,
    /// The tasks that can run are counted: for this module, or for a governor
    /// ([`crate::cpufreq`]).
    counted: AtomicBool,
    /// Linux `rd->overutilized`.
    overutilized: AtomicBool,
}

static STATE: State = State {
    enabled: AtomicBool::new(false),
    counted: AtomicBool::new(false),
    overutilized: AtomicBool::new(false),
};

/// When the next balance pass is due, in TSC cycles.
static NEXT_BALANCE: AtomicU64 = AtomicU64::new(0);

/// Linux `sched_energy_mutex`: one at a time, so that the last one to look sees
/// everything.
static REBUILD: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// Linux `sched_energy_enabled()`.
#[inline]
pub(crate) fn enabled() -> bool {
    STATE.enabled.load(Ordering::Relaxed)
}

/// Whether [`note_runnable`] and [`note_enqueued`] are to be called.
#[inline]
pub(crate) fn counts_tasks() -> bool {
    STATE.counted.load(Ordering::Relaxed)
}

/// Linux `!is_rd_overutilized(rd)`: wakes are placed by energy, and the load
/// balancer leaves fair tasks where they are.
#[inline]
pub(crate) fn in_charge() -> bool {
    enabled() && !STATE.overutilized.load(Ordering::Relaxed)
}

/// Linux `set_rd_overutilized`.
fn set_overutilized(overutilized: bool) {
    // The CPUs share the line.
    if enabled() && STATE.overutilized.load(Ordering::Relaxed) != overutilized {
        STATE.overutilized.store(overutilized, Ordering::Relaxed);
    }
}

/// Replace the performance domains. No CPU may be in two of them. Wakes that
/// have started go on with the old ones.
pub fn set_perf_domains(mut domains: TcbVec<PerfDomain>) {
    // `build_perf_domains` puts each new domain in front, and of domains that
    // cost the same the first one that a search looks at stays.
    domains.sort_unstable_by_key(|domain| core::cmp::Reverse(domain.cpus.first()));
    HAS_MODEL.store(!domains.is_empty(), Ordering::Release);
    let new = narf_rcu::Owned::new(Model { domains });
    MODEL.store(new, &narf_rcu::pin());
    rebuild();
}

/// The load averages know how fast each CPU runs, or do not (Linux
/// `arch_scale_freq_key`).
pub fn set_frequency_invariant(invariant: bool) {
    if FREQUENCY_INVARIANT.swap(invariant, Ordering::AcqRel) != invariant {
        rebuild();
    }
}

/// The governor of `cpu` asks for the frequency that the utilisation needs, or
/// does something else (Linux `sugov_is_governor`; its `sugov_init` and
/// `sugov_exit` call `em_rebuild_sched_domains`).
pub fn set_frequency_follows_load(cpu: u32, follows: bool) {
    let cpu = cpu as usize;
    if cpu < narf_lib::percpu::MAX_CPUS
        && FOLLOWS_LOAD.assign(cpu, follows, Ordering::AcqRel) != follows
    {
        rebuild();
    }
}

/// The CPUs that the balancer works on (Linux `cpu_active_mask` without the
/// isolated ones): one root domain.
fn root_domain() -> CpuMask {
    crate::isolation::balanced(narf_lib::smp::online_bitmap())
        .iter()
        .filter(|&cpu| crate::cpu_schedulable(cpu))
        .collect()
}

/// Linux `sched_is_eas_possible`.
fn possible(cpus: &CpuMask) -> bool {
    let topology = crate::topology::current();
    topology.asym_capacity()
        && topology.capacities_differ(cpus)
        && !topology.smt_active()
        && FREQUENCY_INVARIANT.load(Ordering::Acquire)
        && FOLLOWS_LOAD.contains_all(cpus, Ordering::Acquire)
}

/// Linux `build_perf_domains`: whether tasks are placed by energy from now on.
/// Whoever changes one of the conditions calls it.
pub fn rebuild() {
    let _one = REBUILD.lock();
    let cpus = root_domain();
    let modelled = || {
        let guard = narf_rcu::pin();
        let all = MODEL.load(&guard).as_ref().is_some_and(|model| {
            let covered = |cpu: usize| model.domains.iter().any(|at| at.cpus.contains(cpu));
            cpus.iter().all(covered)
        });
        all
    };
    let on = HAS_MODEL.load(Ordering::Acquire)
        && AWARE.load(Ordering::Acquire)
        && possible(&cpus)
        && modelled();
    if on && !enabled() {
        STATE.overutilized.store(false, Ordering::Relaxed);
    }
    if on != enabled() {
        STATE.enabled.store(on, Ordering::Release);
    }
    let counted = on || crate::cpufreq::used();
    if counted != counts_tasks() {
        STATE.counted.store(counted, Ordering::Release);
    }
}

/// [`rebuild`] when a CPU came up or went away. Nothing to do without a model.
pub(crate) fn cpus_changed() {
    if HAS_MODEL.load(Ordering::Acquire) {
        rebuild();
    }
}

/// `kernel.sched_energy_aware`: whether the administrator wants it. `None` on a
/// machine that cannot have it, where the file is empty.
pub fn energy_aware() -> Option<bool> {
    possible(&root_domain()).then(|| AWARE.load(Ordering::Acquire))
}

/// The machine cannot place tasks by energy (`EOPNOTSUPP`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EnergyAwareImpossible;

/// Linux `sched_energy_aware_handler`, a write.
pub fn set_energy_aware(aware: bool) -> Result<(), EnergyAwareImpossible> {
    if energy_aware().is_none() {
        return Err(EnergyAwareImpossible);
    }
    AWARE.store(aware, Ordering::Release);
    if aware != enabled() {
        rebuild();
    }
    Ok(())
}

/// The switches of this module, for tests that turn them and put them back.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct Switches {
    pub aware: bool,
    pub frequency_invariant: bool,
    pub frequency_follows_load: CpuMask,
}

impl Switches {
    #[doc(hidden)]
    pub fn __now() -> Self {
        Self {
            aware: AWARE.load(Ordering::Acquire),
            frequency_invariant: FREQUENCY_INVARIANT.load(Ordering::Acquire),
            frequency_follows_load: FOLLOWS_LOAD.load(Ordering::Acquire),
        }
    }

    #[doc(hidden)]
    pub fn __turn(&self) {
        AWARE.store(self.aware, Ordering::Release);
        FREQUENCY_INVARIANT.store(self.frequency_invariant, Ordering::Release);
        FOLLOWS_LOAD.store(&self.frequency_follows_load, Ordering::Release);
        rebuild();
    }
}

// ── What a CPU is used for ─────────────────────────────────────────

/// What a search knows of one CPU.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CpuUse {
    pub(crate) usage: Usage,
    /// `cpu_bw_dl`.
    pub(crate) deadline: u64,
    /// [`rq_clamps`] and [`rq_clamps_idle`].
    pub(crate) clamps: (u64, u64),
    pub(crate) clamps_idle: bool,
}

/// `cpu` at cycle `now`.
pub(crate) fn cpu_use(cpu: usize, now: u64) -> CpuUse {
    let queue = crate::pelt::QUEUES.get(cpu);
    CpuUse {
        usage: queue.map_or(Usage::default(), |queue| queue.usage(now)),
        deadline: u64::from(crate::deadline::running_bandwidth(cpu)),
        clamps: rq_clamps(cpu),
        clamps_idle: rq_clamps_idle(cpu),
    }
}

/// How a CPU suits a task: the values of Linux `util_fits_cpu`.
const FITS: i8 = 1;
const TOO_SMALL: i8 = 0;
/// Big enough, but it does not reach the performance that the task asks for.
const FITS_BUT_SLOW: i8 = -1;

/// Linux `util_fits_cpu`, with whether clamps are used and what `CpuCapacity`
/// says of the CPU.
fn util_fits_cpu(util: u64, clamps: Option<(u64, u64)>, cpu: &CpuCapacity) -> i8 {
    let fits = fits_capacity(util, cpu.left);
    let Some((min, max)) = clamps else {
        return if fits { FITS } else { TOO_SMALL };
    };
    // A task fits a CPU that it is capped to. The biggest CPU at full speed is
    // no cap.
    let no_cap = cpu.original == SCALE && max == SCALE;
    let capped = !no_cap && max <= cpu.original;
    if !fits && !capped {
        return TOO_SMALL;
    }
    // Only a frequency limit counts against the boost, not other tasks.
    let min = min.min(max);
    if util < min && min > cpu.actual {
        return FITS_BUT_SLOW;
    }
    FITS
}

/// The capacity of a CPU.
#[derive(Clone, Copy, Debug)]
struct CpuCapacity {
    /// `arch_scale_cpu_capacity`.
    original: u64,
    /// `get_actual_cpu_capacity`.
    actual: u64,
    /// `capacity_of`.
    left: u64,
}

impl CpuCapacity {
    fn of(topology: &SchedTopology, cpu: usize, usage: &Usage) -> Self {
        let actual = topology.actual_capacity(cpu);
        Self {
            original: u64::from(topology.cpu_capacity(cpu)),
            actual,
            left: scale_rt_capacity(actual, usage.other, usage.irq),
        }
    }
}

/// Linux `effective_cpu_util` without the hints: how much a CPU whose fair tasks
/// use `fair` is used in all.
pub(crate) fn effective_util(fair: u64, usage: &Usage, scale: u64) -> u64 {
    if usage.irq >= scale {
        return scale;
    }
    let util = fair + usage.other;
    if util >= scale {
        return scale;
    }
    // Interrupts are not in the time of the tasks.
    (scale_irq_capacity(util, usage.irq, scale) + usage.irq).min(scale)
}

/// The hints of Linux `effective_cpu_util`: what the CPU needs at least, and
/// what it should get at most.
pub(crate) fn performance_hints(cpu: &CpuUse, scale: u64, clamped: bool) -> (u64, u64) {
    let usage = &cpu.usage;
    if usage.irq >= scale {
        return (scale, scale);
    }
    let mut min = (usage.irq + cpu.deadline).max(cpu.clamps.0);
    // Without clamps a realtime task runs at full speed.
    if !clamped && usage.realtime {
        min = min.max(scale);
    }
    (min, scale.min(cpu.clamps.1))
}

/// Linux `sugov_effective_cpu_perf`: the performance that schedutil asks for,
/// with a quarter in reserve (`map_util_perf`).
pub(crate) fn effective_perf(util: u64, min: u64, max: u64) -> u64 {
    min.max(max.min(util + (util >> 2)))
}

/// Linux `cpu_overutilized`, on a machine that places tasks by energy.
fn cpu_overutilized(topology: &SchedTopology, cpu: usize, used: &CpuUse, clamped: bool) -> bool {
    let capacity = CpuCapacity::of(topology, cpu, &used.usage);
    // `cpu_util_cfs`.
    let util = used.usage.util.max(used.usage.estimate);
    let clamps = clamped.then_some((0, used.clamps.1));
    util_fits_cpu(util.min(capacity.original), clamps, &capacity) == TOO_SMALL
}

/// [`cpu_overutilized`] of a CPU of this machine at cycle `now`.
pub(crate) fn is_overutilized(cpu: usize, now: u64) -> bool {
    let topology = crate::topology::current();
    cpu_overutilized(topology, cpu, &cpu_use(cpu, now), clamps_used())
}

/// Linux `check_update_overutilized_status`: `cpu` got a task, or is ticking with
/// one.
fn check_cpu(cpu: usize, now: u64) {
    if in_charge() && is_overutilized(cpu, now) {
        set_overutilized(true);
    }
}

/// Linux `update_sd_lb_stats` for the root domain: whether any CPU is
/// overutilized now. That is also how the state ends. Once per
/// `sd->min_interval`, a millisecond per CPU, whichever CPU asks first.
pub(crate) fn balance() {
    if enabled() {
        balance_at(narf_time::now_cycles());
    }
}

#[inline(never)]
fn balance_at(now: u64) {
    let due = NEXT_BALANCE.load(Ordering::Relaxed);
    if now < due {
        return;
    }
    let cpus = root_domain();
    let next = now + narf_time::ns_to_cycles(cpus.count() as u64 * 1_000_000);
    if NEXT_BALANCE
        .compare_exchange(due, next, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        set_overutilized(cpus.iter().any(|cpu| is_overutilized(cpu, now)));
    }
}

/// The tick of `cpu` (Linux `task_tick_fair`, and the periodic balance pass).
/// `fair`: it interrupted a fair task.
#[inline]
pub(crate) fn tick(cpu: usize, fair: impl FnOnce() -> bool) {
    if enabled() {
        let now = narf_time::now_cycles();
        if fair() {
            check_cpu(cpu, now);
        }
        balance_at(now);
    }
}

/// The task of `cell` can run, and will on `cpu` as far as is known now (Linux
/// `util_est_enqueue`). Only while [`counts_tasks`].
#[inline(never)]
pub(crate) fn note_runnable(cell: &crate::WakeCell, cpu: usize) {
    if let Some(time) = cell.cputime.as_deref() {
        if cpu < narf_lib::percpu::MAX_CPUS {
            // A deadline task is in its CPU's bandwidth.
            let deadline = cell.user_rt.load(Ordering::Relaxed)
                && cell.rt_priority.load(Ordering::Relaxed) == 0;
            time.note_runnable_on(cpu, deadline);
        }
    }
}

/// The task of `cell` was put into the queue of `cpu` (Linux
/// `enqueue_task_fair`). Only while [`counts_tasks`]. A `new` task starts with
/// half of the capacity that its CPU has to spare, which says nothing about the
/// CPU.
#[inline(never)]
pub(crate) fn note_enqueued(cell: &crate::WakeCell, cpu: usize, new: bool) {
    note_runnable(cell, cpu);
    if !new && is_fair(cell) {
        check_cpu(cpu, narf_time::now_cycles());
    }
    crate::cpufreq::update(cpu);
}

fn is_fair(cell: &crate::WakeCell) -> bool {
    cell.cputime
        .as_deref()
        .is_some_and(crate::cputime::TaskCputime::is_fair)
}

// ── Where a wakee goes ─────────────────────────────────────────────

/// The task that is being woken.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Wakee {
    /// Linux `prev_cpu`.
    pub(crate) home: usize,
    pub(crate) load: WakeLoad,
    /// [`task_clamps`].
    pub(crate) clamps: (u64, u64),
}

/// One search (Linux `struct energy_env`, and what the CPUs look like).
pub(crate) struct Search<'a> {
    pub(crate) topology: &'a SchedTopology,
    pub(crate) domains: &'a [PerfDomain],
    pub(crate) wakee: Wakee,
    /// Clamps are used.
    pub(crate) clamped: bool,
    /// Linux `cpu_online_mask`.
    pub(crate) online: &'a dyn Fn(usize) -> bool,
    /// The task may run there, and the CPU is in the scheduling domain in which
    /// the wake looks.
    pub(crate) allowed: &'a dyn Fn(usize) -> bool,
    pub(crate) used: &'a dyn Fn(usize) -> CpuUse,
}

/// A CPU of a domain that may get the task.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    cpu: usize,
    fits: i8,
    spare: u64,
    /// The performance that the CPU would ask for with the task.
    perf: u64,
}

/// A performance domain without the task.
#[derive(Debug, Default)]
struct DomainUse {
    /// `cpu_actual_cap` and `eenv->pd_cap`.
    cpu_cap: u64,
    pd_cap: u64,
    /// `eenv->pd_busy_time`.
    busy: u64,
    /// The CPU that asks for the most performance, how much that is, and how much
    /// the next one asks for.
    busiest: Option<usize>,
    most: u64,
    second: u64,
    home: Option<Candidate>,
    /// Of the others, the one with the most spare capacity.
    best: Option<Candidate>,
}

impl DomainUse {
    /// Linux `eenv_pd_max_util`, with the task on this CPU of the domain, or on
    /// none.
    fn max_util(&self, with: Option<&Candidate>) -> u64 {
        let Some(with) = with else {
            return self.most;
        };
        let others = match self.busiest == Some(with.cpu) {
            true => self.second,
            false => self.most,
        };
        others.max(with.perf)
    }
}

impl Search<'_> {
    /// Linux `cpu_util(cpu, p, dst_cpu, boost)`: what the fair tasks of `cpu`
    /// use, with or without the wakee whatever it was.
    fn cpu_util(&self, cpu: usize, usage: &Usage, with: bool, boost: bool) -> u64 {
        let task = &self.wakee.load;
        // In the averages and the sum of the estimates the task may still be
        // where it was.
        let moved = |sum: u64, own: u64, is_in: bool| match (is_in, with) {
            (true, false) => sum.saturating_sub(own),
            (false, true) => sum + own,
            _ => sum,
        };
        let averaged = task.averaged_on == Some(cpu);
        let mut util = moved(usage.util, task.util, averaged);
        if boost {
            util = util.max(moved(usage.runnable, task.runnable, averaged));
        }
        let counted = task.counted_on == Some(cpu);
        util.max(moved(usage.estimate, task.estimate, counted))
            .min(u64::from(self.topology.cpu_capacity(cpu)))
    }

    /// The part of Linux `eenv_pd_max_util` for one CPU: the performance that it
    /// would ask for.
    fn perf(&self, cpu: usize, used: &CpuUse, with: bool) -> u64 {
        let scale = u64::from(self.topology.cpu_capacity(cpu));
        let fair = self.cpu_util(cpu, &used.usage, with, true);
        let util = effective_util(fair, &used.usage, scale);
        let (mut min, mut max) = performance_hints(used, scale, self.clamped);
        if with && self.clamped {
            let (own_min, own_max) = self.wakee.clamps;
            min = min.max(own_min);
            max = match used.clamps_idle {
                true => own_max,
                false => max.max(own_max),
            };
        }
        effective_perf(util, min, max)
    }

    /// Linux `task_util_est(p)`.
    fn util_est(&self) -> u64 {
        self.wakee.load.util.max(self.wakee.load.estimate)
    }

    /// Linux `eenv_task_busy_time`.
    fn task_busy_time(&self) -> u64 {
        let home = self.wakee.home;
        let most = u64::from(self.topology.cpu_capacity(home));
        let irq = (self.used)(home).usage.irq;
        match irq >= most {
            true => most,
            false => scale_irq_capacity(self.util_est(), irq, most),
        }
    }

    /// Whether `cpu` is a place for the task, and how good a one.
    fn candidate(&self, cpu: usize, used: &CpuUse) -> Option<Candidate> {
        if !(self.allowed)(cpu) {
            return None;
        }
        let util = self.cpu_util(cpu, &used.usage, true, false);
        let capacity = CpuCapacity::of(self.topology, cpu, &used.usage);
        let clamps = self.clamped.then(|| {
            let (min, max) = self.wakee.clamps;
            match used.clamps_idle {
                true => (min, max),
                false => (min.max(used.clamps.0), max.max(used.clamps.1)),
            }
        });
        let fits = util_fits_cpu(util, clamps, &capacity);
        (fits != TOO_SMALL).then(|| Candidate {
            cpu,
            fits,
            spare: capacity.left.saturating_sub(util),
            perf: self.perf(cpu, used, true),
        })
    }

    /// Look at the CPUs of `domain`. `None` if none of them is online.
    #[inline(never)]
    fn look_at(&self, domain: &PerfDomain) -> Option<DomainUse> {
        let mut sums = DomainUse::default();
        for cpu in domain.cpus.iter().filter(|&cpu| (self.online)(cpu)) {
            if sums.pd_cap == 0 {
                sums.cpu_cap = self.topology.actual_capacity(cpu).max(1);
            }
            sums.pd_cap += sums.cpu_cap;
            let used = (self.used)(cpu);
            // `eenv_pd_busy_time`.
            let scale = u64::from(self.topology.cpu_capacity(cpu));
            let fair = self.cpu_util(cpu, &used.usage, false, false);
            sums.busy += effective_util(fair, &used.usage, scale);
            let perf = self.perf(cpu, &used, false);
            if sums.busiest.is_none() || perf > sums.most {
                sums.second = sums.most;
                sums.most = perf;
                sums.busiest = Some(cpu);
            } else {
                sums.second = sums.second.max(perf);
            }
            let Some(candidate) = self.candidate(cpu, &used) else {
                continue;
            };
            if cpu == self.wakee.home {
                sums.home = Some(candidate);
            } else if sums
                .best
                .is_none_or(|best| (candidate.fits, candidate.spare) > (best.fits, best.spare))
            {
                sums.best = Some(candidate);
            }
        }
        sums.busy = sums.busy.min(sums.pd_cap);
        (sums.pd_cap != 0).then_some(sums)
    }

    /// Linux `find_energy_efficient_cpu`: the CPU on which the task costs the
    /// least energy, which is `home` unless another one costs less.
    ///
    /// The CPU with the most spare capacity of a domain is among the best ones of
    /// it, as it raises the frequency the least. So this packs tasks into few
    /// domains and spreads them inside of one.
    pub(crate) fn run(&self) -> usize {
        let home = self.wakee.home;
        if self.util_est() == 0 && (!self.clamped || self.wakee.clamps.0 == 0) {
            return home;
        }
        let task_busy = self.task_busy_time();
        let mut at_home: Option<Placement> = None;
        let mut best: Option<Placement> = None;
        let mut least = u64::MAX;
        for domain in self.domains {
            let Some(sums) = self.look_at(domain) else {
                continue;
            };
            if sums.home.is_none() && sums.best.is_none() {
                continue;
            }
            // `compute_energy`.
            let energy = |with: Option<&Candidate>| {
                let busy = match with {
                    Some(_) => (sums.busy + task_busy).min(sums.pd_cap),
                    None => sums.busy,
                };
                domain.cpu_energy(sums.max_util(with), busy, sums.cpu_cap)
            };
            let base = energy(None);
            if let Some(candidate) = &sums.home {
                // A state that costs less although it does more: the table is of
                // no use here.
                let Some(delta) = energy(Some(candidate)).checked_sub(base) else {
                    return home;
                };
                at_home = Some(Placement::new(candidate, delta, sums.cpu_cap));
                least = least.min(delta);
            }
            let roomier = |best: &&Candidate| sums.home.is_none_or(|home| best.spare > home.spare);
            let Some(candidate) = sums.best.as_ref().filter(roomier) else {
                continue;
            };
            let fits = best.map_or(FITS_BUT_SLOW, |best| best.fits);
            // The best one so far suits the task better, or neither is fast
            // enough and it is the bigger one.
            if candidate.fits < fits
                || (candidate.fits < 0 && sums.cpu_cap <= best.map_or(0, |best| best.actual))
            {
                continue;
            }
            let Some(delta) = energy(Some(candidate)).checked_sub(base) else {
                return home;
            };
            if candidate.fits > 0 && fits > 0 && delta >= least {
                continue;
            }
            least = delta;
            best = Some(Placement::new(candidate, delta, sums.cpu_cap));
        }
        let Some(best) = best else {
            return home;
        };
        let better = at_home.is_none_or(|own| {
            best.fits > own.fits
                || (best.fits > 0 && best.delta < own.delta)
                || (best.fits < 0 && best.actual > own.actual)
        });
        match better {
            true => best.cpu,
            false => home,
        }
    }
}

/// What it costs to run the task on a CPU.
#[derive(Clone, Copy, Debug)]
struct Placement {
    cpu: usize,
    fits: i8,
    delta: u64,
    /// `best_actual_cap`.
    actual: u64,
}

impl Placement {
    fn new(candidate: &Candidate, delta: u64, actual: u64) -> Self {
        Self {
            cpu: candidate.cpu,
            fits: candidate.fits,
            delta,
            actual,
        }
    }
}

/// Where the fair task of `wakee`, whose CPU is `home`, goes while tasks are
/// placed by energy: [`Search::run`] on the machine as it is. `None` when that
/// has no answer, and the wake goes on as without it.
#[inline(never)]
pub(crate) fn select_cpu(wakee: &crate::WakeCell, home: usize) -> Option<usize> {
    let load = wakee.cputime.as_deref()?.wake_load()?;
    let me = narf_lib::percpu::current_cpu();
    // User tasks that are kept on one CPU, and CPUs without a domain.
    if (wakee.mm.is_user() && !crate::user_task_smp_enabled())
        || crate::isolation::is_isolated(me)
        || crate::isolation::is_isolated(home)
    {
        return None;
    }
    let topology = crate::topology::current();
    let span = crate::isolation::balanced(topology.capacity_span_with(me, home));
    let affinity = crate::task_affinity(crate::TaskId(wakee.task));
    let cookie = wakee.core_cookie.load(Ordering::Relaxed);
    let now = narf_time::now_cycles();
    let guard = narf_rcu::pin();
    let model = MODEL.load(&guard).as_ref()?;
    let search = Search {
        topology,
        domains: &model.domains,
        wakee: Wakee {
            home,
            load,
            clamps: task_clamps(wakee),
        },
        clamped: clamps_used(),
        online: &crate::cpu_schedulable,
        allowed: &|cpu| {
            span.contains(cpu)
                && affinity.is_none_or(|set| set.contains(crate::affinity::CpuId(cpu as u32)))
                && crate::core_sched::accepts(cpu).admits(cookie)
        },
        used: &|cpu| cpu_use(cpu, now),
    };
    Some(search.run())
}
