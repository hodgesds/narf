// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/fair.c
//   Original authors: Ingo Molnar, Peter Zijlstra
// - kernel/sched/topology.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/topology.c
// Related Linux source: drivers/base/arch_topology.c, drivers/base/topology.c,
// arch/x86/kernel/cpu/aperfmperf.c.
// Modified for NARF, 2026-12-24. fits_capacity, capacity_greater,
// scale_rt_capacity, util_fits_cpu, select_idle_capacity, update_misfit_status
// and the choice of the domain that has every capacity
// (asym_cpu_capacity_classify) are adapted from those files. The levels are
// the topology's CPU masks instead of a tree of domains, and the busy CPU
// decides about its misfit task on its own tick.
// Modified for NARF, 2026-12-28: utilisation clamps, and rt_task_fits_capacity
// of kernel/sched/rt.c.

//! CPUs of unequal capacity: big and LITTLE cores, P and E cores.
//!
//! A CPU's capacity (Linux `arch_scale_cpu_capacity`) is what it can do at its
//! highest frequency, 1024 for the best CPU of the machine. The platform
//! reports it: the devicetree on Arm, the HWP capabilities on Intel's hybrid
//! parts. On a machine of equal CPUs nothing is reported, and every user of
//! this module asks one flag ([`SchedTopology::asym_capacity`], Linux
//! `sched_asym_cpucap_active`) and does what it did before.
//!
//! Otherwise:
//!
//! - A wake looks for an idle CPU that is big enough for what the task used of
//!   late ([`SchedTopology::select_idle_capacity`]), an idle CPU being no
//!   reason to stay when it is too small.
//! - A running task that has outgrown its CPU goes to a bigger one that is
//!   idle ([`SchedTopology::misfit_target`]).
//! - A fork, an exec and an idle CPU's pull weigh groups by what their CPUs can
//!   do ([`crate::fork_balance`], [`SchedTopology::no_smaller`]).
//!
//! What a CPU has left for ordinary tasks ([`capacity_of`]) is less than its
//! capacity by what realtime and deadline tasks, interrupts, the host and a
//! frequency limit take of it. How big a task is comes from its load average
//! ([`crate::pelt`]), whose time runs slower on a CPU that gets less done, and
//! from its utilisation clamps ([`crate::uclamp`]). No performance counter of the
//! PMU is used.
//!
//! Not here, as in a Linux without it: the energy model
//! (`find_energy_efficient_cpu`), which no driver registers.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

use crate::topology::{ActivePush, CpuView, SchedTopology};
use crate::uclamp::{Clamp, Fit};
use crate::user_policy::DeadlineParams;

#[cfg(feature = "kernel-test")]
mod tests;

/// Linux `SCHED_CAPACITY_SCALE`: the capacity of the machine's best CPU, and
/// of every CPU of a machine whose CPUs are equal.
pub const SCHED_CAPACITY_SCALE: u32 = 1024;

/// Linux `fits_capacity`: a fifth of the capacity stays free.
#[inline]
pub(crate) const fn fits_capacity(util: u64, capacity: u64) -> bool {
    util * 1280 < capacity * 1024
}

/// Linux `capacity_greater`: by more than about 5%, so that a little pressure
/// does not tell equal CPUs apart.
#[inline]
pub(crate) const fn capacity_greater(a: u64, b: u64) -> bool {
    a * 1024 > b * 1078
}

/// What a fair task needs of a CPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Need {
    /// Linux `task_util_est(p)`.
    pub util: u64,
    /// Linux `uclamp_eff_value(p, UCLAMP_MIN)` and `UCLAMP_MAX`.
    pub min: u32,
    pub max: u32,
}

impl Need {
    /// That of a task without clamps.
    pub(crate) const fn unclamped(util: u64) -> Self {
        Self {
            util,
            min: Clamp::Min.none(),
            max: Clamp::Max.none(),
        }
    }
}

/// Linux `scale_rt_capacity`: what is left of `max` for ordinary tasks when
/// realtime and deadline tasks use `other` and interrupts `irq`.
fn scale_rt_capacity(max: u64, other: u64, irq: u64) -> u64 {
    if irq >= max || other >= max {
        return 1;
    }
    // `scale_irq_capacity`.
    ((max - other) * (max - irq) / max).max(1)
}

/// Linux `capacity_of(cpu)` at cycle `now`. Linux keeps the value of the last
/// balance pass; here it is worked out when it is asked for, which happens only
/// on CPUs of unequal capacity.
pub(crate) fn capacity_of(cpu: usize, now: u64) -> u64 {
    let max = crate::topology::current().actual_capacity(cpu);
    let Some(queue) = crate::pelt::QUEUES.get(cpu) else {
        return max;
    };
    let (other, irq) = queue.pressure(now);
    scale_rt_capacity(max, other, irq)
}

/// Linux `topology_set_cpu_scale` and `arch_set_cpu_capacity`: `cpu` has
/// `capacity` of the `max_capacity` that the machine's best CPU has, in any
/// unit. Call it for every CPU, then [`rebuild_sched_domains`].
pub fn set_cpu_capacity(cpu: u32, capacity: u64, max_capacity: u64) {
    let scale = u64::from(SCHED_CAPACITY_SCALE);
    let scaled = (capacity.saturating_mul(scale) / max_capacity.max(1)).min(scale);
    crate::topology::current().set_cpu_capacity(cpu as usize, scaled as u32);
}

/// Linux `cpufreq_update_pressure`: a frequency limit, of the user or against
/// heat, keeps `cpu` at `reachable` of its `highest` performance.
pub fn set_cpu_limit(cpu: u32, reachable: u64, highest: u64) {
    let topology = crate::topology::current();
    topology.set_cpu_limit(cpu as usize, reachable, highest);
}

/// Linux `dl_bw_capacity`: what `cpus` can do together, 1024 for each one where
/// they are equal.
pub fn total_capacity(cpus: &CpuMask) -> u64 {
    crate::topology::current().total_capacity(cpus)
}

impl DeadlineParams {
    /// Linux `dl_density` in 1/1024 of the best CPU: the capacity from which on
    /// a CPU gets the task's runtime done by its deadline. Rounded up, so that
    /// on such a CPU the runtime is used up by then. 0 for a task that is no
    /// deadline task.
    pub(crate) fn needed_capacity(&self) -> u32 {
        let scale = u128::from(SCHED_CAPACITY_SCALE);
        let runtime = u128::from(self.runtime_cycles) * scale;
        runtime
            .div_ceil(u128::from(self.deadline_cycles.max(1)))
            .min(scale) as u32
    }

    /// Linux `dl_bw` in 1/1024 of the best CPU: what the reservation takes of a
    /// CPU. `None` for a task that is no deadline task.
    pub(crate) fn bandwidth(&self) -> Option<u32> {
        if self.runtime_cycles == 0 {
            return None;
        }
        let scale = u128::from(SCHED_CAPACITY_SCALE);
        let runtime = u128::from(self.runtime_cycles) * scale;
        let share = runtime.div_ceil(u128::from(self.period_cycles.max(1)));
        Some(share.min(scale) as u32)
    }
}

/// Linux `arch_scale_cpu_capacity(cpu)`, which is also what
/// `/sys/devices/system/cpu/cpuN/cpu_capacity` shows.
pub fn cpu_capacity(cpu: u32) -> u32 {
    crate::topology::current().cpu_capacity(cpu as usize)
}

/// Take new capacities into account (Linux `arch_rebuild_sched_domains`).
pub fn rebuild_sched_domains() {
    crate::topology::current().rebuild_capacity_domains();
}

/// Which level of a CPU's domains is Linux's `sd_asym_cpucapacity`: the lowest
/// one that has a CPU of every capacity (`SD_ASYM_CPUCAPACITY_FULL`).
const LEVEL_ALL: u8 = 0;
const LEVEL_NODE: u8 = 1;
const LEVEL_LLC: u8 = 2;

/// The capacities of a topology's CPUs. All zeroes is a machine of equal CPUs.
#[derive(Debug)]
pub(crate) struct CpuCapacities {
    /// [`SCHED_CAPACITY_SCALE`] less Linux's `cpu_scale`.
    missing: [AtomicU16; MAX_CPUS],
    /// What frequency limits take of a CPU, in 1/1024 of its capacity (Linux
    /// `cpufreq_pressure`).
    limited: [AtomicU16; MAX_CPUS],
    /// `LEVEL_*`; of no meaning while `asym` is off.
    level: [AtomicU8; MAX_CPUS],
    /// Linux `sched_asym_cpucapacity`.
    asym: AtomicBool,
}

impl CpuCapacities {
    pub(crate) const fn new() -> Self {
        Self {
            missing: [const { AtomicU16::new(0) }; MAX_CPUS],
            limited: [const { AtomicU16::new(0) }; MAX_CPUS],
            level: [const { AtomicU8::new(LEVEL_ALL) }; MAX_CPUS],
            asym: AtomicBool::new(false),
        }
    }

    pub(crate) fn reset(&self) {
        for taken in self.missing.iter().chain(&self.limited) {
            taken.store(0, Ordering::SeqCst);
        }
        self.asym.store(false, Ordering::SeqCst);
    }
}

/// One at a time, so that the last one to look sees every CPU.
static REBUILD: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// Which capacities some CPUs have (Linux `asym_cap_list`), a bit for each.
#[derive(Copy, Clone, PartialEq, Eq)]
struct CapacitySet([u64; SCHED_CAPACITY_SCALE as usize / 64 + 1]);

impl CapacitySet {
    fn of(topology: &SchedTopology, cpus: &CpuMask) -> Self {
        let mut set = Self([0; SCHED_CAPACITY_SCALE as usize / 64 + 1]);
        for cpu in cpus.iter() {
            let capacity = topology.cpu_capacity(cpu) as usize;
            set.0[capacity / 64] |= 1 << (capacity % 64);
        }
        set
    }

    fn len(&self) -> u32 {
        self.0.iter().map(|word| word.count_ones()).sum()
    }
}

/// How an idle CPU suits a task that is waking, the best first. Linux's `enum
/// asym_fits_state` without the perfect fit, which ends the search.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// `ASYM_IDLE_UCLAMP_MISFIT`: the whole core is idle, and big enough for
    /// what the task uses, but not for the minimum that it asks for.
    IdleCoreMinMissed,
    /// `ASYM_IDLE_COMPLETE_MISFIT`: too small, but the whole core is idle. A
    /// busy sibling takes more of a CPU than it lacks.
    IdleCore,
    /// `ASYM_IDLE_THREAD_FITS`: big enough, beside a busy thread.
    ThreadFits,
    /// `ASYM_IDLE_THREAD_UCLAMP_MISFIT`.
    ThreadMinMissed,
    /// `ASYM_IDLE_THREAD_MISFIT`.
    Thread,
}

/// One search for an idle CPU for a task that is waking.
pub(crate) struct CapacityScan<'a> {
    pub need: Need,
    /// Online and inside the task's affinity.
    pub usable: &'a dyn Fn(usize) -> bool,
    pub idle: &'a dyn Fn(usize) -> bool,
    pub sibling_idle: &'a dyn Fn(usize) -> bool,
    /// Linux `capacity_of(cpu)`.
    pub capacity_of: &'a dyn Fn(usize) -> u64,
}

impl SchedTopology {
    /// Linux `sched_asym_cpucap_active()`: the machine has CPUs of unequal
    /// capacity.
    #[inline]
    pub fn asym_capacity(&self) -> bool {
        self.capacities.asym.load(Ordering::Relaxed)
    }

    /// Linux `arch_scale_cpu_capacity(cpu)`, 1024 for the best CPU.
    #[inline]
    pub fn cpu_capacity(&self, cpu: usize) -> u32 {
        let missing = self.capacities.missing.get(cpu);
        SCHED_CAPACITY_SCALE
            - missing.map_or(0, |missing| u32::from(missing.load(Ordering::Relaxed)))
    }

    /// Set `cpu`'s capacity, from 1 to 1024. Nothing reads it until
    /// [`Self::rebuild_capacity_domains`]. Driver and test entry point, as
    /// [`Self::set_core_prio`].
    pub fn set_cpu_capacity(&self, cpu: usize, capacity: u32) {
        let capacity = capacity.clamp(1, SCHED_CAPACITY_SCALE);
        if let Some(missing) = self.capacities.missing.get(cpu) {
            missing.store((SCHED_CAPACITY_SCALE - capacity) as u16, Ordering::Relaxed);
        }
    }

    /// See the function [`set_cpu_limit`].
    pub(crate) fn set_cpu_limit(&self, cpu: usize, reachable: u64, highest: u64) {
        let scale = u64::from(SCHED_CAPACITY_SCALE);
        let left = reachable.saturating_mul(scale).checked_div(highest);
        let left = left.map_or(scale, |left| left.min(scale));
        let taken = (scale - left) as u16;
        if let Some(limited) = self.capacities.limited.get(cpu) {
            // CPUs share the line, and a limit rarely changes.
            if limited.load(Ordering::Relaxed) != taken {
                limited.store(taken, Ordering::Relaxed);
            }
        }
    }

    /// Linux `get_actual_cpu_capacity(cpu)`: the capacity under the frequency
    /// limits that are in force.
    pub(crate) fn actual_capacity(&self, cpu: usize) -> u64 {
        let limited = self.capacities.limited.get(cpu);
        let taken = limited.map_or(0, |limited| u64::from(limited.load(Ordering::Relaxed)));
        let scale = u64::from(SCHED_CAPACITY_SCALE);
        u64::from(self.cpu_capacity(cpu)) * (scale - taken) / scale
    }

    /// See the function [`total_capacity`].
    pub(crate) fn total_capacity(&self, cpus: &CpuMask) -> u64 {
        if !self.asym_capacity() {
            return cpus.count() as u64 * u64::from(SCHED_CAPACITY_SCALE);
        }
        cpus.iter()
            .map(|cpu| u64::from(self.cpu_capacity(cpu)))
            .sum()
    }

    /// Linux `asym_cpu_capacity_scan` and `asym_cpu_capacity_classify`: whether
    /// the CPUs differ, and for each one the smallest of its cache, its node
    /// and the machine that has all the capacities there are. Driver and test
    /// entry point; a CPU that comes up later does it again.
    pub fn rebuild_capacity_domains(&self) {
        let _one = REBUILD.lock();
        let cpus = self.registered_cpus();
        let every = CapacitySet::of(self, &cpus);
        if every.len() < 2 {
            self.capacities.asym.store(false, Ordering::Release);
            return;
        }
        // From the widest level down, so that the smallest one stays.
        for level in [LEVEL_ALL, LEVEL_NODE, LEVEL_LLC] {
            let mut rest = cpus;
            while let Some(cpu) = rest.first() {
                let span = (self.level_span(cpu, level) & cpus).with(cpu);
                if level == LEVEL_ALL || CapacitySet::of(self, &span) == every {
                    for at in span.iter() {
                        self.capacities.level[at].store(level, Ordering::Relaxed);
                    }
                }
                rest = rest.and_not(&span);
            }
        }
        self.capacities.asym.store(true, Ordering::Release);
    }

    /// The clock of `cpu`'s load averages in 1/1024 (Linux
    /// `update_rq_clock_pelt`): the frequency that its tick has measured
    /// ([`crate::pelt::measured_frequency`]), and its capacity. Every tick that
    /// has one says it anew, also on equal CPUs, so that no clock stays from the
    /// time when they were not.
    pub(crate) fn scale_clock(&self, cpu: usize, frequency: u32) -> u32 {
        if !self.asym_capacity() {
            return frequency;
        }
        frequency * self.cpu_capacity(cpu) / SCHED_CAPACITY_SCALE
    }

    /// Linux `util_fits_cpu`, for a CPU that has `capacity` left for fair tasks
    /// ([`capacity_of`]).
    ///
    /// A maximum that the CPU reaches makes any task fit, for it will not ask for
    /// more. That is said of no maximum of 1024 on a CPU of 1024, which would
    /// hide that the machine has no bigger one. A minimum above what the task uses
    /// has to be reached under the frequency limits that are in force. Realtime
    /// tasks and interrupts are not taken off for either: a task that asks for a
    /// whole CPU would fit none.
    pub(crate) fn fits(&self, cpu: usize, need: &Need, capacity: u64) -> Fit {
        let whole = self.cpu_capacity(cpu);
        let most = whole == SCHED_CAPACITY_SCALE && need.max == SCHED_CAPACITY_SCALE;
        let capped = !most && need.max <= whole;
        if !fits_capacity(need.util, capacity) && !capped {
            return Fit::No;
        }
        let min = u64::from(need.min.min(need.max));
        if need.util < min && min > self.actual_capacity(cpu) {
            return Fit::MinMissed;
        }
        Fit::Yes
    }

    /// Linux `rt_task_fits_capacity`: `cpu` is big enough for a realtime task
    /// that needs `needed` ([`crate::uclamp::realtime_capacity`]).
    #[inline]
    pub(crate) fn fits_realtime_task(&self, cpu: usize, needed: u32) -> bool {
        !self.asym_capacity() || self.cpu_capacity(cpu) >= needed
    }

    /// Linux `dl_task_fits_capacity`: `cpu` is big enough for a deadline task
    /// that needs `needed` ([`DeadlineParams::needed_capacity`]).
    #[inline]
    pub(crate) fn fits_deadline_task(&self, cpu: usize, needed: u32) -> bool {
        !self.asym_capacity() || self.cpu_capacity(cpu) >= needed
    }

    /// Whether `cpu` gets more of a deadline task that needs `needed` done than
    /// `other`. What it has beyond that makes no difference.
    #[inline]
    pub(crate) fn bigger_for_deadline_task(&self, cpu: usize, other: usize, needed: u32) -> bool {
        self.asym_capacity()
            && self.cpu_capacity(cpu).min(needed) > self.cpu_capacity(other).min(needed)
    }

    /// How fast a deadline task that needs `needed` uses up its runtime on
    /// `cpu`, in 1/1024. On a CPU that is too small for it that is full speed.
    /// Slowed down, the runtime would last until it is filled up again at the
    /// deadline, and the task would never let ordinary ones run. In Linux those
    /// have the deadline server for that (`fair_server`), which is not here.
    fn runtime_rate(&self, cpu: usize, needed: u32) -> u32 {
        match self.fits_deadline_task(cpu, needed) {
            true => self.cpu_capacity(cpu),
            false => SCHED_CAPACITY_SCALE,
        }
    }

    /// Linux `dl_scaled_delta_exec`, the part for the CPU: how much of its
    /// runtime a deadline task has used up when it ran on `cpu` for `cycles`.
    /// The runtime is that of the best CPU, and lasts longer on one that gets
    /// less done.
    pub(crate) fn scale_runtime(&self, cpu: usize, cycles: u64, task: &DeadlineParams) -> u64 {
        if !self.asym_capacity() {
            return cycles;
        }
        let rate = u128::from(self.runtime_rate(cpu, task.needed_capacity()));
        (u128::from(cycles) * rate / u128::from(SCHED_CAPACITY_SCALE)) as u64
    }

    /// For how many cycles a deadline task may run on `cpu` until it has used up
    /// `runtime`: the other way round than [`Self::scale_runtime`].
    pub(crate) fn runtime_window(&self, cpu: usize, runtime: u64, task: &DeadlineParams) -> u64 {
        if !self.asym_capacity() {
            return runtime;
        }
        let rate = u128::from(self.runtime_rate(cpu, task.needed_capacity()));
        let cycles = (u128::from(runtime) * u128::from(SCHED_CAPACITY_SCALE)).div_ceil(rate.max(1));
        u64::try_from(cycles).unwrap_or(u64::MAX)
    }

    /// Linux `cpudl_find` for a deadline task that wakes up on `home`, which is
    /// too small for it: a CPU that is big enough, or else the biggest one.
    /// `free` are the CPUs that it may use and that run no deadline task. Of
    /// equals `home` comes first, then an idle one, where Linux takes any.
    pub(crate) fn deadline_target(
        &self,
        home: usize,
        needed: u32,
        free: &CpuMask,
        idle: &dyn Fn(usize) -> bool,
    ) -> Option<usize> {
        let mut best: Option<((u32, bool, bool), usize)> = None;
        for cpu in free.iter_wrap(home) {
            // More than what it needs is no better.
            let rank = (self.cpu_capacity(cpu).min(needed), cpu == home, idle(cpu));
            if best.is_none_or(|(most, _)| rank > most) {
                best = Some((rank, cpu));
            }
        }
        best.map(|(_, cpu)| cpu)
    }

    #[inline]
    fn capacity_level(&self, cpu: usize) -> u8 {
        let level = self.capacities.level.get(cpu);
        level.map_or(LEVEL_ALL, |level| level.load(Ordering::Relaxed))
    }

    fn level_span(&self, cpu: usize, level: u8) -> CpuMask {
        let span = match level {
            LEVEL_LLC => self.llc_peers(cpu),
            LEVEL_NODE => self.node_peers(cpu),
            _ => self.present_ids(),
        };
        span.with(cpu)
    }

    /// Linux `sched_domain_span(per_cpu(sd_asym_cpucapacity, cpu))`.
    pub(crate) fn capacity_span(&self, cpu: usize) -> CpuMask {
        self.level_span(cpu, self.capacity_level(cpu))
    }

    /// Whether the CPUs of `span` have unequal capacities, as those of a domain
    /// with `SD_ASYM_CPUCAPACITY`.
    pub(crate) fn capacities_differ(&self, span: &CpuMask) -> bool {
        let mut capacities = span.iter().map(|cpu| self.cpu_capacity(cpu));
        let first = capacities.next();
        capacities.any(|capacity| Some(capacity) != first)
    }

    /// Those of `cpus` that are not smaller than `than`.
    pub(crate) fn no_smaller(&self, cpus: &CpuMask, than: usize) -> CpuMask {
        let least = u64::from(self.cpu_capacity(than));
        cpus.iter()
            .filter(|&cpu| !capacity_greater(least, u64::from(self.cpu_capacity(cpu))))
            .collect()
    }

    /// Linux `select_idle_capacity`: the first idle CPU from `target` on that
    /// is big enough for the task. If there is none, the best by [`Rank`], and of
    /// equals the one with the most capacity. `None` when no CPU that the task
    /// may use is idle, or the cache is too busy to look (`SIS_UTIL`).
    pub(crate) fn select_idle_capacity(
        &self,
        target: usize,
        scan: &CapacityScan<'_>,
    ) -> Option<usize> {
        // The hints are kept for a cache. Beyond one, look at everything, as
        // `select_idle_sibling` does outside of the cache.
        let one_cache = self.capacity_level(target) == LEVEL_LLC;
        let smt = self.smt_active();
        let has_idle_core = smt && (!one_cache || self.test_idle_cores(target));
        let mut limit = match one_cache {
            true => self.nr_idle_scan(target),
            false => u32::MAX,
        };
        if limit == 0 {
            return None;
        }
        let mut best: Option<(Rank, u64, usize)> = None;
        for cpu in self.capacity_span(target).iter_wrap(target) {
            if !(scan.usable)(cpu) {
                continue;
            }
            if !has_idle_core {
                if limit == 0 {
                    return best.map(|(_, _, cpu)| cpu);
                }
                limit -= 1;
            }
            if !(scan.idle)(cpu) {
                continue;
            }
            let mut capacity = (scan.capacity_of)(cpu);
            let fits = self.fits(cpu, &scan.need, capacity);
            let preferred_core = !has_idle_core || self.is_core_idle(cpu, scan.sibling_idle);
            let rank = match (fits, preferred_core) {
                (Fit::Yes, true) => return Some(cpu),
                (Fit::MinMissed, true) => Rank::IdleCoreMinMissed,
                (Fit::No, true) => Rank::IdleCore,
                (Fit::Yes, false) => Rank::ThreadFits,
                (Fit::MinMissed, false) => Rank::ThreadMinMissed,
                (Fit::No, false) => Rank::Thread,
            };
            if fits == Fit::MinMissed {
                // The one that comes closest to the minimum.
                capacity = self.actual_capacity(cpu);
            }
            if best
                .is_none_or(|(least, most, _)| rank < least || (rank == least && capacity > most))
            {
                best = Some((rank, capacity, cpu));
            }
        }
        if has_idle_core && one_cache && best.is_none_or(|(rank, ..)| rank > Rank::IdleCore) {
            self.set_idle_cores(target, false);
        }
        best.map(|(_, _, cpu)| cpu)
    }

    /// Where the task that runs alone on `src` should go when it needs more
    /// than `src` has: an idle CPU on an idle core that has more than any CPU
    /// of `src`'s core. Linux `update_misfit_status`, `group_misfit_task` as
    /// `update_sd_pick_busiest` takes it, and `need_active_balance` for
    /// `migrate_misfit`, which moves the task at once.
    ///
    /// `candidates` are the online CPUs that it may use. A task on the biggest CPU that it may use is no misfit
    /// (`max_allowed_capacity`). Linux takes the bigger CPU that balances
    /// first, and may move the task again. Here it is the biggest.
    pub(crate) fn misfit_target(
        &self,
        src: usize,
        need: &Need,
        candidates: CpuMask,
        capacity_of: &dyn Fn(usize) -> u64,
        view: &CpuView<'_>,
    ) -> Option<ActivePush> {
        let own = self.cpu_capacity(src);
        let bigger = |cpu: usize| self.cpu_capacity(cpu) > own;
        if !candidates.iter().any(bigger) || self.fits(src, need, capacity_of(src)) == Fit::Yes {
            return None;
        }
        // `sg->sgc->max_capacity`.
        let core = self.smt_mask(src);
        let present = core.iter().filter(|&cpu| cpu == src || (view.present)(cpu));
        let has = present.map(capacity_of).max().unwrap_or(0);
        let sibling_idle = |cpu: usize| !(view.present)(cpu) || (view.idle)(cpu);
        let mut best: Option<(u64, usize)> = None;
        for cpu in (candidates & self.capacity_span(src))
            .and_not(&core)
            .iter_wrap(src + 1)
        {
            if !(view.idle)(cpu) || !self.is_core_idle(cpu, &sibling_idle) {
                continue;
            }
            let capacity = capacity_of(cpu);
            if capacity_greater(capacity, has) && best.is_none_or(|(most, _)| capacity > most) {
                best = Some((capacity, cpu));
            }
        }
        best.map(|(_, dst)| ActivePush {
            dst,
            immediate: true,
        })
    }
}
