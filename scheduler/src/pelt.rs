// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007, Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - kernel/sched/pelt.c and kernel/sched/sched-pelt.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/pelt.c
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/fair.c
// - kernel/sched/pelt.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/pelt.h
// - kernel/sched/core.c (GPL-2.0), sched_prio_to_weight
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/core.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11. decay_load, accumulate_sum, the table of
// decay factors, post_init_entity_util_avg, util_est_update,
// update_rq_clock_pelt and update_idle_rq_clock_pelt are adapted from those
// files. The averages that the reader derives from the sums, the sums that are
// brought up to date when the task comes to a CPU instead of by the tick, and
// the waiting time that a queue gets from the tasks are NARF's own.

//! Per-entity load tracking: how much a task has wanted a CPU and had one
//! lately, as geometric series over periods of 1024 us that halve every 32
//! periods.
//!
//! A task is in one of three states at any time: asleep, waiting for a CPU, or
//! running. Adding up one state that lasted long gives the same as adding it up
//! in pieces, so [`Tracker`] only notes when the task leaves a CPU, and adds
//! what came before when it returns to one: the run, the sleep, and the wait.
//! That is one place, where only the CPU that the task comes to writes. A
//! reader adds what is missing to a copy.
//!
//! Time is that of `rq_clock_task`: interrupts and stolen time during a run do
//! not count. A CPU that runs below its highest frequency needs longer for the
//! same work, and its time counts for less ([`Queue`], `rq->clock_pelt`), if
//! the machine can tell ([`set_frequency_hook`]). What its clock falls behind by
//! is made up for when the CPU is idle.
//!
//! The tasks that a CPU runs add up to the averages of its [`Queue`]
//! (`cfs_rq->avg`), and a new task starts from those.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use narf_lib::percpu::MAX_CPUS;

mod tests;

/// `runnable_avg_yN_inv`: y^n in 0.32 fixed point, where y^32 is 1/2.
const DECAY: [u32; PERIOD as usize] = [
    0xffffffff, 0xfa83b2da, 0xf5257d14, 0xefe4b99a, 0xeac0c6e6, 0xe5b906e6, 0xe0ccdeeb, 0xdbfbb796,
    0xd744fcc9, 0xd2a81d91, 0xce248c14, 0xc9b9bd85, 0xc5672a10, 0xc12c4cc9, 0xbd08a39e, 0xb8fbaf46,
    0xb504f333, 0xb123f581, 0xad583ee9, 0xa9a15ab4, 0xa5fed6a9, 0xa2704302, 0x9ef5325f, 0x9b8d39b9,
    0x9837f050, 0x94f4efa8, 0x91c3d373, 0x8ea4398a, 0x8b95c1e3, 0x88980e80, 0x85aac367, 0x82cd8698,
];
/// `LOAD_AVG_PERIOD` and `LOAD_AVG_MAX`.
const PERIOD: u64 = 32;
const MAX: u32 = 47742;
/// `SCHED_CAPACITY_SHIFT`: a CPU that is all used is 1024.
const CAPACITY_SHIFT: u32 = 10;
const CAPACITY: u32 = 1 << CAPACITY_SHIFT;
/// `UTIL_EST_MARGIN`, `UTIL_EST_WEIGHT_SHIFT` and `UTIL_AVG_UNCHANGED`.
const EST_MARGIN: u32 = CAPACITY / 100;
const EST_SHIFT: u32 = 2;
const EST_UNCHANGED: u32 = 1 << 31;

/// `sched_prio_to_weight`, from nice -20 to 19.
const WEIGHTS: [u32; 40] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904,
    3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87,
    70, 56, 45, 36, 29, 23, 18, 15,
];
/// `WEIGHT_IDLEPRIO`: every task with SCHED_IDLE.
pub const IDLE_POLICY_WEIGHT: u32 = 3;

/// `set_load_weight`, before `scale_load`: how much a task with this nice value
/// counts, 1024 for 0.
pub const fn nice_weight(nice: i8) -> u32 {
    let row = match nice {
        ..-20 => 0,
        -20..=19 => nice + 20,
        20.. => 39,
    };
    WEIGHTS[row as usize]
}

/// `decay_load`: `value * y^periods`.
#[inline]
fn decay(value: u32, periods: u64) -> u32 {
    decay_wide(u64::from(value), periods) as u32
}

#[inline]
fn decay_wide(value: u64, periods: u64) -> u64 {
    if periods > PERIOD * 63 {
        return 0;
    }
    let halved = u128::from(value >> (periods / PERIOD));
    ((halved * u128::from(DECAY[(periods % PERIOD) as usize])) >> 32) as u64
}

/// How far a series of sums has come.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Position {
    /// Units of 1024 ns into the current period.
    period_contrib: u32,
    /// What is left of the time so far, less than one unit.
    rest_ns: u32,
}

impl Position {
    /// `accumulate_sum`, for the time that the sums have in common: after `ns`
    /// more, by how many periods they decay, and then what each gets that was
    /// on all the time. `None` if that is less than a unit.
    #[inline]
    fn advance(&mut self, ns: u64) -> Option<(u64, u32)> {
        let ns = ns.saturating_add(u64::from(self.rest_ns));
        self.rest_ns = (ns % 1024) as u32;
        let units = ns / 1024;
        if units == 0 {
            return None;
        }
        let total = units + u64::from(self.period_contrib);
        let periods = total / 1024;
        let into = (total % 1024) as u32;
        let contrib = match periods {
            0 => units as u32,
            // `__accumulate_pelt_segments`: the rest of the period it was in,
            // the whole ones, and the one it is in now.
            _ => {
                decay(1024 - self.period_contrib, periods)
                    + (MAX - decay(MAX, periods) - 1024)
                    + into
            }
        };
        self.period_contrib = into;
        Some((periods, contrib))
    }

    /// `get_pelt_divider`: what the sums are of at most by now, so that the
    /// current period counts only as far as it has come.
    fn divider(self) -> u32 {
        MAX - 1024 + self.period_contrib
    }
}

/// `struct sched_avg` of a task. Unlike in Linux the three averages are not
/// stored: each is its sum over [`Self::divider`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Load {
    /// How long it was runnable, the same in shares of a CPU, and how much of a
    /// CPU it used, each decayed.
    pub load_sum: u32,
    pub runnable_sum: u32,
    pub util_sum: u32,
    position: Position,
    /// `util_est`, with `EST_UNCHANGED`.
    estimate: u32,
    /// When the sums were last brought up to date, in ns since boot
    /// (`last_update_time`).
    pub updated_ns: u64,
}

/// What a task does for a while.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Doing {
    Sleep,
    Wait,
    Run,
}

impl Load {
    /// `init_entity_runnable_average` and `post_init_entity_util_avg`: a new task
    /// of this weight counts as a heavy one, and as using as much as the others
    /// in its queue do for their weight, but at most half of what is left of the
    /// CPU, which has this capacity.
    fn of_new_task(queue: &QueueLoad, weight: u32, capacity: u32) -> Self {
        let mut load = Self::default();
        let divider = load.divider();
        let used = queue.util();
        let spare = u64::from(capacity).saturating_sub(used) / 2;
        let util = match used {
            0 => spare,
            _ => (used * u64::from(weight) / (queue.load() + 1)).min(spare),
        };
        load.load_sum = divider;
        load.runnable_sum = util as u32 * divider;
        load.util_sum = util as u32 * divider;
        load
    }

    /// `get_pelt_divider`.
    pub fn divider(&self) -> u32 {
        self.position.divider()
    }

    /// `util_avg`, up to 1024.
    pub fn util(&self) -> u32 {
        self.util_sum / self.divider()
    }

    /// `runnable_avg`.
    pub fn runnable(&self) -> u32 {
        self.runnable_sum / self.divider()
    }

    /// `load_avg` of a task with this weight.
    pub fn load(&self, weight: u64) -> u64 {
        weight * u64::from(self.load_sum) / u64::from(self.divider())
    }

    /// `util_est`: what the task used of late when it went to sleep.
    pub fn util_estimate(&self) -> u32 {
        self.estimate & !EST_UNCHANGED
    }

    /// `___update_load_sum`: the task was `doing` one thing for `ns`.
    fn advance(&mut self, ns: u64, doing: Doing) {
        let Some((periods, contrib)) = self.position.advance(ns) else {
            return;
        };
        if periods != 0 {
            for sum in [
                &mut self.load_sum,
                &mut self.runnable_sum,
                &mut self.util_sum,
            ] {
                *sum = decay(*sum, periods);
            }
        }
        if doing == Doing::Sleep {
            return;
        }
        self.load_sum += contrib;
        self.runnable_sum += contrib << CAPACITY_SHIFT;
        if doing == Doing::Run {
            self.util_sum += contrib << CAPACITY_SHIFT;
        }
        if periods != 0 {
            // `cfs_se_util_change`.
            self.estimate &= !EST_UNCHANGED;
        }
    }

    /// `util_est_update`, as the task goes to sleep.
    fn estimate_util(&mut self) {
        if self.estimate & EST_UNCHANGED != 0 {
            return;
        }
        let (average, used) = (self.estimate, self.util());
        let estimate = if average <= used {
            used
        } else if average - used < EST_MARGIN || used + EST_MARGIN < self.runnable() {
            // Close enough, or it did not have the CPU when it wanted.
            average
        } else {
            ((average << EST_SHIFT) - (average - used)) >> EST_SHIFT
        };
        self.estimate = estimate | EST_UNCHANGED;
    }
}

/// The share of time that something was on lately: one sum, over its divider.
/// The boost policy ([`crate::boost`]) uses it, and the time that interrupts
/// take of a CPU (`rq->avg_irq`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Share {
    sum: u32,
    position: Position,
}

impl Share {
    /// All of the time.
    pub(crate) const FULL: u32 = CAPACITY;

    /// `share` of the time so far, of [`Self::FULL`].
    pub(crate) fn of(share: u32) -> Self {
        let position = Position::default();
        Self {
            sum: (share.min(CAPACITY) * position.divider()).div_ceil(CAPACITY),
            position,
        }
    }

    pub(crate) fn get(self) -> u32 {
        (self.sum << CAPACITY_SHIFT) / self.position.divider()
    }

    /// It was on, or off, for `ns` more.
    pub(crate) fn advance(&mut self, ns: u64, on: bool) {
        let Some((periods, contrib)) = self.position.advance(ns) else {
            return;
        };
        if periods != 0 {
            self.sum = decay(self.sum, periods);
        }
        if on {
            self.sum += contrib;
        }
    }

    /// In one word, for an atomic: neither part of the position reaches 1024.
    pub(crate) fn pack(self) -> u64 {
        u64::from(self.sum)
            | (u64::from(self.position.period_contrib) << 32)
            | (u64::from(self.position.rest_ns) << 48)
    }

    pub(crate) fn unpack(word: u64) -> Self {
        Self {
            sum: word as u32,
            position: Position {
                period_contrib: (word >> 32) as u16 as u32,
                rest_ns: (word >> 48) as u16 as u32,
            },
        }
    }
}

/// What a CPU has been used for (`cfs_rq->avg`, and `avg_rt` with `avg_dl`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QueueLoad {
    /// Of the fair tasks: the CPU that they used, and their weights.
    util_sum: u64,
    load_sum: u64,
    /// The CPU that the others used.
    other_sum: u64,
    /// For how long fair tasks were runnable, added up over the tasks. Kept on
    /// CPUs of unequal capacity only, where [`crate::energy`] reads it.
    runnable_sum: Option<u64>,
    position: Position,
}

impl QueueLoad {
    fn util(&self) -> u64 {
        self.util_sum / u64::from(self.position.divider())
    }

    /// `runnable_avg`: 1024 for each task that is runnable all the time.
    fn runnable(&self) -> u64 {
        self.runnable_sum.unwrap_or(0) / u64::from(self.position.divider())
    }

    fn load(&self) -> u64 {
        self.load_sum / u64::from(self.position.divider())
    }

    /// `cpu_util_rt` and `cpu_util_dl`.
    fn other(&self) -> u64 {
        self.other_sum / u64::from(self.position.divider())
    }

    fn advance(&mut self, ns: u64, doing: Busy) {
        let Some((periods, contrib)) = self.position.advance(ns) else {
            return;
        };
        if periods != 0 {
            for sum in [&mut self.util_sum, &mut self.load_sum, &mut self.other_sum] {
                *sum = decay_wide(*sum, periods);
            }
            if let Some(sum) = &mut self.runnable_sum {
                *sum = decay_wide(*sum, periods);
            }
        }
        match doing {
            Busy::Idle => {}
            Busy::Other => self.other_sum += u64::from(contrib) << CAPACITY_SHIFT,
            Busy::Fair(weight) => {
                self.util_sum += u64::from(contrib) << CAPACITY_SHIFT;
                self.load_sum += u64::from(contrib) * u64::from(weight);
                if let Some(sum) = &mut self.runnable_sum {
                    *sum += u64::from(contrib) << CAPACITY_SHIFT;
                }
            }
        }
    }

    /// "A rq is fully used when the /Sum util_sum is greater or equal to"
    /// this.
    fn is_full(&self) -> bool {
        self.util_sum + self.other_sum >= u64::from(((MAX - 1024) << CAPACITY_SHIFT) - MAX)
    }

    /// A task that did `load` comes to this queue or leaves it
    /// (`attach_entity_load_avg`, `detach_entity_load_avg`).
    fn add(&mut self, util: u64, runnable: u64, load: u64) {
        let divider = u64::from(self.position.divider());
        self.util_sum += util * divider;
        self.load_sum += load * divider;
        if let Some(sum) = &mut self.runnable_sum {
            *sum += runnable * divider;
        }
    }

    fn remove(&mut self, util: u64, runnable: u64, load: u64) {
        let divider = u64::from(self.position.divider());
        self.util_sum = self.util_sum.saturating_sub(util * divider);
        self.load_sum = self.load_sum.saturating_sub(load * divider);
        if let Some(sum) = &mut self.runnable_sum {
            *sum = sum.saturating_sub(runnable * divider);
        }
    }
}

/// What a CPU runs. The executor between two tasks counts as the task before it
/// (`rq->curr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Busy {
    Idle,
    /// A real-time or deadline task.
    Other,
    /// One that has this weight.
    Fair(u32),
}

impl Busy {
    const fn pack(self) -> u32 {
        match self {
            Self::Idle => 0,
            Self::Other => 1,
            // At least `IDLE_POLICY_WEIGHT`.
            Self::Fair(weight) => weight,
        }
    }

    const fn unpack(word: u32) -> Self {
        match word {
            0 => Self::Idle,
            1 => Self::Other,
            weight => Self::Fair(weight),
        }
    }
}

/// The load of a CPU, and the clock by which its tasks are measured
/// (`rq_clock_pelt`).
///
/// Only the CPU itself writes, with interrupts masked, except that others say
/// which tasks they took. Readers on other CPUs may see a mix of two states.
/// They only want to know how far the clock is behind, and an error there is as
/// short as the time between.
#[derive(Debug)]
#[repr(align(64))]
pub(crate) struct Queue {
    doing: AtomicU32,
    /// `arch_freq_scale`: the current frequency, 1024 for the highest.
    scale: AtomicU32,
    /// When the rest was last brought up to date, in TSC cycles, and how much of
    /// the time until then was no task's.
    at: AtomicU64,
    excluded: AtomicU64,
    /// `clock_task - rq_clock_pelt`, in cycles, and the part of it that no idle
    /// time makes up for (`lost_idle_time`).
    behind: AtomicU64,
    lost: AtomicU64,
    util_sum: AtomicU64,
    load_sum: AtomicU64,
    other_sum: AtomicU64,
    period_contrib: AtomicU32,
    rest_ns: AtomicU32,
    /// The averages of those that left (`cfs_rq->removed`).
    gone_util: AtomicU64,
    gone_load: AtomicU64,
    /// `rq->avg_irq`, a packed [`Share`]: the time that was no task's. Kept on
    /// CPUs of unequal capacity only, where [`crate::cpu_capacity`] reads it.
    irq: AtomicU64,
    /// [`QueueLoad::runnable_sum`], and what of it left with its tasks.
    runnable_sum: AtomicU64,
    gone_runnable: AtomicU64,
    /// What the tasks that are runnable now ask for ([`Demand`]). Kept while
    /// tasks are placed by energy only. Any CPU writes.
    estimate: AtomicU32,
    deadline: AtomicU32,
    realtime: AtomicU32,
}

/// What a runnable task asks of its CPU, apart from the averages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Demand {
    /// `util_est` of a fair task, up to 1024.
    Fair(u32),
    /// `dl_se->dl_bw`: the bandwidth of a deadline task, in 1/2^20 of a CPU
    /// (`BW_SHIFT`).
    Deadline(u32),
    Realtime,
}

/// What a CPU is used for: `cfs_rq->avg`, with what [`Demand`] adds up to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    /// `util_avg`, `runnable_avg` and `util_est` of the fair tasks.
    pub util: u64,
    pub runnable: u64,
    pub estimate: u64,
    /// `cpu_util_rt` with `cpu_util_dl`, and `cpu_util_irq`.
    pub other: u64,
    pub irq: u64,
    /// `cpu_bw_dl`.
    pub deadline: u64,
    /// `rt_rq_is_runnable`.
    pub realtime: bool,
}

/// By CPU.
pub(crate) static QUEUES: [Queue; MAX_CPUS] = [const { Queue::new() }; MAX_CPUS];

/// What a clock at this frequency falls behind by in `cycles`.
fn lag(cycles: u64, scale: u32) -> u64 {
    match CAPACITY.saturating_sub(scale) {
        0 => 0,
        missing => ((u128::from(cycles) * u128::from(missing)) >> CAPACITY_SHIFT) as u64,
    }
}

impl Queue {
    const fn new() -> Self {
        Self {
            doing: AtomicU32::new(Busy::Idle.pack()),
            scale: AtomicU32::new(CAPACITY),
            at: AtomicU64::new(0),
            excluded: AtomicU64::new(0),
            behind: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            util_sum: AtomicU64::new(0),
            load_sum: AtomicU64::new(0),
            other_sum: AtomicU64::new(0),
            period_contrib: AtomicU32::new(0),
            rest_ns: AtomicU32::new(0),
            gone_util: AtomicU64::new(0),
            gone_load: AtomicU64::new(0),
            irq: AtomicU64::new(0),
            runnable_sum: AtomicU64::new(0),
            gone_runnable: AtomicU64::new(0),
            estimate: AtomicU32::new(0),
            deadline: AtomicU32::new(0),
            realtime: AtomicU32::new(0),
        }
    }

    fn load(&self) -> QueueLoad {
        self.load_as(crate::topology::current().asym_capacity())
    }

    /// `unequal`: the CPUs are of unequal capacity.
    fn load_as(&self, unequal: bool) -> QueueLoad {
        QueueLoad {
            util_sum: self.util_sum.load(Ordering::Relaxed),
            load_sum: self.load_sum.load(Ordering::Relaxed),
            other_sum: self.other_sum.load(Ordering::Relaxed),
            runnable_sum: unequal.then(|| self.runnable_sum.load(Ordering::Relaxed)),
            position: Position {
                period_contrib: self.period_contrib.load(Ordering::Relaxed),
                rest_ns: self.rest_ns.load(Ordering::Relaxed),
            },
        }
    }

    fn store(&self, load: &QueueLoad) {
        self.util_sum.store(load.util_sum, Ordering::Relaxed);
        self.load_sum.store(load.load_sum, Ordering::Relaxed);
        self.other_sum.store(load.other_sum, Ordering::Relaxed);
        if let Some(sum) = load.runnable_sum {
            self.runnable_sum.store(sum, Ordering::Relaxed);
        }
        let position = load.position;
        self.period_contrib
            .store(position.period_contrib, Ordering::Relaxed);
        self.rest_ns.store(position.rest_ns, Ordering::Relaxed);
    }

    /// The CPU does this from cycle `now` on. `excluded` is how much of its time
    /// so far was no task's: interrupts and what the host took.
    #[inline]
    pub(crate) fn run(&self, now: u64, excluded: u64, doing: Busy) {
        if self.doing.load(Ordering::Relaxed) != doing.pack() {
            self.change(now, excluded, doing);
        }
    }

    /// The tick of the CPU (`update_rq_clock`), which may have measured the
    /// frequency since the last one (`arch_scale_freq_tick`).
    pub(crate) fn tick(&self, now: u64, excluded: u64, scale: Option<u32>) {
        if let Some(scale) = scale {
            self.scale.store(scale.min(CAPACITY), Ordering::Relaxed);
        }
        let doing = Busy::unpack(self.doing.load(Ordering::Relaxed));
        self.change(now, excluded, doing);
    }

    /// `update_rq_clock_pelt`, and `update_idle_rq_clock_pelt` when the CPU
    /// becomes idle.
    fn change(&self, now: u64, excluded: u64, next: Busy) {
        let was = Busy::unpack(self.doing.load(Ordering::Relaxed));
        let at = self.at.load(Ordering::Relaxed);
        if at != 0 {
            let not_counted = excluded.saturating_sub(self.excluded.load(Ordering::Relaxed));
            let span = now.saturating_sub(at).saturating_sub(not_counted);
            let unequal = crate::topology::current().asym_capacity();
            if unequal {
                self.count_irq(span, not_counted);
            }
            let mut load = self.load_as(unequal);
            let mut behind = self.behind.load(Ordering::Relaxed);
            let lag = match was {
                Busy::Idle => 0,
                _ => lag(span, self.scale.load(Ordering::Relaxed)),
            };
            load.advance(narf_time::cycles_to_ns(span - lag), was);
            behind += lag;
            if was != Busy::Idle && next == Busy::Idle && behind != 0 {
                // "Reflecting stolen time makes sense only if the idle phase
                // would be present at max capacity."
                if load.is_full() {
                    self.lost.store(behind, Ordering::Relaxed);
                } else {
                    let lost = self.lost.load(Ordering::Relaxed);
                    let made_up = behind.saturating_sub(lost);
                    load.advance(narf_time::cycles_to_ns(made_up), Busy::Idle);
                    behind = lost;
                }
            }
            if self.gone_load.load(Ordering::Relaxed) | self.gone_util.load(Ordering::Relaxed) != 0
            {
                load.remove(
                    self.gone_util.swap(0, Ordering::Relaxed),
                    self.gone_runnable.swap(0, Ordering::Relaxed),
                    self.gone_load.swap(0, Ordering::Relaxed),
                );
            }
            self.behind.store(behind, Ordering::Relaxed);
            self.store(&load);
        }
        self.at.store(now, Ordering::Relaxed);
        self.excluded.store(excluded, Ordering::Relaxed);
        self.doing.store(next.pack(), Ordering::Relaxed);
    }

    /// `cpu_load` and `cpu_util` of a CPU, which may be another one, at cycle
    /// `now`. What an idle CPU did decays meanwhile, as the blocked load does
    /// that Linux updates for it (`update_nohz_stats`).
    pub(crate) fn averages(&self, now: u64) -> (u64, u64) {
        let mut load = self.load();
        let at = self.at.load(Ordering::Relaxed);
        if at != 0 && self.doing.load(Ordering::Relaxed) == Busy::Idle.pack() {
            load.advance(narf_time::cycles_to_ns(now.saturating_sub(at)), Busy::Idle);
        }
        (load.load(), load.util().min(u64::from(CAPACITY)))
    }

    /// `update_irq_load_avg`: of the time since the last change, `irq` cycles
    /// were no task's. When in it is not known. Linux is "pessimistic" and
    /// takes them for the last thing that happened.
    fn count_irq(&self, others: u64, irq: u64) {
        let mut share = Share::unpack(self.irq.load(Ordering::Relaxed));
        let slower = lag(irq, self.scale.load(Ordering::Relaxed));
        share.advance(narf_time::cycles_to_ns(others + slower), false);
        share.advance(narf_time::cycles_to_ns(irq - slower), true);
        self.irq.store(share.pack(), Ordering::Relaxed);
    }

    /// What a CPU, which may be another one, spends on other things than fair
    /// tasks: `cpu_util_rt` with `cpu_util_dl`, and `cpu_util_irq`, up to 1024.
    /// Both decay meanwhile on a CPU that is idle.
    pub(crate) fn pressure(&self, now: u64) -> (u64, u64) {
        let (load, irq) = self.as_of(now);
        (load.other().min(u64::from(CAPACITY)), irq)
    }

    /// The averages of a CPU, which may be another one, at cycle `now`, and
    /// `cpu_util_irq`.
    fn as_of(&self, now: u64) -> (QueueLoad, u64) {
        let mut load = self.load();
        let mut irq = Share::unpack(self.irq.load(Ordering::Relaxed));
        let at = self.at.load(Ordering::Relaxed);
        if at != 0 && self.doing.load(Ordering::Relaxed) == Busy::Idle.pack() {
            let idle = narf_time::cycles_to_ns(now.saturating_sub(at));
            load.advance(idle, Busy::Idle);
            irq.advance(idle, false);
        }
        (load, u64::from(irq.get()).min(u64::from(CAPACITY)))
    }

    /// All that energy aware placement asks of a CPU, as [`Self::pressure`].
    pub(crate) fn usage(&self, now: u64) -> Usage {
        let (load, irq) = self.as_of(now);
        Usage {
            util: load.util(),
            runnable: load.runnable(),
            estimate: u64::from(self.estimate.load(Ordering::Relaxed)),
            other: load.other(),
            irq,
            deadline: u64::from(self.deadline.load(Ordering::Relaxed)) >> (20 - CAPACITY_SHIFT),
            realtime: self.realtime.load(Ordering::Relaxed) != 0,
        }
    }

    fn demand(&self, demand: Demand) -> (&AtomicU32, u32) {
        match demand {
            Demand::Fair(estimate) => (&self.estimate, estimate),
            Demand::Deadline(bandwidth) => (&self.deadline, bandwidth),
            Demand::Realtime => (&self.realtime, 1),
        }
    }

    /// `util_est_enqueue`, `add_running_bw` and `inc_rt_tasks`. From any CPU.
    fn add_demand(&self, demand: Demand) {
        let (sum, more) = self.demand(demand);
        sum.fetch_add(more, Ordering::Relaxed);
    }

    /// The other way round. Whoever takes a demand back has added it before.
    fn drop_demand(&self, demand: Demand) {
        let (sum, less) = self.demand(demand);
        sum.fetch_sub(less, Ordering::Relaxed);
    }

    /// `clock_task - rq_clock_pelt` at cycle `now`.
    #[inline]
    fn behind_at(&self, now: u64) -> u64 {
        let behind = self.behind.load(Ordering::Relaxed);
        let scale = self.scale.load(Ordering::Relaxed);
        if scale >= CAPACITY || self.doing.load(Ordering::Relaxed) == Busy::Idle.pack() {
            return behind;
        }
        behind + lag(now.saturating_sub(self.at.load(Ordering::Relaxed)), scale)
    }

    /// A task of this weight comes from another queue, or is new. This CPU's
    /// own.
    fn attach(&self, task: &Load, weight: u32) {
        let mut load = self.load();
        load.add(
            u64::from(task.util()),
            u64::from(task.runnable()),
            task.load(u64::from(weight)),
        );
        self.store(&load);
    }

    /// `remove_entity_load_avg`. From any CPU.
    fn detach(&self, task: &Load, weight: u32) {
        self.gone_util
            .fetch_add(u64::from(task.util()), Ordering::Relaxed);
        if crate::topology::current().asym_capacity() {
            self.gone_runnable
                .fetch_add(u64::from(task.runnable()), Ordering::Relaxed);
        }
        self.gone_load
            .fetch_add(task.load(u64::from(weight)), Ordering::Relaxed);
    }

    /// A task of this weight has waited here for `ns` until now. This CPU's own.
    fn add_wait(&self, ns: u64, weight: u32) {
        let mut waited = Position::default();
        let Some((_, contrib)) = waited.advance(ns) else {
            return;
        };
        let sum = self.load_sum.load(Ordering::Relaxed);
        self.load_sum.store(
            sum + u64::from(contrib) * u64::from(weight),
            Ordering::Relaxed,
        );
        if crate::topology::current().asym_capacity() {
            let sum = self.runnable_sum.load(Ordering::Relaxed);
            self.runnable_sum.store(
                sum + (u64::from(contrib) << CAPACITY_SHIFT),
                Ordering::Relaxed,
            );
        }
    }
}

static FREQUENCY_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Have the tick of every CPU call `measure` for the frequency at which it ran
/// since the last one, in 1/1024 of the highest (`arch_scale_freq_capacity`).
/// `None` if it cannot tell this time. It runs in hard interrupt context.
pub fn set_frequency_hook(measure: fn(usize) -> Option<u32>) {
    FREQUENCY_HOOK.store(measure as usize, Ordering::Release);
}

/// `arch_scale_freq_capacity`: the frequency of `cpu`, always the highest where
/// nothing measures it. `None` if the hook could not tell this time: the last one
/// then stays, as Linux's `arch_freq_scale` does.
pub(crate) fn measured_frequency(cpu: usize) -> Option<u32> {
    let hook = FREQUENCY_HOOK.load(Ordering::Acquire);
    if hook == 0 {
        return Some(CAPACITY);
    }
    // SAFETY: the only value but 0 is a function of this type, from
    // `set_frequency_hook`.
    let measure = unsafe { core::mem::transmute::<usize, fn(usize) -> Option<u32>>(hook) };
    measure(cpu)
}

/// How the task left the CPU that it last had.
const NOT_LEFT: u8 = 0;
const RUNNABLE: u8 = 1;
const ASLEEP: u8 = 2;
/// It has not had one yet.
const NEW: u8 = 3;

/// In no queue's averages.
const DETACHED: u64 = u64::MAX;

/// The load of a task and what it has done since it was last added up.
#[derive(Debug)]
pub(crate) struct Tracker {
    /// Odd while the CPU that the task comes to writes.
    seq: AtomicU32,
    load_sum: AtomicU32,
    runnable_sum: AtomicU32,
    util_sum: AtomicU32,
    period_contrib: AtomicU32,
    rest_ns: AtomicU32,
    estimate: AtomicU32,
    left: AtomicU8,
    updated_ns: AtomicU64,
    /// The CPU time of the task that is in the sums.
    counted_ns: AtomicU64,
    /// When it left, and how long it then waited, in TSC cycles.
    left_at: AtomicU64,
    waited: AtomicU64,
    /// Whose averages it is in, the CPU and the weight, or [`DETACHED`].
    attached: AtomicU64,
    /// When the task came to that CPU, in TSC cycles, how far the CPU's clock
    /// was behind then, and how far when the task left.
    came_at: AtomicU64,
    behind: AtomicU64,
    left_behind: AtomicU64,
    /// Where the task is counted among the runnable ones, and with what
    /// ([`pack_demand`]). 0 for nowhere.
    demand: AtomicU64,
}

/// The CPU, one higher, then two bits for the kind and thirty for the amount.
fn pack_demand(cpu: usize, demand: Demand) -> u64 {
    let (kind, amount) = match demand {
        Demand::Fair(estimate) => (0, estimate),
        Demand::Deadline(bandwidth) => (1, bandwidth),
        Demand::Realtime => (2, 0),
    };
    ((cpu as u64 + 1) << 32) | (kind << 30) | u64::from(amount & ((1 << 30) - 1))
}

fn unpack_demand(word: u64) -> Option<(usize, Demand)> {
    let cpu = (word >> 32).checked_sub(1)?;
    let amount = word as u32 & ((1 << 30) - 1);
    let demand = match (word >> 30) & 3 {
        0 => Demand::Fair(amount),
        1 => Demand::Deadline(amount),
        _ => Demand::Realtime,
    };
    Some((cpu as usize, demand))
}

/// What a task that is being woken adds to a CPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WakeLoad {
    /// `task_util(p)`, `p->se.avg.runnable_avg` and `_task_util_est(p)`.
    pub util: u64,
    pub runnable: u64,
    pub estimate: u64,
    /// The CPU whose averages it is in, and the one that counts its estimate.
    pub averaged_on: Option<usize>,
    pub counted_on: Option<usize>,
}

fn pack_home(cpu: usize, weight: u32) -> u64 {
    ((cpu as u64) << 32) | u64::from(weight)
}

/// The CPU and the weight.
fn unpack_home(home: u64) -> Option<(usize, u32)> {
    (home != DETACHED).then_some(((home >> 32) as usize, home as u32))
}

impl Tracker {
    pub(crate) const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            load_sum: AtomicU32::new(0),
            runnable_sum: AtomicU32::new(0),
            util_sum: AtomicU32::new(0),
            period_contrib: AtomicU32::new(0),
            rest_ns: AtomicU32::new(0),
            estimate: AtomicU32::new(0),
            left: AtomicU8::new(NOT_LEFT),
            updated_ns: AtomicU64::new(0),
            counted_ns: AtomicU64::new(0),
            left_at: AtomicU64::new(0),
            waited: AtomicU64::new(0),
            attached: AtomicU64::new(DETACHED),
            came_at: AtomicU64::new(0),
            behind: AtomicU64::new(0),
            left_behind: AtomicU64::new(0),
            demand: AtomicU64::new(0),
        }
    }

    fn load(&self) -> Load {
        Load {
            load_sum: self.load_sum.load(Ordering::Relaxed),
            runnable_sum: self.runnable_sum.load(Ordering::Relaxed),
            util_sum: self.util_sum.load(Ordering::Relaxed),
            position: Position {
                period_contrib: self.period_contrib.load(Ordering::Relaxed),
                rest_ns: self.rest_ns.load(Ordering::Relaxed),
            },
            estimate: self.estimate.load(Ordering::Relaxed),
            updated_ns: self.updated_ns.load(Ordering::Relaxed),
        }
    }

    /// The task is at a CPU from cycle `now` on, whose clock is `behind`.
    fn store(&self, load: &Load, counted_ns: u64, now: u64, behind: u64) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        for (cell, value) in [
            (&self.load_sum, load.load_sum),
            (&self.runnable_sum, load.runnable_sum),
            (&self.util_sum, load.util_sum),
            (&self.period_contrib, load.position.period_contrib),
            (&self.rest_ns, load.position.rest_ns),
            (&self.estimate, load.estimate),
        ] {
            cell.store(value, Ordering::Relaxed);
        }
        self.updated_ns.store(load.updated_ns, Ordering::Relaxed);
        self.counted_ns.store(counted_ns, Ordering::Relaxed);
        self.came_at.store(now, Ordering::Relaxed);
        self.behind.store(behind, Ordering::Relaxed);
        self.left.store(NOT_LEFT, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// The task is new, of somebody who runs in `queue`, and will be woken next.
    /// Nobody else has it yet. What it starts with is found out again when it
    /// comes to a CPU, perhaps another one.
    pub(crate) fn start(&self, queue: &Queue) {
        let now = narf_time::now_cycles();
        let mut load = Load::of_new_task(&queue.load(), nice_weight(0), CAPACITY);
        load.updated_ns = narf_time::cycles_to_ns(now);
        self.store(&load, 0, now, 0);
        self.left_at.store(now, Ordering::Relaxed);
        self.left.store(NEW, Ordering::Release);
    }

    /// The task leaves its CPU, whose queue this is, at cycle `now`.
    #[inline]
    pub(crate) fn depart(&self, runnable: bool, now: u64, queue: &Queue) {
        self.left_behind
            .store(queue.behind_at(now), Ordering::Relaxed);
        self.left_at.store(now, Ordering::Relaxed);
        let left = if runnable { RUNNABLE } else { ASLEEP };
        self.left.store(left, Ordering::Release);
        if !runnable {
            self.uncount(&QUEUES);
        }
    }

    /// It is about to come to a CPU, for which it has waited `cycles`.
    #[inline]
    pub(crate) fn note_wait(&self, cycles: u64) {
        self.waited.store(cycles, Ordering::Relaxed);
    }

    /// Whether the task could have gone on when it left its CPU, if it has not
    /// come to one since.
    #[inline]
    pub(crate) fn left_runnable(&self) -> bool {
        self.left.load(Ordering::Relaxed) == RUNNABLE
    }

    /// The task, with `ran_ns` of CPU time so far, comes to `cpu` at cycle
    /// `now`. `weight` is that of a task that Linux tracks. The averages of the
    /// others stay as they are.
    #[inline]
    pub(crate) fn arrive(
        &self,
        now: u64,
        ran_ns: u64,
        weight: Option<u32>,
        queues: &[Queue],
        cpu: usize,
    ) {
        let left = self.left.load(Ordering::Relaxed);
        if left == NOT_LEFT {
            // Back from an interrupt, or from another task's poll on top of
            // it. The run goes on.
            return;
        }
        let queue = &queues[cpu];
        let behind = queue.behind_at(now);
        let attached = self.attached.load(Ordering::Relaxed);
        let was_in = unpack_home(attached);
        let home = weight.map_or(DETACHED, |weight| pack_home(cpu, weight));
        let mut load = self.load();
        let mut before_wait = load;
        if let Some(weight) = weight {
            let away = now.saturating_sub(self.left_at.load(Ordering::Relaxed));
            let waited = match left {
                ASLEEP => self.waited.load(Ordering::Relaxed).min(away),
                _ => away,
            };
            let wait_lag = lag(waited, queue.scale.load(Ordering::Relaxed));
            let mut slept = away - waited;
            if left == NEW {
                let capacity = crate::topology::current().cpu_capacity(cpu);
                load = Load::of_new_task(&queue.load(), weight, capacity);
            } else {
                let left_at = self.left_at.load(Ordering::Relaxed);
                let left_behind = self.left_behind.load(Ordering::Relaxed);
                self.add_run(&mut load, ran_ns, left_at, left_behind, left);
                // While it slept the clock of its CPU may have made up for what
                // it was behind by, or fallen back further.
                if let Some((last, _)) = was_in {
                    let in_wait = if last == cpu { wait_lag } else { 0 };
                    slept =
                        (slept + left_behind + in_wait).saturating_sub(queues[last].behind_at(now));
                }
            }
            load.advance(narf_time::cycles_to_ns(slept), Doing::Sleep);
            before_wait = load;
            let waited_ns = narf_time::cycles_to_ns(waited - wait_lag);
            load.advance(waited_ns, Doing::Wait);
            load.updated_ns = narf_time::cycles_to_ns(now);
            if attached == home {
                queue.add_wait(waited_ns, weight);
            }
        }
        if attached != home {
            // `migrate_task_rq_fair`, `reweight_entity`, `switched_from_fair`
            // and `switched_to_fair`.
            if let Some((last, weight)) = was_in {
                queues[last].detach(&before_wait, weight);
            }
            if let Some(weight) = weight {
                queue.attach(&load, weight);
            }
            self.attached.store(home, Ordering::Relaxed);
        }
        self.store(&load, ran_ns, now, behind);
    }

    /// Add the run that ended at cycle `end`, or is still on then if `left` says
    /// so. The CPU's clock is `behind` by then.
    fn add_run(&self, load: &mut Load, ran_ns: u64, end: u64, behind: u64, left: u8) {
        let run = ran_ns.saturating_sub(self.counted_ns.load(Ordering::Relaxed));
        // Not all of the time need have been the task's: another one's poll may
        // have been on top of it. It has its share of what the clock lost.
        let lost = behind.saturating_sub(self.behind.load(Ordering::Relaxed));
        let lag = match lost {
            0 => 0,
            _ => {
                let time = end.saturating_sub(self.came_at.load(Ordering::Relaxed));
                let lost = u128::from(lost.min(time));
                (u128::from(run) * lost / u128::from(time.max(1))) as u64
            }
        };
        load.advance(run - lag, Doing::Run);
        if left == ASLEEP {
            load.estimate_util();
        }
    }

    /// The load as of now for a running task, and else as of when it left its
    /// CPU. `ran_ns` is its CPU time so far.
    pub(crate) fn read(&self, ran_ns: u64, fair: bool, queues: &[Queue]) -> Load {
        for _ in 0..READ_RETRIES {
            let seq = self.seq.load(Ordering::Acquire);
            if seq & 1 == 0 {
                let mut load = self.load();
                let left = self.left.load(Ordering::Acquire);
                if fair {
                    let home = unpack_home(self.attached.load(Ordering::Relaxed));
                    let (at, behind) = match left {
                        NOT_LEFT => {
                            let now = narf_time::now_cycles();
                            let behind = home.map_or(0, |(cpu, _)| queues[cpu].behind_at(now));
                            (now, behind)
                        }
                        _ => (
                            self.left_at.load(Ordering::Relaxed),
                            self.left_behind.load(Ordering::Relaxed),
                        ),
                    };
                    self.add_run(&mut load, ran_ns, at, behind, left);
                    load.updated_ns = narf_time::cycles_to_ns(at);
                }
                // What is less than one unit is yet to be added.
                let rest = u64::from(load.position.rest_ns);
                load.updated_ns = load.updated_ns.saturating_sub(rest);
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == seq {
                    return load;
                }
            }
            core::hint::spin_loop();
        }
        self.load()
    }

    /// `task_util_est`: what the task needs of a CPU, by what it does now or, if
    /// it is asleep, did (`sync_entity_load_avg`), and by what it used of late
    /// before it went to sleep. `ran_ns` is its CPU time so far.
    pub(crate) fn util_est(&self, ran_ns: u64, fair: bool, queues: &[Queue]) -> u32 {
        let load = self.synced(ran_ns, fair, queues);
        load.util().max(load.util_estimate())
    }

    /// The load as of now (`sync_entity_load_avg` for a task that is asleep).
    fn synced(&self, ran_ns: u64, fair: bool, queues: &[Queue]) -> Load {
        let mut load = self.read(ran_ns, fair, queues);
        if fair && self.left.load(Ordering::Acquire) != NOT_LEFT {
            let left_at = self.left_at.load(Ordering::Relaxed);
            let away = narf_time::now_cycles().saturating_sub(left_at);
            load.advance(narf_time::cycles_to_ns(away), Doing::Sleep);
        }
        load
    }

    /// What a fair task that is being woken adds to a CPU. `ran_ns` is its CPU
    /// time so far.
    pub(crate) fn wake_load(&self, ran_ns: u64, queues: &[Queue]) -> WakeLoad {
        let load = self.synced(ran_ns, true, queues);
        let home = unpack_home(self.attached.load(Ordering::Relaxed));
        let counted = unpack_demand(self.demand.load(Ordering::Relaxed));
        WakeLoad {
            util: u64::from(load.util()),
            runnable: u64::from(load.runnable()),
            estimate: u64::from(load.util_estimate()),
            averaged_on: home.map(|(cpu, _)| cpu),
            counted_on: counted.map(|(cpu, _)| cpu),
        }
    }

    /// The CPU that counts the task among its runnable ones.
    pub(crate) fn counted_on(&self) -> Option<usize> {
        unpack_demand(self.demand.load(Ordering::Relaxed)).map(|(cpu, _)| cpu)
    }

    /// The task is runnable on `cpu`, and on no other one any more.
    pub(crate) fn count_on(&self, cpu: usize, demand: Demand, queues: &[Queue]) {
        queues[cpu].add_demand(demand);
        self.recount(pack_demand(cpu, demand), queues);
    }

    /// The task sleeps, or is gone. One load for a task that is not counted.
    #[inline]
    pub(crate) fn uncount(&self, queues: &[Queue]) {
        if self.demand.load(Ordering::Relaxed) != 0 {
            self.recount(0, queues);
        }
    }

    /// Whoever takes a count out of the word takes it from its queue as well, so
    /// the sums come out even whoever is first.
    #[inline(never)]
    fn recount(&self, new: u64, queues: &[Queue]) {
        if let Some((cpu, demand)) = unpack_demand(self.demand.swap(new, Ordering::AcqRel)) {
            queues[cpu].drop_demand(demand);
        }
    }

    /// The task, with `ran_ns` of CPU time, is gone (`task_dead_fair`).
    pub(crate) fn leave(&self, ran_ns: u64, queues: &[Queue]) {
        self.uncount(queues);
        let attached = self.attached.swap(DETACHED, Ordering::Relaxed);
        if let Some((cpu, weight)) = unpack_home(attached) {
            let mut load = self.read(ran_ns, true, queues);
            let since =
                narf_time::now_cycles().saturating_sub(self.left_at.load(Ordering::Relaxed));
            load.advance(narf_time::cycles_to_ns(since), Doing::Sleep);
            queues[cpu].detach(&load, weight);
        }
    }
}

/// As for the sequence counts of `cputime`.
const READ_RETRIES: usize = 1024;
