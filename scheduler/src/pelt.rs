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
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11. decay_load, accumulate_sum, the table of
// decay factors, post_init_entity_util_avg and util_est_update are adapted
// from those files. The averages that the reader derives from the sums, and
// the sums that are brought up to date when the task comes to a CPU instead of
// by the tick, are NARF's own.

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
//! not count. It is not scaled by the frequency of the CPU, as on a Linux
//! machine that cannot tell it (`arch_scale_freq_invariant()`).

use core::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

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

/// `decay_load`: `value * y^periods`.
#[inline]
fn decay(value: u32, periods: u64) -> u32 {
    if periods > PERIOD * 63 {
        return 0;
    }
    let halved = u64::from(value) >> (periods / PERIOD);
    ((halved * u64::from(DECAY[(periods % PERIOD) as usize])) >> 32) as u32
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
    /// Units of 1024 ns into the current period.
    period_contrib: u32,
    /// What is left of the time so far, less than one unit.
    rest_ns: u32,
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
    /// `init_entity_runnable_average`, `post_init_entity_util_avg` and
    /// `attach_entity_load_avg`: a new task counts as a heavy one, and as using
    /// as much as its parent, but at most half of what that leaves of a CPU.
    ///
    /// Linux takes the averages of the run queue, which are the parent's if
    /// the parent is alone on it.
    fn of_new_task(parent: Option<&Self>) -> Self {
        let mut load = Self::default();
        let divider = load.divider();
        let parent_util = parent.map_or(0, |parent| parent.util());
        let spare = CAPACITY.saturating_sub(parent_util) / 2;
        let util = match parent {
            Some(parent) if parent_util != 0 => {
                let util = u64::from(parent_util) * u64::from(parent.divider())
                    / u64::from(parent.load_sum.max(1));
                util.min(u64::from(spare)) as u32
            }
            _ => spare,
        };
        load.load_sum = divider;
        load.runnable_sum = util * divider;
        load.util_sum = util * divider;
        load
    }

    /// `get_pelt_divider`: what the sums are of at most by now, so that the
    /// current period counts only as far as it has come.
    pub fn divider(&self) -> u32 {
        MAX - 1024 + self.period_contrib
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
        let ns = ns.saturating_add(u64::from(self.rest_ns));
        self.rest_ns = (ns % 1024) as u32;
        let units = ns / 1024;
        if units == 0 {
            return;
        }
        // `accumulate_sum`.
        let total = units + u64::from(self.period_contrib);
        let periods = total / 1024;
        let into = (total % 1024) as u32;
        let mut contrib = units as u32;
        if periods != 0 {
            for sum in [
                &mut self.load_sum,
                &mut self.runnable_sum,
                &mut self.util_sum,
            ] {
                *sum = decay(*sum, periods);
            }
            // `__accumulate_pelt_segments`: the rest of the period it was in,
            // the whole ones, and the one it is in now.
            contrib = decay(1024 - self.period_contrib, periods)
                + (MAX - decay(MAX, periods) - 1024)
                + into;
        }
        self.period_contrib = into;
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

/// How the task left the CPU that it last had.
const NOT_LEFT: u8 = 0;
const RUNNABLE: u8 = 1;
const ASLEEP: u8 = 2;
/// It has not had one yet.
const NEW: u8 = 3;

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
        }
    }

    fn load(&self) -> Load {
        Load {
            load_sum: self.load_sum.load(Ordering::Relaxed),
            runnable_sum: self.runnable_sum.load(Ordering::Relaxed),
            util_sum: self.util_sum.load(Ordering::Relaxed),
            period_contrib: self.period_contrib.load(Ordering::Relaxed),
            rest_ns: self.rest_ns.load(Ordering::Relaxed),
            estimate: self.estimate.load(Ordering::Relaxed),
            updated_ns: self.updated_ns.load(Ordering::Relaxed),
        }
    }

    fn store(&self, load: &Load, counted_ns: u64) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        for (cell, value) in [
            (&self.load_sum, load.load_sum),
            (&self.runnable_sum, load.runnable_sum),
            (&self.util_sum, load.util_sum),
            (&self.period_contrib, load.period_contrib),
            (&self.rest_ns, load.rest_ns),
            (&self.estimate, load.estimate),
        ] {
            cell.store(value, Ordering::Relaxed);
        }
        self.updated_ns.store(load.updated_ns, Ordering::Relaxed);
        self.counted_ns.store(counted_ns, Ordering::Relaxed);
        self.left.store(NOT_LEFT, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// The task is new, and will be woken next. Nobody else has it yet.
    pub(crate) fn start(&self, parent: Option<&Load>) {
        let now = narf_time::now_cycles();
        let mut load = Load::of_new_task(parent);
        load.updated_ns = narf_time::cycles_to_ns(now);
        self.store(&load, 0);
        self.left_at.store(now, Ordering::Relaxed);
        self.left.store(NEW, Ordering::Release);
    }

    /// The task leaves its CPU at cycle `now`.
    #[inline]
    pub(crate) fn depart(&self, runnable: bool, now: u64) {
        self.left_at.store(now, Ordering::Relaxed);
        let left = if runnable { RUNNABLE } else { ASLEEP };
        self.left.store(left, Ordering::Release);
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

    /// The task, with `ran_ns` of CPU time so far, comes to a CPU at cycle
    /// `now`. `fair` is whether it is one that Linux tracks: the averages of
    /// the others stay as they are.
    #[inline]
    pub(crate) fn arrive(&self, now: u64, ran_ns: u64, fair: bool) {
        let left = self.left.load(Ordering::Relaxed);
        if left == NOT_LEFT {
            // Back from an interrupt, or from another task's poll on top of
            // it. The run goes on.
            return;
        }
        let mut load = self.load();
        if fair {
            self.add_run(&mut load, ran_ns, left);
            let away = now.saturating_sub(self.left_at.load(Ordering::Relaxed));
            let waited = match left {
                ASLEEP => self.waited.load(Ordering::Relaxed).min(away),
                _ => away,
            };
            let (slept, waited) = (
                narf_time::cycles_to_ns(away - waited),
                narf_time::cycles_to_ns(waited),
            );
            load.advance(slept, Doing::Sleep);
            load.advance(waited, Doing::Wait);
            load.updated_ns = narf_time::cycles_to_ns(now);
        }
        self.store(&load, ran_ns);
    }

    /// Add the run that ended, or is still on if `left` says so.
    fn add_run(&self, load: &mut Load, ran_ns: u64, left: u8) {
        let run = ran_ns.saturating_sub(self.counted_ns.load(Ordering::Relaxed));
        load.advance(run, Doing::Run);
        if left == ASLEEP {
            load.estimate_util();
        }
    }

    /// The load as of now for a running task, and else as of when it left its
    /// CPU. `ran_ns` is its CPU time so far.
    pub(crate) fn read(&self, ran_ns: u64, fair: bool) -> Load {
        for _ in 0..READ_RETRIES {
            let seq = self.seq.load(Ordering::Acquire);
            if seq & 1 == 0 {
                let mut load = self.load();
                let left = self.left.load(Ordering::Acquire);
                if fair {
                    self.add_run(&mut load, ran_ns, left);
                    load.updated_ns = narf_time::cycles_to_ns(match left {
                        NOT_LEFT => narf_time::now_cycles(),
                        _ => self.left_at.load(Ordering::Relaxed),
                    });
                }
                // What is less than one unit is yet to be added.
                load.updated_ns = load.updated_ns.saturating_sub(u64::from(load.rest_ns));
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == seq {
                    return load;
                }
            }
            core::hint::spin_loop();
        }
        self.load()
    }
}

/// As for the sequence counts of `cputime`.
const READ_RETRIES: usize = 1024;

const MS: u64 = 1_000_000;

/// Linux's own `___update_load_sum`, compiled on a host, gave these sums for
/// the same states and times, and for 200,000 random ones.
fn smoke_pelt_sums_match_linux() -> TestResult {
    let sums = |load: &Load| {
        (
            load.load_sum,
            load.runnable_sum,
            load.util_sum,
            load.period_contrib,
            load.rest_ns,
        )
    };
    let mut load = Load::of_new_task(None);
    if (load.load(1024), load.util(), load.runnable()) != (1024, 512, 512) {
        return TestResult::Fail("a new task has its full load, and half of an idle CPU");
    }
    load.advance(100 * MS, Doing::Run);
    load.estimate_util();
    if sums(&load) != (47093, 45_168_447, 45_168_447, 376, 256) || load.util_estimate() != 959 {
        return TestResult::Fail("the sums after a run are not Linux's");
    }
    // 32 periods.
    load.advance(32 * 1024 * 1024, Doing::Sleep);
    if sums(&load) != (23545, 22_584_222, 22_584_222, 376, 256) || load.util() != 479 {
        return TestResult::Fail("32 periods of sleep do not halve the sums");
    }
    load.advance(10 * MS, Doing::Wait);
    if sums(&load) != (28265, 27_688_437, 18_584_053, 925, 896) {
        return TestResult::Fail("a task that waits for a CPU is runnable, and uses none");
    }
    load.advance(5 * MS, Doing::Run);
    load.estimate_util();
    if sums(&load) != (30016, 29_611_016, 21_441_156, 688, 704) {
        return TestResult::Fail("the sums after a wait and a run are not Linux's");
    }
    if load.util_estimate() != 959 {
        return TestResult::Fail("a task that had to wait for its CPU has its estimate lowered");
    }
    if Load::of_new_task(Some(&load)).util() != 286 {
        return TestResult::Fail("a new task uses at most half of what its parent leaves");
    }
    load.advance(1 << 40, Doing::Sleep);
    if (load.load_sum, load.runnable_sum, load.util_sum) != (0, 0, 0) {
        return TestResult::Fail("something is left after a long sleep");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_sums_match_linux);

/// The tracker adds the run, the sleep and the wait when the task comes back,
/// and shows a reader the same before that.
fn smoke_pelt_tracks_a_task() -> TestResult {
    let at = narf_time::ns_to_cycles;
    let near = |value: u32, expected: u32| value.abs_diff(expected) <= 1;
    let task = Tracker::new();
    task.start(None);
    // It waits for 1 ms, and then runs for 100 ms, which an interrupt divides.
    let start = task.left_at.load(Ordering::Relaxed);
    if task.left_runnable() {
        return TestResult::Fail("a new task has not left a CPU");
    }
    task.arrive(start + at(MS), 0, true);
    let mut expected = Load::of_new_task(None);
    expected.advance(MS, Doing::Wait);
    expected.advance(60 * MS, Doing::Run);
    let running = task.read(60 * MS, true);
    if !near(running.util(), expected.util()) || !near(running.runnable(), expected.runnable()) {
        return TestResult::Fail("a reader misses the run that is still on");
    }
    task.arrive(start + at(80 * MS), 60 * MS, true);
    expected.advance(40 * MS, Doing::Run);
    expected.estimate_util();
    let left = start + at(105 * MS);
    task.depart(false, left);
    let asleep = task.read(100 * MS, true);
    if !near(asleep.util(), expected.util())
        || !near(asleep.util_estimate(), expected.util_estimate())
        || asleep.updated_ns.abs_diff(narf_time::cycles_to_ns(left)) > 1024
    {
        return TestResult::Fail("a sleeping task does not have the load it went to sleep with");
    }
    // It sleeps for 40 ms, of which the last 10 are a wait for a CPU.
    task.note_wait(at(10 * MS));
    task.arrive(left + at(40 * MS), 100 * MS, true);
    expected.advance(30 * MS, Doing::Sleep);
    expected.advance(10 * MS, Doing::Wait);
    let back = task.read(100 * MS, true);
    if !near(back.util(), expected.util()) || !near(back.runnable(), expected.runnable()) {
        return TestResult::Fail("the sleep and the wait are not told apart");
    }
    // A real-time task keeps what it had.
    task.depart(true, left + at(50 * MS));
    if !task.left_runnable() {
        return TestResult::Fail("the task left its CPU runnable");
    }
    task.arrive(left + at(900 * MS), 110 * MS, false);
    let frozen = task.read(500 * MS, false);
    if (frozen.load_sum, frozen.util_sum) != (back.load_sum, back.util_sum) {
        return TestResult::Fail("the load of a real-time task moved");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_tracks_a_task);
