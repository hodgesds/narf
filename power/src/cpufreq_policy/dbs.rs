// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001 Russell King
//           (C) 2003 Venkatesh Pallipadi <venkatesh.pallipadi@intel.com>.
//           (C) 2003 Jun Nakajima <jun.nakajima@intel.com>
//           (C) 2009 Alexander Clouter <alex@digriz.org.uk>
//           (c) 2012 Viresh Kumar <viresh.kumar@linaro.org>
// Linux sources for portions of this file:
// - drivers/cpufreq/cpufreq_governor.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq_governor.c
// - drivers/cpufreq/cpufreq_ondemand.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq_ondemand.c
// - drivers/cpufreq/cpufreq_conservative.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq_conservative.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The two governors are one type.

//! `ondemand` and `conservative`: the governors that measure for how long a CPU
//! was busy ("demand based switching").
//!
//! Every `sampling_rate` µs the policy's task takes the load of the busiest CPU of
//! the policy. Above `up_threshold` per cent `ondemand` goes to the highest
//! frequency, below it to one in proportion to the load. `conservative` goes up
//! and down by `freq_step` per cent of the highest frequency.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_filesystem::FsError;
use narf_lib::cpumask::CpuMask;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::TcbVec;

use super::follow::{self, Follow};
use super::table::Relation;
use super::{sysfs, CpuFreqError, CpuPolicy, Governor};
use crate::cpufreq_common::{kstrtouint, scan_uint};

/// `CPUFREQ_DBS_MIN_SAMPLING_INTERVAL`: two ticks, in µs.
const MIN_SAMPLING_US: u32 = (2 * 1_000_000 / narf_time::timer::HZ) as u32;
/// `MAX_SAMPLING_DOWN_FACTOR` of `ondemand` and of `conservative`.
const ONDEMAND_MAX_DOWN_FACTOR: u32 = 100_000;
const CONSERVATIVE_MAX_DOWN_FACTOR: u32 = 10;
/// `DEF_FREQUENCY_STEP`.
const DEFAULT_STEP: u32 = 5;

/// `struct dbs_data` with the tunables of either governor.
pub(crate) struct Tunables {
    kind: Governor,
    sampling_rate: AtomicU32,
    up_threshold: AtomicU32,
    sampling_down_factor: AtomicU32,
    ignore_nice_load: AtomicU32,
    /// Waiting for I/O is no idle time. `ondemand` only.
    io_is_busy: AtomicU32,
    /// `ondemand` only: how much below the frequency that is needed, in
    /// thousandths.
    powersave_bias: AtomicU32,
    /// `conservative` only.
    down_threshold: AtomicU32,
    freq_step: AtomicU32,
    /// `attr_set.policy_list`.
    users: SharedRegistryLock<TcbVec<Weak<Dbs>>>,
}

impl core::fmt::Debug for Tunables {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tunables")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Tunables {
    /// `od_init` and `cs_init`, and the first sampling rate.
    fn new(kind: Governor, transition_delay_us: u32) -> Self {
        let up = match kind {
            // `MICRO_FREQUENCY_UP_THRESHOLD`: idle time is measured exactly.
            Governor::Ondemand => 95,
            _ => 80,
        };
        Self {
            kind,
            // No shorter than a change takes.
            sampling_rate: AtomicU32::new(transition_delay_us.max(MIN_SAMPLING_US)),
            up_threshold: AtomicU32::new(up),
            sampling_down_factor: AtomicU32::new(1),
            ignore_nice_load: AtomicU32::new(0),
            // `od_should_io_be_busy`: only on x86.
            io_is_busy: AtomicU32::new(0),
            powersave_bias: AtomicU32::new(0),
            down_threshold: AtomicU32::new(20),
            freq_step: AtomicU32::new(DEFAULT_STEP),
            users: SharedRegistryLock::new(TcbVec::new()),
        }
    }

    /// `od_attrs` and `cs_attrs`.
    pub(super) fn files(&self) -> &'static [&'static str] {
        match self.kind {
            Governor::Ondemand => &[
                "sampling_rate",
                "up_threshold",
                "sampling_down_factor",
                "ignore_nice_load",
                "powersave_bias",
                "io_is_busy",
            ],
            _ => &[
                "sampling_rate",
                "sampling_down_factor",
                "up_threshold",
                "down_threshold",
                "ignore_nice_load",
                "freq_step",
            ],
        }
    }

    fn value(&self, file: &str) -> Option<&AtomicU32> {
        Some(match file {
            "sampling_rate" => &self.sampling_rate,
            "up_threshold" => &self.up_threshold,
            "sampling_down_factor" => &self.sampling_down_factor,
            "ignore_nice_load" => &self.ignore_nice_load,
            "powersave_bias" => &self.powersave_bias,
            "io_is_busy" => &self.io_is_busy,
            "down_threshold" => &self.down_threshold,
            "freq_step" => &self.freq_step,
            _ => return None,
        })
    }

    /// `gov_show_one`.
    pub(super) fn show(&self, file: &str) -> u32 {
        self.value(file)
            .map_or(0, |value| value.load(Ordering::Relaxed))
    }

    /// The `store` functions of `ondemand` and `conservative`.
    pub(super) fn store(&self, file: &str, data: &[u8]) -> Result<(), FsError> {
        let ondemand = self.kind == Governor::Ondemand;
        let input = match ondemand || file == "sampling_rate" {
            true => scan_uint(data).ok_or(FsError::InvalidData)?,
            false => kstrtouint(data)?,
        };
        let down = self.down_threshold.load(Ordering::Relaxed);
        let up = self.up_threshold.load(Ordering::Relaxed);
        let (valid, input) = match file {
            "sampling_rate" => (input >= MIN_SAMPLING_US, input),
            "up_threshold" if ondemand => ((1..=100).contains(&input), input),
            "up_threshold" => (input <= 100 && input > down, input),
            // Below 1 it would never go down.
            "down_threshold" => (input >= 1 && input < up, input),
            "sampling_down_factor" => {
                let most = match ondemand {
                    true => ONDEMAND_MAX_DOWN_FACTOR,
                    false => CONSERVATIVE_MAX_DOWN_FACTOR,
                };
                ((1..=most).contains(&input), input)
            }
            "ignore_nice_load" | "io_is_busy" => (true, input.min(1)),
            "powersave_bias" => (true, input.min(1000)),
            "freq_step" => (true, input.min(100)),
            _ => (false, input),
        };
        let value = self.value(file).filter(|_| valid);
        let value = value.ok_or(FsError::InvalidData)?;
        let before = value.swap(input, Ordering::Relaxed);
        for user in self.users() {
            match file {
                "sampling_rate" => user.set_delay(0),
                // In case it was active.
                "sampling_down_factor" if ondemand => user.state.lock().rate_mult = 1,
                "ignore_nice_load" if before != input => user.start_measuring(false),
                "io_is_busy" => user.start_measuring(false),
                "powersave_bias" => user.state.lock().low_khz = 0,
                _ => {}
            }
        }
        Ok(())
    }

    fn users(&self) -> Vec<Arc<Dbs>> {
        self.users.lock().iter().filter_map(Weak::upgrade).collect()
    }
}

/// How long a CPU was idle, and ran tasks with a nice value, in µs, and when.
#[derive(Clone, Copy, Debug, Default)]
struct Reading {
    wall: u64,
    idle: u64,
    nice: u64,
}

impl Reading {
    /// `get_cpu_idle_time`, and `CPUTIME_NICE`.
    fn of(cpu: usize, io_is_busy: bool) -> Self {
        let times = narf_scheduler::cpu_times(cpu);
        let idle = match io_is_busy {
            true => times.idle,
            false => times.idle.saturating_add(times.iowait),
        };
        Self {
            wall: narf_time::monotonic_ns() / 1000,
            idle: idle / 1000,
            nice: times.nice / 1000,
        }
    }
}

/// What one look at a CPU, or at all CPUs of a policy, says (`dbs_update`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Sample {
    /// The load to choose a frequency for, in per cent.
    pub(super) load: u32,
    /// The load in this sampling period alone (`max_sample_load`).
    pub(super) measured: u32,
    /// For how many sampling periods the CPU was idle, if that is long.
    pub(super) idle_periods: Option<u32>,
}

impl Sample {
    /// The highest load of both, and the fewest idle periods.
    fn join(self, other: Self) -> Self {
        Self {
            load: self.load.max(other.load),
            measured: self.measured.max(other.measured),
            idle_periods: match (self.idle_periods, other.idle_periods) {
                (Some(own), Some(others)) => Some(own.min(others)),
                (own, others) => own.or(others),
            },
        }
    }
}

/// `struct cpu_dbs_info`.
#[derive(Clone, Copy, Debug, Default)]
struct CpuLoad {
    cpu: usize,
    last: Reading,
    last_load: u32,
}

impl CpuLoad {
    /// The part of `dbs_update` for one CPU, since the last reading.
    fn update(&mut self, now: Reading, ignore_nice: bool, sampling_us: u64) -> Sample {
        let last = core::mem::replace(&mut self.last, now);
        let elapsed = now.wall.saturating_sub(last.wall);
        let mut idle = now.idle.saturating_sub(last.idle);
        if ignore_nice {
            idle += now.nice.saturating_sub(last.nice);
        }
        let long = idle > 2 * sampling_us;
        let measured = match elapsed {
            // Twice in a row.
            0 => self.last_load,
            _ => (100 * elapsed.saturating_sub(idle) / elapsed) as u32,
        };
        let load = if elapsed != 0 && long && self.last_load != 0 {
            // It was idle for long, and now a task has woken up. How busy that one
            // was nobody can see in this time. It starts with the load from before,
            // once.
            core::mem::replace(&mut self.last_load, 0)
        } else {
            self.last_load = measured;
            measured
        };
        let periods = idle / sampling_us.max(1);
        Sample {
            load,
            measured,
            idle_periods: long.then(|| u32::try_from(periods).unwrap_or(u32::MAX)),
        }
    }
}

/// `struct policy_dbs_info` with what either governor adds to it.
#[derive(Debug)]
struct State {
    /// Of the related CPUs.
    cpus: Vec<CpuLoad>,
    /// At the highest frequency samples may come less often.
    rate_mult: u32,
    /// `ondemand` with `powersave_bias`: for the rest of the sampling period go to
    /// this frequency. 0 without.
    low_khz: u32,
    low_us: u32,
    high_us: u32,
    /// `OD_SUB_SAMPLE`: the next work goes to `low_khz`.
    sub_sample: bool,
    /// `conservative`.
    down_skip: u32,
    requested_khz: u32,
}

/// One of the two governors, for a policy.
pub(crate) struct Dbs {
    policy: Arc<CpuPolicy>,
    tunables: Arc<Tunables>,
    /// When the last sample was taken, and how long after it the next one is due.
    last_sample: AtomicU64,
    delay_ns: AtomicU64,
    work_in_progress: AtomicBool,
    state: IrqSafeSpinLock<State>,
}

impl core::fmt::Debug for Dbs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dbs")
            .field("tunables", &self.tunables)
            .finish_non_exhaustive()
    }
}

impl Dbs {
    /// `cpufreq_dbs_governor_init`.
    pub(super) fn new(policy: &Arc<CpuPolicy>, kind: Governor) -> Arc<Self> {
        let tunables = sysfs::take_dbs_tunables(policy, kind, || {
            Tunables::new(kind, policy.transition_delay_us())
        });
        let of = |cpu| CpuLoad {
            cpu,
            ..CpuLoad::default()
        };
        let this = Arc::new(Self {
            policy: policy.clone(),
            tunables,
            last_sample: AtomicU64::new(0),
            delay_ns: AtomicU64::new(0),
            work_in_progress: AtomicBool::new(false),
            state: IrqSafeSpinLock::new(State {
                cpus: policy.related.iter().map(of).collect(),
                rate_mult: 1,
                low_khz: 0,
                low_us: 0,
                high_us: 0,
                sub_sample: false,
                down_skip: 0,
                requested_khz: 0,
            }),
        });
        this.tunables.users.lock().push(Arc::downgrade(&this));
        this
    }

    /// `cpufreq_dbs_governor_exit`.
    pub(super) fn exit(&self, policy: &CpuPolicy) {
        self.tunables
            .users
            .lock()
            .retain(|user| !core::ptr::eq(user.as_ptr(), self));
        sysfs::put_dbs_tunables(policy, self.kind());
    }

    pub(super) fn kind(&self) -> Governor {
        self.tunables.kind
    }

    fn tunable(&self, value: impl Fn(&Tunables) -> &AtomicU32) -> u32 {
        value(&self.tunables).load(Ordering::Relaxed)
    }

    /// `gov_update_sample_delay`.
    pub(super) fn set_delay(&self, us: u32) {
        self.delay_ns.store(u64::from(us) * 1000, Ordering::Release);
    }

    /// The next load counts from now on (`gov_update_cpu_data`). `anew`: nothing is
    /// known of the time before.
    fn start_measuring(&self, anew: bool) {
        let io_is_busy = self.tunable(|of| &of.io_is_busy) != 0;
        let online = self.policy.online.load(Ordering::Acquire);
        let mut state = self.state.lock();
        for of in state.cpus.iter_mut().filter(|of| online.contains(of.cpu)) {
            of.last = Reading::of(of.cpu, io_is_busy);
            if anew {
                of.last_load = 0;
            }
        }
    }

    /// `cpufreq_dbs_governor_start`, `od_start` and `cs_start`.
    pub(super) fn start(
        self: &Arc<Self>,
        policy: &CpuPolicy,
        online: &CpuMask,
    ) -> Result<(), CpuFreqError> {
        if policy.current_khz() == 0 {
            return Err(CpuFreqError::InvalidPolicy);
        }
        self.start_measuring(true);
        {
            let mut state = self.state.lock();
            state.rate_mult = 1;
            state.sub_sample = false;
            state.low_khz = 0;
            state.down_skip = 0;
            state.requested_khz = policy.current_khz();
        }
        self.set_delay(self.tunable(|of| &of.sampling_rate));
        self.last_sample.store(0, Ordering::Release);
        let follower: Arc<dyn Follow> = self.clone();
        follow::start(online, &follower);
        Ok(())
    }

    /// `cpufreq_dbs_governor_stop`. The caller has the policy locked, so that no
    /// work goes on.
    pub(super) fn stop(&self, policy: &CpuPolicy) {
        follow::stop(&policy.related);
        self.work_in_progress.store(false, Ordering::Release);
    }

    /// `cpufreq_dbs_governor_limits` and `cs_limits`.
    pub(super) fn limits(&self, policy: &CpuPolicy) {
        policy.apply_limits();
        self.set_delay(0);
        self.state.lock().requested_khz = policy.current_khz();
    }

    /// `dbs_work_handler`, in the policy's task, which has the policy locked.
    pub(super) fn work(&self, policy: &CpuPolicy) {
        if !self.work_in_progress.load(Ordering::Acquire) {
            return;
        }
        let delay_us = match self.kind() {
            Governor::Ondemand => self.ondemand_work(policy),
            _ => self.conservative(policy, self.measure()),
        };
        self.set_delay(delay_us);
        // The next one can come.
        self.work_in_progress.store(false, Ordering::Release);
    }

    /// `dbs_update`: the load of the busiest CPU, and the fewest sampling periods
    /// that a CPU was idle for.
    fn measure(&self) -> Sample {
        let io_is_busy = self.tunable(|of| &of.io_is_busy) != 0;
        let ignore_nice = self.tunable(|of| &of.ignore_nice_load) != 0;
        let rate = u64::from(self.tunable(|of| &of.sampling_rate));
        let online = self.policy.online.load(Ordering::Acquire);
        let mut state = self.state.lock();
        // A CPU that seems idle for long only because no sample was due is not.
        let sampling_us = rate * u64::from(state.rate_mult);
        let governed = state.cpus.iter_mut().filter(|of| online.contains(of.cpu));
        let samples = governed.map(|of| {
            let now = Reading::of(of.cpu, io_is_busy);
            of.update(now, ignore_nice, sampling_us)
        });
        samples.fold(Sample::default(), Sample::join)
    }
}

impl Follow for Dbs {
    /// `dbs_update_util_handler`.
    fn update(&self, _cpu: usize, now: u64, _io_wait: bool) {
        if !follow::this_cpu_can_update(&self.policy) {
            return;
        }
        if self.work_in_progress.load(Ordering::Acquire) {
            self.policy.worker.kick_again();
            return;
        }
        let last = self.last_sample.load(Ordering::Relaxed);
        if now.saturating_sub(last) < self.delay_ns.load(Ordering::Relaxed) {
            return;
        }
        // One of the CPUs that share the policy.
        if self.work_in_progress.swap(true, Ordering::AcqRel) {
            return;
        }
        // Another one took a sample since the time above was read.
        if self.last_sample.load(Ordering::Relaxed) != last {
            self.work_in_progress.store(false, Ordering::Release);
            return;
        }
        self.last_sample.store(now, Ordering::Relaxed);
        self.policy.worker.kick();
    }
}

// ── ondemand ───────────────────────────────────────────────────────

impl Dbs {
    /// `od_dbs_update`: returns when to look again, in µs.
    fn ondemand_work(&self, policy: &CpuPolicy) -> u32 {
        let low = {
            let mut state = self.state.lock();
            let due = core::mem::replace(&mut state.sub_sample, false)
                && self.delay_ns.load(Ordering::Relaxed) > 0;
            due.then_some((state.low_khz, state.low_us))
        };
        if let Some((khz, us)) = low {
            let _ = policy.target(khz, Relation::High, true);
            return us;
        }
        self.ondemand(policy, self.measure().load)
    }

    /// `od_update` for a load in per cent, and what follows it in
    /// `od_dbs_update`.
    pub(super) fn ondemand(&self, policy: &CpuPolicy, load: u32) -> u32 {
        let bias = self.tunable(|of| &of.powersave_bias);
        self.state.lock().low_khz = 0;
        let (_, max) = policy.limits();
        let current = policy.current_khz();
        if load > self.tunable(|of| &of.up_threshold) {
            if current < max {
                let factor = self.tunable(|of| &of.sampling_down_factor);
                self.state.lock().rate_mult = factor;
            }
            // `dbs_freq_increase`.
            if bias != 0 {
                let khz = self.biased(policy, max, Relation::High, bias);
                let _ = policy.target(khz, Relation::Low, true);
            } else if current != max {
                let _ = policy.target(max, Relation::High, true);
            }
        } else {
            let (lowest, highest) = policy.range();
            let more = u64::from(load) * u64::from(highest.saturating_sub(lowest)) / 100;
            let mut khz = lowest + more as u32;
            self.state.lock().rate_mult = 1;
            if bias != 0 {
                khz = self.biased(policy, khz, Relation::Low, bias);
            }
            let _ = policy.target(khz, Relation::Closest, true);
        }
        let mut state = self.state.lock();
        if state.low_khz != 0 {
            state.sub_sample = true;
            return state.high_us;
        }
        self.tunable(|of| &of.sampling_rate)
            .saturating_mul(state.rate_mult)
    }

    /// `generic_powersave_bias_target`: `bias` thousandths below the frequency for
    /// `khz`, on the average over a sampling period: for a part of it the frequency
    /// above that one, which this returns, for the rest the one below.
    fn biased(&self, policy: &CpuPolicy, khz: u32, relation: Relation, bias: u32) -> u32 {
        let find = |khz, relation| {
            let at = policy.table.target(khz, policy.limits(), relation, true);
            at.and_then(|at| policy.table.get(at))
                .map(|found| found.khz)
        };
        let Some(wanted) = find(khz, relation) else {
            return khz;
        };
        let average = wanted - (u64::from(wanted) * u64::from(bias) / 1000) as u32;
        let low = find(average, Relation::High).unwrap_or(wanted);
        let high = find(average, Relation::Low).unwrap_or(wanted);
        if high <= low {
            return low;
        }
        let rate = self.tunable(|of| &of.sampling_rate);
        let apart = u64::from(high - low);
        let above = u64::from(average.saturating_sub(low));
        let high_us = ((above * u64::from(rate) + apart / 2) / apart) as u32;
        let mut state = self.state.lock();
        state.high_us = high_us;
        state.low_khz = low;
        state.low_us = rate.saturating_sub(high_us);
        high
    }
}

// ── conservative ───────────────────────────────────────────────────

impl Dbs {
    /// `cs_dbs_update` for a sample: returns when to look again, in µs.
    pub(super) fn conservative(&self, policy: &CpuPolicy, sample: Sample) -> u32 {
        let rate = self.tunable(|of| &of.sampling_rate);
        let percent = self.tunable(|of| &of.freq_step);
        // The user may want none.
        if percent == 0 {
            return rate;
        }
        let (min, max) = policy.limits();
        let (mut wanted, mut down_skip) = {
            let state = self.state.lock();
            (state.requested_khz, state.down_skip)
        };
        if wanted > max || wanted < min {
            // The limits changed.
            wanted = policy.current_khz();
            self.state.lock().requested_khz = wanted;
        }
        // `get_freq_step`.
        let step = match (u64::from(percent) * u64::from(max) / 100) as u32 {
            0 => DEFAULT_STEP,
            step => step,
        };
        // A step down for each period without a look, unless the CPU is busy enough now
        // to keep its frequency.
        let down_threshold = self.tunable(|of| &of.down_threshold);
        let missed = sample
            .idle_periods
            .filter(|_| sample.measured < down_threshold);
        // `steps` lower, but not below the minimum.
        let lower = |wanted: u32, steps: u32| wanted.saturating_sub(steps).max(min);
        if let Some(periods) = missed {
            wanted = lower(wanted, periods.saturating_mul(step));
        }
        let mut target = None;
        if sample.load > self.tunable(|of| &of.up_threshold) {
            down_skip = 0;
            target = Some((wanted.saturating_add(step).min(max), Relation::High));
        } else {
            down_skip += 1;
            if down_skip >= self.tunable(|of| &of.sampling_down_factor) {
                down_skip = 0;
                if sample.load < down_threshold {
                    target = Some((lower(wanted, step), Relation::Low));
                }
            }
        }
        if let Some((khz, relation)) = target {
            let _ = policy.target(khz, relation, true);
        }
        let mut state = self.state.lock();
        state.down_skip = down_skip;
        if let Some((khz, _)) = target {
            state.requested_khz = khz;
        }
        rate
    }
}

#[cfg(feature = "kernel-test")]
pub(super) mod load_tests {
    use super::{CpuLoad, Reading, Sample};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `dbs_update` over one CPU: 100 * (elapsed - idle) / elapsed, the load from
    /// before once after a long sleep, and how many periods that was.
    fn smoke_load_of_a_cpu() -> TestResult {
        let mut cpu = CpuLoad::default();
        let at = |wall, idle, nice| Reading { wall, idle, nice };
        // (reading, ignore nice) -> (load, measured load, idle periods), with samples
        // every 2000 µs.
        let steps = [
            ((at(2000, 500, 0), false), (75, 75, None)),
            // The same time again.
            ((at(2000, 500, 0), false), (75, 75, None)),
            // Idle for 10000 of 10500 µs: five periods, and the old load.
            ((at(12_500, 10_500, 0), false), (75, 4, Some(5))),
            // Once only.
            ((at(23_000, 20_500, 0), false), (4, 4, Some(5))),
            // 1000 µs of nice tasks count as idle time, or do not.
            ((at(25_000, 20_500, 1000), true), (50, 50, None)),
            ((at(27_000, 20_500, 2000), false), (100, 100, None)),
            // Idle time that goes back is none.
            ((at(29_000, 20_400, 2000), false), (100, 100, None)),
        ];
        for ((now, ignore_nice), (load, measured, idle_periods)) in steps {
            let expected = Sample {
                load,
                measured,
                idle_periods,
            };
            if cpu.update(now, ignore_nice, 2000) != expected {
                return TestResult::Fail("the load differs from dbs_update");
            }
        }
        // `dbs_update` takes the busiest CPU, and the one that slept the least.
        let of = |load, measured, idle_periods| Sample {
            load,
            measured,
            idle_periods,
        };
        let both = of(75, 4, Some(5)).join(of(30, 30, Some(2)));
        if both != of(75, 30, Some(2)) || both.join(of(0, 0, None)) != both {
            return TestResult::Fail("the CPUs of a policy are not taken together as in Linux");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/cpufreq_policy", smoke_load_of_a_cpu);
}
