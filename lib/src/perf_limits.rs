// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How fast perf events may sample, and how much CPU time sampling may take.
//!
//! The state behind `kernel.perf_event_max_sample_rate` and
//! `kernel.perf_cpu_time_max_percent`, and Linux's `perf_sample_event_took`,
//! which lowers the rate when the overflow interrupts take longer than that
//! share allows (`kernel/events/core.c`). It lives here because the sysctl
//! files (`filesystem/`) and the overflow interrupt (`userspace/`) both need
//! it. Everything the interrupt touches is atomics: [`sample_event_took`] runs
//! in an NMI.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use crate::percpu::MAX_CPUS;
use crate::sync::IrqSafeSpinLock;

/// Linux `HZ`: the timer interrupts per second, chosen at build time as in
/// `kernel/Kconfig.hz`. Several features at once, as in an all-features build,
/// give the highest rate among them.
pub const HZ: u64 = if cfg!(feature = "hz-300") {
    300
} else if cfg!(feature = "hz-250") {
    250
} else if cfg!(feature = "hz-100") {
    100
} else {
    1000
};
/// `TICK_NSEC`.
pub const TICK_NSEC: u64 = NSEC_PER_SEC / HZ;
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// `DEFAULT_MAX_SAMPLE_RATE`.
pub const DEFAULT_MAX_SAMPLE_RATE: i32 = 100_000;
/// `DEFAULT_CPU_TIME_MAX_PERCENT`.
pub const DEFAULT_CPU_TIME_MAX_PERCENT: i32 = 25;
/// `NR_ACCUMULATED_SAMPLES`: the samples the running average covers.
const NR_ACCUMULATED_SAMPLES: u64 = 128;

/// A value the limit does not take (`-EINVAL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLimit;

/// What `perf_duration_warn` reports: the average length of a sample was over
/// the allowed one, so the sample rate went down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TookTooLong {
    /// `__report_avg`, in nanoseconds.
    pub average_ns: u64,
    /// `__report_allowed`, in nanoseconds.
    pub allowed_ns: u64,
    /// The new `kernel.perf_event_max_sample_rate`.
    pub sample_rate: i32,
}

/// The limits. The kernel has one ([`LIMITS`]); a test makes its own.
#[derive(Debug)]
pub struct Limits {
    /// One write of a sysctl at a time. [`Self::sample_took`] does not take it.
    writer: IrqSafeSpinLock<()>,
    /// `sysctl_perf_event_sample_rate`.
    sample_rate: AtomicI32,
    /// `sysctl_perf_cpu_time_max_percent`.
    cpu_time_max_percent: AtomicI32,
    /// `max_samples_per_tick`.
    max_samples_per_tick: AtomicU64,
    /// `perf_sample_period_ns`.
    sample_period_ns: AtomicU64,
    /// `perf_sample_allowed_ns`; 0 while the throttle is off.
    sample_allowed_ns: AtomicU64,
    /// `__report_avg`, `__report_allowed` and the pending `perf_duration_work`.
    report_average: AtomicU64,
    report_allowed: AtomicU64,
    report_pending: AtomicBool,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

impl Limits {
    pub const fn new() -> Self {
        let period = NSEC_PER_SEC / DEFAULT_MAX_SAMPLE_RATE as u64;
        Self {
            writer: IrqSafeSpinLock::new(()),
            sample_rate: AtomicI32::new(DEFAULT_MAX_SAMPLE_RATE),
            cpu_time_max_percent: AtomicI32::new(DEFAULT_CPU_TIME_MAX_PERCENT),
            max_samples_per_tick: AtomicU64::new((DEFAULT_MAX_SAMPLE_RATE as u64).div_ceil(HZ)),
            sample_period_ns: AtomicU64::new(period),
            sample_allowed_ns: AtomicU64::new(period * DEFAULT_CPU_TIME_MAX_PERCENT as u64 / 100),
            report_average: AtomicU64::new(0),
            report_allowed: AtomicU64::new(0),
            report_pending: AtomicBool::new(false),
        }
    }

    /// `kernel.perf_event_max_sample_rate`.
    pub fn max_sample_rate(&self) -> i32 {
        self.sample_rate.load(Ordering::Relaxed)
    }

    /// `kernel.perf_cpu_time_max_percent`.
    pub fn cpu_time_max_percent(&self) -> i32 {
        self.cpu_time_max_percent.load(Ordering::Relaxed)
    }

    /// The overflows an event may have in one tick before it is throttled.
    pub fn max_samples_per_tick(&self) -> u64 {
        self.max_samples_per_tick.load(Ordering::Relaxed)
    }

    /// `update_perf_cpu_limits`.
    fn update_cpu_limits(&self) {
        let percent = u64::try_from(self.cpu_time_max_percent()).unwrap_or(0);
        let allowed = self.sample_period_ns.load(Ordering::Relaxed) * percent / 100;
        self.sample_allowed_ns
            .store(allowed.max(1), Ordering::Relaxed);
    }

    /// `perf_event_max_sample_rate_handler`: a write is refused while the
    /// throttle is off, and the rate is at least 1.
    pub fn set_max_sample_rate(&self, rate: i32) -> Result<(), InvalidLimit> {
        let _writer = self.writer.lock();
        if matches!(self.cpu_time_max_percent(), 0 | 100) || rate < 1 {
            return Err(InvalidLimit);
        }
        self.sample_rate.store(rate, Ordering::Relaxed);
        self.max_samples_per_tick
            .store((rate as u64).div_ceil(HZ), Ordering::Relaxed);
        self.sample_period_ns
            .store(NSEC_PER_SEC / rate as u64, Ordering::Relaxed);
        self.update_cpu_limits();
        Ok(())
    }

    /// `perf_cpu_time_max_percent_handler`: 0 to 100. Returns whether the
    /// throttle is on: 0 and 100 switch it off.
    pub fn set_cpu_time_max_percent(&self, percent: i32) -> Result<bool, InvalidLimit> {
        if !(0..=100).contains(&percent) {
            return Err(InvalidLimit);
        }
        let _writer = self.writer.lock();
        self.cpu_time_max_percent.store(percent, Ordering::Relaxed);
        let throttle = !matches!(percent, 0 | 100);
        if throttle {
            self.update_cpu_limits();
        } else {
            self.sample_allowed_ns.store(0, Ordering::Relaxed);
        }
        Ok(throttle)
    }

    /// `perf_sample_event_took`: an overflow interrupt took `sample_len_ns` on
    /// the CPU whose `running_sample_length` is `running`. When the average is
    /// over the allowed length, the allowed length becomes the average and a
    /// quarter, and the rate what that length leaves room for. Returns whether
    /// it did, for the caller to have [`Self::take_report`] printed from a
    /// context that may.
    pub fn sample_took(&self, running: &AtomicU64, sample_len_ns: u64) -> bool {
        let max_len = self.sample_allowed_ns.load(Ordering::Relaxed);
        if max_len == 0 {
            return false;
        }
        // "Decay the counter by 1 average sample."
        let mut len = running.load(Ordering::Relaxed);
        len -= len / NR_ACCUMULATED_SAMPLES;
        len = len.saturating_add(sample_len_ns);
        running.store(len, Ordering::Relaxed);
        let average = len / NR_ACCUMULATED_SAMPLES;
        if average <= max_len {
            return false;
        }
        // "Compute a throttle threshold 25% below the current duration."
        let allowed = average + average / 4;
        let percent = u64::try_from(self.cpu_time_max_percent()).unwrap_or(0);
        let share = TICK_NSEC / 100 * percent;
        let max = if allowed < share { share / allowed } else { 1 };
        // A write of a sysctl, or another CPU, has set a new allowed length
        // since: this average says nothing about that one.
        if matches!(percent, 0 | 100)
            || self
                .sample_allowed_ns
                .compare_exchange(max_len, allowed, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        self.report_average.store(average, Ordering::Relaxed);
        self.report_allowed.store(max_len, Ordering::Relaxed);
        self.max_samples_per_tick.store(max, Ordering::Relaxed);
        let rate = max * HZ;
        self.sample_rate
            .store(i32::try_from(rate).unwrap_or(i32::MAX), Ordering::Relaxed);
        self.sample_period_ns
            .store(NSEC_PER_SEC / rate, Ordering::Relaxed);
        self.report_pending.store(true, Ordering::Release);
        true
    }

    /// `perf_duration_warn`: what the last lowering has to report, once.
    pub fn take_report(&self) -> Option<TookTooLong> {
        if !self.report_pending.load(Ordering::Relaxed)
            || !self.report_pending.swap(false, Ordering::Acquire)
        {
            return None;
        }
        Some(TookTooLong {
            average_ns: self.report_average.load(Ordering::Relaxed),
            allowed_ns: self.report_allowed.load(Ordering::Relaxed),
            sample_rate: self.max_sample_rate(),
        })
    }
}

/// The kernel's limits.
pub static LIMITS: Limits = Limits::new();

/// `running_sample_length` of each CPU.
static RUNNING_SAMPLE_LENGTH: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// [`Limits::sample_took`] for the kernel's limits, on `cpu`, the current CPU.
/// NMI-safe.
pub fn sample_event_took(cpu: usize, sample_len_ns: u64) -> bool {
    RUNNING_SAMPLE_LENGTH
        .get(cpu)
        .is_some_and(|running| LIMITS.sample_took(running, sample_len_ns))
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The two sysctls' validation and what each write sets besides itself.
    fn smoke_perf_limits_follow_their_sysctls() -> TestResult {
        let limits = Limits::new();
        let allowed = || limits.sample_allowed_ns.load(Ordering::Relaxed);
        if limits.max_sample_rate() != 100_000
            || limits.cpu_time_max_percent() != 25
            || limits.max_samples_per_tick() != 100
            || allowed() != 2_500
        {
            return TestResult::Fail("the limits do not boot at Linux's defaults");
        }
        if limits.set_max_sample_rate(0).is_ok()
            || limits.set_max_sample_rate(-1).is_ok()
            || limits.set_max_sample_rate(1_001).is_err()
            || limits.max_samples_per_tick() != 2
            || allowed() != 1_000_000_000 / 1_001 * 25 / 100
        {
            return TestResult::Fail("a new sample rate did not set the limits it implies");
        }
        if limits.set_cpu_time_max_percent(101).is_ok()
            || limits.set_cpu_time_max_percent(-1).is_ok()
            || limits.set_cpu_time_max_percent(50) != Ok(true)
            || allowed() != 1_000_000_000 / 1_001 * 50 / 100
            || limits.max_samples_per_tick() != 2
        {
            return TestResult::Fail("a new CPU share did not set the allowed sample length");
        }
        for off in [0, 100] {
            if limits.set_cpu_time_max_percent(off) != Ok(false)
                || allowed() != 0
                || limits.set_max_sample_rate(5_000).is_ok()
                || limits.max_sample_rate() != 1_001
            {
                return TestResult::Fail("the rate could be written with the throttle off");
            }
        }
        if limits.set_cpu_time_max_percent(25) != Ok(true) || allowed() == 0 {
            return TestResult::Fail("the throttle did not come back on");
        }
        // The rate this small still leaves an allowed length of 1.
        if limits.set_max_sample_rate(i32::MAX).is_err() || allowed() != 1 {
            return TestResult::Fail("the allowed sample length fell to 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/perf_limits", smoke_perf_limits_follow_their_sysctls);

    /// `perf_sample_event_took`: short samples change nothing; long ones lower
    /// the rate until they fit the CPU share, and report it once.
    fn smoke_perf_sample_event_took_lowers_the_rate() -> TestResult {
        let limits = Limits::new();
        let running = AtomicU64::new(0);
        for _ in 0..1_000 {
            if limits.sample_took(&running, 2_000) {
                return TestResult::Fail("samples within the CPU share lowered the rate");
            }
        }
        if limits.take_report().is_some() || limits.max_sample_rate() != 100_000 {
            return TestResult::Fail("samples within the CPU share were reported");
        }
        for _ in 0..2_000 {
            let _ = limits.sample_took(&running, 20_000);
        }
        // 25% of a tick is 250 us; the average settles just below 20 us and
        // the allowed length at most a quarter above it.
        let max = limits.max_samples_per_tick();
        if !(10..=13).contains(&max) || limits.max_sample_rate() != (max * HZ) as i32 {
            return TestResult::Fail("long samples did not lower the rate to their CPU share");
        }
        match limits.take_report() {
            Some(report)
                if report.average_ns > report.allowed_ns
                    && report.sample_rate == limits.max_sample_rate() => {}
            _ => return TestResult::Fail("lowering the rate was not reported"),
        }
        if limits.take_report().is_some() {
            return TestResult::Fail("lowering the rate was reported twice");
        }
        // One sample longer than the whole share still leaves one a tick.
        for _ in 0..1_000 {
            let _ = limits.sample_took(&running, 1_000_000);
        }
        if limits.max_samples_per_tick() != 1 || limits.max_sample_rate() != HZ as i32 {
            return TestResult::Fail("very long samples did not leave one sample a tick");
        }
        let _ = limits.set_cpu_time_max_percent(0);
        if limits.sample_took(&running, u64::from(u32::MAX)) {
            return TestResult::Fail("the switched-off throttle lowered the rate");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "lib/perf_limits",
        smoke_perf_sample_event_took_lowers_the_rate
    );
}
