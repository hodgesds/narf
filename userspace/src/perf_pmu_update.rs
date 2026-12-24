// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/rapl.c (GPL-2.0-only)
// - arch/x86/events/amd/uncore.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The timers that keep counters from wrapping
// unnoticed (rapl_hrtimer_handle, amd_uncore_hrtimer) are adapted from those
// files, as one timer of each CPU for all such PMUs.

//! Bringing the events up to date whose counters would wrap otherwise and have
//! no interrupt to say so.

use narf_lib::percpu::MAX_CPUS;
use narf_time::hrtimer::{hrtimer_start_on, ClockId, HrTimer, HrtimerMode, HrtimerRestart};

use super::*;

/// How often: `amd_uncore`'s `update_interval`, or more often if a PMU needs it.
static INTERVAL_NS: AtomicU64 = AtomicU64::new(60_000_000_000);

const MODE: HrtimerMode = HrtimerMode::REL_PINNED.union(HrtimerMode::HARD);

static TIMERS: [HrTimer; MAX_CPUS] =
    [const { HrTimer::new(expired, ClockId::Monotonic, MODE) }; MAX_CPUS];
/// The timer of the CPU is queued or in its callback. Changed on that CPU.
static ACTIVE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// A PMU's counters have to be looked at at least once in `interval_ns`.
pub(super) fn at_least_every(interval_ns: u64) {
    INTERVAL_NS.fetch_min(interval_ns, Ordering::Relaxed);
}

/// An event whose counter wraps counts on `cpu`, the current CPU, from now on.
pub(super) fn start(cpu: usize) {
    if ACTIVE[cpu].swap(true, Ordering::AcqRel) {
        return;
    }
    // SAFETY: the timer is a static, never freed or moved.
    unsafe {
        hrtimer_start_on(
            &TIMERS[cpu],
            cpu,
            INTERVAL_NS.load(Ordering::Relaxed),
            0,
            MODE,
        );
    }
}

fn expired(timer: &HrTimer) -> HrtimerRestart {
    let cpu = narf_lib::percpu::current_cpu();
    if !core::ptr::eq(timer, &TIMERS[cpu]) {
        // The timer was moved here from a CPU that went off, and its events
        // stopped with it.
        if let Some(from) = TIMERS.iter().position(|other| core::ptr::eq(timer, other)) {
            ACTIVE[from].store(false, Ordering::Release);
        }
        return HrtimerRestart::NoRestart;
    }
    // As in the mux timer: whoever has the registry may be waiting for this CPU.
    let Some(registry) = PERF_EVENT_REGISTRY.try_lock() else {
        timer.forward(narf_time::monotonic_ns(), PERF_MUX_RETRY_NS);
        return HrtimerRestart::Restart;
    };
    let mut counting = false;
    for weak in registry.context(cpu, None) {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        if event.extra_event.is_some_and(|extra| extra.hw.wraps())
            && event.sched.lock().slots[cpu].is_some()
        {
            event.fold_on(cpu);
            counting = true;
        }
        irq_put(cpu, event);
    }
    drop(registry);
    if !counting {
        ACTIVE[cpu].store(false, Ordering::Release);
        return HrtimerRestart::NoRestart;
    }
    timer.forward(
        narf_time::monotonic_ns(),
        INTERVAL_NS.load(Ordering::Relaxed),
    );
    HrtimerRestart::Restart
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A timer that is not this CPU's leaves this CPU's alone, and a PMU that
    /// can wait longer does not make the others wait.
    fn smoke_perf_pmu_update_timer() -> TestResult {
        static MOVED: HrTimer = HrTimer::new(expired, ClockId::Monotonic, MODE);
        if expired(&MOVED) != HrtimerRestart::NoRestart {
            return TestResult::Fail("a moved timer goes on");
        }
        let before = INTERVAL_NS.load(Ordering::Relaxed);
        at_least_every(u64::MAX);
        if INTERVAL_NS.load(Ordering::Relaxed) != before || before == 0 {
            return TestResult::Fail("the interval of the counters that wrap");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_pmu_update_timer);
}
