// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The CPUs of a suspend-to-idle: the last one that waits stops the clocks, the
//! first one back starts them, and every CPU of the machine takes part.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const SECOND_NS: u64 = 1_000_000_000;

/// `tick_freeze` as if other CPUs were in it: `others` of the `online` CPUs
/// wait already.
fn with_others(online: u32, others: u32, f: impl FnOnce()) {
    let before = ONLINE.swap(online, Ordering::SeqCst);
    *DEPTH.lock() = others;
    f();
    *DEPTH.lock() = 0;
    ONLINE.store(before, Ordering::SeqCst);
}

/// Whether CLOCK_MONOTONIC moves.
fn clock_runs() -> bool {
    let start = narf_time::monotonic_ns();
    let raw = narf_time::raw_cycles();
    while narf_time::raw_cycles().wrapping_sub(raw) < narf_time::ns_to_cycles(20_000) {
        core::hint::spin_loop();
    }
    narf_time::monotonic_ns() != start
}

/// The clocks run until the last CPU has stopped its timer, and again from the
/// first one that comes back.
fn smoke_last_cpu_stops_the_clocks() -> TestResult {
    let (mut early, mut last, mut back) = (false, true, false);
    let slept = narf_time::boot_offset_ns();
    narf_lib::sync::without_interrupts(|| {
        with_others(3, 1, || {
            let frozen = tick_freeze();
            early = clock_runs();
            tick_unfreeze(frozen);
        });
        with_others(3, 2, || {
            let frozen = tick_freeze();
            last = clock_runs();
            tick_unfreeze(frozen);
            back = clock_runs();
        });
    });
    if !early {
        return TestResult::Fail("the clocks stopped with a CPU still at work");
    }
    if last {
        return TestResult::Fail("the last CPU did not stop the clocks");
    }
    if !back {
        return TestResult::Fail("the first CPU back did not start the clocks");
    }
    if narf_time::boot_offset_ns() == slept {
        return TestResult::Fail("the sleep is missing in CLOCK_BOOTTIME");
    }
    TestResult::Pass
}
kernel_test_in!("power/s2idle", smoke_last_cpu_stops_the_clocks);

/// Wait up to a second of the counter that never stops.
fn wait_for(done: impl Fn() -> bool) -> bool {
    let start = narf_time::raw_cycles();
    let limit = narf_time::ns_to_cycles(SECOND_NS);
    while !done() {
        if narf_time::raw_cycles().wrapping_sub(start) > limit {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// A CPU whose idle states all take longer to leave than a wakeup may take
/// waits with the clocks running, and stops no timer.
fn smoke_cpu_without_a_state_leaves_the_clocks() -> TestResult {
    use narf_power_core::{executor, qos};
    let here = narf_lib::percpu::current_cpu();
    let polled = || executor::idle_state_usage(here).map_or(0, |rows| rows[0].usage);
    executor::refresh_local_idle_states();
    // A program that wants no latency at all: only POLL is left.
    let request = qos::CPU_WAKEUP_LATENCY.add();
    request.update(0);
    let deep = all_have_a_deep_state();
    let before = polled();
    let slept = narf_time::boot_offset_ns();
    let mut depth = 0;
    narf_lib::sync::without_interrupts(|| {
        with_others(1, 0, || {
            idle_call();
            depth = *DEPTH.lock();
        });
    });
    narf_time::clockevent::restart_local_tick();
    drop(request);
    if deep {
        return TestResult::Fail("a limit of 0 left a CPU its deep state");
    }
    if narf_time::boot_offset_ns() != slept {
        return TestResult::Fail("a CPU without a state for it stopped the clocks");
    }
    if depth != 0 || polled() == before {
        return TestResult::Fail("the CPU did not wait in its deepest state left");
    }
    TestResult::Pass
}
kernel_test_in!("power/s2idle", smoke_cpu_without_a_state_leaves_the_clocks);

/// The waits that a CPU has accounted, in every state.
fn waits_of(cpu: usize) -> u64 {
    let rows = narf_power_core::executor::idle_state_usage(cpu).unwrap_or_default();
    rows.iter().map(|row| row.usage + row.s2idle_usage).sum()
}

/// The other CPUs are parked and wait in suspend-to-idle, those that have a
/// state for it with their timers stopped. They stay online, and all come back.
fn smoke_every_cpu_waits_and_comes_back() -> TestResult {
    use crate::nonboot_cpu::{disable_nonboot_cpus, enable_nonboot_cpus};
    let online = narf_lib::smp::online_bitmap();
    let here = narf_lib::percpu::current_cpu();
    let others = online.without(here);
    if others.iter().count() == 0 || !narf_scheduler::user_task_smp_enabled() {
        return TestResult::Skip("needs a second CPU that takes interrupts when idle");
    }
    if disable_nonboot_cpus(false).is_err() {
        return TestResult::Skip("a CPU is busy");
    }
    begin();
    // This CPU counts as one that never waits, so the clocks run on.
    let before: alloc::vec::Vec<u64> = others.iter().map(waits_of).collect();
    super::super::__test_set_entered(true);
    // Each interrupt ends a wait, and the CPU begins the next one.
    let waited = wait_for(|| {
        wake_up_all_idle_cpus();
        others
            .iter()
            .zip(&before)
            .all(|(cpu, &n)| waits_of(cpu) > n)
    });
    let limit_us = narf_power_core::qos::cpu_wakeup_latency_limit_us();
    let deep = |&cpu: &usize| narf_power_core::executor::has_s2idle_state(cpu, limit_us);
    let want = others.iter().filter(deep).count() as u32;
    let stopped = wait_for(|| *DEPTH.lock() == want);
    super::super::__test_set_entered(false);
    wake_up_all_idle_cpus();
    let left = wait_for(|| *DEPTH.lock() == 0);
    let stayed_online = narf_lib::smp::online_bitmap() == online;
    enable_nonboot_cpus();
    if !left {
        return TestResult::Fail("a CPU did not come back from suspend-to-idle");
    }
    if !waited {
        return TestResult::Fail("a parked CPU did not enter suspend-to-idle");
    }
    if !stopped {
        return TestResult::Fail("the wrong CPUs stopped their timers");
    }
    if !stayed_online {
        return TestResult::Fail("a CPU went offline for suspend-to-idle");
    }
    TestResult::Pass
}
kernel_test_in!("power/s2idle", smoke_every_cpu_waits_and_comes_back);
