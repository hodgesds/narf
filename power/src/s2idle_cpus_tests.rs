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

/// The other CPUs are parked and wait in suspend-to-idle with their timers
/// stopped, still online, and all come back.
fn smoke_every_cpu_waits_and_comes_back() -> TestResult {
    use crate::nonboot_cpu::{disable_nonboot_cpus, enable_nonboot_cpus};
    let online = narf_lib::smp::online_bitmap();
    let here = narf_lib::percpu::current_cpu();
    let others = online.without(here).iter().count() as u32;
    if others == 0 || !narf_scheduler::user_task_smp_enabled() {
        return TestResult::Skip("needs a second CPU that takes interrupts when idle");
    }
    if disable_nonboot_cpus(false).is_err() {
        return TestResult::Skip("a CPU is busy");
    }
    begin();
    // This CPU counts as one that never waits, so the clocks run on.
    let enter = |entered: bool| {
        super::super::__test_set_entered(entered);
        wake_up_all_idle_cpus();
        let want = if entered { others } else { 0 };
        wait_for(|| *DEPTH.lock() == want)
    };
    let waited = enter(true);
    let left = enter(false);
    let stayed_online = narf_lib::smp::online_bitmap() == online;
    enable_nonboot_cpus();
    if !left {
        return TestResult::Fail("a CPU did not come back from suspend-to-idle");
    }
    if !waited {
        return TestResult::Fail("a parked CPU did not enter suspend-to-idle");
    }
    if !stayed_online {
        return TestResult::Fail("a CPU went offline for suspend-to-idle");
    }
    TestResult::Pass
}
kernel_test_in!("power/s2idle", smoke_every_cpu_waits_and_comes_back);
