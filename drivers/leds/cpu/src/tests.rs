// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-cpu` (the trigger maths; the
//! loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::cpu::{all_level, busy, trigger_name};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 2;

fn smoke_cpu_busy_and_all_level() -> TestResult {
    let busy_ok =
        busy(true, 10, 100) && !busy(true, 60, 100) && !busy(false, 0, 100) && !busy(true, 0, 0);
    // Linux: total_activate * LED_FULL / num_present_cpus().
    let all_ok = all_level(0, 4, 255) == 0
        && all_level(1, 4, 255) == 63
        && all_level(4, 4, 255) == 255
        && all_level(9, 4, 255) == 255
        && all_level(1, 0, 1) == 1;
    if busy_ok && all_ok {
        TestResult::Pass
    } else {
        TestResult::Fail("cpu trigger busy test or all-CPU level is wrong")
    }
}
kernel_test_in!("drivers/leds/cpu", smoke_cpu_busy_and_all_level);

fn smoke_cpu_trigger_names() -> TestResult {
    let mut buf = [0u8; 16];
    let a = trigger_name(0, &mut buf) == b"cpu0";
    let b = trigger_name(17, &mut buf) == b"cpu17";
    let c = trigger_name(63, &mut buf) == b"cpu63";
    if a && b && c {
        TestResult::Pass
    } else {
        TestResult::Fail("per-CPU trigger names differ from Linux's cpuN")
    }
}
kernel_test_in!("drivers/leds/cpu", smoke_cpu_trigger_names);
