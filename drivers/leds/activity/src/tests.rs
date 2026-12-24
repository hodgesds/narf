// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-activity` (the level maths; the
//! loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::activity::{blink_times, level, parse_flag, target_load, usage_percent};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 3;

fn smoke_activity_usage_from_idle() -> TestResult {
    let ok = usage_percent(100, 100, 1) == 0
        && usage_percent(0, 100, 1) == 100
        && usage_percent(150, 100, 2) == 25
        && usage_percent(999, 100, 2) == 0
        && usage_percent(0, 0, 4) == 0;
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("activity usage from idle time is wrong")
    }
}
kernel_test_in!("drivers/leds/activity", smoke_activity_usage_from_idle);

fn smoke_activity_blink_times_match_linux() -> TestResult {
    // Idle: a 10 ms flash once a second. At one CPU's worth: 100 ms
    // cycle. Flat out: on the whole cycle.
    let ok = target_load(1) == 50
        && target_load(4) == 25
        && blink_times(0, 4) == (10, 1000)
        && blink_times(25, 4) == (10, 100)
        && blink_times(100, 4) == (100, 100)
        && blink_times(0, 1) == (10, 1000)
        && blink_times(100, 1) == (100, 100);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("activity blink timing differs from Linux")
    }
}
kernel_test_in!(
    "drivers/leds/activity",
    smoke_activity_blink_times_match_linux
);

fn smoke_activity_levels_and_invert() -> TestResult {
    // Idle: lit on the first of every ten ticks.
    let idle: [u32; 11] = core::array::from_fn(|t| level(0, 4, false, 255, t as u32 * 100));
    let idle_ok = idle[0] == 255 && idle[1..10].iter().all(|&l| l == 0) && idle[10] == 255;
    // Busier below target: the flashes come more often.
    let busy_ok = level(20, 4, false, 255, 0) == 255
        && level(20, 4, false, 255, 200) == 0
        && level(20, 4, false, 255, 300) == 255;
    // Flat out: solid on; inverted, solid off.
    let full_ok = level(100, 4, false, 255, 500) == 255 && level(100, 4, true, 255, 500) == 0;
    let invert_ok = level(0, 4, true, 255, 0) == 0 && level(0, 4, true, 255, 100) == 255;
    let parse_ok = parse_flag("1") == Some(true)
        && parse_flag("7") == Some(true)
        && parse_flag("0") == Some(false)
        && parse_flag("x").is_none();
    if idle_ok && busy_ok && full_ok && invert_ok && parse_ok {
        TestResult::Pass
    } else {
        TestResult::Fail("activity levels or invert are wrong")
    }
}
kernel_test_in!("drivers/leds/activity", smoke_activity_levels_and_invert);
