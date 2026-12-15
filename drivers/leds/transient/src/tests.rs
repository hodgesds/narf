// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-transient` (the level maths;
//! the loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::transient::{brightness, parse_bool, parse_duration};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 2;

fn smoke_transient_pulse_and_restore() -> TestResult {
    let on_pulse = brightness(true, true, 500, 255, 0) == 255
        && brightness(true, true, 500, 255, 400) == 255
        && brightness(true, true, 500, 255, 500) == 0;
    let off_pulse = brightness(true, false, 500, 255, 100) == 0
        && brightness(true, false, 500, 255, 600) == 255;
    let idle = brightness(false, true, 500, 255, 100) == 0;
    if on_pulse && off_pulse && idle {
        TestResult::Pass
    } else {
        TestResult::Fail("transient pulse does not restore the opposite state")
    }
}
kernel_test_in!("drivers/leds/transient", smoke_transient_pulse_and_restore);

fn smoke_transient_parse_rules() -> TestResult {
    let ok = parse_bool("1") == Some(true)
        && parse_bool("0") == Some(false)
        && parse_bool("yes").is_none()
        && parse_duration("250") == Some(250)
        && parse_duration("-5").is_none();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("transient attribute parsing is wrong")
    }
}
kernel_test_in!("drivers/leds/transient", smoke_transient_parse_rules);
