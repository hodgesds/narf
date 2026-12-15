// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-pattern` (the pattern maths;
//! the loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::pattern::{brightness, parse_repeat, valid_pattern};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 3;

fn smoke_pattern_parse_rules() -> TestResult {
    let good = valid_pattern("0 1000 255 1000") && valid_pattern("255 500 0 0");
    let bad = valid_pattern("")
        || valid_pattern("255")
        || valid_pattern("255 -1")
        || valid_pattern("0 0 0 0");
    let repeat = parse_repeat("-1") == Some(-1)
        && parse_repeat("2") == Some(2)
        && parse_repeat("0").is_none()
        && parse_repeat("-5").is_none();
    if good && !bad && repeat {
        TestResult::Pass
    } else {
        TestResult::Fail("pattern/repeat parsing does not match Linux's stores")
    }
}
kernel_test_in!("drivers/leds/pattern", smoke_pattern_parse_rules);

fn smoke_pattern_gradient() -> TestResult {
    let p = "0 1000 200 1000";
    let samples = [
        (0, 0),
        (500, 100),
        (1000, 200),
        (1500, 100),
        (2000, 0),
        (2500, 100),
    ];
    for (t, want) in samples {
        if brightness(p, -1, 255, t) != want {
            return TestResult::Fail("pattern gradient is not linear between steps");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds/pattern", smoke_pattern_gradient);

fn smoke_pattern_repeat_and_clamp() -> TestResult {
    let p = "255 300 255 0 0 300 0 0";
    if brightness(p, 2, 255, 100) != 255 || brightness(p, 2, 255, 700) != 255 {
        return TestResult::Fail("pattern did not play twice");
    }
    if brightness(p, 2, 255, 10_000) != 0 {
        return TestResult::Fail("finished pattern did not hold its last level");
    }
    if brightness(p, -1, 1, 100) != 1 {
        return TestResult::Fail("pattern level not clamped to max_brightness");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds/pattern", smoke_pattern_repeat_and_clamp);
