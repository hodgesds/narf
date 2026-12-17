// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-input-events` (the maths; the
//! loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::input_events::{lit, parse_delay, DEFAULT_OFF_DELAY_MS};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 1;

fn smoke_input_events_lit_until_quiet() -> TestResult {
    let ms = 1_000_000u64;
    let ok = !lit(None, 10 * ms, DEFAULT_OFF_DELAY_MS)
        && lit(Some(10 * ms), 10 * ms, DEFAULT_OFF_DELAY_MS)
        && lit(Some(10 * ms), 5009 * ms, DEFAULT_OFF_DELAY_MS)
        && !lit(Some(10 * ms), 5010 * ms, DEFAULT_OFF_DELAY_MS)
        && !lit(Some(10 * ms), 10 * ms, 0)
        && parse_delay("250") == Some(250)
        && parse_delay("-1").is_none();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("input-events off delay is wrong")
    }
}
kernel_test_in!(
    "drivers/leds/input-events",
    smoke_input_events_lit_until_quiet
);
