// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-backlight` (the maths; the
//! loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::backlight::{lit, parse_flag, NO_PANEL, PANEL_OFF, PANEL_ON};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 1;

fn smoke_backlight_follows_panel() -> TestResult {
    let ok = lit(PANEL_ON, false)
        && !lit(PANEL_OFF, false)
        && lit(NO_PANEL, false)
        && !lit(PANEL_ON, true)
        && lit(PANEL_OFF, true)
        && parse_flag("1") == Some(true)
        && parse_flag("0") == Some(false)
        && parse_flag("on").is_none();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("backlight trigger does not follow the panel")
    }
}
kernel_test_in!("drivers/leds/backlight", smoke_backlight_follows_panel);
