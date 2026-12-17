// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-gpio` (the parser and maths; the
//! loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::desc::{DefaultState, Desc};
use crate::gpio::{initial_level, line_high};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 2;

fn smoke_leds_gpio_descriptor() -> TestResult {
    let d = Desc::parse("name=red:power\ndefault-state=keep\ntrigger=heartbeat\nactive-low=1\nmax-brightness=1\nfuture=x\n");
    let ok =
        d == Some(Desc {
            name: "red:power",
            trigger: "heartbeat",
            default_state: DefaultState::Keep,
            active_low: true,
            max_brightness: 1,
            period_ns: 0,
        }) && Desc::parse("default-state=on\n").is_none()
            && Desc::parse("name=a\ndefault-state=blink\n").is_none()
            && Desc::parse("name=a\nactive-low=2\n").is_none();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("firmware LED descriptor parsed wrong")
    }
}
kernel_test_in!("drivers/leds/leds-gpio", smoke_leds_gpio_descriptor);

fn smoke_leds_gpio_line_level() -> TestResult {
    let ok = line_high(1, false)
        && !line_high(0, false)
        && !line_high(1, true)
        && line_high(0, true)
        && line_high(7, false)
        && initial_level(DefaultState::On) == Some(1)
        && initial_level(DefaultState::Off) == Some(0)
        && initial_level(DefaultState::Keep).is_none();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("leds-gpio line level does not match gpio_led_set")
    }
}
kernel_test_in!("drivers/leds/leds-gpio", smoke_leds_gpio_line_level);
