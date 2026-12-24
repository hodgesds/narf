// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-leds-pwm` (the parser and maths; the
//! loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::desc::{DefaultState, Desc};
use crate::pwm::{duty_ns, initial_level};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 2;

fn smoke_leds_pwm_descriptor() -> TestResult {
    let d = Desc::parse(
        "name=kbd\ndefault-state=on\nactive-low=0\nmax-brightness=100\nperiod-ns=1000000\n",
    );
    let ok =
        d == Some(Desc {
            name: "kbd",
            trigger: "",
            default_state: DefaultState::On,
            active_low: false,
            max_brightness: 100,
            period_ns: 1_000_000,
        }) && Desc::parse("name=a\nmax-brightness=0\n").is_none()
            && Desc::parse("name=a\nperiod-ns=x\n").is_none();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("firmware LED descriptor parsed wrong")
    }
}
kernel_test_in!("drivers/leds/leds-pwm", smoke_leds_pwm_descriptor);

fn smoke_leds_pwm_duty() -> TestResult {
    // leds-pwm: duty = period * level / max, inverted when active-low.
    let ok = duty_ns(1_000_000, 50, 100, false) == 500_000
        && duty_ns(1_000_000, 100, 100, false) == 1_000_000
        && duty_ns(1_000_000, 0, 100, false) == 0
        && duty_ns(1_000_000, 25, 100, true) == 750_000
        && duty_ns(1_000_000, 0, 100, true) == 1_000_000
        && duty_ns(1_000_000, 500, 100, false) == 1_000_000
        && duty_ns(50_000, 128, 255, false) == 25_098
        && initial_level(DefaultState::On, 255) == Some(255)
        && initial_level(DefaultState::Off, 255) == Some(0)
        && initial_level(DefaultState::Keep, 255).is_none();
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("leds-pwm duty does not match led_pwm_set")
    }
}
kernel_test_in!("drivers/leds/leds-pwm", smoke_leds_pwm_duty);
