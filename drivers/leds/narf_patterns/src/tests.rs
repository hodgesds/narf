// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Smoke tests for `narf-drivers-leds-narf-patterns` (the level
//! maths; the loaded `.ko` is exercised by `modules/e2e/leds`).

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::patterns::{breathe, candle, lighthouse, morse_lit, pomodoro, valid_morse};

/// Number of smokes registered here (the force-link anchor's value).
pub const COUNT: usize = 3;

fn smoke_breathe_and_lighthouse() -> TestResult {
    if breathe(4000, 255, 0) != 0 || breathe(4000, 255, 2000) != 255 {
        return TestResult::Fail("breathe does not run dark → full → dark");
    }
    if breathe(4000, 255, 1000) >= 128 {
        return TestResult::Fail("breathe does not linger near dark");
    }
    if lighthouse(6000, 255, 3000) != 12 || lighthouse(6000, 255, 500) != 255 {
        return TestResult::Fail("lighthouse glow or beam peak is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds/narf_patterns", smoke_breathe_and_lighthouse);

fn smoke_morse_sos() -> TestResult {
    const SOS: &[u8] = b"1010100011101110111000101010000000";
    for (u, &want) in SOS.iter().enumerate() {
        if morse_lit("SOS", 100, u as u32 * 100) != (want == b'1') {
            return TestResult::Fail("morse SOS timing is wrong");
        }
    }
    if !valid_morse("hi 73") || valid_morse("   ") {
        return TestResult::Fail("morse message validation is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds/narf_patterns", smoke_morse_sos);

fn smoke_candle_and_pomodoro() -> TestResult {
    for t in (0..20_000).step_by(100) {
        let b = candle(35, 5, 255, t);
        if !(76..=255).contains(&b) {
            return TestResult::Fail("candle flickered outside its depth");
        }
    }
    if pomodoro(1, 255, 0) != 255
        || pomodoro(1, 255, 59_900) < 25
        || pomodoro(1, 255, 60_000) != 255
        || pomodoro(1, 255, 60_300) != 0
    {
        return TestResult::Fail("pomodoro does not dim then alarm");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/leds/narf_patterns", smoke_candle_and_pomodoro);
