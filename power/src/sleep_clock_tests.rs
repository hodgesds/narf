// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The persistent clock's arithmetic across sleeps (`timekeeping_suspend` and
//! `timekeeping_resume`).

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const SEC: i64 = NSEC_PER_SEC;
/// 2027-01-15 08:00:00 UTC.
const T0: i64 = 1_800_000_000 * SEC;

/// The RTC shows whole seconds only, so a sleep's length by it is off by the
/// part of a second it was into at the suspend. Over two sleeps in a row the
/// system clock keeps its distance from the RTC, whatever those parts are.
fn smoke_sleep_clock_does_not_drift() -> TestResult {
    let mut clock = PersistentClock::new();
    // 0.9 s past the RTC's second, and back on the RTC's time after it.
    clock.suspend(T0 + 900_000_000, Some(T0));
    if clock.old_delta != 0 || clock.resume(Some(T0 + 10 * SEC)) != 9_100_000_000 {
        return TestResult::Fail("the first sleep of a clock close to the RTC's");
    }
    let mut clock = PersistentClock::new();
    clock.suspend(T0 + 3600 * SEC, Some(T0));
    if clock.old_delta != 3600 * SEC || clock.resume(Some(T0 + 5 * SEC)) != 5 * SEC as u64 {
        return TestResult::Fail("a clock set an hour ahead");
    }
    // 0.4 s further from the RTC than last time: so much less of a sleep.
    clock.suspend(T0 + 3700 * SEC + 400_000_000, Some(T0 + 100 * SEC));
    if clock.old_delta != 3600 * SEC
        || clock.resume(Some(T0 + 110 * SEC)) != 10 * SEC as u64 - 400_000_000
    {
        return TestResult::Fail("the change of distance was not taken off the sleep");
    }
    // 0.5 s nearer to it: so much more.
    clock.suspend(T0 + 3799 * SEC + 500_000_000, Some(T0 + 200 * SEC));
    if clock.resume(Some(T0 + 210 * SEC)) != 10 * SEC as u64 + 500_000_000 {
        return TestResult::Fail("the change of distance was not added to the sleep");
    }
    TestResult::Pass
}
kernel_test_in!("power/sleep_clock", smoke_sleep_clock_does_not_drift);

/// `delta_delta.tv_sec >= 2 || <= -2`, with `tv_sec` rounded towards minus
/// infinity: from 2 s ahead, and from more than 1 s behind, the clock was set.
fn smoke_sleep_clock_takes_a_set_clock_as_it_is() -> TestResult {
    for (moved, set) in [
        (0, false),
        (SEC + 999_999_999, false),
        (2 * SEC, true),
        (-SEC / 2, false),
        (-SEC, false),
        (-SEC - 1, true),
        (-SEC - SEC / 2, true),
        (-3600 * SEC, true),
    ] {
        let mut clock = PersistentClock {
            suspend_time: None,
            old_delta: 5000 * SEC,
        };
        clock.suspend(T0 + 5000 * SEC + moved, Some(T0));
        let (old_delta, suspend_time) = if set {
            (5000 * SEC + moved, T0)
        } else {
            (5000 * SEC, T0 + moved)
        };
        if clock.old_delta != old_delta || clock.suspend_time != Some(suspend_time) {
            return TestResult::Fail("the 2 s rule");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/sleep_clock",
    smoke_sleep_clock_takes_a_set_clock_as_it_is
);

/// Without a persistent clock on either side, or with one that went backwards,
/// nothing is added. One reading serves one resume.
fn smoke_sleep_clock_without_a_persistent_clock() -> TestResult {
    let mut clock = PersistentClock::new();
    clock.suspend(T0, None);
    if clock.resume(Some(T0 + SEC)) != 0 {
        return TestResult::Fail("a sleep without a time of its start");
    }
    clock.suspend(T0, Some(T0));
    if clock.resume(None) != 0 {
        return TestResult::Fail("a sleep without a time of its end");
    }
    clock.suspend(T0, Some(T0));
    if clock.resume(Some(T0 - SEC)) != 0 {
        return TestResult::Fail("an RTC that went backwards");
    }
    clock.suspend(T0, Some(T0));
    if clock.resume(Some(T0 + SEC)) != SEC as u64 || clock.resume(Some(T0 + SEC)) != 0 {
        return TestResult::Fail("the suspend time was used twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/sleep_clock",
    smoke_sleep_clock_without_a_persistent_clock
);
