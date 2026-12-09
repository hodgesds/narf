// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `rtc_hctosys`: what `hctosys` reports, the `%ptR` date, and the wall
//! clock it sets (or leaves alone) for valid, failed and out-of-range
//! reads.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn smoke_hctosys_show_is_rtc0_after_success() -> TestResult {
    let cases = [
        (0, "rtc0", "1\n"),
        (0, "rtc1", "0\n"),
        (-ENODEV, "rtc0", "0\n"),
        (-EINVAL, "rtc0", "0\n"),
        (-5, "rtc0", "0\n"),
    ];
    for (ret, name, want) in cases {
        if show(ret, name) != want {
            return TestResult::Fail("hctosys is not 1 for rtc0 alone after a set");
        }
    }
    TestResult::Pass
}
kernel_test_in!("time/hctosys", smoke_hctosys_show_is_rtc0_after_success);

fn smoke_hctosys_ptr_date() -> TestResult {
    let cases: [(i64, &str); 4] = [
        (0, "1970-01-01T00:00:00"),
        (951_782_400, "2000-02-29T00:00:00"),
        (1_796_731_200, "2026-12-08T12:00:00"),
        (4_102_444_799, "2099-12-31T23:59:59"),
    ];
    for (secs, want) in cases {
        let mut buf = [0u8; 19];
        if format_ptr(secs, &mut buf) != want {
            return TestResult::Fail("%ptR date differs from the UTC calendar");
        }
    }
    TestResult::Pass
}
kernel_test_in!("time/hctosys", smoke_hctosys_ptr_date);

/// The wall clock is within `slack_ns` after `want_ns` (ns since the epoch).
fn wall_near(want_ns: i128, slack_ns: i128) -> bool {
    let now = crate::now_wall();
    let ns = i128::from(now.secs) * 1_000_000_000 + i128::from(now.nanos);
    (want_ns..want_ns + slack_ns).contains(&ns)
}

fn smoke_hctosys_sets_wall_clock_on_valid_read() -> TestResult {
    const SLACK_NS: i128 = 2_000_000_000;
    let saved_offset = crate::wall_offset_ns();
    let saved_ret = RTC_HCTOSYS_RET.load(Ordering::Acquire);
    let before = crate::now_wall();
    let before_ns = i128::from(before.secs) * 1_000_000_000 + i128::from(before.nanos);
    // 30 s back, so no REALTIME timer fires early while the step lasts.
    let base = if before.secs >= 30 {
        before.secs - 30
    } else {
        before.secs + 30
    };

    let mut verdict = TestResult::Pass;
    // A failed read, a pre-1970 time and one past TIME_SETTOD_SEC_MAX
    // leave the clock alone and report 0.
    if rtc_hctosys("hctosys-test", Err(5)) != -5 || hctosys_show("rtc0") != "0\n" {
        verdict = TestResult::Fail("a failed read was not recorded as -EIO");
    } else if rtc_hctosys("hctosys-test", Ok(-1)) != -EINVAL {
        verdict = TestResult::Fail("a pre-1970 time was not -EINVAL");
    } else if rtc_hctosys("hctosys-test", Ok(TIME_SETTOD_SEC_MAX)) != -EINVAL {
        verdict = TestResult::Fail("a time past TIME_SETTOD_SEC_MAX was not -EINVAL");
    } else if !wall_near(before_ns, SLACK_NS) {
        verdict = TestResult::Fail("a rejected time moved the wall clock");
    } else if rtc_hctosys("hctosys-test", Ok(base)) != 0 || hctosys_show("rtc0") != "1\n" {
        verdict = TestResult::Fail("a valid read was not recorded");
    } else if !wall_near(i128::from(base) * 1_000_000_000 + 500_000_000, SLACK_NS) {
        verdict = TestResult::Fail("the wall clock is not the RTC second plus a half");
    }

    crate::set_wall_offset_uncapped(saved_offset);
    RTC_HCTOSYS_RET.store(saved_ret, Ordering::Release);
    verdict
}
kernel_test_in!("time/hctosys", smoke_hctosys_sets_wall_clock_on_valid_read);
