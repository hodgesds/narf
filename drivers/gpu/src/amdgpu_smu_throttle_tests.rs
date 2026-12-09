// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const SECOND: u64 = 1_000_000_000;

/// `throttling_logging_rs` is `(60 - 1) * HZ` with burst 1: a storm of
/// throttling interrupts runs the logger once per window, and every one of
/// them is counted.
fn smu_throttle_storm_logs_once_per_window() -> TestResult {
    assert_eq!((LOG_INTERVAL_NS, LOG_BURST), (59 * SECOND, 1));
    let throttling = Throttling::new();
    assert_eq!(throttling.count(), 0);
    // The first interrupt opens the window wherever the clock stands.
    let start = 31 * SECOND;
    assert!(throttling.interrupt(start));
    // PMFW repeats the interrupt for as long as it throttles.
    let mut logged = 1;
    for ms in 1..=1000 {
        logged += u32::from(throttling.interrupt(start + ms * 1_000_000));
    }
    assert_eq!(logged, 1);
    assert_eq!(throttling.count(), 1001);
    // Still inside the window at its last instant.
    assert!(!throttling.interrupt(start + LOG_INTERVAL_NS));
    // The first interrupt after it reopens the window, once.
    assert!(throttling.interrupt(start + LOG_INTERVAL_NS + 1));
    assert!(!throttling.interrupt(start + LOG_INTERVAL_NS + 2));
    assert_eq!(throttling.count(), 1004);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-throttle",
    smu_throttle_storm_logs_once_per_window
);

/// The window is measured from the admitted event that opened it, not from
/// the last suppressed one: a steady storm cannot hold the logger off.
fn smu_throttle_window_does_not_slide() -> TestResult {
    let mut window = Window::new(10, 1);
    assert!(window.admit(100));
    for now in 101..=110 {
        assert!(!window.admit(now));
    }
    assert!(window.admit(111));
    assert!(!window.admit(121));
    assert!(window.admit(122));
    // A burst above one admits that many per window.
    let mut window = Window::new(10, 2);
    assert!(window.admit(0));
    assert!(window.admit(0));
    assert!(!window.admit(10));
    assert!(window.admit(11));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-throttle",
    smu_throttle_window_does_not_slide
);
