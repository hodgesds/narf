// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `___ratelimit` with `printk_ratelimit`'s defaults, for messages that a
//! client's own work can cause.

use narf_lib::sync::SharedRegistryLock;

/// `DEFAULT_RATELIMIT_INTERVAL` (5 s).
const INTERVAL_NS: u64 = 5_000_000_000;
/// `DEFAULT_RATELIMIT_BURST`.
const BURST: u32 = 10;

/// At most ten messages in five seconds.
#[derive(Debug)]
pub(crate) struct RateLimit(SharedRegistryLock<Window>);

#[derive(Debug)]
struct Window {
    start_ns: Option<u64>,
    printed: u32,
}

impl RateLimit {
    #[track_caller]
    pub(crate) const fn new() -> Self {
        Self(SharedRegistryLock::new(Window {
            start_ns: None,
            printed: 0,
        }))
    }
    /// Whether one more message may print now.
    pub(crate) fn allow(&self) -> bool {
        self.allow_at(narf_time::monotonic_ns())
    }
    fn allow_at(&self, now: u64) -> bool {
        let mut window = self.0.lock();
        if window
            .start_ns
            .is_none_or(|start| now.saturating_sub(start) >= INTERVAL_NS)
        {
            *window = Window {
                start_ns: Some(now),
                printed: 0,
            };
        }
        let allowed = window.printed < BURST;
        window.printed += u32::from(allowed);
        allowed
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn ratelimit_allows_ten_messages_per_window() -> TestResult {
        let limit = RateLimit::new();
        for at in 0..u64::from(BURST) {
            assert!(limit.allow_at(at));
        }
        assert!(!limit.allow_at(INTERVAL_NS - 1));
        assert!(limit.allow_at(INTERVAL_NS));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/ratelimit",
        ratelimit_allows_ten_messages_per_window
    );
}
