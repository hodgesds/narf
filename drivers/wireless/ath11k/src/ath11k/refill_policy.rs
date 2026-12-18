// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ath11k DP ring refill-retry policy (#4096 remainder).
//!
//! Monitor/status ring refill and the WoW-resume re-arm landed;
//! the allocation-failure branch still has no policy seam the
//! fixture rig can drive. This module is that seam as a pure
//! decision: given a ring's fill state, its buffer-manager mode,
//! and the retry history, decide whether to top up now, arm the
//! retry deadline (with backoff), or leave the ring to the reap
//! path. The DP code supplies the facts and executes the
//! decision; the alloc-fail injection hook in the test rig drives
//! the same decision with synthetic short-posts. No hardware
//! claim.

/// Which buffer manager owns a ring's buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferManager {
    /// Destination-path ring buffer manager (`rx_buf_rbm`).
    DestPath,
    /// Full-monitor software manager (`SW3_BM`).
    FullMonitor,
    /// The ordinary RX refill ring manager.
    Refill,
}

/// Monitor mode, which selects the monitor rings' manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorMode {
    /// Monitor mode off: monitor rings are not topped up.
    Off,
    /// Destination-path monitor.
    DestPath,
    /// Full monitor.
    Full,
}

impl MonitorMode {
    /// The manager for monitor/status rings in this mode, or
    /// `None` when monitor mode is off.
    pub const fn manager(self) -> Option<BufferManager> {
        match self {
            MonitorMode::Off => None,
            MonitorMode::DestPath => Some(BufferManager::DestPath),
            MonitorMode::Full => Some(BufferManager::FullMonitor),
        }
    }
}

/// A ring's fill state at decision time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingState {
    /// Entries the ring should hold.
    pub capacity: u32,
    /// Entries currently posted.
    pub posted: u32,
    /// Consecutive short-posts (allocation failures) so far.
    pub short_posts: u32,
    /// The device is in WoW sleep: no refill until resume.
    pub wow_sleep: bool,
}

/// What the refill path should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefillAction {
    /// Ring is full enough; the reap path keeps it topped.
    LeaveToReap,
    /// Post up to this many buffers now.
    TopUp(u32),
    /// Allocation is failing: retry after this many milliseconds.
    ArmRetry {
        /// Backoff delay before the next attempt.
        delay_ms: u32,
    },
    /// WoW sleep: cancel any retry; resume re-arms.
    Suspended,
}

/// Refill threshold: top up when more than a quarter of the ring
/// is empty (the reap path handles shallower dips).
pub fn needs_top_up(state: &RingState) -> bool {
    state.capacity > 0 && state.posted * 4 < state.capacity * 3
}

/// Retry backoff for the nth consecutive short-post: 1, 2, 4, ...
/// capped at 100 ms so a recovering allocator is retried promptly
/// but a dead one is not spun on.
pub fn retry_delay_ms(short_posts: u32) -> u32 {
    let shift = short_posts.min(7);
    (1u32 << shift).min(100)
}

/// The refill decision for one ring.
pub fn decide(state: &RingState) -> RefillAction {
    if state.wow_sleep {
        return RefillAction::Suspended;
    }
    if !needs_top_up(state) {
        return RefillAction::LeaveToReap;
    }
    if state.short_posts > 0 {
        return RefillAction::ArmRetry {
            delay_ms: retry_delay_ms(state.short_posts),
        };
    }
    RefillAction::TopUp(state.capacity - state.posted)
}

/// On WoW resume, a ring that entered sleep underfilled must
/// re-arm its retry even without reap traffic; a full ring needs
/// nothing. Returns the action to take at resume.
pub fn on_wow_resume(state: &RingState) -> RefillAction {
    let mut awake = *state;
    awake.wow_sleep = false;
    match decide(&awake) {
        RefillAction::LeaveToReap => RefillAction::LeaveToReap,
        RefillAction::TopUp(n) => RefillAction::TopUp(n),
        RefillAction::ArmRetry { delay_ms } => RefillAction::ArmRetry { delay_ms },
        RefillAction::Suspended => RefillAction::LeaveToReap,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(posted: u32, short_posts: u32, wow: bool) -> RingState {
        RingState {
            capacity: 512,
            posted,
            short_posts,
            wow_sleep: wow,
        }
    }

    #[test]
    fn manager_by_monitor_mode() {
        assert_eq!(MonitorMode::Off.manager(), None);
        assert_eq!(
            MonitorMode::DestPath.manager(),
            Some(BufferManager::DestPath)
        );
        assert_eq!(
            MonitorMode::Full.manager(),
            Some(BufferManager::FullMonitor)
        );
    }

    #[test]
    fn top_up_threshold() {
        assert_eq!(decide(&state(512, 0, false)), RefillAction::LeaveToReap);
        assert_eq!(decide(&state(400, 0, false)), RefillAction::LeaveToReap);
        assert_eq!(decide(&state(300, 0, false)), RefillAction::TopUp(212));
    }

    #[test]
    fn alloc_failure_arms_retry_with_backoff() {
        assert_eq!(
            decide(&state(100, 1, false)),
            RefillAction::ArmRetry { delay_ms: 2 }
        );
        assert_eq!(retry_delay_ms(0), 1);
        assert_eq!(retry_delay_ms(20), 100, "capped");
    }

    #[test]
    fn wow_suspend_and_resume() {
        assert_eq!(decide(&state(0, 0, true)), RefillAction::Suspended);
        assert_eq!(on_wow_resume(&state(0, 0, true)), RefillAction::TopUp(512));
        assert_eq!(
            on_wow_resume(&state(512, 0, true)),
            RefillAction::LeaveToReap
        );
        assert_eq!(
            on_wow_resume(&state(100, 3, true)),
            RefillAction::ArmRetry { delay_ms: 8 }
        );
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_refill_policy() -> TestResult {
        let s = RingState {
            capacity: 256,
            posted: 10,
            short_posts: 0,
            wow_sleep: false,
        };
        if decide(&s) != RefillAction::TopUp(246) {
            return TestResult::Fail("refill decision wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/wireless/ath11k", smoke_refill_policy);
}
