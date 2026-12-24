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

/// Stateful refill tracker for one DP ring (#4096 wiring):
/// owns the ring state + buffer manager the audit said must be
/// recorded per ring at setup, and turns replenish outcomes
/// into policy actions. The DP code executes TopUp/ArmRetry;
/// the fixture rig drives the allocation-failure branch
/// through [`RefillTracker::inject_alloc_failures`], the
/// injection seam item 3 of #4096 asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefillTracker {
    state: RingState,
    manager: BufferManager,
    injected_failures: u32,
}

impl RefillTracker {
    /// Tracker for a ring of `capacity` owned by `manager`
    /// (recorded at setup from the active monitor mode).
    pub fn new(capacity: u32, manager: BufferManager) -> Self {
        Self {
            state: RingState {
                capacity,
                posted: 0,
                short_posts: 0,
                wow_sleep: false,
            },
            manager,
            injected_failures: 0,
        }
    }

    /// The buffer manager recorded for this ring.
    pub fn manager(&self) -> BufferManager {
        self.manager
    }

    /// Current ring state.
    pub fn state(&self) -> RingState {
        self.state
    }

    /// Fixture seam: the next `count` replenish attempts fail
    /// allocation (short-post) regardless of the real
    /// allocator, so the retry/backoff branch is testable.
    pub fn inject_alloc_failures(&mut self, count: u32) {
        self.injected_failures = self.injected_failures.saturating_add(count);
    }

    /// One replenish attempt posted `posted` entries total.
    /// A short post (below the top-up threshold) counts as an
    /// allocation failure — real or injected — and arms the
    /// retry; reaching the threshold clears the failure run.
    pub fn on_replenish(&mut self, posted: u32) -> RefillAction {
        self.state.posted = posted.min(self.state.capacity);
        if self.injected_failures > 0 {
            self.injected_failures -= 1;
            self.state.short_posts = self.state.short_posts.saturating_add(1);
            return decide(&self.state);
        }
        if needs_top_up(&self.state) {
            self.state.short_posts = self.state.short_posts.saturating_add(1);
        } else {
            self.state.short_posts = 0;
        }
        decide(&self.state)
    }

    /// Reap-path replenish: traffic returned buffers; a ring
    /// back above threshold clears the retry run.
    pub fn on_reap(&mut self, posted: u32) -> RefillAction {
        self.state.posted = posted.min(self.state.capacity);
        if !needs_top_up(&self.state) {
            self.state.short_posts = 0;
        }
        decide(&self.state)
    }

    /// WoW (M3) entry: cancel any retry; the ring state is
    /// remembered for the resume decision.
    pub fn on_wow_enter(&mut self) -> RefillAction {
        self.state.wow_sleep = true;
        RefillAction::Suspended
    }

    /// WoW resume: re-arm/top-up an underfilled ring even
    /// without reap traffic. Firmware ring-pointer expectations
    /// after M3 remain the hardware-gated remainder of #4096;
    /// this decides, the DP path executes against firmware
    /// state it owns.
    pub fn on_wow_resume(&mut self) -> RefillAction {
        self.state.wow_sleep = false;
        on_wow_resume(&self.state)
    }
}

#[cfg(test)]
mod refill_tracker_tests {
    use super::*;

    #[test]
    fn injection_drives_retry_backoff() {
        let mut ring = RefillTracker::new(512, BufferManager::FullMonitor);
        assert_eq!(ring.manager(), BufferManager::FullMonitor);
        ring.inject_alloc_failures(2);
        assert!(matches!(
            ring.on_replenish(100),
            RefillAction::ArmRetry { delay_ms: 2 }
        ));
        assert!(matches!(
            ring.on_replenish(100),
            RefillAction::ArmRetry { delay_ms: 4 }
        ));
        // Injection exhausted and ring filled: back to reap.
        assert_eq!(ring.on_replenish(512), RefillAction::LeaveToReap);
        assert_eq!(ring.state().short_posts, 0);
    }

    #[test]
    fn wow_suspend_and_resume_rearm() {
        let mut ring = RefillTracker::new(512, BufferManager::Refill);
        let _ = ring.on_replenish(100);
        assert_eq!(ring.on_wow_enter(), RefillAction::Suspended);
        assert!(matches!(
            ring.on_wow_resume(),
            RefillAction::ArmRetry { .. } | RefillAction::TopUp(_)
        ));
        let mut full = RefillTracker::new(512, BufferManager::Refill);
        let _ = full.on_replenish(512);
        let _ = full.on_wow_enter();
        assert_eq!(full.on_wow_resume(), RefillAction::LeaveToReap);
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
