// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TCP_USER_TIMEOUT enforcement + CLOSE-WAIT keepalive (#4083).
//!
//! `TCP_USER_TIMEOUT` and `TCP_LINGER2` were stored-only; the
//! linger and FIN-persist slices landed. This module is the
//! decision core for the two remaining timer items: when
//! unacked data has been outstanding longer than the user
//! timeout, Linux `tcp_write_err` aborts the connection instead
//! of waiting out the retransmit limit; and the keepalive timer
//! probes in CLOSE-WAIT as well as ESTABLISHED, so a half-closed
//! connection whose peer dies is detected. Wiring both into the
//! TCB timer reduction remains the remainder.

/// Connection state relevant to the timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    /// ESTABLISHED.
    Established,
    /// CLOSE-WAIT (peer half-closed, we have not).
    CloseWait,
    /// FIN-WAIT-1/2.
    FinWait,
    /// Anything else: timers do not run.
    Other,
}

/// Facts the timer decision reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerFacts {
    /// Connection state.
    pub state: TcpState,
    /// Bytes sent but unacknowledged.
    pub unacked_bytes: u32,
    /// Nanoseconds since the oldest unacked byte was first sent
    /// (0 when nothing is unacked).
    pub unacked_age_ns: u64,
    /// `TCP_USER_TIMEOUT` in ns; 0 = unset (system default).
    pub user_timeout_ns: u64,
    /// Retransmissions of the oldest unacked segment so far.
    pub retransmits: u32,
    /// System retransmit give-up limit.
    pub max_retransmits: u32,
}

/// What the timer path should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerAction {
    /// Nothing to do.
    None,
    /// Abort the connection (`-ETIMEDOUT` to the application):
    /// the user timeout expired with data unacked.
    AbortUserTimeout,
    /// Abort: retransmit limit reached (the pre-existing path).
    AbortRetransmitLimit,
}

/// The user-timeout / retransmit-limit decision. The user
/// timeout only bounds unacked-data time; an idle connection
/// with nothing outstanding never aborts on it, and 0 means the
/// system retransmit limit alone applies.
pub fn timer_decision(facts: &TimerFacts) -> TimerAction {
    if facts.unacked_bytes == 0 {
        return TimerAction::None;
    }
    if facts.user_timeout_ns > 0 && facts.unacked_age_ns >= facts.user_timeout_ns {
        return TimerAction::AbortUserTimeout;
    }
    if facts.retransmits >= facts.max_retransmits {
        return TimerAction::AbortRetransmitLimit;
    }
    TimerAction::None
}

/// Keepalive probe scheduling facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepaliveFacts {
    /// Connection state.
    pub state: TcpState,
    /// `SO_KEEPALIVE` set.
    pub enabled: bool,
    /// Nanoseconds since last received data/ACK.
    pub idle_ns: u64,
    /// `TCP_KEEPIDLE` in ns.
    pub keepidle_ns: u64,
    /// Probes already sent without response.
    pub probes_sent: u32,
    /// `TCP_KEEPCNT`.
    pub keepcnt: u32,
}

/// What the keepalive timer should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepaliveAction {
    /// Not due, or keepalive does not apply.
    None,
    /// Send a keepalive probe now.
    Probe,
    /// Probe budget exhausted: abort the connection.
    Abort,
}

/// The keepalive decision. Linux probes in ESTABLISHED and
/// CLOSE-WAIT; other states have their own timers.
pub fn keepalive_decision(facts: &KeepaliveFacts) -> KeepaliveAction {
    if !facts.enabled {
        return KeepaliveAction::None;
    }
    if !matches!(facts.state, TcpState::Established | TcpState::CloseWait) {
        return KeepaliveAction::None;
    }
    if facts.idle_ns < facts.keepidle_ns {
        return KeepaliveAction::None;
    }
    if facts.probes_sent >= facts.keepcnt {
        return KeepaliveAction::Abort;
    }
    KeepaliveAction::Probe
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> TimerFacts {
        TimerFacts {
            state: TcpState::Established,
            unacked_bytes: 1024,
            unacked_age_ns: 5_000_000_000,
            user_timeout_ns: 2_000_000_000,
            retransmits: 3,
            max_retransmits: 7,
        }
    }

    #[test]
    fn user_timeout_aborts_before_retransmit_limit() {
        assert_eq!(timer_decision(&facts()), TimerAction::AbortUserTimeout);
        let mut f = facts();
        f.unacked_age_ns = 1_000_000_000;
        assert_eq!(timer_decision(&f), TimerAction::None);
    }

    #[test]
    fn idle_or_unset_never_aborts_on_user_timeout() {
        let mut f = facts();
        f.unacked_bytes = 0;
        assert_eq!(timer_decision(&f), TimerAction::None);
        let mut f = facts();
        f.user_timeout_ns = 0;
        assert_eq!(timer_decision(&f), TimerAction::None);
        f.retransmits = 7;
        assert_eq!(timer_decision(&f), TimerAction::AbortRetransmitLimit);
    }

    #[test]
    fn keepalive_probes_in_close_wait() {
        let k = KeepaliveFacts {
            state: TcpState::CloseWait,
            enabled: true,
            idle_ns: 7_200_000_000_000,
            keepidle_ns: 7_200_000_000_000,
            probes_sent: 0,
            keepcnt: 9,
        };
        assert_eq!(keepalive_decision(&k), KeepaliveAction::Probe);
        let mut k2 = k;
        k2.state = TcpState::FinWait;
        assert_eq!(keepalive_decision(&k2), KeepaliveAction::None);
        let mut k3 = k;
        k3.probes_sent = 9;
        assert_eq!(keepalive_decision(&k3), KeepaliveAction::Abort);
        let mut k4 = k;
        k4.enabled = false;
        assert_eq!(keepalive_decision(&k4), KeepaliveAction::None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_user_timeout() -> TestResult {
        let f = TimerFacts {
            state: TcpState::Established,
            unacked_bytes: 1,
            unacked_age_ns: 10,
            user_timeout_ns: 5,
            retransmits: 0,
            max_retransmits: 7,
        };
        if timer_decision(&f) != TimerAction::AbortUserTimeout {
            return TestResult::Fail("user timeout decision wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tcp", smoke_user_timeout);
}
