// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AF_UNIX blocking-connect park decision (#4094 remainder).
//!
//! Backlog storage/clamping and nonblocking `-EAGAIN` landed; a
//! blocking connect against a full accept queue still needs to
//! park until `accept()` drains a slot, the listener closes
//! (`-ECONNREFUSED`), the backlog grows, or a signal/timeout
//! interrupts it — Linux `unix_stream_connect`'s `peer_wait`
//! loop. This module is that wait as a pure state machine the
//! syscall handler drives: feed it queue facts and events, it
//! says park, retry the connect, or fail with which errno. The
//! handler wiring (waker registration, SO_SNDTIMEO) remains the
//! remainder.

/// Why a parked connect woke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeEvent {
    /// `accept()` drained a queue slot.
    Accepted,
    /// `listen()` raised the backlog.
    BacklogGrew,
    /// The listener socket closed.
    ListenerClosed,
    /// A signal interrupted the wait.
    Signal,
    /// `SO_SNDTIMEO` expired.
    Timeout,
}

/// What the connect path should do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectAction {
    /// Queue has room: complete the connect now.
    Proceed,
    /// Queue full and blocking: park on the listener's wait queue.
    Park,
    /// Queue full and nonblocking: `-EAGAIN`.
    Again,
    /// Listener gone: `-ECONNREFUSED`.
    Refused,
    /// Interrupted: `-ERESTARTSYS` / `-EINTR` per signal handling.
    Interrupted,
    /// Timed out: `-EAGAIN` (Linux reports the send timeout so).
    TimedOut,
}

/// Listener accept-queue facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerState {
    /// Pending connections queued.
    pub queued: u32,
    /// Effective backlog (`sk_max_ack_backlog`, already clamped).
    pub backlog: u32,
    /// Listener still open and listening.
    pub listening: bool,
}

impl ListenerState {
    /// Linux `unix_recvq_full`: queue length exceeds the backlog.
    pub const fn full(&self) -> bool {
        self.queued > self.backlog
    }
}

/// Initial connect decision.
pub fn connect_decision(listener: &ListenerState, nonblocking: bool) -> ConnectAction {
    if !listener.listening {
        return ConnectAction::Refused;
    }
    if !listener.full() {
        return ConnectAction::Proceed;
    }
    if nonblocking {
        ConnectAction::Again
    } else {
        ConnectAction::Park
    }
}

/// Decision after a parked connect wakes. The connect is
/// re-executed from scratch (the client socket is still
/// unconnected), so a wake that finds the queue full again
/// re-parks, exactly like Linux's retry loop.
pub fn after_wake(listener: &ListenerState, event: WakeEvent) -> ConnectAction {
    match event {
        WakeEvent::ListenerClosed => ConnectAction::Refused,
        WakeEvent::Signal => ConnectAction::Interrupted,
        WakeEvent::Timeout => ConnectAction::TimedOut,
        WakeEvent::Accepted | WakeEvent::BacklogGrew => {
            if !listener.listening {
                ConnectAction::Refused
            } else if listener.full() {
                ConnectAction::Park
            } else {
                ConnectAction::Proceed
            }
        }
    }
}

/// Clamp a `listen()` backlog the way `__sys_listen` does:
/// negative becomes 0, above `somaxconn` clamps to it.
pub fn clamp_backlog(backlog: i32, somaxconn: u32) -> u32 {
    if backlog < 0 {
        0
    } else {
        u32::try_from(backlog).unwrap_or(u32::MAX).min(somaxconn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(queued: u32, backlog: u32) -> ListenerState {
        ListenerState {
            queued,
            backlog,
            listening: true,
        }
    }

    #[test]
    fn initial_decisions() {
        assert_eq!(
            connect_decision(&listener(0, 5), false),
            ConnectAction::Proceed
        );
        assert_eq!(
            connect_decision(&listener(6, 5), false),
            ConnectAction::Park
        );
        assert_eq!(
            connect_decision(&listener(6, 5), true),
            ConnectAction::Again
        );
        let closed = ListenerState {
            listening: false,
            ..listener(0, 5)
        };
        assert_eq!(connect_decision(&closed, false), ConnectAction::Refused);
    }

    #[test]
    fn wake_decisions() {
        assert_eq!(
            after_wake(&listener(5, 5), WakeEvent::Accepted),
            ConnectAction::Proceed
        );
        assert_eq!(
            after_wake(&listener(7, 5), WakeEvent::Accepted),
            ConnectAction::Park,
            "still full: re-park"
        );
        assert_eq!(
            after_wake(&listener(7, 10), WakeEvent::BacklogGrew),
            ConnectAction::Proceed
        );
        assert_eq!(
            after_wake(&listener(0, 5), WakeEvent::ListenerClosed),
            ConnectAction::Refused
        );
        assert_eq!(
            after_wake(&listener(7, 5), WakeEvent::Signal),
            ConnectAction::Interrupted
        );
        assert_eq!(
            after_wake(&listener(7, 5), WakeEvent::Timeout),
            ConnectAction::TimedOut
        );
    }

    #[test]
    fn backlog_clamping() {
        assert_eq!(clamp_backlog(-1, 4096), 0);
        assert_eq!(clamp_backlog(128, 4096), 128);
        assert_eq!(clamp_backlog(99999, 4096), 4096);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_unix_park() -> TestResult {
        let full = ListenerState {
            queued: 6,
            backlog: 5,
            listening: true,
        };
        if connect_decision(&full, false) != ConnectAction::Park
            || connect_decision(&full, true) != ConnectAction::Again
        {
            return TestResult::Fail("unix park decision wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/af-unix", smoke_unix_park);
}
