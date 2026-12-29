// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp.c (secs_to_retrans, retrans_to_secs),
// net/ipv4/tcp_minisocks.c (tcp_check_req), net/ipv4/inet_connection_sock.c
// (syn_ack_recalc, reqsk_timer_handler), net/ipv4/tcp_input.c
// (tcp_rcv_synsent_state_process).

//! `TCP_DEFER_ACCEPT`: `accept` returns a connection when it has data to read.
//!
//! The peer's answer to the SYN-ACK completes the handshake only if it brings
//! data or a FIN. A bare one is remembered (`synack_acked`) and dropped: the
//! connection stays half-open and keeps its place in the SYN queue, in the time
//! of which the option counts. While the SYN-ACK timer runs through the timeouts
//! that the option stands for, nothing is sent. The last of them sends the
//! SYN-ACK once more, and the answer to that one completes the handshake, data or
//! not.
//!
//! A connection that returns a SYN cookie has no place to wait in, so it is not
//! held back.

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::tcp::Tunables;

use super::backlog::Waiting;
use super::core::Tcb;
use super::delack;
use super::mib::{self, Mib};
use super::state_machine::TcpState;

/// `TCP_TIMEOUT_INIT` and `TCP_RTO_MAX` in seconds: the first timeout of a
/// SYN-ACK, and what the doubling ends at.
const TIMEOUT_INIT: i32 = 1;
const RTO_MAX: i32 = 120;

/// `secs_to_retrans`: how many timeouts of a SYN-ACK take `seconds` or longer.
pub fn secs_to_retrans(seconds: i32) -> u8 {
    if seconds <= 0 {
        return 0;
    }
    let (mut retrans, mut timeout, mut period) = (1u8, TIMEOUT_INIT, TIMEOUT_INIT);
    while seconds > period && retrans < u8::MAX {
        retrans += 1;
        timeout = (timeout * 2).min(RTO_MAX);
        period += timeout;
    }
    retrans
}

/// `retrans_to_secs`: how long `retrans` timeouts of a SYN-ACK take.
pub(crate) fn retrans_to_secs(retrans: u8) -> i32 {
    let (mut timeout, mut period) = (TIMEOUT_INIT, 0);
    for _ in 0..retrans {
        period += timeout;
        timeout = (timeout * 2).min(RTO_MAX);
    }
    period
}

/// What `getsockopt` returns for `TCP_DEFER_ACCEPT` once it was set to
/// `seconds`: the time of a whole number of timeouts.
pub fn stored_seconds(seconds: i32) -> i32 {
    retrans_to_secs(secs_to_retrans(seconds))
}

/// What the listener has set for the SYN-ACKs of its half-open children.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynAckTimer {
    /// How often one that is not answered is sent again.
    pub(crate) retries: u32,
    /// `rskq_defer_accept`: the timeouts through which a child waits for data.
    pub(crate) defer_accept: u8,
}

impl SynAckTimer {
    /// `reqsk_timer_handler`: that of a listener with the backlog `backlog` and `waiting`
    /// at it, whose `TCP_SYNCNT` is `own`, 0 for `net.ipv4.tcp_synack_retries`. The more of
    /// its SYN queue is old, the fewer retries a child gets, down to two, once the queue
    /// is more than half full: half of the room is for young ones.
    pub(super) fn new(
        own: u8,
        ctl: &Tunables,
        backlog: usize,
        waiting: Waiting,
        defer_accept: u8,
    ) -> Self {
        /// `MAX_TCP_SYNCNT`.
        const MOST: u32 = 127;
        let mut retries = match own {
            0 => ctl.synack_retries.unsigned(),
            own => u32::from(own),
        }
        .min(MOST);
        if waiting.half_open * 2 > backlog.max(8) {
            let mut young = waiting.young * 2;
            while retries > 2 && waiting.half_open >= young {
                retries -= 1;
                young *= 2;
            }
        }
        Self {
            retries,
            defer_accept,
        }
    }

    /// `expire` of `syn_ack_recalc`: whether a child is given up at its next
    /// timeout after `num_timeout` others. `acked` says that its peer has
    /// answered.
    pub fn expires(self, num_timeout: u32, acked: bool) -> bool {
        num_timeout >= self.retries && (!acked || num_timeout >= u32::from(self.defer_accept))
    }

    /// `resend` of `syn_ack_recalc`: "Do not resend while waiting for data after
    /// ACK, start to resend on end of deferring period to give last chance for
    /// data or ACK to create established socket."
    pub fn resends(self, num_timeout: u32, acked: bool) -> bool {
        !acked || num_timeout.saturating_add(1) >= u32::from(self.defer_accept)
    }
}

/// "While TCP_DEFER_ACCEPT is active, drop bare ACK." Whether the half-open
/// `child` of `listener` goes on waiting after an acceptable ACK whose sequence
/// space ends at `end_seq`.
#[inline(never)]
pub(super) fn waits_for_data(
    listener: &IrqSafeSpinLock<Tcb>,
    child: &IrqSafeSpinLock<Tcb>,
    end_seq: u32,
) -> bool {
    let timeouts = u32::from(listener.lock().defer_accept);
    let mut child = child.lock();
    let waits = child.state == TcpState::SynReceived
        && child.rto_count < timeouts
        && end_seq == child.irs.wrapping_add(1);
    if waits {
        child.synack_acked = true;
        mib::count(&child, Mib::DeferAcceptDrop, 1);
    }
    waits
}

/// `tcp_rcv_synsent_state_process`, "Save one ACK": the last ACK of the handshake
/// of a connecting socket that has `TCP_DEFER_ACCEPT` set, or `TCP_QUICKACK` 0, waits
/// for the data that it is about to send, for `TCP_DELACK_MAX` at most.
#[inline(never)]
pub(super) fn holds_back_ack(client: &IrqSafeSpinLock<Tcb>) -> bool {
    let mut t = client.lock();
    if t.defer_accept == 0 && !delack::in_pingpong_mode(&t) {
        return false;
    }
    delack::enter_quickack_mode(&mut t);
    delack::send_in(&mut t, delack::DELACK_MAX_NS);
    true
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    /// The option is kept as a number of timeouts, which start at a second, double
    /// and stay at two minutes, and reads as the time that they take.
    fn seconds_become_whole_timeouts() -> TestResult {
        for (seconds, timeouts, reads) in [
            (i32::MIN, 0, 0),
            (0, 0, 0),
            (1, 1, 1),
            (2, 2, 3),
            (3, 2, 3),
            (4, 3, 7),
            (60, 6, 63),
            (127, 7, 127),
            (128, 8, 247),
            (i32::MAX, 255, 127 + 248 * 120),
        ] {
            let got = (secs_to_retrans(seconds), stored_seconds(seconds));
            kt_assert_eq!((seconds, got), (seconds, (timeouts, reads)));
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/defer", seconds_become_whole_timeouts);

    /// `syn_ack_recalc`: a child whose peer has not answered gets its retries and
    /// no more. One that waits for data goes on without a SYN-ACK until the last
    /// timeout of its time, also past the number of retries.
    fn the_synack_timer_of_a_waiting_child() -> TestResult {
        let timer = SynAckTimer {
            retries: 2,
            defer_accept: 4,
        };
        let steps = |timer: SynAckTimer, acked| {
            [0, 1, 2, 3, 4].map(|n| match timer.expires(n, acked) {
                true => 'x',
                false if timer.resends(n, acked) => 's',
                false => '.',
            })
        };
        kt_assert_eq!(steps(timer, false), ['s', 's', 'x', 'x', 'x']);
        kt_assert_eq!(steps(timer, true), ['.', '.', '.', 's', 'x']);
        // Without the option an answered child waits for room in the accept queue.
        let plain = SynAckTimer {
            defer_accept: 0,
            ..timer
        };
        kt_assert_eq!(steps(plain, true), ['s', 's', 'x', 'x', 'x']);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/defer", the_synack_timer_of_a_waiting_child);

    /// `MAX_TCP_SYNCNT` bounds the retries of a SYN-ACK, wherever they were set.
    fn the_retries_of_a_synack_are_bounded() -> TestResult {
        let ctl = &narf_lib::sysctl::tcp::INITIAL;
        let retries = |own| SynAckTimer::new(own, ctl, 8, Default::default(), 0).retries;
        kt_assert_eq!(retries(255), 127);
        kt_assert_eq!(retries(9), 9);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/defer", the_retries_of_a_synack_are_bounded);
}
