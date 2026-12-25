// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The TCP tracker, segment by segment.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::conntrack::{timeout_ns, INITIAL};

use super::conntrack::tcp::{self, Segment, TcpTrack, ACK, FIN, RST, SYN};
use super::conntrack::{Conntrack, ConntrackEntry, Outcome, TcpCtState};
use super::Tuple;

const SECOND: u64 = 1_000_000_000;
/// The header of a segment without data.
#[derive(Clone, Copy)]
struct Seg {
    flags: u8,
    seq: u32,
    ack: u32,
}

fn seg(flags: u8, seq: u32, ack: u32) -> Seg {
    Seg { flags, seq, ack }
}

impl Seg {
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = alloc::vec![0u8; 20];
        bytes[4..8].copy_from_slice(&self.seq.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.ack.to_be_bytes());
        bytes[12] = 0x50;
        bytes[13] = self.flags;
        bytes[14..16].copy_from_slice(&1000u16.to_be_bytes());
        bytes
    }
}

/// How the tracker took a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Took {
    /// As the connection's, which goes on.
    In,
    /// It passes, but does not keep the connection alive.
    Passed,
    Invalid,
    /// It passes, and the flow is over.
    Last,
    Reopen,
}
use Took::{In, Invalid, Last, Passed, Reopen};

/// A tracked connection. Its opener counts from 1000 and its other side from
/// 5000.
struct Conn {
    flow: Arc<IrqSafeSpinLock<ConntrackEntry>>,
    now: u64,
}

impl Conn {
    /// A connection that begins with `first`, after which it was tracked.
    fn begin(first: Seg) -> Option<Self> {
        let tuple = Tuple {
            src_ip: [10, 99, 0, 2],
            dst_ip: [10, 99, 0, 1],
            src_port: 4000,
            dst_port: 80,
            proto: 6,
        };
        let flow = Conntrack::new(1).insert_new(tuple, 0)?;
        flow.lock().tcp = Some(TcpTrack::new(&Segment::parse(&first.bytes())?, true)?);
        let mut conn = Self { flow, now: 0 };
        (conn.opener(first) == In).then_some(conn)
    }

    /// One that was opened.
    fn open() -> Option<Self> {
        let mut conn = Self::begin(seg(SYN, 1000, 0))?;
        let answered = conn.other(seg(SYN | ACK, 5000, 1001)) == In;
        let opened = conn.opener(seg(ACK, 1001, 5001)) == In;
        (answered && opened && conn.flow.lock().assured).then_some(conn)
    }

    fn take(&mut self, segment: Seg, reply: bool) -> Took {
        self.now += SECOND;
        let bytes = segment.bytes();
        let Some(segment) = Segment::parse(&bytes) else {
            return Invalid;
        };
        let mut flow = self.flow.lock();
        let took = match tcp::packet(&mut flow, &segment, reply, &INITIAL, self.now) {
            Outcome::Accept if flow.last_seen_ns == self.now => In,
            Outcome::Accept => Passed,
            Outcome::Last => Last,
            Outcome::Invalid => return Invalid,
            Outcome::Reopen => return Reopen,
        };
        flow.seen_reply |= reply;
        took
    }

    /// A segment from the side that opened the connection.
    fn opener(&mut self, segment: Seg) -> Took {
        self.take(segment, false)
    }

    /// One from the other side.
    fn other(&mut self, segment: Seg) -> Took {
        self.take(segment, true)
    }

    fn state(&self) -> TcpCtState {
        let flow = self.flow.lock();
        flow.tcp.as_ref().map_or(TcpCtState::None, |tcp| tcp.state)
    }

    /// For how long the connection is kept without another segment.
    fn idle(&self) -> u64 {
        self.flow.lock().expires_at_ns - self.now
    }
}

macro_rules! some {
    ($conn:expr) => {
        match $conn {
            Some(conn) => conn,
            None => return TestResult::Fail("the connection was not opened"),
        }
    };
}

/// `tcp_conntracks`: the states of a connection from its first packet to its
/// last, each with the timeout of its own.
fn ct_tcp_follows_a_connection_to_its_end() -> TestResult {
    let own = &INITIAL;
    let mut conn = some!(Conn::begin(seg(SYN, 1000, 0)));
    kt_assert_eq!(conn.state(), TcpCtState::SynSent);
    kt_assert_eq!(conn.idle(), timeout_ns(&own.tcp_syn_sent));
    for (segment, reply, state, timeout) in [
        (
            seg(SYN | ACK, 5000, 1001),
            true,
            TcpCtState::SynRecv,
            &own.tcp_syn_recv,
        ),
        (
            seg(ACK, 1001, 5001),
            false,
            TcpCtState::Established,
            &own.tcp_established,
        ),
        (
            seg(FIN | ACK, 1001, 5001),
            false,
            TcpCtState::FinWait,
            &own.tcp_fin_wait,
        ),
        (
            seg(ACK, 5001, 1002),
            true,
            TcpCtState::CloseWait,
            &own.tcp_close_wait,
        ),
        (
            seg(FIN | ACK, 5001, 1002),
            true,
            TcpCtState::LastAck,
            &own.tcp_last_ack,
        ),
        (
            seg(ACK, 1002, 5002),
            false,
            TcpCtState::TimeWait,
            &own.tcp_time_wait,
        ),
    ] {
        kt_assert_eq!(conn.take(segment, reply), In);
        kt_assert_eq!(conn.state(), state);
        kt_assert_eq!(conn.idle(), timeout_ns(timeout));
    }
    // RFC 1122: a SYN opens it again, as a flow of its own.
    kt_assert_eq!(conn.opener(seg(SYN, 9000, 0)), Reopen);
    kt_assert_eq!(conn.other(seg(RST, 5002, 0)), In);
    kt_assert_eq!(conn.state(), TcpCtState::Close);
    kt_assert_eq!(conn.idle(), timeout_ns(&own.tcp_close));
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_tcp_follows_a_connection_to_its_end
);

/// A segment that has no place in the connection's state is invalid, and
/// neither moves the connection nor keeps it alive.
fn ct_tcp_out_of_state_is_invalid() -> TestResult {
    let mut conn = some!(Conn::open());
    let expires = conn.flow.lock().expires_at_ns;
    for (segment, reply) in [
        // No flags that make sense.
        (seg(FIN, 1001, 0), false),
        (seg(0, 1001, 0), false),
        (seg(SYN | FIN | ACK, 1001, 5001), false),
        // SYN/ACK from the side that opened the connection, SYN from the other.
        (seg(SYN | ACK, 1001, 5001), false),
        (seg(SYN, 5001, 0), true),
    ] {
        kt_assert_eq!(conn.take(segment, reply), Invalid);
        kt_assert_eq!(conn.state(), TcpCtState::Established);
        kt_assert_eq!(conn.flow.lock().expires_at_ns, expires);
    }
    // A refused connection leaves nothing behind.
    let mut refused = some!(Conn::begin(seg(SYN, 1000, 0)));
    kt_assert_eq!(refused.other(seg(RST | ACK, 0, 1001)), Last);
    // A SYN sent again does not keep the entry.
    let mut conn = some!(Conn::begin(seg(SYN, 1000, 0)));
    kt_assert_eq!(conn.opener(seg(SYN, 1000, 0)), Passed);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tcp_out_of_state_is_invalid);

/// The tracker may be out of step with the two sides: a SYN in a connection is
/// let through, and what answers it says who was right.
fn ct_tcp_gets_back_in_step() -> TestResult {
    // The peer agrees to begin anew.
    let mut conn = some!(Conn::open());
    kt_assert_eq!(conn.opener(seg(SYN, 70_000, 0)), Passed);
    kt_assert_eq!(conn.state(), TcpCtState::Established);
    kt_assert_eq!(conn.other(seg(SYN | ACK, 90_000, 70_001)), In);
    kt_assert_eq!(conn.state(), TcpCtState::SynRecv);
    kt_assert_eq!(conn.opener(seg(ACK, 70_001, 90_001)), In);
    kt_assert_eq!(conn.state(), TcpCtState::Established);

    // RFC 5961: it challenges the SYN, which is not the ACK of its FIN.
    let mut conn = some!(Conn::open());
    kt_assert_eq!(conn.opener(seg(FIN | ACK, 1001, 5001)), In);
    kt_assert_eq!(conn.other(seg(FIN | ACK, 5001, 1002)), In);
    kt_assert_eq!(conn.state(), TcpCtState::LastAck);
    kt_assert_eq!(conn.opener(seg(SYN, 70_000, 0)), Passed);
    kt_assert_eq!(conn.other(seg(ACK, 5002, 1002)), Passed);
    kt_assert_eq!(conn.state(), TcpCtState::LastAck);
    kt_assert_eq!(conn.opener(seg(ACK, 1002, 5002)), In);
    kt_assert_eq!(conn.state(), TcpCtState::TimeWait);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tcp_gets_back_in_step);

/// RFC 9293, 3.5: both sides open the connection at once.
fn ct_tcp_simultaneous_open() -> TestResult {
    let mut conn = some!(Conn::begin(seg(SYN, 1000, 0)));
    // Which is noted, though a SYN alone does not keep the entry.
    kt_assert_eq!(conn.other(seg(SYN, 5000, 0)), Passed);
    kt_assert_eq!(conn.state(), TcpCtState::SynSent2);
    kt_assert_eq!(conn.opener(seg(SYN | ACK, 1000, 5001)), In);
    kt_assert_eq!(conn.state(), TcpCtState::SynRecv);
    kt_assert_eq!(conn.other(seg(SYN | ACK, 5000, 1001)), Passed);
    kt_assert_eq!(conn.other(seg(ACK, 5001, 1001)), In);
    kt_assert_eq!(conn.state(), TcpCtState::Established);
    kt_assert!(conn.flow.lock().assured);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tcp_simultaneous_open);
