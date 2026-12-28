// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The TCP tracker, segment by segment.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::SharedRegistryLock;
use narf_lib::sysctl::conntrack::{timeout_ns, INITIAL};

use super::conntrack::tcp::{self, Segment, TcpTrack, ACK, FIN, RST, SYN};
use super::conntrack::{Conntrack, ConntrackEntry, Outcome, TcpCtState};
use super::tests::Changed;
use super::Tuple;

const SECOND: u64 = 1_000_000_000;
/// Window scaling by 7.
const SCALE: &[u8] = &[3, 3, 7, 1];
/// SACK permitted.
const SACK_PERM: &[u8] = &[4, 2, 1, 1];

/// The header of a segment, and how much data it carries.
#[derive(Clone, Copy)]
struct Seg<'a> {
    flags: u8,
    seq: u32,
    ack: u32,
    window: u16,
    options: &'a [u8],
    len: usize,
}

/// A segment without data, of a window of 1000.
fn seg(flags: u8, seq: u32, ack: u32) -> Seg<'static> {
    Seg {
        flags,
        seq,
        ack,
        window: 1000,
        options: &[],
        len: 0,
    }
}

impl<'a> Seg<'a> {
    fn data(self, len: usize) -> Self {
        Self { len, ..self }
    }

    fn window(self, window: u16) -> Self {
        Self { window, ..self }
    }

    fn options<'b>(self, options: &'b [u8]) -> Seg<'b>
    where
        'a: 'b,
    {
        Seg { options, ..self }
    }

    fn bytes(&self) -> Vec<u8> {
        let header = 20 + self.options.len();
        let mut bytes = alloc::vec![0u8; header + self.len];
        bytes[4..8].copy_from_slice(&self.seq.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.ack.to_be_bytes());
        bytes[12] = (header as u8 / 4) << 4;
        bytes[13] = self.flags;
        bytes[14..16].copy_from_slice(&self.window.to_be_bytes());
        bytes[20..header].copy_from_slice(self.options);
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
    flow: Arc<SharedRegistryLock<ConntrackEntry>>,
    now: u64,
}

impl Conn {
    /// A connection that begins with `first`, after which it was tracked.
    fn begin(first: Seg<'_>) -> Option<Self> {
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

    /// One that was opened, with these options from either side.
    fn open(ours: &[u8], theirs: &[u8]) -> Option<Self> {
        let mut conn = Self::begin(seg(SYN, 1000, 0).options(ours))?;
        let answered = conn.other(seg(SYN | ACK, 5000, 1001).options(theirs)) == In;
        let opened = conn.opener(seg(ACK, 1001, 5001)) == In;
        (answered && opened && conn.flow.lock().assured).then_some(conn)
    }

    fn take(&mut self, segment: Seg<'_>, reply: bool) -> Took {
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
    fn opener(&mut self, segment: Seg<'_>) -> Took {
        self.take(segment, false)
    }

    /// One from the other side.
    fn other(&mut self, segment: Seg<'_>) -> Took {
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

/// `tcp_in_window`: a segment out of the window is invalid, and neither moves
/// the connection nor keeps it alive.
fn ct_tcp_out_of_window_is_invalid() -> TestResult {
    let mut conn = some!(Conn::open(&[], &[]));
    kt_assert_eq!(conn.opener(seg(ACK, 1001, 5001).data(500)), In);
    kt_assert_eq!(conn.other(seg(ACK, 5001, 1501)), In);
    let expires = conn.flow.lock().expires_at_ns;
    for (segment, reply) in [
        // Past what the window lets it send, by more than another window.
        (seg(ACK, 9000, 5001).data(100), false),
        (seg(FIN | ACK, 9000, 5001), false),
        (seg(ACK, 60_000, 1501).data(100), true),
        // An ACK of what was never sent.
        (seg(ACK, 5001, 1502), true),
        (seg(ACK, 1501, 9000), false),
        // No flags that make sense.
        (seg(FIN, 1501, 0), false),
        (seg(0, 1501, 0), false),
        (seg(SYN | FIN | ACK, 1501, 5001), false),
        // SYN/ACK from the side that opened the connection.
        (seg(SYN | ACK, 1501, 5001), false),
    ] {
        kt_assert_eq!(conn.take(segment, reply), Invalid);
        kt_assert_eq!(conn.state(), TcpCtState::Established);
        kt_assert_eq!(conn.flow.lock().expires_at_ns, expires);
    }
    // Data that was acknowledged long ago, sent again.
    let mut long = some!(Conn::open(&[], &[]));
    for n in 0..8 {
        let from = 1001 + n * 500;
        kt_assert_eq!(long.opener(seg(ACK, from, 5001).data(500)), In);
        kt_assert_eq!(long.other(seg(ACK, 5001, from + 500)), In);
    }
    kt_assert_eq!(long.opener(seg(ACK, 1001, 5001).data(500)), Passed);
    // A little more than the window allows, as some send it.
    kt_assert_eq!(conn.opener(seg(ACK, 2502, 5001).data(100)), Passed);

    let _liberal = Changed::to(&INITIAL.tcp_be_liberal, 1);
    kt_assert_eq!(conn.opener(seg(ACK, 9000, 5001).data(100)), In);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tcp_out_of_window_is_invalid);

/// RFC 7323: the window is scaled when both sides sent the option, but for
/// that of the SYNs.
fn ct_tcp_scales_windows() -> TestResult {
    let far = seg(ACK, 101_001, 5001).data(1000);
    let mut conn = some!(Conn::open(SCALE, SCALE));
    kt_assert_eq!(conn.opener(far), Invalid);
    kt_assert_eq!(conn.other(seg(ACK, 5001, 1001)), In);
    kt_assert_eq!(conn.opener(far), In);
    for (ours, theirs) in [(SCALE, &[][..]), (&[][..], SCALE)] {
        let mut conn = some!(Conn::open(ours, theirs));
        kt_assert_eq!(conn.other(seg(ACK, 5001, 1001)), In);
        kt_assert_eq!(conn.opener(far), Invalid);
    }
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tcp_scales_windows);

/// `tcp_sack`: a SACK block counts as an acknowledgement of what is in it.
fn ct_tcp_holds_sack_to_what_was_sent() -> TestResult {
    let block = |right: u32| {
        let mut option = [1, 1, 5, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        option[4..8].copy_from_slice(&1101u32.to_be_bytes());
        option[8..].copy_from_slice(&right.to_be_bytes());
        option
    };
    let mut conn = some!(Conn::open(SACK_PERM, SACK_PERM));
    kt_assert_eq!(conn.opener(seg(ACK, 1101, 5001).data(100)), In);
    let ack = seg(ACK, 5001, 1001);
    kt_assert_eq!(conn.other(ack.options(&block(1201))), In);
    kt_assert_eq!(conn.other(ack.options(&block(1301))), Invalid);
    // It is not looked at where it was not agreed on.
    let mut conn = some!(Conn::open(&[], &[]));
    kt_assert_eq!(conn.other(ack.options(&block(1301))), In);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_tcp_holds_sack_to_what_was_sent
);

/// RFC 5961: a RST ends the connection where the peer expects the next
/// segment. Elsewhere in the window it may be answered with a challenge, and
/// below it is none.
fn ct_tcp_checks_resets() -> TestResult {
    let mut conn = some!(Conn::open(&[], &[]));
    kt_assert_eq!(conn.other(seg(ACK, 5001, 1001)), In);
    kt_assert_eq!(conn.opener(seg(RST, 900, 0)), Invalid);
    kt_assert_eq!(conn.state(), TcpCtState::Established);
    kt_assert_eq!(conn.opener(seg(RST, 1100, 0)), In);
    kt_assert_eq!(conn.state(), TcpCtState::Established);
    // It is over unless the challenge comes.
    kt_assert_eq!(conn.idle(), timeout_ns(&INITIAL.tcp_close));
    {
        let _ignore = Changed::to(&INITIAL.tcp_ignore_invalid_rst, 1);
        kt_assert_eq!(conn.opener(seg(RST, 900, 0)), In);
    }
    kt_assert_eq!(conn.opener(seg(RST, 1001, 0)), In);
    kt_assert_eq!(conn.state(), TcpCtState::Close);

    // A refused connection leaves nothing behind.
    let mut refused = some!(Conn::begin(seg(SYN, 1000, 0)));
    kt_assert_eq!(refused.other(seg(RST | ACK, 0, 1001)), Last);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tcp_checks_resets);

/// The tracker may be out of step with the two sides: a SYN in a connection is
/// let through, and what answers it says who was right.
fn ct_tcp_gets_back_in_step() -> TestResult {
    // The peer agrees to begin anew.
    let mut conn = some!(Conn::open(&[], &[]));
    kt_assert_eq!(conn.opener(seg(SYN, 70_000, 0).options(SCALE)), Passed);
    kt_assert_eq!(conn.state(), TcpCtState::Established);
    kt_assert_eq!(conn.other(seg(SYN | ACK, 90_000, 70_001)), In);
    kt_assert_eq!(conn.state(), TcpCtState::SynRecv);
    kt_assert_eq!(conn.opener(seg(ACK, 70_001, 90_001)), In);
    kt_assert_eq!(conn.state(), TcpCtState::Established);

    // RFC 5961: it challenges the SYN, which is not the ACK of its FIN.
    let mut conn = some!(Conn::open(&[], &[]));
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

/// The timeouts of a connection that does not get on: data that was not
/// acknowledged, a closed window, the same ACK again and again, and an end
/// that the tracker did not see.
fn ct_tcp_stuck_connections_end_sooner() -> TestResult {
    let own = &INITIAL;
    let established = timeout_ns(&own.tcp_established);
    // Each with a value of its own, to tell them apart.
    let _retrans = Changed::to(&own.tcp_timeout_max_retrans, 200);
    let retrans = 200 * SECOND;
    let unacknowledged = timeout_ns(&own.tcp_unacknowledged);

    let mut conn = some!(Conn::open(&[], &[]));
    kt_assert_eq!(conn.idle(), established);
    kt_assert_eq!(conn.opener(seg(ACK, 1001, 5001).data(100)), In);
    kt_assert_eq!(conn.idle(), unacknowledged);
    kt_assert_eq!(conn.other(seg(ACK, 5001, 1101)), In);
    kt_assert_eq!(conn.idle(), established);
    kt_assert_eq!(conn.other(seg(ACK, 5001, 1101).window(0)), In);
    kt_assert_eq!(conn.idle(), retrans);
    let ack = seg(ACK, 1101, 5001);
    for _ in 0..3 {
        kt_assert_eq!(conn.opener(ack), In);
        kt_assert_eq!(conn.idle(), established);
    }
    kt_assert_eq!(conn.opener(ack), In);
    kt_assert_eq!(conn.idle(), retrans);

    // A FIN from each side, out of the window.
    let mut conn = some!(Conn::open(&[], &[]));
    kt_assert_eq!(conn.opener(seg(FIN | ACK, 60_000, 5001)), Invalid);
    kt_assert!(conn.idle() > unacknowledged);
    kt_assert_eq!(conn.other(seg(FIN | ACK, 60_000, 1001)), Invalid);
    kt_assert_eq!(conn.state(), TcpCtState::Established);
    kt_assert_eq!(conn.idle(), unacknowledged);

    // One that was picked up in the middle, until both sides were seen.
    let mut conn = some!(Conn::begin(seg(ACK, 1001, 5001)));
    kt_assert_eq!(conn.state(), TcpCtState::Established);
    kt_assert_eq!(conn.idle(), retrans);
    kt_assert_eq!(conn.other(seg(ACK, 5001, 1001)), In);
    kt_assert_eq!(conn.idle(), unacknowledged);
    kt_assert!(!conn.flow.lock().assured);
    kt_assert_eq!(conn.opener(seg(ACK, 1001, 5001)), In);
    kt_assert_eq!(conn.idle(), established);
    kt_assert!(conn.flow.lock().assured);

    // A SYN sent again does not keep the entry.
    let mut conn = some!(Conn::begin(seg(SYN, 1000, 0)));
    kt_assert_eq!(conn.opener(seg(SYN, 1000, 0)), Passed);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_tcp_stuck_connections_end_sooner
);
