// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (__tcp_transmit_skb, __tcp_retransmit_skb),
// include/net/tcp.h (tcp_segs_in), net/ipv4/tcp_input.c (tcp_rcv_nxt_update),
// net/ipv4/tcp_timer.c (tcp_update_rto_stats), net/ipv4/tcp.c (tcp_get_info) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The segments and bytes that a connection with another host has sent and received, and what
//! else TCP_INFO tells of its past.

use narf_lib::tcb_arena::TcbBox;
use narf_scheduler::narf_time::{cycles_to_ns, monotonic_ns, now_cycles};

use super::core::{ended, info_of, lookup_tcb, send_mss, Tcb, TcpInfoSnapshot};
use super::delack::rcv_mss;
use super::snmp::segments;
use super::state_machine::TcpState;

/// The counts of a connection, under their names in `struct tcp_sock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Traffic {
    segs_out: u32,
    segs_in: u32,
    data_segs_out: u32,
    data_segs_in: u32,
    bytes_sent: u64,
    bytes_retrans: u64,
    /// `bytes_received` up to the sequence number `counted`, or to the peer's SYN.
    bytes_received: u64,
    counted: Option<u32>,
    /// When the first segment came in, 0 before.
    opened_ns: u64,
    /// When the connection opened, 0 before.
    connected_ns: u64,
    /// How many segments the one that is handled now was joined from.
    joined: u32,
    rcv_ooopack: u32,
    total_rto: u32,
    total_rto_recoveries: u32,
    total_rto_time_ms: u64,
    /// `rto_stamp`, in nanoseconds: 0 but while a timeout is not repaired.
    rto_since_ns: u64,
}

/// `struct tcp_info`, as far as it is here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub last_data_sent_ms: u32,
    pub last_data_recv_ms: u32,
    pub last_ack_recv_ms: u32,
    pub rcv_rtt_us: u32,
    /// Bytes a second, all ones for no limit.
    pub pacing_rate: u64,
    pub max_pacing_rate: u64,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub segs_out: u32,
    pub segs_in: u32,
    pub min_rtt_us: u32,
    pub data_segs_in: u32,
    pub data_segs_out: u32,
    pub delivered: u32,
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    pub delivery_rate: u64,
    pub is_app_limited: bool,
    /// How long it was busy, and of that how long the window and the send buffer limited it.
    pub waited_us: [u64; 3],
    /// Segments on the way that the peer has past a gap, that are lost, that were resent.
    pub marked: [u32; 3],
    pub dsack_dups: u32,
    pub reord_seen: u32,
    pub rcv_ooopack: u32,
    /// How often a timeout changed the transmit hash.
    pub rehash: u32,
    pub total_rto: u16,
    pub total_rto_recoveries: u16,
    pub total_rto_time_ms: u32,
}

/// `__tcp_transmit_skb`: `t` sends a frame with `len` bytes of data, which the device cuts
/// with `mss`. With `again` it was sent before.
// Not part of the frame of its caller, below which a transmission nests deeply.
#[inline(never)]
pub(super) fn sent(t: &mut Tcb, len: usize, mss: Option<u16>, again: bool) {
    // The SYN-ACK of a listener is one of the request (`tcp_make_synack`).
    if t.in_syn_queue {
        return;
    }
    let count = segments(len, mss);
    let traffic = &mut t.traffic;
    traffic.segs_out = traffic.segs_out.wrapping_add(count);
    if len != 0 {
        traffic.data_segs_out = traffic.data_segs_out.wrapping_add(count);
        traffic.bytes_sent += len as u64;
    }
    if again {
        traffic.bytes_retrans += len as u64;
    }
}

/// `tcp_segs_in`: a segment with `len` bytes of data comes in for `t`, or several that the
/// device or GRO has joined.
pub(super) fn received(t: &mut Tcb, len: usize) {
    let mss = match len > usize::from(t.opts.our_mss) {
        true => u16::try_from(rcv_mss(t)).ok(),
        false => None,
    };
    let count = segments(len, mss);
    let bytes = bytes_received(t);
    if t.traffic.opened_ns == 0 {
        t.traffic.opened_ns = monotonic_ns();
        // The SYN that a listener took.
        t.traffic.segs_in = u32::from(t.in_syn_queue);
    }
    t.traffic.joined = count;
    t.traffic.segs_in = t.traffic.segs_in.wrapping_add(count);
    if len != 0 {
        t.traffic.data_segs_in = t.traffic.data_segs_in.wrapping_add(count);
    }
    if knows_peer(t) {
        t.traffic.bytes_received = bytes;
        t.traffic.counted = Some(t.rcv_nxt);
    }
}

/// `tcp_data_queue_ofo`: the segment that is handled now lies past a gap.
pub(super) fn out_of_order(t: &mut Tcb) {
    let count = t.traffic.joined.max(1);
    t.traffic.rcv_ooopack = t.traffic.rcv_ooopack.wrapping_add(count);
}

/// `tcp_update_rto_stats`: a timeout, before `rto_count` counts it. What waits for the peer's
/// ACK of a SYN-ACK waits since the SYN (`tcp_create_openreq_child`).
pub(super) fn timed_out(t: &mut Tcb) {
    if t.rto_count == 0 {
        t.traffic.total_rto_recoveries += 1;
        t.traffic.rto_since_ns = match (t.state, t.traffic.opened_ns) {
            (TcpState::SynReceived, opened) if opened != 0 => opened,
            _ => monotonic_ns(),
        };
    }
    t.traffic.total_rto += 1;
}

/// `tcp_update_rto_time`: what a timeout found lost is repaired.
pub(super) fn recovered(t: &mut Tcb) {
    t.traffic.total_rto_time_ms = rto_time_ms(&t.traffic, monotonic_ns());
    t.traffic.rto_since_ns = 0;
}

/// The connection opened.
pub(super) fn connected(t: &mut Tcb) {
    t.traffic.connected_ns = monotonic_ns();
}

/// What `tcp_get_info` gives at `now` (nanoseconds) for the milliseconds since something that
/// did not happen yet: `tcp_jiffies32` less 0. Jiffies start five minutes before they wrap
/// (`INITIAL_JIFFIES`).
pub fn since_never_ms(now: u64) -> u32 {
    const INITIAL_MS: u32 = 300_000;
    ((now / 1_000_000) as u32).wrapping_sub(INITIAL_MS)
}

/// How long timeouts took until `now`, with one that is not repaired.
fn rto_time_ms(traffic: &Traffic, now: u64) -> u64 {
    let current = match traffic.rto_since_ns {
        0 => 0,
        since => now.saturating_sub(since) / 1_000_000,
    };
    traffic.total_rto_time_ms + current
}

/// Whether the SYN of the peer has come.
fn knows_peer(t: &Tcb) -> bool {
    !matches!(t.state, TcpState::SynSent | TcpState::Listen)
}

/// `tcp_rcv_nxt_update`: the bytes that came in in order, and the FIN.
fn bytes_received(t: &Tcb) -> u64 {
    if !knows_peer(t) {
        return 0;
    }
    let counted = t.traffic.counted.unwrap_or(t.irs.wrapping_add(1));
    t.traffic.bytes_received + u64::from(t.rcv_nxt.wrapping_sub(counted))
}

/// What `tcp_get_info` tells of a connection that is over, while the socket that had it is
/// open.
#[derive(Clone, Copy, Debug)]
pub(super) struct Ended {
    pub(super) tcp: TcpInfoSnapshot,
    seen: Info,
    at_ns: u64,
}

impl Ended {
    /// `tcp_done`: `t` ends now.
    // Not part of the frame of its caller, which a received segment can reach.
    #[inline(never)]
    pub(super) fn new(t: &mut Tcb) -> TcbBox<Self> {
        super::delivery::over(t);
        // `tcp_write_queue_purge`.
        let tcp = TcpInfoSnapshot {
            unacked: 0,
            backoff: 0,
            ..info_of(t)
        };
        TcbBox::new(Self {
            tcp,
            seen: of(t),
            at_ns: monotonic_ns(),
        })
    }

    /// Everything stays but for the times since the last segments.
    fn now(&self) -> Info {
        let since = monotonic_ns().saturating_sub(self.at_ns) / 1_000_000;
        let since = u32::try_from(since).unwrap_or(u32::MAX);
        let mut seen = self.seen;
        for ms in [
            &mut seen.last_data_sent_ms,
            &mut seen.last_data_recv_ms,
            &mut seen.last_ack_recv_ms,
        ] {
            *ms = ms.saturating_add(since);
        }
        seen
    }
}

/// `tcp_get_info` of connection `id`, or of the one that its socket had.
pub fn info(id: u32) -> Option<Info> {
    match lookup_tcb(id) {
        Some(arc) => Some(of(&arc.lock())),
        None => ended(id).map(|last| last.now()),
    }
}

/// The same of `t`, which the caller has locked.
pub(super) fn of(t: &Tcb) -> Info {
    let traffic = &t.traffic;
    let ms = |ns: u64| u32::try_from(ns / 1_000_000).unwrap_or(u32::MAX);
    let now = monotonic_ns();
    let since = |cycles: u64| match cycles {
        0 => since_never_ms(now),
        then => ms(cycles_to_ns(now_cycles().wrapping_sub(then))),
    };
    // `lsndtime` starts when the connection opens (`tcp_finish_connect`,
    // `tcp_create_openreq_child`).
    let last_data_sent_ms = match t.usage.sent_ns().max(traffic.connected_ns) {
        0 => since_never_ms(now),
        then => ms(now.saturating_sub(then)),
    };
    // `tcp_min_rtt` before the first sample is all ones.
    let min_rtt_us = match t.rtt.min_rtt_ns {
        0 => u64::MAX,
        ns => ns / 1000,
    };
    Info {
        last_data_sent_ms,
        last_data_recv_ms: since(t.last_data_cycles),
        last_ack_recv_ms: since(t.last_progress_cycles),
        rcv_rtt_us: t.rcv_space.rtt_us8 >> 3,
        pacing_rate: t.pacing_rate,
        max_pacing_rate: t.max_pacing_rate,
        bytes_acked: t.bytes_acked,
        bytes_received: bytes_received(t),
        segs_out: traffic.segs_out,
        segs_in: traffic.segs_in,
        min_rtt_us: u32::try_from(min_rtt_us).unwrap_or(u32::MAX),
        data_segs_in: traffic.data_segs_in,
        data_segs_out: traffic.data_segs_out,
        delivered: t.loss.delivered,
        bytes_sent: traffic.bytes_sent,
        bytes_retrans: traffic.bytes_retrans,
        delivery_rate: t.delivery.rate(send_mss(t)),
        is_app_limited: t.delivery.is_app_limited(),
        waited_us: t.delivery.times_us(now),
        marked: super::recovery::marked_segments(t),
        dsack_dups: t.loss.dsack_dups,
        reord_seen: t.rack.reord_seen,
        rcv_ooopack: traffic.rcv_ooopack,
        rehash: t.txhash.timeouts,
        total_rto: traffic.total_rto as u16,
        total_rto_recoveries: traffic.total_rto_recoveries as u16,
        total_rto_time_ms: rto_time_ms(traffic, now) as u32,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::super::core::{__install_test_tcb, __with_tcb_mut, remove_tcb};
    use super::super::retransmit::OutSeg;
    use super::*;

    /// `tcp_update_rto_stats`, `sacked_out`, `lost_out`, `retrans_out`: what went wrong with
    /// the segments of a connection.
    fn a_connection_counts_what_went_wrong() -> TestResult {
        let (here, there) = ([10, 0, 135, 1], [10, 0, 135, 2]);
        let id = __install_test_tcb(here, 40_421, there, 80, TcpState::Established);
        let seen = __with_tcb_mut(id, |t| {
            // Three segments: one has arrived past a gap, two are lost, one was resent.
            for (nr, (sacked, lost, resent)) in [
                (false, true, true),
                (false, true, false),
                (true, false, false),
            ]
            .into_iter()
            .enumerate()
            {
                t.retx_queue.push_back(OutSeg {
                    seq: t.snd_una.wrapping_add(100 * nr as u32),
                    len: 100,
                    segs: 1,
                    seglen: 100,
                    sent_at_cycles: now_cycles(),
                    spread_cycles: 0,
                    retransmitted: resent,
                    lost,
                    resent,
                    sacked,
                    flags: 0,
                    delivered: 0,
                    mark: Default::default(),
                });
            }
            // A timeout that comes twice, and another one after it was repaired.
            for rto_count in [0, 1, 0] {
                t.rto_count = rto_count;
                timed_out(t);
                if rto_count == 1 {
                    recovered(t);
                }
            }
            t.traffic.joined = 3;
            out_of_order(t);
            (of(t), t.traffic.rto_since_ns)
        });
        remove_tcb(id);
        let Some((info, since)) = seen else {
            return TestResult::Fail("setup: no connection");
        };
        kt_assert_eq!(info.marked, [1, 2, 1]);
        kt_assert_eq!((info.total_rto, info.total_rto_recoveries), (3, 2));
        kt_assert_eq!(info.rcv_ooopack, 3);
        kt_assert!(since != 0, "the last timeout is not repaired");
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/traffic", a_connection_counts_what_went_wrong);

    /// `lsndtime`, `lrcvtime`, `rcv_tstamp`: a connection that sent nothing counts from when
    /// it opened, and one that is not open from the start of the clock.
    fn a_connection_that_sent_nothing_counts_from_its_opening() -> TestResult {
        fn times(t: &Tcb) -> [u32; 3] {
            let info = of(t);
            [
                info.last_data_sent_ms,
                info.last_data_recv_ms,
                info.last_ack_recv_ms,
            ]
        }
        let (here, there) = ([10, 0, 139, 1], [10, 0, 139, 2]);
        let id = __install_test_tcb(here, 40_451, there, 80, TcpState::SynSent);
        let before = since_never_ms(monotonic_ns());
        let seen = __with_tcb_mut(id, |t| {
            (t.last_data_cycles, t.last_progress_cycles) = (0, 0);
            let closed = times(t);
            // A segment came long before the last ACK of the handshake.
            t.traffic.opened_ns = 1;
            super::super::keepalive::connected(t);
            let open = times(t);
            t.traffic.connected_ns = monotonic_ns().saturating_sub(5_000_000_000).max(1);
            let later = times(t);
            super::super::rate::sent(t, true);
            (closed, open, later, times(t))
        });
        let after = since_never_ms(monotonic_ns());
        remove_tcb(id);
        let Some((closed, open, later, sent)) = seen else {
            return TestResult::Fail("setup: no connection");
        };
        let span = after.wrapping_sub(before);
        kt_assert!(
            closed.iter().all(|ms| ms.wrapping_sub(before) <= span),
            "a connection that is not open does not count from the start"
        );
        kt_assert!(
            open[..2].iter().all(|ms| *ms <= span),
            "an open connection does not count from its opening"
        );
        kt_assert!(
            later[0] > span && later[0] <= 5_000 + span,
            "the time without data is not that since the opening"
        );
        kt_assert!(sent[0] <= span, "data that was sent does not count");
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/traffic",
        a_connection_that_sent_nothing_counts_from_its_opening
    );
}
