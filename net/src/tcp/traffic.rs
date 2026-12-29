// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (__tcp_transmit_skb, __tcp_retransmit_skb),
// include/net/tcp.h (tcp_segs_in), net/ipv4/tcp_input.c (tcp_rcv_nxt_update),
// net/ipv4/tcp.c (tcp_get_info) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The segments and bytes that a connection with another host has sent and received, and what
//! else TCP_INFO tells of its past.

use narf_scheduler::narf_time::{cycles_to_ns, monotonic_ns, now_cycles};

use super::core::{lookup_tcb, send_mss, Tcb};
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
    t.traffic.segs_in = t.traffic.segs_in.wrapping_add(count);
    if len != 0 {
        t.traffic.data_segs_in = t.traffic.data_segs_in.wrapping_add(count);
    }
    if knows_peer(t) {
        t.traffic.bytes_received = bytes;
        t.traffic.counted = Some(t.rcv_nxt);
    }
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

/// `tcp_get_info` of connection `id`.
pub fn info(id: u32) -> Option<Info> {
    let arc = lookup_tcb(id)?;
    let t = arc.lock();
    let traffic = &t.traffic;
    let ms = |ns: u64| u32::try_from(ns / 1_000_000).unwrap_or(u32::MAX);
    let now = monotonic_ns();
    // What did not happen yet counts from the first segment.
    let age = now.saturating_sub(traffic.opened_ns.max(1));
    let since = |cycles: u64| match cycles {
        0 => ms(age),
        then => ms(cycles_to_ns(now_cycles().wrapping_sub(then)).min(age)),
    };
    // `tcp_min_rtt` before the first sample is all ones.
    let min_rtt_us = match t.rtt.min_rtt_ns {
        0 => u64::MAX,
        ns => ns / 1000,
    };
    Some(Info {
        last_data_sent_ms: ms(now.saturating_sub(t.usage.sent_ns()).min(age)),
        last_data_recv_ms: since(t.last_data_cycles),
        last_ack_recv_ms: since(t.last_progress_cycles),
        rcv_rtt_us: t.rcv_space.rtt_us8 >> 3,
        pacing_rate: t.pacing_rate,
        max_pacing_rate: t.max_pacing_rate,
        bytes_acked: t.bytes_acked,
        bytes_received: bytes_received(&t),
        segs_out: traffic.segs_out,
        segs_in: traffic.segs_in,
        min_rtt_us: u32::try_from(min_rtt_us).unwrap_or(u32::MAX),
        data_segs_in: traffic.data_segs_in,
        data_segs_out: traffic.data_segs_out,
        delivered: t.loss.delivered,
        bytes_sent: traffic.bytes_sent,
        bytes_retrans: traffic.bytes_retrans,
        delivery_rate: t.delivery.rate(send_mss(&t)),
        is_app_limited: t.delivery.is_app_limited(),
        waited_us: t.delivery.times_us(now),
    })
}
