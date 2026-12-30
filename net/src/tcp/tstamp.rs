// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TCP's half of `SO_TIMESTAMPING` (Linux net/ipv4/tcp.c, tcp_input.c,
//! tcp_offload.c):
//!
//! - `tcp_tx_timestamp`: the last byte a `sendmsg` queued keys the request
//!   (`tskey = seq + len - 1`, `txstamp_ack` for `SOF_TIMESTAMPING_TX_ACK`);
//! - the request travels with the bytes it keys: Linux keeps it on the skb
//!   holding that byte when it is split (`tcp_fragment_tstamp`) or
//!   segmented (`tcp_gso_tstamp`), so here every transmission of the
//!   segment holding the key byte carries it (SCHED and SND stamps per
//!   transmission, retransmissions included);
//! - `tcp_ack_tstamp`: the cumulative ACK that covers the key reports
//!   `SCM_TSTAMP_ACK` once, and the request ends with the skb;
//! - `tcp_get_timestamping_opt_stats`;
//! - receive: every segment's arrival time and hardware stamp
//!   (`TCP_SKB_CB(skb)->has_rxtstamp`); a read reports those of the last
//!   segment it copied from (`tcp_update_recv_tstamps`).
//!
//! NARF's send queue is a byte buffer, not a list of skbs: two requests whose
//! keys a single transmitted segment holds share it as two `tcp_tx_timestamp`
//! calls on one tail skb do (the flags add up, the newer key stays).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbQueue;

use super::core::Tcb;
use crate::sock_tstamp::{
    self as ts, Reported, SockTstamp, Sockcm, StatsFn, TcpOptStats, TcpTsMark, TxReq,
};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;

/// Requests a connection keeps (unacknowledged `sendmsg` calls that asked
/// for timestamps); the oldest go first past it.
const MAX_MARKS: usize = 4096;
/// Receive timestamps a connection keeps for unread data.
const MAX_RX_STAMPS: usize = 1024;

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn seq_leq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

/// A connection's timestamping state.
#[derive(Debug, Default)]
pub struct TcpTstamp {
    /// Requests by key, oldest first.
    marks: TcbQueue<TcpTsMark>,
    /// `(seq, end_seq, skb->tstamp, hwtstamp)` of received segments, in
    /// arrival order.
    rx: TcbQueue<(u32, u32, i64, Option<u64>)>,
    /// The socket asked for receive timestamps (`SO_TIMESTAMP*`, or
    /// `SO_TIMESTAMPING` reporting or receive flags): Linux's
    /// `net_enable_timestamp` stamps arrivals only once some socket wants
    /// them, so a connection that never asks keeps no stamps.
    rx_enabled: bool,
    /// The TTL or hop limit of the segment that is handled now.
    ttl: u8,
}

/// A segment comes in for `t` with the TTL or hop limit `ttl`.
pub(crate) fn arrived(t: &mut Tcb, ttl: u8) {
    if let Some(st) = t.tstamp.as_mut() {
        st.ttl = ttl;
    }
}

/// `tcp_get_timestamping_opt_stats(sk, orig_skb, ack_skb)` from the
/// connection's state, and from what is `reported` of the two packets.
#[must_use]
pub fn opt_stats(t: &Tcb, reported: Reported) -> TcpOptStats {
    let write_seq = t
        .send_buf
        .unacked_head_seq
        .wrapping_add(t.send_buf.len() as u32);
    let mss = t.cong.mss.max(1);
    let seen = super::traffic::of(t);
    TcpOptStats {
        busy_us: seen.waited_us[0],
        rwnd_limited_us: seen.waited_us[1],
        sndbuf_limited_us: seen.waited_us[2],
        data_segs_out: seen.data_segs_out.into(),
        delivery_rate: seen.delivery_rate,
        delivery_rate_app_limited: seen.is_app_limited.into(),
        min_rtt_us: seen.min_rtt_us,
        delivered: seen.delivered,
        bytes_sent: seen.bytes_sent,
        bytes_retrans: seen.bytes_retrans,
        dsack_dups: seen.dsack_dups,
        reord_seen: seen.reord_seen,
        timeout_rehash: seen.rehash as u16,
        rehash: seen.rehash,
        total_retrans: u64::from(t.total_retrans),
        pacing_rate: t.pacing_rate,
        snd_cwnd: t.cong.cwnd / mss,
        reordering: t.rack.reordering,
        recur_retrans: t.rto_count.min(u32::from(u8::MAX)) as u8,
        snd_ssthresh: if t.cong.ssthresh == u32::MAX {
            // `TCP_INFINITE_SSTHRESH`.
            0x7fff_ffff
        } else {
            t.cong.ssthresh / mss
        },
        sndq_size: (write_seq.wrapping_sub(t.snd_una) as i32).max(0) as u32,
        ca_state: t.loss.ca_state as u8,
        srtt_us: (t.rtt.srtt_ns / 1_000).min(u64::from(u32::MAX)) as u32,
        bytes_notsent: (write_seq.wrapping_sub(t.snd_nxt) as i32).max(0) as u32,
        edt_ns: reported.edt_ns,
        ack_ttl: reported.ack_ttl,
        // No ECN.
        delivered_ce: 0,
    }
}

/// The connection's statistics source for its reports.
fn stats_fn(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> StatsFn {
    let weak: TcbWeak<IrqSafeSpinLock<Tcb>> = TcbArc::downgrade(arc);
    StatsFn(Arc::new(move |reported| match weak.upgrade() {
        Some(arc) => opt_stats(&arc.lock(), reported).encode(),
        None => TcpOptStats::default().encode(),
    }))
}

/// `tcp_tx_timestamp(sk, sockc)`: `sendmsg` queued bytes through
/// `last_byte_seq`; the request keys on that byte.
pub(crate) fn tcp_tx_timestamp(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    t: &mut Tcb,
    sk: &Arc<SockTstamp>,
    sockc: &Sockcm,
    last_byte_seq: u32,
) {
    let Some(req) = TxReq::tcp_tx_timestamp(sk, sockc, last_byte_seq) else {
        return;
    };
    let req = req.with_stats(stats_fn(arc));
    let st = t.tstamp.get_or_insert_with(Default::default);
    if st.marks.len() >= MAX_MARKS {
        st.marks.pop_front();
    }
    st.marks.push_back(TcpTsMark {
        req,
        payload: Vec::new(),
    });
}

/// The request the segment `[seq, seq + payload.len())` carries: that of
/// the key it holds (with several, they merge into the newest). The
/// segment's bytes become what an `SCM_TSTAMP_ACK` report of a
/// non-`OPT_TSONLY` socket returns. It is to leave at `edt_ns`.
pub(crate) fn segment_tstamp(t: &mut Tcb, seq: u32, payload: &[u8], edt_ns: u64) -> Option<TxReq> {
    let st = t.tstamp.as_mut()?;
    if payload.is_empty() || st.marks.is_empty() {
        return None;
    }
    let end = seq.wrapping_add(payload.len() as u32);
    let mut req: Option<TxReq> = None;
    let mut first = None;
    for (i, m) in st.marks.iter().enumerate() {
        let key = m.req.tskey();
        if seq_leq(seq, key) && seq_lt(key, end) {
            first.get_or_insert(i);
            match &mut req {
                Some(r) => r.merge(&m.req),
                None => req = Some(m.req.clone()),
            }
        }
    }
    let first = first?;
    let mut req = req?;
    req.leaves_at(edt_ns);
    // The merged request replaces those it absorbed.
    st.marks
        .retain(|m| !(seq_leq(seq, m.req.tskey()) && seq_lt(m.req.tskey(), end)));
    let at = first.min(st.marks.len());
    // Linux clones the skb. Without memory for the bytes the report has none.
    let mut copy = Vec::new();
    if copy.try_reserve_exact(payload.len()).is_ok() {
        copy.extend_from_slice(payload);
    }
    st.marks.insert(
        at,
        TcpTsMark {
            req: req.clone(),
            payload: copy,
        },
    );
    (req.wants_tx()).then_some(req)
}

/// The requests that an ACK ended, and its TTL or hop limit.
#[derive(Debug, Default)]
pub(crate) struct Acked {
    pub(crate) marks: TcbQueue<TcpTsMark>,
    ttl: u8,
}

/// `tcp_clean_rtx_queue` → `tcp_ack_tstamp` for the cumulative ACK that
/// moved `snd_una` from `prior_snd_una` to `snd_una`: the requests whose key
/// it covered end; those that asked for `SCM_TSTAMP_ACK` come back for
/// [`ts::tcp_ack_tstamp`] once the lock is dropped.
pub(crate) fn ack_tstamps(t: &mut Tcb, prior_snd_una: u32, snd_una: u32) -> Acked {
    let mut acked = Acked::default();
    let Some(st) = t.tstamp.as_mut() else {
        return acked;
    };
    acked.ttl = st.ttl;
    while let Some(m) = st.marks.front() {
        let key = m.req.tskey();
        if !seq_lt(key, snd_una) {
            break;
        }
        let m = st.marks.pop_front().expect("front");
        // `!before(tskey, prior_snd_una) && before(tskey, snd_una)`.
        if !seq_lt(key, prior_snd_una) && m.req.wants_ack() {
            acked.marks.push_back(m);
        }
    }
    acked
}

/// Report the `SCM_TSTAMP_ACK` timestamps [`ack_tstamps`] returned.
pub(crate) fn report_acked(acked: Acked) {
    for m in &acked.marks {
        ts::tcp_ack_tstamp(m, acked.ttl);
    }
}

/// A received segment `[seq, seq + len)` queued for the reader, stamped
/// now and with the driver's hardware stamp of the frame being delivered.
pub(crate) fn note_rx(t: &mut Tcb, seq: u32, len: usize) {
    if len == 0 {
        return;
    }
    let Some(st) = t.tstamp.as_mut().filter(|s| s.rx_enabled) else {
        return;
    };
    if st.rx.len() >= MAX_RX_STAMPS {
        st.rx.pop_front();
    }
    st.rx.push_back((
        seq,
        seq.wrapping_add(len as u32),
        ts::now_real_ns(),
        ts::current_rx_hwtstamp(),
    ));
}

impl TcpTstamp {
    /// Receive timestamps are being kept.
    #[must_use]
    pub fn rx_enabled(&self) -> bool {
        self.rx_enabled
    }
}

/// Start (or stop) keeping receive timestamps for the connection.
pub(crate) fn set_rx_enabled(t: &mut Tcb, on: bool) {
    match t.tstamp.as_mut() {
        Some(st) => {
            st.rx_enabled = on;
            if !on {
                st.rx.clear();
            }
        }
        None if on => {
            t.tstamp = Some(alloc::boxed::Box::new(TcpTstamp {
                rx_enabled: true,
                ..TcpTstamp::default()
            }));
        }
        None => {}
    }
}

/// The timestamps of the segment holding `last_byte`, the last byte a read
/// copied (`tcp_update_recv_tstamps`); a consuming read (`copied_to`, the
/// new `copied_seq`) forgets the segments wholly read.
pub(crate) fn rx_tstamp(
    t: &mut Tcb,
    last_byte: u32,
    copied_to: Option<u32>,
) -> Option<(i64, Option<u64>)> {
    let st = t.tstamp.as_mut()?;
    // The newest arrival holding the byte: a retransmission that refilled
    // a hole is the skb the reader copies from.
    let found = st
        .rx
        .iter()
        .rev()
        .find(|(seq, end, _, _)| seq_leq(*seq, last_byte) && seq_lt(last_byte, *end))
        .map(|&(_, _, sw, hw)| (sw, hw));
    if let Some(copied) = copied_to {
        st.rx.retain(|(_, end, _, _)| seq_lt(copied, *end));
    }
    found
}
