// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loss recovery: the transmit timer, giving up, tail loss probes and the
//! congestion state machine. The functions carry the names and follow the
//! logic of Linux's `net/ipv4/tcp_timer.c`, `tcp_input.c` and
//! `tcp_output.c`; they work on a locked [`Tcb`] and send nothing.
//! `tcp::core` calls them and transmits.
//!
//! ## One timer
//!
//! `retx_deadline_cycles` is `icsk_timeout` and [`LossState::timer`] is
//! `icsk_pending`: the retransmission timeout, the tail loss probe and the
//! RACK reordering timeout replace each other, they never run side by side.
//!
//! ## Units
//!
//! Windows and amounts are bytes here and segments in Linux. Where Linux
//! counts segments sent ([`LossState::undo_retrans`]) so does this.
//!
//! ## Go-back-N
//!
//! Linux marks segments lost and leaves `snd_nxt` alone. Here a timeout
//! rewinds `snd_nxt` to `snd_una` and the sender resends from there, passing
//! over what the peer SACKed; `snd_high` is Linux's `snd_nxt`.

use narf_lib::sysctl::ipv4 as sysctl;
use narf_scheduler::narf_time::{cycles_to_ns, monotonic_ns, now_cycles, ns_to_cycles};

use core::sync::atomic::Ordering;

use crate::pkt_tcp::FLAG_FIN;

use super::congestion::{seq_gt, seq_lt, LossEvent};
use super::core::{send_mss, tsval_now, Tcb};
use super::mib::{self, Mib};
use super::retransmit::{RttEstimator, RTO_INITIAL_NS, RTO_MIN_NS};
use super::sack::{SackBlock, SenderScoreboard};
use super::state_machine::TcpState;

/// `TCP_TIMEOUT_MIN_US`: the least a loss-probe or reordering timer waits.
const TIMEOUT_MIN_NS: u64 = 2_000_000;
/// One jiffy, the soonest a timer that is already due fires.
const JIFFY_NS: u64 = 1_000_000;
/// `TCP_RESOURCE_PROBE_INTERVAL` (HZ/2): how soon a retransmission the
/// local device refused is tried again.
pub(crate) const RESOURCE_PROBE_INTERVAL_NS: u64 = 500_000_000;
/// `TCP_THIN_LINEAR_RETRIES`.
const THIN_LINEAR_RETRIES: u32 = 6;
/// `TCP_INFINITE_SSTHRESH`.
const INFINITE_SSTHRESH: u32 = u32::MAX;

/// `enum tcp_ca_state`, as `tcpi_ca_state` reports it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum CaState {
    /// Nothing bad has been observed recently.
    #[default]
    Open = 0,
    /// Duplicate ACKs or SACKs, but no loss yet.
    Disorder = 1,
    /// The window is being reduced for local congestion.
    Cwr = 2,
    /// Fast recovery.
    Recovery = 3,
    /// Recovery from a retransmission timeout.
    Loss = 4,
}

/// `icsk_pending`: what the transmit timer is armed for.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum XmitTimer {
    /// `ICSK_TIME_RETRANS`.
    #[default]
    Rto,
    /// `ICSK_TIME_LOSS_PROBE`.
    LossProbe,
    /// `ICSK_TIME_REO_TIMEOUT`.
    Reo,
}

/// The loss-recovery fields of `struct tcp_sock`, under their names there.
#[derive(Copy, Clone, Debug)]
pub struct LossState {
    /// `icsk_ca_state`.
    pub ca_state: CaState,
    /// `icsk_pending`, while `retx_deadline_cycles` is set.
    pub timer: XmitTimer,
    /// `high_seq`: SND.NXT when the current state was entered.
    pub high_seq: u32,
    /// `total_rto`: timeouts of the handshake, then of the connection.
    pub total_rto: u32,
    /// `retrans_stamp`: when this recovery's first retransmission was sent,
    /// in cycles.
    pub retrans_stamp: Option<u64>,
    /// `retrans_stamp` as the timestamp value that segment carried.
    pub retrans_ts: u32,
    /// `prior_ssthresh`: what an undo restores; 0 forbids it.
    pub prior_ssthresh: u32,
    /// `prior_cwnd`.
    pub prior_cwnd: u32,
    /// `icsk_mtup` after a black hole was suspected: the segment size to
    /// stay under; 0 while probing is off.
    pub mtup_mss: u32,
    /// The route should be looked up again (`__dst_negative_advice`,
    /// `__sk_dst_reset`).
    pub route_stale: bool,
    /// The retransmission now being sent probes a closed window.
    zero_window: bool,
    /// `tlp_high_seq`: SND.NXT when a tail loss probe was sent that is not
    /// yet known to have repaired a loss or not. One probe at a time.
    pub tlp_high_seq: Option<u32>,
    /// `tlp_retrans`: that probe was a retransmission, not new data.
    pub tlp_retrans: bool,
    /// The sender is to send one segment of new data as a probe, whatever
    /// the congestion window and Nagle say.
    pub tlp_new_data: bool,
    /// `dsack_dups`: segments the peer reported as duplicates.
    pub dsack_dups: u32,
    /// `undo_marker`: SND.UNA when the recovery began, while it may still
    /// turn out to have been needless.
    pub undo_marker: Option<u32>,
    /// `undo_retrans`: this recovery's retransmissions the peer has not
    /// reported as duplicates; -1 before the first.
    pub undo_retrans: i32,
    /// `prr_delivered`, `prr_out`: bytes delivered and sent since the window
    /// reduction began (RFC 6937).
    pub prr_delivered: u32,
    pub prr_out: u32,
    /// `frto`: the timeout is not yet known to have been genuine (RFC 5682).
    pub frto: bool,
    /// F-RTO sent new data from here on; what lies below counts as lost and
    /// is not in flight.
    lost_below: Option<u32>,
    /// `TCP_NAGLE_OFF`: send small segments too.
    pub nagle_off: bool,
}

impl LossState {
    /// A connection that has sent nothing, with initial sequence number
    /// `iss`.
    pub const fn new(iss: u32) -> Self {
        Self {
            ca_state: CaState::Open,
            timer: XmitTimer::Rto,
            high_seq: iss,
            total_rto: 0,
            retrans_stamp: None,
            retrans_ts: 0,
            prior_ssthresh: 0,
            prior_cwnd: 0,
            mtup_mss: 0,
            route_stale: false,
            zero_window: false,
            tlp_high_seq: None,
            tlp_retrans: false,
            tlp_new_data: false,
            dsack_dups: 0,
            undo_marker: None,
            undo_retrans: -1,
            prr_delivered: 0,
            prr_out: 0,
            frto: false,
            lost_below: None,
            nagle_off: false,
        }
    }
}

fn stat(t: &Tcb, counter: Mib) {
    mib::inc(t.net_ns_id, counter);
}

/// Nanoseconds since cycle stamp `stamp`.
fn elapsed_ns(stamp: u64) -> u64 {
    cycles_to_ns(now_cycles().wrapping_sub(stamp))
}

/// `tp->packets_out`: unacknowledged segments.
fn packets_out(t: &Tcb) -> u32 {
    let mss = send_mss(t);
    t.retx_queue
        .iter()
        .fold(0u32, |n, r| n.saturating_add(r.len.div_ceil(mss).max(1)))
}

// ── The transmit timer ──────────────────────────────────────────────

/// `tcp_pacing_delay`: how long pacing still holds the next segment back,
/// for a connection that paces (`SK_PACING_NONE` otherwise).
fn pacing_delay_ns(t: &Tcb) -> u64 {
    if t.max_pacing_rate == u64::MAX && t.cc.pacing_rate(&t.cong).is_none() {
        return 0;
    }
    t.wstamp_ns.saturating_sub(monotonic_ns())
}

/// `inet_csk_reset_xmit_timer`: the timer now stands for `what`, due in
/// `after_ns`, at most `tcp_rto_max`.
fn reset_xmit_timer(t: &mut Tcb, what: XmitTimer, after_ns: u64) {
    let after_ns = after_ns.min(t.rtt.rto_max_ns);
    t.loss.timer = what;
    t.retx_deadline_cycles = now_cycles().wrapping_add(ns_to_cycles(after_ns)).max(1);
    t.tcp_timer_reduce();
}

/// `inet_csk_clear_xmit_timer`.
pub(crate) fn clear_xmit_timer(t: &mut Tcb) {
    t.loss.timer = XmitTimer::Rto;
    t.retx_deadline_cycles = 0;
}

/// `tcp_rto_delta_us`: how far in the future the timeout of the oldest
/// unacknowledged segment is, counted from its transmission.
fn rto_delta_ns(t: &Tcb) -> i64 {
    let rto = t.rtt.current_rto() as i64;
    match t.retx_queue.front() {
        Some(head) => {
            rto.saturating_sub(elapsed_ns(head.sent_at_cycles).min(i64::MAX as u64) as i64)
        }
        None => rto,
    }
}

/// `tcp_rearm_rto`. A probe or reordering timer that is replaced has used
/// up part of the timeout, so the rest is counted from the oldest segment's
/// transmission; otherwise the timeout starts now.
pub(crate) fn rearm_rto(t: &mut Tcb) {
    if t.retx_queue.is_empty() {
        clear_xmit_timer(t);
        return;
    }
    let mut rto = t.rtt.current_rto();
    if t.retx_deadline_cycles != 0 && t.loss.timer != XmitTimer::Rto {
        rto = rto_delta_ns(t).max(JIFFY_NS as i64) as u64;
    }
    let pacing = pacing_delay_ns(t);
    reset_xmit_timer(t, XmitTimer::Rto, rto.saturating_add(pacing));
}

/// `tcp_schedule_loss_probe`: arm the timer for a tail loss probe in two
/// round trips instead of the timeout, or at the timeout if that is sooner.
/// Whether it was armed.
fn schedule_loss_probe(t: &mut Tcb, advancing_rto: bool) -> bool {
    let early_retrans = sysctl::TCP_EARLY_RETRANS.load(Ordering::Relaxed);
    if !matches!(early_retrans, 3 | 4)
        || !t.opts.sack_active
        || !matches!(t.loss.ca_state, CaState::Open | CaState::Cwr)
        // The handshake's segments are no part of a flight.
        || matches!(t.state, TcpState::SynSent | TcpState::SynReceived)
    {
        return false;
    }
    let mut timeout = match t.rtt.valid {
        // "Add minimum RTO to account for delayed ack when there's one
        // outstanding packet."
        true if packets_out(t) == 1 => (t.rtt.srtt_ns * 2).saturating_add(t.rtt.rto_min_ns),
        true => (t.rtt.srtt_ns * 2).saturating_add(TIMEOUT_MIN_NS),
        false => RTO_INITIAL_NS,
    };
    let rto_delta = match advancing_rto {
        true => t.rtt.current_rto() as i64,
        false => rto_delta_ns(t),
    };
    if rto_delta > 0 {
        timeout = timeout.min(rto_delta as u64);
    }
    let pacing = pacing_delay_ns(t);
    reset_xmit_timer(t, XmitTimer::LossProbe, timeout.saturating_add(pacing));
    true
}

/// `tcp_set_xmit_timer`: after an ACK of new data.
pub(crate) fn set_xmit_timer(t: &mut Tcb) {
    if t.retx_queue.is_empty() || !schedule_loss_probe(t, true) {
        rearm_rto(t);
    }
}

/// The timer part of `tcp_event_new_data_sent` and `tcp_write_xmit`: the
/// first segment in flight starts the timeout and later ones leave it, so a
/// steady writer cannot put it off; then a loss probe may replace it.
pub(crate) fn new_data_sent(t: &mut Tcb, first: bool) {
    if first || t.loss.timer == XmitTimer::LossProbe {
        rearm_rto(t);
    }
    schedule_loss_probe(t, false);
}

/// `tcp_xmit_retransmit_queue` resent the oldest segment: the timeout starts
/// over, unless the reordering timer is running.
pub(crate) fn head_resent(t: &mut Tcb) {
    if t.retx_deadline_cycles != 0 && t.loss.timer == XmitTimer::Reo {
        return;
    }
    let after = t.rtt.current_rto().saturating_add(pacing_delay_ns(t));
    reset_xmit_timer(t, XmitTimer::Rto, after);
}

/// `tcp_rack_mark_lost`: the oldest segment may be lost once the reordering
/// window is over, in `wait_ns`.
pub(crate) fn arm_reo_timer(t: &mut Tcb, wait_ns: u64) {
    let after = wait_ns
        .saturating_add(TIMEOUT_MIN_NS)
        .min(t.rtt.current_rto());
    reset_xmit_timer(t, XmitTimer::Reo, after);
}

// ── Tail loss probes ────────────────────────────────────────────────

/// What `tcp_send_loss_probe` sends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum LossProbe {
    /// Nothing; the timeout is armed.
    None,
    /// The next segment of new data ([`LossState::tlp_new_data`]).
    NewData,
    /// The last segment sent, from this sequence number.
    Tail(u32),
}

/// `tcp_send_loss_probe` up to the transmission.
pub(crate) fn loss_probe(t: &mut Tcb) -> LossProbe {
    let Some(last) = t.retx_queue.back().copied() else {
        clear_xmit_timer(t);
        return LossProbe::None;
    };
    // "At most one outstanding TLP".
    if t.loss.tlp_high_seq.is_some() {
        rearm_rto(t);
        return LossProbe::None;
    }
    t.loss.tlp_retrans = false;
    let mss = send_mss(t);
    if t.snd_nxt == t.snd_high {
        let unsent = t.send_buf.unsent_len().min(mss as usize) as u32;
        let next = match unsent {
            0 => u32::from(t.fin_sent && t.snd_nxt == t.fin_seq),
            n => n,
        };
        // `tcp_snd_wnd_test`: only the peer's window counts here.
        if next != 0 && next <= receiver_room(t, t.snd_nxt) {
            t.loss.tlp_new_data = true;
            return LossProbe::NewData;
        }
    }
    let data = last.len - u32::from(last.flags & FLAG_FIN != 0);
    let start = last.seq.wrapping_add(data.saturating_sub(1) / mss * mss);
    match seq_lt(start, t.snd_una) {
        true => LossProbe::Tail(t.snd_una),
        false => LossProbe::Tail(start),
    }
}

/// `tcp_send_loss_probe` after a transmission: remember the probe and start
/// the timeout from now.
pub(crate) fn loss_probe_sent(t: &mut Tcb, retransmission: bool) {
    t.loss.tlp_high_seq = Some(t.snd_high);
    t.loss.tlp_retrans = retransmission;
    stat(t, Mib::LossProbes);
    clear_xmit_timer(t);
    rearm_rto(t);
}

/// `tcp_process_tlp_ack`: whether the probe repaired a loss. If it did, the
/// window is reduced as for any other loss; without this a lost tail costs
/// the sender nothing.
pub(crate) fn process_tlp_ack(t: &mut Tcb, ack: u32, flags: &AckFlags) {
    let Some(high) = t.loss.tlp_high_seq else {
        return;
    };
    if seq_lt(ack, high) {
        return;
    }
    if !t.loss.tlp_retrans || flags.dsack_tlp {
        // New data was acknowledged, or both copies arrived.
        t.loss.tlp_high_seq = None;
    } else if seq_gt(ack, high) {
        // "ACK advances: there was a loss, so reduce cwnd."
        init_cwnd_reduction(t);
        t.loss.ca_state = CaState::Cwr;
        end_cwnd_reduction(t);
        try_keep_open(t);
        stat(t, Mib::LossProbeRecovery);
    } else if !flags.advanced && !flags.not_dup && !flags.data_sacked {
        // "Pure dupack: original and TLP probe arrived; no loss".
        t.loss.tlp_high_seq = None;
    }
}

/// The peer's window from `seq` on.
pub(crate) fn receiver_room(t: &Tcb, seq: u32) -> u32 {
    let end = t.snd_una.wrapping_add(t.snd_wnd);
    match seq_lt(seq, end) {
        true => end.wrapping_sub(seq),
        false => 0,
    }
}

// ── The congestion state machine ────────────────────────────────────

/// What an ACK told us (`tcp_ack`'s `FLAG_*`).
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct AckFlags {
    /// `FLAG_SND_UNA_ADVANCED`.
    pub advanced: bool,
    /// `FLAG_NOT_DUP`: it carried data, moved the window or acknowledged
    /// something.
    pub not_dup: bool,
    /// `FLAG_DATA_SACKED`: a segment was SACKed for the first time.
    pub data_sacked: bool,
    /// `FLAG_DSACKING_ACK`.
    pub dsack: bool,
    /// `FLAG_DSACK_TLP`: the D-SACK names the tail loss probe.
    pub dsack_tlp: bool,
    /// `FLAG_ORIG_SACK_ACKED`: it (S)ACKed data sent before the recovery and
    /// never resent.
    pub orig_acked: bool,
    /// `num_dupack`: a duplicate ACK.
    pub dupack: bool,
    /// The third one in a row (`tcp_newreno_mark_lost`'s `reordering`).
    pub dupthresh: bool,
    /// RACK finds a segment lost.
    pub rack_lost: bool,
    /// The echoed timestamp, if the connection uses them and it is not 0.
    pub tsecr: Option<u32>,
}

/// What an ACK in recovery calls for (`REXMIT_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rexmit {
    /// `REXMIT_NONE`.
    None,
    /// `REXMIT_LOST`: resend what is lost.
    Lost,
    /// `REXMIT_NEW`: F-RTO's test, new data instead of a retransmission.
    New,
}

/// `tcp_check_dsack` and `tcp_dsack_seen`: whether the first SACK block of an
/// ACK for `ack` reports a duplicate, and how many segments. Below the
/// cumulative ACK, or inside the second block, it can mean nothing else
/// (RFC 2883).
pub(crate) fn check_dsack(
    t: &mut Tcb,
    blocks: &[SackBlock],
    ack: u32,
    flags: &mut AckFlags,
) -> Option<(SackBlock, u32)> {
    let first = *blocks.first()?;
    if !seq_lt(first.left, ack) {
        let second = blocks.get(1)?;
        if seq_gt(first.right, second.right) || seq_lt(first.left, second.left) {
            return None;
        }
    }
    // "Dubious DSACK: DSACKed range greater than maximum advertised rwnd".
    if !seq_lt(first.left, first.right) || first.len() > t.max_window {
        return Some((first, 0));
    }
    let mss = send_mss(t);
    let mut segs = 1;
    if first.len() > mss {
        segs = first.len().div_ceil(mss);
    } else if t.loss.tlp_high_seq == Some(first.right) {
        flags.dsack_tlp = true;
    }
    t.loss.dsack_dups = t.loss.dsack_dups.saturating_add(segs);
    // "Skip the DSACK if dup segs weren't retransmitted by sender".
    if t.loss.dsack_dups > t.total_retrans {
        return Some((first, 0));
    }
    flags.dsack = true;
    Some((first, segs))
}

/// `tcp_init_cwnd_reduction`: a reduction of the window begins.
fn init_cwnd_reduction(t: &mut Tcb) {
    t.loss.high_seq = t.snd_high;
    t.loss.tlp_high_seq = None;
    t.loss.prior_cwnd = t.cong.cwnd;
    t.loss.prr_delivered = 0;
    t.loss.prr_out = 0;
    t.cong.bytes_acked_in_window = 0;
    recalc_ssthresh(t);
}

/// `icsk_ca_ops->ssthresh`.
fn recalc_ssthresh(t: &mut Tcb) {
    let (now, cpm) = (now_cycles(), ns_to_cycles(1_000_000).max(1));
    t.cc.recalc_ssthresh(&mut t.cong, now, cpm);
}

/// `tcp_end_cwnd_reduction`: the window is at the threshold when it ends.
fn end_cwnd_reduction(t: &mut Tcb) {
    if t.cc.has_cong_control() {
        return;
    }
    // "Reset cwnd to ssthresh in CWR or Recovery (unless it's undone)".
    if t.cong.ssthresh != INFINITE_SSTHRESH
        && (t.loss.ca_state == CaState::Cwr || t.loss.undo_marker.is_some())
    {
        t.cong.cwnd = t.cong.ssthresh.max(t.cong.mss);
    }
}

/// `tcp_in_cwnd_reduction`.
pub(crate) fn in_cwnd_reduction(t: &Tcb) -> bool {
    matches!(t.loss.ca_state, CaState::Cwr | CaState::Recovery)
}

/// `tcp_cwnd_reduction`: proportional rate reduction. The window comes down
/// to the threshold over a round trip as data leaves the network, instead of
/// at once.
pub(crate) fn cwnd_reduction(t: &mut Tcb, delivered: u32, lost: bool, advanced: bool) {
    if delivered == 0 || t.loss.prior_cwnd == 0 {
        return;
    }
    let mss = send_mss(t);
    let flight = in_flight(t);
    let ssthresh = t.cong.ssthresh;
    t.loss.prr_delivered = t.loss.prr_delivered.saturating_add(delivered);
    let (done, out) = (t.loss.prr_delivered, t.loss.prr_out);
    let send = if flight > ssthresh {
        let share = (u64::from(ssthresh) * u64::from(done))
            .div_ceil(u64::from(t.loss.prior_cwnd))
            .min(u64::from(u32::MAX)) as u32;
        share.saturating_sub(out)
    } else {
        let mut send = done.saturating_sub(out).max(delivered);
        if advanced && !lost {
            send = send.saturating_add(mss);
        }
        send.min(ssthresh - flight)
    };
    // Whole segments; the rest is still owed at the next ACK. "Force a fast
    // retransmit upon entering fast recovery".
    let least = if out == 0 { mss } else { 0 };
    let send = (send / mss * mss).max(least);
    t.cong.cwnd = flight.saturating_add(send).max(mss);
}

/// `tcp_enter_cwr`: the local queue dropped a segment (`NET_XMIT_DROP`, or
/// ECN's echo in Linux). One reduction until what is in flight now is
/// acknowledged, and nothing is resent for it.
pub(crate) fn enter_cwr(t: &mut Tcb) {
    t.loss.prior_ssthresh = 0;
    if t.loss.ca_state < CaState::Cwr {
        t.loss.undo_marker = None;
        init_cwnd_reduction(t);
        t.loss.ca_state = CaState::Cwr;
    }
}

/// `tcp_init_undo`.
fn init_undo(t: &mut Tcb) {
    t.loss.undo_marker = Some(t.snd_una);
    // "Retransmission still in flight may cause DSACKs later", a loss
    // probe's too: every record that was resent.
    let out = t.retx_queue.iter().filter(|r| r.retransmitted).count();
    t.loss.undo_retrans = match out {
        0 => -1,
        n => n.min(i32::MAX as usize) as i32,
    };
}

/// `tcp_enter_recovery`: fast recovery begins.
pub(crate) fn enter_recovery(t: &mut Tcb) {
    // `tcp_retrans_stamp_cleanup`.
    if !any_retrans_done(t) {
        t.loss.retrans_stamp = None;
    }
    let counter = match t.opts.sack_active {
        true => Mib::SackRecovery,
        false => Mib::RenoRecovery,
    };
    stat(t, counter);
    t.loss.prior_ssthresh = 0;
    init_undo(t);
    if in_cwnd_reduction(t) {
        // The window is coming down already, and once is enough.
        t.cong.in_recovery = true;
        t.cong.recover_point = t.loss.high_seq;
    } else {
        t.loss.prior_ssthresh = current_ssthresh(t);
        t.loss.high_seq = t.snd_high;
        t.loss.tlp_high_seq = None;
        t.loss.prior_cwnd = t.cong.cwnd;
        t.loss.prr_delivered = 0;
        t.loss.prr_out = 0;
        let event = LossEvent::FastRetransmit {
            snd_nxt: t.snd_high,
            now_cycles: now_cycles(),
            cycles_per_ms: ns_to_cycles(1_000_000).max(1),
        };
        t.cc.on_loss(&mut t.cong, event);
    }
    t.loss.ca_state = CaState::Recovery;
}

/// `tcp_set_ca_state(sk, TCP_CA_Open)`.
fn set_open(t: &mut Tcb) {
    t.loss.ca_state = CaState::Open;
    t.loss.lost_below = None;
    t.loss.frto = false;
    t.cong.in_recovery = false;
}

/// `tcp_any_retrans_done`: something resent is still outstanding. A tail
/// loss probe is not counted (`retrans_out`).
fn any_retrans_done(t: &Tcb) -> bool {
    t.retx_queue
        .iter()
        .any(|r| r.retransmitted && Some(r.end_seq()) != t.loss.tlp_high_seq)
}

/// `tcp_is_non_sack_preventing_reopen`: "Hold old state until something
/// *above* high_seq is ACKed. For Reno it is MUST to prevent false fast
/// retransmits (RFC2582). SACK TCP is safe."
fn non_sack_preventing_reopen(t: &mut Tcb) -> bool {
    if t.snd_una != t.loss.high_seq || t.opts.sack_active {
        return false;
    }
    if !any_retrans_done(t) {
        t.loss.retrans_stamp = None;
    }
    true
}

/// `tcp_packet_delayed`: the ACK echoes a timestamp from before the first
/// retransmission, so the original caused it (RFC 3522, Eifel).
fn packet_delayed(t: &Tcb, flags: &AckFlags) -> bool {
    if t.loss.retrans_stamp.is_some() {
        return flags
            .tsecr
            .is_some_and(|ts| (ts.wrapping_sub(t.loss.retrans_ts) as i32) < 0);
    }
    // Nothing was resent yet, except where the stamp was cleared above.
    t.opts.sack_active || seq_lt(t.snd_una, t.loss.high_seq)
}

/// `tcp_may_undo`.
fn may_undo(t: &Tcb, flags: &AckFlags) -> bool {
    t.loss.undo_marker.is_some() && (t.loss.undo_retrans == 0 || packet_delayed(t, flags))
}

/// `tcp_undo_cwnd_reduction`: the loss was none, take the window back.
fn undo_cwnd_reduction(t: &mut Tcb, unmark_loss: bool) {
    if unmark_loss {
        // Nothing is to be resent any more.
        advance_to(t, t.snd_high);
    }
    if t.loss.prior_ssthresh != 0 {
        // `tcp_reno_undo_cwnd`.
        t.cong.cwnd = t.cong.cwnd.max(t.loss.prior_cwnd);
        t.cong.ssthresh = t.cong.ssthresh.max(t.loss.prior_ssthresh);
    }
    t.loss.undo_marker = None;
}

/// `tcp_try_undo_recovery`: everything outstanding when the recovery began
/// is acknowledged. Whether the state is held all the same.
fn try_undo_recovery(t: &mut Tcb, flags: &AckFlags) -> bool {
    if may_undo(t, flags) {
        let counter = match t.loss.ca_state {
            CaState::Loss => Mib::LossUndo,
            _ => Mib::FullUndo,
        };
        undo_cwnd_reduction(t, false);
        stat(t, counter);
    }
    if non_sack_preventing_reopen(t) {
        return true;
    }
    set_open(t);
    false
}

/// `tcp_try_undo_dsack`: every retransmission was a duplicate.
fn try_undo_dsack(t: &mut Tcb) -> bool {
    if t.loss.undo_marker.is_none() || t.loss.undo_retrans != 0 {
        return false;
    }
    undo_cwnd_reduction(t, false);
    stat(t, Mib::DsackUndo);
    true
}

/// `tcp_try_undo_loss`.
fn try_undo_loss(t: &mut Tcb, flags: &AckFlags, frto_undo: bool) -> bool {
    if !frto_undo && !may_undo(t, flags) {
        return false;
    }
    undo_cwnd_reduction(t, true);
    stat(t, Mib::LossUndo);
    if frto_undo {
        stat(t, Mib::SpuriousRtos);
    }
    t.rto_count = 0;
    if non_sack_preventing_reopen(t) {
        return true;
    }
    if frto_undo || t.opts.sack_active {
        set_open(t);
    }
    true
}

/// `tcp_try_undo_partial`: whether to send new data only, because the hole
/// was filled by a late original while a retransmission is still out.
fn try_undo_partial(t: &mut Tcb, flags: &AckFlags) -> bool {
    if t.loss.undo_marker.is_none() || !packet_delayed(t, flags) {
        return false;
    }
    if any_retrans_done(t) {
        return true;
    }
    t.loss.retrans_stamp = None;
    undo_cwnd_reduction(t, true);
    stat(t, Mib::PartialUndo);
    t.cong.in_recovery = false;
    try_keep_open(t);
    false
}

/// `tcp_try_to_open`.
fn try_to_open(t: &mut Tcb) {
    if !any_retrans_done(t) {
        t.loss.retrans_stamp = None;
    }
    if t.loss.ca_state != CaState::Cwr {
        t.cong.in_recovery = false;
        try_keep_open(t);
    }
}

/// `tcp_process_loss`: an ACK after a retransmission timeout.
fn process_loss(t: &mut Tcb, flags: &AckFlags) -> Rexmit {
    let recovered = !seq_lt(t.snd_una, t.loss.high_seq);
    if flags.advanced && try_undo_loss(t, flags, false) {
        return Rexmit::None;
    }
    if t.loss.frto {
        // "Step 3.b. A timeout is spurious if not all data are lost, i.e.,
        // never-retransmitted data are (s)acked."
        if flags.orig_acked && try_undo_loss(t, flags, true) {
            return Rexmit::None;
        }
        if seq_gt(t.snd_high, t.loss.high_seq) {
            if flags.data_sacked || flags.dupack {
                // "Step 3.a. loss was real".
                t.loss.frto = false;
                rewind(t);
            }
        } else if flags.advanced && !recovered {
            t.loss.high_seq = t.snd_high;
            // "Step 2.b. Try send new data".
            let queued = t
                .send_buf
                .unacked_head_seq
                .wrapping_add(t.send_buf.len() as u32);
            if seq_gt(queued, t.snd_high) && receiver_room(t, t.snd_high) != 0 {
                t.loss.lost_below = Some(t.snd_high);
                advance_to(t, t.snd_high);
                return Rexmit::New;
            }
            t.loss.frto = false;
        }
    }
    if recovered {
        try_undo_recovery(t, flags);
        return Rexmit::None;
    }
    Rexmit::Lost
}

/// F-RTO's new data could not be sent: "fall back to the conventional
/// recovery" (`tcp_xmit_recovery`).
pub(crate) fn frto_failed(t: &mut Tcb) {
    if t.loss.ca_state == CaState::Loss && t.loss.frto {
        t.loss.frto = false;
        rewind(t);
    }
}

/// `tcp_fastretrans_alert`: the congestion state machine, run for an ACK
/// that is not plain progress. The caller has moved SND.UNA.
pub(crate) fn fastretrans_alert(t: &mut Tcb, flags: &AckFlags) -> Rexmit {
    let sack = t.opts.sack_active;
    // "D. Check state exit conditions. State can be terminated when
    // high_seq is ACKed."
    if t.loss.ca_state == CaState::Open {
        t.loss.retrans_stamp = None;
    } else if !seq_lt(t.snd_una, t.loss.high_seq) {
        match t.loss.ca_state {
            // "CWR is to be held something *above* high_seq is ACKed".
            CaState::Cwr if t.snd_una != t.loss.high_seq => {
                end_cwnd_reduction(t);
                set_open(t);
            }
            CaState::Recovery => {
                if try_undo_recovery(t, flags) {
                    if !t.cc.has_cong_control() {
                        // Take back the three segments the duplicate ACKs
                        // stood for.
                        t.cong.cwnd = t.cong.cwnd.min(t.cong.ssthresh);
                    }
                    return Rexmit::None;
                }
                end_cwnd_reduction(t);
            }
            _ => {}
        }
    }
    // "E. Process state."
    let lost = match t.loss.ca_state {
        CaState::Recovery => {
            if flags.advanced && try_undo_partial(t, flags) {
                return Rexmit::None;
            }
            if try_undo_dsack(t) {
                try_to_open(t);
            }
            // `tcp_newreno_mark_lost`: a partial ACK shows the next hole.
            let lost = flags.rack_lost || (!sack && flags.advanced);
            if t.loss.ca_state == CaState::Recovery {
                return match lost {
                    true => Rexmit::Lost,
                    false => Rexmit::None,
                };
            }
            lost
        }
        CaState::Loss => {
            let rexmit = process_loss(t, flags);
            if t.loss.ca_state != CaState::Open {
                return rexmit;
            }
            flags.rack_lost
        }
        _ => {
            if t.loss.ca_state <= CaState::Disorder {
                try_undo_dsack(t);
            }
            flags.rack_lost || flags.dupthresh
        }
    };
    if !lost || t.retx_queue.is_empty() {
        try_to_open(t);
        return Rexmit::None;
    }
    enter_recovery(t);
    Rexmit::Lost
}

/// The part of `tcp_check_dsack` that counts down to an undo: `segs`
/// retransmissions of this recovery were needless.
pub(crate) fn note_dsack(t: &mut Tcb, block: SackBlock, segs: u32) {
    let Some(marker) = t.loss.undo_marker else {
        return;
    };
    if t.loss.undo_retrans > 0 && seq_gt(block.right, marker) {
        let segs = segs.min(i32::MAX as u32) as i32;
        t.loss.undo_retrans = (t.loss.undo_retrans - segs).max(0);
    }
}

// ── What is in flight, and resending after a timeout ────────────────

/// `tcp_packets_in_flight` in bytes: sent, not SACKed, and not lost. After
/// a timeout that is what was resent since.
pub(crate) fn in_flight(t: &Tcb) -> u32 {
    let sent = |from: u32, to: u32| {
        to.wrapping_sub(from)
            .saturating_sub(t.scoreboard.sacked_in(from, to))
    };
    match t.loss.lost_below {
        // F-RTO: new data past what is lost, and perhaps resending again.
        Some(lost) if seq_gt(lost, t.snd_una) => match seq_lt(t.snd_nxt, lost) {
            true => sent(t.snd_una, t.snd_nxt).saturating_add(sent(lost, t.snd_high)),
            false => sent(lost, t.snd_nxt),
        },
        _ => sent(t.snd_una, t.snd_nxt),
    }
}

/// Resend from SND.UNA on.
fn rewind(t: &mut Tcb) {
    t.send_buf.rewind_for_retransmit();
    t.snd_nxt = t.snd_una;
    t.rewind_epoch = t.rewind_epoch.wrapping_add(1);
}

/// Take everything up to `to` as sent.
fn advance_to(t: &mut Tcb, to: u32) {
    if !seq_lt(t.snd_nxt, to) {
        return;
    }
    // The FIN is not in the buffer.
    let data_end = match t.fin_sent && seq_gt(to, t.fin_seq) {
        true => t.fin_seq,
        false => to,
    };
    let sent = data_end.wrapping_sub(t.send_buf.unacked_head_seq) as usize;
    t.send_buf.sent_offset = sent.min(t.send_buf.len());
    t.snd_nxt = to;
    t.rewind_epoch = t.rewind_epoch.wrapping_add(1);
}

/// Pass over what need not be resent: ranges the peer SACKed, and data sent
/// after the timeout. Returns how many bytes from `snd_nxt` on are to be
/// resent; 0 when new data is next.
pub(crate) fn resend_run(t: &mut Tcb) -> u32 {
    while seq_lt(t.snd_nxt, t.snd_high) {
        let end = match t.loss.ca_state {
            CaState::Loss => t.loss.high_seq,
            _ => t.snd_high,
        };
        if !seq_lt(t.snd_nxt, end) {
            advance_to(t, t.snd_high);
            break;
        }
        let Some(block) = t.scoreboard.block_at(t.snd_nxt) else {
            let run = end.wrapping_sub(t.snd_nxt);
            return t
                .scoreboard
                .run_from(t.snd_nxt)
                .map_or(run, |gap| gap.min(run));
        };
        let to = match seq_lt(block.right, t.snd_high) {
            true => block.right,
            false => t.snd_high,
        };
        advance_to(t, to);
    }
    0
}

/// `tcp_try_keep_open`: Open, or Disorder while something is still SACKed,
/// duplicated or resent.
fn try_keep_open(t: &mut Tcb) {
    let left_out = !t.scoreboard.blocks.is_empty() || t.cong.dup_ack_count != 0;
    let state = match left_out || any_retrans_done(t) {
        true => CaState::Disorder,
        false => CaState::Open,
    };
    if t.loss.ca_state != state {
        t.loss.ca_state = state;
        t.loss.high_seq = t.snd_high;
    }
}

// ── Giving up ───────────────────────────────────────────────────────

/// `tcp_model_timeout`: how long `boundary` unanswered retransmissions take
/// when the timeout starts at `rto_base_ns` and doubles up to `rto_max_ns`.
pub(crate) fn model_timeout_ns(boundary: u32, rto_base_ns: u64, rto_max_ns: u64) -> u64 {
    let thresh = (rto_max_ns / rto_base_ns.max(1)).max(1).ilog2();
    if boundary <= thresh {
        ((2u64 << boundary) - 1).saturating_mul(rto_base_ns)
    } else {
        ((2u64 << thresh) - 1)
            .saturating_mul(rto_base_ns)
            .saturating_add(u64::from(boundary - thresh).saturating_mul(rto_max_ns))
    }
}

/// `retransmits_timed_out`: whether the time since the first retransmission
/// exceeds what `boundary` retransmissions take, or `timeout_ns` if that is
/// not 0.
fn retransmits_timed_out(t: &Tcb, boundary: u32, timeout_ns: u64) -> bool {
    if t.rto_count == 0 {
        return false;
    }
    let Some(stamp) = t.loss.retrans_stamp else {
        return false;
    };
    let timeout_ns = match timeout_ns {
        0 => {
            let base = match t.state {
                TcpState::SynSent | TcpState::SynReceived => RTO_INITIAL_NS,
                _ => RTO_MIN_NS,
            };
            model_timeout_ns(boundary, base, t.rtt.rto_max_ns)
        }
        ns => ns,
    };
    elapsed_ns(stamp) >= timeout_ns
}

/// `tcp_orphan_retries`: the retry limit of a connection no socket owns.
pub(crate) fn orphan_retries(t: &Tcb, alive: bool) -> u32 {
    let mut retries = sysctl::TCP_ORPHAN_RETRIES.load(Ordering::Relaxed);
    // "We know from an ICMP that something is wrong."
    if t.sk_err_soft != 0 && !alive {
        retries = 0;
    }
    // "8 corresponds to >100 seconds with minimal RTO of 200msec."
    if retries == 0 && alive {
        retries = 8;
    }
    retries
}

/// `tcp_mtu_probing`: segments that never get through may be too large for
/// the path. The first suspicion goes to `tcp_base_mss`, later ones halve.
/// LINUX-GAP: nothing searches back up, so the size stays down.
fn mtu_probing(t: &mut Tcb) {
    /// `tcp_base_mss`.
    const BASE_MSS: u32 = 1024;
    /// `tcp_mtu_probe_floor`, `tcp_min_snd_mss`.
    const PROBE_FLOOR: u32 = 48;
    if sysctl::TCP_MTU_PROBING.load(Ordering::Relaxed) == 0 {
        return;
    }
    t.loss.mtup_mss = match t.loss.mtup_mss {
        0 => BASE_MSS,
        mss => (mss >> 1).clamp(PROBE_FLOOR, BASE_MSS),
    };
}

/// `icsk_syn_retries ? : sysctl`.
fn syn_retry_limit(t: &Tcb, default: u32) -> u32 {
    match t.syn_retries {
        0 => default,
        n => u32::from(n),
    }
}

/// `tcp_write_timeout`, and `reqsk_timer_handler`'s limit for the SYN-ACK of
/// a listener's child: whether the connection is given up.
fn write_timeout(t: &mut Tcb) -> bool {
    if t.state == TcpState::SynReceived && t.parent_listener.is_some() {
        let limit = syn_retry_limit(t, sysctl::TCP_SYNACK_RETRIES.load(Ordering::Relaxed));
        return t.rto_count >= limit;
    }
    let retry_until = if matches!(t.state, TcpState::SynSent | TcpState::SynReceived) {
        if t.rto_count != 0 {
            t.loss.route_stale = true;
        }
        let retry_until = syn_retry_limit(t, sysctl::TCP_SYN_RETRIES.load(Ordering::Relaxed));
        let mut max = retry_until;
        if t.state == TcpState::SynSent {
            max = max.saturating_add(sysctl::TCP_SYN_LINEAR_TIMEOUTS.load(Ordering::Relaxed));
        }
        if t.rto_count >= max {
            return true;
        }
        retry_until
    } else {
        if retransmits_timed_out(t, sysctl::TCP_RETRIES1.load(Ordering::Relaxed), 0) {
            mtu_probing(t);
            t.loss.route_stale = true;
        }
        match t.orphan {
            true => orphan_retries(t, t.rtt.current_rto() < t.rtt.rto_max_ns),
            false => sysctl::TCP_RETRIES2.load(Ordering::Relaxed),
        }
    };
    retransmits_timed_out(t, retry_until, t.user_timeout_ns)
}

/// `tcp_rtx_probe0_timed_out`: a closed window is probed for as long as the
/// peer answers; only silence of twice `tcp_rto_max` ends the connection.
fn rtx_probe0_timed_out(t: &Tcb, rtx_delta_ns: u64) -> bool {
    let mut timeout = t.rtt.rto_max_ns.saturating_mul(2);
    if t.user_timeout_ns != 0 {
        // "it does not want win 0 packets to 'reset the timer' while
        // retransmits are not making progress."
        if rtx_delta_ns > t.user_timeout_ns {
            return true;
        }
        timeout = timeout.min(t.user_timeout_ns);
    }
    // `rcv_tstamp`: the last acceptable ACK.
    elapsed_ns(t.last_progress_cycles) > timeout && rtx_delta_ns > timeout
}

/// `tcp_clamp_rto_to_user_timeout`.
fn clamp_rto_to_user_timeout(t: &Tcb) -> u64 {
    let rto = t.rtt.current_rto();
    if t.user_timeout_ns == 0 {
        return rto;
    }
    let elapsed = t.loss.retrans_stamp.map_or(0, elapsed_ns);
    match t.user_timeout_ns.saturating_sub(elapsed) {
        0 => JIFFY_NS,
        remaining => rto.min(remaining),
    }
}

// ── The retransmission timeout ──────────────────────────────────────

/// What `tcp::core` does when the retransmission timer fires.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RtoAction {
    /// Nothing is outstanding.
    Idle,
    /// `tcp_write_err`: the connection timed out.
    GiveUp,
    /// Resend the oldest segment, then call [`rto_sent`].
    Retransmit,
}

/// The first half of `tcp_retransmit_timer`, up to the retransmission.
pub(crate) fn retransmit_timer(t: &mut Tcb) -> RtoAction {
    let Some(head) = t.retx_queue.front().copied() else {
        clear_xmit_timer(t);
        return RtoAction::Idle;
    };
    if t.snd_una == t.snd_high {
        // Everything sent is acknowledged, so the record that fired is
        // stale: it was made after the ACK for it was processed.
        t.retx_queue.clear();
        t.flightsize = 0;
        clear_xmit_timer(t);
        return RtoAction::Idle;
    }
    let handshake = matches!(t.state, TcpState::SynSent | TcpState::SynReceived);
    t.loss.zero_window = t.snd_wnd == 0 && !t.orphan && !handshake;
    if t.loss.zero_window {
        // "Receiver dastardly shrinks window. Our retransmits become zero
        // probes, but we should not timeout this connection."
        let since = elapsed_ns(t.loss.retrans_stamp.unwrap_or(head.sent_at_cycles));
        if rtx_probe0_timed_out(t, since) {
            stat(t, Mib::AbortOnTimeout);
            return RtoAction::GiveUp;
        }
        enter_loss(t);
        return RtoAction::Retransmit;
    }
    stat(t, Mib::Timeouts);
    if write_timeout(t) {
        // A listener's request is only dropped (`inet_csk_reqsk_queue_drop`).
        if t.parent_listener.is_none() || t.state != TcpState::SynReceived {
            stat(t, Mib::AbortOnTimeout);
        }
        return RtoAction::GiveUp;
    }
    if t.rto_count == 0 {
        let sack = t.opts.sack_active;
        let failed = match t.loss.ca_state {
            CaState::Recovery if sack => Some(Mib::SackRecoveryFail),
            CaState::Recovery => Some(Mib::RenoRecoveryFail),
            CaState::Loss => Some(Mib::LossFailures),
            CaState::Disorder if sack => Some(Mib::SackFailures),
            CaState::Disorder => Some(Mib::RenoFailures),
            _ => None,
        };
        if let Some(counter) = failed {
            stat(t, counter);
        }
    }
    enter_loss(t);
    // `tcp_update_rto_stats`.
    t.rto_count = t.rto_count.saturating_add(1);
    t.loss.total_rto = t.loss.total_rto.saturating_add(1);
    RtoAction::Retransmit
}

/// The second half of `tcp_retransmit_timer`: the retransmission was handed
/// to the device, which took it unless `refused`. `una` is SND.UNA from
/// before the connection was unlocked for that.
pub(crate) fn rto_sent(t: &mut Tcb, una: u32, refused: bool) {
    if t.retx_queue.is_empty() {
        clear_xmit_timer(t);
        return;
    }
    if t.snd_una != una {
        // An ACK got in meanwhile and armed the timer for what is left.
        return;
    }
    if refused && !t.loss.zero_window {
        // "Retransmission failed because of local congestion, Let senders
        // fight for local resources conservatively": no back-off.
        reset_xmit_timer(t, XmitTimer::Rto, RESOURCE_PROBE_INTERVAL_NS);
        return;
    }
    let thin = t.state == TcpState::Established
        && (t.thin_linear_timeouts
            || sysctl::TCP_THIN_LINEAR_TIMEOUTS.load(Ordering::Relaxed) != 0)
        // `tcp_stream_is_thin`.
        && t.cong.ssthresh != INFINITE_SSTHRESH
        && packets_out(t) < 4
        && t.rto_count <= THIN_LINEAR_RETRIES;
    if thin {
        t.rtt.restart_linear();
    } else if t.state != TcpState::SynSent
        || t.loss.total_rto > sysctl::TCP_SYN_LINEAR_TIMEOUTS.load(Ordering::Relaxed)
    {
        t.rtt.back_off();
    }
    let rto = clamp_rto_to_user_timeout(t);
    reset_xmit_timer(t, XmitTimer::Rto, rto);
    let retries1 = sysctl::TCP_RETRIES1.load(Ordering::Relaxed);
    if retransmits_timed_out(t, retries1.saturating_add(1), 0) {
        t.loss.route_stale = true;
    }
}

/// `tcp_enter_loss`: a retransmission timeout. Everything not SACKed counts
/// as lost and is resent from SND.UNA as the window reopens from one
/// segment.
fn enter_loss(t: &mut Tcb) {
    // "Reduce ssthresh if it has not yet been made inside this window."
    if t.loss.ca_state <= CaState::Disorder
        || !seq_gt(t.loss.high_seq, t.snd_una)
        || (t.loss.ca_state == CaState::Loss && t.rto_count == 0)
    {
        t.loss.prior_ssthresh = current_ssthresh(t);
        t.loss.prior_cwnd = t.cong.cwnd;
        recalc_ssthresh(t);
        let ssthresh = t.cong.ssthresh;
        let (now, cpm) = (now_cycles(), ns_to_cycles(1_000_000).max(1));
        t.cc.on_rto(&mut t.cong, t.flightsize, now, cpm);
        t.cong.ssthresh = ssthresh;
        init_undo(t);
    }
    // "F-RTO RFC5682 sec 3.1 step 1: retransmit SND.UNA if no previous loss
    // recovery is underway except recurring timeout(s) on the same SND.UNA".
    t.loss.frto = sysctl::TCP_FRTO.load(Ordering::Relaxed) != 0
        && (t.loss.ca_state < CaState::Recovery || t.rto_count != 0);
    t.loss.lost_below = None;
    if t.scoreboard.is_sacked(t.snd_una) {
        // `tcp_timeout_mark_lost`: the receiver threw away what it had
        // SACKed, or it would have acknowledged it.
        t.scoreboard = SenderScoreboard::new();
    }
    t.cong.cwnd = t.cong.mss;
    t.cong.bytes_acked_in_window = 0;
    t.cong.in_recovery = false;
    t.cong.clear_dup_acks();
    t.loss.ca_state = CaState::Loss;
    t.loss.high_seq = t.snd_high;
    t.loss.tlp_high_seq = None;
    // RTO recovery entry clears RACK state (RFC 8985 §6.1).
    t.rack.reset();
    rewind(t);
}

/// `tcp_current_ssthresh`.
fn current_ssthresh(t: &Tcb) -> u32 {
    if matches!(t.loss.ca_state, CaState::Cwr | CaState::Recovery) {
        t.cong.ssthresh
    } else {
        t.cong
            .ssthresh
            .max((t.cong.cwnd >> 1).saturating_add(t.cong.cwnd >> 2))
    }
}

// ── The retransmit queue ────────────────────────────────────────────

/// `tcp_init_sock`: the estimator of a new connection.
pub(crate) fn init_rtt() -> RttEstimator {
    let mut rtt = RttEstimator::new();
    rtt.rto_min_ns = u64::from(sysctl::TCP_RTO_MIN_US.load(Ordering::Relaxed)) * 1_000;
    rtt.rto_max_ns = u64::from(sysctl::TCP_RTO_MAX_MS.load(Ordering::Relaxed)) * 1_000_000;
    rtt
}

/// Most records the peer's SACK edges may cut the queue into.
const MAX_FRAGMENTS: usize = 512;

/// `tcp_fragment`: cut the record that holds `at` in two there.
pub(crate) fn fragment(t: &mut Tcb, at: u32) {
    let Some(i) = t
        .retx_queue
        .iter()
        .position(|r| seq_lt(r.seq, at) && seq_gt(r.end_seq(), at))
    else {
        return;
    };
    if t.retx_queue.len() >= MAX_FRAGMENTS {
        return;
    }
    let mut head = t.retx_queue[i];
    let mut tail = head;
    head.len = at.wrapping_sub(head.seq);
    // The FIN is the last thing in a segment.
    head.flags &= !FLAG_FIN;
    tail.seq = at;
    tail.len -= head.len;
    t.retx_queue[i] = head;
    t.retx_queue.insert(i + 1, tail);
}

/// The sender's part of `tcp_retransmit_skb`: `[start, end)` goes out
/// again. Its records take the new transmission time, give no RTT sample any
/// more (Karn), and the first such segment of a recovery starts the clock
/// that undo and giving up read; a tail loss probe (`probe`) does not.
pub(crate) fn note_retransmit(t: &mut Tcb, start: u32, end: u32, probe: bool) {
    fragment(t, start);
    fragment(t, end);
    let now = now_cycles();
    for r in t.retx_queue.iter_mut() {
        if seq_lt(r.seq, end) && seq_gt(r.end_seq(), start) {
            r.retransmitted = true;
            r.sent_at_cycles = now;
        }
    }
    if probe {
        return;
    }
    if t.loss.retrans_stamp.is_none() {
        t.loss.retrans_stamp = Some(now);
        t.loss.retrans_ts = tsval_now();
    }
    let segs = end.wrapping_sub(start).div_ceil(send_mss(t)) as i32;
    t.loss.undo_retrans = t.loss.undo_retrans.max(0).saturating_add(segs);
    count_prr_out(t, end.wrapping_sub(start));
}

/// `tp->prr_out`: bytes sent during a window reduction.
pub(crate) fn count_prr_out(t: &mut Tcb, bytes: u32) {
    if in_cwnd_reduction(t) {
        t.loss.prr_out = t.loss.prr_out.saturating_add(bytes);
    }
}

/// How long an unanswered active open with `syn_retries` (0: the sysctl)
/// takes until `tcp_write_timeout` ends it.
pub(crate) fn syn_timeout_ns(syn_retries: u8) -> u64 {
    let retries = match syn_retries {
        0 => sysctl::TCP_SYN_RETRIES.load(Ordering::Relaxed),
        n => u32::from(n),
    };
    let linear = sysctl::TCP_SYN_LINEAR_TIMEOUTS.load(Ordering::Relaxed);
    let rto_max = u64::from(sysctl::TCP_RTO_MAX_MS.load(Ordering::Relaxed)) * 1_000_000;
    let mut rto = RTO_INITIAL_NS.min(rto_max);
    let mut total = 0u64;
    // At most 254 rounds: both limits are at most `MAX_TCP_SYNCNT`.
    for timeouts in 1..=retries.saturating_add(linear).saturating_add(1) {
        total = total.saturating_add(rto);
        if timeouts > linear {
            rto = rto.saturating_mul(2).min(rto_max);
        }
    }
    total
}

/// Our SYN or SYN-ACK was acknowledged: `tcp_clean_rtx_queue` for its
/// record, `tcp_ack_update_rtt`, and what `tcp_init_transfer` resets after a
/// handshake that lost segments. `tsecr` is the timestamp the peer echoed.
pub(crate) fn syn_acked(t: &mut Tcb, tsecr: Option<u32>) {
    let resent = t.total_retrans;
    if let Some(syn) = t.retx_queue.pop_front() {
        t.flightsize = t.flightsize.saturating_sub(syn.len);
        let rtt = match syn.retransmitted {
            false => Some(elapsed_ns(syn.sent_at_cycles)),
            true => tsecr_rtt_ns(t, tsecr),
        };
        if let Some(rtt) = rtt {
            let (una, high) = (t.snd_una, t.snd_high);
            t.rtt.sample_acked(rtt, una, high);
        }
    }
    clear_xmit_timer(t);
    if resent != 0 {
        t.rtt.syn_fallback();
        // "ssthresh may have been reduced unnecessarily during. 3WHS.
        // Restore it back to its initial default." The window starts from
        // one segment only if more than one SYN was resent.
        t.cong.ssthresh = INFINITE_SSTHRESH;
        t.cong.cwnd = match resent {
            1 => t.cong.mss.saturating_mul(10),
            _ => t.cong.mss,
        };
    }
    t.rto_count = 0;
    t.loss.total_rto = 0;
    set_open(t);
    t.loss.retrans_stamp = None;
    t.loss.undo_marker = None;
    t.loss.prior_ssthresh = 0;
    t.loss.high_seq = t.snd_high;
}

/// `tcp_rtt_tsopt_us`: the round trip an echoed timestamp shows; both are
/// millisecond clocks.
pub(crate) fn tsecr_rtt_ns(t: &Tcb, tsecr: Option<u32>) -> Option<u64> {
    if !t.opts.timestamps_active {
        return None;
    }
    let delta = tsval_now().wrapping_sub(tsecr.filter(|&ts| ts != 0)?);
    // "delta may be zero": a round trip shorter than the clock's tick.
    (delta < u32::MAX / 2).then(|| u64::from(delta.max(1)) * 1_000_000)
}
