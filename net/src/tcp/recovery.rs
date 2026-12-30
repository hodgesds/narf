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
//! The congestion window, what is in flight and what arrived are counted in segments, as in
//! Linux. Each record of the retransmit queue knows how many it stands for
//! ([`OutSeg::segs`]). The peer's window is in bytes.
//!
//! ## Marks
//!
//! As in Linux every outstanding segment carries marks ([`OutSeg`]): SACKed,
//! lost, resent. RACK, duplicate ACKs and the timeout mark segments lost;
//! `tcp::core` then resends what [`next_resend`] names while the window has
//! room. `snd_nxt` only moves forward.
//!
//! [`OutSeg`]: super::retransmit::OutSeg

use narf_lib::sysctl::tcp::Tunables;
use narf_scheduler::narf_time::{cycles_to_ns, monotonic_ns, now_cycles, ns_to_cycles};

use crate::pkt_tcp::FLAG_FIN;

use super::congestion::{seq_gt, seq_lt};
use super::core::{send_mss, tsval_now, Tcb, MAX_RECORDS};
use super::defer::SynAckTimer;
use super::mib::{self, Mib};
use super::rack::{Rack, NO_DUPTHRESH, STATIC_REO_WND};
use super::retransmit::{
    segments_of, OutSeg, RttEstimator, RTO_INITIAL_NS, RTO_MAX_NS, RTO_MIN_NS,
};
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
pub(super) const INFINITE_SSTHRESH: u32 = u32::MAX;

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

/// `icsk_pending`: what the transmit timer is armed for, or was when it
/// fired and its handler still runs.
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
    /// `packets_out`: the segments of all records of the retransmit queue, and those that
    /// SND.NXT has passed but whose record is made only once the device has them
    /// ([`packets_sent`]).
    pub packets_out: u32,
    /// `icsk_ca_state`.
    pub ca_state: CaState,
    /// `icsk_pending`; [`XmitTimer::Rto`] also stands for none.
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
    pub(crate) zero_window: bool,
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
    /// `prr_delivered`, `prr_out`: segments delivered and sent since the window
    /// reduction began (RFC 6937).
    pub prr_delivered: u32,
    pub prr_out: u32,
    /// `frto`: the timeout is not yet known to have been genuine (RFC 5682).
    pub frto: bool,
    /// `sacked_out` without SACK: how many segments the duplicate ACKs say
    /// have arrived.
    pub reno_sacked: u32,
    /// `delivered`: segments the peer reported as arrived, one more than
    /// the first (our SYN).
    pub delivered: u32,
    /// `icsk_probes_out`: zero-window probes since the last ACK.
    pub probes_out: u32,
    /// `icsk_backoff`, for those probes.
    pub probe_backoff: u32,
    /// `icsk_probes_tstamp`: when the probe timer first fired, in cycles,
    /// while the window has not opened since.
    pub probes_since: Option<u64>,
    /// `lost`: segments ever marked lost.
    pub lost: u32,
    /// Some record of the retransmit queue is marked lost or resent.
    marked: bool,
    /// `tcp_write_wakeup`: with nothing in flight the next segment goes out by itself, cut to
    /// the peer's window, whatever Nagle's algorithm and TCP_CORK say.
    pub wakeup: bool,
    /// `TCP_NAGLE_OFF`: send small segments too.
    pub nagle_off: bool,
}

impl LossState {
    /// A connection that has sent nothing, with initial sequence number
    /// `iss`.
    pub const fn new(iss: u32) -> Self {
        Self {
            packets_out: 0,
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
            reno_sacked: 0,
            delivered: 1,
            probes_out: 0,
            probe_backoff: 0,
            probes_since: None,
            lost: 0,
            marked: false,
            wakeup: false,
            nagle_off: false,
        }
    }
}

fn stat(t: &Tcb, counter: Mib) {
    mib::count(t, counter, 1);
}

/// Nanoseconds since cycle stamp `stamp`.
fn elapsed_ns(stamp: u64) -> u64 {
    cycles_to_ns(now_cycles().wrapping_sub(stamp))
}

/// `tcp_event_new_data_sent`: `segs` segments of new data go out now, and SND.NXT is past
/// them. Their record follows once the device has taken them, or [`not_sent`].
pub(crate) fn packets_sent(t: &mut Tcb, segs: u32) {
    t.loss.packets_out = t.loss.packets_out.saturating_add(segs);
}

/// `segs` segments that [`packets_sent`] counted are not in flight: the device did not take
/// them, or they were acknowledged before their record was made.
pub(crate) fn not_sent(t: &mut Tcb, segs: u32) {
    t.loss.packets_out = t.loss.packets_out.saturating_sub(segs);
}

/// `tcp_adjust_pcount`: a record of `before` segments has `after` of them now.
fn adjust_segs(t: &mut Tcb, before: u32, after: u32) {
    not_sent(t, before);
    packets_sent(t, after);
}

/// `tp->sacked_out`, `tp->lost_out` and `tp->retrans_out`.
pub(super) fn marked_segments(t: &Tcb) -> [u32; 3] {
    let mut counts = [0u32; 3];
    for r in t.retx_queue.iter() {
        for (count, is_marked) in counts.iter_mut().zip([r.sacked, r.lost, r.resent]) {
            if is_marked {
                *count = count.saturating_add(r.segs);
            }
        }
    }
    // Without SACK the duplicate ACKs count.
    counts[0] = counts[0].max(t.loss.reno_sacked);
    counts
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
    if t.loss.timer != XmitTimer::Rto {
        rto = rto_delta_ns(t).max(JIFFY_NS as i64) as u64;
    }
    let pacing = pacing_delay_ns(t);
    reset_xmit_timer(t, XmitTimer::Rto, rto.saturating_add(pacing));
}

/// `tcp_schedule_loss_probe`: arm the timer for a tail loss probe in two
/// round trips instead of the timeout, or at the timeout if that is sooner.
/// Whether it was armed.
fn schedule_loss_probe(t: &mut Tcb, advancing_rto: bool) -> bool {
    let early_retrans = t.ctl.early_retrans.unsigned();
    if !matches!(early_retrans, 3 | 4)
        || !t.opts.sack_active
        || !matches!(t.loss.ca_state, CaState::Open | CaState::Cwr)
        // The handshake's segments are no part of a flight.
        || matches!(t.state, TcpState::SynSent | TcpState::SynReceived)
    {
        return false;
    }
    let lone = t.loss.packets_out == 1;
    let mut timeout = match t.rtt.valid {
        // "Add minimum RTO to account for delayed ack when there's one
        // outstanding packet."
        true if lone => (t.rtt.srtt_ns * 2).saturating_add(t.rtt.rto_min_ns),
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
    // The window probe is not pending any more.
    t.persist_deadline_cycles = 0;
    t.loss.probe_backoff = 0;
    if first || t.loss.timer == XmitTimer::LossProbe {
        rearm_rto(t);
    }
    schedule_loss_probe(t, false);
}

/// `tcp_xmit_retransmit_queue` resent the oldest segment: the timeout starts
/// over, unless the reordering timer is running.
pub(crate) fn head_resent(t: &mut Tcb) {
    if t.loss.timer == XmitTimer::Reo {
        return;
    }
    let after = t.rtt.current_rto().saturating_add(pacing_delay_ns(t));
    reset_xmit_timer(t, XmitTimer::Rto, after);
}

/// An answer to our SYN acknowledged something else
/// (`tcp_rcv_synsent_state_process`): "Previous FIN/ACK or RST/ACK might be
/// ignored", so the first repetition goes out now instead of at the timeout.
pub(crate) fn hasten_syn(t: &mut Tcb) {
    if t.rto_count == 0 && !t.retx_queue.is_empty() {
        reset_xmit_timer(t, XmitTimer::Rto, TIMEOUT_MIN_NS);
    }
}

/// `tcp_rack_mark_lost`: the reordering window of the last segment that may
/// be lost ends in `wait_ns`.
fn arm_reo_timer(t: &mut Tcb, wait_ns: u64) {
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
    let next = send_head(t);
    // `tcp_snd_wnd_test`: only the peer's window counts here.
    if next != 0 && next <= receiver_room(t, t.snd_nxt) {
        t.loss.tlp_new_data = true;
        return LossProbe::NewData;
    }
    if still_in_host_queue(t, last.seq) {
        rearm_rto(t);
        return LossProbe::None;
    }
    let data = last.len - u32::from(last.flags & FLAG_FIN != 0);
    let start = last.seq.wrapping_add(data.saturating_sub(1) / mss * mss);
    match seq_lt(start, t.snd_una) {
        true => LossProbe::Tail(t.snd_una),
        false => LossProbe::Tail(start),
    }
}

/// A tail loss probe is about to be handed to the device: "Record snd_nxt
/// for loss detection". Linux does it after the transmission, with the
/// socket locked; here the ACK for the probe can be processed before the
/// transmission returns.
pub(crate) fn loss_probe_starts(t: &mut Tcb, retransmission: bool) {
    t.loss.tlp_high_seq = Some(t.snd_nxt);
    t.loss.tlp_retrans = retransmission;
}

/// `tcp_send_loss_probe` after the transmission: the timeout starts from
/// now, or if the device refused the probe, there is none and the timeout
/// counts from the oldest segment's transmission.
pub(crate) fn loss_probe_sent(t: &mut Tcb, sent: bool) {
    if sent {
        stat(t, Mib::LossProbes);
        clear_xmit_timer(t);
    } else {
        t.loss.tlp_high_seq = None;
        t.loss.tlp_retrans = false;
    }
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

/// What the next segment of new data takes of the sequence space, a FIN that goes with
/// it too (`tcp_send_head`); 0 if nothing waits to be sent.
pub(super) fn send_head(t: &Tcb) -> u32 {
    let mss = send_mss(t);
    let unsent = t.send_buf.unsent_len();
    if unsent > mss as usize {
        return mss;
    }
    let fin = t.fin_sent && t.snd_nxt.wrapping_add(unsent as u32) == t.fin_seq;
    unsent as u32 + u32::from(fin)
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
    /// `FLAG_SACK_RENEGING`: SND.UNA stands at a segment the peer SACKed.
    pub reneging: bool,
    /// `FLAG_SET_XMIT_TIMER`: the timeout or loss probe starts over.
    pub set_timer: bool,
    /// `FLAG_LOST_RETRANS`: it shows that a retransmission was lost.
    pub lost_retrans: bool,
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

/// What the segments an ACK covers add up to (`struct tcp_sacktag_state`,
/// `struct rate_sample`).
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct Delivered {
    /// `first_sackt`: how long ago the first segment newly SACKed and never
    /// resent was sent.
    pub sack_age_ns: Option<u64>,
    /// The round trip that gives. From here on only of a record of one
    /// segment ([`OutSeg::shared`]).
    pub sack_rtt_ns: Option<u64>,
    /// `first_ackt`: the same for the cumulative ACK.
    pub rtt_ns: Option<u64>,
    /// `FLAG_RETRANS_DATA_ACKED`.
    pub retrans_acked: bool,
    /// The most recently sent of them: transmission time, end, and
    /// `tp->delivered` at that time.
    newest: Option<(u64, u32, u32)>,
    /// And what else that knew of the rate.
    mark: super::delivery::Mark,
}

impl Delivered {
    /// `FLAG_ACK_MAYBE_DELAYED`: an ACK of `acked` bytes tells of nothing but one
    /// segment smaller than `mss`, with none before it on the way. `total` is
    /// `tp->delivered` now.
    pub(crate) fn may_be_delayed(&self, acked: u32, mss: u32, total: u32) -> bool {
        let alone = |(_, _, before): (u64, u32, u32)| before.wrapping_add(1) == total;
        (1..mss).contains(&acked) && !self.retrans_acked && self.newest.is_some_and(alone)
    }

    /// `ca_rtt_us`: how long ago at `now` the segment was sent that was the last one of
    /// them. Nothing resent tells that.
    pub(crate) fn last_rtt_ns(&self, now: u64) -> Option<u64> {
        let (sent, ..) = self.newest.filter(|_| !self.retrans_acked)?;
        Some(cycles_to_ns(now.wrapping_sub(sent)))
    }

    /// `tcp_rate_skb_delivered`.
    fn note(&mut self, r: &OutSeg) {
        let newer = self.newest.is_none_or(|(sent, end, _)| {
            let later = r.sent_at_cycles.wrapping_sub(sent) as i64;
            later > 0 || (later == 0 && seq_gt(r.end_seq(), end))
        });
        if newer {
            self.newest = Some((r.sent_at_cycles, r.end_seq(), r.delivered));
            self.mark = r.mark;
        }
    }

    /// The most recently sent of them: when, `tp->delivered` at that time, and its mark.
    pub(crate) fn newest_mark(&self) -> Option<(u64, u32, super::delivery::Mark)> {
        self.newest
            .map(|(sent, _, before)| (sent, before, self.mark))
    }
}

/// `tcp_rack_advance`. "If the sacked packet was retransmitted, it's
/// ambiguous whether the retransmission or the original was sacked": it does
/// not count if the answer came quicker than any round trip.
///
/// Of segments that share a record the round trip is at most that of the
/// first one. Any shorter time would make others look overdue that are not.
fn rack_advance(rack: &mut Rack, r: &OutSeg, now: u64, min_rtt_ns: u64) {
    let since = now.wrapping_sub(r.sent_at_cycles);
    let rtt = cycles_to_ns(since.saturating_add(r.spread_cycles));
    if rtt < min_rtt_ns && r.retransmitted {
        return;
    }
    rack.advance(r.sent_at_cycles, r.end_seq(), rtt);
}

/// `tcp_highest_sack_seq`: where the highest SACKed segment starts.
pub(crate) fn highest_sack_seq(t: &Tcb) -> u32 {
    if t.scoreboard.blocks.is_empty() {
        return t.snd_una;
    }
    let highest = t.retx_queue.iter().rev().find(|r| r.sacked);
    highest.map_or(t.snd_una, |r| r.seq)
}

/// `tcp_check_sack_reordering`: the segment at `low_seq` arrived, never
/// resent, after one sent later. `ts`: a timestamp showed it.
fn check_sack_reordering(t: &mut Tcb, low_seq: u32, ts: bool) {
    let highest = highest_sack_seq(t);
    let mss = send_mss(t);
    let max = t.ctl.max_reordering.unsigned();
    if t.rack.check_reordering(low_seq, highest, mss, max) {
        let counter = match ts {
            true => Mib::TsReorder,
            false => Mib::SackReorder,
        };
        stat(t, counter);
    }
}

/// `tcp_sacktag_write_queue`: mark what `blocks` cover as SACKed. They are
/// valid, past SND.UNA and no D-SACK.
pub(crate) fn sacktag(
    t: &mut Tcb,
    blocks: &[SackBlock],
    now: u64,
    flags: &mut AckFlags,
    d: &mut Delivered,
) {
    if blocks.is_empty() {
        return;
    }
    let prior_fack = highest_sack_seq(t);
    for b in blocks {
        // The peer chooses the edges, so it gets a limited number of cuts.
        for at in [b.left, b.right] {
            if t.retx_queue.len() < MAX_FRAGMENTS {
                fragment(t, at);
            }
        }
    }
    let (high_seq, min_rtt_ns) = (t.loss.high_seq, t.rtt.min_rtt_ns);
    let mut reord = t.snd_nxt;
    let mut segs = 0u32;
    let rack = &mut t.rack;
    for r in t.retx_queue.iter_mut() {
        let covered = blocks
            .iter()
            .any(|b| !seq_lt(r.seq, b.left) && !seq_gt(r.end_seq(), b.right));
        if !covered || r.sacked {
            continue;
        }
        rack_advance(rack, r, now, min_rtt_ns);
        if !r.retransmitted {
            // "New sack for not retransmitted frame, which was in hole. It
            // is reordering."
            if seq_lt(r.seq, prior_fack) && seq_lt(r.seq, reord) {
                reord = r.seq;
            }
            if !seq_gt(r.end_seq(), high_seq) {
                flags.orig_acked = true;
            }
            let rtt = cycles_to_ns(now.wrapping_sub(r.sent_at_cycles));
            d.sack_age_ns.get_or_insert(rtt);
            if !r.shared() {
                d.sack_rtt_ns.get_or_insert(rtt);
            }
        }
        d.note(r);
        r.sacked = true;
        r.lost = false;
        r.resent = false;
        flags.data_sacked = true;
        segs = segs.saturating_add(r.segs);
    }
    t.scoreboard.update_from(blocks);
    t.loss.delivered = t.loss.delivered.wrapping_add(segs);
    if t.loss.ca_state != CaState::Loss || t.loss.undo_marker.is_some() {
        check_sack_reordering(t, reord, false);
    }
}

/// `tcp_clean_rtx_queue`: release the records below SND.UNA, which the ACK
/// has just moved from `prior_una`, or their acknowledged part. `prior_fack` is
/// [`highest_sack_seq`] from before the ACK. Returns how many bytes.
pub(crate) fn clean_rtx_queue(
    t: &mut Tcb,
    now: u64,
    (prior_una, prior_fack): (u32, u32),
    flags: &mut AckFlags,
    d: &mut Delivered,
) -> u32 {
    let ack = t.snd_una;
    let (high_seq, min_rtt_ns, mss) = (t.loss.high_seq, t.rtt.min_rtt_ns, send_mss(t));
    let sack = t.opts.sack_active;
    let echoed_ns = tsecr_rtt_ns(t, flags.tsecr);
    let mut reord = t.snd_nxt;
    let (mut released, mut segs, mut acked) = (0u32, 0u32, 0u32);
    while let Some(r) = t.retx_queue.front().copied() {
        if !seq_lt(r.seq, ack) {
            break;
        }
        let whole = !seq_gt(r.end_seq(), ack);
        let cut = match whole {
            true => r.len,
            false => ack.wrapping_sub(r.seq),
        };
        // `tcp_tso_acked`: only whole segments count.
        let count = match whole {
            true => r.segs,
            false => r.segs.saturating_sub(r.parts(cut, mss).1),
        };
        if whole {
            t.retx_queue.pop_front();
        } else if let Some(front) = t.retx_queue.front_mut() {
            front.seq = ack;
            front.len -= cut;
            front.segs -= count;
            front.seglen = front.seglen.min(front.len);
        }
        released = released.saturating_add(cut);
        not_sent(t, count);
        if count == 0 {
            break;
        }
        let since = cycles_to_ns(now.wrapping_sub(r.sent_at_cycles));
        if r.retransmitted {
            d.retrans_acked = true;
        } else if !r.sacked {
            if !r.shared() {
                d.rtt_ns.get_or_insert(since);
            }
            if seq_lt(r.seq, reord) {
                reord = r.seq;
            }
            if !seq_gt(r.end_seq(), high_seq) {
                flags.orig_acked = true;
            }
        }
        acked = acked.saturating_add(count);
        if sack && !r.sacked {
            segs = segs.saturating_add(count);
            // `tcp_skb_spurious_retrans`: the echoed timestamp is older than
            // the retransmission. That clock ticks in milliseconds.
            let spurious = r.retransmitted
                && echoed_ns.is_some_and(|rtt| rtt > since.saturating_add(2_000_000));
            if !spurious {
                // Up to what arrived: the rest of a shared record is later.
                let part = OutSeg { len: cut, ..r };
                rack_advance(&mut t.rack, &part, now, min_rtt_ns);
            }
        }
        d.note(&r);
        if !whole {
            break;
        }
    }
    // Segments whose ACK came before their record was made are delivered too. How long each
    // was is not known here; they leave `packets_out` when the sender finds them
    // acknowledged.
    let early = ack.wrapping_sub(prior_una).saturating_sub(released);
    if early != 0 {
        segs = segs.saturating_add(segments_of(early, mss));
    }
    t.scoreboard.prune_below(ack);
    t.loss.delivered = t.loss.delivered.wrapping_add(segs);
    if t.loss.marked {
        t.loss.marked = t.retx_queue.iter().any(|r| r.lost || r.resent);
    }
    if !sack {
        if acked != 0 {
            remove_reno_sacks(t, acked);
        }
        // Without SACK nothing says which copy made the progress.
        if d.retrans_acked {
            flags.orig_acked = false;
        }
    } else if seq_lt(reord, prior_fack) {
        // "Non-retransmitted hole got filled? That's reordering".
        check_sack_reordering(t, reord, false);
    }
    flags.reneging = t.retx_queue.front().is_some_and(|r| r.sacked);
    released
}

/// `tcp_rack_update_reo_wnd`, for an ACK that delivered `d`.
pub(crate) fn update_reo_wnd(t: &mut Tcb, d: &Delivered) {
    if t.ctl.recovery.unsigned() & STATIC_REO_WND != 0 {
        return;
    }
    if let Some((_, _, prior_delivered)) = d.newest {
        t.rack.update_reo_wnd(prior_delivered, t.loss.delivered);
    }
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
    if seq_lt(first.left, ack) {
        stat(t, Mib::DsackRecv);
    } else {
        let second = blocks.get(1)?;
        if seq_gt(first.right, second.right) || seq_lt(first.left, second.left) {
            return None;
        }
        stat(t, Mib::DsackOfoRecv);
    }
    let segs = dsack_seen(t, first, flags);
    match segs {
        0 => stat(t, Mib::DsackIgnoredDubious),
        n => mib::count(t, Mib::DsackRecvSegs, n),
    }
    Some((first, segs))
}

/// `tcp_dsack_seen`; 0 for a D-SACK to ignore.
fn dsack_seen(t: &mut Tcb, block: SackBlock, flags: &mut AckFlags) -> u32 {
    // "Dubious DSACK: DSACKed range greater than maximum advertised rwnd".
    if !seq_lt(block.left, block.right) || block.len() > t.max_window {
        return 0;
    }
    let mss = send_mss(t);
    let mut segs = 1;
    if block.len() > mss {
        segs = block.len().div_ceil(mss);
    } else if t.loss.tlp_high_seq == Some(block.right) {
        flags.dsack_tlp = true;
    }
    t.loss.dsack_dups = t.loss.dsack_dups.saturating_add(segs);
    // "Skip the DSACK if dup segs weren't retransmitted by sender".
    if t.loss.dsack_dups > t.total_retrans {
        return 0;
    }
    // "RACK ignores DSACKs that happen without seeing reordering, or that
    // match TLP probes".
    if t.rack.reord_seen != 0 && !flags.dsack_tlp {
        t.rack.dsack_seen = true;
    }
    flags.dsack = true;
    // "A spurious retransmission is delivered".
    t.loss.delivered = t.loss.delivered.wrapping_add(segs);
    segs
}

/// Count down to an undo: retransmissions of this recovery were needless. A
/// D-SACK for data released before this ACK counts `segs`
/// (`tcp_check_dsack`), any other the resent segments it covers
/// (`tcp_sacktag_one`).
pub(crate) fn note_dsack(t: &mut Tcb, block: SackBlock, segs: u32, prior_una: u32) {
    let marker = t.loss.undo_marker;
    let mut needless = 0u32;
    if !seq_gt(block.right, prior_una) {
        if marker.is_some_and(|marker| seq_gt(block.right, marker)) {
            needless = segs;
        }
    } else {
        for r in t.retx_queue.iter_mut() {
            if !r.retransmitted || seq_lt(r.seq, block.left) || seq_gt(r.end_seq(), block.right) {
                continue;
            }
            if marker.is_some_and(|marker| seq_gt(r.end_seq(), marker)) {
                needless = needless.saturating_add(r.segs);
            }
            // "We can detect redundant retransmission ... and clear it."
            r.resent = false;
        }
    }
    if marker.is_some() && t.loss.undo_retrans > 0 {
        let needless = needless.min(i32::MAX as u32) as i32;
        t.loss.undo_retrans = (t.loss.undo_retrans - needless).max(0);
    }
}

// ── Finding losses ──────────────────────────────────────────────────

/// `tcp_mark_skb_lost` for record `i`. Whether a retransmission was lost.
fn mark_lost(t: &mut Tcb, i: usize) -> bool {
    let r = &mut t.retx_queue[i];
    if r.sacked || r.needs_resend() {
        return false;
    }
    let again = r.lost;
    r.lost = true;
    r.resent = false;
    let segs = r.segs;
    t.loss.marked = true;
    t.loss.lost = t.loss.lost.wrapping_add(segs);
    if again && !t.in_syn_queue {
        // "Account for retransmits that are lost again". A request of a
        // listener has no such count.
        mib::count(t, Mib::LostRetransmit, segs);
    }
    again
}

/// `lost_out != 0`, which is also `tcp_time_to_recover`.
fn any_lost(t: &Tcb) -> bool {
    t.loss.marked && t.retx_queue.iter().any(|r| r.lost)
}

/// `sacked_out`: segments the peer holds past SND.UNA.
fn sacked_out(t: &Tcb) -> u32 {
    if !t.opts.sack_active {
        return t.loss.reno_sacked;
    }
    if t.scoreboard.blocks.is_empty() {
        return 0;
    }
    marked_segments(t)[0]
}

/// `tcp_rack_detect_loss`: mark every segment lost that was sent before one
/// that arrived and is overdue. Returns how long until the last of those
/// that may only be late is overdue (0: there is none), and whether a
/// retransmission was lost.
fn rack_detect_loss(t: &mut Tcb) -> (u64, bool) {
    // `tcp_rack_reo_wnd`.
    let hurry = t.loss.ca_state >= CaState::Recovery
        || (sacked_out(t) >= t.rack.reordering && t.ctl.recovery.unsigned() & NO_DUPTHRESH == 0);
    let reo_wnd = t.rack.reo_wnd_ns(t.rtt.min_rtt_ns, t.rtt.srtt_ns, hurry);
    let now = now_cycles();
    let (mut wait_ns, mut lost_retrans) = (0u64, false);
    for i in 0..t.retx_queue.len() {
        let r = &t.retx_queue[i];
        if r.sacked || r.needs_resend() || !t.rack.sent_before(r.sent_at_cycles, r.end_seq()) {
            continue;
        }
        let since = cycles_to_ns(now.wrapping_sub(r.sent_at_cycles));
        let remaining = t.rack.remaining_ns(since, reo_wnd);
        if remaining <= 0 {
            lost_retrans |= mark_lost(t, i);
        } else {
            wait_ns = wait_ns.max(remaining as u64);
        }
    }
    (wait_ns, lost_retrans)
}

/// `tcp_newreno_mark_lost`: three duplicate ACKs, or an ACK in fast recovery
/// that does not end it, condemn the oldest segment.
fn newreno_mark_lost(t: &mut Tcb, advanced: bool) {
    let state = t.loss.ca_state;
    let lost = (state < CaState::Recovery && t.loss.reno_sacked >= t.rack.reordering)
        || (state == CaState::Recovery && advanced);
    let Some(head) = t.retx_queue.front().copied().filter(|r| lost && !r.lost) else {
        return;
    };
    let mss = send_mss(t);
    if head.len > mss {
        fragment(t, head.seq.wrapping_add(mss));
    }
    mark_lost(t, 0);
}

/// `tcp_identify_packet_loss`.
fn identify_packet_loss(t: &mut Tcb, flags: &mut AckFlags) {
    if t.retx_queue.is_empty() {
        return;
    }
    if !t.opts.sack_active {
        newreno_mark_lost(t, flags.advanced);
        return;
    }
    // `tcp_rack_mark_lost`: "avoid unnecessary queue scanning".
    if !core::mem::take(&mut t.rack.advanced) {
        return;
    }
    let (wait_ns, lost_retrans) = rack_detect_loss(t);
    flags.lost_retrans |= lost_retrans;
    if wait_ns != 0 {
        arm_reo_timer(t, wait_ns);
        flags.set_timer = false;
    }
}

/// `tcp_rack_reo_timeout`: the reordering window is over. Whether there is
/// something to resend.
pub(crate) fn rack_reo_timeout(t: &mut Tcb) -> bool {
    let lost = t.loss.lost;
    rack_detect_loss(t);
    if t.loss.lost == lost {
        return false;
    }
    if t.loss.ca_state != CaState::Recovery {
        enter_recovery(t);
        if !t.cc.has_cong_control() {
            cwnd_reduction(t, 1, true, false);
        }
    }
    true
}

/// `tcp_limit_reno_sacked`: no more duplicate ACKs count than segments can have
/// arrived. Whether there were more.
fn limit_reno_sacked(t: &mut Tcb) -> bool {
    if t.loss.reno_sacked == 0 {
        return false;
    }
    let packets_out = t.loss.packets_out;
    let [_, lost_out, _] = marked_segments(t);
    let holes = lost_out.max(1).min(packets_out);
    if t.loss.reno_sacked.saturating_add(holes) <= packets_out {
        return false;
    }
    t.loss.reno_sacked = packets_out - holes;
    true
}

/// `tcp_check_reno_reordering`: more duplicate ACKs than segments in flight
/// mean that some were only reordered.
fn check_reno_reordering(t: &mut Tcb, addend: u32) {
    if !limit_reno_sacked(t) {
        return;
    }
    let packets_out = t.loss.packets_out;
    let max = t.ctl.max_reordering.unsigned();
    t.rack.reordering = packets_out.saturating_add(addend).min(max);
    t.rack.reord_seen = t.rack.reord_seen.saturating_add(1);
    stat(t, Mib::RenoReorder);
}

/// `tcp_add_reno_sack`: a duplicate ACK says that a segment arrived.
fn add_reno_sack(t: &mut Tcb) {
    let prior = t.loss.reno_sacked;
    t.loss.reno_sacked = prior.saturating_add(1);
    check_reno_reordering(t, 0);
    let delivered = t.loss.reno_sacked.saturating_sub(prior);
    t.loss.delivered = t.loss.delivered.wrapping_add(delivered);
}

/// `tcp_remove_reno_sacks`: "One ACK acked hole. The rest eat duplicate
/// ACKs."
fn remove_reno_sacks(t: &mut Tcb, acked: u32) {
    let delivered = acked.saturating_sub(t.loss.reno_sacked).max(1);
    t.loss.delivered = t.loss.delivered.wrapping_add(delivered);
    t.loss.reno_sacked = t.loss.reno_sacked.saturating_sub(acked - 1);
    check_reno_reordering(t, acked);
}

// ── Window reductions and states ────────────────────────────────────

/// `tcp_init_cwnd_reduction`: a reduction of the window begins.
fn init_cwnd_reduction(t: &mut Tcb) {
    t.loss.high_seq = t.snd_nxt;
    t.loss.tlp_high_seq = None;
    t.loss.prior_cwnd = t.cong.cwnd;
    t.loss.prr_delivered = 0;
    t.loss.prr_out = 0;
    t.cong.cwnd_cnt = 0;
    t.cc.recalc_ssthresh(&mut t.cong);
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
        t.cong.cwnd = t.cong.ssthresh.max(1);
    }
}

/// `tcp_in_cwnd_reduction`.
pub(crate) fn in_cwnd_reduction(t: &Tcb) -> bool {
    matches!(t.loss.ca_state, CaState::Cwr | CaState::Recovery)
}

/// `tcp_cwnd_reduction`: proportional rate reduction. The window comes down
/// to the threshold over a round trip as segments leave the network, instead of
/// at once. An ACK told of `delivered` more, and showed a loss if `lost`.
pub(crate) fn cwnd_reduction(t: &mut Tcb, delivered: u32, lost: bool, advanced: bool) {
    if delivered == 0 || t.loss.prior_cwnd == 0 {
        return;
    }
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
            send = send.saturating_add(1);
        }
        send.min(ssthresh - flight)
    };
    // "Force a fast retransmit upon entering fast recovery".
    let send = send.max(u32::from(out == 0));
    t.cong.cwnd = flight.saturating_add(send).max(1);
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
    // "Retransmission still in flight may cause DSACKs later", a tail loss
    // probe too. "Finally, avoid 0, because undo_retrans==0 means 'can undo
    // now'".
    let mut out = match t.loss.marked {
        true => marked_segments(t)[2],
        false => 0,
    };
    if t.loss.tlp_high_seq.is_some() && t.loss.tlp_retrans {
        out = out.saturating_add(1);
    }
    t.loss.undo_retrans = match out {
        0 => -1,
        n => n.min(i32::MAX as u32) as i32,
    };
}

/// `tcp_enter_recovery`: fast recovery begins.
fn enter_recovery(t: &mut Tcb) {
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
    // The window may be coming down already, and once is enough.
    if !in_cwnd_reduction(t) {
        t.loss.prior_ssthresh = current_ssthresh(t);
        init_cwnd_reduction(t);
    }
    t.loss.frto = false;
    t.loss.ca_state = CaState::Recovery;
    t.cong.in_recovery = true;
    t.cong.recover_point = t.loss.high_seq;
}

/// `tcp_set_ca_state(sk, TCP_CA_Open)`.
fn set_open(t: &mut Tcb) {
    t.loss.ca_state = CaState::Open;
    t.loss.frto = false;
    t.cong.in_recovery = false;
}

/// `retrans_out != 0`.
fn retrans_out(t: &Tcb) -> bool {
    t.loss.marked && t.retx_queue.iter().any(|r| r.resent)
}

/// `tcp_any_retrans_done`: something resent is still outstanding, or the
/// oldest segment was resent at any time.
fn any_retrans_done(t: &Tcb) -> bool {
    retrans_out(t) || t.retx_queue.front().is_some_and(|r| r.retransmitted)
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
        for r in t.retx_queue.iter_mut() {
            r.lost = false;
        }
    }
    if t.loss.prior_ssthresh != 0 {
        // `tcp_reno_undo_cwnd`.
        t.cong.cwnd = t.cong.cwnd.max(t.loss.prior_cwnd);
        t.cong.ssthresh = t.cong.ssthresh.max(t.loss.prior_ssthresh);
    }
    t.loss.undo_marker = None;
    // "Force RACK to re-exam losses".
    t.rack.advanced = true;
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
    } else {
        t.rack.recovery_ended();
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
    t.rack.recovery_undone();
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
fn try_undo_partial(t: &mut Tcb, flags: &AckFlags, prior_una: u32) -> bool {
    if t.loss.undo_marker.is_none() || !packet_delayed(t, flags) {
        return false;
    }
    // "Plain luck! Hole if filled with delayed packet, rather than with a
    // retransmit. Check reordering."
    check_sack_reordering(t, prior_una, true);
    if retrans_out(t) {
        return true;
    }
    if !any_retrans_done(t) {
        t.loss.retrans_stamp = None;
    }
    undo_cwnd_reduction(t, true);
    stat(t, Mib::PartialUndo);
    t.cong.in_recovery = false;
    try_keep_open(t);
    false
}

/// `tcp_try_keep_open`: Open, or Disorder while something is still SACKed,
/// lost or resent.
fn try_keep_open(t: &mut Tcb) {
    // `tcp_left_out`.
    let left_out = !t.scoreboard.blocks.is_empty() || t.loss.reno_sacked != 0 || any_lost(t);
    let state = match left_out || any_retrans_done(t) {
        true => CaState::Disorder,
        false => CaState::Open,
    };
    if t.loss.ca_state != state {
        t.loss.ca_state = state;
        t.loss.high_seq = t.snd_nxt;
    }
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
        if seq_gt(t.snd_nxt, t.loss.high_seq) {
            if flags.data_sacked || flags.dupack {
                // "Step 3.a. loss was real".
                t.loss.frto = false;
            }
        } else if flags.advanced && !recovered {
            t.loss.high_seq = t.snd_nxt;
            // "Step 2.b. Try send new data".
            if send_head(t) != 0 && receiver_room(t, t.snd_nxt) != 0 {
                return Rexmit::New;
            }
            t.loss.frto = false;
        }
    }
    if recovered {
        // "F-RTO RFC5682 sec 3.1 step 2.a and 1st part of step 3.a".
        try_undo_recovery(t, flags);
        return Rexmit::None;
    }
    if !t.opts.sack_active {
        // "A Reno DUPACK means new data in F-RTO step 2.b above are
        // delivered. Lower inflight to clock out (re)transmissions."
        if seq_gt(t.snd_nxt, t.loss.high_seq) && flags.dupack {
            add_reno_sack(t);
        } else if flags.advanced {
            t.loss.reno_sacked = 0;
        }
    }
    Rexmit::Lost
}

/// `tcp_check_sack_reneging`: SND.UNA stopped at data the peer had SACKed.
/// Perhaps the ACKs of a burst were cut short; if it stays there, a timeout
/// soon resends it.
fn check_sack_reneging(t: &mut Tcb, flags: &mut AckFlags) -> bool {
    if !flags.reneging || !flags.advanced {
        return false;
    }
    let delay = (t.rtt.srtt_ns / 2).max(10_000_000);
    reset_xmit_timer(t, XmitTimer::Rto, delay);
    flags.set_timer = false;
    true
}

/// `tcp_fastretrans_alert`: the congestion state machine, run for an ACK
/// that is not plain progress. The caller has moved SND.UNA from
/// `prior_una`.
pub(crate) fn fastretrans_alert(t: &mut Tcb, flags: &mut AckFlags, prior_una: u32) -> Rexmit {
    let reno = !t.opts.sack_active;
    if t.retx_queue.is_empty() {
        t.loss.reno_sacked = 0;
    }
    // "B. In all the states check for reneging SACKs."
    if check_sack_reneging(t, flags) {
        return Rexmit::None;
    }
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
                if reno {
                    t.loss.reno_sacked = 0;
                }
                if try_undo_recovery(t, flags) {
                    return Rexmit::None;
                }
                end_cwnd_reduction(t);
            }
            _ => {}
        }
    }
    // "E. Process state."
    let mut rexmit = Rexmit::None;
    match t.loss.ca_state {
        CaState::Recovery => {
            if !flags.advanced {
                if reno && flags.dupack {
                    add_reno_sack(t);
                }
            } else if try_undo_partial(t, flags, prior_una) {
                return Rexmit::None;
            }
            if try_undo_dsack(t) {
                try_to_open(t);
            }
            identify_packet_loss(t, flags);
            if t.loss.ca_state != CaState::Recovery {
                if !any_lost(t) {
                    return Rexmit::None;
                }
                // "Undo reverts the recovery state. If loss is evident,
                // starts a new recovery".
                enter_recovery(t);
            }
            return Rexmit::Lost;
        }
        CaState::Loss => {
            rexmit = process_loss(t, flags);
            identify_packet_loss(t, flags);
            // "Change state if cwnd is undone or retransmits are lost".
            if t.loss.ca_state != CaState::Open && !flags.lost_retrans {
                return rexmit;
            }
        }
        _ => {}
    }
    if reno {
        if flags.advanced {
            t.loss.reno_sacked = 0;
        }
        if flags.dupack {
            add_reno_sack(t);
        }
    }
    if t.loss.ca_state <= CaState::Disorder {
        try_undo_dsack(t);
    }
    identify_packet_loss(t, flags);
    if !any_lost(t) {
        try_to_open(t);
        return rexmit;
    }
    if !super::mtu_probe::lost(t) {
        enter_recovery(t);
    }
    Rexmit::Lost
}

// ── What is in flight ───────────────────────────────────────────────

/// `tcp_packets_in_flight`: the segments that were sent, less what the peer SACKed and
/// what is lost, and what was resent of that.
pub(crate) fn in_flight(t: &Tcb) -> u32 {
    let sent = t.loss.packets_out;
    // Most of the time nothing is marked, and this runs for every segment sent.
    if !t.loss.marked && t.loss.reno_sacked == 0 && t.scoreboard.blocks.is_empty() {
        return sent;
    }
    let [sacked_out, lost_out, retrans_out] = marked_segments(t);
    let left_out = sacked_out.saturating_add(lost_out);
    sent.saturating_sub(left_out).saturating_add(retrans_out)
}

/// `tcp_xmit_retransmit_queue`'s choice: where the next segment to resend
/// starts, if the congestion window has room for it.
pub(crate) fn next_resend(t: &Tcb) -> Option<u32> {
    if !t.loss.marked {
        return None;
    }
    let next = t.retx_queue.iter().find(|r| r.needs_resend())?;
    (t.cong.cwnd > in_flight(t)).then_some(next.seq)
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
    let mut retries = t.ctl.orphan_retries.unsigned();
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

/// `icsk_syn_retries ? : sysctl`.
fn syn_retry_limit(t: &Tcb, default: u32) -> u32 {
    match t.syn_retries {
        0 => default,
        n => u32::from(n),
    }
}

/// `tcp_write_timeout`, and `reqsk_timer_handler`'s limit for the SYN-ACK of
/// a listener's child: whether the connection is given up.
fn write_timeout(t: &mut Tcb, synack: Option<SynAckTimer>) -> bool {
    if t.state == TcpState::SynReceived && t.parent_listener.is_some() {
        // `inet_csk_route_req`: each SYN-ACK has a route of its own.
        t.loss.route_stale = true;
        return match synack {
            Some(timer) => timer.expires(t.rto_count, t.synack_acked),
            None => t.rto_count >= syn_retry_limit(t, t.ctl.synack_retries.unsigned()),
        };
    }
    let retry_until = if matches!(t.state, TcpState::SynSent | TcpState::SynReceived) {
        if t.rto_count != 0 {
            t.loss.route_stale = true;
        }
        let retry_until = syn_retry_limit(t, t.ctl.syn_retries.unsigned());
        let mut max = retry_until;
        if t.state == TcpState::SynSent {
            max = max.saturating_add(t.ctl.syn_linear_timeouts.unsigned());
        }
        if t.rto_count >= max {
            return true;
        }
        retry_until
    } else {
        if retransmits_timed_out(t, t.ctl.retries1.unsigned(), 0) {
            super::mtu_probe::black_hole(t);
            t.loss.route_stale = true;
        }
        match t.orphan {
            true => orphan_retries(t, t.rtt.current_rto() < t.rtt.rto_max_ns),
            false => t.ctl.retries2.unsigned(),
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
    /// Send nothing, and call [`rto_sent`]: the half-open child waits for
    /// data ([`super::defer`]).
    Wait,
}

/// The first half of `tcp_retransmit_timer`, up to the retransmission.
/// `synack` is what its listener has set for a half-open child.
pub(crate) fn retransmit_timer(t: &mut Tcb, synack: Option<SynAckTimer>) -> RtoAction {
    let Some(head) = t.retx_queue.front().copied() else {
        clear_xmit_timer(t);
        return RtoAction::Idle;
    };
    if t.snd_una == t.snd_nxt {
        // Everything sent is acknowledged, so the record that fired is
        // stale: it was made after the ACK for it was processed.
        let segs: u32 = t.retx_queue.iter().map(|r| r.segs).sum();
        not_sent(t, segs);
        t.retx_queue.clear();
        t.loss.marked = false;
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
    if write_timeout(t, synack) {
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
    let resend = synack.is_none_or(|timer| timer.resends(t.rto_count, t.synack_acked));
    enter_loss(t);
    // `tcp_update_rto_stats`.
    super::traffic::timed_out(t);
    t.rto_count = t.rto_count.saturating_add(1);
    t.loss.total_rto = t.loss.total_rto.saturating_add(1);
    match resend {
        true => RtoAction::Retransmit,
        false => RtoAction::Wait,
    }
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
            || t.ctl.thin_linear_timeouts.is_on())
        // `tcp_stream_is_thin`.
        && t.cong.ssthresh != INFINITE_SSTHRESH
        && t.loss.packets_out < 4
        && t.rto_count <= THIN_LINEAR_RETRIES;
    if thin {
        t.rtt.restart_linear();
    } else if t.state != TcpState::SynSent
        || t.loss.total_rto > t.ctl.syn_linear_timeouts.unsigned()
    {
        t.rtt.back_off();
    }
    let rto = match t.in_syn_queue {
        // `tcp_reqsk_timeout`: no socket option has a say in it.
        true => t.rtt.current_rto(),
        false => clamp_rto_to_user_timeout(t),
    };
    reset_xmit_timer(t, XmitTimer::Rto, rto);
    let retries1 = t.ctl.retries1.unsigned();
    if retransmits_timed_out(t, retries1.saturating_add(1), 0) {
        t.loss.route_stale = true;
    }
}

/// `tcp_timeout_mark_lost`: everything the peer has not SACKed counts as
/// lost, except what RACK would still call recent. The oldest segment always
/// does.
fn timeout_mark_lost(t: &mut Tcb) {
    // "is receiver reneging on SACKs?" It would have acknowledged this one.
    let reneging = t.retx_queue.front().is_some_and(|r| r.sacked);
    if reneging {
        stat(t, Mib::SackReneging);
        super::delivery::reneges(t);
        t.scoreboard = SenderScoreboard::new();
    }
    t.loss.reno_sacked = 0;
    let now = now_cycles();
    for i in 0..t.retx_queue.len() {
        let r = &mut t.retx_queue[i];
        if reneging {
            r.sacked = false;
        } else if i != 0 {
            let since = cycles_to_ns(now.wrapping_sub(r.sent_at_cycles));
            if t.rack.remaining_ns(since, 0) > 0 {
                continue;
            }
        }
        mark_lost(t, i);
    }
}

/// `tcp_enter_loss`: a retransmission timeout. What is lost is resent as the
/// window reopens from one segment.
fn enter_loss(t: &mut Tcb) {
    timeout_mark_lost(t);
    // "Reduce ssthresh if it has not yet been made inside this window."
    if t.loss.ca_state <= CaState::Disorder
        || !seq_gt(t.loss.high_seq, t.snd_una)
        || (t.loss.ca_state == CaState::Loss && t.rto_count == 0)
    {
        t.loss.prior_ssthresh = current_ssthresh(t);
        t.loss.prior_cwnd = t.cong.cwnd;
        t.cc.recalc_ssthresh(&mut t.cong);
        init_undo(t);
    }
    // "F-RTO RFC5682 sec 3.1 step 1: retransmit SND.UNA if no previous loss
    // recovery is underway except recurring timeout(s) on the same SND.UNA".
    t.loss.frto = t.ctl.frto.is_on() && (t.loss.ca_state < CaState::Recovery || t.rto_count != 0);
    t.cong.cwnd = in_flight(t).saturating_add(1);
    t.cong.cwnd_cnt = 0;
    t.cong.in_recovery = false;
    t.cong.dup_ack_count = 0;
    // "Timeout in disordered state after receiving substantial DUPACKs
    // suggests that the degree of reordering is over-estimated."
    let reordering = t.ctl.reordering.unsigned();
    if t.loss.ca_state <= CaState::Disorder && sacked_out(t) >= reordering {
        t.rack.reordering = t.rack.reordering.min(reordering);
    }
    t.loss.ca_state = CaState::Loss;
    t.cong.loss_state_entered(monotonic_ns(), t.snd_nxt);
    t.loss.high_seq = t.snd_nxt;
    t.loss.tlp_high_seq = None;
}

/// `tcp_simple_retransmit`: a router said that the path does not take packets as
/// long as before, so what went out in longer ones is lost. `mss` is what a
/// segment can carry now, options included (`tcp_sync_mss`). Whether there is
/// something to resend.
///
/// This is no sign of congestion (`tcp_non_congestion_loss_retransmit`): the
/// state is Loss, but the windows stay as they are, no undo and no F-RTO goes
/// with it, and no timeout is counted.
pub(crate) fn simple_retransmit(t: &mut Tcb, mss: u32) -> bool {
    t.cong.set_mss(mss.min(t.cong.mss));
    let mss = send_mss(t);
    for i in 0..t.retx_queue.len() {
        if t.retx_queue[i].seglen > mss {
            mark_lost(t, i);
        }
    }
    if !any_lost(t) {
        return false;
    }
    if !t.opts.sack_active {
        limit_reno_sacked(t);
    }
    if t.loss.ca_state != CaState::Loss {
        t.loss.high_seq = t.snd_nxt;
        t.cong.ssthresh = current_ssthresh(t);
        t.loss.prior_ssthresh = 0;
        t.loss.undo_marker = None;
        t.loss.frto = false;
        t.loss.ca_state = CaState::Loss;
        t.cong.in_recovery = false;
        t.cong.loss_state_entered(monotonic_ns(), t.snd_nxt);
    }
    true
}

/// `tcp_current_ssthresh`.
pub(super) fn current_ssthresh(t: &Tcb) -> u32 {
    if matches!(t.loss.ca_state, CaState::Cwr | CaState::Recovery) {
        t.cong.ssthresh
    } else {
        t.cong
            .ssthresh
            .max((t.cong.cwnd >> 1).saturating_add(t.cong.cwnd >> 2))
    }
}

// ── Probing a closed window ─────────────────────────────────────────

/// `tcp_probe0_base`.
fn probe0_base_ns(t: &Tcb) -> u64 {
    t.rtt.current_rto().max(RTO_MIN_NS)
}

/// `inet_csk_reset_xmit_timer(ICSK_TIME_PROBE0)`, brought forward to
/// `TCP_USER_TIMEOUT` (`tcp_clamp_probe0_to_user_timeout`).
fn reset_probe_timer(t: &mut Tcb, mut after_ns: u64) {
    if let Some(since) = t.loss.probes_since.filter(|_| t.user_timeout_ns != 0) {
        let left = t.user_timeout_ns.saturating_sub(elapsed_ns(since));
        after_ns = after_ns.min(left.max(TIMEOUT_MIN_NS));
    }
    let after_ns = after_ns.min(t.rtt.rto_max_ns);
    t.persist_deadline_cycles = now_cycles().wrapping_add(ns_to_cycles(after_ns)).max(1);
    t.tcp_timer_reduce();
}

/// Arm the probe timer for `tcp_probe0_when`.
fn arm_probe0(t: &mut Tcb) {
    /// `ilog2(TCP_RTO_MAX / TCP_RTO_MIN) + 1`.
    const MAX_BACKOFF: u32 = (RTO_MAX_NS / RTO_MIN_NS).ilog2() + 1;
    let backoff = t.loss.probe_backoff.min(MAX_BACKOFF);
    let when = probe0_base_ns(t).saturating_mul(1 << backoff);
    reset_probe_timer(t, when);
}

/// `tcp_check_probe_timer`: data waits, nothing could be sent and nothing is
/// in flight whose ACK would show an open window.
pub(crate) fn check_probe_timer(t: &mut Tcb) {
    if t.retx_queue.is_empty() && t.persist_deadline_cycles == 0 && send_head(t) != 0 {
        let base = probe0_base_ns(t);
        reset_probe_timer(t, base);
    }
}

/// `tcp_ack_probe`: an ACK arrived with nothing in flight. A window with room
/// for the next segment ends the probing; otherwise the next probe is counted
/// from here.
pub(crate) fn ack_probe(t: &mut Tcb) {
    let head = send_head(t);
    if head == 0 {
        return;
    }
    if head <= receiver_room(t, t.snd_nxt) {
        t.loss.probe_backoff = 0;
        t.loss.probes_since = None;
        t.persist_deadline_cycles = 0;
    } else {
        arm_probe0(t);
    }
}

/// What `tcp::core` does when the probe timer fires.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProbeAction {
    /// There is nothing to probe for.
    Idle,
    /// `tcp_write_err`.
    GiveUp,
    /// `tcp_send_probe0`.
    Probe,
}

/// `tcp_probe_timer`. "RFC 1122 4.2.2.17 requires the sender to stay open
/// indefinitely as long as the receiver continues to respond probes": every
/// ACK starts the count again. `tcp_retries2` probes without one, or
/// `TCP_USER_TIMEOUT`, end the connection.
pub(crate) fn probe_timer(t: &mut Tcb) -> ProbeAction {
    if !t.retx_queue.is_empty() || send_head(t) == 0 {
        t.loss.probes_out = 0;
        t.loss.probes_since = None;
        return ProbeAction::Idle;
    }
    let mut give_up = false;
    match t.loss.probes_since {
        None => t.loss.probes_since = Some(now_cycles()),
        Some(since) => {
            give_up = t.user_timeout_ns != 0 && elapsed_ns(since) >= t.user_timeout_ns;
        }
    }
    let mut max_probes = t.ctl.retries2.unsigned();
    if t.orphan {
        // `inet_csk_rto_backoff`.
        let factor = 1u64.checked_shl(t.loss.probe_backoff).unwrap_or(u64::MAX);
        let alive = t.rtt.current_rto().saturating_mul(factor) < t.rtt.rto_max_ns;
        max_probes = orphan_retries(t, alive);
        give_up |= !alive && t.loss.probe_backoff >= max_probes;
    }
    if give_up || t.loss.probes_out >= max_probes {
        stat(t, Mib::AbortOnTimeout);
        return ProbeAction::GiveUp;
    }
    ProbeAction::Probe
}

/// `tcp_send_probe0` around `tcp_write_wakeup`: a probe goes out, or is
/// `refused` by the device and tried again soon without a back-off.
pub(crate) fn probe_sent(t: &mut Tcb, refused: bool) {
    if !t.retx_queue.is_empty() || send_head(t) == 0 {
        // "Cancel probe timer, if it is not required."
        t.loss.probes_out = 0;
        t.loss.probe_backoff = 0;
        t.loss.probes_since = None;
        t.persist_deadline_cycles = 0;
        return;
    }
    t.loss.probes_out = t.loss.probes_out.saturating_add(1);
    if refused {
        reset_probe_timer(t, RESOURCE_PROBE_INTERVAL_NS);
        return;
    }
    if t.loss.probe_backoff < t.ctl.retries2.unsigned() {
        t.loss.probe_backoff += 1;
    }
    arm_probe0(t);
}

/// The probe [`probe_sent`] counted was refused after all.
pub(crate) fn probe_refused(t: &mut Tcb) {
    if t.persist_deadline_cycles != 0 {
        t.loss.probe_backoff = t.loss.probe_backoff.saturating_sub(1);
        reset_probe_timer(t, RESOURCE_PROBE_INTERVAL_NS);
    }
}

// ── The retransmit queue ────────────────────────────────────────────

/// `tcp_init_sock`: the estimator of a new connection.
pub(crate) fn init_rtt(ctl: &Tunables) -> RttEstimator {
    let mut rtt = RttEstimator::new();
    rtt.rto_min_ns = u64::from(ctl.rto_min_us.unsigned()) * 1_000;
    rtt.rto_max_ns = u64::from(ctl.rto_max_ms.unsigned()) * 1_000_000;
    rtt
}

/// Most records the peer's SACK edges may cut the queue into.
const MAX_FRAGMENTS: usize = MAX_RECORDS + 512;

/// `tcp_fragment`: cut the record that holds `at` in two there.
fn fragment(t: &mut Tcb, at: u32) {
    let Some(i) = t
        .retx_queue
        .iter()
        .position(|r| seq_lt(r.seq, at) && seq_gt(r.end_seq(), at))
    else {
        return;
    };
    let mut head = t.retx_queue[i];
    let mut tail = head;
    let segs = head.segs;
    (head.segs, tail.segs) = head.parts(at.wrapping_sub(head.seq), send_mss(t));
    adjust_segs(t, segs, head.segs.saturating_add(tail.segs));
    head.len = at.wrapping_sub(head.seq);
    // The FIN is the last thing in a segment.
    head.flags &= !FLAG_FIN;
    tail.seq = at;
    tail.len -= head.len;
    head.seglen = head.seglen.min(head.len);
    tail.seglen = tail.seglen.min(tail.len);
    t.retx_queue[i] = head;
    t.retx_queue.insert(i + 1, tail);
}

/// How many bytes from `seq` on one retransmission takes, at most `mss`: to
/// the end of the record `seq` is in, and of the following ones that fit
/// whole and that the peer does not have (`tcp_retrans_try_collapse`).
pub(crate) fn resend_len(t: &Tcb, seq: u32, mss: u32) -> u32 {
    let mut len = 0u32;
    for r in t.retx_queue.iter().filter(|r| seq_gt(r.end_seq(), seq)) {
        if len == 0 {
            len = r.end_seq().wrapping_sub(seq);
        } else if r.sacked || len.saturating_add(r.len) > mss || !t.ctl.retrans_collapse.is_on() {
            break;
        } else {
            len = len.saturating_add(r.len);
        }
        if len >= mss {
            break;
        }
    }
    match len {
        0 => mss,
        n => n.min(mss),
    }
}

/// How long a segment can wait in its device queue: more than any driver takes
/// to report a frame that it has sent.
const HOST_QUEUE_MAX_NS: u64 = 1_000_000_000;

/// `skb_still_in_host_queue`: the device has not transmitted the segment at
/// `seq` yet. "In this case, there is very little point doing a retransmit";
/// the wake pass resumes the connection when the device is done with some of
/// what it holds (`TSQ_THROTTLED`).
///
/// A device transmits in the order it was given the segments. So it still has
/// this one if it holds as much as this one and all after it make. Only new
/// data is charged to the connection, so of a segment resent before nothing
/// is known, as with a device that has no transmit queue of its own.
///
/// Linux asks for each skb. Here the bytes are counted for the connection, and
/// a device may complete frames out of order or lose a completion, so after
/// [`HOST_QUEUE_MAX_NS`] a segment counts as sent.
fn still_in_host_queue(t: &Tcb, seq: u32) -> bool {
    // An Ethernet, an IP and a TCP header.
    let fixed: u64 = if t.is_ipv6 { 74 } else { 54 };
    let headers = fixed + super::options::data_options_len(&t.opts, 0) as u64;
    let Some(bind) = t.tx_bind.as_ref() else {
        return false;
    };
    if bind.account.queued() == 0 {
        return false;
    }
    let mut held = 0u64;
    for r in t.retx_queue.iter().rev() {
        // A FIN alone is not charged.
        let data = r.len.saturating_sub(u32::from(r.flags & FLAG_FIN != 0));
        if data != 0 {
            held += u64::from(data) + headers;
        }
        if seq_gt(r.seq, seq) {
            continue;
        }
        let least = u32::try_from(held).unwrap_or(u32::MAX);
        if data == 0
            || r.retransmitted
            || elapsed_ns(r.sent_at_cycles) >= HOST_QUEUE_MAX_NS
            || !bind.account.throttle(least - 1)
        {
            return false;
        }
        stat(t, Mib::SpuriousRtxHostQueues);
        return true;
    }
    false
}

/// The device still has the segment at `seq`, so that it is not resent now
/// (`__tcp_retransmit_skb`: `-EBUSY`).
pub(crate) fn resend_is_early(t: &mut Tcb, seq: u32) -> bool {
    if !still_in_host_queue(t, seq) {
        return false;
    }
    let record = t.retx_queue.iter().find(|r| seq_gt(r.end_seq(), seq));
    let segs = record.map_or(1, |r| r.segs);
    note_attempt(t, segs, now_cycles());
    true
}

/// What `tcp_retransmit_skb` notes of every attempt, the refused ones too.
fn note_attempt(t: &mut Tcb, segs: u32, now: u64) {
    if t.loss.retrans_stamp.is_none() {
        t.loss.retrans_stamp = Some(now);
        t.loss.retrans_ts = tsval_now();
    }
    let segs = segs.min(i32::MAX as u32) as i32;
    t.loss.undo_retrans = t.loss.undo_retrans.max(0).saturating_add(segs);
}

/// The sender's part of `tcp_retransmit_skb`: `[start, end)` goes out
/// again. Its records take the new transmission time, give no RTT sample any
/// more (Karn), and the first such segment of a recovery starts the clock
/// that undo and giving up read; a tail loss probe (`probe`) does not.
///
/// Made before the segment is handed to the device, because the ACK for it
/// can be processed before that returns. If the device refuses the segment
/// [`retransmit_refused`] takes back what Linux does on success only.
pub(crate) fn note_retransmit(t: &mut Tcb, start: u32, end: u32, probe: bool) {
    fragment(t, start);
    fragment(t, end);
    collapse(t, start, end);
    super::rate::sent(t, false);
    super::mtu_probe::forget(t);
    let now = now_cycles();
    let mark = super::delivery::mark(t, false, now);
    let delivered = t.loss.delivered;
    let seglen = data_between(t, start, end);
    for r in t.retx_queue.iter_mut() {
        // What the peer has is neither lost nor resent.
        if seq_lt(r.seq, end) && seq_gt(r.end_seq(), start) && !r.sacked {
            r.retransmitted = true;
            r.sent_at_cycles = now;
            r.spread_cycles = 0;
            r.delivered = delivered;
            r.mark = mark;
            r.seglen = seglen;
            if !probe {
                // Small segments resent along with a lost one are lost ones.
                r.lost = true;
                r.resent = true;
            }
        }
    }
    let segs = segments_of(seglen, send_mss(t));
    t.total_retrans = t.total_retrans.saturating_add(segs);
    if probe {
        return;
    }
    t.loss.marked = true;
    note_attempt(t, segs, now);
    count_prr_out(t, segs);
}

/// The bytes of data in `[start, end)`, which our FIN may be the end of.
fn data_between(t: &Tcb, start: u32, end: u32) -> u32 {
    let fin = t.fin_sent && end == t.fin_seq.wrapping_add(1);
    end.wrapping_sub(start).saturating_sub(u32::from(fin))
}

/// `tcp_retrans_try_collapse`: `[start, end)` goes out in one segment, so that it is one
/// record from now on, and takes the room of what it goes out in.
fn collapse(t: &mut Tcb, start: u32, end: u32) {
    let first = |r: &OutSeg| r.seq == start && !r.sacked;
    let Some(at) = t.retx_queue.iter().position(first) else {
        return;
    };
    let mut whole = t.retx_queue[at];
    let mut segs = whole.segs;
    let joins = |r: &OutSeg| !r.sacked && !seq_gt(r.end_seq(), end);
    while let Some(next) = t.retx_queue.get(at + 1).copied().filter(joins) {
        whole.len = whole.len.saturating_add(next.len);
        whole.flags |= next.flags;
        segs = segs.saturating_add(next.segs);
        t.retx_queue.remove(at + 1);
    }
    whole.segs = segments_of(whole.data_len(), send_mss(t));
    t.retx_queue[at] = whole;
    adjust_segs(t, segs, whole.segs);
}

/// The device did not take `[start, end)`, which [`note_retransmit`] marked:
/// it is still to be resent (`tcp_retransmit_skb` with an error).
pub(crate) fn retransmit_refused(t: &mut Tcb, start: u32, end: u32, probe: bool) {
    let segs = segments_of(data_between(t, start, end), send_mss(t));
    if !probe {
        for r in t.retx_queue.iter_mut() {
            if seq_lt(r.seq, end) && seq_gt(r.end_seq(), start) {
                r.resent = false;
            }
        }
        if in_cwnd_reduction(t) {
            t.loss.prr_out = t.loss.prr_out.saturating_sub(segs);
        }
    }
    mib::count(t, Mib::RetransFail, segs);
}

/// `tp->prr_out`: segments sent during a window reduction.
pub(crate) fn count_prr_out(t: &mut Tcb, segs: u32) {
    if in_cwnd_reduction(t) {
        t.loss.prr_out = t.loss.prr_out.saturating_add(segs);
    }
}

/// How long an unanswered active open with `syn_retries` (0: that of its namespace)
/// takes until `tcp_write_timeout` ends it.
pub fn syn_timeout_ns(syn_retries: u8, ctl: &Tunables) -> u64 {
    let retries = match syn_retries {
        0 => ctl.syn_retries.unsigned(),
        n => u32::from(n),
    };
    let linear = ctl.syn_linear_timeouts.unsigned();
    let rto_max = u64::from(ctl.rto_max_ms.unsigned()) * 1_000_000;
    // `retransmits_timed_out` counts from the first SYN.
    let limit = model_timeout_ns(retries, RTO_INITIAL_NS, rto_max);
    let mut rto = RTO_INITIAL_NS.min(rto_max);
    let mut total = 0u64;
    // At most 254 rounds: both limits are at most `MAX_TCP_SYNCNT`.
    for timeouts in 1..=retries.saturating_add(linear).saturating_add(1) {
        total = total.saturating_add(rto);
        if timeouts > 1 && total >= limit {
            break;
        }
        if timeouts > linear {
            rto = rto.saturating_mul(2).min(rto_max);
        }
    }
    total
}

/// `tcp_connect`: the time to give up an active open runs from its first SYN.
pub(crate) fn syn_sent(t: &mut Tcb) {
    t.loss.retrans_stamp = Some(now_cycles());
    t.loss.retrans_ts = tsval_now();
}

/// Our SYN or SYN-ACK was acknowledged: `tcp_clean_rtx_queue` for its
/// record, `tcp_ack_update_rtt`, and the windows that `tcp_init_transfer` starts
/// from. `tsecr` is the timestamp the peer echoed.
pub(crate) fn syn_acked(t: &mut Tcb, tsecr: Option<u32>) {
    super::dst::refresh(t);
    let syn = t.retx_queue.pop_front();
    if let Some(syn) = syn {
        t.flightsize = t.flightsize.saturating_sub(syn.len);
        not_sent(t, syn.segs);
    }
    // Not from one that was resent. The connection a SYN cookie opens has no
    // record (`tcp_synack_rtt_meas`).
    let rtt = match syn {
        Some(syn) if !syn.retransmitted => Some(elapsed_ns(syn.sent_at_cycles)),
        _ => tsecr_rtt_ns(t, tsecr),
    };
    if let Some(rtt) = rtt {
        let (una, high) = (t.snd_una, t.snd_nxt);
        super::rate::measured(t, rtt, false);
        t.rtt.sample_acked(rtt, una, high);
    }
    // A SYN-ACK is one of the request, and in no queue of the connection.
    if let Some(syn) = syn.filter(|syn| syn.flags & crate::pkt_tcp::FLAG_ACK == 0) {
        super::delivery::syn_acked(t, syn.sent_at_cycles, syn.mark);
    }
    t.loss.marked = false;
    clear_xmit_timer(t);
    // `tcp_try_undo_spurious_syn`: the timeout was for nothing if the peer
    // echoes our first SYN or SYN-ACK.
    let first = t.syn_tsval.map(|(first, _)| first);
    let echoed = tsecr.map(|clock| t.opts.tsval(clock));
    let spurious = t.opts.timestamps_active && first.is_some() && echoed == first;
    // `tcp_init_cwnd`, or one segment if more than one SYN was resent and a
    // timeout, not only the peer's repeated SYN, called for it.
    let timed_out = t.loss.undo_marker.is_some() && !spurious;
    let segs = match t.total_retrans > 1 && timed_out {
        true => 1,
        false => super::dst::init_cwnd(t),
    };
    // "ssthresh may have been reduced unnecessarily during. 3WHS. Restore it
    // back to its initial default."
    t.cong.ssthresh = INFINITE_SSTHRESH;
    super::metrics::init(t);
    t.neigh.confirm();
    super::mtu_probe::begin(t);
    t.cong.cwnd = segs;
    t.cong.clamp();
    // `tcp_init_transfer`.
    t.cong.reset_model(monotonic_ns(), t.snd_nxt);
    t.rto_count = 0;
    t.loss.total_rto = 0;
    super::traffic::recovered(t);
    set_open(t);
    t.loss.retrans_stamp = None;
    t.loss.undo_marker = None;
    t.loss.prior_ssthresh = 0;
    t.loss.high_seq = t.snd_nxt;
    super::tunables::init_buffer_space(t);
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
