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

use super::congestion::{seq_gt, seq_lt};
use super::core::{send_mss, tsval_now, Tcb};
use super::mib::{self, Mib};
use super::retransmit::{RttEstimator, RTO_INITIAL_NS, RTO_MIN_NS};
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
        let (now, cpm) = (now_cycles(), ns_to_cycles(1_000_000).max(1));
        let flight = t.flightsize;
        let tcb: &mut Tcb = t;
        tcb.cc.recalc_ssthresh(&mut tcb.cong, now, cpm);
        let ssthresh = tcb.cong.ssthresh;
        tcb.cc.on_rto(&mut tcb.cong, flight, now, cpm);
        tcb.cong.ssthresh = ssthresh;
    }
    t.cong.cwnd = t.cong.mss;
    t.cong.bytes_acked_in_window = 0;
    t.cong.in_recovery = false;
    t.cong.clear_dup_acks();
    t.loss.ca_state = CaState::Loss;
    t.loss.high_seq = t.snd_high;
    // RTO recovery entry clears RACK state (RFC 8985 §6.1).
    t.rack.reset();
    t.send_buf.rewind_for_retransmit();
    t.snd_nxt = t.snd_una;
    t.rewind_epoch = t.rewind_epoch.wrapping_add(1);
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
/// that undo and giving up read.
pub(crate) fn note_retransmit(t: &mut Tcb, start: u32, end: u32) {
    fragment(t, start);
    fragment(t, end);
    let now = now_cycles();
    for r in t.retx_queue.iter_mut() {
        if seq_lt(r.seq, end) && seq_gt(r.end_seq(), start) {
            r.retransmitted = true;
            r.sent_at_cycles = now;
        }
    }
    if t.loss.retrans_stamp.is_none() {
        t.loss.retrans_stamp = Some(now);
        t.loss.retrans_ts = tsval_now();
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
    t.loss.ca_state = CaState::Open;
    t.loss.retrans_stamp = None;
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
