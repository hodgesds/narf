// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (tcp_cwnd_validate, tcp_cwnd_restart,
// tcp_tso_autosize, tcp_tso_should_defer, tcp_nagle_test, tcp_minshall_update,
// tcp_cwnd_test, tcp_snd_wnd_test, tcp_mss_split_point), net/ipv4/tcp_input.c
// (tcp_update_pacing_rate, tcp_update_rtt_min), net/ipv4/tcp_cubic.c (hystart_ack_delay),
// net/ipv4/tcp.c (tcp_should_autocork, tcp_xmit_size_goal, tcp_skb_entail,
// __tcp_sock_set_cork, __tcp_sock_set_nodelay) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! How fast a connection sends, and how much at a time: what its congestion window is
//! worth when it does not fill it or did not send for a while, its pacing rate, and the
//! size of the super-segments that a device cuts.

use narf_scheduler::narf_time::{monotonic_ns, now_cycles, ns_to_cycles};

use super::congestion::{seq_gt, seq_lt, AckTime};
use super::core::{bound_to_half_window, send_mss, tso_max, Tcb};
use super::cubic::Full;
use super::dst;
use super::mib::{self, Mib};
use super::mtu_probe::{self, Cut};
use super::recovery::{self, CaState};

/// How far a connection fills its congestion window, and what waits to be sent.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    /// `is_cwnd_limited`: the window held data back in the last round trip.
    limited: bool,
    /// `*is_cwnd_limited` of `tcp_tso_should_defer`: the data waits for the next ACK because
    /// the window has room for a part of it only.
    defers: bool,
    /// `max_packets_out`: the most segments that were unacknowledged in it.
    most_out: u32,
    /// `cwnd_usage_seq`: the sequence number that ends the round trip.
    round_end: u32,
    /// `snd_cwnd_used`: the most segments that were unacknowledged since `full_ns`.
    used: u32,
    /// `snd_cwnd_stamp`: when the window last was full, or was brought down to what is
    /// used of it. 0 is never.
    full_ns: u64,
    /// `lsndtime`: when data was sent last. 0 is never.
    sent_ns: u64,
    /// `snd_sml`: the end of the last segment that was shorter than an MSS.
    short_end: Option<u32>,
    /// `TCP_NAGLE_PUSH`: what is queued goes, whatever TCP_CORK says.
    pushed: bool,
    /// Where the last buffer that waits to be sent begins (`tcp_write_queue_tail`), or
    /// began before a part of it was sent.
    tail: u32,
}

impl Usage {
    /// `lsndtime` in nanoseconds, 0 before data was sent.
    pub(super) fn sent_ns(&self) -> u64 {
        self.sent_ns
    }
}

/// Data was sent (`tcp_event_data_sent`), with nothing else in flight if `first`.
pub(super) fn sent(t: &mut Tcb, first: bool) {
    let now = monotonic_ns();
    let last = core::mem::replace(&mut t.usage.sent_ns, now);
    // CA_EVENT_TX_START.
    if first && last != 0 {
        let pause_ms = now.saturating_sub(last) / 1_000_000;
        let jiffies = t.cong.jiffies(now_cycles());
        t.cong.cubic.paused(pause_ms as u32, jiffies);
    }
}

/// `tcp_slow_start_after_idle_check`, `tcp_cwnd_restart`: there is new data to send. If
/// nothing was sent for longer than the timeout, the window is half of what it was for
/// each timeout since, but not less than a new connection has.
pub(super) fn restart_after_idle(t: &mut Tcb) {
    if !t.ctl.slow_start_after_idle.is_on()
        || !t.retx_queue.is_empty()
        || t.cc.has_cong_control()
        || t.usage.sent_ns == 0
    {
        return;
    }
    let mut pause = monotonic_ns().saturating_sub(t.usage.sent_ns);
    let timeout = t.rtt.current_rto();
    if pause <= timeout {
        return;
    }
    t.cong.ssthresh = recovery::current_ssthresh(t);
    let least = dst::init_cwnd(t).min(t.cong.cwnd);
    let mut cwnd = t.cong.cwnd;
    while pause > timeout && cwnd > least {
        pause -= timeout;
        cwnd >>= 1;
    }
    t.cong.cwnd = cwnd.max(least);
    t.usage.full_ns = monotonic_ns();
    t.usage.used = 0;
}

/// `tcp_cwnd_validate`: the sender stops for now, after it `sent` something or not. A
/// window that was not filled for the time of a timeout comes half way down to what was
/// used of it (`tcp_cwnd_application_limited`).
pub(super) fn validate(t: &mut Tcb, sent: bool) {
    let defers = core::mem::take(&mut t.usage.defers);
    let limited = defers || recovery::in_flight(t) >= t.cong.cwnd;
    if !sent && !limited {
        return;
    }
    let now = monotonic_ns();
    let out = t.loss.packets_out;
    let usage = &mut t.usage;
    let round_ends = t.snd_una.wrapping_sub(usage.round_end) as i32 >= 0;
    if round_ends || limited || (!usage.limited && out > usage.most_out) {
        usage.limited = limited;
        usage.most_out = out;
        usage.round_end = t.snd_nxt;
    }
    if usage.full_ns == 0 {
        usage.full_ns = now;
    }
    if is_limited(t) {
        t.usage.used = 0;
        t.usage.full_ns = now;
        return;
    }
    t.usage.used = t.usage.used.max(out);
    if t.ctl.slow_start_after_idle.is_on()
        && !t.cc.has_cong_control()
        && now.saturating_sub(t.usage.full_ns) >= t.rtt.current_rto()
    {
        // Not while a writer waits for room: then the buffer is what limits it.
        if t.loss.ca_state == CaState::Open && t.user_can_write() {
            let used = t.usage.used.max(dst::init_cwnd(t));
            if used < t.cong.cwnd {
                t.cong.ssthresh = recovery::current_ssthresh(t);
                t.cong.cwnd = used + (t.cong.cwnd - used) / 2;
            }
            t.usage.used = 0;
        }
        t.usage.full_ns = now;
    }
}

/// `tcp_is_cwnd_limited`: whether the window is what holds the connection back. Only
/// then does an ACK make it larger; in slow start up to twice what was in flight.
pub(super) fn is_limited(t: &Tcb) -> bool {
    let few = t.cong.cwnd < t.usage.most_out.saturating_mul(2);
    t.usage.limited || (t.cong.in_slow_start() && few)
}

/// `tcp_clean_rtx_queue`: an ACK came at `now` for segments of which the last was sent
/// `rtt_ns` before. The congestion control may end slow start because of that.
pub(super) fn pkts_acked(t: &mut Tcb, rtt_ns: u64, now: u64) {
    let microseconds = |ns: u64| u32::try_from(ns / 1000).unwrap_or(u32::MAX);
    // `hystart_ack_delay`: four of the longest frames.
    let longest = u64::from(gso_max(t)) * 4_000_000;
    let ack_delay_us = longest.checked_div(pacing_rate(t)).unwrap_or(0).min(1000);
    let time = AckTime {
        rtt_us: microseconds(rtt_ns),
        now_ns: monotonic_ns(),
        now_cycles: now,
        snd_una: t.snd_una,
        snd_nxt: t.snd_nxt,
        ack_delay_us: ack_delay_us as u32,
        paces: t.max_pacing_rate != u64::MAX,
    };
    let before = t.cong.cubic.found;
    t.cc.pkts_acked(&mut t.cong, &time);
    let (times, windows) = match t.cong.cubic.found.filter(|_| before.is_none()) {
        Some(Full::AckTrain) => (Mib::HystartTrainDetect, Mib::HystartTrainCwnd),
        Some(Full::Delay) => (Mib::HystartDelayDetect, Mib::HystartDelayCwnd),
        None => return,
    };
    mib::count(t, times, 1);
    mib::count(t, windows, t.cong.cwnd);
}

/// `tcp_update_rtt_min`: a round trip was measured, by an ACK that the peer may have
/// delayed if `delayed`: such a one says nothing about the shortest round trip.
pub(super) fn measured(t: &mut Tcb, rtt_ns: u64, delayed: bool) {
    if delayed && rtt_ns > t.rtt.min_rtt_ns {
        return;
    }
    let window_ns = u64::from(t.ctl.min_rtt_wlen.unsigned()) * 1_000_000_000;
    t.rtt.update_min(rtt_ns, window_ns, monotonic_ns());
}

/// `tcp_update_pacing_rate`: how many bytes the connection may send in a second
/// (`sk_pacing_rate`). BBR has its own.
pub(super) fn pacing_rate(t: &Tcb) -> u64 {
    if let Some(rate) = t.cc.pacing_rate(&t.cong) {
        return rate.min(t.max_pacing_rate);
    }
    let window = u64::from(t.cong.cwnd.max(t.loss.packets_out)) * u64::from(t.cong.mss);
    let ratio = match t.cong.cwnd < t.cong.ssthresh / 2 {
        true => &t.ctl.pacing_ss_ratio,
        false => &t.ctl.pacing_ca_ratio,
    };
    let srtt_us = t.rtt.srtt_ns / 1000;
    crate::txq::pacing_rate(window, ratio.unsigned(), srtt_us, t.max_pacing_rate)
}

/// What of the size of a frame that a device cuts the headers may take.
const HEADROOM: u32 = 128;

/// `tcp_tso_segs`, `tcp_tso_autosize`: how many bytes the connection gives a device at
/// once that cuts frames of up to `max_tso_bytes` into segments of `mss`; 0 is one that
/// cuts none. It is what a millisecond takes at the pacing rate, and more on a short
/// way: as much as the device takes within `2 ^ tcp_tso_rtt_log` microseconds, and half
/// of that for each time that again.
fn piece(t: &Tcb, max_tso_bytes: u32, mss: u32) -> u32 {
    if max_tso_bytes == 0 {
        return mss;
    }
    let mss = mss.max(1);
    let most = max_tso_bytes.saturating_sub(HEADROOM).max(mss);
    let rate = pacing_rate(t);
    let mut bytes = rate >> 10;
    let log = t.ctl.tso_rtt_log.unsigned();
    let far = (t.rtt.min_rtt_ns / 1000).checked_shr(log).unwrap_or(0);
    if far < 32 {
        bytes = bytes.saturating_add(u64::from(most) >> far);
    }
    let segs = bytes.min(u64::from(most)) as u32 / mss;
    let least = match t.cc.has_cong_control() {
        // `bbr_min_tso_segs`: one below 1.2 Mbit/s.
        true => 1 + u32::from(rate >= 1_200_000 / 8),
        false => t.ctl.min_tso_segs.unsigned(),
    };
    segs.max(least).clamp(1, most / mss) * mss
}

/// `tcp_tso_should_defer`: whether data that makes more than one segment waits for the
/// next ACK, because what may be sent now is little and that ACK makes a larger piece of
/// it ([`piece`]).
fn waits_for_ack(t: &mut Tcb, piece: u32, mss: u32) -> bool {
    const MILLISECOND: u64 = 1_000_000;
    let unsent = t.send_buf.unsent_len().min(piece as usize) as u32;
    let now = monotonic_ns();
    let receiver = recovery::receiver_room(t, t.snd_nxt);
    let segments = t.cong.cwnd.saturating_sub(recovery::in_flight(t));
    let window = segments.saturating_mul(mss);
    let room = receiver.min(window);
    if unsent <= mss
        || t.loss.ca_state >= CaState::Recovery
        || now.saturating_sub(t.usage.sent_ns.max(t.wstamp_ns)) > MILLISECOND
        || room >= piece
    {
        return false;
    }
    // "If at least some fraction of a window is available, just use it."
    match t.ctl.tso_win_divisor.unsigned() {
        // `tcp_max_tso_deferred_mss`: "Receiver should ACK every other full sized frame,
        // so if we have space for more than 3 frames then send now."
        0 if room > 3 * mss => return false,
        0 => {}
        parts if room >= t.snd_wnd.min(t.cong.cwnd.saturating_mul(mss)) / parts => return false,
        _ => {}
    }
    let Some(head) = t.retx_queue.front() else {
        return false;
    };
    // "If next ACK is likely to come too late, ie in more than min(1ms, half srtt), do not
    // defer."
    let age = now_cycles().saturating_sub(head.sent_at_cycles);
    let soon = (t.rtt.srtt_ns / 2).min(MILLISECOND);
    if age < ns_to_cycles(t.rtt.srtt_ns - soon) {
        return false;
    }
    if room <= unsent {
        t.usage.defers = window < receiver;
        return true;
    }
    // "If this packet won't get more data, do not wait."
    !t.fin_sent
}

/// `tcp_minshall_update`: `len` bytes that end at SND.NXT go out in segments of `mss`.
pub(super) fn note_short(t: &mut Tcb, len: u32, mss: u32) {
    if len % mss != 0 {
        t.usage.short_end = Some(t.snd_nxt);
    }
}

/// How what waits to be sent is asked for (the `nonagle` of `tcp_push`), from what sends
/// least to what sends all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Push {
    /// More follows soon (`MSG_MORE`): `TCP_NAGLE_CORK`.
    More,
    /// As the options of the socket say (`tp->nonagle`).
    Pending,
    /// All of it now: `TCP_NAGLE_PUSH`.
    All,
}

/// `__tcp_sock_set_nodelay`: TCP_NODELAY is `on`. What is queued by then goes even with
/// TCP_CORK.
pub(super) fn set_nodelay(t: &mut Tcb, on: bool) {
    t.nagle_enabled = !on;
    t.usage.pushed |= on;
}

/// `__tcp_sock_set_cork`: TCP_CORK is `on`.
pub(super) fn set_cork(t: &mut Tcb, on: bool) {
    t.cork_enabled = on;
    t.usage.pushed |= !on && !t.nagle_enabled;
}

/// `sk_gso_max_size`: the most data and headers in one buffer. A device that cuts no
/// frames has them cut before it (`sk_setup_caps`), and the longest headers are left out
/// (`sk_trim_gso_size`).
fn gso_max(t: &Tcb) -> u32 {
    /// `GSO_LEGACY_MAX_SIZE`.
    const WITHOUT_DEVICE: u32 = 65_536;
    /// `MAX_TCP_HEADER + 1`.
    const HEADERS: u32 = 321;
    let device = t.egress.as_ref();
    let most = match device.map_or(0, |egress| tso_max(&egress.dev, t.is_ipv6)) {
        0 => WITHOUT_DEVICE,
        most => most,
    };
    most.saturating_sub(HEADERS)
}

/// `tcp_xmit_size_goal`: how much of the data one buffer takes that waits to be sent.
fn size_goal(t: &Tcb) -> u32 {
    let mss = send_mss(t);
    let options = super::options::data_options_len(&t.opts, 0) as u32;
    let most = bound_to_half_window(t, gso_max(t), options);
    (most / mss).max(1).saturating_mul(mss)
}

/// `tcp_sendmsg_locked`: `len` bytes were queued behind `before` that wait already. They
/// fill the last buffer, and what has no room there begins others. From then on
/// TCP_CORK holds the end again that TCP_NODELAY has pushed (`tcp_skb_entail`).
pub(super) fn queued(t: &mut Tcb, before: usize, len: usize) {
    if len == 0 {
        return;
    }
    let goal = size_goal(t) as usize;
    let first = t.send_buf.seq_at_sent_offset();
    // What was sent of the last buffer is no part of it any more (`tso_fragment`).
    let ahead = (t.usage.tail.wrapping_sub(first) as i32).max(0) as usize;
    let last = before.saturating_sub(ahead.min(before));
    let room = match before {
        0 => 0,
        _ => goal.saturating_sub(last),
    };
    let Some(rest) = len.checked_sub(room).filter(|rest| *rest != 0) else {
        return;
    };
    let last = match rest % goal {
        0 => goal,
        last => last,
    };
    t.usage.tail = first.wrapping_add((before + len - last) as u32);
    t.usage.pushed = false;
}

/// `tcp_nagle_test`, `tcp_nagle_check`: whether the end of the data waits if it fills no
/// segment, so that more may join it. With Nagle's algorithm that is while a short segment
/// is on its way, and with `TCP_CORK` or `MSG_MORE` always; but not if the FIN or urgent
/// data goes with it.
pub(super) fn nagle_holds(t: &Tcb, push: Push) -> bool {
    let urgent = t.urg_send_seq.is_some_and(|urg| !seq_lt(urg, t.snd_una));
    if t.fin_sent || urgent || t.loss.nagle_off {
        return false;
    }
    match push {
        Push::All => false,
        Push::More => true,
        Push::Pending if t.usage.pushed => false,
        Push::Pending if t.cork_enabled => true,
        Push::Pending => {
            // `tcp_minshall_check`.
            let short_out = |end| seq_gt(end, t.snd_una) && !seq_gt(end, t.snd_nxt);
            t.nagle_enabled && t.usage.short_end.is_some_and(short_out)
        }
    }
}

/// How much of the next `most` bytes goes out now in pieces of `piece` bytes, of which a
/// device cuts segments of `mss`; `holds` is [`nagle_holds`]. A segment that is sent by
/// itself waits if it does not fit the peer's window whole with its FIN
/// (`tcp_snd_wnd_test`), or if Nagle's algorithm holds it. A larger piece goes up to the
/// end of that window, less the short end that Nagle's algorithm holds
/// (`tcp_mss_split_point`).
pub(super) fn fitting(t: &Tcb, most: u32, piece: u32, mss: u32, holds: bool) -> u32 {
    let unsent = t.send_buf.unsent_len().min(u32::MAX as usize) as u32;
    let len = unsent.min(most);
    let last = match len % piece {
        0 => piece.min(len),
        last => last,
    };
    let short = last % mss;
    let held = short != 0 && holds;
    if last > mss {
        return len - if held { short } else { 0 };
    }
    let fits = match len < unsent {
        true => short == 0,
        false => !t.fin_sent || recovery::receiver_room(t, t.snd_nxt) > len,
    };
    match held || !fits {
        true => len - last,
        false => len,
    }
}

/// What `tcp_write_xmit` sends next of the data that is queued: `room` bytes at most, in
/// pieces for a device that cuts frames of up to `max_tso_bytes`, or one larger segment
/// to see whether it gets through. A piece is half of the congestion window at most
/// (`tcp_cwnd_test`: "For better scheduling, ensure we have at least 2 GSO packets in
/// flight."). `None` if it waits for an ACK, which a tail loss `probe` does not.
pub(super) fn next_cut(
    t: &mut Tcb,
    room: u32,
    max_tso_bytes: u32,
    mss: u32,
    probe: bool,
) -> Option<Cut> {
    let whole = piece(t, max_tso_bytes, mss);
    let half = (t.cong.cwnd / 2).max(1).saturating_mul(mss);
    let plain = Cut {
        room,
        piece: whole.min(half),
        probes: false,
    };
    if probe {
        return Some(plain);
    }
    let cut = mtu_probe::next(t, plain)?;
    let waits = !t.loss.nagle_off && !cut.probes && waits_for_ack(t, whole, mss);
    (!waits).then_some(cut)
}

/// `tcp_should_autocork`: the data that was just queued makes less than one piece, and
/// earlier segments have not left the device yet: it goes with what is written until
/// they have.
pub(super) fn autocorks(t: &mut Tcb) -> bool {
    let Some(bind) = t.tx_bind.as_ref() else {
        return false;
    };
    if !t.ctl.autocorking.is_on() || t.retx_queue.is_empty() || bind.account.queued() == 0 {
        return false;
    }
    let mss = send_mss(t);
    let most = t
        .egress
        .as_ref()
        .map_or(0, |egress| tso_max(&egress.dev, t.is_ipv6));
    if t.send_buf.unsent_len() >= piece(t, most, mss) as usize {
        return false;
    }
    // The completion of what is queued resumes the connection, unless it came already.
    if !bind.account.throttle(0) {
        return false;
    }
    if t.tx_wait_since_cycles == 0 {
        t.tx_wait_since_cycles = now_cycles().max(1);
        t.tcp_timer_reduce();
        mib::count(t, Mib::AutoCorking, 1);
    }
    true
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};
    use narf_lib::sysctl::tcp::{__reset_for_test, INITIAL};

    use super::super::core::{__install_test_tcb, __with_tcb_mut, remove_tcb, TxBinding};
    use super::super::retransmit::OutSeg;
    use super::super::sack::SackBlock;
    use super::super::state_machine::TcpState;
    use super::*;
    use crate::txq::{TxAccount, TxQueue, TxQueueGeometry};

    /// `f` of a connection with a window of 160 segments of 1000 bytes and a threshold of
    /// 40, whose timeout is a millisecond.
    fn with_connection<R>(f: impl FnOnce(&mut Tcb) -> R) -> Option<R> {
        __reset_for_test();
        let [here, there] = [[10, 0, 79, 1], [10, 0, 79, 2]];
        let id = __install_test_tcb(here, 40_300, there, 80, TcpState::Established);
        let result = __with_tcb_mut(id, |t| {
            t.cc = alloc::boxed::Box::new(super::super::congestion::Reno);
            t.opts.peer_mss = 1000;
            t.cong.mss = 1000;
            t.cong.cwnd = 160;
            t.cong.ssthresh = 40;
            t.snd_wnd = 1 << 20;
            t.rtt.rto_ns = 1_000_000;
            f(t)
        });
        remove_tcb(id);
        __reset_for_test();
        result
    }

    /// `tcp_cwnd_test`: a segment takes one unit of the congestion window, whatever its
    /// length is, and a piece for a device has half of the window at most.
    fn a_short_segment_takes_as_much_window_as_a_long_one() -> TestResult {
        // What may be sent, and in what pieces, with `out` segments of `len` bytes in flight.
        let room = |cwnd: u32, out: u32, len: u32| {
            with_connection(|t| {
                t.cong.cwnd = cwnd;
                t.send_buf.push(&[0; 20_000]);
                for nr in 0..out {
                    let mut segment = one_segment(t, 0);
                    segment.seq = t.snd_una.wrapping_add(nr * len);
                    segment.len = len;
                    t.retx_queue.push_back(segment);
                }
                t.snd_nxt = t.snd_una.wrapping_add(out * len);
                recovery::packets_sent(t, out);
                let room = t.usable_send_window();
                let piece = next_cut(t, room, 65_536, 1000, true).map(|cut| cut.piece);
                (room, piece)
            })
        };
        kt_assert_eq!(room(10, 0, 0), Some((10_000, Some(5000))));
        kt_assert_eq!(room(10, 4, 1000), Some((6000, Some(5000))));
        kt_assert_eq!(room(10, 4, 1), Some((6000, Some(5000))));
        kt_assert_eq!(room(10, 10, 1), Some((0, Some(5000))));
        kt_assert_eq!(room(1, 0, 0), Some((1000, Some(1000))));
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/rate",
        a_short_segment_takes_as_much_window_as_a_long_one
    );

    /// `tcp_packets_in_flight`: what the peer has and what is lost is not in flight, and
    /// what was resent is again.
    fn marked_segments_leave_the_window() -> TestResult {
        let seen = with_connection(|t| {
            for nr in 0..4 {
                let mut segment = one_segment(t, 0);
                // Each is a frame that the device cut into three.
                segment.seq = t.snd_una.wrapping_add(nr * 3000);
                (segment.len, segment.segs) = (3000, 3);
                t.retx_queue.push_back(segment);
            }
            recovery::packets_sent(t, 12);
            let all = recovery::in_flight(t);
            let start = t.snd_una;
            let blocks = [SackBlock {
                left: start.wrapping_add(5000),
                right: start.wrapping_add(9000),
            }];
            t.snd_nxt = start.wrapping_add(12_000);
            let mut flags = Default::default();
            let mut delivered = Default::default();
            recovery::sacktag(t, &blocks, now_cycles(), &mut flags, &mut delivered);
            let sacked = (recovery::in_flight(t), t.loss.delivered);
            // The ACK of a segment and a half.
            t.snd_una = start.wrapping_add(1500);
            let was = (start, start);
            recovery::clean_rtx_queue(t, now_cycles(), was, &mut flags, &mut delivered);
            (all, sacked, recovery::in_flight(t), t.loss.delivered)
        });
        kt_assert_eq!(seen, Some((12, (8, 5), 7, 6)));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", marked_segments_leave_the_window);

    /// `tcp_skb_entail`, `tcp_xmit_size_goal`: what joins the last buffer goes out with what
    /// TCP_NODELAY has pushed, up to 65 segments of 1000 bytes, and what begins another one
    /// waits for the end of TCP_CORK.
    fn a_push_ends_with_the_last_buffer() -> TestResult {
        let holds = with_connection(|t| {
            let write = |t: &mut Tcb, len: usize| {
                let before = t.send_buf.unsent_len();
                t.send_buf.push(&alloc::vec![0; len]);
                queued(t, before, len);
                nagle_holds(t, Push::Pending)
            };
            set_cork(t, true);
            let corked = write(t, 700);
            set_nodelay(t, true);
            let pushed = nagle_holds(t, Push::Pending);
            let joined = [write(t, 100), write(t, 64_200)];
            let next = write(t, 1);
            // A part of the next buffer has left, so that it has room again.
            t.send_buf.mark_sent(65_000);
            write(t, 60_999);
            set_nodelay(t, true);
            t.send_buf.mark_sent(60_000);
            let refilled = [write(t, 64_000), write(t, 1)];
            (corked, pushed, joined, next, refilled)
        });
        let wanted = (true, false, [false, false], true, [false, true]);
        kt_assert_eq!(holds, Some(wanted));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", a_push_ends_with_the_last_buffer);

    /// `tcp_snd_wnd_test`, `tcp_mss_split_point`: a segment by itself waits for a window
    /// that it fits in, with its FIN. A piece that a device cuts goes up to the end of the
    /// window, but for the short end that Nagle's algorithm holds.
    fn a_segment_waits_for_a_window_that_it_fits_in() -> TestResult {
        let sent = |window: u32, piece: u32, holds: bool, fin: bool| {
            with_connection(|t| {
                t.send_buf.push(&[0; 5000]);
                t.snd_wnd = window;
                t.fin_sent = fin;
                t.fin_seq = t.snd_nxt.wrapping_add(5000);
                let len = fitting(t, t.usable_send_window(), piece, 1000, holds);
                t.fin_sent = false;
                len
            })
        };
        kt_assert_eq!(sent(2500, 1000, false, false), Some(2000));
        kt_assert_eq!(sent(2500, 4000, false, false), Some(2500));
        kt_assert_eq!(sent(2500, 4000, true, false), Some(2000));
        kt_assert_eq!(sent(5000, 1000, false, false), Some(5000));
        kt_assert_eq!(sent(5000, 1000, false, true), Some(4000));
        kt_assert_eq!(sent(5001, 1000, false, true), Some(5000));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", a_segment_waits_for_a_window_that_it_fits_in);

    /// `tcp_bound_to_half_wnd`: a peer with a small window gets segments of half of the
    /// largest one that it ever offered, or of all of one that is tiny.
    fn a_segment_is_half_a_small_window() -> TestResult {
        let size = |largest: u32, now: u32| {
            with_connection(|t| {
                t.max_window = largest;
                t.snd_wnd = now;
                send_mss(t)
            })
        };
        kt_assert_eq!(size(0, 0), Some(1000));
        kt_assert_eq!(size(2000, 0), Some(1000));
        kt_assert_eq!(size(1200, 500), Some(600));
        kt_assert_eq!(size(0, 1200), Some(600));
        kt_assert_eq!(size(536, 0), Some(536));
        // 68 bytes with the header.
        kt_assert_eq!(size(10, 10), Some(48));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", a_segment_is_half_a_small_window);

    /// The first segment is in flight, sent `ago_ns` before now.
    fn send_one(t: &mut Tcb, ago_ns: u64) {
        let segment = one_segment(t, ago_ns);
        t.retx_queue.push_back(segment);
        recovery::packets_sent(t, 1);
    }

    /// The record of that.
    fn one_segment(t: &Tcb, ago_ns: u64) -> OutSeg {
        OutSeg {
            seq: t.snd_una,
            len: 1000,
            segs: 1,
            seglen: 1000,
            sent_at_cycles: now_cycles().saturating_sub(ns_to_cycles(ago_ns)),
            spread_cycles: 0,
            retransmitted: false,
            lost: false,
            resent: false,
            sacked: false,
            flags: 0,
            delivered: 0,
            mark: Default::default(),
        }
    }

    /// `net.ipv4.tcp_slow_start_after_idle`: after a pause the window is that of a new
    /// connection at the least, and the threshold remembers three quarters of it.
    fn the_window_shrinks_in_a_pause() -> TestResult {
        let after = |on: i64, in_flight: bool| {
            with_connection(|t| {
                INITIAL.slow_start_after_idle.set(on);
                t.usage.sent_ns = monotonic_ns().saturating_sub(1_000_000_000).max(1);
                if in_flight {
                    send_one(t, 0);
                }
                restart_after_idle(t);
                (t.cong.cwnd, t.cong.ssthresh)
            })
        };
        kt_assert_eq!(after(1, false), Some((10, 120)));
        kt_assert_eq!(after(1, true), Some((160, 40)));
        kt_assert_eq!(after(0, false), Some((160, 40)));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", the_window_shrinks_in_a_pause);

    /// `tcp_cwnd_validate`: a window that is not filled for the time of a timeout comes
    /// half way down to what is used of it, and only a full one may grow.
    fn a_window_follows_its_use() -> TestResult {
        let after = |out: u32, on: i64| {
            with_connection(|t| {
                INITIAL.slow_start_after_idle.set(on);
                recovery::packets_sent(t, out);
                t.usage.full_ns = monotonic_ns().saturating_sub(1_000_000_000).max(1);
                validate(t, true);
                (t.cong.cwnd, t.cong.ssthresh, is_limited(t))
            })
        };
        // As much as a new connection may have, 10 segments, counts as used.
        kt_assert_eq!(after(2, 1), Some((85, 120, false)));
        kt_assert_eq!(after(20, 1), Some((90, 120, false)));
        kt_assert_eq!(after(2, 0), Some((160, 40, false)));
        kt_assert_eq!(after(160, 1), Some((160, 40, true)));
        // In slow start it may grow to twice what is in flight.
        let starting = |out: u32| {
            with_connection(|t| {
                t.cong.ssthresh = u32::MAX;
                recovery::packets_sent(t, out);
                validate(t, true);
                is_limited(t)
            })
        };
        kt_assert_eq!(starting(81), Some(true));
        kt_assert_eq!(starting(80), Some(false));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", a_window_follows_its_use);

    /// `tcp_tso_autosize`: a device gets what a millisecond takes, but two segments at
    /// least, and on a short way as much as it takes.
    fn a_piece_goes_by_rate_and_round_trip() -> TestResult {
        let size = |min_rtt_us: u64, set: fn()| {
            with_connection(|t| {
                set();
                // 1.6 MB a second at 100 %.
                t.rtt.srtt_ns = 100_000_000;
                t.rtt.min_rtt_ns = min_rtt_us * 1000;
                piece(t, 65_536, 1000)
            })
        };
        kt_assert_eq!(size(100_000, || ()), Some(2000));
        kt_assert_eq!(size(100_000, || INITIAL.min_tso_segs.set(7)), Some(7000));
        let faster = || INITIAL.pacing_ca_ratio.set(1000);
        kt_assert_eq!(size(100_000, faster), Some(15_000));
        kt_assert_eq!(size(100, || ()), Some(65_000));
        kt_assert_eq!(size(1000, || ()), Some(34_000));
        kt_assert_eq!(size(1000, || INITIAL.tso_rtt_log.set(10)), Some(65_000));
        kt_assert_eq!(with_connection(|t| piece(t, 0, 1000)), Some(1000));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", a_piece_goes_by_rate_and_round_trip);

    /// `tcp_tso_should_defer`: with room for a small part of the window the data waits
    /// for the next ACK, unless that takes long or it would go out whole.
    fn little_room_waits_for_the_next_ack() -> TestResult {
        const MS: u64 = 1_000_000;
        let waits_since = |room: u32, divisor: i64, srtt_ns: u64, ago_ns: u64| {
            with_connection(|t| {
                INITIAL.tso_win_divisor.set(divisor);
                t.send_buf.push(&[0; 20_000]);
                send_one(t, ago_ns);
                t.loss.packets_out = t.cong.cwnd - room;
                t.rtt.srtt_ns = srtt_ns;
                // Data leaves just now.
                t.wstamp_ns = monotonic_ns().saturating_add(1_000_000_000);
                waits_for_ack(t, 10_000, 1000)
            })
        };
        let waits = |room, divisor, srtt_ns| waits_since(room, divisor, srtt_ns, MS);
        kt_assert_eq!(waits(2, 3, 0), Some(true));
        kt_assert_eq!(waits(10, 3, 0), Some(false), "a whole piece fits");
        kt_assert_eq!(waits(2, 80, 0), Some(false), "an 80th of the window");
        kt_assert_eq!(waits(3, 0, 0), Some(true));
        kt_assert_eq!(waits(4, 0, 0), Some(false), "more than three segments");
        let far = 1_000_000_000_000;
        kt_assert_eq!(waits(2, 3, far), Some(false), "the ACK is far");
        // Not for more than a millisecond, though half of the round trip is over.
        let late = waits_since(2, 3, 1000 * MS, 600 * MS);
        kt_assert_eq!(late, Some(false), "the ACK is 400 ms away");
        kt_assert_eq!(waits_since(2, 3, 10 * MS, 10 * MS), Some(true));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", little_room_waits_for_the_next_ack);

    /// `net.ipv4.tcp_autocorking`: a short write waits while the device has earlier
    /// segments, and is counted once.
    fn short_writes_go_together() -> TestResult {
        let held = with_connection(|t| {
            let queue = TxQueue::new(TxQueueGeometry {
                ring_len: 256,
                max_frame_descs: 20,
            });
            let account = TxAccount::new(0xfff0_0079, queue);
            t.tx_bind = Some(TxBinding {
                queue: 0,
                hash: t.txhash.hash,
                account,
                chosen_ns: 0,
            });
            let in_device = t.tx_bind.as_ref().map(|bind| bind.account.charge(1054));
            let before = mib::get(0, Mib::AutoCorking);
            t.send_buf.push(&[0; 100]);
            let alone = autocorks(t);
            send_one(t, 0);
            let held = [autocorks(t), autocorks(t)];
            let counted = mib::get(0, Mib::AutoCorking) - before;
            INITIAL.autocorking.set(0);
            let off = autocorks(t);
            INITIAL.autocorking.set(1);
            t.send_buf.push(&[0; 1000]);
            let whole = autocorks(t);
            drop(in_device);
            (alone, held, counted, off, whole)
        });
        kt_assert_eq!(held, Some((false, [true, true], 1, false, false)));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/rate", short_writes_go_together);
}
