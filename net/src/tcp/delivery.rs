// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_input.c (tcp_rate_gen, tcp_rate_skb_delivered,
// tcp_check_space), net/ipv4/tcp_output.c (tcp_rate_skb_sent, tcp_chrono_start,
// tcp_chrono_stop, tcp_write_xmit, tcp_cwnd_validate), net/ipv4/tcp.c
// (tcp_rate_check_app_limited, tcp_compute_delivery_rate, tcp_get_info_chrono_stats) of
// v7.4.
// Linux kernel credits: see LICENSES.md.

//! How fast the segments of a connection arrive at another host, and what it waits for: for
//! how long it had something to send, and how long the peer's window or the send buffer kept
//! it from sending more.

use narf_scheduler::narf_time::{cycles_to_ns, monotonic_ns, now_cycles};

use super::core::{send_mss, Tcb};
use super::recovery::{self, CaState};
use super::retransmit::OutSeg;

/// `TCP_CHRONO_BUSY`, `TCP_CHRONO_RWND_LIMITED` and `TCP_CHRONO_SNDBUF_LIMITED`; 0 is none.
const BUSY: usize = 1;
const RWND_LIMITED: usize = 2;
const SNDBUF_LIMITED: usize = 3;

/// `TCP_SKB_CB(skb)->tx` of a segment, but for [`OutSeg::delivered`]. Times are in cycles.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mark {
    first_tx: u64,
    /// 0 for a segment that says nothing of the rate.
    delivered_at: u64,
    is_app_limited: bool,
}

/// What a connection knows of its rate, under the names of `struct tcp_sock`.
#[derive(Clone, Copy, Debug)]
pub struct Delivery {
    /// `first_tx_mstamp` and `delivered_mstamp`.
    first_tx: u64,
    delivered_at: u64,
    /// `app_limited`: until so many segments are delivered, the program had too little to
    /// send. 0 is never.
    app_limited: u32,
    /// `rate_delivered`, `rate_interval_us` and `!rate_app_limited`.
    segments: u32,
    interval_us: u32,
    is_full: bool,
    /// `is_sack_reneg`: the peer took a SACK back, and that loss is not repaired.
    reneged: bool,
    /// `chrono_type`, `chrono_start` and `chrono_stat`, in nanoseconds.
    waits_for: usize,
    since_ns: u64,
    waited_ns: [u64; 3],
}

impl Default for Delivery {
    /// `tcp_init_sock`.
    fn default() -> Self {
        Self {
            first_tx: 0,
            delivered_at: 0,
            app_limited: u32::MAX,
            segments: 0,
            interval_us: 0,
            is_full: false,
            reneged: false,
            waits_for: 0,
            since_ns: 0,
            waited_ns: [0; 3],
        }
    }
}

impl Delivery {
    /// `tcp_chrono_set`.
    fn wait_for(&mut self, what: usize, now: u64) {
        if let Some(waited) = self.waits_for.checked_sub(1) {
            self.waited_ns[waited] += now.saturating_sub(self.since_ns);
        }
        self.since_ns = now;
        self.waits_for = what;
    }

    /// `tcp_chrono_start`: "If there are multiple conditions worthy of tracking in a
    /// chronograph then the highest priority enum takes precedence".
    fn start(&mut self, what: usize, now: u64) {
        if what > self.waits_for {
            self.wait_for(what, now);
        }
    }

    /// `tcp_chrono_stop` of a connection that has something to send still.
    fn stop(&mut self, what: usize, now: u64) {
        if what == self.waits_for {
            self.wait_for(BUSY, now);
        }
    }

    /// `tcp_get_info_chrono_stats`: how long the connection was busy, and of that how long
    /// the window and the send buffer limited it, in microseconds of whole milliseconds.
    pub(super) fn times_us(&self, now: u64) -> [u64; 3] {
        let mut until_now = *self;
        until_now.wait_for(0, now);
        let [busy, window, buffer] = until_now.waited_ns.map(|ns| ns / 1_000_000 * 1000);
        [busy + window + buffer, window, buffer]
    }

    /// `tcp_compute_delivery_rate` in bytes a second, with segments of `mss`.
    pub(super) fn rate(&self, mss: u32) -> u64 {
        (u64::from(self.segments) * u64::from(mss) * 1_000_000)
            .checked_div(self.interval_us.into())
            .unwrap_or(0)
    }

    /// `rate_app_limited`.
    pub(super) fn is_app_limited(&self) -> bool {
        !self.is_full
    }
}

/// `tcp_rate_check_app_limited`: a program is about to write.
pub(super) fn writes(t: &mut Tcb) {
    let mss = send_mss(t);
    let in_device = t.tx_bind.as_ref().map_or(0, |bind| bind.account.queued());
    let in_flight = recovery::in_flight(t);
    let resent =
        t.loss.ca_state < CaState::Recovery || !t.retx_queue.iter().any(OutSeg::needs_resend);
    let idles = t.send_buf.unsent_len() < mss as usize && in_device == 0;
    if idles && in_flight < t.cong.cwnd && resent {
        let known = t.loss.delivered.wrapping_add(in_flight.div_ceil(mss));
        t.delivery.app_limited = known.max(1);
    }
}

/// `tcp_rate_skb_sent`: a segment goes at `now`, with nothing else on the way if it is the
/// `first`.
pub(super) fn mark(t: &mut Tcb, first: bool, now: u64) -> Mark {
    let known = &mut t.delivery;
    if first {
        known.first_tx = now;
        known.delivered_at = now;
    }
    Mark {
        first_tx: known.first_tx,
        delivered_at: known.delivered_at,
        is_app_limited: known.app_limited != 0,
    }
}

/// `tcp_rate_skb_delivered`, `tcp_rate_gen`: an ACK came at `now`, before which `before`
/// segments were delivered. `newest` is what was sent last of those that it is for: when, how
/// many were delivered then, and its mark.
pub(super) fn acked(t: &mut Tcb, newest: Option<(u64, u32, Mark)>, before: u32, now: u64) {
    let (delivered, min_rtt_us) = (t.loss.delivered, t.rtt.min_rtt_ns / 1000);
    let in_loss = t.loss.ca_state == CaState::Loss;
    let known = &mut t.delivery;
    // As it was before this ACK.
    let reneged = known.reneged;
    known.reneged &= in_loss;
    if known.app_limited != 0 && delivered.wrapping_sub(known.app_limited) as i32 > 0 {
        known.app_limited = 0;
    }
    if delivered != before {
        known.delivered_at = now;
    }
    let Some((sent_at, prior, mark)) = newest.filter(|(.., mark)| mark.delivered_at != 0) else {
        return;
    };
    known.first_tx = sent_at;
    if reneged {
        // "Rate samples taken during a SACK reneging event may overestimate bw".
        return;
    }
    // The longer one of the time to send and the time to hear of it.
    let since = |then: u64, now: u64| (now.wrapping_sub(then) as i64).max(0) as u64;
    let took = since(mark.first_tx, sent_at).max(since(mark.delivered_at, now));
    let interval_us = u32::try_from(cycles_to_ns(took) / 1000).unwrap_or(u32::MAX);
    if u64::from(interval_us) < min_rtt_us {
        return;
    }
    let segments = delivered.wrapping_sub(prior);
    let faster = u64::from(segments) * u64::from(known.interval_us)
        >= u64::from(known.segments) * u64::from(interval_us);
    // One that the program held back counts only if it is the fastest.
    if !mark.is_app_limited || faster {
        known.segments = segments;
        known.interval_us = interval_us;
        known.is_full = !mark.is_app_limited;
    }
}

/// The same for the SYN of the connection, which went at `sent_at` with `mark`.
pub(super) fn syn_acked(t: &mut Tcb, sent_at: u64, mark: Mark) {
    // It counts in `delivered` from the start.
    let before = t.loss.delivered.wrapping_sub(1);
    acked(t, Some((sent_at, before, mark)), before, now_cycles());
}

/// `tcp_timeout_mark_lost`: the peer has taken a SACK back.
pub(super) fn reneges(t: &mut Tcb) {
    t.delivery.reneged = true;
}

/// `tcp_write_queue_purge`: the connection is over, and waits for nothing.
pub(super) fn over(t: &mut Tcb) {
    t.delivery.wait_for(0, monotonic_ns());
}

/// `tcp_write_xmit` and `tcp_cwnd_validate`: the connection sends no more for now, after it
/// `sent` something or not. What keeps the rest back?
pub(super) fn stops(t: &mut Tcb, sent: bool) {
    if t.send_buf.is_empty() {
        return;
    }
    let now = monotonic_ns();
    let mss = send_mss(t);
    let unsent = u32::try_from(t.send_buf.unsent_len()).unwrap_or(u32::MAX);
    let window = t.snd_wnd.saturating_sub(t.snd_nxt.wrapping_sub(t.snd_una));
    let has_cwnd = t.cong.cwnd.saturating_sub(recovery::in_flight(t)) >= mss;
    let waits_for_buffer = sent && has_cwnd && unsent == 0 && !t.user_can_write();
    let known = &mut t.delivery;
    known.start(BUSY, now);
    if has_cwnd && unsent != 0 && window < unsent.min(mss) {
        known.start(RWND_LIMITED, now);
    } else {
        known.stop(RWND_LIMITED, now);
    }
    if waits_for_buffer {
        known.start(SNDBUF_LIMITED, now);
    }
}

/// `tcp_clean_rtx_queue`, `tcp_check_space`: an ACK has made room in the send buffer.
pub(super) fn made_room(t: &mut Tcb) {
    let now = monotonic_ns();
    if t.send_buf.is_empty() {
        t.delivery.wait_for(0, now);
    } else if t.user_can_write() {
        t.delivery.stop(SNDBUF_LIMITED, now);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_scheduler::narf_time::ns_to_cycles;

    use super::super::core::{__install_test_tcb, __with_tcb_mut, remove_tcb};
    use super::super::state_machine::TcpState;
    use super::*;

    const MS: u64 = 1_000_000;

    fn with_connection<R>(f: impl FnOnce(&mut Tcb) -> R) -> Option<R> {
        let (here, there) = ([10, 0, 134, 1], [10, 0, 134, 2]);
        let id = __install_test_tcb(here, 40_420, there, 80, TcpState::Established);
        let result = __with_tcb_mut(id, f);
        remove_tcb(id);
        result
    }

    /// `tcp_rate_gen`: segments that were delivered in 10 ms make the rate, and one of a
    /// program with little to send counts only if it is higher.
    fn an_ack_tells_the_delivery_rate() -> TestResult {
        let rates = with_connection(|t| {
            let start = 1u64 << 40;
            let ms = |n: u64| ns_to_cycles(n * MS);
            t.delivery.app_limited = 0;
            let mut sample = |segments: u32, in_ms: u64, limited: u32| {
                t.delivery.app_limited = limited;
                let before = t.loss.delivered;
                let mark = mark(t, true, start);
                t.loss.delivered = before.wrapping_add(segments);
                acked(t, Some((start, before, mark)), before, start + ms(in_ms));
                (t.delivery.rate(1000) / 10_000, t.delivery.is_app_limited())
            };
            [
                sample(100, 10, 0),
                sample(10, 10, u32::MAX),
                sample(200, 10, u32::MAX),
                sample(50, 10, 0),
            ]
        });
        // 10 MB a second is 1000, and a cycle more or less makes no difference.
        let near = |(rate, limited): (u64, bool), wanted: (u64, bool)| {
            rate.abs_diff(wanted.0) <= 2 && limited == wanted.1
        };
        let Some(rates) = rates else {
            return TestResult::Fail("setup: no connection");
        };
        let wanted = [(1000, false), (1000, false), (2000, true), (500, false)];
        for (rate, wanted) in rates.into_iter().zip(wanted) {
            kt_assert!(near(rate, wanted), "the delivery rate is another");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/delivery", an_ack_tells_the_delivery_rate);

    /// `is_sack_reneg`: while a loss for which the peer took a SACK back is not repaired, ACKs
    /// tell no rate, nor does the one that repairs it.
    fn a_sack_that_is_taken_back_tells_no_rate() -> TestResult {
        // Whether an ACK in `state` tells the rate of the 100 segments that it is for.
        fn tells(t: &mut Tcb, state: CaState) -> bool {
            let start = 1u64 << 40;
            t.loss.ca_state = state;
            (t.delivery.app_limited, t.delivery.segments) = (0, 0);
            let before = t.loss.delivered;
            let mark = mark(t, true, start);
            t.loss.delivered = before.wrapping_add(100);
            let now = start + ns_to_cycles(10 * MS);
            acked(t, Some((start, before, mark)), before, now);
            t.delivery.segments != 0
        }
        let rates = with_connection(|t| {
            let first = tells(t, CaState::Open);
            reneges(t);
            let later = [CaState::Loss, CaState::Open, CaState::Open].map(|state| tells(t, state));
            (first, later)
        });
        kt_assert_eq!(rates, Some((true, [false, false, true])));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/delivery", a_sack_that_is_taken_back_tells_no_rate);

    /// `tcp_chrono_start`, `tcp_chrono_stop`: what limits a connection most counts, and all of
    /// it as busy.
    fn a_connection_counts_what_it_waits_for() -> TestResult {
        let mut known = Delivery::default();
        known.start(BUSY, 10 * MS);
        known.start(RWND_LIMITED, 15 * MS);
        known.start(BUSY, 16 * MS);
        kt_assert_eq!(known.times_us(18 * MS), [8000, 3000, 0]);
        known.stop(SNDBUF_LIMITED, 18 * MS);
        known.stop(RWND_LIMITED, 20 * MS);
        known.start(SNDBUF_LIMITED, 21 * MS);
        known.wait_for(0, 25 * MS);
        kt_assert_eq!(known.times_us(99 * MS), [15_000, 5000, 4000]);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/delivery", a_connection_counts_what_it_waits_for);
}
