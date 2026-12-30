// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_input.c (tcp_rate_gen, tcp_rate_skb_delivered),
// net/ipv4/tcp_output.c (tcp_rate_skb_sent, tcp_chrono_start, tcp_chrono_stop),
// net/ipv4/tcp.c (tcp_rate_check_app_limited, tcp_compute_delivery_rate,
// tcp_get_info_chrono_stats), net/ipv4/tcp_bbr.c (bbr_get_info) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! How fast an end of a connection within the host sends: its delivery rate, how long it had
//! something to send and how long the other end had no room for it, and the estimates of BBR
//! for a socket that has chosen that.
//!
//! What is acknowledged at once has no time of its own here. The ACK is taken to need the
//! round trip of the handshake, as on `lo`.
//!
//! There is no send buffer, so that no sender waits for room in one while all that it wrote
//! is on the way (`TCP_CHRONO_SNDBUF_LIMITED`).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbBox;
use narf_scheduler::narf_time::{monotonic_ns, now_cycles};

use super::{End, MS};
use crate::tcp::congestion::{AckSample, Bbr, CcState, CongestionControl};

/// `tp->chrono_stat` of one kind: for how long something was so.
#[derive(Debug, Default)]
pub(super) struct Clock {
    /// Since when it is so, 0 if it is not.
    since_ns: AtomicU64,
    before_ns: AtomicU64,
}

impl Clock {
    /// `tcp_chrono_start`.
    pub(super) fn start(&self, now: u64) {
        let _ = self
            .since_ns
            .compare_exchange(0, now.max(1), Relaxed, Relaxed);
    }

    /// `tcp_chrono_stop`.
    pub(super) fn stop(&self, now: u64) {
        let since = self.since_ns.swap(0, Relaxed);
        if since != 0 {
            self.before_ns.fetch_add(now.saturating_sub(since), Relaxed);
        }
    }

    /// The time until `now` in microseconds, of whole milliseconds.
    pub(super) fn us(&self, now: u64) -> u64 {
        let running = match self.since_ns.load(Relaxed) {
            0 => 0,
            since => now.saturating_sub(since),
        };
        (self.before_ns.load(Relaxed) + running) / MS * 1000
    }
}

/// `TCP_SKB_CB(skb)->tx` of the last segments that went, and when they did.
#[derive(Debug, Default)]
struct Sent {
    at_ns: AtomicU64,
    first_tx_ns: AtomicU64,
    delivered_ns: AtomicU64,
    delivered: AtomicU32,
    is_app_limited: AtomicBool,
}

/// `struct bbr` of a socket that has chosen it.
#[derive(Debug)]
struct Model(IrqSafeSpinLock<Option<TcbBox<CcState>>>);

impl Default for Model {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(None))
    }
}

/// The delivery rate of one side. Segments are counted from the start of the connection.
#[derive(Debug, Default)]
pub(super) struct Rate {
    /// `tp->delivered_mstamp`: when the last ACK came.
    delivered_ns: AtomicU64,
    /// `tp->first_tx_mstamp`: when that went which the last ACK was for.
    first_tx_ns: AtomicU64,
    /// `tp->app_limited`: until so many segments are delivered, the program had too little
    /// to send. 0 is never.
    app_limited: AtomicU32,
    /// The program has more to send than there was room for.
    presses: AtomicBool,
    last: Sent,
    /// `tp->rate_delivered` and `tp->rate_interval_us`.
    delivered: AtomicU32,
    interval_us: AtomicU32,
    /// `!tp->rate_app_limited`.
    is_full: AtomicBool,
    /// How many bytes were acknowledged.
    acked_bytes: AtomicU64,
    has_model: AtomicBool,
    model: Model,
}

impl Rate {
    /// `tcp_ack` of the SYN, which `rtt_us` were for.
    pub(super) fn connected(&self, rtt_us: u32) {
        self.delivered.store(1, Relaxed);
        self.interval_us.store(rtt_us, Relaxed);
    }

    /// The other side has no room for all that the program writes.
    pub(super) fn presses(&self) {
        self.presses.store(true, Relaxed);
    }

    /// `tcp_rate_check_app_limited`: a write begins, with `known` segments delivered or on the
    /// way. `idles` says that these are few and that less than one waits to be sent.
    pub(super) fn begins(&self, known: u32, idles: bool) {
        if !self.presses.swap(false, Relaxed) && idles {
            self.app_limited.store(known.max(1), Relaxed);
        }
    }

    /// `tcp_rate_skb_sent`: segments go at `now`, after `delivered` ones, and `alone` if
    /// nothing else is on the way.
    pub(super) fn sent(&self, delivered: u32, alone: bool, now: u64) {
        if alone {
            self.first_tx_ns.store(now, Relaxed);
            self.delivered_ns.store(now, Relaxed);
        }
        let last = &self.last;
        last.at_ns.store(now, Relaxed);
        last.first_tx_ns
            .store(self.first_tx_ns.load(Relaxed), Relaxed);
        last.delivered_ns
            .store(self.delivered_ns.load(Relaxed), Relaxed);
        last.delivered.store(delivered, Relaxed);
        last.is_app_limited
            .store(self.app_limited.load(Relaxed) != 0, Relaxed);
    }

    /// `tcp_rate_skb_delivered`, `tcp_rate_gen`: all that was sent is acknowledged, by an ACK
    /// that goes at `now` and needs `rtt_us`. These are `delivered` segments and `bytes`. One
    /// for nothing new, as that of a FIN, says nothing of the rate.
    pub(super) fn acked(&self, delivered: u32, bytes: u64, rtt_us: u32, now: u64) {
        // An ACK of another CPU may have been for more.
        let acked = bytes.saturating_sub(self.acked_bytes.fetch_max(bytes, Relaxed));
        if acked == 0 {
            return;
        }
        let now = now + u64::from(rtt_us) * 1000;
        let limited = self.app_limited.load(Relaxed);
        if limited != 0 && delivered.wrapping_sub(limited) as i32 > 0 {
            self.app_limited.store(0, Relaxed);
        }
        self.delivered_ns.store(now, Relaxed);
        let last = &self.last;
        let sent = last.at_ns.load(Relaxed);
        self.first_tx_ns.store(sent, Relaxed);
        // The longer one of the time to send and the time to hear of it.
        let to_send = sent.saturating_sub(last.first_tx_ns.load(Relaxed));
        let to_hear = now.saturating_sub(last.delivered_ns.load(Relaxed));
        let interval_us = u32::try_from(to_send.max(to_hear) / 1000).unwrap_or(u32::MAX);
        // More was sent meanwhile if this is below 0.
        let segments = delivered.wrapping_sub(last.delivered.load(Relaxed)) as i32;
        let segments = u32::try_from(segments).unwrap_or(0);
        let is_app_limited = last.is_app_limited.load(Relaxed);
        let faster = || {
            let (best, in_us) = (self.delivered.load(Relaxed), self.interval_us.load(Relaxed));
            u64::from(segments) * u64::from(in_us) >= u64::from(best) * u64::from(interval_us)
        };
        // One that the program held back counts only if it is the fastest.
        if segments != 0 && interval_us >= rtt_us && (!is_app_limited || faster()) {
            self.delivered.store(segments, Relaxed);
            self.interval_us.store(interval_us, Relaxed);
            self.is_full.store(!is_app_limited, Relaxed);
        }
        if self.has_model.load(Relaxed) {
            self.feed(acked, rtt_us, now);
        }
    }

    #[cold]
    #[inline(never)]
    fn feed(&self, acked: u64, rtt_us: u32, now: u64) {
        if let Some(state) = self.model.0.lock().as_mut() {
            let segments = acked.div_ceil(state.mss.into());
            let sample = AckSample {
                acked: u32::try_from(segments).unwrap_or(u32::MAX),
                rtt_ns: Some(u64::from(rtt_us) * 1000),
                inflight: 0,
                now_ns: now,
                now_cycles: now_cycles(),
            };
            Bbr.on_ack_sample(state, sample);
        }
    }

    /// `tcp_compute_delivery_rate` in bytes a second, with segments of `mss`.
    pub(super) fn of(&self, mss: u32) -> u64 {
        let segments = u64::from(self.delivered.load(Relaxed));
        (segments * u64::from(mss))
            .saturating_mul(1_000_000)
            .checked_div(self.interval_us.load(Relaxed).into())
            .unwrap_or(0)
    }

    /// `tcpi_delivery_rate_app_limited`.
    pub(super) fn is_app_limited(&self) -> bool {
        !self.is_full.load(Relaxed)
    }

    /// `bbr_set_pacing_rate`: what BBR lets go in a second, if the socket has it.
    pub(super) fn paced(&self) -> Option<u64> {
        let state = self.model.0.lock();
        Bbr.pacing_rate(state.as_ref()?)
    }
}

impl End {
    /// `tcp_set_congestion_control`: the socket of this end has chosen `name`. BBR begins
    /// anew then. The others have nothing to do where no segment is lost.
    #[inline(never)]
    pub fn set_congestion_control(&self, name: &str) {
        let state = (name == Bbr.name()).then(|| {
            let mut state = CcState::new(self.mss());
            state.bbr.last_ack_ns = monotonic_ns();
            TcbBox::new(state)
        });
        let rate = &self.side().traffic.rate;
        rate.has_model.store(state.is_some(), Relaxed);
        let _before = core::mem::replace(&mut *rate.model.0.lock(), state);
    }

    /// `bbr_get_info`: what INET_DIAG_BBRINFO holds, if the socket of this end has BBR.
    pub fn congestion_control_info(&self) -> Option<[u32; 5]> {
        let state = self.side().traffic.rate.model.0.lock();
        Bbr.info(state.as_ref()?)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use core::net::Ipv4Addr;

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    fn connected(window: usize) -> [End; 2] {
        const NET: u64 = 0x7261_7465;
        let ends = End::pair(NET, Ipv4Addr::LOCALHOST.into(), window, [0; 2]);
        ends[0].opened();
        ends[1].established();
        ends[1].accepted();
        ends
    }

    /// `tcp_compute_delivery_rate`: the SYN and each write count as segments that were
    /// delivered in a round trip. The fastest one stays while the program sends little, and
    /// not when it has more to send than there is room for.
    fn an_end_within_the_host_has_a_delivery_rate() -> TestResult {
        // Three segments, and more than half of it is acknowledged at once.
        let [end, other] = connected(3 * 65_536);
        let now = monotonic_ns();
        let (info, theirs) = (end.info(now), other.info(now));
        let (mss, rtt) = (u64::from(info.tcb.snd_mss), u64::from(info.tcb.rtt_us));
        let in_a_round_trip = |segments: u64| segments * mss * 1_000_000 / rtt;
        kt_assert_eq!(info.delivery_rate, in_a_round_trip(1));
        kt_assert_eq!(theirs.delivery_rate, 0);
        kt_assert!(info.is_app_limited && theirs.is_app_limited);

        end.sent(3 * mss as usize, false);
        kt_assert_eq!(end.info(now).delivery_rate, in_a_round_trip(3));
        end.sent(mss as usize, false);
        let info = end.info(now);
        kt_assert_eq!(info.delivery_rate, in_a_round_trip(3));
        kt_assert!(info.is_app_limited, "a small write filled the way");

        end.stalled();
        end.was_read(true);
        end.sent(2 * mss as usize, false);
        let info = end.info(now);
        kt_assert!(!info.is_app_limited, "a writer that waits for room idles");
        kt_assert_eq!(info.delivery_rate, in_a_round_trip(2));
        // The ACK of a FIN is for no data.
        other.finish(None);
        let after = end.info(now);
        kt_assert_eq!(after.delivery_rate, info.delivery_rate);
        kt_assert!(!after.is_app_limited && other.info(now).is_app_limited);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/within_host",
        an_end_within_the_host_has_a_delivery_rate
    );

    /// `tcp_get_info_chrono_stats`: an end is busy while something waits to be sent or
    /// acknowledged, and limited by the window while the other one has no room for it.
    fn an_end_within_the_host_tells_how_long_it_was_busy() -> TestResult {
        let [end, _other] = connected(65_536);
        let times = |at: u64| {
            let info = end.info(at);
            [info.busy_us, info.rwnd_limited_us]
        };
        end.sent(100, false);
        let later = monotonic_ns() + 1000 * MS;
        kt_assert_eq!(times(later), [0, 0]);
        end.set_cork(true);
        end.sent(100, false);
        let since = monotonic_ns();
        let [busy, limited] = times(since + 100 * MS);
        kt_assert_eq!(limited, 0);
        kt_assert!(busy >= 100_000, "what waits is no work");
        end.set_cork(false);
        end.was_read(true);
        let [busy, _] = times(monotonic_ns());
        kt_assert_eq!(times(monotonic_ns() + 1000 * MS), [busy, 0]);

        end.stalled();
        let since = monotonic_ns();
        let [longer, limited] = times(since + 5000 * MS);
        kt_assert!(
            limited >= 5_000_000 && longer >= limited,
            "no room is no limit"
        );
        end.was_read(true);
        let ended = times(monotonic_ns());
        kt_assert!(ended[1] < limited, "the time runs on once there is room");
        kt_assert_eq!(times(monotonic_ns() + 1000 * MS), ended);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/within_host",
        an_end_within_the_host_tells_how_long_it_was_busy
    );

    /// `bbr_get_info`: there are figures while the socket has BBR, and what is delivered
    /// changes them.
    fn an_end_within_the_host_has_estimates_of_bbr() -> TestResult {
        let [end, other] = connected(65_536);
        kt_assert_eq!(end.congestion_control_info(), None);
        end.set_congestion_control("bbr");
        // The gains of STARTUP, and no estimate.
        let first = Some([0, 0, u32::MAX, 739, 739]);
        kt_assert_eq!(end.congestion_control_info(), first);
        end.sent(65_536, false);
        let Some([low, high, min_rtt_us, ..]) = end.congestion_control_info() else {
            return TestResult::Fail("the figures are gone");
        };
        kt_assert!((low, high) != (0, 0), "no bandwidth after a delivery");
        kt_assert_eq!(min_rtt_us, end.info(monotonic_ns()).tcb.rtt_us);
        kt_assert_eq!(other.congestion_control_info(), None);
        end.set_congestion_control("cubic");
        kt_assert_eq!(end.congestion_control_info(), None);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/within_host",
        an_end_within_the_host_has_estimates_of_bbr
    );
}
