// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RTT estimator, retransmission timeout and the retransmit-queue record.
//!
//! ## RTT estimator (`tcp_rtt_estimator`, `net/ipv4/tcp_input.c`)
//!
//! `mdev` is the smoothed mean deviation times 4, so `4 * RTTVAR` of
//! RFC 6298 is `mdev` itself. The first measurement R gives
//!
//! ```text
//!   SRTT ← R        mdev ← 2 * R        rttvar ← max(mdev, RTO_MIN)
//! ```
//!
//! and each later one R', with `e = R' - SRTT`:
//!
//! ```text
//!   SRTT ← SRTT + e / 8
//!   mdev ← mdev + (|e| - mdev / 4)      an increase counts 1/8 when e < 0
//! ```
//!
//! `rttvar` follows the largest `mdev` of the round trip upward at once and
//! comes down a quarter of the way once per round trip; within a round trip
//! that maximum starts at RTO_MIN. So
//!
//! ```text
//!   RTO ← SRTT + rttvar      (`__tcp_set_rto`)
//! ```
//!
//! is at least 200 ms *above* the round-trip time, not at least 200 ms: on
//! a 300 ms path with no jitter it is 500 ms.
//!
//! ## Bounds
//!
//! The initial RTO is 1 s (`TCP_TIMEOUT_INIT`), 3 s if the SYN had to be
//! resent and no sample was taken (`TCP_TIMEOUT_FALLBACK`, RFC 6298 §5.7).
//! The most is `tcp_rto_max_ms`, 120 s.
//!
//! ## Karn's algorithm (RFC 6298 §3)
//!
//! An ACK of retransmitted data gives no sample from the transmit time; with
//! timestamps the echoed one does (`tcp_ack_update_rtt`). The back-off stays
//! until a sample is taken.
//!
//! Giving up is not decided here: see `tcp::recovery` (`tcp_write_timeout`).

#![allow(dead_code)]

/// `TCP_RTO_MIN`: the floor of `rttvar`, and the first timeout of the
/// back-off series that `tcp_retries1/2` stand for.
pub const RTO_MIN_NS: u64 = 200_000_000;
/// `TCP_RTO_MAX`: the default and the largest `tcp_rto_max_ms`.
pub const RTO_MAX_NS: u64 = 120_000_000_000;
/// `TCP_TIMEOUT_INIT`: the RTO before the first measurement.
pub const RTO_INITIAL_NS: u64 = 1_000_000_000;
/// `TCP_TIMEOUT_FALLBACK`: the RTO after a SYN was resent and its round
/// trip could not be measured.
pub const RTO_FALLBACK_NS: u64 = 3_000_000_000;

/// RTT smoothing state, in nanoseconds.
#[derive(Copy, Clone, Debug)]
pub struct RttEstimator {
    /// Smoothed round-trip time.
    pub srtt_ns: u64,
    /// Mean deviation times 4 (`tp->mdev_us`).
    pub mdev_ns: u64,
    /// Largest `mdev_ns` of the current round trip (`tp->mdev_max_us`).
    pub mdev_max_ns: u64,
    /// What the RTO adds to the round-trip time (`tp->rttvar_us`).
    pub rttvar_ns: u64,
    /// The sequence number whose ACK ends the current round trip
    /// (`tp->rtt_seq`).
    pub rtt_seq: u32,
    /// The current RTO, backed off (`icsk_rto`).
    pub rto_ns: u64,
    /// `icsk_rto_min`.
    pub rto_min_ns: u64,
    /// `icsk_rto_max` (`tcp_rto_max_ms`, `TCP_RTO_MAX_MS`).
    pub rto_max_ns: u64,
    /// True iff `sample` has been called at least once.
    pub valid: bool,
    /// Number of timeout backoffs since the last usable RTT sample
    /// (`icsk_backoff`).
    pub backoff_count: u32,
    /// The shortest round trip of the last `tcp_min_rtt_wlen` seconds
    /// (`tcp_min_rtt`, `RACK.min_RTT` of RFC 8985 §6.1). 0 until the first sample.
    pub min_rtt_ns: u64,
    /// When that was measured, in nanoseconds since the start.
    min_rtt_at: u64,
    /// The next best ones after it, each with its time (`struct minmax`).
    min_rtt_later: [(u64, u64); 2],
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl RttEstimator {
    /// Fresh estimator. RTO seeded to 1 s, no samples taken yet.
    pub const fn new() -> Self {
        Self {
            srtt_ns: 0,
            mdev_ns: 0,
            mdev_max_ns: 0,
            rttvar_ns: 0,
            rtt_seq: 0,
            rto_ns: RTO_INITIAL_NS,
            rto_min_ns: RTO_MIN_NS,
            rto_max_ns: RTO_MAX_NS,
            valid: false,
            backoff_count: 0,
            min_rtt_ns: 0,
            min_rtt_at: 0,
            min_rtt_later: [(0, 0); 2],
        }
    }

    /// `minmax_running_min` (lib/win_minmax.c): a round trip of `rtt_ns` was measured
    /// `now` nanoseconds after the start. The shortest one of the last `window`
    /// nanoseconds counts; of the ones after it, the best of the last three quarters and
    /// of the last half of the window are kept for when it is too old.
    pub fn update_min(&mut self, rtt_ns: u64, window: u64, now: u64) {
        let new = (rtt_ns.max(1), now);
        let [second, third] = &mut self.min_rtt_later;
        let mut first = (self.min_rtt_ns, self.min_rtt_at);
        if first.0 == 0 || new.0 <= first.0 || now.saturating_sub(third.1) > window {
            (first, *second, *third) = (new, new, new);
        } else if new.0 <= second.0 {
            (*second, *third) = (new, new);
        } else if new.0 <= third.0 {
            *third = new;
        }
        // `minmax_subwin_update`.
        let age = now.saturating_sub(first.1);
        if age > window {
            (first, *second, *third) = (*second, *third, new);
            if now.saturating_sub(first.1) > window {
                (first, *second, *third) = (*second, *third, new);
            }
        } else if second.1 == first.1 && age > window / 4 {
            (*second, *third) = (new, new);
        } else if third.1 == second.1 && age > window / 2 {
            *third = new;
        }
        (self.min_rtt_ns, self.min_rtt_at) = first;
    }

    /// Returns the RTO in nanoseconds. Use this when arming the retransmit
    /// timer.
    #[inline]
    pub fn current_rto(&self) -> u64 {
        self.rto_ns.min(self.rto_max_ns)
    }

    /// The RTO the estimate gives, without back-off (`__tcp_set_rto`,
    /// `tcp_bound_rto`); the initial RTO before the first sample.
    pub fn base_rto(&self) -> u64 {
        let rto = match self.valid {
            true => self.srtt_ns.saturating_add(self.rttvar_ns),
            false => RTO_INITIAL_NS,
        };
        rto.min(self.rto_max_ns)
    }

    /// [`Self::sample_acked`] without sequence numbers: the round trip that
    /// bounds `rttvar`'s decay never ends.
    pub fn sample(&mut self, rtt_ns: u64) {
        let now = narf_scheduler::narf_time::monotonic_ns();
        self.update_min(rtt_ns, u64::MAX, now);
        self.sample_acked(rtt_ns, 0, 0);
    }

    /// Feed a new RTT measurement, taken from an ACK that moved SND.UNA to
    /// `snd_una` while `snd_nxt` was the highest sequence number sent
    /// (`tcp_rtt_estimator`, then `tcp_set_rto`). The back-off ends.
    pub fn sample_acked(&mut self, rtt_ns: u64, snd_una: u32, snd_nxt: u32) {
        // `min(mrtt_us, TCP_RTT_MAX_US)`, and `max(1U, srtt)`.
        let rtt_ns = rtt_ns.clamp(1, RTO_MAX_NS);
        if self.valid {
            let shorter = rtt_ns < self.srtt_ns;
            let err = rtt_ns.abs_diff(self.srtt_ns);
            self.srtt_ns = match shorter {
                true => (self.srtt_ns - err / 8).max(1),
                false => self.srtt_ns + err / 8,
            };
            let gain = self.mdev_ns / 4;
            if err <= gain {
                self.mdev_ns -= gain - err;
            } else if shorter {
                // "Eifel blocks mdev updates when rtt decreases": an
                // eighth of the growth here.
                self.mdev_ns += (err - gain) / 8;
            } else {
                self.mdev_ns += err - gain;
            }
            if self.mdev_ns > self.mdev_max_ns {
                self.mdev_max_ns = self.mdev_ns;
                self.rttvar_ns = self.rttvar_ns.max(self.mdev_max_ns);
            }
            // `after(tp->snd_una, tp->rtt_seq)`: once per round trip.
            if (snd_una.wrapping_sub(self.rtt_seq) as i32) > 0 {
                if self.mdev_max_ns < self.rttvar_ns {
                    self.rttvar_ns -= (self.rttvar_ns - self.mdev_max_ns) / 4;
                }
                self.rtt_seq = snd_nxt;
                self.mdev_max_ns = self.rto_min_ns;
            }
        } else {
            self.srtt_ns = rtt_ns;
            self.mdev_ns = rtt_ns.saturating_mul(2);
            self.rttvar_ns = self.mdev_ns.max(self.rto_min_ns);
            self.mdev_max_ns = self.rttvar_ns;
            self.rtt_seq = snd_nxt;
            self.valid = true;
        }
        self.rto_ns = self.base_rto();
        self.backoff_count = 0;
    }

    /// The handshake ended without a sample, since the SYN was resent or a SYN
    /// cookie kept no record of it (`tcp_init_metrics`, RFC 6298 §5.7): start
    /// from 3 s.
    pub fn syn_fallback(&mut self) {
        if !self.valid {
            self.rttvar_ns = RTO_FALLBACK_NS;
            self.mdev_ns = RTO_FALLBACK_NS;
            self.mdev_max_ns = RTO_FALLBACK_NS;
            self.rto_ns = RTO_FALLBACK_NS.min(self.rto_max_ns);
        }
    }

    /// `icsk_backoff++; icsk_rto = min(icsk_rto << 1, tcp_rto_max(sk))`
    /// (`tcp_retransmit_timer`).
    pub fn back_off(&mut self) {
        self.backoff_count = self.backoff_count.saturating_add(1);
        self.rto_ns = self.current_rto().saturating_mul(2).min(self.rto_max_ns);
    }

    /// The linear timeout of a thin stream: no back-off, and the RTO the
    /// estimate gives (`tcp_retransmit_timer`).
    pub fn restart_linear(&mut self) {
        self.backoff_count = 0;
        self.rto_ns = self.base_rto();
    }

    /// Reset to "as new" — for connection close / reopen.
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// One outstanding unacked segment held in the retransmit queue.
///
/// `seq` is the segment's sequence number, `len` is the payload
/// length consumed in sequence space (FIN/SYN add their phantom
/// byte), `sent_at_cycles` is the cycles count at the last transmission
/// (`tcp_skb_timestamp_us`: RTT measurement, RACK and the RTO's start; of the
/// newest part where segments share the record), and `retransmitted` flags
/// whether Karn's algorithm forbids using this segment for an RTT sample
/// (`TCPCB_EVER_RETRANS`). `lost` and `resent` are Linux's marks: lost and not
/// resent is what recovery still has to send.
#[derive(Copy, Clone, Debug)]
pub struct OutSeg {
    pub seq: u32,
    pub len: u32,
    pub sent_at_cycles: u64,
    /// How long before `sent_at_cycles` the oldest part was sent; 0 for a
    /// record of one transmission.
    pub spread_cycles: u64,
    pub retransmitted: bool,
    /// `TCPCB_LOST`: found lost by RACK, duplicate ACKs or a timeout.
    pub lost: bool,
    /// `TCPCB_SACKED_RETRANS`: resent by recovery, and that copy is not
    /// known to be lost. A tail loss probe does not set it.
    pub resent: bool,
    /// `TCPCB_SACKED_ACKED`: the peer has it; it is neither lost nor resent.
    pub sacked: bool,
    /// Flag bits at original send (used to rebuild the segment on
    /// retransmit — FIN/SYN need their bit reasserted).
    pub flags: u8,
    /// `tx.delivered`: `tp->delivered` when the segment was sent.
    pub delivered: u32,
    /// `tcp_skb_pcount`: how many segments it went out in, each of which is one
    /// in the congestion window.
    pub segs: u32,
    /// `tcp_skb_seglen`: the data of the longest of them.
    pub seglen: u32,
    pub mark: super::delivery::Mark,
}

impl OutSeg {
    /// Recovery has yet to resend it (`tcp_xmit_retransmit_queue`).
    #[inline]
    pub fn needs_resend(&self) -> bool {
        self.lost && !self.resent
    }

    /// It holds segments sent one after the other, so it says when each was
    /// sent only within [`Self::spread_cycles`]: no round trip is measured
    /// with it.
    #[inline]
    pub fn shared(&self) -> bool {
        self.spread_cycles != 0
    }

    /// `skb->len`: its bytes of data.
    #[inline]
    pub fn data_len(&self) -> u32 {
        self.len - u32::from(self.flags & crate::pkt_tcp::FLAG_FIN != 0)
    }

    /// How many segments its first `head` bytes of data make and how many the rest,
    /// which may be a FIN alone, where the path takes `mss` bytes (`tcp_fragment`,
    /// `tcp_trim_head`: `tcp_set_skb_tso_segs`). Of a record that holds shorter ones the
    /// first part has its share of them.
    pub fn parts(&self, head: u32, mss: u32) -> (u32, u32) {
        let data = self.data_len();
        if self.segs > segments_of(data, mss) {
            let share = u64::from(self.segs) * u64::from(head);
            let share = share.div_ceil(u64::from(data.max(1))) as u32;
            let share = share.clamp(1, self.segs - 1);
            return (share, self.segs - share);
        }
        let tail = data.saturating_sub(head);
        (segments_of(head, mss), segments_of(tail, mss))
    }

    /// End of the sequence-space range this segment covers
    /// (exclusive). The retransmit queue uses this to find
    /// segments that are now fully acked.
    #[inline]
    pub fn end_seq(&self) -> u32 {
        self.seq.wrapping_add(self.len)
    }
}

/// `tcp_set_skb_tso_segs`: how many segments of `mss` bytes `len` bytes of data make. A
/// segment without data is one too.
pub(crate) fn segments_of(len: u32, mss: u32) -> u32 {
    len.div_ceil(mss.max(1)).max(1)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// `tcp_set_skb_tso_segs`: how many segments the two parts of a record are.
    fn parts_of_a_record_have_their_segments() -> narf_kernel_test::TestResult {
        use crate::pkt_tcp::FLAG_FIN;
        let parts = |len: u32, segs: u32, head: u32, flags: u8| {
            let record = OutSeg {
                seq: 1,
                len,
                sent_at_cycles: 0,
                spread_cycles: 0,
                retransmitted: false,
                lost: false,
                resent: false,
                sacked: false,
                flags,
                delivered: 0,
                segs,
                seglen: 1000,
                mark: Default::default(),
            };
            record.parts(head, 1000)
        };
        // One segment that is cut, and a frame that the device cut.
        narf_kernel_test::kt_assert_eq!(parts(1000, 1, 400, 0), (1, 1));
        narf_kernel_test::kt_assert_eq!(parts(3500, 4, 2000, 0), (2, 2));
        // The FIN by itself.
        narf_kernel_test::kt_assert_eq!(parts(2001, 2, 2000, FLAG_FIN), (2, 1));
        // Ten segments of 100 bytes that share the record.
        narf_kernel_test::kt_assert_eq!(parts(1000, 10, 300, 0), (3, 7));
        narf_kernel_test::kt_assert_eq!(parts(1000, 10, 999, 0), (9, 1));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", parts_of_a_record_have_their_segments);

    /// `tcp_rtt_estimator`'s first measurement: mdev = 2R ("make sure
    /// rto = 3*rtt"), and RTO = R + max(2R, 200 ms).
    fn first_sample_seeds_srtt_and_rttvar() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        e.sample(100 * MS);
        narf_kernel_test::kt_assert!(e.valid);
        narf_kernel_test::kt_assert_eq!(e.srtt_ns, 100 * MS);
        narf_kernel_test::kt_assert_eq!(e.mdev_ns, 200 * MS);
        narf_kernel_test::kt_assert_eq!(e.rttvar_ns, 200 * MS);
        narf_kernel_test::kt_assert_eq!(e.current_rto(), 300 * MS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", first_sample_seeds_srtt_and_rttvar);

    fn second_sample_smooths_srtt() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        e.sample(100 * MS);
        e.sample(200 * MS);
        // SRTT moves 1/8 of the way; mdev grows by |e| - mdev/4.
        narf_kernel_test::kt_assert_eq!(e.srtt_ns, 112_500_000);
        narf_kernel_test::kt_assert_eq!(e.mdev_ns, 250 * MS);
        narf_kernel_test::kt_assert_eq!(e.current_rto(), 362_500_000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", second_sample_smooths_srtt);

    fn min_rtt_tracks_smallest_sample() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        narf_kernel_test::kt_assert_eq!(e.min_rtt_ns, 0);
        e.sample(100 * MS);
        e.sample(50 * MS);
        e.sample(80 * MS);
        narf_kernel_test::kt_assert_eq!(e.min_rtt_ns, 50 * MS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", min_rtt_tracks_smallest_sample);

    /// `net.ipv4.tcp_min_rtt_wlen`: a round trip that is older than the window does not
    /// count any more, and the best one since then takes its place.
    fn an_old_shortest_round_trip_is_forgotten() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        // One sample every ten seconds, of a window of 100 s: 50 ms at first, then
        // 80 ms, and 90 ms from the path that is longer now.
        let mut seen = alloc::vec::Vec::new();
        for (at, rtt) in [
            50, 80, 80, 80, 80, 80, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90,
        ]
        .into_iter()
        .enumerate()
        {
            e.update_min(rtt * MS, 100_000 * MS, 1 + at as u64 * 10_000 * MS);
            seen.push(e.min_rtt_ns / MS);
        }
        // 100 s after it was measured, 50 ms still counts, and one sample later not.
        narf_kernel_test::kt_assert!(seen[..11].iter().all(|&rtt| rtt == 50));
        narf_kernel_test::kt_assert_eq!(seen[11], 80);
        narf_kernel_test::kt_assert_eq!(seen[16], 90);
        // A shorter one counts at once.
        e.update_min(20 * MS, 100_000 * MS, 180_000 * MS);
        narf_kernel_test::kt_assert_eq!(e.min_rtt_ns, 20 * MS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/tcp/retransmit",
        an_old_shortest_round_trip_is_forgotten
    );

    /// The 200 ms floor is on the deviation, not on the RTO: a steady
    /// 300 ms path keeps 200 ms of slack. With the floor on the RTO alone it
    /// was 300 ms plus nothing, and any late ACK caused a timeout.
    fn steady_path_keeps_200ms_above_the_rtt() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        let mut una = 1_000u32;
        for _ in 0..200 {
            una += 1_000;
            // Every ACK ends a round trip of one segment.
            e.sample_acked(300 * MS, una, una + 500);
        }
        narf_kernel_test::kt_assert_eq!(e.srtt_ns, 300 * MS);
        // rttvar came down from 600 ms and stops at the floor (the quarter
        // steps round down to it within a few ns).
        let slack = e.current_rto() - e.srtt_ns;
        narf_kernel_test::kt_assert!((200 * MS..200 * MS + 8).contains(&slack));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", steady_path_keeps_200ms_above_the_rtt);

    /// `rttvar` comes down once per round trip, a quarter of the way.
    fn rttvar_decays_once_per_round_trip() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        e.sample_acked(400 * MS, 100, 1_000);
        narf_kernel_test::kt_assert_eq!(e.rttvar_ns, 800 * MS);
        // Same round trip (SND.UNA up to 1000): unchanged.
        e.sample_acked(400 * MS, 600, 2_000);
        e.sample_acked(400 * MS, 1_000, 2_000);
        narf_kernel_test::kt_assert_eq!(e.rttvar_ns, 800 * MS);
        // The next one ends it; its maximum was still 800 ms, so the first
        // decay is a round trip later.
        e.sample_acked(400 * MS, 1_001, 2_000);
        narf_kernel_test::kt_assert_eq!(e.rttvar_ns, 800 * MS);
        narf_kernel_test::kt_assert_eq!(e.mdev_max_ns, 200 * MS);
        e.sample_acked(400 * MS, 2_001, 3_000);
        narf_kernel_test::kt_assert!(e.rttvar_ns < 800 * MS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", rttvar_decays_once_per_round_trip);

    /// A round trip that gets much shorter raises the deviation by an
    /// eighth only.
    fn shorter_rtt_raises_mdev_slowly() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        e.sample(800 * MS);
        e.mdev_ns = 0;
        e.sample(80 * MS);
        narf_kernel_test::kt_assert_eq!(e.mdev_ns, 90 * MS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", shorter_rtt_raises_mdev_slowly);

    fn rto_clamp_min_and_max() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        e.sample(1); // tiny RTT
        narf_kernel_test::kt_assert_eq!(e.current_rto(), RTO_MIN_NS + 1);
        for _ in 0..20 {
            e.back_off();
        }
        narf_kernel_test::kt_assert_eq!(e.current_rto(), RTO_MAX_NS);
        narf_kernel_test::kt_assert_eq!(e.backoff_count, 20);
        // `TCP_RTO_MAX_MS` lowers the ceiling.
        e.rto_max_ns = 1_000 * MS;
        narf_kernel_test::kt_assert_eq!(e.current_rto(), 1_000 * MS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", rto_clamp_min_and_max);

    fn thin_linear_timeout_has_no_backoff() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        e.sample(10 * MS);
        let base = e.current_rto();
        e.back_off();
        e.back_off();
        e.restart_linear();
        narf_kernel_test::kt_assert_eq!(e.current_rto(), base);
        narf_kernel_test::kt_assert_eq!(e.backoff_count, 0);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/retransmit", thin_linear_timeout_has_no_backoff);

    /// A SYN that was resent and gave no sample: 3 s (RFC 6298 §5.7).
    fn resent_syn_without_sample_starts_from_3s() -> narf_kernel_test::TestResult {
        let mut e = RttEstimator::new();
        e.back_off();
        e.syn_fallback();
        narf_kernel_test::kt_assert_eq!(e.current_rto(), RTO_FALLBACK_NS);
        let mut e = RttEstimator::new();
        e.sample(10 * MS);
        e.syn_fallback();
        narf_kernel_test::kt_assert_eq!(e.current_rto(), 210 * MS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/tcp/retransmit",
        resent_syn_without_sample_starts_from_3s
    );
}
