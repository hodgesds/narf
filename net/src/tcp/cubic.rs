// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_cubic.c of v7.4.
// Linux kernel credits: see LICENSES.md.

//! CUBIC (RFC 9438), the default congestion control.
//!
//! After a loss the window follows a cubic curve of the time since then: fast up to near
//! the size at which segments were lost, slowly around it, and faster again past it. It is
//! never below what NewReno would have by then. Before the first loss it leaves slow start
//! when the ACKs show that the path is full (HyStart): they come for longer than half a
//! round trip without a pause, or the round trip becomes longer.
//!
//! Windows are in segments, and the clock ticks in milliseconds, as with `CONFIG_HZ=1000`.

use super::congestion::{fast_recovery, seq_gt, AckTime, CcState, CongestionControl, LossEvent};

/// `HZ`.
const HZ: u32 = 1000;
/// `BICTCP_HZ`: the curve counts time in 1024ths of a second.
const BICTCP_HZ: u32 = 10;
/// `beta`, in 1024ths (`BICTCP_BETA_SCALE`).
const BETA: u64 = 717;
const BETA_SCALE: u64 = 1024;
/// `beta_scale`: eighths of how many ACKs NewReno takes for one more segment, for each
/// segment of the window.
const RENO_SCALE: u32 = (8 * (BETA_SCALE + BETA) / 3 / (BETA_SCALE - BETA)) as u32;
/// `cube_rtt_scale`, from `bic_scale` 41: the C of RFC 9438 times 1024.
const CUBE_RTT_SCALE: u64 = 41 * 10;
/// `cube_factor`.
const CUBE_FACTOR: u64 = (1 << (10 + 3 * BICTCP_HZ)) / CUBE_RTT_SCALE;

/// `hystart_low_window`.
const HYSTART_LOW_WINDOW: u32 = 16;
/// `hystart_ack_delta_us`: ACKs that are not further apart make a train.
const HYSTART_ACK_DELTA_US: u32 = 2000;
/// `HYSTART_MIN_SAMPLES`.
const HYSTART_MIN_SAMPLES: u8 = 8;

/// How HyStart saw that the path is full.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Full {
    /// `HYSTART_ACK_TRAIN`.
    AckTrain,
    /// `HYSTART_DELAY`.
    Delay,
}

/// `struct bictcp`, under its names.
#[derive(Copy, Clone, Debug, Default)]
pub struct CubicState {
    /// The window grows by one segment for each `cnt` that arrive.
    cnt: u32,
    /// `last_max_cwnd`: the window at which segments were lost, or less. 0 before that.
    pub(super) last_max_cwnd: u32,
    last_cwnd: u32,
    last_time: u32,
    /// `bic_origin_point`, `bic_K`: where the curve is flat, and after what time.
    origin_point: u32,
    k: u32,
    /// `delay_min`: the shortest round trip in microseconds, 0 before the first one.
    delay_min_us: u32,
    /// When the curve begins; 0 before the first ACK after a loss.
    epoch_start: u32,
    ack_cnt: u32,
    /// `tcp_cwnd`: what NewReno would have.
    tcp_cwnd: u32,
    /// `found`: slow start ended, and why.
    pub(super) found: Option<Full>,
    /// Of the round trip that is being looked at: `sample_cnt`, `round_start`, `end_seq`,
    /// `last_ack` and `curr_rtt`.
    sample_cnt: u8,
    round_start_us: u32,
    end_seq: u32,
    last_ack_us: u32,
    curr_rtt_us: u32,
}

/// `cubic_root`: "Avg err ~= 0.195%".
fn cubic_root(a: u64) -> u32 {
    /// `cbrt(x << 18) - 1` for each `x`.
    const V: [u8; 64] = [
        0, 54, 54, 54, 118, 118, 118, 118, 123, 129, 134, 138, 143, 147, 151, 156, 157, 161, 164,
        168, 170, 173, 176, 179, 181, 185, 187, 190, 192, 194, 197, 199, 200, 202, 204, 206, 209,
        211, 213, 215, 217, 219, 221, 222, 224, 225, 227, 229, 231, 232, 234, 236, 237, 239, 240,
        242, 244, 245, 246, 248, 250, 251, 252, 254,
    ];
    let bits = u64::BITS - a.leading_zeros();
    if bits < 7 {
        return (u32::from(V[a as usize]) + 35) >> 6;
    }
    let b = ((bits * 84) >> 8) - 1;
    let shifted = (a >> (b * 3)) as usize;
    let x = u64::from(((u32::from(V[shifted & 63]) + 10) << b) >> 6);
    // One step of Newton and Raphson.
    let x = 2 * x + a / (x * (x - 1)).max(1);
    ((x * 341) >> 10) as u32
}

impl CubicState {
    /// `bictcp_reset`, `bictcp_hystart_reset`: nothing is known, and a round trip begins at
    /// `now_ns` with SND.NXT at `snd_nxt`.
    pub(super) fn begin(now_ns: u64, snd_nxt: u32) -> Self {
        let mut state = Self::default();
        state.round_begins((now_ns / 1000) as u32, snd_nxt);
        state
    }

    /// `bictcp_hystart_reset`.
    fn round_begins(&mut self, now_us: u32, snd_nxt: u32) {
        self.round_start_us = now_us;
        self.last_ack_us = now_us;
        self.end_seq = snd_nxt;
        self.curr_rtt_us = u32::MAX;
        self.sample_cnt = 0;
    }

    /// `cubictcp_cwnd_event_tx_start`: the connection sent nothing for `pause` until `now`.
    /// "Shift epoch_start to keep cwnd growth to cubic curve."
    pub(super) fn paused(&mut self, pause: u32, now: u32) {
        if self.epoch_start == 0 || pause as i32 <= 0 {
            return;
        }
        let start = self.epoch_start.wrapping_add(pause);
        self.epoch_start = match seq_gt(start, now) {
            true => now.max(1),
            false => start.max(1),
        };
    }

    /// `bictcp_update`: `acked` segments arrived at `now`, with a window of `cwnd`.
    fn update(&mut self, cwnd: u32, acked: u32, now: u32) {
        self.ack_cnt = self.ack_cnt.saturating_add(acked);
        let since = now.wrapping_sub(self.last_time) as i32;
        if self.last_cwnd == cwnd && since <= (HZ / 32) as i32 {
            return;
        }
        // Once in a tick is enough.
        if self.epoch_start == 0 || since != 0 {
            self.follow_curve(cwnd, acked, now);
        }
        // "TCP Friendly".
        let of_reno = (cwnd.saturating_mul(RENO_SCALE) >> 3).max(1);
        if self.ack_cnt > of_reno {
            let more = (self.ack_cnt - 1) / of_reno;
            self.ack_cnt -= more * of_reno;
            self.tcp_cwnd = self.tcp_cwnd.saturating_add(more);
        }
        if self.tcp_cwnd > cwnd {
            self.cnt = self.cnt.min(cwnd / (self.tcp_cwnd - cwnd));
        }
        // "The maximum rate of cwnd increase CUBIC allows is 1 packet per 2 packets ACKed,
        // meaning cwnd grows at 1.5x per RTT."
        self.cnt = self.cnt.max(2);
    }

    /// The part of `bictcp_update` that finds where the curve is.
    fn follow_curve(&mut self, cwnd: u32, acked: u32, now: u32) {
        self.last_cwnd = cwnd;
        self.last_time = now;
        if self.epoch_start == 0 {
            self.epoch_start = now.max(1);
            self.ack_cnt = acked;
            self.tcp_cwnd = cwnd;
            let below = self.last_max_cwnd.saturating_sub(cwnd);
            self.k = match below {
                0 => 0,
                below => cubic_root(CUBE_FACTOR * u64::from(below)),
            };
            self.origin_point = self.last_max_cwnd.max(cwnd);
        }
        let since = (now.wrapping_sub(self.epoch_start) as i32).max(0) as u64;
        // `usecs_to_jiffies`.
        let time = since + u64::from(self.delay_min_us.div_ceil(1_000_000 / HZ));
        let time = (time << BICTCP_HZ) / u64::from(HZ);
        let k = u64::from(self.k);
        // C * (t - K)^3.
        let off = time.abs_diff(k);
        let cube = off.saturating_mul(off).saturating_mul(off);
        let delta = cube.saturating_mul(CUBE_RTT_SCALE) >> (10 + 3 * BICTCP_HZ);
        let delta = delta as u32;
        let target = match time < k {
            true => self.origin_point.saturating_sub(delta),
            false => self.origin_point.saturating_add(delta),
        };
        self.cnt = match target > cwnd {
            true => cwnd / (target - cwnd),
            // "Very small increment".
            false => cwnd.saturating_mul(100),
        };
        // "The initial growth of cubic function may be too conservative when the available
        // bandwidth is still unknown."
        if self.last_max_cwnd == 0 {
            self.cnt = self.cnt.min(20);
        }
    }

    /// `hystart_update`: an ACK came after a round trip of `delay_us`, in slow start with a
    /// window of `cwnd`. Whether slow start ends.
    fn is_full(&mut self, cwnd: u32, delay_us: u32, time: &AckTime) -> bool {
        let now_us = (time.now_ns / 1000) as u32;
        if seq_gt(time.snd_una, self.end_seq) {
            self.round_begins(now_us, time.snd_nxt);
        }
        if cwnd < HYSTART_LOW_WINDOW {
            return false;
        }
        if now_us.wrapping_sub(self.last_ack_us) as i32 <= HYSTART_ACK_DELTA_US as i32 {
            self.last_ack_us = now_us;
            let mut threshold = self.delay_min_us.saturating_add(time.ack_delay_us);
            // "Pacing might have delayed packets up to RTT/2 during slow start."
            if !time.paces {
                threshold /= 2;
            }
            if now_us.wrapping_sub(self.round_start_us) > threshold {
                self.found = Some(Full::AckTrain);
            }
        }
        self.curr_rtt_us = self.curr_rtt_us.min(delay_us);
        if self.sample_cnt < HYSTART_MIN_SAMPLES {
            self.sample_cnt += 1;
        } else {
            // `HYSTART_DELAY_THRESH`: between 4 and 16 ms.
            let longer = (self.delay_min_us / 8).clamp(4000, 16_000);
            if self.curr_rtt_us > self.delay_min_us.saturating_add(longer) {
                self.found = self.found.or(Some(Full::Delay));
            }
        }
        self.found.is_some()
    }
}

/// CUBIC. Default for NARF TCB instances; mirrors the Linux default.
#[derive(Copy, Clone, Debug, Default)]
pub struct Cubic;

impl CongestionControl for Cubic {
    fn name(&self) -> &'static str {
        "cubic"
    }

    /// `cubictcp_recalc_ssthresh`. "Wmax and fast convergence": a window that
    /// did not get back to the last maximum aims lower than itself, and so
    /// leaves room to a newer flow.
    fn recalc_ssthresh(&self, state: &mut CcState) {
        let cwnd = u64::from(state.cwnd);
        state.cubic.epoch_start = 0;
        state.cubic.last_max_cwnd = match state.cwnd < state.cubic.last_max_cwnd {
            true => (cwnd * (BETA_SCALE + BETA) / (2 * BETA_SCALE)) as u32,
            false => state.cwnd,
        };
        state.ssthresh = ((cwnd * BETA / BETA_SCALE) as u32).max(2);
    }

    /// `cubictcp_cong_avoid`.
    fn on_ack(&self, state: &mut CcState, acked: u32, now_cycles: u64) {
        if acked == 0 || state.in_recovery {
            return;
        }
        let acked = state.slow_start(acked);
        if acked == 0 {
            return;
        }
        let now = state.jiffies(now_cycles);
        state.cubic.update(state.cwnd, acked, now);
        state.avoid_congestion(state.cubic.cnt, acked);
    }

    /// `cubictcp_acked`.
    fn pkts_acked(&self, state: &mut CcState, time: &AckTime) {
        let now = state.jiffies(time.now_cycles);
        let slow_start = state.in_slow_start();
        let cubic = &mut state.cubic;
        // "Discard delay samples right after fast recovery".
        if cubic.epoch_start != 0 && (now.wrapping_sub(cubic.epoch_start) as i32) < HZ as i32 {
            return;
        }
        let delay_us = time.rtt_us.max(1);
        if cubic.delay_min_us == 0 || cubic.delay_min_us > delay_us {
            cubic.delay_min_us = delay_us;
        }
        if cubic.found.is_none() && slow_start && cubic.is_full(state.cwnd, delay_us, time) {
            state.ssthresh = state.cwnd;
        }
    }

    fn on_loss(&self, state: &mut CcState, ev: LossEvent) {
        fast_recovery(self, state, ev);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    /// Cycles of a millisecond, as [`CcState::new`] has them.
    const MS: u64 = 1_000_000;

    fn cubic_roots_are_near() -> TestResult {
        for root in [2u64, 5, 13, 100, 1291, 2008, 40_000] {
            let found = u64::from(cubic_root(root * root * root));
            kt_assert!(
                found.abs_diff(root) <= root / 50 + 1,
                "a cubic root is far off"
            );
        }
        kt_assert_eq!(cubic_root(0), 0);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/cubic", cubic_roots_are_near);

    /// `cubictcp_recalc_ssthresh`: 717/1024 of the window, and fast
    /// convergence after a window that stayed below the last maximum.
    fn cubic_backs_off_by_717_of_1024() -> TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 100;
        Cubic.recalc_ssthresh(&mut s);
        kt_assert_eq!((s.ssthresh, s.cubic.last_max_cwnd, s.cwnd), (70, 100, 100));
        s.cwnd = s.ssthresh;
        Cubic.recalc_ssthresh(&mut s);
        kt_assert_eq!((s.ssthresh, s.cubic.last_max_cwnd), (49, 59));
        // NewReno halves.
        s.cwnd = 100;
        super::super::congestion::Reno.recalc_ssthresh(&mut s);
        kt_assert_eq!(s.ssthresh, 50);
        // Two segments at the least.
        s.cwnd = 1;
        Cubic.recalc_ssthresh(&mut s);
        kt_assert_eq!(s.ssthresh, 2);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/cubic", cubic_backs_off_by_717_of_1024);

    /// The curve is far above the window three hours after the last loss. The window opens
    /// by half of what an ACK acknowledges, no more.
    fn cubic_growth_is_bounded_by_the_ack() -> TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 100;
        Cubic.recalc_ssthresh(&mut s);
        s.cwnd = s.ssthresh;
        // The curve begins with the first ACK.
        Cubic.on_ack(&mut s, 1, MS);
        kt_assert_eq!((s.cwnd, s.cwnd_cnt), (70, 1));
        Cubic.on_ack(&mut s, 9, 3 * 3_600 * 1_000 * MS);
        kt_assert_eq!(s.cwnd, 70 + 5);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/cubic", cubic_growth_is_bounded_by_the_ack);

    /// `bictcp_update`: after a loss the window comes back to where it was within K, stays
    /// near it, and then goes past it.
    fn cubic_follows_its_curve() -> TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 1000;
        Cubic.recalc_ssthresh(&mut s);
        s.cwnd = s.ssthresh;
        kt_assert_eq!(s.cwnd, 700);
        // K is the cubic root of 300 / 0.4, 9.1 seconds. A window arrives each 100 ms.
        let mut at = [0; 3];
        for round in 1..=180u64 {
            let cwnd = s.cwnd;
            Cubic.on_ack(&mut s, cwnd, round * 100 * MS);
            match round {
                45 => at[0] = s.cwnd,
                91 => at[1] = s.cwnd,
                180 => at[2] = s.cwnd,
                _ => {}
            }
        }
        kt_assert!(
            (940..=975).contains(&at[0]),
            "not concave below the maximum"
        );
        kt_assert!((985..=1010).contains(&at[1]), "not flat at the maximum");
        kt_assert!((1200..=1310).contains(&at[2]), "not convex above it");
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/cubic", cubic_follows_its_curve);

    /// `hystart_update`: slow start ends when ACKs come for more than half of a round trip
    /// without a pause, or when eight round trips are longer than the shortest one was.
    fn slow_start_ends_when_the_path_is_full() -> TestResult {
        // The state, and why it ended, after an ACK for each round trip in microseconds,
        // `apart_us` one after the other.
        let run = |cwnd: u32, apart_us: u64, rtts: &[u32]| {
            let mut s = CcState::new(1000);
            s.cwnd = cwnd;
            s.cubic = CubicState::begin(MS, 5_000);
            for (nr, &rtt_us) in rtts.iter().enumerate() {
                let now_ns = MS + nr as u64 * apart_us * 1000;
                let time = AckTime {
                    rtt_us,
                    now_ns,
                    now_cycles: now_ns,
                    // All of one window.
                    snd_una: 1_000,
                    snd_nxt: 9_000,
                    ..AckTime::default()
                };
                Cubic.pkts_acked(&mut s, &time);
            }
            (s.cubic.found, s.ssthresh)
        };
        // ACKs a millisecond apart: more than half of 30 ms have passed with the 17th.
        kt_assert_eq!(run(40, 1000, &[30_000; 21]), (Some(Full::AckTrain), 40));
        kt_assert_eq!(run(40, 1000, &[30_000; 15]), (None, u32::MAX));
        kt_assert_eq!(run(15, 1000, &[30_000; 21]), (None, u32::MAX));
        // With pauses it is no train.
        kt_assert_eq!(run(40, 3000, &[30_000; 21]), (None, u32::MAX));
        // The round trip becomes 10 ms longer. The first one is of the round before.
        let mut s = CcState::new(1000);
        s.cwnd = 40;
        s.cubic = CubicState::begin(MS, 1_000);
        let mut found = [None; 2];
        for nr in 0..10u64 {
            let now_ns = MS + nr * 3 * MS;
            let time = AckTime {
                rtt_us: if nr == 0 { 30_000 } else { 40_000 },
                now_ns,
                now_cycles: now_ns,
                snd_una: if nr == 0 { 500 } else { 1_500 },
                snd_nxt: 9_000,
                ..AckTime::default()
            };
            Cubic.pkts_acked(&mut s, &time);
            if nr == 8 {
                found[0] = s.cubic.found;
            }
        }
        found[1] = s.cubic.found;
        kt_assert_eq!(found, [None, Some(Full::Delay)]);
        kt_assert_eq!(s.ssthresh, 40);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/cubic", slow_start_ends_when_the_path_is_full);
}
