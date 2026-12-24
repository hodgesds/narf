// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RACK loss detection (RFC 8985) as Linux's `net/ipv4/tcp_recovery.c` does
//! it. Tail loss probes are in `tcp::recovery`.
//!
//! A segment is lost when one sent after it was delivered (ACKed or SACKed)
//! and it has itself been out for longer than the round trip of the last
//! delivered segment plus a reordering window:
//!
//! ```text
//!   remaining = rack.rtt + reo_wnd - (now - sent)      lost when <= 0
//! ```
//!
//! That is a judgement on each segment by its own age. It needs no new ACK
//! to come true, and an ACK for one segment does not postpone it for another.
//!
//! The window is `min_rtt / 4`, wider by steps once D-SACKs showed that
//! retransmissions were needless, at most the smoothed round trip. It is
//! nothing while the connection never saw reordering and is in recovery, or
//! has `tcp_reordering` segments SACKed.
//!
//! This module is the decision logic: state and predicates, no sequence
//! space of its own. `tcp::recovery` walks the retransmit queue with it.

use super::congestion::{seq_gt, seq_lt};

/// `TCP_RACK_STATIC_REO_WND`, `TCP_RACK_NO_DUPTHRESH`: bits of
/// `net.ipv4.tcp_recovery`.
pub const STATIC_REO_WND: u32 = 0x2;
pub const NO_DUPTHRESH: u32 = 0x4;
/// `TCP_RACK_RECOVERY_THRESH`: recoveries a wider window lasts.
const RECOVERY_THRESH: u8 = 16;

/// `struct tcp_rack`, with `tp->reordering` and `tp->reord_seen`. Stamps are
/// CPU cycles, compared with wrap-around; durations are nanoseconds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Rack {
    /// `rack.mstamp`: when the most recently sent of the delivered segments
    /// was sent, in cycles.
    pub sent_at_cycles: u64,
    /// `rack.end_seq`: the end of that segment.
    pub end_seq: u32,
    /// `rack.rtt_us`: the round trip of the last delivered segment.
    pub rtt_ns: u64,
    /// Whether any segment was delivered yet.
    pub active: bool,
    /// `rack.advanced`: a segment was delivered since the queue was last
    /// examined.
    pub advanced: bool,
    /// `rack.reo_wnd_steps`: the window in quarters of the least round trip.
    pub reo_wnd_steps: u8,
    /// `rack.reo_wnd_persist`: recoveries until the steps start over.
    pub reo_wnd_persist: u8,
    /// `rack.dsack_seen`: a D-SACK since the last adjustment.
    pub dsack_seen: bool,
    /// `rack.last_delivered`: `tp->delivered` at the last adjustment.
    pub last_delivered: u32,
    /// `tp->reordering`: how many segments may overtake one.
    pub reordering: u32,
    /// `tp->reord_seen`: how often segments did.
    pub reord_seen: u32,
}

impl Default for Rack {
    fn default() -> Self {
        Self::new()
    }
}

impl Rack {
    /// The state of a new connection; `reordering` is `tcp_reordering`.
    pub const fn with_reordering(reordering: u32) -> Self {
        let mut rack = Self::new();
        rack.reordering = reordering;
        rack
    }

    pub const fn new() -> Self {
        Self {
            sent_at_cycles: 0,
            end_seq: 0,
            rtt_ns: 0,
            active: false,
            advanced: false,
            reo_wnd_steps: 1,
            reo_wnd_persist: 0,
            dsack_seen: false,
            last_delivered: 0,
            reordering: 3,
            reord_seen: 0,
        }
    }

    /// `tcp_rack_advance`: a segment sent at `sent_at_cycles` and ending at
    /// `end_seq` was delivered after `rtt_ns`.
    pub fn advance(&mut self, sent_at_cycles: u64, end_seq: u32, rtt_ns: u64) {
        self.advanced = true;
        self.rtt_ns = rtt_ns;
        if !self.active || !self.sent_before(sent_at_cycles, end_seq) {
            self.sent_at_cycles = sent_at_cycles;
            self.end_seq = end_seq;
            self.active = true;
        }
    }

    /// `tcp_skb_sent_after(rack.mstamp, sent_at, rack.end_seq, end_seq)`:
    /// whether a segment sent after this one was delivered. What was sent at
    /// the same time is ordered by sequence number.
    pub fn sent_before(&self, sent_at_cycles: u64, end_seq: u32) -> bool {
        let later = self.sent_at_cycles.wrapping_sub(sent_at_cycles) as i64;
        self.active && (later > 0 || (later == 0 && seq_gt(self.end_seq, end_seq)))
    }

    /// `tcp_rack_skb_timeout`: how much longer a segment sent `elapsed_ns`
    /// ago has; it is lost at 0 and below.
    pub fn remaining_ns(&self, elapsed_ns: u64, reo_wnd_ns: u64) -> i64 {
        let limit = self.rtt_ns.saturating_add(reo_wnd_ns);
        limit.min(i64::MAX as u64) as i64 - elapsed_ns.min(i64::MAX as u64) as i64
    }

    /// `tcp_rack_reo_wnd`: how long a segment may be late. `hurry`: recovery
    /// is running, or as many segments were SACKed as start one.
    pub fn reo_wnd_ns(&self, min_rtt_ns: u64, srtt_ns: u64, hurry: bool) -> u64 {
        if self.reord_seen == 0 && hurry {
            return 0;
        }
        // No sample yet is "as large as can be" in `tcp_min_rtt`; the
        // smoothed round trip is 0 then.
        (min_rtt_ns / 4)
            .saturating_mul(u64::from(self.reo_wnd_steps))
            .min(srtt_ns)
    }

    /// `tcp_rack_update_reo_wnd`: one step wider after a D-SACK, at most once
    /// per round trip. `prior_delivered` is `tp->delivered` from when the
    /// newest segment this ACK delivered was sent, `delivered` its value now.
    pub fn update_reo_wnd(&mut self, prior_delivered: u32, delivered: u32) {
        if seq_lt(prior_delivered, self.last_delivered) {
            self.dsack_seen = false;
        }
        if self.dsack_seen {
            self.reo_wnd_steps = self.reo_wnd_steps.saturating_add(1);
            self.dsack_seen = false;
            self.last_delivered = delivered;
            self.reo_wnd_persist = RECOVERY_THRESH;
        } else if self.reo_wnd_persist == 0 {
            self.reo_wnd_steps = 1;
        }
    }

    /// A recovery ended without an undo (`tcp_try_undo_recovery`).
    pub fn recovery_ended(&mut self) {
        self.reo_wnd_persist = self.reo_wnd_persist.saturating_sub(1);
    }

    /// A recovery was undone by D-SACKs (`tcp_try_undo_dsack`).
    pub fn recovery_undone(&mut self) {
        self.reo_wnd_persist = (self.reo_wnd_persist + 1).min(RECOVERY_THRESH);
    }

    /// `tcp_check_sack_reordering`: the never resent segment at `low_seq`
    /// was delivered although data up to `highest` had been SACKed before.
    /// Whether that is reordering.
    pub fn check_reordering(&mut self, low_seq: u32, highest: u32, mss: u32, max: u32) -> bool {
        if !seq_lt(low_seq, highest) {
            return false;
        }
        let metric = highest.wrapping_sub(low_seq);
        if metric > self.reordering.saturating_mul(mss) {
            self.reordering = metric.div_ceil(mss.max(1)).min(max);
        }
        self.reord_seen = self.reord_seen.saturating_add(1);
        true
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    /// The newest segment by send time, then by sequence number, is the
    /// reference; the round trip is always that of the last one delivered.
    fn rack_advances_only_on_later_segment() -> narf_kernel_test::TestResult {
        let mut r = Rack::new();
        narf_kernel_test::kt_assert!(!r.sent_before(0, 0));
        r.advance(100, 2000, 400);
        r.advance(50, 1000, 550);
        narf_kernel_test::kt_assert_eq!((r.sent_at_cycles, r.end_seq), (100, 2000));
        narf_kernel_test::kt_assert_eq!(r.rtt_ns, 550);
        r.advance(100, 3000, 600);
        r.advance(100, 2500, 700);
        narf_kernel_test::kt_assert_eq!((r.sent_at_cycles, r.end_seq), (100, 3000));
        // Sent earlier, or together with it and in front of it.
        narf_kernel_test::kt_assert!(r.sent_before(99, 9000));
        narf_kernel_test::kt_assert!(r.sent_before(100, 2999));
        narf_kernel_test::kt_assert!(!r.sent_before(100, 3000));
        narf_kernel_test::kt_assert!(!r.sent_before(101, 1));
        // The cycle counter wraps.
        let mut r = Rack::new();
        r.advance(u64::MAX, 10, 1);
        narf_kernel_test::kt_assert!(!r.sent_before(5, 1));
        r.advance(5, 1, 1);
        narf_kernel_test::kt_assert!(r.sent_before(u64::MAX, 10));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", rack_advances_only_on_later_segment);

    /// Each segment is judged by its own age: an ACK for another one does
    /// not start its wait again.
    fn rack_declares_loss_after_reo_wnd() -> narf_kernel_test::TestResult {
        let mut r = Rack::new();
        r.advance(200, 2000, 1_000);
        narf_kernel_test::kt_assert_eq!(r.remaining_ns(1_050, 100), 50);
        narf_kernel_test::kt_assert_eq!(r.remaining_ns(1_100, 100), 0);
        // Another delivery with the same round trip changes nothing.
        r.advance(300, 3000, 1_000);
        narf_kernel_test::kt_assert_eq!(r.remaining_ns(1_100, 100), 0);
        narf_kernel_test::kt_assert_eq!(r.remaining_ns(1_100, 0), -100);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", rack_declares_loss_after_reo_wnd);

    /// `tcp_rack_reo_wnd` and `tcp_rack_update_reo_wnd`.
    fn rack_reordering_window() -> narf_kernel_test::TestResult {
        let mut r = Rack::new();
        narf_kernel_test::kt_assert_eq!(r.reo_wnd_ns(400, 1_000, false), 100);
        narf_kernel_test::kt_assert_eq!(r.reo_wnd_ns(400, 60, false), 60);
        narf_kernel_test::kt_assert_eq!(r.reo_wnd_ns(400, 1_000, true), 0);
        // Reordering by five segments: no hurry from now on.
        narf_kernel_test::kt_assert!(!r.check_reordering(7_000, 7_000, 1_000, 300));
        narf_kernel_test::kt_assert!(r.check_reordering(2_000, 7_000, 1_000, 300));
        narf_kernel_test::kt_assert_eq!((r.reordering, r.reord_seen), (5, 1));
        narf_kernel_test::kt_assert_eq!(r.reo_wnd_ns(400, 1_000, true), 100);
        // A D-SACK widens it once per round trip.
        r.dsack_seen = true;
        r.update_reo_wnd(10, 20);
        narf_kernel_test::kt_assert_eq!(r.reo_wnd_ns(400, 1_000, true), 200);
        r.dsack_seen = true;
        r.update_reo_wnd(19, 25);
        narf_kernel_test::kt_assert_eq!(r.reo_wnd_steps, 2);
        // It lasts sixteen recoveries.
        for _ in 0..16 {
            r.recovery_ended();
        }
        r.update_reo_wnd(30, 40);
        narf_kernel_test::kt_assert_eq!(r.reo_wnd_steps, 1);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", rack_reordering_window);
}
