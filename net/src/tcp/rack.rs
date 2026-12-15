// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RACK loss detection and Tail Loss Probe eligibility — RFC 8985.
//!
//! NARF's loss detection today is dupack-count fast retransmit plus
//! RTO (`tcp::congestion`, `tcp::retransmit`). RACK replaces the
//! dupack threshold with time: a segment sent earlier than the most
//! recently acknowledged/sacked segment, and still unacknowledged
//! after the reordering window, is declared lost (RFC 8985 §6).
//! This catches losses dupack counting misses — tail losses, losses
//! with too few dupacks, and losses after reordering — which is why
//! Linux enables it by default (`tcp_rack_recovery`, and
//! `net/ipv4/tcp_recovery.c::tcp_rack_mark_lost`).
//!
//! This module is the decision logic, in the same spirit as
//! `tcp::sack`'s scoreboard: pure state plus predicates, fixture
//! tested. `tcp::core` wires it into the datapath: cumulative ACKs
//! and SACK blocks advance the state from the retransmit queue's
//! per-segment transmit timestamps, a RACK timer on the connection
//! timer declares the head segment lost after the reordering window
//! (entering the same fast recovery dupack detection uses), and a
//! Tail Loss Probe timer retransmits the tail segment at the PTO.
//! Not modelled: Linux's `reo_wnd_steps` reordering adaptation, and
//! DSACK-based spurious-retransmit undo.
//!
//! ## Algorithm (RFC 8985 §6.1–6.2)
//!
//! State: `xmit_time`/`end_seq` of the most recently sent segment
//! that has been ACKed or SACKed, and `ack_time`, when that ACK
//! arrived. On each ACK/SACK, if the newly acknowledged segment was
//! sent later than the recorded one (ties broken by higher
//! `end_seq`), the state advances. A still-unacknowledged segment
//! sent before `xmit_time` is lost once `now - ack_time` exceeds
//! the reordering window `reo_wnd = min_rtt / 4`.
//!
//! Linux refs: `net/ipv4/tcp_recovery.c` (`tcp_rack_advance`,
//! `tcp_rack_mark_lost`, `tcp_rack_reo_wnd`), `include/net/tcp.h`
//! (`struct tcp_rack`).

/// RACK state for one connection (RFC 8985 §6.1 `RACK.xmit_time`,
/// `RACK.end_seq`, `RACK.time`). Times are nanoseconds on the
/// caller's monotonic clock; sequence numbers are wire `u32`s and
/// comparisons use serial-number arithmetic (RFC 9293 §3.4).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Rack {
    /// Transmit time of the most recently sent ACKed/SACKed segment.
    pub xmit_time_ns: u64,
    /// End sequence number of that segment.
    pub end_seq: u32,
    /// When the ACK/SACK that advanced the state arrived.
    pub ack_time_ns: u64,
    /// Whether any ACK/SACK has advanced the state yet.
    pub active: bool,
}

/// Serial-number `a` is after `b` (RFC 9293 §3.4).
fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

impl Rack {
    pub const fn new() -> Self {
        Self {
            xmit_time_ns: 0,
            end_seq: 0,
            ack_time_ns: 0,
            active: false,
        }
    }

    /// RFC 8985 §6.2 step 1: an ACK/SACK covered a segment sent at
    /// `seg_xmit_time_ns` ending at `seg_end_seq`, arriving at
    /// `now_ns`. Advance the state iff that segment was sent later
    /// than the recorded one, or at the same time with a higher
    /// end sequence. Returns whether the state advanced.
    pub fn on_ack(&mut self, seg_xmit_time_ns: u64, seg_end_seq: u32, now_ns: u64) -> bool {
        let later = !self.active
            || seg_xmit_time_ns > self.xmit_time_ns
            || (seg_xmit_time_ns == self.xmit_time_ns && seq_after(seg_end_seq, self.end_seq));
        if later {
            self.xmit_time_ns = seg_xmit_time_ns;
            self.end_seq = seg_end_seq;
            self.ack_time_ns = now_ns;
            self.active = true;
        }
        later
    }

    /// Reordering window (RFC 8985 §6.2): `reo_wnd = min_rtt / 4`.
    /// Linux `tcp_rack_reo_wnd` additionally scales the window up
    /// when reordering has been detected on the connection
    /// (`reo_wnd_steps`); that adaptation is not modelled yet.
    pub fn reo_wnd_ns(min_rtt_ns: u64) -> u64 {
        min_rtt_ns / 4
    }

    /// RFC 8985 §6.2 step 2: is an unacknowledged segment sent at
    /// `seg_xmit_time_ns` lost at `now_ns`, given the connection's
    /// minimum RTT? Lost iff it was sent before the most recently
    /// ACKed/SACKed segment and the reordering window has elapsed
    /// since that ACK arrived.
    pub fn is_lost(&self, seg_xmit_time_ns: u64, now_ns: u64, min_rtt_ns: u64) -> bool {
        self.active
            && seg_xmit_time_ns < self.xmit_time_ns
            && now_ns.saturating_sub(self.ack_time_ns) > Self::reo_wnd_ns(min_rtt_ns)
    }

    /// Earliest time at which `is_lost` could turn true for a
    /// segment sent before `xmit_time_ns` — the RACK timer deadline
    /// (Linux `tcp_rack_set_timer`). `None` when RACK is inactive.
    pub fn loss_deadline_ns(&self, min_rtt_ns: u64) -> Option<u64> {
        self.active.then(|| {
            self.ack_time_ns
                .saturating_add(Self::reo_wnd_ns(min_rtt_ns))
        })
    }

    /// Discard all state (connection reset / RTO recovery entry,
    /// where Linux clears RACK state via `tcp_rack_reset`).
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// Tail Loss Probe timeout (RFC 8985 §7.2 `TLP_calc_PTO`): `2*SRTT`,
/// inflated by `max_ack_delay_ns` when a single segment is in flight
/// (the implementation-specific `TLP.max_ack_delay`; the caller passes
/// NARF's delayed-ACK ceiling), or 1 s with no SRTT estimate. The
/// caller caps the result at the RTO expiration, per the RFC.
pub fn tlp_pto_ns(srtt_ns: u64, flight_segments: u32, max_ack_delay_ns: u64) -> u64 {
    if srtt_ns == 0 {
        return 1_000_000_000;
    }
    let mut pto = srtt_ns.saturating_mul(2);
    if flight_segments == 1 {
        pto = pto.saturating_add(max_ack_delay_ns);
    }
    pto
}

/// Tail Loss Probe eligibility (RFC 8985 §7): when the probe timer
/// expires with data still in flight and the connection is not
/// already in loss recovery, send a probe segment (new data if
/// available, else a retransmit of the last segment) to elicit an
/// ACK/SACK that lets RACK or dupack detection fire, instead of
/// waiting for the RTO. The probe timeout itself is the caller's
/// timer policy; this predicate is only the §7.1 gate.
pub fn tlp_probe_eligible(
    in_flight_bytes: u32,
    in_recovery: bool,
    probe_timer_expired: bool,
) -> bool {
    probe_timer_expired && in_flight_bytes > 0 && !in_recovery
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    fn rack_advances_only_on_later_segment() -> narf_kernel_test::TestResult {
        let mut r = Rack::new();
        narf_kernel_test::kt_assert!(r.on_ack(100, 2000, 500));
        // Older segment ACKed later does not move the state back.
        narf_kernel_test::kt_assert!(!r.on_ack(50, 1000, 600));
        narf_kernel_test::kt_assert_eq!(r.xmit_time_ns, 100);
        narf_kernel_test::kt_assert_eq!(r.ack_time_ns, 500);
        // Same xmit time, higher end_seq advances; lower does not.
        narf_kernel_test::kt_assert!(r.on_ack(100, 3000, 700));
        narf_kernel_test::kt_assert!(!r.on_ack(100, 2500, 800));
        narf_kernel_test::kt_assert_eq!(r.end_seq, 3000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", rack_advances_only_on_later_segment);

    fn rack_declares_loss_after_reo_wnd() -> narf_kernel_test::TestResult {
        let mut r = Rack::new();
        // Segment sent at 200 ACKed at 1000; min_rtt 400 => reo_wnd 100.
        r.on_ack(200, 2000, 1000);
        // Earlier segment (sent 100): not lost inside the window,
        // lost once it elapses.
        narf_kernel_test::kt_assert!(!r.is_lost(100, 1050, 400));
        narf_kernel_test::kt_assert!(!r.is_lost(100, 1100, 400));
        narf_kernel_test::kt_assert!(r.is_lost(100, 1101, 400));
        // A segment sent after the ACKed one is never RACK-lost.
        narf_kernel_test::kt_assert!(!r.is_lost(300, 5000, 400));
        narf_kernel_test::kt_assert_eq!(r.loss_deadline_ns(400), Some(1100));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", rack_declares_loss_after_reo_wnd);

    fn rack_inactive_and_reset_never_lose() -> narf_kernel_test::TestResult {
        let mut r = Rack::new();
        narf_kernel_test::kt_assert!(!r.is_lost(0, u64::MAX, 400));
        narf_kernel_test::kt_assert_eq!(r.loss_deadline_ns(400), None);
        r.on_ack(200, 2000, 1000);
        r.reset();
        narf_kernel_test::kt_assert!(!r.is_lost(100, 5000, 400));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", rack_inactive_and_reset_never_lose);

    fn tlp_pto_follows_rfc8985() -> narf_kernel_test::TestResult {
        // 2*SRTT; +max_ack_delay for a single segment; 1s without SRTT.
        narf_kernel_test::kt_assert_eq!(tlp_pto_ns(50_000_000, 4, 40_000_000), 100_000_000);
        narf_kernel_test::kt_assert_eq!(tlp_pto_ns(50_000_000, 1, 40_000_000), 140_000_000);
        narf_kernel_test::kt_assert_eq!(tlp_pto_ns(0, 1, 40_000_000), 1_000_000_000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", tlp_pto_follows_rfc8985);

    fn tlp_gate() -> narf_kernel_test::TestResult {
        narf_kernel_test::kt_assert!(tlp_probe_eligible(1460, false, true));
        narf_kernel_test::kt_assert!(!tlp_probe_eligible(0, false, true));
        narf_kernel_test::kt_assert!(!tlp_probe_eligible(1460, true, true));
        narf_kernel_test::kt_assert!(!tlp_probe_eligible(1460, false, false));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/rack", tlp_gate);
}
