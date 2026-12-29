// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Congestion control — pluggable policy trait, with CUBIC (RFC 9438),
//! NewReno (RFC 5681) and BBR v1 (Linux `net/ipv4/tcp_bbr.c`;
//! draft-cardwell-iccrg-bbr-congestion-control) implementations
//! shipped in tree.
//!
//! ## Architecture
//!
//! The per-TCB state (cwnd, ssthresh, recovery flag, CUBIC curve
//! parameters) lives in [`CcState`] — purely data, algorithm-agnostic.
//! The decision logic (how to grow cwnd on an ACK, how to shrink it on
//! loss) lives behind the [`CongestionControl`] trait. The TCB stores
//! a `Box<dyn CongestionControl>` and routes ACK / loss / RTO callbacks
//! through it. Install a different algorithm per-socket via
//! [`install`] — cap-gated on `Cap<Cc, Grant>`.
//!
//! ## Slow start (RFC 5681 §3.1)
//!
//! `cwnd < ssthresh`: on each ACK that newly acks bytes,
//! `cwnd += min(N, SMSS)` where N is the number of bytes ack'd.
//! Doubles cwnd per RTT until ssthresh is hit. This branch is shared
//! by every concrete algorithm; only the congestion-avoidance step
//! differs.
//!
//! ## Congestion avoidance — NewReno (RFC 5681 §3.1)
//!
//! `cwnd >= ssthresh`: per-RTT growth of one SMSS. We accumulate
//! ack'd bytes in `bytes_acked_in_window` and bump cwnd by SMSS
//! when that counter reaches the current cwnd (the "additive
//! increase" half of AIMD).
//!
//! ## CUBIC (RFC 9438 §4)
//!
//! ```text
//!   W_cubic(t) = C * (t - K)^3 + W_max
//!   K          = cbrt(W_max * (1 - beta_cubic) / C)
//!   C          = 0.4
//!   beta_cubic = 0.7   (RFC 9438 §4.5 default)
//! ```
//!
//! In congestion avoidance we compute `W_cubic(t)` where `t` is
//! seconds since the last loss event (`epoch_start_cycles`), and
//! grow `cwnd` toward that target. Standard TCP friendliness
//! gives a parallel `W_est = W_max * beta + 3 * (1-beta)/(1+beta) * (t/RTT)`
//! and uses `max(W_cubic, W_est)` as the target.
//!
//! To avoid floating point in `no_std` we operate in fixed-point.
//! Time is in milliseconds. The cube term is approximated by a
//! Newton's-method cube root on the K computation and integer
//! multiply on the `(t - K)^3` evaluation. Result accuracy is
//! well within the per-RTT noise tolerance.
//!
//! ## Loss handling
//!
//! `tcp::recovery` moves the window; the algorithm says where to
//! ([`CongestionControl::recalc_ssthresh`]): half of it for NewReno, 717/1024
//! of it for CUBIC (`cubictcp_recalc_ssthresh`). An RTO also resets the cubic
//! epoch.
//!
//! ## BBR v1 (Linux `net/ipv4/tcp_bbr.c`)
//!
//! Model-based: `pacing_rate = pacing_gain * bottleneck_bw` and
//! `cwnd = max(cwnd_gain * bottleneck_bw * min_rtt, 4 * MSS)`, where
//! bottleneck bandwidth is the windowed maximum delivery rate over
//! 10 rounds (`bbr_bw_rtts = CYCLE_LEN + 2`) and `min_rtt` the
//! windowed minimum RTT over 10 s (`bbr_min_rtt_win_sec`). Modes and
//! gains are Linux's, not invented: STARTUP pacing/cwnd gain
//! `bbr_high_gain = 2.89` (`BBR_UNIT * 2885 / 1000 + 1`, BBR_UNIT
//! 256), DRAIN pacing gain `bbr_drain_gain = 1/2.89`, PROBE_BW pacing
//! cycle `[1.25, 0.75, 1, 1, 1, 1, 1, 1]` with cwnd gain 2
//! (`bbr_cwnd_gain`), PROBE_RTT cwnd `4 * MSS`
//! (`bbr_cwnd_min_target`) for at least 200 ms
//! (`bbr_probe_rtt_mode_ms`) when the min-RTT window expires, and
//! full-bandwidth detection at the 1.25x threshold
//! (`bbr_full_bw_thresh`) for 3 rounds. The pacing rate carries
//! Linux's 1% margin (`bbr_pacing_margin_percent`) and is what the
//! EDT stamps on the `fq` qdisc are spaced by (see
//! [`CongestionControl::pacing_rate`]); `SO_MAX_PACING_RATE` still
//! caps it in the caller. Loss does not cut cwnd (BBR v1 is not
//! loss-based); RTO collapses cwnd to 1 MSS as for the other
//! algorithms.
//!
//! Honest deltas from Linux, each a remainder rather than a silent
//! claim: the delivery-rate sample is the ACK rate
//! (`acked / ack_interval`) because the scoreboard carries no
//! per-segment delivered stamps for Linux's `rate_sample`
//! (`delivered / max(send_elapsed, ack_elapsed)`); a round ends when
//! a cwnd of data has been ACKed rather than on
//! `next_rtt_delivered`; the PROBE_BW cycle starts deterministically
//! at phase 0 instead of a random phase; and there is no BBRv2/v3
//! loss/ECN response, no `tcp_bbr` sysctl surface, and no
//! aggregation-epoch / ACK-aggregation compensation.
//!
//! Linux ref: `net/ipv4/tcp_cong.c`,
//! `net/ipv4/tcp_cubic.c::bictcp_cong_avoid`, `net/ipv4/tcp_bbr.c`,
//! `net/ipv4/tcp_input.c::tcp_enter_loss`.

#![allow(dead_code)]

use alloc::boxed::Box;
use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant};

/// Default segment size — keep in sync with the MTU/option path
/// that negotiates this on the SYN. We don't need it precise here;
/// CUBIC math operates in bytes and rescales naturally.
pub const DEFAULT_MSS: u32 = 1460;

/// `TCP_MAX_SND_CWND`: the largest congestion window, in segments.
pub const MAX_SND_CWND: u32 = 1 << 20;

// ── Cap marker ──────────────────────────────────────────────────────

/// Authority to install a per-socket congestion-control algorithm.
/// Cap-gated install mirrors `power::Governor` (DVFS) and lives at
/// `CapKind::CongestionControl` (0x0207).
#[derive(Copy, Clone, Debug)]
pub struct Cc;
impl CapType for Cc {
    const KIND: CapKind = CapKind::CongestionControl;
}

/// Error returned by [`install`] when the install cap has been
/// revoked. Mirrors `PowerError::AuthorityRevoked`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CcError {
    AuthorityRevoked,
}

impl From<CapError> for CcError {
    fn from(_: CapError) -> Self {
        CcError::AuthorityRevoked
    }
}

// ── State ──────────────────────────────────────────────────────────

/// Congestion-control state machine. Holds the AIMD knobs (cwnd,
/// ssthresh, recovery flag) and, when in CUBIC mode, the cubic
/// curve parameters (W_max, K, epoch start). One per TCB.
///
/// This struct is pure data — the algorithm-specific logic lives
/// behind the [`CongestionControl`] trait. Both Reno and CUBIC share
/// the slow-start / fast-recovery / RTO accounting fields here.
#[derive(Copy, Clone, Debug)]
pub struct CcState {
    /// Sender-side congestion window in bytes.
    pub cwnd: u32,
    /// `snd_cwnd_clamp`: the most that it may be, in segments.
    pub cwnd_clamp: u32,
    /// Slow-start threshold in bytes.
    pub ssthresh: u32,
    /// Accumulated bytes ack'd since the last cwnd bump (for the
    /// per-RTT additive increase in congestion avoidance).
    pub bytes_acked_in_window: u32,
    /// MSS in bytes — set on SYN-option negotiation.
    pub mss: u32,
    /// Dup-ACK counter: 3 ⇒ fast retransmit.
    pub dup_ack_count: u8,
    /// True while in RFC 5681 fast-recovery.
    pub in_recovery: bool,
    /// snd_nxt at the moment fast retransmit fired. Used to detect
    /// "recovery complete" — when snd_una crosses this, we exit.
    pub recover_point: u32,

    // ── CUBIC parameters (RFC 9438 §4) ──
    /// W_max at the most recent loss event (bytes).
    pub w_max: u32,
    /// Cube-root inflection time K (milliseconds) — set by
    /// `note_loss_epoch`.
    pub k_ms: u32,
    /// `narf_time::now_cycles()` at the start of the current
    /// CUBIC epoch (set on each loss event).
    pub epoch_start_cycles: u64,
    /// TSC cycles per millisecond (`narf_time::ns_to_cycles(1_000_000)`)
    /// at epoch start, so we can
    /// translate `now - epoch_start` into milliseconds without
    /// re-reading the calibration each tick.
    pub cycles_per_ms: u64,

    /// BBR v1 model state (Linux `struct bbr`); only the BBR policy
    /// reads or writes it, as the CUBIC fields above are CUBIC's.
    pub bbr: BbrState,
}

/// BBR modes (Linux `enum bbr_mode`).
pub mod bbr_mode {
    pub const STARTUP: u8 = 0;
    pub const DRAIN: u8 = 1;
    pub const PROBE_BW: u8 = 2;
    pub const PROBE_RTT: u8 = 3;
}

/// BBR v1 per-connection model (Linux `struct bbr`). Rates are
/// bytes/s, times monotonic ns. Pure data, like the rest of
/// [`CcState`]; the policy is [`Bbr`].
#[derive(Copy, Clone, Debug)]
pub struct BbrState {
    /// Current mode (`bbr_mode::*`).
    pub mode: u8,
    /// PROBE_BW gain-cycle phase, 0..8 (`cycle_idx`).
    pub cycle_idx: u8,
    /// Bottleneck bandwidth estimate, bytes/s: windowed max of the
    /// per-round delivery-rate maxima over the last 10 rounds.
    pub bw_bps: u64,
    /// Per-round delivery-rate maxima ring (`bw` minmax filter).
    pub bw_window: [u64; 10],
    pub bw_window_pos: u8,
    /// This round's maximum delivery-rate sample.
    pub round_bw_bps: u64,
    /// Bytes ACKed in the current round, and the cwnd that bounds it.
    pub round_acked: u32,
    pub round_cwnd: u32,
    /// Windowed-minimum RTT, ns, and when it was last refreshed.
    pub min_rtt_ns: u64,
    pub min_rtt_stamp_ns: u64,
    /// Full-bandwidth detection (`full_bw`, `full_bw_cnt`,
    /// `full_bw_reached`).
    pub full_bw_bps: u64,
    pub full_bw_cnt: u8,
    pub full_bw_reached: bool,
    /// cwnd saved on PROBE_RTT entry (`prior_cwnd`).
    pub prior_cwnd: u32,
    /// PROBE_RTT exit time (`probe_rtt_done_stamp`): set only once
    /// inflight reaches the 4-MSS floor, to that moment + 200 ms.
    /// 0 = floor not reached yet, so the 200 ms has not started.
    pub probe_rtt_done_ns: u64,
    /// Monotonic ns of the last ACK that acked data, for the
    /// ACK-rate delivery sample. 0 = none yet.
    pub last_ack_ns: u64,
}

impl Default for BbrState {
    fn default() -> Self {
        Self {
            mode: bbr_mode::STARTUP,
            cycle_idx: 0,
            bw_bps: 0,
            bw_window: [0; 10],
            bw_window_pos: 0,
            round_bw_bps: 0,
            round_acked: 0,
            round_cwnd: 0,
            min_rtt_ns: 0,
            min_rtt_stamp_ns: 0,
            full_bw_bps: 0,
            full_bw_cnt: 0,
            full_bw_reached: false,
            prior_cwnd: 0,
            probe_rtt_done_ns: 0,
            last_ack_ns: 0,
        }
    }
}

impl Default for CcState {
    fn default() -> Self {
        Self::new(DEFAULT_MSS)
    }
}

impl CcState {
    /// Initial state: cwnd = 10*MSS (RFC 6928 IW10), ssthresh
    /// unbounded, no recovery.
    pub fn new(mss: u32) -> Self {
        let mss = mss.max(1);
        Self {
            cwnd: mss.saturating_mul(10),
            cwnd_clamp: MAX_SND_CWND,
            ssthresh: u32::MAX,
            bytes_acked_in_window: 0,
            mss,
            dup_ack_count: 0,
            in_recovery: false,
            recover_point: 0,
            w_max: 0,
            k_ms: 0,
            epoch_start_cycles: 0,
            cycles_per_ms: 1_000_000,
            bbr: BbrState::default(),
        }
    }

    /// Keep the window at `snd_cwnd_clamp` at most.
    pub fn clamp(&mut self) {
        self.cwnd = self.cwnd.min(self.cwnd_clamp.saturating_mul(self.mss));
    }

    /// Fresh BBR model, on (re)selecting BBR mid-connection: Linux
    /// runs `bbr_init` on `tcp_set_congestion_control`, so stale
    /// estimates from an earlier BBR stint must not leak back in.
    pub fn reset_bbr(&mut self) {
        self.bbr = BbrState::default();
    }

    /// Update MSS — called when the SYN handshake settles on the
    /// negotiated value. Doesn't disturb cwnd/ssthresh.
    pub fn set_mss(&mut self, mss: u32) {
        self.mss = mss.max(1);
    }

    /// The path takes segments of `mss` bytes only. Linux counts the windows
    /// in segments and leaves them alone: "we do not increase amount of _data_
    /// in network, but units changed and effective cwnd/ssthresh really reduced
    /// now" (`tcp_simple_retransmit`). In bytes that is the same share of each.
    pub fn shrink_mss(&mut self, mss: u32) {
        let old = self.mss;
        self.set_mss(mss);
        let new = self.mss;
        for bytes in [
            &mut self.cwnd,
            &mut self.ssthresh,
            &mut self.w_max,
            &mut self.bytes_acked_in_window,
            &mut self.bbr.prior_cwnd,
            &mut self.bbr.round_cwnd,
        ] {
            *bytes = rescale_window(*bytes, old, new);
        }
        self.cwnd = self.cwnd.max(new);
    }

    /// `icsk_ca_ops->set_state(TCP_CA_Loss)` without a reduction of the window:
    /// CUBIC's curve starts from the window as it is (`bictcp_reset`), and BBR
    /// looks for the full bandwidth again (`bbr_set_state`).
    pub fn loss_state_entered(&mut self, now_cycles: u64, cycles_per_ms: u64) {
        self.start_epoch(self.cwnd, 0, now_cycles, cycles_per_ms);
        self.bbr.full_bw_bps = 0;
    }

    /// Record a duplicate-ACK. Returns true on the *third* dup-ACK,
    /// which the caller treats as the fast-retransmit trigger.
    pub fn on_dup_ack(&mut self) -> bool {
        if self.in_recovery {
            // RFC 5681 §3.2: ignore further dups while in recovery
            // (they're spurious due to retransmits).
            return false;
        }
        self.dup_ack_count = self.dup_ack_count.saturating_add(1);
        self.dup_ack_count == 3
    }

    /// Reset the dup-ACK counter on a genuine cumulative ACK.
    pub fn clear_dup_acks(&mut self) {
        self.dup_ack_count = 0;
    }

    /// Caller-driven hook: after updating snd_una, this checks
    /// whether `in_recovery` should clear (snd_una passed the
    /// recover-point high-water mark).
    pub fn clear_recovery_if_passed(&mut self, snd_una: u32) {
        if !self.in_recovery {
            return;
        }
        if seq_geq(snd_una, self.recover_point) {
            self.in_recovery = false;
            // cwnd ← ssthresh ("deflate" exit).
            self.cwnd = core::cmp::max(self.ssthresh, self.mss);
            self.bytes_acked_in_window = 0;
            self.dup_ack_count = 0;
        }
    }

    /// Effective send-window cap — caller min's this with the
    /// receiver advertised window.
    #[inline]
    pub fn effective_cwnd(&self) -> u32 {
        self.cwnd
    }

    /// Stamp the CUBIC epoch and derive `K_ms` from the current cwnd.
    /// Called from `on_loss` / `on_rto` so the cubic curve gets a
    /// fresh reference point after every loss event. Algorithms that
    /// don't use the CUBIC curve still keep this bookkeeping correct —
    /// `w_max` doubles as "cwnd at last loss" for any later swap to
    /// CUBIC.
    pub fn note_loss_epoch(&mut self, now_cycles: u64, cycles_per_ms: u64) {
        // K = cbrt(W_max * (1 - beta_cubic) / C); beta_cubic = 0.7.
        // K_ms ≈ cbrt(W_max * 0.3 / 0.4) * 1000.
        // Approx in fixed-point: factor = W_max * 3 / 4 (≈ 0.75).
        let factor = (self.cwnd as u64).saturating_mul(3) / 4;
        self.start_epoch(self.cwnd, factor, now_cycles, cycles_per_ms);
    }

    /// A CUBIC epoch begins that reaches `w_max` after the cube root of
    /// `factor`, which is the distance there over C.
    fn start_epoch(&mut self, w_max: u32, factor: u64, now_cycles: u64, cycles_per_ms: u64) {
        self.w_max = w_max;
        // Cube root via Newton's method.
        let mut x = 1u64.max(factor / 1000);
        for _ in 0..6 {
            if x == 0 {
                x = 1;
            }
            x = (2 * x + factor / (x * x)) / 3;
        }
        self.k_ms = (x.saturating_mul(1000)).min(u32::MAX as u64) as u32;
        self.epoch_start_cycles = now_cycles;
        self.cycles_per_ms = cycles_per_ms.max(1);
    }

    /// Translate a cycles delta into milliseconds. `cycles_per_ms` is
    /// cached at epoch start from the calibrated mult/shift scale. It used
    /// to be the truncated integer GHz (`cycles_per_ms()`), which read a
    /// 4.69 GHz TSC as 4 cycles/ns and ran the CUBIC clock ~17 % fast.
    pub fn cycles_to_ms(&self, delta_cycles: u64) -> u64 {
        delta_cycles / self.cycles_per_ms.max(1)
    }
}

// ── LossEvent ──────────────────────────────────────────────────────

/// What kind of loss the caller is signalling. The cc trait dispatches
/// off this to choose the right backoff. RTO is split into its own
/// trait method (`on_rto`) because the caller's measurement of in-flight
/// bytes is most natural at the call site.
#[derive(Copy, Clone, Debug)]
pub enum LossEvent {
    /// Three duplicate ACKs — RFC 5681 fast retransmit.
    FastRetransmit {
        /// snd_nxt at the time the third dup-ACK arrived; becomes the
        /// "recover point" for fast-recovery exit.
        snd_nxt: u32,
        /// Cycles at the moment of loss (for the CUBIC epoch).
        now_cycles: u64,
        /// TSC cycles per millisecond at the moment of loss.
        cycles_per_ms: u64,
    },
}

// ── CongestionControl trait ────────────────────────────────────────

/// What one cumulative ACK tells the policy beyond the byte count
/// (Linux `struct rate_sample` + `tcp_ack`'s RTT sample): the RTT
/// sample this ACK produced, if any, bytes still in flight after it,
/// and the monotonic clock. BBR's model needs all three; the AIMD
/// algorithms ignore them.
#[derive(Copy, Clone, Debug, Default)]
pub struct AckSample {
    pub acked_bytes: u32,
    pub rtt_ns: Option<u64>,
    pub inflight: u32,
    pub now_ns: u64,
    pub now_cycles: u64,
}

/// Per-socket congestion-control policy. Each TCB carries a boxed
/// implementor; the ACK / loss / RTO entry points on the TCB route
/// through these methods.
///
/// `Send + Sync + 'static` matches the other pluggable-policy traits
/// (`power::GovernorPolicy`, `sched::Policy`, …) and lets the box live
/// inside a `Tcb` that's stored behind an `IrqSafeSpinLock`.
pub trait CongestionControl: Send + Sync + 'static {
    /// Stable identifier surfaced through `TCP_CONGESTION` getsockopt.
    fn name(&self) -> &'static str;

    /// A cumulative ACK newly acked `acked_bytes` bytes. The implementor
    /// updates `state.cwnd` (slow-start vs congestion-avoidance branch
    /// is the implementor's responsibility). `now_cycles` carries the
    /// CUBIC epoch clock — Reno ignores it.
    fn on_ack(&self, state: &mut CcState, acked_bytes: u32, now_cycles: u64);

    /// A cumulative ACK with its full sample. The default forwards
    /// the byte count to [`Self::on_ack`]; BBR overrides it.
    fn on_ack_sample(&self, state: &mut CcState, sample: AckSample) {
        self.on_ack(state, sample.acked_bytes, sample.now_cycles);
    }

    /// The policy's own pacing rate in bytes/s (`sk_pacing_rate`),
    /// when it has one: BBR's `pacing_gain * bottleneck_bw`. `None`
    /// keeps the generic `tcp_update_pacing_rate` (a percentage of
    /// cwnd/srtt). The caller still caps by `SO_MAX_PACING_RATE`.
    fn pacing_rate(&self, _state: &CcState) -> Option<u64> {
        None
    }

    /// `get_info`: `struct tcp_bbr_info` of BBR for `INET_DIAG_BBRINFO`, the bandwidth in
    /// bytes a second (its low half first), the shortest round trip in microseconds, and
    /// the gains for pacing and for the window.
    fn info(&self, _state: &CcState) -> Option<[u32; 5]> {
        None
    }

    /// A loss event was observed (currently only fast-retransmit). The
    /// implementor halves cwnd / sets ssthresh / enters recovery per its
    /// own AIMD scheme.
    fn on_loss(&self, state: &mut CcState, ev: LossEvent);

    /// RTO fired. Standard behaviour is `ssthresh ← max(in_flight/2, 2*MSS)`,
    /// `cwnd ← MSS`, exit recovery.
    fn on_rto(&self, state: &mut CcState, in_flight: u32, now_cycles: u64, cycles_per_ms: u64);

    /// `icsk_ca_ops->ssthresh`: set the slow-start threshold a window
    /// reduction ends at, from the window as it is now. The caller moves the
    /// window there (`tcp_init_cwnd_reduction`, `tcp_enter_loss`).
    fn recalc_ssthresh(&self, state: &mut CcState, now_cycles: u64, cycles_per_ms: u64) {
        state.note_loss_epoch(now_cycles, cycles_per_ms);
        state.ssthresh = core::cmp::max(state.cwnd / 2, 2 * state.mss);
    }

    /// Whether the algorithm sets the window itself in every state
    /// (`icsk_ca_ops->cong_control`, BBR), so that a congestion event does
    /// not reduce it.
    fn has_cong_control(&self) -> bool {
        false
    }

    /// Snapshot the current congestion window.
    fn cwnd(&self, state: &CcState) -> u32 {
        state.cwnd
    }

    /// Reset the state to a fresh connection (called on close).
    fn reset(&self, state: &mut CcState) {
        *state = CcState::new(state.mss);
    }
}

// ── Reno ───────────────────────────────────────────────────────────

/// NewReno (RFC 5681). Textbook AIMD: +1 MSS per RTT in
/// congestion-avoidance, halve cwnd on loss.
#[derive(Copy, Clone, Debug, Default)]
pub struct Reno;

impl Reno {
    fn ca_step(state: &mut CcState, bytes_acked: u32) {
        state.bytes_acked_in_window = state.bytes_acked_in_window.saturating_add(bytes_acked);
        while state.bytes_acked_in_window >= state.cwnd {
            state.bytes_acked_in_window = state.bytes_acked_in_window.saturating_sub(state.cwnd);
            state.cwnd = state.cwnd.saturating_add(state.mss);
        }
    }
}

impl CongestionControl for Reno {
    fn name(&self) -> &'static str {
        "reno"
    }

    fn on_ack(&self, state: &mut CcState, acked_bytes: u32, _now_cycles: u64) {
        if acked_bytes == 0 {
            return;
        }
        if state.in_recovery {
            return;
        }
        if state.cwnd < state.ssthresh {
            let inc = core::cmp::min(acked_bytes, state.mss);
            state.cwnd = state.cwnd.saturating_add(inc);
        } else {
            Self::ca_step(state, acked_bytes);
        }
    }

    fn on_loss(&self, state: &mut CcState, ev: LossEvent) {
        match ev {
            LossEvent::FastRetransmit {
                snd_nxt,
                now_cycles,
                cycles_per_ms,
            } => {
                state.note_loss_epoch(now_cycles, cycles_per_ms);
                state.ssthresh = core::cmp::max(state.cwnd / 2, 2 * state.mss);
                state.cwnd = state.ssthresh.saturating_add(3 * state.mss);
                state.in_recovery = true;
                state.recover_point = snd_nxt;
            }
        }
    }

    fn on_rto(&self, state: &mut CcState, in_flight: u32, now_cycles: u64, cycles_per_ms: u64) {
        state.note_loss_epoch(now_cycles, cycles_per_ms);
        state.ssthresh = core::cmp::max(in_flight / 2, 2 * state.mss);
        state.cwnd = state.mss;
        state.in_recovery = false;
        state.dup_ack_count = 0;
    }
}

// ── Cubic ──────────────────────────────────────────────────────────

/// CUBIC (RFC 9438). Default for NARF TCB instances; mirrors the
/// Linux default.
#[derive(Copy, Clone, Debug, Default)]
pub struct Cubic;

impl Cubic {
    /// CUBIC CA step — evaluates `W_cubic(t)` and the W_est ("TCP
    /// friendliness") parallel, picks the larger.
    fn ca_step(state: &mut CcState, bytes_acked: u32, now_cycles: u64) {
        // Elapsed milliseconds since epoch start.
        let t_ms = state.cycles_to_ms(now_cycles.wrapping_sub(state.epoch_start_cycles));
        // W_cubic(t) = C * (t - K)^3 + W_max, with C ≈ 0.4 MSS/sec^3.
        const C_NUM: i64 = 4; // 0.4 numerator
        const C_DEN: i64 = 10; // 0.4 denominator
        let dt_ms = (t_ms as i64) - (state.k_ms as i64);
        let dt3 = dt_ms.saturating_mul(dt_ms).saturating_mul(dt_ms);
        // Time is in ms, but the CUBIC reference uses seconds. Divide
        // the cube by 1e9 (ms^3 → s^3). Saturating to keep finite, the
        // product too: it no longer fits 22 minutes after the last loss.
        let increment_bytes = dt3.saturating_mul(C_NUM) / C_DEN / 1_000_000_000;
        let target = (state.w_max as i64).saturating_add(increment_bytes);
        let target = target.clamp(state.mss as i64, u32::MAX as i64) as u32;

        // W_est ≈ AIMD step (one MSS per cwnd bytes acked). RFC 9438
        // §4.2 "TCP friendliness": use max(W_cubic, W_est).
        state.bytes_acked_in_window = state.bytes_acked_in_window.saturating_add(bytes_acked);
        let reno_target = if state.bytes_acked_in_window >= state.cwnd {
            state.bytes_acked_in_window = state.bytes_acked_in_window.saturating_sub(state.cwnd);
            state.cwnd.saturating_add(state.mss)
        } else {
            state.cwnd
        };

        // `bictcp_update`: "The maximum rate of cwnd increase CUBIC allows is
        // 1 packet per 2 packets ACKed, meaning cwnd grows at 1.5x per RTT."
        let most = state.cwnd.saturating_add(bytes_acked / 2);
        state.cwnd = core::cmp::max(target, reno_target).min(most);
    }
}

/// `beta` of `tcp_cubic.c`, in 1024ths (`BICTCP_BETA_SCALE`).
const CUBIC_BETA: u64 = 717;
const CUBIC_BETA_SCALE: u64 = 1024;

impl CongestionControl for Cubic {
    fn name(&self) -> &'static str {
        "cubic"
    }

    /// `cubictcp_recalc_ssthresh`. "Wmax and fast convergence": a window that
    /// did not get back to the last maximum aims lower than itself, and so
    /// leaves room to a newer flow.
    fn recalc_ssthresh(&self, state: &mut CcState, now_cycles: u64, cycles_per_ms: u64) {
        let cwnd = u64::from(state.cwnd);
        let reduced = cwnd * CUBIC_BETA / CUBIC_BETA_SCALE;
        if state.cwnd < state.w_max {
            let w_max = cwnd * (CUBIC_BETA_SCALE + CUBIC_BETA) / (2 * CUBIC_BETA_SCALE);
            // C is 0.4.
            let factor = w_max.saturating_sub(reduced) * 10 / 4;
            state.start_epoch(w_max as u32, factor, now_cycles, cycles_per_ms);
        } else {
            state.note_loss_epoch(now_cycles, cycles_per_ms);
        }
        state.ssthresh = core::cmp::max(reduced as u32, 2 * state.mss);
    }

    fn on_ack(&self, state: &mut CcState, acked_bytes: u32, now_cycles: u64) {
        if acked_bytes == 0 {
            return;
        }
        if state.in_recovery {
            return;
        }
        if state.cwnd < state.ssthresh {
            let inc = core::cmp::min(acked_bytes, state.mss);
            state.cwnd = state.cwnd.saturating_add(inc);
        } else {
            Self::ca_step(state, acked_bytes, now_cycles);
        }
    }

    fn on_loss(&self, state: &mut CcState, ev: LossEvent) {
        match ev {
            LossEvent::FastRetransmit {
                snd_nxt,
                now_cycles,
                cycles_per_ms,
            } => {
                self.recalc_ssthresh(state, now_cycles, cycles_per_ms);
                state.cwnd = state.ssthresh.saturating_add(3 * state.mss);
                state.in_recovery = true;
                state.recover_point = snd_nxt;
            }
        }
    }

    fn on_rto(&self, state: &mut CcState, in_flight: u32, now_cycles: u64, cycles_per_ms: u64) {
        state.note_loss_epoch(now_cycles, cycles_per_ms);
        state.ssthresh = core::cmp::max(in_flight / 2, 2 * state.mss);
        state.cwnd = state.mss;
        state.in_recovery = false;
        state.dup_ack_count = 0;
    }
}

// ── BBR ────────────────────────────────────────────────────────────

/// BBR gain unit (Linux `BBR_SCALE`/`BBR_UNIT`): gains are /256.
pub const BBR_UNIT: u64 = 256;
/// `bbr_high_gain` = 2.89: STARTUP pacing and cwnd gain.
pub const BBR_HIGH_GAIN: u64 = BBR_UNIT * 2885 / 1000 + 1;
/// `bbr_drain_gain` = 1/2.89: DRAIN pacing gain.
pub const BBR_DRAIN_GAIN: u64 = BBR_UNIT * 1000 / 2885;
/// `bbr_cwnd_gain` = 2: PROBE_BW/PROBE_RTT cwnd gain.
pub const BBR_CWND_GAIN: u64 = BBR_UNIT * 2;
/// `bbr_pacing_gain[]`: the PROBE_BW cycle, 1.25 / 0.75 / 1x6.
pub const BBR_PACING_GAIN: [u64; 8] = [
    BBR_UNIT * 5 / 4,
    BBR_UNIT * 3 / 4,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
];
/// `bbr_full_bw_thresh` = 1.25.
pub const BBR_FULL_BW_THRESH: u64 = BBR_UNIT * 5 / 4;
/// `bbr_min_rtt_win_sec`.
pub const BBR_MIN_RTT_WIN_NS: u64 = 10_000_000_000;
/// `bbr_probe_rtt_mode_ms`.
pub const BBR_PROBE_RTT_MODE_NS: u64 = 200_000_000;
/// `bbr_cwnd_min_target`: minimum pipe cwnd, in MSS.
pub const BBR_CWND_MIN_TARGET_MSS: u32 = 4;

/// BBR v1 (Linux `net/ipv4/tcp_bbr.c`). See the module docs for the
/// model, the gains' provenance, and the honest deltas.
#[derive(Copy, Clone, Debug, Default)]
pub struct Bbr;

impl Bbr {
    fn pacing_gain(state: &CcState) -> u64 {
        match state.bbr.mode {
            bbr_mode::STARTUP => BBR_HIGH_GAIN,
            bbr_mode::DRAIN => BBR_DRAIN_GAIN,
            bbr_mode::PROBE_BW => BBR_PACING_GAIN[(state.bbr.cycle_idx % 8) as usize],
            _ => BBR_UNIT,
        }
    }

    fn cwnd_gain(state: &CcState) -> u64 {
        match state.bbr.mode {
            bbr_mode::STARTUP | bbr_mode::DRAIN => BBR_HIGH_GAIN,
            _ => BBR_CWND_GAIN,
        }
    }

    /// `bbr_bdp`: bottleneck bandwidth * min_rtt, bytes.
    fn bdp(state: &CcState) -> u64 {
        state.bbr.bw_bps.saturating_mul(state.bbr.min_rtt_ns) / 1_000_000_000
    }

    /// `bbr_target_cwnd`: `max(cwnd_gain * BDP, 4 * MSS)`.
    fn target_cwnd(state: &CcState) -> u32 {
        let target = Self::bdp(state).saturating_mul(Self::cwnd_gain(state)) / BBR_UNIT;
        target
            .max(u64::from(BBR_CWND_MIN_TARGET_MSS * state.mss))
            .min(u64::from(u32::MAX)) as u32
    }

    /// `bbr_check_full_bw`: a round whose delivery rate grew less
    /// than 1.25x over the best so far counts toward full pipe;
    /// three such rounds end STARTUP (`bbr_check_drain` then runs
    /// DRAIN until inflight falls to the BDP).
    fn check_full_bw(state: &mut CcState) {
        let b = &mut state.bbr;
        if b.full_bw_reached {
            return;
        }
        if b.round_bw_bps.saturating_mul(BBR_UNIT)
            >= b.full_bw_bps.saturating_mul(BBR_FULL_BW_THRESH)
            && b.round_bw_bps > b.full_bw_bps
        {
            b.full_bw_bps = b.round_bw_bps;
            b.full_bw_cnt = 0;
            return;
        }
        b.full_bw_cnt = b.full_bw_cnt.saturating_add(1);
        if b.full_bw_cnt >= 3 {
            b.full_bw_reached = true;
            if b.mode == bbr_mode::STARTUP {
                b.mode = bbr_mode::DRAIN;
            }
        }
    }

    /// End of a round: fold the round's rate maximum into the
    /// 10-round window, run full-bw detection, advance the
    /// PROBE_BW gain cycle (`bbr_advance_cycle_phase`, here once
    /// per round; Linux also requires the phase's inflight target
    /// to have been reached).
    fn end_round(state: &mut CcState) {
        let pos = state.bbr.bw_window_pos as usize % state.bbr.bw_window.len();
        state.bbr.bw_window[pos] = state.bbr.round_bw_bps;
        state.bbr.bw_window_pos = ((pos + 1) % state.bbr.bw_window.len()) as u8;
        state.bbr.bw_bps = state
            .bbr
            .bw_window
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
            .max(state.bbr.round_bw_bps);
        Self::check_full_bw(state);
        if state.bbr.mode == bbr_mode::PROBE_BW {
            state.bbr.cycle_idx = (state.bbr.cycle_idx + 1) % 8;
        }
        state.bbr.round_bw_bps = 0;
        state.bbr.round_acked = 0;
        state.bbr.round_cwnd = state.cwnd.max(state.mss);
    }

    /// `bbr_update_min_rtt` + `bbr_check_probe_rtt_done`: a sample
    /// below the windowed minimum refreshes it, and so does any
    /// sample once the 10 s window expired — but expiry still
    /// enters PROBE_RTT. The 200 ms (`bbr_probe_rtt_mode_ms`) is
    /// the minimum time *at* the 4-MSS floor: `probe_rtt_done_stamp`
    /// is set only once inflight reaches the floor, not on entry,
    /// so a slow drain does not shorten the probe. Exit restores
    /// `prior_cwnd` and resets to PROBE_BW if full bandwidth was
    /// reached, else STARTUP (`bbr_reset_mode`). Linux also
    /// requires a packet-timed round at the floor
    /// (`probe_rtt_round_done`); here the exit is evaluated on an
    /// ACK after the done stamp, which is that round's ACK.
    fn update_min_rtt(state: &mut CcState, sample: AckSample) {
        let Some(rtt_ns) = sample.rtt_ns.filter(|&r| r > 0) else {
            return;
        };
        let expired = state.bbr.min_rtt_ns != 0
            && sample.now_ns.saturating_sub(state.bbr.min_rtt_stamp_ns) > BBR_MIN_RTT_WIN_NS;
        if state.bbr.min_rtt_ns == 0 || rtt_ns < state.bbr.min_rtt_ns || expired {
            state.bbr.min_rtt_ns = rtt_ns;
            state.bbr.min_rtt_stamp_ns = sample.now_ns;
        }
        if expired && state.bbr.mode != bbr_mode::PROBE_RTT {
            state.bbr.mode = bbr_mode::PROBE_RTT;
            state.bbr.prior_cwnd = state.cwnd;
            state.bbr.probe_rtt_done_ns = 0;
            state.cwnd = BBR_CWND_MIN_TARGET_MSS * state.mss;
        }
        if state.bbr.mode == bbr_mode::PROBE_RTT {
            if state.bbr.probe_rtt_done_ns == 0 {
                if sample.inflight <= BBR_CWND_MIN_TARGET_MSS * state.mss {
                    state.bbr.probe_rtt_done_ns =
                        sample.now_ns.saturating_add(BBR_PROBE_RTT_MODE_NS);
                }
            } else if sample.now_ns >= state.bbr.probe_rtt_done_ns {
                state.bbr.mode = if state.bbr.full_bw_reached {
                    bbr_mode::PROBE_BW
                } else {
                    bbr_mode::STARTUP
                };
                state.bbr.probe_rtt_done_ns = 0;
                state.bbr.min_rtt_stamp_ns = sample.now_ns;
                state.cwnd = state
                    .cwnd
                    .max(state.bbr.prior_cwnd)
                    .max(BBR_CWND_MIN_TARGET_MSS * state.mss);
            }
        }
    }

    /// `bbr_set_cwnd`: grow by the ACKed bytes toward the target
    /// (unbounded growth only until full pipe, as in Linux), never
    /// below the 4-MSS floor; PROBE_RTT holds the floor.
    fn set_cwnd(state: &mut CcState, acked_bytes: u32) {
        if state.bbr.mode == bbr_mode::PROBE_RTT {
            state.cwnd = BBR_CWND_MIN_TARGET_MSS * state.mss;
            return;
        }
        let target = Self::target_cwnd(state);
        if state.bbr.full_bw_reached || target > state.cwnd {
            state.cwnd = state
                .cwnd
                .saturating_add(acked_bytes)
                .min(target.max(state.cwnd));
            if state.bbr.full_bw_reached {
                state.cwnd = state.cwnd.min(target);
            }
        }
        state.cwnd = state.cwnd.max(BBR_CWND_MIN_TARGET_MSS * state.mss);
    }
}

impl CongestionControl for Bbr {
    fn name(&self) -> &'static str {
        "bbr"
    }

    fn on_ack(&self, state: &mut CcState, acked_bytes: u32, now_cycles: u64) {
        // No RTT/clock sample: only the cwnd growth half can run.
        // The core always calls `on_ack_sample`; this keeps direct
        // trait users (fixtures, cap installs) sound.
        self.on_ack_sample(
            state,
            AckSample {
                acked_bytes,
                now_cycles,
                ..AckSample::default()
            },
        );
    }

    fn on_ack_sample(&self, state: &mut CcState, sample: AckSample) {
        if sample.acked_bytes == 0 {
            return;
        }
        if state.bbr.round_cwnd == 0 {
            state.bbr.round_cwnd = state.cwnd.max(state.mss);
        }
        // Delivery-rate sample: ACK rate (see module docs for the
        // delta from Linux's rate_sample).
        if state.bbr.last_ack_ns != 0 && sample.now_ns > state.bbr.last_ack_ns {
            let interval = sample.now_ns - state.bbr.last_ack_ns;
            let rate = u64::from(sample.acked_bytes) * 1_000_000_000 / interval;
            state.bbr.round_bw_bps = state.bbr.round_bw_bps.max(rate);
            state.bbr.bw_bps = state.bbr.bw_bps.max(rate);
        }
        if sample.now_ns != 0 {
            state.bbr.last_ack_ns = sample.now_ns;
        }
        Self::update_min_rtt(state, sample);
        // DRAIN ends when the queue STARTUP built has drained to
        // the BDP (`bbr_check_drain`).
        if state.bbr.mode == bbr_mode::DRAIN && u64::from(sample.inflight) <= Self::bdp(state) {
            state.bbr.mode = bbr_mode::PROBE_BW;
            state.bbr.cycle_idx = 0;
        }
        Self::set_cwnd(state, sample.acked_bytes);
        state.bbr.round_acked = state.bbr.round_acked.saturating_add(sample.acked_bytes);
        if state.bbr.round_acked >= state.bbr.round_cwnd {
            Self::end_round(state);
        }
        // BBR has no ssthresh slow-start boundary; keep it at cwnd
        // so recovery-exit deflation (`clear_recovery_if_passed`)
        // and the generic pacing fallback see no phantom slow start.
        state.ssthresh = state.cwnd;
    }

    fn recalc_ssthresh(&self, state: &mut CcState, now_cycles: u64, cycles_per_ms: u64) {
        // `bbr_ssthresh` keeps the window.
        state.note_loss_epoch(now_cycles, cycles_per_ms);
        state.ssthresh = state.cwnd;
    }

    fn has_cong_control(&self) -> bool {
        true
    }

    fn info(&self, state: &CcState) -> Option<[u32; 5]> {
        let bandwidth = state.bbr.bw_bps;
        // `tcp_min_rtt` before the first sample is all ones.
        let min_rtt_us = match state.bbr.min_rtt_ns {
            0 => u64::from(u32::MAX),
            ns => (ns / 1000).min(u64::from(u32::MAX)),
        };
        Some([
            bandwidth as u32,
            (bandwidth >> 32) as u32,
            min_rtt_us as u32,
            Self::pacing_gain(state) as u32,
            Self::cwnd_gain(state) as u32,
        ])
    }

    fn pacing_rate(&self, state: &CcState) -> Option<u64> {
        if state.bbr.bw_bps == 0 {
            return None;
        }
        // `bbr_set_pacing_rate`: gain * bw, less the 1% margin.
        // Saturating: an ACK-aggregation spike can make the raw
        // ACK-rate sample arbitrarily large, and pacing must not
        // overflow-panic on it (Linux bounds the sample instead).
        let rate = state.bbr.bw_bps.saturating_mul(Self::pacing_gain(state)) / BBR_UNIT;
        Some((rate.saturating_mul(99) / 100).max(1))
    }

    fn on_loss(&self, state: &mut CcState, ev: LossEvent) {
        // BBR v1 does not react to loss (`bbr_ssthresh` returns
        // cwnd): record the epoch, enter recovery for the
        // retransmit machinery, keep cwnd and the model.
        match ev {
            LossEvent::FastRetransmit {
                snd_nxt,
                now_cycles,
                cycles_per_ms,
            } => {
                state.note_loss_epoch(now_cycles, cycles_per_ms);
                state.ssthresh = state.cwnd;
                state.in_recovery = true;
                state.recover_point = snd_nxt;
            }
        }
    }

    fn on_rto(&self, state: &mut CcState, in_flight: u32, now_cycles: u64, cycles_per_ms: u64) {
        state.note_loss_epoch(now_cycles, cycles_per_ms);
        state.ssthresh = core::cmp::max(in_flight / 2, 2 * state.mss);
        state.cwnd = state.mss;
        state.in_recovery = false;
        state.dup_ack_count = 0;
        // The bw/min-rtt model survives an RTO, as in Linux; the
        // next ACKs regrow cwnd toward the target.
        state.bbr.last_ack_ns = 0;
        state.bbr.round_acked = 0;
        state.bbr.round_cwnd = 0;
    }
}

// ── Install helper ─────────────────────────────────────────────────

/// Cap-gated install of a boxed congestion-control policy. The TCB's
/// `set_congestion_control` thin-wraps this; callers that already hold
/// a `Box<dyn CongestionControl>` can swap it directly.
pub fn install<C: CongestionControl>(
    cap: &Cap<Cc, Grant>,
    cc: C,
) -> Result<Box<dyn CongestionControl>, CcError> {
    cap.check_live()?;
    Ok(Box::new(cc))
}

/// Default policy for a fresh TCB. Matches the Linux default.
pub fn default_cc() -> Box<dyn CongestionControl> {
    Box::new(Cubic)
}

// ── Sequence-space helpers ─────────────────────────────────────────

/// `bytes` of window in segments of `old` bytes, for as many of `new` bytes. A
/// threshold that is not set (`TCP_INFINITE_SSTHRESH`) stays so.
pub(crate) fn rescale_window(bytes: u32, old: u32, new: u32) -> u32 {
    if bytes == u32::MAX {
        return bytes;
    }
    let scaled = u64::from(bytes) * u64::from(new) / u64::from(old.max(1));
    scaled.min(u64::from(u32::MAX)) as u32
}

/// 32-bit sequence-space compare: `a >= b` modulo 2^32.
#[inline]
pub fn seq_geq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// Sequence-space strict less-than.
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Sequence-space strict greater-than.
#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Sequence-space less-than-or-equal.
#[inline]
pub fn seq_leq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    fn fresh_state_starts_in_slow_start() -> narf_kernel_test::TestResult {
        let c = CcState::new(1460);
        // IW10 init.
        narf_kernel_test::kt_assert_eq!(c.cwnd, 14_600);
        narf_kernel_test::kt_assert_eq!(c.ssthresh, u32::MAX);
        narf_kernel_test::kt_assert!(!c.in_recovery);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", fresh_state_starts_in_slow_start);

    fn reno_slow_start_doubles_per_rtt() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 1000;
        let cc = Reno;
        cc.on_ack(&mut s, 1000, 0);
        cc.on_ack(&mut s, 1000, 0);
        cc.on_ack(&mut s, 1000, 0);
        // Three acks of 1 MSS each: cwnd grows by 3 MSS.
        narf_kernel_test::kt_assert_eq!(s.cwnd, 4000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", reno_slow_start_doubles_per_rtt);

    fn reno_fast_recovery_halves_cwnd() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 10_000;
        s.ssthresh = u32::MAX;
        let cc = Reno;
        cc.on_loss(
            &mut s,
            LossEvent::FastRetransmit {
                snd_nxt: 50_000,
                now_cycles: 0,
                cycles_per_ms: 1_000_000,
            },
        );
        narf_kernel_test::kt_assert_eq!(s.ssthresh, 5000);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 8000);
        narf_kernel_test::kt_assert!(s.in_recovery);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", reno_fast_recovery_halves_cwnd);

    fn cubic_rto_resets_cwnd_to_one_mss() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 20_000;
        Cubic.on_rto(&mut s, 20_000, 0, 1);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 1000);
        narf_kernel_test::kt_assert!(s.ssthresh >= 2000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", cubic_rto_resets_cwnd_to_one_mss);

    fn three_dup_acks_trigger_fast_retransmit() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        narf_kernel_test::kt_assert!(!s.on_dup_ack());
        narf_kernel_test::kt_assert!(!s.on_dup_ack());
        narf_kernel_test::kt_assert!(s.on_dup_ack());
        narf_kernel_test::kt_assert!(!s.on_dup_ack());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", three_dup_acks_trigger_fast_retransmit);

    fn cubic_grows_after_loss() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 10_000;
        s.ssthresh = 5_000;
        let cc = Cubic;
        cc.on_loss(
            &mut s,
            LossEvent::FastRetransmit {
                snd_nxt: 100_000,
                now_cycles: 0,
                cycles_per_ms: 1_000_000,
            },
        );
        s.in_recovery = false;
        s.cwnd = s.ssthresh;
        let initial = s.cwnd;
        let mss = s.mss;
        cc.on_ack(&mut s, mss, 1_000_000_000);
        narf_kernel_test::kt_assert!(s.cwnd >= initial);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", cubic_grows_after_loss);

    /// `cubictcp_recalc_ssthresh`: 717/1024 of the window, and fast
    /// convergence after a window that stayed below the last maximum.
    fn cubic_backs_off_by_717_of_1024() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 100_000;
        Cubic.recalc_ssthresh(&mut s, 0, 1_000_000);
        narf_kernel_test::kt_assert_eq!((s.ssthresh, s.w_max, s.cwnd), (70_019, 100_000, 100_000));
        s.cwnd = s.ssthresh;
        Cubic.recalc_ssthresh(&mut s, 0, 1_000_000);
        narf_kernel_test::kt_assert_eq!((s.ssthresh, s.w_max), (49_026, 59_522));
        // NewReno halves.
        s.cwnd = 100_000;
        Reno.recalc_ssthresh(&mut s, 0, 1_000_000);
        narf_kernel_test::kt_assert_eq!(s.ssthresh, 50_000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", cubic_backs_off_by_717_of_1024);

    /// The curve is far above the window three hours after the last loss. An
    /// ACK opens the window by half of what it acknowledges, no more.
    fn cubic_growth_is_bounded_by_the_ack() -> narf_kernel_test::TestResult {
        const MS: u64 = 1_000_000;
        let mut s = CcState::new(1000);
        s.cwnd = 10_000;
        Cubic.recalc_ssthresh(&mut s, 0, MS);
        s.cwnd = s.ssthresh;
        Cubic.on_ack(&mut s, 1000, 3 * 3_600 * 1_000 * MS);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 7_001 + 500);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", cubic_growth_is_bounded_by_the_ack);

    fn seq_compare_handles_wrap() -> narf_kernel_test::TestResult {
        narf_kernel_test::kt_assert!(seq_lt(0xFFFFFFF0, 0x00000010));
        narf_kernel_test::kt_assert!(seq_gt(0x00000010, 0xFFFFFFF0));
        narf_kernel_test::kt_assert!(seq_geq(0x00000010, 0xFFFFFFF0));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", seq_compare_handles_wrap);

    // BBR fixture driver: ACK one IW10 flight (14600 B) every
    // 10 ms at 10 ms RTT, so the delivery rate is a steady
    // 1_460_000 B/s and the BDP is exactly one flight.
    fn bbr_ack(s: &mut CcState, now_ns: u64, inflight: u32) {
        Bbr.on_ack_sample(
            s,
            AckSample {
                acked_bytes: 14_600,
                rtt_ns: Some(10_000_000),
                inflight,
                now_ns,
                now_cycles: 0,
            },
        );
    }

    fn bbr_startup_gain_and_pacing_rate() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1460);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::STARTUP);
        // No bandwidth estimate yet: generic pacing applies.
        narf_kernel_test::kt_assert_eq!(Bbr.pacing_rate(&s), None);
        bbr_ack(&mut s, 10_000_000, 14_600);
        bbr_ack(&mut s, 20_000_000, 14_600);
        narf_kernel_test::kt_assert_eq!(s.bbr.bw_bps, 1_460_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 10_000_000);
        // pacing = 2.89 * bw less the 1% margin (Linux gains).
        let expect = 1_460_000 * BBR_HIGH_GAIN / BBR_UNIT * 99 / 100;
        narf_kernel_test::kt_assert_eq!(Bbr.pacing_rate(&s), Some(expect));
        // cwnd grew toward the 2.89 * BDP startup target.
        narf_kernel_test::kt_assert!(s.cwnd > 14_600);
        narf_kernel_test::kt_assert!(s.cwnd <= 14_600 * BBR_HIGH_GAIN as u32 / 256 + 1460);
        // An ACK-aggregation spike must saturate, not overflow.
        s.bbr.bw_bps = u64::MAX;
        narf_kernel_test::kt_assert!(matches!(Bbr.pacing_rate(&s), Some(rate) if rate > 0));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", bbr_startup_gain_and_pacing_rate);

    fn bbr_full_bw_drain_then_probe_bw_gain_cycle() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1460);
        // Steady rate: round 1 sets full_bw, rounds 2-4 fail the
        // 1.25x growth test, so STARTUP ends in DRAIN. Rounds end
        // per cwnd ACKed; drive ACKs until DRAIN (bounded).
        let mut now = 0u64;
        for _ in 0..40 {
            now += 10_000_000;
            bbr_ack(&mut s, now, 100_000);
            if s.bbr.mode == bbr_mode::DRAIN {
                break;
            }
        }
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::DRAIN);
        narf_kernel_test::kt_assert!(s.bbr.full_bw_reached);
        // DRAIN pacing gain is 1/2.89.
        let expect = s.bbr.bw_bps * BBR_DRAIN_GAIN / BBR_UNIT * 99 / 100;
        narf_kernel_test::kt_assert_eq!(Bbr.pacing_rate(&s), Some(expect));
        // Inflight at/below the BDP ends DRAIN into PROBE_BW.
        now += 10_000_000;
        bbr_ack(&mut s, now, 1_460);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_BW);
        // Gain cycle is Linux's [1.25, 0.75, 1, 1, 1, 1, 1, 1]:
        // check the pacing rate at each phase by setting the phase.
        for (phase, gain) in BBR_PACING_GAIN.iter().enumerate() {
            s.bbr.cycle_idx = phase as u8;
            let expect = s.bbr.bw_bps * gain / BBR_UNIT * 99 / 100;
            narf_kernel_test::kt_assert_eq!(Bbr.pacing_rate(&s), Some(expect));
        }
        // A completed round advances the cycle by exactly one
        // phase (bounded drive; break on the first advance).
        s.bbr.cycle_idx = 2;
        for _ in 0..10 {
            now += 10_000_000;
            bbr_ack(&mut s, now, 14_600);
            if s.bbr.cycle_idx != 2 {
                break;
            }
        }
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_BW);
        narf_kernel_test::kt_assert_eq!(s.bbr.cycle_idx, 3);
        // PROBE_BW cwnd target is 2 * BDP (cwnd gain 2).
        now += 10_000_000;
        bbr_ack(&mut s, now, 14_600);
        narf_kernel_test::kt_assert!(s.cwnd <= 2 * 14_600 + 1460);
        narf_kernel_test::kt_assert!(s.cwnd >= 4 * 1460);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/tcp/congestion",
        bbr_full_bw_drain_then_probe_bw_gain_cycle
    );

    fn bbr_probe_rtt_on_min_rtt_expiry() -> narf_kernel_test::TestResult {
        fn ack(s: &mut CcState, now_ns: u64, inflight: u32, rtt_ns: u64) {
            Bbr.on_ack_sample(
                s,
                AckSample {
                    acked_bytes: 1460,
                    rtt_ns: Some(rtt_ns),
                    inflight,
                    now_ns,
                    now_cycles: 0,
                },
            );
        }
        let mut s = CcState::new(1460);
        bbr_ack(&mut s, 10_000_000, 14_600);
        bbr_ack(&mut s, 20_000_000, 14_600);
        let prior = s.cwnd;
        // 11 s later an RTT above the windowed minimum: the window
        // expired, so PROBE_RTT cuts cwnd to the 4-MSS floor and
        // the expired sample replaces the minimum (Linux
        // `bbr_update_min_rtt`).
        let entry = 11_020_000_000u64;
        ack(&mut s, entry, 14_600, 20_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 4 * 1460);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 20_000_000);
        // 250 ms after entry with inflight still above the floor:
        // the 200 ms is time *at* the floor, so no exit yet.
        ack(&mut s, entry + 250_000_000, 14_600, 20_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 4 * 1460);
        // Inflight reaches the floor with a fresh minimum sample:
        // the done stamp starts now, so still PROBE_RTT.
        let floor = entry + 260_000_000;
        ack(&mut s, floor, 4 * 1460, 9_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 9_000_000);
        // 199 ms at the floor: still probing.
        ack(
            &mut s,
            floor + BBR_PROBE_RTT_MODE_NS - 1_000_000,
            4 * 1460,
            9_000_000,
        );
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        // 200 ms at the floor: exit, prior cwnd restored (full
        // bandwidth was never reached, so back to STARTUP).
        ack(&mut s, floor + BBR_PROBE_RTT_MODE_NS, 4 * 1460, 9_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::STARTUP);
        narf_kernel_test::kt_assert!(s.cwnd >= prior);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 9_000_000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", bbr_probe_rtt_on_min_rtt_expiry);

    fn bbr_loss_does_not_cut_cwnd() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1460);
        s.cwnd = 50_000;
        Bbr.on_loss(
            &mut s,
            LossEvent::FastRetransmit {
                snd_nxt: 100_000,
                now_cycles: 0,
                cycles_per_ms: 1_000_000,
            },
        );
        narf_kernel_test::kt_assert_eq!(s.cwnd, 50_000);
        narf_kernel_test::kt_assert_eq!(s.ssthresh, 50_000);
        narf_kernel_test::kt_assert!(s.in_recovery);
        // Recovery exit deflates to ssthresh, i.e. no cut either.
        s.clear_recovery_if_passed(100_000);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 50_000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", bbr_loss_does_not_cut_cwnd);

    /// `bbr_get_info`: what INET_DIAG_BBRINFO holds; the other algorithms have none.
    fn bbr_tells_its_estimates() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1460);
        s.bbr.mode = bbr_mode::STARTUP;
        s.bbr.bw_bps = (3 << 32) | 7;
        narf_kernel_test::kt_assert_eq!(Bbr.info(&s), Some([7, 3, u32::MAX, 739, 739]));
        s.bbr.mode = bbr_mode::PROBE_BW;
        s.bbr.cycle_idx = 1;
        s.bbr.min_rtt_ns = 20_000_000;
        narf_kernel_test::kt_assert_eq!(Bbr.info(&s), Some([7, 3, 20_000, 192, 512]));
        narf_kernel_test::kt_assert_eq!(Reno.info(&s), None);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", bbr_tells_its_estimates);

    fn install_requires_live_cap() -> narf_kernel_test::TestResult {
        let cap = Cap::<Cc, Grant>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let boxed = install(&cap, Reno).expect("live cap installs");
        narf_kernel_test::kt_assert_eq!(boxed.name(), "reno");
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", install_requires_live_cap);
}
