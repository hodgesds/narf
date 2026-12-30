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
//! The per-TCB state (cwnd, ssthresh, recovery flag, the curve of
//! CUBIC, the model of BBR) lives in [`CcState`] — purely data, algorithm-agnostic.
//! The decision logic (how to grow cwnd on an ACK, how to shrink it on
//! loss) lives behind the [`CongestionControl`] trait. The TCB stores
//! a `Box<dyn CongestionControl>` and routes ACK / loss / RTO callbacks
//! through it. Install a different algorithm per-socket via
//! [`install`] — cap-gated on `Cap<Cc, Grant>`.
//!
//! ## Units
//!
//! Windows are counted in segments, as `tp->snd_cwnd` and `tp->snd_ssthresh`
//! are: a segment takes one unit of the window whatever its length is.
//!
//! ## Slow start (`tcp_slow_start`)
//!
//! `cwnd < ssthresh`: the window grows by one segment for each that arrived,
//! up to `ssthresh`; what an ACK tells beyond that counts for congestion
//! avoidance. This is shared by NewReno and CUBIC.
//!
//! ## Congestion avoidance — NewReno (`tcp_cong_avoid_ai`)
//!
//! `cwnd >= ssthresh`: one segment more for each window of segments that
//! arrived. `cwnd_cnt` counts them.
//!
//! ## CUBIC (RFC 9438 §4)
//!
//! In [`super::cubic`].
//!
//! ## Loss handling
//!
//! `tcp::recovery` moves the window; the algorithm says where to
//! ([`CongestionControl::recalc_ssthresh`]): half of it for NewReno, 717/1024
//! of it for CUBIC (`cubictcp_recalc_ssthresh`). An RTO also makes the
//! algorithm begin anew ([`CcState::loss_state_entered`]).
//!
//! ## BBR v1 (Linux `net/ipv4/tcp_bbr.c`)
//!
//! Model-based: `pacing_rate = pacing_gain * bottleneck_bw` and
//! `cwnd = max(cwnd_gain * bottleneck_bw * min_rtt, 4 segments)`, where
//! bottleneck bandwidth is the windowed maximum delivery rate over
//! 10 rounds (`bbr_bw_rtts = CYCLE_LEN + 2`) and `min_rtt` the
//! windowed minimum RTT over 10 s (`bbr_min_rtt_win_sec`). Modes and
//! gains are Linux's, not invented: STARTUP pacing/cwnd gain
//! `bbr_high_gain = 2.89` (`BBR_UNIT * 2885 / 1000 + 1`, BBR_UNIT
//! 256), DRAIN pacing gain `bbr_drain_gain = 1/2.89`, PROBE_BW pacing
//! cycle `[1.25, 0.75, 1, 1, 1, 1, 1, 1]` with cwnd gain 2
//! (`bbr_cwnd_gain`), PROBE_RTT cwnd of 4 segments
//! (`bbr_cwnd_min_target`) for at least 200 ms
//! (`bbr_probe_rtt_mode_ms`) when the min-RTT window expires, and
//! full-bandwidth detection at the 1.25x threshold
//! (`bbr_full_bw_thresh`) for 3 rounds. The pacing rate carries
//! Linux's 1% margin (`bbr_pacing_margin_percent`) and is what the
//! EDT stamps on the `fq` qdisc are spaced by (see
//! [`CongestionControl::pacing_rate`]); `SO_MAX_PACING_RATE` still
//! caps it in the caller. Loss does not cut cwnd (BBR v1 is not
//! loss-based); RTO collapses cwnd to one segment as for the other
//! algorithms.
//!
//! Honest deltas from Linux, each a remainder rather than a silent
//! claim: the delivery-rate sample is the ACK rate
//! (`acked / ack_interval`) because the scoreboard carries no
//! per-segment delivered stamps for Linux's `rate_sample`
//! (`delivered / max(send_elapsed, ack_elapsed)`); a round ends when
//! a window of segments has been ACKed rather than on
//! `next_rtt_delivered`; the PROBE_BW cycle starts deterministically
//! at phase 0 instead of a random phase; and there is no BBRv2/v3
//! loss/ECN response, no `tcp_bbr` sysctl surface, and no
//! aggregation-epoch / ACK-aggregation compensation.
//!
//! Linux ref: `net/ipv4/tcp_cong.c`, `net/ipv4/tcp_bbr.c`,
//! `net/ipv4/tcp_input.c::tcp_enter_loss`.

#![allow(dead_code)]

use alloc::boxed::Box;
use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant};

pub use super::cubic::Cubic;
use super::cubic::CubicState;

/// Default segment size — keep in sync with the MTU/option path
/// that negotiates this on the SYN.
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
/// ssthresh, recovery flag) and what CUBIC and BBR know. One per TCB.
///
/// This struct is pure data — the algorithm-specific logic lives
/// behind the [`CongestionControl`] trait. Both Reno and CUBIC share
/// the slow-start / fast-recovery / RTO accounting fields here.
#[derive(Copy, Clone, Debug)]
pub struct CcState {
    /// `snd_cwnd`: the congestion window in segments, never 0.
    pub cwnd: u32,
    /// `snd_cwnd_clamp`: the most that it may be, in segments.
    pub cwnd_clamp: u32,
    /// `snd_ssthresh`: the slow-start threshold in segments.
    pub ssthresh: u32,
    /// `snd_cwnd_cnt`: segments that arrived since the window last grew, in
    /// congestion avoidance.
    pub cwnd_cnt: u32,
    /// `mss_cache`: MSS in bytes — set on SYN-option negotiation.
    pub mss: u32,
    /// Dup-ACK counter: 3 ⇒ fast retransmit.
    pub dup_ack_count: u8,
    /// True while in RFC 5681 fast-recovery.
    pub in_recovery: bool,
    /// snd_nxt at the moment fast retransmit fired. Used to detect
    /// "recovery complete" — when snd_una crosses this, we exit.
    pub recover_point: u32,

    /// TSC cycles per millisecond (`narf_time::ns_to_cycles(1_000_000)`), to
    /// tell the time in milliseconds, set anew with each ACK.
    pub cycles_per_ms: u64,

    /// `struct bictcp`; only CUBIC reads or writes it.
    pub cubic: CubicState,

    /// BBR v1 model state (Linux `struct bbr`); only the BBR policy
    /// reads or writes it.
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
    /// Segments ACKed in the current round, and the cwnd that bounds it.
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
    /// inflight reaches the floor of 4 segments, to that moment + 200 ms.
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
    /// Initial state: cwnd = 10 segments (RFC 6928 IW10), ssthresh
    /// unbounded, no recovery.
    pub fn new(mss: u32) -> Self {
        let mss = mss.max(1);
        Self {
            cwnd: 10,
            cwnd_clamp: MAX_SND_CWND,
            ssthresh: u32::MAX,
            cwnd_cnt: 0,
            mss,
            dup_ack_count: 0,
            in_recovery: false,
            recover_point: 0,
            cycles_per_ms: 1_000_000,
            cubic: CubicState::default(),
            bbr: BbrState::default(),
        }
    }

    /// Keep the window at `snd_cwnd_clamp` at most.
    pub fn clamp(&mut self) {
        self.cwnd = self.cwnd.min(self.cwnd_clamp).max(1);
    }

    /// `tcp_in_slow_start`.
    #[inline]
    pub fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }

    /// `tcp_slow_start`: `acked` segments arrived, and in slow start the window
    /// grows by as many, up to the threshold. How many of them are left for
    /// congestion avoidance.
    pub fn slow_start(&mut self, acked: u32) -> u32 {
        if !self.in_slow_start() {
            return acked;
        }
        let cwnd = self.cwnd.saturating_add(acked).min(self.ssthresh);
        let left = acked - (cwnd - self.cwnd);
        self.cwnd = cwnd;
        self.clamp();
        left
    }

    /// `tcp_cong_avoid_ai`: `acked` segments arrived, and the window grows by one
    /// for each `w` of them.
    pub fn avoid_congestion(&mut self, w: u32, acked: u32) {
        if w == 0 {
            return;
        }
        // "If credits accumulated at a higher w, apply them gently now."
        if self.cwnd_cnt >= w {
            self.cwnd_cnt = 0;
            self.cwnd = self.cwnd.saturating_add(1);
        }
        self.cwnd_cnt = self.cwnd_cnt.saturating_add(acked);
        self.cwnd = self.cwnd.saturating_add(self.cwnd_cnt / w);
        self.cwnd_cnt %= w;
        self.clamp();
    }

    /// `tcp_init_congestion_control` at `now_ns`, with SND.NXT at `snd_nxt`: the
    /// connection opens, or an algorithm is chosen in the middle of one. It knows
    /// nothing of an earlier time that it was (`bbr_init`, `cubictcp_init`).
    pub fn reset_model(&mut self, now_ns: u64, snd_nxt: u32) {
        self.bbr = BbrState::default();
        self.cubic = CubicState::begin(now_ns, snd_nxt);
    }

    /// Update MSS — called when the SYN handshake settles on the negotiated
    /// value, and when the path takes segments of another size. The windows are
    /// in segments and stay: "we do not increase amount of _data_ in network, but
    /// units changed and effective cwnd/ssthresh really reduced now"
    /// (`tcp_simple_retransmit`).
    pub fn set_mss(&mut self, mss: u32) {
        self.mss = mss.max(1);
    }

    /// `icsk_ca_ops->set_state(TCP_CA_Loss)` at `now_ns`, with SND.NXT at `snd_nxt`: CUBIC
    /// begins anew (`cubictcp_state`), and BBR looks for the full bandwidth again and
    /// starts a round (`bbr_set_state`).
    pub fn loss_state_entered(&mut self, now_ns: u64, snd_nxt: u32) {
        self.cubic = CubicState::begin(now_ns, snd_nxt);
        self.bbr.full_bw_bps = 0;
        self.bbr.last_ack_ns = 0;
        self.bbr.round_acked = 0;
        self.bbr.round_cwnd = 0;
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
            self.cwnd = self.ssthresh.max(1);
            self.cwnd_cnt = 0;
            self.dup_ack_count = 0;
        }
    }

    /// `tcp_jiffies32` at `now_cycles`, of a millisecond each.
    pub(super) fn jiffies(&self, now_cycles: u64) -> u32 {
        (now_cycles / self.cycles_per_ms.max(1)) as u32
    }
}

// ── LossEvent ──────────────────────────────────────────────────────

/// What kind of loss the caller is signalling. The cc trait dispatches
/// off this to choose the right backoff. RTO is split into its own
/// trait method (`on_rto`) because the caller knows best how many segments
/// are in flight.
#[derive(Copy, Clone, Debug)]
pub enum LossEvent {
    /// Three duplicate ACKs — RFC 5681 fast retransmit.
    FastRetransmit {
        /// snd_nxt at the time the third dup-ACK arrived; becomes the
        /// "recover point" for fast-recovery exit.
        snd_nxt: u32,
    },
}

// ── CongestionControl trait ────────────────────────────────────────

/// What one ACK tells the policy (Linux `struct rate_sample` + `tcp_ack`'s RTT
/// sample): how many segments arrived (`acked_sacked`), the RTT sample this ACK
/// produced, if any, how many segments are still in flight after it, and the
/// monotonic clock. BBR's model needs all of it; the AIMD algorithms count the
/// segments only.
#[derive(Copy, Clone, Debug, Default)]
pub struct AckSample {
    pub acked: u32,
    pub rtt_ns: Option<u64>,
    pub inflight: u32,
    pub now_ns: u64,
    pub now_cycles: u64,
}

/// What an ACK that measured a round trip tells ([`CongestionControl::pkts_acked`]).
#[derive(Copy, Clone, Debug, Default)]
pub struct AckTime {
    /// Of the segment that was sent last of those that arrived (`ack_sample.rtt_us`).
    pub rtt_us: u32,
    pub now_ns: u64,
    pub now_cycles: u64,
    /// SND.UNA and SND.NXT.
    pub snd_una: u32,
    pub snd_nxt: u32,
    /// `hystart_ack_delay`: what the peer and the devices may add to it.
    pub ack_delay_us: u32,
    /// The connection paces what it sends (`sk_pacing_status`).
    pub paces: bool,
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

    /// `cong_avoid`: an ACK told of `acked` segments that arrived. The
    /// implementor updates `state.cwnd` (slow-start vs congestion-avoidance
    /// branch is the implementor's responsibility). `now_cycles` carries the
    /// CUBIC epoch clock — Reno ignores it.
    fn on_ack(&self, state: &mut CcState, acked: u32, now_cycles: u64);

    /// An ACK with its full sample. The default forwards the number of
    /// segments to [`Self::on_ack`]; BBR overrides it.
    fn on_ack_sample(&self, state: &mut CcState, sample: AckSample) {
        self.on_ack(state, sample.acked, sample.now_cycles);
    }

    /// `icsk_ca_ops->pkts_acked`: an ACK measured a round trip, whether the window may
    /// grow or not.
    fn pkts_acked(&self, _state: &mut CcState, _time: &AckTime) {}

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

    /// RTO fired with `in_flight` segments in flight. Standard behaviour is
    /// `ssthresh ← max(in_flight/2, 2)`, `cwnd ← 1`, exit recovery.
    fn on_rto(&self, state: &mut CcState, in_flight: u32) {
        state.ssthresh = core::cmp::max(in_flight / 2, 2);
        state.cwnd = 1;
        state.in_recovery = false;
        state.dup_ack_count = 0;
    }

    /// `icsk_ca_ops->ssthresh`: set the slow-start threshold a window
    /// reduction ends at, from the window as it is now. The caller moves the
    /// window there (`tcp_init_cwnd_reduction`, `tcp_enter_loss`).
    fn recalc_ssthresh(&self, state: &mut CcState) {
        // `tcp_reno_ssthresh`.
        state.ssthresh = core::cmp::max(state.cwnd / 2, 2);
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

/// NewReno (RFC 5681). Textbook AIMD: one segment more per RTT in
/// congestion-avoidance, halve cwnd on loss.
#[derive(Copy, Clone, Debug, Default)]
pub struct Reno;

impl CongestionControl for Reno {
    fn name(&self) -> &'static str {
        "reno"
    }

    /// `tcp_reno_cong_avoid`.
    fn on_ack(&self, state: &mut CcState, acked: u32, _now_cycles: u64) {
        if acked == 0 || state.in_recovery {
            return;
        }
        let acked = state.slow_start(acked);
        if acked != 0 {
            state.avoid_congestion(state.cwnd, acked);
        }
    }

    fn on_loss(&self, state: &mut CcState, ev: LossEvent) {
        fast_recovery(self, state, ev);
    }
}

/// Fast recovery begins with the window at the threshold that `cc` says, and the
/// three segments that the duplicate ACKs told of.
pub(super) fn fast_recovery(cc: &dyn CongestionControl, state: &mut CcState, ev: LossEvent) {
    let LossEvent::FastRetransmit { snd_nxt } = ev;
    cc.recalc_ssthresh(state);
    state.cwnd = state.ssthresh.saturating_add(3);
    state.in_recovery = true;
    state.recover_point = snd_nxt;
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
/// `bbr_cwnd_min_target`: minimum pipe cwnd, in segments.
pub const BBR_CWND_MIN_TARGET: u32 = 4;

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

    /// `bbr_inflight`: the segments that `gain` times the BDP makes.
    fn segments(state: &CcState, gain: u64) -> u32 {
        let bytes = Self::bdp(state).saturating_mul(gain) / BBR_UNIT;
        let segments = bytes.div_ceil(u64::from(state.mss));
        segments.min(u64::from(MAX_SND_CWND)) as u32
    }

    /// `bbr_target_cwnd`: `max(cwnd_gain * BDP, 4 segments)`.
    fn target_cwnd(state: &CcState) -> u32 {
        Self::segments(state, Self::cwnd_gain(state)).max(BBR_CWND_MIN_TARGET)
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
        state.bbr.round_cwnd = state.cwnd;
    }

    /// `bbr_update_min_rtt` + `bbr_check_probe_rtt_done`: a sample
    /// below the windowed minimum refreshes it, and so does any
    /// sample once the 10 s window expired — but expiry still
    /// enters PROBE_RTT. The 200 ms (`bbr_probe_rtt_mode_ms`) is
    /// the minimum time *at* the floor of 4 segments: `probe_rtt_done_stamp`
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
            state.cwnd = BBR_CWND_MIN_TARGET;
        }
        if state.bbr.mode == bbr_mode::PROBE_RTT {
            if state.bbr.probe_rtt_done_ns == 0 {
                if sample.inflight <= BBR_CWND_MIN_TARGET {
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
                    .max(BBR_CWND_MIN_TARGET);
            }
        }
    }

    /// `bbr_set_cwnd`: grow by the ACKed segments toward the target
    /// (unbounded growth only until full pipe, as in Linux), never
    /// below the floor of 4 segments; PROBE_RTT holds the floor.
    fn set_cwnd(state: &mut CcState, acked: u32) {
        if state.bbr.mode == bbr_mode::PROBE_RTT {
            state.cwnd = BBR_CWND_MIN_TARGET;
            return;
        }
        let target = Self::target_cwnd(state);
        if state.bbr.full_bw_reached || target > state.cwnd {
            state.cwnd = state.cwnd.saturating_add(acked).min(target.max(state.cwnd));
            if state.bbr.full_bw_reached {
                state.cwnd = state.cwnd.min(target);
            }
        }
        state.cwnd = state.cwnd.max(BBR_CWND_MIN_TARGET);
    }
}

impl CongestionControl for Bbr {
    fn name(&self) -> &'static str {
        "bbr"
    }

    fn on_ack(&self, state: &mut CcState, acked: u32, now_cycles: u64) {
        // No RTT/clock sample: only the cwnd growth half can run.
        // The core always calls `on_ack_sample`; this keeps direct
        // trait users (fixtures, cap installs) sound.
        self.on_ack_sample(
            state,
            AckSample {
                acked,
                now_cycles,
                ..AckSample::default()
            },
        );
    }

    fn on_ack_sample(&self, state: &mut CcState, sample: AckSample) {
        if sample.acked == 0 {
            return;
        }
        if state.bbr.round_cwnd == 0 {
            state.bbr.round_cwnd = state.cwnd;
        }
        // Delivery-rate sample: ACK rate (see module docs for the
        // delta from Linux's rate_sample), with each segment as an MSS
        // (`bbr_rate_bytes_per_sec`).
        if state.bbr.last_ack_ns != 0 && sample.now_ns > state.bbr.last_ack_ns {
            let interval = sample.now_ns - state.bbr.last_ack_ns;
            let bytes = u64::from(sample.acked) * u64::from(state.mss);
            let rate = bytes.saturating_mul(1_000_000_000) / interval;
            state.bbr.round_bw_bps = state.bbr.round_bw_bps.max(rate);
            state.bbr.bw_bps = state.bbr.bw_bps.max(rate);
        }
        if sample.now_ns != 0 {
            state.bbr.last_ack_ns = sample.now_ns;
        }
        Self::update_min_rtt(state, sample);
        // DRAIN ends when the queue STARTUP built has drained to
        // the BDP (`bbr_check_drain`).
        if state.bbr.mode == bbr_mode::DRAIN && sample.inflight <= Self::segments(state, BBR_UNIT) {
            state.bbr.mode = bbr_mode::PROBE_BW;
            state.bbr.cycle_idx = 0;
        }
        Self::set_cwnd(state, sample.acked);
        state.bbr.round_acked = state.bbr.round_acked.saturating_add(sample.acked);
        if state.bbr.round_acked >= state.bbr.round_cwnd {
            Self::end_round(state);
        }
        // BBR has no ssthresh slow-start boundary; keep it at cwnd
        // so recovery-exit deflation (`clear_recovery_if_passed`)
        // and the generic pacing fallback see no phantom slow start.
        state.ssthresh = state.cwnd;
    }

    fn recalc_ssthresh(&self, state: &mut CcState) {
        // `bbr_ssthresh` keeps the window.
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
        // cwnd): enter recovery for the retransmit machinery, keep
        // cwnd and the model. The bw/min-rtt model survives an RTO too;
        // the next ACKs regrow cwnd toward the target.
        let LossEvent::FastRetransmit { snd_nxt } = ev;
        state.ssthresh = state.cwnd;
        state.in_recovery = true;
        state.recover_point = snd_nxt;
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
        narf_kernel_test::kt_assert_eq!(c.cwnd, 10);
        narf_kernel_test::kt_assert_eq!(c.ssthresh, u32::MAX);
        narf_kernel_test::kt_assert!(!c.in_recovery);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", fresh_state_starts_in_slow_start);

    fn reno_slow_start_doubles_per_rtt() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 1;
        let cc = Reno;
        cc.on_ack(&mut s, 1, 0);
        cc.on_ack(&mut s, 1, 0);
        cc.on_ack(&mut s, 1, 0);
        // Three ACKs of a segment each.
        narf_kernel_test::kt_assert_eq!(s.cwnd, 4);
        // One ACK of a window.
        cc.on_ack(&mut s, 4, 0);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 8);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", reno_slow_start_doubles_per_rtt);

    fn reno_fast_recovery_halves_cwnd() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 10;
        s.ssthresh = u32::MAX;
        Reno.on_loss(&mut s, LossEvent::FastRetransmit { snd_nxt: 50_000 });
        narf_kernel_test::kt_assert_eq!(s.ssthresh, 5);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 8);
        narf_kernel_test::kt_assert!(s.in_recovery);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", reno_fast_recovery_halves_cwnd);

    fn cubic_rto_resets_cwnd_to_one_mss() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.cwnd = 20;
        Cubic.on_rto(&mut s, 20);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 1);
        narf_kernel_test::kt_assert_eq!(s.ssthresh, 10);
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
        s.cwnd = 10;
        s.ssthresh = 5;
        let cc = Cubic;
        cc.on_loss(&mut s, LossEvent::FastRetransmit { snd_nxt: 100_000 });
        s.in_recovery = false;
        s.cwnd = s.ssthresh;
        let initial = s.cwnd;
        // Four windows arrive within a second.
        for ms in [500, 600, 700, 800] {
            cc.on_ack(&mut s, initial, ms * 1_000_000);
        }
        narf_kernel_test::kt_assert!(s.cwnd > initial);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", cubic_grows_after_loss);

    /// `tcp_slow_start`, `tcp_cong_avoid_ai`: an ACK may take the window up to the
    /// threshold, and what it tells beyond that counts as in congestion avoidance: one
    /// segment more for each window that arrived.
    fn a_window_grows_by_segments() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1000);
        s.ssthresh = 12;
        Reno.on_ack(&mut s, 10, 0);
        narf_kernel_test::kt_assert_eq!((s.cwnd, s.cwnd_cnt), (12, 8));
        Reno.on_ack(&mut s, 3, 0);
        narf_kernel_test::kt_assert_eq!((s.cwnd, s.cwnd_cnt), (12, 11));
        Reno.on_ack(&mut s, 1, 0);
        narf_kernel_test::kt_assert_eq!((s.cwnd, s.cwnd_cnt), (13, 0));
        // Credits of a larger window count at once, but for one segment only.
        s.cwnd_cnt = 40;
        Reno.on_ack(&mut s, 2, 0);
        narf_kernel_test::kt_assert_eq!((s.cwnd, s.cwnd_cnt), (14, 2));
        s.cwnd_clamp = 14;
        Reno.on_ack(&mut s, 100, 0);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 14);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", a_window_grows_by_segments);

    fn seq_compare_handles_wrap() -> narf_kernel_test::TestResult {
        narf_kernel_test::kt_assert!(seq_lt(0xFFFFFFF0, 0x00000010));
        narf_kernel_test::kt_assert!(seq_gt(0x00000010, 0xFFFFFFF0));
        narf_kernel_test::kt_assert!(seq_geq(0x00000010, 0xFFFFFFF0));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", seq_compare_handles_wrap);

    // BBR fixture driver: ACK one IW10 flight (10 segments, 14600 B) every
    // 10 ms at 10 ms RTT, so the delivery rate is a steady
    // 1_460_000 B/s and the BDP is exactly one flight.
    fn bbr_ack(s: &mut CcState, now_ns: u64, inflight: u32) {
        Bbr.on_ack_sample(
            s,
            AckSample {
                acked: 10,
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
        bbr_ack(&mut s, 10_000_000, 10);
        bbr_ack(&mut s, 20_000_000, 10);
        narf_kernel_test::kt_assert_eq!(s.bbr.bw_bps, 1_460_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 10_000_000);
        // pacing = 2.89 * bw less the 1% margin (Linux gains).
        let expect = 1_460_000 * BBR_HIGH_GAIN / BBR_UNIT * 99 / 100;
        narf_kernel_test::kt_assert_eq!(Bbr.pacing_rate(&s), Some(expect));
        // cwnd grew toward the 2.89 * BDP startup target.
        narf_kernel_test::kt_assert!(s.cwnd > 10);
        narf_kernel_test::kt_assert!(s.cwnd <= 10 * BBR_HIGH_GAIN as u32 / 256 + 1);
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
            bbr_ack(&mut s, now, 100);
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
        bbr_ack(&mut s, now, 1);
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
            bbr_ack(&mut s, now, 10);
            if s.bbr.cycle_idx != 2 {
                break;
            }
        }
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_BW);
        narf_kernel_test::kt_assert_eq!(s.bbr.cycle_idx, 3);
        // PROBE_BW cwnd target is 2 * BDP (cwnd gain 2).
        now += 10_000_000;
        bbr_ack(&mut s, now, 10);
        narf_kernel_test::kt_assert!(s.cwnd <= 2 * 10 + 1);
        narf_kernel_test::kt_assert!(s.cwnd >= 4);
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
                    acked: 1,
                    rtt_ns: Some(rtt_ns),
                    inflight,
                    now_ns,
                    now_cycles: 0,
                },
            );
        }
        let mut s = CcState::new(1460);
        bbr_ack(&mut s, 10_000_000, 10);
        bbr_ack(&mut s, 20_000_000, 10);
        let prior = s.cwnd;
        // 11 s later an RTT above the windowed minimum: the window
        // expired, so PROBE_RTT cuts cwnd to the floor of 4 and
        // the expired sample replaces the minimum (Linux
        // `bbr_update_min_rtt`).
        let entry = 11_020_000_000u64;
        ack(&mut s, entry, 10, 20_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 4);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 20_000_000);
        // 250 ms after entry with inflight still above the floor:
        // the 200 ms is time *at* the floor, so no exit yet.
        ack(&mut s, entry + 250_000_000, 10, 20_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 4);
        // Inflight reaches the floor with a fresh minimum sample:
        // the done stamp starts now, so still PROBE_RTT.
        let floor = entry + 260_000_000;
        ack(&mut s, floor, 4, 9_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 9_000_000);
        // 199 ms at the floor: still probing.
        ack(
            &mut s,
            floor + BBR_PROBE_RTT_MODE_NS - 1_000_000,
            4,
            9_000_000,
        );
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::PROBE_RTT);
        // 200 ms at the floor: exit, prior cwnd restored (full
        // bandwidth was never reached, so back to STARTUP).
        ack(&mut s, floor + BBR_PROBE_RTT_MODE_NS, 4, 9_000_000);
        narf_kernel_test::kt_assert_eq!(s.bbr.mode, bbr_mode::STARTUP);
        narf_kernel_test::kt_assert!(s.cwnd >= prior);
        narf_kernel_test::kt_assert_eq!(s.bbr.min_rtt_ns, 9_000_000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/congestion", bbr_probe_rtt_on_min_rtt_expiry);

    fn bbr_loss_does_not_cut_cwnd() -> narf_kernel_test::TestResult {
        let mut s = CcState::new(1460);
        s.cwnd = 34;
        Bbr.on_loss(&mut s, LossEvent::FastRetransmit { snd_nxt: 100_000 });
        narf_kernel_test::kt_assert_eq!(s.cwnd, 34);
        narf_kernel_test::kt_assert_eq!(s.ssthresh, 34);
        narf_kernel_test::kt_assert!(s.in_recovery);
        // Recovery exit deflates to ssthresh, i.e. no cut either.
        s.clear_recovery_if_passed(100_000);
        narf_kernel_test::kt_assert_eq!(s.cwnd, 34);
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
