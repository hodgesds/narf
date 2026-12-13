// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/codel_impl.h, net/sched/sch_fq_codel.c,
// net/mac80211/tx.c (ieee80211_txq_setup_flows). See LICENSES.md.

//! Configurable bufferbloat handling for packet queues.
//!
//! A queue (the shared wireless TXQ today, an ethernet qdisc later) owns
//! flow classification, fairness (DRR) and packet storage. This crate owns
//! only the congestion decision at dequeue time: given the head packet's
//! sojourn time and the flow backlog, should it be sent, ECN-marked, or
//! dropped? That split mirrors Linux, where `fq` provides fairness and
//! `codel_impl.h` provides the per-flow AQM inside both `fq_codel` and
//! mac80211's TXQs.
//!
//! The default policy is fq_codel with mac80211's TXQ parameters
//! (target 20 ms, interval 100 ms, ECN on), so existing consumers keep
//! their behaviour until configured otherwise.
//!
//! # Suspend / resume
//!
//! AQM state is meaningless across a sleep: sojourn times include the
//! suspended interval, so a retained queue would look permanently
//! congested on resume and CoDel would drop/mark a burst. Consumers must
//! either purge queued frames on suspend (interface-down semantics, what
//! mac80211 does) or call [`BufferbloatPolicy::reset`] on every flow state
//! (and ideally rebase enqueue timestamps) before resuming dequeue.
//! `reset` alone still leaves stale timestamps: the first packet above
//! target only arms `first_above`, giving one interval of grace, but a
//! deep retained queue will enter dropping state one interval after
//! resume. Purging is the recommended default; the wifi power-management
//! lane owns that call per driver.

#![no_std]

/// What the queue should do with the head packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Dequeue and transmit.
    Send,
    /// Try to ECN-mark; transmit if marking succeeded, drop otherwise.
    MarkOrDrop,
    /// Drop without transmitting.
    Drop,
}

/// The head-of-flow facts a policy decides on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadSample {
    /// Monotonic clock, milliseconds.
    pub now_ms: u64,
    /// When the head packet was enqueued, same clock.
    pub enqueue_ms: u64,
    /// Bytes queued in this flow, including the head packet.
    pub backlog_bytes: usize,
}

impl HeadSample {
    /// Sojourn time of the head packet.
    pub fn delay_ms(&self) -> u64 {
        self.now_ms.saturating_sub(self.enqueue_ms)
    }
}

/// A bufferbloat strategy. One `State` per flow; the policy value itself
/// is shared by every flow in a queue and may be swapped at runtime
/// (the `tc qdisc replace` analogue) without touching queued packets.
pub trait BufferbloatPolicy {
    type State: Default;

    /// Decide the head packet's fate. Called once per dequeue attempt;
    /// on [`Action::Drop`]/failed mark the caller drops and calls again
    /// for the next head, so the control law can shed a burst.
    fn decide(&self, state: &mut Self::State, sample: &HeadSample) -> Action;

    /// The flow drained to empty.
    fn on_empty(&self, _state: &mut Self::State) {}

    /// Discard all congestion history (suspend/resume, interface reset,
    /// policy replacement).
    fn reset(&self, state: &mut Self::State) {
        *state = Self::State::default();
    }
}

/// CoDel parameters (`codel_params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodelParams {
    /// `target`: acceptable standing-queue delay.
    pub target_ms: u64,
    /// `interval`: delay must stay above target this long before dropping.
    pub interval_ms: u64,
    /// Low-backlog guard (`mtu`): never drop at or below this backlog.
    pub mtu: usize,
    /// `ecn`: mark instead of drop when the packet supports it.
    pub ecn: bool,
}

impl CodelParams {
    /// mac80211 TXQ parameters (`ieee80211_txq_setup_flows`).
    pub const MAC80211: Self = Self {
        target_ms: 20,
        interval_ms: 100,
        mtu: 1500,
        ecn: true,
    };

    /// `fq_codel` qdisc defaults (5 ms target, 100 ms interval, ECN on).
    pub const FQ_CODEL: Self = Self {
        target_ms: 5,
        interval_ms: 100,
        mtu: 1514,
        ecn: true,
    };
}

impl Default for CodelParams {
    fn default() -> Self {
        Self::MAC80211
    }
}

/// Per-flow CoDel state (`codel_vars`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodelState {
    first_above_ms: Option<u64>,
    dropping: bool,
    drop_next_ms: u64,
    count: u32,
    lastcount: u32,
}

impl CodelState {
    /// The flow drained to empty: leave dropping state, keep the
    /// control-law history for a quick restart.
    pub fn on_empty(&mut self) {
        self.dropping = false;
        self.first_above_ms = None;
    }
}

/// The configurable strategy set. An enum (not `dyn`) so queues stay
/// allocation-free and the choice is a plain config value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// fq_codel-style CoDel per flow; fairness stays with the queue's DRR.
    FqCodel(CodelParams),
    /// No AQM: dequeue unconditionally. Bufferbloat is bounded only by
    /// the queue's packet/memory limits and its overlimit drop. This is
    /// the pre-AQM behaviour, kept for comparison and for links where
    /// hardware queueing already bounds delay.
    TailDrop,
}

impl Default for Policy {
    fn default() -> Self {
        Policy::FqCodel(CodelParams::MAC80211)
    }
}

impl Policy {
    /// Parse a config value, e.g. from TOML boot config or a future
    /// per-interface sysfs knob:
    ///
    /// - `fq_codel` / `fq_codel:target=5,interval=100,mtu=1514,ecn=on`
    /// - `mac80211` (fq_codel with mac80211 TXQ parameters)
    /// - `tail_drop`
    ///
    /// Unknown names/keys and malformed values are errors, never a
    /// silent fallback.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let (name, params) = match text.split_once(':') {
            Some((name, params)) => (name, Some(params)),
            None => (text, None),
        };
        match name {
            "tail_drop" => {
                if params.is_some() {
                    return Err(ParseError::UnexpectedParams);
                }
                Ok(Policy::TailDrop)
            }
            "fq_codel" | "mac80211" => {
                let mut codel = if name == "mac80211" {
                    CodelParams::MAC80211
                } else {
                    CodelParams::FQ_CODEL
                };
                if let Some(params) = params {
                    for pair in params.split(',') {
                        let (key, value) = pair.split_once('=').ok_or(ParseError::Malformed)?;
                        match key {
                            "target" => codel.target_ms = parse_u64(value)?,
                            "interval" => codel.interval_ms = parse_u64(value)?,
                            "mtu" => {
                                codel.mtu = usize::try_from(parse_u64(value)?)
                                    .map_err(|_| ParseError::Malformed)?;
                            }
                            "ecn" => {
                                codel.ecn = match value {
                                    "on" | "true" | "1" => true,
                                    "off" | "false" | "0" => false,
                                    _ => return Err(ParseError::Malformed),
                                };
                            }
                            _ => return Err(ParseError::UnknownKey),
                        }
                    }
                }
                if codel.interval_ms == 0 {
                    return Err(ParseError::Malformed);
                }
                Ok(Policy::FqCodel(codel))
            }
            _ => Err(ParseError::UnknownPolicy),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    UnknownPolicy,
    UnknownKey,
    UnexpectedParams,
    Malformed,
}

fn parse_u64(text: &str) -> Result<u64, ParseError> {
    if text.is_empty() {
        return Err(ParseError::Malformed);
    }
    let mut value: u64 = 0;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return Err(ParseError::Malformed);
        }
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(byte - b'0')))
            .ok_or(ParseError::Malformed)?;
    }
    Ok(value)
}

impl BufferbloatPolicy for Policy {
    type State = CodelState;

    fn decide(&self, state: &mut CodelState, sample: &HeadSample) -> Action {
        match self {
            Policy::TailDrop => Action::Send,
            Policy::FqCodel(params) => codel_decide(params, state, sample),
        }
    }

    fn on_empty(&self, state: &mut CodelState) {
        state.on_empty();
    }
}

/// Port of the decisions in Linux's `codel_dequeue`, millisecond clock.
fn codel_decide(params: &CodelParams, state: &mut CodelState, sample: &HeadSample) -> Action {
    let now_ms = sample.now_ms;
    let should_drop = if sample.delay_ms() < params.target_ms || sample.backlog_bytes <= params.mtu
    {
        state.first_above_ms = None;
        false
    } else {
        match state.first_above_ms {
            None => {
                state.first_above_ms = Some(now_ms.saturating_add(params.interval_ms));
                false
            }
            // `codel_time_after`, not after-or-equal: the queue must stay
            // above target for the whole interval.
            Some(at) => now_ms > at,
        }
    };

    let mark_or_drop = if params.ecn {
        Action::MarkOrDrop
    } else {
        Action::Drop
    };

    if state.dropping {
        if !should_drop {
            state.dropping = false;
            return Action::Send;
        }
        if now_ms < state.drop_next_ms {
            return Action::Send;
        }
        state.count = state.count.saturating_add(1);
        state.drop_next_ms = control_law(state.drop_next_ms, params.interval_ms, state.count);
        return mark_or_drop;
    }

    if !should_drop {
        return Action::Send;
    }

    // Start (or quickly restart) the control law at the first packet
    // above target, as `codel_dequeue` does.
    let delta = state.count.saturating_sub(state.lastcount);
    if delta <= 1
        || now_ms.saturating_sub(state.drop_next_ms) >= params.interval_ms.saturating_mul(16)
    {
        state.count = 1;
    } else {
        state.count = delta;
    }
    state.lastcount = state.count;
    state.dropping = true;
    state.drop_next_ms = control_law(now_ms, params.interval_ms, state.count);
    mark_or_drop
}

fn control_law(at_ms: u64, interval_ms: u64, count: u32) -> u64 {
    at_ms.saturating_add(interval_ms / u64::from(integer_sqrt(count.max(1))))
}

fn integer_sqrt(n: u32) -> u32 {
    let mut op = n;
    let mut res = 0u32;
    let mut one = 1u32 << 30;
    while one > op {
        one >>= 2;
    }
    while one != 0 {
        let trial = res.saturating_add(one);
        if op >= trial {
            op = op.saturating_sub(trial);
            res = res.saturating_add(one << 1);
        }
        res >>= 1;
        one >>= 2;
    }
    res.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(now_ms: u64, enqueue_ms: u64, backlog_bytes: usize) -> HeadSample {
        HeadSample {
            now_ms,
            enqueue_ms,
            backlog_bytes,
        }
    }

    #[test]
    fn default_is_mac80211_fq_codel() {
        assert_eq!(Policy::default(), Policy::FqCodel(CodelParams::MAC80211));
    }

    #[test]
    fn tail_drop_always_sends() {
        let policy = Policy::TailDrop;
        let mut state = CodelState::default();
        assert_eq!(
            policy.decide(&mut state, &sample(10_000, 0, 1 << 20)),
            Action::Send
        );
    }

    #[test]
    fn codel_sends_below_target_and_low_backlog() {
        let policy = Policy::default();
        let mut state = CodelState::default();
        // Delay under the 20 ms target.
        assert_eq!(
            policy.decide(&mut state, &sample(19, 0, 9000)),
            Action::Send
        );
        // Delay over target but backlog at the MTU guard.
        assert_eq!(
            policy.decide(&mut state, &sample(500, 0, 1500)),
            Action::Send
        );
    }

    #[test]
    fn codel_marks_after_interval_above_target() {
        let policy = Policy::default();
        let mut state = CodelState::default();
        // First above-target sample arms first_above, still sends.
        assert_eq!(
            policy.decide(&mut state, &sample(100, 0, 9000)),
            Action::Send
        );
        // Exactly at first_above (200) is not yet dropping.
        assert_eq!(
            policy.decide(&mut state, &sample(200, 0, 9000)),
            Action::Send
        );
        // Past it: ECN on, so mark-or-drop.
        assert_eq!(
            policy.decide(&mut state, &sample(201, 0, 9000)),
            Action::MarkOrDrop
        );
    }

    #[test]
    fn codel_without_ecn_drops() {
        let policy = Policy::parse("fq_codel:ecn=off").unwrap();
        let mut state = CodelState::default();
        assert_eq!(
            policy.decide(&mut state, &sample(100, 0, 9000)),
            Action::Send
        );
        assert_eq!(
            policy.decide(&mut state, &sample(500, 0, 9000)),
            Action::Drop
        );
    }

    #[test]
    fn reset_clears_dropping_state() {
        let policy = Policy::default();
        let mut state = CodelState::default();
        policy.decide(&mut state, &sample(100, 0, 9000));
        assert_eq!(
            policy.decide(&mut state, &sample(500, 0, 9000)),
            Action::MarkOrDrop
        );
        policy.reset(&mut state);
        // After reset (resume), the stale head only re-arms first_above.
        assert_eq!(
            policy.decide(&mut state, &sample(600, 0, 9000)),
            Action::Send
        );
    }

    #[test]
    fn parse_forms() {
        assert_eq!(Policy::parse("tail_drop"), Ok(Policy::TailDrop));
        assert_eq!(
            Policy::parse("mac80211"),
            Ok(Policy::FqCodel(CodelParams::MAC80211))
        );
        assert_eq!(
            Policy::parse("fq_codel"),
            Ok(Policy::FqCodel(CodelParams::FQ_CODEL))
        );
        assert_eq!(
            Policy::parse("fq_codel:target=5,interval=50,mtu=9000,ecn=off"),
            Ok(Policy::FqCodel(CodelParams {
                target_ms: 5,
                interval_ms: 50,
                mtu: 9000,
                ecn: false,
            }))
        );
        assert_eq!(Policy::parse("cake"), Err(ParseError::UnknownPolicy));
        assert_eq!(
            Policy::parse("fq_codel:bogus=1"),
            Err(ParseError::UnknownKey)
        );
        assert_eq!(
            Policy::parse("fq_codel:target=x"),
            Err(ParseError::Malformed)
        );
        assert_eq!(
            Policy::parse("tail_drop:target=5"),
            Err(ParseError::UnexpectedParams)
        );
    }
}
