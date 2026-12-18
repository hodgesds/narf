// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Match result classification (issue #921).
//!
//! No enroll/capture/match consumer exists anywhere; the
//! kernel is transport-only by design. What the kernel side
//! can pin now is the decision shape a consumer receives:
//! match quality, retryability, and lockout accounting, so
//! vendor status codes never leak upward uninterpreted.

/// Classified match outcome.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MatchOutcome {
    /// Matched an enrolled template; `score` is the vendor
    /// match score normalised to 0..=1000.
    Match { template: u32, score: u32 },
    /// Capture succeeded, no template matched.
    NoMatch,
    /// Capture failed in a way a retry can fix (partial
    /// placement, wet/dry finger, motion).
    RetryableCapture,
    /// Sensor error: transport or device fault, not the user.
    SensorError,
}

/// Minimum normalised score accepted as a match. Below this a
/// vendor "match" is reported as NoMatch: the threshold is a
/// policy decision and lives here, not in vendor firmware.
pub const MATCH_SCORE_THRESHOLD: u32 = 600;

/// Classify a raw vendor result. `matched_template` is `None`
/// when the sensor reported no match; `capture_ok` separates
/// no-match from retryable capture failure.
pub fn classify(
    capture_ok: bool,
    matched_template: Option<u32>,
    score: u32,
    sensor_error: bool,
) -> MatchOutcome {
    if sensor_error {
        return MatchOutcome::SensorError;
    }
    if !capture_ok {
        return MatchOutcome::RetryableCapture;
    }
    match matched_template {
        Some(template) if score >= MATCH_SCORE_THRESHOLD => MatchOutcome::Match {
            template,
            score: score.min(1000),
        },
        _ => MatchOutcome::NoMatch,
    }
}

/// Attempt accounting with lockout: consecutive no-matches
/// lock matching for a cooldown; retryable captures and
/// sensor errors do not count against the user.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AttemptAccount {
    pub consecutive_no_match: u32,
    pub locked_until_ms: u64,
}

pub const MAX_CONSECUTIVE_NO_MATCH: u32 = 5;
pub const LOCKOUT_MS: u64 = 30_000;

impl AttemptAccount {
    pub fn record(&mut self, outcome: MatchOutcome, now_ms: u64) {
        match outcome {
            MatchOutcome::Match { .. } => {
                self.consecutive_no_match = 0;
                self.locked_until_ms = 0;
            }
            MatchOutcome::NoMatch => {
                self.consecutive_no_match = self.consecutive_no_match.saturating_add(1);
                if self.consecutive_no_match >= MAX_CONSECUTIVE_NO_MATCH {
                    self.locked_until_ms = now_ms.saturating_add(LOCKOUT_MS);
                    self.consecutive_no_match = 0;
                }
            }
            MatchOutcome::RetryableCapture | MatchOutcome::SensorError => {}
        }
    }

    pub fn is_locked(&self, now_ms: u64) -> bool {
        now_ms < self.locked_until_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_threshold() {
        assert_eq!(
            classify(true, Some(2), 800, false),
            MatchOutcome::Match {
                template: 2,
                score: 800
            }
        );
        assert_eq!(classify(true, Some(2), 599, false), MatchOutcome::NoMatch);
        assert_eq!(classify(true, None, 0, false), MatchOutcome::NoMatch);
        assert_eq!(
            classify(false, None, 0, false),
            MatchOutcome::RetryableCapture
        );
        assert_eq!(
            classify(true, Some(1), 900, true),
            MatchOutcome::SensorError
        );
    }

    #[test]
    fn lockout_after_repeated_no_match() {
        let mut a = AttemptAccount::default();
        for i in 0..MAX_CONSECUTIVE_NO_MATCH {
            a.record(MatchOutcome::RetryableCapture, i as u64);
            a.record(MatchOutcome::NoMatch, 1000);
        }
        assert!(a.is_locked(1000));
        assert!(a.is_locked(1000 + LOCKOUT_MS - 1));
        assert!(!a.is_locked(1000 + LOCKOUT_MS));
        a.record(
            MatchOutcome::Match {
                template: 0,
                score: 900,
            },
            2000,
        );
        assert!(!a.is_locked(2000));
    }
}
