// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Stress-sweep verdict aggregation (issue #659).
//!
//! The nightly stress-ng sweep is non-blocking today, so its
//! findings surface only as warnings. This module is the decision
//! the promotion to tracked issues needs: given one outcome per
//! stressor, decide whether the sweep passed, failed (and which
//! stressor to file first), or never actually ran to completion.
//! A sweep with unrun stressors must not read as green.

/// Outcome of one stressor in a correctness sweep.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StressorOutcome {
    /// Ran to completion with `--verify` clean.
    Passed,
    /// Ran and reported a verification failure.
    VerifyFailed,
    /// Guest crashed or panicked during the stressor.
    Crashed,
    /// Stressor hung past its deadline.
    Hung,
    /// KASAN reported during the stressor.
    KasanCatch,
    /// Never dispatched (sweep aborted earlier, image missing).
    NotRun,
}

impl StressorOutcome {
    /// Whether this outcome is a finding that must become its
    /// own tracked issue under the #659 policy.
    pub fn is_finding(&self) -> bool {
        matches!(
            self,
            Self::VerifyFailed | Self::Crashed | Self::Hung | Self::KasanCatch
        )
    }
}

/// Whole-sweep verdict.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SweepVerdict {
    /// Every stressor ran and passed.
    Clean,
    /// At least one finding; index of the first failing
    /// stressor, which is the one to minimize and file first.
    Failed { first_finding: usize, findings: u32 },
    /// No findings, but some stressors never ran: the sweep
    /// proves nothing about them and must not read as green.
    Incomplete { not_run: u32 },
    /// No stressors at all: a configuration error, not a pass.
    Empty,
}

/// Aggregate per-stressor outcomes into the sweep verdict.
/// Findings dominate incompleteness: a crash plus unrun
/// stressors is a failure first, because the crash is the
/// actionable signal.
pub fn sweep_verdict(outcomes: &[StressorOutcome]) -> SweepVerdict {
    if outcomes.is_empty() {
        return SweepVerdict::Empty;
    }
    let mut first_finding = None;
    let mut findings = 0u32;
    let mut not_run = 0u32;
    for (i, outcome) in outcomes.iter().enumerate() {
        if outcome.is_finding() {
            findings += 1;
            if first_finding.is_none() {
                first_finding = Some(i);
            }
        } else if *outcome == StressorOutcome::NotRun {
            not_run += 1;
        }
    }
    if let Some(first) = first_finding {
        SweepVerdict::Failed {
            first_finding: first,
            findings,
        }
    } else if not_run > 0 {
        SweepVerdict::Incomplete { not_run }
    } else {
        SweepVerdict::Clean
    }
}

/// Whether the sweep may gate anything (merge, release, Stage 5
/// bring-up). Only a fully-run clean sweep gates; incomplete
/// and empty sweeps are explicitly not evidence.
pub fn sweep_gates(verdict: SweepVerdict) -> bool {
    verdict == SweepVerdict::Clean
}

#[cfg(test)]
mod tests {
    use super::*;
    use StressorOutcome::*;

    #[test]
    fn clean_only_when_all_ran_and_passed() {
        assert_eq!(sweep_verdict(&[Passed, Passed]), SweepVerdict::Clean);
        assert!(sweep_gates(SweepVerdict::Clean));
        assert_eq!(
            sweep_verdict(&[Passed, NotRun]),
            SweepVerdict::Incomplete { not_run: 1 }
        );
        assert!(!sweep_gates(SweepVerdict::Incomplete { not_run: 1 }));
        assert_eq!(sweep_verdict(&[]), SweepVerdict::Empty);
    }

    #[test]
    fn findings_dominate_and_name_first() {
        let v = sweep_verdict(&[Passed, Hung, NotRun, KasanCatch]);
        assert_eq!(
            v,
            SweepVerdict::Failed {
                first_finding: 1,
                findings: 2
            }
        );
        assert!(!sweep_gates(v));
    }

    #[test]
    fn every_failure_shape_is_a_finding() {
        for o in [VerifyFailed, Crashed, Hung, KasanCatch] {
            assert!(o.is_finding());
        }
        assert!(!Passed.is_finding() && !NotRun.is_finding());
    }
}
