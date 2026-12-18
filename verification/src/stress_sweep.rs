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
// ── Whole-remainder consolidation (#659) ───────────────────────────
//
// The baseline sweep and the Linux control ran clean, the KASAN
// boot crash behind the rotation was fixed, and the sweep
// verdict/coverage modules landed. The programme remainder is
// the policy layer the tracker states: which stressor families
// the expanded sweep must cover, when a finding is promoted to
// its own issue, when the nightly KASAN job may fail the build
// instead of warning, and when the tracker itself may close.
// Running the sweeps stays a CI/hardware activity; this section
// only decides what their results mean.

/// Whether a stressor result becomes its own tracked issue, per
/// the programme policy: every crash, hang, KASAN catch, or
/// verify failure is promoted with a minimized reproducer; a
/// pass or an expected skip is not.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FindingPromotion {
    PromoteToIssue,
    RecordOnly,
}

/// Stressor outcome classes the policy distinguishes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SweepOutcome {
    Pass,
    ExpectedSkip,
    VerifyFailure,
    Hang,
    Crash,
    KasanCatch,
    /// Fails on NARF, passes the identical Linux control: a bug
    /// until proven otherwise.
    LinuxControlDivergence,
    /// Fails identically on the Linux control: an emulation or
    /// harness artifact, not a NARF finding.
    LinuxControlSameFailure,
}

/// Decide promotion for one stressor outcome.
pub fn finding_promotion(outcome: SweepOutcome) -> FindingPromotion {
    match outcome {
        SweepOutcome::Pass | SweepOutcome::ExpectedSkip | SweepOutcome::LinuxControlSameFailure => {
            FindingPromotion::RecordOnly
        }
        SweepOutcome::VerifyFailure
        | SweepOutcome::Hang
        | SweepOutcome::Crash
        | SweepOutcome::KasanCatch
        | SweepOutcome::LinuxControlDivergence => FindingPromotion::PromoteToIssue,
    }
}

/// Expanded-sweep coverage requirement: the wider core-API
/// families the tracker names beyond the baseline matrix.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExpandedFamily {
    Futex,
    EpollEventfdTimerfdSignalfd,
    DupFcntl,
    SendfileSplice,
    SysvIpc,
    SignalsTimers,
    FilesystemChurn,
}

/// All expanded families, in tracker order.
pub const EXPANDED_FAMILIES: [ExpandedFamily; 7] = [
    ExpandedFamily::Futex,
    ExpandedFamily::EpollEventfdTimerfdSignalfd,
    ExpandedFamily::DupFcntl,
    ExpandedFamily::SendfileSplice,
    ExpandedFamily::SysvIpc,
    ExpandedFamily::SignalsTimers,
    ExpandedFamily::FilesystemChurn,
];

/// Whether the expanded sweep covers every required family,
/// given a bitmask over `EXPANDED_FAMILIES` indices.
pub fn expanded_coverage_complete(covered_mask: u32) -> bool {
    let required = (1u32 << EXPANDED_FAMILIES.len()) - 1;
    covered_mask & required == required
}

/// Nightly KASAN job gating: findings were warning-only while
/// the KASAN kernel could not boot; once the rotation completes
/// a full sweep cleanly, a dead guest or a finding fails the job
/// instead of warning.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KasanJobGate {
    WarningOnly,
    FailOnFinding,
}

/// Decide the KASAN job gate from rotation health.
pub fn kasan_job_gate(
    kasan_boots: bool,
    full_sweep_completed: bool,
    completion_asserted: bool,
) -> KasanJobGate {
    if kasan_boots && full_sweep_completed && completion_asserted {
        KasanJobGate::FailOnFinding
    } else {
        KasanJobGate::WarningOnly
    }
}

/// Tracker closure rule: #659 stays open as the index until the
/// hit list is empty and sweeps run clean at correctness
/// settings, with the Linux control run and expanded coverage.
pub fn stress_tracker_may_close(
    open_findings: u32,
    correctness_sweep_clean: bool,
    linux_control_run: bool,
    expanded_mask: u32,
    kasan_gate: KasanJobGate,
) -> bool {
    open_findings == 0
        && correctness_sweep_clean
        && linux_control_run
        && expanded_coverage_complete(expanded_mask)
        && kasan_gate == KasanJobGate::FailOnFinding
}

/// Correctness-settings admission for a sweep run: `--verify`,
/// minutes per stressor, combined-pressure as well as isolated,
/// KASAN in rotation. A performance-settings run asserts nothing
/// and cannot close programme items.
pub fn sweep_is_correctness_grade(
    verify: bool,
    seconds_per_stressor: u32,
    combined_pressure: bool,
    kasan_in_rotation: bool,
) -> bool {
    verify && seconds_per_stressor >= 60 && combined_pressure && kasan_in_rotation
}

#[cfg(test)]
mod lane9_stress_remainder_tests {
    use super::*;

    #[test]
    fn promotion_policy() {
        assert_eq!(
            finding_promotion(SweepOutcome::Crash),
            FindingPromotion::PromoteToIssue
        );
        assert_eq!(
            finding_promotion(SweepOutcome::LinuxControlDivergence),
            FindingPromotion::PromoteToIssue
        );
        assert_eq!(
            finding_promotion(SweepOutcome::LinuxControlSameFailure),
            FindingPromotion::RecordOnly
        );
        assert_eq!(
            finding_promotion(SweepOutcome::Pass),
            FindingPromotion::RecordOnly
        );
    }

    #[test]
    fn coverage_gate_and_closure() {
        assert!(expanded_coverage_complete(0b111_1111));
        assert!(!expanded_coverage_complete(0b111_1110));
        assert_eq!(
            kasan_job_gate(true, true, true),
            KasanJobGate::FailOnFinding
        );
        assert_eq!(kasan_job_gate(true, false, true), KasanJobGate::WarningOnly);
        assert!(stress_tracker_may_close(
            0,
            true,
            true,
            0b111_1111,
            KasanJobGate::FailOnFinding
        ));
        assert!(!stress_tracker_may_close(
            1,
            true,
            true,
            0b111_1111,
            KasanJobGate::FailOnFinding
        ));
        assert!(sweep_is_correctness_grade(true, 120, true, true));
        assert!(!sweep_is_correctness_grade(false, 10, false, false));
    }
}
