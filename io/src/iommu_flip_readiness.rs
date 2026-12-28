// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IOMMU default-flip readiness ledger (#4014/#4015/#4016).
//!
//! Linux defaults to translated DMA domains; passthrough is
//! the opt-in. NARF adopted that polarity in #5403
//! (translated by default, outcome stated in
//! `per_domain_opt_in()`; DMA entry has since become fail-closed,
//! `Blocked`); this ledger predates the flip, is
//! not wired into the boot path, and records the prerequisites
//! as they stood. It made the flip decision auditable: every
//! prerequisite the three remainder issues name is one input,
//! and the verdict is the exact set of unmet prerequisites,
//! so "are we ready?" is a value the boot log and the PR
//! discussion can quote instead of a vibe.
//!
//! Prerequisites, from the issues:
//! * #4014: blocking entries for unattached requesters in
//!   PerDomain (landed: `block_unattached` at mode entry), and
//!   the perf measurement on real hardware (virtio-net/NVMe
//!   baseline vs translated) — Daniel's bar, not yet run.
//! * #4015: driver migration off unscoped allocation (bulk
//!   remainder; unscoped sites fail loudly in PerDomain, so
//!   the count must reach zero for boot-critical drivers
//!   before the flip, or the flip breaks boot by design).
//! * #4016: group-shared default domains (landed), SMMUv3
//!   backend (landed, stage-2), SMMU event reporting
//!   ([`crate::smmuv3_event`]).

/// Inputs to the readiness verdict. Counts are census values
/// supplied by the caller; this module invents none of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlipInputs {
    /// Blocking entries confirmed programmed for unattached
    /// requesters on every active backend (AMD-Vi, VT-d,
    /// SMMUv3 abort STEs).
    pub blocking_confirmed: bool,
    /// Group-shared default domains in force (ACS-alias
    /// functions share one page table).
    pub group_domains: bool,
    /// SMMUv3 event queue drained/reported on aarch64.
    pub smmu_events_reported: bool,
    /// Boot-critical drivers still on unscoped/physical DMA.
    /// Must be zero: under translated-by-default they fail
    /// allocation, and a boot disk failing is not a soft error.
    pub unscoped_boot_critical: u32,
    /// Non-boot-critical drivers still unscoped. Non-zero is
    /// survivable (they fail loudly, device absent) but must
    /// be a named, accepted set — recorded, not hidden.
    pub unscoped_other: u32,
    /// Translated-vs-identity perf measured on real hardware
    /// against Daniel's #1286 bar.
    pub perf_measured: bool,
    /// Daniel's scope/perf call recorded (malicious-device in
    /// scope, throughput bar). Without it the flip does not
    /// happen regardless of the technical inputs.
    pub daniel_call_recorded: bool,
}

/// One unmet prerequisite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlipBlocker {
    /// Blocking entries not confirmed on all backends.
    BlockingUnconfirmed,
    /// Default domains not group-shared.
    GroupDomainsMissing,
    /// SMMU faults would abort silently.
    SmmuEventsSilent,
    /// Boot-critical unscoped DMA remains.
    BootCriticalUnscoped,
    /// Perf bar unmeasured.
    PerfUnmeasured,
    /// Daniel's call not recorded.
    DanielCallOwed,
}

/// Readiness verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlipVerdict {
    /// Every prerequisite met; flip is a one-line default
    /// change plus the boot-log line.
    Ready,
    /// Flip would break boot or silently weaken isolation.
    Blocked,
}

impl FlipInputs {
    /// Every unmet prerequisite, in issue order. Empty means
    /// [`FlipVerdict::Ready`]. `unscoped_other` never blocks by
    /// itself — those drivers fail loudly and device-absent is
    /// an acceptable, named outcome — but it is carried in the
    /// inputs so the acceptance is explicit.
    pub fn blockers(&self) -> [Option<FlipBlocker>; 6] {
        [
            (!self.blocking_confirmed).then_some(FlipBlocker::BlockingUnconfirmed),
            (!self.group_domains).then_some(FlipBlocker::GroupDomainsMissing),
            (!self.smmu_events_reported).then_some(FlipBlocker::SmmuEventsSilent),
            (self.unscoped_boot_critical > 0).then_some(FlipBlocker::BootCriticalUnscoped),
            (!self.perf_measured).then_some(FlipBlocker::PerfUnmeasured),
            (!self.daniel_call_recorded).then_some(FlipBlocker::DanielCallOwed),
        ]
    }

    /// The verdict.
    pub fn verdict(&self) -> FlipVerdict {
        if self.blockers().iter().all(Option::is_none) {
            FlipVerdict::Ready
        } else {
            FlipVerdict::Blocked
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> FlipInputs {
        FlipInputs {
            blocking_confirmed: true,
            group_domains: true,
            smmu_events_reported: true,
            unscoped_boot_critical: 0,
            unscoped_other: 3,
            perf_measured: true,
            daniel_call_recorded: true,
        }
    }

    #[test]
    fn all_prerequisites_met_is_ready() {
        assert_eq!(ready().verdict(), FlipVerdict::Ready);
    }

    #[test]
    fn boot_critical_unscoped_blocks_alone() {
        let mut inputs = ready();
        inputs.unscoped_boot_critical = 1;
        assert_eq!(inputs.verdict(), FlipVerdict::Blocked);
        assert!(inputs
            .blockers()
            .contains(&Some(FlipBlocker::BootCriticalUnscoped)));
    }

    #[test]
    fn daniel_call_gates_even_when_technical_inputs_pass() {
        let mut inputs = ready();
        inputs.daniel_call_recorded = false;
        assert_eq!(inputs.verdict(), FlipVerdict::Blocked);
    }

    #[test]
    fn default_inputs_name_every_blocker() {
        let blockers = FlipInputs::default().blockers();
        assert!(blockers.iter().all(Option::is_some));
    }
}
