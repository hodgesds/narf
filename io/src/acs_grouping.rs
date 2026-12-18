// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACS-aware IOMMU grouping decision (#4016 whole-issue).
//!
//! Whether two functions may sit in different IOMMU groups
//! depends on PCIe ACS: without source validation, translation
//! blocking, and P2P redirect on the path to the root complex,
//! functions can alias each other's requester IDs and must
//! share a group (Linux `pci_acs_path_enabled`). This module is
//! that decision over per-bridge ACS facts, plus the alias
//! requester-ID rule for multi-function devices.

/// ACS capability facts for one bridge on the path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcsFacts {
    /// ACS capability present.
    pub present: bool,
    /// Source validation enabled.
    pub source_validation: bool,
    /// Translation blocking enabled.
    pub translation_blocking: bool,
    /// P2P request redirect enabled.
    pub p2p_redirect: bool,
    /// P2P completion redirect enabled.
    pub p2p_completion_redirect: bool,
    /// Upstream forwarding enabled.
    pub upstream_forwarding: bool,
}

impl AcsFacts {
    /// Does this bridge isolate functions below it? Linux
    /// requires SV + TB + RR + CR for the ACS path check.
    pub const fn isolates(&self) -> bool {
        self.present
            && self.source_validation
            && self.translation_blocking
            && self.p2p_redirect
            && self.p2p_completion_redirect
    }
}

/// May functions below this bridge path be in separate groups?
/// Every bridge on the path must isolate; one non-isolating
/// bridge aliases everything below it into one group.
pub fn path_isolates(bridges: &[AcsFacts]) -> bool {
    bridges.iter().all(|b| b.isolates())
}

/// Grouping verdict for a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grouping {
    /// Function gets its own group.
    OwnGroup,
    /// Function shares the group of its alias/parent.
    SharedWithParent,
}

/// Decide grouping from the bridge path and whether the device
/// is a multi-function device whose functions alias (some
/// devices present one requester ID for all functions).
pub fn grouping(bridges: &[AcsFacts], functions_alias: bool) -> Grouping {
    if functions_alias || !path_isolates(bridges) {
        Grouping::SharedWithParent
    } else {
        Grouping::OwnGroup
    }
}

/// The requester ID the IOMMU sees for a function: aliased
/// devices present function 0's ID for every function.
pub fn effective_requester_id(bdf: u16, functions_alias: bool) -> u16 {
    if functions_alias {
        bdf & !0x07
    } else {
        bdf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolating() -> AcsFacts {
        AcsFacts {
            present: true,
            source_validation: true,
            translation_blocking: true,
            p2p_redirect: true,
            p2p_completion_redirect: true,
            upstream_forwarding: false,
        }
    }

    #[test]
    fn acs_path_decision() {
        assert!(path_isolates(&[isolating(), isolating()]));
        let mut weak = isolating();
        weak.p2p_redirect = false;
        assert!(!path_isolates(&[isolating(), weak]));
        assert!(!path_isolates(&[AcsFacts::default()]));
        assert!(path_isolates(&[]), "root-complex function");
    }

    #[test]
    fn grouping_and_alias() {
        assert_eq!(grouping(&[isolating()], false), Grouping::OwnGroup);
        assert_eq!(grouping(&[isolating()], true), Grouping::SharedWithParent);
        assert_eq!(
            grouping(&[AcsFacts::default()], false),
            Grouping::SharedWithParent
        );
        assert_eq!(effective_requester_id(0x0103, true), 0x0100);
        assert_eq!(effective_requester_id(0x0103, false), 0x0103);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_acs_grouping() -> TestResult {
        if grouping(&[AcsFacts::default()], false) != Grouping::SharedWithParent {
            return TestResult::Fail("ACS grouping wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("io/iommu", smoke_acs_grouping);
}
