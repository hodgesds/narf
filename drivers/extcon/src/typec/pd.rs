// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Power Delivery bridge — adapts `narf_usbpd` types for the
//! Type-C connector class.
//!
//! The actual PD state machine lives in `narf_usbpd::tcpm` and the
//! driver-level TCPM port is in `narf_drivers_usbpd::tcpm`.  This
//! file is the *seam*: it re-exports the PD types that the extcon
//! Type-C class needs and provides helpers to map PD role
//! negotiations to the `PowerRole` / `DataRole` enums in
//! `typec/mod.rs`.
//!
//! Rule: this module must NOT import `narf_drivers_usbpd` — the
//! driver crate creates a one-way dependency on us, not the other
//! way around.  We only touch `narf_usbpd` (the spec-level crate).
//!
//! Linux ref: `drivers/usb/typec/pd.c` — a thin wrapper that
//! translates PD message events into typec class calls
//! (`typec_set_pwr_role`, `typec_set_data_role`).

// Re-export the PD message types for consumers of this module.
pub use narf_usbpd::message::{DataRole as PdDataRole, PowerRole as PdPowerRole};
pub use narf_usbpd::tcpc::CcStatus;

use super::{DataRole, PowerRole};

/// Map a USB-PD power role (from the message layer) to the Type-C
/// class power role.
///
/// Linux ref: `tcpm.c::tcpm_set_pwr_role()` → `typec_set_pwr_role()`.
pub fn map_power_role(pd: PdPowerRole) -> PowerRole {
    match pd {
        PdPowerRole::Source => PowerRole::Source,
        PdPowerRole::Sink => PowerRole::Sink,
    }
}

/// Map a USB-PD data role (from the message layer) to the Type-C
/// class data role.
///
/// Linux ref: `tcpm.c::tcpm_set_data_role()` → `typec_set_data_role()`.
pub fn map_data_role(pd: PdDataRole) -> DataRole {
    match pd {
        PdDataRole::Dfp => DataRole::Host,
        PdDataRole::Ufp => DataRole::Device,
    }
}

/// PD revision negotiation in tenths (20, 30, 31): an unknown partner
/// revision falls back to 2.0 as Linux does, structured VDMs require a
/// negotiated 3.0-or-better link, and the negotiated revision is the lower
/// of the two ends. Cable revision does not raise the port-to-port
/// revision.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdRevisionInput {
    /// local rev x10.
    pub local_rev_x10: u32,
    /// partner rev x10.
    pub partner_rev_x10: u32,
    /// cable rev x10.
    pub cable_rev_x10: u32,
    /// structured vdm.
    pub structured_vdm: bool,
}

/// Outcome of the revision negotiation decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdRevisionDecision {
    /// UseRev20.
    UseRev20,
    /// UseRev30.
    UseRev30,
    /// UseRev31.
    UseRev31,
    /// RefuseVdmNeedsRev3.
    RefuseVdmNeedsRev3,
    /// RefuseLocalRev.
    RefuseLocalRev,
}

/// Decide the pd revision outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_pd_revision(input: PdRevisionInput) -> PdRevisionDecision {
    if input.local_rev_x10 < 20 {
        return PdRevisionDecision::RefuseLocalRev;
    }
    if input.structured_vdm && (input.local_rev_x10 < 30 || input.partner_rev_x10 < 30) {
        return PdRevisionDecision::RefuseVdmNeedsRev3;
    }
    if input.local_rev_x10 >= 31 && input.partner_rev_x10 >= 31 {
        return PdRevisionDecision::UseRev31;
    }
    if input.local_rev_x10 >= 30 && input.partner_rev_x10 >= 30 {
        return PdRevisionDecision::UseRev30;
    }
    PdRevisionDecision::UseRev20
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn pd_revision_decision_code(decision: PdRevisionDecision) -> u32 {
    match decision {
        PdRevisionDecision::UseRev20 => 0,
        PdRevisionDecision::UseRev30 => 1,
        PdRevisionDecision::UseRev31 => 2,
        PdRevisionDecision::RefuseVdmNeedsRev3 => 3,
        PdRevisionDecision::RefuseLocalRev => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn pd_revision_is_refusal(decision: PdRevisionDecision) -> bool {
    matches!(
        decision,
        PdRevisionDecision::RefuseVdmNeedsRev3 | PdRevisionDecision::RefuseLocalRev
    )
}

#[cfg(test)]
mod pd_revision_wave3700_tests {
    use super::*;

    #[test]
    fn pd_revision_decision_table() {
        assert_eq!(
            decide_pd_revision(PdRevisionInput {
                local_rev_x10: 10,
                partner_rev_x10: 30,
                cable_rev_x10: 30,
                structured_vdm: false
            }),
            PdRevisionDecision::RefuseLocalRev
        );
        assert_eq!(
            decide_pd_revision(PdRevisionInput {
                local_rev_x10: 30,
                partner_rev_x10: 20,
                cable_rev_x10: 30,
                structured_vdm: true
            }),
            PdRevisionDecision::RefuseVdmNeedsRev3
        );
        assert_eq!(
            decide_pd_revision(PdRevisionInput {
                local_rev_x10: 31,
                partner_rev_x10: 31,
                cable_rev_x10: 20,
                structured_vdm: true
            }),
            PdRevisionDecision::UseRev31
        );
        assert_eq!(
            decide_pd_revision(PdRevisionInput {
                local_rev_x10: 31,
                partner_rev_x10: 30,
                cable_rev_x10: 31,
                structured_vdm: false
            }),
            PdRevisionDecision::UseRev30
        );
        assert_eq!(
            decide_pd_revision(PdRevisionInput {
                local_rev_x10: 30,
                partner_rev_x10: 0,
                cable_rev_x10: 30,
                structured_vdm: false
            }),
            PdRevisionDecision::UseRev20
        );
        assert_eq!(pd_revision_decision_code(PdRevisionDecision::UseRev20), 0);
        assert!(pd_revision_is_refusal(
            PdRevisionDecision::RefuseVdmNeedsRev3
        ));
    }
}
