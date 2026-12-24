// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DWC3 glue bring-up plan (issue #1061).
//!
//! DWC3 identification and DSTS decode landed; host mode on
//! an SoC needs glue sequencing — PHY before core, clocks
//! before resets release, soft-reset with its settle time.
//! Ordering mistakes here hang the core silently, so the
//! sequence is a validated plan first.

/// One glue bring-up step.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlueStep {
    EnablePhyClock,
    PhyPowerOn,
    EnableCoreClock,
    ReleaseReset,
    CoreSoftReset,
    WaitPhyReady,
    SelectHostMode,
    StartXhci,
}

impl GlueStep {
    /// Settle delay after the step, microseconds.
    pub fn settle_us(&self) -> u32 {
        match self {
            Self::PhyPowerOn => 100,
            Self::ReleaseReset => 10,
            Self::CoreSoftReset => 50,
            Self::WaitPhyReady => 1000,
            _ => 0,
        }
    }

    /// Rank in the required order.
    pub fn rank(&self) -> u8 {
        match self {
            Self::EnablePhyClock => 0,
            Self::PhyPowerOn => 1,
            Self::EnableCoreClock => 2,
            Self::ReleaseReset => 3,
            Self::CoreSoftReset => 4,
            Self::WaitPhyReady => 5,
            Self::SelectHostMode => 6,
            Self::StartXhci => 7,
        }
    }
}

/// The host-mode bring-up sequence.
pub const HOST_BRINGUP: &[GlueStep] = &[
    GlueStep::EnablePhyClock,
    GlueStep::PhyPowerOn,
    GlueStep::EnableCoreClock,
    GlueStep::ReleaseReset,
    GlueStep::CoreSoftReset,
    GlueStep::WaitPhyReady,
    GlueStep::SelectHostMode,
    GlueStep::StartXhci,
];

/// Validate a proposed sequence: strictly increasing rank,
/// no duplicates, and the mandatory steps present.
pub fn validate_sequence(steps: &[GlueStep]) -> Result<u32, SequenceError> {
    let mut last_rank: Option<u8> = None;
    let mut settle = 0u32;
    for step in steps {
        if let Some(last) = last_rank {
            if step.rank() <= last {
                return Err(SequenceError::OutOfOrder);
            }
        }
        last_rank = Some(step.rank());
        settle = settle.saturating_add(step.settle_us());
    }
    for mandatory in [
        GlueStep::EnableCoreClock,
        GlueStep::ReleaseReset,
        GlueStep::CoreSoftReset,
    ] {
        if !steps.contains(&mandatory) {
            return Err(SequenceError::MissingMandatory);
        }
    }
    Ok(settle)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SequenceError {
    OutOfOrder,
    MissingMandatory,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_sequence_valid() {
        let settle = validate_sequence(HOST_BRINGUP).expect("valid");
        assert_eq!(settle, 100 + 10 + 50 + 1000);
    }

    #[test]
    fn bad_sequences_refused() {
        assert_eq!(
            validate_sequence(&[GlueStep::StartXhci, GlueStep::EnableCoreClock]),
            Err(SequenceError::OutOfOrder)
        );
        assert_eq!(
            validate_sequence(&[GlueStep::EnableCoreClock, GlueStep::ReleaseReset]),
            Err(SequenceError::MissingMandatory)
        );
        assert_eq!(validate_sequence(&[]), Err(SequenceError::MissingMandatory));
    }
}
