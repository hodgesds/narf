// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ALPS hw_init OTP/Dolphin execution plan (Refs #2826).
//!
//! The ALPS hw_init remainder plan exists, but OTP and Dolphin
//! execution remain: certain protocol versions must read the
//! one-time-programmable calibration block (and apply its
//! stick/button parameters) before the device reports sane
//! data, and Dolphin-mode devices need their mode command
//! sequence issued in order with the inter-command delays the
//! firmware expects. Linux `psmouse` ALPS code branches all of
//! this on protocol version + flags; getting the branch wrong
//! leaves the pad in relative mode or with dead buttons.
//!
//! This module renders the execution plan per version/flags:
//! the ordered command steps, which OTP fields to apply, and
//! the delays between steps. The psmouse wiring slice executes
//! the plan against the serio port; the version matrix — the
//! part that is wrong per-model — is pinned here.

/// ALPS protocol version families (Linux `ALPS_PROTO_V*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlpsProto {
    /// V1: oldest, no OTP, no Dolphin.
    V1,
    /// V2: OTP present on some models.
    V2,
    /// V3: OTP + Dolphin on flagged models.
    V3,
    /// V4: Dolphin standard, OTP always.
    V4,
    /// V5+: current; OTP + Dolphin + resolution reporting.
    V5,
}

/// Device flags from the ALPS model table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlpsFlags {
    /// Model has an OTP calibration block to apply.
    pub has_otp: bool,
    /// Model requires Dolphin mode for absolute reporting.
    pub dolphin: bool,
    /// Model has a trackstick whose parameters come from OTP.
    pub trackstick: bool,
    /// Model is a buttonpad (integrated buttons).
    pub buttonpad: bool,
}

/// One hw_init execution step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlpsInitStep {
    /// Enter command mode (disable reporting first).
    DisableReporting,
    /// Read the OTP block.
    ReadOtp,
    /// Apply OTP stick parameters (trackstick models).
    ApplyOtpStickParams,
    /// Apply OTP button parameters (buttonpad models).
    ApplyOtpButtonParams,
    /// Issue the Dolphin mode command sequence.
    EnterDolphinMode,
    /// Program resolution from the model table.
    ProgramResolution,
    /// Set sample rate for absolute reporting.
    SetSampleRate,
    /// Re-enable reporting; always last.
    EnableReporting,
}

/// A rendered init plan with per-step delays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlpsInitPlan {
    steps: [Option<(AlpsInitStep, u32)>; 8],
    len: usize,
}

impl AlpsInitPlan {
    /// Steps with the delay (ms) to wait *after* each step.
    pub fn steps(&self) -> impl Iterator<Item = (AlpsInitStep, u32)> + '_ {
        self.steps[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of steps.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the plan is empty (never for a rendered plan).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total init latency the plan imposes, in milliseconds.
    pub fn total_delay_ms(&self) -> u32 {
        self.steps().map(|(_, delay)| delay).sum()
    }
}

/// Whether OTP applies for this version/flags combination.
/// V1 never has OTP regardless of flags (the flag would be a
/// model-table bug); V4+ always does.
pub const fn otp_applies(proto: AlpsProto, flags: &AlpsFlags) -> bool {
    match proto {
        AlpsProto::V1 => false,
        AlpsProto::V2 | AlpsProto::V3 => flags.has_otp,
        AlpsProto::V4 | AlpsProto::V5 => true,
    }
}

/// Whether Dolphin mode applies: flagged models on V3+, all
/// models on V4+ (Dolphin is the absolute mode there).
pub const fn dolphin_applies(proto: AlpsProto, flags: &AlpsFlags) -> bool {
    match proto {
        AlpsProto::V1 | AlpsProto::V2 => false,
        AlpsProto::V3 => flags.dolphin,
        AlpsProto::V4 | AlpsProto::V5 => true,
    }
}

/// Render the hw_init execution plan.
///
/// Order: reporting off, OTP read + apply, Dolphin entry,
/// resolution, sample rate, reporting on. Delays: OTP read
/// and Dolphin entry carry the firmware settling delays Linux
/// uses; everything else is back-to-back.
pub fn plan_alps_init(proto: AlpsProto, flags: AlpsFlags) -> AlpsInitPlan {
    let mut steps = [None; 8];
    let mut len = 0usize;
    let mut push = |step: AlpsInitStep, delay_ms: u32| {
        steps[len] = Some((step, delay_ms));
        len += 1;
    };
    push(AlpsInitStep::DisableReporting, 0);
    if otp_applies(proto, &flags) {
        push(AlpsInitStep::ReadOtp, 10);
        if flags.trackstick {
            push(AlpsInitStep::ApplyOtpStickParams, 0);
        }
        if flags.buttonpad {
            push(AlpsInitStep::ApplyOtpButtonParams, 0);
        }
    }
    if dolphin_applies(proto, &flags) {
        push(AlpsInitStep::EnterDolphinMode, 20);
    }
    push(AlpsInitStep::ProgramResolution, 0);
    push(AlpsInitStep::SetSampleRate, 0);
    push(AlpsInitStep::EnableReporting, 0);
    AlpsInitPlan { steps, len }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags() -> AlpsFlags {
        AlpsFlags {
            has_otp: true,
            dolphin: true,
            trackstick: true,
            buttonpad: true,
        }
    }

    fn step_names(plan: &AlpsInitPlan) -> alloc::vec::Vec<AlpsInitStep> {
        plan.steps().map(|(step, _)| step).collect()
    }

    #[test]
    fn v5_full_plan() {
        let plan = plan_alps_init(AlpsProto::V5, flags());
        assert_eq!(
            step_names(&plan),
            alloc::vec![
                AlpsInitStep::DisableReporting,
                AlpsInitStep::ReadOtp,
                AlpsInitStep::ApplyOtpStickParams,
                AlpsInitStep::ApplyOtpButtonParams,
                AlpsInitStep::EnterDolphinMode,
                AlpsInitStep::ProgramResolution,
                AlpsInitStep::SetSampleRate,
                AlpsInitStep::EnableReporting,
            ]
        );
        assert_eq!(plan.total_delay_ms(), 30);
        assert!(!plan.is_empty());
    }

    #[test]
    fn v1_never_otp_or_dolphin() {
        let plan = plan_alps_init(AlpsProto::V1, flags());
        assert!(!step_names(&plan).contains(&AlpsInitStep::ReadOtp));
        assert!(!step_names(&plan).contains(&AlpsInitStep::EnterDolphinMode));
        assert_eq!(plan.len(), 4);
    }

    #[test]
    fn v3_branches_on_flags() {
        let mut f = flags();
        f.has_otp = false;
        f.dolphin = false;
        let plan = plan_alps_init(AlpsProto::V3, f);
        assert!(!step_names(&plan).contains(&AlpsInitStep::ReadOtp));
        assert!(!step_names(&plan).contains(&AlpsInitStep::EnterDolphinMode));
        let plan = plan_alps_init(AlpsProto::V3, flags());
        assert!(step_names(&plan).contains(&AlpsInitStep::ReadOtp));
        assert!(step_names(&plan).contains(&AlpsInitStep::EnterDolphinMode));
    }

    #[test]
    fn v4_otp_and_dolphin_regardless_of_flags() {
        let f = AlpsFlags {
            has_otp: false,
            dolphin: false,
            trackstick: false,
            buttonpad: false,
        };
        let plan = plan_alps_init(AlpsProto::V4, f);
        assert!(step_names(&plan).contains(&AlpsInitStep::ReadOtp));
        assert!(step_names(&plan).contains(&AlpsInitStep::EnterDolphinMode));
        // No stick/buttonpad: OTP apply steps omitted.
        assert!(!step_names(&plan).contains(&AlpsInitStep::ApplyOtpStickParams));
    }

    #[test]
    fn reporting_brackets_the_plan() {
        for proto in [
            AlpsProto::V1,
            AlpsProto::V2,
            AlpsProto::V3,
            AlpsProto::V4,
            AlpsProto::V5,
        ] {
            let plan = plan_alps_init(proto, flags());
            let names = step_names(&plan);
            assert_eq!(names.first(), Some(&AlpsInitStep::DisableReporting));
            assert_eq!(names.last(), Some(&AlpsInitStep::EnableReporting));
        }
    }
}
