// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch USB power-hook plan (Refs #2806).
//!
//! The hid-mt driver has no USB power hooks: nothing decides
//! whether the device may autosuspend, whether it can wake the
//! system, or what state must be dropped when it sleeps — so
//! either the device never sleeps (power) or it sleeps under
//! live contacts (stuck fingers on resume). Linux hid-multitouch
//! relies on the HID core's power management plus the
//! `MT_QUIRK_DISABLE_WAKEUP` / keep-latency class quirks: some
//! devices must never be wake sources, some must keep their
//! latency mode across close, and wakeup is only armed for
//! system suspend when the device and platform both allow it.
//!
//! This module is that decision, pure: given the class quirks,
//! the suspend flavour, and live-contact state, it renders the
//! suspend plan (release contacts? arm wake? allow autosuspend?)
//! and the matching resume obligations. The USB PM wiring slice
//! executes the plan; the quirk arithmetic lives here.

/// Class quirk: device must never be a wake source
/// (Linux `MT_QUIRK_DISABLE_WAKEUP`, Win8DisableWakeup class).
pub const MT_QUIRK_DISABLE_WAKEUP: u32 = 1 << 0;
/// Class quirk: keep latency mode across close/suspend
/// (Linux `MT_QUIRK_KEEP_LATENCY_ON_CLOSE`).
pub const MT_QUIRK_KEEP_LATENCY_ON_CLOSE: u32 = 1 << 1;
/// Class quirk: device loses contact state on suspend and
/// must be treated as all-released on resume.
pub const MT_QUIRK_STATE_LOST_ON_SUSPEND: u32 = 1 << 2;

/// Why the device is being suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MtSuspendFlavour {
    /// System suspend: wake may be armed.
    System,
    /// Runtime autosuspend: wake is for the host controller's
    /// remote-wakeup only, never system wake.
    Runtime,
    /// Device close (last consumer gone).
    Close,
}

/// Inputs to the power decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtPowerInputs {
    /// Class quirk bits.
    pub quirks: u32,
    /// Suspend flavour.
    pub flavour: MtSuspendFlavour,
    /// Platform requests wake from this device.
    pub wake_requested: bool,
    /// Device advertises remote-wakeup capability.
    pub wake_capable: bool,
    /// Contacts currently down.
    pub live_contacts: u32,
    /// Latency mode currently programmed (true = low latency).
    pub low_latency: bool,
}

/// The rendered suspend plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtSuspendPlan {
    /// Commit releases for all live contacts before sleeping,
    /// so nothing sticks across the suspend.
    pub release_contacts: bool,
    /// Arm the device as a system wake source.
    pub arm_wake: bool,
    /// Allow USB autosuspend of the interface.
    pub allow_autosuspend: bool,
    /// Preserve the programmed latency mode across the suspend
    /// instead of resetting it on resume.
    pub keep_latency: bool,
    /// On resume, treat contact state as lost (full release +
    /// re-sync) rather than trusting pre-suspend slots.
    pub resume_state_lost: bool,
}

/// Decide the suspend plan.
///
/// Rules, mirroring Linux:
/// - live contacts are always released before sleep;
/// - wake is armed only for system suspend, only when
///   requested and capable, and never under DISABLE_WAKEUP;
/// - autosuspend is allowed for runtime/close, and for system
///   suspend only when wake is armed or not requested (a
///   device that must wake the system but cannot be armed
///   must stay powered);
/// - latency is kept only under KEEP_LATENCY_ON_CLOSE and only
///   across close/runtime, not system suspend;
/// - state-lost devices force a resume re-sync.
pub fn plan_mt_suspend(inputs: MtPowerInputs) -> MtSuspendPlan {
    let disable_wakeup = inputs.quirks & MT_QUIRK_DISABLE_WAKEUP != 0;
    let arm_wake = matches!(inputs.flavour, MtSuspendFlavour::System)
        && inputs.wake_requested
        && inputs.wake_capable
        && !disable_wakeup;
    let allow_autosuspend = match inputs.flavour {
        MtSuspendFlavour::Runtime | MtSuspendFlavour::Close => true,
        MtSuspendFlavour::System => arm_wake || !inputs.wake_requested,
    };
    MtSuspendPlan {
        release_contacts: inputs.live_contacts > 0,
        arm_wake,
        allow_autosuspend,
        keep_latency: inputs.low_latency
            && inputs.quirks & MT_QUIRK_KEEP_LATENCY_ON_CLOSE != 0
            && !matches!(inputs.flavour, MtSuspendFlavour::System),
        resume_state_lost: inputs.quirks & MT_QUIRK_STATE_LOST_ON_SUSPEND != 0
            || matches!(inputs.flavour, MtSuspendFlavour::System),
    }
}

/// Resume obligations derived from the suspend plan, so the
/// wiring slice cannot resume halfway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtResumeObligations {
    /// Disarm the wake source.
    pub disarm_wake: bool,
    /// Re-program latency mode (it was not kept).
    pub restore_latency: bool,
    /// Commit all-released and wait for a fresh frame before
    /// trusting slots.
    pub resync_contacts: bool,
}

/// Derive resume obligations from the plan that suspended.
pub const fn resume_obligations(plan: &MtSuspendPlan) -> MtResumeObligations {
    MtResumeObligations {
        disarm_wake: plan.arm_wake,
        restore_latency: !plan.keep_latency,
        resync_contacts: plan.resume_state_lost,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(flavour: MtSuspendFlavour) -> MtPowerInputs {
        MtPowerInputs {
            quirks: 0,
            flavour,
            wake_requested: true,
            wake_capable: true,
            live_contacts: 0,
            low_latency: true,
        }
    }

    #[test]
    fn system_suspend_arms_wake_when_allowed() {
        let plan = plan_mt_suspend(inputs(MtSuspendFlavour::System));
        assert!(plan.arm_wake);
        assert!(plan.allow_autosuspend);
        assert!(plan.resume_state_lost);
        let obligations = resume_obligations(&plan);
        assert!(obligations.disarm_wake);
        assert!(obligations.resync_contacts);
    }

    #[test]
    fn disable_wakeup_quirk_blocks_arming_and_autosuspend() {
        let mut inp = inputs(MtSuspendFlavour::System);
        inp.quirks = MT_QUIRK_DISABLE_WAKEUP;
        let plan = plan_mt_suspend(inp);
        assert!(!plan.arm_wake);
        // Wake requested but cannot arm: stay powered.
        assert!(!plan.allow_autosuspend);
    }

    #[test]
    fn runtime_and_close_never_arm_system_wake() {
        for flavour in [MtSuspendFlavour::Runtime, MtSuspendFlavour::Close] {
            let plan = plan_mt_suspend(inputs(flavour));
            assert!(!plan.arm_wake);
            assert!(plan.allow_autosuspend);
        }
    }

    #[test]
    fn live_contacts_released_before_sleep() {
        let mut inp = inputs(MtSuspendFlavour::Runtime);
        inp.live_contacts = 3;
        assert!(plan_mt_suspend(inp).release_contacts);
        inp.live_contacts = 0;
        assert!(!plan_mt_suspend(inp).release_contacts);
    }

    #[test]
    fn keep_latency_only_with_quirk_and_not_system() {
        let mut inp = inputs(MtSuspendFlavour::Close);
        inp.quirks = MT_QUIRK_KEEP_LATENCY_ON_CLOSE;
        let plan = plan_mt_suspend(inp);
        assert!(plan.keep_latency);
        assert!(!resume_obligations(&plan).restore_latency);
        inp.flavour = MtSuspendFlavour::System;
        assert!(!plan_mt_suspend(inp).keep_latency);
        inp.flavour = MtSuspendFlavour::Close;
        inp.quirks = 0;
        assert!(!plan_mt_suspend(inp).keep_latency);
    }

    #[test]
    fn state_lost_quirk_forces_resync_on_runtime() {
        let mut inp = inputs(MtSuspendFlavour::Runtime);
        assert!(!plan_mt_suspend(inp).resume_state_lost);
        inp.quirks = MT_QUIRK_STATE_LOST_ON_SUSPEND;
        assert!(plan_mt_suspend(inp).resume_state_lost);
    }
}
