// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI suspend sequence planner (Refs #2775).
//!
//! NARF never sleeps an RMI touchpad: no F01 sleep-mode write, no
//! IRQ disable, no wake enable, on any of the three transports
//! (SMBus, I2C-HID, USB). Linux `rmi_driver_suspend` walks the
//! functions, `rmi_f01_suspend` saves `old_nosleep`, clears
//! NOSLEEP and writes SENSOR_SLEEP (or RESERVED1 when the device
//! is wake-capable), then `rmi_disable_irq` runs with wake
//! enabled according to the suspend flavour: system suspend on
//! SMBus passes `wake=true`, runtime suspend `wake=false`.
//!
//! The ordering is load-bearing — writing sleep mode while the
//! IRQ is still live invites an attention report mid-transition,
//! and enabling wake before the sleep write can wake the system
//! on the transition itself. This module renders the whole
//! sequence as a checked step list per transport and flavour, so
//! the PM-hook wiring slice executes steps instead of open-coding
//! three near-identical orderings. It also owns the saved-state
//! record resume needs: the NOSLEEP bit as found, and whether
//! wake was armed, so resume restores exactly what suspend took.

/// Transport the RMI device is reached over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RmiTransport {
    /// SMBus (Linux `rmi_smbus.c`).
    Smbus,
    /// I2C-HID (Linux `hid-rmi.c` over the HID transport).
    I2cHid,
    /// USB HID (Linux `hid-rmi.c` over usbhid).
    Usb,
}

/// Why the device is being suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuspendFlavour {
    /// System suspend (S3 / freeze): wake may be armed.
    System,
    /// Runtime suspend (idle): the device must not wake the
    /// system; wake is never armed.
    Runtime,
}

/// One step of the suspend sequence, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuspendStep {
    /// Stop the report pump so no attention report is consumed
    /// while function state is being torn down.
    QuiescePump,
    /// Save the current F01 NOSLEEP bit for resume.
    SaveNosleep,
    /// Clear NOSLEEP in F01 device control.
    ClearNosleep,
    /// Write the F01 sleep mode: SENSOR_SLEEP normally,
    /// RESERVED1 when the device is wake-capable and wake is
    /// being armed (Linux `rmi_f01_suspend`).
    WriteSleepMode {
        /// True selects RESERVED1 instead of SENSOR_SLEEP.
        wake_capable_mode: bool,
    },
    /// Disable the attention IRQ.
    DisableIrq,
    /// Arm the IRQ as a wake source.
    EnableWake,
    /// HID transport only: issue SET_POWER(SLEEP) after the RMI
    /// function suspend, matching Linux layering where the HID
    /// core sleeps the transport last.
    HidSetPowerSleep,
    /// USB only: allow hub autosuspend of the interface once the
    /// RMI side is asleep.
    UsbAllowAutosuspend,
}

/// State suspend must hand to resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmiSuspendState {
    /// Transport suspended.
    pub transport: RmiTransport,
    /// Flavour suspended under.
    pub flavour: SuspendFlavour,
    /// NOSLEEP bit as found before suspend cleared it.
    pub saved_nosleep: bool,
    /// Whether wake was armed (resume must disarm it).
    pub wake_armed: bool,
    /// Whether the device reported wake capability.
    pub wake_capable: bool,
}

/// Inputs the planner needs from probe/platform data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuspendInputs {
    /// Transport in use.
    pub transport: RmiTransport,
    /// System vs runtime suspend.
    pub flavour: SuspendFlavour,
    /// Platform asks for wake from this device (system flavour
    /// only; ignored for runtime, as in Linux).
    pub wake_requested: bool,
    /// Device advertises wake capability.
    pub wake_capable: bool,
    /// Current F01 NOSLEEP bit.
    pub current_nosleep: bool,
    /// Whether an attention IRQ exists (polling-only devices
    /// skip the IRQ steps rather than failing suspend).
    pub has_irq: bool,
}

/// A rendered suspend sequence: at most eight steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuspendPlan {
    steps: [Option<SuspendStep>; 8],
    len: usize,
    /// State to persist for resume.
    pub state: RmiSuspendState,
}

impl SuspendPlan {
    /// Steps in execution order.
    pub fn steps(&self) -> impl Iterator<Item = SuspendStep> + '_ {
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
}

/// Whether wake is armed for these inputs: only system suspend,
/// only when requested, only when the device can do it. Runtime
/// suspend never arms wake (Linux `rmi_smb_runtime_suspend`
/// passes `wake=false` unconditionally).
pub const fn wake_armed(inputs: &SuspendInputs) -> bool {
    matches!(inputs.flavour, SuspendFlavour::System)
        && inputs.wake_requested
        && inputs.wake_capable
        && inputs.has_irq
}

/// Render the suspend sequence for `inputs`.
///
/// Order, matching Linux: quiesce the pump, save + clear
/// NOSLEEP, write the sleep mode, disable the IRQ, arm wake if
/// applicable, then the transport tail (HID SET_POWER / USB
/// autosuspend). SMBus has no tail step.
pub fn plan_suspend(inputs: SuspendInputs) -> SuspendPlan {
    let armed = wake_armed(&inputs);
    let mut steps = [None; 8];
    let mut len = 0usize;
    let mut push = |step: SuspendStep| {
        steps[len] = Some(step);
        len += 1;
    };
    push(SuspendStep::QuiescePump);
    push(SuspendStep::SaveNosleep);
    push(SuspendStep::ClearNosleep);
    push(SuspendStep::WriteSleepMode {
        wake_capable_mode: armed,
    });
    if inputs.has_irq {
        push(SuspendStep::DisableIrq);
        if armed {
            push(SuspendStep::EnableWake);
        }
    }
    match inputs.transport {
        RmiTransport::Smbus => {}
        RmiTransport::I2cHid => push(SuspendStep::HidSetPowerSleep),
        RmiTransport::Usb => push(SuspendStep::UsbAllowAutosuspend),
    }
    SuspendPlan {
        steps,
        len,
        state: RmiSuspendState {
            transport: inputs.transport,
            flavour: inputs.flavour,
            saved_nosleep: inputs.current_nosleep,
            wake_armed: armed,
            wake_capable: inputs.wake_capable,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(transport: RmiTransport, flavour: SuspendFlavour) -> SuspendInputs {
        SuspendInputs {
            transport,
            flavour,
            wake_requested: true,
            wake_capable: true,
            current_nosleep: true,
            has_irq: true,
        }
    }

    fn steps(plan: &SuspendPlan) -> alloc::vec::Vec<SuspendStep> {
        plan.steps().collect()
    }

    #[test]
    fn smbus_system_suspend_arms_wake_and_reserved1() {
        let plan = plan_suspend(inputs(RmiTransport::Smbus, SuspendFlavour::System));
        assert_eq!(
            steps(&plan),
            alloc::vec![
                SuspendStep::QuiescePump,
                SuspendStep::SaveNosleep,
                SuspendStep::ClearNosleep,
                SuspendStep::WriteSleepMode {
                    wake_capable_mode: true
                },
                SuspendStep::DisableIrq,
                SuspendStep::EnableWake,
            ]
        );
        assert!(plan.state.wake_armed);
        assert!(plan.state.saved_nosleep);
    }

    #[test]
    fn runtime_suspend_never_arms_wake() {
        let plan = plan_suspend(inputs(RmiTransport::Smbus, SuspendFlavour::Runtime));
        assert!(!plan.state.wake_armed);
        assert!(steps(&plan).contains(&SuspendStep::WriteSleepMode {
            wake_capable_mode: false
        }));
        assert!(!steps(&plan).contains(&SuspendStep::EnableWake));
    }

    #[test]
    fn wake_requires_request_capability_and_irq() {
        let mut base = inputs(RmiTransport::Usb, SuspendFlavour::System);
        assert!(wake_armed(&base));
        base.wake_requested = false;
        assert!(!wake_armed(&base));
        base.wake_requested = true;
        base.wake_capable = false;
        assert!(!wake_armed(&base));
        base.wake_capable = true;
        base.has_irq = false;
        assert!(!wake_armed(&base));
    }

    #[test]
    fn transport_tails() {
        let hid = plan_suspend(inputs(RmiTransport::I2cHid, SuspendFlavour::System));
        assert_eq!(steps(&hid).last(), Some(&SuspendStep::HidSetPowerSleep));
        let usb = plan_suspend(inputs(RmiTransport::Usb, SuspendFlavour::System));
        assert_eq!(steps(&usb).last(), Some(&SuspendStep::UsbAllowAutosuspend));
        let smbus = plan_suspend(inputs(RmiTransport::Smbus, SuspendFlavour::System));
        assert_eq!(steps(&smbus).last(), Some(&SuspendStep::EnableWake));
    }

    #[test]
    fn polling_device_skips_irq_steps() {
        let mut inp = inputs(RmiTransport::Smbus, SuspendFlavour::System);
        inp.has_irq = false;
        let plan = plan_suspend(inp);
        assert!(!steps(&plan).contains(&SuspendStep::DisableIrq));
        assert_eq!(plan.len(), 4);
        assert!(!plan.is_empty());
    }

    #[test]
    fn saved_nosleep_round_trips() {
        let mut inp = inputs(RmiTransport::I2cHid, SuspendFlavour::Runtime);
        inp.current_nosleep = false;
        let plan = plan_suspend(inp);
        assert!(!plan.state.saved_nosleep);
        assert_eq!(plan.state.transport, RmiTransport::I2cHid);
        assert_eq!(plan.state.flavour, SuspendFlavour::Runtime);
    }
}
