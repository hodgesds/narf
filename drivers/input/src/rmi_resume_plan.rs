// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI resume sequence planner (Refs #2775).
//!
//! Resume is where NARF's missing RMI PM actually breaks the
//! device: the I2C-HID path issues a HID RESET + SET_POWER(ON),
//! which almost certainly drops the device out of RMI mode into
//! mouse emulation, and then nothing re-issues
//! `set_mode(RMI_MODE_ATTN_REPORTS)`, restores F01 control,
//! restores the IRQ mask, or rezeros F11 — so the pump sees
//! `0x01` mouse reports it ignores and the touchpad is dead
//! until reboot. Linux `rmi_post_resume` re-opens the HID
//! transport, resets ATTN mode, then `rmi_driver_resume`
//! re-enables the IRQ and resumes each function: F01 restores
//! NOSLEEP + NORMAL, F11 waits `rezero_wait_ms` then issues
//! REZERO, F12 restores its control registers, and the SMBus
//! system-resume path resets the device first.
//!
//! This module renders that sequence as a checked step list from
//! the state suspend saved (transport, flavour, saved NOSLEEP,
//! wake armed) plus probe facts (which functions exist, the
//! configured rezero wait). The PM-hook wiring slice executes
//! the steps; the ordering rules — transport before ATTN mode,
//! ATTN mode before function resume, IRQ last-but-one, pump
//! restart last — live here where they can be tested without
//! hardware.

/// Transport the RMI device is reached over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RmiTransport {
    /// SMBus: system resume resets the device first.
    Smbus,
    /// I2C-HID: HID reset drops RMI mode; ATTN must be restored.
    I2cHid,
    /// USB HID: reset-resume re-establishes ATTN mode.
    Usb,
}

/// Why the device was suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuspendFlavour {
    /// System suspend.
    System,
    /// Runtime suspend.
    Runtime,
}

/// One step of the resume sequence, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeStep {
    /// SMBus system resume only: reset the device before any
    /// function state is rewritten (Linux `rmi_smb_reset` +
    /// `rmi_reset`).
    DeviceReset,
    /// HID transports: SET_POWER(ON) + transport re-open.
    HidSetPowerOn,
    /// HID transports: re-issue `set_mode(RMI_MODE_ATTN_REPORTS)`
    /// — without this the device stays in mouse emulation.
    RestoreAttnMode,
    /// Disarm the wake source suspend armed.
    DisableWake,
    /// Restore F01 device control: NORMAL sleep mode plus the
    /// NOSLEEP bit exactly as suspend found it.
    RestoreF01Control {
        /// NOSLEEP value to restore.
        nosleep: bool,
    },
    /// Restore the F01 interrupt-enable mask.
    RestoreIrqMask,
    /// Wait the configured rezero delay before issuing REZERO
    /// (Linux `rmi_f11_resume` sleeps `rezero_wait_ms` first).
    WaitRezeroDelay {
        /// Milliseconds to wait.
        ms: u32,
    },
    /// Issue F11 REZERO so the baseline is re-acquired after the
    /// sensor slept.
    F11Rezero,
    /// Rewrite F12 control registers (dribble, report mode).
    RestoreF12Control,
    /// Re-enable the attention IRQ.
    EnableIrq,
    /// Restart the report pump; always the final step so no
    /// report is consumed against half-restored state.
    RestartPump,
}

/// Facts resume planning needs: the suspend-saved state plus
/// probe-time function presence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeInputs {
    /// Transport in use.
    pub transport: RmiTransport,
    /// Flavour the device was suspended under.
    pub flavour: SuspendFlavour,
    /// NOSLEEP bit suspend saved.
    pub saved_nosleep: bool,
    /// Whether suspend armed wake.
    pub wake_armed: bool,
    /// Whether an attention IRQ exists.
    pub has_irq: bool,
    /// Whether F11 (2D sensor) is present.
    pub has_f11: bool,
    /// Whether F12 (2D sensor, newer) is present.
    pub has_f12: bool,
    /// Configured rezero wait in milliseconds; zero skips the
    /// wait step but not the rezero itself.
    pub rezero_wait_ms: u32,
}

/// A rendered resume sequence: at most eleven steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumePlan {
    steps: [Option<ResumeStep>; 11],
    len: usize,
}

impl ResumePlan {
    /// Steps in execution order.
    pub fn steps(&self) -> impl Iterator<Item = ResumeStep> + '_ {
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

    /// Position of `step` in the sequence, for ordering asserts
    /// in the wiring slice and in tests.
    pub fn position(&self, step: ResumeStep) -> Option<usize> {
        self.steps().position(|s| s == step)
    }
}

/// Render the resume sequence for `inputs`.
///
/// Ordering invariants, all load-bearing:
/// - transport power/reset precedes ATTN-mode restore;
/// - ATTN-mode restore precedes every function-control write;
/// - F01 control precedes the IRQ-mask restore;
/// - the rezero wait immediately precedes REZERO;
/// - IRQ enable and pump restart are the last two steps, in
///   that order, so the first attention report lands on fully
///   restored state.
pub fn plan_resume(inputs: ResumeInputs) -> ResumePlan {
    let mut steps = [None; 11];
    let mut len = 0usize;
    let mut push = |step: ResumeStep| {
        steps[len] = Some(step);
        len += 1;
    };
    match inputs.transport {
        RmiTransport::Smbus => {
            if matches!(inputs.flavour, SuspendFlavour::System) {
                push(ResumeStep::DeviceReset);
            }
        }
        RmiTransport::I2cHid | RmiTransport::Usb => {
            push(ResumeStep::HidSetPowerOn);
            push(ResumeStep::RestoreAttnMode);
        }
    }
    if inputs.wake_armed {
        push(ResumeStep::DisableWake);
    }
    push(ResumeStep::RestoreF01Control {
        nosleep: inputs.saved_nosleep,
    });
    if inputs.has_irq {
        push(ResumeStep::RestoreIrqMask);
    }
    if inputs.has_f11 {
        if inputs.rezero_wait_ms > 0 {
            push(ResumeStep::WaitRezeroDelay {
                ms: inputs.rezero_wait_ms,
            });
        }
        push(ResumeStep::F11Rezero);
    }
    if inputs.has_f12 {
        push(ResumeStep::RestoreF12Control);
    }
    if inputs.has_irq {
        push(ResumeStep::EnableIrq);
    }
    push(ResumeStep::RestartPump);
    ResumePlan { steps, len }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(transport: RmiTransport) -> ResumeInputs {
        ResumeInputs {
            transport,
            flavour: SuspendFlavour::System,
            saved_nosleep: true,
            wake_armed: true,
            has_irq: true,
            has_f11: true,
            has_f12: false,
            rezero_wait_ms: 100,
        }
    }

    #[test]
    fn i2c_hid_resume_restores_attn_before_functions() {
        let plan = plan_resume(inputs(RmiTransport::I2cHid));
        let attn = plan.position(ResumeStep::RestoreAttnMode).unwrap();
        let f01 = plan
            .position(ResumeStep::RestoreF01Control { nosleep: true })
            .unwrap();
        let power = plan.position(ResumeStep::HidSetPowerOn).unwrap();
        assert!(power < attn && attn < f01);
    }

    #[test]
    fn pump_restart_is_last_and_irq_just_before() {
        let plan = plan_resume(inputs(RmiTransport::Usb));
        let steps: alloc::vec::Vec<_> = plan.steps().collect();
        assert_eq!(steps.last(), Some(&ResumeStep::RestartPump));
        assert_eq!(steps[steps.len() - 2], ResumeStep::EnableIrq);
    }

    #[test]
    fn smbus_system_resume_resets_first_runtime_does_not() {
        let system = plan_resume(inputs(RmiTransport::Smbus));
        assert_eq!(system.steps().next(), Some(ResumeStep::DeviceReset));
        let mut runtime_in = inputs(RmiTransport::Smbus);
        runtime_in.flavour = SuspendFlavour::Runtime;
        runtime_in.wake_armed = false;
        let runtime = plan_resume(runtime_in);
        assert_eq!(runtime.position(ResumeStep::DeviceReset), None);
        assert_eq!(runtime.position(ResumeStep::DisableWake), None);
    }

    #[test]
    fn rezero_wait_precedes_rezero_and_zero_skips_wait_only() {
        let plan = plan_resume(inputs(RmiTransport::Smbus));
        let wait = plan
            .position(ResumeStep::WaitRezeroDelay { ms: 100 })
            .unwrap();
        let rezero = plan.position(ResumeStep::F11Rezero).unwrap();
        assert_eq!(wait + 1, rezero);
        let mut zero = inputs(RmiTransport::Smbus);
        zero.rezero_wait_ms = 0;
        let plan = plan_resume(zero);
        assert!(plan.position(ResumeStep::F11Rezero).is_some());
        assert_eq!(
            plan.steps()
                .filter(|s| matches!(s, ResumeStep::WaitRezeroDelay { .. }))
                .count(),
            0
        );
    }

    #[test]
    fn function_presence_gates_steps() {
        let mut inp = inputs(RmiTransport::I2cHid);
        inp.has_f11 = false;
        inp.has_f12 = true;
        let plan = plan_resume(inp);
        assert_eq!(plan.position(ResumeStep::F11Rezero), None);
        assert!(plan.position(ResumeStep::RestoreF12Control).is_some());
        assert!(!plan.is_empty());
    }

    #[test]
    fn saved_nosleep_restored_verbatim() {
        let mut inp = inputs(RmiTransport::Usb);
        inp.saved_nosleep = false;
        let plan = plan_resume(inp);
        assert!(plan
            .position(ResumeStep::RestoreF01Control { nosleep: false })
            .is_some());
    }

    #[test]
    fn polling_device_has_no_irq_steps() {
        let mut inp = inputs(RmiTransport::Smbus);
        inp.has_irq = false;
        inp.wake_armed = false;
        let plan = plan_resume(inp);
        assert_eq!(plan.position(ResumeStep::EnableIrq), None);
        assert_eq!(plan.position(ResumeStep::RestoreIrqMask), None);
        assert_eq!(plan.steps().last(), Some(ResumeStep::RestartPump));
    }
}
