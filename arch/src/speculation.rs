// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-CPU speculative-execution control.
//!
//! Policy is applied by code executing on the target CPU. This is
//! intentionally not a boot-global switch: a future policy manager can
//! rendezvous a selected CPU and call [`configure_current_cpu`] there.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_lib::percpu::MAX_CPUS;

/// Speculation-control policy for one logical CPU.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Policy {
    /// Remove the controls owned by this module. A `CAP_SYS_ADMIN` write of
    /// `disabled` to `speculation_control` is the operator asserting the
    /// single-tenant trust domain this requires (filesystem spec §3).
    Disabled,
    /// Enable every supported control of the baseline the system selected.
    /// On x86_64 that is what `mitigations=` left of the Spectre v2 controls
    /// (`x86_64::spec_ctrl::SpectreV2Status`), and SSBD only in
    /// `SsbMode::Disable`; in the per-task modes this arms the CPU's task
    /// switch instead (`x86_64::spec_ctrl`).
    Protected,
}

/// Last observed state for one logical CPU.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum State {
    Unconfigured = 0,
    Disabled = 1,
    Protected = 2,
    Unsupported = 3,
    Failed = 4,
}

static STATES: [AtomicU8; MAX_CPUS] =
    [const { AtomicU8::new(State::Unconfigured as u8) }; MAX_CPUS];
// State and its verified register bits are published in a single snapshot.
const STATE_BITS: u8 = 3;
// The verified x86 controls share the byte with the state. Its five spare
// bits are all taken; a sixth control needs a wider slot.
#[cfg(target_arch = "x86_64")]
const _: () =
    assert!(crate::x86_64::spec_ctrl::VERIFIED_SSBD_SWITCH.leading_zeros() >= STATE_BITS as u32);
static TRANSITIONING: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// Owns one current-CPU transition and restores the caller's IRQ state.
///
/// The flag also makes an accidental nested/NMI transition fail without
/// touching hardware. It is not a remote-CPU lock: remote mutation is not
/// supported by this API.
pub(crate) struct TransitionGuard {
    cpu: usize,
    restore_irqs: bool,
}

impl TransitionGuard {
    pub(crate) fn acquire(cpu: usize) -> Option<Self> {
        if cpu >= MAX_CPUS
            || TRANSITIONING[cpu]
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        let restore_irqs = crate::interrupts_enabled();
        // SAFETY: the transition is bounded and Drop restores the exact entry
        // state; it never blocks while IRQs are masked.
        unsafe { crate::disable_interrupts() };
        Some(Self { cpu, restore_irqs })
    }
}

impl Drop for TransitionGuard {
    fn drop(&mut self) {
        TRANSITIONING[self.cpu].store(false, Ordering::Release);
        if self.restore_irqs {
            // SAFETY: IRQs were enabled on entry, so the surrounding context
            // had a valid interrupt table and permitted delivery.
            unsafe { crate::enable_interrupts() };
        }
    }
}

/// Apply `policy` to the CPU currently executing this function.
///
/// This function never writes another CPU's registers. Callers that want
/// to change a remote CPU must arrange an IPI/rendezvous and execute this
/// function on that CPU.
///
/// # Safety
///
/// Must execute at CPL0/EL1 on a pinned, non-preemptible current CPU during
/// bring-up or under a rendezvous. The function masks ordinary IRQs and
/// restores their exact entry state. NMI/SError handlers may observe either
/// the old or new hardware policy and must not call this function recursively.
///
/// `Policy::Disabled` additionally requires policy-layer authorisation and a
/// proof that the CPU cannot cross a boundary requiring protection until a
/// later successful `Policy::Protected` transition.
pub unsafe fn configure_current_cpu(policy: Policy) -> State {
    let cpu = crate::narf_arch_cpu_id();
    let _guard = match TransitionGuard::acquire(cpu) {
        Some(guard) => guard,
        None => return State::Failed,
    };
    STATES[cpu].store(State::Unconfigured as u8, Ordering::Release);
    let (new_state, controls) = {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: inherited from this function's contract.
            unsafe { configure_x86(policy) }
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: inherited from this function's contract.
            (unsafe { configure_aarch64(policy) }, 0)
        }
    };

    // Publish only after the hardware operation and read-back complete.
    STATES[cpu].store(
        (controls << STATE_BITS) | new_state as u8,
        Ordering::Release,
    );
    new_state
}

/// Return the last observed state for `cpu`. A transition or an unverified
/// raw register write leaves the state unconfigured until the next readback.
pub fn state(cpu: usize) -> State {
    if cpu >= MAX_CPUS {
        return State::Failed;
    }
    decode_state(STATES[cpu].load(Ordering::Acquire))
}

/// Run the current CPU's last completed policy transition again, after its
/// registers were found not to hold what that transition verified: a wake
/// from sleep that could not put `IA32_SPEC_CTRL` back. The transition
/// either verifies the controls afresh or publishes the failure. A CPU with
/// no completed transition is left as it is.
///
/// # Safety
///
/// As [`configure_current_cpu`], for the policy this CPU already runs.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn reverify_current_cpu() -> State {
    let policy = match state(crate::narf_arch_cpu_id()) {
        State::Protected => Policy::Protected,
        State::Disabled => Policy::Disabled,
        other => return other,
    };
    // SAFETY: inherited from this function's contract.
    unsafe { configure_current_cpu(policy) }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn invalidate_current_cpu() {
    if let Some(slot) = STATES.get(crate::narf_arch_cpu_id()) {
        slot.store(State::Unconfigured as u8, Ordering::Release);
    }
}

fn decode_state(packed: u8) -> State {
    match packed & ((1 << STATE_BITS) - 1) {
        1 => State::Disabled,
        2 => State::Protected,
        3 => State::Unsupported,
        4 => State::Failed,
        _ => State::Unconfigured,
    }
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct X86Controls {
    pub auto_ibrs: bool,
    pub ibrs: bool,
    pub stibp: bool,
    /// SSBD is set in this CPU's baseline, for every task.
    pub ssbd: bool,
    /// This CPU switches SSBD with the running task: it was verified to
    /// take and drop the bit, and its task switch is armed.
    pub ssbd_switch: bool,
}

/// Baseline controls verified on this CPU by the last completed policy
/// transition. Absent when it has no verified register configuration.
#[cfg(target_arch = "x86_64")]
pub fn x86_controls(cpu: usize) -> Option<X86Controls> {
    use crate::x86_64::spec_ctrl::*;
    let packed = STATES.get(cpu)?.load(Ordering::Acquire);
    if !matches!(decode_state(packed), State::Protected | State::Disabled) {
        return None;
    }
    let bits = packed >> STATE_BITS;
    Some(X86Controls {
        auto_ibrs: bits & VERIFIED_AUTO_IBRS != 0,
        ibrs: u64::from(bits) & SPEC_CTRL_IBRS != 0,
        stibp: u64::from(bits) & SPEC_CTRL_STIBP != 0,
        ssbd: u64::from(bits) & SPEC_CTRL_SSBD != 0,
        ssbd_switch: bits & VERIFIED_SSBD_SWITCH != 0,
    })
}

#[cfg(target_arch = "x86_64")]
unsafe fn configure_x86(policy: Policy) -> (State, u8) {
    use crate::x86_64::amd_ssbd::{self, Hold};
    use crate::x86_64::msr::{rdmsr_or_gp, wrmsr_or_gp};
    use crate::x86_64::spec_ctrl::{
        apply_controls, arm_amd_ssbd_switch, arm_ssbd_switch, disarm_ssbd_switch,
        spectre_v2_status, ssb_status, ApplyResult, Baseline, SpecCtrlFeatures, SsbMode,
        SPEC_CTRL_SSBD, VERIFIED_SSBD_SWITCH,
    };
    let enable = matches!(policy, Policy::Protected);
    let cpu = crate::narf_arch_cpu_id();
    let features = SpecCtrlFeatures::probe();
    let ssb = ssb_status().mode;
    // Where the system's SSBD lives. In `SPEC_CTRL` it is one of the bits
    // `apply_controls` owns; in `VIRT_SPEC_CTRL` or `LS_CFG` it is applied
    // below, to the same rules.
    let form = amd_ssbd::form();
    // The baseline is about to change under the task switch's feet. Nothing
    // switches tasks here: the transition runs with interrupts masked.
    disarm_ssbd_switch(cpu);
    // What `mitigations=` and `spec_store_bypass_disable=` selected for the
    // system. Each CPU applies as much of it as it has.
    let spectre_v2 = spectre_v2_status();
    let baseline = Baseline {
        ibrs: spectre_v2.kernel,
        stibp: spectre_v2.stibp,
        ssbd: ssb == SsbMode::Disable,
    };
    let mut bits = match apply_controls(features, enable, baseline, rdmsr_or_gp, wrmsr_or_gp) {
        Ok(bits) => bits,
        // Neither SPEC_CTRL nor Automatic IBRS, but an SSBD of its own:
        // AMD families 15h and 16h, and Zen 1 before its microcode update.
        Err(ApplyResult::Unsupported) if form.is_amd() => 0,
        Err(ApplyResult::Unsupported) => return (State::Unsupported, 0),
        Err(_) => return (State::Failed, 0),
    };
    let per_task = enable && ssb.per_task();
    if form.is_amd() {
        // The baseline owns the form's SSBD bit as it owns SPEC_CTRL's:
        // set for every task in `SsbMode::Disable` (Linux
        // `x86_amd_ssb_disable`), clear otherwise, and for a per-task mode
        // shown to take and drop first.
        let hold = if enable && baseline.ssbd {
            Hold::Set
        } else if per_task {
            Hold::ClearVerified
        } else {
            Hold::Clear
        };
        // SAFETY: inherited from `configure_current_cpu`.
        let Some(base) = (unsafe { amd_ssbd::hold_current_thread(cpu, form, hold) }) else {
            return (State::Failed, 0);
        };
        if hold == Hold::Set {
            bits |= SPEC_CTRL_SSBD as u8;
        }
        // SAFETY: inherited from `configure_current_cpu`.
        if per_task && !unsafe { arm_amd_ssbd_switch(cpu, form, base) } {
            return (State::Failed, 0);
        }
    } else if per_task && features.ssbd {
        // The baseline left SSBD clear. Prove this CPU can give it to a
        // task that asks, and hand the running task its own setting back.
        // A CPU that advertises SSBD and does not honour it cannot keep
        // the prctl contract.
        // SAFETY: inherited from `configure_current_cpu`.
        if !unsafe { arm_ssbd_switch(cpu) } {
            return (State::Failed, 0);
        }
    }
    if per_task && (form.is_amd() || features.ssbd) {
        bits |= VERIFIED_SSBD_SWITCH;
    }
    (
        if enable {
            State::Protected
        } else {
            State::Disabled
        },
        bits,
    )
}

#[cfg(target_arch = "aarch64")]
unsafe fn configure_aarch64(policy: Policy) -> State {
    if crate::aarch64::ssbs::caps() < 2 {
        return State::Unsupported;
    }
    let expected = matches!(policy, Policy::Protected);
    // Linux `spectre_v4_enable_hw_mitigation`: DSSBS decides PSTATE.SSBS
    // on every exception entry, PSTATE.SSBS the code running now.
    // SAFETY: capability checked above; inherited EL1 contract.
    unsafe { crate::aarch64::ssbs::set_entry_default(expected) };
    if expected {
        // SAFETY: capability checked above; inherited EL1 contract.
        unsafe { crate::aarch64::ssbs::enable() };
    } else {
        // SAFETY: capability checked above; inherited EL1 contract.
        unsafe { crate::aarch64::ssbs::disable() };
    }
    // SAFETY: same capability and EL1 contract as the write above.
    if unsafe { crate::aarch64::ssbs::is_enabled() } != expected
        // SAFETY: as above.
        || unsafe { crate::aarch64::ssbs::entry_default_protected() } != expected
    {
        State::Failed
    } else if expected {
        State::Protected
    } else {
        State::Disabled
    }
}
