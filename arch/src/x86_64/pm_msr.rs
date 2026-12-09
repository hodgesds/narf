// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2007 Rafael J. Wysocki <rjw@sisk.pl>
// Copyright (c) 2002 Pavel Machek <pavel@ucw.cz>
// Copyright (c) 2001 Patrick Mochel <mochel@osdl.org>
// Linux sources for portions of this file:
// - arch/x86/power/cpu.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/power/cpu.c
//   Original authors: Rafael J. Wysocki, Pavel Machek, Patrick Mochel
// Modified for NARF, 2026-12-08.

//! The MSRs a system sleep carries: Linux's `saved_context.saved_msrs`
//! (`arch/x86/power/cpu.c`: `pm_save_spec_msr`, `msr_build_context`,
//! `msr_save_context`, `msr_restore_context`).
//!
//! Firmware re-initialises the boot CPU on the way out of S3, and a
//! hibernation image wakes on a CPU the boot kernel configured for itself.
//! Either way the speculation-control MSRs no longer hold what this kernel
//! wrote. The application processors run their bring-up again and reapply
//! their policy; the boot CPU does not. So the suspend side reads the MSRs
//! of [`SAVED_MSRS`] ([`save_context`]) and the wake side writes them back
//! ([`restore_context`]), before a device resumes or a task runs.
//!
//! `IA32_SPEC_CTRL` is saved with the suspending task's SSBD bit in it, and
//! that task is the one the wake path returns to, so the restored value
//! agrees with the per-CPU switch state in [`super::spec_ctrl`].

#![cfg(target_arch = "x86_64")]

use narf_lib::sync::IrqSafeSpinLock;

use super::ident::Vendor;
use super::msr::{rdmsr_or_gp, wrmsr_or_gp, MsrFault};
use super::rtm_abort::MSR_IA32_TSX_FORCE_ABORT;
use super::spec_ctrl::{SpecCtrlFeatures, MSR_IA32_ARCH_CAPABILITIES, MSR_IA32_SPEC_CTRL};

pub const MSR_IA32_TSX_CTRL: u32 = 0x122;
pub const MSR_IA32_MCU_OPT_CTRL: u32 = 0x123;
pub const MSR_AMD64_LS_CFG: u32 = 0xC001_1020;
pub const MSR_AMD64_DE_CFG: u32 = 0xC001_1029;

/// `IA32_ARCH_CAPABILITIES.TSX_CTRL`: `IA32_TSX_CTRL` exists.
const ARCH_CAP_TSX_CTRL_MSR: u64 = 1 << 7;

/// Why an MSR is on the list: the `X86_FEATURE_*` column of Linux's
/// `pm_save_spec_msr` table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    /// `X86_FEATURE_MSR_SPEC_CTRL`: `IA32_SPEC_CTRL` is implemented.
    SpecCtrl,
    /// `X86_FEATURE_MSR_TSX_CTRL`: `IA32_ARCH_CAPABILITIES.TSX_CTRL`.
    TsxCtrl,
    /// `X86_FEATURE_TSX_FORCE_ABORT`: CPUID.7.0:EDX[13].
    TsxForceAbort,
    /// `X86_FEATURE_SRBDS_CTRL`: CPUID.7.0:EDX[9].
    SrbdsCtrl,
    /// `X86_FEATURE_LS_CFG_SSBD`: SSBD is a bit of the AMD `LS_CFG` MSR.
    LsCfgSsbd,
    /// `X86_FEATURE_LFENCE_RDTSC`: `LFENCE` serialises, which on AMD and
    /// Hygon is a `DE_CFG` bit the kernel sets.
    LfenceRdtsc,
}

/// Linux `pm_save_spec_msr`: the MSRs that hold speculation mitigations,
/// each with the feature that says the CPU has it. Restored in this order.
pub const SAVED_MSRS: [(u32, Gate); 6] = [
    (MSR_IA32_SPEC_CTRL, Gate::SpecCtrl),
    (MSR_IA32_TSX_CTRL, Gate::TsxCtrl),
    (MSR_IA32_TSX_FORCE_ABORT, Gate::TsxForceAbort),
    (MSR_IA32_MCU_OPT_CTRL, Gate::SrbdsCtrl),
    (MSR_AMD64_LS_CFG, Gate::LsCfgSsbd),
    (MSR_AMD64_DE_CFG, Gate::LfenceRdtsc),
];

/// One CPU's saved MSRs: Linux `struct saved_msrs`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SavedMsrs {
    /// Bit `i`: entry `i` of [`SAVED_MSRS`] is listed and could be read
    /// (Linux `saved_msr::valid`).
    valid: u8,
    values: [u64; SAVED_MSRS.len()],
}

impl SavedMsrs {
    /// Nothing saved; restoring it writes nothing.
    pub const EMPTY: Self = Self {
        valid: 0,
        values: [0; SAVED_MSRS.len()],
    };

    /// Linux `msr_build_context` and `msr_save_context`: list every MSR
    /// whose gate holds (`has`) and that reads without a fault, and record
    /// its value. Register access is passed in so tests can stand in for a
    /// CPU.
    pub fn save(has: impl Fn(Gate) -> bool, read: impl Fn(u32) -> Result<u64, MsrFault>) -> Self {
        let mut saved = Self::EMPTY;
        for (i, &(msr, gate)) in SAVED_MSRS.iter().enumerate() {
            if !has(gate) {
                continue;
            }
            if let Ok(value) = read(msr) {
                saved.valid |= 1 << i;
                saved.values[i] = value;
            }
        }
        saved
    }

    /// Linux `msr_restore_context`: write every saved value back. Returns
    /// the saved MSRs that then did not read back as saved, one bit per
    /// [`SAVED_MSRS`] index; Linux does not look.
    pub fn restore(
        &self,
        read: impl Fn(u32) -> Result<u64, MsrFault>,
        write: impl Fn(u32, u64) -> Result<(), MsrFault>,
    ) -> u8 {
        let mut lost = 0;
        for (i, &(msr, _)) in SAVED_MSRS.iter().enumerate() {
            if self.valid & (1 << i) == 0 {
                continue;
            }
            let value = self.values[i];
            if write(msr, value).is_err() || read(msr) != Ok(value) {
                lost |= 1 << i;
            }
        }
        lost
    }

    /// The saved value of `msr`, if it was saved.
    #[must_use]
    pub fn value(&self, msr: u32) -> Option<u64> {
        let i = SAVED_MSRS.iter().position(|&(listed, _)| listed == msr)?;
        (self.valid & (1 << i) != 0).then_some(self.values[i])
    }
}

/// The bit of a [`SavedMsrs::restore`] result that stands for `msr`.
#[must_use]
pub fn lost_bit(msr: u32) -> u8 {
    SAVED_MSRS
        .iter()
        .position(|&(listed, _)| listed == msr)
        .map_or(0, |i| 1 << i)
}

/// Whether the CPU executing this has the feature behind `gate`.
fn has(gate: Gate) -> bool {
    use super::cpuid::cpuid;
    let id = super::ident::read();
    // SAFETY: leaf 0 and the extended maximum are always defined.
    let (max_basic, max_ext) = unsafe { (cpuid(0, 0).0, cpuid(0x8000_0000, 0).0) };
    let leaf7_edx = if max_basic >= 7 {
        // SAFETY: the leaf is enumerated.
        unsafe { cpuid(7, 0).3 }
    } else {
        0
    };
    let amd = matches!(id.vendor, Vendor::Amd | Vendor::Hygon);
    match gate {
        Gate::SpecCtrl => {
            let features = SpecCtrlFeatures::probe();
            features.ibrs || features.stibp || features.ssbd
        }
        // CPUID.7.0:EDX[29] enumerates IA32_ARCH_CAPABILITIES.
        Gate::TsxCtrl => {
            leaf7_edx & (1 << 29) != 0
                && rdmsr_or_gp(MSR_IA32_ARCH_CAPABILITIES)
                    .is_ok_and(|caps| caps & ARCH_CAP_TSX_CTRL_MSR != 0)
        }
        Gate::TsxForceAbort => leaf7_edx & (1 << 13) != 0,
        Gate::SrbdsCtrl => leaf7_edx & (1 << 9) != 0,
        // Linux `bsp_init_amd` / `bsp_init_hygon`: AMD families 15h to 17h
        // and Hygon, when CPUID.8000_0008:EBX enumerates neither AMD_SSBD
        // (bit 24) nor VIRT_SSBD (bit 25).
        Gate::LsCfgSsbd => {
            let family_has_bit = match id.vendor {
                Vendor::Amd => (0x15..=0x17).contains(&id.family),
                Vendor::Hygon => true,
                _ => false,
            };
            let ebx = if max_ext >= 0x8000_0008 {
                // SAFETY: the leaf is enumerated.
                unsafe { cpuid(0x8000_0008, 0).1 }
            } else {
                0
            };
            family_has_bit && ebx & ((1 << 24) | (1 << 25)) == 0
        }
        // Linux sets the feature for every vendor whose LFENCE serialises
        // and lets the first read drop the CPUs without the MSR. Only AMD
        // and Hygon have it; older families of theirs still fail the read.
        Gate::LfenceRdtsc => amd,
    }
}

/// The boot CPU's MSRs as it went to sleep. Part of a hibernation image, so
/// the restored image finds what it saved.
static CONTEXT: IrqSafeSpinLock<SavedMsrs> = IrqSafeSpinLock::new(SavedMsrs::EMPTY);

/// Record the current CPU's [`SAVED_MSRS`]: the `msr_save_context` step of
/// Linux `__save_processor_state`.
///
/// # Safety
/// CPL0 on the CPU that will wake, with interrupts masked and no task
/// switch between this and the sleep.
pub unsafe fn save_context() {
    *CONTEXT.lock() = SavedMsrs::save(has, rdmsr_or_gp);
}

/// Write the MSRs [`save_context`] recorded back to the current CPU: the
/// `msr_restore_context` step of Linux `__restore_processor_state`. Linux
/// runs it after the microcode reload, because microcode provides some of
/// these MSRs; a write that faults here is survived, as there.
///
/// The published speculation state of a CPU promises a read-back
/// (`crate::speculation::state`). If `IA32_SPEC_CTRL` does not take its
/// saved value, the CPU's last policy transition runs again and either
/// verifies the controls or records the failure. Returns the
/// [`SavedMsrs::restore`] result.
///
/// # Safety
/// CPL0 on the CPU that called [`save_context`], interrupts masked, with
/// the kernel's page tables, IDT and per-CPU base live again.
pub unsafe fn restore_context() -> u8 {
    let saved = *CONTEXT.lock();
    let lost = saved.restore(rdmsr_or_gp, wrmsr_or_gp);
    if lost & lost_bit(MSR_IA32_SPEC_CTRL) != 0 {
        // SAFETY: the caller's contract is that of a policy transition on
        // the current CPU.
        let _ = unsafe { crate::speculation::reverify_current_cpu() };
    }
    lost
}

/// The MSRs last saved. Diagnostic and test use.
#[must_use]
pub fn saved_context() -> SavedMsrs {
    *CONTEXT.lock()
}

#[doc(hidden)]
pub fn __reset_for_test() {
    *CONTEXT.lock() = SavedMsrs::EMPTY;
}
