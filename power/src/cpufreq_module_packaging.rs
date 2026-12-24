// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cpufreq vendor-driver module packaging admission (Refs #2932).
//!
//! The vendor-first precedence decision landed; module
//! packaging of the vendor drivers remains. A cpufreq vendor
//! driver as a `.ko` (amd-pstate, intel_pstate, cppc, acpi-
//! cpufreq) registers through the module KABI, and packaging
//! admission decides: does this module's declared hardware
//! match the machine, may it preempt the fallback driver
//! already bound, and what happens on unload when it owns the
//! policy. Getting preemption wrong leaves two drivers
//! fighting over the same MSRs; getting unload wrong leaves
//! the policy pointing into freed module text.
//!
//! This module is that admission decision, pure: module
//! declaration + machine facts + current binding in,
//! load/preempt/refuse out.

/// cpufreq driver kind, in Linux precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CpufreqDriverKind {
    /// ACPI _PSS fallback (lowest precedence).
    AcpiPss,
    /// ACPI CPPC.
    Cppc,
    /// AMD P-State.
    AmdPstate,
    /// Intel P-State (highest precedence on its hardware).
    IntelPstate,
}

impl CpufreqDriverKind {
    /// Precedence rank; higher preempts lower.
    pub const fn precedence(self) -> u8 {
        match self {
            Self::AcpiPss => 0,
            Self::Cppc => 1,
            Self::AmdPstate | Self::IntelPstate => 2,
        }
    }
}

/// CPU vendor of the machine / module target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CpuVendor {
    /// AMD.
    Amd,
    /// Intel.
    Intel,
    /// Other / ARM (SCMI territory).
    Other,
}

/// A cpufreq module's packaging declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpufreqModuleDecl {
    /// Driver kind.
    pub kind: CpufreqDriverKind,
    /// Vendor the module targets (`Other` = vendor-agnostic).
    pub target_vendor: CpuVendor,
    /// Module supports unload while owning the policy
    /// (hands back to the fallback driver).
    pub unload_handoff: bool,
}

/// Machine + binding facts at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineFacts {
    /// CPU vendor.
    pub vendor: CpuVendor,
    /// CPPC advertised by firmware.
    pub cppc_advertised: bool,
    /// _PSS table present.
    pub pss_present: bool,
    /// Driver currently bound, when any.
    pub bound: Option<CpufreqDriverKind>,
}

/// Packaging admission outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagingDecision {
    /// Load and bind (nothing bound, or preempting fallback).
    LoadAndBind {
        /// Driver being preempted, when any.
        preempts: Option<CpufreqDriverKind>,
    },
    /// Load but do not bind: a higher/equal driver owns the
    /// policy; this module waits for unload of the owner.
    LoadStandby,
    /// Refuse load.
    Refuse {
        /// Why.
        reason: RefuseReason,
    },
}

/// Why loading was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseReason {
    /// Module targets a different CPU vendor.
    WrongVendor,
    /// Hardware feature the driver needs is absent.
    HardwareAbsent,
    /// Same driver kind already bound (duplicate module).
    AlreadyBound,
}

/// Decide packaging admission for one cpufreq module.
pub fn admit_cpufreq_module(decl: CpufreqModuleDecl, machine: MachineFacts) -> PackagingDecision {
    if decl.target_vendor != CpuVendor::Other && decl.target_vendor != machine.vendor {
        return PackagingDecision::Refuse {
            reason: RefuseReason::WrongVendor,
        };
    }
    let hardware_present = match decl.kind {
        CpufreqDriverKind::AcpiPss => machine.pss_present,
        CpufreqDriverKind::Cppc => machine.cppc_advertised,
        CpufreqDriverKind::AmdPstate => machine.vendor == CpuVendor::Amd,
        CpufreqDriverKind::IntelPstate => machine.vendor == CpuVendor::Intel,
    };
    if !hardware_present {
        return PackagingDecision::Refuse {
            reason: RefuseReason::HardwareAbsent,
        };
    }
    match machine.bound {
        None => PackagingDecision::LoadAndBind { preempts: None },
        Some(bound) if bound == decl.kind => PackagingDecision::Refuse {
            reason: RefuseReason::AlreadyBound,
        },
        Some(bound) if decl.kind.precedence() > bound.precedence() => {
            PackagingDecision::LoadAndBind {
                preempts: Some(bound),
            }
        }
        Some(_) => PackagingDecision::LoadStandby,
    }
}

/// Unload decision for the bound driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnloadDecision {
    /// Unload and hand the policy to the fallback driver.
    HandoffToFallback,
    /// Unload refused: module owns the policy and cannot
    /// hand off; the machine would be left driverless.
    RefuseOwnsPolicy,
    /// Module does not own the policy; unload freely.
    UnloadFree,
}

/// Decide unload for a module given whether it owns the
/// policy and whether a fallback driver is available.
pub fn decide_unload(
    decl: CpufreqModuleDecl,
    owns_policy: bool,
    fallback_available: bool,
) -> UnloadDecision {
    if !owns_policy {
        return UnloadDecision::UnloadFree;
    }
    if decl.unload_handoff && fallback_available {
        UnloadDecision::HandoffToFallback
    } else {
        UnloadDecision::RefuseOwnsPolicy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amd_machine() -> MachineFacts {
        MachineFacts {
            vendor: CpuVendor::Amd,
            cppc_advertised: true,
            pss_present: true,
            bound: Some(CpufreqDriverKind::AcpiPss),
        }
    }

    fn decl(kind: CpufreqDriverKind, vendor: CpuVendor) -> CpufreqModuleDecl {
        CpufreqModuleDecl {
            kind,
            target_vendor: vendor,
            unload_handoff: true,
        }
    }

    #[test]
    fn vendor_driver_preempts_fallback() {
        assert_eq!(
            admit_cpufreq_module(
                decl(CpufreqDriverKind::AmdPstate, CpuVendor::Amd),
                amd_machine()
            ),
            PackagingDecision::LoadAndBind {
                preempts: Some(CpufreqDriverKind::AcpiPss)
            }
        );
    }

    #[test]
    fn wrong_vendor_and_absent_hardware_refused() {
        assert_eq!(
            admit_cpufreq_module(
                decl(CpufreqDriverKind::IntelPstate, CpuVendor::Intel),
                amd_machine()
            ),
            PackagingDecision::Refuse {
                reason: RefuseReason::WrongVendor
            }
        );
        let mut machine = amd_machine();
        machine.cppc_advertised = false;
        assert_eq!(
            admit_cpufreq_module(decl(CpufreqDriverKind::Cppc, CpuVendor::Other), machine),
            PackagingDecision::Refuse {
                reason: RefuseReason::HardwareAbsent
            }
        );
    }

    #[test]
    fn lower_precedence_waits_in_standby() {
        let mut machine = amd_machine();
        machine.bound = Some(CpufreqDriverKind::AmdPstate);
        assert_eq!(
            admit_cpufreq_module(decl(CpufreqDriverKind::Cppc, CpuVendor::Other), machine),
            PackagingDecision::LoadStandby
        );
        assert_eq!(
            admit_cpufreq_module(decl(CpufreqDriverKind::AmdPstate, CpuVendor::Amd), machine),
            PackagingDecision::Refuse {
                reason: RefuseReason::AlreadyBound
            }
        );
    }

    #[test]
    fn unload_rules() {
        let d = decl(CpufreqDriverKind::AmdPstate, CpuVendor::Amd);
        assert_eq!(decide_unload(d, false, false), UnloadDecision::UnloadFree);
        assert_eq!(
            decide_unload(d, true, true),
            UnloadDecision::HandoffToFallback
        );
        assert_eq!(
            decide_unload(d, true, false),
            UnloadDecision::RefuseOwnsPolicy
        );
        let mut no_handoff = d;
        no_handoff.unload_handoff = false;
        assert_eq!(
            decide_unload(no_handoff, true, true),
            UnloadDecision::RefuseOwnsPolicy
        );
    }
}
