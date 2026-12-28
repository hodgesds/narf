// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel VMX P0/P1 foundation: detection, capability decode, VMCS
//! field encodings, VM-exit decode, and an enablement *plan*.
//!
//! Spec: `arch/specification/virt-confidential.md` §1. Architecture
//! references are to the Intel SDM, Vol. 3C (chapter numbering varies
//! by edition, so sections are cited by title): "Introduction to
//! Virtual Machine Extensions", "Virtual-Machine Control Structures",
//! "VM Entries", "VM Exits", Appendix A ("VMX Capability Reporting
//! Facility"), Appendix B ("Field Encoding in VMCS"), and Appendix C
//! ("VMX Basic Exit Reasons").
//!
//! This slice is deliberately decode-and-plan only. Nothing here
//! executes VMXON, VMPTRLD, VMREAD/VMWRITE, or VMLAUNCH/VMRESUME, and
//! no guest is ever entered. Real enablement (allocating VMXON/VMCS
//! regions, setting CR4.VMXE, VMXON, programming guest/host state)
//! is a later slice and is untested on silicon until Daniel runs it
//! on Intel hardware. EPT construction belongs to the sibling
//! EPT/NPT lane; this module only decodes the EPT/VPID capability
//! MSR. AMD SVM is `super::svm`.
//!
//! Everything except [`caps`] / [`read_basic`] is pure logic over
//! raw register values, so it is fixture-validated in
//! `arch/src/tests.rs` (`arch/vmx`) without needing VMX hardware.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::rdmsr;

// ---------------------------------------------------------------------
// MSR indices (SDM Appendix A; IA32_FEATURE_CONTROL is Vol. 3C,
// "Enabling and Entering VMX Operation").
// ---------------------------------------------------------------------

pub const MSR_IA32_FEATURE_CONTROL: u32 = 0x3A;
pub const MSR_IA32_VMX_BASIC: u32 = 0x480;
pub const MSR_IA32_VMX_PINBASED_CTLS: u32 = 0x481;
pub const MSR_IA32_VMX_PROCBASED_CTLS: u32 = 0x482;
pub const MSR_IA32_VMX_EXIT_CTLS: u32 = 0x483;
pub const MSR_IA32_VMX_ENTRY_CTLS: u32 = 0x484;
pub const MSR_IA32_VMX_MISC: u32 = 0x485;
pub const MSR_IA32_VMX_CR0_FIXED0: u32 = 0x486;
pub const MSR_IA32_VMX_CR0_FIXED1: u32 = 0x487;
pub const MSR_IA32_VMX_CR4_FIXED0: u32 = 0x488;
pub const MSR_IA32_VMX_CR4_FIXED1: u32 = 0x489;
pub const MSR_IA32_VMX_VMCS_ENUM: u32 = 0x48A;
pub const MSR_IA32_VMX_PROCBASED_CTLS2: u32 = 0x48B;
pub const MSR_IA32_VMX_EPT_VPID_CAP: u32 = 0x48C;
pub const MSR_IA32_VMX_TRUE_PINBASED_CTLS: u32 = 0x48D;
pub const MSR_IA32_VMX_TRUE_PROCBASED_CTLS: u32 = 0x48E;
pub const MSR_IA32_VMX_TRUE_EXIT_CTLS: u32 = 0x48F;
pub const MSR_IA32_VMX_TRUE_ENTRY_CTLS: u32 = 0x490;
pub const MSR_IA32_VMX_VMFUNC: u32 = 0x491;

/// CPUID.01H:ECX.VMX[bit 5] (SDM, "Discovery of Support for VMX").
pub const CPUID_LEAF1_ECX_VMX: u32 = 1 << 5;
/// CR4.VMXE[bit 13] must be 1 before VMXON (SDM, "Enabling and
/// Entering VMX Operation").
pub const CR4_VMXE: u64 = 1 << 13;

/// Pure form of the CPUID check, for fixtures.
pub const fn cpuid_advertises_vmx(leaf1_ecx: u32) -> bool {
    leaf1_ecx & CPUID_LEAF1_ECX_VMX != 0
}

// ---------------------------------------------------------------------
// IA32_FEATURE_CONTROL (SDM, "Enabling and Entering VMX Operation"):
// bit 0 lock, bit 1 VMXON in SMX, bit 2 VMXON outside SMX. Once the
// lock bit is set the MSR cannot be changed until reset, so a locked
// MSR with bit 2 clear means firmware has disabled VMX for us.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum FeatureControlState {
    /// Lock bit clear: software may still set lock + VMXON-outside-SMX
    /// (the plan in [`EnablePlan`] records that step; nothing here
    /// writes the MSR).
    Unlocked {
        vmxon_in_smx: bool,
        vmxon_outside_smx: bool,
    },
    /// Locked with VMXON outside SMX enabled: VMXON is permitted.
    LockedVmxEnabled { vmxon_in_smx: bool },
    /// Locked with VMXON outside SMX disabled: firmware disabled VMX;
    /// VMXON would #GP and the lock cannot be undone until reset.
    LockedVmxDisabled { vmxon_in_smx: bool },
}

impl FeatureControlState {
    pub const fn decode(raw: u64) -> Self {
        let vmxon_in_smx = raw & (1 << 1) != 0;
        let vmxon_outside_smx = raw & (1 << 2) != 0;
        if raw & (1 << 0) == 0 {
            Self::Unlocked {
                vmxon_in_smx,
                vmxon_outside_smx,
            }
        } else if vmxon_outside_smx {
            Self::LockedVmxEnabled { vmxon_in_smx }
        } else {
            Self::LockedVmxDisabled { vmxon_in_smx }
        }
    }

    /// Value software would write to lock the MSR with VMXON outside
    /// SMX enabled, preserving the in-SMX bit as firmware left it.
    /// Only meaningful from [`Self::Unlocked`]; `None` once locked.
    pub const fn lock_with_vmx_enabled(self) -> Option<u64> {
        match self {
            Self::Unlocked { vmxon_in_smx, .. } => {
                Some((1 << 0) | (1 << 2) | if vmxon_in_smx { 1 << 1 } else { 0 })
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------
// IA32_VMX_BASIC (SDM Appendix A.1): bits 30:0 VMCS revision
// identifier, bits 44:32 VMCS region size, bit 48 physical addresses
// limited to 32 bits, bit 49 dual-monitor treatment of SMI/SMM,
// bits 53:50 VMCS memory type, bit 54 VM-exit information for
// INS/OUTS, bit 55 "true" control MSRs present.
// ---------------------------------------------------------------------

/// VMCS memory type encoding 6 = write-back (SDM Appendix A.1; the
/// same memory-type encoding as the MTRR/PAT architectural types).
pub const VMCS_MEMORY_TYPE_WRITE_BACK: u8 = 6;
/// A VMCS region is at most 4 KiB and 4 KiB aligned (SDM,
/// "Format of the VMCS Region").
pub const VMCS_REGION_MAX_SIZE: u32 = 4096;
pub const VMCS_REGION_ALIGN: u64 = 4096;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VmxBasic {
    pub revision_id: u32,
    pub vmcs_region_size: u16,
    pub physaddr_32bit: bool,
    pub dual_monitor: bool,
    pub memory_type: u8,
    pub ins_outs_exit_info: bool,
    pub true_ctls: bool,
}

impl VmxBasic {
    pub const fn decode(raw: u64) -> Self {
        Self {
            revision_id: (raw & 0x7FFF_FFFF) as u32,
            vmcs_region_size: ((raw >> 32) & 0x1FFF) as u16,
            physaddr_32bit: raw & (1 << 48) != 0,
            dual_monitor: raw & (1 << 49) != 0,
            memory_type: ((raw >> 50) & 0xF) as u8,
            ins_outs_exit_info: raw & (1 << 54) != 0,
            true_ctls: raw & (1 << 55) != 0,
        }
    }

    /// Sanity of the reported region size: non-zero and within the
    /// architectural 4 KiB cap. A zero size on a VMX-advertising CPU
    /// means the MSR read was not real (see the `arch/vmx` smoke).
    pub const fn region_size_plausible(self) -> bool {
        self.vmcs_region_size != 0 && (self.vmcs_region_size as u32) <= VMCS_REGION_MAX_SIZE
    }
}

// ---------------------------------------------------------------------
// VM-execution / VM-exit / VM-entry control capability MSRs
// (SDM Appendix A.2-A.5). Each reports, per control bit, the allowed
// settings: the low 32 bits are the allowed-0 settings (a clear bit
// may be 0; a set bit must be 1), the high 32 bits are the
// allowed-1 settings (a set bit may be 1; a clear bit must be 0).
// SDM Vol. 3D A.3.1: "VM entry allows control X to be 0 if bit X in
// the MSR is cleared to 0; if bit X in the MSR is set to 1, VM entry
// fails if control X is 0" (Linux `adjust_vmx_controls`:
// `ctl &= high; ctl |= low`).
// ---------------------------------------------------------------------

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlCaps {
    /// Bits that must be 1 in the corresponding VMCS control field.
    pub must_be_one: u32,
    /// Bits that may be 1; every other bit must be 0.
    pub may_be_one: u32,
}

impl ControlCaps {
    pub const fn decode(raw: u64) -> Self {
        Self {
            must_be_one: raw as u32,
            may_be_one: (raw >> 32) as u32,
        }
    }

    /// The SDM adjustment: force must-be-1 bits on, force
    /// must-be-0 bits off, keep the caller's choice elsewhere.
    pub const fn adjust(self, desired: u32) -> u32 {
        (desired | self.must_be_one) & self.may_be_one
    }

    /// Whether `value` is a legal setting of the control field.
    pub const fn allows(self, value: u32) -> bool {
        value & self.must_be_one == self.must_be_one && value & !self.may_be_one == 0
    }

    pub const fn can_enable(self, bit: u32) -> bool {
        self.may_be_one & bit != 0
    }
}

/// Which MSR reports a control field's capabilities. When
/// IA32_VMX_BASIC bit 55 is set, the TRUE MSRs report the real
/// allowed settings; otherwise the legacy MSRs fold in the
/// default-1 reserved bits (SDM Appendix A.2).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum ControlKind {
    PinBased,
    PrimaryProcBased,
    SecondaryProcBased,
    VmExit,
    VmEntry,
}

impl ControlKind {
    pub const fn msr(self, true_ctls: bool) -> u32 {
        match (self, true_ctls) {
            (Self::PinBased, true) => MSR_IA32_VMX_TRUE_PINBASED_CTLS,
            (Self::PinBased, false) => MSR_IA32_VMX_PINBASED_CTLS,
            (Self::PrimaryProcBased, true) => MSR_IA32_VMX_TRUE_PROCBASED_CTLS,
            (Self::PrimaryProcBased, false) => MSR_IA32_VMX_PROCBASED_CTLS,
            // Secondary controls have no legacy/true split.
            (Self::SecondaryProcBased, _) => MSR_IA32_VMX_PROCBASED_CTLS2,
            (Self::VmExit, true) => MSR_IA32_VMX_TRUE_EXIT_CTLS,
            (Self::VmExit, false) => MSR_IA32_VMX_EXIT_CTLS,
            (Self::VmEntry, true) => MSR_IA32_VMX_TRUE_ENTRY_CTLS,
            (Self::VmEntry, false) => MSR_IA32_VMX_ENTRY_CTLS,
        }
    }
}

// Pin-based VM-execution controls (SDM, "Pin-Based VM-Execution
// Controls"). Reserved bits are not named.
pub mod pin {
    pub const EXTERNAL_INTERRUPT_EXITING: u32 = 1 << 0;
    pub const NMI_EXITING: u32 = 1 << 3;
    pub const VIRTUAL_NMIS: u32 = 1 << 5;
    pub const ACTIVATE_VMX_PREEMPTION_TIMER: u32 = 1 << 6;
    pub const PROCESS_POSTED_INTERRUPTS: u32 = 1 << 7;
}

// Primary processor-based VM-execution controls (SDM,
// "Processor-Based VM-Execution Controls").
pub mod proc_primary {
    pub const INTERRUPT_WINDOW_EXITING: u32 = 1 << 2;
    pub const USE_TSC_OFFSETTING: u32 = 1 << 3;
    pub const HLT_EXITING: u32 = 1 << 7;
    pub const INVLPG_EXITING: u32 = 1 << 9;
    pub const MWAIT_EXITING: u32 = 1 << 10;
    pub const RDPMC_EXITING: u32 = 1 << 11;
    pub const RDTSC_EXITING: u32 = 1 << 12;
    pub const CR3_LOAD_EXITING: u32 = 1 << 15;
    pub const CR3_STORE_EXITING: u32 = 1 << 16;
    pub const ACTIVATE_TERTIARY_CONTROLS: u32 = 1 << 17;
    pub const CR8_LOAD_EXITING: u32 = 1 << 19;
    pub const CR8_STORE_EXITING: u32 = 1 << 20;
    pub const USE_TPR_SHADOW: u32 = 1 << 21;
    pub const NMI_WINDOW_EXITING: u32 = 1 << 22;
    pub const MOV_DR_EXITING: u32 = 1 << 23;
    pub const UNCONDITIONAL_IO_EXITING: u32 = 1 << 24;
    pub const USE_IO_BITMAPS: u32 = 1 << 25;
    pub const MONITOR_TRAP_FLAG: u32 = 1 << 27;
    pub const USE_MSR_BITMAPS: u32 = 1 << 28;
    pub const MONITOR_EXITING: u32 = 1 << 29;
    pub const PAUSE_EXITING: u32 = 1 << 30;
    pub const ACTIVATE_SECONDARY_CONTROLS: u32 = 1 << 31;
}

// Secondary processor-based VM-execution controls (SDM,
// "Processor-Based VM-Execution Controls"). Only consulted when
// `proc_primary::ACTIVATE_SECONDARY_CONTROLS` is set.
pub mod proc_secondary {
    pub const VIRTUALIZE_APIC_ACCESSES: u32 = 1 << 0;
    pub const ENABLE_EPT: u32 = 1 << 1;
    pub const DESCRIPTOR_TABLE_EXITING: u32 = 1 << 2;
    pub const ENABLE_RDTSCP: u32 = 1 << 3;
    pub const VIRTUALIZE_X2APIC_MODE: u32 = 1 << 4;
    pub const ENABLE_VPID: u32 = 1 << 5;
    pub const WBINVD_EXITING: u32 = 1 << 6;
    pub const UNRESTRICTED_GUEST: u32 = 1 << 7;
    pub const APIC_REGISTER_VIRTUALIZATION: u32 = 1 << 8;
    pub const VIRTUAL_INTERRUPT_DELIVERY: u32 = 1 << 9;
    pub const PAUSE_LOOP_EXITING: u32 = 1 << 10;
    pub const RDRAND_EXITING: u32 = 1 << 11;
    pub const ENABLE_INVPCID: u32 = 1 << 12;
    pub const ENABLE_VM_FUNCTIONS: u32 = 1 << 13;
    pub const VMCS_SHADOWING: u32 = 1 << 14;
    pub const ENABLE_ENCLS_EXITING: u32 = 1 << 15;
    pub const RDSEED_EXITING: u32 = 1 << 16;
    pub const ENABLE_PML: u32 = 1 << 17;
    pub const EPT_VIOLATION_VE: u32 = 1 << 18;
    pub const CONCEAL_VMX_FROM_PT: u32 = 1 << 19;
    pub const ENABLE_XSAVES_XRSTORS: u32 = 1 << 20;
    pub const MODE_BASED_EXECUTE_CONTROL_EPT: u32 = 1 << 22;
    pub const SUBPAGE_PERMISSIONS_EPT: u32 = 1 << 23;
    pub const INTEL_PT_USES_GUEST_PHYSICAL: u32 = 1 << 24;
    pub const USE_TSC_SCALING: u32 = 1 << 25;
    pub const ENABLE_USER_WAIT_PAUSE: u32 = 1 << 26;
    pub const ENABLE_PCONFIG: u32 = 1 << 27;
    pub const ENABLE_ENCLV_EXITING: u32 = 1 << 28;
}

// VM-exit controls (SDM, "VM-Exit Controls"). The CET / PT load
// bits past 22 are left unnamed until a slice needs them; the raw
// allowed masks in `ControlCaps` still carry them. The PKRS load
// is named: it is the host half of guest PKRS save/restore (every
// VM exit saves IA32_PKRS into the guest-state field; this bit
// makes the exit load the host-state field back).
pub mod exit_ctl {
    pub const SAVE_DEBUG_CONTROLS: u32 = 1 << 2;
    pub const HOST_ADDRESS_SPACE_SIZE: u32 = 1 << 9;
    pub const LOAD_IA32_PERF_GLOBAL_CTRL: u32 = 1 << 12;
    pub const ACKNOWLEDGE_INTERRUPT_ON_EXIT: u32 = 1 << 15;
    pub const SAVE_IA32_PAT: u32 = 1 << 18;
    pub const LOAD_IA32_PAT: u32 = 1 << 19;
    pub const SAVE_IA32_EFER: u32 = 1 << 20;
    pub const LOAD_IA32_EFER: u32 = 1 << 21;
    pub const SAVE_VMX_PREEMPTION_TIMER: u32 = 1 << 22;
    pub const LOAD_IA32_PKRS: u32 = 1 << 29;
}

// VM-entry controls (SDM, "VM-Entry Controls").
pub mod entry_ctl {
    pub const LOAD_DEBUG_CONTROLS: u32 = 1 << 2;
    pub const IA32E_MODE_GUEST: u32 = 1 << 9;
    pub const ENTRY_TO_SMM: u32 = 1 << 10;
    pub const DEACTIVATE_DUAL_MONITOR: u32 = 1 << 11;
    pub const LOAD_IA32_PERF_GLOBAL_CTRL: u32 = 1 << 13;
    pub const LOAD_IA32_PAT: u32 = 1 << 14;
    pub const LOAD_IA32_EFER: u32 = 1 << 15;
    /// Load IA32_PKRS from the guest-state field on entry (the
    /// guest half of PKRS save/restore; pair with
    /// `exit_ctl::LOAD_IA32_PKRS`).
    pub const LOAD_IA32_PKRS: u32 = 1 << 22;
}

// ---------------------------------------------------------------------
// IA32_VMX_EPT_VPID_CAP (SDM Appendix A.10). Capability decode only;
// EPTP construction and page-table format are the sibling EPT lane.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EptVpidCaps {
    pub raw: u64,
    pub execute_only_pages: bool,
    pub page_walk_length_4: bool,
    pub ept_memory_type_uc: bool,
    pub ept_memory_type_wb: bool,
    pub large_page_2mib: bool,
    pub large_page_1gib: bool,
    pub invept: bool,
    pub ept_accessed_dirty: bool,
    pub advanced_ept_violation_info: bool,
    pub invept_individual_address: bool,
    pub invept_single_context: bool,
    pub invept_all_contexts: bool,
    pub invvpid: bool,
    pub invvpid_individual_address: bool,
    pub invvpid_single_context: bool,
    pub invvpid_all_contexts: bool,
    pub invvpid_single_context_retain_globals: bool,
}

impl EptVpidCaps {
    pub const fn decode(raw: u64) -> Self {
        Self {
            raw,
            execute_only_pages: raw & (1u64 << 0) != 0,
            page_walk_length_4: raw & (1u64 << 6) != 0,
            ept_memory_type_uc: raw & (1u64 << 8) != 0,
            ept_memory_type_wb: raw & (1u64 << 14) != 0,
            large_page_2mib: raw & (1u64 << 16) != 0,
            large_page_1gib: raw & (1u64 << 17) != 0,
            invept: raw & (1u64 << 20) != 0,
            ept_accessed_dirty: raw & (1u64 << 21) != 0,
            advanced_ept_violation_info: raw & (1u64 << 22) != 0,
            invept_individual_address: raw & (1u64 << 24) != 0,
            invept_single_context: raw & (1u64 << 25) != 0,
            invept_all_contexts: raw & (1u64 << 26) != 0,
            invvpid: raw & (1u64 << 32) != 0,
            invvpid_individual_address: raw & (1u64 << 40) != 0,
            invvpid_single_context: raw & (1u64 << 41) != 0,
            invvpid_all_contexts: raw & (1u64 << 42) != 0,
            invvpid_single_context_retain_globals: raw & (1u64 << 43) != 0,
        }
    }
}

// ---------------------------------------------------------------------
// Aggregate capability snapshot. `caps()` keeps its original shape
// for existing callers; the fuller decode is `VmxCapabilityMsrs`.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, Debug, Default)]
pub struct VmxCaps {
    pub supported: bool,
    pub feature_locked: bool,
    pub vmxon_outside_smx: bool,
    pub basic: VmxBasic,
    pub ept_supported: bool,
    pub vpid_supported: bool,
    pub unrestricted_guest: bool,
    pub apicv: bool,
    pub vmcs_shadowing: bool,
}

/// Raw capability-MSR values plus their decodes, as read once VMXON
/// is permitted. Constructed purely from raw values in fixtures.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VmxCapabilityMsrs {
    pub basic: VmxBasic,
    pub pin_based: ControlCaps,
    pub primary_proc_based: ControlCaps,
    pub secondary_proc_based: ControlCaps,
    pub vm_exit: ControlCaps,
    pub vm_entry: ControlCaps,
    pub ept_vpid: EptVpidCaps,
}

impl VmxCapabilityMsrs {
    pub const fn from_raw(
        basic: u64,
        pin_based: u64,
        primary_proc_based: u64,
        secondary_proc_based: u64,
        vm_exit: u64,
        vm_entry: u64,
        ept_vpid: u64,
    ) -> Self {
        Self {
            basic: VmxBasic::decode(basic),
            pin_based: ControlCaps::decode(pin_based),
            primary_proc_based: ControlCaps::decode(primary_proc_based),
            secondary_proc_based: ControlCaps::decode(secondary_proc_based),
            vm_exit: ControlCaps::decode(vm_exit),
            vm_entry: ControlCaps::decode(vm_entry),
            ept_vpid: EptVpidCaps::decode(ept_vpid),
        }
    }

    /// Secondary controls are only usable if the primary field can
    /// activate them; report the feature only when both hold.
    pub const fn secondary_can_enable(&self, bit: u32) -> bool {
        self.primary_proc_based
            .can_enable(proc_primary::ACTIVATE_SECONDARY_CONTROLS)
            && self.secondary_proc_based.can_enable(bit)
    }
}

pub fn caps() -> VmxCaps {
    // SAFETY: leaf 1 always defined.
    let (_, _, ecx, _) = unsafe { cpuid(1, 0) };
    let supported = cpuid_advertises_vmx(ecx);
    if !supported {
        return VmxCaps::default();
    }

    // SAFETY: caller is at CPL=0; FEATURE_CONTROL is architectural.
    let fc = unsafe { rdmsr(MSR_IA32_FEATURE_CONTROL) };
    let state = FeatureControlState::decode(fc);
    let feature_locked = !matches!(state, FeatureControlState::Unlocked { .. });
    let vmxon_outside_smx = matches!(state, FeatureControlState::LockedVmxEnabled { .. })
        || matches!(
            state,
            FeatureControlState::Unlocked {
                vmxon_outside_smx: true,
                ..
            }
        );

    // VMX capability MSRs are only architecturally readable once VMX
    // is supported and VMXON outside SMX is enabled and locked; on a
    // firmware-disabled part RDMSR may #GP. Return the
    // supported-but-unusable snapshot instead of probing.
    if !matches!(state, FeatureControlState::LockedVmxEnabled { .. }) {
        return VmxCaps {
            supported,
            feature_locked,
            vmxon_outside_smx,
            ..VmxCaps::default()
        };
    }

    // SAFETY: VMX supported + locked + VMXON-outside-SMX guarantees
    // the capability MSRs exist.
    let basic = VmxBasic::decode(unsafe { rdmsr(MSR_IA32_VMX_BASIC) });
    // SAFETY: same.
    let secondary = ControlCaps::decode(unsafe { rdmsr(MSR_IA32_VMX_PROCBASED_CTLS2) });

    VmxCaps {
        supported,
        feature_locked,
        vmxon_outside_smx,
        basic,
        ept_supported: secondary.can_enable(proc_secondary::ENABLE_EPT),
        vpid_supported: secondary.can_enable(proc_secondary::ENABLE_VPID),
        unrestricted_guest: secondary.can_enable(proc_secondary::UNRESTRICTED_GUEST),
        apicv: secondary.can_enable(proc_secondary::APIC_REGISTER_VIRTUALIZATION),
        vmcs_shadowing: secondary.can_enable(proc_secondary::VMCS_SHADOWING),
    }
}

/// Read `IA32_VMX_BASIC`.
///
/// # Safety
/// CPL = 0; VMX is supported and `IA32_FEATURE_CONTROL` is locked
/// with VMXON outside SMX enabled.
pub unsafe fn read_basic() -> VmxBasic {
    // SAFETY: caller-asserted.
    VmxBasic::decode(unsafe { rdmsr(MSR_IA32_VMX_BASIC) })
}

/// Read the full capability-MSR set, honouring the TRUE/legacy MSR
/// selection from IA32_VMX_BASIC bit 55.
///
/// # Safety
/// Same as [`read_basic`].
pub unsafe fn read_capability_msrs() -> VmxCapabilityMsrs {
    // SAFETY: caller-asserted for every read below.
    unsafe {
        let basic_raw = rdmsr(MSR_IA32_VMX_BASIC);
        let true_ctls = VmxBasic::decode(basic_raw).true_ctls;
        VmxCapabilityMsrs::from_raw(
            basic_raw,
            rdmsr(ControlKind::PinBased.msr(true_ctls)),
            rdmsr(ControlKind::PrimaryProcBased.msr(true_ctls)),
            rdmsr(MSR_IA32_VMX_PROCBASED_CTLS2),
            rdmsr(ControlKind::VmExit.msr(true_ctls)),
            rdmsr(ControlKind::VmEntry.msr(true_ctls)),
            rdmsr(MSR_IA32_VMX_EPT_VPID_CAP),
        )
    }
}

// ---------------------------------------------------------------------
// VMCS field encodings (SDM, "VMREAD, VMWRITE, and Encodings of
// VMCS Fields" + Appendix B). Encoding layout: bit 0 access type
// (0 full, 1 high 32 bits of a 64-bit field), bits 9:1 index,
// bits 11:10 type (0 control, 1 read-only data, 2 guest state,
// 3 host state), bit 12 reserved, bits 14:13 width (0 16-bit,
// 1 64-bit, 2 32-bit, 3 natural-width), bits 31:15 reserved.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum VmcsFieldType {
    Control,
    ReadOnly,
    GuestState,
    HostState,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum VmcsFieldWidth {
    Bits16,
    Bits64,
    Bits32,
    Natural,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct VmcsFieldEncoding {
    pub access_high: bool,
    pub index: u16,
    pub field_type: VmcsFieldType,
    pub width: VmcsFieldWidth,
}

impl VmcsFieldEncoding {
    /// Decode an encoding, rejecting reserved bits and a high-access
    /// encoding of a non-64-bit field. This validates the *shape*;
    /// whether the index names a real field is Appendix B's table,
    /// of which [`field`] names the subset this foundation needs.
    pub const fn decode(raw: u32) -> Option<Self> {
        if raw & !0x7FFF != 0 || raw & (1 << 12) != 0 {
            return None;
        }
        let width = match (raw >> 13) & 0x3 {
            0 => VmcsFieldWidth::Bits16,
            1 => VmcsFieldWidth::Bits64,
            2 => VmcsFieldWidth::Bits32,
            _ => VmcsFieldWidth::Natural,
        };
        let access_high = raw & 1 != 0;
        if access_high && !matches!(width, VmcsFieldWidth::Bits64) {
            return None;
        }
        Some(Self {
            access_high,
            index: ((raw >> 1) & 0x1FF) as u16,
            field_type: match (raw >> 10) & 0x3 {
                0 => VmcsFieldType::Control,
                1 => VmcsFieldType::ReadOnly,
                2 => VmcsFieldType::GuestState,
                _ => VmcsFieldType::HostState,
            },
            width,
        })
    }

    pub const fn encode(self) -> u32 {
        let width = match self.width {
            VmcsFieldWidth::Bits16 => 0,
            VmcsFieldWidth::Bits64 => 1,
            VmcsFieldWidth::Bits32 => 2,
            VmcsFieldWidth::Natural => 3,
        };
        let field_type = match self.field_type {
            VmcsFieldType::Control => 0,
            VmcsFieldType::ReadOnly => 1,
            VmcsFieldType::GuestState => 2,
            VmcsFieldType::HostState => 3,
        };
        (width << 13)
            | (field_type << 10)
            | ((self.index as u32 & 0x1FF) << 1)
            | if self.access_high { 1 } else { 0 }
    }
}

/// Named VMCS field encodings (SDM Appendix B, Tables B-1..B-4).
/// Only fields a first VMM slice needs are named; unnamed indices
/// are not thereby invalid.
pub mod field {
    // 16-bit control.
    pub const VIRTUAL_PROCESSOR_ID: u32 = 0x0000;
    pub const POSTED_INTERRUPT_NOTIFICATION_VECTOR: u32 = 0x0002;
    pub const EPTP_INDEX: u32 = 0x0004;
    // 16-bit guest state.
    pub const GUEST_ES_SELECTOR: u32 = 0x0800;
    pub const GUEST_CS_SELECTOR: u32 = 0x0802;
    pub const GUEST_SS_SELECTOR: u32 = 0x0804;
    pub const GUEST_DS_SELECTOR: u32 = 0x0806;
    pub const GUEST_FS_SELECTOR: u32 = 0x0808;
    pub const GUEST_GS_SELECTOR: u32 = 0x080A;
    pub const GUEST_LDTR_SELECTOR: u32 = 0x080C;
    pub const GUEST_TR_SELECTOR: u32 = 0x080E;
    pub const GUEST_INTERRUPT_STATUS: u32 = 0x0810;
    // 16-bit host state.
    pub const HOST_ES_SELECTOR: u32 = 0x0C00;
    pub const HOST_CS_SELECTOR: u32 = 0x0C02;
    pub const HOST_SS_SELECTOR: u32 = 0x0C04;
    pub const HOST_DS_SELECTOR: u32 = 0x0C06;
    pub const HOST_FS_SELECTOR: u32 = 0x0C08;
    pub const HOST_GS_SELECTOR: u32 = 0x0C0A;
    pub const HOST_TR_SELECTOR: u32 = 0x0C0C;
    // 64-bit control.
    pub const IO_BITMAP_A_ADDRESS: u32 = 0x2000;
    pub const IO_BITMAP_B_ADDRESS: u32 = 0x2002;
    pub const MSR_BITMAP_ADDRESS: u32 = 0x2004;
    pub const VM_EXIT_MSR_STORE_ADDRESS: u32 = 0x2006;
    pub const VM_EXIT_MSR_LOAD_ADDRESS: u32 = 0x2008;
    pub const VM_ENTRY_MSR_LOAD_ADDRESS: u32 = 0x200A;
    pub const EXECUTIVE_VMCS_POINTER: u32 = 0x200C;
    pub const PML_ADDRESS: u32 = 0x200E;
    pub const TSC_OFFSET: u32 = 0x2010;
    pub const VIRTUAL_APIC_ADDRESS: u32 = 0x2012;
    pub const APIC_ACCESS_ADDRESS: u32 = 0x2014;
    pub const POSTED_INTERRUPT_DESCRIPTOR_ADDRESS: u32 = 0x2016;
    pub const VM_FUNCTION_CONTROLS: u32 = 0x2018;
    pub const EPT_POINTER: u32 = 0x201A;
    pub const EPTP_LIST_ADDRESS: u32 = 0x2024;
    // 64-bit read-only data.
    pub const GUEST_PHYSICAL_ADDRESS: u32 = 0x2400;
    // 64-bit guest state.
    pub const VMCS_LINK_POINTER: u32 = 0x2800;
    pub const GUEST_IA32_DEBUGCTL: u32 = 0x2802;
    pub const GUEST_IA32_PAT: u32 = 0x2804;
    pub const GUEST_IA32_EFER: u32 = 0x2806;
    pub const GUEST_IA32_PERF_GLOBAL_CTRL: u32 = 0x2808;
    pub const GUEST_PDPTE0: u32 = 0x280A;
    pub const GUEST_PDPTE1: u32 = 0x280C;
    pub const GUEST_PDPTE2: u32 = 0x280E;
    pub const GUEST_PDPTE3: u32 = 0x2810;
    /// Guest IA32_PKRS (64-bit guest state; written by hardware
    /// on every VM exit, loaded on entry when the entry control
    /// is set). Only the low 32 bits are defined.
    pub const GUEST_IA32_PKRS: u32 = 0x2818;
    // 64-bit host state.
    pub const HOST_IA32_PAT: u32 = 0x2C00;
    pub const HOST_IA32_EFER: u32 = 0x2C02;
    pub const HOST_IA32_PERF_GLOBAL_CTRL: u32 = 0x2C04;
    /// Host IA32_PKRS, loaded on VM exit when the exit control
    /// is set. Software must refresh it whenever the host value
    /// changes between entries (Linux `vmx_sync_vmcs_host_state`).
    pub const HOST_IA32_PKRS: u32 = 0x2C06;
    // 32-bit control.
    pub const PIN_BASED_VM_EXECUTION_CONTROLS: u32 = 0x4000;
    pub const PRIMARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS: u32 = 0x4002;
    pub const EXCEPTION_BITMAP: u32 = 0x4004;
    pub const PAGE_FAULT_ERROR_CODE_MASK: u32 = 0x4006;
    pub const PAGE_FAULT_ERROR_CODE_MATCH: u32 = 0x4008;
    pub const CR3_TARGET_COUNT: u32 = 0x400A;
    pub const VM_EXIT_CONTROLS: u32 = 0x400C;
    // Index 7..13 in SDM Appendix B order (Linux
    // `asm/vmx.h`): the exit/entry MSR counts sit between
    // the exit and entry controls, so the entry fields are
    // 0x4012..0x401A, not 0x400E..0x4014.
    pub const VM_EXIT_MSR_STORE_COUNT: u32 = 0x400E;
    pub const VM_EXIT_MSR_LOAD_COUNT: u32 = 0x4010;
    pub const VM_ENTRY_CONTROLS: u32 = 0x4012;
    pub const VM_ENTRY_MSR_LOAD_COUNT: u32 = 0x4014;
    pub const VM_ENTRY_INTERRUPTION_INFORMATION: u32 = 0x4016;
    pub const VM_ENTRY_EXCEPTION_ERROR_CODE: u32 = 0x4018;
    pub const VM_ENTRY_INSTRUCTION_LENGTH: u32 = 0x401A;
    pub const TPR_THRESHOLD: u32 = 0x401C;
    pub const SECONDARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS: u32 = 0x401E;
    // 32-bit read-only data.
    pub const VM_INSTRUCTION_ERROR: u32 = 0x4400;
    pub const VM_EXIT_REASON: u32 = 0x4402;
    pub const VM_EXIT_INTERRUPTION_INFORMATION: u32 = 0x4404;
    pub const VM_EXIT_INTERRUPTION_ERROR_CODE: u32 = 0x4406;
    pub const IDT_VECTORING_INFORMATION: u32 = 0x4408;
    pub const IDT_VECTORING_ERROR_CODE: u32 = 0x440A;
    pub const VM_EXIT_INSTRUCTION_LENGTH: u32 = 0x440C;
    pub const VM_EXIT_INSTRUCTION_INFORMATION: u32 = 0x440E;
    // 32-bit guest state.
    pub const GUEST_ES_LIMIT: u32 = 0x4800;
    pub const GUEST_CS_LIMIT: u32 = 0x4802;
    pub const GUEST_SS_LIMIT: u32 = 0x4804;
    pub const GUEST_DS_LIMIT: u32 = 0x4806;
    pub const GUEST_FS_LIMIT: u32 = 0x4808;
    pub const GUEST_GS_LIMIT: u32 = 0x480A;
    pub const GUEST_LDTR_LIMIT: u32 = 0x480C;
    pub const GUEST_TR_LIMIT: u32 = 0x480E;
    pub const GUEST_GDTR_LIMIT: u32 = 0x4810;
    pub const GUEST_IDTR_LIMIT: u32 = 0x4812;
    pub const GUEST_ES_ACCESS_RIGHTS: u32 = 0x4814;
    pub const GUEST_CS_ACCESS_RIGHTS: u32 = 0x4816;
    pub const GUEST_SS_ACCESS_RIGHTS: u32 = 0x4818;
    pub const GUEST_DS_ACCESS_RIGHTS: u32 = 0x481A;
    pub const GUEST_FS_ACCESS_RIGHTS: u32 = 0x481C;
    pub const GUEST_GS_ACCESS_RIGHTS: u32 = 0x481E;
    pub const GUEST_LDTR_ACCESS_RIGHTS: u32 = 0x4820;
    pub const GUEST_TR_ACCESS_RIGHTS: u32 = 0x4822;
    pub const GUEST_INTERRUPTIBILITY_STATE: u32 = 0x4824;
    pub const GUEST_ACTIVITY_STATE: u32 = 0x4826;
    pub const GUEST_SMBASE: u32 = 0x4828;
    pub const GUEST_IA32_SYSENTER_CS: u32 = 0x482A;
    pub const VMX_PREEMPTION_TIMER_VALUE: u32 = 0x482E;
    // 32-bit host state.
    pub const HOST_IA32_SYSENTER_CS: u32 = 0x4C00;
    // Natural-width control.
    pub const CR0_GUEST_HOST_MASK: u32 = 0x6000;
    pub const CR4_GUEST_HOST_MASK: u32 = 0x6002;
    pub const CR0_READ_SHADOW: u32 = 0x6004;
    pub const CR4_READ_SHADOW: u32 = 0x6006;
    pub const CR3_TARGET_VALUE0: u32 = 0x6008;
    pub const CR3_TARGET_VALUE1: u32 = 0x600A;
    pub const CR3_TARGET_VALUE2: u32 = 0x600C;
    pub const CR3_TARGET_VALUE3: u32 = 0x600E;
    // Natural-width read-only data.
    pub const EXIT_QUALIFICATION: u32 = 0x6400;
    pub const IO_RCX: u32 = 0x6402;
    pub const IO_RSI: u32 = 0x6404;
    pub const IO_RDI: u32 = 0x6406;
    pub const IO_RIP: u32 = 0x6408;
    pub const GUEST_LINEAR_ADDRESS: u32 = 0x640A;
    // Natural-width guest state.
    pub const GUEST_CR0: u32 = 0x6800;
    pub const GUEST_CR3: u32 = 0x6802;
    pub const GUEST_CR4: u32 = 0x6804;
    pub const GUEST_ES_BASE: u32 = 0x6806;
    pub const GUEST_CS_BASE: u32 = 0x6808;
    pub const GUEST_SS_BASE: u32 = 0x680A;
    pub const GUEST_DS_BASE: u32 = 0x680C;
    pub const GUEST_FS_BASE: u32 = 0x680E;
    pub const GUEST_GS_BASE: u32 = 0x6810;
    pub const GUEST_LDTR_BASE: u32 = 0x6812;
    pub const GUEST_TR_BASE: u32 = 0x6814;
    pub const GUEST_GDTR_BASE: u32 = 0x6816;
    pub const GUEST_IDTR_BASE: u32 = 0x6818;
    pub const GUEST_DR7: u32 = 0x681A;
    pub const GUEST_RSP: u32 = 0x681C;
    pub const GUEST_RIP: u32 = 0x681E;
    pub const GUEST_RFLAGS: u32 = 0x6820;
    pub const GUEST_PENDING_DEBUG_EXCEPTIONS: u32 = 0x6822;
    pub const GUEST_IA32_SYSENTER_ESP: u32 = 0x6824;
    pub const GUEST_IA32_SYSENTER_EIP: u32 = 0x6826;
    // Natural-width host state.
    pub const HOST_CR0: u32 = 0x6C00;
    pub const HOST_CR3: u32 = 0x6C02;
    pub const HOST_CR4: u32 = 0x6C04;
    pub const HOST_FS_BASE: u32 = 0x6C06;
    pub const HOST_GS_BASE: u32 = 0x6C08;
    pub const HOST_TR_BASE: u32 = 0x6C0A;
    pub const HOST_GDTR_BASE: u32 = 0x6C0C;
    pub const HOST_IDTR_BASE: u32 = 0x6C0E;
    pub const HOST_IA32_SYSENTER_ESP: u32 = 0x6C10;
    pub const HOST_IA32_SYSENTER_EIP: u32 = 0x6C12;
    pub const HOST_RSP: u32 = 0x6C14;
    pub const HOST_RIP: u32 = 0x6C16;
}

// ---------------------------------------------------------------------
// VMCS / VMXON region layout (SDM, "Format of the VMCS Region"):
// 4 KiB-aligned physical region; bytes 3:0 hold the VMCS revision
// identifier from IA32_VMX_BASIC (bit 31 of that dword is the
// shadow-VMCS indicator, set only for a shadow VMCS), bytes 7:4 are
// the VMX-abort indicator (written by hardware; software zeroes
// them), the rest is implementation-defined and must not be
// interpreted. The VMXON region has the same header shape with the
// same revision identifier. This module models the header and the
// placement rules only; it does not allocate or write a region.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct RegionHeader {
    pub revision_id: u32,
    pub shadow_vmcs: bool,
    pub abort_indicator: u32,
}

impl RegionHeader {
    /// Header software writes before VMPTRLD/VMXON: revision id from
    /// IA32_VMX_BASIC, not a shadow VMCS, abort indicator zero.
    pub const fn for_basic(basic: VmxBasic) -> Self {
        Self {
            revision_id: basic.revision_id,
            shadow_vmcs: false,
            abort_indicator: 0,
        }
    }

    pub const fn first_dword(self) -> u32 {
        self.revision_id | if self.shadow_vmcs { 1 << 31 } else { 0 }
    }

    pub const fn decode(first_dword: u32, abort_indicator: u32) -> Self {
        Self {
            revision_id: first_dword & 0x7FFF_FFFF,
            shadow_vmcs: first_dword & (1 << 31) != 0,
            abort_indicator,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum RegionError {
    /// Physical address not 4 KiB aligned.
    Misaligned,
    /// Allocation smaller than IA32_VMX_BASIC's reported VMCS size.
    TooSmall,
    /// IA32_VMX_BASIC says physical addresses are limited to 32 bits
    /// and this region is above 4 GiB.
    Above32BitLimit,
    /// Reported VMCS size is zero or over the 4 KiB architectural cap.
    ImplausibleBasic,
}

/// Validate placement of a VMCS (or VMXON) region. `size` is the
/// allocated size in bytes; allocating at least the reported VMCS
/// size (and in practice a full page) is required.
pub const fn validate_region(basic: VmxBasic, phys: u64, size: u32) -> Result<(), RegionError> {
    if !basic.region_size_plausible() {
        return Err(RegionError::ImplausibleBasic);
    }
    if phys % VMCS_REGION_ALIGN != 0 {
        return Err(RegionError::Misaligned);
    }
    if size < basic.vmcs_region_size as u32 {
        return Err(RegionError::TooSmall);
    }
    if basic.physaddr_32bit && phys > u32::MAX as u64 {
        return Err(RegionError::Above32BitLimit);
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Basic VM-exit reasons (SDM Appendix C). The VM-exit reason field
// holds the basic reason in bits 30:0 and bit 31 set when the exit
// is a VM-entry failure (SDM, "Information for VM Exits Due to
// Instruction Execution" / exit-reason field description).
// ---------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum BasicExitReason {
    ExceptionOrNmi,
    ExternalInterrupt,
    TripleFault,
    InitSignal,
    StartupIpi,
    IoSmi,
    OtherSmi,
    InterruptWindow,
    NmiWindow,
    TaskSwitch,
    Cpuid,
    Getsec,
    Hlt,
    Invd,
    Invlpg,
    Rdpmc,
    Rdtsc,
    Rsm,
    Vmcall,
    Vmclear,
    Vmlaunch,
    Vmptrld,
    Vmptrst,
    Vmread,
    Vmresume,
    Vmwrite,
    Vmxoff,
    Vmxon,
    CrAccess,
    MovDr,
    IoInstruction,
    Rdmsr,
    Wrmsr,
    VmEntryFailureGuestState,
    VmEntryFailureMsrLoading,
    Mwait,
    MonitorTrapFlag,
    Monitor,
    Pause,
    VmEntryFailureMachineCheck,
    TprBelowThreshold,
    ApicAccess,
    VirtualizedEoi,
    GdtrIdtrAccess,
    LdtrTrAccess,
    EptViolation,
    EptMisconfiguration,
    Invept,
    Rdtscp,
    VmxPreemptionTimerExpired,
    Invvpid,
    Wbinvd,
    Xsetbv,
    ApicWrite,
    Rdrand,
    Invpcid,
    Vmfunc,
    Encls,
    Rdseed,
    PageModificationLogFull,
    Xsaves,
    Xrstors,
    /// A reason this foundation does not name (newer SDM additions
    /// land here rather than being guessed at).
    Unknown(u32),
}

impl BasicExitReason {
    pub const fn decode(basic: u32) -> Self {
        match basic {
            0 => Self::ExceptionOrNmi,
            1 => Self::ExternalInterrupt,
            2 => Self::TripleFault,
            3 => Self::InitSignal,
            4 => Self::StartupIpi,
            5 => Self::IoSmi,
            6 => Self::OtherSmi,
            7 => Self::InterruptWindow,
            8 => Self::NmiWindow,
            9 => Self::TaskSwitch,
            10 => Self::Cpuid,
            11 => Self::Getsec,
            12 => Self::Hlt,
            13 => Self::Invd,
            14 => Self::Invlpg,
            15 => Self::Rdpmc,
            16 => Self::Rdtsc,
            17 => Self::Rsm,
            18 => Self::Vmcall,
            19 => Self::Vmclear,
            20 => Self::Vmlaunch,
            21 => Self::Vmptrld,
            22 => Self::Vmptrst,
            23 => Self::Vmread,
            24 => Self::Vmresume,
            25 => Self::Vmwrite,
            26 => Self::Vmxoff,
            27 => Self::Vmxon,
            28 => Self::CrAccess,
            29 => Self::MovDr,
            30 => Self::IoInstruction,
            31 => Self::Rdmsr,
            32 => Self::Wrmsr,
            33 => Self::VmEntryFailureGuestState,
            34 => Self::VmEntryFailureMsrLoading,
            36 => Self::Mwait,
            37 => Self::MonitorTrapFlag,
            39 => Self::Monitor,
            40 => Self::Pause,
            41 => Self::VmEntryFailureMachineCheck,
            43 => Self::TprBelowThreshold,
            44 => Self::ApicAccess,
            45 => Self::VirtualizedEoi,
            46 => Self::GdtrIdtrAccess,
            47 => Self::LdtrTrAccess,
            48 => Self::EptViolation,
            49 => Self::EptMisconfiguration,
            50 => Self::Invept,
            51 => Self::Rdtscp,
            52 => Self::VmxPreemptionTimerExpired,
            53 => Self::Invvpid,
            54 => Self::Wbinvd,
            55 => Self::Xsetbv,
            56 => Self::ApicWrite,
            57 => Self::Rdrand,
            58 => Self::Invpcid,
            59 => Self::Vmfunc,
            60 => Self::Encls,
            61 => Self::Rdseed,
            62 => Self::PageModificationLogFull,
            63 => Self::Xsaves,
            64 => Self::Xrstors,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct ExitReason {
    pub basic: BasicExitReason,
    /// Bit 31: the "exit" is a VM-entry failure, not a guest exit.
    pub vm_entry_failure: bool,
}

impl ExitReason {
    pub const fn decode(raw: u32) -> Self {
        Self {
            basic: BasicExitReason::decode(raw & 0x7FFF_FFFF),
            vm_entry_failure: raw & (1 << 31) != 0,
        }
    }
}

// Exit-qualification decoders (SDM, "Exit Qualification" tables for
// each reason). Only the clean, fully-specified layouts are decoded.

/// Qualification for CR access (reason 28): bits 3:0 CR number,
/// bits 5:4 access type, bit 6 LMSW operand type, bits 10:8
/// general-purpose register (MOV CR), bits 31:16 LMSW source data.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct CrAccessQualification {
    pub cr_number: u8,
    /// 0 = MOV to CR, 1 = MOV from CR, 2 = CLTS, 3 = LMSW.
    pub access_type: u8,
    pub lmsw_operand_is_register: bool,
    /// Register encoding (RAX=0, RCX=1, RDX=2, RBX=3, RSP=4,
    /// RBP=5, RSI=6, RDI=7, R8-R15 = 8-15).
    pub register: u8,
    pub lmsw_source_data: u16,
}

impl CrAccessQualification {
    pub const fn decode(qualification: u64) -> Self {
        Self {
            cr_number: (qualification & 0xF) as u8,
            access_type: ((qualification >> 4) & 0x3) as u8,
            lmsw_operand_is_register: qualification & (1 << 6) != 0,
            register: ((qualification >> 8) & 0xF) as u8,
            lmsw_source_data: ((qualification >> 16) & 0xFFFF) as u16,
        }
    }
}

/// Qualification for MOV DR (reason 29): bits 2:0 DR number,
/// bits 5:4 direction (0 = MOV to DR, 1 = MOV from DR),
/// bits 10:8 general-purpose register.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct MovDrQualification {
    pub dr_number: u8,
    pub from_dr: bool,
    pub register: u8,
}

impl MovDrQualification {
    pub const fn decode(qualification: u64) -> Self {
        Self {
            dr_number: (qualification & 0x7) as u8,
            from_dr: (qualification >> 4) & 0x3 == 1,
            register: ((qualification >> 8) & 0xF) as u8,
        }
    }
}

/// Qualification for I/O instruction (reason 30, SDM Vol. 3C
/// Table 28-5; Linux `handle_io`): bits 2:0 access size minus
/// one, bit 3 direction (0 = OUT, 1 = IN), bit 4 string
/// instruction, bit 5 REP prefix, bit 6 operand encoding
/// (0 = DX, 1 = immediate), bits 31:16 port number.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct IoQualification {
    pub access_size: u8,
    pub string: bool,
    pub rep: bool,
    pub immediate_port: bool,
    pub input: bool,
    pub port: u16,
}

impl IoQualification {
    pub const fn decode(qualification: u64) -> Self {
        Self {
            access_size: ((qualification & 0x7) as u8) + 1,
            input: qualification & (1 << 3) != 0,
            string: qualification & (1 << 4) != 0,
            rep: qualification & (1 << 5) != 0,
            immediate_port: qualification & (1 << 6) != 0,
            port: ((qualification >> 16) & 0xFFFF) as u16,
        }
    }
}

/// Qualification for EPT violation (reason 48): bit 0 read access,
/// bit 1 write access, bit 2 instruction fetch, bits 5:3 the EPT
/// entry's read/write/execute permissions, bit 6 guest-linear
/// address valid, bit 7 the access was a translation of a linear
/// address (clear for e.g. INVEPT / page-walk accesses).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct EptViolationQualification {
    pub read_access: bool,
    pub write_access: bool,
    pub instruction_fetch: bool,
    pub ept_readable: bool,
    pub ept_writable: bool,
    pub ept_executable: bool,
    pub guest_linear_valid: bool,
    pub linear_translation: bool,
}

impl EptViolationQualification {
    pub const fn decode(qualification: u64) -> Self {
        Self {
            read_access: qualification & (1u64 << 0) != 0,
            write_access: qualification & (1u64 << 1) != 0,
            instruction_fetch: qualification & (1u64 << 2) != 0,
            ept_readable: qualification & (1u64 << 3) != 0,
            ept_writable: qualification & (1u64 << 4) != 0,
            ept_executable: qualification & (1u64 << 5) != 0,
            guest_linear_valid: qualification & (1u64 << 6) != 0,
            linear_translation: qualification & (1u64 << 7) != 0,
        }
    }
}

// ---------------------------------------------------------------------
// Enablement plan (SDM, "Enabling and Entering VMX Operation" and
// "Restrictions on VMX Operation"). CR0/CR4 bits are fixed by
// IA32_VMX_CR0_FIXED0/1 and IA32_VMX_CR4_FIXED0/1: FIXED0 bits must
// be 1, FIXED1 bits are the only bits that may be 1, in VMX
// operation. This computes the plan; executing it (WRMSR, MOV CR,
// VMXON) is a later, silicon-validated slice.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CrFixedBits {
    pub cr0_fixed0: u64,
    pub cr0_fixed1: u64,
    pub cr4_fixed0: u64,
    pub cr4_fixed1: u64,
}

/// Force `value` into the fixed-bit envelope: `(value | fixed0) &
/// fixed1`. Assumes a consistent MSR pair (fixed0 subset of fixed1);
/// [`CrFixedBits::consistent`] checks that.
pub const fn apply_fixed_bits(value: u64, fixed0: u64, fixed1: u64) -> u64 {
    (value | fixed0) & fixed1
}

impl CrFixedBits {
    pub const fn consistent(self) -> bool {
        self.cr0_fixed0 & !self.cr0_fixed1 == 0 && self.cr4_fixed0 & !self.cr4_fixed1 == 0
    }

    pub const fn planned_cr0(self, current_cr0: u64) -> u64 {
        apply_fixed_bits(current_cr0, self.cr0_fixed0, self.cr0_fixed1)
    }

    /// Planned CR4 additionally forces CR4.VMXE on; if FIXED1 does
    /// not permit VMXE the plan is impossible and
    /// [`EnablePlan::build`] refuses rather than silently dropping it.
    pub const fn planned_cr4(self, current_cr4: u64) -> u64 {
        apply_fixed_bits(current_cr4 | CR4_VMXE, self.cr4_fixed0, self.cr4_fixed1)
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum EnableRefusal {
    /// CPUID.01H:ECX.VMX is clear.
    NotSupported,
    /// IA32_FEATURE_CONTROL locked with VMXON outside SMX disabled.
    FirmwareDisabled,
    /// CR fixed-bit MSRs are internally inconsistent, or FIXED1
    /// forbids CR4.VMXE.
    InconsistentFixedBits,
    /// VMXON region placement fails [`validate_region`].
    BadVmxonRegion(RegionError),
}

/// The ordered steps a future enablement slice would execute. This
/// type is the plan only; constructing it changes no hardware state.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct EnablePlan {
    /// `Some(value)` when IA32_FEATURE_CONTROL is unlocked and must
    /// be written (lock + VMXON outside SMX) before VMXON.
    pub feature_control_write: Option<u64>,
    pub planned_cr0: u64,
    pub planned_cr4: u64,
    pub vmxon_region_phys: u64,
    pub vmxon_region_header: RegionHeader,
}

/// Inputs to [`EnablePlan::build`]: the CPU/MSR state sampled by
/// the caller plus the VMXON region placement.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct EnableInputs {
    pub cpuid_leaf1_ecx: u32,
    pub feature_control_raw: u64,
    pub basic: VmxBasic,
    pub fixed: CrFixedBits,
    pub current_cr0: u64,
    pub current_cr4: u64,
    pub vmxon_region_phys: u64,
    pub vmxon_region_size: u32,
}

impl EnablePlan {
    pub const fn build(inputs: EnableInputs) -> Result<Self, EnableRefusal> {
        if !cpuid_advertises_vmx(inputs.cpuid_leaf1_ecx) {
            return Err(EnableRefusal::NotSupported);
        }
        let state = FeatureControlState::decode(inputs.feature_control_raw);
        let feature_control_write = match state {
            FeatureControlState::LockedVmxDisabled { .. } => {
                return Err(EnableRefusal::FirmwareDisabled);
            }
            FeatureControlState::LockedVmxEnabled { .. } => None,
            FeatureControlState::Unlocked { .. } => state.lock_with_vmx_enabled(),
        };
        if !inputs.fixed.consistent() || inputs.fixed.cr4_fixed1 & CR4_VMXE == 0 {
            return Err(EnableRefusal::InconsistentFixedBits);
        }
        if let Err(e) = validate_region(
            inputs.basic,
            inputs.vmxon_region_phys,
            inputs.vmxon_region_size,
        ) {
            return Err(EnableRefusal::BadVmxonRegion(e));
        }
        Ok(Self {
            feature_control_write,
            planned_cr0: inputs.fixed.planned_cr0(inputs.current_cr0),
            planned_cr4: inputs.fixed.planned_cr4(inputs.current_cr4),
            vmxon_region_phys: inputs.vmxon_region_phys,
            vmxon_region_header: RegionHeader::for_basic(inputs.basic),
        })
    }
}
