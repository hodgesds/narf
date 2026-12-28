// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel VMX general-guest vCPU for the `/dev/kvm` backend
//! (tracker #3436, VMX `KVM_RUN` lane).
//!
//! [`super::vmx_run`] (#3545) runs one hand-built 32-bit flat
//! payload. A KVM guest is anything a VMM loads: a real-mode
//! BIOS reset vector, a protected-mode loader, a long-mode
//! kernel switching paging on and off. This module is the
//! VMX half of that: the guest-state model the VMM's
//! `kvm_regs`/`kvm_sregs` map onto, the controls a general
//! guest needs, the VMCS load/store of that state, the entry
//! path around `VMLAUNCH`/`VMRESUME`, and exit dispatch. It
//! reuses #3545's primitives (`VMXON` via `VmxCpu`, the
//! `vmx_enter` asm, `VMREAD`/`VMWRITE`) rather than growing a
//! second copy.
//!
//! Linux parity (arch/x86/kvm/vmx/vmx.c, arch/x86/kvm/x86.c),
//! named where each piece lives:
//!
//! - **Controls** ([`compute_guest_controls`]): EPT +
//!   unrestricted guest (real mode and paging-off run in
//!   hardware, no real-mode emulator), VPID when offered,
//!   TSC offsetting instead of `RDTSC` exiting, CR8
//!   load/store exiting (no TPR shadow yet, so the guest
//!   TPR is software — the host APIC never sees a guest
//!   write), virtual NMIs (NMI blocking and the NMI window
//!   are tracked by the CPU), save/load EFER and PAT,
//!   `IA32E_MODE_GUEST` toggled with `EFER.LMA`
//!   (`vmx_set_efer`/`enter_lmode`).
//! - **CR0/CR4 ownership** (`KVM_POSSIBLE_CR0_GUEST_BITS`,
//!   `KVM_POSSIBLE_CR4_GUEST_BITS`): the guest owns TS, MP,
//!   EM and WP in CR0 and TSD, DE, PGE, OSFXSR and OSXMMEXCPT
//!   in CR4; every other bit is host-owned, read through the
//!   read shadow and written through an emulated `MOV CR`
//!   ([`set_cr0`]/[`set_cr4`] mirror `kvm_set_cr0`/
//!   `kvm_set_cr4`: reserved-bit #GP, the long-mode entry
//!   and exit rules, PAE PDPTE loading, VPID flush). The
//!   hardware CR0/CR4 carry the VMX fixed bits (NE, VMXE),
//!   which the guest never sees.
//! - **State the VMCS does not hold**: CR2, the SYSCALL MSRs
//!   (`STAR`/`LSTAR`/`CSTAR`/`SFMASK`), `KERNEL_GS_BASE`
//!   and XSAVE state are swapped by software around
//!   entry with interrupts masked (Linux uses the user-return
//!   notifier for the MSRs; this is the eager form). `TSC_AUX`,
//!   which names the CPU to host code that runs in an NMI,
//!   changes with the entry and the exit themselves
//!   ([`write_tsc_aux_lists`]). DR0-DR3/
//!   DR6/DR7 are emulated in software behind MOV-DR exiting.
//! - **Events**: one pending injection slot; an event the
//!   CPU was delivering when it exited (IDT-vectoring info)
//!   is re-injected first (`vmx_complete_interrupts`);
//!   interrupt/NMI injection respects RFLAGS.IF and the
//!   STI/MOV-SS/NMI blocking bits, else the caller arms the
//!   interrupt or NMI window. Host NMIs and machine checks
//!   that exit are re-raised on the host before interrupts
//!   are re-enabled (`vmx_do_nmi_irqoff`/`kvm_machine_check`).
//!   The guest's #AC and #DB exit too and are injected again
//!   (`handle_exception_nmi`): their delivery can raise them
//!   again, and the exits are where host interrupts get in.
//!   An interrupt or NMI that such an exception interrupted
//!   goes back to the caller's queue, to follow it.
//! - **Exits** ([`dispatch_exit`]): CPUID through the
//!   caller's table plus the runtime bits Linux patches
//!   (`OSXSAVE`, `OSPKE`) and the features this backend does
//!   not virtualise forced off; the MSR allowlist the SVM
//!   path uses; CR/DR access; XSETBV; HLT; port I/O; VMCALL
//!   (hypercall exit); EPT violations classified against the
//!   caller's memslots (RAM fault vs MMIO); triple fault,
//!   INIT, entry failures. Everything else surfaces verbatim.
//!
//! Untrusted input: every exit field and guest register is
//! guest-controlled. Sizes are masked, policy is allowlist,
//! unknown exits are reported, never emulated by guesswork.
//!
//! What is not here (and is said so where it bites): no
//! APICv/posted interrupts or TPR shadow, no task-switch or
//! string-I/O emulation, no nested VMX, no PML/dirty logging,
//! no guest `SPEC_CTRL` (the guest runs with the host's;
//! accesses `#GP`), guest
//! hardware breakpoints are recorded but not armed (DR7
//! enables are masked in the VMCS), no XSAVES/XSS. The
//! dispatch layer is pure over [`VmcsAccess`], so fixtures
//! drive it with [`SoftVmcs`]; the entry path runs only on
//! VMX hardware or nested VMX.

#![cfg(target_arch = "x86_64")]

use core::arch::asm;
use core::cell::Cell;

use super::guest_spec::{GuestEntry, VcpuTag, ENTER_LAUNCH};
use super::svm::{hypercall_eperm, XsaveAreas};
use super::vmx::{
    self, field, pin, proc_primary, proc_secondary, BasicExitReason, ControlCaps,
    CrAccessQualification, CrFixedBits, EptViolationQualification, ExitReason, IoQualification,
    MovDrQualification, VmxCapabilityMsrs,
};
use super::vmx_run::{
    vmclear, vmptrld, vmread, vmwrite, vmx_enter, vmx_succeeded, Controls, GuestRegs, HostGdtr,
    HostState, PinnedPage, VmxError,
};
use super::xsave::xcr0_valid;
use super::{cpuid, cr, msr};

// ---------------------------------------------------------------------
// Architectural bits (SDM Vol. 3A "Control Registers", Vol. 4).
// ---------------------------------------------------------------------

/// CR0 bits.
pub mod cr0 {
    pub const PE: u64 = 1 << 0;
    pub const MP: u64 = 1 << 1;
    pub const EM: u64 = 1 << 2;
    pub const TS: u64 = 1 << 3;
    pub const ET: u64 = 1 << 4;
    pub const NE: u64 = 1 << 5;
    pub const WP: u64 = 1 << 16;
    pub const AM: u64 = 1 << 18;
    pub const NW: u64 = 1 << 29;
    pub const CD: u64 = 1 << 30;
    pub const PG: u64 = 1 << 31;
}

/// CR4 bits.
pub mod cr4 {
    pub const VME: u64 = 1 << 0;
    pub const PVI: u64 = 1 << 1;
    pub const TSD: u64 = 1 << 2;
    pub const DE: u64 = 1 << 3;
    pub const PSE: u64 = 1 << 4;
    pub const PAE: u64 = 1 << 5;
    pub const MCE: u64 = 1 << 6;
    pub const PGE: u64 = 1 << 7;
    pub const PCE: u64 = 1 << 8;
    pub const OSFXSR: u64 = 1 << 9;
    pub const OSXMMEXCPT: u64 = 1 << 10;
    pub const UMIP: u64 = 1 << 11;
    pub const LA57: u64 = 1 << 12;
    pub const VMXE: u64 = 1 << 13;
    pub const SMXE: u64 = 1 << 14;
    pub const FSGSBASE: u64 = 1 << 16;
    pub const PCIDE: u64 = 1 << 17;
    pub const OSXSAVE: u64 = 1 << 18;
    pub const SMEP: u64 = 1 << 20;
    pub const SMAP: u64 = 1 << 21;
    pub const PKE: u64 = 1 << 22;
    pub const PKS: u64 = 1 << 24;
}

/// IA32_EFER bits.
pub mod efer {
    pub const SCE: u64 = 1 << 0;
    pub const LME: u64 = 1 << 8;
    pub const LMA: u64 = 1 << 10;
    pub const NXE: u64 = 1 << 11;
}

const RFLAGS_FIXED: u64 = 1 << 1;
const RFLAGS_TF: u64 = 1 << 8;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_VM: u64 = 1 << 17;

/// Guest interruptibility-state bits (SDM "Guest Non-Register
/// State").
pub mod intr_state {
    pub const STI: u32 = 1 << 0;
    pub const MOV_SS: u32 = 1 << 1;
    pub const SMI: u32 = 1 << 2;
    pub const NMI: u32 = 1 << 3;
}

/// Interruption-information field layout (VM-entry
/// injection, VM-exit interruption info, IDT-vectoring).
pub mod intr_info {
    pub const VECTOR_MASK: u32 = 0xFF;
    pub const TYPE_SHIFT: u32 = 8;
    pub const TYPE_MASK: u32 = 0x7 << 8;
    pub const ERROR_CODE_VALID: u32 = 1 << 11;
    /// Exit interruption info / EPT qualification: the
    /// exit happened while IRET was unblocking NMIs.
    pub const NMI_UNBLOCKING: u32 = 1 << 12;
    pub const VALID: u32 = 1 << 31;

    pub const TYPE_EXT_INTR: u32 = 0;
    pub const TYPE_NMI: u32 = 2;
    pub const TYPE_HARD_EXCEPTION: u32 = 3;
    pub const TYPE_SOFT_INTR: u32 = 4;
    pub const TYPE_PRIV_SOFT_EXCEPTION: u32 = 5;
    pub const TYPE_SOFT_EXCEPTION: u32 = 6;
}

/// Exception vectors this module injects or intercepts.
pub mod vector {
    pub const DB: u8 = 1;
    pub const NMI: u8 = 2;
    pub const UD: u8 = 6;
    pub const DF: u8 = 8;
    pub const GP: u8 = 13;
    pub const AC: u8 = 17;
    pub const MC: u8 = 18;
}

/// MSR indices the dispatch allowlist emulates (Linux
/// `asm/msr-index.h`).
pub mod guest_msr {
    pub const TSC: u32 = 0x0000_0010;
    pub const SYSENTER_CS: u32 = 0x0000_0174;
    pub const SYSENTER_ESP: u32 = 0x0000_0175;
    pub const SYSENTER_EIP: u32 = 0x0000_0176;
    pub const DEBUGCTL: u32 = 0x0000_01D9;
    pub const PAT: u32 = 0x0000_0277;
    pub const PKRS: u32 = 0x0000_06E1;
    pub const EFER: u32 = 0xC000_0080;
    pub const STAR: u32 = 0xC000_0081;
    pub const LSTAR: u32 = 0xC000_0082;
    pub const CSTAR: u32 = 0xC000_0083;
    pub const SFMASK: u32 = 0xC000_0084;
    pub const FS_BASE: u32 = 0xC000_0100;
    pub const GS_BASE: u32 = 0xC000_0101;
    pub const KERNEL_GS_BASE: u32 = 0xC000_0102;
    pub const TSC_AUX: u32 = 0xC000_0103;
    // KVM paravirt MSRs (asm/kvm_para.h), SVM parity.
    pub const KVM_WALL_CLOCK: u32 = 0x0000_0011;
    pub const KVM_SYSTEM_TIME: u32 = 0x0000_0012;
    pub const KVM_WALL_CLOCK_NEW: u32 = 0x4B56_4D00;
    pub const KVM_SYSTEM_TIME_NEW: u32 = 0x4B56_4D01;
    pub const KVM_STEAL_TIME: u32 = 0x4B56_4D03;
    pub const KVM_POLL_CONTROL: u32 = 0x4B56_4D05;
}

/// CR0 bits the guest owns: writes to them do not exit and
/// reads come from hardware (Linux
/// `KVM_POSSIBLE_CR0_GUEST_BITS` with EPT: TS and WP; MP/EM
/// added — no host policy hangs on them and no fixed bit
/// covers them).
pub const CR0_GUEST_OWNED: u64 = cr0::TS | cr0::MP | cr0::EM | cr0::WP;

/// CR4 bits the guest owns (Linux
/// `KVM_POSSIBLE_CR4_GUEST_BITS` minus the ones whose
/// availability is a CPUID decision here).
pub const CR4_GUEST_OWNED: u64 = cr4::TSD | cr4::DE | cr4::PGE | cr4::OSFXSR | cr4::OSXMMEXCPT;

/// The CR0/CR4 guest/host masks written to the VMCS.
pub const CR0_HOST_MASK: u64 = !CR0_GUEST_OWNED;
pub const CR4_HOST_MASK: u64 = !CR4_GUEST_OWNED;

/// CR4 bits a guest may set at all, before the CPU's VMX
/// fixed-1 envelope narrows them. VMXE/SMXE (nested, TXT)
/// and CET/UINTR/LAM-class bits whose state this backend
/// does not swap are absent, so setting them #GPs, as on a
/// CPU without the feature.
pub const CR4_GUEST_SUPPORTED: u64 = cr4::VME
    | cr4::PVI
    | cr4::TSD
    | cr4::DE
    | cr4::PSE
    | cr4::PAE
    | cr4::MCE
    | cr4::PGE
    | cr4::PCE
    | cr4::OSFXSR
    | cr4::OSXMMEXCPT
    | cr4::UMIP
    | cr4::LA57
    | cr4::FSGSBASE
    | cr4::PCIDE
    | cr4::OSXSAVE
    | cr4::SMEP
    | cr4::SMAP
    | cr4::PKE
    | cr4::PKS;

/// EPT violation qualification bit 12 (same meaning as
/// [`intr_info::NMI_UNBLOCKING`]).
const EPT_QUAL_NMI_UNBLOCKING: u64 = 1 << 12;

/// Pending-debug-exceptions BS bit: a single-step trap is
/// owed after an emulated instruction with RFLAGS.TF set.
const PENDING_DBG_BS: u64 = 1 << 14;

/// DR6/DR7 architectural reset values.
pub const DR6_RESET: u64 = 0xFFFF_0FF0;
pub const DR7_RESET: u64 = 0x400;
/// DR7 breakpoint enables (L0-L3/G0-L3, LE/GE) and GD. The
/// VMCS copy keeps these clear: hardware DR0-DR3 hold host
/// values, so an armed guest breakpoint would fire on host
/// addresses. The guest's value lives in software.
const DR7_HW_MASKED: u64 = 0xFF | (1 << 8) | (1 << 9) | DR7_GD;
/// DR7.GD, general detect: a #DB clears it.
const DR7_GD: u64 = 1 << 13;
/// DR6 bits 0-3, the breakpoints a #DB reports.
const DR6_TRAP_BITS: u64 = 0xF;
/// Pending-debug-exceptions bit 12, "enabled breakpoint",
/// which DR6 does not have.
const PENDING_DBG_ENABLED_BREAKPOINT: u64 = 1 << 12;

/// Physical-address bits of a paging entry (51:12).
const PTE_ADDR: u64 = 0x000F_FFFF_FFFF_F000;

// ---------------------------------------------------------------------
// Controls.
// ---------------------------------------------------------------------

/// Adjusted control values for a general guest, plus the
/// optional features the part offered.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GuestControls {
    /// Adjusted fields. `controls.entry` has
    /// `IA32E_MODE_GUEST` clear; [`write_guest_state`]
    /// toggles it with the guest's `EFER.LMA`.
    pub controls: Controls,
    /// VPID enabled (guest TLB tagged by VPID). Flushes
    /// are `INVEPT` single-context either way, because
    /// `INVVPID` keeps guest-physical mappings that a
    /// memslot change invalidates.
    pub vpid: bool,
    /// `RDTSCP` and `RDPID` enabled for the guest. The CPU
    /// then loads the guest's TSC_AUX with the VM entry and the
    /// host's with the VM exit ([`write_tsc_aux_lists`]).
    pub rdtscp: bool,
    /// `INVPCID` enabled for the guest.
    pub invpcid: bool,
    /// PKRS load controls set: entry loads the guest IA32_PKRS
    /// field, every exit saves it and loads the host field.
    /// Guest PKS (CPUID leaf 7 ECX bit 31, CR4.PKS, IA32_PKRS)
    /// is exposed only then; without it the guest sees no PKS
    /// and the host rights are never guest-reachable.
    pub pkrs: bool,
}

fn require(caps: ControlCaps, bit: u32, name: &'static str) -> Result<(), VmxError> {
    if caps.can_enable(bit) {
        Ok(())
    } else {
        Err(VmxError::MissingControl(name))
    }
}

/// Controls for a KVM guest, adjusted against the
/// capability MSRs. Required features missing on this part
/// are a refusal ([`VmxError::MissingControl`]), never a
/// silent downgrade: without unrestricted guest there is no
/// real-mode execution (Linux falls back to an emulator
/// this backend does not have), without virtual NMIs there
/// is no NMI window, without CR8 exiting the guest would
/// write the host TPR.
pub fn compute_guest_controls(caps: &VmxCapabilityMsrs) -> Result<GuestControls, VmxError> {
    let pin_desired = pin::EXTERNAL_INTERRUPT_EXITING | pin::NMI_EXITING | pin::VIRTUAL_NMIS;
    for (bit, name) in [
        (
            pin::EXTERNAL_INTERRUPT_EXITING,
            "pin-based external-interrupt exiting",
        ),
        (pin::NMI_EXITING, "pin-based NMI exiting"),
        (pin::VIRTUAL_NMIS, "virtual NMIs"),
    ] {
        require(caps.pin_based, bit, name)?;
    }

    let mut primary_desired = proc_primary::HLT_EXITING
        | proc_primary::UNCONDITIONAL_IO_EXITING
        | proc_primary::MOV_DR_EXITING
        | proc_primary::CR8_LOAD_EXITING
        | proc_primary::CR8_STORE_EXITING
        | proc_primary::USE_TSC_OFFSETTING
        | proc_primary::ACTIVATE_SECONDARY_CONTROLS;
    for (bit, name) in [
        (proc_primary::HLT_EXITING, "HLT exiting"),
        (
            proc_primary::UNCONDITIONAL_IO_EXITING,
            "unconditional I/O exiting",
        ),
        (proc_primary::MOV_DR_EXITING, "MOV-DR exiting"),
        (proc_primary::CR8_LOAD_EXITING, "CR8-load exiting"),
        (proc_primary::CR8_STORE_EXITING, "CR8-store exiting"),
        (proc_primary::USE_TSC_OFFSETTING, "TSC offsetting"),
        (
            proc_primary::ACTIVATE_SECONDARY_CONTROLS,
            "activate secondary controls",
        ),
    ] {
        require(caps.primary_proc_based, bit, name)?;
    }
    // Deny-by-exit when offered: RDPMC (#GP), MONITOR/MWAIT
    // (#UD; the CPUID bit is forced off too).
    for bit in [
        proc_primary::RDPMC_EXITING,
        proc_primary::MONITOR_EXITING,
        proc_primary::MWAIT_EXITING,
    ] {
        if caps.primary_proc_based.can_enable(bit) {
            primary_desired |= bit;
        }
    }
    // Window exiting is armed per entry, never in the base.
    for bit in [
        proc_primary::INTERRUPT_WINDOW_EXITING,
        proc_primary::NMI_WINDOW_EXITING,
    ] {
        require(caps.primary_proc_based, bit, "interrupt/NMI-window exiting")?;
    }

    for (bit, name) in [
        (proc_secondary::ENABLE_EPT, "EPT"),
        (proc_secondary::UNRESTRICTED_GUEST, "unrestricted guest"),
    ] {
        if !caps.secondary_can_enable(bit) {
            return Err(VmxError::MissingControl(name));
        }
    }
    let mut secondary_desired = proc_secondary::ENABLE_EPT | proc_secondary::UNRESTRICTED_GUEST;
    let vpid = caps.secondary_can_enable(proc_secondary::ENABLE_VPID)
        && caps.ept_vpid.invvpid
        && caps.ept_vpid.invvpid_single_context;
    if vpid {
        secondary_desired |= proc_secondary::ENABLE_VPID;
    }
    let rdtscp = caps.secondary_can_enable(proc_secondary::ENABLE_RDTSCP);
    if rdtscp {
        secondary_desired |= proc_secondary::ENABLE_RDTSCP;
    }
    let invpcid = caps.secondary_can_enable(proc_secondary::ENABLE_INVPCID);
    if invpcid {
        secondary_desired |= proc_secondary::ENABLE_INVPCID;
    }
    if caps.secondary_can_enable(proc_secondary::WBINVD_EXITING) {
        secondary_desired |= proc_secondary::WBINVD_EXITING;
    }
    // INVEPT single-context is the one flush that drops the
    // guest-physical and combined mappings a memslot change
    // leaves behind; INVVPID does not reach guest-physical
    // mappings (SDM 29.4.3), so VPID alone is not enough
    // (Linux `vmx_flush_tlb_current` uses INVEPT with EPT on).
    if !(caps.ept_vpid.invept && caps.ept_vpid.invept_single_context) {
        return Err(VmxError::MissingControl("INVEPT single-context"));
    }

    // PKRS save/restore, taken only as a pair (see vmx_run's
    // compute_controls): a part without PKS offers neither.
    let pkrs = caps.vm_exit.can_enable(vmx::exit_ctl::LOAD_IA32_PKRS)
        && caps.vm_entry.can_enable(vmx::entry_ctl::LOAD_IA32_PKRS);
    let mut exit_desired = vmx::exit_ctl::HOST_ADDRESS_SPACE_SIZE
        | vmx::exit_ctl::SAVE_IA32_EFER
        | vmx::exit_ctl::LOAD_IA32_EFER
        | vmx::exit_ctl::SAVE_IA32_PAT
        | vmx::exit_ctl::LOAD_IA32_PAT;
    if pkrs {
        exit_desired |= vmx::exit_ctl::LOAD_IA32_PKRS;
    }
    for (bit, name) in [
        (
            vmx::exit_ctl::HOST_ADDRESS_SPACE_SIZE,
            "host address-space size",
        ),
        (vmx::exit_ctl::SAVE_IA32_EFER, "save IA32_EFER on exit"),
        (vmx::exit_ctl::LOAD_IA32_EFER, "load IA32_EFER on exit"),
        (vmx::exit_ctl::SAVE_IA32_PAT, "save IA32_PAT on exit"),
        (vmx::exit_ctl::LOAD_IA32_PAT, "load IA32_PAT on exit"),
    ] {
        require(caps.vm_exit, bit, name)?;
    }
    let mut entry_desired = vmx::entry_ctl::LOAD_IA32_EFER | vmx::entry_ctl::LOAD_IA32_PAT;
    if pkrs {
        entry_desired |= vmx::entry_ctl::LOAD_IA32_PKRS;
    }
    for (bit, name) in [
        (vmx::entry_ctl::LOAD_IA32_EFER, "load IA32_EFER on entry"),
        (vmx::entry_ctl::LOAD_IA32_PAT, "load IA32_PAT on entry"),
        (vmx::entry_ctl::IA32E_MODE_GUEST, "IA-32e mode guest"),
    ] {
        require(caps.vm_entry, bit, name)?;
    }
    let entry = caps.vm_entry.adjust(entry_desired);
    if entry & vmx::entry_ctl::IA32E_MODE_GUEST != 0 {
        // Forced on: a 32-bit/real-mode guest could never
        // enter.
        return Err(VmxError::MissingControl(
            "IA-32e mode guest must be clearable",
        ));
    }

    Ok(GuestControls {
        controls: Controls {
            pin_based: caps.pin_based.adjust(pin_desired),
            primary: caps.primary_proc_based.adjust(primary_desired),
            secondary: caps.secondary_proc_based.adjust(secondary_desired),
            exit: caps.vm_exit.adjust(exit_desired),
            entry,
        },
        vpid,
        rdtscp,
        invpcid,
        pkrs,
    })
}

// ---------------------------------------------------------------------
// VMCS access: hardware (current VMCS) or software (fixtures).
// ---------------------------------------------------------------------

/// Field access to one VMCS. Dispatch and state load/store
/// are written against this so fixtures can drive them
/// without VMX hardware.
pub trait VmcsAccess {
    fn read(&self, field: u32) -> u64;
    fn write(&mut self, field: u32, value: u64);
}

/// The current VMCS on this CPU (`VMREAD`/`VMWRITE`).
/// Failed instructions are counted, not silently dropped:
/// callers check [`Self::errors`] before trusting a
/// sequence of writes.
#[derive(Debug)]
pub struct CurrentVmcs {
    errors: Cell<u32>,
}

impl CurrentVmcs {
    /// # Safety
    /// CPL 0, in VMX operation, and a VMCS is current on
    /// this CPU for the lifetime of the value.
    pub unsafe fn new() -> Self {
        Self {
            errors: Cell::new(0),
        }
    }

    /// Failed `VMREAD`/`VMWRITE` count since construction.
    pub fn errors(&self) -> u32 {
        self.errors.get()
    }
}

impl VmcsAccess for CurrentVmcs {
    fn read(&self, field: u32) -> u64 {
        // SAFETY: constructor contract — a VMCS is current.
        // An unsupported encoding fails (flags), it does not
        // fault.
        let (value, flags) = unsafe { vmread(field) };
        if vmx_succeeded(flags) {
            value
        } else {
            self.errors.set(self.errors.get().saturating_add(1));
            0
        }
    }

    fn write(&mut self, field: u32, value: u64) {
        // SAFETY: constructor contract — a VMCS is current.
        let flags = unsafe { vmwrite(field, value) };
        if !vmx_succeeded(flags) {
            self.errors.set(self.errors.get().saturating_add(1));
        }
    }
}

/// Software VMCS for fixtures and host tests: an unordered
/// field table, reads of unwritten fields return zero.
#[derive(Clone, Debug)]
pub struct SoftVmcs {
    entries: [(u32, u64); Self::CAPACITY],
    len: usize,
}

impl Default for SoftVmcs {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftVmcs {
    pub const CAPACITY: usize = 192;

    pub const fn new() -> Self {
        Self {
            entries: [(0, 0); Self::CAPACITY],
            len: 0,
        }
    }

    /// Whether `field` was ever written.
    pub fn contains(&self, field: u32) -> bool {
        self.entries[..self.len].iter().any(|(f, _)| *f == field)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl VmcsAccess for SoftVmcs {
    fn read(&self, field: u32) -> u64 {
        self.entries[..self.len]
            .iter()
            .find(|(f, _)| *f == field)
            .map_or(0, |(_, v)| *v)
    }

    fn write(&mut self, field: u32, value: u64) {
        if let Some(slot) = self.entries[..self.len]
            .iter_mut()
            .find(|(f, _)| *f == field)
        {
            slot.1 = value;
            return;
        }
        assert!(self.len < Self::CAPACITY, "SoftVmcs full");
        self.entries[self.len] = (field, value);
        self.len += 1;
    }
}

// ---------------------------------------------------------------------
// Guest state model.
// ---------------------------------------------------------------------

/// Access-rights "unusable" bit (bit 16).
pub const AR_UNUSABLE: u32 = 1 << 16;

/// One segment register as the VMCS holds it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub selector: u16,
    pub base: u64,
    pub limit: u32,
    /// VMCS access-rights format: type[3:0], S[4], DPL[6:5],
    /// P[7], AVL[12], L[13], D/B[14], G[15], unusable[16].
    pub access_rights: u32,
}

/// Decoded segment attributes (the `kvm_segment` fields).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SegmentAttrs {
    pub type_: u8,
    pub s: bool,
    pub dpl: u8,
    pub present: bool,
    pub avl: bool,
    pub l: bool,
    pub db: bool,
    pub g: bool,
    pub unusable: bool,
}

impl SegmentAttrs {
    /// VMCS access rights (Linux `vmx_segment_access_rights`):
    /// an unusable or not-present segment is encoded as
    /// unusable only, because VMX requires usable segments
    /// to be present.
    pub const fn to_access_rights(self) -> u32 {
        if self.unusable || !self.present {
            return AR_UNUSABLE;
        }
        (self.type_ as u32 & 0xF)
            | (self.s as u32) << 4
            | ((self.dpl as u32) & 3) << 5
            | (self.present as u32) << 7
            | (self.avl as u32) << 12
            | (self.l as u32) << 13
            | (self.db as u32) << 14
            | (self.g as u32) << 15
    }

    /// Decode VMCS access rights (Linux `vmx_get_segment`): an
    /// unusable segment reads as not present.
    pub const fn from_access_rights(ar: u32) -> Self {
        let unusable = ar & AR_UNUSABLE != 0;
        Self {
            type_: (ar & 0xF) as u8,
            s: ar & (1 << 4) != 0,
            dpl: ((ar >> 5) & 3) as u8,
            present: ar & (1 << 7) != 0 && !unusable,
            avl: ar & (1 << 12) != 0,
            l: ar & (1 << 13) != 0,
            db: ar & (1 << 14) != 0,
            g: ar & (1 << 15) != 0,
            unusable,
        }
    }
}

/// Segment registers in VMCS field order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SegReg {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
    Ldtr,
    Tr,
}

impl SegReg {
    pub const ALL: [SegReg; 8] = [
        SegReg::Es,
        SegReg::Cs,
        SegReg::Ss,
        SegReg::Ds,
        SegReg::Fs,
        SegReg::Gs,
        SegReg::Ldtr,
        SegReg::Tr,
    ];

    /// (selector, base, limit, access-rights) encodings.
    pub const fn fields(self) -> (u32, u32, u32, u32) {
        match self {
            SegReg::Es => (
                field::GUEST_ES_SELECTOR,
                field::GUEST_ES_BASE,
                field::GUEST_ES_LIMIT,
                field::GUEST_ES_ACCESS_RIGHTS,
            ),
            SegReg::Cs => (
                field::GUEST_CS_SELECTOR,
                field::GUEST_CS_BASE,
                field::GUEST_CS_LIMIT,
                field::GUEST_CS_ACCESS_RIGHTS,
            ),
            SegReg::Ss => (
                field::GUEST_SS_SELECTOR,
                field::GUEST_SS_BASE,
                field::GUEST_SS_LIMIT,
                field::GUEST_SS_ACCESS_RIGHTS,
            ),
            SegReg::Ds => (
                field::GUEST_DS_SELECTOR,
                field::GUEST_DS_BASE,
                field::GUEST_DS_LIMIT,
                field::GUEST_DS_ACCESS_RIGHTS,
            ),
            SegReg::Fs => (
                field::GUEST_FS_SELECTOR,
                field::GUEST_FS_BASE,
                field::GUEST_FS_LIMIT,
                field::GUEST_FS_ACCESS_RIGHTS,
            ),
            SegReg::Gs => (
                field::GUEST_GS_SELECTOR,
                field::GUEST_GS_BASE,
                field::GUEST_GS_LIMIT,
                field::GUEST_GS_ACCESS_RIGHTS,
            ),
            SegReg::Ldtr => (
                field::GUEST_LDTR_SELECTOR,
                field::GUEST_LDTR_BASE,
                field::GUEST_LDTR_LIMIT,
                field::GUEST_LDTR_ACCESS_RIGHTS,
            ),
            SegReg::Tr => (
                field::GUEST_TR_SELECTOR,
                field::GUEST_TR_BASE,
                field::GUEST_TR_LIMIT,
                field::GUEST_TR_ACCESS_RIGHTS,
            ),
        }
    }
}

/// The architectural guest state the VMCS carries, in the
/// guest's own terms: `cr0`/`cr4` are the values the guest
/// sees (no VMX fixed bits), `dr7` the guest's DR7.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestState {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub pat: u64,
    /// Guest IA32_PKRS (low 32 bits defined). Carried in the
    /// VMCS guest-state field when the PKRS load controls are
    /// set; ignored otherwise.
    pub pkrs: u64,
    pub segs: [Segment; 8],
    pub gdtr_base: u64,
    pub gdtr_limit: u32,
    pub idtr_base: u64,
    pub idtr_limit: u32,
    pub sysenter_cs: u64,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub interruptibility: u32,
    pub pending_dbg: u64,
}

impl GuestState {
    pub fn seg(&self, reg: SegReg) -> &Segment {
        &self.segs[reg as usize]
    }

    pub fn seg_mut(&mut self, reg: SegReg) -> &mut Segment {
        &mut self.segs[reg as usize]
    }

    /// Long mode active.
    pub fn long_mode(&self) -> bool {
        self.efer & efer::LMA != 0
    }

    pub fn mode(&self) -> CpuMode {
        cpu_mode(
            self.cr0,
            self.efer,
            self.rflags,
            self.segs[SegReg::Cs as usize].access_rights,
        )
    }
}

/// Why a state is refused at load (Linux `kvm_is_valid_sregs`
/// / `kvm_valid_cr4`): the caller maps these to `EINVAL`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StateError {
    /// CR0.PG without CR0.PE, NW without CD, or bits 63:32.
    Cr0,
    /// CR4 bit this backend does not support, or PCIDE
    /// outside long mode.
    Cr4,
    /// EFER.LMA disagrees with LME && PG, long mode without
    /// PAE, or an EFER bit outside SCE/LME/LMA/NXE.
    Efer,
    /// PAT entry with a reserved memory type.
    Pat,
}

/// Valid IA32_PAT: every byte one of UC/WC/WT/WP/WB/UC-
/// (0, 1, 4, 5, 6, 7; Linux `kvm_pat_valid`).
pub const fn pat_valid(pat: u64) -> bool {
    let mut i = 0;
    while i < 8 {
        let t = (pat >> (i * 8)) & 0xFF;
        if !matches!(t, 0 | 1 | 4 | 5 | 6 | 7) {
            return false;
        }
        i += 1;
    }
    true
}

/// Validate a VMM-supplied state before loading it.
pub fn validate_state(s: &GuestState) -> Result<(), StateError> {
    if s.cr0 >> 32 != 0
        || (s.cr0 & cr0::PG != 0 && s.cr0 & cr0::PE == 0)
        || (s.cr0 & cr0::NW != 0 && s.cr0 & cr0::CD == 0)
    {
        return Err(StateError::Cr0);
    }
    if s.cr4 & !CR4_GUEST_SUPPORTED != 0 {
        return Err(StateError::Cr4);
    }
    if s.efer & !(efer::SCE | efer::LME | efer::LMA | efer::NXE) != 0 {
        return Err(StateError::Efer);
    }
    let paging_long = s.efer & efer::LME != 0 && s.cr0 & cr0::PG != 0;
    if paging_long != (s.efer & efer::LMA != 0) || (paging_long && s.cr4 & cr4::PAE == 0) {
        return Err(StateError::Efer);
    }
    if s.cr4 & cr4::PCIDE != 0 && !paging_long {
        return Err(StateError::Cr4);
    }
    if !pat_valid(s.pat) {
        return Err(StateError::Pat);
    }
    if s.pkrs >> 32 != 0 {
        // IA32_PKRS bits 63:32 are reserved; a VM entry loading
        // them would fail its guest-state checks.
        return Err(StateError::Cr4);
    }
    Ok(())
}

/// Hardware CR0 for a guest CR0: the VMX fixed-0 bits forced
/// on except PE/PG (unrestricted guest), fixed-1 applied.
pub const fn hw_cr0(guest: u64, fixed: CrFixedBits) -> u64 {
    (guest | (fixed.cr0_fixed0 & !(cr0::PE | cr0::PG))) & fixed.cr0_fixed1
}

/// Hardware CR4 for a guest CR4 (fixed-0 includes VMXE).
pub const fn hw_cr4(guest: u64, fixed: CrFixedBits) -> u64 {
    (guest | fixed.cr4_fixed0) & fixed.cr4_fixed1
}

/// Guest-visible CR from hardware + shadow under `mask`.
pub const fn visible_cr(hw: u64, shadow: u64, mask: u64) -> u64 {
    (shadow & mask) | (hw & !mask)
}

/// DR7 as loaded into the VMCS: breakpoint enables and GD
/// masked (see [`DR7_HW_MASKED`]), bit 10 set.
pub const fn hw_dr7(guest: u64) -> u64 {
    (guest & !DR7_HW_MASKED) | DR7_RESET
}

/// Paging uses PAE without long mode: the CPU loads the
/// four PDPTEs from the VMCS at entry (EPT on).
pub const fn pae_paging(cr0_v: u64, cr4_v: u64, efer_v: u64) -> bool {
    cr0_v & cr0::PG != 0 && cr4_v & cr4::PAE != 0 && efer_v & efer::LMA == 0
}

/// Load `s` into the VMCS. `pdptes` are written when the
/// guest is in PAE paging ([`pae_paging`]); the caller
/// loads them from guest memory ([`load_pdptes`]). The
/// entry controls' `IA32E_MODE_GUEST` follows `EFER.LMA`.
pub fn write_guest_state(
    vmcs: &mut dyn VmcsAccess,
    s: &GuestState,
    fixed: CrFixedBits,
    pdptes: [u64; 4],
) {
    vmcs.write(field::GUEST_RIP, s.rip);
    vmcs.write(field::GUEST_RSP, s.rsp);
    vmcs.write(field::GUEST_RFLAGS, s.rflags | RFLAGS_FIXED);
    vmcs.write(field::GUEST_CR0, hw_cr0(s.cr0, fixed));
    vmcs.write(field::CR0_READ_SHADOW, s.cr0);
    vmcs.write(field::GUEST_CR3, s.cr3);
    vmcs.write(field::GUEST_CR4, hw_cr4(s.cr4, fixed));
    vmcs.write(field::CR4_READ_SHADOW, s.cr4);
    vmcs.write(field::GUEST_IA32_EFER, s.efer);
    vmcs.write(field::GUEST_IA32_PAT, s.pat);
    if vmcs.read(field::VM_ENTRY_CONTROLS) & u64::from(vmx::entry_ctl::LOAD_IA32_PKRS) != 0 {
        vmcs.write(field::GUEST_IA32_PKRS, s.pkrs & 0xFFFF_FFFF);
    }
    for reg in SegReg::ALL {
        let (sel, base, limit, ar) = reg.fields();
        let seg = s.segs[reg as usize];
        vmcs.write(sel, u64::from(seg.selector));
        vmcs.write(base, seg.base);
        vmcs.write(limit, u64::from(seg.limit));
        vmcs.write(ar, u64::from(seg.access_rights));
    }
    vmcs.write(field::GUEST_GDTR_BASE, s.gdtr_base);
    vmcs.write(field::GUEST_GDTR_LIMIT, u64::from(s.gdtr_limit));
    vmcs.write(field::GUEST_IDTR_BASE, s.idtr_base);
    vmcs.write(field::GUEST_IDTR_LIMIT, u64::from(s.idtr_limit));
    vmcs.write(field::GUEST_IA32_SYSENTER_CS, s.sysenter_cs & 0xFFFF_FFFF);
    vmcs.write(field::GUEST_IA32_SYSENTER_ESP, s.sysenter_esp);
    vmcs.write(field::GUEST_IA32_SYSENTER_EIP, s.sysenter_eip);
    vmcs.write(
        field::GUEST_INTERRUPTIBILITY_STATE,
        u64::from(s.interruptibility & 0xF),
    );
    vmcs.write(field::GUEST_PENDING_DEBUG_EXCEPTIONS, s.pending_dbg);
    vmcs.write(field::GUEST_ACTIVITY_STATE, 0);
    let pdptes = if pae_paging(s.cr0, s.cr4, s.efer) {
        pdptes
    } else {
        [0; 4]
    };
    for (i, f) in [
        field::GUEST_PDPTE0,
        field::GUEST_PDPTE1,
        field::GUEST_PDPTE2,
        field::GUEST_PDPTE3,
    ]
    .into_iter()
    .enumerate()
    {
        vmcs.write(f, pdptes[i]);
    }
    set_ia32e(vmcs, s.efer & efer::LMA != 0);
}

fn set_ia32e(vmcs: &mut dyn VmcsAccess, on: bool) {
    let entry = vmcs.read(field::VM_ENTRY_CONTROLS);
    let bit = u64::from(vmx::entry_ctl::IA32E_MODE_GUEST);
    vmcs.write(
        field::VM_ENTRY_CONTROLS,
        if on { entry | bit } else { entry & !bit },
    );
}

/// Read the architectural guest state back (guest view of
/// CR0/CR4 through the masks and shadows).
pub fn read_guest_state(vmcs: &dyn VmcsAccess) -> GuestState {
    let mut s = GuestState {
        rip: vmcs.read(field::GUEST_RIP),
        rsp: vmcs.read(field::GUEST_RSP),
        rflags: vmcs.read(field::GUEST_RFLAGS),
        cr0: visible_cr(
            vmcs.read(field::GUEST_CR0),
            vmcs.read(field::CR0_READ_SHADOW),
            CR0_HOST_MASK,
        ),
        cr3: vmcs.read(field::GUEST_CR3),
        cr4: visible_cr(
            vmcs.read(field::GUEST_CR4),
            vmcs.read(field::CR4_READ_SHADOW),
            CR4_HOST_MASK,
        ),
        efer: vmcs.read(field::GUEST_IA32_EFER),
        pat: vmcs.read(field::GUEST_IA32_PAT),
        pkrs: if vmcs.read(field::VM_ENTRY_CONTROLS) & u64::from(vmx::entry_ctl::LOAD_IA32_PKRS)
            != 0
        {
            vmcs.read(field::GUEST_IA32_PKRS) & 0xFFFF_FFFF
        } else {
            0
        },
        gdtr_base: vmcs.read(field::GUEST_GDTR_BASE),
        gdtr_limit: vmcs.read(field::GUEST_GDTR_LIMIT) as u32,
        idtr_base: vmcs.read(field::GUEST_IDTR_BASE),
        idtr_limit: vmcs.read(field::GUEST_IDTR_LIMIT) as u32,
        sysenter_cs: vmcs.read(field::GUEST_IA32_SYSENTER_CS),
        sysenter_esp: vmcs.read(field::GUEST_IA32_SYSENTER_ESP),
        sysenter_eip: vmcs.read(field::GUEST_IA32_SYSENTER_EIP),
        interruptibility: vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE) as u32,
        pending_dbg: vmcs.read(field::GUEST_PENDING_DEBUG_EXCEPTIONS),
        ..GuestState::default()
    };
    for reg in SegReg::ALL {
        let (sel, base, limit, ar) = reg.fields();
        s.segs[reg as usize] = Segment {
            selector: vmcs.read(sel) as u16,
            base: vmcs.read(base),
            limit: vmcs.read(limit) as u32,
            access_rights: vmcs.read(ar) as u32,
        };
    }
    s
}

/// Execution mode, for instruction decode and register
/// width.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CpuMode {
    /// CR0.PE clear, or virtual-8086.
    Real,
    /// Protected/compatibility mode, 16-bit default size.
    Protected16,
    /// Protected/compatibility mode, 32-bit default size.
    Protected32,
    /// 64-bit mode (EFER.LMA and CS.L).
    Long64,
}

pub const fn cpu_mode(cr0_v: u64, efer_v: u64, rflags: u64, cs_ar: u32) -> CpuMode {
    if cr0_v & cr0::PE == 0 || rflags & RFLAGS_VM != 0 {
        CpuMode::Real
    } else if efer_v & efer::LMA != 0 && cs_ar & (1 << 13) != 0 {
        CpuMode::Long64
    } else if cs_ar & (1 << 14) != 0 {
        CpuMode::Protected32
    } else {
        CpuMode::Protected16
    }
}

// ---------------------------------------------------------------------
// Guest memory, PDPTEs and linear-address translation.
// ---------------------------------------------------------------------

/// What backs a guest-physical address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpaKind {
    /// Inside a memslot; `writable` is false for a
    /// read-only slot (writes there are MMIO, Linux
    /// `KVM_MEM_READONLY`).
    Ram { writable: bool },
    /// Outside every memslot.
    Mmio,
}

/// What dispatch needs from the VMM side: the CPUID table,
/// memslot classification, and guest-physical reads (PDPTE
/// loads). All answers are the caller's; this module never
/// touches guest memory directly.
pub trait GuestEnv {
    /// The VMM's CPUID answer for `leaf`/`subleaf` (Linux
    /// `kvm_cpuid`: the `KVM_SET_CPUID2` table, zeros for a
    /// missing leaf). Runtime bits are patched by dispatch.
    fn cpuid(&self, leaf: u32, subleaf: u32) -> (u32, u32, u32, u32);
    fn gpa_kind(&self, gpa: u64) -> GpaKind;
    /// Read guest-physical memory; false if any byte is not
    /// backed by RAM.
    fn read_gpa(&self, gpa: u64, buf: &mut [u8]) -> bool;
}

fn read_u64(env: &dyn GuestEnv, gpa: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    env.read_gpa(gpa, &mut b).then(|| u64::from_le_bytes(b))
}

fn read_u32(env: &dyn GuestEnv, gpa: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    env.read_gpa(gpa, &mut b).then(|| u32::from_le_bytes(b))
}

/// PDPTE reserved bits (SDM "PAE Paging": bits 2:1, 8:5 and
/// 63:52 must be zero in a present PDPTE; MAXPHYADDR-
/// dependent bits are left to the CPU's entry checks).
const PDPTE_RESERVED: u64 = 0x1E6 | 0xFFF0_0000_0000_0000;

/// Load the four PAE PDPTEs from guest memory at `cr3`
/// (Linux `load_pdptrs`). `None` when the table is not in
/// RAM or a present entry has a reserved bit — the caller
/// injects #GP (on a MOV CR) or refuses the state.
pub fn load_pdptes(env: &dyn GuestEnv, cr3: u64) -> Option<[u64; 4]> {
    let base = cr3 & 0xFFFF_FFE0;
    let mut out = [0u64; 4];
    for (i, e) in out.iter_mut().enumerate() {
        let v = read_u64(env, base + i as u64 * 8)?;
        if v & 1 != 0 && v & PDPTE_RESERVED != 0 {
            return None;
        }
        *e = v;
    }
    Some(out)
}

/// Translate a guest linear address to guest-physical by a
/// software walk of the guest's page tables (no permission
/// checks: callers only fetch bytes the CPU was executing).
/// Covers paging off, 32-bit (with PSE 4 MiB pages), PAE
/// (PDPTEs as loaded in the VMCS) and 4/5-level long-mode
/// paging with 2 MiB/1 GiB pages.
pub fn translate_linear(
    env: &dyn GuestEnv,
    la: u64,
    cr0_v: u64,
    cr3: u64,
    cr4_v: u64,
    efer_v: u64,
    pdptes: [u64; 4],
) -> Option<u64> {
    if cr0_v & cr0::PG == 0 {
        return Some(if efer_v & efer::LMA != 0 {
            la
        } else {
            la & 0xFFFF_FFFF
        });
    }
    if cr4_v & cr4::PAE == 0 {
        let la = la & 0xFFFF_FFFF;
        let pde = u64::from(read_u32(
            env,
            (cr3 & 0xFFFF_F000) + ((la >> 22) & 0x3FF) * 4,
        )?);
        if pde & 1 == 0 {
            return None;
        }
        if pde & (1 << 7) != 0 && cr4_v & cr4::PSE != 0 {
            let base = (pde & 0xFFC0_0000) | (((pde >> 13) & 0xFF) << 32);
            return Some(base | (la & 0x3F_FFFF));
        }
        let pte = u64::from(read_u32(
            env,
            (pde & 0xFFFF_F000) + ((la >> 12) & 0x3FF) * 4,
        )?);
        if pte & 1 == 0 {
            return None;
        }
        return Some((pte & 0xFFFF_F000) | (la & 0xFFF));
    }
    let mut table;
    let mut level;
    if efer_v & efer::LMA == 0 {
        let la = la & 0xFFFF_FFFF;
        let pdpte = pdptes[((la >> 30) & 3) as usize];
        if pdpte & 1 == 0 {
            return None;
        }
        table = pdpte & PTE_ADDR;
        level = 2;
    } else {
        table = cr3 & PTE_ADDR;
        level = if cr4_v & cr4::LA57 != 0 { 5 } else { 4 };
    }
    loop {
        let shift = 12 + 9 * (level - 1);
        let index = (la >> shift) & 0x1FF;
        let entry = read_u64(env, table + index * 8)?;
        if entry & 1 == 0 {
            return None;
        }
        if level == 1 {
            return Some((entry & PTE_ADDR) | (la & 0xFFF));
        }
        if (level == 2 || level == 3) && entry & (1 << 7) != 0 {
            let page_mask = (1u64 << shift) - 1;
            return Some((entry & PTE_ADDR & !page_mask) | (la & page_mask));
        }
        table = entry & PTE_ADDR;
        level -= 1;
    }
}

/// Fetch up to 15 instruction bytes at the guest's CS:RIP
/// (for MMIO decode). Returns how many bytes were readable
/// (a fetch stops at the first unmapped page).
pub fn fetch_insn(
    env: &dyn GuestEnv,
    s: &GuestState,
    pdptes: [u64; 4],
    out: &mut [u8; 15],
) -> usize {
    let mode = s.mode();
    let cs_base = if mode == CpuMode::Long64 {
        0
    } else {
        s.seg(SegReg::Cs).base
    };
    let rip = if mode == CpuMode::Long64 {
        s.rip
    } else {
        s.rip & 0xFFFF_FFFF
    };
    let mut got = 0usize;
    while got < out.len() {
        let mut la = cs_base.wrapping_add(rip).wrapping_add(got as u64);
        if mode != CpuMode::Long64 {
            la &= 0xFFFF_FFFF;
        }
        let Some(gpa) = translate_linear(env, la, s.cr0, s.cr3, s.cr4, s.efer, pdptes) else {
            break;
        };
        let in_page = (4096 - (gpa & 0xFFF)) as usize;
        let n = in_page.min(out.len() - got);
        if !env.read_gpa(gpa, &mut out[got..got + n]) {
            break;
        }
        got += n;
    }
    got
}

// ---------------------------------------------------------------------
// The vCPU.
// ---------------------------------------------------------------------

/// Lifecycle of a general-guest vCPU. `Shutdown`/`Faulted`
/// are terminal until [`GuestVcpu::reset`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VcpuState {
    Ready,
    Halted,
    Shutdown,
    Faulted,
}

/// One event queued for VM entry (VM-entry interruption-
/// information format).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EventInjection {
    pub info: u32,
    pub error_code: u32,
    /// Instruction length for software interrupts and
    /// software/privileged exceptions.
    pub insn_len: u32,
}

impl EventInjection {
    pub const fn exception(vector: u8, error_code: Option<u32>) -> Self {
        let mut info = intr_info::VALID
            | (intr_info::TYPE_HARD_EXCEPTION << intr_info::TYPE_SHIFT)
            | vector as u32;
        let code = match error_code {
            Some(c) => {
                info |= intr_info::ERROR_CODE_VALID;
                c
            }
            None => 0,
        };
        Self {
            info,
            error_code: code,
            insn_len: 0,
        }
    }

    pub const fn external(vector: u8) -> Self {
        Self {
            info: intr_info::VALID
                | (intr_info::TYPE_EXT_INTR << intr_info::TYPE_SHIFT)
                | vector as u32,
            error_code: 0,
            insn_len: 0,
        }
    }

    pub const fn nmi() -> Self {
        Self {
            info: intr_info::VALID
                | (intr_info::TYPE_NMI << intr_info::TYPE_SHIFT)
                | vector::NMI as u32,
            error_code: 0,
            insn_len: 0,
        }
    }

    pub const fn kind(self) -> u32 {
        (self.info & intr_info::TYPE_MASK) >> intr_info::TYPE_SHIFT
    }

    pub const fn vector(self) -> u8 {
        (self.info & intr_info::VECTOR_MASK) as u8
    }
}

/// Where the VM-exit list starts in the page of
/// [`write_tsc_aux_lists`]; the VM-entry list is at its start.
const EXIT_LIST_OFFSET: usize = core::mem::size_of::<MsrListEntry>();

/// One entry of a VM-entry or VM-exit MSR-load list (SDM "VM-Exit
/// Controls for MSRs").
#[repr(C, align(16))]
struct MsrListEntry {
    index: u32,
    reserved: u32,
    value: u64,
}

/// Fill the page of the two MSR-load lists, each one entry long:
/// the CPU loads `guest` into TSC_AUX as part of the VM entry and
/// `host` as part of the VM exit. The host reads its CPU number
/// from TSC_AUX where nothing else names it yet, in an NMI too, so
/// it never runs with the guest's.
///
/// # Safety
/// `page` is a writable mapping of a page the caller owns, which no
/// CPU is using as an MSR list.
pub unsafe fn write_tsc_aux_lists(page: *mut u8, guest: u32, host: u32) {
    for (offset, value) in [(0, guest), (EXIT_LIST_OFFSET, host)] {
        // SAFETY: caller contract; both entries are inside the
        // page and aligned like it.
        unsafe {
            page.add(offset)
                .cast::<MsrListEntry>()
                .write_volatile(MsrListEntry {
                    index: guest_msr::TSC_AUX,
                    reserved: 0,
                    value: u64::from(value),
                });
        }
    }
}

/// Guest MSRs the VMCS does not hold. Software swaps all but
/// `tsc_aux` ([`write_tsc_aux_lists`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SoftMsrs {
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub sfmask: u64,
    pub kernel_gs_base: u64,
    pub tsc_aux: u64,
    /// KVM paravirt page registrations (bit 0 enable, rest
    /// GPA); the virt layer produces the pages (#4155).
    pub pv_wall_clock: u64,
    pub pv_system_time: u64,
    pub pv_wall_clock_new: u64,
    pub pv_system_time_new: u64,
    pub pv_steal_time: u64,
    /// `MSR_KVM_POLL_CONTROL` (#4171), SVM parity: 1 =
    /// guest disabled host halt polling (already the host
    /// behaviour — HLT blocks immediately), 0 = allowed.
    pub pv_poll_control: u64,
}

/// A decoded I/O exit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IoExit {
    pub port: u16,
    /// 1, 2 or 4.
    pub size: u8,
    pub input: bool,
    pub string: bool,
    pub rep: bool,
    /// OUT data (guest RAX masked to `size`); 0 for IN.
    pub value: u32,
}

/// An exit the caller must handle before re-entering.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Exit {
    /// HLT; RIP advanced, vCPU `Halted` until woken.
    Hlt,
    /// Port I/O; complete with [`GuestVcpu::complete_io`].
    Io(IoExit),
    /// Access outside RAM (or a write to a read-only slot):
    /// the caller decodes the instruction (fetch with
    /// [`fetch_insn`]) and emulates. RIP not advanced.
    Mmio {
        gpa: u64,
        write: bool,
        fetch: bool,
    },
    /// EPT violation inside RAM the tables should map: a
    /// host bug, never emulated. vCPU `Faulted`.
    EptInRam {
        gpa: u64,
        qualification: u64,
    },
    /// EPT misconfiguration: a table bug. vCPU `Faulted`.
    EptMisconfig {
        gpa: u64,
    },
    /// VMCALL; RIP advanced. KVM register convention: number
    /// in RAX, arguments RBX, RCX, RDX, RSI.
    Hypercall {
        nr: u64,
        args: [u64; 4],
        long_mode: bool,
    },
    /// Triple fault. Terminal.
    Shutdown,
    /// INIT signal. Terminal here (AP bring-up is SMP work).
    Init,
    /// Host interrupt; re-enter after the host handled it.
    Intr,
    InterruptWindow,
    NmiWindow,
    /// VM entry failed on guest state (exit reason bit 31).
    /// Terminal.
    InvalidGuestState {
        basic: u32,
        qualification: u64,
    },
    /// Anything dispatch does not handle, verbatim; RIP not
    /// advanced.
    Unhandled {
        basic: u32,
        qualification: u64,
    },
}

/// Result of [`dispatch_exit`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dispatch {
    /// Handled internally; re-enter.
    Reenter,
    Exit(Exit),
}

/// Host-side facts the entry path needs that do not depend
/// on the guest.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HostFeatures {
    /// Host has RDTSCP / IA32_TSC_AUX.
    pub rdtscp: bool,
}

impl HostFeatures {
    pub fn probe() -> Self {
        // SAFETY: CPUID is unprivileged; the extended leaf is
        // defined on every x86_64 CPU.
        let (_, _, _, edx) = unsafe { cpuid::cpuid(0x8000_0001, 0) };
        Self {
            rdtscp: edx & (1 << 27) != 0,
        }
    }
}

/// The general-guest vCPU: software state around one VMCS.
/// The caller owns the VMCS page and loads it on the
/// running CPU ([`GuestVcpu::load`]); dispatch takes the
/// VMCS as a [`VmcsAccess`].
#[derive(Debug)]
pub struct GuestVcpu {
    vmcs_pa: u64,
    pub regs: GuestRegs,
    pub cr2: u64,
    pub state: VcpuState,
    /// Guest TPR (CR8), software only.
    pub tpr: u64,
    /// Guest XCR0, validated on XSETBV.
    pub guest_xcr0: u64,
    pub msrs: SoftMsrs,
    /// DR0-DR3, DR6, DR7 as the guest sees them.
    pub db: [u64; 4],
    pub dr6: u64,
    pub dr7: u64,
    pub tsc_offset: u64,
    pub exit_count: u64,
    xsave: Option<XsaveAreas>,
    fixed: CrFixedBits,
    controls: GuestControls,
    vpid: u16,
    eptp: u64,
    primary_caps: ControlCaps,
    /// The page of [`write_tsc_aux_lists`]; there is one exactly
    /// if `controls.rdtscp`.
    msr_lists: Option<PinnedPage>,
    launched: bool,
    interrupt_window: bool,
    nmi_window: bool,
    pending_event: Option<EventInjection>,
    /// See [`Self::take_displaced`].
    displaced: Option<EventInjection>,
    pending_io: Option<IoExit>,
    last_insn_len: u32,
    flush_pending: bool,
    /// This vCPU's name for the IBPB between vCPUs.
    tag: VcpuTag,
}

impl GuestVcpu {
    /// `vmcs_pa` is the 4 KiB VMCS region the caller owns.
    /// `vpid` is ignored (0) when the controls lack VPID.
    /// `msr_lists` is a page the caller owns and keeps pinned
    /// for the vCPU's life; without it the guest has no RDTSCP.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        vmcs_pa: u64,
        controls: GuestControls,
        primary_caps: ControlCaps,
        fixed: CrFixedBits,
        host: HostFeatures,
        vpid: u16,
        xsave: Option<XsaveAreas>,
        msr_lists: Option<PinnedPage>,
    ) -> Result<Self, VmxError> {
        if vmcs_pa == 0 || vmcs_pa & 0xFFF != 0 {
            return Err(VmxError::InvalidConfig("VMCS region misaligned"));
        }
        if controls.vpid && vpid == 0 {
            return Err(VmxError::InvalidConfig("VPID 0 is reserved for the host"));
        }
        let mut controls = controls;
        let msr_lists = msr_lists.filter(|_| controls.rdtscp && host.rdtscp);
        if msr_lists.is_none() {
            // The guest's RDTSCP would read the host's TSC_AUX.
            controls.rdtscp = false;
            controls.controls.secondary &= !proc_secondary::ENABLE_RDTSCP;
        }
        Ok(Self {
            vmcs_pa,
            regs: GuestRegs::default(),
            cr2: 0,
            state: VcpuState::Ready,
            tpr: 0,
            guest_xcr0: super::xsave::XSAVE_X87,
            msrs: SoftMsrs::default(),
            db: [0; 4],
            dr6: DR6_RESET,
            dr7: DR7_RESET,
            tsc_offset: 0,
            exit_count: 0,
            xsave,
            fixed,
            controls,
            vpid: if controls.vpid { vpid } else { 0 },
            eptp: 0,
            primary_caps,
            msr_lists,
            launched: false,
            interrupt_window: false,
            nmi_window: false,
            pending_event: None,
            displaced: None,
            pending_io: None,
            last_insn_len: 0,
            flush_pending: true,
            tag: VcpuTag::allocate(),
        })
    }

    pub fn controls(&self) -> GuestControls {
        self.controls
    }

    pub fn fixed(&self) -> CrFixedBits {
        self.fixed
    }

    pub fn vpid(&self) -> u16 {
        self.vpid
    }

    pub fn xsave(&self) -> Option<XsaveAreas> {
        self.xsave
    }

    /// Back to a never-entered vCPU: terminal states clear,
    /// no event or completion owed, TLB flushed at entry.
    /// Guest-visible state is the caller's to reload.
    pub fn reset(&mut self) {
        self.state = VcpuState::Ready;
        self.pending_event = None;
        self.displaced = None;
        self.pending_io = None;
        self.interrupt_window = false;
        self.nmi_window = false;
        self.flush_pending = true;
    }

    pub fn wake(&mut self) -> bool {
        if self.state == VcpuState::Halted {
            self.state = VcpuState::Ready;
            true
        } else {
            false
        }
    }

    /// Request a guest TLB flush before the next entry
    /// (memslot change, CPU migration).
    pub fn request_tlb_flush(&mut self) {
        self.flush_pending = true;
    }

    pub fn tlb_flush_pending(&self) -> bool {
        self.flush_pending
    }

    pub fn pending_event(&self) -> Option<EventInjection> {
        self.pending_event
    }

    /// Queue an exception for the next entry. False (and
    /// nothing changes) when an event is already queued:
    /// callers never overwrite one.
    pub fn inject_exception(&mut self, vector: u8, error_code: Option<u32>) -> bool {
        if self.pending_event.is_some() {
            return false;
        }
        self.pending_event = Some(EventInjection::exception(vector, error_code));
        true
    }

    /// Hand an intercepted exception back to the guest. It
    /// takes the place of the event whose delivery it
    /// interrupted. If that is an exception or a software
    /// interrupt, RIP still names the instruction that raised
    /// it, so it comes back by itself (Linux
    /// `kvm_multiple_exception`). An external interrupt or NMI
    /// does not, so it is kept for [`Self::take_displaced`].
    fn reflect_exception(&mut self, vector: u8, error_code: Option<u32>) {
        self.displaced = self
            .pending_event
            .replace(EventInjection::exception(vector, error_code))
            .filter(|e| matches!(e.kind(), intr_info::TYPE_EXT_INTR | intr_info::TYPE_NMI));
    }

    /// The interrupt or NMI whose delivery the last exit's
    /// exception interrupted. The exception is on its way to
    /// the guest; the caller queues this one again, to follow
    /// it (Linux `kvm_check_and_inject_events` delivers a
    /// pending exception before an interrupt).
    pub fn take_displaced(&mut self) -> Option<EventInjection> {
        self.displaced.take()
    }

    /// Record in the guest's debug registers what a #DB with
    /// this exit qualification leaves there (Linux
    /// `kvm_deliver_exception_payload`): the qualification has
    /// the bits DR6 keeps active low the other way round.
    fn record_debug_exception(&mut self, vmcs: &mut dyn VmcsAccess, qualification: u64) {
        self.dr6 &= !DR6_TRAP_BITS;
        self.dr6 |= DR6_RESET | qualification;
        self.dr6 ^= qualification & DR6_RESET;
        self.dr6 &= !PENDING_DBG_ENABLED_BREAKPOINT;
        if self.dr7 & DR7_GD != 0 {
            let dr7 = self.dr7 & !DR7_GD;
            self.set_dr7(vmcs, dr7);
        }
    }

    /// Whether an external interrupt can be injected now:
    /// no event queued, RFLAGS.IF set, no STI/MOV-SS
    /// shadow (Linux `vmx_interrupt_blocked`).
    pub fn can_inject_irq(&self, vmcs: &dyn VmcsAccess) -> bool {
        self.pending_event.is_none()
            && vmcs.read(field::GUEST_RFLAGS) & RFLAGS_IF != 0
            && vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE) as u32
                & (intr_state::STI | intr_state::MOV_SS)
                == 0
    }

    /// Whether an NMI can be injected now (Linux
    /// `vmx_nmi_blocked`).
    pub fn can_inject_nmi(&self, vmcs: &dyn VmcsAccess) -> bool {
        self.pending_event.is_none()
            && vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE) as u32
                & (intr_state::STI | intr_state::MOV_SS | intr_state::NMI)
                == 0
    }

    pub fn inject_irq(&mut self, vmcs: &dyn VmcsAccess, vec: u8) -> bool {
        if !self.can_inject_irq(vmcs) {
            return false;
        }
        self.pending_event = Some(EventInjection::external(vec));
        true
    }

    pub fn inject_nmi(&mut self, vmcs: &dyn VmcsAccess) -> bool {
        if !self.can_inject_nmi(vmcs) {
            return false;
        }
        self.pending_event = Some(EventInjection::nmi());
        true
    }

    /// Exit as soon as the guest can take an interrupt.
    pub fn arm_interrupt_window(&mut self) {
        self.interrupt_window = true;
    }

    /// Exit as soon as the guest can take an NMI.
    pub fn arm_nmi_window(&mut self) {
        self.nmi_window = true;
    }

    pub fn interrupt_window_armed(&self) -> bool {
        self.interrupt_window
    }

    fn primary_with_windows(&self) -> u32 {
        let mut primary = self.controls.controls.primary;
        if self.interrupt_window {
            primary |= proc_primary::INTERRUPT_WINDOW_EXITING;
        }
        if self.nmi_window {
            primary |= proc_primary::NMI_WINDOW_EXITING;
        }
        self.primary_caps.adjust(primary)
    }

    /// Write every non-guest-state field: controls, masks,
    /// exception bitmap, EPTP/VPID, TSC offset, MSR-list
    /// counts, VMCS link pointer and the host state. Called
    /// once per [`Self::load`] on a fresh CPU; guest state
    /// follows via [`write_guest_state`].
    pub fn setup_vmcs(&mut self, vmcs: &mut dyn VmcsAccess, host: &HostState, eptp: u64) {
        let c = self.controls.controls;
        self.eptp = eptp;
        vmcs.write(
            field::PIN_BASED_VM_EXECUTION_CONTROLS,
            u64::from(c.pin_based),
        );
        vmcs.write(
            field::PRIMARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS,
            u64::from(self.primary_with_windows()),
        );
        vmcs.write(
            field::SECONDARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS,
            u64::from(c.secondary),
        );
        vmcs.write(field::VM_EXIT_CONTROLS, u64::from(c.exit));
        // IA32E is re-derived by write_guest_state; start from
        // the adjusted base.
        vmcs.write(field::VM_ENTRY_CONTROLS, u64::from(c.entry));
        // One entry in either load list, TSC_AUX. The guest
        // changes it only through an exit, so nothing is stored.
        let listed = u64::from(self.msr_lists.is_some());
        if let Some(page) = self.msr_lists {
            vmcs.write(field::VM_ENTRY_MSR_LOAD_ADDRESS, page.phys);
            vmcs.write(
                field::VM_EXIT_MSR_LOAD_ADDRESS,
                page.phys + EXIT_LIST_OFFSET as u64,
            );
        }
        vmcs.write(field::VM_EXIT_MSR_STORE_COUNT, 0);
        vmcs.write(field::VM_EXIT_MSR_LOAD_COUNT, listed);
        vmcs.write(field::VM_ENTRY_MSR_LOAD_COUNT, listed);
        vmcs.write(field::VM_ENTRY_INTERRUPTION_INFORMATION, 0);
        vmcs.write(field::VM_ENTRY_EXCEPTION_ERROR_CODE, 0);
        vmcs.write(field::VM_ENTRY_INSTRUCTION_LENGTH, 0);
        // Machine checks during the guest exit and are re-
        // raised on the host (Linux intercepts #MC for the
        // same reason). #AC and #DB are the guest's but exit
        // too (see the module header). Everything else goes
        // straight to the guest.
        vmcs.write(
            field::EXCEPTION_BITMAP,
            (1 << vector::MC) | (1 << vector::AC) | (1 << vector::DB),
        );
        vmcs.write(field::PAGE_FAULT_ERROR_CODE_MASK, 0);
        vmcs.write(field::PAGE_FAULT_ERROR_CODE_MATCH, 0);
        vmcs.write(field::CR3_TARGET_COUNT, 0);
        vmcs.write(field::TPR_THRESHOLD, 0);
        vmcs.write(field::CR0_GUEST_HOST_MASK, CR0_HOST_MASK);
        vmcs.write(field::CR4_GUEST_HOST_MASK, CR4_HOST_MASK);
        vmcs.write(field::VIRTUAL_PROCESSOR_ID, u64::from(self.vpid));
        vmcs.write(field::EPT_POINTER, eptp);
        vmcs.write(field::TSC_OFFSET, self.tsc_offset);
        vmcs.write(field::VMCS_LINK_POINTER, u64::MAX);
        vmcs.write(field::GUEST_IA32_DEBUGCTL, 0);
        vmcs.write(field::GUEST_DR7, hw_dr7(self.dr7));
        vmcs.write(field::GUEST_SMBASE, 0);
        write_host_state(vmcs, host);
    }

    /// Update the EPTP (memslot sync may replace the root).
    pub fn set_eptp(&mut self, vmcs: &mut dyn VmcsAccess, eptp: u64) {
        if eptp != self.eptp {
            self.eptp = eptp;
            vmcs.write(field::EPT_POINTER, eptp);
            self.flush_pending = true;
        }
    }

    pub fn set_tsc_offset(&mut self, vmcs: &mut dyn VmcsAccess, offset: u64) {
        self.tsc_offset = offset;
        vmcs.write(field::TSC_OFFSET, offset);
    }

    /// Set the guest's DR7 (software) and its masked VMCS
    /// copy.
    pub fn set_dr7(&mut self, vmcs: &mut dyn VmcsAccess, value: u64) {
        self.dr7 = value;
        vmcs.write(field::GUEST_DR7, hw_dr7(value));
    }

    /// Complete an [`Exit::Io`]: merge IN data into RAX at
    /// the access size, advance RIP. False if no I/O was
    /// pending.
    pub fn complete_io(&mut self, vmcs: &mut dyn VmcsAccess, in_value: u32) -> bool {
        let Some(io) = self.pending_io.take() else {
            return false;
        };
        if io.input && !io.string {
            let rax = self.regs.rax;
            self.regs.rax = match io.size {
                1 => (rax & !0xFF) | u64::from(in_value & 0xFF),
                2 => (rax & !0xFFFF) | u64::from(in_value & 0xFFFF),
                _ => u64::from(in_value),
            };
        }
        let len = self.last_insn_len;
        skip_instruction(vmcs, len);
        true
    }

    /// Make this vCPU's VMCS current on the calling CPU.
    /// `first` initialises the region (revision header,
    /// `VMCLEAR`); otherwise the region was `VMCLEAR`ed by
    /// [`Self::unload`] on its previous CPU. Either way the
    /// next entry is a `VMLAUNCH`.
    ///
    /// # Safety
    /// CPL 0, VMX operation enabled on this CPU (`VmxCpu`),
    /// caller pinned to this CPU until [`Self::unload`];
    /// `vmcs_virt` is the writable kernel mapping of the
    /// VMCS page, exclusively owned.
    pub unsafe fn load(
        &mut self,
        vmcs_virt: *mut u8,
        revision_id: u32,
        first: bool,
    ) -> Result<(), VmxError> {
        if first {
            // SAFETY: caller contract — owned 4 KiB mapping.
            unsafe {
                core::ptr::write_bytes(vmcs_virt, 0, 4096);
                core::ptr::write_volatile(vmcs_virt.cast::<u32>(), revision_id & 0x7FFF_FFFF);
            }
            // SAFETY: in VMX operation; header written.
            let flags = unsafe { vmclear(self.vmcs_pa) };
            if !vmx_succeeded(flags) {
                return Err(VmxError::InstructionFailed {
                    op: "VMCLEAR",
                    rflags: flags,
                });
            }
        }
        // SAFETY: in VMX operation; region cleared and
        // carrying this CPU's revision id.
        let flags = unsafe { vmptrld(self.vmcs_pa) };
        if !vmx_succeeded(flags) {
            return Err(VmxError::InstructionFailed {
                op: "VMPTRLD",
                rflags: flags,
            });
        }
        self.launched = false;
        // A new CPU's TLB holds nothing of this guest's that
        // we can trust; flush before the first entry.
        self.flush_pending = true;
        Ok(())
    }

    /// `VMCLEAR` the VMCS so it can be loaded on another CPU
    /// or freed, and VMXOFF can proceed.
    ///
    /// # Safety
    /// Same as [`Self::load`], on the same CPU.
    pub unsafe fn unload(&mut self) -> Result<(), VmxError> {
        // SAFETY: caller contract.
        let flags = unsafe { vmclear(self.vmcs_pa) };
        self.launched = false;
        if vmx_succeeded(flags) {
            Ok(())
        } else {
            Err(VmxError::InstructionFailed {
                op: "VMCLEAR",
                rflags: flags,
            })
        }
    }

    /// Enter the guest once and return at the next VM exit
    /// (decode with [`dispatch_exit`]). Does nothing unless
    /// `Ready`.
    ///
    /// Around `VMLAUNCH`/`VMRESUME`, with host interrupts
    /// masked: guest XSAVE state and XCR0 swapped in (and
    /// back), the SYSCALL MSRs and `KERNEL_GS_BASE` swapped,
    /// guest CR2 loaded (and saved), host
    /// DR7/`DEBUGCTL`/GDTR restored (VM exit resets them), host
    /// CR3/CR4/FS/GS bases refreshed in the VMCS, and the
    /// speculation barriers of `guest_spec::GuestEntry`. A host NMI
    /// or #MC that caused the exit is re-raised before
    /// interrupts come back; an external interrupt is taken
    /// when they do.
    ///
    /// # Safety
    /// CPL 0; [`Self::load`] ran on this CPU and the VMCS is
    /// current and fully programmed ([`Self::setup_vmcs`],
    /// [`write_guest_state`]); EPT tables and every memslot
    /// page they map are pinned; XSAVE areas meet their
    /// contract, and `CR0.TS` is clear if there are any;
    /// caller pinned to this CPU.
    pub unsafe fn run_once(&mut self) -> Result<(), VmxError> {
        if self.state != VcpuState::Ready {
            return Ok(());
        }
        // SAFETY: caller contract — VMCS current.
        let mut vmcs = unsafe { CurrentVmcs::new() };
        if self.flush_pending {
            // INVEPT single-context drops every guest-physical
            // and combined mapping tagged with this EPTP, for
            // every VPID: it covers both a memslot change and a
            // guest TLB flush (with EPT on there are no linear
            // mappings to drop separately).
            // SAFETY: INVEPT single-context is required by
            // compute_guest_controls; in VMX operation.
            unsafe { vmx_run_invept(self.eptp) };
            self.flush_pending = false;
        }
        vmcs.write(
            field::PRIMARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS,
            u64::from(self.primary_with_windows()),
        );
        let ev = self.pending_event.take();
        match ev {
            Some(ev) => {
                vmcs.write(
                    field::VM_ENTRY_EXCEPTION_ERROR_CODE,
                    u64::from(ev.error_code),
                );
                vmcs.write(field::VM_ENTRY_INSTRUCTION_LENGTH, u64::from(ev.insn_len));
                vmcs.write(field::VM_ENTRY_INTERRUPTION_INFORMATION, u64::from(ev.info));
            }
            None => vmcs.write(field::VM_ENTRY_INTERRUPTION_INFORMATION, 0),
        }
        // SAFETY: CPL 0 reads of live host state.
        unsafe {
            vmcs.write(field::HOST_CR3, cr::read_cr3());
            vmcs.write(field::HOST_CR4, cr::read_cr4());
            // Host PKRS changes with domain scopes between
            // exits; refresh the field the exit will load, as
            // with CR3/CR4 above.
            if self.controls.pkrs {
                let host_pkrs = if cr::read_cr4() & cr4::PKS != 0 {
                    msr::rdmsr(guest_msr::PKRS)
                } else {
                    0
                };
                vmcs.write(field::HOST_IA32_PKRS, host_pkrs & 0xFFFF_FFFF);
            }
        }
        if vmcs.errors() != 0 {
            self.state = VcpuState::Faulted;
            return Err(VmxError::InstructionFailed {
                op: "VMWRITE",
                rflags: 0,
            });
        }

        let saved_flags = save_flags_cli();
        // SAFETY: CPL 0 and pinned.
        let entry = unsafe { GuestEntry::begin(self.tag) };
        // SAFETY: CPL 0 MSR reads of architectural MSRs.
        let (host_fs, host_gs) = unsafe {
            (
                msr::rdmsr(guest_msr::FS_BASE),
                msr::rdmsr(guest_msr::GS_BASE),
            )
        };
        vmcs.write(field::HOST_FS_BASE, host_fs);
        vmcs.write(field::HOST_GS_BASE, host_gs);

        let host_gdtr = HostGdtr::read();
        let host_dr7 = read_dr7();
        // SAFETY: DEBUGCTL exists on every VMX-capable CPU.
        let host_debugctl = unsafe { msr::rdmsr(guest_msr::DEBUGCTL) };
        let xsave = self.xsave.filter(|x| x.host_mask != 0);
        let mut host_xcr0 = 0;
        if let Some(x) = xsave {
            // SAFETY: XsaveAreas contract; guest XCR0 was
            // validated against the host mask.
            host_xcr0 = unsafe { x.enter_guest(self.guest_xcr0) };
        }
        if let Some(page) = self.msr_lists {
            // SAFETY: the page is the caller's for the vCPU's
            // life, and the CPU reads it only in `vmx_enter`
            // below. TSC_AUX exists: `new` keeps the page only
            // if the host has RDTSCP.
            unsafe {
                let host = msr::rdmsr(guest_msr::TSC_AUX);
                write_tsc_aux_lists(page.virt, self.msrs.tsc_aux as u32, host as u32);
            }
        }
        // SAFETY: CPL 0; interrupts masked so no host path
        // runs with guest values loaded.
        let host_msrs = unsafe { self.swap_msrs_in() };
        write_cr2(self.cr2);
        let launch = if self.launched { 0 } else { ENTER_LAUNCH };
        // SAFETY: CPL 0, on the CPU `begin` ran on.
        unsafe { entry.flush_l1d() };
        // SAFETY: caller contract; the asm writes HOST_RSP/
        // HOST_RIP and restores host GPRs/RFLAGS on both the
        // exit and the entry-failure path.
        let status = unsafe { vmx_enter(&mut self.regs, launch | entry.asm_flags()) };
        // SAFETY: CPL 0, on the CPU `begin` ran on; interrupts are
        // still masked.
        unsafe { entry.finish() };
        // SAFETY: CPL 0, on the CPU it was read on.
        unsafe { host_gdtr.load() };
        self.cr2 = read_cr2();
        // SAFETY: mirror of swap_msrs_in.
        unsafe { self.swap_msrs_out(host_msrs) };
        if let Some(x) = xsave {
            // SAFETY: mirror of the entry swap.
            unsafe { x.leave_guest(self.guest_xcr0, host_xcr0) };
        }
        if host_dr7 != DR7_RESET {
            write_dr7(host_dr7);
        }
        if host_debugctl != 0 {
            // SAFETY: restoring the value read above.
            unsafe { msr::wrmsr(guest_msr::DEBUGCTL, host_debugctl) };
        }

        if status != 0 {
            let error = vmcs.read(field::VM_INSTRUCTION_ERROR) as u32;
            self.state = VcpuState::Faulted;
            restore_flags(saved_flags);
            return Err(VmxError::EntryFailed {
                instruction_error: error,
            });
        }
        self.launched = true;
        self.exit_count += 1;
        let reason = vmcs.read(field::VM_EXIT_REASON) as u32;
        if reason & 0xFFFF == 0 {
            let info = vmcs.read(field::VM_EXIT_INTERRUPTION_INFORMATION) as u32;
            if info & intr_info::VALID != 0 {
                let kind = (info & intr_info::TYPE_MASK) >> intr_info::TYPE_SHIFT;
                let vec = (info & intr_info::VECTOR_MASK) as u8;
                if kind == intr_info::TYPE_NMI {
                    // SAFETY: host NMI owed; the IDT NMI gate
                    // handles it as if it had arrived.
                    unsafe { asm!("int 2", options(nomem, nostack)) };
                } else if vec == vector::MC {
                    // SAFETY: host machine check owed.
                    unsafe { asm!("int 18", options(nomem, nostack)) };
                }
            }
        }
        restore_flags(saved_flags);
        Ok(())
    }

    /// # Safety
    /// CPL 0, interrupts masked.
    unsafe fn swap_msrs_in(&self) -> SoftMsrs {
        // SAFETY: caller contract; architectural MSRs.
        unsafe {
            let host = SoftMsrs {
                star: msr::rdmsr(guest_msr::STAR),
                lstar: msr::rdmsr(guest_msr::LSTAR),
                cstar: msr::rdmsr(guest_msr::CSTAR),
                sfmask: msr::rdmsr(guest_msr::SFMASK),
                kernel_gs_base: msr::rdmsr(guest_msr::KERNEL_GS_BASE),
                // PV registrations are guest state, not host
                // MSRs to swap, and TSC_AUX changes with the
                // entry and the exit themselves.
                ..SoftMsrs::default()
            };
            msr::wrmsr(guest_msr::STAR, self.msrs.star);
            msr::wrmsr(guest_msr::LSTAR, self.msrs.lstar);
            msr::wrmsr(guest_msr::CSTAR, self.msrs.cstar);
            msr::wrmsr(guest_msr::SFMASK, self.msrs.sfmask);
            msr::wrmsr(guest_msr::KERNEL_GS_BASE, self.msrs.kernel_gs_base);
            host
        }
    }

    /// # Safety
    /// As [`Self::swap_msrs_in`]. Guest values are read back
    /// first: the guest may only change them through exits
    /// (MSR exiting is unconditional without bitmaps), but
    /// the round trip keeps the hardware as the record.
    unsafe fn swap_msrs_out(&mut self, host: SoftMsrs) {
        // SAFETY: caller contract.
        unsafe {
            self.msrs.kernel_gs_base = msr::rdmsr(guest_msr::KERNEL_GS_BASE);
            msr::wrmsr(guest_msr::STAR, host.star);
            msr::wrmsr(guest_msr::LSTAR, host.lstar);
            msr::wrmsr(guest_msr::CSTAR, host.cstar);
            msr::wrmsr(guest_msr::SFMASK, host.sfmask);
            msr::wrmsr(guest_msr::KERNEL_GS_BASE, host.kernel_gs_base);
        }
    }
}

/// # Safety
/// CPL 0, in VMX operation, INVEPT single-context
/// supported.
unsafe fn vmx_run_invept(eptp: u64) {
    // SAFETY: caller contract.
    unsafe { super::vmx_run::invept_single_context(eptp) }
}

fn save_flags_cli() -> u64 {
    let flags: u64;
    // SAFETY: reading RFLAGS and masking interrupts at CPL 0.
    unsafe { asm!("pushfq", "pop {f}", "cli", f = out(reg) flags) };
    flags
}

fn restore_flags(flags: u64) {
    if flags & RFLAGS_IF != 0 {
        // SAFETY: re-enable interrupts the caller had on.
        unsafe { asm!("sti", options(nomem, nostack)) };
    }
}

fn read_cr2() -> u64 {
    let v: u64;
    // SAFETY: CPL 0 control-register read.
    unsafe { asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

fn write_cr2(v: u64) {
    // SAFETY: CPL 0; CR2 is a plain data register.
    unsafe { asm!("mov cr2, {}", in(reg) v, options(nomem, nostack, preserves_flags)) };
}

fn read_dr7() -> u64 {
    let v: u64;
    // SAFETY: CPL 0 debug-register read.
    unsafe { asm!("mov {}, dr7", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

fn write_dr7(v: u64) {
    // SAFETY: CPL 0; restoring the host's own DR7 value.
    unsafe { asm!("mov dr7, {}", in(reg) v, options(nomem, nostack, preserves_flags)) };
}

/// Host-state fields (HOST_RSP/HOST_RIP are written by the
/// entry asm; CR3/CR4/FS/GS bases are refreshed per entry).
pub fn write_host_state(vmcs: &mut dyn VmcsAccess, host: &HostState) {
    vmcs.write(field::HOST_ES_SELECTOR, u64::from(host.es_selector));
    vmcs.write(field::HOST_CS_SELECTOR, u64::from(host.cs_selector));
    vmcs.write(field::HOST_SS_SELECTOR, u64::from(host.ss_selector));
    vmcs.write(field::HOST_DS_SELECTOR, u64::from(host.ds_selector));
    vmcs.write(field::HOST_FS_SELECTOR, u64::from(host.fs_selector));
    vmcs.write(field::HOST_GS_SELECTOR, u64::from(host.gs_selector));
    vmcs.write(field::HOST_TR_SELECTOR, u64::from(host.tr_selector));
    vmcs.write(field::HOST_IA32_PAT, host.pat);
    vmcs.write(field::HOST_IA32_EFER, host.efer);
    if vmcs.read(field::VM_EXIT_CONTROLS) & u64::from(vmx::exit_ctl::LOAD_IA32_PKRS) != 0 {
        vmcs.write(field::HOST_IA32_PKRS, host.pkrs & 0xFFFF_FFFF);
    }
    vmcs.write(field::HOST_IA32_SYSENTER_CS, u64::from(host.sysenter_cs));
    vmcs.write(field::HOST_CR0, host.cr0);
    vmcs.write(field::HOST_CR3, host.cr3);
    vmcs.write(field::HOST_CR4, host.cr4);
    vmcs.write(field::HOST_FS_BASE, host.fs_base);
    vmcs.write(field::HOST_GS_BASE, host.gs_base);
    vmcs.write(field::HOST_TR_BASE, host.tr_base);
    vmcs.write(field::HOST_GDTR_BASE, host.gdtr_base);
    vmcs.write(field::HOST_IDTR_BASE, host.idtr_base);
    vmcs.write(field::HOST_IA32_SYSENTER_ESP, host.sysenter_esp);
    vmcs.write(field::HOST_IA32_SYSENTER_EIP, host.sysenter_eip);
}

// ---------------------------------------------------------------------
// Exit dispatch.
// ---------------------------------------------------------------------

/// Advance RIP past an instruction (Linux
/// `skip_emulated_instruction`): truncated to 32 bits outside
/// 64-bit mode, STI/MOV-SS shadow cleared.
fn advance_rip(vmcs: &mut dyn VmcsAccess, len: u32) {
    let rip = vmcs.read(field::GUEST_RIP).wrapping_add(u64::from(len));
    let long = vmcs.read(field::GUEST_IA32_EFER) & efer::LMA != 0
        && vmcs.read(field::GUEST_CS_ACCESS_RIGHTS) & (1 << 13) != 0;
    vmcs.write(field::GUEST_RIP, if long { rip } else { rip & 0xFFFF_FFFF });
    let intr = vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE);
    let shadow = u64::from(intr_state::STI | intr_state::MOV_SS);
    if intr & shadow != 0 {
        vmcs.write(field::GUEST_INTERRUPTIBILITY_STATE, intr & !shadow);
    }
}

/// Advance RIP past an emulated instruction (Linux
/// `kvm_skip_emulated_instruction`): [`advance_rip`], and a
/// single-step trap owed if RFLAGS.TF is set.
pub fn skip_instruction(vmcs: &mut dyn VmcsAccess, len: u32) {
    advance_rip(vmcs, len);
    if vmcs.read(field::GUEST_RFLAGS) & RFLAGS_TF != 0 {
        let dbg = vmcs.read(field::GUEST_PENDING_DEBUG_EXCEPTIONS);
        vmcs.write(field::GUEST_PENDING_DEBUG_EXCEPTIONS, dbg | PENDING_DBG_BS);
    }
}

fn long_mode_64(vmcs: &dyn VmcsAccess) -> bool {
    vmcs.read(field::GUEST_IA32_EFER) & efer::LMA != 0
        && vmcs.read(field::GUEST_CS_ACCESS_RIGHTS) & (1 << 13) != 0
}

/// Guest CPL (SS.DPL, as Linux `vmx_get_cpl`).
fn guest_cpl(vmcs: &dyn VmcsAccess) -> u8 {
    if vmcs.read(field::CR0_READ_SHADOW) & cr0::PE == 0 {
        return 0;
    }
    if vmcs.read(field::GUEST_RFLAGS) & RFLAGS_VM != 0 {
        return 3;
    }
    ((vmcs.read(field::GUEST_SS_ACCESS_RIGHTS) >> 5) & 3) as u8
}

/// Read general-purpose register `n` (exit-qualification
/// encoding: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8-R15),
/// truncated to 32 bits outside 64-bit mode (Linux
/// `kvm_register_read`).
fn gpr(vcpu: &GuestVcpu, vmcs: &dyn VmcsAccess, n: u8) -> u64 {
    let r = &vcpu.regs;
    let v = match n & 0xF {
        0 => r.rax,
        1 => r.rcx,
        2 => r.rdx,
        3 => r.rbx,
        4 => vmcs.read(field::GUEST_RSP),
        5 => r.rbp,
        6 => r.rsi,
        7 => r.rdi,
        8 => r.r8,
        9 => r.r9,
        10 => r.r10,
        11 => r.r11,
        12 => r.r12,
        13 => r.r13,
        14 => r.r14,
        _ => r.r15,
    };
    if long_mode_64(vmcs) {
        v
    } else {
        v & 0xFFFF_FFFF
    }
}

fn set_gpr(vcpu: &mut GuestVcpu, vmcs: &mut dyn VmcsAccess, n: u8, v: u64) {
    let v = if long_mode_64(vmcs) {
        v
    } else {
        v & 0xFFFF_FFFF
    };
    let r = &mut vcpu.regs;
    match n & 0xF {
        0 => r.rax = v,
        1 => r.rcx = v,
        2 => r.rdx = v,
        3 => r.rbx = v,
        4 => vmcs.write(field::GUEST_RSP, v),
        5 => r.rbp = v,
        6 => r.rsi = v,
        7 => r.rdi = v,
        8 => r.r8 = v,
        9 => r.r9 = v,
        10 => r.r10 = v,
        11 => r.r11 = v,
        12 => r.r12 = v,
        13 => r.r13 = v,
        14 => r.r14 = v,
        _ => r.r15 = v,
    }
}

fn guest_cr0(vmcs: &dyn VmcsAccess) -> u64 {
    visible_cr(
        vmcs.read(field::GUEST_CR0),
        vmcs.read(field::CR0_READ_SHADOW),
        CR0_HOST_MASK,
    )
}

fn guest_cr4(vmcs: &dyn VmcsAccess) -> u64 {
    visible_cr(
        vmcs.read(field::GUEST_CR4),
        vmcs.read(field::CR4_READ_SHADOW),
        CR4_HOST_MASK,
    )
}

fn load_pdptes_into(vmcs: &mut dyn VmcsAccess, env: &dyn GuestEnv, cr3: u64) -> bool {
    let Some(p) = load_pdptes(env, cr3) else {
        return false;
    };
    vmcs.write(field::GUEST_PDPTE0, p[0]);
    vmcs.write(field::GUEST_PDPTE1, p[1]);
    vmcs.write(field::GUEST_PDPTE2, p[2]);
    vmcs.write(field::GUEST_PDPTE3, p[3]);
    true
}

/// The PDPTEs currently in the VMCS (valid in PAE paging).
pub fn vmcs_pdptes(vmcs: &dyn VmcsAccess) -> [u64; 4] {
    [
        vmcs.read(field::GUEST_PDPTE0),
        vmcs.read(field::GUEST_PDPTE1),
        vmcs.read(field::GUEST_PDPTE2),
        vmcs.read(field::GUEST_PDPTE3),
    ]
}

/// Emulated `MOV CR0` (Linux `kvm_set_cr0` +
/// `vmx_set_cr0`). Returns false when the write must #GP
/// (nothing changed then).
pub fn set_cr0(
    vcpu: &mut GuestVcpu,
    vmcs: &mut dyn VmcsAccess,
    env: &dyn GuestEnv,
    new: u64,
) -> bool {
    let old = guest_cr0(vmcs);
    let new = new | cr0::ET;
    if new >> 32 != 0
        || (new & cr0::NW != 0 && new & cr0::CD == 0)
        || (new & cr0::PG != 0 && new & cr0::PE == 0)
    {
        return false;
    }
    let cr4_v = guest_cr4(vmcs);
    let mut efer_v = vmcs.read(field::GUEST_IA32_EFER);
    if old & cr0::PG == 0 && new & cr0::PG != 0 && efer_v & efer::LME != 0 {
        // Entering long mode: PAE required, not from a CS
        // with L set.
        if cr4_v & cr4::PAE == 0 || vmcs.read(field::GUEST_CS_ACCESS_RIGHTS) & (1 << 13) != 0 {
            return false;
        }
        efer_v |= efer::LMA;
    }
    if old & cr0::PG != 0 && new & cr0::PG == 0 {
        if efer_v & efer::LMA != 0 && long_mode_64(vmcs) {
            // Leaving paging from 64-bit mode #GPs; only
            // compatibility mode may turn paging off.
            return false;
        }
        if cr4_v & cr4::PCIDE != 0 {
            return false;
        }
        efer_v &= !efer::LMA;
    }
    let cr3_now = vmcs.read(field::GUEST_CR3);
    if pae_paging(new, cr4_v, efer_v)
        && (old ^ new) & (cr0::PG | cr0::CD | cr0::NW) != 0
        && !load_pdptes_into(vmcs, env, cr3_now)
    {
        return false;
    }
    let fixed = vcpu.fixed;
    vmcs.write(field::GUEST_CR0, hw_cr0(new, fixed));
    vmcs.write(field::CR0_READ_SHADOW, new);
    vmcs.write(field::GUEST_IA32_EFER, efer_v);
    set_ia32e(vmcs, efer_v & efer::LMA != 0);
    if (old ^ new) & (cr0::PG | cr0::WP | cr0::CD | cr0::NW | cr0::PE) != 0 {
        vcpu.flush_pending = true;
    }
    true
}

/// Emulated `MOV CR4` (Linux `kvm_set_cr4`).
pub fn set_cr4(
    vcpu: &mut GuestVcpu,
    vmcs: &mut dyn VmcsAccess,
    env: &dyn GuestEnv,
    new: u64,
) -> bool {
    let old = guest_cr4(vmcs);
    let fixed = vcpu.fixed;
    let allowed = CR4_GUEST_SUPPORTED & (fixed.cr4_fixed1 | CR4_GUEST_OWNED);
    if new & !allowed != 0 {
        return false;
    }
    if new & cr4::OSXSAVE != 0 && vcpu.xsave.is_none() {
        return false;
    }
    let efer_v = vmcs.read(field::GUEST_IA32_EFER);
    let lma = efer_v & efer::LMA != 0;
    if lma && new & cr4::PAE == 0 {
        return false;
    }
    if lma && (old ^ new) & cr4::LA57 != 0 {
        return false;
    }
    if new & cr4::PCIDE != 0
        && old & cr4::PCIDE == 0
        && (!lma || vmcs.read(field::GUEST_CR3) & 0xFFF != 0)
    {
        return false;
    }
    let cr0_v = guest_cr0(vmcs);
    let pdptr_bits = cr4::PGE | cr4::PSE | cr4::PAE | cr4::SMEP;
    let cr3_now = vmcs.read(field::GUEST_CR3);
    if pae_paging(cr0_v, new, efer_v)
        && (old ^ new) & pdptr_bits != 0
        && !load_pdptes_into(vmcs, env, cr3_now)
    {
        return false;
    }
    vmcs.write(field::GUEST_CR4, hw_cr4(new, fixed));
    vmcs.write(field::CR4_READ_SHADOW, new);
    let flush_bits =
        cr4::PGE | cr4::PSE | cr4::PAE | cr4::SMEP | cr4::SMAP | cr4::PKE | cr4::PCIDE | cr4::LA57;
    if (old ^ new) & flush_bits != 0 {
        vcpu.flush_pending = true;
    }
    true
}

/// Emulated `MOV CR3` (only reachable when the part forces
/// CR3-load exiting on).
fn set_cr3(vcpu: &mut GuestVcpu, vmcs: &mut dyn VmcsAccess, env: &dyn GuestEnv, new: u64) -> bool {
    let efer_v = vmcs.read(field::GUEST_IA32_EFER);
    let cr4_v = guest_cr4(vmcs);
    // Bit 63 is the PCID no-flush hint, never part of CR3.
    let value = if cr4_v & cr4::PCIDE != 0 {
        new & !(1 << 63)
    } else {
        new
    };
    if pae_paging(guest_cr0(vmcs), cr4_v, efer_v) && !load_pdptes_into(vmcs, env, value) {
        return false;
    }
    vmcs.write(field::GUEST_CR3, value);
    vcpu.flush_pending = true;
    true
}

/// Emulated guest EFER write (Linux `set_efer`): only SCE,
/// LME, NXE are writable; LMA stays the CPU's; LME cannot
/// change with paging on.
fn set_efer(vmcs: &mut dyn VmcsAccess, value: u64) -> bool {
    if value & !(efer::SCE | efer::LME | efer::LMA | efer::NXE) != 0 {
        return false;
    }
    let old = vmcs.read(field::GUEST_IA32_EFER);
    if guest_cr0(vmcs) & cr0::PG != 0 && (old ^ value) & efer::LME != 0 {
        return false;
    }
    let new = (value & !efer::LMA) | (old & efer::LMA);
    vmcs.write(field::GUEST_IA32_EFER, new);
    true
}

/// Emulate one RDMSR/WRMSR against the allowlist (the same
/// set the SVM dispatch emulates, plus TSC_AUX when the
/// guest has RDTSCP). Unlisted MSRs, denied writes and
/// non-canonical bases inject #GP.
fn pv_registration_ok(value: u64, env: &dyn GuestEnv) -> bool {
    // SVM parity: disable always; enable only a whole
    // page inside writable RAM.
    if value & 1 == 0 {
        return true;
    }
    let gpa = value & !1;
    gpa & 0xFFF == 0
        && gpa.checked_add(0xFFF).is_some_and(|last| {
            env.gpa_kind(gpa) == GpaKind::Ram { writable: true }
                && env.gpa_kind(last) == GpaKind::Ram { writable: true }
        })
}

fn emulate_msr(vcpu: &mut GuestVcpu, vmcs: &mut dyn VmcsAccess, write: bool, env: &dyn GuestEnv) {
    let index = vcpu.regs.rcx as u32;
    let rdtscp = vcpu.controls.rdtscp;
    if !write {
        let v = match index {
            guest_msr::TSC => Some(super::tsc::rdtsc().wrapping_add(vcpu.tsc_offset)),
            guest_msr::EFER => Some(vmcs.read(field::GUEST_IA32_EFER)),
            guest_msr::STAR => Some(vcpu.msrs.star),
            guest_msr::LSTAR => Some(vcpu.msrs.lstar),
            guest_msr::CSTAR => Some(vcpu.msrs.cstar),
            guest_msr::SFMASK => Some(vcpu.msrs.sfmask),
            guest_msr::KERNEL_GS_BASE => Some(vcpu.msrs.kernel_gs_base),
            guest_msr::TSC_AUX if rdtscp => Some(vcpu.msrs.tsc_aux),
            guest_msr::FS_BASE => Some(vmcs.read(field::GUEST_FS_BASE)),
            guest_msr::GS_BASE => Some(vmcs.read(field::GUEST_GS_BASE)),
            guest_msr::SYSENTER_CS => Some(vmcs.read(field::GUEST_IA32_SYSENTER_CS)),
            guest_msr::SYSENTER_ESP => Some(vmcs.read(field::GUEST_IA32_SYSENTER_ESP)),
            guest_msr::SYSENTER_EIP => Some(vmcs.read(field::GUEST_IA32_SYSENTER_EIP)),
            guest_msr::PAT => Some(vmcs.read(field::GUEST_IA32_PAT)),
            guest_msr::PKRS
                if vcpu.controls.pkrs && vmcs.read(field::CR4_READ_SHADOW) & cr4::PKS != 0 =>
            {
                Some(vmcs.read(field::GUEST_IA32_PKRS) & 0xFFFF_FFFF)
            }
            guest_msr::KVM_WALL_CLOCK => Some(vcpu.msrs.pv_wall_clock),
            guest_msr::KVM_SYSTEM_TIME => Some(vcpu.msrs.pv_system_time),
            guest_msr::KVM_WALL_CLOCK_NEW => Some(vcpu.msrs.pv_wall_clock_new),
            guest_msr::KVM_SYSTEM_TIME_NEW => Some(vcpu.msrs.pv_system_time_new),
            guest_msr::KVM_STEAL_TIME => Some(vcpu.msrs.pv_steal_time),
            guest_msr::KVM_POLL_CONTROL => Some(vcpu.msrs.pv_poll_control),
            _ => None,
        };
        match v {
            Some(v) => {
                vcpu.regs.rax = v & 0xFFFF_FFFF;
                vcpu.regs.rdx = v >> 32;
            }
            None => {
                vcpu.inject_exception(vector::GP, Some(0));
                return;
            }
        }
        let len = vmcs.read(field::VM_EXIT_INSTRUCTION_LENGTH) as u32;
        skip_instruction(vmcs, len);
        return;
    }
    let value = (vcpu.regs.rdx << 32) | (vcpu.regs.rax & 0xFFFF_FFFF);
    let ok = match index {
        guest_msr::EFER => set_efer(vmcs, value),
        guest_msr::STAR => {
            vcpu.msrs.star = value;
            true
        }
        guest_msr::LSTAR if cpuid::is_canonical(value) => {
            vcpu.msrs.lstar = value;
            true
        }
        guest_msr::CSTAR if cpuid::is_canonical(value) => {
            vcpu.msrs.cstar = value;
            true
        }
        guest_msr::SFMASK if value >> 32 == 0 => {
            vcpu.msrs.sfmask = value;
            true
        }
        guest_msr::KERNEL_GS_BASE if cpuid::is_canonical(value) => {
            vcpu.msrs.kernel_gs_base = value;
            true
        }
        guest_msr::TSC_AUX if rdtscp && value >> 32 == 0 => {
            vcpu.msrs.tsc_aux = value;
            true
        }
        guest_msr::FS_BASE if cpuid::is_canonical(value) => {
            vmcs.write(field::GUEST_FS_BASE, value);
            true
        }
        guest_msr::GS_BASE if cpuid::is_canonical(value) => {
            vmcs.write(field::GUEST_GS_BASE, value);
            true
        }
        guest_msr::SYSENTER_CS => {
            vmcs.write(field::GUEST_IA32_SYSENTER_CS, value & 0xFFFF);
            true
        }
        // Made canonical rather than refused (Linux
        // `__kvm_set_msr`), and VM entry checks that they are.
        guest_msr::SYSENTER_ESP => {
            vmcs.write(
                field::GUEST_IA32_SYSENTER_ESP,
                cpuid::canonical_address(value),
            );
            true
        }
        guest_msr::SYSENTER_EIP => {
            vmcs.write(
                field::GUEST_IA32_SYSENTER_EIP,
                cpuid::canonical_address(value),
            );
            true
        }
        guest_msr::PAT if pat_valid(value) => {
            vmcs.write(field::GUEST_IA32_PAT, value);
            true
        }
        guest_msr::PKRS
            if vcpu.controls.pkrs
                && vmcs.read(field::CR4_READ_SHADOW) & cr4::PKS != 0
                && value >> 32 == 0 =>
        {
            vmcs.write(field::GUEST_IA32_PKRS, value);
            true
        }
        guest_msr::KVM_WALL_CLOCK if pv_registration_ok(value, env) => {
            vcpu.msrs.pv_wall_clock = value;
            true
        }
        guest_msr::KVM_SYSTEM_TIME if pv_registration_ok(value, env) => {
            vcpu.msrs.pv_system_time = value;
            true
        }
        guest_msr::KVM_WALL_CLOCK_NEW if pv_registration_ok(value, env) => {
            vcpu.msrs.pv_wall_clock_new = value;
            true
        }
        guest_msr::KVM_SYSTEM_TIME_NEW if pv_registration_ok(value, env) => {
            vcpu.msrs.pv_system_time_new = value;
            true
        }
        guest_msr::KVM_STEAL_TIME if pv_registration_ok(value, env) => {
            vcpu.msrs.pv_steal_time = value;
            true
        }
        // POLL_CONTROL is a flag, not a page registration:
        // only bit 0 is defined (1 = disable halt polling),
        // reserved bits #GP (SVM parity).
        guest_msr::KVM_POLL_CONTROL if value & !1 == 0 => {
            vcpu.msrs.pv_poll_control = value;
            true
        }
        _ => false,
    };
    if ok {
        let len = vmcs.read(field::VM_EXIT_INSTRUCTION_LENGTH) as u32;
        skip_instruction(vmcs, len);
    } else {
        vcpu.inject_exception(vector::GP, Some(0));
    }
}

/// CPUID answer for the guest: the VMM's table with the
/// runtime bits Linux patches (`kvm_update_cpuid_runtime`:
/// OSXSAVE follows CR4.OSXSAVE, OSPKE follows CR4.PKE) and
/// the features this backend cannot run forced off whatever
/// the table says: VMX/SMX (nested, TXT), MONITOR (#UD
/// here), XSAVES (no XSS swap), WAITPKG, and RDTSCP/INVPCID
/// when the part did not let them be enabled.
pub fn guest_cpuid(
    env: &dyn GuestEnv,
    controls: GuestControls,
    leaf: u32,
    subleaf: u32,
    cr4_v: u64,
) -> (u32, u32, u32, u32) {
    // Hypervisor leaves are forced, table or no table
    // (SVM `filter_cpuid` parity): KVM signature, and the
    // PV features the guest path honours (#4155, #4171) —
    // kvmclock both generations + steal time + PV_TLB_FLUSH
    // (steal-byte CAS) + the SEND_IPI/KICK_CPU hypercalls +
    // POLL_CONTROL (MSR honoured; host never halt-polls),
    // matching `KVM_FEATURES_IMPLEMENTED` in the virt layer.
    match leaf {
        0x4000_0000 => {
            return (
                0x4000_0001,
                u32::from_le_bytes(*b"KVMK"),
                u32::from_le_bytes(*b"VMKV"),
                u32::from_le_bytes(*b"M\0\0\0"),
            )
        }
        0x4000_0001 => {
            return (
                (1 << 0) | (1 << 3) | (1 << 5) | (1 << 7) | (1 << 9) | (1 << 11) | (1 << 12),
                0,
                0,
                0,
            )
        }
        _ => {}
    }
    let (eax, mut ebx, mut ecx, mut edx) = env.cpuid(leaf, subleaf);
    let mut eax = eax;
    match leaf {
        1 => {
            ecx &= !((1 << 3) | (1 << 5) | (1 << 6));
            if ecx & (1 << 26) != 0 && cr4_v & cr4::OSXSAVE != 0 {
                ecx |= 1 << 27;
            } else {
                ecx &= !(1 << 27);
            }
        }
        7 if subleaf == 0 => {
            if !controls.invpcid {
                ebx &= !(1 << 10);
            }
            ecx &= !(1 << 5);
            if !controls.rdtscp {
                ecx &= !(1 << 22); // RDPID
            }
            if ecx & (1 << 3) != 0 && cr4_v & cr4::PKE != 0 {
                ecx |= 1 << 4;
            } else {
                ecx &= !(1 << 4);
            }
            if !controls.pkrs {
                ecx &= !(1 << 31); // PKS not exposed
            }
        }
        0xD if subleaf == 1 => {
            eax &= !(1 << 3);
        }
        0x8000_0001 => {
            if !controls.rdtscp {
                edx &= !(1 << 27);
            }
        }
        _ => {}
    }
    let _ = &mut edx;
    (eax, ebx, ecx, edx)
}

/// Fold the IDT-vectoring information of the exit just
/// taken into the vCPU (Linux `vmx_complete_interrupts`):
/// an event the CPU was delivering is re-queued for the
/// next entry. Also restores NMI blocking when the exit
/// interrupted an IRET (Linux
/// `vmx_recover_nmi_blocking`).
fn complete_interrupts(vcpu: &mut GuestVcpu, vmcs: &mut dyn VmcsAccess, nmi_unblocking: bool) {
    let idt = vmcs.read(field::IDT_VECTORING_INFORMATION) as u32;
    if idt & intr_info::VALID == 0 {
        if nmi_unblocking {
            let s = vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE);
            vmcs.write(
                field::GUEST_INTERRUPTIBILITY_STATE,
                s | u64::from(intr_state::NMI),
            );
        }
        return;
    }
    let kind = (idt & intr_info::TYPE_MASK) >> intr_info::TYPE_SHIFT;
    if kind == intr_info::TYPE_NMI {
        // The NMI will block again when it is delivered.
        let s = vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE);
        vmcs.write(
            field::GUEST_INTERRUPTIBILITY_STATE,
            s & !u64::from(intr_state::NMI),
        );
    }
    let error_code = if idt & intr_info::ERROR_CODE_VALID != 0 {
        vmcs.read(field::IDT_VECTORING_ERROR_CODE) as u32
    } else {
        0
    };
    let insn_len = if matches!(
        kind,
        intr_info::TYPE_SOFT_INTR
            | intr_info::TYPE_PRIV_SOFT_EXCEPTION
            | intr_info::TYPE_SOFT_EXCEPTION
    ) {
        vmcs.read(field::VM_EXIT_INSTRUCTION_LENGTH) as u32
    } else {
        0
    };
    // Bits 30:12 are reserved in the entry format.
    vcpu.pending_event = Some(EventInjection {
        info: idt
            & (intr_info::VALID
                | intr_info::ERROR_CODE_VALID
                | intr_info::TYPE_MASK
                | intr_info::VECTOR_MASK),
        error_code,
        insn_len,
    });
}

/// An intercepted #DB, back to the guest (Linux
/// `handle_exception_nmi`).
fn reflect_debug_exception(
    vcpu: &mut GuestVcpu,
    vmcs: &mut dyn VmcsAccess,
    kind: u32,
    qualification: u64,
    insn_len: u32,
) {
    if kind == intr_info::TYPE_PRIV_SOFT_EXCEPTION {
        // INT1 is a trap, but the exit is on the instruction.
        advance_rip(vmcs, insn_len);
    } else {
        // VM entry checks that a guest which is single-stepping
        // under a STI or MOV-SS shadow has the trap pending.
        let shadow = u64::from(intr_state::STI | intr_state::MOV_SS);
        if vmcs.read(field::GUEST_RFLAGS) & RFLAGS_TF != 0
            && vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE) & shadow != 0
        {
            let dbg = vmcs.read(field::GUEST_PENDING_DEBUG_EXCEPTIONS);
            vmcs.write(field::GUEST_PENDING_DEBUG_EXCEPTIONS, dbg | PENDING_DBG_BS);
        }
    }
    vcpu.record_debug_exception(vmcs, qualification);
    vcpu.reflect_exception(vector::DB, None);
}

/// Decode and dispatch the exit recorded in the VMCS after
/// [`GuestVcpu::run_once`]. Internal exits (CPUID, MSR,
/// CR/DR, XSETBV, denied instructions, host NMI/#MC, the
/// guest's #AC/#DB, a hypercall from a guest program) are
/// handled and answer [`Dispatch::Reenter`].
pub fn dispatch_exit(
    vcpu: &mut GuestVcpu,
    vmcs: &mut dyn VmcsAccess,
    env: &dyn GuestEnv,
) -> Dispatch {
    let raw = vmcs.read(field::VM_EXIT_REASON) as u32;
    let qual = vmcs.read(field::EXIT_QUALIFICATION);
    let reason = ExitReason::decode(raw);
    let basic_raw = raw & 0xFFFF;
    if reason.vm_entry_failure {
        vcpu.state = VcpuState::Faulted;
        return Dispatch::Exit(Exit::InvalidGuestState {
            basic: basic_raw,
            qualification: qual,
        });
    }
    let insn_len = vmcs.read(field::VM_EXIT_INSTRUCTION_LENGTH) as u32;
    let exit_info = vmcs.read(field::VM_EXIT_INTERRUPTION_INFORMATION) as u32;
    let nmi_unblocking = match reason.basic {
        BasicExitReason::ExceptionOrNmi => exit_info & intr_info::NMI_UNBLOCKING != 0,
        BasicExitReason::EptViolation => qual & EPT_QUAL_NMI_UNBLOCKING != 0,
        _ => false,
    };
    complete_interrupts(vcpu, vmcs, nmi_unblocking);

    let unhandled = Dispatch::Exit(Exit::Unhandled {
        basic: basic_raw,
        qualification: qual,
    });
    match reason.basic {
        BasicExitReason::ExceptionOrNmi => {
            let kind = (exit_info & intr_info::TYPE_MASK) >> intr_info::TYPE_SHIFT;
            let vec = (exit_info & intr_info::VECTOR_MASK) as u8;
            if kind == intr_info::TYPE_NMI || vec == vector::MC {
                // Re-raised on the host inside run_once.
                Dispatch::Reenter
            } else if vec == vector::DB {
                reflect_debug_exception(vcpu, vmcs, kind, qual, insn_len);
                Dispatch::Reenter
            } else if vec == vector::AC {
                let code = vmcs.read(field::VM_EXIT_INTERRUPTION_ERROR_CODE) as u32;
                vcpu.reflect_exception(vector::AC, Some(code));
                Dispatch::Reenter
            } else {
                unhandled
            }
        }
        BasicExitReason::ExternalInterrupt => Dispatch::Exit(Exit::Intr),
        BasicExitReason::TripleFault => {
            vcpu.state = VcpuState::Shutdown;
            Dispatch::Exit(Exit::Shutdown)
        }
        BasicExitReason::InitSignal => {
            vcpu.state = VcpuState::Shutdown;
            Dispatch::Exit(Exit::Init)
        }
        BasicExitReason::InterruptWindow => {
            vcpu.interrupt_window = false;
            Dispatch::Exit(Exit::InterruptWindow)
        }
        BasicExitReason::NmiWindow => {
            vcpu.nmi_window = false;
            Dispatch::Exit(Exit::NmiWindow)
        }
        BasicExitReason::Cpuid => {
            let leaf = vcpu.regs.rax as u32;
            let subleaf = vcpu.regs.rcx as u32;
            let (a, b, c, d) = guest_cpuid(env, vcpu.controls, leaf, subleaf, guest_cr4(vmcs));
            vcpu.regs.rax = u64::from(a);
            vcpu.regs.rbx = u64::from(b);
            vcpu.regs.rcx = u64::from(c);
            vcpu.regs.rdx = u64::from(d);
            skip_instruction(vmcs, insn_len);
            Dispatch::Reenter
        }
        BasicExitReason::Hlt => {
            skip_instruction(vmcs, insn_len);
            vcpu.state = VcpuState::Halted;
            Dispatch::Exit(Exit::Hlt)
        }
        BasicExitReason::Invd | BasicExitReason::Wbinvd | BasicExitReason::Pause => {
            // Cache control is the host's; a no-op for a
            // guest without assigned devices (Linux
            // `kvm_emulate_wbinvd`).
            skip_instruction(vmcs, insn_len);
            Dispatch::Reenter
        }
        BasicExitReason::Invlpg => {
            vcpu.flush_pending = true;
            skip_instruction(vmcs, insn_len);
            Dispatch::Reenter
        }
        BasicExitReason::Rdtsc | BasicExitReason::Rdtscp => {
            let tsc = super::tsc::rdtsc().wrapping_add(vcpu.tsc_offset);
            vcpu.regs.rax = tsc & 0xFFFF_FFFF;
            vcpu.regs.rdx = tsc >> 32;
            if reason.basic == BasicExitReason::Rdtscp {
                vcpu.regs.rcx = vcpu.msrs.tsc_aux & 0xFFFF_FFFF;
            }
            skip_instruction(vmcs, insn_len);
            Dispatch::Reenter
        }
        BasicExitReason::Rdpmc => {
            vcpu.inject_exception(vector::GP, Some(0));
            Dispatch::Reenter
        }
        BasicExitReason::Vmcall => {
            if guest_cpl(vmcs) != 0 {
                // Hypercalls are the guest kernel's (Linux
                // `kvm_emulate_hypercall`).
                vcpu.regs.rax = hypercall_eperm(long_mode_64(vmcs));
                skip_instruction(vmcs, insn_len);
                return Dispatch::Reenter;
            }
            let r = vcpu.regs;
            let exit = Exit::Hypercall {
                nr: r.rax,
                args: [r.rbx, r.rcx, r.rdx, r.rsi],
                long_mode: long_mode_64(vmcs),
            };
            skip_instruction(vmcs, insn_len);
            Dispatch::Exit(exit)
        }
        BasicExitReason::Getsec
        | BasicExitReason::Vmclear
        | BasicExitReason::Vmlaunch
        | BasicExitReason::Vmptrld
        | BasicExitReason::Vmptrst
        | BasicExitReason::Vmread
        | BasicExitReason::Vmresume
        | BasicExitReason::Vmwrite
        | BasicExitReason::Vmxoff
        | BasicExitReason::Vmxon
        | BasicExitReason::Invept
        | BasicExitReason::Invvpid
        | BasicExitReason::Vmfunc
        | BasicExitReason::Monitor
        | BasicExitReason::Mwait
        | BasicExitReason::Xsaves
        | BasicExitReason::Xrstors
        | BasicExitReason::Encls => {
            // Nested off, MONITOR/XSAVES hidden: #UD as on a
            // CPU without the feature.
            vcpu.inject_exception(vector::UD, None);
            Dispatch::Reenter
        }
        BasicExitReason::CrAccess => {
            let q = CrAccessQualification::decode(qual);
            let ok = match (q.access_type, q.cr_number) {
                (0, 0) => {
                    let v = gpr(vcpu, vmcs, q.register);
                    set_cr0(vcpu, vmcs, env, v)
                }
                (0, 3) => {
                    let v = gpr(vcpu, vmcs, q.register);
                    set_cr3(vcpu, vmcs, env, v)
                }
                (0, 4) => {
                    let v = gpr(vcpu, vmcs, q.register);
                    set_cr4(vcpu, vmcs, env, v)
                }
                (0, 8) => {
                    let v = gpr(vcpu, vmcs, q.register);
                    if v & !0xF != 0 {
                        false
                    } else {
                        vcpu.tpr = v;
                        true
                    }
                }
                (1, 3) => {
                    let v = vmcs.read(field::GUEST_CR3);
                    set_gpr(vcpu, vmcs, q.register, v);
                    true
                }
                (1, 8) => {
                    let v = vcpu.tpr;
                    set_gpr(vcpu, vmcs, q.register, v);
                    true
                }
                (2, _) => {
                    let v = guest_cr0(vmcs) & !cr0::TS;
                    set_cr0(vcpu, vmcs, env, v)
                }
                (3, _) => {
                    // LMSW: low 4 bits only; cannot clear PE.
                    let old = guest_cr0(vmcs);
                    let v = (old & !0xE) | u64::from(q.lmsw_source_data & 0xF);
                    set_cr0(vcpu, vmcs, env, v)
                }
                _ => return unhandled,
            };
            if ok {
                skip_instruction(vmcs, insn_len);
            } else {
                vcpu.inject_exception(vector::GP, Some(0));
            }
            Dispatch::Reenter
        }
        BasicExitReason::MovDr => {
            let q = MovDrQualification::decode(qual);
            if guest_cpl(vmcs) != 0 {
                vcpu.inject_exception(vector::GP, Some(0));
                return Dispatch::Reenter;
            }
            let de = guest_cr4(vmcs) & cr4::DE != 0;
            let dr = match q.dr_number {
                4 | 5 if de => {
                    vcpu.inject_exception(vector::UD, None);
                    return Dispatch::Reenter;
                }
                4 => 6,
                5 => 7,
                n => n,
            };
            if q.from_dr {
                let v = match dr {
                    0..=3 => vcpu.db[dr as usize],
                    6 => vcpu.dr6,
                    _ => vcpu.dr7,
                };
                set_gpr(vcpu, vmcs, q.register, v);
            } else {
                let v = gpr(vcpu, vmcs, q.register);
                match dr {
                    0..=3 => vcpu.db[dr as usize] = v,
                    6 => {
                        if v >> 32 != 0 {
                            vcpu.inject_exception(vector::GP, Some(0));
                            return Dispatch::Reenter;
                        }
                        vcpu.dr6 = (v & 0xFFFF_EFFF) | DR6_RESET;
                    }
                    _ => {
                        if v >> 32 != 0 {
                            vcpu.inject_exception(vector::GP, Some(0));
                            return Dispatch::Reenter;
                        }
                        vcpu.set_dr7(vmcs, (v & !(1 << 12 | 1 << 14 | 1 << 15)) | DR7_RESET);
                    }
                }
            }
            skip_instruction(vmcs, insn_len);
            Dispatch::Reenter
        }
        BasicExitReason::IoInstruction => {
            let q = IoQualification::decode(qual);
            let size = match q.access_size {
                1 | 2 | 4 => q.access_size,
                _ => return unhandled,
            };
            let mask: u64 = match size {
                1 => 0xFF,
                2 => 0xFFFF,
                _ => 0xFFFF_FFFF,
            };
            let io = IoExit {
                port: q.port,
                size,
                input: q.input,
                string: q.string,
                rep: q.rep,
                value: if q.input {
                    0
                } else {
                    (vcpu.regs.rax & mask) as u32
                },
            };
            vcpu.pending_io = Some(io);
            vcpu.last_insn_len = insn_len;
            Dispatch::Exit(Exit::Io(io))
        }
        BasicExitReason::Rdmsr | BasicExitReason::Wrmsr => {
            emulate_msr(vcpu, vmcs, reason.basic == BasicExitReason::Wrmsr, env);
            Dispatch::Reenter
        }
        BasicExitReason::Xsetbv => {
            let index = vcpu.regs.rcx as u32;
            let value = (vcpu.regs.rdx << 32) | (vcpu.regs.rax & 0xFFFF_FFFF);
            let host_mask = vcpu.xsave.map_or(0b11, |x| x.host_mask);
            if guest_cpl(vmcs) != 0 || index != 0 || !xcr0_valid(value, host_mask) {
                vcpu.inject_exception(vector::GP, Some(0));
            } else {
                vcpu.guest_xcr0 = value;
                skip_instruction(vmcs, insn_len);
            }
            Dispatch::Reenter
        }
        BasicExitReason::EptViolation => {
            let gpa = vmcs.read(field::GUEST_PHYSICAL_ADDRESS);
            let q = EptViolationQualification::decode(qual);
            match env.gpa_kind(gpa) {
                GpaKind::Mmio => Dispatch::Exit(Exit::Mmio {
                    gpa,
                    write: q.write_access,
                    fetch: q.instruction_fetch,
                }),
                GpaKind::Ram { writable: false } if q.write_access => Dispatch::Exit(Exit::Mmio {
                    gpa,
                    write: true,
                    fetch: false,
                }),
                GpaKind::Ram { .. } => {
                    vcpu.state = VcpuState::Faulted;
                    Dispatch::Exit(Exit::EptInRam {
                        gpa,
                        qualification: qual,
                    })
                }
            }
        }
        BasicExitReason::EptMisconfiguration => {
            vcpu.state = VcpuState::Faulted;
            Dispatch::Exit(Exit::EptMisconfig {
                gpa: vmcs.read(field::GUEST_PHYSICAL_ADDRESS),
            })
        }
        _ => unhandled,
    }
}

// ---------------------------------------------------------------------
// Live probe: a real-mode guest end to end.
// ---------------------------------------------------------------------

/// Pages the live probe needs, all caller-pinned.
#[derive(Copy, Clone, Debug)]
pub struct ProbePages {
    pub vmxon: PinnedPage,
    pub vmcs: PinnedPage,
    pub ept_pml4: PinnedPage,
    pub ept_pdpt: PinnedPage,
    pub ept_pd: PinnedPage,
    pub ept_pt: PinnedPage,
    pub guest_ram: PinnedPage,
    pub msr_lists: PinnedPage,
}

/// What the probe saw.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub serial: [u8; 8],
    pub serial_len: usize,
    /// GPA of the one MMIO write the payload makes.
    pub mmio_gpa: Option<u64>,
    pub exits: u64,
}

/// Port the probe payload writes to.
pub const PROBE_SERIAL_PORT: u16 = 0x3F8;
/// GPA the probe payload writes to outside its one RAM page.
pub const PROBE_MMIO_GPA: u64 = 0x2000;

/// 16-bit real-mode payload at GPA 0, run with paging and
/// protection off (unrestricted guest): port I/O, CPUID
/// (handled inside dispatch), an MMIO store (EPT violation
/// outside RAM), port I/O again, HLT.
pub const PROBE_PAYLOAD: [u8; 19] = [
    0xBA, 0xF8, 0x03, // mov dx, 0x3f8
    0xB0, b'R', // mov al, 'R'
    0xEE, // out dx, al
    0x66, 0x31, 0xC0, // xor eax, eax
    0x0F, 0xA2, // cpuid
    0xA2, 0x00, 0x20, // mov [0x2000], al
    0xB0, b'M', // mov al, 'M'
    0xEE, // out dx, al
    0xF4, // hlt
    0x90,
];

/// Architectural reset-like real-mode state at `rip` (CS
/// base 0): segments 64 KiB, data AR 0x93, code AR 0x9B, TR a
/// busy 16-bit TSS (VMX requires a usable TR), LDTR unusable.
pub fn real_mode_state(rip: u64, rsp: u64) -> GuestState {
    let mut s = GuestState {
        rip,
        rsp,
        rflags: RFLAGS_FIXED,
        cr0: cr0::ET,
        pat: 0x0007_0406_0007_0406,
        gdtr_limit: 0xFFFF,
        idtr_limit: 0xFFFF,
        ..GuestState::default()
    };
    for reg in [SegReg::Es, SegReg::Ss, SegReg::Ds, SegReg::Fs, SegReg::Gs] {
        *s.seg_mut(reg) = Segment {
            selector: 0,
            base: 0,
            limit: 0xFFFF,
            access_rights: 0x93,
        };
    }
    *s.seg_mut(SegReg::Cs) = Segment {
        selector: 0,
        base: 0,
        limit: 0xFFFF,
        access_rights: 0x9B,
    };
    *s.seg_mut(SegReg::Ldtr) = Segment {
        access_rights: AR_UNUSABLE,
        ..Segment::default()
    };
    *s.seg_mut(SegReg::Tr) = Segment {
        selector: 0,
        base: 0,
        limit: 0xFFFF,
        access_rights: 0x8B,
    };
    s
}

struct ProbeEnv {
    ram: PinnedPage,
}

impl GuestEnv for ProbeEnv {
    fn cpuid(&self, _leaf: u32, _subleaf: u32) -> (u32, u32, u32, u32) {
        (0, 0, 0, 0)
    }

    fn gpa_kind(&self, gpa: u64) -> GpaKind {
        if gpa < 4096 {
            GpaKind::Ram { writable: true }
        } else {
            GpaKind::Mmio
        }
    }

    fn read_gpa(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let Some(end) = gpa.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > 4096 {
            return false;
        }
        // SAFETY: the probe's guest page is pinned and mapped
        // for the probe's lifetime; bounds checked above.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.ram.virt.add(gpa as usize),
                buf.as_mut_ptr(),
                buf.len(),
            );
        }
        true
    }
}

/// Run [`PROBE_PAYLOAD`] as a real-mode guest through this
/// module's general path: VMXON, VMCS from [`GuestVcpu`],
/// guest state from [`real_mode_state`], `VMLAUNCH`/
/// `VMRESUME` via [`GuestVcpu::run_once`], exits via
/// [`dispatch_exit`]. Teardown (VMCLEAR, INVVPID/INVEPT,
/// VMXOFF) runs on every path. Interrupts are masked for the
/// bounded run (64 exits) so the thread cannot migrate with
/// VMXON live; external-interrupt exits resume.
///
/// # Safety
/// CPL 0; every page pinned, owned and alive for the call;
/// no other agent owns VMX on this CPU.
pub unsafe fn run_real_mode_probe(pages: ProbePages) -> Result<ProbeOutcome, VmxError> {
    let rflags = super::asm::read_rflags();
    // SAFETY: CPL 0; restored below.
    unsafe { super::asm::disable_interrupts() };
    // SAFETY: caller contract, interrupts masked.
    let result = unsafe { run_real_mode_probe_inner(pages) };
    if rflags & RFLAGS_IF != 0 {
        // SAFETY: the caller had interrupts on with a live IDT.
        unsafe { super::asm::enable_interrupts() };
    }
    result
}

/// # Safety
/// As [`run_real_mode_probe`], interrupts masked.
unsafe fn run_real_mode_probe_inner(pages: ProbePages) -> Result<ProbeOutcome, VmxError> {
    // SAFETY: caller contract.
    let mut cpu = unsafe { super::vmx_run::VmxCpu::enable(pages.vmxon) }?;
    let caps = *cpu.caps();
    let controls = match compute_guest_controls(&caps) {
        Ok(c) => c,
        Err(e) => {
            // SAFETY: no VMCS loaded yet.
            let _ = unsafe { cpu.disable() };
            return Err(e);
        }
    };
    // SAFETY: caller-pinned table and guest pages.
    let eptp = unsafe {
        super::vmx_run::build_single_page_ept(
            pages.ept_pml4,
            pages.ept_pdpt,
            pages.ept_pd,
            pages.ept_pt,
            pages.guest_ram.phys,
        )
    };
    // SAFETY: caller-pinned guest page.
    unsafe {
        pages.guest_ram.zero();
        core::ptr::copy_nonoverlapping(
            PROBE_PAYLOAD.as_ptr(),
            pages.guest_ram.virt,
            PROBE_PAYLOAD.len(),
        );
    }
    let mut vcpu = match GuestVcpu::new(
        pages.vmcs.phys,
        controls,
        caps.primary_proc_based,
        cpu.fixed(),
        HostFeatures::probe(),
        1,
        None,
        Some(pages.msr_lists),
    ) {
        Ok(v) => v,
        Err(e) => {
            // SAFETY: no VMCS loaded yet.
            let _ = unsafe { cpu.disable() };
            return Err(e);
        }
    };
    let env = ProbeEnv {
        ram: pages.guest_ram,
    };
    // SAFETY: VMX on, interrupts masked, VMCS page owned.
    let result = unsafe { probe_loop(&mut vcpu, &env, pages, &caps, eptp) };
    // SAFETY: still on this CPU in VMX operation.
    let unload = unsafe { vcpu.unload() };
    // SAFETY: capability-checked, in VMX operation.
    unsafe {
        if caps.ept_vpid.invvpid && caps.ept_vpid.invvpid_single_context {
            super::vmx_run::invvpid_single_context(vcpu.vpid().max(1));
        }
        if caps.ept_vpid.invept && caps.ept_vpid.invept_single_context {
            super::vmx_run::invept_single_context(eptp);
        }
    }
    // SAFETY: VMCS cleared above.
    let disable = unsafe { cpu.disable() };
    let outcome = result?;
    unload?;
    disable?;
    Ok(outcome)
}

/// # Safety
/// VMX on this CPU, interrupts masked, pages pinned.
unsafe fn probe_loop(
    vcpu: &mut GuestVcpu,
    env: &ProbeEnv,
    pages: ProbePages,
    caps: &VmxCapabilityMsrs,
    eptp: u64,
) -> Result<ProbeOutcome, VmxError> {
    // SAFETY: caller contract; first load of this page.
    unsafe { vcpu.load(pages.vmcs.virt, caps.basic.revision_id, true) }?;
    // SAFETY: VMCS current after load.
    let mut vmcs = unsafe { CurrentVmcs::new() };
    // SAFETY: CPL 0 reads of live host state.
    let host = unsafe { super::vmx_run::capture_host_state() };
    vcpu.setup_vmcs(&mut vmcs, &host, eptp);
    let state = real_mode_state(0, 0x1000);
    write_guest_state(&mut vmcs, &state, vcpu.fixed(), [0; 4]);
    if vmcs.errors() != 0 {
        return Err(VmxError::InstructionFailed {
            op: "VMWRITE",
            rflags: 0,
        });
    }
    let mut out = ProbeOutcome {
        serial: [0; 8],
        serial_len: 0,
        mmio_gpa: None,
        exits: 0,
    };
    for _ in 0..64 {
        // SAFETY: caller contract; VMCS programmed above.
        unsafe { vcpu.run_once() }?;
        out.exits = vcpu.exit_count;
        match dispatch_exit(vcpu, &mut vmcs, env) {
            Dispatch::Reenter | Dispatch::Exit(Exit::Intr) => {}
            Dispatch::Exit(Exit::Io(io)) => {
                if !io.input && io.port == PROBE_SERIAL_PORT && out.serial_len < out.serial.len() {
                    out.serial[out.serial_len] = io.value as u8;
                    out.serial_len += 1;
                }
                vcpu.complete_io(&mut vmcs, u32::MAX);
            }
            Dispatch::Exit(Exit::Mmio {
                gpa, write: true, ..
            }) if out.mmio_gpa.is_none() => {
                // `mov moffs16, al`: three bytes; the store is
                // dropped (no device behind it).
                out.mmio_gpa = Some(gpa);
                skip_instruction(&mut vmcs, 3);
            }
            Dispatch::Exit(Exit::Hlt) => return Ok(out),
            Dispatch::Exit(_) => {
                return Err(VmxError::InvalidConfig(
                    "probe guest took an unexpected exit",
                ));
            }
        }
    }
    Err(VmxError::InvalidConfig(
        "probe guest did not halt within 64 exits",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXED: CrFixedBits = CrFixedBits {
        cr0_fixed0: cr0::PE | cr0::NE | cr0::PG,
        cr0_fixed1: 0xFFFF_FFFF,
        cr4_fixed0: cr4::VMXE,
        cr4_fixed1: 0x0077_7FFF,
    };

    fn caps(secondary_may: u32) -> VmxCapabilityMsrs {
        // Every control may be 1, none must be (low half zero).
        let all = u64::from(u32::MAX) << 32;
        VmxCapabilityMsrs::from_raw(
            0x13 | (4096u64 << 32) | (6u64 << 50) | (1u64 << 55),
            all,
            all,
            u64::from(secondary_may) << 32,
            all,
            all,
            (1 << 6) | (1 << 14) | (1 << 20) | (1 << 25) | (1 << 32) | (1 << 41),
        )
    }

    fn controls() -> GuestControls {
        compute_guest_controls(&caps(u32::MAX)).unwrap()
    }

    struct Env {
        mem: [u8; 0x4000],
        cpuid: (u32, u32, u32, u32),
        mmio_from: u64,
        readonly_from: u64,
    }

    impl Env {
        fn new() -> Self {
            Self {
                mem: [0; 0x4000],
                cpuid: (0, 0, 0, 0),
                mmio_from: 0x10_0000,
                readonly_from: 0x8_0000,
            }
        }

        fn put_u64(&mut self, gpa: u64, v: u64) {
            self.mem[gpa as usize..gpa as usize + 8].copy_from_slice(&v.to_le_bytes());
        }

        fn put_u32(&mut self, gpa: u64, v: u32) {
            self.mem[gpa as usize..gpa as usize + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    impl GuestEnv for Env {
        fn cpuid(&self, _leaf: u32, _subleaf: u32) -> (u32, u32, u32, u32) {
            self.cpuid
        }
        fn gpa_kind(&self, gpa: u64) -> GpaKind {
            if gpa >= self.mmio_from {
                GpaKind::Mmio
            } else if gpa >= self.readonly_from {
                GpaKind::Ram { writable: false }
            } else {
                GpaKind::Ram { writable: true }
            }
        }
        fn read_gpa(&self, gpa: u64, buf: &mut [u8]) -> bool {
            let end = gpa as usize + buf.len();
            if end > self.mem.len() {
                return false;
            }
            buf.copy_from_slice(&self.mem[gpa as usize..end]);
            true
        }
    }

    fn vcpu() -> GuestVcpu {
        GuestVcpu::new(
            0x1000,
            controls(),
            ControlCaps {
                must_be_one: 0,
                may_be_one: u32::MAX,
            },
            FIXED,
            HostFeatures { rdtscp: true },
            1,
            None,
            Some(PinnedPage {
                virt: core::ptr::null_mut(),
                phys: 0x7000,
            }),
        )
        .unwrap()
    }

    fn flat32() -> GuestState {
        let mut s = GuestState {
            rip: 0x1000,
            rflags: 2,
            cr0: cr0::PE | cr0::ET,
            pat: 0x0007_0406_0007_0406,
            ..GuestState::default()
        };
        let code = SegmentAttrs {
            type_: 0xB,
            s: true,
            present: true,
            db: true,
            g: true,
            ..SegmentAttrs::default()
        };
        let data = SegmentAttrs { type_: 3, ..code };
        for reg in [SegReg::Es, SegReg::Ss, SegReg::Ds, SegReg::Fs, SegReg::Gs] {
            *s.seg_mut(reg) = Segment {
                selector: 0x10,
                base: 0,
                limit: 0xFFFF_FFFF,
                access_rights: data.to_access_rights(),
            };
        }
        *s.seg_mut(SegReg::Cs) = Segment {
            selector: 0x8,
            base: 0,
            limit: 0xFFFF_FFFF,
            access_rights: code.to_access_rights(),
        };
        s.seg_mut(SegReg::Ldtr).access_rights = AR_UNUSABLE;
        *s.seg_mut(SegReg::Tr) = Segment {
            selector: 0x18,
            base: 0,
            limit: 0x67,
            access_rights: SegmentAttrs {
                type_: 0xB,
                present: true,
                ..SegmentAttrs::default()
            }
            .to_access_rights(),
        };
        s
    }

    fn loaded(s: &GuestState) -> (GuestVcpu, SoftVmcs) {
        let mut v = vcpu();
        let mut vmcs = SoftVmcs::new();
        v.setup_vmcs(&mut vmcs, &HostState::default(), 0x5000 | 0x1E);
        write_guest_state(&mut vmcs, s, FIXED, [0; 4]);
        (v, vmcs)
    }

    fn exit(vmcs: &mut SoftVmcs, basic: u32, qual: u64, len: u32) {
        vmcs.write(field::VM_EXIT_REASON, u64::from(basic));
        vmcs.write(field::EXIT_QUALIFICATION, qual);
        vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, u64::from(len));
        vmcs.write(field::VM_EXIT_INTERRUPTION_INFORMATION, 0);
        vmcs.write(field::IDT_VECTORING_INFORMATION, 0);
    }

    #[test]
    fn entry_field_encodings_follow_appendix_b() {
        // Linux asm/vmx.h order: exit ctls, exit MSR store
        // count, exit MSR load count, entry ctls, entry MSR
        // load count, entry intr info, error code, length.
        assert_eq!(field::VM_EXIT_MSR_STORE_COUNT, 0x400E);
        assert_eq!(field::VM_EXIT_MSR_LOAD_COUNT, 0x4010);
        assert_eq!(field::VM_ENTRY_CONTROLS, 0x4012);
        assert_eq!(field::VM_ENTRY_MSR_LOAD_COUNT, 0x4014);
        assert_eq!(field::VM_ENTRY_INTERRUPTION_INFORMATION, 0x4016);
        assert_eq!(field::VM_ENTRY_EXCEPTION_ERROR_CODE, 0x4018);
        assert_eq!(field::VM_ENTRY_INSTRUCTION_LENGTH, 0x401A);
    }

    #[test]
    fn controls_require_ug_and_take_optional_features() {
        let c = controls();
        let p = c.controls.primary;
        assert!(p & proc_primary::CR8_LOAD_EXITING != 0);
        assert!(p & proc_primary::CR8_STORE_EXITING != 0);
        assert!(p & proc_primary::USE_TSC_OFFSETTING != 0);
        assert!(p & proc_primary::RDTSC_EXITING == 0);
        assert!(p & proc_primary::CR3_LOAD_EXITING == 0);
        assert!(p & proc_primary::USE_MSR_BITMAPS == 0);
        assert!(p & proc_primary::INTERRUPT_WINDOW_EXITING == 0);
        assert!(c.controls.pin_based & pin::VIRTUAL_NMIS != 0);
        assert!(c.controls.entry & vmx::entry_ctl::IA32E_MODE_GUEST == 0);
        assert!(c.controls.secondary & proc_secondary::VMCS_SHADOWING == 0);
        assert!(c.vpid && c.rdtscp && c.invpcid);
        let no_ug = caps(u32::MAX & !proc_secondary::UNRESTRICTED_GUEST);
        assert_eq!(
            compute_guest_controls(&no_ug),
            Err(VmxError::MissingControl("unrestricted guest"))
        );
        let lean = caps(proc_secondary::ENABLE_EPT | proc_secondary::UNRESTRICTED_GUEST);
        let c = compute_guest_controls(&lean).unwrap();
        assert!(!c.vpid && !c.rdtscp && !c.invpcid);
        // VPID alone cannot flush guest-physical mappings
        // after a memslot change: INVEPT is required.
        let mut no_invept = caps(u32::MAX);
        no_invept.ept_vpid.invept_single_context = false;
        assert_eq!(
            compute_guest_controls(&no_invept),
            Err(VmxError::MissingControl("INVEPT single-context"))
        );
    }

    #[test]
    fn segment_access_rights_round_trip() {
        let a = SegmentAttrs {
            type_: 0xB,
            s: true,
            dpl: 3,
            present: true,
            avl: true,
            l: true,
            db: false,
            g: true,
            unusable: false,
        };
        let ar = a.to_access_rights();
        assert_eq!(
            ar,
            0xB | 1 << 4 | 3 << 5 | 1 << 7 | 1 << 12 | 1 << 13 | 1 << 15
        );
        assert_eq!(SegmentAttrs::from_access_rights(ar), a);
        // Not present encodes as unusable and decodes back
        // not present.
        let np = SegmentAttrs {
            present: false,
            ..a
        };
        assert_eq!(np.to_access_rights(), AR_UNUSABLE);
        let back = SegmentAttrs::from_access_rights(AR_UNUSABLE | 0x93);
        assert!(back.unusable && !back.present);
    }

    #[test]
    fn state_round_trips_and_hides_fixed_bits() {
        let s = flat32();
        validate_state(&s).unwrap();
        let (_, vmcs) = loaded(&s);
        // Hardware CR0 carries NE (fixed) but not PG (UG).
        let hw = vmcs.read(field::GUEST_CR0);
        assert!(hw & cr0::NE != 0 && hw & cr0::PG == 0);
        assert!(vmcs.read(field::GUEST_CR4) & cr4::VMXE != 0);
        let back = read_guest_state(&vmcs);
        assert_eq!(back.cr0, s.cr0);
        assert_eq!(back.cr4, s.cr4);
        assert_eq!(back.segs, s.segs);
        assert_eq!(back.rip, s.rip);
        assert_eq!(back.mode(), CpuMode::Protected32);
        assert_eq!(
            vmcs.read(field::VM_ENTRY_CONTROLS) & u64::from(vmx::entry_ctl::IA32E_MODE_GUEST),
            0
        );
        // The P1 entry-field mistake must not recur: the
        // MSR counts are written, and the load lists have
        // TSC_AUX alone.
        assert!(vmcs.contains(field::VM_EXIT_MSR_STORE_COUNT));
        assert_eq!(vmcs.read(field::VM_EXIT_MSR_STORE_COUNT), 0);
        assert_eq!(vmcs.read(field::VM_ENTRY_MSR_LOAD_COUNT), 1);
        assert_eq!(vmcs.read(field::VM_EXIT_MSR_LOAD_COUNT), 1);
        assert_eq!(vmcs.read(field::VM_ENTRY_MSR_LOAD_ADDRESS), 0x7000);
        assert_eq!(vmcs.read(field::VM_EXIT_MSR_LOAD_ADDRESS), 0x7010);
    }

    #[test]
    fn state_validation_matches_linux_sregs_rules() {
        let mut s = flat32();
        s.cr0 |= cr0::PG;
        s.efer = efer::LME;
        assert_eq!(validate_state(&s), Err(StateError::Efer)); // LMA missing
        s.efer |= efer::LMA;
        assert_eq!(validate_state(&s), Err(StateError::Efer)); // no PAE
        s.cr4 |= cr4::PAE;
        assert_eq!(validate_state(&s), Ok(()));
        s.cr4 |= cr4::VMXE;
        assert_eq!(validate_state(&s), Err(StateError::Cr4));
        s.cr4 &= !cr4::VMXE;
        s.pat = 2;
        assert_eq!(validate_state(&s), Err(StateError::Pat));
    }

    #[test]
    fn cr0_write_enters_and_leaves_long_mode() {
        let mut env = Env::new();
        let mut s = flat32();
        s.cr4 = cr4::PAE;
        s.efer = efer::LME;
        s.cr3 = 0x2000;
        let (mut v, mut vmcs) = loaded(&s);
        // mov cr0, rax with PG set: exit, emulate, LMA+IA32E.
        v.regs.rax = s.cr0 | cr0::PG;
        exit(&mut vmcs, 28, 0, 3); // CR access, MOV to CR0 from RAX
        assert_eq!(dispatch_exit(&mut v, &mut vmcs, &env), Dispatch::Reenter);
        assert_eq!(v.pending_event(), None);
        assert!(vmcs.read(field::GUEST_IA32_EFER) & efer::LMA != 0);
        assert!(
            vmcs.read(field::VM_ENTRY_CONTROLS) & u64::from(vmx::entry_ctl::IA32E_MODE_GUEST) != 0
        );
        assert!(vmcs.read(field::GUEST_CR0) & cr0::PG != 0);
        assert_eq!(vmcs.read(field::GUEST_RIP), 0x1003);
        assert!(v.tlb_flush_pending());
        // Turning paging off from compatibility mode leaves
        // long mode again.
        v.regs.rax = s.cr0;
        exit(&mut vmcs, 28, 0, 3);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(vmcs.read(field::GUEST_IA32_EFER) & efer::LMA == 0);
        // PG without PE: #GP, RIP unchanged.
        let rip = vmcs.read(field::GUEST_RIP);
        v.regs.rax = cr0::PG;
        exit(&mut vmcs, 28, 0, 3);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(
            v.pending_event(),
            Some(EventInjection::exception(vector::GP, Some(0)))
        );
        assert_eq!(vmcs.read(field::GUEST_RIP), rip);
        // PAE paging without LME: PDPTEs loaded from CR3.
        let (mut v, mut vmcs) = loaded(&GuestState { efer: 0, ..s });
        env.put_u64(0x2000, 0x3001);
        v.regs.rax = s.cr0 | cr0::PG;
        exit(&mut vmcs, 28, 0, 3);
        assert_eq!(dispatch_exit(&mut v, &mut vmcs, &env), Dispatch::Reenter);
        assert_eq!(vmcs.read(field::GUEST_PDPTE0), 0x3001);
        // Reserved bit in a present PDPTE: #GP.
        env.put_u64(0x2008, 0x3001 | (1 << 1));
        let (mut v, mut vmcs) = loaded(&GuestState { efer: 0, ..s });
        v.regs.rax = s.cr0 | cr0::PG;
        exit(&mut vmcs, 28, 0, 3);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(v.pending_event().is_some());
    }

    #[test]
    fn cr4_and_cr8_and_lmsw() {
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        // CR4.VMXE: nested off, #GP.
        v.regs.rcx = cr4::VMXE;
        exit(&mut vmcs, 28, 4 | (1 << 8), 3);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(v.pending_event().is_some());
        let mut v = vcpu();
        let mut vmcs2 = SoftVmcs::new();
        v.setup_vmcs(&mut vmcs2, &HostState::default(), 0);
        write_guest_state(&mut vmcs2, &flat32(), FIXED, [0; 4]);
        v.regs.rcx = cr4::PSE | cr4::OSFXSR;
        exit(&mut vmcs2, 28, 4 | (1 << 8), 3);
        dispatch_exit(&mut v, &mut vmcs2, &env);
        assert_eq!(v.pending_event(), None);
        assert_eq!(read_guest_state(&vmcs2).cr4, cr4::PSE | cr4::OSFXSR);
        assert!(vmcs2.read(field::GUEST_CR4) & cr4::VMXE != 0);
        // MOV CR8, RDX (8 | type 0 | reg 2) then MOV RBX, CR8.
        v.regs.rdx = 7;
        exit(&mut vmcs2, 28, 8 | (2 << 8), 4);
        dispatch_exit(&mut v, &mut vmcs2, &env);
        assert_eq!(v.tpr, 7);
        exit(&mut vmcs2, 28, 8 | (1 << 4) | (3 << 8), 4);
        dispatch_exit(&mut v, &mut vmcs2, &env);
        assert_eq!(v.regs.rbx, 7);
        // LMSW cannot clear PE.
        exit(&mut vmcs2, 28, (3 << 4) | (0 << 16), 3);
        dispatch_exit(&mut v, &mut vmcs2, &env);
        assert!(read_guest_state(&vmcs2).cr0 & cr0::PE != 0);
    }

    #[test]
    fn msr_allowlist_and_soft_msrs() {
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        v.regs.rcx = u64::from(guest_msr::LSTAR);
        v.regs.rax = 0x1234_5678;
        v.regs.rdx = 0xFFFF_FFFF;
        exit(&mut vmcs, 32, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(v.msrs.lstar, 0xFFFF_FFFF_1234_5678);
        // Non-canonical LSTAR: #GP.
        v.regs.rdx = 0x8000_0000;
        exit(&mut vmcs, 32, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(v.pending_event().is_some());
        // Unknown MSR read: #GP, RIP unchanged.
        let (mut v, mut vmcs) = loaded(&flat32());
        v.regs.rcx = 0x1B; // APIC_BASE: not emulated here
        exit(&mut vmcs, 31, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(v.pending_event().is_some());
        assert_eq!(vmcs.read(field::GUEST_RIP), 0x1000);
        // EFER: LME can change with paging off; LMA stays.
        let (mut v, mut vmcs) = loaded(&flat32());
        v.regs.rcx = u64::from(guest_msr::EFER);
        v.regs.rax = efer::LME | efer::LMA | efer::SCE;
        v.regs.rdx = 0;
        exit(&mut vmcs, 32, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(vmcs.read(field::GUEST_IA32_EFER), efer::LME | efer::SCE);
        // PV MSRs (#4155): in-RAM registration stored, MMIO
        // and read-only registrations #GP.
        let (mut v, mut vmcs) = loaded(&flat32());
        v.regs.rcx = u64::from(guest_msr::KVM_SYSTEM_TIME_NEW);
        v.regs.rax = 0x2001;
        v.regs.rdx = 0;
        exit(&mut vmcs, 32, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(v.msrs.pv_system_time_new, 0x2001);
        assert!(v.pending_event().is_none());
        for bad in [0x10_0001u64, 0x8_0001] {
            // MMIO hole, then the read-only range.
            v.regs.rax = bad;
            exit(&mut vmcs, 32, 0, 2);
            dispatch_exit(&mut v, &mut vmcs, &env);
            assert!(v.pending_event().is_some(), "bad PV GPA {bad:#x}");
            assert_eq!(v.msrs.pv_system_time_new, 0x2001);
            v.pending_event = None;
        }
        // Hypervisor leaves forced with no table installed.
        let c = controls();
        assert_eq!(guest_cpuid(&env, c, 0x4000_0001, 0, 0), (0x1aa9, 0, 0, 0));
    }

    #[test]
    fn cpuid_patches_runtime_bits_and_hides_nested() {
        let mut env = Env::new();
        env.cpuid = (0, 0, (1 << 5) | (1 << 26) | (1 << 3), 0);
        let c = controls();
        let (_, _, ecx, _) = guest_cpuid(&env, c, 1, 0, 0);
        assert_eq!(ecx, 1 << 26);
        let (_, _, ecx, _) = guest_cpuid(&env, c, 1, 0, cr4::OSXSAVE);
        assert_eq!(ecx, (1 << 26) | (1 << 27));
        env.cpuid = (0xF, 0, 0, 1 << 27);
        let (eax, _, _, _) = guest_cpuid(&env, c, 0xD, 1, 0);
        assert_eq!(eax, 0x7);
        let lean = compute_guest_controls(&caps(
            proc_secondary::ENABLE_EPT | proc_secondary::UNRESTRICTED_GUEST,
        ))
        .unwrap();
        let (_, _, _, edx) = guest_cpuid(&env, lean, 0x8000_0001, 0, 0);
        assert_eq!(edx, 0);
        // RDPID goes with RDTSCP.
        env.cpuid = (0, 0, 1 << 22, 0);
        assert_eq!(guest_cpuid(&env, c, 7, 0, 0).2, 1 << 22);
        assert_eq!(guest_cpuid(&env, lean, 7, 0, 0).2, 0);
    }

    #[test]
    fn pkrs_controls_state_cpuid_and_msr() {
        // Permissive caps take the load pair and expose PKS.
        let c = controls();
        assert!(c.pkrs);
        assert!(c.controls.entry & vmx::entry_ctl::LOAD_IA32_PKRS != 0);
        assert!(c.controls.exit & vmx::exit_ctl::LOAD_IA32_PKRS != 0);
        let mut env = Env::new();
        env.cpuid = (0, 0, 1 << 31, 0);
        assert_eq!(guest_cpuid(&env, c, 7, 0, 0).2, 1 << 31);
        let no_pkrs = GuestControls { pkrs: false, ..c };
        assert_eq!(guest_cpuid(&env, no_pkrs, 7, 0, 0).2, 0);
        // Guest state round-trips through the VMCS field, and the
        // host field is written from the captured host value.
        let mut s = flat32();
        s.pkrs = 0xAAAA_AAAA;
        let host = HostState {
            pkrs: 0x5555_5555,
            ..HostState::default()
        };
        let mut v = vcpu();
        let mut vmcs = SoftVmcs::new();
        v.setup_vmcs(&mut vmcs, &host, 0x5000 | 0x1E);
        write_guest_state(&mut vmcs, &s, FIXED, [0; 4]);
        assert_eq!(vmcs.read(field::HOST_IA32_PKRS), 0x5555_5555);
        assert_eq!(read_guest_state(&vmcs).pkrs, 0xAAAA_AAAA);
        // IA32_PKRS MSR: #GP while guest CR4.PKS is clear, then
        // read/write through the guest field once set.
        v.regs.rcx = u64::from(guest_msr::PKRS);
        exit(&mut vmcs, 31, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(v.pending_event().is_some());
        v.pending_event = None;
        vmcs.write(field::CR4_READ_SHADOW, cr4::PKS);
        v.regs.rax = 0x1234_5678;
        v.regs.rdx = 0;
        exit(&mut vmcs, 32, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(v.pending_event(), None);
        assert_eq!(vmcs.read(field::GUEST_IA32_PKRS), 0x1234_5678);
        v.regs.rax = 0;
        exit(&mut vmcs, 31, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(v.regs.rax, 0x1234_5678);
        // Reserved upper bits #GP.
        v.regs.rdx = 1;
        exit(&mut vmcs, 32, 0, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(v.pending_event().is_some());
    }

    #[test]
    fn io_exit_and_completion() {
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        v.regs.rax = 0xAABB_CC41;
        // OUT dx, al: size-1 = 0, port 0x3F8.
        exit(&mut vmcs, 30, 0x3F8 << 16, 1);
        let d = dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(
            d,
            Dispatch::Exit(Exit::Io(IoExit {
                port: 0x3F8,
                size: 1,
                input: false,
                string: false,
                rep: false,
                value: 0x41
            }))
        );
        assert!(v.complete_io(&mut vmcs, 0));
        assert_eq!(vmcs.read(field::GUEST_RIP), 0x1001);
        // IN ax, dx merges 16 bits (bit 3 = IN, SDM Table
        // 28-5).
        exit(&mut vmcs, 30, (0x60 << 16) | (1 << 3) | 1, 1);
        dispatch_exit(&mut v, &mut vmcs, &env);
        v.complete_io(&mut vmcs, 0x1234_5678);
        assert_eq!(v.regs.rax, 0xAABB_5678);
        assert!(!v.complete_io(&mut vmcs, 0));
    }

    #[test]
    fn ept_violation_classification() {
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        exit(&mut vmcs, 48, 1 << 1, 0);
        vmcs.write(field::GUEST_PHYSICAL_ADDRESS, 0xFEE0_0000);
        assert_eq!(
            dispatch_exit(&mut v, &mut vmcs, &env),
            Dispatch::Exit(Exit::Mmio {
                gpa: 0xFEE0_0000,
                write: true,
                fetch: false
            })
        );
        // Write to a read-only slot is MMIO; read there is a
        // table bug.
        vmcs.write(field::GUEST_PHYSICAL_ADDRESS, 0x9_0000);
        assert!(matches!(
            dispatch_exit(&mut v, &mut vmcs, &env),
            Dispatch::Exit(Exit::Mmio { write: true, .. })
        ));
        exit(&mut vmcs, 48, 1, 0);
        vmcs.write(field::GUEST_PHYSICAL_ADDRESS, 0x9_0000);
        assert!(matches!(
            dispatch_exit(&mut v, &mut vmcs, &env),
            Dispatch::Exit(Exit::EptInRam { .. })
        ));
        assert_eq!(v.state, VcpuState::Faulted);
    }

    #[test]
    fn idt_vectoring_is_reinjected_and_nmi_unblocks() {
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        // EPT violation while delivering #PF(err 2).
        exit(&mut vmcs, 48, 1, 0);
        vmcs.write(field::GUEST_PHYSICAL_ADDRESS, 0x20_0000);
        vmcs.write(
            field::IDT_VECTORING_INFORMATION,
            u64::from(intr_info::VALID | intr_info::ERROR_CODE_VALID | (3 << 8) | 14),
        );
        vmcs.write(field::IDT_VECTORING_ERROR_CODE, 2);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(
            v.pending_event(),
            Some(EventInjection::exception(14, Some(2)))
        );
        // A new exception cannot overwrite it.
        assert!(!v.inject_exception(vector::GP, Some(0)));
        // EPT violation during IRET: NMI blocking restored.
        let (mut v, mut vmcs) = loaded(&flat32());
        exit(&mut vmcs, 48, 1 | EPT_QUAL_NMI_UNBLOCKING, 0);
        vmcs.write(field::GUEST_PHYSICAL_ADDRESS, 0x20_0000);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert!(vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE) & u64::from(intr_state::NMI) != 0);
        assert!(!v.can_inject_nmi(&vmcs));
    }

    #[test]
    fn injection_respects_if_and_shadows() {
        let (mut v, mut vmcs) = loaded(&flat32());
        assert!(!v.inject_irq(&vmcs, 0x20)); // IF clear
        vmcs.write(field::GUEST_RFLAGS, RFLAGS_IF | 2);
        vmcs.write(
            field::GUEST_INTERRUPTIBILITY_STATE,
            u64::from(intr_state::STI),
        );
        assert!(!v.inject_irq(&vmcs, 0x20)); // STI shadow
        vmcs.write(field::GUEST_INTERRUPTIBILITY_STATE, 0);
        assert!(v.inject_irq(&vmcs, 0x20));
        assert_eq!(v.pending_event().unwrap().vector(), 0x20);
        assert!(!v.inject_nmi(&vmcs)); // slot busy
                                       // HLT after STI: skipping it drops the shadow.
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        vmcs.write(
            field::GUEST_INTERRUPTIBILITY_STATE,
            u64::from(intr_state::STI),
        );
        exit(&mut vmcs, 12, 0, 1);
        assert_eq!(
            dispatch_exit(&mut v, &mut vmcs, &env),
            Dispatch::Exit(Exit::Hlt)
        );
        assert_eq!(vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE), 0);
        assert_eq!(v.state, VcpuState::Halted);
        assert!(v.wake());
    }

    #[test]
    fn dr_emulation_keeps_hardware_breakpoints_off() {
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        // MOV DR7, RAX with L0 enabled.
        v.regs.rax = 0x401;
        exit(&mut vmcs, 29, 7, 3);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(v.dr7, 0x401);
        assert_eq!(vmcs.read(field::GUEST_DR7), 0x400);
        // MOV RBX, DR7 reads the guest's value.
        exit(&mut vmcs, 29, 7 | (1 << 4) | (3 << 8), 3);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(v.regs.rbx, 0x401);
        // DR4 with CR4.DE: #UD.
        let mut s = flat32();
        s.cr4 = cr4::DE;
        let (mut v, mut vmcs) = loaded(&s);
        exit(&mut vmcs, 29, 4, 3);
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(
            v.pending_event(),
            Some(EventInjection::exception(vector::UD, None))
        );
    }

    #[test]
    fn xsetbv_rules() {
        assert!(xcr0_valid(0b11, 0b111));
        assert!(xcr0_valid(0b111, 0b111));
        assert!(!xcr0_valid(0b10, 0b111));
        assert!(!xcr0_valid(0b101, 0b111)); // AVX without SSE
        assert!(!xcr0_valid(0b1111, 0b111)); // outside host
        assert!(!xcr0_valid(0b0010_0111, 0xFF)); // partial AVX-512
        assert!(xcr0_valid(0b1110_0111, 0xFF));
    }

    #[test]
    fn linear_translation_all_paging_modes() {
        let mut env = Env::new();
        // 32-bit paging: PDE at 0x1000 → PT at 0x2000 → page 0x3000.
        env.put_u32(0x1000 + 4, 0x2001); // la 0x0040_0000
        env.put_u32(0x2000 + 5 * 4, 0x3001);
        let pg = cr0::PE | cr0::PG;
        assert_eq!(
            translate_linear(&env, 0x0040_5123, pg, 0x1000, 0, 0, [0; 4]),
            Some(0x3123)
        );
        // PSE 4 MiB page.
        env.put_u32(0x1000 + 8, 0x0080_0081);
        assert_eq!(
            translate_linear(&env, 0x0081_2345, pg, 0x1000, cr4::PSE, 0, [0; 4]),
            Some(0x0081_2345)
        );
        // Paging off.
        assert_eq!(
            translate_linear(&env, 0x1_0000_0042, cr0::PE, 0, 0, 0, [0; 4]),
            Some(0x42)
        );
        // 4-level: PML4 0x1000[0] → PDPT 0x2000[0] → PD 0x3000[1] (2 MiB).
        let mut env = Env::new();
        env.put_u64(0x1000, 0x2003);
        env.put_u64(0x2000, 0x3003);
        env.put_u64(0x3000 + 8, 0x0020_0083);
        assert_eq!(
            translate_linear(
                &env,
                0x0020_1234,
                pg,
                0x1000,
                cr4::PAE,
                efer::LMA | efer::LME,
                [0; 4]
            ),
            Some(0x0020_1234)
        );
        // Not present: None.
        assert_eq!(
            translate_linear(&env, 0x4000_0000, pg, 0x1000, cr4::PAE, efer::LMA, [0; 4]),
            None
        );
        // PAE (legacy): PDPTE[0] → PD 0x3000 → PT 0x2000 (reuse).
        let mut env = Env::new();
        env.put_u64(0x3000, 0x2001);
        env.put_u64(0x2000 + 2 * 8, 0x1001);
        assert_eq!(
            translate_linear(&env, 0x2ABC, pg, 0, cr4::PAE, 0, [0x3001, 0, 0, 0]),
            Some(0x1ABC)
        );
    }

    #[test]
    fn insn_fetch_crosses_pages_and_stops_at_hole() {
        let mut env = Env::new();
        for i in 0..16 {
            env.mem[0x1FF8 + i] = i as u8;
        }
        let mut s = flat32();
        s.rip = 0x1FF8;
        let mut out = [0u8; 15];
        assert_eq!(fetch_insn(&env, &s, [0; 4], &mut out), 15);
        assert_eq!(out[9], 9);
        s.rip = 0x3FFA; // 6 bytes left in the fixture RAM
        assert_eq!(fetch_insn(&env, &s, [0; 4], &mut out), 6);
    }

    #[test]
    fn vmcall_and_denied_instructions() {
        let env = Env::new();
        let (mut v, mut vmcs) = loaded(&flat32());
        v.regs.rax = 9;
        v.regs.rbx = 1;
        exit(&mut vmcs, 18, 0, 3);
        assert_eq!(
            dispatch_exit(&mut v, &mut vmcs, &env),
            Dispatch::Exit(Exit::Hypercall {
                nr: 9,
                args: [1, 0, 0, 0],
                long_mode: false
            })
        );
        assert_eq!(vmcs.read(field::GUEST_RIP), 0x1003);
        exit(&mut vmcs, 27, 0, 4); // VMXON
        dispatch_exit(&mut v, &mut vmcs, &env);
        assert_eq!(
            v.pending_event(),
            Some(EventInjection::exception(vector::UD, None))
        );
        // Entry failure is terminal.
        let (mut v, mut vmcs) = loaded(&flat32());
        exit(&mut vmcs, (1 << 31) | 33, 0, 0);
        assert!(matches!(
            dispatch_exit(&mut v, &mut vmcs, &env),
            Dispatch::Exit(Exit::InvalidGuestState { basic: 33, .. })
        ));
        assert_eq!(v.state, VcpuState::Faulted);
    }
}
