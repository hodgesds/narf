// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for portions of this file:
// - arch/x86/include/asm/nospec-branch.h (GPL-2.0-only)
//   (__FILL_RETURN_BUFFER)
// - arch/x86/kvm/vmx/vmenter.S and arch/x86/kvm/svm/vmenter.S (GPL-2.0-only)
//   (the order of the steps around entry and exit)
// Related Linux source: arch/x86/kvm/vmx/vmx.c (vmx_vcpu_load_vmcs,
// vmx_l1d_flush, vmx_spec_ctrl_restore_host), arch/x86/kvm/svm/svm.c
// (svm_vcpu_load). Written for NARF, 2026-12-23.

//! Speculation barriers around guest entry and exit, shared by the SVM and
//! VMX run paths.
//!
//! | barrier | when | needed by |
//! |---|---|---|
//! | IBPB | before the first entry of a vCPU other than the one this CPU entered last | a CPU with the Spectre v2 flaw and IBPB |
//! | L1D flush | before every entry | an Intel CPU with neither `RDCL_NO` nor `SKIP_VMENTRY_L1DFLUSH` |
//! | `VERW` buffer clear | the last step before `VMLAUNCH`/`VMRESUME` | an Intel CPU with `MD_CLEAR` and without `MDS_NO`, or without `TAA_NO` and with RTM; or with `RFDS_CLEAR` and without `RFDS_NO` |
//! | return stack fill | after every exit, before the first `RET` | a CPU with the Spectre v2 flaw |
//! | `SPEC_CTRL` rewrite | after every exit | a CPU whose baseline is legacy IBRS, which protects the host only when written again after the exit |
//!
//! What a CPU needs is probed once per CPU ([`Barriers::needed`]); which of
//! it is used follows `mitigations=` ([`Barriers::selected`]).
//!
//! The guest runs with the host's `SPEC_CTRL`. A VMX guest has no
//! `SPEC_CTRL` of its own, and an SVM guest has one only where
//! `V_SPEC_CTRL` makes the CPU combine the two and restore the host's.

#![cfg(target_arch = "x86_64")]

use core::arch::asm;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_lib::percpu::MAX_CPUS;

use super::cpuid::cpuid;
use super::ident::Vendor;
use super::msr::{rdmsr, rdmsr_or_gp, wrmsr, wrmsr_or_gp};
use super::spec_ctrl::{
    self, should_mitigate_vuln, Bug, SpecCtrlFeatures, ARCH_CAP_IBRS_ALL, ARCH_CAP_MDS_NO,
    ARCH_CAP_RDCL_NO, ARCH_CAP_RFDS_CLEAR, ARCH_CAP_RFDS_NO, ARCH_CAP_SKIP_VMENTRY_L1DFLUSH,
    ARCH_CAP_TAA_NO, FLUSH_CMD_L1D, MSR_IA32_FLUSH_CMD, MSR_IA32_SPEC_CTRL, SPEC_CTRL_IBRS,
};
use crate::mitigations::Mitigations;

/// CPUID(7, 0).EBX: restricted transactional memory.
const LEAF7_EBX_RTM: u32 = 1 << 11;
/// CPUID(7, 0).EDX: `VERW` clears the CPU's internal buffers.
const LEAF7_EDX_MD_CLEAR: u32 = 1 << 10;

/// Entry flag: `VMLAUNCH` rather than `VMRESUME`.
pub(crate) const ENTER_LAUNCH: u64 = 1 << 0;
/// Entry flag, for VMX: clear the CPU's buffers as the last step before
/// entry.
pub(crate) const ENTER_CLEAR_BUFFERS: u64 = 1 << 1;
/// Entry flag: fill the return stack after the exit.
pub(crate) const ENTER_FILL_RSB: u64 = 1 << 2;

/// The operand of the buffer-clearing `VERW` (Linux `x86_verw_sel`). Only
/// the memory form clears; a writable data selector is its fast case.
pub(crate) static VERW_SELECTOR: u16 = super::segments::KERNEL_DS;

/// Linux `__FILL_RETURN_BUFFER` with `RSB_CLEAR_LOOPS`: 32 calls, each
/// leaving a return prediction that traps. Clobbers the counter register
/// and the flags. An `LFENCE` must follow it, on the path that skips it
/// too, before the first `RET`.
macro_rules! fill_return_stack {
    ($counter:literal) => {
        concat!(
            "mov ",
            $counter,
            ", 16\n",
            "7:\n",
            "call 8f\n",
            "int3\n",
            "8:\n",
            "call 9f\n",
            "int3\n",
            "9:\n",
            "add rsp, 16\n",
            "dec ",
            $counter,
            "\n",
            "jnz 7b",
        )
    };
}
pub(crate) use fill_return_stack;

/// Zero every general-purpose register but RAX and RSP once the guest's
/// values are stored, as Linux does, so that nothing after an exit computes
/// with them, not even speculatively. Clobbers the flags.
macro_rules! clear_guest_registers {
    () => {
        concat!(
            "xor ebx, ebx\n",
            "xor ecx, ecx\n",
            "xor edx, edx\n",
            "xor esi, esi\n",
            "xor edi, edi\n",
            "xor ebp, ebp\n",
            "xor r8d, r8d\n",
            "xor r9d, r9d\n",
            "xor r10d, r10d\n",
            "xor r11d, r11d\n",
            "xor r12d, r12d\n",
            "xor r13d, r13d\n",
            "xor r14d, r14d\n",
            "xor r15d, r15d",
        )
    };
}
pub(crate) use clear_guest_registers;

/// A set of the barriers in the module table.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Barriers(u8);

impl Barriers {
    pub(crate) const IBPB: u8 = 1 << 0;
    pub(crate) const FILL_RSB: u8 = 1 << 1;
    pub(crate) const REWRITE_IBRS: u8 = 1 << 2;
    pub(crate) const CLEAR_BUFFERS: u8 = 1 << 3;
    pub(crate) const FLUSH_L1D: u8 = 1 << 4;

    pub(crate) const fn bits(self) -> u8 {
        self.0
    }

    const fn has(self, barrier: u8) -> bool {
        self.0 & barrier != 0
    }

    /// What a CPU needs, from what it enumerates: Linux `cpu_set_bug_bits`
    /// for the flaws these barriers mitigate, without its model lists. Those only
    /// exempt CPUs that also lack the barrier or enumerate the immunity.
    pub(crate) fn needed(
        vendor: Vendor,
        spectre_v2: bool,
        features: SpecCtrlFeatures,
        leaf7_ebx: u32,
        leaf7_edx: u32,
        arch_caps: u64,
    ) -> Self {
        let has = |cap: u64| arch_caps & cap != 0;
        let intel = vendor == Vendor::Intel;
        let md_clear = leaf7_edx & LEAF7_EDX_MD_CLEAR != 0;
        let mds = md_clear && !has(ARCH_CAP_MDS_NO);
        let taa = md_clear && leaf7_ebx & LEAF7_EBX_RTM != 0 && !has(ARCH_CAP_TAA_NO);
        let rfds = has(ARCH_CAP_RFDS_CLEAR) && !has(ARCH_CAP_RFDS_NO);
        let l1tf = !has(ARCH_CAP_RDCL_NO) && !has(ARCH_CAP_SKIP_VMENTRY_L1DFLUSH);
        let mut bits = 0;
        for (needed, barrier) in [
            (spectre_v2 && features.ibpb, Self::IBPB),
            (spectre_v2, Self::FILL_RSB),
            (features.ibrs && !has(ARCH_CAP_IBRS_ALL), Self::REWRITE_IBRS),
            (intel && (mds || taa || rfds), Self::CLEAR_BUFFERS),
            (intel && features.l1d_flush && l1tf, Self::FLUSH_L1D),
        ] {
            if needed {
                bits |= barrier;
            }
        }
        Self(bits)
    }

    /// The part of `self` that `mitigations=` leaves on. The `SPEC_CTRL`
    /// rewrite is not a choice of its own: it follows the CPU's baseline.
    pub(crate) fn selected(self, mitigations: Mitigations) -> Self {
        let mut keep = Self::REWRITE_IBRS;
        for (bug, barrier) in [
            (Bug::SpectreV2User, Self::IBPB),
            (Bug::SpectreV2, Self::FILL_RSB),
            (Bug::Mds, Self::CLEAR_BUFFERS),
            (Bug::L1tf, Self::FLUSH_L1D),
        ] {
            if should_mitigate_vuln(bug, mitigations) {
                keep |= barrier;
            }
        }
        Self(self.0 & keep)
    }

    /// The `ENTER_*` flags of the barriers that are part of the entry and
    /// exit assembly.
    pub(crate) const fn asm_flags(self) -> u64 {
        let mut flags = 0;
        if self.has(Self::CLEAR_BUFFERS) {
            flags |= ENTER_CLEAR_BUFFERS;
        }
        if self.has(Self::FILL_RSB) {
            flags |= ENTER_FILL_RSB;
        }
        flags
    }

    /// [`Self::needed`] for the CPU executing this.
    fn probe() -> Self {
        // SAFETY: leaf 0 is always defined.
        let max_basic = unsafe { cpuid(0, 0).0 };
        let (leaf7_ebx, leaf7_edx) = if max_basic >= 7 {
            // SAFETY: leaf 7 is enumerated.
            let (_, ebx, _, edx) = unsafe { cpuid(7, 0) };
            (ebx, edx)
        } else {
            (0, 0)
        };
        let mut features = SpecCtrlFeatures::probe();
        // A hypervisor may enumerate IA32_FLUSH_CMD and refuse the write.
        // Find out here, where the fault is caught: `flush_l1d` runs with
        // the guest's TSC_AUX loaded and cannot catch one.
        features.l1d_flush =
            features.l1d_flush && wrmsr_or_gp(MSR_IA32_FLUSH_CMD, FLUSH_CMD_L1D).is_ok();
        Self::needed(
            super::ident::read().vendor,
            spec_ctrl::spectre_v2_bug_present(),
            features,
            leaf7_ebx,
            leaf7_edx,
            spec_ctrl::arch_capabilities(),
        )
    }

    /// [`Self::probe`], once per CPU. The caller runs on `cpu`.
    fn needed_here(cpu: usize) -> Self {
        let slot = NEEDED.get(cpu);
        let cached = slot.map_or(UNPROBED, |slot| slot.load(Ordering::Relaxed));
        if cached != UNPROBED {
            return Self(cached);
        }
        let needed = Self::probe();
        if let Some(slot) = slot {
            slot.store(needed.0, Ordering::Relaxed);
        }
        needed
    }
}

/// Not a [`Barriers`] value: it has bits no barrier uses.
const UNPROBED: u8 = 0xFF;

/// Each CPU's [`Barriers::needed`]. Only that CPU writes it.
static NEEDED: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(UNPROBED) }; MAX_CPUS];

/// Names one vCPU for as long as the system runs. A tag is never given out
/// twice, so a new vCPU is never taken for one that is gone.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct VcpuTag(u64);

impl VcpuTag {
    pub(crate) fn allocate() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// The vCPU a CPU entered last: Linux `svm_data.current_vmcb` and
/// `per_cpu(current_vmcs)`. Only the CPU itself uses its slot.
#[derive(Debug)]
pub(crate) struct LastVcpu(AtomicU64);

impl LastVcpu {
    /// No vCPU entered yet; no [`VcpuTag`] is 0.
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Record that `vcpu` is entered next, and say whether another one, or
    /// none, was entered before it.
    pub(crate) fn switch_to(&self, vcpu: VcpuTag) -> bool {
        if self.0.load(Ordering::Relaxed) == vcpu.0 {
            return false;
        }
        self.0.store(vcpu.0, Ordering::Relaxed);
        true
    }
}

static LAST_VCPU: [LastVcpu; MAX_CPUS] = [const { LastVcpu::new() }; MAX_CPUS];

/// The barriers of one guest entry and its exit.
#[derive(Debug)]
#[must_use = "the exit owes the CPU its barriers"]
pub(crate) struct GuestEntry {
    barriers: Barriers,
    /// The host runs with legacy IBRS, which the exit has to write again.
    rewrite_ibrs: bool,
}

impl GuestEntry {
    /// Start entering `vcpu`: choose the barriers, and issue the IBPB if
    /// this CPU ran another vCPU last.
    ///
    /// # Safety
    /// CPL 0, pinned to this CPU until [`Self::finish`], with the host's
    /// `TSC_AUX` loaded: the CPU number is read from it.
    pub(crate) unsafe fn begin(vcpu: VcpuTag) -> Self {
        let cpu = crate::narf_arch_cpu_id();
        let barriers = Barriers::needed_here(cpu).selected(crate::mitigations::selected());
        let switched = LAST_VCPU.get(cpu).is_none_or(|last| last.switch_to(vcpu));
        if switched && barriers.has(Barriers::IBPB) {
            // SAFETY: CPL 0.
            unsafe { spec_ctrl::ibpb() };
        }
        // Legacy IBRS is on where the CPU's verified baseline says so;
        // without a verified one, ask the register.
        let rewrite_ibrs = barriers.has(Barriers::REWRITE_IBRS)
            && crate::speculation::x86_controls(cpu).map_or_else(
                || rdmsr_or_gp(MSR_IA32_SPEC_CTRL).is_ok_and(|value| value & SPEC_CTRL_IBRS != 0),
                |controls| controls.ibrs,
            );
        Self {
            barriers,
            rewrite_ibrs,
        }
    }

    /// [`Barriers::asm_flags`] of this entry.
    pub(crate) const fn asm_flags(&self) -> u64 {
        self.barriers.asm_flags()
    }

    /// Flush the L1 data cache if this CPU needs it: Linux `vmx_l1d_flush`,
    /// as `kvm-intel.vmentry_l1d_flush=always`. Call it once the host has
    /// nothing left to do before the entry.
    ///
    /// # Safety
    /// CPL 0, on the CPU [`Self::begin`] ran on.
    pub(crate) unsafe fn flush_l1d(&self) {
        if self.barriers.has(Barriers::FLUSH_L1D) {
            // SAFETY: FLUSH_L1D is set only where this CPU took the same
            // write when it was probed.
            unsafe { wrmsr(MSR_IA32_FLUSH_CMD, FLUSH_CMD_L1D) };
        }
    }

    /// Finish the exit, right after the exit assembly returns: write legacy
    /// IBRS again, and let nothing after this run before it is known whether
    /// that was needed (Linux `vmx_spec_ctrl_restore_host`).
    ///
    /// The value written is the one the register holds now, not one kept
    /// from [`Self::begin`]: the SVM path takes interrupts until its `CLGI`,
    /// and one of them may be a policy transition. The register holds the
    /// host's value: every guest access to `SPEC_CTRL` is intercepted and
    /// reaches at most the VMCB field, which `V_SPEC_CTRL` keeps apart.
    ///
    /// # Safety
    /// CPL 0, on the CPU [`Self::begin`] ran on, with interrupts masked or
    /// GIF clear since the exit.
    pub(crate) unsafe fn finish(self) {
        if self.rewrite_ibrs {
            // SAFETY: `begin` found IBRS set in this CPU's SPEC_CTRL, so
            // the register exists. No interrupt is taken between the read
            // and the write, so the value written is the current one.
            unsafe { wrmsr(MSR_IA32_SPEC_CTRL, rdmsr(MSR_IA32_SPEC_CTRL)) };
        }
        // SAFETY: a fence; it touches no memory, register or flag.
        unsafe { asm!("lfence", options(nostack, preserves_flags)) };
    }
}
