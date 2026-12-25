// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux sources (v7.4-rc5):
// - arch/x86/include/asm/svm.h
//   https://github.com/torvalds/linux/blob/v7.4-rc5/arch/x86/include/asm/svm.h
// - arch/x86/include/uapi/asm/svm.h (SVM_EXIT_* exit codes)
// - arch/x86/include/asm/cpufeatures.h (CPUID 0x8000000A EDX word)
// - arch/x86/include/asm/msr-index.h (VM_CR / VM_HSAVE_PA / EFER.SVME)
// - arch/x86/include/asm/cpufeatures.h
//   https://github.com/torvalds/linux/blob/v7.4-rc5/arch/x86/include/asm/cpufeatures.h

//! AMD SVM foundation for KVM support.
//!
//! Spec: `arch/specification/virt-confidential.md` §2, extended by
//! the VM/KVM support programme (issue #3437).
//!
//! Hardware reference: AMD Architecture Programmer's Manual
//! (APM) Vol. 2, Chapter 15 (Secure Virtual Machine) — §15.4
//! enabling SVM, §15.5 the VMCB, Appendix B Table B-1 (VMCB
//! control area) and Table B-2 (VMCB state save area), and the
//! SVM intercept/exit-code tables. Constants below are taken
//! from those tables and cross-checked against the Linux
//! headers named above; nothing here is invented, and anything
//! not yet grounded is left out rather than guessed.
//!
//! Scope, honestly: feature detection, the VMCB layout with
//! compile-time offset fixtures, intercept bit definitions,
//! exit-code decode, ASID allocation, the per-CPU enable
//! plan, and (P1) single-vCPU execution — VMCB construction,
//! enable/disable execution, the VMRUN entry/exit loop, and
//! exit dispatch for HLT/IO/MMIO/CPUID/MSR/VMMCALL/shutdown/
//! interrupt-window. Execution is hardware-untested until
//! Daniel validates it on AMD silicon; the payload fixture
//! skips with a reason wherever SVM/NP is unavailable. NPT
//! table building and the KVM userspace ABI belong to
//! sibling lanes (#3438); this file consumes a built NPT
//! root through a minimal interface.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::{canonical_address, cpuid, is_canonical};
use crate::x86_64::guest_spec::{
    clear_guest_registers, fill_return_stack, GuestEntry, VcpuTag, ENTER_FILL_RSB,
};
use crate::x86_64::msr::{rdmsr, wrmsr, IA32_EFER};
use crate::x86_64::xsave::{self, xcr0_valid};

/// `MSR_VM_CR` — SVM control/lock MSR (APM Vol. 2 §15.4).
pub const MSR_VM_CR: u32 = 0xC001_0114;
/// `MSR_VM_HSAVE_PA` — physical address of the 4 KiB host
/// save area the CPU writes host state into on `#VMEXIT`
/// (APM Vol. 2 §15.4). Must be programmed before the first
/// VMRUN on each CPU.
pub const MSR_VM_HSAVE_PA: u32 = 0xC001_0117;

/// `VM_CR.SVM_LOCK` (bit 3): once set, `SVMDIS` can no longer
/// be changed until reset. Firmware sets this when it wants
/// SVM permanently off (or permanently available).
pub const VM_CR_SVM_LOCK: u64 = 1 << 3;
/// `VM_CR.SVMDIS` (bit 4): SVM disabled. `EFER.SVME` writes
/// are ignored / `#GP` while this is set.
pub const VM_CR_SVMDIS: u64 = 1 << 4;
/// Mask of architecturally defined `VM_CR` bits.
pub const VM_CR_VALID_MASK: u64 = 0x1F;

/// `EFER.SVME` (bit 12): enables SVM instructions on this CPU.
/// Setting it is the final step of the enable sequence and is
/// only legal when `VM_CR.SVMDIS` is clear.
pub const EFER_SVME: u64 = 1 << 12;

// ── Feature detection ──────────────────────────────────────────

/// Decoded SVM capability snapshot for one CPU.
///
/// Field names for the pre-existing subset are unchanged so
/// existing consumers (`arch/src/tests.rs` smoke) keep working.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SvmCaps {
    /// CPUID 0x80000001 ECX[2] — SVM present.
    pub supported: bool,
    /// `VM_CR.SVMDIS` — firmware disabled SVM.
    pub disabled: bool,
    /// `VM_CR.SVM_LOCK` — `SVMDIS` is locked until reset.
    pub locked: bool,
    /// `EFER.SVME` currently set on this CPU (someone already
    /// enabled SVM, e.g. firmware or an outer hypervisor).
    pub efer_svme: bool,
    /// CPUID 0x8000000A EAX[7:0] — SVM revision.
    pub revision: u8,
    /// CPUID 0x8000000A EBX — number of ASIDs (ASID 0 is the
    /// host's; guests use `1..n_asids`).
    pub n_asids: u32,
    /// Raw CPUID 0x8000000A EDX feature word, kept so future
    /// bits can be decoded without re-probing.
    pub features_edx: u32,
    /// EDX[0] NP — nested paging (NPT).
    pub np: bool,
    /// EDX[1] LbrVirt — LBR virtualization.
    pub lbr_virt: bool,
    /// EDX[2] SVML — SVM lock MSR present.
    pub svm_lock: bool,
    /// EDX[3] NRIPS — next-RIP save on `#VMEXIT`.
    pub nrip_save: bool,
    /// EDX[4] TscRateMsr — TSC scaling via MSR_TSC_RATIO.
    pub tsc_rate_msr: bool,
    /// EDX[5] VmcbClean — VMCB clean bits.
    pub vmcb_clean: bool,
    /// EDX[6] FlushByAsid — TLB flush by ASID.
    pub flush_by_asid: bool,
    /// EDX[7] DecodeAssists — instruction decode assists
    /// (VMCB insn_len/insn_bytes valid on intercept exits).
    pub decode_assists: bool,
    /// EDX[10] PauseFilter — filtered PAUSE intercept.
    pub pause_filter: bool,
    /// EDX[12] PauseFilterThreshold.
    pub pause_filter_threshold: bool,
    /// EDX[13] AVIC — advanced virtual interrupt controller.
    pub avic: bool,
    /// EDX[15] V_VMSAVE_VMLOAD — virtual VMSAVE/VMLOAD.
    pub v_vmsave_vmload: bool,
    /// EDX[16] VGIF — virtual GIF.
    pub vgif: bool,
    /// EDX[17] GMET — guest-mode execution trap.
    pub gmet: bool,
    /// EDX[18] x2AVIC — AVIC for x2APIC mode.
    pub x2avic: bool,
    /// EDX[20] V_SPEC_CTRL — virtual SPEC_CTRL MSR.
    pub v_spec_ctrl: bool,
    /// EDX[25] VNMI — virtual NMI.
    pub vnmi: bool,
    /// EDX[28] SVME address check.
    pub svme_addr_chk: bool,
    /// EDX[29] bus-lock threshold intercept.
    pub bus_lock_threshold: bool,
    /// EDX[30] idle-HLT intercept.
    pub idle_hlt: bool,
}

/// Pure decode of an SVM capability snapshot from raw register
/// values. Split out from [`caps`] so fixtures can pin the
/// decode without hardware.
///
/// `leaf_a` is `Some((eax, ebx, edx))` from CPUID 0x8000000A
/// when the maximum extended leaf reaches it, else `None`.
/// `vm_cr` / `efer` are the raw MSR values; they are only
/// consulted when SVM is supported (VM_CR does not exist on
/// parts without SVM, so callers must not read it there —
/// [`caps`] enforces that ordering).
pub fn decode_caps(
    ecx_8000_0001: u32,
    leaf_a: Option<(u32, u32, u32)>,
    vm_cr: u64,
    efer: u64,
) -> SvmCaps {
    let supported = ecx_8000_0001 & (1 << 2) != 0;
    if !supported {
        return SvmCaps::default();
    }
    let mut caps = SvmCaps {
        supported,
        disabled: vm_cr & VM_CR_SVMDIS != 0,
        locked: vm_cr & VM_CR_SVM_LOCK != 0,
        efer_svme: efer & EFER_SVME != 0,
        ..SvmCaps::default()
    };
    if let Some((eax, ebx, edx)) = leaf_a {
        caps.revision = (eax & 0xFF) as u8;
        caps.n_asids = ebx;
        caps.features_edx = edx;
        caps.np = edx & (1 << 0) != 0;
        caps.lbr_virt = edx & (1 << 1) != 0;
        caps.svm_lock = edx & (1 << 2) != 0;
        caps.nrip_save = edx & (1 << 3) != 0;
        caps.tsc_rate_msr = edx & (1 << 4) != 0;
        caps.vmcb_clean = edx & (1 << 5) != 0;
        caps.flush_by_asid = edx & (1 << 6) != 0;
        caps.decode_assists = edx & (1 << 7) != 0;
        caps.pause_filter = edx & (1 << 10) != 0;
        caps.pause_filter_threshold = edx & (1 << 12) != 0;
        caps.avic = edx & (1 << 13) != 0;
        caps.v_vmsave_vmload = edx & (1 << 15) != 0;
        caps.vgif = edx & (1 << 16) != 0;
        caps.gmet = edx & (1 << 17) != 0;
        caps.x2avic = edx & (1 << 18) != 0;
        caps.v_spec_ctrl = edx & (1 << 20) != 0;
        caps.vnmi = edx & (1 << 25) != 0;
        caps.svme_addr_chk = edx & (1 << 28) != 0;
        caps.bus_lock_threshold = edx & (1 << 29) != 0;
        caps.idle_hlt = edx & (1 << 30) != 0;
    }
    caps
}

/// Probe this CPU's SVM capabilities.
///
/// Ordering matters: `MSR_VM_CR` is only read after CPUID says
/// SVM exists (it `#GP`s on parts without SVM), matching the
/// APM §15.4 discovery sequence.
pub fn caps() -> SvmCaps {
    // SAFETY: leaf 0x80000000 always defined.
    let max_ext = unsafe { cpuid(0x8000_0000, 0).0 };
    if max_ext < 0x8000_0001 {
        return SvmCaps::default();
    }
    // SAFETY: extended leaf 1 valid.
    let (_, _, ecx, _) = unsafe { cpuid(0x8000_0001, 0) };
    if ecx & (1 << 2) == 0 {
        return SvmCaps::default();
    }
    // MSR_VM_CR is AMD-specific; CPL=0 + SVM-supported
    // guarantees it exists.
    // SAFETY: caller-asserted CPL=0, SVM present per CPUID.
    let vm_cr = unsafe { rdmsr(MSR_VM_CR) };
    // SAFETY: IA32_EFER exists on every long-mode x86_64 CPU.
    let efer = unsafe { rdmsr(IA32_EFER) };
    let leaf_a = if max_ext >= 0x8000_000A {
        // SAFETY: extended leaf A valid per max_ext.
        let (eax, ebx, _, edx) = unsafe { cpuid(0x8000_000A, 0) };
        Some((eax, ebx, edx))
    } else {
        None
    };
    decode_caps(ecx, leaf_a, vm_cr, efer)
}

// ── VMCB layout (APM Vol. 2 Appendix B, Tables B-1/B-2) ──────
//
// The VMCB is one 4 KiB page: a 1 KiB control area followed
// by the state save area. Field offsets below are pinned by
// compile-time asserts against the APM tables (cross-checked
// with Linux `struct vmcb_control_area` / `vmcb_save_area`,
// whose BUILD_BUG_ONs pin the same sizes: control 1024,
// save 744). `#[repr(C, packed)]` because several fields are
// not naturally aligned (e.g. `insn_len` at 0xD0 followed by
// the 15 decode-assist bytes); readers must copy fields out,
// never take references into the packed struct.

/// Segment register image in the state save area
/// (APM Table B-2): selector, attributes, limit, base.
#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
pub struct VmcbSeg {
    pub selector: u16,
    pub attrib: u16,
    pub limit: u32,
    pub base: u64,
}

/// VMCB control area, 0x000..0x400 (APM Table B-1).
#[derive(Copy, Clone, Debug)]
#[repr(C, packed)]
pub struct VmcbControl {
    /// 0x000: intercept words 0..6 (CR, DR, exceptions, and
    /// three miscellaneous words; see `intercept` module).
    pub intercepts: [u32; 6],
    /// 0x018: reserved (intercept words 6..15 in the APM
    /// table are reserved for future use).
    pub reserved_0x018: [u32; 9],
    /// 0x03C: PAUSE filter threshold (PauseFilterThreshold).
    pub pause_filter_thresh: u16,
    /// 0x03E: PAUSE filter count.
    pub pause_filter_count: u16,
    /// 0x040: physical address of the 12 KiB I/O permission
    /// bitmap. Must be 4 KiB aligned.
    pub iopm_base_pa: u64,
    /// 0x048: physical address of the 8 KiB MSR permission
    /// bitmap. Must be 4 KiB aligned.
    pub msrpm_base_pa: u64,
    /// 0x050: TSC offset added to guest RDTSC.
    pub tsc_offset: u64,
    /// 0x058: guest ASID. 0 is reserved for the host; a
    /// guest VMCB with ASID 0 is invalid.
    pub guest_asid: u32,
    /// 0x05C: TLB control (see `tlb_ctl` constants).
    pub tlb_ctl: u8,
    /// 0x05D: ERAP control (enhanced REP MOVSB/STOSB
    /// permission; only meaningful with the corresponding
    /// CPUID feature — left zero by this slice).
    pub erap_ctl: u8,
    pub reserved_0x05e: [u8; 2],
    /// 0x060: virtual interrupt control (V_TPR, V_IRQ, V_GIF,
    /// AVIC enable, …; APM Table B-1).
    pub int_ctl: u32,
    /// 0x064: virtual interrupt vector / priority fields.
    pub int_vector: u32,
    /// 0x068: interrupt state (shadow, guest GIF state).
    pub int_state: u32,
    pub reserved_0x06c: [u8; 4],
    /// 0x070: `#VMEXIT` exit code (see [`decode_exit`]).
    /// `u64::MAX` (-1) means invalid guest state.
    pub exit_code: u64,
    /// 0x078: exit info 1 (meaning is exit-specific).
    pub exit_info_1: u64,
    /// 0x080: exit info 2 (e.g. faulting GPA on NPF).
    pub exit_info_2: u64,
    /// 0x088: exit interrupt info (vector/type/valid).
    pub exit_int_info: u32,
    /// 0x08C: exit interrupt error code.
    pub exit_int_info_err: u32,
    /// 0x090: misc control — bit 0 enables nested paging,
    /// bit 1 SEV, bit 2 SEV-ES, bit 3 GMET, bit 11 PML.
    pub misc_ctl: u64,
    /// 0x098: AVIC virtual APIC BAR (guest physical).
    pub avic_vapic_bar: u64,
    /// 0x0A0: GHCB guest physical address (SEV-ES).
    pub ghcb_gpa: u64,
    /// 0x0A8: event injection (vector/type/valid/err-valid).
    pub event_inj: u32,
    /// 0x0AC: event injection error code.
    pub event_inj_err: u32,
    /// 0x0B0: nested page-table root (nCR3) when NP enabled.
    pub nested_cr3: u64,
    /// 0x0B8: misc control 2 — bit 0 virtual LBR, bit 1
    /// virtual VMSAVE/VMLOAD.
    pub misc_ctl2: u64,
    /// 0x0C0: VMCB clean bits (VmcbClean feature).
    pub clean: u32,
    pub reserved_0x0c4: u32,
    /// 0x0C8: next guest RIP (NRIPS feature).
    pub next_rip: u64,
    /// 0x0D0: intercepted instruction length
    /// (DecodeAssists feature).
    pub insn_len: u8,
    /// 0x0D1: intercepted instruction bytes (DecodeAssists).
    pub insn_bytes: [u8; 15],
    /// 0x0E0: AVIC backing page (host physical).
    pub avic_backing_page: u64,
    pub reserved_0x0e8: [u8; 8],
    /// 0x0F0: AVIC logical ID table pointer.
    pub avic_logical_id: u64,
    /// 0x0F8: AVIC physical ID table pointer.
    pub avic_physical_id: u64,
    pub reserved_0x100: [u8; 8],
    /// 0x108: VMSA physical address (SEV-ES guest).
    pub vmsa_pa: u64,
    pub reserved_0x110: [u8; 16],
    /// 0x120: bus-lock counter (bus-lock threshold feature).
    pub bus_lock_counter: u16,
    pub reserved_0x122: [u8; 22],
    /// 0x138: allowed SEV features.
    pub allowed_sev_features: u64,
    /// 0x140: guest SEV features.
    pub guest_sev_features: u64,
    pub reserved_0x148: [u8; 128],
    /// 0x1C8: PML address.
    pub pml_addr: u64,
    /// 0x1D0: PML index.
    pub pml_index: u16,
    pub reserved_0x1d2: [u8; 526],
    /// 0x3E0: 32 bytes reserved for hypervisor/software use.
    pub reserved_sw: [u8; 32],
}

/// VMCB state save area (APM Table B-2), at VMCB offset
/// 0x400. Defined fields end at 0x2E8 (744 bytes, matching
/// Linux `EXPECTED_VMCB_SAVE_AREA_SIZE`); the rest of the
/// page is reserved.
#[derive(Copy, Clone, Debug)]
#[repr(C, packed)]
pub struct VmcbSave {
    pub es: VmcbSeg,   // 0x000
    pub cs: VmcbSeg,   // 0x010
    pub ss: VmcbSeg,   // 0x020
    pub ds: VmcbSeg,   // 0x030
    pub fs: VmcbSeg,   // 0x040
    pub gs: VmcbSeg,   // 0x050
    pub gdtr: VmcbSeg, // 0x060
    pub ldtr: VmcbSeg, // 0x070
    pub idtr: VmcbSeg, // 0x080
    pub tr: VmcbSeg,   // 0x090
    pub reserved_0x0a0: [u8; 42],
    /// 0x0CA: VMPL (SEV-SNP); zero for legacy guests.
    pub vmpl: u8,
    /// 0x0CB: guest CPL.
    pub cpl: u8,
    pub reserved_0x0cc: [u8; 4],
    /// 0x0D0: guest EFER.
    pub efer: u64,
    pub reserved_0x0d8: [u8; 112],
    pub cr4: u64,    // 0x148
    pub cr3: u64,    // 0x150
    pub cr0: u64,    // 0x158
    pub dr7: u64,    // 0x160
    pub dr6: u64,    // 0x168
    pub rflags: u64, // 0x170
    pub rip: u64,    // 0x178
    pub reserved_0x180: [u8; 88],
    pub rsp: u64,            // 0x1D8
    pub s_cet: u64,          // 0x1E0
    pub ssp: u64,            // 0x1E8
    pub isst_addr: u64,      // 0x1F0
    pub rax: u64,            // 0x1F8
    pub star: u64,           // 0x200
    pub lstar: u64,          // 0x208
    pub cstar: u64,          // 0x210
    pub sfmask: u64,         // 0x218
    pub kernel_gs_base: u64, // 0x220
    pub sysenter_cs: u64,    // 0x228
    pub sysenter_esp: u64,   // 0x230
    pub sysenter_eip: u64,   // 0x238
    pub cr2: u64,            // 0x240
    pub reserved_0x248: [u8; 32],
    pub g_pat: u64,          // 0x268
    pub dbgctl: u64,         // 0x270
    pub br_from: u64,        // 0x278
    pub br_to: u64,          // 0x280
    pub last_excp_from: u64, // 0x288
    pub last_excp_to: u64,   // 0x290
    pub reserved_0x298: [u8; 72],
    /// 0x2E0: guest SPEC_CTRL (V_SPEC_CTRL feature).
    pub spec_ctrl: u64,
}

/// One VMCB page: control area + save area + reserved tail
/// to the 4 KiB page boundary the APM requires. The VMCB
/// physical address passed to VMRUN must be 4 KiB aligned.
#[derive(Copy, Clone, Debug)]
#[repr(C, packed)]
pub struct Vmcb {
    pub control: VmcbControl,
    pub save: VmcbSave,
    pub reserved_tail: [u8; 4096 - 1024 - 744],
}

impl Vmcb {
    /// All-zero VMCB. Note a zeroed VMCB is *not* a runnable
    /// guest (ASID 0, no intercepts, empty segments) — this
    /// is only a starting point for a builder in a later
    /// slice.
    pub const fn zeroed() -> Self {
        // SAFETY: Vmcb is plain old data (integers and byte
        // arrays only); all-zero is a valid bit pattern.
        unsafe { core::mem::zeroed() }
    }
}

// Offset fixtures: APM Table B-1 (control) and B-2 (save).
// These fail compilation, not just a test, if the layout
// drifts from the spec.
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<VmcbSeg>() == 16);
    assert!(size_of::<VmcbControl>() == 1024);
    assert!(size_of::<VmcbSave>() == 744);
    assert!(size_of::<Vmcb>() == 4096);
    assert!(offset_of!(Vmcb, save) == 0x400);

    assert!(offset_of!(VmcbControl, intercepts) == 0x000);
    assert!(offset_of!(VmcbControl, pause_filter_thresh) == 0x03C);
    assert!(offset_of!(VmcbControl, pause_filter_count) == 0x03E);
    assert!(offset_of!(VmcbControl, iopm_base_pa) == 0x040);
    assert!(offset_of!(VmcbControl, msrpm_base_pa) == 0x048);
    assert!(offset_of!(VmcbControl, tsc_offset) == 0x050);
    assert!(offset_of!(VmcbControl, guest_asid) == 0x058);
    assert!(offset_of!(VmcbControl, tlb_ctl) == 0x05C);
    assert!(offset_of!(VmcbControl, int_ctl) == 0x060);
    assert!(offset_of!(VmcbControl, int_vector) == 0x064);
    assert!(offset_of!(VmcbControl, int_state) == 0x068);
    assert!(offset_of!(VmcbControl, exit_code) == 0x070);
    assert!(offset_of!(VmcbControl, exit_info_1) == 0x078);
    assert!(offset_of!(VmcbControl, exit_info_2) == 0x080);
    assert!(offset_of!(VmcbControl, exit_int_info) == 0x088);
    assert!(offset_of!(VmcbControl, misc_ctl) == 0x090);
    assert!(offset_of!(VmcbControl, avic_vapic_bar) == 0x098);
    assert!(offset_of!(VmcbControl, ghcb_gpa) == 0x0A0);
    assert!(offset_of!(VmcbControl, event_inj) == 0x0A8);
    assert!(offset_of!(VmcbControl, nested_cr3) == 0x0B0);
    assert!(offset_of!(VmcbControl, misc_ctl2) == 0x0B8);
    assert!(offset_of!(VmcbControl, clean) == 0x0C0);
    assert!(offset_of!(VmcbControl, next_rip) == 0x0C8);
    assert!(offset_of!(VmcbControl, insn_len) == 0x0D0);
    assert!(offset_of!(VmcbControl, insn_bytes) == 0x0D1);
    assert!(offset_of!(VmcbControl, avic_backing_page) == 0x0E0);
    assert!(offset_of!(VmcbControl, avic_logical_id) == 0x0F0);
    assert!(offset_of!(VmcbControl, avic_physical_id) == 0x0F8);
    assert!(offset_of!(VmcbControl, vmsa_pa) == 0x108);
    assert!(offset_of!(VmcbControl, bus_lock_counter) == 0x120);
    assert!(offset_of!(VmcbControl, allowed_sev_features) == 0x138);
    assert!(offset_of!(VmcbControl, guest_sev_features) == 0x140);
    assert!(offset_of!(VmcbControl, pml_addr) == 0x1C8);
    assert!(offset_of!(VmcbControl, pml_index) == 0x1D0);
    assert!(offset_of!(VmcbControl, reserved_sw) == 0x3E0);

    assert!(offset_of!(VmcbSave, es) == 0x000);
    assert!(offset_of!(VmcbSave, cs) == 0x010);
    assert!(offset_of!(VmcbSave, tr) == 0x090);
    assert!(offset_of!(VmcbSave, vmpl) == 0x0CA);
    assert!(offset_of!(VmcbSave, cpl) == 0x0CB);
    assert!(offset_of!(VmcbSave, efer) == 0x0D0);
    assert!(offset_of!(VmcbSave, cr4) == 0x148);
    assert!(offset_of!(VmcbSave, cr3) == 0x150);
    assert!(offset_of!(VmcbSave, cr0) == 0x158);
    assert!(offset_of!(VmcbSave, dr7) == 0x160);
    assert!(offset_of!(VmcbSave, dr6) == 0x168);
    assert!(offset_of!(VmcbSave, rflags) == 0x170);
    assert!(offset_of!(VmcbSave, rip) == 0x178);
    assert!(offset_of!(VmcbSave, rsp) == 0x1D8);
    assert!(offset_of!(VmcbSave, rax) == 0x1F8);
    assert!(offset_of!(VmcbSave, star) == 0x200);
    assert!(offset_of!(VmcbSave, kernel_gs_base) == 0x220);
    assert!(offset_of!(VmcbSave, cr2) == 0x240);
    assert!(offset_of!(VmcbSave, g_pat) == 0x268);
    assert!(offset_of!(VmcbSave, dbgctl) == 0x270);
    assert!(offset_of!(VmcbSave, spec_ctrl) == 0x2E0);
};

/// `misc_ctl` (nested control) bits, APM Table B-1.
pub mod misc_ctl {
    /// Bit 0: nested paging enable (requires NP feature).
    pub const NP_ENABLE: u64 = 1 << 0;
    /// Bit 1: SEV enable.
    pub const SEV_ENABLE: u64 = 1 << 1;
    /// Bit 2: SEV-ES enable.
    pub const SEV_ES_ENABLE: u64 = 1 << 2;
    /// Bit 3: GMET enable (requires GMET feature).
    pub const GMET_ENABLE: u64 = 1 << 3;
    /// Bit 11: PML enable.
    pub const PML_ENABLE: u64 = 1 << 11;
}

/// `tlb_ctl` values, APM Table B-1. The field is consumed
/// (reset to `DO_NOTHING`) by VMRUN.
pub mod tlb_ctl {
    pub const DO_NOTHING: u8 = 0;
    /// Flush all TLB entries for all ASIDs.
    pub const FLUSH_ALL_ASID: u8 = 1;
    /// Flush this guest's ASID (requires FlushByAsid).
    pub const FLUSH_ASID: u8 = 3;
    /// Flush this guest's ASID, local CPU only.
    pub const FLUSH_ASID_LOCAL: u8 = 7;
}

// ── Intercepts (APM Table B-1, control area 0x000..0x018) ────
//
// Intercept bits are numbered globally across the six
// 32-bit words exactly as in Linux `enum` in asm/svm.h:
// word 0 = CR read/write, word 1 = DR read/write, word 2 =
// exceptions, words 3..6 = miscellaneous events. The exit
// code reported for an intercepted event equals the bit
// number for words 0..5 events (exceptions report
// 0x40 + vector), which is what makes [`decode_exit`] a
// mostly-identity table.

pub mod intercept {
    // Word 0 (0x000): CR accesses. Read bits 0..15, write
    // bits 16..31; only CR0/3/4/8 are architecturally
    // interceptable reads/writes in practice.
    pub const CR0_READ: u32 = 0;
    pub const CR3_READ: u32 = 3;
    pub const CR4_READ: u32 = 4;
    pub const CR8_READ: u32 = 8;
    pub const CR0_WRITE: u32 = 16;
    pub const CR3_WRITE: u32 = 16 + 3;
    pub const CR4_WRITE: u32 = 16 + 4;
    pub const CR8_WRITE: u32 = 16 + 8;

    // Word 1 (0x004): DR accesses, reads 32..39, writes
    // 48..55.
    pub const DR0_READ: u32 = 32;
    pub const DR7_READ: u32 = 39;
    pub const DR0_WRITE: u32 = 48;
    pub const DR7_WRITE: u32 = 55;

    /// Word 2 (0x008): exception intercepts, bit
    /// `EXCEPTION_BASE + vector` for vectors 0..31.
    pub const EXCEPTION_BASE: u32 = 64;

    // Word 3 (0x00C): miscellaneous, bits 96..127.
    pub const INTR: u32 = 96;
    pub const NMI: u32 = 97;
    pub const SMI: u32 = 98;
    pub const INIT: u32 = 99;
    pub const VINTR: u32 = 100;
    pub const SELECTIVE_CR0: u32 = 101;
    pub const STORE_IDTR: u32 = 102;
    pub const STORE_GDTR: u32 = 103;
    pub const STORE_LDTR: u32 = 104;
    pub const STORE_TR: u32 = 105;
    pub const LOAD_IDTR: u32 = 106;
    pub const LOAD_GDTR: u32 = 107;
    pub const LOAD_LDTR: u32 = 108;
    pub const LOAD_TR: u32 = 109;
    pub const RDTSC: u32 = 110;
    pub const RDPMC: u32 = 111;
    pub const PUSHF: u32 = 112;
    pub const POPF: u32 = 113;
    pub const CPUID: u32 = 114;
    pub const RSM: u32 = 115;
    pub const IRET: u32 = 116;
    pub const INTN: u32 = 117;
    pub const INVD: u32 = 118;
    pub const PAUSE: u32 = 119;
    pub const HLT: u32 = 120;
    pub const INVLPG: u32 = 121;
    pub const INVLPGA: u32 = 122;
    pub const IOIO_PROT: u32 = 123;
    pub const MSR_PROT: u32 = 124;
    pub const TASK_SWITCH: u32 = 125;
    pub const FERR_FREEZE: u32 = 126;
    pub const SHUTDOWN: u32 = 127;

    // Word 4 (0x010): SVM instructions and write traps,
    // bits 128..159. A guest executing VMRUN/VMMCALL/etc.
    // with these set exits to the host; VMMCALL is the
    // hypercall instruction.
    pub const VMRUN: u32 = 128;
    pub const VMMCALL: u32 = 129;
    pub const VMLOAD: u32 = 130;
    pub const VMSAVE: u32 = 131;
    pub const STGI: u32 = 132;
    pub const CLGI: u32 = 133;
    pub const SKINIT: u32 = 134;
    pub const RDTSCP: u32 = 135;
    pub const ICEBP: u32 = 136;
    pub const WBINVD: u32 = 137;
    pub const MONITOR: u32 = 138;
    pub const MWAIT: u32 = 139;
    pub const MWAIT_COND: u32 = 140;
    pub const XSETBV: u32 = 141;
    pub const RDPRU: u32 = 142;
    pub const TRAP_EFER_WRITE: u32 = 143;
    /// CR write traps: `TRAP_CR_WRITE_BASE + cr` for
    /// CR0..CR15 (bits 144..159). Unlike the word-0 write
    /// intercepts these fire after the write is checked
    /// against the selective mask semantics of APM §15.
    pub const TRAP_CR_WRITE_BASE: u32 = 144;

    // Word 5 (0x014): bits 160..166 defined so far.
    pub const INVLPGB: u32 = 160;
    pub const INVLPGB_ILLEGAL: u32 = 161;
    pub const INVPCID: u32 = 162;
    pub const MCOMMIT: u32 = 163;
    pub const TLBSYNC: u32 = 164;
    pub const BUSLOCK: u32 = 165;
    pub const IDLE_HLT: u32 = 166;

    /// Highest defined intercept bit (inclusive).
    pub const MAX_DEFINED: u32 = IDLE_HLT;

    /// Set intercept `bit` in a VMCB intercept array.
    /// Returns `false` (and changes nothing) for bits
    /// outside the six words.
    pub fn set(intercepts: &mut [u32; 6], bit: u32) -> bool {
        match intercepts.get_mut((bit / 32) as usize) {
            Some(word) => {
                *word |= 1 << (bit % 32);
                true
            }
            None => false,
        }
    }

    /// Clear intercept `bit`. Same bounds contract as
    /// [`set`].
    pub fn clear(intercepts: &mut [u32; 6], bit: u32) -> bool {
        match intercepts.get_mut((bit / 32) as usize) {
            Some(word) => {
                *word &= !(1 << (bit % 32));
                true
            }
            None => false,
        }
    }

    /// Whether intercept `bit` is set. Out-of-range bits
    /// read as clear.
    pub fn is_set(intercepts: &[u32; 6], bit: u32) -> bool {
        intercepts
            .get((bit / 32) as usize)
            .is_some_and(|word| word & (1 << (bit % 32)) != 0)
    }
}

// ── Exit-code decode ───────────────────────────────────────────
//
// Values from the APM SVM exit-code table, cross-checked
// against Linux uapi SVM_EXIT_*. Only the common exits get
// named variants; CR/DR/exception ranges decode
// parametrically and everything else is preserved verbatim
// as `Unknown` so a future exit code is never silently
// misclassified.

/// Decoded `#VMEXIT` reason from `VmcbControl::exit_code`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExitReason {
    /// 0x000..0x00F: read of CRn (n = code).
    ReadCr(u8),
    /// 0x010..0x01F: write of CRn (n = code - 0x10).
    WriteCr(u8),
    /// 0x020..0x027: read of DRn.
    ReadDr(u8),
    /// 0x030..0x037: write of DRn.
    WriteDr(u8),
    /// 0x040..0x05F: intercepted exception, vector =
    /// code - 0x40.
    Exception(u8),
    Intr,          // 0x060
    Nmi,           // 0x061
    Smi,           // 0x062
    Init,          // 0x063
    Vintr,         // 0x064
    Cr0SelWrite,   // 0x065
    Rdtsc,         // 0x06E
    Rdpmc,         // 0x06F (Linux SVM_EXIT_RDPMC)
    Cpuid,         // 0x072
    Iret,          // 0x074
    Swint,         // 0x075 (INTn)
    Invd,          // 0x076 (Linux SVM_EXIT_INVD)
    Pause,         // 0x077
    Hlt,           // 0x078
    Invlpg,        // 0x079
    InvLpga,       // 0x07A (Linux SVM_EXIT_INVLPGA)
    Ioio,          // 0x07B
    Msr,           // 0x07C
    TaskSwitch,    // 0x07D
    FerrFreeze,    // 0x07E (Linux SVM_EXIT_FERR_FREEZE)
    Shutdown,      // 0x07F (triple fault)
    Vmrun,         // 0x080
    Vmmcall,       // 0x081 (hypercall)
    Vmload,        // 0x082
    Vmsave,        // 0x083
    Stgi,          // 0x084
    Clgi,          // 0x085
    Skinit,        // 0x086
    Rdtscp,        // 0x087
    Icebp,         // 0x088 (INT1; Linux SVM_EXIT_ICEBP)
    Wbinvd,        // 0x089
    Monitor,       // 0x08A
    Mwait,         // 0x08B
    MwaitCond,     // 0x08C (intercept bit 140, word 4)
    Xsetbv,        // 0x08D
    Rdpru,         // 0x08E (intercept bit 142, word 4)
    EferWriteTrap, // 0x08F
    /// 0x090..0x09F: CRn write trap (n = code - 0x90).
    CrWriteTrap(u8),
    Invpcid, // 0x0A2
    BusLock, // 0x0A5
    IdleHlt, // 0x0A6
    /// 0x400: nested page fault. `exit_info_2` is the
    /// faulting guest physical address; `exit_info_1`
    /// carries the NPF error code.
    Npf,
    AvicIncompleteIpi,       // 0x401
    AvicUnacceleratedAccess, // 0x402
    Vmgexit,                 // 0x403 (SEV-ES guest request)
    PmlFull,                 // 0x407
    /// -1: invalid guest state — VMRUN refused the VMCB.
    /// This is a host bug or a corrupted VMCB, never a
    /// guest event to emulate.
    InvalidGuestState,
    /// Anything else, preserved verbatim.
    Unknown(u64),
}

/// Decode a raw VMCB `exit_code`.
pub fn decode_exit(code: u64) -> ExitReason {
    match code {
        0x000..=0x00F => ExitReason::ReadCr(code as u8),
        0x010..=0x01F => ExitReason::WriteCr((code - 0x010) as u8),
        0x020..=0x027 => ExitReason::ReadDr((code - 0x020) as u8),
        0x030..=0x037 => ExitReason::WriteDr((code - 0x030) as u8),
        0x040..=0x05F => ExitReason::Exception((code - 0x040) as u8),
        0x060 => ExitReason::Intr,
        0x061 => ExitReason::Nmi,
        0x062 => ExitReason::Smi,
        0x063 => ExitReason::Init,
        0x064 => ExitReason::Vintr,
        0x065 => ExitReason::Cr0SelWrite,
        0x06E => ExitReason::Rdtsc,
        0x06F => ExitReason::Rdpmc,
        0x072 => ExitReason::Cpuid,
        0x074 => ExitReason::Iret,
        0x075 => ExitReason::Swint,
        0x076 => ExitReason::Invd,
        0x077 => ExitReason::Pause,
        0x078 => ExitReason::Hlt,
        0x079 => ExitReason::Invlpg,
        0x07A => ExitReason::InvLpga,
        0x07B => ExitReason::Ioio,
        0x07C => ExitReason::Msr,
        0x07D => ExitReason::TaskSwitch,
        0x07E => ExitReason::FerrFreeze,
        0x07F => ExitReason::Shutdown,
        0x080 => ExitReason::Vmrun,
        0x081 => ExitReason::Vmmcall,
        0x082 => ExitReason::Vmload,
        0x083 => ExitReason::Vmsave,
        0x084 => ExitReason::Stgi,
        0x085 => ExitReason::Clgi,
        0x086 => ExitReason::Skinit,
        0x087 => ExitReason::Rdtscp,
        0x088 => ExitReason::Icebp,
        0x089 => ExitReason::Wbinvd,
        0x08A => ExitReason::Monitor,
        0x08B => ExitReason::Mwait,
        0x08C => ExitReason::MwaitCond,
        0x08D => ExitReason::Xsetbv,
        0x08E => ExitReason::Rdpru,
        0x08F => ExitReason::EferWriteTrap,
        0x090..=0x09F => ExitReason::CrWriteTrap((code - 0x090) as u8),
        0x0A2 => ExitReason::Invpcid,
        0x0A5 => ExitReason::BusLock,
        0x0A6 => ExitReason::IdleHlt,
        0x400 => ExitReason::Npf,
        0x401 => ExitReason::AvicIncompleteIpi,
        0x402 => ExitReason::AvicUnacceleratedAccess,
        0x403 => ExitReason::Vmgexit,
        0x407 => ExitReason::PmlFull,
        u64::MAX => ExitReason::InvalidGuestState,
        other => ExitReason::Unknown(other),
    }
}

impl ExitReason {
    /// Short stable name for tracing/logging, following the
    /// Linux `SVM_EXIT_REASONS` spellings where one exists.
    pub fn name(&self) -> &'static str {
        match self {
            ExitReason::ReadCr(_) => "read_cr",
            ExitReason::WriteCr(_) => "write_cr",
            ExitReason::ReadDr(_) => "read_dr",
            ExitReason::WriteDr(_) => "write_dr",
            ExitReason::Exception(_) => "exception",
            ExitReason::Intr => "interrupt",
            ExitReason::Nmi => "nmi",
            ExitReason::Smi => "smi",
            ExitReason::Init => "init",
            ExitReason::Vintr => "vintr",
            ExitReason::Cr0SelWrite => "cr0_sel_write",
            ExitReason::Rdtsc => "rdtsc",
            ExitReason::Rdpmc => "rdpmc",
            ExitReason::Cpuid => "cpuid",
            ExitReason::Iret => "iret",
            ExitReason::Swint => "swint",
            ExitReason::Invd => "invd",
            ExitReason::Pause => "pause",
            ExitReason::Hlt => "hlt",
            ExitReason::Invlpg => "invlpg",
            ExitReason::InvLpga => "invlpga",
            ExitReason::Ioio => "io",
            ExitReason::Msr => "msr",
            ExitReason::TaskSwitch => "task_switch",
            ExitReason::FerrFreeze => "ferr_freeze",
            ExitReason::Shutdown => "shutdown",
            ExitReason::Vmrun => "vmrun",
            ExitReason::Vmmcall => "hypercall",
            ExitReason::Vmload => "vmload",
            ExitReason::Vmsave => "vmsave",
            ExitReason::Stgi => "stgi",
            ExitReason::Clgi => "clgi",
            ExitReason::Skinit => "skinit",
            ExitReason::Rdtscp => "rdtscp",
            ExitReason::Icebp => "icebp",
            ExitReason::Wbinvd => "wbinvd",
            ExitReason::Monitor => "monitor",
            ExitReason::Mwait => "mwait",
            ExitReason::MwaitCond => "mwait_cond",
            ExitReason::Xsetbv => "xsetbv",
            ExitReason::Rdpru => "rdpru",
            ExitReason::EferWriteTrap => "write_efer_trap",
            ExitReason::CrWriteTrap(_) => "write_cr_trap",
            ExitReason::Invpcid => "invpcid",
            ExitReason::BusLock => "buslock",
            ExitReason::IdleHlt => "idle-halt",
            ExitReason::Npf => "npf",
            ExitReason::AvicIncompleteIpi => "avic_incomplete_ipi",
            ExitReason::AvicUnacceleratedAccess => "avic_unaccelerated_access",
            ExitReason::Vmgexit => "vmgexit",
            ExitReason::PmlFull => "pml_full",
            ExitReason::InvalidGuestState => "invalid_guest_state",
            ExitReason::Unknown(_) => "unknown",
        }
    }
}

// ── ASID allocation ────────────────────────────────────────────
//
// ASIDs tag guest TLB entries so switching guests does not
// require a full TLB flush (with FlushByAsid, a flush can be
// scoped to one ASID). ASID 0 is reserved for the host; the
// usable guest range is `1..n_asids` from CPUID 0x8000000A
// EBX. Typical parts report a few hundred to a few thousand
// ASIDs, so a fixed bitmap sized by the caller is enough and
// keeps this allocator allocation-free in the kernel.
//
// A recycled ASID may still tag stale TLB entries from its
// previous guest, so allocation reports recycling explicitly
// ([`AsidGrant`]) and [`AsidGrant::tlb_ctl`] names the flush
// the first VMRUN under the grant must carry. Per-ASID
// generation counters (Linux `svm` ASID generation) remain
// deferred: flush-on-recycle is the conservative policy and
// needs no counter to be correct.

/// Bitmap ASID allocator over `WORDS * 64` ASID slots,
/// capped at the hardware `n_asids` it was built with.
#[derive(Copy, Clone, Debug)]
pub struct AsidAllocator<const WORDS: usize> {
    bits: [u64; WORDS],
    /// ASIDs handed out at least once since construction.
    /// A grant from this set is recycled: stale TLB entries
    /// from the previous owner may survive under it.
    used_once: [u64; WORDS],
    n_asids: u32,
}

/// One ASID allocation plus whether it is recycled.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AsidGrant {
    pub asid: u32,
    /// True when this ASID belonged to a previous guest
    /// since the allocator was built. The first VMRUN under
    /// a recycled grant must flush (see [`Self::tlb_ctl`]);
    /// a fresh ASID has never tagged a TLB entry.
    pub recycled: bool,
}

impl AsidGrant {
    /// `tlb_ctl` for the first VMRUN under this grant:
    /// nothing for a fresh ASID, flush-by-ASID for a
    /// recycled one when the CPU supports FlushByAsid, and
    /// flush-all otherwise (APM Table B-1 values).
    pub fn tlb_ctl(&self, flush_by_asid: bool) -> u8 {
        if !self.recycled {
            tlb_ctl::DO_NOTHING
        } else if flush_by_asid {
            tlb_ctl::FLUSH_ASID
        } else {
            tlb_ctl::FLUSH_ALL_ASID
        }
    }
}

impl<const WORDS: usize> AsidAllocator<WORDS> {
    /// New allocator for a CPU reporting `n_asids` ASIDs.
    /// ASID 0 (host) starts allocated; ASIDs at or above
    /// `n_asids` (and beyond the bitmap) are never handed
    /// out. `n_asids <= 1` yields an allocator that can
    /// allocate nothing.
    pub fn new(n_asids: u32) -> Self {
        let mut alloc = Self {
            bits: [0; WORDS],
            used_once: [0; WORDS],
            n_asids,
        };
        if WORDS > 0 {
            alloc.bits[0] = 1; // ASID 0: host, never a guest.
        }
        alloc
    }

    /// Number of guest ASIDs this allocator can hand out:
    /// `min(n_asids, WORDS * 64) - 1` (excluding host 0),
    /// saturating at zero.
    pub fn capacity(&self) -> u32 {
        let cap = (WORDS as u32).saturating_mul(64).min(self.n_asids);
        cap.saturating_sub(1)
    }

    /// Allocate the lowest free guest ASID, or `None` when
    /// the space is exhausted. Prefer [`Self::alloc_grant`]
    /// at VMRUN sites: it reports recycling, which decides
    /// the TLB flush the entry must carry.
    pub fn alloc(&mut self) -> Option<u32> {
        self.alloc_grant().map(|grant| grant.asid)
    }

    /// Allocate the lowest free guest ASID as a grant,
    /// reporting whether the ASID is recycled.
    pub fn alloc_grant(&mut self) -> Option<AsidGrant> {
        let limit = (WORDS as u32).saturating_mul(64).min(self.n_asids);
        for (i, word) in self.bits.iter_mut().enumerate() {
            // Mask off bits at/above the hardware limit in
            // the final partial word so they never allocate.
            let base = (i as u32) * 64;
            if base >= limit {
                break;
            }
            let valid = if limit - base >= 64 {
                u64::MAX
            } else {
                (1u64 << (limit - base)) - 1
            };
            let free = !*word & valid;
            if free != 0 {
                let bit = free.trailing_zeros();
                *word |= 1u64 << bit;
                let recycled = self.used_once[i] & (1u64 << bit) != 0;
                self.used_once[i] |= 1u64 << bit;
                return Some(AsidGrant {
                    asid: base + bit,
                    recycled,
                });
            }
        }
        None
    }

    /// Release a guest ASID. Returns `false` for ASID 0
    /// (host, not releasable), out-of-range ASIDs, and
    /// double-frees — callers should treat `false` as a bug,
    /// because freeing an ASID whose TLB entries may still
    /// be live requires a flush before reuse.
    pub fn free(&mut self, asid: u32) -> bool {
        if asid == 0 || asid >= self.n_asids {
            return false;
        }
        match self.bits.get_mut((asid / 64) as usize) {
            Some(word) => {
                let mask = 1u64 << (asid % 64);
                if *word & mask == 0 {
                    return false;
                }
                *word &= !mask;
                true
            }
            None => false,
        }
    }

    /// Whether `asid` is currently allocated (ASID 0 always
    /// reads allocated when the bitmap is non-empty).
    pub fn is_allocated(&self, asid: u32) -> bool {
        self.bits
            .get((asid / 64) as usize)
            .is_some_and(|word| word & (1u64 << (asid % 64)) != 0)
    }

    /// Guest ASIDs currently allocated (excludes host 0).
    pub fn allocated_count(&self) -> u32 {
        let total: u32 = self.bits.iter().map(|w| w.count_ones()).sum();
        total.saturating_sub(1)
    }
}

// ── Enablement plan (pure; execution is a later slice) ────────
//
// APM Vol. 2 §15.4 enable sequence per CPU:
//   1. Confirm SVM via CPUID and that VM_CR.SVMDIS is clear
//      (if set and SVM_LOCK is clear it may be cleared; if
//      locked, SVM is unavailable until reset).
//   2. Allocate a 4 KiB host save area and program its
//      physical address into MSR_VM_HSAVE_PA.
//   3. Set EFER.SVME.
// Only then are VMRUN/VMLOAD/VMSAVE/CLGI/STGI legal.
//
// This slice computes and validates that plan but does not
// execute it: writing SVME/HSAVE_PA on real silicon is
// Daniel-validated work, and a half-enabled CPU (SVME set
// with no valid HSAVE area) faults on the first #VMEXIT.

/// Why SVM cannot be enabled on a CPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnableError {
    /// CPUID does not advertise SVM.
    NotSupported,
    /// `VM_CR.SVMDIS` set and `SVM_LOCK` set: firmware has
    /// permanently (until reset) disabled SVM.
    DisabledAndLocked,
    /// No host save area supplied.
    HsaveMissing,
    /// Host save area physical address is not 4 KiB aligned
    /// (or is zero, which is never a valid allocation).
    HsaveMisaligned(u64),
    /// `EFER.SVME` was already set: firmware or an outer
    /// hypervisor owns SVM on this CPU.
    AlreadyEnabled,
    /// SVME did not stick after being written; enable was
    /// rolled back.
    SvmeNotSet,
}

/// Validated per-CPU enable steps, in execution order. A
/// later slice executes these verbatim; keeping the decision
/// pure makes every firmware-state combination fixture-
/// testable without hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EnablePlan {
    /// Step 1: clear `VM_CR.SVMDIS` first (it was set but
    /// unlocked). False when SVMDIS was already clear.
    pub clear_svmdis: bool,
    /// Step 2: write this physical address to
    /// `MSR_VM_HSAVE_PA`.
    pub hsave_pa: u64,
    /// Step 3: set `EFER.SVME`. False when it was already
    /// set (plan is then a re-validation, and the executor
    /// must not assume it owns the HSAVE area).
    pub set_efer_svme: bool,
}

/// Build the enable plan for a CPU with capabilities `caps`
/// and a candidate 4 KiB host save area at physical address
/// `hsave_pa` (`None` if not yet allocated).
pub fn plan_enable(caps: &SvmCaps, hsave_pa: Option<u64>) -> Result<EnablePlan, EnableError> {
    if !caps.supported {
        return Err(EnableError::NotSupported);
    }
    if caps.disabled && caps.locked {
        return Err(EnableError::DisabledAndLocked);
    }
    let hsave_pa = hsave_pa.ok_or(EnableError::HsaveMissing)?;
    if hsave_pa == 0 || hsave_pa & 0xFFF != 0 {
        return Err(EnableError::HsaveMisaligned(hsave_pa));
    }
    Ok(EnablePlan {
        clear_svmdis: caps.disabled,
        hsave_pa,
        set_efer_svme: !caps.efer_svme,
    })
}

// ── P1 single-vCPU execution ───────────────────────────────────
//
// This section executes the foundation above: per-CPU enable,
// VMCB construction for a long-mode guest, the VMRUN entry/exit
// loop, and exit dispatch. Scope, honestly:
//
// - One vCPU, nested virtualization OFF (all SVM instructions
//   intercept; VMMCALL is the hypercall, the rest inject #UD),
//   no AVIC/APICv, no in-kernel irqchip, no migration state.
// - The caller owns every physical page (VMCB, host VMCB, HSAVE,
//   IOPM, MSRPM, NPT tables, guest RAM) and allocates them
//   lazily on first use; nothing here allocates, and nothing
//   runs at boot. That keeps the all-modules/lazy-use rule:
//   enabling SVM is the first moment any of this state exists.
// - NPT tables themselves belong to the EPT/NPT lane (#3438);
//   here a built root is consumed through the minimal
//   [`NptRoot`]/[`Memslot`] interface so the two slices meet
//   without duplicating a page-table builder.
// - A host interrupt ends the guest's turn whatever the guest
//   does with its own interrupt flag: V_INTR_MASKING keeps the
//   guest's RFLAGS.IF to virtual interrupts and leaves physical
//   ones to the host's, which `run_once` sets across VMRUN, and
//   the INTR intercept makes one an exit.
// - Guest SPEC_CTRL is virtualized through the VMCB save-area
//   field when V_SPEC_CTRL is present (hardware swaps it around
//   VMRUN); without the feature guest access #GPs. Guest
//   PRED_CMD (IBPB) / FLUSH_CMD (L1D_FLUSH) writes issue the
//   host barrier when the host feature exists; guest CPUID
//   advertises the AMD speculation bits (Fn8000_0008 EBX
//   IBPB/IBRS/STIBP/SSBD, host-masked) in `filter_cpuid`.
// - Hardware-untested until Daniel runs the payload fixture on
//   AMD silicon (or nested SVM); the fixture skips with a
//   reason wherever SVM/NP is unavailable, never fake-passes.

/// `int_ctl` bits (APM Table B-1; Linux `asm/svm.h` V_* masks).
pub mod int_ctl {
    /// Bits 0..3: virtual TPR.
    pub const V_TPR_MASK: u32 = 0xF;
    /// Bit 8: virtual interrupt pending.
    pub const V_IRQ: u32 = 1 << 8;
    /// Bit 9: guest GIF state (1 = guest interrupts unblocked
    /// by GIF).
    pub const V_GIF: u32 = 1 << 9;
    /// Bit 11: virtual NMI pending.
    pub const V_NMI_PENDING: u32 = 1 << 11;
    /// Bit 12: virtual NMI blocking.
    pub const V_NMI_BLOCKING: u32 = 1 << 12;
    /// Bits 16..19: virtual interrupt priority.
    pub const V_INTR_PRIO_SHIFT: u32 = 16;
    pub const V_INTR_PRIO_MASK: u32 = 0xF << V_INTR_PRIO_SHIFT;
    /// Bit 20: ignore V_TPR when delivering V_IRQ.
    pub const V_IGN_TPR: u32 = 1 << 20;
    /// Bit 24: virtual interrupt masking. The guest's
    /// RFLAGS.IF and CR8 govern virtual interrupts alone, and
    /// physical ones follow the host's RFLAGS.IF as VMRUN
    /// found it (APM "Virtualizing RFLAGS.IF"). Clear, a
    /// guest with IF=0 would hold off host interrupts.
    pub const V_INTR_MASKING: u32 = 1 << 24;
    /// Bit 25: virtual GIF enable (VGIF feature).
    pub const V_GIF_ENABLE: u32 = 1 << 25;
    /// Bit 31: AVIC enable (left clear; no AVIC in P1).
    pub const AVIC_ENABLE: u32 = 1 << 31;
}

/// The exceptions this module intercepts.
pub mod vector {
    pub const DB: u8 = 1;
    pub const AC: u8 = 17;
    pub const MC: u8 = 18;
}

/// Size of the I/O permission bitmap: one bit per port,
/// 65536 ports (APM §15.5). Bit set = intercept.
pub const IOPM_SIZE: usize = 12 * 1024;
/// Size of the MSR permission bitmap (APM §15.5). Two bits
/// per MSR (read, write) over three 8192-MSR ranges.
pub const MSRPM_SIZE: usize = 8 * 1024;
/// Default guest PAT: the architectural reset value
/// (WB, WT, UC-, UC repeating), matching Linux `MSR_IA32_CR_PAT`
/// reset state.
pub const GUEST_PAT_DEFAULT: u64 = 0x0007_0406_0007_0406;
/// Guest EFER for the long-mode payload profile: SCE, LME,
/// LMA, NXE, and SVME. SVME is set so VMMCALL exits as a
/// hypercall instead of #UD; nested stays off because every
/// other SVM instruction intercepts and injects #UD.
pub const GUEST_EFER_LONG_MODE: u64 = (1 << 0) | (1 << 8) | (1 << 10) | (1 << 11) | EFER_SVME;
/// Guest CR0: PE, MP, ET, NE, WP, PG.
pub const GUEST_CR0_LONG_MODE: u64 =
    (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 31);
/// Guest CR4: PAE, OSFXSR, OSXMMEXCPT.
pub const GUEST_CR4_LONG_MODE: u64 = (1 << 5) | (1 << 9) | (1 << 10);

/// Segment attribute encodings (APM Table B-2 attribute field:
/// type[3:0], S[4], DPL[6:5], P[7], AVL[8], L[9], D/B[10],
/// G[11]).
pub mod seg_attrib {
    /// 64-bit code, execute/read/accessed, DPL 0, present,
    /// L=1, D=0, G=1.
    pub const CODE64: u16 = 0x0A9B;
    /// Data, read/write/accessed, DPL 0, present, D/B=1, G=1.
    pub const DATA: u16 = 0x0C93;
    /// LDT descriptor type, present (Linux reset-state LDTR).
    pub const LDT: u16 = 0x0082;
    /// Busy 64-bit TSS type, present (Linux reset-state TR).
    pub const TSS_BUSY: u16 = 0x008B;
}

/// Translate a kernel virtual address to physical on x86_64.
///
/// NARF x86_64 runs a low-4-GiB identity map (phys == virt for
/// low RAM, `memory::KERNEL_PHYS_OFFSET == 0`) and maps the
/// kernel image at `0xFFFF_FFFF_8000_0000 + phys`. Anything
/// else returns `None` rather than guessing: handing the CPU
/// a wrong VMCB/HSAVE physical address corrupts memory, so
/// callers must treat `None` as "do not run".
pub fn kernel_va_to_phys(va: u64) -> Option<u64> {
    const KERNEL_VIRT_BASE: u64 = 0xFFFF_FFFF_8000_0000;
    if va >= KERNEL_VIRT_BASE {
        Some(va - KERNEL_VIRT_BASE)
    } else if va < 0x1_0000_0000 {
        Some(va)
    } else {
        None
    }
}

fn page_aligned_nonzero(pa: u64) -> bool {
    pa != 0 && pa & 0xFFF == 0
}

/// A built nested page-table root (nCR3 value), produced by
/// the EPT/NPT builder lane (#3438) or, in the fixture, by
/// hand. This is the whole interface between the slices: a
/// 4-KiB-aligned physical address whose tables map the
/// memslot's guest-physical range and nothing the guest must
/// not reach. Validating that mapping is the builder's job;
/// validating alignment is done here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NptRoot {
    root_pa: u64,
}

impl NptRoot {
    pub fn new(root_pa: u64) -> Result<Self, BuildError> {
        if !page_aligned_nonzero(root_pa) {
            return Err(BuildError::NptRootMisaligned(root_pa));
        }
        Ok(Self { root_pa })
    }

    pub fn pa(&self) -> u64 {
        self.root_pa
    }
}

/// One pinned guest-physical memory slot backed by an NPT
/// root. P1 has exactly one slot; the KVM ABI lane grows this
/// into the memslot array. The slot range is what NPF
/// dispatch uses to tell an MMIO hole (outside the slot,
/// return to caller) from a fault inside RAM (a bug or a
/// permission error, never silently emulated).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Memslot {
    pub gpa_base: u64,
    pub size: u64,
    pub npt: NptRoot,
}

impl Memslot {
    pub fn contains(&self, gpa: u64) -> bool {
        gpa >= self.gpa_base && gpa < self.gpa_base.saturating_add(self.size)
    }
}

/// Why a VMCB could not be built.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// ASID 0 is the host's; a guest VMCB with ASID 0 is
    /// invalid guest state.
    AsidZero,
    /// ASID at or above the hardware `n_asids`.
    AsidOutOfRange {
        asid: u32,
        n_asids: u32,
    },
    IopmMisaligned(u64),
    MsrpmMisaligned(u64),
    NptRootMisaligned(u64),
    /// NPT root supplied but the CPU has no NP feature.
    NpUnsupported,
    /// No NPT root and NP is present: P1 always runs with
    /// nested paging so the guest can never reach host
    /// physical memory through its own page tables.
    NptRequired,
    /// PAUSE filter threshold requested but the CPU does
    /// not advertise PauseFilter (CPUID 0x8000000A EDX[10]):
    /// programming the threshold/intercept would risk
    /// invalid guest state.
    PauseFilterUnsupported,
}

/// Inputs for [`build_vmcb`]: a long-mode guest at CPL 0 with
/// its own page tables (`cr3_gpa` is a guest-physical address
/// inside the memslot) under NPT.
#[derive(Copy, Clone, Debug)]
pub struct GuestConfig {
    pub asid: u32,
    pub entry_rip: u64,
    pub entry_rsp: u64,
    pub entry_rax: u64,
    pub cr3_gpa: u64,
    pub iopm_pa: u64,
    pub msrpm_pa: u64,
    pub npt: Option<NptRoot>,
    pub tsc_offset: u64,
    /// PAUSE filter threshold (APM §15.5.1): 0 disables the
    /// filter (PAUSE runs in hardware, the default); nonzero
    /// intercepts PAUSE only after that many consecutive
    /// PAUSE executions in a spin loop, so a contended guest
    /// yields instead of burning its slice. Requires the
    /// PauseFilter CPUID feature; the threshold value is
    /// policy the caller owns (Linux KVM's ple_gap analogue),
    /// never a default invented here.
    pub pause_filter_thresh: u16,
}

/// The default intercept set: default-deny where the guest
/// could reach host state (IO/MSR bitmaps, DRs, CR8, SVM
/// instructions, debug/perf instructions), exit on the events
/// the run loop must see (INTR, NMI, INIT, HLT, CPUID,
/// shutdown), and let ordinary guest execution (CR0/3/4
/// writes, RDTSC, PAUSE, INVLPG) run in hardware.
///
/// Three exceptions exit, as in Linux `init_vmcb`: #MC, which
/// is the host's, and #AC and #DB, whose delivery can raise
/// the same exception again. Left to the CPU that repeats with
/// no instruction in between at which a host interrupt could
/// be taken; dispatch hands them back to the guest one exit at
/// a time.
///
/// Word-5 feature intercepts: INVLPGB/MCOMMIT/TLBSYNC and
/// INVPCID are set unconditionally (containment; guest CPUID
/// claims none of them, so dispatch answers #UD/Unhandled).
/// BUSLOCK and IDLE_HLT are feature intercepts and are only
/// set by [`default_intercepts_for`] when the CPU advertises
/// them (CPUID 0x8000000A EDX[29]/[30]): setting a feature
/// intercept bit the CPU does not advertise risks invalid
/// guest state (#3542).
pub fn default_intercepts() -> [u32; 6] {
    let mut w = [0u32; 6];
    // CR8 is the guest TPR; emulate it, never let it reach
    // the host APIC.
    intercept::set(&mut w, intercept::CR8_READ);
    intercept::set(&mut w, intercept::CR8_WRITE);
    // Debug registers are not in the VMCB save area (only
    // DR6/DR7 are); intercept every DR access so the guest
    // cannot observe or plant host breakpoints.
    for dr in 0..8u32 {
        intercept::set(&mut w, intercept::DR0_READ + dr);
        intercept::set(&mut w, intercept::DR0_WRITE + dr);
    }
    for vec in [vector::DB, vector::AC, vector::MC] {
        intercept::set(&mut w, intercept::EXCEPTION_BASE + u32::from(vec));
    }
    for bit in [
        intercept::INTR,
        intercept::NMI,
        intercept::INIT,
        intercept::RDPMC,
        intercept::CPUID,
        intercept::INVD,
        intercept::HLT,
        intercept::INVLPGA,
        intercept::IOIO_PROT,
        intercept::MSR_PROT,
        intercept::TASK_SWITCH,
        intercept::FERR_FREEZE,
        intercept::SHUTDOWN,
        // Nested off: every SVM instruction exits. VMMCALL is
        // the hypercall; the rest inject #UD in dispatch.
        intercept::VMRUN,
        intercept::VMMCALL,
        intercept::VMLOAD,
        intercept::VMSAVE,
        intercept::STGI,
        intercept::CLGI,
        intercept::SKINIT,
        intercept::RDTSCP,
        intercept::ICEBP,
        intercept::WBINVD,
        intercept::MONITOR,
        intercept::MWAIT,
        intercept::MWAIT_COND,
        intercept::XSETBV,
        // RDPRU reads host MPERF/APERF: intercept it (Linux
        // svm_set_intercept INTERCEPT_RDPRU) so the guest
        // cannot observe host counters; dispatch injects
        // #UD, the feature is not in guest CPUID.
        intercept::RDPRU,
        // Word 5: INVLPGB broadcasts TLB invalidation
        // host-wide and MCOMMIT/TLBSYNC have host-visible
        // effects; none may execute unintercepted from a
        // guest. Their exits surface Unhandled until a
        // handler exists — containment first.
        intercept::INVLPGB,
        intercept::INVLPGB_ILLEGAL,
        // INVPCID is not in the guest CPUID whitelist
        // (leaf 7 EBX bit 10 stays clear in filter_cpuid),
        // so a guest executing it gets the #UD an absent
        // feature owes, never a host TLB invalidation.
        intercept::INVPCID,
        intercept::MCOMMIT,
        intercept::TLBSYNC,
    ] {
        intercept::set(&mut w, bit);
    }
    // TRAP_EFER_WRITE is deliberately not set: guest EFER
    // writes already exit through MSR_PROT + the deny-all
    // MSRPM, where dispatch validates them. The trap exit
    // (0x08F) had no handler, so an early-boot EFER write
    // surfaced Unhandled instead of reaching that check.
    w
}

/// [`default_intercepts`] plus the caps-gated word-5
/// feature intercepts (#3542): BUSLOCK when the CPU
/// advertises the bus-lock threshold intercept and
/// IDLE_HLT when it advertises the idle-HLT intercept.
/// Bus-lock exits surface Unhandled until a threshold
/// policy exists (containment first, as INVLPGB);
/// idle-HLT exits dispatch through the Hlt path.
pub fn default_intercepts_for(caps: &SvmCaps) -> [u32; 6] {
    let mut w = default_intercepts();
    if caps.bus_lock_threshold {
        intercept::set(&mut w, intercept::BUSLOCK);
    }
    if caps.idle_hlt {
        intercept::set(&mut w, intercept::IDLE_HLT);
    }
    w
}

/// Initialize an IOPM to intercept every port. The caller
/// clears bits only for ports it deliberately passes through;
/// P1 passes through none (serial output is emulated from
/// the IO exit, which is what makes the payload fixture
/// observable).
pub fn init_iopm_deny_all(iopm: &mut [u8; IOPM_SIZE]) {
    iopm.fill(0xFF);
}

/// Byte/bit of `port` in the IOPM.
pub fn iopm_bit(port: u16) -> (usize, u8) {
    ((port / 8) as usize, 1u8 << (port % 8))
}

/// Initialize an MSRPM to intercept every MSR read and write.
/// Emulation policy lives in dispatch (an allowlist), not in
/// the bitmap, so a future MSR can never become reachable by
/// forgetting a bitmap bit.
pub fn init_msrpm_deny_all(msrpm: &mut [u8; MSRPM_SIZE]) {
    msrpm.fill(0xFF);
}

/// Location of an MSR's permission bits in the MSRPM as
/// (`u32` index, bit mask), or `None` for MSRs outside the
/// three bitmap ranges (those accesses always exit when
/// MSR_PROT intercepts, per APM §15.5; Linux
/// `svm_msrpm_offset`). Ranges: 0x0000_0000..=0x0000_1FFF at
/// byte 0, 0xC000_0000..=0xC000_1FFF at byte 0x800,
/// 0xC001_0000..=0xC001_1FFF at byte 0x1000; two bits per MSR,
/// read then write.
pub fn msrpm_bit(msr: u32, write: bool) -> Option<(usize, u32)> {
    let base_bytes = match msr {
        0x0000_0000..=0x0000_1FFF => 0usize,
        0xC000_0000..=0xC000_1FFF => 0x800,
        0xC001_0000..=0xC001_1FFF => 0x1000,
        _ => return None,
    };
    let index_in_range = (msr & 0x1FFF) as usize;
    let word = base_bytes / 4 + index_in_range / 16;
    let bit = 2 * (msr & 0xF) + u32::from(write);
    Some((word, 1u32 << bit))
}

fn seg(selector: u16, attrib: u16, limit: u32, base: u64) -> VmcbSeg {
    VmcbSeg {
        selector,
        attrib,
        limit,
        base,
    }
}

/// Build a runnable long-mode guest VMCB from `cfg`.
///
/// The guest starts at CPL 0 with flat 64-bit segments, its
/// own page tables at `cr3_gpa`, GIF unblocked, no pending
/// event, clean bits zero (everything dirty, so the CPU
/// reloads all state), and a full TLB flush on first entry.
/// GDTR/IDTR point at guest-physical 0 with a 64-KiB limit
/// (Linux reset state): the guest must install its own IDT
/// before enabling interrupts, and an early exception
/// triple-faults into a shutdown exit instead of wandering.
pub fn build_vmcb(vmcb: &mut Vmcb, caps: &SvmCaps, cfg: &GuestConfig) -> Result<(), BuildError> {
    if cfg.asid == 0 {
        return Err(BuildError::AsidZero);
    }
    if cfg.asid >= caps.n_asids {
        return Err(BuildError::AsidOutOfRange {
            asid: cfg.asid,
            n_asids: caps.n_asids,
        });
    }
    if !page_aligned_nonzero(cfg.iopm_pa) {
        return Err(BuildError::IopmMisaligned(cfg.iopm_pa));
    }
    if !page_aligned_nonzero(cfg.msrpm_pa) {
        return Err(BuildError::MsrpmMisaligned(cfg.msrpm_pa));
    }
    if cfg.pause_filter_thresh != 0 && !caps.pause_filter {
        return Err(BuildError::PauseFilterUnsupported);
    }
    match (cfg.npt, caps.np) {
        (Some(_), false) => return Err(BuildError::NpUnsupported),
        (None, true) => return Err(BuildError::NptRequired),
        _ => {}
    }

    *vmcb = Vmcb::zeroed();
    let ctl = &mut vmcb.control;
    ctl.intercepts = default_intercepts_for(caps);
    ctl.iopm_base_pa = cfg.iopm_pa;
    ctl.msrpm_base_pa = cfg.msrpm_pa;
    ctl.tsc_offset = cfg.tsc_offset;
    ctl.guest_asid = cfg.asid;
    ctl.tlb_ctl = tlb_ctl::FLUSH_ALL_ASID;
    ctl.int_ctl = int_ctl::V_GIF | int_ctl::V_INTR_MASKING;
    if cfg.pause_filter_thresh != 0 {
        let mut intercepts = ctl.intercepts;
        intercept::set(&mut intercepts, intercept::PAUSE);
        ctl.intercepts = intercepts;
        ctl.pause_filter_thresh = cfg.pause_filter_thresh;
        ctl.pause_filter_count = 0;
    }
    if let Some(npt) = cfg.npt {
        ctl.misc_ctl = misc_ctl::NP_ENABLE;
        ctl.nested_cr3 = npt.pa();
    }
    // clean = 0, event_inj = 0, exit fields = 0 from zeroed().

    let save = &mut vmcb.save;
    save.cs = seg(0x08, seg_attrib::CODE64, 0xFFFF_FFFF, 0);
    save.ds = seg(0x10, seg_attrib::DATA, 0xFFFF_FFFF, 0);
    save.es = seg(0x10, seg_attrib::DATA, 0xFFFF_FFFF, 0);
    save.ss = seg(0x10, seg_attrib::DATA, 0xFFFF_FFFF, 0);
    save.fs = seg(0x10, seg_attrib::DATA, 0xFFFF_FFFF, 0);
    save.gs = seg(0x10, seg_attrib::DATA, 0xFFFF_FFFF, 0);
    save.gdtr = seg(0, 0, 0xFFFF, 0);
    save.idtr = seg(0, 0, 0xFFFF, 0);
    save.ldtr = seg(0, seg_attrib::LDT, 0xFFFF, 0);
    save.tr = seg(0, seg_attrib::TSS_BUSY, 0xFFFF, 0);
    save.cpl = 0;
    save.efer = GUEST_EFER_LONG_MODE;
    save.cr4 = GUEST_CR4_LONG_MODE;
    save.cr3 = cfg.cr3_gpa;
    save.cr0 = GUEST_CR0_LONG_MODE;
    save.dr7 = 0x400;
    save.dr6 = 0xFFFF_0FF0;
    save.rflags = 0x2;
    save.rip = cfg.entry_rip;
    save.rsp = cfg.entry_rsp;
    save.rax = cfg.entry_rax;
    save.g_pat = GUEST_PAT_DEFAULT;
    Ok(())
}

// ── Per-CPU enable/disable execution ───────────────────────────

/// State needed to undo [`enable_svm_on_this_cpu`] exactly.
/// The caller keeps one per CPU, allocated lazily at first
/// enable together with the HSAVE page; there is no boot-time
/// or per-CPU eager state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SvmEnableState {
    pub hsave_pa: u64,
    prev_hsave_pa: u64,
    prev_efer: u64,
    cleared_svmdis: bool,
    active: bool,
}

/// Execute the foundation enable plan on this CPU: clear
/// `VM_CR.SVMDIS` if needed and unlocked, program
/// `MSR_VM_HSAVE_PA`, set `EFER.SVME`, verify the readback.
///
/// Refuses to steal the CPU if SVME is already set (firmware
/// or an outer hypervisor owns SVM then; its HSAVE area is
/// not ours to replace).
///
/// # Safety
/// CPL 0. `hsave_pa` must be a 4-KiB-aligned physical page
/// the caller owns exclusively for as long as SVM stays
/// enabled on this CPU, mapped writable at its identity
/// address. The caller must not migrate to another CPU
/// between enable and disable.
pub unsafe fn enable_svm_on_this_cpu(hsave_pa: u64) -> Result<SvmEnableState, EnableError> {
    let caps = caps();
    let plan = plan_enable(&caps, Some(hsave_pa))?;
    if caps.efer_svme {
        return Err(EnableError::AlreadyEnabled);
    }
    // SAFETY: SVM supported per caps, so VM_CR/VM_HSAVE_PA
    // exist; CPL 0 per caller contract.
    let (prev_hsave_pa, prev_efer) = unsafe { (rdmsr(MSR_VM_HSAVE_PA), rdmsr(IA32_EFER)) };
    if plan.clear_svmdis {
        // SAFETY: SVMDIS set but SVM_LOCK clear (plan_enable
        // rejected the locked case), so clearing is legal.
        unsafe {
            let vm_cr = rdmsr(MSR_VM_CR);
            wrmsr(MSR_VM_CR, vm_cr & !VM_CR_SVMDIS);
        }
    }
    // SAFETY: HSAVE page ownership/alignment per contract;
    // SVME is set only after HSAVE_PA is programmed, so a
    // #VMEXIT can never land without a host save area.
    unsafe {
        wrmsr(MSR_VM_HSAVE_PA, plan.hsave_pa);
        wrmsr(IA32_EFER, prev_efer | EFER_SVME);
        if rdmsr(IA32_EFER) & EFER_SVME == 0 {
            // Firmware vetoed despite the plan: restore and
            // report rather than run half-enabled.
            wrmsr(MSR_VM_HSAVE_PA, prev_hsave_pa);
            if plan.clear_svmdis {
                let vm_cr = rdmsr(MSR_VM_CR);
                wrmsr(MSR_VM_CR, vm_cr | VM_CR_SVMDIS);
            }
            return Err(EnableError::SvmeNotSet);
        }
    }
    Ok(SvmEnableState {
        hsave_pa: plan.hsave_pa,
        prev_hsave_pa,
        prev_efer,
        cleared_svmdis: plan.clear_svmdis,
        active: true,
    })
}

/// Undo [`enable_svm_on_this_cpu`] on this CPU: clear SVME
/// (restoring the previous EFER), restore the previous
/// HSAVE_PA, and re-disable SVM in VM_CR if enable cleared
/// SVMDIS. No-op if already disabled.
///
/// # Safety
/// Same CPU and CPL 0 as the matching enable; no guest may
/// be running on this CPU.
pub unsafe fn disable_svm_on_this_cpu(state: &mut SvmEnableState) {
    if !state.active {
        return;
    }
    state.active = false;
    // SAFETY: reversing enable in the opposite order; SVME
    // clears first so no SVM instruction can execute against
    // a restored HSAVE area.
    unsafe {
        wrmsr(IA32_EFER, state.prev_efer);
        wrmsr(MSR_VM_HSAVE_PA, state.prev_hsave_pa);
        if state.cleared_svmdis {
            let vm_cr = rdmsr(MSR_VM_CR);
            wrmsr(MSR_VM_CR, vm_cr | VM_CR_SVMDIS);
        }
    }
}

// ── Guest register state and the VMRUN loop ────────────────────

/// Guest general-purpose registers that live outside the
/// VMCB. RAX/RSP/RIP are in the VMCB save area; everything
/// else is swapped by the entry/exit assembly. Layout is
/// `repr(C)` because the assembly addresses fields by offset
/// (pinned by the asserts below).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct GuestRegs {
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(GuestRegs, rbx) == 0);
    assert!(offset_of!(GuestRegs, rcx) == 8);
    assert!(offset_of!(GuestRegs, rdx) == 16);
    assert!(offset_of!(GuestRegs, rsi) == 24);
    assert!(offset_of!(GuestRegs, rdi) == 32);
    assert!(offset_of!(GuestRegs, rbp) == 40);
    assert!(offset_of!(GuestRegs, r8) == 48);
    assert!(offset_of!(GuestRegs, r9) == 56);
    assert!(offset_of!(GuestRegs, r10) == 64);
    assert!(offset_of!(GuestRegs, r11) == 72);
    assert!(offset_of!(GuestRegs, r12) == 80);
    assert!(offset_of!(GuestRegs, r13) == 88);
    assert!(offset_of!(GuestRegs, r14) == 96);
    assert!(offset_of!(GuestRegs, r15) == 104);
};

/// XSAVE areas swapped around VMRUN so guest SSE/AVX state
/// cannot leak into or out of the host. Buffers must be
/// 64-byte aligned and sized for `host_mask`
/// (`xsave::area_size_for_mask`); the guest area starts
/// zeroed (XRSTOR init state). `host_mask` is the host's
/// enabled-component mask (e.g. `xsave::task_xfeatures()`);
/// zero means XSAVE is unavailable and no swap happens —
/// only sound if the caller guarantees the guest cannot
/// touch vector state, which P1's payload satisfies but a
/// general guest would not.
#[derive(Copy, Clone, Debug)]
pub struct XsaveAreas {
    pub host: *mut u8,
    pub guest: *mut u8,
    pub host_mask: u64,
}

impl XsaveAreas {
    /// Put the guest's vector state in the registers in place
    /// of the host's, then load the guest's XCR0. Returns the
    /// host's, for [`Self::leave_guest`].
    ///
    /// Both areas hold every component of `host_mask` and are
    /// moved while the host's XCR0 is loaded, whatever the
    /// guest's says (Linux `fpu_swap_kvm_fpstate` before
    /// `kvm_load_guest_xsave_state`). A component the guest
    /// turns off in XCR0 so keeps its contents until the guest
    /// turns it on again, and XRSTOR, which faults on a header
    /// that names a component XCR0 lacks, never meets one.
    ///
    /// # Safety
    /// CPL 0, `CR0.TS` clear, `CR4.OSXSAVE` set, no FPU use
    /// until `leave_guest`; the buffers meet the struct's
    /// contract, `host_mask` is a non-empty subset of the
    /// current XCR0, and `guest_xcr0` passes `xcr0_valid` for
    /// `host_mask`.
    pub(crate) unsafe fn enter_guest(&self, guest_xcr0: u64) -> u64 {
        // SAFETY: caller contract.
        unsafe {
            let host_xcr0 = xsave::read_xcr0();
            xsave::xsave(self.host, self.host_mask);
            xsave::xrstor(self.guest, self.host_mask);
            if guest_xcr0 != host_xcr0 {
                xsave::write_xcr0(guest_xcr0);
            }
            host_xcr0
        }
    }

    /// Mirror of [`Self::enter_guest`]: the host's XCR0 first,
    /// then the registers.
    ///
    /// # Safety
    /// As `enter_guest`, which returned `host_xcr0` on this CPU
    /// for the same `guest_xcr0`.
    pub(crate) unsafe fn leave_guest(&self, guest_xcr0: u64, host_xcr0: u64) {
        // SAFETY: caller contract.
        unsafe {
            if guest_xcr0 != host_xcr0 {
                xsave::write_xcr0(host_xcr0);
            }
            xsave::xsave(self.guest, self.host_mask);
            xsave::xrstor(self.host, self.host_mask);
        }
    }
}

/// Lifecycle of the single P1 vCPU. Transitions happen in
/// [`dispatch_exit`]; `Halted` returns to `Ready` only via
/// [`Vcpu::wake`] (interrupt injection is the caller's job),
/// and `Shutdown`/`Faulted` are terminal until the VMCB is
/// rebuilt.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VcpuState {
    Ready,
    Halted,
    Shutdown,
    Faulted,
}

/// The single P1 vCPU: page addresses, out-of-VMCB register
/// state, and dispatch bookkeeping. The caller owns the
/// VMCB page itself and passes `&mut Vmcb` to dispatch, so
/// this struct never aliases it.
/// KVM paravirt MSR values the guest registered
/// (asm/kvm_para.h): bit 0 enables, the rest is the
/// guest-physical address of the shared page. The virt
/// layer syncs these in/out and produces the pages; this
/// layer only accepts, validates and stores the writes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PvMsrs {
    pub wall_clock: u64,
    pub system_time: u64,
    pub wall_clock_new: u64,
    pub system_time_new: u64,
    pub steal_time: u64,
    /// `MSR_KVM_POLL_CONTROL` (#4171): 1 = guest disabled
    /// host halt polling, 0 = polling allowed. The host
    /// never halt-polls (HLT blocks immediately), so the
    /// disabled state is already the behaviour; the value
    /// is stored so the guest's write is honoured and
    /// reads back instead of #GPing.
    pub poll_control: u64,
}

#[derive(Debug)]
pub struct Vcpu {
    vmcb_pa: u64,
    host_vmcb_pa: u64,
    pub regs: GuestRegs,
    pub state: VcpuState,
    /// Guest CR8 (TPR), emulated; never reaches the host APIC.
    pub cr8: u64,
    /// Guest IA32_TSC_AUX (32-bit): returned by intercepted
    /// RDTSCP and RDMSR, set by WRMSR / `KVM_SET_MSRS`. The
    /// host value (per-CPU id) never leaks to the guest.
    pub tsc_aux: u32,
    /// Guest XCR0, validated on XSETBV against the host mask.
    pub guest_xcr0: u64,
    /// Registered KVM paravirt pages (see [`PvMsrs`]).
    pub pv_msrs: PvMsrs,
    pub exit_count: u64,
    nrip_save: bool,
    decode_assists: bool,
    /// V_SPEC_CTRL present: guest SPEC_CTRL lives in the VMCB
    /// save area and hardware swaps it around VMRUN.
    v_spec_ctrl: bool,
    /// Host IBPB (IA32_PRED_CMD) / L1D_FLUSH (IA32_FLUSH_CMD)
    /// present at construction; guest writes to those
    /// write-only MSRs issue the host barrier. Counters make
    /// the emulation observable to fixtures (the barrier
    /// itself has no readable state).
    pred_cmd_ibpb: bool,
    flush_cmd_l1d: bool,
    pub ibpb_count: u64,
    pub l1d_flush_count: u64,
    pending_io: Option<IoExit>,
    /// See [`Vcpu::take_displaced`].
    displaced: Option<ExitIntInfo>,
    /// The guest is in its NMI handler: the next NMI waits for
    /// the IRET that ends it (Linux `svm->nmi_masked`).
    nmi_masked: bool,
    /// RIP of that IRET once the guest has reached it, until it
    /// has executed (Linux `awaiting_iret_completion`,
    /// `nmi_iret_rip`).
    iret_rip: Option<u64>,
    xsave: Option<XsaveAreas>,
    /// This vCPU's name for the IBPB between vCPUs.
    tag: VcpuTag,
}

impl Vcpu {
    /// `vmcb_pa` is the guest VMCB page, `host_vmcb_pa` a
    /// scratch page the entry/exit assembly uses to VMSAVE/
    /// VMLOAD host FS/GS/TR/LDTR and syscall MSRs around the
    /// guest. Both must be 4-KiB aligned physical pages the
    /// caller owns. `caps` supplies the NRIP/decode-assist
    /// facts dispatch needs to advance RIP.
    pub fn new(
        vmcb_pa: u64,
        host_vmcb_pa: u64,
        caps: &SvmCaps,
        xsave: Option<XsaveAreas>,
    ) -> Result<Self, BuildError> {
        if !page_aligned_nonzero(vmcb_pa) {
            return Err(BuildError::IopmMisaligned(vmcb_pa));
        }
        if !page_aligned_nonzero(host_vmcb_pa) {
            return Err(BuildError::MsrpmMisaligned(host_vmcb_pa));
        }
        Ok(Self {
            vmcb_pa,
            host_vmcb_pa,
            regs: GuestRegs::default(),
            state: VcpuState::Ready,
            cr8: 0,
            tsc_aux: 0,
            guest_xcr0: xsave::XSAVE_X87, // the reset value
            pv_msrs: PvMsrs::default(),
            exit_count: 0,
            nrip_save: caps.nrip_save,
            decode_assists: caps.decode_assists,
            v_spec_ctrl: caps.v_spec_ctrl,
            pred_cmd_ibpb: crate::x86_64::spec_ctrl::features().ibpb,
            flush_cmd_l1d: crate::x86_64::spec_ctrl::features().l1d_flush,
            ibpb_count: 0,
            l1d_flush_count: 0,
            pending_io: None,
            displaced: None,
            nmi_masked: false,
            iret_rip: None,
            xsave,
            tag: VcpuTag::allocate(),
        })
    }

    /// Wake a halted vCPU back to `Ready`. Returns false if
    /// it was not halted.
    pub fn wake(&mut self) -> bool {
        if self.state == VcpuState::Halted {
            self.state = VcpuState::Ready;
            true
        } else {
            false
        }
    }

    /// The interrupt or NMI whose delivery the last exit's
    /// exception interrupted. The exception is on its way to
    /// the guest; the caller queues this one again, to follow
    /// it (Linux `kvm_check_and_inject_events` delivers a
    /// pending exception before an interrupt).
    pub fn take_displaced(&mut self) -> Option<ExitIntInfo> {
        self.displaced.take()
    }

    /// Whether the guest is in its NMI handler.
    pub fn nmi_masked(&self) -> bool {
        self.nmi_masked
    }

    /// Whether the guest is about to execute the IRET that ends
    /// its NMI handler.
    pub fn awaits_iret(&self) -> bool {
        self.iret_rip.is_some()
    }

    /// Enter the guest once and return on the next #VMEXIT.
    /// The caller then calls [`dispatch_exit`] with the same
    /// VMCB, which `vmcb` points at. Does nothing unless the
    /// vCPU is `Ready`.
    ///
    /// Host state handling: FS/GS/TR/LDTR and the syscall
    /// MSRs are VMSAVE/VMLOAD-swapped through the host VMCB
    /// page; segments/CRs/EFER/RSP/RIP/RAX are restored by
    /// the CPU from the HSAVE area; XSAVE state is swapped
    /// when areas were supplied; guest XCR0 is loaded and
    /// host XCR0 restored. All of that happens with GIF clear,
    /// so no host interrupt or NMI handler runs on guest state:
    /// one that is due is taken on return, and a machine check
    /// that ended the guest's turn is raised again on the host
    /// before that. A host interrupt ends the guest's turn even
    /// if the caller has interrupts masked; it is then taken
    /// when the caller unmasks them. DR0-DR3/DR5 are protected by the
    /// DR intercepts, not swapped. Guest SPEC_CTRL is swapped
    /// by hardware through the VMCB field under V_SPEC_CTRL
    /// (see section header). The speculation barriers are
    /// `guest_spec::GuestEntry`'s: IBPB when this CPU ran another vCPU
    /// last, and after the exit the return stack is filled and
    /// legacy IBRS written again before host interrupts open.
    ///
    /// # Safety
    /// CPL 0, SVM enabled on this CPU via
    /// [`enable_svm_on_this_cpu`], the VMCB page at
    /// `vmcb_pa` built by [`build_vmcb`] (or equivalently
    /// valid) and exclusively owned, `vmcb` a readable mapping
    /// of that page, guest RAM/NPT/IOPM/MSRPM pages live and
    /// pinned, and `CR0.TS` clear if there are XSAVE areas.
    pub unsafe fn run_once(&mut self, vmcb: *const Vmcb) {
        if self.state != VcpuState::Ready {
            return;
        }
        self.exit_count += 1;
        // SAFETY: CPL 0 and pinned to this CPU per the caller
        // contract; TSC_AUX is never swapped (RDTSCP exits).
        let entry = unsafe { GuestEntry::begin(self.tag) };
        let interrupts_were_on = crate::x86_64::asm::interrupts_enabled();
        // Host interrupts, NMIs included, stay pending from here
        // to the STGI below, whatever RFLAGS.IF says.
        // SAFETY: SVM is enabled on this CPU per the caller
        // contract; the STGI below is on every path.
        unsafe { core::arch::asm!("clgi", options(nostack, preserves_flags)) };
        let mut host_xcr0 = 0u64;
        let xsave = self.xsave.filter(|x| x.host_mask != 0);
        if let Some(x) = xsave {
            // SAFETY: buffers/masks per XsaveAreas contract;
            // host mask is a subset of current XCR0, guest
            // XCR0 was validated against it on XSETBV.
            host_xcr0 = unsafe { x.enter_guest(self.guest_xcr0) };
        }
        // SAFETY: VMCB/host-VMCB pages and enable state per
        // caller contract. The assembly saves/restores host
        // callee-saved registers itself and swaps guest GPRs
        // through GuestRegs. GIF is clear, so no host interrupt
        // is recognized while guest state is partially loaded.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "push rbp",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "push rcx",
                "push {regs}",
                "push {vmcb}",
                "push {host}",
                // [rsp]=host_vmcb_pa, [rsp+8]=vmcb_pa,
                // [rsp+16]=regs pointer, [rsp+24]=ENTER_* flags.
                "mov rax, [rsp]",
                "vmsave rax",
                "mov r11, [rsp + 16]",
                "mov rbx, [r11]",
                "mov rcx, [r11 + 8]",
                "mov rdx, [r11 + 16]",
                "mov rsi, [r11 + 24]",
                "mov rdi, [r11 + 32]",
                "mov rbp, [r11 + 40]",
                "mov r8, [r11 + 48]",
                "mov r9, [r11 + 56]",
                "mov r10, [r11 + 64]",
                "mov r12, [r11 + 80]",
                "mov r13, [r11 + 88]",
                "mov r14, [r11 + 96]",
                "mov r15, [r11 + 104]",
                "mov r11, [r11 + 72]",
                "mov rax, [rsp + 8]",
                // The IF that VMRUN finds decides whether a host
                // interrupt ends the guest's turn. VMLOAD sits
                // between, so the guest does not start in STI's
                // interrupt shadow (Linux `__svm_vcpu_run`).
                "sti",
                "vmload rax",
                "vmrun rax",
                "cli",
                // #VMEXIT: host RAX/RSP/RIP restored from
                // HSAVE, guest RAX saved into the VMCB. Fill
                // the return stack before anything returns;
                // the fence keeps a mispredicted skip from
                // running on.
                "test byte ptr [rsp + 24], {fill_rsb}",
                "jz 2f",
                fill_return_stack!("rax"),
                "2:",
                "lfence",
                "mov rax, [rsp + 8]",
                "vmsave rax",
                "mov rax, [rsp]",
                "vmload rax",
                "mov rax, [rsp + 16]",
                "mov [rax], rbx",
                "mov [rax + 8], rcx",
                "mov [rax + 16], rdx",
                "mov [rax + 24], rsi",
                "mov [rax + 32], rdi",
                "mov [rax + 40], rbp",
                "mov [rax + 48], r8",
                "mov [rax + 56], r9",
                "mov [rax + 64], r10",
                "mov [rax + 72], r11",
                "mov [rax + 80], r12",
                "mov [rax + 88], r13",
                "mov [rax + 96], r14",
                "mov [rax + 104], r15",
                clear_guest_registers!(),
                "add rsp, 32",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                regs = in(reg) &mut self.regs as *mut GuestRegs,
                vmcb = in(reg) self.vmcb_pa,
                host = in(reg) self.host_vmcb_pa,
                fill_rsb = const ENTER_FILL_RSB,
                out("rax") _,
                inout("rcx") entry.asm_flags() => _,
                out("rdx") _,
                out("rsi") _,
                out("rdi") _,
                out("r8") _,
                out("r9") _,
                out("r10") _,
                out("r11") _,
            );
        }
        // SAFETY: CPL 0, on the CPU `begin` ran on; GIF is clear.
        unsafe { entry.finish() };
        if let Some(x) = xsave {
            // SAFETY: mirror of the entry swap.
            unsafe { x.leave_guest(self.guest_xcr0, host_xcr0) };
        }
        // SAFETY: CPL 0 with GIF clear, and guest accesses to the
        // debug registers are intercepted.
        unsafe { crate::x86_64::debugreg::rearm() };
        // SAFETY: `vmcb` maps the page VMRUN just wrote; the
        // field is copied out of the packed struct.
        let exit_code = unsafe { core::ptr::addr_of!((*vmcb).control.exit_code).read_unaligned() };
        // SAFETY: SVM is enabled on this CPU per the caller
        // contract; this ends the region the CLGI above opened,
        // with all host state restored. A pending NMI is taken
        // here; IF is clear, so interrupts are not yet.
        unsafe { core::arch::asm!("stgi", options(nostack)) };
        if decode_exit(exit_code) == ExitReason::Exception(vector::MC) {
            // SAFETY: the intercept took the host's machine
            // check; its IDT gate handles it as if it had
            // arrived now (Linux `kvm_machine_check`).
            unsafe { core::arch::asm!("int 18", options(nostack)) };
        }
        if interrupts_were_on {
            // SAFETY: the caller ran with interrupts on, and all
            // host state is back.
            unsafe { crate::x86_64::asm::enable_interrupts() };
        }
    }
}

// ── Event injection and the interrupt window ───────────────────

/// Event types for the VMCB `event_inj` field (APM Table
/// B-1; Linux `SVM_EVTINJ_TYPE_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EventType {
    ExternalInterrupt = 0,
    Nmi = 2,
    Exception = 3,
    SoftwareInterrupt = 4,
}

/// Queue an event for delivery on next VMRUN. Returns false
/// (changing nothing) if an event is already pending — the
/// caller must queue behind it, never overwrite, or a #GP
/// can silently replace an interrupt.
pub fn inject_event(vmcb: &mut Vmcb, vector: u8, ty: EventType, error_code: Option<u32>) -> bool {
    let pending = vmcb.control.event_inj;
    if pending & (1 << 31) != 0 {
        return false;
    }
    let mut inj = u32::from(vector) | ((ty as u32) << 8) | (1 << 31);
    if error_code.is_some() {
        inj |= 1 << 11;
    }
    vmcb.control.event_inj = inj;
    vmcb.control.event_inj_err = error_code.unwrap_or(0);
    true
}

/// Queue an NMI for delivery on next VMRUN. Returns false
/// (changing nothing) if an event is already pending, if the
/// guest is still in its handler for the last one, or in an
/// interrupt shadow (Linux `svm_nmi_blocked`). The IRET
/// intercept tells when the handler ends (Linux
/// `svm_inject_nmi`).
pub fn inject_nmi(vmcb: &mut Vmcb, vcpu: &mut Vcpu) -> bool {
    if vcpu.nmi_masked || interrupt_shadow(vmcb) || !inject_event(vmcb, 2, EventType::Nmi, None) {
        return false;
    }
    vcpu.nmi_masked = true;
    let mut w = vmcb.control.intercepts;
    intercept::set(&mut w, intercept::IRET);
    vmcb.control.intercepts = w;
    true
}

/// End the masking [`inject_nmi`] began.
fn unmask_nmi(vmcb: &mut Vmcb, vcpu: &mut Vcpu) {
    vcpu.nmi_masked = false;
    vcpu.iret_rip = None;
    clear_iret_intercept(vmcb);
}

fn clear_iret_intercept(vmcb: &mut Vmcb) {
    let mut w = vmcb.control.intercepts;
    intercept::clear(&mut w, intercept::IRET);
    vmcb.control.intercepts = w;
}

/// Whether the instruction before RIP, an STI or a load of SS,
/// holds interrupts off until the next one has executed (Linux
/// `svm_get_interrupt_shadow`).
pub fn interrupt_shadow(vmcb: &Vmcb) -> bool {
    vmcb.control.int_state & 1 != 0
}

/// Inject #GP(0): the answer to a denied MSR access and
/// other guest faults the host refuses to emulate.
pub fn inject_gp(vmcb: &mut Vmcb) -> bool {
    inject_event(vmcb, 13, EventType::Exception, Some(0))
}

/// Inject #UD: the answer to SVM/debug instructions with
/// nested virtualization off.
pub fn inject_ud(vmcb: &mut Vmcb) -> bool {
    inject_event(vmcb, 6, EventType::Exception, None)
}

/// One undelivered event recorded in `exit_int_info`
/// (APM Table B-1: vector bits 0..7, type bits 8..10,
/// error-code-valid bit 11, valid bit 31; the error code
/// itself is `exit_int_info_err`). The CPU sets this when
/// an injected event could not be delivered before the
/// exit — interrupt shadow, IF=0, or a higher-priority
/// exit won — and clears `event_inj`. Dropping it loses
/// the interrupt/exception outright, so dispatch
/// reinjects it before anything else (Linux
/// `svm_handle_exit` does the same via
/// `kvm_reinject_exception`/interrupt queueing).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExitIntInfo {
    pub vector: u8,
    pub ty: EventType,
    pub error_code: Option<u32>,
}

/// Decode `exit_int_info`/`exit_int_info_err`. `None`
/// when the valid bit is clear or the type is not one
/// hardware reports (1 and 5..7 are reserved); a reserved
/// type with the valid bit set is the caller's Unhandled
/// case, distinguished via the raw valid bit.
pub fn decode_exit_int_info(info: u32, err: u32) -> Option<ExitIntInfo> {
    if info & (1 << 31) == 0 {
        return None;
    }
    let ty = match (info >> 8) & 0x7 {
        0 => EventType::ExternalInterrupt,
        2 => EventType::Nmi,
        3 => EventType::Exception,
        4 => EventType::SoftwareInterrupt,
        _ => return None,
    };
    Some(ExitIntInfo {
        vector: (info & 0xFF) as u8,
        ty,
        error_code: (info & (1 << 11) != 0).then_some(err),
    })
}

/// Ask for an interrupt-window exit: set the VINTR intercept
/// and mark a virtual interrupt pending, so the CPU exits
/// with `Vintr` as soon as the guest can accept an interrupt
/// (IF=1, no interrupt shadow). Dispatch clears both and
/// returns [`Exit::InterruptWindow`]; the caller then
/// injects the real vector with [`inject_event`].
pub fn request_interrupt_window(vmcb: &mut Vmcb) {
    let mut w = vmcb.control.intercepts;
    intercept::set(&mut w, intercept::VINTR);
    vmcb.control.intercepts = w;
    let ctl = vmcb.control.int_ctl;
    vmcb.control.int_ctl = ctl | int_ctl::V_IRQ | int_ctl::V_IGN_TPR;
}

fn clear_interrupt_window(vmcb: &mut Vmcb) {
    let mut w = vmcb.control.intercepts;
    intercept::clear(&mut w, intercept::VINTR);
    vmcb.control.intercepts = w;
    let ctl = vmcb.control.int_ctl;
    vmcb.control.int_ctl = ctl & !(int_ctl::V_IRQ | int_ctl::V_IGN_TPR);
}

// ── Filtered CPUID ─────────────────────────────────────────────

/// Filtered guest CPUID policy (pure; `host` is the raw host
/// result for the same leaf/subleaf). Whitelist, never
/// blacklist: topology, SVM/VMX, and host-identifying leaves
/// read as absent, the hypervisor bit is set, and a minimal
/// hypervisor leaf identifies the host. Anything not listed
/// returns zeros. Widening this table is a deliberate policy
/// change, reviewed like the MSR allowlist.
pub fn filter_cpuid(leaf: u32, subleaf: u32, host: (u32, u32, u32, u32)) -> (u32, u32, u32, u32) {
    // "AuthenticAMD" / "NarfKVM\0\0\0\0\0" vendor strings.
    const AMD_EBX: u32 = 0x6874_7541;
    const AMD_EDX: u32 = 0x6974_6E65;
    const AMD_ECX: u32 = 0x444D_4163;
    match (leaf, subleaf) {
        (0, _) => (7, AMD_EBX, AMD_ECX, AMD_EDX),
        (1, _) => {
            // ECX whitelist: SSE3, PCLMULQDQ, SSSE3, FMA,
            // CMPXCHG16B, SSE4.1, SSE4.2, MOVBE, POPCNT,
            // AES, XSAVE, OSXSAVE, AVX, F16C, RDRAND.
            // VMX/SMX and topology bits stay clear;
            // hypervisor-present is set.
            let ecx_mask: u32 = (1 << 0)
                | (1 << 1)
                | (1 << 9)
                | (1 << 12)
                | (1 << 13)
                | (1 << 19)
                | (1 << 20)
                | (1 << 22)
                | (1 << 23)
                | (1 << 25)
                | (1 << 26)
                | (1 << 27)
                | (1 << 28)
                | (1 << 29)
                | (1 << 30);
            // EDX whitelist: FPU, VME, DE, PSE, TSC, MSR,
            // PAE, MCE, CX8, APIC, SEP, MTRR, PGE, MCA,
            // CMOV, PAT, PSE-36, CLFSH, MMX, FXSR, SSE,
            // SSE2. HTT and thermal/topology bits clear.
            let edx_mask: u32 = (1 << 0)
                | (1 << 1)
                | (1 << 2)
                | (1 << 3)
                | (1 << 4)
                | (1 << 5)
                | (1 << 6)
                | (1 << 7)
                | (1 << 8)
                | (1 << 9)
                | (1 << 11)
                | (1 << 12)
                | (1 << 13)
                | (1 << 14)
                | (1 << 15)
                | (1 << 16)
                | (1 << 17)
                | (1 << 19)
                | (1 << 23)
                | (1 << 24)
                | (1 << 25)
                | (1 << 26);
            (
                host.0, // family/model/stepping
                0,      // brand/CLFLUSH/APIC-ID: single vCPU 0
                (host.2 & ecx_mask) | (1 << 31),
                host.3 & edx_mask,
            )
        }
        (7, 0) => {
            // EBX whitelist: FSGSBASE, BMI1, AVX2, BMI2,
            // RDSEED, ADX, SHA. SMAP/SMEP/UMIP and the rest
            // stay clear until the guest state model covers
            // them.
            let ebx_mask: u32 =
                (1 << 0) | (1 << 3) | (1 << 5) | (1 << 8) | (1 << 18) | (1 << 19) | (1 << 29);
            (0, host.1 & ebx_mask, 0, 0)
        }
        // KVM hypervisor signature, matching the table the
        // virt layer forces into SET_CPUID2: max leaf
        // 0x40000001, "KVMKVMKVM\0\0\0" in EBX/ECX/EDX. The
        // features leaf claims exactly the PV features the
        // guest path honours end to end (#4155, #4171):
        // kvmclock both generations + steal time +
        // PV_TLB_FLUSH (steal-byte CAS) + the
        // SEND_IPI/KICK_CPU hypercalls + POLL_CONTROL
        // (MSR honoured; host never halt-polls), matching
        // `KVM_FEATURES_IMPLEMENTED` in the virt layer.
        // PV_EOI stays clear — no dispatch honours it.
        (0x4000_0000, _) => (
            0x4000_0001,
            u32::from_le_bytes(*b"KVMK"),
            u32::from_le_bytes(*b"VMKV"),
            u32::from_le_bytes(*b"M\0\0\0"),
        ),
        (0x4000_0001, _) => (
            (1 << 0) | (1 << 3) | (1 << 5) | (1 << 7) | (1 << 9) | (1 << 11) | (1 << 12),
            0,
            0,
            0,
        ),
        (0x8000_0000, _) => (0x8000_0008, AMD_EBX, AMD_ECX, AMD_EDX),
        (0x8000_0001, _) => {
            // ECX whitelist: LAHF/SAHF, LZCNT, PREFETCHW.
            // SVM (bit 2) and topology extensions clear:
            // nested is off and the guest must not see it.
            let ecx_mask: u32 = (1 << 0) | (1 << 5) | (1 << 8);
            // EDX whitelist: SYSCALL, NX, MMXEXT, FFXSR,
            // RDTSCP, LM.
            let edx_mask: u32 =
                (1 << 11) | (1 << 20) | (1 << 22) | (1 << 25) | (1 << 27) | (1 << 29);
            (0, 0, host.2 & ecx_mask, host.3 & edx_mask)
        }
        (0x8000_0008, _) => {
            // Physical/virtual address sizes; core count
            // reads as one vCPU. EBX carries only the AMD
            // speculation bits dispatch honours — IBPB (12),
            // IBRS (14), STIBP (15), SSBD (24), masked from
            // the host (#3542; mirrors
            // virt::vcpu::cpuid_mask::EXT8_EBX_SPEC). CLZERO,
            // RDPRU and friends stay clear.
            (
                host.0 & 0xFFFF,
                host.1 & ((1 << 12) | (1 << 14) | (1 << 15) | (1 << 24)),
                0,
                0,
            )
        }
        // 0x8000_000A (SVM features) and everything else:
        // absent.
        _ => (0, 0, 0, 0),
    }
}

// ── Exit decode and dispatch ───────────────────────────────────

/// Direction of an intercepted I/O access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IoDirection {
    In,
    Out,
}

/// Decoded IOIO exit (APM §15.5 exit_info_1: type[0],
/// REP[1], string[2], size one-hot[6:4], address size[9:7],
/// segment[12:10], port[31:16]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IoExit {
    pub port: u16,
    pub direction: IoDirection,
    /// Access size in bytes: 1, 2, or 4.
    pub size: u8,
    pub string: bool,
    pub rep: bool,
    /// Value written for `Out` (masked to `size`); zero for
    /// `In` until the caller completes it.
    pub value: u32,
}

pub fn decode_ioio(exit_info_1: u64, rax: u64) -> IoExit {
    let direction = if exit_info_1 & 1 != 0 {
        IoDirection::In
    } else {
        IoDirection::Out
    };
    let size = match (exit_info_1 >> 4) & 0x7 {
        0b001 => 1,
        0b010 => 2,
        0b100 => 4,
        _ => 1,
    };
    let mask = match size {
        1 => 0xFF,
        2 => 0xFFFF,
        _ => 0xFFFF_FFFF,
    };
    IoExit {
        port: (exit_info_1 >> 16) as u16,
        direction,
        size,
        string: exit_info_1 & (1 << 2) != 0,
        rep: exit_info_1 & (1 << 1) != 0,
        value: if direction == IoDirection::Out {
            (rax as u32) & mask
        } else {
            0
        },
    }
}

/// Decoded nested page fault (APM §15.5: exit_info_1 is the
/// NPF error code in page-fault format, exit_info_2 the
/// faulting guest-physical address).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NpfExit {
    pub gpa: u64,
    pub error_code: u64,
    pub present: bool,
    pub write: bool,
    pub user: bool,
    pub reserved_bit: bool,
    pub insn_fetch: bool,
}

pub fn decode_npf(exit_info_1: u64, exit_info_2: u64) -> NpfExit {
    NpfExit {
        gpa: exit_info_2,
        error_code: exit_info_1,
        present: exit_info_1 & (1 << 0) != 0,
        write: exit_info_1 & (1 << 1) != 0,
        user: exit_info_1 & (1 << 2) != 0,
        reserved_bit: exit_info_1 & (1 << 3) != 0,
        insn_fetch: exit_info_1 & (1 << 4) != 0,
    }
}

/// An exit the caller must handle before re-entering.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Exit {
    /// Guest HLT; vCPU is `Halted` until woken. RIP already
    /// advanced past the HLT.
    Hlt,
    /// Intercepted port I/O. For `In`, the caller supplies
    /// the value via [`complete_io`]; for `Out` it consumes
    /// `value` and still calls [`complete_io`] to advance.
    Io(IoExit),
    /// NPF outside the memslot: an MMIO access. P1 does not
    /// decode the instruction; the caller emulates and calls
    /// [`skip_instruction`], or treats it as fatal. RIP is
    /// not advanced.
    Mmio(NpfExit),
    /// NPF that is never MMIO: inside the memslot (RAM
    /// faulted where the NPT should have mapped it), a
    /// reserved-bit or instruction-fetch fault, or a
    /// present-bit fault outside every slot (stale NPT
    /// leaf). A builder/host bug or a permission
    /// violation; never emulated. RIP not advanced, vCPU
    /// `Faulted`.
    NpfInMemslot(NpfExit),
    /// VMMCALL hypercall; RIP advanced. Number/args follow
    /// the KVM convention (RAX, RBX, RCX, RDX, RSI — arg3
    /// carries the ICR word of `KVM_HC_SEND_IPI`, #4171).
    Hypercall {
        nr: u64,
        arg0: u64,
        arg1: u64,
        arg2: u64,
        arg3: u64,
    },
    /// Triple fault. Terminal.
    Shutdown,
    /// Host interrupt recognized; re-enter after the host
    /// has handled it. RIP not advanced (the guest
    /// instruction did not execute).
    Intr,
    /// INIT intercepted. Terminal for P1 (AP bring-up is a
    /// P5 concern).
    Init,
    /// Interrupt window open (see
    /// [`request_interrupt_window`]); inject, then re-enter.
    InterruptWindow,
    /// VMRUN refused the VMCB. A host bug; terminal.
    InvalidGuestState,
    /// Anything dispatch does not handle, preserved verbatim.
    /// RIP not advanced.
    Unhandled { reason: ExitReason, exit_code: u64 },
}

/// Result of [`dispatch_exit`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dispatch {
    /// Handled internally (CPUID, MSR allowlist, #UD/#GP
    /// injection, CR8, XSETBV, RDTSCP); re-enter at once.
    Reenter,
    Exit(Exit),
}

/// Advance guest RIP past the intercepted instruction.
/// Prefers NRIP, then decode-assist length, then the
/// caller-known fixed length. Returns false when none is
/// available — dispatch then surfaces `Unhandled` instead of
/// guessing a length and corrupting guest state.
///
/// The instruction ends an interrupt shadow, as executing it
/// would have (Linux `svm_skip_emulated_instruction`).
fn advance_rip(vmcb: &mut Vmcb, vcpu: &Vcpu, fixed_len: Option<u64>) -> bool {
    let rip = vmcb.save.rip;
    let next_rip = vmcb.control.next_rip;
    let insn_len = vmcb.control.insn_len;
    vmcb.save.rip = if vcpu.nrip_save && next_rip != 0 && next_rip != rip {
        next_rip
    } else if vcpu.decode_assists && insn_len > 0 {
        rip + u64::from(insn_len)
    } else if let Some(len) = fixed_len {
        rip + len
    } else {
        return false;
    };
    let int_state = vmcb.control.int_state;
    vmcb.control.int_state = int_state & !1;
    true
}

/// Complete a pending [`Exit::Io`]: for `In`, merge
/// `in_value` into guest RAX at the access size (byte/word
/// IN preserves the upper bits, dword IN zero-extends);
/// then advance RIP. Returns false if no IO is pending or
/// the instruction length is unknown.
pub fn complete_io(vmcb: &mut Vmcb, vcpu: &mut Vcpu, in_value: u32) -> bool {
    let Some(io) = vcpu.pending_io.take() else {
        return false;
    };
    if io.direction == IoDirection::In && !io.string {
        let rax = vmcb.save.rax;
        vmcb.save.rax = match io.size {
            1 => (rax & !0xFF) | u64::from(in_value & 0xFF),
            2 => (rax & !0xFFFF) | u64::from(in_value & 0xFFFF),
            _ => u64::from(in_value),
        };
    }
    advance_rip(vmcb, vcpu, None)
}

/// Advance RIP past an MMIO instruction the caller emulated
/// (length from decode assists / NRIP only). Returns false
/// when the length is unknown.
pub fn skip_instruction(vmcb: &mut Vmcb, vcpu: &Vcpu) -> bool {
    advance_rip(vmcb, vcpu, None)
}

/// MSR numbers the dispatch allowlist emulates. Everything
/// else that reaches dispatch (the bitmap denies all) gets
/// #GP. Constants from Linux `asm/msr-index.h`.
mod guest_msr {
    pub const TSC: u32 = 0x0000_0010;
    pub const SYSENTER_CS: u32 = 0x0000_0174;
    pub const SYSENTER_ESP: u32 = 0x0000_0175;
    pub const SYSENTER_EIP: u32 = 0x0000_0176;
    pub const PAT: u32 = 0x0000_0277;
    /// IA32_SPEC_CTRL (IBRS/STIBP/SSBD).
    pub const SPEC_CTRL: u32 = 0x0000_0048;
    /// IA32_PRED_CMD (write-only; bit 0 = IBPB).
    pub const PRED_CMD: u32 = 0x0000_0049;
    /// IA32_FLUSH_CMD (write-only; bit 0 = L1D_FLUSH).
    pub const FLUSH_CMD: u32 = 0x0000_010B;
    pub const EFER: u32 = 0xC000_0080;
    pub const STAR: u32 = 0xC000_0081;
    pub const LSTAR: u32 = 0xC000_0082;
    pub const CSTAR: u32 = 0xC000_0083;
    pub const SFMASK: u32 = 0xC000_0084;
    pub const FS_BASE: u32 = 0xC000_0100;
    pub const GS_BASE: u32 = 0xC000_0101;
    pub const KERNEL_GS_BASE: u32 = 0xC000_0102;
    pub const TSC_AUX: u32 = 0xC000_0103;
    // KVM paravirt MSRs (asm/kvm_para.h).
    pub const KVM_WALL_CLOCK: u32 = 0x0000_0011;
    pub const KVM_SYSTEM_TIME: u32 = 0x0000_0012;
    pub const KVM_WALL_CLOCK_NEW: u32 = 0x4B56_4D00;
    pub const KVM_SYSTEM_TIME_NEW: u32 = 0x4B56_4D01;
    pub const KVM_STEAL_TIME: u32 = 0x4B56_4D03;
    pub const KVM_POLL_CONTROL: u32 = 0x4B56_4D05;
}

/// A paravirt page registration is acceptable when it
/// disables the feature (bit 0 clear), or names a whole
/// page inside writable guest RAM: page-aligned GPA, first
/// and last byte both writable (so the page cannot straddle
/// a slot edge into MMIO or a read-only slot). Anything
/// else #GPs, as a write to a reserved MSR would — the
/// guest must never be able to aim host page production at
/// memory it does not own writable.
fn pv_registration_ok(value: u64, writable_gpa: &dyn Fn(u64) -> bool) -> bool {
    if value & 1 == 0 {
        return true;
    }
    let gpa = value & !1;
    gpa & 0xFFF == 0
        && gpa
            .checked_add(0xFFF)
            .is_some_and(|last| writable_gpa(gpa) && writable_gpa(last))
}

/// Emulate one intercepted RDMSR/WRMSR against VMCB save
/// state. Returns true when a #GP was injected instead of
/// completing the access: the fault's saved RIP must be
/// the MSR instruction itself, so the caller advances RIP
/// only on false (Linux injects the #GP and does not skip
/// the instruction; skipping would make the handler's
/// IRET resume after an access that never happened).
fn emulate_msr(
    vmcb: &mut Vmcb,
    vcpu: &mut Vcpu,
    write: bool,
    writable_gpa: &dyn Fn(u64) -> bool,
) -> bool {
    let msr = vcpu.regs.rcx as u32;
    let value_in = (vcpu.regs.rdx << 32) | (vmcb.save.rax & 0xFFFF_FFFF);
    if !write {
        let read_value = match msr {
            guest_msr::TSC => Some(crate::x86_64::tsc::rdtsc()),
            guest_msr::EFER => Some(vmcb.save.efer),
            guest_msr::STAR => Some(vmcb.save.star),
            guest_msr::LSTAR => Some(vmcb.save.lstar),
            guest_msr::CSTAR => Some(vmcb.save.cstar),
            guest_msr::SFMASK => Some(vmcb.save.sfmask),
            guest_msr::FS_BASE => Some(vmcb.save.fs.base),
            guest_msr::GS_BASE => Some(vmcb.save.gs.base),
            guest_msr::KERNEL_GS_BASE => Some(vmcb.save.kernel_gs_base),
            guest_msr::TSC_AUX => Some(u64::from(vcpu.tsc_aux)),
            guest_msr::SYSENTER_CS => Some(vmcb.save.sysenter_cs),
            guest_msr::SYSENTER_ESP => Some(vmcb.save.sysenter_esp),
            guest_msr::SYSENTER_EIP => Some(vmcb.save.sysenter_eip),
            guest_msr::PAT => Some(vmcb.save.g_pat),
            // Without V_SPEC_CTRL there is no guest SPEC_CTRL
            // state to read; #GP like an absent MSR.
            guest_msr::SPEC_CTRL if vcpu.v_spec_ctrl => Some(vmcb.save.spec_ctrl),
            guest_msr::KVM_WALL_CLOCK => Some(vcpu.pv_msrs.wall_clock),
            guest_msr::KVM_SYSTEM_TIME => Some(vcpu.pv_msrs.system_time),
            guest_msr::KVM_WALL_CLOCK_NEW => Some(vcpu.pv_msrs.wall_clock_new),
            guest_msr::KVM_SYSTEM_TIME_NEW => Some(vcpu.pv_msrs.system_time_new),
            guest_msr::KVM_STEAL_TIME => Some(vcpu.pv_msrs.steal_time),
            guest_msr::KVM_POLL_CONTROL => Some(vcpu.pv_msrs.poll_control),
            _ => None,
        };
        match read_value {
            Some(v) => {
                vmcb.save.rax = v & 0xFFFF_FFFF;
                vcpu.regs.rdx = v >> 32;
            }
            None => {
                inject_gp(vmcb);
                return true;
            }
        }
        return false;
    }
    let accepted = match msr {
        guest_msr::EFER => {
            // Only SCE/NXE/SVME may change; LME/LMA are the
            // guest's mode and reserved bits must stay clear,
            // mirroring the #GP rules for WRMSR EFER. SVME
            // clearing is allowed: VMMCALL then #UDs in the
            // guest, which is the guest's own choice.
            let allowed_change = (1 << 0) | (1 << 11) | EFER_SVME;
            if value_in & !allowed_change == vmcb.save.efer & !allowed_change {
                vmcb.save.efer = value_in;
                true
            } else {
                false
            }
        }
        guest_msr::STAR => {
            vmcb.save.star = value_in;
            true
        }
        guest_msr::LSTAR if is_canonical(value_in) => {
            vmcb.save.lstar = value_in;
            true
        }
        guest_msr::CSTAR if is_canonical(value_in) => {
            vmcb.save.cstar = value_in;
            true
        }
        guest_msr::SFMASK if value_in >> 32 == 0 => {
            vmcb.save.sfmask = value_in;
            true
        }
        guest_msr::FS_BASE if is_canonical(value_in) => {
            vmcb.save.fs.base = value_in;
            true
        }
        guest_msr::GS_BASE if is_canonical(value_in) => {
            vmcb.save.gs.base = value_in;
            true
        }
        guest_msr::KERNEL_GS_BASE if is_canonical(value_in) => {
            vmcb.save.kernel_gs_base = value_in;
            true
        }
        // TSC_AUX is 32-bit; a value with high bits set #GPs
        // (Linux vmx guest MSR handling does the same).
        guest_msr::TSC_AUX if value_in >> 32 == 0 => {
            vcpu.tsc_aux = value_in as u32;
            true
        }
        guest_msr::SYSENTER_CS => {
            vmcb.save.sysenter_cs = value_in & 0xFFFF;
            true
        }
        // Made canonical rather than refused (Linux
        // `__kvm_set_msr`): AMD CPUs take any value here.
        guest_msr::SYSENTER_ESP => {
            vmcb.save.sysenter_esp = canonical_address(value_in);
            true
        }
        guest_msr::SYSENTER_EIP => {
            vmcb.save.sysenter_eip = canonical_address(value_in);
            true
        }
        guest_msr::PAT => {
            vmcb.save.g_pat = value_in;
            true
        }
        // IBRS (bit 0), STIBP (bit 1), SSBD (bit 2) are the
        // defined SPEC_CTRL bits; reserved bits #GP. The
        // value lands in the VMCB field hardware loads on
        // VMRUN under V_SPEC_CTRL, so the guest's mitigation
        // state never touches the host MSR.
        guest_msr::SPEC_CTRL if vcpu.v_spec_ctrl && value_in & !0b111 == 0 => {
            vmcb.save.spec_ctrl = value_in;
            true
        }
        // PRED_CMD / FLUSH_CMD are write-only command MSRs:
        // bit 0 issues IBPB / L1D_FLUSH, every other bit is
        // reserved (#GP), and reads fall through to the
        // default-deny #GP. The barrier runs on the host CPU
        // (Linux KVM does the same for guest IBPB/L1D flush:
        // the predictor/L1 being flushed is the physical
        // one the guest just ran on), gated on the host
        // feature probed at construction; without it the
        // MSR is absent and #GPs. A zero write is a no-op.
        guest_msr::PRED_CMD if vcpu.pred_cmd_ibpb && value_in & !1 == 0 => {
            if value_in & 1 != 0 {
                // SAFETY: host IBPB present (probed feature);
                // spec_ctrl::ibpb re-checks on this CPU.
                unsafe { crate::x86_64::spec_ctrl::ibpb() };
                vcpu.ibpb_count += 1;
            }
            true
        }
        guest_msr::FLUSH_CMD if vcpu.flush_cmd_l1d && value_in & !1 == 0 => {
            if value_in & 1 != 0 {
                // SAFETY: host L1D_FLUSH present (probed
                // feature); spec_ctrl::l1d_flush re-checks.
                unsafe { crate::x86_64::spec_ctrl::l1d_flush() };
                vcpu.l1d_flush_count += 1;
            }
            true
        }
        guest_msr::KVM_WALL_CLOCK if pv_registration_ok(value_in, writable_gpa) => {
            vcpu.pv_msrs.wall_clock = value_in;
            true
        }
        guest_msr::KVM_SYSTEM_TIME if pv_registration_ok(value_in, writable_gpa) => {
            vcpu.pv_msrs.system_time = value_in;
            true
        }
        guest_msr::KVM_WALL_CLOCK_NEW if pv_registration_ok(value_in, writable_gpa) => {
            vcpu.pv_msrs.wall_clock_new = value_in;
            true
        }
        guest_msr::KVM_SYSTEM_TIME_NEW if pv_registration_ok(value_in, writable_gpa) => {
            vcpu.pv_msrs.system_time_new = value_in;
            true
        }
        guest_msr::KVM_STEAL_TIME if pv_registration_ok(value_in, writable_gpa) => {
            vcpu.pv_msrs.steal_time = value_in;
            true
        }
        // POLL_CONTROL is a flag, not a page registration:
        // only bit 0 is defined (1 = disable halt polling),
        // reserved bits #GP rather than being silently
        // dropped.
        guest_msr::KVM_POLL_CONTROL if value_in & !1 == 0 => {
            vcpu.pv_msrs.poll_control = value_in;
            true
        }
        // Default-deny: denied writes (including TSC),
        // non-canonical bases and entry points, and SFMASK
        // bits RFLAGS does not have.
        _ => false,
    };
    if !accepted {
        inject_gp(vmcb);
        return true;
    }
    false
}

/// Whether the guest runs in 64-bit mode (Linux
/// `is_64_bit_mode`).
fn long_mode_64(vmcb: &Vmcb) -> bool {
    vmcb.save.efer & (1 << 10) != 0 && vmcb.save.cs.attrib & (1 << 9) != 0
}

/// RAX after a hypercall from outside the guest kernel:
/// `-KVM_EPERM`, 32 bits of it outside 64-bit mode.
pub(super) const fn hypercall_eperm(long_mode_64: bool) -> u64 {
    const KVM_EPERM: i64 = 1;
    let ret = -KVM_EPERM as u64;
    if long_mode_64 {
        ret
    } else {
        ret & 0xFFFF_FFFF
    }
}

/// The exception that caused this exit takes the place of the
/// event `exit_int_info` says was being delivered. If that is an
/// exception or a software interrupt, RIP still names the
/// instruction that raised it, so it comes back by itself (Linux
/// `kvm_multiple_exception`). An external interrupt or NMI does
/// not, so it is kept for [`Vcpu::take_displaced`].
fn replace_undelivered(vmcb: &mut Vmcb, vcpu: &mut Vcpu) {
    let Some(event) = decode_exit_int_info(vmcb.control.exit_int_info, 0) else {
        return;
    };
    if matches!(event.ty, EventType::ExternalInterrupt | EventType::Nmi) {
        if event.ty == EventType::Nmi {
            // Its handler was not reached.
            unmask_nmi(vmcb, vcpu);
        }
        vcpu.displaced = Some(event);
    }
    vmcb.control.exit_int_info = 0;
    vmcb.control.exit_int_info_err = 0;
}

/// Decode and dispatch the exit recorded in the VMCB after
/// [`Vcpu::run_once`]. `memslot` is the vCPU's single slot,
/// used only to classify NPFs.
///
/// Guest-controlled fields (exit info, registers) are
/// treated as untrusted input throughout: sizes are masked,
/// MSR/CPUID policy is whitelist, and unknown exits surface
/// verbatim instead of being emulated by guesswork.
pub fn dispatch_exit(vmcb: &mut Vmcb, vcpu: &mut Vcpu, memslot: &Memslot) -> Dispatch {
    dispatch_exit_with(vmcb, vcpu, &|gpa| memslot.contains(gpa))
}

/// [`dispatch_exit`] against a multi-slot memslot set:
/// `in_memslot` answers whether a guest-physical address is
/// backed by RAM (any installed slot). The KVM backend
/// (`virt/src/backend.rs`) passes its registry lookup so an
/// NPF in a hole between two slots is MMIO, never
/// misclassified as an in-RAM fault by a bounding range.
/// CPUID exits answer from the [`filter_cpuid`] policy only;
/// a caller with a VMM-installed table wants
/// [`dispatch_exit_with_cpuid`].
pub fn dispatch_exit_with(
    vmcb: &mut Vmcb,
    vcpu: &mut Vcpu,
    in_memslot: &dyn Fn(u64) -> bool,
) -> Dispatch {
    dispatch_exit_with_cpuid(vmcb, vcpu, in_memslot, &|_, _| None)
}

/// [`dispatch_exit_with`] plus the VMM's installed CPUID
/// table (`KVM_SET_CPUID2`, already filtered by the virt
/// layer): `cpuid_table` answers a leaf/subleaf the table
/// carries, and CPUID exits consult it first, falling back
/// to the [`filter_cpuid`] policy for leaves the table does
/// not carry — so a VMM that installs the
/// `KVM_GET_SUPPORTED_CPUID` template, a subset of it, or
/// nothing at all gets one coherent guest CPUID. Either
/// way leaf 1 OSXSAVE (ECX.27) is patched at answer time to
/// follow guest CR4.OSXSAVE, as Linux
/// `kvm_update_cpuid_runtime` does: the bit means "the OS
/// has enabled XSAVE", not a static feature.
pub fn dispatch_exit_with_cpuid(
    vmcb: &mut Vmcb,
    vcpu: &mut Vcpu,
    in_memslot: &dyn Fn(u64) -> bool,
    cpuid_table: &dyn Fn(u32, u32) -> Option<(u32, u32, u32, u32)>,
) -> Dispatch {
    // Legacy predicate has no writability bit: RAM it names
    // is treated writable for PV registration. Callers with
    // read-only slots use [`dispatch_exit_full`].
    dispatch_exit_full(
        vmcb,
        vcpu,
        &|gpa| {
            if in_memslot(gpa) {
                GpaKind::Ram { writable: true }
            } else {
                GpaKind::Mmio
            }
        },
        cpuid_table,
    )
}

/// What backs a guest-physical address, for NPF
/// classification and paravirt page registration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpaKind {
    Mmio,
    Ram { writable: bool },
}

/// [`dispatch_exit_with_cpuid`] with the full GPA
/// classification: a read-only slot is RAM for NPF
/// purposes but refuses PV page registration, since host
/// production writes the page.
pub fn dispatch_exit_full(
    vmcb: &mut Vmcb,
    vcpu: &mut Vcpu,
    gpa_kind: &dyn Fn(u64) -> GpaKind,
    cpuid_table: &dyn Fn(u32, u32) -> Option<(u32, u32, u32, u32)>,
) -> Dispatch {
    // Dispatch mutates VMCB state the guest resumes with
    // (WRMSR EFER/PAT and other save fields, event
    // injection, interrupt-window clear) without tracking
    // which clean-bit groups it touched. Zero the clean
    // bits up front so the next VMRUN reloads everything
    // instead of trusting stale clean bits; callers that
    // modify the VMCB after dispatch must do the same
    // before re-entry (the KVM backend loop does).
    vmcb.control.clean = 0;
    let exit_code = vmcb.control.exit_code;
    let info1 = vmcb.control.exit_info_1;
    let info2 = vmcb.control.exit_info_2;
    let reason = decode_exit(exit_code);
    // RIP has left the IRET that ends the guest's NMI handler,
    // so it has executed (Linux `svm_complete_interrupts`).
    if vcpu.iret_rip.is_some_and(|rip| rip != vmcb.save.rip) {
        unmask_nmi(vmcb, vcpu);
    }
    // Reinject an undelivered event before handling this
    // exit: the event is older than whatever just exited,
    // and re-entering delivers it at the current RIP,
    // after which the guest re-executes the exiting
    // instruction and it exits again for real handling
    // (IO/MMIO/HLT/CPUID all re-present cleanly; nothing
    // here has consumed them yet). Terminal exits keep
    // the record untouched — the vCPU is not re-entering.
    // A valid record we cannot decode, or an event_inj
    // slot already occupied, surfaces Unhandled rather
    // than dropping either event.
    // An intercepted exception of the guest's own goes
    // before it instead.
    if matches!(reason, ExitReason::Exception(vector::DB | vector::AC)) {
        replace_undelivered(vmcb, vcpu);
    }
    if vmcb.control.exit_int_info & (1 << 31) != 0
        && !matches!(
            reason,
            ExitReason::Shutdown | ExitReason::InvalidGuestState | ExitReason::Init
        )
    {
        let event =
            decode_exit_int_info(vmcb.control.exit_int_info, vmcb.control.exit_int_info_err);
        match event {
            Some(event) if vmcb.control.event_inj & (1 << 31) == 0 => {
                let injected = inject_event(vmcb, event.vector, event.ty, event.error_code);
                debug_assert!(injected);
                vmcb.control.exit_int_info = 0;
                vmcb.control.exit_int_info_err = 0;
                return Dispatch::Reenter;
            }
            _ => return Dispatch::Exit(Exit::Unhandled { reason, exit_code }),
        }
    }
    match reason {
        ExitReason::Hlt | ExitReason::IdleHlt => {
            if !advance_rip(vmcb, vcpu, Some(1)) {
                return Dispatch::Exit(Exit::Unhandled { reason, exit_code });
            }
            vcpu.state = VcpuState::Halted;
            Dispatch::Exit(Exit::Hlt)
        }
        ExitReason::Ioio => {
            let io = decode_ioio(info1, vmcb.save.rax);
            vcpu.pending_io = Some(io);
            Dispatch::Exit(Exit::Io(io))
        }
        ExitReason::Npf => {
            let npf = decode_npf(info1, info2);
            // MMIO is exactly a not-present data access
            // outside every memslot. Anything else is never
            // a device access to decode: inside a slot the
            // NPT should have mapped it; a reserved-bit
            // fault is an NPT encoding bug; an instruction
            // fetch from a hole is not an MMIO read; and a
            // present-bit fault outside every slot means a
            // stale NPT leaf maps a page no slot owns.
            // All fault the vCPU for the VMM to reset,
            // rather than fabricating an MMIO exit.
            if gpa_kind(npf.gpa) != GpaKind::Mmio
                || npf.reserved_bit
                || npf.insn_fetch
                || npf.present
            {
                vcpu.state = VcpuState::Faulted;
                Dispatch::Exit(Exit::NpfInMemslot(npf))
            } else {
                Dispatch::Exit(Exit::Mmio(npf))
            }
        }
        ExitReason::Cpuid => {
            let leaf = vmcb.save.rax as u32;
            let subleaf = vcpu.regs.rcx as u32;
            let (eax, ebx, mut ecx, edx) = match cpuid_table(leaf, subleaf) {
                Some(answer) => answer,
                None => {
                    // SAFETY: CPUID is unprivileged and
                    // defined for every leaf (unknown leaves
                    // return zeros/max).
                    let host = unsafe { cpuid(leaf, subleaf) };
                    filter_cpuid(leaf, subleaf, host)
                }
            };
            if leaf == 1 {
                // OSXSAVE follows guest CR4.OSXSAVE (bit 18)
                // and requires XSAVE (ECX.26) to be claimed.
                if ecx & (1 << 26) != 0 && vmcb.save.cr4 & (1 << 18) != 0 {
                    ecx |= 1 << 27;
                } else {
                    ecx &= !(1 << 27);
                }
            } else if leaf == 7 && subleaf == 0 {
                // RDPID: the guest has RDTSCP for its TSC_AUX.
                ecx &= !(1 << 22);
            }
            vmcb.save.rax = u64::from(eax);
            vcpu.regs.rbx = u64::from(ebx);
            vcpu.regs.rcx = u64::from(ecx);
            vcpu.regs.rdx = u64::from(edx);
            if advance_rip(vmcb, vcpu, Some(2)) {
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        ExitReason::Msr => {
            let write = info1 & 1 != 0;
            if emulate_msr(vmcb, vcpu, write, &|gpa| {
                gpa_kind(gpa) == GpaKind::Ram { writable: true }
            }) {
                // #GP injected: RIP stays on the MSR
                // instruction (see emulate_msr).
                return Dispatch::Reenter;
            }
            if advance_rip(vmcb, vcpu, Some(2)) {
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        ExitReason::Vmmcall if vmcb.save.cpl != 0 => {
            // Hypercalls are the guest kernel's (Linux
            // `kvm_emulate_hypercall`).
            if !advance_rip(vmcb, vcpu, Some(3)) {
                return Dispatch::Exit(Exit::Unhandled { reason, exit_code });
            }
            vmcb.save.rax = hypercall_eperm(long_mode_64(vmcb));
            Dispatch::Reenter
        }
        ExitReason::Vmmcall => {
            let exit = Exit::Hypercall {
                nr: vmcb.save.rax,
                arg0: vcpu.regs.rbx,
                arg1: vcpu.regs.rcx,
                arg2: vcpu.regs.rdx,
                arg3: vcpu.regs.rsi,
            };
            if advance_rip(vmcb, vcpu, Some(3)) {
                Dispatch::Exit(exit)
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        ExitReason::Shutdown => {
            vcpu.state = VcpuState::Shutdown;
            Dispatch::Exit(Exit::Shutdown)
        }
        ExitReason::Intr | ExitReason::Nmi => Dispatch::Exit(Exit::Intr),
        ExitReason::Init => {
            vcpu.state = VcpuState::Shutdown;
            Dispatch::Exit(Exit::Init)
        }
        // The end of the guest's NMI handler. The CPU still has
        // to execute the instruction (Linux `iret_interception`).
        ExitReason::Iret => {
            clear_iret_intercept(vmcb);
            vcpu.iret_rip = Some(vmcb.save.rip);
            Dispatch::Reenter
        }
        ExitReason::Vintr => {
            clear_interrupt_window(vmcb);
            Dispatch::Exit(Exit::InterruptWindow)
        }
        ExitReason::InvalidGuestState => {
            vcpu.state = VcpuState::Faulted;
            Dispatch::Exit(Exit::InvalidGuestState)
        }
        ExitReason::ReadCr(8) => {
            vmcb.save.rax = vcpu.cr8;
            if advance_rip(vmcb, vcpu, None) {
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        ExitReason::WriteCr(8) => {
            // Guest TPR: only the low nibble is meaningful.
            vcpu.cr8 = vmcb.save.rax & 0xF;
            if advance_rip(vmcb, vcpu, None) {
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        ExitReason::Xsetbv => {
            let index = vcpu.regs.rcx as u32;
            let value = (vcpu.regs.rdx << 32) | (vmcb.save.rax & 0xFFFF_FFFF);
            let host_mask = vcpu.xsave.map(|x| x.host_mask).unwrap_or(0b11);
            // Kernel only, index 0 only, and a value this CPU
            // takes, since `run_once` loads it. The exit comes
            // before the CPU's own privilege check.
            if vmcb.save.cpl != 0 || index != 0 || !xcr0_valid(value, host_mask) {
                inject_gp(vmcb);
                // Fault: RIP stays on the XSETBV.
                return Dispatch::Reenter;
            }
            vcpu.guest_xcr0 = value;
            if advance_rip(vmcb, vcpu, Some(3)) {
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        ExitReason::Rdtscp => {
            let tsc = crate::x86_64::tsc::rdtsc();
            vmcb.save.rax = tsc & 0xFFFF_FFFF;
            vcpu.regs.rdx = tsc >> 32;
            vcpu.regs.rcx = u64::from(vcpu.tsc_aux);
            if advance_rip(vmcb, vcpu, Some(3)) {
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        ExitReason::Rdpmc => {
            // No guest PMU exists, so every counter index
            // is invalid: #GP(0), RIP on the RDPMC. (With a
            // PMU this becomes counter emulation; the cap
            // story stays honest until then.)
            inject_gp(vmcb);
            Dispatch::Reenter
        }
        ExitReason::Icebp => {
            // INT1 is a trap: #DB with the saved RIP after
            // the one-byte instruction. Inject first so a
            // refused injection (event already pending)
            // surfaces Unhandled with RIP unmoved instead
            // of losing the #DB.
            if inject_event(vmcb, 1, EventType::Exception, None) {
                let _ = advance_rip(vmcb, vcpu, Some(1));
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        // The guest's own exceptions, intercepted only so that
        // their delivery never outlasts a host interrupt (see
        // `default_intercepts`). For #DB the VMCB already holds
        // the DR6 and DR7 its handler is to see (APM "#DB
        // (Debug)").
        ExitReason::Exception(vec @ (vector::DB | vector::AC)) => {
            let error_code = (vec == vector::AC).then_some(0);
            if inject_event(vmcb, vec, EventType::Exception, error_code) {
                Dispatch::Reenter
            } else {
                Dispatch::Exit(Exit::Unhandled { reason, exit_code })
            }
        }
        // The host's, and `run_once` has raised it there again.
        ExitReason::Exception(vector::MC) => Dispatch::Reenter,
        // Nested-off SVM instructions, debug/perf/cache
        // instructions the guest has no business executing:
        // #UD, exactly as if the feature were absent. RIP
        // stays on the faulting instruction — the #UD
        // handler's saved RIP is architectural, and
        // advancing here would make its IRET resume after
        // an instruction that never executed (and hide the
        // fault site from the guest).
        ExitReason::Vmrun
        | ExitReason::Vmload
        | ExitReason::Vmsave
        | ExitReason::Stgi
        | ExitReason::Clgi
        | ExitReason::Skinit
        | ExitReason::InvLpga
        | ExitReason::Invd
        | ExitReason::Rdpru
        | ExitReason::ReadDr(_)
        | ExitReason::WriteDr(_)
        | ExitReason::Invlpg
        | ExitReason::Invpcid
        | ExitReason::Monitor
        | ExitReason::Mwait
        | ExitReason::MwaitCond
        | ExitReason::Wbinvd => {
            inject_ud(vmcb);
            Dispatch::Reenter
        }
        _ => Dispatch::Exit(Exit::Unhandled { reason, exit_code }),
    }
}

/// Hand-rolled P1 payload: write `NARF\n` to the serial port
/// (each OUT exits to the host), VMMCALL with the magic in
/// EAX, HLT, and a spin if ever resumed. Position
/// independent; expects flat long-mode segments and a stack.
pub const PAYLOAD_MAGIC: u64 = 0x4E41_5246;
pub const PAYLOAD_SERIAL_PORT: u16 = 0x3F8;
pub const PAYLOAD_BYTES: &[u8] = &[
    0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x3f8
    0xB0, b'N', 0xEE, // mov al, 'N'; out dx, al
    0xB0, b'A', 0xEE, // mov al, 'A'; out dx, al
    0xB0, b'R', 0xEE, // mov al, 'R'; out dx, al
    0xB0, b'F', 0xEE, // mov al, 'F'; out dx, al
    0xB0, b'\n', 0xEE, // mov al, '\n'; out dx, al
    0xB8, 0x46, 0x52, 0x41, 0x4E, // mov eax, PAYLOAD_MAGIC
    0x0F, 0x01, 0xD9, // vmmcall
    0xF4, // hlt
    0xEB, 0xFE, // jmp $
];

// ── Fixtures ───────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use crate::x86_64::cpuid::linear_address_bits;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_svm_decode_caps_fixture() -> TestResult {
        // Synthetic Zen-class snapshot: SVM present, revision
        // 1, 512 ASIDs, NP+LBR+SVML+NRIPS+TscRate+VmcbClean+
        // FlushByAsid+DecodeAssists+PauseFilter+AVIC+VGIF.
        let edx = (1 << 0)
            | (1 << 1)
            | (1 << 2)
            | (1 << 3)
            | (1 << 4)
            | (1 << 5)
            | (1 << 6)
            | (1 << 7)
            | (1 << 10)
            | (1 << 13)
            | (1 << 16);
        let c = decode_caps(1 << 2, Some((1, 512, edx)), 0, 0);
        assert!(c.supported && !c.disabled && !c.locked);
        assert!(!c.efer_svme);
        assert_eq!(c.revision, 1);
        assert_eq!(c.n_asids, 512);
        assert!(c.np && c.lbr_virt && c.svm_lock && c.nrip_save);
        assert!(c.tsc_rate_msr && c.vmcb_clean && c.flush_by_asid);
        assert!(c.decode_assists && c.pause_filter && c.avic);
        assert!(c.vgif && !c.gmet && !c.x2avic && !c.vnmi);
        assert_eq!(c.features_edx, edx);

        // No SVM bit: everything defaults, MSRs ignored.
        let c = decode_caps(0, Some((1, 512, edx)), u64::MAX, u64::MAX);
        assert_eq!(c, SvmCaps::default());

        // SVM present but leaf A unreachable: supported +
        // VM_CR/EFER state still decode, features stay zero.
        let c = decode_caps(1 << 2, None, VM_CR_SVMDIS | VM_CR_SVM_LOCK, EFER_SVME);
        assert!(c.supported && c.disabled && c.locked && c.efer_svme);
        assert_eq!(c.n_asids, 0);
        assert_eq!(c.features_edx, 0);
        TestResult::Pass
    }

    fn smoke_svm_vmcb_layout_fixture() -> TestResult {
        // Runtime echo of the compile-time offset asserts,
        // plus field write/read-back through the packed
        // struct the way a VMCB builder would use it.
        let mut vmcb = Vmcb::zeroed();
        assert_eq!(core::mem::size_of::<Vmcb>(), 4096);
        vmcb.control.guest_asid = 7;
        vmcb.control.exit_code = 0x400;
        vmcb.control.nested_cr3 = 0x10_0000;
        vmcb.control.misc_ctl = misc_ctl::NP_ENABLE;
        vmcb.save.rip = 0xFFFF_8000_0000_1000;
        vmcb.save.rsp = 0x7FFF_F000;
        vmcb.save.cs.selector = 0x10;
        // Copy out of the packed struct before comparing.
        let asid = vmcb.control.guest_asid;
        let exit = vmcb.control.exit_code;
        let ncr3 = vmcb.control.nested_cr3;
        let rip = vmcb.save.rip;
        let sel = vmcb.save.cs.selector;
        assert_eq!(asid, 7);
        assert_eq!(decode_exit(exit), ExitReason::Npf);
        assert_eq!(ncr3, 0x10_0000);
        assert_eq!(rip, 0xFFFF_8000_0000_1000);
        assert_eq!(sel, 0x10);
        TestResult::Pass
    }

    fn smoke_svm_intercept_fixture() -> TestResult {
        let mut w = [0u32; 6];
        assert!(intercept::set(&mut w, intercept::CPUID));
        assert!(intercept::set(&mut w, intercept::MSR_PROT));
        assert!(intercept::set(&mut w, intercept::EXCEPTION_BASE + 14));
        assert!(intercept::set(&mut w, intercept::CR3_WRITE));
        // CPUID=114 -> word 3 bit 18; MSR_PROT=124 -> word 3
        // bit 28; #PF vector 14 -> word 2 bit 14; CR3 write
        // -> word 0 bit 19.
        assert_eq!(w[3], (1 << 18) | (1 << 28));
        assert_eq!(w[2], 1 << 14);
        assert_eq!(w[0], 1 << 19);
        assert!(intercept::is_set(&w, intercept::CPUID));
        assert!(!intercept::is_set(&w, intercept::HLT));
        assert!(intercept::clear(&mut w, intercept::CPUID));
        assert!(!intercept::is_set(&w, intercept::CPUID));
        // Out of the six words: rejected, no panic.
        assert!(!intercept::set(&mut w, 192));
        assert!(!intercept::clear(&mut w, u32::MAX));
        assert!(!intercept::is_set(&w, 192));
        TestResult::Pass
    }

    fn smoke_svm_exit_decode_fixture() -> TestResult {
        assert_eq!(decode_exit(0x000), ExitReason::ReadCr(0));
        assert_eq!(decode_exit(0x013), ExitReason::WriteCr(3));
        assert_eq!(decode_exit(0x027), ExitReason::ReadDr(7));
        assert_eq!(decode_exit(0x030), ExitReason::WriteDr(0));
        // #PF is vector 14 -> 0x40 + 14.
        assert_eq!(decode_exit(0x04E), ExitReason::Exception(14));
        assert_eq!(decode_exit(0x060), ExitReason::Intr);
        assert_eq!(decode_exit(0x072), ExitReason::Cpuid);
        assert_eq!(decode_exit(0x078), ExitReason::Hlt);
        assert_eq!(decode_exit(0x07B), ExitReason::Ioio);
        assert_eq!(decode_exit(0x07C), ExitReason::Msr);
        assert_eq!(decode_exit(0x07F), ExitReason::Shutdown);
        assert_eq!(decode_exit(0x081), ExitReason::Vmmcall);
        assert_eq!(decode_exit(0x094), ExitReason::CrWriteTrap(4));
        assert_eq!(decode_exit(0x06F), ExitReason::Rdpmc);
        assert_eq!(decode_exit(0x076), ExitReason::Invd);
        assert_eq!(decode_exit(0x07A), ExitReason::InvLpga);
        assert_eq!(decode_exit(0x07E), ExitReason::FerrFreeze);
        assert_eq!(decode_exit(0x088), ExitReason::Icebp);
        assert_eq!(decode_exit(0x08C), ExitReason::MwaitCond);
        assert_eq!(decode_exit(0x08E), ExitReason::Rdpru);
        assert_eq!(decode_exit(0x400), ExitReason::Npf);
        assert_eq!(decode_exit(0x403), ExitReason::Vmgexit);
        assert_eq!(decode_exit(u64::MAX), ExitReason::InvalidGuestState);
        // Unassigned codes survive verbatim.
        assert_eq!(decode_exit(0x0A0), ExitReason::Unknown(0x0A0));
        assert_eq!(decode_exit(0x1234), ExitReason::Unknown(0x1234));
        // Default intercepts: RDPRU/INVLPGB contained,
        // EFER writes reach MSR dispatch (no trap exit).
        let w = default_intercepts();
        assert!(intercept::is_set(&w, intercept::RDPRU));
        assert!(intercept::is_set(&w, intercept::INVLPGB));
        assert!(intercept::is_set(&w, intercept::INVPCID));
        // Feature intercepts stay clear without the caps,
        // and set with them (#3542 word-5 gate).
        assert!(!intercept::is_set(&w, intercept::BUSLOCK));
        assert!(!intercept::is_set(&w, intercept::IDLE_HLT));
        let gated = default_intercepts_for(&SvmCaps {
            bus_lock_threshold: true,
            idle_hlt: true,
            ..SvmCaps::default()
        });
        assert!(intercept::is_set(&gated, intercept::BUSLOCK));
        assert!(intercept::is_set(&gated, intercept::IDLE_HLT));
        assert_eq!(decode_exit(0x0A2), ExitReason::Invpcid);
        assert_eq!(decode_exit(0x0A5), ExitReason::BusLock);
        assert_eq!(decode_exit(0x0A6), ExitReason::IdleHlt);
        assert!(intercept::is_set(&w, intercept::MSR_PROT));
        assert!(!intercept::is_set(&w, intercept::TRAP_EFER_WRITE));
        assert_eq!(ExitReason::Npf.name(), "npf");
        assert_eq!(ExitReason::InvalidGuestState.name(), "invalid_guest_state");
        TestResult::Pass
    }

    fn smoke_svm_asid_allocator_fixture() -> TestResult {
        // 130 ASIDs in a 4-word (256-slot) bitmap: hardware
        // limit caps allocation, host ASID 0 never handed out.
        let mut a = AsidAllocator::<4>::new(130);
        assert_eq!(a.capacity(), 129);
        assert!(a.is_allocated(0));
        assert_eq!(a.alloc(), Some(1));
        assert_eq!(a.alloc(), Some(2));
        assert!(a.free(1));
        assert!(!a.free(1)); // double free
        assert!(!a.free(0)); // host ASID
        assert!(!a.free(130)); // at hardware limit
        assert_eq!(a.alloc(), Some(1)); // lowest-first reuse
        assert_eq!(a.allocated_count(), 2);

        // Recycling is reported and decides the entry flush:
        // fresh ASID needs none, recycled flushes by ASID
        // when supported and flush-all otherwise.
        let mut r = AsidAllocator::<1>::new(4);
        let first = r.alloc_grant().unwrap();
        assert_eq!(first.asid, 1);
        assert!(!first.recycled);
        assert_eq!(first.tlb_ctl(true), tlb_ctl::DO_NOTHING);
        assert_eq!(first.tlb_ctl(false), tlb_ctl::DO_NOTHING);
        assert!(r.free(first.asid));
        let recycled = r.alloc_grant().unwrap();
        assert_eq!(recycled.asid, 1);
        assert!(recycled.recycled);
        assert_eq!(recycled.tlb_ctl(true), tlb_ctl::FLUSH_ASID);
        assert_eq!(recycled.tlb_ctl(false), tlb_ctl::FLUSH_ALL_ASID);
        // A never-used neighbour is still fresh.
        let neighbour = r.alloc_grant().unwrap();
        assert_eq!(neighbour.asid, 2);
        assert!(!neighbour.recycled);

        // Exhaustion respects the partial final word.
        let mut b = AsidAllocator::<2>::new(65);
        for want in 1..65u32 {
            assert_eq!(b.alloc(), Some(want));
        }
        assert_eq!(b.alloc(), None);
        assert_eq!(b.allocated_count(), 64);

        // Degenerate hardware reports allocate nothing.
        let mut c = AsidAllocator::<1>::new(1);
        assert_eq!(c.capacity(), 0);
        assert_eq!(c.alloc(), None);
        let mut d = AsidAllocator::<1>::new(0);
        assert_eq!(d.alloc(), None);
        TestResult::Pass
    }

    fn smoke_svm_enable_plan_fixture() -> TestResult {
        let base = SvmCaps {
            supported: true,
            revision: 1,
            n_asids: 512,
            np: true,
            ..SvmCaps::default()
        };
        // Happy path: clear SVMDIS not needed, set SVME.
        let plan = plan_enable(&base, Some(0x20_0000)).unwrap();
        assert!(!plan.clear_svmdis && plan.set_efer_svme);
        assert_eq!(plan.hsave_pa, 0x20_0000);

        // Disabled but unlocked: plan clears SVMDIS first.
        let c = SvmCaps {
            disabled: true,
            ..base
        };
        assert!(plan_enable(&c, Some(0x20_0000)).unwrap().clear_svmdis);

        // Disabled and locked: firmware veto.
        let c = SvmCaps {
            disabled: true,
            locked: true,
            ..base
        };
        assert_eq!(
            plan_enable(&c, Some(0x20_0000)),
            Err(EnableError::DisabledAndLocked)
        );

        // No SVM at all.
        assert_eq!(
            plan_enable(&SvmCaps::default(), Some(0x20_0000)),
            Err(EnableError::NotSupported)
        );

        // HSAVE validation.
        assert_eq!(plan_enable(&base, None), Err(EnableError::HsaveMissing));
        assert_eq!(
            plan_enable(&base, Some(0)),
            Err(EnableError::HsaveMisaligned(0))
        );
        assert_eq!(
            plan_enable(&base, Some(0x20_0800)),
            Err(EnableError::HsaveMisaligned(0x20_0800))
        );

        // Already enabled: plan does not re-set SVME.
        let c = SvmCaps {
            efer_svme: true,
            ..base
        };
        assert!(!plan_enable(&c, Some(0x20_0000)).unwrap().set_efer_svme);
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_decode_caps_fixture);
    kernel_test_in!("arch/svm", smoke_svm_vmcb_layout_fixture);
    kernel_test_in!("arch/svm", smoke_svm_intercept_fixture);
    kernel_test_in!("arch/svm", smoke_svm_exit_decode_fixture);
    kernel_test_in!("arch/svm", smoke_svm_asid_allocator_fixture);

    fn exec_caps() -> SvmCaps {
        SvmCaps {
            supported: true,
            revision: 1,
            n_asids: 512,
            np: true,
            nrip_save: true,
            decode_assists: true,
            ..SvmCaps::default()
        }
    }

    fn exec_vmcb() -> (Vmcb, Vcpu, Memslot) {
        let caps = exec_caps();
        let npt = NptRoot::new(0x20_0000).unwrap();
        let cfg = GuestConfig {
            asid: 1,
            entry_rip: 0x4000,
            entry_rsp: 0x1_0000,
            entry_rax: 0,
            cr3_gpa: 0,
            iopm_pa: 0x30_0000,
            msrpm_pa: 0x31_0000,
            npt: Some(npt),
            tsc_offset: 0,
            pause_filter_thresh: 0,
        };
        let mut vmcb = Vmcb::zeroed();
        build_vmcb(&mut vmcb, &caps, &cfg).unwrap();
        let vcpu = Vcpu::new(0x40_0000, 0x41_0000, &caps, None).unwrap();
        let slot = Memslot {
            gpa_base: 0,
            size: 0x1_0000,
            npt,
        };
        (vmcb, vcpu, slot)
    }

    fn smoke_svm_build_vmcb_fixture() -> TestResult {
        let (vmcb, _vcpu, _slot) = exec_vmcb();
        let ctl = &vmcb.control;
        let asid = ctl.guest_asid;
        let misc = ctl.misc_ctl;
        let ncr3 = ctl.nested_cr3;
        let int_ctl_v = ctl.int_ctl;
        let tlb = ctl.tlb_ctl;
        assert_eq!(asid, 1);
        assert_eq!(misc, misc_ctl::NP_ENABLE);
        assert_eq!(ncr3, 0x20_0000);
        // The guest's IF never governs physical interrupts.
        assert_eq!(int_ctl_v, int_ctl::V_GIF | int_ctl::V_INTR_MASKING);
        assert_eq!(tlb, tlb_ctl::FLUSH_ALL_ASID);
        // Nested off + default-deny intercepts are set;
        // ordinary execution intercepts are not.
        let w = ctl.intercepts;
        for bit in [
            intercept::HLT,
            intercept::IOIO_PROT,
            intercept::MSR_PROT,
            intercept::CPUID,
            intercept::VMRUN,
            intercept::VMMCALL,
            intercept::SHUTDOWN,
            intercept::INTR,
            intercept::CR8_WRITE,
            intercept::DR7_WRITE,
            intercept::EXCEPTION_BASE + 1,
            intercept::EXCEPTION_BASE + 17,
            intercept::EXCEPTION_BASE + 18,
        ] {
            assert!(intercept::is_set(&w, bit), "bit {bit}");
        }
        for bit in [
            intercept::CR3_WRITE,
            intercept::RDTSC,
            intercept::PAUSE,
            intercept::SMI,
            intercept::VINTR,
        ] {
            assert!(!intercept::is_set(&w, bit), "bit {bit}");
        }
        let save = &vmcb.save;
        let (efer, cr0, cr4, rip, rsp, cpl) =
            (save.efer, save.cr0, save.cr4, save.rip, save.rsp, save.cpl);
        assert_eq!(efer, GUEST_EFER_LONG_MODE);
        assert_eq!(cr0, GUEST_CR0_LONG_MODE);
        assert_eq!(cr4, GUEST_CR4_LONG_MODE);
        assert_eq!(rip, 0x4000);
        assert_eq!(rsp, 0x1_0000);
        assert_eq!(cpl, 0);
        let cs_attrib = save.cs.attrib;
        let ds_attrib = save.ds.attrib;
        let tr_attrib = save.tr.attrib;
        assert_eq!(cs_attrib, seg_attrib::CODE64);
        assert_eq!(ds_attrib, seg_attrib::DATA);
        assert_eq!(tr_attrib, seg_attrib::TSS_BUSY);

        // Validation: every bad input is refused by name.
        let caps = exec_caps();
        let mut bad = GuestConfig {
            asid: 0,
            entry_rip: 0,
            entry_rsp: 0,
            entry_rax: 0,
            cr3_gpa: 0,
            iopm_pa: 0x30_0000,
            msrpm_pa: 0x31_0000,
            npt: Some(NptRoot::new(0x20_0000).unwrap()),
            tsc_offset: 0,
            pause_filter_thresh: 0,
        };
        let mut v = Vmcb::zeroed();
        assert_eq!(build_vmcb(&mut v, &caps, &bad), Err(BuildError::AsidZero));
        bad.asid = 512;
        assert!(matches!(
            build_vmcb(&mut v, &caps, &bad),
            Err(BuildError::AsidOutOfRange { .. })
        ));
        bad.asid = 1;
        bad.iopm_pa = 0x30_0800;
        assert!(matches!(
            build_vmcb(&mut v, &caps, &bad),
            Err(BuildError::IopmMisaligned(_))
        ));
        bad.iopm_pa = 0x30_0000;
        bad.npt = None;
        assert_eq!(
            build_vmcb(&mut v, &caps, &bad),
            Err(BuildError::NptRequired)
        );
        let no_np = SvmCaps { np: false, ..caps };
        bad.npt = Some(NptRoot::new(0x20_0000).unwrap());
        assert_eq!(
            build_vmcb(&mut v, &no_np, &bad),
            Err(BuildError::NpUnsupported)
        );
        assert!(NptRoot::new(0).is_err());
        assert!(NptRoot::new(0x1234).is_err());

        // PAUSE filter: threshold without the CPUID feature
        // refuses by name; with it, PAUSE intercepts and the
        // threshold/count program; zero leaves PAUSE alone.
        bad.npt = Some(NptRoot::new(0x20_0000).unwrap());
        bad.pause_filter_thresh = 128;
        assert_eq!(
            build_vmcb(&mut v, &caps, &bad),
            Err(BuildError::PauseFilterUnsupported)
        );
        let pf_caps = SvmCaps {
            pause_filter: true,
            ..caps
        };
        build_vmcb(&mut v, &pf_caps, &bad).unwrap();
        let intercepts = v.control.intercepts;
        assert!(intercept::is_set(&intercepts, intercept::PAUSE));
        let pause_filter_thresh = v.control.pause_filter_thresh;
        assert_eq!(pause_filter_thresh, 128);
        let pause_filter_count = v.control.pause_filter_count;
        assert_eq!(pause_filter_count, 0);
        TestResult::Pass
    }

    fn smoke_svm_bitmaps_fixture() -> TestResult {
        let mut iopm = [0u8; IOPM_SIZE];
        init_iopm_deny_all(&mut iopm);
        assert!(iopm.iter().all(|b| *b == 0xFF));
        let (byte, bit) = iopm_bit(PAYLOAD_SERIAL_PORT);
        assert_eq!(byte, 0x3F8 / 8);
        assert_eq!(bit, 1);
        assert_eq!(iopm_bit(0xFFFF), (8191, 0x80));

        let mut msrpm = [0u8; MSRPM_SIZE];
        init_msrpm_deny_all(&mut msrpm);
        assert!(msrpm.iter().all(|b| *b == 0xFF));
        // EFER is in the second range; read/write are
        // adjacent bits in the same u32.
        let (word_r, mask_r) = msrpm_bit(guest_msr::EFER, false).unwrap();
        let (word_w, mask_w) = msrpm_bit(guest_msr::EFER, true).unwrap();
        assert_eq!(word_r, word_w);
        assert_eq!(mask_w, mask_r << 1);
        // Range bases: MSR 0 at word 0, 0xC000_0000 at byte
        // 0x800 (word 0x200), 0xC001_0000 at byte 0x1000.
        assert_eq!(msrpm_bit(0, false), Some((0, 1)));
        assert_eq!(msrpm_bit(0xC000_0000, false), Some((0x200, 1)));
        assert_eq!(msrpm_bit(0xC001_0000, true), Some((0x400, 2)));
        // Outside every range: always exits, no bitmap bit.
        assert_eq!(msrpm_bit(0x0000_2000, false), None);
        assert_eq!(msrpm_bit(0xC002_0000, false), None);
        assert_eq!(msrpm_bit(0xDEAD_BEEF, true), None);
        TestResult::Pass
    }

    fn smoke_svm_cpuid_filter_fixture() -> TestResult {
        let host = (0x00A2_0F12, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF);
        let (eax, ebx, ecx, edx) = filter_cpuid(0, 0, host);
        assert_eq!(eax, 7);
        assert_eq!((ebx, ecx, edx), (0x6874_7541, 0x444D_4163, 0x6974_6E65));
        let (_, ebx, ecx, edx) = filter_cpuid(1, 0, host);
        assert_eq!(ebx, 0);
        assert_ne!(ecx & (1 << 31), 0, "hypervisor bit set");
        assert_eq!(ecx & (1 << 5), 0, "VMX hidden");
        assert_eq!(edx & (1 << 28), 0, "HTT hidden");
        assert_ne!(edx & (1 << 25), 0, "SSE kept");
        // SVM leaf and SVM feature bit are hidden (nested off).
        assert_eq!(filter_cpuid(0x8000_000A, 0, host), (0, 0, 0, 0));
        let (_, _, ecx, edx) = filter_cpuid(0x8000_0001, 0, host);
        assert_eq!(ecx & (1 << 2), 0, "SVM hidden");
        assert_ne!(edx & (1 << 29), 0, "LM kept");
        assert_ne!(edx & (1 << 20), 0, "NX kept");
        let (eax, ebx, ecx, _) = filter_cpuid(0x8000_0008, 0, host);
        assert_eq!(eax, 0x0F12);
        assert_eq!(ecx, 0, "one vCPU");
        // Exactly the honoured speculation bits survive.
        assert_eq!(ebx, (1 << 12) | (1 << 14) | (1 << 15) | (1 << 24));
        // Hypervisor leaves: KVM signature, features leaf
        // claiming kvmclock (both generations) + steal.
        let (eax, ebx, ecx, edx) = filter_cpuid(0x4000_0000, 0, host);
        assert_eq!(eax, 0x4000_0001);
        assert_eq!(ebx, u32::from_le_bytes(*b"KVMK"));
        assert_eq!(ecx, u32::from_le_bytes(*b"VMKV"));
        assert_eq!(edx, u32::from_le_bytes(*b"M\0\0\0"));
        assert_eq!(filter_cpuid(0x4000_0001, 0, host), (0x1aa9, 0, 0, 0));
        assert_eq!(filter_cpuid(0x1234_5678, 0, host), (0, 0, 0, 0));
        TestResult::Pass
    }

    fn smoke_svm_exit_dispatch_fixture() -> TestResult {
        let (mut vmcb, mut vcpu, slot) = exec_vmcb();

        // IO out: serial byte, then complete advances by NRIP.
        vmcb.control.exit_code = 0x07B;
        vmcb.control.exit_info_1 = (0x3F8 << 16) | (1 << 4); // out, size 1
        vmcb.control.next_rip = 0x4007;
        vmcb.save.rax = u64::from(b'N') | 0xFFFF_0000;
        match dispatch_exit(&mut vmcb, &mut vcpu, &slot) {
            Dispatch::Exit(Exit::Io(io)) => {
                assert_eq!(io.port, 0x3F8);
                assert_eq!(io.direction, IoDirection::Out);
                assert_eq!(io.size, 1);
                assert_eq!(io.value, u32::from(b'N'));
            }
            other => panic!("io dispatch: {other:?}"),
        }
        assert!(complete_io(&mut vmcb, &mut vcpu, 0));
        let rip = vmcb.save.rip;
        assert_eq!(rip, 0x4007);
        assert!(!complete_io(&mut vmcb, &mut vcpu, 0));

        // IO in: byte merge preserves upper RAX bits.
        vmcb.control.exit_info_1 = (0x3FD << 16) | (1 << 4) | 1;
        vmcb.control.next_rip = 0x400B;
        vmcb.save.rax = 0xDEAD_BE00;
        assert!(matches!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::Io(_))
        ));
        assert!(complete_io(&mut vmcb, &mut vcpu, 0x60));
        let rax = vmcb.save.rax;
        assert_eq!(rax, 0xDEAD_BE60);

        // CPUID: filtered, RIP += 2 without NRIP help.
        vmcb.control.exit_code = 0x072;
        vmcb.control.next_rip = 0;
        vmcb.control.insn_len = 0;
        vmcb.save.rip = 0x5000;
        vmcb.save.rax = 0x8000_000A;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let rax = vmcb.save.rax;
        let rip = vmcb.save.rip;
        assert_eq!(rax, 0);
        assert_eq!(rip, 0x5002);

        // CPUID with an installed table: the table answer
        // wins over the policy filter, and leaf 1 OSXSAVE
        // follows guest CR4.OSXSAVE either way.
        let table = |leaf: u32, _subleaf: u32| match leaf {
            1 => Some((0x1234, 0, (1 << 26) | (1 << 27), 0)),
            7 => Some((0, 0, (1 << 22) | (1 << 8), 0)),
            _ => None,
        };
        vmcb.control.exit_code = 0x072;
        vmcb.save.rip = 0x6000;
        vmcb.save.rax = 1;
        vcpu.regs.rcx = 0;
        vmcb.save.cr4 &= !(1 << 18);
        assert_eq!(
            dispatch_exit_with_cpuid(&mut vmcb, &mut vcpu, &|gpa| slot.contains(gpa), &table),
            Dispatch::Reenter
        );
        let rax = vmcb.save.rax;
        assert_eq!(rax, 0x1234, "table answer, not host filter");
        assert_eq!(
            vcpu.regs.rcx & (1 << 27),
            0,
            "OSXSAVE clear: CR4.OSXSAVE off"
        );
        vmcb.save.rip = 0x6000;
        vmcb.save.rax = 1;
        vcpu.regs.rcx = 0;
        vmcb.save.cr4 |= 1 << 18;
        assert_eq!(
            dispatch_exit_with_cpuid(&mut vmcb, &mut vcpu, &|gpa| slot.contains(gpa), &table),
            Dispatch::Reenter
        );
        assert_ne!(vcpu.regs.rcx & (1 << 27), 0, "OSXSAVE set: CR4.OSXSAVE on");
        vmcb.save.rip = 0x6000;
        vmcb.save.rax = 7;
        vcpu.regs.rcx = 0;
        assert_eq!(
            dispatch_exit_with_cpuid(&mut vmcb, &mut vcpu, &|gpa| slot.contains(gpa), &table),
            Dispatch::Reenter
        );
        assert_eq!(vcpu.regs.rcx, 1 << 8, "no RDPID, whatever the table says");

        // MSR allowlist: read EFER; denied MSR injects #GP.
        vmcb.control.exit_code = 0x07C;
        vmcb.control.exit_info_1 = 0; // read
        vcpu.regs.rcx = u64::from(guest_msr::EFER);
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let rax = vmcb.save.rax;
        assert_eq!(rax, GUEST_EFER_LONG_MODE & 0xFFFF_FFFF);
        vcpu.regs.rcx = 0xC001_0114; // VM_CR: host state, denied
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let inj = vmcb.control.event_inj;
        assert_eq!(inj, 13 | (3 << 8) | (1 << 11) | (1 << 31));
        let err = vmcb.control.event_inj_err;
        assert_eq!(err, 0);
        // A second injection refuses to overwrite the first.
        assert!(!inject_ud(&mut vmcb));
        vmcb.control.event_inj = 0;

        // MSR write: FS_BASE canonical accepted, wild refused.
        // Dispatch dirties the VMCB: clean bits must not
        // survive it, or the next VMRUN may skip reloading
        // the save state dispatch just changed.
        vmcb.control.clean = u32::MAX;
        vmcb.control.exit_info_1 = 1; // write
        vcpu.regs.rcx = u64::from(guest_msr::FS_BASE);
        vmcb.save.rax = 0x1000;
        vcpu.regs.rdx = 0x7FFF;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let base = vmcb.save.fs.base;
        assert_eq!(base, 0x7FFF_0000_1000);
        let clean = vmcb.control.clean;
        assert_eq!(clean, 0, "dispatch must clear VMCB clean bits");
        vmcb.save.rax = 0;
        vcpu.regs.rdx = 0x8000_0000; // non-canonical
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let inj = vmcb.control.event_inj;
        assert_eq!(inj & 0xFF, 13);
        vmcb.control.event_inj = 0;

        // PV MSRs (#4155): registration inside the slot is
        // stored and reads back; a page outside RAM, an
        // unaligned page, and a page straddling the slot end
        // all #GP and store nothing; disabling always works.
        vmcb.control.exit_info_1 = 1; // write
        vcpu.regs.rcx = u64::from(guest_msr::KVM_SYSTEM_TIME_NEW);
        vmcb.save.rax = 0x8001;
        vcpu.regs.rdx = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vcpu.pv_msrs.system_time_new, 0x8001);
        let inj = vmcb.control.event_inj;
        assert_eq!(inj, 0);
        vmcb.control.exit_info_1 = 0; // read back
        vmcb.save.rax = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vmcb.save.rax & 0xFFFF_FFFF, 0x8001);
        vmcb.control.exit_info_1 = 1;
        for bad in [0x1_0001u64, 0x8101] {
            vmcb.save.rax = bad;
            vcpu.regs.rdx = 0;
            assert_eq!(
                dispatch_exit(&mut vmcb, &mut vcpu, &slot),
                Dispatch::Reenter
            );
            let inj = vmcb.control.event_inj;
            assert_eq!(inj & 0xFF, 13, "bad PV GPA {bad:#x}");
            vmcb.control.event_inj = 0;
            assert_eq!(vcpu.pv_msrs.system_time_new, 0x8001);
        }
        // POLL_CONTROL (#4171): 1 disables halt polling
        // (already the host behaviour), reads back, 0
        // re-allows it, reserved bits #GP and store
        // nothing.
        vcpu.regs.rcx = u64::from(guest_msr::KVM_POLL_CONTROL);
        vmcb.save.rax = 1;
        vcpu.regs.rdx = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vcpu.pv_msrs.poll_control, 1);
        let inj = vmcb.control.event_inj;
        assert_eq!(inj, 0);
        vmcb.control.exit_info_1 = 0; // read back
        vmcb.save.rax = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vmcb.save.rax & 0xFFFF_FFFF, 1);
        vmcb.control.exit_info_1 = 1;
        vmcb.save.rax = 2; // reserved bit
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vmcb.control.event_inj & 0xFF, 13);
        vmcb.control.event_inj = 0;
        assert_eq!(vcpu.pv_msrs.poll_control, 1);
        vmcb.save.rax = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vcpu.pv_msrs.poll_control, 0);

        vcpu.regs.rcx = u64::from(guest_msr::KVM_STEAL_TIME);
        vmcb.save.rax = 0x9001;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vcpu.pv_msrs.steal_time, 0x9001);
        vmcb.save.rax = 0; // disable
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!(vcpu.pv_msrs.steal_time, 0);

        // VMMCALL hypercall exit.
        vmcb.control.exit_code = 0x081;
        vmcb.save.rip = 0x6000;
        vmcb.save.rax = PAYLOAD_MAGIC;
        vcpu.regs.rbx = 7;
        match dispatch_exit(&mut vmcb, &mut vcpu, &slot) {
            Dispatch::Exit(Exit::Hypercall { nr, arg0, .. }) => {
                assert_eq!(nr, PAYLOAD_MAGIC);
                assert_eq!(arg0, 7);
            }
            other => panic!("hypercall dispatch: {other:?}"),
        }
        let rip = vmcb.save.rip;
        assert_eq!(rip, 0x6003);

        // NPF inside the slot faults; outside is MMIO.
        vmcb.control.exit_code = 0x400;
        vmcb.control.exit_info_1 = 0b110; // write, user, not present
        vmcb.control.exit_info_2 = 0x8000;
        match dispatch_exit(&mut vmcb, &mut vcpu, &slot) {
            Dispatch::Exit(Exit::NpfInMemslot(npf)) => {
                assert_eq!(npf.gpa, 0x8000);
                assert!(npf.write && npf.user && !npf.present);
            }
            other => panic!("npf dispatch: {other:?}"),
        }
        assert_eq!(vcpu.state, VcpuState::Faulted);
        vcpu.state = VcpuState::Ready;
        vmcb.control.exit_info_2 = 0xFED0_0000;
        assert!(matches!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::Mmio(_))
        ));

        // Interrupt window: request sets VINTR+V_IRQ, the
        // Vintr exit clears both.
        request_interrupt_window(&mut vmcb);
        let w = vmcb.control.intercepts;
        assert!(intercept::is_set(&w, intercept::VINTR));
        let ctl = vmcb.control.int_ctl;
        assert_ne!(ctl & int_ctl::V_IRQ, 0);
        vmcb.control.exit_code = 0x064;
        vmcb.control.clean = u32::MAX;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::InterruptWindow)
        );
        let clean = vmcb.control.clean;
        assert_eq!(clean, 0, "window clear must clear clean bits");
        let w = vmcb.control.intercepts;
        assert!(!intercept::is_set(&w, intercept::VINTR));
        let ctl = vmcb.control.int_ctl;
        assert_eq!(ctl & int_ctl::V_IRQ, 0);

        // Nested-off VMRUN injects #UD with RIP left on the
        // faulting instruction, NRIP notwithstanding.
        vmcb.control.exit_code = 0x080;
        vmcb.save.rip = 0x7000;
        vmcb.control.next_rip = 0x7003;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let inj = vmcb.control.event_inj;
        assert_eq!(inj & 0xFF, 6);
        let rip = vmcb.save.rip;
        assert_eq!(rip, 0x7000, "#UD saved RIP is the fault site");
        vmcb.control.event_inj = 0;

        // Denied MSR #GP likewise leaves RIP on the RDMSR.
        vmcb.control.exit_code = 0x07C;
        vmcb.control.exit_info_1 = 0;
        vmcb.save.rip = 0x7100;
        vcpu.regs.rcx = 0xC001_0114;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let rip = vmcb.save.rip;
        assert_eq!(rip, 0x7100);
        vmcb.control.event_inj = 0;

        // RDPMC with no guest PMU: #GP, RIP unmoved.
        vmcb.control.exit_code = 0x06F;
        vmcb.save.rip = 0x7200;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let inj = vmcb.control.event_inj;
        assert_eq!(inj & 0xFF, 13);
        let rip = vmcb.save.rip;
        assert_eq!(rip, 0x7200);
        vmcb.control.event_inj = 0;

        // ICEBP: #DB trap, saved RIP after the INT1.
        vmcb.control.exit_code = 0x088;
        vmcb.save.rip = 0x7300;
        vmcb.control.next_rip = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let inj = vmcb.control.event_inj;
        assert_eq!(inj & 0xFF, 1);
        let rip = vmcb.save.rip;
        assert_eq!(rip, 0x7301);
        vmcb.control.event_inj = 0;

        // exit_int_info: an undelivered external interrupt
        // is reinjected before the IO exit is handled; the
        // IO instruction re-presents after delivery.
        vmcb.control.exit_code = 0x07B;
        vmcb.control.exit_info_1 = (0x3F8 << 16) | (1 << 4);
        vmcb.control.exit_int_info = 0x41 | (1 << 31);
        vmcb.control.exit_int_info_err = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let inj = vmcb.control.event_inj;
        assert_eq!(inj, 0x41 | (1 << 31));
        let info = vmcb.control.exit_int_info;
        assert_eq!(info, 0, "record consumed by reinjection");
        vmcb.control.event_inj = 0;
        // Same exit with the record clear handles the IO.
        assert!(matches!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::Io(_))
        ));
        vcpu.pending_io = None;

        // Undelivered exception keeps its error code.
        vmcb.control.exit_code = 0x060;
        vmcb.control.exit_int_info = 14 | (3 << 8) | (1 << 11) | (1 << 31);
        vmcb.control.exit_int_info_err = 0x6;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        let inj = vmcb.control.event_inj;
        assert_eq!(inj, 14 | (3 << 8) | (1 << 11) | (1 << 31));
        let err = vmcb.control.event_inj_err;
        assert_eq!(err, 0x6);
        vmcb.control.event_inj = 0;

        // Occupied event_inj: neither event is dropped.
        vmcb.control.exit_int_info = 0x42 | (1 << 31);
        vmcb.control.event_inj = 0x43 | (1 << 31);
        assert!(matches!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::Unhandled { .. })
        ));
        let info = vmcb.control.exit_int_info;
        assert_eq!(info, 0x42 | (1 << 31));
        vmcb.control.exit_int_info = 0;
        vmcb.control.event_inj = 0;

        // NPF classification: fetch/reserved/present faults
        // outside the slot are never MMIO.
        vmcb.control.exit_code = 0x400;
        vmcb.control.exit_info_2 = 0xFED0_0000;
        for info1 in [0b1_0000u64, 0b1000, 0b0001] {
            vmcb.control.exit_info_1 = info1;
            vcpu.state = VcpuState::Ready;
            assert!(matches!(
                dispatch_exit(&mut vmcb, &mut vcpu, &slot),
                Dispatch::Exit(Exit::NpfInMemslot(_))
            ));
            assert_eq!(vcpu.state, VcpuState::Faulted);
        }
        vcpu.state = VcpuState::Ready;

        // HLT halts and advances; wake re-readies; shutdown
        // and invalid state are terminal.
        vmcb.control.exit_code = 0x078;
        vmcb.control.next_rip = 0;
        vmcb.save.rip = 0x8000;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::Hlt)
        );
        assert_eq!(vcpu.state, VcpuState::Halted);
        let rip = vmcb.save.rip;
        assert_eq!(rip, 0x8001);
        assert!(vcpu.wake());
        assert_eq!(vcpu.state, VcpuState::Ready);
        vmcb.control.exit_code = 0x07F;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::Shutdown)
        );
        assert_eq!(vcpu.state, VcpuState::Shutdown);
        vmcb.control.exit_code = u64::MAX;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::InvalidGuestState)
        );
        assert_eq!(vcpu.state, VcpuState::Faulted);

        // Unknown exits surface verbatim.
        vmcb.control.exit_code = 0x1234;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Exit(Exit::Unhandled {
                reason: ExitReason::Unknown(0x1234),
                exit_code: 0x1234,
            })
        );
        TestResult::Pass
    }

    fn smoke_svm_va_to_phys_fixture() -> TestResult {
        assert_eq!(kernel_va_to_phys(0x20_0000), Some(0x20_0000));
        assert_eq!(kernel_va_to_phys(0xFFFF_FFFF_8020_0000), Some(0x20_0000));
        assert_eq!(kernel_va_to_phys(0x0000_7FFF_0000_0000), None);
        assert_eq!(kernel_va_to_phys(0xFFFF_8000_0000_0000), None);
        // Payload shape: serial setup, five OUTs, VMMCALL,
        // HLT, spin.
        assert_eq!(PAYLOAD_BYTES.len(), 30);
        assert_eq!(&PAYLOAD_BYTES[0..4], &[0x66, 0xBA, 0xF8, 0x03]);
        assert_eq!(PAYLOAD_BYTES.iter().filter(|b| **b == 0xEE).count(), 5);
        assert_eq!(&PAYLOAD_BYTES[24..27], &[0x0F, 0x01, 0xD9]);
        assert_eq!(PAYLOAD_BYTES[27], 0xF4);
        TestResult::Pass
    }

    // ── In-kernel payload fixture ──────────────────────────────
    //
    // Runs PAYLOAD_BYTES as a real guest when SVM + NP are
    // available (AMD silicon or nested SVM) and skips with a
    // reason otherwise. Buffers are test-only statics,
    // zeroed per run; production callers allocate lazily
    // from the frame allocator instead. Guest RAM is 64 KiB
    // at GPA 0: guest page tables at 0x0..0x4000 (identity,
    // supervisor RW), payload at 0x4000, stack top 0x10000.
    // The fixture NPT is hand-built here (four tables, 4-KiB
    // leaves, P|W|U) precisely so this slice does not grow a
    // second page-table builder next to the #3438 lane.

    #[repr(align(4096))]
    struct AlignedBuf<const N: usize>(core::cell::UnsafeCell<[u8; N]>);
    // SAFETY: kernel tests run serially; the fixture zeroes
    // and exclusively uses these buffers for one run.
    unsafe impl<const N: usize> Sync for AlignedBuf<N> {}

    impl<const N: usize> AlignedBuf<N> {
        const fn new() -> Self {
            Self(core::cell::UnsafeCell::new([0; N]))
        }
        fn ptr(&self) -> *mut u8 {
            self.0.get() as *mut u8
        }
        fn phys(&self) -> Option<u64> {
            kernel_va_to_phys(self.ptr() as u64)
        }
        fn zero(&self) {
            // SAFETY: exclusive test use, N bytes valid.
            unsafe { core::ptr::write_bytes(self.ptr(), 0, N) };
        }
    }

    static SVM_TEST_VMCB: AlignedBuf<4096> = AlignedBuf::new();
    static SVM_TEST_HOST_VMCB: AlignedBuf<4096> = AlignedBuf::new();
    static SVM_TEST_HSAVE: AlignedBuf<4096> = AlignedBuf::new();
    static SVM_TEST_IOPM: AlignedBuf<IOPM_SIZE> = AlignedBuf::new();
    static SVM_TEST_MSRPM: AlignedBuf<MSRPM_SIZE> = AlignedBuf::new();
    static SVM_TEST_NPT: AlignedBuf<{ 4 * 4096 }> = AlignedBuf::new();
    static SVM_TEST_GUEST: AlignedBuf<{ 64 * 1024 }> = AlignedBuf::new();
    static SVM_TEST_XSAVE_HOST: AlignedBuf<4096> = AlignedBuf::new();
    static SVM_TEST_XSAVE_GUEST: AlignedBuf<4096> = AlignedBuf::new();

    fn write_u64_at(base: *mut u8, offset: usize, value: u64) {
        // SAFETY: caller guarantees offset+8 is inside the
        // buffer; unaligned write is used so alignment of
        // the guest layout never matters.
        unsafe { core::ptr::write_unaligned(base.add(offset) as *mut u64, value) };
    }

    fn smoke_svm_payload_guest_fixture() -> TestResult {
        let caps = caps();
        if !caps.supported {
            return TestResult::Skip("SVM not advertised on this CPU");
        }
        if caps.disabled && caps.locked {
            return TestResult::Skip("SVM disabled and locked by firmware");
        }
        if !caps.np {
            return TestResult::Skip("nested paging (NP) unavailable");
        }
        if caps.n_asids < 2 {
            return TestResult::Skip("no guest ASIDs available");
        }
        if caps.efer_svme {
            return TestResult::Skip("EFER.SVME already set; not ours to take");
        }
        let (Some(vmcb_pa), Some(host_vmcb_pa), Some(hsave_pa)) = (
            SVM_TEST_VMCB.phys(),
            SVM_TEST_HOST_VMCB.phys(),
            SVM_TEST_HSAVE.phys(),
        ) else {
            return TestResult::Skip("cannot translate test buffers to physical");
        };
        let (Some(iopm_pa), Some(msrpm_pa), Some(npt_pa), Some(guest_pa)) = (
            SVM_TEST_IOPM.phys(),
            SVM_TEST_MSRPM.phys(),
            SVM_TEST_NPT.phys(),
            SVM_TEST_GUEST.phys(),
        ) else {
            return TestResult::Skip("cannot translate test buffers to physical");
        };

        SVM_TEST_VMCB.zero();
        SVM_TEST_HOST_VMCB.zero();
        SVM_TEST_HSAVE.zero();
        SVM_TEST_IOPM.zero();
        SVM_TEST_MSRPM.zero();
        SVM_TEST_NPT.zero();
        SVM_TEST_GUEST.zero();
        SVM_TEST_XSAVE_HOST.zero();
        SVM_TEST_XSAVE_GUEST.zero();

        // IOPM/MSRPM: deny all; serial OUT exits to us.
        // SAFETY: exclusive test buffers of exact size.
        unsafe {
            init_iopm_deny_all(&mut *(SVM_TEST_IOPM.ptr() as *mut [u8; IOPM_SIZE]));
            init_msrpm_deny_all(&mut *(SVM_TEST_MSRPM.ptr() as *mut [u8; MSRPM_SIZE]));
        }

        // Fixture NPT: root -> PDPT -> PD -> PT, GPA
        // 0..64KiB onto the guest buffer, P|W|U leaves
        // (NPT leaves need the user bit for guest access).
        const NPT_FLAGS: u64 = 0b111; // present | write | user
        let npt = SVM_TEST_NPT.ptr();
        write_u64_at(npt, 0, (npt_pa + 0x1000) | NPT_FLAGS);
        write_u64_at(npt, 0x1000, (npt_pa + 0x2000) | NPT_FLAGS);
        write_u64_at(npt, 0x2000, (npt_pa + 0x3000) | NPT_FLAGS);
        for i in 0..16u64 {
            write_u64_at(
                npt,
                0x3000 + (i as usize) * 8,
                (guest_pa + i * 0x1000) | NPT_FLAGS,
            );
        }

        // Guest page tables: identity GPA 0..64KiB,
        // supervisor RW (U=0), payload page included.
        const GUEST_FLAGS: u64 = 0b011; // present | write
        let guest = SVM_TEST_GUEST.ptr();
        write_u64_at(guest, 0, 0x1000 | GUEST_FLAGS);
        write_u64_at(guest, 0x1000, 0x2000 | GUEST_FLAGS);
        write_u64_at(guest, 0x2000, 0x3000 | GUEST_FLAGS);
        for i in 0..16u64 {
            write_u64_at(guest, 0x3000 + (i as usize) * 8, (i * 0x1000) | GUEST_FLAGS);
        }
        // SAFETY: payload fits the guest code page at 0x4000.
        unsafe {
            core::ptr::copy_nonoverlapping(
                PAYLOAD_BYTES.as_ptr(),
                guest.add(0x4000),
                PAYLOAD_BYTES.len(),
            );
        }

        let mut asids = AsidAllocator::<16>::new(caps.n_asids);
        let Some(asid) = asids.alloc() else {
            return TestResult::Skip("ASID allocation failed");
        };
        let npt_root = match NptRoot::new(npt_pa) {
            Ok(r) => r,
            Err(_) => return TestResult::Fail("fixture NPT root misaligned"),
        };
        let cfg = GuestConfig {
            asid,
            entry_rip: 0x4000,
            entry_rsp: 0x1_0000,
            entry_rax: 0,
            cr3_gpa: 0,
            iopm_pa,
            msrpm_pa,
            npt: Some(npt_root),
            tsc_offset: 0,
            pause_filter_thresh: 0,
        };
        // SAFETY: exclusive test buffer, exactly one Vmcb.
        let vmcb = unsafe { &mut *(SVM_TEST_VMCB.ptr() as *mut Vmcb) };
        if build_vmcb(vmcb, &caps, &cfg).is_err() {
            return TestResult::Fail("fixture VMCB build failed");
        }
        // This run keeps host interrupts masked, so one that is due
        // would end every turn before the payload's first
        // instruction. Let the payload's own clear IF hold them off
        // instead: it exits by itself.
        vmcb.control.int_ctl &= !int_ctl::V_INTR_MASKING;
        let xsave_mask = crate::x86_64::xsave::task_xfeatures();
        let xsave = if xsave_mask != 0 {
            Some(XsaveAreas {
                host: SVM_TEST_XSAVE_HOST.ptr(),
                guest: SVM_TEST_XSAVE_GUEST.ptr(),
                host_mask: xsave_mask,
            })
        } else {
            None
        };
        let mut vcpu = match Vcpu::new(vmcb_pa, host_vmcb_pa, &caps, xsave) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("fixture vCPU build failed"),
        };
        let slot = Memslot {
            gpa_base: 0,
            size: 0x1_0000,
            npt: npt_root,
        };

        // Bounded run: host interrupts masked so the payload
        // cannot be preempted mid-fixture. Every path disables
        // SVM and restores IF before returning.
        let if_was_enabled = crate::x86_64::asm::interrupts_enabled();
        // SAFETY: CPL 0; HSAVE buffer exclusively ours.
        let mut enable = match unsafe { enable_svm_on_this_cpu(hsave_pa) } {
            Ok(s) => s,
            Err(EnableError::AlreadyEnabled) => {
                return TestResult::Skip("EFER.SVME already set");
            }
            Err(_) => return TestResult::Fail("SVM enable failed"),
        };
        // SAFETY: masking host interrupts for the bounded
        // payload run; restored below on every path.
        unsafe { crate::x86_64::asm::disable_interrupts() };

        let mut serial = [0u8; 16];
        let mut serial_len = 0usize;
        let mut hypercall_seen = false;
        let mut result = TestResult::Fail("payload exit budget exhausted");
        for _ in 0..128 {
            // SAFETY: SVM enabled above, VMCB/guest/NPT
            // buffers live and exclusively ours, payload
            // bounded and exit-dense by construction.
            unsafe { vcpu.run_once(core::ptr::from_ref(vmcb)) };
            match dispatch_exit(vmcb, &mut vcpu, &slot) {
                Dispatch::Reenter => {}
                Dispatch::Exit(Exit::Io(io)) => {
                    if io.port == PAYLOAD_SERIAL_PORT
                        && io.direction == IoDirection::Out
                        && io.size == 1
                        && serial_len < serial.len()
                    {
                        serial[serial_len] = io.value as u8;
                        serial_len += 1;
                    }
                    if !complete_io(vmcb, &mut vcpu, 0) {
                        result = TestResult::Fail("payload IO completion failed");
                        break;
                    }
                }
                Dispatch::Exit(Exit::Hypercall { nr, .. }) => {
                    hypercall_seen = nr == PAYLOAD_MAGIC;
                }
                Dispatch::Exit(Exit::Intr) => {}
                Dispatch::Exit(Exit::Hlt) => {
                    result = if &serial[..serial_len] == b"NARF\n" && hypercall_seen {
                        TestResult::Pass
                    } else {
                        TestResult::Fail("payload output mismatch")
                    };
                    break;
                }
                Dispatch::Exit(Exit::Shutdown) => {
                    result = TestResult::Fail("payload triple-faulted");
                    break;
                }
                Dispatch::Exit(Exit::InvalidGuestState) => {
                    result = TestResult::Fail("VMRUN refused fixture VMCB");
                    break;
                }
                Dispatch::Exit(_) => {
                    result = TestResult::Fail("payload unexpected exit");
                    break;
                }
            }
        }

        // SAFETY: same CPU, no guest running; restore host
        // state exactly, then the caller's interrupt flag.
        unsafe {
            disable_svm_on_this_cpu(&mut enable);
            if if_was_enabled {
                crate::x86_64::asm::enable_interrupts();
            }
        }
        result
    }

    kernel_test_in!("arch/svm", smoke_svm_enable_plan_fixture);
    kernel_test_in!("arch/svm", smoke_svm_build_vmcb_fixture);
    kernel_test_in!("arch/svm", smoke_svm_bitmaps_fixture);
    kernel_test_in!("arch/svm", smoke_svm_cpuid_filter_fixture);
    kernel_test_in!("arch/svm", smoke_svm_exit_dispatch_fixture);
    kernel_test_in!("arch/svm", smoke_svm_va_to_phys_fixture);

    fn smoke_svm_spec_ctrl_fixture() -> TestResult {
        let (mut vmcb, mut vcpu, _slot) = exec_vmcb();
        // Without V_SPEC_CTRL both directions #GP.
        vcpu.regs.rcx = u64::from(guest_msr::SPEC_CTRL);
        vmcb.save.rax = 0b111;
        vcpu.regs.rdx = 0;
        if !emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false)
            || !emulate_msr(&mut vmcb, &mut vcpu, false, &|_| false)
        {
            return TestResult::Fail("SPEC_CTRL accepted without V_SPEC_CTRL");
        }
        // With the feature, IBRS|STIBP|SSBD lands in the VMCB
        // field and reads back; reserved bits #GP.
        vcpu.v_spec_ctrl = true;
        vmcb.save.rax = 0b101;
        if emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) || vmcb.save.spec_ctrl != 0b101 {
            return TestResult::Fail("SPEC_CTRL write did not land in VMCB field");
        }
        vmcb.save.rax = 0;
        if emulate_msr(&mut vmcb, &mut vcpu, false, &|_| false) || vmcb.save.rax != 0b101 {
            return TestResult::Fail("SPEC_CTRL readback wrong");
        }
        vmcb.save.rax = 1 << 3;
        if !emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) || vmcb.save.spec_ctrl != 0b101 {
            return TestResult::Fail("SPEC_CTRL reserved bit accepted");
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_spec_ctrl_fixture);

    /// A guest program, unlike its kernel, gets -EPERM from a
    /// hypercall and #GP from XSETBV, and the host sees neither.
    fn smoke_svm_guest_user_mode_fixture() -> TestResult {
        let (mut vmcb, mut vcpu, slot) = exec_vmcb();
        vmcb.save.cpl = 3;
        vmcb.control.exit_code = 0x081; // VMMCALL
        vmcb.save.rip = 0x6000;
        vmcb.save.rax = 10;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!({ vmcb.save.rax }, -1i64 as u64);
        assert_eq!({ vmcb.save.rip }, 0x6003);
        // Outside 64-bit mode the result is 32 bits wide.
        vmcb.save.cs.attrib &= !(1 << 9);
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!({ vmcb.save.rax }, 0xFFFF_FFFF);

        vmcb.control.exit_code = 0x08D; // XSETBV
        vmcb.save.rip = 0x6100;
        vmcb.save.rax = 0b11;
        vcpu.regs.rcx = 0;
        vcpu.regs.rdx = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!({ vmcb.control.event_inj } & 0xFF, 13);
        assert_eq!({ vmcb.save.rip }, 0x6100);
        vmcb.control.event_inj = 0;
        // The same at CPL 0 goes through.
        vmcb.save.cpl = 0;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!({ vmcb.control.event_inj }, 0);
        assert_eq!({ vmcb.save.rip }, 0x6103);
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_guest_user_mode_fixture);

    /// XSETBV accepts exactly the values the CPU accepts, since
    /// the host loads what it accepted.
    fn smoke_svm_xsetbv_values_fixture() -> TestResult {
        let (mut vmcb, _, slot) = exec_vmcb();
        // Dispatch reads the mask alone.
        let areas = XsaveAreas {
            host: core::ptr::null_mut(),
            guest: core::ptr::null_mut(),
            host_mask: 0xE7,
        };
        let mut vcpu = Vcpu::new(0x40_0000, 0x41_0000, &exec_caps(), Some(areas)).unwrap();
        vmcb.control.exit_code = 0x08D;
        for (value, accepted) in [
            (0b11u64, true),
            (0b111, true),
            (0xE7, true),
            (0b01, true),              // x87 alone
            (0b10, false),             // no x87
            (0b101, false),            // AVX without SSE
            (0x27, false),             // one AVX-512 component of three
            (0xE3, false),             // AVX-512 without AVX
            (0b111 | (1 << 9), false), // outside the host's mask
        ] {
            let before = vcpu.guest_xcr0;
            vmcb.save.rax = value;
            vcpu.regs.rcx = 0;
            vcpu.regs.rdx = 0;
            assert_eq!(
                dispatch_exit(&mut vmcb, &mut vcpu, &slot),
                Dispatch::Reenter
            );
            let want = if accepted { value } else { before };
            assert_eq!(vcpu.guest_xcr0, want, "XCR0 {value:#x}");
            assert_eq!({ vmcb.control.event_inj } == 0, accepted, "XCR0 {value:#x}");
            vmcb.control.event_inj = 0;
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_xsetbv_values_fixture);

    /// Intercepted #AC and #DB go back to the guest, and one
    /// raised while an event was being delivered loses neither.
    fn smoke_svm_guest_exceptions_fixture() -> TestResult {
        let (mut vmcb, mut vcpu, slot) = exec_vmcb();
        const AC: u32 = 17 | (3 << 8) | (1 << 11) | (1 << 31);
        const DB: u32 = 1 | (3 << 8) | (1 << 31);
        const VALID: u32 = 1 << 31;
        const EXCEPTION: u32 = 3 << 8;
        const SOFTWARE_INT: u32 = 4 << 8;
        vmcb.save.rip = 0x7400;
        for (exit_code, delivering, want) in [
            (0x051, 0, AC),
            (0x041, 0, DB),
            // The exception takes the place of one that RIP
            // brings back.
            (0x051, AC, AC),
            (0x051, VALID | EXCEPTION | 14, AC),
            (0x051, VALID | SOFTWARE_INT | 0x80, AC),
            // An interrupt or NMI is not: it is kept, to follow.
            (0x051, VALID | 0x41, AC),
            (0x051, VALID | (2 << 8) | 2, AC),
        ] {
            vmcb.control.exit_code = exit_code;
            vmcb.control.exit_int_info = delivering;
            assert_eq!(
                dispatch_exit(&mut vmcb, &mut vcpu, &slot),
                Dispatch::Reenter
            );
            assert_eq!(
                { vmcb.control.event_inj },
                want,
                "delivering {delivering:#x}"
            );
            assert_eq!({ vmcb.control.event_inj_err }, 0);
            assert_eq!({ vmcb.control.exit_int_info }, 0);
            assert_eq!({ vmcb.save.rip }, 0x7400);
            let interrupt = match delivering & 0x7FF {
                0x41 => Some((0x41, EventType::ExternalInterrupt)),
                0x202 => Some((2, EventType::Nmi)),
                _ => None,
            };
            let displaced = vcpu.take_displaced().map(|e| (e.vector, e.ty));
            assert_eq!(displaced, interrupt, "delivering {delivering:#x}");
            vmcb.control.event_inj = 0;
        }
        // A machine check is the host's: nothing for the guest.
        vmcb.control.exit_code = 0x052;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!({ vmcb.control.event_inj }, 0);
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_guest_exceptions_fixture);

    /// The second NMI waits for the IRET that ends the first
    /// one's handler, and none is injected in an interrupt
    /// shadow.
    fn smoke_svm_nmi_masking_fixture() -> TestResult {
        let (mut vmcb, mut vcpu, slot) = exec_vmcb();
        vmcb.save.rip = 0x7400;
        vmcb.control.int_state = 1;
        assert!(!inject_nmi(&mut vmcb, &mut vcpu));
        vmcb.control.int_state = 0;
        assert!(inject_nmi(&mut vmcb, &mut vcpu));
        // Delivered: the CPU clears the field on the exit.
        vmcb.control.event_inj = 0;
        assert!(vcpu.nmi_masked());
        assert!(!inject_nmi(&mut vmcb, &mut vcpu));
        // The handler reaches its IRET. That still has to run.
        vmcb.control.exit_code = 0x074;
        assert_eq!(
            dispatch_exit(&mut vmcb, &mut vcpu, &slot),
            Dispatch::Reenter
        );
        assert_eq!({ vmcb.save.rip }, 0x7400);
        assert!(!intercept::is_set(
            &{ vmcb.control.intercepts },
            intercept::IRET
        ));
        assert!(vcpu.nmi_masked() && vcpu.awaits_iret());
        // A host interrupt before the IRET changes nothing.
        vmcb.control.exit_code = 0x060;
        let intr = Dispatch::Exit(Exit::Intr);
        assert_eq!(dispatch_exit(&mut vmcb, &mut vcpu, &slot), intr);
        assert!(!inject_nmi(&mut vmcb, &mut vcpu));
        // After it the next NMI goes in.
        vmcb.save.rip = 0x9000;
        assert_eq!(dispatch_exit(&mut vmcb, &mut vcpu, &slot), intr);
        assert!(!vcpu.nmi_masked() && !vcpu.awaits_iret());
        assert!(inject_nmi(&mut vmcb, &mut vcpu));
        assert!(intercept::is_set(
            &{ vmcb.control.intercepts },
            intercept::IRET
        ));
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_nmi_masking_fixture);

    /// The guest's SYSCALL entry points are canonical and its
    /// SFMASK fits RFLAGS, as WRMSR has it.
    fn smoke_svm_syscall_msr_fixture() -> TestResult {
        let (mut vmcb, mut vcpu, _slot) = exec_vmcb();
        for (msr, value, refused) in [
            (guest_msr::LSTAR, 0xFFFF_FFFF_8100_0000u64, false),
            (guest_msr::LSTAR, 1 << (linear_address_bits() - 1), true),
            (guest_msr::CSTAR, 0xFFFF_FFFF_8100_1000, false),
            (guest_msr::CSTAR, 0x8000_0000_0000_0000, true),
            (guest_msr::SFMASK, 0x4_7700, false),
            (guest_msr::SFMASK, 1 << 32, true),
        ] {
            vcpu.regs.rcx = u64::from(msr);
            vmcb.save.rax = value & 0xFFFF_FFFF;
            vcpu.regs.rdx = value >> 32;
            if emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) != refused {
                return TestResult::Fail("SYSCALL MSR value judged wrongly");
            }
            vmcb.control.event_inj = 0;
        }
        if vmcb.save.lstar != 0xFFFF_FFFF_8100_0000 || vmcb.save.sfmask != 0x4_7700 {
            return TestResult::Fail("refused SYSCALL MSR value stored");
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_syscall_msr_fixture);

    fn smoke_svm_pred_flush_cmd_fixture() -> TestResult {
        let (mut vmcb, mut vcpu, _slot) = exec_vmcb();
        // Without the host features both writes #GP.
        vcpu.pred_cmd_ibpb = false;
        vcpu.flush_cmd_l1d = false;
        vcpu.regs.rdx = 0;
        vmcb.save.rax = 1;
        vcpu.regs.rcx = u64::from(guest_msr::PRED_CMD);
        if !emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) {
            return TestResult::Fail("PRED_CMD accepted without host IBPB");
        }
        vcpu.regs.rcx = u64::from(guest_msr::FLUSH_CMD);
        if !emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) {
            return TestResult::Fail("FLUSH_CMD accepted without host L1D_FLUSH");
        }
        // With the features: bit 0 counts one barrier each,
        // a zero write is a no-op, reserved bits and reads
        // #GP (write-only MSRs).
        vcpu.pred_cmd_ibpb = true;
        vcpu.flush_cmd_l1d = true;
        vcpu.regs.rcx = u64::from(guest_msr::PRED_CMD);
        if emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) || vcpu.ibpb_count != 1 {
            return TestResult::Fail("PRED_CMD IBPB not issued");
        }
        vmcb.save.rax = 0;
        if emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) || vcpu.ibpb_count != 1 {
            return TestResult::Fail("PRED_CMD zero write not a no-op");
        }
        vmcb.save.rax = 1 << 1;
        if !emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) || vcpu.ibpb_count != 1 {
            return TestResult::Fail("PRED_CMD reserved bit accepted");
        }
        if !emulate_msr(&mut vmcb, &mut vcpu, false, &|_| false) {
            return TestResult::Fail("PRED_CMD read accepted (write-only)");
        }
        vmcb.save.rax = 1;
        vcpu.regs.rcx = u64::from(guest_msr::FLUSH_CMD);
        if emulate_msr(&mut vmcb, &mut vcpu, true, &|_| false) || vcpu.l1d_flush_count != 1 {
            return TestResult::Fail("FLUSH_CMD L1D_FLUSH not issued");
        }
        if !emulate_msr(&mut vmcb, &mut vcpu, false, &|_| false) {
            return TestResult::Fail("FLUSH_CMD read accepted (write-only)");
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/svm", smoke_svm_pred_flush_cmd_fixture);
    kernel_test_in!("arch/svm", smoke_svm_payload_guest_fixture);
}

/// SVM intercept-word decode + entry gate (#3542; AMD APM Vol.2
/// §15.9 VMCB intercept fields): intercepts are five 32-bit words
/// (CR, DR, exceptions, misc1, misc2). Decoding an exit's
/// EXITCODE against the words that were armed decides whether the
/// exit was expected (host handles) or a hardware inconsistency.
/// Word-5 feature intercepts (AVIC, x2APIC, etc.) are gated on
/// CPUID Fn8000_000A EDX feature bits.
pub const SVM_INTERCEPT_CR_BASE: u32 = 0x000;
pub const SVM_INTERCEPT_DR_BASE: u32 = 0x020;
pub const SVM_INTERCEPT_EXCEPTION_BASE: u32 = 0x040;
pub const SVM_INTERCEPT_MISC1_BASE: u32 = 0x060;
pub const SVM_INTERCEPT_MISC2_BASE: u32 = 0x080;
pub const SVM_EXIT_VMEXIT: u32 = 0x400;
pub const SVM_EXIT_NPF: u32 = 0x400;
pub const SVM_EXIT_INVALID: u64 = u64::MAX;

/// Misc1 intercept bits (APM Table 15-9).
pub const SVM_MISC1_INTR: u32 = 1 << 0;
pub const SVM_MISC1_NMI: u32 = 1 << 1;
pub const SVM_MISC1_SMI: u32 = 1 << 2;
pub const SVM_MISC1_INIT: u32 = 1 << 3;
pub const SVM_MISC1_VINTR: u32 = 1 << 4;
pub const SVM_MISC1_CR0_SEL_WRITE: u32 = 1 << 5;
pub const SVM_MISC1_IDTR_READ: u32 = 1 << 6;
pub const SVM_MISC1_GDTR_READ: u32 = 1 << 7;
pub const SVM_MISC1_LDTR_READ: u32 = 1 << 8;
pub const SVM_MISC1_TR_READ: u32 = 1 << 9;
pub const SVM_MISC1_IDTR_WRITE: u32 = 1 << 10;
pub const SVM_MISC1_GDTR_WRITE: u32 = 1 << 11;
pub const SVM_MISC1_LDTR_WRITE: u32 = 1 << 12;
pub const SVM_MISC1_TR_WRITE: u32 = 1 << 13;
pub const SVM_MISC1_RDTSC: u32 = 1 << 14;
pub const SVM_MISC1_RDPMC: u32 = 1 << 15;
pub const SVM_MISC1_PUSHF: u32 = 1 << 16;
pub const SVM_MISC1_POPF: u32 = 1 << 17;
pub const SVM_MISC1_CPUID: u32 = 1 << 18;
pub const SVM_MISC1_RSM: u32 = 1 << 19;
pub const SVM_MISC1_IRET: u32 = 1 << 20;
pub const SVM_MISC1_SWINT: u32 = 1 << 21;
pub const SVM_MISC1_INVD: u32 = 1 << 22;
pub const SVM_MISC1_PAUSE: u32 = 1 << 23;
pub const SVM_MISC1_HLT: u32 = 1 << 24;
pub const SVM_MISC1_INVLPG: u32 = 1 << 25;
pub const SVM_MISC1_INVLPGA: u32 = 1 << 26;
pub const SVM_MISC1_IOIO: u32 = 1 << 27;
pub const SVM_MISC1_MSR: u32 = 1 << 28;
pub const SVM_MISC1_TASK_SWITCH: u32 = 1 << 29;
pub const SVM_MISC1_FERR_FREEZE: u32 = 1 << 30;
pub const SVM_MISC1_SHUTDOWN: u32 = 1 << 31;

/// Misc2 intercept bits.
pub const SVM_MISC2_VMRUN: u32 = 1 << 0;
pub const SVM_MISC2_VMMCALL: u32 = 1 << 1;
pub const SVM_MISC2_VMLOAD: u32 = 1 << 2;
pub const SVM_MISC2_VMSAVE: u32 = 1 << 3;
pub const SVM_MISC2_STGI: u32 = 1 << 4;
pub const SVM_MISC2_CLGI: u32 = 1 << 5;
pub const SVM_MISC2_SKINIT: u32 = 1 << 6;
pub const SVM_MISC2_RDTSCP: u32 = 1 << 7;
pub const SVM_MISC2_ICEBP: u32 = 1 << 8;
pub const SVM_MISC2_WBINVD: u32 = 1 << 9;
pub const SVM_MISC2_MONITOR: u32 = 1 << 10;
pub const SVM_MISC2_MWAIT: u32 = 1 << 11;
pub const SVM_MISC2_MWAIT_CONDITIONAL: u32 = 1 << 12;
pub const SVM_MISC2_XSETBV: u32 = 1 << 13;
pub const SVM_MISC2_RDPRU: u32 = 1 << 14;
pub const SVM_MISC2_EFER_WRITE_TRAP: u32 = 1 << 15;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SvmIntercepts {
    pub cr: u32,
    pub dr: u32,
    pub exceptions: u32,
    pub misc1: u32,
    pub misc2: u32,
}

/// EXITCODE for an intercept: base + bit index. CR reads are bits
/// 0..15, CR writes 16..31 (same for DR).
pub const fn svm_exitcode_cr(cr: u32, write: bool) -> u32 {
    SVM_INTERCEPT_CR_BASE + cr + if write { 16 } else { 0 }
}

pub const fn svm_exitcode_exception(vector: u32) -> u32 {
    SVM_INTERCEPT_EXCEPTION_BASE + vector
}

/// Whether an exitcode corresponds to an armed intercept bit.
/// NPF (0x400) and invalid (-1) are not intercept-word exits.
pub fn svm_exit_was_armed(intercepts: SvmIntercepts, exitcode: u64) -> bool {
    if exitcode > u64::from(u32::MAX) {
        return false;
    }
    let code = exitcode as u32;
    let (word, bit) = match code {
        0x000..=0x01F => (intercepts.cr, code),
        0x020..=0x03F => (intercepts.dr, code - 0x020),
        0x040..=0x05F => (intercepts.exceptions, code - 0x040),
        0x060..=0x07F => (intercepts.misc1, code - 0x060),
        0x080..=0x09F => (intercepts.misc2, code - 0x080),
        _ => return false,
    };
    word & (1u32 << bit) != 0
}

/// Minimum intercept set for a Linux guest: CPUID, MSR, IOIO, HLT,
/// shutdown, VMMCALL, and CR0/CR3/CR4 writes. Anything less lets
/// the guest reprogram the host's view of the machine.
pub fn svm_minimum_intercepts() -> SvmIntercepts {
    SvmIntercepts {
        cr: (1 << 16) | (1 << (16 + 3)) | (1 << (16 + 4)),
        dr: 0,
        exceptions: 0,
        misc1: SVM_MISC1_CPUID
            | SVM_MISC1_MSR
            | SVM_MISC1_IOIO
            | SVM_MISC1_HLT
            | SVM_MISC1_SHUTDOWN
            | SVM_MISC1_INVLPG,
        misc2: SVM_MISC2_VMMCALL | SVM_MISC2_VMRUN,
    }
}

/// Feature-intercept gate (word 5 / Fn8000_000A EDX): AVIC, x2APIC
/// virtualisation, and guest-mode execute trap may only be armed
/// when the CPU advertises them.
pub const SVM_FEATURE_NP: u32 = 1 << 0;
pub const SVM_FEATURE_LBR_VIRT: u32 = 1 << 1;
pub const SVM_FEATURE_SVML: u32 = 1 << 2;
pub const SVM_FEATURE_NRIPS: u32 = 1 << 3;
pub const SVM_FEATURE_TSC_RATE_MSR: u32 = 1 << 4;
pub const SVM_FEATURE_VMCB_CLEAN: u32 = 1 << 5;
pub const SVM_FEATURE_FLUSH_BY_ASID: u32 = 1 << 6;
pub const SVM_FEATURE_DECODE_ASSISTS: u32 = 1 << 7;
pub const SVM_FEATURE_PAUSE_FILTER: u32 = 1 << 10;
pub const SVM_FEATURE_PAUSE_FILTER_THRESHOLD: u32 = 1 << 12;
pub const SVM_FEATURE_AVIC: u32 = 1 << 13;
pub const SVM_FEATURE_VMSAVE_VIRT: u32 = 1 << 15;
pub const SVM_FEATURE_GMET: u32 = 1 << 17;
pub const SVM_FEATURE_X2APIC_VIRT: u32 = 1 << 18;

pub const fn svm_feature_admissible(cpuid_edx: u32, feature: u32) -> bool {
    cpuid_edx & feature == feature
}

#[cfg(test)]
mod wave3_svm_intercept_tests {
    use super::*;

    #[test]
    fn exitcode_layout() {
        assert_eq!(svm_exitcode_cr(0, false), 0);
        assert_eq!(svm_exitcode_cr(3, true), 19);
        assert_eq!(svm_exitcode_exception(14), 0x040 + 14);
    }

    #[test]
    fn armed_check() {
        let intercepts = svm_minimum_intercepts();
        // CPUID exit = misc1 base + bit 18.
        assert!(svm_exit_was_armed(
            intercepts,
            u64::from(SVM_INTERCEPT_MISC1_BASE + 18)
        ));
        // RDTSC not armed in the minimum set.
        assert!(!svm_exit_was_armed(
            intercepts,
            u64::from(SVM_INTERCEPT_MISC1_BASE + 14)
        ));
        // NPF is not an intercept-word exit.
        assert!(!svm_exit_was_armed(intercepts, 0x400));
    }

    #[test]
    fn minimum_set_covers_guest_control() {
        let intercepts = svm_minimum_intercepts();
        assert_ne!(intercepts.misc1 & SVM_MISC1_MSR, 0);
        assert_ne!(intercepts.misc1 & SVM_MISC1_IOIO, 0);
        assert_ne!(intercepts.misc2 & SVM_MISC2_VMMCALL, 0);
    }

    #[test]
    fn feature_gate() {
        let edx = SVM_FEATURE_NP | SVM_FEATURE_AVIC;
        assert!(svm_feature_admissible(edx, SVM_FEATURE_AVIC));
        assert!(!svm_feature_admissible(edx, SVM_FEATURE_X2APIC_VIRT));
    }
}
