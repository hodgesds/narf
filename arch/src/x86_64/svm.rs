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
//! Scope of this slice, honestly: feature detection, the VMCB
//! layout with compile-time offset fixtures, intercept bit
//! definitions, exit-code decode, ASID allocation, and the
//! per-CPU enable sequence expressed as a pure plan that a
//! later lane can execute. There is deliberately **no** VMRUN
//! entry/exit path and no code that writes EFER.SVME or
//! VM_HSAVE_PA yet — that step is untested on silicon until
//! Daniel validates it on AMD hardware, so it does not ship
//! disguised as working. NPT page-table wiring and the KVM
//! userspace ABI belong to sibling lanes.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::{rdmsr, IA32_EFER};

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
    Cpuid,         // 0x072
    Iret,          // 0x074
    Swint,         // 0x075 (INTn)
    Pause,         // 0x077
    Hlt,           // 0x078
    Invlpg,        // 0x079
    Ioio,          // 0x07B
    Msr,           // 0x07C
    TaskSwitch,    // 0x07D
    Shutdown,      // 0x07F (triple fault)
    Vmrun,         // 0x080
    Vmmcall,       // 0x081 (hypercall)
    Vmload,        // 0x082
    Vmsave,        // 0x083
    Stgi,          // 0x084
    Clgi,          // 0x085
    Skinit,        // 0x086
    Rdtscp,        // 0x087
    Wbinvd,        // 0x089
    Monitor,       // 0x08A
    Mwait,         // 0x08B
    Xsetbv,        // 0x08D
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
        0x072 => ExitReason::Cpuid,
        0x074 => ExitReason::Iret,
        0x075 => ExitReason::Swint,
        0x077 => ExitReason::Pause,
        0x078 => ExitReason::Hlt,
        0x079 => ExitReason::Invlpg,
        0x07B => ExitReason::Ioio,
        0x07C => ExitReason::Msr,
        0x07D => ExitReason::TaskSwitch,
        0x07F => ExitReason::Shutdown,
        0x080 => ExitReason::Vmrun,
        0x081 => ExitReason::Vmmcall,
        0x082 => ExitReason::Vmload,
        0x083 => ExitReason::Vmsave,
        0x084 => ExitReason::Stgi,
        0x085 => ExitReason::Clgi,
        0x086 => ExitReason::Skinit,
        0x087 => ExitReason::Rdtscp,
        0x089 => ExitReason::Wbinvd,
        0x08A => ExitReason::Monitor,
        0x08B => ExitReason::Mwait,
        0x08D => ExitReason::Xsetbv,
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
            ExitReason::Cpuid => "cpuid",
            ExitReason::Iret => "iret",
            ExitReason::Swint => "swint",
            ExitReason::Pause => "pause",
            ExitReason::Hlt => "hlt",
            ExitReason::Invlpg => "invlpg",
            ExitReason::Ioio => "io",
            ExitReason::Msr => "msr",
            ExitReason::TaskSwitch => "task_switch",
            ExitReason::Shutdown => "shutdown",
            ExitReason::Vmrun => "vmrun",
            ExitReason::Vmmcall => "hypercall",
            ExitReason::Vmload => "vmload",
            ExitReason::Vmsave => "vmsave",
            ExitReason::Stgi => "stgi",
            ExitReason::Clgi => "clgi",
            ExitReason::Skinit => "skinit",
            ExitReason::Rdtscp => "rdtscp",
            ExitReason::Wbinvd => "wbinvd",
            ExitReason::Monitor => "monitor",
            ExitReason::Mwait => "mwait",
            ExitReason::Xsetbv => "xsetbv",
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
// Deferred to the VMRUN slice: ASID generation counters and
// flush-on-wrap policy (when the space wraps, stale TLB
// entries under a recycled ASID must be flushed before
// reuse — the allocator alone cannot guarantee that).

/// Bitmap ASID allocator over `WORDS * 64` ASID slots,
/// capped at the hardware `n_asids` it was built with.
#[derive(Copy, Clone, Debug)]
pub struct AsidAllocator<const WORDS: usize> {
    bits: [u64; WORDS],
    n_asids: u32,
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
    /// the space is exhausted.
    pub fn alloc(&mut self) -> Option<u32> {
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
                return Some(base + bit);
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

// ── Fixtures ───────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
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
        assert_eq!(decode_exit(0x400), ExitReason::Npf);
        assert_eq!(decode_exit(0x403), ExitReason::Vmgexit);
        assert_eq!(decode_exit(u64::MAX), ExitReason::InvalidGuestState);
        // Unassigned codes survive verbatim.
        assert_eq!(decode_exit(0x0A0), ExitReason::Unknown(0x0A0));
        assert_eq!(decode_exit(0x1234), ExitReason::Unknown(0x1234));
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
    kernel_test_in!("arch/svm", smoke_svm_enable_plan_fixture);
}
