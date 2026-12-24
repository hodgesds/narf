// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VMX `KVM_RUN` backend (tracker #3436, KVM wiring lane 2,
//! Intel half; the AMD half is [`crate::backend`]).
//!
//! [`VmxRunBackend`] drives one general-guest vCPU
//! (`narf_arch::x86_64::vmx_guest::GuestVcpu`) through the
//! same `kvm_run` contract as `SvmRunBackend`:
//!
//! - memslot registry → EPT leaves synced before every
//!   entry ([`VmxSlat`], pin authority injected, frame/TCB
//!   HPAs refused), the EPTP re-encoded from the root, and
//!   an `INVEPT` single-context flush armed whenever a leaf
//!   changed;
//! - `kvm_regs`/`kvm_sregs`/MSRs into the VMCS guest-state
//!   area and the software vCPU, validated the way Linux
//!   `kvm_is_valid_sregs` validates `KVM_SET_SREGS`
//!   (`EINVAL` before anything is written), with the PAE
//!   PDPTEs loaded from guest memory when the VMM changes
//!   paging state;
//! - completions owed from the last exit (PIO data into
//!   RAX, MMIO read data into the decoded destination
//!   register, hypercall return into RAX) applied on the
//!   next entry, exactly where the SVM backend applies
//!   them;
//! - external interrupts and NMIs from the userspace
//!   irqchip injected when the guest can take them, the
//!   interrupt/NMI window armed when it cannot (Linux
//!   `vmx_interrupt_blocked`/`vmx_nmi_blocked`);
//! - `VMLAUNCH`/`VMRESUME` via `GuestVcpu::run_once`, exit
//!   dispatch via `vmx_guest::dispatch_exit` (CPUID, CR,
//!   DR, MSR, XSETBV, RDTSC and the denied instructions
//!   handled in-kernel), and translation of what is left
//!   into the `kvm_run` vocabulary;
//! - MMIO: an EPT violation outside every memslot (or a
//!   write to a read-only slot) is decoded from the
//!   instruction bytes fetched through the guest's own
//!   page tables ([`decode_mmio_insn_mode`], 64-bit and
//!   32-bit protected mode) into `KVM_EXIT_MMIO`. VMX has
//!   no decode assist, so guest memory is read through the
//!   pinned EPT leaves by an injected [`HostPhysAccess`];
//!   whatever cannot be decoded (16-bit code, string IO,
//!   locked/complex forms, an unreadable instruction) is
//!   `KVM_INTERNAL_ERROR_EMULATION`, never a fabricated
//!   exit.
//!
//! Residency follows [`crate::residency`]: the bridge
//! ([`VmxBridge`]) acquires the per-CPU VMX operation
//! record ([`crate::vmx_cpu`]) at checkout with the caller
//! pinned, the backend makes its VMCS current for the
//! dispatch (`VMCLEAR`ed again before it returns, so the
//! checkin's `VMXOFF` never leaves a VMCS current), and the
//! bridge releases at checkin. Host state is captured per
//! run, because per-run residency means the next run may be
//! on another CPU (different TR/GDT bases).
//!
//! Honest seams: memslot pages come from the registry's
//! pinned set (real MM pins, as for SVM) and entry is gated
//! by [`RunGate`] on a usable host XSAVE mask; [`VmxBridge`] gives
//! backends the accessor set by [`VmxBridge::set_phys_access`]
//! (the devfs adapter installs its direct map), or
//! [`NoPhysAccess`] when none is set, so MMIO decode reports
//! emulation errors rather than guessing; one vCPU per
//! SLAT root; TSC scaling refused (`ENOSYS`).
//!
//! Hardware untested: no guest has run through this wiring
//! on silicon or under nested VMX. The fixtures drive the
//! whole run loop over a software VMCS with scripted exits;
//! the arch layer's live real-mode probe
//! (`vmx_guest::run_real_mode_probe`) is the on-hardware
//! check and skips where VMX is unavailable.

use alloc::vec::Vec;

use narf_arch::x86_64::kvm_backend::{BackendCaps, BackendPolicy, SlatRoot, Vendor};
use narf_arch::x86_64::slat::PagePool;
use narf_arch::x86_64::svm::{SvmCaps, XsaveAreas};
use narf_arch::x86_64::vmx::{field, CrFixedBits, VmxCapabilityMsrs, VmxCaps};
use narf_arch::x86_64::vmx_guest::{
    compute_guest_controls, dispatch_exit, fetch_insn, intr_info, intr_state, load_pdptes,
    pae_paging, read_guest_state, skip_instruction, validate_state, vmcs_pdptes, write_guest_state,
    CpuMode, CurrentVmcs, Dispatch, Exit as GuestExit, GpaKind, GuestEnv, GuestState, GuestVcpu,
    HostFeatures, SegReg, Segment, SegmentAttrs, VcpuState, VmcsAccess,
};
use narf_arch::x86_64::vmx_run::{capture_host_state, GuestRegs, HostState, PinnedPage, VmxError};

use crate::abi::{get_u32, get_u64, put_u32, put_u64, Errno, KvmCpuidEntry2, KvmResult};
use crate::abi::{
    MSR_KVM_POLL_CONTROL, MSR_KVM_STEAL_TIME, MSR_KVM_SYSTEM_TIME, MSR_KVM_SYSTEM_TIME_NEW,
    MSR_KVM_WALL_CLOCK, MSR_KVM_WALL_CLOCK_NEW,
};
use crate::backend::{
    backend_error_errno, decode_mmio_insn_mode, emulation_error, internal_error,
    mmio_read_writeback, select_vendor, sync_in_xsave, sync_out_xsave, xsave_area_pages,
    BridgePageSource, BridgePages, BridgeSlatPool, HostInterruptsOff, HostPhysAccess,
    PendingCompletion, PvState, VmxSlat, BRIDGE_SLAT_PAGES,
    KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON, MAX_INTERNAL_EXITS, MSR_CSTAR, MSR_FS_BASE,
    MSR_GS_BASE, MSR_KERNEL_GS_BASE, MSR_LSTAR, MSR_PAT, MSR_SFMASK, MSR_STAR, MSR_SYSENTER_CS,
    MSR_SYSENTER_EIP, MSR_SYSENTER_ESP, MSR_TSC_AUX, NO_PHYS_ACCESS, R_RAX, R_RBP, R_RBX, R_RCX,
    R_RDI, R_RDX, R_RSI, R_RSP, SREG_CR0, SREG_CR2, SREG_CR3, SREG_CR4, SREG_CR8, SREG_CS, SREG_DS,
    SREG_EFER, SREG_ES, SREG_FS, SREG_GDT, SREG_GS, SREG_IDT, SREG_LDT, SREG_SS, SREG_TR,
};
use crate::clock::VmClock;
use crate::irq::PendingIrq;
use crate::memslot::MemslotRegistry;
use crate::residency::RunGate;
use crate::vcpu::{Exit, Regs, Sregs, Vcpu, VcpuBackend, PIO_DATA_OFFSET};
use crate::vmx_cpu::{
    BridgeVmxonAllocator, HardwareVmxOps, VmxCpuEnablement, VmxCpuOps, VmxonAllocator,
};

/// Linux `KVM_CPUID_FLAG_SIGNIFCANT_INDEX` (sic).
const KVM_CPUID_FLAG_SIGNIFCANT_INDEX: u32 = 1;
/// IA32_PAT power-on value (SDM 11.12.4; Linux
/// `MSR_IA32_CR_PAT_DEFAULT`).
pub const PAT_RESET: u64 = 0x0007_0406_0007_0406;
/// VMX basic exit reasons named in internal-error data.
const EXIT_EPT_VIOLATION: u64 = 48;
const EXIT_EPT_MISCONFIG: u64 = 49;
/// Bit 31 of the exit reason: VM-entry failure. Linux
/// reports the full exit reason in
/// `fail_entry.hardware_entry_failure_reason`.
const EXIT_REASON_FAILED_VMENTRY: u64 = 1 << 31;

// ── Guest memory and CPUID for the dispatcher ───────────────

/// The dispatcher's view of this VM: the VMM's CPUID table
/// (`KVM_SET_CPUID2`), the memslot set, and guest memory
/// through the EPT leaves actually installed.
pub struct VmxEnv<'a> {
    pub cpuid: &'a [KvmCpuidEntry2],
    pub memslots: &'a MemslotRegistry,
    /// GPA → HPA through the installed EPT leaves.
    pub gpa_to_hpa: &'a dyn Fn(u64) -> Option<u64>,
    pub phys: &'a dyn HostPhysAccess,
}

impl core::fmt::Debug for VmxEnv<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VmxEnv")
            .field("cpuid_entries", &self.cpuid.len())
            .finish_non_exhaustive()
    }
}

impl GuestEnv for VmxEnv<'_> {
    fn cpuid(&self, leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
        // Linux `kvm_find_cpuid_entry_index`: an entry
        // matches on function, and on index only when it is
        // flagged significant. A missing leaf reads zero.
        self.cpuid
            .iter()
            .find(|e| {
                e.function == leaf
                    && (e.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX == 0 || e.index == subleaf)
            })
            .map_or((0, 0, 0, 0), |e| (e.eax, e.ebx, e.ecx, e.edx))
    }

    fn gpa_kind(&self, gpa: u64) -> GpaKind {
        match self.memslots.lookup_gpa(gpa) {
            Some(slot) => GpaKind::Ram {
                writable: !slot.readonly(),
            },
            None => GpaKind::Mmio,
        }
    }

    fn read_gpa(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < buf.len() {
            let at = gpa.wrapping_add(done as u64);
            if self.memslots.lookup_gpa(at).is_none() {
                return false;
            }
            let Some(hpa) = (self.gpa_to_hpa)(at) else {
                return false;
            };
            let n = ((4096 - (at & 0xfff)) as usize).min(buf.len() - done);
            if !self.phys.read_phys(hpa, &mut buf[done..done + n]) {
                return false;
            }
            done += n;
        }
        true
    }
}

// ── State sync ──────────────────────────────────────────────

/// `kvm_segment` image → VMCS segment (access rights per
/// Linux `vmx_segment_access_rights`: unusable, or not
/// present, encodes as unusable only).
fn seg_from_image(image: &[u8], off: usize) -> Segment {
    let attrs = SegmentAttrs {
        type_: image[off + 14] & 0xf,
        s: image[off + 18] & 1 != 0,
        dpl: image[off + 16] & 3,
        present: image[off + 15] != 0,
        avl: image[off + 21] & 1 != 0,
        l: image[off + 19] & 1 != 0,
        db: image[off + 17] & 1 != 0,
        g: image[off + 20] & 1 != 0,
        unusable: image[off + 22] != 0,
    };
    Segment {
        selector: u16::from_le_bytes([image[off + 12], image[off + 13]]),
        base: get_u64(image, off),
        limit: get_u32(image, off + 8),
        access_rights: attrs.to_access_rights(),
    }
}

/// VMCS segment → `kvm_segment` image (Linux
/// `vmx_get_segment`: unusable reads as not present).
fn seg_to_image(seg: Segment, image: &mut [u8], off: usize) {
    let a = SegmentAttrs::from_access_rights(seg.access_rights);
    put_u64(image, off, seg.base);
    put_u32(image, off + 8, seg.limit);
    image[off + 12..off + 14].copy_from_slice(&seg.selector.to_le_bytes());
    image[off + 14] = a.type_;
    image[off + 15] = u8::from(a.present);
    image[off + 16] = a.dpl;
    image[off + 17] = u8::from(a.db);
    image[off + 18] = u8::from(a.s);
    image[off + 19] = u8::from(a.l);
    image[off + 20] = u8::from(a.g);
    image[off + 21] = u8::from(a.avl);
    image[off + 22] = u8::from(a.unusable);
    image[off + 23] = 0;
}

const SEG_OFFSETS: [(SegReg, usize); 8] = [
    (SegReg::Cs, SREG_CS),
    (SegReg::Ds, SREG_DS),
    (SegReg::Es, SREG_ES),
    (SegReg::Fs, SREG_FS),
    (SegReg::Gs, SREG_GS),
    (SegReg::Ss, SREG_SS),
    (SegReg::Tr, SREG_TR),
    (SegReg::Ldtr, SREG_LDT),
];

/// Guest register by ModRM encoding index (0=RAX, 1=RCX,
/// 2=RDX, 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8..15).
fn reg_by_index(regs: &GuestRegs, rsp: u64, index: u8) -> u64 {
    match index {
        0 => regs.rax,
        1 => regs.rcx,
        2 => regs.rdx,
        3 => regs.rbx,
        4 => rsp,
        5 => regs.rbp,
        6 => regs.rsi,
        7 => regs.rdi,
        8 => regs.r8,
        9 => regs.r9,
        10 => regs.r10,
        11 => regs.r11,
        12 => regs.r12,
        13 => regs.r13,
        14 => regs.r14,
        _ => regs.r15,
    }
}

fn set_reg_by_index(guest: &mut GuestVcpu, vmcs: &mut dyn VmcsAccess, index: u8, value: u64) {
    let r = &mut guest.regs;
    match index {
        0 => r.rax = value,
        1 => r.rcx = value,
        2 => r.rdx = value,
        3 => r.rbx = value,
        4 => vmcs.write(field::GUEST_RSP, value),
        5 => r.rbp = value,
        6 => r.rsi = value,
        7 => r.rdi = value,
        8 => r.r8 = value,
        9 => r.r9 = value,
        10 => r.r10 = value,
        11 => r.r11 = value,
        12 => r.r12 = value,
        13 => r.r13 = value,
        14 => r.r14 = value,
        _ => r.r15 = value,
    }
}

/// FS/GS bases the last sync-out reported. The base is one
/// register with two ABI names (`kvm_sregs` and the
/// `FS_BASE`/`GS_BASE` MSRs); on sync-in an MSR value that
/// differs from what was last reported is a VMM
/// `KVM_SET_MSRS` and wins, otherwise the sregs image does,
/// so a later `KVM_SET_SREGS` is never overridden by a
/// stale MSR record.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct SyncedBases {
    fs: u64,
    gs: u64,
}

/// `KVM_SET_REGS`/`KVM_SET_SREGS`/MSR state into the VMCS
/// and the software vCPU. Validated before any write:
/// `EINVAL` leaves the VMCS untouched. When `built`, the
/// state the VMM has no ABI for (interruptibility, pending
/// debug exceptions) carries over from the VMCS.
fn sync_in(
    guest: &mut GuestVcpu,
    vmcs: &mut dyn VmcsAccess,
    vcpu: &Vcpu,
    env: &dyn GuestEnv,
    built: bool,
    synced: Option<SyncedBases>,
) -> KvmResult<()> {
    let prev = built.then(|| read_guest_state(vmcs));
    let mut s = prev.unwrap_or(GuestState {
        pat: PAT_RESET,
        ..GuestState::default()
    });
    let w = &vcpu.regs.words;
    let regs = GuestRegs {
        rax: w[R_RAX],
        rbx: w[R_RBX],
        rcx: w[R_RCX],
        rdx: w[R_RDX],
        rsi: w[R_RSI],
        rdi: w[R_RDI],
        rbp: w[R_RBP],
        r8: w[8],
        r9: w[9],
        r10: w[10],
        r11: w[11],
        r12: w[12],
        r13: w[13],
        r14: w[14],
        r15: w[15],
    };
    s.rsp = w[R_RSP];
    s.rip = w[16];
    s.rflags = w[17];

    let image = &vcpu.sregs.image;
    for (reg, off) in SEG_OFFSETS {
        *s.seg_mut(reg) = seg_from_image(image, off);
    }
    s.gdtr_base = get_u64(image, SREG_GDT);
    s.gdtr_limit = u32::from(u16::from_le_bytes([
        image[SREG_GDT + 8],
        image[SREG_GDT + 9],
    ]));
    s.idtr_base = get_u64(image, SREG_IDT);
    s.idtr_limit = u32::from(u16::from_le_bytes([
        image[SREG_IDT + 8],
        image[SREG_IDT + 9],
    ]));
    s.cr0 = get_u64(image, SREG_CR0);
    s.cr3 = get_u64(image, SREG_CR3);
    s.cr4 = get_u64(image, SREG_CR4);
    s.efer = get_u64(image, SREG_EFER);
    let cr2 = get_u64(image, SREG_CR2);
    let cr8 = get_u64(image, SREG_CR8);
    if cr8 & !0xf != 0 {
        return Err(Errno::Einval);
    }

    let mut msrs = guest.msrs;
    for (index, value) in vcpu.msrs.iter() {
        match index {
            MSR_STAR => msrs.star = value,
            MSR_LSTAR => msrs.lstar = value,
            MSR_CSTAR => msrs.cstar = value,
            MSR_SFMASK => msrs.sfmask = value,
            MSR_KERNEL_GS_BASE => msrs.kernel_gs_base = value,
            MSR_FS_BASE if synced.is_none_or(|b| b.fs != value) => {
                s.seg_mut(SegReg::Fs).base = value;
            }
            MSR_GS_BASE if synced.is_none_or(|b| b.gs != value) => {
                s.seg_mut(SegReg::Gs).base = value;
            }
            MSR_SYSENTER_CS => s.sysenter_cs = value & 0xffff_ffff,
            MSR_SYSENTER_ESP => s.sysenter_esp = value,
            MSR_SYSENTER_EIP => s.sysenter_eip = value,
            MSR_PAT => s.pat = value,
            MSR_TSC_AUX => msrs.tsc_aux = value,
            MSR_KVM_WALL_CLOCK => msrs.pv_wall_clock = value,
            MSR_KVM_SYSTEM_TIME => msrs.pv_system_time = value,
            MSR_KVM_WALL_CLOCK_NEW => msrs.pv_wall_clock_new = value,
            MSR_KVM_SYSTEM_TIME_NEW => msrs.pv_system_time_new = value,
            MSR_KVM_STEAL_TIME => msrs.pv_steal_time = value,
            MSR_KVM_POLL_CONTROL => msrs.pv_poll_control = value,
            _ => {}
        }
    }
    validate_state(&s).map_err(|_| Errno::Einval)?;

    // PAE PDPTEs: the CPU loads them from the VMCS at entry.
    // Reload from guest memory only when the VMM changed the
    // paging state (Linux `load_pdptrs` from `KVM_SET_SREGS`);
    // otherwise keep what the guest's last CR write loaded.
    let pdptes = if pae_paging(s.cr0, s.cr4, s.efer) {
        match prev {
            Some(p) if p.cr0 == s.cr0 && p.cr3 == s.cr3 && p.cr4 == s.cr4 => vmcs_pdptes(vmcs),
            _ => load_pdptes(env, s.cr3).ok_or(Errno::Einval)?,
        }
    } else {
        [0; 4]
    };

    guest.regs = regs;
    guest.cr2 = cr2;
    guest.tpr = cr8;
    guest.msrs = msrs;
    write_guest_state(vmcs, &s, guest.fixed(), pdptes);
    Ok(())
}

/// Guest PV registrations into vCPU state for page
/// production (SVM `pv_msrs_from_svm` parity).
fn pv_from_guest(guest: &GuestVcpu, vcpu: &mut Vcpu) {
    let m = guest.msrs;
    for (index, value) in [
        (MSR_KVM_WALL_CLOCK, m.pv_wall_clock),
        (MSR_KVM_SYSTEM_TIME, m.pv_system_time),
        (MSR_KVM_WALL_CLOCK_NEW, m.pv_wall_clock_new),
        (MSR_KVM_SYSTEM_TIME_NEW, m.pv_system_time_new),
        (MSR_KVM_STEAL_TIME, m.pv_steal_time),
        (MSR_KVM_POLL_CONTROL, m.pv_poll_control),
    ] {
        if value != 0 || vcpu.msrs.get(index).unwrap_or(0) != 0 {
            let _ = vcpu.msrs.set(index, value);
        }
    }
}

/// VMCS/software state back into `kvm_regs`/`kvm_sregs`/
/// MSRs after an exit. `apic_base` and the interrupt bitmap
/// stay as the VMM set them (no VMCS home without APICv).
fn sync_out(guest: &GuestVcpu, vmcs: &dyn VmcsAccess, vcpu: &mut Vcpu) -> SyncedBases {
    let s = read_guest_state(vmcs);
    let r = &guest.regs;
    let mut words = [0u64; 18];
    words[R_RAX] = r.rax;
    words[R_RBX] = r.rbx;
    words[R_RCX] = r.rcx;
    words[R_RDX] = r.rdx;
    words[R_RSI] = r.rsi;
    words[R_RDI] = r.rdi;
    words[R_RSP] = s.rsp;
    words[R_RBP] = r.rbp;
    words[8] = r.r8;
    words[9] = r.r9;
    words[10] = r.r10;
    words[11] = r.r11;
    words[12] = r.r12;
    words[13] = r.r13;
    words[14] = r.r14;
    words[15] = r.r15;
    words[16] = s.rip;
    words[17] = s.rflags;
    vcpu.regs = Regs { words };

    let mut image = vcpu.sregs.image;
    for (reg, off) in SEG_OFFSETS {
        seg_to_image(*s.seg(reg), &mut image, off);
    }
    put_u64(&mut image, SREG_GDT, s.gdtr_base);
    image[SREG_GDT + 8..SREG_GDT + 10].copy_from_slice(&(s.gdtr_limit as u16).to_le_bytes());
    put_u64(&mut image, SREG_IDT, s.idtr_base);
    image[SREG_IDT + 8..SREG_IDT + 10].copy_from_slice(&(s.idtr_limit as u16).to_le_bytes());
    put_u64(&mut image, SREG_CR0, s.cr0);
    put_u64(&mut image, SREG_CR2, guest.cr2);
    put_u64(&mut image, SREG_CR3, s.cr3);
    put_u64(&mut image, SREG_CR4, s.cr4);
    put_u64(&mut image, SREG_CR8, guest.tpr);
    put_u64(&mut image, SREG_EFER, s.efer);
    vcpu.sregs = Sregs { image };

    let fs = s.seg(SegReg::Fs).base;
    let gs = s.seg(SegReg::Gs).base;
    let m = guest.msrs;
    for (index, value) in [
        (MSR_STAR, m.star),
        (MSR_LSTAR, m.lstar),
        (MSR_CSTAR, m.cstar),
        (MSR_SFMASK, m.sfmask),
        (MSR_KERNEL_GS_BASE, m.kernel_gs_base),
        (MSR_FS_BASE, fs),
        (MSR_GS_BASE, gs),
        (MSR_SYSENTER_CS, s.sysenter_cs),
        (MSR_SYSENTER_ESP, s.sysenter_esp),
        (MSR_SYSENTER_EIP, s.sysenter_eip),
        (MSR_PAT, s.pat),
        (MSR_TSC_AUX, m.tsc_aux),
        (MSR_KVM_WALL_CLOCK, m.pv_wall_clock),
        (MSR_KVM_SYSTEM_TIME, m.pv_system_time),
        (MSR_KVM_WALL_CLOCK_NEW, m.pv_wall_clock_new),
        (MSR_KVM_SYSTEM_TIME_NEW, m.pv_system_time_new),
        (MSR_KVM_STEAL_TIME, m.pv_steal_time),
        (MSR_KVM_POLL_CONTROL, m.pv_poll_control),
    ] {
        vcpu.msrs.record(index, value);
    }
    let shadow = intr_state::STI | intr_state::MOV_SS;
    vcpu.interrupt_blocked = s.interruptibility & shadow != 0 || guest.pending_event().is_some();
    SyncedBases { fs, gs }
}

/// Apply the completion owed from the last exit. False
/// when it cannot be applied (no I/O pending in the vCPU);
/// the caller faults rather than re-entering at a guessed
/// RIP.
fn complete(
    pending: PendingCompletion,
    guest: &mut GuestVcpu,
    vmcs: &mut dyn VmcsAccess,
    run_area: &[u8],
) -> bool {
    match pending {
        PendingCompletion::None => true,
        PendingCompletion::Io => {
            let mut buf = [0u8; 4];
            buf.copy_from_slice(&run_area[PIO_DATA_OFFSET..PIO_DATA_OFFSET + 4]);
            guest.complete_io(vmcs, u32::from_le_bytes(buf))
        }
        PendingCompletion::Mmio(insn) => {
            if !insn.write {
                let mut data = [0u8; 8];
                // kvm_run.mmio.data at union offset 8.
                data.copy_from_slice(&run_area[32 + 8..32 + 16]);
                let rsp = vmcs.read(field::GUEST_RSP);
                let old = reg_by_index(&guest.regs, rsp, insn.reg);
                let value = mmio_read_writeback(&insn, old, &data);
                set_reg_by_index(guest, vmcs, insn.reg, value);
            }
            skip_instruction(vmcs, insn.len);
            true
        }
        PendingCompletion::Hypercall => {
            // hypercall.ret at union offset 56; RIP already
            // advanced past VMCALL by dispatch.
            guest.regs.rax = get_u64(run_area, 32 + 56);
            true
        }
    }
}

/// Inject the next waiting interrupt if the guest can take it:
/// the one of `KVM_INTERRUPT`, an NMI or the highest other
/// vector, in this order (Linux `kvm_check_and_inject_events`).
/// The window of whatever still waits is armed, and the
/// interrupt window also while the VMM asks for it. Returns
/// whether an event was queued for entry.
fn inject_pending(guest: &mut GuestVcpu, vmcs: &dyn VmcsAccess, vcpu: &mut Vcpu) -> bool {
    if vmcs.read(field::GUEST_INTERRUPTIBILITY_STATE) as u32 & intr_state::NMI != 0 {
        vcpu.pending.nmi_in_progress();
    }
    // Each is refused while an event is queued, the one before it
    // included.
    let mut injected = vcpu.pending.external() && inject_vector(guest, vmcs, vcpu);
    if vcpu.pending.nmi() && guest.inject_nmi(vmcs) {
        vcpu.pending.take_nmi();
        injected = true;
    }
    if vcpu.pending.nmi() {
        guest.arm_nmi_window();
    }
    injected |= inject_vector(guest, vmcs, vcpu);
    if vcpu.pending.vector().is_some() || vcpu.interrupt_window_requested() {
        guest.arm_interrupt_window();
    }
    injected
}

/// Inject the next waiting vector if the guest can take one.
fn inject_vector(guest: &mut GuestVcpu, vmcs: &dyn VmcsAccess, vcpu: &mut Vcpu) -> bool {
    let Some(vector) = vcpu.pending.vector() else {
        return false;
    };
    let injected = guest.inject_irq(vmcs, vector);
    if injected {
        vcpu.pending.take_vector(vector);
    }
    injected
}

/// Outcome of one exit for the run loop.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Reenter,
    Return(Exit, PendingCompletion),
}

/// Translate a dispatch exit into the `kvm_run`
/// vocabulary, decoding MMIO. Exits that leave the vCPU
/// unable to make progress (emulation failure at an
/// instruction it cannot skip) fault it until reset.
fn translate_exit(
    guest: &mut GuestVcpu,
    vmcs: &mut dyn VmcsAccess,
    env: &dyn GuestEnv,
    vcpu: &mut Vcpu,
    exit: GuestExit,
) -> Step {
    let cpu = vcpu.id;
    match exit {
        GuestExit::Hlt => Step::Return(Exit::Hlt, PendingCompletion::None),
        GuestExit::Io(io) => {
            if io.string || io.rep {
                // String/repeat IO needs guest-memory access
                // and an RCX count; a count=1 exit would drop
                // transfers. Linux emulates it; this backend
                // does not yet.
                guest.state = VcpuState::Faulted;
                return Step::Return(
                    emulation_error(&[u64::from(io.port), u64::from(io.size)]),
                    PendingCompletion::None,
                );
            }
            Step::Return(
                Exit::Io {
                    direction_in: io.input,
                    size: io.size,
                    port: io.port,
                    count: 1,
                    data: io.value.to_le_bytes()[..io.size as usize].to_vec(),
                },
                PendingCompletion::Io,
            )
        }
        GuestExit::Mmio { gpa, write, fetch } => {
            let fail = |guest: &mut GuestVcpu| {
                guest.state = VcpuState::Faulted;
                Step::Return(
                    emulation_error(&[gpa, u64::from(write), u64::from(fetch)]),
                    PendingCompletion::None,
                )
            };
            if fetch {
                // Executing from MMIO: nothing to hand the VMM.
                return fail(guest);
            }
            let s = read_guest_state(vmcs);
            let long_mode = match s.mode() {
                CpuMode::Long64 => true,
                CpuMode::Protected32 => false,
                CpuMode::Real | CpuMode::Protected16 => return fail(guest),
            };
            let mut bytes = [0u8; 15];
            let n = fetch_insn(env, &s, vmcs_pdptes(vmcs), &mut bytes);
            let regs = guest.regs;
            let insn =
                decode_mmio_insn_mode(&bytes[..n], &|i| reg_by_index(&regs, s.rsp, i), long_mode);
            match insn {
                Some(insn) if insn.write == write => Step::Return(
                    Exit::Mmio {
                        phys_addr: gpa,
                        data: insn.data,
                        len: insn.access_len,
                        is_write: insn.write,
                    },
                    PendingCompletion::Mmio(insn),
                ),
                _ => fail(guest),
            }
        }
        GuestExit::EptInRam { gpa, qualification } => Step::Return(
            internal_error(
                KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON,
                &[EXIT_EPT_VIOLATION, gpa, qualification],
            ),
            PendingCompletion::None,
        ),
        GuestExit::EptMisconfig { gpa } => Step::Return(
            internal_error(
                KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON,
                &[EXIT_EPT_MISCONFIG, gpa],
            ),
            PendingCompletion::None,
        ),
        GuestExit::Hypercall {
            nr,
            args,
            long_mode,
        } => Step::Return(
            Exit::Hypercall {
                nr,
                args: [args[0], args[1], args[2], args[3], 0, 0],
                longmode: long_mode,
            },
            PendingCompletion::Hypercall,
        ),
        // A host INIT reaching non-root operation leaves the
        // vCPU in wait-for-SIPI, which nothing here models:
        // report it like a triple fault (terminal until the
        // VMM resets).
        GuestExit::Shutdown | GuestExit::Init => {
            Step::Return(Exit::Shutdown, PendingCompletion::None)
        }
        GuestExit::Intr => Step::Return(Exit::Intr, PendingCompletion::None),
        GuestExit::InterruptWindow => {
            // What waits goes in. The VMM gets the window if it
            // asked for it and nothing goes first.
            if inject_pending(guest, vmcs, vcpu)
                || vcpu.pending.vector().is_some()
                || !vcpu.interrupt_window_requested()
            {
                Step::Reenter
            } else {
                Step::Return(Exit::IrqWindowOpen, PendingCompletion::None)
            }
        }
        GuestExit::NmiWindow => {
            inject_pending(guest, vmcs, vcpu);
            Step::Reenter
        }
        GuestExit::InvalidGuestState { basic, .. } => Step::Return(
            Exit::FailEntry {
                hardware_entry_failure_reason: u64::from(basic) | EXIT_REASON_FAILED_VMENTRY,
                cpu,
            },
            PendingCompletion::None,
        ),
        GuestExit::Unhandled {
            basic,
            qualification,
        } => {
            guest.state = VcpuState::Faulted;
            Step::Return(
                internal_error(
                    KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON,
                    &[u64::from(basic), qualification],
                ),
                PendingCompletion::None,
            )
        }
    }
}

// ── The backend ─────────────────────────────────────────────

/// What the pre-entry checks decided.
#[derive(Debug)]
enum PreEntry {
    /// Enter with this EPTP and (with XSAVE areas) guest
    /// XCR0.
    Enter { eptp: u64, xcr0: Option<u64> },
    /// Return this without entering (refusal or terminal
    /// re-report).
    Done(KvmResult<Exit>),
}

/// Host facts a VMX vCPU is constructed against: the
/// capability MSRs (controls, EPT/VPID, VMCS revision), the
/// CR0/CR4 fixed bits, and the host features the entry path
/// goes by (`TSC_AUX`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VmxHostCaps {
    pub msrs: VmxCapabilityMsrs,
    pub fixed: CrFixedBits,
    pub features: HostFeatures,
}

impl VmxHostCaps {
    /// Read the host's VMX capability and fixed-bit MSRs.
    ///
    /// # Safety
    /// CPL 0; VMX supported and `IA32_FEATURE_CONTROL`
    /// locked with VMXON outside SMX enabled (the
    /// `vmx::read_capability_msrs` contract).
    pub unsafe fn read() -> Self {
        use narf_arch::x86_64::{msr, vmx};
        // SAFETY: caller contract.
        unsafe {
            Self {
                msrs: vmx::read_capability_msrs(),
                fixed: CrFixedBits {
                    cr0_fixed0: msr::rdmsr(vmx::MSR_IA32_VMX_CR0_FIXED0),
                    cr0_fixed1: msr::rdmsr(vmx::MSR_IA32_VMX_CR0_FIXED1),
                    cr4_fixed0: msr::rdmsr(vmx::MSR_IA32_VMX_CR4_FIXED0),
                    cr4_fixed1: msr::rdmsr(vmx::MSR_IA32_VMX_CR4_FIXED1),
                },
                features: HostFeatures::probe(),
            }
        }
    }
}

/// The VMX `KVM_RUN` backend for one vCPU. Constructed by
/// [`VmxBridge`] with caller-pinned pages; see the module
/// header for the seams around it.
pub struct VmxRunBackend<P: PagePool> {
    host: VmxHostCaps,
    slat: VmxSlat<P>,
    vmcs: *mut u8,
    guest: GuestVcpu,
    phys: &'static (dyn HostPhysAccess + Sync),
    /// VMCS region header written and `VMCLEAR`ed once.
    initialized: bool,
    /// Guest state loaded from the VMM at least once since
    /// construction or reset.
    built: bool,
    pending: PendingCompletion,
    synced: Option<SyncedBases>,
    pv: PvState,
}

impl<P: PagePool> core::fmt::Debug for VmxRunBackend<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VmxRunBackend")
            .field("vpid", &self.guest.vpid())
            .field("built", &self.built)
            .field("pending", &self.pending)
            .field("state", &self.guest.state)
            .finish_non_exhaustive()
    }
}

// SAFETY: the raw pointers (`vmcs`, the XSAVE areas inside
// the vCPU) name pinned pages the unsafe constructor
// requires to be exclusively owned for the backend's life;
// moving the backend moves that ownership. Every access is
// through `&mut self`. The VMX residency precondition
// attaches to each `run` on the calling CPU (constructor
// contract) and the bridge hands backends out only through
// residency checkout. Stays `!Sync`.
unsafe impl<P: PagePool + Send> Send for VmxRunBackend<P> {}

impl<P: PagePool> VmxRunBackend<P> {
    /// # Safety
    /// CPL 0 with a VMX residency ([`VmxCpuEnablement`])
    /// held on the calling CPU for every `run`, the caller
    /// pinned there for the whole call; `vmcs` points at a
    /// pinned, exclusively-owned 4 KiB page at `vmcs_pa`,
    /// mapped writable; the SLAT pool pages and every
    /// memslot page the pin authority returns stay pinned
    /// while installed; `xsave` areas, when supplied, meet
    /// the `XsaveAreas` contract; `msr_lists` is another
    /// such page as the VMCS's; `phys` reads only memory
    /// the kernel may read.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new(
        caps: &VmxCaps,
        host: VmxHostCaps,
        slat: VmxSlat<P>,
        vmcs: *mut u8,
        vmcs_pa: u64,
        vpid: u16,
        xsave: Option<XsaveAreas>,
        msr_lists: PinnedPage,
        phys: &'static (dyn HostPhysAccess + Sync),
    ) -> KvmResult<Self> {
        BackendCaps::from_vmx(caps).map_err(backend_error_errno)?;
        BackendPolicy::DEFAULT
            .validate()
            .map_err(backend_error_errno)?;
        if vmcs.is_null() {
            return Err(Errno::Einval);
        }
        let controls = compute_guest_controls(&host.msrs).map_err(|e| match e {
            VmxError::MissingControl(_) => Errno::Enodev,
            _ => Errno::Einval,
        })?;
        let guest = GuestVcpu::new(
            vmcs_pa,
            controls,
            host.msrs.primary_proc_based,
            host.fixed,
            host.features,
            vpid,
            xsave,
            Some(msr_lists),
        )
        .map_err(|_| Errno::Einval)?;
        Ok(Self {
            host,
            slat,
            vmcs,
            guest,
            phys,
            initialized: false,
            built: false,
            pending: PendingCompletion::None,
            synced: None,
            pv: PvState::default(),
        })
    }

    /// Reset to a never-entered vCPU (the VMM's reset path):
    /// terminal states clear, nothing owed, guest state
    /// reloaded from regs/sregs at the next run, guest
    /// XSAVE area back to the init image.
    pub fn reset(&mut self) {
        if let Some(areas) = self.guest.xsave() {
            // SAFETY: constructor contract — the guest area
            // is at least one page; only the 4096-byte
            // `kvm_xsave` image is cleared.
            unsafe { core::ptr::write_bytes(areas.guest, 0, 4096) };
        }
        self.guest.reset();
        self.guest.guest_xcr0 = narf_arch::x86_64::xsave::XSAVE_X87;
        self.guest.msrs.pv_wall_clock = 0;
        self.guest.msrs.pv_system_time = 0;
        self.guest.msrs.pv_wall_clock_new = 0;
        self.guest.msrs.pv_system_time_new = 0;
        self.guest.msrs.pv_steal_time = 0;
        self.guest.msrs.pv_poll_control = 0;
        self.built = false;
        self.pending = PendingCompletion::None;
        self.synced = None;
        self.pv.reset_schedule();
    }

    /// Arm a guest TLB flush for the next entry (the bridge
    /// calls this when the residency CPU changes; loading
    /// the VMCS on a CPU already arms one).
    pub fn note_cpu_migration(&mut self) {
        self.guest.request_tlb_flush();
    }

    pub fn tlb_flush_pending(&self) -> bool {
        self.guest.tlb_flush_pending()
    }

    pub fn vpid(&self) -> u16 {
        self.guest.vpid()
    }

    pub fn slat(&self) -> &VmxSlat<P> {
        &self.slat
    }

    pub fn xsave_areas(&self) -> Option<XsaveAreas> {
        self.guest.xsave()
    }

    pub fn state(&self) -> VcpuState {
        self.guest.state
    }

    /// Everything before VMCS load that can refuse without
    /// touching hardware: TSC scaling, terminal states,
    /// memslot → EPT sync, XSAVE sync-in, EPTP encode.
    fn pre_entry(&mut self, vcpu: &mut Vcpu, memslots: &MemslotRegistry) -> PreEntry {
        if vcpu.tsc.guest_tsc_khz != 0 {
            // TSC scaling is not applied and
            // KVM_CAP_TSC_CONTROL answers 0.
            return PreEntry::Done(Err(Errno::Enosys));
        }
        match self.guest.state {
            VcpuState::Shutdown => return PreEntry::Done(Ok(Exit::Shutdown)),
            VcpuState::Faulted => {
                return PreEntry::Done(Ok(Exit::FailEntry {
                    hardware_entry_failure_reason: u64::MAX,
                    cpu: vcpu.id,
                }))
            }
            VcpuState::Halted => {
                // run_once reaches the backend from HLT only
                // with an interrupt pending (or a forced exit,
                // handled there).
                self.guest.wake();
            }
            VcpuState::Ready => {}
        }
        let mut flush = false;
        let changed = self.slat.sync(memslots, &mut || flush = true);
        if flush || !matches!(changed, Ok(false)) {
            // Removals may have unmapped leaves even on error.
            self.guest.request_tlb_flush();
        }
        if let Err(e) = changed {
            return PreEntry::Done(Err(e));
        }
        let xcr0 = match self.guest.xsave() {
            // SAFETY: constructor contract — areas pinned,
            // owned, at least one page each.
            Some(areas) => match unsafe { sync_in_xsave(vcpu, areas) } {
                Ok(xcr0) => Some(xcr0),
                Err(e) => return PreEntry::Done(Err(e)),
            },
            None => None,
        };
        match SlatRoot::encode(
            Vendor::Vmx,
            self.slat.root_phys(),
            Some(&self.host.msrs.ept_vpid),
        ) {
            Ok(root) => PreEntry::Enter {
                eptp: root.hardware_value(),
                xcr0,
            },
            Err(_) => PreEntry::Done(Err(Errno::Einval)),
        }
    }

    /// The run with the VMCS current: program, sync in,
    /// complete, inject, then enter until an exit for the
    /// VMM. `enter` performs one entry (hardware:
    /// `GuestVcpu::run_once`; fixtures script exits into a
    /// software VMCS). The final state is synced out on
    /// every return after sync-in.
    #[allow(clippy::too_many_arguments)]
    fn run_loaded(
        &mut self,
        vmcs: &mut dyn VmcsAccess,
        vcpu: &mut Vcpu,
        memslots: &MemslotRegistry,
        host: &HostState,
        eptp: u64,
        xcr0: Option<u64>,
        enter: &mut dyn FnMut(&mut GuestVcpu, &mut dyn VmcsAccess) -> Result<(), VmxError>,
    ) -> KvmResult<Exit> {
        // The CPUID table is read by the dispatcher while the
        // vCPU is mutated (queue pops, sync-out); it is not
        // changed by a run, so lend it out and put it back.
        let cpuid = core::mem::take(&mut vcpu.cpuid);
        let result = self.run_with_cpuid(vmcs, vcpu, &cpuid, memslots, host, eptp, xcr0, enter);
        vcpu.cpuid = cpuid;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_cpuid(
        &mut self,
        vmcs: &mut dyn VmcsAccess,
        vcpu: &mut Vcpu,
        cpuid: &[KvmCpuidEntry2],
        memslots: &MemslotRegistry,
        host: &HostState,
        eptp: u64,
        xcr0: Option<u64>,
        enter: &mut dyn FnMut(&mut GuestVcpu, &mut dyn VmcsAccess) -> Result<(), VmxError>,
    ) -> KvmResult<Exit> {
        let Self {
            guest,
            slat,
            phys,
            built,
            pending,
            synced,
            pv,
            ..
        } = self;
        let lookup = |gpa: u64| slat.lookup(gpa).map(|(hpa, _)| hpa);
        let env = VmxEnv {
            cpuid,
            memslots,
            gpa_to_hpa: &lookup,
            phys: *phys,
        };

        guest.tsc_offset = vcpu.tsc.offset as u64;
        guest.setup_vmcs(vmcs, host, eptp);
        sync_in(guest, vmcs, vcpu, &env, *built, *synced)?;
        *built = true;
        if let Some(xcr0) = xcr0 {
            guest.guest_xcr0 = xcr0;
        }
        let owed = core::mem::replace(pending, PendingCompletion::None);
        if !complete(owed, guest, vmcs, &vcpu.run_area) {
            guest.state = VcpuState::Faulted;
            *synced = Some(sync_out(guest, vmcs, vcpu));
            return Ok(emulation_error(&[vmcs.read(field::GUEST_RIP)]));
        }
        if vcpu.stop_before_entry() {
            // The owed instruction is finished; the guest is not
            // entered.
            *synced = Some(sync_out(guest, vmcs, vcpu));
            return Ok(Exit::Intr);
        }
        inject_pending(guest, vmcs, vcpu);

        for _ in 0..MAX_INTERNAL_EXITS {
            if guest.state != VcpuState::Ready {
                break;
            }
            // Linux `kvm_vcpu_exit_request`. Interrupts stay
            // masked into the guest, where the next one ends its
            // turn: nothing that the host asks for is missed. An
            // event that is queued already waits in `guest`.
            let quiet = HostInterruptsOff::new();
            if (vcpu.host_wants_cpu)() {
                break;
            }
            // PV production before every entry (#4155).
            pv_from_guest(guest, vcpu);
            if pv.on_entry(vcpu, memslots, *phys) {
                guest.request_tlb_flush();
            }
            let entered = enter(guest, vmcs);
            drop(quiet);
            if let Err(e) = entered {
                guest.state = VcpuState::Faulted;
                let reason = match e {
                    VmxError::EntryFailed { instruction_error } => u64::from(instruction_error),
                    _ => u64::MAX,
                };
                pv_from_guest(guest, vcpu);
                pv.on_exit(vcpu, memslots, *phys);
                *synced = Some(sync_out(guest, vmcs, vcpu));
                return Ok(Exit::FailEntry {
                    hardware_entry_failure_reason: reason,
                    cpu: vcpu.id,
                });
            }
            let dispatch = dispatch_exit(guest, vmcs, &env);
            // An interrupt or NMI that an exception of the guest's
            // own interrupted waits again, to follow it.
            if let Some(event) = guest.take_displaced() {
                vcpu.pending.push(match event.kind() {
                    intr_info::TYPE_NMI => PendingIrq::Nmi,
                    _ => PendingIrq::Vector(event.vector()),
                });
                inject_pending(guest, vmcs, vcpu);
            }
            let exit = match dispatch {
                Dispatch::Reenter => continue,
                Dispatch::Exit(exit) => exit,
            };
            match translate_exit(guest, vmcs, &env, vcpu, exit) {
                Step::Reenter => continue,
                Step::Return(out, owed) => {
                    *pending = owed;
                    pv_from_guest(guest, vcpu);
                    pv.on_exit(vcpu, memslots, *phys);
                    *synced = Some(sync_out(guest, vmcs, vcpu));
                    return Ok(out);
                }
            }
        }
        pv_from_guest(guest, vcpu);
        pv.on_exit(vcpu, memslots, *phys);
        *synced = Some(sync_out(guest, vmcs, vcpu));
        if guest.state == VcpuState::Halted {
            return Ok(Exit::Hlt);
        }
        Ok(Exit::Intr)
    }

    /// Fixture entry point: the run loop over `vmcs` with a
    /// scripted `enter`, no hardware touched.
    #[cfg(test)]
    fn run_fixture(
        &mut self,
        vmcs: &mut dyn VmcsAccess,
        vcpu: &mut Vcpu,
        memslots: &MemslotRegistry,
        enter: &mut dyn FnMut(&mut GuestVcpu, &mut dyn VmcsAccess) -> Result<(), VmxError>,
    ) -> KvmResult<Exit> {
        let (eptp, xcr0) = match self.pre_entry(vcpu, memslots) {
            PreEntry::Enter { eptp, xcr0 } => (eptp, xcr0),
            PreEntry::Done(done) => return done,
        };
        self.run_loaded(
            vmcs,
            vcpu,
            memslots,
            &HostState::default(),
            eptp,
            xcr0,
            enter,
        )
    }
}

impl<P: PagePool> VcpuBackend for VmxRunBackend<P> {
    fn owes_completion(&self) -> bool {
        !matches!(self.pending, PendingCompletion::None)
    }

    fn set_run_clock(&mut self, clock: VmClock, now_ns: u64, host_tsc_khz: u32) {
        self.pv.set_run_clock(clock, now_ns, host_tsc_khz);
    }

    fn run(&mut self, vcpu: &mut Vcpu, memslots: &MemslotRegistry) -> KvmResult<Exit> {
        let (eptp, xcr0) = match self.pre_entry(vcpu, memslots) {
            PreEntry::Enter { eptp, xcr0 } => (eptp, xcr0),
            PreEntry::Done(done) => return done,
        };
        let revision = self.host.msrs.basic.revision_id;
        // SAFETY: constructor contract — VMX residency held on
        // this CPU, caller pinned, VMCS page owned and mapped.
        unsafe { self.guest.load(self.vmcs, revision, !self.initialized) }
            .map_err(|_| Errno::Eio)?;
        self.initialized = true;
        // SAFETY: CPL 0 reads of this CPU's live host state;
        // captured per run because the next run may be on
        // another CPU.
        let host = unsafe { capture_host_state() };
        // SAFETY: the VMCS was made current just above.
        let mut vmcs = unsafe { CurrentVmcs::new() };
        let result = self.run_loaded(
            &mut vmcs,
            vcpu,
            memslots,
            &host,
            eptp,
            xcr0,
            // SAFETY: VMCS current and fully programmed by
            // run_loaded before the first call; EPT and
            // memslot pages pinned (constructor contract).
            &mut |guest, _| unsafe { guest.run_once() },
        );
        if vmcs.errors() != 0 && result.is_ok() {
            self.guest.state = VcpuState::Faulted;
        }
        // VMCLEAR before returning: the checkin may VMXOFF.
        // SAFETY: same CPU, VMCS current.
        let unload = unsafe { self.guest.unload() };
        if let Some(areas) = self.guest.xsave() {
            // SAFETY: constructor contract; the guest area
            // holds the image run_once XSAVEd on the last
            // exit (or the sync-in image if none ran).
            unsafe { sync_out_xsave(vcpu, areas, self.guest.guest_xcr0) };
        }
        if unload.is_err() {
            self.guest.state = VcpuState::Faulted;
            return Err(Errno::Eio);
        }
        result
    }
}

// ── Chardev bridge (VMX) ────────────────────────────────────

/// Boxed once at creation: checkout and checkin move the
/// backend in and out of its entry on every `KVM_RUN`, and the
/// guest state it carries is too large to copy on each move.
type BridgeBackend = alloc::boxed::Box<VmxRunBackend<BridgeSlatPool>>;

struct VmxBridgeEntry {
    vm: u32,
    vcpu: u32,
    vpid: u16,
    backend: Option<BridgeBackend>,
    blocks: Vec<BridgePages>,
    xsave_areas: bool,
    last_run_cpu: Option<u32>,
    destroy_pending: bool,
}

impl core::fmt::Debug for VmxBridgeEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VmxBridgeEntry")
            .field("vm", &self.vm)
            .field("vcpu", &self.vcpu)
            .field("vpid", &self.vpid)
            .field("checked_out", &self.backend.is_none())
            .field("destroy_pending", &self.destroy_pending)
            .finish_non_exhaustive()
    }
}

/// A VMX backend checked out for one `KVM_RUN` dispatch on
/// `cpu`, VMX residency held. Same contract as
/// `CheckedOutBackend`: the caller stays pinned to `cpu`
/// until [`VmxBridge::checkin_run`], which is not optional.
pub struct CheckedOutVmxBackend {
    vm: u32,
    vcpu: u32,
    cpu: u32,
    backend: BridgeBackend,
}

impl core::fmt::Debug for CheckedOutVmxBackend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CheckedOutVmxBackend")
            .field("vm", &self.vm)
            .field("vcpu", &self.vcpu)
            .field("cpu", &self.cpu)
            .finish_non_exhaustive()
    }
}

impl CheckedOutVmxBackend {
    pub fn cpu(&self) -> u32 {
        self.cpu
    }

    pub fn tlb_flush_pending(&self) -> bool {
        self.backend.tlb_flush_pending()
    }
}

impl VcpuBackend for CheckedOutVmxBackend {
    fn owes_completion(&self) -> bool {
        self.backend.owes_completion()
    }

    fn set_run_clock(&mut self, clock: VmClock, now_ns: u64, host_tsc_khz: u32) {
        self.backend.set_run_clock(clock, now_ns, host_tsc_khz);
    }

    fn run(&mut self, vcpu: &mut Vcpu, memslots: &MemslotRegistry) -> KvmResult<Exit> {
        self.backend.run(vcpu, memslots)
    }
}

/// The chardev bridge's VMX backend registry: one
/// [`VmxRunBackend`] per created vCPU on a VMX host,
/// constructed on `KVM_CREATE_VCPU` (VMCS page, EPT table
/// pool, XSAVE areas, VPID), destroyed with the vCPU/VM.
/// The VMX counterpart of `SvmBridge`, with the same
/// refusal order and residency contract; on an SVM host
/// `create_vcpu` answers `ENOSYS` (that bridge's job).
#[derive(Debug)]
pub struct VmxBridge<
    S: BridgePageSource,
    O: VmxCpuOps = HardwareVmxOps,
    A: VmxonAllocator = BridgeVmxonAllocator<S>,
> {
    source: S,
    entries: Vec<VmxBridgeEntry>,
    used_vpids: Vec<u16>,
    enablement: VmxCpuEnablement<O, A>,
    gate: RunGate,
    host_xsave_mask: u64,
    phys: &'static (dyn HostPhysAccess + Sync),
}

impl<S: BridgePageSource> VmxBridge<S> {
    /// Production bridge: hardware VMX ops, VMXON regions
    /// from a second instance of the page source, gate as
    /// `SvmBridge::new` derives it (memslots are backed by
    /// real MM pins; XSAVE areas decide the rest).
    ///
    /// # Safety
    /// As `SvmBridge::new`: every checkout/checkin pair at
    /// CPL 0 pinned to the named CPU, page-source blocks
    /// pinned, owned and mapped writable for their life.
    pub unsafe fn new(source: S, vmxon_source: S) -> Self {
        // SAFETY: constructor contract above.
        let ops = unsafe { HardwareVmxOps::new() };
        let host_xsave_mask = narf_arch::x86_64::xsave::task_xfeatures();
        Self::new_with(
            source,
            ops,
            BridgeVmxonAllocator::new(vmxon_source),
            RunGate {
                pin_authority: true,
                xsave_areas: xsave_area_pages(host_xsave_mask).is_some(),
            },
            host_xsave_mask,
        )
    }
}

impl<S: BridgePageSource, O: VmxCpuOps, A: VmxonAllocator> VmxBridge<S, O, A> {
    /// Bridge with injected ops, allocator, gate and host
    /// XSAVE mask (fixtures). The caller owns gate honesty,
    /// as for `SvmBridge::new_with`.
    pub fn new_with(
        source: S,
        ops: O,
        vmxon_alloc: A,
        gate: RunGate,
        host_xsave_mask: u64,
    ) -> Self {
        Self {
            source,
            entries: Vec::new(),
            used_vpids: Vec::new(),
            enablement: VmxCpuEnablement::new(ops, vmxon_alloc),
            gate,
            host_xsave_mask,
            phys: &NO_PHYS_ACCESS,
        }
    }

    /// Install the host-physical accessor that vCPUs created
    /// from now on use for MMIO instruction decode, the
    /// PAE PDPTE load and PV page production. Until one is
    /// set, those accesses fail
    /// ([`NoPhysAccess`]).
    ///
    /// # Safety
    /// `phys` must read only memory the kernel may read. It
    /// is handed HPAs of pinned memslot pages from the EPT
    /// leaves, never caller-chosen addresses.
    pub unsafe fn set_phys_access(&mut self, phys: &'static (dyn HostPhysAccess + Sync)) {
        self.phys = phys;
    }

    pub fn run_gate(&self) -> RunGate {
        self.gate
    }

    pub fn set_run_gate(&mut self, gate: RunGate) {
        self.gate = gate;
    }

    /// CPUs in VMX operation by this bridge's residencies.
    pub fn vmx_enabled_cpus(&self) -> usize {
        self.enablement.enabled_count()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, vm: u32, vcpu: u32) -> bool {
        self.entries.iter().any(|e| e.vm == vm && e.vcpu == vcpu)
    }

    /// VPID of a constructed vCPU (0 when the host has no
    /// usable VPID).
    pub fn vpid(&self, vm: u32, vcpu: u32) -> Option<u16> {
        self.entries
            .iter()
            .find(|e| e.vm == vm && e.vcpu == vcpu)
            .map(|e| e.vpid)
    }

    pub fn vcpu_has_xsave_areas(&self, vm: u32, vcpu: u32) -> bool {
        self.entries
            .iter()
            .find(|e| e.vm == vm && e.vcpu == vcpu)
            .is_some_and(|e| e.xsave_areas)
    }

    fn alloc_vpid(&self) -> Option<u16> {
        // VPID 0 is the host's.
        (1..=u16::MAX).find(|v| !self.used_vpids.contains(v))
    }

    fn free_blocks(&mut self, blocks: Vec<BridgePages>) {
        for block in blocks {
            self.source.free_pages(block);
        }
    }

    /// Construct the backend for a just-created vCPU.
    /// Selection is [`select_vendor`]'s; an SVM host is
    /// `ENOSYS` here, a VMX part without the required
    /// controls (unrestricted guest, EPT, INVEPT, …) is
    /// `ENODEV`, allocation failure `ENOMEM` with
    /// everything rolled back.
    pub fn create_vcpu(
        &mut self,
        vm: u32,
        vcpu: u32,
        svm: Option<&SvmCaps>,
        vmx: Option<&VmxCaps>,
        host: &VmxHostCaps,
    ) -> KvmResult<()> {
        if self.contains(vm, vcpu) {
            return Err(Errno::Eexist);
        }
        let caps = select_vendor(svm, vmx)?;
        if caps.vendor != Vendor::Vmx {
            return Err(Errno::Enosys);
        }
        let vmx_caps = vmx.copied().ok_or(Errno::Enodev)?;
        let controls = compute_guest_controls(&host.msrs).map_err(|_| Errno::Enodev)?;
        let vpid = if controls.vpid {
            self.alloc_vpid().ok_or(Errno::Enospc)?
        } else {
            0
        };

        let xsave_pages = xsave_area_pages(self.host_xsave_mask);
        let mut sizes = alloc::vec![
            1,                 // VMCS
            BRIDGE_SLAT_PAGES, // EPT tables
            1,                 // MSR-load lists
        ];
        if let Some(pages) = xsave_pages {
            sizes.push(pages); // host XSAVE area
            sizes.push(pages); // guest XSAVE area
        }
        let mut blocks: Vec<BridgePages> = Vec::new();
        for pages in sizes {
            match self.source.alloc_pages(pages) {
                Some(mut block) => {
                    block.zero();
                    blocks.push(block);
                }
                None => {
                    self.free_blocks(blocks);
                    return Err(Errno::Enomem);
                }
            }
        }
        let slat = match VmxSlat::new(
            BridgeSlatPool::new(&blocks[1]),
            caps.cache_byte(),
            Vec::new(),
        ) {
            Ok(slat) => slat,
            Err(_) => {
                self.free_blocks(blocks);
                return Err(Errno::Enomem);
            }
        };
        let xsave_areas = xsave_pages.map(|_| XsaveAreas {
            host: blocks[3].ptr(),
            guest: blocks[4].ptr(),
            host_mask: self.host_xsave_mask,
        });
        // SAFETY: blocks are pinned, exclusively owned and
        // held in the entry for the backend's whole life;
        // the VPID is unique; XSAVE areas are the zeroed,
        // page-aligned blocks[3]/[4]. VMX residency on the
        // executing CPU is a precondition of `run`,
        // discharged by checkout; memslot pages are pinned
        // by the registry for as long as EPT maps them.
        let backend = unsafe {
            VmxRunBackend::new(
                &vmx_caps,
                *host,
                slat,
                blocks[0].ptr(),
                blocks[0].pa(),
                vpid,
                xsave_areas,
                PinnedPage {
                    virt: blocks[2].ptr(),
                    phys: blocks[2].pa(),
                },
                self.phys,
            )
        };
        let backend = match backend {
            Ok(backend) => backend,
            Err(e) => {
                self.free_blocks(blocks);
                return Err(e);
            }
        };
        if vpid != 0 {
            self.used_vpids.push(vpid);
        }
        self.entries.push(VmxBridgeEntry {
            vm,
            vcpu,
            vpid,
            backend: Some(alloc::boxed::Box::new(backend)),
            blocks,
            xsave_areas: xsave_pages.is_some(),
            last_run_cpu: None,
            destroy_pending: false,
        });
        Ok(())
    }

    fn retire(&mut self, entry: VmxBridgeEntry, backend: Option<BridgeBackend>) {
        self.used_vpids.retain(|v| *v != entry.vpid);
        drop(backend);
        drop(entry.backend);
        self.free_blocks(entry.blocks);
    }

    /// Destroy one vCPU's backend; a checked-out vCPU is
    /// only marked and retires at checkin.
    pub fn remove_vcpu(&mut self, vm: u32, vcpu: u32) -> bool {
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.vm == vm && e.vcpu == vcpu)
        else {
            return false;
        };
        if self.entries[pos].backend.is_none() {
            self.entries[pos].destroy_pending = true;
            return true;
        }
        let entry = self.entries.remove(pos);
        self.retire(entry, None);
        true
    }

    pub fn remove_vm(&mut self, vm: u32) -> usize {
        let vcpus: Vec<u32> = self
            .entries
            .iter()
            .filter(|e| e.vm == vm)
            .map(|e| e.vcpu)
            .collect();
        for vcpu in &vcpus {
            self.remove_vcpu(vm, *vcpu);
        }
        vcpus.len()
    }

    /// Check a vCPU's backend out for one `KVM_RUN` on
    /// `cpu`, entering VMX operation there if this is the
    /// first residency. Refusals in `SvmBridge::checkout_run`
    /// order: gate closed → `ENOSYS`; unknown or
    /// destroy-pending → `EINVAL`; checked out → `EBUSY`;
    /// then the residency errno ([`crate::vmx_cpu`]).
    pub fn checkout_run(
        &mut self,
        vm: u32,
        vcpu: u32,
        cpu: u32,
        caps: &VmxCaps,
    ) -> KvmResult<CheckedOutVmxBackend> {
        if let Some(closed) = self.gate.closed_reason() {
            return Err(closed.errno());
        }
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.vm == vm && e.vcpu == vcpu)
        else {
            return Err(Errno::Einval);
        };
        if self.entries[pos].destroy_pending {
            return Err(Errno::Einval);
        }
        if self.entries[pos].backend.is_none() {
            return Err(Errno::Ebusy);
        }
        self.enablement
            .acquire_for_vcpu_run(cpu, caps)
            .map_err(|e| e.errno())?;
        let entry = &mut self.entries[pos];
        let mut backend = entry.backend.take().expect("checked present above");
        if entry.last_run_cpu != Some(cpu) {
            backend.note_cpu_migration();
            entry.last_run_cpu = Some(cpu);
        }
        Ok(CheckedOutVmxBackend {
            vm,
            vcpu,
            cpu,
            backend,
        })
    }

    /// Return a checked-out backend and release its
    /// residency on the checkout CPU. The backend already
    /// `VMCLEAR`ed its VMCS before returning from `run`, so
    /// a last-release `VMXOFF` here is legal.
    pub fn checkin_run(&mut self, checked: CheckedOutVmxBackend) -> KvmResult<()> {
        let CheckedOutVmxBackend {
            vm,
            vcpu,
            cpu,
            backend,
        } = checked;
        let released = self.enablement.release(cpu).map_err(|e| e.errno());
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.vm == vm && e.vcpu == vcpu)
        else {
            drop(backend);
            return Err(Errno::Einval);
        };
        if self.entries[pos].destroy_pending {
            let entry = self.entries.remove(pos);
            self.retire(entry, Some(backend));
        } else {
            self.entries[pos].backend = Some(backend);
        }
        released.map(|_| ())
    }
}

#[cfg(test)]
mod tests;
