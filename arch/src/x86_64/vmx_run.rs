// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel VMX P1 single-vCPU execution path (issue #3540, tracker
//! #3436): per-CPU VMXON/VMXOFF, VMCS construction, VMLAUNCH /
//! VMRESUME entry-exit loop, and exit handling for one vCPU.
//!
//! The decode/plan foundation is [`super::vmx`] (merged #3439);
//! this module executes it. Architecture references are to the
//! Intel SDM, Vol. 3C, cited by section title: "Enabling and
//! Entering VMX Operation", "Virtual-Machine Control Structures",
//! "VM Entries", "VM Exits", and Appendices A-C. Control-bit and
//! field-encoding constants come from the foundation module; the
//! few added here (MSR indices, segment access rights, EPT entry
//! bits) are SDM values named at their definitions. Nothing is
//! invented: where the SDM leaves a choice, the comment says so.
//!
//! Scope, honestly: one VM, one vCPU, 32-bit protected-mode flat
//! guest (paging off, unrestricted guest), EPT over a caller-pinned
//! memslot, VPID, MSR bitmaps default-deny, nested VMX off (guest
//! CPUID hides VMX, guest CR4.VMXE is masked by the guest/host
//! mask + read shadow, VMX instructions in the guest exit and are
//! denied). No `/dev/kvm` dispatch (ABI types are #3465), no
//! in-kernel irqchip/APICv, no SMP vCPUs, no migration, no XSAVE
//! guest state (guest CR0.TS is set so FP/SIMD raises #NM instead
//! of touching host state; XSETBV exits and is denied). EPT table
//! construction here is the minimal single-page interim the
//! payload fixture needs; the general EPT/NPT builder is #3465
//! and this module takes an EPTP value so it can be replaced by
//! that builder without changing the run path.
//!
//! Allocation is lazy and caller-owned: every region (VMXON,
//! VMCS, MSR bitmap, EPT tables, guest RAM) is a [`PinnedPage`]
//! the caller allocated and pinned before calling in. Nothing is
//! allocated at boot or at module init. The caller must pin the
//! calling thread to one CPU from [`VmxCpu::enable`] through
//! [`VmxCpu::disable`] (VMX state is per-CPU; migrating with VMXON
//! live would execute VMX instructions on a CPU that never entered
//! VMX operation). [`run_payload`] additionally masks interrupts
//! for its bounded run so the test thread cannot be preempted or
//! migrated mid-flight.
//!
//! Hardware status: untested on silicon until Daniel runs the
//! payload fixture on Intel hardware or nested VMX. The kernel
//! test skips with a reason when VMX is absent, firmware-disabled,
//! or missing a required control; it never fake-passes.

#![cfg(target_arch = "x86_64")]

use core::arch::{asm, naked_asm};

use super::guest_spec::{
    clear_guest_registers, fill_return_stack, GuestEntry, VcpuTag, ENTER_CLEAR_BUFFERS,
    ENTER_FILL_RSB, ENTER_LAUNCH, VERW_SELECTOR,
};
use super::vmx::{
    self, field, pin, proc_primary, proc_secondary, BasicExitReason, ControlCaps, CrFixedBits,
    EnableInputs, EnablePlan, EnableRefusal, EptViolationQualification, ExitReason,
    FeatureControlState, IoQualification, RegionError, RegionHeader, VmxCapabilityMsrs,
};
use super::{cpuid, cr, msr};

// ---------------------------------------------------------------------
// MSR indices not in the foundation module (SDM Vol. 4, MSR table).
// ---------------------------------------------------------------------

/// IA32_SYSENTER_CS / ESP / EIP.
const MSR_IA32_SYSENTER_CS: u32 = 0x174;
const MSR_IA32_SYSENTER_ESP: u32 = 0x175;
const MSR_IA32_SYSENTER_EIP: u32 = 0x176;
/// IA32_PAT.
const MSR_IA32_PAT: u32 = 0x277;
/// IA32_FS_BASE / IA32_GS_BASE.
const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
const MSR_IA32_GS_BASE: u32 = 0xC000_0101;

/// IA32_PAT reset value (SDM, "PAT" / memory-type encodings):
/// WB, WT, UC-, UC, WB, WT, UC-, UC.
const PAT_RESET: u64 = 0x0007_0406_0007_0406;
/// Guest DR7 reset value: only the reserved bit 10 set.
const DR7_RESET: u64 = 1 << 10;

// CR0 bits this module names (SDM, "Control Registers").
const CR0_PE: u64 = 1 << 0;
const CR0_TS: u64 = 1 << 3;
const CR0_PG: u64 = 1 << 31;
/// CR4.LA57: 5-level paging. The VA translator below walks 4
/// levels and refuses when this is set.
const CR4_LA57: u64 = 1 << 12;

// Guest segment access rights (SDM, "Guest Register State" /
// segment descriptor format as stored in the VMCS): type bits
// 3:0, S bit 4, DPL bits 6:5, P bit 7, AVL bit 12, L bit 13,
// D/B bit 14, G bit 15, unusable bit 16.
/// Flat 32-bit code: type 1011 (execute/read, accessed), S, P,
/// D/B, G.
const GUEST_CS_ACCESS_RIGHTS: u32 = 0xC09B;
/// Flat 32-bit data: type 0011 (read/write, accessed), S, P,
/// D/B, G.
const GUEST_DS_ACCESS_RIGHTS: u32 = 0xC093;
/// TSS (busy): type 1011, S=0, P.
const GUEST_TR_ACCESS_RIGHTS: u32 = 0x8B;
/// LDTR marked unusable (bit 16), selector 0.
const GUEST_LDTR_ACCESS_RIGHTS: u32 = 1 << 16;

// ---------------------------------------------------------------------
// Errors and probe.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum VmxError {
    /// CPUID.01H:ECX.VMX is clear (includes no nested VMX).
    NotSupported,
    /// IA32_FEATURE_CONTROL locked with VMXON outside SMX off.
    /// Reported, never fought: the lock holds until reset.
    FirmwareDisabled,
    /// CR4.VMXE already set: another owner (or a nested host)
    /// already entered VMX operation on this CPU.
    AlreadyEnabled,
    /// The VMX fixed-bit envelope would clear a CR0/CR4 bit the
    /// host currently relies on (e.g. CR4.PKS/PCIDE on a part whose
    /// FIXED1 does not permit it in VMX operation). Refused rather
    /// than silently degrading host isolation.
    IncompatibleHostCr,
    /// A required VM-execution/entry/exit control cannot be set on
    /// this part. The string names the control.
    MissingControl(&'static str),
    /// Region placement failed the foundation validation.
    BadRegion(RegionError),
    /// VMXON/VMPTRLD/VMCLEAR/VMREAD/VMWRITE reported failure
    /// (RFLAGS after the instruction; CF = fail-invalid,
    /// ZF = fail-valid, SDM "VMX Instruction Error Numbers").
    InstructionFailed { op: &'static str, rflags: u64 },
    /// VMLAUNCH/VMRESUME failed; `instruction_error` is the VMCS
    /// VM-instruction-error field when ZF reported fail-valid.
    EntryFailed { instruction_error: u32 },
    /// The exit loop exceeded the caller's bound (exit storm:
    /// e.g. an unacknowledged external interrupt re-exiting).
    TooManyExits,
    /// Guest state or config the P1 path does not accept
    /// (VPID 0, misaligned EPT root, terminal vCPU re-run, ...).
    InvalidConfig(&'static str),
}

impl From<EnableRefusal> for VmxError {
    fn from(r: EnableRefusal) -> Self {
        match r {
            EnableRefusal::NotSupported => Self::NotSupported,
            EnableRefusal::FirmwareDisabled => Self::FirmwareDisabled,
            EnableRefusal::InconsistentFixedBits => {
                Self::InvalidConfig("VMX CR fixed-bit MSRs inconsistent")
            }
            EnableRefusal::BadVmxonRegion(e) => Self::BadRegion(e),
        }
    }
}

/// What a non-destructive probe found. Reading capability MSRs is
/// only done once FEATURE_CONTROL is locked-enabled (the
/// foundation module's conservative rule); an unlocked part is
/// reported as such and [`VmxCpu::enable`] does the lock write.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Probe {
    NotSupported,
    FirmwareDisabled,
    /// FEATURE_CONTROL unlocked; enable will lock it with VMXON
    /// outside SMX enabled (the Linux behaviour), preserving the
    /// in-SMX bit firmware left.
    Unlocked,
    Ready,
}

pub fn probe() -> Probe {
    // SAFETY: leaf 1 always defined.
    let (_, _, ecx, _) = unsafe { cpuid::cpuid(1, 0) };
    if !vmx::cpuid_advertises_vmx(ecx) {
        return Probe::NotSupported;
    }
    // SAFETY: CPL=0; FEATURE_CONTROL is architectural when VMX is
    // advertised.
    let fc = unsafe { msr::rdmsr(vmx::MSR_IA32_FEATURE_CONTROL) };
    match FeatureControlState::decode(fc) {
        FeatureControlState::LockedVmxDisabled { .. } => Probe::FirmwareDisabled,
        FeatureControlState::Unlocked { .. } => Probe::Unlocked,
        FeatureControlState::LockedVmxEnabled { .. } => Probe::Ready,
    }
}

// ---------------------------------------------------------------------
// Caller-pinned pages and kernel-VA translation.
// ---------------------------------------------------------------------

/// One 4 KiB page the caller allocated, pinned, and keeps alive
/// for the whole enable/run/disable sequence. `virt` must be a
/// writable kernel mapping of the page at `phys`.
#[derive(Copy, Clone, Debug)]
pub struct PinnedPage {
    pub virt: *mut u8,
    pub phys: u64,
}

impl PinnedPage {
    /// Zero the page through its kernel mapping.
    ///
    /// # Safety
    /// `virt` must be a valid writable 4 KiB mapping owned by the
    /// caller, with no concurrent access.
    pub unsafe fn zero(self) {
        // SAFETY: caller-asserted mapping; volatile-free bulk zero
        // is fine for a page hardware reads after VMXON/VMPTRLD
        // (those instructions synchronise).
        unsafe { core::ptr::write_bytes(self.virt, 0, 4096) }
    }

    /// Write the VMCS/VMXON region header (revision id, abort
    /// indicator zero) at the start of a zeroed page.
    ///
    /// # Safety
    /// Same as [`Self::zero`]; the page must already be zeroed.
    pub unsafe fn write_region_header(self, header: RegionHeader) {
        // SAFETY: caller-asserted mapping, page-sized.
        unsafe {
            core::ptr::write_volatile(self.virt as *mut u32, header.first_dword());
            core::ptr::write_volatile(self.virt.add(4) as *mut u32, header.abort_indicator);
        }
    }
}

/// Physical-address mask for a paging-structure entry (bits
/// 51:12; SDM paging formats). Bits above 51 are protection-key /
/// XD territory, not address.
const ENTRY_PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Pure 4-level page-table walk. `read_entry` returns the 8-byte
/// entry at a physical address. Handles 1 GiB (PDPT) and 2 MiB
/// (PD) large pages (PS bit 7). Returns `None` on a non-present
/// entry at any level. Fixture-validated; the live wrapper feeds
/// it entries read through the direct map.
pub fn walk_page_tables(root_phys: u64, va: u64, read_entry: impl Fn(u64) -> u64) -> Option<u64> {
    let mut table = root_phys & ENTRY_PHYS_MASK;
    // Shifts for PML4, PDPT, PD, PT.
    for (level, shift) in [39u32, 30, 21, 12].into_iter().enumerate() {
        let index = (va >> shift) & 0x1FF;
        let entry = read_entry(table + index * 8);
        if entry & 1 == 0 {
            return None;
        }
        let is_leaf = level == 3 || entry & (1 << 7) != 0;
        if is_leaf {
            // Large-page leaves: address bits below the level's
            // shift come from the VA; the entry's low address
            // bits in that range are reserved/PAT, mask them out.
            let page_mask = (1u64 << shift) - 1;
            return Some((entry & ENTRY_PHYS_MASK & !page_mask) | (va & page_mask));
        }
        table = entry & ENTRY_PHYS_MASK;
    }
    None
}

/// Translate a kernel VA to its physical address by walking the
/// current CR3. This exists so the payload fixture can turn
/// static pages into [`PinnedPage`]s without an allocator dep in
/// `narf-arch`; production callers get phys from the memory
/// domain manager's pin path instead.
///
/// # Safety
/// CPL=0. The VA must be mapped in the current address space and
/// stay mapped (pinned) for as long as the phys is used. Returns
/// `None` under 5-level paging (CR4.LA57) rather than walking
/// the wrong shape.
pub unsafe fn translate_kernel_va(va: u64) -> Option<u64> {
    // SAFETY: CPL=0 reads of CR3/CR4.
    let (cr3, cr4) = unsafe { (cr::read_cr3(), cr::read_cr4()) };
    if cr4 & CR4_LA57 != 0 {
        return None;
    }
    walk_page_tables(cr3, va, |entry_phys| {
        // SAFETY: entry_phys is a page-table page reachable
        // through the direct map (offset published by narf-memory
        // before kernel tests run; identity before that, when the
        // kernel still runs on firmware/loader mappings where
        // phys is directly dereferenceable).
        unsafe { core::ptr::read_volatile(narf_lib::directmap::pv_ptr::<u64>(entry_phys)) }
    })
}

// ---------------------------------------------------------------------
// VMX instruction helpers. Success is CF=0 and ZF=0 (SDM, each
// instruction's "VMX Instruction Information" / flags affected).
// ---------------------------------------------------------------------

const RFLAGS_CF: u64 = 1 << 0;
const RFLAGS_ZF: u64 = 1 << 6;

pub(crate) const fn vmx_succeeded(rflags: u64) -> bool {
    rflags & (RFLAGS_CF | RFLAGS_ZF) == 0
}

/// # Safety
/// CPL=0, CR4.VMXE set, `phys` names a valid VMXON region, and
/// the CPU is not already in VMX operation.
unsafe fn vmxon(phys: u64) -> u64 {
    let flags: u64;
    // SAFETY: caller-asserted; operand is the address of the
    // physical-address qword the instruction reads.
    unsafe {
        asm!(
            "vmxon qword ptr [{p}]",
            "pushfq",
            "pop {f}",
            p = in(reg) &phys,
            f = out(reg) flags,
        );
    }
    flags
}

/// # Safety
/// CPL=0 and the CPU is in VMX operation with no current VMCS
/// that must survive (callers VMCLEAR first).
unsafe fn vmxoff() -> u64 {
    let flags: u64;
    // SAFETY: caller-asserted.
    unsafe {
        asm!("vmxoff", "pushfq", "pop {f}", f = out(reg) flags);
    }
    flags
}

/// # Safety
/// CPL=0, in VMX operation, `phys` names a VMCS region.
pub(crate) unsafe fn vmclear(phys: u64) -> u64 {
    let flags: u64;
    // SAFETY: caller-asserted.
    unsafe {
        asm!(
            "vmclear qword ptr [{p}]",
            "pushfq",
            "pop {f}",
            p = in(reg) &phys,
            f = out(reg) flags,
        );
    }
    flags
}

/// # Safety
/// CPL=0, in VMX operation, `phys` names a VMCS region whose
/// header carries the right revision id.
pub(crate) unsafe fn vmptrld(phys: u64) -> u64 {
    let flags: u64;
    // SAFETY: caller-asserted.
    unsafe {
        asm!(
            "vmptrld qword ptr [{p}]",
            "pushfq",
            "pop {f}",
            p = in(reg) &phys,
            f = out(reg) flags,
        );
    }
    flags
}

/// # Safety
/// CPL=0, in VMX operation, a VMCS is current, `field` is a
/// valid VMCS field encoding (SDM Appendix B).
pub(crate) unsafe fn vmwrite(field: u32, value: u64) -> u64 {
    let flags: u64;
    // SAFETY: caller-asserted. Intel syntax: VMWRITE r/m64, r64
    // takes the field encoding in the destination operand and the
    // value in the source operand.
    unsafe {
        asm!(
            "vmwrite {f}, {v}",
            "pushfq",
            "pop {flags}",
            f = in(reg) field as u64,
            v = in(reg) value,
            flags = out(reg) flags,
        );
    }
    flags
}

/// # Safety
/// Same as [`vmwrite`].
pub(crate) unsafe fn vmread(field: u32) -> (u64, u64) {
    let value: u64;
    let flags: u64;
    // SAFETY: caller-asserted. Intel syntax: VMREAD r/m64, r64
    // takes the field encoding in the source operand and delivers
    // the value to the destination operand (the mirror image of
    // VMWRITE; SDM instruction reference for both).
    unsafe {
        asm!(
            "vmread {v}, {f}",
            "pushfq",
            "pop {flags}",
            f = in(reg) field as u64,
            v = out(reg) value,
            flags = out(reg) flags,
        );
    }
    (value, flags)
}

/// 128-bit INVEPT/INVVPID descriptor operand.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
struct Descriptor128([u64; 2]);

/// INVEPT single-context (type 1, SDM "INVEPT"): invalidate EPT
/// translations for one EPTP.
///
/// # Safety
/// CPL=0, in VMX operation, EPT and INVEPT single-context are
/// advertised in IA32_VMX_EPT_VPID_CAP.
pub unsafe fn invept_single_context(eptp: u64) {
    // Descriptor: EPTP qword + reserved qword (SDM, INVEPT
    // operand format), 128-bit aligned as the operand requires.
    let descriptor = Descriptor128([eptp, 0u64]);
    // SAFETY: caller-asserted capability; descriptor is 16-byte
    // aligned by array-of-u64 layout requirement of the operand
    // (the instruction reads 128 bits; alignment faults are not
    // architected for INVEPT, but keep it naturally aligned).
    unsafe {
        asm!(
            "invept {t}, xmmword ptr [{d}]",
            t = in(reg) 1u64,
            d = in(reg) descriptor.0.as_ptr(),
        );
    }
}

/// INVVPID single-context (type 1, SDM "INVVPID"): invalidate
/// translations tagged with one VPID.
///
/// # Safety
/// CPL=0, in VMX operation, VPID and INVVPID single-context are
/// advertised.
pub unsafe fn invvpid_single_context(vpid: u16) {
    // Descriptor: VPID in bits 15:0 of the first qword, linear
    // address qword (unused for single-context).
    let descriptor = Descriptor128([vpid as u64, 0u64]);
    // SAFETY: caller-asserted capability.
    unsafe {
        asm!(
            "invvpid {t}, xmmword ptr [{d}]",
            t = in(reg) 1u64,
            d = in(reg) descriptor.0.as_ptr(),
        );
    }
}

// ---------------------------------------------------------------------
// Control selection. Pure over the capability MSRs so fixtures
// can pin the exact desired/adjusted values.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Controls {
    pub pin_based: u32,
    pub primary: u32,
    pub secondary: u32,
    pub exit: u32,
    pub entry: u32,
}

/// Desired controls for the P1 guest, adjusted against the
/// allowed-0/allowed-1 masks. Required controls that the part
/// cannot set are a refusal, not a silent downgrade: without
/// EPT/VPID/unrestricted-guest/MSR-bitmaps the P1 contract
/// (pinned memslot, default-deny MSRs, paging-off guest) does
/// not hold.
pub fn compute_controls(caps: &VmxCapabilityMsrs) -> Result<Controls, VmxError> {
    fn require(caps: ControlCaps, bit: u32, name: &'static str) -> Result<(), VmxError> {
        if caps.can_enable(bit) {
            Ok(())
        } else {
            Err(VmxError::MissingControl(name))
        }
    }
    // Pin-based: external interrupts and NMIs exit to the host.
    // No virtual NMIs, no posted interrupts, no preemption timer
    // in P1 (interrupt virtualization is P3).
    let pin_desired = pin::EXTERNAL_INTERRUPT_EXITING | pin::NMI_EXITING;
    require(
        caps.pin_based,
        pin::EXTERNAL_INTERRUPT_EXITING,
        "pin-based external-interrupt exiting",
    )?;
    require(caps.pin_based, pin::NMI_EXITING, "pin-based NMI exiting")?;

    // Primary: HLT and all I/O exit; MSR bitmaps on (default-deny
    // is the bitmap contents, all-ones); MOV DR exits so the guest
    // cannot touch host debug registers; CR3 load/store exit
    // (guest paging is off and CR3 is not the guest's to change);
    // RDTSC/RDPMC/MONITOR/MWAIT exit and are denied/filtered
    // rather than leaking host timing state. Secondary controls
    // activated. Interrupt/NMI window exiting is *not* in the
    // base set: it is armed per-entry by the caller when an
    // injection is pending (see `Vcpu::arm_interrupt_window`).
    let primary_desired = proc_primary::HLT_EXITING
        | proc_primary::UNCONDITIONAL_IO_EXITING
        | proc_primary::USE_MSR_BITMAPS
        | proc_primary::MOV_DR_EXITING
        | proc_primary::CR3_LOAD_EXITING
        | proc_primary::CR3_STORE_EXITING
        | proc_primary::RDTSC_EXITING
        | proc_primary::RDPMC_EXITING
        | proc_primary::MONITOR_EXITING
        | proc_primary::MWAIT_EXITING
        | proc_primary::ACTIVATE_SECONDARY_CONTROLS;
    for (bit, name) in [
        (proc_primary::HLT_EXITING, "HLT exiting"),
        (
            proc_primary::UNCONDITIONAL_IO_EXITING,
            "unconditional I/O exiting",
        ),
        (proc_primary::USE_MSR_BITMAPS, "MSR bitmaps"),
        (
            proc_primary::ACTIVATE_SECONDARY_CONTROLS,
            "activate secondary controls",
        ),
    ] {
        require(caps.primary_proc_based, bit, name)?;
    }

    // Secondary: EPT + VPID + unrestricted guest are the P1
    // contract. Descriptor-table exiting and WBINVD exiting are
    // taken when offered (deny-by-exit); APIC virtualization,
    // VMCS shadowing (nested), PML, XSAVES stay off.
    let mut secondary_desired = proc_secondary::ENABLE_EPT
        | proc_secondary::ENABLE_VPID
        | proc_secondary::UNRESTRICTED_GUEST;
    for (bit, name) in [
        (proc_secondary::ENABLE_EPT, "EPT"),
        (proc_secondary::ENABLE_VPID, "VPID"),
        (proc_secondary::UNRESTRICTED_GUEST, "unrestricted guest"),
    ] {
        if !caps.secondary_can_enable(bit) {
            return Err(VmxError::MissingControl(name));
        }
    }
    for bit in [
        proc_secondary::DESCRIPTOR_TABLE_EXITING,
        proc_secondary::WBINVD_EXITING,
        proc_secondary::RDRAND_EXITING,
        proc_secondary::RDSEED_EXITING,
    ] {
        if caps.secondary_can_enable(bit) {
            secondary_desired |= bit;
        }
    }

    // Exit: 64-bit host, save guest EFER and load host EFER (the
    // guest EFER is 0 for the 32-bit guest; the host's LME/LMA/NXE
    // must come back). PAT/perf-global/debug-control loads stay
    // off: guest WRMSR to them exits via the bitmap and is
    // denied, so host values are never guest-modified.
    //
    // PKRS is the exception: every VM exit saves IA32_PKRS into
    // the guest-state field whether software asks or not, so
    // without the load controls a guest that changed PKRS (or a
    // guest value loaded on entry) would leak into the host's
    // domain rights. When the part offers both load controls
    // they are taken together — entry loads the guest field,
    // exit loads the host field, which `run_once` refreshes
    // from the live MSR before every entry. A part offering
    // neither (no PKS) leaves both clear and the fields are
    // never written.
    let pkrs_load = caps.vm_exit.can_enable(vmx::exit_ctl::LOAD_IA32_PKRS)
        && caps.vm_entry.can_enable(vmx::entry_ctl::LOAD_IA32_PKRS);
    let mut exit_desired = vmx::exit_ctl::HOST_ADDRESS_SPACE_SIZE
        | vmx::exit_ctl::SAVE_IA32_EFER
        | vmx::exit_ctl::LOAD_IA32_EFER;
    if pkrs_load {
        exit_desired |= vmx::exit_ctl::LOAD_IA32_PKRS;
    }
    for (bit, name) in [
        (
            vmx::exit_ctl::HOST_ADDRESS_SPACE_SIZE,
            "host address-space size",
        ),
        (vmx::exit_ctl::SAVE_IA32_EFER, "save IA32_EFER on exit"),
        (vmx::exit_ctl::LOAD_IA32_EFER, "load IA32_EFER on exit"),
    ] {
        require(caps.vm_exit, bit, name)?;
    }

    // Entry: load guest EFER; IA32E-mode guest off (32-bit
    // protected-mode guest). No SMM entry, no debug-control load.
    let mut entry_desired = vmx::entry_ctl::LOAD_IA32_EFER;
    if pkrs_load {
        entry_desired |= vmx::entry_ctl::LOAD_IA32_PKRS;
    }
    require(
        caps.vm_entry,
        vmx::entry_ctl::LOAD_IA32_EFER,
        "load IA32_EFER on entry",
    )?;
    // IA32E_MODE_GUEST stays clear: 32-bit protected-mode guest.

    Ok(Controls {
        pin_based: caps.pin_based.adjust(pin_desired),
        primary: caps.primary_proc_based.adjust(primary_desired),
        secondary: caps.secondary_proc_based.adjust(secondary_desired),
        exit: caps.vm_exit.adjust(exit_desired),
        entry: caps.vm_entry.adjust(entry_desired),
    })
}

// ---------------------------------------------------------------------
// Per-CPU enable/disable.
// ---------------------------------------------------------------------

/// VMX operation state for one CPU. Constructed by
/// [`VmxCpu::enable`], torn down by [`VmxCpu::disable`]. Not
/// `Send`-guarded by the type system: the pinning contract is in
/// the module docs (P1 has no scheduler integration yet; the
/// future `virt/` crate owns pinning).
#[derive(Debug)]
pub struct VmxCpu {
    caps: VmxCapabilityMsrs,
    fixed: CrFixedBits,
    controls: Controls,
    saved_cr0: u64,
    saved_cr4: u64,
    enabled: bool,
}

impl VmxCpu {
    pub fn caps(&self) -> &VmxCapabilityMsrs {
        &self.caps
    }

    pub fn controls(&self) -> Controls {
        self.controls
    }

    /// CR0/CR4 fixed-bit envelope read at enable; the general
    /// guest path (`vmx_guest`) derives the hardware CR0/CR4
    /// it loads from these.
    pub fn fixed(&self) -> CrFixedBits {
        self.fixed
    }

    /// Enter VMX operation on the current CPU using the caller's
    /// VMXON region page.
    ///
    /// Sequence (SDM, "Enabling and Entering VMX Operation"):
    /// CPUID check; FEATURE_CONTROL (locked-disabled is reported
    /// as [`VmxError::FirmwareDisabled`] and never fought;
    /// unlocked is locked with VMXON-outside-SMX enabled, the
    /// Linux behaviour, preserving the in-SMX bit); capability
    /// and fixed-bit MSRs; required-control check; CR0/CR4 into
    /// the fixed-bit envelope (refusing if that would clear a
    /// host bit in use); VMXON. On any failure after CRs were
    /// touched, the saved CR0/CR4 are restored.
    ///
    /// # Safety
    /// CPL=0; the caller pins this thread to the current CPU
    /// until [`Self::disable`]; `vmxon_page` is pinned, owned,
    /// and stays alive until disable; no other agent owns VMX on
    /// this CPU.
    pub unsafe fn enable(vmxon_page: PinnedPage) -> Result<Self, VmxError> {
        // SAFETY: leaf 1 always defined.
        let (_, _, ecx, _) = unsafe { cpuid::cpuid(1, 0) };
        if !vmx::cpuid_advertises_vmx(ecx) {
            return Err(VmxError::NotSupported);
        }
        // SAFETY: CPL=0.
        let (current_cr0, current_cr4) = unsafe { (cr::read_cr0(), cr::read_cr4()) };
        if current_cr4 & vmx::CR4_VMXE != 0 {
            return Err(VmxError::AlreadyEnabled);
        }
        // SAFETY: CPL=0; FEATURE_CONTROL architectural with VMX.
        let fc_raw = unsafe { msr::rdmsr(vmx::MSR_IA32_FEATURE_CONTROL) };
        let fc_state = FeatureControlState::decode(fc_raw);
        if matches!(fc_state, FeatureControlState::LockedVmxDisabled { .. }) {
            return Err(VmxError::FirmwareDisabled);
        }
        if let Some(value) = fc_state.lock_with_vmx_enabled() {
            // SAFETY: CPL=0; MSR was unlocked, value sets lock +
            // VMXON-outside-SMX preserving the in-SMX bit.
            unsafe { msr::wrmsr(vmx::MSR_IA32_FEATURE_CONTROL, value) };
        }
        // SAFETY: VMX supported and FEATURE_CONTROL now locked
        // with VMXON outside SMX enabled.
        let caps = unsafe { vmx::read_capability_msrs() };
        // SAFETY: same.
        let fixed = unsafe {
            CrFixedBits {
                cr0_fixed0: msr::rdmsr(vmx::MSR_IA32_VMX_CR0_FIXED0),
                cr0_fixed1: msr::rdmsr(vmx::MSR_IA32_VMX_CR0_FIXED1),
                cr4_fixed0: msr::rdmsr(vmx::MSR_IA32_VMX_CR4_FIXED0),
                cr4_fixed1: msr::rdmsr(vmx::MSR_IA32_VMX_CR4_FIXED1),
            }
        };
        let controls = compute_controls(&caps)?;
        if !caps.ept_vpid.page_walk_length_4 || !caps.ept_vpid.ept_memory_type_wb {
            return Err(VmxError::MissingControl(
                "EPT 4-level walk with WB EPT paging structures",
            ));
        }
        let plan = EnablePlan::build(EnableInputs {
            cpuid_leaf1_ecx: ecx,
            // Post-lock state, so the plan carries no further
            // FEATURE_CONTROL write.
            feature_control_raw: 0b101,
            basic: caps.basic,
            fixed,
            current_cr0,
            current_cr4,
            vmxon_region_phys: vmxon_page.phys,
            vmxon_region_size: 4096,
        })?;
        // Refuse to clear any host CR bit currently in use. The
        // planned values only ever *add* fixed-0 bits and VMXE
        // on parts whose FIXED1 covers the host's feature bits;
        // anything else is a host-isolation downgrade.
        if plan.planned_cr0 & current_cr0 != current_cr0
            || plan.planned_cr4 & current_cr4 != current_cr4
        {
            return Err(VmxError::IncompatibleHostCr);
        }
        // SAFETY: caller-pinned page.
        unsafe {
            vmxon_page.zero();
            vmxon_page.write_region_header(plan.vmxon_region_header);
        }
        // SAFETY: CPL=0; planned values are inside the fixed-bit
        // envelope and only add bits to the current values.
        unsafe {
            if plan.planned_cr0 != current_cr0 {
                cr::write_cr0(plan.planned_cr0);
            }
            cr::write_cr4(plan.planned_cr4);
        }
        // SAFETY: CR4.VMXE set, CR0/CR4 in envelope, region
        // header written, CPU not already in VMX operation.
        let flags = unsafe { vmxon(vmxon_page.phys) };
        if !vmx_succeeded(flags) {
            // SAFETY: restore exactly what was changed; VMXON
            // failed so the CPU is not in VMX operation and
            // clearing VMXE is legal.
            unsafe {
                cr::write_cr4(current_cr4);
                if plan.planned_cr0 != current_cr0 {
                    cr::write_cr0(current_cr0);
                }
            }
            return Err(VmxError::InstructionFailed {
                op: "VMXON",
                rflags: flags,
            });
        }
        Ok(Self {
            caps,
            fixed,
            controls,
            saved_cr0: current_cr0,
            saved_cr4: current_cr4,
            enabled: true,
        })
    }

    /// Leave VMX operation and restore the CR0/CR4 saved at
    /// enable. The caller must VMCLEAR every VMCS first
    /// ([`Vcpu::teardown`]); VMXOFF with a current VMCS is a
    /// caller bug this cannot detect cheaply.
    ///
    /// # Safety
    /// Same pinning/ownership contract as [`Self::enable`]; this
    /// CPU is the one that enabled, and no VMCS is current.
    pub unsafe fn disable(&mut self) -> Result<(), VmxError> {
        if !self.enabled {
            return Ok(());
        }
        // SAFETY: caller-asserted in VMX operation, no current
        // VMCS.
        let flags = unsafe { vmxoff() };
        if !vmx_succeeded(flags) {
            // Still in VMX operation: clearing CR4.VMXE here
            // would #GP. Leave CRs untouched and report.
            return Err(VmxError::InstructionFailed {
                op: "VMXOFF",
                rflags: flags,
            });
        }
        self.enabled = false;
        // SAFETY: out of VMX operation; restore saved values.
        unsafe {
            cr::write_cr4(self.saved_cr4);
            cr::write_cr0(self.saved_cr0);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Guest general-purpose registers. RSP/RIP/RFLAGS live in the
// VMCS; everything else is loaded/stored by the entry asm, so
// the field order is an asm contract (offsets asserted below).
// ---------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone, Default, PartialEq, Eq, Debug)]
pub struct GuestRegs {
    pub rax: u64,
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
    assert!(core::mem::offset_of!(GuestRegs, rax) == 0);
    assert!(core::mem::offset_of!(GuestRegs, rbx) == 8);
    assert!(core::mem::offset_of!(GuestRegs, rcx) == 16);
    assert!(core::mem::offset_of!(GuestRegs, rdx) == 24);
    assert!(core::mem::offset_of!(GuestRegs, rsi) == 32);
    assert!(core::mem::offset_of!(GuestRegs, rdi) == 40);
    assert!(core::mem::offset_of!(GuestRegs, rbp) == 48);
    assert!(core::mem::offset_of!(GuestRegs, r8) == 56);
    assert!(core::mem::offset_of!(GuestRegs, r9) == 64);
    assert!(core::mem::offset_of!(GuestRegs, r10) == 72);
    assert!(core::mem::offset_of!(GuestRegs, r11) == 80);
    assert!(core::mem::offset_of!(GuestRegs, r12) == 88);
    assert!(core::mem::offset_of!(GuestRegs, r13) == 96);
    assert!(core::mem::offset_of!(GuestRegs, r14) == 104);
    assert!(core::mem::offset_of!(GuestRegs, r15) == 112);
};

/// Guest configuration for the P1 flat guest.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct GuestConfig {
    /// Guest RIP (linear = guest-physical; paging off).
    pub rip: u64,
    /// Guest RSP.
    pub rsp: u64,
    /// EPT pointer value (see [`eptp_value`]).
    pub eptp: u64,
    /// Virtual-processor ID; 0 is reserved for the host and
    /// refused.
    pub vpid: u16,
    /// Guest IA32_PKRS loaded on entry when the PKRS load
    /// controls are set (low 32 bits defined). Ignored on a
    /// part without them. The P1 guest runs paging-off, so this
    /// is state save/restore, not guest enforcement.
    pub pkrs: u64,
}

/// EPTP value for a 4-level EPT root (SDM, "EPT Translation
/// Mechanism" / EPTP format): bits 2:0 memory type of the EPT
/// paging structures (6 = WB), bits 5:3 page-walk length minus
/// one (3 = 4 levels), bit 6 accessed/dirty enable (left off in
/// P1 so EPT entries need no A/D handling), bits 51:12 root
/// physical address. Pure; fixture-validated.
pub const fn eptp_value(root_phys: u64) -> u64 {
    (root_phys & ENTRY_PHYS_MASK) | (3 << 3) | 6
}

/// One EPT entry (SDM, "EPT Translation Mechanism"): bits 2:0
/// read/write/execute, bits 5:3 memory type for a leaf (6 = WB;
/// ignored in non-leaf entries, written 0 there by the caller
/// passing `mem_type = 0`), bit 6 ignore-PAT, bits 51:12
/// physical address. Interim minimal encoding for the payload
/// fixture; the general builder is #3465.
pub const fn ept_entry(phys: u64, read: bool, write: bool, execute: bool, mem_type: u64) -> u64 {
    (phys & ENTRY_PHYS_MASK)
        | if read { 1 } else { 0 }
        | if write { 1 << 1 } else { 0 }
        | if execute { 1 << 2 } else { 0 }
        | (mem_type & 0x7) << 3
        | 1 << 6
}

/// Build the interim single-page EPT: GPA 0 maps to
/// `guest_ram_phys`, read/write/execute, WB. Tables are caller
/// pages (PML4/PDPT/PD/PT), zeroed here. Returns the EPTP.
/// Anything beyond one page is #3465's builder, not this.
///
/// # Safety
/// The four table pages are pinned, owned, writable through
/// their `virt` mappings, and stay alive while the EPTP is in a
/// VMCS; `guest_ram_phys` is a pinned page the guest may fully
/// access.
pub unsafe fn build_single_page_ept(
    pml4: PinnedPage,
    pdpt: PinnedPage,
    pd: PinnedPage,
    pt: PinnedPage,
    guest_ram_phys: u64,
) -> u64 {
    // SAFETY: caller-asserted pages; each table gets exactly its
    // entry 0 written after zeroing.
    unsafe {
        for page in [pml4, pdpt, pd, pt] {
            page.zero();
        }
        let write_entry = |page: PinnedPage, value: u64| {
            // SAFETY: caller-asserted table page.
            core::ptr::write_volatile(page.virt as *mut u64, value)
        };
        // Non-leaf entries: full RWX permission for the subtree,
        // memory-type bits reserved-zero.
        write_entry(pml4, ept_entry(pdpt.phys, true, true, true, 0));
        write_entry(pdpt, ept_entry(pd.phys, true, true, true, 0));
        write_entry(pd, ept_entry(pt.phys, true, true, true, 0));
        write_entry(pt, ept_entry(guest_ram_phys, true, true, true, 6));
    }
    eptp_value(pml4.phys)
}

// ---------------------------------------------------------------------
// Host state capture.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, Default, PartialEq, Eq, Debug)]
pub struct HostState {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub es_selector: u16,
    pub cs_selector: u16,
    pub ss_selector: u16,
    pub ds_selector: u16,
    pub fs_selector: u16,
    pub gs_selector: u16,
    pub tr_selector: u16,
    pub fs_base: u64,
    pub gs_base: u64,
    pub tr_base: u64,
    pub gdtr_base: u64,
    pub idtr_base: u64,
    pub sysenter_cs: u32,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub efer: u64,
    pub pat: u64,
    /// Host IA32_PKRS at capture (0 when CR4.PKS is clear, where
    /// the MSR does not exist). Written to the host-state field
    /// only when the exit load control is set, and refreshed by
    /// `Vcpu::run_once` before every entry.
    pub pkrs: u64,
}

/// A CPU's GDTR, limit included. A VM exit loads its base from
/// the VMCS and sets the limit to 0xFFFF (SDM "Loading Host
/// Segment and Descriptor-Table Registers"), far past the end
/// of the table. The host loads its own GDTR again after every
/// exit (Linux `vmx_prepare_switch_to_host`,
/// `load_fixmap_gdt`).
///
/// The exit does the same to the IDTR, where it changes nothing:
/// no vector reaches past a full table. The TR limit it leaves,
/// 0x67, is the one every CPU's TSS has.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostGdtr([u8; 10]);

impl HostGdtr {
    /// The GDTR of the CPU executing this.
    pub(crate) fn read() -> Self {
        let mut image = [0u8; 10];
        // SAFETY: SGDT stores ten bytes, which `image` has, and
        // does nothing else.
        unsafe {
            asm!("sgdt [{p}]", p = in(reg) image.as_mut_ptr(), options(nostack, preserves_flags));
        }
        Self(image)
    }

    pub(crate) fn base(&self) -> u64 {
        let b = &self.0;
        u64::from_le_bytes([b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9]])
    }

    pub(crate) fn limit(&self) -> u16 {
        u16::from_le_bytes([self.0[0], self.0[1]])
    }

    /// Load it again.
    ///
    /// # Safety
    /// CPL 0, on the CPU [`Self::read`] ran on.
    pub(crate) unsafe fn load(&self) {
        // SAFETY: the image is the one this CPU's own GDTR had,
        // so it names the live table and nothing cached from it
        // goes stale.
        unsafe {
            asm!(
                "lgdt [{p}]",
                p = in(reg) self.0.as_ptr(),
                options(readonly, nostack, preserves_flags)
            );
        }
    }
}

/// Base address from a 16-byte system-segment descriptor (TSS):
/// base[15:0] bytes 2-3, base[23:16] byte 4, base[31:24] byte 7,
/// base[63:32] bytes 8-11 (SDM, segment descriptor format).
/// Pure; fixture-validated.
pub const fn system_descriptor_base(desc: &[u8; 16]) -> u64 {
    (desc[2] as u64)
        | (desc[3] as u64) << 8
        | (desc[4] as u64) << 16
        | (desc[7] as u64) << 24
        | (desc[8] as u64) << 32
        | (desc[9] as u64) << 40
        | (desc[10] as u64) << 48
        | (desc[11] as u64) << 56
}

/// Capture the host state a VM exit must restore. Selector RPL/TI
/// bits are masked off: VMCS host-state checks require RPL=0,
/// TI=0 for CS/SS/TR (SDM, "Checks on Host Segment and
/// Descriptor-Table Registers").
///
/// # Safety
/// CPL=0, in VMX operation (so CR4 carries VMXE as the host
/// state must), GDT/IDT are the live host tables.
pub unsafe fn capture_host_state() -> HostState {
    let mut s = HostState::default();
    // SAFETY: CPL=0 register reads throughout this function.
    unsafe {
        s.cr0 = cr::read_cr0();
        s.cr3 = cr::read_cr3();
        s.cr4 = cr::read_cr4();
        macro_rules! selector {
            ($name:literal) => {{
                let v: u16;
                asm!(
                    concat!("mov {v:x}, ", $name),
                    v = out(reg) v,
                    options(nomem, nostack, preserves_flags)
                );
                v & !7u16
            }};
        }
        s.es_selector = selector!("es");
        s.cs_selector = selector!("cs");
        s.ss_selector = selector!("ss");
        s.ds_selector = selector!("ds");
        s.fs_selector = selector!("fs");
        s.gs_selector = selector!("gs");
        let tr: u16;
        asm!("str {v:x}", v = out(reg) tr, options(nomem, nostack, preserves_flags));
        s.tr_selector = tr & !7u16;

        let mut idtr = [0u8; 10];
        asm!("sidt [{p}]", p = in(reg) idtr.as_mut_ptr(), options(nostack, preserves_flags));
        s.gdtr_base = HostGdtr::read().base();
        s.idtr_base = u64::from_le_bytes([
            idtr[2], idtr[3], idtr[4], idtr[5], idtr[6], idtr[7], idtr[8], idtr[9],
        ]);
        // TR base from the live GDT descriptor. The GDT base is a
        // kernel VA, directly dereferenceable at CPL=0.
        let desc_ptr = (s.gdtr_base as *const u8).add((s.tr_selector as usize >> 3) * 8);
        let mut desc = [0u8; 16];
        core::ptr::copy_nonoverlapping(desc_ptr, desc.as_mut_ptr(), 16);
        s.tr_base = system_descriptor_base(&desc);

        s.fs_base = msr::rdmsr(MSR_IA32_FS_BASE);
        s.gs_base = msr::rdmsr(MSR_IA32_GS_BASE);
        s.sysenter_cs = msr::rdmsr(MSR_IA32_SYSENTER_CS) as u32;
        s.sysenter_esp = msr::rdmsr(MSR_IA32_SYSENTER_ESP);
        s.sysenter_eip = msr::rdmsr(MSR_IA32_SYSENTER_EIP);
        s.efer = msr::rdmsr(msr::IA32_EFER);
        s.pat = msr::rdmsr(MSR_IA32_PAT);
        // IA32_PKRS exists only with CR4.PKS (bit 24).
        if s.cr4 & (1 << 24) != 0 {
            s.pkrs = msr::rdmsr(msr::IA32_PKRS);
        }
    }
    s
}

// ---------------------------------------------------------------------
// VMCS construction. The full field-write list is built purely
// first (fixture-validated: encodings decode, no duplicates, key
// values exact), then applied with VMWRITE.
// ---------------------------------------------------------------------

/// Upper bound on VMCS fields written at construction.
pub const MAX_VMCS_WRITES: usize = 128;

#[derive(Copy, Clone, Debug)]
pub struct VmcsWrites {
    pub entries: [(u32, u64); MAX_VMCS_WRITES],
    pub len: usize,
}

impl VmcsWrites {
    fn new() -> Self {
        Self {
            entries: [(0, 0); MAX_VMCS_WRITES],
            len: 0,
        }
    }

    fn push(&mut self, field: u32, value: u64) {
        debug_assert!(self.len < MAX_VMCS_WRITES);
        if self.len < MAX_VMCS_WRITES {
            self.entries[self.len] = (field, value);
            self.len += 1;
        }
    }

    pub fn get(&self, field: u32) -> Option<u64> {
        self.entries[..self.len]
            .iter()
            .find(|(f, _)| *f == field)
            .map(|(_, v)| *v)
    }
}

/// Guest CR0 for the flat guest: fixed-0 bits forced, PE set,
/// PG clear (unrestricted guest permits PG=0 despite the fixed-0
/// PG bit; SDM "Checks on Guest Control Registers, Debug
/// Registers, and MSRs"), TS set so FP/SIMD raises #NM rather
/// than touching host XSAVE state. Pure.
pub const fn guest_cr0(fixed: CrFixedBits) -> u64 {
    (fixed.cr0_fixed0 & !CR0_PG) | CR0_PE | CR0_TS
}

/// Guest CR4: the fixed-0 bits (which include VMXE on parts that
/// require it in VMX operation). The guest/host mask owns VMXE
/// and the read shadow hides it, mirroring Linux `vmx_set_cr4`:
/// the VMCS field carries the host bit, the guest reads it as 0,
/// and a guest write to it exits. Pure.
pub const fn guest_cr4(fixed: CrFixedBits) -> u64 {
    fixed.cr4_fixed0
}

/// Build every VMCS field write for the P1 guest. `msr_bitmap_phys`
/// is the all-ones (default-deny) bitmap page. Host RSP/RIP are
/// deliberately absent: the entry asm writes them per entry
/// (HOST_RSP is its own frame, HOST_RIP its exit stub).
pub fn build_vmcs_writes(
    controls: Controls,
    fixed: CrFixedBits,
    host: &HostState,
    config: &GuestConfig,
    msr_bitmap_phys: u64,
) -> VmcsWrites {
    let mut w = VmcsWrites::new();
    // -- Control fields --
    w.push(field::VIRTUAL_PROCESSOR_ID, config.vpid as u64);
    w.push(field::MSR_BITMAP_ADDRESS, msr_bitmap_phys);
    w.push(field::EPT_POINTER, config.eptp);
    w.push(field::TSC_OFFSET, 0);
    // No I/O bitmaps (unconditional I/O exiting), no APIC
    // virtualization pages, no PML, no VM functions: addresses 0.
    w.push(field::IO_BITMAP_A_ADDRESS, 0);
    w.push(field::IO_BITMAP_B_ADDRESS, 0);
    w.push(field::VIRTUAL_APIC_ADDRESS, 0);
    w.push(field::APIC_ACCESS_ADDRESS, 0);
    w.push(field::PML_ADDRESS, 0);
    w.push(field::VM_FUNCTION_CONTROLS, 0);
    w.push(
        field::PIN_BASED_VM_EXECUTION_CONTROLS,
        controls.pin_based as u64,
    );
    w.push(
        field::PRIMARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS,
        controls.primary as u64,
    );
    w.push(
        field::SECONDARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS,
        controls.secondary as u64,
    );
    // Exception bitmap 0: guest exceptions go to the guest IDT
    // (limit 0, so an unhandled exception triple-faults and
    // exits). #GP/#UD injection for denied MSR/VMX access is
    // explicit in the exit handler, not via the bitmap.
    w.push(field::EXCEPTION_BITMAP, 0);
    w.push(field::PAGE_FAULT_ERROR_CODE_MASK, 0);
    w.push(field::PAGE_FAULT_ERROR_CODE_MATCH, 0);
    w.push(field::CR3_TARGET_COUNT, 0);
    w.push(field::VM_EXIT_CONTROLS, controls.exit as u64);
    // No MSR load/store lists: the counts must be written
    // (VMCS contents after VMCLEAR are not architecturally
    // zero), and zero means the list addresses are unused.
    w.push(field::VM_EXIT_MSR_STORE_COUNT, 0);
    w.push(field::VM_EXIT_MSR_LOAD_COUNT, 0);
    w.push(field::VM_ENTRY_MSR_LOAD_COUNT, 0);
    w.push(field::VM_ENTRY_CONTROLS, controls.entry as u64);
    w.push(field::VM_ENTRY_INTERRUPTION_INFORMATION, 0);
    w.push(field::VM_ENTRY_EXCEPTION_ERROR_CODE, 0);
    w.push(field::VM_ENTRY_INSTRUCTION_LENGTH, 0);
    w.push(field::TPR_THRESHOLD, 0);
    // CR0 mask owns PE/PG; shadow is the value the guest reads.
    // A guest MOV CR0 changing PE/PG exits (CR-access) and is
    // denied; other CR0 bits are the guest's within fixed bits.
    w.push(field::CR0_GUEST_HOST_MASK, CR0_PE | CR0_PG);
    w.push(field::CR0_READ_SHADOW, guest_cr0(fixed));
    // CR4 mask owns VMXE (nested off); shadow hides it.
    w.push(field::CR4_GUEST_HOST_MASK, vmx::CR4_VMXE);
    w.push(field::CR4_READ_SHADOW, guest_cr4(fixed) & !vmx::CR4_VMXE);

    // -- Guest state: flat 32-bit protected mode, paging off --
    w.push(field::GUEST_ES_SELECTOR, 0x10);
    w.push(field::GUEST_CS_SELECTOR, 0x08);
    w.push(field::GUEST_SS_SELECTOR, 0x10);
    w.push(field::GUEST_DS_SELECTOR, 0x10);
    w.push(field::GUEST_FS_SELECTOR, 0x10);
    w.push(field::GUEST_GS_SELECTOR, 0x10);
    w.push(field::GUEST_LDTR_SELECTOR, 0);
    w.push(field::GUEST_TR_SELECTOR, 0x18);
    w.push(field::VMCS_LINK_POINTER, u64::MAX);
    w.push(field::GUEST_IA32_DEBUGCTL, 0);
    w.push(field::GUEST_IA32_PAT, PAT_RESET);
    // 32-bit guest: EFER LME/LMA clear. NXE clear (no paging).
    w.push(field::GUEST_IA32_EFER, 0);
    w.push(field::GUEST_IA32_PERF_GLOBAL_CTRL, 0);
    if controls.entry & vmx::entry_ctl::LOAD_IA32_PKRS != 0 {
        w.push(field::GUEST_IA32_PKRS, config.pkrs & 0xFFFF_FFFF);
    }
    for (limit_field, rights_field, rights) in [
        (
            field::GUEST_ES_LIMIT,
            field::GUEST_ES_ACCESS_RIGHTS,
            GUEST_DS_ACCESS_RIGHTS,
        ),
        (
            field::GUEST_CS_LIMIT,
            field::GUEST_CS_ACCESS_RIGHTS,
            GUEST_CS_ACCESS_RIGHTS,
        ),
        (
            field::GUEST_SS_LIMIT,
            field::GUEST_SS_ACCESS_RIGHTS,
            GUEST_DS_ACCESS_RIGHTS,
        ),
        (
            field::GUEST_DS_LIMIT,
            field::GUEST_DS_ACCESS_RIGHTS,
            GUEST_DS_ACCESS_RIGHTS,
        ),
        (
            field::GUEST_FS_LIMIT,
            field::GUEST_FS_ACCESS_RIGHTS,
            GUEST_DS_ACCESS_RIGHTS,
        ),
        (
            field::GUEST_GS_LIMIT,
            field::GUEST_GS_ACCESS_RIGHTS,
            GUEST_DS_ACCESS_RIGHTS,
        ),
    ] {
        w.push(limit_field, 0xFFFF_FFFF);
        w.push(rights_field, rights as u64);
    }
    w.push(field::GUEST_LDTR_LIMIT, 0);
    w.push(
        field::GUEST_LDTR_ACCESS_RIGHTS,
        GUEST_LDTR_ACCESS_RIGHTS as u64,
    );
    w.push(field::GUEST_TR_LIMIT, 0xFFFF);
    w.push(field::GUEST_TR_ACCESS_RIGHTS, GUEST_TR_ACCESS_RIGHTS as u64);
    w.push(field::GUEST_GDTR_LIMIT, 0);
    w.push(field::GUEST_IDTR_LIMIT, 0);
    w.push(field::GUEST_INTERRUPTIBILITY_STATE, 0);
    w.push(field::GUEST_ACTIVITY_STATE, 0);
    w.push(field::GUEST_SMBASE, 0);
    w.push(field::GUEST_IA32_SYSENTER_CS, 0);
    w.push(field::GUEST_CR0, guest_cr0(fixed));
    w.push(field::GUEST_CR3, 0);
    w.push(field::GUEST_CR4, guest_cr4(fixed));
    for base_field in [
        field::GUEST_ES_BASE,
        field::GUEST_CS_BASE,
        field::GUEST_SS_BASE,
        field::GUEST_DS_BASE,
        field::GUEST_FS_BASE,
        field::GUEST_GS_BASE,
        field::GUEST_LDTR_BASE,
        field::GUEST_TR_BASE,
        field::GUEST_GDTR_BASE,
        field::GUEST_IDTR_BASE,
    ] {
        w.push(base_field, 0);
    }
    w.push(field::GUEST_DR7, DR7_RESET);
    w.push(field::GUEST_RSP, config.rsp);
    w.push(field::GUEST_RIP, config.rip);
    // Reserved bit 1 set, IF clear: the P1 guest runs with
    // interrupts masked; external interrupts exit to the host
    // regardless (pin-based control).
    w.push(field::GUEST_RFLAGS, 0x2);
    w.push(field::GUEST_PENDING_DEBUG_EXCEPTIONS, 0);
    w.push(field::GUEST_IA32_SYSENTER_ESP, 0);
    w.push(field::GUEST_IA32_SYSENTER_EIP, 0);

    // -- Host state (RSP/RIP written by the entry asm) --
    w.push(field::HOST_ES_SELECTOR, host.es_selector as u64);
    w.push(field::HOST_CS_SELECTOR, host.cs_selector as u64);
    w.push(field::HOST_SS_SELECTOR, host.ss_selector as u64);
    w.push(field::HOST_DS_SELECTOR, host.ds_selector as u64);
    w.push(field::HOST_FS_SELECTOR, host.fs_selector as u64);
    w.push(field::HOST_GS_SELECTOR, host.gs_selector as u64);
    w.push(field::HOST_TR_SELECTOR, host.tr_selector as u64);
    w.push(field::HOST_IA32_PAT, host.pat);
    w.push(field::HOST_IA32_EFER, host.efer);
    w.push(field::HOST_IA32_PERF_GLOBAL_CTRL, 0);
    if controls.exit & vmx::exit_ctl::LOAD_IA32_PKRS != 0 {
        w.push(field::HOST_IA32_PKRS, host.pkrs & 0xFFFF_FFFF);
    }
    w.push(field::HOST_IA32_SYSENTER_CS, host.sysenter_cs as u64);
    w.push(field::HOST_CR0, host.cr0);
    w.push(field::HOST_CR3, host.cr3);
    w.push(field::HOST_CR4, host.cr4);
    w.push(field::HOST_FS_BASE, host.fs_base);
    w.push(field::HOST_GS_BASE, host.gs_base);
    w.push(field::HOST_TR_BASE, host.tr_base);
    w.push(field::HOST_GDTR_BASE, host.gdtr_base);
    w.push(field::HOST_IDTR_BASE, host.idtr_base);
    w.push(field::HOST_IA32_SYSENTER_ESP, host.sysenter_esp);
    w.push(field::HOST_IA32_SYSENTER_EIP, host.sysenter_eip);
    w
}

// ---------------------------------------------------------------------
// Exit decode and handling policy. Pure decode first; the run
// loop applies the default policy and defers I/O, VMCALL, and
// EPT-violation (MMIO) exits to the caller's handler.
// ---------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum ExitKind {
    Hlt,
    Io {
        port: u16,
        size: u8,
        input: bool,
        /// OUT value from guest RAX (masked to `size`); for IN,
        /// the handler/default fills guest RAX.
        value: u64,
        string: bool,
        rep: bool,
    },
    /// EPT violation: guest-physical address that faulted, with
    /// the decoded qualification. This is the MMIO exit when the
    /// GPA is outside the memslot.
    EptViolation {
        guest_phys: u64,
        qualification: EptViolationQualification,
    },
    EptMisconfiguration {
        guest_phys: u64,
    },
    Cpuid {
        leaf: u32,
        subleaf: u32,
    },
    Rdmsr {
        index: u32,
    },
    Wrmsr {
        index: u32,
        value: u64,
    },
    Vmcall,
    TripleFault,
    ExternalInterrupt,
    InterruptWindow,
    NmiWindow,
    ExceptionOrNmi {
        interruption_info: u32,
    },
    CrAccess,
    MovDr,
    /// VM-entry failure reported as an exit (reason bit 31 set).
    EntryFailure {
        basic: BasicExitReason,
    },
    Other {
        basic: BasicExitReason,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Exit {
    pub kind: ExitKind,
    pub qualification: u64,
    pub instruction_len: u32,
    pub guest_rip: u64,
    pub guest_phys: u64,
}

/// Pure exit decode from the VMCS read-only fields plus the
/// guest registers the qualification alone does not carry
/// (CPUID leaf in RAX, MSR index in RCX, I/O value in RAX).
/// Fixture-validated.
pub fn decode_exit(
    raw_reason: u32,
    qualification: u64,
    instruction_len: u32,
    guest_rip: u64,
    guest_phys: u64,
    interruption_info: u32,
    regs: &GuestRegs,
) -> Exit {
    let reason = ExitReason::decode(raw_reason);
    let kind = if reason.vm_entry_failure {
        ExitKind::EntryFailure {
            basic: reason.basic,
        }
    } else {
        match reason.basic {
            BasicExitReason::Hlt => ExitKind::Hlt,
            BasicExitReason::IoInstruction => {
                let io = IoQualification::decode(qualification);
                ExitKind::Io {
                    port: io.port,
                    size: io.access_size,
                    input: io.input,
                    value: regs.rax,
                    string: io.string,
                    rep: io.rep,
                }
            }
            BasicExitReason::EptViolation => ExitKind::EptViolation {
                guest_phys,
                qualification: EptViolationQualification::decode(qualification),
            },
            BasicExitReason::EptMisconfiguration => ExitKind::EptMisconfiguration { guest_phys },
            BasicExitReason::Cpuid => ExitKind::Cpuid {
                leaf: regs.rax as u32,
                subleaf: regs.rcx as u32,
            },
            BasicExitReason::Rdmsr => ExitKind::Rdmsr {
                index: regs.rcx as u32,
            },
            BasicExitReason::Wrmsr => ExitKind::Wrmsr {
                index: regs.rcx as u32,
                value: (regs.rdx << 32) | (regs.rax & 0xFFFF_FFFF),
            },
            BasicExitReason::Vmcall => ExitKind::Vmcall,
            BasicExitReason::TripleFault => ExitKind::TripleFault,
            BasicExitReason::ExternalInterrupt => ExitKind::ExternalInterrupt,
            BasicExitReason::InterruptWindow => ExitKind::InterruptWindow,
            BasicExitReason::NmiWindow => ExitKind::NmiWindow,
            BasicExitReason::ExceptionOrNmi => ExitKind::ExceptionOrNmi { interruption_info },
            BasicExitReason::CrAccess => ExitKind::CrAccess,
            BasicExitReason::MovDr => ExitKind::MovDr,
            other => ExitKind::Other { basic: other },
        }
    };
    Exit {
        kind,
        qualification,
        instruction_len,
        guest_rip,
        guest_phys,
    }
}

/// Filtered guest CPUID. Policy for P1: pass the host result
/// through except (a) VMX is hidden (nested off: leaf 1 ECX bit
/// 5 clear), (b) the hypervisor-present bit (leaf 1 ECX bit 31)
/// is clear and hypervisor leaves 0x4000_0000..=0x4FFF_FFFF
/// return zero (no KVM paravirt surface is offered yet; offering
/// one is a P2/P3 decision), (c) XSAVE/OSXSAVE advertising is
/// left as the host reports but guest CR0.TS + XSETBV-exit deny
/// use. Topology/keys leakage through other leaves is a known
/// P1 limitation recorded for the `/dev/kvm` slice, where
/// KVM_SET_CPUID2 gives the VMM control. Pure; fixture-tested.
pub fn filter_cpuid(leaf: u32, host: (u32, u32, u32, u32)) -> (u32, u32, u32, u32) {
    if (0x4000_0000..=0x4FFF_FFFF).contains(&leaf) {
        return (0, 0, 0, 0);
    }
    let (eax, ebx, mut ecx, edx) = host;
    if leaf == 1 {
        ecx &= !vmx::CPUID_LEAF1_ECX_VMX;
        ecx &= !(1 << 31);
    }
    if leaf == 7 {
        // PKS (ECX bit 31) is not offered to the P1 guest: its
        // PKRS state is saved/restored by the load controls, but
        // guest CR4.PKS enforcement is the general path's
        // (`vmx_guest`), not this fixture's.
        ecx &= !(1 << 31);
    }
    (eax, ebx, ecx, edx)
}

/// VM-entry interruption-information field (SDM, "VM-Entry
/// Controls" / interruption-information format): bits 7:0
/// vector, bits 10:8 interruption type (3 = hardware exception),
/// bit 11 error-code valid, bit 31 valid. Pure.
pub const fn entry_interruption_info(vector: u8, error_code: Option<u32>) -> (u32, u32) {
    let info =
        (1u32 << 31) | (3 << 8) | vector as u32 | if error_code.is_some() { 1 << 11 } else { 0 };
    let code = match error_code {
        Some(code) => code,
        None => 0,
    };
    (info, code)
}

/// #GP(0) injection for denied MSR/CR/DR access (Linux KVM
/// injects #GP for unhandled RDMSR/WRMSR).
pub const fn inject_gp() -> (u32, u32) {
    entry_interruption_info(13, Some(0))
}

/// #UD injection for VMCALL/VMX instructions with no hypercall
/// surface (what the guest would see on bare metal without a
/// hypervisor).
pub const fn inject_ud() -> (u32, u32) {
    entry_interruption_info(6, None)
}

/// vCPU lifecycle. `Created` = VMCS built, never entered;
/// `Running` = entered at least once (VMRESUME from here);
/// terminal states refuse re-entry. Pure transitions so fixtures
/// pin them.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum VcpuState {
    Created,
    Running,
    Halted,
    Shutdown,
    Failed,
}

/// What the run loop does after an exit.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Flow {
    Resume,
    Halted,
    Shutdown,
    /// External interrupt / window exit: returned to the caller
    /// so host interrupt handling is never starved by the loop.
    Interrupted,
}

/// Default flow per exit kind before handler consultation.
/// I/O, VMCALL, and EPT violations are handler-decided and
/// report `Resume` here only as the no-handler default for I/O;
/// the loop special-cases them.
pub const fn default_flow(kind: &ExitKind) -> Flow {
    match kind {
        ExitKind::Hlt => Flow::Halted,
        ExitKind::TripleFault
        | ExitKind::EptMisconfiguration { .. }
        | ExitKind::EntryFailure { .. } => Flow::Shutdown,
        ExitKind::ExternalInterrupt
        | ExitKind::InterruptWindow
        | ExitKind::NmiWindow
        | ExitKind::ExceptionOrNmi { .. } => Flow::Interrupted,
        _ => Flow::Resume,
    }
}

pub const fn next_state(state: VcpuState, flow: Flow) -> VcpuState {
    match (state, flow) {
        (VcpuState::Created, Flow::Resume) => VcpuState::Running,
        (VcpuState::Created, Flow::Interrupted) => VcpuState::Running,
        (_, Flow::Halted) => VcpuState::Halted,
        (_, Flow::Shutdown) => VcpuState::Shutdown,
        (s, _) => s,
    }
}

/// Handler decision for exits the loop defers (I/O, VMCALL, EPT
/// violation). `advance_rip` moves guest RIP past the exiting
/// instruction (I/O and VMCALL emulation); MMIO handlers that
/// emulate the access set it, handlers that map the page and
/// retry leave it clear.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum HandlerAction {
    Resume { advance_rip: bool },
    Shutdown,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct RunOutcome {
    pub flow: Flow,
    pub exits: u32,
    pub last_exit: Exit,
}

// ---------------------------------------------------------------------
// Entry/exit asm. One naked routine enters the guest; a second
// naked stub is the VMCS host RIP. Frame contract between them:
// HOST_RSP points at a stack frame laid out by the entry routine
// as [regs_ptr, saved_rflags, enter_flags, r15, r14, r13, r12,
// rbp, rbx, return_address]. The exit stub stores guest GPRs
// through regs_ptr, clears them, fills the return stack if
// enter_flags ask for it, restores host callee-saved registers
// and RFLAGS (including IF as the caller left it), and returns 0
// to the entry routine's caller. A failed VMLAUNCH/VMRESUME falls
// through in the entry routine with the same frame intact and
// returns 1. Guest RSP/RIP/RFLAGS are VMCS fields, loaded by
// hardware on entry and saved by hardware on exit.
// ---------------------------------------------------------------------

/// VM-exit landing stub; its address goes in the VMCS host-RIP
/// field. Never called directly: hardware jumps here with guest
/// GPRs live, host RSP/RIP loaded from the VMCS, and interrupts
/// masked.
///
/// # Safety
/// Only entered via VM exit with the frame contract above.
#[unsafe(naked)]
unsafe extern "C" fn vmx_exit_stub() -> ! {
    naked_asm!(
        // rax = regs_ptr, [rsp] = guest rax.
        "xchg rax, [rsp]",
        "mov [rax + 8], rbx",
        "mov [rax + 16], rcx",
        "mov [rax + 24], rdx",
        "mov [rax + 32], rsi",
        "mov [rax + 40], rdi",
        "mov [rax + 48], rbp",
        "mov [rax + 56], r8",
        "mov [rax + 64], r9",
        "mov [rax + 72], r10",
        "mov [rax + 80], r11",
        "mov [rax + 88], r12",
        "mov [rax + 96], r13",
        "mov [rax + 104], r14",
        "mov [rax + 112], r15",
        // Guest rax was parked in the frame's first slot; rcx is
        // free now that guest rcx is stored.
        "mov rcx, [rsp]",
        "mov [rax + 0], rcx",
        clear_guest_registers!(),
        // Before the first RET. The fence keeps a mispredicted
        // skip from running on.
        "test byte ptr [rsp + 16], {fill_rsb}",
        "jz 2f",
        fill_return_stack!("rcx"),
        "2:",
        "lfence",
        "xor eax, eax",
        "add rsp, 8",
        "popfq",
        "add rsp, 8",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
        fill_rsb = const ENTER_FILL_RSB,
    )
}

/// Enter the guest. `flags` is `ENTER_LAUNCH` for a VMCS that is
/// not launched, plus `GuestEntry::asm_flags`. Returns 0 on VM
/// exit (guest GPRs stored to `regs`), 1 on VMLAUNCH/VMRESUME
/// failure (CF/ZF; the caller reads the VM-instruction-error
/// field).
///
/// # Safety
/// CPL=0, in VMX operation, the target VMCS is current and fully
/// programmed except host RSP/RIP (written here), `regs` is a
/// valid `GuestRegs`, and the caller is pinned to this CPU.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn vmx_enter(regs: *mut GuestRegs, flags: u64) -> u64 {
    naked_asm!(
        // SysV: regs in rdi, flags in rsi.
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "push rsi",
        "pushfq",
        "push rdi",
        "cli",
        // HOST_RSP = this frame; HOST_RIP = exit stub.
        // VMWRITE takes the field encoding in the destination
        // operand, the value in the source operand.
        "mov rax, 0x6C14",
        "vmwrite rax, rsp",
        "mov rax, 0x6C16",
        "lea rdx, [rip + {stub}]",
        "vmwrite rax, rdx",
        // Before rsi is overwritten with the guest value: ZF is
        // clear if the buffers are to be cleared, CF is set for
        // a launch. BT leaves ZF alone, and MOV both.
        "test sil, {clear_buffers}",
        "bt esi, {launch_bit}",
        "mov rax, [rdi + 0]",
        "mov rbx, [rdi + 8]",
        "mov rcx, [rdi + 16]",
        "mov rdx, [rdi + 24]",
        "mov rbp, [rdi + 48]",
        "mov r8, [rdi + 56]",
        "mov r9, [rdi + 64]",
        "mov r10, [rdi + 72]",
        "mov r11, [rdi + 80]",
        "mov r12, [rdi + 88]",
        "mov r13, [rdi + 96]",
        "mov r14, [rdi + 104]",
        "mov r15, [rdi + 112]",
        "mov rsi, [rdi + 32]",
        "mov rdi, [rdi + 40]",
        // Clear the CPU's buffers after the last access to host
        // data. VERW changes ZF alone, so CF still holds the
        // launch choice.
        "jz 4f",
        "verw word ptr [rip + {verw_selector}]",
        "4:",
        "jnc 2f",
        "vmlaunch",
        "jmp 3f",
        "2:",
        "vmresume",
        "3:",
        // VM-entry failure fallthrough: same frame as the exit
        // stub restores, return 1.
        "mov rax, 1",
        "add rsp, 8",
        "popfq",
        "add rsp, 8",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
        stub = sym vmx_exit_stub,
        verw_selector = sym VERW_SELECTOR,
        clear_buffers = const ENTER_CLEAR_BUFFERS,
        launch_bit = const ENTER_LAUNCH.trailing_zeros(),
    )
}

// ---------------------------------------------------------------------
// The vCPU.
// ---------------------------------------------------------------------

#[derive(Debug)]
pub struct Vcpu {
    vmcs_page: PinnedPage,
    regs: GuestRegs,
    state: VcpuState,
    base_primary: u32,
    primary_caps: ControlCaps,
    /// Entry/exit controls as built, for the PKRS load check.
    entry_controls: u32,
    exit_controls: u32,
    interrupt_window: bool,
    nmi_window: bool,
    pending_injection: Option<(u32, u32)>,
    tag: VcpuTag,
}

impl Vcpu {
    pub fn state(&self) -> VcpuState {
        self.state
    }

    pub fn regs(&self) -> &GuestRegs {
        &self.regs
    }

    pub fn regs_mut(&mut self) -> &mut GuestRegs {
        &mut self.regs
    }

    /// True when both PKRS load controls are set, so entry loads
    /// the guest IA32_PKRS field and exit loads the host field
    /// (and every exit saves the guest value back).
    pub fn pkrs_load_enabled(&self) -> bool {
        self.entry_controls & vmx::entry_ctl::LOAD_IA32_PKRS != 0
            && self.exit_controls & vmx::exit_ctl::LOAD_IA32_PKRS != 0
    }

    /// Guest IA32_PKRS as saved by the last exit (or as built).
    /// `None` when the load controls are off — the field may not
    /// exist on such a part, so it is not read.
    ///
    /// # Safety
    /// Same contract as [`Self::run_once`]: VMCS current.
    pub unsafe fn guest_pkrs(&self) -> Option<u64> {
        if !self.pkrs_load_enabled() {
            return None;
        }
        // SAFETY: VMCS current; field exists when the load
        // controls were offered and set.
        let (value, flags) = unsafe { vmread(field::GUEST_IA32_PKRS) };
        vmx_succeeded(flags).then_some(value & 0xFFFF_FFFF)
    }

    /// Set the guest IA32_PKRS the next entry loads. No-op when
    /// the load controls are off.
    ///
    /// # Safety
    /// Same contract as [`Self::run_once`]: VMCS current.
    pub unsafe fn set_guest_pkrs(&mut self, pkrs: u64) {
        if self.pkrs_load_enabled() {
            // SAFETY: as `guest_pkrs`.
            unsafe { vmwrite(field::GUEST_IA32_PKRS, pkrs & 0xFFFF_FFFF) };
        }
    }

    /// Build a vCPU: zero and header the VMCS page, fill the MSR
    /// bitmap all-ones (every RDMSR/WRMSR exits; the run loop
    /// denies by #GP injection), VMCLEAR + VMPTRLD, capture host
    /// state, and apply the full VMCS field-write list.
    ///
    /// # Safety
    /// CPL=0, `cpu` enabled VMX operation on this CPU, caller
    /// pinned; both pages pinned/owned and alive until
    /// [`Self::teardown`]; `config.eptp` names EPT tables over
    /// pinned memslot pages the guest may access.
    pub unsafe fn new(
        cpu: &VmxCpu,
        vmcs_page: PinnedPage,
        msr_bitmap_page: PinnedPage,
        config: GuestConfig,
    ) -> Result<Self, VmxError> {
        if config.vpid == 0 {
            return Err(VmxError::InvalidConfig("VPID 0 is reserved for the host"));
        }
        for page in [vmcs_page, msr_bitmap_page] {
            vmx::validate_region(cpu.caps.basic, page.phys, 4096).map_err(VmxError::BadRegion)?;
        }
        // SAFETY: caller-pinned pages.
        unsafe {
            vmcs_page.zero();
            vmcs_page.write_region_header(RegionHeader::for_basic(cpu.caps.basic));
            // MSR bitmap (SDM, "MSR Bitmap"): 1 KiB read-low,
            // 1 KiB read-high, 1 KiB write-low, 1 KiB write-high;
            // a set bit exits. All-ones = default-deny.
            core::ptr::write_bytes(msr_bitmap_page.virt, 0xFF, 4096);
        }
        // SAFETY: in VMX operation; region header written.
        let flags = unsafe { vmclear(vmcs_page.phys) };
        if !vmx_succeeded(flags) {
            return Err(VmxError::InstructionFailed {
                op: "VMCLEAR",
                rflags: flags,
            });
        }
        // SAFETY: same.
        let flags = unsafe { vmptrld(vmcs_page.phys) };
        if !vmx_succeeded(flags) {
            return Err(VmxError::InstructionFailed {
                op: "VMPTRLD",
                rflags: flags,
            });
        }
        // SAFETY: CPL=0 in VMX operation on the pinned CPU.
        let host = unsafe { capture_host_state() };
        let writes = build_vmcs_writes(
            cpu.controls,
            cpu.fixed,
            &host,
            &config,
            msr_bitmap_page.phys,
        );
        for (field_encoding, value) in &writes.entries[..writes.len] {
            // SAFETY: VMCS current; encodings are the Appendix B
            // constants from the foundation module.
            let flags = unsafe { vmwrite(*field_encoding, *value) };
            if !vmx_succeeded(flags) {
                // SAFETY: leave no current VMCS behind on error.
                unsafe { vmclear(vmcs_page.phys) };
                return Err(VmxError::InstructionFailed {
                    op: "VMWRITE",
                    rflags: flags,
                });
            }
        }
        Ok(Self {
            vmcs_page,
            regs: GuestRegs::default(),
            state: VcpuState::Created,
            base_primary: cpu.controls.primary,
            primary_caps: cpu.caps.primary_proc_based,
            entry_controls: cpu.controls.entry,
            exit_controls: cpu.controls.exit,
            interrupt_window: false,
            nmi_window: false,
            pending_injection: None,
            tag: VcpuTag::allocate(),
        })
    }

    /// Arm interrupt-window exiting for the next entry: the guest
    /// exits as soon as it can accept an interrupt, so the caller
    /// can inject. Cleared when the window exit is taken.
    pub fn arm_interrupt_window(&mut self) {
        self.interrupt_window = true;
    }

    /// Arm NMI-window exiting for the next entry.
    pub fn arm_nmi_window(&mut self) {
        self.nmi_window = true;
    }

    /// Queue an exception injection for the next entry (used by
    /// the run loop's deny paths; exposed for the future irqchip
    /// slice).
    pub fn inject(&mut self, info_and_code: (u32, u32)) {
        self.pending_injection = Some(info_and_code);
    }

    fn primary_with_windows(&self) -> u32 {
        let mut primary = self.base_primary;
        if self.interrupt_window
            && self
                .primary_caps
                .can_enable(proc_primary::INTERRUPT_WINDOW_EXITING)
        {
            primary |= proc_primary::INTERRUPT_WINDOW_EXITING;
        }
        if self.nmi_window
            && self
                .primary_caps
                .can_enable(proc_primary::NMI_WINDOW_EXITING)
        {
            primary |= proc_primary::NMI_WINDOW_EXITING;
        }
        self.primary_caps.adjust(primary)
    }

    /// Enter the guest once and decode the exit. No policy is
    /// applied: guest RIP is not advanced and nothing is
    /// injected. [`Self::run_loop`] is the policy layer.
    ///
    /// # Safety
    /// Same pinning/ownership contract as [`Self::new`]; VMX
    /// operation still enabled on this CPU; host interrupts
    /// masked, as [`run_payload`] does.
    pub unsafe fn run_once(&mut self) -> Result<Exit, VmxError> {
        if matches!(self.state, VcpuState::Shutdown | VcpuState::Failed) {
            return Err(VmxError::InvalidConfig("vCPU is in a terminal state"));
        }
        // SAFETY: in VMX operation on the pinned CPU.
        let flags = unsafe { vmptrld(self.vmcs_page.phys) };
        if !vmx_succeeded(flags) {
            return Err(VmxError::InstructionFailed {
                op: "VMPTRLD",
                rflags: flags,
            });
        }
        let (info, code) = self.pending_injection.take().unwrap_or((0, 0));
        // Refresh the host PKRS field from the live MSR: the host
        // value changes with domain scopes between exits, and a
        // stale field would restore yesterday's rights on the
        // next exit (Linux `vmx_sync_vmcs_host_state`).
        if self.exit_controls & vmx::exit_ctl::LOAD_IA32_PKRS != 0 {
            // SAFETY: CPL=0; IA32_PKRS exists only with CR4.PKS.
            let host_pkrs = unsafe {
                if cr::read_cr4() & (1 << 24) != 0 {
                    msr::rdmsr(msr::IA32_PKRS)
                } else {
                    0
                }
            };
            // SAFETY: VMCS current; field exists when the control
            // was offered and set.
            unsafe { vmwrite(field::HOST_IA32_PKRS, host_pkrs & 0xFFFF_FFFF) };
        }
        // SAFETY: VMCS current.
        unsafe {
            vmwrite(
                field::PRIMARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS,
                self.primary_with_windows() as u64,
            );
            vmwrite(field::VM_ENTRY_INTERRUPTION_INFORMATION, info as u64);
            vmwrite(field::VM_ENTRY_EXCEPTION_ERROR_CODE, code as u64);
        }
        let launch = if self.state == VcpuState::Created {
            ENTER_LAUNCH
        } else {
            0
        };
        // SAFETY: CPL=0 on the pinned CPU; this path swaps no MSRs.
        let entry = unsafe { GuestEntry::begin(self.tag) };
        let host_gdtr = HostGdtr::read();
        // SAFETY: on the CPU `begin` ran on.
        unsafe { entry.flush_l1d() };
        // SAFETY: VMCS current and programmed; regs valid; the
        // asm writes host RSP/RIP and restores host state on both
        // the exit and entry-failure paths.
        let status = unsafe { vmx_enter(&mut self.regs, launch | entry.asm_flags()) };
        // SAFETY: on the CPU `begin` ran on; interrupts are masked
        // per this function's contract.
        unsafe { entry.finish() };
        // SAFETY: CPL=0, on the CPU it was read on.
        unsafe { host_gdtr.load() };
        if status != 0 {
            // Fail-valid (ZF) leaves an instruction-error number;
            // fail-invalid (CF) does not. VMREAD is still legal:
            // the VMCS remains current.
            // SAFETY: VMCS current.
            let (error, _) = unsafe { vmread(field::VM_INSTRUCTION_ERROR) };
            self.state = VcpuState::Failed;
            return Err(VmxError::EntryFailed {
                instruction_error: error as u32,
            });
        }
        // SAFETY: VMCS current after exit.
        let read = |f: u32| -> Result<u64, VmxError> {
            // SAFETY: VMCS current after exit (see above); `f` is
            // always a valid VMCS field encoding from the call
            // sites below, and a failed VMREAD is reported via
            // the returned flags rather than faulting.
            let (value, flags) = unsafe { vmread(f) };
            if vmx_succeeded(flags) {
                Ok(value)
            } else {
                Err(VmxError::InstructionFailed {
                    op: "VMREAD",
                    rflags: flags,
                })
            }
        };
        let exit = decode_exit(
            read(field::VM_EXIT_REASON)? as u32,
            read(field::EXIT_QUALIFICATION)?,
            read(field::VM_EXIT_INSTRUCTION_LENGTH)? as u32,
            read(field::GUEST_RIP)?,
            read(field::GUEST_PHYSICAL_ADDRESS)?,
            read(field::VM_EXIT_INTERRUPTION_INFORMATION)? as u32,
            &self.regs,
        );
        if matches!(exit.kind, ExitKind::InterruptWindow) {
            self.interrupt_window = false;
        }
        if matches!(exit.kind, ExitKind::NmiWindow) {
            self.nmi_window = false;
        }
        if self.state == VcpuState::Created {
            self.state = VcpuState::Running;
        }
        Ok(exit)
    }

    /// Advance guest RIP past the exiting instruction. The VMCS
    /// must still be current (true inside the run loop).
    ///
    /// # Safety
    /// Same contract as [`Self::run_once`].
    pub unsafe fn advance_rip(&mut self, exit: &Exit) {
        // SAFETY: VMCS current inside the run loop.
        unsafe {
            vmwrite(
                field::GUEST_RIP,
                exit.guest_rip + exit.instruction_len as u64,
            );
        }
    }

    /// Run until HLT, shutdown, an interrupt/window exit, or the
    /// exit bound. Default policy: CPUID filtered; RDMSR/WRMSR/
    /// CR/DR access denied by #GP injection; guest VMX
    /// instructions denied by #UD injection; I/O, VMCALL, and
    /// EPT-violation exits go to `handler`. String/rep I/O is
    /// reported to the handler as-is; emulating it is the
    /// handler's problem (the payload does not use it).
    ///
    /// # Safety
    /// Same contract as [`Self::run_once`]. The handler must not
    /// run another vCPU or disable VMX.
    pub unsafe fn run_loop(
        &mut self,
        max_exits: u32,
        handler: &mut dyn FnMut(&Exit, &mut GuestRegs) -> HandlerAction,
    ) -> Result<RunOutcome, VmxError> {
        if self.state == VcpuState::Halted {
            self.state = VcpuState::Running;
        }
        let mut exits = 0u32;
        loop {
            if exits >= max_exits {
                return Err(VmxError::TooManyExits);
            }
            // SAFETY: caller contract.
            let exit = unsafe { self.run_once() }?;
            exits += 1;
            let flow = match exit.kind {
                ExitKind::Hlt => {
                    // SAFETY: VMCS current.
                    unsafe { self.advance_rip(&exit) };
                    Flow::Halted
                }
                ExitKind::Io { .. } | ExitKind::Vmcall | ExitKind::EptViolation { .. } => {
                    match handler(&exit, &mut self.regs) {
                        HandlerAction::Resume { advance_rip } => {
                            if advance_rip {
                                // SAFETY: VMCS current.
                                unsafe { self.advance_rip(&exit) };
                            }
                            Flow::Resume
                        }
                        HandlerAction::Shutdown => Flow::Shutdown,
                    }
                }
                ExitKind::Cpuid { leaf, subleaf } => {
                    // SAFETY: CPUID is always defined; the result
                    // is filtered before the guest sees it.
                    let host = unsafe { cpuid::cpuid(leaf, subleaf) };
                    let (eax, ebx, ecx, edx) = filter_cpuid(leaf, host);
                    self.regs.rax = eax as u64;
                    self.regs.rbx = ebx as u64;
                    self.regs.rcx = ecx as u64;
                    self.regs.rdx = edx as u64;
                    // SAFETY: VMCS current.
                    unsafe { self.advance_rip(&exit) };
                    Flow::Resume
                }
                ExitKind::Rdmsr { .. }
                | ExitKind::Wrmsr { .. }
                | ExitKind::CrAccess
                | ExitKind::MovDr => {
                    // Default-deny: #GP at the faulting
                    // instruction, RIP not advanced.
                    self.inject(inject_gp());
                    Flow::Resume
                }
                ExitKind::Other {
                    basic:
                        BasicExitReason::Vmclear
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
                        | BasicExitReason::Vmfunc,
                } => {
                    // Nested VMX is off: guest VMX instructions
                    // see #UD, as on bare metal without VMX.
                    self.inject(inject_ud());
                    Flow::Resume
                }
                kind => default_flow(&kind),
            };
            self.state = next_state(self.state, flow);
            if flow != Flow::Resume {
                return Ok(RunOutcome {
                    flow,
                    exits,
                    last_exit: exit,
                });
            }
        }
    }

    /// VMCLEAR the VMCS so the page can be freed and VMXOFF can
    /// proceed. Terminal for this vCPU.
    ///
    /// # Safety
    /// Same contract as [`Self::run_once`].
    pub unsafe fn teardown(&mut self) -> Result<(), VmxError> {
        // SAFETY: in VMX operation on the pinned CPU.
        let flags = unsafe { vmclear(self.vmcs_page.phys) };
        self.state = VcpuState::Shutdown;
        if vmx_succeeded(flags) {
            Ok(())
        } else {
            Err(VmxError::InstructionFailed {
                op: "VMCLEAR",
                rflags: flags,
            })
        }
    }
}

// ---------------------------------------------------------------------
// Payload fixture: serial I/O + HLT in one guest page at GPA 0.
// Hand-assembled 32-bit code:
//   mov dx, 0x3F8          BA F8 03
//   mov al, 'V' / out dx, al   B0 56 EE
//   mov al, 'M' / out dx, al   B0 4D EE
//   mov al, 'X' / out dx, al   B0 58 EE
//   mov al, '\n' / out dx, al  B0 0A EE
//   hlt                    F4
//   jmp $                  EB FE
// The OUTs exit (unconditional I/O exiting); the handler
// captures port 0x3F8 bytes as the serial log. HLT exits and
// ends the run. This is the P1 exit-criteria payload from the
// programme record, driven from a kernel-test fixture.
// ---------------------------------------------------------------------

pub const PAYLOAD: &[u8] = &[
    0xBA, 0xF8, 0x03, // mov dx, 0x3F8
    0xB0, b'V', 0xEE, // mov al, 'V'; out dx, al
    0xB0, b'M', 0xEE, // mov al, 'M'; out dx, al
    0xB0, b'X', 0xEE, // mov al, 'X'; out dx, al
    0xB0, b'\n', 0xEE, // mov al, '\n'; out dx, al
    0xF4, // hlt
    0xEB, 0xFE, // jmp $
];

/// Serial port the payload writes to (COM1 data port; no real
/// UART is touched, the exit handler captures the bytes).
pub const PAYLOAD_SERIAL_PORT: u16 = 0x3F8;

#[derive(Copy, Clone, Debug)]
pub struct PayloadPages {
    pub vmxon: PinnedPage,
    pub vmcs: PinnedPage,
    pub msr_bitmap: PinnedPage,
    pub ept_pml4: PinnedPage,
    pub ept_pdpt: PinnedPage,
    pub ept_pd: PinnedPage,
    pub ept_pt: PinnedPage,
    pub guest_ram: PinnedPage,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct PayloadOutcome {
    pub serial: [u8; 32],
    pub serial_len: usize,
    pub exits: u32,
    /// Both PKRS load controls were set for this run.
    pub pkrs_load_controls: bool,
    /// Guest IA32_PKRS field after the final exit (`None` when
    /// the load controls are off).
    pub guest_pkrs_after: Option<u64>,
    /// Host IA32_PKRS (live MSR) after teardown, when CR4.PKS
    /// is set on the host.
    pub host_pkrs_after: Option<u64>,
    /// The live host IA32_PKRS equalled its pre-run value after
    /// every exit. Vacuously true when the host has no PKS.
    pub host_pkrs_preserved_each_exit: bool,
}

/// Run the payload end to end: enable VMX, build the single-page
/// EPT, enter the guest, capture serial I/O, tear everything
/// down (VMCLEAR, INVVPID/INVEPT when advertised, VMXOFF, CR
/// restore) on both success and failure paths. Interrupts are
/// masked for the bounded run (at most 64 exits) so the calling
/// thread cannot be preempted or migrated with VMXON live; the
/// caller's IF is restored afterwards. An external interrupt
/// pending during the run exits the guest and is resumed past
/// here up to the same bound; it is delivered to the host when
/// IF is restored.
///
/// # Safety
/// CPL=0; all pages pinned/owned/alive for the call; no other
/// agent owns VMX on this CPU.
pub unsafe fn run_payload(pages: PayloadPages) -> Result<PayloadOutcome, VmxError> {
    // SAFETY: caller contract.
    unsafe { run_payload_masked(pages, None) }
}

/// [`run_payload`] as a PKRS save/restore probe: the guest
/// IA32_PKRS field starts at `guest_pkrs_initial`, and after the
/// first exit the host rewrites it to `guest_pkrs_mid` (the
/// shape a guest WRMSR would leave behind, without depending on
/// guest CR4.PKS). Every exit must leave the live host
/// IA32_PKRS at its pre-run value, and the guest field after
/// the final exit must read back `guest_pkrs_mid` — together
/// that is entry-load, exit-save and exit-load all executing.
/// On a part without the load controls the outcome reports
/// `pkrs_load_controls=false` and the caller skips; the payload
/// still runs.
///
/// # Safety
/// As [`run_payload`].
pub unsafe fn run_pkrs_probe(
    pages: PayloadPages,
    guest_pkrs_initial: u64,
    guest_pkrs_mid: u64,
) -> Result<PayloadOutcome, VmxError> {
    // SAFETY: caller contract.
    unsafe { run_payload_masked(pages, Some((guest_pkrs_initial, guest_pkrs_mid))) }
}

/// # Safety
/// As [`run_payload`].
unsafe fn run_payload_masked(
    pages: PayloadPages,
    pkrs_probe: Option<(u64, u64)>,
) -> Result<PayloadOutcome, VmxError> {
    let rflags = super::asm::read_rflags();
    // SAFETY: CPL=0; restored below on every path.
    unsafe { super::asm::disable_interrupts() };
    // SAFETY: caller contract; interrupts masked for pinning.
    let result = unsafe { run_payload_inner(pages, pkrs_probe) };
    if rflags & (1 << 9) != 0 {
        // SAFETY: caller had interrupts enabled with a live IDT.
        unsafe { super::asm::enable_interrupts() };
    }
    result
}

/// Live host IA32_PKRS, or `None` without CR4.PKS.
///
/// # Safety
/// CPL=0.
unsafe fn host_pkrs() -> Option<u64> {
    // SAFETY: CPL=0; MSR read gated on CR4.PKS.
    unsafe { (cr::read_cr4() & (1 << 24) != 0).then(|| msr::rdmsr(msr::IA32_PKRS) & 0xFFFF_FFFF) }
}

/// # Safety
/// Same as [`run_payload`], with interrupts already masked.
unsafe fn run_payload_inner(
    pages: PayloadPages,
    pkrs_probe: Option<(u64, u64)>,
) -> Result<PayloadOutcome, VmxError> {
    // SAFETY: caller contract.
    let mut cpu = unsafe { VmxCpu::enable(pages.vmxon) }?;
    // From here on, every path must disable VMX before returning.
    // SAFETY: caller-pinned table and guest pages.
    let eptp = unsafe {
        build_single_page_ept(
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
        core::ptr::copy_nonoverlapping(PAYLOAD.as_ptr(), pages.guest_ram.virt, PAYLOAD.len());
    }
    let config = GuestConfig {
        rip: 0,
        rsp: 0x1000,
        eptp,
        vpid: 1,
        pkrs: pkrs_probe.map_or(0, |(initial, _)| initial),
    };
    // SAFETY: VMX enabled on this CPU; pages pinned.
    let mut vcpu = match unsafe { Vcpu::new(&cpu, pages.vmcs, pages.msr_bitmap, config) } {
        Ok(v) => v,
        Err(e) => {
            // SAFETY: no VMCS current after a failed build.
            let _ = unsafe { cpu.disable() };
            return Err(e);
        }
    };
    let pkrs_load_controls = vcpu.pkrs_load_enabled();
    // SAFETY: CPL=0, interrupts masked.
    let host_pkrs_before = unsafe { host_pkrs() };
    let mut host_pkrs_preserved = true;
    let mut serial = [0u8; 32];
    let mut serial_len = 0usize;
    let mut total_exits = 0u32;
    let mut halted = false;
    let mut run_error = None;
    while total_exits < 64 {
        // SAFETY: pinned CPU, VMX enabled, bounded exits.
        let exit = match unsafe { vcpu.run_once() } {
            Ok(exit) => exit,
            Err(e) => {
                run_error = Some(e);
                break;
            }
        };
        total_exits += 1;
        // The exit must have restored the host rights, whatever
        // the guest field held.
        // SAFETY: CPL=0, interrupts masked.
        if unsafe { host_pkrs() } != host_pkrs_before {
            host_pkrs_preserved = false;
        }
        // Probe: after the first exit, leave a new guest value
        // for the next entry to load and the next exit to save.
        if total_exits == 1 {
            if let Some((_, mid)) = pkrs_probe {
                // SAFETY: VMCS current after the exit.
                unsafe { vcpu.set_guest_pkrs(mid) };
            }
        }
        match exit.kind {
            ExitKind::Io {
                port, input, value, ..
            } => {
                if !input && port == PAYLOAD_SERIAL_PORT && serial_len < serial.len() {
                    serial[serial_len] = value as u8;
                    serial_len += 1;
                }
                if input {
                    vcpu.regs.rax = u64::MAX;
                }
                // SAFETY: VMCS current inside the run.
                unsafe { vcpu.advance_rip(&exit) };
            }
            ExitKind::Hlt => {
                // SAFETY: VMCS current inside the run.
                unsafe { vcpu.advance_rip(&exit) };
                halted = true;
                break;
            }
            // External interrupts exit to the host; resume past
            // them (delivered when IF is restored), as the run
            // loop's Interrupted flow did.
            ExitKind::ExternalInterrupt
            | ExitKind::InterruptWindow
            | ExitKind::NmiWindow
            | ExitKind::ExceptionOrNmi { .. } => {}
            _ => break,
        }
    }
    // Read the guest field back before teardown clears the VMCS.
    // SAFETY: VMCS current after the final exit.
    let guest_pkrs_after = unsafe { vcpu.guest_pkrs() };
    // Teardown in reverse order, on every path: VMCLEAR, then
    // invalidate the VPID/EPT context if the part advertises the
    // instructions, then VMXOFF + CR restore.
    // SAFETY: pinned CPU in VMX operation.
    let teardown = unsafe { vcpu.teardown() };
    // SAFETY: capability-checked; still in VMX operation.
    unsafe {
        if cpu.caps.ept_vpid.invvpid && cpu.caps.ept_vpid.invvpid_single_context {
            invvpid_single_context(config.vpid);
        }
        if cpu.caps.ept_vpid.invept && cpu.caps.ept_vpid.invept_single_context {
            invept_single_context(eptp);
        }
    }
    // SAFETY: VMCS cleared above.
    let disable = unsafe { cpu.disable() };
    if let Some(e) = run_error {
        return Err(e);
    }
    teardown?;
    disable?;
    if !halted || &serial[..serial_len] != b"VMX\n" {
        return Err(VmxError::InvalidConfig(
            "payload did not halt after the expected serial output",
        ));
    }
    Ok(PayloadOutcome {
        serial,
        serial_len,
        exits: total_exits,
        pkrs_load_controls,
        guest_pkrs_after,
        // SAFETY: CPL=0, interrupts masked.
        host_pkrs_after: unsafe { host_pkrs() },
        host_pkrs_preserved_each_exit: host_pkrs_preserved,
    })
}
