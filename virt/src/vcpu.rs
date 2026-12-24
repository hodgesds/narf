// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! vCPU state, thread model and `kvm_run` exit marshalling.
//!
//! Thread model (programme §2): a vCPU is a thread of the VMM
//! process. In `KVM_RUN` that thread becomes a guest-execution
//! context — modelled here as a scheduler task mode bit
//! ([`TaskMode`]) the scheduler can charge guest vs host time
//! against, plus a forced-exit flag for preemption (the
//! scheduler sets it and kicks the CPU; the run loop ends as
//! after a host interrupt, and the caller enters the guest
//! again unless a signal waits) and a HLT wait queue (guest HLT blocks the
//! VMM thread until an interrupt is injected).
//!
//! No guest execution happens in this module: the SVM/VMX
//! execution loops are sibling lanes behind [`VcpuBackend`].
//! With no backend installed, `KVM_RUN` fails honestly with
//! `ENOSYS` and a `FAIL_ENTRY` exit image in the run page.

use alloc::vec::Vec;

use crate::abi::{
    get_u32, get_u64, put_u32, put_u64, Errno, KvmCpuidEntry2, KvmMsrEntry, KvmResult,
    KVM_CPUID_FEATURES, KVM_CPUID_FLAG_SIGNIFICANT_INDEX, KVM_CPUID_SIGNATURE,
    KVM_FEATURES_IMPLEMENTED, KVM_MAX_XCRS, KVM_MSR_ENABLED, MSR_KVM_POLL_CONTROL,
    MSR_KVM_PV_EOI_EN, MSR_KVM_STEAL_TIME, MSR_KVM_SYSTEM_TIME, MSR_KVM_SYSTEM_TIME_NEW,
    MSR_KVM_WALL_CLOCK, MSR_KVM_WALL_CLOCK_NEW,
};
use crate::clock::{StealTime, TscState, VmClock};
use crate::host::{msr_value_canonical, msr_value_sign_extended};
use crate::irq::{PendingIrq, PendingIrqs};
use crate::memslot::MemslotRegistry;

/// Page size for the vCPU mmap area.
pub const PAGE_SIZE: usize = 4096;
/// `KVM_GET_VCPU_MMAP_SIZE` return: run page + PIO data page
/// (`KVM_PIO_PAGE_OFFSET` 1) + coalesced-MMIO page (offset 2),
/// matching the Linux x86 layout a VMM mmaps. Coalesced MMIO
/// itself is not advertised; the page is reserved zeroed.
pub const VCPU_MMAP_SIZE: usize = 3 * PAGE_SIZE;
/// Offset of PIO data inside the mmap area.
pub const PIO_DATA_OFFSET: usize = PAGE_SIZE;

// kvm_run field offsets (linux/kvm.h, probe-verified; typed
// struct owned by #3465).
const RUN_REQUEST_INTERRUPT_WINDOW: usize = 0;
const RUN_IMMEDIATE_EXIT: usize = 1;
const RUN_EXIT_REASON: usize = 8;
const RUN_READY_FOR_INTERRUPT: usize = 12;
const RUN_IF_FLAG: usize = 13;
const RUN_CR8: usize = 16;
const RUN_APIC_BASE: usize = 24;
const RUN_EXIT_UNION: usize = 32;

// Exit reasons (linux/kvm.h). Host-side enum; the wire values
// are the ABI.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ExitReason {
    Unknown = 0,
    Exception = 1,
    Io = 2,
    Hypercall = 3,
    Debug = 4,
    Hlt = 5,
    Mmio = 6,
    IrqWindowOpen = 7,
    Shutdown = 8,
    FailEntry = 9,
    Intr = 10,
    InternalError = 17,
    SystemEvent = 24,
}

/// `KVM_EXIT_SYSTEM_EVENT` types (linux/kvm.h).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SystemEvent {
    Shutdown = 1,
    Reset = 2,
    Crash = 3,
    Wakeup = 4,
    Suspend = 5,
}

/// One guest exit, as produced by a backend and marshalled into
/// the run page for the VMM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exit {
    Io {
        direction_in: bool,
        size: u8,
        port: u16,
        count: u32,
        /// PIO data, placed at [`PIO_DATA_OFFSET`] in the mmap
        /// area. For IN exits the VMM overwrites it and the
        /// backend consumes it on the next entry.
        data: Vec<u8>,
    },
    Mmio {
        phys_addr: u64,
        data: [u8; 8],
        len: u32,
        is_write: bool,
    },
    Hlt,
    Shutdown,
    FailEntry {
        hardware_entry_failure_reason: u64,
        cpu: u32,
    },
    Intr,
    SystemEvent {
        event: SystemEvent,
        flags: u64,
    },
    Exception {
        exception: u32,
        error_code: u32,
    },
    /// Guest hypercall (`VMMCALL`/`VMCALL`). Linux
    /// `kvm_run.hypercall`: `nr`, `args[6]`, `ret`,
    /// `longmode`. Only `arg0..arg2` are carried by the
    /// vendor dispatch today (RAX/RBX/RCX/RDX convention);
    /// `args[3..6]` marshal as zero. The VMM writes `ret`
    /// into the run page and the backend loads it into guest
    /// RAX on the next entry.
    Hypercall {
        nr: u64,
        args: [u64; 6],
        longmode: bool,
    },
    /// The guest can accept an interrupt now (the VMM asked
    /// via `request_interrupt_window`, or a pending vector
    /// was waiting for IF=1).
    IrqWindowOpen,
    /// Emulation/internal failure the VMM cannot fix by
    /// handling a device exit: Linux
    /// `KVM_EXIT_INTERNAL_ERROR` with `suberror`
    /// (`KVM_INTERNAL_ERROR_*`) and up to 16 data words.
    InternalError {
        suberror: u32,
        data: [u64; 16],
        ndata: u32,
    },
    Unknown {
        hardware_exit_reason: u64,
    },
}

impl Exit {
    pub fn reason(&self) -> ExitReason {
        match self {
            Exit::Io { .. } => ExitReason::Io,
            Exit::Mmio { .. } => ExitReason::Mmio,
            Exit::Hlt => ExitReason::Hlt,
            Exit::Shutdown => ExitReason::Shutdown,
            Exit::FailEntry { .. } => ExitReason::FailEntry,
            Exit::Intr => ExitReason::Intr,
            Exit::SystemEvent { .. } => ExitReason::SystemEvent,
            Exit::Exception { .. } => ExitReason::Exception,
            Exit::Hypercall { .. } => ExitReason::Hypercall,
            Exit::IrqWindowOpen => ExitReason::IrqWindowOpen,
            Exit::InternalError { .. } => ExitReason::InternalError,
            Exit::Unknown { .. } => ExitReason::Unknown,
        }
    }
}

/// Scheduler task mode bit for a VMM thread. The scheduler
/// crate consumes this shape when the chardev wiring lands:
/// while `guest_execution` is set, the task's runtime is guest
/// time (charged to the VM, steal-accounted on deschedule);
/// exits flip it back to host time for device emulation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskMode {
    pub guest_execution: bool,
    pub guest_ns: u64,
    pub host_ns: u64,
    entered_at_ns: Option<u64>,
}

impl TaskMode {
    pub fn enter_guest(&mut self, now_ns: u64) {
        self.leave_guest(now_ns);
        self.guest_execution = true;
        self.entered_at_ns = Some(now_ns);
    }

    pub fn leave_guest(&mut self, now_ns: u64) {
        if let Some(entered) = self.entered_at_ns.take() {
            let delta = now_ns.saturating_sub(entered);
            if self.guest_execution {
                self.guest_ns = self.guest_ns.wrapping_add(delta);
            } else {
                self.host_ns = self.host_ns.wrapping_add(delta);
            }
        }
        self.guest_execution = false;
        self.entered_at_ns = Some(now_ns);
    }
}

/// vCPU thread states. `BlockedHlt` is the wait-queue state:
/// the VMM thread sleeps in `KVM_RUN` until injection wakes it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VcpuThreadState {
    Runnable,
    RunningGuest,
    BlockedHlt,
    ExitedToUserspace,
    /// `KVM_MP_STATE_STOPPED`: the VMM stopped this vCPU
    /// (suspend). Unlike `BlockedHlt`, interrupt injection
    /// and forced exit do not wake it — only an explicit
    /// `KVM_SET_MP_STATE(RUNNABLE)` resumes it, and that
    /// transition marks the VM clock guest-stopped so the
    /// pvclock page warns the guest time may have jumped.
    Stopped,
}

/// General-purpose registers in `kvm_regs` wire order
/// (rax..r15, rip, rflags — 18 u64s, 144 bytes). Stored as
/// words until #3465's typed `KvmRegs` lands.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub words: [u64; 18],
}

impl Regs {
    /// Architectural reset image (SDM reset state, as Linux
    /// `kvm_vcpu_reset` installs it): every GPR zero, RIP at
    /// the reset vector offset `0xfff0` (CS base carries the
    /// `0xffff_0000` half, see [`Sregs::reset`]), RFLAGS the
    /// fixed `0x2`. The reset EDX signature (family/model/
    /// stepping) is not modelled — it reads zero, a named
    /// divergence a firmware payload must not rely on.
    pub fn reset() -> Self {
        let mut words = [0u64; 18];
        words[16] = 0xfff0; // rip
        words[17] = 0x2; // rflags (bit 1 fixed)
        Self { words }
    }

    pub fn rip(&self) -> u64 {
        self.words[16]
    }
    pub fn rflags(&self) -> u64 {
        self.words[17]
    }
    pub fn write_to(&self, buf: &mut [u8]) {
        for (i, w) in self.words.iter().enumerate() {
            put_u64(buf, i * 8, *w);
        }
    }
    pub fn read_from(buf: &[u8]) -> Self {
        let mut words = [0u64; 18];
        for (i, w) in words.iter_mut().enumerate() {
            *w = get_u64(buf, i * 8);
        }
        Self { words }
    }
}

/// Segment/control state as the 312-byte `kvm_sregs` image.
/// Field offsets used for validation (probe-verified, #3465):
/// gdt 192, idt 208, cr0 224, cr2 232, cr3 240, cr4 248,
/// cr8 256, efer 264, apic_base 272.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Sregs {
    pub image: [u8; 312],
}

impl Default for Sregs {
    fn default() -> Self {
        Self { image: [0; 312] }
    }
}

/// Write one 24-byte `kvm_segment` image at `off`
/// (base, limit, selector, type, present, dpl, db, s, l, g,
/// avl, unusable, padding — `linux/kvm.h` order).
#[allow(clippy::too_many_arguments)]
fn put_segment(
    image: &mut [u8; 312],
    off: usize,
    base: u64,
    limit: u32,
    selector: u16,
    type_: u8,
    s: u8,
) {
    put_u64(image, off, base);
    put_u32(image, off + 8, limit);
    image[off + 12..off + 14].copy_from_slice(&selector.to_le_bytes());
    image[off + 14] = type_;
    // Present; dpl/db/l/g/avl/unusable stay zero (16-bit
    // real-mode reset segments are byte-granular).
    image[off + 15] = 1;
    image[off + 18] = s;
}

impl Sregs {
    /// Architectural reset image (SDM reset state, as Linux
    /// `kvm_vcpu_reset` installs it): CS selector `0xf000`
    /// base `0xffff_0000` limit `0xffff` type `0xb`
    /// (execute/read/accessed), DS/ES/FS/GS/SS selector 0
    /// base 0 limit `0xffff` type 3 (read/write/accessed),
    /// TR type `0xb` and LDT type 2, both selector/base 0
    /// limit `0xffff`, GDTR/IDTR base 0 limit `0xffff`,
    /// CR0 `0x6000_0010` (CD+NW+ET, PE/PG clear — real
    /// mode), CR2/CR3/CR4/CR8/EFER zero, interrupt bitmap
    /// zero, and `apic_base` at the architectural default
    /// `0xfee0_0000` with the enable bit (and the BSP bit
    /// when `bsp`). TR/LDT attribute encodings follow the
    /// in-tree SVM reset attribs (`svm::seg_attrib`).
    ///
    /// A VMM that wants a payload guest overwrites this
    /// wholesale with `KVM_SET_SREGS` (flat long-mode
    /// segments, paging CRs) before the first `KVM_RUN`;
    /// a VMM that runs the reset image as-is enters at
    /// `0xffff_fff0` real-mode, which is only meaningful
    /// with firmware mapped there. No hardware run of
    /// either shape is claimed by this image existing.
    pub fn reset(bsp: bool) -> Self {
        let mut image = [0u8; 312];
        // Segments in cs, ds, es, fs, gs, ss, tr, ldt order.
        put_segment(&mut image, 0, 0xffff_0000, 0xffff, 0xf000, 0xb, 1);
        for off in [24, 48, 72, 96, 120] {
            put_segment(&mut image, off, 0, 0xffff, 0, 3, 1);
        }
        // tr, then ldt.
        put_segment(&mut image, 144, 0, 0xffff, 0, 0xb, 0);
        put_segment(&mut image, 168, 0, 0xffff, 0, 2, 0);
        // gdt (192) / idt (208): base 0 (already), limit
        // 0xffff in the u16 at +8.
        image[200..202].copy_from_slice(&0xffffu16.to_le_bytes());
        image[216..218].copy_from_slice(&0xffffu16.to_le_bytes());
        // cr0 CD|NW|ET; cr2/cr3/cr4/cr8/efer stay zero.
        put_u64(&mut image, 224, 0x6000_0010);
        let apic_base = 0xfee0_0000 | (1 << 11) | if bsp { 1 << 8 } else { 0 };
        put_u64(&mut image, 272, apic_base);
        Self { image }
    }

    pub fn cr0(&self) -> u64 {
        get_u64(&self.image, 224)
    }
    pub fn cr3(&self) -> u64 {
        get_u64(&self.image, 240)
    }
    pub fn cr4(&self) -> u64 {
        get_u64(&self.image, 248)
    }
    pub fn efer(&self) -> u64 {
        get_u64(&self.image, 264)
    }

    /// Validation a backend entry depends on. Reserved-bit
    /// checking is deliberately shallow here — the VMX/SVM
    /// lanes own the full guest-state checks their hardware
    /// performs — but the combinations that are architecturally
    /// impossible are refused now so a VMM bug surfaces at
    /// SET_SREGS, not as a FAIL_ENTRY loop.
    pub fn validate(&self) -> KvmResult<()> {
        let cr0 = self.cr0();
        let efer = self.efer();
        // CR0.PG (bit 31) without CR0.PE (bit 0) is invalid.
        if cr0 & (1 << 31) != 0 && cr0 & 1 == 0 {
            return Err(Errno::Einval);
        }
        // EFER.LME (bit 8) requires paging to take effect;
        // LMA (bit 10) is read-only status a VMM must not set
        // inconsistently with LME.
        if efer & (1 << 10) != 0 && efer & (1 << 8) == 0 {
            return Err(Errno::Einval);
        }
        // CR3 must be page-aligned in its low bits when paging.
        if cr0 & (1 << 31) != 0 && self.cr3() & 0xfff != 0 {
            // Low 12 bits carry flags (PWT/PCD/PCID) on x86;
            // only bits 3..11 outside PWT(3)/PCD(4) are reserved
            // without PCID. Keep this to the flag bits Linux
            // accepts.
            if self.cr3() & 0xfe7 != 0 {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }
}

/// FPU/XSAVE state as the 4096-byte `kvm_xsave` image
/// (`region[1024]`, `asm/kvm.h`). This is the single storage
/// for both `KVM_GET/SET_XSAVE` and `KVM_GET/SET_FPU`: the
/// first 512 bytes are the legacy FXSAVE area, and
/// `kvm_fpu` is a field-wise view of it, so a SET_FPU is
/// visible to a later GET_XSAVE and vice versa, as in Linux
/// where both ioctls read/write the one guest FPU state.
/// The flexible `extra[]` tail (`KVM_CAP_XSAVE2`) is not
/// stored or transferred; the cap answers 0.
///
/// Legacy-area offsets (FXSAVE format): fcw 0, fsw 2, ftw 4,
/// fop 6, fip 8, fdp 16, mxcsr 24, mxcsr_mask 28, st/mm
/// registers 32..160, xmm 160..416. XSAVE header at 512:
/// xstate_bv 512, xcomp_bv 520, reserved 528..576.
///
/// The SVM backend syncs this image into its guest XSAVE
/// area before entry and back out after exit (`backend.rs`),
/// so GET_XSAVE/GET_FPU observe guest state and SET_*
/// installs it. `KVM_CAP_XSAVE` still answers 0: the cap
/// answer is stateless today and cannot know whether the
/// host has a usable XSAVE mask (no mask, no areas, run
/// gate closed), and advertising it there would repeat
/// the stored-but-not-applied dishonesty
/// `KVM_CAP_TSC_CONTROL` avoids. It flips with a
/// host-aware cap path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XsaveState {
    pub image: [u8; 4096],
}

impl Default for XsaveState {
    /// Architectural reset image: FCW 0x037f, MXCSR 0x1f80,
    /// everything else zero, including the XSAVE header
    /// (xstate_bv 0 = every component in its init state).
    fn default() -> Self {
        let mut image = [0u8; 4096];
        image[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
        put_u32(&mut image, 24, 0x1f80);
        Self { image }
    }
}

impl XsaveState {
    pub fn xstate_bv(&self) -> u64 {
        get_u64(&self.image, 512)
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        buf[..4096].copy_from_slice(&self.image);
    }

    /// Store a `kvm_xsave` image verbatim, with the one
    /// architecturally certain check this layer can make
    /// without the host's supported-feature mask: the XSAVE
    /// header's reserved bytes (528..576) must be zero, or
    /// XRSTOR would #GP on entry. xstate_bv/xcomp_bv feature
    /// validation against the host mask belongs to the
    /// backend entry path, like the full SREGS checks.
    pub fn set_from(&mut self, buf: &[u8]) -> KvmResult<()> {
        if buf[528..576].iter().any(|&b| b != 0) {
            return Err(Errno::Einval);
        }
        self.image.copy_from_slice(&buf[..4096]);
        Ok(())
    }

    /// Marshal the `kvm_fpu` view (416 bytes; offsets in
    /// `abi::KvmFpu`) out of the legacy area. pad1/pad2
    /// marshal as zero.
    pub fn write_fpu(&self, buf: &mut [u8]) {
        for b in &mut buf[..416] {
            *b = 0;
        }
        // fpr[8][16] <- st/mm area, xmm[16][16] <- xmm area.
        buf[0..128].copy_from_slice(&self.image[32..160]);
        buf[128..132].copy_from_slice(&self.image[0..4]); // fcw, fsw
        buf[132] = self.image[4]; // ftwx
        buf[134..136].copy_from_slice(&self.image[6..8]); // last_opcode
        buf[136..152].copy_from_slice(&self.image[8..24]); // last_ip, last_dp
        buf[152..408].copy_from_slice(&self.image[160..416]); // xmm
        buf[408..412].copy_from_slice(&self.image[24..28]); // mxcsr
    }

    /// Store a `kvm_fpu` view into the legacy area. Bytes
    /// `kvm_fpu` does not carry — mxcsr_mask, the legacy
    /// reserved/software area, the XSAVE header and every
    /// extended component past 512 — are preserved, so a
    /// SET_FPU never silently drops extended state a VMM
    /// installed with SET_XSAVE. pad1/pad2 are ignored.
    pub fn set_fpu(&mut self, buf: &[u8]) {
        self.image[32..160].copy_from_slice(&buf[0..128]);
        self.image[0..4].copy_from_slice(&buf[128..132]);
        self.image[4] = buf[132];
        self.image[5] = 0;
        self.image[6..8].copy_from_slice(&buf[134..136]);
        self.image[8..24].copy_from_slice(&buf[136..152]);
        self.image[160..416].copy_from_slice(&buf[152..408]);
        self.image[24..28].copy_from_slice(&buf[408..412]);
    }
}

/// One stored XCR entry (`kvm_xcr` without its reserved
/// word, which always marshals as zero).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct XcrEntry {
    pub xcr: u32,
    pub value: u64,
}

/// `kvm_xcrs` storage: up to [`KVM_MAX_XCRS`] entries,
/// round-tripped verbatim (index and value). Linux today
/// only ever reports XCR0 and validates values against the
/// host feature mask on SET; this layer has no host mask,
/// so value validation is the backend entry path's job
/// (`backend::effective_guest_xcr0`, `EINVAL` at `KVM_RUN`
/// for a value outside the mask), and the backend records
/// the guest's live XCR0 back here after every exit.
/// `KVM_CAP_XCRS` answers 0 for the stateless-cap reason
/// on [`XsaveState`]. What is validated here is the wire
/// shape: `nr_xcrs` above 16 and a nonzero `flags` are
/// `EINVAL`. Reserved words and padding marshal as zero,
/// entries past `nr_xcrs` marshal as zero.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XcrsState {
    pub nr_xcrs: u32,
    pub entries: [XcrEntry; KVM_MAX_XCRS],
}

impl Default for XcrsState {
    /// Reset state: one entry, XCR0 = 1 (x87 only), the
    /// architectural XCR0 reset value.
    fn default() -> Self {
        let mut entries = [XcrEntry::default(); KVM_MAX_XCRS];
        entries[0] = XcrEntry { xcr: 0, value: 1 };
        Self {
            nr_xcrs: 1,
            entries,
        }
    }
}

impl XcrsState {
    /// The stored XCR0 value, if an entry for index 0 is
    /// present (last one wins, matching sequential apply).
    pub fn xcr0(&self) -> Option<u64> {
        self.entries[..self.nr_xcrs as usize]
            .iter()
            .rev()
            .find(|e| e.xcr == 0)
            .map(|e| e.value)
    }

    /// Record the guest's live XCR0 after an exit: update
    /// the last XCR0 entry in place, or append one when the
    /// VMM stored none (an empty `kvm_xcrs` still has a
    /// guest XCR0 once it has run). Other entries are the
    /// VMM's and stay verbatim.
    pub fn set_xcr0(&mut self, value: u64) {
        if let Some(entry) = self.entries[..self.nr_xcrs as usize]
            .iter_mut()
            .rev()
            .find(|e| e.xcr == 0)
        {
            entry.value = value;
        } else if (self.nr_xcrs as usize) < KVM_MAX_XCRS {
            self.entries[self.nr_xcrs as usize] = XcrEntry { xcr: 0, value };
            self.nr_xcrs += 1;
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        for b in &mut buf[..392] {
            *b = 0;
        }
        put_u32(buf, 0, self.nr_xcrs);
        // flags (4), reserved words and padding stay zero.
        for (i, e) in self.entries[..self.nr_xcrs as usize].iter().enumerate() {
            let off = 8 + i * 16;
            put_u32(buf, off, e.xcr);
            put_u64(buf, off + 8, e.value);
        }
    }

    pub fn set_from(&mut self, buf: &[u8]) -> KvmResult<()> {
        let nr = get_u32(buf, 0);
        if nr as usize > KVM_MAX_XCRS || get_u32(buf, 4) != 0 {
            return Err(Errno::Einval);
        }
        let mut entries = [XcrEntry::default(); KVM_MAX_XCRS];
        for (i, e) in entries[..nr as usize].iter_mut().enumerate() {
            let off = 8 + i * 16;
            e.xcr = get_u32(buf, off);
            e.value = get_u64(buf, off + 8);
        }
        self.nr_xcrs = nr;
        self.entries = entries;
        Ok(())
    }
}

/// `kvm_debugregs` storage: DR0..DR3, DR6, DR7. flags must
/// be cleared on SET (api.rst §4.34) and DR6/DR7 must fit
/// in 32 bits, both `EINVAL` as in Linux; flags/reserved
/// marshal as zero. The SVM backend loads DR6/DR7 from
/// here into the VMCB save area on entry and reads them
/// back on exit; DR0..DR3 have no VMCB home and are not
/// yet loaded into the host DRs, so breakpoints cannot
/// fire and `KVM_CAP_DEBUGREGS` answers 0.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DebugregsState {
    pub db: [u64; 4],
    pub dr6: u64,
    pub dr7: u64,
}

impl Default for DebugregsState {
    /// Reset state: DR6 reserved bits read as 1
    /// (0xffff0ff0), DR7 bit 10 reads as 1 (0x400).
    fn default() -> Self {
        Self {
            db: [0; 4],
            dr6: 0xffff_0ff0,
            dr7: 0x400,
        }
    }
}

impl DebugregsState {
    pub fn write_to(&self, buf: &mut [u8]) {
        for b in &mut buf[..128] {
            *b = 0;
        }
        for (i, v) in self.db.iter().enumerate() {
            put_u64(buf, i * 8, *v);
        }
        put_u64(buf, 32, self.dr6);
        put_u64(buf, 40, self.dr7);
        // flags (48) and reserved (56..128) stay zero.
    }

    pub fn set_from(&mut self, buf: &[u8]) -> KvmResult<()> {
        let dr6 = get_u64(buf, 32);
        let dr7 = get_u64(buf, 40);
        if get_u64(buf, 48) != 0 || dr6 > u32::MAX as u64 || dr7 > u32::MAX as u64 {
            return Err(Errno::Einval);
        }
        for (i, v) in self.db.iter_mut().enumerate() {
            *v = get_u64(buf, i * 8);
        }
        self.dr6 = dr6;
        self.dr7 = dr7;
        Ok(())
    }
}

/// MSR allowlist: default-deny. Everything not listed here is
/// refused by GET/SET_MSRS (Linux returns the count processed
/// before the first refusal; dispatch preserves that). The list
/// is the set a first Linux guest needs: paravirt clock/steal,
/// syscall/segment bases, APIC base, PAT, sysenter, TSC, EFER.
/// Host MSRs (power, thermal, topology) are never
/// guest-visible. IA32_SPEC_CTRL is the exception: the guest's
/// own IBRS/STIBP/SSBD state lives in the VMCB field under
/// V_SPEC_CTRL (#4424), so the VMM must be able to save and
/// restore it like Linux `msr_based_features` allows.
pub const MSR_ALLOWLIST: &[u32] = &[
    0x0000_0010, // IA32_TSC
    0x0000_0048, // IA32_SPEC_CTRL (guest IBRS/STIBP/SSBD)
    0x0000_001b, // IA32_APIC_BASE
    0x0000_0174, // IA32_SYSENTER_CS
    0x0000_0175, // IA32_SYSENTER_ESP
    0x0000_0176, // IA32_SYSENTER_EIP
    0x0000_0277, // IA32_PAT
    MSR_KVM_WALL_CLOCK,
    MSR_KVM_SYSTEM_TIME,
    0xc000_0080, // IA32_EFER
    0xc000_0081, // IA32_STAR
    0xc000_0082, // IA32_LSTAR
    0xc000_0083, // IA32_CSTAR
    0xc000_0084, // IA32_FMASK
    0xc000_0100, // IA32_FS_BASE
    0xc000_0101, // IA32_GS_BASE
    0xc000_0102, // IA32_KERNEL_GS_BASE
    0xc000_0103, // IA32_TSC_AUX (RDTSCP is guest-advertised)
    MSR_KVM_WALL_CLOCK_NEW,
    MSR_KVM_SYSTEM_TIME_NEW,
    MSR_KVM_STEAL_TIME,
    MSR_KVM_PV_EOI_EN,
    MSR_KVM_POLL_CONTROL,
];

pub fn msr_allowed(index: u32) -> bool {
    MSR_ALLOWLIST.contains(&index)
}

/// Bits in a linear address of the host CPU (Linux
/// `max_host_virt_addr_bits`).
pub fn linear_address_bits() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        narf_arch::x86_64::cpuid::linear_address_bits()
    }
    // No backend, so no CPU ever loads the values.
    #[cfg(not(target_arch = "x86_64"))]
    {
        48
    }
}

/// Registered paravirt page addresses (guest-physical, from the
/// MSR values the guest/VMM wrote; bit 0 = enabled).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PvPages {
    pub system_time_gpa: Option<u64>,
    pub wall_clock_gpa: Option<u64>,
    pub steal_time_gpa: Option<u64>,
}

fn pv_page_gpa(value: u64) -> Option<u64> {
    if value & KVM_MSR_ENABLED != 0 {
        Some(value & !KVM_MSR_ENABLED & !0xfff)
    } else {
        None
    }
}

/// Per-vCPU MSR storage for the allowlisted set.
#[derive(Clone, Debug, Default)]
pub struct MsrState {
    values: Vec<(u32, u64)>,
    pub pv_pages: PvPages,
}

impl MsrState {
    pub fn get(&self, index: u32) -> KvmResult<u64> {
        if !msr_allowed(index) {
            return Err(Errno::Einval);
        }
        Ok(self
            .values
            .iter()
            .find(|(i, _)| *i == index)
            .map(|(_, v)| *v)
            .unwrap_or(0))
    }

    pub fn set(&mut self, index: u32, data: u64) -> KvmResult<()> {
        if !msr_allowed(index) {
            return Err(Errno::Einval);
        }
        // POLL_CONTROL defines only bit 0 (1 = disable halt
        // polling); a VMM/migration value with reserved
        // bits is refused here so it can never sync into a
        // vendor dispatch that would #GP the guest's own
        // read-back of it (#4171).
        if index == MSR_KVM_POLL_CONTROL && data & !1 != 0 {
            return Err(Errno::Einval);
        }
        // SPEC_CTRL defines IBRS/STIBP/SSBD (bits 0..2); a
        // reserved bit would #GP the guest's own read-back in
        // SVM dispatch, so refuse it at SET_MSRS like
        // POLL_CONTROL above.
        if index == 0x0000_0048 && data & !0b111 != 0 {
            return Err(Errno::Einval);
        }
        // TSC_AUX is 32-bit; high bits would #GP the guest's
        // own WRMSR read-back in dispatch. So is FMASK, as
        // RFLAGS is.
        if matches!(index, 0xc000_0103 | 0xc000_0084) && data >> 32 != 0 {
            return Err(Errno::Einval);
        }
        let data = match index {
            // LSTAR, CSTAR and the segment bases hold canonical
            // addresses (Linux `__kvm_set_msr`), of the width this
            // CPU has whatever the guest was told. The CPU loads
            // these around an entry with the stored value, and
            // refuses any other.
            0xc000_0082 | 0xc000_0083 | 0xc000_0100 | 0xc000_0101 | 0xc000_0102
                if !msr_value_canonical(data, linear_address_bits()) =>
            {
                return Err(Errno::Einval);
            }
            // SYSENTER_ESP and SYSENTER_EIP are made canonical
            // instead, since AMD CPUs take any value there.
            0x0000_0175 | 0x0000_0176 => msr_value_sign_extended(data, linear_address_bits()),
            _ => data,
        };
        self.record(index, data);
        Ok(())
    }

    /// Store what the vCPU holds in an allowlisted MSR after a
    /// run. The CPU or the vendor dispatch has accepted the
    /// value, so [`Self::set`]'s checks do not apply.
    pub(crate) fn record(&mut self, index: u32, data: u64) {
        match index {
            MSR_KVM_SYSTEM_TIME | MSR_KVM_SYSTEM_TIME_NEW => {
                self.pv_pages.system_time_gpa = pv_page_gpa(data);
            }
            MSR_KVM_WALL_CLOCK | MSR_KVM_WALL_CLOCK_NEW => {
                self.pv_pages.wall_clock_gpa = pv_page_gpa(data);
            }
            MSR_KVM_STEAL_TIME => {
                self.pv_pages.steal_time_gpa = pv_page_gpa(data);
            }
            _ => {}
        }
        if let Some(slot) = self.values.iter_mut().find(|(i, _)| *i == index) {
            slot.1 = data;
        } else {
            self.values.push((index, data));
        }
    }

    /// Iterate the MSRs the VMM has explicitly set. The
    /// backend syncs exactly these into the vendor state on
    /// entry; unset MSRs keep whatever the guest last wrote,
    /// so a sync-in never clobbers guest state with a
    /// default zero.
    pub fn iter(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.values.iter().copied()
    }

    /// Apply a GET/SET_MSRS batch with Linux semantics: process
    /// in order, stop at the first refusal, return how many
    /// succeeded. `entries` is mutated for GET.
    pub fn apply_batch(&mut self, entries: &mut [KvmMsrEntry], write: bool) -> usize {
        let mut done = 0;
        for entry in entries.iter_mut() {
            let result = if write {
                self.set(entry.index, entry.data)
            } else {
                match self.get(entry.index) {
                    Ok(v) => {
                        entry.data = v;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            };
            if result.is_err() {
                break;
            }
            done += 1;
        }
        done
    }
}

/// Maximum CPUID entries a VMM may install (NARF limit).
pub const MAX_CPUID_ENTRIES: usize = 80;

/// Guest CPUID feature whitelists, shared by the
/// `KVM_GET_SUPPORTED_CPUID` template ([`supported_cpuid_entries`])
/// and mirrored by the SVM dispatch fallback
/// (`narf_arch::x86_64::svm::filter_cpuid`). Whitelist, never
/// blacklist: topology, nested-virt and host-identifying bits
/// stay clear. Widening a mask is a deliberate policy change,
/// reviewed like the MSR allowlist — a bit may only be set
/// when the backend can actually run a guest that uses it.
pub mod cpuid_mask {
    /// Leaf 1 ECX: SSE3, PCLMULQDQ, SSSE3, FMA, CMPXCHG16B,
    /// SSE4.1, SSE4.2, MOVBE, POPCNT, AES, XSAVE, OSXSAVE,
    /// AVX, F16C, RDRAND. VMX/SMX and topology bits clear;
    /// the hypervisor-present bit (31) is forced on top.
    pub const LEAF1_ECX: u32 = (1 << 0)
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
    /// Leaf 1 EDX: FPU, VME, DE, PSE, TSC, MSR, PAE, MCE,
    /// CX8, APIC, SEP, MTRR, PGE, MCA, CMOV, PAT, PSE-36,
    /// CLFSH, MMX, FXSR, SSE, SSE2. HTT and thermal/topology
    /// bits clear.
    pub const LEAF1_EDX: u32 = (1 << 0)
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
    /// Leaf 7 subleaf 0 EBX: FSGSBASE, BMI1, AVX2, BMI2,
    /// RDSEED, ADX, SHA. SMAP/SMEP/UMIP and the rest stay
    /// clear until the guest state model covers them.
    pub const LEAF7_EBX: u32 =
        (1 << 0) | (1 << 3) | (1 << 5) | (1 << 8) | (1 << 18) | (1 << 19) | (1 << 29);
    /// Leaf 0x80000001 ECX: LAHF/SAHF, LZCNT, PREFETCHW.
    /// SVM (bit 2) and topology extensions clear.
    pub const EXT1_ECX: u32 = (1 << 0) | (1 << 5) | (1 << 8);
    /// Leaf 0x80000001 EDX: SYSCALL, NX, MMXEXT, FFXSR,
    /// RDTSCP, LM.
    pub const EXT1_EDX: u32 = (1 << 11) | (1 << 20) | (1 << 22) | (1 << 25) | (1 << 27) | (1 << 29);
    /// Leaf 0x80000008 EBX (AMD only): IBPB (12), IBRS (14),
    /// STIBP (15), SSBD (24) — the speculation controls whose
    /// MSRs guest dispatch honours (SPEC_CTRL through the
    /// VMCB field under V_SPEC_CTRL, PRED_CMD issuing the
    /// host IBPB; #3542). Every other EBX bit (CLZERO,
    /// RDPRU, WBNOINVD, ...) stays clear: dispatch does not
    /// honour those instructions. The mask is applied only
    /// when the host vendor is AuthenticAMD — on Intel the
    /// same EBX bits are unrelated features and the VMX
    /// path has no SPEC_CTRL swap yet.
    pub const EXT8_EBX_SPEC: u32 = (1 << 12) | (1 << 14) | (1 << 15) | (1 << 24);
}

/// The `KVM_GET_SUPPORTED_CPUID` template: exactly the leaves
/// guest dispatch answers, with feature bits masked from the
/// host result by [`cpuid_mask`] — a VMM that installs this
/// table verbatim with `KVM_SET_CPUID2` gets a guest whose
/// CPUID matches what dispatch would have answered anyway.
/// `host` reads a raw host leaf/subleaf; it is injected so
/// the template is fixture-testable and this crate stays
/// arch-independent (the host layer passes the real CPUID
/// instruction on x86_64). Leaves outside this set read as
/// absent in dispatch, so they are not claimed here; the
/// hypervisor leaves are forced by [`filter_cpuid`] like any
/// installed table.
pub fn supported_cpuid_entries(
    host: &dyn Fn(u32, u32) -> (u32, u32, u32, u32),
) -> Vec<KvmCpuidEntry2> {
    let entry = |function: u32, index: u32, flags: u32, r: (u32, u32, u32, u32)| KvmCpuidEntry2 {
        function,
        index,
        flags,
        eax: r.0,
        ebx: r.1,
        ecx: r.2,
        edx: r.3,
        padding: [0; 3],
    };
    let leaf0 = host(0, 0);
    let leaf1 = host(1, 0);
    let leaf7 = host(7, 0);
    let ext0 = host(0x8000_0000, 0);
    let ext1 = host(0x8000_0001, 0);
    let ext8 = host(0x8000_0008, 0);
    let mut entries = alloc::vec![
        // Max basic leaf 7: leaf 7 is the highest answered.
        entry(0, 0, 0, (7, leaf0.1, leaf0.2, leaf0.3)),
        entry(
            1,
            0,
            0,
            (
                leaf1.0, // family/model/stepping
                0,       // brand/CLFLUSH/APIC-ID: single vCPU 0
                (leaf1.2 & cpuid_mask::LEAF1_ECX) | (1 << 31),
                leaf1.3 & cpuid_mask::LEAF1_EDX,
            ),
        ),
        entry(
            7,
            0,
            KVM_CPUID_FLAG_SIGNIFICANT_INDEX,
            (0, leaf7.1 & cpuid_mask::LEAF7_EBX, 0, 0),
        ),
        entry(0x8000_0000, 0, 0, (0x8000_0008, ext0.1, ext0.2, ext0.3)),
        entry(
            0x8000_0001,
            0,
            0,
            (
                0,
                0,
                ext1.2 & cpuid_mask::EXT1_ECX,
                ext1.3 & cpuid_mask::EXT1_EDX,
            ),
        ),
        // Physical/virtual address sizes; core count reads
        // as one vCPU. Feature EBX carries only the AMD
        // speculation bits dispatch honours, and only on an
        // AMD host (see cpuid_mask::EXT8_EBX_SPEC).
        entry(
            0x8000_0008,
            0,
            0,
            (
                ext8.0 & 0xFFFF,
                if (leaf0.1, leaf0.3, leaf0.2) == (0x6874_7541, 0x6974_6E65, 0x444D_4163) {
                    ext8.1 & cpuid_mask::EXT8_EBX_SPEC
                } else {
                    0
                },
                0,
                0,
            ),
        ),
    ];
    filter_cpuid(&mut entries);
    entries
}

/// Look a leaf/subleaf up in an installed CPUID table, with
/// Linux `kvm_find_cpuid_entry_index` semantics: an entry
/// matches when its function equals the leaf and either it
/// has no significant index or its index equals the subleaf.
/// `None` means the table has no answer — dispatch falls
/// back to its own policy filter rather than inventing one.
pub fn lookup_cpuid(
    entries: &[KvmCpuidEntry2],
    leaf: u32,
    subleaf: u32,
) -> Option<(u32, u32, u32, u32)> {
    entries
        .iter()
        .find(|e| {
            e.function == leaf
                && (e.flags & KVM_CPUID_FLAG_SIGNIFICANT_INDEX == 0 || e.index == subleaf)
        })
        .map(|e| (e.eax, e.ebx, e.ecx, e.edx))
}

/// Filter a VMM-supplied CPUID table before the guest sees it:
/// - nested virtualization off: VMX (leaf 1 ECX.5) and SVM
///   (0x80000001 ECX.2) stripped, SVM leaf 0x8000000A dropped;
/// - hypervisor leaves forced to the KVM signature and the
///   implemented-feature mask, whatever the VMM asked for —
///   a guest must never be told about PV features the backend
///   cannot honour. Other leaves in the hypervisor range
///   (0x40000002..0x40010000, e.g. a Hyper-V signature a VMM
///   tries to install) are dropped for the same reason.
pub fn filter_cpuid(entries: &mut Vec<KvmCpuidEntry2>) {
    entries
        .retain(|e| e.function != 0x8000_000a && !(0x4000_0002..0x4001_0000).contains(&e.function));
    for e in entries.iter_mut() {
        match e.function {
            0x0000_0001 => {
                e.ecx &= !(1 << 5); // VMX
            }
            0x8000_0001 => {
                e.ecx &= !(1 << 2); // SVM
            }
            KVM_CPUID_SIGNATURE => {
                // "KVMKVMKVM\0\0\0" in ebx/ecx/edx; eax = max
                // hypervisor leaf.
                e.eax = KVM_CPUID_FEATURES;
                e.ebx = u32::from_le_bytes(*b"KVMK");
                e.ecx = u32::from_le_bytes(*b"VMKV");
                e.edx = u32::from_le_bytes(*b"M\0\0\0");
            }
            KVM_CPUID_FEATURES => {
                e.eax &= KVM_FEATURES_IMPLEMENTED;
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            _ => {}
        }
    }
    // Ensure the hypervisor leaves exist even if the VMM did
    // not supply them: a Linux guest probes them to find
    // kvmclock/steal-time.
    if !entries.iter().any(|e| e.function == KVM_CPUID_SIGNATURE) {
        entries.push(KvmCpuidEntry2 {
            function: KVM_CPUID_SIGNATURE,
            eax: KVM_CPUID_FEATURES,
            ebx: u32::from_le_bytes(*b"KVMK"),
            ecx: u32::from_le_bytes(*b"VMKV"),
            edx: u32::from_le_bytes(*b"M\0\0\0"),
            ..Default::default()
        });
    }
    if !entries.iter().any(|e| e.function == KVM_CPUID_FEATURES) {
        entries.push(KvmCpuidEntry2 {
            function: KVM_CPUID_FEATURES,
            eax: KVM_FEATURES_IMPLEMENTED,
            ..Default::default()
        });
    }
}

/// Execution backend, implemented by the SVM/VMX lanes
/// (`crate::backend`). The contract: run the guest until an
/// exit the VMM must handle, honouring `vcpu.forced_exit`
/// and pending interrupts. `memslots` is the VM's current
/// registry: the backend syncs its EPT/NPT leaves from it
/// before entry (a slot installed, replaced or deleted
/// since the last run takes effect on this entry, never
/// mid-guest), and classifies second-level faults against
/// it. The backend object is per-vCPU state (SLAT root,
/// pin authority, vendor vCPU); the chardev bridge owns
/// one per vCPU and passes it on every dispatch for that
/// vCPU.
pub trait VcpuBackend {
    fn run(&mut self, vcpu: &mut Vcpu, memslots: &MemslotRegistry) -> KvmResult<Exit>;

    /// Hand the backend the VM clock snapshot for the next
    /// `KVM_RUN` (#4155): pvclock/wall-clock production on
    /// entry is anchored on it. `now_ns` is the host
    /// monotonic instant of dispatch (0 = unsupplied),
    /// `host_tsc_khz` the platform TSC frequency (0 =
    /// unknown; the backend falls back to its calibrated
    /// frequency). Default: ignore (no PV production).
    fn set_run_clock(&mut self, _clock: VmClock, _now_ns: u64, _host_tsc_khz: u32) {}

    /// Whether the last exit left an instruction half done (a
    /// port or MMIO access, a hypercall) that the next run
    /// finishes with the VMM's answer (Linux
    /// `vcpu->arch.complete_userspace_io`).
    fn owes_completion(&self) -> bool {
        false
    }
}

/// No backend installed: entry fails honestly.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoBackend;

impl VcpuBackend for NoBackend {
    fn run(&mut self, _vcpu: &mut Vcpu, _memslots: &MemslotRegistry) -> KvmResult<Exit> {
        Err(Errno::Enosys)
    }
}

/// One vCPU: architectural state, thread state, run page.
#[derive(Debug)]
pub struct Vcpu {
    pub id: u32,
    pub regs: Regs,
    pub sregs: Sregs,
    /// FPU/XSAVE image; `kvm_fpu` is a view of its legacy
    /// area (see [`XsaveState`]).
    pub xsave: XsaveState,
    pub xcrs: XcrsState,
    pub debugregs: DebugregsState,
    pub msrs: MsrState,
    pub cpuid: Vec<KvmCpuidEntry2>,
    pub thread_state: VcpuThreadState,
    pub task_mode: TaskMode,
    /// Set by the scheduler (preemption) or another thread
    /// (forced exit); checked before entry and by the backend
    /// during execution.
    pub forced_exit: bool,
    /// Whether the host needs this CPU before the guest gets it
    /// (Linux `kvm_vcpu_exit_request`). A backend asks with host
    /// interrupts masked right before each entry, so that what is
    /// asked for later ends the guest's turn by its interrupt.
    pub host_wants_cpu: fn() -> bool,
    pub pending: PendingIrqs,
    /// Whether the guest, as the last exit left it, takes no
    /// interrupt whatever its RFLAGS.IF: it is right after an
    /// STI or a load of SS, or an event is still on its way in.
    pub interrupt_blocked: bool,
    pub steal: StealTime,
    pub tsc: TscState,
    /// The mmap area: run page + PIO page + coalesced page.
    pub run_area: Vec<u8>,
}

impl Vcpu {
    /// Fresh vCPU at the architectural reset image: regs/
    /// sregs per [`Regs::reset`]/[`Sregs::reset`] (id 0 is
    /// the BSP for `apic_base`), FPU/XSAVE/XCRS/debugregs
    /// at their reset images, MSRs unset (allowlisted reads
    /// answer 0 until set — PAT's reset value lives in the
    /// backend, not this storage). This is what
    /// `KVM_GET_REGS`/`KVM_GET_SREGS` report before any
    /// `KVM_SET_*`, matching Linux; it replaces the old
    /// all-zero image, whose RIP/RFLAGS/segments/CR0 no
    /// guest could enter on.
    pub fn new(id: u32) -> Self {
        Self {
            id,
            regs: Regs::reset(),
            sregs: Sregs::reset(id == 0),
            xsave: XsaveState::default(),
            xcrs: XcrsState::default(),
            debugregs: DebugregsState::default(),
            msrs: MsrState::default(),
            cpuid: Vec::new(),
            thread_state: VcpuThreadState::Runnable,
            task_mode: TaskMode::default(),
            forced_exit: false,
            host_wants_cpu: || false,
            pending: PendingIrqs::default(),
            interrupt_blocked: false,
            steal: StealTime::default(),
            tsc: TscState::default(),
            run_area: alloc::vec![0; VCPU_MMAP_SIZE],
        }
    }

    /// Restore the architectural reset image in place, as
    /// a VMM system-reset does before re-entering: regs,
    /// sregs, FPU/XSAVE/XCRS/debugregs and MSR storage
    /// back to fresh-vCPU state, pending interrupts and
    /// the forced-exit flag dropped, thread runnable.
    /// Deliberately not reset: the installed CPUID table
    /// (VMM policy, survives guest reset in Linux), TSC/
    /// steal accounting (host time does not rewind), task
    /// mode charges, and the run area (the VMM owns its
    /// input fields; the next exit marshal overwrites the
    /// output image). The vendor backend object is the
    /// bridge's and resets separately
    /// (`SvmRunBackend::reset` / `VmxRunBackend::reset`);
    /// this method alone does not make a faulted backend
    /// runnable again. No production caller yet — the
    /// bridge reset path is the wiring that remains.
    pub fn reset(&mut self) {
        self.regs = Regs::reset();
        self.sregs = Sregs::reset(self.id == 0);
        self.xsave = XsaveState::default();
        self.xcrs = XcrsState::default();
        self.debugregs = DebugregsState::default();
        self.msrs = MsrState::default();
        self.pending.clear();
        self.interrupt_blocked = false;
        self.forced_exit = false;
        self.thread_state = VcpuThreadState::Runnable;
    }

    /// Queue an interrupt; wakes a halted vCPU (HLT wait queue).
    /// Returns true if the vCPU was blocked and is now runnable
    /// — the caller wakes the VMM thread.
    pub fn inject(&mut self, irq: PendingIrq) -> bool {
        self.pending.push(irq);
        if self.thread_state == VcpuThreadState::BlockedHlt {
            self.thread_state = VcpuThreadState::Runnable;
            true
        } else {
            false
        }
    }

    /// Request a forced exit (preemption). The next run-loop
    /// iteration ends as after a host interrupt instead of
    /// entering the guest; an instruction that waits for its
    /// answer is finished first.
    pub fn request_forced_exit(&mut self) {
        self.forced_exit = true;
        if self.thread_state == VcpuThreadState::BlockedHlt {
            self.thread_state = VcpuThreadState::Runnable;
        }
    }

    /// The VMM set `immediate_exit`: `KVM_RUN` ends with
    /// `EINTR` before the guest is entered.
    pub(crate) fn immediate_exit_requested(&self) -> bool {
        self.run_area[RUN_IMMEDIATE_EXIT] != 0
    }

    /// Whether this run ends before the guest is entered. A
    /// backend asks after it has finished the instruction that
    /// waited for an answer.
    pub(crate) fn stop_before_entry(&self) -> bool {
        self.forced_exit || self.immediate_exit_requested()
    }

    /// Whether a `KVM_INTERRUPT` now would be delivered at the
    /// next entry (Linux `kvm_vcpu_ready_for_interrupt_injection`).
    fn ready_for_interrupt(&self) -> bool {
        self.regs.rflags() & (1 << 9) != 0
            && !self.interrupt_blocked
            && self.pending.vector().is_none()
    }

    /// Marshal an exit into the run page at Linux offsets.
    pub fn marshal_exit(&mut self, exit: &Exit) {
        // Clear the previous exit image (union + header outs).
        for b in &mut self.run_area[RUN_EXIT_REASON..RUN_EXIT_UNION + 256] {
            *b = 0;
        }
        put_u32(&mut self.run_area, RUN_EXIT_REASON, exit.reason() as u32);
        self.run_area[RUN_READY_FOR_INTERRUPT] = u8::from(self.ready_for_interrupt());
        // if_flag: guest RFLAGS.IF (bit 9).
        self.run_area[RUN_IF_FLAG] = u8::from(self.regs.rflags() & (1 << 9) != 0);
        put_u64(&mut self.run_area, RUN_CR8, get_u64(&self.sregs.image, 256));
        put_u64(
            &mut self.run_area,
            RUN_APIC_BASE,
            get_u64(&self.sregs.image, 272),
        );
        let u = RUN_EXIT_UNION;
        match exit {
            Exit::Io {
                direction_in,
                size,
                port,
                count,
                data,
            } => {
                // KVM_EXIT_IO_IN = 0, KVM_EXIT_IO_OUT = 1.
                self.run_area[u] = u8::from(!*direction_in);
                self.run_area[u + 1] = *size;
                self.run_area[u + 2..u + 4].copy_from_slice(&port.to_le_bytes());
                put_u32(&mut self.run_area, u + 4, *count);
                put_u64(&mut self.run_area, u + 8, PIO_DATA_OFFSET as u64);
                let n = data.len().min(PAGE_SIZE);
                self.run_area[PIO_DATA_OFFSET..PIO_DATA_OFFSET + n].copy_from_slice(&data[..n]);
            }
            Exit::Mmio {
                phys_addr,
                data,
                len,
                is_write,
            } => {
                put_u64(&mut self.run_area, u, *phys_addr);
                self.run_area[u + 8..u + 16].copy_from_slice(data);
                put_u32(&mut self.run_area, u + 16, *len);
                self.run_area[u + 20] = u8::from(*is_write);
            }
            Exit::FailEntry {
                hardware_entry_failure_reason,
                cpu,
            } => {
                put_u64(&mut self.run_area, u, *hardware_entry_failure_reason);
                put_u32(&mut self.run_area, u + 8, *cpu);
            }
            Exit::SystemEvent { event, flags } => {
                put_u32(&mut self.run_area, u, *event as u32);
                put_u32(&mut self.run_area, u + 4, 1); // ndata
                put_u64(&mut self.run_area, u + 8, *flags);
            }
            Exit::Exception {
                exception,
                error_code,
            } => {
                put_u32(&mut self.run_area, u, *exception);
                put_u32(&mut self.run_area, u + 4, *error_code);
            }
            Exit::Hypercall { nr, args, longmode } => {
                // hypercall union (probe-verified offsets
                // relative to the union): nr 0, args 8,
                // ret 56, longmode 64.
                put_u64(&mut self.run_area, u, *nr);
                for (i, arg) in args.iter().enumerate() {
                    put_u64(&mut self.run_area, u + 8 + i * 8, *arg);
                }
                // ret is written by whoever answers the call.
                put_u64(&mut self.run_area, u + 56, 0);
                self.run_area[u + 64] = u8::from(*longmode);
            }
            Exit::InternalError {
                suberror,
                data,
                ndata,
            } => {
                // internal union: suberror 0, ndata 4, data 8.
                put_u32(&mut self.run_area, u, *suberror);
                let n = (*ndata).min(16);
                put_u32(&mut self.run_area, u + 4, n);
                for (i, word) in data.iter().take(n as usize).enumerate() {
                    put_u64(&mut self.run_area, u + 8 + i * 8, *word);
                }
            }
            Exit::Unknown {
                hardware_exit_reason,
            } => {
                put_u64(&mut self.run_area, u, *hardware_exit_reason);
            }
            Exit::Hlt | Exit::Shutdown | Exit::Intr | Exit::IrqWindowOpen => {}
        }
    }

    /// One `KVM_RUN` iteration. Blocking behaviour (sleeping in
    /// HLT, waiting out preemption) belongs to the chardev
    /// bridge, which loops on the states returned here; this
    /// function never sleeps, so it is fixture-testable.
    ///
    /// Returns the exit marshalled into the run page, or an
    /// errno: `EINTR` for immediate_exit (Linux semantics: the
    /// VMM sets `immediate_exit` from a signal handler and
    /// KVM_RUN returns -EINTR), `ENOSYS` with a FAIL_ENTRY
    /// image when no backend can enter the guest.
    /// [`ExitReason::Intr`] is the host's business, not the
    /// VMM's: the caller enters the guest again.
    ///
    /// With immediate_exit or a forced exit an instruction that
    /// waits for an answer is still finished first, so that the
    /// registers are whole for a VMM that saves them (Linux
    /// `kvm_arch_vcpu_ioctl_run`). A vCPU that is halted or
    /// stopped then stays so.
    pub fn run_once(
        &mut self,
        backend: &mut dyn VcpuBackend,
        memslots: &MemslotRegistry,
        now_ns: u64,
    ) -> KvmResult<ExitReason> {
        let immediate_exit = self.immediate_exit_requested();
        if self.stop_before_entry() && !backend.owes_completion() {
            self.forced_exit = false;
            self.marshal_exit(&Exit::Intr);
            return if immediate_exit {
                Err(Errno::Eintr)
            } else {
                Ok(ExitReason::Intr)
            };
        }
        if self.thread_state == VcpuThreadState::Stopped {
            // Stopped by the VMM: never enter the guest, and
            // pending interrupts do not change that (they
            // deliver after an explicit resume). Report HLT
            // like the halted path; the bridge sleeps rather
            // than spinning here.
            self.marshal_exit(&Exit::Hlt);
            return Ok(ExitReason::Hlt);
        }
        if self.thread_state == VcpuThreadState::BlockedHlt && self.pending.is_empty() {
            // Still halted with nothing to wake for: report HLT
            // again; the bridge sleeps on the wait queue rather
            // than spinning here.
            self.marshal_exit(&Exit::Hlt);
            return Ok(ExitReason::Hlt);
        }
        self.thread_state = VcpuThreadState::RunningGuest;
        self.task_mode.enter_guest(now_ns);
        let result = backend.run(self, memslots);
        self.task_mode.leave_guest(now_ns);
        self.forced_exit = false;
        match result {
            Ok(exit) => {
                let reason = exit.reason();
                self.thread_state = if reason == ExitReason::Hlt {
                    VcpuThreadState::BlockedHlt
                } else {
                    VcpuThreadState::ExitedToUserspace
                };
                self.marshal_exit(&exit);
                if immediate_exit && reason == ExitReason::Intr {
                    return Err(Errno::Eintr);
                }
                Ok(reason)
            }
            Err(e) => {
                self.thread_state = VcpuThreadState::ExitedToUserspace;
                self.marshal_exit(&Exit::FailEntry {
                    hardware_entry_failure_reason: e.code() as u64,
                    cpu: self.id,
                });
                Err(e)
            }
        }
    }

    /// `request_interrupt_window` from the run page: the VMM
    /// wants an IRQ_WINDOW_OPEN exit when the guest can take an
    /// interrupt. Recorded for the backend; not acted on here.
    pub fn interrupt_window_requested(&self) -> bool {
        self.run_area[RUN_REQUEST_INTERRUPT_WINDOW] != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::get_u32;
    use alloc::vec;

    struct FakeBackend {
        exits: Vec<Exit>,
    }

    impl VcpuBackend for FakeBackend {
        fn run(&mut self, _vcpu: &mut Vcpu, _memslots: &MemslotRegistry) -> KvmResult<Exit> {
            Ok(self.exits.remove(0))
        }
    }

    #[test]
    fn io_exit_marshalling_at_linux_offsets() {
        let mut vcpu = Vcpu::new(0);
        let mut backend = FakeBackend {
            exits: vec![Exit::Io {
                direction_in: false,
                size: 1,
                port: 0x3f8,
                count: 1,
                data: vec![b'X'],
            }],
        };
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 100),
            Ok(ExitReason::Io)
        );
        let page = &vcpu.run_area;
        assert_eq!(get_u32(page, 8), 2); // KVM_EXIT_IO
        assert_eq!(page[32], 1); // direction OUT
        assert_eq!(page[33], 1); // size
        assert_eq!(u16::from_le_bytes([page[34], page[35]]), 0x3f8);
        assert_eq!(get_u32(page, 36), 1); // count
        assert_eq!(get_u64(page, 40), PIO_DATA_OFFSET as u64);
        assert_eq!(page[PIO_DATA_OFFSET], b'X');
    }

    #[test]
    fn mmio_and_system_event_marshalling() {
        let mut vcpu = Vcpu::new(0);
        vcpu.marshal_exit(&Exit::Mmio {
            phys_addr: 0xfed0_0000,
            data: [1, 2, 3, 4, 0, 0, 0, 0],
            len: 4,
            is_write: true,
        });
        assert_eq!(get_u32(&vcpu.run_area, 8), 6); // KVM_EXIT_MMIO
        assert_eq!(get_u64(&vcpu.run_area, 32), 0xfed0_0000);
        assert_eq!(&vcpu.run_area[40..44], &[1, 2, 3, 4]);
        assert_eq!(get_u32(&vcpu.run_area, 48), 4);
        assert_eq!(vcpu.run_area[52], 1);
        vcpu.marshal_exit(&Exit::SystemEvent {
            event: SystemEvent::Reset,
            flags: 0,
        });
        assert_eq!(get_u32(&vcpu.run_area, 8), 24);
        assert_eq!(get_u32(&vcpu.run_area, 32), 2);
    }

    #[test]
    fn no_backend_is_enosys_with_fail_entry_image() {
        let mut vcpu = Vcpu::new(3);
        let mut backend = NoBackend;
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
            Err(Errno::Enosys)
        );
        assert_eq!(get_u32(&vcpu.run_area, 8), 9); // FAIL_ENTRY
        assert_eq!(get_u32(&vcpu.run_area, 40), 3); // cpu id
    }

    #[test]
    fn hlt_blocks_until_injection_wakes() {
        let mut vcpu = Vcpu::new(0);
        let mut backend = FakeBackend {
            exits: vec![Exit::Hlt, Exit::Shutdown],
        };
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
            Ok(ExitReason::Hlt)
        );
        assert_eq!(vcpu.thread_state, VcpuThreadState::BlockedHlt);
        // Re-running while halted with no pending irq re-reports
        // HLT without consuming a backend exit.
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
            Ok(ExitReason::Hlt)
        );
        assert!(vcpu.inject(PendingIrq::Vector(0x41)));
        assert_eq!(vcpu.thread_state, VcpuThreadState::Runnable);
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
            Ok(ExitReason::Shutdown)
        );
    }

    #[test]
    fn forced_exit_and_immediate_exit() {
        let mut vcpu = Vcpu::new(0);
        let mut backend = FakeBackend { exits: vec![] };
        vcpu.request_forced_exit();
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
            Ok(ExitReason::Intr)
        );
        assert!(!vcpu.forced_exit);
        vcpu.run_area[RUN_IMMEDIATE_EXIT] = 1;
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
            Err(Errno::Eintr)
        );
        assert_eq!(get_u32(&vcpu.run_area, 8), 10); // KVM_EXIT_INTR
    }

    #[test]
    fn msr_default_deny_and_batch_count_semantics() {
        let mut msrs = MsrState::default();
        let mut batch = vec![
            KvmMsrEntry {
                index: MSR_KVM_SYSTEM_TIME_NEW,
                reserved: 0,
                data: 0x1000 | KVM_MSR_ENABLED,
            },
            KvmMsrEntry {
                index: 0x0000_019c, // IA32_THERM_STATUS: host-only
                reserved: 0,
                data: 0,
            },
            KvmMsrEntry {
                index: 0xc000_0080,
                reserved: 0,
                data: 0xd01,
            },
        ];
        // Stops at the denied MSR; the third is not applied.
        assert_eq!(msrs.apply_batch(&mut batch, true), 1);
        assert_eq!(msrs.pv_pages.system_time_gpa, Some(0x1000));
        assert_eq!(msrs.get(0xc000_0080), Ok(0));
        assert_eq!(msrs.get(0x19c), Err(Errno::Einval));
        // Disabling via enable-bit clear unregisters the page.
        msrs.set(MSR_KVM_SYSTEM_TIME_NEW, 0x1000).unwrap();
        assert_eq!(msrs.pv_pages.system_time_gpa, None);
        // SPEC_CTRL round-trips for VMM save/restore; reserved
        // bits are refused.
        msrs.set(0x48, 0b101).unwrap();
        assert_eq!(msrs.get(0x48), Ok(0b101));
        assert_eq!(msrs.set(0x48, 1 << 3), Err(Errno::Einval));
        assert_eq!(msrs.get(0x48), Ok(0b101));
        // TSC_AUX round-trips; high bits are refused.
        msrs.set(0xc000_0103, 7).unwrap();
        assert_eq!(msrs.get(0xc000_0103), Ok(7));
        assert_eq!(msrs.set(0xc000_0103, 1 << 32), Err(Errno::Einval));
        assert_eq!(msrs.get(0xc000_0103), Ok(7));
    }

    #[test]
    fn cpuid_filter_strips_nested_and_forces_kvm_leaves() {
        let mut entries = vec![
            KvmCpuidEntry2 {
                function: 1,
                ecx: (1 << 5) | (1 << 31),
                ..Default::default()
            },
            KvmCpuidEntry2 {
                function: 0x8000_0001,
                ecx: 1 << 2,
                ..Default::default()
            },
            KvmCpuidEntry2 {
                function: 0x8000_000a,
                eax: 1,
                ..Default::default()
            },
            KvmCpuidEntry2 {
                function: KVM_CPUID_FEATURES,
                eax: u32::MAX,
                ..Default::default()
            },
        ];
        filter_cpuid(&mut entries);
        assert!(!entries.iter().any(|e| e.function == 0x8000_000a));
        let leaf1 = entries.iter().find(|e| e.function == 1).unwrap();
        assert_eq!(leaf1.ecx & (1 << 5), 0);
        assert_ne!(leaf1.ecx & (1 << 31), 0);
        let feat = entries
            .iter()
            .find(|e| e.function == KVM_CPUID_FEATURES)
            .unwrap();
        assert_eq!(feat.eax, KVM_FEATURES_IMPLEMENTED);
        let sig = entries
            .iter()
            .find(|e| e.function == KVM_CPUID_SIGNATURE)
            .unwrap();
        assert_eq!(sig.ebx, u32::from_le_bytes(*b"KVMK"));
        // A foreign hypervisor signature a VMM tries to
        // install is dropped, not passed to the guest.
        let mut entries = vec![KvmCpuidEntry2 {
            function: 0x4000_0002,
            eax: u32::MAX,
            ..Default::default()
        }];
        filter_cpuid(&mut entries);
        assert!(!entries.iter().any(|e| e.function == 0x4000_0002));
    }

    #[test]
    fn supported_cpuid_template_is_the_dispatch_policy() {
        // Host with every feature bit set: the template must
        // still claim only whitelisted bits.
        let host = |_leaf: u32, _subleaf: u32| (u32::MAX, u32::MAX, u32::MAX, u32::MAX);
        let entries = supported_cpuid_entries(&host);
        let functions: Vec<u32> = entries.iter().map(|e| e.function).collect();
        assert_eq!(
            functions,
            vec![
                0,
                1,
                7,
                0x8000_0000,
                0x8000_0001,
                0x8000_0008,
                KVM_CPUID_SIGNATURE,
                KVM_CPUID_FEATURES,
            ]
        );
        let leaf1 = lookup_cpuid(&entries, 1, 0).unwrap();
        assert_eq!(leaf1.2 & (1 << 5), 0, "VMX hidden");
        assert_ne!(leaf1.2 & (1 << 31), 0, "hypervisor bit set");
        assert_eq!(leaf1.3 & (1 << 28), 0, "HTT hidden");
        let ext1 = lookup_cpuid(&entries, 0x8000_0001, 0).unwrap();
        assert_eq!(ext1.2 & (1 << 2), 0, "SVM hidden");
        assert_ne!(ext1.3 & (1 << 29), 0, "LM kept");
        // Exactly the guest-honoured PV set (#4155, #4171).
        let feat = lookup_cpuid(&entries, KVM_CPUID_FEATURES, 0).unwrap();
        assert_eq!(feat.0, KVM_FEATURES_IMPLEMENTED);
        assert_eq!(feat.0, 0x1aa9);
        // Leaves dispatch does not answer are not claimed.
        assert_eq!(lookup_cpuid(&entries, 0x8000_000a, 0), None);
        assert_eq!(lookup_cpuid(&entries, 2, 0), None);
        // Non-AMD vendor (all-ones here): the AMD speculation
        // EBX bits are not claimed.
        let ext8 = lookup_cpuid(&entries, 0x8000_0008, 0).unwrap();
        assert_eq!(ext8.1, 0, "speculation EBX is AMD-gated");
        // AMD host: exactly IBPB/IBRS/STIBP/SSBD survive.
        let amd = |leaf: u32, _subleaf: u32| match leaf {
            0 => (7, 0x6874_7541, 0x444D_4163, 0x6974_6E65),
            _ => (u32::MAX, u32::MAX, u32::MAX, u32::MAX),
        };
        let entries = supported_cpuid_entries(&amd);
        let ext8 = lookup_cpuid(&entries, 0x8000_0008, 0).unwrap();
        assert_eq!(ext8.1, cpuid_mask::EXT8_EBX_SPEC);
    }

    #[test]
    fn cpuid_lookup_honours_significant_index() {
        let entries = vec![
            KvmCpuidEntry2 {
                function: 7,
                index: 0,
                flags: KVM_CPUID_FLAG_SIGNIFICANT_INDEX,
                eax: 1,
                ..Default::default()
            },
            KvmCpuidEntry2 {
                function: 7,
                index: 1,
                flags: KVM_CPUID_FLAG_SIGNIFICANT_INDEX,
                eax: 2,
                ..Default::default()
            },
            KvmCpuidEntry2 {
                function: 1,
                ecx: 0x55,
                ..Default::default()
            },
        ];
        assert_eq!(lookup_cpuid(&entries, 7, 0).unwrap().0, 1);
        assert_eq!(lookup_cpuid(&entries, 7, 1).unwrap().0, 2);
        assert_eq!(lookup_cpuid(&entries, 7, 2), None);
        // No significant-index flag: any subleaf matches.
        assert_eq!(lookup_cpuid(&entries, 1, 9).unwrap().2, 0x55);
        assert_eq!(lookup_cpuid(&entries, 0x4000_0000, 0), None);
    }

    #[test]
    fn sregs_validation() {
        let mut s = Sregs::default();
        put_u64(&mut s.image, 224, 1 << 31); // PG without PE
        assert_eq!(s.validate(), Err(Errno::Einval));
        put_u64(&mut s.image, 224, (1 << 31) | 1);
        put_u64(&mut s.image, 240, 0x1000);
        assert_eq!(s.validate(), Ok(()));
        put_u64(&mut s.image, 264, 1 << 10); // LMA without LME
        assert_eq!(s.validate(), Err(Errno::Einval));
    }

    #[test]
    fn fresh_vcpu_reset_image() {
        let vcpu = Vcpu::new(0);
        // Regs: GPRs zero, RIP reset vector, RFLAGS fixed bit.
        assert!(vcpu.regs.words[..16].iter().all(|&w| w == 0));
        assert_eq!(vcpu.regs.rip(), 0xfff0);
        assert_eq!(vcpu.regs.rflags(), 0x2);
        // Sregs: CS is the reset segment, data segments
        // flat real-mode, CR0 real-mode with CD/NW/ET.
        let img = &vcpu.sregs.image;
        assert_eq!(get_u64(img, 0), 0xffff_0000); // cs base
        assert_eq!(get_u32(img, 8), 0xffff); // cs limit
        assert_eq!(u16::from_le_bytes([img[12], img[13]]), 0xf000);
        assert_eq!(img[14], 0xb); // cs type exec/read/accessed
        assert_eq!(img[15], 1); // present
        assert_eq!(img[18], 1); // s
        assert_eq!(img[22], 0); // usable
        for off in [24, 48, 72, 96, 120] {
            assert_eq!(get_u64(img, off), 0, "data base at {off}");
            assert_eq!(get_u32(img, off + 8), 0xffff);
            assert_eq!(img[off + 14], 3, "data type at {off}");
            assert_eq!(img[off + 15], 1);
        }
        assert_eq!(img[144 + 14], 0xb); // tr type
        assert_eq!(img[144 + 18], 0); // tr s=0 (system)
        assert_eq!(img[168 + 14], 2); // ldt type
        assert_eq!(img[168 + 18], 0);
        assert_eq!(u16::from_le_bytes([img[200], img[201]]), 0xffff); // gdt limit
        assert_eq!(u16::from_le_bytes([img[216], img[217]]), 0xffff); // idt limit
        assert_eq!(vcpu.sregs.cr0(), 0x6000_0010);
        assert_eq!(vcpu.sregs.cr3(), 0);
        assert_eq!(vcpu.sregs.cr4(), 0);
        assert_eq!(vcpu.sregs.efer(), 0);
        // BSP apic_base: default base + enable + BSP bits.
        assert_eq!(get_u64(img, 272), 0xfee0_0900);
        assert_eq!(vcpu.sregs.validate(), Ok(()));
        // AP: no BSP bit.
        let ap = Vcpu::new(1);
        assert_eq!(get_u64(&ap.sregs.image, 272), 0xfee0_0800);
        // The other reset images ride along.
        assert_eq!(vcpu.xcrs.xcr0(), Some(1));
        assert_eq!(vcpu.debugregs.dr6, 0xffff_0ff0);
        assert_eq!(vcpu.debugregs.dr7, 0x400);
    }

    #[test]
    fn stopped_vcpu_is_not_woken_by_inject_or_forced_exit() {
        let mut vcpu = Vcpu::new(0);
        vcpu.thread_state = VcpuThreadState::Stopped;
        // Injection queues but does not resume a stopped vCPU.
        assert!(!vcpu.inject(PendingIrq::Vector(0x41)));
        assert_eq!(vcpu.thread_state, VcpuThreadState::Stopped);
        vcpu.request_forced_exit();
        assert_eq!(vcpu.thread_state, VcpuThreadState::Stopped);
        // KVM_RUN never enters the guest while stopped, even
        // with a pending interrupt: HLT exit, state kept.
        vcpu.forced_exit = false;
        let memslots = MemslotRegistry::new();
        let mut backend = NoBackend;
        assert_eq!(
            vcpu.run_once(&mut backend, &memslots, 0),
            Ok(ExitReason::Hlt)
        );
        assert_eq!(vcpu.thread_state, VcpuThreadState::Stopped);
    }

    #[test]
    fn vcpu_reset_restores_image_and_keeps_cpuid() {
        let mut vcpu = Vcpu::new(0);
        // Dirty every resettable field, as a run would.
        vcpu.regs.words[16] = 0x4000;
        vcpu.regs.words[17] = 0x202;
        put_u64(&mut vcpu.sregs.image, 224, 0x8000_0031);
        vcpu.xsave.image[160] = 0x5a;
        vcpu.xcrs.set_xcr0(0b111);
        vcpu.debugregs.dr7 = 0x401;
        vcpu.msrs.set(0xc000_0082, 0x1000).unwrap();
        vcpu.inject(PendingIrq::Vector(0x41));
        vcpu.thread_state = VcpuThreadState::BlockedHlt;
        vcpu.cpuid.push(KvmCpuidEntry2 {
            function: 1,
            ..Default::default()
        });
        vcpu.reset();
        let fresh = Vcpu::new(0);
        assert_eq!(vcpu.regs, fresh.regs);
        assert_eq!(vcpu.sregs, fresh.sregs);
        assert_eq!(vcpu.xsave, fresh.xsave);
        assert_eq!(vcpu.xcrs, fresh.xcrs);
        assert_eq!(vcpu.debugregs, fresh.debugregs);
        assert_eq!(vcpu.msrs.get(0xc000_0082), Ok(0));
        assert!(vcpu.pending.is_empty());
        assert_eq!(vcpu.thread_state, VcpuThreadState::Runnable);
        // CPUID policy survives guest reset.
        assert_eq!(vcpu.cpuid.len(), 1);
    }

    #[test]
    fn syscall_msrs_are_checked_when_set() {
        let mut msrs = MsrState::default();
        let beyond = 1u64 << (linear_address_bits() - 1);
        for index in [
            0xc000_0082,
            0xc000_0083,
            0xc000_0100,
            0xc000_0101,
            0xc000_0102,
        ] {
            assert_eq!(msrs.set(index, 0xffff_8000_0000_0000), Ok(()));
            assert_eq!(msrs.set(index, beyond - 1), Ok(()));
            assert_eq!(msrs.set(index, beyond), Err(Errno::Einval));
            assert_eq!(msrs.get(index), Ok(beyond - 1));
        }
        // SYSENTER_EIP is made canonical instead.
        assert_eq!(msrs.set(0x176, beyond), Ok(()));
        assert_eq!(msrs.get(0x176), Ok(beyond.wrapping_neg()));
        assert_eq!(msrs.set(0xc000_0084, 0x4_7700), Ok(()));
        assert_eq!(msrs.set(0xc000_0084, 1 << 32), Err(Errno::Einval));
    }

    /// Finishes one owed instruction and then stops before the
    /// entry, as the backends do.
    struct OwesOne {
        owed: bool,
    }

    impl VcpuBackend for OwesOne {
        fn run(&mut self, vcpu: &mut Vcpu, _memslots: &MemslotRegistry) -> KvmResult<Exit> {
            assert!(self.owed && vcpu.stop_before_entry());
            self.owed = false;
            Ok(Exit::Intr)
        }

        fn owes_completion(&self) -> bool {
            self.owed
        }
    }

    #[test]
    fn immediate_exit_finishes_the_owed_instruction() {
        let mut vcpu = Vcpu::new(0);
        vcpu.run_area[RUN_IMMEDIATE_EXIT] = 1;
        let mut backend = OwesOne { owed: true };
        for _ in 0..2 {
            assert_eq!(
                vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
                Err(Errno::Eintr)
            );
            assert!(!backend.owed);
        }
        // So does a forced exit, which only the host sees.
        vcpu.run_area[RUN_IMMEDIATE_EXIT] = 0;
        backend.owed = true;
        vcpu.request_forced_exit();
        assert_eq!(
            vcpu.run_once(&mut backend, &MemslotRegistry::new(), 0),
            Ok(ExitReason::Intr)
        );
        assert!(!backend.owed && !vcpu.forced_exit);
    }

    #[test]
    fn ready_for_interrupt_injection_follows_the_guest() {
        let mut vcpu = Vcpu::new(0);
        let mut ready = |rflags: u64, blocked: bool, waiting: Option<PendingIrq>| {
            vcpu.regs.words[17] = rflags;
            vcpu.interrupt_blocked = blocked;
            vcpu.pending.clear();
            if let Some(irq) = waiting {
                vcpu.pending.push(irq);
            }
            vcpu.marshal_exit(&Exit::Hlt);
            vcpu.run_area[RUN_READY_FOR_INTERRUPT]
        };
        assert_eq!(ready(0x202, false, None), 1);
        assert_eq!(ready(0x202, false, Some(PendingIrq::Nmi)), 1);
        assert_eq!(ready(0x002, false, None), 0);
        assert_eq!(ready(0x202, true, None), 0);
        assert_eq!(ready(0x202, false, Some(PendingIrq::External(0x30))), 0);
    }

    #[test]
    fn task_mode_charges_guest_vs_host() {
        let mut mode = TaskMode::default();
        mode.enter_guest(1_000);
        mode.leave_guest(4_000);
        assert_eq!(mode.guest_ns, 3_000);
        assert!(!mode.guest_execution);
    }
}

/// KVM MP-state decision (#3436; Linux `kvm_vcpu_ioctl_get_mpstate`
/// / set_mpstate + INIT/SIPI handling, arch/x86/kvm/x86.c): vCPU
/// runnability states (RUNNABLE, UNINITIALIZED, INIT_RECEIVED,
/// HALTED, SIPI_RECEIVED) gate whether KVM_RUN may enter the guest.
/// An AP that never received SIPI must not run; a BSP starts
/// runnable.
pub const KVM_MP_STATE_RUNNABLE: u32 = 0;
pub const KVM_MP_STATE_UNINITIALIZED: u32 = 1;
pub const KVM_MP_STATE_INIT_RECEIVED: u32 = 2;
pub const KVM_MP_STATE_HALTED: u32 = 3;
pub const KVM_MP_STATE_SIPI_RECEIVED: u32 = 4;
pub const KVM_MP_STATE_STOPPED: u32 = 5;
pub const KVM_MP_STATE_CHECK_STOP: u32 = 6;
pub const KVM_MP_STATE_OPERATING: u32 = 7;
pub const KVM_MP_STATE_LOAD: u32 = 8;
pub const KVM_MP_STATE_AP_RESET_HOLD: u32 = 9;
pub const KVM_MP_STATE_SUSPENDED: u32 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpState {
    Runnable,
    Uninitialized,
    InitReceived,
    Halted,
    SipiReceived,
    Stopped,
    Suspended,
}

pub const fn mp_state_decode(raw: u32) -> Option<MpState> {
    match raw {
        KVM_MP_STATE_RUNNABLE => Some(MpState::Runnable),
        KVM_MP_STATE_UNINITIALIZED => Some(MpState::Uninitialized),
        KVM_MP_STATE_INIT_RECEIVED => Some(MpState::InitReceived),
        KVM_MP_STATE_HALTED => Some(MpState::Halted),
        KVM_MP_STATE_SIPI_RECEIVED => Some(MpState::SipiReceived),
        KVM_MP_STATE_STOPPED => Some(MpState::Stopped),
        KVM_MP_STATE_SUSPENDED => Some(MpState::Suspended),
        _ => None,
    }
}

pub const fn mp_state_encode(state: MpState) -> u32 {
    match state {
        MpState::Runnable => KVM_MP_STATE_RUNNABLE,
        MpState::Uninitialized => KVM_MP_STATE_UNINITIALIZED,
        MpState::InitReceived => KVM_MP_STATE_INIT_RECEIVED,
        MpState::Halted => KVM_MP_STATE_HALTED,
        MpState::SipiReceived => KVM_MP_STATE_SIPI_RECEIVED,
        MpState::Stopped => KVM_MP_STATE_STOPPED,
        MpState::Suspended => KVM_MP_STATE_SUSPENDED,
    }
}

/// Initial state: BSP runnable, APs uninitialized (wait-for-SIPI).
pub const fn mp_state_initial(is_bsp: bool) -> MpState {
    if is_bsp {
        MpState::Runnable
    } else {
        MpState::Uninitialized
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpEvent {
    InitIpi,
    Sipi { vector: u8 },
    Hlt,
    InterruptWake,
    Reset,
    Suspend,
    Resume,
}

/// State transition decision. SIPI is only meaningful after INIT;
/// HLT from runnable parks until an interrupt; INIT from any state
/// resets to INIT_RECEIVED (except a running BSP mid-execution is
/// still reset — INIT is not maskable).
pub fn mp_state_transition(state: MpState, event: MpEvent) -> Option<MpState> {
    match (state, event) {
        (_, MpEvent::InitIpi) => Some(MpState::InitReceived),
        (MpState::InitReceived | MpState::Uninitialized, MpEvent::Sipi { .. }) => {
            Some(MpState::SipiReceived)
        }
        (MpState::Runnable, MpEvent::Hlt) => Some(MpState::Halted),
        (MpState::Halted, MpEvent::InterruptWake) => Some(MpState::Runnable),
        (_, MpEvent::Reset) => Some(MpState::Uninitialized),
        (MpState::Runnable | MpState::Halted, MpEvent::Suspend) => Some(MpState::Suspended),
        (MpState::Suspended, MpEvent::Resume) => Some(MpState::Runnable),
        _ => None,
    }
}

/// KVM_RUN admission by state: only Runnable (and SipiReceived,
/// which becomes runnable at the SIPI vector) may enter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpRunVerdict {
    Enter,
    EnterAtSipiVector(u8),
    BlockWaitForSipi,
    BlockHalted,
    RefuseStopped,
}

pub fn mp_run_verdict(state: MpState, sipi_vector: u8) -> MpRunVerdict {
    match state {
        MpState::Runnable => MpRunVerdict::Enter,
        MpState::SipiReceived => MpRunVerdict::EnterAtSipiVector(sipi_vector),
        MpState::Uninitialized | MpState::InitReceived => MpRunVerdict::BlockWaitForSipi,
        MpState::Halted => MpRunVerdict::BlockHalted,
        MpState::Stopped | MpState::Suspended => MpRunVerdict::RefuseStopped,
    }
}

/// SIPI vector to start address: vector << 12 (real-mode CS base).
pub const fn sipi_start_address(vector: u8) -> u64 {
    (vector as u64) << 12
}

/// SET_MP_STATE admission: a VMM may set RUNNABLE/UNINITIALIZED/
/// INIT_RECEIVED/HALTED/SIPI_RECEIVED for migration; STOPPED and
/// SUSPENDED are host-internal and refused from userspace on x86.
pub const fn mp_state_settable_from_userspace(state: MpState) -> bool {
    matches!(
        state,
        MpState::Runnable
            | MpState::Uninitialized
            | MpState::InitReceived
            | MpState::Halted
            | MpState::SipiReceived
    )
}

#[cfg(test)]
mod wave3_kvm_mp_state_tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip() {
        for raw in 0..=4 {
            assert_eq!(mp_state_encode(mp_state_decode(raw).unwrap()), raw);
        }
        assert_eq!(mp_state_decode(999), None);
    }

    #[test]
    fn ap_boot_sequence() {
        let mut state = mp_state_initial(false);
        assert_eq!(state, MpState::Uninitialized);
        assert_eq!(mp_run_verdict(state, 0), MpRunVerdict::BlockWaitForSipi);
        state = mp_state_transition(state, MpEvent::InitIpi).unwrap();
        state = mp_state_transition(state, MpEvent::Sipi { vector: 0x10 }).unwrap();
        assert_eq!(
            mp_run_verdict(state, 0x10),
            MpRunVerdict::EnterAtSipiVector(0x10)
        );
        assert_eq!(sipi_start_address(0x10), 0x1_0000);
        assert_eq!(mp_state_initial(true), MpState::Runnable);
    }

    #[test]
    fn hlt_and_invalid_transitions() {
        assert_eq!(
            mp_state_transition(MpState::Runnable, MpEvent::Hlt),
            Some(MpState::Halted)
        );
        assert_eq!(
            mp_state_transition(MpState::Halted, MpEvent::InterruptWake),
            Some(MpState::Runnable)
        );
        assert_eq!(
            mp_state_transition(MpState::Runnable, MpEvent::Sipi { vector: 1 }),
            None
        );
    }

    #[test]
    fn userspace_settable() {
        assert!(mp_state_settable_from_userspace(MpState::Runnable));
        assert!(!mp_state_settable_from_userspace(MpState::Stopped));
    }
}
