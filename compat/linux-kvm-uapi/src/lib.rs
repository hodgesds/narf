// SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note
// Linux UAPI source:
// - include/uapi/linux/kvm.h (GPL-2.0-only WITH Linux-syscall-note)
// - arch/x86/include/uapi/asm/kvm.h (same license)
//   https://github.com/torvalds/linux/blob/master/include/uapi/linux/kvm.h
// Transcribed for NARF, 2026-12-11: core /dev/kvm surface only
// (API version, VM/vCPU creation, user memory region, KVM_RUN +
// struct kvm_run, GET/SET_REGS, GET/SET_SREGS). Sizes and offsets
// were verified against the system UAPI headers with a C probe
// (sizeof/offsetof) before transcription. License texts are in
// the repository LICENSES directory.

//! Linux `/dev/kvm` userspace ABI — types and constants only.
//!
//! This crate defines the wire format a Linux-compat guest
//! hypervisor (QEMU, Firecracker, a hand-rolled VMM) would use
//! against NARF. It does NOT implement `/dev/kvm`: there is no
//! device node, no ioctl handler, and nothing here returns
//! success. Until the VMX/SVM + EPT/NPT lanes land a real
//! backend, any future device stub must fail honestly with
//! `ENOSYS` (see `UNSUPPORTED_ERRNO`) rather than fake a VM.
//!
//! Ioctl numbers use the generic Linux `_IO/_IOR/_IOW` encoding
//! (direction in bits 31:30, size in 29:16, type in 15:8, nr in
//! 7:0) with type `KVMIO = 0xAE`, matching x86_64.

#![no_std]
#![deny(missing_debug_implementations)]

pub const KVM_API_VERSION: u32 = 12;
pub const KVMIO: u32 = 0xAE;

/// The only honest answer a `/dev/kvm` stub may give today.
pub const UNSUPPORTED_ERRNO: i32 = 38; // ENOSYS

const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (KVMIO << 8) | nr
}
const fn io(nr: u32) -> u32 {
    ioc(IOC_NONE, nr, 0)
}
const fn ior(nr: u32, size: u32) -> u32 {
    ioc(IOC_READ, nr, size)
}
const fn iow(nr: u32, size: u32) -> u32 {
    ioc(IOC_WRITE, nr, size)
}

// System ioctls (on the /dev/kvm fd).
pub const KVM_GET_API_VERSION: u32 = io(0x00);
pub const KVM_CREATE_VM: u32 = io(0x01);
pub const KVM_CHECK_EXTENSION: u32 = io(0x03);
pub const KVM_GET_VCPU_MMAP_SIZE: u32 = io(0x04);

// VM ioctls (on a VM fd).
pub const KVM_CREATE_VCPU: u32 = io(0x41);
pub const KVM_SET_USER_MEMORY_REGION: u32 = iow(
    0x46,
    core::mem::size_of::<KvmUserspaceMemoryRegion>() as u32,
);

// vCPU ioctls (on a vCPU fd).
pub const KVM_RUN: u32 = io(0x80);
pub const KVM_GET_REGS: u32 = ior(0x81, core::mem::size_of::<KvmRegs>() as u32);
pub const KVM_SET_REGS: u32 = iow(0x82, core::mem::size_of::<KvmRegs>() as u32);
pub const KVM_GET_SREGS: u32 = ior(0x83, core::mem::size_of::<KvmSregs>() as u32);
pub const KVM_SET_SREGS: u32 = iow(0x84, core::mem::size_of::<KvmSregs>() as u32);

// KvmUserspaceMemoryRegion.flags bits visible to userspace.
pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const KVM_MEM_READONLY: u32 = 1 << 1;
pub const KVM_MEM_GUEST_MEMFD: u32 = 1 << 2;

/// `struct kvm_userspace_memory_region` (32 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmUserspaceMemoryRegion {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

/// `struct kvm_regs` (x86_64, 144 bytes): 18 u64 GPRs/rip/rflags
/// in Linux order — note rsp/rbp come after rsi/rdi, r8..r15
/// follow, then rip, rflags. There is no segment state here;
/// that is `KvmSregs`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

/// `struct kvm_segment` (24 bytes). The u8 fields are the
/// decoded descriptor attributes, not raw descriptor bytes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmSegment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

/// `struct kvm_dtable` (16 bytes): GDTR/IDTR image.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmDtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

pub const KVM_NR_INTERRUPTS: usize = 256;

/// `struct kvm_sregs` (x86_64, 312 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmSregs {
    pub cs: KvmSegment,
    pub ds: KvmSegment,
    pub es: KvmSegment,
    pub fs: KvmSegment,
    pub gs: KvmSegment,
    pub ss: KvmSegment,
    pub tr: KvmSegment,
    pub ldt: KvmSegment,
    pub gdt: KvmDtable,
    pub idt: KvmDtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; KVM_NR_INTERRUPTS.div_ceil(64)],
}

// KVM_RUN exit reasons (struct kvm_run.exit_reason). Values are
// ABI-stable; only the core set a first backend must produce is
// named individually, the rest are listed for completeness of
// the numbering space.
pub const KVM_EXIT_UNKNOWN: u32 = 0;
pub const KVM_EXIT_EXCEPTION: u32 = 1;
pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HYPERCALL: u32 = 3;
pub const KVM_EXIT_DEBUG: u32 = 4;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_IRQ_WINDOW_OPEN: u32 = 7;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_FAIL_ENTRY: u32 = 9;
pub const KVM_EXIT_INTR: u32 = 10;
pub const KVM_EXIT_SET_TPR: u32 = 11;
pub const KVM_EXIT_TPR_ACCESS: u32 = 12;
pub const KVM_EXIT_NMI: u32 = 16;
pub const KVM_EXIT_INTERNAL_ERROR: u32 = 17;
pub const KVM_EXIT_SYSTEM_EVENT: u32 = 24;
pub const KVM_EXIT_IOAPIC_EOI: u32 = 26;
pub const KVM_EXIT_X86_RDMSR: u32 = 29;
pub const KVM_EXIT_X86_WRMSR: u32 = 30;
pub const KVM_EXIT_MEMORY_FAULT: u32 = 39;

pub const KVM_EXIT_IO_IN: u8 = 0;
pub const KVM_EXIT_IO_OUT: u8 = 1;

/// `struct kvm_run` exit-detail union members a core backend
/// fills. In C these overlay at offset 32 of `KvmRun`; here they
/// are standalone `#[repr(C)]` types and `KvmRun::exit` is the
/// 256-byte union storage they overlay.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmExitIo {
    pub direction: u8,
    pub size: u8,
    pub port: u16,
    pub count: u32,
    /// Offset from the start of `struct kvm_run` to the data.
    pub data_offset: u64,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmExitMmio {
    pub phys_addr: u64,
    pub data: [u8; 8],
    pub len: u32,
    pub is_write: u8,
    pub _pad: [u8; 3],
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmExitException {
    pub exception: u32,
    pub error_code: u32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmExitFailEntry {
    pub hardware_entry_failure_reason: u64,
    pub cpu: u32,
    pub _pad: u32,
}

/// `struct kvm_run` (2352 bytes on x86_64): the shared page a
/// VMM mmaps from the vCPU fd. Layout: in-fields, out-fields,
/// cr8/apic_base, the 256-byte exit union at offset 32,
/// kvm_valid/dirty_regs at 288/296, and the 2048-byte sync-regs
/// union at 304. The sync-regs contents are arch-specific and
/// intentionally opaque storage in this slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct KvmRun {
    pub request_interrupt_window: u8,
    pub immediate_exit: u8,
    pub padding1: [u8; 6],
    pub exit_reason: u32,
    pub ready_for_interrupt_injection: u8,
    pub if_flag: u8,
    pub flags: u16,
    pub cr8: u64,
    pub apic_base: u64,
    /// Exit-detail union storage (`KvmExitIo`, `KvmExitMmio`,
    /// ... overlay here, per `exit_reason`).
    pub exit: [u64; 32],
    pub kvm_valid_regs: u64,
    pub kvm_dirty_regs: u64,
    /// `union { struct kvm_sync_regs regs; char padding[2048]; }`
    pub sync_regs: [u64; 256],
}

impl Default for KvmRun {
    fn default() -> Self {
        Self {
            request_interrupt_window: 0,
            immediate_exit: 0,
            padding1: [0; 6],
            exit_reason: 0,
            ready_for_interrupt_injection: 0,
            if_flag: 0,
            flags: 0,
            cr8: 0,
            apic_base: 0,
            exit: [0; 32],
            kvm_valid_regs: 0,
            kvm_dirty_regs: 0,
            sync_regs: [0; 256],
        }
    }
}

// ABI layout fixtures, verified against the C headers (see file
// header). If any of these fire, the transcription drifted.
const _: () = {
    assert!(core::mem::size_of::<KvmUserspaceMemoryRegion>() == 32);
    assert!(core::mem::size_of::<KvmRegs>() == 144);
    assert!(core::mem::size_of::<KvmSegment>() == 24);
    assert!(core::mem::size_of::<KvmDtable>() == 16);
    assert!(core::mem::size_of::<KvmSregs>() == 312);
    assert!(core::mem::size_of::<KvmRun>() == 2352);
    assert!(core::mem::offset_of!(KvmRun, exit_reason) == 8);
    assert!(core::mem::offset_of!(KvmRun, cr8) == 16);
    assert!(core::mem::offset_of!(KvmRun, apic_base) == 24);
    assert!(core::mem::offset_of!(KvmRun, exit) == 32);
    assert!(core::mem::offset_of!(KvmRun, kvm_valid_regs) == 288);
    assert!(core::mem::offset_of!(KvmRun, sync_regs) == 304);
    assert!(core::mem::offset_of!(KvmRegs, rip) == 128);
    assert!(core::mem::offset_of!(KvmSregs, tr) == 144);
    assert!(core::mem::offset_of!(KvmSregs, gdt) == 192);
    assert!(core::mem::offset_of!(KvmSregs, cr0) == 224);
    assert!(core::mem::offset_of!(KvmSregs, efer) == 264);
    assert!(core::mem::offset_of!(KvmSregs, interrupt_bitmap) == 280);
    assert!(core::mem::offset_of!(KvmUserspaceMemoryRegion, guest_phys_addr) == 8);
    // Ioctl numbers, as printed by the C probe.
    assert!(KVM_GET_API_VERSION == 0xAE00);
    assert!(KVM_CREATE_VM == 0xAE01);
    assert!(KVM_CHECK_EXTENSION == 0xAE03);
    assert!(KVM_GET_VCPU_MMAP_SIZE == 0xAE04);
    assert!(KVM_CREATE_VCPU == 0xAE41);
    assert!(KVM_SET_USER_MEMORY_REGION == 0x4020_AE46);
    assert!(KVM_RUN == 0xAE80);
    assert!(KVM_GET_REGS == 0x8090_AE81);
    assert!(KVM_SET_REGS == 0x4090_AE82);
    assert!(KVM_GET_SREGS == 0x8138_AE83);
    assert!(KVM_SET_SREGS == 0x4138_AE84);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_layout() {
        assert_eq!(core::mem::size_of::<KvmRun>(), 2352);
        assert_eq!(KVM_API_VERSION, 12);
        assert_eq!(KVM_SET_USER_MEMORY_REGION, 0x4020_AE46);
        let run = KvmRun {
            exit_reason: KVM_EXIT_MMIO,
            ..KvmRun::default()
        };
        assert_eq!(run.exit_reason, 6);
    }
}

/// kvm_run exit-reason decode (#3436; Linux `struct kvm_run`
/// exit_reason values, include/uapi/linux/kvm.h): the VMM reads
/// exit_reason after KVM_RUN and dispatches on it; unknown reasons
/// are a host bug. The union fields each reason carries (io, mmio,
/// fail_entry, internal) are part of the ABI.
pub const KVM_EXIT_UNKNOWN: u32 = 0;
pub const KVM_EXIT_EXCEPTION: u32 = 1;
pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HYPERCALL: u32 = 3;
pub const KVM_EXIT_DEBUG: u32 = 4;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_IRQ_WINDOW_OPEN: u32 = 7;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_FAIL_ENTRY: u32 = 9;
pub const KVM_EXIT_INTR: u32 = 10;
pub const KVM_EXIT_SET_TPR: u32 = 11;
pub const KVM_EXIT_TPR_ACCESS: u32 = 12;
pub const KVM_EXIT_S390_SIEIC: u32 = 13;
pub const KVM_EXIT_S390_RESET: u32 = 14;
pub const KVM_EXIT_DCR: u32 = 15;
pub const KVM_EXIT_NMI: u32 = 16;
pub const KVM_EXIT_INTERNAL_ERROR: u32 = 17;
pub const KVM_EXIT_OSI: u32 = 18;
pub const KVM_EXIT_PAPR_HCALL: u32 = 19;
pub const KVM_EXIT_WATCHDOG: u32 = 21;
pub const KVM_EXIT_EPR: u32 = 23;
pub const KVM_EXIT_SYSTEM_EVENT: u32 = 24;
pub const KVM_EXIT_IOAPIC_EOI: u32 = 26;
pub const KVM_EXIT_HYPERV: u32 = 27;
pub const KVM_EXIT_ARM_NISV: u32 = 28;
pub const KVM_EXIT_X86_RDMSR: u32 = 29;
pub const KVM_EXIT_X86_WRMSR: u32 = 30;
pub const KVM_EXIT_DIRTY_RING_FULL: u32 = 31;
pub const KVM_EXIT_AP_RESET_HOLD: u32 = 32;
pub const KVM_EXIT_X86_BUS_LOCK: u32 = 33;
pub const KVM_EXIT_XEN: u32 = 34;
pub const KVM_EXIT_RISCV_SBI: u32 = 35;
pub const KVM_EXIT_RISCV_CSR: u32 = 36;
pub const KVM_EXIT_NOTIFY: u32 = 37;
pub const KVM_EXIT_LOONGARCH_IOCSR: u32 = 38;
pub const KVM_EXIT_MEMORY_FAULT: u32 = 39;
pub const KVM_EXIT_TDX: u32 = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmExitClass {
    /// VMM handles and re-enters (IO/MMIO/MSR/hypercall).
    HandleAndReenter,
    /// Guest stopped (HLT/SHUTDOWN/system event): VMM decides.
    GuestStopped,
    /// Entry failed or internal error: do not re-enter blindly.
    Fatal,
    /// Signal interruption: check pending signals, then re-enter.
    Interrupted,
    Unknown,
}

pub const fn kvm_exit_class(reason: u32) -> KvmExitClass {
    match reason {
        KVM_EXIT_IO
        | KVM_EXIT_MMIO
        | KVM_EXIT_HYPERCALL
        | KVM_EXIT_X86_RDMSR
        | KVM_EXIT_X86_WRMSR
        | KVM_EXIT_IOAPIC_EOI
        | KVM_EXIT_IRQ_WINDOW_OPEN
        | KVM_EXIT_TPR_ACCESS
        | KVM_EXIT_DEBUG
        | KVM_EXIT_DIRTY_RING_FULL
        | KVM_EXIT_NOTIFY => KvmExitClass::HandleAndReenter,
        KVM_EXIT_HLT | KVM_EXIT_SHUTDOWN | KVM_EXIT_SYSTEM_EVENT | KVM_EXIT_AP_RESET_HOLD => {
            KvmExitClass::GuestStopped
        }
        KVM_EXIT_FAIL_ENTRY
        | KVM_EXIT_INTERNAL_ERROR
        | KVM_EXIT_UNKNOWN
        | KVM_EXIT_MEMORY_FAULT => KvmExitClass::Fatal,
        KVM_EXIT_INTR | KVM_EXIT_NMI => KvmExitClass::Interrupted,
        _ => KvmExitClass::Unknown,
    }
}

/// IO exit direction/size domain: direction 0=in, 1=out; size
/// 1/2/4 bytes; count repeats for string IO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmIoExitVerdict {
    Admit { total_bytes: u64 },
    RefuseBadDirection,
    RefuseBadSize,
}

pub fn kvm_io_exit_verdict(direction: u8, size: u8, count: u32) -> KvmIoExitVerdict {
    if direction > 1 {
        return KvmIoExitVerdict::RefuseBadDirection;
    }
    if !matches!(size, 1 | 2 | 4) {
        return KvmIoExitVerdict::RefuseBadSize;
    }
    KvmIoExitVerdict::Admit {
        total_bytes: u64::from(size) * u64::from(count),
    }
}

/// MMIO exit domain: len 1/2/4/8, is_write 0/1. The data field is
/// 8 bytes; a len above 8 cannot be represented and is a host bug.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmMmioExitVerdict {
    Admit,
    RefuseBadLen,
    RefuseBadDirection,
}

pub fn kvm_mmio_exit_verdict(len: u32, is_write: u8) -> KvmMmioExitVerdict {
    if !matches!(len, 1 | 2 | 4 | 8) {
        return KvmMmioExitVerdict::RefuseBadLen;
    }
    if is_write > 1 {
        return KvmMmioExitVerdict::RefuseBadDirection;
    }
    KvmMmioExitVerdict::Admit
}

/// immediate_exit / request_interrupt_window flags in kvm_run:
/// setting immediate_exit makes KVM_RUN return -EINTR at once;
/// the window request asks for an IRQ_WINDOW_OPEN exit.
pub const KVM_RUN_IMMEDIATE_EXIT_OFFSET: usize = 8;

#[cfg(test)]
mod wave3_kvm_run_exit_tests {
    use super::*;

    #[test]
    fn exit_classes() {
        assert_eq!(
            kvm_exit_class(KVM_EXIT_MMIO),
            KvmExitClass::HandleAndReenter
        );
        assert_eq!(kvm_exit_class(KVM_EXIT_HLT), KvmExitClass::GuestStopped);
        assert_eq!(kvm_exit_class(KVM_EXIT_FAIL_ENTRY), KvmExitClass::Fatal);
        assert_eq!(kvm_exit_class(KVM_EXIT_INTR), KvmExitClass::Interrupted);
        assert_eq!(kvm_exit_class(999), KvmExitClass::Unknown);
    }

    #[test]
    fn io_and_mmio_domains() {
        assert_eq!(
            kvm_io_exit_verdict(1, 4, 16),
            KvmIoExitVerdict::Admit { total_bytes: 64 }
        );
        assert_eq!(
            kvm_io_exit_verdict(2, 4, 1),
            KvmIoExitVerdict::RefuseBadDirection
        );
        assert_eq!(
            kvm_io_exit_verdict(1, 8, 1),
            KvmIoExitVerdict::RefuseBadSize
        );
        assert_eq!(kvm_mmio_exit_verdict(8, 1), KvmMmioExitVerdict::Admit);
        assert_eq!(
            kvm_mmio_exit_verdict(3, 1),
            KvmMmioExitVerdict::RefuseBadLen
        );
    }
}
