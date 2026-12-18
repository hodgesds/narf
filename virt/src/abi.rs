// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux KVM ioctl numbers, capability ids and the extended UAPI
//! structs this lane adds.
//!
//! Provenance: `include/uapi/linux/kvm.h`,
//! `arch/x86/include/uapi/asm/kvm.h` and
//! `arch/x86/include/uapi/asm/kvm_para.h` in Linux, as documented
//! in `Documentation/virt/kvm/api.rst`. Every number and layout
//! below was verified against the system UAPI headers with a C
//! `sizeof`/`offsetof`/ioctl-number probe before transcription
//! (2026-12-12); the `const _` block at the bottom pins them.
//!
//! The core types (`kvm_regs`, `kvm_sregs`, `kvm_run`,
//! `kvm_userspace_memory_region`) are owned by the
//! `compat/linux-kvm-uapi` crate in PR #3465 and are deliberately
//! NOT redefined here. This module carries only their ioctl
//! numbers and wire sizes, which dispatch needs; the host layer
//! marshals those structs as byte buffers at their Linux offsets
//! until #3465 merges and the typed structs can be adopted.

/// `KVM_API_VERSION`: the only version `KVM_GET_API_VERSION`
/// may return for the stable ABI (api.rst §4.1).
pub const KVM_API_VERSION: u32 = 12;
/// Ioctl type byte for every KVM ioctl.
pub const KVMIO: u32 = 0xAE;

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
const fn iowr(nr: u32, size: u32) -> u32 {
    ioc(IOC_READ | IOC_WRITE, nr, size)
}

// Wire sizes of the core structs owned by #3465 (probe-verified).
pub const KVM_USERSPACE_MEMORY_REGION_SIZE: usize = 32;
pub const KVM_REGS_SIZE: usize = 144;
pub const KVM_SREGS_SIZE: usize = 312;
pub const KVM_RUN_SIZE: usize = 2352;
// Wire sizes of the vCPU state structs below (probe-verified
// against the system UAPI headers, 2026-12-14: `sizeof` /
// `offsetof` / ioctl-number probe over `linux/kvm.h` +
// `asm/kvm.h`). `kvm_xsave` is the fixed 4096-byte
// `region[1024]`; the flexible `extra[]` tail is only
// reachable via `KVM_CAP_XSAVE2` / `KVM_GET_XSAVE2`, which
// this host does not implement (cap answers 0), so no byte
// past 4096 is ever read or written by GET/SET_XSAVE here.
pub const KVM_FPU_SIZE: usize = 416;
pub const KVM_DEBUGREGS_SIZE: usize = 128;
pub const KVM_XSAVE_SIZE: usize = 4096;
pub const KVM_XCRS_SIZE: usize = 392;
/// `KVM_MAX_XCRS` (`asm/kvm.h`): entries in `kvm_xcrs.xcrs`.
pub const KVM_MAX_XCRS: usize = 16;

// System ioctls (on the /dev/kvm fd).
pub const KVM_GET_API_VERSION: u32 = io(0x00);
pub const KVM_CREATE_VM: u32 = io(0x01);
pub const KVM_GET_MSR_INDEX_LIST: u32 = iowr(0x02, 4);
pub const KVM_CHECK_EXTENSION: u32 = io(0x03);
pub const KVM_GET_VCPU_MMAP_SIZE: u32 = io(0x04);
pub const KVM_GET_SUPPORTED_CPUID: u32 = iowr(0x05, 8);
pub const KVM_GET_EMULATED_CPUID: u32 = iowr(0x09, 8);
pub const KVM_GET_MSR_FEATURE_INDEX_LIST: u32 = iowr(0x0a, 8);

// VM ioctls (on a VM fd).
pub const KVM_CREATE_VCPU: u32 = io(0x41);
pub const KVM_SET_USER_MEMORY_REGION: u32 = iow(0x46, KVM_USERSPACE_MEMORY_REGION_SIZE as u32);
pub const KVM_CREATE_IRQCHIP: u32 = io(0x60);
pub const KVM_IRQ_LINE: u32 = iow(0x61, 8);
// In-kernel irqchip/PIT state ioctls. Named so dispatch can
// answer them explicitly (ENXIO: no in-kernel irqchip exists
// in the userspace-irqchip model) instead of the generic
// unknown-ioctl EINVAL. Sizes probe-verified against the
// system UAPI headers (kvm_irqchip 520, kvm_pit_state 72,
// kvm_pit_config 64, kvm_pit_state2 112, 2026-12-16).
pub const KVM_GET_IRQCHIP: u32 = iowr(0x62, 520);
pub const KVM_SET_IRQCHIP: u32 = ior(0x63, 520);
pub const KVM_CREATE_PIT: u32 = io(0x64);
pub const KVM_GET_PIT: u32 = iowr(0x65, 72);
pub const KVM_SET_PIT: u32 = ior(0x66, 72);
pub const KVM_REINJECT_CONTROL: u32 = io(0x71);
pub const KVM_CREATE_PIT2: u32 = iow(0x77, 64);
pub const KVM_GET_PIT2: u32 = ior(0x9f, 112);
pub const KVM_SET_PIT2: u32 = iow(0xa0, 112);
pub const KVM_SET_GSI_ROUTING: u32 = iow(0x6a, 8);
pub const KVM_IRQFD: u32 = iow(0x76, 32);
pub const KVM_IOEVENTFD: u32 = iow(0x79, 64);
pub const KVM_SET_CLOCK: u32 = iow(0x7b, 48);
pub const KVM_GET_CLOCK: u32 = ior(0x7c, 48);
pub const KVM_SET_TSC_KHZ: u32 = io(0xa2);
pub const KVM_GET_TSC_KHZ: u32 = io(0xa3);
pub const KVM_SIGNAL_MSI: u32 = iow(0xa5, 32);

// vCPU ioctls (on a vCPU fd).
pub const KVM_RUN: u32 = io(0x80);
pub const KVM_GET_REGS: u32 = ior(0x81, KVM_REGS_SIZE as u32);
pub const KVM_SET_REGS: u32 = iow(0x82, KVM_REGS_SIZE as u32);
pub const KVM_GET_SREGS: u32 = ior(0x83, KVM_SREGS_SIZE as u32);
pub const KVM_SET_SREGS: u32 = iow(0x84, KVM_SREGS_SIZE as u32);
pub const KVM_INTERRUPT: u32 = iow(0x86, 4);
pub const KVM_GET_MSRS: u32 = iowr(0x88, 8);
pub const KVM_SET_MSRS: u32 = iow(0x89, 8);
pub const KVM_GET_FPU: u32 = ior(0x8c, KVM_FPU_SIZE as u32);
pub const KVM_SET_FPU: u32 = iow(0x8d, KVM_FPU_SIZE as u32);
pub const KVM_SET_CPUID2: u32 = iow(0x90, 8);
pub const KVM_GET_CPUID2: u32 = iowr(0x91, 8);
pub const KVM_GET_MP_STATE: u32 = ior(0x98, 4);
pub const KVM_SET_MP_STATE: u32 = iow(0x99, 4);
pub const KVM_NMI: u32 = io(0x9a);
// kvm_lapic_state is 1024 bytes; ENXIO in dispatch (no
// in-kernel LAPIC to read or write — see VM ioctls above).
pub const KVM_GET_LAPIC: u32 = ior(0x8e, 1024);
pub const KVM_SET_LAPIC: u32 = iow(0x8f, 1024);
// Note the nr-byte overlap with the VM-fd TSC ioctls above:
// KVM_SET_DEBUGREGS is _IOW(0xa2, 128) on a vCPU fd while
// KVM_SET_TSC_KHZ is _IO(0xa2) — distinct encodings, as in
// Linux, so dispatch matches on the full ioctl number.
pub const KVM_GET_DEBUGREGS: u32 = ior(0xa1, KVM_DEBUGREGS_SIZE as u32);
pub const KVM_SET_DEBUGREGS: u32 = iow(0xa2, KVM_DEBUGREGS_SIZE as u32);
pub const KVM_GET_XSAVE: u32 = ior(0xa4, KVM_XSAVE_SIZE as u32);
pub const KVM_SET_XSAVE: u32 = iow(0xa5, KVM_XSAVE_SIZE as u32);
pub const KVM_GET_XCRS: u32 = ior(0xa6, KVM_XCRS_SIZE as u32);
pub const KVM_SET_XCRS: u32 = iow(0xa7, KVM_XCRS_SIZE as u32);

// Capability ids for KVM_CHECK_EXTENSION (api.rst §4.4). Only the
// ids this lane reasons about are named; anything else answers 0.
pub const KVM_CAP_IRQCHIP: u32 = 0;
pub const KVM_CAP_HLT: u32 = 1;
pub const KVM_CAP_USER_MEMORY: u32 = 3;
pub const KVM_CAP_EXT_CPUID: u32 = 7;
pub const KVM_CAP_CLOCKSOURCE: u32 = 8;
pub const KVM_CAP_NR_VCPUS: u32 = 9;
pub const KVM_CAP_NR_MEMSLOTS: u32 = 10;
pub const KVM_CAP_PIT: u32 = 11;
pub const KVM_CAP_MP_STATE: u32 = 14;
pub const KVM_CAP_COALESCED_MMIO: u32 = 15;
pub const KVM_CAP_DESTROY_MEMORY_REGION_WORKS: u32 = 21;
pub const KVM_CAP_USER_NMI: u32 = 22;
pub const KVM_CAP_IRQ_ROUTING: u32 = 25;
pub const KVM_CAP_IRQFD: u32 = 32;
pub const KVM_CAP_IOEVENTFD: u32 = 36;
pub const KVM_CAP_ADJUST_CLOCK: u32 = 39;
pub const KVM_CAP_DEBUGREGS: u32 = 50;
pub const KVM_CAP_XSAVE: u32 = 55;
pub const KVM_CAP_XCRS: u32 = 56;
pub const KVM_CAP_TSC_CONTROL: u32 = 60;
pub const KVM_CAP_GET_TSC_KHZ: u32 = 61;
pub const KVM_CAP_MAX_VCPUS: u32 = 66;
pub const KVM_CAP_SIGNAL_MSI: u32 = 77;
pub const KVM_CAP_READONLY_MEM: u32 = 81;
pub const KVM_CAP_IRQFD_RESAMPLE: u32 = 82;
pub const KVM_CAP_IOEVENTFD_NO_LENGTH: u32 = 100;
pub const KVM_CAP_CHECK_EXTENSION_VM: u32 = 105;
pub const KVM_CAP_IMMEDIATE_EXIT: u32 = 136;
pub const KVM_CAP_XSAVE2: u32 = 208;

// `kvm_userspace_memory_region.flags` bits.
pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const KVM_MEM_READONLY: u32 = 1 << 1;
pub const KVM_MEM_GUEST_MEMFD: u32 = 1 << 2;

// `kvm_irqfd.flags` bits.
pub const KVM_IRQFD_FLAG_DEASSIGN: u32 = 1 << 0;
pub const KVM_IRQFD_FLAG_RESAMPLE: u32 = 1 << 1;

// `kvm_ioeventfd.flags` bits (enum order in linux/kvm.h).
pub const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1 << 0;
pub const KVM_IOEVENTFD_FLAG_PIO: u32 = 1 << 1;
pub const KVM_IOEVENTFD_FLAG_DEASSIGN: u32 = 1 << 2;
pub const KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY: u32 = 1 << 3;
pub const KVM_IOEVENTFD_FLAG_FAST_MMIO: u32 = 1 << 4;

/// `kvm_msi.flags`: the only defined bit. `devid` names the
/// originating device for interrupt-remapping lookups; with
/// no remapping unit modelled it does not change delivery.
pub const KVM_MSI_VALID_DEVID: u32 = 1 << 0;

// GSI routing entry types.
pub const KVM_IRQ_ROUTING_IRQCHIP: u32 = 1;
pub const KVM_IRQ_ROUTING_MSI: u32 = 2;

// `kvm_clock_data.flags` bits. (1 is deliberately unused in
// Linux: CHECK_EXTENSION returned it before flags existed.)
pub const KVM_CLOCK_TSC_STABLE: u32 = 2;
pub const KVM_CLOCK_REALTIME: u32 = 1 << 2;
pub const KVM_CLOCK_HOST_TSC: u32 = 1 << 3;

// `kvm_cpuid_entry2.flags` bits. Linux spells the first one
// SIGNIFCANT; keep the ABI name recognisable, fix the spelling.
pub const KVM_CPUID_FLAG_SIGNIFICANT_INDEX: u32 = 1 << 0;
pub const KVM_CPUID_FLAG_STATEFUL_FUNC: u32 = 1 << 1;
pub const KVM_CPUID_FLAG_STATE_READ_NEXT: u32 = 1 << 2;

// MP states (linux/kvm.h). RUNNABLE/HALTED/STOPPED are
// modelled; the rest are named so validation can reject them
// by value rather than by accident.
pub const KVM_MP_STATE_RUNNABLE: u32 = 0;
pub const KVM_MP_STATE_UNINITIALIZED: u32 = 1;
pub const KVM_MP_STATE_INIT_RECEIVED: u32 = 2;
pub const KVM_MP_STATE_HALTED: u32 = 3;
pub const KVM_MP_STATE_SIPI_RECEIVED: u32 = 4;
pub const KVM_MP_STATE_STOPPED: u32 = 5;

// KVM paravirt MSRs (asm/kvm_para.h). The _NEW range is the
// current ABI; the legacy 0x11/0x12 pair is deprecated in Linux
// but guests still probe it, so both are recognised.
pub const MSR_KVM_WALL_CLOCK: u32 = 0x11;
pub const MSR_KVM_SYSTEM_TIME: u32 = 0x12;
pub const MSR_KVM_WALL_CLOCK_NEW: u32 = 0x4b56_4d00;
pub const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;
pub const MSR_KVM_ASYNC_PF_EN: u32 = 0x4b56_4d02;
pub const MSR_KVM_STEAL_TIME: u32 = 0x4b56_4d03;
pub const MSR_KVM_PV_EOI_EN: u32 = 0x4b56_4d04;
pub const MSR_KVM_POLL_CONTROL: u32 = 0x4b56_4d05;
/// Bit 0 of a paravirt MSR value enables the feature; the rest
/// of the value is the guest-physical address of the shared page.
pub const KVM_MSR_ENABLED: u64 = 1;

// CPUID hypervisor leaves and KVM feature bits (bit positions in
// leaf 0x40000001 EAX, asm/kvm_para.h).
pub const KVM_CPUID_SIGNATURE: u32 = 0x4000_0000;
pub const KVM_CPUID_FEATURES: u32 = 0x4000_0001;
pub const KVM_FEATURE_CLOCKSOURCE: u32 = 1 << 0;
pub const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;
pub const KVM_FEATURE_STEAL_TIME: u32 = 1 << 5;
pub const KVM_FEATURE_PV_EOI: u32 = 1 << 6;
pub const KVM_FEATURE_PV_UNHALT: u32 = 1 << 7;
pub const KVM_FEATURE_PV_TLB_FLUSH: u32 = 1 << 9;
pub const KVM_FEATURE_PV_SEND_IPI: u32 = 1 << 11;
pub const KVM_FEATURE_POLL_CONTROL: u32 = 1 << 12;
/// `KVM_FEATURE_CLOCKSOURCE_STABLE_BIT`: guest may treat the
/// pvclock TSC as stable across vCPUs. Named here, deliberately
/// NOT in [`KVM_FEATURES_IMPLEMENTED`]: claiming it needs
/// recorded cross-vCPU monotonicity evidence (#4171 item 3),
/// gated in `clock::StableTscEvidence`, not a VMM's
/// `KVM_CLOCK_TSC_STABLE` assertion alone.
pub const KVM_FEATURE_CLOCKSOURCE_STABLE_BIT: u32 = 1 << 24;

/// KVM hypercall numbers (asm/kvm_para.h) the host dispatch
/// honours in-kernel (#4171): `KVM_HC_KICK_CPU` is the
/// PV_UNHALT wake (arg0 = target APIC id), `KVM_HC_SEND_IPI`
/// is PV_SEND_IPI (args = bitmap low, bitmap high, min APIC
/// id, ICR low word — Linux `__send_ipi_mask` order). Every
/// other hypercall number still exits to the VMM.
pub const KVM_HC_KICK_CPU: u64 = 5;
pub const KVM_HC_SEND_IPI: u64 = 10;

/// Features a guest may be told about (#4155, #4171):
/// kvmclock both generations, steal time, PV_TLB_FLUSH,
/// the two PV hypercalls above, and POLL_CONTROL. Both
/// vendor dispatches accept and validate the PV MSR
/// registrations, the backends produce the
/// pvclock/wall-clock/steal pages into the registered
/// guest pages on entry (steal preempted on exit), the
/// host run loop services SEND_IPI/KICK_CPU without
/// exiting to the VMM, and `MSR_KVM_POLL_CONTROL` is
/// accepted/stored/read back on both vendors — the host
/// never halt-polls (HLT blocks immediately), so a guest
/// disabling polling gets exactly that behaviour, and
/// re-allowing it is a hint the host may ignore. A Linux
/// guest taking these paths finds them honoured.
/// PV_TLB_FLUSH rides the steal page: schedule-out sets
/// `KVM_VCPU_PREEMPTED`, the guest CASes `KVM_VCPU_FLUSH_TLB`
/// into that byte instead of IPI-ing a descheduled vCPU,
/// and entry reads the byte back and arms the vendor TLB
/// flush (SVM `FLUSH_ALL_ASID`, VMX `request_tlb_flush`)
/// before resuming — x86 PV_TLB_FLUSH has no hypercall
/// component in Linux, the CAS byte is the whole protocol.
/// Everything else (PV_EOI) stays masked out of any guest
/// CPUID a VMM tries to install — no dispatch honours it
/// (PV_EOI needs the in-kernel LAPIC wired into the run
/// path; the userspace irqchip owns EOI today). This mask
/// is the single place that decides; the arch CPUID
/// filters mirror it.
pub const KVM_FEATURES_IMPLEMENTED: u32 = KVM_FEATURE_CLOCKSOURCE
    | KVM_FEATURE_CLOCKSOURCE2
    | KVM_FEATURE_STEAL_TIME
    | KVM_FEATURE_PV_UNHALT
    | KVM_FEATURE_PV_TLB_FLUSH
    | KVM_FEATURE_PV_SEND_IPI
    | KVM_FEATURE_POLL_CONTROL;

/// `struct kvm_interrupt` (4 bytes): vector to inject.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmInterrupt {
    pub irq: u32,
}

/// `struct kvm_msr_entry` (16 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmMsrEntry {
    pub index: u32,
    pub reserved: u32,
    pub data: u64,
}

/// `struct kvm_cpuid_entry2` (40 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmCpuidEntry2 {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub padding: [u32; 3],
}

/// `struct kvm_irqfd` (32 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmIrqfd {
    pub fd: u32,
    pub gsi: u32,
    pub flags: u32,
    pub resamplefd: u32,
    pub pad: [u8; 16],
}

/// `struct kvm_ioeventfd` (64 bytes).
// NOTE: manual Default — array Default is capped at 32 elements
// on the pinned toolchain, so deriving it fails on pad[36].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct KvmIoeventfd {
    pub datamatch: u64,
    pub addr: u64,
    pub len: u32,
    pub fd: i32,
    pub flags: u32,
    pub pad: [u8; 36],
}

impl Default for KvmIoeventfd {
    fn default() -> Self {
        Self {
            datamatch: 0,
            addr: 0,
            len: 0,
            fd: 0,
            flags: 0,
            pad: [0; 36],
        }
    }
}

/// `struct kvm_irq_routing_entry` (48 bytes). The union is kept
/// as raw words; `irq::RoutingEntry` decodes the two entry types
/// x86 uses (irqchip pin, MSI).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmIrqRoutingEntry {
    pub gsi: u32,
    pub type_: u32,
    pub flags: u32,
    pub pad: u32,
    pub u: [u32; 8],
}

/// `struct kvm_clock_data` (48 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmClockData {
    pub clock: u64,
    pub flags: u32,
    pub pad0: u32,
    pub realtime: u64,
    pub host_tsc: u64,
    pub pad: [u32; 4],
}

/// `struct kvm_irq_level` (8 bytes): GSI + level for IRQ_LINE.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmIrqLevel {
    pub irq: u32,
    pub level: u32,
}

/// `struct kvm_msi` (32 bytes) for KVM_SIGNAL_MSI.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmMsi {
    pub address_lo: u32,
    pub address_hi: u32,
    pub data: u32,
    pub flags: u32,
    pub devid: u32,
    pub pad: [u8; 12],
}

/// `struct kvm_mp_state` (4 bytes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmMpState {
    pub mp_state: u32,
}

/// `struct kvm_fpu` (416 bytes, `asm/kvm.h`): the legacy
/// x87/SSE view of the vCPU FPU state. Field offsets
/// (probe-verified): fpr 0, fcw 128, fsw 130, ftwx 132,
/// pad1 133, last_opcode 134, last_ip 136, last_dp 144,
/// xmm 152, mxcsr 408, pad2 412. `ftwx` is in FXSAVE
/// (compressed) format, as the Linux header notes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmFpu {
    pub fpr: [[u8; 16]; 8],
    pub fcw: u16,
    pub fsw: u16,
    pub ftwx: u8,
    pub pad1: u8,
    pub last_opcode: u16,
    pub last_ip: u64,
    pub last_dp: u64,
    pub xmm: [[u8; 16]; 16],
    pub mxcsr: u32,
    pub pad2: u32,
}

/// `struct kvm_debugregs` (128 bytes, `asm/kvm.h`): db 0,
/// dr6 32, dr7 40, flags 48, reserved 56. The flags field
/// is unused and must be cleared on SET (api.rst §4.34).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmDebugregs {
    pub db: [u64; 4],
    pub dr6: u64,
    pub dr7: u64,
    pub flags: u64,
    pub reserved: [u64; 9],
}

/// `struct kvm_xsave` (4096 bytes, `asm/kvm.h`): the fixed
/// `region[1024]` only. The flexible `extra[]` tail belongs
/// to `KVM_CAP_XSAVE2`, which is not implemented here.
// NOTE: manual Default — array Default is capped at 32
// elements on the pinned toolchain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct KvmXsave {
    pub region: [u32; 1024],
}

impl Default for KvmXsave {
    fn default() -> Self {
        Self { region: [0; 1024] }
    }
}

/// `struct kvm_xcr` (16 bytes, `asm/kvm.h`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmXcr {
    pub xcr: u32,
    pub reserved: u32,
    pub value: u64,
}

/// `struct kvm_xcrs` (392 bytes, `asm/kvm.h`): nr_xcrs 0,
/// flags 4, xcrs 8 (16 entries), padding 264.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct KvmXcrs {
    pub nr_xcrs: u32,
    pub flags: u32,
    pub xcrs: [KvmXcr; KVM_MAX_XCRS],
    pub padding: [u64; 16],
}

// Layout + ioctl-number fixtures, probe-verified against the
// system UAPI headers (see module header).
const _: () = {
    assert!(core::mem::size_of::<KvmInterrupt>() == 4);
    assert!(core::mem::size_of::<KvmMsrEntry>() == 16);
    assert!(core::mem::size_of::<KvmCpuidEntry2>() == 40);
    assert!(core::mem::size_of::<KvmIrqfd>() == 32);
    assert!(core::mem::size_of::<KvmIoeventfd>() == 64);
    assert!(core::mem::size_of::<KvmIrqRoutingEntry>() == 48);
    assert!(core::mem::size_of::<KvmClockData>() == 48);
    assert!(core::mem::size_of::<KvmIrqLevel>() == 8);
    assert!(core::mem::size_of::<KvmMsi>() == 32);
    assert!(core::mem::size_of::<KvmMpState>() == 4);
    assert!(core::mem::size_of::<KvmFpu>() == KVM_FPU_SIZE);
    assert!(core::mem::offset_of!(KvmFpu, fcw) == 128);
    assert!(core::mem::offset_of!(KvmFpu, last_ip) == 136);
    assert!(core::mem::offset_of!(KvmFpu, xmm) == 152);
    assert!(core::mem::offset_of!(KvmFpu, mxcsr) == 408);
    assert!(core::mem::size_of::<KvmDebugregs>() == KVM_DEBUGREGS_SIZE);
    assert!(core::mem::offset_of!(KvmDebugregs, dr6) == 32);
    assert!(core::mem::offset_of!(KvmDebugregs, flags) == 48);
    assert!(core::mem::offset_of!(KvmDebugregs, reserved) == 56);
    assert!(core::mem::size_of::<KvmXsave>() == KVM_XSAVE_SIZE);
    assert!(core::mem::size_of::<KvmXcr>() == 16);
    assert!(core::mem::size_of::<KvmXcrs>() == KVM_XCRS_SIZE);
    assert!(core::mem::offset_of!(KvmXcrs, xcrs) == 8);
    assert!(core::mem::offset_of!(KvmXcrs, padding) == 264);
    assert!(KVM_GET_API_VERSION == 0xAE00);
    assert!(KVM_CREATE_VM == 0xAE01);
    assert!(KVM_GET_MSR_INDEX_LIST == 0xC004_AE02);
    assert!(KVM_CHECK_EXTENSION == 0xAE03);
    assert!(KVM_GET_VCPU_MMAP_SIZE == 0xAE04);
    assert!(KVM_GET_SUPPORTED_CPUID == 0xC008_AE05);
    assert!(KVM_CREATE_VCPU == 0xAE41);
    assert!(KVM_SET_USER_MEMORY_REGION == 0x4020_AE46);
    assert!(KVM_CREATE_IRQCHIP == 0xAE60);
    assert!(KVM_IRQ_LINE == 0x4008_AE61);
    assert!(KVM_SET_GSI_ROUTING == 0x4008_AE6A);
    assert!(KVM_IRQFD == 0x4020_AE76);
    assert!(KVM_IOEVENTFD == 0x4040_AE79);
    assert!(KVM_SET_CLOCK == 0x4030_AE7B);
    assert!(KVM_GET_CLOCK == 0x8030_AE7C);
    assert!(KVM_SET_TSC_KHZ == 0xAEA2);
    assert!(KVM_GET_TSC_KHZ == 0xAEA3);
    assert!(KVM_SIGNAL_MSI == 0x4020_AEA5);
    assert!(KVM_GET_IRQCHIP == 0xC208_AE62);
    assert!(KVM_SET_IRQCHIP == 0x8208_AE63);
    assert!(KVM_CREATE_PIT == 0xAE64);
    assert!(KVM_GET_PIT == 0xC048_AE65);
    assert!(KVM_SET_PIT == 0x8048_AE66);
    assert!(KVM_REINJECT_CONTROL == 0xAE71);
    assert!(KVM_CREATE_PIT2 == 0x4040_AE77);
    assert!(KVM_GET_PIT2 == 0x8070_AE9F);
    assert!(KVM_SET_PIT2 == 0x4070_AEA0);
    assert!(KVM_GET_LAPIC == 0x8400_AE8E);
    assert!(KVM_SET_LAPIC == 0x4400_AE8F);
    assert!(KVM_RUN == 0xAE80);
    assert!(KVM_GET_REGS == 0x8090_AE81);
    assert!(KVM_SET_REGS == 0x4090_AE82);
    assert!(KVM_GET_SREGS == 0x8138_AE83);
    assert!(KVM_SET_SREGS == 0x4138_AE84);
    assert!(KVM_INTERRUPT == 0x4004_AE86);
    assert!(KVM_GET_MSRS == 0xC008_AE88);
    assert!(KVM_SET_MSRS == 0x4008_AE89);
    assert!(KVM_GET_FPU == 0x81A0_AE8C);
    assert!(KVM_SET_FPU == 0x41A0_AE8D);
    assert!(KVM_SET_CPUID2 == 0x4008_AE90);
    assert!(KVM_GET_CPUID2 == 0xC008_AE91);
    assert!(KVM_GET_MP_STATE == 0x8004_AE98);
    assert!(KVM_SET_MP_STATE == 0x4004_AE99);
    assert!(KVM_NMI == 0xAE9A);
    assert!(KVM_GET_DEBUGREGS == 0x8080_AEA1);
    assert!(KVM_SET_DEBUGREGS == 0x4080_AEA2);
    assert!(KVM_GET_XSAVE == 0x9000_AEA4);
    assert!(KVM_SET_XSAVE == 0x5000_AEA5);
    assert!(KVM_GET_XCRS == 0x8188_AEA6);
    assert!(KVM_SET_XCRS == 0x4188_AEA7);
};

/// Errnos dispatch returns, as positive values; the chardev
/// bridge negates them into the Linux syscall return convention.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Errno {
    Eperm = 1,
    Eintr = 4,
    Eio = 5,
    Enxio = 6,
    E2big = 7,
    Enomem = 12,
    Eacces = 13,
    Efault = 14,
    Ebusy = 16,
    Eexist = 17,
    Enodev = 19,
    Einval = 22,
    Enotty = 25,
    Enospc = 28,
    Enosys = 38,
}

impl Errno {
    pub fn code(self) -> i32 {
        self as i32
    }
}

pub type KvmResult<T> = Result<T, Errno>;

/// Little-endian field readers/writers for the byte-buffer
/// marshalling the host layer does until #3465's typed structs
/// land. Callers bounds-check the buffer first; these index
/// directly and panic on a short buffer, which is a host-layer
/// bug, not guest input (guest input is length-checked at
/// dispatch before any field is read).
pub fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub fn get_u64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

pub fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_version_is_12() {
        assert_eq!(KVM_API_VERSION, 12);
    }

    #[test]
    fn implemented_features_are_a_subset_of_named_bits() {
        let named = KVM_FEATURE_CLOCKSOURCE
            | KVM_FEATURE_CLOCKSOURCE2
            | KVM_FEATURE_STEAL_TIME
            | KVM_FEATURE_PV_EOI
            | KVM_FEATURE_PV_UNHALT
            | KVM_FEATURE_PV_TLB_FLUSH
            | KVM_FEATURE_PV_SEND_IPI
            | KVM_FEATURE_POLL_CONTROL;
        assert_eq!(KVM_FEATURES_IMPLEMENTED & !named, 0);
        // Exactly the guest-honoured set (#4155, #4171):
        // kvmclock both generations + steal time +
        // PV_TLB_FLUSH (steal-byte CAS honoured on entry) +
        // the SEND_IPI/KICK_CPU hypercalls + POLL_CONTROL.
        // PV_EOI needs a dispatch/LAPIC story that does
        // not exist yet.
        assert_eq!(
            KVM_FEATURES_IMPLEMENTED,
            KVM_FEATURE_CLOCKSOURCE
                | KVM_FEATURE_CLOCKSOURCE2
                | KVM_FEATURE_STEAL_TIME
                | KVM_FEATURE_PV_UNHALT
                | KVM_FEATURE_PV_TLB_FLUSH
                | KVM_FEATURE_PV_SEND_IPI
                | KVM_FEATURE_POLL_CONTROL
        );
        assert_eq!(KVM_FEATURES_IMPLEMENTED, 0x1aa9);
        assert_eq!(KVM_HC_KICK_CPU, 5);
        assert_eq!(KVM_HC_SEND_IPI, 10);
    }
}

/// KVM capability check decision (#3436; Linux `KVM_CHECK_EXTENSION`
/// / `kvm_vm_ioctl_check_extension`, virt/kvm/kvm_main.c + x86.c):
/// caps are answered per scope (system, VM, vCPU) and a cap that is
/// not implemented answers 0 — never a guess. Some caps return a
/// value (max vCPUs, max memslots, run-page size), not just boolean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmCapScope {
    System,
    Vm,
    Vcpu,
}

pub const KVM_CAP_IRQCHIP: u32 = 0;
pub const KVM_CAP_HLT: u32 = 1;
pub const KVM_CAP_MMU_SHADOW_CACHE_CONTROL: u32 = 2;
pub const KVM_CAP_USER_MEMORY: u32 = 3;
pub const KVM_CAP_SET_TSS_ADDR: u32 = 4;
pub const KVM_CAP_VAPIC: u32 = 6;
pub const KVM_CAP_EXT_CPUID: u32 = 7;
pub const KVM_CAP_CLOCKSOURCE: u32 = 8;
pub const KVM_CAP_NR_VCPUS: u32 = 9;
pub const KVM_CAP_NR_MEMSLOTS: u32 = 10;
pub const KVM_CAP_PIT: u32 = 11;
pub const KVM_CAP_PIT2: u32 = 51;
pub const KVM_CAP_ADJUST_CLOCK: u32 = 12;
pub const KVM_CAP_MP_STATE: u32 = 14;
pub const KVM_CAP_VCPU_EVENTS: u32 = 18;
pub const KVM_CAP_SIGNAL_MSI: u32 = 47;
pub const KVM_CAP_XSAVE: u32 = 52;
pub const KVM_CAP_XCRS: u32 = 53;
pub const KVM_CAP_GET_TSC_KHZ: u32 = 61;
pub const KVM_CAP_TSC_CONTROL: u32 = 63;
pub const KVM_CAP_GET_CLOCK2: u32 = 124;
pub const KVM_CAP_STEAL_TIME: u32 = 71;
pub const KVM_CAP_IRQ_ROUTING: u32 = 33;
pub const KVM_CAP_IRQFD: u32 = 36;
pub const KVM_CAP_IOEVENTFD: u32 = 37;
pub const KVM_CAP_DIRTY_LOG: u32 = 60;
pub const KVM_CAP_IMMEDIATE_EXIT: u32 = 136;
pub const KVM_CAP_ENABLE_CAP: u32 = 100;
pub const KVM_CAP_CHECK_EXTENSION_VM: u32 = 105;

/// Which scope a cap is answered at. Checking a VM cap at system
/// scope answers 0 in Linux, which VMMs read as unsupported — the
/// scope table keeps that honest instead of accidental.
pub const fn kvm_cap_scope(cap: u32) -> Option<KvmCapScope> {
    match cap {
        KVM_CAP_NR_VCPUS
        | KVM_CAP_NR_MEMSLOTS
        | KVM_CAP_EXT_CPUID
        | KVM_CAP_USER_MEMORY
        | KVM_CAP_CHECK_EXTENSION_VM => Some(KvmCapScope::System),
        KVM_CAP_IRQCHIP | KVM_CAP_PIT | KVM_CAP_PIT2 | KVM_CAP_IRQ_ROUTING | KVM_CAP_IRQFD
        | KVM_CAP_IOEVENTFD | KVM_CAP_CLOCKSOURCE | KVM_CAP_ADJUST_CLOCK | KVM_CAP_GET_CLOCK2
        | KVM_CAP_SIGNAL_MSI | KVM_CAP_DIRTY_LOG | KVM_CAP_SET_TSS_ADDR => Some(KvmCapScope::Vm),
        KVM_CAP_HLT
        | KVM_CAP_MP_STATE
        | KVM_CAP_VCPU_EVENTS
        | KVM_CAP_XSAVE
        | KVM_CAP_XCRS
        | KVM_CAP_GET_TSC_KHZ
        | KVM_CAP_TSC_CONTROL
        | KVM_CAP_STEAL_TIME
        | KVM_CAP_IMMEDIATE_EXIT
        | KVM_CAP_ENABLE_CAP => Some(KvmCapScope::Vcpu),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct KvmCapFacts {
    pub max_vcpus: u32,
    pub max_memslots: u32,
    pub irqchip_available: bool,
    pub pit_available: bool,
    pub clock_available: bool,
    pub steal_time_available: bool,
    pub dirty_log_available: bool,
}

/// Answer a KVM_CHECK_EXTENSION: 0 for unknown caps, wrong scope,
/// or unimplemented features; the value for value-caps.
pub fn kvm_check_extension(cap: u32, scope: KvmCapScope, facts: KvmCapFacts) -> u32 {
    if kvm_cap_scope(cap) != Some(scope) {
        return 0;
    }
    match cap {
        KVM_CAP_NR_VCPUS => facts.max_vcpus,
        KVM_CAP_NR_MEMSLOTS => facts.max_memslots,
        KVM_CAP_IRQCHIP => facts.irqchip_available as u32,
        KVM_CAP_PIT | KVM_CAP_PIT2 => facts.pit_available as u32,
        KVM_CAP_CLOCKSOURCE | KVM_CAP_GET_CLOCK2 | KVM_CAP_ADJUST_CLOCK => {
            facts.clock_available as u32
        }
        KVM_CAP_STEAL_TIME => facts.steal_time_available as u32,
        KVM_CAP_DIRTY_LOG => facts.dirty_log_available as u32,
        // Implemented unconditionally by the ABI layer.
        KVM_CAP_EXT_CPUID
        | KVM_CAP_USER_MEMORY
        | KVM_CAP_CHECK_EXTENSION_VM
        | KVM_CAP_IRQ_ROUTING
        | KVM_CAP_HLT
        | KVM_CAP_MP_STATE
        | KVM_CAP_VCPU_EVENTS
        | KVM_CAP_IMMEDIATE_EXIT => 1,
        _ => 0,
    }
}

/// KVM_ENABLE_CAP admission: enabling a cap the check answered 0
/// for is `-EINVAL`; enabling an already-enabled cap is idempotent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmEnableCapVerdict {
    Admit,
    AlreadyEnabled,
    RefuseUnsupported,
}

pub fn kvm_enable_cap_verdict(
    cap: u32,
    scope: KvmCapScope,
    facts: KvmCapFacts,
    already_enabled: bool,
) -> KvmEnableCapVerdict {
    if kvm_check_extension(cap, scope, facts) == 0 {
        KvmEnableCapVerdict::RefuseUnsupported
    } else if already_enabled {
        KvmEnableCapVerdict::AlreadyEnabled
    } else {
        KvmEnableCapVerdict::Admit
    }
}

#[cfg(test)]
mod wave3_kvm_cap_table_tests {
    use super::*;

    fn facts() -> KvmCapFacts {
        KvmCapFacts {
            max_vcpus: 64,
            max_memslots: 509,
            irqchip_available: false,
            pit_available: false,
            clock_available: true,
            steal_time_available: true,
            dirty_log_available: true,
        }
    }

    #[test]
    fn value_caps_and_scope() {
        assert_eq!(
            kvm_check_extension(KVM_CAP_NR_VCPUS, KvmCapScope::System, facts()),
            64
        );
        assert_eq!(
            kvm_check_extension(KVM_CAP_NR_MEMSLOTS, KvmCapScope::System, facts()),
            509
        );
        // VM cap at system scope answers 0.
        assert_eq!(
            kvm_check_extension(KVM_CAP_IRQCHIP, KvmCapScope::System, facts()),
            0
        );
        // Unimplemented irqchip answers 0 at VM scope too (honest).
        assert_eq!(
            kvm_check_extension(KVM_CAP_IRQCHIP, KvmCapScope::Vm, facts()),
            0
        );
        assert_eq!(
            kvm_check_extension(KVM_CAP_CLOCKSOURCE, KvmCapScope::Vm, facts()),
            1
        );
        assert_eq!(kvm_check_extension(9999, KvmCapScope::System, facts()), 0);
    }

    #[test]
    fn enable_cap_matrix() {
        assert_eq!(
            kvm_enable_cap_verdict(KVM_CAP_STEAL_TIME, KvmCapScope::Vcpu, facts(), false),
            KvmEnableCapVerdict::Admit
        );
        assert_eq!(
            kvm_enable_cap_verdict(KVM_CAP_STEAL_TIME, KvmCapScope::Vcpu, facts(), true),
            KvmEnableCapVerdict::AlreadyEnabled
        );
        assert_eq!(
            kvm_enable_cap_verdict(KVM_CAP_IRQCHIP, KvmCapScope::Vm, facts(), false),
            KvmEnableCapVerdict::RefuseUnsupported
        );
    }
}
