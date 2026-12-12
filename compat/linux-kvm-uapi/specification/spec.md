# Linux KVM UAPI specification

## 1. Purpose & scope

Provide the core `/dev/kvm` constants and `#[repr(C)]` wire types from
Linux `include/uapi/linux/kvm.h` and `arch/x86/include/uapi/asm/kvm.h`:
`KVM_GET_API_VERSION`, `KVM_CREATE_VM`, `KVM_CHECK_EXTENSION`,
`KVM_GET_VCPU_MMAP_SIZE`, `KVM_CREATE_VCPU`,
`KVM_SET_USER_MEMORY_REGION`, `KVM_RUN` + `struct kvm_run`, and
`KVM_GET/SET_REGS/SREGS`. This crate describes ABI shape only; it does
not promise that NARF implements `/dev/kvm`. There is no device node
and no ioctl handler in this slice — a future stub must fail with
ENOSYS until a VMX/SVM backend exists.

## 2. Assumptions

Linux integer types map to Rust fixed-width integer types of equal size
and alignment on NARF's supported 64-bit architectures. Ioctl numbers
use the generic `_IO/_IOR/_IOW` encoding with type `KVMIO = 0xAE`.

## 3. Public interface

Ioctl-number constants, `KVM_API_VERSION` (= 12), exit-reason
constants, and the wire types `KvmUserspaceMemoryRegion`, `KvmRegs`,
`KvmSegment`, `KvmDtable`, `KvmSregs`, `KvmRun`, and the exit-detail
overlay types `KvmExitIo`, `KvmExitMmio`, `KvmExitException`,
`KvmExitFailEntry`. The `kvm_run` exit union and sync-regs union are
exposed as fixed-size `u64` storage the overlay types reinterpret.

## 4. Invariants

Sizes/offsets match the C ABI on x86_64 and are pinned by compile-time
assertions in `src/lib.rs`: `KvmRun` 2352 bytes (exit union at 32,
`kvm_valid_regs` at 288, sync regs at 304), `KvmRegs` 144,
`KvmSregs` 312, `KvmUserspaceMemoryRegion` 32. All exported numeric
values are ABI-stable.

## 5. Architecture notes

`KvmRegs`/`KvmSregs` are the x86_64 forms. Other architectures have
different register structures behind the same ioctl numbers; they are
out of scope for this slice.

## 6. Dependencies

No runtime dependencies. Canonical sources:
`include/uapi/linux/kvm.h` and `arch/x86/include/uapi/asm/kvm.h`,
licensed GPL-2.0-only WITH Linux-syscall-note. Layouts were verified
against the system UAPI headers with a C `sizeof`/`offsetof` probe
before transcription.

## 7. Stage assignment

Foundation for the VM/KVM programme (EPT/NPT second-level paging +
KVM ABI slice). Backend implementation is deferred to the VMX/SVM
lanes; nothing here claims a guest can run.
