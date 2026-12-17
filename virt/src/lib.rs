// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-virt — KVM host support: the `/dev/kvm` userspace
//! surface, vCPU thread model, and interrupt/timer foundations.
//!
//! Spec: `virt/specification/spec.md`. Programme:
//! `~/workspace/queue/narf-kvm-programme-2026-12-11.md`,
//! tracker #3436, this slice #3541.
//!
//! Placement (programme §2): root-mode authority cannot be
//! confined by a protection domain, so this crate is TCB,
//! owned like the memory domain manager, capability-gated at
//! its API surface. Policy and device emulation stay in the
//! userspace VMM. The crate is built-in behind the eventual
//! config gate and allocates nothing until a VM is created
//! (lazy-use rule): no VMXON regions, no EPT pools, no vCPU
//! state at boot.
//!
//! What is here (P2/P3a foundations):
//! - [`host`]: chardev model, capability-gated open, fd
//!   hierarchy (system/vm/vcpu), ioctl dispatch toward Linux
//!   ABI v12 parity, honest `KVM_CHECK_EXTENSION`.
//! - [`memslot`]: `KVM_SET_USER_MEMORY_REGION` registry over
//!   real pinned pages (the devfs bridge pins through the
//!   memory manager's GUP path under an mmu-interval
//!   notifier); leaves install only from the pinned set and
//!   frame/TCB memory can never be a memslot.
//! - [`vcpu`]: vCPU thread model (scheduler task mode bit,
//!   forced-exit flag, HLT wait queue), `kvm_run` exit
//!   marshalling, regs/sregs/FPU/XSAVE/XCRS/debugregs
//!   storage at the architectural reset image on a fresh
//!   vCPU (state save/restore; XSAVE/XCRS sync in/out
//!   of the SVM backend's guest area around entry, caps
//!   stay 0 until the cap path is host-aware),
//!   default-deny MSRs,
//!   CPUID2 filtering. Execution is behind
//!   [`vcpu::VcpuBackend`]; with no backend, `KVM_RUN` is
//!   `ENOSYS` + `FAIL_ENTRY`.
//! - `svm_cpu` (x86_64): per-CPU SVM enable/disable record
//!   — lazy HSAVE + `EFER.SVME` on first vCPU residency on
//!   a CPU, refcounted, disabled on last release, teardown
//!   and drained hotplug-offline; honest SVMDIS/no-SVM
//!   refusal before any allocation.
//! - `residency` (x86_64): `KVM_RUN` residency wiring —
//!   the honest run gate (pin authority + XSAVE areas),
//!   the production HSAVE allocator, and the per-run
//!   checkout contract that keeps enable/entry/disable on
//!   one pinned CPU until a preempt notifier exists.
//! - `backend` (x86_64): the `KVM_RUN` wiring — SVM live
//!   path (memslot→NPT sync, state sync, VMRUN loop, exit
//!   translation incl. decoded MMIO), EPT memslot sync
//!   shared with NPT, vendor selection.
//! - `vmx_cpu` (x86_64): per-CPU VMX operation record — the
//!   VMXON region + `VMXON` on first vCPU residency on a
//!   CPU, refcounted, `VMXOFF` on last release, teardown and
//!   drained hotplug-offline; honest no-VMX/locked-off
//!   refusal before any allocation.
//! - `vmx_backend` (x86_64): the VMX `KVM_RUN` wiring —
//!   memslot→EPT sync with `INVEPT`, regs/sregs/MSR sync
//!   into the VMCS, `VMLAUNCH`/`VMRESUME` loop over
//!   `narf_arch`'s general-guest vCPU, exit translation incl.
//!   decoded MMIO, and the VMX chardev bridge.
//! - [`irqchip`]: in-kernel irqchip foundations (P3b) —
//!   LAPIC/IOAPIC/PIC/PIT register models, fixture-validated.
//!   Compiled in, but delivery is not wired: caps stay 0 and
//!   `KVM_CREATE_IRQCHIP` stays `ENOSYS` in [`host`].
//! - [`irq`]: userspace-irqchip injection path —
//!   `KVM_INTERRUPT`, irqfd/ioeventfd tables and matching, GSI
//!   routing to decoded MSI delivery on the addressed vCPU
//!   (irqchip-pin routes refused `ENXIO`; no in-kernel LAPIC).
//! - [`clock`]: kvmclock pvclock/wall-clock page images,
//!   steal-time accounting (guest half in
//!   `memory/src/kvm_pv.rs`), TSC offset/scaling types.
//!   Guest path (#4155): both vendor dispatches accept the
//!   PV MSR registrations (whole page in writable RAM or
//!   `#GP`) and the backends produce the pages into guest
//!   memory on entry, steal preempted on exit; the host
//!   run loop services SEND_IPI/KICK_CPU hypercalls
//!   in-kernel (#4171); CPUID claims
//!   `CLOCKSOURCE|CLOCKSOURCE2|STEAL_TIME|PV_UNHALT|
//!   PV_TLB_FLUSH|PV_SEND_IPI`.
//! - [`chardev`]: the `/dev/kvm` bridge contract — node spec
//!   (misc 10:232), capability-gated open, ioctl marshalling
//!   plans, fd-creation rollback, run-area mmap validation.
//!   The devfs `FileOps` adapter lives in
//!   `filesystem/src/devfs_kvm.rs` and installs VM/vCPU fds
//!   reserve-first (`IoctlContext::reserve_fd` +
//!   `ReservedFd::install` with `INSTALL_O_RDWR`, #3546), so
//!   `EMFILE` is reported before dispatch creates anything.
//! - [`abi`]: ioctl numbers, capability ids and the extended
//!   UAPI structs. Core types (`kvm_regs`/`kvm_sregs`/
//!   `kvm_run`/memory-region) are owned by
//!   `compat/linux-kvm-uapi` (#3465) and are marshalled as
//!   byte buffers here until that merges.
//!
//! What is NOT here: in-kernel irqchip/PIT delivery (P3b models in [`irqchip`];
//! exit-path routing and injection not wired), guest
//! entry itself (the bridges construct a real SVM or VMX
//! backend per vCPU on `KVM_CREATE_VCPU`, drive
//! `svm_cpu`/`vmx_cpu` residency acquire/release around
//! `KVM_RUN` checkout, memslots are backed by real MM pins,
//! and backends carry XSAVE areas — the run gate is open
//! when the host XSAVE mask is usable), eventfd
//! subsystem hookup, hardware validation. The devfs node
//! is registered by the filesystem adapter above, visible
//! only with a selectable backend; it routes Intel hosts to
//! the VMX bridge (with a direct-map guest-memory reader for
//! MMIO decode) and AMD hosts to the SVM bridge. Nothing in this crate
//! has run a guest on hardware yet.

#![no_std]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod abi;
#[cfg(target_arch = "x86_64")]
pub mod backend;
pub mod chardev;
pub mod clock;
pub mod host;
pub mod irq;
pub mod irqchip;
pub mod memslot;
#[cfg(target_arch = "x86_64")]
pub mod residency;
#[cfg(target_arch = "x86_64")]
pub mod svm_cpu;
pub mod vcpu;
#[cfg(target_arch = "x86_64")]
pub mod vmx_backend;
#[cfg(target_arch = "x86_64")]
pub mod vmx_cpu;
