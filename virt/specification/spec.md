# virt — KVM host support specification

Programme: `~/workspace/queue/narf-kvm-programme-2026-12-11.md`
(tracker #3436). This slice: P2/P3a, issue #3541.
Contract: Linux `Documentation/virt/kvm/api.rst`, API version 12.
Constants and layouts are transcribed from the Linux UAPI
headers (`linux/kvm.h`, `asm/kvm.h`, `asm/kvm_para.h`,
`asm/pvclock-abi.h`) and probe-verified against the system
headers; nothing is invented. Core UAPI types
(`kvm_regs`, `kvm_sregs`, `kvm_run`,
`kvm_userspace_memory_region`) are owned by
`compat/linux-kvm-uapi` in PR #3465; this crate marshals them
as byte buffers at their Linux offsets until #3465 merges,
then adopts the typed structs. Hardware untested.

## Placement and gating

TCB crate, built-in, lazy: nothing allocates at boot; VM/vCPU
state exists only after `KVM_CREATE_VM`/`KVM_CREATE_VCPU`.
`/dev/kvm` open is capability-gated (decision D5, lane lean):
the security layer mints a `KvmAccess` token for processes
with VM-host authority; there is no world-rw fallback. If D5
goes the other way, the gate is one check in `host.rs`.

## fd hierarchy and dispatch rules

System fd → VM fds → vCPU fds, as in Linux. Wrong fd kind:
`EINVAL`. Unknown KVM ioctl: `EINVAL` (Linux dispatch
defaults); non-KVM type byte: `ENOTTY`. Known ioctl with no
backend yet: `ENOSYS`. Short user buffer: `EFAULT`. Guest-controlled
counts (MSR batch, CPUID entries, routing entries) are bounded
before allocation.

## Implemented (dispatch layer, fixture-validated)

System: `GET_API_VERSION` (=12, arg ignored as in Linux),
`CREATE_VM` (type 0 only), `CHECK_EXTENSION`, `GET_VCPU_MMAP_SIZE`
(12288 = run + PIO + coalesced pages, Linux x86 layout),
`GET_MSR_INDEX_LIST` / `GET_MSR_FEATURE_INDEX_LIST` (the
default-deny allowlist; `E2BIG` + needed count when short),
`GET_SUPPORTED_CPUID` (the dispatch-policy leaves —
0/1/7/0x80000000/0x80000001/0x80000008 + KVM hypervisor
leaves — feature bits whitelist-masked from host CPUID;
hypervisor leaves only off x86_64, where no backend exists),
`GET_EMULATED_CPUID` (empty: nothing is software-emulated
for nested guests, nested is off).

VM: `CREATE_VCPU` (id < 128, duplicates `EEXIST`),
`SET_USER_MEMORY_REGION` (slot < 128, alignment, overlap,
replace, size-0 delete, readonly/dirty-log flags, guest-memfd
refused, pin validation injected — frame/TCB ranges always
refused; default validator is honest `ENOSYS` until the memory
manager pin path is wired), `IRQ_LINE` (MSI-routed GSIs
only; unrouted/irqchip GSIs `ENXIO`), `SET_GSI_ROUTING`
(MSI entries only — irqchip-pin entries `ENXIO`, no
in-kernel irqchip exists; duplicate GSI refused — a
deliberate deviation from Linux last-wins, revisit if a
VMM depends on it), `IRQFD` / `IOEVENTFD` (assign refused
`ENOSYS` until eventfd wiring; tables and match rules
modelled), `SIGNAL_MSI` (destination + delivery mode
decoded; fixed/NMI to the addressed vCPU, broadcast
`0xff` to all; logical/lowest-priority/SMI/INIT/SIPI/
ExtINT `ENOSYS`, unknown destination `ENXIO`),
`GET_CLOCK` / `SET_CLOCK`, `GET/SET_TSC_KHZ`
(stored; applied scaling needs a backend), VM-fd
`CHECK_EXTENSION`.

vCPU: `RUN` (run-loop state machine + exit marshalling;
`ENOSYS` + `FAIL_ENTRY` image with no backend, `EINVAL` for
an argument other than 0, `-EINTR` on `immediate_exit` and
for a signal, HLT blocks until injection; see "When
`KVM_RUN` ends"), `GET/SET_REGS`, `GET/SET_SREGS` (shallow
architectural validation; full guest-state checks belong to
the VMX/SVM lanes), `GET/SET_MSRS` (default-deny allowlist,
Linux count-processed semantics, paravirt page registration;
LSTAR, CSTAR, FS_BASE, GS_BASE and KERNEL_GS_BASE must be
canonical for the host CPU's linear-address width and FMASK
and TSC_AUX must fit 32 bits, else the entry is refused and
the count stops there; SYSENTER_ESP and SYSENTER_EIP are made
canonical),
`SET_CPUID2` / `GET_CPUID2` (nested VMX/SVM stripped, KVM
signature + implemented-feature mask forced — kvmclock both
generations + steal time claimed since #4155, the rest
masked; SVM dispatch consults
the installed table first, arch policy filter as fallback,
leaf 1 OSXSAVE patched from guest CR4), `INTERRUPT`
(vector < 256), `NMI`, `GET/SET_MP_STATE` (RUNNABLE/HALTED
only), `GET/SET_TSC_KHZ`, `GET/SET_FPU`, `GET/SET_XSAVE`,
`GET/SET_XCRS`, `GET/SET_DEBUGREGS` (slice 3 state
save/restore, storage model: `kvm_fpu` 416 B is a view of
the 4096 B `kvm_xsave` legacy FXSAVE area so the two pairs
stay coherent and SET_FPU preserves extended state;
`kvm_xcrs` 392 B, `nr_xcrs` > 16 or nonzero flags →
`EINVAL`; `kvm_debugregs` 128 B, nonzero flags or
DR6/DR7 past 32 bits → `EINVAL`; XSAVE header reserved
bytes nonzero → `EINVAL`. Reset images: a fresh vCPU
reports the architectural reset state through
`GET_REGS`/`GET_SREGS` (RIP 0xfff0, RFLAGS 0x2, CS
F000/FFFF0000, real-mode data/TR/LDT segments, GDTR/IDTR
limit 0xffff, CR0 0x60000010, `apic_base` 0xfee00000 +
enable + BSP bit on vCPU 0; reset EDX signature not
modelled), plus FCW 0x037f /
MXCSR 0x1f80, XCR0 = 1, DR6 0xffff0ff0 / DR7 0x400. The
XSAVE2 `extra[]` tail is not stored or transferred.
Both backends apply XSAVE/XCRS on entry (stored image
synced into the guest XSAVE area with its MXCSR held to
the bits the CPU has and its `xstate_bv` to the host mask,
live XCR0/image synced back after exit; an XCR0 that
`xsave::xcr0_valid` refuses for the host mask and
compacted-format images are `EINVAL` at `KVM_RUN`; a stored
XCR0 of 1 enters as 1), while DEBUGREGS remains
stored-only. The caps below stay 0 until the cap path is
host-aware — a stateless answer cannot know whether the
host mask/gate allow entry).

Exit marshalling covers IO (data at PIO page offset 4096),
MMIO, HLT, SHUTDOWN, FAIL_ENTRY, INTR, SYSTEM_EVENT,
EXCEPTION, HYPERCALL, IRQ_WINDOW_OPEN, INTERNAL_ERROR,
UNKNOWN at Linux `kvm_run` offsets.

## Backend wiring (`backend.rs`, x86_64)

`VcpuBackend::run` receives the VM's memslot registry.
The SVM backend syncs registry → NPT leaves before every
entry (pin authority injected; `NoPinAuthority` refuses
every slot, frame/TCB HPAs always refused), syncs
regs/sregs/MSRs into the VMCB, consumes pending
IO/MMIO/hypercall completions from the run page, injects
the next pending interrupt and arms the interrupt window
for what still waits, enters
via VMRUN, and translates exits (IO, decoded MMIO, HLT,
SHUTDOWN, FAIL_ENTRY, INTR, SYSTEM_EVENT, HYPERCALL,
IRQ_WINDOW_OPEN, INTERNAL_ERROR for emulation failures
such as string IO or undecoded MMIO, UNKNOWN). VMX entry
is honest `ENOSYS` until #3545 merges; its exit
translation is written against that PR's `ExitKind`
shape, and EPT memslot sync shares the NPT code path.
Hardware untested. The chardev bridge constructs one
backend per vCPU and owns the per-CPU SVM enablement
manager (lazy HSAVE + `EFER.SVME` per CPU, refcounted,
`residency.rs`): `KVM_RUN` checks the backend out under
a preemption pin, acquiring the residency on the pinned
CPU and releasing it at checkin, with the bridge lock
held only for checkout/checkin, never across dispatch.
Before dispatch it makes the calling task's FPU image live
and `CR0.TS` clear, which the backends' XSAVE swap requires;
both hold until the pin is dropped.
Guest entry is gated (`RunGate`) until the memory
manager's pin authority (#3701) lands; XSAVE areas are
wired (host+guest areas per vCPU sized for the
boot-selected host mask, gate flag derived from that mask
at bridge construction, no areas and flag false on a host
without a usable mask). Until pin authority lands,
checkout answers `ENOSYS` before allocating or enabling
anything. Merge order: #3701 first, then this slice,
resolving the gate literal to both flags true. Per-run residency under
a pin is the sound subset of Linux's preempt-notifier
load/unload until NARF has a notifier.

## vCPU thread model

A vCPU is a VMM thread. `TaskMode` is the scheduler task mode
bit (guest vs host time charging); `forced_exit` is the
preemption flag (scheduler sets + kicks; the run loop ends
as after a host interrupt); `BlockedHlt` is the HLT wait-queue state,
woken by interrupt injection or forced exit. The chardev
bridge owns actual sleeping; `run_once` never sleeps.

## When `KVM_RUN` ends

- **For the VMM alone.** `Vm::dispatch_vcpu` answers
  `host::KVM_RUN_AGAIN` when a run ended for the host only: a
  host interrupt, a forced exit, or a bound on what is done at
  once (`MAX_INTERNAL_EXITS`, `MAX_PV_HYPERCALLS_PER_RUN`).
  The chardev bridge then holds no lock and no preemption pin,
  yields the CPU and dispatches again. The VMM sees neither
  (Linux `vcpu_run`).
- **When the host needs the CPU.** `Vcpu::host_wants_cpu` is
  asked before every entry with host interrupts masked, and
  they stay masked into the guest: a request that comes later
  ends the guest's turn by its interrupt, and none is missed
  in between (Linux `kvm_vcpu_exit_request`). An event that
  waits for the guest stays queued. The devfs bridge asks the
  scheduler (a reschedule that is due, an eviction from the
  core, a wake or a timer that this CPU has not looked at yet;
  `scheduler/` §3.3.1), and whether the thread has a signal or
  has to freeze.
- **For a signal, or when the system freezes its tasks for a
  sleep state.** The bridge asks before every dispatch and
  every entry; the ioctl ends with `EINTR` and
  `KVM_EXIT_INTR` and the thread freezes in user mode.
- **For `immediate_exit`.** `EINTR` before the guest is
  entered.
- In both cases, and on a forced exit, a port or MMIO access
  or a hypercall that waits for its answer is finished first
  (`VcpuBackend::owes_completion`), so a VMM that saves the
  registers then saves whole ones.
- One ioctl at a time runs on a vCPU fd. The others wait until
  `KVM_RUN` ends, and a fatal signal ends their wait (Linux
  `vcpu->mutex`).
- The bridge reads the VMM's fields of the run page when
  `KVM_RUN` starts and writes the page when it ends, all but
  `request_interrupt_window` and `immediate_exit`: a store to
  those during a run is there for the next one.

## What a guest cannot keep from the host

- A host interrupt ends the guest's turn, whatever the
  guest's own interrupt flag says and whether or not the
  thread in `KVM_RUN` has interrupts masked. #AC and #DB
  exit and are injected again, so their delivery cannot
  repeat inside the CPU either (Linux intercepts the same
  two). #MC exits and is raised on the host.
- XCR0, LSTAR, CSTAR, SFMASK, the FS, GS and kernel GS bases,
  SYSENTER_ESP, SYSENTER_EIP and `TSC_AUX` reach the CPU only
  with values it accepts, whether the guest or the VMM sets
  them.
- Hypercalls are the guest kernel's. From any other guest
  privilege level the answer is `-EPERM` in RAX, and the
  in-kernel services do not see the call (Linux
  `kvm_emulate_hypercall`).

## Interrupt and timer foundations (P3a)

What waits for a vCPU (`irq::PendingIrqs`) is a bit per vector,
as in a local APIC's IRR, the one vector of `KVM_INTERRUPT`
and at most two NMIs, one while the guest is in its NMI
handler. A vector that already waits merges and a later
`KVM_INTERRUPT` replaces an earlier one, so the state has a
fixed size however often the vCPU is signalled. The vector of
`KVM_INTERRUPT` is delivered first where the guest can take
one, then an NMI, then the highest other vector (Linux
`kvm_check_and_inject_events`). An
interrupt whose delivery an exception interrupted waits again
and follows the exception.

`ready_for_interrupt_injection` is 1 when a `KVM_INTERRUPT`
now would go in at the next entry: RFLAGS.IF is set, no STI or
MOV-SS shadow and no event on its way hold it off, and no
other vector waits. `KVM_EXIT_IRQ_WINDOW_OPEN` comes only when
the VMM set `request_interrupt_window` and nothing goes first.

Userspace irqchip: VMM emulates LAPIC/IOAPIC/PIC, injects via
`KVM_INTERRUPT`; irqfd binds eventfd→GSI, ioeventfd binds
eventfd→PIO/MMIO address with optional datamatch (virtio
notify); GSI routing and `SIGNAL_MSI` decode the MSI
address/data words and queue fixed/NMI delivery only on
the addressed vCPU (vCPU id = APIC ID) — undeliverable
routes/modes/destinations are refused (`ENXIO`/`ENOSYS`),
never recorded under a success return, and there is no
in-kernel LAPIC state to read (`GET/SET_LAPIC`,
`GET/SET_IRQCHIP`, `GET/SET_PIT{,2}`, `REINJECT_CONTROL`
→ `ENXIO`; `CREATE_PIT{,2}` → `ENOSYS`). Eventfd subsystem
wiring (poll/wait queues) is the follow-up that calls
`signal_irqfd` / `match_ioeventfd`.

kvmclock (#4155, guest path live): both vendor dispatches
accept the PV MSR registrations (`MSR_KVM_SYSTEM_TIME` /
`WALL_CLOCK` both generations, `MSR_KVM_STEAL_TIME`),
validating an enabled registration names a whole page in
writable guest RAM (`#GP` otherwise; disable always
accepted). The backends produce `pvclock_vcpu_time_info` +
wall-clock (epoch at `system_time == 0`, anchored by
`KVM_SET_CLOCK` realtime when supplied) + steal-time pages
into the registered guest pages through the pin token on
every entry under the version seqlock protocol (version
advances per production), mark steal preempted on exit to
the VMM, accumulate steal across the out interval, and
honour the guest's `KVM_VCPU_FLUSH_TLB` CAS on schedule-in
with a vendor TLB flush. The host run loop services the
`KVM_HC_SEND_IPI` (fixed-vector ICR only; other ICR bits
`-EINVAL`; targets by APIC id == vCPU id, unknown bits
skipped, return = delivered count; a vector below 16 is
counted but never delivered, as by a local APIC) and `KVM_HC_KICK_CPU`
(wake halted target) hypercalls in-kernel and re-enters,
bounded per dispatch; `KVM_HC_VAPIC_POLL_IRQ` is 0 and any
other number `-KVM_ENOSYS` for the guest, so no hypercall
exits to the VMM. `MSR_KVM_POLL_CONTROL` is accepted,
stored and read back on both vendors (reserved bits
`#GP`/`EINVAL`); the host never halt-polls (HLT blocks
immediately), so a guest disabling polling gets exactly
that behaviour and re-allowing it is an ignorable hint.
CPUID leaf `0x40000001` claims exactly
`CLOCKSOURCE|CLOCKSOURCE2|STEAL_TIME|PV_UNHALT|PV_TLB_FLUSH|PV_SEND_IPI|POLL_CONTROL`
(`KVM_FEATURES_IMPLEMENTED`, mirrored in both arch CPUID
filters). TSC offset/scaling types
(`tsc_to_system_mul`/`tsc_shift` maths fixture-checked);
the pvclock scaling uses the platform/calibrated TSC
frequency and the page is not produced while that is
unknown. Hardware untested.

## CHECK_EXTENSION honesty table

Advertised (implemented above): `USER_MEMORY`, `EXT_CPUID`,
`CLOCKSOURCE`, `ADJUST_CLOCK`, `MP_STATE`, `USER_NMI`,
`DESTROY_MEMORY_REGION_WORKS`, `READONLY_MEM`,
`CHECK_EXTENSION_VM`, `IMMEDIATE_EXIT` (136; `immediate_exit`
answers `EINTR` in the run loop), `NR_VCPUS`/`MAX_VCPUS` = 128,
`NR_MEMSLOTS` = 128.

Not advertised (0), foundations notwithstanding: `IRQCHIP`,
`PIT`, `HLT`, `COALESCED_MMIO`, `IRQ_ROUTING`, `IRQFD`,
`IOEVENTFD`, `IOEVENTFD_NO_LENGTH`, `IRQFD_RESAMPLE`,
`DEBUGREGS`, `XSAVE`, `XCRS`, `XSAVE2` (XSAVE/XCRS apply
on SVM entry, DEBUGREGS stored-only, XSAVE2 tail absent;
caps pending a host-aware cap path),
`TSC_CONTROL`, `GET_TSC_KHZ`, `SIGNAL_MSI`, everything else.
These flip only when guest-visible delivery works end to end.

## Stubbed honest

`CREATE_IRQCHIP` / `CREATE_PIT{,2}` → `ENOSYS` (P3b
in-kernel irqchip). In-kernel irqchip/PIT/LAPIC state
ioctls → `ENXIO`. IRQFD/IOEVENTFD assign → `ENOSYS`.
`RUN` with no backend → `ENOSYS` + `FAIL_ENTRY`.
Memslot pinning with the default validator → `ENOSYS`.
MP states other than RUNNABLE/HALTED → `EINVAL`.
Guest-memfd memslots, non-x86 routing entry types,
virtio-ccw ioeventfd → `EINVAL`.

## Path to first guest

1. Done: EPT/NPT + core UAPI types (#3465), SVM execution
   (#3543), backend/memslot wiring (#3551), `KVM_RUN`
   backend wiring (this slice). VMX entry is #3545.
2. Chardev bridge: devfs node, fd allocation (the
   fd-install primitive), copy_from/to user, mmap of the
   run area, backend construction per vCPU, per-CPU
   vendor enable residency wiring — done. Remaining:
   HLT wait-queue sleeping, eventfd hookup,
   memory-manager pin authority (#3701), then the run
   gate opens (XSAVE areas done).
3. Minimal VMM (#3554 skeleton) runs the payload on SVM
   hardware/nested; then P3a userspace-irqchip Linux
   guest to initramfs.

## Decisions owed (Daniel)

- D2 VMM target: firecracker-class subset first (lean) vs
  QEMU parity first (reorders P3b irqchip/PIT earlier).
- D5 `/dev/kvm` access: capability-gated (implemented, lean)
  vs Linux-style group/world-rw.
