# virt — `/dev/kvm` chardev bridge specification

Programme: tracker #3436. This slice: #3546 (KVM wiring lane B,
Daniel 2026-12-12). Dispatch layer: #3544 (`virt/src/host.rs`,
transport-free). Code: `virt/src/chardev.rs`. Hardware untested.

## Census (main tip `f066bca`, 2026-12-12)

Exists and reused: devfs `ENTRIES` table with `visible`
predicate (`filesystem/src/devfs/entries.rs`); `FileOps`
`ioctl_user`/`open_instance_checked`/`anon_name`/
`mmap_frames`/`validate_mmap`/`mmap_max_prot`
(`filesystem/src/lib.rs`); `IoctlContext` guarded copy,
`pin_user_pages`, `mmu_interval_notifier`, `capable`;
`userspace/src/fd.rs::install`; `sys_mmap` shared-device
borrowed-frame path.

Missing primitive: `FileOps::ioctl_user` cannot install a new
fd (returns `u64`; `IoctlContext` has no install hook), so
`KVM_CREATE_VM`/`KVM_CREATE_VCPU` cannot complete from a pure
devfs `FileOps`. Follow-up wiring is one of: (1)
`IoctlContext::install_anon_fd` over `fd::install`, or (2)
KVM special-case in `sys_ioctl` (ptmx precedent in `sys_open`).
Either must honour the rollback contract: if fd install fails
after dispatch created the VM/vCPU, destroy it — no orphan VMs
behind a failed ioctl.

## Contract pinned by this slice

- Node: `kvm`, misc 10:232, perms 0o600, registered only when
  a backend exists (`visible` predicate). No unconditional
  ENOSYS node: absence is the honest `CONFIG_KVM=n` answer.
- Open: capability-gated (D5 lean); no backend → `ENODEV`,
  no token → `EACCES`, absence reported first.
- Fd kinds: system / VM (`anon_inode:kvm-vm`) / vCPU
  (`anon_inode:kvm-vcpu`), Linux names.
- Marshalling: plan derived from `_IOC` encoding, with
  fd-creating, `KVM_RUN` (blocking, no copy), and
  variable-length (header-then-entries, count capped at
  65536 before allocation, checked multiplication) shapes
  named explicitly. Null user pointer for struct ioctls →
  `EFAULT`.
- Fd table rules: lowest-free, cloexec recorded, close frees
  for reuse, generation distinguishes reused numbers, dup
  shares the description.
- Run-area mmap: vCPU fds only (`ENODEV` otherwise), offset 0,
  page-multiple length ≤ 12288 (run + PIO + coalesced pages),
  `MAP_SHARED` required (`EINVAL` for private — a copy would
  silently break exit-state sharing), `PROT_EXEC` refused
  (`EACCES`) and capped out of `mmap_max_prot`.
- read/write on any KVM fd → `EINVAL` (Linux defines neither).
  Poll readiness deliberately unmodelled until the run loop
  can answer honestly.

## Integration order

1. #3544 merges (virt crate + dispatch). Done.
2. This module + `pub mod chardev;` in `virt/src/lib.rs`.
   Done with the devfs registration slice (tracker #3436):
   the module was orphan on main until then.
3. fd-install primitive (above) + devfs entry + `FileOps`
   adapter in the filesystem/userspace layer; node visible
   only with a registered backend. Done in the same slice,
   with a census correction: the fd-install primitive
   already existed as `IoctlContext::install_file`
   (implemented by the syscall layer for dma-buf export),
   so no new hook was needed. The adapter is
   `filesystem/src/devfs_kvm.rs`: node visible only when
   `select_backend` succeeds over the SVM/VMX snapshots,
   open gated on `CAP_SYS_ADMIN` through the filesystem
   `caller_capable` hook, marshalling per the plans above,
   install-failure rollback via `KvmHost::destroy_vm` /
   `destroy_vcpu`.
4. Minimal VMM runs the P1 payload through real syscalls.
   Still blocked on the execution wiring below; the VMM
   real path (#3554) fails honestly at the first unwired
   step until then.

## Remainder

Vendor `VcpuBackend` wiring so `KVM_RUN` leaves the
`NoBackend` `ENOSYS` stub (including per-VM locking: the
adapter currently dispatches under one global host lock,
sound only while dispatch cannot block), memslot pin
validator holding real pins (`PinToken` carries none yet,
so `KVM_SET_USER_MEMORY_REGION` is `ENOSYS`), frame-backed
run area for `mmap_frames` (explicit `ENODEV` until then,
never a private copy), eventfd resolution for
irqfd/ioeventfd through the real fd table (hold a reference,
not a bare fd number), HLT wait-queue sleeping in the bridge.
Filed as the follow-up on #3546.
