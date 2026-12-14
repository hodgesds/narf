// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/kvm` chardev bridge: devfs node, fd installation and
//! `kvm_run` mmap plumbing between the syscall layer and the
//! transport-free dispatch in [`crate::host`] (#3544).
//!
//! Spec: `virt/specification/chardev-bridge.md`. Programme
//! tracker #3436, this slice #3546. Hardware untested; nothing
//! here has run a guest.
//!
//! # Census of primitives on main (2026-12-12, tip `f066bca`)
//!
//! What exists and is reused as-is:
//!
//! - devfs node table: `filesystem/src/devfs/entries.rs`
//!   (`ENTRIES`, one `Entry { name, file, visible }` per node,
//!   e.g. `btrfs-control` -> `devfs_misc::DevBtrfsControl`).
//!   The `visible` predicate is exactly the gate `/dev/kvm`
//!   needs: the node appears only when a VM backend exists
//!   (programme default-off/lazy rule). An unconditional node
//!   whose ioctls all answer `ENOSYS` would advertise a
//!   hypervisor that cannot run guests; Linux with
//!   `CONFIG_KVM=n` has no node at all, and so do we until a
//!   backend registers.
//! - `FileOps` (`filesystem/src/lib.rs`): `ioctl_user(cmd, arg,
//!   &dyn IoctlContext)`, `open_instance_checked(write)` for
//!   per-open state, `anon_name()` for anon-inode fds,
//!   `mmap_frames`/`validate_mmap`/`mmap_max_prot` for
//!   device-backed `MAP_SHARED` mappings (the fbdev/DRM
//!   keystone), `rdev()`/`ino()` via
//!   `devfs::linux_makedev`/`char_device_inode`.
//! - `IoctlContext`: guarded `read`/`write` (copy_from/to_user),
//!   `pin_user_pages` (GUP-style, all-or-nothing),
//!   `mmu_interval_notifier`, `capable(cap)`, `writable()`.
//!   Memslot pinning and the capability gate have their hooks.
//! - fd installation: `userspace/src/fd.rs::install`/`reserve`
//!   (lowest free fd, `FdEntry` with cloexec), reachable from a
//!   driver only through `IoctlContext` — see below.
//! - `sys_mmap` shared-device path: maps `mmap_frames` frames
//!   borrowed, never freed on munmap — the right lifetime for
//!   the `kvm_run` area, which the vCPU owns.
//!
//! The primitive this census found missing — an
//! install-anon-fd hook on `IoctlContext`, without which
//! `KVM_CREATE_VM`/`KVM_CREATE_VCPU` (Linux
//! `anon_inode_getfd("kvm-vm"/"kvm-vcpu", ...)`) cannot complete
//! from a pure devfs `FileOps` — has since landed, in the
//! reserve-first form: `IoctlContext::reserve_fd(cloexec)`
//! (`get_unused_fd_flags`, `EMFILE` as
//! `FsError::TooManyOpenFiles`), `ReservedFd::install(file,
//! status_flags)` (`fd_install`; KVM fds install
//! `INSTALL_O_RDWR` with `cloexec = true`), drop-to-release
//! (`put_unused_fd`), plus the one-step
//! `install_file_flags`/`install_file`. The census also missed
//! that a one-step `install_file` already existed for DRM/V4L2;
//! what was genuinely absent was the reservation/rollback
//! composition, the access mode, and a truthful `EMFILE` (it
//! collapsed to `ENOMEM`). With reserve-first ordering the
//! [`Bridge::create_fd`] rollback contract is belt-and-braces:
//! `EMFILE` is reported before dispatch creates anything, and
//! rollback only covers a failure between reserve and install.
//!
//! This module is the bridge *model* plus wiring contract; the
//! wired node is the devfs `FileOps` adapter in
//! `filesystem/src/devfs_kvm.rs` (registered in
//! `devfs/entries.rs`, visible only with a selectable backend),
//! which reserves the fd first, then calls dispatch, then
//! installs `O_RDWR | O_CLOEXEC` — destroying the VM/vCPU if
//! install fails, per the rollback contract above.

use alloc::vec::Vec;

use crate::abi::{Errno, KvmResult, KVMIO, KVM_CREATE_VCPU, KVM_CREATE_VM};

/// Linux misc-device major. `/dev/kvm` is misc minor 232
/// (`KVM_MINOR` in Linux `include/linux/miscdevice.h`;
/// `crw-rw-rw- 10, 232` on a stock system).
pub const KVM_MAJOR: u32 = 10;
pub const KVM_MINOR: u32 = 232;

/// `KVM_GET_VCPU_MMAP_SIZE` on x86: three pages — `kvm_run`,
/// the PIO data page, and the coalesced-MMIO page (Linux
/// `kvm_vcpu_mmap_size` = `PAGE_SIZE` + PIO + coalesced ring;
/// #3544's `VCPU_MMAP_SIZE` is the same 12288). Page size is
/// the host 4 KiB; a 16 KiB-page host would need this
/// revisited, which is why it is a named constant, not a
/// literal sprinkled through validation.
pub const PAGE_SIZE: usize = 4096;
pub const VCPU_MMAP_SIZE: usize = 3 * PAGE_SIZE;
/// Offset of the PIO data page inside the run area; IO exit
/// `data_offset` points here (see #3544 exit marshalling).
pub const PIO_PAGE_OFFSET: usize = PAGE_SIZE;
/// Offset of the coalesced-MMIO ring page. Coalesced MMIO is
/// not advertised (`KVM_CAP_COALESCED_MMIO` = 0); the page
/// exists in the mapping because the size is ABI-visible and
/// VMMs mmap the whole area, but nothing writes the ring yet.
pub const COALESCED_PAGE_OFFSET: usize = 2 * PAGE_SIZE;

/// The devfs node, as it will be registered in
/// `filesystem/src/devfs/entries.rs` once a backend exists.
/// Registration itself is the follow-up; the spec is pinned
/// here so the entry is one line and reviewable now.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NodeSpec {
    pub name: &'static str,
    pub major: u32,
    pub minor: u32,
    /// Permission bits. Linux registers the misc device
    /// world-rw and distros tighten it with udev; programme
    /// decision D5 (lane lean, implemented in #3544) is
    /// capability-gated open with no world-rw fallback, so
    /// the node itself is owner-only and the gate is the
    /// `KvmAccess` token, not the mode bits. If Daniel
    /// decides D5 the other way this becomes 0o666 and
    /// [`open_gate`] drops its token check — one place each.
    pub perms: u16,
}

pub const KVM_NODE: NodeSpec = NodeSpec {
    name: "kvm",
    major: KVM_MAJOR,
    minor: KVM_MINOR,
    perms: 0o600,
};

/// Which of the three Linux fd kinds a bridge file is.
/// Mirrors `host::Fd`; kept separate because the bridge also
/// tracks anon-inode naming and mmap rights per kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FdKind {
    /// Open of `/dev/kvm` itself.
    System,
    /// `KVM_CREATE_VM` result.
    Vm,
    /// `KVM_CREATE_VCPU` result. Only this kind is mmap-able
    /// (the run area) in Linux.
    Vcpu,
}

impl FdKind {
    /// `anon_inode_getfd` name; `/proc/<pid>/fd/<n>` renders
    /// `anon_inode:<name>`. Linux `virt/kvm/kvm_main.c` uses
    /// `"kvm-vm"` and `"kvm-vcpu"`. The system fd has a real
    /// path, so no anon name.
    pub fn anon_name(self) -> Option<&'static str> {
        match self {
            FdKind::System => None,
            FdKind::Vm => Some("kvm-vm"),
            FdKind::Vcpu => Some("kvm-vcpu"),
        }
    }

    pub fn mmap_able(self) -> bool {
        matches!(self, FdKind::Vcpu)
    }
}

/// Open gate (D5 lean). `backend_present` is whether any
/// VMX/SVM execution backend registered; without one the
/// node is not even visible in devfs, and a stale fd or a
/// racing unregister answers `ENODEV` rather than opening a
/// dead chardev. `access_granted` is possession of the
/// security layer's `KvmAccess` token (#3544 `host.rs`);
/// without it, `EACCES`. Order matters: absence is reported
/// before permission, matching a node that does not exist.
pub fn open_gate(backend_present: bool, access_granted: bool) -> KvmResult<FdKind> {
    if !backend_present {
        return Err(Errno::Enodev);
    }
    if !access_granted {
        return Err(Errno::Eacces);
    }
    Ok(FdKind::System)
}

/// `read`/`write` on any KVM fd. Linux `kvm_chardev_ops` and
/// the VM/vCPU file operations define no read/write, so VFS
/// answers `EINVAL`. Poll is deliberately not modelled:
/// Linux vCPU poll semantics (runnable/halted readiness) are
/// a P3 question, and inventing readiness bits now would be
/// a false claim; the bridge leaves `poll_readiness` at the
/// `FileOps` default until the run loop can answer honestly.
pub fn read_write_refusal() -> Errno {
    Errno::Einval
}

// ── Ioctl marshalling plans ──────────────────────────────────

/// How the bridge moves data for one ioctl. Derived from the
/// `_IOC` encoding (direction bits 31:30, size bits 29:16)
/// plus the three shapes the encoding cannot express:
/// fd-creating ioctls, variable-length lists, and `KVM_RUN`
/// (scalar, but blocking — the bridge must park the calling
/// thread interruptibly, not spin in `ioctl_user`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MarshalPlan {
    /// No user pointer; `arg` is a scalar (or must be 0 —
    /// dispatch checks, the bridge does not second-guess).
    Scalar,
    /// Copy `size` bytes in, dispatch, copy the same buffer
    /// back out if `copy_out` (direction `_IOWR`, or `_IOR`
    /// where the in-copy is only the header fields dispatch
    /// reads — copying the full struct in first is harmless
    /// and keeps one code path; Linux copies per-struct).
    Struct { size: usize, copy_out: bool },
    /// Header-then-entries: read the fixed header, take the
    /// entry count from it, then copy `count * entry_size`
    /// more bytes. `KVM_GET_MSRS`/`SET_MSRS` (`kvm_msrs`:
    /// nmsrs at offset 0, 8-byte header, 16-byte entries),
    /// `KVM_GET/SET_CPUID2` and `KVM_GET_SUPPORTED_CPUID`
    /// (`kvm_cpuid2`: nent at 0, 8-byte header, 40-byte
    /// entries), `KVM_SET_GSI_ROUTING` (`kvm_irq_routing`:
    /// nr at 0, 8-byte header, 48-byte entries) and the MSR
    /// index lists (nmsrs at 0, 4-byte header, 4-byte
    /// entries). The count is guest/VMM-controlled, so the
    /// bridge caps it before allocating — see
    /// [`variable_len`].
    Variable {
        header: usize,
        entry_size: usize,
        copy_out: bool,
    },
    /// Returns a new fd; dispatch yields an internal id and
    /// the bridge installs an anon-inode fd for it
    /// ([`Bridge::create_fd`]).
    CreatesFd(FdKind),
    /// `KVM_RUN`: scalar arg (must be 0), blocks in the run
    /// loop, exit state is already in the shared run area —
    /// no copy at all. A signal or forced exit ends it with
    /// `EINTR`/`KVM_EXIT_INTR` per #3544's run loop.
    Run,
}

/// Cap on variable-length ioctl entries the bridge will copy.
/// Linux bounds these per-ioctl in dispatch (e.g. MSR batch
/// limits); the bridge cap is a memory-safety bound on the
/// copy itself, set well above any real VMM's use (QEMU's
/// CPUID/MSR lists are hundreds of entries) and below
/// anything that could pressure the heap from one syscall.
pub const MAX_VARIABLE_ENTRIES: u32 = 65_536;

/// Classify one ioctl number. Unknown KVM ioctls still get a
/// plan from their encoding so dispatch can answer `EINVAL`
/// itself (Linux dispatch default); a non-KVM type byte is
/// not ours at all and answers `ENOTTY`.
pub fn marshal_plan(cmd: u32) -> KvmResult<MarshalPlan> {
    if (cmd >> 8) & 0xff != KVMIO {
        return Err(Errno::Enotty);
    }
    // Fd-creating and run ioctls are _IO-encoded (size 0) but
    // are not plain scalars.
    match cmd {
        KVM_CREATE_VM => return Ok(MarshalPlan::CreatesFd(FdKind::Vm)),
        KVM_CREATE_VCPU => return Ok(MarshalPlan::CreatesFd(FdKind::Vcpu)),
        crate::abi::KVM_RUN => return Ok(MarshalPlan::Run),
        _ => {}
    }
    // Variable-length lists, by number (nr byte). Sizes are
    // the UAPI struct sizes probe-verified in #3544's abi.rs.
    let nr = cmd & 0xff;
    let variable = match nr {
        // KVM_GET_MSR_INDEX_LIST / KVM_GET_MSR_FEATURE_INDEX_LIST
        0x02 | 0x0a => Some((4, 4, true)),
        // KVM_GET_SUPPORTED_CPUID / GET_EMULATED_CPUID /
        // SET_CPUID2 / GET_CPUID2
        0x05 | 0x09 | 0x90 | 0x91 => Some((8, 40, nr != 0x90)),
        // KVM_SET_GSI_ROUTING
        0x6a => Some((8, 48, false)),
        // KVM_GET_MSRS / KVM_SET_MSRS
        0x88 | 0x89 => Some((8, 16, nr == 0x88)),
        _ => None,
    };
    if let Some((header, entry_size, copy_out)) = variable {
        return Ok(MarshalPlan::Variable {
            header,
            entry_size,
            copy_out,
        });
    }
    let dir = cmd >> 30;
    let size = ((cmd >> 16) & 0x3fff) as usize;
    if dir == 0 || size == 0 {
        return Ok(MarshalPlan::Scalar);
    }
    // _IOW = 1 (copy in only), _IOR = 2 and _IOWR = 3 copy out.
    Ok(MarshalPlan::Struct {
        size,
        copy_out: dir & 2 != 0,
    })
}

/// Total user-buffer length for a variable ioctl once the
/// header's count is known. `count` is untrusted: over-cap
/// counts are `E2BIG` (the errno Linux MSR-list ioctls use
/// for "buffer too small, here is the needed count" — the
/// bridge refuses before copying, dispatch still owns the
/// exact per-ioctl semantics for in-cap counts), and the
/// multiplication is checked so a huge count cannot wrap
/// into a small allocation.
pub fn variable_len(header: usize, entry_size: usize, count: u32) -> KvmResult<usize> {
    if count > MAX_VARIABLE_ENTRIES {
        return Err(Errno::E2big);
    }
    (count as usize)
        .checked_mul(entry_size)
        .and_then(|entries| header.checked_add(entries))
        .ok_or(Errno::E2big)
}

/// A user pointer argument for a struct/variable ioctl must
/// be non-null; the copy itself (guarded, fault-contained)
/// is `IoctlContext::read/write`, whose failure is `EFAULT`.
/// Checking null here gives the same errno without a copy
/// attempt, and catches the common VMM bug early.
pub fn check_user_ptr(arg: u64, plan: MarshalPlan) -> KvmResult<()> {
    match plan {
        MarshalPlan::Struct { .. } | MarshalPlan::Variable { .. } if arg == 0 => Err(Errno::Efault),
        _ => Ok(()),
    }
}

// ── fd table model ───────────────────────────────────────────

/// One installed bridge fd. `generation` distinguishes a
/// reused fd number from the description it previously
/// named, so a stale bridge handle (e.g. an irqfd binding
/// recorded by fd number in #3544's `irq.rs`) can be
/// detected instead of silently aliasing a new VM. Real
/// wiring resolves eventfds through the fd table at bind
/// time and holds a reference; the generation is the model
/// of why it must.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FdSlot {
    pub kind: FdKind,
    /// Internal VM/vCPU id from dispatch (0 for system).
    pub id: u32,
    pub cloexec: bool,
    pub generation: u64,
}

/// Lowest-free-fd table, Linux `get_unused_fd` semantics.
/// The real table is `userspace/src/fd.rs`; this model pins
/// the bridge-visible rules (lowest free, cloexec recorded,
/// close frees for reuse, dup shares the description) so
/// the `install_anon_fd` hook has a fixture-checked contract
/// to implement against.
#[derive(Clone, Debug, Default)]
pub struct FdTable {
    slots: Vec<Option<FdSlot>>,
    next_generation: u64,
}

impl FdTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install `kind`/`id`, returning the lowest free fd.
    /// Fds 0/1/2 are not reserved here — the real table
    /// starts with stdio installed, so lowest-free naturally
    /// lands at 3+ in a normal process; the model starts
    /// empty and fixtures account for that.
    pub fn install(&mut self, kind: FdKind, id: u32, cloexec: bool) -> u32 {
        self.next_generation += 1;
        let slot = FdSlot {
            kind,
            id,
            cloexec,
            generation: self.next_generation,
        };
        if let Some((fd, empty)) = self.slots.iter_mut().enumerate().find(|(_, s)| s.is_none()) {
            *empty = Some(slot);
            fd as u32
        } else {
            self.slots.push(Some(slot));
            (self.slots.len() - 1) as u32
        }
    }

    pub fn get(&self, fd: u32) -> Option<FdSlot> {
        self.slots.get(fd as usize).copied().flatten()
    }

    /// Close: frees the number for reuse. Closing an
    /// uninstalled fd is `EBADF` in Linux; `Errno` has no
    /// `Ebadf` variant yet (#3544's set is dispatch-shaped),
    /// so the model returns `None` and the syscall layer —
    /// which owns EBADF — translates. Recorded here so the
    /// gap is explicit, not papered over with a wrong errno.
    pub fn close(&mut self, fd: u32) -> Option<FdSlot> {
        self.slots.get_mut(fd as usize)?.take()
    }

    /// `dup`/`F_DUPFD`: new number, same description — kind,
    /// id and generation are shared, cloexec is the dup's
    /// own (Linux: `dup` clears it, `dup3(O_CLOEXEC)` sets
    /// it; the caller passes the result).
    pub fn dup(&mut self, fd: u32, cloexec: bool) -> Option<u32> {
        let slot = self.get(fd)?;
        let copy = FdSlot { cloexec, ..slot };
        if let Some((new_fd, empty)) = self.slots.iter_mut().enumerate().find(|(_, s)| s.is_none())
        {
            *empty = Some(copy);
            Some(new_fd as u32)
        } else {
            self.slots.push(Some(copy));
            Some((self.slots.len() - 1) as u32)
        }
    }
}

// ── Run-area mmap validation ─────────────────────────────────

/// Linux `PROT_*` bits the bridge reasons about.
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
/// Linux `MAP_SHARED` / `MAP_PRIVATE` (exactly one required
/// by mmap itself; the bridge checks shared-ness).
pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;

/// Validate an mmap of a bridge fd, returning the frame
/// count `mmap_frames` must supply. Rules, from Linux
/// `kvm_vcpu_mmap` and the ABI contract:
///
/// - Only vCPU fds mmap; system/VM fds answer `ENODEV`
///   (Linux: no `mmap` in their file operations, VFS
///   `ENODEV`).
/// - Offset must be 0. The run area is one object; a
///   nonzero offset would alias the PIO/coalesced pages as
///   if they were `kvm_run`, which no VMM may do.
/// - Length must be page-multiple, nonzero, and no more
///   than `VCPU_MMAP_SIZE`. Shorter mappings (one page,
///   just `kvm_run`) are legal and used by minimal VMMs.
/// - `MAP_SHARED` is required: the kernel writes exit state
///   into the same pages the VMM reads, and the VMM writes
///   `immediate_exit`/IO data back. A private copy would
///   silently break both directions, so it is refused
///   (`EINVAL`) rather than copied — this is also why the
///   `FileOps::mmap_frames` shared-borrowed path, not the
///   private-copy fallback, is the wiring.
/// - `PROT_EXEC` is refused (`EACCES`): the run area is
///   data, and `mmap_max_prot` will cap it at RW so a later
///   `mprotect` cannot add exec either.
pub fn validate_run_mmap(
    kind: FdKind,
    offset: u64,
    len: usize,
    prot: u32,
    flags: u32,
) -> KvmResult<usize> {
    if !kind.mmap_able() {
        return Err(Errno::Enodev);
    }
    if offset != 0 || len == 0 || len % PAGE_SIZE != 0 || len > VCPU_MMAP_SIZE {
        return Err(Errno::Einval);
    }
    if flags & MAP_SHARED == 0 {
        return Err(Errno::Einval);
    }
    if prot & PROT_EXEC != 0 {
        return Err(Errno::Eacces);
    }
    Ok(len / PAGE_SIZE)
}

/// `mmap_max_prot` for the run area: RW, never exec, at any
/// offset (see [`validate_run_mmap`]).
pub fn run_mmap_max_prot() -> u32 {
    PROT_READ | PROT_WRITE
}

// ── Bridge dispatch with fd-creation rollback ────────────────

/// The bridge state machine around one dispatch call. The
/// syscall layer supplies `dispatch` (wrapping
/// `host::KvmHost::dispatch`) and `install` (the missing
/// `IoctlContext` hook, or `fd::install` from `sys_ioctl`);
/// this type owns the ordering contract:
///
/// For fd-creating ioctls, dispatch runs first and yields an
/// internal id; only then is the fd installed. If install
/// fails (fd table full — `EMFILE`/`ENFILE` in Linux, again
/// syscall-layer errnos), `rollback(id)` must destroy the
/// just-created VM/vCPU. Without rollback, a VMM that hits
/// its fd limit leaks a VM per failed `KVM_CREATE_VM` and
/// can never name it to destroy it. Linux gets this from
/// `anon_inode_getfd` failure unwinding in
/// `kvm_dev_ioctl_create_vm`; we model it explicitly.
#[derive(Debug, Default)]
pub struct Bridge {
    pub fds: FdTable,
}

impl Bridge {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run one fd-creating ioctl end to end. `dispatch`
    /// returns the internal id; `install` maps it to a real
    /// fd number or fails; on install failure `rollback`
    /// destroys the object and the install error propagates.
    /// On success the fd is also recorded in the model table
    /// (the real table is authoritative; the model is the
    /// contract fixture).
    pub fn create_fd<D, I, R>(
        &mut self,
        kind: FdKind,
        cloexec: bool,
        dispatch: D,
        install: I,
        rollback: R,
    ) -> KvmResult<u32>
    where
        D: FnOnce() -> KvmResult<u32>,
        I: FnOnce(FdKind, u32) -> KvmResult<u32>,
        R: FnOnce(u32),
    {
        let id = dispatch()?;
        match install(kind, id) {
            Ok(fd) => {
                // Record at the installer's number: pad the
                // model table so `get(fd)` agrees with the
                // real table even when stdio occupied 0..2.
                while (self.fds.slots_len()) <= fd as usize {
                    self.fds.install(FdKind::System, u32::MAX, false);
                }
                self.fds.replace(fd, kind, id, cloexec);
                Ok(fd)
            }
            Err(e) => {
                rollback(id);
                Err(e)
            }
        }
    }
}

impl FdTable {
    fn slots_len(&self) -> usize {
        self.slots.len()
    }

    fn replace(&mut self, fd: u32, kind: FdKind, id: u32, cloexec: bool) {
        self.next_generation += 1;
        if let Some(slot) = self.slots.get_mut(fd as usize) {
            *slot = Some(FdSlot {
                kind,
                id,
                cloexec,
                generation: self.next_generation,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::*;

    #[test]
    fn node_spec_is_misc_10_232() {
        assert_eq!(KVM_NODE.name, "kvm");
        assert_eq!((KVM_NODE.major, KVM_NODE.minor), (10, 232));
        assert_eq!(KVM_NODE.perms, 0o600);
    }

    #[test]
    fn open_gate_reports_absence_before_permission() {
        assert_eq!(open_gate(false, false), Err(Errno::Enodev));
        assert_eq!(open_gate(false, true), Err(Errno::Enodev));
        assert_eq!(open_gate(true, false), Err(Errno::Eacces));
        assert_eq!(open_gate(true, true), Ok(FdKind::System));
    }

    #[test]
    fn anon_names_match_linux() {
        assert_eq!(FdKind::System.anon_name(), None);
        assert_eq!(FdKind::Vm.anon_name(), Some("kvm-vm"));
        assert_eq!(FdKind::Vcpu.anon_name(), Some("kvm-vcpu"));
        assert!(FdKind::Vcpu.mmap_able());
        assert!(!FdKind::Vm.mmap_able());
    }

    #[test]
    fn marshal_plans_by_encoding() {
        assert_eq!(
            marshal_plan(KVM_CREATE_VM),
            Ok(MarshalPlan::CreatesFd(FdKind::Vm))
        );
        assert_eq!(
            marshal_plan(KVM_CREATE_VCPU),
            Ok(MarshalPlan::CreatesFd(FdKind::Vcpu))
        );
        assert_eq!(marshal_plan(KVM_RUN), Ok(MarshalPlan::Run));
        assert_eq!(marshal_plan(KVM_GET_API_VERSION), Ok(MarshalPlan::Scalar));
        assert_eq!(
            marshal_plan(KVM_SET_USER_MEMORY_REGION),
            Ok(MarshalPlan::Struct {
                size: 32,
                copy_out: false
            })
        );
        assert_eq!(
            marshal_plan(KVM_GET_REGS),
            Ok(MarshalPlan::Struct {
                size: 144,
                copy_out: true
            })
        );
        // vCPU state structs (slice 3): fixed-size plans from
        // the encoding, GET copies out, SET copies in only.
        // XSAVE is the fixed 4096-byte region — no XSAVE2
        // extra[] tail is ever copied.
        for (cmd, size, copy_out) in [
            (KVM_GET_FPU, 416, true),
            (KVM_SET_FPU, 416, false),
            (KVM_GET_DEBUGREGS, 128, true),
            (KVM_SET_DEBUGREGS, 128, false),
            (KVM_GET_XSAVE, 4096, true),
            (KVM_SET_XSAVE, 4096, false),
            (KVM_GET_XCRS, 392, true),
            (KVM_SET_XCRS, 392, false),
        ] {
            assert_eq!(
                marshal_plan(cmd),
                Ok(MarshalPlan::Struct { size, copy_out })
            );
        }
        // Non-KVM type byte is not ours.
        assert_eq!(marshal_plan(0x5401), Err(Errno::Enotty));
    }

    #[test]
    fn marshal_plans_variable_lists() {
        assert_eq!(
            marshal_plan(KVM_GET_MSRS),
            Ok(MarshalPlan::Variable {
                header: 8,
                entry_size: 16,
                copy_out: true
            })
        );
        assert_eq!(
            marshal_plan(KVM_SET_GSI_ROUTING),
            Ok(MarshalPlan::Variable {
                header: 8,
                entry_size: 48,
                copy_out: false
            })
        );
        assert_eq!(
            marshal_plan(KVM_GET_MSR_INDEX_LIST),
            Ok(MarshalPlan::Variable {
                header: 4,
                entry_size: 4,
                copy_out: true
            })
        );
        assert_eq!(variable_len(8, 16, 4), Ok(72));
        assert_eq!(
            variable_len(8, 16, MAX_VARIABLE_ENTRIES + 1),
            Err(Errno::E2big)
        );
    }

    #[test]
    fn null_user_ptr_is_efault_only_for_struct_ioctls() {
        let plan = marshal_plan(KVM_GET_REGS).unwrap();
        assert_eq!(check_user_ptr(0, plan), Err(Errno::Efault));
        assert_eq!(check_user_ptr(0x1000, plan), Ok(()));
        assert_eq!(check_user_ptr(0, MarshalPlan::Scalar), Ok(()));
    }

    #[test]
    fn fd_table_lowest_free_reuse_and_generation() {
        let mut t = FdTable::new();
        let a = t.install(FdKind::Vm, 0, true);
        let b = t.install(FdKind::Vcpu, 0, false);
        assert_eq!((a, b), (0, 1));
        let gen_a = t.get(a).unwrap().generation;
        assert!(t.close(a).is_some());
        let c = t.install(FdKind::Vm, 1, false);
        assert_eq!(c, a, "lowest free fd is reused");
        assert_ne!(t.get(c).unwrap().generation, gen_a, "but generation moves");
        assert!(t.close(99).is_none());
    }

    #[test]
    fn fd_dup_shares_description() {
        let mut t = FdTable::new();
        let a = t.install(FdKind::Vcpu, 7, true);
        let b = t.dup(a, false).unwrap();
        assert_ne!(a, b);
        assert_eq!(t.get(b).unwrap().id, 7);
        assert_eq!(t.get(b).unwrap().generation, t.get(a).unwrap().generation);
        assert!(!t.get(b).unwrap().cloexec);
        assert!(t.dup(42, false).is_none());
    }

    #[test]
    fn run_mmap_validation() {
        let rw = PROT_READ | PROT_WRITE;
        assert_eq!(
            validate_run_mmap(FdKind::Vcpu, 0, VCPU_MMAP_SIZE, rw, MAP_SHARED),
            Ok(3)
        );
        // One page (just kvm_run) is legal.
        assert_eq!(
            validate_run_mmap(FdKind::Vcpu, 0, PAGE_SIZE, rw, MAP_SHARED),
            Ok(1)
        );
        assert_eq!(
            validate_run_mmap(FdKind::Vm, 0, PAGE_SIZE, rw, MAP_SHARED),
            Err(Errno::Enodev)
        );
        assert_eq!(
            validate_run_mmap(FdKind::Vcpu, 4096, PAGE_SIZE, rw, MAP_SHARED),
            Err(Errno::Einval)
        );
        assert_eq!(
            validate_run_mmap(FdKind::Vcpu, 0, VCPU_MMAP_SIZE + PAGE_SIZE, rw, MAP_SHARED),
            Err(Errno::Einval)
        );
        assert_eq!(
            validate_run_mmap(FdKind::Vcpu, 0, PAGE_SIZE, rw, MAP_PRIVATE),
            Err(Errno::Einval)
        );
        assert_eq!(
            validate_run_mmap(FdKind::Vcpu, 0, PAGE_SIZE, rw | PROT_EXEC, MAP_SHARED),
            Err(Errno::Eacces)
        );
        assert_eq!(run_mmap_max_prot() & PROT_EXEC, 0);
    }

    #[test]
    fn create_fd_rolls_back_on_install_failure() {
        let mut bridge = Bridge::new();
        let mut rolled_back = None;
        let r = bridge.create_fd(
            FdKind::Vm,
            true,
            || Ok(5),
            |_, _| Err(Errno::Enomem),
            |id| rolled_back = Some(id),
        );
        assert_eq!(r, Err(Errno::Enomem));
        assert_eq!(rolled_back, Some(5), "orphan VM must be destroyed");
    }

    #[test]
    fn create_fd_records_installer_number() {
        let mut bridge = Bridge::new();
        // Installer lands at 3 (stdio occupied 0..2).
        let fd = bridge
            .create_fd(FdKind::Vcpu, true, || Ok(2), |_, _| Ok(3), |_| {})
            .unwrap();
        assert_eq!(fd, 3);
        let slot = bridge.fds.get(3).unwrap();
        assert_eq!((slot.kind, slot.id, slot.cloexec), (FdKind::Vcpu, 2, true));
    }

    #[test]
    fn create_fd_dispatch_failure_installs_nothing() {
        let mut bridge = Bridge::new();
        let r = bridge.create_fd(
            FdKind::Vm,
            false,
            || Err(Errno::Einval),
            |_, _| Ok(3),
            |_| panic!("no rollback without creation"),
        );
        assert_eq!(r, Err(Errno::Einval));
        assert!(bridge.fds.get(3).is_none());
    }
}
