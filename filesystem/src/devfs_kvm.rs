// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/kvm` devfs registration: the `FileOps` adapter between
//! devtmpfs/syscalls and the transport-free KVM dispatch in
//! `narf-virt` (`virt/src/host.rs`, #3544), following the bridge
//! contract modelled in `virt/src/chardev.rs` (#3552) and
//! `virt/specification/chardev-bridge.md`. Programme tracker
//! #3436. Hardware untested; no guest has run through this node.
//!
//! What is wired here:
//!
//! - The node itself: misc 10:232, mode 0o600, registered in
//!   `devfs/entries.rs` and visible only when a vendor backend
//!   is selectable (`select_backend` over the SVM/VMX capability
//!   snapshots, #3551). No backend, no node — absence is the
//!   honest `CONFIG_KVM=n` answer, not an `ENOSYS` stub node.
//! - Capability-gated open (programme decision D5, lane lean):
//!   absence answers `ENODEV` before permission answers
//!   `EACCES`, per `chardev::open_gate`. The token is
//!   `CAP_SYS_ADMIN` in the initial user namespace, asked
//!   through the filesystem layer's `caller_capable` hook
//!   (fail-closed when uninstalled). If Daniel decides D5 the
//!   other way, this gate and the node mode are the two places
//!   that change.
//! - Ioctl marshalling per `chardev::marshal_plan`: scalar,
//!   struct copy-in/out, variable-length header-then-entries
//!   (count capped before allocation), fd-creating, and
//!   `KVM_RUN`. `KVM_CREATE_VM`/`KVM_CREATE_VCPU` reserve the
//!   descriptor first (`IoctlContext::reserve_fd`, Linux
//!   `get_unused_fd_flags`), so a full fd table answers
//!   `EMFILE` (`FsError::TooManyOpenFiles`) before dispatch
//!   creates anything; the new anon-inode fd
//!   (`kvm-vm`/`kvm-vcpu`) is then published at the reserved
//!   number with `INSTALL_O_RDWR` + `O_CLOEXEC` (Linux
//!   `anon_inode_getfd`). The modelled rollback covers the
//!   reserve-to-install window: if install fails, the
//!   just-created VM/vCPU is destroyed, so no orphan VM
//!   leaks behind a failed ioctl.
//! - `read`/`write` refuse with `EINVAL` (Linux defines
//!   neither on any KVM fd); run-area mmap validation and the
//!   RW-never-exec `mmap_max_prot` cap follow the model.
//!
//! Honest seams that remain, by design:
//!
//! - `KVM_RUN` dispatch still reaches the `NoBackend`
//!   execution stub (`ENOSYS` + `FAIL_ENTRY` image) until the
//!   KVM_RUN wiring lane installs a vendor `VcpuBackend`. It
//!   also runs under the global host lock below, which is
//!   only sound while dispatch cannot block; that lane must
//!   move to per-VM locking (or drop the lock around entry)
//!   before a real run loop parks here.
//! - `KVM_SET_USER_MEMORY_REGION` answers `ENOSYS`: dispatch
//!   uses `NoPinValidator` until the pin path holds real pins
//!   (`PinToken` carries no pin yet, so succeeding would be a
//!   false assertion to the EPT/NPT builder).
//! - Run-area `mmap_frames` answers `ENODEV` until the vCPU
//!   run area is frame-backed; returning `Unsupported` would
//!   fall through to the generic file-copy mmap and silently
//!   break exit-state sharing, so the refusal is explicit.
//!   Validation still runs first, so malformed mappings get
//!   their modelled errno, not `ENODEV`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(all(target_arch = "x86_64", not(test)))]
use core::sync::atomic::{AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_virt::abi::{get_u32, Errno};
use narf_virt::chardev::{
    check_user_ptr, marshal_plan, open_gate, run_mmap_max_prot, validate_run_mmap, variable_len,
    FdKind, MarshalPlan, KVM_NODE,
};
use narf_virt::host::{Fd as HostFd, KvmHost};

use crate::{
    caller_capable, FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat, INSTALL_O_RDWR,
};

/// Linux `CAP_SYS_ADMIN` (`include/linux/capability.h`), the
/// D5 access token for opening `/dev/kvm`. See module docs.
const CAP_SYS_ADMIN: u32 = 21;

/// Backend-presence cache: 0 = unprobed, 1 = selectable,
/// 2 = absent. Capability snapshots do not change after boot
/// (firmware locks are reset-scoped), so probe once.
#[cfg(all(target_arch = "x86_64", not(test)))]
static BACKEND_PRESENT: AtomicU8 = AtomicU8::new(0);

/// Whether a VMX/SVM execution backend is selectable on this
/// CPU — the devfs `visible` predicate and the first half of
/// the open gate. aarch64 has no backend yet (EL2 is a later
/// programme), and unit tests never probe: `caps()` reads
/// MSRs, which is a kernel-context operation, so the test
/// build answers absent rather than faulting in ring 3.
pub fn backend_present() -> bool {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        match BACKEND_PRESENT.load(Ordering::Acquire) {
            1 => true,
            2 => false,
            _ => {
                use narf_arch::x86_64::{kvm_backend::select_backend, svm, vmx};
                let present = select_backend(Some(&svm::caps()), Some(&vmx::caps())).is_ok();
                BACKEND_PRESENT.store(if present { 1 } else { 2 }, Ordering::Release);
                present
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(test))))]
    {
        false
    }
}

/// The one KVM host behind the node. Lazily constructed on
/// first ioctl (lazy-use rule: nothing allocates at boot or
/// at node registration). The lock is held only across
/// dispatch itself — never across user copies or fd install,
/// which take their own locks in the syscall layer.
static KVM_HOST: IrqSafeSpinLock<Option<KvmHost>> = IrqSafeSpinLock::new(None);

fn with_host<R>(host: &IrqSafeSpinLock<Option<KvmHost>>, f: impl FnOnce(&mut KvmHost) -> R) -> R {
    let mut guard = host.lock();
    f(guard.get_or_insert_with(KvmHost::new))
}

/// `narf-virt` errno to the filesystem layer's error, 1:1 by
/// Linux errno value (see the `FsError` variant docs).
fn map_errno(errno: Errno) -> FsError {
    match errno {
        Errno::Eperm => FsError::OperationNotPermitted,
        Errno::Eintr => FsError::Interrupted,
        // No plain-EIO FsError exists; RemoteIo (EREMOTEIO)
        // is the closest device-failure shape. Dispatch does
        // not return Eio today, so this arm is unreachable
        // until a backend reports hardware failure.
        Errno::Eio => FsError::RemoteIo,
        Errno::E2big => FsError::ArgumentListTooLong,
        Errno::Enomem => FsError::OutOfMemory,
        Errno::Eacces => FsError::PermissionDenied,
        Errno::Efault => FsError::BadAddress,
        Errno::Eexist => FsError::AlreadyExists,
        Errno::Enodev => FsError::NoDevice,
        Errno::Einval => FsError::InvalidData,
        Errno::Enotty => FsError::NotATty,
        Errno::Enospc => FsError::NoSpace,
        Errno::Enosys => FsError::NotImplemented,
    }
}

/// One open KVM file description: the system node, a VM, or a
/// vCPU. The IDs name objects in the global [`KvmHost`]; the
/// fd itself is the only handle a VMM gets, exactly as in
/// Linux where the anon-inode fd owns the reference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KvmFile {
    kind: FdKind,
    vm: u32,
    vcpu: u32,
}

impl KvmFile {
    /// The `/dev/kvm` node as lookup returns it. Opening it
    /// goes through the gate in `open_instance_checked`; the
    /// node object itself answers stat/rdev for path walks.
    pub fn system() -> Self {
        Self {
            kind: FdKind::System,
            vm: 0,
            vcpu: 0,
        }
    }

    fn vm(id: u32) -> Self {
        Self {
            kind: FdKind::Vm,
            vm: id,
            vcpu: 0,
        }
    }

    fn vcpu(vm: u32, id: u32) -> Self {
        Self {
            kind: FdKind::Vcpu,
            vm,
            vcpu: id,
        }
    }

    fn host_fd(self) -> HostFd {
        match self.kind {
            FdKind::System => HostFd::System,
            FdKind::Vm => HostFd::Vm(self.vm),
            FdKind::Vcpu => HostFd::Vcpu {
                vm: self.vm,
                vcpu: self.vcpu,
            },
        }
    }

    /// Synchronous ioctl body; `ioctl_user` boxes it. Split
    /// out (with the host lock as a parameter) so fixtures can
    /// drive marshalling against an isolated host.
    fn dispatch_ioctl(
        self,
        host: &IrqSafeSpinLock<Option<KvmHost>>,
        cmd: u32,
        arg: u64,
        context: &dyn IoctlContext,
    ) -> Result<u64, FsError> {
        let plan = marshal_plan(cmd).map_err(map_errno)?;
        check_user_ptr(arg, plan).map_err(map_errno)?;
        match plan {
            MarshalPlan::CreatesFd(new_kind) => {
                // Reserve first (Linux `get_unused_fd_flags`
                // before `kvm_create_vm`): a full fd table is
                // EMFILE with nothing created. Dropping the
                // reservation on any error below is
                // `put_unused_fd`.
                let reservation = context.reserve_fd(true)?;
                let destroy = |host: &IrqSafeSpinLock<Option<KvmHost>>, id: u32| {
                    with_host(host, |h| match new_kind {
                        FdKind::Vm => h.destroy_vm(id),
                        FdKind::Vcpu => h.destroy_vcpu(self.vm, id),
                        FdKind::System => false,
                    });
                };
                let id = with_host(host, |h| h.dispatch(self.host_fd(), cmd, arg, None))
                    .map_err(map_errno)?;
                let id = u32::try_from(id).map_err(|_| FsError::InvalidData)?;
                let file = match new_kind {
                    FdKind::Vm => KvmFile::vm(id),
                    FdKind::Vcpu => KvmFile::vcpu(self.vm, id),
                    // marshal_plan only creates VM/vCPU fds.
                    FdKind::System => {
                        destroy(host, id);
                        return Err(FsError::InvalidData);
                    }
                };
                // Linux installs both anon fds O_RDWR|O_CLOEXEC
                // (`anon_inode_getfd`); cloexec was captured at
                // reserve time.
                match reservation.install(Arc::new(file), INSTALL_O_RDWR) {
                    Ok(fd) => u64::try_from(fd).map_err(|_| FsError::InvalidData),
                    Err(error) => {
                        // Rollback contract (#3552): a failed
                        // install destroys the object, so the
                        // VMM's fd limit cannot leak VMs it
                        // can never name.
                        destroy(host, id);
                        Err(error)
                    }
                }
            }
            MarshalPlan::Scalar | MarshalPlan::Run => {
                let result = with_host(host, |h| h.dispatch(self.host_fd(), cmd, arg, None))
                    .map_err(map_errno)?;
                u64::try_from(result).map_err(|_| FsError::InvalidData)
            }
            MarshalPlan::Struct { size, copy_out } => {
                let mut buf = alloc::vec![0u8; size];
                context.read(arg, &mut buf)?;
                let result = with_host(host, |h| {
                    h.dispatch(self.host_fd(), cmd, arg, Some(&mut buf))
                });
                if copy_out {
                    // Copy out even on dispatch error: the
                    // E2BIG list ioctls report the needed count
                    // in the header they just wrote.
                    context.write(arg, &buf)?;
                }
                let result = result.map_err(map_errno)?;
                u64::try_from(result).map_err(|_| FsError::InvalidData)
            }
            MarshalPlan::Variable {
                header,
                entry_size,
                copy_out,
            } => {
                let mut head = alloc::vec![0u8; header];
                context.read(arg, &mut head)?;
                // Every variable KVM struct carries its count
                // as the first u32 (chardev bridge spec).
                let count = get_u32(&head, 0);
                let total = variable_len(header, entry_size, count).map_err(map_errno)?;
                let mut buf = alloc::vec![0u8; total];
                buf[..header].copy_from_slice(&head);
                if total > header {
                    let entries_addr = arg.checked_add(header as u64).ok_or(FsError::BadAddress)?;
                    context.read(entries_addr, &mut buf[header..])?;
                }
                let result = with_host(host, |h| {
                    h.dispatch(self.host_fd(), cmd, arg, Some(&mut buf))
                });
                if copy_out {
                    context.write(arg, &buf)?;
                }
                let result = result.map_err(map_errno)?;
                u64::try_from(result).map_err(|_| FsError::InvalidData)
            }
        }
    }
}

impl FileOps for KvmFile {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Linux defines no read on any KVM fd: EINVAL.
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: KVM_NODE.perms,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        match self.kind {
            FdKind::System => crate::devfs::linux_makedev(KVM_NODE.major, KVM_NODE.minor),
            // Anon-inode fds have no device number.
            FdKind::Vm | FdKind::Vcpu => 0,
        }
    }

    fn ino(&self) -> u64 {
        match self.kind {
            FdKind::System => crate::devfs::char_device_inode(self.rdev()),
            FdKind::Vm | FdKind::Vcpu => 0,
        }
    }

    fn anon_name(&self) -> Option<&'static str> {
        self.kind.anon_name()
    }

    fn open_instance_checked(&self, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        // Only the system node is opened by path; VM/vCPU fds
        // come from ioctls and are never re-opened.
        if self.kind != FdKind::System {
            return Ok(None);
        }
        open_gate(backend_present(), caller_capable(CAP_SYS_ADMIN)).map_err(map_errno)?;
        Ok(Some(Arc::new(KvmFile::system())))
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        let file = *self;
        Box::pin(async move { file.dispatch_ioctl(&KVM_HOST, cmd, arg, context) })
    }

    fn validate_mmap(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        validate_run_mmap(self.kind, offset, len, prot, flags)
            .map(|_frames| prot)
            .map_err(map_errno)
    }

    fn mmap_max_prot(&self, _offset: u64) -> u32 {
        run_mmap_max_prot()
    }

    fn mmap_frames(&self, _offset: u64, _len: usize) -> Result<Vec<u64>, FsError> {
        // Explicit ENODEV until the run area is frame-backed;
        // see module docs. Validation already ran, so a
        // well-formed mapping reaches here and fails honestly
        // instead of aliasing a private copy.
        Err(FsError::NoDevice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use narf_virt::abi::{
        KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_GET_API_VERSION, KVM_GET_MSR_INDEX_LIST, KVM_GET_REGS,
        KVM_RUN,
    };
    use narf_virt::chardev::{
        MAP_PRIVATE, MAP_SHARED, PAGE_SIZE, PROT_EXEC, PROT_READ, PROT_WRITE,
    };

    /// Fake user memory + fd reservation for marshalling
    /// fixtures. `user` is the byte window at `arg` base 0.
    /// `installed` records `(anon_name, cloexec, status_flags)`
    /// per published fd.
    struct TestContext {
        user: IrqSafeSpinLock<Vec<u8>>,
        reserve_fails: bool,
        install_fails: bool,
        installed: Arc<IrqSafeSpinLock<Vec<(Option<&'static str>, bool, u32)>>>,
    }

    impl TestContext {
        fn new(user_len: usize, install_fails: bool) -> Self {
            Self {
                user: IrqSafeSpinLock::new(alloc::vec![0u8; user_len]),
                reserve_fails: false,
                install_fails,
                installed: Arc::new(IrqSafeSpinLock::new(Vec::new())),
            }
        }

        fn reserve_fails(user_len: usize) -> Self {
            Self {
                reserve_fails: true,
                ..Self::new(user_len, false)
            }
        }
    }

    struct TestReserved {
        cloexec: bool,
        install_fails: bool,
        installed: Arc<IrqSafeSpinLock<Vec<(Option<&'static str>, bool, u32)>>>,
    }

    impl core::fmt::Debug for TestReserved {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("TestReserved")
                .field("cloexec", &self.cloexec)
                .finish()
        }
    }

    impl crate::ReservedFd for TestReserved {
        fn fd(&self) -> i32 {
            42
        }

        fn install(
            self: Box<Self>,
            file: Arc<dyn FileOps>,
            status_flags: u32,
        ) -> Result<i32, FsError> {
            if self.install_fails {
                return Err(FsError::OutOfMemory);
            }
            self.installed
                .lock()
                .push((file.anon_name(), self.cloexec, status_flags));
            Ok(42)
        }
    }

    impl IoctlContext for TestContext {
        fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
            let user = self.user.lock();
            let start = usize::try_from(address).map_err(|_| FsError::BadAddress)?;
            let end = start
                .checked_add(destination.len())
                .ok_or(FsError::BadAddress)?;
            let source = user.get(start..end).ok_or(FsError::BadAddress)?;
            destination.copy_from_slice(source);
            Ok(())
        }

        fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
            let mut user = self.user.lock();
            let start = usize::try_from(address).map_err(|_| FsError::BadAddress)?;
            let end = start.checked_add(source.len()).ok_or(FsError::BadAddress)?;
            let destination = user.get_mut(start..end).ok_or(FsError::BadAddress)?;
            destination.copy_from_slice(source);
            Ok(())
        }

        fn nonblocking(&self) -> bool {
            false
        }

        fn reserve_fd(&self, cloexec: bool) -> Result<Box<dyn crate::ReservedFd>, FsError> {
            if self.reserve_fails {
                return Err(FsError::TooManyOpenFiles);
            }
            Ok(Box::new(TestReserved {
                cloexec,
                install_fails: self.install_fails,
                installed: Arc::clone(&self.installed),
            }))
        }
    }

    fn isolated_host() -> IrqSafeSpinLock<Option<KvmHost>> {
        IrqSafeSpinLock::new(None)
    }

    #[test]
    fn errno_mapping_is_one_to_one() {
        assert_eq!(map_errno(Errno::Eperm), FsError::OperationNotPermitted);
        assert_eq!(map_errno(Errno::Eintr), FsError::Interrupted);
        assert_eq!(map_errno(Errno::E2big), FsError::ArgumentListTooLong);
        assert_eq!(map_errno(Errno::Enomem), FsError::OutOfMemory);
        assert_eq!(map_errno(Errno::Eacces), FsError::PermissionDenied);
        assert_eq!(map_errno(Errno::Efault), FsError::BadAddress);
        assert_eq!(map_errno(Errno::Eexist), FsError::AlreadyExists);
        assert_eq!(map_errno(Errno::Enodev), FsError::NoDevice);
        assert_eq!(map_errno(Errno::Einval), FsError::InvalidData);
        assert_eq!(map_errno(Errno::Enotty), FsError::NotATty);
        assert_eq!(map_errno(Errno::Enospc), FsError::NoSpace);
        assert_eq!(map_errno(Errno::Enosys), FsError::NotImplemented);
    }

    #[test]
    fn node_identity_is_misc_10_232_owner_only() {
        let node = KvmFile::system();
        assert_eq!(node.rdev(), crate::devfs::linux_makedev(10, 232));
        assert_eq!(node.stat().mode.perms, 0o600);
        assert_eq!(node.stat().mode.file_type, FileType::Special);
        assert_eq!(node.anon_name(), None);
        assert_eq!(KvmFile::vm(0).anon_name(), Some("kvm-vm"));
        assert_eq!(KvmFile::vcpu(0, 0).anon_name(), Some("kvm-vcpu"));
        assert_eq!(KvmFile::vm(0).rdev(), 0);
    }

    #[test]
    fn open_gate_absent_backend_is_enodev() {
        // Unit tests never probe hardware (see
        // `backend_present`), so absence is reported first,
        // before any capability answer.
        assert!(!backend_present());
        assert!(matches!(
            KvmFile::system().open_instance_checked(true),
            Err(FsError::NoDevice)
        ));
    }

    #[test]
    fn run_mmap_validation_delegates_to_model() {
        let rw = PROT_READ | PROT_WRITE;
        let vcpu = KvmFile::vcpu(0, 0);
        assert_eq!(vcpu.validate_mmap(0, PAGE_SIZE, rw, MAP_SHARED), Ok(rw));
        assert_eq!(
            vcpu.validate_mmap(0, PAGE_SIZE, rw, MAP_PRIVATE),
            Err(FsError::InvalidData)
        );
        assert_eq!(
            vcpu.validate_mmap(0, PAGE_SIZE, rw | PROT_EXEC, MAP_SHARED),
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            KvmFile::system().validate_mmap(0, PAGE_SIZE, rw, MAP_SHARED),
            Err(FsError::NoDevice)
        );
        assert_eq!(vcpu.mmap_max_prot(0) & PROT_EXEC, 0);
        // Frame backing is the KVM_RUN lane seam: explicit
        // ENODEV, never a silent private copy.
        assert_eq!(vcpu.mmap_frames(0, PAGE_SIZE), Err(FsError::NoDevice));
    }

    #[test]
    fn scalar_and_fd_creating_ioctls_marshal() {
        let host = isolated_host();
        let ctx = TestContext::new(4096, false);
        let system = KvmFile::system();
        assert_eq!(
            system.dispatch_ioctl(&host, KVM_GET_API_VERSION, 0, &ctx),
            Ok(12)
        );
        // CREATE_VM installs a kvm-vm anon fd and returns its
        // number, not the internal VM id.
        assert_eq!(system.dispatch_ioctl(&host, KVM_CREATE_VM, 0, &ctx), Ok(42));
        // Reserve-first install: O_CLOEXEC captured at reserve,
        // O_RDWR status flags at install (Linux anon-inode fd).
        assert_eq!(
            *ctx.installed.lock(),
            alloc::vec![(Some("kvm-vm"), true, INSTALL_O_RDWR)]
        );
        // The VM is id 0 in a fresh host; CREATE_VCPU on it
        // installs kvm-vcpu, and RUN is honest ENOSYS with no
        // execution backend wired.
        let vm = KvmFile::vm(0);
        assert_eq!(vm.dispatch_ioctl(&host, KVM_CREATE_VCPU, 0, &ctx), Ok(42));
        assert_eq!(
            KvmFile::vcpu(0, 0).dispatch_ioctl(&host, KVM_RUN, 0, &ctx),
            Err(FsError::NotImplemented)
        );
        // Wrong kind and unknown ioctl keep dispatch errnos.
        assert_eq!(
            system.dispatch_ioctl(&host, KVM_CREATE_VCPU, 0, &ctx),
            Err(FsError::InvalidData)
        );
        assert_eq!(
            system.dispatch_ioctl(&host, 0xAEFF, 0, &ctx),
            Err(FsError::NotATty)
        );
    }

    #[test]
    fn fd_install_failure_rolls_back_vm() {
        let host = isolated_host();
        let ctx = TestContext::new(4096, true);
        assert_eq!(
            KvmFile::system().dispatch_ioctl(&host, KVM_CREATE_VM, 0, &ctx),
            Err(FsError::OutOfMemory)
        );
        // The created VM (id 0) was destroyed: naming it now
        // is the dispatch layer's unknown-VM EINVAL.
        let ok_ctx = TestContext::new(4096, false);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&host, KVM_CREATE_VCPU, 0, &ok_ctx),
            Err(FsError::InvalidData)
        );
    }

    #[test]
    fn fd_reserve_failure_is_emfile_and_creates_nothing() {
        let host = isolated_host();
        let ctx = TestContext::reserve_fails(4096);
        // EMFILE is reported before dispatch: no VM exists
        // afterwards, so naming VM id 0 is unknown-VM EINVAL
        // and nothing was installed.
        assert_eq!(
            KvmFile::system().dispatch_ioctl(&host, KVM_CREATE_VM, 0, &ctx),
            Err(FsError::TooManyOpenFiles)
        );
        assert!(ctx.installed.lock().is_empty());
        let ok_ctx = TestContext::new(4096, false);
        assert_eq!(
            KvmFile::vm(0).dispatch_ioctl(&host, KVM_CREATE_VCPU, 0, &ok_ctx),
            Err(FsError::InvalidData)
        );
    }

    #[test]
    fn struct_and_variable_ioctls_copy_through() {
        let host = isolated_host();
        let ctx = TestContext::new(4096, false);
        let system = KvmFile::system();
        system
            .dispatch_ioctl(&host, KVM_CREATE_VM, 0, &ctx)
            .unwrap();
        KvmFile::vm(0)
            .dispatch_ioctl(&host, KVM_CREATE_VCPU, 0, &ctx)
            .unwrap();
        // GET_REGS: struct copy-out lands in user memory
        // (arg is an offset into the fixture window; 0 would
        // be the null pointer the bridge refuses).
        assert_eq!(
            KvmFile::vcpu(0, 0).dispatch_ioctl(&host, KVM_GET_REGS, 16, &ctx),
            Ok(0)
        );
        assert_eq!(
            KvmFile::vcpu(0, 0).dispatch_ioctl(&host, KVM_GET_REGS, 0, &ctx),
            Err(FsError::BadAddress)
        );
        // Dispatch at an out-of-window address faults.
        assert_eq!(
            KvmFile::vcpu(0, 0).dispatch_ioctl(&host, KVM_GET_REGS, 8192, &ctx),
            Err(FsError::BadAddress)
        );
        // Variable list with zero capacity: E2BIG, and the
        // needed count is copied back in the header.
        assert_eq!(
            system.dispatch_ioctl(&host, KVM_GET_MSR_INDEX_LIST, 512, &ctx),
            Err(FsError::ArgumentListTooLong)
        );
        let needed = get_u32(&ctx.user.lock(), 512);
        assert!(needed > 0);
    }
}
