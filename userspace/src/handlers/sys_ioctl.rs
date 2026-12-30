// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;
use alloc::boxed::Box;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

/// A device driver's `mmgrab` of an ioctl caller's address space
/// ([`narf_filesystem::IoctlContext::remote_mm`]). The `Arc` keeps the
/// address-space object (`mm_count`); each use takes a user reference
/// (`mmget_not_zero`) first, so nothing is pinned or watched once the
/// address space has started `exit_mmap`.
#[derive(Debug)]
struct GrabbedMm(Arc<narf_memory::AddressSpace>);

impl narf_filesystem::RemoteMm for GrabbedMm {
    /// `get_user_pages_remote` under the contract of the syscall-context
    /// [`narf_filesystem::IoctlContext::pin_user_pages`]: each page is faulted
    /// in through the remote demand path (`access_remote`, a one-byte read
    /// that never forces), its COW copy resolved, then pinned. All-or-nothing.
    fn pin_user_pages(
        &self,
        address: u64,
        pages: u64,
        writable: bool,
    ) -> Result<Vec<narf_memory::address_space::UserPagePin>, narf_filesystem::FsError> {
        use narf_filesystem::FsError;
        use narf_memory::{address_space::RegionPerms, RemoteAccess, RemoteBuf};
        let len = pages.checked_mul(4096).ok_or(FsError::BadAddress)?;
        if address % 4096 != 0 {
            return Err(FsError::InvalidData);
        }
        address.checked_add(len).ok_or(FsError::BadAddress)?;
        let mm = self.0.mmget_not_zero().ok_or(FsError::BadAddress)?;
        let mut pins = Vec::new();
        pins.try_reserve_exact(pages as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        for page in 0..pages {
            let va = address + page * 4096;
            validate_user_range(va, 4096).map_err(|_| FsError::BadAddress)?;
            let at = narf_memory::VirtAddr::new(va);
            let (perms, phys) = mm.page_backing(at).ok_or(FsError::BadAddress)?;
            if !perms.contains(RegionPerms::READ) {
                return Err(FsError::BadAddress);
            }
            if writable && !perms.contains(RegionPerms::WRITE) {
                return Err(FsError::OperationNotPermitted);
            }
            if phys.raw() == 0 {
                let access = RemoteAccess {
                    write: false,
                    force: false,
                    expand_stack: None,
                };
                // SAFETY: `mm` is a user reference, so the address space and
                // its root stay live and `exit_mmap` cannot start; the demand
                // path is safe against the owner running on another CPU.
                if unsafe { mm.access_remote(va, RemoteBuf::Read(&mut [0]), access) } != 1 {
                    return Err(FsError::BadAddress);
                }
            }
            let pin = if writable {
                // SAFETY: as above; the identity map and COW tables are live.
                unsafe { mm.pin_user_page_for_write(at) }
            } else {
                mm.pin_user_page(at)
            };
            pins.push(pin.ok_or(FsError::BadAddress)?);
        }
        Ok(pins)
    }

    fn mmu_interval_notifier(
        &self,
        address: u64,
        length: u64,
        ops: Arc<dyn narf_memory::mmu_notifier::MmuIntervalNotifierOps>,
    ) -> Result<narf_memory::mmu_notifier::MmuIntervalNotifier, narf_filesystem::FsError> {
        use narf_filesystem::FsError;
        use narf_memory::mmu_notifier::{MmuIntervalNotifier, MmuNotifierError};
        let mm = self.0.mmget_not_zero().ok_or(FsError::BadAddress)?;
        MmuIntervalNotifier::insert(&mm, address, length, ops).map_err(|error| match error {
            MmuNotifierError::InvalidRange => FsError::BadAddress,
            MmuNotifierError::OutOfMemory => FsError::OutOfMemory,
        })
    }

    fn identity(&self) -> u64 {
        self.0.identity()
    }
}

/// A descriptor reserved for a driver ioctl
/// ([`narf_filesystem::IoctlContext::reserve_fd`]): Linux
/// `get_unused_fd_flags` held across object creation, published by
/// [`narf_filesystem::ReservedFd::install`] (`fd_install`), released
/// by dropping (`put_unused_fd`). `cloexec` is captured at reserve
/// time, as `alloc_fd` records it in the fdtable's close-on-exec
/// bitmap before the file exists.
struct ReservedDeviceFd {
    reservation: fd::FdReservation,
    cloexec: bool,
}

impl core::fmt::Debug for ReservedDeviceFd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReservedDeviceFd")
            .field("fd", &self.reservation.fd())
            .field("cloexec", &self.cloexec)
            .finish()
    }
}

impl narf_filesystem::ReservedFd for ReservedDeviceFd {
    fn fd(&self) -> i32 {
        self.reservation.fd() as i32
    }

    fn install(
        self: Box<Self>,
        file: TcbArc<dyn narf_filesystem::FileOps>,
        status_flags: u32,
    ) -> Result<i32, narf_filesystem::FsError> {
        narf_filesystem::validate_install_status_flags(status_flags)?;
        let flags = if self.cloexec { fd::FD_CLOEXEC } else { 0 };
        self.reservation
            .install(fd::FdEntry {
                ops: file,
                offset: 0,
                flags,
                status_flags,
            })
            .map(|n| n as i32)
            // The reservation was ours and the slot unpublished, so a
            // refusal here means the table went away under us; there
            // is no descriptor to report and nothing was installed.
            .ok_or(narf_filesystem::FsError::TooManyOpenFiles)
    }
}

/// A network namespace as a device file keeps it
/// ([`narf_filesystem::IoctlContext::net_ns`]).
#[derive(Debug)]
struct CallerNetNs {
    /// `None` is the initial network namespace.
    #[cfg(feature = "container")]
    ns: Option<Arc<crate::namespaces::NetNamespace>>,
}

impl narf_filesystem::NetNs for CallerNetNs {
    fn id(&self) -> u64 {
        #[cfg(feature = "container")]
        if let Some(ns) = &self.ns {
            return ns.id();
        }
        0
    }

    fn capable(&self, cap: u32) -> bool {
        let task = current_task_id();
        #[cfg(feature = "container")]
        if let Some(ns) = &self.ns {
            return task_ns_capable(task, &ns.owner_user_ns(), cap);
        }
        task_capable(task, cap)
    }
}

/// The live network namespace that the network stack calls `id`, which is 0 for
/// the initial one.
#[cfg(feature = "container")]
fn net_ns_of_stack(id: u64) -> Option<Arc<crate::namespaces::NetNamespace>> {
    if id == 0 {
        return Some(crate::namespaces::initial_net_ns().clone());
    }
    let live = crate::namespaces::ns_tree_lookup_object(id)?;
    live.object.into_any_arc().downcast().ok()
}

pub(super) struct DeviceIoctlContext {
    nonblocking: bool,
    /// The call came through an entry point of the i386 ABI.
    compat: bool,
    /// The descriptor's access mode allows writing (`FMODE_WRITE`).
    writable: bool,
    /// The mount that the descriptor was opened on takes no changes.
    mount_read_only: bool,
    /// Non-zero once the driver asked for an interruptible restart
    /// ([`narf_filesystem::IoctlContext::restart_after`]): the
    /// `CLOCK_MONOTONIC` re-poll deadline of the park.
    restart_deadline_ns: core::sync::atomic::AtomicU64,
    restart_hint: narf_lib::sync::IrqSafeSpinLock<Option<narf_filesystem::FsFuture<'static, bool>>>,
}

/// `fget` for the calling task, which does not hand out an `O_PATH` file.
pub(super) fn fget(number: i32) -> Result<narf_filesystem::OpenedFile, narf_filesystem::FsError> {
    crate::fd::with_table(current_task_id(), |t| {
        let flags = t.status_flags(number as u32)?;
        let entry = t.get(number as u32)?;
        (flags & crate::fd::O_PATH == 0).then(|| narf_filesystem::OpenedFile {
            file: entry.ops.clone(),
            writable: crate::fd::opened_for_writing(flags),
            description: t.description(number as u32).map(|file| file as _),
        })
    })
    .flatten()
    .ok_or(narf_filesystem::FsError::BadFd)
}

impl DeviceIoctlContext {
    /// For the caller's file with the status flags `status_flags`.
    pub(super) fn new(status_flags: u32) -> Self {
        Self {
            nonblocking: status_flags & crate::fd::O_NONBLOCK != 0,
            compat: false,
            writable: crate::fd::opened_for_writing(status_flags),
            mount_read_only: false,
            restart_deadline_ns: core::sync::atomic::AtomicU64::new(0),
            restart_hint: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

impl narf_filesystem::IoctlContext for DeviceIoctlContext {
    fn want_write(&self) -> Result<(), narf_filesystem::FsError> {
        if self.mount_read_only {
            return Err(narf_filesystem::FsError::ReadOnly);
        }
        Ok(())
    }
    fn read_u64_acquire(&self, address: u64) -> Result<u64, narf_filesystem::FsError> {
        validate_user_range(address, 8).map_err(|_| narf_filesystem::FsError::BadAddress)?;
        if address & 7 != 0 {
            return Err(narf_filesystem::FsError::InvalidData);
        }
        // SAFETY: validated user range, active syscall address space, guarded
        // aligned access survives faults and concurrent unmaps.
        unsafe { narf_arch::access_user_u64_guarded(address as *mut u64, None) }
            .map_err(|_| narf_filesystem::FsError::BadAddress)
    }
    fn write_u64_release(&self, address: u64, value: u64) -> Result<(), narf_filesystem::FsError> {
        validate_user_range(address, 8).map_err(|_| narf_filesystem::FsError::BadAddress)?;
        if address & 7 != 0 {
            return Err(narf_filesystem::FsError::InvalidData);
        }
        // SAFETY: same validated, fault-contained syscall contract as the load.
        unsafe { narf_arch::access_user_u64_guarded(address as *mut u64, Some(value)) }
            .map(|_| ())
            .map_err(|_| narf_filesystem::FsError::BadAddress)
    }
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), narf_filesystem::FsError> {
        // SAFETY: this context is used only inside the calling syscall while
        // its address space is active. The helper validates and guards faults.
        unsafe { copy_from_user(destination, address) }
            .map_err(|_| narf_filesystem::FsError::BadAddress)
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), narf_filesystem::FsError> {
        // SAFETY: same syscall/address-space contract as read; racing unmaps
        // are caught by the guarded copy rather than faulting the kernel.
        unsafe { copy_to_user(address, source) }.map_err(|_| narf_filesystem::FsError::BadAddress)
    }

    fn pin_user_pages(
        &self,
        address: u64,
        pages: u64,
        writable: bool,
    ) -> Result<Vec<narf_memory::address_space::UserPagePin>, narf_filesystem::FsError> {
        use narf_filesystem::FsError;
        use narf_memory::address_space::RegionPerms;
        let len = pages.checked_mul(4096).ok_or(FsError::BadAddress)?;
        if address % 4096 != 0 {
            return Err(FsError::InvalidData);
        }
        address.checked_add(len).ok_or(FsError::BadAddress)?;
        let space = current_address_space().ok_or(FsError::BadAddress)?;
        let mut pins = Vec::new();
        pins.try_reserve_exact(pages as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        for page in 0..pages {
            let va = address + page * 4096;
            // Per page: MAX_USER_COPY bounds copies, not pinned ranges.
            validate_user_range(va, 4096).map_err(|_| FsError::BadAddress)?;
            let at = narf_memory::VirtAddr::new(va);
            let region = space.mapping_at(at).ok_or(FsError::BadAddress)?;
            if !region.perms.contains(RegionPerms::READ) {
                return Err(FsError::BadAddress);
            }
            if writable && !region.perms.contains(RegionPerms::WRITE) {
                return Err(FsError::OperationNotPermitted);
            }
            // Fault a lazy page in through a guarded user access first.
            if space
                .page_backing(at)
                .is_none_or(|(_, phys)| phys.raw() == 0)
            {
                self.read(va, &mut [0])?;
            }
            let pin = if writable {
                // SAFETY: the calling task's live address space; the kernel
                // identity map and COW tables are live during this syscall.
                unsafe { space.pin_user_page_for_write(at) }
            } else {
                space.pin_user_page(at)
            };
            pins.push(pin.ok_or(FsError::BadAddress)?);
        }
        Ok(pins)
    }

    fn mmu_interval_notifier(
        &self,
        address: u64,
        length: u64,
        ops: Arc<dyn narf_memory::mmu_notifier::MmuIntervalNotifierOps>,
    ) -> Result<narf_memory::mmu_notifier::MmuIntervalNotifier, narf_filesystem::FsError> {
        use narf_filesystem::FsError;
        use narf_memory::mmu_notifier::{MmuIntervalNotifier, MmuNotifierError};
        let space = current_address_space().ok_or(FsError::BadAddress)?;
        // LINUX-GAP: an address + length overflow is -EOVERFLOW from
        // mmu_interval_notifier_insert; NARF has no such FsError and keeps the
        // EFAULT the pin over that range has always returned.
        MmuIntervalNotifier::insert(&space, address, length, ops).map_err(|error| match error {
            MmuNotifierError::InvalidRange => FsError::BadAddress,
            MmuNotifierError::OutOfMemory => FsError::OutOfMemory,
        })
    }

    fn address_space_identity(&self) -> Option<u64> {
        current_address_space().map(|space| space.identity())
    }

    fn next_mapped(&self, start: u64, end: u64) -> Option<u64> {
        current_address_space()?.next_mapped(start, end)
    }

    fn remote_mm(&self) -> Option<Arc<dyn narf_filesystem::RemoteMm>> {
        current_address_space()
            .map(|space| Arc::new(GrabbedMm(space)) as Arc<dyn narf_filesystem::RemoteMm>)
    }

    fn nonblocking(&self) -> bool {
        self.nonblocking
    }
    fn in_compat_syscall(&self) -> bool {
        self.compat
    }
    fn writable(&self) -> bool {
        self.writable
    }
    fn capable(&self, cap: u32) -> bool {
        capable(cap)
    }
    fn fsuid(&self) -> Option<u32> {
        Some(current_host_fsuid(current_task_id()))
    }
    fn euid(&self) -> Option<u32> {
        Some(read_uidgid(current_task_id()).euid)
    }
    fn uid(&self) -> Option<u32> {
        Some(read_uidgid(current_task_id()).uid)
    }
    fn in_egroup(&self, gid: u32) -> bool {
        let task = current_task_id();
        read_uidgid(task).egid == gid || in_supplementary_groups(task, gid)
    }
    fn make_kuid(&self, uid: u32) -> Option<u32> {
        uid_from_user(current_task_id(), uid)
    }
    fn make_kgid(&self, gid: u32) -> Option<u32> {
        gid_from_user(current_task_id(), gid)
    }
    fn net_ns(&self) -> Option<Arc<dyn narf_filesystem::NetNs>> {
        Some(Arc::new(CallerNetNs {
            #[cfg(feature = "container")]
            ns: crate::namespaces::current_net_ns(current_task_id()),
        }))
    }
    #[cfg(feature = "container")]
    fn net_ns_by_id(&self, id: u64) -> Option<Arc<dyn narf_filesystem::NetNs>> {
        let ns = match id {
            0 => None,
            id => Some(net_ns_of_stack(id)?),
        };
        Some(Arc::new(CallerNetNs { ns }))
    }
    #[cfg(not(feature = "container"))]
    fn net_ns_by_id(&self, id: u64) -> Option<Arc<dyn narf_filesystem::NetNs>> {
        (id == 0).then(|| Arc::new(CallerNetNs {}) as Arc<dyn narf_filesystem::NetNs>)
    }
    #[cfg(feature = "container")]
    fn install_net_ns(&self, id: u64) -> Result<i32, narf_filesystem::FsError> {
        let ns = net_ns_of_stack(id).ok_or(narf_filesystem::FsError::NoDevice)?;
        let held = crate::namespaces::HeldNs::Net(ns);
        self.install_file(crate::namespaces::NsFd::new(held), true)
    }
    fn inode_owner_or_capable(&self, uid: u32, gid: u32) -> bool {
        inode_owner_or_capable(current_task_id(), uid, gid)
    }
    fn file(
        &self,
        number: i32,
    ) -> Result<TcbArc<dyn narf_filesystem::FileOps>, narf_filesystem::FsError> {
        self.file_opened(number).map(|opened| opened.file)
    }
    fn file_opened(
        &self,
        number: i32,
    ) -> Result<narf_filesystem::OpenedFile, narf_filesystem::FsError> {
        fget(number)
    }
    fn process_id(&self) -> u32 {
        task_to_pid_raw(current_task_id()).unwrap_or(current_task_id()) as u32
    }
    fn install_file(
        &self,
        file: TcbArc<dyn narf_filesystem::FileOps>,
        cloexec: bool,
    ) -> Result<i32, narf_filesystem::FsError> {
        self.install_file_flags(file, cloexec, narf_filesystem::INSTALL_O_RDONLY)
    }

    fn reserve_fd(
        &self,
        cloexec: bool,
    ) -> Result<Box<dyn narf_filesystem::ReservedFd>, narf_filesystem::FsError> {
        // `get_unused_fd_flags(cloexec ? O_CLOEXEC : 0)`: the number is
        // secured (lowest free, below RLIMIT_NOFILE) before the driver
        // creates anything, so EMFILE cannot orphan a created object.
        let reservation = fd::reserve_checked(current_task_id())?;
        Ok(Box::new(ReservedDeviceFd {
            reservation,
            cloexec,
        }))
    }

    fn install_file_flags(
        &self,
        file: TcbArc<dyn narf_filesystem::FileOps>,
        cloexec: bool,
        status_flags: u32,
    ) -> Result<i32, narf_filesystem::FsError> {
        narf_filesystem::validate_install_status_flags(status_flags)?;
        let flags = if cloexec { crate::fd::FD_CLOEXEC } else { 0 };
        crate::fd::install(
            current_task_id(),
            crate::fd::FdEntry {
                ops: file,
                offset: 0,
                flags,
                status_flags,
            },
        )
        .map(|n| n as i32)
        // `fd::install` is `get_unused_fd_flags` + `fd_install` in one
        // step; its only failure is a full table. That is EMFILE, as
        // every fd-creating syscall reports it — not ENOMEM.
        .ok_or(narf_filesystem::FsError::TooManyOpenFiles)
    }

    fn sync_file_fences(&self, fd: i32) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
        sync_file_leaves(current_task_id(), fd)
    }

    fn install_sync_file(
        &self,
        fences: Vec<TcbArc<dyn narf_filesystem::DrmFence>>,
        report: &mut dyn FnMut(i32) -> Result<(), narf_filesystem::FsError>,
    ) -> Result<i32, narf_filesystem::InstallFdError> {
        // get_unused_fd_flags(O_CLOEXEC) first, then dma_resv_get_singleton
        // + sync_file_create, then copy_to_user, and fd_install only once the
        // number reached the caller (put_unused_fd otherwise).
        let reservation = fd::reserve_checked(current_task_id()).map_err(|error| match error {
            narf_filesystem::FsError::TooManyOpenFiles => {
                narf_filesystem::InstallFdError::NoDescriptor
            }
            other => narf_filesystem::InstallFdError::Report(other),
        })?;
        let file = DrmSyncFile::from_singleton(fences);
        report(reservation.fd() as i32).map_err(narf_filesystem::InstallFdError::Report)?;
        reservation
            .install(fd::FdEntry {
                ops: narf_filesystem::ioctl_domain::shared_file(file),
                offset: 0,
                flags: fd::FD_CLOEXEC,
                status_flags: 0,
            })
            .map(|n| n as i32)
            .ok_or(narf_filesystem::InstallFdError::Report(
                narf_filesystem::FsError::OutOfMemory,
            ))
    }

    /// Records the re-poll deadline; `sys_ioctl` parks with
    /// `park_reexecute_on_io_until` once the driver returns. Possible only
    /// for a user task with an executor to yield to, the same condition the
    /// park itself requires.
    fn restart_on(
        &self,
        repoll_ns: u64,
        make_hint: &mut dyn FnMut() -> Option<narf_filesystem::FsFuture<'static, bool>>,
    ) -> bool {
        if !self.restart_after(repoll_ns) {
            return false;
        }
        if narf_scheduler::stackful::current_stackful_waker().is_some() {
            *self.restart_hint.lock() = make_hint();
        }
        true
    }

    fn restart_after(&self, repoll_ns: u64) -> bool {
        if crate::user_task::current_user_task().is_none()
            || crate::user_task::yield_hook().is_none()
        {
            return false;
        }
        let deadline = narf_time::wall::monotonic_ns()
            .saturating_add(repoll_ns)
            .max(1);
        self.restart_deadline_ns
            .store(deadline, core::sync::atomic::Ordering::Release);
        true
    }
}

/// `sync_file_fdget(fd)` + `dma_fence_unwrap`: the leaf fences of the
/// sync_file at `fd` in `task`'s table, or `None` for a bad descriptor or a
/// file of another type.
fn sync_file_leaves(task: u64, fd: i32) -> Option<Vec<TcbArc<dyn narf_filesystem::DrmFence>>> {
    let ops = fd::with_table(task, |table| {
        table
            .get(u32::try_from(fd).ok()?)
            .map(|entry| entry.ops.clone())
    })
    .flatten()?;
    ops.as_any()
        .and_then(|any| any.downcast_ref::<DrmSyncFile>())
        .map(DrmSyncFile::leaves)
}

/// Source of `dma_fence.context` values for the fences this layer creates
/// (atomic vblank fences, `dma_fence_array` containers). Linux draws every
/// context from one `dma_fence_context_alloc` counter. NARF driver fences
/// carry driver-chosen keys (virtio-gpu: `ctx_id << 32 | ring_idx`), so the
/// syscall layer allocates from the top half of the u64 space, which no
/// driver key reaches.
static NEXT_FENCE_CONTEXT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(1 << 63);

fn fence_context_alloc() -> u64 {
    NEXT_FENCE_CONTEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// Linux's stub fence (`dma_fence_get_stub` / `dma_fence_allocate_private_stub`):
/// signalled from birth, context 0, seqno 0, driver and timeline `"stub"`.
struct StubFence {
    timestamp_ns: u64,
}

impl narf_filesystem::DrmFence for StubFence {
    fn is_signalled(&self) -> bool {
        true
    }

    fn wait(&self, _timeout_ms: u64) -> bool {
        true
    }

    fn context(&self) -> Option<u64> {
        Some(0)
    }

    fn driver_name(&self) -> &str {
        "stub"
    }

    fn timeline_name(&self) -> &str {
        "stub"
    }

    fn timestamp_ns(&self) -> Option<u64> {
        Some(self.timestamp_ns)
    }
}

/// Signal time of the global stub. Linux signals `dma_fence_stub` from a
/// `subsys_initcall`, so its timestamp is boot time; NARF stamps it the
/// first time the stub is handed out.
static STUB_TIMESTAMP_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `dma_fence_get_stub()`.
fn global_stub_fence() -> TcbArc<dyn narf_filesystem::DrmFence> {
    use core::sync::atomic::Ordering;
    let now = narf_time::wall::monotonic_ns().max(1);
    let _ = STUB_TIMESTAMP_NS.compare_exchange(0, now, Ordering::AcqRel, Ordering::Acquire);
    TcbArc::new(StubFence {
        timestamp_ns: STUB_TIMESTAMP_NS.load(Ordering::Acquire),
    })
}

/// An atomic commit's `OUT_FENCE_PTR` fence. It signals at the commit's
/// SIMULATED VBLANK, a `CLOCK_MONOTONIC` instant, and is reported with driver
/// name `"narf_kms"` and timeline `"vblank"`. (Linux names a CRTC fence
/// after the DRM driver and `"CRTC:<id>-<name>"`; the out-fence hand-off
/// from the DRM bridge carries no CRTC identity, so the names are fixed.)
/// Each fence is its own context: commits on different CRTCs carry no
/// ordering that would let a merge keep only the later one.
struct VblankFence {
    deadline_ns: u64,
    context: u64,
}

impl narf_filesystem::DrmFence for VblankFence {
    fn is_signalled(&self) -> bool {
        narf_time::wall::monotonic_ns() >= self.deadline_ns
    }

    fn wait(&self, timeout_ms: u64) -> bool {
        narf_scheduler::responsive_spin_until(
            || narf_time::wall::monotonic_ns() >= self.deadline_ns,
            narf_time::Deadline::after_ms(timeout_ms),
        )
    }

    fn context(&self) -> Option<u64> {
        Some(self.context)
    }

    fn seqno(&self) -> u64 {
        1
    }

    fn driver_name(&self) -> &str {
        "narf_kms"
    }

    fn timeline_name(&self) -> &str {
        "vblank"
    }

    fn timestamp_ns(&self) -> Option<u64> {
        Some(self.deadline_ns)
    }
}

/// How a leaf fence's completion is discovered, which decides how the
/// file's completion watch waits for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PointKind {
    /// Driver completion object: its completion hint, rechecked every
    /// [`DEVICE_RECHECK_NS`] (the only wake for a fence that has no hint).
    Device,
    /// Time-based fence signalling at this `CLOCK_MONOTONIC` instant.
    Vblank(u64),
    /// Signalled from birth.
    Stub,
}

/// How often a sync_file's completion watch looks at a pending device fence
/// again. A fence with a completion hint (its interrupt) wakes the watch
/// sooner; for one without, this is the only wake.
const DEVICE_RECHECK_NS: u64 = 1_000_000;

/// One leaf of a sync_file's fence (Linux `dma_fence_unwrap` yields these).
struct SyncPoint {
    fence: TcbArc<dyn narf_filesystem::DrmFence>,
    kind: PointKind,
    /// First `CLOCK_MONOTONIC` instant this file saw the fence signalled; the
    /// reported timestamp for fences whose driver records none.
    observed_ns: core::sync::atomic::AtomicU64,
}

impl SyncPoint {
    fn new(fence: TcbArc<dyn narf_filesystem::DrmFence>, kind: PointKind) -> Self {
        Self {
            fence,
            kind,
            observed_ns: core::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The same leaf in another file, keeping its observed signal time.
    fn fork(&self) -> Self {
        let point = Self::new(self.fence.clone(), self.kind);
        point.observed_ns.store(
            self.observed_ns.load(core::sync::atomic::Ordering::Acquire),
            core::sync::atomic::Ordering::Release,
        );
        point
    }

    fn signalled(&self) -> bool {
        use core::sync::atomic::Ordering;
        let signalled = self.fence.is_signalled();
        if signalled && self.observed_ns.load(Ordering::Acquire) == 0 {
            let now = narf_time::wall::monotonic_ns().max(1);
            let _ = self
                .observed_ns
                .compare_exchange(0, now, Ordering::AcqRel, Ordering::Acquire);
        }
        signalled
    }

    /// Linux `dma_fence_timestamp`, for a signalled fence: the driver's
    /// recorded signal time, else the first instant this file saw it.
    fn timestamp_ns(&self) -> u64 {
        self.fence
            .timestamp_ns()
            .filter(|&at| at != 0)
            .unwrap_or_else(|| self.observed_ns.load(core::sync::atomic::Ordering::Acquire))
    }
}

// dma_fence_array is pending until every leaf terminates. Once complete,
// preserve the first error in leaf order rather than inventing success.
fn combine_fence_status(current: i32, leaf: i32) -> i32 {
    if current == 0 || leaf == 0 {
        0
    } else if current < 0 {
        current
    } else if leaf < 0 {
        leaf
    } else {
        1
    }
}

/// `strscpy(dst, src, dst.len())` over byte strings: copy up to the first
/// NUL of `src`, truncate to leave room for one, NUL-terminate, and leave the
/// rest of `dst` untouched (strscpy does not pad).
fn strscpy(dst: &mut [u8], src: &[u8]) {
    let len = src
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(src.len())
        .min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&src[..len]);
    if len < dst.len() {
        dst[len] = 0;
    }
}

/// A dma-fence exposed through Linux's `sync_file` fd ABI
/// (`drivers/dma-buf/sync_file.c`).
///
/// Linux's sync_file holds ONE `dma_fence`, which may be a
/// `dma_fence_array` container; `dma_fence_unwrap` iterates its leaves. NARF
/// stores the unwrapped leaves directly plus whether they sit in a container
/// (`array_context`), which is all the ABI can observe: FILE_INFO lists the
/// leaves, the file is readable once every leaf has signalled (an array
/// built with `signal_on_any = false`), and the generated name describes
/// the container.
///
/// Producers: `VIRTGPU_EXECBUF_FENCE_FD_OUT` device fences (a driver that
/// produced no fence falls back to the signalled stub); atomic
/// `OUT_FENCE_PTR` [`VblankFence`]s; `SYNC_IOC_MERGE`; and
/// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` through
/// [`narf_filesystem::IoctlContext::install_sync_file`]. It is a distinct
/// file type so `VIRTGPU_EXECBUF_FENCE_FD_IN`, `SYNC_IOC_MERGE` and
/// `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` reject arbitrary descriptors exactly
/// like `sync_file_fdget()` does on Linux.
///
/// A file is made by a system call or by a merge in the graphics domain, its
/// watch is a task of no driver, and whoever holds the descriptor closes it,
/// so all of it is shared memory.
struct DrmSyncFile {
    /// `sync_file->wq`: only a file observed through poll/epoll needs a
    /// completion watch.
    ready: narf_lib::sync::OnceLock<Option<Arc<narf_lib::readiness::Readiness>>>,
    /// `dma_fence_unwrap` leaves; never empty.
    points: Vec<SyncPoint>,
    /// `Some(context)` when the file's fence is a `dma_fence_array`.
    array_context: Option<u64>,
    /// `sync_file->user_name`: the SYNC_IOC_MERGE name, all-zero otherwise.
    user_name: [u8; 32],
}

/// `struct sync_merge_data`: name[32] fd2@32 fence@36 flags@40 pad@44.
const SYNC_MERGE_DATA_SIZE: usize = 48;
/// `struct sync_file_info`: name[32] status@32 flags@36 num_fences@40
/// pad@44 sync_fence_info@48.
const SYNC_FILE_INFO_SIZE: usize = 56;
/// `struct sync_fence_info`: obj_name[32] driver_name[32] status@64
/// flags@68 timestamp_ns@72.
const SYNC_FENCE_INFO_SIZE: usize = 80;
/// `_IOWR('>', 3, struct sync_merge_data)`.
const SYNC_IOC_MERGE: u32 = 0xc030_3e03;
/// `_IOWR('>', 4, struct sync_file_info)`.
const SYNC_IOC_FILE_INFO: u32 = 0xc038_3e04;
/// `_IOW('>', 5, struct sync_set_deadline)` — `{ __u64 deadline_ns; __u64 pad; }`.
const SYNC_IOC_SET_DEADLINE: u32 = 0x4010_3e05;

fn sync_neg(errno: i64) -> Result<u64, narf_filesystem::FsError> {
    Ok((-errno) as u64)
}

impl DrmSyncFile {
    fn single(fence: TcbArc<dyn narf_filesystem::DrmFence>, kind: PointKind) -> Self {
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        Self {
            ready: Default::default(),
            points: alloc::vec![SyncPoint::new(fence, kind)],
            array_context: None,
            user_name: [0; 32],
        }
    }

    /// `sync_file_create(dma_fence_get_stub())`: signalled from birth.
    fn signalled_stub() -> Self {
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        Self::single(global_stub_fence(), PointKind::Stub)
    }

    /// An atomic `OUT_FENCE_PTR` fence signalling at `deadline_ns`.
    fn vblank(deadline_ns: u64) -> Self {
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        Self::single(
            TcbArc::new(VblankFence {
                deadline_ns,
                context: fence_context_alloc(),
            }),
            PointKind::Vblank(deadline_ns),
        )
    }

    /// `sync_file_create(fence)` for a driver device fence.
    fn device(fence: TcbArc<dyn narf_filesystem::DrmFence>) -> Self {
        Self::single(fence, PointKind::Device)
    }

    /// `dma_resv_get_singleton` + stub fallback, as
    /// `dma_buf_export_sync_file` composes them: no fence is the stub, one
    /// fence is itself, several become one `dma_fence_array` (context from
    /// `dma_fence_context_alloc(1)`, seqno 1, no de-duplication).
    fn from_singleton(fences: Vec<TcbArc<dyn narf_filesystem::DrmFence>>) -> Self {
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        match fences.len() {
            0 => Self::signalled_stub(),
            1 => Self::device(fences.into_iter().next().unwrap()),
            _ => Self {
                ready: Default::default(),
                points: fences
                    .into_iter()
                    .map(|fence| SyncPoint::new(fence, PointKind::Device))
                    .collect(),
                array_context: Some(fence_context_alloc()),
                user_name: [0; 32],
            },
        }
    }

    /// One shared readiness level for all pollers of this sync_file
    /// (`sync_file->wq`). As `sync_file_poll` adds its one fence callback on
    /// the first poll (`POLL_ENABLED`), the first poll of a file with a
    /// pending leaf starts the one completion watch that raises the level;
    /// only the successful installer starts it. A file already signalled
    /// needs no watch: its level never changes again.
    fn completion_readiness(&self) -> Option<&narf_lib::readiness::Readiness> {
        if self.ready.get().is_none() {
            let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
            let pending = self.points.iter().any(|p| !p.signalled());
            let cell = pending.then(|| Arc::new(narf_lib::readiness::Readiness::new(0)));
            if self.ready.set(cell.clone()).is_ok() {
                if let Some(cell) = cell {
                    // On any CPU, as Linux runs the callback wherever the
                    // fence signals. The watch has its own points and shares
                    // only the level with the pollers.
                    narf_scheduler::spawn_with_spec(
                        Self::watch_completion(
                            Arc::downgrade(&cell),
                            self.points.iter().map(SyncPoint::fork).collect(),
                        ),
                        narf_scheduler::TaskSpec::kernel_any(),
                    );
                }
            }
        }
        self.ready.get().and_then(Option::as_deref)
    }

    /// `fence_check_cb_func`: raise the file's level once every leaf has
    /// signalled. A time-based leaf is waited for with a timer at its signal
    /// time; a device leaf with its completion hint (the fence interrupt),
    /// looked at again every [`DEVICE_RECHECK_NS`] in case it has none.
    async fn watch_completion(
        cell: alloc::sync::Weak<narf_lib::readiness::Readiness>,
        points: Vec<SyncPoint>,
    ) {
        use core::future::Future;
        for point in points {
            while !point.signalled() {
                if cell.strong_count() == 0 {
                    return;
                }
                let now = narf_time::monotonic_ns();
                let deadline = match point.kind {
                    PointKind::Vblank(at) => at,
                    PointKind::Device | PointKind::Stub => now.saturating_add(DEVICE_RECHECK_NS),
                };
                let mut hint = point.fence.completion_hint(&point.fence, deadline);
                let mut timer = core::pin::pin!(narf_time::SleepUntil::new(
                    narf_time::Deadline::after_ns(deadline.saturating_sub(now)).as_instant()
                ));
                let hinted = core::future::poll_fn(|cx| {
                    if hint
                        .as_mut()
                        .is_some_and(|f| f.as_mut().poll(cx).is_ready())
                    {
                        return core::task::Poll::Ready(true);
                    }
                    timer.as_mut().poll(cx).map(|()| false)
                })
                .await;
                // An unsupported or failed device can report an immediate hint
                // without a terminal fence. Bound the retry on that path.
                if hinted && !point.signalled() {
                    timer.as_mut().await;
                }
            }
        }
        if let Some(cell) = cell.upgrade() {
            cell.set(narf_filesystem::POLL_IN, 0);
        }
    }

    fn leaves(&self) -> Vec<TcbArc<dyn narf_filesystem::DrmFence>> {
        self.points
            .iter()
            .map(|point| point.fence.clone())
            .collect()
    }

    /// `dma_fence_is_signaled(sync_file->fence)`. Every leaf is sampled so
    /// each records its observed signal time.
    fn signalled(&self) -> bool {
        self.points
            .iter()
            .fold(true, |all, point| point.signalled() && all)
    }

    fn fence_status(&self) -> i32 {
        // dma_fence_get_status(array) remains pending until every leaf ends.
        // The detailed query below instead uses sync_file.c leaf ordering.
        self.points.iter().fold(1, |status, point| {
            point.signalled();
            combine_fence_status(status, point.fence.status())
        })
    }

    /// `sync_file_merge` → `dma_fence_unwrap_merge(a, b)`
    /// (`drivers/dma-buf/dma-fence-unwrap.c::__dma_fence_unwrap_merge`):
    /// signalled leaves are dropped; none left is a private signalled stub
    /// stamped with the latest signal time; one left is that fence; more are
    /// sorted by context, de-duplicated to the latest fence per context
    /// (`dma_fence_dedup_array`), and wrapped in a new `dma_fence_array`
    /// unless only one survives. The new file takes `name`
    /// (`strscpy(user_name, name)`).
    fn merge(a: &Self, b: &Self, name: &[u8]) -> Self {
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        let mut pending: Vec<&SyncPoint> = Vec::new();
        let mut timestamp = 0u64;
        for point in a.points.iter().chain(b.points.iter()) {
            if point.signalled() {
                timestamp = timestamp.max(point.timestamp_ns());
            } else {
                pending.push(point);
            }
        }
        let mut user_name = [0u8; 32];
        strscpy(&mut user_name, name);
        if pending.is_empty() {
            let mut file = Self::single(
                TcbArc::new(StubFence {
                    timestamp_ns: timestamp,
                }),
                PointKind::Stub,
            );
            file.user_name = user_name;
            return file;
        }
        // fence_cmp: ascending context, later seqno first within a context.
        pending.sort_by(|x, y| {
            let (xc, yc) = (
                x.fence.context().unwrap_or(0),
                y.fence.context().unwrap_or(0),
            );
            xc.cmp(&yc).then(y.fence.seqno().cmp(&x.fence.seqno()))
        });
        let mut points: Vec<SyncPoint> = Vec::with_capacity(pending.len());
        for point in pending {
            let duplicate = points.last().is_some_and(|kept: &SyncPoint| {
                TcbArc::ptr_eq(&kept.fence, &point.fence)
                    || (kept.fence.context().is_some()
                        && kept.fence.context() == point.fence.context())
            });
            if !duplicate {
                points.push(point.fork());
            }
        }
        let array_context = (points.len() > 1).then(fence_context_alloc);
        Self {
            ready: Default::default(),
            points,
            array_context,
            user_name,
        }
    }

    /// `sync_file_get_name`: the merge name if one was given, else
    /// `"%s-%s%llu-%lld"` of the file's fence (driver, timeline, context,
    /// seqno). `dma_fence_driver_name`/`_timeline_name` answer
    /// `"detached-driver"`/`"signaled-timeline"` once the fence signalled; a
    /// `dma_fence_array` is `"dma_fence_array"`/`"unbound"` with seqno 1.
    fn get_name(&self, buf: &mut [u8]) {
        if self.user_name[0] != 0 {
            strscpy(buf, &self.user_name);
            return;
        }
        let signalled = self.signalled();
        let (driver, timeline, context, seqno) = match self.array_context {
            Some(context) => ("dma_fence_array", "unbound", context, 1u64),
            None => {
                let fence = &self.points[0].fence;
                (
                    fence.driver_name(),
                    fence.timeline_name(),
                    fence.context().unwrap_or(0),
                    fence.seqno(),
                )
            }
        };
        let (driver, timeline) = if signalled {
            ("detached-driver", "signaled-timeline")
        } else {
            (driver, timeline)
        };
        let name = alloc::format!("{driver}-{timeline}{context}-{}", seqno as i64);
        strscpy(buf, name.as_bytes());
    }

    /// `sync_file_ioctl_merge`. The descriptor is reserved before anything
    /// is read, so a full table is -EMFILE ahead of every other error.
    fn ioctl_merge(
        &self,
        arg: u64,
        ctx: &dyn narf_filesystem::IoctlContext,
    ) -> Result<u64, narf_filesystem::FsError> {
        let task = current_task_id();
        let reservation = match fd::reserve_checked(task) {
            Ok(reservation) => reservation,
            Err(narf_filesystem::FsError::TooManyOpenFiles) => return sync_neg(EMFILE),
            Err(error) => return Err(error),
        };
        let mut data = [0u8; SYNC_MERGE_DATA_SIZE];
        ctx.read(arg, &mut data)?;
        let flags = u32::from_ne_bytes(data[40..44].try_into().unwrap());
        let pad = u32::from_ne_bytes(data[44..48].try_into().unwrap());
        if flags != 0 || pad != 0 {
            return sync_neg(EINVAL);
        }
        let fd2 = i32::from_ne_bytes(data[32..36].try_into().unwrap());
        let other_ops = u32::try_from(fd2).ok().and_then(|fd2| {
            fd::with_table(task, |table| table.get(fd2).map(|entry| entry.ops.clone())).flatten()
        });
        let Some(other) = other_ops
            .as_ref()
            .and_then(|ops| ops.as_any())
            .and_then(|any| any.downcast_ref::<DrmSyncFile>())
        else {
            return sync_neg(ENOENT);
        };
        data[31] = 0;
        let merged = Self::merge(self, other, &data[..32]);
        data[36..40].copy_from_slice(&(reservation.fd() as i32).to_ne_bytes());
        ctx.write(arg, &data)?;
        reservation
            .install(fd::FdEntry {
                ops: narf_filesystem::ioctl_domain::shared_file(merged),
                offset: 0,
                flags: fd::FD_CLOEXEC,
                status_flags: 0,
            })
            .ok_or(narf_filesystem::FsError::OutOfMemory)?;
        Ok(0)
    }

    /// `sync_file_ioctl_fence_info`: `num_fences == 0` asks only for the
    /// count and the overall status; otherwise the array at
    /// `sync_fence_info` must hold every leaf (-EINVAL if smaller), and
    /// `status` becomes the first non-positive leaf status, else 1.
    fn ioctl_fence_info(
        &self,
        arg: u64,
        ctx: &dyn narf_filesystem::IoctlContext,
    ) -> Result<u64, narf_filesystem::FsError> {
        let mut info = [0u8; SYNC_FILE_INFO_SIZE];
        ctx.read(arg, &mut info)?;
        let flags = u32::from_ne_bytes(info[36..40].try_into().unwrap());
        let pad = u32::from_ne_bytes(info[44..48].try_into().unwrap());
        if flags != 0 || pad != 0 {
            return sync_neg(EINVAL);
        }
        let num_fences = self.points.len() as u32;
        let requested = u32::from_ne_bytes(info[40..44].try_into().unwrap());
        let status: i32 = if requested == 0 {
            self.fence_status()
        } else {
            if requested < num_fences {
                return sync_neg(EINVAL);
            }
            let mut status = 1i32;
            let mut array = alloc::vec![0u8; self.points.len() * SYNC_FENCE_INFO_SIZE];
            for (point, entry) in self
                .points
                .iter()
                .zip(array.chunks_exact_mut(SYNC_FENCE_INFO_SIZE))
            {
                // sync_fill_fence_info: dma_fence_get_status first, then
                // the timestamp of a fence dma_fence_is_signaled reports
                // signalled. A fence only ever becomes signalled, so a
                // status of 1 or an error always carries its signal time,
                // even when the fence completes during this query.
                let fence_status = point.fence.status();
                let signalled = point.signalled();
                let (timeline, driver) = if signalled {
                    ("signaled-timeline", "detached-driver")
                } else {
                    (point.fence.timeline_name(), point.fence.driver_name())
                };
                strscpy(&mut entry[0..32], timeline.as_bytes());
                strscpy(&mut entry[32..64], driver.as_bytes());
                entry[64..68].copy_from_slice(&fence_status.to_ne_bytes());
                let timestamp = if signalled { point.timestamp_ns() } else { 0 };
                entry[72..80].copy_from_slice(&timestamp.to_ne_bytes());
                // sync_file_ioctl_fence_info deliberately retains its first
                // non-positive leaf status, even if another leaf is pending.
                status = if status <= 0 { status } else { fence_status };
            }
            let user_array = u64::from_ne_bytes(info[48..56].try_into().unwrap());
            ctx.write(user_array, &array)?;
            status
        };
        self.get_name(&mut info[0..32]);
        info[32..36].copy_from_slice(&status.to_ne_bytes());
        info[40..44].copy_from_slice(&num_fences.to_ne_bytes());
        ctx.write(arg, &info)?;
        Ok(0)
    }

    /// `sync_file_ioctl_set_deadline`: `pad` must be zero; the deadline is
    /// a hint (`dma_fence_set_deadline` is a no-op for fences without a
    /// `set_deadline` op, which no NARF fence has).
    fn ioctl_set_deadline(
        &self,
        arg: u64,
        ctx: &dyn narf_filesystem::IoctlContext,
    ) -> Result<u64, narf_filesystem::FsError> {
        let mut deadline = [0u8; 16];
        ctx.read(arg, &mut deadline)?;
        if u64::from_ne_bytes(deadline[8..16].try_into().unwrap()) != 0 {
            return sync_neg(EINVAL);
        }
        Ok(0)
    }
}

impl narf_filesystem::FileOps for DrmSyncFile {
    /// Linux `sync_file_alloc` uses `anon_inode_getfile("sync_file")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Some("sync_file")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> narf_filesystem::FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async { Err(narf_filesystem::FsError::Unsupported) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = { Box::pin(async { Err(narf_filesystem::FsError::Unsupported) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> narf_filesystem::Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    /// `sync_file_ioctl`: MERGE, FILE_INFO and SET_DEADLINE; everything else
    /// is -ENOTTY, answered here rather than through the generic relay so an
    /// unknown command never touches its argument pointer.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> narf_filesystem::FsFuture<'a, u64> {
        Box::pin(async move {
            match cmd {
                SYNC_IOC_MERGE => self.ioctl_merge(arg, context),
                SYNC_IOC_FILE_INFO => self.ioctl_fence_info(arg, context),
                SYNC_IOC_SET_DEADLINE => self.ioctl_set_deadline(arg, context),
                _ => sync_neg(ENOTTY),
            }
        })
    }

    /// `sync_file_poll`: EPOLLIN once the file's fence (every leaf) signalled.
    fn poll_readiness(&self) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        if self.signalled() {
            narf_filesystem::POLL_IN
        } else {
            0
        }
    }

    /// `poll_wait(file, &sync_file->wq, wait)`: a pending file's completion
    /// watch raises this level, so poll and epoll park on it with no timer.
    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        match self.completion_readiness() {
            Some(cell) => {
                f(cell);
                true
            }
            None => false,
        }
    }

    /// A pending file's level is raised by its completion watch; a signalled
    /// one is readable for good.
    fn readiness_notifies(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        true
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "sync_file_status_tests.rs"]
mod status_tests;

#[cfg(target_arch = "x86_64")]
mod tests {
    use super::*;
    use narf_filesystem::{DrmFence, FileOps};
    use narf_kernel_test::{kernel_test_in, TestResult};

    struct PendingFence;

    impl DrmFence for PendingFence {
        fn is_signalled(&self) -> bool {
            false
        }

        fn wait(&self, _timeout_ms: u64) -> bool {
            false
        }

        fn context(&self) -> Option<u64> {
            None
        }
    }

    /// `sync_file_poll`: every file with a pending leaf parks its pollers on
    /// `sync_file->wq`, which its completion watch wakes; none publishes a
    /// re-poll deadline. A signalled file is readable with nothing to wait on.
    fn smoke_drm_sync_file_poll_waits_on_the_file_not_a_deadline() -> TestResult {
        // Near enough that the watches this starts end soon after the test.
        let far = narf_time::wall::monotonic_ns().saturating_add(50_000_000);
        let pending = [
            DrmSyncFile::device(TcbArc::new(PendingFence)),
            DrmSyncFile::vblank(far),
            DrmSyncFile::merge(&DrmSyncFile::vblank(far), &DrmSyncFile::vblank(1), &[0; 32]),
        ];
        for file in &pending {
            if FileOps::poll_deadline(file).is_some() {
                return TestResult::Fail("pending sync_file published a re-poll deadline");
            }
            if FileOps::readiness_mask(file).is_none() || FileOps::poll_readiness(file) != 0 {
                return TestResult::Fail("pending sync_file has no wait queue to park on");
            }
        }
        for file in [DrmSyncFile::vblank(1), DrmSyncFile::signalled_stub()] {
            if FileOps::poll_deadline(&file).is_some()
                || FileOps::poll_readiness(&file) != narf_filesystem::POLL_IN
            {
                return TestResult::Fail("signalled sync_file not readable without a deadline");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "syscall_abi",
        smoke_drm_sync_file_poll_waits_on_the_file_not_a_deadline
    );

    // __dma_fence_unwrap_merge drops signalled leaves, keeps one fence per
    // context (the later seqno), and only wraps survivors in a
    // dma_fence_array when more than one remains.
    fn smoke_drm_sync_file_merge_unwrap_rules() -> TestResult {
        struct Seq(u64, u64);
        impl DrmFence for Seq {
            fn is_signalled(&self) -> bool {
                false
            }
            fn wait(&self, _timeout_ms: u64) -> bool {
                false
            }
            fn context(&self) -> Option<u64> {
                Some(self.0)
            }
            fn seqno(&self) -> u64 {
                self.1
            }
        }
        let early = DrmSyncFile::device(TcbArc::new(Seq(7, 1)));
        let late = DrmSyncFile::device(TcbArc::new(Seq(7, 9)));
        let same = DrmSyncFile::merge(&early, &late, &[0; 32]);
        if same.points.len() != 1
            || same.array_context.is_some()
            || same.points[0].fence.seqno() != 9
        {
            return TestResult::Fail("same-context merge must keep only the later fence");
        }
        let other = DrmSyncFile::device(TcbArc::new(Seq(3, 1)));
        let both = DrmSyncFile::merge(&late, &other, &[0; 32]);
        if both.points.len() != 2
            || both.array_context.is_none()
            || both.points[0].fence.context() != Some(3)
        {
            return TestResult::Fail("cross-context merge must be a context-sorted array");
        }
        let stub = DrmSyncFile::merge(&DrmSyncFile::vblank(2), &DrmSyncFile::vblank(1), &[0; 32]);
        if stub.points.len() != 1
            || stub.points[0].kind != PointKind::Stub
            || stub.points[0].timestamp_ns() != 2
        {
            return TestResult::Fail("all-signalled merge must be a stub at the latest timestamp");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi", smoke_drm_sync_file_merge_unwrap_rules);
}

/// Path of the slave `TIOCGPTPEER` opens for the master at `master_fd` —
/// `fs/devpts/inode.c::devpts_mntget` followed by the slave's dentry: the
/// devpts mount the master was opened on if it is the pty's instance
/// (`<mnt>/ptmx` → `<mnt>/<N>`), otherwise the devpts mounted at `pts`
/// beside the ptmx node (`devpts_ptmx_path`: `/dev/ptmx` → `/dev/pts/<N>`).
/// `None` when the master has no recorded path or neither directory is the
/// pty's devpts.
fn pty_peer_path(task: u64, master_fd: u32, pty_id: u32) -> Option<alloc::string::String> {
    let master = crate::mqueue::fd_path(task, master_fd)?;
    let (dir, _) = master.rsplit_once('/')?;
    let under = |root: &str| -> Option<alloc::string::String> {
        let pts = resolve_dir_absolute(if root.is_empty() { "/" } else { root })?;
        let index = narf_filesystem::devfs_pty::pts_index_under(pts.as_ref(), pty_id)?;
        Some(alloc::format!("{root}/{index}"))
    };
    let own = under(dir);
    own.or_else(|| under(&alloc::format!("{dir}/pts")))
}

/// `fs/fuse/backing.c::fuse_backing_open` for the `struct fuse_backing_map`
/// `map`:
///
/// ```text
/// if (!fc->passthrough || !capable(CAP_SYS_ADMIN))      -EPERM
/// if (map->flags || map->padding)                       -EINVAL
/// file = fget(map->fd);                                 -EBADF
/// if (!d_is_reg(...))                                   -EISDIR / -EINVAL
/// if (backing_sb->s_stack_depth >= fc->max_stack_depth) -ELOOP
/// ```
///
/// Linux opens the file again for each FUSE file with the credential kept
/// here. NARF reads and writes the registered file itself, so it keeps to the
/// access this descriptor was opened for. The error is a positive errno.
fn fuse_backing_open(
    task: u64,
    conn: &narf_filesystem::fuse_conn::FuseConnection,
    map: &[u8; 16],
) -> Result<i32, i64> {
    use narf_filesystem::FsError;
    if !conn.passthrough() || !capable(CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    // `flags` and `padding`.
    if map[4..].iter().any(|&byte| byte != 0) {
        return Err(EINVAL);
    }
    let backing_fd = u32::from_ne_bytes(map[..4].try_into().unwrap());
    let backing = copy_fd_endpoint(task, backing_fd).ok_or(EBADF)?;
    if backing.ops.stat().mode.file_type == narf_filesystem::FileType::Dir {
        return Err(EISDIR);
    }
    let readable = backing.readable();
    let opened = narf_filesystem::OpenedFile {
        writable: backing.writable(),
        file: backing.ops,
        description: Some(backing.description),
    };
    conn.register_backing(opened, readable)
        .map_err(|error| match error {
            FsError::Unsupported => EPERM,
            FsError::SymlinkLoop => ELOOP,
            FsError::NoSpace => ENOSPC,
            _ => EINVAL,
        })
}

/// `BTRFS_IOCTL_MAGIC`, the type of every btrfs ioctl.
const BTRFS_IOCTL_MAGIC: u32 = 0x94;
/// `'f'`, the type of `FS_IOC_*`.
const FS_IOCTL_MAGIC: u32 = 0x66;
const BTRFS_IOC_SUBVOL_CREATE: u32 = 0x5000_940e;
const BTRFS_IOC_SUBVOL_CREATE_V2: u32 = 0x5000_9418;
const BTRFS_IOC_SUBVOL_SETFLAGS: u32 = 0x4008_941a;
const BTRFS_IOC_SNAP_DESTROY: u32 = 0x5000_940f;
const BTRFS_IOC_SNAP_DESTROY_V2: u32 = 0x5000_943f;
/// `BTRFS_SUBVOL_SPEC_BY_ID`: the argument names a subvolume by its id.
const BTRFS_SUBVOL_SPEC_BY_ID: u64 = 1 << 4;

/// Who answers a btrfs ioctl on a file, by the superblock it was opened on.
enum BtrfsIoctlTarget {
    /// A btrfs, or a file that no superblock is known of.
    Btrfs(Option<TcbArc<narf_filesystem::SuperActive>>),
    /// A FUSE server, which answers the ioctls on its files itself.
    Server,
    /// A filesystem without such ioctls, whoever the caller is.
    Other,
}

fn btrfs_ioctl_target(file: Option<&crate::fd::OpenFileDescription>) -> BtrfsIoctlTarget {
    let superblock = file.and_then(crate::fd::OpenFileDescription::mount_reference);
    match superblock.as_ref().and_then(|active| active.filesystem()) {
        Some(fs) if fs.magic() == narf_filesystem::super_magic::FUSE_SUPER_MAGIC => {
            BtrfsIoctlTarget::Server
        }
        Some(fs) if fs.name() != "btrfs" => BtrfsIoctlTarget::Other,
        _ => BtrfsIoctlTarget::Btrfs(superblock),
    }
}

/// `mnt_want_write_file` for an ioctl. The error is a positive errno.
fn file_want_write(file: Option<&crate::fd::OpenFileDescription>) -> Result<(), i64> {
    file.map_or(Ok(()), |file| {
        mnt_want_write_file(file).map_err(|errno| -errno)
    })
}

/// What the btrfs ioctls that change subvolumes or quotas ask of the caller
/// and of the mount, in the order of `fs/btrfs/ioctl.c`:
///
/// ```text
/// btrfs_ioctl_subvol_setflags: inode_owner_or_capable -EPERM, mnt_want_write_file
/// __btrfs_ioctl_snap_create:   S_ISDIR -ENOTDIR, mnt_want_write_file, btrfs_may_create
/// btrfs_ioctl_snap_destroy:    mnt_want_write_file, S_ISDIR -ENOTDIR, the lookup;
///                              without CAP_SYS_ADMIN: -EPERM unless mounted with
///                              user_subvol_rm_allowed, MAY_WRITE | MAY_EXEC on the
///                              subvolume; btrfs_may_delete
/// btrfs_ioctl_quota_ctl, ...:  mnt_want_write_file (after CAP_SYS_ADMIN)
/// ```
///
/// It is done here because `DirOps::ioctl_async` carries no credential. `file`
/// is what `ops` belongs to, and `input` the argument (empty for SETFLAGS,
/// which is checked before it is read). The error is a positive errno: ENOTTY
/// where `file` is on a filesystem that has none of these ioctls. `Some` is the
/// id of the one subvolume that the caller may delete, for [`relay_fs_ioctl`].
#[inline(never)]
fn btrfs_ioctl_permission(
    task: u64,
    ops: &dyn narf_filesystem::FileOps,
    file: Option<&crate::fd::OpenFileDescription>,
    cmd: u32,
    input: &[u8],
) -> Result<Option<u64>, i64> {
    const QUOTA_CTL: u32 = 0xc010_9428;
    const QGROUP_ASSIGN: u32 = 0x4018_9429;
    const QGROUP_CREATE: u32 = 0x4010_942a;
    const QGROUP_LIMIT: u32 = 0x8030_942b;
    const QUOTA_RESCAN: u32 = 0x4040_942c;

    if !matches!(
        cmd,
        BTRFS_IOC_SUBVOL_SETFLAGS
            | BTRFS_IOC_SUBVOL_CREATE
            | BTRFS_IOC_SUBVOL_CREATE_V2
            | BTRFS_IOC_SNAP_DESTROY
            | BTRFS_IOC_SNAP_DESTROY_V2
            | QUOTA_CTL
            | QGROUP_ASSIGN
            | QGROUP_CREATE
            | QGROUP_LIMIT
            | QUOTA_RESCAN
    ) {
        return Ok(None);
    }
    let superblock = match btrfs_ioctl_target(file) {
        BtrfsIoctlTarget::Btrfs(superblock) => superblock,
        BtrfsIoctlTarget::Server => return Ok(None),
        BtrfsIoctlTarget::Other => return Err(ENOTTY),
    };
    let allowed = match cmd {
        BTRFS_IOC_SUBVOL_SETFLAGS => {
            let (uid, gid) = ops.owners();
            if !inode_owner_or_capable(task, uid, gid) {
                return Err(EPERM);
            }
            file_want_write(file)
        }
        BTRFS_IOC_SUBVOL_CREATE | BTRFS_IOC_SUBVOL_CREATE_V2 => {
            let dir = ops.as_dir().ok_or(ENOTDIR)?;
            file_want_write(file)?;
            may_create_in(&*dir, task).map_err(|errno| -errno)
        }
        BTRFS_IOC_SNAP_DESTROY | BTRFS_IOC_SNAP_DESTROY_V2 => {
            // `struct btrfs_ioctl_vol_args`, `struct btrfs_ioctl_vol_args_v2`.
            let v2 = cmd == BTRFS_IOC_SNAP_DESTROY_V2;
            let flags = input.get(16..24).ok_or(EINVAL)?;
            let flags = u64::from_ne_bytes(flags.try_into().map_err(|_| EINVAL)?);
            let name_offset = if v2 { 56 } else { 8 };
            let raw_name = input.get(name_offset..).ok_or(EINVAL)?;
            let by_id = v2 && flags & BTRFS_SUBVOL_SPEC_BY_ID != 0;
            file_want_write(file)?;
            let dir = ops.as_dir().ok_or(ENOTDIR)?;
            let admin = task_capable(task, CAP_SYS_ADMIN);
            if by_id {
                // LINUX-GAP: only the driver finds the subvolume of an id, so
                // its owner is not known here. Whoever names one by its id
                // needs CAP_SYS_ADMIN whatever the mount options are, and in a
                // sticky directory counts as its owner only by owning the
                // directory.
                if !admin {
                    return Err(EPERM);
                }
                let (uid, gid) = dir.dir_owners();
                return may_delete_in(&*dir, (uid, gid, 0), task)
                    .map(|()| None)
                    .map_err(|errno| -errno);
            }
            let end = raw_name.iter().position(|&byte| byte == 0).ok_or(EINVAL)?;
            let name = core::str::from_utf8(&raw_name[..end]).map_err(|_| EINVAL)?;
            if matches!(name, "" | "." | "..") || name.contains('/') {
                return Err(EINVAL);
            }
            dir_search_permitted_resolved(&*dir, task).map_err(copy_fs_errno)?;
            let victim = poll_blocking(dir.lookup_dir_async(name))
                .ok_or(EIO)?
                .map_err(copy_fs_errno)?;
            if !admin {
                let user_may = superblock
                    .as_ref()
                    .and_then(|active| active.filesystem())
                    .is_some_and(|fs| {
                        fs.show_options()
                            .split(',')
                            // The last options hold the path of the subvolume.
                            .take_while(|option| !option.starts_with("subvol"))
                            .any(|option| option == "user_subvol_rm_allowed")
                    });
                if !user_may {
                    return Err(EPERM);
                }
                dir_write_access(&*victim, task).map_err(copy_fs_errno)?;
            }
            let (uid, gid) = victim.dir_owners();
            let owned = (uid, gid, victim.dir_inode_flags());
            may_delete_in(&*dir, owned, task).map_err(|errno| -errno)?;
            if admin {
                return Ok(None);
            }
            // The namespace of a btrfs inode is its subvolume. A plain
            // directory in the mounted one has 0, which the driver does not
            // find.
            return Ok(Some(victim.dcache_identity().1));
        }
        // Those that change quotas.
        _ => file_want_write(file),
    };
    allowed.map(|()| None)
}

/// Has the filesystem of `ops` answer `cmd`. A new subvolume belongs to the
/// caller, whatever the directory is like: `btrfs_new_subvol_inode` runs
/// `inode_init_owner(.., NULL, S_IFDIR | (~current_umask() & S_IRWXUGO))`, so it
/// takes no group and no setgid bit from a setgid directory. The default access
/// list of the directory narrows the mode (`posix_acl_create`), but "Subvolumes
/// don't inherit ACLs" (`btrfs_create_new_inode`).
///
/// `subvolume` is what [`btrfs_ioctl_permission`] answered: the subvolume to
/// delete in place of the one that has the name by now.
#[inline(never)]
fn relay_fs_ioctl(
    ops: &dyn narf_filesystem::FileOps,
    cmd: u32,
    arg: u64,
    input: &[u8],
    out_size: usize,
    subvolume: Option<u64>,
) -> Option<Result<narf_filesystem::FsIoctlReply, narf_filesystem::FsError>> {
    if matches!(cmd, BTRFS_IOC_SUBVOL_CREATE | BTRFS_IOC_SUBVOL_CREATE_V2) {
        if let Some(dir) = ops.as_dir() {
            let mode = (0o777 & !current_umask()) as u16;
            let (uid, gid) = current_fs_ids();
            let attrs = narf_filesystem::NewDirAttrs {
                perms: inherit_acls_from_parent(&*dir, mode, true).mode & 0o777,
                uid,
                gid,
            };
            return poll_blocking(dir.ioctl_new_dir_async_scoped(cmd, arg, input, attrs));
        }
    }
    if let Some(id) = subvolume {
        // `struct btrfs_ioctl_vol_args_v2`: `flags` is at 16, `subvolid` at 56.
        // Flags that the driver does not know are its to refuse.
        let mut by_id = input.to_vec();
        let mut flags = BTRFS_SUBVOL_SPEC_BY_ID;
        if cmd == BTRFS_IOC_SNAP_DESTROY_V2 {
            flags |= u64::from_ne_bytes(input[16..24].try_into().unwrap());
        }
        by_id[16..24].copy_from_slice(&flags.to_ne_bytes());
        by_id[56..64].copy_from_slice(&id.to_ne_bytes());
        return poll_blocking(ops.ioctl_async_scoped(BTRFS_IOC_SNAP_DESTROY_V2, arg, &by_id, 0));
    }
    poll_blocking(ops.ioctl_async_scoped(cmd, arg, input, out_size))
}

/// [`btrfs_ioctl_permission`] for a snapshot of `source` in `destination`,
/// which `file` has open (`__btrfs_ioctl_snap_create`): "Subvolume creation is
/// not restricted, but snapshots are limited to own subvolumes only". A
/// filesystem without snapshots answers EOPNOTSUPP.
#[inline(never)]
fn btrfs_snapshot_permission(
    task: u64,
    file: Option<&crate::fd::OpenFileDescription>,
    source: &dyn narf_filesystem::DirOps,
    destination: &dyn narf_filesystem::DirOps,
) -> Result<(), i64> {
    match btrfs_ioctl_target(file) {
        BtrfsIoctlTarget::Btrfs(_) => {}
        BtrfsIoctlTarget::Server => return Ok(()),
        BtrfsIoctlTarget::Other => return Err(EOPNOTSUPP),
    }
    file_want_write(file)?;
    let (uid, gid) = source.dir_owners();
    if !inode_owner_or_capable(task, uid, gid) {
        return Err(EPERM);
    }
    may_create_in(destination, task).map_err(|errno| -errno)
}

// `drivers/tty/pty.c::ptm_open_peer` ends in `FD_ADD`, which is
// `FD_PREPARE` + `fd_publish` over `get_unused_fd_flags`: a descriptor table
// at RLIMIT_NOFILE is -EMFILE (the shared `errno::EMFILE`). These arms only
// became reachable when the fd table started enforcing the limit, and the
// -EBADF they inherited blamed the caller's ioctl descriptor, which was
// perfectly valid.
pub(crate) fn sys_ioctl(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let cmd = args.arg1 as u32;
    let arg = args.arg2 as usize;
    let task = current_task_id();
    // Clone the Arc out of the fd table so we drop the table lock
    // before invoking the FileOps::ioctl body (which may take
    // device-internal locks of its own).
    let entry = fd::with_table(task, |t| {
        let no_device_ioctl = t
            .description(fd)
            .is_some_and(|file| file.landlock_denies(crate::landlock::access_fs::IOCTL_DEV));
        // One that changes a filesystem goes by the mount that this very file
        // was opened on.
        let file = if matches!((cmd >> 8) & 0xff, BTRFS_IOCTL_MAGIC | FS_IOCTL_MAGIC)
            || super::handler_sys_file_attr::is_fileattr_ioctl(cmd)
        {
            t.description(fd)
        } else {
            None
        };
        t.get(fd).map(|e| {
            let status_flags = t.status_flags(fd).unwrap_or(e.status_flags);
            (e.ops.clone(), status_flags, no_device_ioctl, file)
        })
    });
    let (ops, status_flags, no_device_ioctl, file) = match entry {
        Some(Some(entry)) => entry,
        _ => {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
    };
    // `CLASS(fd, f)(fd)`: an `O_PATH` file is not open here. Nobody has checked
    // what it may be used for.
    if status_flags & crate::fd::O_PATH != 0 {
        ctx.set_return(errno_ret(EBADF));
        return;
    }
    // The numbers that `compat_sys_ioctl` makes for the VT layer are no program's.
    const VT_COMPAT: u32 = narf_filesystem::console_tty::COMPAT_VT_IOCTL;
    if matches!(cmd ^ VT_COMPAT, 0x4B66 | 0x4B67 | 0x4B72) && !ctx.in_ia32_syscall() {
        ctx.set_return(errno_ret(ENOTTY));
        return;
    }
    // `security_file_ioctl` -> `hook_file_ioctl_common`.
    if no_device_ioctl && !crate::landlock::device_ioctl_always_allowed(cmd) {
        ctx.set_return(errno_ret(EACCES));
        return;
    }
    if cmd == 0x541B {
        if let Some(fifo) = ops
            .as_any()
            .and_then(|any| any.downcast_ref::<narf_filesystem::fifo::FifoHandle>())
        {
            let bytes = (fifo.shared().unread_bytes() as i32).to_ne_bytes();
            // SAFETY: FIONREAD's output is one Linux int; the guarded copy
            // validates user memory and reports a protection fault as EFAULT.
            let result = unsafe { copy_to_user(arg as u64, &bytes) };
            ctx.set_return(if result.is_ok() {
                SyscallReturn::ok(0)
            } else {
                errno_ret(EFAULT)
            });
            return;
        }
    }
    // ── FIONBIO (0x5421) — generic O_NONBLOCK toggle ──────────────────
    //
    // `fs/ioctl.c::ioctl_fionbio`: read the `int` at `argp`; a non-zero value
    // sets O_NONBLOCK on the open file, zero clears it; return 0 (or EFAULT for
    // a bad pointer). Linux dispatches this in `do_vfs_ioctl` BEFORE reaching
    // `f_op->unlocked_ioctl`, so it works on any fd type — pipe, file, socket,
    // tty. Handled here for the same reason: it is a VFS flag toggle, not a
    // device op, and returning ENOTTY for it (the old default) broke every
    // Linux Rust binary — `std`'s `FileDesc::set_nonblocking` is
    // `ioctl(fd, FIONBIO, &on)`, so `Command::output()` (which sets its
    // stdout/stderr pipes non-blocking) panicked with "Inappropriate ioctl".
    const FIONBIO: u32 = 0x5421;
    if cmd == FIONBIO {
        let mut raw = [0u8; 4];
        // SAFETY: the UAPI argument is a single `int`; copy_from_user
        // range-validates the four bytes.
        if unsafe { copy_from_user(&mut raw, arg as u64) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let on = i32::from_ne_bytes(raw) != 0;
        // Keep O_NONBLOCK in sync across the same three sinks F_SETFL updates
        // (see sys_fcntl `F_SETFL`): a socket's own nonblock flag, the mqueue
        // state, and the fd-table status flags F_GETFL reports.
        if let Some(sock) = current_socket(fd) {
            sock.set_nonblock(on);
        }
        crate::mqueue::set_fd_nonblock(task, fd, on);
        let _ = fd::with_table(task, |t| {
            if let Some(old) = t.status_flags(fd) {
                let new = if on {
                    old | crate::fd::O_NONBLOCK
                } else {
                    old & !crate::fd::O_NONBLOCK
                };
                let _ = t.set_status_flags(fd, new);
            }
        });
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // ── TIOCCONS (0x541D) — redirect /dev/console output ──────────────
    //
    // `drivers/tty/tty_io.c::tioccons`. Handled here because the redirect
    // keeps a reference to the open file itself, which only this layer has:
    //
    //     if (!capable(CAP_SYS_ADMIN)) return -EPERM;
    //     if (file->f_op->write_iter == redirected_tty_write) {
    //             /* /dev/console: drop the redirect */ ... return 0;
    //     }
    //     if (file->f_op->write_iter != tty_write) return -ENOTTY;
    //     if (!(file->f_mode & FMODE_WRITE)) return -EBADF;
    //     ...
    //     if (redirect) return -EBUSY;
    //     redirect = get_file(file);
    const TIOCCONS: u32 = narf_filesystem::devfs_pty::TIOCCONS;
    if cmd == TIOCCONS {
        const CONSOLE_RDEV: u64 = narf_filesystem::devfs::linux_makedev(5, 1);
        let hung_up = ops.tty_id().is_none()
            && ops.as_pty_master_id().is_none()
            && ops.tty_fg_pgrp().is_some();
        let r = if hung_up {
            // `hung_up_tty_ioctl`.
            errno_ret(EIO)
        } else if !capable(CAP_SYS_ADMIN) {
            errno_ret(EPERM)
        } else if ops.rdev() == CONSOLE_RDEV && ops.tty_id().is_some() {
            drop(narf_filesystem::console_tty::take_redirect());
            SyscallReturn::ok(0)
        } else if ops.tty_id().is_none() {
            errno_ret(ENOTTY)
        } else if !crate::fd::opened_for_writing(status_flags) {
            errno_ret(EBADF)
        } else if narf_filesystem::console_tty::set_redirect(ops.clone()).is_err() {
            errno_ret(EBUSY)
        } else {
            SyscallReturn::ok(0)
        };
        ctx.set_return(r);
        return;
    }
    // ── nsfs (`fs/nsfs.c::ns_ioctl`) ──────────────────────────────────
    //
    // Handled here rather than behind `FileOps::ioctl` because four of
    // these mint a new fd, and the fd table belongs to this layer — the
    // same reason TIOCGPTPEER and DRM_IOCTL_PRIME_HANDLE_TO_FD are here.
    //
    // Gated on the fd actually being an ns-fd: the 0xb7 ioctl type is
    // nsfs's, but a caller aiming it at some other descriptor should get
    // that descriptor's answer, not a namespace error.
    #[cfg(feature = "container")]
    if super::handler_nsfs::is_nsfs_ioctl(cmd) {
        if let Some(held) = ops
            .as_any()
            .and_then(|a| a.downcast_ref::<crate::namespaces::NsFd>())
            .map(|nsfd| nsfd.held().clone())
        {
            let r = super::handler_nsfs::nsfs_ioctl(task, &held, cmd, arg);
            ctx.set_return(SyscallReturn::ok(r as u64));
            return;
        }
    }
    // ── FS_IOC_GETFLAGS / FS_IOC_SETFLAGS — `chattr`'s inode flags ────
    //
    // `fs/ioctl.c::do_vfs_ioctl`. Handled here rather than in
    // `FileOps::ioctl` because the VFS enforces the flags; a filesystem only
    // stores them. One without them may answer the command itself.
    if super::handler_sys_file_attr::is_fileattr_ioctl(cmd) {
        let done =
            super::handler_sys_file_attr::fileattr_ioctl(&ops, file.as_deref(), cmd, arg as u64);
        if let Some(done) = done {
            ctx.set_return(match done {
                Ok(()) => SyscallReturn::ok(0),
                Err(errno) => errno_ret(errno),
            });
            return;
        }
    }
    // Every filesystem that trims starts with
    // `if (!capable(CAP_SYS_ADMIN)) return -EPERM;` (`ext4_ioctl`,
    // `btrfs_ioctl_fitrim`, `fat_ioctl_fitrim`, ...).
    const FITRIM: u32 = 0xc018_5879;
    if cmd == FITRIM && !capable(CAP_SYS_ADMIN) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }

    // Btrfs snapshot ioctls embed a source directory fd in their 4096-byte
    // argument. Resolve that process-local fd here, then pass a stable DirOps
    // object through the VFS snapshot surface; filesystem drivers must never
    // reach into a caller's descriptor table.
    const BTRFS_IOC_SNAP_CREATE: u32 = 0x5000_9401;
    const BTRFS_IOC_SNAP_CREATE_V2: u32 = 0x5000_9417;
    const BTRFS_SUBVOL_RDONLY: u64 = 1 << 1;
    const BTRFS_SUBVOL_QGROUP_INHERIT: u64 = 1 << 2;
    if matches!(cmd, BTRFS_IOC_SNAP_CREATE | BTRFS_IOC_SNAP_CREATE_V2) {
        let mut input = [0u8; 4096];
        // SAFETY: both snapshot UAPIs are _IOW with an exact 4096-byte
        // argument; copy_from_user validates the complete range.
        if unsafe { copy_from_user(&mut input, arg as u64) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let source_fd = i64::from_ne_bytes(input[0..8].try_into().unwrap());
        if source_fd < 0 || source_fd > i64::from(u32::MAX) {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
        let (name_offset, readonly, quota) = if cmd == BTRFS_IOC_SNAP_CREATE_V2 {
            let flags = u64::from_ne_bytes(input[16..24].try_into().unwrap());
            if flags & !(BTRFS_SUBVOL_RDONLY | BTRFS_SUBVOL_QGROUP_INHERIT) != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            let quota = if flags & BTRFS_SUBVOL_QGROUP_INHERIT != 0 {
                let inherit_size =
                    match usize::try_from(u64::from_ne_bytes(input[24..32].try_into().unwrap())) {
                        Ok(n) if (72..=4096).contains(&n) => n,
                        _ => {
                            ctx.set_return(errno_ret(EINVAL));
                            return;
                        }
                    };
                let inherit_ptr = u64::from_ne_bytes(input[32..40].try_into().unwrap());
                let mut payload = alloc::vec![0u8; inherit_size];
                // SAFETY: the UAPI size is page-bounded and copy_from_user
                // validates the separately pointed-to inheritance payload.
                if unsafe { copy_from_user(&mut payload, inherit_ptr) }.is_err() {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
                let inherit_flags = u64::from_ne_bytes(payload[0..8].try_into().unwrap());
                let count =
                    match usize::try_from(u64::from_ne_bytes(payload[8..16].try_into().unwrap())) {
                        Ok(count) => count,
                        Err(_) => {
                            ctx.set_return(errno_ret(EINVAL));
                            return;
                        }
                    };
                if inherit_flags & !1 != 0
                    || u64::from_ne_bytes(payload[16..24].try_into().unwrap()) != 0
                    || u64::from_ne_bytes(payload[24..32].try_into().unwrap()) != 0
                    || inherit_size != 72usize.saturating_add(count.saturating_mul(8))
                {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
                let mut limit = [0u64; 5];
                for (idx, value) in limit.iter_mut().enumerate() {
                    let off = 32 + idx * 8;
                    *value = u64::from_ne_bytes(payload[off..off + 8].try_into().unwrap());
                }
                if limit[0] & !0x3f != 0 {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
                let mut parents = alloc::vec::Vec::with_capacity(count);
                for idx in 0..count {
                    let off = 72 + idx * 8;
                    parents.push(u64::from_ne_bytes(
                        payload[off..off + 8].try_into().unwrap(),
                    ));
                }
                Some(narf_filesystem::FsQuotaInherit {
                    flags: inherit_flags,
                    parents,
                    limit,
                })
            } else {
                None
            };
            (56usize, flags & BTRFS_SUBVOL_RDONLY != 0, quota)
        } else {
            (8usize, false, None)
        };
        let raw_name = &input[name_offset..];
        let Some(end) = raw_name.iter().position(|&byte| byte == 0) else {
            ctx.set_return(errno_ret(EINVAL));
            return;
        };
        let Ok(name) = core::str::from_utf8(&raw_name[..end]) else {
            ctx.set_return(errno_ret(EINVAL));
            return;
        };
        let source = fd::with_table(task, |t| {
            t.get(source_fd as u32).and_then(|entry| entry.ops.as_dir())
        })
        .flatten();
        let Some(source) = source else {
            ctx.set_return(errno_ret(EBADF));
            return;
        };
        let Some(destination) = ops.as_dir() else {
            ctx.set_return(errno_ret(ENOTTY));
            return;
        };
        if let Err(errno) =
            btrfs_snapshot_permission(task, file.as_deref(), &*source, &*destination)
        {
            ctx.set_return(errno_ret(errno));
            return;
        }
        let result = match quota {
            Some(quota) => {
                poll_blocking(destination.snapshot_with_quota_async(source, name, readonly, quota))
            }
            None => poll_blocking(destination.snapshot_async(source, name, readonly)),
        };
        let rc = match result {
            Some(Ok(())) => 0,
            Some(Err(narf_filesystem::FsError::CrossDevice)) => -EXDEV,
            Some(Err(narf_filesystem::FsError::ReadOnly)) => -EROFS,
            Some(Err(narf_filesystem::FsError::Unsupported)) => -EOPNOTSUPP,
            Some(Err(narf_filesystem::FsError::NotFound)) => -ENOENT,
            Some(Err(narf_filesystem::FsError::QuotaExceeded)) => -EDQUOT,
            _ => -(EINVAL),
        };
        ctx.set_return(SyscallReturn::ok(rc as u64));
        return;
    }
    // FUSE_DEV_IOC_CLONE attaches this freshly opened `/dev/fuse` fd to
    // the connection named by the u32 source fd at `arg`. Linux implements
    // this in fs/fuse/dev.c because it must inspect and replace fd-private
    // state; keep the same split here rather than exposing fd tables to VFS.
    if cmd == narf_filesystem::fuse_conn::DevFuse::DEV_IOC_CLONE {
        let mut oldfd_bytes = [0u8; core::mem::size_of::<u32>()];
        // SAFETY: copy_from_user validates the user range and performs the
        // architecture's required user-access bracketing.
        if unsafe { copy_from_user(&mut oldfd_bytes, arg as u64) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let oldfd = u32::from_ne_bytes(oldfd_bytes);
        let source = fd::with_table(task, |t| t.get(oldfd).map(|e| e.ops.clone())).flatten();
        let Some(source) = source else {
            ctx.set_return(errno_ret(EINVAL));
            return;
        };
        let cloned = match narf_filesystem::fuse_conn::DevFuse::clone_endpoint(&ops, &source) {
            Ok(cloned) => cloned,
            Err(_) => {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
        };
        let replaced = fd::with_table(task, |t| {
            let Some(mut entry) = t.get_mut(fd) else {
                return false;
            };
            entry.ops = cloned;
            drop(entry);
            t.set_offset(fd, 0);
            true
        })
        .unwrap_or(false);
        ctx.set_return(SyscallReturn::ok(if replaced {
            0
        } else {
            (-EBADF) as u64
        }));
        return;
    }
    if cmd == narf_filesystem::fuse_conn::DevFuse::DEV_IOC_BACKING_OPEN {
        let Some(conn) = narf_filesystem::fuse_conn::DevFuse::connection_of(&ops) else {
            ctx.set_return(errno_ret(EINVAL));
            return;
        };
        let mut map = [0u8; 16];
        // SAFETY: copy_from_user validates and brackets the declared UAPI
        // `struct fuse_backing_map`.
        if unsafe { copy_from_user(&mut map, arg as u64) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        match fuse_backing_open(task, &conn, &map) {
            Ok(id) => ctx.set_return(SyscallReturn::ok(id as u64)),
            Err(errno) => ctx.set_return(errno_ret(errno)),
        }
        return;
    }
    if cmd == narf_filesystem::fuse_conn::DevFuse::DEV_IOC_BACKING_CLOSE {
        let Some(conn) = narf_filesystem::fuse_conn::DevFuse::connection_of(&ops) else {
            ctx.set_return(errno_ret(EINVAL));
            return;
        };
        let mut id_bytes = [0u8; core::mem::size_of::<u32>()];
        // SAFETY: copy_from_user validates and brackets the u32 argument.
        if unsafe { copy_from_user(&mut id_bytes, arg as u64) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        // `fuse_backing_close`: `if (!fc->passthrough || !capable(CAP_SYS_ADMIN))`.
        if !conn.passthrough() || !capable(CAP_SYS_ADMIN) {
            ctx.set_return(errno_ret(EPERM));
            return;
        }
        match conn.unregister_backing(i32::from_ne_bytes(id_bytes)) {
            Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
            Err(narf_filesystem::FsError::NotFound) => ctx.set_return(errno_ret(ENOENT)),
            Err(_) => ctx.set_return(errno_ret(EINVAL)),
        }
        return;
    }
    // Job-control ioctls need caller process state, fd access mode, PID
    // namespace translation, and Linux errno ordering. Keep that policy here,
    // one for every tty; the filesystem object owns only the raw tty control
    // state. A console's nodes (`/dev/console`, `/dev/tty`, `/dev/ttyN`) and fd
    // 0's `ConsoleFile` share their port's foreground group, kept in task-id
    // space (what `read_pgid` and the SIGTTIN check compare).
    {
        use narf_filesystem::devfs_pty::{
            TCFLSH, TCSBRK, TCSETS, TCSETS2, TCSETSF, TCSETSF2, TCSETSW, TCSETSW2, TCXONC,
            TIOCGPGRP, TIOCGSID, TIOCNOTTY, TIOCSCTTY, TIOCSETD, TIOCSPGRP, TIOCVHANGUP,
        };

        let master_id = ops.as_pty_master_id();
        if let Some(tty_id) = master_id.or(ops.tty_id()) {
            // `tty_check_change`, before the argument is looked at. On a master
            // `set_termios` and `tiocspgrp` ask about the slave (`real_tty`),
            // the others about the master, which is nobody's terminal.
            let changes = match cmd {
                TCSETS | TCSETSW | TCSETSF | TCSETS2 | TCSETSW2 | TCSETSF2 | TIOCSPGRP => true,
                TCSBRK | TCXONC | TCFLSH | TIOCSETD => master_id.is_none(),
                _ => false,
            };
            if changes {
                let fg = ops.tty_fg_pgrp().unwrap_or(0);
                if let Err(denied) = tty_check_change(task, tty_id, fg, SIGTTOU) {
                    match denied {
                        // `tiocspgrp`: `if (retval == -EIO) return -ENOTTY;`.
                        TtyDenied::Errno(EIO) if cmd == TIOCSPGRP => {
                            ctx.set_return(errno_ret(ENOTTY));
                        }
                        denied => denied.finish(ctx),
                    }
                    return;
                }
            }
            let console = narf_filesystem::console_tty::port_by_id(tty_id);
            // `current->signal->tty == real_tty`.
            let is_ctty = || match console {
                Some(_) => console_is_ctty(task, tty_id),
                None => task_ctty(task) == Some(tty_id),
            };
            match cmd {
                TIOCSCTTY => {
                    let readable = crate::fd::opened_for_reading(status_flags);
                    let result = ops.tty_acquire_controlling(arg, readable);
                    let rc = match result {
                        Ok(true) => 0,
                        Ok(false) | Err(narf_filesystem::FsError::Unsupported) => -ENOTTY,
                        Err(narf_filesystem::FsError::OperationNotPermitted) => -EPERM,
                        Err(narf_filesystem::FsError::Io(_)) => -EIO,
                        Err(_) => -EINVAL,
                    };
                    ctx.set_return(SyscallReturn::ok(rc as u64));
                    return;
                }
                // `current->signal->tty != tty`, so never through a master. A
                // console's file answers for itself.
                TIOCNOTTY if console.is_none() => {
                    if master_id.is_some() || !is_ctty() {
                        ctx.set_return(errno_ret(ENOTTY));
                        return;
                    }
                    no_tty(task);
                    ctx.set_return(SyscallReturn::ok(0));
                    return;
                }
                // A pty hangs itself up.
                TIOCVHANGUP if console.is_some() => {
                    if !capable(CAP_SYS_ADMIN) {
                        ctx.set_return(errno_ret(EPERM));
                        return;
                    }
                    if let Some(port) = console {
                        console_vhangup(port);
                    }
                    ctx.set_return(SyscallReturn::ok(0));
                    return;
                }
                TIOCGPGRP | TIOCGSID => {
                    // Linux lets a PTY master query its slave control state,
                    // but any other fd must be the caller's controlling tty.
                    if master_id.is_none() && !is_ctty() {
                        ctx.set_return(errno_ret(ENOTTY));
                        return;
                    }
                    let raw = match (cmd, console) {
                        (TIOCGPGRP, Some(port)) => port.fg_pgrp_or_install(current_task_pgid()),
                        (TIOCGPGRP, None) => ops.tty_fg_pgrp().unwrap_or(0),
                        // The caller's session is the one that has it.
                        (_, Some(_)) => read_sid(process_state_key(task)),
                        (_, None) => match ops.tty_session() {
                            Some(0) | None => {
                                ctx.set_return(errno_ret(ENOTTY));
                                return;
                            }
                            Some(sid) => sid,
                        },
                    };
                    let visible = pgid_to_user(raw) as i32;
                    // SAFETY: copy_to_user validates the complete pid_t output
                    // after all ownership/session checks, matching Linux.
                    if unsafe { copy_to_user(arg as u64, &visible.to_ne_bytes()) }.is_err() {
                        ctx.set_return(errno_ret(EFAULT));
                    } else {
                        ctx.set_return(SyscallReturn::ok(0));
                    }
                    return;
                }
                TIOCSPGRP => {
                    let caller_sid = read_sid(process_state_key(task));
                    if !is_ctty() || (console.is_none() && ops.tty_session() != Some(caller_sid)) {
                        ctx.set_return(errno_ret(ENOTTY));
                        return;
                    }
                    let mut raw_input = [0u8; core::mem::size_of::<i32>()];
                    // SAFETY: copy_from_user validates the complete pid_t
                    // after tty ownership, preserving Linux's errno order.
                    if unsafe { copy_from_user(&mut raw_input, arg as u64) }.is_err() {
                        ctx.set_return(errno_ret(EFAULT));
                        return;
                    }
                    let visible = i32::from_ne_bytes(raw_input);
                    if visible < 0 {
                        ctx.set_return(errno_ret(EINVAL));
                        return;
                    }
                    let pgrp = pgid_from_user(visible as u64);
                    let Some(group_sid) = (pgrp != 0).then(|| session_of_pgrp(pgrp)).flatten()
                    else {
                        ctx.set_return(errno_ret(ESRCH));
                        return;
                    };
                    if group_sid != caller_sid {
                        ctx.set_return(errno_ret(EPERM));
                        return;
                    }
                    let set = match console {
                        Some(port) => {
                            port.set_fg_pgrp(pgrp);
                            true
                        }
                        None => ops.set_tty_fg_pgrp(pgrp),
                    };
                    if set {
                        ctx.set_return(SyscallReturn::ok(0));
                    } else {
                        ctx.set_return(errno_ret(ENOTTY));
                    }
                    return;
                }
                _ => {}
            }
        }
    }

    // Wave-76 special-case: TIOCGPTPEER allocates a fresh slave fd in
    // the caller's table. The fd-allocation side lives here (not in the
    // filesystem crate), so we hijack the dispatch before delegating.
    if cmd == narf_filesystem::devfs_pty::TIOCGPTPEER {
        // `tty_ioctl` handles TIOCGPTPEER for every tty and `ptm_open_peer`
        // refuses anything but a pty master with EIO
        // (`if (tty->driver != ptm_driver) return -EIO;`). A file that is no
        // tty never reaches `tty_ioctl`: vfs_ioctl answers ENOTTY. One that is
        // hung up has a foreground group but no id (`hung_up_tty_ioctl`: EIO).
        let idx = match ops.as_pty_master_id() {
            Some(i) => i,
            None => {
                let tty = ops.tty_id().is_some() || ops.tty_fg_pgrp().is_some();
                let errno = if tty { EIO } else { ENOTTY };
                ctx.set_return(errno_ret(errno));
                return;
            }
        };
        let slave = match narf_filesystem::devfs_pty::pts_open_peer(idx) {
            Some(Ok(s)) => s,
            Some(Err(())) => {
                // EIO: slave still locked.
                ctx.set_return(errno_ret(EIO));
                return;
            }
            None => {
                ctx.set_return(errno_ret(ENOTTY));
                return;
            }
        };
        let ops_dyn: TcbArc<dyn narf_filesystem::FileOps> = slave;
        let peer = TcbArc::clone(&ops_dyn);
        // `FD_ADD(flags, dentry_open(slave, flags))`: O_CLOEXEC becomes the
        // new descriptor's FD_CLOEXEC, and the open file description keeps
        // the access mode and the F_SETFL bits (O_NONBLOCK, O_APPEND, ...)
        // exactly as open(2) would — `do_dentry_open` drops O_CREAT/O_EXCL/
        // O_NOCTTY/O_TRUNC, and O_CLOEXEC is not a file status flag.
        let open_flags = arg as u32;
        let peer_path = pty_peer_path(task, fd, idx);
        // `dentry_open` has the `security_file_open` of any open.
        let access = open_flags & fd::O_ACCMODE;
        let open_for = crate::landlock::OpenFor {
            read: access == 0 || access == 2,
            write: access == 1 || access == 2,
            exec: false,
        };
        let allowed = match &peer_path {
            Some(path) => {
                let file = crate::landlock::Found::File(&*ops_dyn);
                crate::landlock::file_open(task, path, file, open_for)
            }
            None if crate::landlock::restricts_files(task) => Err(EACCES),
            None => Ok(0),
        };
        let landlock_denied = match allowed {
            Ok(denied) => denied,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        };
        let new_fd = fd::reserve(task).and_then(|mut reservation| {
            reservation.deny_landlock(landlock_denied);
            reservation.install(fd::FdEntry {
                ops: ops_dyn,
                offset: 0,
                flags: if open_flags & fd::O_CLOEXEC != 0 {
                    fd::FD_CLOEXEC
                } else {
                    0
                },
                status_flags: open_flags & (fd::O_ACCMODE | fd::O_SETFL_MASK),
            })
        });
        match new_fd {
            Some(f) => {
                // It is an open of the slave like any other (`tty_open`).
                if open_flags & 0o400 == 0 {
                    // Without O_NOCTTY.
                    tty_open_set_tty(task, &*peer, fd::opened_for_reading(open_flags));
                }
                // `ptm_open_peer` opens `{devpts_mntget(master), slave
                // dentry}`, so the new file has a path like any open(2)
                // result and `/proc/<pid>/fd/<n>` reads `/dev/pts/<N>`. glibc
                // `openpty` gets its slave this way and `ttyname` resolves it
                // through that link; without a path sshd dies with "openpty
                // returns device for which ttyname fails".
                if let Some(path) = peer_path {
                    let mount_id = current_mount_id_at(&path);
                    crate::mqueue::register_fd_path_owned(task, f, path, mount_id);
                    crate::fsnotify::hooks::opened(task, f);
                }
                ctx.set_return(SyscallReturn::ok(f as u64));
            }
            None => ctx.set_return(errno_ret(EMFILE)),
        }
        return;
    }
    // DRM_IOCTL_PRIME_HANDLE_TO_FD (_IOWR('d'=0x64, 0x2d, drm_prime_handle)):
    // export a GEM handle on a DRM card as a fresh mmap-able dma-buf fd. Like
    // TIOCGPTPEER, the fd-allocation side must live HERE (the syscall layer
    // owns the fd table); the gpu driver only supplies the buffer FileOps
    // (`FileOps::drm_prime_export_file`). Mesa GBM's gbm_bo_get_fd relies on this to
    // CPU-mmap the kwin QPainter swapchain buffer — without it kwin logged
    // "drmPrimeHandleToFD() failed: Not a tty" and could not render.
    if (cmd & 0xFF) == 0x2d && ((cmd >> 8) & 0xFF) == 0x64 {
        // Export works from a card node OR a render node: Mesa may export
        // from either fd it holds. The handle is looked up in that open.
        if ops.as_drm_card_index().is_some() || ops.as_drm_render_index().is_some() {
            // struct drm_prime_handle { u32 handle; u32 flags; s32 fd; }
            let handle = read_user_u32(arg as u64);
            // UAPI drm.h aliases DRM_CLOEXEC to O_CLOEXEC (0x80000) and
            // DRM_RDWR to O_RDWR (0x2); they are open(2) flags, not compact
            // DRM-private bits.
            let prime_flags = read_user_u32(arg as u64 + 4);
            // Linux validates flags before looking up the GEM handle.
            const DRM_CLOEXEC: u32 = 0x80000;
            const DRM_RDWR: u32 = 0x2;
            if prime_flags & !(DRM_CLOEXEC | DRM_RDWR) != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            let dmabuf = match ops.drm_prime_export_file(handle) {
                Ok(file) => file,
                Err(narf_filesystem::FsError::NotFound | narf_filesystem::FsError::Unsupported) => {
                    ctx.set_return(errno_ret(ENOENT));
                    return;
                }
                Err(narf_filesystem::FsError::OutOfMemory) => {
                    ctx.set_return(errno_ret(ENOMEM));
                    return;
                }
                Err(_) => {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
            };
            let new_fd = fd::install(
                task,
                fd::FdEntry {
                    ops: dmabuf,
                    offset: 0,
                    flags: if prime_flags & DRM_CLOEXEC != 0 {
                        crate::fd::FD_CLOEXEC
                    } else {
                        0
                    },
                    // drm_gem_prime_export passes DRM_RDWR through to the
                    // dma-buf file's O_ACCMODE. Losing it makes a writable
                    // shared mmap fail EACCES before reaching the GPU backend.
                    status_flags: if prime_flags & DRM_RDWR != 0 {
                        crate::fd::O_RDWR
                    } else {
                        crate::fd::O_RDONLY
                    },
                },
            );
            match new_fd {
                Some(f) => {
                    write_user_u32(arg as u64 + 8, f); // drm_prime_handle.fd
                    ctx.set_return(SyscallReturn::ok(0));
                }
                None => ctx.set_return(errno_ret(EMFILE)),
            }
            return;
        }
    }
    // DRM_IOCTL_PRIME_FD_TO_HANDLE (_IOWR('d'=0x64, 0x2e, drm_prime_handle)):
    // re-import a PRIME dma-buf fd back to a GEM handle on this card — the
    // partner of HANDLE_TO_FD. A compositor exports its render buffer, then
    // imports it to build a scannable KMS framebuffer. Without it kwin logged
    // "drmPrimeFDToHandle() failed" → "Failed to create dumb framebuffer" →
    // "Applying output config failed!".
    //
    // The gate accepts EITHER a card node OR a render node: Mesa opens the
    // RENDER node (renderD128) for its GBM/EGL context and imports the
    // compositor's scanout dma-buf THERE, not on the card node. Gating this on
    // `as_drm_card_index()` alone (a card-only check) made the render-node
    // import fall through to the driver dispatch → -EOPNOTSUPP →
    // `eglCreateImageKHR(EGL_LINUX_DMA_BUF_EXT)` = EGL_BAD_ALLOC → kwin never
    // reached OpenGL compositing / modeset (the CachyOS greeter stayed black).
    // The import body itself is node-independent — it only resolves the
    // dma-buf's `as_prime_gem_handle`, never the DRM index — so accepting the
    // render node here is sufficient.
    if (cmd & 0xFF) == 0x2e
        && ((cmd >> 8) & 0xFF) == 0x64
        && (ops.as_drm_card_index().is_some() || ops.as_drm_render_index().is_some())
    {
        // struct drm_prime_handle { u32 handle; u32 flags; s32 fd; }
        let dmabuf_fd = read_user_u32(arg as u64 + 8);
        let Some(buf_ops) =
            fd::with_table(task, |t| t.get(dmabuf_fd).map(|e| e.ops.clone())).flatten()
        else {
            // dma_buf_get() returns EBADF when the descriptor is not open.
            ctx.set_return(errno_ret(EBADF));
            return;
        };
        let imported = match ops.drm_prime_import_file(&buf_ops) {
            Ok(handle) => Ok(handle),
            Err(narf_filesystem::FsError::Unsupported) => buf_ops.as_prime_gem_handle().ok_or(()),
            Err(narf_filesystem::FsError::OutOfMemory) => {
                ctx.set_return(errno_ret(ENOMEM));
                return;
            }
            Err(_) => Err(()),
        };
        match imported {
            Ok(h) => {
                write_user_u32(arg as u64, h); // drm_prime_handle.handle
                ctx.set_return(SyscallReturn::ok(0));
            }
            Err(()) => {
                ctx.set_return(errno_ret(EINVAL));
            }
        }
        return;
    }
    // PIDFD_GET_*_NAMESPACE (_IO(0xFF, 1..=10)): mint an fd on the pidfd
    // target's namespace of the requested flavour (Linux 6.13 pidfs
    // ioctls; `fs/pidfs.c::pidfd_ioctl`). systemd 258's
    // `pidref_namespace_open_by_type()` tries this FIRST; on ENOTTY it
    // falls back to opening `/proc/<pid>/ns/<flavour>`, and when THAT
    // ENOENTs with /proc mounted it maps the miss to -ENOPKG — an errno
    // its callers treat as a hard error. Concretely: the service
    // executor's `is_idmapping_supported()` probe (setup_exec_directory,
    // RuntimeDirectory=) calls `userns_acquire()` → this ioctl; without
    // it every service with RuntimeDirectory= exits 233/RUNTIME_DIRECTORY
    // ("journald/logind/udevd failed with result 'exit-code'"). The fd
    // returned here is a real `NsFd`, so a later `setns(2)` on it works
    // (sys_setns downcasts via as_any).
    #[cfg(feature = "container")]
    if (0xff01..=0xff0a).contains(&cmd) {
        if let Some(state) = crate::pidfd::state_of(&*ops) {
            use crate::namespaces::NsFlavour;
            let flavour = match cmd & 0xFF {
                1 => Some(NsFlavour::Cgroup),
                2 => Some(NsFlavour::Ipc),
                3 => Some(NsFlavour::Mnt),
                4 => Some(NsFlavour::Net),
                // 5 = PID ns, 6 = PID-for-children: NARF tracks one
                // per-task pid-ns, serve it for both.
                5 | 6 => Some(NsFlavour::Pid),
                7 => Some(NsFlavour::Time),
                8 => Some(NsFlavour::TimeForChildren),
                9 => Some(NsFlavour::User),
                10 => Some(NsFlavour::Uts),
                _ => None,
            };
            let Some(target_task) = pidfd_task(&state) else {
                ctx.set_return(errno_ret(ESRCH));
                return;
            };
            if arg != 0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            // `pidfd_ioctl`: a task without an `nsproxy`.
            if target_task != task && crate::task::task_has_exited(target_task) {
                ctx.set_return(errno_ret(ESRCH));
                return;
            }
            // It mirrors `proc_ns_get_link`: a namespace of another process
            // takes ptrace access to it.
            if !may_follow_proc_fd(task, target_task, PtraceCreds::Fs) {
                ctx.set_return(errno_ret(EACCES));
                return;
            }
            if let Some(nsfd) = flavour.and_then(|f| namespace_fd_for_task(target_task, f)) {
                let ops_dyn: TcbArc<dyn narf_filesystem::FileOps> = nsfd;
                // Linux mints these O_CLOEXEC (pidfs open_namespace).
                let new_fd = fd::install(
                    task,
                    fd::FdEntry {
                        ops: ops_dyn,
                        offset: 0,
                        flags: crate::fd::FD_CLOEXEC,
                        status_flags: 0,
                    },
                );
                match new_fd {
                    Some(f) => ctx.set_return(SyscallReturn::ok(f as u64)),
                    None => ctx.set_return(errno_ret(EMFILE)),
                }
                return;
            }
            // It exited meanwhile.
            if flavour.is_some() && crate::task::task_has_exited(target_task) {
                ctx.set_return(errno_ret(ESRCH));
                return;
            }
        }
        // Not a pidfd / unmodelled flavour: fall through → generic
        // ENOTTY, which systemd tolerates (pre-pidfs kernel shape).
    }
    // PIDFD_GET_INFO (_IOWR(0xFF, 11, struct pidfd_info)): resolve a pidfd
    // to its target's pid/creds. systemd 258's `pidfd_get_pid()` tries this
    // ioctl FIRST (kernel 6.13+ path) after `pidfd_spawn`, to turn the
    // clone3-minted pidfd into a PidRef; on failure it falls back to parsing
    // `/proc/self/fdinfo/<n>` (which NARF doesn't render a "Pid:" line for).
    // Matched on magic+nr+direction with ANY size so binaries built against
    // older/newer uapi headers (the size is baked into the cmd) all land here.
    // Linux ref: `fs/pidfs.c::pidfd_info` + `include/uapi/linux/pidfd.h`.
    if (cmd & 0xFF) == 11 && ((cmd >> 8) & 0xFF) == 0xFF && (cmd >> 30) == 0x3 {
        if let Some(state) = crate::pidfd::state_of(&*ops) {
            let user_size = ((cmd >> 16) & 0x3FFF) as usize;
            const PIDFD_INFO_SIZE_VER0: usize = 64;
            if user_size < PIDFD_INFO_SIZE_VER0 {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            const PIDFD_INFO_PID: u64 = 1 << 0;
            const PIDFD_INFO_CREDS: u64 = 1 << 1;
            // struct pidfd_info (uapi VER2, 80 bytes): mask@0 cgroupid@8
            // pid@16 tgid@20 ppid@24 ruid@28 rgid@32 euid@36 egid@40
            // suid@44 sgid@48 fsuid@52 fsgid@56 exit_code@60
            // coredump_mask@64 coredump_signal@68 supported_mask@72.
            let mut info = [0u8; 80];
            info[0..8].copy_from_slice(&(PIDFD_INFO_PID | PIDFD_INFO_CREDS).to_ne_bytes());
            // Report pid/tgid/ppid in the CALLER's PID namespace view (the
            // process issuing the ioctl) — `target` and the parent are outer
            // ProcessIds. Identity in the root namespace.
            let caller = current_task_id();
            let Some(cred_task) = pidfd_task(&state) else {
                ctx.set_return(errno_ret(ESRCH));
                return;
            };
            let target = task_to_pid_raw(cred_task).unwrap_or(state.pid);
            let pid32 = report_pid_to(caller, state.pid) as u32;
            let tgid32 = report_pid_to(caller, target) as u32;
            info[16..20].copy_from_slice(&pid32.to_ne_bytes()); // pid
            info[20..24].copy_from_slice(&tgid32.to_ne_bytes()); // tgid
            let ppid = parent_of_get(target)
                .map(|p| report_pid_to(caller, task_to_pid_raw(p).unwrap_or(p)) as u32)
                .unwrap_or(0);
            info[24..28].copy_from_slice(&ppid.to_ne_bytes());
            // ruid, rgid, euid, egid, suid, sgid, fsuid, fsgid in the
            // caller's user namespace.
            let ug = read_uidgid(cred_task);
            let pairs = [
                (ug.uid, ug.gid),
                (ug.euid, ug.egid),
                (ug.suid, ug.sgid),
                (ug.fsuid, ug.fsgid),
            ];
            for (i, (uid, gid)) in pairs.into_iter().enumerate() {
                let (uid, gid) = (uid_to_user(caller, uid), gid_to_user(caller, gid));
                info[28 + 8 * i..][..4].copy_from_slice(&uid.to_ne_bytes());
                info[32 + 8 * i..][..4].copy_from_slice(&gid.to_ne_bytes());
            }
            let n = core::cmp::min(user_size, info.len());
            // SAFETY: `arg` is the user struct pointer for an _IOWR ioctl;
            // copy_to_user range-validates and SMAP-brackets the write of
            // min(user-declared size, our struct) bytes.
            if unsafe { copy_to_user(arg as u64, &info[..n]) }.is_err() {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
            return;
        }
        // Not a pidfd: fall through — Linux returns ENOTTY via the
        // default file_operations dispatch, which the generic arm below
        // reproduces (FsError::Unsupported → ENOTTY).
    }
    // `virtio_gpu_execbuffer_ioctl()` creates an optional sync_file, while fd
    // allocation belongs to the syscall layer in NARF.  Reserve the output fd
    // before submitting, matching Linux's get_unused_fd_flags(O_CLOEXEC): an
    // exhausted descriptor table returns EMFILE and no GPU work is queued.
    const DRM_IOCTL_VIRTGPU_EXECBUFFER: u32 = 0xc040_6442;
    const VIRTGPU_EXECBUF_FENCE_FD_IN: u32 = 0x01;
    const VIRTGPU_EXECBUF_FENCE_FD_OUT: u32 = 0x02;
    const VIRTGPU_EXECBUF_RING_IDX: u32 = 0x04;
    let is_virtgpu_execbuffer = cmd == DRM_IOCTL_VIRTGPU_EXECBUFFER
        && (ops.as_drm_card_index().is_some() || ops.as_drm_render_index().is_some());
    let mut out_fence = None;
    if is_virtgpu_execbuffer {
        let mut execbuf = [0u8; 64];
        // SAFETY: the ioctl encoding fixes the payload at 64 bytes and the
        // uaccess helper validates that complete input range.
        if unsafe { copy_from_user(&mut execbuf, arg as u64) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        let flags = u32::from_ne_bytes(execbuf[0..4].try_into().unwrap());
        let known_flags =
            VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX;
        if flags & !known_flags != 0 {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        if flags & VIRTGPU_EXECBUF_FENCE_FD_OUT != 0 {
            let reservation = match fd::reserve_checked(task) {
                Ok(reservation) => reservation,
                Err(error) => {
                    ctx.set_return(errno_ret(copy_fs_errno(error)));
                    return;
                }
            };
            out_fence = Some(reservation);
        }
        if flags & VIRTGPU_EXECBUF_FENCE_FD_IN != 0 {
            let in_fence = i32::from_ne_bytes(execbuf[28..32].try_into().unwrap());
            let Some(leaves) = sync_file_leaves(task, in_fence) else {
                // Linux's sync_file_get_fence() deliberately folds both a bad
                // fd and a non-sync-file fd into EINVAL for this ioctl.
                ctx.set_return(errno_ret(EINVAL));
                return;
            };
            let ring_idx = if flags & VIRTGPU_EXECBUF_RING_IDX != 0 {
                u32::from_ne_bytes(execbuf[32..36].try_into().unwrap())
            } else {
                0
            };
            let submission_context = ops.drm_execbuf_context(ring_idx);
            // A merged sync_file is a dma_fence_array: the dependency is
            // every leaf.
            let signalled = leaves.iter().all(|fence| {
                if fence.context().is_some() && fence.context() == submission_context {
                    // This ring is ordered: queueing the later EXECBUFFER
                    // carries the dependency without serializing the async
                    // pipeline.
                    true
                } else {
                    fence.wait(15_000)
                }
            });
            if !signalled {
                // Bound a wedged/foreign GPU wait so an ioctl cannot hang the
                // kernel indefinitely. This matches VIRTGPU_WAIT's busy
                // timeout policy in the driver bridge.
                ctx.set_return(errno_ret(EBUSY));
                return;
            }
        }
    }

    let mut ioctl_context = DeviceIoctlContext::new(status_flags);
    ioctl_context.compat = ctx.in_ia32_syscall();
    ioctl_context.mount_read_only = file_want_write(file.as_deref()).is_err();
    let ioctl_result = poll_blocking(ops.ioctl_user_scoped(cmd, arg as u64, &ioctl_context))
        .unwrap_or(Err(narf_filesystem::FsError::WouldBlock));
    // An interruptible driver wait (-ERESTARTSYS): park, then re-execute the
    // ioctl from its original arguments. Nothing above this point has a side
    // effect on such a path: every earlier arm is gated on its own command
    // number, and the one that reserves a descriptor (EXECBUFFER's
    // FENCE_FD_OUT) never asks for a restart; its reservation would be
    // dropped, not leaked, by the early return.
    let restart_deadline = ioctl_context
        .restart_deadline_ns
        .load(core::sync::atomic::Ordering::Acquire);
    if restart_deadline != 0
        && matches!(ioctl_result, Err(narf_filesystem::FsError::WouldBlock))
        && out_fence.is_none()
    {
        let mut hint = ioctl_context.restart_hint.lock().take();
        let mut deadline = restart_deadline;
        let mut armed = false;
        if let (Some(event), Some(waker)) = (
            hint.as_mut(),
            narf_scheduler::stackful::current_stackful_waker(),
        ) {
            // Retain the registration across the interruptible park. A
            // completion during setup re-executes immediately.
            match event
                .as_mut()
                .poll(&mut core::task::Context::from_waker(&waker))
            {
                core::task::Poll::Pending => armed = true,
                core::task::Poll::Ready(Ok(true)) => {
                    deadline = narf_time::wall::monotonic_ns().max(1)
                }
                core::task::Poll::Ready(_) => {}
            }
        }
        if park_reexecute_on_io_until(ctx, deadline, armed) {
            return;
        }
    }
    if ioctl_result.is_ok() {
        // Atomic OUT_FENCE_PTR: the DRM bridge recorded one (user pointer,
        // vblank deadline) pair per requesting CRTC; mint the sync_file fds
        // here and write them through the pointers, in commit order. Linux
        // pre-allocates the fds before committing; NARF's commit has already
        // applied by this point, so descriptor exhaustion surfaces as EMFILE
        // with the commit in effect — the fence request, not the commit, is
        // what fails (document over pre-scan: the ioctl arrays would need a
        // second full decode up here to reserve ahead of dispatch).
        const DRM_IOCTL_MODE_ATOMIC: u32 = 0xc038_64bc;
        if cmd == DRM_IOCTL_MODE_ATOMIC {
            for (user_ptr, deadline_ns) in ops.drm_take_out_fences() {
                let reservation = match fd::reserve_checked(task) {
                    Ok(reservation) => reservation,
                    Err(error) => {
                        ctx.set_return(errno_ret(copy_fs_errno(error)));
                        return;
                    }
                };
                let Some(fence_fd) = reservation.install(fd::FdEntry {
                    ops: narf_filesystem::ioctl_domain::shared_file(DrmSyncFile::vblank(
                        deadline_ns,
                    )),
                    offset: 0,
                    flags: fd::FD_CLOEXEC,
                    status_flags: 0,
                }) else {
                    ctx.set_return(errno_ret(ENOMEM));
                    return;
                };
                let fence_bytes = (fence_fd as i32).to_ne_bytes();
                // SAFETY: `user_ptr` is the OUT_FENCE_PTR property value the
                // caller provided — an `s32*` in its own address space; the
                // uaccess helper validates the 4-byte destination range.
                if unsafe { copy_to_user(user_ptr, &fence_bytes) }.is_err() {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            }
        }
        if let Some(reservation) = out_fence {
            // Back the sync_file with the EXECBUFFER's device fence when the
            // driver produced one; a driver without fenced submission keeps
            // the pre-signalled fallback (the stub fence).
            let file = match ops.drm_execbuf_fence() {
                // Shared fence header: the sync file retains/clones
                // it in the caller's domain.
                Some(fence) => DrmSyncFile::device(narf_filesystem::ioctl_domain::shared_fence(
                    fence,
                    narf_lib::id::DomainId::DRIVER_2,
                )),
                None => DrmSyncFile::signalled_stub(),
            };
            let Some(fence_fd) = reservation.install(fd::FdEntry {
                ops: narf_filesystem::ioctl_domain::shared_file(file),
                offset: 0,
                flags: fd::FD_CLOEXEC,
                status_flags: 0,
            }) else {
                ctx.set_return(errno_ret(ENOMEM));
                return;
            };
            // Linux installs the sync_file before drm_ioctl_kernel copies the
            // modified struct back.  Preserve that order (including the
            // installed-but-unreported fd if this final copy faults).
            let fence_bytes = (fence_fd as i32).to_ne_bytes();
            // SAFETY: fence_fd is the 32-bit field at byte offset 28 in the
            // already-validated 64-byte EXECBUFFER payload.
            if unsafe { copy_to_user(arg as u64 + 28, &fence_bytes) }.is_err() {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
        }
    }

    match ioctl_result {
        Ok(rc) => ctx.set_return(SyscallReturn::ok(rc)),
        // Nothing was done yet: freeze if the task has to, then run the ioctl
        // again from its original arguments, or -EINTR (`-ERESTARTSYS`).
        Err(narf_filesystem::FsError::Restart) => {
            handler_sys_read::restart_read(ctx);
        }
        Err(narf_filesystem::FsError::Unsupported) => {
            // Recognised DRM feature ioctls use EOPNOTSUPP when the driver
            // lacks the advertised feature. They must not fall through to
            // the generic unknown-ioctl ENOTTY translation.
            const DRM_IOCTL_SET_CLIENT_CAP: u32 = 0x4010_640d;
            const DRM_IOCTL_MODE_ATOMIC: u32 = 0xc038_64bc;
            // WAIT_VBLANK, CRTC_GET_SEQUENCE, CRTC_QUEUE_SEQUENCE on a card
            // without vblank support (drm_dev_has_vblank).
            const DRM_IOCTL_VBLANK: [u32; 3] = [0xc018_643a, 0xc018_643b, 0xc018_643c];
            // SIOCETHTOOL: a command the device's driver does not implement
            // is `__dev_ethtool`'s -EOPNOTSUPP, not an unknown ioctl.
            const SIOCETHTOOL: u32 = 0x8946;
            // SIOCGIFVLAN / SIOCSIFVLAN: `vlan_ioctl_handler`'s
            // -EOPNOTSUPP for a command it has no case for.
            const SIOCXIFVLAN: [u32; 2] = [0x8982, 0x8983];
            // NVME_IOCTL_IO_CMD / NVME_IOCTL_IO64_CMD on a controller node:
            // recognised, refused (no I/O-queue passthrough) — EOPNOTSUPP,
            // not the ENOTTY of an unknown ioctl.
            const NVME_IOCTL_IO_CMDS: [u32; 2] = [0xC048_4E43, 0xC050_4E48];
            if cmd == DRM_IOCTL_SET_CLIENT_CAP
                || cmd == DRM_IOCTL_MODE_ATOMIC
                || DRM_IOCTL_VBLANK.contains(&cmd)
                || cmd == SIOCETHTOOL
                || SIOCXIFVLAN.contains(&cmd)
                || NVME_IOCTL_IO_CMDS.contains(&cmd)
            {
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
            if ops.inotify_instance().is_some() || ops.fanotify_instance().is_some() {
                // `inotify_ioctl` and `fanotify_ioctl` handle their small command
                // sets directly and return ENOTTY for every other request, irrespective of
                // that request's `_IOC` direction/size bits. Do this before
                // the generic filesystem ioctl relay: decoding an arbitrary
                // unknown request there can instead fault its invented input
                // buffer and incorrectly turn ENOTTY into EINVAL/EFAULT.
                ctx.set_return(errno_ret(ENOTTY));
                return;
            }
            if ops.stat().mode.file_type == narf_filesystem::FileType::Fifo {
                // pipe_ioctl's -ENOIOCTLCMD is translated by vfs_ioctl to
                // ENOTTY. Do this before the generic filesystem-ioctl relay:
                // an arbitrary command's encoded direction must not make a
                // pipe ioctl touch its otherwise-ignored argument pointer.
                ctx.set_return(errno_ret(ENOTTY));
                return;
            }
            // `btrfs_ioctl_subvol_setflags` asks before it reads the flags.
            if cmd == BTRFS_IOC_SUBVOL_SETFLAGS {
                if let Err(errno) = btrfs_ioctl_permission(task, &*ops, file.as_deref(), cmd, &[]) {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
            // Linux restricted FUSE ioctls derive their transfer buffers
            // solely from the command's _IOC direction and size fields.
            const IOC_WRITE: u32 = 1;
            const IOC_READ: u32 = 2;
            let dir = cmd >> 30;
            let size = ((cmd >> 16) & 0x3fff) as usize;
            let mut input = alloc::vec::Vec::new();
            if dir & IOC_WRITE != 0 && size != 0 {
                input.resize(size, 0);
                // SAFETY: the encoded ioctl input size bounds the copy and
                // copy_from_user validates the entire user range.
                if unsafe { copy_from_user(&mut input, arg as u64) }.is_err() {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            }
            // Linux historically encoded QGROUP_LIMIT as `_IOR` even though
            // its 48-byte argument is input. Preserve that ABI quirk while
            // still keeping user-pointer access in the syscall layer.
            const BTRFS_IOC_QGROUP_LIMIT: u32 = 0x8030_942b;
            if cmd == BTRFS_IOC_QGROUP_LIMIT && input.is_empty() {
                input.resize(48, 0);
                // SAFETY: the fixed UAPI structure is 48 bytes and
                // copy_from_user validates the whole pointed-to range.
                if unsafe { copy_from_user(&mut input, arg as u64) }.is_err() {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            }
            // `BTRFS_IOC_FS_INFO` is `_IOR`, but `btrfs_ioctl_fs_info` reads
            // the whole argument first (`memdup_user`): its `flags` field
            // asks for the checksum, generation and metadata UUID.
            const BTRFS_IOC_FS_INFO: u32 = 0x8400_941f;
            if cmd == BTRFS_IOC_FS_INFO && input.is_empty() {
                input.resize(1024, 0);
                // SAFETY: the fixed UAPI structure is 1024 bytes and
                // copy_from_user validates the whole pointed-to range.
                if unsafe { copy_from_user(&mut input, arg as u64) }.is_err() {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            }
            // `btrfs_ioctl_vol_args_v2` carries qgroup inheritance through a
            // second userspace pointer. Flatten that bounded payload after the
            // 4096-byte ioctl struct so the filesystem driver never
            // dereferences process memory itself.
            const BTRFS_SUBVOL_QGROUP_INHERIT: u64 = 1 << 2;
            if cmd == BTRFS_IOC_SUBVOL_CREATE_V2
                && input.len() == 4096
                && u64::from_ne_bytes(input[16..24].try_into().unwrap())
                    & BTRFS_SUBVOL_QGROUP_INHERIT
                    != 0
            {
                let inherit_size =
                    match usize::try_from(u64::from_ne_bytes(input[24..32].try_into().unwrap())) {
                        Ok(n) if (72..=4096).contains(&n) => n,
                        _ => {
                            ctx.set_return(errno_ret(EINVAL));
                            return;
                        }
                    };
                let inherit_ptr = u64::from_ne_bytes(input[32..40].try_into().unwrap());
                let old_len = input.len();
                input.resize(old_len + inherit_size, 0);
                // SAFETY: the UAPI size is capped at one page and
                // copy_from_user validates the complete pointed-to range.
                if unsafe { copy_from_user(&mut input[old_len..], inherit_ptr) }.is_err() {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            }
            let out_size = if dir & IOC_READ != 0 { size } else { 0 };
            // btrfs opens every quota and qgroup ioctl with
            //
            //     if (!capable(CAP_SYS_ADMIN))
            //             return -EPERM;
            //
            // (`fs/btrfs/ioctl.c`, all seven of them). The check has to live
            // here rather than in the driver: `FsOps::ioctl_async` carries no
            // credential, by design — the filesystem layer never inspects the
            // calling process — so the syscall boundary is the only place the
            // caller's capabilities are still in scope.
            //
            // `task_capable` is host-scoped, which is what `capable()` means:
            // `ns_capable(&init_user_ns, cap)`. A container root holding
            // CAP_SYS_ADMIN only in its own user namespace does NOT get to
            // reconfigure the host's quotas, and unprivileged callers got to
            // set qgroup limits until this existed.
            const BTRFS_QUOTA_IOCTLS: [u32; 7] = [
                0xc010_9428, // QUOTA_CTL
                0x4018_9429, // QGROUP_ASSIGN
                0x4010_942a, // QGROUP_CREATE
                0x8030_942b, // QGROUP_LIMIT
                0x4040_942c, // QUOTA_RESCAN
                0x8040_942d, // QUOTA_RESCAN_STATUS
                0x0000_942e, // QUOTA_RESCAN_WAIT
            ];
            if BTRFS_QUOTA_IOCTLS.contains(&cmd) && !task_capable(task, CAP_SYS_ADMIN) {
                ctx.set_return(errno_ret(EPERM));
                return;
            }
            // `btrfs_ioctl_tree_search` likewise starts with
            // `if (!capable(CAP_SYS_ADMIN)) return -EPERM;`: it reads any
            // tree of the filesystem.
            const BTRFS_IOC_TREE_SEARCH: u32 = 0xd000_9411;
            if cmd == BTRFS_IOC_TREE_SEARCH && !task_capable(task, CAP_SYS_ADMIN) {
                ctx.set_return(errno_ret(EPERM));
                return;
            }
            let mut subvolume = None;
            if cmd != BTRFS_IOC_SUBVOL_SETFLAGS {
                match btrfs_ioctl_permission(task, &*ops, file.as_deref(), cmd, &input) {
                    Ok(checked) => subvolume = checked,
                    Err(errno) => {
                        ctx.set_return(errno_ret(errno));
                        return;
                    }
                }
            }
            // `fuse_ioctl_common`.
            if !ops.admits_caller() {
                ctx.set_return(errno_ret(EACCES));
                return;
            }
            match relay_fs_ioctl(&*ops, cmd, arg as u64, &input, out_size, subvolume) {
                Some(Ok(reply)) => {
                    if !reply.output.is_empty() {
                        // SAFETY: copy_to_user validates the whole range at
                        // arg. The output is _IOC_SIZE bytes, except for
                        // `BTRFS_IOC_SPACE_INFO`, whose entries follow the
                        // 16-byte header in the caller's buffer, up to the
                        // `space_slots` it asked for (`btrfs_ioctl_space_info`
                        // writes them there too).
                        if unsafe { copy_to_user(arg as u64, &reply.output) }.is_err() {
                            ctx.set_return(errno_ret(EFAULT));
                            return;
                        }
                    }
                    ctx.set_return(SyscallReturn::ok((reply.result as i64) as u64));
                }
                Some(Err(narf_filesystem::FsError::Unsupported)) => {
                    ctx.set_return(errno_ret(ENOTTY));
                }
                Some(Err(narf_filesystem::FsError::Busy)) => {
                    let errno = match cmd {
                        0x5000_940f | 0x5000_943f => -ENOTEMPTY,
                        0x4010_942a => -EEXIST,
                        _ => -EBUSY,
                    };
                    ctx.set_return(SyscallReturn::ok(errno as u64));
                }
                // What the filesystem says is what the caller hears (`vfs_ioctl`). Programs
                // go by it: ENOTCONN is btrfs's answer to a qgroup ioctl while quotas are
                // off, and ENODEV that for a devid it does not have, which btrfs-progs
                // skips on its way up to `max_id`.
                Some(Err(e)) => ctx.set_return(errno_ret(crate::handlers::copy_fs_errno(e))),
                None => ctx.set_return(errno_ret(EINVAL)),
            }
        }
        Err(narf_filesystem::FsError::PermissionDenied) => {
            // EACCES = 13
            ctx.set_return(errno_ret(EACCES));
        }
        Err(narf_filesystem::FsError::NoSuchProcess) => {
            // ESRCH — TIOCSPGRP for a process group that does not exist.
            ctx.set_return(errno_ret(ESRCH));
        }
        Err(narf_filesystem::FsError::BadAddress) => {
            ctx.set_return(errno_ret(EFAULT));
        }
        Err(
            narf_filesystem::FsError::BrokenPipe
            | narf_filesystem::FsError::StreamXrun
            | narf_filesystem::FsError::Stalled,
        ) => ctx.set_return(errno_ret(EPIPE)),
        // A device I/O failure is EIO, never the EINVAL of a malformed
        // request: hidraw's HIDIOCGFEATURE returns the transport's -EIO
        // unchanged (drivers/hid/hidraw.c:242), as every driver's ioctl
        // returns its transfer errors.
        Err(narf_filesystem::FsError::Io(_)) => ctx.set_return(errno_ret(EIO)),
        Err(narf_filesystem::FsError::NoDevice) => ctx.set_return(errno_ret(ENODEV)),
        Err(narf_filesystem::FsError::BadFileState) => ctx.set_return(errno_ret(77)),
        Err(narf_filesystem::FsError::StreamSuspended) => ctx.set_return(errno_ret(86)),
        Err(narf_filesystem::FsError::NoSpace) => ctx.set_return(errno_ret(28)),
        Err(narf_filesystem::FsError::NoDeviceAddress) => ctx.set_return(errno_ret(6)),
        // EMLINK, EADDRNOTAVAIL and EOPNOTSUPP: a device ioctl
        // (`bond_do_ioctl`). EOPNOTSUPP is also VHOST_SET_FEATURES with a bit
        // that was not offered and VHOST_SET_MEM_TABLE with padding set.
        Err(narf_filesystem::FsError::TooManyLinks) => ctx.set_return(errno_ret(31)),
        Err(narf_filesystem::FsError::AddressNotAvailable) => ctx.set_return(errno_ret(99)),
        Err(narf_filesystem::FsError::OperationNotSupported) => {
            ctx.set_return(errno_ret(EOPNOTSUPP));
        }
        Err(narf_filesystem::FsError::TransferTimedOut) => ctx.set_return(errno_ret(110)),
        Err(narf_filesystem::FsError::OutOfRange) => ctx.set_return(errno_ret(34)),
        Err(narf_filesystem::FsError::NotATty) => ctx.set_return(errno_ret(ENOTTY)),
        Err(narf_filesystem::FsError::Protocol) => ctx.set_return(errno_ret(71)),
        Err(narf_filesystem::FsError::Overflow) => ctx.set_return(errno_ret(75)),
        // devinet_ioctl: no primary address to read or apply a mask to.
        Err(narf_filesystem::FsError::NoData) if matches!(cmd, 0x8915 | 0x891b | 0x891c) => {
            ctx.set_return(errno_ret(crate::errno::EADDRNOTAVAIL));
        }
        Err(narf_filesystem::FsError::NoData) => ctx.set_return(errno_ret(61)),
        Err(narf_filesystem::FsError::HostUnreachable) => ctx.set_return(errno_ret(113)),
        Err(narf_filesystem::FsError::IsADirectory) => ctx.set_return(errno_ret(21)),
        Err(narf_filesystem::FsError::RemoteIo) => ctx.set_return(errno_ret(121)),
        Err(narf_filesystem::FsError::Interrupted) => ctx.set_return(errno_ret(4)),
        Err(narf_filesystem::FsError::Canceled) => ctx.set_return(errno_ret(ECANCELED)),
        Err(narf_filesystem::FsError::OutOfMemory) => {
            ctx.set_return(errno_ret(ENOMEM));
        }
        Err(narf_filesystem::FsError::NotImplemented) => {
            ctx.set_return(errno_ret(ENOSYS));
        }
        Err(narf_filesystem::FsError::AlreadyExists) => {
            ctx.set_return(errno_ret(EEXIST));
        }
        Err(narf_filesystem::FsError::OperationNotPermitted) => {
            ctx.set_return(errno_ret(EPERM));
        }
        // E2BIG: a well-formed request past an interface bound, e.g. an Xe
        // user-extension chain longer than MAX_USER_EXTENSIONS.
        Err(narf_filesystem::FsError::ArgumentListTooLong) => {
            ctx.set_return(errno_ret(E2BIG));
        }
        Err(narf_filesystem::FsError::NotFound)
            if matches!(
                cmd,
                0x8910
                    | 0x8913
                    | 0x8914
                    | 0x8915
                    | 0x8916
                    | 0x891b
                    | 0x891c
                    | 0x8921
                    | 0x8922
                    | 0x8923
                    | 0x8924
                    | 0x8927
                    | 0x8933
                    | 0x8942
                    | 0x8946
            ) =>
        {
            // `dev_ioctl` resolves the ifreq name with `__dev_get_by_name`;
            // an absent network device is ENODEV, never pathname ENOENT.
            ctx.set_return(errno_ret(ENODEV));
        }
        // SIOCSIFNAME with a template that has no free name: ENFILE.
        Err(narf_filesystem::FsError::TooManyOpenFiles) if cmd == 0x8923 => {
            ctx.set_return(errno_ret(23));
        }
        Err(narf_filesystem::FsError::NotFound) => {
            ctx.set_return(errno_ret(ENOENT));
        }
        Err(narf_filesystem::FsError::InvalidData)
            if matches!(
                cmd,
                0x8910
                    | 0x8913
                    | 0x8914
                    | 0x8915
                    | 0x8916
                    | 0x891b
                    | 0x891c
                    | 0x8921
                    | 0x8922
                    | 0x8923
                    | 0x8924
                    | 0x8927
                    | 0x8933
                    | 0x8942
            ) =>
        {
            ctx.set_return(errno_ret(EFAULT));
        }
        Err(narf_filesystem::FsError::InvalidData)
            if cmd == 0x541B && ops.stat().mode.file_type == narf_filesystem::FileType::Fifo =>
        {
            // pipe_ioctl(FIONREAD) returns put_user() directly, so an invalid
            // result pointer is EFAULT rather than an invalid ioctl argument.
            ctx.set_return(errno_ret(EFAULT));
        }
        Err(narf_filesystem::FsError::InvalidData) | Err(narf_filesystem::FsError::InvalidPath) => {
            ctx.set_return(errno_ret(EINVAL));
        }
        Err(narf_filesystem::FsError::Busy) => {
            // EBUSY = 16. A device ioctl that reports the resource is held —
            // e.g. DRM_IOCTL_SET_MASTER when another client already holds DRM
            // master.
            ctx.set_return(errno_ret(EBUSY));
        }
        Err(narf_filesystem::FsError::WouldBlock)
            if cmd & 0xff == 0xc3
                && (ops.as_drm_card_index().is_some() || ops.as_drm_render_index().is_some()) =>
        {
            // DRM_SYNCOBJ_WAIT reports an expired absolute timeout as ETIME,
            // not the EAGAIN used by nonblocking file readiness.
            ctx.set_return(errno_ret(62)); // ETIME
        }
        Err(narf_filesystem::FsError::WouldBlock) => ctx.set_return(errno_ret(EAGAIN)),
        // The argument names a descriptor that is not open, or not of the kind
        // the request takes: `fget` or `sockfd_lookup` in LOOP_SET_FD,
        // BNEPCONNADD and others, `perf_ioctl` in PERF_EVENT_IOC_SET_OUTPUT.
        Err(narf_filesystem::FsError::BadFd) => {
            ctx.set_return(errno_ret(EBADF));
        }
        // An fscrypt ioctl on a filesystem with no key for it, or a key the
        // keyring does not hold (`FS_IOC_REMOVE_ENCRYPTION_KEY`).
        Err(narf_filesystem::FsError::NoKey) => {
            ctx.set_return(errno_ret(narf_lib::errno::ENOKEY));
        }
        // `vfs_ioctl` returns what the file says: EALREADY of HCIDEVUP, EROFS and EUCLEAN
        // of a filesystem. What is no more than a wrong argument is EINVAL there too.
        Err(e) => {
            ctx.set_return(errno_ret(crate::handlers::copy_fs_errno(e)));
        }
    }
}

#[cfg(feature = "kernel-test")]
mod btrfs_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The subvolume that the caller's permissions were checked on is the one
    /// that goes, not the one that has its name when the driver looks.
    fn smoke_ioctl_btrfs_deletes_the_checked_subvolume() -> TestResult {
        crate::abi_test_support::with_setup(|| {
            let volume = crate::abi_fault_write_tests::btrfs_volume_with_file_on(
                crate::abi_fault_write_tests::BTRFS_FST_FIXTURE_SPARSE,
                b"seed",
            )?;
            let dir = narf_filesystem::FsInstance::root(&*volume);
            let file = DirFdFile { dir: dir.clone() };
            let find = |name: &str| poll_blocking(dir.lookup_dir_async(name)).and_then(Result::ok);
            for destroy in [BTRFS_IOC_SNAP_DESTROY, BTRFS_IOC_SNAP_DESTROY_V2] {
                let relay = |cmd: u32, name: &str, checked: Option<u64>| {
                    // `name` in the two forms of the argument.
                    let at = if cmd == BTRFS_IOC_SNAP_DESTROY_V2 {
                        56
                    } else {
                        8
                    };
                    let mut args = alloc::vec![0u8; 4096];
                    args[at..at + name.len()].copy_from_slice(name.as_bytes());
                    matches!(
                        relay_fs_ioctl(&file, cmd, 0, &args, 0, checked),
                        Some(Ok(_))
                    )
                };
                for name in ["checked", "other"] {
                    if find(name).is_none() && !relay(BTRFS_IOC_SUBVOL_CREATE, name, None) {
                        return Err("creating a subvolume failed");
                    }
                }
                let id = find("checked")
                    .map(|dir| dir.dcache_identity().1)
                    .ok_or("a new subvolume is missing")?;
                if !relay(destroy, "other", Some(id)) {
                    return Err("deleting the checked subvolume failed");
                }
                if find("checked").is_some() || find("other").is_none() {
                    return Err("another subvolume than the checked one was deleted");
                }
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "syscall_abi/btrfs",
        smoke_ioctl_btrfs_deletes_the_checked_subvolume
    );

    /// A filesystem that knows the request, and answers it with this errno.
    struct Answers(i32);
    impl narf_filesystem::FileOps for Answers {
        fn read<'a>(
            &'a self,
            _offset: u64,
            _buf: &'a mut [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn write<'a>(
            &'a self,
            _offset: u64,
            buf: &'a [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            Box::pin(async move { Ok(buf.len()) })
        }
        fn ioctl_async<'a>(
            &'a self,
            _cmd: u32,
            _arg: u64,
            _input: &'a [u8],
            _out_size: usize,
        ) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsIoctlReply> {
            Box::pin(async move { Err(narf_filesystem::FsError::from_errno(self.0)) })
        }
        fn stat(&self) -> narf_filesystem::Stat {
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    /// `vfs_ioctl` returns what the filesystem answered, whether or not an `FsError` has a
    /// name for it, and every errno is itself again after the way through one.
    fn smoke_ioctl_returns_the_errno_of_the_filesystem() -> TestResult {
        /// `_IO('X', 0x7e)`: no request of any file, and one without an argument.
        const REQUEST: u64 = 0x587e;
        crate::abi_test_support::with_setup(|| {
            for errno in 1..=133 {
                let error = narf_filesystem::FsError::from_errno(errno);
                if crate::handlers::copy_fs_errno(error) != i64::from(errno) {
                    return Err("an errno is another one after the way through FsError");
                }
            }
            // ENOENT, EIO, ENOMEM, ETXTBSY, EROFS, ERANGE, ENAMETOOLONG, ENOTEMPTY,
            // EOVERFLOW, EOPNOTSUPP, ENOBUFS, ENOTCONN, ESTALE, EUCLEAN.
            for errno in [2, 5, 12, 26, 30, 34, 36, 39, 75, 95, 105, 107, 116, 117] {
                let entry = crate::fd::FdEntry {
                    ops: TcbArc::new(Answers(errno)),
                    offset: 0,
                    flags: 0,
                    status_flags: crate::fd::O_RDWR,
                };
                let file =
                    crate::fd::with_table(crate::abi_test_support::FAKE_TASK, |t| t.open(entry))
                        .flatten()
                        .ok_or("no descriptor")?;
                let args = crate::abi_test_support::a1(u64::from(file), REQUEST);
                let answer =
                    crate::abi_test_support::call(crate::syscall::Syscall::Ioctl.raw(), args);
                if answer != Some(-i64::from(errno)) {
                    return Err("ioctl does not return the errno of the filesystem");
                }
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "syscall_abi/btrfs",
        smoke_ioctl_returns_the_errno_of_the_filesystem
    );
}

#[cfg(feature = "kernel-test")]
mod pin_tests {
    use super::*;
    use crate::abi_test_support::*;
    use narf_filesystem::{FsError, IoctlContext};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_memory::{AddressSpace, VirtAddr};

    static PIN_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);
    fn lookup_pin_as() -> Option<Arc<AddressSpace>> {
        PIN_AS.lock().clone()
    }

    fn map(prot: u64, len: u64) -> Result<u64, &'static str> {
        let args = SyscallArgs {
            arg0: 0,
            arg1: len,
            arg2: prot,
            arg3: 0x22, // MAP_PRIVATE | MAP_ANONYMOUS
            arg4: u64::MAX,
            arg5: 0,
        };
        match call(Syscall::Mmap.raw(), args) {
            Some(addr) if addr > 0 => Ok(addr as u64),
            _ => Err("anonymous mmap failed"),
        }
    }

    fn frame(space: &AddressSpace, va: u64) -> Option<u64> {
        let region = space.lookup(VirtAddr::new(va))?;
        let phys = region
            .phys
            .get(((va - region.base.as_u64()) / 4096) as usize)?
            .raw();
        (phys != 0).then_some(phys)
    }

    /// The USERPTR seam over a real process address space: resident frames,
    /// permission classes, all-or-nothing failure and pins outliving munmap.
    fn smoke_ioctl_pin_user_pages_classes_and_lifetime() -> TestResult {
        with_setup(|| {
            // SAFETY: kernel tests run with paging enabled; the fixture owns
            // this root, which inherits only the kernel half.
            let space = Arc::new(
                unsafe { AddressSpace::new_for_user() }.map_err(|_| "address space allocation")?,
            );
            drop(PIN_AS.replace(Some(space.clone())));
            install_address_space_lookup(lookup_pin_as);
            let result = (|| {
                let rw = map(3, 3 * 4096)?;
                // An explicit hole after the two RW pages.
                if call(Syscall::Munmap.raw(), a1(rw + 2 * 4096, 4096)) != Some(0) {
                    return Err("hole munmap failed");
                }
                let ro = map(1, 4096)?;
                for page in [rw, rw + 4096] {
                    // SAFETY: live user root, page inside the RW mapping.
                    unsafe { space.demand_alloc_page(VirtAddr::new(page)) }
                        .map_err(|_| "anonymous fault")?;
                }
                let context = DeviceIoctlContext {
                    nonblocking: false,
                    compat: false,
                    writable: true,
                    mount_read_only: false,
                    restart_deadline_ns: core::sync::atomic::AtomicU64::new(0),
                    restart_hint: narf_lib::sync::IrqSafeSpinLock::new(None),
                };
                let pins = context
                    .pin_user_pages(rw, 2, true)
                    .map_err(|_| "writable pin refused")?;
                for (i, pin) in pins.iter().enumerate() {
                    if Some(pin.phys().raw()) != frame(&space, rw + i as u64 * 4096) {
                        return Err("pin is not the current resident frame");
                    }
                }
                if !matches!(
                    context.pin_user_pages(ro, 1, true),
                    Err(FsError::OperationNotPermitted)
                ) {
                    return Err("write pin of a read-only mapping was not EPERM");
                }
                if !matches!(
                    context.pin_user_pages(rw + 8, 1, true),
                    Err(FsError::InvalidData)
                ) {
                    return Err("unaligned pin accepted");
                }
                // The second page is the hole: all-or-nothing EFAULT.
                if !matches!(
                    context.pin_user_pages(rw + 4096, 2, true),
                    Err(FsError::BadAddress)
                ) {
                    return Err("partially unmapped range was not EFAULT");
                }
                let alias = narf_memory::PhysAddr::new(pins[0].phys().raw()).kernel_mut_ptr::<u8>();
                // SAFETY: the pin retains this frame; the fixture is its only writer.
                unsafe { core::ptr::write_volatile(alias.add(100), 0xa5) };
                match call(Syscall::Munmap.raw(), a1(rw, 2 * 4096)) {
                    Some(0) => {}
                    _ => return Err("munmap failed"),
                }
                if frame(&space, rw).is_some() {
                    return Err("munmap left the page mapped");
                }
                let mut byte = [0];
                pins[0].copy_into(100, &mut byte);
                if byte != [0xa5] {
                    return Err("pin did not outlive munmap");
                }
                drop(pins);
                Ok(())
            })();
            restore_address_space_lookup(None);
            drop(PIN_AS.replace(None));
            result
        })
    }
    kernel_test_in!(
        "userspace/ioctl",
        smoke_ioctl_pin_user_pages_classes_and_lifetime
    );
}
