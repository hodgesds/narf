// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Instance-domain seam for driver ioctls.
//!
//! A device file declares the protection domain its instance owns
//! ([`crate::FileOps::ioctl_domain`], [`crate::DirOps::ioctl_domain`]);
//! dispatch through `ioctl_user_scoped` then runs the handler —
//! including the synchronous prologue before it returns its future,
//! and every poll of that future — inside that domain instead of the
//! caller's ambient (syscall) domain. The scope is entered per poll
//! and dropped before the poll returns, never across an await: the
//! hardware rights state is per-CPU and the guard pins preemption,
//! the same discipline `DomainTask` applies to spawned work. Scope
//! entry itself unions the caller's stack key
//! (`arch::x86_64::pks::pkrs_for_scope`), so entering an instance
//! domain from a `USERSPACE_K` syscall stack never denies the stack
//! the handler runs on.
//!
//! User-pointer copies and caller services cross back. The handler's
//! kernel buffers belong to the instance domain, but the user pages,
//! the fd table, the credentials and the address space belong to the
//! caller, so [`ScopedIoctlContext`] runs `IoctlContext` methods in
//! the caller's domain: copies with the instance key unioned into
//! the rights (the destination/source buffer is instance memory;
//! on the PCID backend the caller's root is also what maps the user
//! pages at all), and the remaining services with only the caller's
//! rights, so objects they allocate for the caller (fd reservations,
//! pins, sync files) are not charged to — or keyed for — the
//! instance. Services whose argument is instance memory (an
//! `Arc<dyn FileOps>` being installed, a fence vector) cross with
//! the instance key unioned, like copies, so the service can touch
//! the argument while allocating caller objects in the caller's
//! domain. Driver-supplied closures (`install_sync_file`'s report,
//! `restart_on`'s hint factory) re-enter the instance domain
//! inside the crossing: the closure is handler code and may touch
//! instance state, but the fd reservation / restart record around
//! it is caller state. Objects handed back to the handler that
//! later run caller code (`ReservedFd`, the restart hint future)
//! are wrapped so their install/poll/drop cross correctly, and
//! the ioctl future itself is dropped inside the instance domain:
//! its state was allocated there, so dropping it in the caller's
//! rights would fault on PKS/MTE hardware after every ioctl.
//!
//! Declaring a domain is an audit, as in
//! `docs/BUILTIN_DOMAIN_SCOPING.md`: the handler must not touch
//! another domain's tagged heap or private slot (nested scopes —
//! KEYS for blk-crypto, a module call gate, BPF — re-enter their own
//! domain and are fine), and allocations it retains are keyed to
//! the instance, so other entry points that later touch them must
//! run in the instance domain or in FRAME, not in a third domain.
//! That cross-entry rule is enforced at the implementation, not at
//! each dispatch site: every non-FRAME file in the census enters
//! its instance domain at the top of its read/write, poll/readiness,
//! mmap (validate/backing/fault/lifetime), flush/fsync and release
//! (`Drop`) entry points — synchronously via [`enter_instance`],
//! per poll via [`scope_future`] — so no caller (syscall layer,
//! splice/sendfile, epoll, fault path, another subsystem) can reach
//! retained instance state from a third domain. Proxies forward
//! `ioctl_domain` and dispatch through the scoped entry points, and
//! the inner file's own entry scope covers the forwarded call.
//!
//! An installed file's `Arc` header is shared memory, always. A
//! handler creates the file inside its instance domain and installs
//! it into the caller's fd table, whose code then clones and drops
//! that `Arc` under the caller's rights for the descriptor's whole
//! life — dup, fork, close, SCM passing — long after the ioctl
//! scope closed. An instance-keyed header faults on the first such
//! clone. Creation therefore goes through [`shared_file`], which
//! allocates the `Arc` in FRAME/shared memory (the memory
//! `narf_memory::alloc_shared` serves; an `Arc<T, SharedAlloc>`
//! cannot coerce to the fd table's `Arc<dyn FileOps>`, so the
//! allocation is made under a FRAME crossing instead of through an
//! allocator parameter), and the install services refuse a file
//! whose allocation is domain-owned, so a handler that forgets
//! fails closed at install instead of faulting at close. The
//! file's retained state stays instance-keyed and its entry points
//! enter the instance domain as above; only the header is shared.
//! Fences handed to `install_sync_file` get the same treatment by
//! wrapping: the sync file retains and clones them in the caller's
//! domain, so each fence is re-homed behind a shared-allocated
//! wrapper whose checks and drop re-enter the instance domain.
//! Readiness is the same shape: `FileOps::with_readiness` lends
//! the cell inside the entry scope and results leave by value
//! (`readiness_mask`/`readiness_seq`/`readiness_id`), so no
//! `&Readiness` escapes into caller-domain arm/mask/disarm.
//!
//! FRAME is a declaration, not an omission: a file whose state is
//! shared kernel core (sockets, tty/console, filesystems, KVM,
//! perf/fanotify/inotify/seccomp/timerfd, pipes, the entropy pool)
//! overrides `ioctl_domain` to return `FRAME` explicitly, with the
//! reason at the declaration. Its retained allocations then come
//! from the shared FRAME/USERSPACE_K heap (neither has its own
//! slab), which is reachable from every scope because FRAME stays
//! open — that is the cross-entry enforcement for a FRAME file, and
//! the seam test pins that FRAME dispatch is never scoped. The
//! trait default is FRAME only for files with no ioctl handler at
//! all (the default handler answers ENOTTY); every implementation
//! that overrides `ioctl`, `ioctl_user` or `ioctl_async` declares
//! its domain in code, and the census in
//! `docs/BUILTIN_DOMAIN_SCOPING.md` ends at zero undeclared.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use narf_lib::id::DomainId;

use crate::{
    DrmFence, FileOps, FsError, FsFuture, InstallFdError, IoctlContext, NetNs, OpenedFile,
    RemoteMm, ReservedFd,
};

/// A crossing back to the ioctl caller's domain, entered from inside
/// an instance scope. Unlike `BuiltinDomainScope::enter`, FRAME is a
/// real target here: the point is to *leave* the instance rights,
/// and a FRAME caller must not keep them. `extra` unions one more
/// key into the PKS rights (the instance key, for user copies whose
/// kernel buffer is instance memory); the PCID/MTE backends express
/// the crossing as entering the caller's domain outright, which is
/// also what restores the root that maps the caller's user pages.
struct CrossingScope {
    previous: narf_arch::AllocRouting,
    saved: Option<<narf_arch::Domain as narf_arch::DomainPrimitive>::SavedState>,
    _preempt: narf_scheduler::PreemptGuard,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl CrossingScope {
    fn enter(caller: DomainId, extra: Option<DomainId>) -> Self {
        use narf_arch::DomainPrimitive;

        let preempt = narf_scheduler::preempt_disable();
        // The handler's shared-allocation windows stay behind too: what the
        // caller's service allocates is the caller's.
        let previous = narf_scheduler::enter_domain_scope(caller.raw());
        if previous.domain() == caller.raw() && extra.is_none() {
            return Self {
                previous,
                saved: None,
                _preempt: preempt,
                _not_send: core::marker::PhantomData,
            };
        }
        #[cfg(target_arch = "x86_64")]
        let active = narf_arch::x86_64::pks::is_active() || narf_arch::x86_64::pcid::is_active();
        #[cfg(target_arch = "aarch64")]
        let active = narf_arch::aarch64::mte::supported();
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let active = false;
        let saved = if active {
            #[cfg(target_arch = "x86_64")]
            {
                if narf_arch::x86_64::pks::is_active() {
                    let mut mask = (1u16 << DomainId::FRAME.raw())
                        | (1u16 << caller.raw())
                        | (1u16 << narf_arch::x86_64::pks::FRAME_TCB_KEY);
                    if let Some(extra) = extra {
                        mask |= 1u16 << extra.raw();
                    }
                    // SAFETY: PKS is live, preemption is pinned for
                    // this scope, and `enter_union` additionally
                    // unions the executing stack's key, so the
                    // crossing cannot deny its own stack.
                    Some(unsafe { narf_arch::x86_64::pks::enter_union(mask) })
                } else {
                    // SAFETY: PCID backend live and preemption
                    // pinned; entering the caller's domain restores
                    // the root its user pages are mapped in.
                    Some(unsafe {
                        narf_arch::Domain::enter_domain(DomainId::FRAME.raw(), caller.raw())
                    })
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = extra;
                // SAFETY: a hardware backend is active and
                // preemption is pinned until the matching restore
                // in `Drop`. On MTE the instance buffer's tag
                // travels with the pointer the handler passed, so
                // the copy needs no extra rights.
                Some(unsafe {
                    narf_arch::Domain::enter_domain(DomainId::FRAME.raw(), caller.raw())
                })
            }
        } else {
            None
        };
        Self {
            previous,
            saved,
            _preempt: preempt,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for CrossingScope {
    fn drop(&mut self) {
        use narf_arch::DomainPrimitive;

        if let Some(saved) = self.saved {
            // SAFETY: matching entry above, still pinned to the
            // same CPU; restore the instance rights before the
            // handler resumes.
            unsafe { narf_arch::Domain::exit_domain(saved) };
        }
        narf_scheduler::exit_domain_scope(self.previous);
    }
}

/// The caller's [`IoctlContext`], seen from inside an instance
/// scope. See the module docs for which methods cross back and
/// which stay.
pub struct ScopedIoctlContext<'a> {
    inner: &'a dyn IoctlContext,
    caller: DomainId,
    instance: DomainId,
}

impl core::fmt::Debug for ScopedIoctlContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScopedIoctlContext")
            .field("caller", &self.caller)
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

impl ScopedIoctlContext<'_> {
    /// User copy: caller root/rights, instance key unioned for the
    /// kernel buffer.
    fn copy<T>(&self, f: impl FnOnce(&dyn IoctlContext) -> T) -> T {
        let _crossing = CrossingScope::enter(self.caller, Some(self.instance));
        f(self.inner)
    }

    /// Caller service: caller rights only, so what it allocates
    /// for the caller is neither charged to nor keyed for the
    /// instance.
    fn service<T>(&self, f: impl FnOnce(&dyn IoctlContext) -> T) -> T {
        let _crossing = CrossingScope::enter(self.caller, None);
        f(self.inner)
    }

    /// Caller service whose argument is instance memory (an
    /// installed file's `Arc` header, a fence vector): caller
    /// domain for allocation/charging, instance key unioned so
    /// the service may touch the argument.
    fn service_instance<T>(&self, f: impl FnOnce(&dyn IoctlContext) -> T) -> T {
        let _crossing = CrossingScope::enter(self.caller, Some(self.instance));
        f(self.inner)
    }
}

/// A caller-domain [`ReservedFd`] seen from the handler. Its
/// reservation lives in the caller's fd table, so `install` and
/// drop cross back (with the instance key unioned for the file
/// being installed), and the installed file must carry a shared
/// header exactly as on the one-step install path; without this,
/// installing from the instance
/// domain charges fd-table growth to the instance and can leave
/// an instance-keyed table buffer the caller later faults on.
struct ScopedReservedFd {
    inner: Option<Box<dyn ReservedFd>>,
    caller: DomainId,
    instance: DomainId,
}

impl core::fmt::Debug for ScopedReservedFd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScopedReservedFd").finish_non_exhaustive()
    }
}

impl ReservedFd for ScopedReservedFd {
    fn fd(&self) -> i32 {
        let _crossing = CrossingScope::enter(self.caller, None);
        self.inner.as_ref().expect("reservation present").fd()
    }
    fn install(
        mut self: Box<Self>,
        file: Arc<dyn FileOps>,
        status_flags: u32,
    ) -> Result<i32, FsError> {
        check_shared_file(&file)?;
        let inner = self.inner.take().expect("reservation present");
        let _crossing = CrossingScope::enter(self.caller, Some(self.instance));
        inner.install(file, status_flags)
    }
}

impl Drop for ScopedReservedFd {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _crossing = CrossingScope::enter(self.caller, Some(self.instance));
            drop(inner);
        }
    }
}

impl IoctlContext for ScopedIoctlContext<'_> {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        self.copy(|inner| inner.read(address, destination))
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        self.copy(|inner| inner.write(address, source))
    }
    fn read_u64_acquire(&self, address: u64) -> Result<u64, FsError> {
        self.copy(|inner| inner.read_u64_acquire(address))
    }
    fn write_u64_release(&self, address: u64, value: u64) -> Result<(), FsError> {
        self.copy(|inner| inner.write_u64_release(address, value))
    }
    fn nonblocking(&self) -> bool {
        self.service(|inner| inner.nonblocking())
    }
    fn in_compat_syscall(&self) -> bool {
        self.service(|inner| inner.in_compat_syscall())
    }
    fn writable(&self) -> bool {
        self.service(|inner| inner.writable())
    }
    fn want_write(&self) -> Result<(), FsError> {
        self.service(|inner| inner.want_write())
    }
    fn capable(&self, cap: u32) -> bool {
        self.service(|inner| inner.capable(cap))
    }
    fn fsuid(&self) -> Option<u32> {
        self.service(|inner| inner.fsuid())
    }
    fn euid(&self) -> Option<u32> {
        self.service(|inner| inner.euid())
    }
    fn uid(&self) -> Option<u32> {
        self.service(|inner| inner.uid())
    }
    fn in_egroup(&self, gid: u32) -> bool {
        self.service(|inner| inner.in_egroup(gid))
    }
    fn make_kuid(&self, uid: u32) -> Option<u32> {
        self.service(|inner| inner.make_kuid(uid))
    }
    fn make_kgid(&self, gid: u32) -> Option<u32> {
        self.service(|inner| inner.make_kgid(gid))
    }
    fn net_ns(&self) -> Option<Arc<dyn NetNs>> {
        self.service(|inner| inner.net_ns())
    }
    fn net_ns_by_id(&self, id: u64) -> Option<Arc<dyn NetNs>> {
        self.service(|inner| inner.net_ns_by_id(id))
    }
    fn install_net_ns(&self, id: u64) -> Result<i32, FsError> {
        self.service(|inner| inner.install_net_ns(id))
    }
    fn inode_owner_or_capable(&self, uid: u32, gid: u32) -> bool {
        self.service(|inner| inner.inode_owner_or_capable(uid, gid))
    }
    fn pin_user_pages(
        &self,
        address: u64,
        pages: u64,
        writable: bool,
    ) -> Result<Vec<narf_memory::address_space::UserPagePin>, FsError> {
        self.service(|inner| inner.pin_user_pages(address, pages, writable))
    }
    fn mmu_interval_notifier(
        &self,
        address: u64,
        length: u64,
        ops: Arc<dyn narf_memory::mmu_notifier::MmuIntervalNotifierOps>,
    ) -> Result<narf_memory::mmu_notifier::MmuIntervalNotifier, FsError> {
        self.service(|inner| inner.mmu_interval_notifier(address, length, ops))
    }
    fn address_space_identity(&self) -> Option<u64> {
        self.service(|inner| inner.address_space_identity())
    }
    fn next_mapped(&self, start: u64, end: u64) -> Option<u64> {
        self.service(|inner| inner.next_mapped(start, end))
    }
    fn remote_mm(&self) -> Option<Arc<dyn RemoteMm>> {
        self.service(|inner| inner.remote_mm())
    }
    fn file(&self, fd: i32) -> Result<Arc<dyn FileOps>, FsError> {
        self.service(|inner| inner.file(fd))
    }
    fn file_opened(&self, fd: i32) -> Result<OpenedFile, FsError> {
        self.service(|inner| inner.file_opened(fd))
    }
    fn process_id(&self) -> u32 {
        self.service(|inner| inner.process_id())
    }
    fn install_file(&self, file: Arc<dyn FileOps>, cloexec: bool) -> Result<i32, FsError> {
        check_shared_file(&file)?;
        self.service_instance(|inner| inner.install_file(file, cloexec))
    }
    fn reserve_fd(&self, cloexec: bool) -> Result<Box<dyn ReservedFd>, FsError> {
        let inner = self.service(|inner| inner.reserve_fd(cloexec))?;
        Ok(Box::new(ScopedReservedFd {
            inner: Some(inner),
            caller: self.caller,
            instance: self.instance,
        }))
    }
    fn install_file_flags(
        &self,
        file: Arc<dyn FileOps>,
        cloexec: bool,
        status_flags: u32,
    ) -> Result<i32, FsError> {
        check_shared_file(&file)?;
        self.service_instance(|inner| inner.install_file_flags(file, cloexec, status_flags))
    }
    fn sync_file_fences(&self, fd: i32) -> Option<Vec<Arc<dyn DrmFence>>> {
        self.service(|inner| inner.sync_file_fences(fd))
    }
    fn install_sync_file(
        &self,
        fences: Vec<Arc<dyn DrmFence>>,
        report: &mut dyn FnMut(i32) -> Result<(), FsError>,
    ) -> Result<i32, InstallFdError> {
        // Re-home each fence behind a shared header before the
        // sync file retains it in the caller's domain (module
        // docs); wrapping runs here, in the instance domain.
        let fences = fences
            .into_iter()
            .map(|fence| shared_fence(fence, self.instance))
            .collect();
        // The reservation and the sync file are caller objects;
        // only `report` is handler code. Cross for the service
        // (instance key unioned for the fence vector), re-enter
        // the instance domain for the report closure.
        let instance = self.instance;
        let mut report = |fd: i32| {
            let _scope = enter_instance(instance);
            report(fd)
        };
        self.service_instance(|inner| inner.install_sync_file(fences, &mut report))
    }
    fn restart_after(&self, repoll_ns: u64) -> bool {
        self.service(|inner| inner.restart_after(repoll_ns))
    }
    fn restart_on(
        &self,
        repoll_ns: u64,
        make_hint: &mut dyn FnMut() -> Option<FsFuture<'static, bool>>,
    ) -> bool {
        // The restart record is caller state and the hint is
        // later polled/dropped by the syscall layer in the
        // caller's domain, so cross for the service, create the
        // hint in the instance domain, and wrap it so its poll
        // and drop re-enter there.
        let instance = self.instance;
        let mut make_hint = || {
            let hint = {
                let _scope = enter_instance(instance);
                make_hint()
            }?;
            Some(scoped_box(instance, hint))
        };
        self.service(|inner| inner.restart_on(repoll_ns, &mut make_hint))
    }
}

/// Allocate an installed file's `Arc` in FRAME/shared memory, so
/// fd-table clone/drop under any domain's rights is safe (module
/// docs). Call this at every creation site whose file is installed
/// into a caller's fd table from inside a declared ioctl — and at
/// the PRIME-export minting sites, whose file the syscall layer
/// installs after the instance scope closes. The value is moved
/// in; its retained fields keep whatever keying they already have
/// and are reached through the file's scoped entry points.
pub fn shared_file<T: FileOps + 'static>(file: T) -> Arc<dyn FileOps> {
    let _crossing = CrossingScope::enter(DomainId::FRAME, None);
    Arc::new(file)
}

/// What a file of `instance` keeps, dropped inside `instance`.
///
/// The last reference to an open file goes away in the fd table, at `exit`
/// or in a socket's queue, under the rights of whoever held it. A `Drop` of
/// the file can enter the instance domain for its own body, but Rust drops
/// the fields after that body, when the scope has ended, and a field that an
/// ioctl filled is the instance's memory. So the state of such a file is one
/// `InstanceOwned`, whose drop glue runs with the scope open. Reads go
/// through `Deref` and need the scope that every entry point enters.
pub struct InstanceOwned<T> {
    /// `None` only inside `drop`.
    inner: Option<T>,
    instance: DomainId,
}

impl<T> InstanceOwned<T> {
    pub fn new(instance: DomainId, inner: T) -> Self {
        Self {
            inner: Some(inner),
            instance,
        }
    }
}

impl<T> core::fmt::Debug for InstanceOwned<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InstanceOwned")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

impl<T> core::ops::Deref for InstanceOwned<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        self.inner.as_ref().expect("state held until drop")
    }
}

impl<T> core::ops::DerefMut for InstanceOwned<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        self.inner.as_mut().expect("state held until drop")
    }
}

impl<T> Drop for InstanceOwned<T> {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _scope = enter_instance(self.instance);
            drop(inner);
        }
    }
}

/// `values` for the caller of a file of `instance` (a frame list, the bytes
/// of an attribute), which reads and frees them under its own rights: the
/// same buffer if it is shared memory already, else a shared copy. The caller
/// often chose the length, so no memory is an error here and does not stop
/// the kernel. Call it inside the instance scope that built `values`.
pub fn shared_vec<T: Copy>(instance: DomainId, values: Vec<T>) -> Result<Vec<T>, FsError> {
    if instance == DomainId::FRAME
        || values.capacity() == 0
        || narf_memory::is_shared(values.as_slice())
    {
        return Ok(values);
    }
    narf_lib::sync::with_shared_alloc(|| {
        let mut shared = Vec::new();
        shared
            .try_reserve_exact(values.len())
            .map_err(|_| FsError::OutOfMemory)?;
        shared.extend_from_slice(&values);
        Ok(shared)
    })
}

/// The owner of a mapping's frames, behind a shared `Arc` header. The
/// syscall layer keeps it for the life of the mapping and drops it from
/// `munmap` or exit, under the caller's rights; the drop of the driver's own
/// object re-enters the instance domain.
struct SharedLifetime {
    inner: Option<Arc<dyn crate::MmapLifetime>>,
    instance: DomainId,
}

impl Drop for SharedLifetime {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _scope = enter_instance(self.instance);
            drop(inner);
        }
    }
}

/// What a file of `instance` answers to [`FileOps::mmap_lifetime`]: `owner`
/// itself if it is shared memory already, else a shared wrapper of it. Call
/// it inside the instance scope that built `owner`.
pub fn shared_lifetime(
    instance: DomainId,
    owner: Arc<dyn crate::MmapLifetime>,
) -> Arc<dyn crate::MmapLifetime> {
    if instance == DomainId::FRAME || narf_memory::is_shared(&*owner) {
        return owner;
    }
    narf_lib::sync::shared_arc(SharedLifetime {
        inner: Some(owner),
        instance,
    })
}

/// The driver's own object behind [`shared_lifetime`], for
/// [`FileOps::mmap_published`], which hands the driver what the mapping
/// holds. The caller is in the instance domain.
pub fn driver_lifetime(owner: &Arc<dyn crate::MmapLifetime>) -> &Arc<dyn crate::MmapLifetime> {
    let any: &dyn core::any::Any = &**owner;
    match any.downcast_ref::<SharedLifetime>() {
        Some(shared) => shared.inner.as_ref().unwrap_or(owner),
        None => owner,
    }
}

/// What a file of `instance` answers to [`FileOps::mmap_backing`]: the
/// syscall layer reads the frame list and keeps the owner under the caller's
/// rights, so both are shared memory. Call it inside the instance scope that
/// built `backing`.
pub fn shared_mmap_backing(
    instance: DomainId,
    backing: crate::MmapBacking,
) -> Result<crate::MmapBacking, FsError> {
    if instance == DomainId::FRAME {
        return Ok(backing);
    }
    let crate::MmapBacking {
        frames,
        lifetime,
        memory_type,
    } = backing;
    let frames = shared_vec(instance, frames)?;
    Ok(crate::MmapBacking {
        frames,
        lifetime: lifetime.map(|owner| shared_lifetime(instance, owner)),
        memory_type,
    })
}

/// Refuse an installed file whose `Arc` allocation is domain-owned:
/// its header would be cloned/dropped by fd-table code under the
/// caller's rights. Shared memory (no owner), FRAME and
/// USERSPACE_K (the shared heap) pass; anything else is a handler
/// that created the file with a plain `Arc::new` in its instance
/// domain instead of [`shared_file`]. Fail closed here, in the
/// instance domain where dropping the refused file is safe,
/// rather than faulting at dup/close.
fn check_shared_file(file: &Arc<dyn FileOps>) -> Result<(), FsError> {
    match narf_memory::allocation_domain(Arc::as_ptr(file) as *const () as *const u8) {
        None => Ok(()),
        Some(domain) if domain == DomainId::FRAME || domain == DomainId::USERSPACE_K => Ok(()),
        Some(_) => Err(FsError::InvalidData),
    }
}

/// A fence re-homed behind a shared `Arc` header for retention by
/// a caller's sync file (module docs). Checks enter the instance
/// domain, the final drop drops the inner fence there, and the
/// names are copied out at wrap time so no `&str` into instance
/// memory escapes.
struct SharedFence {
    inner: Option<Arc<dyn DrmFence>>,
    instance: DomainId,
    driver_name: alloc::string::String,
    timeline_name: alloc::string::String,
}

impl core::fmt::Debug for SharedFence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedFence")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

impl SharedFence {
    fn inner(&self) -> &Arc<dyn DrmFence> {
        self.inner.as_ref().expect("fence present")
    }
}

impl Drop for SharedFence {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _scope = enter_instance(self.instance);
            drop(inner);
        }
    }
}

impl DrmFence for SharedFence {
    fn is_signalled(&self) -> bool {
        let _scope = enter_instance(self.instance);
        self.inner().is_signalled()
    }
    fn completion_hint(self: Arc<Self>, deadline_ns: u64) -> Option<FsFuture<'static, bool>> {
        let inner = {
            let _scope = enter_instance(self.instance);
            self.inner().clone()
        };
        let hint = {
            let _scope = enter_instance(self.instance);
            inner.completion_hint(deadline_ns)
        };
        hint.map(|hint| scope_future(self.instance, hint))
    }
    fn status(&self) -> i32 {
        let _scope = enter_instance(self.instance);
        self.inner().status()
    }
    fn wait(&self, timeout_ms: u64) -> bool {
        let _scope = enter_instance(self.instance);
        self.inner().wait(timeout_ms)
    }
    fn is_submit_ready(&self) -> bool {
        let _scope = enter_instance(self.instance);
        self.inner().is_submit_ready()
    }
    fn context(&self) -> Option<u64> {
        let _scope = enter_instance(self.instance);
        self.inner().context()
    }
    fn seqno(&self) -> u64 {
        let _scope = enter_instance(self.instance);
        self.inner().seqno()
    }
    fn driver_name(&self) -> &str {
        &self.driver_name
    }
    fn timeline_name(&self) -> &str {
        &self.timeline_name
    }
    fn owner(&self) -> Option<u64> {
        let _scope = enter_instance(self.instance);
        self.inner().owner()
    }
    fn timestamp_ns(&self) -> Option<u64> {
        let _scope = enter_instance(self.instance);
        self.inner().timestamp_ns()
    }
}

/// Wrap `fence` in a shared-allocated [`SharedFence`] for
/// retention by a caller's sync file. The wrapper
/// and its copied names allocate under a FRAME crossing with the
/// instance key unioned, so reading the inner names is rights-safe
/// while nothing retained lands in the instance window.
pub fn shared_fence(fence: Arc<dyn DrmFence>, instance: DomainId) -> Arc<dyn DrmFence> {
    let _crossing = CrossingScope::enter(DomainId::FRAME, Some(instance));
    Arc::new(SharedFence {
        driver_name: alloc::string::String::from(fence.driver_name()),
        timeline_name: alloc::string::String::from(fence.timeline_name()),
        inner: Some(fence),
        instance,
    })
}

/// The most of a write that [`SharedVmap`] copies at a time. An importer calls
/// it with its locks held, where a larger allocation may fail.
const VMAP_BOUNCE: usize = 16 * 1024;

/// A dma-buf's kernel mapping behind a shared `Arc` header: the importer's
/// driver writes through it and drops it in its own domain, and the exporter's
/// objects behind it are the exporter's memory.
struct SharedVmap {
    inner: Option<Arc<dyn crate::dma_buf::DmaBufVmap>>,
    instance: DomainId,
}

impl crate::dma_buf::DmaBufVmap for SharedVmap {
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), FsError> {
        let inner = self.inner.as_ref().ok_or(FsError::NoDevice)?;
        if data.is_empty() || narf_memory::is_shared(data) {
            let _scope = enter_instance(self.instance);
            return inner.write(offset, data);
        }
        // The importer's own memory, which the exporter's domain cannot read.
        let mut bounce = narf_lib::sync::with_shared_alloc(|| {
            Vec::<u8>::with_capacity(data.len().min(VMAP_BOUNCE))
        });
        let mut at = offset;
        for piece in data.chunks(VMAP_BOUNCE) {
            bounce.clear();
            bounce.extend_from_slice(piece);
            let _scope = enter_instance(self.instance);
            inner.write(at, &bounce)?;
            at += piece.len() as u64;
        }
        Ok(())
    }
}

impl Drop for SharedVmap {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _scope = enter_instance(self.instance);
            drop(inner);
        }
    }
}

/// What a file of `instance` answers to [`FileOps::dma_buf_vmap`]: `map` polled
/// in the instance domain, and its mapping behind a shared wrapper that enters
/// the domain for each write and for the drop.
pub fn scope_vmap<'a>(
    instance: DomainId,
    map: FsFuture<'a, Arc<dyn crate::dma_buf::DmaBufVmap>>,
) -> FsFuture<'a, Arc<dyn crate::dma_buf::DmaBufVmap>> {
    if instance == DomainId::FRAME {
        return map;
    }
    let _scope = enter_instance(instance);
    scope_future(
        instance,
        Box::pin(async move {
            let inner = Some(map.await?);
            let shared: Arc<dyn crate::dma_buf::DmaBufVmap> =
                narf_lib::sync::shared_arc(SharedVmap { inner, instance });
            Ok(shared)
        }),
    )
}

/// [`FileOps::show_fdinfo`] of a file of `instance`: `show` writes its lines in
/// the instance domain. `out` is the caller's, so it grows in shared memory.
pub fn scope_fdinfo(
    instance: DomainId,
    out: &mut alloc::string::String,
    show: impl FnOnce(&mut alloc::string::String),
) {
    let _scope = enter_instance(instance);
    let mut lines = alloc::string::String::new();
    show(&mut lines);
    narf_lib::sync::with_shared_alloc(|| out.push_str(&lines));
}

/// A future that re-enters the instance domain around every poll
/// and around its drop. The inner future's state was allocated in
/// the instance domain (the handler prologue ran there), so
/// dropping it under the caller's rights — completion, timeout or
/// cancellation in the syscall layer — would touch instance-keyed
/// memory with the instance key denied.
struct ScopedFuture<'a, T> {
    domain: DomainId,
    /// The windows of shared guards that `inner` holds between polls.
    windows: narf_scheduler::domain_scope::CarriedWindows,
    inner: Option<FsFuture<'a, T>>,
}

impl<T> core::fmt::Debug for ScopedFuture<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScopedFuture")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl<T> Future for ScopedFuture<'_, T> {
    type Output = Result<T, FsError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _scope = enter_instance(this.domain);
        let _windows = this.windows.resume();
        this.inner
            .as_mut()
            .expect("scoped future polled after drop")
            .as_mut()
            .poll(cx)
    }
}

impl<T> Drop for ScopedFuture<'_, T> {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _scope = enter_instance(self.domain);
            let _windows = self.windows.resume();
            drop(inner);
        }
    }
}

/// An ioctl future: [`ScopedFuture`] plus ownership of the boxed
/// [`ScopedIoctlContext`] the inner future borrows. The box's
/// pointee never moves; the inner future is dropped (in the
/// instance domain) before the context it borrows.
struct ScopedIoctlFuture<'a> {
    inner: ScopedFuture<'a, u64>,
    _context: Box<ScopedIoctlContext<'a>>,
}

impl core::fmt::Debug for ScopedIoctlFuture<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScopedIoctlFuture").finish_non_exhaustive()
    }
}

impl Future for ScopedIoctlFuture<'_> {
    type Output = Result<u64, FsError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `inner` is structurally pinned with `self`.
        unsafe { self.as_mut().map_unchecked_mut(|this| &mut this.inner) }.poll(cx)
    }
}

/// A declared domain must name a hardware key. Anything else is a
/// driver bug; refuse the ioctl rather than shift past the key
/// space or silently run unscoped.
fn valid_instance(instance: DomainId) -> bool {
    instance.raw() < 16
}

/// Enter `instance`'s domain for one synchronous cross-entry call
/// (read/write prologue, poll/readiness, mmap validate/backing,
/// release). FRAME is the explicit no-op: a FRAME file's retained
/// state is shared-heap and FRAME-reachable from any scope, so
/// there is nothing to enter. Nested entry in the same domain is
/// likewise a no-op, so a forwarding layer under an outer scope
/// composes.
///
/// A file of the block family ([`DomainId::DRIVER_1`]: disks, loop, zram, nbd,
/// device-mapper, sg, NVMe and MTD nodes) allocates shared memory. What its
/// calls leave behind is a disk, a partition, a mapping table or a request,
/// and those are used by filesystems and swap in the domain of any system
/// call, by the block workers and by sysfs. Only the rights are the
/// instance's; key material takes itself out with
/// [`narf_memory::OwnAllocScope`].
///
/// The call may sleep where its caller may: a block node reads its device in
/// it, and a fence is waited for. A system call runs on a stackful task, which
/// takes the domain and the window along when it gives up the CPU
/// ([`NestedDomainScope`](narf_scheduler::domain_scope::NestedDomainScope)).
/// Only off such a task, where nothing can sleep, does the scope keep the CPU.
pub fn enter_instance(instance: DomainId) -> InstanceScope {
    // The domain first: entering it sets the caller's windows aside.
    let scope = (instance != DomainId::FRAME)
        .then(|| narf_scheduler::domain_scope::NestedDomainScope::enter(instance));
    InstanceScope {
        _shared: (instance == DomainId::DRIVER_1)
            .then(narf_lib::shared_alloc::SharedAllocScope::enter),
        _scope: scope,
    }
}

/// An open [`enter_instance`]; the caller's domain is back when it is dropped.
#[derive(Debug)]
#[must_use = "the instance scope ends when the guard is dropped"]
pub struct InstanceScope {
    /// Closed before the domain is left.
    _shared: Option<narf_lib::shared_alloc::SharedAllocScope>,
    _scope: Option<narf_scheduler::domain_scope::NestedDomainScope>,
}

/// Box a [`ScopedFuture`] in shared memory. The caller polls and drops
/// this outer box under its own rights, before and after the scope that the
/// future enters, so it must not be `instance`'s memory. `scope_future` often
/// runs with that scope still open (the prologue of a `read`), where a plain
/// `Box` would be.
fn scoped_box<'a, T: 'a>(instance: DomainId, inner: FsFuture<'a, T>) -> FsFuture<'a, T> {
    narf_lib::sync::with_shared_alloc(|| -> FsFuture<'a, T> {
        Box::pin(ScopedFuture {
            domain: instance,
            windows: narf_scheduler::domain_scope::CarriedWindows::new(),
            inner: Some(inner),
        })
    })
}

/// Wrap one cross-entry future in `instance`'s domain, per poll.
/// FRAME is the plain future. Already-in-instance still wraps:
/// the prologue scope that created `inner` ends before the first
/// poll, and a nested same-domain entry at poll time is a no-op,
/// so wrapping is correct under an outer scope too.
pub fn scope_future<'a, T: 'a>(instance: DomainId, inner: FsFuture<'a, T>) -> FsFuture<'a, T> {
    if instance == DomainId::FRAME {
        return inner;
    }
    scoped_box(instance, inner)
}

/// Run one synchronous user-pointer entry point (`UserIo`
/// read/write, the sg request path) in `instance`'s domain, with
/// the context crossed back to the caller exactly as an ioctl's:
/// the handler's retained state is instance-keyed, its user copies
/// are the caller's. FRAME is the plain call.
pub fn scope_user_io<T>(
    instance: DomainId,
    context: &dyn IoctlContext,
    f: impl FnOnce(&dyn IoctlContext) -> T,
) -> T {
    if instance == DomainId::FRAME || narf_arch::current_domain_byte() == instance.raw() {
        return f(context);
    }
    let caller = DomainId::new(narf_arch::current_domain_byte() & 0xF);
    let scoped = ScopedIoctlContext {
        inner: context,
        caller,
        instance,
    };
    let _scope = enter_instance(instance);
    f(&scoped)
}

/// Run one ioctl dispatch in `instance`'s domain. `make` is the
/// handler's `ioctl_user`, invoked inside the scope so its
/// synchronous prologue is instance code too, with a
/// [`ScopedIoctlContext`] wrapping the caller's `context`.
///
/// FRAME, and dispatch already inside `instance` (a forwarding
/// layer under an outer scoped dispatch), are the plain call: the
/// outer scope and its context crossing already govern.
pub fn scope_ioctl<'a>(
    instance: DomainId,
    context: &'a dyn IoctlContext,
    make: impl FnOnce(&'a dyn IoctlContext) -> FsFuture<'a, u64>,
) -> FsFuture<'a, u64> {
    if !valid_instance(instance) {
        return Box::pin(async { Err(FsError::InvalidData) });
    }
    if instance == DomainId::FRAME || narf_arch::current_domain_byte() == instance.raw() {
        return make(context);
    }
    let caller = DomainId::new(narf_arch::current_domain_byte() & 0xF);
    let context = narf_lib::sync::shared_box(ScopedIoctlContext {
        inner: context,
        caller,
        instance,
    });
    // SAFETY: the reference is into the box's pointee, which does
    // not move when the box does. The box is moved into the
    // returned future alongside the inner future built from this
    // reference, and drops after it (field order), so the
    // reference stays valid for the inner future's whole life.
    // Extending its lifetime to `'a` is sound for exactly that
    // span, which is also bounded by the caller's context.
    let context_ref: &'a dyn IoctlContext =
        unsafe { &*(&*context as *const ScopedIoctlContext<'a>) };
    let inner = {
        let _scope = enter_instance(instance);
        make(context_ref)
    };
    narf_lib::sync::with_shared_alloc(|| -> FsFuture<'a, u64> {
        Box::pin(ScopedIoctlFuture {
            inner: ScopedFuture {
                domain: instance,
                windows: narf_scheduler::domain_scope::CarriedWindows::new(),
                inner: Some(inner),
            },
            _context: context,
        })
    })
}

/// [`scope_ioctl`] for the fixed-image transport
/// (`ioctl_async`): no context to cross, but the handler prologue,
/// polls and drop still belong to the instance domain. Without
/// this, a declared device reachable through the async transport
/// would run in the caller's domain — a dispatch bypass.
pub fn scope_ioctl_async<'a, T: 'a>(
    instance: DomainId,
    make: impl FnOnce() -> FsFuture<'a, T>,
) -> FsFuture<'a, T> {
    if !valid_instance(instance) {
        return Box::pin(async { Err(FsError::InvalidData) });
    }
    if instance == DomainId::FRAME || narf_arch::current_domain_byte() == instance.raw() {
        return make();
    }
    let inner = {
        let _scope = enter_instance(instance);
        make()
    };
    scoped_box(instance, inner)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use core::task::Waker;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Records the domain each context copy runs in, and captures
    /// installed files/fences for the shared-header assertions.
    struct RecordingContext {
        copy_domain: Arc<AtomicU64>,
        installed: narf_lib::sync::IrqSafeSpinLock<Option<Arc<dyn FileOps>>>,
        fences: narf_lib::sync::IrqSafeSpinLock<Vec<Arc<dyn DrmFence>>>,
    }
    impl RecordingContext {
        fn new(copy_domain: Arc<AtomicU64>) -> Self {
            Self {
                copy_domain,
                installed: narf_lib::sync::IrqSafeSpinLock::new(None),
                fences: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
            }
        }
    }
    impl IoctlContext for RecordingContext {
        fn read(&self, _address: u64, destination: &mut [u8]) -> Result<(), FsError> {
            self.copy_domain.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
            destination.fill(0);
            Ok(())
        }
        fn write(&self, _address: u64, _source: &[u8]) -> Result<(), FsError> {
            Ok(())
        }
        fn nonblocking(&self) -> bool {
            false
        }
        fn install_file(&self, file: Arc<dyn FileOps>, _cloexec: bool) -> Result<i32, FsError> {
            *self.installed.lock() = Some(file);
            Ok(3)
        }
        fn install_sync_file(
            &self,
            fences: Vec<Arc<dyn DrmFence>>,
            report: &mut dyn FnMut(i32) -> Result<(), FsError>,
        ) -> Result<i32, InstallFdError> {
            self.copy_domain.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
            report(4).map_err(InstallFdError::Report)?;
            *self.fences.lock() = fences;
            Ok(4)
        }
        fn restart_on(
            &self,
            _repoll_ns: u64,
            make_hint: &mut dyn FnMut() -> Option<FsFuture<'static, bool>>,
        ) -> bool {
            self.copy_domain.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
            // Poll and drop the hint here, in the caller's domain,
            // as the syscall layer does after the ioctl returns.
            if let Some(mut hint) = make_hint() {
                let mut cx = Context::from_waker(Waker::noop());
                let _ = hint.as_mut().poll(&mut cx);
                drop(hint);
            }
            true
        }
    }

    /// Records the domain its drop runs in.
    struct DropRecorder(Arc<AtomicU64>);
    impl Drop for DropRecorder {
        fn drop(&mut self) {
            self.0.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
        }
    }

    /// A file with a readiness cell, for the shared-header and
    /// scoped-readiness assertions.
    struct TestFile {
        cell: narf_lib::readiness::Readiness,
    }
    impl FileOps for TestFile {
        fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::InvalidData) })
        }
        fn write<'a>(&'a self, _o: u64, _b: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::InvalidData) })
        }
        fn stat(&self) -> crate::Stat {
            crate::Stat {
                size: 0,
                blocks: 0,
                mode: crate::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
            let _scope = enter_instance(DomainId::DRIVER_2);
            f(&self.cell);
            true
        }
        fn ioctl_domain(&self) -> DomainId {
            DomainId::DRIVER_2
        }
    }

    /// A fence recording the domain its drop runs in.
    struct TestFence(Arc<AtomicU64>);
    impl Drop for TestFence {
        fn drop(&mut self) {
            self.0.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
        }
    }
    impl DrmFence for TestFence {
        fn is_signalled(&self) -> bool {
            true
        }
        fn wait(&self, _timeout_ms: u64) -> bool {
            true
        }
    }

    /// The handler's prologue and every poll run in the instance
    /// domain, the user copy crosses back to the caller, the scope
    /// is dropped between polls, and FRAME dispatch is untouched.
    fn smoke_ioctl_instance_domain_seam() -> TestResult {
        let copy_domain = Arc::new(AtomicU64::new(u64::MAX));
        let context = RecordingContext::new(copy_domain.clone());
        let prologue = Arc::new(AtomicU64::new(u64::MAX));
        let polls = Arc::new(AtomicU64::new(0));
        // Ambient syscall domain, as a user task's kernel side runs.
        let _caller =
            narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let seen_prologue = prologue.clone();
        let seen_polls = polls.clone();
        let mut future = scope_ioctl(DomainId::DRIVER_2, &context, move |context| {
            seen_prologue.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
            Box::pin(async move {
                let mut waited = false;
                core::future::poll_fn(|_| {
                    seen_polls.fetch_or(1u64 << narf_arch::current_domain_byte(), Ordering::AcqRel);
                    if waited {
                        Poll::Ready(())
                    } else {
                        waited = true;
                        Poll::Pending
                    }
                })
                .await;
                let mut buf = [0u8; 4];
                context.read(0x1000, &mut buf)?;
                Ok(7)
            })
        });
        if prologue.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw()) {
            return TestResult::Fail("ioctl prologue did not run in the instance domain");
        }
        let mut cx = Context::from_waker(Waker::noop());
        if future.as_mut().poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("first poll was not Pending");
        }
        if narf_arch::current_domain_byte() != DomainId::USERSPACE_K.raw() {
            return TestResult::Fail("instance scope leaked past a Pending poll");
        }
        if future.as_mut().poll(&mut cx) != Poll::Ready(Ok(7)) {
            return TestResult::Fail("second poll did not complete the ioctl");
        }
        if polls.load(Ordering::Acquire) != 1u64 << DomainId::DRIVER_2.raw() {
            return TestResult::Fail("a poll ran outside the instance domain");
        }
        if copy_domain.load(Ordering::Acquire) != u64::from(DomainId::USERSPACE_K.raw()) {
            return TestResult::Fail("user copy did not cross back to the caller domain");
        }
        if narf_arch::current_domain_byte() != DomainId::USERSPACE_K.raw() {
            return TestResult::Fail("instance scope leaked past completion");
        }
        drop(future);
        // The future's state is instance-allocated: its drop must
        // run in the instance domain, not the caller's.
        let drop_domain = Arc::new(AtomicU64::new(u64::MAX));
        let seen_drop = drop_domain.clone();
        let future = scope_ioctl(DomainId::DRIVER_2, &context, move |_| {
            let recorder = DropRecorder(seen_drop);
            Box::pin(async move {
                let _recorder = recorder;
                Ok(0)
            })
        });
        drop(future);
        if drop_domain.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw()) {
            return TestResult::Fail("ioctl future dropped outside the instance domain");
        }
        // install_sync_file: service in the caller domain, report
        // closure in the instance domain.
        let report_domain = Arc::new(AtomicU64::new(u64::MAX));
        let seen_report = report_domain.clone();
        let mut future = scope_ioctl(DomainId::DRIVER_2, &context, move |context| {
            Box::pin(async move {
                let mut report = |_fd: i32| {
                    seen_report.store(
                        u64::from(narf_arch::current_domain_byte()),
                        Ordering::Release,
                    );
                    Ok(())
                };
                context
                    .install_sync_file(Vec::new(), &mut report)
                    .map_err(|_| FsError::Unsupported)?;
                // restart_on: record in the caller domain; the
                // hint is created, polled and dropped across the
                // seam (its poll/drop re-enter the instance).
                let hint_domain = Arc::new(AtomicU64::new(u64::MAX));
                let seen_hint = hint_domain.clone();
                let hint_drop = Arc::new(AtomicU64::new(u64::MAX));
                let seen_hint_drop = hint_drop.clone();
                let mut make_hint = move || {
                    let seen_hint = seen_hint.clone();
                    let recorder = DropRecorder(seen_hint_drop.clone());
                    Some(Box::pin(async move {
                        let _recorder = recorder;
                        seen_hint.store(
                            u64::from(narf_arch::current_domain_byte()),
                            Ordering::Release,
                        );
                        Ok(true)
                    }) as FsFuture<'static, bool>)
                };
                if !context.restart_on(1, &mut make_hint) {
                    return Err(FsError::Unsupported);
                }
                if hint_domain.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw())
                    || hint_drop.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw())
                {
                    return Err(FsError::Unsupported);
                }
                Ok(0)
            })
        });
        if future.as_mut().poll(&mut cx) != Poll::Ready(Ok(0)) {
            return TestResult::Fail("sync-file/restart crossing failed");
        }
        if copy_domain.load(Ordering::Acquire) != u64::from(DomainId::USERSPACE_K.raw()) {
            return TestResult::Fail("caller service did not cross back to the caller domain");
        }
        if report_domain.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw()) {
            return TestResult::Fail("report closure did not run in the instance domain");
        }
        drop(future);
        drop(_caller);
        // FRAME: plain dispatch, handler sees the ambient domain.
        let frame_seen = Arc::new(AtomicU64::new(u64::MAX));
        let seen = frame_seen.clone();
        let mut future = scope_ioctl(DomainId::FRAME, &context, move |_| {
            seen.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
            Box::pin(async { Ok(0) })
        });
        if future.as_mut().poll(&mut cx) != Poll::Ready(Ok(0))
            || frame_seen.load(Ordering::Acquire) != u64::from(DomainId::FRAME.raw())
        {
            return TestResult::Fail("FRAME ioctl dispatch was scoped");
        }
        // Cross-entry: scope_future polls in the instance domain and
        // drops the scope between polls; enter_instance(FRAME) is a
        // no-op, which is what an explicit FRAME declaration means.
        let _caller =
            narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let seen_polls = polls.clone();
        polls.store(0, Ordering::Release);
        let mut future = scope_future(
            DomainId::DRIVER_2,
            Box::pin(async move {
                core::future::poll_fn(|_| {
                    seen_polls.fetch_or(1u64 << narf_arch::current_domain_byte(), Ordering::AcqRel);
                    Poll::Ready(Ok(()))
                })
                .await
            }),
        );
        if future.as_mut().poll(&mut cx) != Poll::Ready(Ok(()))
            || polls.load(Ordering::Acquire) != 1u64 << DomainId::DRIVER_2.raw()
            || narf_arch::current_domain_byte() != DomainId::USERSPACE_K.raw()
        {
            return TestResult::Fail("cross-entry future did not poll in the instance domain");
        }
        drop(future);
        // The caller polls and drops the outer box under its own rights,
        // also when the file made it with its own scope still open.
        let nested = {
            let _instance = enter_instance(DomainId::DRIVER_2);
            scope_future(DomainId::DRIVER_2, Box::pin(async { Ok(()) }))
        };
        if !narf_memory::is_shared(&*nested) {
            return TestResult::Fail("a cross-entry future is its instance's memory");
        }
        drop(nested);
        {
            let _frame = enter_instance(DomainId::FRAME);
            if narf_arch::current_domain_byte() != DomainId::USERSPACE_K.raw() {
                return TestResult::Fail("explicit FRAME entry scoped the caller");
            }
        }
        {
            let _instance = enter_instance(DomainId::DRIVER_2);
            if narf_arch::current_domain_byte() != DomainId::DRIVER_2.raw() {
                return TestResult::Fail("enter_instance did not enter the instance domain");
            }
        }
        if narf_arch::current_domain_byte() != DomainId::USERSPACE_K.raw() {
            return TestResult::Fail("cross-entry scope leaked past its guard");
        }
        // Shared installed header: a file created in the instance
        // domain through shared_file carries no instance owner and
        // installs; a plain instance Arc::new is refused at
        // install, in the instance domain where its drop is safe.
        let scoped = ScopedIoctlContext {
            inner: &context,
            caller: DomainId::USERSPACE_K,
            instance: DomainId::DRIVER_2,
        };
        {
            let _instance = enter_instance(DomainId::DRIVER_2);
            let shared = shared_file(TestFile {
                cell: narf_lib::readiness::Readiness::new(crate::POLL_IN),
            });
            if narf_memory::allocation_domain(Arc::as_ptr(&shared) as *const () as *const u8)
                == Some(DomainId::DRIVER_2)
            {
                return TestResult::Fail("shared_file header is instance-owned");
            }
            if scoped.install_file(shared, true) != Ok(3) {
                return TestResult::Fail("shared-header file refused at install");
            }
            let plain: Arc<dyn FileOps> = Arc::new(TestFile {
                cell: narf_lib::readiness::Readiness::new(0),
            });
            // Only a domain-slab allocation reports an owner; on a
            // shared/bootstrap heap the plain header is already
            // reachable and install legitimately succeeds.
            if narf_memory::allocation_domain(Arc::as_ptr(&plain) as *const () as *const u8)
                == Some(DomainId::DRIVER_2)
                && scoped.install_file(plain, true) != Err(FsError::InvalidData)
            {
                return TestResult::Fail("instance-owned header installed");
            }
        }
        // Clone/drop of the installed header in the caller domain.
        let installed = context.installed.lock().take();
        let Some(installed) = installed else {
            return TestResult::Fail("install captured no file");
        };
        drop(installed.clone());
        // Scoped readiness: the cell is lent inside the instance
        // scope, the mask leaves by value, the caller domain is
        // restored afterwards.
        let seen = Arc::new(AtomicU64::new(u64::MAX));
        let seen_in = seen.clone();
        if !installed.with_readiness(&mut |cell| {
            seen_in.store(
                u64::from(narf_arch::current_domain_byte()),
                Ordering::Release,
            );
            let _ = cell.mask();
        }) || seen.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw())
            || installed.readiness_mask() != Some(crate::POLL_IN)
            || narf_arch::current_domain_byte() != DomainId::USERSPACE_K.raw()
        {
            return TestResult::Fail("readiness cell not lent inside the instance scope");
        }
        drop(installed);
        // Shared fence header: wrapped at install_sync_file, its
        // inner drop re-enters the instance domain even though the
        // retained wrapper is dropped in the caller domain.
        let fence_drop = Arc::new(AtomicU64::new(u64::MAX));
        {
            let _instance = enter_instance(DomainId::DRIVER_2);
            let fence: Arc<dyn DrmFence> = Arc::new(TestFence(fence_drop.clone()));
            let mut report = |_fd: i32| Ok(());
            if scoped.install_sync_file(alloc::vec![fence], &mut report) != Ok(4) {
                return TestResult::Fail("install_sync_file refused");
            }
        }
        let fences = core::mem::take(&mut *context.fences.lock());
        if fences.len() != 1 || !fences[0].is_signalled() {
            return TestResult::Fail("wrapped fence check failed");
        }
        drop(fences);
        if fence_drop.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw()) {
            return TestResult::Fail("inner fence dropped outside the instance domain");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/ioctl-domain", smoke_ioctl_instance_domain_seam);

    /// The syscall layer reads a device's frame list and keeps the owner
    /// until `munmap`: both are shared memory, and the driver's own object
    /// is dropped, and handed back, inside its domain.
    fn smoke_mmap_backing_is_shared() -> TestResult {
        let dropped = Arc::new(AtomicU64::new(u64::MAX));
        let _caller =
            narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let backing = {
            let _instance = enter_instance(DomainId::DRIVER_2);
            let owner: Arc<dyn crate::MmapLifetime> = Arc::new(DropRecorder(dropped.clone()));
            shared_mmap_backing(
                DomainId::DRIVER_2,
                crate::MmapBacking {
                    frames: alloc::vec![0x1000, 0x2000],
                    lifetime: Some(owner),
                    memory_type: narf_memory::MemoryType::WriteBack,
                },
            )
        };
        let Ok(backing) = backing else {
            return TestResult::Fail("shared_mmap_backing refused two frames");
        };
        if backing.frames != [0x1000, 0x2000] {
            return TestResult::Fail("the frame list changed");
        }
        let Some(owner) = backing.lifetime else {
            return TestResult::Fail("the owner is gone");
        };
        if !narf_memory::is_shared(backing.frames.as_slice()) || !narf_memory::is_shared(&*owner) {
            return TestResult::Fail("a mapping holds its driver's own memory");
        }
        {
            let _instance = enter_instance(DomainId::DRIVER_2);
            let any: &dyn core::any::Any = &**driver_lifetime(&owner);
            if !any.is::<DropRecorder>() {
                return TestResult::Fail("mmap_published does not see the driver's object");
            }
        }
        drop(owner);
        if dropped.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw()) {
            return TestResult::Fail("the driver's owner was dropped outside its domain");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/ioctl-domain", smoke_mmap_backing_is_shared);

    /// The state of a file is dropped, down to its last field, inside the
    /// domain whose ioctls filled it, whoever drops the file; and a buffer
    /// that an entry point returns is the caller's to read.
    fn smoke_file_state_drops_in_its_domain() -> TestResult {
        let dropped = Arc::new(AtomicU64::new(u64::MAX));
        let _caller =
            narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let (state, bytes) = {
            let _instance = enter_instance(DomainId::DRIVER_3);
            (
                InstanceOwned::new(
                    DomainId::DRIVER_3,
                    alloc::vec![DropRecorder(dropped.clone())],
                ),
                shared_vec(DomainId::DRIVER_3, alloc::vec![1u8, 2, 3]),
            )
        };
        if state.len() != 1 {
            return TestResult::Fail("the state is not what the file put in");
        }
        drop(state);
        if dropped.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_3.raw()) {
            return TestResult::Fail("a file's field was dropped outside its domain");
        }
        match bytes {
            Ok(bytes) if bytes == [1, 2, 3] && narf_memory::is_shared(bytes.as_slice()) => {
                TestResult::Pass
            }
            _ => TestResult::Fail("a returned buffer is not the caller's to read"),
        }
    }
    kernel_test_in!(
        "filesystem/ioctl-domain",
        smoke_file_state_drops_in_its_domain
    );

    /// What an ioctl of a block device leaves behind is used by every task;
    /// the ones of other drivers keep their own memory.
    fn smoke_block_files_allocate_shared_memory() -> TestResult {
        let _caller =
            narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let made = {
            let _instance = enter_instance(DomainId::DRIVER_1);
            Arc::new(AtomicU64::new(1))
        };
        if !narf_memory::is_shared(&*made) {
            return TestResult::Fail("a block file's ioctl allocated its driver's own memory");
        }
        let polled = scope_future(
            DomainId::DRIVER_1,
            Box::pin(async { Ok(Arc::new(AtomicU64::new(2))) }),
        );
        match narf_scheduler::block_on_spin(polled) {
            Ok(later) if narf_memory::is_shared(&*later) => {}
            _ => return TestResult::Fail("a later poll allocated its driver's own memory"),
        }
        let own = {
            let _instance = enter_instance(DomainId::DRIVER_1);
            let _own = narf_memory::OwnAllocScope::enter();
            Arc::new(AtomicU64::new(3))
        };
        let of_another = {
            let _instance = enter_instance(DomainId::DRIVER_3);
            Arc::new(AtomicU64::new(4))
        };
        if narf_memory::is_shared(&*own) != narf_memory::is_shared(&*of_another) {
            return TestResult::Fail("OwnAllocScope did not close the window");
        }
        // Each belongs to its domain, so it is dropped there.
        {
            let _instance = enter_instance(DomainId::DRIVER_1);
            drop(own);
        }
        let _instance = enter_instance(DomainId::DRIVER_3);
        drop(of_another);
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/ioctl-domain",
        smoke_block_files_allocate_shared_memory
    );

    /// The memory behind a kernel mapping, as its exporter keeps it.
    struct RecordingMap {
        written: narf_lib::sync::IrqSafeSpinLock<Vec<u8>>,
        domains: Arc<AtomicU64>,
        _dropped: DropRecorder,
    }

    impl crate::dma_buf::DmaBufVmap for RecordingMap {
        fn write(&self, offset: u64, data: &[u8]) -> Result<(), FsError> {
            let here = narf_arch::current_domain_byte();
            self.domains.fetch_or(1 << here, Ordering::AcqRel);
            let mut written = self.written.lock();
            if written.len() as u64 != offset {
                return Err(FsError::InvalidData);
            }
            written.extend_from_slice(data);
            Ok(())
        }
    }

    /// A camera's driver writes a frame into a card's buffer: from its own
    /// memory, in the card's domain, and it drops the mapping in its own.
    fn smoke_dma_buf_vmap_crosses_drivers() -> TestResult {
        let domains = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(u64::MAX));
        let (seen, gone) = (domains.clone(), dropped.clone());
        let _importer = narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::DRIVER_3);
        let map = {
            // As the exporter's `dma_buf_vmap` does.
            let _exporter = enter_instance(DomainId::DRIVER_2);
            scope_vmap(
                DomainId::DRIVER_2,
                Box::pin(async move {
                    let map: Arc<dyn crate::dma_buf::DmaBufVmap> = Arc::new(RecordingMap {
                        // Room for all of it: a write appends with the lock held, where a
                        // domain gets no large block.
                        written: narf_lib::sync::IrqSafeSpinLock::new(Vec::with_capacity(
                            2 * (VMAP_BOUNCE + 8),
                        )),
                        domains: seen,
                        _dropped: DropRecorder(gone),
                    });
                    Ok(map)
                }),
            )
        };
        let Ok(map) = narf_scheduler::block_on_spin(map) else {
            return TestResult::Fail("the exporter's mapping failed");
        };
        if !narf_memory::is_shared(&*map) {
            return TestResult::Fail("the importer holds the exporter's own memory");
        }
        // More than goes through at once.
        let frame = alloc::vec![0x5au8; VMAP_BOUNCE + 7];
        if map.write(0, &frame).is_err() || map.write(frame.len() as u64, &frame[..1]).is_err() {
            return TestResult::Fail("the pieces of a write are not in order");
        }
        if domains.load(Ordering::Acquire) != 1 << DomainId::DRIVER_2.raw() {
            return TestResult::Fail("a write ran outside the exporter's domain");
        }
        drop(map);
        if dropped.load(Ordering::Acquire) != u64::from(DomainId::DRIVER_2.raw()) {
            return TestResult::Fail("the mapping was dropped outside the exporter's domain");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/ioctl-domain",
        smoke_dma_buf_vmap_crosses_drivers
    );

    /// The text of `/proc/<pid>/fdinfo/<fd>` stays the reader's.
    fn smoke_fdinfo_is_the_readers() -> TestResult {
        let _reader =
            narf_scheduler::domain_scope::BuiltinDomainScope::enter(DomainId::USERSPACE_K);
        let mut out = alloc::string::String::from("pos:\t0\n");
        let line = "drm-driver:\tnarf\n";
        let mut domain = u8::MAX;
        scope_fdinfo(DomainId::DRIVER_2, &mut out, |lines| {
            domain = narf_arch::current_domain_byte();
            for _ in 0..64 {
                lines.push_str(line);
            }
        });
        if domain != DomainId::DRIVER_2.raw() {
            return TestResult::Fail("the driver's lines were made outside its domain");
        }
        if !narf_memory::is_shared(out.as_str()) {
            return TestResult::Fail("the reader's text grew in the driver's memory");
        }
        if out.len() == 7 + 64 * line.len() && out.starts_with("pos:\t0\ndrm-driver:") {
            TestResult::Pass
        } else {
            TestResult::Fail("the text is not the reader's and then the driver's")
        }
    }
    kernel_test_in!("filesystem/ioctl-domain", smoke_fdinfo_is_the_readers);

    /// A file operation gives up its CPU in its instance's domain, as a read of
    /// a loop device does while the file under it is read, and is in that
    /// domain when it goes on. The scope used to pin the CPU: the sleeping task
    /// took no preemption block along, but left one behind on the CPU.
    fn smoke_instance_scope_may_sleep_on_a_task() -> TestResult {
        const RUNNING: u64 = 0;
        const FAULT: u64 = 1;
        const DONE: u64 = 2;
        let state = Arc::new(AtomicU64::new(RUNNING));
        let task = Arc::clone(&state);
        narf_scheduler::spawn_stackful_with_spec(
            async move {
                let depth = narf_scheduler::preempt_count();
                let outside = narf_arch::current_domain_byte();
                let ok = {
                    let _scope = enter_instance(DomainId::DRIVER_1);
                    let inside = || narf_arch::current_domain_byte() == DomainId::DRIVER_1.raw();
                    let free = narf_scheduler::preempt_count() == depth;
                    // Only if it may: giving up a pinned CPU is reported.
                    let slept = free && inside() && narf_scheduler::cooperative_yield();
                    slept && inside()
                };
                let restored = narf_arch::current_domain_byte() == outside;
                let end = if ok && restored { DONE } else { FAULT };
                task.store(end, Ordering::Release);
            },
            narf_scheduler::TaskSpec::kernel_any(),
            narf_scheduler::StackfulOptions::default(),
        );
        let end = narf_time::monotonic_ns() + 2_000_000_000;
        while state.load(Ordering::Acquire) == RUNNING && narf_time::monotonic_ns() < end {
            let _ = narf_scheduler::poll_one_round();
            core::hint::spin_loop();
        }
        match state.load(Ordering::Acquire) {
            DONE => TestResult::Pass,
            FAULT => TestResult::Fail("an instance scope does not let its task sleep"),
            _ => TestResult::Fail("the task did not finish"),
        }
    }
    kernel_test_in!(
        "filesystem/ioctl-domain",
        smoke_instance_scope_may_sleep_on_a_task
    );
}
