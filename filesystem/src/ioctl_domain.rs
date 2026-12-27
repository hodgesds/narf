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
//! instance. Two methods stay in the instance domain because they
//! invoke a driver-supplied closure (`install_sync_file`'s report,
//! `restart_on`'s hint factory): that closure is handler code and
//! may touch instance state.
//!
//! Declaring a domain is an audit, as in
//! `docs/BUILTIN_DOMAIN_SCOPING.md`: the handler must not touch
//! another domain's tagged heap or private slot (nested scopes —
//! KEYS for blk-crypto, a module call gate, BPF — re-enter their own
//! domain and are fine), and allocations it retains are keyed to
//! the instance, so other entry points that later touch them must
//! run in the instance domain or in FRAME, not in a third domain.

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
    previous: Option<u8>,
    saved: Option<<narf_arch::Domain as narf_arch::DomainPrimitive>::SavedState>,
    _preempt: narf_scheduler::PreemptGuard,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl CrossingScope {
    fn enter(caller: DomainId, extra: Option<DomainId>) -> Self {
        use narf_arch::DomainPrimitive;

        let preempt = narf_scheduler::preempt_disable();
        let current = narf_arch::current_domain_byte();
        if current == caller.raw() && extra.is_none() {
            return Self {
                previous: None,
                saved: None,
                _preempt: preempt,
                _not_send: core::marker::PhantomData,
            };
        }
        let previous =
            (current != caller.raw()).then(|| narf_scheduler::enter_domain_scope(caller.raw()));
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
        if let Some(previous) = self.previous {
            narf_scheduler::exit_domain_scope(previous);
        }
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
        self.service(|inner| inner.install_file(file, cloexec))
    }
    fn reserve_fd(&self, cloexec: bool) -> Result<Box<dyn ReservedFd>, FsError> {
        self.service(|inner| inner.reserve_fd(cloexec))
    }
    fn install_file_flags(
        &self,
        file: Arc<dyn FileOps>,
        cloexec: bool,
        status_flags: u32,
    ) -> Result<i32, FsError> {
        self.service(|inner| inner.install_file_flags(file, cloexec, status_flags))
    }
    fn sync_file_fences(&self, fd: i32) -> Option<Vec<Arc<dyn DrmFence>>> {
        self.service(|inner| inner.sync_file_fences(fd))
    }
    fn install_sync_file(
        &self,
        fences: Vec<Arc<dyn DrmFence>>,
        report: &mut dyn FnMut(i32) -> Result<(), FsError>,
    ) -> Result<i32, InstallFdError> {
        // `report` is handler code (it copies the reserved number
        // through an instance buffer), so this stays in the
        // instance domain; see the module docs.
        self.inner.install_sync_file(fences, report)
    }
    fn restart_after(&self, repoll_ns: u64) -> bool {
        self.service(|inner| inner.restart_after(repoll_ns))
    }
    fn restart_on(
        &self,
        repoll_ns: u64,
        make_hint: &mut dyn FnMut() -> Option<FsFuture<'static, bool>>,
    ) -> bool {
        // `make_hint` is handler code; stays, as above.
        self.inner.restart_on(repoll_ns, make_hint)
    }
}

/// An ioctl future that re-enters the instance domain around every
/// poll. Owns the boxed [`ScopedIoctlContext`] the inner future
/// borrows; the box's pointee never moves, and field order drops
/// the inner future before the context it borrows.
struct ScopedIoctlFuture<'a> {
    domain: DomainId,
    inner: FsFuture<'a, u64>,
    _context: Box<ScopedIoctlContext<'a>>,
}

impl core::fmt::Debug for ScopedIoctlFuture<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScopedIoctlFuture")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl Future for ScopedIoctlFuture<'_> {
    type Output = Result<u64, FsError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _scope = narf_scheduler::domain_scope::BuiltinDomainScope::enter(self.domain);
        self.inner.as_mut().poll(cx)
    }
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
    if instance == DomainId::FRAME || narf_arch::current_domain_byte() == instance.raw() {
        return make(context);
    }
    let caller = DomainId::new(narf_arch::current_domain_byte() & 0xF);
    let context = Box::new(ScopedIoctlContext {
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
        let _scope = narf_scheduler::domain_scope::BuiltinDomainScope::enter(instance);
        make(context_ref)
    };
    Box::pin(ScopedIoctlFuture {
        domain: instance,
        inner,
        _context: context,
    })
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use core::task::Waker;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Records the domain each context copy runs in.
    struct RecordingContext(Arc<AtomicU64>);
    impl IoctlContext for RecordingContext {
        fn read(&self, _address: u64, destination: &mut [u8]) -> Result<(), FsError> {
            self.0.store(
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
    }

    /// The handler's prologue and every poll run in the instance
    /// domain, the user copy crosses back to the caller, the scope
    /// is dropped between polls, and FRAME dispatch is untouched.
    fn smoke_ioctl_instance_domain_seam() -> TestResult {
        let copy_domain = Arc::new(AtomicU64::new(u64::MAX));
        let context = RecordingContext(copy_domain.clone());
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
        TestResult::Pass
    }
    kernel_test_in!("filesystem/ioctl-domain", smoke_ioctl_instance_domain_seam);
}
