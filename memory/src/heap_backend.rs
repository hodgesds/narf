// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wave-B of the pluggable-policy pass: the `HeapBackend` policy
//! seam.
//!
//! The interior of [`BumpAllocator`](crate::heap::BumpAllocator) —
//! the workspace's `#[global_allocator]` shell — dispatches every
//! `GlobalAlloc::alloc` / `dealloc` through an installed
//! `&'static dyn HeapBackend`. Two shipped impls live alongside the
//! trait: `BumpBackend` wraps the bootstrap bump arena (the only
//! backend that can serve allocations *before* the frame allocator
//! is up) and `SlabBackend` wraps the production size-class slab.
//!
//! The slot type follows Wave A's principled deviation
//! (`frame.rs::FRAME_ALLOC_SLOT`): a
//! `IrqSafeSpinLock<Option<&'static dyn HeapBackend>>` rather than
//! `Box<dyn HeapBackend>`. The heap can't `Box` until it's already
//! alive, and we want the trait live before the very first
//! allocation. One uncontended `IrqSafeSpinLock` per `alloc`/
//! `dealloc` is the same cost the slab was already paying for its
//! own central-list lock; if hot-path measurements ever show this
//! matters, an `AtomicPtr` over a thin-pointer wrapper can replace
//! it without changing the call sites.
//!
//! Installation is cap-gated on `Cap<HeapAuthority, Grant>`. The
//! runtime kind variant is reserved at `CapKind::HeapBackend =
//! 0x0201` (Wave 0).

use core::alloc::Layout;
use core::ptr::NonNull;

use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant};
use narf_lib::sync::IrqSafeSpinLock;

use crate::sealed::Seal;

/// A pluggable global-heap backend. Implementations cover the
/// `GlobalAlloc` surface plus an atomic-context try-allocate hook
/// (so IRQ-safe code paths can shop for memory without taking the
/// central lock).
pub trait HeapBackend: Send + Sync + 'static {
    /// Stable identifier (e.g. `"bump"`, `"slab"`).
    fn name(&self) -> &'static str;

    /// Serve `layout`. Returns `core::ptr::null_mut()` on failure
    /// to match `GlobalAlloc::alloc`. A non-null return must be
    /// aligned for `layout`; the dispatch layers check and leak a
    /// misaligned block rather than hand it out.
    ///
    /// # Safety
    /// Caller upholds `Layout` invariants per `GlobalAlloc::alloc`.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8;

    /// Return a pointer obtained from a previous `alloc` of
    /// `layout`. No-op when the backend cannot reclaim (bump).
    ///
    /// # Safety
    /// `ptr` was returned by a prior `alloc` of `layout` on the
    /// same backend, is non-null and aligned for `layout`, and is
    /// freed exactly once. The shipped impls additionally refuse
    /// (leak) a null or misaligned `ptr` instead of trusting it.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout);

    /// IRQ-safe try-allocate. Some backends (the slab's per-CPU
    /// magazines, the trivial bump-cursor) can satisfy this
    /// lock-free; others can return `None` immediately. Default
    /// returns `None`.
    fn try_alloc_atomic(&self, _layout: Layout) -> Option<NonNull<u8>> {
        None
    }

    /// IRQ-safe try-deallocate: park the block without taking a
    /// central/buddy lock (the slab's per-CPU magazine). `Err(())`
    /// means the caller must defer the free to a sleepable context —
    /// the global allocator's deferred-free ring does exactly that —
    /// never that the block may be dropped on the floor silently.
    ///
    /// # Safety
    /// `ptr` was returned by a prior `alloc`/`try_alloc_atomic` on
    /// this backend with the same layout.
    unsafe fn try_dealloc_atomic(&self, _ptr: *mut u8, _layout: Layout) -> Result<(), ()> {
        Err(())
    }

    /// Which backend this is to [`current_backend`]. The two shipped ones
    /// answer for themselves, every other is a custom one.
    #[doc(hidden)]
    fn dispatch_kind(&self, _: Seal) -> u8 {
        K_CUSTOM
    }
}

/// Reasons `install_heap_backend` can fail.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HeapError {
    /// `current_heap_backend_*` consulted but no backend has been
    /// installed yet (pre-`install_default_if_unset`).
    NotInstalled,
    /// `install_heap_backend` was called with an authority cap
    /// whose epoch has been revoked.
    AuthorityRevoked,
}

impl From<CapError> for HeapError {
    fn from(_: CapError) -> Self {
        HeapError::AuthorityRevoked
    }
}

/// Cap-marker type for `install_heap_backend`. The runtime kind
/// variant is reserved at `CapKind::HeapBackend = 0x0201` (Wave 0).
///
/// Named `HeapAuthority` rather than `HeapBackend` so the cap
/// marker does not collide with the trait of the same conceptual
/// name. The trait is the policy contract; this type is the
/// installation right.
#[derive(Copy, Clone, Debug)]
pub struct HeapAuthority;
impl CapType for HeapAuthority {
    const KIND: CapKind = CapKind::HeapBackend;
}

// `&'static dyn HeapBackend` is a fat pointer (data + vtable). An
// `AtomicPtr` can only hold one word, so a CUSTOM (test-installed) backend is
// parked behind this `IrqSafeSpinLock<Option<…>>`. It is ONLY consulted for the
// CUSTOM kind — the two production backends are dispatched lock-free through the
// `HEAP_BACKEND_KIND` discriminant below.
static HEAP_BACKEND_SLOT: IrqSafeSpinLock<Option<&'static dyn HeapBackend>> =
    IrqSafeSpinLock::new(None);

// Lock-free active-backend discriminant. `current_backend()` runs on EVERY
// allocation; before this, it (and `install_default_if_unset`) took the global
// `HEAP_BACKEND_SLOT` spinlock per-alloc, so 16 CPUs allocating under a
// file-load storm serialized/livelocked on one IRQ-masked lock (all-CPU spin in
// `IrqSafeSpinLock::lock`, confirmed by coredump). Production installs only the
// two shipped `&'static` backends — bump at first alloc, then slab once at
// `promote_to_slab` — so the active backend is an `AtomicU8` discriminant read
// lock-free. Only a test-installed CUSTOM backend falls back to the slot.
const K_UNSET: u8 = 0;
const K_BUMP: u8 = 1;
const K_SLAB: u8 = 2;
const K_CUSTOM: u8 = 3;
static HEAP_BACKEND_KIND: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(K_UNSET);

/// The shipped bootstrap-bump backend. Backs allocations between
/// `_start_rust` and `crate::heap::promote_to_slab()`. Zero-sized:
/// the underlying arena lives in `crate::heap`'s module statics
/// (`HEAP` + `OFFSET`) and is reached through the
/// `crate::heap::bump_*` thin shims.
#[derive(Copy, Clone, Debug, Default)]
pub struct BumpBackend;

impl HeapBackend for BumpBackend {
    fn name(&self) -> &'static str {
        "bump"
    }
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        crate::heap::bump_alloc(layout)
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Bump arena cannot reclaim per-slot — bump semantics. The
        // arena is small + bounded; the bytes stay leaked until the
        // slab takes over and the arena retires.
    }
    fn try_alloc_atomic(&self, layout: Layout) -> Option<NonNull<u8>> {
        // The bump arena services any layout that fits; the CAS
        // loop inside is lock-free + IRQ-safe.
        NonNull::new(crate::heap::bump_alloc(layout))
            .filter(|p| crate::heap::ptr_aligned(p.as_ptr(), layout))
    }
    unsafe fn try_dealloc_atomic(&self, _ptr: *mut u8, _layout: Layout) -> Result<(), ()> {
        // Bump semantics: nothing to reclaim, in any context.
        Ok(())
    }
    fn dispatch_kind(&self, _: Seal) -> u8 {
        K_BUMP
    }
}

/// The shipped slab backend. Backs allocations after
/// `crate::heap::promote_to_slab()`. Zero-sized: the underlying
/// state lives in `crate::slab`.
#[derive(Copy, Clone, Debug, Default)]
pub struct SlabBackend;

impl HeapBackend for SlabBackend {
    fn name(&self) -> &'static str {
        "slab"
    }
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // A null here is a panic in most callers, so a driver whose own slab
        // refuses past its quota is quarantined in its own keyed
        // module-heap window, charged over the limit — never the
        // shared heap. See `slab::domain::alloc_past_quota`.
        match crate::slab::alloc(layout)
            .or_else(|refusal| crate::slab::domain::alloc_past_quota(layout, refusal))
        {
            // The global allocator looks at the alignment, and reports a
            // block that lacks it.
            Ok(p) => p.as_ptr(),
            Err(_) => core::ptr::null_mut(),
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !crate::heap::ptr_aligned(ptr, layout) {
            return;
        }
        if let Some(nn) = NonNull::new(ptr) {
            // SAFETY: caller asserts pointer/layout pair came from
            // a prior `alloc` on this backend, i.e. from
            // `crate::slab::alloc` with the same layout.
            unsafe { crate::slab::dealloc(nn, layout) };
        }
    }
    fn try_alloc_atomic(&self, layout: Layout) -> Option<NonNull<u8>> {
        crate::slab::try_alloc_atomic(layout)
    }
    unsafe fn try_dealloc_atomic(&self, ptr: *mut u8, layout: Layout) -> Result<(), ()> {
        if !crate::heap::ptr_aligned(ptr, layout) {
            return Ok(()); // refused free: leaked, never parked
        }
        match NonNull::new(ptr) {
            // SAFETY: caller forwards the prior-alloc contract.
            Some(nn) => unsafe { crate::slab::try_dealloc_atomic(nn, layout) }.map_err(|_| ()),
            None => Ok(()),
        }
    }
    fn dispatch_kind(&self, _: Seal) -> u8 {
        K_SLAB
    }
}

/// Static singletons for the shipped backends. Re-exported through
/// `lib.rs` so install callers can hand them directly to
/// `install_heap_backend` without needing to materialise a
/// `&'static` themselves.
pub static BUMP_BACKEND: BumpBackend = BumpBackend;
pub static SLAB_BACKEND: SlabBackend = SlabBackend;

/// Install a `HeapBackend` impl. Cap-gated on
/// `Cap<HeapAuthority, Grant>`.
///
/// The previous installed backend is replaced; the caller is
/// responsible for ensuring no pointers handed out by the old
/// backend will be freed via the new one. In practice this means
/// installs happen at well-defined transitions: bump → slab once
/// at promotion, and test-driven swaps that restore the prior
/// backend before any cross-backend frees can occur.
pub fn install_heap_backend(
    cap: &Cap<HeapAuthority, Grant>,
    backend: &'static dyn HeapBackend,
) -> Result<(), HeapError> {
    cap.check_live()?;
    set_active_backend(backend);
    Ok(())
}

/// Whether the shipped slab serves the heap.
pub(crate) fn is_slab_backend() -> bool {
    HEAP_BACKEND_KIND.load(core::sync::atomic::Ordering::Acquire) == K_SLAB
}

/// Which dispatch kind `backend` installs as, by its type, not by
/// `name()`: a custom backend that happens to call itself "slab"
/// must not silently install the shipped slab backend in its
/// place (or vice versa). Not by its address either: see
/// [`crate::sealed`].
fn backend_kind(backend: &'static dyn HeapBackend) -> u8 {
    backend.dispatch_kind(Seal)
}

/// Route an install through the lock-free discriminant. The two shipped
/// backends dispatch lock-free; anything else is a CUSTOM backend parked in the
/// slot (source of truth), with the slot written BEFORE the kind so a
/// concurrent `current_backend` that observes `K_CUSTOM` always finds it.
fn set_active_backend(backend: &'static dyn HeapBackend) {
    let kind = backend_kind(backend);
    if kind != K_CUSTOM {
        HEAP_BACKEND_KIND.store(kind, core::sync::atomic::Ordering::Release);
    } else {
        *HEAP_BACKEND_SLOT.lock() = Some(backend);
        HEAP_BACKEND_KIND.store(K_CUSTOM, core::sync::atomic::Ordering::Release);
    }
}

/// Install `BUMP_BACKEND` if no backend is yet installed. Called
/// from `BumpAllocator::alloc` on first miss so the very first
/// allocation has somewhere to go. Idempotent: a slot already
/// holding `Some(_)` is left alone, which is what makes a later
/// `promote_to_slab` install of `SLAB_BACKEND` stick.
pub(crate) fn install_default_if_unset() {
    // Lock-free, and a no-op once any backend is installed (the common case on
    // every allocation). Only the very first allocation transitions
    // `K_UNSET -> K_BUMP`; a lost CAS means a peer installed first, which is
    // fine. Never overwrites an already-installed backend (slab or custom).
    use core::sync::atomic::Ordering;
    if HEAP_BACKEND_KIND.load(Ordering::Acquire) != K_UNSET {
        return;
    }
    let _ =
        HEAP_BACKEND_KIND.compare_exchange(K_UNSET, K_BUMP, Ordering::AcqRel, Ordering::Acquire);
}

/// Crate-internal, uncapped install. The only caller is
/// `crate::heap::promote_to_slab`, which is itself the
/// kernel-internal canonical promotion point — every other install
/// path goes through the cap-gated `install_heap_backend`. Kept
/// out of the public surface so accidental uncapped swaps can't
/// happen from outside the crate.
pub(crate) fn install_uncapped(backend: &'static dyn HeapBackend) {
    set_active_backend(backend);
}

/// Snapshot the active backend's `name()`. Returns `None` when no
/// backend has been installed yet.
pub fn current_heap_backend_name() -> Option<&'static str> {
    use core::sync::atomic::Ordering;
    match HEAP_BACKEND_KIND.load(Ordering::Acquire) {
        K_BUMP => Some(BUMP_BACKEND.name()),
        K_SLAB => Some(SLAB_BACKEND.name()),
        K_CUSTOM => HEAP_BACKEND_SLOT.lock().as_ref().map(|b| b.name()),
        _ => None,
    }
}

/// Snapshot the currently-installed backend. `None` pre-install.
#[inline]
pub(crate) fn current_backend() -> Option<&'static dyn HeapBackend> {
    // Hot path: runs on EVERY allocation. Dispatch the two production backends
    // lock-free through the discriminant; only a CUSTOM backend takes the slot
    // lock. This is what removes the per-allocation global-lock livelock.
    use core::sync::atomic::Ordering;
    match HEAP_BACKEND_KIND.load(Ordering::Acquire) {
        K_BUMP => Some(&BUMP_BACKEND),
        K_SLAB => Some(&SLAB_BACKEND),
        K_CUSTOM => *HEAP_BACKEND_SLOT.lock(),
        _ => None,
    }
}

/// Allocate `layout` from shared (FRAME-keyed) memory, whatever
/// domain is current and whatever heap phase the kernel is in.
///
/// This is the seam for kernel-global objects that foreign domains
/// lock or dereference — per-CPU timer/hrtimer bases, workqueue
/// pools and workqueues. Allocating one of those through the global
/// allocator while a domain scope is open lands it in that domain's
/// keyed slab window (#5553), and the first foreign-domain lock
/// faults (#PF 0x23 on main). Shared memory is reachable from every
/// admitted scope, charges no domain quota, and never quarantines
/// into a domain window past a quota.
///
/// Backend phase is respected exactly as `GlobalAlloc` respects it:
/// before slab promotion the block comes from the bootstrap bump
/// arena (`.bss`, FRAME-keyed); after promotion from the shared
/// slab; a test-installed custom backend serves it through its own
/// `alloc`, which must therefore return shared memory. The panic
/// CPU allocates from the panic reserve, like `GlobalAlloc`.
///
/// Returns null on failure (including alignment above a page, which
/// neither phase can promise), matching `GlobalAlloc::alloc`, and as
/// there clean pages of files are taken back in place before it fails.
pub fn alloc_shared(layout: Layout) -> *mut u8 {
    crate::leaf_lock::assert_none_held("shared heap allocation");
    if layout.align() > crate::PAGE_SIZE as usize {
        return core::ptr::null_mut();
    }
    if narf_lib::panic_cpu::on_this_cpu() {
        let block = crate::panic_reserve::alloc(layout);
        if !block.is_null() && crate::heap::ptr_aligned(block, layout) {
            return block;
        }
        if !block.is_null() {
            return core::ptr::null_mut(); // misaligned: leak, fail
        }
    }
    install_default_if_unset();
    use core::sync::atomic::Ordering;
    let node = crate::frame::current_cpu_node();
    crate::slowpath::might_reclaim();
    let mut rounds = 0;
    let ptr = loop {
        let ptr = match HEAP_BACKEND_KIND.load(Ordering::Acquire) {
            K_SLAB => match crate::slab::alloc_shared_gfp(layout, crate::context::alloc_flags()) {
                Ok(p) => p.as_ptr(),
                Err(_) => core::ptr::null_mut(),
            },
            K_CUSTOM => match current_backend() {
                // SAFETY: layout contract forwarded from the caller, as
                // for `GlobalAlloc::alloc`; a custom backend serving
                // this seam returns shared memory (see above).
                Some(b) => unsafe { b.alloc(layout) },
                None => core::ptr::null_mut(),
            },
            // Bump phase (and the unreachable unset state, which
            // `install_default_if_unset` just resolved to bump).
            _ => crate::heap::bump_alloc(layout),
        };
        // It is the kernel's memory, whichever domain asks for it.
        if !ptr.is_null() || !crate::heap::made_room_in_place(node, &mut rounds) {
            break ptr;
        }
    };
    // Misaligned output from any phase leaks and reads as failure.
    let aligned = crate::heap::ptr_aligned(ptr, layout);
    if ptr.is_null() || !aligned {
        // Same failure accounting as the global allocator: publish
        // bounded background reclaim and say where memory was,
        // rather than leaving the caller a bare null to panic on.
        let pages = layout.size().saturating_add(4095) / 4096;
        crate::reclaim::request_reclaim(node, pages.clamp(1, 8));
        crate::frame::report_allocation_failure(layout, ptr);
        return core::ptr::null_mut();
    }
    ptr
}

/// The protection domain owning the live allocation containing
/// `ptr`, or `None` for shared memory: the shared slab, the
/// bootstrap arena, a custom backend, or a foreign pointer. A
/// domain-slab block reports its slab owner; a large block in a
/// domain window reports that window. This is the install-seam
/// check for objects foreign domains will clone/drop by header
/// (an installed file's `Arc`): `None` (or FRAME/USERSPACE_K,
/// the shared heap) is reachable from every admitted scope, any
/// other domain is not. Reads only the frame-owner record /
/// address arithmetic, never the allocation itself, so it is
/// sound from any domain for a live allocation.
#[must_use]
pub fn allocation_domain(ptr: *const u8) -> Option<narf_lib::id::DomainId> {
    if let Some(domain) = crate::domain_heap::owner(ptr) {
        return Some(domain);
    }
    let ptr = NonNull::new(ptr as *mut u8)?;
    crate::slab::domain::owner(ptr).map(|(domain, _class)| domain)
}

/// An address inside the allocation that holds `object`. A driver's operations
/// are often a type of no size: behind an `Arc` its address is the end of the
/// allocation, which may be the next page and somebody else's, so step back
/// into the header.
fn address_within<T: ?Sized>(object: &T) -> *const u8 {
    let start = core::ptr::from_ref(object).cast::<u8>();
    if core::mem::size_of_val(object) == 0 {
        start.wrapping_sub(1)
    } else {
        start
    }
}

/// Whether every admitted scope can reach the live allocation that
/// `object` starts: it is shared memory, or not heap memory at all.
#[must_use]
pub fn is_shared<T: ?Sized>(object: &T) -> bool {
    use narf_lib::id::DomainId;
    match allocation_domain(address_within(object)) {
        None => true,
        Some(domain) => domain == DomainId::FRAME || domain == DomainId::USERSPACE_K,
    }
}

/// The check of a publish seam: a registry whose rows code of any domain
/// reads calls this for what it takes in. With debug assertions a
/// publisher that built the object in its own domain's memory stops here,
/// at its own call, and not at some later reader's page fault. On a machine
/// without protection keys nothing else would show the mistake.
#[inline]
#[track_caller]
pub fn debug_assert_shared<T: ?Sized>(object: &T) {
    if cfg!(debug_assertions) && !is_shared(object) {
        let owner = allocation_domain(address_within(object));
        panic!(
            "{} published from domain {:?}'s own memory; build it with narf_lib::sync::shared_arc",
            core::any::type_name::<T>(),
            owner,
        );
    }
}

/// While it lives, what this task allocates comes from its own domain's memory
/// again, though a caller has a window of `narf_lib::sync::with_shared_alloc`
/// open: for memory that must stay behind its domain's key, such as key
/// material, on a path that a layer with shared objects calls into. Without an
/// open window it changes nothing.
#[derive(Debug)]
#[must_use = "allocations are the domain's own only while the guard lives"]
pub struct OwnAllocScope {
    depth: u8,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl OwnAllocScope {
    /// Close the open windows until the guard is dropped.
    pub fn enter() -> Self {
        Self {
            depth: narf_arch::replace_shared_alloc_windows(0),
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for OwnAllocScope {
    fn drop(&mut self) {
        narf_arch::replace_shared_alloc_windows(self.depth);
    }
}

/// Free a block from [`alloc_shared`], from whatever domain is
/// current. A bootstrap-arena block is leaked (bump semantics),
/// exactly as a stranded bump-era `GlobalAlloc` pointer is, so a
/// shared object allocated before slab promotion can be freed after
/// it. A slab-phase block returns to the shared slab without
/// consulting the domain-owner record.
///
/// In an interrupt or under a spinlock the free is parked or
/// deferred exactly as `GlobalAlloc::dealloc` does it: a registry
/// drops its shared buffers under its own lock, and a large one
/// would otherwise go through the buddy and the vmalloc unmap there.
/// As there, a block is lost only when the CPU's deferred ring is full
/// and the machine has no free page, counted in
/// `heap::deferred_irq_free_stats`.
///
/// # Safety
/// `ptr` must have been returned by `alloc_shared(layout)` with the
/// same layout, and freed exactly once.
pub unsafe fn dealloc_shared(ptr: *mut u8, layout: Layout) {
    crate::leaf_lock::assert_none_held("shared heap free");
    if ptr.is_null() || !crate::heap::ptr_aligned(ptr, layout) {
        return; // invalid free: leak, never corrupt a free list
    }
    if narf_lib::panic_cpu::on_this_cpu() {
        crate::panic_reserve::dealloc(ptr, layout);
        return;
    }
    if crate::heap::in_bootstrap(ptr) {
        return;
    }
    if crate::context::is_atomic_context() {
        if let Some(b) = current_backend() {
            // SAFETY: caller contract; the backend that served
            // `alloc_shared`. The deferred half completes through its
            // `dealloc`, which finds no domain owner for the block.
            unsafe { crate::heap::dealloc_atomic(b, ptr, layout) };
        }
        return;
    }
    use core::sync::atomic::Ordering;
    match HEAP_BACKEND_KIND.load(Ordering::Acquire) {
        K_SLAB => {
            if let Some(nn) = NonNull::new(ptr) {
                // SAFETY: caller contract; shared slab block.
                unsafe { crate::slab::dealloc_shared(nn, layout) };
            }
        }
        K_CUSTOM => {
            if let Some(b) = current_backend() {
                // SAFETY: caller contract; the custom backend that
                // served `alloc_shared` reclaims it.
                unsafe { b.dealloc(ptr, layout) };
            }
        }
        // Bump phase: non-arena pointers cannot exist here; leak is
        // the least-bad outcome for a contract violation.
        _ => {}
    }
}

/// [`alloc_shared`] as an `Allocator`, for the shared buffers inside
/// kernel-global objects (a workqueue pool's idle/busy lists, the
/// freezable-workqueue registry): a `Vec` grown by whichever domain
/// happens to push first would otherwise land in that domain's
/// window and fault for every other domain.
#[derive(Copy, Clone, Debug, Default)]
pub struct SharedAlloc;

// SAFETY: `alloc_shared`/`dealloc_shared` uphold the `Allocator`
// contract the way the global allocator does — suitably aligned
// blocks, valid until the matching deallocate with the same layout,
// concurrent calls serialised by the backend. `grow`/`shrink` keep
// the trait defaults (allocate, copy, deallocate), so a buffer
// never migrates into a domain window on reallocation.
unsafe impl core::alloc::Allocator for SharedAlloc {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, core::alloc::AllocError> {
        if layout.size() == 0 {
            // Zero-size: an aligned dangling pointer, per the
            // `Allocator` contract; `deallocate` below is its pair.
            let dangling =
                NonNull::new(layout.align() as *mut u8).ok_or(core::alloc::AllocError)?;
            return Ok(NonNull::slice_from_raw_parts(dangling, 0));
        }
        let ptr = alloc_shared(layout);
        NonNull::new(ptr)
            .map(|p| NonNull::slice_from_raw_parts(p, layout.size()))
            .ok_or(core::alloc::AllocError)
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        if layout.size() == 0 {
            return; // pair of the dangling zero-size allocation
        }
        // SAFETY: `Allocator::deallocate` contract matches
        // `dealloc_shared`'s.
        unsafe { dealloc_shared(ptr.as_ptr(), layout) };
    }
}

/// A `Vec` whose buffer is shared memory, for kernel-global lists
/// grown by whichever domain pushes first (scheduler affinity
/// table). Prefer this typed form where the container type can
/// carry the ownership; `narf_lib::sync::SharedRegistryLock` covers
/// registries whose interiors cannot (`BTreeMap`, `String`).
pub type SharedVec<T> = alloc::vec::Vec<T, SharedAlloc>;

/// A `VecDeque` whose buffer is shared memory (scheduler ready /
/// wake queues: pushed from domain polls and IRQ wakes, drained by
/// the FRAME executor).
pub type SharedVecDeque<T> = alloc::collections::VecDeque<T, SharedAlloc>;

/// An empty [`SharedVec`].
pub fn shared_vec<T>() -> SharedVec<T> {
    alloc::vec::Vec::new_in(SharedAlloc)
}

/// An empty [`SharedVecDeque`].
pub fn shared_vec_deque<T>() -> SharedVecDeque<T> {
    alloc::collections::VecDeque::new_in(SharedAlloc)
}

/// The shipped backends have no size, so the linker may give them one address.
/// Where it did, the promotion to the slab left the bootstrap heap in place.
fn smoke_shipped_backends_are_told_apart_at_one_address() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // SAFETY: a type of size zero may be referenced at any address that is
    // aligned for it and not null, which a dangling pointer is.
    let (bump, slab): (&'static BumpBackend, &'static SlabBackend) = unsafe {
        (
            NonNull::<BumpBackend>::dangling().as_ref(),
            NonNull::<SlabBackend>::dangling().as_ref(),
        )
    };
    if backend_kind(bump) != K_BUMP || backend_kind(slab) != K_SLAB {
        return TestResult::Fail("two backends at one address are taken for each other");
    }
    if backend_kind(&BUMP_BACKEND) != K_BUMP || backend_kind(&SLAB_BACKEND) != K_SLAB {
        return TestResult::Fail("a shipped backend is not taken for itself");
    }
    if !is_slab_backend() {
        return TestResult::Fail("the slab does not serve the heap after the promotion");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "memory/heap",
    smoke_shipped_backends_are_told_apart_at_one_address
);

/// A registry that drops a large shared buffer under its own spinlock defers
/// the free. Done inline it goes through the buddy, and for a scattered block
/// through an unmap that waits for every CPU.
fn smoke_shared_free_under_a_spinlock_is_deferred() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if HEAP_BACKEND_KIND.load(core::sync::atomic::Ordering::Acquire) != K_SLAB {
        return TestResult::Skip("the slab is not the heap");
    }
    // More than the atomic reserve parks, so that only the ring is left.
    let layout = Layout::from_size_align(256 * 1024, 4096).expect("layout");
    let block = alloc_shared(layout);
    if block.is_null() {
        return TestResult::Skip("no memory for a large block");
    }
    crate::heap::drain_deferred_irq_frees();
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    let (pending, drained_under_lock) = {
        let _held = lock.lock();
        // SAFETY: from `alloc_shared` with this layout, freed once.
        unsafe { dealloc_shared(block, layout) };
        let (_, _, _, pending) = crate::heap::deferred_irq_free_stats();
        (pending, crate::heap::drain_deferred_irq_frees())
    };
    crate::heap::drain_deferred_irq_frees();
    if pending == 0 {
        return TestResult::Fail("a large shared free ran inline under a spinlock");
    }
    if drained_under_lock != 0 {
        return TestResult::Fail("deferred frees were completed under a spinlock");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "memory/heap",
    smoke_shared_free_under_a_spinlock_is_deferred
);

#[cfg(test)]
mod tests {
    use super::*;

    struct Impostor;
    impl HeapBackend for Impostor {
        fn name(&self) -> &'static str {
            "slab"
        }
        unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
            core::ptr::null_mut()
        }
        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }
    static IMPOSTOR: Impostor = Impostor;

    #[test]
    fn backend_kind_is_identity_not_name() {
        assert_eq!(backend_kind(&BUMP_BACKEND), K_BUMP);
        assert_eq!(backend_kind(&SLAB_BACKEND), K_SLAB);
        // A custom backend calling itself "slab" stays custom.
        assert_eq!(backend_kind(&IMPOSTOR), K_CUSTOM);
    }

    #[test]
    fn shared_alloc_zero_size_round_trips() {
        use core::alloc::Allocator;
        let layout = Layout::from_size_align(0, 16).expect("layout");
        let block = SharedAlloc.allocate(layout).expect("zero-size alloc");
        assert_eq!(block.len(), 0);
        assert_eq!(block.cast::<u8>().as_ptr() as usize & 15, 0);
        // SAFETY: pair of the allocation above.
        unsafe { SharedAlloc.deallocate(block.cast(), layout) };
    }
}
