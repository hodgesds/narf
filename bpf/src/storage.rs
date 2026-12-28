// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BPF-keyed storage for map bytes, and the scoped accessor every
//! consumer copies through.
//!
//! The cross-domain map-sharing decision is Frame-mediated copy
//! (`bpf/specification/domain-confinement.md` §5): map storage is
//! keyed to `DomainId::BPF` in the map-store window
//! (`narf_memory::bpf_map_store`), and every access — syscall element
//! ops, program kfuncs, native consumers like the redirect lookups —
//! copies through an accessor that opens the BPF scope for the copy
//! ([`enter_storage`]). No consumer holds a pointer into the bytes,
//! so no consumer needs ambient access to them, and no shared-read
//! key is spent making the bytes reachable from scopes that have no
//! business reading another program's map.
//!
//! [`KeyedVec`] is the storage type: a fixed-length array in the
//! window, zero-initialised, dropped inside the scope. Dereferencing
//! it is only sound with the scope open; the type cannot enforce
//! that in the borrow checker, so the contract is stated here and
//! every call site opens [`enter_storage`] first — the ops tables do
//! it at entry, which is the single seam all consumers pass through.

use core::marker::PhantomData;
use core::ptr::NonNull;

use crate::map::MapError;

/// Open the BPF storage scope for one mediated copy.
///
/// A no-op when the caller already runs in the BPF domain (the
/// program path); from FRAME or another domain it enters
/// FRAME+BPF for the guard's lifetime, pinning preemption so the
/// per-CPU hardware rights cannot migrate mid-copy. The caller's
/// own buffers must be FRAME- or BPF-reachable — the copy-based map
/// ABI already guarantees that shape (syscall staging buffers and
/// program stack/ctx are FRAME/BPF), and a future native consumer
/// in a driver domain must stage through FRAME memory rather than
/// hand the accessor a driver-heap buffer.
///
/// What the copy goes into, a list or a byte vector, is the caller's and
/// outlives the scope, so heap memory allocated under the guard is shared:
/// the BPF domain keeps nothing of its own on the kernel heap, only in the
/// windows of `narf_memory` (map store, arena, text, stacks).
#[inline]
pub(crate) fn enter_storage() -> StorageScope {
    let domain =
        narf_scheduler::domain_scope::BuiltinDomainScope::enter(narf_lib::id::DomainId::BPF);
    StorageScope {
        _shared: narf_lib::shared_alloc::SharedAllocScope::enter(),
        _domain: domain,
    }
}

/// An open BPF storage scope ([`enter_storage`]).
#[derive(Debug)]
#[must_use = "the storage scope ends when the guard is dropped"]
pub(crate) struct StorageScope {
    /// Before the domain scope, so that it closes first.
    _shared: narf_lib::shared_alloc::SharedAllocScope,
    _domain: narf_scheduler::domain_scope::BuiltinDomainScope,
}

/// A fixed-length array in BPF-keyed map storage.
///
/// Zero-initialised at creation. Elements are dropped inside the
/// BPF scope when the array drops, whatever scope the last
/// reference happened to drop in.
pub(crate) struct KeyedVec<T> {
    ptr: NonNull<T>,
    len: usize,
    /// Bytes the extent was allocated with (page-rounded by the
    /// store, recorded here for the matched free).
    bytes: usize,
    _owns: PhantomData<T>,
}

// SAFETY: the extent is ordinary memory behind a domain key; the
// element type's own Send/Sync bounds govern sharing, exactly as
// for a Vec. Access soundness additionally needs the storage scope,
// which is the call-site contract above.
unsafe impl<T: Send> Send for KeyedVec<T> {}
// SAFETY: as Send.
unsafe impl<T: Sync> Sync for KeyedVec<T> {}

impl<T> KeyedVec<T> {
    /// Allocate `len` zeroed elements. `T` must be valid as all-zero
    /// bytes (integers, atomics, `Option<Arc<_>>`-shaped niches are
    /// the caller's to verify — see [`Self::from_fn`] for the rest).
    pub(crate) fn zeroed(len: usize) -> Result<Self, MapError> {
        let bytes = len
            .checked_mul(core::mem::size_of::<T>())
            .ok_or(MapError::TooBig)?;
        let raw = narf_memory::bpf_map_store::alloc(bytes.max(1)).ok_or(MapError::NoMemory)?;
        Ok(Self {
            // SAFETY: the store returns page-aligned, non-null memory.
            ptr: unsafe { NonNull::new_unchecked(raw.cast::<T>()) },
            len,
            bytes: bytes.max(1),
            _owns: PhantomData,
        })
    }

    /// Allocate `len` elements, initialising each with `f` inside
    /// the storage scope.
    pub(crate) fn from_fn(len: usize, mut f: impl FnMut(usize) -> T) -> Result<Self, MapError> {
        let v = Self::zeroed(len)?;
        let _scope = enter_storage();
        for i in 0..len {
            // SAFETY: i < len, extent is ours, scope open; the slot
            // holds zero bytes that are never read as a T.
            unsafe { core::ptr::write(v.ptr.as_ptr().add(i), f(i)) };
        }
        Ok(v)
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The elements. **Caller must hold the storage scope**
    /// ([`enter_storage`]) or already run in the BPF domain.
    #[inline]
    pub(crate) fn as_slice(&self) -> &[T] {
        // SAFETY: extent live for &self; scope is the caller's
        // contract (module docs).
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// The elements, mutably. Same scope contract as
    /// [`Self::as_slice`], plus the usual `&mut` exclusivity — map
    /// storage is additionally serialised by each map's own lock.
    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: as as_slice, with &mut exclusivity.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

/// Deref is the ergonomic seam the ops tables use; it does not open
/// the scope. Every deref site runs under [`enter_storage`] opened
/// at the ops-table entry — that is the contract, stated once here
/// rather than at each indexing expression.
impl<T> core::ops::Deref for KeyedVec<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> core::ops::DerefMut for KeyedVec<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

/// Debug never touches the elements: formatting may happen in any
/// scope (a panic path, a log line), and the storage is BPF-keyed.
impl<T> core::fmt::Debug for KeyedVec<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyedVec")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl<T> Drop for KeyedVec<T> {
    fn drop(&mut self) {
        if core::mem::needs_drop::<T>() {
            let _scope = enter_storage();
            for i in 0..self.len {
                // SAFETY: each element was initialised exactly once
                // and is dropped exactly once, inside the scope.
                unsafe { core::ptr::drop_in_place(self.ptr.as_ptr().add(i)) };
            }
        }
        // SAFETY: matched alloc/free pair; contents are dead.
        unsafe { narf_memory::bpf_map_store::free(self.ptr.as_ptr().cast::<u8>(), self.bytes) };
    }
}

/// One boxed value in BPF-keyed storage (perf-array entries).
pub(crate) struct KeyedBox<T> {
    ptr: NonNull<T>,
    _owns: PhantomData<T>,
}

// SAFETY: as KeyedVec.
unsafe impl<T: Send> Send for KeyedBox<T> {}
// SAFETY: as KeyedVec.
unsafe impl<T: Sync> Sync for KeyedBox<T> {}

impl<T> core::fmt::Debug for KeyedBox<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyedBox").finish_non_exhaustive()
    }
}

impl<T> KeyedBox<T> {
    pub(crate) fn new(value: T) -> Result<Self, MapError> {
        let bytes = core::mem::size_of::<T>().max(1);
        let raw = narf_memory::bpf_map_store::alloc(bytes).ok_or(MapError::NoMemory)?;
        let ptr = raw.cast::<T>();
        let _scope = enter_storage();
        // SAFETY: fresh extent, scope open, slot never read as T.
        unsafe { core::ptr::write(ptr, value) };
        Ok(Self {
            // SAFETY: store returns non-null.
            ptr: unsafe { NonNull::new_unchecked(ptr) },
            _owns: PhantomData,
        })
    }

    /// Reclaim a box leaked with [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must come from `into_raw` on a live `KeyedBox<T>` and
    /// be reclaimed exactly once.
    pub(crate) unsafe fn from_raw(ptr: *mut T) -> Self {
        Self {
            // SAFETY: forwarded contract.
            ptr: unsafe { NonNull::new_unchecked(ptr) },
            _owns: PhantomData,
        }
    }

    pub(crate) fn into_raw(self) -> *mut T {
        let ptr = self.ptr.as_ptr();
        core::mem::forget(self);
        ptr
    }
}

impl<T> Drop for KeyedBox<T> {
    fn drop(&mut self) {
        {
            let _scope = enter_storage();
            // SAFETY: initialised once, dropped once, in scope.
            unsafe { core::ptr::drop_in_place(self.ptr.as_ptr()) };
        }
        // SAFETY: matched pair.
        unsafe {
            narf_memory::bpf_map_store::free(
                self.ptr.as_ptr().cast::<u8>(),
                core::mem::size_of::<T>().max(1),
            )
        };
    }
}

/// What a program's run and a storage copy allocate leaves the BPF domain: a
/// socket's queue, a list for the syscall. It is shared memory.
#[cfg(feature = "kernel-test")]
fn smoke_bpf_scopes_allocate_shared_memory() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let copied = {
        let _storage = enter_storage();
        alloc::vec![1u8; 64]
    };
    let kept = {
        let _confined = crate::domain::enter();
        if narf_arch::current_domain_byte() != narf_lib::id::DomainId::BPF.raw() {
            return TestResult::Fail("a program does not run in the BPF domain");
        }
        let _nested = enter_storage();
        alloc::vec![2u8; 64]
    };
    if !narf_memory::is_shared(copied.as_slice()) {
        return TestResult::Fail("a copy out of map storage is the BPF domain's memory");
    }
    if !narf_memory::is_shared(kept.as_slice()) {
        return TestResult::Fail("what a program's run keeps is the BPF domain's memory");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("bpf", smoke_bpf_scopes_allocate_shared_memory);
