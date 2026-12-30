// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dynamic TCB arena seam + [`TcbVec`]: storage for capability
//! tables and registries that must not be keyed to whichever
//! protection domain happened to be current when they were
//! allocated or grew (#4011 S5 remainder; census in
//! `docs/SHARED_ALLOCATION_CENSUS.md`).
//!
//! The global allocator routes by caller domain, so a plain
//! `Vec` behind a registry is born in — and, on growth, migrates
//! into — the registering domain's slab. A FRAME reader, a trap
//! handler, or a neighbouring domain then faults on it once
//! scopes narrow. The fix is ownership by object, not caller:
//! these structures allocate from a dedicated arena whose pages
//! are keyed `FRAME_TCB` (x86_64 PKS key 15, when frame
//! confinement reclaims it) before any byte is published, and
//! growth allocates a fresh arena buffer and copies — it never
//! reallocates through the caller's heap, so a buffer can never
//! be re-keyed to a foreign domain by growing inside one.
//!
//! Layering: `narf-capabilities` sits below `narf-memory`, so
//! the arena provider (page allocation + keying, in
//! `memory/src/tcb_arena.rs`) is installed here as function
//! pointers, the same seam shape as the stack-domain hook.
//! Before installation (early boot, host tests) allocation is
//! bump-carved from a dedicated static early pool — never the
//! global heap — and at install the provider adopts that pool
//! (tags its pages, recycles its blocks, carves its remainder),
//! so pre-install `TcbBox`/`TcbArc` payloads migrate into the
//! arena by ownership transfer instead of staying FRAME-heap
//! for life. On aarch64 confinement reclaims MTE tag 14 for
//! the TCB (domains 1..=15 map to tags 0..=14, FRAME is the
//! untagged value 15); without confinement or MTE the pages
//! stay dedicated untagged pages, never caller-tagged.

use core::alloc::{AllocError, Allocator, Layout};
use core::cell::UnsafeCell;
use core::fmt;
use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Arena allocation: serve `layout` from TCB-keyed (or, with
/// confinement off, dedicated shared) pages. Null on failure;
/// the caller then fails the allocation — there is no
/// global-heap fallback at any point in the boot.
///
/// # Safety
/// `layout` satisfies the `GlobalAlloc::alloc` contract.
pub type TcbAllocFn = unsafe fn(Layout) -> *mut u8;
/// Arena deallocation of a pointer from [`TcbAllocFn`] with the
/// same layout. Arena pages are never returned to the frame
/// allocator (a keyed page must never be reused under its key);
/// the provider recycles blocks internally. The provider also
/// recycles early-pool blocks (see [`early_pool_range`]): at
/// install it adopts the pool, so a pre-install block freed
/// after install returns to the arena free lists, never to a
/// caller-keyed heap.
///
/// # Safety
/// `ptr` came from the matching [`TcbAllocFn`] (or from the
/// early pool before install) with `layout`.
pub type TcbDeallocFn = unsafe fn(*mut u8, Layout);

static ALLOC_HOOK: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Pre-install storage: a dedicated static pool, never the
/// global heap. Before the provider installs (early boot, host
/// tests) every `Tcb*` allocation is bump-carved from here, so
/// no registry buffer, `TcbBox`, or `TcbArc` payload is ever
/// born on FRAME/caller-keyed heap — the for-life fallback the
/// census used to name does not exist. At provider install the
/// pool is adopted by the arena: the provider tags its pages
/// `FRAME_TCB` (x86_64 leaf key on every alias; aarch64
/// Tagged Normal + tag-14 granules, the pool being 2 MiB
/// aligned and a whole number of 2 MiB blocks so no neighbour
/// shares its blocks), recycles freed pool blocks through the
/// arena free lists, and carves the pool remainder as arena
/// chunk space. Live pre-install allocations therefore migrate
/// into the arena at install by ownership transfer — their
/// bytes do not move, because live `TcbArc`/`TcbBox` pointers
/// cannot move; what changes is that their pages become
/// TCB-tagged arena pages and their frees recycle as arena
/// blocks. Exhaustion before install fails the allocation
/// (callers panic, `Vec`-style, or refuse via `try_reserve`);
/// it never spills to the global heap.
pub const EARLY_POOL_BYTES: usize = 4 * 1024 * 1024;
#[repr(align(2097152))]
struct EarlyPool(UnsafeCell<[u8; EARLY_POOL_BYTES]>);
// SAFETY: access is serialised by the EARLY_CURSOR claim
// protocol in `early_alloc`: each caller exclusively owns the
// span its compare-exchange claimed, and no other code touches
// the pool bytes except the provider's install-time tagging
// (which writes only allocation tags / leaf keys, not bytes).
unsafe impl Sync for EarlyPool {}
static EARLY_POOL: EarlyPool = EarlyPool(UnsafeCell::new([0; EARLY_POOL_BYTES]));
static EARLY_CURSOR: AtomicUsize = AtomicUsize::new(0);
static EARLY_TOTAL: AtomicUsize = AtomicUsize::new(0);
static EARLY_LIVE: AtomicUsize = AtomicUsize::new(0);
static EARLY_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static EARLY_AT_INSTALL: AtomicUsize = AtomicUsize::new(0);
static EARLY_ADOPTED: AtomicBool = AtomicBool::new(false);
/// Pre-install free lists by bucket (32 B ..= 64 KiB, the
/// provider's bucket shape): a `TcbVec` that grows before
/// install returns its old buffer here for reuse instead of
/// retiring pool bytes, so boot churn cannot exhaust the pool
/// by growth alone. Drained into the provider at install.
static EARLY_FREE: crate::sync::IrqSafeSpinLock<[usize; 12]> =
    crate::sync::IrqSafeSpinLock::new([0; 12]);

fn early_bucket(carved: usize) -> Option<usize> {
    if carved > 64 * 1024 {
        return None;
    }
    Some((carved.trailing_zeros() - 5) as usize)
}

/// Early-pool census: (ever allocated, currently live, live at
/// provider install). `live` reaching the at-install residue
/// after install is the census that every pre-install
/// allocation was adopted, not left on a heap.
pub fn early_pool_stats() -> (usize, usize, usize) {
    (
        EARLY_TOTAL.load(Ordering::Relaxed),
        EARLY_LIVE.load(Ordering::Relaxed),
        EARLY_AT_INSTALL.load(Ordering::Relaxed),
    )
}

/// Bytes of live early-pool allocations, in the provider's
/// accounting unit (`max(size, align, 32)`): the provider seeds
/// its live-byte census with this at install so adopted blocks
/// freed later balance.
pub fn early_pool_live_bytes() -> usize {
    EARLY_LIVE_BYTES.load(Ordering::Relaxed)
}

/// Whether the provider has adopted the early pool.
pub fn early_pool_adopted() -> bool {
    EARLY_ADOPTED.load(Ordering::Acquire)
}

/// The early pool's VA range and the bump cursor at call time:
/// `(base, bytes, used)`. The provider tags `[base, base +
/// bytes)` at install and adopts `[base + used, base + bytes)`
/// as chunk space. On aarch64 `base` is the untagged image VA;
/// handed-out pointers carry tag 14 (see `early_alloc`).
pub fn early_pool_range() -> (u64, u64, u64) {
    (
        EARLY_POOL.0.get() as u64,
        EARLY_POOL_BYTES as u64,
        EARLY_CURSOR.load(Ordering::Acquire) as u64,
    )
}

/// Whether `ptr` names early-pool storage (tag-insensitive on
/// aarch64: the tag bits are masked before the range check).
pub fn is_early_pool_ptr(ptr: *const u8) -> bool {
    let (base, bytes, _) = early_pool_range();
    let addr = (ptr as u64) & !(0xFu64 << 56);
    let base = base & !(0xFu64 << 56);
    (base..base + bytes).contains(&addr)
}

/// Carve `layout` from the early pool. Block carving mirrors
/// the provider's bucket shape (power-of-two blocks, 32 B
/// floor, page-rounded past 64 KiB) so an adopted block
/// recycles through the arena free lists at its true size.
/// Null when the pool is exhausted.
fn early_alloc(layout: Layout) -> *mut u8 {
    let need = layout.size().max(layout.align()).max(32);
    let carved = if need <= 64 * 1024 {
        need.next_power_of_two()
    } else {
        need.div_ceil(4096) * 4096
    };
    let align = layout.align().max(32);
    if let Some(bucket) = early_bucket(carved) {
        let head = {
            let mut free = EARLY_FREE.lock();
            let head = free[bucket];
            if head != 0 && head % align == 0 {
                // SAFETY: freed early block; first word is the
                // next pointer written by `dealloc`.
                free[bucket] = unsafe { *(head as *const usize) };
                head
            } else {
                0
            }
        };
        if head != 0 {
            EARLY_TOTAL.fetch_add(1, Ordering::Relaxed);
            EARLY_LIVE.fetch_add(1, Ordering::Relaxed);
            EARLY_LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
            return head as *mut u8;
        }
    }
    let mut cursor = EARLY_CURSOR.load(Ordering::Acquire);
    loop {
        let at = cursor.next_multiple_of(align);
        let end = match at.checked_add(carved) {
            Some(end) if end <= EARLY_POOL_BYTES => end,
            _ => return core::ptr::null_mut(),
        };
        match EARLY_CURSOR.compare_exchange_weak(cursor, end, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                if ALLOC_HOOK.load(Ordering::Acquire) != 0 {
                    // Install raced this claim: the provider is
                    // adopting the pool remainder, so retire the
                    // claimed span (never handed out) and let
                    // `alloc` retry through the provider.
                    return core::ptr::null_mut();
                }
                EARLY_TOTAL.fetch_add(1, Ordering::Relaxed);
                EARLY_LIVE.fetch_add(1, Ordering::Relaxed);
                EARLY_LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
                // SAFETY: the CAS claimed [at, end) exclusively;
                // the pool is zero-initialised BSS and each span
                // is handed out at most once before adoption.
                let ptr = unsafe { EARLY_POOL.0.get().cast::<u8>().add(at) };
                // aarch64: hand out tag-14 pointers from birth.
                // Before adoption the pool pages are Normal
                // (unchecked, TBI1 ignores the tag); at install
                // the provider maps them Tagged Normal and
                // stores tag 14 on every granule, so the same
                // pointers become the checked path with no
                // owner-visible change. An untagged alias then
                // faults in a domain scope exactly like the
                // arena window.
                #[cfg(target_arch = "aarch64")]
                let ptr = ((ptr as u64 & !(0xFu64 << 56)) | (14u64 << 56)) as *mut u8;
                return ptr;
            }
            Err(next) => cursor = next,
        }
    }
}

/// Install the arena provider. First install wins; returns
/// whether this call installed it. Boot-time only in
/// production (frame, after the MMU handoff). Installing
/// adopts the early pool (see [`EARLY_POOL_BYTES`]): the
/// provider tags and recycles it, and this seam records the
/// live-at-install census.
pub fn install_tcb_arena(alloc: TcbAllocFn, dealloc: TcbDeallocFn) -> bool {
    if ALLOC_HOOK
        .compare_exchange(0, alloc as usize, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    DEALLOC_HOOK.store(dealloc as usize, Ordering::Release);
    EARLY_AT_INSTALL.store(EARLY_LIVE.load(Ordering::Relaxed), Ordering::Release);
    EARLY_ADOPTED.store(true, Ordering::Release);
    // Drain the pre-install free lists into the provider: the
    // provider tags the pool before calling here, so recycled
    // pool blocks are TCB-tagged arena blocks from first reuse.
    let heads = {
        let mut free = EARLY_FREE.lock();
        let heads = *free;
        *free = [0; 12];
        heads
    };
    for (bucket, mut head) in heads.into_iter().enumerate() {
        while head != 0 {
            // SAFETY: freed early block of this bucket; first
            // word is the next pointer.
            let next = unsafe { *(head as *const usize) };
            let layout =
                Layout::from_size_align(32usize << bucket, 32).expect("early bucket layout");
            // SAFETY: block carved by `early_alloc` at this
            // bucket size and freed exactly once.
            unsafe { dealloc(head as *mut u8, layout) };
            head = next;
        }
    }
    true
}

/// Whether an arena provider is installed. Buffers allocated
/// before this turns true are early-pool buffers, adopted by
/// the arena at install; they are never global-heap buffers.
pub fn tcb_arena_installed() -> bool {
    ALLOC_HOOK.load(Ordering::Acquire) != 0
}

/// Allocate `layout` from the arena, or from the early pool
/// before the provider installs. Returns the pointer and
/// whether it is arena-backed (provider or adopted early
/// pool; the flag the matching [`dealloc`] needs). Null on
/// failure — provider refusal and early-pool exhaustion both
/// fail the allocation rather than spill to a caller-keyed
/// heap.
fn alloc(layout: Layout) -> (*mut u8, bool) {
    if layout.size() == 0 {
        return (NonNull::dangling().as_ptr(), false);
    }
    loop {
        let hook = ALLOC_HOOK.load(Ordering::Acquire);
        if hook != 0 {
            // SAFETY: installed by `install_tcb_arena` as a
            // `TcbAllocFn`; layout contract forwarded.
            let alloc_fn: TcbAllocFn = unsafe { core::mem::transmute(hook) };
            // SAFETY: as above.
            let ptr = unsafe { alloc_fn(layout) };
            return (ptr, !ptr.is_null());
        }
        let ptr = early_alloc(layout);
        if !ptr.is_null() || ALLOC_HOOK.load(Ordering::Acquire) == 0 {
            return (ptr, !ptr.is_null());
        }
        // Lost the install race in `early_alloc`; serve from
        // the provider instead of failing the allocation. The
        // hook is installed now, so the next turn returns.
    }
}

/// Free a pointer from [`alloc`] with its layout and arena
/// flag. Early-pool blocks freed before install are retired
/// in place (bump pool, censused); after install they recycle
/// through the provider like any arena block.
///
/// # Safety
/// `ptr`/`layout`/`arena` are exactly what [`alloc`] returned
/// and the buffer is no longer reachable.
unsafe fn dealloc(ptr: *mut u8, layout: Layout, arena: bool) {
    if layout.size() == 0 || ptr.is_null() {
        return;
    }
    if !arena {
        // Zero-size dangling only; `alloc` never returns a
        // non-arena heap buffer.
        debug_assert!(layout.size() == 0, "non-arena Tcb buffer freed");
        return;
    }
    if is_early_pool_ptr(ptr) {
        EARLY_LIVE.fetch_sub(1, Ordering::Relaxed);
        EARLY_LIVE_BYTES.fetch_sub(layout.size().max(layout.align()).max(32), Ordering::Relaxed);
        if !early_pool_adopted() {
            // Pre-install: return the block to the early free
            // lists for reuse (past-bucket spans retire in
            // place; both stay pool bytes, never heap).
            let need = layout.size().max(layout.align()).max(32);
            let carved = if need <= 64 * 1024 {
                need.next_power_of_two()
            } else {
                need.div_ceil(4096) * 4096
            };
            if let Some(bucket) = early_bucket(carved) {
                let mut free = EARLY_FREE.lock();
                // SAFETY: caller contract; block is at least
                // 32 B, so the link word fits.
                unsafe { *(ptr as *mut usize) = free[bucket] };
                free[bucket] = ptr as usize;
            }
            return;
        }
        // Adopted: fall through to the provider recycle.
    }
    let hook = DEALLOC_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: installed as a `TcbDeallocFn`; caller
        // contract forwarded.
        let dealloc_fn: TcbDeallocFn = unsafe { core::mem::transmute(hook) };
        // SAFETY: as above.
        unsafe { dealloc_fn(ptr, layout) };
    }
    // Arena-backed but no provider: an early-pool block freed
    // in the install race window. Retire it in place rather
    // than hand pool bytes to any other allocator.
}

/// The arena for the collections of the standard library that take an allocator.
/// They keep no flag of which heap a block came from, so it lies in front of the
/// block.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcbAlloc;

impl TcbAlloc {
    /// What to allocate for `layout` with the flag in front, and how far behind
    /// the flag the block starts.
    fn with_flag(layout: Layout) -> Option<(Layout, usize)> {
        let flag = Layout::new::<bool>();
        let (whole, at) = flag.extend(layout).ok()?;
        Some((whole.pad_to_align(), at))
    }
}

// SAFETY: a block is a fresh allocation of its own until `deallocate`, a copy of
// `TcbAlloc` is the same allocator, and `layout` fits a block that it asked for.
unsafe impl Allocator for TcbAlloc {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        let (whole, at) = Self::with_flag(layout).ok_or(AllocError)?;
        let (raw, arena) = alloc(whole);
        let raw = NonNull::new(raw).ok_or(AllocError)?;
        // SAFETY: `whole` is the flag and, `at` bytes behind it, a block of
        // `layout`, both in the allocation just made.
        let block = unsafe {
            raw.cast::<bool>().write(arena);
            raw.add(at)
        };
        Ok(NonNull::slice_from_raw_parts(block, layout.size()))
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        let Some((whole, at)) = Self::with_flag(layout) else {
            return;
        };
        // SAFETY: `allocate` made this block for `layout`, so the same sum gives
        // its flag and the allocation that both are in. The caller gives it up.
        unsafe {
            let raw = ptr.sub(at);
            let arena = raw.cast::<bool>().read();
            dealloc(raw.as_ptr(), whole, arena);
        }
    }
}

/// A `Vec`-shaped buffer whose storage lives in the TCB arena:
/// capability tables and cross-domain registries. Growth
/// allocates a new arena buffer, copies, and returns the old
/// buffer to the arena — the caller's domain never keys the
/// storage, at birth or on growth. Derefs to `[T]`, so read
/// paths (`iter`, `get`, indexing, `contains`, …) are the
/// slice API; mutation that can grow goes through the methods
/// here. Panics on allocation failure, like `Vec`.
pub struct TcbVec<T> {
    ptr: NonNull<T>,
    len: usize,
    cap: usize,
    /// Whether `ptr` is arena-backed (provider chunk or
    /// adopted early pool). Meaningless when `cap == 0`.
    arena: bool,
    _marker: PhantomData<T>,
}

// SAFETY: `TcbVec` owns its elements exactly like `Vec`.
unsafe impl<T: Send> Send for TcbVec<T> {}
// SAFETY: shared access only exposes `&[T]`, like `Vec`.
unsafe impl<T: Sync> Sync for TcbVec<T> {}

impl<T> TcbVec<T> {
    pub const fn new() -> Self {
        Self {
            ptr: NonNull::dangling(),
            len: 0,
            cap: 0,
            arena: false,
            _marker: PhantomData,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// Whether the current buffer is arena-backed (provider
    /// chunk, or early-pool buffer adopted at install). False
    /// only for an empty vec.
    pub fn is_arena_backed(&self) -> bool {
        self.cap != 0 && self.arena
    }

    /// Retained for call-site compatibility: every buffer is
    /// arena- or early-pool-backed from birth and the pool is
    /// adopted at provider install, so there is no heap buffer
    /// left to move. Returns whether the buffer is
    /// arena-backed.
    pub fn migrate_to_arena(&mut self) -> bool {
        if self.cap == 0 || self.arena || !tcb_arena_installed() {
            return self.is_arena_backed();
        }
        let layout = Self::layout_for(self.cap);
        let (raw, arena) = alloc(layout);
        let Some(new_ptr) = NonNull::new(raw.cast::<T>()) else {
            return false;
        };
        if !arena {
            // Provider refused: keep the old buffer.
            // SAFETY: fresh allocation, unused.
            unsafe { dealloc(raw, layout, false) };
            return false;
        }
        if self.len != 0 {
            // SAFETY: both buffers hold / have room for `len`
            // initialised elements and do not overlap.
            unsafe {
                core::ptr::copy_nonoverlapping(self.ptr.as_ptr(), new_ptr.as_ptr(), self.len);
            }
        }
        // SAFETY: old buffer from `alloc` with this layout/flag.
        unsafe { dealloc(self.ptr.as_ptr().cast(), layout, self.arena) };
        self.ptr = new_ptr;
        self.arena = true;
        true
    }

    fn layout_for(cap: usize) -> Layout {
        Layout::array::<T>(cap).expect("TcbVec capacity overflow")
    }

    /// Ensure room for `additional` more elements, growing into
    /// a fresh arena buffer (doubling, like `Vec`). The old
    /// buffer is freed to wherever it came from; elements are
    /// moved, never re-keyed by the caller's heap.
    pub fn reserve(&mut self, additional: usize) {
        self.try_reserve(additional)
            .expect("TcbVec allocation failure");
    }

    /// Fallible `reserve` (`Vec::try_reserve` parity): the
    /// rmap/zram reservation paths must refuse, not panic, when
    /// the arena (or early pool) is out.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), ()> {
        self.try_grow(additional, false)
    }

    /// Fallible exact-capacity reserve
    /// (`Vec::try_reserve_exact` parity).
    pub fn try_reserve_exact(&mut self, additional: usize) -> Result<(), ()> {
        self.try_grow(additional, true)
    }

    fn try_grow(&mut self, additional: usize, exact: bool) -> Result<(), ()> {
        let needed = self.len.checked_add(additional).ok_or(())?;
        if needed <= self.cap {
            // Room already: an early-pool buffer stays in the
            // pool and is adopted at install; it never moves
            // to a heap.
            return Ok(());
        }
        let new_cap = if exact {
            needed
        } else {
            needed.max(self.cap.saturating_mul(2)).max(4)
        };
        let layout = Layout::array::<T>(new_cap).map_err(|_| ())?;
        let (raw, arena) = alloc(layout);
        let new_ptr = NonNull::new(raw.cast::<T>()).ok_or(())?;
        if self.len != 0 {
            // SAFETY: both buffers hold `len` initialised
            // elements / room for them and do not overlap.
            unsafe {
                core::ptr::copy_nonoverlapping(self.ptr.as_ptr(), new_ptr.as_ptr(), self.len);
            }
        }
        if self.cap != 0 {
            // SAFETY: old buffer from `alloc` with this layout
            // and flag; elements were moved out above.
            unsafe {
                dealloc(
                    self.ptr.as_ptr().cast(),
                    Self::layout_for(self.cap),
                    self.arena,
                )
            };
        }
        self.ptr = new_ptr;
        self.cap = new_cap;
        self.arena = arena;
        Ok(())
    }

    pub fn push(&mut self, value: T) {
        self.reserve(1);
        // SAFETY: reserve made room at `len`.
        unsafe { self.ptr.as_ptr().add(self.len).write(value) };
        self.len += 1;
    }

    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        // SAFETY: element at the new `len` was initialised.
        Some(unsafe { self.ptr.as_ptr().add(self.len).read() })
    }

    /// Remove and return the element at `index`, shifting the
    /// tail down. Panics out of bounds, like `Vec::remove`.
    pub fn remove(&mut self, index: usize) -> T {
        assert!(index < self.len, "TcbVec::remove out of bounds");
        // SAFETY: index in bounds; tail shift stays inside the
        // initialised region.
        unsafe {
            let value = self.ptr.as_ptr().add(index).read();
            core::ptr::copy(
                self.ptr.as_ptr().add(index + 1),
                self.ptr.as_ptr().add(index),
                self.len - index - 1,
            );
            self.len -= 1;
            value
        }
    }

    pub fn clear(&mut self) {
        // Drop in place; capacity (and its arena pages) stay
        // for reuse, like `Vec::clear`.
        while let Some(value) = self.pop() {
            drop(value);
        }
    }

    /// Keep only elements for which `keep` returns true,
    /// preserving order. Allocation-free.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let mut write = 0;
        for read in 0..self.len {
            // SAFETY: read/write stay within the initialised
            // region; write <= read, so no live element is
            // overwritten before it is examined.
            unsafe {
                if keep(&*self.ptr.as_ptr().add(read)) {
                    if write != read {
                        let value = self.ptr.as_ptr().add(read).read();
                        self.ptr.as_ptr().add(write).write(value);
                    }
                    write += 1;
                } else {
                    core::ptr::drop_in_place(self.ptr.as_ptr().add(read));
                }
            }
        }
        self.len = write;
    }

    /// `Vec::extend_from_slice` parity: `Clone`, not `Copy`,
    /// so registries of `Arc`-shaped entries extend the same
    /// way they did on `Vec`.
    pub fn extend_from_slice(&mut self, slice: &[T])
    where
        T: Clone,
    {
        self.reserve(slice.len());
        for (i, value) in slice.iter().enumerate() {
            // SAFETY: reserve made room up to len + slice.len();
            // each slot is written exactly once.
            unsafe { self.ptr.as_ptr().add(self.len + i).write(value.clone()) };
        }
        self.len += slice.len();
    }

    /// Resize with clones of `value` (the `CapTable` slot
    /// growth shape; `Vec::resize` parity — `Clone`, not
    /// `Copy`, so `Option<Arc<…>>` registries resize too).
    /// Shrinking drops the tail.
    pub fn resize(&mut self, new_len: usize, value: T)
    where
        T: Clone,
    {
        self.resize_with(new_len, || value.clone());
    }

    /// Resize with values produced by `f` (`Vec::resize_with`
    /// parity). The deque growth shape: `MaybeUninit<T>` slots
    /// for a generic `T` are neither `Copy` nor `Clone`, so
    /// each uninit slot is produced fresh.
    pub fn resize_with(&mut self, new_len: usize, mut f: impl FnMut() -> T) {
        if new_len > self.len {
            self.reserve(new_len - self.len);
            for i in self.len..new_len {
                // SAFETY: reserve made room up to new_len.
                unsafe { self.ptr.as_ptr().add(i).write(f()) };
            }
        } else {
            while self.len > new_len {
                let _ = self.pop();
            }
        }
        self.len = new_len;
    }

    pub fn insert(&mut self, index: usize, value: T) {
        assert!(index <= self.len, "TcbVec::insert out of bounds");
        self.reserve(1);
        // SAFETY: reserve made room; shift tail right.
        unsafe {
            core::ptr::copy(
                self.ptr.as_ptr().add(index),
                self.ptr.as_ptr().add(index + 1),
                self.len - index,
            );
            self.ptr.as_ptr().add(index).write(value);
        }
        self.len += 1;
    }

    pub fn swap_remove(&mut self, index: usize) -> T {
        assert!(index < self.len, "TcbVec::swap_remove out of bounds");
        // SAFETY: index/last in bounds.
        unsafe {
            let value = self.ptr.as_ptr().add(index).read();
            self.len -= 1;
            if index != self.len {
                let last = self.ptr.as_ptr().add(self.len).read();
                self.ptr.as_ptr().add(index).write(last);
            }
            value
        }
    }

    pub fn truncate(&mut self, len: usize) {
        while self.len > len {
            let _ = self.pop();
        }
    }

    pub fn append(&mut self, other: &mut Self) {
        self.reserve(other.len);
        // SAFETY: reserve made room; other drained after copy.
        unsafe {
            core::ptr::copy_nonoverlapping(
                other.ptr.as_ptr(),
                self.ptr.as_ptr().add(self.len),
                other.len,
            );
        }
        self.len += other.len;
        other.len = 0;
    }

    /// `Vec::drain` parity: remove the range and yield its
    /// elements. The range is extracted eagerly into the
    /// iterator's own buffer; the source is mutably borrowed
    /// for the iterator's life either way, so no caller can
    /// observe the difference, and unconsumed elements drop
    /// with the iterator as they would on `vec::Drain` drop.
    pub fn drain<R>(&mut self, range: R) -> TcbIntoIter<T>
    where
        R: core::ops::RangeBounds<usize>,
    {
        use core::ops::Bound;
        let start = match range.start_bound() {
            Bound::Included(&n) => n,
            Bound::Excluded(&n) => n + 1,
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(&n) => n + 1,
            Bound::Excluded(&n) => n,
            Bound::Unbounded => self.len,
        };
        assert!(
            start <= end && end <= self.len,
            "TcbVec::drain range out of bounds"
        );
        let mut out = TcbVec::new();
        out.reserve(end - start);
        // SAFETY: [start, end) is initialised; elements move
        // into `out`'s reserved slots exactly once, then the
        // tail shifts down over the vacated range.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.ptr.as_ptr().add(start),
                out.ptr.as_ptr(),
                end - start,
            );
            out.len = end - start;
            core::ptr::copy(
                self.ptr.as_ptr().add(end),
                self.ptr.as_ptr().add(start),
                self.len - end,
            );
        }
        self.len -= end - start;
        out.into_iter()
    }

    pub fn as_slice(&self) -> &[T] {
        // SAFETY: `len` initialised elements at `ptr` (dangling
        // + 0 when empty).
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: as `as_slice`, with `&mut self` exclusivity.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl<T> Default for TcbVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> Clone for TcbVec<T> {
    fn clone(&self) -> Self {
        let mut out = Self::new();
        out.reserve(self.len);
        for value in self.as_slice() {
            out.push(value.clone());
        }
        out
    }
}

impl<T: fmt::Debug> fmt::Debug for TcbVec<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

impl<T> core::ops::Deref for TcbVec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> core::ops::DerefMut for TcbVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T> Drop for TcbVec<T> {
    fn drop(&mut self) {
        self.clear();
        if self.cap != 0 {
            // SAFETY: buffer from `alloc` with this layout and
            // flag; elements dropped above.
            unsafe {
                dealloc(
                    self.ptr.as_ptr().cast(),
                    Self::layout_for(self.cap),
                    self.arena,
                )
            };
        }
    }
}

impl<T> Extend<T> for TcbVec<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for value in iter {
            self.push(value);
        }
    }
}

impl<T> FromIterator<T> for TcbVec<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut out = Self::new();
        out.extend(iter);
        out
    }
}

impl<T: PartialEq> PartialEq for TcbVec<T> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}
impl<T: Eq> Eq for TcbVec<T> {}
impl<T: PartialOrd> PartialOrd for TcbVec<T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        self.as_slice().partial_cmp(other.as_slice())
    }
}
impl<T: Ord> Ord for TcbVec<T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}
impl<T: core::hash::Hash> core::hash::Hash for TcbVec<T> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}
impl<T: PartialEq, const N: usize> PartialEq<[T; N]> for TcbVec<T> {
    fn eq(&self, other: &[T; N]) -> bool {
        self.as_slice() == other.as_slice()
    }
}
impl<T: PartialEq> PartialEq<&[T]> for TcbVec<T> {
    fn eq(&self, other: &&[T]) -> bool {
        self.as_slice() == *other
    }
}
impl<T: PartialEq> PartialEq<alloc::vec::Vec<T>> for TcbVec<T> {
    fn eq(&self, other: &alloc::vec::Vec<T>) -> bool {
        self.as_slice() == other.as_slice()
    }
}
impl<T: PartialEq> PartialEq<TcbVec<T>> for alloc::vec::Vec<T> {
    fn eq(&self, other: &TcbVec<T>) -> bool {
        self.as_slice() == other.as_slice()
    }
}
impl<T: PartialEq> PartialEq<TcbVec<T>> for [T] {
    fn eq(&self, other: &TcbVec<T>) -> bool {
        self == other.as_slice()
    }
}

impl<T> From<alloc::vec::Vec<T>> for TcbVec<T> {
    fn from(values: alloc::vec::Vec<T>) -> Self {
        let mut out = Self::new();
        out.reserve(values.len());
        for value in values {
            out.push(value);
        }
        out
    }
}
impl<T> From<TcbVec<T>> for alloc::vec::Vec<T> {
    fn from(values: TcbVec<T>) -> Self {
        values.into_iter().collect()
    }
}
impl<T: Clone> From<&[T]> for TcbVec<T> {
    fn from(values: &[T]) -> Self {
        let mut out = Self::new();
        out.extend_from_slice(values);
        out
    }
}
impl<T, const N: usize> From<[T; N]> for TcbVec<T> {
    fn from(values: [T; N]) -> Self {
        values.into_iter().collect()
    }
}

/// Arena-backed `Box`: a single escaping object (registry
/// payload, device object) whose storage must not be keyed to
/// its birth domain. Same early-pool contract as [`TcbVec`]:
/// a pre-install box is early-pool storage adopted by the
/// arena at install, never FRAME-heap for life. `T: ?Sized`
/// with unsize coercion, so
/// `TcbBox<dyn Trait>` registry payloads are arena-backed too
/// (the escaping-Arc/Box shape the census named).
pub struct TcbBox<T: ?Sized> {
    ptr: NonNull<T>,
    arena: bool,
    /// Allocation layout, carried explicitly because an
    /// unsized `T` no longer names it at drop time.
    size: usize,
    align: usize,
    _marker: PhantomData<T>,
}
// SAFETY: TcbBox uniquely owns its heap T (like Box), so moving
// the box moves the T; T: Send makes that sound.
unsafe impl<T: ?Sized + Send> Send for TcbBox<T> {}
// SAFETY: &TcbBox only exposes &T (Deref); &mut T requires &mut
// self, so sharing the box is sound exactly when T: Sync.
unsafe impl<T: ?Sized + Sync> Sync for TcbBox<T> {}
impl<T: ?Sized + core::marker::Unsize<U>, U: ?Sized> core::ops::CoerceUnsized<TcbBox<U>>
    for TcbBox<T>
{
}
impl<T> TcbBox<T> {
    pub fn new(value: T) -> Self {
        match Self::try_new(value) {
            Ok(boxed) => boxed,
            Err(_) => panic!("TcbBox allocation failure"),
        }
    }
    /// [`Self::new`], or `value` back where there is no memory for it.
    pub fn try_new(value: T) -> Result<Self, T> {
        let layout = Layout::new::<T>();
        let (raw, arena) = alloc(layout);
        let Some(ptr) = NonNull::new(raw.cast::<T>()) else {
            return Err(value);
        };
        // SAFETY: fresh allocation of T's layout (dangling for ZST).
        unsafe { ptr.as_ptr().write(value) };
        Ok(Self {
            ptr,
            arena,
            size: layout.size(),
            align: layout.align(),
            _marker: PhantomData,
        })
    }
    pub fn into_inner(self) -> T {
        // SAFETY: ptr holds a live T; forget prevents double drop.
        let value = unsafe { self.ptr.as_ptr().read() };
        let (ptr, arena, size, align) = (self.ptr, self.arena, self.size, self.align);
        core::mem::forget(self);
        // SAFETY: allocation from `alloc` with this layout.
        unsafe {
            dealloc(
                ptr.as_ptr().cast(),
                Layout::from_size_align_unchecked(size, align),
                arena,
            )
        };
        value
    }
}
impl<T: ?Sized> TcbBox<T> {
    pub fn is_arena_backed(&self) -> bool {
        self.arena
    }
}
impl<T: ?Sized> core::ops::Deref for TcbBox<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: ptr was initialised in `new` and is only freed
        // in Drop/into_inner, neither reachable while &self lives.
        unsafe { self.ptr.as_ref() }
    }
}
impl<T: ?Sized> core::ops::DerefMut for TcbBox<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: ptr holds a live T (see Deref) and &mut self
        // guarantees no other reference to it exists.
        unsafe { self.ptr.as_mut() }
    }
}
impl<T: ?Sized + fmt::Debug> fmt::Debug for TcbBox<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}
impl<T: Clone> Clone for TcbBox<T> {
    fn clone(&self) -> Self {
        Self::new((**self).clone())
    }
}
impl<T: ?Sized> Drop for TcbBox<T> {
    fn drop(&mut self) {
        // SAFETY: live T at ptr, dropped once here.
        unsafe { core::ptr::drop_in_place(self.ptr.as_ptr()) };
        // SAFETY: allocation from `alloc` with the carried layout.
        unsafe {
            dealloc(
                self.ptr.as_ptr().cast(),
                Layout::from_size_align_unchecked(self.size, self.align),
                self.arena,
            )
        };
    }
}

/// The weak count while `TcbArc::is_unique` looks at the strong one.
const WEAK_LOCKED: usize = usize::MAX;

#[repr(C)]
struct TcbArcInner<T: ?Sized> {
    strong: AtomicUsize,
    weak: AtomicUsize,
    arena: bool,
    /// Allocation layout of the whole inner block, carried
    /// because an unsized payload no longer names it when the
    /// last weak ref frees the block.
    size: usize,
    align: usize,
    data: T,
}

/// Arena-backed `Arc`: shared payload behind a cross-domain
/// registry. Refcount block and payload share one arena
/// allocation, so neither is keyed to the registering domain.
/// Supports `Weak`, `get_mut`, `ptr_eq`, `strong_count`, and
/// unsize coercion to `TcbArc<dyn Trait>` — trait-object
/// registry payloads no longer need a caller-keyed `Arc`.
pub struct TcbArc<T: ?Sized> {
    ptr: NonNull<TcbArcInner<T>>,
    // `PhantomData<NonNull<T>>`, not `PhantomData<T>`: like
    // `Arc`, a `TcbArc<dyn Trait>` stays `Unpin` (futures hold
    // registry payloads across polls).
    _marker: PhantomData<NonNull<T>>,
}
pub struct TcbWeak<T: ?Sized> {
    ptr: NonNull<TcbArcInner<T>>,
    _marker: PhantomData<NonNull<T>>,
}
// SAFETY: like Arc, the payload is shared immutably across
// threads and dropped on whichever thread releases the last
// strong ref, so T must be both Send and Sync.
unsafe impl<T: ?Sized + Send + Sync> Send for TcbArc<T> {}
// SAFETY: &TcbArc exposes only &T plus atomic refcount ops;
// sound when T: Send + Sync (see Send impl above).
unsafe impl<T: ?Sized + Send + Sync> Sync for TcbArc<T> {}
// SAFETY: a Weak can be upgraded on another thread, yielding
// shared &T access and eventual drop there; T: Send + Sync.
unsafe impl<T: ?Sized + Send + Sync> Send for TcbWeak<T> {}
// SAFETY: &TcbWeak only performs atomic refcount ops and
// upgrade to TcbArc; sound when T: Send + Sync.
unsafe impl<T: ?Sized + Send + Sync> Sync for TcbWeak<T> {}
impl<T: ?Sized + core::marker::Unsize<U>, U: ?Sized> core::ops::CoerceUnsized<TcbArc<U>>
    for TcbArc<T>
{
}
impl<T: ?Sized + core::marker::Unsize<U>, U: ?Sized> core::ops::CoerceUnsized<TcbWeak<U>>
    for TcbWeak<T>
{
}
impl<T> TcbArc<T> {
    pub fn new(value: T) -> Self {
        Self::try_new(value).expect("TcbArc allocation failure")
    }

    /// [`Self::new`], or `None` without memory.
    pub fn try_new(value: T) -> Option<Self> {
        let layout = Layout::new::<TcbArcInner<T>>();
        let (raw, arena) = alloc(layout);
        let ptr = NonNull::new(raw.cast::<TcbArcInner<T>>())?;
        // SAFETY: fresh allocation; weak=1 is the implicit weak
        // held by all strong refs (std Arc shape).
        unsafe {
            ptr.as_ptr().write(TcbArcInner {
                strong: AtomicUsize::new(1),
                weak: AtomicUsize::new(1),
                arena,
                size: layout.size(),
                align: layout.align(),
                data: value,
            })
        };
        Some(Self {
            ptr,
            _marker: PhantomData,
        })
    }

    /// Give up the handle but not its reference, as `Arc::into_raw`:
    /// for an owner that keeps it in an atomic pointer.
    pub fn into_raw(this: Self) -> *const T {
        // SAFETY: the reference that `this` holds keeps the block alive,
        // and the address of a field needs no reference to the block.
        let raw = unsafe { core::ptr::addr_of!((*this.ptr.as_ptr()).data) };
        core::mem::forget(this);
        raw
    }

    /// The handle that [`Self::into_raw`] gave up.
    ///
    /// # Safety
    /// `raw` came from [`Self::into_raw`], and its reference was not
    /// taken back since.
    pub unsafe fn from_raw(raw: *const T) -> Self {
        let offset = core::mem::offset_of!(TcbArcInner<T>, data);
        // SAFETY: caller contract; `data` is that far into a live block.
        let inner = unsafe { raw.byte_sub(offset) }.cast_mut();
        Self {
            // SAFETY: a live block is not at address zero.
            ptr: unsafe { NonNull::new_unchecked(inner.cast::<TcbArcInner<T>>()) },
            _marker: PhantomData,
        }
    }

    /// Fallible `Arc::try_new` shape for callers that report
    /// allocation failure instead of panicking (procfs node
    /// creation under memory pressure): the value comes back
    /// untouched when the arena refuses the block. Never spills
    /// to a caller-keyed heap.
    pub fn try_new(value: T) -> Result<Self, T> {
        let layout = Layout::new::<TcbArcInner<T>>();
        let (raw, arena) = alloc(layout);
        let Some(ptr) = NonNull::new(raw.cast::<TcbArcInner<T>>()) else {
            return Err(value);
        };
        // SAFETY: fresh allocation; weak=1 is the implicit weak
        // held by all strong refs (std Arc shape).
        unsafe {
            ptr.as_ptr().write(TcbArcInner {
                strong: AtomicUsize::new(1),
                weak: AtomicUsize::new(1),
                arena,
                size: layout.size(),
                align: layout.align(),
                data: value,
            })
        };
        Ok(Self {
            ptr,
            _marker: PhantomData,
        })
    }
}
impl<T> TcbArc<T> {
    /// `Arc::new_cyclic`: build a payload that holds a weak
    /// reference to itself (packet sockets, device objects).
    pub fn new_cyclic<F>(data_fn: F) -> Self
    where
        F: FnOnce(&TcbWeak<T>) -> T,
    {
        let layout = Layout::new::<TcbArcInner<T>>();
        let (raw, arena) = alloc(layout);
        let ptr = NonNull::new(raw.cast::<TcbArcInner<T>>()).expect("TcbArc allocation failure");
        // SAFETY: fresh allocation; counts/flag/layout first,
        // payload written once `data_fn` returns. The strong
        // count is 0 until then, so `data_fn` cannot upgrade
        // and read a payload that is not there. The weak count
        // covers the implicit weak plus the cyclic weak handed
        // to `data_fn` (dropped below, after any clones it
        // stored have taken their own counts).
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).strong).write(AtomicUsize::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).weak).write(AtomicUsize::new(2));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).arena).write(arena);
            core::ptr::addr_of_mut!((*ptr.as_ptr()).size).write(layout.size());
            core::ptr::addr_of_mut!((*ptr.as_ptr()).align).write(layout.align());
        }
        let weak = TcbWeak {
            ptr,
            _marker: PhantomData,
        };
        let data = data_fn(&weak);
        // SAFETY: payload slot is uninitialised and exclusively
        // ours; no strong ref exists yet to observe it. Release
        // pairs with the Acquire of an `upgrade` elsewhere.
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).data).write(data);
            ptr.as_ref().strong.store(1, Ordering::Release);
        }
        drop(weak);
        Self {
            ptr,
            _marker: PhantomData,
        }
    }

    /// `Arc::new_uninit`: an arena allocation whose payload slot
    /// is uninitialised, for constructors too large to build by
    /// value on the caller's stack. Write the payload through
    /// [`Self::get_mut`] (the sole strong reference), then call
    /// `assume_init`.
    pub fn new_uninit() -> TcbArc<core::mem::MaybeUninit<T>> {
        let layout = Layout::new::<TcbArcInner<core::mem::MaybeUninit<T>>>();
        let (raw, arena) = alloc(layout);
        let ptr = NonNull::new(raw.cast::<TcbArcInner<core::mem::MaybeUninit<T>>>())
            .expect("TcbArc allocation failure");
        // SAFETY: fresh allocation; counts/layout written, the
        // payload slot stays uninitialised by design.
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).strong).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).weak).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).arena).write(arena);
            core::ptr::addr_of_mut!((*ptr.as_ptr()).size).write(layout.size());
            core::ptr::addr_of_mut!((*ptr.as_ptr()).align).write(layout.align());
        }
        TcbArc {
            ptr,
            _marker: PhantomData,
        }
    }

    /// Inner block pointer for a payload pointer from
    /// [`Self::as_ptr`].
    ///
    /// # Safety
    /// `data` came from a live `TcbArc<T>` allocation.
    unsafe fn inner_from_data(data: *const T) -> NonNull<TcbArcInner<T>> {
        let offset = core::mem::offset_of!(TcbArcInner<T>, data);
        // SAFETY: caller contract; data sits `offset` bytes
        // into its inner block.
        unsafe {
            NonNull::new_unchecked(
                data.cast::<u8>()
                    .sub(offset)
                    .cast::<TcbArcInner<T>>()
                    .cast_mut(),
            )
        }
    }

    /// `Arc::increment_strong_count`: take a strong reference
    /// through a raw payload pointer (workqueue-held refs).
    ///
    /// # Safety
    /// `data` came from [`Self::as_ptr`] of a live `TcbArc`
    /// and the caller will eventually pair this with
    /// [`Self::decrement_strong_count`] or [`Self::from_raw`].
    pub unsafe fn increment_strong_count(data: *const T) {
        // SAFETY: caller contract.
        let inner = unsafe { Self::inner_from_data(data).as_ref() };
        let old = inner.strong.fetch_add(1, Ordering::Relaxed);
        assert!(old < usize::MAX / 2, "TcbArc refcount overflow");
    }

    /// `Arc::decrement_strong_count`: release a strong
    /// reference taken through a raw payload pointer, dropping
    /// the payload if it was the last.
    ///
    /// # Safety
    /// A strong reference counted for `data` is being given
    /// up and will not be used again.
    pub unsafe fn decrement_strong_count(data: *const T) {
        // SAFETY: caller contract; reconstructing the strong
        // ref and dropping it is exactly the release.
        drop(unsafe { Self::from_raw(data) });
    }

    /// `Arc::from_raw`: take ownership of a strong reference
    /// through its payload pointer.
    ///
    /// # Safety
    /// `data` came from [`Self::as_ptr`] / `into_raw` shape
    /// and one strong reference is transferred to the result.
    pub unsafe fn from_raw(data: *const T) -> Self {
        Self {
            // SAFETY: caller contract.
            ptr: unsafe { Self::inner_from_data(data) },
            _marker: PhantomData,
        }
    }
}
impl<T: ?Sized> TcbArc<T> {
    pub fn downgrade(this: &Self) -> TcbWeak<T> {
        // SAFETY: live inner while a strong ref exists.
        let weak = &unsafe { this.ptr.as_ref() }.weak;
        let mut cur = weak.load(Ordering::Relaxed);
        loop {
            // `get_mut` on another CPU has the count locked while
            // it looks whether it has the only reference.
            if cur == WEAK_LOCKED {
                crate::sync::service_masked_spin();
                core::hint::spin_loop();
                cur = weak.load(Ordering::Relaxed);
                continue;
            }
            match weak.compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        TcbWeak {
            ptr: this.ptr,
            _marker: PhantomData,
        }
    }
    pub fn strong_count(this: &Self) -> usize {
        // SAFETY: this strong ref keeps the inner block alive;
        // it is freed only when the weak count reaches zero.
        unsafe { this.ptr.as_ref() }.strong.load(Ordering::Acquire)
    }
    pub fn weak_count(this: &Self) -> usize {
        // SAFETY: this strong ref holds the implicit weak, so
        // the inner block cannot be freed concurrently.
        match unsafe { this.ptr.as_ref() }.weak.load(Ordering::Acquire) {
            WEAK_LOCKED => 0,
            count => count.saturating_sub(1),
        }
    }
    pub fn as_ptr(this: &Self) -> *const T {
        // SAFETY: the allocation outlives `this`; callers only
        // compare identity, like `Arc::as_ptr`.
        unsafe { &this.ptr.as_ref().data }
    }
    pub fn ptr_eq(this: &Self, other: &Self) -> bool {
        core::ptr::eq(
            this.ptr.as_ptr() as *const (),
            other.ptr.as_ptr() as *const (),
        )
    }
    /// Whether this is the only strong reference and there is no
    /// weak one. Two loads would not do: another holder could turn
    /// its strong reference into a weak one in between.
    fn is_unique(this: &mut Self) -> bool {
        // SAFETY: this strong ref keeps the inner block alive.
        let inner = unsafe { this.ptr.as_ref() };
        // An interrupt here that takes a weak ref through another
        // strong one would wait for the count it interrupted.
        crate::sync::without_interrupts(|| {
            // Pairs with the Release of a dropped weak ref.
            if inner
                .weak
                .compare_exchange(1, WEAK_LOCKED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return false;
            }
            // Pairs with the Release of a dropped strong ref.
            let unique = inner.strong.load(Ordering::Acquire) == 1;
            inner.weak.store(1, Ordering::Release);
            unique
        })
    }
    pub fn get_mut(this: &mut Self) -> Option<&mut T> {
        if Self::is_unique(this) {
            // SAFETY: sole owner.
            Some(&mut unsafe { this.ptr.as_mut() }.data)
        } else {
            None
        }
    }
    pub fn is_arena_backed(&self) -> bool {
        // SAFETY: this strong ref keeps the inner block alive,
        // and `arena` is immutable after construction.
        unsafe { self.ptr.as_ref() }.arena
    }
}
impl<T> TcbArc<core::mem::MaybeUninit<T>> {
    /// `Arc::assume_init`: the payload slot was fully written.
    ///
    /// # Safety
    /// The payload is fully initialised and no reference to the
    /// `MaybeUninit` form remains.
    pub unsafe fn assume_init(self) -> TcbArc<T> {
        let this = core::mem::ManuallyDrop::new(self);
        TcbArc {
            ptr: this.ptr.cast::<TcbArcInner<T>>(),
            _marker: PhantomData,
        }
    }
}
impl<T> TcbArc<T> {
    /// `Arc::try_unwrap`: the payload when this is the sole
    /// strong reference (weak refs may remain; they stop
    /// upgrading), else the arc back.
    pub fn try_unwrap(this: Self) -> Result<T, Self> {
        // SAFETY: this strong ref keeps the inner alive.
        let inner = unsafe { this.ptr.as_ref() };
        if inner
            .strong
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(this);
        }
        // SAFETY: sole strong ref claimed above; payload moves
        // out exactly once, then the implicit weak releases.
        let value = unsafe { core::ptr::read(core::ptr::addr_of!((*this.ptr.as_ptr()).data)) };
        let ptr = this.ptr;
        core::mem::forget(this);
        drop_weak(ptr);
        Ok(value)
    }

    /// `Arc::into_inner` (nightly shape): payload when sole
    /// strong reference, else `None` and the arc drops.
    pub fn into_inner(this: Self) -> Option<T> {
        Self::try_unwrap(this).ok()
    }

    /// `Arc::make_mut`: mutable payload, cloning into a fresh
    /// arena allocation when shared.
    pub fn make_mut(this: &mut Self) -> &mut T
    where
        T: Clone,
    {
        if Self::strong_count(this) != 1 || Self::weak_count(this) != 0 {
            *this = Self::new((**this).clone());
        }
        // SAFETY: sole owner after the clone-or-not above.
        &mut unsafe { this.ptr.as_mut() }.data
    }

    /// `Arc::into_raw`: leak one strong reference as a payload
    /// pointer, reclaimable with [`Self::from_raw`].
    pub fn into_raw(this: Self) -> *const T {
        let ptr = Self::as_ptr(&this);
        core::mem::forget(this);
        ptr
    }
}

impl<T: Copy> TcbArc<[T]> {
    /// Arena-backed shared slice copied from `slice`
    /// (`Arc<[T]>` from a byte buffer shape: firmware tables).
    pub fn from_slice(slice: &[T]) -> Self {
        let offset = core::mem::offset_of!(TcbArcInner<T>, data);
        let size = offset + core::mem::size_of_val(slice);
        let align = core::mem::align_of::<usize>().max(core::mem::align_of::<T>());
        let layout = Layout::from_size_align(size, align).expect("TcbArc slice layout");
        let (raw, arena) = alloc(layout);
        assert!(!raw.is_null(), "TcbArc slice allocation failure");
        // SAFETY: fresh allocation of `layout`; header fields
        // written individually, elements copied into the tail.
        unsafe {
            let fat: *mut TcbArcInner<[T]> =
                core::ptr::slice_from_raw_parts_mut(raw.cast::<()>(), slice.len())
                    as *mut TcbArcInner<[T]>;
            core::ptr::addr_of_mut!((*fat).strong).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*fat).weak).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*fat).arena).write(arena);
            core::ptr::addr_of_mut!((*fat).size).write(layout.size());
            core::ptr::addr_of_mut!((*fat).align).write(layout.align());
            core::ptr::copy_nonoverlapping(
                slice.as_ptr(),
                raw.add(offset).cast::<T>(),
                slice.len(),
            );
            Self {
                ptr: NonNull::new_unchecked(fat),
                _marker: PhantomData,
            }
        }
    }
}

impl<T: Copy> From<alloc::vec::Vec<T>> for TcbArc<[T]> {
    fn from(vec: alloc::vec::Vec<T>) -> Self {
        Self::from_slice(&vec)
    }
}

impl<T: Default> Default for TcbArc<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}
impl<T: ?Sized + PartialEq> PartialEq for TcbArc<T> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl<T: ?Sized + Eq> Eq for TcbArc<T> {}
impl<T: ?Sized + PartialOrd> PartialOrd for TcbArc<T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        (**self).partial_cmp(&**other)
    }
}
impl<T: ?Sized + Ord> Ord for TcbArc<T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (**self).cmp(&**other)
    }
}
impl<T: ?Sized + core::hash::Hash> core::hash::Hash for TcbArc<T> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        (**self).hash(state);
    }
}
impl<T: ?Sized + fmt::Display> fmt::Display for TcbArc<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}
impl<T: ?Sized + fmt::Pointer> fmt::Pointer for TcbArc<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Pointer::fmt(&Self::as_ptr(self), f)
    }
}

impl<T: ?Sized> Clone for TcbArc<T> {
    fn clone(&self) -> Self {
        // SAFETY: this strong ref keeps the inner block alive
        // while its atomic strong count is incremented.
        let old = unsafe { self.ptr.as_ref() }
            .strong
            .fetch_add(1, Ordering::Relaxed);
        assert!(old < usize::MAX / 2, "TcbArc refcount overflow");
        Self {
            ptr: self.ptr,
            _marker: PhantomData,
        }
    }
}
impl<T: ?Sized> core::ops::Deref for TcbArc<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this strong ref keeps the payload alive; it is
        // dropped only when the strong count reaches zero, which
        // cannot happen while &self exists.
        &unsafe { self.ptr.as_ref() }.data
    }
}
impl<T: ?Sized> AsRef<T> for TcbArc<T> {
    fn as_ref(&self) -> &T {
        self
    }
}
impl<T: ?Sized> core::borrow::Borrow<T> for TcbArc<T> {
    fn borrow(&self) -> &T {
        self
    }
}
impl<T: ?Sized + fmt::Debug> fmt::Debug for TcbArc<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}
impl<T: ?Sized> Drop for TcbArc<T> {
    fn drop(&mut self) {
        // SAFETY: this strong ref (being dropped) keeps the
        // inner block alive until the count is decremented.
        let inner = unsafe { self.ptr.as_ref() };
        if inner.strong.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: last strong ref; drop payload, then
            // release the implicit weak.
            unsafe { core::ptr::drop_in_place(core::ptr::addr_of_mut!((*self.ptr.as_ptr()).data)) };
            drop_weak(self.ptr);
        }
    }
}
impl TcbArc<dyn core::any::Any + Send + Sync> {
    /// `Arc::downcast`: recover the concrete payload type.
    pub fn downcast<T: core::any::Any + Send + Sync>(self) -> Result<TcbArc<T>, Self> {
        if (*self).type_id() != core::any::TypeId::of::<T>() {
            return Err(self);
        }
        // SAFETY: TypeId match proves the payload is `T`. The
        // inner block is repr(C), so the header sits at the
        // `data` offset of `TcbArcInner<T>` before the payload;
        // the strong count transfers unchanged.
        let data = TcbArc::as_ptr(&self) as *const u8;
        let offset = core::mem::offset_of!(TcbArcInner<T>, data);
        // SAFETY: `data` points into the live inner block at
        // the payload offset, so subtracting that offset stays
        // within the same allocation.
        let ptr = unsafe { data.sub(offset).cast::<TcbArcInner<T>>().cast_mut() };
        core::mem::forget(self);
        // SAFETY: the inner block address derived above is
        // non-null because `data` was a live payload pointer.
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        Ok(TcbArc {
            ptr,
            _marker: PhantomData,
        })
    }
}
fn drop_weak<T: ?Sized>(ptr: NonNull<TcbArcInner<T>>) {
    // SAFETY: caller holds a weak ref (explicit or the implicit
    // one from the last strong), so the block is still allocated.
    let inner = unsafe { ptr.as_ref() };
    if inner.weak.fetch_sub(1, Ordering::AcqRel) == 1 {
        let (arena, size, align) = (inner.arena, inner.size, inner.align);
        // SAFETY: no strong or weak refs remain; payload
        // already dropped by last strong (or never existed
        // past upgrade failure paths where strong hit 0).
        unsafe {
            dealloc(
                ptr.as_ptr().cast(),
                Layout::from_size_align_unchecked(size, align),
                arena,
            )
        };
    }
}
impl<T> TcbWeak<T> {
    /// A weak reference that never upgrades (`Weak::new`).
    pub fn new() -> Self {
        let layout = Layout::new::<TcbArcInner<T>>();
        let (raw, arena) = alloc(layout);
        let ptr = NonNull::new(raw.cast::<TcbArcInner<T>>()).expect("TcbWeak allocation failure");
        // SAFETY: fresh allocation; strong=0 so the payload is
        // never read or dropped, only the counts, flag and
        // layout are initialised (std `Weak::new` shape).
        unsafe {
            core::ptr::addr_of_mut!((*ptr.as_ptr()).strong).write(AtomicUsize::new(0));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).weak).write(AtomicUsize::new(1));
            core::ptr::addr_of_mut!((*ptr.as_ptr()).arena).write(arena);
            core::ptr::addr_of_mut!((*ptr.as_ptr()).size).write(layout.size());
            core::ptr::addr_of_mut!((*ptr.as_ptr()).align).write(layout.align());
        }
        Self {
            ptr,
            _marker: PhantomData,
        }
    }
}
impl<T: ?Sized> TcbWeak<T> {
    pub fn as_ptr(&self) -> *const T {
        // SAFETY: address only, like `Weak::as_ptr`; the payload
        // may already be dropped.
        unsafe { core::ptr::addr_of!((*self.ptr.as_ptr()).data) }
    }
    pub fn upgrade(&self) -> Option<TcbArc<T>> {
        // SAFETY: this weak ref keeps the inner block allocated
        // even if the payload has already been dropped; only the
        // atomic strong count is touched until CAS succeeds.
        let inner = unsafe { self.ptr.as_ref() };
        let mut cur = inner.strong.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return None;
            }
            match inner.strong.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(TcbArc {
                        ptr: self.ptr,
                        _marker: PhantomData,
                    })
                }
                Err(next) => cur = next,
            }
        }
    }
    pub fn strong_count(&self) -> usize {
        // SAFETY: this weak ref keeps the inner block allocated;
        // only the atomic strong count is read.
        unsafe { self.ptr.as_ref() }.strong.load(Ordering::Acquire)
    }
    pub fn ptr_eq(&self, other: &Self) -> bool {
        core::ptr::eq(
            self.ptr.as_ptr() as *const (),
            other.ptr.as_ptr() as *const (),
        )
    }
}
impl<T> Default for TcbWeak<T> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T: ?Sized> Clone for TcbWeak<T> {
    fn clone(&self) -> Self {
        // SAFETY: this weak ref keeps the inner block allocated
        // while its atomic weak count is incremented.
        unsafe { self.ptr.as_ref() }
            .weak
            .fetch_add(1, Ordering::Relaxed);
        Self {
            ptr: self.ptr,
            _marker: PhantomData,
        }
    }
}
impl<T: ?Sized> Drop for TcbWeak<T> {
    fn drop(&mut self) {
        drop_weak(self.ptr);
    }
}
impl<T: ?Sized> fmt::Debug for TcbWeak<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `Weak` parity: never dereference the payload (it may
        // already be dropped); report liveness only.
        f.debug_struct("TcbWeak")
            .field("strong_count", &self.strong_count())
            .finish_non_exhaustive()
    }
}

/// Arena-backed FIFO queue (scheduler runqueues, net bands):
/// ring over a [`TcbVec`] buffer. Growth copies into a fresh
/// arena buffer in logical order.
pub struct TcbDeque<T> {
    buf: TcbVec<core::mem::MaybeUninit<T>>,
    head: usize,
    len: usize,
}
// SAFETY: TcbDeque uniquely owns its elements (via TcbVec), so
// moving the deque moves every T; sound when T: Send.
unsafe impl<T: Send> Send for TcbDeque<T> {}
// SAFETY: &TcbDeque only exposes &T elements; mutation needs
// &mut self, so sharing is sound exactly when T: Sync.
unsafe impl<T: Sync> Sync for TcbDeque<T> {}
impl<T> TcbDeque<T> {
    pub const fn new() -> Self {
        Self {
            buf: TcbVec::new(),
            head: 0,
            len: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }
    pub fn with_capacity(capacity: usize) -> Self {
        let mut deque = Self::new();
        deque.reserve(capacity);
        deque
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn is_arena_backed(&self) -> bool {
        self.buf.is_arena_backed()
    }
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), ()> {
        let needed = self.len.checked_add(additional).ok_or(())?;
        if needed <= self.buf.capacity() {
            return Ok(());
        }
        self.grow_to(needed.max(self.buf.capacity().saturating_mul(2)).max(8))
    }
    pub fn reserve(&mut self, additional: usize) {
        self.try_reserve(additional)
            .expect("TcbDeque reserve failed");
    }
    fn grow_if_full(&mut self) {
        if self.len < self.buf.capacity() {
            return;
        }
        self.grow_to((self.buf.capacity() * 2).max(8))
            .expect("TcbDeque allocation failure");
    }
    fn grow_to(&mut self, new_cap: usize) -> Result<(), ()> {
        let mut next: TcbVec<core::mem::MaybeUninit<T>> = TcbVec::new();
        next.try_reserve_exact(new_cap)?;
        // Extend length over uninit slots; `resize_with`
        // needs no `T: Copy` bound (unlike `resize`).
        next.resize_with(new_cap, core::mem::MaybeUninit::uninit);
        for i in 0..self.len {
            let idx = (self.head + i) % self.buf.capacity().max(1);
            // SAFETY: logical elements are initialised.
            let v = unsafe { self.buf.as_slice()[idx].assume_init_read() };
            next.as_mut_slice()[i].write(v);
        }
        self.buf = next;
        self.head = 0;
        Ok(())
    }
    pub fn push_back(&mut self, value: T) {
        self.grow_if_full();
        let cap = self.buf.capacity();
        let idx = (self.head + self.len) % cap;
        self.buf.as_mut_slice()[idx].write(value);
        self.len += 1;
    }
    pub fn push_front(&mut self, value: T) {
        self.grow_if_full();
        let cap = self.buf.capacity();
        self.head = (self.head + cap - 1) % cap;
        self.buf.as_mut_slice()[self.head].write(value);
        self.len += 1;
    }
    pub fn pop_front(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let cap = self.buf.capacity();
        // SAFETY: head slot initialised.
        let v = unsafe { self.buf.as_slice()[self.head].assume_init_read() };
        self.head = (self.head + 1) % cap;
        self.len -= 1;
        Some(v)
    }
    pub fn pop_back(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let cap = self.buf.capacity();
        let idx = (self.head + self.len - 1) % cap;
        // SAFETY: tail slot initialised.
        let v = unsafe { self.buf.as_slice()[idx].assume_init_read() };
        self.len -= 1;
        Some(v)
    }
    pub fn front(&self) -> Option<&T> {
        if self.len == 0 {
            None
        } else {
            // SAFETY: len > 0, so the head slot holds a live T
            // that stays initialised while &self lives.
            Some(unsafe { self.buf.as_slice()[self.head].assume_init_ref() })
        }
    }
    pub fn back(&self) -> Option<&T> {
        if self.len == 0 {
            None
        } else {
            let idx = (self.head + self.len - 1) % self.buf.capacity();
            // SAFETY: len > 0, so the tail slot holds a live T
            // that stays initialised while &self lives.
            Some(unsafe { self.buf.as_slice()[idx].assume_init_ref() })
        }
    }
    pub fn get(&self, i: usize) -> Option<&T> {
        if i >= self.len {
            None
        } else {
            let idx = (self.head + i) % self.buf.capacity();
            // SAFETY: i < len, so this logical slot holds a live
            // T that stays initialised while &self lives.
            Some(unsafe { self.buf.as_slice()[idx].assume_init_ref() })
        }
    }
    pub fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        if i >= self.len {
            None
        } else {
            let idx = (self.head + i) % self.buf.capacity();
            // SAFETY: i < len, so this logical slot holds a live
            // T; &mut self makes the reference exclusive.
            Some(unsafe { self.buf.as_mut_slice()[idx].assume_init_mut() })
        }
    }
    pub fn front_mut(&mut self) -> Option<&mut T> {
        self.get_mut(0)
    }
    pub fn back_mut(&mut self) -> Option<&mut T> {
        let len = self.len;
        if len == 0 {
            None
        } else {
            self.get_mut(len - 1)
        }
    }
    /// Remove and return the element at logical `index`,
    /// shifting the tail down (`VecDeque::remove` parity;
    /// reclaim's LRU lists). `None` out of bounds.
    pub fn remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        let cap = self.buf.capacity();
        // SAFETY: index in bounds; each tail slot is read once
        // and written into its predecessor, so no element is
        // dropped or duplicated.
        let value = unsafe {
            let at = (self.head + index) % cap;
            let value = self.buf.as_slice()[at].assume_init_read();
            for i in index..self.len - 1 {
                let from = (self.head + i + 1) % cap;
                let to = (self.head + i) % cap;
                let next = self.buf.as_slice()[from].assume_init_read();
                self.buf.as_mut_slice()[to].write(next);
            }
            value
        };
        self.len -= 1;
        Some(value)
    }
    /// Put `value` at logical `index`, shifting the tail up
    /// (`VecDeque::insert` parity). Panics past the end.
    pub fn insert(&mut self, index: usize, value: T) {
        assert!(index <= self.len, "TcbDeque insert out of bounds");
        self.push_back(value);
        let cap = self.buf.capacity();
        for i in (index + 1..self.len).rev() {
            let (a, b) = ((self.head + i - 1) % cap, (self.head + i) % cap);
            self.buf.as_mut_slice().swap(a, b);
        }
    }
    pub fn contains(&self, value: &T) -> bool
    where
        T: PartialEq,
    {
        self.iter().any(|item| item == value)
    }
    pub fn iter_mut(&mut self) -> TcbDequeIterMut<'_, T> {
        TcbDequeIterMut {
            ptr: self.buf.as_mut_slice().as_mut_ptr(),
            cap: self.buf.capacity(),
            head: self.head,
            index: 0,
            end: self.len,
            _marker: PhantomData,
        }
    }
    pub fn iter(&self) -> TcbDequeIter<'_, T> {
        TcbDequeIter {
            deque: self,
            index: 0,
            end: self.len,
        }
    }
    pub fn clear(&mut self) {
        while self.pop_front().is_some() {}
    }
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        // Once around the ring, in place: what is kept goes back behind the
        // rest. The buffer stays, so this neither allocates nor frees.
        for _ in 0..self.len() {
            let Some(v) = self.pop_front() else { break };
            if keep(&v) {
                self.push_back(v);
            }
        }
    }
}
impl<T> Default for TcbDeque<T> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T> Drop for TcbDeque<T> {
    fn drop(&mut self) {
        self.clear();
    }
}
impl<T: fmt::Debug> fmt::Debug for TcbDeque<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<T: PartialEq> PartialEq for TcbDeque<T> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}
impl<T: Eq> Eq for TcbDeque<T> {}
impl<T: PartialOrd> PartialOrd for TcbDeque<T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        self.iter().partial_cmp(other.iter())
    }
}
impl<T: Ord> Ord for TcbDeque<T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.iter().cmp(other.iter())
    }
}
impl<T: core::hash::Hash> core::hash::Hash for TcbDeque<T> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        state.write_usize(self.len());
        for value in self.iter() {
            value.hash(state);
        }
    }
}

/// Concrete `TcbDeque` iterator. Not `impl Iterator`: an
/// opaque iterator's unknown drop glue extends the deque
/// borrow across an `if let … .position(…)` body that then
/// mutates the deque (E0502 at reclaim's LRU sites); a plain
/// struct with no `Drop` ends the borrow at the scrutinee,
/// like `VecDeque`'s iterator.
pub struct TcbDequeIter<'a, T> {
    deque: &'a TcbDeque<T>,
    index: usize,
    end: usize,
}
impl<T> Clone for TcbDequeIter<'_, T> {
    fn clone(&self) -> Self {
        Self { ..*self }
    }
}
impl<'a, T> Iterator for TcbDequeIter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        if self.index >= self.end {
            return None;
        }
        let value = self.deque.get(self.index)?;
        self.index += 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rest = self.end - self.index;
        (rest, Some(rest))
    }
}
impl<'a, T> DoubleEndedIterator for TcbDequeIter<'a, T> {
    fn next_back(&mut self) -> Option<&'a T> {
        if self.index >= self.end {
            return None;
        }
        self.end -= 1;
        self.deque.get(self.end)
    }
}
impl<T> ExactSizeIterator for TcbDequeIter<'_, T> {}
impl<T> fmt::Debug for TcbDequeIter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcbDequeIter")
            .field("remaining", &(self.end - self.index))
            .finish_non_exhaustive()
    }
}

impl<T: Clone> Clone for TcbDeque<T> {
    fn clone(&self) -> Self {
        let mut out = Self::new();
        for value in self.iter() {
            out.push_back(value.clone());
        }
        out
    }
}
impl<T> Extend<T> for TcbDeque<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for value in iter {
            self.push_back(value);
        }
    }
}
impl<T> FromIterator<T> for TcbDeque<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut out = Self::new();
        out.extend(iter);
        out
    }
}
impl<T, const N: usize> From<[T; N]> for TcbDeque<T> {
    fn from(values: [T; N]) -> Self {
        values.into_iter().collect()
    }
}
/// Owning iterator for [`TcbDeque`] (`VecDeque` parity).
pub struct TcbDequeIntoIter<T> {
    deque: TcbDeque<T>,
}
impl<T> Iterator for TcbDequeIntoIter<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        self.deque.pop_front()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rest = self.deque.len();
        (rest, Some(rest))
    }
}
impl<T> DoubleEndedIterator for TcbDequeIntoIter<T> {
    fn next_back(&mut self) -> Option<T> {
        self.deque.pop_back()
    }
}
impl<T> ExactSizeIterator for TcbDequeIntoIter<T> {}
impl<T> fmt::Debug for TcbDequeIntoIter<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcbDequeIntoIter")
            .field("remaining", &self.deque.len())
            .finish_non_exhaustive()
    }
}
impl<T> IntoIterator for TcbDeque<T> {
    type Item = T;
    type IntoIter = TcbDequeIntoIter<T>;
    fn into_iter(self) -> TcbDequeIntoIter<T> {
        TcbDequeIntoIter { deque: self }
    }
}
impl<'a, T> IntoIterator for &'a TcbDeque<T> {
    type Item = &'a T;
    type IntoIter = TcbDequeIter<'a, T>;
    fn into_iter(self) -> TcbDequeIter<'a, T> {
        self.iter()
    }
}
impl<'a, T> IntoIterator for &'a mut TcbDeque<T> {
    type Item = &'a mut T;
    type IntoIter = TcbDequeIterMut<'a, T>;
    fn into_iter(self) -> TcbDequeIterMut<'a, T> {
        self.iter_mut()
    }
}

/// Mutable `TcbDeque` iterator (raw ring pointer, like
/// `VecDeque`'s: each logical slot is yielded once).
pub struct TcbDequeIterMut<'a, T> {
    ptr: *mut core::mem::MaybeUninit<T>,
    cap: usize,
    head: usize,
    index: usize,
    end: usize,
    _marker: PhantomData<&'a mut T>,
}
impl<'a, T> Iterator for TcbDequeIterMut<'a, T> {
    type Item = &'a mut T;
    fn next(&mut self) -> Option<&'a mut T> {
        if self.index >= self.end {
            return None;
        }
        let slot = (self.head + self.index) % self.cap;
        self.index += 1;
        // SAFETY: each logical slot is yielded once,
        // initialised, and the borrow is tied to the
        // `&mut TcbDeque`.
        Some(unsafe { (*self.ptr.add(slot)).assume_init_mut() })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rest = self.end - self.index;
        (rest, Some(rest))
    }
}
impl<'a, T> DoubleEndedIterator for TcbDequeIterMut<'a, T> {
    fn next_back(&mut self) -> Option<&'a mut T> {
        if self.index >= self.end {
            return None;
        }
        self.end -= 1;
        let slot = (self.head + self.end) % self.cap;
        // SAFETY: as `next`.
        Some(unsafe { (*self.ptr.add(slot)).assume_init_mut() })
    }
}
impl<T> ExactSizeIterator for TcbDequeIterMut<'_, T> {}
impl<T> fmt::Debug for TcbDequeIterMut<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcbDequeIterMut")
            .field("remaining", &(self.end - self.index))
            .finish_non_exhaustive()
    }
}

/// Arena-backed byte string for registry names.
pub struct TcbString {
    bytes: TcbVec<u8>,
}
impl TcbString {
    pub const fn new() -> Self {
        Self {
            bytes: TcbVec::new(),
        }
    }
    pub fn copy_from_str(s: &str) -> Self {
        let mut out = Self::new();
        out.bytes.extend_from_slice(s.as_bytes());
        out
    }
    pub fn push_str(&mut self, s: &str) {
        self.bytes.extend_from_slice(s.as_bytes());
    }
    pub fn as_str(&self) -> &str {
        // SAFETY: only ever built from &str.
        unsafe { core::str::from_utf8_unchecked(self.bytes.as_slice()) }
    }
    pub fn is_arena_backed(&self) -> bool {
        self.bytes.is_arena_backed()
    }
}
impl Default for TcbString {
    fn default() -> Self {
        Self::new()
    }
}
impl Clone for TcbString {
    fn clone(&self) -> Self {
        Self::copy_from_str(self.as_str())
    }
}
impl core::ops::Deref for TcbString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}
impl fmt::Debug for TcbString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}
impl fmt::Display for TcbString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl PartialEq<str> for TcbString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}
impl PartialEq<&str> for TcbString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
impl PartialEq for TcbString {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}
impl Eq for TcbString {}
impl PartialOrd for TcbString {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for TcbString {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}
impl core::hash::Hash for TcbString {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}
impl From<&str> for TcbString {
    fn from(s: &str) -> Self {
        Self::copy_from_str(s)
    }
}
impl From<alloc::string::String> for TcbString {
    fn from(s: alloc::string::String) -> Self {
        Self::copy_from_str(&s)
    }
}
impl PartialEq<alloc::string::String> for TcbString {
    fn eq(&self, other: &alloc::string::String) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialEq<TcbString> for alloc::string::String {
    fn eq(&self, other: &TcbString) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialEq<TcbString> for str {
    fn eq(&self, other: &TcbString) -> bool {
        self == other.as_str()
    }
}
impl From<TcbString> for alloc::string::String {
    fn from(s: TcbString) -> Self {
        alloc::string::String::from(s.as_str())
    }
}
impl From<&TcbString> for alloc::string::String {
    fn from(s: &TcbString) -> Self {
        alloc::string::String::from(s.as_str())
    }
}
impl core::borrow::Borrow<str> for TcbString {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// Owning iterator for [`TcbVec`] (Vec parity; pageattr
/// iterates its transient PFN list by value).
pub struct TcbIntoIter<T> {
    vec: TcbVec<T>,
    front: usize,
}
impl<T> fmt::Debug for TcbIntoIter<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Front slots are already yielded (moved out), so the
        // backing slice cannot be shown whole; report the
        // remaining count, like `vec::IntoIter`'s summary.
        f.debug_struct("TcbIntoIter")
            .field("remaining", &(self.vec.len() - self.front))
            .finish_non_exhaustive()
    }
}
impl<T> Iterator for TcbIntoIter<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        if self.front >= self.vec.len() {
            return None;
        }
        // SAFETY: front slot initialised and not yet yielded;
        // len is shrunk to front on drop so yielded slots are
        // never double-dropped.
        let value = unsafe { self.vec.ptr.as_ptr().add(self.front).read() };
        self.front += 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rest = self.vec.len() - self.front;
        (rest, Some(rest))
    }
}
impl<T> DoubleEndedIterator for TcbIntoIter<T> {
    fn next_back(&mut self) -> Option<T> {
        if self.front >= self.vec.len() {
            return None;
        }
        self.vec.pop()
    }
}
impl<T> Drop for TcbIntoIter<T> {
    fn drop(&mut self) {
        // Drop unyielded tail only: move len down past yielded
        // front slots by draining from the back, then forget
        // the front region by setting len=0 after tail drop.
        while self.vec.len() > self.front {
            let _ = self.vec.pop();
        }
        self.vec.len = 0;
    }
}
impl<T> IntoIterator for TcbVec<T> {
    type Item = T;
    type IntoIter = TcbIntoIter<T>;
    fn into_iter(self) -> TcbIntoIter<T> {
        TcbIntoIter {
            vec: self,
            front: 0,
        }
    }
}
impl<'a, T> IntoIterator for &'a TcbVec<T> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;
    fn into_iter(self) -> core::slice::Iter<'a, T> {
        self.as_slice().iter()
    }
}
impl<'a, T> IntoIterator for &'a mut TcbVec<T> {
    type Item = &'a mut T;
    type IntoIter = core::slice::IterMut<'a, T>;
    fn into_iter(self) -> core::slice::IterMut<'a, T> {
        self.as_mut_slice().iter_mut()
    }
}

#[cfg(test)]
mod deque_tests {
    use super::*;

    /// `retain` keeps the order and the buffer, wherever the ring starts.
    #[test]
    fn deque_retain_is_in_place() {
        let mut deque = TcbDeque::with_capacity(8);
        for n in 0..12 {
            deque.push_back(n);
            if n < 5 {
                deque.pop_front();
            }
        }
        let capacity = deque.capacity();
        deque.retain(|n| n % 2 == 1);
        assert!(deque.iter().copied().eq([5, 7, 9, 11]));
        assert_eq!(deque.capacity(), capacity);
        deque.retain(|_| false);
        assert!(deque.is_empty());
        assert_eq!(deque.capacity(), capacity);
    }
}
