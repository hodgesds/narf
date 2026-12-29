// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dynamic TCB arena provider (#4011 S5 remainder): the pages
//! behind `narf_lib::tcb_arena::TcbVec`, which backs capability
//! tables and cross-domain registries.
//!
//! Why an arena, not the slab: the global allocator keys an
//! allocation to the caller's current domain, so a registry
//! `Vec` first pushed — or grown — inside a driver/module
//! domain lands on that domain's slab pages and faults for
//! FRAME, trap context, and neighbouring domains once scopes
//! narrow. Arena pages are dedicated: allocated from the frame
//! allocator, keyed `FRAME_TCB` (PKS key 15) on every kernel
//! alias *before* the chunk is published to the bump cursor,
//! and never returned to the frame allocator, so a keyed page
//! can never be reused under its key. Growth therefore cannot
//! re-key a structure to a caller domain: every buffer a
//! `TcbVec` ever holds is arena-backed (or, pre-install, a
//! flagged global-heap fallback it migrates out of on growth).
//!
//! Keying is gated on frame confinement, exactly like the trap
//! tables: with `frame_confinement=off` key 15 is still the
//! `SCRATCH` module placement, so arena pages stay FRAME-keyed
//! dedicated pages — still never caller-keyed, just not
//! TCB-keyed. On aarch64 there is no spare MTE tag for the TCB
//! (tag 15 is the untagged value and FRAME is the domain given
//! up), so pages stay untagged Normal memory: reachable from
//! every scope like FRAME, never tagged to a registering
//! domain. Both degradations are stated, not silent: see
//! [`stats`].
//!
//! Allocation shape: 64 KiB chunks served by a bump cursor
//! plus power-of-two free lists (32 B..=64 KiB); larger
//! requests get dedicated page runs recycled by order. Cold
//! paths only (registration, table growth) — the read paths
//! these structures serve never allocate.
//!
//! # The arena lock is a leaf
//!
//! Registries of every subsystem grow here with their own lock
//! held, the memory manager's among them, so whatever the arena
//! locks comes after all of those. The lock therefore covers the
//! lists and the cursor and nothing else ([`LeafLock`]). New
//! pages are taken, keyed and zeroed with no arena lock held and
//! handed over after that: the frame allocator, the page
//! attribute code and its cross-CPU TLB flushes never run under
//! it, and may not call back into it unnoticed. Two CPUs that
//! run out together both bring a chunk, and the second one is
//! kept for later.
//!
//! One whole chunk is kept ready ([`refill_reserve`]), so that a
//! registry that grows under a spinlock finds storage that is
//! keyed already and seldom has to flush every CPU's TLB there.
//! When it does, the flush waits for CPUs that may be waiting for
//! that spinlock. They answer: every lock of `narf_lib::sync`, and
//! every other wait for a CPU that has no end of its own, calls
//! `narf_lib::sync::service_masked_spin`, interrupts masked or not.
//! A new wait has to do so too. Serving the caller from a heap
//! without the key instead would weaken the registry.
//!
//! What a caller holds must still not be a lock that the frame
//! allocator, `pageattr::key_fresh_frames` or `free_pages` takes.
//! None of theirs is held around a growth. `free_pages` is the
//! exception, as it looks up the frame's node and its cgroup
//! charge under registry locks that do grow here: under a lock,
//! pages whose keying failed wait on [`Arena::unkeyed`] for the
//! maintenance point.

use core::alloc::Layout;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::leaf_lock::LeafLock;

const PAGE: usize = 4096;
/// Chunk order: 16 pages = 64 KiB per bump chunk.
const CHUNK_ORDER: u8 = 4;
const CHUNK_BYTES: usize = PAGE << CHUNK_ORDER;
/// Smallest free-list bucket; also the minimum block, so a
/// freed block always holds the intrusive next pointer.
const MIN_BLOCK: usize = 32;
/// Buckets for 32 B ..= 64 KiB.
const BUCKETS: usize = 12;
/// The bucket of blocks that are a whole chunk.
const CHUNK_BUCKET: usize = BUCKETS - 1;
const _: () = assert!(MIN_BLOCK << CHUNK_BUCKET == CHUNK_BYTES);
/// Dedicated runs are recycled by order up to this order
/// (4 MiB, the `CapTable` 2 MiB slot ceiling rounded up).
const MAX_ORDER: u8 = 10;
const ORDERS: usize = MAX_ORDER as usize + 1;

struct Arena {
    /// Bump cursor inside the current chunk.
    cursor: usize,
    /// End of the current chunk (0 = no chunk yet).
    chunk_end: usize,
    /// Intrusive free lists by bucket (block size
    /// `MIN_BLOCK << bucket`); head pointers as usize, 0 = nil.
    free: [usize; BUCKETS],
    /// Recycled dedicated runs by order; head pointers, with
    /// the next pointer stored in the run's first word.
    runs: [usize; ORDERS],
    /// Page runs, by order, that could not be keyed for a caller
    /// that may hold a lock. [`refill_reserve`] frees them.
    unkeyed: [usize; ORDERS],
}

/// Put the block or run at `at` on the list `head`.
///
/// # Safety
/// `at` is arena memory of at least a word that nothing uses.
unsafe fn push(head: &mut usize, at: usize) {
    // SAFETY: caller contract; blocks are at least `MIN_BLOCK`
    // and aligned to it.
    unsafe { *(at as *mut usize) = *head };
    *head = at;
}

/// Take the first entry off the list `head`.
fn pop(head: &mut usize) -> Option<usize> {
    let at = *head;
    if at == 0 {
        return None;
    }
    // SAFETY: a listed entry; its first word is the link that
    // `push` wrote.
    *head = unsafe { *(at as *const usize) };
    Some(at)
}

impl Arena {
    const fn new() -> Self {
        Self {
            cursor: 0,
            chunk_end: 0,
            free: [0; BUCKETS],
            runs: [0; ORDERS],
            unkeyed: [0; ORDERS],
        }
    }

    /// Bump a block of `size` bytes off the current chunk.
    fn bump(&mut self, size: usize, align: usize) -> Option<usize> {
        let at = self.cursor.next_multiple_of(align);
        if at + size > self.chunk_end {
            return None;
        }
        self.cursor = at + size;
        Some(at)
    }

    /// Make the chunk at `base` the current one. What is left of
    /// the one before goes to the free lists.
    fn start_chunk(&mut self, base: usize) {
        while self.cursor < self.chunk_end {
            let left = self.chunk_end - self.cursor;
            let size = (1usize << self.cursor.trailing_zeros())
                .min(1 << left.ilog2())
                .min(CHUNK_BYTES);
            let Some(bucket) = bucket_for(size).filter(|_| size >= MIN_BLOCK) else {
                break;
            };
            // SAFETY: the unused rest of a chunk of this arena.
            unsafe { push(&mut self.free[bucket], self.cursor) };
            self.cursor += size;
        }
        self.cursor = base;
        self.chunk_end = base + CHUNK_BYTES;
    }

    /// A block of `bucket` from what the arena has.
    fn take(&mut self, bucket: usize, align: usize) -> Option<usize> {
        // A recycled block keeps the alignment it was carved with,
        // which may be less than this request's (same bucket,
        // larger align): only reuse it when it actually satisfies
        // the layout, else bump a fresh aligned block.
        let head = self.free[bucket];
        if head != 0 && head % align == 0 {
            return pop(&mut self.free[bucket]);
        }
        let size = MIN_BLOCK << bucket;
        if let Some(at) = self.bump(size, align) {
            return Some(at);
        }
        let chunk = pop(&mut self.free[CHUNK_BUCKET])?;
        self.start_chunk(chunk);
        self.bump(size, align)
    }
}

static ARENA: LeafLock<Arena> = LeafLock::new(Arena::new());

/// Whether chunk pages are keyed `FRAME_TCB`. Set at install
/// from the frame-confinement gate (x86_64 only in effect).
static KEYING: AtomicBool = AtomicBool::new(false);
/// The last keying was refused. Maintenance then leaves the next try to
/// an allocation that needs the pages, or it would repeat it every tick.
static KEY_REFUSED: AtomicBool = AtomicBool::new(false);
static CHUNKS: AtomicUsize = AtomicUsize::new(0);
static KEYED_CHUNKS: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Arena census for boot logs / tests: chunks carved, chunks
/// actually TCB-keyed (the rest are the stated degradations:
/// confinement off, or aarch64's missing spare tag), and bytes
/// currently handed out.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TcbArenaStats {
    pub chunks: usize,
    pub keyed_chunks: usize,
    pub live_bytes: usize,
    pub keying: bool,
}

pub fn stats() -> TcbArenaStats {
    TcbArenaStats {
        chunks: CHUNKS.load(Ordering::Relaxed),
        keyed_chunks: KEYED_CHUNKS.load(Ordering::Relaxed),
        live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
        keying: KEYING.load(Ordering::Relaxed),
    }
}

/// Install the arena as the `narf_lib::tcb_arena` provider.
/// `key_pages` is the frame-confinement gate: only then may
/// pages be tagged `FRAME_TCB` (key 15 reclaimed from
/// `SCRATCH`). First install wins.
pub fn install(key_pages: bool) -> bool {
    KEYING.store(key_pages, Ordering::Release);
    let installed = narf_lib::tcb_arena::install_tcb_arena(alloc, dealloc);
    refill_reserve();
    installed
}

/// Bucket for a block of `size` bytes (already at least
/// `MIN_BLOCK`, at most `CHUNK_BYTES`), or None past the chunk.
fn bucket_for(size: usize) -> Option<usize> {
    if size > CHUNK_BYTES {
        return None;
    }
    let rounded = size.max(MIN_BLOCK).next_power_of_two();
    Some((rounded.trailing_zeros() - MIN_BLOCK.trailing_zeros()) as usize)
}

fn block_size(layout: Layout) -> usize {
    layout.size().max(layout.align()).max(MIN_BLOCK)
}

/// `1 << order` pages for the arena: taken from the frame
/// allocator, keyed `FRAME_TCB` on every alias when keying is on,
/// and the first `bytes` zeroed, all before anybody can see them.
/// None when pages or keying fail; the lib seam then falls back to
/// the shared heap for that buffer, flagged, rather than failing
/// the registration.
///
/// Runs with no arena lock held (see the module documentation).
/// The caller may hold locks of its own.
fn fresh_pages(order: u8, bytes: usize) -> Option<usize> {
    let base = crate::frame::alloc_pages(order).ok()?;
    let va = base.start_address().kernel_mut_ptr::<u8>() as usize;
    if KEYING.load(Ordering::Acquire) {
        let first = base.start_address().raw();
        // Page by page through a fixed stack batch, which allocates
        // nothing. A failure rolls its own batch back; batches keyed
        // before it stay keyed and recorded, so such a run is leaked
        // rather than reused under its key.
        let total = 1usize << order;
        let mut done = 0;
        while done < total {
            let batch = (total - done).min(crate::pageattr::FRESH_BATCH);
            let pages: [crate::frame::PhysFrame; crate::pageattr::FRESH_BATCH] =
                core::array::from_fn(|i| {
                    let page = done + i.min(batch - 1);
                    crate::frame::PhysFrame::containing(crate::PhysAddr::new(
                        first + (page * PAGE) as u64,
                    ))
                });
            // SAFETY: fresh, exclusively owned frames, leaked to
            // the arena for the kernel's lifetime (never freed, so
            // never reused under the key); every scope that touches
            // arena storage allows key 15 or runs all-allow today,
            // the same contract as the trap tables.
            let keyed = unsafe {
                crate::pageattr::key_fresh_frames(
                    &pages[..batch],
                    narf_lib::id::DomainId::FRAME_TCB.raw(),
                )
            };
            if keyed.is_err() {
                KEY_REFUSED.store(true, Ordering::Relaxed);
                // Nothing published. With no batch before this one the
                // pages go back; the keyed-page registry has them in the
                // rare case that their old key could not be restored.
                if done == 0 && crate::context::inline_reclaim_unsafe() {
                    // SAFETY: pages of this function that nothing uses.
                    unsafe { push(&mut ARENA.lock().unkeyed[order as usize], va) };
                } else if done == 0 {
                    crate::frame::free_pages(base, order);
                }
                return None;
            }
            done += batch;
        }
        KEY_REFUSED.store(false, Ordering::Relaxed);
        KEYED_CHUNKS.fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: fresh pages through the direct map, exclusively
    // owned; zero before publication so no stale bytes leak into a
    // registry.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, bytes) };
    Some(va)
}

/// A new chunk, not yet part of the arena.
fn fresh_chunk() -> Option<usize> {
    let chunk = fresh_pages(CHUNK_ORDER, CHUNK_BYTES)?;
    CHUNKS.fetch_add(1, Ordering::Relaxed);
    Some(chunk)
}

/// Keep one whole chunk ready for a registry that grows under a
/// lock, and free the pages that failed to become one there. From the
/// allocators' maintenance point, with no lock held.
pub(crate) fn refill_reserve() {
    if !narf_lib::tcb_arena::tcb_arena_installed() {
        return;
    }
    for order in 0..=MAX_ORDER {
        loop {
            let unkeyed = pop(&mut ARENA.lock().unkeyed[order as usize]);
            let Some(va) = unkeyed else { break };
            let base = crate::PhysAddr::from_kernel_ptr(va as *const u8);
            crate::frame::free_pages(crate::frame::PhysFrame::new(base), order);
        }
    }
    if KEY_REFUSED.load(Ordering::Relaxed) || ARENA.lock().free[CHUNK_BUCKET] != 0 {
        return;
    }
    if let Some(chunk) = fresh_chunk() {
        // SAFETY: a new chunk that nothing uses.
        unsafe { push(&mut ARENA.lock().free[CHUNK_BUCKET], chunk) };
    }
}

/// Dedicated run for a request past the chunk size, recycled
/// by order.
fn alloc_run(need: usize) -> Option<usize> {
    let order = need.div_ceil(PAGE).next_power_of_two().trailing_zeros() as u8;
    if order > MAX_ORDER {
        return None;
    }
    let recycled = pop(&mut ARENA.lock().runs[order as usize]);
    recycled.or_else(|| fresh_pages(order, need))
}

fn alloc_block(bucket: usize, align: usize) -> Option<usize> {
    let ready = ARENA.lock().take(bucket, align);
    if ready.is_some() {
        return ready;
    }
    let chunk = fresh_chunk()?;
    let mut arena = ARENA.lock();
    // SAFETY: a new chunk that nothing uses. Another CPU may have
    // brought one meanwhile; then this one stays on the list.
    unsafe { push(&mut arena.free[CHUNK_BUCKET], chunk) };
    arena.take(bucket, align)
}

/// Provider allocation (see `narf_lib::tcb_arena::TcbAllocFn`).
///
/// # Safety
/// Layout contract forwarded from the lib seam.
unsafe fn alloc(layout: Layout) -> *mut u8 {
    if layout.align() > PAGE {
        return core::ptr::null_mut();
    }
    let need = block_size(layout);
    let block = match bucket_for(need) {
        Some(bucket) => alloc_block(bucket, layout.align().max(MIN_BLOCK)),
        None => alloc_run(need),
    };
    let Some(at) = block else {
        return core::ptr::null_mut();
    };
    LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
    at as *mut u8
}

/// Provider deallocation: recycle into the bucket/run free
/// list. Pages are never returned to the frame allocator.
///
/// # Safety
/// `ptr` came from [`alloc`] with `layout`.
unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
    if ptr.is_null() {
        return;
    }
    let need = block_size(layout);
    LIVE_BYTES.fetch_sub(need, Ordering::Relaxed);
    let mut arena = ARENA.lock();
    let list = match bucket_for(need) {
        Some(bucket) => &mut arena.free[bucket],
        None => {
            let order = need.div_ceil(PAGE).next_power_of_two().trailing_zeros() as usize;
            match arena.runs.get_mut(order) {
                Some(list) => list,
                // Past MAX_ORDER nothing was ever handed out.
                None => return,
            }
        }
    };
    // SAFETY: caller contract; the block or run is free now and at
    // least `MIN_BLOCK` long.
    unsafe { push(list, ptr as usize) };
}

// ── In-kernel smokes ──────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Allocate whole chunks until the arena has to take new pages, and give
/// them all back. Whether it did.
#[doc(hidden)]
pub fn take_new_pages() -> bool {
    try_take_new_pages().is_ok()
}

/// [`take_new_pages`], with why it took none. However many chunks are free
/// already are taken first: a hash table that outgrew its chunk leaves one per
/// shard. They are chained through their first words, as the arena does it.
fn try_take_new_pages() -> Result<(), &'static str> {
    let layout = Layout::from_size_align(CHUNK_BYTES, MIN_BLOCK).expect("layout");
    let before = CHUNKS.load(Ordering::Relaxed);
    let mut taken = 0usize;
    let result = loop {
        // SAFETY: a valid layout; every block is given back below.
        let block = unsafe { alloc(layout) };
        if !block.is_null() {
            // SAFETY: a whole chunk that nothing else uses.
            unsafe { push(&mut taken, block as usize) };
        }
        if CHUNKS.load(Ordering::Relaxed) != before {
            break Ok(());
        }
        if block.is_null() {
            break Err(if KEY_REFUSED.load(Ordering::Relaxed) {
                "the arena's new pages did not take their key"
            } else {
                "no memory for a new chunk of the arena"
            });
        }
    };
    while let Some(block) = pop(&mut taken) {
        // SAFETY: from `alloc` with this layout, and off the chain.
        unsafe { dealloc(block as *mut u8, layout) };
    }
    result
}

/// For the smokes of the memory manager's own registries: the arena takes and
/// keys new pages while `hold`'s lock is held. A lock that the way there needs
/// as well hangs the test, and so would the registry when it grows.
pub(crate) fn grows_under<G>(hold: impl FnOnce() -> G) -> TestResult {
    if !narf_lib::tcb_arena::tcb_arena_installed() {
        return TestResult::Skip("no arena installed");
    }
    let held = hold();
    let grew = try_take_new_pages();
    drop(held);
    match grew {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// What a chunk has left when the next one starts is not lost, every block
/// keeps its alignment, and no two blocks overlap.
fn smoke_tcb_arena_reuses_the_rest_of_a_chunk() -> TestResult {
    let Some(chunk) = crate::frame::alloc_pages(CHUNK_ORDER).ok() else {
        return TestResult::Skip("no memory");
    };
    let base = chunk.start_address().kernel_mut_ptr::<u8>() as usize;
    let mut arena = Arena::new();
    arena.start_chunk(base);
    let mut verdict = TestResult::Pass;
    // 96 bytes in: the rest is not a power of two.
    let first = arena.bump(MIN_BLOCK, MIN_BLOCK);
    let second = arena.bump(MIN_BLOCK * 2, MIN_BLOCK);
    if first != Some(base) || second != Some(base + MIN_BLOCK) {
        verdict = TestResult::Fail("bump did not follow the cursor");
    }
    // As if the next chunk began: nothing of it is used here.
    arena.start_chunk(base + CHUNK_BYTES);
    let mut bytes = 0;
    let mut end = base + 3 * MIN_BLOCK;
    for (bucket, list) in arena.free.iter_mut().enumerate() {
        while let Some(at) = pop(list) {
            let size = MIN_BLOCK << bucket;
            if at % size != 0 || at != end {
                verdict = TestResult::Fail("a recycled rest is misaligned or overlaps");
            }
            end = at + size;
            bytes += size;
        }
    }
    if bytes != CHUNK_BYTES - 3 * MIN_BLOCK {
        verdict = TestResult::Fail("part of a chunk was lost");
    }
    crate::frame::free_pages(chunk, CHUNK_ORDER);
    verdict
}
kernel_test_in!(
    "memory/tcb_arena",
    smoke_tcb_arena_reuses_the_rest_of_a_chunk
);

/// A registry that grows under its own spinlock gets arena storage: from the
/// chunk that maintenance keeps ready, and past it from new pages.
fn smoke_tcb_arena_serves_a_registry_that_grows_under_its_lock() -> TestResult {
    if !narf_lib::tcb_arena::tcb_arena_installed() {
        return TestResult::Skip("no arena installed");
    }
    refill_reserve();
    if ARENA.lock().free[CHUNK_BUCKET] == 0 && !KEY_REFUSED.load(Ordering::Relaxed) {
        return TestResult::Fail("maintenance left no chunk ready");
    }
    static REGISTRY: narf_lib::sync::IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<u64>> =
        narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
    // Twice a chunk at the end, which is a run of its own.
    const ELEMENTS: u64 = (2 * CHUNK_BYTES / 8) as u64;
    let mut registry = REGISTRY.lock();
    let mut served = true;
    for i in 0..ELEMENTS {
        if registry.len() == registry.capacity() && registry.try_reserve(1).is_err() {
            served = false;
            break;
        }
        registry.push(i);
    }
    let arena = registry.is_arena_backed();
    let kept = registry.iter().copied().eq(0..registry.len() as u64);
    let old = core::mem::take(&mut *registry);
    drop(registry);
    drop(old);
    if !served {
        return TestResult::Skip("no contiguous memory for the registry");
    }
    if !arena {
        return TestResult::Fail("the registry's storage is not the arena's");
    }
    if !kept {
        return TestResult::Fail("the registry lost elements while it grew");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/tcb_arena",
    smoke_tcb_arena_serves_a_registry_that_grows_under_its_lock
);
