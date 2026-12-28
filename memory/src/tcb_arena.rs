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
//! requests get dedicated page runs recycled by order. One
//! lock, cold paths only (registration, table growth) — the
//! read paths these structures serve never allocate. The
//! keying registry in `pageattr` is a fixed static table, so
//! keying a chunk from inside a domain allocates nothing that
//! could recurse into this lock or key itself to the caller.

use core::alloc::Layout;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

const PAGE: usize = 4096;
/// Chunk order: 16 pages = 64 KiB per bump chunk.
const CHUNK_ORDER: u8 = 4;
const CHUNK_BYTES: usize = PAGE << CHUNK_ORDER;
/// Smallest free-list bucket; also the minimum block, so a
/// freed block always holds the intrusive next pointer.
const MIN_BLOCK: usize = 32;
/// Buckets for 32 B ..= 64 KiB.
const BUCKETS: usize = 12;
/// Dedicated runs are recycled by order up to this order
/// (4 MiB, the `CapTable` 2 MiB slot ceiling rounded up).
const MAX_ORDER: u8 = 10;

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
    runs: [usize; (MAX_ORDER + 1) as usize],
}

static ARENA: IrqSafeSpinLock<Arena> = IrqSafeSpinLock::new(Arena {
    cursor: 0,
    chunk_end: 0,
    free: [0; BUCKETS],
    runs: [0; (MAX_ORDER + 1) as usize],
});

/// Whether chunk pages are keyed `FRAME_TCB`. Set at install
/// from the frame-confinement gate (x86_64 only in effect).
static KEYING: AtomicBool = AtomicBool::new(false);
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
    narf_lib::tcb_arena::install_tcb_arena(alloc, dealloc)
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

/// Carve a fresh chunk: allocate pages, key them `FRAME_TCB`
/// on every alias when keying is on, zero them, and only then
/// publish to the bump cursor. Returns false (allocating
/// nothing the caller can observe) when pages or keying fail;
/// the lib seam then falls back to the global heap for that
/// buffer, flagged, rather than failing the registration.
///
/// Called with the arena lock held. Keying allocates nothing
/// (`pageattr::key_fresh_frames`: a static registry, and page
/// numbers on the stack), so there is no recursion into this
/// lock; the frame allocator and CPA path are the same ones
/// trap-table tagging already runs under.
fn carve_chunk(arena: &mut Arena) -> bool {
    let Ok(base) = crate::frame::alloc_pages(CHUNK_ORDER) else {
        return false;
    };
    if KEYING.load(Ordering::Acquire) {
        let mut pages =
            [crate::frame::PhysFrame::containing(crate::PhysAddr::new(0)); 1 << CHUNK_ORDER];
        for (i, page) in pages.iter_mut().enumerate() {
            *page = crate::frame::PhysFrame::containing(crate::PhysAddr::new(
                base.start_address().raw() + (i * PAGE) as u64,
            ));
        }
        // SAFETY: fresh, exclusively owned frames, leaked to
        // the arena for the kernel's lifetime (never freed, so
        // never reused under the key); every scope that touches
        // arena storage allows key 15 or runs all-allow today,
        // the same contract as the trap tables.
        if unsafe {
            crate::pageattr::key_fresh_frames(&pages, narf_lib::id::DomainId::FRAME_TCB.raw())
        }
        .is_err()
        {
            // Nothing published, nothing keyed (pageattr rolls
            // back): the frames are ordinary again.
            crate::frame::free_pages(base, CHUNK_ORDER);
            return false;
        }
        KEYED_CHUNKS.fetch_add(1, Ordering::Relaxed);
    }
    let va = base.start_address().kernel_mut_ptr::<u8>() as usize;
    // SAFETY: fresh frames through the direct map, exclusively
    // owned; zero before publication so no stale bytes (and no
    // stale free-list links) leak into a registry.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, CHUNK_BYTES) };
    arena.cursor = va;
    arena.chunk_end = va + CHUNK_BYTES;
    CHUNKS.fetch_add(1, Ordering::Relaxed);
    true
}

/// Dedicated run for a request past the chunk size, recycled
/// by order. Arena lock held.
fn alloc_run(arena: &mut Arena, layout: Layout) -> *mut u8 {
    let need = block_size(layout);
    let pages = need.div_ceil(PAGE);
    let order = pages.next_power_of_two().trailing_zeros() as u8;
    if order > MAX_ORDER {
        return core::ptr::null_mut();
    }
    let head = arena.runs[order as usize];
    if head != 0 {
        // SAFETY: recycled run; first word is the next pointer
        // written by `dealloc`.
        arena.runs[order as usize] = unsafe { *(head as *const usize) };
        LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
        return head as *mut u8;
    }
    let Ok(base) = crate::frame::alloc_pages(order) else {
        return core::ptr::null_mut();
    };
    if KEYING.load(Ordering::Acquire) {
        // Key page by page through a fixed stack batch: a run
        // is at most 2^MAX_ORDER pages and the registry is
        // static, so this allocates nothing. Any failure rolls
        // the whole run back via pageattr's own rollback per
        // batch; batches already keyed stay keyed and recorded,
        // so the run is leaked rather than freed under its key.
        let total = 1usize << order;
        let mut done = 0;
        while done < total {
            let batch = (total - done).min(crate::pageattr::FRESH_BATCH);
            let mut pages = [crate::frame::PhysFrame::containing(crate::PhysAddr::new(0));
                crate::pageattr::FRESH_BATCH];
            for (i, page) in pages.iter_mut().take(batch).enumerate() {
                *page = crate::frame::PhysFrame::containing(crate::PhysAddr::new(
                    base.start_address().raw() + ((done + i) * PAGE) as u64,
                ));
            }
            // SAFETY: as `carve_chunk`.
            if unsafe {
                crate::pageattr::key_fresh_frames(
                    &pages[..batch],
                    narf_lib::id::DomainId::FRAME_TCB.raw(),
                )
            }
            .is_err()
            {
                if done == 0 {
                    crate::frame::free_pages(base, order);
                }
                // else: partially keyed run leaks (recorded in
                // pageattr, never reused) and the allocation
                // fails over to the flagged global fallback.
                return core::ptr::null_mut();
            }
            done += batch;
        }
        KEYED_CHUNKS.fetch_add(1, Ordering::Relaxed);
    }
    let va = base.start_address().kernel_mut_ptr::<u8>();
    // SAFETY: fresh run, exclusively owned; zero the requested
    // span before publication.
    unsafe { core::ptr::write_bytes(va, 0, need) };
    LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
    va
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
    let Some(bucket) = bucket_for(need) else {
        let mut arena = ARENA.lock();
        return alloc_run(&mut arena, layout);
    };
    let size = MIN_BLOCK << bucket;
    let mut arena = ARENA.lock();
    let head = arena.free[bucket];
    // A recycled block keeps the alignment it was carved with,
    // which may be less than this request's (same bucket,
    // larger align): only reuse it when it actually satisfies
    // the layout, else bump a fresh aligned block.
    if head != 0 && head % layout.align().max(MIN_BLOCK) == 0 {
        // SAFETY: freed block of this bucket; first word is
        // the next pointer written by `dealloc`.
        arena.free[bucket] = unsafe { *(head as *const usize) };
        LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
        return head as *mut u8;
    }
    // Bump: align the cursor (chunk base is page-aligned and
    // block sizes are powers of two, so alignment past the
    // block size only matters for align > size requests).
    let align = layout.align().max(MIN_BLOCK);
    let mut at = arena.cursor.next_multiple_of(align);
    if at + size > arena.chunk_end {
        if !carve_chunk(&mut arena) {
            return core::ptr::null_mut();
        }
        at = arena.cursor.next_multiple_of(align);
        debug_assert!(at + size <= arena.chunk_end);
    }
    arena.cursor = at + size;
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
    match bucket_for(need) {
        Some(bucket) => {
            // SAFETY: caller contract; block is at least
            // MIN_BLOCK, so the link word fits.
            unsafe { *(ptr as *mut usize) = arena.free[bucket] };
            arena.free[bucket] = ptr as usize;
        }
        None => {
            let order = need.div_ceil(PAGE).next_power_of_two().trailing_zeros() as u8;
            if order <= MAX_ORDER {
                // SAFETY: caller contract; run is page-sized.
                unsafe { *(ptr as *mut usize) = arena.runs[order as usize] };
                arena.runs[order as usize] = ptr as usize;
            }
            // Past MAX_ORDER nothing was ever handed out.
        }
    }
}
