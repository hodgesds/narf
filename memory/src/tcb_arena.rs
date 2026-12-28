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
//! TCB-keyed. On aarch64 the same reclaim partitions the tag
//! space: domains 1..=15 map to MTE tags 0..=14 and FRAME is
//! the untagged value 15, so confinement reclaims tag 14
//! (SCRATCH's) for the TCB. Arena pages then live in a
//! dedicated window ([`TCB_L0_SLOT`]) mapped Tagged Normal
//! with tag 14 on every granule, and handed-out pointers
//! carry tag 14 — an untagged or foreign-tagged pointer
//! faults inside a domain scope (TCF Sync), and GCR exclusion
//! stops a scope minting tag 14 with IRG. Without confinement
//! or MTE the pages stay untagged dedicated pages, reachable
//! like FRAME and never tagged to a registering domain. Both
//! degradations are stated, not silent: see [`stats`]. The
//! direct-map alias of an arena frame stays Normal memory
//! (the same alias shape as the per-domain slab windows);
//! the window pointer is the checked path.
//!
//! Allocation shape: 64 KiB chunks served by a bump cursor
//! plus power-of-two free lists (32 B..=64 KiB); larger
//! requests get dedicated page runs recycled by order. One
//! lock, cold paths only (registration, table growth) — the
//! read paths these structures serve never allocate. Pages of
//! the aarch64 window are taken, mapped, tagged and zeroed
//! before the lock is taken. The
//! keying registry in `pageattr` is a fixed static table, so
//! keying a chunk from inside a domain allocates nothing that
//! could recurse into this lock or key itself to the caller.

use core::alloc::Layout;
#[cfg(target_arch = "aarch64")]
use core::sync::atomic::AtomicU64;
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

/// Top-level slot of the aarch64 TCB arena window (next after
/// the per-domain slab slot 280 and BPF map store slot 281). Reserved by
/// `bpf_text::reserve_kernel_slots` before any mapping.
pub const TCB_L0_SLOT: usize = 282;
/// Base VA of the aarch64 TCB arena window.
pub const TCB_BASE: u64 = 0xFFFF_8D00_0000_0000;
const _: () = assert!(
    ((TCB_BASE >> 39) & 0x1FF) as usize == TCB_L0_SLOT,
    "TCB_BASE does not decode to TCB_L0_SLOT"
);
/// End of the window: its slot, 512 GiB.
#[cfg(target_arch = "aarch64")]
const TCB_END: u64 = TCB_BASE + (1 << 39);
/// MTE tag of TCB arena granules on aarch64: domain 15
/// (`FRAME_TCB`, reclaiming `SCRATCH` under confinement) maps
/// to tag 14 (`domain_tag` in arch).
#[cfg(target_arch = "aarch64")]
const TCB_TAG: u8 = 14;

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

/// Whether chunk pages are keyed `FRAME_TCB`: key 15 on x86_64,
/// tag 14 on aarch64. Set at install from the frame-confinement
/// gate and, on aarch64, from what the CPU has.
static KEYING: AtomicBool = AtomicBool::new(false);
static CHUNKS: AtomicUsize = AtomicUsize::new(0);
static KEYED_CHUNKS: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Arena census for boot logs / tests: chunks carved, chunks
/// actually TCB-keyed (the rest are the stated degradations:
/// confinement off, or an aarch64 CPU without MTE), and bytes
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
/// pages be tagged `FRAME_TCB` (key 15, or tag 14, reclaimed
/// from `SCRATCH`). First install wins.
pub fn install(key_pages: bool) -> bool {
    // Keying also needs a backend that can key: MTE on
    // aarch64 (STG on a CPU without it would fault), PKS
    // keying on x86_64 is a PTE field and always writable.
    #[cfg(target_arch = "aarch64")]
    let key_pages = key_pages && narf_arch::aarch64::mte::supported();
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let key_pages = false;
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

/// Next unmapped address of the aarch64 TCB window.
#[cfg(target_arch = "aarch64")]
static WINDOW_NEXT: AtomicU64 = AtomicU64::new(TCB_BASE);

/// `1 << order` fresh pages in the aarch64 TCB window, Tagged
/// Normal with [`TCB_TAG`] on every granule, the first `bytes`
/// zeroed: the tagged address of the first one.
///
/// Runs with no arena lock held: the window has a cursor of its
/// own, and nobody sees the pages before they are handed over.
/// Addresses are never used again, so a run whose mapping fails
/// after its first page is leaked rather than freed under its tag.
#[cfg(target_arch = "aarch64")]
fn map_window_pages(order: u8, bytes: usize) -> Option<usize> {
    let base = crate::frame::alloc_pages(order).ok()?;
    let len = (PAGE as u64) << order;
    let claimed = WINDOW_NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
        next.checked_add(len).filter(|end| *end <= TCB_END)
    });
    let Ok(window) = claimed else {
        crate::frame::free_pages(base, order);
        return None;
    };
    for offset in (0..len).step_by(PAGE) {
        let frame = crate::frame::PhysFrame::containing(crate::PhysAddr::new(
            base.start_address().raw() + offset,
        ));
        // SAFETY: an address of the window that only this call has,
        // and a fresh frame that nothing else uses.
        let mapped = unsafe {
            crate::domain_heap::map_domain_page(
                window + offset,
                crate::domain_heap::Protection::Key(TCB_TAG),
                frame,
            )
        };
        if !mapped {
            if offset == 0 {
                crate::frame::free_pages(base, order);
            }
            return None;
        }
    }
    let at = narf_arch::aarch64::mte::with_tag(window, TCB_TAG) as usize;
    // SAFETY: pages just mapped that nothing else uses. Stores
    // through the tagged pointer keep the granules' tags.
    unsafe { core::ptr::write_bytes(at as *mut u8, 0, bytes) };
    KEYED_CHUNKS.fetch_add(1, Ordering::Relaxed);
    Some(at)
}

/// The first `size` bytes of a new chunk in the window. The chunk
/// becomes the current one unless another CPU has brought one with
/// more room meanwhile.
#[cfg(target_arch = "aarch64")]
fn window_block(size: usize) -> *mut u8 {
    let Some(chunk) = map_window_pages(CHUNK_ORDER, CHUNK_BYTES) else {
        return core::ptr::null_mut();
    };
    CHUNKS.fetch_add(1, Ordering::Relaxed);
    let mut arena = ARENA.lock();
    if arena.chunk_end - arena.cursor < CHUNK_BYTES - size {
        arena.cursor = chunk + size;
        arena.chunk_end = chunk + CHUNK_BYTES;
    }
    chunk as *mut u8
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
/// by order.
fn alloc_run(layout: Layout) -> *mut u8 {
    let need = block_size(layout);
    let pages = need.div_ceil(PAGE);
    let order = pages.next_power_of_two().trailing_zeros() as u8;
    if order > MAX_ORDER {
        return core::ptr::null_mut();
    }
    let mut arena = ARENA.lock();
    let head = arena.runs[order as usize];
    if head != 0 {
        // SAFETY: recycled run; first word is the next pointer
        // written by `dealloc`.
        arena.runs[order as usize] = unsafe { *(head as *const usize) };
        LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
        return head as *mut u8;
    }
    #[cfg(target_arch = "aarch64")]
    if KEYING.load(Ordering::Acquire) {
        drop(arena);
        let Some(run) = map_window_pages(order, need) else {
            return core::ptr::null_mut();
        };
        LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
        return run as *mut u8;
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
        return alloc_run(layout);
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
        #[cfg(target_arch = "aarch64")]
        if KEYING.load(Ordering::Acquire) {
            drop(arena);
            let block = window_block(size);
            if !block.is_null() {
                LIVE_BYTES.fetch_add(need, Ordering::Relaxed);
            }
            return block;
        }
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

#[cfg(feature = "kernel-test")]
use narf_kernel_test::{kernel_test_in, TestResult};

#[cfg(feature = "kernel-test")]
fn smoke_tcb_arena_keying_state() -> TestResult {
    // The arena's stated state must match the machine: with
    // keying on, a fresh registry buffer is arena-backed and
    // at least one chunk is keyed/tagged (x86_64 leaf key 15,
    // aarch64 tag-14 window pointer); with keying off
    // (confinement off / no MTE) buffers are still arena
    // dedicated pages, never caller-keyed, and the stats say
    // so instead of claiming keying.
    let mut v: narf_lib::tcb_arena::TcbVec<u64> = narf_lib::tcb_arena::TcbVec::new();
    for i in 0..1024u64 {
        v.push(i);
    }
    if v[1023] != 1023 || !v.is_arena_backed() {
        return TestResult::Fail("tcb arena buffer not arena-backed");
    }
    let stats = stats();
    if stats.chunks == 0 || stats.live_bytes == 0 {
        return TestResult::Fail("tcb arena stats empty after allocation");
    }
    if stats.keying && stats.keyed_chunks == 0 {
        return TestResult::Fail("keying on but no keyed chunk");
    }
    #[cfg(target_arch = "aarch64")]
    if stats.keying {
        let ptr = v.as_ptr() as u64;
        if narf_arch::aarch64::mte::tag_of(ptr) != TCB_TAG {
            return TestResult::Fail("aarch64 arena pointer not tag 14");
        }
        let canon = narf_arch::aarch64::mte::with_tag(ptr, 0xF);
        if !(TCB_BASE..TCB_END).contains(&canon) {
            return TestResult::Fail("aarch64 arena pointer outside TCB window");
        }
    }
    let (total, live, _at_install) = narf_lib::tcb_arena::fallback_stats();
    if live > total {
        return TestResult::Fail("fallback census live exceeds total");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("memory/tcb_arena", smoke_tcb_arena_keying_state);

/// Blocks and runs that are handed out together do not overlap, keep what was
/// written to them and, on aarch64 with keying on, carry the tag.
#[cfg(feature = "kernel-test")]
fn smoke_tcb_arena_new_pages_do_not_overlap() -> TestResult {
    if !narf_lib::tcb_arena::tcb_arena_installed() {
        return TestResult::Skip("no arena installed");
    }
    // Whole chunks, which the current one cannot serve once it is begun, and
    // runs past a chunk's size.
    let sizes = [
        MIN_BLOCK,
        CHUNK_BYTES,
        CHUNK_BYTES,
        2 * CHUNK_BYTES,
        3 * PAGE + 1,
    ];
    let mut blocks = [(core::ptr::null_mut::<u8>(), 0usize); 2 * 5];
    let mut verdict = TestResult::Pass;
    for (i, block) in blocks.iter_mut().enumerate() {
        let size = sizes[i % sizes.len()];
        let layout = Layout::from_size_align(size, MIN_BLOCK).expect("layout");
        // SAFETY: a valid layout; every block is given back below.
        *block = (unsafe { alloc(layout) }, size);
        if block.0.is_null() {
            verdict = TestResult::Skip("no contiguous memory for the arena");
            break;
        }
        #[cfg(target_arch = "aarch64")]
        if KEYING.load(Ordering::Acquire)
            && narf_arch::aarch64::mte::tag_of(block.0 as u64) != TCB_TAG
        {
            verdict = TestResult::Fail("a block of the arena has not its tag");
        }
        // SAFETY: `size` bytes that only this test has.
        unsafe { core::ptr::write_bytes(block.0, i as u8 + 1, size) };
    }
    for (i, &(at, size)) in blocks.iter().enumerate() {
        if at.is_null() {
            continue;
        }
        // SAFETY: as above, written by the loop before.
        let bytes = unsafe { core::slice::from_raw_parts(at, size) };
        if bytes.iter().any(|&byte| byte != i as u8 + 1) {
            verdict = TestResult::Fail("two blocks of the arena overlap");
        }
        let layout = Layout::from_size_align(size, MIN_BLOCK).expect("layout");
        // SAFETY: from `alloc` with this layout, given back once.
        unsafe { dealloc(at, layout) };
    }
    verdict
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("memory/tcb_arena", smoke_tcb_arena_new_pages_do_not_overlap);
