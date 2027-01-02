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
//! `TcbVec` ever holds is arena-backed (pre-install buffers
//! carve from the dedicated early pool this provider adopts
//! at install; there is no global-heap fallback).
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
//! direct-map alias is closed too: arena frames carve from
//! 2 MiB superchunks whose direct-map block is retyped
//! Tagged Normal before any frame is published, so the
//! untagged alias faults in scope like the window pointer.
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
//! allocator, `pageattr::key_fresh_frames`, on aarch64
//! `domain_heap::map_domain_page`, or `free_pages` takes.
//! None of theirs is held around a growth. `free_pages` is the
//! exception, as it looks up the frame's node and its cgroup
//! charge under registry locks that do grow here: under a lock,
//! pages whose keying failed wait on [`Arena::unkeyed`] for the
//! maintenance point.

use core::alloc::Layout;
#[cfg(target_arch = "aarch64")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::leaf_lock::LeafLock;
#[cfg(target_arch = "aarch64")]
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
/// The bucket of blocks that are a whole chunk.
const CHUNK_BUCKET: usize = BUCKETS - 1;
const _: () = assert!(MIN_BLOCK << CHUNK_BUCKET == CHUNK_BYTES);
/// Dedicated runs are recycled by order up to this order
/// (4 MiB, the `CapTable` 2 MiB slot ceiling rounded up).
const MAX_ORDER: u8 = 10;
const ORDERS: usize = MAX_ORDER as usize + 1;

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
    runs: [usize; ORDERS],
    /// Page runs, by order, that could not be keyed for a caller
    /// that may hold a lock. [`refill_reserve`] frees them.
    unkeyed: [usize; ORDERS],
    /// One maintenance caller is preparing a spare chunk. Demand
    /// allocations never wait for it and may still take new pages.
    refilling: bool,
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
            refilling: false,
        }
    }

    /// Claim an empty reserve before dropping the lock to allocate.
    /// Otherwise every idle CPU can start a global TLB flush for it.
    fn claim_refill(&mut self, key_refused: bool) -> bool {
        if self.refilling || self.free[CHUNK_BUCKET] != 0 || key_refused {
            return false;
        }
        self.refilling = true;
        true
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

/// Whether chunk pages are keyed `FRAME_TCB`: key 15 on x86_64,
/// tag 14 on aarch64. Set at install from the frame-confinement
/// gate and, on aarch64, from what the CPU has.
static KEYING: AtomicBool = AtomicBool::new(false);
/// Whether the adopted early pool's pages were actually
/// TCB-tagged at install (false = confinement off / no
/// backend / tagging refused; the pool is still dedicated
/// static storage, never heap, and stats say so).
static EARLY_TAGGED: AtomicBool = AtomicBool::new(false);
/// Direct-map 2 MiB blocks retyped Tagged Normal (aarch64
/// alias closure census; zero on x86_64, where the leaf key
/// is written on every alias by pageattr instead).
static ALIAS_BLOCKS: AtomicUsize = AtomicUsize::new(0);
/// The last keying was refused. Maintenance then leaves the next try to
/// an allocation that needs the pages, or it would repeat it every tick.
static KEY_REFUSED: AtomicBool = AtomicBool::new(false);
static CHUNKS: AtomicUsize = AtomicUsize::new(0);
static KEYED_CHUNKS: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static EARLY_DRAINING: AtomicBool = AtomicBool::new(false);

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
    /// Early pool adopted at install and its pages TCB-tagged.
    pub early_tagged: bool,
    /// aarch64 direct-map blocks retyped Tagged Normal.
    pub alias_blocks: usize,
}

pub fn stats() -> TcbArenaStats {
    TcbArenaStats {
        chunks: CHUNKS.load(Ordering::Relaxed),
        keyed_chunks: KEYED_CHUNKS.load(Ordering::Relaxed),
        live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
        keying: KEYING.load(Ordering::Relaxed),
        early_tagged: EARLY_TAGGED.load(Ordering::Relaxed),
        alias_blocks: ALIAS_BLOCKS.load(Ordering::Relaxed),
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
    // Adopt the early pool before opening the provider:
    // tag its pages first, so a recycled pool block is
    // TCB-tagged from first reuse, then install (which drains
    // the pool free lists into the arena and closes early
    // allocation), then carve the pool remainder as chunk
    // space. Install runs at boot quiescence (frame, after
    // the MMU handoff, before domain dispatch), so tagging
    // live early allocations cannot race a domain scope.
    if key_pages {
        EARLY_TAGGED.store(tag_early_pool(), Ordering::Release);
    }
    // Seed the live-byte census with adopted early allocations
    // and mark the free-list drain inside install: drained
    // blocks were never counted, so their recycle must not
    // subtract (install quiescence makes the flag race-free).
    LIVE_BYTES.fetch_add(
        narf_lib::tcb_arena::early_pool_live_bytes(),
        Ordering::Relaxed,
    );
    EARLY_DRAINING.store(true, Ordering::Release);
    let installed = narf_lib::tcb_arena::install_tcb_arena(alloc, dealloc);
    EARLY_DRAINING.store(false, Ordering::Release);
    if !installed {
        LIVE_BYTES.fetch_sub(
            narf_lib::tcb_arena::early_pool_live_bytes(),
            Ordering::Relaxed,
        );
    }
    if installed {
        adopt_early_remainder();
        refill_reserve();
    }
    installed
}

/// Tag the early pool's pages `FRAME_TCB`. x86_64: leaf key
/// 15 on every alias via pageattr (the pool is dedicated
/// pages). aarch64: retype its 2 MiB image blocks Tagged
/// Normal and store tag 14 on every granule; handed-out
/// pointers already carry tag 14, so they become the checked
/// path and the untagged image alias faults in scope.
fn tag_early_pool() -> bool {
    let (base, bytes, _used) = narf_lib::tcb_arena::early_pool_range();
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: dedicated static pool pages, leaked to the
        // arena for the kernel's lifetime; every scope that
        // touches pool storage allows key 15 or runs all-allow,
        // the arena-chunk contract.
        unsafe {
            crate::pageattr::set_va_range_protection_key(
                base,
                bytes,
                narf_lib::id::DomainId::FRAME_TCB.raw(),
            )
            .is_ok()
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
            return false;
        };
        let mut at = base & !(0xFu64 << 56);
        let end = at + bytes;
        while at < end {
            // SAFETY: the pool is 2 MiB aligned and a whole
            // number of blocks, exclusively arena-owned; boot
            // quiescence per `install`.
            if !unsafe {
                crate::aarch64::paging::retag_block_2mb_tagged(root, crate::VirtAddr::new(at))
            } {
                return false;
            }
            ALIAS_BLOCKS.fetch_add(1, Ordering::Relaxed);
            at += 1 << 21;
        }
        // Store tag 14 on every granule through the tagged
        // pointer shape owners already hold.
        let tagged = narf_arch::aarch64::mte::with_tag(base & !(0xFu64 << 56), TCB_TAG);
        let mut off = 0u64;
        while off < bytes {
            // SAFETY: inside the pool just retyped Tagged
            // Normal; 16-byte granule steps.
            unsafe { narf_arch::aarch64::mte::stg((tagged + off) as *mut u8) };
            off += 16;
        }
        true
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = (base, bytes);
        false
    }
}

/// Carve the early pool's unclaimed remainder as the arena's
/// first chunk space. The cursor is stable now (install
/// closed early allocation; a racing claim retires its span
/// instead of handing it out, and that span simply becomes
/// chunk bytes). On aarch64 the chunk pointer carries tag 14
/// like every arena pointer.
fn adopt_early_remainder() {
    let (base, bytes, used) = narf_lib::tcb_arena::early_pool_range();
    if used >= bytes {
        return;
    }
    let mut arena = ARENA.lock();
    if arena.chunk_end != 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    let base = narf_arch::aarch64::mte::with_tag(base & !(0xFu64 << 56), TCB_TAG);
    arena.cursor = (base + used) as usize;
    arena.chunk_end = (base + bytes) as usize;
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

/// Current aarch64 superchunk: physical base of the 2 MiB
/// block whose direct-map descriptor was retyped Tagged
/// Normal, and the next uncarved page index in it
/// (512 = exhausted / none). Its own lock, so window mapping
/// still runs without the arena lock; the lock is held only
/// to claim frames (and, once per superchunk, to retype).
#[cfg(target_arch = "aarch64")]
static SUPERCHUNK: IrqSafeSpinLock<(u64, usize)> = IrqSafeSpinLock::new((0, 512));

/// Claim `pages` fresh frames for the TCB window from a
/// retyped 2 MiB superchunk (alias closure, module header).
/// A request past one superchunk gets a fresh aligned run
/// with every block retyped the same way. Failure leaks the
/// frames: alias state is not the plain Normal the frame
/// allocator expects back.
#[cfg(target_arch = "aarch64")]
fn claim_window_frames(pages: usize) -> Option<u64> {
    if pages > 512 {
        let order = pages.next_power_of_two().trailing_zeros() as u8;
        let base = crate::frame::alloc_pages(order).ok()?;
        let phys = base.start_address().raw();
        if phys & ((1 << 21) - 1) != 0 || !retag_direct_blocks(phys, pages) {
            return None;
        }
        return Some(phys);
    }
    let mut superchunk = SUPERCHUNK.lock();
    if superchunk.1 + pages > 512 {
        let base = crate::frame::alloc_pages(9).ok()?;
        let phys = base.start_address().raw();
        if phys & ((1 << 21) - 1) != 0 || !retag_direct_blocks(phys, 512) {
            return None;
        }
        *superchunk = (phys, 0);
    }
    let phys = superchunk.0 + (superchunk.1 * PAGE) as u64;
    superchunk.1 += pages;
    Some(phys)
}

/// `1 << order` fresh pages in the aarch64 TCB window, Tagged
/// Normal with [`TCB_TAG`] on every granule, the first `bytes`
/// zeroed: the tagged address of the first one.
///
/// The window has a cursor of its own and no address of it is used
/// again, so a run that is mapped in part is leaked by the caller
/// rather than freed under its tag.
#[cfg(target_arch = "aarch64")]
fn map_window_pages(frames_phys: u64, order: u8) -> Result<usize, usize> {
    let len = (PAGE as u64) << order;
    let window = WINDOW_NEXT
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(len).filter(|end| *end <= TCB_END)
        })
        .map_err(|_| 0usize)?;
    for page in 0..1usize << order {
        let offset = (page * PAGE) as u64;
        let frame = crate::frame::PhysFrame::containing(crate::PhysAddr::new(frames_phys + offset));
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
            return Err(page);
        }
    }
    Ok(narf_arch::aarch64::mte::with_tag(window, TCB_TAG) as usize)
}

/// The pages at `base` could not be keyed, and none of them carries
/// the key: back to the frame allocator, at once or from the
/// maintenance point.
fn give_back(base: crate::frame::PhysFrame, order: u8) {
    if crate::context::inline_reclaim_unsafe() {
        let va = base.start_address().kernel_mut_ptr::<u8>() as usize;
        // SAFETY: fresh pages of the caller that nothing uses.
        unsafe { push(&mut ARENA.lock().unkeyed[order as usize], va) };
    } else {
        crate::frame::free_pages(base, order);
    }
}

/// Retype the direct-map 2 MiB blocks covering `pages` frames
/// at `phys` to Tagged Normal. Whole blocks only: callers
/// pass superchunk-aligned extents they exclusively own.
#[cfg(target_arch = "aarch64")]
fn retag_direct_blocks(phys: u64, pages: usize) -> bool {
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return false;
    };
    let bytes = (pages * PAGE) as u64;
    let mut at = phys & !((1u64 << 21) - 1);
    let end = phys + bytes;
    while at < end {
        let direct_va = crate::PhysAddr::new(at).kernel_mut_ptr::<u8>() as u64;
        // SAFETY: superchunk extent exclusively arena-owned,
        // nothing published into it yet (superchunk claim).
        if !unsafe {
            crate::aarch64::paging::retag_block_2mb_tagged(root, crate::VirtAddr::new(direct_va))
        } {
            return false;
        }
        ALIAS_BLOCKS.fetch_add(1, Ordering::Relaxed);
        at += 1 << 21;
    }
    true
}

/// `1 << order` pages for the arena: taken from the frame
/// allocator, keyed `FRAME_TCB` on every alias when keying is on,
/// and the first `bytes` zeroed, all before anybody can see them.
/// None when pages or keying fail; the allocation then fails
/// rather than spilling to a caller-keyed heap.
///
/// Runs with no arena lock held (see the module documentation).
/// The caller may hold locks of its own.
fn fresh_pages(order: u8, bytes: usize) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    if KEYING.load(Ordering::Acquire) {
        // Frames from a retyped superchunk (alias closure); a
        // mapping failure leaks them, never a heap fallback.
        let frames_phys = claim_window_frames(1usize << order)?;
        let mapped = map_window_pages(frames_phys, order);
        KEY_REFUSED.store(mapped.is_err(), Ordering::Relaxed);
        return match mapped {
            Ok(va) => {
                // SAFETY: as below. Stores through the tagged pointer
                // keep the tags of the granules.
                unsafe { core::ptr::write_bytes(va as *mut u8, 0, bytes) };
                KEYED_CHUNKS.fetch_add(1, Ordering::Relaxed);
                Some(va)
            }
            Err(_) => None,
        };
    }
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
                if done == 0 {
                    give_back(base, order);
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
    // Detach the lists in a single visit, even if another CPU claimed
    // the spare. Producers can queue more pages while we free this batch.
    let (mut unkeyed, refill) = {
        let mut arena = ARENA.lock();
        let refill = arena.claim_refill(KEY_REFUSED.load(Ordering::Relaxed));
        if !refill && arena.unkeyed.iter().all(|&head| head == 0) {
            return;
        }
        (core::mem::take(&mut arena.unkeyed), refill)
    };
    for (order, head) in unkeyed.iter_mut().enumerate() {
        while let Some(va) = pop(head) {
            let base = crate::PhysAddr::from_kernel_ptr(va as *const u8);
            crate::frame::free_pages(crate::frame::PhysFrame::new(base), order as u8);
        }
    }
    if !refill {
        return;
    }
    let chunk = fresh_chunk();
    let mut arena = ARENA.lock();
    arena.refilling = false;
    if let Some(chunk) = chunk {
        // SAFETY: a new chunk that nothing uses.
        unsafe { push(&mut arena.free[CHUNK_BUCKET], chunk) };
    }
}

#[test]
fn only_one_maintenance_caller_claims_an_empty_reserve() {
    let mut arena = Arena::new();
    assert!(!arena.claim_refill(true));
    assert!(arena.claim_refill(false));
    assert!(!arena.claim_refill(false));
    // A failed allocation must allow another tick to try.
    arena.refilling = false;
    assert!(arena.claim_refill(false));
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
    if !EARLY_DRAINING.load(Ordering::Acquire) {
        LIVE_BYTES.fetch_sub(need, Ordering::Relaxed);
    }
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
        // Arena storage has two legitimate homes: the TCB window,
        // and the adopted early pool, whose remainder the provider
        // carves as chunk space at install (tagged the same way).
        // Which one serves this buffer depends on how much of the
        // pool earlier allocations consumed, which varies by
        // config; either is arena-owned and tag-14.
        let (pool_base, pool_bytes, _) = narf_lib::tcb_arena::early_pool_range();
        let in_pool = (pool_base..pool_base + pool_bytes).contains(&canon);
        if !in_pool && !(TCB_BASE..TCB_END).contains(&canon) {
            return TestResult::Fail("aarch64 arena pointer outside TCB window");
        }
    }
    let (total, live, at_install) = narf_lib::tcb_arena::early_pool_stats();
    if live > total || at_install > total {
        return TestResult::Fail("early-pool census inconsistent");
    }
    if !narf_lib::tcb_arena::early_pool_adopted() {
        return TestResult::Fail("early pool not adopted at install");
    }
    if stats.keying && !stats.early_tagged {
        return TestResult::Fail("keying on but early pool not TCB-tagged");
    }
    #[cfg(target_arch = "aarch64")]
    if stats.keying && stats.alias_blocks == 0 {
        return TestResult::Fail("keying on but no direct-map alias block retyped");
    }
    TestResult::Pass
}
kernel_test_in!("memory/tcb_arena", smoke_tcb_arena_keying_state);

/// Blocks and runs that are handed out together do not overlap, keep what was
/// written to them and, on aarch64 with keying on, carry the tag.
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
kernel_test_in!("memory/tcb_arena", smoke_tcb_arena_new_pages_do_not_overlap);
