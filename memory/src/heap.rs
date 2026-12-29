// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Hybrid bootstrap-bump + slab global allocator.
//!
//! Two-phase global allocation:
//!
//! 1. **Bootstrap phase** (from `_start_rust` until the buddy is
//!    seeded by `init_from_map`). Allocations come from a small
//!    static bump arena in `.bss` — single-page tables, capability
//!    bookkeeping, and other very-early kernel objects fit easily
//!    in a few MiB.
//! 2. **Slab phase** (after `promote_to_slab()` is called).
//!    Allocations route to `crate::slab` (per-CPU magazines + central
//!    size-class free lists), which is in turn backed by the buddy.
//!
//! Promotion is one-way: once we're on the slab, we don't fall back.
//! `dealloc` checks the pointer's address: if it's inside the
//! bootstrap arena, it's a bump-era allocation that we can't reclaim
//! (typical bump semantics); otherwise it's a slab object and gets
//! freed properly.
//!
//! ## Wave-B pluggability
//!
//! `BumpAllocator` is still the workspace's `#[global_allocator]`
//! type — its identity is load-bearing for downstream
//! `static GLOBAL_ALLOC: BumpAllocator = BumpAllocator;` declarations
//! (notably `frame::bare_main`). Its `GlobalAlloc::alloc` /
//! `dealloc` body no longer branches on `SLAB_LIVE` directly;
//! instead it dispatches through `heap_backend::current_backend()`,
//! the seam introduced in `memory/src/heap_backend.rs`. The two
//! shipped backends (`BumpBackend`, `SlabBackend`) wrap the same
//! `HEAP` bump arena + `crate::slab` they used to inline. The
//! `bump_alloc` shim below is the canonical entry point those
//! backends call into; the `in_bootstrap` predicate is what makes
//! cross-backend `dealloc` (slab routing past a stranded bump
//! pointer) still safe.
//!
//! See `memory/specification/heap-migration.md` for the full plan.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::heap_backend::{
    self, current_backend, install_default_if_unset, HeapBackend, SLAB_BACKEND,
};

/// Bootstrap arena size. Has to cover every allocation up to the
/// point `promote_to_slab()` is called. Pre-promotion includes
/// ACPI table parse, MADT/SRAT/HMAT topology, NUMA rebalance,
/// and per-zone buddy capacity reservation. Empirically ~2 MiB
/// on a 16 GiB / 16-node system; 8 MiB worked through QEMU but
/// real-HW laptops with denser device trees (dozens of PCI nodes,
/// AML namespace nodes per platform device, multiple I2C / GPIO
/// controllers + their HID children) blow past it before the slab
/// comes up. 16 MiB gives ~8× headroom over the QEMU steady state
/// while still costing only 16 MiB of `.bss` on a kernel that's
/// already 50+ MiB.
pub const BOOTSTRAP_CAPACITY: usize = 12 << 20;

/// Byte storage for the bootstrap bump arena. Lives in `.bss`, wherever the
/// linker puts it: `bump_alloc` aligns addresses, not offsets into it.
#[repr(C, align(16))]
struct HeapBacking(UnsafeCell<[u8; BOOTSTRAP_CAPACITY]>);
// SAFETY: the cell is only ever reached through the `OFFSET` CAS
// reservation in `bump_alloc` (each caller owns the byte range it
// reserved) and the address-only `in_bootstrap` predicate; no
// reference to the array is ever formed.
unsafe impl Sync for HeapBacking {}

static HEAP: HeapBacking = HeapBacking(UnsafeCell::new([0; BOOTSTRAP_CAPACITY]));
static OFFSET: AtomicUsize = AtomicUsize::new(0);

/// Promote the global allocator from bootstrap-bump to slab. Call
/// exactly once, after `init_from_map` has populated the buddy.
/// Allocations made before this point stay in the bootstrap arena
/// (and stay leaked, per bump semantics); allocations after route
/// to the slab.
///
/// Implementation: installs `&SLAB_BACKEND` into the heap-backend
/// slot, replacing whatever was there (typically `&BUMP_BACKEND`
/// planted lazily on first allocation). The bump arena's
/// `in_bootstrap` predicate ensures stranded bump pointers still
/// land on the no-op `dealloc` path even after the slab is the
/// active backend.
pub fn promote_to_slab() {
    // The cap-gated install surface (`install_heap_backend`) is the
    // public path; this internal route exists because `promote_to_slab`
    // is the canonical, kernel-internal promotion point and existed
    // before the trait seam. `install_uncapped` is crate-private to
    // ensure no external code can side-step the cap check.
    heap_backend::install_uncapped(&SLAB_BACKEND);
}

/// The hybrid global allocator. Pre-promotion: bump arena.
/// Post-promotion: slab routes to size-class central + per-CPU
/// magazines. Wave B: the routing decision moved into
/// `heap_backend::current_backend()` — this type is now the shell
/// the workspace's `#[global_allocator]` declarations bind to.
pub struct BumpAllocator;

impl core::fmt::Debug for BumpAllocator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BumpAllocator")
            .field("bootstrap_used", &OFFSET.load(Ordering::Relaxed))
            .field("bootstrap_capacity", &BOOTSTRAP_CAPACITY)
            .field(
                "backend",
                &heap_backend::current_heap_backend_name().unwrap_or("none"),
            )
            .finish()
    }
}

/// How many SPILL regions the bootstrap arena can be extended with.
///
/// The buddy hands out at most `1 << MAX_ORDER` frames (32 MiB) per
/// allocation, so this count is what actually bounds how much RAM the kernel
/// can boot with.
///
/// Sizing, corrected. This said "~16 bytes per 4 KiB frame ... so 8 × 32 MiB of
/// spill covers ~64 GiB", and both halves were wrong:
///
///   * `reserve_growth_capacity` reserves `Σ over orders (frames >> order)`
///     entries of 8 bytes **per migratetype**, and `NUM_MIGRATE_TYPES` is 2.
///     `Σ (frames >> order)` is ~2·frames, so the cost is ~2·8·2 = **32** bytes
///     per frame, not 16.
///   * `ensure_bootstrap_headroom` then asks for that plus a quarter, plus
///     1 MiB — ~40 bytes per frame, or ~10.5 MiB per GiB of RAM.
///
/// So 8 regions covered ~25 GiB, not 64: a 32 GiB boot exhausted all eight,
/// `add_bootstrap_spill` returned false, the donation loop gave up, and the
/// reservation then died in `handle_alloc_error` with no indication that the
/// spill capacity was the limit.
///
/// At ~10.5 MiB per GiB and 32 MiB per region, a machine of R GiB needs about
/// R/3 regions. 128 covers ~380 GiB; the cost is 128 × 3 words of `.bss`.
pub const MAX_SPILL_REGIONS: usize = 128;

/// How many SPILL slots have been handed out, so the allocation path scans only
/// the regions that exist rather than all [`MAX_SPILL_REGIONS`] of them. Slots
/// are filled in order and never released, so the used ones are always a prefix.
static SPILL_USED: AtomicUsize = AtomicUsize::new(0);

/// Bytes `ensure_bootstrap_headroom` wanted but could not obtain.
///
/// Non-zero means the arena is smaller than the pre-slab reservation about to
/// run against it, i.e. the boot is about to die in `handle_alloc_error`. Kept
/// as a number rather than a panic so the shortfall is reportable — see
/// `smoke_bootstrap_arena_covers_reservation`, which is what turns "this machine
/// is too big to boot" from a bare allocator panic into a named failure.
static BOOTSTRAP_SHORTFALL: AtomicUsize = AtomicUsize::new(0);

/// Record that the arena came up `bytes` short of what was asked for.
pub fn set_bootstrap_shortfall(bytes: usize) {
    BOOTSTRAP_SHORTFALL.store(bytes, Ordering::Relaxed);
}

/// Bytes the bootstrap arena came up short, or 0 if it covered the reservation.
pub fn bootstrap_shortfall() -> usize {
    BOOTSTRAP_SHORTFALL.load(Ordering::Relaxed)
}

/// One buddy-donated extension of the bootstrap arena: `(base, len,
/// cursor)`. `base == 0` means the slot is unused. Written only by
/// `add_bootstrap_spill` during single-threaded early boot; read
/// concurrently thereafter.
static SPILL: [(AtomicUsize, AtomicUsize, AtomicUsize); MAX_SPILL_REGIONS] = [const {
    (
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    )
}; MAX_SPILL_REGIONS];

/// Extend the bootstrap bump arena with a region of real RAM.
///
/// The `.bss` arena is a FIXED 12 MiB, but one pre-slab consumer
/// scales with RAM: `BuddyZone::reserve_growth_capacity` reserves the
/// pessimistic per-order free-list capacity, ~16 bytes per frame. That
/// put a hard ~3 GiB ceiling on boot — an 8 GiB machine died in
/// `reserve_for_slab_promotion` with "memory allocation of 2080896
/// bytes failed" — even though the MMU maps far more. Rather than
/// grow `.bss` for every machine, the caller allocates frames from the
/// (already live) buddy and donates them here.
///
/// # Safety
/// `base` must point to `len` bytes of RAM that are mapped, writable,
/// and owned by the caller for the lifetime of the kernel — the bump
/// arena never frees, and pointers into this region must stay valid
/// after the bump→slab promotion (see [`in_bootstrap`]).
pub unsafe fn add_bootstrap_spill(base: *mut u8, len: usize) -> bool {
    if base.is_null() || len == 0 {
        return false;
    }
    // The region must not wrap the address space, and must not
    // overlap the `.bss` arena or an already-donated spill region:
    // either would hand the same bytes out as two allocations.
    // Donation is boot-rate, so scanning the slots is free.
    let start = base as usize;
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    let heap_base = HEAP.0.get() as *mut u8 as usize;
    if start < heap_base.saturating_add(BOOTSTRAP_CAPACITY) && heap_base < end {
        return false;
    }
    for slot in SPILL.iter() {
        let sbase = slot.0.load(Ordering::Acquire);
        if sbase != 0 {
            let send = sbase.saturating_add(slot.1.load(Ordering::Acquire));
            if start < send && sbase < end {
                return false;
            }
        }
    }
    for (i, slot) in SPILL.iter().enumerate() {
        if slot
            .0
            .compare_exchange(0, base as usize, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            slot.1.store(len, Ordering::Release);
            slot.2.store(0, Ordering::Release);
            // Publish the count only after the region is fully described, so a
            // reader bounded by it never sees a slot with a base but no length.
            SPILL_USED.fetch_max(i + 1, Ordering::Release);
            return true;
        }
    }
    false
}

/// Bytes still available in the `.bss` arena plus every spill region.
/// Lets a caller decide whether it needs to donate more before making
/// a large pre-slab reservation.
pub fn bootstrap_remaining() -> usize {
    let mut free = BOOTSTRAP_CAPACITY.saturating_sub(OFFSET.load(Ordering::Relaxed));
    let used = SPILL_USED.load(Ordering::Acquire).min(MAX_SPILL_REGIONS);
    for slot in SPILL.iter().take(used) {
        if slot.0.load(Ordering::Acquire) != 0 {
            let len = slot.1.load(Ordering::Acquire);
            free = free.saturating_add(len.saturating_sub(slot.2.load(Ordering::Relaxed)));
        }
    }
    free
}

/// Returns true iff `ptr` lies inside the bootstrap arena's bytes —
/// the `.bss` array OR any spill region donated to it.
/// Used by `dealloc` to route freeing to the right path —
/// stranded bump-era pointers survive the bump→slab promotion and
/// must NOT be handed to `slab::dealloc`.
pub(crate) fn in_bootstrap(ptr: *mut u8) -> bool {
    // Subtraction form throughout: a corrupt base/len pair must
    // not wrap an end address back over the pointer being tested.
    let base = HEAP.0.get() as *mut u8 as usize;
    let p = ptr as usize;
    if p >= base && p - base < BOOTSTRAP_CAPACITY {
        return true;
    }
    // Bounded by the used count: this runs on every dealloc to decide bump-vs-slab
    // routing, and a machine that never donated must not pay for the unused slots.
    let used = SPILL_USED.load(Ordering::Acquire).min(MAX_SPILL_REGIONS);
    for slot in SPILL.iter().take(used) {
        let sbase = slot.0.load(Ordering::Acquire);
        if sbase != 0 && p >= sbase && p - sbase < slot.1.load(Ordering::Acquire) {
            return true;
        }
    }
    false
}

/// Carve `layout` out of a spill region. Same CAS discipline as the
/// `.bss` arena, per region.
fn spill_alloc(layout: Layout) -> *mut u8 {
    let align = layout.align().max(1);
    let size = layout.size();
    let used = SPILL_USED.load(Ordering::Acquire).min(MAX_SPILL_REGIONS);
    for slot in SPILL.iter().take(used) {
        let base = slot.0.load(Ordering::Acquire);
        if base == 0 {
            continue;
        }
        let len = slot.1.load(Ordering::Acquire);
        loop {
            let cur = slot.2.load(Ordering::Relaxed);
            if cur > len {
                break; // corrupt cursor: this region serves nothing
            }
            // Align the ABSOLUTE address, not the offset — a
            // buddy-donated base is page-aligned, but keeping the
            // arithmetic on real addresses is what the alignment
            // contract is actually about.
            let addr = match base.checked_add(cur).and_then(|a| a.checked_add(align - 1)) {
                Some(a) => a & !(align - 1),
                None => break,
            };
            let end_off = match (addr - base).checked_add(size) {
                Some(e) if e <= len => e,
                _ => break, // this region can't fit it; try the next
            };
            if slot
                .2
                .compare_exchange_weak(cur, end_off, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return addr as *mut u8;
            }
        }
    }
    core::ptr::null_mut()
}

/// Bump-arena `alloc` implementation. Public to the crate so
/// `heap_backend::BumpBackend` can call into it without
/// re-implementing the CAS loop. Returns null on overflow,
/// matching `GlobalAlloc::alloc`.
pub(crate) fn bump_alloc(layout: Layout) -> *mut u8 {
    let align = layout.align().max(1);
    let size = layout.size();
    let base = HEAP.0.get() as *mut u8;
    loop {
        let cur = OFFSET.load(Ordering::Relaxed);
        // The address is what has to be aligned. The arena itself is aligned
        // to 16 bytes only, so an aligned offset is not enough.
        // Checked: a huge alignment must not wrap the aligned
        // offset back into the arena and return a misaligned block.
        let Some(aligned) = (base as usize)
            .checked_add(cur)
            .and_then(|at| at.checked_next_multiple_of(align))
            .map(|at| at - base as usize)
        else {
            return spill_alloc(layout);
        };
        let end = match aligned.checked_add(size) {
            Some(e) if e <= BOOTSTRAP_CAPACITY => e,
            // `.bss` arena full (or this request is simply bigger than
            // what's left): fall through to any buddy-donated spill.
            _ => return spill_alloc(layout),
        };
        if OFFSET
            .compare_exchange_weak(cur, end, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: the CAS above succeeded, so `aligned..end` is now
            // exclusively reserved for this caller, and `end <=
            // BOOTSTRAP_CAPACITY` was checked, so `aligned <= end <=
            // BOOTSTRAP_CAPACITY`. `base` points at the start of the
            // `BOOTSTRAP_CAPACITY`-byte HEAP arena, so `base.add(aligned)`
            // stays within (or one past the end of) that same allocation.
            return unsafe { base.add(aligned) };
        }
    }
}

// SAFETY: `BumpAllocator` satisfies the `GlobalAlloc` contract. Every
// pointer it returns from `alloc` comes from the currently-installed
// backend (bump arena or slab), is suitably aligned for `layout`, and
// stays valid until the matching `dealloc`. `dealloc` is only ever
// called with a pointer/layout pair this allocator previously handed
// out: bootstrap-arena pointers are routed away from the slab (they are
// never freed), and all other pointers go back to the backend that
// produced them. While the kernel panics, only the panicking CPU still
// allocates: from the panic reserve first, which nobody else uses, and it
// frees nothing to the backend, whose locks a stopped CPU may hold.
// Concurrent calls are serialised through the backend's
// own atomics (the bump path is a lock-free CAS loop), so the impl is
// sound under the multi-threaded use the global allocator sees.
/// Maximum background-reclaim target published by one failed
/// `GlobalAlloc::alloc`. Coalescing happens per node, so repeated failures do
/// not accumulate unbounded work.
const BACKGROUND_RECLAIM_MAX_PAGES: usize = 8;

#[inline]
const fn background_reclaim_target(size: usize) -> usize {
    let pages = size.saturating_add(4095) / 4096;
    if pages == 0 {
        1
    } else if pages > BACKGROUND_RECLAIM_MAX_PAGES {
        BACKGROUND_RECLAIM_MAX_PAGES
    } else {
        pages
    }
}

/// Whether `ptr` satisfies `layout`'s alignment (mask compare;
/// `Layout` guarantees a power-of-two alignment).
#[inline]
pub(crate) fn ptr_aligned(ptr: *mut u8, layout: Layout) -> bool {
    ptr as usize & (layout.align() - 1) == 0
}

/// How often one allocation takes clean pages of files back in place before it fails.
const IN_PLACE_ROUNDS: usize = 4;

/// The kernel's part of the heap refused an allocation near `node`: take clean pages of
/// files back in place, and return whether to try again.
///
/// Only where the caller may sleep, holds no spinlock and has stack enough left, and a
/// bounded number of times, which `rounds` counts from 0
/// ([`crate::direct_reclaim::reclaim_in_place`]). No other cache is asked, and nothing is
/// waited for: the caller may hold any lock that sleeps.
#[cold]
#[inline(never)]
pub(crate) fn made_room_in_place(node: usize, rounds: &mut usize) -> bool {
    use crate::direct_reclaim::{reclaim_in_place, InPlaceFor};

    *rounds += 1;
    *rounds <= IN_PLACE_ROUNDS && reclaim_in_place(node, InPlaceFor::Heap) != 0
}

/// Allocate from the backend, publishing background reclaim on failure.
///
/// A task that may sleep has waited for the pages of the heap by then
/// ([`crate::slowpath`]). Whoever cannot makes room before it fails, and tries again
/// ([`made_room_in_place`]), but not for
/// memory of a driver's own: that part of the heap ends at a limit of the domain, which
/// more free pages do not move. What a driver allocates as shared memory is the kernel's.
///
/// Returning null preserves `GlobalAlloc`'s failure contract and lets an
/// allocation-aware outer path decide whether it can park and retry safely.
unsafe fn alloc_or_request(
    backend: &'static dyn HeapBackend,
    layout: Layout,
    node: usize,
) -> *mut u8 {
    let mut rounds = 0;
    let ptr = loop {
        // SAFETY: the caller forwards the `GlobalAlloc::alloc` layout contract.
        let ptr = unsafe { backend.alloc(layout) };
        if !ptr.is_null()
            || crate::slab::domain::serves_caller()
            || !made_room_in_place(node, &mut rounds)
        {
            break ptr;
        }
    };
    if crate::reclaim::node_reclaim_enabled() {
        crate::reclaim::make_room_for_heap();
    }
    if !ptr.is_null() && !ptr_aligned(ptr, layout) {
        // A backend returning a misaligned block is corrupt;
        // handing it out is UB for the caller and freeing it is
        // UB for the backend, so leak it and report failure.
        crate::reclaim::request_reclaim(node, background_reclaim_target(layout.size()));
        crate::frame::report_allocation_failure(layout, ptr);
        return core::ptr::null_mut();
    }
    if ptr.is_null() {
        crate::reclaim::request_reclaim(node, background_reclaim_target(layout.size()));
        // Most callers turn this null into a "memory allocation failed"
        // panic with nothing else on the console; say where memory was.
        crate::frame::report_allocation_failure(layout, ptr);
    }
    ptr
}

/// Entries in each CPU's deferred IRQ-free ring. A free that cannot
/// park in a magazine from IRQ context (magazine full, large block,
/// domain/quarantine block) is queued here and completed by
/// [`drain_deferred_irq_frees`] at the executor maintenance point.
/// 32 per CPU bounds the BSS at `MAX_CPUS`. A longer burst goes on
/// in a [`SealedChain`]: completing the free there would take the central
/// locks against a holder this IRQ may have interrupted, the deadlock
/// this ring exists to prevent.
const DEFERRED_IRQ_FREE_RING: usize = 32;

#[derive(Copy, Clone)]
struct DeferredFree {
    ptr: usize,
    size: usize,
    align: usize,
}

/// What a [`SealedChain`] writes into a block it holds.
#[repr(C)]
struct SealedRecord {
    /// The block queued before this one, 0 for none.
    next: usize,
    /// [`seal`] in the upper 48 bits, then log2 of the block's alignment,
    /// then its size, or [`SIZE_FOLLOWS`].
    seal_align_size: u64,
}
/// The size does not fit in a byte: it is the word behind the record.
const SIZE_FOLLOWS: u64 = 0xff;
/// Every block of the slabs and of the module heap has room for the record.
const _: () = assert!(core::mem::size_of::<SealedRecord>() == 16);

/// The key of [`seal`], drawn at first use. 0 is "not drawn yet".
static SEAL_KEY: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// The proof that this kernel wrote a record: a keyed hash of what it says,
/// of the block it is in and of its place in one chain, which no other
/// record ever has. The domain that had the block can still write to it, but
/// can neither make a record nor use an old one again.
fn seal(record: usize, words: [u64; 5]) -> u64 {
    let key = core::array::from_fn(|i| {
        let drawn = SEAL_KEY[i].load(Ordering::Relaxed);
        if drawn != 0 {
            return drawn;
        }
        let fresh = crate::kaslr::random_u64().0 | 1;
        match SEAL_KEY[i].compare_exchange(0, fresh, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => fresh,
            Err(other) => other,
        }
    });
    let [next, meta, size, epoch, index] = words;
    let words = [record as u64, next, meta, size, epoch, index];
    narf_lib::siphash::siphash24(&key, &words) & !0xffff
}

/// Deferred frees linked through the freed blocks themselves, as Linux
/// `defer_free` does, so that a burst of any length needs no memory. The
/// block may be a domain's: it is written and read with the owner's key, and
/// each record is sealed.
#[derive(Copy, Clone)]
struct SealedChain {
    head: usize,
    len: usize,
    /// No two chains have the same one, on any CPU.
    epoch: u64,
}

impl SealedChain {
    const EMPTY: Self = Self {
        head: 0,
        len: 0,
        epoch: 0,
    };

    /// # Safety
    /// `entry` names a block of at least 16 bytes, aligned to 8, which nobody
    /// but the caller uses.
    unsafe fn push(&mut self, entry: DeferredFree) {
        let long = entry.size as u64 >= SIZE_FOLLOWS;
        let size = if long {
            SIZE_FOLLOWS
        } else {
            entry.size as u64
        };
        let meta = (u64::from(entry.align.trailing_zeros()) << 8) | size;
        let sealed = seal(
            entry.ptr,
            [
                self.head as u64,
                meta,
                entry.size as u64,
                self.epoch,
                self.len as u64,
            ],
        );
        let record = SealedRecord {
            next: self.head,
            seal_align_size: sealed | meta,
        };
        crate::slab::domain::with_block_owner_rights(entry.ptr as *const u8, || {
            // SAFETY: caller contract; a block whose size does not fit in a
            // byte has room for the word behind the record.
            unsafe {
                let at = entry.ptr as *mut SealedRecord;
                at.write(record);
                if long {
                    at.add(1).cast::<usize>().write(entry.size);
                }
            }
        });
        self.head = entry.ptr;
        self.len += 1;
    }

    /// Take the block queued last. `Err` holds the number of blocks that are
    /// given up because somebody wrote to a record: following it could free
    /// memory that is in use.
    ///
    /// # Safety
    /// Only [`Self::push`] added to this chain.
    unsafe fn pop(&mut self) -> Result<Option<DeferredFree>, usize> {
        if self.len == 0 {
            return Ok(None);
        }
        let ptr = self.head;
        let (record, long) = crate::slab::domain::with_block_owner_rights(ptr as *const u8, || {
            // SAFETY: the head is trusted, so this is a block that
            // `push` wrote to; volatile, since its old owner may write
            // to it at any time and both words are judged by one read.
            unsafe {
                let at = ptr as *const SealedRecord;
                let record = at.read_volatile();
                let long = record.seal_align_size & 0xff == SIZE_FOLLOWS;
                (
                    record,
                    long.then(|| at.add(1).cast::<usize>().read_volatile()),
                )
            }
        });
        let meta = record.seal_align_size & 0xffff;
        let size = long.unwrap_or((meta & 0xff) as usize);
        let index = self.len - 1;
        let expected = seal(
            ptr,
            [
                record.next as u64,
                meta,
                size as u64,
                self.epoch,
                index as u64,
            ],
        );
        if expected != record.seal_align_size & !0xffff {
            return Err(core::mem::take(&mut self.len));
        }
        self.head = record.next;
        self.len = index;
        Ok(Some(DeferredFree {
            ptr,
            size,
            // The seal covers it, so `push` made it from a valid alignment.
            align: 1usize << (meta >> 8),
        }))
    }
}

struct DeferredFreeRing {
    entries: [DeferredFree; DEFERRED_IRQ_FREE_RING],
    head: usize,
    len: usize,
    /// What did not fit in `entries`. New blocks go here.
    burst: SealedChain,
    /// The chain that the drain empties, some blocks at a time.
    draining: SealedChain,
    /// Chains started on this CPU.
    chains: u64,
}

impl DeferredFreeRing {
    const fn new() -> Self {
        Self {
            entries: [DeferredFree {
                ptr: 0,
                size: 0,
                align: 1,
            }; DEFERRED_IRQ_FREE_RING],
            head: 0,
            len: 0,
            burst: SealedChain::EMPTY,
            draining: SealedChain::EMPTY,
            chains: 0,
        }
    }

    /// Queue one entry behind a full ring.
    ///
    /// # Safety
    /// As [`SealedChain::push`].
    unsafe fn push_burst(&mut self, cpu: usize, entry: DeferredFree) {
        if self.burst.len == 0 {
            self.chains += 1;
            self.burst.epoch = ((cpu as u64) << 48) | self.chains;
        }
        // SAFETY: forwarded from the caller.
        unsafe { self.burst.push(entry) };
    }

    /// Take one entry of what did not fit in the ring. `Err` as for
    /// [`SealedChain::pop`].
    fn pop_burst(&mut self) -> Result<Option<DeferredFree>, usize> {
        if self.draining.len == 0 {
            self.draining = core::mem::replace(&mut self.burst, SealedChain::EMPTY);
        }
        // SAFETY: `push_burst` alone adds to a chain of this ring.
        unsafe { self.draining.pop() }
    }

    /// Queue one entry; `false` when full. Indices are normalized
    /// first, so corrupt `head`/`len` values can neither index out
    /// of the ring nor overflow the tail computation.
    fn push(&mut self, entry: DeferredFree) -> bool {
        self.head %= DEFERRED_IRQ_FREE_RING;
        self.len = self.len.min(DEFERRED_IRQ_FREE_RING);
        if self.len >= DEFERRED_IRQ_FREE_RING {
            return false;
        }
        let tail = (self.head + self.len) % DEFERRED_IRQ_FREE_RING;
        self.entries[tail] = entry;
        self.len += 1;
        true
    }

    /// Take every queued entry into `batch`, returning the count.
    fn drain_into(&mut self, batch: &mut [DeferredFree; DEFERRED_IRQ_FREE_RING]) -> usize {
        self.head %= DEFERRED_IRQ_FREE_RING;
        let n = self.len.min(DEFERRED_IRQ_FREE_RING);
        for (i, slot) in batch.iter_mut().enumerate().take(n) {
            *slot = self.entries[(self.head + i) % DEFERRED_IRQ_FREE_RING];
        }
        self.head = 0;
        self.len = 0;
        n
    }

    fn pending(&self) -> usize {
        self.len.min(DEFERRED_IRQ_FREE_RING) + self.burst.len + self.draining.len
    }
}

/// Per-CPU deferred-free rings. A ring is touched only by its own
/// CPU, with IRQs masked, so the plain head/len update cannot race a
/// nested IRQ on the same CPU and no lock is ever taken.
struct DeferredFreeRings(UnsafeCell<[DeferredFreeRing; narf_lib::percpu::MAX_CPUS]>);
// SAFETY: every access is own-CPU under an IRQ mask (see above); the
// cell never hands out a reference that outlives that section.
unsafe impl Sync for DeferredFreeRings {}

static DEFERRED_IRQ_FREES: DeferredFreeRings = DeferredFreeRings(UnsafeCell::new(
    [const { DeferredFreeRing::new() }; narf_lib::percpu::MAX_CPUS],
));

/// Run `f` on this CPU's deferred-free ring under an IRQ mask.
/// `None` when the CPU id is outside the ring table: clamping it
/// onto the last CPU's ring would let two CPUs mutate one ring,
/// so an out-of-range id leaks instead.
fn with_own_ring<R>(f: impl FnOnce(&mut DeferredFreeRing) -> R) -> Option<R> {
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        if cpu >= narf_lib::percpu::MAX_CPUS {
            return None;
        }
        // SAFETY: own CPU's ring (bounds-checked above), IRQs
        // masked for the whole closure — sole access, and the
        // reference does not outlive it.
        let ring = unsafe { &mut (*DEFERRED_IRQ_FREES.0.get())[cpu] };
        Some(f(ring))
    })
}

static DEFERRED_IRQ_FREES_QUEUED: AtomicU64 = AtomicU64::new(0);
static DEFERRED_IRQ_FREES_DRAINED: AtomicU64 = AtomicU64::new(0);
static DEFERRED_IRQ_FREES_OVERFLOW: AtomicU64 = AtomicU64::new(0);

/// Blocks taken off a [`SealedChain`] in one drain, which runs between two
/// tasks.
const BURST_BATCH: usize = 128;

/// Queue `ptr`/`layout` for a sleepable-context free. IRQ-safe: the
/// own-CPU ring under an IRQ mask, and past it a chain through the
/// blocks, which needs no memory and has no end.
fn defer_irq_free(ptr: *mut u8, layout: Layout) {
    let entry = DeferredFree {
        ptr: ptr as usize,
        size: layout.size(),
        align: layout.align(),
    };
    // Only a backend that a test installs has smaller blocks.
    let linkable = crate::heap_backend::is_slab_backend()
        || layout.size() >= core::mem::size_of::<SealedRecord>();
    let queued = with_own_ring(|ring| {
        ring.push(entry)
            || (linkable && {
                // SAFETY: the caller of `dealloc` gave the block up, and a
                // slab or module-heap block has 16 bytes at least, aligned
                // to 16.
                unsafe { ring.push_burst(narf_lib::percpu::current_cpu(), entry) };
                true
            })
    });
    if queued == Some(true) {
        DEFERRED_IRQ_FREES_QUEUED.fetch_add(1, Ordering::Relaxed);
    } else {
        DEFERRED_IRQ_FREES_OVERFLOW.fetch_add(1, Ordering::Relaxed);
    }
}

/// Free in a context that may not wait: park the block in a magazine or a
/// reserve, or queue it for the maintenance drain. Never completed inline.
///
/// # Safety
/// `ptr`/`layout` as for `backend.dealloc`.
pub(crate) unsafe fn dealloc_atomic(
    backend: &'static dyn HeapBackend,
    ptr: *mut u8,
    layout: Layout,
) {
    // SAFETY: forwarded from the caller.
    if unsafe { backend.try_dealloc_atomic(ptr, layout) }.is_err() {
        defer_irq_free(ptr, layout);
    }
}

/// `(queued, drained, overflow-leaked, pending on this CPU)` for the
/// deferred IRQ-free ring.
pub fn deferred_irq_free_stats() -> (u64, u64, u64, usize) {
    let pending = with_own_ring(|ring| ring.pending()).unwrap_or(0);
    (
        DEFERRED_IRQ_FREES_QUEUED.load(Ordering::Relaxed),
        DEFERRED_IRQ_FREES_DRAINED.load(Ordering::Relaxed),
        DEFERRED_IRQ_FREES_OVERFLOW.load(Ordering::Relaxed),
        pending,
    )
}

/// Complete this CPU's deferred IRQ frees through the installed
/// backend. Sleepable, lock-free context only — the executor
/// maintenance point (via `slab::drain_over_watermark`) and
/// `slab::shrink` — because a drained free may take central locks,
/// unmap a domain page, or return frames to the buddy. Bounded to the
/// ring and [`BURST_BATCH`] more per call, since it runs between two tasks;
/// returns the number freed, 0 when nothing is left. A no-op in IRQ
/// context or with a spinlock held, so a stray call there cannot
/// re-enter the locks the ring exists to avoid.
pub fn drain_deferred_irq_frees() -> usize {
    if crate::context::inline_reclaim_unsafe() {
        return 0;
    }
    // Pop the whole ring under the mask, then free outside it: the
    // backend dealloc may allocate (cgroup hooks) and must not run
    // with IRQs masked or a ring borrow live.
    let mut batch = [DeferredFree {
        ptr: 0,
        size: 0,
        align: 1,
    }; DEFERRED_IRQ_FREE_RING];
    let Some(n) = with_own_ring(|ring| ring.drain_into(&mut batch)) else {
        return 0;
    };
    let mut freed = complete_deferred(&batch[..n]);
    // One block for each mask: the seal costs a hash, and an interrupt waits.
    for _ in 0..BURST_BATCH {
        match with_own_ring(DeferredFreeRing::pop_burst) {
            Some(Ok(Some(entry))) => freed += complete_deferred(&[entry]),
            Some(Err(lost)) => {
                DEFERRED_IRQ_FREES_OVERFLOW.fetch_add(lost as u64, Ordering::Relaxed);
                break;
            }
            Some(Ok(None)) | None => break,
        }
    }
    DEFERRED_IRQ_FREES_DRAINED.fetch_add(freed as u64, Ordering::Relaxed);
    freed
}

/// Free `entries` through the installed backend. Returns how many it freed.
fn complete_deferred(entries: &[DeferredFree]) -> usize {
    if entries.is_empty() {
        return 0;
    }
    let Some(backend) = current_backend() else {
        // No backend: the queued blocks leak, counted as overflow so
        // the loss is visible rather than silent.
        DEFERRED_IRQ_FREES_OVERFLOW.fetch_add(entries.len() as u64, Ordering::Relaxed);
        return 0;
    };
    let mut freed = 0usize;
    for entry in entries {
        let Ok(layout) = Layout::from_size_align(entry.size, entry.align) else {
            DEFERRED_IRQ_FREES_OVERFLOW.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if entry.ptr == 0 || !ptr_aligned(entry.ptr as *mut u8, layout) {
            // Corrupt queued entry: leak it, counted, rather than
            // hand a null/misaligned pointer to the backend.
            DEFERRED_IRQ_FREES_OVERFLOW.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // SAFETY: the entry was queued from `GlobalAlloc::dealloc`
        // with the pointer/layout pair its caller handed over, and
        // is completed exactly once here.
        unsafe { backend.dealloc(entry.ptr as *mut u8, layout) };
        freed += 1;
    }
    freed
}

// SAFETY: the backend dispatched to (`current_backend`) upholds the
// `GlobalAlloc` contract; alloc/dealloc forward the caller's layout
// unchanged. Failure publishes an allocation-free background-reclaim request
// and returns null; it never sleeps, and it runs callbacks and retries only
// while the caller holds no spinlock ([`alloc_or_request`]).
unsafe impl GlobalAlloc for BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        crate::leaf_lock::assert_none_held("heap allocation");
        crate::context::note_alloc_under_lock();
        if narf_lib::panic_cpu::on_this_cpu() {
            let block = crate::panic_reserve::alloc(layout);
            if !block.is_null() {
                // Misaligned reserve output leaks and fails null;
                // never fall through to a backend while panicking.
                return if ptr_aligned(block, layout) {
                    block
                } else {
                    core::ptr::null_mut()
                };
            }
        }
        // First-allocation lazy default: if no backend is installed
        // yet, plant `&BUMP_BACKEND` so the very first allocation
        // (which fires before `init_from_map` runs) succeeds.
        // Idempotent — subsequent `promote_to_slab` overwrites it.
        install_default_if_unset();
        let backend = match current_backend() {
            Some(b) => b,
            // Defensive: `install_default_if_unset` above means
            // this branch is structurally unreachable, but a null
            // return is safer than a panic if a future caller
            // skips initialization.
            None => return core::ptr::null_mut(),
        };
        if crate::context::is_atomic_context() {
            // GFP_ATOMIC context (IRQ, spinlock held, or explicit
            // atomic scope): atomic-only (shared magazine/central
            // reserve, or the
            // current domain's pre-grown central reserve). The full
            // backend path takes central locks, grows through the
            // buddy, and can enter
            // reclaim — each can spin on a lock the interrupted
            // context holds (the `pt_lock` -> alloc -> reclaim ->
            // domain-unmap cycle is the concrete instance). A
            // atomic miss returns null, publishes background reclaim
            // and is reported, which never waits for the console
            // (Linux `warn_alloc` reports `GFP_ATOMIC` too); it never
            // retries or blocks on a lock. This
            // is the backstop for every Box/Vec allocated under a
            // spinlock anywhere in the tree: no caller sweep can be
            // complete enough to replace it.
            return match backend.try_alloc_atomic(layout) {
                // A misaligned magazine block leaks and reads as a
                // miss, exactly as on the sleepable path.
                Some(p) if ptr_aligned(p.as_ptr(), layout) => p.as_ptr(),
                miss => {
                    crate::reclaim::request_reclaim(
                        crate::frame::current_cpu_node(),
                        background_reclaim_target(layout.size()),
                    );
                    let block = miss.map_or(core::ptr::null_mut(), core::ptr::NonNull::as_ptr);
                    crate::frame::report_allocation_failure(layout, block);
                    core::ptr::null_mut()
                }
            };
        }
        crate::slowpath::might_reclaim();
        // SAFETY: caller upholds `GlobalAlloc::alloc`'s layout contract, which
        // is the same contract `HeapBackend::alloc` forwards.
        unsafe { alloc_or_request(backend, layout, crate::frame::current_cpu_node()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        crate::leaf_lock::assert_none_held("heap free");
        // A null or misaligned free names no block this allocator
        // handed out; leak it rather than corrupt a free list.
        // (Mask compare on the hot path; valid frees never trip it.)
        if ptr.is_null() || !ptr_aligned(ptr, layout) {
            return;
        }
        if narf_lib::panic_cpu::on_this_cpu() {
            crate::panic_reserve::dealloc(ptr, layout);
            return;
        }
        // Pointers from the bootstrap arena can't be freed (bump
        // doesn't track sizes per slot). Route them away from
        // whatever backend is currently installed — once the slab
        // takes over, handing a bump-era pointer to `slab::dealloc`
        // would corrupt the slab's free-list.
        if in_bootstrap(ptr) {
            return;
        }
        let backend = match current_backend() {
            Some(b) => b,
            // No backend + non-bump pointer is a logic bug, but a
            // silent leak is the least-bad outcome.
            None => return,
        };
        if crate::context::is_atomic_context() {
            // Atomic context: magazine/reserve push or defer. The full dealloc
            // takes central locks and, for large/domain blocks,
            // unmaps and frees frames — locks the interrupted
            // context may hold. What cannot park in the magazine
            // queues on this CPU's deferred ring for the maintenance
            // drain; it is never completed inline here.
            // SAFETY: caller asserts the pointer/layout pair came
            // from a prior `alloc` on this backend.
            unsafe { dealloc_atomic(backend, ptr, layout) };
            return;
        }
        // SAFETY: caller asserts the pointer/layout pair came from
        // a prior `alloc`. The `in_bootstrap` check above
        // guarantees `ptr` is NOT a stranded bump-era pointer, so
        // it's safe to hand to the current backend.
        unsafe { backend.dealloc(ptr, layout) }
    }
}

/// Snapshot of bootstrap arena usage for diagnostics. Does NOT
/// include slab usage — see `crate::slab::stats()` for that.
pub fn used_bytes() -> usize {
    OFFSET.load(Ordering::Relaxed)
}

/// Bootstrap arena total capacity.
pub const fn capacity_bytes() -> usize {
    BOOTSTRAP_CAPACITY
}

/// Diagnostic: `(regions, total_bytes)` of buddy-donated spill added to
/// the bootstrap arena. `(0, 0)` on a small machine that never needed
/// to grow past the fixed `.bss` array.
pub fn spill_stats() -> (usize, usize) {
    let mut n = 0usize;
    let mut bytes = 0usize;
    let used = SPILL_USED.load(Ordering::Acquire).min(MAX_SPILL_REGIONS);
    for slot in SPILL.iter().take(used) {
        if slot.0.load(Ordering::Acquire) != 0 {
            n += 1;
            bytes = bytes.saturating_add(slot.1.load(Ordering::Acquire));
        }
    }
    (n, bytes)
}

/// Backwards-compat alias. The constant is now BOOTSTRAP_CAPACITY,
/// but external diagnostics may still reference HEAP_CAPACITY.
pub const HEAP_CAPACITY: usize = BOOTSTRAP_CAPACITY;

/// The bootstrap arena lies where the linker puts it, and a block of it is
/// aligned all the same.
fn smoke_bootstrap_blocks_are_aligned() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // What is taken here stays taken, so take little.
    for align in [1usize, 16, 32, 64, 256, 4096] {
        let Ok(layout) = Layout::from_size_align(24, align) else {
            return TestResult::Fail("layout");
        };
        let block = bump_alloc(layout);
        if block.is_null() {
            return TestResult::Skip("the bootstrap arena is used up");
        }
        if !in_bootstrap(block) {
            return TestResult::Fail("a bootstrap block lies outside the arena");
        }
        if !ptr_aligned(block, layout) {
            return TestResult::Fail("a bootstrap block is not aligned");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/heap", smoke_bootstrap_blocks_are_aligned);

#[cfg(test)]
mod tests {
    use super::{
        background_reclaim_target, ptr_aligned, DeferredFree, DeferredFreeRing,
        BACKGROUND_RECLAIM_MAX_PAGES, DEFERRED_IRQ_FREE_RING,
    };
    use core::alloc::Layout;

    #[test]
    fn deferred_ring_normalizes_corrupt_indices() {
        let mut ring = DeferredFreeRing::new();
        ring.head = usize::MAX;
        ring.len = usize::MAX;
        // Full-by-corruption: push refuses, drain is bounded.
        assert!(!ring.push(DeferredFree {
            ptr: 0x1000,
            size: 8,
            align: 8,
        }));
        let mut batch = [DeferredFree {
            ptr: 0,
            size: 0,
            align: 1,
        }; DEFERRED_IRQ_FREE_RING];
        assert_eq!(ring.drain_into(&mut batch), DEFERRED_IRQ_FREE_RING);
        assert_eq!(ring.pending(), 0);
        // And the ring works normally afterwards, in FIFO order.
        for i in 0..3 {
            assert!(ring.push(DeferredFree {
                ptr: 0x1000 + i * 16,
                size: 8,
                align: 8,
            }));
        }
        assert_eq!(ring.drain_into(&mut batch), 3);
        assert_eq!(batch[0].ptr, 0x1000);
        assert_eq!(batch[2].ptr, 0x1020);
    }

    /// Regression: what did not fit in the ring was leaked.
    #[test]
    fn a_long_burst_goes_on_through_the_blocks_and_loses_nothing() {
        extern crate std;
        #[repr(align(16))]
        struct Block([u8; 512]);
        let mut blocks: std::vec::Vec<Block> = (0..300).map(|_| Block([0xff; 512])).collect();
        let sizes = [1, 16, 254, 255, 512];
        let entries: std::vec::Vec<DeferredFree> = blocks
            .iter_mut()
            .enumerate()
            .map(|(i, block)| DeferredFree {
                ptr: block as *mut Block as usize,
                size: sizes[i % sizes.len()],
                align: 1 << (i % 5),
            })
            .collect();
        let mut ring = DeferredFreeRing::new();
        let mut seen = std::vec![0; entries.len()];
        let mut take = |ring: &mut DeferredFreeRing| {
            let entry = ring.pop_burst().expect("sealed")?;
            let i = entries.iter().position(|e| e.ptr == entry.ptr)?;
            assert_eq!(
                (entry.size, entry.align),
                (entries[i].size, entries[i].align)
            );
            seen[i] += 1;
            Some(())
        };
        for (i, entry) in entries.iter().enumerate() {
            // SAFETY: a block of 512 bytes that only this test uses.
            unsafe { ring.push_burst(0, *entry) };
            // A drain between the frees starts a chain and leaves it half full.
            if i % 7 == 6 {
                take(&mut ring).expect("an entry");
            }
        }
        while take(&mut ring).is_some() {}
        assert_eq!(ring.pending(), 0);
        assert!(seen.iter().all(|&n| n == 1));
        drop(blocks);
    }

    /// The domain that had a block can write to it until it is freed.
    #[test]
    fn a_record_that_its_old_owner_wrote_to_is_not_followed() {
        extern crate std;
        let mut blocks = std::vec![[0u64; 4]; 3];
        let base = blocks.as_mut_ptr();
        let entry = |i: usize| DeferredFree {
            // SAFETY: one of the three blocks.
            ptr: unsafe { base.add(i) } as usize,
            size: 32,
            align: 8,
        };
        let filled = |ring: &mut DeferredFreeRing| {
            for i in 0..3 {
                // SAFETY: a block of 32 bytes that only this test uses.
                unsafe { ring.push_burst(0, entry(i)) };
            }
        };
        let last = entry(2).ptr as *mut u64;
        let mut ring = DeferredFreeRing::new();
        // Another block to free.
        filled(&mut ring);
        // SAFETY: the block is this test's.
        unsafe { last.write(entry(2).ptr as u64) };
        assert_eq!(ring.pop_burst().err(), Some(3));
        assert_eq!(ring.pending(), 0);
        // The record that the same block had in an earlier chain.
        filled(&mut ring);
        // SAFETY: as above.
        let old = unsafe { last.cast::<[u64; 2]>().read() };
        while ring.pop_burst().expect("sealed").is_some() {}
        filled(&mut ring);
        // SAFETY: as above.
        unsafe { last.cast::<[u64; 2]>().write(old) };
        assert_eq!(ring.pop_burst().err(), Some(3));
        drop(blocks);
    }

    #[test]
    fn ptr_aligned_is_a_mask_compare() {
        let layout = Layout::from_size_align(8, 16).expect("layout");
        assert!(ptr_aligned(0x1000 as *mut u8, layout));
        assert!(!ptr_aligned(0x1008 as *mut u8, layout));
        assert!(ptr_aligned(
            core::ptr::null_mut(),
            Layout::from_size_align(1, 1).expect("layout")
        ));
    }

    #[test]
    fn background_reclaim_target_is_nonzero_and_strictly_bounded() {
        assert_eq!(background_reclaim_target(0), 1);
        assert_eq!(background_reclaim_target(1), 1);
        assert_eq!(background_reclaim_target(4096), 1);
        assert_eq!(background_reclaim_target(4097), 2);
        assert_eq!(
            background_reclaim_target(usize::MAX),
            BACKGROUND_RECLAIM_MAX_PAGES
        );
    }
}

/// In-kernel regression coverage for the global-allocation failure path, with
/// backends that fail and a cache of files that gives what it is asked for.
mod allocation_failure_tests {
    use core::alloc::Layout;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{alloc_or_request, IN_PLACE_ROUNDS};
    use crate::context::MemallocScope;
    use crate::direct_reclaim::{set_in_place_hook, InPlaceFor};
    use crate::heap_backend::HeapBackend;
    use crate::reclaim::{
        __register_shrinker_first_for_test, __unregister_shrinker_for_test, take_reclaim_request,
        Holds, ReclaimCtx, ReclaimFlags, Shrinker,
    };

    const NODE: usize = crate::frame::MAX_NUMA_NODES - 1;
    static BACKEND_CALLS: AtomicUsize = AtomicUsize::new(0);
    /// Passes over the cache of files and over another one.
    static FILE_PASSES: AtomicUsize = AtomicUsize::new(0);
    static OTHER_PASSES: AtomicUsize = AtomicUsize::new(0);

    /// Serves nothing before the call of this number; 0 is never.
    struct TestBackend(usize);

    /// What the backend serves. Nobody writes there.
    static BLOCK: u64 = 0;

    impl HeapBackend for TestBackend {
        fn name(&self) -> &'static str {
            "failing-test"
        }

        unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
            let call = BACKEND_CALLS.fetch_add(1, Ordering::Relaxed) + 1;
            if self.0 != 0 && call >= self.0 {
                core::ptr::from_ref(&BLOCK).cast_mut().cast()
            } else {
                core::ptr::null_mut()
            }
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    static NEVER: TestBackend = TestBackend(0);
    static SECOND: TestBackend = TestBackend(2);

    /// More than all other caches have.
    fn count(_ctx: &ReclaimCtx) -> usize {
        1 << 40
    }

    /// kswapd, which a failure wakes, is not meant.
    fn in_place(ctx: &ReclaimCtx) -> bool {
        ctx.flags
            .contains(ReclaimFlags::DIRECT.union(ReclaimFlags::NO_UNMAP))
    }

    fn scan_files(ctx: &ReclaimCtx, pages: usize) -> usize {
        FILE_PASSES.fetch_add(usize::from(in_place(ctx)), Ordering::Relaxed);
        pages
    }

    fn scan_other(ctx: &ReclaimCtx, pages: usize) -> usize {
        OTHER_PASSES.fetch_add(usize::from(in_place(ctx)), Ordering::Relaxed);
        pages
    }

    /// The tests do not run in a task with a stack of its own.
    fn heap_may(what: InPlaceFor, reclaim: &mut dyn FnMut()) {
        if what == InPlaceFor::Heap {
            let _kernel = narf_arch::NeutralRouting::enter();
            reclaim();
        }
    }

    /// Whether `backend` served an allocation of two pages, how often it was asked, and
    /// how many passes over the cache of files that took.
    fn allocate(backend: &'static TestBackend) -> (bool, usize, usize) {
        BACKEND_CALLS.store(0, Ordering::Relaxed);
        FILE_PASSES.store(0, Ordering::Relaxed);
        let layout = Layout::from_size_align(4097, 8).expect("valid test layout");
        // SAFETY: `layout` is valid; the backend returns null, or a block that is not used.
        let ptr = unsafe { alloc_or_request(backend, layout, NODE) };
        (
            !ptr.is_null(),
            BACKEND_CALLS.load(Ordering::Relaxed),
            FILE_PASSES.load(Ordering::Relaxed),
        )
    }

    /// Run `test` with both caches, for a caller that may sleep and has stack enough.
    fn with_caches(test: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
        const FILES: &str = "heap-files-test";
        const OTHER: &str = "heap-other-test";
        OTHER_PASSES.store(0, Ordering::Relaxed);
        let caches = [
            Shrinker {
                name: FILES,
                holds: Holds::File,
                count,
                scan: scan_files,
            },
            Shrinker {
                name: OTHER,
                holds: Holds::Heap,
                count,
                scan: scan_other,
            },
        ];
        let registered = caches.map(__register_shrinker_first_for_test);
        let before = set_in_place_hook(heap_may);
        let result = if registered == [true; 2] {
            test()
        } else {
            Err("test shrinker registry was full")
        };
        if let Some(before) = before {
            set_in_place_hook(before);
        }
        __unregister_shrinker_for_test(FILES);
        __unregister_shrinker_for_test(OTHER);
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }

    /// An allocation of the heap takes clean pages of files back itself before it fails,
    /// a bounded number of times, and from no other cache. When it fails it leaves a
    /// request for kswapd.
    fn smoke_heap_reclaims_files_in_place_before_it_fails() -> TestResult {
        with_caches(|| {
            if allocate(&SECOND) != (true, 2, 1) {
                return Err("the heap did not try again once pages were free");
            }
            let _ = take_reclaim_request(NODE);
            if allocate(&NEVER) != (false, IN_PLACE_ROUNDS + 1, IN_PLACE_ROUNDS) {
                return Err("the heap did not give up after a few rounds");
            }
            let request = take_reclaim_request(NODE);
            if request.target_pages != 2 || request.oom_authorized {
                return Err("the heap published the wrong reclaim target");
            }
            if OTHER_PASSES.load(Ordering::Relaxed) != 0 {
                return Err("the heap asked a cache that does not hold files");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/heap",
        smoke_heap_reclaims_files_in_place_before_it_fails
    );

    /// No shrinker runs for an allocation of the heap whose caller holds a spinlock, or
    /// that reclaim itself makes: the shrinker may need what they hold.
    fn smoke_heap_reclaims_nothing_under_a_spinlock() -> TestResult {
        static LOCK: narf_lib::sync::IrqSafeSpinLock<()> = narf_lib::sync::IrqSafeSpinLock::new(());
        with_caches(|| {
            let held = LOCK.lock();
            let under_lock = allocate(&SECOND);
            drop(held);
            // `reclaim::GLOBAL_ALLOC_SHRINKS_UNDER_SPINLOCK` is the advertised form of this
            // behaviour that other crates (the page cache) build on.
            if (under_lock.2 != 0) != crate::reclaim::GLOBAL_ALLOC_SHRINKS_UNDER_SPINLOCK {
                return Err("GLOBAL_ALLOC_SHRINKS_UNDER_SPINLOCK is not what the heap does");
            }
            let scope = MemallocScope::reclaim();
            let in_reclaim = allocate(&SECOND);
            drop(scope);
            let _ = take_reclaim_request(NODE);
            if under_lock != (false, 1, 0) || in_reclaim != (false, 1, 0) {
                return Err("the heap reclaimed where its caller must not");
            }
            Ok(())
        })
    }
    kernel_test_in!("memory/heap", smoke_heap_reclaims_nothing_under_a_spinlock);

    /// Shared memory is the kernel's, also what a driver allocates from its own domain,
    /// by either way: files give up clean pages for it before it fails. They do not for
    /// memory of the driver's own.
    fn smoke_heap_reclaims_for_shared_memory_of_a_driver() -> TestResult {
        use narf_lib::id::DomainId;

        if !crate::slab::domain::enabled() || !crate::heap_backend::is_slab_backend() {
            return TestResult::Skip("a driver has no part of the heap of its own");
        }
        // Refused for its size, before a page is taken.
        let too_large = Layout::from_size_align(1 << 40, 8).expect("valid test layout");
        with_caches(|| {
            let before = narf_arch::enter_domain_scope(DomainId::DRIVER_1.raw());
            let own = allocate(&SECOND);
            let shared = narf_lib::sync::with_shared_alloc(|| allocate(&SECOND));
            FILE_PASSES.store(0, Ordering::Relaxed);
            let refused = crate::heap_backend::alloc_shared(too_large).is_null();
            let passes = FILE_PASSES.load(Ordering::Relaxed);
            narf_arch::exit_domain_scope(before);
            for node in [NODE, crate::frame::current_cpu_node()] {
                let _ = take_reclaim_request(node);
            }
            if own != (false, 1, 0) {
                return Err("files gave up pages for a driver's own memory");
            }
            if shared != (true, 2, 1) {
                return Err("shared memory of a driver failed without reclaim");
            }
            if !refused || passes != IN_PLACE_ROUNDS {
                return Err("alloc_shared failed without reclaim");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/heap",
        smoke_heap_reclaims_for_shared_memory_of_a_driver
    );

    /// `GlobalAlloc` in IRQ context: a small block comes from the warm
    /// magazine, a large one from the atomic reserve or the frame allocator's
    /// (Linux `___kmalloc_large_node`, which hands `GFP_ATOMIC` to the page
    /// allocator), and neither reclaims. The free of a large block for which
    /// the reserve has no place waits on the deferred ring for the drain; it
    /// is not completed inline, under locks the interrupted context may hold.
    fn smoke_global_alloc_in_irq_takes_the_reserve_and_defers_the_free() -> TestResult {
        use core::alloc::GlobalAlloc;

        use super::{deferred_irq_free_stats, drain_deferred_irq_frees, BumpAllocator};

        if narf_lib::context::in_irq() {
            return TestResult::Skip("already in IRQ context");
        }
        let small = Layout::from_size_align(64, 16).expect("layout");
        let large = Layout::from_size_align(8192, 16).expect("layout");
        // 128 KiB: larger than any block that the atomic reserve keeps.
        let unparked = Layout::from_size_align(128 * 1024, 16).expect("layout");

        // Warm this CPU's 64-byte magazine, fill the reserve, and take a
        // block to free from IRQ context, all in sleepable context first.
        // SAFETY: valid layouts; each pointer freed exactly once below.
        let warm = unsafe { BumpAllocator.alloc(small) };
        if warm.is_null() {
            return TestResult::Fail("warm alloc failed");
        }
        // SAFETY: matching layout, freed once.
        unsafe { BumpAllocator.dealloc(warm, small) };
        crate::slab::refill_atomic_reserve();
        // SAFETY: valid layout; freed once via the deferred ring below.
        let big = unsafe { BumpAllocator.alloc(unparked) };
        if big.is_null() {
            return TestResult::Fail("large alloc failed outside IRQ context");
        }
        // Complete any stale deferred frees so the counts below are
        // this smoke's own.
        let _ = drain_deferred_irq_frees();
        let (queued_before, drained_before, overflow_before, pending_before) =
            deferred_irq_free_stats();
        if pending_before != 0 {
            // SAFETY: matching layout, freed once.
            unsafe { BumpAllocator.dealloc(big, unparked) };
            return TestResult::Skip("deferred ring not empty at smoke entry");
        }

        narf_lib::context::enter_irq();
        // SAFETY: valid layout; freed below, outside IRQ context.
        let irq_large = unsafe { BumpAllocator.alloc(large) };
        // SAFETY: valid layout; freed in IRQ context below if served.
        let irq_small = unsafe { BumpAllocator.alloc(small) };
        if !irq_small.is_null() {
            // SAFETY: matching layout, freed once (magazine push).
            unsafe { BumpAllocator.dealloc(irq_small, small) };
        }
        // SAFETY: matching layout, freed once — must defer, not unmap
        // or return frames inline from IRQ context.
        unsafe { BumpAllocator.dealloc(big, unparked) };
        narf_lib::context::exit_irq();

        // Read before the free of `irq_large`, which is not deferred.
        let (queued, drained, overflow, pending) = deferred_irq_free_stats();
        if !irq_large.is_null() {
            // SAFETY: matching layout, freed once.
            unsafe { BumpAllocator.dealloc(irq_large, large) };
        }
        let completed = drain_deferred_irq_frees();
        if irq_large.is_null() {
            return TestResult::Fail(
                "large GlobalAlloc not served from the reserve in IRQ context",
            );
        }
        if irq_small.is_null() {
            return TestResult::Fail("warm-magazine GlobalAlloc missed in IRQ context");
        }
        if queued != queued_before + 1 || pending != 1 || overflow != overflow_before {
            return TestResult::Fail("IRQ large free was not deferred exactly once");
        }
        if drained != drained_before {
            return TestResult::Fail("deferred free completed before the drain");
        }
        if completed != 1 {
            return TestResult::Fail("maintenance drain did not complete the deferred free");
        }
        let (_, drained, _, pending) = deferred_irq_free_stats();
        if drained != drained_before + 1 || pending != 0 {
            return TestResult::Fail("deferred ring not clean after drain");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "memory/heap",
        smoke_global_alloc_in_irq_takes_the_reserve_and_defers_the_free
    );

    /// More frees under a spinlock than the ring and one page hold: none is
    /// lost, and the maintenance drain completes them all.
    fn smoke_a_long_burst_of_deferred_frees_loses_none() -> TestResult {
        use core::alloc::GlobalAlloc;

        use super::{
            defer_irq_free, deferred_irq_free_stats, drain_deferred_irq_frees, BumpAllocator,
            BURST_BATCH, DEFERRED_IRQ_FREE_RING,
        };

        const BURST: usize = DEFERRED_IRQ_FREE_RING + 2 * BURST_BATCH + 40;
        static HELD: narf_lib::sync::IrqSafeSpinLock<[usize; BURST]> =
            narf_lib::sync::IrqSafeSpinLock::new([0; BURST]);
        let layout = Layout::from_size_align(64, 16).expect("layout");
        for at in 0..BURST {
            // SAFETY: a valid layout; every block is freed below.
            let block = unsafe { BumpAllocator.alloc(layout) } as usize;
            HELD.lock()[at] = block;
        }
        while drain_deferred_irq_frees() != 0 {}
        let held = HELD.lock();
        // Interrupts are masked with the lock, so what waits is this CPU's own.
        let pending_before = deferred_irq_free_stats().3;
        let mut queued = 0;
        for &block in held.iter().filter(|&&block| block != 0) {
            defer_irq_free(block as *mut u8, layout);
            queued += 1;
        }
        let pending = deferred_irq_free_stats().3;
        drop(held);
        while drain_deferred_irq_frees() != 0 {}
        if queued != BURST {
            return TestResult::Skip("no memory for the burst");
        }
        if pending != pending_before + BURST {
            return TestResult::Fail("a full ring lost a deferred free");
        }
        if deferred_irq_free_stats().3 != 0 {
            return TestResult::Fail("the drain left deferred frees behind");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/heap",
        smoke_a_long_burst_of_deferred_frees_loses_none
    );

    /// Null and misaligned frees are refused (leaked) at the
    /// `GlobalAlloc` entry instead of corrupting a backend free
    /// list; the allocator keeps serving valid pairs afterwards.
    fn smoke_global_alloc_refuses_invalid_frees() -> TestResult {
        use core::alloc::GlobalAlloc;

        use super::BumpAllocator;

        let layout = Layout::from_size_align(64, 16).expect("layout");
        // SAFETY: both frees are invalid by construction and must
        // be refused before any backend sees them.
        unsafe {
            BumpAllocator.dealloc(core::ptr::null_mut(), layout);
            BumpAllocator.dealloc(0x1001usize as *mut u8, layout);
        }
        // SAFETY: valid layout; freed once with the same layout.
        let ptr = unsafe { BumpAllocator.alloc(layout) };
        if ptr.is_null() || ptr as usize & 15 != 0 {
            return TestResult::Fail("valid alloc failed after refused invalid frees");
        }
        // SAFETY: matching layout, freed once.
        unsafe { BumpAllocator.dealloc(ptr, layout) };
        TestResult::Pass
    }

    kernel_test_in!("memory/heap", smoke_global_alloc_refuses_invalid_frees);
}
