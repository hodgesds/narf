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

/// Byte storage for the bootstrap bump arena. Lives in `.bss`,
/// 16-byte aligned for any alignment ≤ 16 to be trivially satisfiable.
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
    loop {
        let cur = OFFSET.load(Ordering::Relaxed);
        // Checked: a huge alignment must not wrap the aligned
        // offset back into the arena and return a misaligned block.
        let Some(aligned) = cur.checked_add(align - 1).map(|a| a & !(align - 1)) else {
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
            let base = HEAP.0.get() as *mut u8;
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

/// Attempt one backend allocation, publishing background reclaim on failure.
///
/// This helper deliberately neither retries nor invokes a shrinker: a global
/// allocation may occur while its caller holds any kernel lock, including a
/// lock that a shrinker needs. Returning null preserves `GlobalAlloc`'s failure
/// contract and lets an allocation-aware outer path decide whether it can park
/// and retry safely.
unsafe fn alloc_once_or_request(
    backend: &'static dyn HeapBackend,
    layout: Layout,
    node: usize,
) -> *mut u8 {
    // SAFETY: the caller forwards the `GlobalAlloc::alloc` layout contract.
    let ptr = unsafe { backend.alloc(layout) };
    if !ptr.is_null() && !ptr_aligned(ptr, layout) {
        // A backend returning a misaligned block is corrupt;
        // handing it out is UB for the caller and freeing it is
        // UB for the backend, so leak it and report failure.
        crate::reclaim::request_reclaim(node, background_reclaim_target(layout.size()));
        crate::frame::report_allocation_failure(layout.size(), layout.align());
        return core::ptr::null_mut();
    }
    if ptr.is_null() {
        crate::reclaim::request_reclaim(node, background_reclaim_target(layout.size()));
        // Most callers turn this null into a "memory allocation failed"
        // panic with nothing else on the console; say where memory was.
        crate::frame::report_allocation_failure(layout.size(), layout.align());
    }
    ptr
}

/// Entries in each CPU's deferred IRQ-free ring. A free that cannot
/// park in a magazine from IRQ context (magazine full, large block,
/// domain/quarantine block) is queued here and completed by
/// [`drain_deferred_irq_frees`] at the executor maintenance point.
/// 32 per CPU bounds the BSS at `MAX_CPUS`. A longer burst goes on
/// in [`SpillPage`]s: completing the free there would take the central
/// locks against a holder this IRQ may have interrupted, the deadlock
/// this ring exists to prevent.
const DEFERRED_IRQ_FREE_RING: usize = 32;

#[derive(Copy, Clone)]
struct DeferredFree {
    ptr: usize,
    size: usize,
    align: usize,
}

/// Entries in one [`SpillPage`].
const SPILL_ENTRIES: usize = (crate::frame::PAGE_SIZE as usize - 2 * core::mem::size_of::<usize>())
    / core::mem::size_of::<DeferredFree>();

/// Where the entries go that a full ring has no room for: a page of
/// FRAME memory, chained per CPU. Not linked through the freed blocks,
/// because a domain can write to its own.
#[repr(C)]
struct SpillPage {
    /// The next page, 0 for none.
    next: usize,
    len: usize,
    entries: [DeferredFree; SPILL_ENTRIES],
}
const _: () = assert!(core::mem::size_of::<SpillPage>() <= crate::frame::PAGE_SIZE as usize);

impl SpillPage {
    /// Take what the page at `at` holds: its entries stay readable until the
    /// page is used again. Returns `(next page, entries)`.
    ///
    /// # Safety
    /// `at` is or was on a ring's chain and nothing else uses the page while
    /// the slice lives.
    unsafe fn open<'a>(at: usize) -> (usize, &'a [DeferredFree]) {
        // SAFETY: caller contract; `DeferredFreeRing::push_spill` wrote it.
        let page = unsafe { &*(at as *const SpillPage) };
        (page.next, &page.entries[..page.len.min(SPILL_ENTRIES)])
    }
}

struct DeferredFreeRing {
    entries: [DeferredFree; DEFERRED_IRQ_FREE_RING],
    head: usize,
    len: usize,
    /// Chain of [`SpillPage`]s, the one being filled first; 0 for none.
    spill: usize,
    /// Entries in that chain.
    spilled: usize,
    /// An empty page kept from the last chain, 0 for none, so that the next
    /// long burst needs no memory.
    spare: usize,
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
            spill: 0,
            spilled: 0,
            spare: 0,
        }
    }

    /// Queue one entry behind a full ring; `false` when that takes a page
    /// more, which is `fresh` when the caller brings one.
    ///
    /// # Safety
    /// `fresh` is 0 or a page that nothing uses, and the ring's from here on
    /// if this returns `true`.
    unsafe fn push_spill(&mut self, entry: DeferredFree, fresh: usize) -> bool {
        // SAFETY: a page of this ring's chain, which only this CPU touches.
        let full =
            |at: usize| at == 0 || unsafe { &*(at as *const SpillPage) }.len >= SPILL_ENTRIES;
        if fresh != 0 || full(self.spill) {
            let page = match fresh {
                0 => core::mem::take(&mut self.spare),
                fresh => fresh,
            };
            if page == 0 {
                return false;
            }
            let link = page as *mut SpillPage;
            // SAFETY: a page that nothing else uses; the entries are written
            // before `len` covers them.
            unsafe {
                (*link).next = self.spill;
                (*link).len = 0;
            }
            self.spill = page;
        }
        // SAFETY: as above; the page has room.
        let page = unsafe { &mut *(self.spill as *mut SpillPage) };
        page.entries[page.len] = entry;
        page.len += 1;
        self.spilled += 1;
        true
    }

    /// Take the first page off the chain, 0 for none.
    fn pop_spill(&mut self) -> usize {
        let at = self.spill;
        if at != 0 {
            // SAFETY: a page of this ring's chain, which only this CPU touches.
            let (next, entries) = unsafe { SpillPage::open(at) };
            self.spill = next;
            self.spilled -= entries.len();
        }
        at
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
        self.len.min(DEFERRED_IRQ_FREE_RING) + self.spilled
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

/// Queue `ptr`/`layout` for a sleepable-context free. IRQ-safe: the
/// own-CPU ring under an IRQ mask, and past it the ring's spill pages, for
/// which the frame allocator is asked as any other atomic caller asks it.
/// Only a burst that finds no free page in the machine leaks (counted in
/// [`deferred_irq_free_stats`]).
fn defer_irq_free(ptr: *mut u8, layout: Layout) {
    let entry = DeferredFree {
        ptr: ptr as usize,
        size: layout.size(),
        align: layout.align(),
    };
    // SAFETY: no page is brought.
    let mut queued = with_own_ring(|ring| ring.push(entry) || unsafe { ring.push_spill(entry, 0) });
    if queued == Some(false) {
        if let Ok(frame) = crate::frame::alloc_frame() {
            let page = frame.start_address().kernel_mut_ptr::<u8>() as usize;
            // SAFETY: a new page, reached through the direct map, that the
            // ring takes over: with a page brought this cannot fail. The task
            // may run on another CPU by now, whose ring is as good.
            queued = with_own_ring(|ring| unsafe { ring.push_spill(entry, page) });
            if queued != Some(true) {
                crate::frame::free_frame(frame);
            }
        }
    }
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
/// ring and one spill page per call, since it runs between two tasks;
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
    let Some((n, page)) = with_own_ring(|ring| (ring.drain_into(&mut batch), ring.pop_spill()))
    else {
        return 0;
    };
    let mut freed = complete_deferred(&batch[..n]);
    if page != 0 {
        // SAFETY: this call took it off the chain; read before the page is
        // kept or freed below.
        let (_, entries) = unsafe { SpillPage::open(page) };
        freed += complete_deferred(entries);
        let kept = with_own_ring(|ring| {
            let keep = ring.spare == 0;
            if keep {
                ring.spare = page;
            }
            keep
        });
        if kept != Some(true) {
            let phys = crate::PhysAddr::from_kernel_ptr(page as *const u8);
            crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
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
// unchanged. Failure only publishes an allocation-free background-reclaim
// request and returns null; it never sleeps, runs callbacks, or retries while
// the caller may hold arbitrary locks.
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
            // atomic miss returns null and publishes background
            // reclaim; it never retries, grows, blocks on a lock, or
            // reports through the console from atomic context. This
            // is the backstop for every Box/Vec allocated under a
            // spinlock anywhere in the tree: no caller sweep can be
            // complete enough to replace it.
            return match backend.try_alloc_atomic(layout) {
                // A misaligned magazine block leaks and reads as a
                // miss, exactly as on the sleepable path.
                Some(p) if ptr_aligned(p.as_ptr(), layout) => p.as_ptr(),
                _ => {
                    crate::reclaim::request_reclaim(
                        crate::frame::current_cpu_node(),
                        background_reclaim_target(layout.size()),
                    );
                    core::ptr::null_mut()
                }
            };
        }
        // SAFETY: caller upholds `GlobalAlloc::alloc`'s layout contract, which
        // is the same contract `HeapBackend::alloc` forwards.
        unsafe { alloc_once_or_request(backend, layout, crate::frame::current_cpu_node()) }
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
    fn a_full_ring_spills_into_pages_and_loses_nothing() {
        extern crate std;
        use super::{SpillPage, SPILL_ENTRIES};
        #[repr(align(4096))]
        struct Page([u8; 4096]);
        let page = || std::boxed::Box::into_raw(std::boxed::Box::new(Page([0xff; 4096]))) as usize;
        let entry = |ptr| DeferredFree {
            ptr,
            size: 8,
            align: 8,
        };
        let mut ring = DeferredFreeRing::new();
        ring.spare = page();
        let total = 2 * SPILL_ENTRIES + 1;
        for ptr in 0..total {
            // SAFETY: no page is brought.
            if !unsafe { ring.push_spill(entry(ptr), 0) } {
                // SAFETY: a new page that the ring keeps.
                assert!(unsafe { ring.push_spill(entry(ptr), page()) });
            }
        }
        assert_eq!((ring.pending(), ring.spare), (total, 0));
        let mut at = ring.pop_spill();
        let (mut pages, mut seen) = (0, std::vec![false; total]);
        while at != 0 {
            // SAFETY: from the chain, and freed only below.
            let (_, entries) = unsafe { SpillPage::open(at) };
            for entry in entries {
                assert!(!core::mem::replace(&mut seen[entry.ptr], true));
            }
            // SAFETY: made by `page` above; its entries are not used again.
            drop(unsafe { std::boxed::Box::from_raw(at as *mut Page) });
            (at, pages) = (ring.pop_spill(), pages + 1);
        }
        assert_eq!((pages, ring.pending()), (3, 0));
        assert!(seen.iter().all(|&seen| seen));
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

/// In-kernel regression coverage for the global-allocation failure path. The
/// test backend always fails; the scoped shrinker proves failure publishes work
/// without invoking reclaim inline, and the call count proves there is no
/// hidden backend retry.
mod allocation_failure_tests {
    use core::alloc::Layout;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::alloc_once_or_request;
    use crate::heap_backend::HeapBackend;
    use crate::reclaim::{
        __register_shrinker_first_for_test, __unregister_shrinker_for_test, take_reclaim_request,
        Shrinker,
    };

    const NODE: usize = crate::frame::MAX_NUMA_NODES - 1;
    const SHRINKER_NAME: &str = "heap-no-inline-reclaim-test";
    static BACKEND_CALLS: AtomicUsize = AtomicUsize::new(0);
    static SHRINKER_CALLS: AtomicUsize = AtomicUsize::new(0);

    struct FailingBackend;

    impl HeapBackend for FailingBackend {
        fn name(&self) -> &'static str {
            "failing-test"
        }

        unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
            BACKEND_CALLS.fetch_add(1, Ordering::Relaxed);
            core::ptr::null_mut()
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    static FAILING_BACKEND: FailingBackend = FailingBackend;

    fn shrinker_count(_ctx: &crate::reclaim::ReclaimCtx) -> usize {
        1
    }

    fn shrinker_scan(_ctx: &crate::reclaim::ReclaimCtx, _pages: usize) -> usize {
        SHRINKER_CALLS.fetch_add(1, Ordering::Relaxed);
        0
    }

    fn smoke_global_alloc_failure_has_no_inline_reclaim_or_retry() -> TestResult {
        let _ = take_reclaim_request(NODE);
        BACKEND_CALLS.store(0, Ordering::Relaxed);
        SHRINKER_CALLS.store(0, Ordering::Relaxed);
        if !__register_shrinker_first_for_test(Shrinker {
            name: SHRINKER_NAME,
            count: shrinker_count,
            scan: shrinker_scan,
        }) {
            return TestResult::Fail("test shrinker registry was full");
        }

        let layout = Layout::from_size_align(4097, 8).expect("valid test layout");
        // SAFETY: `layout` is valid and the mock backend always returns null.
        let ptr = unsafe { alloc_once_or_request(&FAILING_BACKEND, layout, NODE) };
        let backend_calls = BACKEND_CALLS.load(Ordering::Relaxed);
        let shrinker_calls = SHRINKER_CALLS.load(Ordering::Relaxed);
        let request = take_reclaim_request(NODE);
        let _ = __unregister_shrinker_for_test(SHRINKER_NAME);

        if !ptr.is_null() {
            return TestResult::Fail("failing backend unexpectedly allocated");
        }
        if backend_calls != 1 {
            return TestResult::Fail("global allocator retried its backend");
        }
        // `reclaim::GLOBAL_ALLOC_RUNS_SHRINKERS` is the advertised form of
        // this behaviour that other crates (the page cache) build on; the
        // advertisement and the behaviour must agree.
        if (shrinker_calls != 0) != crate::reclaim::GLOBAL_ALLOC_RUNS_SHRINKERS {
            return TestResult::Fail(
                "GLOBAL_ALLOC_RUNS_SHRINKERS disagrees with whether the allocator ran a shrinker",
            );
        }
        if shrinker_calls != 0 {
            return TestResult::Fail("global allocator invoked a shrinker inline");
        }
        if request.target_pages != 2 || request.oom_authorized {
            return TestResult::Fail("global allocator published the wrong reclaim target");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "memory/heap",
        smoke_global_alloc_failure_has_no_inline_reclaim_or_retry
    );

    /// IRQ-context `GlobalAlloc` is magazine-only with deferred free:
    /// a large allocation (buddy path) must fail null in IRQ context
    /// rather than grow/reclaim, a warm-magazine small allocation
    /// must succeed, and freeing a large block in IRQ context must
    /// queue on the deferred ring — completed by the drain, not
    /// inline under locks the interrupted context may hold.
    fn smoke_global_alloc_in_irq_is_magazine_only_with_deferred_free() -> TestResult {
        use core::alloc::GlobalAlloc;

        use super::{deferred_irq_free_stats, drain_deferred_irq_frees, BumpAllocator};

        if narf_lib::context::in_irq() {
            return TestResult::Skip("already in IRQ context");
        }
        let small = Layout::from_size_align(64, 16).expect("layout");
        let large = Layout::from_size_align(8192, 16).expect("layout");

        // Warm this CPU's 64-byte magazine, and take a large block to
        // free from IRQ context, all in sleepable context first.
        // SAFETY: valid layouts; each pointer freed exactly once below.
        let warm = unsafe { BumpAllocator.alloc(small) };
        if warm.is_null() {
            return TestResult::Fail("warm alloc failed");
        }
        // SAFETY: matching layout, freed once.
        unsafe { BumpAllocator.dealloc(warm, small) };
        // SAFETY: valid layout; freed once via the deferred ring below.
        let big = unsafe { BumpAllocator.alloc(large) };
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
            unsafe { BumpAllocator.dealloc(big, large) };
            return TestResult::Skip("deferred ring not empty at smoke entry");
        }

        narf_lib::context::enter_irq();
        // SAFETY: valid layout; magazine-only path, null on miss.
        let irq_large = unsafe { BumpAllocator.alloc(large) };
        // SAFETY: valid layout; freed in IRQ context below if served.
        let irq_small = unsafe { BumpAllocator.alloc(small) };
        if !irq_small.is_null() {
            // SAFETY: matching layout, freed once (magazine push).
            unsafe { BumpAllocator.dealloc(irq_small, small) };
        }
        // SAFETY: matching layout, freed once — must defer, not unmap
        // or return frames inline from IRQ context.
        unsafe { BumpAllocator.dealloc(big, large) };
        narf_lib::context::exit_irq();

        if !irq_large.is_null() {
            // SAFETY: matching layout, freed once.
            unsafe { BumpAllocator.dealloc(irq_large, large) };
            return TestResult::Fail("large GlobalAlloc served from IRQ context");
        }
        if irq_small.is_null() {
            // The deferred large free is still queued; complete it so
            // the ring is left clean, then report the magazine miss.
            let _ = drain_deferred_irq_frees();
            return TestResult::Fail("warm-magazine GlobalAlloc missed in IRQ context");
        }
        let (queued, drained, overflow, pending) = deferred_irq_free_stats();
        if queued != queued_before + 1 || pending != 1 || overflow != overflow_before {
            let _ = drain_deferred_irq_frees();
            return TestResult::Fail("IRQ large free was not deferred exactly once");
        }
        if drained != drained_before {
            return TestResult::Fail("deferred free completed before the drain");
        }
        if drain_deferred_irq_frees() != 1 {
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
        smoke_global_alloc_in_irq_is_magazine_only_with_deferred_free
    );

    /// More frees under a spinlock than the ring and one page hold: none is
    /// lost, and the maintenance drain completes them all.
    fn smoke_a_long_burst_of_deferred_frees_loses_none() -> TestResult {
        use core::alloc::GlobalAlloc;

        use super::{
            defer_irq_free, deferred_irq_free_stats, drain_deferred_irq_frees, BumpAllocator,
            DEFERRED_IRQ_FREE_RING, SPILL_ENTRIES,
        };

        const BURST: usize = DEFERRED_IRQ_FREE_RING + SPILL_ENTRIES + 40;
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
