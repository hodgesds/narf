// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Size-class slab allocator over the page-frame buddy.
//!
//! # Clean-room provenance
//!
//! Algorithm references:
//!   - Bonwick, J. (1994). "The Slab Allocator: An Object-Caching
//!     Kernel Memory Allocator." USENIX Summer 1994.
//!     <https://www.usenix.org/legacy/publications/library/proceedings/bos94/full_papers/bonwick.ps>
//!   - Bonwick, J. & Adams, J. (2001). "Magazines and Vmem:
//!     Extending the Slab Allocator to Many CPUs and Arbitrary
//!     Resources." USENIX 2001.
//!     <https://www.usenix.org/legacy/event/usenix01/full_papers/bonwick/bonwick.pdf>
//!
//! No GPL source consulted. See `memory/specification/heap-migration.md` §0.
//!
//! # Shape
//!
//!   * Nine power-of-2 size classes from 16 B to 4 KiB.
//!   * Per-CPU magazines batch transfers through each class's central
//!     lock; local allocation and deallocation need no central lock.
//!   * Central objects form per-frame chains. Permanent PFN metadata
//!     links partial and fully free frames into separate lists, so
//!     reclaim selects a complete frame without scanning other pages.
//!     Early and out-of-range frames retain a bounded FIFO fallback.
//!   * An empty central pool grows from a fresh buddy frame, carving
//!     objects into the local magazine and central pool.
//!   * Allocations larger than the largest class fall through to
//!     `alloc_frame` directly (one or more contiguous frames).
//!     `dealloc` symmetrically returns those frames.
//!
//! `dealloc` consults `Layout::size()` to recover the size class —
//! the standard `GlobalAlloc` contract. No header is stored ahead
//! of each block.
//!
//! The trait surface here is intentionally minimal — `alloc(layout)`
//! and `dealloc(ptr, layout)` — independent of the central representation.

use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::num::NonZeroU64;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_kernel_test::kernel_test_in;
use narf_lib::percpu::{current_cpu, MAX_CPUS};

use crate::alloc_lock::AllocLock;
use crate::buddy::MAX_ORDER;
use crate::frame::{alloc_frame, current_cpu_node, free_pages, PhysFrame};
use crate::vmstat::NodeItem;
use crate::PAGE_SIZE;

mod central;
pub mod domain;
pub mod site_audit;
pub(crate) use central::FrameState;
#[cfg(feature = "kernel-test")]
mod large_tests;
#[cfg(feature = "kernel-test")]
mod retention_tests;

/// Local `usize` view of `PAGE_SIZE` (which the rest of the crate
/// exposes as `u64` because it doubles as a physical-address
/// stride). `usize` is what `Layout` traffics in.
const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;

/// Smallest block size — also the alignment all blocks satisfy.
/// Must hold the free-list link (word 0) plus the free-state canary
/// (word 1) — see the canary section below.
const MIN_BLOCK: usize = 16;
const _: () = assert!(MIN_BLOCK >= 2 * core::mem::size_of::<u64>());
/// Number of size classes: 16, 32, 64, ..., 4096.
const N_CLASSES: usize = 9;

/// Power-of-2 size that class `i` serves. `i = 0..N_CLASSES`.
#[inline]
const fn class_size(i: usize) -> usize {
    MIN_BLOCK << i
}

/// Pick the class for `size`. Returns `None` if size > largest class.
#[inline]
fn class_for(size: usize) -> Option<usize> {
    if size == 0 {
        return Some(0);
    }
    let s = core::cmp::max(size, MIN_BLOCK);
    // ceil(log2(s)) - log2(MIN_BLOCK).
    let log = (s.next_power_of_two().trailing_zeros() as usize)
        .saturating_sub(MIN_BLOCK.trailing_zeros() as usize);
    if log < N_CLASSES {
        Some(log)
    } else {
        None
    }
}

#[repr(C)]
struct FreeBlock {
    /// Next central-list entry as a plain nonzero integer address,
    /// never a pointer: a scribbled link is just a bad integer until
    /// `reconstruct_entry` validates it, so corrupt linkage cannot
    /// manufacture provenance. `None` terminates the chain.
    next: Option<NonZeroU64>,
}

/// Is `addr` a plausible block address for size class `c`? Blocks
/// are carved at `class_size(c)` offsets within a page, so a genuine
/// block is class-aligned (which also implies a legal in-page block
/// offset). Rejects null, misaligned, and mid-block addresses
/// without dereferencing anything. Class sizes are powers of two
/// dividing the page, so the test is a mask — no division.
#[inline]
fn entry_valid(addr: u64, c: usize) -> bool {
    let mask = class_size(c) as u64 - 1;
    addr != 0 && addr & mask == 0
}

/// A live block as a central/magazine entry, or `None` if its
/// address fails class validation.
#[inline]
fn block_entry(blk: NonNull<FreeBlock>, c: usize) -> Option<NonZeroU64> {
    if entry_valid(blk.as_ptr() as u64, c) {
        NonZeroU64::new(blk.as_ptr() as u64)
    } else {
        None
    }
}

/// The one place a stored entry becomes a pointer again: validate,
/// then reconstruct. Invalid entries yield `None` and are discarded
/// (leaked, never handed out) by callers.
#[inline]
fn reconstruct_entry(entry: NonZeroU64, c: usize) -> Option<NonNull<FreeBlock>> {
    if !entry_valid(entry.get(), c) {
        return None;
    }
    // SAFETY: the entry was validated nonzero and class-aligned
    // above, and entries are only ever written from a live free
    // block of this class; ownership transfers to the caller.
    Some(unsafe { NonNull::new_unchecked(entry.get() as usize as *mut FreeBlock) })
}

/// Read a free block's central-list link.
///
/// # Safety
/// `blk` must be a validated free block with exclusive access under
/// the owning class lock.
#[inline]
unsafe fn read_next(blk: NonNull<FreeBlock>) -> Option<NonZeroU64> {
    // SAFETY: caller contract — validated block, exclusive access.
    unsafe { blk.as_ref().next }
}

/// Write a free block's central-list link.
///
/// # Safety
/// `blk` must be a validated free block with exclusive access under
/// the owning class lock.
#[inline]
unsafe fn write_next(mut blk: NonNull<FreeBlock>, next: Option<NonZeroU64>) {
    // SAFETY: caller contract — validated block, exclusive access.
    unsafe { blk.as_mut().next = next };
}

// ── Free-block canary ───────────────────────────────────────────────
//
// Every block that sits in the free state (on a per-CPU magazine or
// the central free list) carries a per-block canary in its SECOND
// word (bytes 8..16): `block_address ^ FREE_CANARY_SALT`. Word 0 is
// the `FreeBlock::next` link; `MIN_BLOCK` is 16 bytes, so both words
// fit in every size class.
//
// Protocol:
//   * Entering the free state (`canary_on_free`): first CHECK the
//     word — if it holds this block's canary AND the block is
//     confirmed to still sit on a free structure
//     (`double_free_confirmed`), the caller is freeing a block that
//     is already free → panic naming the block (double-free caught
//     at the second free, not later as silent heap corruption). A
//     canary-shaped word on a block NOT in the free pool is the live
//     owner's data (see the laundering note below) and the free
//     proceeds normally. Then write the canary.
//   * Leaving the free state (`canary_on_alloc`): CHECK the word
//     still holds the canary — a mismatch means something wrote
//     through a stale pointer while the block sat on a free list
//     (use-after-free) → panic naming the block. Then zero the word
//     so a caller that never touches bytes 8..16 can't trip the
//     double-free check on its own legitimate free.
//   * Blocks freshly carved out of a new frame (grow path) get the
//     canary written UNCONDITIONALLY (`canary_set_fresh`) — the
//     frame's previous life may have left a stale canary — and the
//     one block the grow path hands to its caller gets the word
//     zeroed (`canary_clear_fresh`) for the same reason.
//
// The per-block XOR keeps a canary copied byte-for-byte into a
// different block (memcpy of freed data) from validating there.
//
// ── Canary laundering (the false positive this design must avoid) ──
//
// An owner storing exactly `addr ^ SALT` at offset 8 of its own live
// block is NOT a 2⁻⁶⁴ coincidence if this module ever materializes
// that value in a register while the block is being handed out.
// rustc fills an enum's undefined padding lanes from whatever a
// scratch register last held when a `Clone`/move writes the element
// by value — and `Option<(TcbArc<dyn FileOps>, u64)>::None` defines only
// its niche pointer, leaving bytes 8..23 as padding. When
// `canary_on_alloc` computed the expected value `addr ^ SALT` for its
// compare, the very next thing the caller did (clone a `[None]` poll
// -file vec into the fresh block) copied that leftover into the
// block's bytes 8..16 — recreating a perfect canary INSIDE a live
// allocation. The block's eventual legitimate free then panicked
// with a spurious "double free". Whether the leftover lands in the
// padding is pure register-allocation luck, so entire kernel builds
// were "cursed" or "blessed" by layout.
//
// Two defenses, both required:
//   1. Never materialize: the full value `addr ^ SALT` may exist ONLY
//      inside a genuinely free block. Every check compares in the XOR
//      domain (`black_box(addr ^ word) == SALT`) so the expected
//      value is never formed, and arming writes the canary a byte at
//      a time so no register ever holds more than one byte of it.
//      This starves the padding-laundering channel of the value.
//   2. Confirm before panicking: a canary match on an incoming free
//      is only a double free if the block is actually reachable from
//      a magazine or the central list (`double_free_confirmed`).
//      Owner data that merely collides with the canary — laundered
//      or the honest 2⁻⁶⁴ accident — frees normally instead of
//      killing the kernel.

/// Salt for the free-state canary. Recognisable in raw memory dumps.
const FREE_CANARY_SALT: u64 = 0xF7EE_B10C_5AB5_1AB5;

/// Does `w1` hold `blk`'s free-state canary? Compares in the XOR
/// domain through a `black_box` so the compiler cannot rewrite it as
/// `w1 == addr ^ SALT` — this function must never materialize the
/// block's own canary value (see the canary-laundering note above).
#[inline]
fn canary_matches(blk: NonNull<FreeBlock>, w1: u64) -> bool {
    core::hint::black_box((blk.as_ptr() as u64) ^ w1) == FREE_CANARY_SALT
}

/// Arm `blk`'s free-state canary: write `addr ^ SALT` into word 1 one
/// byte at a time, computing each byte independently, so no register
/// or spill slot ever holds more than a single byte of the full
/// canary value (see the canary-laundering note above).
///
/// # Safety
/// `blk` must be a block of at least `MIN_BLOCK` bytes that is
/// entering (or in) the free state, with exclusive access.
#[inline]
unsafe fn canary_arm(blk: NonNull<FreeBlock>) {
    let addr = blk.as_ptr() as u64;
    // SAFETY: caller owns the block; word 1 is in bounds (see
    // `canary_word`).
    unsafe {
        let w = canary_word(blk).cast::<u8>();
        let mut i = 0usize;
        while i < 8 {
            let b = ((addr >> (8 * i)) as u8) ^ ((FREE_CANARY_SALT >> (8 * i)) as u8);
            w.add(i).write_volatile(b);
            i += 1;
        }
    }
}

/// Pointer to `blk`'s canary word (bytes 8..16).
///
/// # Safety
/// `blk` must point at a slab block of at least `MIN_BLOCK` bytes.
#[inline]
unsafe fn canary_word(blk: NonNull<FreeBlock>) -> *mut u64 {
    // SAFETY: every size class is ≥ MIN_BLOCK = 16 bytes, so word 1
    // is in bounds; caller owns the block.
    unsafe { blk.as_ptr().cast::<u64>().add(1) }
}

/// Total legacy-chain links one double-free confirmation may walk
/// under the class lock. Sized well past any healthy central list
/// a single class accumulates between shrinks, far below the
/// million-step walk it replaces.
const DOUBLE_FREE_SCAN_CAP: usize = 65_536;

static DOUBLE_FREE_SCAN_TRUNCATIONS: AtomicU64 = AtomicU64::new(0);

fn note_double_free_scan_truncated() {
    DOUBLE_FREE_SCAN_TRUNCATIONS.fetch_add(1, Ordering::Relaxed);
}

/// Double-free confirmations cut short by [`DOUBLE_FREE_SCAN_CAP`]
/// (published in `/proc/vmstat`).
pub fn double_free_scan_truncations() -> u64 {
    DOUBLE_FREE_SCAN_TRUNCATIONS.load(Ordering::Relaxed)
}

/// Is `blk` actually reachable from one of this class's free
/// structures — its per-CPU magazines or the central free list?
///
/// The disambiguator behind the double-free panic: an armed canary in
/// an incoming block is only proof of a double free if the block is
/// genuinely still parked somewhere in the free pool; otherwise the
/// word is the LIVE OWNER'S DATA that merely collides with the canary
/// (see the canary-laundering note — enum padding can legitimately
/// reproduce it). Only consulted on a canary match, so the happy free
/// path pays nothing.
///
/// `may_lock_central` guards the central-list walk: the IRQ-context
/// free path (`try_dealloc_atomic`) exists precisely because taking
/// the central head lock from IRQ context can deadlock against the
/// interrupted owner, so that caller only gets the (lock-free)
/// magazine scan — a rare unconfirmable match there frees normally
/// rather than false-panicking. Cross-CPU magazine slots are read
/// racily (volatile); this is a diagnostic net, and a torn read can
/// at worst miss a genuine double free, never invent one.
unsafe fn double_free_confirmed(
    blk: NonNull<FreeBlock>,
    class_idx: usize,
    may_lock_central: bool,
) -> bool {
    let class = &CLASSES[class_idx];
    let target = blk.as_ptr();
    for mag in class.magazines.iter() {
        // SAFETY: racy cross-CPU read of the magazine cell — see above.
        let inner = mag.inner.get();
        for si in 0..MAG_SIZE {
            // SAFETY: fixed-size array read inside the cell.
            let slot = unsafe { core::ptr::addr_of!((*inner).stack[si]).read_volatile() };
            if slot.is_some_and(|addr| addr.get() == target as u64) {
                return true;
            }
        }
    }
    if may_lock_central {
        let g = class.head.lock();
        // SAFETY: this class lock protects the bounded per-frame chain.
        if unsafe { g.frames.contains(blk) } {
            return true;
        }
        // Bounded twice over: by each chain's recorded length (+1
        // slack; a corrupt or cyclic chain terminates, and an entry
        // failing validation stops the walk rather than being
        // dereferenced), and by a total budget across both chains —
        // the pending chain previously had no cap at all and a cycle
        // there hung the free path under the lock. A double free
        // deeper than the budget goes unconfirmed and the free
        // proceeds, exactly as on the IRQ path above; the truncation
        // is counted (`double_free_scan_truncations`, /proc/vmstat)
        // so the blind spot is measured, not silent.
        let mut budget = DOUBLE_FREE_SCAN_CAP;
        let mut cur = g.head;
        for _ in 0..=g.len {
            let Some(entry) = cur else { break };
            if entry.get() == target as u64 {
                return true;
            }
            if budget == 0 {
                note_double_free_scan_truncated();
                return false;
            }
            budget -= 1;
            let Some(b) = reconstruct_entry(entry, class_idx) else {
                break;
            };
            // SAFETY: validated central-list block; we hold the head lock.
            cur = unsafe { read_next(b) };
        }
        let mut cur = g.scan.pending_head;
        for _ in 0..=g.scan.pending_count {
            let Some(entry) = cur else { break };
            if entry.get() == target as u64 {
                return true;
            }
            if budget == 0 {
                note_double_free_scan_truncated();
                return false;
            }
            budget -= 1;
            let Some(b) = reconstruct_entry(entry, class_idx) else {
                break;
            };
            // SAFETY: validated pending node under this same class lock.
            cur = unsafe { read_next(b) };
        }
    }
    false
}

/// Block enters the free state: reject a double free, then arm the
/// canary.
///
/// # Safety
/// `blk` must be a block of size class `class_idx` that the caller
/// is returning to this slab (exclusive access). `may_lock_central`
/// must be false when the caller cannot tolerate taking the central
/// head lock (IRQ context).
#[inline]
unsafe fn canary_on_free(blk: NonNull<FreeBlock>, class_idx: usize, may_lock_central: bool) {
    // SAFETY: caller owns the block being freed; see `canary_word`.
    unsafe {
        let w = canary_word(blk);
        let w1 = w.read();
        // Double-free check FIRST, audit note second: on a double free the
        // slot still holds the record of the block's FIRST free (its live
        // shape — for a `{data, vtable}` object word 1 is the vtable that
        // names the type). Noting before checking overwrote that record
        // with the block's free-state shape (next=0, word1=canary), which
        // told us nothing.
        //
        // A canary match alone is NOT proof: a live owner's bytes can
        // legitimately collide with the canary (the padding-laundering
        // false positive this module once panicked on). Confirm the
        // block is actually parked in the free pool before declaring a
        // double free; an unconfirmed match is owner data and the free
        // proceeds normally.
        if canary_matches(blk, w1) && double_free_confirmed(blk, class_idx, may_lock_central) {
            panic!(
                "slab: double free of block {:p} (class {} B) on cpu {} — the block is still on a free list{}",
                blk.as_ptr(),
                class_size(class_idx),
                current_cpu(),
                free_site_note(blk),
            );
        }
        // Capture the block's live shape BEFORE overwriting word 1 with
        // the canary.
        #[cfg(feature = "slab-free-audit")]
        free_audit::note_free(blk, blk.as_ptr().cast::<u64>().read(), w1);
        canary_arm(blk);
    }
}

/// Block leaves the free state: verify it wasn't scribbled while
/// free, then disarm the canary.
///
/// # Safety
/// `blk` must be a free block of size class `class_idx` just popped
/// from a magazine or the central list (exclusive access).
#[inline]
unsafe fn canary_on_alloc(blk: NonNull<FreeBlock>, class_idx: usize) {
    // SAFETY: caller owns the just-popped block; see `canary_word`.
    unsafe {
        let w = canary_word(blk);
        let got = w.read();
        if !canary_matches(blk, got) {
            // The expected value is deliberately NOT printed: forming
            // `addr ^ SALT` belongs to the panic path only, and the
            // reader can XOR the two printed values.
            panic!(
                "slab: free-block canary clobbered on block {:p} (class {} B): got {:#x} — \
                 write-after-free while the block sat on a free list{}{}",
                blk.as_ptr(),
                class_size(class_idx),
                got,
                free_site_note(blk),
                CorruptionWindow(blk.as_ptr().cast()),
            );
        }
        w.write(0);
    }
}

/// Verify a block that stays free (magazine ↔ central transfer)
/// still carries its canary.
///
/// # Safety
/// `blk` must be a free block of size class `class_idx` reachable
/// only by the caller (magazine slot or central list under lock).
#[inline]
unsafe fn canary_check_free(blk: NonNull<FreeBlock>, class_idx: usize) {
    // SAFETY: caller has exclusive reach to the free block.
    unsafe {
        let got = canary_word(blk).read();
        if !canary_matches(blk, got) {
            panic!(
                "slab: free-block canary clobbered on block {:p} (class {} B): got {:#x} — \
                 write-after-free while the block sat on a free list{}{}",
                blk.as_ptr(),
                class_size(class_idx),
                got,
                free_site_note(blk),
                CorruptionWindow(blk.as_ptr().cast()),
            );
        }
    }
}

/// Arm the canary on a block carved from a fresh frame — no
/// double-free check, since the frame's previous life may have left
/// a stale canary at offset 8.
///
/// # Safety
/// `blk` must be a block inside a frame this grow path exclusively
/// owns.
#[inline]
unsafe fn canary_set_fresh(blk: NonNull<FreeBlock>) {
    // SAFETY: the grow path owns the whole fresh frame.
    unsafe {
        canary_arm(blk);
    }
}

/// Zero the canary word of a fresh-frame block being handed straight
/// to the caller (never entered the free state in this life).
///
/// # Safety
/// Same contract as `canary_set_fresh`.
#[inline]
unsafe fn canary_clear_fresh(blk: NonNull<FreeBlock>) {
    // SAFETY: the grow path owns the whole fresh frame.
    unsafe {
        canary_word(blk).write(0);
    }
}

// ── Free-site audit ─────────────────────────────────────────────────
//
// When the canary trips (write-after-free / double-free of a slab
// block), the block address alone doesn't say WHAT was corrupted. For
// the long-standing rip=0x3 crash the offending object is 16 bytes
// shaped {data_ptr@0, vtable@8} — a `Box<dyn Trait>`, `Arc<T>` inner,
// or `RawWaker`. The vtable pointer at offset 8 uniquely identifies
// the concrete Rust type, but `canary_on_free` overwrites offset 8
// with the canary before the trip is detected.
//
// This ring captures each freed block's first two words at the moment
// of free, BEFORE the canary write, keyed by block address. On a trip
// the tripping block's captured words are recalled and printed; the
// operator runs `addr2line` on the word-1 value to name the type. A
// ring (not a direct map) survives collisions: an entry lives until
// `RING` later frees scroll it out, and the trip normally follows the
// bad free closely.
#[cfg(feature = "slab-free-audit")]
mod free_audit {
    use super::FreeBlock;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU64, Ordering};

    // Direct-mapped free-site table, indexed by `(block_addr >> 4) %
    // SLOTS`. Unlike a ring (which retains only the last N frees
    // globally), a direct-mapped slot survives until a DIFFERENT block
    // that hashes to the same slot is freed. That is what the rip=0x3
    // UAF needs: the offending object is long-lived — freed once,
    // never freed again (a dangling reference writes it) — so its free
    // must be retained across the millions of unrelated frees between
    // then and the eventual canary trip. 1 Mi slots × 3 words = 24 MiB
    // static; affordable for an off-by-default diagnostic build.
    const SLOTS: usize = 1 << 20;
    const SLOT_MASK: usize = SLOTS - 1;

    #[inline]
    fn idx(addr: u64) -> usize {
        ((addr >> 4) as usize) & SLOT_MASK
    }

    static SLOT_ADDR: [AtomicU64; SLOTS] = {
        const Z: AtomicU64 = AtomicU64::new(0);
        [Z; SLOTS]
    };
    static SLOT_W0: [AtomicU64; SLOTS] = {
        const Z: AtomicU64 = AtomicU64::new(0);
        [Z; SLOTS]
    };
    static SLOT_W1: [AtomicU64; SLOTS] = {
        const Z: AtomicU64 = AtomicU64::new(0);
        [Z; SLOTS]
    };
    static SLOT_CPU: [AtomicU64; SLOTS] = {
        const Z: AtomicU64 = AtomicU64::new(0);
        [Z; SLOTS]
    };

    /// Record a block's first two words at free time. `w0`/`w1` are
    /// read by the caller BEFORE the canary overwrites word 1, so `w1`
    /// still holds the freed object's live bytes (its vtable, for a
    /// `{data, vtable}` fat pointer).
    #[inline]
    pub(super) fn note_free(blk: NonNull<FreeBlock>, w0: u64, w1: u64) {
        let addr = blk.as_ptr() as u64;
        let i = idx(addr);
        SLOT_ADDR[i].store(addr, Ordering::Relaxed);
        SLOT_W0[i].store(w0, Ordering::Relaxed);
        SLOT_W1[i].store(w1, Ordering::Relaxed);
        SLOT_CPU[i].store(narf_lib::percpu::current_cpu() as u64, Ordering::Relaxed);
    }

    /// Recall the captured `(word0, word1, cpu)` for `blk`, or `None`
    /// if a colliding free evicted it. Only runs on the (rare)
    /// canary-trip panic path.
    #[inline]
    pub(super) fn recall(blk: NonNull<FreeBlock>) -> Option<(u64, u64, u64)> {
        let addr = blk.as_ptr() as u64;
        let i = idx(addr);
        if SLOT_ADDR[i].load(Ordering::Relaxed) == addr {
            Some((
                SLOT_W0[i].load(Ordering::Relaxed),
                SLOT_W1[i].load(Ordering::Relaxed),
                SLOT_CPU[i].load(Ordering::Relaxed),
            ))
        } else {
            None
        }
    }
}

/// On a canary trip, format the freed block's captured shape (a
/// `{data, vtable}` fat pointer's word 1 is a vtable pointer —
/// `addr2line` it to name the concrete type). Empty when the audit
/// feature is off or the block scrolled out of the ring.
#[inline]
fn free_site_note(blk: NonNull<FreeBlock>) -> FreeSiteNote {
    #[cfg(feature = "slab-free-audit")]
    {
        match free_audit::recall(blk) {
            Some((w0, w1, cpu)) => FreeSiteNote {
                words: Some((w0, w1, cpu)),
            },
            None => FreeSiteNote { words: None },
        }
    }
    #[cfg(not(feature = "slab-free-audit"))]
    {
        let _ = blk;
        FreeSiteNote {}
    }
}

/// Displays as ` [freed as data=.. vtable=.. (addr2line vtable → type)]`
/// when the audit feature captured the block, otherwise empty.
struct FreeSiteNote {
    #[cfg(feature = "slab-free-audit")]
    words: Option<(u64, u64, u64)>,
}

impl core::fmt::Display for FreeSiteNote {
    #[cfg_attr(not(feature = "slab-free-audit"), allow(unused_variables))]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        #[cfg(feature = "slab-free-audit")]
        if let Some((w0, w1, cpu)) = self.words {
            return write!(
                f,
                " [first freed on cpu {} as data={:#x} vtable={:#x} — addr2line vtable → concrete type]",
                cpu, w0, w1
            );
        }
        Ok(())
    }
}

/// Panic-path diagnostic: formats the nonzero 8-byte words in a
/// two-page window starting at the clobbered block's page. A stack
/// that overflowed INTO this page from the object above leaves its
/// pushed return addresses / frame pointers here — `addr2line` the
/// `.text` words to name the overflowing call chain. Costs nothing
/// until a canary actually trips (only ever formatted inside the
/// panic message).
struct CorruptionWindow(*const u8);

impl core::fmt::Display for CorruptionWindow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let page = (self.0 as usize) & !(PAGE_SIZE_USIZE - 1);
        let end = page + 2 * PAGE_SIZE_USIZE;
        writeln!(
            f,
            "\n  corruption window [{page:#x}..{end:#x}) nonzero words:"
        )?;
        let mut printed = 0usize;
        let mut addr = page;
        while addr < end {
            // SAFETY: the window covers the clobbered block's own slab
            // page plus the physically-adjacent next page; both are in
            // the kernel direct map (heap frames), so a volatile read
            // cannot fault. Read-only — the dump perturbs nothing.
            let v = unsafe { (addr as *const u64).read_volatile() };
            if v != 0 {
                writeln!(f, "    [{addr:#010x}] {v:#018x}")?;
                printed += 1;
                if printed >= 384 {
                    writeln!(f, "    ... (truncated)")?;
                    break;
                }
            }
            addr += 8;
        }
        Ok(())
    }
}

/// Per-CPU magazine size — number of pre-cached free blocks per
/// (CPU, class). 16 keeps the working set small while amortising
/// the central-list lock cost across many alloc/free pairs. Tune
/// once contention measurements arrive on real SMP hardware.
const MAG_SIZE: usize = 16;

/// One per-CPU magazine. The stack lives in an `UnsafeCell` so the
/// owning CPU can mutate without an atomic; cross-CPU access is
/// forbidden by construction (the slab dispatcher consults
/// `current_cpu()` before touching the cell).
#[repr(align(64))] // cache-line-pad to avoid false sharing
struct Magazine {
    inner: UnsafeCell<MagazineInner>,
    /// Alloc/free operations served from this CPU's magazine. Keeping the
    /// telemetry with the already cache-line-isolated fast-path state avoids
    /// bouncing one size-class-wide counter between CPUs.
    hit_count: AtomicU64,
    /// Operations that had to refill, spill, or grow from this CPU.
    miss_count: AtomicU64,
    /// Published free-block occupancy for allocation accounting. The owning
    /// CPU updates this with a cache-local store after changing `inner.top`;
    /// readers may observe a transiently stale value, which is acceptable for
    /// diagnostic and reclaim-hint snapshots.
    available: AtomicUsize,
}

/// Per-CPU magazine stack of free-block addresses.
///
/// Entries are plain nonzero integers, not `NonNull<FreeBlock>`: the
/// magazine itself carries no pointer provenance, and every push/pop
/// goes through the bounds-checked accessors below. A block address
/// is only turned back into a pointer at pop time, after validation
/// (nonzero by construction, class-size aligned, and at a legal
/// block offset within its page). An entry that fails validation —
/// corruption, a scribbled `top`, a misaligned free — is rejected:
/// pushes return `false` (caller spills/defers) and pops discard the
/// entry, leaking that block rather than ever handing it out. The
/// remaining unsafe is outside this type: per-CPU `UnsafeCell`
/// access, the one guarded pointer reconstruction in `pop`, and the
/// canary reads/writes on the block itself.
struct MagazineInner {
    stack: [Option<NonZeroU64>; MAG_SIZE],
    top: usize,
}

impl MagazineInner {
    /// Is `addr` a plausible block address for size class `c`?
    /// Blocks are carved at `class_size(c)` offsets within a page,
    /// so a genuine block is class-aligned and its page offset is a
    /// multiple of the class size. This rejects null (already
    /// excluded by `NonZeroU64`), misaligned, and mid-block
    /// addresses without dereferencing anything.
    #[inline]
    fn entry_valid(addr: u64, c: usize) -> bool {
        entry_valid(addr, c)
    }

    /// Could `blk` be pushed right now? Lets callers validate
    /// before arming the canary / publishing the block as free.
    #[inline]
    fn can_push(&self, blk: NonNull<FreeBlock>, c: usize) -> bool {
        self.top < MAG_SIZE && Self::entry_valid(blk.as_ptr() as u64, c)
    }

    /// Push a free block. Returns `false` — parking nothing — if
    /// the magazine is full (or `top` is corrupt past capacity) or
    /// the address fails validation.
    #[inline]
    fn push(&mut self, blk: NonNull<FreeBlock>, c: usize) -> bool {
        if !self.can_push(blk, c) {
            return false;
        }
        // `can_push` bounds `top < MAG_SIZE`; the array index
        // bounds-checks again.
        self.stack[self.top] = NonZeroU64::new(blk.as_ptr() as u64);
        self.top += 1;
        true
    }

    /// Pop the top free block, reconstructing its pointer only
    /// after validation. Empty magazine returns `None`. A corrupt
    /// `top` past capacity is clamped, and entries failing
    /// validation are discarded (leaked, never reused) until a
    /// valid entry or an empty stack is reached — bounded by
    /// `MAG_SIZE` iterations, so the atomic path stays O(1).
    #[inline]
    fn pop(&mut self, c: usize) -> Option<NonNull<FreeBlock>> {
        if self.top == 0 || self.top > MAG_SIZE {
            return self.pop_slow(c);
        }
        self.top -= 1;
        let Some(entry) = self.stack[self.top].take() else {
            return self.pop_slow(c);
        };
        match Self::reconstruct(entry, c) {
            Some(blk) => Some(blk),
            // Invalid entry discarded; scan for a valid one.
            None => self.pop_slow(c),
        }
    }

    /// Cold pop path: empty/corrupt magazine. Clamps a corrupt
    /// `top` and discards invalid entries (leaked, never reused)
    /// until a valid entry or an empty stack is reached.
    #[cold]
    fn pop_slow(&mut self, c: usize) -> Option<NonNull<FreeBlock>> {
        if self.top > MAG_SIZE {
            self.top = MAG_SIZE;
        }
        while self.top > 0 {
            self.top -= 1;
            let Some(entry) = self.stack[self.top].take() else {
                continue;
            };
            if let Some(blk) = Self::reconstruct(entry, c) {
                return Some(blk);
            }
        }
        None
    }

    /// Take the entry at slot `i` (flush/spill paths), with the
    /// same validation as `pop`. Out-of-range or invalid slots
    /// yield `None` and are cleared.
    #[inline]
    fn take_at(&mut self, i: usize, c: usize) -> Option<NonNull<FreeBlock>> {
        let entry = self.stack.get_mut(i).and_then(|slot| slot.take())?;
        Self::reconstruct(entry, c)
    }

    /// The one place a magazine entry becomes a pointer again:
    /// validate, then reconstruct. Invalid entries yield `None`.
    #[inline]
    fn reconstruct(entry: NonZeroU64, c: usize) -> Option<NonNull<FreeBlock>> {
        reconstruct_entry(entry, c)
    }
}

/// Central free objects for one size class.
///
/// This is a queue, rather than the old stack, because the reclaim cursor must
/// be able to rotate a bounded prefix without walking to the list tail.  New
/// frees join at `tail`; allocation and reclaim consume from `head`.
///
/// Linkage is integer entries (`NonZeroU64` addresses), never pointers:
/// head/tail/pending and every `FreeBlock::next` word hold plain integers
/// that are validated (nonzero, class-aligned) before the one guarded
/// reconstruction in `reconstruct_entry`.  An entry failing validation is
/// discarded and the chain behind it leaked rather than dereferenced or
/// handed out; every traversal is bounded by the recorded length, so a
/// corrupt cycle terminates instead of looping under the class lock.
struct CentralList {
    head: Option<NonZeroU64>,
    tail: Option<NonZeroU64>,
    len: usize,
    /// Owning size class, for entry validation.  `usize::MAX` for lists
    /// constructed without one (domain slab, whose frames are always
    /// tracked and therefore validated exactly against their PFN record;
    /// its legacy queue is a shouldn't-happen path validated at the
    /// weakest `MIN_BLOCK` alignment).
    class: usize,
    scan: ReclaimScan,
    frames: central::FrameLists,
}

/// Persistent, allocation-free cursor for one bounded empty-frame search.
///
/// Matching blocks are held off the allocatable queue until either the whole
/// frame is found or one snapshot of the queue has been examined.  `remaining`
/// excludes frees appended after the snapshot, so a continuous producer cannot
/// make one reclaim pass unbounded.
struct ReclaimScan {
    active: bool,
    frame_base: usize,
    pending_head: Option<NonZeroU64>,
    pending_tail: Option<NonZeroU64>,
    pending_count: usize,
    remaining: usize,
}

impl ReclaimScan {
    const fn new() -> Self {
        Self {
            active: false,
            frame_base: 0,
            pending_head: None,
            pending_tail: None,
            pending_count: 0,
            remaining: 0,
        }
    }

    fn clear(&mut self) {
        *self = Self::new();
    }

    /// Append one detached central-list node to the private candidate chain.
    /// Returns `false` — leaking the node, publishing nothing — if the
    /// node fails class validation or the chain already holds a full
    /// frame's worth of candidates (the scan's hard bound).
    ///
    /// # Safety
    /// `node` is exclusively owned by this scan and is a valid free block.
    unsafe fn push_pending(&mut self, node: NonNull<FreeBlock>, c: usize) -> bool {
        let Some(entry) = block_entry(node, c) else {
            return false;
        };
        if self.pending_count >= PAGE_SIZE_USIZE / class_size(c) {
            return false;
        }
        // SAFETY: the caller detached `node` from the central queue.
        unsafe { write_next(node, None) };
        match self.pending_tail {
            None => self.pending_head = Some(entry),
            Some(tail) => {
                let Some(tail) = reconstruct_entry(tail, c) else {
                    // Corrupt tail: leak the existing chain rather
                    // than write through a bad address.
                    self.pending_head = Some(entry);
                    self.pending_tail = Some(entry);
                    self.pending_count = 1;
                    return true;
                };
                // SAFETY: `tail` is the exclusive last node of this chain.
                unsafe { write_next(tail, Some(entry)) };
            }
        }
        self.pending_tail = Some(entry);
        self.pending_count += 1;
        true
    }
}

impl CentralList {
    const fn new() -> Self {
        Self::new_for_class(usize::MAX)
    }

    const fn new_for_class(class: usize) -> Self {
        Self {
            head: None,
            tail: None,
            len: 0,
            class,
            scan: ReclaimScan::new(),
            frames: central::FrameLists::new(),
        }
    }

    /// Class used to validate legacy-queue entries.  Unknown-class
    /// lists validate at `MIN_BLOCK` alignment (class 0).
    #[inline]
    fn validation_class(&self) -> usize {
        if self.class < N_CLASSES {
            self.class
        } else {
            0
        }
    }

    /// Drop the legacy queue wholesale: corrupt linkage means the
    /// chain behind the bad entry is unreachable without trusting
    /// it, so it leaks.  The tracked frame lists are unaffected.
    fn truncate_legacy(&mut self) {
        self.head = None;
        self.tail = None;
        self.len = 0;
        self.scan.remaining = 0;
    }

    /// # Safety
    /// Caller holds the class lock protecting both central representations.
    unsafe fn front(&mut self) -> Option<NonNull<FreeBlock>> {
        // SAFETY: all tracked lists belong to this locked class.
        if let Some(blk) = unsafe { self.frames.front() } {
            return Some(blk);
        }
        let entry = self.head?;
        match reconstruct_entry(entry, self.validation_class()) {
            Some(blk) => Some(blk),
            None => {
                // Corrupt head: leak the legacy chain, serve nothing.
                self.truncate_legacy();
                None
            }
        }
    }

    /// # Safety
    /// Caller holds the class lock; every queued node is a valid free block.
    unsafe fn pop_front(&mut self) -> Option<NonNull<FreeBlock>> {
        // SAFETY: both representations are exclusively protected by this lock.
        unsafe { self.frames.pop().or_else(|| self.pop_legacy()) }
    }

    /// # Safety
    /// Caller owns the free block and holds its class lock.
    unsafe fn push_back(&mut self, node: NonNull<FreeBlock>) {
        // Fail closed before publishing: an address that is not a
        // block of this class leaks here instead of entering either
        // central representation.
        if block_entry(node, self.validation_class()).is_none() {
            return;
        }
        // SAFETY: the frame record selects the tracked path only after grow
        // initialized it; pre-publication and out-of-range frames stay legacy.
        if !unsafe { self.frames.push(node) } {
            // SAFETY: this still-exclusively-owned block has no tracked record.
            unsafe { self.push_legacy(node) };
        }
    }

    /// Remove the queue head.  If a reclaim snapshot is active, allocation and
    /// reclaim both consume one element from that finite snapshot.
    ///
    /// Bounded and fail-closed: a head entry failing validation, or a
    /// head present with `len == 0` (corrupt/cyclic accounting),
    /// truncates and leaks the legacy chain instead of dereferencing
    /// or looping.  Each successful pop decrements `len`, so a cycle
    /// exhausts the bound and then truncates.
    ///
    /// # Safety
    /// Every queued node is a valid free block owned by this list.
    unsafe fn pop_legacy(&mut self) -> Option<NonNull<FreeBlock>> {
        let entry = self.head?;
        if self.len == 0 {
            self.truncate_legacy();
            return None;
        }
        let c = self.validation_class();
        let Some(node) = reconstruct_entry(entry, c) else {
            self.truncate_legacy();
            return None;
        };
        // SAFETY: `node` is the validated live queue head under the lock.
        let next = unsafe { read_next(node) };
        self.head = next;
        if next.is_none() {
            self.tail = None;
        }
        // SAFETY: the detached node is now exclusively owned by the caller.
        unsafe { write_next(node, None) };
        self.len -= 1;
        if self.scan.active && self.scan.remaining > 0 {
            self.scan.remaining -= 1;
        }
        Some(node)
    }

    /// Append one node after both the active snapshot and any nodes it rotated.
    /// A node failing validation, or a corrupt existing tail, fails
    /// closed: the node (or the old chain) leaks, nothing bad is linked.
    ///
    /// # Safety
    /// `node` is exclusively owned by the caller and is a valid free block.
    unsafe fn push_legacy(&mut self, node: NonNull<FreeBlock>) {
        let c = self.validation_class();
        let Some(entry) = block_entry(node, c) else {
            return;
        };
        // SAFETY: `node` is not reachable from any free structure yet.
        unsafe { write_next(node, None) };
        match self.tail {
            None => self.head = Some(entry),
            Some(tail) => {
                let Some(tail) = reconstruct_entry(tail, c) else {
                    // Corrupt tail: leak the old chain, start fresh.
                    self.head = Some(entry);
                    self.tail = Some(entry);
                    self.len = 1;
                    self.scan.remaining = 0;
                    return;
                };
                // SAFETY: `tail` is the exclusive last queue node.
                unsafe { write_next(tail, Some(entry)) };
            }
        }
        self.tail = Some(entry);
        self.len += 1;
    }

    /// Append an already-linked private chain in O(1).  Head/tail
    /// entries failing validation leak the incoming chain; a corrupt
    /// existing tail leaks the old chain.  Nothing is linked through
    /// an unvalidated address.
    ///
    /// # Safety
    /// `head..=tail` is a valid exclusive chain containing exactly `count`
    /// nodes and `tail.next` is `None`.
    unsafe fn append_chain(
        &mut self,
        head: Option<NonZeroU64>,
        tail: Option<NonZeroU64>,
        count: usize,
    ) {
        if count == 0 {
            return;
        }
        let c = self.validation_class();
        let (Some(head), Some(tail)) = (head, tail) else {
            return; // malformed chain descriptor: leak it
        };
        if reconstruct_entry(head, c).is_none() || reconstruct_entry(tail, c).is_none() {
            return; // corrupt endpoints: leak the incoming chain
        }
        match self.tail {
            None => self.head = Some(head),
            Some(old_tail) => {
                let Some(old_tail) = reconstruct_entry(old_tail, c) else {
                    self.head = Some(head);
                    self.tail = Some(tail);
                    self.len = count;
                    self.scan.remaining = 0;
                    return;
                };
                // SAFETY: both chains are exclusive under the class lock.
                unsafe { write_next(old_tail, Some(head)) };
            }
        }
        self.tail = Some(tail);
        self.len += count;
    }
    /// Detach complete pages without holding a buddy/cgroup lock, only those of
    /// `node` if one is given.
    /// # Safety
    /// The owning class lock is held. Caller consumes each output exactly once.
    unsafe fn detach_pages(
        &mut self,
        node: Option<usize>,
        c: usize,
        frames: &mut [usize],
        node_budget: usize,
    ) -> usize {
        if self.class == usize::MAX {
            self.class = c;
        }
        let n_blocks = PAGE_SIZE_USIZE / class_size(c);
        // Tracked frames require no search through unrelated objects. Validate
        // their own chains within the same total per-acquisition node budget.
        // SAFETY: the class lock owns every tracked frame; caller consumes output.
        let (mut detached_pages, mut examined) =
            unsafe { self.frames.detach(node, 0, c, frames, node_budget) };

        while detached_pages < frames.len() && examined < node_budget {
            let whole = self.scan.active && self.scan.pending_count == n_blocks;
            if whole && central::is_on(self.scan.frame_base, node) {
                // A frame has exactly `n_blocks` slab objects.  Holding that many
                // distinct central-free nodes from one frame proves no object in
                // the frame is allocated or cached in a magazine.
                frames[detached_pages] = self.scan.frame_base;
                detached_pages += 1;
                self.scan.clear();
                continue;
            }

            if self.scan.active && (whole || self.scan.remaining == 0) {
                // One finite queue snapshot contained only part of this frame, or
                // the frame is whole but of another node.
                // Put the candidate back at the tail in O(1); later frees can then
                // join it and a future pass can prove the frame complete.
                let head = self.scan.pending_head;
                let tail = self.scan.pending_tail;
                let count = self.scan.pending_count;
                self.scan.clear();
                // SAFETY: the scan exclusively owns this linked chain.
                unsafe { self.append_chain(head, tail, count) };
                continue;
            }

            if !self.scan.active {
                // SAFETY: class lock gives exclusive ownership of the queue head.
                let Some(node) = (unsafe { self.pop_legacy() }) else {
                    break;
                };
                // SAFETY: the node is a central-free block; validate before using
                // any of its linkage or page identity.
                unsafe { canary_check_free(node, c) };
                self.scan.active = true;
                self.scan.frame_base = (node.as_ptr() as usize) & !(PAGE_SIZE_USIZE - 1);
                self.scan.remaining = self.len;
                // SAFETY: `pop_front` gave the scan exclusive ownership.
                if !unsafe { self.scan.push_pending(node, c) } {
                    // Rejected candidate leaks; abandon this snapshot.
                    self.scan.clear();
                }
                examined += 1;
                continue;
            }

            // SAFETY: `remaining > 0` describes nodes at the queue head that
            // existed when this snapshot began.  Allocations decrement it when
            // they consume such a node, so a node is present here unless they
            // exhausted the snapshot immediately before this lock acquisition.
            let Some(node) = (unsafe { self.pop_legacy() }) else {
                self.scan.remaining = 0;
                continue;
            };
            // SAFETY: `node` was just detached from the valid central queue.
            unsafe { canary_check_free(node, c) };
            let frame_base = (node.as_ptr() as usize) & !(PAGE_SIZE_USIZE - 1);
            if frame_base == self.scan.frame_base {
                // SAFETY: the scan now exclusively owns `node`.
                if !unsafe { self.scan.push_pending(node, c) } {
                    // Full/corrupt candidate chain: node leaks, and
                    // the snapshot can no longer prove completeness.
                    self.scan.remaining = 0;
                }
            } else {
                // SAFETY: rotate the non-matching free node behind the finite
                // snapshot.  This is O(1) because the central list stores a tail.
                unsafe { self.push_legacy(node) };
            }
            examined += 1;
        }

        detached_pages
    }
}

impl Magazine {
    const fn new() -> Self {
        Self {
            inner: UnsafeCell::new(MagazineInner {
                stack: [None; MAG_SIZE],
                top: 0,
            }),
            hit_count: AtomicU64::new(0),
            miss_count: AtomicU64::new(0),
            available: AtomicUsize::new(0),
        }
    }
}

// `MagazineInner` is 136 bytes on both supported 64-bit architectures. The
// cache-line alignment already rounded the old telemetry-free Magazine to 192
// bytes, so the counters consume existing tail padding rather than growing
// the static per-CPU magazine array.
const _: () = assert!(core::mem::size_of::<Magazine>() == 192);

// SAFETY: the dispatcher only reads/writes `inner` for the active CPU, so the
// `UnsafeCell` is never shared across CPUs in flight. Statistics may read every
// magazine's counters concurrently, but those fields are atomic. The `Sync`
// bound is what lets us store a `[Magazine; MAX_CPUS]` in a `static`.
unsafe impl Sync for Magazine {}

/// Per-size-class state. Central free-list head is behind a
/// spin-lock; the magazine array gives each CPU a fast path that
/// doesn't touch the lock until the magazine empties or fills.
///
/// The per-magazine hit/miss counters are the
/// observability surface Bonwick & Adams (2001) §4 ("Object
/// Caching with Per-CPU Magazines") describes as essential for
/// validating that the magazine layer is actually pulling its
/// weight: contention only matters when misses dominate, so
/// the ratio is what tuning runs key on.
struct SizeClass {
    head: AllocLock<CentralList>,
    /// Total blocks ever produced by this class (alloc-backed).
    grown: AtomicUsize,
    /// Free blocks on the central list. Updated only on batched slow paths;
    /// the allocation/free hot path changes the local magazine's `available`
    /// snapshot instead of bouncing a class-wide counter between CPUs.
    central_free: AtomicUsize,
    /// Per-CPU magazines. Indexed by `current_cpu()`.
    magazines: [Magazine; MAX_CPUS],
}

impl SizeClass {
    const fn new(class: usize) -> Self {
        Self {
            head: AllocLock::new(CentralList::new_for_class(class)),
            grown: AtomicUsize::new(0),
            central_free: AtomicUsize::new(0),
            magazines: [const { Magazine::new() }; MAX_CPUS],
        }
    }

    /// Approximate current allocation count from the allocator's block
    /// inventory. Each component is exact when quiescent; concurrent snapshots
    /// can momentarily cross an alloc/free publication boundary, so subtraction
    /// is deliberately saturating.
    fn in_use(&self, grown: usize) -> usize {
        let magazine_free = self.magazines.iter().fold(0usize, |free, mag| {
            free.saturating_add(mag.available.load(Ordering::Relaxed))
        });
        grown.saturating_sub(
            self.central_free
                .load(Ordering::Relaxed)
                .saturating_add(magazine_free),
        )
    }

    /// Sum per-CPU telemetry modulo 2^64, preserving the old global counter's
    /// wraparound semantics without putting a shared RMW on the fast path.
    fn magazine_counts(&self) -> (u64, u64) {
        self.magazines.iter().fold((0, 0), |(hits, misses), mag| {
            (
                hits.wrapping_add(mag.hit_count.load(Ordering::Relaxed)),
                misses.wrapping_add(mag.miss_count.load(Ordering::Relaxed)),
            )
        })
    }
}

// SAFETY: the lock guards the free list; the integer
// entries it holds reference frames the allocator owns for the
// lifetime of the kernel.
unsafe impl Sync for SizeClass {}

static CLASSES: [SizeClass; N_CLASSES] = [
    SizeClass::new(0),
    SizeClass::new(1),
    SizeClass::new(2),
    SizeClass::new(3),
    SizeClass::new(4),
    SizeClass::new(5),
    SizeClass::new(6),
    SizeClass::new(7),
    SizeClass::new(8),
];

/// Allocations larger than the largest size class go straight to
/// the page-frame buddy. We track the count so observers can spot
/// leak patterns without instrumenting every caller.
static LARGE_IN_USE: AtomicUsize = AtomicUsize::new(0);

/// Frames currently held by LARGE allocations.
///
/// `LARGE_IN_USE` counts allocations, which is the wrong unit for anyone
/// asking how much of the buddy the heap is holding: one order-4 block is
/// a single allocation and sixteen frames. Both the contiguous path
/// (`alloc_pages_on(node, order)` → `1 << order` frames) and the scattered
/// vmalloc fallback (`n_pages` order-0 frames) publish their real frame
/// count here so [`frames_held`] can be exact.
static LARGE_FRAMES: AtomicUsize = AtomicUsize::new(0);

/// Live contiguous LARGE allocations per buddy order, the large-object
/// counterpart of a size class's live-object count (`/proc/slabinfo`
/// `kmalloc-8k`… rows). One relaxed RMW on a path that already takes the
/// buddy lock.
static LARGE_LIVE_BY_ORDER: [AtomicUsize; MAX_ORDER as usize + 1] =
    [const { AtomicUsize::new(0) }; MAX_ORDER as usize + 1];

/// Live LARGE allocations served by scattered vmalloc pages, and the order-0
/// frames backing them.
static LARGE_VMALLOC_LIVE: AtomicUsize = AtomicUsize::new(0);
static LARGE_VMALLOC_FRAMES: AtomicUsize = AtomicUsize::new(0);

/// The heap has taken `pages` pages at `frame` from the frame allocator, or with a
/// negative number is about to give them back (`account_slab`). Call it with no lock of
/// the allocator held: the node of memory that was plugged in is looked up under one.
#[inline]
pub(crate) fn count_pages(frame: PhysFrame, pages: i64) {
    crate::vmstat::mod_node_of(frame.start_address(), NodeItem::Slab, pages);
}

/// Shared large-allocation accounting for the domain slab's large path, so
/// `frames_held` / `large_detail` keep counting every buddy page the heap
/// holds whichever slab served it.
pub(crate) fn note_large_alloc(frame: PhysFrame, order: u8) {
    count_pages(frame, 1 << order);
    LARGE_IN_USE.fetch_add(1, Ordering::Relaxed);
    LARGE_FRAMES.fetch_add(1usize << order, Ordering::Relaxed);
    LARGE_LIVE_BY_ORDER[order as usize].fetch_add(1, Ordering::Relaxed);
}

/// [`note_large_alloc`]'s block at `frame` is about to be freed.
pub(crate) fn note_large_free(frame: PhysFrame, order: u8) {
    count_pages(frame, -(1 << order));
    LARGE_IN_USE.fetch_sub(1, Ordering::Relaxed);
    LARGE_FRAMES.fetch_sub(1usize << order, Ordering::Relaxed);
    LARGE_LIVE_BY_ORDER[order as usize].fetch_sub(1, Ordering::Relaxed);
}

/// Why an allocation failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SlabError {
    /// Frame allocator out of pages — class growth couldn't proceed.
    NoMemory,
    /// `Layout` size + align combination the slab can't satisfy
    /// (e.g. align > PAGE_SIZE_USIZE).
    LayoutUnsupported,
}

impl From<crate::FrameAllocError> for SlabError {
    fn from(_: crate::FrameAllocError) -> Self {
        SlabError::NoMemory
    }
}

/// Allocate `layout` bytes. Pointer is aligned to at least
/// `MIN_BLOCK` for size-class allocations and to `PAGE_SIZE_USIZE` for
/// large allocations.
///
/// Returns `Err(SlabError::LayoutUnsupported)` when the alignment
/// exceeds `PAGE_SIZE_USIZE`.
/// KASAN: mark a size-class block accessible (on alloc) or poisoned (on
/// free). No-op without the `kasan` feature. Covers the FULL `class_size(c)`
/// so a write anywhere in the block — the corruptor writes past the caller's
/// `layout.size()` — trips the check. See `memory/src/kasan.rs`.
#[cfg(feature = "kasan")]
#[inline]
fn kasan_alloc(ptr: NonNull<u8>, c: usize) {
    // SAFETY: `ptr` is a live block of `class_size(c)` bytes in low RAM.
    unsafe { crate::kasan::unpoison(ptr.as_ptr() as u64, class_size(c)) };
}
#[cfg(feature = "kasan")]
#[inline]
fn kasan_free(ptr: NonNull<u8>, c: usize) {
    // SAFETY: `ptr` is the block transitioning to the free state.
    unsafe { crate::kasan::poison(ptr.as_ptr() as u64, class_size(c)) };
}

pub fn alloc(layout: Layout) -> Result<NonNull<u8>, SlabError> {
    // GFP_ATOMIC backstop: an IRQ/spinlock-held caller that spelled
    // no flags still never sleeps — it draws the reserves and fails
    // fallibly on exhaustion.
    if crate::context::is_atomic_context() {
        return try_alloc_atomic(layout).ok_or(SlabError::NoMemory);
    }

    if layout.align() > PAGE_SIZE_USIZE {
        return Err(SlabError::LayoutUnsupported);
    }

    // Slice 2 of #4165: `domain_slab` is on by default
    // (`domain_slab=off` opts out). An allocation made inside the
    // scope of a domain that has its own slab is served from that
    // domain's keyed window pages, quota charged; this dispatcher
    // itself never falls back — a refusal propagates. Past a
    // driver domain's quota the global allocator quarantines the
    // allocation in the domain's module-heap window
    // (`domain::alloc_past_quota`, charged over the limit and
    // counted in `quarantine_fallbacks`); there is no shared-heap
    // fallback. Domains without their own slab (FRAME,
    // USERSPACE_K) and the flag-off case take the shared heap
    // below. One relaxed load when the flag is off.
    if domain::enabled() {
        let dom = narf_lib::assert::current_domain();
        if domain::has_own_slab(dom) {
            let p = domain::alloc_in_domain(layout, dom)?;
            #[cfg(feature = "kasan")]
            if let Some(c) = class_for(layout.size().max(layout.align()).max(MIN_BLOCK)) {
                // Shadow is indexed by frame; name the block by its
                // direct-map alias, not its window VA.
                if let Some(phys) = domain::phys_of(p) {
                    // SAFETY: `phys` is the live block's frame address.
                    kasan_alloc(
                        unsafe { NonNull::new_unchecked(phys.kernel_mut_ptr::<u8>()) },
                        c,
                    );
                }
            }
            return Ok(p);
        }
    }
    alloc_shared(layout)
}

/// [`alloc`] from the shared (FRAME-keyed) heap, whatever domain is
/// current: the block is reachable from every admitted scope, so it
/// is the only correct home for a kernel-global object that foreign
/// domains lock or dereference (per-CPU timer bases, workqueue
/// pools, AML namespace/result objects, Bluetooth socket fan-out).
/// Never charges a domain quota and never falls back to a domain
/// window. Pair with [`dealloc_shared`]; the backend-phase seam for
/// callers that may run before slab promotion is
/// `heap_backend::alloc_shared`.
pub fn alloc_shared(layout: Layout) -> Result<NonNull<u8>, SlabError> {
    if crate::context::is_atomic_context() {
        return try_alloc_shared_atomic(layout).ok_or(SlabError::NoMemory);
    }
    if layout.align() > PAGE_SIZE_USIZE {
        return Err(SlabError::LayoutUnsupported);
    }
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    let class = class_for(need);
    match class {
        Some(c) => {
            let p = alloc_class(c)?;
            #[cfg(feature = "kasan")]
            kasan_alloc(p, c);
            if site_audit::sample_small(c) {
                site_audit::record(p.as_ptr() as usize, class_size(c), class_size(c) as u32);
            }
            Ok(p)
        }
        None => {
            let p = alloc_large(layout)?;
            if site_audit::armed() {
                let pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
                site_audit::record(
                    p.as_ptr() as usize,
                    pages * PAGE_SIZE_USIZE,
                    site_audit::KIND_LARGE | pages as u32,
                );
            }
            Ok(p)
        }
    }
}

/// Free a block from [`alloc_shared`], from whatever domain is
/// current. Unlike [`dealloc`] this never consults the domain-owner
/// record: a shared block has no owner, and routing it there could
/// only misfile it.
///
/// # Safety
/// `ptr` must have been returned by `alloc_shared(layout)` with the
/// same layout, and freed exactly once.
pub unsafe fn dealloc_shared(ptr: NonNull<u8>, layout: Layout) {
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    let class = class_for(need);
    if site_audit::armed() && class.is_none_or(|c| c >= site_audit::SMALL_MIN_CLASS) {
        site_audit::forget(ptr.as_ptr() as usize);
    }
    match class {
        Some(c) => {
            #[cfg(feature = "kasan")]
            kasan_free(ptr, c);
            // SAFETY: caller contract; shared size-class block.
            unsafe { dealloc_class(c, ptr) }
        }
        // SAFETY: caller contract; shared large block.
        None => unsafe { dealloc_large(ptr, layout) },
    }
}

/// Free a previously-allocated pointer.
///
/// # Safety
/// `ptr` must have been returned by an `alloc(layout)` call with the
/// *same* layout (or one whose size + align resolved to the same
/// size class / large-alloc path). This is the standard
/// `GlobalAlloc::dealloc` contract.
pub unsafe fn dealloc(ptr: NonNull<u8>, layout: Layout) {
    // Cross-domain free routing (#4165 slice 2): a domain block returns to
    // its owner's central list whoever frees it. Gated on `ever_used` so
    // kernels that never enabled domain slab pay nothing here; once used,
    // routing stays live even if the flag is later turned off.
    if domain::ever_used() {
        // A past-quota quarantine block lives in the domain's
        // module-heap window, charged over its limit; settle that
        // charge and free it there. Checked before owner routing:
        // the window VA has no slab frame record.
        // SAFETY: caller contract as above; the registry decides.
        if unsafe { domain::dealloc_quarantine(ptr) } {
            return;
        }
        let need0 = layout.size().max(layout.align()).max(MIN_BLOCK);
        match class_for(need0) {
            Some(c) => {
                if let Some((dom, owner_class)) = domain::owner(ptr) {
                    if dom.raw() != 0 {
                        debug_assert_eq!(owner_class, c, "domain free class mismatch");
                        #[cfg(feature = "kasan")]
                        if let Some(phys) = domain::phys_of(ptr) {
                            // SAFETY: `phys` is the block's frame address;
                            // shadow is indexed by frame, not window VA.
                            kasan_free(
                                unsafe { NonNull::new_unchecked(phys.kernel_mut_ptr::<u8>()) },
                                c,
                            );
                        }
                        // SAFETY: owner record proves this is a domain block
                        // of class `owner_class`; caller contract as above.
                        unsafe { domain::dealloc_in_domain(ptr, dom, owner_class) };
                        return;
                    }
                }
            }
            None => {
                // SAFETY: caller contract as above; registry lookup decides.
                if unsafe { domain::dealloc_large(ptr, layout) } {
                    return;
                }
            }
        }
    }
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    let class = class_for(need);
    if site_audit::armed() && class.is_none_or(|c| c >= site_audit::SMALL_MIN_CLASS) {
        site_audit::forget(ptr.as_ptr() as usize);
    }
    match class {
        Some(c) => {
            #[cfg(feature = "kasan")]
            kasan_free(ptr, c);
            // SAFETY: the operation upholds its documented invariant (see surrounding context).
            unsafe { dealloc_class(c, ptr) }
        }
        // SAFETY: the operation upholds its documented invariant (see surrounding context).
        None => unsafe { dealloc_large(ptr, layout) },
    }
}

/// Atomic-context allocation: the per-CPU magazine, then the central
/// list, then one fresh page from the buddy, as Linux serves
/// `GFP_ATOMIC`. Never reclaims, compacts, maps or sleeps; for a lock
/// that another CPU holds it waits ([`crate::alloc_lock`]). `None` when
/// the buddy has nothing left.
///
/// Targeted at IRQ handlers and other sections that hold an
/// `IrqSafeSpinLock`. Pair with `try_dealloc_atomic` so frees in the
/// same context don't bounce off the central lock either.
///
/// O(1) hot path; accounting and telemetry touch only the executing CPU's
/// cache-line-isolated magazine. Spec acceptance criterion #6 targets this at < 100 ns
/// (success) / < 200 ns (failure) on the bring-up CPU.
///
/// Allocations beyond the largest size class draw the preallocated
/// large reserve (orders 1..=4), then the buddy. In the scope of a
/// domain with its own slab only that domain's reserve serves: its
/// pages have to be mapped, which an atomic caller may not do.
pub fn try_alloc_atomic(layout: Layout) -> Option<NonNull<u8>> {
    if layout.align() > PAGE_SIZE_USIZE {
        return None;
    }
    // Inside a domain scope the block must come from that domain's
    // own pages, never the shared magazine. The domain central list
    // is the atomic path there: one reserve page per class is
    // pre-grown at ready and refilled by the maintenance drain, so a
    // cold domain's first IRQ/spinlock-held allocation pops the
    // reserve instead of failing on a grow it may not perform.
    if domain::enabled() && domain::has_own_slab(narf_lib::assert::current_domain()) {
        return domain::try_alloc_atomic(layout, narf_lib::assert::current_domain());
    }
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    let Some(c) = class_for(need) else {
        return try_alloc_large_atomic(layout);
    };
    let class = &CLASSES[c];
    // Mask IRQs across the whole magazine pop, exactly like
    // `alloc_class` / `dealloc_class`: the per-CPU magazine is a
    // plain (non-atomic) read-modify-write, so a nested IRQ that
    // allocs/frees the same size class between our `top` read and
    // write would lose or duplicate a block (a duplicated pop hands
    // one block to two owners — heap corruption). Masking also pins
    // `current_cpu()` for the duration: a caller running with IRQs
    // enabled cannot be preempted+migrated mid-update and mutate
    // CPU A's magazine from CPU B. When the caller already has IRQs
    // masked (IRQ handler, IrqSafeSpinLock held) the save/restore
    // nests to a no-op.
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu();
        // SAFETY: per-CPU access invariant — only the active CPU
        // touches its own magazine cell, and IRQs are masked above so
        // no same-CPU re-entry can alias this borrow.
        let mag = unsafe { &mut *class.magazines[cpu].inner.get() };
        // Bounds-checked pop: empty magazine, or only invalid
        // entries (discarded), is a miss. The atomic path never
        // touches the central lock, so a miss is permanent here.
        let Some(blk) = mag.pop(c) else {
            class.magazines[cpu]
                .miss_count
                .fetch_add(1, Ordering::Relaxed);
            let out: NonNull<u8> = central_alloc_atomic(c)?.cast();
            #[cfg(feature = "kasan")]
            kasan_alloc(out, c);
            return Some(out);
        };
        // SAFETY: `blk` was just popped; we hold the only reference.
        unsafe { canary_on_alloc(blk, c) };
        class.magazines[cpu]
            .available
            .store(mag.top, Ordering::Relaxed);
        class.magazines[cpu]
            .hit_count
            .fetch_add(1, Ordering::Relaxed);
        let out: NonNull<u8> = blk.cast();
        #[cfg(feature = "kasan")]
        kasan_alloc(out, c);
        Some(out)
    })
}

/// Atomic-context dealloc: push to the per-CPU magazine if it
/// has room. If the magazine is full, returns
/// `Err(AtomicDeallocFull)` rather than draining to the central
/// list (which would take the central lock). Caller is expected
/// to defer the free to a sleepable context, or arrange for
/// magazine drain ahead of the IRQ-critical section.
///
/// # Safety
/// Same contract as `dealloc`: `ptr` must have come from a
/// matching `alloc` / `try_alloc_atomic` call with the same
/// effective size class.
pub unsafe fn try_dealloc_atomic(
    ptr: NonNull<u8>,
    layout: Layout,
) -> Result<(), AtomicDeallocFull> {
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    let c = match class_for(need) {
        Some(c) => c,
        // Large: park back into the atomic reserve if a slot is free
        // (try-lock); otherwise defer — returning frames to the buddy
        // takes zone locks this context may not wait on.
        None => {
            return if try_park_large_atomic(ptr, layout) {
                Ok(())
            } else {
                Err(AtomicDeallocFull)
            };
        }
    };
    // A domain block's home is its owner's central list, which needs that
    // lock; atomic context defers the free instead of parking the block in
    // a shared magazine. A quarantine block likewise defers: settling
    // its charge takes the registry lock.
    if crate::domain_heap::owns(ptr.as_ptr()) {
        return Err(AtomicDeallocFull);
    }
    if domain::ever_used() {
        if let Some((dom, owner_class)) = domain::owner(ptr) {
            if dom.raw() != 0 {
                // Owner-scope free: push straight back onto the
                // domain central list under a try-lock, replenishing
                // the atomic reserve. A foreign scope may be keyed
                // against the owner page, so cross-domain frees defer.
                if dom == narf_lib::assert::current_domain() {
                    // SAFETY: owner recovered from the frame record;
                    // caller contract as above.
                    if unsafe { domain::try_dealloc_atomic(ptr, dom, owner_class) } {
                        return Ok(());
                    }
                }
                return Err(AtomicDeallocFull);
            }
        }
    }
    let class = &CLASSES[c];
    // Mask IRQs across the whole magazine push — same reasoning as
    // `try_alloc_atomic`: the non-atomic `top`/`stack` update must
    // not interleave with a nested IRQ or a preempt+migrate, and
    // `current_cpu()` must be read under the mask so the push lands
    // in the executing CPU's own cell.
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu();
        // SAFETY: per-CPU access invariant, IRQs masked above.
        let mag = unsafe { &mut *class.magazines[cpu].inner.get() };
        // Bounds-check BEFORE arming the canary: a full magazine (or
        // an address that fails class validation) defers the free
        // with the block still live-owned by the caller.
        if !mag.can_push(ptr.cast::<FreeBlock>(), c) {
            class.magazines[cpu]
                .miss_count
                .fetch_add(1, Ordering::Relaxed);
            return Err(AtomicDeallocFull);
        }
        // A sampled allocation freed from IRQ context is retired from the
        // site audit like any other free (allocation-free, IRQ-safe lock).
        if site_audit::armed() && c >= site_audit::SMALL_MIN_CLASS {
            site_audit::forget(ptr.as_ptr() as usize);
        }
        let blk = ptr.cast::<FreeBlock>();
        // SAFETY: caller hands us ownership of the block; the push
        // below is what publishes it as free. IRQ context — the
        // double-free disambiguator must not touch the central lock.
        unsafe { canary_on_free(blk, c, false) };
        #[cfg(feature = "kasan")]
        kasan_free(ptr, c);
        // Validated by `can_push` above; nothing between there and
        // here mutates this magazine (IRQs masked, no re-entry).
        let pushed = mag.push(blk, c);
        debug_assert!(pushed);
        class.magazines[cpu]
            .available
            .store(mag.top, Ordering::Relaxed);
        class.magazines[cpu]
            .hit_count
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    })
}

/// GFP-flag allocation (Linux `kmalloc(size, gfp)` shape): fallible,
/// never panics. `Gfp::ATOMIC` routes to the non-blocking reserve
/// path ([`try_alloc_atomic`]); `Gfp::KERNEL`/`NOFS`/`NOIO` install
/// the ambient memalloc scope for the call and take the sleepable
/// path. An atomic execution context (IRQ / spinlock held) forces
/// the atomic form whatever flags were spelled — no silent blocking.
pub fn alloc_gfp(layout: Layout, flags: crate::context::Gfp) -> Result<NonNull<u8>, SlabError> {
    if flags.is_atomic() || crate::context::is_atomic_context() {
        return try_alloc_atomic(layout).ok_or(SlabError::NoMemory);
    }
    let _scope = crate::context::MemallocScope::enter(flags);
    alloc(layout)
}

/// [`alloc_gfp`] from the shared (FRAME-keyed) heap.
pub fn alloc_shared_gfp(
    layout: Layout,
    flags: crate::context::Gfp,
) -> Result<NonNull<u8>, SlabError> {
    if flags.is_atomic() || crate::context::is_atomic_context() {
        return try_alloc_shared_atomic(layout).ok_or(SlabError::NoMemory);
    }
    let _scope = crate::context::MemallocScope::enter(flags);
    alloc_shared(layout)
}

/// Shared-heap atomic allocation regardless of current domain:
/// magazine, central try-pop, or the large reserve.
pub fn try_alloc_shared_atomic(layout: Layout) -> Option<NonNull<u8>> {
    // Force the shared leg of `try_alloc_atomic` by construction:
    // domain routing only applies inside an own-slab domain scope,
    // and a shared caller must not land in a domain window. The
    // shared magazine/central/reserve code is the same code the
    // non-domain leg runs; call it through a FRAME-scope check.
    if domain::enabled() && domain::has_own_slab(narf_lib::assert::current_domain()) {
        // Inside a domain scope the shared blocks are still the
        // FRAME-keyed magazine/central ones; serve them directly.
        return try_alloc_shared_atomic_inner(layout);
    }
    try_alloc_atomic(layout)
}

fn try_alloc_shared_atomic_inner(layout: Layout) -> Option<NonNull<u8>> {
    if layout.align() > PAGE_SIZE_USIZE {
        return None;
    }
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    let Some(c) = class_for(need) else {
        return try_alloc_large_atomic(layout);
    };
    let class = &CLASSES[c];
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu();
        // SAFETY: per-CPU magazine, IRQs masked — sole access.
        let mag = unsafe { &mut *class.magazines[cpu].inner.get() };
        if let Some(blk) = mag.pop(c) {
            // SAFETY: just popped; sole reference.
            unsafe { canary_on_alloc(blk, c) };
            class.magazines[cpu]
                .available
                .store(mag.top, Ordering::Relaxed);
            let out: NonNull<u8> = blk.cast();
            #[cfg(feature = "kasan")]
            kasan_alloc(out, c);
            return Some(out);
        }
        let out: NonNull<u8> = central_alloc_atomic(c)?.cast();
        #[cfg(feature = "kasan")]
        kasan_alloc(out, c);
        Some(out)
    })
}

/// Shared large atomic reserve: preallocated buddy blocks, orders
/// 1..=4 (8..64 KiB), counts [4, 2, 1, 1] = 96 KiB parked. Sleepable
/// allocations may not draw it (Linux atomic-reserve headroom); only
/// the atomic path pops, and the maintenance drain refills.
const LARGE_RESERVE_TARGET: [usize; 4] = [4, 2, 1, 1];
static LARGE_RESERVE: AllocLock<[[usize; 4]; 4]> = AllocLock::new([[0; 4]; 4]);

fn try_alloc_large_atomic(layout: Layout) -> Option<NonNull<u8>> {
    if layout.align() > PAGE_SIZE_USIZE {
        return None;
    }
    let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
    let order = pages_to_order(n_pages).ok()?;
    if let Some(block) = pop_large_reserve(order) {
        return Some(block);
    }
    // The reserve is empty until the first maintenance drain, which
    // needs the scheduler, and holds a handful of blocks after it.
    let frame = crate::frame::try_alloc_pages_atomic(order)?;
    note_large_alloc(frame, order);
    // SAFETY: a fresh block, page-aligned, through the kernel mapping.
    Some(unsafe { NonNull::new_unchecked(frame.start_address().kernel_mut_ptr::<u8>()) })
}

/// A parked block of exactly `order` from [`LARGE_RESERVE`].
fn pop_large_reserve(order: u8) -> Option<NonNull<u8>> {
    let row = usize::from(order).checked_sub(1)?;
    if row >= LARGE_RESERVE_TARGET.len() {
        return None;
    }
    let mut slots = LARGE_RESERVE.lock_atomic()?;
    let slot = slots[row].iter_mut().find(|s| **s != 0)?;
    let ptr = *slot;
    *slot = 0;
    // SAFETY: parked reserve block, page-aligned, exclusively popped.
    Some(unsafe { NonNull::new_unchecked(ptr as *mut u8) })
}

/// One block of class `c` from the central list, for a caller that may not
/// wait and whose magazine is empty. An empty list takes a page from the
/// buddy (Linux `new_slab` for `GFP_ATOMIC`), so what a lock holder can
/// allocate does not depend on when the reserve was last refilled.
///
/// It waits for the class lock and a zone's while another CPU holds them (see
/// [`crate::alloc_lock`]), one at a time, as Linux takes a new slab's page with
/// no `list_lock` held. IRQs are masked by the caller.
fn central_alloc_atomic(c: usize) -> Option<NonNull<FreeBlock>> {
    let class = &CLASSES[c];
    let mut g = class.head.lock_atomic()?;
    // SAFETY: class lock held; `front` validates the entry.
    if unsafe { g.front() }.is_none() {
        drop(g);
        let frame = crate::frame::try_alloc_pages_atomic(0)?;
        count_pages(frame, 1);
        // This CPU has just had the lock, so it is not what an NMI interrupted.
        g = class.head.lock();
        // SAFETY: a fresh frame, exclusively owned; class lock held.
        unsafe { carve_central_page(&mut g, c, frame) };
    }
    // SAFETY: class lock held; `pop_front` validates the entry.
    let blk = unsafe { g.pop_front() }?;
    // SAFETY: just popped; sole reference.
    unsafe { canary_on_alloc(blk, c) };
    class.central_free.fetch_sub(1, Ordering::Relaxed);
    Some(blk)
}

/// Regression: an allocation under a lock failed when its class's lock was
/// taken for longer than 4096 looks, whatever memory was free.
fn smoke_atomic_block_waits_for_a_class_held_elsewhere() -> narf_kernel_test::TestResult {
    use crate::alloc_lock::tests::{got_by_waiting, may_wait, ASK_AGAIN, REFUSED};
    fn ask(c: u64) -> u64 {
        if !may_wait() {
            return ASK_AGAIN;
        }
        let c = c as usize;
        central_alloc_atomic(c).map_or(REFUSED, |blk| {
            #[cfg(feature = "kasan")]
            kasan_alloc(blk.cast(), c);
            blk.as_ptr() as u64
        })
    }
    let c = 6usize;
    let Ok(layout) = Layout::from_size_align(class_size(c), 16) else {
        return narf_kernel_test::TestResult::Fail("bad layout");
    };
    match got_by_waiting(|| CLASSES[c].head.lock(), ask, c as u64) {
        Ok(blk) => {
            let blk = NonNull::new(blk as *mut u8).expect("REFUSED is null");
            // SAFETY: `ask` took this block of class `c` and gave it to us.
            unsafe { dealloc_shared(blk, layout) };
            narf_kernel_test::TestResult::Pass
        }
        Err(result) => result,
    }
}
kernel_test_in!(
    "memory",
    smoke_atomic_block_waits_for_a_class_held_elsewhere
);

fn try_park_large_atomic(ptr: NonNull<u8>, layout: Layout) -> bool {
    if crate::vmalloc::is_valloc_ptr(ptr.as_ptr()) || (ptr.as_ptr() as usize) % PAGE_SIZE_USIZE != 0
    {
        return false;
    }
    let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
    let Ok(order) = pages_to_order(n_pages) else {
        return false;
    };
    if order == 0 || order as usize > LARGE_RESERVE_TARGET.len() {
        return false;
    }
    let Some(mut slots) = LARGE_RESERVE.try_lock() else {
        return false;
    };
    let row = &mut slots[order as usize - 1];
    if row.iter().filter(|s| **s != 0).count() >= LARGE_RESERVE_TARGET[order as usize - 1] {
        return false;
    }
    match row.iter_mut().find(|s| **s == 0) {
        Some(slot) => {
            *slot = ptr.as_ptr() as usize;
            true
        }
        None => false,
    }
}

/// Grow one shared class page straight onto the central list
/// (maintenance refill only; sleepable, lock-free context).
fn grow_shared_class_page(c: usize) -> Result<(), SlabError> {
    let frame = alloc_frame()?;
    count_pages(frame, 1);
    narf_lib::sync::without_interrupts(|| {
        let mut g = CLASSES[c].head.lock();
        // SAFETY: fresh frame exclusively owned by this grow.
        unsafe { carve_central_page(&mut g, c, frame) };
    });
    ensure_slab_shrinker_registered();
    Ok(())
}

/// Cut `frame`, which is counted already, into blocks of class `c` and put them all on the
/// central list.
///
/// # Safety
/// `frame` is a fresh buddy frame the caller owns, and `g` guards class `c`.
unsafe fn carve_central_page(g: &mut CentralList, c: usize, frame: PhysFrame) {
    let class = &CLASSES[c];
    let base = frame.start_address().kernel_mut_ptr::<u8>();
    let block_size = class_size(c);
    let n_blocks = PAGE_SIZE_USIZE / block_size;
    // SAFETY: fresh frame exclusively owned by this grow.
    unsafe { g.frames.register(base as usize, c) };
    for i in 0..n_blocks {
        // SAFETY: fresh frame exclusively owned by this grow,
        // reached through the kernel mapping.
        let blk = unsafe { NonNull::new_unchecked(base.add(i * block_size) as *mut FreeBlock) };
        // SAFETY: freshly carved block in the owned frame.
        unsafe { canary_set_fresh(blk) };
        // SAFETY: freshly carved, registered above.
        unsafe { g.push_back(blk) };
    }
    class.central_free.fetch_add(n_blocks, Ordering::Relaxed);
    class.grown.fetch_add(n_blocks, Ordering::Relaxed);
}

/// Refill the shared atomic reserves to their floors: one central
/// page per size class and the large-reserve counts. Sleepable,
/// lock-free context only (the maintenance drain); a gated caller
/// is a no-op. Domain reserves refill via
/// `domain::drain_over_watermark`.
pub fn refill_atomic_reserve() {
    if crate::context::inline_reclaim_unsafe() {
        return;
    }
    for (c, class) in CLASSES.iter().enumerate() {
        let floor = MAG_SIZE.min(PAGE_SIZE_USIZE / class_size(c));
        let mut guard = 0;
        while class.central_free.load(Ordering::Relaxed) < floor && guard < 4 {
            if grow_shared_class_page(c).is_err() {
                break;
            }
            guard += 1;
        }
    }
    for (i, &target) in LARGE_RESERVE_TARGET.iter().enumerate() {
        loop {
            let have = LARGE_RESERVE.lock()[i].iter().filter(|s| **s != 0).count();
            if have >= target {
                break;
            }
            let order = (i + 1) as u8;
            let bytes = (1usize << order) * PAGE_SIZE_USIZE;
            let Ok(layout) = Layout::from_size_align(bytes, PAGE_SIZE_USIZE) else {
                break;
            };
            let Ok(ptr) = alloc_large(layout) else {
                break;
            };
            if !try_park_large_atomic(ptr, layout) {
                // Raced refill filled it; return ours to the buddy.
                // SAFETY: just allocated with `layout`, freed once.
                unsafe { dealloc_large(ptr, layout) };
                break;
            }
        }
    }
    crate::tcb_arena::refill_reserve();
}

/// Atomic-reserve snapshot for diagnostics/tests:
/// `(shared large blocks parked, per-class central-free)`.
pub fn atomic_reserve_stats() -> (usize, [usize; N_CLASSES]) {
    let large = LARGE_RESERVE
        .lock()
        .iter()
        .flat_map(|row| row.iter())
        .filter(|s| **s != 0)
        .count();
    let mut central = [0usize; N_CLASSES];
    for (c, slot) in central.iter_mut().enumerate() {
        *slot = CLASSES[c].central_free.load(Ordering::Relaxed);
    }
    (large, central)
}

/// Whether freeing `ptr`/`layout` can take a lock beyond the slab
/// central locks or unmap pages — a large block (frames to the
/// buddy), a domain block (owner central list, possibly an unmap on
/// reclaim), or a quarantine block (registry lock, window unmap).
/// Such a free must not run inline under a spinlock the free path
/// may take (`pt_lock` above all); the global allocator defers it
/// to the maintenance drain. A small shared block's free only
/// touches its magazine/central list and is safe under a caller's
/// lock.
pub fn dealloc_needs_sleepable(ptr: *mut u8, layout: Layout) -> bool {
    let need = layout.size().max(layout.align()).max(MIN_BLOCK);
    if class_for(need).is_none() {
        return true;
    }
    if crate::domain_heap::owns(ptr) {
        return true;
    }
    if domain::ever_used() {
        if let Some(nn) = NonNull::new(ptr) {
            if let Some((dom, _)) = domain::owner(nn) {
                return dom.raw() != 0;
            }
        }
    }
    false
}

/// Returned by `try_dealloc_atomic` when the per-CPU magazine
/// is full. Caller defers the free to a sleepable context.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AtomicDeallocFull;

fn alloc_class(c: usize) -> Result<NonNull<u8>, SlabError> {
    let class = &CLASSES[c];
    // Mask IRQs for the magazine manipulation: the per-CPU
    // magazine is also touched by IRQ-context slab calls
    // (`try_*_atomic`), so without masking an IRQ that allocs/frees the
    // same size class mid-update corrupts it (a `None` below `top`,
    // which surfaces as the `dealloc_class` "magazine full" panic). The
    // central free list is separately IrqSafeSpinLock-guarded; the
    // nested save/restore composes (its restore returns to "masked",
    // this call's restore returns to the caller's original IRQ state).
    //
    // The mask covers only the two bounded magazine/central sections,
    // NOT the grow: `alloc_frame()` runs in the caller's own context
    // between them. Holding the mask across the grow made every
    // slab-grow frame allocation look IRQ-masked, so direct reclaim
    // on its failure path either ran masked (and, through domain
    // reclaim's unmap, could take `pt_lock` under a caller already
    // holding it) or, once gated, could never run for the heap at
    // all. Unmasked, the gate in `reclaim_empty_frames_to_buddy`
    // sees the caller's real context: a lock-free caller reclaims
    // inline, a `pt_lock`/spinlock holder defers to background.
    //
    // Reentrancy discipline: a `&mut MagazineInner` is only ever held
    // across straight-line, non-allocating code. `alloc_frame()` (the
    // grow path) can re-enter this allocator synchronously on the SAME
    // CPU — the buddy's free-list `Vec::push` growth, the cgroup charge
    // hook, and the NUMA rebalance path all route back through the
    // global slab. Holding a magazine borrow across that call would
    // alias a second `&mut` to the same cell (UB) and let the compiler
    // cache `mag.top` while the nested call mutates it — the observed
    // `top == MAG_SIZE` index panic and the garbage-`next` `#GP`. So
    // the frame is pulled with NO borrow live and NO mask held, then a
    // fresh short-lived borrow under a fresh mask does the bounded
    // push. The CPU is re-read for the second section: the grow may
    // have migrated this task, and the magazine pushed to must be the
    // executing CPU's own.
    let first = narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu();

        // FAST PATH: pop from the per-CPU magazine. No shared atomics or
        // lock — only the active CPU updates this magazine's cache lines.
        // SAFETY: per-CPU access invariant, IRQs masked above.
        let mag = unsafe { &mut *class.magazines[cpu].inner.get() };
        if let Some(blk) = mag.pop(c) {
            // SAFETY: `blk` was just popped; we hold the only reference.
            unsafe { canary_on_alloc(blk, c) };
            class.magazines[cpu]
                .available
                .store(mag.top, Ordering::Relaxed);
            class.magazines[cpu]
                .hit_count
                .fetch_add(1, Ordering::Relaxed);
            return Some(Ok(blk.cast()));
        }
        // Magazine empty — every path from here touches the central
        // lock (refill) or the buddy (grow). Count once per miss event,
        // not per block batched-in.
        class.magazines[cpu]
            .miss_count
            .fetch_add(1, Ordering::Relaxed);

        // SLOW PATH 1: refill the magazine from the central free list.
        // Take up to MAG_SIZE/2 blocks under one lock acquisition so
        // the lock cost amortises across the next ~8 allocs. Locking the
        // central head doesn't allocate (the buddy isn't touched), so
        // holding the magazine borrow here is safe.
        let mut g = class.head.lock();
        let take = MAG_SIZE / 2;
        let mut taken = 0;
        // Bound every push to MAG_SIZE regardless of `taken`: a
        // slipped invariant (a stale `top`) must flush/return, never
        // index off the end of the fixed 16-slot stack.
        while taken < take && mag.top < MAG_SIZE {
            // SAFETY: the class lock covers tracked and legacy lists.
            match unsafe { g.front() } {
                Some(head) => {
                    // Verify the block wasn't scribbled while free
                    // BEFORE trusting its `next` link — a clobbered
                    // block would otherwise splice garbage into the
                    // central list.
                    // SAFETY: `head` is on the central list we hold
                    // the lock for.
                    unsafe { canary_check_free(head, c) };
                    // SAFETY: central blocks were inserted by this slab.
                    // SAFETY: `head` is the live central queue head under
                    // the class lock.
                    let head = unsafe { g.pop_front() }.expect("head present");
                    taken += 1;
                    if !mag.push(head, c) {
                        // Full (loop bound makes this unreachable)
                        // or a central entry failing validation:
                        // leak it rather than park a bad address.
                        break;
                    }
                }
                None => break,
            }
        }
        if taken > 0 {
            class.central_free.fetch_sub(taken, Ordering::Relaxed);
            if let Some(blk) = mag.pop(c) {
                // SAFETY: `blk` was just popped; we hold the only
                // reference.
                unsafe { canary_on_alloc(blk, c) };
                class.magazines[cpu]
                    .available
                    .store(mag.top, Ordering::Relaxed);
                return Some(Ok(blk.cast()));
            }
            // Every refilled entry failed validation and was
            // discarded by `pop`; fall through to the grow path
            // with the central accounting already settled.
            class.magazines[cpu]
                .available
                .store(mag.top, Ordering::Relaxed);
        }
        None
    });
    if let Some(result) = first {
        return result;
    }

    // SLOW PATH 2: grow. Pull a fresh page in the caller's context
    // (see the mask discipline above), slab it into N blocks, push
    // half into the magazine + the rest onto central, return the last
    // block in the page.
    let frame: PhysFrame = alloc_frame()?;
    count_pages(frame, 1);
    let base = frame.start_address().kernel_mut_ptr::<u8>();
    let block_size = class_size(c);
    let n_blocks = PAGE_SIZE_USIZE / block_size;
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu();
        // Borrow the magazine fresh: `top` may have moved if a nested
        // or IRQ alloc/free for this class ran during `alloc_frame`,
        // and the CPU itself may have changed, so read both fresh and
        // bound every push to the remaining capacity.
        // SAFETY: per-CPU access invariant; no other borrow is live and
        // IRQs are masked, so this is the sole reference to the cell.
        let mag = unsafe { &mut *class.magazines[cpu].inner.get() };
        let room = MAG_SIZE.saturating_sub(mag.top);
        let to_mag = (MAG_SIZE / 2).min(n_blocks - 1).min(room);
        // SAFETY: `base..base+PAGE_SIZE_USIZE` is a fresh frame
        // accessed via the per-arch kernel mapping (identity on
        // x86_64, TTBR1 high-half on aarch64) so the write stays
        // valid across user-task page-table swaps.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            for i in 0..to_mag {
                // Defensive: never index past the fixed stack. `to_mag`
                // is already clamped to `room`, but re-check so a future
                // refactor can't re-enter the off-the-end write.
                if mag.top >= MAG_SIZE {
                    break;
                }
                let blk = NonNull::new_unchecked(base.add(i * block_size) as *mut FreeBlock);
                canary_set_fresh(blk);
                if !mag.push(blk, c) {
                    break;
                }
            }
            // Everything not parked in the magazine (including any
            // blocks skipped because the magazine was already full)
            // goes onto the central free list.
            let mut g = class.head.lock();
            // Register after buddy allocation and before publishing any nodes.
            // No magazine borrow spans allocator callbacks.
            g.frames.register(base as usize, c);
            for i in to_mag..(n_blocks - 1) {
                let blk = base.add(i * block_size) as *mut FreeBlock;
                canary_set_fresh(NonNull::new_unchecked(blk));
                // SAFETY: this is a freshly carved, exclusively owned block.
                g.push_back(NonNull::new_unchecked(blk));
            }
            // Publish inventory while the same lock still excludes a refill.
            // Publishing after unlock allowed a concurrent fetch_sub to wrap.
            class
                .central_free
                .fetch_add(n_blocks - 1 - to_mag, Ordering::Relaxed);
            class.grown.fetch_add(n_blocks, Ordering::Relaxed);
            drop(g);
        }
        class.magazines[cpu]
            .available
            .store(mag.top, Ordering::Relaxed);
        // First growth of any class arms the slab shrinker so reclaim can later
        // return these frames under pressure (allocation-free, once).
        ensure_slab_shrinker_registered();
        // Last block is the one we return.
        // SAFETY: identity-mapped frame.
        Ok(unsafe {
            let ret =
                NonNull::new_unchecked(base.add((n_blocks - 1) * block_size) as *mut FreeBlock);
            // Fresh frame — its previous life may have left a stale
            // canary at offset 8; clear so this block's first free
            // doesn't false-positive the double-free check.
            canary_clear_fresh(ret);
            ret.cast()
        })
    })
}

unsafe fn dealloc_class(c: usize, ptr: NonNull<u8>) {
    let class = &CLASSES[c];
    // Mask IRQs for the whole magazine manipulation — see `alloc_class`.
    // Without this, an IRQ-context free of the same size class that
    // pre-empts the slow path below leaves a `None` below `top`, which
    // the next flush hits as the "magazine full" panic.
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu();

        // The block enters the free state exactly once, whichever
        // path below parks it: reject a double free + arm the canary.
        // SAFETY: caller hands us ownership of the block. Task context
        // with no slab locks held — the disambiguator may take the
        // central head lock.
        unsafe { canary_on_free(ptr.cast::<FreeBlock>(), c, true) };

        // FAST PATH: push onto the per-CPU magazine.
        // SAFETY: per-CPU access invariant, IRQs masked above.
        let mag = unsafe { &mut *class.magazines[cpu].inner.get() };
        if mag.push(ptr.cast::<FreeBlock>(), c) {
            class.magazines[cpu]
                .available
                .store(mag.top, Ordering::Relaxed);
            class.magazines[cpu]
                .hit_count
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Magazine full — we have to spill to the central list.
        class.magazines[cpu]
            .miss_count
            .fetch_add(1, Ordering::Relaxed);

        // SLOW PATH: magazine full. Flush the bottom half back to the
        // central free list, compact the top half down, then push the
        // freshly-freed block.
        let flush = MAG_SIZE / 2;
        let mut g = class.head.lock();
        let mut flushed = 0usize;
        for i in 0..flush {
            // Bounds/validity-checked take: an invalid slot is
            // discarded (leaked), never linked onto central.
            let Some(blk) = mag.take_at(i, c) else {
                continue;
            };
            // The block stays free across the magazine → central
            // move; its canary must still be intact.
            // SAFETY: `blk` is a free block only we can reach.
            unsafe { canary_check_free(blk, c) };
            // SAFETY: blocks were originally allocated from this slab,
            // so overwriting `next` re-links them onto the central head.
            unsafe { g.push_back(blk) };
            flushed += 1;
        }
        // Refill/reclaim cannot consume these blocks before their count exists.
        let central_free = class.central_free.fetch_add(flushed, Ordering::Relaxed) + flushed;
        let (_, empty_frames) = g.frames.counts();
        drop(g);
        // Compact: shift the surviving half down to slots 0..flush.
        for i in 0..(MAG_SIZE - flush) {
            mag.stack[i] = mag.stack[i + flush].take();
        }
        mag.top = MAG_SIZE - flush;
        // Room exists after compaction; only a validation failure
        // (a freed address that is not a block of this class) can
        // reject this push, and parking it anywhere would corrupt
        // the free pool — fail closed.
        assert!(
            mag.push(ptr.cast::<FreeBlock>(), c),
            "slab: dealloc of non-block address {:p} (class {} B)",
            ptr.as_ptr(),
            class_size(c)
        );
        class.magazines[cpu]
            .available
            .store(mag.top, Ordering::Relaxed);
        // SLUB discards a slab that becomes empty once the node already keeps
        // `min_partial` of them. Do the same, deferred: when this class holds
        // more empty frames than `min_empty_frames`, flag the executor to
        // return the excess at its next maintenance tick. Only a flag here —
        // the buddy release (`free_frame`) must not run on the dealloc path,
        // which may be nested under an arbitrary caller lock (including the
        // buddy's own zone lock). See `drain_over_watermark`. The free-object
        // watermark stays as the trigger for untracked (legacy FIFO) frames,
        // whose emptiness only a reclaim scan can discover.
        if empty_frames > min_empty_frames(c)
            || central_free > SLAB_RETAIN_FRAMES_HIGH.saturating_mul(blocks_per_frame(c))
        {
            SLAB_WANTS_DRAIN.store(true, Ordering::Relaxed);
        }
    });
}

fn alloc_large(layout: Layout) -> Result<NonNull<u8>, SlabError> {
    let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
    if n_pages == 0 {
        return Err(SlabError::LayoutUnsupported);
    }
    // Find the smallest buddy order that fits n_pages.
    // order N covers 1 << N pages.
    let Ok(order) = pages_to_order(n_pages) else {
        // Larger than any buddy block. Linux `kvmalloc` serves such a request
        // from `vmalloc` alone, and so does this: the pages are scattered, so
        // the buffer has no single physical address (`from_kernel_ptr`
        // refuses it on x86_64; `vmalloc::is_valloc_ptr` tells it apart).
        // `valloc_large` bounds the request and keeps a reserve of free
        // memory and of the window.
        return note_scattered(crate::vmalloc::valloc_large(layout.size()), n_pages);
    };
    // Fast path: a physically-contiguous buddy block, preferring
    // the allocating CPU's node (alloc_pages_if_there falls back by
    // distance). Hard-coding node 0 put every large kernel
    // allocation on node 0 regardless of where it runs.
    if let Ok(frame) = crate::frame::alloc_pages_if_there(current_cpu_node(), order) {
        note_large_alloc(frame, order);
        let p = frame.start_address().kernel_mut_ptr::<u8>();
        // SAFETY: `p` is reachable through the per-arch kernel
        // mapping + page-aligned to its order.
        // SAFETY: Valid memory or trusted environment
        return Ok(unsafe { NonNull::new_unchecked(p) });
    }
    // Fallback (kvmalloc-style): a contiguous order-N block was unavailable —
    // typically fragmentation, not true exhaustion. Back the allocation with
    // SCATTERED order-0 frames behind a virtually-contiguous vmalloc mapping,
    // which only needs enough free pages, not a contiguous run. This keeps a
    // large kernel allocation (e.g. a big `Vec`) from panicking the whole
    // kernel when the pool is fragmented but not empty.
    note_scattered(crate::vmalloc::valloc(layout.size()), n_pages)
}

/// Account a scattered (vmalloc) large allocation of `n_pages` frames;
/// `None` is an allocation failure.
fn note_scattered(ptr: Option<NonNull<u8>>, n_pages: usize) -> Result<NonNull<u8>, SlabError> {
    let p = ptr.ok_or(SlabError::NoMemory)?;
    LARGE_IN_USE.fetch_add(1, Ordering::Relaxed);
    // The scattered path takes `n_pages` order-0 frames, not `1 << order` —
    // that is the whole point of the fallback, so it must not be accounted
    // as though it had allocated a contiguous block.
    LARGE_FRAMES.fetch_add(n_pages, Ordering::Relaxed);
    LARGE_VMALLOC_LIVE.fetch_add(1, Ordering::Relaxed);
    LARGE_VMALLOC_FRAMES.fetch_add(n_pages, Ordering::Relaxed);
    Ok(p)
}

unsafe fn dealloc_large(ptr: NonNull<u8>, layout: Layout) {
    // Scattered (vmalloc) fallback allocations live in the vmalloc window, not
    // the direct map — route them back to `vfree`, which unmaps + frees the
    // backing frames and reclaims the VA.
    if crate::vmalloc::is_valloc_ptr(ptr.as_ptr()) {
        // SAFETY: the pointer came from `valloc` with this layout's size (the
        // slab always frees a large block with its original layout).
        unsafe { crate::vmalloc::vfree(ptr, layout.size()) };
        LARGE_IN_USE.fetch_sub(1, Ordering::Relaxed);
        let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
        LARGE_FRAMES.fetch_sub(n_pages, Ordering::Relaxed);
        LARGE_VMALLOC_LIVE.fetch_sub(1, Ordering::Relaxed);
        LARGE_VMALLOC_FRAMES.fetch_sub(n_pages, Ordering::Relaxed);
        return;
    }
    // `alloc_large` handed out `frame.start_address().kernel_mut_ptr()`,
    // so invert that mapping to recover the frame — a plain
    // `PhysAddr::new(ptr)` would treat the direct-map VA as a physical
    // address and free the wrong frame (buddy double-alloc) once the
    // high-half direct map is live.
    // Every pointer `alloc_large` returns is a frame start, so it is page
    // aligned. Anything else reaching here is a *small* block being freed with
    // a layout larger than the one it was allocated with, and the consequence
    // is not a leak — it hands the buddy a frame that is still carved into
    // small blocks, several of which are on this slab's free lists. The buddy
    // then reissues that frame for something else (a kernel stack, say), and
    // its writes land on top of live free-list nodes.
    //
    // That is precisely the shape of the corruption this check was added to
    // catch: a free-block canary clobbered with a *return address*, and KASAN
    // reporting an 8-byte store into slab-poisoned memory from
    // `buddy_alloc_frame_on` at an address just above the current stack
    // pointer. Silent frame donation is unrecoverable and lands far from its
    // cause, so refuse it loudly here where the caller is still on the stack.
    //
    // `assert!`, not `debug_assert!` — the builds where this matters are
    // release builds, and this whole class of bug was invisible for exactly
    // that reason.
    assert!(
        (ptr.as_ptr() as usize) % PAGE_SIZE_USIZE == 0,
        "slab: large-free of a non-page-aligned pointer {:p} (layout {} B / align {}) — \
         this is a small block being freed with a large layout, which would donate a \
         still-carved frame to the buddy",
        ptr.as_ptr(),
        layout.size(),
        layout.align(),
    );
    let phys = crate::PhysAddr::from_kernel_ptr(ptr.as_ptr());
    let frame = PhysFrame::new(phys);
    let n_pages = layout.size().div_ceil(PAGE_SIZE_USIZE);
    let order = pages_to_order(n_pages).unwrap_or(0);
    note_large_free(frame, order);
    free_pages(frame, order);
}

/// Smallest buddy order that fits `n_pages`. Returns Err when the
/// requested page count exceeds the largest block (`1 << MAX_ORDER` pages).
fn pages_to_order(n_pages: usize) -> Result<u8, SlabError> {
    if n_pages == 0 {
        return Ok(0);
    }
    let order = (n_pages.next_power_of_two().trailing_zeros()) as u8;
    if order > MAX_ORDER {
        return Err(SlabError::LayoutUnsupported);
    }
    Ok(order)
}

/// Per-class diagnostic snapshot.
#[derive(Copy, Clone, Debug)]
pub struct ClassStats {
    pub block_size: usize,
    pub grown: usize,
    pub in_use: usize,
    /// Alloc / free operations served from a per-CPU magazine.
    /// Bonwick & Adams (2001) §4: the magazine layer's value
    /// proposition is hit-count / (hit + miss); read this through
    /// `MagazineStats` for the cross-class total.
    pub mag_hit_count: u64,
    /// Alloc / free operations that had to touch the central lock.
    pub mag_miss_count: u64,
}

/// Cross-class magazine totals. Folded out of `ClassStats` for the
/// common observability case (hit-rate dashboards don't care which
/// size class a hit came from).
#[derive(Copy, Clone, Debug)]
pub struct MagazineStats {
    pub mag_hit_count: u64,
    pub mag_miss_count: u64,
}

/// Snapshot of all size classes + the large-alloc counter.
#[derive(Copy, Clone, Debug)]
pub struct SlabStats {
    pub classes: [ClassStats; N_CLASSES],
    pub large_in_use: usize,
}

pub fn stats() -> SlabStats {
    let mut classes = [ClassStats {
        block_size: 0,
        grown: 0,
        in_use: 0,
        mag_hit_count: 0,
        mag_miss_count: 0,
    }; N_CLASSES];
    for (i, c) in CLASSES.iter().enumerate() {
        let (mag_hit_count, mag_miss_count) = c.magazine_counts();
        let grown = c.grown.load(Ordering::Relaxed);
        classes[i] = ClassStats {
            block_size: class_size(i),
            grown,
            in_use: c.in_use(grown),
            mag_hit_count,
            mag_miss_count,
        };
    }
    SlabStats {
        classes,
        large_in_use: LARGE_IN_USE.load(Ordering::Relaxed),
    }
}

/// Magazine hit / miss totals summed across every size class.
/// O(N_CLASSES * MAX_CPUS); cheap enough for periodic observability scrapes.
pub fn magazine_stats() -> MagazineStats {
    let mut hits: u64 = 0;
    let mut misses: u64 = 0;
    for c in CLASSES.iter() {
        let (class_hits, class_misses) = c.magazine_counts();
        hits = hits.wrapping_add(class_hits);
        misses = misses.wrapping_add(class_misses);
    }
    MagazineStats {
        mag_hit_count: hits,
        mag_miss_count: misses,
    }
}

/// Where one size class's frames are: the retention breakdown behind
/// `/proc/slabinfo` and the `memory.stat`-style `/proc/narf/slab` detail.
///
/// `frames - empty_frames` frames hold at least one object that is allocated
/// or parked in a per-CPU magazine; `live_objects` against
/// `frames * objs_per_frame` is the class's packing. A class whose
/// `live_objects` keeps rising across identical load cycles leaks; one whose
/// `live_objects` returns to baseline while `frames` does not retains freed
/// memory (fragmentation or an over-large empty-frame cache).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassDetail {
    pub block_size: usize,
    pub objs_per_frame: usize,
    /// Frames the class currently holds from the buddy.
    pub frames: usize,
    /// Objects handed out and not yet freed.
    pub live_objects: usize,
    /// Free objects cached in per-CPU magazines.
    pub magazine_free: usize,
    /// Free objects on the central lists (tracked frames and legacy FIFO).
    pub central_free: usize,
    /// Tracked frames with some, but not all, objects on the central list.
    pub partial_frames: usize,
    /// Tracked frames with every object on the central list: returnable to
    /// the buddy as they stand.
    pub empty_frames: usize,
    /// Free objects on the untracked legacy FIFO (frames grown before PFN
    /// metadata existed), including any held by an in-progress reclaim scan.
    pub legacy_free: usize,
}

/// Live LARGE (> largest class) allocations.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LargeDetail {
    /// Contiguous allocations alive per buddy order.
    pub live_by_order: [usize; MAX_ORDER as usize + 1],
    /// Scattered (vmalloc) allocations alive: requests above the largest
    /// block, and smaller ones that found no contiguous block.
    pub vmalloc_live: usize,
    /// Order-0 frames backing the scattered allocations.
    pub vmalloc_frames: usize,
    /// All frames held by large allocations.
    pub frames: usize,
}

/// Retention breakdown of size class `c` (`c < num_classes()`). Takes the
/// class lock for a constant number of loads (no allocation, no walk), so it
/// is safe from any sleepable diagnostic reader; the magazine figure is a
/// relaxed snapshot.
pub fn class_detail(c: usize) -> ClassDetail {
    let class = &CLASSES[c];
    let (partial_frames, empty_frames, legacy_free) = {
        let g = class.head.lock();
        let (partial, empty) = g.frames.counts();
        (partial, empty, g.len + g.scan.pending_count)
    };
    let grown = class.grown.load(Ordering::Relaxed);
    let bpf = blocks_per_frame(c);
    let magazine_free = class.magazines.iter().fold(0usize, |free, mag| {
        free.saturating_add(mag.available.load(Ordering::Relaxed))
    });
    ClassDetail {
        block_size: class_size(c),
        objs_per_frame: bpf,
        frames: grown / bpf,
        live_objects: class.in_use(grown),
        magazine_free,
        central_free: class.central_free.load(Ordering::Relaxed),
        partial_frames,
        empty_frames,
        legacy_free,
    }
}

/// Live LARGE allocation breakdown. Lock-free relaxed snapshot.
pub fn large_detail() -> LargeDetail {
    let mut live_by_order = [0usize; MAX_ORDER as usize + 1];
    for (slot, counter) in live_by_order.iter_mut().zip(LARGE_LIVE_BY_ORDER.iter()) {
        *slot = counter.load(Ordering::Relaxed);
    }
    LargeDetail {
        live_by_order,
        vmalloc_live: LARGE_VMALLOC_LIVE.load(Ordering::Relaxed),
        vmalloc_frames: LARGE_VMALLOC_FRAMES.load(Ordering::Relaxed),
        frames: LARGE_FRAMES.load(Ordering::Relaxed),
    }
}

// ── Slab-page reclaim ──────────────────────────────────────────────
//
// Size classes grow by carving a fresh frame into `PAGE_SIZE / block_size`
// equal blocks; historically those frames were never returned to the buddy, so
// a class that ballooned during a spike of small allocations and then freed
// everything kept all its frames. Slab reclaim returns FULLY-FREE frames to the
// buddy under memory pressure.
//
// Soundness rests on one invariant: a frame is reclaimed only when ALL of its
// blocks are on the CENTRAL free list. A block lives in exactly one place —
// allocated, on a per-CPU magazine, or on the central list — so "all blocks
// central-resident" proves none is in use and none is cached in a magazine that
// would dangle once the frame is freed. Blocks stranded in magazines simply keep
// their frame un-reclaimable (bounded by MAG_SIZE * MAX_CPUS per class).
//
// Detachment runs under the class's central lock and allocation-free (it is
// reachable from the allocation-failure reclaim path).  The central queue has
// a persistent frame candidate and snapshot cursor: one visit examines at most
// `SLAB_RECLAIM_SCAN_BLOCKS`, then resumes later.  It never sorts or walks the
// complete queue while excluding allocators.  Returning detached frames to the
// buddy happens only after releasing that lock: `free_frame` can invoke
// accounting hooks that allocate and re-enter the slab, which would otherwise
// deadlock on this same class.

/// Fixed stack capacity for one class-detachment pass. Larger page budgets
/// make another bounded pass; reclaim never allocates its own work storage.
const SLAB_RECLAIM_BATCH_FRAMES: usize = 64;

/// Maximum central-list nodes inspected by one class-lock acquisition.
///
/// Reclaim keeps a cursor across calls, so this is a latency bound rather than
/// a search truncation.  At 2,048 simple pointer operations, an allocator CPU
/// can never be trapped behind the multi-million-node, O(n log n) critical
/// section that the former whole-list address sort created.
pub(crate) const SLAB_RECLAIM_SCAN_BLOCKS: usize = 2_048;

/// Free-object watermark (in frames' worth of blocks, per size class) for the
/// frames tracked frame lists cannot see: those on the legacy FIFO, grown
/// before the permanent PFN metadata existed. Their emptiness is discovered
/// only by a reclaim scan, so past `_HIGH` frames of central free blocks the
/// maintenance tick scans them down toward `_LOW`. Tracked frames do not wait
/// for this: see [`min_empty_frames`].
const SLAB_RETAIN_FRAMES_HIGH: usize = 512;
const SLAB_RETAIN_FRAMES_LOW: usize = 128;

/// Empty frames a size class keeps for reuse: SLUB's `min_partial`,
/// `clamp(ilog2(object_size) / 2, 5, 10)` (`mm/slub.c::set_min_partial`).
///
/// Linux frees a slab the moment it becomes empty unless the node already
/// keeps this many partial slabs. NARF did the opposite: a class kept every
/// empty frame until its whole free pool (partial frames included) passed 512
/// frames' worth of blocks, and then shed only down to 128. A burst that grew
/// a class and freed everything left up to 512 frames parked in that class
/// for good — invisible to the buddy, never reported as reclaimable, and
/// counted in `Slab` forever.
const fn min_empty_frames(c: usize) -> usize {
    let half_log = class_size(c).trailing_zeros() as usize / 2;
    if half_log < 5 {
        5
    } else if half_log > 10 {
        10
    } else {
        half_log
    }
}

/// Generation of the newest request for every CPU to flush its magazines into
/// the central lists ([`shrink`]); each CPU acts on it at its next
/// maintenance tick, as SLUB's `flush_all` runs a work item per CPU.
static MAG_FLUSH_GEN: AtomicUsize = AtomicUsize::new(0);
/// The flush generation each CPU last acted on.
static MAG_FLUSH_SEEN: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];

/// Move every block in this CPU's magazines to the central lists, so frames
/// they pinned can become empty. Returns the number of blocks moved.
///
/// Must run on the CPU whose magazines it empties, outside any allocator call
/// on that CPU (no magazine borrow live): the executor maintenance point or a
/// sleepable task context. IRQs are masked for the whole move, exactly as in
/// `alloc_class`/`dealloc_class`, so an IRQ-context `try_*_atomic` cannot
/// observe a half-emptied magazine.
fn flush_local_magazines() -> usize {
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu();
        let mut moved = 0usize;
        for (c, class) in CLASSES.iter().enumerate() {
            // SAFETY: per-CPU access invariant — this is the active CPU's own
            // cell, IRQs are masked, and the caller contract guarantees no
            // allocator frame on this CPU holds a borrow of it.
            let mag = unsafe { &mut *class.magazines[cpu].inner.get() };
            if mag.top == 0 {
                continue;
            }
            // Clamp a corrupt `top`; slots are taken through the
            // validating accessor, invalid entries are discarded.
            let n = mag.top.min(MAG_SIZE);
            let mut g = class.head.lock();
            let mut moved_class = 0usize;
            for i in 0..n {
                let Some(blk) = mag.take_at(i, c) else {
                    continue;
                };
                // SAFETY: `blk` is a free block parked in this magazine; only
                // this CPU can reach it. Its canary must still be intact.
                unsafe { canary_check_free(blk, c) };
                // SAFETY: the block came from this class and is exclusively
                // owned here; the class lock covers both central lists.
                unsafe { g.push_back(blk) };
                moved_class += 1;
            }
            mag.top = 0;
            // Publish the inventory under the lock, like the dealloc spill.
            class.central_free.fetch_add(moved_class, Ordering::Relaxed);
            drop(g);
            class.magazines[cpu].available.store(0, Ordering::Relaxed);
            moved += moved_class;
        }
        moved
    })
}

/// `slub_cpu_dead`, on the CPU itself before it stops: what it has at hand goes
/// back to the central lists. Between two polls of its executor.
pub fn flush_this_cpu() {
    let _ = flush_local_magazines();
}

/// `(empty tracked frames, legacy FIFO blocks)` on class `c`'s central list.
fn empty_and_legacy(c: usize) -> (usize, usize) {
    let g = CLASSES[c].head.lock();
    (g.frames.counts().1, g.len + g.scan.pending_count)
}
/// Per-class pages shed in one [`drain_over_watermark`] visit; a big hoard
/// drains across successive ticks so one tick can't monopolise the executor.
/// `reclaim_class_frames` detaches at most `SLAB_RECLAIM_BATCH_FRAMES` per call,
/// so the drain loops a few of those per class per tick up to this budget.
const SLAB_DRAIN_FRAMES_PER_TICK: usize = 256;

/// Set when a dealloc flush pushes some class past `SLAB_RETAIN_FRAMES_HIGH`.
/// Read-and-cleared by [`drain_over_watermark`]. A plain bool so the hot
/// dealloc path pays only one relaxed store on the (rare) over-watermark spill,
/// and the common maintenance tick pays one relaxed load.
static SLAB_WANTS_DRAIN: AtomicBool = AtomicBool::new(false);

/// Blocks that fit in one page for class `c` (its central-free → frames ratio).
#[inline]
const fn blocks_per_frame(c: usize) -> usize {
    let s = class_size(c);
    if s == 0 {
        1
    } else {
        PAGE_SIZE_USIZE / s
    }
}

/// Executor maintenance hook: return each size class's empty frames beyond
/// [`min_empty_frames`] to the buddy (SLUB's discard of an empty slab past
/// `min_partial`), and scan legacy FIFO frames once a class has parked more
/// than `SLAB_RETAIN_FRAMES_HIGH` frames of free blocks. Also performs this
/// CPU's share of a [`shrink`] request by flushing its magazines.
///
/// This is the proactive counterpart to the failure-path direct reclaim in
/// `frame::alloc_frame_on_inner_ctx`: freed heap memory goes back to the
/// buddy as the load that used it stops, not only under memory pressure.
///
/// MUST be called from a sleepable, lock-free context — the scheduler's
/// between-dispatch maintenance point, where it already drains RCU and frees
/// retired memory. It calls the buddy (`free_frame`), so it must NOT run from
/// the dealloc hot path (which may be nested under an arbitrary caller lock) —
/// hence the flag-then-drain split.
pub fn drain_over_watermark() {
    // Deferred IRQ frees first: this maintenance point is the
    // sleepable, lock-free context they were queued for, and
    // completing them can make slab pages empty for the drain below.
    // Near-free (one masked ring-length read) when none are pending.
    crate::heap::drain_deferred_irq_frees();
    // Atomic reserves refill at this sleepable maintenance point,
    // before any drain sheds pages above the reserve floors.
    refill_atomic_reserve();
    // A pending flush request costs one relaxed load and, after the first
    // `shrink`, one per-CPU compare. The executor's maintenance point is
    // pinned to its CPU, so `current_cpu()` is stable here without masking;
    // the flush itself masks IRQs.
    let gen = MAG_FLUSH_GEN.load(Ordering::Acquire);
    if gen != 0 {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        if MAG_FLUSH_SEEN[cpu].swap(gen, Ordering::AcqRel) != gen {
            flush_local_magazines();
            SLAB_WANTS_DRAIN.store(true, Ordering::Relaxed);
        }
    }
    // Per-domain watermark drain (#4165 slice 2): claimed domains are
    // disjoint across CPUs, so parallel maintenance ticks reclaim in
    // parallel. Runs even when the shared slab wants no drain.
    if domain::ever_used() {
        domain::drain_over_watermark();
    }
    if !SLAB_WANTS_DRAIN.swap(false, Ordering::AcqRel) {
        return;
    }
    let mut still_over = false;
    for c in 0..N_CLASSES {
        still_over |= drain_class_over_watermark(c);
    }
    if still_over {
        SLAB_WANTS_DRAIN.store(true, Ordering::Relaxed);
    }
}

/// One size class's share of a [`drain_over_watermark`] visit: release its
/// tracked empty frames beyond [`min_empty_frames`], and scan legacy FIFO
/// frames once it parks more than `SLAB_RETAIN_FRAMES_HIGH` frames of free
/// blocks. Returns true when the per-visit budget
/// (`SLAB_DRAIN_FRAMES_PER_TICK`) ran out with work left.
///
/// Not gated on `SLAB_WANTS_DRAIN`: the flag is consumed by whichever CPU's
/// maintenance tick swaps it first, so a caller that must know the class has
/// been drained (the retention smoke) runs this directly instead of hoping
/// its own `drain_over_watermark` call won the flag.
///
/// Same context contract as [`drain_over_watermark`]: sleepable, lock-free,
/// never from inside an allocator call (it calls the buddy).
fn drain_class_over_watermark(c: usize) -> bool {
    let class = &CLASSES[c];
    let bpf = blocks_per_frame(c);
    let high = SLAB_RETAIN_FRAMES_HIGH.saturating_mul(bpf);
    let low = SLAB_RETAIN_FRAMES_LOW.saturating_mul(bpf);
    let keep = min_empty_frames(c);
    // Shed this class in `reclaim_class_frames`-sized batches, capped at
    // `SLAB_DRAIN_FRAMES_PER_TICK` so one tick can't monopolise the
    // executor; if the budget runs out with work left, report it so the
    // caller re-arms and the next tick continues. Tracked empty frames above
    // `keep` are always released (each batch is O(frames) — the tracked list
    // hands them over without a search). The free-block watermark only adds
    // a scan of legacy frames; a zero-progress batch ends this class's visit
    // and waits for the next dealloc spill to re-flag it.
    let mut shed = 0usize;
    loop {
        let (empty, legacy) = empty_and_legacy(c);
        let excess = empty.saturating_sub(keep);
        let cf = class.central_free.load(Ordering::Relaxed);
        let legacy_want = if legacy != 0 && cf > high {
            cf.saturating_sub(low) / bpf
        } else {
            0
        };
        let want = excess.max(legacy_want);
        if want == 0 {
            return false;
        }
        let target = want
            .min(SLAB_RECLAIM_BATCH_FRAMES)
            .min(SLAB_DRAIN_FRAMES_PER_TICK - shed);
        if target == 0 {
            return true;
        }
        // Keep the class's `min_partial` cache unless a legacy scan is
        // what is wanted; the keep bound is re-checked under the class
        // lock, since another CPU may be draining this class too.
        let keep_now = if legacy_want > excess { 0 } else { keep };
        // SAFETY: `CLASSES[c]` indexed above, so `c < N_CLASSES`; the central
        // list holds only class `c`'s blocks. Called from the sleepable
        // maintenance context per the doc.
        let freed = unsafe { reclaim_class_frames_keeping(None, c, target, keep_now) };
        shed += freed;
        if freed == 0 {
            return false;
        }
    }
}

/// `kmem_cache_shrink` for the whole heap: flush this CPU's magazines, ask
/// every other CPU to flush its own at its next maintenance tick, and return
/// every empty frame to the buddy now. Returns the frames released.
///
/// Remote magazines are flushed asynchronously (SLUB's `flush_all` likewise
/// runs per-CPU work), and the frames they free are released by the regular
/// drain down to [`min_empty_frames`]. Sleepable, lock-free context only — it
/// calls the buddy, and must not be called from inside an allocator call.
pub fn shrink() -> usize {
    // Same sleepable, lock-free contract: complete deferred IRQ
    // frees so their blocks are central-resident and reclaimable.
    while crate::heap::drain_deferred_irq_frees() != 0 {}
    let gen = MAG_FLUSH_GEN.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    // Generation 0 means "never requested"; skip it on (theoretical) wrap.
    let gen = if gen == 0 {
        MAG_FLUSH_GEN.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    } else {
        gen
    };
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        MAG_FLUSH_SEEN[cpu].store(gen, Ordering::Release);
        flush_local_magazines();
    });
    let mut freed = 0usize;
    for c in 0..N_CLASSES {
        loop {
            // SAFETY: `c < N_CLASSES`; sleepable lock-free context per the doc.
            let n = unsafe { reclaim_class_frames(None, c, SLAB_RECLAIM_BATCH_FRAMES) };
            freed += n;
            if n == 0 {
                break;
            }
        }
    }
    if domain::ever_used() {
        freed += domain::reclaim_all_domains(None, usize::MAX);
    }
    freed
}

/// Registered-once guard for the slab shrinker.
static SLAB_SHRINKER_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Register the slab shrinker with the reclaimer, once. Called from the grow
/// slow path — allocation-free, since `register_shrinker` only writes a fixed
/// array, so it cannot re-enter the slab.
fn ensure_slab_shrinker_registered() {
    if !SLAB_SHRINKER_REGISTERED.swap(true, Ordering::AcqRel) {
        crate::reclaim::register_shrinker(crate::reclaim::Shrinker {
            name: "slab",
            holds: crate::reclaim::Holds::Heap,
            count: slab_reclaimable_count,
            scan: slab_shrink,
        });
    }
}

/// Frames the kernel heap is CURRENTLY holding from the buddy allocator.
///
/// The heap grows by calling `alloc_frame()` when a size class runs dry
/// (see `refill_from_frame`), so ANY Rust allocation can consume a buddy
/// frame as a side effect. A test that measures `frame::stats().free`
/// across a window is therefore measuring the code under test MINUS
/// whatever the heap took, and whether it took anything depends on how
/// full the magazines already were — i.e. on what ran before. Sampling
/// this on both sides lets a caller subtract that noise instead of hoping
/// it is absent.
///
/// Both halves of the heap's footprint are counted:
///
///   * size classes, via each class's `grown` BLOCK counter converted to
///     whole frames by that class's blocks-per-frame ratio. `grown` is
///     current occupancy rather than a lifetime total — the shrinker
///     decrements it in `detach_class_frames_keeping` — so frames the heap gives
///     BACK are reflected too, and a caller does not drift upward across a
///     reclaim.
///   * large allocations, via [`LARGE_FRAMES`]. `LARGE_IN_USE` cannot
///     serve here: it counts allocations, and one order-4 block is a
///     single allocation holding sixteen frames.
pub fn frames_held() -> usize {
    let mut n = LARGE_FRAMES
        .load(Ordering::Relaxed)
        .saturating_add(domain::slab_pages_held());
    for (class_index, class) in CLASSES.iter().enumerate() {
        let grown = class.grown.load(Ordering::Relaxed);
        let blocks_per_frame = PAGE_SIZE_USIZE / class_size(class_index);
        n = n.saturating_add(grown / blocks_per_frame);
    }
    n
}

/// Shrinker `count`: an upper bound on reclaimable base pages. Free blocks are
/// converted to whole-frame units per class before being added, so the global
/// page reclaimer never mistakes (for example) 256 free 16-byte objects for
/// 256 pages. Only blocks whose whole frame is central-resident are actually
/// reclaimable, so this can still over-estimate; the reclaimer tolerates a
/// shrinker returning less than its proportional share. The free blocks are not
/// counted by node: one node is taken to have as large a share of them as of the heap.
fn slab_reclaimable_count(ctx: &crate::reclaim::ReclaimCtx) -> usize {
    let mut n = if domain::ever_used() {
        domain::reclaimable_pages()
    } else {
        0
    };
    for (class_index, class) in CLASSES.iter().enumerate() {
        let grown = class.grown.load(Ordering::Relaxed);
        let in_use = class.in_use(grown);
        let blocks_per_frame = PAGE_SIZE_USIZE / class_size(class_index);
        n = n.saturating_add(grown.saturating_sub(in_use) / blocks_per_frame);
    }
    share_of_node(ctx, n)
}

/// `pages` pages of small blocks of the heap, or for a pass over one node those that
/// lie there, if they are spread as the heap is. For caches that do not count them.
pub fn share_of_node(ctx: &crate::reclaim::ReclaimCtx, pages: usize) -> usize {
    let Some(node) = ctx.node else {
        return pages;
    };
    let heap = |node| crate::vmstat::node_pages(node, NodeItem::Slab) as usize;
    pages.saturating_mul(heap(Some(node))) / heap(None).max(1)
}

/// The node that the block of the heap at `block` lies on (Linux `page_to_nid` of
/// `virt_to_page`), of a large one its first page. For the lists of a cache by node.
pub fn node_of(block: *const u8) -> usize {
    let page = block as usize & !(PAGE_SIZE_USIZE - 1);
    let physical = central::physical_of(page).or_else(|| {
        // Pages of the vmalloc area.
        let root = crate::bpf_text::kernel_root_for_mapping()?;
        // SAFETY: `root` is the live kernel root, and the walk only reads tables.
        unsafe { crate::paging::translate(root, crate::VirtAddr::new(page as u64)) }
    });
    physical.map_or(0, |at| crate::frame::node_for_phys(at.raw()))
}

/// Whether a shrinker that is run for `ctx` may take the block at `block`.
pub fn is_on_node(ctx: &crate::reclaim::ReclaimCtx, block: *const u8) -> bool {
    ctx.node.is_none_or(|node| node_of(block) == node)
}

/// Shrinker `scan`: return at most `target_pages` fully-free frames to the
/// buddy, for a pass over one node those of that node. Classes are visited
/// largest-first, with the remaining page budget divided across all classes still to visit. This gives the 4 KiB class a
/// reclaim opportunity on every pass without allowing it to consume the
/// entire target while other classes hold reclaimable frames.
fn slab_shrink(ctx: &crate::reclaim::ReclaimCtx, target_pages: usize) -> usize {
    let freed = slab_shrink_tallied(ctx.node, target_pages, &mut [0; N_CLASSES]);
    if freed < target_pages && domain::ever_used() {
        freed + domain::reclaim_all_domains(ctx.node, target_pages - freed)
    } else {
        freed
    }
}

/// Give back up to `target_pages` empty frames that lie on `node`.
#[cfg(feature = "kernel-test")]
pub(crate) fn shrink_node(node: usize, target_pages: usize) -> usize {
    slab_shrink(
        &crate::reclaim::ReclaimCtx::for_node(node, target_pages),
        target_pages,
    )
}

/// [`slab_shrink`], also adding the pages each class gave up in this call to
/// `per_class[c]`. The tally counts only this call's own detaches, so a caller
/// can see how the scan split its target across classes even while other CPUs
/// grow or drain the same classes (their changes move `grown`, never this
/// tally).
fn slab_shrink_tallied(
    node: Option<usize>,
    target_pages: usize,
    per_class: &mut [usize; N_CLASSES],
) -> usize {
    if target_pages == 0 {
        return 0;
    }
    let mut freed = 0usize;
    while freed < target_pages {
        let pass_start = freed;
        let mut classes_left = N_CLASSES;
        for c in (0..N_CLASSES).rev() {
            let remaining = target_pages - freed;
            if remaining == 0 {
                break;
            }
            // Ceiling division reserves pressure for every remaining class;
            // the detacher and outer total both enforce the exact page cap.
            let quota = remaining.saturating_add(classes_left - 1) / classes_left;
            // SAFETY: `c < N_CLASSES`; the central list holds only class `c`'s
            // blocks, and `quota` is no larger than the remaining page budget.
            let shed = unsafe { reclaim_class_frames(node, c, quota) };
            per_class[c] += shed;
            freed += shed;
            classes_left -= 1;
        }
        if freed == pass_start {
            break;
        }
    }
    freed
}

/// Per-CPU guard against re-entering direct reclaim. `slab_shrink`'s
/// `free_frame` can re-enter the allocator (the cgroup charge hook allocates),
/// and if THAT allocation also fails it would call back here on the same CPU;
/// without the guard a failing cgroup-charge allocation mid-reclaim would
/// recurse indefinitely. Cross-CPU reclaim stays allowed (desirable under load).
static DIRECT_RECLAIM_ACTIVE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// Direct-reclaim calls deferred to background reclaim by the
/// context gate in [`reclaim_empty_frames_to_buddy`].
static DIRECT_RECLAIM_DEFERRED: AtomicU64 = AtomicU64::new(0);

/// Largest background target one gated direct-reclaim call publishes;
/// requests coalesce by maximum, so this bounds the debt a burst of
/// gated failures can manufacture.
const DIRECT_RECLAIM_BACKGROUND_MAX_PAGES: usize = 512;

/// How many direct-reclaim calls the context gate has deferred.
pub fn direct_reclaim_deferred() -> u64 {
    DIRECT_RECLAIM_DEFERRED.load(Ordering::Relaxed)
}

/// Direct reclaim for the frame allocator's failure path: return up to
/// `target_pages` fully-empty slab frames to the buddy, then let the caller
/// retry. Returns the number of frames actually freed.
///
/// Why this exists: the slab grows one size-class at a time and parks emptied
/// frames in that class's own central free list — it does NOT hand them back
/// to the buddy until a shrinker runs. A churny workload (a fork storm's
/// COW/rmap/page-table allocations are ~1–4 KiB) can therefore sequester most
/// of RAM inside one or two size classes, so a later buddy allocation (a page
/// table, a kernel stack, a different-size kmalloc) fails even though the
/// memory is free — just trapped in the slab. Measured: a 4-worker 3 s fork
/// storm left ~440 MB parked in near-empty kmalloc-1024/2048/4096 classes that
/// never returned to the buddy, and sustained pressure then panicked an
/// infallible allocation. This mirrors Linux shrinking slab caches in direct
/// reclaim before an allocation is allowed to fail.
///
/// Slab-only on purpose: it touches only slab class locks and the buddy, never
/// the anon/address-space shrinkers. It is NOT safe from every allocation
/// failure, though: the shrink also reclaims domain slab pages, and
/// returning one unmaps it — taking `pt_lock`. Entered from a page-table
/// walk that already holds `pt_lock` (`pt_lock` -> `alloc_frame` ->
/// reclaim -> domain unmap -> same `pt_lock`), from an IRQ handler, or
/// under any spinlock the unmap/free path may take, inline reclaim
/// deadlocks against itself or the interrupted context. Those contexts
/// (`context::inline_reclaim_unsafe`: IRQ, spinlock held, or IRQ-masked
/// on x86_64) defer: this publishes a bounded background reclaim
/// request for kswapd and returns 0, and the allocation fails (or its
/// outer path parks and retries) instead of hanging. A lock-free
/// caller — including slab grow, which no longer masks IRQs across
/// `alloc_frame` — still reclaims inline exactly as before.
pub fn reclaim_empty_frames_to_buddy(target_pages: usize) -> usize {
    if target_pages == 0 {
        return 0;
    }
    if crate::context::inline_reclaim_unsafe() {
        DIRECT_RECLAIM_DEFERRED.fetch_add(1, Ordering::Relaxed);
        crate::reclaim::request_reclaim(
            current_cpu_node(),
            target_pages.min(DIRECT_RECLAIM_BACKGROUND_MAX_PAGES),
        );
        return 0;
    }
    // Mask IRQs so `current_cpu()` and the guard flag refer to the same CPU for
    // the whole call (we may already be inside a `without_interrupts` grow; the
    // nesting composes).
    narf_lib::sync::without_interrupts(|| {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        if DIRECT_RECLAIM_ACTIVE[cpu].swap(true, Ordering::AcqRel) {
            return 0;
        }
        crate::vmstat::count_event(crate::vmstat::VmEvent::AllocstallNormal, 1);
        let ctx = crate::reclaim::ReclaimCtx {
            flags: crate::reclaim::ReclaimFlags::GLOBAL.union(crate::reclaim::ReclaimFlags::DIRECT),
            ..crate::reclaim::ReclaimCtx::global(target_pages)
        };
        let freed = slab_shrink(&ctx, target_pages);
        DIRECT_RECLAIM_ACTIVE[cpu].store(false, Ordering::Release);
        freed
    })
}

/// Detach up to `max_pages` fully-free frames of class `c` (on `node`, if one is
/// given) into `frames`,
/// leaving at least `keep_empty` tracked empty frames on the class. The class
/// lock is released before returning; no buddy/cgroup operation is performed
/// while it is held. Returns a base-page count.
///
/// The `keep_empty` bound is applied under the class lock, so concurrent
/// maintenance drains on several CPUs cannot together overshoot the class's
/// [`min_empty_frames`] cache (each reads the count it may release in the
/// same critical section that releases it). A nonzero `keep_empty` also
/// confines the pass to tracked frames.
///
/// # Safety
/// `c < N_CLASSES`; `frames` must be used to return every reported frame to
/// the buddy exactly once. The central free list holds only this class's
/// blocks.
unsafe fn detach_class_frames_keeping(
    node: Option<usize>,
    c: usize,
    max_pages: usize,
    frames: &mut [usize],
    keep_empty: usize,
) -> usize {
    let mut g = CLASSES[c].head.lock();
    // SAFETY: forwarded caller contract; `g` is class `c`'s lock, held for
    // the whole call and released before the caller frees any frame.
    let detached_pages =
        unsafe { detach_class_frames_locked(node, c, &mut g, max_pages, frames, keep_empty) };
    drop(g);
    detached_pages
}

/// [`detach_class_frames_keeping`] with class `c`'s lock already held by the
/// caller, who passes the guarded central list as `central`. The `grown` and
/// `central_free` decrements are published inside the caller's critical
/// section. Every write to either counter is made under the class lock, so a
/// caller that samples them on both sides of this call, without releasing
/// the lock, observes exactly this detach's change.
///
/// # Safety
/// As [`detach_class_frames_keeping`], and `central` is class `c`'s central
/// list, reached through its held lock guard. The caller must release that
/// lock before returning the detached frames to the buddy.
unsafe fn detach_class_frames_locked(
    node: Option<usize>,
    c: usize,
    central: &mut CentralList,
    max_pages: usize,
    frames: &mut [usize],
    keep_empty: usize,
) -> usize {
    let class = &CLASSES[c];
    let block_size = class_size(c);
    let n_blocks = PAGE_SIZE_USIZE / block_size;
    let mut limit = max_pages.min(frames.len());
    if n_blocks == 0 || limit == 0 {
        return 0;
    }
    if keep_empty != 0 {
        limit = limit.min(central.frames.counts().1.saturating_sub(keep_empty));
        if limit == 0 {
            return 0;
        }
    }
    // SAFETY: the caller holds the class lock, which owns both central
    // representations, and returns the detached frames after releasing it.
    let detached_pages =
        unsafe { central.detach_pages(node, c, &mut frames[..limit], SLAB_RECLAIM_SCAN_BLOCKS) };

    class
        .central_free
        .fetch_sub(detached_pages * n_blocks, Ordering::Relaxed);
    class
        .grown
        .fetch_sub(detached_pages * n_blocks, Ordering::Relaxed);
    detached_pages
}

/// Return frames already detached from a slab class to the buddy. This helper
/// must run with no slab class lock held because `free_frame` can trigger
/// cgroup accounting hooks that allocate.
///
/// # Safety
/// Every address must name a distinct page-aligned direct-map frame detached
/// by [`detach_class_frames_keeping`], and must be passed exactly once.
pub(crate) unsafe fn free_detached_slab_frames(frames: &[usize]) {
    for &frame_base in frames {
        // SAFETY: the detacher proved this page has no allocated or magazine
        // blocks and removed every central-list reference before returning it.
        let phys = crate::PhysAddr::from_kernel_ptr(frame_base as *const u8);
        #[cfg(feature = "kasan")]
        // SAFETY: clear the slab poison so the buddy hands out clean shadow.
        unsafe {
            crate::kasan::unpoison(frame_base as u64, PAGE_SIZE_USIZE);
        }
        let frame = PhysFrame::new(phys);
        count_pages(frame, -1);
        crate::frame::free_frame(frame);
    }
}

/// Reclaim at most `max_pages` fully-free frames of class `c`. Returns base
/// pages, never blocks, and never holds the class lock across buddy release.
///
/// # Safety
/// `c < N_CLASSES`. The central free list holds only this class's blocks.
unsafe fn reclaim_class_frames(node: Option<usize>, c: usize, max_pages: usize) -> usize {
    // SAFETY: forwarded caller contract.
    unsafe { reclaim_class_frames_keeping(node, c, max_pages, 0) }
}

/// [`reclaim_class_frames`] that leaves `keep_empty` tracked empty frames
/// (see [`detach_class_frames_keeping`]).
///
/// # Safety
/// As [`reclaim_class_frames`].
unsafe fn reclaim_class_frames_keeping(
    node: Option<usize>,
    c: usize,
    max_pages: usize,
    keep_empty: usize,
) -> usize {
    let mut frames = [0usize; SLAB_RECLAIM_BATCH_FRAMES];
    // SAFETY: caller proves the class index/list invariant; every detached
    // frame is consumed exactly once immediately below.
    let detached =
        unsafe { detach_class_frames_keeping(node, c, max_pages, &mut frames, keep_empty) };
    // SAFETY: exactly the initialized detached prefix is passed once.
    unsafe { free_detached_slab_frames(&frames[..detached]) };
    detached
}

/// `(limit, batchcount)` of the per-CPU magazines, for `/proc/slabinfo`'s
/// `tunables` columns: capacity, and the batch moved per central transfer.
pub const fn magazine_tunables() -> (usize, usize) {
    (MAG_SIZE, MAG_SIZE / 2)
}

/// Number of distinct size classes the allocator supports.
pub const fn num_classes() -> usize {
    N_CLASSES
}

/// Largest size class's block size. Allocations strictly larger
/// fall through to the page-frame buddy.
pub const fn max_class_size() -> usize {
    class_size(N_CLASSES - 1)
}

// ───────────────────────────────────────────────────────────────────
// Per-CPU magazine smokes.
//
// Tests live alongside the implementation rather than in
// `memory/src/tests.rs` so the magazine-isolation cases can reach
// `CLASSES[c].magazines[cpu]` directly — `current_cpu()` is the
// only public entry point and Stage-2 hard-pins it to CPU 0, so
// validating isolation at the `current_cpu()` level alone wouldn't
// actually exercise the per-CPU split. Touching `magazines[other]`
// directly here proves the data structure itself isolates state.
// ───────────────────────────────────────────────────────────────────

/// Test helper: peek at the magazine occupancy for `(class, cpu)`.
/// Reads under the per-CPU access invariant — only safe to call
/// from a single-threaded test harness or with external evidence
/// that `cpu` is quiesced.
#[doc(hidden)]
pub fn _test_magazine_top(class_idx: usize, cpu: usize) -> usize {
    assert!(class_idx < N_CLASSES);
    assert!(cpu < MAX_CPUS);
    // SAFETY: the test harness runs single-threaded with
    // current_cpu() == 0, so peeking another CPU's slot is not
    // concurrent with any other reader / writer.
    // SAFETY: Valid memory or trusted environment
    let mag = unsafe { &*CLASSES[class_idx].magazines[cpu].inner.get() };
    mag.top
}

/// Test helper: forcibly push a block into the magazine for
/// `(class_idx, cpu)`. Used by the isolation smoke to confirm
/// state planted on CPU N stays put while allocs flow through
/// CPU 0's slot.
///
/// # Safety
/// `ptr` must reference a free block previously vended by the same
/// size class. Caller is responsible for not double-pushing the
/// same block and for ensuring the slot has room (`top < MAG_SIZE`).
#[doc(hidden)]
pub unsafe fn _test_magazine_push(class_idx: usize, cpu: usize, ptr: NonNull<u8>) {
    assert!(class_idx < N_CLASSES);
    assert!(cpu < MAX_CPUS);
    // SAFETY: per-CPU access invariant — caller guarantees the
    // target slot is quiesced; tests run single-threaded.
    // SAFETY: Valid memory or trusted environment
    let mag = unsafe { &mut *CLASSES[class_idx].magazines[cpu].inner.get() };
    assert!(mag.top < MAG_SIZE);
    // The planted block enters the free state — arm its canary like
    // every other free-list entry so the eventual pop verifies clean.
    // SAFETY: caller hands us ownership of the block; test context.
    unsafe { canary_on_free(ptr.cast::<FreeBlock>(), class_idx, true) };
    assert!(mag.push(ptr.cast::<FreeBlock>(), class_idx));
    CLASSES[class_idx].magazines[cpu]
        .available
        .store(mag.top, Ordering::Relaxed);
}

/// Test: per-CPU isolation. After parking a freed block in CPU 1's
/// magazine slot, allocations driven through the active CPU
/// (CPU 0) must NOT pop that block — the active CPU's magazine
/// is empty, so it has to refill from the central list. Verifies
/// the data-structure split actually keeps state segregated.
fn smoke_slab_magazine_per_cpu_isolation() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = Layout::from_size_align(64, 16).expect("layout");
    let class_idx = class_for(64).expect("class");

    // Allocate, then plant the resulting block into CPU 1's
    // magazine slot. CPU 0's magazine stays untouched.
    let stolen = match alloc(layout) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("seed alloc failed"),
    };
    let cpu1_top_before = _test_magazine_top(class_idx, 1);
    if cpu1_top_before >= MAG_SIZE {
        // Pre-existing test from this run already filled CPU 1's
        // slot; skip cleanly rather than scribble over it.
        // SAFETY: matching layout.
        unsafe { dealloc(stolen, layout) };
        return TestResult::Pass;
    }
    // SAFETY: just allocated from the same class.
    unsafe { _test_magazine_push(class_idx, 1, stolen) };
    let cpu1_top_after = _test_magazine_top(class_idx, 1);
    if cpu1_top_after != cpu1_top_before + 1 {
        return TestResult::Fail("planted block didn't land in CPU 1 slot");
    }

    // Now drain CPU 0's magazine so the next alloc is forced to
    // touch the central list — if CPU 1's slot leaked into the
    // active path, the planted block would come back.
    let mut drained: alloc::vec::Vec<NonNull<u8>> = alloc::vec::Vec::new();
    while _test_magazine_top(class_idx, 0) > 0 {
        match alloc(layout) {
            Ok(p) => drained.push(p),
            Err(_) => return TestResult::Fail("drain alloc failed"),
        }
    }

    // Allocate a fresh block. It must NOT be the one we planted
    // in CPU 1's slot.
    let fresh = match alloc(layout) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("fresh alloc failed"),
    };
    if fresh.as_ptr() == stolen.as_ptr() {
        return TestResult::Fail("CPU 1's magazine bled into CPU 0's alloc path");
    }
    if _test_magazine_top(class_idx, 1) != cpu1_top_after {
        return TestResult::Fail("CPU 1 slot mutated by CPU 0 alloc");
    }

    // Cleanup: free the fresh block + drained blocks.
    // SAFETY: blocks just returned from alloc with matching layout.
    unsafe {
        dealloc(fresh, layout);
        for p in drained {
            dealloc(p, layout);
        }
    }
    // Manually pop the planted block from CPU 1's slot and re-park
    // it on the central free list. The `_test_magazine_push` helper
    // already published the block as magazine-free, so just move its
    // accounting and ownership from CPU 1's magazine to central.
    // SAFETY: single-threaded test harness; CPU 1 is quiesced.
    let class = &CLASSES[class_idx];
    // SAFETY: the pointer is non-null, aligned, and points to a live value for this access.
    let mag = unsafe { &mut *class.magazines[1].inner.get() };
    let blk = mag.pop(class_idx).expect("planted block present");
    class.magazines[1]
        .available
        .store(mag.top, Ordering::Relaxed);
    let mut g = class.head.lock();
    // SAFETY: `blk` came from this slab's class and is exclusively owned until
    // it is appended to the central queue.
    unsafe { g.push_back(blk) };
    class.central_free.fetch_add(1, Ordering::Relaxed);
    drop(g);
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_magazine_per_cpu_isolation);

/// Test: magazine push/pop bounds checks reject invalid entries.
/// Pure `MagazineInner` exercise — addresses are never dereferenced,
/// only validated as integers.
fn smoke_slab_magazine_bounds_checks() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let c = class_for(64).expect("class");
    let mut mag = MagazineInner {
        stack: [None; MAG_SIZE],
        top: 0,
    };
    let blk = |addr: usize| NonNull::new(addr as *mut FreeBlock).expect("non-null");

    // Misaligned / mid-block push is rejected, parking nothing.
    if mag.push(blk(0x1008), c) || mag.top != 0 {
        return TestResult::Fail("misaligned push accepted");
    }
    // Valid push/pop round-trips the exact address.
    if !mag.push(blk(0x1040), c) {
        return TestResult::Fail("valid push rejected");
    }
    match mag.pop(c) {
        Some(p) if p.as_ptr() as usize == 0x1040 => {}
        _ => return TestResult::Fail("pop did not round-trip"),
    }
    if mag.pop(c).is_some() {
        return TestResult::Fail("empty pop returned a block");
    }
    // Capacity bound: MAG_SIZE pushes land, the next is rejected.
    for i in 0..MAG_SIZE {
        if !mag.push(blk(0x1000 + i * 64), c) {
            return TestResult::Fail("push below capacity rejected");
        }
    }
    if mag.push(blk(0x2000), c) || mag.top != MAG_SIZE {
        return TestResult::Fail("push past capacity accepted");
    }
    // Corrupt entry on top is discarded by pop, valid one below it
    // still comes out.
    mag.stack[MAG_SIZE - 1] = NonZeroU64::new(0x1008);
    match mag.pop(c) {
        Some(p) if p.as_ptr() as usize == 0x1000 + (MAG_SIZE - 2) * 64 => {}
        _ => return TestResult::Fail("pop did not discard corrupt entry"),
    }
    // Corrupt `top` past capacity is clamped, not indexed blindly.
    mag.top = MAG_SIZE + 99;
    if mag.pop(c).is_none() || mag.top > MAG_SIZE {
        return TestResult::Fail("corrupt top not clamped");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_magazine_bounds_checks);

/// Test: central-list integer entries reject corrupt links and cycles.
/// Private `CentralList` over real allocated blocks (word 0 is the
/// link; canary word 1 untouched, blocks freed normally after).
fn smoke_slab_central_corrupt_link_and_cycle() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let c = class_for(64).expect("class");
    let layout = Layout::from_size_align(64, 16).expect("layout");
    let mut blocks: [Option<NonNull<u8>>; 6] = [None; 6];
    for slot in &mut blocks {
        match alloc(layout) {
            Ok(p) => *slot = Some(p),
            Err(_) => return TestResult::Fail("central smoke alloc failed"),
        }
    }
    let blk = |i: usize| blocks[i].expect("allocated").cast::<FreeBlock>();
    let result = (|| {
        // Valid FIFO order through integer linkage.
        let mut list = CentralList::new_for_class(c);
        // SAFETY: private list, exclusively owned live blocks.
        unsafe {
            list.push_legacy(blk(0));
            list.push_legacy(blk(1));
            if list.pop_legacy() != Some(blk(0)) || list.pop_legacy() != Some(blk(1)) {
                return TestResult::Fail("central FIFO order broken");
            }
            // Corrupt head entry: pop truncates and leaks, never derefs.
            list.push_legacy(blk(0));
            list.head = NonZeroU64::new(0x1008);
            if list.pop_front().is_some() || list.len != 0 || list.head.is_some() {
                return TestResult::Fail("corrupt central head not truncated");
            }
            // Cycle x->y->x with len=2: pops exhaust the bound, then
            // truncate instead of looping forever.
            list.push_legacy(blk(2));
            list.push_legacy(blk(3));
            write_next(blk(3), block_entry(blk(2), c));
            if list.pop_legacy() != Some(blk(2))
                || list.pop_legacy() != Some(blk(3))
                || list.pop_legacy().is_some()
                || list.len != 0
            {
                return TestResult::Fail("central cycle not bounded");
            }
            // Corrupt next link: first pop succeeds, second truncates.
            list.push_legacy(blk(4));
            list.push_legacy(blk(5));
            write_next(blk(4), NonZeroU64::new(0x1008));
            if list.pop_legacy() != Some(blk(4)) || list.pop_legacy().is_some() || list.len != 0 {
                return TestResult::Fail("corrupt central next not truncated");
            }
            // Corrupt chain endpoints leak the incoming chain.
            list.append_chain(NonZeroU64::new(0x1008), block_entry(blk(5), c), 1);
            if list.len != 0 || list.head.is_some() {
                return TestResult::Fail("corrupt append_chain linked");
            }
            // Pending scan: misaligned node rejected without deref;
            // capacity bound rejects past a full frame of candidates.
            let mut scan = ReclaimScan::new();
            let fake = NonNull::new(0x1008usize as *mut FreeBlock).expect("non-null");
            if scan.push_pending(fake, c) {
                return TestResult::Fail("misaligned pending node accepted");
            }
            let capacity = PAGE_SIZE_USIZE / class_size(c);
            for _ in 0..capacity {
                if !scan.push_pending(blk(0), c) {
                    return TestResult::Fail("pending below capacity rejected");
                }
            }
            if scan.push_pending(blk(0), c) {
                return TestResult::Fail("pending past capacity accepted");
            }
        }
        TestResult::Pass
    })();
    for p in blocks.iter().flatten() {
        // SAFETY: allocated above with `layout`, held live since;
        // only word 0 was overwritten as linkage.
        unsafe { dealloc(*p, layout) };
    }
    result
}
kernel_test_in!("memory", smoke_slab_central_corrupt_link_and_cycle);

/// Test: magazine spill to global. Push more than `MAG_SIZE`
/// blocks back into the per-CPU magazine in quick succession;
/// the dealloc path must spill half to the central list and the
/// `mag_miss_count` must advance for the spill event.
fn smoke_slab_magazine_spill_to_global() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = Layout::from_size_align(128, 16).expect("layout");
    let class_idx = class_for(128).expect("class");
    let class = &CLASSES[class_idx];

    // Drain CPU 0's magazine first so we know exactly how many
    // free-side pushes it takes to fill + spill.
    let mut drained: alloc::vec::Vec<NonNull<u8>> = alloc::vec::Vec::new();
    while _test_magazine_top(class_idx, 0) > 0 {
        match alloc(layout) {
            Ok(p) => drained.push(p),
            Err(_) => return TestResult::Fail("drain alloc failed"),
        }
    }

    // Allocate more than MAG_SIZE blocks so freeing them all in
    // a row forces at least one spill.
    let n = MAG_SIZE + 4;
    let mut ptrs: alloc::vec::Vec<NonNull<u8>> = alloc::vec::Vec::with_capacity(n);
    for _ in 0..n {
        match alloc(layout) {
            Ok(p) => ptrs.push(p),
            Err(_) => return TestResult::Fail("alloc failed"),
        }
    }

    let misses_before = class.magazine_counts().1;
    // SAFETY: layout matches the alloc.
    unsafe {
        for p in ptrs {
            dealloc(p, layout);
        }
    }
    let misses_after = class.magazine_counts().1;

    if misses_after <= misses_before {
        return TestResult::Fail("spill didn't bump mag_miss_count");
    }
    // After spill + push, CPU 0's magazine is bounded by MAG_SIZE.
    if _test_magazine_top(class_idx, 0) > MAG_SIZE {
        return TestResult::Fail("magazine top exceeded MAG_SIZE");
    }
    // SAFETY: drained vec entries are matching layout.
    unsafe {
        for p in drained {
            dealloc(p, layout);
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_magazine_spill_to_global);

/// Test: magazine refill from global. After deliberately draining
/// the magazine + flushing some blocks to the central list, the
/// next alloc on an empty magazine must refill from central
/// (not grow a fresh frame) and bump `mag_miss_count` exactly
/// once for the refill event.
fn smoke_slab_magazine_refill_from_global() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = Layout::from_size_align(256, 16).expect("layout");
    let class_idx = class_for(256).expect("class");
    let class = &CLASSES[class_idx];

    // Step 1: produce many blocks so the central list has stock.
    // 32 * 256 B > one page worth (16 blocks/page), so the class
    // grows and the central list accumulates spillover.
    let n_prime = 32;
    let mut prime: alloc::vec::Vec<NonNull<u8>> = alloc::vec::Vec::with_capacity(n_prime);
    for _ in 0..n_prime {
        match alloc(layout) {
            Ok(p) => prime.push(p),
            Err(_) => return TestResult::Fail("prime alloc failed"),
        }
    }
    // SAFETY: same layout.
    unsafe {
        for p in prime {
            dealloc(p, layout);
        }
    }

    // Step 2: drain the magazine so the next alloc forces a refill.
    let mut drained: alloc::vec::Vec<NonNull<u8>> = alloc::vec::Vec::new();
    while _test_magazine_top(class_idx, 0) > 0 {
        match alloc(layout) {
            Ok(p) => drained.push(p),
            Err(_) => return TestResult::Fail("drain alloc failed"),
        }
    }

    let grown_before = class.grown.load(Ordering::Relaxed);
    let misses_before = class.magazine_counts().1;

    // Step 3: one alloc on an empty magazine — must refill.
    let p = match alloc(layout) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("refill alloc failed"),
    };

    let grown_after = class.grown.load(Ordering::Relaxed);
    let misses_after = class.magazine_counts().1;

    if grown_after != grown_before {
        return TestResult::Fail("refill grew a fresh frame instead of using central stock");
    }
    if misses_after != misses_before + 1 {
        return TestResult::Fail("refill should bump mag_miss_count exactly once");
    }

    // SAFETY: matching layout.
    unsafe {
        dealloc(p, layout);
        for q in drained {
            dealloc(q, layout);
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_magazine_refill_from_global);

/// Test: hit-rate counters advance under steady-state churn. With
/// the magazine warm, ≥ `MAG_SIZE` consecutive alloc/free pairs of
/// the same class should produce zero new misses and many hits.
/// Also confirms `magazine_stats()` aggregates across classes.
fn smoke_slab_magazine_stats_counters() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = Layout::from_size_align(32, 16).expect("layout");
    let class_idx = class_for(32).expect("class");
    let class = &CLASSES[class_idx];

    // Warm the magazine: one round-trip ensures CPU 0's magazine
    // has stock so the steady-state loop never misses.
    let warm = match alloc(layout) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("warm alloc failed"),
    };
    // SAFETY: matching layout.
    unsafe { dealloc(warm, layout) };

    let (hits_before, misses_before) = class.magazine_counts();
    let agg_before = magazine_stats();

    // Steady-state loop: alloc + free in lockstep so the magazine
    // top oscillates between K and K+1; every operation should
    // be a magazine hit.
    let iters = 256;
    for _ in 0..iters {
        let p = match alloc(layout) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("hot alloc failed"),
        };
        // SAFETY: matching layout.
        unsafe { dealloc(p, layout) };
    }

    let (hits_after, misses_after) = class.magazine_counts();
    let agg_after = magazine_stats();

    let hits_delta = hits_after - hits_before;
    let misses_delta = misses_after - misses_before;
    if hits_delta < (iters as u64) * 2 {
        // 2 hits per iteration (alloc + free) when steady.
        return TestResult::Fail("hit-count didn't track steady-state churn");
    }
    if misses_delta != 0 {
        return TestResult::Fail("steady-state churn produced unexpected misses");
    }
    // Aggregate must monotonically advance and reflect the delta.
    if agg_after.mag_hit_count < agg_before.mag_hit_count + hits_delta {
        return TestResult::Fail("magazine_stats() didn't aggregate per-class hits");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_magazine_stats_counters);

/// Test: grow-path magazine invariant under repeated grow events. A
/// tight alloc/free hammer that keeps forcing the slow (grow / spill)
/// paths must never drive a magazine `top` past `MAG_SIZE`, and every
/// returned pointer must be distinct + correctly aligned while live.
///
/// This asserts the single-thread invariant the SMP corruption bug
/// violated: the grow path (`alloc_class` SLOW PATH 2) used to hold a
/// `&mut MagazineInner` across `alloc_frame()` — a call that can
/// re-enter the slab on the same CPU — and then push into the
/// magazine assuming `top` was unchanged, which under load ran `top`
/// off the end of the 16-slot stack (`index out of bounds: len is 16
/// but index is 16`). Only SMP + heavy service load reproduces the
/// reentrancy in the field; here we at least pin the invariant that
/// no path leaves `top > MAG_SIZE` and no live block aliases another.
fn smoke_slab_grow_path_top_bounded() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = Layout::from_size_align(64, 16).expect("layout");
    let class_idx = class_for(64).expect("class");

    // Hold a large batch live so the class is repeatedly forced to
    // grow fresh frames (magazine + central both drained), exercising
    // SLOW PATH 2 many times over. 512 * 64 B spans dozens of frames.
    let n = 512usize;
    let mut live: alloc::vec::Vec<NonNull<u8>> = alloc::vec::Vec::with_capacity(n);
    for _ in 0..n {
        match alloc(layout) {
            Ok(p) => live.push(p),
            Err(_) => {
                // Clean up whatever we did get before bailing.
                // SAFETY: matching layout.
                unsafe {
                    for q in live.drain(..) {
                        dealloc(q, layout);
                    }
                }
                return TestResult::Fail("grow-hammer alloc failed");
            }
        }
        // Invariant: no per-CPU magazine slot for this class may ever
        // exceed MAG_SIZE. `_test_magazine_top` reads the raw `top`.
        if _test_magazine_top(class_idx, 0) > MAG_SIZE {
            return TestResult::Fail("magazine top exceeded MAG_SIZE during grow hammer");
        }
    }

    // Distinctness: no two live blocks alias. O(n^2) but n is small
    // and this is a smoke, not a hot path. Aliasing would mean the
    // grow path handed the same block out twice (the corruption
    // signature).
    for i in 0..live.len() {
        for j in (i + 1)..live.len() {
            if live[i].as_ptr() == live[j].as_ptr() {
                return TestResult::Fail("grow path returned an aliased block");
            }
        }
    }

    // Free everything, re-checking the bound as the spill path runs.
    // SAFETY: matching layout for every entry.
    unsafe {
        for p in live.drain(..) {
            dealloc(p, layout);
            if _test_magazine_top(class_idx, 0) > MAG_SIZE {
                return TestResult::Fail("magazine top exceeded MAG_SIZE during free hammer");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_grow_path_top_bounded);

/// Test: free-block canary lifecycle. A handed-out block's canary
/// word (offset 8) is zero; freeing arms it (`addr ^ SALT`); an
/// immediate re-alloc (LIFO magazine top) returns the same block with
/// the word cleared again. This is the observable half of the canary
/// protocol — the panic halves (double free, write-after-free) can't
/// be asserted in-kernel without dying, so we pin the arm/disarm
/// transitions they key on.
fn smoke_slab_free_block_canary_lifecycle() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = Layout::from_size_align(64, 16).expect("layout");

    let p = match alloc(layout) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("alloc failed"),
    };
    let word = |ptr: NonNull<u8>| -> u64 {
        // SAFETY: every slab block is ≥ MIN_BLOCK = 16 bytes; reading
        // word 1 of a block this test controls is in bounds.
        unsafe { ptr.as_ptr().cast::<u64>().add(1).read() }
    };
    let canary = (p.as_ptr() as u64) ^ FREE_CANARY_SALT;
    if word(p) != 0 {
        return TestResult::Fail("handed-out block's canary word not cleared");
    }
    // Simulate an owner that scribbles the canary slot, then frees —
    // the free must overwrite the owner bytes with the armed canary.
    // SAFETY: we own the block; writing inside its 64 bytes is fine.
    unsafe { p.as_ptr().cast::<u64>().add(1).write(0xDEAD_BEEF) };
    // SAFETY: matching layout.
    unsafe { dealloc(p, layout) };
    if word(p) != canary {
        return TestResult::Fail("freed block's canary not armed");
    }
    // LIFO: the next alloc of this class pops the same block.
    let q = match alloc(layout) {
        Ok(q) => q,
        Err(_) => return TestResult::Fail("re-alloc failed"),
    };
    if q.as_ptr() != p.as_ptr() {
        // Another slot won the LIFO race (shouldn't happen in the
        // single-threaded harness, but don't fail spuriously) — just
        // clean up.
        // SAFETY: matching layout.
        unsafe { dealloc(q, layout) };
        return TestResult::Pass;
    }
    if word(q) != 0 {
        return TestResult::Fail("re-allocated block's canary not cleared");
    }
    // SAFETY: matching layout.
    unsafe { dealloc(q, layout) };
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_free_block_canary_lifecycle);

/// Test: the atomic magazine paths mask IRQs for their critical
/// section and restore the caller's IRQ state, and they follow the
/// same canary protocol as the sleepable paths (disarm on pop, arm
/// on push).
fn smoke_slab_atomic_paths_masked_and_canaried() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = Layout::from_size_align(128, 16).expect("layout");
    let irq_before = crate::context::irqs_enabled();

    // Warm the magazine so the atomic pop has stock.
    let warm = match alloc(layout) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("warm alloc failed"),
    };
    // SAFETY: matching layout.
    unsafe { dealloc(warm, layout) };

    let p = match try_alloc_atomic(layout) {
        Some(p) => p,
        None => return TestResult::Fail("atomic alloc missed a warm magazine"),
    };
    if crate::context::irqs_enabled() != irq_before {
        return TestResult::Fail("try_alloc_atomic changed the caller's IRQ state");
    }
    let word = |ptr: NonNull<u8>| -> u64 {
        // SAFETY: block is ≥ MIN_BLOCK bytes and controlled by this test.
        unsafe { ptr.as_ptr().cast::<u64>().add(1).read() }
    };
    if word(p) != 0 {
        return TestResult::Fail("atomic pop left the canary armed");
    }
    // SAFETY: matching layout, block just came from try_alloc_atomic.
    if unsafe { try_dealloc_atomic(p, layout) }.is_err() {
        return TestResult::Fail("atomic dealloc rejected a non-full magazine");
    }
    if crate::context::irqs_enabled() != irq_before {
        return TestResult::Fail("try_dealloc_atomic changed the caller's IRQ state");
    }
    if word(p) != (p.as_ptr() as u64) ^ FREE_CANARY_SALT {
        return TestResult::Fail("atomic push didn't arm the canary");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_atomic_paths_masked_and_canaried);

/// GFP_ATOMIC whole-path smoke: refill reserves in sleepable context,
/// then under a held spinlock allocate small (shared), large (shared
/// reserve), and via the GFP API; exhaustion of an oversized atomic
/// request is a fallible `None`, never a panic/hang; freeing under
/// the lock parks/defers without blocking; refill restores floors.
fn smoke_gfp_atomic_reserves_under_spinlock() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    refill_atomic_reserve();
    let (large_before, _) = atomic_reserve_stats();
    if large_before == 0 {
        return TestResult::Fail("large atomic reserve did not refill");
    }
    let small = Layout::from_size_align(64, 8).expect("layout");
    let large = Layout::from_size_align(8192, 8).expect("layout");
    // Beyond the largest buddy block: nothing may serve it atomically.
    let huge = Layout::from_size_align((PAGE_SIZE_USIZE << MAX_ORDER) + 1, 8).expect("layout");
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    let (a, b, c, d) = {
        let _guard = lock.lock();
        (
            alloc_gfp(small, crate::context::Gfp::ATOMIC),
            alloc_shared_gfp(large, crate::context::Gfp::ATOMIC),
            // No flags spelled: the held spinlock alone must route
            // this onto the atomic path (backstop, no silent blocking).
            alloc(small),
            alloc_gfp(huge, crate::context::Gfp::ATOMIC),
        )
    };
    if d.is_ok() {
        return TestResult::Fail("oversized atomic alloc was not fallible");
    }
    let (Ok(a), Ok(b), Ok(c)) = (a, b, c) else {
        return TestResult::Fail("atomic reserve missed under spinlock");
    };
    // Free under the lock: small parks in the magazine, large parks
    // back into the reserve (or defers, counted by the heap ring).
    {
        let _guard = lock.lock();
        // SAFETY: matching layouts, freed exactly once.
        unsafe {
            let _ = try_dealloc_atomic(a, small);
            let _ = try_dealloc_atomic(c, small);
            let _ = try_dealloc_atomic(b, large);
        }
    }
    refill_atomic_reserve();
    let (large_after, central) = atomic_reserve_stats();
    if large_after < large_before {
        return TestResult::Fail("large reserve did not refill after atomic use");
    }
    if central.contains(&0) {
        return TestResult::Fail("a size class has no central atomic reserve");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_gfp_atomic_reserves_under_spinlock);

/// Before the scheduler runs nothing refills the atomic reserves, so a lock
/// holder must get fresh pages, as Linux `GFP_ATOMIC` does: many more small
/// blocks than a magazine and the central list hold, and more large ones than
/// are parked. Regression: an initcall that filled a table under its lock
/// panicked the boot with free memory left.
fn smoke_atomic_alloc_outlasts_the_reserves() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const SMALL: usize = 300;
    const LARGE: usize = 8;
    let small = Layout::from_size_align(32, 8).expect("layout");
    let large = Layout::from_size_align(10_240, 8).expect("layout");
    let mut smalls = [None; SMALL];
    let mut larges = [None; LARGE];
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    {
        let _guard = lock.lock();
        for slot in &mut smalls {
            *slot = alloc_shared(small).ok();
        }
        for slot in &mut larges {
            *slot = alloc_shared(large).ok();
        }
    }
    let served = smalls.iter().all(Option::is_some) && larges.iter().all(Option::is_some);
    for &p in smalls.iter().flatten() {
        // SAFETY: matching layout, freed once.
        unsafe { dealloc_shared(p, small) };
    }
    for &p in larges.iter().flatten() {
        // SAFETY: matching layout, freed once.
        unsafe { dealloc_shared(p, large) };
    }
    if served {
        TestResult::Pass
    } else {
        TestResult::Fail("an allocation under a lock failed with free memory left")
    }
}
kernel_test_in!("memory", smoke_atomic_alloc_outlasts_the_reserves);

/// Direct reclaim under a spinlock must defer, not run: domain
/// reclaim unmaps pages under `pt_lock`, so reclaim entered holding
/// a lock can deadlock against itself. The gate returns 0, counts
/// the deferral, and publishes background reclaim instead.
fn smoke_direct_reclaim_defers_under_spinlock() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    let before = direct_reclaim_deferred();
    let freed = {
        let _guard = lock.lock();
        reclaim_empty_frames_to_buddy(64)
    };
    if freed != 0 {
        return TestResult::Fail("direct reclaim ran inline under a spinlock");
    }
    if direct_reclaim_deferred() <= before {
        return TestResult::Fail("gated direct reclaim was not counted as deferred");
    }
    // In IRQ context the gate must defer too, lock or no lock.
    let before = direct_reclaim_deferred();
    narf_lib::context::enter_irq();
    let freed = reclaim_empty_frames_to_buddy(64);
    narf_lib::context::exit_irq();
    if freed != 0 || direct_reclaim_deferred() <= before {
        return TestResult::Fail("direct reclaim ran inline in IRQ context");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_direct_reclaim_defers_under_spinlock);

/// Stress: multi-class alloc/free churn asserting the no-double-issue
/// invariants. Every live block carries an ownership tag (its own
/// address ⊕ salt) in word 0; if the slab ever hands one block to two
/// owners, the second owner's tag write clobbers the first owner's,
/// and the first owner's free-side verification fails loudly. The
/// churn is sized to force every slow path — grow (fresh frames),
/// spill (magazine → central), refill (central → magazine) — many
/// times over, with the buddy's free-list overlap validator run
/// periodically ("no frame in two free lists"). In a single-task
/// harness this exercises the full path mix; under an SMP boot the
/// same invariants are enforced at every alloc/free by the always-on
/// canary checks, which is where the cross-CPU protection lives.
fn smoke_slab_churn_no_double_issue() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const TAG_SALT: u64 = 0xA5A5_5A5A_C3C3_3C3C;
    const SIZES: [usize; 4] = [16, 64, 256, 512];
    const ROUNDS: usize = 4096;
    const LIVE_CAP: usize = 1024;

    let mut rng: u64 = 0x1234_5678_9abc_def0;
    let mut lcg = move || {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        rng
    };
    let mut live: alloc::vec::Vec<(NonNull<u8>, usize)> = alloc::vec::Vec::with_capacity(LIVE_CAP);

    let free_one = |(p, sz): (NonNull<u8>, usize)| -> Result<(), &'static str> {
        // SAFETY: word 0 of a live block we own.
        let got = unsafe { p.as_ptr().cast::<u64>().read() };
        if got != (p.as_ptr() as u64) ^ TAG_SALT {
            return Err("live block's ownership tag clobbered — block issued to two owners");
        }
        let layout = Layout::from_size_align(sz, 16).expect("layout");
        // SAFETY: `p` came from `alloc` with this layout.
        unsafe { dealloc(p, layout) };
        Ok(())
    };

    for round in 0..ROUNDS {
        let r = lcg();
        let sz = SIZES[(r >> 33) as usize % SIZES.len()];
        let do_alloc = (r >> 62) & 1 == 0;
        if (do_alloc && live.len() < LIVE_CAP) || live.len() < 8 {
            let layout = Layout::from_size_align(sz, 16).expect("layout");
            let p = match alloc(layout) {
                Ok(p) => p,
                Err(_) => return TestResult::Fail("churn alloc failed"),
            };
            // SAFETY: word 0 of a block we just got handed.
            unsafe {
                p.as_ptr()
                    .cast::<u64>()
                    .write((p.as_ptr() as u64) ^ TAG_SALT)
            };
            live.push((p, sz));
        } else {
            let idx = (r >> 8) as usize % live.len();
            if let Err(msg) = free_one(live.swap_remove(idx)) {
                return TestResult::Fail(msg);
            }
        }
        if round % 512 == 0 {
            // Buddy invariant: no frame covered by two free blocks.
            if crate::frame::validate_no_overlap().is_err() {
                return TestResult::Fail("buddy free lists overlap during churn");
            }
            // Magazine invariant: `top` never exceeds the fixed stack.
            let cpu = current_cpu();
            for cls in 0..N_CLASSES {
                if _test_magazine_top(cls, cpu) > MAG_SIZE {
                    return TestResult::Fail("magazine top exceeded MAG_SIZE during churn");
                }
            }
        }
    }
    // Drain: every surviving block must still carry its own tag.
    while let Some(entry) = live.pop() {
        if let Err(msg) = free_one(entry) {
            return TestResult::Fail(msg);
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_churn_no_double_issue);

/// Test: a LIVE owner writing the value `block_addr ^ FREE_CANARY_SALT`
/// into its own block's bytes 8..16 must not be misread as a double
/// free when the block is later freed, and must not corrupt the pool.
///
/// This is not a hypothetical 2⁻⁶⁴ coincidence: the canary checkers
/// used to materialize exactly that value in a register while HANDING
/// THE BLOCK OUT (`canary_on_alloc`'s expected-value compare), and
/// rustc is free to fill an enum's padding lanes from whatever a
/// scratch register last held when a `Clone` writes the full element
/// by value. `poll_scan`'s clone of a `[None]` poll-file vec did
/// precisely that — `Option<(TcbArc<dyn FileOps>, u64)>::None` defines
/// only the niche pointer, so bytes 8..23 of the element store came
/// from leftovers of the allocation that had JUST checked this very
/// block's canary. Result: a spurious kernel panic
/// ("slab: double free of block ... class 32 B") on the pure-timeout
/// poll path, dependent purely on register allocation — an entire
/// musl-demo run lived or died on the layout lottery.
///
/// The fix is two layers: the checkers no longer materialize the
/// canary value while a block is live (XOR-domain compares via
/// `black_box`, byte-wise arming) — starving the laundering channel —
/// and a canary match on free is only treated as a double free when
/// the block is CONFIRMED to still sit on a magazine or the central
/// list (`double_free_confirmed`). This test simulates the laundering
/// directly — write the canary value as the owner, free, realloc —
/// which exercises the confirm layer and therefore stays red/green
/// independent of codegen luck.
fn smoke_slab_owner_written_canary_value_is_not_double_free() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // 24 bytes → the 32 B class, the same shape as the poll-file vec
    // buffer that hit this in the wild.
    let layout = Layout::from_size_align(24, 8).expect("layout");
    for _ in 0..64 {
        let p = match alloc(layout) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("alloc failed"),
        };
        // The owner legitimately writes ITS OWN block's would-be canary
        // value into bytes 8..16 — exactly what the None-padding copy
        // did. The block is live, so this must be treated as data.
        // SAFETY: `p` is our live 24-byte allocation; writing its
        // bytes 0..24 is the owner's right.
        unsafe {
            let w = p.as_ptr().cast::<u64>();
            w.write(0);
            w.add(1).write((p.as_ptr() as u64) ^ FREE_CANARY_SALT);
            w.add(2).write(0x7);
        }
        // Pre-fix: this free PANICKED the kernel with a spurious
        // "double free of block ... — already on a free list".
        // SAFETY: matching layout.
        unsafe { dealloc(p, layout) };
        // The block must come back usable.
        let q = match alloc(layout) {
            Ok(q) => q,
            Err(_) => return TestResult::Fail("realloc failed"),
        };
        // SAFETY: matching layout.
        unsafe { dealloc(q, layout) };
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_slab_owner_written_canary_value_is_not_double_free
);

/// Slab detachment is page-denominated and releases the class lock before the
/// buddy/cgroup path: grow a class, detach exactly one frame, prove the lock is
/// available, and only then free the detached frame.
///
/// Determinism (#898): `detach_class_frames_keeping` is best-effort by contract — a
/// persistent per-class scan cursor plus the `SLAB_RECLAIM_SCAN_BLOCKS`
/// latency bound mean a single call may legitimately return 0 when boot
/// history left an un-completable candidate ahead of this scenario's frames,
/// and every production caller tolerates that short return. Asserting
/// exactly-one on one call is therefore only sound on a class state the
/// scenario controls, so this smoke first parks the class's central list
/// (free queue AND scan cursor) under its lock and drains the current CPU's
/// magazine into live holdings. The scenario then runs against a fresh
/// central list (see `slab_detaches_before_free_scenario`), and the parked
/// list is restored afterwards with the scenario's leftover free blocks
/// merged behind it — no free block is lost or duplicated.
fn smoke_slab_shrinker_detaches_before_free() -> narf_kernel_test::TestResult {
    use core::alloc::Layout;
    use narf_kernel_test::TestResult;
    // Class 6 (1024 B → 4 blocks/frame) is large enough to force central-list
    // residency yet less trafficked than the 16 B / page-size classes.
    let c = 6usize;
    let block_size = class_size(c);
    let layout = match Layout::from_size_align(block_size, 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad layout"),
    };

    // Park the class's central list. The parked blocks stay exactly as
    // they were — frames never freed, canaries still armed — they are
    // simply unreachable while parked, under the same single-threaded
    // harness quiescence the sibling magazine smokes already assume.
    let mut parked = {
        let mut guard = CLASSES[c].head.lock();
        core::mem::replace(&mut *guard, CentralList::new_for_class(c))
    };

    // Drain the current CPU's magazine into live holdings, so no stale
    // block can be handed to the scenario and later sit at the head of
    // its central list with its frame's siblings elsewhere. Bounded by
    // MAG_SIZE: while `top > 0` an alloc can only pop the magazine.
    // The drained blocks are freed last, after the restore.
    let cpu = current_cpu();
    let mut drained: [Option<NonNull<u8>>; MAG_SIZE] = [None; MAG_SIZE];
    let mut drained_len = 0usize;
    let mut drain_failed = false;
    while _test_magazine_top(c, cpu) > 0 {
        if drained_len >= MAG_SIZE {
            drain_failed = true;
            break;
        }
        match alloc(layout) {
            Ok(p) => {
                drained[drained_len] = Some(p);
                drained_len += 1;
            }
            Err(_) => {
                drain_failed = true;
                break;
            }
        }
    }

    let result = if drain_failed {
        TestResult::Fail("magazine drain alloc failed")
    } else {
        slab_detaches_before_free_scenario(c, layout)
    };

    // Restore. First return any candidate blocks the scenario's scan is
    // still holding to its queue — the same re-queue `detach_class_frames_keeping`
    // performs when a snapshot drains — then merge the scenario's
    // leftover queue behind the parked queue and put the parked list
    // back. The parked scan cursor and its `remaining` snapshot count
    // are untouched: appended blocks join behind a snapshot exactly as
    // ordinary frees do, so a parked candidate resumes against the same
    // finite snapshot it had before the scenario ran.
    let mut current = {
        let mut guard = CLASSES[c].head.lock();
        core::mem::replace(&mut *guard, CentralList::new_for_class(c))
    };
    if current.scan.active {
        let head = current.scan.pending_head;
        let tail = current.scan.pending_tail;
        let count = current.scan.pending_count;
        current.scan.clear();
        // SAFETY: the scan exclusively owns this chain; every node is a
        // free scenario block being returned to the queue.
        unsafe { current.append_chain(head, tail, count) };
    }
    // SAFETY: `current`'s chain is a valid class-`c` free-block chain,
    // exclusively owned here; appending preserves each block once.
    unsafe { parked.append_chain(current.head, current.tail, current.len) };
    // SAFETY: scenario frames were freshly grown while the old central lists
    // were parked. Their frame memberships are disjoint and the class is quiet.
    unsafe { parked.frames.append(&mut current.frames) };
    {
        let mut guard = CLASSES[c].head.lock();
        *guard = parked;
    }

    // Only now free the drained magazine blocks: they re-enter the class
    // through the ordinary paths, on top of the restored state.
    for p in drained.iter().flatten() {
        // SAFETY: allocated above with `layout` and held live since.
        unsafe { dealloc(*p, layout) };
    }
    result
}

/// The detach-before-free scenario, run by
/// `smoke_slab_shrinker_detaches_before_free` on class state it
/// controls: the central list is empty with an inactive scan and the
/// current CPU's magazine is empty. Under that precondition the 128
/// allocations grow fresh frames in order (each frame's four blocks are
/// handed out consecutively) and the 128 frees spill onto the central
/// list in the same order — all but the magazine's final 16 — so the
/// queue head is a scenario frame whose siblings sit adjacent behind
/// it. The single measured detach must complete exactly that frame,
/// four pops into a 2,048-pop budget; `detached == 0` is unreachable
/// unless the detach path itself is broken, which is the assertion's
/// point.
fn slab_detaches_before_free_scenario(
    c: usize,
    layout: core::alloc::Layout,
) -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let block_size = class_size(c);
    let n_blocks = PAGE_SIZE_USIZE / block_size;
    const M: usize = 128;
    let mut ptrs: [Option<NonNull<u8>>; M] = [None; M];
    for slot in ptrs.iter_mut() {
        match alloc(layout) {
            Ok(p) => *slot = Some(p),
            Err(_) => {
                // Free what we got and bail rather than leak.
                for q in ptrs.iter().flatten() {
                    // SAFETY: allocated just above with `layout`.
                    unsafe { dealloc(*q, layout) };
                }
                return TestResult::Skip("frame allocator drained");
            }
        }
    }
    // Free everything so the class's blocks spill onto the central free list.
    for p in ptrs.iter().flatten() {
        // SAFETY: allocated above with `layout`.
        unsafe { dealloc(*p, layout) };
    }

    let mut detached_frames = [0usize; 1];
    // Detach and sample `grown` on both sides inside ONE class-lock critical
    // section. Every `grown` write (grow's publish, a detach's decrement) is
    // made under this lock, so the delta is exactly this detach's. Sampling
    // across separate lock acquisitions was racy (#898): the frees above
    // leave the class well past `min_empty_frames`, which arms the executor's
    // `drain_over_watermark`, and another CPU's maintenance tick could detach
    // more of the scenario's empty frames between the two samples, folding
    // its pages into the delta. Reading `grown_after` only after
    // `free_detached_slab_frames` also let a re-entrant allocation in the
    // buddy/cgroup free path move it.
    let (detached, grown_delta) = {
        let mut g = CLASSES[c].head.lock();
        let grown_before = CLASSES[c].grown.load(Ordering::Relaxed);
        // SAFETY: `c < N_CLASSES`; `g` is class `c`'s held lock and the central
        // list holds only class `c`'s blocks. The lock is released below before
        // the initialized detached prefix is returned exactly once.
        let detached =
            unsafe { detach_class_frames_locked(None, c, &mut g, 1, &mut detached_frames, 0) };
        let grown_after = CLASSES[c].grown.load(Ordering::Relaxed);
        drop(g);
        (detached, grown_before.saturating_sub(grown_after))
    };
    if detached != 1 {
        return TestResult::Fail("one-page detach budget did not reclaim exactly one page");
    }
    // Acquiring the same class lock before returning the frame proves the
    // detachment transaction ended before buddy/cgroup callbacks can run.
    let class_guard = CLASSES[c].head.lock();
    drop(class_guard);
    // SAFETY: the single initialized entry was detached above and has not yet
    // been freed.
    unsafe { free_detached_slab_frames(&detached_frames[..detached]) };
    if grown_delta != n_blocks {
        return TestResult::Fail("one reclaimed page used object rather than page accounting");
    }
    // The allocator must still hand out and take back a block cleanly.
    match alloc(layout) {
        Ok(p) => {
            // SAFETY: just allocated with `layout`.
            unsafe { dealloc(p, layout) };
        }
        Err(_) => return TestResult::Fail("alloc failed after reclaim"),
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_shrinker_detaches_before_free);

/// Page-size class (`n_blocks == 1`) cursor path. Every free block is a whole
/// free frame, so each queue pop immediately completes a candidate. This is the
/// regression guard for the kswapd livelock: the old path re-sorted the ENTIRE
/// central list `O(n log n)` on every reclaim call, so draining a large
/// page-size class (the CachyOS greeter hoarded ~240 MiB of 4 KiB blocks) was
/// `O(n²/limit)` and wedged forward progress. Assert a bounded detach returns
/// exactly `limit` distinct, page-aligned frames and decrements `grown` +
/// `central_free` by that many.
fn smoke_slab_pagesize_detach_fast_path() -> narf_kernel_test::TestResult {
    use core::alloc::Layout;
    use narf_kernel_test::TestResult;
    // The largest class is the page-size class (block_size == PAGE_SIZE).
    let c = N_CLASSES - 1;
    let block_size = class_size(c);
    if PAGE_SIZE_USIZE / block_size != 1 {
        return TestResult::Skip("largest class is not page-size (n_blocks != 1)");
    }
    let layout = match Layout::from_size_align(block_size, 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad layout"),
    };
    // Alloc then free enough page-size blocks that a batch is guaranteed to
    // reach the central list (per-CPU magazines cache only a bounded prefix).
    const M: usize = 64;
    let mut ptrs: [Option<NonNull<u8>>; M] = [None; M];
    for slot in ptrs.iter_mut() {
        match alloc(layout) {
            Ok(p) => *slot = Some(p),
            Err(_) => {
                for q in ptrs.iter().flatten() {
                    // SAFETY: allocated just above with `layout`.
                    unsafe { dealloc(*q, layout) };
                }
                return TestResult::Skip("frame allocator drained");
            }
        }
    }
    for p in ptrs.iter().flatten() {
        // SAFETY: allocated above with `layout`.
        unsafe { dealloc(*p, layout) };
    }

    const BATCH: usize = 4;
    let mut frames = [0usize; BATCH];
    // Sample `grown`/`central_free`, check the batch is available, and detach
    // in ONE class-lock critical section: every write to either counter is
    // made under this lock, so the deltas are exactly this detach's. Sampled
    // across separate lock acquisitions (#898), another CPU's
    // `drain_over_watermark` tick could detach more of this class's empty
    // frames in between and fold them into the deltas.
    let (detached, grown_delta, central_delta) = {
        let mut g = CLASSES[c].head.lock();
        let grown_before = CLASSES[c].grown.load(Ordering::Relaxed);
        let central_before = CLASSES[c].central_free.load(Ordering::Relaxed);
        if central_before < BATCH {
            drop(g);
            return TestResult::Skip("fewer page-size blocks on the central list than the batch");
        }
        // SAFETY: `c < N_CLASSES`; `g` is class `c`'s held lock and the central
        // list holds only class `c`'s blocks. The lock is released below before
        // the initialized detached prefix is returned exactly once.
        let detached =
            unsafe { detach_class_frames_locked(None, c, &mut g, BATCH, &mut frames, 0) };
        let grown_after = CLASSES[c].grown.load(Ordering::Relaxed);
        let central_after = CLASSES[c].central_free.load(Ordering::Relaxed);
        drop(g);
        (
            detached,
            grown_before.saturating_sub(grown_after),
            central_before.saturating_sub(central_after),
        )
    };
    if detached != BATCH {
        return TestResult::Fail("page-size fast-path detach did not return the full batch");
    }
    for i in 0..detached {
        if frames[i] & (PAGE_SIZE_USIZE - 1) != 0 {
            // SAFETY: initialized prefix; free before bailing.
            unsafe { free_detached_slab_frames(&frames[..detached]) };
            return TestResult::Fail("detached frame not page-aligned");
        }
        for j in (i + 1)..detached {
            if frames[i] == frames[j] {
                // SAFETY: as above.
                unsafe { free_detached_slab_frames(&frames[..detached]) };
                return TestResult::Fail("page-size detach returned a duplicate frame");
            }
        }
    }
    // SAFETY: exactly the initialized detached prefix, returned once.
    unsafe { free_detached_slab_frames(&frames[..detached]) };
    if grown_delta != detached {
        return TestResult::Fail("grown not decremented by detached count");
    }
    if central_delta != detached {
        return TestResult::Fail("central_free not decremented by detached count");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_pagesize_detach_fast_path);

/// A two-page scan must make progress in both the 4 KiB and 2 KiB classes,
/// rather than spending the whole target on the smallest-object class.
///
/// Determinism (#2668): the same state-dependence as #898 — `detach_class_frames_keeping`
/// is best-effort by contract (persistent per-class scan cursor plus the
/// `SLAB_RECLAIM_SCAN_BLOCKS` latency bound), so one `slab_shrink(2)` call may
/// legitimately free both pages from other classes when boot history left an
/// un-completable candidate ahead of this scenario's frames, and every
/// production caller tolerates that short return. Asserting exact per-class
/// progress is therefore only sound on class state the scenario controls, so
/// this smoke first parks both classes' central lists (free queue AND scan
/// cursor) under their locks and drains the current CPU's magazines into live
/// holdings — the #900 pattern, extended to two classes. The scenario then
/// runs against fresh central lists (see
/// `slab_shrinker_mixed_class_progress_scenario`), and the parked lists are
/// restored afterwards with the scenario's leftover free blocks merged behind
/// them — no free block is lost or duplicated. All three pins survive verbatim.
fn smoke_slab_shrinker_mixed_class_progress() -> narf_kernel_test::TestResult {
    use core::alloc::Layout;
    use narf_kernel_test::TestResult;

    const SMALLER: usize = 7; // 2 KiB, two blocks per frame.
    const PAGE_CLASS: usize = 8; // 4 KiB, one block per frame.
    let smaller_layout = match Layout::from_size_align(class_size(SMALLER), 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad 2 KiB layout"),
    };
    let page_layout = match Layout::from_size_align(class_size(PAGE_CLASS), 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad 4 KiB layout"),
    };

    // Park both classes' central lists, one lock at a time — never hold two
    // class locks at once. The parked blocks stay exactly as they were —
    // frames never freed, canaries still armed — they are simply unreachable
    // while parked, under the same single-threaded harness quiescence the
    // sibling magazine smokes already assume.
    let parked_smaller = {
        let mut guard = CLASSES[SMALLER].head.lock();
        core::mem::replace(&mut *guard, CentralList::new_for_class(SMALLER))
    };
    let parked_page = {
        let mut guard = CLASSES[PAGE_CLASS].head.lock();
        core::mem::replace(&mut *guard, CentralList::new_for_class(PAGE_CLASS))
    };

    // Drain the current CPU's magazines into live holdings, so no stale
    // block can be handed to the scenario and later sit at the head of
    // its central list with its frame's siblings elsewhere. Bounded by
    // MAG_SIZE per class: while `top > 0` an alloc can only pop the magazine.
    // The drained blocks are freed last, after the restore.
    let cpu = current_cpu();
    let mut drained_smaller: [Option<NonNull<u8>>; MAG_SIZE] = [None; MAG_SIZE];
    let mut drained_smaller_len = 0usize;
    let mut drained_page: [Option<NonNull<u8>>; MAG_SIZE] = [None; MAG_SIZE];
    let mut drained_page_len = 0usize;
    let mut drain_failed = false;
    while _test_magazine_top(SMALLER, cpu) > 0 {
        if drained_smaller_len >= MAG_SIZE {
            drain_failed = true;
            break;
        }
        match alloc(smaller_layout) {
            Ok(p) => {
                drained_smaller[drained_smaller_len] = Some(p);
                drained_smaller_len += 1;
            }
            Err(_) => {
                drain_failed = true;
                break;
            }
        }
    }
    while !drain_failed && _test_magazine_top(PAGE_CLASS, cpu) > 0 {
        if drained_page_len >= MAG_SIZE {
            drain_failed = true;
            break;
        }
        match alloc(page_layout) {
            Ok(p) => {
                drained_page[drained_page_len] = Some(p);
                drained_page_len += 1;
            }
            Err(_) => {
                drain_failed = true;
                break;
            }
        }
    }

    let result = if drain_failed {
        TestResult::Fail("magazine drain alloc failed")
    } else {
        slab_shrinker_mixed_class_progress_scenario(smaller_layout, page_layout)
    };

    // Restore both classes, one lock at a time (see
    // `restore_parked_class_list`).
    restore_parked_class_list(SMALLER, parked_smaller);
    restore_parked_class_list(PAGE_CLASS, parked_page);

    // Only now free the drained magazine blocks: they re-enter the classes
    // through the ordinary paths, on top of the restored state.
    for p in drained_smaller.iter().flatten() {
        // SAFETY: allocated above with `smaller_layout` and held live since.
        unsafe { dealloc(*p, smaller_layout) };
    }
    for p in drained_page.iter().flatten() {
        // SAFETY: allocated above with `page_layout` and held live since.
        unsafe { dealloc(*p, page_layout) };
    }
    result
}

/// Restore a class central list parked by a determinism wrapper (see the #900
/// pattern in `smoke_slab_shrinker_detaches_before_free`): first return any
/// candidate blocks the scenario's scan is still holding to its queue — the
/// same re-queue `detach_class_frames_keeping` performs when a snapshot drains — then
/// merge the scenario's leftover queue behind the parked queue and put the
/// parked list back. The parked scan cursor and its `remaining` snapshot count
/// are untouched: appended blocks join behind a snapshot exactly as ordinary
/// frees do, so a parked candidate resumes against the same finite snapshot it
/// had before the scenario ran.
fn restore_parked_class_list(c: usize, mut parked: CentralList) {
    let mut current = {
        let mut guard = CLASSES[c].head.lock();
        core::mem::replace(&mut *guard, CentralList::new_for_class(c))
    };
    if current.scan.active {
        let head = current.scan.pending_head;
        let tail = current.scan.pending_tail;
        let count = current.scan.pending_count;
        current.scan.clear();
        // SAFETY: the scan exclusively owns this chain; every node is a
        // free scenario block being returned to the queue.
        unsafe { current.append_chain(head, tail, count) };
    }
    // SAFETY: `current`'s chain is a valid class-`c` free-block chain,
    // exclusively owned here; appending preserves each block once.
    unsafe { parked.append_chain(current.head, current.tail, current.len) };
    // SAFETY: scenario frames were freshly grown while the old central lists
    // were parked. Their frame memberships are disjoint and the class is quiet.
    unsafe { parked.frames.append(&mut current.frames) };
    {
        let mut guard = CLASSES[c].head.lock();
        *guard = parked;
    }
}

/// The mixed-class scenario, run by `smoke_slab_shrinker_mixed_class_progress`
/// on class state it controls: both central lists are empty with inactive
/// scans and the current CPU's magazines are empty. Under that precondition
/// the 64 + 64 allocations grow fresh frames in order and the 64 + 64 frees
/// spill onto the fresh central lists in the same order — all but each
/// magazine's final 16 — so each list's head is a scenario frame whose
/// siblings sit adjacent behind it. The single measured `slab_shrink(2)` must
/// therefore take exactly one page from the 4 KiB class and one page (two
/// blocks) from the 2 KiB class; any other distribution is unreachable unless
/// the fair-share scan itself is broken, which is the assertion's point.
/// Each class's share is counted by `slab_shrink_tallied` (see the comment at
/// the measurement for why not by sampling `grown`).
fn slab_shrinker_mixed_class_progress_scenario(
    smaller_layout: core::alloc::Layout,
    page_layout: core::alloc::Layout,
) -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const SMALLER: usize = 7; // 2 KiB, two blocks per frame.
    const PAGE_CLASS: usize = 8; // 4 KiB, one block per frame.
    const M: usize = 64;
    let mut smaller: [Option<NonNull<u8>>; M] = [None; M];
    let mut page: [Option<NonNull<u8>>; M] = [None; M];

    for slot in smaller.iter_mut() {
        match alloc(smaller_layout) {
            Ok(p) => *slot = Some(p),
            Err(_) => {
                for q in smaller.iter().flatten() {
                    // SAFETY: allocated above with `smaller_layout`.
                    unsafe { dealloc(*q, smaller_layout) };
                }
                return TestResult::Skip("frame allocator drained");
            }
        }
    }
    for slot in page.iter_mut() {
        match alloc(page_layout) {
            Ok(p) => *slot = Some(p),
            Err(_) => {
                for q in page.iter().flatten() {
                    // SAFETY: allocated above with `page_layout`.
                    unsafe { dealloc(*q, page_layout) };
                }
                for q in smaller.iter().flatten() {
                    // SAFETY: allocated above with `smaller_layout`.
                    unsafe { dealloc(*q, smaller_layout) };
                }
                return TestResult::Skip("frame allocator drained");
            }
        }
    }
    for q in smaller.iter().flatten() {
        // SAFETY: allocated above with `smaller_layout`.
        unsafe { dealloc(*q, smaller_layout) };
    }
    for q in page.iter().flatten() {
        // SAFETY: allocated above with `page_layout`.
        unsafe { dealloc(*q, page_layout) };
    }

    // Each class's share is read from the shrinker's own per-class tally, not
    // from `grown` sampled around the call: `grown` is shared with every CPU.
    // The 64 + 64 frees above leave both classes far past `min_empty_frames`,
    // so they set `SLAB_WANTS_DRAIN`, and another CPU's maintenance tick
    // (`drain_over_watermark`) may detach more of these classes' empty frames
    // while `slab_shrink` runs; an allocation that grows either class moves it
    // the other way. Either lands between two `grown` samples and is not this
    // call's work. The tally holds this call's detaches and nothing else.
    let mut shed = [0usize; N_CLASSES];
    let freed_pages = slab_shrink_tallied(None, 2, &mut shed);
    if freed_pages != 2 {
        return TestResult::Fail("two-page slab target was not enforced exactly");
    }
    if shed[PAGE_CLASS] != 1 {
        return TestResult::Fail("4 KiB class made no progress");
    }
    // One 2 KiB-class page is two of its blocks.
    if shed[SMALLER] != 1 {
        return TestResult::Fail("fair scan made no 2 KiB-class page progress");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_slab_shrinker_mixed_class_progress);
