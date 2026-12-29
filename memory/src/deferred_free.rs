// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Deferred unmap-and-free queue for kernel VA ranges (Linux's lazy
//! `vfree` purge, `mm/vmalloc.c::__vunmap` + `purge_vmap_area_lazy`).
//!
//! `vfree`, a `KernelStack` drop and `module_text::free` all end in the
//! same place: clear leaves, broadcast a TLB invalidation and wait for
//! every CPU to acknowledge it, then return the frames. None of their
//! callers can promise a context where that wait is safe:
//!
//! * `vfree` is reached from `GlobalAlloc::dealloc` (the slab's large
//!   path), which may run with any kernel lock held, in IRQ context, or
//!   with interrupts masked. A peer that must acknowledge the shootdown
//!   may be spinning on the very lock the freeing CPU holds; the spin
//!   loops service shootdowns, but a peer in a non-servicing wait (a
//!   polled device gate, a framebuffer draw) does not, and the freeing
//!   CPU then waits on a CPU that waits on it.
//! * A kernel stack is dropped from RCU reclaim, from the stack-depot
//!   shrinker, and from task teardown — contexts that hold scheduler
//!   or reclaim locks, and in the worst shape from code still running
//!   on a neighbouring stack of the same task.
//! * Module text is freed on load-failure and unload paths that hold
//!   registry-adjacent state, and its per-page unmap multiplied the
//!   shootdown waits by the image size.
//!
//! So the free paths only enqueue here. Enqueueing allocates nothing
//! (fixed ring), takes one leaf lock that is never held across an
//! unmap, and never waits for another CPU. The unmap itself runs in
//! [`drain`], which the executor's sleep pump calls with no lock held,
//! and which the matching allocators call when the queue backs up or
//! their VA/slot space runs out — so a boot phase with no pump yet, or
//! a churn loop, still makes progress and the sequestered frames/VA
//! stay bounded by [`CAPACITY`] entries.
//!
//! Neither runs where waiting is unsafe: [`drain`] does nothing in an
//! interrupt or with a spinlock held, because the unmap would take the
//! page-table lock and wait for CPUs under whatever the caller holds. A
//! free that finds the ring full there overflows: a `vfree` onto a list
//! linked through the freed memory itself (Linux `vfree_atomic`), a stack
//! into a bit per slot, so there is room for every one. The bound then waits for the next drain
//! from a context that may do the work.
//!
//! Until an entry drains, its VA stays mapped and unreused and its
//! frames stay out of the buddy: a stale translation on any CPU still
//! names memory nobody else owns, which is exactly the property the
//! synchronous shootdown was buying, bought with time instead of a
//! cross-CPU wait. Callers that need the memory *gone* before they
//! proceed (none of the three above do: the module gate, the stack
//! cache and the slab accounting all retire the range logically
//! before freeing it) must call [`drain`] themselves.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::leaf_lock::LeafLock;
use crate::module_text::ModuleImage;

/// Entries the ring holds. Each entry sequesters its frames and VA
/// until drained, so this bounds lazy-free retention: 64 large heap
/// blocks, stacks or module images at most, and the allocators drain
/// well before that under churn (see `drain_if_pending_at_least`).
pub const CAPACITY: usize = 64;

/// Pending count at which an allocator drains before allocating, so
/// VA/frame sequestration stays small even when the pump is starved.
pub const DRAIN_THRESHOLD: usize = 32;

/// One retired kernel VA range awaiting unmap. Constructed only by
/// the owning allocator's free path, which has already retired the
/// range logically (nothing references it any more).
#[derive(Debug)]
pub(crate) enum DeferredFree {
    /// A `vmalloc::valloc` allocation: base VA and requested size.
    Valloc { base: u64, size: usize },
    /// A kernel stack: base VA and mapped length. The slot is
    /// recovered from the base at drain time and only then returned
    /// to the slot map, so a slot is never reused while mapped.
    Kstack { base: u64, len: usize },
    /// A module image, held whole so its alias bookkeeping survives
    /// until the drain restores the linear-map aliases.
    ModuleText(ModuleImage),
}

impl DeferredFree {
    /// Unmap and free now. Drain context only: no lock held that a
    /// shootdown peer could be waiting on.
    fn execute(self) {
        match self {
            DeferredFree::Valloc { base, size } => {
                // SAFETY: enqueued by `vmalloc::vfree` under its
                // contract (matching `valloc` pointer and size), and
                // the VA was not reused while queued.
                unsafe { crate::vmalloc::vfree_now(base, size) }
            }
            DeferredFree::Kstack { base, len } => {
                // SAFETY: enqueued by `KernelStack`'s drop, which
                // retired the only handle; nothing runs on or
                // references the stack.
                unsafe { crate::kstack::free_now(base, len) }
            }
            DeferredFree::ModuleText(image) => {
                // SAFETY: enqueued by `module_text::free` under its
                // contract (no CPU executing from or referencing the
                // image); queueing only delayed the unmap.
                unsafe { crate::module_text::free_now(image) }
            }
        }
    }
}

/// Fixed ring of pending entries. The lock is a leaf: holders only
/// move an entry in or out, never unmap, allocate or wait.
struct Queue {
    slots: [Option<DeferredFree>; CAPACITY],
    head: usize,
    len: usize,
}

impl Queue {
    const fn new() -> Self {
        Self {
            slots: [const { None }; CAPACITY],
            head: 0,
            len: 0,
        }
    }

    fn push(&mut self, entry: DeferredFree) -> Result<(), DeferredFree> {
        if self.len == CAPACITY {
            return Err(entry);
        }
        let tail = (self.head + self.len) % CAPACITY;
        self.slots[tail] = Some(entry);
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<DeferredFree> {
        if self.len == 0 {
            return None;
        }
        let entry = self.slots[self.head].take();
        self.head = (self.head + 1) % CAPACITY;
        self.len -= 1;
        entry
    }
}

static QUEUE: LeafLock<Queue> = LeafLock::new(Queue::new());
static PENDING: AtomicUsize = AtomicUsize::new(0);
/// One drainer at a time, system-wide: two CPUs unmapping queued
/// ranges concurrently is safe for the page tables (their own lock)
/// but doubles shootdown traffic for no gain, and a single drainer
/// keeps the executor pump's cost predictable.
static DRAINING: AtomicBool = AtomicBool::new(false);
static DEFERRED_TOTAL: AtomicU64 = AtomicU64::new(0);
static DRAINED_TOTAL: AtomicU64 = AtomicU64::new(0);
static INLINE_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static OVERFLOWED: AtomicU64 = AtomicU64::new(0);

/// `valloc` ranges retired while the ring was full and nobody could drain
/// it, as a stack linked through their own first pages. Holds the physical
/// address of the newest [`Overflow`], 0 for none. Pushed with a
/// compare-exchange and only ever emptied whole, so no entry can come back
/// under a push.
static OVERFLOW: AtomicU64 = AtomicU64::new(0);

/// What the overflow list keeps of a range, at the start of its first frame.
/// The range is FRAME memory, as the free lists of the shared slab are, so
/// the links need no more trust than those. A stack may carry the key of a
/// domain that can write to it until it is unmapped, so stacks are not
/// linked: `kstack` marks their slots in a table of its own.
struct Overflow {
    next: u64,
    base: u64,
    size: usize,
}

/// Keep `entry` for a drain without room in the ring, or hand it back. Takes
/// no lock and waits for nothing.
fn overflow(entry: DeferredFree) -> Result<(), DeferredFree> {
    let kept = match entry {
        DeferredFree::Valloc { base, size } => overflow_range(base, size),
        DeferredFree::Kstack { base, .. } => {
            crate::kstack::retire_slot(base);
            true
        }
        // Read-only text by now, and freed by module unload alone, which
        // holds no lock.
        DeferredFree::ModuleText(_) => false,
    };
    if !kept {
        return Err(entry);
    }
    PENDING.fetch_add(1, Ordering::AcqRel);
    DEFERRED_TOTAL.fetch_add(1, Ordering::Relaxed);
    OVERFLOWED.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Link the retired `valloc` range at `base`. False when it is not mapped.
fn overflow_range(base: u64, size: usize) -> bool {
    let first = crate::bpf_text::kernel_root_for_mapping()
        // SAFETY: read-only walk of the live kernel root. The range is
        // still mapped: only a drain unmaps it.
        .and_then(|root| unsafe { crate::paging::translate(root, crate::VirtAddr::new(base)) });
    let Some(first) = first else {
        return false;
    };
    let node = first.kernel_mut_ptr::<Overflow>();
    let mut next = OVERFLOW.load(Ordering::Relaxed);
    loop {
        // SAFETY: the page-aligned first frame of a retired range, which
        // nothing references any more and no drain can see yet.
        unsafe { node.write(Overflow { next, base, size }) };
        match OVERFLOW.compare_exchange_weak(
            next,
            first.raw(),
            Ordering::Release,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(newest) => next = newest,
        }
    }
}

/// Unmap and free everything that overflowed. Drain context only.
fn drain_overflow() -> usize {
    let mut drained = 0;
    let mut execute = |entry: DeferredFree| {
        PENDING.fetch_sub(1, Ordering::AcqRel);
        entry.execute();
        drained += 1;
        DRAINED_TOTAL.fetch_add(1, Ordering::Relaxed);
    };
    let mut at = OVERFLOW.swap(0, Ordering::Acquire);
    while at != 0 {
        // SAFETY: written by `overflow_range` before it published the
        // address; the swap above made this list ours. Read out before the
        // frame that holds it is freed.
        let node = unsafe { crate::PhysAddr::new(at).kernel_ptr::<Overflow>().read() };
        at = node.next;
        execute(DeferredFree::Valloc {
            base: node.base,
            size: node.size,
        });
    }
    crate::kstack::take_retired_slots(|base, len| execute(DeferredFree::Kstack { base, len }));
    drained
}

/// Snapshot of the queue for diagnostics and tests.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DeferredFreeStats {
    /// Entries waiting for a drain.
    pub pending: usize,
    /// Entries ever enqueued.
    pub deferred_total: u64,
    /// Entries ever unmapped by a drain.
    pub drained_total: u64,
    /// Entries freed inline because the ring was full and another
    /// CPU already held the drain claim. Non-zero means the pump is
    /// not keeping up; the free still happened, just synchronously.
    pub inline_fallbacks: u64,
    /// Entries put on the overflow list: the ring was full where a
    /// drain may not run.
    pub overflowed: u64,
}

/// Current queue counters.
pub fn stats() -> DeferredFreeStats {
    DeferredFreeStats {
        pending: PENDING.load(Ordering::Acquire),
        deferred_total: DEFERRED_TOTAL.load(Ordering::Relaxed),
        drained_total: DRAINED_TOTAL.load(Ordering::Relaxed),
        inline_fallbacks: INLINE_FALLBACKS.load(Ordering::Relaxed),
        overflowed: OVERFLOWED.load(Ordering::Relaxed),
    }
}

/// Entries waiting for a drain. One atomic load; allocator fast
/// paths call this to decide whether to drain first.
#[inline]
pub fn pending() -> usize {
    PENDING.load(Ordering::Acquire)
}

/// Enqueue `entry` for a later drain, or hand it back when the ring
/// is full even after draining what this CPU can. The caller then
/// frees inline as a last resort: leaking a mapped range is worse
/// than the synchronous shootdown the queue exists to avoid, and
/// the fallback is counted so a starved pump is visible. In an
/// interrupt or under a spinlock a full ring overflows instead.
pub(crate) fn defer(entry: DeferredFree) -> Result<(), DeferredFree> {
    let Err(entry) = enqueue(entry) else {
        return Ok(());
    };
    let refused = if crate::context::inline_reclaim_unsafe() {
        overflow(entry)
    } else {
        // Full: make room ourselves if no other CPU is already
        // draining. If one is, it is emptying the ring and the
        // retry usually lands; only a ring that stays full through
        // a whole drain falls back to inline.
        drain();
        enqueue(entry)
    };
    if refused.is_err() {
        INLINE_FALLBACKS.fetch_add(1, Ordering::Relaxed);
    }
    refused
}

/// Put `entry` in the ring, or hand it back when that is full. A function
/// of its own so that the ring's lock is released when the answer is looked
/// at: a full ring is drained next, which takes the lock again.
fn enqueue(entry: DeferredFree) -> Result<(), DeferredFree> {
    let pushed = QUEUE.lock().push(entry);
    if pushed.is_ok() {
        PENDING.fetch_add(1, Ordering::AcqRel);
        DEFERRED_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    pushed
}

/// Enqueue, freeing inline only on the counted last-resort path.
pub(crate) fn defer_or_free(entry: DeferredFree) {
    if let Err(entry) = defer(entry) {
        entry.execute();
    }
}

/// Unmap every queued entry, plus flush a deferred allocation-
/// failure console report (same pump, same "no lock held" context;
/// see `frame::flush_pending_console_report`). Returns entries
/// drained. A no-op returning 0 when another CPU holds the drain
/// claim — that CPU is already doing this work.
///
/// Also a no-op in an interrupt or with a spinlock held, where the
/// unmap could wait for the caller itself: the entries stay for a
/// drain from task context with no lock held, which the executor's
/// sleep pump is. Entries enqueued while draining
/// (a module image's bookkeeping vectors freeing through the slab's
/// large path, say) are picked up by the same drain.
pub fn drain() -> usize {
    crate::leaf_lock::assert_none_held("deferred frees drained");
    if crate::context::inline_reclaim_unsafe() {
        return 0;
    }
    crate::frame::flush_pending_console_report();
    if PENDING.load(Ordering::Acquire) == 0 {
        return 0;
    }
    if DRAINING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return 0;
    }
    let mut drained = 0usize;
    loop {
        let entry = QUEUE.lock().pop();
        let Some(entry) = entry else {
            // The overflow list only holds what the ring had no room
            // for. Unmapping can retire more, so look at both again.
            match drain_overflow() {
                0 => break,
                more => {
                    drained += more;
                    continue;
                }
            }
        };
        PENDING.fetch_sub(1, Ordering::AcqRel);
        // No queue lock held across the unmap/shootdown.
        entry.execute();
        drained += 1;
        DRAINED_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    DRAINING.store(false, Ordering::Release);
    drained
}

/// Drain when at least `threshold` entries are pending. Allocator
/// entry points call this with [`DRAIN_THRESHOLD`] so sequestration
/// stays bounded without paying a shootdown per allocation.
#[inline]
pub fn drain_if_pending_at_least(threshold: usize) {
    if pending() >= threshold {
        drain();
    }
}

/// Complete every deferred free, those included that another CPU's pump has
/// taken out of the queue but not finished. For tests that compare a count
/// from before their own free with one from after it.
#[doc(hidden)]
pub(crate) fn drain_all_for_test() {
    for _ in 0..100_000_000u32 {
        drain();
        if pending() == 0 && !DRAINING.load(Ordering::Acquire) {
            return;
        }
        // The other CPU may wait for this one's answer to a TLB flush.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
}

// ── In-kernel smoke ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// A deferred `vfree` sequesters the range (still mapped, VA not
/// reused) until the drain unmaps it and returns the frames. This
/// is the property that replaces the synchronous shootdown: a
/// stale translation names memory nobody else owns.
fn smoke_deferred_free_sequesters_until_drain() -> TestResult {
    const SIZE: usize = 64 * 1024;
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return TestResult::Skip("no kernel root");
    };
    // Start from a known-empty queue so the pending delta is ours.
    drain();
    let free_before = crate::frame::stats().free;
    let Some(p) = crate::vmalloc::valloc(SIZE) else {
        return TestResult::Skip("valloc unavailable (kernel slot not reserved)");
    };
    let base = p.as_ptr() as u64;
    // SAFETY: matching valloc pointer and size.
    unsafe { crate::vmalloc::vfree(p, SIZE) };
    if pending() == 0 {
        return TestResult::Fail("vfree did not defer");
    }
    // SAFETY: read-only walk of the live kernel root.
    if unsafe { crate::paging::translate(root, crate::VirtAddr::new(base)) }.is_none() {
        return TestResult::Fail("deferred range unmapped before drain");
    }
    if drain() == 0 || pending() != 0 {
        return TestResult::Fail("drain did not empty the queue");
    }
    // SAFETY: read-only walk of the live kernel root.
    if unsafe { crate::paging::translate(root, crate::VirtAddr::new(base)) }.is_some() {
        return TestResult::Fail("drained range still mapped");
    }
    if crate::frame::stats().free < free_before {
        return TestResult::Fail("drain did not return the frames");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_deferred_free_sequesters_until_drain);

/// Retire more ranges than the ring holds, with `lock` held around the frees
/// when it is given, and check that a drain unmaps every one.
fn retire_past_capacity(lock: Option<&narf_lib::sync::IrqSafeSpinLock<()>>) -> TestResult {
    const RANGES: usize = CAPACITY + 8;
    const SIZE: usize = 8192;
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return TestResult::Skip("no kernel root");
    };
    let mut ranges = [None; RANGES];
    for range in &mut ranges {
        *range = crate::vmalloc::valloc(SIZE);
    }
    let served = ranges.iter().all(Option::is_some);
    let inline = stats().inline_fallbacks;
    {
        let _held = lock.map(|lock| lock.lock());
        for &range in ranges.iter().flatten() {
            // SAFETY: matching valloc pointer and size, freed once.
            unsafe { crate::vmalloc::vfree(range, SIZE) };
        }
    }
    let unmapped_inline = stats().inline_fallbacks != inline;
    // Another CPU's pump may hold the drain claim; it does the same work, and
    // may wait for this CPU's answer to a TLB flush to finish it.
    let mapped = |at: &core::ptr::NonNull<u8>| {
        // SAFETY: read-only walk of the live kernel root.
        unsafe { crate::paging::translate(root, crate::VirtAddr::new(at.as_ptr() as u64)) }
            .is_some()
    };
    let mut left = RANGES;
    for _ in 0..100_000_000u32 {
        drain();
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
        if pending() == 0 {
            left = ranges.iter().flatten().filter(|at| mapped(at)).count();
            if left == 0 {
                break;
            }
        }
    }
    if !served {
        return TestResult::Skip("vmalloc window or memory exhausted");
    }
    if left != 0 {
        return TestResult::Fail("a retired range was never unmapped");
    }
    if lock.is_some() && unmapped_inline {
        return TestResult::Fail("a range was unmapped with a spinlock held");
    }
    TestResult::Pass
}

/// Regression: with the ring full, the free drained it while it still held
/// the ring's lock, and the CPU waited for itself with interrupts masked.
fn smoke_deferred_free_full_ring_makes_room() -> TestResult {
    retire_past_capacity(None)
}
kernel_test_in!("memory", smoke_deferred_free_full_ring_makes_room);

/// A full ring under a spinlock takes the overflow list. Unmapping there
/// would wait for every CPU, one of which may wait for that lock.
fn smoke_deferred_free_overflows_under_a_spinlock() -> TestResult {
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    retire_past_capacity(Some(&lock))
}
kernel_test_in!("memory", smoke_deferred_free_overflows_under_a_spinlock);

#[cfg(test)]
mod tests {
    use super::*;

    // The ring logic is pure; the entries here are never executed,
    // only moved, so dummy valloc ranges are enough. The queue is a
    // local, not the global: host tests share the process.
    #[test]
    fn ring_is_fifo_and_bounded() {
        let mut q = Queue::new();
        for i in 0..CAPACITY {
            assert!(q
                .push(DeferredFree::Valloc {
                    base: i as u64 * 4096,
                    size: 4096,
                })
                .is_ok());
        }
        assert!(q
            .push(DeferredFree::Valloc {
                base: 0,
                size: 4096,
            })
            .is_err());
        for i in 0..CAPACITY {
            match q.pop() {
                Some(DeferredFree::Valloc { base, .. }) => {
                    assert_eq!(base, i as u64 * 4096);
                }
                other => panic!("expected valloc entry, got {other:?}"),
            }
        }
        assert!(q.pop().is_none());
        // Wrap-around after a full cycle keeps FIFO order.
        assert!(q
            .push(DeferredFree::Kstack {
                base: 0x1000,
                len: 4096,
            })
            .is_ok());
        assert!(matches!(
            q.pop(),
            Some(DeferredFree::Kstack { base: 0x1000, .. })
        ));
    }

    /// Regression: the retry after a full ring ran with the ring's lock
    /// still held and waited for itself. The ranges lie outside the vmalloc
    /// window, so executing them is refused before anything is unmapped.
    #[test]
    fn a_full_ring_is_drained_and_takes_the_entry() {
        for _ in 0..CAPACITY + 1 {
            defer_or_free(DeferredFree::Valloc {
                base: 0,
                size: 4096,
            });
        }
        drain();
        assert_eq!(QUEUE.lock().len, 0);
    }
}
