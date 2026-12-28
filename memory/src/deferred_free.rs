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
//! Until an entry drains, its VA stays mapped and unreused and its
//! frames stay out of the buddy: a stale translation on any CPU still
//! names memory nobody else owns, which is exactly the property the
//! synchronous shootdown was buying, bought with time instead of a
//! cross-CPU wait. Callers that need the memory *gone* before they
//! proceed (none of the three above do: the module gate, the stack
//! cache and the slab accounting all retire the range logically
//! before freeing it) must call [`drain`] themselves.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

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

static QUEUE: IrqSafeSpinLock<Queue> = IrqSafeSpinLock::new(Queue::new());
static PENDING: AtomicUsize = AtomicUsize::new(0);
/// One drainer at a time, system-wide: two CPUs unmapping queued
/// ranges concurrently is safe for the page tables (their own lock)
/// but doubles shootdown traffic for no gain, and a single drainer
/// keeps the executor pump's cost predictable.
static DRAINING: AtomicBool = AtomicBool::new(false);
static DEFERRED_TOTAL: AtomicU64 = AtomicU64::new(0);
static DRAINED_TOTAL: AtomicU64 = AtomicU64::new(0);
static INLINE_FALLBACKS: AtomicU64 = AtomicU64::new(0);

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
}

/// Current queue counters.
pub fn stats() -> DeferredFreeStats {
    DeferredFreeStats {
        pending: PENDING.load(Ordering::Acquire),
        deferred_total: DEFERRED_TOTAL.load(Ordering::Relaxed),
        drained_total: DRAINED_TOTAL.load(Ordering::Relaxed),
        inline_fallbacks: INLINE_FALLBACKS.load(Ordering::Relaxed),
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
/// the fallback is counted so a starved pump is visible.
pub(crate) fn defer(entry: DeferredFree) -> Result<(), DeferredFree> {
    // Bound first: `drain` and the retry below take the queue lock again, and
    // a guard in the head of a `match` lives through its arms.
    let queued = QUEUE.lock().push(entry);
    match queued {
        Ok(()) => {
            PENDING.fetch_add(1, Ordering::AcqRel);
            DEFERRED_TOTAL.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        Err(entry) => {
            // Full: make room ourselves if no other CPU is already
            // draining. If one is, it is emptying the ring and the
            // retry below usually lands; only a ring that stays full
            // through a whole drain falls back to inline.
            drain();
            let queued = QUEUE.lock().push(entry);
            match queued {
                Ok(()) => {
                    PENDING.fetch_add(1, Ordering::AcqRel);
                    DEFERRED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(entry) => {
                    INLINE_FALLBACKS.fetch_add(1, Ordering::Relaxed);
                    Err(entry)
                }
            }
        }
    }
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
/// Safe to call from any context that may wait for a TLB shootdown
/// acknowledgement: task context with no lock held is the intended
/// one (the executor sleep pump). Entries enqueued while draining
/// (a module image's bookkeeping vectors freeing through the slab's
/// large path, say) are picked up by the same drain.
pub fn drain() -> usize {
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
        let Some(entry) = entry else { break };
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

/// One free more than the ring holds: `defer` drains and tries again. Doing
/// that with the ring still locked hung the CPU on its own lock.
fn smoke_deferred_free_full_ring_drains() -> TestResult {
    const SIZE: usize = 4096;
    drain();
    let mut ranges = [None; CAPACITY + 1];
    for slot in &mut ranges {
        *slot = crate::vmalloc::valloc(SIZE);
    }
    let full = ranges.iter().all(Option::is_some);
    let drained = stats().drained_total;
    for range in ranges.into_iter().flatten() {
        // SAFETY: matching valloc pointer and size, freed once.
        unsafe { crate::vmalloc::vfree(range, SIZE) };
    }
    let made_room = stats().drained_total != drained;
    drain();
    if !full {
        return TestResult::Skip("valloc unavailable (kernel slot not reserved)");
    }
    if !made_room {
        return TestResult::Fail("a full ring was not drained by the free that found it full");
    }
    if pending() != 0 {
        return TestResult::Fail("drain did not empty the queue");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_deferred_free_full_ring_drains);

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
}
