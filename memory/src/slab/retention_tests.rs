// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Retention smokes: the heap must give back what a burst of allocations
//! took, measured in frames per size class rather than in time.
//!
//! A class that holds more frames after its objects are freed than before
//! they were allocated either leaks (its live-object count stays up) or
//! retains freed memory (live count back at baseline, frames not). These
//! smokes drive both halves of that distinction through the same public
//! counters `/proc/slabinfo` and `/proc/narf/slab` print.

use alloc::vec::Vec;
use core::alloc::Layout;
use core::ptr::NonNull;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{alloc, blocks_per_frame, class_detail, class_size, dealloc, N_CLASSES};

/// Frames each class grows by in the churn smoke: enough that keeping them
/// all is unmistakable next to the bounded per-class cache.
const CHURN_FRAMES: usize = 128;

/// Noise allowance per class, in frames: this CPU's magazine can pin one
/// frame per cached block, and other CPUs keep allocating while the smoke
/// runs.
const NOISE_FRAMES: usize = super::MAG_SIZE + 8;

/// Frames other CPUs can pin with live blocks across the assert window: a
/// block another CPU allocates from an empty frame and still holds keeps
/// that frame partial after the drain has run. Magazine pins are counted
/// exactly via `ClassDetail::magazine_free` at the assert site instead of
/// guessed (same 8-frame value as the shrink smoke's `OTHER_CPU_NOISE`).
const OTHER_CPU_LIVE_FRAMES: usize = 8;

/// SLUB keeps at most `min_partial` (5..=10) empty slabs per node; the
/// retained empty-frame cache must be no larger.
const MAX_EMPTY_CACHE: usize = 10;

fn layout(c: usize) -> Layout {
    Layout::from_size_align(class_size(c), 16).expect("power-of-two class layout")
}

/// Park–Miller style LCG step; deterministic across runs and arches.
fn next(seed: &mut u64) -> usize {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*seed >> 33) as usize
}

/// Free every recorded object.
fn free_all(ptrs: &mut Vec<(usize, NonNull<u8>)>) {
    for (c, p) in ptrs.drain(..) {
        // SAFETY: each entry was returned by `alloc(layout(c))` and is freed
        // exactly once here.
        unsafe { dealloc(p, layout(c)) };
    }
}

/// Allocate `CHURN_FRAMES` frames' worth of objects in every class, in an
/// interleaved class order; return them in a shuffled order. Errors skip
/// (memory-starved runner), never leak.
fn churn_every_class() -> Result<(), TestResult> {
    let mut want = [0usize; N_CLASSES];
    for (c, slot) in want.iter_mut().enumerate() {
        *slot = CHURN_FRAMES * blocks_per_frame(c);
    }
    let total: usize = want.iter().sum();
    // One large (buddy-backed) vector: recording the pointers must not itself
    // grow the classes under test.
    let mut ptrs: Vec<(usize, NonNull<u8>)> = Vec::new();
    if ptrs.try_reserve_exact(total).is_err() {
        return Err(TestResult::Skip("pointer table allocation failed"));
    }
    let mut seed = 0x5EED_51AB_C0FF_EE01u64;
    while ptrs.len() < total {
        let mut c = next(&mut seed) % N_CLASSES;
        while want[c] == 0 {
            c = (c + 1) % N_CLASSES;
        }
        want[c] -= 1;
        match alloc(layout(c)) {
            Ok(p) => ptrs.push((c, p)),
            Err(_) => {
                free_all(&mut ptrs);
                return Err(TestResult::Skip("frame allocator drained"));
            }
        }
    }
    // Fisher–Yates: frees arrive in no particular frame order, so frames go
    // partial → empty in a mixed sequence, as they do under real churn.
    for i in (1..ptrs.len()).rev() {
        let j = next(&mut seed) % (i + 1);
        ptrs.swap(i, j);
    }
    free_all(&mut ptrs);
    Ok(())
}

/// Mixed-class, mixed-order churn returns its frames: once the executor's
/// maintenance drain has visited a class, it is back at its baseline frame
/// count plus at most a SLUB-sized empty-frame cache. Fails while freed
/// frames are parked until a class's whole free pool passes a large
/// watermark.
///
/// Drain ownership (#2674): `drain_over_watermark` is gated on the global,
/// consume-once `SLAB_WANTS_DRAIN` flag. Every CPU runs it between
/// dispatches, so another CPU's tick routinely swaps the flag first and
/// drains the classes itself, one by one; this CPU's calls then return
/// without draining anything, and a smoke that checks right away reads
/// classes that CPU has not reached yet. That interleaving is what CI hit
/// even after the magazine pins were counted: class 0 (checked first) kept
/// its frames on aarch64, and on x86_64, where 16 CPUs' magazines loosen
/// the `frames` pin, the `empty_frames` pin caught the undrained class
/// instead. The smoke therefore runs the drain's per-class step itself, on
/// this CPU, immediately before reading each class: the drain is then known
/// to have run, and other CPUs only have a moment to disturb the class.
///
/// Determinism (#2674): the drain never flushes magazines, so a frame with
/// any block parked in a per-CPU magazine stays partial and undetachable
/// by design (bounded by `MAG_SIZE` blocks per CPU, each pinning at most
/// one frame). The old fixed noise allowance (`MAG_SIZE + 8`) covered
/// ~1.5 CPUs' magazines, but the x86_64 guest has 16 vCPUs and aarch64
/// has 2 — a full magazine on one other CPU already exceeds it, and every
/// sighting was kmalloc-16, the hottest class. The `frames` pin therefore
/// counts the pins that are actually there (`magazine_free`) instead of
/// guessing them; the `empty_frames` pin is unchanged and is what guards
/// the drain's real job (returning tracked-empty frames past `min_partial`).
fn smoke_slab_mixed_churn_returns_empty_frames() -> TestResult {
    let mut base = [0usize; N_CLASSES];
    for (c, slot) in base.iter_mut().enumerate() {
        *slot = class_detail(c).frames;
    }
    if let Err(r) = churn_every_class() {
        return r;
    }
    for (c, &before) in base.iter().enumerate() {
        // One visit has a bounded per-class budget; a few more stand in for
        // the re-armed ticks that would finish a class the budget cut short.
        for _ in 0..8 {
            if !super::drain_class_over_watermark(c) {
                break;
            }
        }
        let d = class_detail(c);
        if d.frames > before + MAX_EMPTY_CACHE + d.magazine_free + OTHER_CPU_LIVE_FRAMES {
            return TestResult::Fail(match c {
                0 => "kmalloc-16 kept the churn's freed frames",
                1 => "kmalloc-32 kept the churn's freed frames",
                2 => "kmalloc-64 kept the churn's freed frames",
                3 => "kmalloc-128 kept the churn's freed frames",
                4 => "kmalloc-256 kept the churn's freed frames",
                5 => "kmalloc-512 kept the churn's freed frames",
                6 => "kmalloc-1024 kept the churn's freed frames",
                7 => "kmalloc-2048 kept the churn's freed frames",
                _ => "kmalloc-4096 kept the churn's freed frames",
            });
        }
        if d.empty_frames > MAX_EMPTY_CACHE + NOISE_FRAMES {
            return TestResult::Fail("a class's empty-frame cache exceeds the SLUB bound");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/slab_retention",
    smoke_slab_mixed_churn_returns_empty_frames
);

/// `shrink` (`kmem_cache_shrink`, what `drop_caches` ends with) empties this
/// CPU's magazines and returns every empty frame: after the same churn, no
/// class keeps even the `min_partial` cache, and the frames this CPU's
/// magazines pinned are free too.
fn smoke_slab_shrink_releases_every_empty_frame() -> TestResult {
    let mut base = [0usize; N_CLASSES];
    for (c, slot) in base.iter_mut().enumerate() {
        *slot = class_detail(c).frames;
    }
    if let Err(r) = churn_every_class() {
        return r;
    }
    super::shrink();
    // Only other CPUs' concurrent activity can leave frames behind now.
    const OTHER_CPU_NOISE: usize = 8;
    let cpu = narf_lib::percpu::current_cpu();
    for (c, &before) in base.iter().enumerate() {
        let d = class_detail(c);
        if d.frames > before + OTHER_CPU_NOISE {
            return TestResult::Fail("shrink left the churn's frames in a class");
        }
        if d.empty_frames > OTHER_CPU_NOISE {
            return TestResult::Fail("shrink left empty frames on a central list");
        }
        if super::_test_magazine_top(c, cpu) != 0 {
            return TestResult::Fail("shrink left blocks in this CPU's magazine");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/slab_retention",
    smoke_slab_shrink_releases_every_empty_frame
);

/// Objects a mock cache holds through a registered shrinker, standing in for
/// the btrfs node/data caches and the page cache's heap records.
static MOCK_CACHE: narf_lib::sync::IrqSafeSpinLock<Vec<usize>> =
    narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
const MOCK_SHRINKER: &str = "test-slab-retention-cache";
/// Class 8: 4 KiB objects, one per frame, as the btrfs data cache holds.
const MOCK_CLASS: usize = N_CLASSES - 1;

fn mock_count(_ctx: &crate::reclaim::ReclaimCtx) -> usize {
    MOCK_CACHE.lock().len()
}

fn mock_scan(_ctx: &crate::reclaim::ReclaimCtx, nr: usize) -> usize {
    // Detach under the lock, free outside it: a free may spill to the
    // central list and must not nest under an unrelated spinlock.
    let mut taken = [None::<usize>; 64];
    let n = {
        let mut g = MOCK_CACHE.lock();
        let n = nr.min(g.len()).min(taken.len());
        for slot in taken.iter_mut().take(n) {
            *slot = g.pop();
        }
        n
    };
    for &addr in taken.iter().take(n).flatten() {
        let p = NonNull::new(addr as *mut u8).expect("cached object is non-null");
        // SAFETY: each address came from `alloc(layout(MOCK_CLASS))` and was
        // removed from the cache above, so it is freed exactly once.
        unsafe { dealloc(p, layout(MOCK_CLASS)) };
    }
    n
}

/// `drop_caches` empties a shrinker-held heap cache and hands the frames
/// back: the class's live objects and frames return to their baseline. This
/// is what tells a cache (gone after drop_slab) from a leak (still live),
/// and what `/proc/sys/vm/drop_caches` now runs.
fn smoke_slab_drop_caches_empties_shrinker_cache() -> TestResult {
    const OBJECTS: usize = 512;
    const NOISE: usize = super::MAG_SIZE + 8;
    let before = class_detail(MOCK_CLASS);
    // Fill outside the IRQ-masking lock (allocation is sleepable-only), then
    // publish the whole table at once.
    let mut table: Vec<usize> = Vec::new();
    if table.try_reserve_exact(OBJECTS).is_err() {
        return TestResult::Skip("mock cache table allocation failed");
    }
    for _ in 0..OBJECTS {
        match alloc(layout(MOCK_CLASS)) {
            Ok(p) => table.push(p.as_ptr() as usize),
            Err(_) => break,
        }
    }
    let old = core::mem::replace(&mut *MOCK_CACHE.lock(), table);
    drop(old);
    crate::reclaim::register_shrinker(crate::reclaim::Shrinker {
        name: MOCK_SHRINKER,
        holds: crate::reclaim::Holds::Heap,
        count: mock_count,
        scan: mock_scan,
    });
    let held = class_detail(MOCK_CLASS);
    crate::reclaim::drop_slab();
    let after = class_detail(MOCK_CLASS);
    crate::reclaim::__unregister_shrinker_for_test(MOCK_SHRINKER);
    let mut leftover = 0usize;
    loop {
        let n = mock_scan(&crate::reclaim::ReclaimCtx::global(usize::MAX), usize::MAX);
        if n == 0 {
            break;
        }
        leftover += n;
    }
    let table = core::mem::take(&mut *MOCK_CACHE.lock());
    drop(table);
    if held.live_objects < before.live_objects + OBJECTS / 2 {
        return TestResult::Skip("could not populate the mock cache");
    }
    if leftover != 0 {
        return TestResult::Fail("drop_slab left objects in a shrinker-held cache");
    }
    if after.live_objects > before.live_objects + NOISE {
        return TestResult::Fail("drop_slab left the cache's objects live");
    }
    if after.frames > before.frames + NOISE {
        return TestResult::Fail("drop_slab freed the objects but kept their frames");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/slab_retention",
    smoke_slab_drop_caches_empties_shrinker_cache
);
