// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate kernel-test smokes for `narf-rcu`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under `"rcu"`. Bodies are copied verbatim
//! from `verification/src/lib.rs` — only paths change
//! (`narf_rcu::xxx` → `crate::xxx`). Two sleepable tests
//! (`smoke_rcu_sleepable_sync_drains` and
//! `smoke_rcu_sleepable_timeout`) stay in `narf-verification` because
//! they need `narf-scheduler`, which already depends on `narf-rcu`
//! — moving them here would create a Cargo cycle.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

// ── qsbr ───────────────────────────────────────────────────────────

fn smoke_rcu_qsbr_pin_unpin() -> TestResult {
    // Baseline: pin() increments reader-in-flight; dropping the guard
    // decrements it. While pinned, `report_quiescent()` must NOT advance
    // the local epoch — advancing under a live reader would let their
    // Shared<'g, T> get reclaimed.
    let before = crate::qsbr::global_epoch();
    {
        let _g = crate::pin();
        // With a live reader, report_quiescent is a safe no-op and
        // sync_blocking must not accelerate reclamation.
        crate::report_quiescent();
    }
    // Guard dropped — CPU is quiescent. Call sync to publish + drain.
    crate::sync();
    let after = crate::qsbr::global_epoch();
    if after <= before {
        return TestResult::Fail("global epoch didn't advance after sync");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_qsbr_pin_unpin);

fn smoke_rcu_clear_preserves_pinned_value() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    struct Canary(Arc<AtomicUsize>);
    impl Drop for Canary {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let drops = Arc::new(AtomicUsize::new(0));
    let Ok(cell) = crate::Atomic::try_new(Canary(Arc::clone(&drops))) else {
        return TestResult::Fail("could not allocate RCU clear fixture");
    };
    {
        let guard = crate::pin();
        let old = cell.load(&guard);
        cell.clear(&guard);
        cell.clear(&guard);
        crate::report_quiescent();
        if cell.load(&guard).as_ref().is_some()
            || old.as_ref().is_none()
            || drops.load(Ordering::Relaxed) != 0
        {
            return TestResult::Fail("clear reclaimed a pinned node or failed to publish empty");
        }
    }
    crate::sync();
    if drops.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("clear did not reclaim exactly once after the grace period");
    }
    let Ok(replacement) = crate::Owned::try_new(Canary(Arc::clone(&drops))) else {
        return TestResult::Fail("could not allocate RCU replacement fixture");
    };
    {
        let guard = crate::pin();
        cell.store(replacement, &guard);
        if cell.load(&guard).as_ref().is_none() {
            return TestResult::Fail("cleared cell could not be republished");
        }
    }
    drop(cell);
    if drops.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("republished RCU value did not drop exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_clear_preserves_pinned_value);

fn smoke_rcu_qsbr_reclaims() -> TestResult {
    // Deferred-drop round-trip: publish a value, swap it, sync, confirm
    // the displaced allocation's Drop ran.
    use crate::{Atomic, Owned};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    DROPS.store(0, Ordering::Relaxed);
    let cell: Atomic<Canary> = Atomic::new(Canary);

    // Swap the initial Canary out of the cell — this queues it for
    // deferred drop at the current epoch.
    {
        let g = crate::pin();
        cell.store(Owned::new(Canary), &g);
    }
    // No drops yet — the queued entry is still pending its grace period.
    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("deferred drop ran before sync()");
    }

    // Wait a grace period. The queued Canary must now have dropped.
    crate::sync();

    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("deferred Canary didn't Drop after sync()");
    }

    // Also verify the new value is still readable.
    let g = crate::pin();
    let s = cell.load(&g);
    if s.is_null() {
        return TestResult::Fail("Atomic<Canary> became null after store+sync");
    }
    drop(g);

    // Drop the cell itself — the still-live Canary drops inline.
    drop(cell);
    if DROPS.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("cell-drop didn't reclaim the last value");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_qsbr_reclaims);

fn smoke_rcu_retire_box_advance_epoch_reclaims() -> TestResult {
    // `retire_box` + the executor's epoch-advance hook: a retired box must
    // NOT be reclaimed by quiescent reports under the retire epoch alone
    // (its holder-CPUs may not have passed a boundary yet), and MUST be
    // reclaimed once `advance_epoch_if_pending` publishes the next epoch
    // and this CPU reports quiescence under it. This is the progress
    // contract the scheduler's KernelTask reclaim relies on — without the
    // advance, retired boxes would leak forever.
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    DROPS.store(0, Ordering::Relaxed);
    // Adopt the current epoch so the retire below is stamped against a
    // reported baseline (a fresh CPU otherwise sits at the MAX sentinel).
    crate::report_quiescent();
    crate::retire_box(Box::new(Canary));
    // Reporting quiescence under the SAME epoch must not reclaim: the
    // entry's grace period requires a later epoch.
    crate::report_quiescent();
    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("retire_box reclaimed without a new epoch");
    }
    // The executor hook publishes the next epoch (bucket non-empty and
    // this CPU already reported under the current one) …
    crate::advance_epoch_if_pending();
    // … but reclaiming the entry ALSO needs every other CPU past the
    // retire epoch, and a peer mid-poll — or descheduled under a loaded
    // host — still reports the old one. A single report here only ever
    // reclaimed when every peer happened to be idle at that instant (the
    // same instant-pass as #2669's `sync_until(0)`). The executor repeats
    // this pair every round, so wait for the reclaim the same way,
    // bounded: one second is 10x the 100 ms stall-warning threshold, and
    // a genuinely stuck peer still fails instead of passing silently.
    // One advance suffices — the entry is stamped at the retire epoch,
    // so any peer report under the new epoch (or later) releases it once
    // this CPU reports again and drains.
    let deadline = narf_time::monotonic_ns() + 1_000_000_000;
    while DROPS.load(Ordering::Relaxed) != 1 {
        crate::report_quiescent();
        if narf_time::monotonic_ns() >= deadline {
            break;
        }
        core::hint::spin_loop();
    }
    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("retire_box not reclaimed after epoch advance + quiescence");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_retire_box_advance_epoch_reclaims);

/// A grace-period-ready destructor must hand off to the reclaim worker rather
/// than run inline. The QSBR drain reaches this handoff from arbitrary places
/// (a nested executor round inside a driver wait, an idle path) whose frame
/// may hold driver gates or locks; a freed VirGL buffer re-taking the GPU
/// request gate there spun forever. Linux runs RCU callbacks from softirq /
/// the rcuo kthreads, never inline in such a caller.
///
/// This test supplies an already-ready node directly to the handoff. A local
/// epoch advance alone cannot make a node ready on SMP: every active CPU must
/// publish the later epoch. The `sync` smokes cover that cross-CPU
/// grace-period invariant; relying on it here made the worker test race the
/// aarch64 AP's next scheduler boundary.
fn smoke_rcu_ready_destructors_offload_to_worker() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static WAKES: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn wake(_worker: usize) {
        WAKES.fetch_add(1, Ordering::Relaxed);
    }

    DROPS.store(0, Ordering::Relaxed);
    WAKES.store(0, Ordering::Relaxed);
    crate::set_reclaim_offload(1, wake);
    // `alloc_node` creates an owned, live `DeferNode`; passing it directly to
    // the handoff models exactly the chain `advance_callbacks` owns once it has
    // proved the grace period elapsed.
    let ready = crate::alloc_node(Box::new(Canary));
    // SAFETY: the node is live, new, and handed over here.
    let ready = unsafe { crate::qsbr::Chain::single(ready.cast()) };
    crate::qsbr::see_to(crate::qsbr::hand_on(ready));
    let inline_drops = DROPS.load(Ordering::Relaxed);
    let wakes = WAKES.load(Ordering::Relaxed);
    let ran = crate::run_offloaded_reclaim();
    let worker_drops = DROPS.load(Ordering::Relaxed);

    // `sync` must still leave nothing retired before it undropped.
    crate::retire_box(Box::new(Canary));
    crate::sync();
    let synced_drops = DROPS.load(Ordering::Relaxed);
    crate::clear_reclaim_offload();
    // Leave nothing behind for later tests.
    let _ = crate::run_offloaded_reclaim();

    if inline_drops != 0 {
        return TestResult::Fail(
            "quiescent report ran a destructor inline with a worker installed",
        );
    }
    if wakes == 0 {
        return TestResult::Fail("offloaded destructors without waking the worker");
    }
    // Other CPUs may hand already-ready callbacks to the same worker while
    // this smoke runs, so `ran` is a batch count rather than this Canary's
    // identity. The Canary count is the exact-once assertion.
    if ran == 0 || worker_drops != 1 {
        return TestResult::Fail("worker did not run the offloaded destructor exactly once");
    }
    if synced_drops != 2 {
        return TestResult::Fail("sync returned before an object retired ahead of it was dropped");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_ready_destructors_offload_to_worker);

/// A node for the queue tests: when it is destroyed it adds itself to a log.
#[derive(Clone)]
struct DropLog(alloc::sync::Arc<narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<usize>>>);

impl DropLog {
    /// `room` is for the nodes of the test, so that the log does not grow
    /// under its lock.
    fn with_room_for(room: usize) -> Self {
        Self(alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
            alloc::vec::Vec::with_capacity(room),
        )))
    }

    /// A live node named `id`, as if retired in `epoch`.
    fn node(&self, id: usize, epoch: u64) -> *mut crate::DeferHdr {
        struct Logged(DropLog, usize);
        impl Drop for Logged {
            fn drop(&mut self) {
                self.0 .0.lock().push(self.1);
            }
        }
        let node: *mut crate::DeferHdr = crate::alloc_node(Logged(self.clone(), id)).cast();
        // SAFETY: the node was just allocated and is on no list.
        unsafe { (*node).epoch = epoch };
        node
    }

    fn len(&self) -> usize {
        self.0.lock().len()
    }

    /// Whether exactly the nodes `0..count` were destroyed, in that order.
    fn is_in_order(&self, count: usize) -> bool {
        let log = self.0.lock();
        log.len() == count && log.iter().enumerate().all(|(at, &id)| at == id)
    }

    /// Whether each of the nodes `0..count` was destroyed once, in any order.
    fn has_each_once(&self, count: usize) -> bool {
        let mut ids = self.0.lock().clone();
        ids.sort_unstable();
        ids.into_iter().eq(0..count)
    }
}

/// An entry queued while a batch runs must request a new wake, because the
/// batch may not get to it, and another worker's callbacks must remain
/// independent. Queues of the test's own exclude unrelated SMP retirements.
fn smoke_rcu_offload_queues_rearm_independently() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static FIRST: crate::qsbr::OffloadQueue = crate::qsbr::OffloadQueue::new();
    static SECOND: crate::qsbr::OffloadQueue = crate::qsbr::OffloadQueue::new();
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static REARMED: AtomicBool = AtomicBool::new(false);

    struct Canary(usize);
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(self.0, Ordering::Relaxed);
        }
    }
    /// Queues one more entry from inside the batch that destroys it.
    struct Producer;
    impl Drop for Producer {
        fn drop(&mut self) {
            push(&FIRST, crate::alloc_node(Canary(8)).cast());
            REARMED.store(FIRST.needs_wake(), Ordering::Relaxed);
        }
    }
    fn push(queue: &crate::qsbr::OffloadQueue, node: *mut crate::DeferHdr) {
        // SAFETY: the node is new, owned by this call, and models a callback
        // whose grace period the caller has already proved over.
        unsafe { queue.push(crate::qsbr::Chain::single(node)) };
    }

    // An earlier run may have left its wake marked as sent.
    let _ = (FIRST.run_batch(), SECOND.run_batch());
    DROPS.store(0, Ordering::Relaxed);
    REARMED.store(false, Ordering::Relaxed);
    push(&FIRST, crate::alloc_node(Canary(1)).cast());
    let wake_first = FIRST.needs_wake();
    push(&FIRST, crate::alloc_node(Producer).cast());
    let coalesced = !FIRST.needs_wake();
    push(&SECOND, crate::alloc_node(Canary(4)).cast());
    let wake_second = SECOND.needs_wake();

    let ran_first = FIRST.run_batch();
    let after_first = DROPS.load(Ordering::Relaxed);
    let ran_second = SECOND.run_batch();
    let after_second = DROPS.load(Ordering::Relaxed);
    let idle = !FIRST.needs_wake() && !SECOND.needs_wake();

    if !(wake_first && coalesced && wake_second && REARMED.load(Ordering::Relaxed)) {
        return TestResult::Fail("worker wake was lost, uncoalesced, or shared across queues");
    }
    if (ran_first, ran_second) != (3, 1) || (after_first, after_second) != (9, 13) || !idle {
        return TestResult::Fail("worker batches were mixed, lost, or reclaimed twice");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_offload_queues_rearm_independently);

/// Entries that wait are not looked at, however often the CPU reports, and
/// each segment leaves as a whole once its own grace period has ended: oldest
/// first, with every entry in the order it was retired and none early.
fn smoke_rcu_segments_leave_without_a_visit_to_what_waits() -> TestResult {
    use crate::qsbr::{Chain, DeferBucket, OffloadQueue};
    const PER_EPOCH: usize = 1_000;
    const EPOCHS: core::ops::Range<u64> = 5..9;
    const TOTAL: usize = 4 * PER_EPOCH;

    let log = DropLog::with_room_for(TOTAL);
    let mut bucket = DeferBucket::new();
    let ready = OffloadQueue::new();
    let mut id = 0;
    for epoch in EPOCHS {
        for _ in 0..PER_EPOCH {
            // SAFETY: the node is new and becomes the bucket's.
            unsafe { bucket.push(log.node(id, epoch)) };
            id += 1;
        }
    }

    // The grace period stays open: a report knows that no CPU, or not every
    // CPU, has been quiescent since the oldest entries were retired.
    let before = bucket.visits();
    let mut early = 0;
    for _ in 0..1_000 {
        for passed in [0, 5] {
            early += bucket.advance(passed, 0).len();
        }
    }
    let visits = bucket.visits() - before;

    // Epochs pass one by one. The last segment holds what was retired in 7 and
    // in 8, because two older ones were closed already.
    let mut left = [0; 4];
    for (at, passed) in (6..10).enumerate() {
        let chain: Chain = bucket.advance(passed, 0);
        left[at] = chain.len();
        // SAFETY: the epochs of this test's own have passed, and it owns the
        // chain.
        unsafe { ready.push(chain) };
    }
    let waits = bucket.len();
    let ran = ready.drain();

    if early != 0 {
        return TestResult::Fail("an entry left before its grace period ended");
    }
    if visits != 0 {
        return TestResult::Fail("reports under an open grace period visited waiting entries");
    }
    if left != [PER_EPOCH, PER_EPOCH, 0, 2 * PER_EPOCH] || waits != 0 {
        return TestResult::Fail("a segment did not leave when its own grace period ended");
    }
    if ran != TOTAL || !log.is_in_order(TOTAL) {
        return TestResult::Fail("entries were lost, destroyed twice or out of order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "rcu",
    smoke_rcu_segments_leave_without_a_visit_to_what_waits
);

/// An explicit wait takes what was retired before it, also when newer entries
/// share the segment, and leaves those.
fn smoke_rcu_expired_entries_leave_a_shared_segment() -> TestResult {
    use crate::qsbr::{Chain, DeferBucket, OffloadQueue};
    let log = DropLog::with_room_for(6);
    let mut bucket = DeferBucket::new();
    let ready = OffloadQueue::new();
    for (id, epoch) in [3, 4, 5, 6, 6, 7].into_iter().enumerate() {
        // SAFETY: the node is new and becomes the bucket's.
        unsafe { bucket.push(log.node(id, epoch)) };
    }
    while let Some(node) = bucket.pop_expired(6) {
        // SAFETY: the bucket gave the node up.
        unsafe { ready.push(Chain::single(node.as_ptr())) };
    }
    let expired = ready.drain();
    let in_order = log.is_in_order(3);
    let waits = bucket.len();
    // SAFETY: nothing reads this test's own nodes.
    unsafe { ready.push(bucket.advance(8, 0)) };
    let rest = ready.drain();
    if expired != 3 || !in_order || waits != 3 {
        return TestResult::Fail("an explicit wait took the wrong entries");
    }
    if rest != 3 || !log.is_in_order(6) {
        return TestResult::Fail("the entries an explicit wait left were lost");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_expired_entries_leave_a_shared_segment);

/// A wait can finish after a report queued the oldest segment but before
/// another report queued the next one. The direct drain must not overtake
/// the callbacks still queued from the first segment.
fn smoke_rcu_wait_drains_queued_prefix_first() -> TestResult {
    use crate::qsbr::{DeferBucket, OffloadQueue};
    let log = DropLog::with_room_for(5);
    let mut bucket = DeferBucket::new();
    let queue = OffloadQueue::new();
    for (id, epoch) in [1, 1, 2, 2, 3].into_iter().enumerate() {
        // SAFETY: these nodes are private to the test and never published.
        unsafe { bucket.push(log.node(id, epoch)) };
    }
    // SAFETY: epoch 1 passed, with no readers of any of these nodes.
    unsafe { queue.push(bucket.advance(2, 0)) };
    crate::qsbr::__test_reclaim_expired(&mut bucket, &queue, 3);
    let ordered = log.is_in_order(4) && bucket.len() == 1 && queue.len() == 0;
    crate::qsbr::__test_reclaim_expired(&mut bucket, &queue, 4);
    let _ = queue.drain();
    if !ordered || !log.is_in_order(5) {
        return TestResult::Fail("explicit wait reordered callbacks or crossed its epoch");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_wait_drains_queued_prefix_first);

/// Destructors run in batches: `blimit`, or one in 128 of a longer queue, with
/// the rest left for the next batch. A flood lifts the limit, until the queue
/// is short again. The worker's turn is not limited in number.
fn smoke_rcu_destructors_run_in_bounded_batches() -> TestResult {
    use crate::params::{DEFAULT_BLIMIT as BLIMIT, DEFAULT_QHIMARK as QHIMARK};
    use crate::qsbr::{Chain, OffloadQueue};
    const LONG: usize = 128 * (BLIMIT + 6);

    let fill = |queue: &OffloadQueue, log: &DropLog, count: usize| {
        for id in 0..count {
            // SAFETY: the node is new, owned here, and read by nothing.
            unsafe { queue.push(Chain::single(log.node(id, 0))) };
        }
    };
    let log = DropLog::with_room_for(LONG);
    let queue = OffloadQueue::new();
    fill(&queue, &log, LONG);
    let long_batch = queue.run_batch();
    let left = queue.len();
    let mut worst = 0;
    // Every batch runs at least one, so this ends.
    for _ in 0..LONG {
        match queue.run_batch() {
            0 => break,
            ran => worst = worst.max(ran),
        }
    }
    if long_batch != BLIMIT + 6 || left != LONG - long_batch || worst > long_batch {
        return TestResult::Fail("a batch ran more destructors than its limit");
    }
    if !log.is_in_order(LONG) {
        return TestResult::Fail("batches lost or reordered entries");
    }

    let flood = DropLog::with_room_for(QHIMARK + 1);
    fill(&queue, &flood, QHIMARK + 1);
    // Bounded by time now, which is looked at every 32 destructors.
    let flood_batch = queue.run_batch();
    for _ in 0..QHIMARK {
        if queue.len() <= BLIMIT || queue.run_batch() == 0 {
            break;
        }
    }
    let _ = queue.drain();
    if !(32..=QHIMARK).contains(&flood_batch) {
        return TestResult::Fail("a flood did not lift the batch limit");
    }
    if !flood.is_in_order(QHIMARK + 1) {
        return TestResult::Fail("a flood lost or reordered entries");
    }
    let after = DropLog::with_room_for(2 * BLIMIT);
    fill(&queue, &after, 2 * BLIMIT);
    let short_batch = queue.run_batch();
    let _ = queue.drain();
    if short_batch != BLIMIT {
        return TestResult::Fail("the batch limit did not come back after a flood");
    }

    let turns = DropLog::with_room_for(LONG);
    fill(&queue, &turns, LONG);
    // Bounded by time, which is looked at every 32 destructors.
    let first_turn = queue.run_turn();
    // Every turn runs at least one, so this ends.
    for _ in 0..LONG {
        if queue.run_turn() == 0 {
            break;
        }
    }
    if first_turn < 32 {
        return TestResult::Fail("the worker stopped at the limit of an inline batch");
    }
    if !turns.is_in_order(LONG) {
        return TestResult::Fail("the worker lost or reordered entries");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_destructors_run_in_bounded_batches);

/// When the CPUs that hold up a grace period are asked for a quiescent state:
/// after a tenth of a second, at once when the list grew by `qhimark`, and
/// every millisecond while it is very long.
fn smoke_rcu_long_waits_ask_for_quiescent_states() -> TestResult {
    use crate::params::{DEFAULT_QHIMARK as QHIMARK, DEFAULT_QOVLD as QOVLD};
    use crate::qsbr::{DeferBucket, OffloadQueue};
    use core::sync::atomic::AtomicU64;
    let patience = crate::params::sched_qs_ns();
    // Nobody has asked for a long time.
    let start = 10 * patience;
    let last = AtomicU64::new(0);
    let log = DropLog::with_room_for(QOVLD);
    let mut bucket = DeferBucket::new();
    let fill = |bucket: &mut DeferBucket, count: usize| {
        while bucket.len() < count {
            // SAFETY: the node is new and becomes the bucket's.
            unsafe { bucket.push(log.node(0, 1)) };
        }
        let _ = bucket.advance(0, start);
    };
    fill(&mut bucket, 1);
    let young = bucket.should_force(start + patience - 1, &last);
    let old = bucket.should_force(start + patience, &last);
    let asked = start + patience;
    let again = bucket.should_force(asked + patience - 1, &last);
    fill(&mut bucket, QHIMARK + 1);
    last.store(0, core::sync::atomic::Ordering::Relaxed);
    let grown = bucket.should_force(asked + 1, &last);
    let still = bucket.should_force(asked + 2, &last);
    fill(&mut bucket, QOVLD);
    let soon = bucket.should_force(asked + 1 + crate::params::overloaded_ns(), &last);

    let ready = OffloadQueue::new();
    // SAFETY: nothing reads this test's own nodes.
    unsafe { ready.push(bucket.advance(2, 0)) };
    let _ = ready.drain();
    if young || again || still {
        return TestResult::Fail("a young grace period interrupted other CPUs");
    }
    if !old {
        return TestResult::Fail("an old grace period asked for no quiescent state");
    }
    if !grown || !soon {
        return TestResult::Fail("a long list asked for no quiescent state");
    }
    if log.len() != QOVLD || bucket.len() != 0 {
        return TestResult::Fail("the waiting entries were not each destroyed once");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_long_waits_ask_for_quiescent_states);

/// The `rcutree.` parameters reach the limits, with the special values and
/// bounds of `kernel/rcu/tree.c`.
fn smoke_rcu_params_set_the_limits() -> TestResult {
    use crate::params;
    use crate::qsbr::{Chain, OffloadQueue};
    const N: usize = 64;
    let param = |name: &str| params::PARAMS.iter().find(|param| param.name == name);
    let set = |name: &str, value: i128| {
        if let Some(param) = param(name) {
            (param.set)(value);
        }
    };
    let delays = params::__test_swap_jiffies([u64::MAX; 3]);
    let mut saved = [0; 6];
    for (saved, param) in saved.iter_mut().zip(&params::PARAMS) {
        *saved = (param.get)();
    }

    let result = (|| {
        if params::sched_qs_ns() < 100_000_000 || params::overloaded_ns() < 1_000_000 {
            return Err("the default delays are shorter than in Linux");
        }
        set("qhimark", 1_000);
        set("qovld", -1);
        let doubled = params::qovld();
        set("qovld", 0);
        if doubled != 2_000 || params::qovld() != usize::MAX {
            return Err("qovld has lost its special values");
        }
        set("rcu_divisor", -1);
        let default = params::divisor();
        set("rcu_divisor", 1_000);
        if default != 7 || params::divisor() != 62 {
            return Err("rcu_divisor is not bounded");
        }
        set("rcu_resched_ns", 1);
        let shortest = params::resched_ns();
        set("rcu_resched_ns", i128::from(i64::MAX));
        if shortest != 1_000_000 || params::resched_ns() != 1_000_000_000 {
            return Err("rcu_resched_ns is not bounded");
        }
        set("jiffies_till_first_fqs", 1_000);
        set("jiffies_till_next_fqs", 31);
        if params::sched_qs_ns() != 1_062_000_000 || params::overloaded_ns() != 11_000_000 {
            return Err("the scan delays do not set when CPUs are asked");
        }

        set("blimit", 3);
        let log = DropLog::with_room_for(N);
        let queue = OffloadQueue::new();
        for id in 0..N {
            // SAFETY: the node is new, owned here, and read by nothing.
            unsafe { queue.push(Chain::single(log.node(id, 0))) };
        }
        let three = queue.run_batch();
        set("blimit", 0);
        let one = queue.run_batch();
        let _ = queue.drain();
        if (three, one) != (3, 1) || !log.is_in_order(N) {
            return Err("a batch does not follow blimit");
        }
        Ok(())
    })();
    for (saved, param) in saved.iter().zip(&params::PARAMS) {
        (param.set)(*saved);
    }
    let _ = params::__test_swap_jiffies(delays);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("rcu", smoke_rcu_params_set_the_limits);

/// However many CPUs have entries that wait too long, all of them together ask
/// as often as one would. A CPU that is refused because another one just asked
/// asks once its turn has come, without waiting for its own time all over.
fn smoke_rcu_cpus_share_one_pace_of_forcing() -> TestResult {
    use crate::qsbr::{Chain, DeferBucket, OffloadQueue};
    use core::sync::atomic::AtomicU64;
    const LISTS: usize = 8;
    const PERIODS: u64 = 4;

    let patience = crate::params::sched_qs_ns();
    let start = 10 * patience;
    let log = DropLog::with_room_for(LISTS);
    let last = AtomicU64::new(0);
    let mut buckets = [const { DeferBucket::new() }; LISTS];
    for (id, bucket) in buckets.iter_mut().enumerate() {
        // SAFETY: the node is new and becomes the bucket's.
        unsafe { bucket.push(log.node(id, 1)) };
        let _ = bucket.advance(0, start);
    }
    let mut asked = 0;
    for tenth in 0..10 * PERIODS {
        let now = start + patience + tenth * patience / 10;
        for bucket in &mut buckets {
            asked += u64::from(bucket.should_force(now, &last));
        }
    }
    // The first list asked each time. The last one is still due.
    let turn = start + (1 + PERIODS) * patience;
    let refused_asks = buckets[LISTS - 1].should_force(turn, &last);
    let ready = OffloadQueue::new();
    for bucket in &mut buckets {
        let rest: Chain = bucket.advance(2, 0);
        // SAFETY: nothing reads this test's own nodes.
        unsafe { ready.push(rest) };
    }
    let _ = ready.drain();
    if asked != PERIODS {
        return TestResult::Fail("each CPU asked at its own pace");
    }
    if !refused_asks {
        return TestResult::Fail("a refused request was forgotten");
    }
    if log.len() != LISTS {
        return TestResult::Fail("the waiting entries were not each destroyed once");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_cpus_share_one_pace_of_forcing);

/// Installing the workers hands them what inline batches left behind, also on
/// the queue of a CPU that has no worker of its own.
fn smoke_rcu_new_workers_take_over_inline_leftovers() -> TestResult {
    use crate::qsbr::{Chain, OFFLOADED};
    use core::sync::atomic::{AtomicUsize, Ordering};
    const N: usize = 3;
    static WAKES: AtomicUsize = AtomicUsize::new(0);
    fn wake(worker: usize) {
        if worker == 0 {
            WAKES.fetch_add(1, Ordering::Relaxed);
        }
    }

    let Some(spare) = spare_cpu() else {
        return TestResult::Skip("no offline CPU slot with a queue of its own");
    };
    crate::clear_reclaim_offload();
    crate::sync();
    WAKES.store(0, Ordering::Relaxed);
    let log = DropLog::with_room_for(N);
    for id in 0..N {
        // SAFETY: the node is new, owned here, and read by nothing.
        unsafe { OFFLOADED[spare].push(Chain::single(log.node(id, 0))) };
    }
    crate::set_reclaim_offload(1, wake);
    let wakes = WAKES.load(Ordering::Relaxed);
    let _ = crate::run_offloaded_reclaim_for(0);
    let by_worker = log.is_in_order(N);
    crate::clear_reclaim_offload();
    crate::sync();
    if wakes == 0 || !by_worker {
        return TestResult::Fail("entries stayed on a queue that no worker looks at");
    }
    if log.len() != N {
        return TestResult::Fail("a leftover entry was destroyed twice");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_new_workers_take_over_inline_leftovers);

/// An offline CPU slot that a test can make lag a grace period.
fn spare_cpu() -> Option<usize> {
    let online = narf_lib::smp::cpu_count() as usize;
    (online..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&cpu| !narf_lib::smp::is_online(cpu as u32))
}

/// The same through the real reports: while one CPU keeps the grace period
/// open, a thousand reports leave this CPU's waiting objects alone, and the
/// lagging CPU is interrupted. Once it has caught up, each object is destroyed
/// once, a batch per report.
fn smoke_rcu_reports_leave_waiting_objects_alone() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

    const N: usize = 2_000;
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static KICKED: AtomicCpuMask = AtomicCpuMask::new();
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn record(mask: &CpuMask) {
        KICKED.fetch_or(mask, Ordering::AcqRel);
    }

    let Some(spare) = spare_cpu() else {
        return TestResult::Skip("no offline CPU slot to stand in for a lagging CPU");
    };
    crate::clear_reclaim_offload();
    crate::sync();
    DROPS.store(0, Ordering::Relaxed);
    KICKED.store(&CpuMask::EMPTY, Ordering::Release);
    let hook = crate::qsbr::__swap_expedite_kick_for_test(Some(record));
    let result = (|| {
        if !crate::qsbr::__test_set_offline_cpu_quiescent(spare, crate::qsbr::global_epoch()) {
            return Err("could not make the spare CPU lag");
        }
        for _ in 0..N {
            crate::retire_box(Box::new(Canary));
        }
        crate::report_quiescent();
        crate::advance_epoch_if_pending();
        let before = crate::qsbr::__test_visits_this_cpu();
        for _ in 0..1_000 {
            crate::report_quiescent();
        }
        let visits = crate::qsbr::__test_visits_this_cpu() - before;
        if DROPS.load(Ordering::Relaxed) != 0 {
            return Err("an object that a lagging CPU may read was destroyed");
        }
        // An interrupt may retire something meanwhile; nothing near N.
        if visits > 100 {
            return Err("reports under an open grace period visited waiting objects");
        }
        // A loaded host may take the virtual CPU away for a while, so be
        // generous, and look once more after the last report.
        let deadline = narf_time::monotonic_ns() + 10_000_000_000;
        while !KICKED.contains(spare, Ordering::Acquire) {
            let late = narf_time::monotonic_ns() >= deadline;
            crate::report_quiescent();
            if late && !KICKED.contains(spare, Ordering::Acquire) {
                return Err("the CPU that held the grace period open was never asked");
            }
            core::hint::spin_loop();
        }
        let _ = crate::qsbr::__test_set_offline_cpu_quiescent(spare, u64::MAX);
        let deadline = narf_time::monotonic_ns() + 10_000_000_000;
        while DROPS.load(Ordering::Relaxed) < N && narf_time::monotonic_ns() < deadline {
            crate::report_quiescent();
            core::hint::spin_loop();
        }
        Ok(())
    })();
    let _ = crate::qsbr::__test_set_offline_cpu_quiescent(spare, u64::MAX);
    let _ = crate::qsbr::__test_expedite_requested(spare, true);
    let _ = crate::qsbr::__swap_expedite_kick_for_test(hook);
    let dropped = DROPS.load(Ordering::Relaxed);
    crate::sync();
    if let Err(why) = result {
        return TestResult::Fail(why);
    }
    if dropped != N || DROPS.load(Ordering::Relaxed) != N {
        return TestResult::Fail("reports did not destroy each object once");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_reports_leave_waiting_objects_alone);

/// A CPU that retires a lot without reporting in between, as in one long poll,
/// has its grace period pushed by the retirements themselves: the epoch they
/// wait for is opened, and the CPU in the way, itself, is asked for a quiescent
/// state. Not for a caller with interrupts masked, and not again for every
/// further object.
fn smoke_rcu_retiring_a_lot_pushes_the_grace_period() -> TestResult {
    use crate::params;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_lib::cpumask::CpuMask;
    const HIGH: usize = 64;
    const N: usize = 3 * HIGH + 3;
    static CPU: AtomicUsize = AtomicUsize::new(0);
    static KICKS: AtomicUsize = AtomicUsize::new(0);
    /// Counts this CPU's requests to itself. Others may ask it as well.
    fn record(mask: &CpuMask) {
        let cpu = narf_lib::percpu::current_cpu();
        if cpu == CPU.load(Ordering::Acquire) && mask.contains(cpu) {
            KICKS.fetch_add(1, Ordering::AcqRel);
        }
    }

    let cpu = narf_lib::percpu::current_cpu();
    CPU.store(cpu, Ordering::Release);
    let log = DropLog::with_room_for(N);
    let qhimark = &params::PARAMS[1];
    let saved = (qhimark.get)();
    crate::clear_reclaim_offload();
    crate::sync();
    let _ = crate::qsbr::__test_expedite_requested(cpu, true);
    // No pause between two requests, whichever CPU made the last one.
    let delays = params::__test_swap_jiffies([0, u64::MAX, u64::MAX]);
    let hook = crate::qsbr::__swap_expedite_kick_for_test(Some(record));
    let retire = |ids: core::ops::Range<usize>, may_push: bool| {
        KICKS.store(0, Ordering::Release);
        for id in ids {
            crate::qsbr::enqueue(log.node(id, 0), may_push);
        }
        KICKS.load(Ordering::Acquire)
    };
    // Interrupts off, so that nothing else retires here meanwhile.
    let (masked, opened, few, many) = narf_lib::sync::without_interrupts(|| {
        crate::report_quiescent();
        (qhimark.set)(HIGH as i128);
        let masked = retire(0..HIGH + 1, false);
        let before = crate::qsbr::global_epoch();
        let few = retire(HIGH + 1..HIGH + 2, true);
        let opened = crate::qsbr::global_epoch() > before;
        let many = retire(HIGH + 2..N, true);
        (masked, opened, few, many)
    });
    let asked = crate::qsbr::__test_expedite_requested(cpu, true);
    (qhimark.set)(saved);
    let _ = params::__test_swap_jiffies(delays);
    let _ = crate::qsbr::__swap_expedite_kick_for_test(hook);
    crate::sync();

    if masked != 0 {
        return TestResult::Fail("a caller with interrupts masked pushed the grace period");
    }
    if few != 1 || !opened || !asked {
        return TestResult::Fail("a list that grew by qhimark did not push its grace period");
    }
    // HIGH + 2 were there. The next request is due after HIGH + 1 more.
    if many != 1 {
        return TestResult::Fail("requests do not follow the growth of the list");
    }
    // Check membership across concurrent callbacks here. The private
    // bucket test covers the ordering of a queued prefix and direct drain.
    if !log.has_each_once(N) {
        return TestResult::Fail("the retired objects were not each destroyed once");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_retiring_a_lot_pushes_the_grace_period);

/// An NMI may retire objects while the code it interrupted works on this CPU's
/// list. It must not wait for that list, and the objects must be on it, with
/// their grace period ahead of them, as soon as the interrupted code is done.
fn smoke_rcu_nmi_retires_under_the_list_lock() -> TestResult {
    use crate::qsbr;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const N: usize = 3;
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    crate::clear_reclaim_offload();
    let cell = crate::Atomic::new(Canary);
    // Nothing is allocated under the lock.
    let mut spares = [const { None }; N];
    for spare in &mut spares {
        *spare = Some(crate::Owned::new(Canary));
    }
    let result = narf_lib::sync::without_interrupts(|| {
        crate::sync();
        DROPS.store(0, Ordering::Relaxed);
        let before = qsbr::deferred_len_this_cpu();
        let epoch = qsbr::global_epoch();
        qsbr::__test_with_bucket_locked(|| {
            let entry = crate::IrqEntry::enter();
            {
                let guard = crate::pin();
                for spare in spares.iter_mut().filter_map(Option::take) {
                    cell.store(spare, &guard);
                }
            }
            drop(entry);
        });
        if qsbr::deferred_len_this_cpu() != before + N || !crate::needs_cpu() {
            return Err("objects retired under the lock are not on the list");
        }
        crate::report_quiescent();
        // Another CPU may have opened the epoch they need meanwhile.
        if DROPS.load(Ordering::Relaxed) != 0 && qsbr::global_epoch() == epoch {
            return Err("an object retired under the lock had no grace period");
        }
        crate::sync();
        if DROPS.load(Ordering::Relaxed) != N {
            return Err("objects retired under the lock were not destroyed once each");
        }
        Ok(())
    });
    drop(cell);
    if let Err(why) = result {
        return TestResult::Fail(why);
    }
    if DROPS.load(Ordering::Relaxed) != N + 1 {
        return TestResult::Fail("the published object was destroyed with the retired ones");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_nmi_retires_under_the_list_lock);

/// `sync` returns only after everything this CPU retired before it has been
/// destroyed, although a report takes one batch at a time and with a worker
/// that never runs: over many epochs, and far more than a batch.
fn smoke_rcu_sync_waits_for_more_than_a_batch() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const EPOCHS: usize = 8;
    const PER_EPOCH: usize = 200;
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn wake(_worker: usize) {}

    let run = || {
        DROPS.store(0, Ordering::Relaxed);
        for _ in 0..EPOCHS {
            for _ in 0..PER_EPOCH {
                crate::retire_box(Box::new(Canary));
            }
            crate::report_quiescent();
            crate::advance_epoch_if_pending();
        }
        crate::sync();
        DROPS.load(Ordering::Relaxed)
    };
    crate::clear_reclaim_offload();
    crate::sync();
    let inline = run();
    crate::set_reclaim_offload(1, wake);
    let offloaded = run();
    crate::clear_reclaim_offload();
    crate::sync();
    if inline != EPOCHS * PER_EPOCH || offloaded != EPOCHS * PER_EPOCH {
        return TestResult::Fail("sync returned with an object left that was retired before it");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_sync_waits_for_more_than_a_batch);

/// The entries of a CPU that went offline wait on another one, for the same
/// grace period, and are destroyed there.
fn smoke_rcu_offline_cpu_entries_move() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const N: usize = 40;
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    let Some(spare) = spare_cpu() else {
        return TestResult::Skip("no offline CPU slot to take entries from");
    };
    let cpu = narf_lib::percpu::current_cpu();
    crate::sync();
    DROPS.store(0, Ordering::Relaxed);
    for _ in 0..N {
        crate::retire_box(Box::new(Canary));
    }
    // As if the offline CPU had retired them.
    crate::qsbr::move_callbacks(cpu, spare);
    crate::sync();
    let without_move = DROPS.load(Ordering::Relaxed);
    crate::qsbr::migrate_callbacks(spare);
    let at_move = DROPS.load(Ordering::Relaxed);
    crate::sync();
    if without_move != 0 || at_move != 0 {
        return TestResult::Fail("entries were destroyed before they were taken over");
    }
    if DROPS.load(Ordering::Relaxed) != N {
        return TestResult::Fail("the entries of an offline CPU were lost");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_offline_cpu_entries_move);

/// `barrier` waits for what every CPU retired, not only this one, and for a
/// destructor that is still running when nothing is left on any list.
fn smoke_rcu_barrier_waits_for_every_destructor() -> TestResult {
    use alloc::boxed::Box;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Context, Waker};
    use narf_lib::sync::IrqSafeSpinLock;

    type Barrier = Pin<Box<dyn Future<Output = ()> + Send>>;
    const N: usize = 40;
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static EARLY: AtomicBool = AtomicBool::new(false);
    static UNDER_WAY: IrqSafeSpinLock<Option<Barrier>> = IrqSafeSpinLock::new(None);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    /// Begins a barrier in its destructor and gives it time to end too early.
    struct Slow;
    impl Drop for Slow {
        fn drop(&mut self) {
            let mut barrier: Barrier = Box::pin(crate::barrier());
            let early = ends_within(&mut barrier, 20_000_000);
            EARLY.store(early, Ordering::Relaxed);
            *UNDER_WAY.lock() = (!early).then_some(barrier);
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn ends_within(barrier: &mut Barrier, ns: u64) -> bool {
        let deadline = narf_time::monotonic_ns() + ns;
        let mut cx = Context::from_waker(Waker::noop());
        while barrier.as_mut().poll(&mut cx).is_pending() {
            if narf_time::monotonic_ns() >= deadline {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }
    fn wake(_worker: usize) {}

    let Some(spare) = spare_cpu() else {
        return TestResult::Skip("no offline CPU slot to stand in for another CPU");
    };
    crate::clear_reclaim_offload();
    crate::sync();
    DROPS.store(0, Ordering::Relaxed);
    for _ in 0..N {
        crate::retire_box(Box::new(Canary));
    }
    // As if another CPU had retired them.
    crate::qsbr::move_callbacks(narf_lib::percpu::current_cpu(), spare);
    crate::sync();
    let after_sync = DROPS.load(Ordering::Relaxed);
    let mut barrier: Barrier = Box::pin(crate::barrier());
    let ended = ends_within(&mut barrier, 10_000_000_000);
    drop(barrier);
    let after_barrier = DROPS.load(Ordering::Relaxed);
    if after_sync != 0 || !ended || after_barrier != N {
        crate::qsbr::migrate_callbacks(spare);
        crate::sync();
        return TestResult::Fail("a barrier did not wait for another CPU's objects");
    }

    // A worker takes the last entry off its queue, and is slow to destroy it.
    crate::set_reclaim_offload(1, wake);
    let slow = crate::alloc_node(Slow).cast();
    // SAFETY: the node is new, handed over here, and read by nothing.
    unsafe { crate::qsbr::OFFLOADED[0].push(crate::qsbr::Chain::single(slow)) };
    let _ = crate::run_offloaded_reclaim_for(0);
    crate::clear_reclaim_offload();
    let under_way = UNDER_WAY.lock().take();
    let ended = under_way.is_some_and(|mut it| ends_within(&mut it, 10_000_000_000));
    crate::sync();
    if EARLY.load(Ordering::Relaxed) {
        return TestResult::Fail("a barrier ended while a destructor was running");
    }
    if !ended || DROPS.load(Ordering::Relaxed) != N + 1 {
        return TestResult::Fail("a barrier did not end after the last destructor");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_barrier_waits_for_every_destructor);

/// Retiring far more objects than the old fixed bucket held must reclaim
/// EVERY one of them.
///
/// The per-CPU queue used to be a 64-slot array whose 65th entry hit
/// `bucket.overflow += 1` and dropped the pointer on the floor — a silent
/// leak with no destructor, no diagnostic anything read, and no upper
/// bound on how much it lost. Any copy-on-write consumer retires once per
/// publish, so this was reachable from ordinary use, not just from abuse.
///
/// The queue is intrusive now: the list node lives inside each managed
/// allocation, so enqueue is a splice that cannot fail. This pins that —
/// under the old code the count would stop at 64.
fn smoke_rcu_retire_far_past_old_bucket_cap_reclaims_all() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    // 4x the old `DEFER_BUCKET_CAP`, so a regression cannot pass by
    // widening the array a little.
    const N: usize = 256;
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Earlier scheduler smokes retire stacks into this same CPU's bucket.
    // A single quiescent report need not finish their SMP grace period.
    // Drain them before asserting this fixture's exact queue cardinality.
    crate::sync();
    DROPS.store(0, Ordering::Relaxed);
    let reader = crate::pin();
    for _ in 0..N {
        crate::retire_box(Box::new(Canary));
    }
    // Nothing may be reclaimed yet — the grace period needs a later epoch.
    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a retired object was reclaimed before its grace period");
    }
    // At least: an interrupt may retire something on this CPU too.
    if crate::qsbr::deferred_len_this_cpu() < N {
        return TestResult::Fail("the queue did not accept every retired object");
    }
    drop(reader);
    let before = crate::qsbr::global_epoch();
    crate::sync();
    let dropped = DROPS.load(Ordering::Relaxed);
    if dropped != N {
        // Distinguish the leak from a partial drain, so a failure says
        // which one it is rather than just "wrong number".
        if dropped == 64 {
            return TestResult::Fail("queue capped at 64 — the fixed-bucket leak is back");
        }
        return TestResult::Fail("sync() did not reclaim every retired object");
    }
    // What was retired before the grace period is gone. What the wait itself
    // retired, or an interrupt did, waits for the next one.
    if crate::qsbr::__test_oldest_deferred_epoch_this_cpu().is_some_and(|epoch| epoch <= before) {
        return TestResult::Fail("the queue still holds reclaimed nodes");
    }
    if crate::qsbr::overflow_count_this_cpu() != 0 {
        return TestResult::Fail("the intrusive queue reported a discarded enqueue");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_retire_far_past_old_bucket_cap_reclaims_all);

/// A reader pinned before a publish keeps seeing the OLD value, and the
/// displaced value is reclaimed only after the reader releases.
///
/// This is the property the retirement header must not disturb: the
/// writer stamps `next`/`epoch` into the node it just unlinked while a
/// reader may still be dereferencing that node's value. Header and value
/// are separate fields of one `#[repr(C)]` allocation precisely so the
/// two cannot collide.
fn smoke_rcu_reader_sees_old_value_across_publish() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    #[derive(Debug)]
    struct Payload(u64);
    impl Drop for Payload {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    DROPS.store(0, Ordering::Relaxed);
    crate::report_quiescent();
    let cell = crate::Atomic::new(Payload(1));
    {
        let g = crate::pin();
        let old = cell.load(&g);
        if old.as_ref().map(|p| p.0) != Some(1) {
            return TestResult::Fail("load did not see the published value");
        }
        cell.store(crate::Owned::new(Payload(2)), &g);
        // The pin is still live: the displaced payload must be intact and
        // still readable through the snapshot taken before the store.
        if old.as_ref().map(|p| p.0) != Some(1) {
            return TestResult::Fail("a pinned reader lost its value across a publish");
        }
        if DROPS.load(Ordering::Relaxed) != 0 {
            return TestResult::Fail("the displaced value was reclaimed under a live reader");
        }
    }
    crate::sync();
    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("the displaced value was not reclaimed after the reader left");
    }
    drop(cell);
    if DROPS.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("dropping the cell did not reclaim the live value");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_reader_sees_old_value_across_publish);

// ── epoch ──────────────────────────────────────────────────────────

fn smoke_rcu_epoch_pin_cycle() -> TestResult {
    // Epoch-variant pin/unpin. min_pinned() must drop back to u64::MAX
    // after the guard is released.
    let before = crate::epoch::min_pinned();
    {
        let g = crate::epoch::pin();
        // While pinned, min_pinned() must not be u64::MAX (we're pinned).
        if crate::epoch::min_pinned() == u64::MAX {
            return TestResult::Fail("Epoch pin didn't publish a snapshot");
        }
        // Guard's snapshot must be <= current advance target.
        let adv = crate::epoch::advance();
        if g.epoch() > adv {
            return TestResult::Fail("EpochGuard epoch greater than current global");
        }
    }
    // Guard dropped. Back to "no pinned reader" = u64::MAX.
    if crate::epoch::min_pinned() != u64::MAX {
        return TestResult::Fail("Epoch guard drop didn't release the slot");
    }
    let _ = before;
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_epoch_pin_cycle);

fn smoke_rcu_epoch_defer_drop() -> TestResult {
    // Epoch-backed defer_drop runs the destructor.
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    DROPS.store(0, Ordering::Relaxed);
    crate::epoch::defer_drop(Box::new(Canary));
    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("epoch::defer_drop didn't run destructor");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_epoch_defer_drop);

// ── sleepable (subset that doesn't need narf-scheduler) ────────────

fn smoke_rcu_sleepable_enter_exit() -> TestResult {
    use crate::sleepable::{SleepableReader, SleepableScope};

    let scope = SleepableScope::new();
    let cap = SleepableReader::bootstrap_cap();

    if scope.active() != 0 {
        return TestResult::Fail("scope.active() must start at 0");
    }
    {
        let _g = match scope.enter(&cap) {
            Ok(g) => g,
            Err(_) => return TestResult::Fail("enter rejected a fresh cap"),
        };
        if scope.active() != 1 {
            return TestResult::Fail("active didn't reach 1 after enter");
        }
    }
    if scope.active() != 0 {
        return TestResult::Fail("active didn't return to 0 after guard drop");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_sleepable_enter_exit);

fn smoke_rcu_sleepable_revoked_cap_rejected() -> TestResult {
    use crate::sleepable::{SleepableReader, SleepableScope};
    use narf_capabilities::CapError;

    let scope = SleepableScope::new();
    let cap = SleepableReader::bootstrap_cap();
    // Clone-by-Copy keeps the slot bits while transferring ownership of
    // the original to revoke(). After revoke, the duplicate cap with
    // the same generation snapshot must fail check_live and bounce out
    // of enter() with CapError::Revoked.
    let cap_copy = cap;
    cap.revoke();

    if scope.active() != 0 {
        return TestResult::Fail("scope.active() must start at 0");
    }
    match scope.enter(&cap_copy) {
        Err(CapError::Revoked) => {}
        Err(_) => return TestResult::Fail("wrong error variant from revoked cap"),
        Ok(_) => return TestResult::Fail("enter accepted a revoked cap"),
    }
    if scope.active() != 0 {
        return TestResult::Fail("rejected enter must not bump active");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_sleepable_revoked_cap_rejected);

// ── hazard ─────────────────────────────────────────────────────────

fn smoke_rcu_hazard_publish_retire() -> TestResult {
    // Publisher allocates a Box<u32>, exposes it via AtomicPtr; reader
    // acquires a guard; verifies the value; drops the guard. Publisher
    // then retires the pointer with a Drop-counting trampoline; one
    // scan() must reclaim it.
    use crate::hazard::HazardDomain;
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary {
        v: u32,
    }
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    DROPS.store(0, Ordering::Relaxed);

    let domain = HazardDomain::new();
    let raw = Box::into_raw(Box::new(Canary { v: 0xdead_beef }));
    let cell: AtomicPtr<Canary> = AtomicPtr::new(raw);

    {
        let g = match domain.acquire(&cell) {
            Some(g) => g,
            None => return TestResult::Fail("acquire returned None on a non-null cell"),
        };
        if g.v != 0xdead_beef {
            return TestResult::Fail("hazard guard saw wrong value");
        }
        // Guard drops here.
    }

    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("Canary dropped before retire was called");
    }

    fn drop_canary(p: *mut Canary) {
        // SAFETY: the test owns the pointer; retire's contract is that
        // we'll be invoked once no hazard slot names it.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            drop(Box::from_raw(p));
        }
    }
    domain.retire(raw, drop_canary);

    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("retire ran the dropper before scan()");
    }
    domain.scan();
    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("scan() didn't reclaim the unheld retired pointer");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_hazard_publish_retire);

fn smoke_rcu_hazard_dropper_may_retire() -> TestResult {
    // A dropper that retires something itself: it runs with the list
    // unlocked, and the scan that ran it frees that too.
    use crate::hazard::HazardDomain;
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DOMAIN: HazardDomain = HazardDomain::new();
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    fn drop_inner(p: *mut u32) {
        // SAFETY: `retire` passes what the test leaked, once.
        drop(unsafe { Box::from_raw(p) });
        DROPS.fetch_add(1, Ordering::Relaxed);
    }
    fn drop_outer(p: *mut u64) {
        // SAFETY: as above.
        drop(unsafe { Box::from_raw(p) });
        DOMAIN.retire(Box::into_raw(Box::new(1u32)), drop_inner);
        DROPS.fetch_add(1, Ordering::Relaxed);
    }
    DROPS.store(0, Ordering::Relaxed);
    DOMAIN.retire(Box::into_raw(Box::new(1u64)), drop_outer);
    DOMAIN.scan();
    DOMAIN.scan();
    if DROPS.load(Ordering::Relaxed) != 2 || DOMAIN.pending_retires() != 0 {
        return TestResult::Fail("a dropper's own retire was lost");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_hazard_dropper_may_retire);

fn smoke_rcu_hazard_retired_but_held() -> TestResult {
    // Reader acquires the guard, THEN publisher retires the pointer.
    // scan() while the guard is live must NOT reclaim. Drop the guard,
    // scan() again — drop fires.
    use crate::hazard::HazardDomain;
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    DROPS.store(0, Ordering::Relaxed);

    let domain = HazardDomain::new();
    let raw = Box::into_raw(Box::new(Canary));
    let cell: AtomicPtr<Canary> = AtomicPtr::new(raw);

    let g = match domain.acquire(&cell) {
        Some(g) => g,
        None => return TestResult::Fail("acquire returned None on a non-null cell"),
    };

    fn drop_canary(p: *mut Canary) {
        // SAFETY: hazard discipline; we're not invoked while held.
        unsafe {
            drop(Box::from_raw(p));
        }
    }
    domain.retire(raw, drop_canary);

    // First scan: hazard slot still names the pointer. Drop must NOT
    // fire.
    domain.scan();
    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("scan() reclaimed a still-held hazard pointer");
    }
    if domain.pending_retires() != 1 {
        return TestResult::Fail("retire-list lost the entry that was held back");
    }

    // Drop the guard, then scan. Now reclamation is allowed.
    drop(g);
    domain.scan();
    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("post-release scan() didn't reclaim the entry");
    }
    if domain.pending_retires() != 0 {
        return TestResult::Fail("retire list still pending after successful scan");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_hazard_retired_but_held);

fn smoke_rcu_hazard_scan_frees_unheld() -> TestResult {
    // Bulk retire several pointers with no reader holding any of them.
    // One scan() must drain them all.
    use crate::hazard::HazardDomain;
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    DROPS.store(0, Ordering::Relaxed);
    let domain = HazardDomain::new();

    fn drop_canary(p: *mut Canary) {
        // SAFETY: hazard discipline; the test never holds these.
        unsafe {
            drop(Box::from_raw(p));
        }
    }

    // Retire eight pointers — under the threshold so no inline scan
    // fires; we trigger reclamation explicitly.
    let n = 8usize;
    for _ in 0..n {
        let raw = Box::into_raw(Box::new(Canary));
        domain.retire(raw, drop_canary);
    }
    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("bulk retire ran droppers inline (threshold misconfigured?)");
    }
    if domain.pending_retires() != n {
        return TestResult::Fail("retire-list length mismatch before scan");
    }
    domain.scan();
    if DROPS.load(Ordering::Relaxed) != n {
        return TestResult::Fail("scan() didn't drain the full retire list");
    }
    if domain.pending_retires() != 0 {
        return TestResult::Fail("retire-list non-empty after scan");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_hazard_scan_frees_unheld);

// ── batched ────────────────────────────────────────────────────────

fn smoke_rcu_batched_reclaim_drains() -> TestResult {
    use crate::BatchedReclaimer;
    use core::sync::atomic::{AtomicU32, Ordering};

    static COUNT: AtomicU32 = AtomicU32::new(0);
    COUNT.store(0, Ordering::Relaxed);

    let r = BatchedReclaimer::new(0);
    if r.pending() != 0 {
        return TestResult::Fail("fresh reclaimer has pending");
    }

    for _ in 0..10 {
        let _full = r.submit(|| {
            COUNT.fetch_add(1, Ordering::Relaxed);
        });
    }
    if r.pending() != 10 {
        return TestResult::Fail("submitted != pending");
    }
    if COUNT.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("callback ran before flush");
    }
    r.flush();
    if COUNT.load(Ordering::Relaxed) != 10 {
        return TestResult::Fail("flush did not run all callbacks");
    }
    if r.pending() != 0 {
        return TestResult::Fail("pending did not settle after flush");
    }
    if r.total_submitted() != 10 || r.total_drained() != 10 {
        return TestResult::Fail("submit/drain totals off");
    }
    r.pace(2, 500); // hint-only, no observable side effect
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_batched_reclaim_drains);

// ── extended rcu coverage ──────────────────────────────────────────
//
// Existing surface covers pin/unpin, defer-drop round-trip, basic
// hazard discipline, and one batched flush. These close the
// remaining invariants on `Atomic` / `Owned` / `Shared`, QSBR
// quiescence semantics, hazard-domain idle behaviour, and batched
// stats across multiple flushes.

fn smoke_rcu_atomic_null_starts_empty() -> TestResult {
    // `Atomic::null()` produces a cell that loads to a null `Shared`.
    use crate::Atomic;
    let cell: Atomic<u32> = Atomic::null();
    let g = crate::pin();
    let s = cell.load(&g);
    if !s.is_null() {
        return TestResult::Fail("Atomic::null() loaded non-null");
    }
    if s.as_ref().is_some() {
        return TestResult::Fail("null Shared::as_ref returned Some");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_atomic_null_starts_empty);

fn smoke_rcu_atomic_compare_and_set_success() -> TestResult {
    // CAS with the observed pointer as expected → succeeds, returns
    // the new `Shared`, and the old value gets deferred-dropped.
    use crate::{Atomic, Owned};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary(u32);
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    DROPS.store(0, Ordering::Relaxed);

    let cell = Atomic::new(Canary(1));
    {
        let g = crate::pin();
        let cur = cell.load(&g);
        let new = Owned::new(Canary(2));
        match cell.compare_and_set(cur, new, &g) {
            Ok(s) => {
                if let Some(v) = s.as_ref() {
                    if v.0 != 2 {
                        return TestResult::Fail("post-CAS value not v2");
                    }
                } else {
                    return TestResult::Fail("post-CAS Shared is null");
                }
            }
            Err(_) => return TestResult::Fail("CAS rejected matching expected"),
        }
    }
    crate::sync();
    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("displaced value didn't defer-drop after CAS+sync");
    }
    drop(cell);
    if DROPS.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("cell drop didn't reclaim live value");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_atomic_compare_and_set_success);

fn smoke_rcu_atomic_compare_and_set_failure_returns_owned() -> TestResult {
    // CAS with the wrong expected pointer → returns the supplied
    // Owned untouched + current Shared, so the caller can recover
    // both. No reclamation triggered.
    use crate::{Atomic, Owned, Shared};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    DROPS.store(0, Ordering::Relaxed);

    let cell: Atomic<Canary> = Atomic::new(Canary);
    let g = crate::pin();
    // Deliberately stale `expected`: a null Shared.
    let bogus: Shared<Canary> = Shared::null();
    let new = Owned::new(Canary);
    let recovered = match cell.compare_and_set(bogus, new, &g) {
        Ok(_) => return TestResult::Fail("CAS accepted a null expected against non-null cell"),
        Err((owned, current)) => {
            if current.is_null() {
                return TestResult::Fail("failure path reported current=null");
            }
            owned
        }
    };
    drop(g);
    // The recovered Owned has not been deferred-dropped (caller owns it);
    // dropping it directly must reclaim immediately.
    drop(recovered);
    if DROPS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("recovered Owned didn't drop immediately");
    }
    drop(cell);
    if DROPS.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("cell didn't reclaim live value on drop");
    }
    TestResult::Pass
}
kernel_test_in!(
    "rcu",
    smoke_rcu_atomic_compare_and_set_failure_returns_owned
);

fn smoke_rcu_owned_drops_immediately_if_unpublished() -> TestResult {
    // `Owned::new(...)` without store/CAS just drops the inner Box
    // when the Owned drops. No sync needed — it was never visible.
    use crate::Owned;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    DROPS.store(0, Ordering::Relaxed);
    {
        let _o = Owned::new(Canary);
    }
    if DROPS.load(Ordering::Relaxed) != 1 {
        TestResult::Fail("Owned drop didn't reclaim unpublished allocation")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("rcu", smoke_rcu_owned_drops_immediately_if_unpublished);

fn smoke_rcu_qsbr_multiple_defers_same_epoch_all_reclaim() -> TestResult {
    // Two values displaced by back-to-back stores in the same epoch
    // both reclaim after a single sync. Catches a fencepost where
    // only the most-recent deferred entry runs.
    use crate::{Atomic, Owned};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    DROPS.store(0, Ordering::Relaxed);

    let cell: Atomic<Canary> = Atomic::new(Canary);
    {
        let g = crate::pin();
        cell.store(Owned::new(Canary), &g); // displaces #1
        cell.store(Owned::new(Canary), &g); // displaces #2
        cell.store(Owned::new(Canary), &g); // displaces #3
    }
    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("displaced values reclaimed before sync");
    }
    crate::sync();
    if DROPS.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("all 3 displaced values must reclaim in one grace period");
    }
    drop(cell);
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_qsbr_multiple_defers_same_epoch_all_reclaim);

fn smoke_rcu_qsbr_defer_drop_while_pinned_waits() -> TestResult {
    // A standalone defer_drop while a reader is pinned must stay
    // queued until the reader unpins + sync runs.
    use crate::{defer_drop, Owned};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    DROPS.store(0, Ordering::Relaxed);

    let g_long = crate::pin();
    {
        let g = crate::pin();
        defer_drop(Owned::new(Canary), &g);
    }
    // g_long still alive; nothing reclaims even if we sync.
    crate::sync();
    if DROPS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("defer_drop reclaimed while a reader was pinned");
    }
    drop(g_long);
    crate::sync();
    if DROPS.load(Ordering::Relaxed) != 1 {
        TestResult::Fail("defer_drop didn't reclaim after pin release + sync")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("rcu", smoke_rcu_qsbr_defer_drop_while_pinned_waits);

fn smoke_rcu_qsbr_sync_is_idempotent() -> TestResult {
    // Two back-to-back syncs with nothing pending: second is a
    // cheap no-op, both return without blocking forever.
    let before = crate::qsbr::global_epoch();
    crate::sync();
    crate::sync();
    let after = crate::qsbr::global_epoch();
    if after > before {
        TestResult::Pass
    } else {
        TestResult::Fail("epoch didn't advance across two syncs")
    }
}
kernel_test_in!("rcu", smoke_rcu_qsbr_sync_is_idempotent);

// ── epoch ─────────────────────────────────────────────────────────

fn smoke_rcu_epoch_advance_monotonic() -> TestResult {
    // `epoch::advance()` returns a strictly higher value each call.
    let a = crate::epoch::advance();
    let b = crate::epoch::advance();
    let c = crate::epoch::advance();
    if b > a && c > b {
        TestResult::Pass
    } else {
        TestResult::Fail("epoch::advance is not monotonic")
    }
}
kernel_test_in!("rcu", smoke_rcu_epoch_advance_monotonic);

fn smoke_rcu_epoch_min_pinned_restored_after_drop() -> TestResult {
    // While pinned `min_pinned()` reflects the held epoch; after
    // the guard drops it returns to the sentinel.
    let sentinel = crate::epoch::min_pinned();
    {
        let _g = crate::epoch::pin();
        if crate::epoch::min_pinned() == sentinel {
            return TestResult::Fail("min_pinned still sentinel while pinned");
        }
    }
    if crate::epoch::min_pinned() != sentinel {
        TestResult::Fail("min_pinned didn't restore to sentinel after drop")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("rcu", smoke_rcu_epoch_min_pinned_restored_after_drop);

// ── hazard ────────────────────────────────────────────────────────

fn smoke_rcu_hazard_acquire_null_cell_returns_none() -> TestResult {
    // `domain.acquire(&cell)` on a null cell must return None
    // without panicking; the slot stays free for the next caller.
    use crate::hazard::HazardDomain;
    use core::sync::atomic::AtomicPtr;
    let domain = HazardDomain::new();
    let cell: AtomicPtr<u32> = AtomicPtr::new(core::ptr::null_mut());
    if domain.acquire(&cell).is_some() {
        TestResult::Fail("acquire on null cell returned Some")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("rcu", smoke_rcu_hazard_acquire_null_cell_returns_none);

// (Removed: smoke_rcu_hazard_partial_hold_blocks_only_held_entry —
// the existing `smoke_rcu_hazard_retired_but_held` already covers
// the held-vs-scan invariant. A two-entry partial-hold variant
// would duplicate coverage rather than add a new invariant.)

// ── batched ───────────────────────────────────────────────────────

fn smoke_rcu_batched_two_flushes_track_totals() -> TestResult {
    // Two submit-flush rounds: total_submitted + total_drained track
    // the running totals across both, pending settles to 0 each time.
    use crate::BatchedReclaimer;
    use core::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);
    N.store(0, Ordering::Relaxed);
    let r = BatchedReclaimer::new(0);

    for _ in 0..5 {
        let _ = r.submit(|| {
            N.fetch_add(1, Ordering::Relaxed);
        });
    }
    r.flush();
    if N.load(Ordering::Relaxed) != 5 || r.pending() != 0 {
        return TestResult::Fail("first round didn't drain");
    }

    for _ in 0..7 {
        let _ = r.submit(|| {
            N.fetch_add(1, Ordering::Relaxed);
        });
    }
    r.flush();
    if N.load(Ordering::Relaxed) != 12 {
        return TestResult::Fail("second round didn't drain");
    }
    if r.total_submitted() != 12 || r.total_drained() != 12 {
        return TestResult::Fail("totals didn't accumulate across two flushes");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_batched_two_flushes_track_totals);

fn smoke_rcu_batched_pending_tracks_unflushed() -> TestResult {
    // Stage-4 `BatchedReclaimer` has no `Drop` that drains — pending
    // callbacks are leaked on drop, by design (reclamation is the
    // dispatcher's job, not the reclaimer's). Pin the documented
    // behaviour so a future "auto-drain on drop" refactor stays
    // explicit (it would silently change leak semantics).
    use crate::BatchedReclaimer;
    use core::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);
    N.store(0, Ordering::Relaxed);
    let r = BatchedReclaimer::new(0);
    for _ in 0..3 {
        let _ = r.submit(|| {
            N.fetch_add(1, Ordering::Relaxed);
        });
    }
    if r.pending() != 3 {
        return TestResult::Fail("pending didn't track three submits");
    }
    if N.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("callback ran before flush");
    }
    // Flush is the only way to drain.
    r.flush();
    if r.pending() != 0 {
        return TestResult::Fail("flush left pending non-zero");
    }
    if N.load(Ordering::Relaxed) != 3 {
        TestResult::Fail("flush didn't run every callback")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("rcu", smoke_rcu_batched_pending_tracks_unflushed);

fn smoke_rcu_sync_refuses_while_caller_holds_a_guard() -> TestResult {
    // The one wait that can never be satisfied: `report_quiescent` no-ops
    // while this CPU has a live guard, so the caller's own CPU would never
    // cross the target epoch. Spec §3.3 forbids it outright.
    //
    // This is what the old eight-round cap was really guarding against,
    // and the cost was that it truncated the wait for every CORRECT caller
    // too — `sync()` returned as though a grace period had elapsed after a
    // few nanoseconds of spinning, which on SMP is long before any peer
    // can reach a poll boundary. Refusing by name is what lets the normal
    // path wait properly.
    let before = crate::sync_reader_held_count();
    let refused = {
        let _g = crate::pin();
        // A deadline in the past: were the guard NOT detected, this would
        // still return false, so the counter below is what actually
        // distinguishes "refused for the right reason" from "timed out".
        crate::sync_until(0)
    };
    if refused {
        return TestResult::Fail("sync_until claimed a grace period while a guard was held");
    }
    if crate::sync_reader_held_count() != before + 1 {
        return TestResult::Fail("guard-held refusal was not counted");
    }

    // With the guard dropped the same call must now succeed — but
    // against a REAL deadline, not an already-expired one. `sync_until(0)`
    // publishes a fresh target epoch and then gets exactly one
    // `all_cpus_past` check before the expired deadline forces `false`,
    // so it only ever passed when every peer happened to be idle at that
    // instant; any peer active in the census (an executor round, a boot
    // worker, an interrupt handler that rejoined it) failed it — see
    // #2669. A `true` return here still proves a grace period genuinely
    // elapsed, since `sync_until` only returns true after `all_cpus_past`.
    // One second is 10x the 100 ms stall-warning threshold; grace periods
    // complete at peer poll boundaries, far inside it.
    let deadline = narf_time::monotonic_ns() + 1_000_000_000;
    if !crate::sync_until(deadline) {
        return TestResult::Fail("sync_until failed with no guard held");
    }
    if crate::sync_reader_held_count() != before + 1 {
        return TestResult::Fail("a successful sync must not count as guard-held");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_sync_refuses_while_caller_holds_a_guard);

fn smoke_rcu_sync_waits_for_a_real_grace_period() -> TestResult {
    // `sync()` must return only once every active CPU has crossed the
    // epoch it published. The old implementation broke out of that loop
    // after eight rounds and returned anyway, so this invariant held only
    // by the accident of there being one CPU.
    let before = crate::qsbr::global_epoch();
    crate::sync();
    let after = crate::qsbr::global_epoch();
    if after <= before {
        return TestResult::Fail("sync() did not publish a new target epoch");
    }
    // Every CPU must be at or past the epoch sync() published. A CPU that
    // is idle publishes the u64::MAX "inactive" sentinel, so this holds
    // for parked APs too.
    let target = before + 1;
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        if crate::__test_last_quiescent(cpu) < target {
            return TestResult::Fail("sync() returned with a CPU behind the target epoch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_sync_waits_for_a_real_grace_period);

/// Interrupt and NMI entry on an idle CPU rejoin the grace-period census and
/// return to idle on exit; an entry nested inside one that rejoined (an NMI
/// in an interrupt) changes nothing, and an entry on a CPU that is not idle
/// changes nothing either. `exit_idle` rejoins and stays rejoined.
fn smoke_rcu_idle_exit_and_interrupt_entry_nest() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();
    let word = || crate::__test_last_quiescent(cpu);
    let result = narf_lib::sync::without_interrupts(|| {
        crate::report_idle();
        if word() != u64::MAX {
            return Err("report_idle did not leave the census");
        }
        let outer = crate::IrqEntry::enter();
        let rejoined = word();
        if rejoined == u64::MAX || rejoined > crate::qsbr::global_epoch() {
            return Err("interrupt entry on an idle CPU did not adopt the live epoch");
        }
        let nested = crate::IrqEntry::enter();
        drop(nested);
        if word() != rejoined {
            return Err("a nested entry's exit took the CPU out from under its outer entry");
        }
        drop(outer);
        if word() != u64::MAX {
            return Err("interrupt exit did not return the idle CPU to idle");
        }
        if !crate::exit_idle() || word() == u64::MAX {
            return Err("exit_idle did not rejoin an idle CPU");
        }
        let busy = crate::IrqEntry::enter();
        drop(busy);
        if word() == u64::MAX {
            return Err("an interrupt on a CPU that was not idle sent it idle");
        }
        if crate::exit_idle() {
            return Err("exit_idle reported a CPU that was not idle as idle");
        }
        Ok(())
    });
    crate::report_quiescent();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("rcu", smoke_rcu_idle_exit_and_interrupt_entry_nest);

/// A timer tick that interrupted user mode (`report_quiescent_from_user_tick`,
/// Linux `rcu_sched_clock_irq(user = 1)`) reports this CPU quiescent, opens
/// the epoch a waiting entry needs, and hands the entry to the reclaim worker
/// once its grace period is over. It never runs a destructor itself, and it
/// reports nothing while a read guard is live on the CPU.
fn smoke_rcu_user_tick_reports_and_hands_off() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn wake(_worker: usize) {}

    let cpu = narf_lib::percpu::current_cpu();
    let reported = || crate::__test_last_quiescent(cpu);
    DROPS.store(0, Ordering::Relaxed);
    crate::set_reclaim_offload(1, wake);
    let result = (|| {
        // Behind the live epoch by one, with one entry waiting.
        crate::report_quiescent();
        let before = reported();
        crate::retire_box(Box::new(Canary));
        crate::advance_epoch_if_pending();

        let guard = crate::pin();
        crate::report_quiescent_from_user_tick();
        let under_reader = reported();
        drop(guard);
        if under_reader != before {
            return Err("a tick reported quiescence under a live read guard");
        }

        crate::report_quiescent_from_user_tick();
        if reported() <= before {
            return Err("a tick from user mode reported no quiescent state");
        }

        // From here only ticks drive this CPU. A peer mid-poll reports in its
        // own time, so wait for the hand-off, bounded.
        let deadline = narf_time::monotonic_ns() + 1_000_000_000;
        loop {
            let dropped = DROPS.load(Ordering::Relaxed);
            crate::report_quiescent_from_user_tick();
            if DROPS.load(Ordering::Relaxed) != dropped {
                return Err("a tick ran a destructor instead of handing it to the worker");
            }
            let _ = crate::run_offloaded_reclaim();
            if DROPS.load(Ordering::Relaxed) == 1 {
                return Ok(());
            }
            if narf_time::monotonic_ns() >= deadline {
                return Err("ticks alone never handed an expired entry to the worker");
            }
            core::hint::spin_loop();
        }
    })();
    crate::clear_reclaim_offload();
    // Leave nothing behind for later tests.
    crate::sync();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("rcu", smoke_rcu_user_tick_reports_and_hands_off);

/// A CPU that retires something before every tick still gets its older
/// entries reclaimed: they are sealed off from the new ones, which have not
/// expired. Every entry's destructor runs exactly once.
fn smoke_rcu_user_tick_hands_off_under_steady_retirement() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const LIMIT: usize = 20_000;
    static FIRST: AtomicUsize = AtomicUsize::new(0);
    static LATER: AtomicUsize = AtomicUsize::new(0);
    struct Canary(&'static AtomicUsize);
    impl Drop for Canary {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn wake(_worker: usize) {}

    FIRST.store(0, Ordering::Relaxed);
    LATER.store(0, Ordering::Relaxed);
    crate::sync();
    crate::set_reclaim_offload(1, wake);
    crate::report_quiescent();
    crate::retire_box(Box::new(Canary(&FIRST)));
    let mut retired = 0;
    let deadline = narf_time::monotonic_ns() + 1_000_000_000;
    while FIRST.load(Ordering::Relaxed) == 0
        && retired < LIMIT
        && narf_time::monotonic_ns() < deadline
    {
        crate::retire_box(Box::new(Canary(&LATER)));
        retired += 1;
        crate::report_quiescent_from_user_tick();
        let _ = crate::run_offloaded_reclaim();
    }
    let first = FIRST.load(Ordering::Relaxed);
    let later = LATER.load(Ordering::Relaxed);
    crate::clear_reclaim_offload();
    crate::sync();
    if first != 1 {
        return TestResult::Fail("steady retirement kept an old entry from being reclaimed");
    }
    // The newest entry was only sealed by its own tick, never handed over.
    if later >= retired {
        return TestResult::Fail("a tick handed off an entry that had not expired");
    }
    if FIRST.load(Ordering::Relaxed) != 1 || LATER.load(Ordering::Relaxed) != retired {
        return TestResult::Fail("an entry was lost or reclaimed twice");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_user_tick_hands_off_under_steady_retirement);

/// While one CPU has not been quiescent since an object was retired, no
/// number of ticks hands the object to the worker, also not after a poll
/// boundary put this CPU's entries back together. Once that CPU has been, a
/// tick does.
fn smoke_rcu_user_tick_keeps_entries_a_lagging_cpu_may_read() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn wake(_worker: usize) {}
    let tick = || {
        crate::report_quiescent_from_user_tick();
        let _ = crate::run_offloaded_reclaim();
        DROPS.load(Ordering::Relaxed)
    };

    let online = narf_lib::smp::cpu_count() as usize;
    let Some(spare) = (online..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&c| !narf_lib::smp::is_online(c as u32))
    else {
        return TestResult::Skip("no offline CPU slot to stand in for a lagging CPU");
    };
    DROPS.store(0, Ordering::Relaxed);
    crate::sync();
    crate::set_reclaim_offload(1, wake);
    // Not epoch 0: a chain that lost track of its newest entry has that, too.
    let lagging = crate::qsbr::global_epoch();
    let result = (|| {
        if !crate::qsbr::__test_set_offline_cpu_quiescent(spare, lagging) {
            return Err("could not make the spare CPU lag");
        }
        crate::retire_box(Box::new(Canary));
        if (0..64).any(|_| tick() != 0) {
            return Err("a tick handed off an entry that a lagging CPU may read");
        }
        crate::retire_box(Box::new(Canary));
        crate::report_quiescent();
        if (0..64).any(|_| tick() != 0) {
            return Err("a tick after a poll boundary handed off an unexpired entry");
        }
        let _ = crate::qsbr::__test_set_offline_cpu_quiescent(spare, u64::MAX);
        let deadline = narf_time::monotonic_ns() + 1_000_000_000;
        while tick() < 2 && narf_time::monotonic_ns() < deadline {
            core::hint::spin_loop();
        }
        match DROPS.load(Ordering::Relaxed) {
            2 => Ok(()),
            _ => Err("the entries were not each reclaimed once after the CPU caught up"),
        }
    })();
    let _ = crate::qsbr::__test_set_offline_cpu_quiescent(spare, u64::MAX);
    crate::clear_reclaim_offload();
    crate::sync();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "rcu",
    smoke_rcu_user_tick_keeps_entries_a_lagging_cpu_may_read
);

/// With no reclaim worker installed a poll boundary runs expired destructors
/// inline. A tick must not, as it runs with interrupts masked: it reports the
/// quiescent state and leaves the entry for the next poll boundary.
fn smoke_rcu_user_tick_without_worker_leaves_destructors() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    crate::clear_reclaim_offload();
    // A poll boundary runs one batch: leave nothing older in front.
    crate::sync();
    DROPS.store(0, Ordering::Relaxed);
    crate::report_quiescent();
    crate::retire_box(Box::new(Canary));
    // The entry's epoch is no later than this, whatever other CPUs opened.
    let stamped_by = crate::qsbr::global_epoch();

    // Past that epoch on every CPU: the entry is expired from here on.
    let deadline = narf_time::monotonic_ns() + 1_000_000_000;
    loop {
        crate::advance_epoch_if_pending();
        crate::report_quiescent_from_user_tick();
        if crate::qsbr::census().min_quiescent > stamped_by {
            break;
        }
        if narf_time::monotonic_ns() >= deadline {
            crate::sync();
            return TestResult::Fail("ticks did not let the grace period complete");
        }
        core::hint::spin_loop();
    }
    crate::report_quiescent_from_user_tick();
    let from_tick = DROPS.load(Ordering::Relaxed);
    crate::report_quiescent();
    let from_boundary = DROPS.load(Ordering::Relaxed);
    crate::sync();
    if from_tick != 0 {
        return TestResult::Fail("a tick ran a destructor inline with no worker installed");
    }
    if from_boundary != 1 {
        return TestResult::Fail("the next poll boundary did not reclaim the expired entry");
    }
    TestResult::Pass
}
kernel_test_in!("rcu", smoke_rcu_user_tick_without_worker_leaves_destructors);

/// The grace-period mode (`/sys/kernel/rcu_expedited`, `rcu_normal`)
/// selects the path a wait takes. An expedited wait marks and interrupts
/// every CPU still behind its epoch (`synchronize_rcu_expedited` →
/// `rcu_exp_handler`); `rcu_normal` sends it down the normal path, which
/// interrupts nobody; `rcu_expedited` sends a plain `sync` down the
/// expedited one. A spare (offline) CPU slot is made to lag so the wait
/// has someone to kick, and is put back to the idle sentinel after.
fn smoke_rcu_expedited_path_follows_mode() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
    static KICKED: AtomicCpuMask = AtomicCpuMask::new();
    fn record(mask: &CpuMask) {
        KICKED.fetch_or(mask, Ordering::AcqRel);
    }
    let online = narf_lib::smp::cpu_count() as usize;
    let Some(spare) = (online..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&c| !narf_lib::smp::is_online(c as u32))
    else {
        return TestResult::Skip("no offline CPU slot to stand in for a lagging CPU");
    };
    let (exp, normal) = (crate::gp_mode::expedited(), crate::gp_mode::normal());
    let hook = crate::qsbr::__swap_expedite_kick_for_test(Some(record));
    let soon = || narf_time::monotonic_ns().saturating_add(2_000_000);
    let result = (|| {
        if !crate::qsbr::__test_set_offline_cpu_quiescent(spare, 0) {
            return Err("could not make the spare CPU lag");
        }
        crate::gp_mode::set_expedited(0);
        crate::gp_mode::set_normal(0);
        KICKED.store(&CpuMask::EMPTY, Ordering::Release);
        let before = crate::expedited_gp_count();
        if crate::sync_expedited_until(soon()) {
            return Err("a grace period completed while a CPU lagged it");
        }
        if crate::expedited_gp_count() != before + 1
            || !KICKED.contains(spare, Ordering::Acquire)
            || !crate::qsbr::__test_expedite_requested(spare, true)
        {
            return Err("an expedited wait did not mark and kick the lagging CPU");
        }
        // Counted rather than watched through the hook: a wait another CPU
        // began while the mode was expedited keeps re-kicking the spare.
        crate::gp_mode::set_normal(1);
        let before = crate::expedited_gp_count();
        let _ = crate::sync_expedited_until(soon());
        if crate::expedited_gp_count() != before {
            return Err("rcu_normal did not send an expedited wait down the normal path");
        }
        crate::gp_mode::set_normal(0);
        crate::gp_mode::set_expedited(1);
        KICKED.store(&CpuMask::EMPTY, Ordering::Release);
        let before = crate::expedited_gp_count();
        let _ = crate::sync_until(soon());
        if crate::expedited_gp_count() != before + 1 || !KICKED.contains(spare, Ordering::Acquire) {
            return Err("rcu_expedited did not expedite a plain sync");
        }
        crate::gp_mode::set_expedited(0);
        let before = crate::expedited_gp_count();
        let _ = crate::sync_until(soon());
        if crate::expedited_gp_count() != before {
            return Err("a plain sync took the expedited path by default");
        }
        Ok(())
    })();
    let _ = crate::qsbr::__test_set_offline_cpu_quiescent(spare, u64::MAX);
    let _ = crate::qsbr::__test_expedite_requested(spare, true);
    let _ = crate::qsbr::__swap_expedite_kick_for_test(hook);
    crate::gp_mode::set_expedited(exp);
    crate::gp_mode::set_normal(normal);
    crate::report_quiescent();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("rcu/gp_mode", smoke_rcu_expedited_path_follows_mode);
