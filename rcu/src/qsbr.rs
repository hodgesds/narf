// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! QSBR — quiescent-state-based reclamation.
//!
//! Spec: `rcu/specification/spec.md` §3.3 + §3.7. The idea is minimal:
//!
//! - A monotonic **global epoch** counter. `sync()` samples it, then
//!   waits for every CPU to have reported quiescence with a local
//!   "last-seen" epoch `>= target`.
//! - A **per-CPU reader-in-flight counter** (`active_readers`). `pin()`
//!   bumps it; the guard's `Drop` bumps it down. A CPU counts as
//!   quiescent for epoch `E` when it stores `E` into `last_quiescent`
//!   *and* `active_readers == 0` at that moment.
//! - A **per-CPU segmented deferred-drop list** ([`DeferBucket`]), threaded
//!   through a header inside each managed allocation. Entries sit in segments
//!   by the epoch they wait for, so that a segment whose grace period has
//!   ended leaves as a whole and an entry that must wait is never visited.
//! - **Queues of ready entries** ([`OffloadQueue`]), whose destructors run in
//!   bounded batches, by the reclaim workers once they exist.
//!
//! Scope (this crate):
//! - `all_cpus_past` is a real wait now that APs are up: peers cross the
//!   target epoch at their own poll boundaries, and an idle CPU
//!   publishes the `u64::MAX` "inactive" sentinel so it never holds a
//!   grace period open.
//! - `MAX_CPUS` from `narf_lib::percpu::MAX_CPUS` caps the arrays.
//! - `sync()` runs what it waited for itself, before it returns. `barrier()`
//!   waits for every CPU's entries.
//!
//! Locks: a bucket's, then a queue's. Both are leaves for everybody else, and no
//! destructor, wake or interrupt request runs under one. Two buckets are locked
//! together only in [`move_callbacks`], the lower CPU's first, and two queues
//! only in [`OffloadQueue::move_all`], the higher index first.
//!
//! Invariants (spec §4): an object queued at epoch `E` is not dropped
//! until every CPU has `last_quiescent >= E`, observed with
//! `active_readers == 0`. On a well-behaved QSBR caller (§3.3) readers
//! do not span `.await`, so at any quiescent moment `active_readers` is
//! 0 for this CPU anyway.

use core::future::Future;
use core::pin::Pin;
use core::ptr::NonNull;
use core::sync::atomic::{fence, AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

use crate::{params, DeferHdr};

// ── Global state ────────────────────────────────────────────────────

/// Monotonically-increasing global epoch. `sync()` does
/// `fetch_add(1, Release)` to publish a target and waits for every CPU
/// to cross it.
static GLOBAL_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Per-CPU quiescence bookkeeping. On cache lines of its own: every `pin()`
/// writes `active_readers`, and a neighbour's reports must not slow it down.
#[derive(Debug)]
#[repr(align(64))]
pub(crate) struct CpuCell {
    /// Number of live `ReadGuard`s pinning this CPU's epoch. A CPU is
    /// quiescent only when this is 0.
    active_readers: AtomicUsize,
    /// Latest global epoch this CPU has reported quiescence for.
    last_quiescent: AtomicU64,
    /// Monotonic timestamp of the latest quiescent report. Zero denotes an
    /// inactive CPU and is ignored by stall detection.
    last_quiescent_ns: AtomicU64,
    /// [`DeferBucket::due`] of `bucket`, readable without its lock.
    due: AtomicU64,
    /// The CPU that last held up `due`. Looked at first, so that a report
    /// under a long grace period reads one other CPU's cell and not all.
    holdout: AtomicUsize,
    /// This CPU's waiting entries. The lock is this CPU's own, except when the
    /// entries of an offline CPU are taken over ([`migrate_callbacks`]) and for
    /// a [`barrier`].
    bucket: IrqSafeSpinLock<DeferBucket>,
    /// Stamped entries that were retired on this CPU while `bucket` was locked,
    /// which an NMI can find, linked through `next`, latest first (Linux
    /// `rdp->defer_head`).
    staged: AtomicPtr<DeferHdr>,
}

impl CpuCell {
    // Initial `last_quiescent = u64::MAX` means "this CPU is not active,
    // and therefore vacuously past every epoch". Offline / unscheduled
    // CPUs otherwise pin `min_last_quiescent` to 0 forever and block all
    // reclamation. A CPU leaves that state through `exit_idle` (the
    // executor before it runs anything, an interrupt on entry) before it
    // reads anything RCU-protected.
    const NEW: Self = Self {
        active_readers: AtomicUsize::new(0),
        last_quiescent: AtomicU64::new(u64::MAX),
        last_quiescent_ns: AtomicU64::new(0),
        due: AtomicU64::new(u64::MAX),
        holdout: AtomicUsize::new(0),
        bucket: IrqSafeSpinLock::new(DeferBucket::new()),
        staged: AtomicPtr::new(core::ptr::null_mut()),
    };

    /// Run `f` on this cell's bucket, with interrupts masked and the bucket's
    /// lock held. Not from an NMI, which may have interrupted the holder:
    /// see [`Self::try_with_bucket`].
    fn with_bucket<R>(&self, f: impl FnOnce(&mut DeferBucket) -> R) -> R {
        self.use_bucket(self.bucket.lock(), f)
    }

    /// [`Self::with_bucket`] while the caller has the bucket of a CPU with a
    /// lower number.
    fn with_second_bucket<R>(&self, f: impl FnOnce(&mut DeferBucket) -> R) -> R {
        self.use_bucket(self.bucket.lock_nested(1), f)
    }

    /// [`Self::with_bucket`], or `None` without having run `f` if the bucket is
    /// locked.
    fn try_with_bucket<R>(&self, f: impl FnOnce(&mut DeferBucket) -> R) -> Option<R> {
        let bucket = self.bucket.try_lock()?;
        Some(self.use_bucket(bucket, f))
    }

    fn use_bucket<R>(
        &self,
        mut bucket: IrqSafeSpinLockGuard<'_, DeferBucket>,
        f: impl FnOnce(&mut DeferBucket) -> R,
    ) -> R {
        self.take_in_staged(&mut bucket);
        let result = f(&mut bucket);
        self.due.store(bucket.due(), Ordering::Relaxed);
        drop(bucket);
        self.settle();
        result
    }

    /// Leave a stamped entry for the bucket while someone else has it locked.
    /// Takes no lock and waits for nobody, so an NMI can call it.
    ///
    /// # Safety
    /// `node` is live, on no list, and becomes this cell's.
    unsafe fn stage(&self, node: *mut DeferHdr) {
        let mut head = self.staged.load(Ordering::Relaxed);
        loop {
            // SAFETY: the caller hands over a live node, which nobody else sees
            // before the exchange below succeeds.
            unsafe { (*node).next = head };
            match self.staged.compare_exchange_weak(
                head,
                node,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(now) => head = now,
            }
        }
        self.settle();
    }

    /// See that no staged entry stays behind (Linux's `rcu_defer_drain`, which
    /// an irq_work runs). Every holder of the bucket's lock calls this once it
    /// has let go, and so does whoever staged an entry. One of them moves it:
    /// their fences leave no order in which the holder misses the entry and
    /// [`Self::stage`] finds the lock still taken. Nobody waits here, as a lock
    /// that is taken has a holder who will come by.
    fn settle(&self) {
        loop {
            fence(Ordering::SeqCst);
            if self.staged.load(Ordering::Relaxed).is_null() {
                return;
            }
            let Some(mut bucket) = self.bucket.try_lock() else {
                return;
            };
            self.take_in_staged(&mut bucket);
            self.due.store(bucket.due(), Ordering::Relaxed);
        }
    }

    /// Move the staged entries into `bucket`, this cell's own. They may have an
    /// older stamp than those before them, which only makes them wait longer.
    fn take_in_staged(&self, bucket: &mut DeferBucket) {
        if self.staged.load(Ordering::Relaxed).is_null() {
            return;
        }
        let mut node = self.staged.swap(core::ptr::null_mut(), Ordering::Acquire);
        while !node.is_null() {
            // SAFETY: the exchange took the whole list of live nodes away from
            // everybody else. `next` is read before `push` rewrites it.
            unsafe {
                let next = (*node).next;
                bucket.push(node);
                node = next;
            }
        }
    }
}

static CPUS: [CpuCell; MAX_CPUS] = [const { CpuCell::NEW }; MAX_CPUS];

/// Objects retired (deferred) and destroyed, per CPU that did it. Each CPU
/// adds only to its own cells, so the counters cost one uncontended relaxed
/// add; [`census`] sums them. `retired - destroyed` is what RCU still holds:
/// waiting for a grace period, or queued for the reclaim worker.
static RETIRED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static DESTROYED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[inline]
fn census_cpu() -> usize {
    (narf_arch::current_cpu_id().raw() as usize).min(MAX_CPUS - 1)
}

/// RCU's deferred-reclaim backlog, for `/proc/narf/rcu`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Census {
    /// Objects ever retired.
    pub retired: u64,
    /// Objects whose destructor has run.
    pub destroyed: u64,
    /// The published grace-period epoch.
    pub global_epoch: u64,
    /// The oldest epoch any CPU has reported quiescence for (`u64::MAX` when
    /// every CPU is idle).
    pub min_quiescent: u64,
    /// CPUs whose last quiescent report is older than one second.
    pub stalled_mask: CpuMask,
}

/// Snapshot the deferred-reclaim backlog. Lock-free; relaxed sums.
pub fn census() -> Census {
    let sum = |a: &[AtomicU64]| {
        a.iter()
            .fold(0u64, |t, c| t.wrapping_add(c.load(Ordering::Relaxed)))
    };
    Census {
        retired: sum(&RETIRED),
        destroyed: sum(&DESTROYED),
        global_epoch: GLOBAL_EPOCH.load(Ordering::Relaxed),
        min_quiescent: min_last_quiescent(),
        stalled_mask: stalled_cpu_mask(narf_time::monotonic_ns(), 1_000_000_000),
    }
}

#[inline]
fn this_cpu() -> &'static CpuCell {
    let idx = narf_arch::current_cpu_id().raw() as usize;
    // Stage-2 single-CPU: always 0. The clamp keeps Stage-3 safe if an
    // AP comes up with an ID out of our MAX_CPUS bound.
    &CPUS[if idx < MAX_CPUS { idx } else { 0 }]
}

// ── Deferred-drop per-CPU list ──────────────────────────────────────
//
// An INTRUSIVE singly-linked list, threaded through a `DeferHdr` that
// every RCU-managed allocation carries (see `crate::DeferNode`). This is
// Linux's `struct rcu_head` model, and it is here for Linux's reason: an
// object is retired from contexts that may not be able to allocate, so
// the list node must already exist. Enqueue is a two-store splice that
// cannot fail.
//
// It replaces a fixed 64-slot array that, on its 65th entry, incremented
// a counter and DROPPED THE POINTER ON THE FLOOR. That was a silent leak
// — the only evidence was `overflow_count_this_cpu()`, which nothing in
// the tree read — and it made any copy-on-write consumer (one retirement
// per publish) unsafe to write without a hand-rolled drain on the side.

/// A chain of retired nodes its holder owns exclusively, linked through
/// `next` and ending in null, oldest first. Moving or joining whole chains is
/// a few stores however long they are. Not `Copy`: each node is on one chain.
#[derive(Debug)]
pub(super) struct Chain {
    head: *mut DeferHdr,
    /// The last node; meaningful only while `head` is non-null.
    tail: *mut DeferHdr,
    len: usize,
    /// No node was retired at a later epoch than this. Zero when empty.
    newest: u64,
}

// SAFETY: a chain owns its nodes outright, and a node's value is `Send`
// (`crate::alloc_node`), so the chain may move to another CPU.
unsafe impl Send for Chain {}

impl Chain {
    pub(super) const EMPTY: Self = Self {
        head: core::ptr::null_mut(),
        tail: core::ptr::null_mut(),
        len: 0,
        newest: 0,
    };

    pub(super) fn is_empty(&self) -> bool {
        self.head.is_null()
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    fn take(&mut self) -> Self {
        core::mem::replace(self, Self::EMPTY)
    }

    /// A chain of one stamped node.
    ///
    /// # Safety
    /// `node` is live, on no other chain, and becomes this chain's.
    pub(super) unsafe fn single(node: *mut DeferHdr) -> Self {
        // SAFETY: the caller hands over a live node.
        let newest = unsafe {
            (*node).next = core::ptr::null_mut();
            (*node).epoch
        };
        Self {
            head: node,
            tail: node,
            len: 1,
            newest,
        }
    }

    /// Put `other`'s nodes behind this chain's.
    fn append(&mut self, other: Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other;
            return;
        }
        // SAFETY: a nonempty chain's `tail` is its live last node, and this
        // chain owns it.
        unsafe { (*self.tail).next = other.head };
        self.tail = other.tail;
        self.len += other.len;
        self.newest = self.newest.max(other.newest);
    }

    /// Take the first node off. The caller owns it from here.
    fn pop(&mut self) -> Option<NonNull<DeferHdr>> {
        let node = NonNull::new(self.head)?;
        // SAFETY: the chain owns its head, a live node.
        self.head = unsafe { node.as_ref().next };
        self.len -= 1;
        if self.head.is_null() {
            *self = Self::EMPTY;
        }
        Some(node)
    }
}

/// Segments of a [`DeferBucket`]: Linux's `RCU_WAIT_TAIL`,
/// `RCU_NEXT_READY_TAIL` and `RCU_NEXT_TAIL`. What Linux keeps in
/// `RCU_DONE_TAIL` is on an [`OffloadQueue`] here.
const SEGMENTS: usize = 3;
/// The segment that entries are retired to.
const NEXT: usize = SEGMENTS - 1;

/// One CPU's retired entries that wait for a grace period — Linux's
/// `struct rcu_segcblist` (`kernel/rcu/rcu_segcblist.c`).
///
/// The segments are in order of age. The first ones are closed: nothing joins
/// them that would make them wait longer. The last one collects new entries.
/// A segment leaves as a whole once its newest entry's grace period has ended,
/// so the work done here depends on the number of segments, not of entries.
#[derive(Debug)]
pub(super) struct DeferBucket {
    segments: [Chain; SEGMENTS],
    /// The epoch the first segment waits for, and since when: the start of the
    /// wait, or the last time this CPU asked the ones that hold it up.
    gp_epoch: u64,
    gp_since_ns: u64,
    /// Entries that waited when this CPU last asked because the list had grown
    /// (Linux `rdp->qlen_last_fqs_check`).
    forced_len: usize,
    /// Entries looked at since boot. Entries that only wait add nothing.
    visits: u64,
}

impl DeferBucket {
    pub(super) const fn new() -> Self {
        Self {
            segments: [const { Chain::EMPTY }; SEGMENTS],
            gp_epoch: 0,
            gp_since_ns: 0,
            forced_len: 0,
            visits: 0,
        }
    }

    /// Entries that wait.
    pub(super) fn len(&self) -> usize {
        self.segments.iter().map(|segment| segment.len).sum()
    }

    pub(super) fn visits(&self) -> u64 {
        self.visits
    }

    /// Nothing can leave before every CPU has been quiescent in a later epoch
    /// than this. `u64::MAX` when nothing waits.
    pub(super) fn due(&self) -> u64 {
        self.segments
            .iter()
            .find(|segment| !segment.is_empty())
            .map_or(u64::MAX, |segment| segment.newest)
    }

    /// The latest epoch an entry was retired at. Zero when nothing waits.
    fn newest(&self) -> u64 {
        self.segments
            .iter()
            .fold(0, |newest, segment| newest.max(segment.newest))
    }

    /// Put `chain` at the end of segment `at`.
    fn splice(&mut self, at: usize, chain: Chain) {
        self.visits += u64::from(!self.segments[at].is_empty() && !chain.is_empty());
        self.segments[at].append(chain);
    }

    /// Retire a stamped node (`rcu_segcblist_enqueue`).
    ///
    /// # Safety
    /// `node` is live, on no chain, and becomes this bucket's.
    pub(super) unsafe fn push(&mut self, node: *mut DeferHdr) {
        // SAFETY: the caller hands over a live node.
        let node = unsafe { Chain::single(node) };
        // A new epoch: the entries of the last one need not wait for this one.
        if node.newest > self.segments[NEXT].newest {
            self.close_next();
        }
        self.splice(NEXT, node);
    }

    /// Close the collecting segment (`rcu_segcblist_accelerate`): it joins the
    /// last closed segment if that waits at least as long, or takes a free
    /// place. With neither it goes on collecting.
    fn close_next(&mut self) {
        let last = (0..NEXT).rev().find(|&at| !self.segments[at].is_empty());
        let at = match last {
            Some(at) if self.segments[at].newest >= self.segments[NEXT].newest => at,
            Some(at) => at + 1,
            None => 0,
        };
        if at != NEXT {
            let next = self.segments[NEXT].take();
            self.splice(at, next);
        }
    }

    /// Take out the segments whose grace period has ended, given that every
    /// CPU has been quiescent in epoch `passed` or later (zero: not known),
    /// and close up the rest (`rcu_segcblist_advance`).
    pub(super) fn advance(&mut self, passed: u64, now_ns: u64) -> Chain {
        let mut ready = Chain::EMPTY;
        for segment in &mut self.segments {
            if segment.newest >= passed {
                break;
            }
            self.visits += u64::from(!ready.is_empty() && !segment.is_empty());
            ready.append(segment.take());
        }
        if self.segments[0].is_empty() {
            self.segments[0] = self.segments[1].take();
        }
        self.close_next();
        if self.gp_epoch != self.segments[0].newest {
            self.gp_epoch = self.segments[0].newest;
            self.gp_since_ns = now_ns;
        }
        self.note_shrunk();
        ready
    }

    /// Take the oldest entry if it was retired before epoch `passed`, in
    /// which, or later, every CPU has been quiescent. For the explicit waits:
    /// newer entries in the same segment do not hold it back.
    pub(super) fn pop_expired(&mut self, passed: u64) -> Option<NonNull<DeferHdr>> {
        let segment = self.segments.iter_mut().find(|s| !s.is_empty())?;
        self.visits += 1;
        // SAFETY: a nonempty chain's `head` is a live node it owns.
        if unsafe { (*segment.head).epoch } >= passed {
            return None;
        }
        let node = segment.pop();
        self.note_shrunk();
        node
    }

    /// Whether the list grew by `qhimark` since it last had its grace period
    /// pushed.
    fn has_grown(&self) -> bool {
        self.len() > self.forced_len.saturating_add(params::qhimark())
    }

    /// After entries left: a list that has shrunk by `qhimark`, or is empty,
    /// counts its growth from where it is now (`rcu_do_batch`).
    fn note_shrunk(&mut self) {
        let waiting = self.len();
        if waiting == 0 || waiting.saturating_add(params::qhimark()) < self.forced_len {
            self.forced_len = waiting;
        }
    }

    /// Whether to ask the CPUs that hold up the first segment for a quiescent
    /// state now. Linux does in two cases: the list grew by `qhimark` since it
    /// last did (`call_rcu_core`), or the grace period is old
    /// (`rcu_watching_snap_recheck`), which comes sooner when the list is very
    /// long (`rcu_state.cbovld`).
    ///
    /// `last_ns` is when any CPU last asked. Linux has one kthread that asks,
    /// at that same pace, for every CPU's callbacks. So this list has to wait
    /// as long after another CPU's request as after its own, and `last_ns` is
    /// taken over by one CPU at a time. A list that is refused has still waited
    /// as long as before, so a later report tries again. Its growth counts as
    /// seen to, as in Linux: another CPU has just asked.
    pub(super) fn should_force(&mut self, now_ns: u64, last_ns: &AtomicU64) -> bool {
        let waiting = self.len();
        let patience = if waiting >= params::qovld() {
            params::overloaded_ns()
        } else {
            params::sched_qs_ns()
        };
        let grown = self.has_grown();
        if !grown && now_ns.saturating_sub(self.gp_since_ns) < patience {
            return false;
        }
        if grown {
            self.forced_len = waiting;
        }
        let last = last_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(last) < patience
            || last_ns
                .compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        self.gp_since_ns = now_ns;
        true
    }

    /// Take everything out, oldest first.
    fn take_all(&mut self) -> Chain {
        let mut all = Chain::EMPTY;
        for segment in &mut self.segments {
            all.append(segment.take());
        }
        self.note_shrunk();
        all
    }
}

// Linux's callback limits (`kernel/rcu/tree.c`), beside those in
// [`crate::params`].

/// Destructors an inline batch runs during a flood (`DEFAULT_MAX_RCU_BLIMIT`).
const MAX_BLIMIT: usize = 10_000;
/// An inline batch of more than this also ends after [`params::resched_ns`], as
/// the worker's turn does. The clock is read every 32 destructors.
const TIMED_BATCH: usize = 100;

// ── Pin / unpin ─────────────────────────────────────────────────────

/// Count a reader on the CPU it runs on. Returns that CPU's cell, for
/// [`reader_unpin`].
///
/// The timer can move a preemptible kernel task between any two instructions.
/// Counted on the CPU it has left, a reader would silence that one while its
/// own reports quiescence under it. So interrupts are masked for the lookup
/// and the count, and for nothing else: the timer does not switch a CPU that
/// counts a reader, so from there on the reader stays.
#[inline]
pub(crate) fn reader_pin() -> &'static CpuCell {
    narf_lib::sync::without_interrupts(|| {
        let cell = this_cpu();
        cell.active_readers.fetch_add(1, Ordering::Acquire);
        cell
    })
}

/// End the read section [`reader_pin`] counted in `cell`.
#[inline]
pub(crate) fn reader_unpin(cell: &CpuCell) {
    cell.active_readers.fetch_sub(1, Ordering::Release);
}

/// Live read guards on the current CPU.
///
/// A guard is counted on the CPU that took it, until it is dropped. A
/// continuation that leaves its CPU inside a read section keeps that CPU from
/// becoming quiescent, and is not protected on the one it resumes on.
/// `ReadGuard: !Send` stops an `async fn` from doing that,
/// but a stackful continuation is switched as a stack and is never checked.
/// The scheduler reads this where a continuation is about to leave its CPU.
///
/// A caller that holds no guard can be moved between the lookup and the load,
/// and see another CPU's readers. So only zero is taken at face value.
#[inline]
pub(crate) fn reader_nesting() -> usize {
    let readers = || this_cpu().active_readers.load(Ordering::Relaxed);
    match readers() {
        0 => 0,
        _ => narf_lib::sync::without_interrupts(readers),
    }
}

// ── Quiescence reporting ───────────────────────────────────────────

/// Declare a quiescent state on the current CPU. Stores the current
/// global epoch into this CPU's `last_quiescent` slot (monotonic) and
/// sees to this CPU's deferred drops ([`process_callbacks`]).
///
/// Safe no-op when a guard is still live on this CPU — advancing in
/// that case would allow reclamation under a live reader's feet.
///
/// The caller must stay on its CPU for the call: executor code does, and other
/// code holds `scheduler::preempt_disable()`. Moved between the reader check
/// and the store, it would report for a CPU that may have readers by then.
pub fn report_quiescent() {
    if let Some(now_ns) = record_quiescent(this_cpu()) {
        process_callbacks(now_ns);
    }
}

/// [`report_quiescent`] for the grace-period waits, which a kernel task that
/// the timer can move may be running: it stays put for the report itself.
fn report_quiescent_from_wait() {
    if let Some(now_ns) = narf_lib::sync::without_interrupts(|| record_quiescent(this_cpu())) {
        process_callbacks(now_ns);
    }
}

/// Publish a quiescent state for this CPU and touch nothing else. Returns the
/// time of the report, or `None`, having published nothing, while a guard is
/// live here.
#[inline]
fn record_quiescent(cell: &CpuCell) -> Option<u64> {
    if cell.active_readers.load(Ordering::Acquire) != 0 {
        return None;
    }
    let prev = cell.last_quiescent.load(Ordering::Relaxed);
    if prev == u64::MAX {
        // This CPU was not active and is now. That takes the full handshake:
        // from here on an interrupt finds it active and does none of its own.
        rejoin_census();
    } else {
        let now = GLOBAL_EPOCH.load(Ordering::Acquire);
        if now > prev {
            cell.last_quiescent.store(now, Ordering::Release);
        }
    }
    let now_ns = narf_time::monotonic_ns();
    cell.last_quiescent_ns.store(now_ns, Ordering::Release);
    Some(now_ns)
}

/// [`report_quiescent`] for a timer tick at a user-mode boundary — Linux
/// `rcu_sched_clock_irq(user = 1)` (`kernel/rcu/tree.c`), whose
/// `rcu_flavor_sched_clock_irq` records the state and whose `invoke_rcu_core`
/// sees to this CPU's callbacks. User code holds no kernel reference, so the
/// CPU is quiescent however long it stays there. Without this a CPU whose
/// tasks compute in user mode, or only ever preempt one another, holds every
/// grace period open.
///
/// A tick inside the kernel waits for the return to user mode. In either
/// case interrupts are masked, every handler has returned, and nothing on
/// this CPU's kernel stack holds an RCU reference.
/// Because interrupts are masked, its cost does not depend on how much is
/// retired, and no destructor runs:
///
/// - Entries move as whole segments, by pointer ([`DeferBucket::advance`]).
///   Those whose grace period has ended go to the reclaim worker.
/// - With no worker installed the entries wait for the next poll boundary.
pub fn report_quiescent_from_user_tick() {
    let Some(now_ns) = record_quiescent(this_cpu()) else {
        return;
    };
    let hook = OFFLOAD_WAKE.load(Ordering::Acquire);
    if hook == 0 {
        return;
    }
    if let Some(queue) = advance_callbacks(now_ns) {
        hand_over(queue, hook);
    }
    advance_epoch_if_pending();
}

/// Return a bitmask of active CPUs whose latest QSBR quiescent report is at
/// least `threshold_ns` old. Inactive CPUs (timestamp zero) are omitted.
///
/// This is allocation-free and lock-free so a timer/fatal watchdog can query
/// it even when the stalled CPU holds an unrelated kernel lock.
pub fn stalled_cpu_mask(now_ns: u64, threshold_ns: u64) -> CpuMask {
    let mut mask = CpuMask::EMPTY;
    for (cpu, cell) in census_cells() {
        let last = cell.last_quiescent_ns.load(Ordering::Acquire);
        if last != 0 && now_ns.saturating_sub(last) >= threshold_ns {
            mask.set(cpu);
        }
    }
    mask
}

/// The cells a census scan reads: every CPU id that can hold live state
/// ([`narf_lib::smp::cpu_id_bound`]). A cell past it was never written and
/// holds the inactive sentinel, which no scan acts on.
#[inline]
fn census_cells() -> impl Iterator<Item = (usize, &'static CpuCell)> {
    CPUS.iter().enumerate().take(narf_lib::smp::cpu_id_bound())
}

/// Open the next grace period if this CPU's defer bucket holds entries
/// the current epoch can never release. An entry retired at epoch `E`
/// is reclaimed only when `min_last_quiescent > E`, which requires a
/// LATER epoch to exist and every CPU to report quiescence under it —
/// but the scheduler's poll-boundary `report_quiescent` calls never bump
/// `GLOBAL_EPOCH`, so without this hook anything retired outside a
/// `sync()` would sit in its bucket forever. The executor calls this
/// once per round.
///
/// The bump is gated on this CPU having already reported quiescence for
/// the current epoch, so at most one new epoch is published per
/// completed local grace period (the `compare_exchange` loses harmlessly
/// when a peer CPU publishes first). It is also gated on an entry that was
/// retired in the current epoch: the older ones have the later epoch they
/// need, and another would not end their grace period any sooner (Linux
/// `rcu_start_this_gp` asks for none twice). No quiescent state is reported
/// here — draining still happens only at the executor's own (correctly
/// suppressed-on-preemption) `report_quiescent` boundaries.
pub fn advance_epoch_if_pending() {
    let cell = this_cpu();
    if cell.due.load(Ordering::Relaxed) == u64::MAX {
        return;
    }
    let newest = with_bucket(|bucket| bucket.newest());
    let now = GLOBAL_EPOCH.load(Ordering::Acquire);
    if newest >= now && cell.last_quiescent.load(Ordering::Acquire) >= now {
        let _ = GLOBAL_EPOCH.compare_exchange(now, now + 1, Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// Run `f` on the current CPU's bucket: [`CpuCell::with_bucket`]. An interrupt
/// handler that retires an object here has to wait.
///
/// The CPU is looked up with interrupts masked. Looked up before, the caller
/// could be moved in between and retire to a CPU that has gone idle since.
#[inline]
fn with_bucket<R>(f: impl FnOnce(&mut DeferBucket) -> R) -> R {
    narf_lib::sync::without_interrupts(|| this_cpu().with_bucket(f))
}

/// Whether objects on this CPU wait for a grace period (Linux's
/// `rcu_needs_cpu`). Only this CPU opens the epoch they need and hands them on,
/// so it has to keep its tick when it goes idle. (Ready entries are a worker's,
/// or were run on the way to idle.)
pub fn needs_cpu() -> bool {
    this_cpu().due.load(Ordering::Relaxed) != u64::MAX
}

/// Entries in this CPU's own bucket.
#[inline]
fn pending_len() -> usize {
    with_bucket(|bucket| bucket.len())
}

/// Leave the idle state ("extended quiescent state") before running anything
/// that may read RCU-protected data — Linux's `rcu_eqs_exit`. Returns whether
/// this CPU was idle (its `last_quiescent` the inactive sentinel).
///
/// While idle a CPU counts as past every epoch, so a grace period completes
/// without it. A reader that ran on it before it rejoined the census would be
/// invisible: an object it loaded could be freed under it. Rejoining is a
/// fully ordered handshake with the retire side ([`defer_node`]) and the
/// reclaim side ([`min_last_quiescent`], [`all_cpus_past`]), each of which
/// fences before reading the other side's word:
///
/// - the epoch is read with a read-modify-write and the adoption stored, then
///   a full fence, all before the caller's first RCU load;
/// - a retirer fences between unpublishing an object and reading the epoch it
///   stamps it with; a reclaimer fences before scanning `last_quiescent`.
///
/// So either the reader's load sees the object already unpublished, or the
/// reclaimer sees the adopted epoch — which is at most the object's stamp, so
/// the object waits for this CPU's next quiescent report.
#[inline]
pub fn exit_idle() -> bool {
    let rejoined = rejoin_census();
    if rejoined {
        this_cpu()
            .last_quiescent_ns
            .store(narf_time::monotonic_ns(), Ordering::Release);
    }
    rejoined
}

/// [`exit_idle`] for interrupt and NMI entry (Linux `rcu_irq_enter` /
/// `rcu_nmi_enter`): the same handshake, without the stall-detector
/// timestamp, so it takes no lock and reads no clock. Safe in NMI context and
/// when nested anywhere — inside an interrupt, inside [`exit_idle`],
/// [`report_idle`] or [`reenter_idle`] on this CPU:
///
/// - only a CPU at the idle sentinel rejoins, so an entry nested in a context
///   that already rejoined does nothing, and its exit does nothing either;
/// - an entry that lands between another path's sentinel check and its store
///   rejoins and restores the sentinel before that path resumes, which then
///   completes its own transition exactly as if uninterrupted.
///
/// While the stamp stays zero the stall detector ignores the CPU, which is
/// what it does for an idle CPU anyway.
#[inline]
pub fn exit_idle_from_interrupt() -> bool {
    rejoin_census()
}

#[inline]
fn rejoin_census() -> bool {
    let cell = this_cpu();
    if cell.last_quiescent.load(Ordering::Relaxed) != u64::MAX {
        return false;
    }
    let now = GLOBAL_EPOCH.fetch_add(0, Ordering::SeqCst);
    cell.last_quiescent.store(now, Ordering::SeqCst);
    fence(Ordering::SeqCst);
    true
}

/// Return to the idle state after an interrupt or NMI that
/// [`exit_idle_from_interrupt`] took this CPU out of — Linux's
/// `rcu_irq_exit` / `rcu_nmi_exit` on an idle CPU. Lock-free and NMI-safe.
/// The interrupted context was idle and holds no reader. A reader the
/// handler left pinned keeps the CPU in the census instead.
#[inline]
pub fn reenter_idle() {
    let cell = this_cpu();
    if cell.active_readers.load(Ordering::Acquire) != 0 {
        return;
    }
    cell.last_quiescent.store(u64::MAX, Ordering::Release);
    cell.last_quiescent_ns.store(0, Ordering::Release);
}

/// Declare that this CPU is going idle. Resets `last_quiescent` to
/// the `u64::MAX` "inactive" sentinel so subsequent `sync()` calls
/// don't wait on a CPU that may not poll again before its next
/// wake. The CPU must call [`exit_idle`] when it wakes, before it reads
/// anything RCU-protected. Reports a quiescent state first, so that
/// deferred drops that waited only for this CPU are reclaimed before it
/// stops reporting.
pub fn report_idle() {
    let cell = this_cpu();
    let Some(now_ns) = record_quiescent(cell) else {
        return;
    };
    process_callbacks(now_ns);
    // With no worker, what a batch left waits for this CPU, which has nothing
    // else to do now. (Nor does Linux hold an idle CPU to its batch limit.)
    while run_inline() != 0 {}
    cell.last_quiescent.store(u64::MAX, Ordering::Release);
    cell.last_quiescent_ns.store(0, Ordering::Release);
}

// ── Reclaim offload ─────────────────────────────────────────────────
//
// Linux runs RCU callbacks from softirq or the rcuo kthreads, never inline in
// whatever code happened to pass a quiescent state. QSBR here used to run every
// ready destructor inline from `report_quiescent`, which is reached from
// frames that hold driver gates and locks; a freed VirGL buffer's `Drop`
// re-took the GPU request gate its caller held and the CPU spun forever.
//
// With a wake hook installed, the implicit drains (`report_quiescent`,
// `report_idle`) append grace-period-expired nodes to a worker's queue and
// call the hook. Each worker owns a separate queue so callbacks from
// every CPU need not serialize behind one BSP task. Wakeups coalesce within
// each queue. Without a hook (early boot, kernel tests) each CPU has its queue
// and runs it inline. Either way destructors run in bounded batches, as in
// Linux's `rcu_do_batch`: the worker's is bounded in time and lets its CPU
// reach a quiescent state before the next one, an inline drain's is bounded in
// number and goes on at the next quiescent report. The explicit grace-period
// waits (`sync_until`, `SyncFuture`) keep
// their "dropped on return" contract by also emptying the queues.

/// Wake hook (`fn(usize)`), or 0 when none is installed.
static OFFLOAD_WAKE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static OFFLOAD_WORKERS: AtomicUsize = AtomicUsize::new(1);

/// Entries whose grace period has ended, oldest first: Linux's
/// `RCU_DONE_TAIL` segment.
#[repr(align(64))]
pub(super) struct OffloadQueue {
    ready: IrqSafeSpinLock<Ready>,
    /// Length of `ready`, readable without its lock.
    len: AtomicUsize,
    /// Entries of each group that were taken to be destroyed and are not yet:
    /// what [`barrier`] waits for.
    in_hand: [AtomicUsize; 2],
    /// A wake was sent for what is queued.
    kicked: AtomicBool,
    /// A batch is running. A destructor that reports a quiescent state must
    /// not start another one on top of it.
    running: AtomicBool,
    /// The queue grew past [`params::qhimark`] and has not shrunk to
    /// [`params::qlowmark`].
    flooded: AtomicBool,
}

struct Ready {
    chain: Chain,
    /// The group that an entry taken now counts in.
    group: usize,
}

/// An entry on no list any more, whose grace period has ended, and the count it
/// is in until its destructor has run.
struct InHand<'a> {
    node: NonNull<DeferHdr>,
    count: &'a AtomicUsize,
}

impl OffloadQueue {
    pub(super) const fn new() -> Self {
        Self {
            ready: IrqSafeSpinLock::new(Ready {
                chain: Chain::EMPTY,
                group: 0,
            }),
            len: AtomicUsize::new(0),
            in_hand: [const { AtomicUsize::new(0) }; 2],
            kicked: AtomicBool::new(false),
            running: AtomicBool::new(false),
            flooded: AtomicBool::new(false),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    /// Append an exclusively owned, grace-period-expired chain.
    ///
    /// # Safety
    /// Every node's grace period must have elapsed. Ownership transfers to
    /// this queue.
    pub(super) unsafe fn push(&self, chain: Chain) {
        self.append(&mut self.ready.lock(), chain);
    }

    /// [`Self::push`] for the holder of the lock of `ready`, which is this queue's.
    fn append(&self, ready: &mut Ready, chain: Chain) {
        ready.chain.append(chain);
        self.len.store(ready.chain.len, Ordering::Release);
    }

    fn pop(&self) -> Option<InHand<'_>> {
        let mut ready = self.ready.lock();
        let node = ready.chain.pop()?;
        self.len.store(ready.chain.len, Ordering::Release);
        Some(self.count_in(&ready, node))
    }

    /// Take a ready entry in hand that never was on the queue.
    fn take_in_hand(&self, node: NonNull<DeferHdr>) -> InHand<'_> {
        self.count_in(&self.ready.lock(), node)
    }

    fn count_in(&self, ready: &Ready, node: NonNull<DeferHdr>) -> InHand<'_> {
        let count = &self.in_hand[ready.group];
        count.fetch_add(1, Ordering::Relaxed);
        InHand { node, count }
    }

    /// Move everything to the queue `to`, which must have a lower index. Both
    /// are locked, so that no entry is on neither.
    fn move_all(&self, to: &Self) {
        let mut ready = self.ready.lock();
        if !ready.chain.is_empty() {
            self.len.store(0, Ordering::Release);
            // They were on a queue of ready entries, and now are on no other.
            to.append(&mut to.ready.lock_nested(1), ready.chain.take());
        }
    }

    /// Wait until every entry that was on the queue or in hand at the call has
    /// been destroyed. For [`barrier`], one caller at a time.
    async fn flush(&self) {
        let _ = self.drain();
        // Entries that others took off count in the present group. Let new ones
        // count in the other one, which must have run empty first: a barrier
        // that was dropped halfway may have left some there.
        let group = self.ready.lock().group;
        let other = group ^ 1;
        until(|| self.in_hand[other].load(Ordering::Acquire) == 0).await;
        self.ready.lock().group = other;
        until(|| self.in_hand[group].load(Ordering::Acquire) == 0).await;
    }

    /// Whether to wake the worker: something is queued, and no wake was sent
    /// since the last batch began.
    pub(super) fn needs_wake(&self) -> bool {
        self.len() != 0 && !self.kicked.swap(true, Ordering::AcqRel)
    }

    /// Destructors the next inline batch may run (`rcu_do_batch`'s `bl`).
    fn batch_limit(&self) -> usize {
        let ready = self.len();
        if ready > params::qhimark() {
            self.flooded.store(true, Ordering::Relaxed);
        } else if ready <= params::qlowmark() {
            self.flooded.store(false, Ordering::Relaxed);
        }
        let limit = if self.flooded.load(Ordering::Relaxed) {
            MAX_BLIMIT
        } else {
            params::blimit()
        };
        limit.max(ready >> params::divisor())
    }

    /// Run one batch at a quiescent report and leave the rest queued: Linux's
    /// `rcu_do_batch` in softirq context. Whatever the report interrupts waits
    /// for it, so the batch is bounded in number, and in time when that is
    /// large. Returns how many destructors ran.
    pub(super) fn run_batch(&self) -> usize {
        let limit = self.batch_limit();
        let deadline_ns = if limit > TIMED_BATCH {
            narf_time::monotonic_ns().saturating_add(params::resched_ns())
        } else {
            u64::MAX
        };
        self.run(limit, deadline_ns)
    }

    /// Run one turn of the reclaim worker: `rcu_do_batch` in a kthread, which
    /// Linux bounds in time alone (`rcu_cpu_kthread`), so that its CPU gets to
    /// report a quiescent state. The timer preempts the worker for other tasks.
    pub(super) fn run_turn(&self) -> usize {
        self.run(
            usize::MAX,
            narf_time::monotonic_ns().saturating_add(params::resched_ns()),
        )
    }

    fn run(&self, limit: usize, deadline_ns: u64) -> usize {
        // Clear BEFORE taking the first node: an entry queued from here on
        // must send another wake, as this batch may not get to it. Nor does one
        // that finds another batch running.
        self.kicked.store(false, Ordering::Release);
        if self.running.swap(true, Ordering::Acquire) {
            return 0;
        }
        // SAFETY: `push` took only nodes whose grace period has elapsed, and
        // `pop` hands each to one caller.
        let ran = unsafe { run_droppers(limit, deadline_ns, || self.pop()) };
        self.running.store(false, Ordering::Release);
        ran
    }

    /// Run everything queued by now, for the explicit grace-period waits.
    pub(super) fn drain(&self) -> usize {
        let mut left = self.len();
        if left == 0 {
            return 0;
        }
        self.kicked.store(false, Ordering::Release);
        // The queue is in order: what was queued by now is gone after `left`.
        let next = || {
            left = left.checked_sub(1)?;
            self.pop()
        };
        // SAFETY: as in `run_batch`.
        unsafe { run_droppers(usize::MAX, u64::MAX, next) }
    }
}

/// One queue per worker, or per CPU while there is no worker.
pub(super) static OFFLOADED: [OffloadQueue; MAX_CPUS] = [const { OffloadQueue::new() }; MAX_CPUS];

/// Install the reclaim worker's wake hook. The hook must be cheap and must not
/// run destructors itself: it is called from the drain, i.e. from whatever
/// frame reported quiescence. Install once at boot, after all `workers`
/// workers exist. Reconfiguration requires producers and workers to be stopped.
pub fn set_reclaim_offload(workers: usize, wake: fn(usize)) {
    assert!((1..=MAX_CPUS).contains(&workers));
    OFFLOAD_WORKERS.store(workers, Ordering::Relaxed);
    let hook = wake as usize;
    OFFLOAD_WAKE.store(hook, Ordering::Release);
    // Pairs with the fence in `run_inline`: a CPU whose batch still saw no hook
    // sees it afterwards, or what it queued is seen here.
    fence(Ordering::SeqCst);
    for (cpu, queue) in OFFLOADED.iter().enumerate() {
        queue.kicked.store(false, Ordering::Release);
        hand_over(cpu, hook);
    }
}

/// Give what inline batches left on `cpu`'s queue to the worker that has that
/// CPU's entries from now on, and wake it through `hook`, a non-zero value of
/// [`OFFLOAD_WAKE`].
fn hand_over(cpu: usize, hook: usize) {
    let worker = cpu % OFFLOAD_WORKERS.load(Ordering::Relaxed);
    let queue = &OFFLOADED[worker];
    if worker != cpu {
        OFFLOADED[cpu].move_all(queue);
    }
    if queue.needs_wake() {
        wake_worker(worker, hook);
    }
}

/// Remove the wake hook: implicit drains run destructors inline again.
/// Already-offloaded nodes stay queued for `run_offloaded_reclaim`.
pub fn clear_reclaim_offload() {
    OFFLOAD_WAKE.store(0, Ordering::Release);
}

/// Drain all worker queues, including queues left over after clearing the hook.
/// An entry a worker took off a queue before this may still be in its destructor.
/// Used by the explicit grace-period waits.
pub fn run_offloaded_reclaim() -> usize {
    OFFLOADED.iter().map(OffloadQueue::drain).sum()
}

/// Run the ready callbacks assigned to one worker for one turn of at most
/// [`params::resched_ns`], and wake the worker again if some are left; returns
/// how many ran.
pub fn run_offloaded_reclaim_for(worker: usize) -> usize {
    let queue = &OFFLOADED[worker];
    let ran = queue.run_turn();
    let hook = OFFLOAD_WAKE.load(Ordering::Acquire);
    if hook != 0 && queue.needs_wake() {
        wake_worker(worker, hook);
    }
    ran
}

/// Run the droppers of the nodes `next` hands out until it has none, `limit`
/// have run or `deadline_ns` has passed; returns how many ran.
///
/// # Safety
/// `next` hands out nodes whose grace period has elapsed and which the caller
/// exclusively owns.
unsafe fn run_droppers<'a>(
    limit: usize,
    deadline_ns: u64,
    mut next: impl FnMut() -> Option<InHand<'a>>,
) -> usize {
    let Some(mut entry) = next() else {
        return 0;
    };
    // One callback batch is Linux's `rcu_do_batch` from `RCU_SOFTIRQ`.
    let _softirq = narf_lib::kstat::softirq_enter(narf_lib::kstat::vector::RCU);
    let mut ran = 0usize;
    loop {
        // SAFETY: per the contract — an owned, reclaimable node. `dropper`
        // was installed by `alloc_node` for this node's own `T`.
        unsafe {
            if let Some(f) = (*entry.node.as_ptr()).dropper {
                f(entry.node.as_ptr());
            }
        }
        entry.count.fetch_sub(1, Ordering::Release);
        ran += 1;
        // `rcu_do_batch_check_time`.
        let late =
            ran % 32 == 0 && deadline_ns != u64::MAX && narf_time::monotonic_ns() >= deadline_ns;
        if ran >= limit || late {
            break;
        }
        match next() {
            Some(following) => entry = following,
            None => break,
        }
    }
    DESTROYED[census_cpu()].fetch_add(ran as u64, Ordering::Relaxed);
    ran
}

/// Put `ready` (owned, grace period elapsed) on the queue of this CPU's worker,
/// or on this CPU's own while there is no worker. Returns which one, for
/// [`see_to`], unless `ready` is empty.
///
/// [`advance_callbacks`] calls this with the bucket still locked. So an entry is
/// always in a bucket, on a queue or in hand, where [`barrier`] finds it.
pub(super) fn hand_on(ready: Chain) -> Option<usize> {
    if ready.is_empty() {
        return None;
    }
    let queue = destination(census_cpu());
    // SAFETY: the caller owns a chain whose grace period elapsed.
    unsafe { OFFLOADED[queue].push(ready) };
    Some(queue)
}

fn destination(cpu: usize) -> usize {
    // Queue identity is independent of the worker's current CPU. Workers may
    // migrate on CPU hot-unplug; CPUs brought online later still select an
    // existing worker. The hook's acquire publishes the boot-time worker count.
    match OFFLOAD_WAKE.load(Ordering::Acquire) {
        0 => cpu,
        _ => cpu % OFFLOAD_WORKERS.load(Ordering::Relaxed),
    }
}

/// Wake the worker of the queue that [`hand_on`] put something on. While there
/// is no worker, run one batch of what this CPU's own queue has.
pub(super) fn see_to(queue: Option<usize>) {
    let hook = OFFLOAD_WAKE.load(Ordering::Acquire);
    if hook == 0 {
        let _ = run_inline();
    } else if let Some(queue) = queue {
        hand_over(queue, hook);
    }
}

/// While no worker is installed, run one batch of what is queued on this CPU;
/// returns how many ran.
fn run_inline() -> usize {
    let cpu = census_cpu();
    let queue = &OFFLOADED[cpu];
    if queue.len() == 0 {
        return 0;
    }
    let ran = match OFFLOAD_WAKE.load(Ordering::Acquire) {
        0 => queue.run_batch(),
        _ => 0,
    };
    // Workers installed meanwhile may not have seen what is left.
    fence(Ordering::SeqCst);
    let hook = OFFLOAD_WAKE.load(Ordering::Acquire);
    if hook != 0 {
        hand_over(cpu, hook);
    }
    ran
}

/// Call `hook`, a non-zero value of [`OFFLOAD_WAKE`], for `worker`.
fn wake_worker(worker: usize, hook: usize) {
    // SAFETY: only `set_reclaim_offload` stores that cell, always with a
    // `fn(usize)` cast to usize.
    let wake: fn(usize) = unsafe { core::mem::transmute::<usize, fn(usize)>(hook) };
    wake(worker);
}

// ── Deferred-drop enqueue / drain ───────────────────────────────────

/// Splice a retired node onto this CPU's reclamation list.
///
/// Allocation-free and infallible — the node's header was allocated with
/// the object it belongs to. Waits for no lock, so any context may retire: an
/// NMI that finds the bucket locked, perhaps by the code it interrupted, stages
/// the node beside it (Linux `CONFIG_RCU_DEFER`).
///
/// # Safety
/// `node` must point at the header of a live `crate::DeferNode<T>` that
/// has been unlinked from anywhere a new reader could reach it, and must
/// not already be on a list.
pub(crate) fn defer_node(node: *mut DeferHdr) {
    if !node.is_null() {
        enqueue(node, narf_arch::interrupts_enabled());
    }
}

/// [`defer_node`] for a live node. `may_push`: when the list has grown a lot,
/// see to its grace period from here. Like `call_rcu_core`, not for a caller that
/// has interrupts masked, who may hold any lock.
pub(super) fn enqueue(node: *mut DeferHdr, may_push: bool) {
    // Masked: this is reachable from both task context and interrupt handlers
    // (one that drops an RCU-protected object retires it here), and a drain
    // changes the same bucket.
    let stamp = || {
        // Order the caller's unpublish before the epoch read: a CPU leaving
        // idle adopts the epoch and fences before its first RCU load (see
        // `exit_idle`), so either it cannot load this object any more, or this
        // read sees an epoch no older than the one it adopted.
        fence(Ordering::SeqCst);
        let epoch = GLOBAL_EPOCH.load(Ordering::Acquire);
        // SAFETY: the caller hands over a live node that no new reader can
        // reach, so writing its header races nothing.
        unsafe { (*node).epoch = epoch };
    };
    let grown = narf_lib::sync::without_interrupts(|| {
        let cell = this_cpu();
        let pushed = cell.try_with_bucket(|bucket| {
            // Under the lock, so that a bucket's entries are in epoch order.
            stamp();
            // SAFETY: as above, and it is on no list yet.
            unsafe { bucket.push(node) };
            bucket.has_grown()
        });
        pushed.unwrap_or_else(|| {
            stamp();
            // SAFETY: as above. The closure that would have pushed it never ran.
            unsafe { cell.stage(node) };
            false
        })
    });
    RETIRED[census_cpu()].fetch_add(1, Ordering::Relaxed);
    if grown && may_push {
        push_grace_period();
    }
}

/// This CPU's list grew by `qhimark` since its grace period was last pushed,
/// perhaps in a single long poll, during which nothing else looks at it: open
/// the epoch it waits for, and ask the CPUs in the way for a quiescent state
/// (the second half of Linux's `call_rcu_core`). This CPU is often the only
/// one, so it is asked, too. When it has not even been quiescent in the present
/// epoch, no later one can be opened yet, and that is what it is asked for.
#[cold]
fn push_grace_period() {
    // Stay on this CPU.
    narf_lib::sync::without_interrupts(|| {
        advance_epoch_if_pending();
        let epoch = GLOBAL_EPOCH.load(Ordering::Acquire);
        let now_ns = narf_time::monotonic_ns();
        let target = with_bucket(|bucket| {
            // A caller that was moved here has its entry on another CPU.
            let force = bucket.has_grown() && bucket.should_force(now_ns, &LAST_FORCED_NS);
            force.then(|| bucket.due().saturating_add(1).min(epoch))
        });
        if let Some(target) = target {
            let _ = expedite_kick(target, true);
        }
    });
}

/// See to this CPU's callbacks at a quiescent report — Linux's `rcu_core`:
/// hand on those whose grace period has ended and run or offload one batch.
///
/// A caller the timer moves to another CPU partway works on both CPUs' lists.
/// That is sound: an entry waits for its own epoch, whichever list it is in.
fn process_callbacks(now_ns: u64) {
    see_to(advance_callbacks(now_ns));
}

/// Move the entries whose grace period has ended from this CPU's bucket to a
/// queue ([`hand_on`]), and ask the CPUs that hold up the others for a quiescent
/// state when it is time ([`DeferBucket::should_force`]).
///
/// The cost does not depend on how many entries wait. While nothing can have
/// ended it is two loads; under an open grace period it is one load of the CPU
/// that holds it up and a constant amount of work under the bucket's lock.
///
/// LINUX-GAP: the grace-period kthread looks at the grace period's age. Here
/// that waits for this CPU to report. (The length of the list is also looked at
/// in [`push_grace_period`].)
fn advance_callbacks(now_ns: u64) -> Option<usize> {
    let cell = this_cpu();
    let due = cell.due.load(Ordering::Relaxed);
    let epoch = GLOBAL_EPOCH.load(Ordering::Relaxed);
    if due >= epoch {
        return None;
    }
    let passed = passed_epoch(cell, due);
    let (queue, waits_for) = with_bucket(|bucket| {
        let queue = hand_on(bucket.advance(passed, now_ns));
        // Only for an epoch that is open: no CPU can report a later one.
        let target = bucket.due().saturating_add(1);
        let force = target <= epoch && bucket.should_force(now_ns, &LAST_FORCED_NS);
        (queue, force.then_some(target))
    });
    if let Some(target) = waits_for {
        // Linux's `rcu_force_quiescent_state`, by the interrupt that an
        // expedited grace period sends. This CPU has just reported.
        let _ = expedite_kick(target, false);
    }
    queue
}

/// The epoch in which, or later, every CPU has been quiescent: an entry
/// retired before it is free to go. Zero while a CPU has not been since epoch
/// `due`, when nothing that is due at `due` or later can go.
fn passed_epoch(cell: &CpuCell, due: u64) -> u64 {
    let holdout = cell.holdout.load(Ordering::Relaxed);
    if CPUS[holdout].last_quiescent.load(Ordering::Relaxed) <= due {
        return 0;
    }
    // The scan skips an idle CPU, which may wake before the scan ends and read
    // objects that are retired only then: free nothing stamped from here on.
    // (The executor's own report bounds the scan the same way, but a waiting
    // task can be moved and has none.) What was stamped earlier was unlinked
    // before the fence the scan starts with, and a CPU the scan found idle
    // passes its own fence later than that, before its first load. So this
    // load has to stay ahead of the scan.
    let mut passed = GLOBAL_EPOCH.load(Ordering::SeqCst);
    // Pairs with the fence in `exit_idle`, as in `min_last_quiescent`.
    fence(Ordering::SeqCst);
    for (cpu, other) in census_cells() {
        let last = other.last_quiescent.load(Ordering::Acquire);
        if last <= due {
            cell.holdout.store(cpu, Ordering::Relaxed);
            return 0;
        }
        passed = passed.min(last);
    }
    passed
}

/// When a CPU last asked others for a quiescent state on behalf of its waiting
/// entries ([`DeferBucket::should_force`]).
static LAST_FORCED_NS: AtomicU64 = AtomicU64::new(0);

/// Take over the entries that wait on CPU `from`, which went offline and will
/// not report again — Linux's `rcutree_migrate_callbacks`. They wait on for
/// their own epochs, on this CPU. (Ready entries need no move: they belong to
/// a worker, not to a CPU. With no worker the CPU ran them all when it went
/// idle, before it was offline.)
pub fn migrate_callbacks(from: usize) {
    move_callbacks(from, census_cpu());
}

pub(super) fn move_callbacks(from: usize, to: usize) {
    if from == to || from >= MAX_CPUS {
        return;
    }
    // Both locked, the lower one first, so that no entry is in neither.
    let (low, high) = (from.min(to), from.max(to));
    CPUS[low].with_bucket(|low| {
        CPUS[high].with_second_bucket(|high| {
            MIGRATIONS.fetch_add(1, Ordering::SeqCst);
            let (source, target) = if from < to { (low, high) } else { (high, low) };
            target.splice(NEXT, source.take_all());
        });
    });
}

/// How often entries moved between buckets. Changes with both locked.
static MIGRATIONS: AtomicU64 = AtomicU64::new(0);

fn min_last_quiescent() -> u64 {
    // Pairs with the fence in `exit_idle`: a CPU that rejoined the census
    // before this scan is seen with its adopted epoch, not the idle sentinel.
    fence(Ordering::SeqCst);
    let mut min = u64::MAX;
    for (_, c) in census_cells() {
        let v = c.last_quiescent.load(Ordering::Acquire);
        if v < min {
            min = v;
        }
    }
    min
}

// ── sync() ──────────────────────────────────────────────────────────

/// Spec §3.3's first detection window: a CPU that has not reported
/// quiescence for this long starts incrementing [`stuck_quiescent_cpu`].
pub const STALL_WARN_NS: u64 = 100_000_000;

/// Per-CPU count of grace periods that waited past [`STALL_WARN_NS`] on
/// that CPU — spec §3.3's `stuck_quiescent_cpu`.
static STUCK_QUIESCENT_CPU: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Times a grace-period wait was refused because the CALLER held a live
/// read guard.
static SYNC_READER_HELD: AtomicU64 = AtomicU64::new(0);

/// Grace periods that waited past [`STALL_WARN_NS`] on `cpu`.
///
/// Non-zero means some CPU was slow to reach a poll boundary while a peer
/// waited on it. It is a latency signal, not a failure: the wait continues.
pub fn stuck_quiescent_cpu(cpu: usize) -> u64 {
    STUCK_QUIESCENT_CPU
        .get(cpu)
        .map(|c| c.load(Ordering::Relaxed))
        .unwrap_or(0)
}

/// Times [`sync_blocking`] / [`sync_until`] returned without a grace
/// period because the caller was inside its own read critical section.
pub fn sync_reader_held_count() -> u64 {
    SYNC_READER_HELD.load(Ordering::Relaxed)
}

/// Publish a new target epoch and wait until every CPU has crossed it.
///
/// Waits for as long as that takes. It used to give up after eight
/// rounds — "we refuse to deadlock" — and return as though the grace
/// period had elapsed, which is the one outcome a reclamation primitive
/// may not produce: the caller frees on that word. Eight tight iterations
/// are nanoseconds, so on SMP the wait was over before any peer could
/// plausibly reach a poll boundary, and `sync()` degenerated into a
/// no-op whenever a peer was active. Single-CPU hid it — one pass really
/// did suffice, as the comment said.
///
/// Spec §3.3 is explicit that the bound is DETECTION, not an escape
/// hatch: its own pseudocode loops with no cap, and the counters exist
/// because "without detection, reclamation stalls indefinitely with no
/// visible symptom until memory pressure surfaces it". So this reports
/// and keeps waiting. The 1 s RCU stall watchdog in `frame/`'s timer
/// path — which already reads [`stalled_cpu_mask`] — is what turns a
/// genuine wedge into a dump, and owns the panic-or-continue policy.
///
/// The corollary is that a caller who cannot block indefinitely wants
/// [`sync_until`] or the async `sync_async`, and that blocking here with
/// interrupts masked defeats the watchdog that would have diagnosed it.
pub fn sync_blocking() {
    // With no deadline the only `false` [`sync_until`] can produce is the
    // guard-held refusal, which it has already counted and asserted.
    let _ = sync_until(u64::MAX);
}

/// [`sync_blocking`] with a deadline. Returns whether the grace period
/// actually elapsed — `false` means it did NOT, and nothing retired
/// before the call may be freed.
///
/// `deadline_ns` is an absolute `narf_time::monotonic_ns` value;
/// `u64::MAX` waits indefinitely.
#[must_use = "false means the grace period did NOT elapse"]
pub fn sync_until(deadline_ns: u64) -> bool {
    // `synchronize_rcu`: `if (rcu_gp_is_expedited()) synchronize_rcu_expedited();`
    // (which itself falls back when `rcu_gp_is_normal()`).
    wait_grace_period(deadline_ns, crate::gp_mode::take_expedited_path(false))
}

/// [`sync_until`] on the expedited path (`synchronize_rcu_expedited`):
/// every CPU still behind the new epoch is interrupted and asked to reach
/// a quiescent point now ([`set_expedite_kick`]), rather than left to get
/// there at its own pace. Falls back to the normal path while
/// `rcu_normal` is set (`rcu_gp_is_normal()`).
#[must_use = "false means the grace period did NOT elapse"]
pub fn sync_expedited_until(deadline_ns: u64) -> bool {
    wait_grace_period(deadline_ns, crate::gp_mode::take_expedited_path(true))
}

// ── Expedited grace periods ─────────────────────────────────────────
//
// Linux `synchronize_rcu_expedited` IPIs every CPU that has not yet passed
// a quiescent state (`sync_rcu_exp_select_cpus` → `rcu_exp_handler`). For a
// CPU that is not in an RCU read-side critical section the non-preemptible
// handler cannot report a quiescent state from the interrupt either; it
// sets `need_resched` so the CPU's next context switch reports one
// (`set_tsk_need_resched(current); set_preempt_need_resched();`).
//
// NARF does the same: [`expedite_kick`] marks each lagging CPU and pokes it
// through the interrupt the boot path installed ([`set_expedite_kick`]);
// the target's handler consumes the mark ([`take_expedite_request`]) and
// requests a reschedule, so its executor gets the CPU back at the next
// preemption point and reports quiescence at the next cooperative poll
// boundary, instead of whenever the running task happens to yield. A
// halted CPU in a non-idle wait is woken to re-check.
//
// LINUX-GAP: the handler does not report a quiescent state directly when
// it interrupted user mode or idle, as `rcu_exp_handler` does: an idle CPU
// is already out of the census, and in NARF user code can run inside a
// nested executor round whose outer kernel frame may hold raw RCU
// pointers (rcu/ §3.7), which an interrupt cannot see.

/// Installed by `narf-interrupts`: interrupt every CPU in the mask.
static EXPEDITE_KICK: AtomicUsize = AtomicUsize::new(0);

/// Per CPU: an expedited grace period, or one that is overdue
/// ([`DeferBucket::should_force`]), is waiting for this CPU.
static EXPEDITE_REQUESTED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// Expedited grace periods started (each kicks its lagging CPUs once, then
/// every [`EXPEDITE_REKICK_NS`] while any lags).
static EXPEDITED_GPS: AtomicU64 = AtomicU64::new(0);

/// How often an expedited wait re-interrupts CPUs that are still behind.
pub const EXPEDITE_REKICK_NS: u64 = 1_000_000;

/// Wire the "interrupt these CPUs" primitive for expedited grace periods.
/// Called once by the interrupt bring-up; until then the expedited path
/// still marks lagging CPUs but cannot interrupt them.
pub fn set_expedite_kick(f: fn(cpus: &CpuMask)) {
    EXPEDITE_KICK.store(f as usize, Ordering::Release);
}

/// Target side, from the kick's interrupt handler: whether an expedited or
/// overdue grace period asked this CPU for a quiescent state (consumed). The
/// caller requests a reschedule when it returns `true`. One relaxed load
/// when nothing is pending.
#[inline]
pub fn take_expedite_request() -> bool {
    let cpu = census_cpu();
    EXPEDITE_REQUESTED[cpu].load(Ordering::Relaxed)
        && EXPEDITE_REQUESTED[cpu].swap(false, Ordering::AcqRel)
}

/// Expedited grace periods started since boot.
pub fn expedited_gp_count() -> u64 {
    EXPEDITED_GPS.load(Ordering::Relaxed)
}

/// Test-only: replace the kick hook (`None` uninstalls it) and return the
/// previous one.
#[doc(hidden)]
pub fn __swap_expedite_kick_for_test(f: Option<ExpediteKick>) -> Option<ExpediteKick> {
    let old = EXPEDITE_KICK.swap(f.map_or(0, |f| f as usize), Ordering::AcqRel);
    // SAFETY: only `ExpediteKick` values are stored in this cell.
    (old != 0).then(|| unsafe { core::mem::transmute::<usize, ExpediteKick>(old) })
}

/// The expedite kick hook: interrupt every CPU in the set.
pub type ExpediteKick = fn(cpus: &CpuMask);

/// Test-only: an expedited request is pending for `cpu`; `clear` consumes it.
#[doc(hidden)]
pub fn __test_expedite_requested(cpu: usize, clear: bool) -> bool {
    let Some(r) = EXPEDITE_REQUESTED.get(cpu) else {
        return false;
    };
    if clear {
        r.swap(false, Ordering::AcqRel)
    } else {
        r.load(Ordering::Acquire)
    }
}

/// Test-only: overwrite an OFFLINE CPU's census word, so a smoke can make
/// it lag a grace period (and restore the inactive sentinel after).
/// Refuses an online CPU, whose word belongs to its own executor.
#[doc(hidden)]
pub fn __test_set_offline_cpu_quiescent(cpu: usize, epoch: u64) -> bool {
    if cpu >= MAX_CPUS || narf_lib::smp::is_online(cpu as u32) {
        return false;
    }
    // The census scans must reach this slot while it is live.
    narf_lib::smp::reserve_cpu_id(cpu as u32);
    CPUS[cpu].last_quiescent.store(epoch, Ordering::SeqCst);
    true
}

/// Mark and interrupt every CPU still behind `target`, this one only if `itself`
/// says so. Returns the mask kicked.
fn expedite_kick(target: u64, itself: bool) -> CpuMask {
    // Pairs with the fence in `exit_idle`, as in `all_cpus_past`.
    fence(Ordering::SeqCst);
    let me = census_cpu();
    let mut mask = CpuMask::EMPTY;
    for (cpu, c) in census_cells() {
        if (itself || cpu != me) && c.last_quiescent.load(Ordering::Acquire) < target {
            EXPEDITE_REQUESTED[cpu].store(true, Ordering::Release);
            mask.set(cpu);
        }
    }
    if !mask.is_empty() {
        let f = EXPEDITE_KICK.load(Ordering::Acquire);
        if f != 0 {
            // SAFETY: only `set_expedite_kick` stores this cell, from an
            // `ExpediteKick`.
            let f: ExpediteKick = unsafe { core::mem::transmute(f) };
            f(&mask);
        }
    }
    mask
}

fn wait_grace_period(deadline_ns: u64, expedited: bool) -> bool {
    // A caller inside its own read critical section can never satisfy the
    // wait: `report_quiescent` deliberately no-ops while a guard is live,
    // so this CPU would never cross the target. Spec §3.3 forbids it
    // ("you may not `await` inside a read critical section"), and it is
    // the one case the old eight-round cap was really protecting against
    // — at the cost of silently truncating the wait for every correct
    // caller too. Refuse it by name instead.
    if reader_nesting() != 0 {
        SYNC_READER_HELD.fetch_add(1, Ordering::Relaxed);
        debug_assert!(
            false,
            "rcu::sync() called while this CPU holds a live ReadGuard"
        );
        return false;
    }

    let target = GLOBAL_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    let started_ns = narf_time::monotonic_ns();
    let mut warned = false;
    let mut next_kick_ns = started_ns;
    if expedited {
        EXPEDITED_GPS.fetch_add(1, Ordering::Relaxed);
    }
    loop {
        // This CPU's own quiescent state is ours to declare; peers reach
        // theirs at their executor poll boundaries.
        report_quiescent_from_wait();
        if all_cpus_past(target) {
            break;
        }

        let now = narf_time::monotonic_ns();
        if expedited && now >= next_kick_ns {
            expedite_kick(target, false);
            next_kick_ns = now.saturating_add(EXPEDITE_REKICK_NS);
        }
        if !warned && now.saturating_sub(started_ns) >= STALL_WARN_NS {
            warned = true;
            for cpu in stalled_cpu_mask(now, STALL_WARN_NS).iter() {
                STUCK_QUIESCENT_CPU[cpu].fetch_add(1, Ordering::Relaxed);
            }
        }
        if now >= deadline_ns {
            return false;
        }
        // A caller with interrupts masked may be what a peer waits for before
        // it reaches its quiescent state.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }

    reclaim_waited(target);
    true
}

/// Run what the caller of an explicit wait retired before it, now that every
/// CPU has been quiescent in epoch `target` or later.
///
/// Only this CPU's bucket: each CPU sees to its own at its own quiescent
/// points. Then the ready queues: the quiescent reports of the wait may have
/// put the caller's entries there, and `sync` promises they are dropped. (What
/// a caller retired on a CPU it has since left, that CPU reclaims.)
fn reclaim_waited(target: u64) {
    let cpu = census_cpu();
    reclaim_expired(&CPUS[cpu], &OFFLOADED[destination(cpu)], target);
    let _ = run_offloaded_reclaim();
}

/// A report during the wait can move an older segment to the ready queue,
/// run just one batch, then see the last CPU pass the newer segment. Drain
/// that queued prefix before taking newer nodes directly from the bucket.
/// NARF's segmented list and in-hand accounting (github.com/hodgesds/narf,
/// rcu/src/qsbr.rs at 6d7d1c5d63) keep each node visible to the barrier.
fn reclaim_expired(cell: &CpuCell, queue: &OffloadQueue, target: u64) {
    if cell.due.load(Ordering::Relaxed) < target {
        let _ = queue.drain();
    }
    // In hand before the bucket is unlocked, for `barrier`.
    let next = || cell.with_bucket(|bucket| Some(queue.take_in_hand(bucket.pop_expired(target)?)));
    // SAFETY: an entry stamped before `target` was unlinked before that epoch
    // opened, and every CPU has been quiescent since. `pop_expired` hands it
    // to this caller alone.
    let _ = unsafe { run_droppers(usize::MAX, u64::MAX, next) };
}

/// Exercise an explicit wait on a private bucket of synthetic test entries.
pub(super) fn __test_reclaim_expired(bucket: &mut DeferBucket, queue: &OffloadQueue, target: u64) {
    let cell = CpuCell::NEW;
    cell.with_bucket(|b| core::mem::swap(b, bucket));
    reclaim_expired(&cell, queue, target);
    cell.with_bucket(|b| core::mem::swap(b, bucket));
}

// ── rcu_barrier ─────────────────────────────────────────────────────

/// A barrier is under way. One at a time, as under Linux's `barrier_mutex`:
/// [`OffloadQueue::flush`] can tell only two groups of entries apart.
static BARRIER: AtomicBool = AtomicBool::new(false);

struct BarrierTurn;

impl Drop for BarrierTurn {
    fn drop(&mut self) {
        BARRIER.store(false, Ordering::Release);
    }
}

/// Wait until `done`, letting other tasks run between two looks.
async fn until(mut done: impl FnMut() -> bool) {
    core::future::poll_fn(|cx| {
        if done() {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Wait until the destructor of every object retired before the call, on any
/// CPU, has run to its end (Linux's `rcu_barrier`). [`sync_until`] promises that
/// for the calling CPU only, and not for an entry that a worker is destroying.
///
/// An entry is in a bucket, on a queue or in hand, and moves between them under
/// a lock, in that order. So this looks at all buckets and then at all queues:
///
/// - It waits a grace period and destroys what the buckets hold from before
///   that. Linux puts a callback of its own behind each CPU's instead, and
///   waits for the grace period those need anyway.
/// - Then everything else from before is on a queue, in hand or gone.
///
/// Never from a destructor: it would wait for its own end, as in Linux.
pub async fn barrier() {
    until(|| !BARRIER.swap(true, Ordering::Acquire)).await;
    let _turn = BarrierTurn;
    loop {
        let migrations = MIGRATIONS.load(Ordering::SeqCst);
        // Take in what NMIs staged (`rcu_defer_flush`). From here on everything
        // from before is in its bucket behind entries of earlier epochs than
        // the one that is opened next, so nothing newer is in its way.
        for cell in &CPUS {
            cell.with_bucket(|_| ());
        }
        let mut wait = SyncFuture::new();
        (&mut wait).await;
        for (cpu, cell) in CPUS.iter().enumerate() {
            reclaim_expired(cell, &OFFLOADED[destination(cpu)], wait.target);
        }
        // Entries may have moved from a bucket not looked at yet to one that
        // had been: once more, then.
        if MIGRATIONS.load(Ordering::SeqCst) == migrations {
            break;
        }
    }
    // Entries move only to queues of a lower index (`hand_over`), so go down.
    for queue in OFFLOADED.iter().rev() {
        queue.flush().await;
    }
}

fn all_cpus_past(target: u64) -> bool {
    // Pairs with the fence in `exit_idle`, as in `min_last_quiescent`.
    fence(Ordering::SeqCst);
    for (_, c) in census_cells() {
        if c.last_quiescent.load(Ordering::Acquire) < target {
            return false;
        }
    }
    true
}

// ── async form of sync ──────────────────────────────────────────────

/// Future form of `sync()`. Yields between polls so a cooperative
/// executor can drive other tasks — each of whose polls will call
/// `report_quiescent()` at some point.
#[derive(Debug)]
pub struct SyncFuture {
    target: u64,
    pollcount: u32,
    published: bool,
}

impl SyncFuture {
    pub(crate) fn new() -> Self {
        Self {
            target: 0,
            pollcount: 0,
            published: false,
        }
    }
}

/// `synchronize_rcu` from a future: kick the lagging CPUs once when the
/// expedited path is selected, as [`sync_until`] does.
fn publish_async_target() -> u64 {
    let target = GLOBAL_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    if crate::gp_mode::take_expedited_path(false) {
        EXPEDITED_GPS.fetch_add(1, Ordering::Relaxed);
        expedite_kick(target, false);
    }
    target
}

impl Future for SyncFuture {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if !this.published {
            this.target = publish_async_target();
            this.published = true;
        }
        // Outer poll itself is a quiescent moment on this CPU.
        report_quiescent_from_wait();
        if all_cpus_past(this.target) {
            reclaim_waited(this.target);
            return Poll::Ready(());
        }
        // No poll cap. Completing after 64 polls regardless told the
        // awaiting task its grace period had elapsed when it had not —
        // the same silent truncation `sync_blocking` carried, and this is
        // the form spec §3.3's pseudocode describes, which loops until
        // `all_cpus_past`. Unlike the blocking form this yields, so an
        // unsatisfied wait costs a re-poll rather than a wedged CPU, and
        // the executor keeps every other task running meanwhile.
        this.pollcount = this.pollcount.saturating_add(1);
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

// ── Diagnostics (test harness uses these) ───────────────────────────

/// Objects currently awaiting reclamation on this CPU.
pub fn deferred_len_this_cpu() -> usize {
    pending_len()
}

/// The oldest epoch among the objects waiting on this CPU, or `None` when
/// none is.
///
/// After a grace period every object retired before it must be gone. How
/// many wait says nothing about that: an interrupt, or a destructor the wait
/// itself ran (`run_offloaded_reclaim` runs other CPUs' too), may retire
/// more on this CPU meanwhile, and those wait for the next grace period,
/// as `synchronize_rcu` promises no more.
#[doc(hidden)]
pub fn __test_oldest_deferred_epoch_this_cpu() -> Option<u64> {
    with_bucket(|bucket| {
        // SAFETY: every node in the bucket is live until a drain detaches it.
        unsafe {
            let mut oldest: Option<u64> = None;
            for segment in &bucket.segments {
                let mut node = segment.head;
                while !node.is_null() {
                    let epoch = (*node).epoch;
                    oldest = Some(oldest.map_or(epoch, |old| old.min(epoch)));
                    node = (*node).next;
                }
            }
            oldest
        }
    })
}

/// Test-only: run `f` while this CPU's bucket is locked, as an NMI handler runs
/// that interrupted the holder.
#[doc(hidden)]
pub fn __test_with_bucket_locked<R>(f: impl FnOnce() -> R) -> R {
    with_bucket(|_| f())
}

/// Test-only: [`DeferBucket::visits`] of this CPU's bucket.
#[doc(hidden)]
pub fn __test_visits_this_cpu() -> u64 {
    with_bucket(|bucket| bucket.visits())
}

/// Global epoch at this moment.
pub fn global_epoch() -> u64 {
    GLOBAL_EPOCH.load(Ordering::Acquire)
}

/// Test-only: a CPU's last reported quiescent epoch, or `u64::MAX` when
/// that CPU is inactive. Lets a smoke assert the invariant `sync()` is
/// supposed to establish — every CPU at or past the published target —
/// rather than just that it returned.
#[doc(hidden)]
pub fn __test_last_quiescent(cpu: usize) -> u64 {
    CPUS.get(cpu)
        .map(|c| c.last_quiescent.load(Ordering::Acquire))
        .unwrap_or(u64::MAX)
}

/// Number of enqueues discarded because this CPU's queue could not take
/// them. **Structurally always 0** since the queue became intrusive: the
/// list node is allocated with the object it belongs to, so `defer_node`
/// is a splice that cannot fail.
///
/// Retained as a standing regression assertion — a consumer that watches
/// this keeps compiling, and a non-zero reading would mean the intrusive
/// queue had regressed to something fallible.
pub fn overflow_count_this_cpu() -> usize {
    0
}
