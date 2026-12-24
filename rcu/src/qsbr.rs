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
//! - A **per-CPU intrusive deferred-drop list** stamped with the enqueue
//!   epoch, threaded through a header inside each managed allocation.
//!   Draining happens either in `sync()` or (Stage-3 main track) from
//!   a per-domain reclamation-worker Future.
//!
//! Scope (this crate):
//! - `all_cpus_past` is a real wait now that APs are up: peers cross the
//!   target epoch at their own poll boundaries, and an idle CPU
//!   publishes the `u64::MAX` "inactive" sentinel so it never holds a
//!   grace period open.
//! - `MAX_CPUS` from `narf_lib::percpu::MAX_CPUS` caps the arrays.
//! - Reclamation runs in-line on `sync()`; no worker Future yet.
//!
//! Invariants (spec §4): an object queued at epoch `E` is not dropped
//! until every CPU has `last_quiescent >= E`, observed with
//! `active_readers == 0`. On a well-behaved QSBR caller (§3.3) readers
//! do not span `.await`, so at any quiescent moment `active_readers` is
//! 0 for this CPU anyway.

use core::cell::UnsafeCell;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;

use crate::DeferHdr;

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
    /// Deferred-drop bucket — written only from this CPU.
    bucket: UnsafeCell<DeferBucket>,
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
        bucket: UnsafeCell::new(DeferBucket::new()),
    };
}

// SAFETY: the `UnsafeCell<DeferBucket>` is only ever accessed through
// `with_bucket`, by the CPU it belongs to and with interrupts masked.
unsafe impl Sync for CpuCell {}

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
/// `next` and ending in null. Moving or joining whole chains is a few stores
/// however long they are. Not `Copy`: each node is on one chain.
#[derive(Debug)]
pub(super) struct Chain {
    head: *mut DeferHdr,
    /// The last node; meaningful only while `head` is non-null.
    tail: *mut DeferHdr,
    len: usize,
    /// No node was retired at a later epoch than this.
    newest: u64,
}

impl Chain {
    const EMPTY: Self = Self {
        head: core::ptr::null_mut(),
        tail: core::ptr::null_mut(),
        len: 0,
        newest: 0,
    };

    fn is_empty(&self) -> bool {
        self.head.is_null()
    }

    fn take(&mut self) -> Self {
        core::mem::replace(self, Self::EMPTY)
    }

    /// Add one stamped node.
    ///
    /// # Safety
    /// `node` is live, on no other chain, and becomes this chain's.
    unsafe fn push(&mut self, node: *mut DeferHdr) {
        if self.head.is_null() {
            self.tail = node;
        }
        // SAFETY: the caller hands over a live node.
        unsafe {
            (*node).next = self.head;
            self.newest = self.newest.max((*node).epoch);
        }
        self.head = node;
        self.len += 1;
    }

    /// Put `other`'s nodes in front of this chain's. Order carries no
    /// meaning: whether a node has expired is decided by its own epoch.
    fn join(&mut self, other: Self) {
        if other.is_empty() {
            return;
        }
        if self.head.is_null() {
            self.tail = other.tail;
        }
        // SAFETY: `other` owned its nodes and is consumed here; a nonempty
        // chain's `tail` is its live last node.
        unsafe { (*other.tail).next = self.head };
        self.head = other.head;
        self.len += other.len;
        self.newest = self.newest.max(other.newest);
    }

    /// A chain of one, for tests that supply their own nodes.
    ///
    /// # Safety
    /// As for [`Self::push`].
    pub(super) unsafe fn __test_single(node: *mut DeferHdr) -> Self {
        let mut chain = Self::EMPTY;
        // SAFETY: forwarded from the caller.
        unsafe { chain.push(node) };
        chain
    }
}

/// This CPU's retired entries, owned solely by this CPU.
struct DeferBucket {
    /// Where entries are retired to.
    open: Chain,
    /// Closed to new entries by [`report_quiescent_from_user_tick`], to be
    /// handed over whole once its newest entry has expired.
    sealed: Chain,
}

impl DeferBucket {
    const fn new() -> Self {
        Self {
            open: Chain::EMPTY,
            sealed: Chain::EMPTY,
        }
    }
}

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
/// drains any locally-reclaimable deferred drops.
///
/// Safe no-op when a guard is still live on this CPU — advancing in
/// that case would allow reclamation under a live reader's feet.
///
/// The caller must stay on its CPU for the call: executor code does, and other
/// code holds `scheduler::preempt_disable()`. Moved between the reader check
/// and the store, it would report for a CPU that may have readers by then.
pub fn report_quiescent() {
    if record_quiescent(this_cpu()) {
        drain_local_bucket(false);
    }
}

/// [`report_quiescent`] for the grace-period waits, which a kernel task that
/// the timer can move may be running: it stays put for the report itself.
fn report_quiescent_from_wait() {
    if narf_lib::sync::without_interrupts(|| record_quiescent(this_cpu())) {
        drain_local_bucket(false);
    }
}

/// Publish a quiescent state for this CPU and touch nothing else. Returns
/// `false`, having published nothing, while a guard is live here.
#[inline]
fn record_quiescent(cell: &CpuCell) -> bool {
    if cell.active_readers.load(Ordering::Acquire) != 0 {
        return false;
    }
    let now = GLOBAL_EPOCH.load(Ordering::Acquire);
    let prev = cell.last_quiescent.load(Ordering::Relaxed);
    // Either we're behind (`prev < now`, regular progress) or we started
    // at the sentinel `u64::MAX` ("inactive CPU") and are now active —
    // in which case we need to adopt the current epoch so
    // `all_cpus_past` tracks this CPU correctly.
    if prev == u64::MAX || now > prev {
        cell.last_quiescent.store(now, Ordering::Release);
    }
    cell.last_quiescent_ns
        .store(narf_time::monotonic_ns(), Ordering::Release);
    true
}

/// [`report_quiescent`] for a timer tick that interrupted user mode — Linux
/// `rcu_sched_clock_irq(user = 1)` (`kernel/rcu/tree.c`), whose
/// `rcu_flavor_sched_clock_irq` records the state and whose `invoke_rcu_core`
/// sees to this CPU's callbacks. User code holds no kernel reference, so the
/// CPU is quiescent however long it stays there. Without this a CPU whose
/// tasks compute in user mode, or only ever preempt one another, holds every
/// grace period open.
///
/// The caller is the tick's exit path: interrupts masked, every handler
/// returned, nothing on this CPU's kernel stack that holds an RCU reference.
/// Because interrupts are masked, its cost does not depend on how much is
/// retired, and no destructor runs:
///
/// - Entries move as whole chains, by pointer, as in Linux's
///   `rcu_segcblist_advance`. What has collected is sealed; once the newest
///   entry of the sealed chain has expired the chain goes to the reclaim
///   worker and the next is sealed. Entries retired meanwhile join the open
///   chain, so steady retirement cannot keep a sealed one from expiring.
/// - The other CPUs' epochs are read only while a sealed chain waits.
/// - With no worker installed the entries wait for the next poll boundary.
pub fn report_quiescent_from_user_tick() {
    let cell = this_cpu();
    if !record_quiescent(cell) {
        return;
    }
    let hook = OFFLOAD_WAKE.load(Ordering::Acquire);
    if hook == 0 || pending_len() == 0 {
        return;
    }
    let ready = with_bucket(|bucket| {
        let expired = !bucket.sealed.is_empty() && bucket.sealed.newest < min_last_quiescent();
        let ready = if expired {
            bucket.sealed.take()
        } else {
            Chain::EMPTY
        };
        if bucket.sealed.is_empty() {
            bucket.sealed = bucket.open.take();
        }
        ready
    });
    if !ready.is_empty() {
        offload(ready, hook);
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
/// when a peer CPU publishes first). No quiescent state is reported
/// here — draining still happens only at the executor's own (correctly
/// suppressed-on-preemption) `report_quiescent` boundaries.
pub fn advance_epoch_if_pending() {
    let cell = this_cpu();
    if pending_len() == 0 {
        return;
    }
    let now = GLOBAL_EPOCH.load(Ordering::Acquire);
    if cell.last_quiescent.load(Ordering::Acquire) >= now {
        let _ = GLOBAL_EPOCH.compare_exchange(now, now + 1, Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// Run `f` on the current CPU's bucket, with interrupts masked. That makes this
/// CPU the bucket's sole accessor: no other CPU touches it, and an interrupt
/// handler that retires an object here has to wait.
///
/// The CPU is looked up after masking. Looked up before, the caller could be
/// moved in between and change a bucket that its owner is changing too.
///
/// `f` must not retire anything, which would reenter the bucket.
#[inline]
fn with_bucket<R>(f: impl FnOnce(&mut DeferBucket) -> R) -> R {
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: interrupts are masked, so this CPU stays the current one and
        // nothing else accesses its bucket until `f` returns.
        f(unsafe { &mut *this_cpu().bucket.get() })
    })
}

/// Entries in this CPU's own bucket.
#[inline]
fn pending_len() -> usize {
    with_bucket(|bucket| bucket.open.len + bucket.sealed.len)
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
/// anything RCU-protected. Drains the local bucket first so
/// any pending deferred drops are reclaimed before this CPU stops
/// reporting.
pub fn report_idle() {
    let cell = this_cpu();
    if cell.active_readers.load(Ordering::Acquire) != 0 {
        return;
    }
    drain_local_bucket(false);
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
// `report_idle`) splice grace-period-expired nodes onto a worker's pending
// list and call the hook. Each worker owns a separate queue so callbacks from
// every CPU need not serialize behind one BSP task. Wakeups coalesce within
// each queue. Without a hook
// (early boot, kernel tests) drains stay inline. The explicit grace-period
// waits (`sync_until`, `SyncFuture`) keep their "dropped on return" contract by
// also running the pending list.

/// Wake hook (`fn(usize)`), or 0 when none is installed.
static OFFLOAD_WAKE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static OFFLOAD_WORKERS: AtomicUsize = AtomicUsize::new(1);

#[repr(align(64))]
pub(super) struct OffloadQueue {
    head: core::sync::atomic::AtomicPtr<DeferHdr>,
    kicked: core::sync::atomic::AtomicBool,
}

impl OffloadQueue {
    pub(super) const fn new() -> Self {
        Self {
            head: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            kicked: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Publish an exclusively owned, grace-period-expired chain. Return true
    /// when its worker needs a wake. The producer never dereferences a shared
    /// head: a consumer can detach and destroy it concurrently.
    ///
    /// # Safety
    /// `ready` must be nonempty, and every node's grace period must have
    /// elapsed. Ownership transfers to this queue.
    pub(super) unsafe fn push(&self, ready: Chain) -> bool {
        // SAFETY: the caller owns this nonempty chain until the publishing CAS.
        unsafe {
            let mut head = self.head.load(Ordering::Relaxed);
            loop {
                (*ready.tail).next = head;
                match self.head.compare_exchange_weak(
                    head,
                    ready.head,
                    Ordering::Release,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(current) => head = current,
                }
            }
        }
        !self.kicked.swap(true, Ordering::AcqRel)
    }

    pub(super) fn take(&self) -> *mut DeferHdr {
        // Clear BEFORE detaching: a later publication must wake another run,
        // including when this consumer is still executing its private batch.
        self.kicked.store(false, Ordering::Release);
        self.head.swap(core::ptr::null_mut(), Ordering::AcqRel)
    }
}

static OFFLOADED: [OffloadQueue; MAX_CPUS] = [const { OffloadQueue::new() }; MAX_CPUS];

/// Install the reclaim worker's wake hook. The hook must be cheap and must not
/// run destructors itself: it is called from the drain, i.e. from whatever
/// frame reported quiescence. Install once at boot, after all `workers`
/// workers exist. Reconfiguration requires producers and workers to be stopped.
pub fn set_reclaim_offload(workers: usize, wake: fn(usize)) {
    assert!((1..=MAX_CPUS).contains(&workers));
    OFFLOAD_WORKERS.store(workers, Ordering::Relaxed);
    OFFLOAD_WAKE.store(wake as usize, Ordering::Release);
}

/// Remove the wake hook: implicit drains run destructors inline again.
/// Already-offloaded nodes stay queued for `run_offloaded_reclaim`.
pub fn clear_reclaim_offload() {
    OFFLOAD_WAKE.store(0, Ordering::Release);
}

/// Drain all worker queues, including queues left over after clearing the hook.
/// Used by the explicit grace-period waits.
pub fn run_offloaded_reclaim() -> usize {
    (0..MAX_CPUS).map(run_offloaded_reclaim_for).sum()
}

/// Run the ready callbacks assigned to one worker; returns how many ran.
pub fn run_offloaded_reclaim_for(worker: usize) -> usize {
    let list = OFFLOADED[worker].take();
    // SAFETY: every node on the list was spliced on by `offload_or_run` after
    // its grace period elapsed, and the swap above made this call its sole
    // owner.
    unsafe { run_droppers(list) }
}

/// Run each node's dropper; returns how many ran.
///
/// # Safety
/// `list` is a chain of nodes whose grace period has elapsed and which the
/// caller exclusively owns.
pub(super) unsafe fn run_droppers(mut list: *mut DeferHdr) -> usize {
    if list.is_null() {
        return 0;
    }
    // One callback batch is Linux's `rcu_do_batch` from `RCU_SOFTIRQ`.
    let _softirq = narf_lib::kstat::softirq_enter(narf_lib::kstat::vector::RCU);
    let mut ran = 0usize;
    while !list.is_null() {
        // SAFETY: per the contract — an owned, reclaimable node. `dropper`
        // was installed by `alloc_node` for this node's own `T`.
        unsafe {
            let next = (*list).next;
            if let Some(f) = (*list).dropper {
                f(list);
            }
            list = next;
        }
        ran += 1;
    }
    DESTROYED[census_cpu()].fetch_add(ran as u64, Ordering::Relaxed);
    ran
}

/// Hand `ready` (owned, grace period elapsed) to the worker, or run it inline
/// when no worker hook is installed.
pub(super) fn offload_or_run(ready: Chain) {
    if ready.is_empty() {
        return;
    }
    let hook = OFFLOAD_WAKE.load(Ordering::Acquire);
    if hook == 0 {
        // SAFETY: `ready` is owned and reclaimable (caller contract).
        unsafe { run_droppers(ready.head) };
        return;
    }
    offload(ready, hook);
}

/// Hand a nonempty `ready` (owned, grace period elapsed) to a worker and wake
/// it through `hook`, a non-zero value of [`OFFLOAD_WAKE`].
fn offload(ready: Chain, hook: usize) {
    // Queue identity is independent of the worker's current CPU. Workers may
    // migrate on CPU hot-unplug; CPUs brought online later still select an
    // existing worker. The hook's acquire publishes the boot-time worker count.
    let worker =
        narf_arch::current_cpu_id().raw() as usize % OFFLOAD_WORKERS.load(Ordering::Relaxed);
    // SAFETY: the caller owns a nonempty chain whose grace period elapsed.
    if unsafe { OFFLOADED[worker].push(ready) } {
        // SAFETY: only `set_reclaim_offload` stores this cell, always with a
        // `fn(usize)` cast to usize.
        let wake: fn(usize) = unsafe { core::mem::transmute::<usize, fn(usize)>(hook) };
        wake(worker);
    }
}

// ── Deferred-drop enqueue / drain ───────────────────────────────────

/// Splice a retired node onto this CPU's reclamation list.
///
/// Allocation-free and infallible — the node's header was allocated with
/// the object it belongs to.
///
/// # Safety
/// `node` must point at the header of a live `crate::DeferNode<T>` that
/// has been unlinked from anywhere a new reader could reach it, and must
/// not already be on a list.
pub(crate) fn defer_node(node: *mut DeferHdr) {
    if node.is_null() {
        return;
    }
    // Order the caller's unpublish before the epoch read: a CPU leaving idle
    // adopts the epoch and fences before its first RCU load (see
    // `exit_idle`), so either it cannot load this object any more, or this
    // read sees an epoch no older than the one it adopted.
    fence(Ordering::SeqCst);
    let epoch = GLOBAL_EPOCH.load(Ordering::Acquire);
    // Masked: this is reachable from both task context and interrupt handlers
    // (one that drops an RCU-protected object retires it here), and a drain
    // changes the same bucket.
    with_bucket(|bucket| {
        // SAFETY: the caller hands over a live node that no new reader can
        // reach, so writing its header races nothing.
        unsafe {
            (*node).epoch = epoch;
            bucket.open.push(node);
        }
    });
    RETIRED[census_cpu()].fetch_add(1, Ordering::Relaxed);
}

/// `inline`: run ready destructors here (the explicit grace-period waits) or
/// hand them to the reclaim worker when one is installed (implicit drains).
///
/// A caller the timer moves to another CPU partway puts the rest back there.
/// That is sound: a node waits for its own epoch, whichever bucket it is in.
fn drain_local_bucket(inline: bool) {
    // The scan skips an idle CPU, which may wake before the scan ends and read
    // objects that are retired only then: free nothing stamped from here on.
    // (The executor's own report bounds the scan the same way, but a waiting
    // task can be moved and has none.) What was stamped earlier was unlinked
    // before the fence the scan starts with, and a CPU the scan found idle
    // passes its own fence later than that, before its first load. So this
    // load has to stay ahead of the scan.
    let before = GLOBAL_EPOCH.load(Ordering::SeqCst);
    let min_q = min_last_quiescent().min(before);
    // Phase 1 — IRQ-masked: DETACH everything. Without the mask an IRQ
    // calling `defer_node` mid-walk would splice onto a head we are
    // simultaneously rewriting and one of the two nodes would be lost.
    //
    // Detaching wholesale, rather than walking in place, means an IRQ that
    // fires between phases simply starts a fresh chain in the (now empty)
    // bucket — nothing to reconcile, and no entry can be dropped.
    let mut list = with_bucket(|bucket| {
        let mut all = bucket.open.take();
        all.join(bucket.sealed.take());
        all
    })
    .head;

    // Phase 2 — IRQs enabled: partition into reclaimable and still-waiting.
    // Pure pointer walking over nodes this call now owns exclusively; no
    // other CPU and no IRQ can see them, because they are off the bucket.
    let mut ready = Chain::EMPTY;
    let mut keep = Chain::EMPTY;
    while !list.is_null() {
        // SAFETY: every node on this list was spliced on by `defer_node`
        // and is still live — nothing reclaims a node but this function and
        // the worker it hands to, and this call owns the detached list
        // outright. `next` is read before the node is linked elsewhere.
        unsafe {
            let next = (*list).next;
            if (*list).epoch < min_q {
                ready.push(list);
            } else {
                keep.push(list);
            }
            list = next;
        }
    }

    // Phase 3 — IRQ-masked: put the still-waiting nodes back, in front of
    // anything an IRQ pushed while phase 2 ran.
    if !keep.is_empty() {
        with_bucket(|bucket| bucket.open.join(keep));
    }

    // Phase 4 — outside the mask: a dropper is arbitrary `Drop` code that may
    // be slow or re-enter `defer_node` (retiring something further), which
    // must be free to take its own mask and splice. Every node on `ready` has
    // an elapsed grace period: every CPU reported quiescence past its
    // retirement epoch, so no reader is viewing it.
    if inline {
        // SAFETY: `ready` is owned and reclaimable (above).
        unsafe { run_droppers(ready.head) };
    } else {
        offload_or_run(ready);
    }
}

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

/// Per CPU: an expedited grace period is waiting for this CPU.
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

/// Target side, from the kick's interrupt handler: whether an expedited
/// grace period asked this CPU for a quiescent state (consumed). The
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

/// Mark and interrupt every other CPU still behind `target`. Returns the
/// mask kicked.
fn expedite_kick(target: u64) -> CpuMask {
    // Pairs with the fence in `exit_idle`, as in `all_cpus_past`.
    fence(Ordering::SeqCst);
    let me = census_cpu();
    let mut mask = CpuMask::EMPTY;
    for (cpu, c) in census_cells() {
        if cpu != me && c.last_quiescent.load(Ordering::Acquire) < target {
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
            expedite_kick(target);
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

    // Only this CPU's bucket: each CPU drains its own at its own quiescent
    // points, and reaching in would race the owner's `UnsafeCell`. Then the
    // offloaded list: the quiescent reports above may have handed this
    // wait's nodes to the worker, and `sync` promises they are dropped. (What
    // a caller retired on a CPU it has since left, that CPU reclaims.)
    drain_local_bucket(true);
    let _ = run_offloaded_reclaim();
    true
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
        expedite_kick(target);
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
            drain_local_bucket(true);
            let _ = run_offloaded_reclaim();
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
            for mut node in [bucket.open.head, bucket.sealed.head] {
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
