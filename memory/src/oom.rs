// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Out-of-memory killer seam + async reaper.
//!
//! When the frame pool is exhausted and in-kernel reclaim (page-cache
//! shrinkers, the LRU sweep) cannot free enough, the last recourse is to
//! reclaim a userspace process's memory. The *policy* — which process to kill —
//! lives outside this crate: `memory` cannot enumerate tasks or deliver signals
//! without a dependency cycle. This module defines the [`OomKiller`] trait an
//! upper layer (or an out-of-tree crate) implements and registers via
//! [`register_oom_killer`], plus the async reaper that reclaims a chosen
//! victim's resident anonymous frames without waiting for it to schedule and
//! run its own exit teardown.
//!
//! # Soundness of cross-task reaping
//!
//! Reaping another task's page tables would be unsound if done naively. Three
//! invariants make [`AddressSpace::reap_anonymous`](crate::address_space::AddressSpace::reap_anonymous)
//! safe:
//!
//!   * The reaper holds an `Arc<AddressSpace>` (in [`OomVictim`]), so the
//!     last-`Arc` `Drop` teardown — which frees the same frames — cannot run
//!     concurrently. No double free.
//!   * No victim thread can be mid-fault on the same table while the reaper
//!     issues its shootdown. The scheduler maintains an explicit per-address-
//!     space live-task count: admission increments before publication and final
//!     slot drop decrements after the task can no longer run. Reaping waits for
//!     that count to reach zero. This is deliberately independent of `Arc`
//!     ownership, because passive kernel references pin lifetime without being
//!     able to fault or contend the IRQ-disabling region lock.
//!   * A forced full user-TLB shootdown lands before any frame is freed, so a
//!     CPU still momentarily running the doomed task cannot alias a reused
//!     frame through a stale entry (its next access simply re-faults).
//!
//! # Reaping only after the last task exits
//!
//! Every scheduler task attached to an address space contributes exactly one
//! live-task count, whether the address space is single-threaded or
//! `vm_shared`. SIGKILL propagates to all threads of a group, and final slot
//! drop retires each count. The zero transition wakes the dedicated reaper;
//! until then the victim remains queued without consuming its transient-lock
//! retry budget. The forced full cross-CPU shootdown flushes stale entries left
//! on CPUs where the dead task ran before any frame becomes reusable.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::address_space::{exits_underway, AddressSpace};
use crate::context::AllocFlags;
use crate::reclaim::Constraint;
use crate::slowpath::Request;

/// A process the OOM policy selected to relieve memory pressure. The killer has
/// already initiated its death (e.g. queued SIGKILL); the `address_space`
/// handle lets the reaper reclaim its resident anonymous frames promptly, and
/// holding this `Arc` pins the address space so its `Drop` teardown cannot race
/// the reaper.
pub struct OomVictim {
    /// Process id (for logging / dedupe reporting).
    pub pid: u64,
    /// Thread id the kill was delivered to (dedupe key in the backlog).
    pub tid: u64,
    /// Resident pages at selection time — diagnostic only.
    pub rss_pages: usize,
    /// The victim's address space, pinned for the reaper.
    pub address_space: Arc<AddressSpace>,
    /// Remaining reaper passes this victim may be requeued for before it is
    /// abandoned to normal exit teardown. Decremented only for a transient
    /// region-lock collision after every victim task is quiescent; waiting for
    /// task exit is event-driven and does not consume this budget.
    pub retries_left: u32,
}

impl core::fmt::Debug for OomVictim {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // `AddressSpace` is not `Debug`; report identity + size instead.
        f.debug_struct("OomVictim")
            .field("pid", &self.pid)
            .field("tid", &self.tid)
            .field("rss_pages", &self.rss_pages)
            .field("retries_left", &self.retries_left)
            .finish_non_exhaustive()
    }
}

/// Result of one attempt to reap a victim's anonymous frames, so the reaper can
/// tell "made progress / nothing to do" apart from "temporarily can't and
/// should retry".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapOutcome {
    /// Reaped this many base pages (may be 0 if the AS was already reaped —
    /// idempotent). Terminal: the victim is dropped.
    Reaped(usize),
    /// Nothing reapable (empty / no root). Terminal: the victim is dropped.
    Nothing,
    /// Could not proceed WITHOUT losing soundness — the region lock's `try_lock`
    /// failed, or a victim task is still executable. The caller should requeue
    /// and retry after the appropriate event.
    Blocked,
}

/// Pluggable OOM policy. Implement this in a layer that can enumerate tasks and
/// deliver signals, then install it with [`register_oom_killer`]. An
/// out-of-tree crate can provide its own policy the same way.
pub trait OomKiller: Send + Sync {
    /// Select the highest-badness eligible victim, initiate its death (e.g.
    /// queue SIGKILL), and return it for asynchronous reaping. Returns `None`
    /// when nothing is eligible (only unkillable / kernel tasks remain), and
    /// while the memory of an earlier victim is about to come back.
    ///
    /// Called from the memory-pressure path: it must not allocate on the
    /// failure path and must not block.
    fn select_victim(&self) -> Option<OomVictim>;

    /// Whether the memory of an earlier victim is about to come back, so that
    /// [`Self::select_victim`] takes nobody although there may be somebody.
    fn waits_for_victim(&self) -> bool {
        false
    }

    /// Whether a process that was killed still has memory, however long ago that was. The
    /// default knows of none.
    fn has_victim(&self) -> bool {
        false
    }

    /// Select a victim among the tasks that can have memory on the nodes of
    /// `constraint`, which are full while others may have room (Linux
    /// `oom_cpuset_eligible`). The default knows no nodes.
    fn select_victim_on(&self, _constraint: Constraint) -> Option<OomVictim> {
        self.select_victim()
    }

    /// Select the highest-badness victim RESTRICTED to `pids` — the member set
    /// of a cgroup subtree that breached `memory.max`. Returns `None` when no
    /// listed pid is an eligible victim (the charge is then failed as ENOMEM
    /// rather than killing outside the offending cgroup, matching cgroup v2).
    /// The default ignores the filter for policies without cgroup awareness.
    fn select_victim_in(&self, _pids: &[u64]) -> Option<OomVictim> {
        self.select_victim()
    }
}

static OOM_KILLER: IrqSafeSpinLock<Option<&'static dyn OomKiller>> = IrqSafeSpinLock::new(None);

/// Global OOM-policy serialization, matching Linux's single `oom_lock` role.
/// Reclaim itself remains per-node, but only one worker may select and reap a
/// global victim at a time.
static OOM_SELECTION_ACTIVE: AtomicBool = AtomicBool::new(false);

struct OomSelectionGuard;

impl Drop for OomSelectionGuard {
    fn drop(&mut self) {
        OOM_SELECTION_ACTIVE.store(false, Ordering::Release);
    }
}

fn try_begin_oom_selection() -> Option<OomSelectionGuard> {
    OOM_SELECTION_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| OomSelectionGuard)
}

/// Bounded backlog of victims awaiting reaping. Pre-reserved at registration so
/// enqueue never allocates — freeing memory must not require allocating memory.
const REAP_BACKLOG: usize = 16;
/// TCB-arena leftover, justified: allocated once at boot in
/// `register_oom_killer` (FRAME) with capacity `REAP_BACKLOG + 1`;
/// enqueue is bounded below `REAP_BACKLOG` and requeue reuses the
/// popped slot, so the buffer never grows in any domain — and
/// `TcbDeque` has no reserve API to pre-warm an arena buffer
/// without allocating on the OOM path itself.
static REAP_QUEUE: IrqSafeSpinLock<Option<VecDeque<OomVictim>>> = IrqSafeSpinLock::new(None);

/// Only one context may hold an in-flight victim outside the queue. Besides
/// making reaping match Linux's single oom_reaper shape, this reserves exactly
/// one extra deque slot for a blocked victim even if selection fills the
/// logical backlog while the pass is outside the lock.
static REAP_ACTIVE: AtomicBool = AtomicBool::new(false);

struct ReapGuard;

impl Drop for ReapGuard {
    fn drop(&mut self) {
        REAP_ACTIVE.store(false, Ordering::Release);
    }
}

fn try_begin_reap() -> Option<ReapGuard> {
    REAP_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| ReapGuard)
}

/// How many post-quiescence region-lock collisions may be retried before a
/// victim is abandoned to its normal exit teardown. Live tasks do not consume
/// this budget: their final scheduler detach wakes the reaper directly.
const REAP_MAX_RETRIES: u32 = 8;

/// Set while at least one victim is queued, so the reaper kthread knows to run.
static REAP_PENDING: AtomicBool = AtomicBool::new(false);

/// Set by a reap pass only when every victim task is quiescent but a transient
/// region-lock owner prevented progress. The persistent worker consumes this
/// bit and yields before retrying; a live victim instead waits for its final
/// scheduler detach event without spinning.
static REAP_RETRY_SOON: AtomicBool = AtomicBool::new(false);

/// Allocation-free wake seam for the upper-layer persistent OOM reaper task.
/// `memory` cannot depend on the scheduler/frame crates, so boot installs a
/// plain function pointer after preallocating the worker and its stack.
static REAPER_WAKE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Count of victims abandoned to normal exit teardown after exhausting their
/// requeue budget (retry bound reached with no progress). Diagnostic only — a
/// nonzero value means some anonymous frames waited for the victim's own exit
/// instead of being reaped promptly. Never leaked silently: `reap_all` bumps
/// this on every abandonment and the reaper's driver surfaces it via
/// [`reap_abandoned_count`].
static REAP_ABANDONED: AtomicUsize = AtomicUsize::new(0);

/// Install the OOM policy and arm the reap backlog. Intended to be called once
/// at boot; last registration wins.
pub fn register_oom_killer(killer: &'static dyn OomKiller) {
    *OOM_KILLER.lock() = Some(killer);
    let mut q = REAP_QUEUE.lock();
    if q.is_none() {
        *q = Some(VecDeque::with_capacity(REAP_BACKLOG + 1));
    }
}

/// Install the wake hook for the boot-preallocated OOM reaper worker.
pub fn set_reaper_wake_hook(hook: fn()) {
    REAPER_WAKE_HOOK.store(hook as usize, Ordering::Release);
}

pub(crate) fn wake_reaper() {
    let p = REAPER_WAKE_HOOK.load(Ordering::Acquire);
    if p != 0 {
        // SAFETY: `p` came from a real static `fn()` in
        // `set_reaper_wake_hook` and registration is append-only at boot.
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(p) };
        hook();
    }
}

/// Wake the reaper only when a queued victim can benefit. Called by the
/// address-space live-task counter's one-to-zero transition.
pub(crate) fn wake_reaper_if_pending() {
    if REAP_PENDING.load(Ordering::Acquire) {
        wake_reaper();
    }
}

/// True once a policy is installed.
pub fn is_armed() -> bool {
    OOM_KILLER.lock().is_some()
}

/// Test-only: clear the installed OOM policy so a test's mock killer never
/// leaks into another test or the live kernel. Mirrors
/// [`reclaim::__reset_anon_reclaimer_for_test`](crate::reclaim::__reset_anon_reclaimer_for_test).
#[doc(hidden)]
pub fn __reset_oom_killer_for_test() {
    *OOM_KILLER.lock() = None;
}

/// Ask the installed policy to kill one victim and queue it for the reaper.
/// Returns the killed process's pid (for the caller to log a Linux-style
/// "Out of memory: Killed process N" line), or `None` if nothing was
/// eligible. Safe to call from the reclaim pump (executor context).
pub fn request_oom_relief() -> Option<u64> {
    // OOM selection/reap allocations run under the memalloc scope: they may
    // draw the reserve and must never request reclaim/OOM or wake kswapd
    // (that would kill to satisfy the killer's own metadata).
    let _scope = crate::context::MemallocScope::reclaim();
    let selection = try_begin_oom_selection()?;
    // `&'static dyn OomKiller` is Copy, so this drops the registry lock before
    // calling into the (possibly allocating) policy.
    let killer = (*OOM_KILLER.lock())?;
    *REQUEST.lock() = Request::default();
    let killed = enqueue_victim(killer.select_victim()?);
    drop(selection);
    if killed.is_some() {
        wake_reaper();
    }
    killed
}

/// How long another process is spared while one that was killed still has its memory. Linux
/// gives up on a victim after its reaper has tried for a second
/// (`MAX_OOM_REAP_RETRIES`); here nothing is freed before the exit.
pub const VICTIM_NS: u64 = 2_000_000_000;

/// What came of asking for a process to be killed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Relief {
    /// This process was killed.
    Killed(u64),
    /// Nobody had to be, now: there is memory, another task sees to it, or an earlier
    /// victim still exits.
    Underway,
    /// Nobody is left to kill, but somebody who was killed has not ended in [`VICTIM_NS`],
    /// or the memory of a program that has ended comes back right now. It may be waiting for
    /// what the caller holds.
    Overdue,
    /// There is nobody to kill, and nobody who was killed has memory left.
    NoVictim,
    /// There is no OOM killer (`oom_killer_disabled`).
    Disabled,
}

/// What the choice that is made now is for. Written by who holds
/// [`OOM_SELECTION_ACTIVE`].
static REQUEST: IrqSafeSpinLock<Request> = IrqSafeSpinLock::new(Request {
    order: 0,
    flags: AllocFlags::NONE,
    low: false,
    task: 0,
});

/// The allocation that somebody is to be killed for, for [`OomKiller`]'s report.
pub fn request() -> Request {
    *REQUEST.lock()
}

/// `out_of_memory`: have a process killed for `request` of tasks that can use the nodes of
/// `constraint`, if they are `short` still, and drain its queued pages. One choice is made
/// at a time, whoever asks; somebody else who does gets [`Relief::Underway`], and asks again
/// when an allocation is refused again.
///
/// The kernel ends with [`Relief::NoVictim`], so that is the answer only when no memory was
/// on its way back at any time of the choice.
///
/// Call it with no spinlock held. It waits for nobody.
pub fn out_of_memory(constraint: Constraint, request: Request, short: impl Fn() -> bool) -> Relief {
    let _scope = crate::context::MemallocScope::reclaim();
    let Some(selection) = try_begin_oom_selection() else {
        return Relief::Underway;
    };
    if !short() {
        return Relief::Underway;
    }
    *REQUEST.lock() = request;
    // `&'static dyn OomKiller` is Copy, so this drops the registry lock before
    // calling into the (possibly allocating) policy.
    let Some(killer) = *OOM_KILLER.lock() else {
        return Relief::Disabled;
    };
    // Nobody is chosen while one who was killed still ends. That one can be gone when the
    // choice is over, and then there may be others to kill.
    let had_victim = killer.has_victim();
    let victim = match constraint {
        Constraint::None => killer.select_victim(),
        limited => killer.select_victim_on(limited),
    };
    let killed = victim.and_then(enqueue_victim);
    let freed = reap_all();
    drop(selection);
    if killed.is_some() || reap_pending() {
        wake_reaper();
    }
    match killed {
        Some(pid) => Relief::Killed(pid),
        None if freed != 0 || killer.waits_for_victim() => Relief::Underway,
        None if reap_pending() || killer.has_victim() || exits_underway() => Relief::Overdue,
        None if had_victim || !short() => Relief::Underway,
        None => Relief::NoVictim,
    }
}

/// A task of the kernel whose allocation found nothing to reclaim has a process killed
/// (`__alloc_pages_may_oom`). For more than one page that happens also with free memory
/// left, which is then in too small pieces. See [`out_of_memory`].
pub fn kill_for_kernel(request: Request) -> Relief {
    out_of_memory(Constraint::None, request, || {
        request.order != 0 || crate::reclaim::user_memory_is_short(Constraint::None)
    })
}

/// When a shortage of memory goes to the OOM killer, for one kswapd or a task whose
/// allocation the kernel makes (Linux
/// `should_reclaim_retry`): not while a round of reclaim frees something, and not
/// at once when one frees nothing. Clean pages may be in use or locked for the
/// moment, and dirty ones go once they are written.
#[derive(Debug, Default)]
pub struct ReclaimRetries {
    /// Rounds in a row that got nowhere.
    no_progress: u32,
    /// Rounds that freed nothing while pages were being written.
    writing: u32,
    /// The pages written since boot, as last seen.
    written: u64,
}

impl ReclaimRetries {
    /// Linux `MAX_RECLAIM_RETRIES`.
    const MAX_NO_PROGRESS: u32 = 16;
    /// Rounds that wait for writes however many of these end: where all that is
    /// written is dirtied again, nothing is ever freed.
    const MAX_WRITING: u32 = 100;

    /// No round yet.
    pub const fn new() -> Self {
        Self {
            no_progress: 0,
            writing: 0,
            written: 0,
        }
    }

    /// Something was freed, or there is memory again.
    pub fn restart(&mut self) {
        self.no_progress = 0;
        self.writing = 0;
    }

    /// A round freed nothing. `worth_it`: there is enough left that could be
    /// freed ([`crate::reclaim::could_reclaim_enough`]); `written`: the pages
    /// written to files since boot. Whether to reclaim again before a process is
    /// killed.
    pub fn again(&mut self, worth_it: bool, written: u64) -> bool {
        let wrote = core::mem::replace(&mut self.written, written) != written;
        if worth_it && wrote && self.writing < Self::MAX_WRITING {
            self.writing += 1;
            self.no_progress = 0;
            return true;
        }
        if worth_it && self.no_progress < Self::MAX_NO_PROGRESS {
            self.no_progress += 1;
            return true;
        }
        self.restart();
        false
    }
}

mod reclaim_retry_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::ReclaimRetries;

    /// A process is killed only after a number of rounds that got nowhere, and
    /// at once when nothing is left to reclaim.
    fn smoke_oom_comes_after_reclaim_got_nowhere() -> TestResult {
        let rounds = |retries: &mut ReclaimRetries, written: fn(u32) -> u64| {
            (0..1000)
                .find(|round| !retries.again(true, written(*round)))
                .unwrap_or(u32::MAX)
        };
        let mut retries = ReclaimRetries::new();
        if retries.again(false, 0) {
            return TestResult::Fail("reclaim goes on although nothing can be reclaimed");
        }
        if rounds(&mut retries, |_| 0) != ReclaimRetries::MAX_NO_PROGRESS {
            return TestResult::Fail("not sixteen rounds without progress before a kill");
        }
        // Each round that sees pages written starts the count again, but not for
        // ever.
        if rounds(&mut retries, |round| u64::from(round) + 1)
            != ReclaimRetries::MAX_WRITING + ReclaimRetries::MAX_NO_PROGRESS
        {
            return TestResult::Fail("writes are not waited for, or without an end");
        }
        for _ in 0..ReclaimRetries::MAX_NO_PROGRESS {
            let _ = retries.again(true, 0);
        }
        retries.restart();
        if rounds(&mut retries, |_| 0) != ReclaimRetries::MAX_NO_PROGRESS {
            return TestResult::Fail("progress does not start the count again");
        }
        TestResult::Pass
    }

    kernel_test_in!("memory/oom", smoke_oom_comes_after_reclaim_got_nowhere);
}

/// Cgroup-scoped variant: kill one victim chosen ONLY from `pids` (a cgroup
/// subtree that breached `memory.max`). Returns the killed pid, or `None` when
/// no listed pid is eligible — in which case the caller fails the charge as
/// ENOMEM rather than killing outside the offending cgroup (cgroup v2 semantics).
pub fn request_oom_relief_in(pids: &[u64]) -> Option<u64> {
    let selection = try_begin_oom_selection()?;
    let killer = (*OOM_KILLER.lock())?;
    *REQUEST.lock() = Request::default();
    let killed = enqueue_victim(killer.select_victim_in(pids)?);
    drop(selection);
    wake_reaper();
    killed
}

mod selection_gate_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::try_begin_oom_selection;

    fn smoke_oom_selection_gate_serializes_and_releases() -> TestResult {
        let Some(first) = try_begin_oom_selection() else {
            return TestResult::Fail("OOM selection gate unexpectedly busy");
        };
        if try_begin_oom_selection().is_some() {
            return TestResult::Fail("concurrent OOM selection was admitted");
        }
        drop(first);
        if try_begin_oom_selection().is_none() {
            return TestResult::Fail("OOM selection gate did not release");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "memory/oom",
        smoke_oom_selection_gate_serializes_and_releases
    );
}

mod kernel_relief_tests {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{kill_for_kernel, reap_pending, OomKiller, OomVictim, Relief, Request, OOM_KILLER};

    static ASKED: AtomicU32 = AtomicU32::new(0);
    static WAITS: AtomicBool = AtomicBool::new(false);
    static OVERDUE: AtomicBool = AtomicBool::new(false);
    /// Somebody who was killed is there when the choice begins, and gone afterwards.
    static ENDS: AtomicBool = AtomicBool::new(false);

    /// Finds nobody.
    struct Nobody;
    impl OomKiller for Nobody {
        fn select_victim(&self) -> Option<OomVictim> {
            ASKED.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn waits_for_victim(&self) -> bool {
            WAITS.load(Ordering::Relaxed)
        }
        fn has_victim(&self) -> bool {
            OVERDUE.load(Ordering::Relaxed) || ENDS.swap(false, Ordering::Relaxed)
        }
    }

    /// A page is asked for only while there are none. A block is also asked for when the
    /// free memory is in pieces. That an earlier victim still exits, has just ended, or does
    /// not end, is not the same as that there is nobody. Neither is that a program gives its
    /// memory back, or that there is no OOM killer.
    fn smoke_oom_kill_for_the_kernel() -> TestResult {
        static NOBODY: Nobody = Nobody;
        if reap_pending() || crate::reclaim::user_alloc_would_breach_reserve() {
            return TestResult::Skip("memory is short");
        }
        let killer = OOM_KILLER.lock().replace(&NOBODY);
        ASKED.store(0, Ordering::Relaxed);
        WAITS.store(false, Ordering::Relaxed);
        OVERDUE.store(false, Ordering::Relaxed);
        ENDS.store(false, Ordering::Relaxed);
        let kill = |order| {
            kill_for_kernel(Request {
                order,
                ..Request::default()
            })
        };
        let for_a_page = kill(0);
        let asked_for_a_page = ASKED.load(Ordering::Relaxed);
        let nobody = kill(1);
        let asked_for_a_block = ASKED.load(Ordering::Relaxed);
        let gives_back = {
            let _exit = crate::address_space::ExitUnderway::begin();
            kill(1)
        };
        ENDS.store(true, Ordering::Relaxed);
        let ended = kill(1);
        OVERDUE.store(true, Ordering::Relaxed);
        let overdue = kill(1);
        WAITS.store(true, Ordering::Relaxed);
        let exits = kill(1);
        *OOM_KILLER.lock() = None;
        let disabled = kill(1);
        *OOM_KILLER.lock() = killer;
        if (for_a_page, asked_for_a_page) != (Relief::Underway, 0) {
            return TestResult::Fail("somebody was to be killed for a page that is there");
        }
        if nobody != Relief::NoVictim || asked_for_a_block != 1 {
            return TestResult::Fail("nobody to kill did not count as that");
        }
        if gives_back != Relief::Overdue {
            return TestResult::Fail("memory that comes back counted as nobody to kill");
        }
        if ended != Relief::Underway {
            return TestResult::Fail("a victim that has just ended counted as nobody");
        }
        if overdue != Relief::Overdue {
            return TestResult::Fail("a victim that does not end counted as nobody");
        }
        if disabled != Relief::Disabled {
            return TestResult::Fail("that there is no OOM killer counted as something else");
        }
        if exits != Relief::Underway {
            return TestResult::Fail("a victim that still exits counted as nobody");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/oom", smoke_oom_kill_for_the_kernel);
}

/// Queue a selected victim for the async reaper and return its pid. Shared by
/// the global and cgroup-scoped OOM entry points.
fn enqueue_victim(mut victim: OomVictim) -> Option<u64> {
    let pid = victim.pid;
    let tid = victim.tid;
    // Seed the transient-lock retry budget here (not in the policy). Waiting
    // for the final task detach is event-driven and does not decrement it.
    victim.retries_left = REAP_MAX_RETRIES;
    let mut q = REAP_QUEUE.lock();
    let known = (q.as_ref()).is_some_and(|queue| queue.iter().any(|v| v.tid == tid));
    if !known {
        crate::vmstat::count_event(crate::vmstat::VmEvent::OomKill, 1);
    }
    if let Some(queue) = q.as_mut() {
        // Dedupe by tid so repeated pressure ticks don't stack the same
        // victim; drop silently if the bounded backlog is full (the victim's
        // own exit teardown still reclaims it). `push` stays within the
        // reserved capacity, so it never reallocates.
        if !known && queue.len() < REAP_BACKLOG {
            queue.push_back(victim);
            REAP_PENDING.store(true, Ordering::Release);
        }
    }
    Some(pid)
}

/// True when the reaper has queued work.
pub fn reap_pending() -> bool {
    REAP_PENDING.load(Ordering::Acquire)
}

/// Number of victims abandoned to normal exit teardown after their requeue
/// budget was exhausted (diagnostic / test accessor).
pub fn reap_abandoned_count() -> usize {
    REAP_ABANDONED.load(Ordering::Acquire)
}

/// Consume a request for a cooperative retry. This is set only for a reaper
/// collision or a post-quiescence region-lock collision, never merely because
/// a victim task remains alive.
pub fn take_reap_retry_request() -> bool {
    REAP_RETRY_SOON.swap(false, Ordering::AcqRel)
}

/// Reap every queued victim, freeing its resident anonymous frames. Returns the
/// number of base pages reclaimed. Driven by a dedicated reaper kthread from a
/// safe (non-IRQ, no-locks-held) context; each victim's `Arc` is released as it
/// is processed, so if the reaper held the last reference the remaining teardown
/// (page tables, root) completes in `Drop`.
///
/// A victim with live scheduler tasks is requeued WITHOUT spending its retry
/// budget and is revisited when final task detach wakes the worker. Once tasks
/// are quiescent, a transient region-lock collision decrements the bounded
/// retry budget and requests a cooperative retry. Only exhaustion of that
/// post-quiescence budget abandons the victim to normal exit teardown.
///
/// Allocation-free: it processes only the victims present when the pass starts
/// (a length snapshot), popping each from the front and pushing a still-blocked
/// victim to the back of the same pre-reserved `VecDeque`. Both operations are
/// O(1), and the extra reserved slot covers the sole serialized in-flight
/// victim, so freeing memory never allocates.
pub fn reap_all() -> usize {
    let _scope = crate::context::MemallocScope::reclaim();
    // Memory-cgroup OOMs queued by refused user charges run first, here,
    // where no allocator or address-space lock is held; a victim they pick
    // joins the queue this pass then reaps.
    #[cfg(feature = "cgroup")]
    crate::cgroup_charge::run_memcg_oom();
    let Some(_reap) = try_begin_reap() else {
        // The persistent worker will yield and retry after the current pass
        // releases its in-flight victim.
        REAP_RETRY_SOON.store(true, Ordering::Release);
        return 0;
    };
    let mut total = 0;
    let mut retry_soon = false;
    // Snapshot how many victims to process this pass. Blocked victims we push
    // back land beyond this count and are left for the next pass, so a single
    // call can't spin on the same still-blocked victim.
    let mut remaining = {
        let q = REAP_QUEUE.lock();
        q.as_ref().map_or(0, |queue| queue.len())
    };
    while remaining > 0 {
        remaining -= 1;
        // Pop one victim from the front in O(1). Reaping itself runs outside
        // the queue lock (it takes address-space + shootdown locks).
        let mut victim = {
            let mut q = REAP_QUEUE.lock();
            match q.as_mut() {
                Some(queue) => match queue.pop_front() {
                    Some(victim) => victim,
                    None => break,
                },
                _ => break,
            }
        };
        // Passive Arc owners are irrelevant to execution liveness. Only the
        // scheduler-maintained task count proves whether a user can still fault
        // or enter a VMA critical section through this root.
        if !victim.address_space.user_tasks_quiesced() {
            let mut q = REAP_QUEUE.lock();
            if let Some(queue) = q.as_mut() {
                debug_assert!(queue.len() < queue.capacity());
                queue.push_back(victim);
            }
            continue;
        }
        match victim.address_space.reap_anonymous_owned() {
            ReapOutcome::Reaped(pages) => total += pages,
            ReapOutcome::Nothing => {}
            ReapOutcome::Blocked => {
                // Re-check liveness because a task publication racing the first
                // observation must be treated as event-driven task wait, not as
                // a transient lock collision. Valid scheduler lifecycles do not
                // attach after zero, but this keeps the gate fail-closed.
                if !victim.address_space.user_tasks_quiesced() {
                    let mut q = REAP_QUEUE.lock();
                    if let Some(queue) = q.as_mut() {
                        debug_assert!(queue.len() < queue.capacity());
                        queue.push_back(victim);
                    }
                    continue;
                }
                // Every task is quiescent, so Blocked means `try_lock` met a
                // transient passive kernel owner. Retry cooperatively with a
                // bounded budget rather than spinning under this call.
                if victim.retries_left > 0 {
                    victim.retries_left -= 1;
                    let mut q = REAP_QUEUE.lock();
                    if let Some(queue) = q.as_mut() {
                        debug_assert!(queue.len() < queue.capacity());
                        queue.push_back(victim);
                        retry_soon = true;
                    }
                } else {
                    // Retry budget spent. Account it (never a silent leak — the
                    // reaper's driver surfaces this via `reap_abandoned_count`)
                    // and let `victim` drop; its own exit teardown still
                    // reclaims the frames.
                    REAP_ABANDONED.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        // `victim` (and its Arc) drops here for the reaped/nothing/abandoned
        // cases; a requeued victim was moved back into the queue above.
    }
    // Leave REAP_PENDING set iff victims (requeued blockers) remain.
    let still_queued = {
        let q = REAP_QUEUE.lock();
        let pending = q.as_ref().is_some_and(|queue| !queue.is_empty());
        REAP_PENDING.store(pending, Ordering::Release);
        pending
    };
    if retry_soon && still_queued {
        REAP_RETRY_SOON.store(true, Ordering::Release);
    }
    total
}

/// Test-support hooks for the in-kernel `memory` suite (see
/// `crate::tests`). These drive the reap queue directly so a test can exercise
/// the requeue / bounded-retry / vm_shared paths without registering a global
/// policy (which would clobber the boot-installed one). They are `pub(crate)`
/// so only the memory crate's own always-compiled test module can reach them.
/// The reaper smokes that consume them are x86_64-only, so the module is gated
/// to match (it is otherwise dead code on aarch64).
#[cfg(target_arch = "x86_64")]
pub(crate) mod test_support {
    use super::*;

    /// Arm the reap queue (idempotent) so tests can enqueue without registering
    /// a real [`OomKiller`].
    pub(crate) fn arm_queue() {
        let mut q = REAP_QUEUE.lock();
        if q.is_none() {
            *q = Some(VecDeque::with_capacity(REAP_BACKLOG + 1));
        }
    }

    /// The reaper's retry bound, so tests can iterate exactly to exhaustion.
    pub(crate) const MAX_RETRIES: u32 = REAP_MAX_RETRIES;

    /// Drop every queued victim and clear the pending flag, isolating a test
    /// from any leftover state. Returns the number of victims discarded.
    pub(crate) fn drain_queue() -> usize {
        let mut q = REAP_QUEUE.lock();
        let n = q.as_mut().map_or(0, |queue| queue.len());
        if let Some(queue) = q.as_mut() {
            queue.clear();
        }
        REAP_PENDING.store(false, Ordering::Release);
        REAP_RETRY_SOON.store(false, Ordering::Release);
        n
    }

    /// Enqueue a victim with the standard retry budget, mirroring
    /// [`request_oom_relief`] minus the policy call. Returns `true` if it was
    /// queued (deduped by tid; dropped if the bounded backlog is full).
    pub(crate) fn enqueue(mut victim: OomVictim) -> bool {
        victim.retries_left = REAP_MAX_RETRIES;
        let tid = victim.tid;
        let mut q = REAP_QUEUE.lock();
        if let Some(queue) = q.as_mut() {
            if !queue.iter().any(|v| v.tid == tid) && queue.len() < REAP_BACKLOG {
                queue.push_back(victim);
                REAP_PENDING.store(true, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Current number of queued victims (test observability).
    pub(crate) fn queued_len() -> usize {
        let q = REAP_QUEUE.lock();
        q.as_ref().map_or(0, |queue| queue.len())
    }

    /// Snapshot the abandoned-victim counter so a test can measure its own delta
    /// (the counter is process-global and monotonic).
    pub(crate) fn abandoned_count() -> usize {
        REAP_ABANDONED.load(Ordering::Acquire)
    }
}
