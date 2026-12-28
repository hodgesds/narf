// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cgroup-v2 `cpu` / `cpuset` seam (feature `cgroup`).
//!
//! The cgroupfs controllers (`filesystem/src/cgroupfs/cpu.rs`,
//! `cpuset.rs`) own the policy — parsing `cpu.weight`, `cpu.max`,
//! `cpuset.cpus`, computing effective masks and hierarchical cpu
//! configs — and need a way to push the result onto the tasks that
//! currently belong to a cgroup. This module is that push seam:
//! [`apply_cgroup_cpu`] for the `cpu` controller's effective config,
//! and the affinity hook below for `cpuset`.
//!
//! # Hook-install pattern (matches `filesystem/src/devfs.rs`)
//!
//! Rather than have the cgroupfs crate reach into the scheduler's
//! private `READY` queues directly (it can't — `TaskSlot`/`account`
//! are private), the scheduler exposes the real apply functions and,
//! for affinity, an indirection layer: the controller calls
//! [`install_cgroup_affinity_hook`] once at first-`new_state` time
//! (guarded by an atomic), wiring the scheduler's own
//! [`apply_affinity`] in as the live hook, then dispatches through
//! [`cgroup_set_affinity`]. Installing the *scheduler's own* function
//! keeps the indirection honest: the hook is a real, working seam,
//! not a stub, and the install point exists so an alternate scheduler
//! policy could override it without a surface break.
//!
//! # What is REAL vs best-effort on the cooperative executor
//!
//! - **Affinity (`cpuset.cpus.effective`)**: REAL. The pushed mask
//!   lands in the registry's cpuset field, separate from the user
//!   affinity mask; the effective mask is their intersection. The
//!   executor's per-CPU dispatch and work-stealing honour
//!   `TaskSpec.affinity` (`allowed` is a hard constraint, `preferred`
//!   a hint), so recomposing a parked task's `spec.affinity` changes
//!   where it is eligible to run from its next dispatch onward, and
//!   detaching restores the user mask.
//! - **`cpu.weight` / `cpu.idle` / `cpu.max`**: REAL, as a
//!   [`CgroupCpuConfig`] carried on the slot separately from
//!   `Priority`/nice/RT priority. The cgroupfs controller resolves the
//!   effective config from the whole ancestor chain (hierarchical
//!   weight, any-ancestor idle, the quota group of the nearest
//!   `cpu.max`) and publishes it here keyed by membership key (outer
//!   pid, or Linux tid for a threaded override). Every thread of the
//!   process folds the pid config in at enqueue/dispatch (a tid config
//!   wins over the pid one), including a thread that is mid-poll when
//!   the write lands — it folds at its slice-end charge/requeue
//!   boundary, the cooperative equivalent of Linux applying the change
//!   at the next scheduling point. Queued/parked slots that already
//!   carry the key are updated in place by the write itself. Detach
//!   clears the key, restoring the default config; the task's own
//!   nice/RT priority is never touched in either direction.
//!   Enforcement: fair-class vruntime is charged at the entity
//!   weight (nice weight scaled by `cpu.weight / 100`, reweighted
//!   preserving lag on a weight change); `cpu.idle` demotes fair
//!   picks below non-idle fair peers; before every run a member takes
//!   a slice from its `cpu.max` quota group and from each one above,
//!   and gives back what it did not run or owes what it ran beyond. A
//!   group with nothing left reports `Throttled` eligibility (with the
//!   deadline of the period that brings time again), so the existing
//!   budget machinery parks its members until then and preempts a
//!   running one at the end of its slice.
//! - **`cpu.uclamp.min` / `cpu.uclamp.max`**: REAL, in the same config.
//!   A write reaches every thread of the members at once, also one that
//!   runs, and the slots fold it like the rest ([`crate::uclamp`]).
//!
//! Affinity updates use the scheduler's task-identity registry. A task
//! that is *mid-poll* (popped onto the executor stack) observes the new
//! mask immediately through queries and is re-homed when it returns
//! `Poll::Pending`.

use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};

use crate::tcb::ArenaMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::SharedRegistryLock;

use crate::budget::{BudgetEligibility, BudgetView};
use crate::priority::CgroupCpuConfig;
use crate::uclamp::Limits;

use crate::affinity::CpuSet;
use crate::{clear_task_cpuset_mask, current_task_id, set_task_cpuset_mask, TaskId, PARKED, READY};
use narf_lib::cpumask::CpuMask;

// ── memory-controller charge-PID provider ───────────────────────────
//
// The page/frame allocator (`narf-memory`) has no per-task identity of
// its own; the `memory` cgroup controller's charge hook needs "which
// task is allocating right now". The scheduler owns that register
// (`current_task_id`), and `narf-memory` is a dependency, so the
// scheduler is the natural — and only — place that can answer it. The
// `memory` controller calls [`install_memory_pid_provider`] from its
// first-`new_state` lazy-install (the same indirection the cpu/cpuset
// hooks use, just in the opposite direction), wiring the provider below
// into the allocator. See `filesystem/src/cgroupfs/memory.rs`.

/// Function-pointer seam from the userspace process table. The scheduler
/// deliberately does not depend on `narf-userspace`; frame installs this hook
/// once userspace's TaskId-to-ProcessId map is ready.
static MEMORY_PID_RESOLVER: AtomicUsize = AtomicUsize::new(0);
static PROCESS_TASK_RESOLVER: AtomicUsize = AtomicUsize::new(0);
static TASK_TID_RESOLVER: AtomicUsize = AtomicUsize::new(0);

/// Install the resolver which maps a scheduler task id to the outer userspace
/// process id used by cgroup membership. A missing mapping means the task is
/// kernel-internal and its allocation remains unattributed.
///
/// Calling this replaces the prior resolver, which is useful during bootstrap
/// when the userspace process table becomes available after the scheduler.
pub fn install_memory_pid_resolver(resolver: fn(u64) -> Option<u64>) {
    MEMORY_PID_RESOLVER.store(resolver as usize, Ordering::Release);
    // A new resolver can map the same task id to a different pid (bootstrap
    // hand-off; test resolver swaps), so drop every per-CPU memo entry.
    for memo in CHARGE_PID_MEMO.iter() {
        memo.task.store(CHARGE_MEMO_EMPTY, Ordering::Relaxed);
    }
}

/// Install the resolver of a Linux id to its TaskId, used by cgroup controller
/// updates. Cgroup membership is keyed by Linux id: that of the process for
/// its leader, and the tid for another thread. READY slots are keyed by
/// executor-private TaskId.
pub fn install_process_task_resolver(resolver: fn(u64) -> Option<u64>) {
    PROCESS_TASK_RESOLVER.store(resolver as usize, Ordering::Release);
}

/// Install the resolver mapping a scheduler task id to its Linux tid
/// (`None` for a thread-group leader, whose tid is its pid, and for
/// kernel tasks). Lets a threaded-cgroup `cpu` config keyed by tid win
/// over the process config keyed by pid when a slot folds its config.
pub fn install_task_tid_resolver(resolver: fn(u64) -> Option<u64>) {
    TASK_TID_RESOLVER.store(resolver as usize, Ordering::Release);
}

/// Resolve a scheduler task id to its outer pid through the installed
/// memory-pid resolver, without the per-CPU charge memo (config folds
/// are generation-gated, not per-allocation).
pub(crate) fn resolve_task_pid(task: u64) -> Option<u64> {
    let ptr = MEMORY_PID_RESOLVER.load(Ordering::Acquire);
    if ptr == 0 {
        return None;
    }
    // SAFETY: installed from the exact `fn(u64) -> Option<u64>` type.
    let resolve: fn(u64) -> Option<u64> = unsafe { core::mem::transmute(ptr) };
    resolve(task)
}

/// Resolve a scheduler task id to its Linux tid, if it is a non-leader
/// thread with one registered.
fn resolve_task_tid(task: u64) -> Option<u64> {
    let ptr = TASK_TID_RESOLVER.load(Ordering::Acquire);
    if ptr == 0 {
        return None;
    }
    // SAFETY: installed from the exact `fn(u64) -> Option<u64>` type.
    let resolve: fn(u64) -> Option<u64> = unsafe { core::mem::transmute(ptr) };
    resolve(task)
}

/// The task that a cgroup knows by the Linux id `pid`: a process's leader, or
/// another thread of one.
fn process_task(pid: u64) -> Option<TaskId> {
    let ptr = PROCESS_TASK_RESOLVER.load(Ordering::Acquire);
    if ptr == 0 {
        return Some(TaskId(pid));
    }
    // SAFETY: installed from the exact `fn(u64) -> Option<u64>` type above.
    let resolve: fn(u64) -> Option<u64> = unsafe { core::mem::transmute(ptr) };
    resolve(pid).map(TaskId)
}

/// Resolve a process id to the executor task id of its main thread. `None`
/// when no task is known for the pid.
pub fn task_id_for_process(pid: u64) -> Option<u64> {
    process_task(pid).map(|task| task.0)
}

/// Temporarily install a process-to-task resolver while an in-kernel
/// regression test exercises the cgroup seam, then restore the boot-time
/// resolver. Kernel tests share one address space, so leaving a synthetic
/// resolver installed would make later tests order-dependent.
#[doc(hidden)]
pub fn with_process_task_resolver_for_test<R>(
    resolver: fn(u64) -> Option<u64>,
    test: impl FnOnce() -> R,
) -> R {
    let previous = PROCESS_TASK_RESOLVER.swap(resolver as usize, Ordering::AcqRel);
    let result = test();
    PROCESS_TASK_RESOLVER.store(previous, Ordering::Release);
    result
}

/// Test-only: install task->pid and task->tid resolvers for one fixture,
/// restoring the boot-time resolvers afterwards (same rationale as
/// [`with_process_task_resolver_for_test`]).
pub(crate) fn with_task_identity_resolvers_for_test<R>(
    pid_resolver: fn(u64) -> Option<u64>,
    tid_resolver: fn(u64) -> Option<u64>,
    test: impl FnOnce() -> R,
) -> R {
    let prev_pid = MEMORY_PID_RESOLVER.swap(pid_resolver as usize, Ordering::AcqRel);
    let prev_tid = TASK_TID_RESOLVER.swap(tid_resolver as usize, Ordering::AcqRel);
    let result = test();
    MEMORY_PID_RESOLVER.store(prev_pid, Ordering::Release);
    TASK_TID_RESOLVER.store(prev_tid, Ordering::Release);
    result
}

/// Resolve the PID to charge for the in-flight allocation. The current task
/// id is an executor-private identity; cgroup membership is keyed by the
/// userspace ProcessId, so translate it through the installed resolver.
/// Outside a task poll (early boot, between rounds, kernel-internal work), or
/// without a process mapping, allocations stay unattributed rather than being
/// charged to an unrelated cgroup with the same raw numeric id.
fn current_charge_pid() -> Option<u64> {
    let id = current_task_id();
    if id == TaskId::NONE {
        return None;
    }
    let ptr = MEMORY_PID_RESOLVER.load(Ordering::Acquire);
    if ptr == 0 {
        return None;
    }
    // Per-CPU memo of the last task->charge-pid resolution. This runs on EVERY
    // heap allocation, and the resolver (`task_to_pid_raw`) takes a GLOBAL
    // spinlock + registry lookup — so without this, the per-CPU slab's fast
    // path is serialised behind one lock on every alloc (it dominated the CPU
    // when a Wayland compositor faulted in its DSOs, and would collapse under
    // SMP as every CPU contends the same lock). Allocations come in long bursts
    // within a single task, so a per-CPU (task,pid) cache hits almost always,
    // reducing the hot path to two relaxed loads + a compare. A task's pid is
    // stable for its lifetime; a rare stale hit after task-id reuse only
    // mis-attributes accounting (never unsafe).
    let raw = id.raw();
    let cpu = narf_lib::percpu::current_cpu();
    let memo = &CHARGE_PID_MEMO[if cpu < narf_lib::percpu::MAX_CPUS {
        cpu
    } else {
        0
    }];
    if memo.task.load(Ordering::Relaxed) == raw {
        let p = memo.pid.load(Ordering::Relaxed);
        return if p == CHARGE_MEMO_NONE { None } else { Some(p) };
    }
    // SAFETY: `ptr` is non-zero (checked) and was produced by
    // `install_memory_pid_resolver` from the exact function-pointer type.
    let resolve: fn(u64) -> Option<u64> = unsafe { core::mem::transmute(ptr) };
    let pid = resolve(raw);
    // Publish pid before task so a same-CPU IRQ allocation that sees the new
    // task also sees the matching pid (a miss before both stores just
    // re-resolves — safe).
    memo.pid
        .store(pid.unwrap_or(CHARGE_MEMO_NONE), Ordering::Relaxed);
    memo.task.store(raw, Ordering::Relaxed);
    pid
}

/// The process the running task's work is charged to in its cgroups: its
/// outer pid, or `None` outside a task or for a kernel-internal one (the
/// pid the memory controller charges allocations to).
pub fn current_cgroup_pid() -> Option<u64> {
    current_charge_pid()
}

/// A resolver returned `None` (kernel-internal task, no process mapping) — a
/// real sentinel stored in the memo so the miss isn't re-resolved every alloc.
const CHARGE_MEMO_NONE: u64 = u64::MAX;
/// Task slot that has never been populated. Distinct from any real task id
/// (a small monotonic counter) and from `CHARGE_MEMO_NONE`.
const CHARGE_MEMO_EMPTY: u64 = u64::MAX - 1;

#[repr(align(64))]
struct ChargePidMemo {
    task: AtomicU64,
    pid: AtomicU64,
}

/// Per-CPU cache of `current_charge_pid`, cache-line padded to avoid false
/// sharing between CPUs.
static CHARGE_PID_MEMO: [ChargePidMemo; narf_lib::percpu::MAX_CPUS] = [const {
    ChargePidMemo {
        task: AtomicU64::new(CHARGE_MEMO_EMPTY),
        pid: AtomicU64::new(CHARGE_MEMO_NONE),
    }
};
    narf_lib::percpu::MAX_CPUS];

/// Install the `memory`-controller charge-PID provider into
/// `narf-memory`. Idempotent at the allocator side (a second install
/// just re-stores the same fn pointer). Called by the cgroupfs `memory`
/// controller's lazy hook-install so no boot wiring is required; until
/// it runs, the allocator's charge hook has no PID to attribute and
/// memory accounting is simply inactive.
pub fn install_memory_pid_provider() {
    narf_memory::install_cgroup_pid_provider(current_charge_pid);
}

/// Effective `cpu` configs by membership key (outer pid, or Linux tid
/// for a threaded-cgroup override). Only non-default configs are
/// stored; a missing key is the default config, which is what makes
/// detach a plain removal that restores the task. Keying by pid (not
/// TaskId) is load-bearing: fork inheritance publishes the child's
/// config before its slot exists, and every thread of the process —
/// including ones cloned after the write — folds the same config.
static CONFIG_BY_KEY: SharedRegistryLock<ArenaMap<u64, CgroupCpuConfig>> =
    SharedRegistryLock::new(ArenaMap::new());

/// Publication generations, sharded by membership key. A slot folds
/// the registry only when its key's shard has moved since its last
/// fold, so the steady-state dispatch path pays one relaxed load and
/// a fork burst into a weighted cgroup (one publication per child)
/// does not make every task in the system re-resolve its pid. Shard 0
/// additionally bumps on every publication: it is the fold gate for
/// slots that have not resolved a key yet (new and kernel tasks).
static CONFIG_GENERATIONS: [AtomicU64; 64] = [const { AtomicU64::new(1) }; 64];

#[inline]
fn shard_generation(key: u64) -> u64 {
    CONFIG_GENERATIONS[(key & 63) as usize].load(Ordering::Acquire)
}

fn bump_generation(key: u64) {
    CONFIG_GENERATIONS[(key & 63) as usize].fetch_add(1, Ordering::AcqRel);
    if key & 63 != 0 {
        CONFIG_GENERATIONS[0].fetch_add(1, Ordering::AcqRel);
    }
}

/// Linux `cfs_bandwidth_slack_period`: how soon a throttled group looks again
/// for time that a run under way may give back.
const SLACK_PERIOD_NS: u64 = 5_000_000;

/// One cgroup's `cpu.max` bandwidth group, Linux `cfs_bandwidth`. The cap is on
/// the group, so two threads of one process (or two processes in the cgroup)
/// share one quota, on however many CPUs.
///
/// Each group has a lock of its own (`cfs_b->lock`), and nobody holds two of
/// them, or another lock below one: the way up the levels lets go of one before
/// it takes the next. So a deep hierarchy or a busy one costs its own tasks time,
/// and no others.
#[derive(Debug)]
pub(crate) struct QuotaGroup {
    pool: SharedRegistryLock<QuotaPool>,
}

/// The CPU time of a [`QuotaGroup`]: every period fills it up, and all members
/// take slices from it before they run.
#[derive(Default)]
struct QuotaPool {
    /// The next group above, if a level above sets a `cpu.max`. A member takes
    /// its time from this one too, and so on up. [`QUOTA_GROUPS`] owns it.
    parent: Option<TcbWeak<QuotaGroup>>,
    /// Cycles that a period adds to the pool.
    quota: i64,
    period_cycles: u64,
    /// `cpu.max.burst`: cycles the pool may hold beyond one quota.
    burst: i64,
    /// Start of the current period (cycle clock); 0 = not started.
    window_start: u64,
    /// Cycles left in the pool. Below 0 is what runs took beyond their slices,
    /// which later periods pay back.
    runtime: i64,
    /// `runtime` as the last refill left it.
    runtime_snap: i64,
    /// Cycles that runs under way have taken as slices.
    lent: i64,
    nr_periods: u64,
    nr_throttled: u64,
    throttled_cycles: u64,
    nr_bursts: u64,
    burst_cycles: u64,
    /// When the pool ran out, while the group is throttled.
    exhausted_at: Option<u64>,
    /// The last answer of [`quota_view`], for this group and all above it.
    answer: Option<Answer>,
}

impl core::fmt::Debug for QuotaPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // `TcbWeak` has no `Debug`; pool counters are the state.
        f.debug_struct("QuotaPool")
            .field("quota", &self.quota)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

impl QuotaGroup {
    /// Let `change` act on the pool as it is at `now`.
    fn with_pool<R>(&self, now: u64, change: impl FnOnce(&mut QuotaPool) -> R) -> R {
        let mut pool = self.pool.lock();
        pool.roll(now);
        let had_time = pool.runtime > 0;
        let result = change(&mut pool);
        // As long as there is time before and after, every answer stays right.
        if !had_time || pool.runtime <= 0 {
            QUOTA_CHANGES.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}

impl QuotaPool {
    /// The most that the pool holds.
    fn capacity(&self) -> i64 {
        self.quota.saturating_add(self.burst)
    }

    /// When the next period begins.
    fn period_end(&self) -> u64 {
        self.window_start.saturating_add(self.period_cycles)
    }

    /// How many periods have to begin before there is time in the pool.
    fn periods_to_wait(&self) -> u64 {
        if self.runtime > 0 {
            0
        } else {
            self.runtime.unsigned_abs() / self.quota.max(1).unsigned_abs() + 1
        }
    }

    /// `__refill_cfs_bandwidth_runtime`, for a first period and `more` after
    /// it.
    fn refill(&mut self, more: u64) {
        // Beyond its quota the last period lived on what earlier ones left.
        let after = self.runtime.max(0).saturating_add(self.quota);
        let burst = self.runtime_snap.saturating_sub(after);
        if burst > 0 {
            self.nr_bursts = self.nr_bursts.saturating_add(1);
            self.burst_cycles = self.burst_cycles.saturating_add(burst.unsigned_abs());
        }
        let periods = i64::try_from(more).unwrap_or(i64::MAX).saturating_add(1);
        self.runtime = self
            .runtime
            .saturating_add(self.quota.saturating_mul(periods))
            .min(self.capacity());
        self.runtime_snap = self.runtime;
    }

    /// Begin the period that `now` is in (`do_sched_cfs_period_timer`).
    fn roll(&mut self, now: u64) {
        if self.period_cycles == 0 {
            return;
        }
        if self.window_start == 0 {
            self.window_start = now;
            return;
        }
        let begun = now.saturating_sub(self.window_start) / self.period_cycles;
        if begun == 0 {
            return;
        }
        // Linux's period timer goes on for two periods in which nobody waits
        // (`cfs_b->idle`), and what those bring is all that is kept.
        let wait = self.periods_to_wait();
        let periods = begun.min(wait.saturating_add(2));
        self.refill(periods - 1);
        self.nr_periods = self.nr_periods.saturating_add(periods);
        if let Some(since) = self.exhausted_at {
            // The period in which it ran out is counted already.
            if self.runtime > 0 {
                let until = self
                    .window_start
                    .saturating_add(self.period_cycles.saturating_mul(wait));
                self.nr_throttled = self.nr_throttled.saturating_add(wait.saturating_sub(1));
                self.throttled_until(since, until);
            } else {
                self.nr_throttled = self.nr_throttled.saturating_add(periods);
            }
        }
        self.window_start = self
            .window_start
            .saturating_add(self.period_cycles.saturating_mul(begun));
    }

    /// Whether the pool stays empty at `now` until a later period. Changes
    /// nothing.
    fn exhausted(&self, now: u64) -> bool {
        let wait = self.periods_to_wait();
        wait != 0
            && now
                < self
                    .window_start
                    .saturating_add(self.period_cycles.saturating_mul(wait))
    }

    /// The group, throttled since `since`, has time again from `until` on.
    fn throttled_until(&mut self, since: u64, until: u64) {
        self.throttled_cycles = self
            .throttled_cycles
            .saturating_add(until.saturating_sub(since));
        self.exhausted_at = None;
    }

    /// Lend a run `wanted` cycles, or as many as there are.
    fn lend(&mut self, wanted: i64) -> i64 {
        let cycles = wanted.min(self.runtime.max(0));
        self.runtime -= cycles;
        self.lent = self.lent.saturating_add(cycles);
        cycles
    }

    /// A run that was lent `lent` cycles ran for `used`.
    fn settle(&mut self, lent: i64, used: i64) {
        self.lent -= lent;
        self.runtime = self
            .runtime
            .saturating_add(lent)
            .saturating_sub(used)
            .min(self.capacity());
    }

    /// What a member that wants to run finds in this pool alone at `now`, after
    /// so many `changes`.
    fn view(&mut self, changes: u64, now: u64) -> Answer {
        self.roll(now);
        if self.runtime > 0 {
            if let Some(since) = self.exhausted_at {
                // More quota, or a slice that came back.
                self.throttled_until(since, now);
            }
            return Answer {
                changes,
                at: now,
                until: self.period_end(),
                remaining: self.runtime.unsigned_abs(),
                again_at: None,
            };
        }
        let mut again_at = self
            .window_start
            .saturating_add(self.period_cycles.saturating_mul(self.periods_to_wait()));
        if self.runtime.saturating_add(self.lent) > 0 {
            let slack = narf_time::ns_to_cycles(SLACK_PERIOD_NS);
            again_at = again_at.min(now.saturating_add(slack));
        } else if self.exhausted_at.is_none() {
            self.nr_throttled = self.nr_throttled.saturating_add(1);
            self.exhausted_at = Some(now);
        }
        Answer {
            changes,
            at: now,
            until: again_at,
            remaining: 0,
            again_at: Some(again_at),
        }
    }

    /// The last answer, if it still holds. A look through a queue asks for all of
    /// its tasks at one moment, and what was found since then does for each of
    /// them: else each would walk the whole way up again, with the queue locked,
    /// while pools run out and fill elsewhere.
    fn known_answer(&self, changes: u64, now: u64) -> Option<Answer> {
        self.answer
            .filter(|known| now < known.until && (known.changes == changes || known.at >= now))
    }
}

/// The groups by the ids that their cgroups gave them. The lock is held for one
/// look or one change, never for a way up the levels, and not at all when a task
/// is picked: a slot refers to its group itself.
static QUOTA_GROUPS: SharedRegistryLock<ArenaMap<u64, TcbArc<QuotaGroup>>> =
    SharedRegistryLock::new(ArenaMap::new());

/// How often a pool ran out or got time again, other than by a new period, or a
/// link between two groups changed. It moves before the lock of the group that
/// changed is free.
static QUOTA_CHANGES: AtomicU64 = AtomicU64::new(0);

/// What [`quota_view`] found for a group and all above it.
#[derive(Clone, Copy, Debug)]
struct Answer {
    /// It holds after this many [`QUOTA_CHANGES`], and before the moment `until`.
    changes: u64,
    /// The moment it was asked for. It does for whoever asks for this one or one
    /// before it, also when something has changed since.
    at: u64,
    until: u64,
    /// The least that a level had when it was asked, 0 if one has nothing.
    remaining: u64,
    /// When to ask again, if one has nothing.
    again_at: Option<u64>,
}

impl Answer {
    fn view(&self) -> BudgetView {
        BudgetView {
            eligibility: if self.again_at.is_some() {
                BudgetEligibility::Throttled
            } else {
                BudgetEligibility::Eligible
            },
            remaining_cycles: self.remaining,
            replenish_at_cycles: self.again_at,
            borrowed_cycles: 0,
            debt_cycles: 0,
        }
    }
}

/// The group that is published as `id`.
pub(crate) fn quota_group(id: u64) -> Option<TcbArc<QuotaGroup>> {
    if id == 0 {
        return None;
    }
    QUOTA_GROUPS.lock().get(&id).cloned()
}

/// Bandwidth counters for one quota group, for `cpu.stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupQuotaStats {
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_cycles: u64,
    pub nr_bursts: u64,
    pub burst_cycles: u64,
}

/// Publish (or, with `quota_us = None`, withdraw) the `cpu.max` group
/// `group` — one per cgroup level that sets a quota, linked to the next one
/// above it by [`link_cgroup_quota_groups`]. As in Linux's
/// `tg_set_cfs_bandwidth`, a write adds a quota to the pool and forgives what
/// the group owed, the period goes on, and throttled members look again. Times
/// are the cgroupfs µs values, converted to the scheduler cycle clock here.
pub fn set_cgroup_quota_group(group: u64, quota_us: Option<u64>, period_us: u64, burst_us: u64) {
    if group == 0 {
        return;
    }
    let Some(quota_us) = quota_us else {
        let gone = QUOTA_GROUPS.lock().remove(&group);
        // Nobody waits for one that was not there.
        if gone.is_some() {
            resched_for_waiting_members();
        }
        return;
    };
    let cycles = |us: u64| narf_time::ns_to_cycles(us.saturating_mul(1000));
    // `max_cfs_runtime` leaves room for this in 64 bits.
    let signed = |us: u64| i64::try_from(cycles(us)).unwrap_or(i64::MAX);
    let now = narf_time::now_cycles();
    let new = || {
        TcbArc::new(QuotaGroup {
            pool: SharedRegistryLock::new(QuotaPool::default()),
        })
    };
    let group = QUOTA_GROUPS.lock().get_or_insert_with(group, new).clone();
    group.with_pool(now, |pool| {
        pool.quota = signed(quota_us).max(1);
        pool.period_cycles = cycles(period_us);
        pool.burst = signed(burst_us);
        pool.runtime = pool
            .runtime
            .max(0)
            .saturating_add(pool.quota)
            .min(pool.capacity());
        pool.runtime_snap = pool.runtime;
        if let Some(since) = pool.exhausted_at {
            pool.throttled_until(since, now);
        }
    });
    resched_for_waiting_members();
}

/// Have each CPU look again that has a queued task which a `cpu.max` may hold.
/// The others go on undisturbed.
fn resched_for_waiting_members() {
    for (cpu, queue) in READY.iter().enumerate() {
        let waits = queue.lock().as_ref().is_some_and(|slots| {
            slots.iter().any(|slot| {
                slot.spec.cgroup.quota != 0 && slot.awake.at_user.load(Ordering::Acquire)
            })
        });
        if waits {
            look_through_queue(cpu);
        }
    }
}

/// Have `cpu`, which may be this one, look through its queue again
/// (`resched_curr`).
fn look_through_queue(cpu: usize) {
    if cpu == narf_lib::percpu::current_cpu() {
        crate::resched_current();
    } else {
        crate::resched_remote(cpu as u32);
    }
}

/// Name for each `(group, parent)` the next group above `group`, 0 for none: a
/// member of `group` takes its time from both, and from all that are above.
/// Groups that are not published are passed over.
pub fn link_cgroup_quota_groups(links: &[(u64, u64)]) {
    for &(group, above) in links {
        let Some(group) = quota_group(group) else {
            continue;
        };
        let above = quota_group(above);
        let parent = above.as_ref().map(TcbArc::downgrade);
        let mut pool = group.pool.lock();
        let same_parent = match (&pool.parent, &above) {
            (None, None) => true,
            (Some(weak), Some(above)) => weak
                .upgrade()
                .is_some_and(|current| TcbArc::ptr_eq(&current, above)),
            _ => false,
        };
        if same_parent {
            // Every answer stays right.
            continue;
        }
        pool.parent = parent;
        QUOTA_CHANGES.fetch_add(1, Ordering::Relaxed);
    }
}

/// How many groups a member of `group` takes its time from.
#[doc(hidden)]
pub fn __quota_levels_for_test(group: u64) -> usize {
    let mut levels = 0;
    let mut next = quota_group(group);
    while let Some(level) = next {
        levels += 1;
        next = level.pool.lock().parent.as_ref().and_then(TcbWeak::upgrade);
    }
    levels
}

/// Current bandwidth counters for `group` (zeroes when unpublished).
pub fn cgroup_quota_stats(group: u64) -> CgroupQuotaStats {
    let Some(group) = quota_group(group) else {
        return CgroupQuotaStats::default();
    };
    let now = narf_time::now_cycles();
    let mut pool = group.pool.lock();
    pool.roll(now);
    let throttled = pool
        .exhausted_at
        .map_or(0, |since| now.saturating_sub(since));
    CgroupQuotaStats {
        nr_periods: pool.nr_periods,
        nr_throttled: pool.nr_throttled,
        throttled_cycles: pool.throttled_cycles.saturating_add(throttled),
        nr_bursts: pool.nr_bursts,
        burst_cycles: pool.burst_cycles,
    }
}

/// The effective config currently published for membership `key`, if
/// non-default. Test/stat surface; dispatch folds through the registry.
pub fn cgroup_cpu_config_for_key(key: u64) -> Option<CgroupCpuConfig> {
    CONFIG_BY_KEY.lock().get(&key).copied()
}

/// Publish the effective `cpu` config for membership `key` (outer pid
/// or Linux tid). A default config clears the key — detach restore.
/// Queued/parked slots already carrying the key (and the process's
/// main thread, if it has not folded yet) are updated in place;
/// running and not-yet-spawned threads fold via the generation check
/// at their next enqueue/dispatch/charge boundary. The task's
/// nice/RT priority is never read or written here.
pub fn apply_cgroup_cpu(key: u64, config: CgroupCpuConfig) -> bool {
    apply_cgroup_cpu_batch(&[(key, config)])
}

/// Batch form of [`apply_cgroup_cpu`]: a subtree-wide reapply (an
/// ancestor `cpu.weight`/`cpu.max`/`cpu.idle` write) publishes every
/// descendant member's recomputed config with one queue scan.
pub fn apply_cgroup_cpu_batch(updates: &[(u64, CgroupCpuConfig)]) -> bool {
    let mut changed: alloc::vec::Vec<(u64, CgroupCpuConfig)> = alloc::vec::Vec::new();
    let mut clamped: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    {
        let mut by_key = CONFIG_BY_KEY.lock();
        for &(key, mut config) in updates {
            if key == 0 {
                continue;
            }
            config.key = key;
            config.weight = config.weight.clamp(1, 10_000);
            let previous = by_key.get(&key).copied();
            if previous.unwrap_or_default().clamps != config.clamps {
                clamped.push(key);
            }
            if config.is_default() {
                if by_key.remove(&key).is_some() {
                    changed.push((
                        key,
                        CgroupCpuConfig {
                            key,
                            ..Default::default()
                        },
                    ));
                }
            } else if previous != Some(config) {
                by_key.insert(key, config);
                changed.push((key, config));
            }
        }
    }
    if changed.is_empty() {
        return false;
    }
    for &(key, _) in &changed {
        bump_generation(key);
    }
    if !clamped.is_empty() {
        clamped.sort_unstable();
        follow_clamps(&clamped);
    }
    // Main-thread slots that have not folded yet carry key 0; name them
    // through the pid->task resolver so the write reaches them now
    // rather than at their next dispatch. Another thread's slot takes its tid
    // along with its pid when it folds.
    let mains: alloc::vec::Vec<(u64, CgroupCpuConfig)> = changed
        .iter()
        .filter_map(|&(key, config)| {
            let task = process_task(key)?.raw();
            resolve_task_tid(task).is_none().then_some((task, config))
        })
        .collect();
    for (cpu, q) in READY.iter().enumerate() {
        let mut look_again = false;
        {
            let mut g = q.lock();
            if let Some(ref mut dq) = *g {
                for slot in dq.iter_mut() {
                    let limited = slot.spec.cgroup.quota != 0;
                    look_again |= update_slot_cgroup(slot, cpu, &changed, &mains) && limited;
                    crate::publish_class_fifo_shape(cpu, slot);
                }
            }
        }
        // `sched_move_task`: a task that waited for the time of its old group may
        // run now, and its CPU may sleep until that group has some.
        if look_again {
            look_through_queue(cpu);
        }
    }
    for (cpu, q) in PARKED.iter().enumerate() {
        let mut g = q.lock();
        if let Some(ref mut parked) = *g {
            for entry in parked.values_mut() {
                let _ = update_slot_cgroup(&mut entry.slot, cpu, &changed, &mains);
            }
        }
    }
    // A task that is running took no slice from a limit that is new to it, and
    // may have no other reason to end its run.
    changed.retain(|(_, config)| config.quota != 0);
    if changed.is_empty() {
        return true;
    }
    // Pairs with the fence of the CPU that dispatches the task: it sees the new
    // generation, or this sees the task.
    core::sync::atomic::fence(Ordering::SeqCst);
    let limited = |key: Option<u64>| {
        key.is_some_and(|key| changed.iter().any(|(limited, _)| *limited == key))
    };
    for cpu in crate::online_cpu_set().iter() {
        let task = crate::current_task_id_on(cpu.0 as usize);
        if task != TaskId::NONE
            && (limited(resolve_task_pid(task.raw())) || limited(resolve_task_tid(task.raw())))
        {
            crate::user_policy::request_resched(cpu.0 as usize);
        }
    }
    true
}

/// Whether something was published for the slot.
pub(crate) fn update_slot_cgroup(
    slot: &mut crate::TaskSlot,
    cpu: usize,
    changed: &[(u64, CgroupCpuConfig)],
    mains: &[(u64, CgroupCpuConfig)],
) -> bool {
    let tid_key = slot.spec.cgroup.tid_key;
    let hit = changed
        .iter()
        .find(|&&(key, _)| slot.spec.cgroup.key == key || (tid_key != 0 && tid_key == key))
        .or_else(|| mains.iter().find(|&&(task, _)| slot.id.raw() == task));
    let Some(&(hit_key, config)) = hit else {
        return false;
    };
    let own = slot.spec.cgroup.key;
    let key = if own != 0 && hit_key == tid_key {
        own
    } else {
        config.key
    };
    fold_published(slot, cpu, key);
    // The generation stays behind, so that the slot folds once more before it
    // runs: its process or thread id may be another one by then.
    true
}

/// Give `slot` what is published now for its thread, or else for its process
/// `key`. Not what one write brought: several may be on their way through the
/// queues, and a slot that waits for its `cpu.max` is not picked, and so not
/// folded, before its group has time.
fn fold_published(slot: &mut crate::TaskSlot, cpu: usize, key: u64) {
    let tid_key = slot.spec.cgroup.tid_key;
    let mut config = {
        let by_key = CONFIG_BY_KEY.lock();
        // Nothing is ever published for 0.
        let of = |key: u64| by_key.get(&key).copied();
        of(tid_key).or_else(|| of(key)).unwrap_or_default()
    };
    config.key = key;
    config.tid_key = tid_key;
    reweight_for_cgroup_change(slot, cpu, config.weight);
    slot.spec.cgroup = config;
    slot.quota_group = quota_group(config.quota);
    fold_clamps(slot);
    if !config.runs_as_default() {
        slot.awake.direct_eligible.store(false, Ordering::Release);
    }
}

/// `slot` is about to enter the queue of `cpu`, which is locked. Whoever published
/// a config since the last look found the slot in no queue, and told nobody.
pub(crate) fn fold_before_queueing(slot: &mut crate::TaskSlot, cpu: usize) {
    if slot.quota_group.is_some() && config_moved_on(slot) {
        let key = slot.spec.cgroup.key;
        fold_published(slot, cpu, key);
    }
}

/// Reweight preserving lag when a `cpu.weight` change moves the
/// slot's effective EEVDF weight, as a nice change does: the virtual
/// lag scales by old/new weight against the CPU floor, and direct
/// runtime accrued under the old weight folds first. Call before
/// assigning the new config (the fold charges at the old weight).
fn reweight_for_cgroup_change(slot: &mut crate::TaskSlot, cpu: usize, new_cgroup_weight: u32) {
    let old_weight =
        crate::eevdf::weight(slot.spec.class, slot.spec.priority, slot.spec.cgroup.weight);
    let new_weight = crate::eevdf::weight(slot.spec.class, slot.spec.priority, new_cgroup_weight);
    if old_weight != new_weight {
        slot.fold_direct_runtime();
        slot.vruntime = crate::eevdf::reweight_vruntime(
            slot.vruntime,
            crate::vfloor(cpu, slot.spec.class),
            old_weight,
            new_weight,
        );
    }
}

/// Clear any config published for `key` (detach): the task folds the
/// default config back in, restoring unweighted, non-idle, unthrottled
/// scheduling without touching its nice/RT priority.
pub fn clear_cgroup_cpu(key: u64) -> bool {
    apply_cgroup_cpu(key, CgroupCpuConfig::default())
}

/// Moves when a config for `slot` is published: folded slots watch their keys'
/// shards; a slot with no key yet watches shard 0, which bumps on every
/// publication.
fn fold_gate(slot: &crate::TaskSlot) -> u64 {
    let (key, tid_key) = (slot.spec.cgroup.key, slot.spec.cgroup.tid_key);
    if key == 0 && tid_key == 0 {
        shard_generation(0)
    } else {
        shard_generation(key).wrapping_add(shard_generation(tid_key))
    }
}

/// Whether a config was published since [`refresh_slot_cgroup`] last looked.
pub(crate) fn config_moved_on(slot: &crate::TaskSlot) -> bool {
    slot.cgroup_generation != fold_gate(slot)
}

/// Fold the registry config for this slot's process/thread into
/// `spec.cgroup` when the publication generation has moved. A tid
/// config (threaded cgroup) wins over the pid config. When neither
/// identity resolves (kernel task, or the pid mapping is already gone
/// at exit) the slot keeps its current config.
pub(crate) fn refresh_slot_cgroup(slot: &mut crate::TaskSlot) {
    let gate = fold_gate(slot);
    if slot.cgroup_generation == gate {
        return;
    }
    let tid = resolve_task_tid(slot.id.raw());
    let pid = resolve_task_pid(slot.id.raw());
    if tid.is_none() && pid.is_none() {
        // Kernel task, or identity already gone at exit: keep the
        // current config and re-arm the gate.
        slot.cgroup_generation = gate;
        return;
    }
    let (key, tid_key) = (pid.or(tid).unwrap_or(0), tid.unwrap_or(0));
    // Before the look at the configs: one that comes after it is folded next.
    slot.cgroup_generation = shard_generation(key).wrapping_add(shard_generation(tid_key));
    let mut config = {
        let by_key = CONFIG_BY_KEY.lock();
        tid.and_then(|t| by_key.get(&t).copied())
            .or_else(|| pid.and_then(|p| by_key.get(&p).copied()))
            .unwrap_or_default()
    };
    config.key = key;
    config.tid_key = tid_key;
    // Also for the same config: the group may have come after the last look.
    slot.quota_group = quota_group(config.quota);
    if slot.spec.cgroup != config {
        let cpu = slot.awake.cpu.load(Ordering::Relaxed) as usize;
        reweight_for_cgroup_change(slot, cpu, config.weight);
        slot.spec.cgroup = config;
        if !config.runs_as_default() {
            slot.awake.direct_eligible.store(false, Ordering::Release);
        }
    }
    fold_clamps(slot);
}

/// The clamps published for the thread `tid`, or else for the process `pid`
/// (0 for none).
fn published_clamps(tid: u64, pid: u64) -> Limits {
    let by_key = CONFIG_BY_KEY.lock();
    let config = by_key.get(&tid).or_else(|| by_key.get(&pid));
    config.map_or(Limits::NONE, |config| config.clamps)
}

/// The task of `slot` is in the group that the slot's keys say
/// (`sched_move_task`).
fn fold_clamps(slot: &crate::TaskSlot) {
    if !crate::uclamp::used() {
        return;
    }
    let (key, tid_key) = (slot.spec.cgroup.key, slot.spec.cgroup.tid_key);
    if let Some(cputime) = slot.awake.cputime.as_deref() {
        crate::uclamp::set_group(&cputime.clamps, || published_clamps(tid_key, key));
    }
}

/// Linux `uclamp_update_active_tasks`: every user task with a membership key in
/// `keys`, which are sorted, takes up the clamps that are published for it.
fn follow_clamps(keys: &[u64]) {
    crate::user_policy::for_each_task(|task, clamps, _| {
        let tid = resolve_task_tid(task.raw()).unwrap_or(0);
        let pid = resolve_task_pid(task.raw()).unwrap_or(0);
        if keys.binary_search(&tid).is_ok() || keys.binary_search(&pid).is_ok() {
            crate::uclamp::set_group(clamps, || published_clamps(tid, pid));
        }
    });
}

/// The nearest quota group that limits `slot`. `cpu.max` is of the fair class:
/// a real-time or deadline task runs within the bandwidth of its own class.
fn quota_group_of(slot: &crate::TaskSlot) -> Option<&TcbArc<QuotaGroup>> {
    let fair = !matches!(
        slot.spec.class,
        crate::SchedClass::Realtime | crate::SchedClass::Deadline
    );
    slot.quota_group.as_ref().filter(|_| fair)
}

/// Levels that a [`QuotaSlice`] keeps without an allocation.
const NEAR_LEVELS: usize = 4;

/// A group, and the cycles that it lent a run.
type Loan = (TcbArc<QuotaGroup>, i64);

/// The time a run took from the pools of a quota group and of all above it,
/// before it began (`assign_cfs_rq_runtime`).
#[must_use]
pub(crate) struct QuotaSlice {
    /// What each group lent, nearest first. What is above a group can change
    /// while the task runs, and each of these gets back what it gave.
    near: [Option<Loan>; NEAR_LEVELS],
    /// Those beyond the first [`NEAR_LEVELS`].
    far: TcbVec<Loan>,
    /// The least of them.
    granted: i64,
}

impl QuotaSlice {
    /// Take `sched_cfs_bandwidth_slice_us` from `group` and from each one
    /// above, or what the one with the least has left. The levels are asked one
    /// after the other, so one below that has more may lend more than the run
    /// gets; that comes back with the rest.
    pub(crate) fn take(group: &TcbArc<QuotaGroup>, now: u64) -> Self {
        let slice_ns = crate::tunables::cfs_bandwidth_slice_us().saturating_mul(1000);
        let mut slice = Self {
            near: [const { None }; NEAR_LEVELS],
            far: TcbVec::new(),
            granted: i64::try_from(narf_time::ns_to_cycles(slice_ns)).unwrap_or(i64::MAX),
        };
        let mut next = Some(group.clone());
        while let Some(level) = next {
            let wanted = slice.granted;
            let (lent, above) = level.with_pool(now, |pool| {
                (
                    pool.lend(wanted),
                    pool.parent.as_ref().and_then(TcbWeak::upgrade),
                )
            });
            slice.granted = lent;
            match slice.near.iter_mut().find(|place| place.is_none()) {
                Some(place) => *place = Some((level, lent)),
                None => slice.far.push((level, lent)),
            }
            next = above;
        }
        slice
    }

    /// Whether there was nothing to take.
    pub(crate) fn is_empty(&self) -> bool {
        self.granted == 0
    }

    /// How long the run may go on.
    pub(crate) fn view(&self) -> BudgetView {
        BudgetView {
            eligibility: BudgetEligibility::Eligible,
            remaining_cycles: self.granted.unsigned_abs(),
            replenish_at_cycles: None,
            borrowed_cycles: 0,
            debt_cycles: 0,
        }
    }

    /// The run ended at `now` after `elapsed` cycles: what it left goes back,
    /// and what it ran beyond its slice is owed.
    pub(crate) fn settle(self, elapsed: u64, now: u64) {
        let used = i64::try_from(elapsed).unwrap_or(i64::MAX);
        for (level, lent) in self.near.iter().flatten().chain(&self.far) {
            level.with_pool(now, |pool| pool.settle(*lent, used));
        }
    }
}

/// [`QuotaSlice::take`] for a run of `slot`; `None` when nothing limits it.
pub(crate) fn take_quota_slice(slot: &crate::TaskSlot, now: u64) -> Option<QuotaSlice> {
    quota_group_of(slot).map(|group| QuotaSlice::take(group, now))
}

/// Whether a group above `slot` keeps it off the CPUs at `now`, for a snapshot
/// that must not wait: while another CPU has the lock of one of them the answer
/// is no.
pub(crate) fn cgroup_quota_exhausted_hint(slot: &crate::TaskSlot, now: u64) -> bool {
    if !slot.awake.at_user.load(Ordering::Acquire) {
        return false;
    }
    let changes = QUOTA_CHANGES.load(Ordering::Relaxed);
    let mut next = quota_group_of(slot).cloned();
    while let Some(level) = next {
        let Some(pool) = level.pool.try_lock() else {
            return false;
        };
        if let Some(known) = pool.known_answer(changes, now) {
            return known.again_at.is_some();
        }
        if pool.exhausted(now) {
            return true;
        }
        next = pool.parent.as_ref().and_then(TcbWeak::upgrade);
    }
    false
}

/// Quota eligibility for the slot at `now`: `Throttled`, with the time to look
/// again, when any group above it has nothing left, else the least that one
/// has. `None` when nothing holds the slot back: it has no quota group, or its
/// task stopped inside the kernel, where it may own what others wait for. Such a
/// task goes on until it returns to user mode, and its groups owe the time
/// (`throttle_cfs_rq_work`).
pub(crate) fn cgroup_quota_view(slot: &crate::TaskSlot, now: u64) -> Option<BudgetView> {
    let group = quota_group_of(slot)?;
    let may_wait = slot.awake.at_user.load(Ordering::Acquire);
    may_wait.then(|| quota_view(group, now))
}

/// What a member of `group` that wants to run finds at `now`. A queue scan asks
/// this for each task, so a level answers from what it last found for as long as
/// that holds, and the walk up ends there.
pub(crate) fn quota_view(group: &TcbArc<QuotaGroup>, now: u64) -> BudgetView {
    // Read first: a change that this look misses comes after it, and ends the
    // answer.
    let changes = QUOTA_CHANGES.load(Ordering::Relaxed);
    // The usual case.
    let known = { group.pool.lock().known_answer(changes, now) };
    if let Some(known) = known {
        return known.view();
    }
    let mut answer = Answer {
        changes,
        at: now,
        until: u64::MAX,
        remaining: u64::MAX,
        again_at: None,
    };
    // Up to a level that has nothing, or whose answer still holds, or past the
    // outermost.
    let mut asked = 0;
    let mut next = Some(group.clone());
    while let Some(level) = next {
        let mut pool = level.pool.lock();
        let known = pool.known_answer(changes, now);
        let found = known.unwrap_or_else(|| pool.view(changes, now));
        if known.is_none() {
            asked += 1;
        }
        // What was found for this same moment may be older than the last change.
        answer.changes = answer.changes.min(found.changes);
        if found.again_at.is_some() {
            answer.until = found.until;
            answer.remaining = found.remaining;
            answer.again_at = found.again_at;
            break;
        }
        answer.until = answer.until.min(found.until);
        answer.remaining = answer.remaining.min(found.remaining);
        next = match known {
            Some(_) => None,
            None => pool.parent.as_ref().and_then(TcbWeak::upgrade),
        };
    }
    // Each level on the way has the rest of it above, so the answer is theirs too.
    let mut next = Some(group.clone());
    for _ in 0..asked {
        let Some(level) = next else {
            break;
        };
        let mut pool = level.pool.lock();
        pool.answer = Some(answer);
        next = pool.parent.as_ref().and_then(TcbWeak::upgrade);
    }
    answer.view()
}

/// Apply a cpuset constraint to the task whose Linux id is `pid`: a process's
/// leader or another thread of one.
///
/// The mask becomes the task's cpuset mask only — a separate registry
/// field from the user affinity mask — and the effective dispatch
/// mask is recomposed as their intersection (forced into the cpuset
/// when disjoint). The user mask is preserved, so detaching restores
/// it exactly. REAL: the executor honours the effective mask for
/// dispatch and work-stealing from the next dispatch onward. Returns
/// `true` if a matching live task was updated.
///
/// The signature matches [`AffinityHook`] so the controller can install
/// this directly. An empty mask is refused, keeping the previous
/// constraint: an empty `cpuset.cpus.effective` (requested set
/// disjoint from the parent) must never widen a task to every CPU —
/// the controller resolves that case to the parent's effective set
/// before calling here.
pub fn apply_affinity(pid: u64, mask: &CpuMask) -> bool {
    let cpus = CpuSet::from_mask(*mask);
    process_task(pid).is_some_and(|task| set_task_cpuset_mask(task, cpus))
}

/// Drop the cpuset constraint from the task whose Linux id is
/// `pid`, restoring its user affinity mask as the
/// effective mask. The detach half of [`apply_affinity`]. Returns
/// `true` if a matching live task was updated.
pub fn clear_affinity(pid: u64) -> bool {
    process_task(pid).is_some_and(clear_task_cpuset_mask)
}

/// Let the task whose Linux id is `pid` have memory of the nodes in `mask` only
/// (`cpuset.mems.effective` of its cgroup); [`crate::ALL_NUMA_NODES`] lifts the
/// constraint. Returns `true` if there is such a task.
pub fn set_cgroup_mems(pid: u64, mask: u64) -> bool {
    let Some(task) = process_task(pid) else {
        return false;
    };
    if mask == crate::ALL_NUMA_NODES {
        crate::clear_task_mems_allowed(task.raw());
    } else {
        crate::set_task_mems_allowed(task.raw(), mask);
    }
    true
}

/// Sum of measured CPU cycles spent by scheduler-owned tasks whose raw ids
/// appear in `pids`. Used by the `cpu` controller's `cpu.stat`
/// `usage_usec` line so it reports *real* per-cgroup usage rather than
/// a zero stub.
///
/// Best-effort by construction: a task that is mid-poll (off-queue) or
/// has already exited (drained from every queue) contributes nothing
/// to the snapshot, so the figure is a lower bound that lags the live
/// total — the same stale-but-consistent semantic `all_task_ids`
/// documents. Returns raw cycles; the controller converts to µs.
pub fn cgroup_cycles_for(pids: &[u64]) -> u64 {
    let mut total: u64 = 0;
    for q in READY.iter() {
        let g = q.lock();
        if let Some(ref dq) = *g {
            for slot in dq.iter() {
                if pids.contains(&slot.id.0) {
                    total = total.saturating_add(slot.account.cycles_spent);
                }
            }
        }
    }
    for q in PARKED.iter() {
        let g = q.lock();
        if let Some(ref parked) = *g {
            for entry in parked.values() {
                if pids.contains(&entry.slot.id.0) {
                    total = total.saturating_add(entry.slot.account.cycles_spent);
                }
            }
        }
    }
    total
}

/// Cycles that SMT siblings were forced idle by core scheduling while tasks
/// whose raw ids appear in `pids` ran (Linux `CPUTIME_FORCEIDLE`). As
/// best-effort as [`cgroup_cycles_for`].
pub fn cgroup_forced_idle_for(pids: &[u64]) -> u64 {
    let of = |slot: &crate::TaskSlot| {
        if pids.contains(&slot.id.0) {
            slot.awake.core_forced_idle.load(Ordering::Relaxed)
        } else {
            0
        }
    };
    let mut total: u64 = 0;
    for q in READY.iter() {
        for slot in q.lock().iter().flatten() {
            total = total.saturating_add(of(slot));
        }
    }
    for q in PARKED.iter() {
        if let Some(parked) = q.lock().as_ref() {
            for entry in parked.values() {
                total = total.saturating_add(of(&entry.slot));
            }
        }
    }
    total
}

// ── Hook indirection ────────────────────────────────────────────────
//
// `fn(u64, <payload>) -> bool` pointers stored as `usize`, mirroring
// the devfs `install_*_hook` pattern. The controllers install the
// scheduler's own apply functions lazily from `new_state` so no boot
// wiring is needed; an alternate policy could install different
// behaviour through the same point.

/// Affinity hook signature: `(pid, cpus) -> updated`.
pub type AffinityHook = fn(u64, &CpuMask) -> bool;

static AFFINITY_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the cpuset-controller affinity hook. Same semantics as
/// boot-time / first-`new_state`-time call.
pub fn install_cgroup_affinity_hook(hook: AffinityHook) {
    AFFINITY_HOOK.store(hook as usize, Ordering::Release);
}

/// Dispatch an affinity change through the installed cpuset hook.
/// Returns `false` if no hook is installed or the task was not found.
pub fn cgroup_set_affinity(pid: u64, mask: &CpuMask) -> bool {
    let p = AFFINITY_HOOK.load(Ordering::Acquire);
    if p == 0 {
        return false;
    }
    // SAFETY: `p` was stored by `install_cgroup_affinity_hook` from a
    // valid `AffinityHook` (`fn(u64, &CpuMask) -> bool`); identical size
    // and ABI, static lifetime.
    let f: AffinityHook = unsafe { core::mem::transmute::<usize, AffinityHook>(p) };
    f(pid, mask)
}

#[doc(hidden)]
pub fn __reset_hooks_for_test() {
    AFFINITY_HOOK.store(0, Ordering::Release);
    CONFIG_BY_KEY.lock().clear();
    QUOTA_GROUPS.lock().clear();
    for generation in &CONFIG_GENERATIONS {
        generation.fetch_add(1, Ordering::AcqRel);
    }
}
