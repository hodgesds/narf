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
//!   weight, any-ancestor idle, one quota group per ancestor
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
//!   picks below non-idle fair peers; `cpu.max` quota groups are
//!   charged the real
//!   elapsed of every member dispatch and report `Throttled`
//!   eligibility (with the period-end replenishment deadline) once a
//!   window's quota (+accumulated burst) is spent, so the existing
//!   budget machinery parks the group until the next period and
//!   preempts a running member at exhaustion.
//!
//! Affinity updates use the scheduler's task-identity registry. A task
//! that is *mid-poll* (popped onto the executor stack) observes the new
//! mask immediately through queries and is re-homed when it returns
//! `Poll::Pending`.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::budget::{BudgetEligibility, BudgetView};
use crate::priority::CgroupCpuConfig;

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

/// Resolve a process id to the executor task id of its main thread, for
/// perf attribution: a cgroup move is counted for the task that moved.
/// `None` when no task is known for the pid — the caller skips the count
/// rather than attributing the move to a stale or wrong task.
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
    // spinlock + BTreeMap lookup — so without this, the per-CPU slab's fast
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
static CONFIG_BY_KEY: IrqSafeSpinLock<BTreeMap<u64, CgroupCpuConfig>> =
    IrqSafeSpinLock::new(BTreeMap::new());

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

/// One ancestor cgroup's `cpu.max` bandwidth group: quota/period/burst
/// plus the shared window accounting every member charges. Linux
/// `cfs_bandwidth`: the cap is on the group, so two threads of one
/// process (or two processes in the cgroup) share one quota.
#[derive(Clone, Copy, Debug)]
struct QuotaGroup {
    quota_cycles: u64,
    period_cycles: u64,
    burst_cycles: u64,
    /// Start of the current window (cycle clock); 0 = not started.
    window_start: u64,
    /// Real cycles charged by all members in the current window.
    spent: u64,
    /// Unused quota carried into this window, capped at `burst_cycles`
    /// (Linux `cpu.max.burst` accumulation).
    carry: u64,
    nr_periods: u64,
    nr_throttled: u64,
    throttled_cycles: u64,
    /// When the current window's allowance ran out, while throttled.
    exhausted_at: Option<u64>,
}

impl QuotaGroup {
    fn allowance(&self) -> u64 {
        self.quota_cycles.saturating_add(self.carry)
    }

    /// Roll the window forward to `now`, closing any throttled interval
    /// and carrying unused quota (up to burst) into the new window.
    fn roll(&mut self, now: u64) {
        if self.period_cycles == 0 {
            return;
        }
        if self.window_start == 0 {
            self.window_start = now;
            return;
        }
        let window_end = self.window_start.saturating_add(self.period_cycles);
        if now < window_end {
            return;
        }
        if let Some(since) = self.exhausted_at.take() {
            self.throttled_cycles = self
                .throttled_cycles
                .saturating_add(window_end.saturating_sub(since));
        }
        let periods = (now - self.window_start) / self.period_cycles;
        self.nr_periods = self.nr_periods.saturating_add(periods);
        // Unused allowance accumulates toward burst across idle periods
        // too: each elapsed period adds its quota to the carry pool.
        let unused = self
            .allowance()
            .saturating_sub(self.spent)
            .saturating_add(self.quota_cycles.saturating_mul(periods - 1));
        self.carry = unused.min(self.burst_cycles);
        self.spent = 0;
        self.window_start = self
            .window_start
            .saturating_add(self.period_cycles.saturating_mul(periods));
    }

    /// Whether the window that `now` is in has no allowance left, without
    /// rolling it forward.
    fn exhausted(&self, now: u64) -> bool {
        let window_end = self.window_start.saturating_add(self.period_cycles);
        self.spent >= self.allowance() && (self.period_cycles == 0 || now < window_end)
    }

    fn charge(&mut self, elapsed: u64, now: u64) {
        self.roll(now);
        let was_exhausted = self.spent >= self.allowance();
        self.spent = self.spent.saturating_add(elapsed);
        if !was_exhausted && self.spent >= self.allowance() && self.exhausted_at.is_none() {
            self.nr_throttled = self.nr_throttled.saturating_add(1);
            self.exhausted_at = Some(now);
        }
    }

    /// `(remaining_cycles, replenish_at)` at `now`, rolling the window.
    fn view(&mut self, now: u64) -> (u64, u64) {
        self.roll(now);
        let remaining = self.allowance().saturating_sub(self.spent);
        if remaining > 0 {
            if let Some(since) = self.exhausted_at.take() {
                // Quota was raised (or burst granted) mid-window.
                self.throttled_cycles = self
                    .throttled_cycles
                    .saturating_add(now.saturating_sub(since));
            }
        } else if self.exhausted_at.is_none() {
            self.nr_throttled = self.nr_throttled.saturating_add(1);
            self.exhausted_at = Some(now);
        }
        (
            remaining,
            self.window_start.saturating_add(self.period_cycles),
        )
    }
}

static QUOTA_GROUPS: IrqSafeSpinLock<BTreeMap<u64, QuotaGroup>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Bandwidth counters for one quota group, for `cpu.stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupQuotaStats {
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_cycles: u64,
}

/// Publish (or, with `quota_us = None`, withdraw) the `cpu.max` group
/// `group` — one per cgroup level that sets a quota. Re-publishing with
/// new limits keeps the live window accounting and stats, so a quota
/// write takes effect in the current window like Linux's
/// `sched_cfs_bandwidth` update. Times are the cgroupfs µs values,
/// converted to the scheduler cycle clock here.
pub fn set_cgroup_quota_group(group: u64, quota_us: Option<u64>, period_us: u64, burst_us: u64) {
    if group == 0 {
        return;
    }
    let mut groups = QUOTA_GROUPS.lock();
    match quota_us {
        None => {
            groups.remove(&group);
        }
        Some(quota_us) => {
            let entry = groups.entry(group).or_insert(QuotaGroup {
                quota_cycles: 0,
                period_cycles: 0,
                burst_cycles: 0,
                window_start: 0,
                spent: 0,
                carry: 0,
                nr_periods: 0,
                nr_throttled: 0,
                throttled_cycles: 0,
                exhausted_at: None,
            });
            entry.quota_cycles = narf_time::ns_to_cycles(quota_us.saturating_mul(1000));
            entry.period_cycles = narf_time::ns_to_cycles(period_us.saturating_mul(1000));
            entry.burst_cycles = narf_time::ns_to_cycles(burst_us.saturating_mul(1000));
            entry.carry = entry.carry.min(entry.burst_cycles);
        }
    }
}

/// Current bandwidth counters for `group` (zeroes when unpublished).
pub fn cgroup_quota_stats(group: u64) -> CgroupQuotaStats {
    let now = narf_time::now_cycles();
    let mut groups = QUOTA_GROUPS.lock();
    match groups.get_mut(&group) {
        Some(g) => {
            let _ = g.view(now);
            CgroupQuotaStats {
                nr_periods: g.nr_periods,
                nr_throttled: g.nr_throttled,
                throttled_cycles: g.throttled_cycles,
            }
        }
        None => CgroupQuotaStats::default(),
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
    {
        let mut by_key = CONFIG_BY_KEY.lock();
        for &(key, mut config) in updates {
            if key == 0 {
                continue;
            }
            config.key = key;
            config.weight = config.weight.clamp(1, 10_000);
            let previous = by_key.get(&key).copied();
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
        let mut g = q.lock();
        if let Some(ref mut dq) = *g {
            for slot in dq.iter_mut() {
                update_slot_cgroup(slot, cpu, &changed, &mains);
                crate::publish_class_fifo_shape(cpu, slot);
            }
        }
    }
    for (cpu, q) in PARKED.iter().enumerate() {
        let mut g = q.lock();
        if let Some(ref mut parked) = *g {
            for entry in parked.values_mut() {
                update_slot_cgroup(&mut entry.slot, cpu, &changed, &mains);
            }
        }
    }
    true
}

fn update_slot_cgroup(
    slot: &mut crate::TaskSlot,
    cpu: usize,
    changed: &[(u64, CgroupCpuConfig)],
    mains: &[(u64, CgroupCpuConfig)],
) {
    let tid_key = slot.spec.cgroup.tid_key;
    let hit = changed
        .iter()
        .find(|&&(key, _)| slot.spec.cgroup.key == key || (tid_key != 0 && tid_key == key))
        .or_else(|| mains.iter().find(|&&(task, _)| slot.id.raw() == task));
    let Some(&(hit_key, mut config)) = hit else {
        return;
    };
    if tid_key != 0 && hit_key != tid_key {
        // A pid-config change must not overwrite a live threaded
        // override; the generation bump makes the slot refold (and
        // re-select the tid config) at its next boundary.
        if CONFIG_BY_KEY.lock().contains_key(&tid_key) {
            return;
        }
    }
    if tid_key != 0 && hit_key == tid_key && config.is_default() {
        // Threaded override cleared: the pid config (if any) applies
        // again, which only the fold can resolve.
        return;
    }
    config.tid_key = tid_key;
    if slot.spec.cgroup.key != 0 && hit_key == tid_key {
        config.key = slot.spec.cgroup.key;
    }
    reweight_for_cgroup_change(slot, cpu, config.weight);
    slot.spec.cgroup = config;
    slot.cgroup_generation = shard_generation(config.key).wrapping_add(shard_generation(tid_key));
    if !config.is_default() {
        slot.awake.direct_eligible.store(false, Ordering::Release);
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

/// Fold the registry config for this slot's process/thread into
/// `spec.cgroup` when the publication generation has moved. A tid
/// config (threaded cgroup) wins over the pid config. When neither
/// identity resolves (kernel task, or the pid mapping is already gone
/// at exit) the slot keeps its current config.
pub(crate) fn refresh_slot_cgroup(slot: &mut crate::TaskSlot) {
    let key = slot.spec.cgroup.key;
    let tid_key = slot.spec.cgroup.tid_key;
    // Fold gate: folded slots watch their keys' shards; a slot with no
    // key yet watches shard 0, which bumps on every publication.
    let gate = if key == 0 && tid_key == 0 {
        shard_generation(0)
    } else {
        shard_generation(key).wrapping_add(shard_generation(tid_key))
    };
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
    let mut config = {
        let by_key = CONFIG_BY_KEY.lock();
        tid.and_then(|t| by_key.get(&t).copied())
            .or_else(|| pid.and_then(|p| by_key.get(&p).copied()))
            .unwrap_or_default()
    };
    config.key = pid.or(tid).unwrap_or(0);
    config.tid_key = tid.unwrap_or(0);
    slot.cgroup_generation =
        shard_generation(config.key).wrapping_add(shard_generation(config.tid_key));
    if slot.spec.cgroup != config {
        let cpu = slot.awake.cpu.load(Ordering::Relaxed) as usize;
        reweight_for_cgroup_change(slot, cpu, config.weight);
        slot.spec.cgroup = config;
        if !config.is_default() {
            slot.awake.direct_eligible.store(false, Ordering::Release);
        }
    }
}

/// Charge a finished dispatch's real `elapsed` cycles to every quota
/// group on the slot (shared group accounting). No-op without quotas.
pub(crate) fn charge_cgroup_cpu(slot: &crate::TaskSlot, elapsed: u64, now: u64) {
    if slot.spec.cgroup.quotas.iter().all(|&g| g == 0) {
        return;
    }
    let mut groups = QUOTA_GROUPS.lock();
    for &id in &slot.spec.cgroup.quotas {
        if id != 0 {
            if let Some(group) = groups.get_mut(&id) {
                group.charge(elapsed, now);
            }
        }
    }
}

/// Whether an ancestor group of `slot` has spent its allowance at `now`, for a
/// snapshot that must not wait: while another CPU has the groups' lock the
/// answer is no.
pub(crate) fn cgroup_quota_exhausted_hint(slot: &crate::TaskSlot, now: u64) -> bool {
    let quotas = &slot.spec.cgroup.quotas;
    if quotas.iter().all(|&g| g == 0) {
        return false;
    }
    QUOTA_GROUPS.try_lock().is_some_and(|groups| {
        quotas
            .iter()
            .filter_map(|id| groups.get(id))
            .any(|group| group.exhausted(now))
    })
}

/// Quota eligibility for the slot at `now`: `Throttled` (with the
/// earliest period-end replenishment) when any ancestor group has
/// spent its window allowance, else the tightest remaining allowance.
/// `None` when the slot carries no quota groups.
pub(crate) fn cgroup_quota_view(slot: &crate::TaskSlot, now: u64) -> Option<BudgetView> {
    if slot.spec.cgroup.quotas.iter().all(|&g| g == 0) {
        return None;
    }
    let mut groups = QUOTA_GROUPS.lock();
    let mut remaining = u64::MAX;
    let mut replenish_at = None;
    for &id in &slot.spec.cgroup.quotas {
        if id == 0 {
            continue;
        }
        if let Some(group) = groups.get_mut(&id) {
            let (left, end) = group.view(now);
            remaining = remaining.min(left);
            if left == 0 {
                replenish_at = Some(replenish_at.map_or(end, |e: u64| e.min(end)));
            }
        }
    }
    Some(BudgetView {
        eligibility: if remaining == 0 {
            BudgetEligibility::Throttled
        } else {
            BudgetEligibility::Eligible
        },
        remaining_cycles: remaining,
        replenish_at_cycles: replenish_at,
        borrowed_cycles: 0,
        debt_cycles: 0,
    })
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
