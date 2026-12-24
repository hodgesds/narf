// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Event scheduling and timekeeping of the perf_event core, as plain data.
//!
//! Linux keeps one `perf_event_context` per task and per CPU, schedules the
//! context's groups into hardware counters when it is switched in
//! (`perf_event_context_sched_in` -> `ctx_sched_in` -> `merge_sched_in`), and
//! derives `total_time_enabled` / `total_time_running` from the context time
//! (`perf_event_time`, `__perf_update_times`), which for a task context only
//! advances while the task is scheduled in. NARF keeps the same state per
//! event: which CPU currently has the tracked task's context switched in, the
//! counter the event owns on each CPU, and the open enabled/running intervals.
//!
//! The per-CPU state is one value per CPU id that existed when the event
//! was made ([`CpuVec`], on the heap), not a `MAX_CPUS` array: at 1024 CPUs
//! the arrays came to 56 KiB per event, built on the syscall stack.
//!
//! Everything here is pure: no hardware, no locks, no clock reads. The
//! perf_event core holds a [`SchedState`] under the event's scheduling lock
//! and passes timestamps in, so the timekeeping, rotation, hybrid filter and
//! group validation rules are testable without a PMU (QEMU TCG has none).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use narf_lib::cpumask::CpuMask;

/// `ctx_task` value of a CPU on which no tracked task is switched in.
pub(crate) const NO_TASK: u64 = u64::MAX;

/// One `T` per CPU id below a length fixed when the owner was made
/// (`narf_lib::smp::cpu_id_bound()` for a live event, which covers every
/// CPU the firmware reported). An id past the end reads as `absent` and
/// cannot be written: such a CPU only exists when a test fakes one online
/// later, and the scheduling paths treat it as a CPU the event cannot
/// count on (see [`CpuVec::covers`]).
#[derive(Clone, Debug)]
pub(crate) struct CpuVec<T: Copy> {
    vals: Box<[T]>,
    absent: T,
}

impl<T: Copy> CpuVec<T> {
    /// `None` when there is no memory for it.
    pub(crate) fn try_new(absent: T, cpus: usize) -> Option<Self> {
        let mut vals = Vec::new();
        vals.try_reserve_exact(cpus).ok()?;
        vals.resize(cpus, absent);
        Some(Self {
            vals: vals.into_boxed_slice(),
            absent,
        })
    }

    /// Whether `cpu` has a value of its own.
    pub(crate) fn covers(&self, cpu: usize) -> bool {
        cpu < self.vals.len()
    }

    pub(crate) fn get_mut(&mut self, cpu: usize) -> Option<&mut T> {
        self.vals.get_mut(cpu)
    }

    /// The value of every covered CPU, in CPU order.
    pub(crate) fn iter(&self) -> core::slice::Iter<'_, T> {
        self.vals.iter()
    }

    /// Move every value out, leaving no CPU covered. Does not allocate, so
    /// an event's teardown may call it under a lock.
    pub(crate) fn take_all(&mut self) -> Self {
        let empty = Self {
            vals: Box::default(),
            absent: self.absent,
        };
        core::mem::replace(self, empty)
    }
}

impl<T: Copy> core::ops::Index<usize> for CpuVec<T> {
    type Output = T;

    fn index(&self, cpu: usize) -> &T {
        self.vals.get(cpu).unwrap_or(&self.absent)
    }
}

/// Per-event times. Linux keeps `total_time_enabled`, `total_time_running`
/// and one `tstamp`, advancing each by `perf_event_time(event) - tstamp`
/// when the event is at least INACTIVE (enabled) or ACTIVE (running)
/// (`__perf_update_times`). An inherited event here is one event whose
/// children may run concurrently on several CPUs, where Linux keeps one
/// child event per task and sums their times on read
/// (`perf_event_read_value` / `perf_read_group` add the child totals), so the
/// state is an open interval per CPU instead of a single `tstamp`.
#[derive(Clone)]
pub(crate) struct TimeLedger {
    enabled_total: u64,
    running_total: u64,
    /// Start of the open enabled interval on each CPU (0 = closed).
    enabled_since: CpuVec<u64>,
    /// Start of the open running interval on each CPU (0 = closed).
    running_since: CpuVec<u64>,
}

impl TimeLedger {
    /// A ledger for CPU ids `0..cpus`, `None` without memory for it.
    pub(crate) fn try_new(cpus: usize) -> Option<Self> {
        Some(Self {
            enabled_total: 0,
            running_total: 0,
            enabled_since: CpuVec::try_new(0, cpus)?,
            running_since: CpuVec::try_new(0, cpus)?,
        })
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn new(cpus: usize) -> Self {
        Self::try_new(cpus).expect("memory for a test's ledger")
    }

    /// Whether the event is INACTIVE or ACTIVE in a context switched in on
    /// `cpu`.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn enabled_on(&self, cpu: usize) -> bool {
        self.enabled_since[cpu] != 0
    }

    /// Whether the event is ACTIVE (owns a counter) on `cpu`.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn running_on(&self, cpu: usize) -> bool {
        self.running_since[cpu] != 0
    }

    /// `perf_event_set_state(INACTIVE)` in a context switched in on `cpu`:
    /// time_enabled advances from `now`.
    pub(crate) fn start_enabled(&mut self, cpu: usize, now: u64) {
        if let Some(since @ 0) = self.enabled_since.get_mut(cpu) {
            *since = now.max(1);
        }
    }

    /// `event_sched_in` (ACTIVE): time_running advances from `now`. Running
    /// implies enabled.
    pub(crate) fn start_running(&mut self, cpu: usize, now: u64) {
        self.start_enabled(cpu, now);
        if let Some(since @ 0) = self.running_since.get_mut(cpu) {
            *since = now.max(1);
        }
    }

    /// `event_sched_out` back to INACTIVE: time_running stops, time_enabled
    /// keeps advancing.
    pub(crate) fn stop_running(&mut self, cpu: usize, now: u64) {
        let since = self.running_since.get_mut(cpu).map_or(0, core::mem::take);
        if since != 0 {
            self.running_total = self.running_total.saturating_add(now.saturating_sub(since));
        }
    }

    /// The context is switched out on `cpu` (its time stops) or the event is
    /// disabled there (OFF): both intervals close.
    pub(crate) fn stop_enabled(&mut self, cpu: usize, now: u64) {
        self.stop_running(cpu, now);
        let since = self.enabled_since.get_mut(cpu).map_or(0, core::mem::take);
        if since != 0 {
            self.enabled_total = self.enabled_total.saturating_add(now.saturating_sub(since));
        }
    }

    /// [`SchedState::stop_all`] without tasks.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn stop_all(&mut self, now: u64) {
        for cpu in 0..self.enabled_since.vals.len() {
            self.stop_enabled(cpu, now);
        }
    }

    /// The intervals closed so far.
    fn closed(&self) -> (u64, u64) {
        (self.enabled_total, self.running_total)
    }

    /// How long the intervals open on `cpu` have run at `now`, 0 for a closed
    /// one.
    fn open(&self, cpu: usize, now: u64) -> (u64, u64) {
        let since = |start: u64| match start {
            0 => 0,
            start => now.saturating_sub(start),
        };
        (
            since(self.enabled_since[cpu]),
            since(self.running_since[cpu]),
        )
    }

    /// `__perf_update_times` at `now`: (time_enabled, time_running).
    /// time_running never exceeds time_enabled.
    pub(crate) fn read(&self, now: u64) -> (u64, u64) {
        let open = |since: &CpuVec<u64>| {
            since
                .iter()
                .filter(|&&start| start != 0)
                .fold(0u64, |sum, &start| {
                    sum.saturating_add(now.saturating_sub(start))
                })
        };
        let enabled = self.enabled_total.saturating_add(open(&self.enabled_since));
        let running = self.running_total.saturating_add(open(&self.running_since));
        (enabled, running.min(enabled))
    }
}

/// `event->count`, `total_time_enabled` and `total_time_running` of one task's
/// event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TaskCount {
    pub(crate) count: u64,
    pub(crate) enabled: u64,
    pub(crate) running: u64,
}

impl TaskCount {
    fn add(&mut self, other: Self) {
        self.count = self.count.wrapping_add(other.count);
        self.enabled = self.enabled.saturating_add(other.enabled);
        self.running = self.running.saturating_add(other.running);
    }
}

/// What each task counted of an event that children inherit. Linux gives every
/// child an event of its own and adds them up on a read; here they share one
/// event, whose total is kept as such, and this is what a record about one of
/// them needs. Empty for an event without `attr.inherit`.
#[derive(Default)]
pub(crate) struct TaskCounts {
    /// The task the event was opened for and its live children.
    tasks: BTreeMap<u64, TaskCount>,
    /// `child_count`, `child_total_time_enabled` and `child_total_time_running`:
    /// what children that have exited left behind.
    exited: TaskCount,
    /// The event is cpu-clock or task-clock: it counts its running time.
    clock: bool,
}

impl TaskCounts {
    /// An event of `task` that children inherit; `clock` if it counts its
    /// running time.
    pub(crate) fn of(task: u64, clock: bool) -> Self {
        let mut counts = Self {
            clock,
            ..Self::default()
        };
        counts.follow(task);
        counts
    }

    /// `inherit_event`: `task` counts from 0.
    pub(crate) fn follow(&mut self, task: u64) {
        self.tasks.entry(task).or_default();
    }

    /// `task`'s own event counted `count` more. Allocates nothing.
    pub(crate) fn credit(&mut self, task: u64, count: u64) {
        if let Some(entry) = self.tasks.get_mut(&task) {
            entry.count = entry.count.wrapping_add(count);
        }
    }

    fn credit_times(&mut self, task: u64, enabled: u64, running: u64) {
        let count = if self.clock { running } else { 0 };
        if let Some(entry) = self.tasks.get_mut(&task) {
            entry.add(TaskCount {
                count,
                enabled,
                running,
            });
        }
    }

    pub(crate) fn exited(&self) -> TaskCount {
        self.exited
    }

    /// `sync_child_event`: the child `task` is gone and its count is its
    /// parent's. Returns that count.
    pub(crate) fn sync_child(&mut self, task: u64) -> Option<TaskCount> {
        let count = self.tasks.remove(&task)?;
        self.exited.add(count);
        Some(count)
    }

    /// The task `from` has the id `to` from now on.
    pub(crate) fn rename(&mut self, from: u64, to: u64) {
        if let Some(count) = self.tasks.remove(&from) {
            self.tasks.insert(to, count);
        }
    }
}

/// A counter an event owns on one CPU (Linux `hw_perf_event`: the counter
/// index and `prev_count`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Slot<C: Copy> {
    pub(crate) counter: C,
    /// The raw value already folded into the event count
    /// (`hwc->prev_count`). Unused by topdown events, whose values come from
    /// the slots leader's saved TOPDOWN.SLOTS / PERF_METRICS pair.
    pub(crate) prev: u64,
    /// For a topdown metric event, its PERF_METRICS field.
    pub(crate) metric: Option<u8>,
}

/// One event's scheduling state, guarded by the event's scheduling lock
/// (Linux `ctx->lock`).
pub(crate) struct SchedState<C: Copy> {
    /// The counter the event owns on each CPU.
    pub(crate) slots: CpuVec<Option<Slot<C>>>,
    /// The tracked task whose context is switched in on each CPU
    /// (`cpuctx->task_ctx`), or [`NO_TASK`]. Task events only.
    pub(crate) ctx_task: CpuVec<u64>,
    pub(crate) times: TimeLedger,
    pub(crate) tasks: TaskCounts,
}

impl<C: Copy> SchedState<C> {
    /// State for CPU ids `0..cpus`; a live event passes
    /// `narf_lib::smp::cpu_id_bound()`. `None` when there is no memory for it.
    pub(crate) fn try_new(cpus: usize) -> Option<Self> {
        Some(Self {
            slots: CpuVec::try_new(None, cpus)?,
            ctx_task: CpuVec::try_new(NO_TASK, cpus)?,
            times: TimeLedger::try_new(cpus)?,
            tasks: TaskCounts::default(),
        })
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn new(cpus: usize) -> Self {
        Self::try_new(cpus).expect("memory for a test's scheduling state")
    }

    /// The heap memory of a state for `cpus` CPU ids: the slot, the task and
    /// the two open intervals of each.
    pub(crate) const fn footprint(cpus: usize) -> usize {
        cpus * (core::mem::size_of::<Option<Slot<C>>>() + 3 * core::mem::size_of::<u64>())
    }

    /// Whether the event keeps state for `cpu`. It cannot count on a CPU
    /// it does not cover.
    pub(crate) fn covers(&self, cpu: usize) -> bool {
        self.slots.covers(cpu)
    }

    /// Switch `task`'s context in on `cpu` without starting its times.
    pub(crate) fn set_ctx_task(&mut self, cpu: usize, task: u64) {
        if let Some(slot) = self.ctx_task.get_mut(cpu) {
            *slot = task;
        }
    }

    /// The counter the event owns on `cpu`, to update in place.
    pub(crate) fn slot_mut(&mut self, cpu: usize) -> Option<&mut Slot<C>> {
        self.slots.get_mut(cpu)?.as_mut()
    }

    /// Run `close` on the times of `cpu`. What it closes is also the time of
    /// the task whose context is switched in there.
    fn close_times(&mut self, cpu: usize, close: impl FnOnce(&mut TimeLedger)) {
        let (enabled, running) = self.times.closed();
        close(&mut self.times);
        let (all_enabled, all_running) = self.times.closed();
        self.tasks.credit_times(
            self.ctx_task[cpu],
            all_enabled.saturating_sub(enabled),
            all_running.saturating_sub(running),
        );
    }

    /// `perf_event_disable`: OFF everywhere.
    pub(crate) fn stop_all(&mut self, now: u64) {
        for cpu in 0..self.ctx_task.vals.len() {
            self.close_times(cpu, |times| times.stop_enabled(cpu, now));
        }
    }

    /// What `task` counted by `now`, but for what its counter holds and has not
    /// been folded yet. `None` if the event is not in its context.
    pub(crate) fn task_count(&self, task: u64, now: u64) -> Option<TaskCount> {
        let mut count = *self.tasks.tasks.get(&task)?;
        for (cpu, _) in (self.ctx_task.iter().enumerate()).filter(|&(_, &held)| held == task) {
            let (enabled, running) = self.times.open(cpu, now);
            count.add(TaskCount {
                count: if self.tasks.clock { running } else { 0 },
                enabled,
                running,
            });
        }
        Some(count)
    }

    /// `_perf_event_reset` of the event and, through
    /// `perf_event_for_each_child`, of every live child: their counts restart
    /// from 0 and their times go on. Returns what is left of the total, the
    /// count of the children that have exited.
    pub(crate) fn reset_tasks(&mut self, now: u64) -> u64 {
        if self.tasks.clock {
            // The count of a clock is its running time: what has run is
            // counted, and the rest starts anew.
            for cpu in 0..self.ctx_task.vals.len() {
                let enabled = self.times.enabled_since[cpu] != 0;
                let running = self.times.running_since[cpu] != 0;
                self.close_times(cpu, |times| times.stop_enabled(cpu, now));
                if running {
                    self.times.start_running(cpu, now);
                } else if enabled {
                    self.times.start_enabled(cpu, now);
                }
            }
        }
        for entry in self.tasks.tasks.values_mut() {
            entry.count = 0;
        }
        self.tasks.exited.count
    }

    /// `perf_event_context_sched_in` for a task event: `task`'s context is
    /// switched in on `cpu`. An enabled event becomes INACTIVE there; the
    /// caller then tries to make it ACTIVE (`ctx_sched_in`).
    pub(crate) fn task_ctx_in(&mut self, cpu: usize, task: u64, now: u64, enabled: bool) {
        self.set_ctx_task(cpu, task);
        if enabled {
            self.times.start_enabled(cpu, now);
        }
    }

    /// `perf_event_context_sched_out`: `task`'s context leaves `cpu`. Both
    /// intervals close; the counter (if any) is returned for the caller to
    /// fold and release (`event_sched_out`).
    pub(crate) fn task_ctx_out(&mut self, cpu: usize, task: u64, now: u64) -> Option<Slot<C>> {
        self.close_times(cpu, |times| times.stop_enabled(cpu, now));
        if self.ctx_task[cpu] == task {
            self.set_ctx_task(cpu, NO_TASK);
        }
        self.slots.get_mut(cpu).and_then(Option::take)
    }

    /// Whether a tracked task's context is switched in on `cpu`.
    pub(crate) fn ctx_in(&self, cpu: usize) -> bool {
        self.ctx_task[cpu] != NO_TASK
    }

    /// Install the counter won by `event_sched_in` on `cpu` (ACTIVE). The
    /// caller checked [`Self::covers`] under the same lock before it
    /// allocated the counter.
    pub(crate) fn install(&mut self, cpu: usize, slot: Slot<C>, now: u64) {
        debug_assert!(
            self.covers(cpu),
            "perf counter installed on an uncovered CPU"
        );
        if let Some(entry) = self.slots.get_mut(cpu) {
            *entry = Some(slot);
            self.times.start_running(cpu, now);
        }
    }

    /// `event_sched_out` on `cpu` without leaving the context (rotation):
    /// back to INACTIVE, the counter returned for folding and release.
    pub(crate) fn uninstall(&mut self, cpu: usize, now: u64) -> Option<Slot<C>> {
        self.close_times(cpu, |times| times.stop_running(cpu, now));
        self.slots.get_mut(cpu).and_then(Option::take)
    }

    /// CPUs on which the event owns a counter.
    pub(crate) fn active_cpus(&self) -> CpuMask {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.is_some())
            .map(|(cpu, _)| cpu)
            .collect()
    }

    /// CPUs on which a tracked task's context is switched in.
    pub(crate) fn ctx_cpus(&self) -> CpuMask {
        self.ctx_task
            .iter()
            .enumerate()
            .filter(|&(_, &task)| task != NO_TASK)
            .map(|(cpu, _)| cpu)
            .collect()
    }
}

/// Linux `event_filter_match` for a core-PMU event: the event's own CPU
/// (`event->cpu == -1 || event->cpu == smp_processor_id()`) and its PMU's
/// CPUs (`pmu_filter_match` -> `intel_pmu_filter`, `supported_cpus`). An
/// event that fails it stays INACTIVE on `cpu`: time_enabled advances while
/// its context is in, time_running does not.
pub(crate) fn event_filter_match(target_cpu: i32, pmu_cpus: &CpuMask, cpu: usize) -> bool {
    (target_cpu < 0 || target_cpu as usize == cpu) && pmu_cpus.contains(cpu)
}

/// Linux `merge_sched_in` over a context's flexible groups, walked in the
/// context's (rotated) order: a group is tried only while `can_add_hw`
/// holds; the first group that cannot be scheduled clears it, so every later
/// group waits for the next rotation, and marks the context
/// `rotate_necessary` (which arms `perf_mux_hrtimer_restart`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlexibleSchedIn {
    can_add_hw: bool,
    pub(crate) rotate_necessary: bool,
}

impl Default for FlexibleSchedIn {
    fn default() -> Self {
        Self::new()
    }
}

impl FlexibleSchedIn {
    pub(crate) const fn new() -> Self {
        Self {
            can_add_hw: true,
            rotate_necessary: false,
        }
    }

    /// Visit one enabled group that passed `event_filter_match` and is not
    /// already ACTIVE. `group_sched_in` is called only while counters may
    /// still be added; returns whether the group is now ACTIVE.
    pub(crate) fn visit(&mut self, group_sched_in: impl FnOnce() -> bool) -> bool {
        if self.can_add_hw && group_sched_in() {
            return true;
        }
        self.can_add_hw = false;
        self.rotate_necessary = true;
        false
    }

    /// Visit a group whose leader is already ACTIVE but an enabled member
    /// is not on a counter yet. Adding that member is not adding a new
    /// group to the PMU, so it is tried even after `can_add_hw` cleared:
    /// with the counters full of group leaders (a `perf stat -d` metric
    /// set opens more leaders than a 6-counter AMD PMU has counters),
    /// the merge walk otherwise stops at the first waiting leader and
    /// the member — instructions in a `{cpu-cycles, instructions}`
    /// group — is only ever reached by rotation, counting exactly zero
    /// whenever rotation does not run. A failed addition still marks
    /// rotation necessary; a successful one does not clear it, because
    /// the earlier waiting group still needs its turn.
    pub(crate) fn visit_member_addition(
        &mut self,
        leader_active: bool,
        group_sched_in: impl FnOnce() -> bool,
    ) -> bool {
        if !leader_active {
            return self.visit(group_sched_in);
        }
        if group_sched_in() {
            return true;
        }
        self.can_add_hw = false;
        self.rotate_necessary = true;
        false
    }
}

/// Whether a group still needs a `group_sched_in` pass on a CPU: its leader
/// is not ACTIVE there, or an enabled slot member is not. A member enabled
/// after its leader went ACTIVE (the remote-CPU enable race: the mux pass
/// that scheduled the leader ran before the member's enable ioctl) is
/// otherwise never added, because later passes only visit inactive leaders
/// and rotation is only deemed necessary for a waiting leader — the member
/// then counts exactly zero while its siblings count. Each member is
/// `(enabled slot event that may count here, ACTIVE here)`.
pub(crate) fn group_needs_sched_in(
    leader_active: bool,
    members: impl IntoIterator<Item = (bool, bool)>,
) -> bool {
    !leader_active
        || members
            .into_iter()
            .any(|(enabled, active)| enabled && !active)
}

/// Whether an event starts enabled at `perf_event_open`: the `disabled`
/// bit alone decides, leader or sibling. The perf CLI opens a metric
/// group with the leader `disabled=1` and every sibling `disabled=0`,
/// then enables only the leader; a sibling is INACTIVE from open and
/// goes on the PMU with its group (`group_sched_in`), it does not wait
/// for an enable of its own. Treating a sibling as disabled until a
/// group-flag enable left it never scheduled in system-wide runs —
/// leaders rotated alone through the counters (~6 of 10 groups on a
/// 6-counter PMU) while members such as instructions counted exactly
/// zero. A non-slot sibling (software, tracepoint, or a sampling CPU
/// event owning its counter from open) keeps the old leader-only rule:
/// it has no group scheduling to wait behind, so enabling it at open
/// would count before its leader is enabled.
pub(crate) fn initially_enabled(disabled: bool, is_leader: bool, is_slot_event: bool) -> bool {
    !disabled && (is_leader || is_slot_event)
}

/// Whether the mux hrtimer handler re-arms for another interval: the
/// pass left a flexible group waiting (`rotations`), or a
/// `perf_mux_hrtimer_restart` landed during the pass and set the rotate
/// flag after the pass had already decided nothing was waiting. The
/// handler clears `PERF_MUX_ACTIVE` before re-checking the flag, so a
/// restart after the re-check arms the timer itself and one before it
/// is caught here; without the re-check that interleaving left
/// `ROTATE=true, ACTIVE=false` and no timer queued.
pub(crate) fn mux_handler_rearms(rotations: bool, rotate_pending: bool) -> bool {
    rotations || rotate_pending
}

/// Which ordinal a two-pass circular walk visits: pass 0 covers
/// `[start, len)`, pass 1 `[0, start)`. This is the flexible-group order
/// after `rotate_ctx` moved the first `start` groups to the tail, walked
/// without allocating in IRQ context.
pub(crate) fn rotated_pass_selects(pass: usize, ordinal: usize, start: usize) -> bool {
    if pass == 0 {
        ordinal >= start
    } else {
        ordinal < start
    }
}

/// The rotation cursor after one `perf_rotate_context` (`rotate_ctx` moves
/// the first group to the tail).
pub(crate) fn rotate_cursor(cursor: usize) -> usize {
    cursor.wrapping_add(1)
}

#[cfg(target_arch = "x86_64")]
pub(crate) use x86::*;

#[cfg(target_arch = "x86_64")]
mod x86 {
    use crate::errno::{EINVAL, ENOENT, EOPNOTSUPP};
    use narf_arch::x86_64::pmu_hybrid::{CorePmu, CounterClass, ResolveError, Topology};

    /// `-ENOENT`/`-EINVAL`/`-EOPNOTSUPP` as perf_event_open reports a
    /// resolution failure (`perf_init_event`, `x86_pmu_event_init`,
    /// `intel_pmu_hw_config`, `set_ext_hw_attr`).
    pub(crate) fn resolve_errno(error: ResolveError) -> i64 {
        match error {
            ResolveError::NoEnt => ENOENT,
            ResolveError::Inval => EINVAL,
            ResolveError::OpNotSupp => EOPNOTSUPP,
        }
    }

    /// Linux `x86_pmu_event_init`: on a hybrid part an event bound to a CPU
    /// must name a CPU of its PMU (`hybrid_pmu->supported_cpus`), otherwise
    /// `-ENOENT` (perf then tries the next PMU).
    pub(crate) fn check_event_cpu(topo: &Topology, pmu: CorePmu, cpu: i32) -> Result<(), i64> {
        if cpu >= 0 && topo.hybrid && !topo.counts_on(pmu, cpu as usize) {
            return Err(ENOENT);
        }
        Ok(())
    }

    /// The hardware PMU a group's events are counted on: the first core-PMU
    /// event's (Linux moves a pure software group onto the first hardware
    /// sibling's context, `move_group`).
    pub(crate) fn group_pmu(events: impl IntoIterator<Item = Option<CorePmu>>) -> Option<CorePmu> {
        events.into_iter().flatten().next()
    }

    /// Linux perf_event_open "Don't allow group of multiple hw events from
    /// different pmus" and `validate_group` "Reject events from different
    /// hybrid PMUs": `-EINVAL`. Software events join any group.
    pub(crate) fn check_group_pmu(group: Option<CorePmu>, new: Option<CorePmu>) -> Result<(), i64> {
        match (group, new) {
            (Some(group), Some(new)) if group != new => Err(EINVAL),
            _ => Ok(()),
        }
    }

    /// Linux `intel_pmu_hw_config` topdown rules for a new event of `class`:
    /// a metric event may not sample and needs a group leader that is a
    /// non-sampling slots event; every violation is `-EINVAL`.
    /// `leader` is `None` when the new event is its own group leader.
    pub(crate) fn check_topdown(
        class: CounterClass,
        sampling: bool,
        leader: Option<(Option<CounterClass>, bool)>,
    ) -> Result<(), i64> {
        if !matches!(class, CounterClass::Metric(_)) {
            return Ok(());
        }
        if sampling {
            return Err(EINVAL);
        }
        match leader {
            Some((Some(CounterClass::Slots), false)) => Ok(()),
            _ => Err(EINVAL),
        }
    }
}

/// perf context-switch / namespaces records (#4100; Linux
/// PERF_RECORD_SWITCH, SWITCH_CPU_WIDE, NAMESPACES in perf_event.h +
/// `perf_event_context_switch`): `context_switch` attr asks for a
/// record on every switch in/out of the monitored task;
/// `namespaces` asks for namespace ids on switch. Both are refused
/// honestly today; this is the record-shape and emission decision
/// the scheduler seam will consume.
#[cfg(test)]
pub const PERF_RECORD_SWITCH: u32 = 14;
#[cfg(test)]
pub const PERF_RECORD_SWITCH_CPU_WIDE: u32 = 15;
#[cfg(test)]
pub const PERF_RECORD_NAMESPACES: u32 = 16;
#[cfg(test)]
pub const PERF_RECORD_KSYMBOL: u32 = 17;
#[cfg(test)]
pub const PERF_RECORD_BPF_EVENT: u32 = 18;
#[cfg(test)]
pub const PERF_RECORD_CGROUP: u32 = 19;
#[cfg(test)]
pub const PERF_RECORD_TEXT_POKE: u32 = 20;

/// SWITCH record misc flags: PERF_RECORD_MISC_SWITCH_OUT marks the
/// outgoing direction; the preempt bit marks involuntary switches.
#[cfg(test)]
pub const PERF_RECORD_MISC_SWITCH_OUT: u16 = 1 << 13;
#[cfg(test)]
pub const PERF_RECORD_MISC_SWITCH_OUT_PREEMPT: u16 = 1 << 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PerfSwitchDirection {
    In,
    Out { preempted: bool },
}

#[cfg(test)]
pub const fn perf_switch_misc(direction: PerfSwitchDirection) -> u16 {
    match direction {
        PerfSwitchDirection::In => 0,
        PerfSwitchDirection::Out { preempted } => {
            PERF_RECORD_MISC_SWITCH_OUT
                | if preempted {
                    PERF_RECORD_MISC_SWITCH_OUT_PREEMPT
                } else {
                    0
                }
        }
    }
}

/// Emission decision: a per-task event emits SWITCH on its own
/// task's switches; a CPU-wide event emits SWITCH_CPU_WIDE with the
/// next/prev pid pair; inherit children emit for the child task.
/// No record when the attr did not ask, however interesting the
/// switch is.
#[derive(Clone, Copy, Debug, Default)]
#[cfg(test)]
pub struct PerfSwitchFacts {
    pub context_switch_attr: bool,
    pub cpu_wide: bool,
    pub task_is_monitored: bool,
    pub namespaces_attr: bool,
    pub namespace_changed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PerfSwitchEmission {
    None,
    Switch,
    SwitchCpuWide,
    SwitchAndNamespaces,
}

#[cfg(test)]
pub fn perf_switch_emission(facts: PerfSwitchFacts) -> PerfSwitchEmission {
    if !facts.context_switch_attr && !facts.namespaces_attr {
        return PerfSwitchEmission::None;
    }
    if !facts.cpu_wide && !facts.task_is_monitored {
        return PerfSwitchEmission::None;
    }
    if facts.namespaces_attr && facts.namespace_changed {
        return PerfSwitchEmission::SwitchAndNamespaces;
    }
    if facts.cpu_wide {
        PerfSwitchEmission::SwitchCpuWide
    } else {
        PerfSwitchEmission::Switch
    }
}

/// NAMESPACES record payload: nr_namespaces then {dev, inode} pairs
/// for the namespace types Linux reports (net, uts, ipc, pid, user,
/// mnt, cgroup). Size planner for the ring writer.
#[cfg(test)]
pub const PERF_NAMESPACES_REPORTED: usize = 7;

#[cfg(test)]
pub const fn perf_namespaces_record_bytes(nr: usize) -> usize {
    8 + 8 + nr * 16
}

/// exclude_idle decision: idle-task samples are dropped only for
/// CPU-wide events (per-task events never sample the idle task);
/// asking exclude_idle on a per-task event is a no-op Linux accepts,
/// not an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub enum PerfExcludeIdleVerdict {
    DropIdleSamples,
    NoOpPerTask,
    KeepIdleSamples,
}

#[cfg(test)]
pub fn perf_exclude_idle_verdict(exclude_idle: bool, cpu_wide: bool) -> PerfExcludeIdleVerdict {
    match (exclude_idle, cpu_wide) {
        (true, true) => PerfExcludeIdleVerdict::DropIdleSamples,
        (true, false) => PerfExcludeIdleVerdict::NoOpPerTask,
        (false, _) => PerfExcludeIdleVerdict::KeepIdleSamples,
    }
}

#[cfg(test)]
mod wave3_perf_switch_record_tests {
    use super::*;

    #[test]
    fn misc_flags() {
        assert_eq!(perf_switch_misc(PerfSwitchDirection::In), 0);
        assert_eq!(
            perf_switch_misc(PerfSwitchDirection::Out { preempted: false }),
            PERF_RECORD_MISC_SWITCH_OUT
        );
        assert_eq!(
            perf_switch_misc(PerfSwitchDirection::Out { preempted: true }),
            PERF_RECORD_MISC_SWITCH_OUT | PERF_RECORD_MISC_SWITCH_OUT_PREEMPT
        );
    }

    #[test]
    fn emission_matrix() {
        let base = PerfSwitchFacts {
            context_switch_attr: true,
            task_is_monitored: true,
            ..Default::default()
        };
        assert_eq!(perf_switch_emission(base), PerfSwitchEmission::Switch);
        assert_eq!(
            perf_switch_emission(PerfSwitchFacts {
                cpu_wide: true,
                task_is_monitored: false,
                ..base
            }),
            PerfSwitchEmission::SwitchCpuWide
        );
        assert_eq!(
            perf_switch_emission(PerfSwitchFacts {
                context_switch_attr: false,
                ..base
            }),
            PerfSwitchEmission::None
        );
        assert_eq!(
            perf_switch_emission(PerfSwitchFacts {
                namespaces_attr: true,
                namespace_changed: true,
                ..base
            }),
            PerfSwitchEmission::SwitchAndNamespaces
        );
    }

    #[test]
    fn exclude_idle_and_namespaces() {
        assert_eq!(
            perf_exclude_idle_verdict(true, true),
            PerfExcludeIdleVerdict::DropIdleSamples
        );
        assert_eq!(
            perf_exclude_idle_verdict(true, false),
            PerfExcludeIdleVerdict::NoOpPerTask
        );
        assert_eq!(
            perf_namespaces_record_bytes(PERF_NAMESPACES_REPORTED),
            8 + 8 + 7 * 16
        );
    }
}
