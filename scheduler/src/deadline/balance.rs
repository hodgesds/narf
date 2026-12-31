// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 Dario Faggioli <raistlin@linux.it>,
//                    Juri Lelli <juri.lelli@gmail.com>,
//                    Michael Trimarchi <michael@amarulasolutions.com>,
//                    Fabio Checconi <fchecconi@gmail.com>
// Linux sources for this file:
// - kernel/sched/deadline.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/deadline.c
// - kernel/sched/cpudeadline.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/cpudeadline.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The earliest deadline of each CPU is a word that
// a task coming there claims, instead of a heap and the lock of two run queues.

//! Which CPU a deadline task runs on: with N CPUs, those with the N earliest
//! deadlines run, each on a CPU that is big enough for it if there is one.
//!
//! A task that would wait goes to a CPU whose task has a later deadline when it
//! is queued ([`enqueue_target`]) and when its CPU goes on with another one
//! ([`push_tasks`]). A CPU whose deadline task stops takes one that waits
//! elsewhere ([`pull_tasks`]).

use core::sync::atomic::Ordering;

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

use super::{PerCpu, CPUS};
use crate::{
    cpu_not_rescheduling, cpu_schedulable, current_priority, isolation, policy, topology,
    user_policy, CpuId, CurrentPriority, SchedClass, StealMode, TaskId, TaskSlot, READY,
    STEAL_ENABLED,
};

/// `DL_MAX_TRIES`.
const TRIES: usize = 3;

/// The CPUs on which a deadline task waits (`rd->dlo_mask`).
static OVERLOADED: AtomicCpuMask = AtomicCpuMask::new();

/// The two earliest deadlines of a queue, gathered as a pick looks through it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Waiting {
    first: Option<u64>,
    second: Option<u64>,
}

impl Waiting {
    /// One with `deadline`. A task of the kernel may have none, and comes last.
    pub(crate) fn note(&mut self, deadline: Option<u64>) {
        let deadline = deadline.unwrap_or(u64::MAX);
        if self.first.is_none_or(|first| deadline < first) {
            self.second = self.first.replace(deadline);
        } else if self.second.is_none_or(|second| deadline < second) {
            self.second = Some(deadline);
        }
    }

    pub(crate) fn first(&self) -> Option<u64> {
        self.first
    }

    /// The first one runs, or the server with its deadline.
    pub(crate) fn publish(&self, cpu: usize, server: Option<u64>) {
        match server {
            Some(_) => publish(cpu, server, self.first),
            None => publish(cpu, self.first, self.second),
        }
    }
}

/// `inc_dl_deadline` and `dec_dl_deadline`: `cpu` runs what has the deadline
/// `runs`, and the earliest one that waits is `next`.
pub(crate) fn publish(cpu: usize, runs: Option<u64>, next: Option<u64>) {
    let word = |deadline: Option<u64>| deadline.map_or(0, |deadline| deadline.max(1));
    let Some(on_cpu) = CPUS.get(cpu) else {
        return;
    };
    on_cpu.earliest.store(word(runs), Ordering::Release);
    set_next(cpu, on_cpu, word(next));
}

/// `enqueue_pushable_dl_task` and `dequeue_pushable_dl_task`, with
/// `dl_set_overload`.
fn set_next(cpu: usize, on_cpu: &PerCpu, next: u64) {
    let had = on_cpu.next.swap(next, Ordering::SeqCst);
    if (had == 0) != (next == 0) {
        match next {
            0 => OVERLOADED.clear(cpu, Ordering::SeqCst),
            _ => OVERLOADED.set(cpu, Ordering::SeqCst),
        };
    }
}

/// What keeps a deadline task from running on a CPU at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Occupant {
    Nobody,
    /// A task with this deadline.
    Until(u64),
    /// It cannot be said just now.
    Unknown,
}

fn occupant(cpu: usize) -> Occupant {
    let earliest = CPUS[cpu].earliest.load(Ordering::Acquire);
    let current = current_priority(cpu);
    let runs = matches!(current, CurrentPriority::Known(SchedClass::Deadline, _));
    // A task that was to come here and never did leaves its deadline behind.
    if earliest != 0 && (runs || earliest >= narf_time::now_cycles()) {
        return Occupant::Until(earliest);
    }
    match current {
        CurrentPriority::Unknown => Occupant::Unknown,
        _ if runs => Occupant::Until(u64::MAX),
        _ => Occupant::Nobody,
    }
}

/// Whether what runs on `cpu`, or is to run there next, comes before a task with
/// `deadline`.
fn blocked(cpu: usize, deadline: u64) -> bool {
    matches!(occupant(cpu), Occupant::Until(first) if first < deadline)
}

/// Whether a deadline task runs on `cpu` or is on its way there.
pub(crate) fn claims(cpu: usize) -> bool {
    CPUS.get(cpu)
        .is_some_and(|cpu| cpu.earliest.load(Ordering::Relaxed) != 0)
}

/// Say that a task with `deadline` comes to `cpu`, unless one with an earlier
/// deadline has come first. Linux holds the locks of both run queues instead
/// (`find_lock_later_rq`, `dl_task_is_earliest_deadline`).
fn claim(cpu: usize, deadline: u64) -> bool {
    let earliest = &CPUS[cpu].earliest;
    let seen = earliest.load(Ordering::Acquire);
    match occupant(cpu) {
        Occupant::Unknown => false,
        Occupant::Until(first) if first <= deadline => false,
        _ => earliest
            .compare_exchange(seen, deadline, Ordering::AcqRel, Ordering::Acquire)
            .is_ok(),
    }
}

/// A deadline task that can run is in the queue of `cpu` now.
pub(crate) fn queued(cpu: usize, slot: &TaskSlot) {
    let deadline = deadline_of(slot);
    let on_cpu = &CPUS[cpu];
    if on_cpu.earliest.load(Ordering::Acquire) == deadline || claim(cpu, deadline) {
        return;
    }
    let next = on_cpu.next.load(Ordering::Relaxed);
    if next == 0 || deadline < next {
        set_next(cpu, on_cpu, deadline);
    }
}

/// The deadline that a task competes with. Never 0.
fn deadline_of(slot: &TaskSlot) -> u64 {
    let deadline = user_policy::dl_abs_deadline(slot).or(slot.spec.budget.deadline_cycles);
    deadline.map_or(u64::MAX, |deadline| deadline.max(1))
}

/// Whether deadline tasks may leave `cpu`, or come there.
fn balances(cpu: usize) -> bool {
    STEAL_ENABLED.load(Ordering::Acquire) && !isolation::is_isolated(cpu)
}

/// Whether `slot` may go to another CPU.
fn movable(slot: &TaskSlot) -> bool {
    slot.rt_reservation.is_none()
        && slot.spec.affinity.allowed.mask().count() > 1
        && slot.awake.executor_runnable()
        && (!slot.awake.mm.is_user() || crate::user_task_smp_enabled())
}

/// `cpudl_find` and `find_later_rq`: where a task with `deadline` that is on
/// `home` and needs `needed` can run at once. First a CPU of `allowed` without a
/// deadline task ([`topology::SchedTopology::deadline_target`]), else the one
/// whose deadline is the latest, if it is later. The task's cookie has no say, as
/// in Linux: a deadline task takes the core from every other class.
#[inline(never)]
fn find_later_cpu(home: usize, allowed: CpuMask, needed: u32, deadline: u64) -> Option<usize> {
    let mut free = CpuMask::EMPTY;
    let mut latest: Option<(u64, usize)> = None;
    for cpu in allowed.iter() {
        if !cpu_schedulable(cpu) || isolation::is_isolated(cpu) {
            continue;
        }
        match occupant(cpu) {
            Occupant::Nobody => free = free.with(cpu),
            Occupant::Until(theirs)
                if theirs > deadline && latest.is_none_or(|(most, _)| theirs > most) =>
            {
                latest = Some((theirs, cpu));
            }
            _ => {}
        }
    }
    if free.is_empty() {
        return latest.map(|(_, cpu)| cpu);
    }
    let me = narf_lib::percpu::current_cpu();
    let idle = |cpu: usize| match cpu == me {
        true => crate::waker_cpu_idle(me),
        false => crate::cpu_available_idle(cpu),
    };
    topology::current().deadline_target(home, needed, &free, &idle)
}

/// The same for a task that is waking, whose next deadline is not known yet:
/// only a CPU without a deadline task will do.
pub(crate) fn find_free_cpu(home: usize, allowed: CpuMask, needed: u32) -> Option<usize> {
    find_later_cpu(home, allowed, needed, u64::MAX)
}

/// Where `slot`, which can run, goes instead of `cpu`: another CPU, claimed for
/// it, if `cpu` goes on with an earlier deadline or is too small. Linux decides
/// that in `select_task_rq_dl` with the deadline that the task had before, and
/// again in `push_dl_task` when it is queued (`task_woken_dl`). Here a wake with
/// interrupts masked is not placed ([`crate::wake_place_and_kick`]), and this is
/// the first look at its task. `sched_setattr` can also make a task too big for
/// the CPU that it runs on.
// Out of line, so that its CPU masks are not in the frame of `enqueue_on`.
#[inline(never)]
pub(crate) fn enqueue_target(cpu: usize, slot: &mut TaskSlot) -> Option<usize> {
    crate::refresh_slot_affinity(slot);
    if !movable(slot) || !balances(cpu) {
        return None;
    }
    let needed = slot.awake.dl_capacity.load(Ordering::Acquire);
    let deadline = deadline_of(slot);
    let throttled = user_policy::throttled_hint(slot, narf_time::now_cycles());
    let waits = !throttled && blocked(cpu, deadline);
    if !waits && topology::current().fits_deadline_task(cpu, needed) {
        return None;
    }
    let allowed = slot.spec.affinity.allowed.mask();
    for _ in 0..TRIES {
        let target = find_later_cpu(cpu, allowed, needed, deadline)?;
        let better = waits || topology::current().bigger_for_deadline_task(target, cpu, needed);
        if target == cpu || !better {
            return None;
        }
        if claim(target, deadline) {
            return Some(target);
        }
    }
    None
}

/// `push_dl_tasks`: have the tasks that wait on `cpu` run elsewhere, as far as
/// that is possible.
#[inline(never)]
pub(super) fn push_tasks(cpu: usize) {
    if !balances(cpu) {
        return;
    }
    // Each step moves one, so this is no more than the CPUs there are.
    for _ in 0..narf_lib::percpu::MAX_CPUS {
        if !push_task(cpu) {
            return;
        }
    }
}

/// `push_dl_task`: move the waiting task with the earliest deadline.
#[inline(never)]
fn push_task(cpu: usize) -> bool {
    let Some((id, deadline, needed)) = pick_pushable(cpu) else {
        return false;
    };
    let Some(allowed) = crate::task_affinity(id) else {
        return false;
    };
    let allowed = allowed.mask().without(cpu);
    for _ in 0..TRIES {
        let Some(target) = find_later_cpu(cpu, allowed, needed, deadline) else {
            return false;
        };
        if claim(target, deadline) {
            // If another CPU has taken it, there may be one more.
            if let Some(slot) = take(cpu, id, target) {
                let cell = slot.awake.clone();
                crate::enqueue_on(target, slot, policy::TaskEnqueueReason::Migrated);
                user_policy::note_rt_wake(&cell, target as u32);
            }
            return true;
        }
    }
    false
}

/// `pick_next_pushable_dl_task`: the task, its deadline and the capacity that it
/// needs. Also says what is left to push.
fn pick_pushable(cpu: usize) -> Option<(TaskId, u64, u32)> {
    let now = narf_time::now_cycles();
    let ready = READY[cpu].lock();
    let mut first: Option<(TaskId, u64, u32)> = None;
    for slot in ready.as_ref()?.iter() {
        if slot.spec.class != SchedClass::Deadline
            || !movable(slot)
            || user_policy::throttled_hint(slot, now)
        {
            continue;
        }
        let deadline = deadline_of(slot);
        if first.is_none_or(|(_, least, _)| deadline < least) {
            let needed = slot.awake.dl_capacity.load(Ordering::Acquire);
            first = Some((slot.id, deadline, needed));
        }
    }
    let next = first.map_or(0, |(_, deadline, _)| deadline);
    set_next(cpu, &CPUS[cpu], next);
    first
}

/// Take the task `id` out of the queue of `cpu` if it can go to `target`.
fn take(cpu: usize, id: TaskId, target: usize) -> Option<TaskSlot> {
    let cpu_id = CpuId(cpu as u32);
    policy::with_scheduler(cpu_id, |scheduler| {
        let mut ready = READY[cpu].lock();
        let queue = ready.as_mut()?;
        let index = queue.iter().position(|slot| slot.id == id)?;
        let slot = &mut queue[index];
        crate::refresh_slot_affinity(slot);
        if !movable(slot) || !slot.spec.affinity.allowed.contains(CpuId(target as u32)) {
            return None;
        }
        let slot = queue.remove(index)?;
        if let Some(scheduler) = scheduler.filter(|policy| policy::observes_queue_events(*policy)) {
            scheduler.on_task_queue_event(
                cpu_id,
                policy::TaskQueueEvent::Dequeued {
                    task: policy::TaskMeta::from_slot(&slot),
                    reason: policy::TaskDequeueReason::Migrated,
                },
            );
        }
        Some(slot)
    })
}

/// The deadline task `slot` runs on `cpu` now.
pub(super) fn run_begins(cpu: usize, slot: &TaskSlot) {
    let deadline = deadline_of(slot);
    CPUS[cpu].running.store(deadline, Ordering::Release);
    let _ = claim(cpu, deadline);
}

/// The run of a deadline task on `cpu` has ended. Returns whether `cpu` should
/// pull (`need_pull_dl_task`): the task sleeps or waits for its runtime, and
/// another one waits somewhere.
pub(super) fn run_ended(cpu: usize, slot: &TaskSlot) -> bool {
    let on_cpu = &CPUS[cpu];
    let ran = on_cpu.running.swap(0, Ordering::AcqRel);
    let next = on_cpu.next.load(Ordering::Relaxed);
    // Unless one with an earlier deadline has come meanwhile.
    let _ = on_cpu
        .earliest
        .compare_exchange(ran, next, Ordering::AcqRel, Ordering::Relaxed);
    let stops = !slot.awake.executor_runnable()
        || user_policy::throttled_hint(slot, narf_time::now_cycles());
    stops && balances(cpu) && !OVERLOADED.load(Ordering::SeqCst).without(cpu).is_empty()
}

/// Whether [`pull_tasks`] of `thief` may take `slot` from `victim`: it comes
/// before what `thief` has, and does not run on `victim` at once.
pub(crate) fn pull_candidate(slot: &TaskSlot, victim: usize, thief: usize) -> bool {
    if slot.spec.class != SchedClass::Deadline || !movable(slot) {
        return false;
    }
    let deadline = deadline_of(slot);
    let mine = CPUS[thief].earliest.load(Ordering::Acquire);
    (mine == 0 || deadline < mine) && blocked(victim, deadline)
}

/// `pull_dl_task`: take the tasks that wait on other CPUs and come before what
/// `cpu` has.
#[cold]
#[inline(never)]
pub(crate) fn pull_tasks(cpu: usize) {
    let Some(strategy) = crate::steal::snapshot() else {
        return;
    };
    for victim in OVERLOADED.load(Ordering::SeqCst).without(cpu).iter() {
        let next = CPUS[victim].next.load(Ordering::Acquire);
        let mine = CPUS[cpu].earliest.load(Ordering::Acquire);
        if next == 0 || (mine != 0 && mine <= next) || isolation::is_isolated(victim) {
            continue;
        }
        let mode = StealMode::DeadlinePull { victim, thief: cpu };
        let _ = crate::try_steal_counted_mode(victim, cpu, &**strategy, mode);
    }
}

/// Whether an idle CPU, `thief`, leaves the deadline task `slot` to `victim`:
/// that is bigger for it, and gets to it soon.
pub(crate) fn kept_by(victim: usize, thief: usize, slot: &TaskSlot) -> bool {
    let needed = slot.awake.dl_capacity.load(Ordering::Acquire);
    topology::current().bigger_for_deadline_task(victim, thief, needed)
        && !cpu_not_rescheduling(victim, narf_time::now_cycles())
        && !blocked(victim, deadline_of(slot))
}

/// The CPUs that may take `slot` from the queue of `cpu`: of a deadline task not
/// those that would leave it there.
pub(crate) fn pullers_for(cpu: usize, slot: &TaskSlot) -> CpuMask {
    let allowed = slot.spec.affinity.allowed.mask();
    if slot.spec.class != SchedClass::Deadline || !topology::current().asym_capacity() {
        return allowed;
    }
    allowed
        .iter()
        .filter(|&other| !kept_by(cpu, other, slot))
        .collect()
}
