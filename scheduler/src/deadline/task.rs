// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 Dario Faggioli <raistlin@linux.it>,
//                    Juri Lelli <juri.lelli@gmail.com>,
//                    Michael Trimarchi <michael@amarulasolutions.com>,
//                    Fabio Checconi <fchecconi@gmail.com>
// Linux source for this file:
// - kernel/sched/deadline.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/deadline.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The state has a lock of its own, as a task is
// in no run queue while it runs or sleeps. What a run used is charged when it
// ends, and a task that has ended is kept until its bandwidth is given back.

//! The reservation of a `SCHED_DEADLINE` task.

use narf_lib::sync::{SharedRegistryLock, SharedRegistryLockGuard};
use narf_lib::tcb_arena::TcbArc;
use narf_time::hrtimer::{HrTimer, HrtimerRestart};

use super::alarm::Alarm;
use super::bandwidth::{self, Reservation};
use super::entity::{Enqueue, Entity, Params};
use super::inherit::DeadlineLoan;
use crate::accounting::interrupt_cycles;
use crate::user_policy::DeadlineParams;
use crate::{BudgetEligibility, BudgetView, TaskId};

/// `p->dl`. A task has one from the first time that it is a deadline task, by its
/// policy or because a waiter for a lock lends it a deadline ([`super::inherit`]).
#[derive(Debug)]
pub(crate) struct DlTask {
    state: SharedRegistryLock<State>,
    /// `dl_timer`.
    replenish: Alarm,
    /// `inactive_timer`.
    inactive: Alarm,
    /// The next one of [`LEAVING`].
    next: SharedRegistryLock<Option<TcbArc<DlTask>>>,
}

#[derive(Debug)]
struct State {
    held: Reservation,
    /// What a waiter lends the task, as it was last published. The entity has it
    /// from [`DlTask::configure`] on.
    loan: Option<DeadlineLoan>,
    /// The number of the last loan that the entity has had.
    turn: u64,
    /// `dl_task(p)`.
    member: bool,
    /// `task_on_rq_queued(p)`.
    awake: bool,
    /// The parameters have changed since it was last enqueued.
    changed: bool,
    /// So has the loan (`ENQUEUE_REPLENISH` of `rt_mutex_setprio`).
    renewed: bool,
    /// Bandwidth that the task has no claim to any more, but still uses until
    /// its 0-lag time.
    owed: u64,
    /// The task is gone (`TASK_DEAD`).
    dead: bool,
    /// The run that is not charged yet.
    run: Option<Run>,
}

/// Where and since when a task runs, and the time that the CPU had spent in
/// interrupts by then.
#[derive(Clone, Copy, Debug)]
struct Run {
    cpu: usize,
    since: u64,
    irq: u64,
}

/// Tasks that are gone and whose 0-lag time was still to come. Nothing can free
/// them in the interrupt of their timer, so the next one that leaves does.
static LEAVING: SharedRegistryLock<Option<TcbArc<DlTask>>> = SharedRegistryLock::new(None);

impl State {
    /// The 0-lag time has come, if it has. A task that has another policy and
    /// still runs on a loan keeps its bandwidth until it leaves the class.
    fn give_back(&mut self) {
        if self.held.contending() || self.held.zero_lag.is_some() || (self.member && !self.dead) {
            return;
        }
        bandwidth::give_back(core::mem::take(&mut self.owed));
        self.held.move_to(None);
        self.held.se.clear_params();
    }

    /// `switched_from_dl`. The CPU does not count the task any more, and what
    /// all CPUs have promised changes at the 0-lag time.
    fn leave(&mut self, now: u64) {
        if !self.member {
            return;
        }
        self.sleep(now);
        self.member = false;
        self.changed = false;
        self.renewed = false;
        self.held.se.lend(None);
        self.held.move_to(None);
        self.give_back();
    }

    /// `dequeue_dl_entity` with `DEQUEUE_SLEEP`.
    fn sleep(&mut self, now: u64) {
        self.awake = false;
        self.held.rest(now);
        self.held.se.queued = false;
        self.give_back();
    }

    /// `enqueue_task_dl`, unless it is enqueued. If its parameters have changed
    /// while it could run it is dequeued first (`sched_change_begin`).
    fn wake(&mut self, now: u64) {
        self.refill(now);
        let changed = core::mem::take(&mut self.changed);
        let renewed = core::mem::take(&mut self.renewed);
        let why = match self.awake {
            true if renewed => Enqueue::Replenish,
            true if changed => Enqueue::Restore,
            _ => Enqueue::Wakeup,
        };
        self.awake = true;
        if why != Enqueue::Wakeup {
            self.held.se.queued = false;
        } else if self.held.contending() {
            return;
        }
        self.held.contend();
        if !self.held.se.queued {
            self.held.se.enqueue(why, now);
        }
    }

    /// `inactive_task_timer`.
    fn pass_zero_lag(&mut self, now: u64) {
        self.held.pass_zero_lag(now);
        self.give_back();
    }

    /// The entity as it is when the timers that are due have fired. Their
    /// interrupt may be on its way.
    fn projected(&self, now: u64) -> Entity {
        let mut se = self.held.se;
        if se.timer.is_some_and(|at| at <= now) {
            se.task_timer(self.member && self.awake, now);
        }
        se
    }

    /// `dl_task_timer`, if its time has come.
    fn refill(&mut self, now: u64) -> bool {
        let due = self.held.se.timer.is_some_and(|at| at <= now);
        if due {
            let awake = self.member && self.awake;
            self.held.se.task_timer(awake, now);
        }
        due
    }
}

impl DlTask {
    pub(crate) fn new() -> Self {
        Self {
            state: SharedRegistryLock::new(State {
                held: Reservation::of(Entity::default(), None),
                loan: None,
                turn: 0,
                member: false,
                awake: false,
                changed: false,
                renewed: false,
                owed: 0,
                dead: false,
                run: None,
            }),
            replenish: Alarm::new(refill_timer),
            inactive: Alarm::new(zero_lag_timer),
            next: SharedRegistryLock::new(None),
        }
    }

    /// Bring the timers in line with the state, before the lock is let go.
    fn unlock(&self, state: SharedRegistryLockGuard<'_, State>) {
        // SAFETY: `self` is in a `TcbArc`, where it stays, and `Drop` cancels
        // both.
        unsafe {
            self.replenish.follow(state.held.se.timer);
            self.inactive.follow(state.held.zero_lag);
        }
        drop(state);
    }

    /// Publish what a waiter lends the task from now on. `stays` says whether it
    /// is a deadline task with that. Returns whether its slot has to look
    /// ([`Self::configure`]).
    pub(crate) fn lend(&self, loan: Option<DeadlineLoan>, stays: bool) -> bool {
        let mut state = self.state.lock();
        if state.loan == loan {
            return false;
        }
        state.loan = loan;
        if !state.awake {
            // Nothing of it is in a queue where that would be seen, so that it
            // need not wait for the slot.
            match stays {
                true if state.member => state.held.se.lend(loan.map(|loan| loan.params())),
                true => {}
                false => state.leave(narf_time::now_cycles()),
            }
        }
        self.unlock(state);
        true
    }

    /// What it was lent last, as published.
    pub(crate) fn loan(&self) -> Option<DeadlineLoan> {
        self.state.lock().loan
    }

    /// `__setparam_dl` and `switched_to_dl`, or the same with the loan that was
    /// published: a deadline task from now on, or one with other parameters. The
    /// runtime and the deadline of the present instance stay, unless the loan is
    /// a new one.
    ///
    /// `own` is all zero for a task that has another policy. Then what it reserved
    /// before, if the time to give that back has not come, stays as it is
    /// (`__setscheduler_params`). `slept` says that the task did not run or wait
    /// for a CPU until now.
    pub(crate) fn configure(&self, own: &DeadlineParams, slept: bool) {
        let mut state = self.state.lock();
        let loan = state.loan;
        if own.runtime_cycles == 0 && loan.is_none() {
            // The loan is over, and the slot hears of that next.
            state.leave(narf_time::now_cycles());
            return self.unlock(state);
        }
        if !state.member {
            state.member = true;
            state.awake = !slept;
            state.changed = true;
        }
        if own.runtime_cycles != 0 {
            state.held.se.tell_overrun = own.overrun;
            state.held.se.reclaim = own.reclaim;
            let params = Params::from(own);
            if state.held.se.params != params {
                state.held.set_params(params);
                state.changed = true;
            }
        }
        let lent = loan.map(|loan| loan.params());
        if state.held.se.is_boosted() != lent.is_some() {
            state.changed = true;
        }
        if state.held.se.lent != lent {
            state.held.se.lend(lent);
        }
        let turn = loan.map_or(state.turn, |loan| loan.turn());
        if state.turn != turn {
            state.turn = turn;
            state.renewed = true;
        }
        self.unlock(state);
    }

    /// The task has another policy now.
    pub(crate) fn leave(&self) {
        let mut state = self.state.lock();
        state.leave(narf_time::now_cycles());
        self.unlock(state);
    }

    /// The task is on `cpu` and can run there, or sleeps.
    pub(crate) fn settle(&self, cpu: usize, runnable: bool) {
        let mut state = self.state.lock();
        if !state.member {
            return;
        }
        let now = narf_time::now_cycles();
        state.held.move_to(Some(cpu));
        // A change that came while it still ran has had its effect before it went
        // to sleep.
        if runnable || (state.awake && (state.changed || state.renewed)) {
            state.wake(now);
        }
        if !runnable {
            state.sleep(now);
        }
        self.unlock(state);
    }

    /// `p->dl.deadline`, whatever the task does: what the waiters for a lock are
    /// ordered by. 0 if it never ran as a deadline task.
    pub(crate) fn last_deadline(&self) -> u64 {
        self.state.lock().held.se.deadline
    }

    /// The absolute deadline by which it is to be done.
    pub(crate) fn deadline(&self) -> Option<u64> {
        let state = self.state.lock();
        let se = match state.held.se.throttled {
            true => state.projected(narf_time::now_cycles()),
            false => state.held.se,
        };
        (state.member && (se.queued || se.throttled)).then_some(se.deadline)
    }

    /// Whether it can run on `cpu` at `now`, and for how long.
    pub(crate) fn view(&self, cpu: usize, now: u64) -> BudgetView {
        let se = self.state.lock().projected(now);
        let left = match se.queued {
            true => u64::try_from(se.runtime).unwrap_or(0),
            // It gets it when it is enqueued.
            false => se.in_force().runtime,
        };
        BudgetView {
            eligibility: match se.throttled {
                true => BudgetEligibility::Throttled,
                false => BudgetEligibility::Eligible,
            },
            remaining_cycles: match se.throttled {
                true => 0,
                false => bandwidth::unscaled(cpu, &se, left),
            },
            replenish_at_cycles: se.timer.filter(|_| se.throttled),
            borrowed_cycles: 0,
            debt_cycles: se.runtime.min(0).unsigned_abs(),
        }
    }

    /// It runs on `cpu` from `now` until [`Self::charge`].
    pub(crate) fn begin(&self, cpu: usize, now: u64) {
        self.state.lock().run = Some(Run {
            cpu,
            since: now,
            irq: interrupt_cycles(cpu),
        });
    }

    /// `update_curr_dl`: it ran on `cpu` for `ran` cycles. One that has yielded
    /// gives up the rest (`yield_task_dl`).
    pub(crate) fn charge(&self, cpu: usize, ran: u64, yielded: bool) {
        let mut state = self.state.lock();
        state.run = None;
        if !state.member {
            return;
        }
        let ran = bandwidth::scaled(cpu, &state.held.se, ran);
        let se = &mut state.held.se;
        se.yielded |= yielded;
        se.charge(ran, narf_time::now_cycles());
        self.unlock(state);
    }

    /// What `__getparam_dl` tells of the present instance of the task, which is
    /// `id`: the runtime that is left and the absolute deadline, as if a run in
    /// progress had ended at `now`.
    pub(crate) fn instance(&self, id: TaskId, now: u64) -> (i64, u64) {
        let state = self.state.lock();
        let mut se = state.projected(now);
        let runs = |run: &Run| state.member && crate::current_task_id_on(run.cpu) == id;
        if let Some(run) = state.run.filter(runs) {
            let irq = interrupt_cycles(run.cpu).saturating_sub(run.irq);
            let ran = now.saturating_sub(run.since).saturating_sub(irq);
            se.charge(bandwidth::scaled(run.cpu, &se, ran), now);
        }
        (se.runtime, se.deadline)
    }

    /// An overrun that `SCHED_FLAG_DL_OVERRUN` asks to be told of, once.
    pub(crate) fn take_overrun(&self) -> bool {
        core::mem::take(&mut self.state.lock().held.se.overrun)
    }

    /// The task gives up `bandwidth`, which counts until its 0-lag time.
    pub(super) fn owe(&self, bandwidth: u64) {
        let mut state = self.state.lock();
        state.owed = state.owed.saturating_add(bandwidth);
        if !state.awake && state.loan.is_none() {
            // Nothing of it is in a queue where its new policy would be seen.
            state.leave(narf_time::now_cycles());
        }
        state.give_back();
        self.unlock(state);
    }

    fn take_owed(&self) -> u64 {
        core::mem::take(&mut self.state.lock().owed)
    }

    /// Whether nothing is left to be given back.
    fn settled(&self) -> bool {
        self.state.lock().held.zero_lag.is_none()
    }

    /// Look at the entity, or change it.
    #[cfg(feature = "kernel-test")]
    pub(super) fn with_entity<R>(&self, look: impl FnOnce(&mut Entity) -> R) -> R {
        let mut state = self.state.lock();
        let seen = look(&mut state.held.se);
        self.unlock(state);
        seen
    }

    /// The 0-lag time of a task that sleeps.
    #[cfg(feature = "kernel-test")]
    pub(super) fn zero_lag(&self) -> Option<u64> {
        self.state.lock().held.zero_lag
    }

    /// The timer for that as if it were `now`.
    #[cfg(feature = "kernel-test")]
    pub(super) fn zero_lag_passes(&self, now: u64) {
        let mut state = self.state.lock();
        state.pass_zero_lag(now);
        self.unlock(state);
    }
}

impl Drop for DlTask {
    fn drop(&mut self) {
        {
            let mut state = self.state.lock();
            // A callback that is waiting for the lock starts neither again.
            state.held.se.timer = None;
            state.held.zero_lag = None;
            state.held.move_to(None);
            state.owed = 0;
            state.member = false;
        }
        self.replenish.cancel();
        self.inactive.cancel();
        // Free the rest of the `LEAVING` chain one at a time, each unlinked
        // before it drops, so dropping a chain is a loop and not a recursion
        // as deep as the chain. (`retire` and `reset_for_test` already unlink
        // before dropping; this keeps the bound wherever a task is dropped.)
        let mut next = self.next.lock().take();
        while let Some(task) = next {
            next = task.next.lock().take();
        }
    }
}

/// The task whose field at `offset` holds the alarm of `timer`.
///
/// # Safety
/// `timer` is that of the [`Alarm`] at `offset` in a [`DlTask`].
unsafe fn owner(timer: &HrTimer, offset: usize) -> &DlTask {
    let field = core::ptr::from_ref(timer).cast::<u8>();
    // SAFETY: the caller's contract. `Drop` waits for the callback, so the task
    // is there as long as the callback runs.
    unsafe { &*field.sub(offset + Alarm::TIMER).cast::<DlTask>() }
}

/// `dl_task_timer`: "This is the bandwidth enforcement timer callback."
fn refill_timer(timer: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `DlTask::replenish` has this function.
    let task = unsafe { owner(timer, core::mem::offset_of!(DlTask, replenish)) };
    let mut state = task.state.lock();
    task.replenish.fired();
    let due = state.refill(narf_time::now_cycles());
    let cpu = state.held.cpu().filter(|_| due && state.held.se.queued);
    task.unlock(state);
    if let Some(cpu) = cpu {
        // It takes the CPU, or is pushed away from there.
        crate::user_policy::request_resched(cpu);
    }
    HrtimerRestart::NoRestart
}

/// `inactive_task_timer`.
fn zero_lag_timer(timer: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `DlTask::inactive` has this function.
    let task = unsafe { owner(timer, core::mem::offset_of!(DlTask, inactive)) };
    let mut state = task.state.lock();
    task.inactive.fired();
    state.pass_zero_lag(narf_time::now_cycles());
    task.unlock(state);
    HrtimerRestart::NoRestart
}

/// The task is gone, and nobody else will use `task`. Its bandwidth is given
/// back at its 0-lag time.
pub(crate) fn retire(task: TcbArc<DlTask>) {
    {
        let mut state = task.state.lock();
        state.dead = true;
        state.held.se.timer = None;
        state.sleep(narf_time::now_cycles());
        state.member = false;
        task.unlock(state);
    }
    let waits = (!task.settled()).then_some(task);
    // Those whose time has come are taken off the list, and freed after that.
    let mut done = {
        let mut list = LEAVING.lock();
        if let Some(task) = waits {
            *task.next.lock() = list.take();
            *list = Some(task);
        }
        let (mut keep, mut done) = (None, None);
        let mut rest = list.take();
        while let Some(task) = rest {
            rest = task.next.lock().take();
            let onto = match task.settled() {
                true => &mut done,
                false => &mut keep,
            };
            *task.next.lock() = onto.take();
            *onto = Some(task);
        }
        *list = keep;
        done
    };
    // One at a time: a task that is freed frees what comes after it.
    while let Some(task) = done {
        done = task.next.lock().take();
    }
}

/// `sched_dl_overflow`: the task `id`, which has the bandwidth `old` (0 for a
/// task that is no deadline task), wants `new`, both as
/// [`to_ratio`](super::to_ratio) gives them. `false` if the CPUs do not have it.
pub fn admit(id: TaskId, old: u64, new: u64) -> bool {
    if !bandwidth::reserve(old, new) {
        return false;
    }
    // "if (hrtimer_active(&p->dl.inactive_timer)) __dl_sub(...)": what it had
    // when it was a deadline task before is not in use beside that.
    if let Some(task) = crate::user_policy::deadline_task(id) {
        bandwidth::give_back(task.take_owed());
    }
    true
}

/// The task `id` has given up `bandwidth`: it has another policy now, or it ends.
/// That is free again at the 0-lag time (`switched_from_dl`, and
/// `inactive_task_timer` for a dead task).
pub fn leave(id: TaskId, bandwidth: u64) {
    match crate::user_policy::deadline_task(id) {
        Some(task) => task.owe(bandwidth),
        None => bandwidth::give_back(bandwidth),
    }
}

/// `__getparam_dl` with `SCHED_GETATTR_FLAG_DL_DYNAMIC`: the runtime in ns that
/// the deadline task `id` has left, which is below zero after an overrun, and its
/// absolute deadline on `CLOCK_MONOTONIC`. `None` if it never was one.
pub fn instance(id: TaskId) -> Option<(i64, u64)> {
    let (runtime, deadline, now) = crate::user_policy::deadline_instance(id)?;
    let ns = |cycles: i64| {
        let ns = narf_time::cycles_to_ns(cycles.unsigned_abs()) as i64;
        match cycles < 0 {
            true => -ns,
            false => ns,
        }
    };
    let ahead = ns(deadline.wrapping_sub(now) as i64);
    let deadline = narf_time::monotonic_ns().wrapping_add_signed(ahead);
    Some((ns(runtime), deadline))
}

pub(super) fn reset_for_test() {
    let mut list = LEAVING.lock().take();
    while let Some(task) = list {
        list = task.next.lock().take();
    }
}
