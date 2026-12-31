// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2012 Dario Faggioli <raistlin@linux.it>,
//                    Juri Lelli <juri.lelli@gmail.com>,
//                    Michael Trimarchi <michael@amarulasolutions.com>,
//                    Fabio Checconi <fchecconi@gmail.com>
// Linux sources for this file:
// - kernel/sched/deadline.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/deadline.c
// - kernel/sched/core.c (GPL-2.0), rt_mutex_setprio
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/core.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. Linux has a pointer to the entity of the lender
// (`pi_se`). Here its parameters are copied, and copied again when they change.

//! What a deadline task that waits for a lock lends the task that has it.
//!
//! The owner of the lock runs in the deadline class with the runtime, the
//! deadline and the period of the most important waiter, if it is of another
//! class or its own deadline is a later one (`rt_mutex_setprio`). It does not wait
//! when that runtime is used up, but goes on in the next period, so that the lock
//! is free again as soon as possible. A deadline task takes the parameters over
//! when it runs out of runtime or is late, and keeps its deadline until then. No
//! bandwidth moves: the owner has what it has reserved itself, which may be
//! nothing.
//!
//! Whoever keeps the waiters of a lock in order ([`last_deadline`]) decides who
//! lends to whom, and publishes the loan with the policy
//! ([`crate::set_user_scheduling_lent`]).

use core::sync::atomic::{AtomicU64, Ordering};

use super::entity::Params;
use crate::user_policy::{self, DeadlineParams};
use crate::TaskId;

impl From<&DeadlineParams> for Params {
    fn from(params: &DeadlineParams) -> Self {
        Self {
            runtime: params.runtime_cycles,
            deadline: params.deadline_cycles,
            period: params.period_cycles,
        }
    }
}

/// `p->dl.pi_se`, where that is the entity of another task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadlineLoan {
    params: Params,
    /// Another number for every loan, so that the entity is replenished with each
    /// one (`ENQUEUE_REPLENISH`).
    turn: u64,
}

static NEXT_TURN: AtomicU64 = AtomicU64::new(1);

impl DeadlineLoan {
    /// `pi_task->dl.pi_se`: what `lender` has to lend, which is what it was lent
    /// itself, if it was. `None` if it is no deadline task.
    pub fn from_task(lender: TaskId) -> Option<Self> {
        let params = user_policy::deadline_params(lender)?;
        let turn = NEXT_TURN.fetch_add(1, Ordering::Relaxed);
        Some(Self { params, turn })
    }

    /// The same loan with the parameters that `lender` has now.
    pub fn follow(self, lender: TaskId) -> Self {
        let params = user_policy::deadline_params(lender);
        Self {
            params: params.unwrap_or(self.params),
            ..self
        }
    }

    pub(crate) fn params(&self) -> Params {
        self.params
    }

    pub(super) fn turn(&self) -> u64 {
        self.turn
    }

    #[cfg(feature = "kernel-test")]
    pub(super) fn for_test(params: Params) -> Self {
        let turn = NEXT_TURN.fetch_add(1, Ordering::Relaxed);
        Self { params, turn }
    }
}

/// `p->dl.deadline`: the absolute deadline that `task` has or last had, in
/// cycles, and 0 if it never ran as a deadline task. The waiters for a lock that
/// are deadline tasks are ordered by it (`rt_waiter_node_less`).
pub fn last_deadline(task: TaskId) -> u64 {
    user_policy::last_deadline(task)
}

// What a CPU does with a task, for the tests of locks, whose tasks have no slot.

/// This CPU sees what was published for `task`, which ran until now and can run
/// on, or goes to sleep then.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_settle(task: TaskId, awake: bool) {
    user_policy::settle_for_test(task, awake);
}

/// The runtime that is left to `task` and its deadline, or `None` if it is
/// throttled.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_instance(task: TaskId) -> Option<(i64, u64)> {
    let dl = user_policy::deadline_task(task)?;
    let se = dl.with_entity(|se| *se);
    (!se.throttled).then_some((se.runtime, se.deadline))
}

/// The runtime, the deadline and the period with which `task` is a deadline task,
/// as they were published.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_in_force(task: TaskId) -> Option<(u64, u64, u64)> {
    let params = user_policy::deadline_params(task)?;
    Some((params.runtime, params.deadline, params.period))
}

#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_set_deadline(task: TaskId, deadline: u64) {
    if let Some(dl) = user_policy::deadline_task(task) {
        dl.with_entity(|se| se.deadline = deadline);
    }
}

/// `task` runs on this CPU until its runtime is used up.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_use_up(task: TaskId) {
    if let Some(dl) = user_policy::deadline_task(task) {
        let cpu = narf_lib::percpu::current_cpu();
        let left = dl.view(cpu, narf_time::now_cycles()).remaining_cycles;
        // More than that, in case the CPU gets slower meanwhile.
        dl.charge(cpu, left.saturating_mul(4), false);
    }
}

/// The 0-lag time of `task`, which sleeps, has come.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_zero_lag_passes(task: TaskId) {
    if let Some(dl) = user_policy::deadline_task(task) {
        dl.zero_lag_passes(u64::MAX);
    }
}
