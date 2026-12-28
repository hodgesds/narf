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
}

/// `p->dl.deadline`: the absolute deadline that `task` has or last had, in
/// cycles, and 0 if it never ran as a deadline task. The waiters for a lock that
/// are deadline tasks are ordered by it (`rt_waiter_node_less`).
pub fn last_deadline(task: TaskId) -> u64 {
    user_policy::last_deadline(task)
}
