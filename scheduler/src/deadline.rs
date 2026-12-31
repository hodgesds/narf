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
// Modified for NARF, 2026-12-28: what the executor calls around a run.

//! `SCHED_DEADLINE`: the earliest deadline goes first, and a reservation
//! ([`entity`]) sees to it that nobody gets more than was promised.
//!
//! - [`task`] is the reservation of a task, with its timers.
//! - [`inherit`] is what a task that waits for a lock lends the one that has it.
//! - [`server`] is that of the ordinary tasks of a CPU, which realtime and
//!   deadline tasks could else starve.
//! - [`bandwidth`] adds up what is promised, and what of it is in use, so that a
//!   task with `SCHED_FLAG_RECLAIM` can have the rest.
//! - [`balance`] keeps the tasks with the earliest deadlines running, each on a
//!   CPU of its own that is big enough for it.
//!
//! The lock of a reservation is a leaf but for that of the promised bandwidth
//! and those of the timers. It is taken in interrupts and with a run queue
//! locked.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;

use crate::{BudgetView, SchedClass, TaskSlot};

mod alarm;
mod balance;
mod bandwidth;
mod entity;
mod inherit;
#[cfg(feature = "kernel-test")]
mod inherit_tests;
mod server;
mod task;
#[cfg(feature = "kernel-test")]
mod tests;

pub(crate) use balance::{
    claims, enqueue_target, find_free_cpu, kept_by, publish, pull_candidate, pull_tasks,
    pullers_for, queued, Waiting,
};
pub use bandwidth::{__test_promised, exchange, give_back};
pub(crate) use bandwidth::{
    can_do_without, refresh as refresh_bandwidth, running_bandwidth, within,
};
pub use entity::to_ratio;
pub(crate) use entity::Params;
#[cfg(feature = "kernel-test")]
pub use inherit::{
    __test_in_force, __test_instance, __test_set_deadline, __test_settle, __test_use_up,
    __test_zero_lag_passes,
};
pub use inherit::{last_deadline, DeadlineLoan};
pub(crate) use server::{fair_queued, prepare_cpu, tick};
pub use server::{fair_server_params, set_fair_server_params, ParamError};
pub use task::{admit, instance, leave};
pub(crate) use task::{retire, DlTask};

/// The server of the CPU is active (`dl_server_active`).
const ACTIVE: u32 = 1;
/// It takes part among the deadline tasks.
const QUEUED: u32 = 2;
/// The CPU runs a task on its behalf.
const SERVING: u32 = 4;
/// The run in progress is counted.
const RUNNING: u32 = 8;
/// It is that of a realtime or a deadline task.
const REAL: u32 = 16;

/// What others may know of a CPU without a lock.
#[repr(align(64))]
struct PerCpu {
    /// Zero on a CPU without realtime and deadline tasks.
    flags: AtomicU32,
    /// `dl_rq->earliest_dl`: the deadline of what runs, or is to run next, and
    /// the earliest one of those that wait. 0 for none.
    earliest: AtomicU64,
    next: AtomicU64,
    /// The deadline of the task that runs.
    running: AtomicU64,
}
static CPUS: [PerCpu; MAX_CPUS] = [const {
    PerCpu {
        flags: AtomicU32::new(0),
        earliest: AtomicU64::new(0),
        next: AtomicU64::new(0),
        running: AtomicU64::new(0),
    }
}; MAX_CPUS];

#[inline]
fn flags(cpu: usize) -> u32 {
    let cpu = CPUS.get(cpu);
    cpu.map_or(0, |cpu| cpu.flags.load(Ordering::Relaxed))
}

/// Make those of `mask` what they are in `value`. None that stays is cleared in
/// between.
fn change_flags(cpu: usize, mask: u32, value: u32) {
    let Some(cpu) = CPUS.get(cpu) else {
        return;
    };
    if cpu.flags.load(Ordering::Relaxed) & mask != value {
        cpu.flags.fetch_or(value, Ordering::SeqCst);
        cpu.flags.fetch_and(!(mask & !value), Ordering::SeqCst);
    }
}

/// Before every ordinary task, unless it has a server.
#[inline]
fn is_real(slot: &TaskSlot) -> bool {
    slot.spec.class.rank() >= SchedClass::Realtime.rank()
}

/// `cpu` is about to run `slot`: deadline tasks that wait there may run
/// elsewhere (`push_dl_tasks`).
#[inline]
pub(crate) fn push_waiting(cpu: usize, slot: &TaskSlot) {
    if is_real(slot) && CPUS[cpu].next.load(Ordering::Relaxed) != 0 {
        balance::push_tasks(cpu);
    }
}

/// The run of `slot` on `cpu` begins. Returns for how long it may last, where a
/// reservation limits it.
#[inline]
pub(crate) fn begin_run(slot: &TaskSlot, cpu: usize, now: u64) -> Option<BudgetView> {
    let view = crate::user_policy::begin(slot, cpu, now);
    let real = is_real(slot);
    if !real && flags(cpu) == 0 {
        return view;
    }
    if slot.spec.class == SchedClass::Deadline {
        balance::run_begins(cpu, slot);
    }
    server::run_begins(cpu, real, now, view)
}

/// It has ended, and used `cycles` of CPU time. Returns whether `cpu` should look
/// for a deadline task elsewhere ([`pull_tasks`]).
#[inline]
pub(crate) fn end_run(slot: &TaskSlot, cpu: usize, cycles: u64) -> bool {
    crate::user_policy::charge(slot, cpu, cycles);
    if !is_real(slot) && flags(cpu) == 0 {
        return false;
    }
    server::run_ends(cpu, narf_time::now_cycles());
    slot.spec.class == SchedClass::Deadline && balance::run_ended(cpu, slot)
}

/// Whether the server of `cpu` may have a say in the next pick: its tasks run
/// before realtime ones, and before deadline tasks with a later deadline.
#[inline]
pub(crate) fn server_competes(cpu: usize) -> bool {
    flags(cpu) & QUEUED != 0
}

/// Whether it does: see [`server::pick`].
pub(crate) fn pick_server(cpu: usize, first: Option<u64>, waits: bool) -> Option<u64> {
    server::pick(cpu, first, waits)
}

/// Whether what `cpu` runs has the rank of a deadline task because the server
/// runs it.
#[inline]
pub(crate) fn serves(cpu: usize) -> bool {
    flags(cpu) & SERVING != 0
}

/// The deadline of the server that has `cpu` run its task.
#[inline]
pub(crate) fn serving_deadline(cpu: usize) -> Option<u64> {
    server::serving(cpu)
}

/// `cpu` has nothing to run.
#[inline]
pub(crate) fn nothing_runs(cpu: usize) {
    let Some(on_cpu) = CPUS.get(cpu) else {
        return;
    };
    if on_cpu.earliest.load(Ordering::Relaxed) != 0 || on_cpu.next.load(Ordering::Relaxed) != 0 {
        publish(cpu, None, None);
    }
    if on_cpu.flags.load(Ordering::Relaxed) & ACTIVE != 0 {
        server::idle(cpu);
    }
}

pub(crate) fn reset_for_test() {
    task::reset_for_test();
    for (cpu, on_cpu) in CPUS.iter().enumerate() {
        publish(cpu, None, None);
        on_cpu.running.store(0, Ordering::SeqCst);
        on_cpu.flags.store(0, Ordering::SeqCst);
    }
    server::reset_for_test();
    bandwidth::reset_for_test();
}
