// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a waiter for a lock lends the owner. The numbers are those that a C
//! program with the functions of Linux v7.4 `kernel/sched/deadline.c` gives. The
//! locks themselves are in `userspace` (`abi_futex_pi_deadline_tests`).

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

use super::bandwidth;
use super::entity::{Enqueue, Entity, Params};
use super::tests::{entity, seen, SECONDS};
use super::{DeadlineLoan, DlTask};
use crate::user_policy::DeadlineParams;
use crate::BudgetEligibility;

const fn params(runtime: u64, deadline: u64, period: u64) -> Params {
    Params {
        runtime,
        deadline,
        period,
    }
}

/// `rt_mutex_setprio` for a task of another class: it has all of the runtime and
/// of the deadline that it was lent, and again whenever the runtime is used up
/// (`replenish_dl_entity` with `dl_deadline == 0`).
fn smoke_deadline_loan_to_an_ordinary_task() -> TestResult {
    let mut se = Entity::default();
    se.lend(Some(params(10, 100, 200)));
    se.enqueue(Enqueue::Replenish, 1000);
    if seen(&se) != (true, false, 10, 1100, None) {
        return TestResult::Fail("a task did not begin with what it was lent");
    }
    se.charge(4, 1004);
    if seen(&se) != (true, false, 6, 1100, None) {
        return TestResult::Fail("a run on a loan does not count");
    }
    se.charge(6, 1010);
    if seen(&se) != (true, false, 10, 1110, None) {
        return TestResult::Fail("a task that has a lock was throttled");
    }
    // `yield_task_dl`.
    se.yielded = true;
    se.charge(1, 1020);
    if seen(&se) != (true, false, 10, 1320, None) || se.yielded {
        return TestResult::Fail("a yield did not put the deadline off");
    }
    // `update_dl_entity`.
    let woken_at = |now: u64| {
        let mut se = se;
        se.queued = false;
        se.enqueue(Enqueue::Wakeup, now);
        seen(&se)
    };
    if woken_at(1030) != (true, false, 10, 1320, None)
        || woken_at(1250) != (true, false, 10, 1350, None)
    {
        return TestResult::Fail("the wakeup rule does not go by the loan");
    }
    // Nothing is left that a later loan would find.
    se.throttled = true;
    se.lend(None);
    if se.throttled || se.timer.is_some() {
        return TestResult::Fail("a task was left throttled with nobody to replenish it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/deadline",
    smoke_deadline_loan_to_an_ordinary_task
);

/// The same for a deadline task: it goes on with what it has, and then with the
/// runtime and the period of the loan. Afterwards its own ones count.
fn smoke_deadline_loan_to_a_deadline_task() -> TestResult {
    let mut se = entity(20_000, 500_000, 1_000_000);
    se.tell_overrun = true;
    se.enqueue(Enqueue::Wakeup, 1_000_000);
    se.lend(Some(params(30_000, 200_000, 300_000)));
    se.queued = false;
    se.enqueue(Enqueue::Replenish, 1_100_000);
    if seen(&se) != (true, false, 20_000, 1_500_000, None) {
        return TestResult::Fail("a loan took what a task had left");
    }
    se.charge(20_000, 1_120_000);
    if seen(&se) != (true, false, 30_000, 1_800_000, None) || !se.overrun {
        return TestResult::Fail("a task did not go on with what it was lent");
    }
    // 2.5 times the runtime.
    se.charge(75_000, 1_195_000);
    if seen(&se) != (true, false, 15_000, 2_400_000, None) {
        return TestResult::Fail("a run that was too long did not cost periods of the loan");
    }
    let over = |now: u64| {
        let mut se = se;
        se.lend(None);
        se.queued = false;
        se.enqueue(Enqueue::Restore, now);
        se
    };
    let mut own = over(1_200_000);
    if seen(&own) != (true, false, 15_000, 2_400_000, None) {
        return TestResult::Fail("the end of a loan changed the instance");
    }
    own.charge(15_000, 1_215_000);
    if seen(&own) != (false, true, 0, 2_400_000, Some(2_900_000)) {
        return TestResult::Fail("a task is not throttled after a loan");
    }
    // Between its deadline and its next period, and after that.
    if seen(&over(2_500_000)) != (false, true, 0, 2_400_000, Some(2_900_000))
        || seen(&over(2_950_000)) != (true, false, 20_000, 3_450_000, None)
    {
        return TestResult::Fail("a late task did not go by its own period after a loan");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_loan_to_a_deadline_task);

/// "In this case, the boost overrides the throttle" (`enqueue_task_dl`).
fn smoke_deadline_loan_ends_a_throttle() -> TestResult {
    let mut se = entity(10, 100, 100);
    se.enqueue(Enqueue::Wakeup, 1000);
    se.charge(10, 1010);
    let loan = Some(params(5, 50, 50));
    let mut awake = se;
    awake.lend(loan);
    awake.enqueue(Enqueue::Replenish, 1020);
    if seen(&awake) != (true, false, 5, 1150, None) {
        return TestResult::Fail("a throttled task does not run on a loan");
    }
    // It sleeps, and its timer fires: `dl_task_timer` leaves it alone.
    let mut asleep = se;
    asleep.lend(loan);
    asleep.task_timer(false, 1100);
    if seen(&asleep) != (false, true, 0, 1100, None) {
        return TestResult::Fail("the timer replenished a task that runs on a loan");
    }
    let mut woken = asleep;
    woken.enqueue(Enqueue::Wakeup, 1120);
    if seen(&woken) != (true, false, 5, 1170, None) {
        return TestResult::Fail("a throttled task woke up and does not run on a loan");
    }
    // The loan ends before it wakes up. Nobody else would replenish it.
    asleep.lend(None);
    if asleep.timer != Some(1100) {
        return TestResult::Fail("a task was left throttled without a timer");
    }
    asleep.task_timer(false, 1120);
    if seen(&asleep) != (false, false, 10, 1200, None) {
        return TestResult::Fail("a task was not replenished after a loan");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_loan_ends_a_throttle);

/// A loan moves no bandwidth, and what a task has reserved itself is in use until
/// it leaves the class, whatever its policy is by then (`switched_from_dl`).
fn smoke_deadline_loan_moves_no_bandwidth() -> TestResult {
    crate::__reset_queues_for_test();
    let result = bandwidth_checks();
    crate::__reset_queues_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!("scheduler/deadline", smoke_deadline_loan_moves_no_bandwidth);

fn bandwidth_checks() -> Result<(), &'static str> {
    let me = narf_lib::percpu::current_cpu();
    let had = super::__test_promised();
    let none = DeadlineParams::default();
    let loan = || {
        Some(DeadlineLoan::for_test(params(
            SECONDS,
            50 * SECONDS,
            50 * SECONDS,
        )))
    };

    // An ordinary task.
    let task = TcbArc::new(DlTask::new());
    if !task.lend(loan(), true) {
        return Err("a loan was not noticed");
    }
    task.configure(&none, false);
    task.settle(me, true);
    let now = narf_time::now_cycles();
    let view = task.view(me, now);
    if view.eligibility != BudgetEligibility::Eligible || view.remaining_cycles < SECONDS {
        return Err("a task on a loan does not have its runtime");
    }
    let deadline = task.deadline().ok_or("a task on a loan has no deadline")?;
    if deadline <= now || deadline > now + 50 * SECONDS {
        return Err("a task on a loan has the wrong deadline");
    }
    // Four times that, in case the CPU gets slower meanwhile.
    task.charge(me, view.remaining_cycles * 4, false);
    let view = task.view(me, narf_time::now_cycles());
    if view.eligibility != BudgetEligibility::Eligible || task.deadline() < Some(deadline) {
        return Err("a task was throttled on a loan, or its deadline came closer");
    }
    if bandwidth::on_cpu(me) != (0, 0) || super::__test_promised() != had {
        return Err("a loan took bandwidth");
    }
    let _ = task.lend(None, false);
    task.leave();
    if task.deadline().is_some() || task.zero_lag().is_some() {
        return Err("a task is still a deadline task after its loan");
    }

    // A deadline task, whose policy becomes another one during the loan.
    let bandwidth = super::to_ratio(100, 1);
    if !bandwidth::reserve(0, bandwidth) {
        return Err("one percent of a CPU was refused");
    }
    let own = DeadlineParams {
        runtime_cycles: SECONDS,
        deadline_cycles: 100 * SECONDS,
        period_cycles: 100 * SECONDS,
        ..none
    };
    let task = TcbArc::new(DlTask::new());
    task.configure(&own, false);
    task.settle(me, true);
    let _ = task.lend(loan(), true);
    task.configure(&own, false);
    task.settle(me, true);
    let _ = task.lend(loan(), true);
    task.owe(bandwidth);
    task.configure(&none, false);
    task.settle(me, true);
    if bandwidth::on_cpu(me) != (bandwidth, bandwidth)
        || super::__test_promised() != had + bandwidth
    {
        return Err("a task lost its bandwidth while it runs on a loan");
    }
    // It sleeps, and the loan ends before it wakes up.
    task.settle(me, false);
    task.zero_lag_passes(u64::MAX);
    if bandwidth::on_cpu(me) != (bandwidth, 0) || super::__test_promised() != had + bandwidth {
        return Err("a task that sleeps on a loan gave its bandwidth back");
    }
    let _ = task.lend(None, false);
    if bandwidth::on_cpu(me) != (0, 0) || super::__test_promised() != had {
        return Err("the bandwidth was not given back when the loan ended");
    }
    if task.with_entity(|se| se.params) != Params::default() {
        return Err("a task of another policy kept its reservation");
    }
    Ok(())
}
