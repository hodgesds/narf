// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The steps of a reservation and the sums over them, on made-up times and
//! numbers. What tasks of a whole machine do is in `crate::strand_tests`.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

use super::bandwidth::{self, Limits};
use super::entity::{Enqueue, Entity, Params};
use super::{server, DlTask, Waiting};
use crate::policy::{pick_next_slot, CpuState};
use crate::tcb::ArenaDeque;
use crate::user_policy::DeadlineParams;
use crate::{BudgetEligibility, ClassScheduler, CpuId, SchedClass, TaskSlot};

pub(super) fn entity(runtime: u64, deadline: u64, period: u64) -> Entity {
    let mut se = Entity::default();
    se.set_params(Params {
        runtime,
        deadline,
        period,
    });
    se
}

/// Queued, throttled, the runtime, the deadline and the timer.
pub(super) type Seen = (bool, bool, i64, u64, Option<u64>);

pub(super) fn seen(se: &Entity) -> Seen {
    (se.queued, se.throttled, se.runtime, se.deadline, se.timer)
}

/// `enqueue_dl_entity`, `update_curr_dl_se`, `dl_task_timer` and
/// `replenish_dl_entity`, for 10 in 100.
fn smoke_deadline_reservation_steps() -> TestResult {
    let mut se = entity(10, 100, 100);
    se.tell_overrun = true;
    se.enqueue(Enqueue::Wakeup, 1000);
    if seen(&se) != (true, false, 10, 1100, None) {
        return TestResult::Fail("a new task did not get a whole runtime");
    }
    se.charge(4, 1004);
    if seen(&se) != (true, false, 6, 1100, None) || se.zero_lag() != 1040 {
        return TestResult::Fail("a run did not use up what it lasted");
    }
    se.charge(6, 1010);
    if seen(&se) != (false, true, 0, 1100, Some(1100)) || !se.overrun {
        return TestResult::Fail("without runtime a task does not wait for its next period");
    }
    se.task_timer(true, 1100);
    if seen(&se) != (true, false, 10, 1200, None) {
        return TestResult::Fail("the timer did not begin a new period");
    }
    // 25 is what it has, and 1.5 periods more.
    se.charge(25, 1125);
    se.task_timer(true, 1200);
    if seen(&se) != (true, false, 5, 1400, None) {
        return TestResult::Fail("a run that was too long was not taken from the next periods");
    }
    // `yield_task_dl`.
    se.yielded = true;
    se.charge(1, 1201);
    if !se.throttled || se.timer != Some(1400) {
        return TestResult::Fail("a task that yielded goes on");
    }
    se.task_timer(true, 1400);
    if seen(&se) != (true, false, 10, 1500, None) || se.yielded {
        return TestResult::Fail("a yield took runtime from the next period, or gave some");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_reservation_steps);

/// `update_dl_entity` with `dl_entity_overflow`, and for a deadline before the
/// end of the period `update_dl_revised_wakeup` and `dl_check_constrained_dl`.
fn smoke_deadline_wakeup_rules() -> TestResult {
    let mut se = entity(10_000, 100_000, 100_000);
    se.enqueue(Enqueue::Wakeup, 1_000_000);
    se.charge(2_000, 1_002_000);
    let woken_at = |now: u64| {
        let mut se = se;
        se.queued = false;
        se.enqueue(Enqueue::Wakeup, now);
        seen(&se)
    };
    // 8000 of 10% last from 1020000 to the deadline.
    if woken_at(1_019_000) != (true, false, 8_000, 1_100_000, None) {
        return TestResult::Fail("a task that slept shortly lost its deadline");
    }
    if woken_at(1_021_000) != (true, false, 10_000, 1_121_000, None) {
        return TestResult::Fail("a task that slept long got more than its share");
    }
    let mut se = entity(10_000, 50_000, 100_000);
    se.enqueue(Enqueue::Wakeup, 1_000_000);
    se.charge(2_000, 1_002_000);
    let woken_at = |now: u64| {
        let mut se = se;
        se.queued = false;
        se.enqueue(Enqueue::Wakeup, now);
        seen(&se)
    };
    // 20000 to the deadline, of which it may have a fifth.
    if woken_at(1_030_000) != (true, false, 3_999, 1_050_000, None) {
        return TestResult::Fail("the revised wakeup rule does not cut the runtime");
    }
    if woken_at(1_060_000) != (false, true, 0, 1_050_000, Some(1_100_000)) {
        return TestResult::Fail("a task ran twice in one period");
    }
    if woken_at(1_100_001) != (true, false, 10_000, 1_150_001, None) {
        return TestResult::Fail("a task did not run in its next period");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_wakeup_rules);

/// `dl_server_start`, `dl_server_update` and `dl_server_timer`, for 50 in 1000:
/// the server waits for zero laxity, and not at all once ordinary tasks had
/// their time.
fn smoke_deadline_server_defers() -> TestResult {
    let fresh = || {
        let mut se = entity(50, 1000, 1000);
        se.server = true;
        se.server_start(10_000);
        se
    };
    let mut se = fresh();
    if seen(&se) != (false, true, 50, 11_000, Some(10_950)) || !se.active {
        return TestResult::Fail("a server did not wait for zero laxity");
    }
    // Ordinary tasks run between the others.
    se.charge(20, 10_100);
    se.server_timer(10_950, 1);
    if seen(&se) != (false, true, 30, 11_000, Some(10_970)) {
        return TestResult::Fail("what ordinary tasks ran did not put the server off");
    }
    se.server_timer(10_970, 1);
    if seen(&se) != (true, false, 50, 11_970, None) || !se.defer_running {
        return TestResult::Fail("a server at zero laxity does not run");
    }
    se.charge(50, 11_020);
    if seen(&se) != (false, true, 0, 11_970, Some(11_970)) {
        return TestResult::Fail("a server went on without runtime");
    }
    // They still wait: it does not defer again.
    se.server_timer(11_970, 1);
    if seen(&se) != (true, false, 50, 12_970, None) {
        return TestResult::Fail("a server that is needed deferred its next period");
    }
    se.server_stop();
    if seen(&se).0 || se.active || se.timer.is_some() {
        return TestResult::Fail("a server that is stopped goes on");
    }
    let mut se = fresh();
    se.charge(50, 10_500);
    if seen(&se) != (false, true, 50, 11_500, Some(11_450)) {
        return TestResult::Fail("ordinary tasks had their time and the server is still due");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_server_defers);

/// `grub_reclaim` and `__dl_overflow`, with 95% of a CPU for reservations.
fn smoke_deadline_reclaims_what_is_unused() -> TestResult {
    let limits = Limits::of(1_000_000, 950_000);
    if (limits.max, limits.ratio) != (996_147, 269) {
        return TestResult::Fail("the bandwidth ratio of a CPU differs from Linux");
    }
    let own = 104_857;
    let used = |unused: u64, extra: u64| limits.reclaim(own, unused, extra, 1_000_000);
    // Alone, a task gets all of the 95%.
    if used(0, limits.max - own) != 105_076 {
        return TestResult::Fail("a task does not get what nobody has reserved");
    }
    // The others use all of theirs: it uses its runtime up as it runs.
    if used(0, 0) != 998_241 {
        return TestResult::Fail("a task got what others use");
    }
    if used(limits.max, limits.max) != 105_076 {
        return TestResult::Fail("a task got more than all of a CPU");
    }
    let default = Limits::of(1_000_000, 1_000_000);
    if (default.max, default.ratio) != (1 << 20, 256) || !default.overflows(1024, (1 << 20) + 1) {
        return TestResult::Fail("reservations may not have all of a CPU, or more than that");
    }
    let free = Limits::of(1_000_000, -1);
    if (free.max, free.ratio) != (1 << 20, 256) || free.overflows(1024, u64::MAX) {
        return TestResult::Fail("without a limit there is one");
    }
    if limits.overflows(4096, 4 * 996_147) || !limits.overflows(4096, 4 * 996_147 + 1) {
        return TestResult::Fail("the limit of four CPUs is not four times that of one");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_reclaims_what_is_unused);

/// `dl_scaled_delta_exec`: half the capacity, half the runtime, also for a task
/// that such a CPU is too small for.
fn smoke_deadline_runtime_lasts_longer_on_a_small_cpu() -> TestResult {
    crate::__reset_queues_for_test();
    let me = narf_lib::percpu::current_cpu();
    crate::cpu_capacity::set_cpu_capacity(me as u32, 512, 1024);
    let used = [entity(100, 1000, 1000), entity(900, 1000, 1000)].map(|se| {
        (
            bandwidth::scaled(me, &se, 1000),
            bandwidth::unscaled(me, &se, 500),
        )
    });
    crate::cpu_capacity::set_cpu_capacity(me as u32, 1024, 1024);
    // The CPU may also run below its highest frequency.
    if used
        .iter()
        .any(|&(runtime, time)| runtime > 500 || time < 1000)
    {
        return TestResult::Fail("a task used up its runtime at full speed on half a CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/deadline",
    smoke_deadline_runtime_lasts_longer_on_a_small_cpu
);

/// `task_contending`, `task_non_contending`, `inactive_task_timer` and
/// `switched_from_dl`: a CPU counts the bandwidth of its tasks, as used until the
/// 0-lag time, and until then nobody else gets it.
fn smoke_deadline_bandwidth_is_in_use_until_the_zero_lag_time() -> TestResult {
    crate::__reset_queues_for_test();
    let result = bandwidth_checks();
    crate::__reset_queues_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "scheduler/deadline",
    smoke_deadline_bandwidth_is_in_use_until_the_zero_lag_time
);

/// In cycles, long enough that no step waits for one on a slow machine.
pub(super) const SECONDS: u64 = 4_000_000_000;

fn bandwidth_checks() -> Result<(), &'static str> {
    let me = narf_lib::percpu::current_cpu();
    let params = DeadlineParams {
        runtime_cycles: SECONDS,
        deadline_cycles: 100 * SECONDS,
        period_cycles: 100 * SECONDS,
        ..DeadlineParams::default()
    };
    let bandwidth = super::to_ratio(100, 1);
    let had = super::__test_promised();
    if !bandwidth::reserve(0, bandwidth) {
        return Err("one percent of a CPU was refused");
    }
    let task = TcbArc::new(DlTask::new());
    task.configure(&params, false);
    task.settle(me, true);
    if bandwidth::on_cpu(me) != (bandwidth, bandwidth) {
        return Err("a CPU does not count a task that is runnable there");
    }
    if task.view(me, narf_time::now_cycles()).eligibility != BudgetEligibility::Eligible {
        return Err("a new task waits for its runtime");
    }
    // Some of it, so that the 0-lag time is not the start of the period.
    task.with_entity(|se| se.runtime /= 2);
    task.settle(me, false);
    if bandwidth::on_cpu(me) != (bandwidth, bandwidth) || task.zero_lag().is_none() {
        return Err("a task that sleeps gave its bandwidth up at once");
    }
    task.zero_lag_passes(u64::MAX);
    if bandwidth::on_cpu(me) != (bandwidth, 0) || super::__test_promised() != had + bandwidth {
        return Err("a task that sleeps on still uses its bandwidth, or lost it");
    }
    task.settle(me, true);
    task.with_entity(|se| se.runtime /= 2);
    // It gets another policy while it runs.
    task.owe(bandwidth);
    if super::__test_promised() != had + bandwidth {
        return Err("bandwidth was given back while its task still runs");
    }
    task.leave();
    if bandwidth::on_cpu(me) != (0, 0) || super::__test_promised() != had + bandwidth {
        return Err("leaving the class does not wait for the 0-lag time, or its CPU does");
    }
    if task.deadline().is_some() {
        return Err("a task with another policy has a deadline");
    }
    task.zero_lag_passes(u64::MAX);
    if super::__test_promised() != had {
        return Err("the bandwidth of a task that left was not given back");
    }
    // It ends as a deadline task.
    if !bandwidth::reserve(0, bandwidth) {
        return Err("bandwidth that was given back cannot be had");
    }
    task.configure(&params, false);
    task.settle(me, true);
    task.with_entity(|se| se.runtime = se.params.runtime as i64 / 2);
    task.owe(bandwidth);
    let kept = task.clone();
    super::retire(task);
    if bandwidth::on_cpu(me).0 != bandwidth || super::__test_promised() != had + bandwidth {
        return Err("the bandwidth of a dead task did not wait for its 0-lag time");
    }
    kept.zero_lag_passes(u64::MAX);
    if bandwidth::on_cpu(me) != (0, 0) || super::__test_promised() != had {
        return Err("a dead task kept its bandwidth");
    }
    // The next one that leaves frees it.
    super::retire(TcbArc::new(DlTask::new()));
    if TcbArc::strong_count(&kept) != 1 {
        return Err("a dead task whose time has come is still kept");
    }
    Ok(())
}

/// `pick_next_task_dl` with a server: it goes by its deadline among the deadline
/// tasks, and before every realtime one.
fn smoke_deadline_server_takes_part_in_the_pick() -> TestResult {
    crate::__reset_queues_for_test();
    let me = narf_lib::percpu::current_cpu();
    server::prepare_cpu(me);
    let result = pick_checks(me);
    crate::__reset_queues_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "scheduler/deadline",
    smoke_deadline_server_takes_part_in_the_pick
);

/// As if the server of `cpu` were at zero laxity, with that deadline.
fn server_is_due(cpu: usize, deadline: u64) {
    let _ = server::with_entity(cpu, |se| {
        se.set_params(Params {
            runtime: SECONDS,
            deadline: 20 * SECONDS,
            period: 20 * SECONDS,
        });
        se.active = true;
        se.queued = true;
        se.throttled = false;
        se.defer_running = true;
        se.runtime = SECONDS as i64;
        se.deadline = deadline;
        se.timer = None;
    });
}

fn slot_of(class: SchedClass, deadline: Option<u64>) -> TaskSlot {
    let mut slot = crate::user_policy::tests::slot();
    slot.spec.class = class;
    slot.spec.budget.deadline_cycles = deadline;
    // As if it had been enqueued here.
    let me = narf_lib::percpu::current_cpu();
    crate::publish_class_fifo_shape(me, &mut slot);
    slot
}

fn pick_checks(me: usize) -> Result<(), &'static str> {
    let cpu = CpuId(me as u32);
    let now = narf_time::now_cycles();
    for class in [
        SchedClass::Realtime,
        SchedClass::Deadline,
        SchedClass::Default,
    ] {
        crate::publish_possible_class(me, class.rank());
    }
    let mut queue = ArenaDeque::from([
        slot_of(SchedClass::Default, None),
        slot_of(SchedClass::Realtime, None),
        slot_of(SchedClass::Deadline, Some(now + 10 * SECONDS)),
    ]);
    // What the CPU would run, put back after a look.
    let first = |queue: &mut ArenaDeque<TaskSlot>| {
        let (_, slot) = pick_next_slot(Some(&ClassScheduler), cpu, queue)?;
        let class = slot.spec.class;
        queue.push_back(slot);
        Some(class)
    };
    if first(&mut queue) != Some(SchedClass::Deadline) {
        return Err("an ordinary task ran before a deadline task without a server");
    }
    server_is_due(me, now + 11 * SECONDS);
    if first(&mut queue) != Some(SchedClass::Deadline) || super::serves(me) {
        return Err("the server ran before a task with an earlier deadline");
    }
    server_is_due(me, now + 9 * SECONDS);
    if first(&mut queue) != Some(SchedClass::Default) || !super::serves(me) {
        return Err("the server did not run before a task with a later deadline");
    }
    queue.retain(|slot| slot.spec.class != SchedClass::Deadline);
    if first(&mut queue) != Some(SchedClass::Default) {
        return Err("a realtime task ran before the server");
    }
    // The run is limited to the server's runtime, and charged to it.
    let served = queue
        .iter()
        .position(|slot| slot.spec.class == SchedClass::Default)
        .and_then(|index| queue.remove(index))
        .ok_or("the ordinary task is gone")?;
    let start = narf_time::now_cycles();
    let window = super::begin_run(&served, me, start).ok_or("a run of the server has no end")?;
    if window.remaining_cycles != SECONDS {
        return Err("a run of the server may last longer than its runtime");
    }
    let _ = super::end_run(&served, me, 0);
    let left = server::with_entity(me, |se| se.runtime);
    if left.is_none_or(|left| left >= SECONDS as i64) || super::serves(me) {
        return Err("a run of the server was not charged to it");
    }
    // Without ordinary tasks there is nothing to serve.
    if first(&mut queue) != Some(SchedClass::Realtime) {
        return Err("the server ran without a task");
    }
    if server::with_entity(me, |se| se.active) != Some(false) {
        return Err("a server without tasks was not stopped");
    }
    Ok(())
}

/// A realtime run with ordinary tasks waiting starts the server. It is stopped
/// when they had a whole runtime with nothing before them.
fn smoke_deadline_server_starts_and_stops() -> TestResult {
    crate::__reset_queues_for_test();
    let me = narf_lib::percpu::current_cpu();
    server::prepare_cpu(me);
    let real = slot_of(SchedClass::Realtime, None);
    let active = || server::with_entity(me, |se| se.active) == Some(true);
    let run = |slot: &TaskSlot| {
        let view = super::begin_run(slot, me, narf_time::now_cycles());
        let started = active();
        let _ = super::end_run(slot, me, 0);
        (view.is_none(), started)
    };
    let alone = run(&real);
    let fair = slot_of(SchedClass::Default, None);
    if let Some(ready) = crate::READY[me].lock().as_mut() {
        ready.push_back(fair);
    }
    let contended = run(&real);
    let half = server::with_entity(me, |se| se.params.runtime).unwrap_or(0) / 2 + 1;
    let now = narf_time::now_cycles();
    // The first time the realtime task has run in between.
    server::ran_for_test(me, half, now);
    server::ran_for_test(me, half, now + 1);
    let after_one = active();
    server::ran_for_test(me, half, now + 2);
    server::ran_for_test(me, half, now + 3);
    let after_two = active();
    crate::__reset_queues_for_test();
    if alone != (true, false) {
        return TestResult::Fail("a realtime task alone started the server");
    }
    if contended != (true, true) {
        return TestResult::Fail("an ordinary task that waits did not start the server");
    }
    if !after_one || after_two {
        return TestResult::Fail("the server was stopped too early, or not at all");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_server_starts_and_stops);

/// `sched_server_write_common`: what is refused has no effect, and a server
/// without runtime is off.
fn smoke_deadline_server_parameters() -> TestResult {
    use super::{fair_server_params, set_fair_server_params, ParamError};
    crate::__reset_queues_for_test();
    const MS: u64 = 1_000_000;
    let me = narf_lib::percpu::current_cpu();
    let defaults = fair_server_params(me) == Some((50 * MS, 1000 * MS));
    let used = server::bandwidth(me) == 52_428;
    // All that reservations may have, on however many CPUs.
    let all = Limits::of(1_000_000, 1_000_000).max * narf_lib::percpu::MAX_CPUS as u64;
    bandwidth::exchange(0, all);
    let busy = set_fair_server_params(me, Some(60 * MS), None);
    bandwidth::give_back(all);
    let refused = set_fair_server_params(me, Some(1001 * MS), None) == Err(ParamError::Invalid)
        && set_fair_server_params(me, None, Some(49 * MS)) == Err(ParamError::Invalid)
        && set_fair_server_params(usize::MAX, None, None) == Err(ParamError::Invalid)
        && busy == Err(ParamError::Busy)
        && fair_server_params(me) == Some((50 * MS, 1000 * MS));
    let state = crate::policy::cpu_state(CpuId(me as u32));
    crate::policy::__test_set_cpu_state(CpuId(me as u32), CpuState::Offline);
    let gone = set_fair_server_params(me, Some(40 * MS), None) == Err(ParamError::Busy);
    crate::policy::__test_set_cpu_state(CpuId(me as u32), state);
    let off = set_fair_server_params(me, Some(0), None).is_ok() && server::bandwidth(me) == 0;
    let real = slot_of(SchedClass::Realtime, None);
    let fair = slot_of(SchedClass::Default, None);
    if let Some(ready) = crate::READY[me].lock().as_mut() {
        ready.push_back(fair);
    }
    let _ = super::begin_run(&real, me, narf_time::now_cycles());
    let started = server::with_entity(me, |se| se.active) == Some(true);
    let _ = super::end_run(&real, me, 0);
    crate::__reset_queues_for_test();
    if !defaults || !used {
        return TestResult::Fail("a server has not 50 ms in 1000 ms");
    }
    if !refused || !gone {
        return TestResult::Fail("parameters that Linux refuses were taken");
    }
    if !off || started {
        return TestResult::Fail("a server without runtime is not off");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_server_parameters);

/// What a pick leaves behind for the other CPUs: the deadline that runs and the
/// one that waits.
fn smoke_deadline_pick_tells_who_waits() -> TestResult {
    let mut waiting = Waiting::default();
    for deadline in [Some(30), None, Some(10), Some(20)] {
        waiting.note(deadline);
    }
    if waiting.first() != Some(10) {
        return TestResult::Fail("the earliest deadline is not first");
    }
    let me = narf_lib::percpu::current_cpu();
    let told = |server: Option<u64>| {
        waiting.publish(me, server);
        let cpu = &super::CPUS[me];
        (
            cpu.earliest.load(super::Ordering::Relaxed),
            cpu.next.load(super::Ordering::Relaxed),
        )
    };
    let (task, server) = (told(None), told(Some(5)));
    super::publish(me, None, None);
    if task != (10, 20) || server != (5, 10) {
        return TestResult::Fail("other CPUs see the wrong deadlines");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/deadline", smoke_deadline_pick_tells_who_waits);
