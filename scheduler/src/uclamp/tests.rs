// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The clamps of tasks, groups and CPUs against what Linux computes
//! (kernel/sched/core.c, kernel/sched/syscalls.c). The numbers come from the
//! functions of Linux v7.4, run with the same input.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Knuth's generator, as the program with Linux's functions has it.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: u32) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u32 % limit
    }
}

/// `uclamp_bucket_id`: five buckets of 205.
fn smoke_uclamp_buckets() -> TestResult {
    let buckets = [0, 204, 205, 409, 410, 819, 820, 1023, 1024].map(bucket_of);
    if BUCKET_DELTA != 205 || buckets != [0, 0, 1, 1, 2, 3, 4, 4, 4] {
        return TestResult::Fail("the buckets are not those of Linux");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/uclamp", smoke_uclamp_buckets);

/// `uclamp_rq_inc`, `uclamp_rq_dec` and `uclamp_rq_reinc_id`: a CPU has the
/// highest value of its tasks, keeps the last maximum while it is idle, and
/// boosts the rest of a bucket until that is empty.
fn smoke_uclamp_cpu_follows_its_tasks_as_in_linux() -> TestResult {
    let queue = ClampQueue::new();
    let mut tasks: [Option<Pair>; 12] = [None; 12];
    let mut random = Random(1);
    let (mut sum, mut idle) = (0u32, 0);
    if (queue.get(Clamp::Min), queue.get(Clamp::Max)) != (0, 1024) {
        return TestResult::Fail("a CPU without tasks is clamped");
    }
    for _ in 0..4000 {
        let task = &mut tasks[random.below(12) as usize];
        let (a, b) = (random.below(1025) as u16, random.below(1025) as u16);
        let change = random.below(4) == 0;
        let values = [a.min(b), a.max(b)];
        match (*task, change) {
            (None, false) => continue,
            (None, true) => {
                queue.enter(values);
                *task = Some(values);
            }
            (Some(old), true) => {
                queue.change(old, values);
                *task = Some(values);
            }
            (Some(old), false) => {
                queue.leave(old);
                *task = None;
            }
        }
        let is_idle = !queue.busy.load(Ordering::Relaxed);
        idle += u32::from(is_idle);
        for part in [
            u32::from(queue.get(Clamp::Min)) * 2050,
            u32::from(queue.get(Clamp::Max)) * 2,
            u32::from(is_idle),
        ] {
            sum = sum.wrapping_add(part);
        }
        sum = sum.wrapping_mul(31);
    }
    // The other program multiplies before it adds.
    if (sum, idle) != (3_395_998_603u32.wrapping_mul(31), 35) {
        return TestResult::Fail("a CPU's clamps differ from those of Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/uclamp",
    smoke_uclamp_cpu_follows_its_tasks_as_in_linux
);

/// Make the system's values, if only for a moment, and run `check`.
fn with_system<R>(min: u16, max: u16, rt: u16, check: impl FnOnce() -> R) -> R {
    let all = [&SYSTEM[0], &SYSTEM[1], &RT_DEFAULT];
    let saved = all.map(|value| value.load(Ordering::Relaxed));
    for (value, new) in all.iter().zip([min, max, rt]) {
        value.store(new, Ordering::Relaxed);
    }
    let result = check();
    for (value, old) in all.iter().zip(saved) {
        value.store(old, Ordering::Relaxed);
    }
    result
}

fn asked(min: u16, max: u16) -> TaskClamps {
    let clamps = TaskClamps::new();
    for (request, value) in clamps.request.iter().zip([min, max]) {
        request.store(value | USER_DEFINED, Ordering::Relaxed);
    }
    clamps
}

fn in_group(clamps: &TaskClamps, limits: Limits) {
    for (held, value) in clamps.group.iter().zip([limits.min, limits.max]) {
        held.store(value, Ordering::Relaxed);
    }
}

/// `uclamp_eff_get` with `uclamp_tg_restrict`, and `cpu_util_update_eff` down a
/// tree whose root has the system's values.
fn smoke_uclamp_effective_values() -> TestResult {
    let limits = |min, max| Limits { min, max };
    type Case<'a> = ((u16, u16), &'a [Limits], (u16, u16), (u32, u32));
    let nested = [limits(0, 1024), limits(600, 512)];
    let cases: [Case<'_>; 7] = [
        ((0, 1024), &[], (1024, 1024), (0, 1024)),
        ((300, 900), &[], (200, 1024), (200, 900)),
        ((300, 900), &[], (200, 800), (200, 800)),
        ((300, 900), &[limits(400, 600)], (1024, 1024), (400, 600)),
        ((700, 100), &[limits(400, 600)], (1024, 1024), (600, 400)),
        ((0, 1024), &[limits(400, 600)], (300, 500), (300, 500)),
        ((0, 1024), &nested, (1024, 1024), (0, 512)),
    ];
    for ((min, max), groups, system, effective) in cases {
        let clamps = asked(min, max);
        if !groups.is_empty() {
            let left = groups
                .iter()
                .fold(Limits::ROOT, |above, group| group.below(above));
            in_group(&clamps, left);
        }
        if with_system(system.0, system.1, 1024, || clamps.both()) != effective {
            return TestResult::Fail("the effective clamps of a task differ from those of Linux");
        }
    }
    if Limits::NONE.below(Limits::ROOT) != Limits::NONE {
        return TestResult::Fail("a group that asks for nothing clamps its tasks");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/uclamp", smoke_uclamp_effective_values);

/// A task is counted on one CPU at a time, with the values that it has: as it is
/// woken, moves, asks for something else, changes its class and goes.
fn smoke_uclamp_task_is_counted_where_it_runs() -> TestResult {
    let queues = [const { ClampQueue::new() }; 2];
    let at = |cpu: usize| (queues[cpu].get(Clamp::Min), queues[cpu].get(Clamp::Max));
    let idle = |cpu: usize| !queues[cpu].busy.load(Ordering::Relaxed);
    let task = asked(300, 600);
    task.wake(0, &queues);
    task.wake(1, &queues);
    if at(0) != (300, 600) || at(1) != (0, 1024) || idle(0) || !idle(1) {
        return TestResult::Fail("a task that is woken twice is not counted once");
    }
    task.enter(1, &queues);
    if at(0) != (0, 600) || !idle(0) || at(1) != (300, 600) {
        return TestResult::Fail("a task that moved is counted on its old CPU");
    }
    let request = ClampRequest {
        min: Some(200),
        max: None,
    };
    task.set_scheduler(&request, false, &queues);
    if at(1) != (200, 600) || task.both() != (200, 600) {
        return TestResult::Fail("a runnable task does not count with its new values at once");
    }
    // The system says less. The count goes on with the old value until somebody
    // looks again, and so does the task.
    let late = with_system(100, 500, 1024, || {
        let before = (at(1), task.both());
        task.refresh(&queues);
        (before, at(1), task.both())
    });
    if late != (((200, 600), (200, 600)), (100, 500), (100, 500)) {
        return TestResult::Fail("a new value of the system does not reach a runnable task");
    }
    task.refresh(&queues);
    task.set_class(Class::Deadline(256), &queues);
    if at(1) != (0, 600) || queues[1].reserved.load(Ordering::Relaxed) != 256 {
        return TestResult::Fail("a deadline task is clamped, or its bandwidth is not counted");
    }
    task.enter(0, &queues);
    task.set_class(Class::Clamped, &queues);
    let reserved = |cpu: usize| queues[cpu].reserved.load(Ordering::Relaxed);
    if at(0) != (200, 600) || reserved(0) != 0 || reserved(1) != 0 {
        return TestResult::Fail("a task that is no deadline task any more is not clamped again");
    }
    task.leave(&queues);
    if at(0) != (0, 600) || !idle(0) || task.both() != (200, 600) {
        return TestResult::Fail("a sleeping task is counted, or the CPU's maximum is not kept");
    }
    task.wake(0, &queues);
    task.retire(&queues);
    task.wake(1, &queues);
    if !idle(0) || !idle(1) || queues[1].buckets.lock()[0].iter().any(|b| b.tasks != 0) {
        return TestResult::Fail("a task that is gone is counted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/uclamp",
    smoke_uclamp_task_is_counted_where_it_runs
);

fn request(min: Option<i32>, max: Option<i32>) -> ClampRequest {
    ClampRequest { min, max }
}

/// `uclamp_validate`.
fn smoke_uclamp_requests_are_checked() -> TestResult {
    let valid = [
        request(Some(0), Some(1024)),
        request(Some(-1), Some(-1)),
        request(Some(512), None),
        request(Some(-1), Some(0)),
        request(None, Some(200)),
        request(None, Some(-1)),
    ];
    let invalid = [
        request(Some(1025), None),
        request(None, Some(1025)),
        request(Some(-2), None),
        request(None, Some(i32::MIN)),
        request(Some(600), Some(500)),
        // The other one is what the task had, 200 and 512.
        request(Some(513), None),
        request(None, Some(199)),
    ];
    if !valid.iter().all(|request| request.is_valid([200, 512])) {
        return TestResult::Fail("clamps that Linux takes are refused");
    }
    if invalid.iter().any(|request| request.is_valid([200, 512])) {
        return TestResult::Fail("clamps out of range are taken");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/uclamp", smoke_uclamp_requests_are_checked);

/// `__setscheduler_uclamp`, `uclamp_fork` and `uclamp_post_fork`: a realtime task
/// that asked for nothing has the system's default for those as its minimum, and
/// loses it with its policy. What a task asked for stays.
fn smoke_uclamp_requests_follow_the_policy() -> TestResult {
    let none = ClampRequest::default();
    let queues = [const { ClampQueue::new() }; 1];
    let task = TaskClamps::new();
    let now = |task: &TaskClamps| (task.requested(Clamp::Min), task.requested(Clamp::Max));
    let set = |task: &TaskClamps, asked: &ClampRequest, realtime: bool| {
        task.set_scheduler(asked, realtime, &queues);
        now(task)
    };
    if set(&task, &none, true) != (1024, 1024) || set(&task, &none, false) != (0, 1024) {
        return TestResult::Fail("the default of realtime tasks does not come and go with them");
    }
    let _ = set(&task, &none, true);
    if with_system(1024, 1024, 300, || now(&task)) != (300, 1024) {
        return TestResult::Fail("a realtime task does not follow the default for such tasks");
    }
    // A change of the policy takes the default back only in a call without
    // clamps. With one the number stays, although the task is not realtime any
    // more.
    if set(&task, &request(None, Some(800)), false) != (1024, 800)
        || with_system(1024, 1024, 300, || now(&task)) != (1024, 800)
    {
        return TestResult::Fail("a policy and a clamp in one call differ from Linux");
    }
    if set(&task, &none, false) != (0, 800) || set(&task, &none, true) != (1024, 800) {
        return TestResult::Fail("what a task asked for did not outlive a change of its policy");
    }
    if set(&task, &request(Some(100), None), true) != (100, 800)
        || set(&task, &none, false) != (100, 800)
        || set(&task, &request(Some(-1), Some(-1)), true) != (1024, 1024)
        || set(&task, &request(Some(-1), None), false) != (0, 1024)
    {
        return TestResult::Fail("-1 does not bring back what a task has by default");
    }
    // Together with a clamp a new realtime task keeps its minimum, until
    // somebody writes the default, or it forks.
    if set(&task, &request(None, Some(700)), true) != (0, 700) {
        return TestResult::Fail("a realtime task with a maximum differs from Linux");
    }
    let child = TaskClamps::new();
    child.copy(&task, false, true, &queues);
    if now(&child) != (1024, 700) {
        return TestResult::Fail("a realtime child does not have the default minimum");
    }
    task.sync_rt_default(&queues);
    if now(&task) != (1024, 700) {
        return TestResult::Fail("a realtime task missed a write of the default");
    }
    let _ = set(&task, &request(Some(50), None), true);
    task.sync_rt_default(&queues);
    child.copy(&task, true, false, &queues);
    if now(&task) != (50, 700) || now(&child) != (0, 1024) {
        return TestResult::Fail("the default overwrote a request, or a reset child has one");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/uclamp", smoke_uclamp_requests_follow_the_policy);

/// `sugov_effective_cpu_perf`: what a CPU asks for lies between its clamps, but
/// is never less than what interrupts and deadline tasks need.
fn smoke_uclamp_frequency_request() -> TestResult {
    let queue = ClampQueue::new();
    if queue.perf(512, 0, 1024) != 512 || queue.perf(900, 0, 446) != 446 {
        return TestResult::Fail("a CPU without clamps does not ask for what it needs");
    }
    queue.enter([700, 1024]);
    if queue.perf(512, 0, 1024) != 700 || queue.perf(800, 0, 1024) != 800 {
        return TestResult::Fail("the minimum of a task is not asked for");
    }
    if queue.perf(100, 0, 446) != 446 {
        return TestResult::Fail("a small CPU asks for more than it has");
    }
    queue.leave([700, 1024]);
    queue.enter([0, 300]);
    if queue.perf(512, 0, 1024) != 300 || queue.perf(200, 0, 1024) != 200 {
        return TestResult::Fail("the maximum of a task is not kept to");
    }
    queue.reserved.store(400, Ordering::Relaxed);
    if queue.perf(512, 50, 1024) != 450 || queue.perf(200, 0, 1024) != 400 {
        return TestResult::Fail("a maximum takes from what is reserved");
    }
    // The task sleeps. Its maximum stays, so that what it leaves behind does not
    // ask for more than it could.
    queue.reserved.store(0, Ordering::Relaxed);
    queue.leave([0, 300]);
    if queue.perf(512, 0, 1024) != 300 {
        return TestResult::Fail("an idle CPU forgot the maximum of its last task");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/uclamp", smoke_uclamp_frequency_request);

/// The whole way of a real task: nothing is counted before somebody uses clamps,
/// then its CPU has its values from its wake until it leaves.
fn smoke_uclamp_wake_and_sleep_reach_the_cpu() -> TestResult {
    let me = narf_lib::percpu::current_cpu();
    if used() {
        return TestResult::Skip("clamps are in use as it is");
    }
    let ever = narf_lib::smp::ever_online_bitmap();
    let Some(far) = (0..MAX_CPUS).rev().find(|&cpu| !ever.contains(cpu)) else {
        return TestResult::Skip("every CPU index has been online");
    };
    let new_task = || {
        let cell = crate::new_wake_cell(TaskId(u64::MAX - 1), far as u32, true);
        if let Some(cputime) = cell.cputime.as_deref() {
            let request = request(Some(300), Some(600));
            cputime.clamps.set_scheduler(&request, false, &QUEUES);
        }
        // Asleep. A new task is runnable.
        cell.flag.store(false, Ordering::SeqCst);
        cell
    };
    let clamps = || (rq(far, Clamp::Min), rq(far, Clamp::Max), rq_is_idle(far));
    let early = new_task();
    let _ = early.publish_wake(Ordering::SeqCst);
    let before = clamps();
    enable();
    let still = clamps();
    let cell = new_task();
    let _ = cell.publish_wake(Ordering::SeqCst);
    let awake = clamps();
    let capped = perf_request(far, 1000);
    let boosted = perf_request(far, 0);
    let (min, max) = (eff(&cell, Clamp::Min), eff(&cell, Clamp::Max));
    cell.flag.store(false, Ordering::SeqCst);
    cell.stamp_depart();
    let asleep = clamps();
    // Once more, and gone while it is runnable.
    let _ = cell.publish_wake(Ordering::SeqCst);
    let again = clamps();
    drop(cell);
    drop(early);
    let gone = clamps();
    // As it was: the maximum that an idle CPU keeps goes with the next task.
    QUEUES[far].set(Clamp::Max, SCALE);
    QUEUES[far].changed.store(false, Ordering::Relaxed);
    let unused = {
        USED.store(false, Ordering::SeqCst);
        perf_request(me, 777)
    };
    if before != (0, 1024, true) || still != before {
        return TestResult::Fail("a task was counted before clamps were used");
    }
    if awake != (300, 600, false) || (min, max) != (300, 600) || again != awake {
        return TestResult::Fail("a wake did not count the task's clamps");
    }
    // 600/1024 and 300/1024 of a CPU, rounded up.
    if (capped, boosted) != (586, 293) {
        return TestResult::Fail("the governor is not told of the clamps");
    }
    if asleep != (0, 600, true) || gone != asleep {
        return TestResult::Fail("a task that sleeps or is gone is counted");
    }
    if unused != 777 {
        return TestResult::Fail("without clamps the governor's own value changed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/uclamp",
    smoke_uclamp_wake_and_sleep_reach_the_cpu
);
