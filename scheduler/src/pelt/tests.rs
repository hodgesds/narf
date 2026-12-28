// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of the load averages against what Linux computes (kernel/sched/pelt.c,
//! kernel/sched/pelt.h and kernel/sched/fair.c).

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const MS: u64 = 1_000_000;

/// Linux's own `___update_load_sum`, compiled on a host, gave these sums for
/// the same states and times, and for 200,000 random ones.
fn smoke_pelt_sums_match_linux() -> TestResult {
    let sums = |load: &Load| {
        (
            load.load_sum,
            load.runnable_sum,
            load.util_sum,
            load.position.period_contrib,
            load.position.rest_ns,
        )
    };
    let mut load = Load::of_new_task(&QueueLoad::default(), 1024, CAPACITY);
    if (load.load(1024), load.util(), load.runnable()) != (1024, 512, 512) {
        return TestResult::Fail("a new task has its full load, and half of an idle CPU");
    }
    load.advance(100 * MS, Doing::Run);
    load.estimate_util();
    if sums(&load) != (47093, 45_168_447, 45_168_447, 376, 256) || load.util_estimate() != 959 {
        return TestResult::Fail("the sums after a run are not Linux's");
    }
    // 32 periods.
    load.advance(32 * 1024 * 1024, Doing::Sleep);
    if sums(&load) != (23545, 22_584_222, 22_584_222, 376, 256) || load.util() != 479 {
        return TestResult::Fail("32 periods of sleep do not halve the sums");
    }
    load.advance(10 * MS, Doing::Wait);
    if sums(&load) != (28265, 27_688_437, 18_584_053, 925, 896) {
        return TestResult::Fail("a task that waits for a CPU is runnable, and uses none");
    }
    load.advance(5 * MS, Doing::Run);
    load.estimate_util();
    if sums(&load) != (30016, 29_611_016, 21_441_156, 688, 704) {
        return TestResult::Fail("the sums after a wait and a run are not Linux's");
    }
    if load.util_estimate() != 959 {
        return TestResult::Fail("a task that had to wait for its CPU has its estimate lowered");
    }
    load.advance(1 << 40, Doing::Sleep);
    if (load.load_sum, load.runnable_sum, load.util_sum) != (0, 0, 0) {
        return TestResult::Fail("something is left after a long sleep");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_sums_match_linux);

/// The tracker adds the run, the sleep and the wait when the task comes back,
/// and shows a reader the same before that.
fn smoke_pelt_tracks_a_task() -> TestResult {
    let at = narf_time::ns_to_cycles;
    let near = |value: u32, expected: u32| value.abs_diff(expected) <= 1;
    let queues = [Queue::new()];
    let task = Tracker::new();
    task.start(&queues[0]);
    let arrive = |now: u64, ran_ns: u64, fair: bool| {
        task.arrive(now, ran_ns, fair.then_some(1024), &queues, 0);
    };
    let read = |ran_ns: u64, fair: bool| task.read(ran_ns, fair, &queues);
    let depart = |runnable: bool, now: u64| task.depart(runnable, now, &queues[0]);
    // It waits for 1 ms, and then runs for 100 ms, which an interrupt divides.
    let start = task.left_at.load(Ordering::Relaxed);
    if task.left_runnable() {
        return TestResult::Fail("a new task has not left a CPU");
    }
    arrive(start + at(MS), 0, true);
    let mut expected = Load::of_new_task(&QueueLoad::default(), 1024, CAPACITY);
    expected.advance(MS, Doing::Wait);
    expected.advance(60 * MS, Doing::Run);
    let running = read(60 * MS, true);
    if !near(running.util(), expected.util()) || !near(running.runnable(), expected.runnable()) {
        return TestResult::Fail("a reader misses the run that is still on");
    }
    arrive(start + at(80 * MS), 60 * MS, true);
    expected.advance(40 * MS, Doing::Run);
    expected.estimate_util();
    let left = start + at(105 * MS);
    depart(false, left);
    let asleep = read(100 * MS, true);
    if !near(asleep.util(), expected.util())
        || !near(asleep.util_estimate(), expected.util_estimate())
        || asleep.updated_ns.abs_diff(narf_time::cycles_to_ns(left)) > 1024
    {
        return TestResult::Fail("a sleeping task does not have the load it went to sleep with");
    }
    // It sleeps for 40 ms, of which the last 10 are a wait for a CPU.
    task.note_wait(at(10 * MS));
    arrive(left + at(40 * MS), 100 * MS, true);
    expected.advance(30 * MS, Doing::Sleep);
    expected.advance(10 * MS, Doing::Wait);
    let back = read(100 * MS, true);
    if !near(back.util(), expected.util()) || !near(back.runnable(), expected.runnable()) {
        return TestResult::Fail("the sleep and the wait are not told apart");
    }
    // A real-time task keeps what it had.
    depart(true, left + at(50 * MS));
    if !task.left_runnable() {
        return TestResult::Fail("the task left its CPU runnable");
    }
    arrive(left + at(900 * MS), 110 * MS, false);
    let frozen = read(500 * MS, false);
    if (frozen.load_sum, frozen.util_sum) != (back.load_sum, back.util_sum) {
        return TestResult::Fail("the load of a real-time task moved");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_tracks_a_task);

/// `post_init_entity_util_avg`: a new task gets its share of what the others in
/// the queue use, and at most half of what they leave.
fn smoke_pelt_new_task_takes_after_its_queue() -> TestResult {
    let mut queue = QueueLoad::default();
    // One task that has run a third of the time, and one that only waited.
    for _ in 0..500 {
        queue.advance(MS, Busy::Fair(1024));
        queue.advance(2 * MS, Busy::Idle);
    }
    let (util, load) = (queue.util(), queue.load());
    if !(300..=380).contains(&util) || util.abs_diff(load) > 1 {
        return TestResult::Fail("a third of a CPU is about 341");
    }
    let started = |queue: &QueueLoad, weight: u32| {
        let task = Load::of_new_task(queue, weight, CAPACITY);
        (u64::from(task.util()), u64::from(task.runnable()))
    };
    let spare = (1024 - util) / 2;
    if started(&queue, 1024) != (spare, spare) {
        return TestResult::Fail("a new task uses at most half of what is left");
    }
    let share = util * 335 / (load + 1);
    if share >= spare || started(&queue, 335) != (share, share) {
        return TestResult::Fail("a task of less weight starts with less");
    }
    queue.add(0, 0, 3 * 1024);
    let share = util * 1024 / (queue.load() + 1);
    if started(&queue, 1024) != (share, share) || share >= spare {
        return TestResult::Fail("what the queue uses is divided among all that want it");
    }
    queue.advance(500 * MS, Busy::Fair(1024));
    queue.add(100, 0, 0);
    if started(&queue, 1024) != (0, 0) {
        return TestResult::Fail("a CPU that is all used has nothing for a new task");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_new_task_takes_after_its_queue);

/// Tasks add up to the averages of the CPU that they are on, and take theirs
/// along to another one.
fn smoke_pelt_queue_follows_its_tasks() -> TestResult {
    let at = narf_time::ns_to_cycles;
    let near = |value: u64, expected: u64| value.abs_diff(expected) <= 12;
    let queues = [Queue::new(), Queue::new()];
    let task = Tracker::new();
    task.start(&queues[0]);
    let start = task.left_at.load(Ordering::Relaxed);
    let (weight, heavier) = (1024, nice_weight(-5));
    let tick = |cpu: usize, ms: u64| queues[cpu].tick(start + at(ms * MS), 0, None);
    queues[0].run(start, 0, Busy::Fair(weight));
    task.arrive(start, 0, Some(weight), &queues, 0);
    if queues[0].load().util() != 512 || queues[0].load().load() != 1024 {
        return TestResult::Fail("a new task is not in the averages of its CPU");
    }
    tick(0, 200);
    let used = u64::from(task.read(200 * MS, true, &queues).util());
    if used < 1000 || !near(queues[0].load().util(), used) {
        return TestResult::Fail("a CPU with one task has another average than the task");
    }
    // It goes to sleep, and the CPU idles.
    task.depart(false, start + at(200 * MS), &queues[0]);
    queues[0].run(start + at(200 * MS), 0, Busy::Idle);
    // It comes to the other CPU after that, with another nice value.
    queues[1].run(start + at(232 * MS), 0, Busy::Fair(heavier));
    task.arrive(start + at(232 * MS), 200 * MS, Some(heavier), &queues, 1);
    tick(0, 232);
    let moved = u64::from(task.read(200 * MS, true, &queues).util());
    if !near(queues[0].load().util(), 0) || !near(queues[0].load().load(), 0) {
        return TestResult::Fail("the CPU that the task left still has its averages");
    }
    let load = queues[1].load();
    if !near(load.util(), moved) || load.load() * 2 < u64::from(heavier) {
        return TestResult::Fail("the averages did not come along with the task");
    }
    // As a real-time task it is in none.
    task.depart(false, start + at(232 * MS), &queues[1]);
    task.arrive(start + at(232 * MS), 200 * MS, None, &queues, 1);
    tick(1, 232);
    if !near(queues[1].load().util(), 0) {
        return TestResult::Fail("a real-time task is in the averages of the fair ones");
    }
    task.depart(false, start + at(232 * MS), &queues[1]);
    task.arrive(start + at(232 * MS), 200 * MS, Some(weight), &queues, 1);
    task.depart(false, narf_time::now_cycles(), &queues[1]);
    task.leave(200 * MS, &queues);
    task.leave(200 * MS, &queues);
    tick(1, 232);
    if !near(queues[1].load().util(), 0) || !near(queues[1].load().load(), 0) {
        return TestResult::Fail("a task that is gone left something behind");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_queue_follows_its_tasks);

/// `update_rq_clock_pelt`: at half its frequency a CPU needs twice as long for
/// the same work, and that is no more load.
fn smoke_pelt_is_invariant_of_frequency() -> TestResult {
    let at = narf_time::ns_to_cycles;
    // A task that wants 2 ms of a fast CPU every 8 ms, on one that runs at
    // `scale`, for `rounds`.
    let run = |scale: u32, rounds: u64| {
        let queues = [Queue::new()];
        let task = Tracker::new();
        task.start(&queues[0]);
        let mut now = task.left_at.load(Ordering::Relaxed);
        let busy = 2 * MS * 1024 / u64::from(scale);
        let mut ran = 0;
        for _ in 0..rounds {
            queues[0].run(now, 0, Busy::Fair(1024));
            queues[0].tick(now, 0, Some(scale));
            task.arrive(now, ran, Some(1024), &queues, 0);
            ran += busy;
            let done = now + at(busy);
            task.depart(false, done, &queues[0]);
            queues[0].run(done, 0, Busy::Idle);
            now += at(8 * MS);
            task.note_wait(0);
        }
        (task.read(ran, true, &queues), queues[0].load())
    };
    let ((fast, fast_cpu), (slow, slow_cpu)) = (run(1024, 60), run(512, 60));
    if !(200..=360).contains(&fast.util()) {
        return TestResult::Fail("a quarter of a CPU is about 256");
    }
    if fast.util().abs_diff(slow.util()) > 20 || fast_cpu.util().abs_diff(slow_cpu.util()) > 20 {
        return TestResult::Fail("the same work is more load on a slow CPU");
    }
    // Another task's poll on top of it took half of the time, and half of what
    // the clock lost.
    let queues = [Queue::new()];
    let task = Tracker::new();
    task.start(&queues[0]);
    let start = task.left_at.load(Ordering::Relaxed);
    queues[0].run(start, 0, Busy::Fair(1024));
    queues[0].tick(start, 0, Some(512));
    task.arrive(start, 0, Some(1024), &queues, 0);
    let mut expected = task.load();
    task.depart(true, start + at(40 * MS), &queues[0]);
    expected.advance(10 * MS, Doing::Run);
    if task.read(20 * MS, true, &queues).util() != expected.util() {
        return TestResult::Fail("a task lost more time than it had");
    }
    // One that never idles has no time to make up for.
    let queue = Queue::new();
    queue.run(1, 0, Busy::Fair(1024));
    queue.tick(1, 0, Some(512));
    for ms in 1..=800 {
        queue.tick(1 + at(ms * MS), 0, Some(512));
    }
    let behind = narf_time::cycles_to_ns(queue.behind_at(1 + at(800 * MS)));
    if behind.abs_diff(400 * MS) > MS {
        return TestResult::Fail("at half the frequency half of the time counts");
    }
    queue.run(1 + at(800 * MS), 0, Busy::Idle);
    if !queue.load().is_full() || queue.behind_at(1 + at(900 * MS)) == 0 {
        return TestResult::Fail("a CPU that was fully used has no idle time to make up with");
    }
    // Interrupts are no time of a task.
    let queue = Queue::new();
    queue.run(1, 0, Busy::Fair(1024));
    queue.tick(1 + at(100 * MS), at(100 * MS), None);
    if queue.load().util() != 0 {
        return TestResult::Fail("the time of interrupts was counted");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_is_invariant_of_frequency);

/// `scale_rt_capacity` takes `avg_rt`, `avg_dl` and `avg_irq` off a CPU. They
/// are kept apart from the fair tasks, and decay while the CPU is idle.
fn smoke_pelt_tells_what_is_left_of_a_cpu() -> TestResult {
    let at = narf_time::ns_to_cycles;
    let near = |value: u64, expected: u64| value.abs_diff(expected) <= 32;
    let queue = Queue::new();
    queue.run(1, 0, Busy::Other);
    queue.tick(1 + at(500 * MS), 0, None);
    let (other, irq) = queue.pressure(1 + at(500 * MS));
    if !near(other, 1024) || irq != 0 || queue.load().util() != 0 {
        return TestResult::Fail("a realtime task is not in the CPU's pressure alone");
    }
    // 32 periods.
    let end = 500 * MS;
    queue.run(1 + at(end), 0, Busy::Idle);
    let (other, _) = queue.pressure(1 + at(end + 32 * 1024 * 1024));
    if !near(other, 512) {
        return TestResult::Fail("the pressure on an idle CPU does not decay");
    }
    // Interrupts take one quarter of each millisecond.
    let queue = Queue::new();
    for _ in 0..400 {
        queue.count_irq(at(3 * MS / 4), at(MS / 4));
    }
    let (_, irq) = queue.pressure(1);
    if !near(irq, 256) {
        return TestResult::Fail("a quarter of a CPU for interrupts is about 256");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_tells_what_is_left_of_a_cpu);

/// `arch_scale_freq_capacity`: the highest frequency where nothing measures it,
/// and no news when the hook could not tell, so that the last one stays.
fn smoke_pelt_keeps_the_last_frequency() -> TestResult {
    fn cannot_tell(_cpu: usize) -> Option<u32> {
        None
    }
    let hook = FREQUENCY_HOOK.swap(0, Ordering::AcqRel);
    let without = measured_frequency(0);
    set_frequency_hook(cannot_tell);
    let untold = measured_frequency(0);
    FREQUENCY_HOOK.store(hook, Ordering::Release);
    if without != Some(CAPACITY) {
        return TestResult::Fail("a CPU that nothing measures is not at its highest frequency");
    }
    if untold.is_some() {
        return TestResult::Fail("a hook that could not tell the frequency changed it");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_keeps_the_last_frequency);

/// `runnable_avg` of a queue, which counts the tasks that wait as well, on CPUs of
/// unequal capacity only.
fn smoke_pelt_queue_counts_what_is_runnable() -> TestResult {
    let mut queue = QueueLoad {
        runnable_sum: Some(0),
        ..QueueLoad::default()
    };
    let near = |value: u64, expected: u64| value.abs_diff(expected) <= 2;
    queue.advance(500 * MS, Busy::Fair(1024));
    if queue.runnable() != queue.util() || !near(queue.util(), 1024) {
        return TestResult::Fail("one task that runs is not runnable all the time");
    }
    queue.add(100, 700, 0);
    if !near(queue.runnable(), 1724) || !near(queue.util(), 1124) {
        return TestResult::Fail("a task that comes does not bring its averages");
    }
    // 32 periods.
    queue.advance(32 * 1024 * 1024, Busy::Idle);
    if !near(queue.runnable(), 862) {
        return TestResult::Fail("32 periods do not halve what was runnable");
    }
    queue.remove(50, 350, 0);
    if !near(queue.runnable(), 512) {
        return TestResult::Fail("a task that leaves does not take its averages along");
    }
    let mut equal = QueueLoad::default();
    equal.advance(500 * MS, Busy::Fair(1024));
    equal.add(100, 700, 0);
    if equal.runnable() != 0 {
        return TestResult::Fail("CPUs of equal capacity keep an average that nobody reads");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_queue_counts_what_is_runnable);

/// `util_est_enqueue`, `add_running_bw` and `inc_rt_tasks`: a task counts on one
/// CPU, where it is runnable, and nowhere once it sleeps.
fn smoke_pelt_counts_runnable_tasks_once() -> TestResult {
    let queues = [Queue::new(), Queue::new()];
    let tasks = [Tracker::new(), Tracker::new(), Tracker::new()];
    let asked = |cpu: usize| {
        let usage = queues[cpu].usage(narf_time::now_cycles());
        (usage.estimate, usage.deadline, usage.realtime)
    };
    tasks[0].count_on(0, Demand::Fair(300), &queues);
    tasks[1].count_on(0, Demand::Deadline(1 << 18), &queues);
    tasks[2].count_on(0, Demand::Realtime, &queues);
    // A quarter of a CPU.
    if asked(0) != (300, 256, true) || asked(1) != (0, 0, false) {
        return TestResult::Fail("a queue does not add up what its tasks ask for");
    }
    // They move, and change what they ask for.
    tasks[0].count_on(1, Demand::Fair(200), &queues);
    tasks[2].count_on(1, Demand::Fair(100), &queues);
    if asked(0) != (0, 256, false) || asked(1) != (300, 0, false) {
        return TestResult::Fail("a task that moved is not counted where it is");
    }
    if tasks[0].counted_on() != Some(1) || tasks[0].wake_load(0, &queues).counted_on != Some(1) {
        return TestResult::Fail("a task does not know where it is counted");
    }
    for task in &tasks {
        task.uncount(&queues);
        task.uncount(&queues);
    }
    if asked(0) != (0, 0, false) || asked(1) != (0, 0, false) || tasks[0].counted_on().is_some() {
        return TestResult::Fail("a task that sleeps still counts");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/pelt", smoke_pelt_counts_runnable_tasks_once);
