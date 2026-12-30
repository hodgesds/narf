// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for the per-CPU / per-task CPU-time accounting
//! (`scheduler/cputime`).
//!
//! These drive the accounting's real transition points — the dispatch
//! bracket `poll_with_domain` uses, the trap-boundary user entry/exit the
//! frame hooks call, the idle bracket, the hard-IRQ guard and the softirq
//! scope — on the CPU the test runs on, and check both the CPU's columns and
//! the charged task. Ring-3 coverage (a real user busy loop and a real
//! syscall loop through the SYSCALL/IRET hooks) lives in
//! `verification/cputime`.

use core::fmt::Write as _;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::cputime::{self, CpuTimes, TaskCputime};

const MS: u64 = 1_000_000;

fn spin_ns(ns: u64) {
    let end = narf_time::monotonic_ns() + ns;
    while narf_time::monotonic_ns() < end {
        core::hint::spin_loop();
    }
}

/// Run `body` with interrupts masked on one CPU, returning that CPU's
/// columns before and after, and the wall time the body took.
fn on_this_cpu(body: impl FnOnce()) -> (CpuTimes, CpuTimes, u64) {
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let before = cputime::cpu_times(cpu);
        let t0 = narf_time::monotonic_ns();
        body();
        let wall = narf_time::monotonic_ns() - t0;
        (before, cputime::cpu_times(cpu), wall)
    })
}

/// `body` runs as task `task`'s dispatch, as the executor brackets a poll.
fn dispatched(task: &TaskCputime, softirq: bool, body: impl FnOnce()) {
    let dispatcher = cputime::dispatch_enter(task, softirq);
    body();
    cputime::dispatch_exit(dispatcher);
}

/// The result of `check`, which measures time. The host may stop this virtual CPU at any
/// point for longer than the slack, and that time is in the column of the moment. So a
/// failed `check` runs again, a few times: time that is charged wrongly is so each time.
fn undisturbed(check: fn() -> TestResult) -> TestResult {
    const TRIES: usize = 5;
    for _ in 1..TRIES {
        if let TestResult::Pass = check() {
            return TestResult::Pass;
        }
    }
    check()
}

/// `value` is `expected` within `slack_ns` either way.
fn near(value: u64, expected: u64, slack_ns: u64) -> bool {
    value + slack_ns >= expected && value <= expected + slack_ns
}

fn kernel_work_is_system_time() -> TestResult {
    let task = TaskCputime::new();
    let (before, after, wall) = on_this_cpu(|| dispatched(&task, false, || spin_ns(5 * MS)));
    let t = task.sample();
    if t.utime_ns != 0 {
        return TestResult::Fail("kernel work was charged as user time");
    }
    if !near(t.stime_ns, wall, MS) {
        return TestResult::Fail("a task's kernel work was not charged to its stime");
    }
    if after.system.saturating_sub(before.system) + MS < t.stime_ns {
        return TestResult::Fail("a task's stime is missing from the CPU's system column");
    }
    if after.user != before.user {
        return TestResult::Fail("kernel work moved the CPU's user column");
    }
    TestResult::Pass
}
fn smoke_cputime_kernel_work_is_system_time() -> TestResult {
    undisturbed(kernel_work_is_system_time)
}
kernel_test_in!(
    "scheduler/cputime",
    smoke_cputime_kernel_work_is_system_time
);

fn user_spans_and_nice() -> TestResult {
    let task = TaskCputime::new();
    let user_span = |task: &TaskCputime| {
        dispatched(task, false, || {
            // What the trap hooks do around a user-mode run.
            // SAFETY: `on_this_cpu` masks interrupts.
            unsafe { cputime::user_enter_irqs_off() };
            spin_ns(5 * MS);
            // SAFETY: as above.
            unsafe { cputime::user_exit_irqs_off() };
        })
    };
    let (before, after, wall) = on_this_cpu(|| user_span(&task));
    let t = task.sample();
    if !near(t.utime_ns, wall, MS) || t.stime_ns > MS {
        return TestResult::Fail("a user-mode span was not charged to utime");
    }
    if after.user.saturating_sub(before.user) + MS < t.utime_ns || after.nice != before.nice {
        return TestResult::Fail("user time is missing from the CPU's user column");
    }
    if after.system.saturating_sub(before.system) > MS {
        return TestResult::Fail("a user-mode span leaked into system time");
    }
    // `account_user_time`: a task with positive nice is the nice column.
    task.set_nice(5);
    let (before, after, _) = on_this_cpu(|| user_span(&task));
    if after.nice.saturating_sub(before.nice) + MS < 5 * MS
        || after.user.saturating_sub(before.user) > MS
    {
        return TestResult::Fail("a positive-nice task's user time is not in the nice column");
    }
    if task.sample().utime_ns < t.utime_ns + 4 * MS {
        return TestResult::Fail("a niced task lost its own utime");
    }
    TestResult::Pass
}
fn smoke_cputime_user_spans_and_nice() -> TestResult {
    undisturbed(user_spans_and_nice)
}
kernel_test_in!("scheduler/cputime", smoke_cputime_user_spans_and_nice);

fn idle_charges_no_task() -> TestResult {
    let task = TaskCputime::new();
    let idle_span = || {
        dispatched(&task, false, || {
            let idle = cputime::idle_enter();
            spin_ns(5 * MS);
            cputime::idle_exit(idle);
        })
    };
    let (before, after, _) = on_this_cpu(idle_span);
    if task.sample().total_ns() > MS {
        return TestResult::Fail("idle time was charged to the task that waited");
    }
    if after.idle.saturating_sub(before.idle) + MS < 5 * MS
        || after.system.saturating_sub(before.system) > MS
    {
        return TestResult::Fail("a halted span is missing from the idle column");
    }
    // `get_cpu_iowait_time_us`: idle while a task waits for I/O is iowait.
    let mut wait = narf_lib::kstat::IoWait::new();
    wait.block();
    let (before, after, _) = on_this_cpu(idle_span);
    wait.wake();
    if after.iowait.saturating_sub(before.iowait) + MS < 5 * MS
        || after.idle.saturating_sub(before.idle) > MS
    {
        return TestResult::Fail("idle with a blocked I/O waiter is not iowait");
    }
    TestResult::Pass
}
fn smoke_cputime_idle_charges_no_task() -> TestResult {
    undisturbed(idle_charges_no_task)
}
kernel_test_in!("scheduler/cputime", smoke_cputime_idle_charges_no_task);

fn hard_irq_time_is_irq_not_task() -> TestResult {
    let task = TaskCputime::new();
    let mut during = (0u64, 0u64);
    let (before, after, wall) = on_this_cpu(|| {
        dispatched(&task, false, || {
            let irq = crate::interrupt_account_enter(crate::InterruptKind::HardIrq);
            spin_ns(5 * MS);
            // A remote reader inside the handler already sees interrupt time.
            during = (
                task.sample().stime_ns,
                cputime::cpu_times(narf_lib::percpu::current_cpu()).irq,
            );
            drop(irq);
        })
    });
    let stime = task.sample().stime_ns;
    if stime > MS || during.0 > MS {
        return TestResult::Fail("hard-IRQ time was charged to the interrupted task");
    }
    if after.irq.saturating_sub(before.irq) + MS < wall
        || during.1.saturating_sub(before.irq) + MS < 5 * MS
    {
        return TestResult::Fail("hard-IRQ time is missing from the irq column");
    }
    if after.system.saturating_sub(before.system) > MS {
        return TestResult::Fail("hard-IRQ time leaked into system time");
    }
    TestResult::Pass
}
fn smoke_cputime_hard_irq_time_is_irq_not_task() -> TestResult {
    undisturbed(hard_irq_time_is_irq_not_task)
}
kernel_test_in!(
    "scheduler/cputime",
    smoke_cputime_hard_irq_time_is_irq_not_task
);

fn softirq_scope_and_softirq_tasks() -> TestResult {
    use narf_lib::kstat::{softirq_count, softirq_enter, vector};
    let cpu = narf_lib::percpu::current_cpu();
    let task = TaskCputime::new();
    let timers = softirq_count(cpu, vector::TIMER);
    let (before, after, _) = on_this_cpu(|| {
        dispatched(&task, false, || {
            let softirq = softirq_enter(vector::TIMER);
            spin_ns(3 * MS);
            drop(softirq);
        })
    });
    if softirq_count(cpu, vector::TIMER) != timers + 1 {
        return TestResult::Fail("a softirq handler run was not counted");
    }
    if task.sample().total_ns() > MS {
        return TestResult::Fail("softirq work was charged to the task it interrupted");
    }
    if after.softirq.saturating_sub(before.softirq) + MS < 3 * MS
        || after.system.saturating_sub(before.system) > MS
    {
        return TestResult::Fail("softirq handler time is missing from the softirq column");
    }
    // A NAPI-style poller (`WorkKind::SoftIrq`) is NET_RX, charged to itself
    // as ksoftirqd is.
    let poller = TaskCputime::new();
    let net_rx = softirq_count(cpu, vector::NET_RX);
    let (before, after, _) = on_this_cpu(|| dispatched(&poller, true, || spin_ns(3 * MS)));
    if softirq_count(cpu, vector::NET_RX) != net_rx + 1
        || poller.sample().stime_ns + MS < 3 * MS
        || after.softirq.saturating_sub(before.softirq) + MS < 3 * MS
    {
        return TestResult::Fail("a softirq-kind task is not NET_RX softirq time");
    }
    TestResult::Pass
}
fn smoke_cputime_softirq_scope_and_softirq_tasks() -> TestResult {
    undisturbed(softirq_scope_and_softirq_tasks)
}
kernel_test_in!(
    "scheduler/cputime",
    smoke_cputime_softirq_scope_and_softirq_tasks
);

/// A stackful continuation preempted inside an idle bracket takes the idle
/// context with it: the executor that runs meanwhile is system time.
fn switched_out_continuation_keeps_its_context() -> TestResult {
    let task = TaskCputime::new();
    let mut idle_left = 0u64;
    let mut system_left = 0u64;
    let (before, after, _) = on_this_cpu(|| {
        dispatched(&task, false, || {
            // poll_to_yield: switch into the continuation.
            let executor = cputime::context_swap(cputime::FRESH_CONTEXT, &task);
            let idle = cputime::idle_enter();
            spin_ns(2 * MS);
            // Preempted inside the bracket: switch back to the executor.
            let saved = cputime::context_restore(executor);
            let mid = cputime::cpu_times(narf_lib::percpu::current_cpu());
            spin_ns(3 * MS);
            let resumed = cputime::cpu_times(narf_lib::percpu::current_cpu());
            idle_left = resumed.idle.saturating_sub(mid.idle);
            system_left = resumed.system.saturating_sub(mid.system);
            // Resumed later: the bracket is still open.
            let executor = cputime::context_swap(saved, &task);
            spin_ns(2 * MS);
            cputime::idle_exit(idle);
            cputime::context_restore(executor);
        })
    });
    if idle_left > MS || system_left + MS < 3 * MS {
        return TestResult::Fail("a switched-out idle bracket kept the CPU idle");
    }
    if after.idle.saturating_sub(before.idle) + MS < 4 * MS {
        return TestResult::Fail("the continuation's idle bracket lost its own time");
    }
    TestResult::Pass
}
fn smoke_cputime_switched_out_continuation_keeps_its_context() -> TestResult {
    undisturbed(switched_out_continuation_keeps_its_context)
}
kernel_test_in!(
    "scheduler/cputime",
    smoke_cputime_switched_out_continuation_keeps_its_context
);

/// Every span lands in exactly one column, so a CPU's total tracks wall
/// time across a mix of contexts.
fn columns_track_elapsed() -> TestResult {
    let task = TaskCputime::new();
    let (before, after, wall) = on_this_cpu(|| {
        dispatched(&task, false, || {
            spin_ns(2 * MS);
            // SAFETY: masked by `on_this_cpu`.
            unsafe { cputime::user_enter_irqs_off() };
            spin_ns(2 * MS);
            // SAFETY: as above.
            unsafe { cputime::user_exit_irqs_off() };
            let idle = cputime::idle_enter();
            spin_ns(2 * MS);
            cputime::idle_exit(idle);
            let irq = crate::interrupt_account_enter(crate::InterruptKind::HardIrq);
            spin_ns(2 * MS);
            drop(irq);
        })
    });
    let accounted = after.total().saturating_sub(before.total());
    if !near(accounted, wall, wall / 20 + MS / 2) {
        return TestResult::Fail("a CPU's columns do not sum to the elapsed time");
    }
    TestResult::Pass
}
fn smoke_cputime_columns_track_elapsed() -> TestResult {
    undisturbed(columns_track_elapsed)
}
kernel_test_in!("scheduler/cputime", smoke_cputime_columns_track_elapsed);

fn smoke_cputime_context_switches_count_task_changes() -> TestResult {
    let a = TaskCputime::new();
    let b = TaskCputime::new();
    let mut switches = (0, 0);
    on_this_cpu(|| {
        let cpu = narf_lib::percpu::current_cpu();
        dispatched(&b, false, || {
            let start = cputime::cpu_context_switches(cpu);
            // b → a → b: two switches (`__schedule` counts `prev != next`).
            let back = cputime::context_swap(cputime::FRESH_CONTEXT, &a);
            cputime::context_restore(back);
            // Resuming the task that is already running is not a switch.
            let same = cputime::context_swap(cputime::FRESH_CONTEXT, &b);
            cputime::context_restore(same);
            switches.0 = cputime::cpu_context_switches(cpu) - start;
            // b → idle → b: two more.
            let idle = cputime::idle_enter();
            cputime::idle_exit(idle);
            switches.1 = cputime::cpu_context_switches(cpu) - start;
        });
    });
    if switches != (2, 4) {
        return TestResult::Fail("ctxt does not count each change of running task");
    }
    if cputime::nr_context_switches() < switches.1 {
        return TestResult::Fail("the system ctxt total misses a CPU's switches");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cputime",
    smoke_cputime_context_switches_count_task_changes
);

/// The cost of one user↔kernel transition: the TSC read plus this CPU's
/// stores, interrupts masked. Reported, not gated: under QEMU the number is
/// the emulator's, not the hardware's. 31 batches of 4096 pairs; the median
/// batch is printed alongside the fastest and the 95th percentile.
fn smoke_cputime_transition_cost() -> TestResult {
    const BATCHES: usize = 31;
    const PAIRS: u64 = 4096;
    let task = TaskCputime::new();
    let mut per_transition = [0u64; BATCHES];
    on_this_cpu(|| {
        dispatched(&task, false, || {
            for slot in per_transition.iter_mut() {
                let t0 = narf_time::now_cycles();
                for _ in 0..PAIRS {
                    // SAFETY: masked by `on_this_cpu`.
                    unsafe {
                        cputime::user_enter_irqs_off();
                        cputime::user_exit_irqs_off();
                    }
                }
                *slot = (narf_time::now_cycles() - t0) / (2 * PAIRS);
            }
        })
    });
    per_transition.sort_unstable();
    let _ = writeln!(
        narf_console::Writer,
        "cputime: transition cost cycles min={} median={} p95={} ({} batches x {} pairs)",
        per_transition[0],
        per_transition[BATCHES / 2],
        per_transition[BATCHES * 95 / 100],
        BATCHES,
        PAIRS,
    );
    if task.sample().utime_ns == 0 {
        return TestResult::Fail("timed transitions charged nothing");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cputime", smoke_cputime_transition_cost);

/// The dispatch counter starts at 0 and counts each slice start exactly
/// once (Linux `sched_info.pcount`, `/proc/<pid>/schedstat`'s third field).
/// Regression test for #2400: the counter is what a live thread's pcount
/// reports, and it used to stay 0 forever.
fn smoke_cputime_dispatches_count() -> TestResult {
    let task = TaskCputime::new();
    if task.dispatches() != 0 {
        return TestResult::Fail("a fresh task reports dispatches before running");
    }
    let now = narf_time::now_cycles();
    for at in [1, 2, now] {
        task.note_dispatch(at);
    }
    if task.dispatches() != 3 {
        return TestResult::Fail("note_dispatch did not count each dispatch");
    }
    if task.exec_start_ns() != narf_time::cycles_to_ns(now) {
        return TestResult::Fail("exec_start is the time of the last dispatch");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cputime", smoke_cputime_dispatches_count);

/// `__schedule`: a task that sleeps counts a voluntary switch. One that could
/// have gone on counts an involuntary one, unless it was picked again.
fn smoke_cputime_switches_by_kind() -> TestResult {
    let (task, other) = (TaskCputime::new(), TaskCputime::new());
    // The executor runs between two tasks and is none itself.
    let run = |next: &TaskCputime| cputime::dispatch_exit(cputime::dispatch_enter(next, false));
    let seen = narf_lib::sync::without_interrupts(|| {
        let executor = cputime::context_restore(cputime::FRESH_CONTEXT);
        let mut seen = [(0, 0); 5];
        run(&task);
        seen[0] = task.switches();
        task.note_depart(false, narf_time::now_cycles());
        seen[1] = task.switches();
        run(&other);
        run(&task);
        seen[2] = task.switches();
        task.note_depart(true, narf_time::now_cycles());
        run(&task);
        seen[3] = task.switches();
        task.note_depart(true, narf_time::now_cycles());
        run(&other);
        run(&task);
        seen[4] = task.switches();
        cputime::context_restore(executor);
        seen
    });
    match seen {
        [(0, 0), (1, 0), (1, 0), (1, 0), (1, 1)] => TestResult::Pass,
        [_, (0, _), ..] => TestResult::Fail("going to sleep is a voluntary switch"),
        [_, _, _, (_, 1), _] => TestResult::Fail("a task picked again was not switched out"),
        _ => TestResult::Fail("losing the CPU while runnable is an involuntary switch"),
    }
}
kernel_test_in!("scheduler/cputime", smoke_cputime_switches_by_kind);

/// Speculative Store Bypass follows the task whose identity the CPU has
/// installed, through every way a task comes to run: executor dispatch, a
/// stackful switch (the shape of a direct handoff and its return), and the
/// restore after a nested poll. Words that name no task, and the user/kernel
/// boundary, leave it alone. On a CPU that booted into per-task SSBD the
/// check reads the CPU's SSBD register itself (`SPEC_CTRL`, or the AMD
/// form the system has); elsewhere it reads the per-CPU mirror the switch
/// compares against.
#[cfg(target_arch = "x86_64")]
fn smoke_ssbd_follows_the_running_task() -> TestResult {
    use narf_arch::x86_64::amd_ssbd::thread_ssbd;
    use narf_arch::x86_64::spec_ctrl::task_ssbd;

    let opted = TaskCputime::new();
    opted.set_ssbd(true);
    let also_opted = TaskCputime::new();
    also_opted.set_ssbd(true);
    let default = TaskCputime::new();
    if !opted.ssbd() || default.ssbd() {
        return TestResult::Fail("a task's SSBD request did not read back");
    }

    let outcome = narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let armed = narf_arch::speculation::x86_controls(cpu).is_some_and(|c| c.ssbd_switch);
        let cpu_has = |want: bool| {
            task_ssbd(cpu) == want
                // SAFETY: CPL0 on `cpu`; an armed CPU has the register.
                && (!armed || unsafe { thread_ssbd(cpu) } == Some(want))
        };
        // The default task is outermost, so the CPU is left without SSBD.
        let outer = cputime::dispatch_enter(&default, false);
        let result = (|| {
            if !cpu_has(false) {
                return Err("a default task was dispatched with SSBD set");
            }
            let dispatch = cputime::dispatch_enter(&opted, false);
            if !cpu_has(true) {
                return Err("dispatching an opted-in task did not set SSBD");
            }
            // The user/kernel boundary keeps the task, and so its SSBD.
            // SAFETY: interrupts are masked.
            unsafe { cputime::user_enter_irqs_off() };
            let in_user = cpu_has(true);
            // SAFETY: as above.
            unsafe { cputime::user_exit_irqs_off() };
            if !in_user || !cpu_has(true) {
                return Err("an opted-in task lost SSBD across the user/kernel boundary");
            }
            // Idle names no task: nothing is written on the way in or out.
            let idle = cputime::idle_enter();
            let while_idle = cpu_has(true);
            cputime::idle_exit(idle);
            if !while_idle || !cpu_has(true) {
                return Err("an idle bracket changed the task's SSBD");
            }
            // A stackful switch to a default task and back, as a direct
            // handoff and its return make it.
            let saved = cputime::context_swap(cputime::FRESH_CONTEXT, &default);
            if !cpu_has(false) {
                return Err("switching to a default task left SSBD set");
            }
            let _ = cputime::context_swap(saved, core::ptr::null());
            if !cpu_has(true) {
                return Err("switching back to an opted-in task did not set SSBD");
            }
            // A nested poll of another opted-in task, and its return.
            let nested = cputime::dispatch_enter(&also_opted, false);
            let in_nested = cpu_has(true);
            cputime::dispatch_exit(nested);
            if !in_nested || !cpu_has(true) {
                return Err("SSBD dropped between two opted-in tasks");
            }
            cputime::dispatch_exit(dispatch);
            if !cpu_has(false) {
                return Err("returning to a default task left SSBD set");
            }
            // prctl on the running task applies at once.
            default.set_ssbd(true);
            cputime::refresh_ssbd();
            let set = cpu_has(true);
            default.set_ssbd(false);
            cputime::refresh_ssbd();
            if !set || !cpu_has(false) {
                return Err("a task's change to its own SSBD was not applied at once");
            }
            // A change made to another task waits for its next switch-in.
            opted.set_ssbd(false);
            also_opted.set_ssbd(false);
            let other = cputime::dispatch_enter(&opted, false);
            let cleared = cpu_has(false);
            also_opted.set_ssbd(true);
            let untouched = cpu_has(false);
            cputime::dispatch_exit(other);
            let nested = cputime::dispatch_enter(&also_opted, false);
            let applied = cpu_has(true);
            cputime::dispatch_exit(nested);
            if !cleared || !untouched || !applied || !cpu_has(false) {
                return Err("another task's SSBD change did not apply at its switch-in");
            }
            Ok(())
        })();
        cputime::dispatch_exit(outer);
        result
    });
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("scheduler/speculation", smoke_ssbd_follows_the_running_task);

/// `init_entity_runnable_average`: a kernel task is new like any other one, and
/// counts as a heavy task until it is known better. It used to count as nothing.
fn smoke_cputime_kernel_task_starts_heavy() -> TestResult {
    let id = crate::alloc_task_id();
    let cell = crate::new_wake_cell(id, 0, false);
    let load = cell.cputime.as_deref().map(TaskCputime::contribution);
    match load {
        Some((1024, _)) => TestResult::Pass,
        _ => TestResult::Fail("a new kernel task does not have the load of a new task"),
    }
}
kernel_test_in!("scheduler/cputime", smoke_cputime_kernel_task_starts_heavy);

/// A kernel task with a realtime reservation is no fair task: it adds nothing to
/// the load that fair tasks are placed by.
fn smoke_cputime_realtime_kernel_task_is_not_fair() -> TestResult {
    use narf_capabilities::{Cap, Spend};
    crate::__reset_queues_for_test();
    let authority: Cap<crate::CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let me = narf_lib::percpu::current_cpu();
    let deadline = narf_time::now_cycles().saturating_add(10_000_000);
    let spec = crate::TaskSpec {
        affinity: crate::Affinity::pinned(crate::CpuId(me as u32)),
        ..crate::TaskSpec::realtime_periodic(1, 1_000, deadline)
    };
    let Ok(id) = crate::spawn_realtime(async {}, spec, &authority) else {
        crate::__reset_queues_for_test();
        return TestResult::Fail("realtime task admission failed");
    };
    let load = crate::READY[me].lock().as_ref().and_then(|queue| {
        let slot = queue.iter().find(|slot| slot.id == id)?;
        Some(slot.awake.cputime.as_deref()?.contribution().0)
    });
    crate::__reset_queues_for_test();
    match load {
        Some(0) => TestResult::Pass,
        Some(_) => TestResult::Fail("a realtime kernel task counts as a fair one"),
        None => TestResult::Fail("the realtime task is not in this CPU's queue"),
    }
}
kernel_test_in!(
    "scheduler/cputime",
    smoke_cputime_realtime_kernel_task_is_not_fair
);
