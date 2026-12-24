// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The EC transaction mutex: who sleeps, who keeps the CPU, and for how long.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{acquire_ec_txn_gate, acquire_within, try_acquire_ec_txn_gate};
use super::{HELD, RELEASED, WAITERS};

/// Rounds of the boot CPU's executor a spawned task gets.
const ROUNDS: usize = 64;

/// Where a test can poll the tasks it spawns: they run on the boot CPU.
fn on_boot_cpu_outside_tasks() -> bool {
    narf_lib::percpu::current_cpu() == narf_scheduler::affinity::CpuId::BOOT.0 as usize
        && narf_scheduler::current_task_id() == narf_scheduler::TaskId::NONE
}

/// Poll this CPU's tasks until `done`, for at most [`ROUNDS`] rounds.
fn poll_until(done: impl Fn() -> bool) -> bool {
    for _ in 0..ROUNDS {
        if done() {
            return true;
        }
        narf_scheduler::poll_one_round();
    }
    done()
}

/// A task with a stack of its own that finds the mutex taken sleeps: its CPU
/// goes on, and the release wakes it (`mutex_lock(&ec->mutex)`).
fn ec_gate_waiter_sleeps_until_release() -> TestResult {
    const WAITING: u32 = 0;
    const ACQUIRED: u32 = 1;
    const TIMED_OUT: u32 = 2;
    static STATE: AtomicU32 = AtomicU32::new(WAITING);

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    if HELD.swap(true, Ordering::AcqRel) {
        return TestResult::Fail("EC transaction mutex held at test start");
    }
    STATE.store(WAITING, Ordering::Release);
    narf_scheduler::spawn_stackful(async {
        // The harness masks interrupts; a kernel task runs with them on.
        // SAFETY: a task on its own stack holding no lock. The switch back to
        // the harness restores the harness's own mask.
        unsafe { narf_arch::enable_interrupts() };
        let state = match acquire_ec_txn_gate() {
            Ok(_gate) => ACQUIRED,
            Err(_) => TIMED_OUT,
        };
        STATE.store(state, Ordering::Release);
    });
    let asleep = poll_until(|| WAITERS.waiter_count() == 1);
    let state = STATE.load(Ordering::Acquire);
    HELD.store(false, Ordering::Release);
    WAITERS.wake(RELEASED);
    let finished = poll_until(|| STATE.load(Ordering::Acquire) != WAITING);
    if !asleep || state != WAITING {
        return TestResult::Fail("a waiter with its own stack did not sleep for the EC mutex");
    }
    if !finished || STATE.load(Ordering::Acquire) != ACQUIRED {
        return TestResult::Fail("the release did not hand the EC mutex to its waiter");
    }
    if WAITERS.waiter_count() != 0 || HELD.load(Ordering::Acquire) {
        return TestResult::Fail("the waiter left the EC mutex or its queue in use");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec-gate", ec_gate_waiter_sleeps_until_release);

/// A holder is neither preempted nor has another task polled on top of its
/// waits, since a waiter on its CPU may only be able to spin.
fn ec_gate_holder_keeps_its_cpu() -> TestResult {
    use narf_scheduler::{preempt_count, sleep_pumps::nested_blocked};

    let depth = preempt_count();
    let blocked = nested_blocked();
    let Some(gate) = try_acquire_ec_txn_gate() else {
        return TestResult::Fail("EC transaction mutex held at test start");
    };
    let held = (preempt_count(), nested_blocked());
    let refused = try_acquire_ec_txn_gate().is_none() && preempt_count() == held.0;
    drop(gate);
    if held != (depth + 1, true) {
        return TestResult::Fail("the EC mutex holder can lose its CPU");
    }
    if !refused {
        return TestResult::Fail("a refused attempt kept preemption disabled");
    }
    if (preempt_count(), nested_blocked()) != (depth, blocked) {
        return TestResult::Fail("the EC mutex release did not give the CPU back");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec-gate", ec_gate_holder_keeps_its_cpu);

/// A caller that cannot sleep gives up at its deadline.
fn ec_gate_wait_ends_at_its_deadline() -> TestResult {
    if HELD.swap(true, Ordering::AcqRel) {
        return TestResult::Fail("EC transaction mutex held at test start");
    }
    let refused = acquire_within(5).is_err();
    HELD.store(false, Ordering::Release);
    if !refused {
        return TestResult::Fail("a held EC mutex was acquired");
    }
    if acquire_within(5).is_err() {
        return TestResult::Fail("a free EC mutex was refused");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec-gate", ec_gate_wait_ends_at_its_deadline);

/// A plain kernel task waiting for something a task of its own CPU holds lets
/// that task run, instead of spinning until its timeout.
fn plain_waiter_runs_the_holder_on_its_cpu() -> TestResult {
    const PENDING: u32 = 0;
    const RELEASED_IN_WAIT: u32 = 1;
    const NEVER_RELEASED: u32 = 2;
    static HOLDER_DONE: AtomicU32 = AtomicU32::new(0);
    static STATE: AtomicU32 = AtomicU32::new(PENDING);

    if !on_boot_cpu_outside_tasks() {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    HOLDER_DONE.store(0, Ordering::Release);
    STATE.store(PENDING, Ordering::Release);
    narf_scheduler::spawn(async {
        // Queued behind this poll: only a nested round can run it in here.
        narf_scheduler::spawn(async { HOLDER_DONE.store(1, Ordering::Release) });
        let masked = !narf_arch::interrupts_enabled();
        // SAFETY: a plain task's poll holding no lock; masked again below.
        unsafe { narf_arch::enable_interrupts() };
        for _ in 0..ROUNDS {
            if HOLDER_DONE.load(Ordering::Acquire) != 0 {
                break;
            }
            crate::sync::contention_yield();
        }
        if masked {
            // SAFETY: restores the harness's mask.
            unsafe { narf_arch::disable_interrupts() };
        }
        let state = if HOLDER_DONE.load(Ordering::Acquire) != 0 {
            RELEASED_IN_WAIT
        } else {
            NEVER_RELEASED
        };
        STATE.store(state, Ordering::Release);
    });
    poll_until(|| STATE.load(Ordering::Acquire) != PENDING);
    match STATE.load(Ordering::Acquire) {
        RELEASED_IN_WAIT => TestResult::Pass,
        PENDING => TestResult::Fail("the waiting task never ran"),
        _ => TestResult::Fail("a plain task's wait never let its CPU's other tasks run"),
    }
}
kernel_test_in!("aml/ec-gate", plain_waiter_runs_the_holder_on_its_cpu);
