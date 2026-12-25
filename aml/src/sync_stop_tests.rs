// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A system sleep parks no CPU under a task that evaluates AML
//! ([`stop_evaluations`]).

use core::sync::atomic::{AtomicU64, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::Value;

/// Rounds of the boot CPU's executor a spawned task gets.
const ROUNDS: usize = 64;
/// `One`.
const ONE: &[u8] = &[0x01];

static RESULT: AtomicU64 = AtomicU64::new(0);

fn evaluates() -> bool {
    crate::eval::decode_value(ONE) == Ok(Value::Integer(1))
}

fn spawn_evaluation() {
    RESULT.store(0, Ordering::Release);
    narf_scheduler::spawn_stackful(async {
        // The harness masks interrupts; a kernel task runs with them on.
        // SAFETY: a task on its own stack holding no lock. The switch back to
        // the harness restores the harness's own mask.
        unsafe { narf_arch::enable_interrupts() };
        RESULT.store(if evaluates() { 1 } else { 2 }, Ordering::Release);
    });
}

/// Poll this CPU's tasks until the evaluation is done; what it said.
fn result_after_polling() -> u64 {
    for _ in 0..ROUNDS {
        if RESULT.load(Ordering::Acquire) != 0 {
            break;
        }
        narf_scheduler::poll_one_round();
    }
    RESULT.load(Ordering::Acquire)
}

fn a_sleeping_system_waits_for_running_methods() -> TestResult {
    if narf_lib::percpu::current_cpu() != narf_scheduler::affinity::CpuId::BOOT.0 as usize
        || narf_scheduler::current_task_id() != narf_scheduler::TaskId::NONE
    {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    if !EVALUATIONS.lock().running.is_empty() {
        return TestResult::Skip("a task of the booted system evaluates AML");
    }
    // A method that does not end in time: the sleep is given up, and nothing
    // stays closed.
    let running = evaluation_scope_for_owner(ExecutionOwner::Task(u64::MAX - 20));
    let busy = stop_evaluations(2);
    let open_again = EVALUATIONS.lock().closed.is_none() && evaluates();
    drop(running);

    // With nothing running it goes through. The task that sleeps the system
    // evaluates `_PTS`; another one waits.
    let stopped = stop_evaluations(1_000);
    let twice = stop_evaluations(1);
    let own = evaluates();
    spawn_evaluation();
    let held = result_after_polling() == 0;
    // Once the other CPUs are parked, the tasks of this one may.
    cpus_are_parked();
    let on_this_cpu = result_after_polling() == 1;
    allow_evaluations();

    let stopped_again = stop_evaluations(1_000);
    spawn_evaluation();
    let held_again = result_after_polling() == 0;
    allow_evaluations();
    let after = result_after_polling() == 1;
    allow_evaluations();

    if busy != Err(AmlError::ExecutionLimit) || !open_again {
        return TestResult::Fail("a method that does not end must abort the sleep and no more");
    }
    if stopped.is_err() || stopped_again.is_err() || twice.is_ok() {
        return TestResult::Fail("evaluations could not be stopped, or were stopped twice");
    }
    if !own {
        return TestResult::Fail("the task that sleeps the system could not evaluate AML");
    }
    if !held || !held_again {
        return TestResult::Fail("a method began while the other CPUs were about to be parked");
    }
    if !on_this_cpu || !after {
        return TestResult::Fail("a waiting evaluation was not let on");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", a_sleeping_system_waits_for_running_methods);

/// A method that runs when the system wants to sleep goes on to its end, with
/// all that it calls, and its end lets the sleep go on.
fn a_running_method_goes_on_while_the_system_waits() -> TestResult {
    if !EVALUATIONS.lock().running.is_empty() {
        return TestResult::Skip("a task of the booted system evaluates AML");
    }
    let method = ExecutionOwner::Task(u64::MAX - 21);
    let sleeper = ExecutionOwner::Task(u64::MAX - 22);
    let other = ExecutionOwner::Task(u64::MAX - 23);
    let running = evaluation_scope_for_owner(method);
    let here = narf_lib::percpu::current_cpu();
    let close = |cpu, draining| {
        EVALUATIONS.lock().closed = Some(Closed {
            owner: sleeper,
            cpu,
            draining,
        });
    };
    let may = |owner, synchronous| try_begin_evaluation(owner, synchronous).is_some();

    close(here, true);
    let draining = [
        may(method, false),
        may(sleeper, false),
        may(other, true),
        may(other, false),
    ];
    close(here + 1, true);
    let elsewhere = [may(other, true), may(other, false)];
    close(here + 1, false);
    let parked = [may(other, true), may(other, false)];
    let seen = CHANGES.load(Ordering::Acquire);
    drop(running);
    let told = CHANGES.load(Ordering::Acquire) != seen;
    allow_evaluations();

    if draining != [true, true, true, false] {
        return TestResult::Fail("the wrong tasks could evaluate while the running ones ended");
    }
    if elsewhere != [false; 2] || parked != [false; 2] {
        return TestResult::Fail("a task on a CPU that is to be parked began a method");
    }
    if !told {
        return TestResult::Fail("the end of a method did not wake the task that waits for it");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", a_running_method_goes_on_while_the_system_waits);
