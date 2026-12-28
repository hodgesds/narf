// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{Holder, SleepMutex};
use crate::sync::ExecutionOwner;

static LOCK: SleepMutex = SleepMutex::new();
static ENTERED: AtomicU32 = AtomicU32::new(0);

fn poll_until(done: impl Fn() -> bool) -> bool {
    for _ in 0..64 {
        if done() {
            return true;
        }
        narf_scheduler::poll_one_round();
    }
    done()
}

/// A second task sleeps until the holder is done, also while the holder's
/// method sleeps; the holder may lock again.
fn a_second_holder_waits() -> TestResult {
    if narf_lib::percpu::current_cpu() != narf_scheduler::affinity::CpuId::BOOT.0 as usize
        || narf_scheduler::current_task_id() != narf_scheduler::TaskId::NONE
    {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    ENTERED.store(0, Ordering::Release);
    let (Ok(outer), Ok(inner)) = (LOCK.lock(), LOCK.lock()) else {
        return TestResult::Fail("the mutex could not be taken twice by one task");
    };
    narf_scheduler::spawn_stackful(async {
        // The harness masks interrupts; a kernel task runs with them on.
        // SAFETY: a task on its own stack holding no lock. The switch back to
        // the harness restores the harness's own mask.
        unsafe { narf_arch::enable_interrupts() };
        if LOCK.lock().is_ok() {
            ENTERED.fetch_add(1, Ordering::AcqRel);
        }
    });
    let early = poll_until(|| ENTERED.load(Ordering::Acquire) != 0);
    drop(inner);
    let half = poll_until(|| ENTERED.load(Ordering::Acquire) != 0);
    drop(outer);
    let entered = poll_until(|| ENTERED.load(Ordering::Acquire) != 0);
    if early || half {
        return TestResult::Fail("a second task did not wait for the holder");
    }
    if !entered {
        return TestResult::Fail("the waiting task did not get the mutex");
    }
    if LOCK.holder.lock().is_some() {
        return TestResult::Fail("the mutex is still held");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", a_second_holder_waits);

/// A holder without a stack of its own is suspended below a task that its wait
/// polls. That one cannot wait for it, and does not take the mutex over.
fn a_task_above_the_holder_is_let_in() -> TestResult {
    let mutex = SleepMutex::new();
    let below = ExecutionOwner::Task(u64::MAX - 30);
    let above = ExecutionOwner::Task(u64::MAX - 31);
    let first = mutex.try_hold(below, Some(3));
    let over = mutex.try_hold(above, Some(3));
    let elsewhere = mutex.try_hold(above, Some(4));
    let own_stack = mutex.try_hold(above, None);
    let held =
        matches!(*mutex.holder.lock(), Some(Holder { owner, depth: 1, .. }) if owner == below);
    mutex.unlock();
    let after = mutex.try_hold(above, None);
    if first != Some(true) || over != Some(false) || elsewhere.is_some() || own_stack.is_some() {
        return TestResult::Fail("only a task on the holder's own stack may pass it");
    }
    if !held || after != Some(true) {
        return TestResult::Fail("a task that passed the holder changed the mutex");
    }
    TestResult::Pass
}
kernel_test_in!("aml/sync", a_task_above_the_holder_is_let_in);
