// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;
use alloc::task::Wake;
use alloc::vec;
use core::future::Future;
use core::sync::atomic::AtomicUsize;
use core::task::{Context, Poll};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Counts its wakes.
struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}
fn counter() -> (Arc<Count>, Waker) {
    let count = Arc::new(Count(AtomicUsize::new(0)));
    (count.clone(), Waker::from(count))
}

static KICKED: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());
fn two_live() -> Vec<u64> {
    vec![101, 102]
}
fn record_kick(task: u64) {
    KICKED.lock().push(task);
}
/// A task that reaches its freeze point as soon as it is kicked.
fn freeze_on_kick(task: u64) {
    KICKED.lock().push(task);
    try_to_freeze(task, Waker::noop());
}

/// Only 102 refuses to freeze.
fn freeze_101_on_kick(task: u64) {
    KICKED.lock().push(task);
    if task == 101 {
        try_to_freeze(task, Waker::noop());
    }
}

fn poll_once<F: Future>(fut: core::pin::Pin<&mut F>) -> Poll<F::Output> {
    fut.poll(&mut Context::from_waker(Waker::noop()))
}
/// Poll until ready, for at most 200 ms (the sleeps between passes are
/// hrtimers a noop waker never hears).
fn drive<F: Future>(mut fut: core::pin::Pin<&mut F>) -> Option<F::Output> {
    let deadline = narf_time::monotonic_ns().saturating_add(200_000_000);
    loop {
        if let Poll::Ready(r) = poll_once(fut.as_mut()) {
            return Some(r);
        }
        if narf_time::monotonic_ns() > deadline {
            return None;
        }
        core::hint::spin_loop();
    }
}

/// A freeze point does nothing without a freeze; during one it holds the
/// task, and a pass kicks only the live tasks not yet frozen. A spurious
/// wake leaves the task frozen; the thaw fires every frozen task's waker
/// once and empties the set.
fn freezer_holds_tasks_until_thaw() -> TestResult {
    let saved = __test_reset();
    install(Hooks {
        live: two_live,
        kick: record_kick,
    });
    KICKED.lock().clear();
    let (count_a, waker_a) = counter();
    let (count_b, waker_b) = counter();
    let idle = !try_to_freeze(101, &waker_a) && !frozen(101);
    FREEZING.store(true, Ordering::Release);
    let first = pass();
    let froze_a = try_to_freeze(101, &waker_a);
    let second = pass();
    let froze_b = try_to_freeze(102, &waker_b) && try_to_freeze(102, &waker_b);
    let third = pass();
    let kicked = KICKED.lock().clone();
    thaw_processes();
    let woke = (
        count_a.0.load(Ordering::Acquire),
        count_b.0.load(Ordering::Acquire),
    );
    let after = !freezing() && !frozen(101) && !frozen(102) && !try_to_freeze(101, &waker_a);
    __test_restore(saved);
    if !idle {
        return TestResult::Fail("a freeze point froze a task with no freeze running");
    }
    if first != [101, 102] || !froze_a || second != [102] || !froze_b || !third.is_empty() {
        return TestResult::Fail("pass did not track the frozen set");
    }
    if kicked != [101, 102, 102] {
        return TestResult::Fail("pass kicked a frozen task or missed one");
    }
    if woke != (1, 1) || !after {
        return TestResult::Fail("thaw did not wake each frozen task once");
    }
    TestResult::Pass
}
kernel_test_in!("power/freezer", freezer_holds_tasks_until_thaw);

/// `freeze_processes` succeeds once every live task froze, keeping them
/// frozen; on a timeout it names the tasks refusing to freeze and thaws
/// the rest. A second freeze during one is refused.
fn freeze_processes_waits_then_times_out() -> TestResult {
    let saved = __test_reset();
    install(Hooks {
        live: two_live,
        kick: freeze_on_kick,
    });
    KICKED.lock().clear();
    let ok = drive(core::pin::pin!(freeze_processes_within(1_000_000_000)));
    let held = freezing() && frozen(101) && frozen(102);
    let again = poll_once(core::pin::pin!(freeze_processes_within(0)));
    thaw_processes();

    install(Hooks {
        live: two_live,
        kick: freeze_101_on_kick,
    });
    let timed_out = drive(core::pin::pin!(freeze_processes_within(5_000_000)));
    let thawed = !freezing() && !frozen(101);
    __test_restore(saved);
    if ok != Some(Ok(())) || !held {
        return TestResult::Fail("freeze_processes did not finish with every task frozen");
    }
    if again != Poll::Ready(Err(FreezeError::InProgress)) {
        return TestResult::Fail("a nested freeze was not refused");
    }
    if timed_out
        != Some(Err(FreezeError::Timeout {
            refusing: vec![102],
        }))
        || !thawed
    {
        return TestResult::Fail("a timeout did not report the tasks and thaw");
    }
    TestResult::Pass
}
kernel_test_in!("power/freezer", freeze_processes_waits_then_times_out);

/// The system suspends with its tasks frozen, so that a program sees nothing
/// between the devices going down and coming back; afterwards they run again. A
/// task that does not freeze aborts the suspend before any device hears of it.
fn suspend_freezes_the_tasks_first() -> TestResult {
    use crate::suspend::{suspend_frozen, SuspendError};
    use crate::suspend_stats::{self, SuspendStep};
    use crate::system_pm::SystemSleepState::S0Idle;
    let saved = __test_reset();
    let stats = suspend_stats::snapshot();
    let timeout = freeze_timeout_msecs();
    // SAFETY: kernel tests run one at a time, and no suspend is under way.
    let registry = unsafe { crate::system_pm::__test_registry_scope() };
    install(Hooks {
        live: two_live,
        kick: freeze_on_kick,
    });
    let mut entered = None;
    let ok = drive(core::pin::pin!(suspend_frozen(S0Idle, || {
        entered = Some(freezing() && frozen(101) && frozen(102));
        Ok(())
    })));
    let thawed = !freezing() && !frozen(101) && !frozen(102);
    // What the suspend itself returns is the caller's to have.
    let failed = drive(core::pin::pin!(suspend_frozen(S0Idle, || {
        Err(SuspendError::NotImplemented)
    })));
    let thawed = thawed && !freezing() && !frozen(101);

    install(Hooks {
        live: two_live,
        kick: freeze_101_on_kick,
    });
    set_freeze_timeout_msecs(5);
    let before = suspend_stats::snapshot().failures(SuspendStep::Freeze);
    let mut went_on = false;
    let refused = drive(core::pin::pin!(suspend_frozen(S0Idle, || {
        went_on = true;
        Ok(())
    })));
    let after = suspend_stats::snapshot().failures(SuspendStep::Freeze);
    let thawed = thawed && !freezing() && !frozen(101);

    set_freeze_timeout_msecs(timeout);
    drop(registry);
    suspend_stats::__restore_for_test(stats);
    __test_restore(saved);
    if ok != Some(Ok(())) || entered != Some(true) {
        return TestResult::Fail("the suspend did not have every task frozen");
    }
    if failed != Some(Err(SuspendError::NotImplemented)) || !thawed {
        return TestResult::Fail("the tasks are not thawed whatever the suspend returns");
    }
    if refused != Some(Err(SuspendError::Aborted)) || went_on || after != before + 1 {
        return TestResult::Fail("a task that does not freeze must abort the suspend");
    }
    TestResult::Pass
}
kernel_test_in!("power/freezer", suspend_freezes_the_tasks_first);

static PREPARED: AtomicUsize = AtomicUsize::new(0);
/// A device that is prepared for the sleep, as a USB bus is.
struct Bus;
impl crate::system_pm::AsyncSystemPm for Bus {
    fn prepare_suspend(&self) -> crate::system_pm::SystemPmFuture<'_> {
        alloc::boxed::Box::pin(async {
            PREPARED.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }
    fn resume_from_suspend(&self) -> crate::system_pm::SystemPmFuture<'_> {
        alloc::boxed::Box::pin(async { Ok(()) })
    }
}

/// The kernel's own work is finished before any device is prepared: writeback
/// to a disk on a bus that is down would not end. If it does not finish, no
/// device hears of the suspend, and the tasks run again.
fn suspend_freezes_kernel_work_before_the_devices() -> TestResult {
    use crate::suspend::{suspend_frozen, SuspendError};
    use crate::system_pm::SystemSleepState::S0Idle;
    let saved = __test_reset();
    let stats = crate::suspend_stats::snapshot();
    let timeout = freeze_timeout_msecs();
    // SAFETY: kernel tests run one at a time, and no suspend is under way.
    let registry = unsafe { crate::system_pm::__test_registry_scope() };
    crate::system_pm::register_async_system_pm("freezer-test", TcbArc::new(Bus));
    PREPARED.store(0, Ordering::Release);
    set_freeze_timeout_msecs(5);
    let busy = narf_aml::sync::__test_while_evaluating(|| {
        drive(core::pin::pin!(suspend_frozen(S0Idle, || Ok(()))))
    });
    let prepared = PREPARED.load(Ordering::Acquire);
    let thawed = !freezing();
    set_freeze_timeout_msecs(1_000);
    let idle = drive(core::pin::pin!(suspend_frozen(S0Idle, || Ok(()))));
    let then = PREPARED.load(Ordering::Acquire);
    set_freeze_timeout_msecs(timeout);
    drop(registry);
    crate::suspend_stats::__restore_for_test(stats);
    __test_restore(saved);
    if busy != Some(Err(SuspendError::Aborted)) || !thawed {
        return TestResult::Fail("kernel work that does not finish must abort the suspend");
    }
    if prepared != 0 {
        return TestResult::Fail("a device was prepared while kernel work still ran");
    }
    if idle != Some(Ok(())) || then != 1 {
        return TestResult::Fail("the suspend did not go on once the work was done");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/freezer",
    suspend_freezes_kernel_work_before_the_devices
);

/// A wakeup event while the tasks freeze ends the freeze, which thaws them. One
/// from before the freeze does not.
fn a_wakeup_ends_the_freeze() -> TestResult {
    use narf_bus::wakeup_count::{pm_system_wakeup, pm_wakeup_clear};
    fn wake_on_kick(_: u64) {
        pm_system_wakeup();
    }
    let saved = __test_reset();
    install(Hooks {
        live: two_live,
        kick: freeze_on_kick,
    });
    pm_system_wakeup();
    let before = drive(core::pin::pin!(freeze_processes_within(1_000_000_000)));
    thaw_processes();
    install(Hooks {
        live: two_live,
        kick: wake_on_kick,
    });
    let during = drive(core::pin::pin!(freeze_processes_within(1_000_000_000)));
    let thawed = !freezing();
    pm_wakeup_clear();
    __test_restore(saved);
    if before != Some(Ok(())) {
        return TestResult::Fail("an event from before the freeze ended it");
    }
    if during != Some(Err(FreezeError::Wakeup)) || !thawed {
        return TestResult::Fail("an event during the freeze did not end it");
    }
    TestResult::Pass
}
kernel_test_in!("power/freezer", a_wakeup_ends_the_freeze);

/// The machine does not go down in the middle of an AML evaluation, which may
/// hold a mutex that `_PTS` or `_WAK` needs.
fn freeze_waits_for_aml_evaluations() -> TestResult {
    let busy = narf_aml::sync::__test_while_evaluating(|| {
        drive(core::pin::pin!(freeze_kernel_threads_within(5_000_000)))
    });
    let idle = drive(core::pin::pin!(freeze_kernel_threads_within(1_000_000_000)));
    thaw_kernel_threads();
    if busy != Some(Err(FreezeError::WorkqueuesBusy)) {
        return TestResult::Fail("the freeze went on during an AML evaluation");
    }
    if idle != Some(Ok(())) {
        return TestResult::Fail("the freeze did not finish without one");
    }
    TestResult::Pass
}
kernel_test_in!("power/freezer", freeze_waits_for_aml_evaluations);
