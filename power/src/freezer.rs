// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The task freezer: Linux's `freeze_processes` and `thaw_processes`
//! (`kernel/power/process.c`), with the per-task half of
//! `kernel/freezer.c`.
//!
//! This module owns the freezer's state. The user-task runtime in
//! `narf-userspace` supplies the tasks: it installs [`Hooks`] (the live
//! user tasks, and a wake for one of them, Linux's `fake_signal_wake_up`)
//! and calls [`try_to_freeze`] at its freeze points. There are two:
//! - a user task's first poll, before it enters user mode;
//! - the top of each interruptible park loop (the own-stack park and
//!   `wait4`'s), Linux's `TASK_FREEZABLE` sleeps.
//!
//! A task running in user mode reaches one at its next timer tick, which
//! yields to the executor while [`freezing`] holds, even with nothing else
//! runnable. A frozen task is resumed only by [`thaw_processes`]; any other
//! wake, `SIGKILL` included, finds it still frozen, as Linux's
//! `TASK_FROZEN` does.
//!
//! A task in an uninterruptible kernel wait (a synchronous filesystem read,
//! a lock) is not frozen there, as Linux does not freeze
//! `TASK_UNINTERRUPTIBLE` sleepers. The freezer waits for it to finish and
//! reach a freeze point. That keeps a frozen task from holding a lock that
//! device freezing or the image writer needs.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Waker;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// `freeze_timeout_msecs`' boot value: how long [`freeze_processes`] waits
/// for every task to reach a freeze point.
pub const FREEZE_TIMEOUT_MS: u64 = 20_000;

/// `freeze_timeout_msecs` (`kernel/power/process.c`), tunable through
/// `/sys/power/pm_freeze_timeout`.
static FREEZE_TIMEOUT_MSECS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(FREEZE_TIMEOUT_MS as u32);

/// The current `freeze_timeout_msecs`.
pub fn freeze_timeout_msecs() -> u32 {
    FREEZE_TIMEOUT_MSECS.load(Ordering::Acquire)
}

/// Set `freeze_timeout_msecs` (`pm_freeze_timeout_store`).
pub fn set_freeze_timeout_msecs(msecs: u32) {
    FREEZE_TIMEOUT_MSECS.store(msecs, Ordering::Release);
}

fn freeze_timeout_ns() -> u64 {
    u64::from(freeze_timeout_msecs()) * 1_000_000
}

/// What the freezer needs from the task runtime.
#[derive(Clone, Copy, Debug)]
pub struct Hooks {
    /// Every freezable task that has not exited.
    pub live: fn() -> Vec<u64>,
    /// Wake one so it reaches a freeze point (`fake_signal_wake_up`).
    pub kick: fn(u64),
}

/// Why [`freeze_processes`] failed. Either way the system is thawed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FreezeError {
    /// A freeze is already in progress.
    InProgress,
    /// These tasks did not reach a freeze point within the timeout
    /// (Linux's "tasks refusing to freeze").
    Timeout { refusing: Vec<u64> },
    /// A freezable workqueue's running work (`wq_busy`) or an AML evaluation
    /// did not finish in time.
    WorkqueuesBusy,
    /// A wakeup event came first (`pm_wakeup_pending`).
    Wakeup,
}

/// Why [`wait_for`] gave up.
enum Refusal<T> {
    /// What was left at the timeout.
    Timeout(T),
    Wakeup,
}

static HOOKS: IrqSafeSpinLock<Option<Hooks>> = IrqSafeSpinLock::new(None);
/// `pm_freezing`.
static FREEZING: AtomicBool = AtomicBool::new(false);
/// The frozen tasks, each with the waker that thaws it.
static FROZEN: IrqSafeSpinLock<TcbVec<(u64, Waker)>> = IrqSafeSpinLock::new(TcbVec::new());

/// Install the task runtime's hooks, returning the ones they replace.
/// Without hooks there is nothing to freeze, and [`freeze_processes`]
/// succeeds at once.
pub fn install(hooks: Hooks) -> Option<Hooks> {
    HOOKS.lock().replace(hooks)
}

/// `pm_freezing`: a freeze is in progress. One atomic load, cheap enough
/// for the timer tick.
pub fn freezing() -> bool {
    FREEZING.load(Ordering::Acquire)
}

/// `try_to_freeze` at a freeze point. `true` means `task` is frozen: the
/// caller parks (returns `Pending`, or yields its stackful context) and
/// asks again when woken. `waker` is what [`thaw_processes`] fires.
pub fn try_to_freeze(task: u64, waker: &Waker) -> bool {
    if !freezing() {
        return false;
    }
    {
        let mut frozen = FROZEN.lock();
        if let Some((_, slot)) = frozen.iter_mut().find(|(t, _)| *t == task) {
            *slot = waker.clone();
        } else {
            frozen.push((task, waker.clone()));
        }
    }
    // A thaw that cleared the flag before the insert drained the map
    // without this waker: take the entry back and run on.
    if freezing() {
        return true;
    }
    FROZEN.lock().retain(|(t, _)| *t != task);
    false
}

/// `frozen(p)`: `task` is parked at a freeze point.
pub fn frozen(task: u64) -> bool {
    FROZEN.lock().iter().any(|(t, _)| *t == task)
}

/// One `try_to_freeze_tasks` pass: kick every live task that is not yet
/// frozen, and return them.
fn pass() -> Vec<u64> {
    let Some(hooks) = *HOOKS.lock() else {
        return Vec::new();
    };
    let live = (hooks.live)();
    let todo: Vec<u64> = {
        let frozen = FROZEN.lock();
        live.into_iter()
            .filter(|t| !frozen.iter().any(|(f, _)| f == t))
            .collect()
    };
    for &task in &todo {
        (hooks.kick)(task);
    }
    todo
}

/// `freeze_processes`: freeze every user task, waiting up to
/// [`freeze_timeout_msecs`]. On a timeout it thaws them all again.
pub async fn freeze_processes() -> Result<(), FreezeError> {
    freeze_processes_within(freeze_timeout_ns()).await
}

/// [`freeze_processes`] with its timeout in nanoseconds.
pub async fn freeze_processes_within(timeout_ns: u64) -> Result<(), FreezeError> {
    if FREEZING.swap(true, Ordering::AcqRel) {
        return Err(FreezeError::InProgress);
    }
    narf_bus::wakeup_count::pm_wakeup_clear();
    let todo = || {
        let todo = pass();
        (!todo.is_empty()).then_some(todo)
    };
    wait_for(timeout_ns, todo).await.map_err(|refusal| {
        thaw_processes();
        match refusal {
            Refusal::Timeout(refusing) => FreezeError::Timeout { refusing },
            Refusal::Wakeup => FreezeError::Wakeup,
        }
    })
}

/// `freeze_kernel_threads`. NARF's kernel tasks are executor futures, not
/// threads, and its freezable kernel work is `WQ_FREEZABLE` workqueue
/// work: new work waits, and this waits up to [`freeze_timeout_msecs`]
/// for the running work to finish, and for every AML evaluation in progress
/// (`acpi_thermal_prepare` and `acpi_os_wait_events_complete`): one that is
/// switched out may hold a mutex that `_PTS` or `_WAK` needs. On a timeout it
/// thaws them again.
pub async fn freeze_kernel_threads() -> Result<(), FreezeError> {
    freeze_kernel_threads_within(freeze_timeout_ns()).await
}

/// [`freeze_kernel_threads`] with its timeout in nanoseconds.
pub async fn freeze_kernel_threads_within(timeout_ns: u64) -> Result<(), FreezeError> {
    use narf_scheduler::workqueue;
    workqueue::freeze_workqueues_begin();
    let busy =
        || (workqueue::freeze_workqueues_busy() || narf_aml::sync::evaluating()).then_some(());
    wait_for(timeout_ns, busy).await.map_err(|refusal| {
        thaw_kernel_threads();
        match refusal {
            Refusal::Timeout(()) => FreezeError::WorkqueuesBusy,
            Refusal::Wakeup => FreezeError::Wakeup,
        }
    })
}

/// The part of [`freeze_kernel_threads`] about AML once more, after the devices'
/// asynchronous preparation, which evaluates methods itself and lets other
/// tasks run (`acpi_os_wait_events_complete` in `acpi_pm_prepare`).
pub async fn wait_for_aml() -> Result<(), FreezeError> {
    let busy = || narf_aml::sync::evaluating().then_some(());
    wait_for(freeze_timeout_ns(), busy)
        .await
        .map_err(|refusal| match refusal {
            Refusal::Timeout(()) => FreezeError::WorkqueuesBusy,
            Refusal::Wakeup => FreezeError::Wakeup,
        })
}

/// `thaw_kernel_threads`: start the workqueue work the freeze held.
pub fn thaw_kernel_threads() {
    narf_scheduler::workqueue::thaw_workqueues();
}

/// `try_to_freeze_tasks`' loop: run `pass` until it reports nothing left
/// (`None`), sleeping 1 ms doubling to 8 ms between passes. After
/// `timeout_ns`, the last pass's remainder is the error. A wakeup event ends
/// the wait early.
async fn wait_for<T>(
    timeout_ns: u64,
    mut pass: impl FnMut() -> Option<T>,
) -> Result<(), Refusal<T>> {
    let start = narf_time::monotonic_ns();
    let mut sleep_us = 1_000;
    loop {
        let Some(left) = pass() else {
            return Ok(());
        };
        if narf_time::monotonic_ns().saturating_sub(start) >= timeout_ns {
            return Err(Refusal::Timeout(left));
        }
        if narf_bus::wakeup_count::pm_wakeup_pending() {
            return Err(Refusal::Wakeup);
        }
        narf_time::usleep_range(sleep_us / 2, sleep_us).await;
        if sleep_us < 8_000 {
            sleep_us *= 2;
        }
    }
}

/// `thaw_processes`: end the freeze and wake every frozen task.
pub fn thaw_processes() {
    FREEZING.store(false, Ordering::Release);
    let frozen = core::mem::take(&mut *FROZEN.lock());
    for (_, waker) in frozen {
        waker.wake();
    }
}

/// Clear the freezer and its hooks for a test, returning the hooks it had.
/// Workqueues are left alone.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_reset() -> Option<Hooks> {
    thaw_processes();
    HOOKS.lock().take()
}

/// Put back the hooks [`__test_reset`] returned.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __test_restore(hooks: Option<Hooks>) {
    thaw_processes();
    *HOOKS.lock() = hooks;
}

#[cfg(feature = "kernel-test")]
#[path = "freezer_tests.rs"]
mod tests;
