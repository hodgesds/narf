// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who runs the deferred ACPI work: Linux `acpi_os_execute` and
//! `acpi_os_wait_events_complete` (`drivers/acpi/osl.c`).
//!
//! What follows an SCI evaluates AML, so it runs in tasks. Suspend-to-idle
//! needs its result while no task runs. For that time the suspend path holds
//! the work ([`hold`]) and runs it itself ([`run_queued`]); a task that comes
//! for it finds [`enter`] refused and leaves the work where it is queued.
//!
//! Linux ref: 7.4-rc5 `drivers/acpi/osl.c`, `drivers/acpi/sleep.c`.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

type Work = Box<dyn FnOnce() + Send>;

static QUEUE: IrqSafeSpinLock<VecDeque<Work>> = IrqSafeSpinLock::new(VecDeque::new());
/// The suspend path runs the work.
static HELD: AtomicBool = AtomicBool::new(false);
/// Tasks inside the work.
static RUNNING: AtomicU32 = AtomicU32::new(0);

/// A task runs ACPI work.
#[derive(Debug)]
pub struct WorkGuard(());

impl Drop for WorkGuard {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// For a task about to take ACPI work: `None` while the suspend path has it.
pub fn enter() -> Option<WorkGuard> {
    // Before the look at `HELD`: `hold` sets that and then looks at the count.
    RUNNING.fetch_add(1, Ordering::SeqCst);
    let guard = WorkGuard(());
    (!HELD.load(Ordering::SeqCst)).then_some(guard)
}

/// Keep tasks from taking more ACPI work, until [`release`].
pub fn hold() {
    HELD.store(true, Ordering::SeqCst);
}

/// Give the work back to the tasks, with what is still queued. The caller wakes
/// the tasks that wait for work of their own.
pub fn release() {
    HELD.store(false, Ordering::SeqCst);
    if !QUEUE.lock().is_empty() {
        spawn_worker();
    }
}

/// Whether the suspend path runs the work.
pub fn held() -> bool {
    HELD.load(Ordering::SeqCst)
}

/// Whether a task is in the middle of ACPI work.
pub fn task_running() -> bool {
    RUNNING.load(Ordering::SeqCst) != 0
}

/// `acpi_os_execute`: run `work` in a task of its own, or in the suspend path.
pub fn acpi_os_execute(work: impl FnOnce() + Send + 'static) {
    QUEUE.lock().push_back(Box::new(work));
    if !held() {
        spawn_worker();
    }
}

/// A task with a stack of its own: the work may wait for the embedded
/// controller and for AML mutexes.
fn spawn_worker() {
    narf_scheduler::spawn_stackful(async {
        if let Some(_guard) = enter() {
            run_queued();
        }
    });
}

/// Run what [`acpi_os_execute`] queued, all of it: also what the work itself
/// queues.
pub fn run_queued() {
    loop {
        let next = QUEUE.lock().pop_front();
        match next {
            Some(work) => work(),
            None => return,
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Work queued while the suspend path holds it runs there, and no task can
    /// take any until it is released.
    fn smoke_acpi_work_runs_in_the_suspend_path() -> TestResult {
        static RUNS: AtomicU32 = AtomicU32::new(0);
        RUNS.store(0, Ordering::SeqCst);
        run_queued();
        hold();
        acpi_os_execute(|| {
            RUNS.fetch_add(1, Ordering::SeqCst);
            acpi_os_execute(|| {
                RUNS.fetch_add(1, Ordering::SeqCst);
            });
        });
        let refused = enter().is_none();
        let running = task_running();
        let before = RUNS.load(Ordering::SeqCst);
        run_queued();
        let after = RUNS.load(Ordering::SeqCst);
        release();
        let admitted = enter().is_some();
        if !refused || running {
            return TestResult::Fail("a task got ACPI work that the suspend path holds");
        }
        if before != 0 || after != 2 {
            return TestResult::Fail("the suspend path did not run all the queued work");
        }
        if !admitted {
            return TestResult::Fail("the work was not given back to the tasks");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/acpi_work", smoke_acpi_work_runs_in_the_suspend_path);
}
