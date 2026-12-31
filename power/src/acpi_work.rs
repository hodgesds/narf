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
//! An interrupt handler cannot allocate, so it cannot call [`acpi_os_execute`].
//! One whose events are ACPI work marks them pending for a task of its own and
//! registers how to run them ([`register_source`]).
//!
//! Linux ref: 7.4-rc5 `drivers/acpi/osl.c`, `drivers/acpi/sleep.c`.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::sync::{with_shared_alloc, SharedRegistryLock};

type Work = Box<dyn FnOnce() + Send>;

static QUEUE: SharedRegistryLock<VecDeque<Work>> = SharedRegistryLock::new(VecDeque::new());
/// What [`register_source`] registered.
static SOURCES: SharedRegistryLock<Vec<fn() -> bool>> = SharedRegistryLock::new(Vec::new());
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
/// the tasks that wait for work of their own, but for those of a source.
pub fn release() {
    HELD.store(false, Ordering::SeqCst);
    if !QUEUE.lock().is_empty() || !SOURCES.lock().is_empty() {
        spawn_worker();
    }
}

/// `run` runs the events that an interrupt handler left pending, and says
/// whether there were any. A task that runs them as well holds a [`WorkGuard`]
/// for that.
pub fn register_source(run: fn() -> bool) {
    SOURCES.lock().push(run);
}

/// Run every source once; whether one had an event.
fn run_sources() -> bool {
    let sources = SOURCES.lock().clone();
    sources.iter().fold(false, |ran, run| run() || ran)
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
    // Another domain than the caller's may run it.
    let work = with_shared_alloc(|| Box::new(work) as Work);
    QUEUE.lock().push_back(work);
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

/// Run what [`acpi_os_execute`] queued and what the sources have, all of it:
/// also what the work itself queues. An event that a source gets meanwhile is
/// left, as one that never ends would keep the caller here.
pub fn run_queued() {
    run_queue();
    if run_sources() {
        run_queue();
    }
}

fn run_queue() {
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

    /// Work queued while the suspend path holds it runs there, and so do the
    /// events of a source; no task can take any until it is released.
    fn smoke_acpi_work_runs_in_the_suspend_path() -> TestResult {
        static RUNS: AtomicU32 = AtomicU32::new(0);
        /// The source's pending events.
        static EVENTS: AtomicU32 = AtomicU32::new(0);
        fn source() -> bool {
            let events = EVENTS.swap(0, Ordering::SeqCst);
            RUNS.fetch_add(events, Ordering::SeqCst);
            events != 0
        }
        RUNS.store(0, Ordering::SeqCst);
        run_queued();
        let sources = core::mem::replace(&mut *SOURCES.lock(), alloc::vec![source as fn() -> bool]);
        hold();
        EVENTS.store(1, Ordering::SeqCst);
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
        *SOURCES.lock() = sources;
        release();
        let admitted = enter().is_some();
        if !refused || running {
            return TestResult::Fail("a task got ACPI work that the suspend path holds");
        }
        if before != 0 || after != 3 {
            return TestResult::Fail("the suspend path did not run all the queued work");
        }
        if !admitted {
            return TestResult::Fail("the work was not given back to the tasks");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/acpi_work", smoke_acpi_work_runs_in_the_suspend_path);
}
