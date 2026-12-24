// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Synchronous wakes of waiters that a provider selects under its lock.
//!
//! Linux runs `select_task_rq` under the wait-queue lock with interrupts off
//! (`__wake_up_sync_key`). Here a wake looks for an idle CPU only with
//! interrupts enabled (`wake_place_and_kick`), because that calls the policy
//! and may grow the queue of the CPU it finds. The locks of a pipe or a socket
//! mask interrupts, so their waiters are collected and woken once the locks are
//! gone, as `wake_q_add` and `wake_up_q` do in `kernel/sched/core.c`.

use core::task::Waker;

use crate::PreemptGuard;

/// Synchronous wakes ([`crate::wake_urgent_task`]) for after a lock.
///
/// Make it before the lock is taken, [`Self::add`] what the provider selects,
/// and drop it after the lock is released: the drop wakes them, so none is
/// lost on any path. The caller is not preempted in between, because a waiter
/// that was selected waits for this one wake.
///
/// A caller that has interrupts masked to begin with gains nothing by waiting.
/// Its waiters are woken as they are added.
#[must_use = "make it before the lock and drop it after"]
#[derive(Debug)]
pub struct SyncWakes {
    /// One operation selects two waiters at most: a reader and a writer.
    waiters: [Option<(u64, Waker)>; 2],
    /// Held while wakes are collected; `None` when they are not.
    collect: Option<PreemptGuard>,
}

impl SyncWakes {
    pub fn new() -> Self {
        Self {
            waiters: [None, None],
            collect: narf_arch::interrupts_enabled().then(crate::preempt_disable),
        }
    }

    /// Wake `waker`, that of the task `task`, when this is dropped. Allocates
    /// nothing for a task's waker, and may run under the provider's lock.
    pub fn add(&mut self, task: u64, waker: &Waker) {
        let collect = self.collect.is_some();
        let free = self
            .waiters
            .iter_mut()
            .find(|waiter| collect && waiter.is_none());
        match free {
            Some(waiter) => *waiter = Some((task, waker.clone())),
            None => crate::wake_urgent_task(waker, task),
        }
    }
}

impl Default for SyncWakes {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SyncWakes {
    fn drop(&mut self) {
        for (task, waker) in self.waiters.iter_mut().filter_map(Option::take) {
            crate::wake_urgent_task(&waker, task);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::Waker;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::SyncWakes;

    /// Counts its wakes, those with interrupts masked apart.
    #[derive(Default)]
    struct Probe {
        open: AtomicU32,
        masked: AtomicU32,
    }

    impl alloc::task::Wake for Probe {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            let count = if narf_arch::interrupts_enabled() {
                &self.open
            } else {
                &self.masked
            };
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Waiters added under a lock are woken after it, once each and with
    /// interrupts enabled. A caller that had them masked before wakes at once.
    fn smoke_scheduler_sync_wakes_run_after_the_lock() -> TestResult {
        if !narf_arch::interrupts_enabled() {
            return TestResult::Skip("needs interrupts enabled");
        }
        let probe = Arc::new(Probe::default());
        let waker = Waker::from(probe.clone());
        let seen = || {
            (
                probe.open.load(Ordering::Relaxed),
                probe.masked.load(Ordering::Relaxed),
            )
        };
        let depth = crate::preempt_count();
        let mut wakes = SyncWakes::new();
        narf_lib::sync::without_interrupts(|| {
            wakes.add(1, &waker);
            wakes.add(2, &waker);
        });
        let held = seen();
        drop(wakes);
        if held != (0, 0) {
            return TestResult::Fail("a waiter was woken under the lock");
        }
        if seen() != (2, 0) {
            return TestResult::Fail("the waiters were not woken once each after the lock");
        }
        if crate::preempt_count() != depth {
            return TestResult::Fail("collecting wakes left preemption off");
        }
        let at_once = narf_lib::sync::without_interrupts(|| {
            let mut wakes = SyncWakes::new();
            wakes.add(3, &waker);
            seen()
        });
        if at_once != (2, 1) || seen() != (2, 1) {
            return TestResult::Fail("a masked caller did not wake its waiter once, at once");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/wake",
        smoke_scheduler_sync_wakes_run_after_the_lock
    );
}
