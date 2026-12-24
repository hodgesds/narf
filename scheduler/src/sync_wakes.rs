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
/// that was selected waits for this one wake. A user task is not preempted in
/// its system call to begin with; any other task holds a [`PreemptGuard`] from
/// the first waiter on. The lock covers the time from the selection to there,
/// and an operation that wakes nobody pays for nothing.
///
/// A caller that has interrupts masked to begin with gains nothing by waiting.
/// Its waiters are woken as they are added.
#[must_use = "make it before the lock and drop it after"]
#[derive(Debug)]
pub struct SyncWakes {
    /// One operation selects two waiters at most: a reader and a writer.
    waiters: [Option<(u64, Waker)>; 2],
    /// Whether interrupts were on before the lock: the wakes are put off.
    after_lock: bool,
    /// Held from the first waiter that is put off, by a task that the timer
    /// could switch out.
    stay: Option<PreemptGuard>,
}

impl SyncWakes {
    pub fn new() -> Self {
        Self {
            waiters: [None, None],
            after_lock: narf_arch::interrupts_enabled(),
            stay: None,
        }
    }

    /// Wake `waker`, that of the task `task`, when this is dropped. Allocates
    /// nothing for a task's waker, and runs under the lock that the waiter was
    /// selected under.
    pub fn add(&mut self, task: u64, waker: &Waker) {
        let after_lock = self.after_lock;
        let free = self
            .waiters
            .iter_mut()
            .find(|waiter| after_lock && waiter.is_none());
        let Some(free) = free else {
            crate::wake_urgent_task(waker, task);
            return;
        };
        *free = Some((task, waker.clone()));
        if self.stay.is_none() && crate::stackful::current_preemptible_in_kernel() {
            self.stay = Some(crate::preempt_disable());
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
        let idle_depth = crate::preempt_count();
        // One guard for both waiters, and none for a task that the timer does
        // not switch out anyway.
        let (guards, wanted) = narf_lib::sync::without_interrupts(|| {
            let before = crate::preempt_count();
            wakes.add(1, &waker);
            wakes.add(2, &waker);
            (
                crate::preempt_count() - before,
                u32::from(crate::stackful::current_preemptible_in_kernel()),
            )
        });
        let held = seen();
        drop(wakes);
        if idle_depth != depth {
            return TestResult::Fail("preemption went off before there was a waiter");
        }
        if guards != wanted {
            return TestResult::Fail("a collected waiter did not keep its waker on the CPU");
        }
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
