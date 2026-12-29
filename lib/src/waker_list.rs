// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! [`WakerList`]: every task that waits for one event — Linux
//! `wait_queue_head_t` woken with `wake_up_all` (include/linux/wait.h).
//! [`WakerSlot`]: the one task that waits for an event — Linux `struct
//! rcuwait` (include/linux/rcuwait.h), or a worker that `wake_up_process`
//! kicks.
//!
//! For a driver whose waiters look at the condition themselves. A wait with an
//! id, an event mask or exclusive wakes uses [`crate::readiness::WaitQueue`].
//!
//! Two things that wakers behind a lock get wrong easily are settled here:
//!
//! - The list belongs to nobody's protection domain. A `Vec` grows in the heap
//!   of whichever task waits first, and then only that domain may read it: the
//!   interrupt handler or task of another one that wakes the list takes a
//!   protection fault. The entries here live in the TCB arena.
//! - Nothing but the list itself is touched under its lock. The wakers are
//!   cloned, woken and dropped, and the list is grown, with the lock released,
//!   so the lock orders with neither the scheduler's nor the allocators' locks,
//!   and a waker that comes back to the list does not deadlock.

use core::task::Waker;

use crate::sync::IrqSafeSpinLock;
use crate::tcb_arena::TcbVec;

/// The tasks to wake when something happens. See the module docs.
pub struct WakerList(IrqSafeSpinLock<TcbVec<Waker>>);

impl core::fmt::Debug for WakerList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WakerList")
            .field("waiting", &self.len())
            .finish()
    }
}

impl Default for WakerList {
    #[track_caller]
    fn default() -> Self {
        Self::new()
    }
}

impl WakerList {
    #[must_use]
    #[track_caller]
    pub const fn new() -> Self {
        Self(IrqSafeSpinLock::new(TcbVec::new()))
    }

    /// Have the next [`Self::wake_all`] wake `waker`, once however often it is
    /// added. Look at the condition again afterwards: it may have come true
    /// before the registration.
    pub fn add(&self, waker: &Waker) {
        // Declared first, so that whatever is left in them is dropped after
        // the lock is released.
        let mut entry = None;
        let mut spare = TcbVec::new();
        loop {
            let full = {
                let mut list = self.0.lock();
                if list.iter().any(|w| w.will_wake(waker)) {
                    return;
                }
                if spare.capacity() > list.capacity() {
                    // Room was made for these, so this only moves them.
                    core::mem::swap(&mut *list, &mut spare);
                    list.append(&mut spare);
                }
                let full = list.len() == list.capacity();
                if !full && entry.is_some() {
                    list.extend(entry.take());
                    return;
                }
                full.then(|| list.capacity())
            };
            if entry.is_none() {
                entry = Some(waker.clone());
            }
            if let Some(capacity) = full {
                let mut larger = TcbVec::new();
                larger.reserve(capacity.saturating_mul(2).max(4));
                spare = larger;
            }
        }
    }

    /// Wake everyone who waits, and forget them. Call after the change is
    /// there to be seen.
    pub fn wake_all(&self) {
        for waker in self.take() {
            waker.wake();
        }
    }

    /// Everyone who waits, for a caller that wakes them its own way
    /// ([`crate::deferred_wake`]). The list is empty afterwards.
    #[must_use = "the tasks taken off the list are to be woken"]
    pub fn take(&self) -> TcbVec<Waker> {
        core::mem::take(&mut *self.0.lock())
    }

    /// How many wait.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.lock().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The one task to wake when something happens. It stays registered over a wake,
/// so that a handler that runs again and again needs it said once.
pub struct WakerSlot(IrqSafeSpinLock<Option<Waker>>);

impl core::fmt::Debug for WakerSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WakerSlot").finish_non_exhaustive()
    }
}

impl Default for WakerSlot {
    #[track_caller]
    fn default() -> Self {
        Self::new()
    }
}

impl WakerSlot {
    #[must_use]
    #[track_caller]
    pub const fn new() -> Self {
        Self(IrqSafeSpinLock::new(None))
    }

    /// Have [`Self::wake`] wake `waker` instead of whoever it woke before. Look
    /// at the condition again afterwards: it may have come true before the
    /// registration.
    pub fn set(&self, waker: &Waker) {
        let known = {
            let slot = self.0.lock();
            slot.as_ref().is_some_and(|w| w.will_wake(waker))
        };
        if known {
            return;
        }
        let new = Some(waker.clone());
        let old = core::mem::replace(&mut *self.0.lock(), new);
        // Dropped with nothing locked: it may be the last reference to a task.
        drop(old);
    }

    /// Wake nobody any more. The waker is for the caller to drop, with nothing
    /// locked.
    pub fn take(&self) -> Option<Waker> {
        self.0.lock().take()
    }

    /// Wake the task, if there is one. Call after the change is there to be
    /// seen. From any context: nothing is freed here.
    pub fn wake(&self) {
        // Out of the slot while it wakes. Whoever finds the slot empty meanwhile
        // has made its change before this wake, or before the task registers
        // again and looks.
        let Some(waker) = self.take() else {
            return;
        };
        waker.wake_by_ref();
        let left = {
            let mut slot = self.0.lock();
            if slot.is_none() {
                *slot = Some(waker);
                None
            } else {
                Some(waker)
            }
        };
        // Another task registered. This may be the last reference to the one
        // before, which only a caller that may sleep can drop.
        if left.is_some() && !crate::context::may_sleep() {
            crate::deferred_wake::push_pending([left]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Counts its wakes, and goes back to the list for each.
    struct Task {
        woken: AtomicUsize,
        list: Option<Arc<WakerList>>,
    }

    impl alloc::task::Wake for Task {
        fn wake(self: Arc<Self>) {
            self.woken.fetch_add(1, Ordering::SeqCst);
            if let Some(list) = &self.list {
                list.add(Waker::noop());
            }
        }
    }

    impl Drop for Task {
        fn drop(&mut self) {
            if let Some(list) = &self.list {
                let _ = list.len();
            }
        }
    }

    fn task(list: Option<&Arc<WakerList>>) -> Arc<Task> {
        Arc::new(Task {
            woken: AtomicUsize::new(0),
            list: list.cloned(),
        })
    }

    #[test]
    fn wakes_each_waiter_once() {
        let list = WakerList::new();
        let tasks: alloc::vec::Vec<_> = (0..20).map(|_| task(None)).collect();
        for t in tasks.iter().chain(&tasks) {
            list.add(&Waker::from(t.clone()));
        }
        assert_eq!(list.len(), tasks.len());
        list.wake_all();
        assert!(list.is_empty());
        list.wake_all();
        for t in &tasks {
            assert_eq!(t.woken.load(Ordering::SeqCst), 1);
            assert_eq!(Arc::strong_count(t), 1);
        }
    }

    #[test]
    fn a_slot_wakes_the_last_task_each_time() {
        let slot = WakerSlot::new();
        slot.wake();
        let (first, second) = (task(None), task(None));
        slot.set(&Waker::from(first.clone()));
        slot.wake();
        slot.wake();
        slot.set(&Waker::from(second.clone()));
        slot.wake();
        assert_eq!(first.woken.load(Ordering::SeqCst), 2);
        assert_eq!(second.woken.load(Ordering::SeqCst), 1);
        assert_eq!(Arc::strong_count(&first), 1);
        assert!(slot
            .take()
            .is_some_and(|w| w.will_wake(&Waker::from(second.clone()))));
        slot.wake();
        assert_eq!(second.woken.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_waker_may_use_the_slot() {
        /// Registers another waker for each wake.
        struct Again(WakerSlot);
        impl alloc::task::Wake for Again {
            fn wake(self: Arc<Self>) {
                self.0.set(Waker::noop());
            }
        }
        let task = Arc::new(Again(WakerSlot::new()));
        task.0.set(&Waker::from(task.clone()));
        task.0.wake();
        assert!(task.0.take().is_some_and(|w| w.will_wake(Waker::noop())));
        assert_eq!(Arc::strong_count(&task), 1);
    }

    #[test]
    fn a_waker_may_use_the_list() {
        let list = Arc::new(WakerList::new());
        for _ in 0..5 {
            // The list has the only reference: its wake drops the task.
            list.add(&Waker::from(task(Some(&list))));
        }
        list.wake_all();
        assert_eq!(list.take().len(), 1);
    }
}
