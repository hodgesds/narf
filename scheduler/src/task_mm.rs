// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The address space a task runs on (Linux `task_struct::mm`,
//! `include/linux/sched.h`).
//!
//! A task has one [`TaskMm`], in its wake cell, and every switch to the task
//! takes the address space from there: the executor's dispatch and the direct
//! task-to-task transfer alike, as Linux `context_switch` reads `next->mm`
//! whatever path picked `next` (`kernel/sched/core.c`).
//!
//! The reference moves; it is not copied. While the task runs, the cell is
//! empty and the CPU's active-address-space publication holds the reference.
//! When the task stops, whatever that publication holds goes back into the
//! cell. An `execve` replaces the publication (Linux `exec_mmap` assigns
//! `tsk->mm`), so the address space a task is next switched to on is the one
//! it last ran on, without a second record to reconcile.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use narf_memory::AddressSpace;

/// A task's reference to its address space, held while the task is off-CPU.
///
/// Ownership passes through an atomic exchange, so no interleaving can free
/// the address space twice or leave two owners of one reference. Finding the
/// cell empty is a question of who may look: a switch takes the reference
/// only while it has the task to itself (it popped the slot, or holds the
/// slot's direct claim), and everyone else looks under the lock of the queue
/// that holds an unclaimed slot.
#[derive(Debug)]
pub(crate) struct TaskMm {
    /// `Arc::into_raw` of the held reference; null while the task runs and
    /// for a kernel task.
    space: AtomicPtr<AddressSpace>,
    /// The task has had an address space: it is a user task, running or not.
    user: AtomicBool,
}

impl TaskMm {
    pub(crate) const fn new() -> Self {
        Self {
            space: AtomicPtr::new(core::ptr::null_mut()),
            user: AtomicBool::new(false),
        }
    }

    /// Take the reference out, to run the task on it.
    #[inline]
    pub(crate) fn take(&self) -> Option<Arc<AddressSpace>> {
        Self::own(self.space.swap(core::ptr::null_mut(), Ordering::AcqRel))
    }

    /// Give back the address space the task stopped on. `None`, a kernel
    /// task's, leaves the cell empty.
    #[inline]
    pub(crate) fn put(&self, space: Option<Arc<AddressSpace>>) {
        if let Some(space) = space {
            let previous = self.replace(space);
            debug_assert!(previous.is_none(), "task stopped with two address spaces");
        }
    }

    /// Exchange the held reference for `space`, returning the previous one.
    pub(crate) fn replace(&self, space: Arc<AddressSpace>) -> Option<Arc<AddressSpace>> {
        self.user.store(true, Ordering::Release);
        Self::own(
            self.space
                .swap(Arc::into_raw(space).cast_mut(), Ordering::AcqRel),
        )
    }

    /// A second reference to the held address space. The caller must exclude
    /// a switch to the task for the duration (see the type's contract): the
    /// cell reads as empty in between.
    pub(crate) fn snapshot(&self) -> Option<Arc<AddressSpace>> {
        let space = self.take()?;
        let seen = Arc::clone(&space);
        self.put(Some(space));
        Some(seen)
    }

    /// Look at the held address space, under the same condition as
    /// [`Self::snapshot`] and without a second reference.
    pub(crate) fn with<R>(&self, look: impl FnOnce(&AddressSpace) -> R) -> Option<R> {
        let space = self.take()?;
        let seen = look(&space);
        self.put(Some(space));
        Some(seen)
    }

    /// Whether this is a user task's cell, including while the task runs.
    #[inline]
    pub(crate) fn is_user(&self) -> bool {
        self.user.load(Ordering::Acquire)
    }

    #[inline]
    fn own(raw: *mut AddressSpace) -> Option<Arc<AddressSpace>> {
        if raw.is_null() {
            return None;
        }
        // SAFETY: a non-null pointer was stored by `replace` from
        // `Arc::into_raw` and carries that one strong reference. Every reader
        // obtains it through a swap that removes it from the cell, so exactly
        // one caller turns it back into an `Arc`.
        Some(unsafe { Arc::from_raw(raw) })
    }
}

impl Drop for TaskMm {
    fn drop(&mut self) {
        drop(self.take());
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The cell moves one reference in and out: it never copies or loses
    /// one, stays a user task's while the task runs, and frees what it holds.
    fn smoke_task_mm_moves_one_reference() -> TestResult {
        // SAFETY: paging is live in the kernel-test environment.
        let space = || Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc test AS"));
        let (first, second) = (space(), space());
        let mm = TaskMm::new();
        mm.put(None);
        if mm.is_user() || mm.take().is_some() || mm.snapshot().is_some() {
            return TestResult::Fail("an empty cell is not a kernel task's");
        }
        mm.put(Some(first.clone()));
        let seen = mm.snapshot();
        if !seen.is_some_and(|seen| Arc::ptr_eq(&seen, &first)) || Arc::strong_count(&first) != 2 {
            return TestResult::Fail("a snapshot changed what the cell holds");
        }
        let taken = mm.take();
        if !taken.is_some_and(|taken| Arc::ptr_eq(&taken, &first)) || mm.take().is_some() {
            return TestResult::Fail("take did not move the only reference out");
        }
        if !mm.is_user() {
            return TestResult::Fail("a running user task reads as a kernel task");
        }
        if mm.replace(first.clone()).is_some()
            || !mm
                .replace(second.clone())
                .is_some_and(|previous| Arc::ptr_eq(&previous, &first))
        {
            return TestResult::Fail("replace did not return the previous reference");
        }
        drop(mm);
        if Arc::strong_count(&first) != 1 || Arc::strong_count(&second) != 1 {
            return TestResult::Fail("the cell leaked a reference");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler", smoke_task_mm_moves_one_reference);
}
