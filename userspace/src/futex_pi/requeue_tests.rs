// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What happens to a FUTEX_CMP_REQUEUE_PI in the middle of its work. The rest of
//! it is in [`crate::abi_futex_requeue_pi_tests`].
use super::{boost_of, exit, forget_task, Place, RequeueWaiting};
use crate::abi_futex_pi_tests::{check, Lock, Thread};
use crate::abi_futex_requeue_pi_tests::{end, requeue, unlock, wait, ALL, LOCKED, NOT_MOVED};
use crate::abi_test_support::*;
use crate::handlers::{futex_arrivals, futex_next_requeue_pi};

const WAITERS: u32 = 0x8000_0000;
const DIED: u32 = 0x4000_0000;

/// The requeue has found the waiter in the queue, and only then
/// [`forget_task`] comes.
fn smoke_futex_pi_requeue_of_dropped_waiter() -> TestResult {
    with_setup(|| {
        let second = Thread::new(0x2_01e1);
        let owner = Thread::new(0x2_01e2);
        let forget = |thread: &Thread, waiting: RequeueWaiting| {
            core::mem::forget(waiting);
            forget_task(thread.id());
        };
        // The mutex is held: the requeue takes its part back.
        let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
        let first = Thread::new(0x2_01e3);
        first.set_priority(30);
        let one = wait(&first, &cond, &mutex)?;
        let two = wait(&second, &cond, &mutex)?;
        one.waiter.leave_for(Place::Gone);
        check(
            requeue(&cond, &mutex, ALL) == Some(1) && boost_of(owner.id()) == 0,
            "a dropped waiter was moved",
        )?;
        forget(&first, one);
        check(
            unlock(&owner, &mutex) == Some(0)
                && mutex.word() == second.tid | WAITERS
                && end(&second, two) == LOCKED
                && unlock(&second, &mutex) == Some(0)
                && mutex.word() == 0,
            "a dropped waiter kept the mutex",
        )?;
        drop(first);
        // The mutex is free: the dropped waiter dies with it.
        let first = Thread::new(0x2_01e3);
        let one = wait(&first, &cond, &mutex)?;
        let two = wait(&second, &cond, &mutex)?;
        one.waiter.leave_for(Place::Gone);
        exit(first.id());
        check(
            requeue(&cond, &mutex, ALL) == Some(2) && two.granted(),
            "a mutex that was taken for a dropped waiter was lost",
        )?;
        forget(&first, one);
        check(
            end(&second, two) == LOCKED && mutex.word() == second.tid | WAITERS | DIED,
            "the next owner must find FUTEX_OWNER_DIED",
        )
    })
}
kernel_test_in!(
    "userspace/futex_pi",
    smoke_futex_pi_requeue_of_dropped_waiter
);

/// A requeue moves those that waited when it compared the value. One that came
/// later saw another value.
fn smoke_futex_pi_requeue_of_late_waiter() -> TestResult {
    with_setup(|| {
        let (first, late) = (Thread::new(0x2_01d1), Thread::new(0x2_01d2));
        late.set_priority(50);
        let (cond, mutex) = (Lock::new(1), Lock::new(0));
        let key = cond.key()?;
        let one = wait(&first, &cond, &mutex)?;
        let arrivals = futex_arrivals(key);
        // In front of the first one.
        let two = wait(&late, &cond, &mutex)?;
        let next = |arrivals: u64| {
            let next = futex_next_requeue_pi(key, arrivals).ok().flatten();
            next.map(|waiter| waiter.task)
        };
        check(
            next(arrivals) == Some(first.id()) && next(futex_arrivals(key)) == Some(late.id()),
            "a waiter that came after the comparison must not count",
        )?;
        check(
            end(&first, one) == NOT_MOVED && next(arrivals).is_none(),
            "a waiter that came later took the place of another one",
        )?;
        check(end(&late, two) == NOT_MOVED, "a waiter was moved")
    })
}
kernel_test_in!("userspace/futex_pi", smoke_futex_pi_requeue_of_late_waiter);
