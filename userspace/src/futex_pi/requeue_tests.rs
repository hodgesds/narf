// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What happens to a FUTEX_CMP_REQUEUE_PI in the middle of its work. The rest of
//! it is in [`crate::abi_futex_requeue_pi_tests`].
use super::{boost_of, exit, forget_task, wait_requeue, Place, RequeueWaiting, Word};
use crate::abi_futex_pi_tests::{check, Lock, Thread};
use crate::abi_futex_requeue_pi_tests::{end, requeue, unlock, wait, ALL, LOCKED, NOT_MOVED};
use crate::abi_test_support::*;
use crate::handlers::{futex_arrivals, futex_next_requeue_pi};
use core::cell::Cell;
use narf_lib::errno;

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
            requeue(&cond, &mutex, ALL) == Some(1) && boost_of(owner.id()).is_none(),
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
            requeue(&cond, &mutex, ALL) == Some(1) && two.granted(),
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

/// The word of a mutex, where others do something right before or right after
/// the next cmpxchg.
struct Raced<F> {
    at: u64,
    others: Cell<Option<F>>,
    before: bool,
}

impl<F: FnOnce()> Word for &Raced<F> {
    fn read(self) -> Result<u32, i64> {
        self.at.read()
    }

    fn cmpxchg(self, old: u32, new: u32) -> Result<u32, i64> {
        let act = || {
            if let Some(act) = self.others.take() {
                act();
            }
        };
        if self.before {
            act();
        }
        let seen = self.at.cmpxchg(old, new);
        act();
        seen
    }
}

/// `futex_proxy_trylock_atomic` fails with EAGAIN because the word is another
/// one now, or with EBUSY because its owner is on the way out. Both times the
/// requeue starts again with what it finds then.
fn smoke_futex_pi_requeue_races_with_owner() -> TestResult {
    with_setup(|| {
        let (first, second) = (Thread::new(0x2_01f1), Thread::new(0x2_01f2));
        let cond = Lock::new(1);
        // A requeue of both waiters, and the word after it.
        let race = |before: bool, word: u32, mutex: &Lock, others: &dyn Fn()| {
            mutex.set(word);
            let one = wait(&first, &cond, mutex)?;
            let two = wait(&second, &cond, mutex)?;
            let raced = Raced {
                at: mutex.at(),
                others: Cell::new(Some(others)),
                before,
            };
            let from = (cond.at(), cond.key()?);
            let moved = super::requeue(from, 1, (&raced, mutex.key()?), 8);
            Ok::<_, &'static str>((moved, mutex.word(), one, two))
        };
        let mutex = Lock::new(0);
        let owner = Thread::new(0x2_01f3);

        // Somebody takes the free mutex in user space.
        let taken = race(true, 0, &mutex, &|| mutex.set(owner.tid))?;
        let (moved, word, one, two) = taken;
        check(
            moved == Ok(2) && word == owner.tid | WAITERS && !one.granted() && !two.granted(),
            "a mutex that was taken just now was given away",
        )?;
        check(
            unlock(&owner, &mutex) == Some(0)
                && end(&first, one) == LOCKED
                && unlock(&first, &mutex) == Some(0)
                && end(&second, two) == LOCKED
                && unlock(&second, &mutex) == Some(0),
            "the waiters did not get the mutex in their turn",
        )?;

        // The owner unlocks in user space.
        let freed = race(true, owner.tid, &mutex, &|| mutex.set(0))?;
        let (moved, word, one, two) = freed;
        check(
            moved == Ok(2) && word == first.tid | WAITERS && one.granted() && !two.granted(),
            "a mutex that was unlocked just now was not taken for the first waiter",
        )?;
        check(
            end(&first, one) == LOCKED
                && unlock(&first, &mutex) == Some(0)
                && end(&second, two) == LOCKED
                && unlock(&second, &mutex) == Some(0),
            "the waiters did not get the mutex in their turn",
        )?;

        // The owner exits after the word got FUTEX_WAITERS.
        let dies = || {
            mutex.set(mutex.word() & WAITERS | DIED);
            exit(owner.id());
        };
        let (moved, word, one, two) = race(false, owner.tid, &mutex, &dies)?;
        check(
            moved == Ok(2) && word == first.tid | WAITERS | DIED && one.granted() && !two.granted(),
            "the first waiter must have the mutex of an owner that died",
        )?;
        check(
            end(&first, one) == LOCKED
                && unlock(&first, &mutex) == Some(0)
                && end(&second, two) == LOCKED
                && unlock(&second, &mutex) == Some(0),
            "the waiters did not get the mutex in their turn",
        )?;

        // It exits with a mutex that is not on its robust list.
        let owner = Thread::new(0x2_01f4);
        let (moved, word, one, two) = race(false, owner.tid, &mutex, &|| exit(owner.id()))?;
        check(
            moved == Err(errno::ESRCH) && word == owner.tid | WAITERS,
            "a mutex that died with its owner must be ESRCH",
        )?;
        check(
            end(&first, one) == NOT_MOVED && end(&second, two) == NOT_MOVED,
            "a requeue that failed moved somebody",
        )
    })
}
kernel_test_in!(
    "userspace/futex_pi",
    smoke_futex_pi_requeue_races_with_owner
);

/// `fixup_pi_state_owner`: the new owner cannot write its TID into the word. "At
/// best we can make the kernel state consistent": the next one gets the mutex as
/// soon as it exits.
fn smoke_futex_pi_requeue_to_unwritable_word() -> TestResult {
    with_setup(|| {
        let (first, second) = (Thread::new(0x2_01f5), Thread::new(0x2_01f6));
        let owner = Thread::new(0x2_01f7);
        let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
        let (key, key2) = (cond.key()?, mutex.key()?);
        let unwritable = (1 << 48, key2);
        let one = first.run(|| wait_requeue((cond.at(), key), 1, unwritable));
        let one = one.map_err(|_| "a wait for a requeue failed")?;
        let two = wait(&second, &cond, &mutex)?;
        check(
            requeue(&cond, &mutex, ALL) == Some(2),
            "the waiters were not moved",
        )?;
        mutex.set(WAITERS | DIED);
        exit(owner.id());
        check(
            one.granted() && end(&first, one) == Err(errno::EFAULT) && !two.granted(),
            "a mutex whose word cannot be written must be EFAULT",
        )?;
        exit(first.id());
        check(
            two.granted()
                && end(&second, two) == LOCKED
                && mutex.word() == second.tid | WAITERS | DIED,
            "the mutex was lost with the owner that could not write its word",
        )
    })
}
kernel_test_in!(
    "userspace/futex_pi",
    smoke_futex_pi_requeue_to_unwritable_word
);
