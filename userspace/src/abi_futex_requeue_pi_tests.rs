// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: FUTEX_WAIT_REQUEUE_PI and
//! FUTEX_CMP_REQUEUE_PI (`kernel/futex/requeue.c`).
//!
//! As in [`crate::abi_futex_pi_tests`], a thread that has to wait is made of the
//! two halves of its call, [`futex_pi::wait_requeue`] and
//! [`futex_pi::RequeueWaiting::finish`]. The requeues are system calls.
use crate::abi_futex_pi_tests::{check, finish, Lock, Thread};
use crate::abi_test_support::*;
use crate::futex_pi::{self, RequeueEnd, RequeueWaiting};
use crate::handlers::{exec_mm_release, futex_wake_one_key_spread, rt_priority_of};
use alloc::vec::Vec;

const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAKE_OP: u64 = 5;
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX_TRYLOCK_PI: u64 = 8;
const FUTEX_WAIT_REQUEUE_PI: u64 = 11;
const FUTEX_CMP_REQUEUE_PI: u64 = 12;
const PRIVATE: u64 = 128;
const FUTEX_CLOCK_REALTIME: u64 = 256;
const WAITERS: u32 = 0x8000_0000;
const DIED: u32 = 0x4000_0000;
pub(crate) const ALL: i32 = i32::MAX;
/// The task of a FUTEX_WAIT.
const PLAIN: u64 = 0x7e_0161;

type Outcome<T> = Result<T, &'static str>;

/// futex(2) without a shared mapping.
fn futex(uaddr: u64, op: u64, val: u64, val2: u64, uaddr2: u64, val3: u64) -> Option<i64> {
    let args = SyscallArgs {
        arg0: uaddr,
        arg1: op | PRIVATE,
        arg2: val,
        arg3: val2,
        arg4: uaddr2,
        arg5: val3,
    };
    call(Syscall::Futex.raw(), args)
}

/// FUTEX_WAIT_REQUEUE_PI up to where it sleeps.
pub(crate) fn wait(thread: &Thread, cond: &Lock, mutex: &Lock) -> Outcome<RequeueWaiting> {
    let (first, second) = ((cond.at(), cond.key()?), (mutex.at(), mutex.key()?));
    let waiting = thread.run(|| futex_pi::wait_requeue(first, cond.word(), second));
    waiting.map_err(|_| "a wait for a requeue failed")
}

pub(crate) fn end(thread: &Thread, waiting: RequeueWaiting) -> Result<RequeueEnd, i64> {
    thread.run(|| waiting.finish())
}

/// FUTEX_CMP_REQUEUE_PI of one waiter and up to `more` others.
pub(crate) fn requeue(cond: &Lock, mutex: &Lock, more: i32) -> Option<i64> {
    let (more, cmpval) = (more as u64, u64::from(cond.word()));
    futex(cond.at(), FUTEX_CMP_REQUEUE_PI, 1, more, mutex.at(), cmpval)
}

pub(crate) fn unlock(thread: &Thread, mutex: &Lock) -> Option<i64> {
    thread.run(|| mutex.op(FUTEX_UNLOCK_PI))
}

pub(crate) const LOCKED: Result<RequeueEnd, i64> = Ok(RequeueEnd::Locked);
const NOT_LOCKED: Result<RequeueEnd, i64> = Ok(RequeueEnd::NotLocked);
pub(crate) const NOT_MOVED: Result<RequeueEnd, i64> = Ok(RequeueEnd::NotMoved);

fn queue_plain(cond: &Lock) -> Outcome<()> {
    let waker = core::task::Waker::noop().clone();
    crate::handlers::__test_futex_register_current(true, cond.at(), u32::MAX, PLAIN, waker)
        .map_err(|_| "a plain waiter was not queued")
}

fn drop_plain(cond: &Lock) {
    crate::handlers::__test_futex_drop_current(true, cond.at(), PLAIN);
}

/// The checks before anybody sleeps, in the order of `futex_wait_requeue_pi`,
/// `futex_wait_setup` and `do_futex`.
fn smoke_abi_futex_wait_requeue_pi_arguments() -> TestResult {
    with_setup(|| {
        let me = Thread::new(0x2_0101);
        let (cond, mutex) = (Lock::new(5), Lock::new(0));
        let passed = [0u64; 2];
        let invalid = [0u64, 1_000_000_000];
        let wait = |flags: u64, val: u64, time: &[u64; 2], uaddr2: u64| {
            let op = FUTEX_WAIT_REQUEUE_PI | flags;
            me.run(|| futex(cond.at(), op, val, time.as_ptr() as u64, uaddr2, 0))
        };
        check(
            wait(0, 5, &invalid, cond.at()) == Some(EINVAL)
                && wait(0, 5, &passed, cond.at()) == Some(EINVAL),
            "a requeue from a futex to itself must be EINVAL",
        )?;
        check(
            wait(0, 4, &invalid, mutex.at()) == Some(EINVAL),
            "an invalid time must be EINVAL before the value is compared",
        )?;
        check(
            wait(0, 4, &passed, mutex.at() + 1) == Some(EINVAL),
            "a misaligned mutex must be EINVAL before the value is compared",
        )?;
        check(
            wait(0, 4, &passed, 1 << 48) == Some(EFAULT),
            "a mutex outside of the user half must be EFAULT",
        )?;
        check(
            wait(0, 4, &passed, mutex.at()) == Some(EAGAIN),
            "another value must be EWOULDBLOCK, whatever the time",
        )?;
        check(
            wait(0, 5, &passed, mutex.at()) == Some(ETIMEDOUT)
                && wait(FUTEX_CLOCK_REALTIME, 5, &passed, mutex.at()) == Some(ETIMEDOUT),
            "a wait must end with ETIMEDOUT at its deadline, on either clock",
        )?;
        check(
            requeue(&cond, &mutex, ALL) == Some(0) && mutex.word() == 0,
            "a wait that timed out is still there",
        )
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_wait_requeue_pi_arguments
);

/// `futex_requeue` with `requeue_pi`, as far as it needs no waiter.
fn smoke_abi_futex_cmp_requeue_pi_arguments() -> TestResult {
    with_setup(|| {
        let (cond, mutex) = (Lock::new(5), Lock::new(0));
        let requeue = |flags: u64, wake: i32, more: i32, uaddr2: u64, cmpval: u64| {
            let op = FUTEX_CMP_REQUEUE_PI | flags;
            futex(cond.at(), op, wake as u64, more as u64, uaddr2, cmpval)
        };
        check(
            requeue(FUTEX_CLOCK_REALTIME, 1, 1, mutex.at(), 5) == Some(ENOSYS),
            "FUTEX_CMP_REQUEUE_PI does not take FUTEX_CLOCK_REALTIME",
        )?;
        for wake in [-1, 0, 2] {
            check(
                requeue(0, wake, 1, mutex.at(), 4) == Some(EINVAL),
                "a requeue must wake exactly one",
            )?;
        }
        check(
            requeue(0, 1, -1, mutex.at(), 4) == Some(EINVAL),
            "a negative number to requeue must be EINVAL",
        )?;
        check(
            requeue(0, 1, 1, cond.at(), 4) == Some(EINVAL),
            "a requeue from a futex to itself must be EINVAL",
        )?;
        check(
            requeue(0, 1, 1, mutex.at() + 2, 4) == Some(EINVAL)
                && requeue(0, 1, 1, 1 << 48, 4) == Some(EFAULT),
            "a bad address of the mutex must come before the value",
        )?;
        check(
            requeue(0, 1, 1, mutex.at(), 4) == Some(EAGAIN),
            "another value must be EAGAIN",
        )?;
        check(
            requeue(0, 1, ALL, mutex.at(), 5) == Some(0) && mutex.word() == 0,
            "a requeue without waiters must leave the mutex alone",
        )
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_cmp_requeue_pi_arguments
);

/// `futex_proxy_trylock_atomic`: the requeue takes a free mutex for the first
/// waiter, which has nothing left to do. FUTEX_WAITERS says whether others may
/// have been moved behind it.
fn smoke_abi_futex_requeue_pi_free_lock() -> TestResult {
    with_setup(|| {
        let (first, second) = (Thread::new(0x2_0111), Thread::new(0x2_0112));
        for died in [0, DIED] {
            let (cond, mutex) = (Lock::new(1), Lock::new(died));
            let one = wait(&first, &cond, &mutex)?;
            let two = wait(&second, &cond, &mutex)?;
            check(
                !one.granted() && requeue(&cond, &mutex, 0) == Some(1),
                "a signal must count the one it woke",
            )?;
            check(
                one.granted() && !two.granted() && mutex.word() == first.tid | died,
                "the first waiter must have the mutex, and the word its owner's death",
            )?;
            check(
                end(&first, one) == LOCKED && mutex.word() == first.tid | died,
                "the waiter did not receive the mutex",
            )?;
            check(
                unlock(&first, &mutex) == Some(0) && mutex.word() == 0,
                "the new owner could not unlock the mutex",
            )?;
            check(
                requeue(&cond, &mutex, 1) == Some(1)
                    && mutex.word() == second.tid | WAITERS
                    && end(&second, two) == LOCKED,
                "a requeue that may move others must set FUTEX_WAITERS",
            )?;
            check(
                unlock(&second, &mutex) == Some(0) && mutex.word() == 0,
                "FUTEX_WAITERS without a waiter was in the way of the unlock",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_free_lock);

/// A broadcast of a mutex that is free, and of one that is held: nobody runs
/// before it has the mutex.
fn smoke_abi_futex_requeue_pi_broadcast() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 5] = core::array::from_fn(|i| Thread::new(0x2_0121 + i as u32));
        let (owner, waiters) = threads.split_first().ok_or("no threads")?;
        for held in [false, true] {
            let (cond, mutex) = (Lock::new(1), Lock::new(if held { owner.tid } else { 0 }));
            let mut waiting = Vec::new();
            for thread in waiters {
                waiting.push((thread, wait(thread, &cond, &mutex)?));
            }
            check(
                requeue(&cond, &mutex, ALL) == Some(4),
                "a broadcast must count all waiters",
            )?;
            if held {
                check(
                    mutex.word() == owner.tid | WAITERS && !waiting.iter().any(|w| w.1.granted()),
                    "a requeue gave away a mutex that is held",
                )?;
                check(
                    unlock(owner, &mutex) == Some(0),
                    "the owner's unlock failed",
                )?;
            }
            while !waiting.is_empty() {
                let (thread, first) = waiting.remove(0);
                check(
                    first.granted()
                        && !waiting.iter().any(|w| w.1.granted())
                        && mutex.word() == thread.tid | WAITERS,
                    "the mutex must go from waiter to waiter in their order",
                )?;
                check(
                    end(thread, first) == LOCKED && unlock(thread, &mutex) == Some(0),
                    "a waiter did not receive the mutex",
                )?;
            }
            check(mutex.word() == 0, "the last unlock must clear the word")?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_broadcast);

/// "Requeue nr_requeue waiters and possibly one more in the case of requeue_pi
/// if we couldn't acquire the lock atomically."
fn smoke_abi_futex_requeue_pi_counts() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 5] = core::array::from_fn(|i| Thread::new(0x2_0131 + i as u32));
        let (owner, waiters) = threads.split_first().ok_or("no threads")?;
        let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
        let mut waiting = Vec::new();
        for thread in waiters {
            waiting.push((thread, wait(thread, &cond, &mutex)?));
        }
        check(
            requeue(&cond, &mutex, 0) == Some(1) && requeue(&cond, &mutex, 1) == Some(2),
            "a requeue to a mutex that is held must move one more",
        )?;
        let left = waiting.pop().ok_or("no waiter")?;
        check(
            end(left.0, left.1) == NOT_MOVED,
            "a requeue moved more than it was told to",
        )?;
        for (thread, waiter) in waiting {
            check(
                end(thread, waiter) == NOT_LOCKED,
                "a requeue moved less than it was told to",
            )?;
        }
        check(
            unlock(owner, &mutex) == Some(0) && mutex.word() == 0,
            "a waiter that gave up is still there",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_counts);

/// "Ensure we requeue to the expected futex."
fn smoke_abi_futex_requeue_pi_wrong_mutex() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 3] = core::array::from_fn(|i| Thread::new(0x2_0141 + i as u32));
        let [owner, first, second] = &threads;
        let (cond, mutex, other) = (Lock::new(1), Lock::new(owner.tid), Lock::new(0));
        let one = wait(first, &cond, &mutex)?;
        let two = wait(second, &cond, &other)?;
        check(
            requeue(&cond, &other, ALL) == Some(EINVAL) && other.word() == 0,
            "a waiter must only be moved to the mutex that it named",
        )?;
        // Those before the odd one stay where they were moved.
        check(
            requeue(&cond, &mutex, ALL) == Some(EINVAL) && mutex.word() == owner.tid | WAITERS,
            "a later waiter for another mutex must be EINVAL, too",
        )?;
        check(
            unlock(owner, &mutex) == Some(0) && end(first, one) == LOCKED,
            "a waiter that was moved before the error must stay moved",
        )?;
        check(
            requeue(&cond, &other, ALL) == Some(1) && end(second, two) == LOCKED,
            "the other waiter was lost",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_wrong_mutex);

/// "FUTEX_WAIT_REQUEUE_PI and FUTEX_CMP_REQUEUE_PI should always be paired with
/// each other and no other futex ops."
fn smoke_abi_futex_requeue_pi_mixed_operations() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 3] = core::array::from_fn(|i| Thread::new(0x2_0151 + i as u32));
        let [owner, first, second] = &threads;
        let (cond, mutex, other) = (Lock::new(1), Lock::new(owner.tid), Lock::new(0));
        let pair = |op: u64, val: u64, val2: u64, val3: u64| {
            futex(cond.at(), op, val, val2, mutex.at(), val3)
        };
        let one = wait(first, &cond, &mutex)?;
        check(
            pair(FUTEX_WAKE, 1, 0, 0) == Some(EINVAL) && pair(FUTEX_WAKE, 8, 0, 0) == Some(EINVAL),
            "FUTEX_WAKE must not wake a FUTEX_WAIT_REQUEUE_PI",
        )?;
        check(
            pair(FUTEX_REQUEUE, 1, 1, 0) == Some(EINVAL)
                && pair(FUTEX_CMP_REQUEUE, 0, 1, 1) == Some(EINVAL),
            "FUTEX_REQUEUE must not move a FUTEX_WAIT_REQUEUE_PI",
        )?;
        // FUTEX_OP_ADD 0, FUTEX_OP_CMP_EQ 0: it wakes on both.
        check(
            pair(FUTEX_WAKE_OP, 1, 1, 1 << 28) == Some(EINVAL)
                && futex(other.at(), FUTEX_WAKE_OP, 1, 1, cond.at(), 1 << 28 | 1) == Some(EINVAL),
            "FUTEX_WAKE_OP must not wake a FUTEX_WAIT_REQUEUE_PI",
        )?;
        const U32_PRIVATE: u32 = 2 | 128;
        let wake = SyscallArgs {
            arg0: cond.at(),
            arg1: u64::from(u32::MAX),
            arg2: 1,
            arg3: u64::from(U32_PRIVATE),
            ..Default::default()
        };
        // struct futex_waitv { val, uaddr, flags, __reserved }
        let flags = u64::from(U32_PRIVATE);
        let pairs = [1, cond.at(), flags, 0, mutex.at(), flags];
        let move_one = a3(pairs.as_ptr() as u64, 0, 0, 1);
        check(
            call(Syscall::FutexWake.raw(), wake) == Some(EINVAL)
                && call(Syscall::FutexRequeue.raw(), move_one) == Some(EINVAL),
            "futex_wake and futex_requeue must not touch a FUTEX_WAIT_REQUEUE_PI",
        )?;
        // An exiting thread's clear_child_tid.
        check(
            futex_wake_one_key_spread(cond.key()?) == 0,
            "the wake of an exit took a FUTEX_WAIT_REQUEUE_PI",
        )?;
        // "Userspace might have messed up non-PI and PI futexes".
        check(
            second.run(|| cond.op(FUTEX_LOCK_PI)) == Some(EINVAL)
                && second.run(|| cond.op(FUTEX_TRYLOCK_PI)) == Some(EINVAL),
            "locking the condition as a PI futex must be EINVAL",
        )?;
        check(
            !one.granted() && mutex.word() == owner.tid && cond.word() == 1,
            "an operation that failed changed something",
        )?;
        check(
            requeue(&cond, &mutex, 1) == Some(1) && !one.granted(),
            "the waiter could not be moved to its mutex",
        )?;
        // It waits for the mutex like any other, which is no condition.
        check(
            futex(mutex.at(), FUTEX_WAKE, 1, 0, 0, 0) == Some(EINVAL)
                && requeue(&mutex, &other, 1) == Some(EINVAL)
                && other.word() == 0
                && futex_wake_one_key_spread(mutex.key()?) == 0,
            "a PI futex must not be the source of a requeue",
        )?;
        check(
            unlock(owner, &mutex) == Some(0) && end(first, one) == LOCKED,
            "the waiter did not get its mutex",
        )
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_requeue_pi_mixed_operations
);

/// A FUTEX_WAIT on the condition, before the first waiter or behind it.
fn smoke_abi_futex_requeue_pi_plain_waiter() -> TestResult {
    with_setup(|| {
        let (owner, first) = (Thread::new(0x2_0161), Thread::new(0x2_0162));
        for behind in [false, true] {
            let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
            let run = || {
                if !behind {
                    queue_plain(&cond)?;
                }
                let one = wait(&first, &cond, &mutex)?;
                if behind {
                    queue_plain(&cond)?;
                }
                check(
                    requeue(&cond, &mutex, ALL) == Some(EINVAL),
                    "a requeue must fail at a plain waiter",
                )?;
                let (word, ended) = match behind {
                    false => (owner.tid, NOT_MOVED),
                    true => (owner.tid | WAITERS, NOT_LOCKED),
                };
                check(
                    mutex.word() == word && end(&first, one) == ended,
                    "only the waiters before the plain one must be moved",
                )?;
                check(
                    futex(cond.at(), FUTEX_WAKE, 8, 0, 0, 0) == Some(1),
                    "the plain waiter was lost",
                )
            };
            let result = run();
            drop_plain(&cond);
            result?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_plain_waiter);

/// EDEADLK, by the word and by `task_blocks_on_rt_mutex`. The waiter stays on
/// its first futex.
fn smoke_abi_futex_requeue_pi_deadlock() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 3] = core::array::from_fn(|i| Thread::new(0x2_0171 + i as u32));
        let [owner, first, second] = &threads;
        // A waiter that never unlocked the mutex: the word names it.
        let (cond, mutex) = (Lock::new(1), Lock::new(first.tid));
        let one = wait(first, &cond, &mutex)?;
        check(
            requeue(&cond, &mutex, ALL) == Some(EDEADLK) && mutex.word() == first.tid,
            "a waiter that has the mutex must be EDEADLK",
        )?;
        mutex.set(0);
        check(
            !one.granted() && requeue(&cond, &mutex, 0) == Some(1) && end(first, one) == LOCKED,
            "a waiter could not be moved after EDEADLK",
        )?;
        // The same for one that comes after another one.
        let two = wait(second, &cond, &mutex)?;
        let one = wait(first, &cond, &mutex)?;
        check(
            requeue(&cond, &mutex, ALL) == Some(EDEADLK) && !two.granted() && !one.granted(),
            "a later waiter that has the mutex must be EDEADLK",
        )?;
        check(
            end(first, one) == NOT_MOVED
                && unlock(first, &mutex) == Some(0)
                && end(second, two) == LOCKED,
            "what was moved before EDEADLK must stay moved, and no more",
        )?;
        // The owner waits for a lock of the waiter.
        let (mutex, held) = (Lock::new(owner.tid), Lock::new(first.tid));
        let owner_waits = held.wait(owner)?;
        first.set_priority(30);
        let one = wait(first, &cond, &mutex)?;
        check(
            requeue(&cond, &mutex, ALL) == Some(EDEADLK) && rt_priority_of(owner.id()) == 0,
            "a waiter that closes a circle must be EDEADLK, and lend nothing",
        )?;
        check(
            finish(owner, owner_waits) == Ok(false)
                && requeue(&cond, &mutex, ALL) == Some(1)
                && rt_priority_of(owner.id()) == 30,
            "a waiter could not be moved when the circle was gone",
        )?;
        check(
            unlock(owner, &mutex) == Some(0) && end(first, one) == LOCKED,
            "the waiter did not receive the mutex",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_deadlock);

/// The owner of the mutex is dead before the requeue, or dies after it, or execs.
fn smoke_abi_futex_requeue_pi_owner_dies() -> TestResult {
    with_setup(|| {
        let (first, second) = (Thread::new(0x2_0181), Thread::new(0x2_0182));
        for execs in [false, true] {
            let owner = Thread::new(0x2_0183);
            let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
            let one = wait(&first, &cond, &mutex)?;
            let two = wait(&second, &cond, &mutex)?;
            check(
                requeue(&cond, &mutex, ALL) == Some(2),
                "the waiters were not moved",
            )?;
            match execs {
                true => owner.run(|| exec_mm_release(owner.id())),
                false => futex_pi::exit(owner.id()),
            }
            check(
                one.granted() && !two.granted(),
                "the mutex of a dead owner did not go to the first waiter",
            )?;
            check(
                end(&first, one) == LOCKED && mutex.word() == first.tid | WAITERS | DIED,
                "the new owner must find FUTEX_OWNER_DIED",
            )?;
            check(
                unlock(&first, &mutex) == Some(0)
                    && end(&second, two) == LOCKED
                    && mutex.word() == second.tid | WAITERS
                    && unlock(&second, &mutex) == Some(0),
                "the new owner could not pass the mutex on",
            )?;
            if execs {
                continue;
            }
            // Nobody can wait for a dead owner ("handle_exit_race").
            mutex.set(owner.tid);
            let one = wait(&first, &cond, &mutex)?;
            check(
                requeue(&cond, &mutex, ALL) == Some(ESRCH)
                    && mutex.word() == owner.tid | WAITERS
                    && !one.granted(),
                "a requeue to the mutex of a dead owner must be ESRCH",
            )?;
            // Until its robust list, or somebody else, says so.
            mutex.set(WAITERS | DIED);
            check(
                requeue(&cond, &mutex, ALL) == Some(1)
                    && mutex.word() == first.tid | WAITERS | DIED
                    && end(&first, one) == LOCKED,
                "a mutex whose owner died must be taken over",
            )?;
            check(
                unlock(&first, &mutex) == Some(0) && mutex.word() == 0,
                "the new owner could not unlock the mutex",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_owner_dies);

/// A requeue between an owner's death and the moment when the next one writes
/// the word ([4] and [7] in `attach_to_pi_state`).
fn smoke_abi_futex_requeue_pi_during_handover() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 3] = core::array::from_fn(|i| Thread::new(0x2_0191 + i as u32));
        let [owner, first, second] = &threads;
        let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
        let locker = mutex.wait(first)?;
        let two = wait(second, &cond, &mutex)?;
        futex_pi::exit(owner.id());
        check(
            requeue(&cond, &mutex, ALL) == Some(EINVAL),
            "a word that names a dead owner must be EINVAL",
        )?;
        mutex.set(WAITERS | DIED);
        check(
            requeue(&cond, &mutex, ALL) == Some(1) && locker.granted() && !two.granted(),
            "the waiter was not put behind the new owner",
        )?;
        check(
            finish(first, locker) == Ok(true) && mutex.word() == first.tid | WAITERS | DIED,
            "the new owner did not receive the mutex",
        )?;
        check(
            unlock(first, &mutex) == Some(0) && end(second, two) == LOCKED,
            "the waiter did not get the mutex next",
        )
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_requeue_pi_during_handover
);

/// A requeue while a lock waits for its next owner to take it: a waiter of higher
/// priority gets it, and then the call returns 1 (`ret` in `futex_requeue`).
fn smoke_abi_futex_requeue_pi_steal() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 4] = core::array::from_fn(|i| Thread::new(0x2_01d8 + i as u32));
        let [owner, first, second, urgent] = &threads;
        for (priority, returned) in [(0, 2), (50, 1)] {
            let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
            let locker = mutex.wait(first)?;
            let plain = wait(second, &cond, &mutex)?;
            let other = wait(urgent, &cond, &mutex)?;
            check(
                unlock(owner, &mutex) == Some(0) && mutex.word() == first.tid | WAITERS,
                "the mutex was not left to the first waiter",
            )?;
            // It has its place on the condition by what it had there.
            urgent.set_priority(priority);
            check(
                requeue(&cond, &mutex, ALL) == Some(returned)
                    && other.granted() == (priority > 0)
                    && !plain.granted()
                    && locker.granted() == (priority == 0),
                "the mutex went to the wrong waiter",
            )?;
            if priority > 0 {
                check(
                    end(urgent, other) == LOCKED
                        && mutex.word() == urgent.tid | WAITERS
                        && unlock(urgent, &mutex) == Some(0)
                        && finish(first, locker) == Ok(true),
                    "the waiter that came first did not receive the mutex",
                )?;
            } else {
                check(
                    finish(first, locker) == Ok(true) && end(urgent, other) == NOT_LOCKED,
                    "the first waiter did not receive the mutex",
                )?;
            }
            check(
                end(second, plain) == NOT_LOCKED
                    && unlock(first, &mutex) == Some(0)
                    && mutex.word() == 0,
                "the mutex was lost",
            )?;
            urgent.set_priority(0);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_steal);

/// A timeout or a signal in each of the places where a waiter can be. Either it
/// has the mutex in the end, and the caller is told so, or it left no trace.
fn smoke_abi_futex_requeue_pi_waiter_gives_up() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 3] = core::array::from_fn(|i| Thread::new(0x2_01a1 + i as u32));
        let [owner, first, second] = &threads;
        let (cond, mutex) = (Lock::new(1), Lock::new(0));
        // Before the requeue.
        let one = wait(first, &cond, &mutex)?;
        let two = wait(second, &cond, &mutex)?;
        check(
            end(first, one) == NOT_MOVED && mutex.word() == 0,
            "a waiter that was not moved must not touch the mutex",
        )?;
        check(
            requeue(&cond, &mutex, ALL) == Some(1) && two.granted(),
            "the waiter that is left must get the mutex",
        )?;
        // With the mutex, taken by the requeue.
        check(
            end(second, two) == LOCKED && mutex.word() == second.tid | WAITERS,
            "a waiter owns the mutex and was not told",
        )?;
        // After the requeue, without the mutex.
        mutex.set(owner.tid);
        let one = wait(first, &cond, &mutex)?;
        let two = wait(second, &cond, &mutex)?;
        check(
            requeue(&cond, &mutex, ALL) == Some(2) && end(first, one) == NOT_LOCKED,
            "a waiter that gave up says that it has the mutex",
        )?;
        check(
            unlock(owner, &mutex) == Some(0) && mutex.word() == second.tid | WAITERS,
            "the mutex must go to the waiter that is left",
        )?;
        // With the mutex, handed over by the owner.
        check(
            end(second, two) == LOCKED && unlock(second, &mutex) == Some(0) && mutex.word() == 0,
            "the mutex was handed over and not received",
        )?;
        // And nobody is on the condition any more.
        check(
            futex(cond.at(), FUTEX_WAKE, 8, 0, 0, 0) == Some(0),
            "a waiter that left is still in the queue",
        )
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_requeue_pi_waiter_gives_up
);

/// A task that the executor drops in the middle of FUTEX_WAIT_REQUEUE_PI must not
/// keep the mutex from the others.
fn smoke_abi_futex_requeue_pi_waiter_is_dropped() -> TestResult {
    with_setup(|| {
        let drop_task = |thread: &Thread, waiting: RequeueWaiting| {
            core::mem::forget(waiting);
            futex_pi::forget_task(thread.id());
        };
        let second = Thread::new(0x2_01b1);
        let dropped = || Thread::new(0x2_01b2);
        let owner = Thread::new(0x2_01b3);
        // On its first futex.
        let (cond, mutex) = (Lock::new(1), Lock::new(0));
        let first = dropped();
        let one = wait(&first, &cond, &mutex)?;
        let two = wait(&second, &cond, &mutex)?;
        drop_task(&first, one);
        check(
            requeue(&cond, &mutex, ALL) == Some(1) && end(&second, two) == LOCKED,
            "a dropped waiter is still on its first futex",
        )?;
        drop(first);
        // While it waits for the mutex, and with the mutex.
        for granted in [false, true] {
            let first = dropped();
            mutex.set(owner.tid);
            let one = wait(&first, &cond, &mutex)?;
            let two = wait(&second, &cond, &mutex)?;
            check(
                requeue(&cond, &mutex, ALL) == Some(2),
                "the waiters were not moved",
            )?;
            if granted {
                check(
                    unlock(&owner, &mutex) == Some(0) && one.granted(),
                    "the first waiter did not get the mutex",
                )?;
            }
            drop_task(&first, one);
            if !granted {
                check(
                    unlock(&owner, &mutex) == Some(0),
                    "the owner's unlock failed",
                )?;
            }
            let died = if granted { DIED } else { 0 };
            check(
                two.granted()
                    && end(&second, two) == LOCKED
                    && mutex.word() == second.tid | WAITERS | died,
                "a dropped waiter kept the mutex",
            )?;
            check(
                unlock(&second, &mutex) == Some(0) && mutex.word() == 0,
                "a dropped waiter left something behind",
            )?;
        }
        // With a mutex that the requeue took for it, and others behind it.
        let first = dropped();
        let one = wait(&first, &cond, &mutex)?;
        let two = wait(&second, &cond, &mutex)?;
        check(
            requeue(&cond, &mutex, ALL) == Some(2) && one.granted(),
            "the first waiter did not get the free mutex",
        )?;
        drop_task(&first, one);
        check(
            two.granted()
                && end(&second, two) == LOCKED
                && mutex.word() == second.tid | WAITERS | DIED,
            "a mutex that was taken for a dropped waiter was lost",
        )
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_requeue_pi_waiter_is_dropped
);

/// The waiters leave the condition by priority, then by arrival, and lend the
/// mutex's owner their priority as soon as they were moved.
fn smoke_abi_futex_requeue_pi_priorities() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 6] = core::array::from_fn(|i| Thread::new(0x2_01c1 + i as u32));
        let [owner, plain, low, high, high_too, middle] = &threads;
        low.set_priority(10);
        high.set_priority(50);
        high_too.set_priority(50);
        middle.set_priority(20);
        let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
        let mut waiting = Vec::new();
        for thread in [plain, low, high, high_too, middle] {
            waiting.push((thread, wait(thread, &cond, &mutex)?));
        }
        check(
            rt_priority_of(owner.id()) == 0,
            "a waiter for the condition has nothing to lend to the mutex",
        )?;
        check(
            requeue(&cond, &mutex, 0) == Some(1)
                && rt_priority_of(owner.id()) == 50
                && owner.scheduled_at() == Some(50),
            "the most important waiter must be moved first, and lend its priority",
        )?;
        // Its place on the condition stays (`plist_node_init` in
        // `__futex_queue`), the one on the mutex goes by the priority that it has
        // then, or gets later.
        low.set_priority(30);
        check(
            requeue(&cond, &mutex, ALL) == Some(4),
            "the other waiters were not moved",
        )?;
        middle.set_priority(40);
        let mut last = owner;
        for (next, lent) in [
            (high, 50),
            (high_too, 40),
            (middle, 30),
            (low, 0),
            (plain, 0),
        ] {
            check(
                unlock(last, &mutex) == Some(0) && mutex.word() == next.tid | WAITERS,
                "the mutex went to the wrong waiter",
            )?;
            let at = waiting
                .iter()
                .position(|(thread, _)| thread.tid == next.tid);
            let (_, waiter) = waiting.remove(at.ok_or("a waiter was lost")?);
            check(end(next, waiter) == LOCKED, "the mutex was not received")?;
            let boost = futex_pi::boost_of(next.id());
            check(
                boost.map_or(0, |boost| boost.priority()) == lent,
                "the owner must run at the priority of those that wait",
            )?;
            last = next;
        }
        check(
            unlock(last, &mutex) == Some(0) && mutex.word() == 0 && rt_priority_of(owner.id()) == 0,
            "a priority was lent for good",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_pi_priorities);
