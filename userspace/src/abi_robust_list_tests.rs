// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What becomes of a thread's robust futexes when it exits or replaces its
//! program (`crate::robust_list`; kernel/futex/core.c `exit_robust_list`,
//! `handle_futex_death`).

use crate::abi_test_support::*;
use crate::handlers::{__test_futex_register_current, __test_robust_walk};
use alloc::sync::Arc;
use alloc::task::Wake;
use core::mem::offset_of;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::Waker;

/// A thread whose `gettid()` is not its TaskId, and one that waits for it.
const HOLDER: u64 = 0xE401;
const HOLDER_TID: u32 = 0xE481;
const WAITER: u64 = 0xE402;

const WAITERS: u32 = 0x8000_0000;
const DIED: u32 = 0x4000_0000;

/// `struct robust_list_head`.
#[repr(C)]
struct Head {
    next: AtomicU64,
    futex_offset: i64,
    pending: AtomicU64,
}

/// A lock as a libc lays one out around its `struct robust_list`.
#[repr(C)]
struct Lock {
    word: AtomicU32,
    next: AtomicU64,
}

impl Lock {
    fn new(word: u32) -> Self {
        Self {
            word: AtomicU32::new(word),
            next: AtomicU64::new(0),
        }
    }

    fn entry(&self) -> u64 {
        self.next.as_ptr() as u64
    }

    fn word(&self) -> u32 {
        self.word.load(Ordering::Acquire)
    }

    /// Count the wakes of a thread that waits for this lock, as `FUTEX_WAIT`
    /// without FUTEX_PRIVATE_FLAG.
    fn wait(&self) -> Result<Arc<Wakes>, &'static str> {
        let wakes = Arc::new(Wakes(AtomicU32::new(0)));
        __test_futex_register_current(
            false,
            self.word.as_ptr() as u64,
            u32::MAX,
            WAITER,
            Waker::from(Arc::clone(&wakes)),
        )
        .map_err(|_| "could not wait for a futex")?;
        Ok(wakes)
    }
}

impl Drop for Lock {
    /// Nobody may wait for an address that the next test reuses.
    fn drop(&mut self) {
        const FUTEX_WAKE: u64 = 1;
        let at = self.word.as_ptr() as u64;
        let _ = call(Syscall::Futex.raw(), a2(at, FUTEX_WAKE, i32::MAX as u64));
    }
}

struct Wakes(AtomicU32);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

impl Wakes {
    fn count(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }
}

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

/// Register a list of `locks`, each given with whether it is a PI one, for
/// HOLDER, and run `leave` as that thread.
fn leave_with(
    locks: &[(&Lock, bool)],
    pending: Option<(&Lock, bool)>,
    leave: impl FnOnce(),
) -> Result<(), &'static str> {
    let pointer = |(lock, pi): (&Lock, bool)| lock.entry() | u64::from(pi);
    let head = Head {
        next: AtomicU64::new(0),
        futex_offset: offset_of!(Lock, word) as i64 - offset_of!(Lock, next) as i64,
        pending: AtomicU64::new(pending.map_or(0, pointer)),
    };
    let mut last = &head.next;
    for &lock in locks {
        last.store(pointer(lock), Ordering::Relaxed);
        last = &lock.0.next;
    }
    let at = &head as *const Head as u64;
    last.store(at, Ordering::Release);

    set_task(HOLDER);
    let registered = call(Syscall::SetRobustList.raw(), a1(at, 24));
    leave();
    set_task(FAKE_TASK);
    check(registered == Some(0), "set_robust_list failed")
}

fn with_holder(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        crate::handlers::__test_register_thread(u64::from(HOLDER_TID), HOLDER, FAKE_TASK);
        let result = body();
        crate::robust_list::forget(HOLDER);
        crate::handlers::__test_forget_thread(HOLDER);
        set_task(FAKE_TASK);
        result
    })
}

/// The word of a lock names its holder by `gettid()`. One that the thread
/// holds is marked and a waiter woken; nobody else's is touched.
fn smoke_abi_robust_list_marks_the_locks_of_the_thread() -> TestResult {
    with_holder(|| {
        let awaited = Lock::new(HOLDER_TID | WAITERS);
        let others = Lock::new(0x77 | WAITERS);
        let by_task_id = Lock::new(HOLDER as u32 | WAITERS);
        let released = Lock::new(0);
        let quiet = Lock::new(HOLDER_TID);
        let inherited = Lock::new(HOLDER_TID | DIED | WAITERS);
        let pi = Lock::new(HOLDER_TID | WAITERS);
        let waiter = awaited.wait()?;
        let other_waiter = others.wait()?;
        let locks = [
            (&awaited, false),
            (&others, false),
            (&by_task_id, false),
            (&released, false),
            (&quiet, false),
            (&pi, true),
            (&inherited, false),
        ];
        leave_with(&locks, None, || __test_robust_walk(HOLDER))?;
        check(
            awaited.word() == WAITERS | DIED && waiter.count() == 1,
            "a lock with a waiter was not passed on",
        )?;
        check(
            others.word() == 0x77 | WAITERS && other_waiter.count() == 0,
            "another thread's lock was touched",
        )?;
        check(
            by_task_id.word() == HOLDER as u32 | WAITERS,
            "the holder was looked up by its TaskId",
        )?;
        check(released.word() == 0, "a free lock was touched")?;
        check(
            quiet.word() == DIED,
            "a lock without waiters was not marked",
        )?;
        check(
            pi.word() == WAITERS | DIED,
            "a PI lock, or one behind it, was not marked",
        )?;
        check(
            inherited.word() == WAITERS | DIED,
            "a lock whose last holder died as well was not marked",
        )?;
        check(
            crate::robust_list::head_of(HOLDER) == 0,
            "the list is still registered",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_robust_list_marks_the_locks_of_the_thread
);

/// A thread killed between releasing a lock and waking a waiter passes the wake
/// on, and leaves the word alone. Not so for a PI lock, whose release is the
/// kernel's, or a lock that is only on the list.
fn smoke_abi_robust_list_pending_operation() -> TestResult {
    with_holder(|| {
        // As it releases a lock: off the list, the word 0 already.
        let released = Lock::new(0);
        let waiter = released.wait()?;
        leave_with(&[(&released, false)], None, || __test_robust_walk(HOLDER))?;
        check(waiter.count() == 0, "a free lock on the list woke a waiter")?;
        leave_with(&[], Some((&released, true)), || __test_robust_walk(HOLDER))?;
        check(waiter.count() == 0, "a free PI lock woke a waiter")?;
        leave_with(&[], Some((&released, false)), || __test_robust_walk(HOLDER))?;
        check(
            waiter.count() == 1 && released.word() == 0,
            "the wake of an interrupted release was lost",
        )?;

        // As it takes one: pending and on the list. It counts once.
        let taken = Lock::new(HOLDER_TID | WAITERS);
        let waiter = taken.wait()?;
        leave_with(&[(&taken, false)], Some((&taken, false)), || {
            __test_robust_walk(HOLDER)
        })?;
        check(
            taken.word() == WAITERS | DIED && waiter.count() == 1,
            "a lock that was being taken was not passed on",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_robust_list_pending_operation);

/// `exec_mm_release`: an exec does what an exit does.
fn smoke_abi_robust_list_at_exec() -> TestResult {
    with_holder(|| {
        let held = Lock::new(HOLDER_TID | WAITERS);
        let waiter = held.wait()?;
        leave_with(&[(&held, false)], None, || {
            crate::handlers::exec_mm_release(HOLDER);
        })?;
        check(
            held.word() == WAITERS | DIED && waiter.count() == 1,
            "a lock was lost in the exec",
        )?;
        check(
            crate::robust_list::head_of(HOLDER) == 0,
            "the new program has the old one's list",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_robust_list_at_exec);

/// A list that makes no sense ends the walk and nothing else.
fn smoke_abi_robust_list_survives_garbage() -> TestResult {
    with_holder(|| {
        // A circle that never comes back to the head.
        let first = Lock::new(HOLDER_TID);
        let second = Lock::new(HOLDER_TID);
        leave_with(&[(&first, false), (&second, false)], None, || {
            second.next.store(first.entry(), Ordering::Release);
            __test_robust_walk(HOLDER);
        })?;
        check(
            first.word() == DIED && second.word() == DIED,
            "a circular list was not walked",
        )?;
        // An entry at no address: what comes before it counts.
        let before = Lock::new(HOLDER_TID);
        leave_with(&[(&before, false)], None, || {
            before.next.store(1 << 62, Ordering::Release);
            __test_robust_walk(HOLDER);
        })?;
        check(
            before.word() == DIED,
            "the lock before a bad entry was lost",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_robust_list_survives_garbage);
