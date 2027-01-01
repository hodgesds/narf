// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — PI futexes (`kernel/futex/pi.c`).
//!
//! The harness has no task that could sleep, so FUTEX_LOCK_PI on a lock that is
//! held ends in EAGAIN. The tests that need lockers in the kernel call the two
//! halves of it, [`futex_pi::lock`] and [`futex_pi::Waiting::finish`], as the
//! threads concerned.
use crate::abi_test_support::*;
use crate::futex_pi::{self, Waiting};
use crate::handlers::{exec_mm_release, get_futex_key, rt_priority_of};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

const FUTEX_WAKE: u64 = 1;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAKE_OP: u64 = 5;
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX_TRYLOCK_PI: u64 = 8;
const FUTEX_LOCK_PI2: u64 = 13;
const PRIVATE: u64 = 128;
const FUTEX_CLOCK_REALTIME: u64 = 256;
const WAITERS: u32 = 0x8000_0000;
const DIED: u32 = 0x4000_0000;

pub(crate) fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

/// A thread, with a gettid() that is not its TaskId.
pub(crate) struct Thread {
    task: Arc<crate::task::Task>,
    pub(crate) tid: u32,
}

impl Thread {
    pub(crate) fn new(tid: u32) -> Self {
        let id = narf_scheduler::alloc_user_task_id().raw();
        let task = crate::task::Task::new_registered(id, FAKE_TASK);
        crate::handlers::__test_register_thread(u64::from(tid), id, FAKE_TASK);
        Self { task, tid }
    }

    pub(crate) fn id(&self) -> u64 {
        self.task.tid
    }

    pub(crate) fn run<R>(&self, f: impl FnOnce() -> R) -> R {
        set_task(self.id());
        let result = f();
        set_task(FAKE_TASK);
        result
    }

    /// `sched_setscheduler(SCHED_FIFO)`, SCHED_OTHER for 0.
    pub(crate) fn set_priority(&self, priority: i32) {
        crate::handlers::__test_set_sched_param(self.id(), priority);
        futex_pi::priority_changed(self.id());
    }

    /// What the scheduler was told to run it at.
    pub(crate) fn scheduled_at(&self) -> Option<u8> {
        let id = narf_scheduler::TaskId(self.id());
        narf_scheduler::user_scheduling(id).map(|config| config.rt_priority)
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        let id = self.id();
        futex_pi::forget_task(id);
        crate::handlers::__test_set_sched_param(id, 0);
        narf_scheduler::release_user_scheduling(narf_scheduler::TaskId(id));
        crate::handlers::__test_forget_thread(id);
        crate::task::abort_prepared_registration(&self.task);
    }
}

/// A PI futex.
pub(crate) struct Lock(AtomicU32);

impl Lock {
    pub(crate) fn new(word: u32) -> Self {
        Self(AtomicU32::new(word))
    }

    pub(crate) fn at(&self) -> u64 {
        &self.0 as *const AtomicU32 as u64
    }

    pub(crate) fn word(&self) -> u32 {
        self.0.load(Ordering::SeqCst)
    }

    pub(crate) fn set(&self, word: u32) {
        self.0.store(word, Ordering::SeqCst);
    }

    pub(crate) fn op(&self, op: u64) -> Option<i64> {
        self.op_until(op, 0)
    }

    fn op_until(&self, op: u64, timeout: u64) -> Option<i64> {
        let args = SyscallArgs {
            arg0: self.at(),
            arg1: op | PRIVATE,
            arg3: timeout,
            ..Default::default()
        };
        call(Syscall::Futex.raw(), args)
    }

    pub(crate) fn key(&self) -> Result<crate::handlers::FutexKey, &'static str> {
        get_futex_key(true, self.at()).map_err(|_| "no futex key")
    }

    /// The first half of FUTEX_LOCK_PI.
    pub(crate) fn lock(
        &self,
        thread: &Thread,
    ) -> Result<Result<Option<Waiting>, i64>, &'static str> {
        let key = self.key()?;
        Ok(thread.run(|| futex_pi::lock(self.at(), key, false)))
    }

    /// [`Self::lock`] for a thread that has to wait.
    pub(crate) fn wait(&self, thread: &Thread) -> Result<Waiting, &'static str> {
        let waiting = self.lock(thread)?.ok().flatten();
        waiting.ok_or("a locker did not have to wait")
    }
}

pub(crate) fn finish(thread: &Thread, waiting: Waiting) -> Result<bool, i64> {
    thread.run(|| waiting.finish())
}

/// What the calls decide without sleeping, in the order of
/// `futex_lock_pi_atomic`, `futex_lock_pi` and `futex_unlock_pi`.
fn smoke_abi_futex_pi_protocol() -> TestResult {
    with_setup(|| {
        let (me, other) = (Thread::new(0x2_0001), Thread::new(0x2_0002));
        let lock = Lock::new(0);
        me.run(|| {
            // glibc's probe for PI futexes: ENOSYS would mean that there are
            // none.
            check(
                lock.op(FUTEX_UNLOCK_PI) == Some(EPERM),
                "unlocking a free lock must be EPERM",
            )?;
            check(
                lock.op(FUTEX_LOCK_PI) == Some(0) && lock.word() == me.tid,
                "a free lock must be taken with the caller's tid",
            )?;
            check(
                lock.op(FUTEX_LOCK_PI) == Some(EDEADLK)
                    && lock.op(FUTEX_TRYLOCK_PI) == Some(EDEADLK),
                "locking a lock twice must be EDEADLK",
            )?;
            check(
                lock.op(FUTEX_UNLOCK_PI) == Some(0) && lock.word() == 0,
                "an unlock without waiters must clear the word",
            )?;
            lock.set(DIED);
            check(
                lock.op(FUTEX_TRYLOCK_PI) == Some(0) && lock.word() == DIED | me.tid,
                "a lock must keep FUTEX_OWNER_DIED as it is taken",
            )?;
            // An owner that does not exist.
            lock.set(0x3fff_fff0);
            check(
                lock.op(FUTEX_LOCK_PI) == Some(ESRCH) && lock.op(FUTEX_TRYLOCK_PI) == Some(ESRCH),
                "a lock of a nonexistent owner must be ESRCH",
            )?;
            lock.set(other.tid);
            check(
                lock.op(FUTEX_UNLOCK_PI) == Some(EPERM),
                "unlocking another thread's lock must be EPERM",
            )?;
            check(
                lock.op(FUTEX_TRYLOCK_PI) == Some(EAGAIN) && lock.word() == other.tid | WAITERS,
                "a failed trylock must be EWOULDBLOCK, and sets FUTEX_WAITERS",
            )?;
            lock.set(other.tid);
            let passed = [0u64; 2];
            check(
                lock.op_until(FUTEX_LOCK_PI2, passed.as_ptr() as u64) == Some(ETIMEDOUT)
                    && lock.word() == other.tid | WAITERS,
                "a lock must fail with ETIMEDOUT at its deadline",
            )?;
            check(
                lock.op(FUTEX_LOCK_PI | FUTEX_CLOCK_REALTIME) == Some(ENOSYS),
                "FUTEX_LOCK_PI does not take FUTEX_CLOCK_REALTIME",
            )
        })?;
        // Nothing is left of the attempts that failed.
        other.run(|| {
            check(
                lock.op(FUTEX_UNLOCK_PI) == Some(0) && lock.word() == 0,
                "a locker that gave up is still there",
            )
        })
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_protocol);

/// An unlock leaves the lock to the first waiter: the word names it at once, so
/// nobody can take it in user space, and FUTEX_WAITERS stays while the kernel has
/// state.
fn smoke_abi_futex_pi_handover() -> TestResult {
    with_setup(|| {
        let (owner, first, second) = (
            Thread::new(0x2_0011),
            Thread::new(0x2_0012),
            Thread::new(0x2_0013),
        );
        let lock = Lock::new(owner.tid);
        let one = lock.wait(&first)?;
        let two = lock.wait(&second)?;
        check(
            lock.word() == owner.tid | WAITERS && !one.granted() && !two.granted(),
            "a locker that waits must set FUTEX_WAITERS and nothing else",
        )?;
        check(
            owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0) && lock.word() == first.tid | WAITERS,
            "the unlock must name the first waiter in the word",
        )?;
        check(
            one.granted() && !two.granted(),
            "the unlock must grant the lock to the first waiter only",
        )?;
        check(
            owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(EPERM),
            "the last owner could unlock twice",
        )?;
        // Even if its time is up, or a signal came: the lock is its own.
        check(
            finish(&first, one) == Ok(true) && lock.word() == first.tid | WAITERS,
            "the lock was granted and not received",
        )?;
        check(
            first.run(|| lock.op(FUTEX_LOCK_PI)) == Some(EDEADLK),
            "the new owner must not get the lock twice",
        )?;
        check(
            first.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0)
                && lock.word() == second.tid | WAITERS
                && finish(&second, two) == Ok(true),
            "the second waiter must get the lock next",
        )?;
        check(
            second.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0) && lock.word() == 0,
            "the last unlock must clear the word",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_handover);

/// A waiter that gives up leaves nothing behind.
fn smoke_abi_futex_pi_waiter_gives_up() -> TestResult {
    with_setup(|| {
        let (owner, first, second) = (
            Thread::new(0x2_0021),
            Thread::new(0x2_0022),
            Thread::new(0x2_0023),
        );
        let lock = Lock::new(owner.tid);
        let one = lock.wait(&first)?;
        let two = lock.wait(&second)?;
        check(
            finish(&first, one) == Ok(false) && lock.word() == owner.tid | WAITERS,
            "a waiter that gives up must leave the word alone",
        )?;
        check(
            owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0)
                && two.granted()
                && lock.word() == second.tid | WAITERS,
            "the lock must go to the waiter that is left",
        )?;
        check(
            finish(&second, two) == Ok(true),
            "the lock was not received",
        )?;
        let again = lock.wait(&first)?;
        check(
            finish(&first, again) == Ok(false)
                && second.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0)
                && lock.word() == 0,
            "an unlock after the last waiter left must clear the word",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_waiter_gives_up);

/// `exit_pi_state_list`: the lock of a thread that dies goes to the first
/// waiter, whether or not the lock is on its robust list.
fn smoke_abi_futex_pi_owner_dies() -> TestResult {
    with_setup(|| {
        // The robust list's walk marks the word before (`handle_futex_death`).
        for robust in [false, true] {
            let (owner, first, second, late) = (
                Thread::new(0x2_0031),
                Thread::new(0x2_0032),
                Thread::new(0x2_0033),
                Thread::new(0x2_0034),
            );
            let (lock, other) = (Lock::new(owner.tid), Lock::new(owner.tid));
            let one = lock.wait(&first)?;
            let elsewhere = other.wait(&late)?;
            if robust {
                lock.set(WAITERS | DIED);
            }
            // Between the two, too.
            let two = lock.lock(&second)?;
            futex_pi::exit(owner.id());
            check(
                one.granted() && elsewhere.granted(),
                "the locks of a dead owner did not go to their waiters",
            )?;
            check(
                finish(&first, one) == Ok(true) && lock.word() == first.tid | WAITERS | DIED,
                "the new owner must find FUTEX_OWNER_DIED",
            )?;
            check(
                finish(&late, elsewhere) == Ok(true) && other.word() == late.tid | WAITERS | DIED,
                "a second lock of the dead owner was lost",
            )?;
            let Ok(Some(two)) = two else {
                return Err("a locker that comes while the owner dies must wait");
            };
            check(
                first.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0)
                    && lock.word() == second.tid | WAITERS
                    && finish(&second, two) == Ok(true),
                "the new owner could not pass the lock on",
            )?;
            // Nobody can wait for a dead owner.
            lock.set(owner.tid);
            check(
                matches!(lock.lock(&first)?, Err(narf_lib::errno::ESRCH)),
                "a lock of a dead owner must be ESRCH",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_owner_dies);

/// Between an owner's death and the moment when the next one writes the word, it
/// must say that the owner died and name nobody ([4] and [7] in
/// `attach_to_pi_state`).
fn smoke_abi_futex_pi_lock_during_handover() -> TestResult {
    with_setup(|| {
        let (owner, first, late) = (
            Thread::new(0x2_0041),
            Thread::new(0x2_0042),
            Thread::new(0x2_0043),
        );
        let lock = Lock::new(owner.tid);
        let one = lock.wait(&first)?;
        futex_pi::exit(owner.id());
        check(
            matches!(lock.lock(&late)?, Err(narf_lib::errno::EINVAL)),
            "a word that names a dead owner must be EINVAL",
        )?;
        lock.set(WAITERS | DIED);
        let two = lock.wait(&late)?;
        check(!two.granted(), "two threads have the lock")?;
        check(
            finish(&first, one) == Ok(true) && lock.word() == first.tid | WAITERS | DIED,
            "the lock was not received",
        )?;
        // A word that names somebody else than the owner ([9]/[10]).
        lock.set(late.tid | WAITERS);
        let third = Thread::new(0x2_0044);
        check(
            matches!(lock.lock(&third)?, Err(narf_lib::errno::EINVAL)),
            "a word that names the wrong owner must be EINVAL",
        )?;
        check(
            late.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(EINVAL),
            "an unlock by whoever the word names wrongly must be EINVAL",
        )?;
        check(finish(&late, two) == Ok(false), "the lock was given away")
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_lock_during_handover);

/// `rt_mutex_steal`: until the first waiter has taken the lock that an unlock
/// left to it, a thread of higher priority may come first. The waiter then waits
/// on, and no word names one that gave up (`fixup_pi_owner`).
fn smoke_abi_futex_pi_steal() -> TestResult {
    struct Woken(AtomicU32);
    impl alloc::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    with_setup(|| {
        let threads: [Thread; 5] = core::array::from_fn(|i| Thread::new(0x2_00a1 + i as u32));
        let [owner, first, second, equal, urgent] = &threads;
        for thread in [first, second, equal] {
            thread.set_priority(10);
        }
        urgent.set_priority(50);
        let unlock = |thread: &Thread, lock: &Lock| thread.run(|| lock.op(FUTEX_UNLOCK_PI));
        for op in [FUTEX_LOCK_PI, FUTEX_TRYLOCK_PI] {
            let lock = Lock::new(owner.tid);
            let one = lock.wait(first)?;
            check(
                urgent.run(|| lock.op(FUTEX_TRYLOCK_PI)) == Some(EAGAIN)
                    && unlock(owner, &lock) == Some(0)
                    && equal.run(|| lock.op(FUTEX_TRYLOCK_PI)) == Some(EAGAIN),
                "a lock that is held, or left to a waiter, was given away",
            )?;
            check(
                urgent.run(|| lock.op(op)) == Some(0)
                    && lock.word() == urgent.tid | WAITERS
                    && !one.granted(),
                "a thread of higher priority must get the lock first",
            )?;
            check(
                unlock(first, &lock) == Some(EPERM)
                    && unlock(urgent, &lock) == Some(0)
                    && lock.word() == first.tid | WAITERS
                    && one.granted()
                    && urgent.run(|| lock.op(op)) != Some(0)
                    && finish(first, one) == Ok(true)
                    && unlock(first, &lock) == Some(0)
                    && lock.word() == 0,
                "the waiter must get the lock next, and then keep it",
            )?;
        }

        // Another waiter gets more important than the one that the word names.
        let lock = Lock::new(owner.tid);
        let one = lock.wait(first)?;
        let two = lock.wait(second)?;
        let woken = [(); 2].map(|()| Arc::new(Woken(AtomicU32::new(0))));
        one.arm(&woken[0].clone().into());
        two.arm(&woken[1].clone().into());
        let wakes = || [0, 1].map(|i: usize| woken[i].0.load(Ordering::SeqCst));
        check(
            unlock(owner, &lock) == Some(0)
                && lock.word() == first.tid | WAITERS
                && wakes() == [1, 0],
            "the unlock did not wake the first waiter",
        )?;
        second.set_priority(20);
        check(
            wakes() == [1, 1] && !one.granted(),
            "the waiter whose turn it is now was not woken",
        )?;
        check(
            finish(first, one) == Ok(false) && lock.word() == second.tid | WAITERS,
            "the word names a thread that gave up",
        )?;
        check(
            finish(second, two) == Ok(true)
                && lock.word() == second.tid | WAITERS
                && unlock(second, &lock) == Some(0)
                && lock.word() == 0,
            "the lock was not received",
        )?;

        // One that is dropped when it is its turn.
        let lock = Lock::new(owner.tid);
        let one = lock.wait(second)?;
        let two = lock.wait(first)?;
        two.arm(&woken[0].clone().into());
        check(unlock(owner, &lock) == Some(0), "the unlock failed")?;
        core::mem::forget(one);
        futex_pi::forget_task(second.id());
        check(
            wakes() == [2, 1]
                && finish(first, two) == Ok(true)
                && lock.word() == first.tid | WAITERS | DIED,
            "a lock that was left to a dropped task was lost",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_steal);

/// `futex_exec_release`: the locks of the program that an exec ends go to their
/// waiters, and the thread can own others afterwards.
fn smoke_abi_futex_pi_owner_execs() -> TestResult {
    with_setup(|| {
        let (owner, first) = (Thread::new(0x2_0051), Thread::new(0x2_0052));
        let lock = Lock::new(owner.tid);
        let one = lock.wait(&first)?;
        owner.run(|| exec_mm_release(owner.id()));
        check(
            one.granted() && finish(&first, one) == Ok(true),
            "an exec kept a lock of the old program",
        )?;
        let lock = Lock::new(owner.tid);
        let one = lock.wait(&first)?;
        check(
            owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0) && finish(&first, one) == Ok(true),
            "a thread could not own a lock after an exec",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_owner_execs);

/// A task that the executor drops in the middle of FUTEX_LOCK_PI must not keep
/// the lock from the others.
fn smoke_abi_futex_pi_waiter_is_dropped() -> TestResult {
    with_setup(|| {
        let (owner, first, second) = (
            Thread::new(0x2_0061),
            Thread::new(0x2_0062),
            Thread::new(0x2_0063),
        );
        // While it waits.
        let lock = Lock::new(owner.tid);
        let one = lock.wait(&first)?;
        let two = lock.wait(&second)?;
        core::mem::forget(one);
        futex_pi::forget_task(first.id());
        check(
            owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0)
                && two.granted()
                && finish(&second, two) == Ok(true),
            "a dropped waiter is still in the queue",
        )?;
        // With the lock granted and not received.
        let (owner, first, second) = (
            Thread::new(0x2_0064),
            Thread::new(0x2_0065),
            Thread::new(0x2_0066),
        );
        let lock = Lock::new(owner.tid);
        let one = lock.wait(&first)?;
        let two = lock.wait(&second)?;
        check(
            owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0) && one.granted(),
            "the first waiter did not get the lock",
        )?;
        core::mem::forget(one);
        futex_pi::forget_task(first.id());
        check(
            two.granted()
                && finish(&second, two) == Ok(true)
                && lock.word() == second.tid | WAITERS | DIED,
            "a lock granted to a dropped task was lost",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_waiter_is_dropped);

/// Threads that wait for each other's locks in a circle.
fn smoke_abi_futex_pi_deadlock() -> TestResult {
    with_setup(|| {
        let (a, b, c) = (
            Thread::new(0x2_0071),
            Thread::new(0x2_0072),
            Thread::new(0x2_0073),
        );
        let (of_a, of_b, of_c) = (Lock::new(a.tid), Lock::new(b.tid), Lock::new(c.tid));
        let a_waits = of_b.wait(&a)?;
        let b_waits = of_c.wait(&b)?;
        check(
            !a_waits.deadlocks() && !b_waits.deadlocks(),
            "a chain without a circle is no deadlock",
        )?;
        check(
            c.run(|| of_a.op(FUTEX_LOCK_PI)) == Some(EDEADLK),
            "a circle of three waiters must be EDEADLK",
        )?;
        // A trylock does not wait, so it cannot deadlock.
        check(
            c.run(|| of_a.op(FUTEX_TRYLOCK_PI)) == Some(EAGAIN),
            "a trylock must be EWOULDBLOCK",
        )?;
        check(
            c.run(|| of_c.op(FUTEX_UNLOCK_PI)) == Some(0) && finish(&b, b_waits) == Ok(true),
            "the locks did not work after the deadlock",
        )?;
        check(
            b.run(|| of_a.op(FUTEX_LOCK_PI)) == Some(EDEADLK),
            "a circle of two waiters must be EDEADLK",
        )?;
        check(finish(&a, a_waits) == Ok(false), "the lock was given away")
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_deadlock);

/// The waiters queue by real-time priority, and those of one priority in the
/// order in which they came.
fn smoke_abi_futex_pi_waiter_order() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 6] = core::array::from_fn(|i| Thread::new(0x2_0081 + i as u32));
        let [owner, plain, low, low_too, high, raised] = &threads;
        low.set_priority(10);
        low_too.set_priority(10);
        high.set_priority(50);
        let lock = Lock::new(owner.tid);
        let mut waiting = alloc::vec::Vec::new();
        for thread in [raised, plain, low, high, low_too] {
            waiting.push((thread, lock.wait(thread)?));
        }
        // `rt_mutex_adjust_pi`, for one that waits already.
        raised.set_priority(30);
        let mut last = owner;
        for next in [high, raised, low, low_too, plain] {
            check(
                last.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0)
                    && lock.word() == next.tid | WAITERS,
                "the lock went to the wrong waiter",
            )?;
            let at = waiting
                .iter()
                .position(|(thread, _)| thread.tid == next.tid);
            let (_, waiter) = waiting.remove(at.ok_or("a waiter was lost")?);
            check(
                finish(next, waiter) == Ok(true),
                "the lock was not received",
            )?;
            last = next;
        }
        check(
            last.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0) && lock.word() == 0,
            "the last unlock must clear the word",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_waiter_order);

/// `rt_mutex_adjust_prio_chain`: an owner runs at the priority of its most
/// important waiter, and so does whoever it waits for.
fn smoke_abi_futex_pi_priority_inheritance() -> TestResult {
    with_setup(|| {
        let threads: [Thread; 5] = core::array::from_fn(|i| Thread::new(0x2_0091 + i as u32));
        let [holder, middle, high, higher, plain] = &threads;
        high.set_priority(40);
        higher.set_priority(60);
        let runs_at = |thread: &Thread, priority: u8| {
            rt_priority_of(thread.id()) == priority && thread.scheduled_at() == Some(priority)
        };
        let (inner, outer) = (Lock::new(holder.tid), Lock::new(middle.tid));
        let middle_waits = inner.wait(middle)?;
        let plain_waits = outer.wait(plain)?;
        check(
            runs_at(holder, 0) && runs_at(middle, 0),
            "a waiter without a real-time priority has none to lend",
        )?;
        let high_waits = outer.wait(high)?;
        check(
            runs_at(middle, 40) && runs_at(holder, 40),
            "the priority was not lent along the chain",
        )?;
        let higher_waits = outer.wait(higher)?;
        check(
            runs_at(middle, 60) && runs_at(holder, 60),
            "a more important waiter did not count",
        )?;
        // Its policy is its own business.
        check(
            crate::handlers::__test_sched_policy_of(holder.id()) == 0,
            "the owner's policy changed",
        )?;
        check(
            finish(higher, higher_waits) == Ok(false) && runs_at(middle, 40) && runs_at(holder, 40),
            "the priority of a waiter that gave up was kept",
        )?;
        high.set_priority(45);
        check(
            runs_at(middle, 45) && runs_at(holder, 45),
            "the new priority of a waiter was not passed on",
        )?;
        // An owner that is more important than its waiters.
        crate::handlers::__test_set_sched_param(holder.id(), 70);
        check(
            rt_priority_of(holder.id()) == 70,
            "the owner lost its own priority",
        )?;
        crate::handlers::__test_set_sched_param(holder.id(), 0);

        check(
            holder.run(|| inner.op(FUTEX_UNLOCK_PI)) == Some(0)
                && runs_at(holder, 0)
                && runs_at(middle, 45),
            "an unlock must give the priority back",
        )?;
        check(
            finish(middle, middle_waits) == Ok(true),
            "the lock was not received",
        )?;
        // The next owner inherits from those that still wait.
        let higher_waits = outer.wait(higher)?;
        higher.set_priority(0);
        check(
            runs_at(middle, 45),
            "a waiter's lower priority did not count",
        )?;
        check(
            middle.run(|| outer.op(FUTEX_UNLOCK_PI)) == Some(0)
                && runs_at(middle, 0)
                && finish(high, high_waits) == Ok(true),
            "the most important waiter must get the lock",
        )?;
        higher.set_priority(60);
        check(
            rt_priority_of(high.id()) == 60,
            "the new owner did not inherit from the waiter",
        )?;
        // And the dead lend and borrow nothing.
        futex_pi::exit(high.id());
        check(
            rt_priority_of(high.id()) == 45 && higher_waits.granted(),
            "a dead owner kept a priority or a lock",
        )?;
        check(
            finish(higher, higher_waits) == Ok(true) && finish(plain, plain_waits) == Ok(false),
            "the lock was not received",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_priority_inheritance);

/// `FUTEX_WAKE` and the like do not work on a PI futex, nor PI operations on one
/// that FUTEX_WAIT is used on.
fn smoke_abi_futex_pi_mixed_operations() -> TestResult {
    with_setup(|| {
        const PLAIN: u64 = 0x7e_0061;
        let (owner, first) = (Thread::new(0x2_00a1), Thread::new(0x2_00a2));
        let lock = Lock::new(owner.tid);
        let other = Lock::new(0);
        let plain_wait = |tid: u64| {
            let waker = core::task::Waker::noop().clone();
            crate::handlers::__test_futex_register_current(true, lock.at(), u32::MAX, tid, waker)
                .map_err(|_| "a plain waiter was not queued")
        };
        let plain_left = || crate::handlers::__test_futex_drop_current(true, lock.at(), PLAIN);
        let pair = |op: u64, val: u64, val2: u64, val3: u64| {
            let args = SyscallArgs {
                arg0: lock.at(),
                arg1: op | PRIVATE,
                arg2: val,
                arg3: val2,
                arg4: other.at(),
                arg5: val3,
            };
            call(Syscall::Futex.raw(), args)
        };
        let run = || {
            // First a plain waiter: no PI operation gets past it.
            plain_wait(PLAIN)?;
            check(
                matches!(lock.lock(&first)?, Err(narf_lib::errno::EINVAL))
                    && owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(EINVAL)
                    && lock.word() == owner.tid,
                "a PI operation on a futex with a plain waiter must be EINVAL",
            )?;
            plain_left();
            // A PI locker: nobody else may wake it, or move it.
            let one = lock.wait(&first)?;
            check(
                pair(FUTEX_WAKE, 1, 0, 0) == Some(EINVAL)
                    && pair(FUTEX_WAKE, 8, 0, 0) == Some(EINVAL),
                "FUTEX_WAKE on a PI futex must be EINVAL",
            )?;
            let word = u64::from(lock.word());
            check(
                pair(FUTEX_CMP_REQUEUE, 1, 1, word) == Some(EINVAL)
                    && pair(FUTEX_CMP_REQUEUE, 0, 1, word) == Some(EINVAL),
                "FUTEX_CMP_REQUEUE on a PI futex must be EINVAL",
            )?;
            // FUTEX_OP_ADD 0, FUTEX_OP_CMP_EQ 0
            check(
                pair(FUTEX_WAKE_OP, 1, 1, 1 << 28) == Some(EINVAL),
                "FUTEX_WAKE_OP on a PI futex must be EINVAL",
            )?;
            check(!one.granted(), "a wake gave the lock away")?;
            // A plain waiter behind it, which is not reached.
            plain_wait(PLAIN)?;
            check(
                owner.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(0)
                    && lock.word() == first.tid | WAITERS
                    && finish(&first, one) == Ok(true),
                "a plain waiter behind the first one must not matter",
            )?;
            check(
                first.run(|| lock.op(FUTEX_UNLOCK_PI)) == Some(EINVAL)
                    && lock.word() == first.tid | WAITERS,
                "an unlock must not give the lock to a plain waiter",
            )
        };
        let result = run();
        plain_left();
        result
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_mixed_operations);

/// `attach_to_pi_owner`: a private futex belongs to one address space, and a word
/// that names a task of another one is EPERM.
fn smoke_abi_futex_pi_foreign_owner() -> TestResult {
    /// The address space of a task.
    struct Own(narf_scheduler::TaskId);
    impl Drop for Own {
        fn drop(&mut self) {
            narf_scheduler::exit_mm(self.0);
        }
    }
    with_setup(|| {
        let (me, other) = (Thread::new(0x2_00b1), Thread::new(0x2_00b2));
        let tid = u64::from(other.tid);
        crate::handlers::__test_register_thread(tid, other.id(), tid);
        // SAFETY: paging is on, and nothing ever runs in it.
        let space = unsafe { narf_memory::AddressSpace::new_for_user() }
            .map_err(|_| "an address space for the owner")?;
        let own = Own(narf_scheduler::TaskId(other.id()));
        narf_scheduler::__test_register_user_address_space(own.0, &Arc::new(space));
        let lock = Lock::new(other.tid);
        me.run(|| {
            check(
                lock.op(FUTEX_LOCK_PI) == Some(EPERM) && lock.op(FUTEX_TRYLOCK_PI) == Some(EPERM),
                "a private lock was attached to a task of another process",
            )
        })?;
        drop(own);
        // Nothing is left of the attempts.
        other.run(|| {
            check(
                lock.op(FUTEX_UNLOCK_PI) == Some(0) && lock.word() == 0,
                "a locker that was refused is still there",
            )
        })
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_foreign_owner);
