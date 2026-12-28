// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SCHED_DEADLINE` tasks and PI futexes (`rt_mutex_setprio`,
//! `rt_waiter_node_less`), by `sched_setattr` and the futex calls.
//!
//! The threads have no slot in the scheduler. `__test_settle` is what a CPU does
//! with one that can run ([`runs`]) or goes to sleep. With those also what
//! `sched_getattr` tells of a reservation that is in use.
use crate::abi_futex_pi_tests::{check, finish, Lock, Thread};
use crate::abi_futex_requeue_pi_tests::{end, requeue, wait, LOCKED, NOT_MOVED};
use crate::abi_test_support::*;
use crate::futex_pi;
use crate::proc_task::priority_of;
use narf_scheduler::deadline::{
    __test_in_force, __test_instance, __test_promised, __test_set_deadline, __test_settle,
    __test_use_up, __test_zero_lag_passes, last_deadline,
};
use narf_scheduler::{user_scheduling, TaskId, UserPolicy};

const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX_TRYLOCK_PI: u64 = 8;
const WAITERS: u32 = 0x8000_0000;
const SCHED_OTHER: u32 = 0;
const SCHED_FIFO: u32 = 1;
const SCHED_DEADLINE: u32 = 6;
const MS: u64 = 1_000_000;

/// `sched_setattr` for `thread`. The times are the runtime, the deadline and the
/// period in ms.
fn setattr(thread: &Thread, policy: u32, priority: u32, times: [u64; 3]) -> bool {
    let mut attr = [0u8; 48];
    attr[0..4].copy_from_slice(&48u32.to_ne_bytes());
    attr[4..8].copy_from_slice(&policy.to_ne_bytes());
    attr[20..24].copy_from_slice(&priority.to_ne_bytes());
    for (time, at) in times.iter().zip([24, 32, 40]) {
        attr[at..at + 8].copy_from_slice(&(time * MS).to_ne_bytes());
    }
    let args = SyscallArgs {
        arg0: u64::from(thread.tid),
        arg1: attr.as_ptr() as u64,
        ..Default::default()
    };
    call(Syscall::SchedSetattr.raw(), args) == Some(0)
}

fn id(thread: &Thread) -> TaskId {
    TaskId(thread.id())
}

/// `thread` runs now, with the policy that it has now.
fn runs(thread: &Thread) {
    __test_settle(id(thread), true);
}

/// A thread that has a reservation, until it is dropped, and gives all of it back
/// then.
struct Reserved(Thread);

impl core::ops::Deref for Reserved {
    type Target = Thread;

    fn deref(&self) -> &Thread {
        &self.0
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        futex_pi::forget_task(self.id());
        let _ = setattr(self, SCHED_OTHER, 0, [0; 3]);
        __test_settle(id(self), false);
        __test_zero_lag_passes(id(self));
    }
}

/// A deadline task that runs and has to be done by `deadline`.
fn reserved(tid: u32, times: [u64; 3], deadline: u64) -> Result<Reserved, &'static str> {
    let thread = Reserved(Thread::new(tid));
    check(
        setattr(&thread, SCHED_DEADLINE, 0, times),
        "sched_setattr did not make a deadline task",
    )?;
    runs(&thread);
    __test_set_deadline(id(&thread), deadline);
    Ok(thread)
}

/// So far ahead that nothing of a test comes after it, in cycles.
fn far() -> u64 {
    narf_time::now_cycles() + narf_time::ns_to_cycles(1_000_000 * MS)
}

/// The parameters of `times` in cycles, as the scheduler has them.
fn in_cycles(times: [u64; 3]) -> Option<(u64, u64, u64)> {
    let [runtime, deadline, period] = times.map(|time| narf_time::ns_to_cycles(time * MS));
    Some((runtime, deadline, period))
}

/// What the scheduler was told to run `thread` as, and `p->prio`.
fn runs_as(thread: &Thread) -> (Option<UserPolicy>, i32) {
    let policy = user_scheduling(id(thread)).map(|config| config.policy);
    (policy, priority_of(thread.id()).prio)
}

const DEADLINE: (Option<UserPolicy>, i32) = (Some(UserPolicy::Deadline), -1);
const NORMAL: (Option<UserPolicy>, i32) = (Some(UserPolicy::Normal), 120);

fn unlock(thread: &Thread, lock: &Lock) -> Option<i64> {
    thread.run(|| lock.op(FUTEX_UNLOCK_PI))
}

/// With nothing promised to anybody before and after `body`.
fn with_deadline_tasks(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let mut before = 0;
    let result = with_setup(|| {
        before = __test_promised();
        body()
    });
    match result {
        TestResult::Pass if __test_promised() != before => {
            TestResult::Fail("bandwidth was lost, or not given back")
        }
        result => result,
    }
}

/// `rt_mutex_setprio` and `is_dl_boosted`: a deadline task that waits makes the
/// owner one, with all of its runtime and its relative deadline from now on. The
/// owner is not throttled, reserves nothing, and is what it was before after the
/// unlock.
fn smoke_abi_futex_pi_deadline_inheritance() -> TestResult {
    with_deadline_tasks(|| {
        const TIMES: [u64; 3] = [10, 500, 1000];
        let owner = Thread::new(0x2_0301);
        let waiter = reserved(0x2_0302, TIMES, far())?;
        let promised = __test_promised();
        let lock = Lock::new(owner.tid);
        runs(&owner);
        let waits = lock.wait(&waiter)?;
        check(
            runs_as(&owner) == DEADLINE && __test_in_force(id(&owner)) == in_cycles(TIMES),
            "a deadline task did not lend the owner its reservation",
        )?;
        check(
            crate::handlers::__test_sched_policy_of(owner.id()) == 0,
            "the owner's policy changed",
        )?;
        let (runtime, relative, _) = in_cycles(TIMES).unwrap_or_default();
        let before = narf_time::now_cycles();
        runs(&owner);
        let after = narf_time::now_cycles();
        let (left, deadline) =
            __test_instance(id(&owner)).ok_or("an owner on a loan is throttled")?;
        check(
            left == runtime as i64
                && (before + relative..=after + relative).contains(&deadline)
                && last_deadline(id(&owner)) == deadline,
            "the owner did not begin with the runtime and the deadline of the waiter",
        )?;
        __test_use_up(id(&owner));
        let next = __test_instance(id(&owner)).ok_or("an owner was throttled")?;
        check(
            next.0 > 0 && next.1 >= deadline,
            "an owner without runtime did not go on in another period",
        )?;
        check(
            __test_promised() == promised,
            "an owner took bandwidth for what it was lent",
        )?;
        check(
            unlock(&owner, &lock) == Some(0)
                && runs_as(&owner) == NORMAL
                && __test_in_force(id(&owner)).is_none(),
            "the owner kept the reservation after the unlock",
        )?;
        runs(&owner);
        check(
            finish(&waiter, waits) == Ok(true) && unlock(&waiter, &lock) == Some(0),
            "the lock was not received",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_deadline_inheritance);

/// `rt_waiter_node_less`: deadline tasks come before all others, the one with the
/// earliest deadline first, and those with the same one as they came. So they do
/// in `rt_mutex_steal`.
fn smoke_abi_futex_pi_deadline_order() -> TestResult {
    with_deadline_tasks(|| {
        const TIMES: [u64; 3] = [10, 1000, 1000];
        let at = far();
        let (owner, plain, fifo) = (
            Thread::new(0x2_0311),
            Thread::new(0x2_0312),
            Thread::new(0x2_0313),
        );
        fifo.set_priority(99);
        let late = reserved(0x2_0314, TIMES, at + 2000)?;
        let early = reserved(0x2_0315, TIMES, at + 1000)?;
        let equal = reserved(0x2_0316, TIMES, at + 1000)?;
        let changes = reserved(0x2_0317, TIMES, at + 3000)?;
        let threads: [&Thread; 6] = [&plain, &fifo, &late, &early, &equal, &changes];
        let lock = Lock::new(owner.tid);
        let mut waiting = alloc::vec::Vec::new();
        for thread in threads {
            waiting.push((thread, lock.wait(thread)?));
        }
        // `rt_mutex_adjust_pi`, for one that waits already.
        __test_set_deadline(id(&changes), at);
        futex_pi::priority_changed(changes.id());
        let order: [&Thread; 6] = [&changes, &early, &equal, &late, &fifo, &plain];
        let mut last = &owner;
        for next in order {
            check(
                unlock(last, &lock) == Some(0) && lock.word() == next.tid | WAITERS,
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
            unlock(last, &lock) == Some(0) && lock.word() == 0,
            "the last unlock must clear the word",
        )?;

        // Until the first waiter has taken the lock.
        let lock = Lock::new(owner.tid);
        let waits = lock.wait(&early)?;
        let try_lock = |thread: &Thread| thread.run(|| lock.op(FUTEX_TRYLOCK_PI));
        check(
            unlock(&owner, &lock) == Some(0)
                && [&fifo, &*late, &*equal].map(try_lock) == [Some(EAGAIN); 3]
                && try_lock(&changes) == Some(0)
                && !waits.granted(),
            "only a task with an earlier deadline may come first",
        )?;
        check(
            unlock(&changes, &lock) == Some(0)
                && finish(&early, waits) == Ok(true)
                && unlock(&early, &lock) == Some(0),
            "the lock was not received",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_deadline_order);

/// `dl_entity_preempt` in `rt_mutex_setprio`, for an owner that is a deadline task
/// itself: only an earlier deadline counts, and what it has left stays.
fn smoke_abi_futex_pi_deadline_owner() -> TestResult {
    with_deadline_tasks(|| {
        const OWN: [u64; 3] = [10, 1000, 1000];
        const LATER: [u64; 3] = [20, 2000, 2000];
        const EARLIER: [u64; 3] = [30, 300, 300];
        let at = far();
        let owner = reserved(0x2_0321, OWN, at + 2000)?;
        let later = reserved(0x2_0322, LATER, at + 3000)?;
        let earlier = reserved(0x2_0323, EARLIER, at + 1000)?;
        let fifo = Thread::new(0x2_0324);
        fifo.set_priority(99);
        let promised = __test_promised();
        let lock = Lock::new(owner.tid);
        let (a, b) = (lock.wait(&later)?, lock.wait(&fifo)?);
        check(
            __test_in_force(id(&owner)) == in_cycles(OWN),
            "a waiter with a later deadline counted",
        )?;
        let c = lock.wait(&earlier)?;
        let has = __test_instance(id(&owner));
        runs(&owner);
        check(
            __test_in_force(id(&owner)) == in_cycles(EARLIER) && __test_instance(id(&owner)) == has,
            "an owner did not get the parameters of a waiter, or lost what it had left",
        )?;
        __test_use_up(id(&owner));
        let next = __test_instance(id(&owner)).ok_or("an owner was throttled")?;
        let (_, _, period) = in_cycles(EARLIER).unwrap_or_default();
        check(
            next.1 > at + 2000 && (next.1 - at - 2000) % period == 0,
            "an owner did not go on with the period that it was lent",
        )?;
        check(
            finish(&earlier, c) == Ok(false) && __test_in_force(id(&owner)) == in_cycles(LATER),
            "the next waiter does not count when the first one gives up",
        )?;
        check(
            unlock(&owner, &lock) == Some(0)
                && __test_in_force(id(&owner)) == in_cycles(OWN)
                && runs_as(&owner) == DEADLINE
                && __test_promised() == promised,
            "an owner did not get its own reservation back",
        )?;
        check(
            finish(&later, a) == Ok(true) && finish(&fifo, b) == Ok(false),
            "the lock was not received",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_deadline_owner);

/// `rt_mutex_adjust_prio_chain`: a loan goes on to whoever the owner waits for
/// (`pi_task->dl.pi_se`), and so do other parameters of the lender, which waits
/// and keeps its deadline.
fn smoke_abi_futex_pi_deadline_chain() -> TestResult {
    with_deadline_tasks(|| {
        const TIMES: [u64; 3] = [10, 1000, 1000];
        const OTHER: [u64; 3] = [20, 500, 2000];
        let (holder, middle) = (Thread::new(0x2_0331), Thread::new(0x2_0332));
        let waiter = reserved(0x2_0333, TIMES, far())?;
        let (inner, outer) = (Lock::new(holder.tid), Lock::new(middle.tid));
        let middle_waits = inner.wait(&middle)?;
        let waits = outer.wait(&waiter)?;
        let has = |times: [u64; 3]| {
            [&middle, &holder].iter().all(|thread| {
                runs_as(thread) == DEADLINE && __test_in_force(id(thread)) == in_cycles(times)
            })
        };
        check(has(TIMES), "a loan did not go on along the chain")?;
        runs(&holder);
        let instance = __test_instance(id(&holder));
        check(
            setattr(&waiter, SCHED_DEADLINE, 0, OTHER) && has(OTHER),
            "other parameters of a waiter did not reach the holders",
        )?;
        runs(&holder);
        check(
            __test_instance(id(&holder)) == instance,
            "other parameters of a waiter began another period",
        )?;
        check(
            setattr(&waiter, SCHED_FIFO, 40, [0; 3])
                && [&middle, &holder]
                    .iter()
                    .all(|thread| runs_as(thread) == (Some(UserPolicy::Fifo), 59)),
            "a waiter that is a realtime task now still lends a reservation",
        )?;
        check(
            setattr(&waiter, SCHED_DEADLINE, 0, TIMES) && has(TIMES),
            "a waiter that became a deadline task has nothing to lend",
        )?;
        check(
            finish(&waiter, waits) == Ok(false)
                && runs_as(&middle) == NORMAL
                && runs_as(&holder) == NORMAL,
            "a waiter that gave up still lends its reservation",
        )?;
        check(
            finish(&middle, middle_waits) == Ok(false),
            "the lock was given away",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_deadline_chain);

/// `sched_setattr` for an owner on a loan (`rt_effective_prio`,
/// `__setscheduler_dl_pi`): its new policy counts after the unlock, and the
/// bandwidth of a deadline task that gets another policy stays until then.
fn smoke_abi_futex_pi_deadline_setattr_of_owner() -> TestResult {
    with_deadline_tasks(|| {
        const OWN: [u64; 3] = [10, 1000, 1000];
        const LENT: [u64; 3] = [20, 500, 500];
        let at = far();
        let promised = __test_promised;
        let waiter = reserved(0x2_0341, LENT, at + 2000)?;
        let base = promised();

        let owner = Thread::new(0x2_0342);
        let lock = Lock::new(owner.tid);
        let waits = lock.wait(&waiter)?;
        runs(&owner);
        check(
            setattr(&owner, SCHED_FIFO, 50, [0; 3])
                && runs_as(&owner) == DEADLINE
                && crate::handlers::__test_sched_policy_of(owner.id()) == 1,
            "a new policy ended a loan, or was not taken",
        )?;
        // A child is what its parent is without a loan.
        let child = Thread::new(0x2_0343);
        crate::handlers::__test_sched_fork(owner.id(), child.id());
        check(
            runs_as(&child) == (Some(UserPolicy::Fifo), 49),
            "a child inherited what its parent was lent",
        )?;
        check(
            unlock(&owner, &lock) == Some(0)
                && runs_as(&owner) == (Some(UserPolicy::Fifo), 49)
                && finish(&waiter, waits) == Ok(true)
                && unlock(&waiter, &lock) == Some(0),
            "the new policy does not count after the unlock",
        )?;

        // An owner with an earlier deadline than the waiter's needs no loan until
        // it is no deadline task any more.
        let owner = reserved(0x2_0344, OWN, at + 1000)?;
        let both = promised();
        let lock = Lock::new(owner.tid);
        let waits = lock.wait(&waiter)?;
        check(
            both > base && __test_in_force(id(&owner)) == in_cycles(OWN),
            "a waiter with a later deadline counted",
        )?;
        check(
            setattr(&owner, SCHED_OTHER, 0, [0; 3])
                && runs_as(&owner) == DEADLINE
                && __test_in_force(id(&owner)) == in_cycles(LENT),
            "an owner that is no deadline task any more has no loan",
        )?;
        runs(&owner);
        check(
            promised() == both,
            "a task that is still a deadline task gave its bandwidth back",
        )?;
        check(
            unlock(&owner, &lock) == Some(0) && runs_as(&owner) == NORMAL,
            "an owner is still a deadline task after the unlock",
        )?;
        runs(&owner);
        __test_zero_lag_passes(id(&owner));
        check(
            promised() == base,
            "the bandwidth was not given back after the unlock",
        )?;
        check(
            finish(&waiter, waits) == Ok(true),
            "the lock was not received",
        )
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_pi_deadline_setattr_of_owner
);

/// FUTEX_CMP_REQUEUE_PI moves a deadline task first, and has it lend the owner its
/// reservation as FUTEX_LOCK_PI does (`rt_mutex_start_proxy_lock`).
fn smoke_abi_futex_pi_deadline_requeue() -> TestResult {
    with_deadline_tasks(|| {
        const TIMES: [u64; 3] = [10, 1000, 1000];
        let (owner, fifo) = (Thread::new(0x2_0361), Thread::new(0x2_0362));
        fifo.set_priority(99);
        let waiter = reserved(0x2_0363, TIMES, far())?;
        let (cond, mutex) = (Lock::new(1), Lock::new(owner.tid));
        let first = wait(&fifo, &cond, &mutex)?;
        let second = wait(&waiter, &cond, &mutex)?;
        check(runs_as(&owner) == NORMAL, "a waiter lends too early")?;
        check(
            requeue(&cond, &mutex, 0) == Some(1)
                && runs_as(&owner) == DEADLINE
                && __test_in_force(id(&owner)) == in_cycles(TIMES),
            "a deadline task was not moved first, or lends nothing",
        )?;
        check(
            unlock(&owner, &mutex) == Some(0)
                && runs_as(&owner) == NORMAL
                && end(&waiter, second) == LOCKED
                && end(&fifo, first) == NOT_MOVED,
            "the mutex did not go to the deadline task",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_deadline_requeue);

/// The dead lend and borrow nothing: an owner that exits, and a waiter that is
/// dropped.
fn smoke_abi_futex_pi_deadline_exit() -> TestResult {
    with_deadline_tasks(|| {
        const TIMES: [u64; 3] = [10, 1000, 1000];
        let (owner, next) = (Thread::new(0x2_0351), Thread::new(0x2_0352));
        let waiter = reserved(0x2_0353, TIMES, far())?;
        let lock = Lock::new(owner.tid);
        let waits = lock.wait(&waiter)?;
        check(runs_as(&owner) == DEADLINE, "a waiter lends nothing")?;
        futex_pi::exit(owner.id());
        check(
            runs_as(&owner) == NORMAL && waits.granted(),
            "a dead owner kept a loan or a lock",
        )?;
        check(
            finish(&waiter, waits) == Ok(true) && unlock(&waiter, &lock) == Some(0),
            "the lock was not received",
        )?;
        let lock = Lock::new(next.tid);
        core::mem::forget(lock.wait(&waiter)?);
        check(runs_as(&next) == DEADLINE, "a waiter lends nothing")?;
        futex_pi::forget_task(waiter.id());
        check(
            runs_as(&next) == NORMAL && unlock(&next, &lock) == Some(0),
            "a waiter that is gone still lends its reservation",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_pi_deadline_exit);

/// The runtime and the deadline that `sched_getattr` has for `thread`.
fn getattr(thread: &Thread, flags: u64) -> Result<(i64, u64), Option<i64>> {
    let mut attr = [0u8; 48];
    let args = SyscallArgs {
        arg0: u64::from(thread.tid),
        arg1: attr.as_mut_ptr() as u64,
        arg2: attr.len() as u64,
        arg3: flags,
        ..Default::default()
    };
    match call(Syscall::SchedGetattr.raw(), args) {
        Some(0) => {}
        other => return Err(other),
    }
    // The first one is below zero after an overrun.
    let [runtime, deadline] = [24, 32].map(|at| {
        let mut time = [0u8; 8];
        time.copy_from_slice(&attr[at..at + 8]);
        u64::from_ne_bytes(time)
    });
    Ok((runtime as i64, deadline))
}

/// `SCHED_GETATTR_FLAG_DL_DYNAMIC`: what is left of the runtime, and the absolute
/// deadline on `CLOCK_MONOTONIC`. Only of a deadline task, and there is no other
/// flag.
fn smoke_abi_sched_getattr_dl_dynamic() -> TestResult {
    const DYNAMIC: u64 = 1;
    with_deadline_tasks(|| {
        const TIMES: [u64; 3] = [10, 500, 1000];
        let plain = Thread::new(0x2_0371);
        check(
            getattr(&plain, DYNAMIC) == Err(Some(EINVAL)),
            "an ordinary task has a deadline",
        )?;
        let thread = Reserved(Thread::new(0x2_0372));
        let before = narf_time::monotonic_ns();
        check(
            setattr(&thread, SCHED_DEADLINE, 0, TIMES),
            "sched_setattr did not make a deadline task",
        )?;
        runs(&thread);
        let after = narf_time::monotonic_ns();
        let (left, deadline) =
            getattr(&thread, DYNAMIC).map_err(|_| "sched_getattr refused a deadline task")?;
        // The scheduler counts in cycles, which are not steered as the clock is.
        let near = (before + 499 * MS)..=(after + 501 * MS);
        check(
            (9 * MS as i64..11 * MS as i64).contains(&left) && near.contains(&deadline),
            "sched_getattr does not tell of the present period",
        )?;
        __test_use_up(id(&thread));
        let (left, _) =
            getattr(&thread, DYNAMIC).map_err(|_| "sched_getattr refused a deadline task")?;
        check(left <= 0, "a task that used its runtime up has some left")?;
        check(
            getattr(&thread, 0) == Ok((10 * MS as i64, 500 * MS))
                && getattr(&thread, 2) == Err(Some(EINVAL))
                && getattr(&thread, 3) == Err(Some(EINVAL)),
            "sched_getattr without the flag, or with another one",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_sched_getattr_dl_dynamic);
