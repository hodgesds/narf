// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The order in which threads wait on a futex (`__futex_queue`), as the
//! operations that wake or move them show it.
use super::*;
use crate::abi_futex_pi_tests::{check, finish, Lock, Thread};
use crate::abi_test_support::{call, kernel_test_in, with_setup, TestResult, FAKE_TASK};
use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;

const FUTEX2_FLAGS: u64 = handler_sys_futex_wait::FUTEX2_SIZE_U32 | FUTEX_PRIVATE;

type Outcome<T> = Result<T, &'static str>;

/// Enough words for a pair in each of two buckets, and for one in the same.
struct Words(Vec<AtomicU32>);

impl Words {
    fn new() -> Self {
        Self((0..4096).map(|_| AtomicU32::new(0)).collect())
    }

    fn at(&self, index: usize) -> u64 {
        &self.0[index] as *const AtomicU32 as u64
    }

    /// The address of another word, whose waiters are in the bucket of those on
    /// the first word or in another one.
    fn other(&self, same_bucket: bool) -> Outcome<u64> {
        let bucket = |uaddr| get_futex_key(true, uaddr).map(futex_bucket_index);
        let first = bucket(self.at(0));
        let mut others = (1..self.0.len()).map(|index| self.at(index));
        let found = others.find(|&uaddr| (bucket(uaddr) == first) == same_bucket);
        found.ok_or("no word with such a bucket")
    }
}

/// FUTEX_WAIT of `thread` on the words at `uaddrs` up to where it sleeps.
fn wait(thread: &Thread, uaddrs: &[u64]) -> Outcome<Arc<FutexQ>> {
    let keys = uaddrs.iter().map(|&uaddr| get_futex_key(true, uaddr));
    let keys: Vec<FutexKey> = keys.collect::<Result<_, _>>().map_err(|_| "no futex key")?;
    let q = Arc::new(FutexQ::new(keys.iter().copied()));
    for (index, &key) in keys.iter().enumerate() {
        let waker = core::task::Waker::noop().clone();
        futex_queue(key, thread.id(), index, waker, FUTEX_BITSET_MATCH_ANY, &q);
    }
    Ok(q)
}

/// Those that `wake` wakes.
fn woken(waits: &[Arc<FutexQ>], wake: impl FnOnce() -> Option<i64>) -> Outcome<Vec<usize>> {
    let asleep: Vec<usize> = (0..waits.len())
        .filter(|&i| !waits[i].has_woken())
        .collect();
    let count = wake();
    let woken: Vec<usize> = asleep
        .into_iter()
        .filter(|&i| waits[i].has_woken())
        .collect();
    check(
        count == Some(woken.len() as i64),
        "a wake must return how many it woke",
    )?;
    Ok(woken)
}

fn futex(uaddr: u64, op: u64, val: u64, val2: u64, uaddr2: u64, val3: u64) -> Option<i64> {
    let args = SyscallArgs {
        arg0: uaddr,
        arg1: op | FUTEX_PRIVATE,
        arg2: val,
        arg3: val2,
        arg4: uaddr2,
        arg5: val3,
    };
    call(Syscall::Futex.raw(), args)
}

fn wake_one(uaddr: u64) -> Option<i64> {
    futex(uaddr, FUTEX_WAKE, 1, 0, 0, 0)
}

fn threads(first_tid: u32, priorities: &[i32]) -> Vec<Thread> {
    let threads = priorities.iter().zip(first_tid..).map(|(&priority, tid)| {
        let thread = Thread::new(tid);
        thread.set_priority(priority);
        thread
    });
    threads.collect()
}

/// `min(current->normal_prio, MAX_RT_PRIO)`: the higher a real-time priority, the
/// earlier its turn; everybody else is behind them, whatever their nice value.
/// Equals are woken in the order in which they came.
fn smoke_abi_futex_wake_order() -> TestResult {
    const ORDER: [usize; 7] = [5, 3, 1, 4, 6, 0, 2];
    with_setup(|| {
        let threads = threads(0x2_0201, &[0, 20, 0, 50, 20, 99, 1]);
        let words = Words::new();
        let (uaddr, other) = (words.at(0), words.other(false)?);
        let _ = write_nice_raw(threads[2].id(), -20);
        // `*uaddr2 = 0`, and the second wake if that was 0 before.
        let wake_op = 0;
        let wakes: [(usize, &dyn Fn() -> Option<i64>); 7] = [
            (1, &|| wake_one(uaddr)),
            (3, &|| futex(uaddr, FUTEX_WAKE, 3, 0, 0, 0)),
            (1, &|| futex(uaddr, FUTEX_WAKE_BITSET, 1, 0, 0, 1)),
            (2, &|| {
                let args = SyscallArgs {
                    arg0: uaddr,
                    arg1: u64::from(u32::MAX),
                    arg2: 2,
                    arg3: FUTEX2_FLAGS,
                    ..Default::default()
                };
                call(Syscall::FutexWake.raw(), args)
            }),
            (2, &|| futex(uaddr, FUTEX_WAKE_OP, 2, 0, other, wake_op)),
            (2, &|| futex(other, FUTEX_WAKE_OP, 1, 2, uaddr, wake_op)),
            (1, &|| futex(uaddr, FUTEX_REQUEUE, 1, 0, other, 0)),
        ];
        for (at_once, wake) in wakes {
            let waits = threads.iter().map(|thread| wait(thread, &[uaddr]));
            let waits = waits.collect::<Outcome<Vec<_>>>()?;
            // The place is that of the priority with which they went to sleep.
            threads[0].set_priority(90);
            for turn in ORDER.chunks(at_once) {
                let mut expected = turn.to_vec();
                expected.sort_unstable();
                check(
                    woken(&waits, wake)? == expected,
                    "waiters must be woken by priority, and then in their order",
                )?;
            }
            check(wake() == Some(0), "somebody was left")?;
            threads[0].set_priority(0);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_wake_order);

/// A requeue takes waiters in the same order. In another bucket each goes to the
/// place of its priority, behind its equals. In the same bucket it keeps its
/// place among all that wait there, and so may be in front of its equals.
fn smoke_abi_futex_requeue_order() -> TestResult {
    with_setup(|| {
        let threads = threads(0x2_0211, &[0, 20, 0, 50, 20, 99, 1, 0, 20]);
        let words = Words::new();
        for same_bucket in [false, true] {
            let (uaddr, uaddr2) = (words.at(0), words.other(same_bucket)?);
            let mut waits = Vec::new();
            for (index, thread) in threads.iter().enumerate() {
                waits.push(wait(thread, &[if index < 7 { uaddr } else { uaddr2 }])?);
            }
            let op = match same_bucket {
                true => FUTEX_CMP_REQUEUE,
                false => FUTEX_REQUEUE,
            };
            check(
                futex(uaddr, op, 1, 3, uaddr2, 0) == Some(4)
                    && (0..9).filter(|&i| waits[i].has_woken()).eq([5]),
                "a requeue must wake the first waiter",
            )?;
            let there = match same_bucket {
                true => [3, 1, 4, 8, 7],
                false => [3, 8, 1, 4, 7],
            };
            for first in there {
                check(
                    woken(&waits, || wake_one(uaddr2))? == [first],
                    "requeued waiters are in the wrong place",
                )?;
            }
            for first in [6, 0, 2] {
                check(
                    woken(&waits, || wake_one(uaddr))? == [first],
                    "a requeue moved the wrong waiters",
                )?;
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_requeue_order);

/// futex_waitv queues the thread on every word, and the park of the older
/// execution model has the same queue.
fn smoke_abi_futex_wait_order_of_other_waits() -> TestResult {
    with_setup(|| {
        let threads = threads(0x2_0221, &[0, 30, 40]);
        let [plain, vector, parked] = &threads[..] else {
            return Err("no threads");
        };
        let words = Words::new();
        let uaddrs = [words.at(0), words.other(false)?];
        for uaddr in uaddrs {
            let first = wait(plain, &[uaddr])?;
            let several = wait(vector, &uaddrs)?;
            let key = get_futex_key(true, uaddr).map_err(|_| "no futex key")?;
            let waker = core::task::Waker::noop().clone();
            futex_register_waiter_key(key, parked.id(), waker);
            let queued = {
                let queue = futex_wait_bucket(key).values.lock();
                let waiters = queue.iter().filter(|(_, waiter)| waiter.key == key);
                waiters.map(|(_, waiter)| waiter.tid).collect::<Vec<_>>()
            };
            check(
                queued == [parked.id(), vector.id(), plain.id()],
                "a wait was not queued by its priority",
            )?;
            futex_drop_waiter_key(key, parked.id());
            let waits = [first, several];
            check(
                woken(&waits, || wake_one(uaddr))? == [1]
                    && woken(&waits, || wake_one(uaddr))? == [0],
                "futex_waitv was not woken in its turn",
            )?;
            futex_unqueue_multiple(&waits[1], 2, vector.id());
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_wait_order_of_other_waits
);

/// The priority of a wait is the thread's own, wherever that came from. What a
/// PI futex lends it does not count.
fn smoke_abi_futex_wait_priority() -> TestResult {
    // Without an entry in the scheduler, like the parent. With one it would need
    // a parent that may give it a real-time priority.
    const CHILD: u64 = 0x2_0230;
    with_setup(|| {
        let threads = threads(0x2_0231, &[0, 60]);
        let [child, lender] = &threads[..] else {
            return Err("no threads");
        };
        let priority = crate::futex_pi::normal_priority;
        let set = |policy: i32, priority: i32| {
            let args = SyscallArgs {
                arg1: policy as u64,
                arg2: &priority as *const i32 as u64,
                ..Default::default()
            };
            call(Syscall::SchedSetScheduler.raw(), args) == Some(0)
        };
        check(
            set(SCHED_FIFO, 35) && priority(FAKE_TASK) == 35,
            "sched_setscheduler did not change the priority",
        )?;
        let _forked = crate::task::Task::new_registered(CHILD, CHILD);
        let result = (|| {
            sched_fork(FAKE_TASK, CHILD);
            check(
                priority(CHILD) == 35,
                "a child did not inherit the priority",
            )?;
            check(
                set(SCHED_OTHER, 0) && priority(FAKE_TASK) == 0 && priority(CHILD) == 35,
                "a thread that is not real-time any more kept its priority",
            )?;
            sched_exec_adopt(FAKE_TASK, CHILD);
            check(
                priority(CHILD) == 0,
                "a thread kept its priority where an exec gave it another one",
            )
        })();
        __test_set_sched_param(CHILD, 0);
        crate::task::release_task(CHILD);
        result?;
        let lock = Lock::new(child.tid);
        let waiting = lock.wait(lender)?;
        check(
            rt_priority_of(child.id()) == 60 && priority(child.id()) == 0,
            "a lent priority must not count",
        )?;
        check(
            finish(lender, waiting) == Ok(false),
            "the lock was given away",
        )
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_wait_priority);

/// `normal_prio` of a deadline task is below that of every realtime one, so its
/// waits come first, and those of several in the order in which they came.
fn smoke_abi_futex_wake_deadline_first() -> TestResult {
    with_setup(|| {
        let threads = threads(0x2_0241, &[0, 99, 0, 0]);
        for thread in &threads[2..] {
            let state = SchedState {
                policy: SCHED_DEADLINE,
                ..SchedState::DEFAULT
            };
            write_sched_state(thread.id(), state);
        }
        let words = Words::new();
        let waits = threads.iter().map(|thread| wait(thread, &[words.at(0)]));
        let waits = waits.collect::<Outcome<Vec<_>>>()?;
        for first in [2, 3, 1, 0] {
            check(
                woken(&waits, || wake_one(words.at(0)))? == [first],
                "a deadline task was not woken in its turn",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/futex", smoke_abi_futex_wake_deadline_first);
