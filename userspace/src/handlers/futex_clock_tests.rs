// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Futex waits whose clock is set while they sleep (`futex_setup_timer`).
//!
//! The calls run on a kernel stack of their own, where they can sleep as in
//! production. No timer or wake ends that sleep: the tests let a call look at the
//! time again.
use super::handler_sys_futex::sys_futex;
use super::handler_sys_futex_wait::{sys_futex_wait, FUTEX2_CLOCK_REALTIME, FUTEX2_SIZE_U32};
use super::handler_sys_futex_waitv::sys_futex_waitv;
use super::*;
use crate::abi_futex_pi_tests::{check, Lock, Thread};
use crate::abi_test_support::{kernel_test_in, with_setup, AbiCtx, TestResult};
use alloc::boxed::Box;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time;
use narf_scheduler::stackful::{self, KernelTask};

const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_WAIT_REQUEUE_PI: u64 = 11;
const FUTEX_LOCK_PI2: u64 = 13;
const FUTEX2_FLAGS: u64 = FUTEX2_SIZE_U32 | FUTEX_PRIVATE;
const SIGUSR1: u32 = 10;
const SECOND: i64 = 1_000_000_000;
/// As long as a test waits for a deadline to pass.
const SOON: i64 = SECOND / 5;
const TIMED_OUT: Option<i64> = Some(-ETIMEDOUT);

/// The wall clock, which the tests set. They leave it as it was.
struct WallClock(i64);

impl WallClock {
    fn new() -> Self {
        let clock = Self(narf_time::wall_offset_ns());
        // Away from CLOCK_MONOTONIC, wherever this machine has it.
        clock.step(3600 * SECOND);
        clock
    }

    fn step(&self, by: i64) {
        narf_time::set_wall_offset_uncapped(narf_time::wall_offset_ns() + by);
    }

    /// The time in `after` ns, as a `struct timespec`.
    fn in_ns(&self, after: i64) -> [i64; 2] {
        let now = narf_time::monotonic_ns() as i64 + narf_time::wall_offset_ns();
        [(now + after) / SECOND, (now + after) % SECOND]
    }
}

impl Drop for WallClock {
    fn drop(&mut self) {
        narf_time::set_wall_offset_uncapped(self.0);
    }
}

/// The execution model in which a system call sleeps on its task's stack.
struct OwnStacks(bool);

impl OwnStacks {
    fn new() -> Self {
        let before = stackful::user_own_stack_enabled();
        stackful::enable_user_own_stack();
        Self(before)
    }
}

impl Drop for OwnStacks {
    fn drop(&mut self) {
        if !self.0 {
            stackful::__reset_user_own_stack_for_test();
        }
    }
}

/// A system call of a thread. A signal that interrupts it runs no handler, so
/// that it starts again.
struct Call<'a> {
    thread: &'a Thread,
    stack: Option<narf_lib::tcb_arena::TcbBox<KernelTask>>,
    result: Arc<IrqSafeSpinLock<Option<i64>>>,
}

type Handler = fn(&mut dyn TrapContext);

impl<'a> Call<'a> {
    /// The call up to where it sleeps.
    fn start(
        thread: &'a Thread,
        (handler, args): (Handler, SyscallArgs),
    ) -> Result<Self, &'static str> {
        let result = Arc::new(IrqSafeSpinLock::new(None));
        let (id, returned) = (thread.id(), result.clone());
        let task = crate::task::task_get(id).ok_or("no task")?;
        let body = async move {
            // SAFETY: this future keeps `task` until the context is cleared.
            unsafe { stackful::set_current_user_context(Arc::as_ptr(&task) as *mut ()) };
            let value = loop {
                let mut ctx = AbiCtx { args, ret: None };
                handler(&mut ctx);
                match ctx.ret {
                    Some(ret) => break ret.value as i64,
                    None => clear_signal_pending(id, SIGUSR1),
                }
            };
            *returned.lock() = Some(value);
            // SAFETY: none is always valid.
            unsafe { stackful::set_current_user_context(core::ptr::null_mut()) };
        };
        let stack = KernelTask::new(body);
        // As every user task: it gives up the CPU only where it sleeps.
        stack.set_no_preempt(true);
        let mut call = Self {
            thread,
            stack: Some(stack),
            result,
        };
        match call.resume() {
            None => Ok(call),
            Some(_) => Err("the call did not sleep"),
        }
    }

    /// Let it run until it sleeps again. What it returned, if it is over.
    fn resume(&mut self) -> Option<i64> {
        let stack = self.stack.as_mut()?;
        // SAFETY: the task belongs to this call, and nobody else polls it.
        let over = self.thread.run(|| unsafe {
            stack.poll_to_yield(&mut Default::default(), core::task::Waker::noop())
        });
        if over.is_pending() {
            return None;
        }
        self.stack = None;
        self.result.lock().take()
    }
}

impl Drop for Call<'_> {
    fn drop(&mut self) {
        crate::user_task::clear_current();
        // A test that failed leaves it asleep, and a timer may point there.
        core::mem::forget(self.stack.take());
    }
}

/// The words, times and arguments of the calls.
struct Calls {
    word: Lock,
    mutex: Lock,
    time: [i64; 2],
    /// `struct futex_waitv`: value, address and flags.
    vector: [u64; 3],
}

impl Calls {
    fn new(owner: &Thread, time: [i64; 2]) -> Box<Self> {
        let (word, mutex) = (Lock::new(1), Lock::new(owner.tid));
        let mut calls = Box::new(Self {
            word,
            mutex,
            time,
            vector: [1, 0, FUTEX2_FLAGS],
        });
        calls.vector[1] = calls.word.at();
        calls
    }

    fn timeout(&self) -> u64 {
        self.time.as_ptr() as u64
    }

    fn futex(&self, uaddr: &Lock, op: u64) -> (Handler, SyscallArgs) {
        let args = SyscallArgs {
            arg0: uaddr.at(),
            arg1: op | FUTEX_PRIVATE,
            arg2: 1,
            arg3: self.timeout(),
            arg4: self.mutex.at(),
            arg5: u64::from(FUTEX_BITSET_MATCH_ANY),
        };
        (sys_futex, args)
    }

    fn wait(&self) -> (Handler, SyscallArgs) {
        self.futex(&self.word, FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME)
    }

    fn lock_pi(&self) -> (Handler, SyscallArgs) {
        self.futex(&self.mutex, FUTEX_LOCK_PI)
    }

    /// Every wait that takes a time on CLOCK_REALTIME.
    fn all(&self) -> [(Handler, SyscallArgs); 6] {
        let wait = SyscallArgs {
            arg0: self.word.at(),
            arg1: 1,
            arg2: u64::from(FUTEX_BITSET_MATCH_ANY),
            arg3: FUTEX2_FLAGS,
            arg4: self.timeout(),
            arg5: FUTEX2_CLOCK_REALTIME as u64,
        };
        let waitv = SyscallArgs {
            arg0: self.vector.as_ptr() as u64,
            arg1: 1,
            arg2: 0,
            arg3: self.timeout(),
            arg4: FUTEX2_CLOCK_REALTIME as u64,
            arg5: 0,
        };
        let requeue = FUTEX_WAIT_REQUEUE_PI | FUTEX_CLOCK_REALTIME;
        [
            self.wait(),
            (sys_futex_wait, wait),
            (sys_futex_waitv, waitv),
            self.lock_pi(),
            self.futex(&self.mutex, FUTEX_LOCK_PI2 | FUTEX_CLOCK_REALTIME),
            self.futex(&self.word, requeue),
        ]
    }
}

fn let_pass(ns: i64) {
    let end = narf_time::monotonic_ns() + ns as u64;
    while narf_time::monotonic_ns() < end {
        core::hint::spin_loop();
    }
}

/// The clock is set past the deadline: every wait on it is over.
fn smoke_abi_futex_deadline_follows_clock_forward() -> TestResult {
    with_setup(|| {
        let (me, owner) = (Thread::new(0x2_0241), Thread::new(0x2_0242));
        let (clock, _stacks) = (WallClock::new(), OwnStacks::new());
        let calls = Calls::new(&owner, clock.in_ns(60 * SECOND));
        for call in calls.all() {
            let mut call = Call::start(&me, call)?;
            check(
                call.resume().is_none(),
                "a wait ended long before its deadline",
            )?;
            clock.step(61 * SECOND);
            let end = call.resume();
            clock.step(-61 * SECOND);
            check(
                end == TIMED_OUT,
                "a wait must end when its clock is set past the deadline",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_deadline_follows_clock_forward
);

/// The clock is set back: the wait goes on past the time at which it would have
/// ended.
fn smoke_abi_futex_deadline_follows_clock_back() -> TestResult {
    with_setup(|| {
        let (me, owner) = (Thread::new(0x2_0243), Thread::new(0x2_0244));
        let (clock, _stacks) = (WallClock::new(), OwnStacks::new());
        for pi in [false, true] {
            let calls = Calls::new(&owner, clock.in_ns(SOON));
            let mut call = match pi {
                false => Call::start(&me, calls.wait())?,
                true => Call::start(&me, calls.lock_pi())?,
            };
            clock.step(-60 * SECOND);
            let_pass(SOON);
            let early = call.resume();
            clock.step(60 * SECOND);
            check(
                early.is_none(),
                "a wait ended before its clock was at the deadline",
            )?;
            check(
                call.resume() == TIMED_OUT,
                "a wait must end when its clock is at the deadline",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_deadline_follows_clock_back
);

/// FUTEX_WAIT has a relative time, which no setting of a clock changes.
fn smoke_abi_futex_relative_timeout_ignores_clock_step() -> TestResult {
    with_setup(|| {
        let (me, owner) = (Thread::new(0x2_0245), Thread::new(0x2_0246));
        let (clock, _stacks) = (WallClock::new(), OwnStacks::new());
        for step in [60 * SECOND, -60 * SECOND] {
            let calls = Calls::new(&owner, [0, SOON]);
            let mut call = Call::start(&me, calls.futex(&calls.word, FUTEX_WAIT))?;
            clock.step(step);
            check(
                call.resume().is_none(),
                "a wait for some time ended because the clock was set",
            )?;
            let_pass(SOON);
            check(
                call.resume() == TIMED_OUT,
                "a wait for some time must end after that time",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_relative_timeout_ignores_clock_step
);

/// `futex_init_timeout`: an absolute CLOCK_MONOTONIC timeout is in the caller's
/// time namespace. A time on the wall clock is not moved, nor is a relative one.
#[cfg(feature = "container")]
fn smoke_abi_futex_absolute_timeout_in_time_namespace() -> TestResult {
    with_setup(|| {
        crate::time_ns::__test_enter(current_task_id(), 1000 * SECOND, 0)
            .map_err(|_| "no namespace")?;
        let time = [5000i64, 7];
        let end = |absolute, realtime| {
            futex_timeout_deadline(time.as_ptr() as u64, absolute, realtime, false)
                .ok()
                .flatten()
                .map(|target| target.expires())
        };
        check(
            end(true, false) == Some(4000 * SECOND as u64 + 7),
            "a CLOCK_MONOTONIC timeout is not on the namespace's clock",
        )?;
        check(
            end(true, true) == Some(5000 * SECOND as u64 + 7),
            "a CLOCK_REALTIME timeout was moved",
        )?;
        let now = narf_time::monotonic_ns();
        let relative = end(false, false).ok_or("a relative timeout was refused")?;
        check(
            relative >= now + 5000 * SECOND as u64,
            "a relative timeout was moved",
        )
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_absolute_timeout_in_time_namespace
);

/// `futex_wait_restart`: a signal without a handler interrupts a timed wait. It
/// goes on to the same time on the same clock, and does not read the time again.
fn smoke_abi_futex_restarted_wait_keeps_deadline() -> TestResult {
    with_setup(|| {
        let (me, owner) = (Thread::new(0x2_0247), Thread::new(0x2_0248));
        let (clock, _stacks) = (WallClock::new(), OwnStacks::new());
        for realtime in [true, false] {
            let time = match realtime {
                true => clock.in_ns(60 * SECOND),
                false => [0, SOON],
            };
            let mut calls = Calls::new(&owner, time);
            let request = match realtime {
                true => calls.wait(),
                false => calls.futex(&calls.word, FUTEX_WAIT),
            };
            let mut call = Call::start(&me, request)?;
            calls.time = [-1, -1];
            raise_signal_pending(me.id(), SIGUSR1);
            check(
                call.resume().is_none() && !is_signal_pending(me.id()),
                "an interrupted wait did not start again",
            )?;
            clock.step(61 * SECOND);
            let stepped = call.resume();
            clock.step(-61 * SECOND);
            if realtime {
                check(
                    stepped == TIMED_OUT,
                    "a restarted wait lost the clock of its deadline",
                )?;
                continue;
            }
            check(
                stepped.is_none(),
                "a restarted wait for some time followed the clock",
            )?;
            let_pass(SOON);
            check(
                call.resume() == TIMED_OUT,
                "a restarted wait for some time must end after that time",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/futex",
    smoke_abi_futex_restarted_wait_keeps_deadline
);
