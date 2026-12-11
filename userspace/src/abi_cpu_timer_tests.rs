// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — POSIX timers on the CPU-time clocks
//! (kernel/time/posix-cpu-timers.c) and on CLOCK_TAI.
//!
//! The threads are synthetic and never run, so their clocks show just what a
//! case charges to them, and only the tick that a case makes expires a timer.
use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    process_cpuclock, thread_cpuclock, with_groups, ABSENT, GROUP_PID, LEADER_TASK, OTHER_PID,
    OTHER_SIB_TID, OTHER_TASK, SIB_TASK, SIB_TID,
};
use crate::abi_timer_signal_tests::{int, long, take};
use crate::handlers::{__test_account_cpu_ns, __test_account_kernel_ns, sig_bit};
use crate::posix_timer::{__test_timer_queued as armed, cpu_timer_tick as tick};

const SIGUSR1: u32 = 10;
const SIGUSR2: u32 = 12;
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SI_TIMER: i32 = -2;
const TIMER_ABSTIME: u64 = 1;

const CLOCK_REALTIME: u64 = 0;
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
const CLOCK_TAI: u64 = 11;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

type Outcome = Result<(), &'static str>;

fn create(clock: u64, notify: i32, signo: u32, value: u64) -> Result<u64, i64> {
    let mut event = [0u8; 64];
    event[..8].copy_from_slice(&value.to_le_bytes());
    event[8..12].copy_from_slice(&signo.to_le_bytes());
    event[12..16].copy_from_slice(&notify.to_le_bytes());
    let mut id = [0i32; 1];
    let args = a2(clock, event.as_ptr() as u64, id.as_mut_ptr() as u64);
    match call(Syscall::TimerCreate.raw(), args) {
        Some(0) => Ok(id[0] as u64),
        errno => Err(errno.unwrap_or(0)),
    }
}

fn timer(clock: u64) -> Result<u64, &'static str> {
    create(clock, SIGEV_SIGNAL, SIGUSR1, 0x1234).map_err(|_| "timer_create failed")
}

fn settime(id: u64, flags: u64, first: u64, interval: u64) -> Option<i64> {
    let new = [interval / SEC, interval % SEC, first / SEC, first % SEC];
    call(
        Syscall::TimerSettime.raw(),
        a3(id, flags, new.as_ptr() as u64, 0),
    )
}

fn arm(id: u64, first: u64, interval: u64) -> Outcome {
    match settime(id, 0, first, interval) {
        Some(0) => Ok(()),
        _ => Err("timer_settime failed"),
    }
}

/// `(remaining, interval)`.
fn left(id: u64) -> Result<(u64, u64), &'static str> {
    let mut cur = [u64::MAX; 4];
    match call(Syscall::TimerGettime.raw(), a1(id, cur.as_mut_ptr() as u64)) {
        Some(0) => Ok((cur[2] * SEC + cur[3], cur[0] * SEC + cur[1])),
        _ => Err("timer_gettime failed"),
    }
}

/// Charge user time and system time to a thread.
fn charge(task: u64, user: u64, system: u64) {
    __test_account_cpu_ns(task, user);
    __test_account_kernel_ns(task, system);
}

fn pending(task: u64, signum: u32) -> bool {
    crate::signal_pending_of(task) & sig_bit(signum) != 0
}

/// A timer on a thread's clock counts the CPU time of that thread and no
/// other, and the tick that finds it due signals.
fn smoke_abi_cpu_timer_thread_clock() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let id = timer(CLOCK_THREAD_CPUTIME_ID)?;
        arm(id, 30 * MS, 0)?;
        charge(SIB_TASK, SEC, SEC);
        charge(LEADER_TASK, 10 * MS, 15 * MS);
        tick();
        if pending(LEADER_TASK, SIGUSR1) || left(id)? != (5 * MS, 0) {
            return Err("the timer does not count the thread's own CPU time");
        }
        charge(LEADER_TASK, 5 * MS, 0);
        if pending(LEADER_TASK, SIGUSR1) || left(id)? != (1, 0) {
            return Err("a timer that is due but was not expired must have 1 ns left");
        }
        // The tick of another thread does not touch this thread's clock.
        set_task(SIB_TASK);
        tick();
        set_task(LEADER_TASK);
        if pending(LEADER_TASK, SIGUSR1) {
            return Err("a sibling's tick expired a timer on this thread's clock");
        }
        tick();
        let info = take(SIGUSR1).ok_or("the timer did not signal")?;
        if int(&info, 8) != SI_TIMER || int(&info, 16) as u64 != id || long(&info, 24) != 0x1234 {
            return Err("the signal does not carry the timer's siginfo");
        }
        if left(id)? != (0, 0) || armed(LEADER_TASK, Some(id as u32)) {
            return Err("an expired one-shot timer is still armed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_thread_clock);

/// `CPUCLOCK_VIRT` is user time only, `CPUCLOCK_PROF` both.
fn smoke_abi_cpu_timer_user_clock() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        const PROF: u64 = 0;
        const VIRT: u64 = 1;
        // MAKE_THREAD_CPUCLOCK(0, which)
        let clock = |which: u64| (!0u64 << 3) | 4 | which;
        let user = timer(clock(VIRT))?;
        let both =
            create(clock(PROF), SIGEV_SIGNAL, SIGUSR2, 0).map_err(|_| "timer_create failed")?;
        arm(user, 10 * MS, 0)?;
        arm(both, 10 * MS, 0)?;
        charge(LEADER_TASK, 4 * MS, 6 * MS);
        tick();
        if pending(LEADER_TASK, SIGUSR1) || left(user)? != (6 * MS, 0) {
            return Err("CPUCLOCK_VIRT counts system time");
        }
        if !pending(LEADER_TASK, SIGUSR2) {
            return Err("CPUCLOCK_PROF does not count system time");
        }
        charge(LEADER_TASK, 6 * MS, 0);
        tick();
        if !pending(LEADER_TASK, SIGUSR1) {
            return Err("a CPUCLOCK_VIRT timer did not expire");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_user_clock);

/// A periodic timer stands still from its expiry until its signal is taken, and
/// then goes on from the clock's time, counting the periods that passed.
fn smoke_abi_cpu_timer_periodic_overrun() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let id = timer(CLOCK_THREAD_CPUTIME_ID)?;
        arm(id, 10 * MS, 10 * MS)?;
        charge(LEADER_TASK, 10 * MS, 0);
        tick();
        if !pending(LEADER_TASK, SIGUSR1) || armed(LEADER_TASK, Some(id as u32)) {
            return Err("the periodic timer did not expire and wait for its signal");
        }
        charge(LEADER_TASK, 33 * MS, 0);
        tick();
        if left(id)? != (7 * MS, 10 * MS) {
            return Err("timer_gettime of a timer that waits for its signal is wrong");
        }
        let info = take(SIGUSR1).ok_or("the timer did not signal")?;
        // Due at 10, 20, 30 and 40 ms: one signal and three more.
        if int(&info, 20) != 3 || call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(3) {
            return Err("the overrun is not the number of periods that passed");
        }
        if !armed(LEADER_TASK, Some(id as u32)) || left(id)? != (7 * MS, 10 * MS) {
            return Err("taking the signal did not restart the timer");
        }
        tick();
        if pending(LEADER_TASK, SIGUSR1) {
            return Err("the timer expired before its next period ended");
        }
        charge(LEADER_TASK, 7 * MS, 0);
        tick();
        let info = take(SIGUSR1).ok_or("the restarted timer did not signal")?;
        if int(&info, 20) != 0 {
            return Err("the overrun of the first expiry was counted twice");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_periodic_overrun);

/// A timer on a process's clock counts all its threads, and the tick of any of
/// them expires it. It may be another process's clock.
fn smoke_abi_cpu_timer_process_clock() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let own = timer(CLOCK_PROCESS_CPUTIME_ID)?;
        arm(own, 30 * MS, 0)?;
        charge(LEADER_TASK, 10 * MS, 0);
        charge(SIB_TASK, 10 * MS, 9 * MS);
        tick();
        if take(SIGUSR1).is_some() || left(own)? != (MS, 0) {
            return Err("the process clock is not the sum of its threads");
        }
        charge(LEADER_TASK, MS, 0);
        set_task(SIB_TASK);
        tick();
        // Sent to the process: either thread may take it.
        if take(SIGUSR1).is_none() {
            return Err("a sibling's tick did not expire the process timer");
        }

        set_task(LEADER_TASK);
        let other = timer(process_cpuclock(OTHER_PID))?;
        arm(other, 5 * MS, 0)?;
        charge(LEADER_TASK, SEC, 0);
        tick();
        if take(SIGUSR1).is_some() {
            return Err("a timer on another process's clock counted the caller's time");
        }
        charge(OTHER_TASK, 5 * MS, 0);
        set_task(OTHER_TASK);
        tick();
        if take(SIGUSR1).is_some() {
            return Err("the signal went to the process whose clock it is");
        }
        set_task(LEADER_TASK);
        if take(SIGUSR1).is_none() {
            return Err("the other process's tick did not expire the timer");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_process_clock);

/// An absolute time that the clock has passed expires the timer in
/// `timer_settime` itself: the clock may never advance again.
fn smoke_abi_cpu_timer_absolute_time() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        charge(LEADER_TASK, 50 * MS, 0);
        let id = timer(CLOCK_THREAD_CPUTIME_ID)?;
        if settime(id, TIMER_ABSTIME, 50 * MS, 0) != Some(0) || take(SIGUSR1).is_none() {
            return Err("a time that has come must expire the timer at once");
        }
        if settime(id, TIMER_ABSTIME, 20 * MS, 20 * MS) != Some(0) {
            return Err("timer_settime failed");
        }
        let info = take(SIGUSR1).ok_or("a time in the past must expire the timer at once")?;
        // Due at 20 and 40 ms.
        if int(&info, 20) != 1 || left(id)? != (10 * MS, 20 * MS) {
            return Err("a periodic timer set in the past does not go on from now");
        }
        if settime(id, TIMER_ABSTIME, 70 * MS, 0) != Some(0) || left(id)? != (20 * MS, 0) {
            return Err("an absolute time is not a time on the clock");
        }
        charge(LEADER_TASK, 20 * MS, 0);
        tick();
        if take(SIGUSR1).is_none() {
            return Err("the timer did not expire at its absolute time");
        }
        // Disarmed, and set anew, the old time means nothing.
        arm(id, 10 * MS, 0)?;
        arm(id, 0, 0)?;
        charge(LEADER_TASK, SEC, 0);
        tick();
        if take(SIGUSR1).is_some() || left(id)? != (0, 0) {
            return Err("a disarmed timer expired");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_absolute_time);

/// A timer outlives the thread whose clock it is on, but that clock stands
/// still: `timer_settime` finds no thread, and `timer_gettime` reports zeroes.
fn smoke_abi_cpu_timer_clock_of_exited_thread() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let id = timer(thread_cpuclock(SIB_TID))?;
        arm(id, 10 * MS, 10 * MS)?;
        if left(id)? != (10 * MS, 10 * MS) {
            return Err("a timer on a sibling's clock was not armed");
        }
        crate::task::release_task(SIB_TASK);
        if armed(LEADER_TASK, Some(id as u32)) || left(id)? != (0, 0) {
            return Err("a timer on the clock of a thread that is gone still runs");
        }
        if settime(id, 0, 10 * MS, 0) != Some(ESRCH) {
            return Err("timer_settime on the clock of a thread that is gone must be ESRCH");
        }
        if call(Syscall::TimerDelete.raw(), a0(id)) != Some(0) {
            return Err("timer_delete failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_clock_of_exited_thread);

/// `pid_for_clock(clock, false)`: which clocks a timer may use.
fn smoke_abi_cpu_timer_create_checks_the_target() -> TestResult {
    with_groups(|| {
        set_task(SIB_TASK);
        for (clock, why) in [
            (thread_cpuclock(OTHER_SIB_TID), "another process's thread"),
            (process_cpuclock(SIB_TID), "a process named by a thread"),
            (process_cpuclock(ABSENT), "a process that does not exist"),
            (thread_cpuclock(ABSENT), "a thread that does not exist"),
            ((!0u64 << 3) | 4 | 3, "CPUCLOCK_MAX"),
        ] {
            if create(clock, SIGEV_SIGNAL, SIGUSR1, 0) != Err(EINVAL) {
                return Err(why);
            }
        }
        for clock in [
            thread_cpuclock(SIB_TID),
            thread_cpuclock(GROUP_PID),
            process_cpuclock(GROUP_PID),
            process_cpuclock(OTHER_PID),
        ] {
            if create(clock, SIGEV_SIGNAL, SIGUSR1, 0).is_err() {
                return Err("timer_create refused a clock that the caller may use");
            }
        }
        // `timer_create` stores the id before it looks at the clock's target.
        let absent = process_cpuclock(ABSENT);
        if call(Syscall::TimerCreate.raw(), a2(absent, 0, 0)) != Some(EFAULT) {
            return Err("a faulting timer id must win over a clock with no target");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_create_checks_the_target);

/// A SIGEV_NONE timer never runs. `timer_gettime` reads the time left all the
/// same, and 0 once it is over.
fn smoke_abi_cpu_timer_sigev_none() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let id =
            create(CLOCK_THREAD_CPUTIME_ID, SIGEV_NONE, 0, 0).map_err(|_| "timer_create failed")?;
        arm(id, 10 * MS, 0)?;
        charge(LEADER_TASK, 4 * MS, 0);
        tick();
        if armed(LEADER_TASK, Some(id as u32)) || left(id)? != (6 * MS, 0) {
            return Err("a SIGEV_NONE timer does not show the time left");
        }
        charge(LEADER_TASK, 6 * MS, 0);
        tick();
        if left(id)? != (0, 0) {
            return Err("a SIGEV_NONE timer that is over must have 0 left");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_sigev_none);

/// One tick expires a bounded number of timers (`MAX_COLLECTED`), in the order
/// of their times, and the next tick goes on.
fn smoke_abi_cpu_timer_tick_is_bounded() -> TestResult {
    const TIMERS: u64 = 50;
    with_groups(|| {
        set_task(LEADER_TASK);
        for n in 0..TIMERS {
            let id = create(CLOCK_THREAD_CPUTIME_ID, SIGEV_SIGNAL, SIGUSR1, n)
                .map_err(|_| "timer_create failed")?;
            arm(id, (TIMERS - n) * MS, 0)?;
        }
        charge(LEADER_TASK, TIMERS * MS, 0);
        let mut expected = (0..TIMERS).rev();
        for expired in [20, 20, 10, 0] {
            tick();
            for _ in 0..expired {
                let value = take(SIGUSR1).map(|info| long(&info, 24));
                if value.is_none() || value != expected.next() {
                    return Err("timers did not expire in the order of their times");
                }
            }
            if take(SIGUSR1).is_some() {
                return Err("one tick expired too many timers");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_cpu_timer_tick_is_bounded);

fn set_tai_offset(secs: u64) -> Outcome {
    const ADJ_TAI: u64 = 0x0080;
    // `struct timex`: modes, offset, freq, maxerror, esterror, status, constant.
    let mut timex = [0u64; 26];
    timex[0] = ADJ_TAI;
    timex[6] = secs;
    match call(Syscall::Adjtimex.raw(), a0(timex.as_mut_ptr() as u64)) {
        Some(state) if state >= 0 => Ok(()),
        _ => Err("adjtimex(ADJ_TAI) failed"),
    }
}

fn clock(id: u64) -> Result<u64, &'static str> {
    let mut now = [0u64; 2];
    match call(Syscall::ClockGetTime.raw(), a1(id, now.as_mut_ptr() as u64)) {
        Some(0) => Ok(now[0] * SEC + now[1]),
        _ => Err("clock_gettime failed"),
    }
}

/// CLOCK_TAI is CLOCK_REALTIME plus what `ADJ_TAI` sets, for `clock_gettime`
/// and for timers: a step of the offset expires the timers it passes.
fn smoke_abi_timer_tai_clock() -> TestResult {
    const HOUR: u64 = 3600;
    let body = || {
        set_tai_offset(37)?;
        let before = clock(CLOCK_REALTIME)?;
        let tai = clock(CLOCK_TAI)?;
        let after = clock(CLOCK_REALTIME)?;
        if tai < before + 37 * SEC || tai > after + 37 * SEC {
            return Err("CLOCK_TAI is not CLOCK_REALTIME plus the TAI offset");
        }
        let id = timer(CLOCK_TAI)?;
        if settime(id, TIMER_ABSTIME, tai + HOUR * SEC, 0) != Some(0) {
            return Err("timer_settime failed");
        }
        let (time_left, _) = left(id)?;
        if !((HOUR - 60) * SEC..=HOUR * SEC).contains(&time_left) {
            return Err("an absolute CLOCK_TAI time is not read on CLOCK_TAI");
        }
        set_tai_offset(37 + 2 * HOUR)?;
        let expired = || pending(FAKE_TASK, SIGUSR1);
        if !crate::abi_time_tests::let_timers_run(500 * MS, expired) {
            return Err("a step of the TAI offset did not expire the timer");
        }
        Ok(())
    };
    with_setup(|| {
        let outcome = body();
        set_tai_offset(0)?;
        outcome
    })
}
kernel_test_in!("syscall_abi", smoke_abi_timer_tai_clock);
