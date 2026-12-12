// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — `setitimer`, `getitimer` and `alarm` in a
//! process with more than one thread (kernel/time/itimer.c, `check_cpu_itimer`
//! of kernel/time/posix-cpu-timers.c; v7.1-rc5, `ecd997b0189a`).
//!
//! The three timers are in `signal_struct`, so all threads of a process share
//! them. The threads here are synthetic and never run: their CPU clocks show
//! just what a case charges to them, and only the tick that a case makes
//! expires a timer on those clocks.
use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{with_groups, LEADER_TASK, OTHER_TASK, SIB_TASK};
use crate::abi_time_tests::let_timers_run;
use crate::abi_timer_signal_tests::{int, take};
use crate::handlers::{__test_account_cpu_ns, __test_account_kernel_ns, sig_bit};
use crate::posix_timer::{__test_timer_queued as queued, cpu_timer_tick as tick};

const ITIMER_REAL: u64 = 0;
const ITIMER_VIRTUAL: u64 = 1;
const ITIMER_PROF: u64 = 2;
const SIGALRM: u32 = 14;
const SIGVTALRM: u32 = 26;
const SIGPROF: u32 = 27;
const US: u64 = 1_000;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;
/// What a CPU interval timer adds to its first value (`set_cpu_itimer`).
const TICK: u64 = MS;

/// `(time left, interval)` in ns, as a `struct itimerval` holds it.
type Value = (u64, u64);

fn to_itimerval((value, interval): Value) -> [u64; 4] {
    [
        interval / SEC,
        interval % SEC / US,
        value / SEC,
        value % SEC / US,
    ]
}

fn from_itimerval(buf: [u64; 4]) -> Value {
    (buf[2] * SEC + buf[3] * US, buf[0] * SEC + buf[1] * US)
}

/// `setitimer`, and what it says the timer was.
fn set(which: u64, value: u64, interval: u64) -> Result<Value, &'static str> {
    let new = to_itimerval((value, interval));
    let mut old = [u64::MAX; 4];
    let args = a2(which, new.as_ptr() as u64, old.as_mut_ptr() as u64);
    match call(Syscall::Setitimer.raw(), args) {
        Some(0) => Ok(from_itimerval(old)),
        _ => Err("setitimer failed"),
    }
}

fn get(which: u64) -> Result<Value, &'static str> {
    let mut cur = [u64::MAX; 4];
    match call(Syscall::Getitimer.raw(), a1(which, cur.as_mut_ptr() as u64)) {
        Some(0) => Ok(from_itimerval(cur)),
        _ => Err("getitimer failed"),
    }
}

/// Charge user time and system time to a thread.
fn charge(task: u64, user: u64, system: u64) {
    __test_account_cpu_ns(task, user);
    __test_account_kernel_ns(task, system);
}

/// Take `signum`, and say whether an interval timer sent it
/// (`SEND_SIG_PRIV`).
fn take_from_kernel(signum: u32) -> bool {
    const SI_KERNEL: i32 = 0x80;
    take(signum).is_some_and(|info| int(&info, 8) == SI_KERNEL)
}

fn pending(task: u64, signum: u32) -> bool {
    crate::signal_pending_of(task) & sig_bit(signum) != 0
}

/// A thread reads, replaces and stops the timer that another thread set.
/// Another process has its own.
fn smoke_abi_itimer_belongs_to_the_process() -> TestResult {
    const MINUTE: u64 = 60 * SEC;
    with_groups(|| {
        for which in [ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF] {
            // Wall-clock time passes meanwhile, and a CPU clock's timer has a
            // tick more.
            let near = |(left, interval): Value, value: u64| {
                (value - 10 * SEC..=value + TICK).contains(&left) && interval == 7 * SEC
            };
            set_task(SIB_TASK);
            if set(which, MINUTE, 7 * SEC)? != (0, 0) {
                return Err("a new process has an interval timer");
            }
            set_task(LEADER_TASK);
            if !near(get(which)?, MINUTE) {
                return Err("a thread cannot see the timer that another thread set");
            }
            set_task(OTHER_TASK);
            if get(which)? != (0, 0) {
                return Err("another process has the timer too");
            }
            if set(which, 3 * MINUTE, 7 * SEC)? != (0, 0) {
                return Err("another process replaced the timer");
            }
            set_task(LEADER_TASK);
            if !near(set(which, 2 * MINUTE, 7 * SEC)?, MINUTE) {
                return Err("setitimer did not return what another thread had set");
            }
            set_task(SIB_TASK);
            if !near(get(which)?, 2 * MINUTE) {
                return Err("a process has more than one timer of a kind");
            }
            let _ = set(which, 0, 0)?;
            set_task(LEADER_TASK);
            if get(which)? != (0, 0) {
                return Err("a thread cannot stop the timer that another thread set");
            }
            set_task(OTHER_TASK);
            if !near(get(which)?, 3 * MINUTE) {
                return Err("another process's timer was stopped");
            }
            let _ = set(which, 0, 0)?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_itimer_belongs_to_the_process);

/// `alarm` is the same ITIMER_REAL (`alarm_setitimer`).
fn smoke_abi_itimer_alarm_belongs_to_the_process() -> TestResult {
    let alarm = |seconds: u64| call(Syscall::Alarm.raw(), a0(seconds));
    with_groups(|| {
        set_task(SIB_TASK);
        if alarm(100) != Some(0) {
            return Err("alarm found an older one in a new process");
        }
        set_task(LEADER_TASK);
        let (left, interval) = get(ITIMER_REAL)?;
        if !(90 * SEC..=100 * SEC).contains(&left) || interval != 0 {
            return Err("getitimer does not show the alarm of another thread");
        }
        if !matches!(alarm(50), Some(90..=100)) {
            return Err("alarm did not return what was left of another thread's");
        }
        set_task(SIB_TASK);
        if !matches!(alarm(0), Some(40..=50)) || get(ITIMER_REAL)? != (0, 0) {
            return Err("alarm(0) did not cancel another thread's");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_itimer_alarm_belongs_to_the_process);

/// ITIMER_REAL runs on when the thread that set it exits, and any thread takes
/// its SIGALRM. It ends with the process, and so does a SIGALRM to come.
fn smoke_abi_itimer_real_outlives_its_thread() -> TestResult {
    with_groups(|| {
        set_task(SIB_TASK);
        let _ = set(ITIMER_REAL, 5 * MS, 5 * MS)?;
        crate::handlers::__test_release_task_tables(SIB_TASK);
        crate::task::release_task(SIB_TASK);
        set_task(LEADER_TASK);
        for _ in 0..2 {
            if !let_timers_run(500 * MS, || pending(LEADER_TASK, SIGALRM)) {
                return Err("ITIMER_REAL stopped with the thread that set it");
            }
            if !take_from_kernel(SIGALRM) {
                return Err("another thread could not take the SIGALRM");
            }
        }
        crate::posix_timer::release_process_timers(LEADER_TASK);
        // It may have expired once more before that.
        let _ = take(SIGALRM);
        if queued(LEADER_TASK, None) || get(ITIMER_REAL)? != (0, 0) {
            return Err("ITIMER_REAL outlived its process");
        }
        if let_timers_run(20 * MS, || pending(LEADER_TASK, SIGALRM)) {
            return Err("ITIMER_REAL signalled a process that is gone");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_itimer_real_outlives_its_thread);

/// `itimer_get_remtime`: a periodic ITIMER_REAL that has expired does not run
/// until its SIGALRM is taken, and reads 0 until then. A value of 0 drops the
/// interval of ITIMER_REAL and keeps that of the others.
fn smoke_abi_itimer_value_of_a_stopped_timer() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let _ = set(ITIMER_REAL, 5 * MS, 3600 * SEC)?;
        if !let_timers_run(500 * MS, || pending(LEADER_TASK, SIGALRM)) {
            return Err("ITIMER_REAL did not expire");
        }
        if get(ITIMER_REAL)? != (0, 3600 * SEC) {
            return Err("a timer that waits for its SIGALRM must have 0 left");
        }
        // The thread that takes the signal need not be the one that set the
        // timer.
        set_task(SIB_TASK);
        if !take_from_kernel(SIGALRM) {
            return Err("a sibling could not take the SIGALRM");
        }
        let (left, interval) = get(ITIMER_REAL)?;
        if !(3500 * SEC..=3600 * SEC).contains(&left) || interval != 3600 * SEC {
            return Err("taking the SIGALRM did not restart the timer");
        }
        for which in [ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF] {
            let _ = set(which, 0, 2 * SEC)?;
            let kept = if which == ITIMER_REAL { 0 } else { 2 * SEC };
            if get(which)? != (0, kept) {
                return Err("the interval of a timer set to 0 is wrong");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_itimer_value_of_a_stopped_timer);

/// An expiry that finds SIGALRM ignored raises none, so nothing restarts the
/// timer (`posixtimer_rearm_itimer`): not a handler either, unlike for a POSIX
/// timer, but the next SIGALRM from elsewhere.
fn smoke_abi_itimer_real_stops_while_ignored() -> TestResult {
    const PERIOD: u64 = 5 * MS;
    let install = |handler: u64| {
        let act = [handler, 0, 0, 0];
        let args = a3(SIGALRM.into(), act.as_ptr() as u64, 0, 8);
        call(Syscall::RtSigaction.raw(), args) == Some(0)
    };
    with_groups(|| {
        set_task(LEADER_TASK);
        if !install(1) {
            return Err("cannot install SIG_IGN");
        }
        let _ = set(ITIMER_REAL, PERIOD, PERIOD)?;
        if !let_timers_run(500 * MS, || get(ITIMER_REAL) == Ok((0, PERIOD))) {
            return Err("ITIMER_REAL did not expire");
        }
        let raised = || pending(LEADER_TASK, SIGALRM) || queued(LEADER_TASK, None);
        if let_timers_run(4 * PERIOD, raised) {
            return Err("an ignored SIGALRM was raised or the timer restarted");
        }
        if !install(0x40_0000) {
            return Err("cannot install a handler");
        }
        if let_timers_run(4 * PERIOD, raised) {
            return Err("a handler restarted the timer");
        }
        let info = crate::handlers::GroupSigInfo::Kernel;
        let _ = crate::handlers::raise_group_signal(LEADER_TASK, SIGALRM, info);
        if !take_from_kernel(SIGALRM) {
            return Err("the SIGALRM of a kill was not there");
        }
        if !let_timers_run(500 * MS, || pending(LEADER_TASK, SIGALRM)) {
            return Err("taking a SIGALRM did not restart the timer");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_itimer_real_stops_while_ignored);

/// ITIMER_PROF counts the CPU time of all threads of the process, ITIMER_VIRTUAL
/// their user time, and the tick of any of them sends the signal to the process.
fn smoke_abi_itimer_cpu_counts_all_threads() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let _ = set(ITIMER_PROF, 10 * MS, 0)?;
        let _ = set(ITIMER_VIRTUAL, 20 * MS, 0)?;
        charge(LEADER_TASK, 2 * MS, 0);
        charge(SIB_TASK, 4 * MS, 4 * MS);
        charge(OTHER_TASK, SEC, SEC);
        if get(ITIMER_PROF)? != (TICK, 0) || get(ITIMER_VIRTUAL)? != (14 * MS + TICK, 0) {
            return Err("the timers do not count the CPU time of all threads");
        }
        for task in [LEADER_TASK, SIB_TASK, OTHER_TASK] {
            set_task(task);
            tick();
        }
        set_task(LEADER_TASK);
        if pending(LEADER_TASK, SIGPROF) || pending(LEADER_TASK, SIGVTALRM) {
            return Err("a timer signalled before its time");
        }

        // Due, with no tick yet. `get_cpu_itimer` tests `val < t`.
        charge(SIB_TASK, 0, TICK);
        if get(ITIMER_PROF)? != (0, 0) {
            return Err("a timer at its expiry must have nothing left");
        }
        charge(SIB_TASK, 0, 1);
        if get(ITIMER_PROF)? != (TICK, 0) {
            return Err("a timer past its expiry must have a tick left");
        }
        set_task(OTHER_TASK);
        tick();
        if pending(LEADER_TASK, SIGPROF) {
            return Err("another process's tick expired the timer");
        }
        set_task(SIB_TASK);
        tick();
        if pending(LEADER_TASK, SIGVTALRM) {
            return Err("ITIMER_VIRTUAL counts system time");
        }
        set_task(LEADER_TASK);
        if !take_from_kernel(SIGPROF) || get(ITIMER_PROF)? != (0, 0) {
            return Err("a sibling's tick did not expire ITIMER_PROF for the process");
        }

        charge(SIB_TASK, 14 * MS + TICK, 0);
        tick();
        set_task(SIB_TASK);
        if !take_from_kernel(SIGVTALRM) || pending(SIB_TASK, SIGPROF) {
            return Err("ITIMER_VIRTUAL does not count the user time of all threads");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_itimer_cpu_counts_all_threads);

/// `check_cpu_itimer` moves a periodic timer on by one interval, so that a late
/// tick's periods come one a tick. They go on when the thread that set the timer
/// exits, with its CPU time still counted, and end with the process.
fn smoke_abi_itimer_cpu_outlives_its_thread() -> TestResult {
    with_groups(|| {
        set_task(SIB_TASK);
        let _ = set(ITIMER_PROF, 10 * MS, 10 * MS)?;
        charge(SIB_TASK, 30 * MS, 0);
        crate::handlers::__test_release_task_tables(SIB_TASK);
        crate::task::release_task(SIB_TASK);
        set_task(LEADER_TASK);
        charge(LEADER_TASK, 5 * MS, 0);
        // Due at 11, 21 and 31 ms.
        for _ in 0..3 {
            tick();
            if !take_from_kernel(SIGPROF) {
                return Err("ITIMER_PROF lost a period of the thread that set it");
            }
        }
        tick();
        if pending(LEADER_TASK, SIGPROF) || get(ITIMER_PROF)? != (5 * MS + TICK, 10 * MS) {
            return Err("ITIMER_PROF is not at its next period");
        }
        charge(LEADER_TASK, SEC, 0);
        crate::task::release_task(LEADER_TASK);
        tick();
        if pending(LEADER_TASK, SIGPROF) {
            return Err("ITIMER_PROF outlived its process");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_itimer_cpu_outlives_its_thread);
