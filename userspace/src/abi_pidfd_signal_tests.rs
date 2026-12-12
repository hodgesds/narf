// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: whom `pidfd_send_signal(2)` signals
//! (`kernel/signal.c::do_pidfd_send_signal`), and what a pidfd stands for.
//!
//! The caller is the leader of the first process of [`with_groups`], and the
//! target the second process there.

use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    with_groups, GROUP_PID, LEADER_TASK, OTHER_PID, OTHER_SIB_TASK, OTHER_SIB_TID, OTHER_TASK,
    SIB_TASK,
};
use crate::handlers::{__test_set_pgid, __test_signal_reset, sig_bit, signal_pending_of};

const SIGUSR1: u32 = 10;
const PIDFD_THREAD: u64 = 0o200;
const SIGNAL_THREAD: u64 = 1 << 0;
const SIGNAL_THREAD_GROUP: u64 = 1 << 1;
const SIGNAL_PROCESS_GROUP: u64 = 1 << 2;
const SELF_THREAD: u64 = -10000i64 as u64;
const SELF_THREAD_GROUP: u64 = -10001i64 as u64;

fn open(pid: u64, flags: u64) -> Result<u64, &'static str> {
    match call(Syscall::PidfdOpen.raw(), a1(pid, flags)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("pidfd_open failed"),
    }
}

fn send(pidfd: u64, info: u64, flags: u64) -> Option<i64> {
    call(
        Syscall::PidfdSendSignal.raw(),
        a3(pidfd, u64::from(SIGUSR1), info, flags),
    )
}

/// Which of `tasks` have the signal. One that went to a thread shows only there,
/// and one that went to the process shows in all its threads.
fn took(tasks: [u64; 2]) -> [bool; 2] {
    let pending = tasks.map(|task| signal_pending_of(task) & sig_bit(SIGUSR1) != 0);
    __test_signal_reset();
    pending
}

/// The kind of pidfd says whether the thread or the process gets the signal, and
/// a flag overrides it.
fn smoke_abi_pidfd_signal_scopes() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let process = open(OTHER_PID, 0)?;
        let leader = open(OTHER_PID, PIDFD_THREAD)?;
        let thread = open(OTHER_SIB_TID, PIDFD_THREAD)?;
        const LEADER: [bool; 2] = [true, false];
        const THREAD: [bool; 2] = [false, true];
        const PROCESS: [bool; 2] = [true, true];
        for (pidfd, flags, want) in [
            (process, 0, PROCESS),
            (leader, 0, LEADER),
            (thread, 0, THREAD),
            (process, SIGNAL_THREAD, LEADER),
            (leader, SIGNAL_THREAD_GROUP, PROCESS),
            (thread, SIGNAL_THREAD_GROUP, PROCESS),
            (thread, SIGNAL_THREAD, THREAD),
        ] {
            if send(pidfd, 0, flags) != Some(0) {
                return Err("a scope was refused");
            }
            if took([OTHER_TASK, OTHER_SIB_TASK]) != want {
                return Err("the signal did not go where the pidfd or the flag says");
            }
        }
        for flags in [SIGNAL_THREAD | SIGNAL_PROCESS_GROUP, 1 << 3, 1 << 31] {
            if send(process, 0, flags) != Some(EINVAL) {
                return Err("two scopes or an unknown flag were accepted");
            }
        }
        // `fcntl(F_GETFL)` shows what kind it is.
        const F_GETFL: u64 = 3;
        let flags = |fd| call(Syscall::Fcntl.raw(), a2(fd, F_GETFL, 0)).unwrap_or(-1) as u64;
        if flags(thread) & PIDFD_THREAD == 0 || flags(process) & PIDFD_THREAD != 0 {
            return Err("F_GETFL does not show PIDFD_THREAD");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pidfd_signal_scopes);

/// The process group is the one that the pidfd's process leads.
fn smoke_abi_pidfd_signal_process_group() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        __test_set_pgid(OTHER_TASK, OTHER_TASK);
        __test_set_pgid(LEADER_TASK, OTHER_TASK);
        let (other, own) = (open(OTHER_PID, 0)?, open(GROUP_PID, 0)?);
        if send(other, 0, SIGNAL_PROCESS_GROUP) != Some(0)
            || took([OTHER_TASK, LEADER_TASK]) != [true; 2]
        {
            return Err("not every process of the group was signalled");
        }
        if send(own, 0, SIGNAL_PROCESS_GROUP) != Some(ESRCH) {
            return Err("a process that leads no group has one");
        }
        // Only a kill or a tkill of oneself may look like one from the kernel.
        let mut info = [0u8; 128];
        info[0..4].copy_from_slice(&SIGUSR1.to_ne_bytes());
        let at = info.as_ptr() as u64;
        if send(own, at, 0) != Some(0) || took([LEADER_TASK, SIB_TASK]) != [true; 2] {
            return Err("a process may not send itself any siginfo");
        }
        __test_set_pgid(LEADER_TASK, LEADER_TASK);
        if send(own, at, SIGNAL_PROCESS_GROUP) != Some(EPERM) {
            return Err("a process group was sent a siginfo with SI_USER");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pidfd_signal_process_group);

/// `PIDFD_SELF_THREAD` and `PIDFD_SELF_THREAD_GROUP` need no descriptor.
fn smoke_abi_pidfd_signal_self() -> TestResult {
    with_groups(|| {
        set_task(SIB_TASK);
        let both = [LEADER_TASK, SIB_TASK];
        if send(SELF_THREAD, 0, 0) != Some(0) || took(both) != [false, true] {
            return Err("PIDFD_SELF_THREAD is the calling thread");
        }
        if send(SELF_THREAD_GROUP, 0, 0) != Some(0) || took(both) != [true; 2] {
            return Err("PIDFD_SELF_THREAD_GROUP is the process of the caller");
        }
        if send(SELF_THREAD, 0, SIGNAL_THREAD_GROUP) != Some(0) || took(both) != [true; 2] {
            return Err("a flag overrides the scope of PIDFD_SELF_THREAD");
        }
        for pidfd in [-1i64, -9999, -10002] {
            if send(pidfd as u64, 0, 0) != Some(EBADF) {
                return Err("another negative number is no pidfd");
            }
        }
        // `pidfd_getfd` and `waitid` want a descriptor.
        if call(Syscall::PidfdGetfd.raw(), a2(SELF_THREAD, 0, 0)) != Some(EBADF) {
            return Err("pidfd_getfd took PIDFD_SELF_THREAD");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pidfd_signal_self);

/// A pidfd keeps its process. Another one that gets the number later is not it.
fn smoke_abi_pidfd_signal_not_to_a_reused_pid() -> TestResult {
    const NEXT_TASK: u64 = 0xF2F1;
    with_groups(|| {
        set_task(LEADER_TASK);
        let pidfd = open(OTHER_PID, 0)?;
        // What `release_pid` does before the number can be given out again.
        crate::pidfd::forget_pid(OTHER_PID);
        crate::task::release_task(NEXT_TASK);
        let _ = crate::task::Task::new_registered(NEXT_TASK, OTHER_PID);
        crate::handlers::register_pid_task_mapping(OTHER_PID, NEXT_TASK);
        let sent = send(pidfd, 0, 0);
        let reached = signal_pending_of(NEXT_TASK) & sig_bit(SIGUSR1) != 0;
        let fresh = open(OTHER_PID, 0).map(|fd| send(fd, 0, 0));
        let reached_by_fresh = signal_pending_of(NEXT_TASK) & sig_bit(SIGUSR1) != 0;
        __test_signal_reset();
        crate::task::release_task(NEXT_TASK);
        crate::handlers::register_pid_task_mapping(OTHER_PID, OTHER_TASK);
        if sent != Some(ESRCH) || reached {
            return Err("a pidfd reached the next process with the same number");
        }
        if fresh != Ok(Some(0)) || !reached_by_fresh {
            return Err("a new pidfd does not reach the process that has the number now");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pidfd_signal_not_to_a_reused_pid);
