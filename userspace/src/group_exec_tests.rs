// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The bookkeeping half of an exec in a process with threads: who may end the
//! group, what passes from the calling thread to the leader's task, and what
//! a leader that exits first leaves behind. The waiting and the hand-over
//! between two kernel stacks are tested from user mode, by
//! `verification/data/musl-demo/exec_threads_smoke_x86_64.c`.

use super::*;
use crate::abi_test_support::*;

/// A leader and a second thread, registered as `clone(CLONE_THREAD)` does.
const PID: u64 = 0xE180;
const LEADER: u64 = 0xE100;
const TID: u64 = 0xE183;
const THREAD: u64 = 0xE101;
/// Another process.
const OTHER: u64 = 0xE200;

const SIGHUP: u64 = 1;
const SIGUSR1: u64 = 10;
const SIGRT: u64 = 40;
const PR_SET_PDEATHSIG: u64 = 1;
const PR_GET_PDEATHSIG: u64 = 2;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const PR_GET_CHILD_SUBREAPER: u64 = 37;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;

fn with_group(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        crate::handlers::__test_thread_group_live_reset();
        for (task, pid) in [(LEADER, PID), (OTHER, OTHER)] {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        }
        crate::task::release_task(THREAD);
        let _ = crate::task::Task::new_registered(THREAD, PID);
        crate::handlers::__test_register_thread_mapping(TID, THREAD, PID);
        crate::handlers::thread_group_live_inc(PID);
        let result = body();
        set_task(FAKE_TASK);
        crate::handlers::__test_thread_group_live_reset();
        crate::ptrace::__test_set_tracer(PID, None);
        crate::ptrace::__test_set_tracer(TID, None);
        crate::ptrace::__test_set_tracer(OTHER, None);
        for task in [THREAD, LEADER, OTHER] {
            crate::handlers::__test_release_task_tables(task);
            crate::task::release_task(task);
        }
        result
    })
}

/// What [`finish_exit`] and the exit observers do for a leader whose group
/// lives on, as far as the tables go.
fn leader_exits() -> Result<(), &'static str> {
    crate::handlers::__test_release_task_tables(LEADER);
    crate::task::mark_leader_zombie(LEADER);
    if crate::handlers::thread_group_live_dec(PID) {
        return Err("the group died with its leader");
    }
    Ok(())
}

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

/// `de_thread` and `do_group_exit` exclude each other, first come first
/// served; a thread condemned by an exec exits alone.
fn smoke_group_exec_and_exit_are_exclusive() -> TestResult {
    with_group(|| {
        let group = of(LEADER).ok_or("no group")?;
        let same = of(THREAD).ok_or("no group")?;
        check(
            Arc::ptr_eq(&group, &same),
            "the threads do not share a group",
        )?;
        check(
            !Arc::ptr_eq(&group, &of(OTHER).ok_or("no group")?),
            "two processes share a group",
        )?;
        check(!condemned(LEADER), "condemned without an exec")?;

        check(group.begin_exec(THREAD), "an exec could not start")?;
        check(!group.begin_exec(LEADER), "two execs started")?;
        check(condemned(LEADER), "the exec did not condemn the sibling")?;
        check(!condemned(THREAD), "the exec condemned its own thread")?;
        check(
            !begin_group_exit(LEADER),
            "a condemned thread ended the process",
        )?;
        // It gives up, as after a SIGKILL: the group can exit.
        group.end_exec(THREAD);
        check(!condemned(LEADER), "condemned after the exec gave up")?;
        check(begin_group_exit(LEADER), "the group could not exit")?;
        check(begin_group_exit(THREAD), "a second exit was refused")?;
        check(
            !group.begin_exec(THREAD),
            "an exec started in an exiting group",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_group_exec_and_exit_are_exclusive);

/// `zap_other_threads` kills every other thread and not the caller.
fn smoke_group_exec_zaps_other_threads() -> TestResult {
    with_group(|| {
        let kill = crate::handlers::sig_bit(9);
        check(
            crate::handlers::has_unzapped_thread(THREAD, PID),
            "the leader is not seen as running",
        )?;
        crate::handlers::zap_other_threads(THREAD, PID);
        check(
            crate::handlers::signal_pending_private(LEADER) & kill != 0,
            "the leader was not killed",
        )?;
        check(
            crate::handlers::signal_pending_of(THREAD) & kill == 0,
            "the calling thread was killed",
        )?;
        check(
            crate::handlers::signal_pending_of(OTHER) & kill == 0,
            "another process was killed",
        )?;
        check(
            !crate::handlers::has_unzapped_thread(THREAD, PID),
            "a killed thread counts as not yet killed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_group_exec_zaps_other_threads);

/// The process group, the session and the subreaper flag are the process's:
/// they outlive a main thread that exits first, and go with the last thread.
fn smoke_leader_exit_keeps_process_rows() -> TestResult {
    with_group(|| {
        set_task(LEADER);
        // setsid refuses the leader of a process group.
        crate::handlers::__test_set_pgid(LEADER, OTHER);
        check(
            call(Syscall::Setsid.raw(), a0(0)) == Some(PID as i64),
            "setsid failed",
        )?;
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_CHILD_SUBREAPER, 1));
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_PDEATHSIG, SIGHUP));
        leader_exits()?;
        set_task(OTHER);
        check(
            call(Syscall::Getpgid.raw(), a0(PID)) == Some(PID as i64),
            "the process group went with the main thread",
        )?;
        check(
            call(Syscall::Getsid.raw(), a0(PID)) == Some(PID as i64),
            "the session went with the main thread",
        )?;
        let kept = crate::handlers::__test_prctl_subreaper_and_pdeathsig(LEADER);
        check(kept == Some((true, 0)), "wrong prctl state kept")?;

        // The last thread.
        check(
            of(THREAD)
                .ok_or("no group")?
                .rows_kept
                .load(Ordering::SeqCst),
            "the kept rows have no owner",
        )?;
        crate::handlers::process_tables_exit_observer(PID, THREAD);
        check(
            crate::handlers::__test_prctl_subreaper_and_pdeathsig(LEADER).is_none(),
            "the process's rows outlived it",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_leader_exit_keeps_process_rows);

/// A thread that is not the leader execs: the leader's task goes on with
/// everything the thread had, and the process keeps what it had.
fn smoke_exec_adopts_calling_thread() -> TestResult {
    with_group(|| {
        set_task(LEADER);
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_CHILD_SUBREAPER, 1));
        leader_exits()?;

        set_task(THREAD);
        let _ = call(Syscall::Umask.raw(), a0(0o027));
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_PDEATHSIG, SIGHUP));
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_NO_NEW_PRIVS, 1));
        check(
            call(Syscall::Setpriority.raw(), a2(0, 0, 7)) == Some(0),
            "setpriority failed",
        )?;
        let blocked = 1u64 << (SIGUSR1 - 1) | 1u64 << (SIGRT - 1);
        check(
            call(
                Syscall::Sigprocmask.raw(),
                a3(2, &blocked as *const u64 as u64, 0, 8),
            ) == Some(0),
            "sigprocmask failed",
        )?;
        check(
            call(Syscall::Tgkill.raw(), a2(PID, TID, SIGUSR1)) == Some(0),
            "tgkill failed",
        )?;
        for value in [40u64, 41] {
            // si_signo, si_code = SI_QUEUE, si_pid, si_value.
            let mut info = [0u8; 128];
            info[0..4].copy_from_slice(&(SIGRT as i32).to_ne_bytes());
            info[8..12].copy_from_slice(&(-1i32).to_ne_bytes());
            info[16..20].copy_from_slice(&(PID as i32).to_ne_bytes());
            info[24..32].copy_from_slice(&value.to_ne_bytes());
            check(
                call(
                    Syscall::RtTgsigqueueinfo.raw(),
                    a3(PID, TID, SIGRT, info.as_ptr() as u64),
                ) == Some(0),
                "rt_tgsigqueueinfo failed",
            )?;
        }

        crate::handlers::exec_adopt_thread(THREAD, LEADER);

        check(
            crate::handlers::thread_group_live_count(PID) == 2,
            "the leader does not count as a thread again",
        )?;
        check(
            crate::task::task_get(LEADER)
                .is_some_and(|t| t.state.load(Ordering::SeqCst) == crate::task::TASK_RUNNING),
            "the leader is still a zombie",
        )?;
        check(
            crate::handlers::signal_pending_private(THREAD) == 0,
            "the thread kept its pending signals",
        )?;
        set_task(LEADER);
        check(
            call(Syscall::Umask.raw(), a0(0o022)) == Some(0o027),
            "umask lost",
        )?;
        let mut sig = 0i32;
        let _ = call(
            Syscall::Prctl.raw(),
            a1(PR_GET_PDEATHSIG, &mut sig as *mut i32 as u64),
        );
        check(sig == SIGHUP as i32, "parent-death signal lost")?;
        check(
            call(Syscall::Prctl.raw(), a0(PR_GET_NO_NEW_PRIVS)) == Some(1),
            "no_new_privs lost",
        )?;
        let mut subreaper = 0i32;
        let _ = call(
            Syscall::Prctl.raw(),
            a1(PR_GET_CHILD_SUBREAPER, &mut subreaper as *mut i32 as u64),
        );
        check(subreaper == 1, "the process lost its subreaper flag")?;
        // The raw call returns 20 - nice.
        check(
            call(Syscall::Getpriority.raw(), a1(0, 0)) == Some(13),
            "nice lost",
        )?;
        let mut mask = 0u64;
        let _ = call(
            Syscall::Sigprocmask.raw(),
            a3(0, 0, &mut mask as *mut u64 as u64, 8),
        );
        check(mask == blocked, "signal mask lost")?;
        check(
            crate::handlers::signal_pending_private(LEADER) == blocked,
            "pending signals lost",
        )?;
        let set = 1u64 << (SIGRT - 1);
        let now = [0u64; 2];
        for value in [40u64, 41] {
            let mut info = [0u8; 128];
            let got = call(
                Syscall::RtSigtimedwait.raw(),
                a3(
                    &set as *const u64 as u64,
                    info.as_mut_ptr() as u64,
                    now.as_ptr() as u64,
                    8,
                ),
            );
            check(got == Some(SIGRT as i64), "a queued signal was lost")?;
            check(
                info[24..32] == value.to_ne_bytes(),
                "a queued signal lost its value or order",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_exec_adopts_calling_thread);

/// The calling thread's children, living and dead, become the leader's, with
/// their exit signals and without a parent-death signal.
fn smoke_exec_adopts_children() -> TestResult {
    const DEAD: u64 = 0xE300;
    with_group(|| {
        leader_exits()?;
        set_task(OTHER);
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_PDEATHSIG, SIGHUP));
        crate::handlers::__test_parent_of_set_with_signal(OTHER, THREAD, 12);
        crate::handlers::__test_stage_pending_exit(THREAD, DEAD, 3 << 8);
        crate::handlers::exec_adopt_thread(THREAD, LEADER);
        check(
            crate::handlers::__test_parent_link(OTHER) == Some((LEADER, 12)),
            "a child did not move, or lost its exit signal",
        )?;
        check(
            crate::handlers::signal_pending_of(OTHER) == 0,
            "the exec sent a parent-death signal",
        )?;
        set_task(LEADER);
        let mut status = 0i32;
        let reaped = call(
            Syscall::Wait4.raw(),
            a3(DEAD, &mut status as *mut i32 as u64, 1, 0),
        );
        crate::handlers::__test_clear_pending_exits(LEADER);
        crate::handlers::__test_clear_pending_exits(THREAD);
        check(
            reaped == Some(DEAD as i64) && status == 3 << 8,
            "a dead child cannot be waited for after the exec",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_exec_adopts_children);

/// POSIX record locks belong to the process and pass through the exec; locks
/// of an open file description have another owner and stay as they are.
fn smoke_exec_keeps_record_locks() -> TestResult {
    use crate::fd::locks::{self, Lock, LockKind};
    const FILE: usize = 0xE000_E000;
    with_group(|| {
        let lock = |owner, kind, start| Lock {
            owner,
            kind,
            ty: locks::F_WRLCK,
            start,
            len: 1,
            dev: 1,
            ino: 1,
        };
        for l in [
            lock(THREAD, LockKind::Posix, 0),
            lock(THREAD, LockKind::Ofd, 1),
            lock(OTHER, LockKind::Posix, 2),
        ] {
            locks::try_set(FILE, l).map_err(|_| "could not lock")?;
        }
        locks::change_owner(THREAD, LEADER);
        let owner = |start| {
            locks::snapshot()
                .iter()
                .find(|l| l.dev == 1 && l.ino == 1 && l.start == start)
                .map(|l| l.owner)
        };
        let owners = [owner(0), owner(1), owner(2)];
        for who in [THREAD, LEADER, OTHER] {
            let _ = locks::release_owner(who);
        }
        let _ = locks::release_ofd_owner(THREAD);
        check(
            owners == [Some(LEADER), Some(THREAD), Some(OTHER)],
            "wrong lock owners after the exec",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_exec_keeps_record_locks);

/// The thread's tracer follows it to the process's id, what it traces stays
/// traced, and the old leader's rows are gone.
fn smoke_exec_moves_ptrace_rows() -> TestResult {
    use crate::ptrace::{__test_set_tracer, __test_tracee_count, exec_transfer, get_task_tracer};
    const TRACER: u64 = 0xE400;
    with_group(|| {
        let before = __test_tracee_count();
        __test_set_tracer(TID, Some(TRACER));
        __test_set_tracer(PID, Some(TRACER + 1));
        __test_set_tracer(OTHER, Some(TID));
        exec_transfer(TID, PID);
        check(
            get_task_tracer(PID) == Some(TRACER) && get_task_tracer(TID).is_none(),
            "the tracer did not follow the thread",
        )?;
        check(
            get_task_tracer(OTHER) == Some(PID),
            "the thread stopped being a tracer",
        )?;
        check(
            __test_tracee_count() == before + 2,
            "the number of tracees is wrong",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_exec_moves_ptrace_rows);
