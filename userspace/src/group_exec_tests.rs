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
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_DISABLED, PERF_ATTR_FLAG_ENABLE_ON_EXEC, PERF_ATTR_FLAG_INHERIT,
    PERF_COUNT_SW_CONTEXT_SWITCHES, PERF_COUNT_SW_TASK_CLOCK, PERF_TYPE_SOFTWARE,
};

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
const PR_SET_DUMPABLE: u64 = 4;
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
        check(
            kept == Some((true, SIGHUP as u32)),
            "wrong prctl state kept",
        )?;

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

const UID: u64 = 1200;
const GID: u64 = 1300;
const GROUP: u32 = 1400;
/// CAP_SETGID and CAP_SETUID.
const SETID_CAPS: u64 = 1 << 6 | 1 << 7;

/// The calling task drops to an ordinary user, as a service does.
fn drop_privileges() -> Result<(), &'static str> {
    let groups = [GROUP];
    check(
        call(Syscall::Setgroups.raw(), a1(1, groups.as_ptr() as u64)) == Some(0)
            && call(Syscall::Setresgid.raw(), a2(GID, GID, GID)) == Some(0)
            && call(Syscall::Setresuid.raw(), a2(UID, UID, UID)) == Some(0),
        "could not drop privileges",
    )
}

/// `task` is the user [`drop_privileges`] made of it, or root.
fn check_user(task: u64, dropped: bool, msg: &'static str) -> Result<(), &'static str> {
    let cred = crate::cred::snapshot(task);
    let user = cred.ids.uid == UID as u32
        && cred.ids.euid == UID as u32
        && cred.ids.gid == GID as u32
        && cred.caps.permitted == 0
        && cred.caps.effective == 0
        && cred.groups.as_deref() == Some(&[GROUP]);
    let root = cred.ids.uid == 0 && cred.caps.permitted & SETID_CAPS == SETID_CAPS;
    check(if dropped { user } else { root }, msg)
}

/// Linux `release_task` drops a task's credential, not its exit: a main thread
/// that exits first keeps answering for the process with the credentials it
/// had. They used to go at its exit, and the process looked like root, with
/// every capability, for as long as it ran.
fn smoke_leader_exit_keeps_credentials() -> TestResult {
    with_group(|| {
        set_task(LEADER);
        drop_privileges()?;
        // `commit_creds` closed the process to its new user; it opens itself.
        check(
            call(Syscall::Prctl.raw(), a1(PR_SET_DUMPABLE, 1)) == Some(0),
            "could not make the process dumpable",
        )?;
        leader_exits()?;
        check_user(LEADER, true, "the process became root with its main thread")?;
        check(
            crate::task::__test_cached_identity(LEADER) == Some((PID, UID as u32, GID as u32)),
            "wrong effective ids after the main thread's exit",
        )?;
        // What the lost credential made visible: its own user could not look
        // at the process any more.
        set_task(OTHER);
        drop_privileges()?;
        check(
            crate::handlers::ptrace_may_access(OTHER, LEADER),
            "the process's own user may not trace it",
        )?;
        // LEADER, a zombie, and OTHER. `release_task` ends that, not the exit.
        let count = || crate::handlers::__test_nproc_count(UID as u32);
        check(
            count() == 2,
            "a zombie does not count as a process of its user",
        )?;
        crate::task::release_task(LEADER);
        check(
            count() == 1,
            "a released task still counts as a process of its user",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_leader_exit_keeps_credentials);

/// `copy_creds` and `commit_creds`: threads start with one credential object,
/// and a change by one of them gives only that thread a new one.
fn smoke_threads_share_credentials_until_changed() -> TestResult {
    with_group(|| {
        crate::handlers::cred_fork(OTHER, LEADER);
        set_task(LEADER);
        check(
            call(Syscall::Setresgid.raw(), a2(0, 0, 0)) == Some(0)
                && call(Syscall::Setfsgid.raw(), a0(GID)) == Some(0),
            "could not change a credential",
        )?;
        crate::handlers::cred_fork(LEADER, THREAD);
        let shared = crate::cred::snapshot(LEADER);
        check(
            Arc::ptr_eq(&shared, &crate::cred::snapshot(THREAD)),
            "a new thread has its own copy of the credential",
        )?;

        set_task(THREAD);
        drop_privileges()?;
        check_user(THREAD, true, "the thread kept its credential")?;
        check_user(LEADER, false, "a thread changed another one's credential")?;
        check(
            Arc::ptr_eq(&shared, &crate::cred::snapshot(LEADER)),
            "the other thread got a new credential",
        )?;
        check(
            shared.ids.uid == 0 && shared.ids.fsgid == GID as u32,
            "a published credential changed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_threads_share_credentials_until_changed);

/// An exec by another thread than the leader goes on with the credential of
/// the thread that called it, also where the leader had dropped more.
fn smoke_exec_takes_calling_threads_credentials() -> TestResult {
    with_group(|| {
        set_task(LEADER);
        drop_privileges()?;
        leader_exits()?;
        set_task(THREAD);
        check(
            call(Syscall::Setfsgid.raw(), a0(GID)) == Some(0),
            "setfsgid failed",
        )?;
        crate::handlers::exec_adopt_thread(THREAD, LEADER);
        check_user(LEADER, false, "the exec kept the leader's credential")?;
        check(
            Arc::ptr_eq(
                &crate::cred::snapshot(THREAD),
                &crate::cred::snapshot(LEADER),
            ),
            "the exec did not take the thread's credential",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_exec_takes_calling_threads_credentials);

/// What left its cgroup by exiting is known as such until its id is free, so
/// that no write puts it into another one: a thread, and the whole process.
#[cfg(feature = "cgroup")]
fn smoke_exec_group_exits_from_its_cgroup() -> TestResult {
    use crate::handlers::{cgroup_exit_observer, cgroup_task_exiting};
    with_group(|| {
        check(
            !cgroup_task_exiting(TID) && !cgroup_task_exiting(PID),
            "a running thread counts as one that exited",
        )?;
        let _ = crate::task::release_task(THREAD);
        check(
            cgroup_task_exiting(TID),
            "a released thread does not count as one that exited",
        )?;
        check(
            !cgroup_task_exiting(PID),
            "a process has exited with one of its threads",
        )?;
        cgroup_exit_observer(PID, LEADER);
        check(
            cgroup_task_exiting(PID),
            "a process that left its cgroup does not count as one that exited",
        )?;
        check(
            !cgroup_task_exiting(PID + 1),
            "an id that nothing has counts as one that exited",
        )
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!("syscall_abi", smoke_exec_group_exits_from_its_cgroup);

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

/// Once an exec has given its image to the main thread's task, the end of the
/// calling thread's task is not the exit of a thread.
fn smoke_exec_hand_over_is_no_thread_exit() -> TestResult {
    with_group(|| {
        let group = of(THREAD).ok_or("no group")?;
        check(group.begin_exec(THREAD), "an exec could not start")?;
        check(!handed_over(THREAD), "handed over without an image")?;
        group.image_ready.store(true, Ordering::SeqCst);
        check(handed_over(THREAD), "the thread still exits as one")?;
        check(!handed_over(LEADER), "the main thread goes on elsewhere")
    })
}
kernel_test_in!("syscall_abi", smoke_exec_hand_over_is_no_thread_exit);

/// `perf_event_open` of a software event of `pid`, a thread's or a main thread's
/// id, on any CPU.
fn try_open_perf(pid: u64, config: u64, flags: u64) -> Option<i64> {
    let attr = PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: core::mem::size_of::<PerfEventAttr>() as u32,
        config,
        flags,
        ..PerfEventAttr::default()
    };
    call(
        Syscall::PerfEventOpen.raw(),
        a3(&attr as *const _ as u64, pid, -1i64 as u64, -1i64 as u64),
    )
}

fn open_perf(pid: u64, config: u64, flags: u64) -> Result<u64, &'static str> {
    match try_open_perf(pid, config, flags) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("perf_event_open failed"),
    }
}

fn read_perf(fd: u64) -> Result<u64, &'static str> {
    let mut count = [0u64; 1];
    set_task(FAKE_TASK);
    match call(Syscall::Read.raw(), a2(fd, count.as_mut_ptr() as u64, 8)) {
        Some(8) => Ok(count[0]),
        _ => Err("could not read a perf event"),
    }
}

/// Every task-bound event with a task in this group, as the switch hook's
/// filter counts them.
fn perf_gates() -> [u32; 2] {
    [THREAD, LEADER].map(|task| crate::perf_event::__test_perf_switch_gates(task).1)
}

/// What `task` ran for, on its own clock.
fn runs(task: u64, ns: u64) -> Result<(), &'static str> {
    check(
        crate::handlers::__test_account_cpu_ns(task, ns),
        "the task has no CPU clock",
    )
}

/// The thread execs, as far as perf events go: the main thread has exited, and
/// the thread switches out and exits once its task's part is done.
fn thread_execs_with_perf() -> Result<(), &'static str> {
    crate::perf_event::on_thread_exit(PID, LEADER);
    leader_exits()?;
    set_task(THREAD);
    crate::handlers::exec_adopt_thread(THREAD, LEADER);
    crate::perf_event::on_task_switch(THREAD, false);
    crate::perf_event::on_thread_exit(PID, THREAD);
    set_task(FAKE_TASK);
    Ok(())
}

/// A task clock of the thread goes on with the new program and loses nothing.
/// One of the old main thread ended with it, though the new one has its task,
/// and one that the thread inherited counts both.
fn smoke_exec_keeps_perf_task_clocks() -> TestResult {
    with_group(|| {
        let before = perf_gates();
        let thread = open_perf(TID, PERF_COUNT_SW_TASK_CLOCK, 0)?;
        let leader = open_perf(PID, PERF_COUNT_SW_TASK_CLOCK, 0)?;
        let both = open_perf(PID, PERF_COUNT_SW_TASK_CLOCK, PERF_ATTR_FLAG_INHERIT)?;
        crate::perf_event::on_fork(PID, PID, LEADER, THREAD);
        // The main thread ran for longer than the one that takes its place.
        runs(LEADER, 50_000)?;
        runs(THREAD, 7_000)?;
        let counts = || -> Result<[u64; 3], &'static str> {
            Ok([read_perf(thread)?, read_perf(leader)?, read_perf(both)?])
        };
        check(
            counts()? == [7_000, 50_000, 57_000],
            "wrong task clocks before the exec",
        )?;
        thread_execs_with_perf()?;
        check(
            counts()? == [7_000, 50_000, 57_000],
            "the exec changed a task clock",
        )?;
        runs(LEADER, 300)?;
        check(
            counts()? == [7_300, 50_000, 57_300],
            "wrong task clocks in the new program",
        )?;
        for fd in [thread, leader, both] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        check(
            perf_gates() == before,
            "an event that is closed is still looked for",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_exec_keeps_perf_task_clocks);

/// `find_get_context`: no event can be opened on a task that is past
/// `perf_event_exit_task`, though it still has its id: ESRCH. The events it had
/// keep their counts. The task that an exec takes over has a perf context again.
fn smoke_perf_open_on_an_exiting_task() -> TestResult {
    with_group(|| {
        let clock = PERF_COUNT_SW_TASK_CLOCK;
        let before = open_perf(PID, clock, 0)?;
        runs(LEADER, 5_000)?;
        crate::perf_event::exit_task(PID, LEADER);
        check(
            read_perf(before)? == 5_000,
            "the exit of its task changed the count of an event",
        )?;
        check(
            try_open_perf(PID, clock, 0) == Some(ESRCH),
            "an event was opened on a task that has exited",
        )?;
        let other = open_perf(TID, clock, 0)?;
        crate::perf_event::exec_transfer(THREAD, LEADER);
        let after = open_perf(PID, clock, 0)?;
        for fd in [before, other, after] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_perf_open_on_an_exiting_task);

/// The events of the thread are found when the main thread's task runs, and not
/// those of the old main thread. `enable_on_exec` is for the thread's.
fn smoke_exec_moves_perf_contexts() -> TestResult {
    with_group(|| {
        narf_lib::perf::set_sw_event_hook(crate::perf_event::note_task_sw_event);
        let before = perf_gates();
        let switches = PERF_COUNT_SW_CONTEXT_SWITCHES;
        let on_exec = PERF_ATTR_FLAG_DISABLED | PERF_ATTR_FLAG_ENABLE_ON_EXEC;
        let running = open_perf(TID, switches, 0)?;
        let waiting = open_perf(TID, switches, on_exec)?;
        let old = open_perf(PID, switches, on_exec)?;
        let counts = || -> Result<[u64; 3], &'static str> {
            Ok([read_perf(running)?, read_perf(waiting)?, read_perf(old)?])
        };
        let switched = |task| {
            crate::perf_event::on_task_switch(task, true);
            crate::perf_event::on_task_switch(task, false);
        };
        switched(THREAD);
        check(counts()? == [1, 0, 0], "wrong counts before the exec")?;
        thread_execs_with_perf()?;
        crate::perf_event::on_exec(LEADER, &[], &[], "/bin/true");
        check(counts()? == [1, 0, 0], "the exec counted as a switch")?;
        switched(LEADER);
        check(
            counts()? == [2, 1, 0],
            "the events did not follow the thread",
        )?;
        switched(THREAD);
        check(
            counts()? == [2, 1, 0],
            "the events are still on the thread's old task",
        )?;
        for fd in [running, waiting, old] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        check(
            perf_gates() == before,
            "an event that is closed is still looked for",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_exec_moves_perf_contexts);

/// `task/<tid>/status` and `stat` describe the thread. A main thread that has
/// exited stays there as a zombie until its process ends.
fn smoke_proc_shows_each_thread_and_an_exited_leader() -> TestResult {
    use narf_filesystem::procfs::TaskInfoQuery;
    with_group(|| {
        set_task(THREAD);
        drop_privileges()?;
        leader_exits()?;
        let thread = |tid| crate::handlers::proc_task_info(PID, TaskInfoQuery::Thread(tid));
        let (leader, worker) = (
            thread(PID).ok_or("the exited main thread has no status")?,
            thread(TID).ok_or("a thread has no status")?,
        );
        check(
            crate::handlers::proc_thread_list(PID).contains(&PID),
            "the exited main thread is not listed",
        )?;
        check(
            leader.state == 'Z'
                && crate::handlers::proc_thread_stat(PID).is_some_and(|t| t.state == 'Z'),
            "the exited main thread is not a zombie",
        )?;
        check(worker.state != 'Z', "a running thread is a zombie")?;
        check(
            leader.uid == 0 && worker.uid == UID as u32,
            "a thread's status has another thread's ids",
        )?;
        check(
            leader.pid == worker.pid,
            "the threads are not in one process",
        )?;
        check(
            thread(OTHER).is_none(),
            "another process's thread has a status here",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_proc_shows_each_thread_and_an_exited_leader
);
