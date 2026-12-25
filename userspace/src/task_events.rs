// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 1991-2002 Linus Torvalds
// Linux sources for portions of this file:
// - include/linux/entry-common.h (GPL-2.0)
// - kernel/entry/syscall-common.c (GPL-2.0)
// - kernel/signal.c (GPL-2.0-only)
// - kernel/exit.c (GPL-2.0-only)
// - kernel/fork.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. When which event is made and with what
// (trace_syscall_enter, trace_syscall_exit, trace_signal_generate,
// trace_signal_deliver, trace_sched_process_* and trace_task_*) is adapted from
// those files. A system call that waits runs again from its entry here, which is
// not to look like another call.

//! The process layer's side of the kernel's static tracepoints
//! ([`narf_lib::tracepoint`]): system calls, signals, and the life of tasks.
//!
//! Each function is a load or two while nobody uses the event. The pids are
//! those of the first pid namespace, as in Linux's events.

use crate::handlers::SigAction;
use crate::syscall::TrapContext;
use crate::user_task::UserTaskCtx;
use core::sync::atomic::Ordering;
use narf_lib::tracepoint::{
    self, comm_bytes, enabled, syscalls, SignalResult, TaskInfo, Tp, COMM_LEN,
};
use narf_scheduler::task_trace;
use narf_scheduler::TaskId;

fn info_of(task: u64) -> Option<TaskInfo> {
    task_trace::task_info(TaskId(task))
}

// ── Tasks ───────────────────────────────────────────────────────────

/// User space knows `task` as `pid`, of the process `tgid`.
pub(crate) fn note_ids(task: u64, pid: u64, tgid: u64) {
    task_trace::set_task_ids(TaskId(task), pid as u32, tgid as u32);
}

/// The old and the new name of a task.
pub(crate) type Names = ([u8; COMM_LEN], [u8; COMM_LEN]);

/// `task` is called `comm` from now on.
pub(crate) fn note_name(task: u64, comm: &str) -> Option<Names> {
    let new = comm_bytes(comm.as_bytes());
    let old = task_trace::set_task_comm(TaskId(task), &new)?;
    Some((old, new))
}

/// The new task `child` is called what `parent` is.
pub(crate) fn inherit_name(parent: u64, child: u64) {
    if let Some(parent) = info_of(parent) {
        let _ = task_trace::set_task_comm(TaskId(child), &parent.comm);
    }
}

/// `trace_task_rename` of `__set_task_comm`.
pub(crate) fn renamed(task: u64, names: Option<Names>) {
    if !enabled(Tp::TaskRename) {
        return;
    }
    if let (Some(info), Some((old, new))) = (info_of(task), names) {
        tracepoint::task_rename(info.pid, &old, &new, crate::proc_task::oom_score_adj(task));
    }
}

/// `trace_task_newtask` of `copy_process` and `trace_sched_process_fork` of
/// `kernel_clone`: the running task `parent` made `child`, which does not run
/// yet.
pub(crate) fn forked(parent: u64, child: u64, clone_flags: u64) {
    if enabled(Tp::TaskNewtask) || enabled(Tp::SchedProcessFork) {
        if let (Some(parent), Some(info)) = (info_of(parent), info_of(child)) {
            let oom_score_adj = crate::proc_task::oom_score_adj(child);
            tracepoint::task_newtask(&info, clone_flags, oom_score_adj);
            tracepoint::sched_process_fork(&parent, &info);
        }
    }
    let call = current_call();
    if call != 0 {
        // ret_from_fork: the child returns from the same call.
        crate::user_task::with_user_task_ctx(child, |uctx| {
            uctx.traced_fork.store(call, Ordering::Relaxed);
        });
    }
}

/// What `execve` was asked to run, if an event wants it.
pub(crate) fn exec_name(name: &str) -> Option<alloc::string::String> {
    enabled(Tp::SchedProcessExec).then(|| name.into())
}

/// `trace_sched_process_exec` of `exec_binprm`: the running task `task` runs
/// `name` now. `old_tid`: what its thread id was.
pub(crate) fn executed(task: u64, name: Option<alloc::string::String>, old_tid: u64) {
    if let (Some(name), Some(info)) = (name, info_of(task)) {
        tracepoint::sched_process_exec(name.as_bytes(), info.pid, old_tid as i32);
    }
}

/// `trace_sched_process_wait` of `do_wait`, for the pid that `pid` finds, or 0.
pub(crate) fn waits(pid: impl FnOnce() -> u64) {
    // One that slept and looks again is the same call.
    if enabled(Tp::SchedProcessWait) && !crate::syscall::reissued_after_park() {
        tracepoint::sched_process_wait(&task_trace::current_info(), pid() as i32);
    }
}

/// `trace_sched_process_exit` of `do_exit`, for the thread `task` of `pid`.
///
/// LINUX-GAP: of the last two threads that exit at the same moment, neither may
/// be told to be the last. They are only counted after their own cleanup.
pub(crate) fn exiting(pid: u64, task: u64) {
    if !enabled(Tp::SchedProcessExit) {
        return;
    }
    if let Some(info) = info_of(task) {
        let group_dead = crate::handlers::thread_group_live_count(pid) <= 1;
        tracepoint::sched_process_exit(&info, group_dead);
    }
}

/// `EXIT_ZOMBIE`: `task`, which exits, waits for its parent.
pub(crate) fn became_zombie(task: u64) {
    task_trace::set_task_zombie(TaskId(task));
}

/// `trace_sched_process_free` of `delayed_put_task_struct`.
pub(crate) fn freed(task: &narf_scheduler::TaskCputime) {
    if enabled(Tp::SchedProcessFree) {
        tracepoint::sched_process_free(&task_trace::info_of(task));
    }
}

// ── Signals ─────────────────────────────────────────────────────────

/// `trace_signal_generate` of `__send_signal_locked`: `signum`, with
/// `(si_errno, si_code)`, was sent to the thread `target` or to its process.
/// `result` is asked for only if somebody wants to know. In any context.
#[inline]
pub(crate) fn signal_generated(
    target: u64,
    signum: u32,
    (errno, code): (i32, i32),
    to_process: bool,
    result: impl FnOnce() -> SignalResult,
) {
    if !enabled(Tp::SignalGenerate) {
        return;
    }
    if let Some(info) = info_of(target) {
        tracepoint::signal_generate(signum, errno, code, &info, to_process, result());
    }
}

/// `trace_signal_deliver` of `get_signal`: the running thread takes `signum`
/// with this siginfo, and `action` is for it.
#[inline]
pub(crate) fn signal_delivered(
    signum: u32,
    siginfo: impl FnOnce() -> [u8; 128],
    action: impl FnOnce() -> Option<SigAction>,
) {
    if !enabled(Tp::SignalDeliver) {
        return;
    }
    // SEND_SIG_NOINFO.
    let info = if signum == 9 { [0; 128] } else { siginfo() };
    let word = |at: usize| i32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
    let action = action().unwrap_or_default();
    tracepoint::signal_deliver(
        signum,
        word(4),
        word(8),
        action.handler,
        u64::from(action.flags),
    );
}

// ── System calls ────────────────────────────────────────────────────

/// In [`UserTaskCtx::traced_call`]: the number is of the i386 table.
const COMPAT: u32 = 1 << 31;
/// A signal ended the wait of the call, and whatever comes is another one.
const INTERRUPTED: u32 = u32::MAX;

/// The system call that the running task is in, if its entry was told of, as in
/// [`UserTaskCtx::traced_call`].
pub(crate) fn current_call() -> u32 {
    let call = current_ctx().map_or(0, |uctx| uctx.traced_call.load(Ordering::Relaxed));
    if call == INTERRUPTED {
        0
    } else {
        call
    }
}

fn current_ctx() -> Option<&'static UserTaskCtx> {
    // SAFETY: the running task's own context, which lives as long as the task.
    // The callers here use it before they return.
    crate::user_task::current_user_task().map(|uctx| unsafe { &*uctx })
}

fn read_user(at: u64, to: &mut [u8]) -> bool {
    // SAFETY: at the entry of a system call, with the caller's memory active.
    unsafe { crate::handlers::copy_from_user(to, at) }.is_ok()
}

/// `trace_syscall_enter`: the running task makes the system call `nr`. `native`:
/// not one of the i386 table. `reissued`: it slept in the call, which now runs
/// again.
///
/// For a caller that found [`syscalls::enabled`].
#[cold]
#[inline(never)]
pub(crate) fn syscall_entered(ctx: &dyn TrapContext, nr: u32, native: bool, reissued: bool) {
    if let Some(uctx) = current_ctx() {
        if reissued && uctx.traced_call.load(Ordering::Relaxed) != INTERRUPTED {
            return;
        }
        let call = (nr & !COMPAT).wrapping_add(1) & !COMPAT;
        let call = if native { call } else { call | COMPAT };
        uctx.traced_call.store(call, Ordering::Relaxed);
    }
    let args = ctx.args();
    let args = [
        args.arg0, args.arg1, args.arg2, args.arg3, args.arg4, args.arg5,
    ];
    syscalls::enter(i64::from(nr as i32), &args, native, read_user);
}

/// `trace_syscall_exit`: the running task leaves the system call `nr`. With
/// `restart`, a signal ended its wait, and it returns that errno.
///
/// For a caller that found [`syscalls::enabled`].
#[cold]
#[inline(never)]
pub(crate) fn syscall_exited(ctx: &dyn TrapContext, nr: u32, native: bool, restart: Option<u64>) {
    if let Some(uctx) = current_ctx() {
        let next = if restart.is_some() { INTERRUPTED } else { 0 };
        uctx.traced_call.store(next, Ordering::Relaxed);
    }
    let ret = restart.unwrap_or_else(|| return_value(ctx, nr));
    syscalls::exit(i64::from(nr as i32), ret as i64, native);
    crate::perf_event::trace::relieve();
}

/// `syscall_get_return_value`.
fn return_value(ctx: &dyn TrapContext, nr: u32) -> u64 {
    // It returns whatever the interrupted code had in the register.
    #[cfg(target_arch = "x86_64")]
    const RT_SIGRETURN: u32 = 15;
    #[cfg(not(target_arch = "x86_64"))]
    const RT_SIGRETURN: u32 = 139;
    if nr != RT_SIGRETURN {
        if let Some(ret) = ctx.pending_return() {
            return ret.user_rax();
        }
    }
    let mut state = narf_scheduler::UserState::default();
    // SAFETY: `state` is a whole `UserState`.
    if !unsafe { ctx.save_user_state(core::ptr::addr_of_mut!(state).cast()) } {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    let value = state.rax;
    #[cfg(not(target_arch = "x86_64"))]
    let value = state.x[0];
    value
}

/// The new task of this context is about to enter user mode for the first time:
/// it returns 0 from the call that made it.
pub(crate) fn fork_returned(uctx: &UserTaskCtx) {
    if uctx.traced_fork.load(Ordering::Relaxed) != 0 {
        returned(uctx.traced_fork.swap(0, Ordering::Relaxed));
    }
}

/// The running task is about to enter a new program: it returns 0 from the
/// `execve` that is `call` ([`current_call`]).
pub(crate) fn exec_returned(call: u32) {
    if let Some(uctx) = current_ctx() {
        uctx.traced_call.store(0, Ordering::Relaxed);
    }
    if call != 0 {
        returned(call);
    }
}

#[cold]
fn returned(call: u32) {
    let nr = i64::from(call & !COMPAT) - 1;
    syscalls::exit(nr, 0, call & COMPAT == 0);
    crate::perf_event::trace::relieve();
}
