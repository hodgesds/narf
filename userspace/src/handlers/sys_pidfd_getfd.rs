// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

/// `pidfd_getfd(pidfd, targetfd, flags)` — clone an fd out of the
/// process referenced by `pidfd` into the caller's fd table. Since an
/// `FdEntry` holds an `TcbArc<dyn FileOps>`, the clone shares the same open
/// file description, exactly like Linux.
pub(crate) fn sys_pidfd_getfd(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let pidfd = a.arg0 as u32;
    let targetfd = a.arg1 as u32;
    if a.arg2 != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    // `pidfd_getfd` takes a real descriptor only: `fdget(pidfd)`.
    let target = match i32::try_from(pidfd).map_or(Err(EBADF), |pidfd| pidfd_target(task, pidfd)) {
        Ok(target) => target,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `get_pid_task(pid, PIDTYPE_PID)` (kernel/pid.c:916): the pidfd's own
    // task — a process pidfd's leader, or the thread a PIDFD_THREAD pidfd was
    // opened on. The pidfd holds an outer id, never a scheduler TaskId; one
    // that names no live task any more is -ESRCH.
    let Some(target_tid) = target.task else {
        ctx.set_return(errno_ret(ESRCH));
        return;
    };
    // `__pidfd_fget`, under `exec_update_lock` (-EINTR if killed): the file is
    // one of the program that the check is about.
    let Ok(update) = crate::exec_lock::UpdateGuard::share(target_tid) else {
        ctx.set_return(errno_ret(EINTR));
        return;
    };
    if !ptrace_may_access(task, target_tid) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // `fget_task` + `receive_fd(file, NULL, O_CLOEXEC)`: the caller gets the
    // target's open file itself — one file position, one set of status
    // flags, one name in `/proc/<pid>/fd` — at a descriptor that is always
    // allocated with close-on-exec set.
    let Some((ops, description, status_flags)) =
        fd::with_table(target_tid, |t| t.export_description(targetfd)).flatten()
    else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    drop(update);
    let installed = fd::with_table_alloc(task, |t| {
        t.open_transferred(ops, Some(description), status_flags, crate::fd::FD_CLOEXEC)
    })
    .flatten();
    match installed {
        Some(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
        None => {
            // `kernel/pid.c::SYSCALL_DEFINE3(pidfd_getfd)` ends in
            // `get_unused_fd_flags`, so a full table is -EMFILE. -EBADF here
            // would blame the caller's descriptor arguments, which were fine.
            ctx.set_return(errno_ret(EMFILE));
        }
    }
}
