// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pidfd_getfd(pidfd, targetfd, flags)` — clone an fd out of the
/// process referenced by `pidfd` into the caller's fd table. Since an
/// `FdEntry` holds an `Arc<dyn FileOps>`, the clone shares the same open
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
    let target_pid = match fd::with_table(task, |t| {
        t.get(pidfd).and_then(|e| e.ops.pidfd_target_pid())
    })
    .flatten()
    {
        Some(p) => p,
        None => {
            ctx.set_return(errno_ret(EBADF)); // EBADF (not a pidfd)
            return;
        }
    };
    // `get_pid_task(pid, PIDTYPE_PID)` (kernel/pid.c:916): the pidfd's own
    // task — a process pidfd's leader, or the thread a PIDFD_THREAD pidfd was
    // opened on. The pidfd holds an outer id, never a scheduler TaskId; one
    // that names no live task any more is -ESRCH.
    let Some(target_tid) = pid_to_task_raw(target_pid)
        .or_else(|| linux_tid_to_task_raw(target_pid))
        .filter(|&t| t == task || crate::task::task_get(t).is_some())
    else {
        ctx.set_return(errno_ret(ESRCH));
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
