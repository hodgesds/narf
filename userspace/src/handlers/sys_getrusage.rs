// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_getrusage(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `who` is a C int (SYSCALL_DEFINE2(getrusage, int, who, ...)): only the
    // low 32 bits count, so a -1 passed through a 32-bit register is
    // RUSAGE_CHILDREN whatever the upper half holds.
    let who = i64::from(args.arg0 as u32 as i32);
    let out = args.arg1;
    // kernel/sys.c getrusage(): RUSAGE_SELF is the whole thread group,
    // RUSAGE_THREAD the calling thread, RUSAGE_CHILDREN the group's reaped
    // children. The times are the scheduler's exact user/kernel accounting.
    const RUSAGE_SELF: i64 = 0;
    const RUSAGE_CHILDREN: i64 = -1;
    const RUSAGE_THREAD: i64 = 1;
    // Linux SYSCALL_DEFINE2(getrusage): an unknown `who` is -EINVAL, checked
    // BEFORE `ru` is touched (so a bad `who` beats a NULL ru); the copy-out —
    // including a NULL/faulting ru — is -EFAULT.
    if who != RUSAGE_SELF && who != RUSAGE_CHILDREN && who != RUSAGE_THREAD {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if out == 0 {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let task = current_task_id();
    let rusage = match who {
        RUSAGE_CHILDREN => rusage_of_children(task),
        RUSAGE_THREAD => rusage_of_thread(task),
        _ => rusage_of_process(task),
    };
    if write_rusage(out, &rusage).is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}
