// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_close(ctx: &mut dyn TrapContext) {
    let fd = ctx.args().arg0 as u32;
    let task = current_task_id();
    // The descriptor is gone before the flush, which can block, and stays gone
    // if that fails.
    let Some(file) = fd::with_table(task, |table| table.take(fd)).flatten() else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    // `SYSCALL_DEFINE1(close)` returns what `filp_flush` did.
    let closed = fd::filp_close(task, file);
    crate::socket::collect_if_needed();
    ctx.set_return(match closed {
        Ok(()) => SyscallReturn::ok(0),
        Err(error) => errno_ret(copy_fs_errno(error)),
    });
}
