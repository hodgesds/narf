// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_getegid(ctx: &mut dyn TrapContext) {
    ctx.set_return(SyscallReturn::ok(gid_to_user(
        current_task_id(),
        read_uidgid(current_task_id()).egid,
    ) as u64));
}
