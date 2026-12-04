// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_restart_syscall(ctx: &mut dyn TrapContext) {
    ctx.set_return(errno_ret(EINTR));
}
