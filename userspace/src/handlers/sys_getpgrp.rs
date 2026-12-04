// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `getpgrp()` — the calling process's process-group id (legacy; takes
/// no argument, so it always targets self).
pub(crate) fn sys_getpgrp(ctx: &mut dyn TrapContext) {
    ctx.set_return(SyscallReturn::ok(current_task_pgid_user()));
}
