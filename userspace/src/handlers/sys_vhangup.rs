// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `vhangup(2)`: hang up the caller's controlling terminal. login(1) and getty
/// use it to be alone on the terminal before they open it again. On a pty every
/// open file of the slave is hung up and the session loses it
/// (`tty_vhangup_self` -> `tty_vhangup`).
///
/// LINUX-GAP: all `/dev/ttyN` are one terminal, and their open files cannot be
/// hung up. On a console this does nothing, and the caller keeps its files.
///
/// Linux `fs/open.c::sys_vhangup` gates on `capable(CAP_SYS_TTY_CONFIG)`
/// returning `-EPERM` when unprivileged.
pub(crate) fn sys_vhangup(ctx: &mut dyn TrapContext) {
    if !capable(CAP_SYS_TTY_CONFIG) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // `get_current_tty`.
    if let Some(tty_id) = task_ctty(current_task_id()) {
        if !narf_filesystem::is_console_tty_id(tty_id) {
            narf_filesystem::devfs_pty::pty_vhangup(tty_id);
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}
