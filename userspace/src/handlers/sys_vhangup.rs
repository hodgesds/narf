// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `vhangup(2)`: hang up the caller's controlling terminal. login(1) and getty
/// use it to be alone on the terminal before they open it again. Every open file
/// of the terminal is hung up, on a pty those of the slave, and the session loses
/// it (`tty_vhangup_self` -> `tty_vhangup`).
///
/// Linux `fs/open.c::sys_vhangup` gates on `capable(CAP_SYS_TTY_CONFIG)`
/// returning `-EPERM` when unprivileged.
pub(crate) fn sys_vhangup(ctx: &mut dyn TrapContext) {
    if !capable(CAP_SYS_TTY_CONFIG) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // `get_current_tty`. The console that a process was born with is no
    // session's, and stays as it is.
    match ctty_for(process_state_key(current_task_id())) {
        None | Some(CTTY_DETACHED) => {}
        Some(tty_id) => match narf_filesystem::console_tty::port_by_id(tty_id) {
            Some(port) => console_vhangup(port),
            None => narf_filesystem::devfs_pty::pty_vhangup(tty_id),
        },
    }
    ctx.set_return(SyscallReturn::ok(0));
}
