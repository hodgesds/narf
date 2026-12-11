// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

use crate::robust_list::{COMPAT_ROBUST_LIST_HEAD_SIZE, ROBUST_LIST_HEAD_SIZE};

/// `kernel/futex/syscalls.c::SYSCALL_DEFINE2(set_robust_list)` —
/// register the calling thread's robust futex list head.
///
/// ```text
/// /* The kernel knows only one size for now: */
/// if (unlikely(len != sizeof(*head)))
///         return -EINVAL;
/// ```
///
/// The length is the ABI version handshake for this call: it is how a libc
/// built against a future, larger `robust_list_head` finds out that this
/// kernel would walk its list with the OLD layout. Accepting any length
/// means the kernel later reads `futex_offset` from the wrong offset and
/// marks the wrong words FUTEX_OWNER_DIED — silent corruption instead of
/// an EINVAL the libc can fall back from. (glibc and musl both pass
/// exactly 24 here, so this rejects only genuinely mismatched callers.)
pub(crate) fn sys_set_robust_list(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let head_size = if ctx.in_ia32_syscall() {
        COMPAT_ROBUST_LIST_HEAD_SIZE
    } else {
        ROBUST_LIST_HEAD_SIZE
    };
    if a.arg1 != head_size {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    crate::robust_list::register(task, a.arg0, a.arg1);
    ctx.set_return(SyscallReturn::ok(0));
}
