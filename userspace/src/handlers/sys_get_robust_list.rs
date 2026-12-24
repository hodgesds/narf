// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `kernel/futex/syscalls.c::SYSCALL_DEFINE3(get_robust_list)` — read back
/// the robust futex list head registered for `pid` (0 = the caller).
///
/// ```text
/// struct robust_list_head __user *head = futex_get_robust_list_common(pid, false);
/// if (IS_ERR(head))
///         return PTR_ERR(head);
/// if (put_user(sizeof(*head), len_ptr))
///         return -EFAULT;
/// return put_user(head, head_ptr);
/// ```
///
/// Two things that are easy to get backwards and both matter to a caller:
///
///   * The LENGTH is written first, and its failure is fatal. NARF wrote
///     the head first and then ignored a failing length write entirely, so
///     `get_robust_list(0, &head, (void *)1)` reported success with `head`
///     already stored and `len` never written — the caller then walks the
///     list with an uninitialised stride.
///   * Linux always reports `sizeof(*head)`, never the length the task
///     registered. The value is the kernel's own ABI version, which is why
///     `set_robust_list` refuses any other length in the first place.
pub(crate) fn sys_get_robust_list(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let head_out = a.arg1;
    let len_out = a.arg2;
    // `futex_get_robust_list_common` (kernel/futex/syscalls.c:57-76): `int
    // pid`; 0 is current, anything else is `find_task_by_vpid(pid)` — any
    // thread, a non-leader's tid included (the robust list is per-thread) —
    // or -ESRCH; then `ptrace_may_access(PTRACE_MODE_READ_REALCREDS)` or
    // -EPERM. The table is keyed by scheduler TaskId.
    let me = current_task_id();
    let pid = a.arg0 as i32;
    let task = if pid == 0 {
        me
    } else {
        let Some(task) = find_task_by_vpid(me, pid) else {
            ctx.set_return(errno_ret(ESRCH));
            return;
        };
        task
    };
    // `exec_update_lock` (-EINTR if killed): the list is one of the program
    // that the check is about. Not held for the copies to the caller.
    let Ok(update) = crate::exec_lock::UpdateGuard::share(task) else {
        ctx.set_return(errno_ret(EINTR));
        return;
    };
    if !ptrace_may_access(me, task) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let head = crate::robust_list::head_of(task);
    drop(update);
    // SAFETY: `len_out` is the user `size_t*` out-pointer; copy_to_user
    // range-validates the 8-byte write (a null pointer is rejected there,
    // which is exactly Linux's put_user failure).
    if unsafe {
        copy_to_user(
            len_out,
            &crate::robust_list::ROBUST_LIST_HEAD_SIZE.to_ne_bytes(),
        )
    }
    .is_err()
    {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // SAFETY: `head_out` is the user `void**` out-pointer; copy_to_user
    // range-validates the 8-byte write.
    if unsafe { copy_to_user(head_out, &head.to_ne_bytes()) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}
