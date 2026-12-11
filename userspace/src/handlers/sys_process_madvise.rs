// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `process_madvise(pidfd, iov, iovcnt, advice, flags)` — apply `advice`
/// to ranges in a target process's address space. NARF supports the
/// caller's own AS (the common self-advise use); a foreign AS returns
/// EPERM. Returns the number of bytes advised: the first range that fails ends
/// the call, and its error is reported only if none was advised before it
/// (`mm/madvise.c::vector_madvise`).
pub(crate) fn sys_process_madvise(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let pidfd = a.arg0 as u32;
    let iovcnt = a.arg2 as usize;
    let advice = a.arg3 as i32;
    let flags = a.arg4 as u32;
    // mm/madvise.c:2118-2131: `flags != 0` (-EINVAL), then the iovec import
    // (more than UIO_MAXIOV segments -EINVAL, a fault -EFAULT), then
    // `pidfd_get_task`: not a pidfd -EBADF; it resolves PIDTYPE_TGID, so a
    // PIDFD_THREAD pidfd naming a non-leader, or a reaped process, is -ESRCH.
    if flags != 0 || iovcnt > 1024 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let Some(iov) = read_iovecs(a.arg1, iovcnt) else {
        ctx.set_return(errno_ret(EFAULT));
        return;
    };
    let task = current_task_id();
    let Some(target_pid) = fd::with_table(task, |t| {
        t.get(pidfd).and_then(|e| e.ops.pidfd_target_pid())
    })
    .flatten() else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    // The pidfd is keyed by an outer id, never a scheduler TaskId; only a
    // thread-group leader's pid names a TGID task.
    let Some(target) = pid_to_task_raw(target_pid)
        .filter(|&t| t == task || crate::task::task_get(t).is_some())
    else {
        ctx.set_return(errno_ret(ESRCH));
        return;
    };
    // LINUX-GAP: only the caller's own mm can be advised. Linux would go on
    // to mm_access / process_madvise_remote_valid / CAP_SYS_NICE for a
    // remote mm; NARF refuses every remote one with -EPERM.
    if !shares_mm(task, target) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let as_ref = match current_address_space() {
        Some(a) => a,
        None => {
            ctx.set_return(no_address_space());
            return;
        }
    };
    let mut total: u64 = 0;
    for (base, len_in) in iov {
        let advised = match madvise_should_skip(base, len_in, advice) {
            Ok(Some(len)) => do_madvise(&as_ref, base, len, advice),
            Ok(None) => Ok(()),
            Err(errno) => Err(errno),
        };
        if let Err(errno) = advised {
            if total == 0 {
                ctx.set_return(errno_ret(errno));
                return;
            }
            break;
        }
        total = total.saturating_add(len_in);
    }
    ctx.set_return(SyscallReturn::ok(total));
}
