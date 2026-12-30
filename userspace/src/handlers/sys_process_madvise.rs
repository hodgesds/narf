// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `process_madvise(pidfd, iov, iovcnt, advice, flags)` — apply `advice`
/// to ranges in a target process's address space. NARF supports the
/// caller's own AS (the common self-advise use); a foreign AS returns
/// EPERM. Returns the number of bytes advised: those of the ranges before the
/// first one that fails, or its error if that is the first.
pub(crate) fn sys_process_madvise(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let pidfd = a.arg0 as i32;
    let iovcnt = a.arg2 as usize;
    let advice = a.arg3 as i32;
    let flags = a.arg4 as u32;
    // mm/madvise.c:2118-2131: `flags != 0` (-EINVAL), then the iovec import
    // (more than UIO_MAXIOV segments -EINVAL, a fault -EFAULT), then
    // `pidfd_get_task`: not a pidfd -EBADF; it resolves PIDTYPE_TGID, so a
    // PIDFD_THREAD pidfd naming a non-leader, or a reaped process, is -ESRCH.
    if flags != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let iov = match import_iovec_ranges(a.arg1, iovcnt, false) {
        Ok(iov) => iov,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let task = current_task_id();
    let target = match pidfd_get_task(task, pidfd) {
        Ok(target) => target,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // LINUX-GAP: only the caller's own mm can be advised. Linux would go on
    // to mm_access / process_madvise_remote_valid / CAP_SYS_NICE for a
    // remote mm; NARF refuses every remote one with -EPERM.
    if !shares_mm(task, target) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // `madvise_behavior_valid`, also without a range to advise.
    let mut result = do_madvise(0, 0, advice);
    // `vector_madvise`: a range counts once all of it was advised, and an
    // empty one is stepped over with the range before it.
    let total: usize = iov.iter().map(|(_, len)| len).sum();
    let mut done = 0;
    for (index, (base, len)) in iov.into_iter().enumerate() {
        if result.value != 0 || done == total {
            break;
        }
        if index != 0 && len == 0 {
            continue;
        }
        result = do_madvise(base, len as u64, advice);
        if result.value == 0 {
            done += len;
        }
    }
    if done != 0 {
        result = SyscallReturn::ok(done as u64);
    }
    ctx.set_return(result);
}
