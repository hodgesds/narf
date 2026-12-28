// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `fs/stat.c::SYSCALL_DEFINE2(newfstat)` → `vfs_fstat` → `cp_new_stat`:
///
/// ```text
///     CLASS(fd_raw, f)(fd);
///     if (fd_empty(f))
///             return -EBADF;
///     ...
///     return copy_to_user(statbuf, &tmp, sizeof(tmp)) ? -EFAULT : 0;
/// ```
///
/// EBADF is decided before the destination is touched, so a stale descriptor
/// beats a bad pointer; this handler used to check the pointer first and
/// answer the bare -1 (= EPERM) for both. That matters because EBADF is the
/// one fstat error a caller is expected to recover from — glibc's stdio
/// re-probes a stream's descriptor with fstat and libraries that cache fds
/// across a fork/exec reopen on EBADF, while EPERM reads as "the file is
/// there and you may not look at it" and gets reported to the user verbatim.
pub(crate) fn sys_fstat_linux(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // Linux declares `unsigned int fd`; a negative fd wraps and misses the
    // table, which is EBADF either way.
    let fd = args.arg0 as u32;
    let out_ptr = args.arg1 as *mut linux_compat::Stat;
    let task = current_task_id();
    // Clone the FileOps out from under the fd-table lock BEFORE querying it.
    // `owners()` on a procfs node reaches `task_info` → `proc_task_info` →
    // `with_table(same task)`, and this table lock is a non-reentrant
    // IrqSafeSpinLock — calling it inside the closure self-deadlocks (with
    // IF=0) on any `fstat` of a `/proc/self` fd. The read-only queries below
    // do not need the table lock; the cloned Arc keeps the node alive.
    let ops = fd::with_table(task, |t| t.get(fd).map(|e| e.ops.clone()));
    // `vfs_getattr`: `fuse_getattr` can refuse even on an open file.
    if let Some(Some(ops)) = &ops {
        if let Err(errno) = getattr(&**ops, StatRequest::STAT) {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    let (s, (uid, gid), rdev, ino, attrs) = match ops {
        Some(Some(ops)) => (
            ops.stat(),
            ops.owners(),
            ops.rdev(),
            ops.ino(),
            ops.inode_attrs(),
        ),
        _ => {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
    };
    // A NULL statbuf is the cp_new_stat arm — reached only once the
    // descriptor has been accepted, exactly as in Linux.
    if out_ptr.is_null() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let out = linux_stat_from_fs(s, uid, gid, rdev, ino, attrs);
    // `cp_new_stat`, or `cp_stat64` for an i386 call: see `put_linux_stat`.
    if put_linux_stat(&*ctx, out_ptr as u64, &out).is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}
