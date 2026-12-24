// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `flock(fd, operation)` — `fs/locks.c::SYSCALL_DEFINE2(flock)`:
///
/// ```text
///   if (cmd & LOCK_MAND) return 0;                  /* removed in 5.15 */
///   type = flock_translate_cmd(cmd & ~LOCK_NB);
///   if (type < 0) return type;                      /* -EINVAL */
///   f = fdget(fd); if (fd_empty(f)) return -EBADF;
///   ... locks_lock_file_wait() -> -EWOULDBLOCK when LOCK_NB conflicts
/// ```
///
/// The `-1` sentinel used to cover all three, so the canonical single-instance
/// idiom — `flock(lockfd, LOCK_EX | LOCK_NB)` and treat EWOULDBLOCK as
/// "another copy is already running" — saw EPERM and aborted instead.
pub(crate) fn sys_flock(ctx: &mut dyn TrapContext) {
    use crate::fd::locks::{Lock, F_RDLCK, F_UNLCK, F_WRLCK};
    const LOCK_SH: u32 = 1;
    const LOCK_EX: u32 = 2;
    const LOCK_NB: u32 = 4;
    const LOCK_UN: u32 = 8;
    // LOCK_MAND lost its meaning in 5.15; the syscall now warns once and
    // reports success without taking anything.
    const LOCK_MAND: u32 = 32;
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let op = args.arg1 as u32;
    let task = current_task_id();
    if op & LOCK_MAND != 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // `flock_translate_cmd(cmd & ~LOCK_NB)` runs BEFORE the fd lookup, so a
    // malformed operation outranks a closed descriptor: exactly one of
    // LOCK_SH / LOCK_EX / LOCK_UN, optionally OR'd with LOCK_NB.
    let ty = match op & !LOCK_NB {
        LOCK_SH => F_RDLCK,
        LOCK_EX => F_WRLCK,
        LOCK_UN => F_UNLCK,
        _ => {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
    };
    // `CLASS(fd, f)(fd)` is `fdget`, which does not see O_PATH descriptors:
    // an O_PATH fd is -EBADF here, as for read/write. So is a lock on a file
    // that was opened for neither reading nor writing (access mode 3).
    let file = copy_fd_endpoint(task, fd);
    let file = file.filter(|file| {
        ty == F_UNLCK || file.status_flags & crate::fd::O_ACCMODE != crate::fd::O_ACCMODE
    });
    let Some(file) = file else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    // The lock is owned by the open file description (`fl_file`), not the
    // task: dup/fork aliases share one lock, and two independent opens in one
    // process conflict. This call keeps the description while it waits, so a
    // concurrent close drops the lock only when the call is over.
    let key = file.description.lock_key(&file.ops);
    file.description.note_lock(key);
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let lock = Lock::flock(file.description.lock_owner(), pid, ty);
    match lock_file_wait(ctx, task, key, lock, op & LOCK_NB == 0) {
        LockEnd::Granted => ctx.set_return(SyscallReturn::ok(0)),
        LockEnd::Errno(errno) => ctx.set_return(errno_ret(errno)),
        LockEnd::Interrupted => {
            restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_SYS);
        }
    }
}
