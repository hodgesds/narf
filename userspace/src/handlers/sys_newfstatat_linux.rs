// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `fs/stat.c::SYSCALL_DEFINE4(newfstatat)`:
///
/// ```text
///     error = vfs_fstatat(dfd, filename, &stat, flag);
///     if (unlikely(error)) return error;
///     return cp_new_stat(&stat, statbuf);
///
/// int vfs_fstatat(int dfd, const char __user *filename, struct kstat *stat, int flags)
/// {
///         CLASS(filename_maybe_null, name)(filename, flags);
///         if (!name && dfd >= 0)
///                 return vfs_fstat(dfd, stat);            /* no flag check! */
///         return vfs_statx(dfd, name, flags | AT_NO_AUTOMOUNT, stat, STATX_BASIC_STATS);
/// }
/// ```
///
/// Two ordering details this file follows literally:
///
///   * The `AT_EMPTY_PATH`-with-a-live-fd branch is taken BEFORE any flag
///     validation — `vfs_fstat` never looks at `flags` — so a garbage flag
///     bit combined with `AT_EMPTY_PATH` and a real descriptor still
///     succeeds. glibc's `fstat` is exactly `newfstatat(fd, "", buf,
///     AT_EMPTY_PATH)`, and rejecting it for a stray high bit turns every
///     `fstat` into EINVAL.
///   * `vfs_statx`'s accepted flag set includes `AT_STATX_SYNC_TYPE`
///     (0x6000), not just the three `AT_*` bits fstatat(2) documents,
///     because fstatat funnels through the statx path. Rejecting those bits
///     breaks callers that pass a statx-shaped flag word through a
///     newfstatat wrapper.
///
/// The path lookup also runs before `cp_new_stat`, so the dirfd's
/// -EBADF/-ENOTDIR and the walk's -ENOENT all outrank a bad `statbuf`.
pub(crate) fn sys_newfstatat_linux(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // Linux ABI: `int fstatat(int dirfd, const char *pathname,
    // struct stat *statbuf, int flags)`.
    let dirfd = args.arg0 as i32;
    let path_uptr = args.arg1;
    let stat_out = args.arg2;
    let flags = args.arg3 as u32;

    // AT_EMPTY_PATH + empty path → describe `dirfd` itself. This is how modern
    // glibc implements `fstat(fd, buf)`: `newfstatat(fd, "", buf,
    // AT_EMPTY_PATH)`. Without this, the empty path falls through to path
    // resolution and yields a garbage/ENOENT stat, so `fstat` on any open fd
    // reports a non-regular mode — which makes systemd's `read_full_virtual_file`
    // reject every sysfs `uevent` with EBADF and libudev resolve no devices
    // (kwin then gets no GPU). sys_statx already handles this; mirror it.
    //
    // `getname_maybe_null` also treats a NULL `filename` under AT_EMPTY_PATH
    // as "empty", so `newfstatat(fd, NULL, buf, AT_EMPTY_PATH)` is legal.
    let empty = (flags & linux_compat::AT_EMPTY_PATH) != 0
        && (path_uptr == 0 || {
            let mut first = [0u8; 1];
            // SAFETY: `path_uptr` is the user path pointer; copy_from_user
            // range-validates it and SMAP-brackets the 1-byte read into `first`.
            unsafe { copy_from_user(&mut first, path_uptr) }.is_ok() && first[0] == 0
        });
    if empty && dirfd >= 0 {
        // vfs_fstat: -EBADF for a descriptor the table does not hold, and no
        // flag validation on this branch at all.
        let out_ptr = stat_out as *mut linux_compat::Stat;
        let task = current_task_id();
        // Clone the FileOps out from under the fd-table lock before querying:
        // `owners()` on a procfs node reaches `proc_task_info` →
        // `with_table(same task)`, and the table lock is a non-reentrant
        // IrqSafeSpinLock, so calling it inside the closure self-deadlocks on
        // `newfstatat(fd,"",AT_EMPTY_PATH)` of a `/proc/self` fd (which is how
        // modern glibc implements `fstat`). See sys_fstat_linux.
        let ops = fd::with_table(task, |t| t.get(dirfd as u32).map(|e| e.ops.clone()));
        // As in `sys_fstat_linux`.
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
        // cp_new_stat's arm — only now is the destination inspected.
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
        return;
    }

    // vfs_statx's flag gate, reached only on the path-lookup branch. It runs
    // before the walk, so an unknown flag bit beats -ENOENT on a missing
    // path.
    const ALLOWED_FLAGS: u32 = linux_compat::AT_EMPTY_PATH
        | linux_compat::AT_SYMLINK_NOFOLLOW
        | linux_compat::AT_NO_AUTOMOUNT
        | linux_compat::AT_STATX_SYNC_TYPE;
    if flags & !ALLOWED_FLAGS != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // AT_SYMLINK_NOFOLLOW (lstat's shape via fstatat) means "describe the
    // symlink itself" — don't follow the final component. Without it,
    // fstatat follows like plain stat.
    let follow_final = flags & linux_compat::AT_SYMLINK_NOFOLLOW == 0;
    let request = StatRequest::new(narf_filesystem::STATX_BASIC_STATS, flags);

    if empty {
        // dirfd >= 0 was handled above. What is left is AT_EMPTY_PATH with a
        // negative dirfd: LOOKUP_EMPTY makes `filename_lookup` resolve the
        // empty name against the anchor, so AT_FDCWD stats the cwd and any
        // other negative value is `path_init`'s fdget failure.
        if dirfd == linux_compat::AT_FDCWD {
            let start = WalkStart::cwd(current_task_id());
            stat_linux_path(ctx, ".", start, stat_out, follow_final, request);
        } else {
            ctx.set_return(errno_ret(EBADF));
        }
        return;
    }

    // `getname()`: -EFAULT for an unreadable pointer, -ENAMETOOLONG for a
    // path at PATH_MAX with no terminator.
    let raw = match copy_user_cstr_checked(path_uptr, 4096) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if raw.is_empty() {
        // Without AT_EMPTY_PATH there is no LOOKUP_EMPTY, so "" never
        // resolves.
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    // Linux resolves a relative pathname beneath dirfd. Journald creates its
    // runtime journal and subsequently validates directory entries through
    // `newfstatat(parent_fd, "system.journal", AT_SYMLINK_NOFOLLOW)`; treating
    // that name as cwd-relative made it lose the file it had just created.
    let (effective, start) = match resolve_at_path_from(current_task_id(), dirfd as i64, &raw) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `stat_linux_path` resolves the pathname before it inspects the
    // destination, matching `vfs_stat` running ahead of `cp_new_stat`, so
    // `newfstatat(AT_FDCWD, "/missing", NULL, 0)` is -ENOENT. (This file
    // carried a LINUX-GAP saying the opposite until the shared helper was
    // reordered.)
    stat_linux_path(ctx, &effective, start, stat_out, follow_final, request);
}
