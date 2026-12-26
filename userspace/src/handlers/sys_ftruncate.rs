// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `ftruncate(fd, length)` with `fs/open.c::do_sys_ftruncate` error ordering:
///
/// ```text
///   if (length < 0) return -EINVAL;
///   f = fdget(fd); if (!fd_file(f)) return -EBADF;
///   error = -EINVAL;
///   if (!S_ISREG(inode->i_mode) || !(f->f_mode & FMODE_WRITE)) goto out;
/// ```
///
/// Failures used to collapse into the `-1` sentinel, so a caller that
/// ftruncate'd a closed descriptor saw EPERM instead of EBADF — the shape
/// glibc's `ftruncate` reports verbatim.
pub(crate) fn sys_ftruncate(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let len = args.arg1;
    let task = current_task_id();

    // off_t is signed; a negative length never reaches the fd table.
    if (len as i64) < 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `fdget` refuses an O_PATH descriptor (FMODE_PATH) exactly as it does
    // an unopened slot, so O_PATH is -EBADF — not the -EINVAL a real but
    // read-only description gets below.
    let Some(endpoint) = copy_fd_endpoint(task, fd) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    // Both "not a regular file" and "not opened for writing" are -EINVAL
    // here, not -EBADF: `do_sys_ftruncate` has already accepted the fd.
    if endpoint.ops.stat().mode.file_type != narf_filesystem::FileType::File
        || !endpoint.writable()
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // Truncation rewrites data, so BOTH flags refuse it: `do_ftruncate`
    // checks `IS_APPEND` (returning -EPERM) and reaches `notify_change`,
    // whose `may_setattr` bars an immutable or append-only inode from an
    // ATTR_SIZE change.
    if immutable_check(endpoint.ops.inode_flags(), true).is_err() {
        ctx.set_return(errno_ret(EPERM));
        return;
    }

    // `fsnotify_truncate_perm`.
    if let Err(errno) = crate::fsnotify::hooks::may_resize(&endpoint.description, len) {
        ctx.set_return(errno_ret(errno));
        return;
    }

    // `security_file_truncate`.
    let truncate = crate::landlock::access_fs::TRUNCATE;
    if endpoint.description.landlock_denies(truncate) {
        ctx.set_return(errno_ret(EACCES));
        return;
    }

    // `do_truncate` -> `notify_change` -> `fuse_setattr`.
    if !endpoint.ops.admits_caller() {
        ctx.set_return(errno_ret(EACCES));
        return;
    }

    // `do_truncate` -> `notify_change` -> `inode_newsize_ok`: RLIMIT_FSIZE
    // bounds a truncate that GROWS the file. Shrinking is always allowed,
    // including from above the limit — that is how a process gets back under
    // one it has just lowered.
    if let Err(errno) = fsize_check_resize(task, endpoint.ops.stat().size, len) {
        ctx.set_return(errno_ret(errno));
        return;
    }

    // `inode_newsize_ok`: an active swap file may not shrink.
    if len <= endpoint.ops.stat().size {
        if let Err(errno) = swapfile_check(endpoint.ops.as_ref()) {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    // `do_truncate` passes `ATTR_KILL_SUID | ATTR_KILL_SGID | ATTR_KILL_PRIV`
    // alongside the size change, for the same reason a write does.
    let changed_mode = match endpoint_drop_privs(&endpoint, task) {
        Ok(changed_mode) => changed_mode,
        Err(error) => {
            ctx.set_return(errno_ret(copy_fs_errno(error)));
            return;
        }
    };

    // Excluded from writeback, and followed by the cache invalidation:
    // see `mapped_file::size_change_serialized`.
    let Some(outcome) = crate::mapped_file::size_change_serialized(&endpoint.ops, || {
        poll_blocking(endpoint.ops.truncate(len))
    }) else {
        // Killed while waiting for the file's writeback lock.
        ctx.set_return(errno_ret(EINTR));
        return;
    };
    match outcome {
        Some(Ok(())) => {
            // `notify_change` -> `fsnotify_change`.
            let event = truncate_event(changed_mode);
            crate::fsnotify::hooks::changed_file(&endpoint.description, &*endpoint.ops, event);
            let sb_flags = endpoint.description.sb_flags();
            let synced = XattrTarget::File(endpoint.ops).sync_if_asked(sb_flags);
            ctx.set_return(synced.map_or_else(errno_ret, |()| SyscallReturn::ok(0)));
        }
        Some(Err(error)) => ctx.set_return(errno_ret(copy_fs_errno(error))),
        // A truncate future that cannot resolve in trap context is an I/O
        // failure, not a caller error.
        None => ctx.set_return(errno_ret(EIO)),
    }
}
