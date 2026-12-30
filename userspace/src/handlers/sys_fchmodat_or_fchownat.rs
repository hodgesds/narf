// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

fn chown_errno(error: narf_filesystem::FsError) -> i64 {
    match error {
        narf_filesystem::FsError::NotFound => ENOENT,
        narf_filesystem::FsError::PermissionDenied => EPERM,
        narf_filesystem::FsError::InvalidPath => EINVAL,
        narf_filesystem::FsError::NoSpace => ENOSPC,
        narf_filesystem::FsError::QuotaExceeded => EDQUOT,
        narf_filesystem::FsError::ReadOnly => EROFS,
        narf_filesystem::FsError::Unsupported => EOPNOTSUPP,
        narf_filesystem::FsError::ArgumentListTooLong => E2BIG,
        narf_filesystem::FsError::Overflow => EOVERFLOW,
        // A server's own answer, or none.
        narf_filesystem::FsError::OperationNotPermitted => EPERM,
        error if error.is_unanswered() => copy_fs_errno(error),
        _ => EIO,
    }
}

/// `fchownat(dirfd, path, uid, gid, flags)`.
pub(crate) fn sys_fchmodat_or_fchownat(ctx: &mut dyn TrapContext) {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;

    let args = *ctx.args();
    let flags = args.arg4;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let raw = match copy_user_cstr_checked(args.arg1, 4096) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let task = current_task_id();
    // `chown_common` refuses ids without a mapping, after the walk and the mount.
    let ids = chown_ids_from_user(task, args.arg2 as u32, args.arg3 as u32);

    if raw.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
        let dirfd = args.arg0 as i32 as i64;
        if dirfd == -100 {
            let path = resolve_from_pin(task, ".");
            if let Some(dir) = resolve_dir_absolute(&path) {
                chown_dir(ctx, &path, dir, ids, task);
            } else {
                ctx.set_return(errno_ret(ENOENT));
            }
        } else if dirfd >= 0 {
            // The descriptor is resolved as a PATH here, so an O_PATH
            // descriptor is fine (unlike `fchown`'s `fdget`).
            fchown_fd(ctx, dirfd as u32, ids, true);
        } else {
            ctx.set_return(errno_ret(EBADF));
        }
        return;
    }

    let follow_final = flags & AT_SYMLINK_NOFOLLOW == 0;
    let path = match resolve_setattr_at(task, args.arg0 as i64, &raw, follow_final) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };

    // `do_fchownat`: `user_path_at` first (ENOENT / ENOTDIR), then
    // `mnt_want_write` (EROFS), then `chown_common` -> `notify_change`.
    if let Some(file) = resolve_file_absolute_ext(&path, false) {
        // An ownership change is a write to the inode.
        if let Err(errno) = mnt_want_write(&path) {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
        let Some((requested_uid, requested_gid)) = ids else {
            ctx.set_return(errno_ret(EINVAL));
            return;
        };
        if let Err(errno) = fresh_attr_permission(&*file) {
            ctx.set_return(errno_ret(errno));
            return;
        }
        let (old_uid, old_gid) = file.owners();
        // `may_setattr` (immutable / append-only), then `chown_ok` /
        // `chgrp_ok`: EPERM for a caller who may not make this change.
        if let Err(errno) = chown_setattr_check(
            task,
            file.inode_flags(),
            (old_uid, old_gid),
            requested_uid,
            requested_gid,
            setattr_forced(&*file),
        ) {
            ctx.set_return(errno_ret(errno));
            return;
        }
        let changes = requested_uid != u32::MAX || requested_gid != u32::MAX;
        let old = (old_uid, old_gid);
        if let Err(errno) = chown_kill_privs(task, &*file, Some(&path), old, changes) {
            ctx.set_return(errno_ret(errno));
            return;
        }
        let uid = if requested_uid == u32::MAX {
            old_uid
        } else {
            requested_uid
        };
        let gid = if requested_gid == u32::MAX {
            old_gid
        } else {
            requested_gid
        };
        match poll_blocking(file.set_owners(uid, gid)) {
            Some(Ok(())) => {
                chown_drop_sgid(task, &*file, (old_uid, old_gid));
                if changes {
                    crate::fsnotify::hooks::changed(&path, crate::fsnotify::bits::ATTRIB);
                }
                ctx.set_return(SyscallReturn::ok(0));
            }
            Some(Err(error)) => ctx.set_return(errno_ret(chown_errno(error))),
            None => ctx.set_return(errno_ret(EIO)),
        }
        return;
    }

    if let Some(dir) = resolve_dir_absolute(&path) {
        chown_dir(ctx, &path, dir, ids, task);
        return;
    }

    ctx.set_return(errno_ret(path_lookup_errno(&path, None)));
}

/// `chown_common` on a directory reached through `DirOps`.
fn chown_dir(
    ctx: &mut dyn TrapContext,
    path: &str,
    dir: TcbArc<dyn narf_filesystem::DirOps>,
    ids: Option<(u32, u32)>,
    task: u64,
) {
    if let Err(errno) = mnt_want_write(path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let Some((requested_uid, requested_gid)) = ids else {
        ctx.set_return(errno_ret(EINVAL));
        return;
    };
    // `fuse_setattr`, ahead of `setattr_prepare`.
    if let Err(errno) = dir_fresh_attr_permission(&*dir) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let (old_uid, old_gid) = dir.dir_owners();
    if let Err(errno) = chown_setattr_check(
        task,
        dir.dir_inode_flags(),
        (old_uid, old_gid),
        requested_uid,
        requested_gid,
        dir_setattr_forced(&*dir),
    ) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let uid = if requested_uid == u32::MAX {
        old_uid
    } else {
        requested_uid
    };
    let gid = if requested_gid == u32::MAX {
        old_gid
    } else {
        requested_gid
    };
    match poll_blocking(dir.set_dir_owners_async(uid, gid)) {
        Some(Ok(())) => {
            if requested_uid != u32::MAX || requested_gid != u32::MAX {
                crate::fsnotify::hooks::changed(path, crate::fsnotify::bits::ATTRIB);
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        Some(Err(error)) => ctx.set_return(errno_ret(chown_errno(error))),
        None => ctx.set_return(errno_ret(EIO)),
    }
}
