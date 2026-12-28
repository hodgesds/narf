// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// The open file behind `fd`, or `None` when there is none.
///
/// `allow_path` selects between Linux's two descriptor lookups: `fchmod` /
/// `fchown` use `fdget`, which does not hand out O_PATH files (-EBADF),
/// while the `AT_EMPTY_PATH` arm of `fchmodat2` / `fchownat` resolves the
/// descriptor as a path and accepts them (probed on Linux 6.18).
fn fd_file(
    fd: u32,
    allow_path: bool,
) -> Option<(
    alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    alloc::sync::Arc<fd::OpenFileDescription>,
)> {
    fd::with_table(current_task_id(), |table| {
        let entry = table.get(fd)?;
        if !allow_path && table.status_flags(fd).unwrap_or(0) & crate::fd::O_PATH != 0 {
            return None;
        }
        Some((entry.ops.clone(), table.description(fd)?))
    })
    .flatten()
}

fn fd_metadata_errno(error: narf_filesystem::FsError, chown: bool) -> i64 {
    match error {
        narf_filesystem::FsError::PermissionDenied if chown => EPERM,
        narf_filesystem::FsError::PermissionDenied => EACCES,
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

pub(crate) fn sys_fchmod(ctx: &mut dyn TrapContext) {
    let (fd, mode) = (ctx.args().arg0 as u32, ctx.args().arg1);
    fchmod_fd(ctx, fd, mode, false);
}

/// `chmod_common` on the file behind a descriptor. Shared by `fchmod` and
/// the `AT_EMPTY_PATH` arm of `fchmodat2`.
pub(crate) fn fchmod_fd(ctx: &mut dyn TrapContext, fd: u32, mode: u64, allow_path: bool) {
    let task = current_task_id();
    let Some((ops, file)) = fd_file(fd, allow_path) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    if let Err(errno) = mnt_want_write_file(&file) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // `fuse_setattr`, ahead of `setattr_prepare`.
    if let Err(errno) = attr_permission(&*ops) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let owners = ops.owners();
    let is_symlink = ops.stat().mode.file_type == narf_filesystem::FileType::Symlink;
    let (iflags, forced) = (ops.inode_flags(), setattr_forced(&*ops));
    let mode = (mode as u32 & 0o7777) as u16;
    let mode = match chmod_setattr_check(task, iflags, is_symlink, owners, forced, mode) {
        Ok(mode) => mode,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    match poll_blocking(ops.set_perms(mode)) {
        Some(Ok(())) => {
            crate::fsnotify::hooks::changed_file(&file, &*ops, crate::fsnotify::bits::ATTRIB);
            ctx.set_return(SyscallReturn::ok(0));
        }
        Some(Err(error)) => {
            ctx.set_return(errno_ret(fd_metadata_errno(error, false)));
        }
        None => ctx.set_return(errno_ret(EIO)),
    }
}

pub(crate) fn sys_fchown(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let ids = chown_ids_from_user(current_task_id(), a.arg1 as u32, a.arg2 as u32);
    fchown_fd(ctx, a.arg0 as u32, ids, false);
}

/// `chown_common` on the file behind a descriptor. Shared by `fchown` and
/// the `AT_EMPTY_PATH` arm of `fchownat`. `ids` is what [`chown_ids_from_user`]
/// made of the caller's.
pub(crate) fn fchown_fd(
    ctx: &mut dyn TrapContext,
    fd: u32,
    ids: Option<(u32, u32)>,
    allow_path: bool,
) {
    let task = current_task_id();
    let Some((ops, file)) = fd_file(fd, allow_path) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    if let Err(errno) = mnt_want_write_file(&file) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let Some((requested_uid, requested_gid)) = ids else {
        ctx.set_return(errno_ret(EINVAL));
        return;
    };
    // `fuse_setattr`, ahead of `setattr_prepare`.
    if let Err(errno) = fresh_attr_permission(&*ops) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let (old_uid, old_gid) = ops.owners();
    if let Err(errno) = chown_setattr_check(
        task,
        ops.inode_flags(),
        (old_uid, old_gid),
        requested_uid,
        requested_gid,
        setattr_forced(&*ops),
    ) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let changes = requested_uid != u32::MAX || requested_gid != u32::MAX;
    let name = crate::mqueue::fd_name(task, fd);
    let key = name.and_then(|name| xattr_name_key(&name, Some(&ops)));
    let old = (old_uid, old_gid);
    if let Err(errno) = chown_kill_privs(task, &*ops, key.as_deref(), old, changes) {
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
    match poll_blocking(ops.set_owners(uid, gid)) {
        Some(Ok(())) => {
            chown_drop_sgid(task, &*ops, (old_uid, old_gid));
            if changes {
                crate::fsnotify::hooks::changed_file(&file, &*ops, crate::fsnotify::bits::ATTRIB);
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        Some(Err(error)) => {
            ctx.set_return(errno_ret(fd_metadata_errno(error, true)));
        }
        None => ctx.set_return(errno_ret(EIO)),
    }
}
