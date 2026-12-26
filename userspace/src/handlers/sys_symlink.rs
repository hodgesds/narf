// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_symlink(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // Linux: symlink(const char *target, const char *linkpath). arg0 = target
    // (NUL-term), arg1 = linkpath (NUL-term). (Was NARF-native (target_ptr,
    // target_len, link_ptr, link_len).)
    let target_ptr = args.arg0;
    let link_ptr = args.arg1;
    // `SYSCALL_DEFINE2(symlink)`: `CLASS(filename, old)(oldname)` then
    // `CLASS(filename, new)(newname)`. -EFAULT for an unreadable pointer,
    // -ENAMETOOLONG for a name at PATH_MAX with no terminator — both used
    // to collapse onto the shared `fail` sentinel (libc errno 1, EPERM).
    let target_str = match copy_user_cstr_checked(target_ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `do_symlinkat` reports the TARGET name's `getname()` failure first,
    // and that includes the empty string: `getname()` without LOOKUP_EMPTY
    // rejects "" with -ENOENT. An empty target used to be accepted and a
    // symlink to nothing created.
    if target_str.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let link_path = match copy_user_cstr_checked(link_ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if link_path.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    // Resolve the link location against the cwd (the symlink *target*
    // stays verbatim — symlink targets may legitimately be relative).
    let last = LastComponent::of(&link_path);
    let link_path = match walk_path(current_task_id(), &link_path, WalkStart::default()) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    symlink_absolute(ctx, &target_str, &link_path, last);
}

/// Create a symlink whose LINK PATH is already absolute, by [`walk_path`].
///
/// Split out so `sys_symlinkat` can join its relative linkpath against
/// `newdirfd` and share this body. The target string stays verbatim —
/// symlink targets may legitimately be relative and must not be rewritten.
pub(crate) fn symlink_absolute(
    ctx: &mut dyn TrapContext,
    target_str: &str,
    link_path: &str,
    last: LastComponent,
) {
    // `filename_create`: the walk's errno, then EEXIST for an existing name
    // (or `.`/`..`/`/`), then ENOENT for a trailing slash — all ahead of the
    // read-only and permission checks below. systemd-tmpfiles treats EEXIST
    // as "already present", so an EROFS/EACCES in its place on an existing
    // link is a spurious failure.
    if let Err(errno) = filename_create_check(link_path, last) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // `do_symlinkat` -> `filename_create` -> `may_create`: write+exec on
    // the directory the link is being added to, checked inside the
    // resolution this already performs.
    if let Err(errno) = mnt_want_write(link_path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let task = current_task_id();
    let mut refused = None;
    let outcome = current_resolve_parent_absolute(link_path, |_fs, parent, leaf| {
        // `security_path_symlink`.
        let kind = narf_filesystem::FileType::Symlink;
        if let Err(errno) = crate::landlock::path_make(task, link_path, &*parent, kind) {
            refused = Some(-errno);
            return None;
        }
        if let Err(errno) = may_create_in(&*parent, task) {
            refused = Some(errno);
            return None;
        }
        // `btrfs_symlink` -> `btrfs_new_inode` -> `inode_init_owner`, as for
        // every new inode: the creator's fsuid, and its fsgid or a setgid
        // parent's group. A symlink's mode is always 0777 and never setgid.
        let mut mode = 0o777;
        let (uid, gid) = inode_init_owner(&*parent, false, &mut mode);
        let made = parent.symlink_with_owner(leaf, target_str, uid, gid);
        // `IS_DIRSYNC(dir)`: the new name commits before returning.
        Some(poll_blocking(made)?.and_then(|_| dirsync_parent(link_path, &*parent)))
    });
    if let Some(errno) = refused {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    match outcome {
        Some(Some(Ok(()))) => {
            // inotify: a new symlink is IN_CREATE on the link path.
            crate::mqueue::notify_create(link_path, false);
            ctx.set_return(SyscallReturn::ok(0))
        }
        // An existing link name is EEXIST — systemd-tmpfiles creates symlinks
        // and treats EEXIST as "already present" (idempotent).
        Some(Some(Err(
            narf_filesystem::FsError::Busy | narf_filesystem::FsError::AlreadyExists,
        ))) => ctx.set_return(errno_ret(EEXIST)),
        Some(Some(Err(narf_filesystem::FsError::Unsupported))) => {
            ctx.set_return(errno_ret(EPERM)) // `if (!dir->i_op->symlink)`
        }
        // What else `vfs_symlink` -> `->symlink` refuses it with.
        Some(Some(Err(error))) => ctx.set_return(errno_ret(copy_fs_errno(error))),
        // Parent path/filesystem didn't resolve → the walk's errno.
        _ => ctx.set_return(errno_ret(path_lookup_errno(link_path, None))),
    }
}
