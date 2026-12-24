// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_rmdir(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let ptr = args.arg0;
    // `getname()` (fs/namei.c): -EFAULT for an unreadable pointer,
    // -ENAMETOOLONG for a path that reaches PATH_MAX with no terminator.
    // Both used to take the shared `fail` sentinel, which reaches libc as
    // errno 1 (EPERM) — an answer that says "you may not do this" about a
    // caller whose only mistake was a bad pointer or an over-long name.
    let path = match copy_user_cstr_checked(ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if path.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let last = LastComponent::of(&path);
    let path = match walk_path(current_task_id(), &path, WalkStart::default()) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    rmdir_absolute(ctx, &path, last);
}

/// `rmdir` on an ALREADY-absolute path, so `sys_unlinkat(AT_REMOVEDIR)` can
/// resolve against its dirfd first and share this body.
///
/// `last` is the shape of the caller's RAW last component.
pub(crate) fn rmdir_absolute(ctx: &mut dyn TrapContext, path: &str, last: LastComponent) {
    // `do_rmdir`, before `mnt_want_write`:
    //
    //     switch (type) {
    //     case LAST_DOTDOT: error = -ENOTEMPTY; goto exit;
    //     case LAST_DOT:    error = -EINVAL;    goto exit;
    //     case LAST_ROOT:   error = -EBUSY;     goto exit;
    //     }
    //
    // Lexical normalisation used to turn `rmdir("d/.")` into `rmdir("d")`
    // and remove the directory.
    let early = match last {
        LastComponent::DotDot => Some(ENOTEMPTY),
        LastComponent::Dot => Some(EINVAL),
        LastComponent::Root => Some(EBUSY),
        _ => None,
    };
    if let Some(errno) = early {
        ctx.set_return(errno_ret(errno));
        return;
    }
    // `do_rmdir` -> `may_delete(dir, dentry, 1)` — the same parent-directory
    // and sticky checks `unlink` makes, run inside the one resolution this
    // already does rather than costing a second path walk.
    if let Err(errno) = mnt_want_write(path) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let task = current_task_id();
    let mut refused = None;
    let mut removed_from = None;
    let mut last_name = None;
    let outcome = current_resolve_parent_absolute(path, |fs, parent, leaf| {
        // `may_lookup`, ahead of the victim's lookup.
        if !parent.admits_caller() {
            refused = Some(-EACCES);
            return None;
        }
        let victim = match entry_owner(&*parent, leaf) {
            Ok(victim) => victim,
            Err(errno) => {
                refused = Some(errno);
                return None;
            }
        };
        if let Some((victim_uid, victim_gid, _)) = victim {
            // `security_path_rmdir`.
            if let Err(errno) = crate::landlock::path_remove(task, path, &*parent, true) {
                refused = Some(-errno);
                return None;
            }
            if let Err(errno) = may_delete_in(&*parent, victim_uid, victim_gid, task) {
                refused = Some(errno);
                return None;
            }
        } else if crate::landlock::restricts_files(task)
            || parent.mode_check() != narf_filesystem::ModeCheck::Vfs
        {
            // Nobody checked the removal of what may be there by now: a
            // server is not asked to remove a name that it did not have.
            refused = Some(-ENOENT);
            return None;
        }
        // `vfs_rmdir`, after `may_delete`: `if (is_local_mountpoint(dentry))
        // -EBUSY`. NARF's mount table is flat, so the covered directory is
        // still an ordinary (often empty) entry in the parent filesystem and
        // the backend would happily remove it from under the mount.
        if current_path_is_mount_root(path) {
            refused = Some(-EBUSY);
            return None;
        }
        removed_from = Some(alloc::sync::Arc::clone(&parent));
        last_name = crate::mqueue::last_name(path, fs, &*parent, leaf);
        match poll_blocking(parent.rmdir(leaf)) {
            // `IS_DIRSYNC(dir)`: the removal commits before returning.
            Some(Ok(())) => Some(dirsync_parent(path, &*parent)),
            other => other,
        }
    });
    if let Some(errno) = refused {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    match outcome {
        Some(Some(Ok(()))) => {
            crate::mqueue::notify_delete(path, true, last_name);
            // `d_delete`: a directory still open reads `(deleted)`.
            let name = open_file_name(path);
            crate::fd::names::unlinked(&name, removed_from.as_ref());
            crate::fd::names::directory_removed(&name);
            ctx.set_return(SyscallReturn::ok(0));
        }
        // The parent filesystem resolved but rmdir reported an error — map it
        // to the precise Linux errno (ENOENT / ENOTEMPTY / ENOTDIR / …) so a
        // bare -1 → EPERM never surfaces (that aborted systemd's mount-
        // teardown rmdir of /run/systemd/propagate/<unit>).
        Some(Some(Err(e))) => ctx.set_return(SyscallReturn::ok(rmdir_errno(e))),
        // The parent path/filesystem didn't resolve, or the async poll never
        // completed → the target directory can't exist. `link_path_walk`
        // says why: ENOENT, or ENOTDIR for a file component.
        _ => ctx.set_return(errno_ret(path_lookup_errno(path, None))),
    }
}
