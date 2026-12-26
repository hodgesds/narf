// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `fs/open.c::SYSCALL_DEFINE1(chroot)`:
///
/// ```text
///     unsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_DIRECTORY;
///     error = filename_lookup(AT_FDCWD, name, lookup_flags, &path, NULL);
///     if (error) return error;
///     error = path_permission(&path, MAY_EXEC | MAY_CHDIR);
///     if (error) goto dput_and_out;
///     error = -EPERM;
///     if (!ns_capable(current_user_ns(), CAP_SYS_CHROOT)) goto dput_and_out;
/// ```
///
/// The lookup runs FIRST, so a bad path outranks the capability check: a
/// missing target is -ENOENT and a target that is a plain file is -ENOTDIR
/// even for an unprivileged caller. Returning the bare -1 for all of these
/// meant every failure read back as EPERM, which is precisely the one errno
/// a container runtime must not confuse — `chroot` failing with EPERM says
/// "you are not root, give up", while ENOENT says "the rootfs you were told
/// to enter has not been staged yet".
///
/// Note the lookup uses AT_FDCWD, so a RELATIVE target is legal and joins
/// the caller's cwd (`chroot("rootfs")` is a normal thing to write). This
/// handler used to reject any path not starting with '/' outright.
pub(crate) fn sys_chroot(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // Linux `chroot(const char *path)` passes a single NUL-terminated
    // path in arg0 — there is no length argument. (The earlier
    // `copy_user_path_raw(arg0, arg1)` form misread arg1 as a length,
    // which is garbage for a real Linux binary, so every chroot from
    // unmodified userspace failed with -1.)
    // `getname()`: -EFAULT for an unreadable pointer, -ENAMETOOLONG for a
    // path at PATH_MAX with no terminator.
    let raw = match copy_user_cstr_checked(args.arg0, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // No LOOKUP_EMPTY here either — `getname()` rejects "" with -ENOENT.
    if raw.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let task = current_task_id();
    // L3 (Refs #3177): resolve the target to a dentry from the pins
    // first. The pin installed as the new root is the directory the
    // walk itself reached, so a racing rename between validation and
    // install cannot move it. The errno order is unchanged: lookup,
    // then permission, then capability.
    // Every directory on the way has to be searchable, as for any walk.
    let pinned = match resolve_dir_from_pin_searchable(task, &raw) {
        Ok(pinned) => pinned,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // The walk is literal: `chroot("file/..")` is -ENOTDIR and
    // `chroot("missing/..")` -ENOENT, though both normalise to a valid dir.
    if let Err(errno) = literal_walk_check(task, &raw) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    if let Some(dir) = pinned.as_ref().and_then(|p| p.target_dentry()) {
        // `error = path_permission(&path, MAY_EXEC | MAY_CHDIR);` runs
        // BEFORE the capability check in fs/open.c, so an unprivileged
        // caller naming a directory it cannot search gets -EACCES
        // rather than -EPERM — it learns which of the two problems it
        // has. A dentry with no `DirOps` handle falls back to the
        // string check on the rendered path.
        let permitted = match dir.directory() {
            Some(ops) => dir_enter_permission(&*ops, task),
            None => match &pinned {
                Some(p) => dir_search_permitted(&p.host_path, task).map_err(copy_fs_errno),
                None => Err(EACCES),
            },
        };
        if let Err(errno) = permitted {
            ctx.set_return(errno_ret(errno));
            return;
        }
        // `fs/open.c::SYSCALL_DEFINE1(chroot)`:
        //     if (!ns_capable(current_user_ns(), CAP_SYS_CHROOT))
        // — the caller's OWN user namespace, so a task that unshared one
        // may chroot inside it. `capable()` here would ask the host
        // question and refuse every containerised caller.
        if !capable_in_own_ns(CAP_SYS_CHROOT) {
            ctx.set_return(errno_ret(EPERM));
            return;
        }
        let (host, mount_id) = pinned
            .map(|p| (p.host_path, p.mount_id))
            .unwrap_or_default();
        set_root_dir(task, host, Some((dir, mount_id)));
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    let nameless = matches!(
        pinned.as_ref().and_then(|p| p.target.as_ref()),
        Some(narf_filesystem::PinnedTarget::MagicLink { .. })
    );
    // The walk did not fully resolve to a directory. Keep the string
    // classification for the errno, in the same order as before.
    let resolved = pinned
        .map(|p| p.host_path)
        .unwrap_or_else(|| resolve_cwd_path(task, &raw));
    // Verify resolved exists as a directory under the global
    // registry — match Linux semantics: chroot fails if target
    // doesn't exist. We treat a covering mount as sufficient.
    let covered = narf_filesystem::registry()
        .resolve_absolute(&resolved, |_fs, _rel| true)
        .unwrap_or(false);
    if !covered {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    // LOOKUP_DIRECTORY: a target that resolves to a file, device or fifo is
    // -ENOTDIR, not a successful root change. (A path that resolves to
    // nothing inside a covering mount stays -ENOENT — see the LINUX-GAP
    // below.)
    match stat_ino_path_dir_aware_ext(&resolved, true) {
        Ok((s, ..)) if s.mode.file_type != narf_filesystem::FileType::Dir => {
            ctx.set_return(errno_ret(ENOTDIR));
            return;
        }
        Ok(_) => {}
        Err(error) => {
            // The covering-mount test above only proves SOME mount serves
            // this path's prefix, which is far weaker than `user_path_at(...,
            // LOOKUP_FOLLOW | LOOKUP_DIRECTORY)`. A name that resolves to
            // nothing inside a mounted filesystem passed it and then INSTALLED
            // as the task's root — after which every absolute path in that
            // task resolved beneath a directory that does not exist, and the
            // first symptom was every subsequent open failing for reasons
            // that pointed nowhere near the chroot.
            //
            // `path_lookup_errno` classifies the failure the way
            // `link_path_walk` does, so the caller learns whether the name is
            // missing, is not a directory, or loops. That it cannot be
            // searched `resolve_dir_from_pin_searchable` said already.
            ctx.set_return(errno_ret(path_lookup_errno(&resolved, Some(error))));
            return;
        }
    }
    // `error = -EPERM; if (!ns_capable(current_user_ns(), CAP_SYS_CHROOT))
    // goto dput_and_out;` — note the position: Linux runs the lookup and
    // `path_permission` FIRST, so an unprivileged caller naming a path that
    // does not exist still gets -ENOENT, not -EPERM. Hoisting this check to
    // the top of the handler would leak less information than Linux does,
    // but it would also diverge from it, and a program that distinguishes
    // "no such directory" from "not allowed" would misreport.
    if let Err(error) = dir_search_permitted(&resolved, task) {
        ctx.set_return(errno_ret(copy_fs_errno(error)));
        return;
    }
    // `fs/open.c::SYSCALL_DEFINE1(chroot)`:
    //     if (!ns_capable(current_user_ns(), CAP_SYS_CHROOT))
    // — the caller's OWN user namespace, so a task that unshared one may
    // chroot inside it. `capable()` here would ask the host question and
    // refuse every containerised caller.
    if !capable_in_own_ns(CAP_SYS_CHROOT) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // Dual-write (Refs #3177): pin the resolved root dentry alongside
    // the string root. One that does not resolve to a dentry (a racing
    // rename) is gone: walks start at the pin, and would go on from the old
    // root.
    //
    // So is a removed directory that a descriptor's link leads to. Linux does
    // make it the root, and the task finds nothing any more. Here a root needs
    // a name, and what the link reads is none.
    let pin = resolve_dir_dentry_absolute(&resolved).filter(|_| !nameless);
    if pin.is_none() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    set_root_dir(task, resolved, pin);
    ctx.set_return(SyscallReturn::ok(0));
}

/// Linux v7.3 fs/open.c, fchroot. Take the file and its description in
/// one fd-table lookup so a concurrent close and reuse cannot change the
/// target between checking its permissions and installing the root.
/// Uses the root pin and open-file names from github.com/hodgesds/narf
/// userspace/src/{handlers/compat.inc.rs,fd/names.rs} at a7fe24a1c.
pub(crate) fn sys_fchroot(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    ctx.set_return(match fchroot(args.arg0 as i32, args.arg1 as u32) {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => errno_ret(errno),
    });
}

fn fchroot(fd: i32, flags: u32) -> Result<(), i64> {
    use narf_filesystem::HeldInode;

    // Linux v7.3 include/uapi/linux/fcntl.h.
    const FD_FAILFS_ROOT: i32 = -10004;
    if flags != 0 {
        return Err(EINVAL);
    }
    if fd == FD_FAILFS_ROOT {
        // LINUX-GAP: NARF has no failfs root (Linux fs/failfs.c).
        return Err(ENOSYS);
    }
    let task = current_task_id();
    let (ops, description) = linked_file(task, OpenLink::Fd(fd as u32)).ok_or(EBADF)?;
    let dir = ops.as_dir().ok_or(ENOTDIR)?;
    dir_enter_permission(&*dir, task)?;
    if !capable_in_own_ns(CAP_SYS_CHROOT) {
        return Err(EPERM);
    }

    // LINUX-GAP: NARF still needs a host path alongside the root pin.
    // Follow renames via the open description. If that path now reaches
    // another mount or directory, never make the replacement the root.
    let name = description
        .name()
        .filter(|n| n.leads_there())
        .ok_or(ENOENT)?;
    let (dentry, mount_id) = resolve_dir_dentry_absolute(&name.path).ok_or(ENOENT)?;
    let found = dentry.directory().ok_or(ENOENT)?;
    if name.mount_id != Some(mount_id) || !HeldInode::Dir(dir).is(&HeldInode::Dir(found)) {
        return Err(ENOENT);
    }
    set_fs_root(
        task,
        alloc::string::String::from(&*name.path),
        description.mount_reference(),
        Some((dentry, mount_id)),
    );
    Ok(())
}
