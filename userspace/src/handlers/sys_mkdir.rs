// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_mkdir(ctx: &mut dyn TrapContext) {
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
    mkdir_path(ctx, &path, WalkStart::default(), args.arg1 as u32);
}

/// `start` is where the walk of `raw_path` starts: see [`walk_path`].
pub(super) fn mkdir_path(ctx: &mut dyn TrapContext, raw_path: &str, start: WalkStart, mode: u32) {
    if raw_path.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let path = match walk_path(current_task_id(), raw_path, start) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // Normalise trailing slashes; `mkdir("/")` (or any path that resolves
    // to the root) always already exists.
    let path_ref: &str = {
        let t = path.trim_end_matches('/');
        if t.is_empty() {
            "/"
        } else {
            t
        }
    };
    // busybox `mkdir -p` walks each path component, relying on Linux
    // errnos: EEXIST for components that already exist (e.g. `/` and
    // `/run` before `/run/udev`) and ENOENT to trigger recursion on a
    // missing parent. A bare -1 → musl EPERM aborts the whole -p chain.
    if path_ref == "/" {
        ctx.set_return(errno_ret(EEXIST)); // root
        return;
    }
    // A path that already resolves to a directory exists → EEXIST, matching
    // Linux. This mount-aware check catches a mount root whose parent fs does
    // not expose it as a child entry (e.g. the cgroup2 mount at
    // /sys/fs/cgroup, whose parent /sys/fs is sysfs): the parent-lookup
    // existence check below can't see a mounted-over entry, so mkdir would
    // otherwise try to create it in the parent fs and fail.
    //
    // The second arm treats a path that is an ANCESTOR of an existing
    // mountpoint as an existing directory. In NARF's flat mount model a
    // mount registered at /sys/fs/cgroup has no real intermediate /sys/fs
    // node in sysfs, so `mkdir("/sys/fs")` would try to create it on the
    // read-only sysfs and return a bare -1. systemd's cg_create walks the
    // cgroup hierarchy root via mkdir_parents (mkdir /sys, /sys/fs, …) and
    // treats EEXIST as success; a -1 (→ EPERM) at any component aborts every
    // service's cgroup setup ("Failed to create cgroup /: Operation not
    // permitted").
    if resolve_dir_absolute(path_ref).is_some() || path_is_mount_ancestor(path_ref) {
        ctx.set_return(errno_ret(EEXIST));
        return;
    }
    // A final `.`/`..` is never created: `filename_create` answers EEXIST
    // for it once the walk THROUGH the named directory succeeds. That
    // directory is not there (the check above), so the walk's own errno
    // stands — `mkdir("nx/.")` is ENOENT and `mkdir("file/.")` ENOTDIR.
    // Lexical normalisation turned the former into `mkdir("nx")`, which
    // created it.
    let last = LastComponent::of(raw_path);
    if !last.is_norm() {
        let errno = parentat_dir(path_ref, last).err().unwrap_or(-EEXIST);
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let (parent, leaf) = match resolve_parent_dir_async(path_ref) {
        Some(p) => p,
        None => {
            // The walk to the parent failed: -ENOENT for a missing
            // component, but -ENOTDIR when one is a file (`mkdir("f/x")`),
            // -EACCES / -ELOOP as `link_path_walk` reports them.
            ctx.set_return(SyscallReturn::ok(
                (-path_lookup_errno(path_ref, None)) as u64,
            ));
            return;
        }
    };
    // `link_path_walk`'s `may_lookup` on the parent, ahead of the lookup.
    if !parent.admits_caller() {
        ctx.set_return(errno_ret(EACCES));
        return;
    }
    // FsError has no AlreadyExists variant (ext2 maps conflicts to
    // InvalidPath), so detect an existing leaf explicitly for EEXIST.
    let exists = poll_blocking(parent.lookup_async(&leaf))
        .map(|r| r.is_ok())
        .unwrap_or(false)
        || poll_blocking(parent.lookup_dir_async(&leaf))
            .map(|r| r.is_ok())
            .unwrap_or(false);
    if exists {
        ctx.set_return(errno_ret(EEXIST));
        return;
    }
    // `do_mkdirat` -> `mnt_want_write` -> `filename_create` ->
    // `may_create(dir, ..)`: the mount must be writable, then the caller
    // must have write+exec on the parent.
    if let Err(errno) = mnt_want_write(path_ref) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // `security_path_mkdir`.
    let kind = narf_filesystem::FileType::Dir;
    if let Err(errno) = crate::landlock::path_make(current_task_id(), path_ref, &*parent, kind) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    if let Err(errno) = may_create_in(&*parent, current_task_id()) {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // `fs/namei.c::do_mkdirat` -> `vfs_mkdir` -> `shmem_mkdir` ->
    // `simple_acl_create`: a parent carrying a default ACL passes it down
    // instead of the umask, and a new DIRECTORY also keeps a copy so
    // inheritance continues below it.
    let inherited = inherit_acls_from_parent(&*parent, (mode & 0o1777) as u16, true);
    // `fuse_mkdir`: the server gets the mode and the umask, and it is the one
    // to give the directory its owner.
    let umask = current_umask() as u16;
    let served = parent.mkdir_with_mode(&leaf, (mode & 0o1777) as u16 & !umask, umask);
    let made_whole = served.is_some().then_some(Ok(()));
    match poll_blocking(served.unwrap_or_else(|| parent.mkdir(&leaf))) {
        Some(Ok(directory)) => {
            {
                // `inode_init_owner`: a setgid parent hands its group to the
                // new directory AND makes the new directory setgid too, which
                // is what keeps a shared group tree shared all the way down.
                let owner_result = made_whole.or_else(|| {
                    poll_blocking(directory.set_dir_owners_async(inherited.uid, inherited.gid))
                });
                // `vfs_prepare_mode(.., S_IRWXUGO | S_ISVTX, 0)` masks
                // the CALLER's mode to rwx + sticky, so a caller cannot
                // ask for setgid — the `& 0o1777` above. S_ISGID on a
                // new directory comes only from `inode_init_owner`
                // inheriting it from a setgid parent, which
                // `inherited.mode` already carries.
                let mode_result = made_whole
                    .or_else(|| poll_blocking(directory.set_dir_mode_async(inherited.mode)));
                // Install the inherited ACLs before anything can observe
                // the directory: an inode that is briefly visible without
                // the ACL it should have been born with is a permission
                // hole, not a cosmetic delay.
                if let Some(blob) = inherited.access.as_ref() {
                    let _ = poll_blocking(directory.set_xattr(
                        narf_filesystem::AclType::Access.xattr_name(),
                        blob,
                        0,
                    ));
                }
                if let Some(blob) = inherited.default.as_ref() {
                    let _ = poll_blocking(directory.set_xattr(
                        narf_filesystem::AclType::Default.xattr_name(),
                        blob,
                        0,
                    ));
                }
                let metadata_error = owner_result
                    .and_then(Result::err)
                    .or_else(|| mode_result.and_then(Result::err));
                if owner_result.is_none() || mode_result.is_none() || metadata_error.is_some() {
                    // Do not report a successful-but-partially-initialized
                    // directory. Best-effort rollback restores the pre-call
                    // namespace when metadata persistence fails.
                    let _ = poll_blocking(parent.rmdir(&leaf));
                    let errno = match metadata_error {
                        Some(narf_filesystem::FsError::PermissionDenied) => EACCES,
                        Some(narf_filesystem::FsError::OperationNotPermitted) => EPERM,
                        Some(narf_filesystem::FsError::ReadOnly) => EROFS,
                        Some(narf_filesystem::FsError::NoSpace) => ENOSPC,
                        Some(narf_filesystem::FsError::QuotaExceeded) => EDQUOT,
                        Some(narf_filesystem::FsError::Corrupted) => EUCLEAN,
                        Some(narf_filesystem::FsError::BadChecksum) => EBADMSG,
                        Some(narf_filesystem::FsError::Overflow) => EOVERFLOW,
                        _ => EIO,
                    };
                    ctx.set_return(errno_ret(errno));
                    return;
                }
                // `IS_DIRSYNC(dir)`: the new name commits before returning.
                if let Err(error) = dirsync_parent(path_ref, &*parent) {
                    let errno = match error {
                        narf_filesystem::FsError::NoSpace => ENOSPC,
                        narf_filesystem::FsError::QuotaExceeded => EDQUOT,
                        narf_filesystem::FsError::ReadOnly => EROFS,
                        _ => EIO,
                    };
                    ctx.set_return(errno_ret(errno));
                    return;
                }
                crate::mqueue::notify_create(&path, true);
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        // A racing create of the same leaf → EEXIST (matches the exists check
        // above); a read-only backing fs → EROFS; anything else keeps a
        // precise errno rather than a bare -1 → EPERM (which aborts busybox
        // `mkdir -p` and systemd's cgroup/hierarchy setup).
        Some(Err(narf_filesystem::FsError::Busy)) => ctx.set_return(errno_ret(EEXIST)),
        Some(Err(narf_filesystem::FsError::ReadOnly)) => ctx.set_return(errno_ret(EROFS)),
        Some(Err(narf_filesystem::FsError::NoSpace)) => ctx.set_return(errno_ret(ENOSPC)),
        Some(Err(narf_filesystem::FsError::QuotaExceeded)) => ctx.set_return(errno_ret(EDQUOT)),
        // `vfs_mkdir` opens with `may_create_dentry`, whose permission check
        // is `inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC)` — EACCES,
        // not EPERM, for a parent directory the caller may not write.
        Some(Err(narf_filesystem::FsError::PermissionDenied)) => ctx.set_return(errno_ret(EACCES)),
        // `may_create`'s other answer, about a parent that an overlay had to
        // copy first.
        Some(Err(narf_filesystem::FsError::Overflow)) => ctx.set_return(errno_ret(EOVERFLOW)),
        Some(Err(narf_filesystem::FsError::NotFound)) => ctx.set_return(errno_ret(ENOENT)),
        // `cgroup_mkdir` over a limit of the hierarchy.
        Some(Err(narf_filesystem::FsError::TryAgain)) => ctx.set_return(errno_ret(EAGAIN)),
        // `cgroup_mkdir` in a cgroup that was removed.
        Some(Err(narf_filesystem::FsError::NoDevice)) => ctx.set_return(errno_ret(ENODEV)),
        Some(Err(narf_filesystem::FsError::Io(_))) => ctx.set_return(errno_ret(EIO)),
        // `ext4_mkdir`: the parent is at `EXT4_DIR_LINK_MAX` without
        // `dir_nlink` (EMLINK); a damaged parent (EFSCORRUPTED / EFSBADCRC).
        Some(Err(narf_filesystem::FsError::TooManyLinks)) => ctx.set_return(errno_ret(EMLINK)),
        Some(Err(narf_filesystem::FsError::Corrupted)) => ctx.set_return(errno_ret(EUCLEAN)),
        Some(Err(narf_filesystem::FsError::BadChecksum)) => ctx.set_return(errno_ret(EBADMSG)),
        // What else a server may answer, or no answer (FUSE).
        Some(Err(error))
            if error.is_unanswered()
                || matches!(
                    error,
                    narf_filesystem::FsError::Interrupted
                        | narf_filesystem::FsError::OutOfMemory
                        | narf_filesystem::FsError::InvalidData
                        | narf_filesystem::FsError::NameTooLong
                ) =>
        {
            ctx.set_return(errno_ret(copy_fs_errno(error)))
        }
        _ => ctx.set_return(errno_ret(EPERM)),
    }
}
