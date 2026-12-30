// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

const AT_EACCESS: u64 = 0x200;
const AT_SYMLINK_NOFOLLOW_ACCESS: u64 = 0x100;
const AT_EMPTY_PATH_ACCESS: u64 = 0x1000;

/// `SYSCALL_DEFINE2(access)` is `do_faccessat(AT_FDCWD, filename, mode, 0)`.
pub(crate) fn sys_access(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    faccessat_common(ctx, (-100i64) as u64, args.arg0, args.arg1 as u32, 0);
}

pub(crate) fn sys_faccessat(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    faccessat_common(ctx, args.arg0, args.arg1, args.arg2 as u32, 0);
}

pub(crate) fn sys_faccessat2(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    faccessat_common(ctx, args.arg0, args.arg1, args.arg2 as u32, args.arg3);
}

/// `fs/open.c::do_faccessat`:
///
/// ```text
///     if (mode & ~S_IRWXO) return -EINVAL;
///     if (flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) return -EINVAL;
///     if (!(flags & AT_SYMLINK_NOFOLLOW)) lookup_flags |= LOOKUP_FOLLOW;
///     if (flags & AT_EMPTY_PATH)          lookup_flags |= LOOKUP_EMPTY;
///     if (access_need_override_creds(flags)) old_cred = access_override_creds();
///     res = user_path_at(dfd, filename, lookup_flags, &path);
///     res = inode_permission(..., mode | MAY_ACCESS);
/// ```
///
/// So the final symlink is FOLLOWED unless the caller says otherwise — this
/// used to resolve it NOFOLLOW always, which made `access()` of a dangling
/// link succeed and checked a link's 0777 bits instead of its target's —
/// and the answer is for the REAL uid/gid unless `AT_EACCESS` is set.
fn faccessat_common(ctx: &mut dyn TrapContext, dirfd: u64, path_ptr: u64, mode: u32, flags: u64) {
    if mode & !7 != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW_ACCESS | AT_EMPTY_PATH_ACCESS) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let raw = match copy_user_cstr_checked(path_ptr, 4096) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let dirfd = dirfd as i64;
    let task = current_task_id();
    let follow = flags & AT_SYMLINK_NOFOLLOW_ACCESS == 0;
    let eaccess = flags & AT_EACCESS != 0;
    // AT_EMPTY_PATH (faccessat2 flags = arg3): an empty path names the fd
    // ITSELF. glibc's access_fd() does faccessat2(fd, "", X_OK, AT_EMPTY_PATH)
    // to test an O_PATH fd for executability, which systemd's
    // open_and_check_executable / find_executable_full uses to confirm a
    // service binary before execve. Without this the relative-join arm below
    // appends "/" to the fd's path, turning a regular-file fd into a
    // directory-shaped path that misses (ENOENT) and kills every sandboxed
    // service 203/EXIT_EXEC.
    if raw.is_empty() {
        if flags & AT_EMPTY_PATH_ACCESS == 0 {
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
        if dirfd >= 0 {
            // LOOKUP_EMPTY resolves to the descriptor's own inode, and
            // `inode_permission` then runs on it like on any other: this
            // used to answer 0 for any open fd, so `access_fd(fd, X_OK)` on
            // a non-executable file said "executable" (Linux: -EACCES even
            // for root, whose CAP_DAC_OVERRIDE needs some x bit to exist).
            let opened = fd::with_table(task, |t| {
                Some((
                    t.get(dirfd as u32)?.ops.clone(),
                    t.description(dirfd as u32),
                ))
            })
            .flatten();
            let Some((file, description)) = opened else {
                ctx.set_return(errno_ret(EBADF));
                return;
            };
            if mode & ACCESS_X_OK != 0
                && file.stat().mode.file_type == narf_filesystem::FileType::File
                && path_noexec(&*file, description.as_deref())
            {
                ctx.set_return(errno_ret(EACCES));
                return;
            }
            // `__mnt_is_readonly`, for the mount that it was opened on.
            if access_file(ctx, &file, mode, eaccess)
                && mode & ACCESS_W_OK != 0
                && stored_on_mount(&*file)
                && description.is_some_and(|opened| mnt_want_write_file(&opened).is_err())
            {
                ctx.set_return(errno_ret(EROFS));
            }
            return;
        } else if dirfd == -100 {
            let path = CheckedPath::unwalked(resolve_from_pin(task, "."));
            access_path(ctx, path, mode, false, eaccess);
            return;
        } else {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
    }
    let (effective, start) = match resolve_at_path_from(task, dirfd, &raw) {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `file/`, `file/.` and `file/../x` are -ENOTDIR in the literal walk;
    // a trailing slash also forces the final link to be followed.
    let walked = walk_literal_path(task, &effective, start, access_creds(eaccess));
    let (walked, dir_named) = match walked {
        Ok(walked) => walked,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `/proc/<pid>/ns/<flavour>` is an nsfs magic link.  Its rendered
    // `net:[inum]` target is diagnostic text, not a VFS pathname, so a
    // regular symlink expansion incorrectly reports ENOENT.  Linux follows
    // the final magic link to its retained namespace object instead.  In
    // particular, systemd probes namespace support with
    // `access("/proc/self/ns/net", F_OK)` before an executor attempts
    // CLONE_NEWNET; returning ENOENT here makes every PrivateNetwork= service
    // silently fall back without creating a namespace.
    //
    // Keep the nofollow form on procfs' symlink object, just like
    // O_PATH|O_NOFOLLOW open: callers using AT_SYMLINK_NOFOLLOW asked not to
    // cross this final magic link.
    #[cfg(feature = "container")]
    if follow {
        let proc_prefix = apply_chroot("/proc");
        let creds = access_creds(eaccess);
        match proc_namespace_fd_from_path(task, &walked, &proc_prefix, creds) {
            Ok(Some(nsfd)) => {
                let file: TcbArc<dyn narf_filesystem::FileOps> = nsfd;
                access_file(ctx, &file, mode, eaccess);
                return;
            }
            Ok(None) => {}
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    }
    access_path(ctx, walked, mode, follow || dir_named, eaccess);
}

/// `W_OK`, which is `MAY_WRITE`.
const ACCESS_W_OK: u32 = 2;
/// `X_OK`, which is `MAY_EXEC`.
const ACCESS_X_OK: u32 = 1;

/// `access_override_creds`: the walk goes by the real ids, but for AT_EACCESS.
fn access_creds(eaccess: bool) -> PtraceCreds {
    if eaccess {
        PtraceCreds::Fs
    } else {
        PtraceCreds::Access
    }
}

fn access_path(
    ctx: &mut dyn TrapContext,
    path: CheckedPath,
    mode: u32,
    follow: bool,
    eaccess: bool,
) {
    // LOOKUP_FOLLOW: go on along the final link before the node-level
    // lookups below, which do not follow a final symlink.
    let walked = if follow {
        match path.follow_to_open_file(false) {
            Ok(walked) => walked,
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
    } else {
        path
    };
    let path: &str = &walked;
    // A path that no dentry walk took may still be a proc-fd magic link
    // (`/dev/stdin` -> `/proc/self/fd/0`); following it lands on the descriptor's
    // own file, which is what is checked, a pipe's or socket's inode included.
    // The walk has done so where there was one.
    let landed;
    let path = if walked.follows(follow) {
        let task = current_task_id();
        let creds = access_creds(eaccess);
        let landing = visible_path_of(task, path).and_then(|p| proc_fd_landing_as(task, p, creds));
        match landing {
            Some(ProcFdLanding::Object(file)) => {
                access_file(ctx, &file, mode, eaccess);
                return;
            }
            Some(ProcFdLanding::Path(host)) => {
                landed = host;
                landed.as_str()
            }
            Some(ProcFdLanding::Refused) => {
                ctx.set_return(errno_ret(EACCES));
                return;
            }
            None => path,
        }
    } else {
        path
    };
    // Resolve through the caller's PRIVATE mount namespace, not the global
    // registry (which `xattr_file` uses). A systemd service sandbox pivot_roots
    // into `/run/systemd/mount-rootfs` with the API filesystems bound in; a
    // global `access("/sys/.../card0/uevent", F_OK)` from inside that namespace
    // hits the empty tmpfs staging skeleton and returns ENOENT. That is exactly
    // the existence probe `sd_device_new_from_syspath` runs, so logind decided
    // card0 did not exist (-ENODEV) and `TakeDevice` failed — kwin never got
    // the GPU. The final link, if any, was expanded above.
    if let Some(file) = resolve_file_absolute_ext(path, false) {
        // "MAY_EXEC on regular files is denied if the fs is mounted with the
        // "noexec" flag."
        if mode & ACCESS_X_OK != 0
            && narf_filesystem::any_restricted_mounts()
            && current_mount_flags_at(path) & narf_filesystem::mnt_flags::NOEXEC != 0
            && file.stat().mode.file_type == narf_filesystem::FileType::File
        {
            ctx.set_return(errno_ret(EACCES));
            return;
        }
        access_on_mount(ctx, path, mode, stored_on_mount(&*file), |ctx| {
            access_file(ctx, &file, mode, eaccess)
        });
        return;
    }

    // `FileOps` resolution deliberately excludes directories. access(2)
    // applies to both inode kinds, however, and systemd probes a freshly
    // mounted cgroup2 root with W_OK before accepting the hierarchy. Treating
    // every directory (especially a mount root) as ENOENT makes systemd undo
    // the successful mount and abort PID 1.
    if let Some(dir) = resolve_dir_absolute(path) {
        access_on_mount(ctx, path, mode, true, |ctx| {
            access_dir(ctx, &*dir, mode, eaccess)
        });
    } else {
        // `user_path_at` failing: -ENOTDIR for a non-directory ancestor,
        // -ELOOP, -EACCES for an unsearchable ancestor, -ENAMETOOLONG —
        // not only -ENOENT, which is all this used to report.
        ctx.set_return(errno_ret(path_lookup_errno(path, None)));
    }
}

/// Not a `special_file`, which is written to without writing to its mount.
fn stored_on_mount(file: &dyn narf_filesystem::FileOps) -> bool {
    use narf_filesystem::FileType;
    matches!(
        file.stat().mode.file_type,
        FileType::File | FileType::Dir | FileType::Symlink
    )
}

/// `W_OK` for what `path` leads to, `stored` on its mount: a read-only
/// superblock refuses it before `inode` looks at the inode (`sb_permission`), and
/// a read-only mount after that, as a no-op of `mnt_want_write`
/// (`do_faccessat`).
fn access_on_mount(
    ctx: &mut dyn TrapContext,
    path: &str,
    mode: u32,
    stored: bool,
    inode: impl FnOnce(&mut dyn TrapContext) -> bool,
) {
    use narf_filesystem::sb_flags;
    let writes = mode & ACCESS_W_OK != 0 && stored && narf_filesystem::any_restricted_mounts();
    if writes && current_fs_arc_at(path).is_some_and(|fs| sb_flags::of(&fs) & sb_flags::RDONLY != 0)
    {
        ctx.set_return(errno_ret(EROFS));
        return;
    }
    if inode(ctx) && writes && mnt_want_write(path).is_err() {
        ctx.set_return(errno_ret(EROFS));
    }
}

/// [`access_file`] on a directory: `fuse_permission` asks the server where it
/// is the one that decides.
fn access_dir(
    ctx: &mut dyn TrapContext,
    dir: &dyn narf_filesystem::DirOps,
    mode: u32,
    eaccess: bool,
) -> bool {
    let answer = dir_server_access(dir, mode, !eaccess).unwrap_or_else(|| {
        // `DirOps` has no xattr surface, so a directory's ACL is not
        // reachable from here — see the LINUX-GAP note on `acl_of_file`
        // consumers in `filesystem/src/posix_acl.rs`.
        dir_inode_permission(dir, mode & ACCESS_W_OK != 0, || {
            access_permitted(mode, dir.dir_mode(), dir.dir_owners(), true, None, eaccess)
        })
    });
    let allowed = answer.is_ok();
    ctx.set_return(match answer {
        Ok(()) => SyscallReturn::ok(0),
        Err(error) => errno_ret(copy_fs_errno(error)),
    });
    allowed
}

/// `inode_permission(inode, mode | MAY_ACCESS)` on a resolved node. Returns
/// whether it is allowed.
fn access_file(
    ctx: &mut dyn TrapContext,
    file: &TcbArc<dyn narf_filesystem::FileOps>,
    mode: u32,
    eaccess: bool,
) -> bool {
    // `fuse_permission` asks this even for F_OK, and of the caller's own
    // credential: the ids that access(2) puts in its place are not looked at.
    if !file.admits_caller() {
        ctx.set_return(errno_ret(EACCES));
        return false;
    }
    if let Some(dir) = served_dir(&**file) {
        return access_dir(ctx, &*dir, mode, eaccess);
    }
    // "Nobody gets write access to an immutable file."
    if mode & ACCESS_W_OK != 0 && file.inode_flags() & narf_filesystem::FS_IMMUTABLE_FL != 0 {
        ctx.set_return(errno_ret(EPERM));
        return false;
    }
    if file.setattr_forced() {
        // Server decides (fuse_access); mode/ACL are not consulted.
        return match poll_blocking(file.access(mode, !eaccess)) {
            Some(Ok(())) | Some(Err(narf_filesystem::FsError::Unsupported)) | None => {
                ctx.set_return(SyscallReturn::ok(0));
                true
            }
            Some(Err(error)) => {
                ctx.set_return(errno_ret(copy_fs_errno(error)));
                false
            }
        };
    }
    if let Err(errno) = update_permission(&**file) {
        ctx.set_return(errno_ret(errno));
        return false;
    }
    let st = file.stat();
    // `fs/namei.c::acl_permission_check` consults the inode's
    // ACCESS ACL between the owner test and the group/other
    // mode bits. Fetch it here so `access(2)` answers the same
    // question the ACL'd inode would: without this the check
    // silently degrades to mode bits and reports EACCES for a
    // path a `setfacl -m u:$uid:rwx` grants.
    let acl = match poll_blocking(narf_filesystem::acl_of_file(
        file.as_ref(),
        narf_filesystem::AclType::Access,
    )) {
        Some(Ok(acl)) => acl,
        // A stored ACL that does not decode is NOT a fallback
        // to the mode bits: `check_acl` returns the decode
        // error and `generic_permission` passes anything that
        // is not -EACCES straight out to the caller.
        Some(Err(narf_filesystem::FsError::Unsupported)) => {
            ctx.set_return(errno_ret(EOPNOTSUPP));
            return false;
        }
        Some(Err(_)) => {
            ctx.set_return(errno_ret(EINVAL));
            return false;
        }
        // `poll_blocking` gave up — the park failed or the
        // fallback poll budget ran out. Fall back to the mode
        // bits, which is what the sibling `file.access(mode)`
        // below does for its own `None`.
        None => None,
    };
    let permitted = match file.permission(mode & 4 != 0, mode & ACCESS_W_OK != 0) {
        // What has a check of its own cannot be run.
        Some(may) => may && mode & 1 == 0,
        None => {
            let is_dir = st.mode.file_type == narf_filesystem::FileType::Dir;
            let perms = st.mode.perms;
            access_permitted(mode, perms, file.owners(), is_dir, acl.as_ref(), eaccess)
        }
    };
    if !permitted {
        ctx.set_return(errno_ret(EACCES));
        return false;
    }
    // A filesystem with a check of its own (`fuse_access`, and `ovl_permission`
    // of the real inode) can refuse what the mode allows, not the reverse.
    match poll_blocking(file.access(mode, !eaccess)) {
        Some(Ok(())) | Some(Err(narf_filesystem::FsError::Unsupported)) | None => {
            ctx.set_return(SyscallReturn::ok(0));
            true
        }
        Some(Err(error)) => {
            ctx.set_return(errno_ret(copy_fs_errno(error)));
            false
        }
    }
}

/// `is_dir` selects Linux's directory override rules: CAP_DAC_READ_SEARCH
/// grants search on a directory but never write, while on a regular file
/// CAP_DAC_OVERRIDE cannot grant execute unless some execute bit is set.
fn access_permitted(
    mode: u32,
    perms: u16,
    (uid, gid): (u32, u32),
    is_dir: bool,
    acl: Option<&narf_filesystem::PosixAcl>,
    eaccess: bool,
) -> bool {
    let request = narf_filesystem::AccessRequest {
        read: mode & 4 != 0,
        write: mode & 2 != 0,
        exec: mode & 1 != 0,
    };
    narf_filesystem::posix_access_ok_with_acl(
        narf_filesystem::FileOwner {
            uid,
            gid,
            perms,
            is_dir,
        },
        &access_accessor(current_task_id(), uid, gid, eaccess),
        request,
        acl,
    )
}

pub(crate) fn sys_chown(ctx: &mut dyn TrapContext) {
    chown_legacy(ctx, 0);
}

pub(crate) fn sys_lchown(ctx: &mut dyn TrapContext) {
    chown_legacy(ctx, 0x100); // AT_SYMLINK_NOFOLLOW
}

fn chown_legacy(ctx: &mut dyn TrapContext, flags: u64) {
    let args = *ctx.args();
    // Linux ABI for the three legacy entries:
    //   access(path, mode)      — arg1 = mode
    //   chmod(path, mode)       — arg1 = mode
    //   chown(path, uid, gid)   — arg1 = uid, arg2 = gid
    // All take an absolute path as a NUL-terminated cstr; the body
    // Forward legacy chown(path, uid, gid) to the fchownat ABI.
    let path_uptr = args.arg0;
    let _path_str = match copy_user_cstr_checked(path_uptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            // Unreadable user path pointer → EFAULT, not a bare -1 → EPERM.
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    struct Reshape<'a> {
        inner: &'a mut dyn TrapContext,
        args: SyscallArgs,
    }
    impl<'a> TrapContext for Reshape<'a> {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, ret: SyscallReturn) {
            self.inner.set_return(ret);
        }
        fn pending_return(&self) -> Option<SyscallReturn> {
            self.inner.pending_return()
        }
        crate::syscall::forward_trap_context!(inner);
    }
    let proxy_args = SyscallArgs {
        arg0: (-100i64) as u64, // dirfd = AT_FDCWD.
        arg1: path_uptr,
        arg2: args.arg1,
        arg3: args.arg2,
        arg4: flags,
        arg5: 0,
    };
    let mut proxy = Reshape {
        inner: ctx,
        args: proxy_args,
    };
    sys_fchmodat_or_fchownat(&mut proxy);
}
