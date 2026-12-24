// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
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
            let ops =
                fd::with_table(task, |t| t.get(dirfd as u32).map(|e| e.ops.clone())).flatten();
            match ops {
                Some(file) => access_file(ctx, &file, mode, eaccess),
                None => ctx.set_return(errno_ret(EBADF)),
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
        if let Some(nsfd) = proc_namespace_fd_from_path(task, &walked, &proc_prefix) {
            let file: alloc::sync::Arc<dyn narf_filesystem::FileOps> = nsfd;
            access_file(ctx, &file, mode, eaccess);
            return;
        }
    }
    // `/proc/self/fd/N` is a magic link: following it lands on the open
    // file itself, which may have no path at all (pipe, socket, memfd), so
    // the textual link expansion below cannot reach it. Mirror the stat
    // family's handling and check the descriptor's inode directly.
    if follow {
        // `/proc/<pid>/fd/N` is the pid's descriptor N, not the caller's.
        if let Some((owner, n)) = proc_fd_link_owner(task, &effective) {
            if owner != task && !ptrace_may_access_mode(task, owner, access_creds(eaccess)) {
                ctx.set_return(errno_ret(EACCES));
                return;
            }
            let ops = fd::with_table(owner, |t| t.get(n).map(|e| e.ops.clone())).flatten();
            if let Some(file) = ops {
                access_file(ctx, &file, mode, eaccess);
                return;
            }
        }
    }
    access_path(ctx, walked, mode, follow || dir_named, eaccess);
}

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
    // The expansion stops AT a proc-fd magic link (`/dev/stdin` ->
    // `/proc/self/fd/0`); following it lands on the descriptor's own file,
    // which is what is checked — a pipe's or socket's inode included.
    let landed;
    let path = if walked.follows(follow) {
        let task = current_task_id();
        let creds = access_creds(eaccess);
        let landing = walked.link_landing(creds).or_else(|| {
            visible_path_of(task, path).and_then(|p| proc_fd_landing_as(task, p, creds))
        });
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
        access_file(ctx, &file, mode, eaccess);
        return;
    }

    // `FileOps` resolution deliberately excludes directories. access(2)
    // applies to both inode kinds, however, and systemd probes a freshly
    // mounted cgroup2 root with W_OK before accepting the hierarchy. Treating
    // every directory (especially a mount root) as ENOENT makes systemd undo
    // the successful mount and abort PID 1.
    if let Some(dir) = resolve_dir_absolute(path) {
        access_dir(ctx, &*dir, mode, eaccess);
    } else {
        // `user_path_at` failing: -ENOTDIR for a non-directory ancestor,
        // -ELOOP, -EACCES for an unsearchable ancestor, -ENAMETOOLONG —
        // not only -ENOENT, which is all this used to report.
        ctx.set_return(errno_ret(path_lookup_errno(path, None)));
    }
}

/// [`access_file`] on a directory: `fuse_permission` asks the server where it
/// is the one that decides.
fn access_dir(
    ctx: &mut dyn TrapContext,
    dir: &dyn narf_filesystem::DirOps,
    mode: u32,
    eaccess: bool,
) {
    let answer = dir_server_access(dir, mode, !eaccess).unwrap_or_else(|| {
        // `DirOps` has no xattr surface, so a directory's ACL is not
        // reachable from here — see the LINUX-GAP note on `acl_of_file`
        // consumers in `filesystem/src/posix_acl.rs`.
        dir_inode_permission(dir, || {
            access_permitted(mode, dir.dir_mode(), dir.dir_owners(), true, None, eaccess)
        })
    });
    ctx.set_return(match answer {
        Ok(()) => SyscallReturn::ok(0),
        Err(error) => errno_ret(copy_fs_errno(error)),
    });
}

/// `inode_permission(inode, mode | MAY_ACCESS)` on a resolved node.
fn access_file(
    ctx: &mut dyn TrapContext,
    file: &alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    mode: u32,
    eaccess: bool,
) {
    // `fuse_permission` asks this even for F_OK, and of the caller's own
    // credential: the ids that access(2) puts in its place are not looked at.
    if !file.admits_caller() {
        ctx.set_return(errno_ret(EACCES));
        return;
    }
    if let Some(dir) = served_dir(&**file) {
        access_dir(ctx, &*dir, mode, eaccess);
        return;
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
            return;
        }
        Some(Err(_)) => {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        // `poll_blocking` gave up — the park failed or the
        // fallback poll budget ran out. Fall back to the mode
        // bits, which is what the sibling `file.access(mode)`
        // below does for its own `None`.
        None => None,
    };
    let is_dir = st.mode.file_type == narf_filesystem::FileType::Dir;
    let owners = file.owners();
    if !access_permitted(mode, st.mode.perms, owners, is_dir, acl.as_ref(), eaccess) {
        ctx.set_return(errno_ret(EACCES));
        return;
    }
    // A filesystem with a check of its own (`fuse_access`, and `ovl_permission`
    // of the real inode) can refuse what the mode allows, not the reverse.
    ctx.set_return(match poll_blocking(file.access(mode, !eaccess)) {
        Some(Ok(())) | Some(Err(narf_filesystem::FsError::Unsupported)) | None => {
            SyscallReturn::ok(0)
        }
        Some(Err(error)) => errno_ret(copy_fs_errno(error)),
    });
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
