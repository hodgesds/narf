// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_openat(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // Linux ABI: `int openat(int dirfd, const char *pathname,
    // int flags, mode_t mode)`. Two-arg path-as-cstr.
    // (Previously arg2 was a NARF-native path_len, which made
    // musl's `openat(AT_FDCWD, "...", O_RDONLY, 0)` hit our
    // handler with arg2 = O_RDONLY = 0 → zero-length path →
    // EINVAL on every open. See [[project_narf_native_vs_linux_abis]].)
    // `dirfd` is an int: only the low 32 bits of the register count.
    let dirfd = i64::from(args.arg0 as u32 as i32);
    let path_uptr = args.arg1;
    let flags = args.arg2;
    let mode = args.arg3 as u32;
    // `do_sys_openat2` runs `build_open_flags` before `getname`: an invalid
    // flag combination is -EINVAL even with an unreadable pathname.
    if let Err(errno) = open_build_flags(flags) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let path_str = match copy_user_cstr_checked(path_uptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno)); // -EFAULT
            return;
        }
    };
    if path_str.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    openat_path(ctx, dirfd, path_str, flags, mode);
}

/// `openat(dirfd, path, flags, mode)` once `path` has been copied in and the
/// flags validated — shared with `openat2`, which may first rewrite the path
/// (an absolute name under `RESOLVE_IN_ROOT` is relative to `dirfd`).
pub(crate) fn openat_path(
    ctx: &mut dyn TrapContext,
    dirfd: i64,
    path_str: alloc::string::String,
    flags: u64,
    mode: u32,
) {
    let task = current_task_id();
    // A detached mount returned by fsmount(2) is a directory fd even
    // though it intentionally has no pathname.  systemd's credential
    // setup reopens it with `openat(mfd, ".", O_DIRECTORY|O_CLOEXEC)`
    // before populating and attaching the credentials tmpfs.  Routing
    // every relative dirfd through fd_path_for_task rejected that valid
    // operation as EBADF because detached mounts are pathless.
    //
    // Do not generalize this to arbitrary pathless descriptors: a pipe,
    // socket, or fs-context is not a directory.  A MountObjectFile is
    // explicitly directory-typed and may be reopened as a new reference
    // to the same detached mount, exactly like Linux's fd_reopen helper.
    if dirfd >= 0 && path_str == "." {
        let mount = fd::with_table(task, |t| {
            let ops = &t.get(dirfd as u32)?.ops;
            ops.mount_object_id()?;
            Some((ops.clone(), t.description(dirfd as u32)?))
        })
        .flatten();
        if let Some((ops, source)) = mount {
            // `O_PATH` opens nothing (`do_dentry_open`).
            let denied = if flags & crate::fd::O_PATH as u64 != 0 {
                Ok(0)
            } else {
                may_reopen(task, &*ops, &source, flags)
                    .and_then(|()| crate::landlock::detached_open(task, &*ops))
            };
            let denied = match denied {
                Ok(denied) => denied,
                Err(errno) => {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            };
            let status_flags = (flags as u32)
                & (crate::fd::O_ACCMODE | crate::fd::O_SETFL_MASK | crate::fd::O_PATH);
            let fd_flags = if flags & crate::fd::O_CLOEXEC as u64 != 0 {
                crate::fd::FD_CLOEXEC
            } else {
                0
            };
            let reopened = fd::reserve(task).and_then(|mut reservation| {
                reservation.deny_landlock(denied);
                reservation.install(crate::fd::FdEntry {
                    ops,
                    offset: 0,
                    flags: fd_flags,
                    status_flags,
                })
            });
            ctx.set_return(SyscallReturn::ok(
                reopened.map(|fd| fd as u64).unwrap_or((-EMFILE) as u64),
            ));
            return;
        }
    }
    // Honour a real directory fd: `openat(dirfd, relpath)` resolves `relpath`
    // against the directory backing `dirfd`. Absolute paths and AT_FDCWD
    // resolve as before. sd-device's `chase_symlinks` (behind libudev and
    // elogind's seat-device enumeration) walks a path with one `openat` per
    // component against parent-directory fds; ignoring `dirfd` made every
    // such lookup fail ("Failed to chase symlinks in …") → no DRM card ever
    // attached to a seat. `resolve_at_path` verifies `dirfd` is a valid
    // directory descriptor (returning -ENOTDIR if not, and -EBADF if invalid),
    // matching Linux path_init / do_sys_openat2 (fs/namei.c:2750-2755).
    let (effective, start) = match resolve_at_path_from(task, dirfd, &path_str) {
        Ok(joined) => joined,
        Err(errno) => {
            // `FD_ADD` reserves the descriptor before `path_init` looks at
            // `dirfd`, so a full table is -EMFILE ahead of -EBADF/-ENOTDIR.
            if !fd::has_free_descriptor(task) {
                ctx.set_return(errno_ret(EMFILE));
                return;
            }
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `open_impl` handles proc-fd magic links after its VFS-wide symlink
    // expansion, not only when callers spell `/proc/self/fd/N` directly.
    // That is also what makes devtmpfs's `/dev/fd/N -> /proc/self/fd/N` work.
    open_impl(ctx, effective, start, flags, 0, 0, mode);
}

/// Re-enter `openat` with the pathname and directory fd from `ctx`, but a
/// caller-selected flags word.  `open_tree(2)` uses this to implement Linux's
/// non-cloning O_PATH form without exposing the legacy NARF `open` ABI.
pub(crate) fn sys_openat_with_flags(ctx: &mut dyn TrapContext, flags: u64) {
    let args = *ctx.args();
    let proxy_args = SyscallArgs {
        arg0: args.arg0,
        arg1: args.arg1,
        arg2: flags,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    let mut proxy = ReshapeArgs {
        inner: ctx,
        args: proxy_args,
    };
    sys_openat(&mut proxy);
}
