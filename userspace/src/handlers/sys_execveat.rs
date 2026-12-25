// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `execveat(dirfd, path, argv, envp, flags)` — execve relative to a
/// dirfd. NARF resolves absolute paths (and AT_FDCWD) only, so the dirfd
/// and flags are dropped and the call is forwarded to `sys_execve` with
/// the `(path, argv, envp)` layout it expects.
pub(crate) fn sys_execveat(ctx: &mut dyn TrapContext) {
    // Linux: execveat(dirfd, path, argv, envp, flags).
    let a = *ctx.args();
    const AT_EMPTY_PATH: u64 = 0x1000;
    let flags = u64::from(a.arg4 as u32); // `int flags`
    if flags & !(AT_EXEC_NOFOLLOW | AT_EMPTY_PATH | AT_EXECVE_CHECK) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let dirfd = a.arg0 as i32;
    // A NULL path POINTER is invalid (fexecve passes a valid pointer to an
    // empty string, never NULL). Empty-string handling is below.
    if a.arg1 == 0 {
        // NULL path pointer faults → EFAULT.
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // A pointer that FAULTS is not an empty path. `unwrap_or_default()` made
    // the two indistinguishable, and the AT_EMPTY_PATH branch below then read
    // an unreadable pointer as the fexecve form and executed the dirfd's
    // binary — a silent substitution where Linux's `getname_flags` returns
    // -EFAULT. An empty STRING still arrives as `Ok("")` and keeps its
    // meaning.
    let path_str = match copy_user_cstr_checked(a.arg1, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let task = current_task_id();

    if path_str.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
        const AT_FDCWD_I32: i32 = -100;
        if dirfd == AT_FDCWD_I32 {
            ctx.set_return(errno_ret(EACCES));
            return;
        }
        if dirfd < 0 {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
        let open = fd::with_table(task, |t| Some(t.get(dirfd as u32)?.ops.clone())).flatten();
        let Some(open) = open else {
            ctx.set_return(errno_ret(EBADF));
            return;
        };
        // `may_open`: the descriptor is one of a symlink itself
        // (`O_PATH | O_NOFOLLOW`), and `LOOKUP_EMPTY` ends there.
        if open.stat().mode.file_type == narf_filesystem::FileType::Symlink {
            ctx.set_return(errno_ret(ELOOP));
            return;
        }
        // The name of a file that no path leads to does not start with a slash.
        let path = fd_path_for_task(task, dirfd as u32).filter(|path| path.starts_with('/'));
        if let Some(p) = path {
            let start = WalkStart::at(&p, fd_inode(task, dirfd as u32));
            do_execve_resolved(ctx, p, start, a.arg2, a.arg3, None, flags);
            return;
        }
        // No filesystem path for the fd. For an AT_EMPTY_PATH fexecve this is the
        // memfd case (systemd seals its sd-executor into a memfd and fexecve's it):
        // read the ELF straight out of the fd's FileOps and exec that.
        let check = flags & AT_EXECVE_CHECK != 0;
        match read_linked_image(task, task, OpenLink::Fd(dirfd as u32), check) {
            Ok(Some(image)) => {
                let label = alloc::format!("/proc/self/fd/{}", dirfd);
                let start = WalkStart::default();
                do_execve_resolved(ctx, label, start, a.arg2, a.arg3, Some(image), flags);
            }
            Ok(None) => ctx.set_return(errno_ret(ENOENT)),
            Err(errno) => ctx.set_return(errno_ret(errno)),
        }
        return;
    }

    let (resolved, start) = match resolve_at_path_from(task, dirfd as i64, &path_str) {
        Ok(p) => p,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    do_execve_resolved(ctx, resolved, start, a.arg2, a.arg3, None, flags);
}
