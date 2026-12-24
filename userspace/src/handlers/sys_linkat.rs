// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)` — x86_64 265,
/// aarch64 37. Relative paths resolve against their directory fd's
/// recorded open path (same prepend as sys_readlinkat); AT_FDCWD /
/// absolute paths take the cwd route inside `link_impl`.
/// AT_SYMLINK_FOLLOW is accepted and ignored for the path form — NARF's
/// `DirOps::link` links the symlink entry itself, the no-flags default.
///
/// Two `O_TMPFILE` materialisation forms are handled specially (they name
/// an inode by its open fd, not by a source path):
///   - `AT_EMPTY_PATH` + empty oldpath: olddirfd IS the O_TMPFILE fd.
///   - `AT_SYMLINK_FOLLOW` + oldpath = `/proc/self/fd/N`: N names the fd.
///     `/proc/<pid>/fd/N` is that process's descriptor, which following the
///     link needs `ptrace_may_access` for, and `/proc/<pid>/exe` is the file
///     that the process runs. Without the flag the link itself
///     would be the source, and it is on procfs.
///
/// Both file the fd's anonymous inode into newpath via `link_node`.
pub(crate) fn sys_linkat(ctx: &mut dyn TrapContext) {
    // Linux SYSCALL_DEFINE5(linkat) validates flags first (fs/namei.c:5786):
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    const AT_EMPTY_PATH: u64 = 0x1000;
    let args = *ctx.args();
    let flags = args.arg4;
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // `SYSCALL_DEFINE5(linkat)` takes `CLASS(filename, old)(oldname)` then
    // `CLASS(filename, new)(newname)`, and `filename_linkat` propagates the
    // OLD name's error first. The tuple form here evaluated both and then
    // reported one shared sentinel, so which pathname was at fault was lost
    // along with the reason; -EFAULT and -ENAMETOOLONG are now distinct and
    // the old name is answered first, as Linux does.
    let old_raw = match copy_user_cstr_checked(args.arg1, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `filename_linkat` looks the OLD name up before the new name's
    // `getname()` error is examined; without AT_EMPTY_PATH an empty old
    // name is -ENOENT from `getname()` itself, so it outranks an
    // unreadable new one.
    if old_raw.is_empty() && flags & AT_EMPTY_PATH == 0 {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let new_raw = match copy_user_cstr_checked(args.arg3, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if new_raw.is_empty() || (old_raw.is_empty() && (flags & AT_EMPTY_PATH == 0)) {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let task = current_task_id();

    // O_TMPFILE materialisation, form 1: AT_EMPTY_PATH + empty oldpath →
    // olddirfd is the O_TMPFILE fd whose anonymous inode gets named.
    if flags & AT_EMPTY_PATH != 0 && old_raw.is_empty() {
        // `olddirfd` is an int: only the low 32 bits of the register count.
        let src_fd = i64::from(args.arg0 as u32 as i32);
        if src_fd < 0 {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
        if let Err(errno) = may_link_from_fd(task, src_fd as u32) {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
        let new_abs = match walk_path_at(task, args.arg2 as i64, &new_raw) {
            Ok(path) => path,
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        };
        let last = LastComponent::of(&new_raw);
        let r = link_fd_node_impl(task, task, OpenLink::Fd(src_fd as u32), &new_abs, last);
        ctx.set_return(SyscallReturn::ok(r as u64));
        return;
    }

    // LOOKUP_LINKAT_EMPTY covers every walk that starts at a descriptor, and
    // `path_init` asks before it looks what the descriptor is.
    let olddirfd = args.arg0 as u32 as i32;
    if flags & AT_EMPTY_PATH != 0 && !old_raw.starts_with('/') && olddirfd >= 0 {
        if let Err(errno) = may_link_from_fd(task, olddirfd as u32) {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    }
    // Linux filename_linkat looks up oldpath first, then newpath.
    let (old_eff, old_start) = match resolve_at_path_from(task, args.arg0 as i64, &old_raw) {
        Ok(p) => p,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    let proc_link = if flags & AT_SYMLINK_FOLLOW != 0 {
        match walk_path(task, &old_eff, old_start.clone()) {
            Ok(path) => parse_proc_fd_magic_link(task, &path)
                .filter(|_| path.is_in_procfs())
                .map(|(owner, n)| (owner, OpenLink::Fd(n)))
                .or_else(|| path.link_at_end()),
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
    } else {
        None
    };
    // `proc_pid_get_link`: `proc_fd_access_allowed`, as an open of the link.
    if let Some((owner, _)) = proc_link {
        if owner != task && !ptrace_may_access_mode(task, owner, PtraceCreds::Fs) {
            ctx.set_return(errno_ret(EACCES));
            return;
        }
    }
    let (new_eff, new_start) = match resolve_at_path_from(task, args.arg2 as i64, &new_raw) {
        Ok(p) => p,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    if let Some((owner, src)) = proc_link {
        // `linkat(…, "/proc/self/fd/N", …, AT_SYMLINK_FOLLOW)` means "give
        // the object this fd refers to another name", so linking the fd's
        // NODE is the direct answer — for an anonymous O_TMPFILE inode and
        // for an already-named file alike. Qt's QSaveFile (every
        // KDE/KConfig/KSycoca database write) materialises its O_TMPFILE
        // inode with exactly this call.
        //
        // The previous guard tried to detect an "anonymous" fd first and
        // only then take this route, which was wrong twice over: it asked
        // `fd_path_of(..).is_none()`, and that helper synthesises an
        // `anon_inode:[TypeName]` placeholder rather than ever answering
        // None — so the branch was dead and every such call fell through
        // to the path-based hard link, where `/proc/self/fd/N` and the
        // target sit in different directories and the answer was EXDEV
        // ("Invalid cross-device link", database never written). Worse,
        // `fd_path_of` can hand back a STALE path for a recycled fd
        // number, so any predicate built on it is unreliable.
        //
        // Instead: take the node route whenever the fd is live, and fall
        // back to the ordinary path-based link only if this filesystem
        // can't adopt a foreign node (-EOPNOTSUPP from `link_node`).
        if linked_file(owner, src).is_some() {
            let new_abs = match walk_path(task, &new_eff, new_start.clone()) {
                Ok(path) => path,
                Err(errno) => {
                    ctx.set_return(SyscallReturn::ok(errno as u64));
                    return;
                }
            };
            let r = link_fd_node_impl(task, owner, src, &new_abs, LastComponent::of(&new_eff));
            if r != -EOPNOTSUPP {
                ctx.set_return(SyscallReturn::ok(r as u64));
                return;
            }
        } else {
            // A descriptor that is closed, or a task that runs no program.
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
    }

    link_impl(ctx, &old_eff, old_start, &new_eff, new_start);
}
