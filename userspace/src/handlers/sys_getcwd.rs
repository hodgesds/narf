// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `fs/d_path.c::SYSCALL_DEFINE2(getcwd)` decides the result in this order:
///
/// ```text
///     prepend_char(&b, 0);              /* the NUL goes in FIRST */
///     prepend_path(&pwd, &root, &b);
///     len = PATH_MAX - b.len;
///     if (unlikely(len > PATH_MAX))            error = -ENAMETOOLONG;
///     else if (unlikely(len > size))           error = -ERANGE;
///     else if (copy_to_user(buf, b.buf, len))  error = -EFAULT;
///     else                                     error = len;
/// ```
///
/// Two contract details follow from that, and this handler used to get both
/// wrong:
///
///   * The success value is `len`, and `len` COUNTS THE NUL — the terminator
///     is prepended before the path is, so `getcwd` of `/foo` returns 5, not
///     4. glibc sizes the heap buffer it hands back from `getcwd(NULL, 0)`
///     off this number and musl bounds its `memcpy` with it; one byte short
///     drops the last character of every path a caller reads back.
///   * ERANGE is decided BEFORE the buffer is written, so a too-small buffer
///     wins over a faulting one and `getcwd(NULL, 0)` is ERANGE rather than
///     EFAULT. glibc's dynamic getcwd deliberately probes with a small
///     buffer and doubles it on exactly ERANGE; any other errno makes it
///     give up and report failure instead of growing.
pub(crate) fn sys_getcwd(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let buf = args.arg0 as *mut u8;
    // Linux takes `unsigned long size`; a "negative" size is simply huge.
    let len = args.arg1 as usize;
    let task = current_task_id();
    // Render from the fs_struct pins when they can answer (Refs
    // #3177): Linux `prepend_path(&pwd, &root)` reports the cwd
    // dentry's CURRENT path, so a renamed cwd reports its new name,
    // and `d_unlinked(pwd.dentry)` is ENOENT even if the same path
    // was re-created afterwards. The cwd string can express neither.
    let (cwd, pinned) = match cwd_from_pin(task) {
        PinnedCwd::Path(path) => (path, true),
        PinnedCwd::Deleted => {
            // `if (unlikely(d_unlinked(pwd.dentry))) { error = -ENOENT; }`
            // — the FIRST thing decided, ahead of the length and copy
            // checks, so a task whose working directory was removed
            // gets -ENOENT even when its buffer is also too small.
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
        PinnedCwd::Unavailable => (
            task_map_get(&CWD_TABLE, fs_key(task))
                .unwrap_or_else(|| alloc::string::String::from("/")),
            false,
        ),
    };
    // String-funnel fallback (no pin, lazy-detached mount, cwd
    // outside the root pin): "removed" is tested by re-resolving the
    // stored cwd. The cwd is stored in the caller's view (relative
    // to its root, the frame chdir records), while the stat resolver
    // walks host paths, so the probe must be re-rooted first —
    // `resolve_cwd_path`, the same rewrite chdir validated the
    // directory through. Probing the bare cwd tested the
    // root-relative spelling against the HOST root: under a root
    // other than "/" (every task below a directly rooted PID 1; any
    // chroot) a live directory that has no twin at that spelling
    // outside the root read as removed. That was the `getcwd: cannot
    // access parent directories` every SSH login printed from its
    // home directory, while a cwd like /tmp, which happens to exist
    // on both sides, kept working.
    if !pinned && stat_ino_path_dir_aware_ext(&resolve_cwd_path(task, &cwd), true).is_err() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    // The kernel's `len`: the path plus its NUL terminator. This is both the
    // ERANGE threshold and the value returned on success.
    let needed = cwd.len() + 1;
    // `fs/d_path.c::SYSCALL_DEFINE2(getcwd)` orders these two, and the order
    // is observable:
    //
    //     len = PATH_MAX - b.len;
    //     if (unlikely(len > PATH_MAX))  error = -ENAMETOOLONG;
    //     else if (unlikely(len > size)) error = -ERANGE;
    //
    // ENAMETOOLONG comes FIRST. That matters to glibc's dynamic getcwd,
    // which doubles its buffer on exactly ERANGE: a path that can never fit
    // in ANY buffer must not report ERANGE, or the caller reallocates
    // forever instead of failing. Reporting ERANGE for a >PATH_MAX cwd is
    // an unbounded retry loop, not a wrong errno.
    const PATH_MAX: usize = 4096;
    if needed > PATH_MAX {
        ctx.set_return(errno_ret(ENAMETOOLONG));
        return;
    }
    if needed > len {
        // Buffer too small for the path + NUL → ERANGE, ahead of any check
        // on `buf` itself (Linux never touches the buffer on this path).
        ctx.set_return(errno_ret(ERANGE));
        return;
    }
    if buf.is_null() {
        // A NULL destination that WAS big enough is the copy_to_user arm.
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // Build NUL-terminated cwd in kernel memory, then copy_to_user.
    let mut kbuf = alloc::vec![0u8; needed];
    kbuf[..cwd.len()].copy_from_slice(cwd.as_bytes());
    // kbuf[cwd.len()] is already 0 (NUL).
    // SAFETY: `buf` is the user cwd buffer (non-null, `len >= needed`, both checked);
    // copy_to_user range-validates it and SMAP-brackets the write of `kbuf`.
    // SAFETY: Valid memory or trusted environment
    if unsafe { copy_to_user(buf as u64, &kbuf) }.is_err() {
        // Faulting destination buffer → EFAULT.
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(needed as u64));
}
