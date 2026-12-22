// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `fs/open.c::SYSCALL_DEFINE1(chdir)`:
///
/// ```text
///     unsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_DIRECTORY;
///     error = filename_lookup(AT_FDCWD, name, lookup_flags, &path, NULL);
///     if (!error) {
///             error = path_permission(&path, MAY_EXEC | MAY_CHDIR);
///             if (!error) set_fs_pwd(current->fs, &path);
///     }
/// ```
///
/// Every errno comes out of the lookup, so a missing directory is -ENOENT
/// and a path whose final component is a regular file is -ENOTDIR. This used
/// to answer the bare -1 sentinel for all of them, which libc reads as errno
/// 1 = EPERM: `cd /no/such/dir` printed "Operation not permitted", and the
/// very common "probe, then create" idiom (`chdir(d) || (mkdir(d), chdir(d))`
/// in build scripts, `getconf`-style config probes, systemd's
/// `mkdir_parents`) cannot distinguish "not there yet, go make it" from
/// "there and refused", so it aborts instead of creating.
pub(crate) fn sys_chdir(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let ptr = args.arg0;
    // Linux ABI: `int chdir(const char *path)` — a single NUL-terminated
    // path, no length arg. (Previously this read arg1 as a NARF-native
    // length, so musl/busybox's chdir(path) hit us with garbage in arg1
    // and failed every cd. Same fix as openat — see
    // [[narf-mmap-no-file-backed]] / the *at ABI cutover.)
    // `getname()` reports -EFAULT for an unreadable pointer and
    // -ENAMETOOLONG for a path that reaches PATH_MAX with no terminator.
    // Folding both into -EFAULT told a caller its POINTER was bad when the
    // pointer was fine and the PATH was too long.
    let path = match copy_user_cstr_checked(ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // chdir passes no LOOKUP_EMPTY, so `getname()` rejects "" outright with
    // -ENOENT. Without this the empty string joins the cwd and `chdir("")`
    // silently succeeds as a no-op.
    if path.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let task = current_task_id();
    // L3 (Refs #3177): resolve the target to a dentry from the pins
    // first. The pin the walk installs is the directory the walk itself
    // reached — a racing rename between validation and install cannot
    // move it, because the dentry, not a string, is what gets stored.
    // Every directory on the way has to be searchable, as for any walk.
    let pinned = match resolve_dir_from_pin_searchable(task, &path) {
        Ok(pinned) => pinned,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // The walk is literal: `chdir("file/..")` is -ENOTDIR and
    // `chdir("missing/..")` -ENOENT, though both normalise to a valid dir.
    if let Err(errno) = literal_walk_check(task, &path) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    if let Some(dir) = pinned.as_ref().and_then(|p| p.target_dentry()) {
        // `error = path_permission(&path, MAY_EXEC | MAY_CHDIR);` — the
        // check runs AFTER the lookup, so a missing or non-directory
        // target keeps its own errno and only a real directory can be
        // refused for permission.
        //
        // This is the -EACCES that used to be a documented LINUX-GAP
        // here: a directory a task cannot search is one it cannot make
        // its cwd. The directory resolved above answers the permission
        // question directly — no second walk. A dentry with no `DirOps`
        // handle falls back to the string check on the rendered path.
        let permitted = match dir.directory() {
            Some(ops) => dir_enter_permission(&*ops, task),
            None => pinned
                .as_ref()
                .is_some_and(|p| dir_search_permitted(&p.host_path, task))
                .then_some(())
                .ok_or(EACCES),
        };
        if let Err(errno) = permitted {
            ctx.set_return(errno_ret(errno));
            return;
        }
        // `set_fs_pwd(current->fs, &path)`: the cwd holds the mount it is
        // on. The user-view string stays as a diagnostic mirror until
        // L6; the pin is what resolution reads from now on. The mirror
        // names the directory this walk reached — the link's target for
        // `chdir("link")`, as `getcwd`'s `d_path` of the pwd does — so it
        // is rendered from this following walk, not re-walked through
        // the funnel (which leaves a final link unfollowed).
        let (host, mount_id) = pinned
            .map(|p| (p.host_path, p.mount_id))
            .unwrap_or_default();
        let active = mount_active_at(task, &host);
        set_fs_pwd(
            task,
            user_view_of_host(task, host),
            active,
            Some((dir, mount_id)),
        );
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // The walk did not fully resolve to a directory. Keep the string
    // classification for the errno: a missing name is -ENOENT, a name
    // that resolves to a non-directory is -ENOTDIR, an unsearchable
    // ancestor is -EACCES.
    let resolved = pinned
        .map(|p| p.host_path)
        .unwrap_or_else(|| resolve_cwd_path(task, &path));
    // Linux chdir(2) follows the final symlink. The directory walker
    // below deliberately accepts directories only, so expand links first
    // instead of rejecting a valid link-to-directory (Fedora's
    // /usr/share/X11/xkb -> ../xkeyboard-config-2 is one such path).
    let Some(resolved) = resolve_vfs_symlink_path(&resolved, true) else {
        // The expander gives up only after SYMLOOP_MAX (40) hops or on a
        // link whose target is empty/unreadable — Linux's -ELOOP from
        // `link_path_walk`.
        ctx.set_return(errno_ret(ELOOP));
        return;
    };
    // Reject cd into a path that isn't a directory. LOOKUP_DIRECTORY makes
    // Linux say -ENOTDIR when the name resolves to a non-directory and
    // -ENOENT when it resolves to nothing; keep the two apart by asking the
    // dir-aware stat resolver what (if anything) is actually there.
    let resolved_dir = resolve_dir_absolute(&resolved);
    if resolved_dir.is_none() {
        let errno = match stat_ino_path_dir_aware_ext(&resolved, true) {
            // Exists, but is not a directory (regular file, device, fifo…).
            Ok((s, ..)) if s.mode.file_type != narf_filesystem::FileType::Dir => ENOTDIR,
            // The final component resolves to nothing. Re-classify the
            // walk: a NON-final component that is not a directory is also
            // -ENOTDIR in Linux (`link_path_walk`), which this used to
            // report as -ENOENT.
            // `path_lookup_errno` also reports -EACCES when an ANCESTOR is
            // not searchable, which is what Linux's walk would have failed
            // with before it ever reached the final component.
            found => searched_lookup_errno(&resolved, found.err()),
        };
        ctx.set_return(errno_ret(errno));
        return;
    }
    if let Some(Err(errno)) = resolved_dir.map(|dir| dir_enter_permission(&*dir, task)) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    // `set_fs_pwd(current->fs, &path)`: the cwd holds the mount it is on.
    let active = mount_active_at(task, &resolved);
    // Dual-write (Refs #3177): pin the resolved directory alongside the
    // string cwd. `resolved` is already symlink-expanded, so the dentry
    // walk names the same directory the string does; a racing rename or
    // unlink between validation and install leaves the pin untouched.
    let pin = resolve_dir_dentry_absolute(&resolved);
    set_fs_pwd(task, user_view_of_host(task, resolved), active, pin);
    ctx.set_return(SyscallReturn::ok(0));
}
