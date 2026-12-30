// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

pub(crate) fn sys_rename(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let old_ptr = args.arg0;
    let new_ptr = args.arg1;
    // An unreadable user path pointer is EFAULT, not a bare -1 → EPERM.
    let old_path = match copy_user_cstr_checked(old_ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `do_renameat2` walks the OLD name (`filename_parentat`) before the new
    // name's `getname()` error is examined, and `getname()` rejects "" with
    // -ENOENT — so an empty old name outranks an unreadable new one.
    if old_path.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    let new_path = match copy_user_cstr_checked(new_ptr, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if new_path.is_empty() {
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    rename_at(ctx, (-100, &old_path), (-100, &new_path), 0);
}

/// Shared by `rename`, `renameat` and `renameat2` (which has validated `flags`
/// already): two names, each with its dirfd. As in `do_renameat2` the walk of the
/// old one is done, down to its parent, before that of the new one starts.
pub(crate) fn rename_at(
    ctx: &mut dyn TrapContext,
    (old_dirfd, old_raw): (i64, &str),
    (new_dirfd, new_raw): (i64, &str),
    flags: u32,
) {
    let task = current_task_id();
    let old_last = LastComponent::of(old_raw);
    let new_last = LastComponent::of(new_raw);
    let walked = walk_path_at(task, old_dirfd, old_raw).and_then(|old_path| {
        parentat_dir(&old_path, old_last)?;
        let new_path = walk_path_at(task, new_dirfd, new_raw)?;
        Ok((old_path, new_path))
    });
    let (old_path, new_path) = match walked {
        Ok(paths) => paths,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    let ret = rename_impl(&old_path, &new_path, old_last, new_last, flags);
    ctx.set_return(SyscallReturn::ok(ret as u64));
}

/// The flags of renameat2(2) (include/uapi/linux/fs.h).
const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const RENAME_WHITEOUT: u32 = 4;

/// `fs/namei.c::do_renameat2` + `vfs_rename`, in their order. Returns 0 or a
/// negative errno.
///
/// Every step used to be decided by whichever backend call happened to fail
/// first, and the cross-directory path skipped the read-only and permission
/// checks entirely. The order that matters, all from `do_renameat2`:
///
/// ```text
/// filename_parentat(old), filename_parentat(new)  /* walk errors      */
/// if (old_path.mnt != new_path.mnt)     -EXDEV
/// if (old_type != LAST_NORM)            -EBUSY
/// if (new_type != LAST_NORM)            NOREPLACE ? -EEXIST : -EBUSY
/// mnt_want_write                        -EROFS
/// old dentry negative                   -ENOENT
/// NOREPLACE && new positive             -EEXIST
/// EXCHANGE && new negative              -ENOENT
/// !d_is_dir(old) && a trailing slash    -ENOTDIR
/// old is an ancestor of new             -EINVAL
/// new is an ancestor of old             EXCHANGE ? -EINVAL : -ENOTEMPTY
/// vfs_rename: source == target → 0; may_delete / may_create (EACCES,
///   sticky EPERM, immutable EPERM, then ENOTDIR / EISDIR); mountpoint EBUSY
/// ```
/// One side of a rename, resolved ONCE: the parent directory handle, the
/// leaf name under it, and the child entry probed through that parent.
///
/// `rename_impl` used to answer every question about a path with a fresh
/// full-path resolution — `parentat_dir`, `namespace_node_kind`,
/// `entry_owner`, `path_inode_flags` and the backend rename each walked
/// the same components again, 12+ walks per rename, leaving the actual
/// `DirOps::rename` under 10% of the syscall's cycles. The probe keeps
/// `do_renameat2`'s check ORDER (documented above `rename_impl`) while
/// sourcing kind/owner/flags and the backend call from one resolution.
pub(super) struct RenameSide {
    pub(super) parent: TcbArc<dyn narf_filesystem::DirOps>,
    pub(super) leaf: alloc::string::String,
    /// File-shaped child (regular file, symlink, device node, or a
    /// synthetic FS's directory-typed marker), when the leaf has one.
    node: Option<TcbArc<dyn narf_filesystem::FileOps>>,
    /// Directory-shaped child.
    subdir: Option<TcbArc<dyn narf_filesystem::DirOps>>,
    /// Why the lookup of the leaf failed, when that does not say it is free.
    failed: Option<narf_filesystem::FsError>,
}

impl RenameSide {
    pub(super) fn exists(&self) -> bool {
        self.node.is_some() || self.subdir.is_some()
    }
    fn is_dir(&self) -> bool {
        self.subdir.is_some()
            || self
                .node
                .as_ref()
                .is_some_and(|n| n.stat().mode.file_type == narf_filesystem::FileType::Dir)
    }
    /// This side for Landlock; `path` is what it was probed at.
    pub(super) fn name<'a>(&'a self, path: &'a str) -> crate::landlock::Name<'a> {
        use crate::landlock::Found;
        let dir = self.subdir.as_ref().map(|dir| Found::Dir(&**dir));
        crate::landlock::Name {
            path,
            parent: &*self.parent,
            found: dir.or_else(|| self.node.as_ref().map(|node| Found::File(&**node))),
        }
    }
    /// `entry_owner`'s answer from the already-probed child: file-shaped
    /// owners first, then the directory's.
    fn owner(&self) -> Option<(u32, u32)> {
        if let Some(node) = &self.node {
            return Some(node.owners());
        }
        self.subdir.as_ref().map(|d| d.dir_owners())
    }
}

/// Probe `path`'s parent and leaf in a single resolution. `None` means the
/// parent walk failed (missing component or a non-directory on the way);
/// the caller classifies that with `path_lookup_errno` exactly as
/// `parentat_dir` did.
pub(super) fn probe_rename_side(path: &str) -> Option<RenameSide> {
    current_resolve_parent_absolute(path, |_fs, parent, leaf| {
        // Sync lookup first (memfs and the synthetic FSes answer it);
        // the async form covers block-backed filesystems whose sync
        // lookup is stubbed. Mirrors `entry_owner`'s probe order.
        let mut failed = None;
        // `may_lookup`: a parent that may not be searched is asked nothing.
        if !parent.admits_caller() {
            return RenameSide {
                leaf: alloc::string::String::from(leaf),
                parent,
                node: None,
                subdir: None,
                failed: Some(narf_filesystem::FsError::PermissionDenied),
            };
        }
        let node = parent
            .lookup(leaf)
            .or_else(|| probed(poll_blocking(parent.lookup_async(leaf)), &mut failed));
        let node_is_dir_marker = node
            .as_ref()
            .is_some_and(|n| n.stat().mode.file_type == narf_filesystem::FileType::Dir);
        let subdir = if node.is_none() || node_is_dir_marker {
            parent
                .lookup_dir(leaf)
                .or_else(|| probed(poll_blocking(parent.lookup_dir_async(leaf)), &mut failed))
        } else {
            None
        };
        RenameSide {
            leaf: alloc::string::String::from(leaf),
            parent,
            node,
            subdir,
            failed,
        }
    })
}

/// What a lookup found; an error that says nothing about the name goes to
/// `failed`.
fn probed<T>(
    result: Option<Result<T, narf_filesystem::FsError>>,
    failed: &mut Option<narf_filesystem::FsError>,
) -> Option<T> {
    match result? {
        Ok(found) => Some(found),
        Err(error) => {
            if error.stops_lookup() {
                *failed = Some(error);
            }
            None
        }
    }
}

/// `filename_parentat` for one rename side: the parent directory's PATH
/// (lexical for a LAST_NORM leaf, the path itself for `.`/`..`) plus the
/// probe when the leaf is LAST_NORM. A failed parent walk is classified
/// through `path_lookup_errno`, matching `parentat_dir`.
fn rename_walk_parent(
    path: &str,
    last: LastComponent,
) -> Result<(alloc::string::String, Option<RenameSide>), i64> {
    match last {
        LastComponent::Root => Ok((alloc::string::String::from("/"), None)),
        LastComponent::Dot | LastComponent::DotDot => {
            // The walk goes THROUGH the named directory, so the path
            // itself must resolve as one (its leaf is rejected with
            // EBUSY right after the EXDEV check, so no probe is needed).
            let found = stat_ino_path_dir_aware(path);
            if found
                .as_ref()
                .is_ok_and(|(st, ..)| st.mode.file_type == narf_filesystem::FileType::Dir)
            {
                Ok((alloc::string::String::from(path), None))
            } else {
                Err(-path_lookup_errno(&alloc::format!("{path}/."), found.err()))
            }
        }
        _ => {
            let dir = parent_of_abs(path);
            match probe_rename_side(path) {
                Some(side) if !side.parent.admits_caller() => Err(-EACCES),
                Some(side) => Ok((alloc::string::String::from(dir), Some(side))),
                None => Err(-path_lookup_errno(&alloc::format!("{dir}/."), None)),
            }
        }
    }
}

/// `namespace_node_kind` from the probe: `Some(is_dir)` for an existing
/// leaf. A leaf that the parent does not list can still exist as a MOUNT
/// ROOT (the mount table, not the parent directory, makes it a directory)
/// — the one case the per-parent probe cannot see.
fn rename_side_kind(path: &str, side: &RenameSide) -> Option<bool> {
    if side.exists() {
        return Some(side.is_dir());
    }
    if current_path_is_mount_root(path) {
        return Some(true);
    }
    None
}

/// Whether both names, which are on one mount, are of the same inode.
fn are_one_file(one: &RenameSide, other: &RenameSide) -> bool {
    let (Some(one), Some(other)) = (&one.node, &other.node) else {
        return false;
    };
    let inode = one.inode_key();
    inode.ino != 0 && inode == other.inode_key()
}

/// `path_inode_flags` from the probe. A symlink is asked through the
/// file-shaped resolver, which finds the link itself for a path whose walk is
/// checked; anything else answers from the probed node directly.
fn rename_side_inode_flags(path: &str, side: &RenameSide) -> u32 {
    match &side.node {
        Some(node) if node.stat().mode.file_type != narf_filesystem::FileType::Symlink => {
            may_delete_flags(node.as_ref())
        }
        Some(_) => path_inode_flags(path),
        None => (side.subdir.as_ref()).map_or(0, |dir| dir.dir_inode_flags()),
    }
}

fn rename_impl(
    old_path: &str,
    new_path: &str,
    old_last: LastComponent,
    new_last: LastComponent,
    flags: u32,
) -> i64 {
    let exchange = flags & RENAME_EXCHANGE != 0;
    let noreplace = flags & RENAME_NOREPLACE != 0;
    let (old_dir, old_probe) = match rename_walk_parent(old_path, old_last) {
        Ok(walked) => walked,
        Err(errno) => return errno,
    };
    let (new_dir, new_probe) = match rename_walk_parent(new_path, new_last) {
        Ok(walked) => walked,
        Err(errno) => return errno,
    };
    // The directory that a name is in is on the mount its walk ended on.
    let mount_of = |path: &str, last: LastComponent, dir: &str| {
        if last.is_norm() {
            current_parent_mount_id_at(path)
        } else {
            current_mount_id_at(dir)
        }
    };
    if mount_of(old_path, old_last, &old_dir) != mount_of(new_path, new_last, &new_dir) {
        return -EXDEV;
    }
    // `.`, `..` or `/` as either last component. Lexical normalisation used
    // to turn `rename("d/.", "x")` into `rename("d", "x")` and move `d`.
    if !old_last.is_norm() {
        return -EBUSY;
    }
    if !new_last.is_norm() {
        return if noreplace { -EEXIST } else { -EBUSY };
    }
    // Both lasts are LAST_NORM from here, so both sides carry a probe.
    let Some(old_side) = old_probe else {
        return -ENOENT;
    };
    let Some(new_side) = new_probe else {
        return -ENOENT;
    };
    // A rename writes BOTH directories; they share a mount (checked above).
    if let Err(errno) = mnt_want_write(old_path).and_then(|()| mnt_want_write(new_path)) {
        return errno;
    }
    // `do_renameat2`: `lookup_one_qstr_excl`'s ERR_PTR, for the old name and,
    // where there is one, the new.
    let failure = |side: &RenameSide| {
        (side.failed.filter(|_| !side.exists())).map(|error| rename_errno(error) as i64)
    };
    if let Some(errno) = failure(&old_side) {
        return errno;
    }
    let Some(old_is_dir) = rename_side_kind(old_path, &old_side) else {
        return -ENOENT;
    };
    if let Some(errno) = failure(&new_side) {
        return errno;
    }
    let new_kind = rename_side_kind(new_path, &new_side);
    if noreplace && new_kind.is_some() {
        return -EEXIST;
    }
    if exchange && new_kind.is_none() {
        return -ENOENT;
    }
    // A trailing slash demands a directory. `rename("f", "x/")` used to
    // create `x`, and `rename("f/", "x")` to move the file.
    if !old_is_dir
        && (old_last == LastComponent::NormSlash
            || (!exchange && new_last == LastComponent::NormSlash))
    {
        return -ENOTDIR;
    }
    if exchange && new_kind == Some(false) && new_last == LastComponent::NormSlash {
        return -ENOTDIR;
    }
    // `lock_rename`'s trap: moving a directory under itself is EINVAL, and
    // a destination that is an ancestor of the source is (necessarily) a
    // non-empty directory. Nothing checked either for a cross-directory
    // move, which went straight to the backend.
    if old_is_dir && path_is_strictly_under(new_path, old_path) {
        return -EINVAL;
    }
    if new_kind == Some(true) && path_is_strictly_under(old_path, new_path) {
        return if exchange { -EINVAL } else { -ENOTEMPTY };
    }
    let task = current_task_id();
    // `security_path_rename`, before `vfs_rename`.
    let whiteout = flags & RENAME_WHITEOUT != 0;
    let action = if exchange {
        crate::landlock::Refer::Exchange
    } else if whiteout {
        crate::landlock::Refer::Whiteout
    } else {
        crate::landlock::Refer::Rename
    };
    let (old_name, new_name) = (old_side.name(old_path), new_side.name(new_path));
    if let Err(errno) = crate::landlock::path_refer(task, old_name, new_name, action) {
        return -errno;
    }
    if old_path == new_path || are_one_file(&old_side, &new_side) {
        // `vfs_rename`: `if (source == target) return 0;`
        return 0;
    }
    // `vfs_rename` -> `may_delete(old_dir, old)`, then `may_delete(new_dir,
    // new)` for a destination that exists or `may_create(new_dir)` for one
    // that does not: write+exec on each directory, plus the sticky rule for
    // each victim — moving ANOTHER user's file out of /tmp is exactly what
    // S_ISVTX forbids.
    // An immutable or append-only victim is -EPERM: renaming it away is a
    // removal.
    for (side, path, must_exist) in [
        (&old_side, old_path, true),
        (&new_side, new_path, new_kind.is_some()),
    ] {
        let verdict = match side.owner() {
            Some((uid, gid)) => {
                let victim = (uid, gid, rename_side_inode_flags(path, side));
                may_delete_in(&*side.parent, victim, task)
            }
            None if must_exist => Ok(()),
            None => may_create_in(&*side.parent, task),
        };
        if let Err(errno) = verdict {
            return errno;
        }
    }
    // `may_delete_dentry` on the destination, with the SOURCE's type:
    // a directory may only replace a directory, and a non-directory only a
    // non-directory. RENAME_EXCHANGE checks each side against its own type,
    // so it has nothing to refuse here.
    if !exchange {
        match new_kind {
            Some(false) if old_is_dir => return -ENOTDIR,
            Some(true) if !old_is_dir => return -EISDIR,
            _ => {}
        }
    }
    // "If we are going to change the parent - check write permissions, we'll
    // need to flip '..'."
    if parent_of_abs(old_path) != parent_of_abs(new_path) {
        let moves = [
            (&old_side, true),
            (&new_side, exchange && new_kind == Some(true)),
        ];
        for dir in moves
            .into_iter()
            .filter(|(side, moves)| *moves && side.is_dir())
            .filter_map(|(side, _)| side.subdir.as_ref())
        {
            let write = narf_filesystem::AccessRequest {
                read: false,
                write: true,
                exec: false,
            };
            if let Err(error) = dir_permitted(&**dir, task, write, PtraceCreds::Fs) {
                return -copy_fs_errno(error);
            }
        }
    }
    // `vfs_rename`: `if (is_local_mountpoint(old_dentry) ||
    // is_local_mountpoint(new_dentry)) goto out (-EBUSY)`.
    if current_path_is_mount_root(old_path) || current_path_is_mount_root(new_path) {
        return -EBUSY;
    }
    // LINUX-GAP: there, what is mounted below a directory goes along with it.
    // Here a mount keeps its path, so a directory with something locked in
    // place below it keeps its name.
    if current_locks_below(old_path) || current_locks_below(new_path) {
        return -EBUSY;
    }

    // What `fsnotify_move` says of the one name becoming the other, if anybody
    // wants to know.
    let watched = |from: &RenameSide, to: &RenameSide, replaces: bool| {
        crate::fsnotify::hooks::renaming(
            old_path,
            (&*from.parent, &from.leaf),
            (&*to.parent, &to.leaf),
            replaces,
        )
    };
    if exchange {
        let there = watched(&old_side, &new_side, false);
        let back = watched(&new_side, &old_side, false);
        // The parents are already in hand (same-mount was established by
        // the EXDEV check above).
        let outcome = poll_blocking(old_side.parent.rename_to(
            &old_side.leaf,
            &*new_side.parent,
            &new_side.leaf,
            RENAME_EXCHANGE,
        ));
        return match outcome {
            Some(Ok(())) => {
                // `IS_DIRSYNC(dir)`: both directories commit before
                // returning (they share a mount, checked above).
                if let Err(error) = dirsync_parent(old_path, &*old_side.parent)
                    .and_then(|()| dirsync_parent(new_path, &*new_side.parent))
                {
                    return rename_errno(error) as i64;
                }
                // `d_exchange`: open files under either name follow it.
                crate::fd::names::exchanged(
                    (&open_file_name(old_path), &old_side.parent),
                    (&open_file_name(new_path), &new_side.parent),
                );
                for renaming in [there, back].into_iter().flatten() {
                    renaming.done();
                }
                0
            }
            // A filesystem that cannot exchange answers EINVAL, as Linux's
            // `vfs_rename` does for a flag the backend does not implement.
            Some(Err(narf_filesystem::FsError::Unsupported)) | None => -EINVAL,
            Some(Err(e)) => rename_errno(e) as i64,
        };
    }

    let renaming = watched(&old_side, &new_side, new_kind.is_some());
    if whiteout {
        let ret = whiteout_rename(old_path, &old_side, new_path, &new_side, noreplace);
        if ret == 0 {
            crate::fd::names::renamed(
                &open_file_name(old_path),
                &open_file_name(new_path),
                old_is_dir,
                &new_side.parent,
            );
            if let Some(renaming) = renaming {
                renaming.done();
            }
        }
        return ret;
    }
    // Both paths must split into the same parent directory for
    // `DirOps::rename`; a differing parent goes through `cross_dir_rename`.
    // RENAME_NOREPLACE was checked above with nothing locked, so a name
    // created since would be replaced: the flag goes to the backend, which
    // decides it again under its own lock (`do_renameat2` checks the new
    // dentry with both parents locked). A backend without flags keeps the
    // unlocked answer.
    if parent_of_abs(old_path) != parent_of_abs(new_path) {
        // Different parent directories. That is only EXDEV when the two
        // parents are on different MOUNTS — within one filesystem Linux
        // moves the name, and real software depends on it: Qt's
        // QSaveFile (so every KDE/KConfig/KSycoca write) stages into a
        // temp file and renames it onto the target, and when the staging
        // file lands in a different directory a blanket EXDEV surfaces to
        // the user as "Invalid cross-device link" / "Disk full?" and the
        // config or cache is never written.
        let ret = cross_dir_rename(old_path, &old_side, new_path, &new_side, noreplace);
        if ret == 0 {
            crate::fd::names::renamed(
                &open_file_name(old_path),
                &open_file_name(new_path),
                old_is_dir,
                &new_side.parent,
            );
            if let Some(renaming) = renaming {
                renaming.done();
            }
        }
        return ret;
    }
    let plain = || poll_blocking(old_side.parent.rename(&old_side.leaf, &new_side.leaf));
    let outcome = if noreplace {
        match poll_blocking(old_side.parent.rename_to(
            &old_side.leaf,
            &*new_side.parent,
            &new_side.leaf,
            RENAME_NOREPLACE,
        )) {
            Some(Err(narf_filesystem::FsError::Unsupported)) => plain(),
            outcome => outcome,
        }
    } else {
        plain()
    };
    match outcome {
        Some(Ok(())) => {
            // `IS_DIRSYNC(dir)`: the move commits before returning.
            if let Err(error) = dirsync_parent(old_path, &*old_side.parent) {
                return rename_errno(error) as i64;
            }
            // `d_move`: the files open at the old name, and below it when a
            // directory moved, now read the new one; a file the rename
            // replaced reads `(deleted)`.
            crate::fd::names::renamed(
                &open_file_name(old_path),
                &open_file_name(new_path),
                old_is_dir,
                &new_side.parent,
            );
            if let Some(renaming) = renaming {
                renaming.done();
            }
            0
        }
        // Report the filesystem's ACTUAL error. systemd's
        // `rename_noreplace()` retries via a link/unlink dance only on
        // EINVAL/ENOSYS/ENOTTY, and Linux answers EINVAL for a FLAG the
        // backend cannot perform — so a flagged rename a backend does not
        // implement is EINVAL, while a flagless one is `vfs_rename`'s
        // `if (!old_dir->i_op->rename) return -EPERM;`.
        Some(Err(narf_filesystem::FsError::Unsupported)) if flags != 0 => -EINVAL,
        // The backend's RENAME_NOREPLACE refusal: memfs, overlayfs and FUSE
        // report it as `Busy`, the disk filesystems as `AlreadyExists`.
        Some(Err(narf_filesystem::FsError::Busy | narf_filesystem::FsError::AlreadyExists))
            if noreplace =>
        {
            -EEXIST
        }
        Some(Err(e)) => rename_errno(e) as i64,
        // The backend never completed the future — treat as the source
        // having vanished, as the old parent-re-resolution path did.
        None => -ENOENT,
    }
}

/// `->rename` with `RENAME_WHITEOUT`. The whiteout is born as a file that the
/// caller makes in the old directory is (`inode_init_owner`, `posix_acl_create`),
/// with mode 0. Returns 0 or a negative errno.
#[inline(never)]
fn whiteout_rename(
    old_path: &str,
    old: &RenameSide,
    new_path: &str,
    new: &RenameSide,
    noreplace: bool,
) -> i64 {
    use narf_filesystem::{FileType, FsError};
    let born = inherit_acls_from_parent(&*old.parent, 0, false);
    let renamed = poll_blocking(old.parent.rename_whiteout(
        &old.leaf,
        &*new.parent,
        &new.leaf,
        noreplace,
        (born.uid, born.gid),
    ));
    match renamed {
        Some(Ok(())) => {}
        Some(Err(FsError::Unsupported)) => return -EINVAL,
        Some(Err(FsError::Busy | FsError::AlreadyExists)) if noreplace => return -EEXIST,
        Some(Err(error)) => return rename_errno(error) as i64,
        // The task was killed.
        None => return -EINTR,
    }
    // The access ACL that a default one gives the whiteout. Its mode lets
    // nobody in, with the ACL or without: the rename stands if it fails. A
    // server has seen to its own whiteout.
    if born.access.is_some()
        && !matches!(old.parent.mode_check(), narf_filesystem::ModeCheck::Server)
    {
        if let Some(Ok(node)) = poll_blocking(old.parent.lookup_async(&old.leaf)) {
            let mode = node.stat().mode;
            if mode.file_type == FileType::Special && mode.perms == 0 && node.rdev() == 0 {
                let _ = init_access_acl(&*node, &born);
            }
        }
    }
    // `IS_DIRSYNC(dir)`: both directories commit before returning.
    let synced = dirsync_parent(old_path, &*old.parent)
        .and_then(|()| dirsync_parent(new_path, &*new.parent));
    match synced {
        Ok(()) => 0,
        Err(error) => rename_errno(error) as i64,
    }
}
