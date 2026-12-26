// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;
use narf_filesystem::{FileAttr, FsError};

// `file_getattr(2)` / `file_setattr(2)` — the syscall form of the
// `FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` ioctl pair, added because an ioctl
// needs an open descriptor and these take a path.

/// `FILE_ATTR_SIZE_VER0` — `sizeof(struct file_attr)`:
/// `{ __u64 fa_xflags; __u32 fa_extsize, fa_nextents, fa_projid, fa_cowextsize; }`.
const FILE_ATTR_SIZE_VER0: u64 = 24;

/// `FS_XFLAGS_MASK` (`include/linux/fileattr.h`) — every xflag this ABI
/// defines. Taken from the header rather than assembled by hand: it is the
/// union of five sub-masks, and `file_attr_to_fileattr` rejects anything
/// outside it with -EINVAL, so an over-wide value here would accept flags
/// Linux refuses.
const FS_XFLAGS_MASK: u64 = 0x8003_fffb;

/// `FS_XFLAG_RDONLY_MASK` — flags that are reported but never set
/// (`PREALLOC | HASATTR | VERITY`). `file_attr_to_fileattr` strips these
/// before handing the value on, so setting them is silently ignored rather
/// than refused.
const FS_XFLAG_RDONLY_MASK: u64 = 0x8002_0002;

/// `vfs_fileattr_get`, with a positive errno. `None` is `-ENOIOCTLCMD`: only
/// regular files and directories have attributes, and not on every filesystem.
fn vfs_fileattr_get(target: &XattrTarget, fsx: bool) -> Option<Result<FileAttr, i64>> {
    match target.fileattr_get(fsx) {
        Some(Err(FsError::Unsupported)) => None,
        Some(got) => Some(got.map_err(copy_fs_errno)),
        None => Some(Err(EINTR)),
    }
}

/// `if (error == -ENOIOCTLCMD || error == -ENOTTY) error = -EOPNOTSUPP;`
fn no_ioctl<T>(answer: Option<Result<T, i64>>) -> Result<T, i64> {
    match answer {
        None | Some(Err(ENOTTY)) => Err(EOPNOTSUPP),
        Some(answer) => answer,
    }
}

/// `vfs_fileattr_set`:
///
/// ```text
/// if (!inode->i_op->fileattr_set)              return -ENOIOCTLCMD;
/// if (!inode_owner_or_capable(idmap, inode))   return -EPERM;
/// inode_lock(inode);
/// err = vfs_fileattr_get(dentry, &old_ma);
/// /* and what `fa` leaves open, from it */
/// err = fileattr_set_prepare(inode, &old_ma, fa);
/// err = inode->i_op->fileattr_set(idmap, dentry, fa);
/// ```
///
/// The error is a positive errno, and `None` is `-ENOIOCTLCMD`.
///
/// `sb_flags` are the superblock's.
fn vfs_fileattr_set(
    target: &XattrTarget,
    ask: FileAttr,
    sb_flags: u64,
) -> Option<Result<(), i64>> {
    loop {
        let old = vfs_fileattr_get(target, true)?;
        let (uid, gid, _, is_dir) = target.meta();
        if !inode_owner_or_capable(current_task_id(), uid, gid) {
            return Some(Err(EPERM));
        }
        let attr = match old.and_then(|old| fileattr_set_prepare(is_dir, &old, ask)) {
            Ok(attr) => attr,
            Err(errno) => return Some(Err(errno)),
        };
        return Some(match target.fileattr_set(attr) {
            // `IS_SYNC(inode)` is asked before the change, so `chattr -S` too.
            Some(Ok(())) if attr.old_flags & narf_filesystem::FS_SYNC_FL != 0 => {
                target.sync_if_asked(narf_filesystem::sb_flags::SYNCHRONOUS)
            }
            Some(Ok(())) => target.sync_if_asked(sb_flags),
            // The flags are no longer the ones that were checked.
            Some(Err(FsError::TryAgain)) => continue,
            // A filesystem that cannot store them must not pretend that it
            // did: userspace would believe a file is immutable, and nothing
            // enforces it.
            Some(Err(FsError::Unsupported)) => return None,
            Some(Err(error)) => Err(copy_fs_errno(error)),
            None => Err(EINTR),
        });
    }
}

/// `fileattr_set_prepare`, once `fa` has got what it leaves open from `old`.
fn fileattr_set_prepare(is_dir: bool, old: &FileAttr, mut fa: FileAttr) -> Result<FileAttr, i64> {
    use narf_filesystem::fileattr::{
        FS_XFLAG_COMMON, FS_XFLAG_COWEXTSIZE, FS_XFLAG_EXTSIZE, FS_XFLAG_EXTSZINHERIT,
    };
    if fa.fsx {
        fa.flags |= old.flags & !narf_filesystem::FS_COMMON_FL;
    } else {
        fa.xflags |= old.xflags & !FS_XFLAG_COMMON;
        fa.extsize = old.extsize;
        fa.nextents = old.nextents;
        fa.projid = old.projid;
        fa.cowextsize = old.cowextsize;
    }
    fa.old_flags = old.flags;
    // "The IMMUTABLE and APPEND_ONLY flags can only be changed by the relevant
    // capability." It is the change that is privileged, not the value.
    if (fa.flags ^ old.flags) & narf_filesystem::FS_PRIVILEGED_FL != 0
        && !capable(CAP_LINUX_IMMUTABLE)
    {
        return Err(EPERM);
    }
    // "Project Quota ID state is only allowed to change from within the init
    // namespace."
    if in_initial_user_ns() {
        // "Caller is allowed to change the project ID. If it is being changed,
        // make sure that the new value is valid."
        if old.projid != fa.projid && fa.projid == u32::MAX {
            return Err(EINVAL);
        }
    } else if old.projid != fa.projid
        || (old.xflags ^ fa.xflags) & narf_filesystem::fileattr::FS_XFLAG_PROJINHERIT != 0
    {
        return Err(EINVAL);
    }
    // "Check extent size hints."
    if (fa.xflags & FS_XFLAG_EXTSIZE != 0 && is_dir)
        || (fa.xflags & FS_XFLAG_EXTSZINHERIT != 0 && !is_dir)
    {
        return Err(EINVAL);
    }
    // "Extent size hints of zero turn off the flags."
    if fa.extsize == 0 {
        fa.xflags &= !(FS_XFLAG_EXTSIZE | FS_XFLAG_EXTSZINHERIT);
    }
    if fa.cowextsize == 0 {
        fa.xflags &= !FS_XFLAG_COWEXTSIZE;
    }
    Ok(fa)
}

/// `current_user_ns() == &init_user_ns`.
fn in_initial_user_ns() -> bool {
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_user_ns(current_task_id()).is_initial()
    }
    #[cfg(not(feature = "container"))]
    {
        true
    }
}

const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
const FS_IOC_FSGETXATTR: u32 = 0x801c_581f;
const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;

/// Whether `cmd` is one that [`fileattr_ioctl`] answers.
pub(super) fn is_fileattr_ioctl(cmd: u32) -> bool {
    matches!(
        cmd,
        FS_IOC_GETFLAGS | FS_IOC_SETFLAGS | FS_IOC_FSGETXATTR | FS_IOC_FSSETXATTR
    )
}

/// `FS_IOC_GETFLAGS`, `FS_IOC_SETFLAGS`, `FS_IOC_FSGETXATTR` and
/// `FS_IOC_FSSETXATTR` on `ops`, which is open as `file`
/// (`fs/ioctl.c::do_vfs_ioctl`). `None` for an inode without attributes, whose
/// driver may know the command.
pub(super) fn fileattr_ioctl(
    ops: &Arc<dyn narf_filesystem::FileOps>,
    file: Option<&crate::fd::OpenFileDescription>,
    cmd: u32,
    arg: u64,
) -> Option<Result<(), i64>> {
    /// `struct fsxattr`.
    const FSXATTR_SIZE: usize = 28;
    let target = XattrTarget::of(ops.clone());
    let mut raw = [0u8; FSXATTR_SIZE];
    if matches!(cmd, FS_IOC_GETFLAGS | FS_IOC_FSGETXATTR) {
        let fsx = cmd == FS_IOC_FSGETXATTR;
        let len = match vfs_fileattr_get(&target, fsx)? {
            Ok(fa) if fsx => {
                for (at, word) in [
                    fa.xflags,
                    fa.extsize,
                    fa.nextents,
                    fa.projid,
                    fa.cowextsize,
                ]
                .into_iter()
                .enumerate()
                {
                    raw[at * 4..at * 4 + 4].copy_from_slice(&word.to_ne_bytes());
                }
                FSXATTR_SIZE
            }
            Ok(fa) => {
                raw[..4].copy_from_slice(&fa.flags.to_ne_bytes());
                4
            }
            Err(errno) => return Some(Err(errno)),
        };
        // SAFETY: the argument is a user pointer; copy_to_user range-validates
        // it and brackets the write.
        let put = unsafe { copy_to_user(arg, &raw[..len]) };
        return Some(put.map(|_| ()).map_err(|_| EFAULT));
    }
    let fsx = cmd == FS_IOC_FSSETXATTR;
    let len = if fsx { FSXATTR_SIZE } else { 4 };
    // SAFETY: as above, for the read.
    if unsafe { copy_from_user(&mut raw[..len], arg) }.is_err() {
        return Some(Err(EFAULT));
    }
    let word = |at: usize| u32::from_ne_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    let ask = if fsx {
        // `copy_fsxattr_from_user`.
        if u64::from(word(0)) & !FS_XFLAGS_MASK != 0 {
            return Some(Err(EOPNOTSUPP));
        }
        FileAttr {
            extsize: word(4),
            nextents: word(8),
            projid: word(12),
            cowextsize: word(16),
            ..FileAttr::from_xflags(word(0) & !(FS_XFLAG_RDONLY_MASK as u32))
        }
    } else {
        FileAttr::from_flags(word(0))
    };
    // `mnt_want_write_file`.
    if let Err(errno) = file.map_or(Ok(()), mnt_want_write_file) {
        return Some(Err(-errno));
    }
    let sb_flags = file.map_or(0, crate::fd::OpenFileDescription::sb_flags);
    let set = vfs_fileattr_set(&target, ask, sb_flags);
    if let (Some(Ok(())), Some(file)) = (&set, file) {
        crate::fsnotify::hooks::changed_name(file, crate::fsnotify::bits::ATTRIB);
    }
    set
}

/// Both syscalls open with this, BEFORE the `usize` checks:
///
/// ```text
/// if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0) return -EINVAL;
/// if (!(at_flags & AT_SYMLINK_NOFOLLOW)) lookup_flags |= LOOKUP_FOLLOW;
/// if (usize > PAGE_SIZE) return -E2BIG;
/// ```
///
/// so a bad `at_flags` with an oversized `usize` is EINVAL, not E2BIG
/// (probed on Linux 6.18).
fn file_attr_at_flags_ok(at_flags: u32) -> Result<(), i64> {
    const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    const AT_EMPTY_PATH: u32 = 0x1000;
    if at_flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(-EINVAL);
    }
    Ok(())
}

/// What leads to the mount that `mnt_want_write` asks about.
enum FileAttrPlace {
    Path(CheckedPath),
    Open(crate::fd::Description),
}

/// The `(dfd, filename, at_flags)` lookup these two share (the `at_flags`
/// check has already run).
///
/// ```text
/// CLASS(filename_maybe_null, name)(filename, at_flags);
/// if (!name && dfd >= 0) { CLASS(fd, f)(dfd); if (fd_empty(f)) return -EBADF;
///                          filepath = fd_file(f)->f_path; }
/// else                   { filename_lookup(dfd, name, lookup_flags, &filepath, NULL); }
/// ```
///
/// `CLASS(fd, ...)` is `fdget`, which does not hand out O_PATH files, and an
/// AT_FDCWD with an empty name reaches `filename_lookup`, whose empty walk is
/// the cwd (both probed on Linux 6.18). A directory is an inode with flags
/// too, but path resolution hands back `DirOps` for one, hence
/// [`XattrTarget`] rather than a bare `FileOps`.
///
/// Returns the target and how it was named.
fn file_attr_target(
    dfd: i64,
    path_ptr: u64,
    at_flags: u32,
) -> Result<(XattrTarget, FileAttrPlace), i64> {
    const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    const AT_EMPTY_PATH: u32 = 0x1000;
    const AT_FDCWD: i64 = -100;
    let follow = at_flags & AT_SYMLINK_NOFOLLOW == 0;
    let task = current_task_id();
    let dfd = dfd as i32 as i64;

    let raw = if path_ptr == 0 {
        if at_flags & AT_EMPTY_PATH == 0 {
            return Err(-EFAULT); // getname on a NULL pointer
        }
        alloc::string::String::new()
    } else {
        let raw = copy_user_cstr_checked(path_ptr, 4096).map_err(|e| -e)?;
        if raw.is_empty() && at_flags & AT_EMPTY_PATH == 0 {
            return Err(-ENOENT); // "" without AT_EMPTY_PATH
        }
        raw
    };
    let empty = raw.is_empty();
    let raw: &str = if empty {
        if dfd == AT_FDCWD {
            "."
        } else if dfd < 0 {
            return Err(-EBADF);
        } else {
            let (ops, file) = crate::fd::with_table(task, |t| {
                let ops = t.get(dfd as u32)?.ops.clone();
                let file = t.description(dfd as u32)?;
                (file.status_flags() & crate::fd::O_PATH == 0).then_some((ops, file))
            })
            .flatten()
            .ok_or(-EBADF)?;
            return Ok((XattrTarget::of(ops), FileAttrPlace::Open(file)));
        }
    } else {
        &raw
    };
    let walked = if empty {
        walk_path(task, raw, WalkStart::cwd(task))?
    } else {
        walk_path_at(task, dfd, raw)?
    };
    // The VFS-level symlink walk, as `open` runs it — only this can follow
    // an ABSOLUTE target out of the filesystem the link lives on, which the
    // in-filesystem resolver cannot.
    let resolved = if follow {
        walked.follow_to_open_file(false)?
    } else {
        walked
    };
    let target = resolve_file_absolute_ext(&resolved, resolved.follows(follow))
        .map(XattrTarget::File)
        .or_else(|| resolve_dir_absolute(&resolved).map(XattrTarget::Dir));
    match target {
        Some(target) => Ok((target, FileAttrPlace::Path(resolved))),
        // `filename_lookup`'s own errno: ENOENT, ENOTDIR, ELOOP, EACCES.
        None => Err(-path_lookup_errno(&resolved, None)),
    }
}

/// `usize` handling, shared by both. Note the ORDER — E2BIG before EINVAL,
/// so an oversized `usize` reports E2BIG even though it is also not a
/// version this kernel knows:
///
/// ```text
/// if (usize > PAGE_SIZE)             return -E2BIG;
/// if (usize < FILE_ATTR_SIZE_VER0)   return -EINVAL;
/// ```
fn file_attr_usize_ok(usize_bytes: u64) -> Result<(), i64> {
    if usize_bytes > 4096 {
        return Err(-E2BIG);
    }
    if usize_bytes < FILE_ATTR_SIZE_VER0 {
        return Err(-EINVAL);
    }
    Ok(())
}

/// `fs/file_attr.c::SYSCALL_DEFINE5(file_getattr)` — x86_64/arm64 468.
pub(crate) fn sys_file_getattr(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let (dfd, path_ptr, ufattr, usize_bytes, at_flags) =
        (a.arg0 as i64, a.arg1, a.arg2, a.arg3, a.arg4 as u32);

    if let Err(errno) =
        file_attr_at_flags_ok(at_flags).and_then(|()| file_attr_usize_ok(usize_bytes))
    {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    let target = match file_attr_target(dfd, path_ptr, at_flags) {
        Ok((target, _)) => target,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `if (!inode->i_op->fileattr_get) return -ENOIOCTLCMD;`, which these
    // syscalls report as -EOPNOTSUPP. Only regular files and directories carry
    // the operation; a symlink (reached with AT_SYMLINK_NOFOLLOW), a FIFO or a
    // device node does not (probed on Linux 6.18).
    let fa = match no_ioctl(vfs_fileattr_get(&target, true)) {
        Ok(fa) => fa,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `copy_struct_to_user` writes min(usize, sizeof) and ZERO-FILLS the
    // rest of a larger caller struct (`clear_user`), so a newer caller never
    // reads stale bytes as fields this kernel does not know.
    let mut fattr = alloc::vec![0u8; usize_bytes as usize];
    // `fileattr_to_file_attr`.
    fattr[0..8].copy_from_slice(&u64::from(fa.xflags).to_ne_bytes());
    for (at, word) in [
        (8, fa.extsize),
        (12, fa.nextents),
        (16, fa.projid),
        (20, fa.cowextsize),
    ] {
        fattr[at..at + 4].copy_from_slice(&word.to_ne_bytes());
    }
    // SAFETY: `ufattr` is the user `struct file_attr`; copy_to_user
    // range-validates it and brackets the write of `usize` bytes.
    if unsafe { copy_to_user(ufattr, &fattr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `fs/file_attr.c::SYSCALL_DEFINE5(file_setattr)` — x86_64/arm64 469.
///
/// The permission rules are `fileattr_set_prepare`'s and
/// `may_fileattr_set`'s, the same two the `FS_IOC_SETFLAGS` ioctl applies:
/// changing IMMUTABLE or APPEND needs CAP_LINUX_IMMUTABLE, and any change at
/// all needs ownership or CAP_FOWNER. Note the first is about the CHANGE and
/// not the value — a caller may rewrite the word as long as those two bits
/// keep the value they already had.
pub(crate) fn sys_file_setattr(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let (dfd, path_ptr, ufattr, usize_bytes, at_flags) =
        (a.arg0 as i64, a.arg1, a.arg2, a.arg3, a.arg4 as u32);

    if let Err(errno) =
        file_attr_at_flags_ok(at_flags).and_then(|()| file_attr_usize_ok(usize_bytes))
    {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // `copy_struct_from_user`: the struct is read BEFORE the path is
    // resolved, so a bad `ufattr` is -EFAULT even when the path is also bad.
    let mut fattr = [0u8; FILE_ATTR_SIZE_VER0 as usize];
    let n = core::cmp::min(usize_bytes as usize, fattr.len());
    // SAFETY: `ufattr` is the user `struct file_attr`; copy_from_user
    // range-validates it and brackets the read of `n` bytes.
    if unsafe { copy_from_user(&mut fattr[..n], ufattr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // Every byte past the struct this kernel knows must be zero, or -E2BIG —
    // so a caller setting a field this kernel would ignore is told.
    if usize_bytes > FILE_ATTR_SIZE_VER0 {
        let rest = (usize_bytes - FILE_ATTR_SIZE_VER0) as usize;
        // SAFETY: the tail lies inside the caller-declared struct.
        let tail = match unsafe { copy_from_user_vec(ufattr + FILE_ATTR_SIZE_VER0, rest) } {
            Ok(v) => v,
            Err(_) => {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
        };
        if tail.iter().any(|&b| b != 0) {
            ctx.set_return(errno_ret(E2BIG));
            return;
        }
    }
    let xflags = u64::from_ne_bytes(fattr[0..8].try_into().unwrap());
    // `if (fattr->fa_xflags & ~mask) return -EINVAL;`
    if xflags & !FS_XFLAGS_MASK != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `fileattr_fill_xflags(fa, fattr->fa_xflags & ~FS_XFLAG_RDONLY_MASK)` —
    // the read-only flags are STRIPPED rather than refused.
    let word = |at: usize| {
        u32::from_ne_bytes([fattr[at], fattr[at + 1], fattr[at + 2], fattr[at + 3]])
    };
    let ask = FileAttr {
        extsize: word(8),
        nextents: word(12),
        projid: word(16),
        cowextsize: word(20),
        ..FileAttr::from_xflags((xflags & !FS_XFLAG_RDONLY_MASK) as u32)
    };

    let (target, place) = match file_attr_target(dfd, path_ptr, at_flags) {
        Ok(found) => found,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // `mnt_want_write(filepath.mnt)` before `vfs_fileattr_set`: a read-only
    // mount is EROFS (probed on Linux 6.18).
    let writable = match &place {
        FileAttrPlace::Path(path) => mnt_want_write(path),
        FileAttrPlace::Open(file) => mnt_want_write_file(file),
    };
    if let Err(errno) = writable {
        ctx.set_return(SyscallReturn::ok(errno as u64));
        return;
    }
    // No `fileattr_set` op is -EOPNOTSUPP, ahead of the ownership test.
    let sb_flags = match &place {
        FileAttrPlace::Path(path) => sync_flags_at(path),
        FileAttrPlace::Open(file) => file.sb_flags(),
    };
    let set = no_ioctl(vfs_fileattr_set(&target, ask, sb_flags));
    if set.is_ok() {
        use crate::fsnotify::{bits, hooks};
        match &place {
            FileAttrPlace::Path(path) => hooks::changed(path, bits::ATTRIB),
            FileAttrPlace::Open(file) => hooks::changed_name(file, bits::ATTRIB),
        }
    }
    ctx.set_return(match set {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => errno_ret(errno),
    });
}
