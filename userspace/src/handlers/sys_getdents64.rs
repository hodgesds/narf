// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;


#[inline]
fn fail(errno: i64) -> SyscallReturn {
    SyscallReturn::ok((-errno) as u64)
}

#[inline]
fn dirent_type(ftype: narf_filesystem::FileType) -> u8 {
    match ftype {
        narf_filesystem::FileType::File => 8,
        narf_filesystem::FileType::Dir => 4,
        narf_filesystem::FileType::Symlink => 10,
        narf_filesystem::FileType::Special => 2,
        narf_filesystem::FileType::Block => 6,
        narf_filesystem::FileType::Socket => 12,
        narf_filesystem::FileType::Fifo => 1,
    }
}

/// One `->iterate_shared` batch of `dir`, open with per-open state
/// `stream`, from directory position `pos`.
fn readdir_batch(
    dir: &alloc::sync::Arc<dyn narf_filesystem::DirOps>,
    stream: &narf_filesystem::DirStream,
    pos: u64,
    max: usize,
) -> Result<alloc::vec::Vec<narf_filesystem::ReaddirEntry>, i64> {
    // `iterate_dir` takes the directory with `down_read_killable`.
    match crate::killable_wait::readdir(dir, stream, pos, max) {
        Ok(Some(Ok(entries))) => Ok(entries),
        Ok(Some(Err(error))) => Err(copy_fs_errno(error)),
        Ok(None) => Err(EIO),
        Err(crate::killable_wait::Killed) => Err(EINTR),
    }
}

/// Child mounts of a directory are listed after its own entries, at
/// positions `DIR_POS_MOUNTS + n` for the `n`-th mount the filesystem does
/// not itself list (`n < MOUNT_POS_SPAN`).
///
/// A mount point is a directory entry the way Linux's dentries make it one,
/// so `ls /` shows `proc`, `sys`, `dev`, … even over a root filesystem that
/// has no such directories (the initramfs, a kernel-test root). A mount
/// whose name the filesystem lists covers that entry: the entry keeps its
/// filesystem position and takes the mount's type, and the mount is not
/// listed again. A filesystem's own positions stay below this range (its
/// end-of-directory values — btrfs `INT_MAX`, tmpfs `S32_MAX` — included);
/// once it reports the end, the listing continues here.
const MOUNT_POS_SPAN: u64 = 1 << 16;
const DIR_POS_MOUNTS: u64 = narf_filesystem::DIR_POS_MAX - MOUNT_POS_SPAN;

/// Whether `dir` itself holds an entry called `name`.
fn fs_lists(dir: &alloc::sync::Arc<dyn narf_filesystem::DirOps>, name: &str) -> bool {
    matches!(poll_blocking(dir.lookup_dir_async(name)), Some(Ok(_)))
        || matches!(poll_blocking(dir.lookup_async(name)), Some(Ok(_)))
}

/// Up to `max` child-mount entries of `dir` (opened on `path`), the `n`-th
/// one the filesystem does not list being at `DIR_POS_MOUNTS + n`, starting
/// with the one at `pos`.
fn mount_entries(
    dir: &alloc::sync::Arc<dyn narf_filesystem::DirOps>,
    mounts: &[(alloc::string::String, narf_filesystem::FileType)],
    pos: u64,
    max: usize,
) -> alloc::vec::Vec<narf_filesystem::ReaddirEntry> {
    let skip = pos.saturating_sub(DIR_POS_MOUNTS);
    mounts
        .iter()
        .filter(|(name, _)| !fs_lists(dir, name))
        .zip(DIR_POS_MOUNTS + 1..DIR_POS_MOUNTS + MOUNT_POS_SPAN)
        .skip(usize::try_from(skip).unwrap_or(usize::MAX))
        .take(max)
        .map(|((name, file_type), next)| narf_filesystem::ReaddirEntry {
            name: name.clone(),
            file_type: *file_type,
            next,
        })
        .collect()
}

/// Room in a filesystem batch for a `.` and `..` it lists itself (ext2, a
/// FAT subdirectory), which are passed over below, so they never stand in
/// for an entry that would fit.
const DOT_ENTRIES: usize = 2;

/// `d_ino` of `.` and `..` for the directory open as `ops`, opened on the
/// host path `path` (`None` for a directory reached without one).
///
/// `dir_emit_dots` reports `file_inode(file)->i_ino` for `.` and
/// `parent_ino(dentry)` — the inode of `d_parent` — for `..`. A filesystem
/// root's dentry is its own parent, so at a mount of a filesystem's root `..`
/// is the directory itself; at a bind of a subdirectory it is the directory
/// above that in the filesystem (`FsInstance::root_parent_ino`); anywhere
/// else it is the directory above it, which is in the same filesystem. Filesystems whose on-disk format holds the two
/// entries (ext2, a FAT subdirectory) report the same numbers. A directory
/// with no inode number of its own keeps the position placeholder the other
/// records use, so `d_ino` is never the 0 glibc's readdir skips.
fn dot_inos(
    ops: &alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    path: Option<&str>,
) -> (u64, u64) {
    let own = match ops.ino() {
        0 => 1,
        ino => ino,
    };
    let parent = path.and_then(|path| {
        let mount_root = current_covering_mount_info(path).is_some_and(|(mount, _)| mount == path);
        if path == "/" || mount_root {
            // A mount root's parent is inside its filesystem: none for the
            // filesystem's own root, the bound directory's parent for a bind.
            let fs = current_fs_arc_at(path)?;
            return poll_blocking(fs.root_parent_ino()).and_then(Result::ok);
        }
        let parent = match path.trim_end_matches('/').rsplit_once('/') {
            Some(("", _)) => "/",
            Some((parent, _)) => parent,
            None => return None,
        };
        stat_ino_path_dir_aware(parent).ok().map(|stat| stat.1)
    });
    (own, parent.filter(|ino| *ino != 0).unwrap_or(own))
}

/// Shared native implementation for x86_64 getdents and both architectures'
/// getdents64. Linux resolves the fd before touching the output buffer, faults
/// only when an entry is actually emitted, returns EINVAL when the first
/// pending record cannot fit, and preserves partial progress after a later
/// copy fault.
///
/// Every directory starts with `.` and `..` at positions 0 and 1, as
/// `dir_emit_dots` emits them for dcache_readdir, btrfs, procfs, kernfs and
/// the FAT root, and as ext2 and FAT subdirectories hold them on disk. They
/// are produced here, once for every filesystem; the filesystem's entries
/// follow from position 2 (`DIR_POS_FIRST`), and any `.` or `..` a
/// filesystem lists itself is passed over so it is never reported twice.
///
/// The file position is the directory position Linux keeps in `f_pos`:
/// `->iterate_shared` (`DirOps::readdir_stream_async`, with the description's
/// `DirStream` as `private_data`) is called at it, every record
/// reports the position that resumes after it as `d_off`, and the position
/// after the last record copied is stored back. Positions are the
/// filesystem's own cookies (btrfs `DIR_INDEX` offsets, tmpfs offsets, ext2
/// and FAT byte offsets), so entries unlinked between two calls do not shift
/// the ones not yet returned, and `lseek` to any `d_off` (`seekdir`) resumes
/// right after the entry that reported it.
pub(super) fn sys_getdents_common(ctx: &mut dyn TrapContext, legacy: bool) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let out_ptr = args.arg1;
    // Linux declares count as unsigned int even on 64-bit targets.
    let out_len = args.arg2 as u32 as usize;
    let task = current_task_id();

    // `CLASS(fd_pos, f)(fd)` is `fdget`, which masks out FMODE_PATH: an
    // O_PATH descriptor is "not open" here and is -EBADF, even on a
    // directory (6.18: getdents64 on `open(dir, O_PATH)` → EBADF). NARF
    // wraps an O_PATH directory in `DirFdFile` for *at anchoring, so the
    // status flag has to be consulted explicitly or it enumerated.
    let entry = fd::with_table(task, |table| {
        let entry = table.get(fd)?;
        if table
            .status_flags(fd)
            .is_some_and(|status| status & crate::fd::O_PATH != 0)
        {
            return None;
        }
        let description = table.description(fd)?;
        let name = description.name();
        Some((entry.ops.clone(), description, name))
    })
    .flatten();
    let Some((ops, description, name)) = entry else {
        ctx.set_return(fail(EBADF));
        return;
    };
    let removed = name.as_ref().is_some_and(|name| name.deleted);
    let name = name.filter(|_| !removed);
    let Some(dir) = ops.as_dir() else {
        ctx.set_return(fail(ENOTDIR));
        return;
    };
    // `fdget_pos`: a directory's position is read, used and stored under
    // `f_pos_lock`, so two threads reading one descriptor each get the
    // entries after the other's, never the same ones twice.
    let _position_guard = if description.locks_position(ops.as_ref()) {
        match poll_blocking(description.position_lock.lock()) {
            Some(guard) => Some(guard),
            None => {
                ctx.set_return(fail(EIO));
                return;
            }
        }
    } else {
        None
    };
    // `iterate_dir`.
    if let Err(errno) = crate::fsnotify::hooks::may_transfer(&description, true, None, 0) {
        ctx.set_return(fail(errno));
        return;
    }
    let offset = description.offset();
    // The position after the last record consumed — copied out, or a
    // filesystem-listed dot passed over.
    let mut cursor = offset;

    // One look-ahead entry distinguishes EOF from a first record that cannot
    // fit. The cap bounds kernel allocation for arbitrarily large user buffers.
    const BATCH_ENTRY_CAP: usize = 4096;
    const MINIMUM_RECORD: usize = 24;
    let batch_max = (out_len / MINIMUM_RECORD)
        .saturating_add(1)
        .clamp(1, BATCH_ENTRY_CAP);
    let path = name.as_ref().map(|name| &*name.path);

    // `dir_emit_dots`.
    let mut pending: alloc::vec::Vec<(narf_filesystem::ReaddirEntry, bool)> =
        alloc::vec::Vec::new();
    if pending.try_reserve(batch_max).is_err() {
        ctx.set_return(fail(ENOMEM));
        return;
    }
    let dot = |name: &str, next: u64| narf_filesystem::ReaddirEntry {
        name: alloc::string::String::from(name),
        file_type: narf_filesystem::FileType::Dir,
        next,
    };
    if offset == narf_filesystem::DIR_POS_DOT {
        pending.push((dot(".", narf_filesystem::DIR_POS_DOTDOT), true));
    }
    if offset <= narf_filesystem::DIR_POS_DOTDOT {
        pending.push((dot("..", narf_filesystem::DIR_POS_FIRST), true));
    }
    let (dot_ino, dotdot_ino) = if pending.is_empty() {
        (0, 0)
    } else {
        dot_inos(&ops, path)
    };

    // The filesystem's own entries, then the child mounts it does not list.
    let mounts = path.map(current_child_mounts).unwrap_or_default();
    let mut mount_pos = (offset >= DIR_POS_MOUNTS && !mounts.is_empty()).then_some(offset);
    if mount_pos.is_none() && offset < narf_filesystem::DIR_POS_MAX {
        let fs_batch = batch_max.saturating_add(DOT_ENTRIES);
        let fs_pos = offset.max(narf_filesystem::DIR_POS_FIRST);
        let entries = match readdir_batch(&dir, &description.dir_stream, fs_pos, fs_batch) {
            Ok(entries) => entries,
            Err(errno) => {
                ctx.set_return(fail(errno));
                return;
            }
        };
        let exhausted = entries.len() < fs_batch;
        if pending.try_reserve(entries.len()).is_err() {
            ctx.set_return(fail(ENOMEM));
            return;
        }
        for mut entry in entries {
            // A mount covering a listed name gives the entry its type.
            if let Some((_, mount_type)) = mounts.iter().find(|(m, _)| *m == entry.name) {
                entry.file_type = *mount_type;
            }
            pending.push((entry, false));
        }
        if exhausted && !mounts.is_empty() {
            // The listing goes on with the mounts: the filesystem's last
            // entry resumes there, whatever end position it reported.
            if let Some((last, false)) = pending.last_mut() {
                last.next = DIR_POS_MOUNTS;
            }
            mount_pos = Some(DIR_POS_MOUNTS);
        }
    }
    if let Some(pos) = mount_pos {
        let room = batch_max.saturating_sub(pending.len()).max(1);
        let entries = mount_entries(&dir, &mounts, pos, room);
        if pending.try_reserve(entries.len()).is_err() {
            ctx.set_return(fail(ENOMEM));
            return;
        }
        pending.extend(entries.into_iter().map(|entry| (entry, false)));
    }

    let mut written = 0usize;
    let mut terminal_error = None;
    let mut record = alloc::vec::Vec::new();
    for (entry, is_dot) in pending {
        if !is_dot && (entry.name == "." || entry.name == "..") {
            // Emitted above, at positions 0 and 1.
            cursor = entry.next;
            continue;
        }
        let narf_filesystem::ReaddirEntry {
            name,
            file_type: ftype,
            next,
        } = entry;
        let name = name.as_bytes();
        // Linux verify_dirent_name(): an empty, slash-containing, or
        // PATH_MAX-sized component indicates a corrupt filesystem record.
        if name.is_empty() || name.len() >= 4096 || name.contains(&b'/') {
            terminal_error = Some(EIO);
            break;
        }
        let fixed = if legacy { 18usize } else { 19usize };
        let extra = if legacy { 2usize } else { 1usize };
        let Some(raw_len) = fixed
            .checked_add(name.len())
            .and_then(|n| n.checked_add(extra))
        else {
            terminal_error = Some(EINVAL);
            break;
        };
        let Some(reclen) = raw_len.checked_add(7).map(|n| n & !7) else {
            terminal_error = Some(EINVAL);
            break;
        };
        if reclen > u16::MAX as usize {
            terminal_error = Some(EINVAL);
            break;
        }
        if reclen > out_len.saturating_sub(written) {
            terminal_error = (written == 0).then_some(EINVAL);
            break;
        }

        record.clear();
        if record.try_reserve_exact(reclen).is_err() {
            terminal_error = Some(ENOMEM);
            break;
        }
        record.resize(reclen, 0);
        // `filldir64`: `d_ino` is the entry's inode number. A directory that
        // cannot name it without a lookup keeps the position placeholder
        // (never 0, which glibc's readdir skips).
        let d_ino = match (is_dot, name) {
            (true, b".") => dot_ino,
            (true, _) => dotdot_ino,
            (false, _) => core::str::from_utf8(name)
                .ok()
                .and_then(|name| dir.entry_ino(name))
                .unwrap_or(next),
        };
        record[..8].copy_from_slice(&d_ino.to_ne_bytes());
        // `d_off`: the position that resumes after this entry.
        record[8..16].copy_from_slice(&next.to_ne_bytes());
        record[16..18].copy_from_slice(&(reclen as u16).to_ne_bytes());
        if legacy {
            record[18..18 + name.len()].copy_from_slice(name);
            record[reclen - 1] = dirent_type(ftype);
        } else {
            record[18] = dirent_type(ftype);
            record[19..19 + name.len()].copy_from_slice(name);
        }

        let Some(dest) = out_ptr.checked_add(written as u64) else {
            terminal_error = Some(EFAULT);
            break;
        };
        // SAFETY: copy_to_user validates the complete destination record and
        // performs the architecture's guarded user copy.
        if unsafe { copy_to_user(dest, &record) }.is_err() {
            terminal_error = Some(EFAULT);
            break;
        }
        written += reclen;
        cursor = next;
    }

    // `iterate_dir`, but not for a directory that was removed.
    if !removed {
        crate::fsnotify::hooks::accessed(&description, &*ops);
        description.dir_accessed(&*ops, &*dir);
    }

    if written != 0 {
        description.set_offset(cursor);
        ctx.set_return(SyscallReturn::ok(written as u64));
    } else if let Some(errno) = terminal_error {
        ctx.set_return(fail(errno));
    } else {
        ctx.set_return(SyscallReturn::ok(0));
    }
}

pub(crate) fn sys_getdents64(ctx: &mut dyn TrapContext) {
    sys_getdents_common(ctx, false);
}
