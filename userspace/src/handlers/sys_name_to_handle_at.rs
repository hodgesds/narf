// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;
use crate::file_handle::{self, FileHandle};
use crate::fsnotify::object::Inode;

/// `name_to_handle_at(dirfd, pathname, handle, mount_id, flags)`.
pub(crate) fn sys_name_to_handle_at(ctx: &mut dyn TrapContext) {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    const AT_HANDLE_CONNECTABLE: u64 = 0x002;
    let a = *ctx.args();
    let flags = a.arg4;
    if flags
        & !(AT_SYMLINK_FOLLOW
            | AT_EMPTY_PATH
            | AT_HANDLE_FID
            | AT_HANDLE_MNT_ID_UNIQUE
            | AT_HANDLE_CONNECTABLE)
        != 0
    {
        ctx.set_return(SyscallReturn::ok((-EINVAL) as u64));
        return;
    }
    if (flags & AT_HANDLE_CONNECTABLE != 0) && (flags & (AT_HANDLE_FID | AT_EMPTY_PATH) != 0) {
        ctx.set_return(SyscallReturn::ok((-EINVAL) as u64));
        return;
    }
    // As in execveat: a faulting pointer is -EFAULT, not an empty path. Folded
    // together, an unreadable pointer took the AT_EMPTY_PATH branch below and
    // returned a handle for the fd, or EINVAL without it — either way an
    // answer about the wrong thing.
    let raw = match copy_user_cstr_checked(a.arg1, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok((-errno) as u64));
            return;
        }
    };
    // AT_EMPTY_PATH form: name_to_handle_at(fd, "", &handle, &mnt_id,
    // AT_EMPTY_PATH) requests a handle for the fd itself.
    if raw.is_empty() {
        // `user_path_at` without LOOKUP_EMPTY: `getname` refuses an empty
        // name with -ENOENT, the same as every other path syscall. (-EINVAL
        // here claimed the flags were wrong.)
        if a.arg4 & AT_EMPTY_PATH == 0 {
            ctx.set_return(SyscallReturn::ok((-ENOENT) as u64));
            return;
        }
        let task = current_task_id();
        let dirfd = a.arg0 as u32;
        // AT_EMPTY_PATH names the dirfd itself; a descriptor that is not
        // open is `path_init`'s -EBADF, not a missing object.
        const AT_FDCWD: i32 = -100;
        if dirfd as i32 != AT_FDCWD
            && !fd::with_table(task, |t| t.get(dirfd).is_some()).unwrap_or(false)
        {
            ctx.set_return(SyscallReturn::ok((-EBADF) as u64));
            return;
        }
        // An ns-fd encodes to an nsfs handle, not to the generic inode one.
        // `nsfs_encode_fh` carries id, type AND inode: the id alone would
        // locate the namespace, and the other two are what let the decoder
        // notice that a handle kept across a reboot now names a different
        // one.
        #[cfg(feature = "container")]
        {
            let held = fd::with_table(task, |t| {
                t.get(dirfd).and_then(|e| {
                    e.ops
                        .as_any()
                        .and_then(|x| x.downcast_ref::<crate::namespaces::NsFd>())
                        .map(|nsfd| nsfd.held().clone())
                })
            })
            .flatten();
            if let Some(held) = held {
                use super::handler_nsfs::{encode_handle, FILEID_NSFS, NSFS_FILE_HANDLE_SIZE};
                let mut cap = [0u8; 4];
                // SAFETY: copy_from_user validates the 4-byte read.
                if unsafe { copy_from_user(&mut cap, a.arg2) }.is_err() {
                    ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                    return;
                }
                let need = NSFS_FILE_HANDLE_SIZE as u32;
                if u32::from_ne_bytes(cap) < need {
                    // `*max_len = NSFS_FID_SIZE_U32_LATEST; return
                    // FILEID_INVALID;` — report the size and fail, so the
                    // caller retries with a big enough buffer.
                    // SAFETY: copy_to_user validates the 4-byte destination.
                    let _ = unsafe { copy_to_user(a.arg2, &need.to_ne_bytes()) };
                    ctx.set_return(SyscallReturn::ok((-EOVERFLOW) as u64));
                    return;
                }
                let mut hdr = [0u8; 8];
                hdr[0..4].copy_from_slice(&need.to_ne_bytes());
                hdr[4..8].copy_from_slice(&FILEID_NSFS.to_ne_bytes());
                // SAFETY: copy_to_user validates the 8-byte header.
                let h1 = unsafe { copy_to_user(a.arg2, &hdr) };
                // SAFETY: copy_to_user validates the 16-byte body.
                let h2 = unsafe { copy_to_user(a.arg2 + 8, &encode_handle(&held)) };
                if h1.is_err() || h2.is_err() {
                    ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                    return;
                }
                if a.arg3 != 0 {
                    // nsfs is its own mount; NARF has no id for it, and
                    // Linux's is not stable across boots either.
                    // SAFETY: copy_to_user validates the 4-byte destination.
                    let _ = unsafe { copy_to_user(a.arg3, &0i32.to_ne_bytes()) };
                }
                ctx.set_return(SyscallReturn::ok(0));
                return;
            }
        }
        let named = if dirfd as i32 == AT_FDCWD {
            walk_empty_path(task, i64::from(AT_FDCWD))
                .map_err(|errno| -errno)
                .and_then(|path| handle_of_path(task, &path))
        } else {
            fd::lookup(task, dirfd)
                .ok_or(EBADF)
                .and_then(|file| handle_of_file(&*file.ops, &file.description))
        };
        ctx.set_return(give_handle(named, flags, a.arg2, a.arg3));
        return;
    }
    // Honour a real directory fd (same shape as sys_readlinkat/sys_statx):
    // resolve a relative path against the directory backing `dirfd`.
    // systemd's chase() calls name_to_handle_at(parent_dir_fd, name, ...)
    // per component to compute mount ids; resolving against the cwd
    // instead ENOENT'd exec_setup_credentials' mount-ns child (journald
    // 243/EXIT_CREDENTIALS).
    let task = current_task_id();
    let dirfd_i = a.arg0 as i64;
    // `lookup_flags = (flag & AT_SYMLINK_FOLLOW) ? LOOKUP_FOLLOW : 0;` — a
    // final symlink is encoded as itself unless the caller asks otherwise.
    let follow = flags & AT_SYMLINK_FOLLOW != 0;
    let walked = walk_path_at(task, dirfd_i, &raw).and_then(|path| {
        if follow {
            path.follow_to_open_file(false)
        } else {
            Ok(path)
        }
    });
    let path = match walked {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // A failed walk reports why (ENOTDIR for a file prefix, ELOOP, EACCES),
    // as `user_path_at` does, rather than a flat ENOENT.
    if let Err(error) = stat_ino_path_dir_aware_ext(&path, path.follows(follow)) {
        ctx.set_return(errno_ret(path_lookup_errno(&path, Some(error))));
        return;
    }
    let named = match open_file_at(&path) {
        Some((file, opened)) => handle_of_file(&*file, &opened),
        None => handle_of_path(task, &path),
    };
    ctx.set_return(give_handle(named, flags, a.arg2, a.arg3));
}

const AT_HANDLE_FID: u64 = 0x200;
const AT_HANDLE_MNT_ID_UNIQUE: u64 = 0x001;

/// What a handle is asked for.
struct Named {
    handle: FileHandle,
    /// The filesystem finds the file again by it (`exportfs_can_decode_fh`).
    can_decode: bool,
    mount_id: u64,
}

fn decodes(superblock: &narf_filesystem::SuperActive) -> bool {
    let fs = superblock.filesystem();
    fs.is_some_and(|fs| file_handle::can_decode(fs.fs_type()))
}

/// The handle of the open file `file`. A pipe, a socket or a memfd is on a
/// filesystem that has none.
fn handle_of_file(
    file: &dyn narf_filesystem::FileOps,
    description: &fd::OpenFileDescription,
) -> Result<Named, i64> {
    let superblock = description.mount_reference().ok_or(EOPNOTSUPP)?;
    let inode = Inode::of(file, Some(&superblock));
    let name = description.name();
    if let Some(name) = name.as_ref().filter(|name| name.leads_there()) {
        file_handle::note_place(inode, &name.path);
    }
    Ok(Named {
        handle: FileHandle::of(&inode),
        can_decode: decodes(&superblock),
        mount_id: name.and_then(|name| name.mount_id).unwrap_or(0),
    })
}

/// The handle of what `path` leads to, itself and not what it links to.
fn handle_of_path(task: u64, path: &str) -> Result<Named, i64> {
    let (mount_id, _, superblock) = mount_reference_at(task, path).ok_or(EOPNOTSUPP)?;
    let inode = crate::fsnotify::hooks::inode_at(path).ok_or(ENOENT)?;
    file_handle::note_place(inode, path);
    Ok(Named {
        handle: FileHandle::of(&inode),
        can_decode: decodes(&superblock),
        mount_id,
    })
}

/// `do_sys_name_to_handle`: write the handle to `to`, if it fits, and the mount id
/// to `mount_to`.
fn give_handle(named: Result<Named, i64>, flags: u64, to: u64, mount_to: u64) -> SyscallReturn {
    let written = named.and_then(|named| {
        if flags & AT_HANDLE_FID == 0 && !named.can_decode {
            return Err(EOPNOTSUPP);
        }
        let mut room = [0u8; 4];
        // SAFETY: copy_from_user validates the 4-byte read.
        unsafe { copy_from_user(&mut room, to) }.map_err(|_| EFAULT)?;
        let room = u32::from_ne_bytes(room) as usize;
        if room > file_handle::MAX_HANDLE_SZ {
            return Err(EINVAL);
        }
        let bytes = named.handle.bytes();
        // The size and the mount id are told also if the handle does not fit.
        let fits = bytes.len() <= room;
        let kind = if fits {
            named.handle.kind
        } else {
            file_handle::FILEID_INVALID
        };
        let mut out = alloc::vec::Vec::with_capacity(8 + bytes.len());
        out.extend_from_slice(&(bytes.len() as u32).to_ne_bytes());
        out.extend_from_slice(&i32::from(kind).to_ne_bytes());
        if fits {
            out.extend_from_slice(bytes);
        }
        let id = named.mount_id.to_ne_bytes();
        let short_id = (named.mount_id as i32).to_ne_bytes();
        let id: &[u8] = if flags & AT_HANDLE_MNT_ID_UNIQUE != 0 {
            &id
        } else {
            &short_id
        };
        // SAFETY: copy_to_user validates the destination.
        let told_mount = mount_to == 0 || unsafe { copy_to_user(mount_to, id) }.is_ok();
        // SAFETY: copy_to_user validates the destination.
        let told_handle = told_mount && unsafe { copy_to_user(to, &out) }.is_ok();
        if !told_handle {
            return Err(EFAULT);
        }
        if fits {
            Ok(())
        } else {
            Err(EOVERFLOW)
        }
    });
    match written {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => errno_ret(errno),
    }
}
