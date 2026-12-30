// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use narf_lib::tcb_arena::TcbArc;
use super::handler_sys_statmount::MNT_UNIQUE_ID_OFFSET;
#[allow(unused_imports)]
use super::*;
use crate::file_handle::{self, Exports, FileHandle};
use crate::fsnotify::object::Inode;
use narf_filesystem::inode_id::PseudoFs;

/// `name_to_handle_at(dirfd, pathname, handle, mount_id, flags)`.
pub(crate) fn sys_name_to_handle_at(ctx: &mut dyn TrapContext) {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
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
        let named = if dirfd as i32 == AT_FDCWD {
            walk_empty_path(task, i64::from(AT_FDCWD))
                .map_err(|errno| -errno)
                .and_then(|path| handle_of_path(task, &path))
        } else {
            fd::lookup(task, dirfd)
                .ok_or(EBADF)
                .and_then(|file| handle_of_file(&file.ops, &file.description))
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
    // No name leads to the namespace that a link of `/proc/<pid>/ns` does.
    #[cfg(feature = "container")]
    if follow {
        let named = match namespace_at(task, dirfd_i, &raw) {
            Ok(None) => None,
            Ok(Some(namespace)) => Some(handle_of_kernel_file(&namespace).ok_or(EOPNOTSUPP)),
            Err(errno) => Some(Err(errno)),
        };
        if let Some(named) = named {
            ctx.set_return(give_handle(named, flags, a.arg2, a.arg3));
            return;
        }
    }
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
        Some((file, opened)) => handle_of_file(&file, &opened),
        None => handle_of_path(task, &path),
    };
    ctx.set_return(give_handle(named, flags, a.arg2, a.arg3));
}

const AT_HANDLE_FID: u64 = 0x200;
const AT_HANDLE_MNT_ID_UNIQUE: u64 = 0x001;
const AT_HANDLE_CONNECTABLE: u64 = 0x002;

/// What a handle is asked for.
struct Named {
    handle: FileHandle,
    exports: Exports,
    is_dir: bool,
    mount_id: u64,
}

fn exports_of(superblock: &narf_filesystem::SuperActive) -> Exports {
    let fs = superblock.filesystem();
    fs.map_or(Exports::Identity, |fs| file_handle::exports(&**fs))
}

/// The handle of `file` if it is on a mount of the kernel's own (`kern_mount`),
/// whatever led to it.
fn handle_of_kernel_file(file: &TcbArc<dyn narf_filesystem::FileOps>) -> Option<Named> {
    let on = PseudoFs::of_dev(file.inode_attrs().dev)?;
    let number = || FileHandle::of_number(file.ino());
    let (handle, exports) = match on {
        // `nsfs_encode_fh` has the type and the inode beside the id, by which the
        // decoder tells a handle that was kept across a reboot.
        #[cfg(feature = "container")]
        PseudoFs::Ns => {
            use super::handler_nsfs::{encode_handle, FILEID_NSFS};
            let namespace = file
                .as_any()
                .and_then(|file| file.downcast_ref::<crate::namespaces::NsFd>())?;
            let handle = FileHandle::new(FILEID_NSFS as u8, &encode_handle(namespace.held()));
            (handle, Exports::File)
        }
        // `pidfs_encode_fh`.
        PseudoFs::Pid => {
            let handle = FileHandle::new(file_handle::FILEID_KERNFS, &file.ino().to_ne_bytes());
            (handle, Exports::File)
        }
        // `shmem_export_ops`, as on any other tmpfs.
        PseudoFs::Shm => {
            file_handle::note_memfd(file);
            (number(), Exports::File)
        }
        _ => (number(), Exports::Identity),
    };
    Some(Named {
        handle,
        exports,
        is_dir: false,
        mount_id: on.mount_id(),
    })
}

/// The handle of the open file `file`.
fn handle_of_file(
    file: &TcbArc<dyn narf_filesystem::FileOps>,
    description: &fd::OpenFileDescription,
) -> Result<Named, i64> {
    if let Some(named) = handle_of_kernel_file(file) {
        return Ok(named);
    }
    let superblock = description.mount_reference().ok_or(EOPNOTSUPP)?;
    let inode = Inode::of(&**file, Some(&superblock));
    let name = description.name();
    if let Some(name) = name.as_ref().filter(|name| name.leads_there()) {
        file_handle::note_place(inode, &name.path);
    }
    Ok(Named {
        handle: FileHandle::of(&inode),
        exports: exports_of(&superblock),
        is_dir: file.stat().mode.file_type == narf_filesystem::FileType::Dir,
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
        exports: exports_of(&superblock),
        is_dir: resolve_dir_absolute(path).is_some(),
        mount_id,
    })
}

/// `do_sys_name_to_handle`: write the handle to `to`, if it fits, and the mount id
/// to `mount_to`.
fn give_handle(named: Result<Named, i64>, flags: u64, to: u64, mount_to: u64) -> SyscallReturn {
    let written = named.and_then(|named| {
        // `exportfs_can_encode_fh`.
        let connectable = flags & AT_HANDLE_CONNECTABLE != 0;
        let can_encode = match named.exports {
            Exports::Identity => flags & AT_HANDLE_FID != 0,
            Exports::File => !connectable,
            Exports::Connected => true,
        };
        if !can_encode {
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
        let mut kind = i32::from(if fits {
            named.handle.kind
        } else {
            file_handle::FILEID_INVALID
        });
        // The handle tells how it is to be looked up.
        if fits && connectable {
            kind |= file_handle::FILEID_IS_CONNECTABLE;
            if named.is_dir {
                kind |= file_handle::FILEID_IS_DIR;
            }
        }
        let mut out = alloc::vec::Vec::with_capacity(8 + bytes.len());
        out.extend_from_slice(&(bytes.len() as u32).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        if fits {
            out.extend_from_slice(bytes);
        }
        // The id that `statmount(2)` takes, and the one in `mountinfo`.
        let id = (named.mount_id + MNT_UNIQUE_ID_OFFSET).to_ne_bytes();
        let short_id = (named.mount_id as i32).to_ne_bytes();
        let id: &[u8] = if flags & AT_HANDLE_MNT_ID_UNIQUE != 0 {
            &id
        } else {
            &short_id
        };
        // SAFETY: copy_to_user validates the destination.
        let told_mount = unsafe { copy_to_user(mount_to, id) }.is_ok();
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
