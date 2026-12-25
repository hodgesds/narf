// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `name_to_handle_at(dirfd, pathname, handle, mount_id, flags)`.
pub(crate) fn sys_name_to_handle_at(ctx: &mut dyn TrapContext) {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    const AT_HANDLE_FID: u64 = 0x200;
    const AT_HANDLE_MNT_ID_UNIQUE: u64 = 0x001;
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
    // AT_EMPTY_PATH) requests a handle for the fd itself. Callers such as
    // systemd's cg_fd_get_cgroupid read this to obtain a cgroup's id — an
    // 8-byte f_handle whose value is a stable per-object identifier. Return
    // an exactly-8-byte handle: the fd's inode if the backing FS exposes one,
    // else a stable hash of the fd's path.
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
        // one. A generic 8-byte inode handle would round-trip to a path,
        // which a namespace does not have.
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
        let id: Option<u64> = fd::with_table(task, |t| t.get(dirfd).map(|e| e.ops.ino()))
            .flatten()
            .filter(|&i| i != 0)
            .or_else(|| {
                fd_path_for_task(task, dirfd).map(|p| {
                    // FNV-1a over the fd's backing path — stable per object.
                    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                    for b in p.as_bytes() {
                        h ^= *b as u64;
                        h = h.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    h
                })
            });
        let id = match id {
            Some(i) => i,
            None => {
                ctx.set_return(SyscallReturn::ok((-ENOENT) as u64));
                return;
            }
        };
        // handle->handle_bytes capacity check (first u32 of the caller's buf).
        let mut cap = [0u8; 4];
        // SAFETY: copy_from_user validates the 4-byte read.
        if unsafe { copy_from_user(&mut cap, a.arg2) }.is_err() {
            ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
            return;
        }
        if (u32::from_ne_bytes(cap) as usize) < 8 {
            // SAFETY: copy_to_user validates the 4-byte destination.
            let _ = unsafe { copy_to_user(a.arg2, &8u32.to_ne_bytes()) };
            ctx.set_return(SyscallReturn::ok((-EOVERFLOW) as u64));
            return;
        }
        let kernfs = walk_empty_path(task, a.arg0 as i64).is_ok_and(|p| has_kernfs_handle(&p));
        let handle_type = if kernfs {
            FILEID_KERNFS
        } else {
            NARF_HANDLE_TYPE
        };
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&8u32.to_ne_bytes());
        hdr[4..8].copy_from_slice(&handle_type.to_ne_bytes());
        // SAFETY: copy_to_user validates the 8-byte header destination.
        let h1 = unsafe { copy_to_user(a.arg2, &hdr) };
        // SAFETY: copy_to_user validates the 8-byte id destination.
        let h2 = unsafe { copy_to_user(a.arg2 + 8, &id.to_ne_bytes()) };
        if h1.is_err() || h2.is_err() {
            ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
            return;
        }
        if a.arg3 != 0 {
            let mount_id = crate::mqueue::fd_mount_id(task, dirfd).unwrap_or(0) as i32;
            // SAFETY: copy_to_user validates the 4-byte destination.
            let _ = unsafe { copy_to_user(a.arg3, &mount_id.to_ne_bytes()) };
        }
        ctx.set_return(SyscallReturn::ok(0));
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
    let mount_id = current_mount_id_at(&path).unwrap_or(0) as i32;
    // Dir-aware resolution (files, directories, mount roots and mount
    // ancestors alike), carrying the object's stable inode. A dir-only
    // node — e.g. a cgroup directory, whose children exist purely as
    // `lookup_dir` targets — has no FileOps shape, so a file-shape
    // resolve alone reports ENOENT for exactly the paths systemd's
    // cg_path_get_cgroupid asks about (/sys/fs/cgroup/.../<svc>.service).
    // A failed walk reports why (ENOTDIR for a file prefix, ELOOP, EACCES),
    // as `user_path_at` does, rather than a flat ENOENT.
    let path_ino = match stat_ino_path_dir_aware_ext(&path, path.follows(follow)) {
        Ok((_, ino, ..)) => ino,
        Err(error) => {
            ctx.set_return(SyscallReturn::ok(
                (-path_lookup_errno(&path, Some(error))) as u64,
            ));
            return;
        }
    };
    // handle->handle_bytes (the caller's f_handle capacity) is the first u32.
    let mut cap = [0u8; 4];
    // SAFETY: copy_from_user validates the 4-byte read.
    if unsafe { copy_from_user(&mut cap, a.arg2) }.is_err() {
        ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
        return;
    }
    let cap = u32::from_ne_bytes(cap) as usize;
    // `kernfs_encode_fh`: a handle on cgroupfs is the file's 64-bit id, however
    // large the buffer is. Callers that ask with an empty one for the size and
    // then read a cgroup's id depend on both.
    if has_kernfs_handle(&path) {
        const MAX_HANDLE_SZ: usize = 128;
        const FILEID_INVALID: i32 = 0xff;
        if cap > MAX_HANDLE_SZ {
            ctx.set_return(SyscallReturn::ok((-EINVAL) as u64));
            return;
        }
        // The header and the mount id are written even if the handle does not
        // fit (`do_sys_name_to_handle`).
        let fits = cap >= 8;
        let handle_type = if fits { FILEID_KERNFS } else { FILEID_INVALID };
        let mut handle = [0u8; 16];
        handle[0..4].copy_from_slice(&8u32.to_ne_bytes());
        handle[4..8].copy_from_slice(&handle_type.to_ne_bytes());
        handle[8..16].copy_from_slice(&path_ino.to_ne_bytes());
        let len = if fits { 16 } else { 8 };
        // SAFETY: copy_to_user validates the destination.
        let mut written = unsafe { copy_to_user(a.arg2, &handle[..len]) }.is_ok();
        if a.arg3 != 0 {
            // SAFETY: copy_to_user validates the 4-byte destination.
            written &= unsafe { copy_to_user(a.arg3, &mount_id.to_ne_bytes()) }.is_ok();
        }
        ctx.set_return(if !written {
            errno_ret(EFAULT)
        } else if !fits {
            errno_ret(EOVERFLOW)
        } else {
            SyscallReturn::ok(0)
        });
        return;
    }
    // Inode-form handle: a caller advertising an exactly-8-byte f_handle
    // (e.g. systemd's cg_path_get_cgroupid, which reads a cgroup's id from a
    // single u64) expects the object's id, as Linux returns. Resolve the
    // path's inode and emit an 8-byte handle. Larger capacities keep the
    // path-carrying handle form that open_by_handle_at round-trips.
    if cap == 8 {
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&8u32.to_ne_bytes());
        hdr[4..8].copy_from_slice(&NARF_HANDLE_TYPE.to_ne_bytes());
        // SAFETY: copy_to_user validates the 8-byte header destination.
        let h1 = unsafe { copy_to_user(a.arg2, &hdr) };
        // SAFETY: copy_to_user validates the 8-byte id destination.
        let h2 = unsafe { copy_to_user(a.arg2 + 8, &path_ino.to_ne_bytes()) };
        if h1.is_err() || h2.is_err() {
            ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
            return;
        }
        if a.arg3 != 0 {
            // SAFETY: copy_to_user validates the 4-byte destination.
            let _ = unsafe { copy_to_user(a.arg3, &mount_id.to_ne_bytes()) };
        }
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // `exportfs_can_encode_fh`. LINUX-GAP: this form of the handle is the path, so
    // there is none for a file that no path leads to.
    if open_file_at(&path).is_some() {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    let needed = path.len();
    if cap < needed {
        // Report the required size and fail — the caller retries bigger.
        // SAFETY: copy_to_user validates the 4-byte destination.
        let _ = unsafe { copy_to_user(a.arg2, &(needed as u32).to_ne_bytes()) };
        ctx.set_return(SyscallReturn::ok((-EOVERFLOW) as u64));
        return;
    }
    // Write the 8-byte header { handle_bytes, handle_type } then the path.
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&(needed as u32).to_ne_bytes());
    hdr[4..8].copy_from_slice(&NARF_HANDLE_TYPE.to_ne_bytes());
    // SAFETY: copy_to_user validates the 8-byte header destination.
    let h1 = unsafe { copy_to_user(a.arg2, &hdr) };
    // SAFETY: copy_to_user validates the path destination range.
    let h2 = unsafe { copy_to_user(a.arg2 + 8, path.as_bytes()) };
    if h1.is_err() || h2.is_err() {
        ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
        return;
    }
    // Linux exposes the visible mount's ID here. systemd compares it with
    // the parent mount ID to verify that a bind target became a mount point.
    if a.arg3 != 0 {
        // SAFETY: copy_to_user validates the 4-byte destination.
        let _ = unsafe { copy_to_user(a.arg3, &mount_id.to_ne_bytes()) };
    }
    ctx.set_return(SyscallReturn::ok(0));
}
