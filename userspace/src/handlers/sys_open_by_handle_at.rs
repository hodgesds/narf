// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;
use crate::file_handle::{self, Found};

/// `kernfs_fh_to_dentry`: the path of the cgroup that a handle of the type
/// [`file_handle::FILEID_KERNFS`] with these bytes names, on the cgroupfs that the
/// directory `mount_fd` is of. `ESTALE` when it is gone, or when that mount does not
/// show it.
#[cfg(feature = "cgroup")]
fn kernfs_handle_path(task: u64, mount_fd: i64, fid: &[u8]) -> Result<alloc::string::String, i64> {
    use alloc::string::String;
    use narf_filesystem::cgroupfs::{cgroup_by_id, cgroup_path};
    let id = fid.first_chunk::<8>().ok_or(ESTALE)?;
    let id = u64::from_ne_bytes(*id);
    let target = cgroup_path(&cgroup_by_id(id).ok_or(ESTALE)?);
    let here = u32::try_from(mount_fd)
        .ok()
        .and_then(|fd| cgroup_of_fd(task, fd))
        .ok_or(ESTALE)?;
    let here = cgroup_path(&here);
    let here = here.trim_end_matches('/');
    let mount = walk_empty_path(task, mount_fd).map_err(|_| ESTALE)?;
    // From the directory itself if the cgroup is below it, and else from where
    // the mount shows the root of the hierarchy.
    let below = target
        .strip_prefix(here)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'));
    let path = match below {
        Some(rest) => alloc::format!("{}{rest}", mount.trim_end_matches('/')),
        None => alloc::format!("{}{target}", mount.strip_suffix(here).ok_or(ESTALE)?),
    };
    let path = path.trim_end_matches('/');
    match stat_ino_path_dir_aware_ext(path, false) {
        Ok((_, ino, ..)) if ino == id => Ok(String::from(path)),
        _ => Err(ESTALE),
    }
}

/// `file_open_root` of a file without a name, which is open as `opened`.
#[inline(never)]
fn open_nameless(
    ctx: &mut dyn TrapContext,
    task: u64,
    (file, opened): (Arc<dyn narf_filesystem::FileOps>, fd::Description),
    flags: u64,
) {
    const O_DIRECTORY: u64 = 0o200000;
    let allowed = open_build_flags(flags & !O_CREAT).and_then(|flags| {
        let is_dir = file.stat().mode.file_type == narf_filesystem::FileType::Dir;
        if flags & O_DIRECTORY != 0 && !is_dir {
            return Err(ENOTDIR);
        }
        if flags & u64::from(fd::O_PATH) == 0 {
            may_reopen(task, &file, &opened, flags)?;
        }
        let reservation = fd::reserve(task).ok_or(EMFILE)?;
        Ok((flags, reservation))
    });
    match allowed {
        Ok((flags, reservation)) => open_again(ctx, task, (file, opened), flags, reservation),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

/// `open_by_handle_at(mount_fd, handle, flags)`.
pub(crate) fn sys_open_by_handle_at(ctx: &mut dyn TrapContext) {
    const AT_FDCWD: i64 = -100;
    const O_NOFOLLOW: u64 = 0o400000;
    let a = *ctx.args();
    let mount_fd = a.arg0 as i64;
    if mount_fd != AT_FDCWD {
        if mount_fd < 0 {
            ctx.set_return(SyscallReturn::ok((-EBADF) as u64));
            return;
        }
        let valid = fd::with_table(current_task_id(), |t| t.get(mount_fd as u32).is_some())
            .unwrap_or(false);
        if !valid {
            ctx.set_return(SyscallReturn::ok((-EBADF) as u64));
            return;
        }
    }
    let mut hdr = [0u8; 8];
    // SAFETY: copy_from_user validates the 8-byte header read.
    if unsafe { copy_from_user(&mut hdr, a.arg1) }.is_err() {
        ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
        return;
    }
    let hbytes = u32::from_ne_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let htype = i32::from_ne_bytes(hdr[4..8].try_into().unwrap());
    // `handle_to_path` validates the header before it decodes anything:
    //
    //   if ((f_handle.handle_bytes > MAX_HANDLE_SZ) || (f_handle.handle_bytes == 0))
    //           return -EINVAL;
    //   if (f_handle.handle_type < 0 || FILEID_USER_FLAGS(...) & ~...)
    //           return -EINVAL;
    //
    // so a malformed header is -EINVAL even when its type is foreign.
    if hbytes == 0 || hbytes > file_handle::MAX_HANDLE_SZ || htype < 0 {
        ctx.set_return(SyscallReturn::ok((-EINVAL) as u64));
        return;
    }
    // An nsfs handle resolves through the namespace tree, not the VFS:
    // `nsfs_fh_to_dentry` looks the id up, cross-checks the type and inode
    // against what it found, and applies the same visibility rule
    // `/proc/<pid>/ns/` does — otherwise a handle would be a way around it.
    #[cfg(feature = "container")]
    if htype == super::handler_nsfs::FILEID_NSFS {
        use crate::errno::wire::EMFILE;
        let n = core::cmp::max(hbytes, super::handler_nsfs::NSFS_FILE_HANDLE_SIZE);
        // SAFETY: copy_from_user_vec validates the f_handle range.
        let fid = match unsafe { copy_from_user_vec(a.arg1 + 8, n) } {
            Ok(b) => b,
            Err(_) => {
                ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
                return;
            }
        };
        let task = current_task_id();
        match super::handler_nsfs::decode_handle(task, &fid) {
            Ok(held) => {
                let ops: Arc<dyn narf_filesystem::FileOps> = crate::namespaces::NsFd::new(held);
                let f = fd::install(
                    task,
                    fd::FdEntry {
                        ops,
                        offset: 0,
                        flags: crate::fd::FD_CLOEXEC,
                        status_flags: 0,
                    },
                );
                match f {
                    Some(f) => ctx.set_return(SyscallReturn::ok(u64::from(f))),
                    None => ctx.set_return(SyscallReturn::ok(EMFILE as u64)),
                }
            }
            Err(e) => ctx.set_return(SyscallReturn::ok(e as u64)),
        }
        return;
    }
    // `may_decode_fh`: a handle is opened without the walk that would have
    // checked search permission on the way to the file, so only a caller
    // holding CAP_DAC_READ_SEARCH in the initial user namespace may use one:
    //
    //   if (capable(CAP_DAC_READ_SEARCH))
    //           return 0;
    //
    // Linux goes on to let a caller that is privileged in its own user
    // namespace, and over the filesystem or the mount namespace there, open
    // directory handles below `mount_fd`, where decoding finds nothing else. That
    // relaxation is not offered.
    if !task_capable(current_task_id(), CAP_DAC_READ_SEARCH) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // SAFETY: copy_from_user_vec validates the f_handle range.
    let Ok(fid) = (unsafe { copy_from_user_vec(a.arg1 + 8, hbytes) }) else {
        ctx.set_return(errno_ret(EFAULT));
        return;
    };
    let task = current_task_id();
    let find = || {
        let mount = walk_empty_path(task, mount_fd).map_err(|_| ESTALE)?;
        file_handle::find(&mount, htype, &fid)
    };
    #[cfg(feature = "cgroup")]
    let found = if htype == i32::from(file_handle::FILEID_KERNFS) {
        kernfs_handle_path(task, mount_fd, &fid).map(Found::At)
    } else {
        find()
    };
    #[cfg(not(feature = "cgroup"))]
    let found = find();
    match found {
        // `file_open_root`: the file itself, with the flags of an open.
        Ok(Found::At(path)) => {
            let flags = (a.arg2 & !O_CREAT) | O_NOFOLLOW;
            if let Err(errno) = open_build_flags(flags) {
                ctx.set_return(errno_ret(errno));
                return;
            }
            let path = name_for(task, &path);
            let start = WalkStart::at(&path, None);
            open_impl(ctx, path, start, flags, 0, 0, 0);
        }
        Ok(Found::Open(file, opened)) => open_nameless(ctx, task, (file, opened), a.arg2),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}
