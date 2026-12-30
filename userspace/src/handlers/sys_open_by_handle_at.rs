// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;
use crate::file_handle::{self, Found};
use narf_filesystem::inode_id::PseudoFs;

const O_DIRECTORY: u64 = 0o200000;

/// What a handle is asked for with, and what it holds (`struct file_handle`).
struct Header {
    /// `handle_type` without the flags.
    kind: i32,
    /// `FILEID_IS_CONNECTABLE`.
    connectable: bool,
    /// `FILEID_IS_DIR`.
    is_dir: bool,
    len: usize,
}

impl Header {
    /// The checks of `handle_to_path`, before it looks at anything else.
    fn read(from: u64) -> Result<Self, i64> {
        use file_handle::{FILEID_IS_CONNECTABLE, FILEID_IS_DIR, FILEID_USER_FLAGS};
        let (mut len, mut kind) = ([0u8; 4], [0u8; 4]);
        // SAFETY: copy_from_user validates the 4-byte read.
        unsafe { copy_from_user(&mut len, from) }.map_err(|_| EFAULT)?;
        // SAFETY: as above.
        unsafe { copy_from_user(&mut kind, from.wrapping_add(4)) }.map_err(|_| EFAULT)?;
        let (len, kind) = (u32::from_ne_bytes(len) as usize, i32::from_ne_bytes(kind));
        let unknown = FILEID_USER_FLAGS & !(FILEID_IS_CONNECTABLE | FILEID_IS_DIR);
        if len == 0 || len > file_handle::MAX_HANDLE_SZ || kind < 0 || kind & unknown != 0 {
            return Err(EINVAL);
        }
        Ok(Self {
            kind: kind & !FILEID_USER_FLAGS,
            connectable: kind & FILEID_IS_CONNECTABLE != 0,
            is_dir: kind & FILEID_IS_DIR != 0,
            len,
        })
    }

    /// `f_handle`, of which a filesystem sees whole 32-bit words.
    fn bytes(&self, from: u64) -> Result<alloc::vec::Vec<u8>, i64> {
        // SAFETY: copy_from_user_vec validates the range.
        let bytes = unsafe { copy_from_user_vec(from.wrapping_add(8), self.len) };
        let mut bytes = bytes.map_err(|_| EFAULT)?;
        bytes.truncate(self.len & !3);
        Ok(bytes)
    }
}

/// Where a handle is looked up (`get_path_anchor`).
enum Anchor {
    /// On the mount that a path leads to.
    Mount,
    /// On a filesystem that only the kernel mounts, which the open file is on, if it
    /// was given by one.
    Kernel(PseudoFs, Option<fd::ResolvedFd>),
}

impl Anchor {
    fn of(task: u64, mount_fd: i32) -> Result<Self, i64> {
        const AT_FDCWD: i32 = -100;
        const FD_PIDFS_ROOT: i32 = -10002;
        const FD_NSFS_ROOT: i32 = -10003;
        match mount_fd {
            AT_FDCWD => Ok(Self::Mount),
            FD_PIDFS_ROOT => Ok(Self::Kernel(PseudoFs::Pid, None)),
            FD_NSFS_ROOT => Ok(Self::Kernel(PseudoFs::Ns, None)),
            _ => {
                let fd = u32::try_from(mount_fd).map_err(|_| EBADF)?;
                // `fdget` gives no `O_PATH` file.
                let file = fd::lookup(task, fd)
                    .filter(|file| file.description.status_flags() & fd::O_PATH == 0)
                    .ok_or(EBADF)?;
                let on = PseudoFs::of_dev(file.ops.inode_attrs().dev);
                Ok(on.map_or(Self::Mount, |fs| Self::Kernel(fs, Some(file))))
            }
        }
    }
}

/// `struct handle_to_path_ctx`: what the file that a handle names has to be.
#[derive(Default)]
struct Accept {
    /// `HANDLE_CHECK_SUBTREE`: at or below the directory that it is looked up from.
    below: bool,
    /// `HANDLE_CHECK_PERMS`: the caller's user namespace has the owners of the file
    /// and of the directories above it.
    #[cfg(feature = "container")]
    mapped: bool,
    /// `EXPORT_FH_DIR_ONLY`: a directory.
    dir_only: bool,
}

/// `may_decode_fh`: a handle is opened without the walk that would have checked
/// search permission on the way to the file. That takes `CAP_DAC_READ_SEARCH` in the
/// initial user namespace, or the right to mount the filesystem or to make a bind
/// mount of `mount_fd`, where the caller would find the directory by itself.
#[inline(never)]
fn may_decode(task: u64, mount_fd: i32, flags: u64) -> Result<Accept, i64> {
    if task_capable(task, CAP_DAC_READ_SEARCH) {
        return Ok(Accept::default());
    }
    #[cfg(feature = "container")]
    if flags & O_DIRECTORY != 0 {
        let on = walk_empty_path(task, i64::from(mount_fd)).map_err(|_| EPERM)?;
        let (mount, _, superblock) = mount_reference_at(task, &on).ok_or(EPERM)?;
        let fs = superblock.filesystem().ok_or(EPERM)?;
        let below = !superblock_admin(&**fs);
        let may_find = !below || subtree_unobstructed(task, mount_fd, mount, &on);
        if may_find && task_capable_in_own_ns(task, CAP_DAC_READ_SEARCH) {
            return Ok(Accept {
                below,
                mapped: true,
                dir_only: true,
            });
        }
    }
    #[cfg(not(feature = "container"))]
    let _ = (mount_fd, flags);
    Err(EPERM)
}

/// `subtree_unobstructed`: the caller is privileged over the mount namespace that
/// `mount_fd` is of, whose mount `mount` it is on at `on`, and nothing is locked in
/// place below that.
#[cfg(feature = "container")]
fn subtree_unobstructed(task: u64, mount_fd: i32, mount: u64, on: &str) -> bool {
    use crate::namespaces::{owner_user_ns_of, HeldNs};
    // One that was opened in another namespace is on none of the caller's mounts.
    let fd = u32::try_from(mount_fd).ok();
    if fd.is_some_and(|fd| crate::mqueue::fd_mount_id(task, fd) != Some(mount)) {
        return false;
    }
    let owner = mount_namespace_of(task).and_then(|ns| owner_user_ns_of(&HeldNs::Mnt(ns)));
    owner.is_some_and(|owner| task_ns_capable(task, &owner, CAP_SYS_ADMIN))
        && !current_has_locked_children(mount, on)
}

/// `privileged_wrt_inode_uidgid` for the directory at `path` on the mount `mount`
/// and for each above it, up to `on` or to where the mount starts.
#[cfg(feature = "container")]
fn owners_are_mapped(task: u64, mount: u64, on: &str, path: &str) -> bool {
    let namespace = crate::namespaces::current_user_ns(task);
    let is_mapped = |(uid, gid): (u32, u32)| {
        !narf_filesystem::has_unmapped_id((uid, gid))
            && namespace.translate_uid_from_host(uid).is_some()
            && namespace.translate_gid_from_host(gid).is_some()
    };
    let mut at = path;
    loop {
        let dir = resolve_dir_absolute(at);
        if !dir.is_some_and(|dir| is_mapped(dir.dir_owners())) {
            return false;
        }
        let above = at.rsplit_once('/').filter(|_| at != on && at != "/");
        let Some((above, _)) = above else {
            return true;
        };
        at = if above.is_empty() { "/" } else { above };
        if current_mount_id_at(at) != Some(mount) {
            return true;
        }
    }
}

impl Accept {
    /// `vfs_dentry_acceptable`, for what was found from `on`.
    #[inline(never)]
    fn admits(&self, task: u64, on: &str, found: &Found) -> bool {
        let (path, is_dir) = match found {
            Found::At(path) => (&**path, resolve_dir_absolute(path).is_some()),
            Found::Open(file, _, was) => (&**was, file.as_dir().is_some()),
        };
        let is_there = !self.below || file_handle::is_below(on, path);
        if !is_there || (self.dir_only && !is_dir) {
            return false;
        }
        #[cfg(feature = "container")]
        if self.mapped {
            // One that was removed is in no directory that could be asked.
            return matches!(found, Found::At(_))
                && current_mount_id_at(on)
                    .is_some_and(|mount| owners_are_mapped(task, mount, on, path));
        }
        let _ = task;
        true
    }
}

/// `kernfs_fh_to_dentry`: the path of the cgroup whose handle has the bytes `fid`, on
/// the cgroupfs that has a directory at `on`. `None` where no cgroup has that id, as
/// the files in one have handles as well.
#[cfg(feature = "cgroup")]
fn cgroup_path_of(on: &str, fid: &[u8]) -> Option<Result<alloc::string::String, i64>> {
    use alloc::string::String;
    use narf_filesystem::cgroupfs::{cgroup_by_id, cgroup_of_dir, cgroup_path};
    let id = u64::from_ne_bytes(*fid.first_chunk::<8>()?);
    let here = cgroup_path(&cgroup_of_dir(&*resolve_dir_absolute(on)?)?);
    let target = cgroup_path(&cgroup_by_id(id)?);
    let here = here.trim_end_matches('/');
    // From the directory itself if the cgroup is below it, and else from where
    // the mount shows the root of the hierarchy.
    let below = target
        .strip_prefix(here)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'));
    let path = match below {
        Some(rest) => alloc::format!("{}{rest}", on.trim_end_matches('/')),
        None => match on.strip_suffix(here) {
            Some(root) => alloc::format!("{root}{target}"),
            None => return Some(Err(ESTALE)),
        },
    };
    let path = path.trim_end_matches('/');
    Some(match stat_ino_path_dir_aware_ext(path, false) {
        Ok((_, ino, ..)) if ino == id => Ok(String::from(path)),
        _ => Err(ESTALE),
    })
}

/// `do_handle_to_path` on the mount that `mount_fd` is on.
#[inline(never)]
fn find_file(
    task: u64,
    mount_fd: i32,
    kind: i32,
    fid: &[u8],
    accept: &Accept,
) -> Result<Found, i64> {
    let on = walk_empty_path(task, i64::from(mount_fd)).map_err(|_| ESTALE)?;
    #[cfg(feature = "cgroup")]
    let cgroup = (kind == i32::from(file_handle::FILEID_KERNFS))
        .then(|| cgroup_path_of(&on, fid))
        .flatten();
    #[cfg(not(feature = "cgroup"))]
    let cgroup: Option<Result<alloc::string::String, i64>> = None;
    let found = match cgroup {
        Some(path) => Found::At(path?),
        None => file_handle::find(&on, kind, fid, accept.below)?,
    };
    if accept.admits(task, &on, &found) {
        Ok(found)
    } else {
        Err(ESTALE)
    }
}

/// `file_open_root` of a file without a name, which is open as `opened`.
#[inline(never)]
fn open_nameless(
    ctx: &mut dyn TrapContext,
    task: u64,
    (file, opened): (TcbArc<dyn narf_filesystem::FileOps>, fd::Description),
    flags: u64,
) {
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

/// `FD_ADD` of `ops` with those of the flags `flags` that are in `kept`.
fn install(
    task: u64,
    ops: TcbArc<dyn narf_filesystem::FileOps>,
    flags: u64,
    kept: u32,
) -> Result<u32, i64> {
    let flags = flags as u32;
    let cloexec = flags & fd::O_CLOEXEC != 0;
    let entry = fd::FdEntry {
        ops,
        offset: 0,
        flags: if cloexec { fd::FD_CLOEXEC } else { 0 },
        status_flags: flags & kept,
    };
    fd::install(task, entry).ok_or(EMFILE)
}

/// A handle of a namespace: `nsfs_fh_to_dentry` and `nsfs_export_open`. It has a
/// permission rule of its own, the one of `/proc/<pid>/ns/`.
#[cfg(feature = "container")]
#[inline(never)]
fn open_namespace(task: u64, header: &Header, fid: &[u8], flags: u64) -> Result<u32, i64> {
    use super::handler_nsfs::{decode_handle, FILEID_NSFS};
    const O_TRUNC: u64 = 0o1000;
    if header.kind != FILEID_NSFS || header.is_dir || header.connectable {
        return Err(ESTALE);
    }
    // `do_handle_to_path` makes every failure but `ENOMEM` the same.
    let held = decode_handle(task, fid).map_err(|_| ESTALE)?;
    let flags = open_build_flags(flags & !O_CREAT)?;
    if flags & O_DIRECTORY != 0 {
        return Err(ENOTDIR);
    }
    // `S_IMMUTABLE`.
    let writes = flags & u64::from(fd::O_ACCMODE) != 0 || flags & O_TRUNC != 0;
    if flags & u64::from(fd::O_PATH) == 0 && writes {
        return Err(EPERM);
    }
    let kept = fd::O_ACCMODE | fd::O_SETFL_MASK | fd::O_PATH;
    install(task, crate::namespaces::NsFd::new(held), flags, kept)
}

/// A handle of a process: `pidfs_export_permission`, `pidfs_fh_to_dentry` and
/// `pidfs_export_open`. Whoever has the process in its PID namespace may open it.
#[inline(never)]
fn open_process(task: u64, header: &Header, from: u64, flags: u64) -> Result<u32, i64> {
    use crate::pidfd::{state_by_ino, PidFdFile, PIDFD_THREAD};
    #[cfg(target_arch = "aarch64")]
    const O_LARGEFILE: u32 = 0o400000;
    #[cfg(not(target_arch = "aarch64"))]
    const O_LARGEFILE: u32 = 0o100000;
    let valid = fd::O_ACCMODE | fd::O_NONBLOCK | fd::O_CLOEXEC | PIDFD_THREAD | O_LARGEFILE;
    if flags as u32 & !valid != 0 {
        return Err(EINVAL);
    }
    let fid = header.bytes(from)?;
    if header.kind != i32::from(file_handle::FILEID_KERNFS) || header.is_dir || header.connectable {
        return Err(ESTALE);
    }
    let ino = u64::from_ne_bytes(*fid.first_chunk::<8>().ok_or(ESTALE)?);
    let state = state_by_ino(ino).ok_or(ESTALE)?;
    // `PIDFS_ATTR_BIT_EXIT` is set once the process is reaped, and its number may be
    // another one's then.
    let now = linux_tid_to_task_raw(state.pid).or_else(|| pid_to_task_raw(state.pid));
    let was = state.tid.load(core::sync::atomic::Ordering::Acquire);
    let is_there = now.is_some_and(|now| was == 0 || was == now);
    if !is_there || report_pid_to(task, state.pid) == 0 {
        return Err(ESTALE);
    }
    let file = TcbArc::new(PidFdFile::new(state));
    install(task, file, flags, fd::O_NONBLOCK | PIDFD_THREAD)
}

/// `open_by_handle_at(mount_fd, handle, flags)`.
pub(crate) fn sys_open_by_handle_at(ctx: &mut dyn TrapContext) {
    if let Err(errno) = open_by_handle(ctx) {
        ctx.set_return(errno_ret(errno));
    }
}

/// `handle_to_path` and `file_open_handle`. What it opens is in `ctx`.
fn open_by_handle(ctx: &mut dyn TrapContext) -> Result<(), i64> {
    const O_NOFOLLOW: u64 = 0o400000;
    let a = *ctx.args();
    let (mount_fd, from, flags) = (a.arg0 as i32, a.arg1, a.arg2);
    let task = current_task_id();
    let header = Header::read(from)?;
    let anchor = Anchor::of(task, mount_fd)?;
    if let Anchor::Kernel(PseudoFs::Pid, _) = anchor {
        let fd = open_process(task, &header, from, flags)?;
        ctx.set_return(SyscallReturn::ok(u64::from(fd)));
        return Ok(());
    }
    #[cfg(feature = "container")]
    if let Anchor::Kernel(PseudoFs::Ns, _) = anchor {
        let fd = open_namespace(task, &header, &header.bytes(from)?, flags)?;
        ctx.set_return(SyscallReturn::ok(u64::from(fd)));
        return Ok(());
    }
    let mut accept = may_decode(task, mount_fd, flags)?;
    let fid = header.bytes(from)?;
    accept.below |= header.connectable;
    accept.dir_only |= header.is_dir;
    if let Anchor::Kernel(on, file) = anchor {
        // The kernel's other filesystems find no file by a handle.
        let file = file.filter(|_| on == PseudoFs::Shm && !accept.below && !accept.dir_only);
        let opened = file.ok_or(ESTALE)?.description;
        let found = file_handle::find_memfd(header.kind, &fid).ok_or(ESTALE)?;
        open_nameless(ctx, task, (found, opened), flags);
        return Ok(());
    }
    match find_file(task, mount_fd, header.kind, &fid, &accept)? {
        // `file_open_root`: the file itself, with the flags of an open.
        Found::At(path) => {
            let flags = (flags & !O_CREAT) | O_NOFOLLOW;
            open_build_flags(flags)?;
            let path = name_for(task, &path);
            let start = WalkStart::at(&path, None);
            open_impl(ctx, path, start, flags, 0, 0, 0);
        }
        Found::Open(file, opened, _) => open_nameless(ctx, task, (file, opened), flags),
    }
    Ok(())
}
