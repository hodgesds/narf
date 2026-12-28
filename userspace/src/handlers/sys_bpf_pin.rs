// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `bpf(2)` — `BPF_OBJ_PIN` (6) and `BPF_OBJ_GET` (7).
//!
//! Pinning is what lets a BPF object outlive the process that made it. A
//! loader creates a map, pins it at `/sys/fs/bpf/…`, and exits; a later process
//! reopens the *same* map by path. Every real loader — libbpf, `bpftool`,
//! systemd's `BPFProgram=` units — is built on that handoff, so it is the
//! difference between `bpf(2)` being usable by one process and being usable as
//! a system service.
//!
//! ## The reference model
//!
//! An object's lifetime is `Arc`-counted, and there are exactly two kinds of
//! holder:
//!
//! ```text
//!   Arc<ProgFile|LinkFile>, Arc<BpfMap>
//!     ├─ fd table entry   (one strong ref per open fd)
//!     └─ BpfPin in bpffs  (one strong ref per pinned name)
//! ```
//!
//! A map is held through a `MapFile`, and each descriptor and each pin has one of
//! its own.
//!
//! `BPF_OBJ_PIN` clones the fd's `Arc` into a [`narf_filesystem::bpffs::BpfPin`];
//! `BPF_OBJ_GET` clones the pin's `Arc` into a new fd. Neither is a copy of the
//! object — both name one allocation — so closing every fd while a pin exists
//! leaves the object fully alive and reachable, and `unlink`ing the last pin
//! while no fd is open frees it. A `Weak` in the pin would break the first
//! half; a pin that never dropped would break the second.
//!
//! `sys_bpf`'s gate refuses the whole syscall to an unprivileged task. Within
//! it a pin is a file: making one needs write permission on its directory
//! (`vfs_mkobj` -> `may_create`), and opening one needs what the access asked
//! for needs of its mode, owner and capabilities (`bpf_obj_do_get` ->
//! `path_permission`). A pin is the `fsuid`'s who made it, mode 0600.
//!
//! ## Errnos, and where Linux puts them
//!
//! | condition                                | errno   | Linux site |
//! |------------------------------------------|---------|------------|
//! | `bpf_fd` names nothing                    | EBADF   | `bpf_prog_get` |
//! | `bpf_fd` names a non-BPF (or BTF) fd      | EINVAL  | `bpf_fd_probe_obj` |
//! | bad `pathname` pointer                    | EFAULT  | `getname` |
//! | a parent path component is missing        | ENOENT  | `user_path_create` |
//! | the target directory is not bpffs         | EPERM   | `bpf_obj_do_pin` |
//! | the name is already taken (`PIN`)         | EEXIST  | `user_path_create` |
//! | the directory may not be written (`PIN`)  | EACCES  | `may_create` |
//! | the path is not a pin (`GET`)             | EACCES  | `bpf_inode_type` |
//! | the pin's mode refuses the access (`GET`) | EACCES  | `path_permission` |
//! | the path does not exist (`GET`)           | ENOENT  | `user_path_at` |
//! | reserved `file_flags` / stray `path_fd`   | EINVAL  | `CHECK_ATTR` |
//! | relative path + bad `path_fd`              | EBADF   | `user_path_at` |
//! | relative path + non-directory `path_fd`    | ENOTDIR | `user_path_at` |
//!
//! One deliberate ordering divergence: Linux's `user_path_create` reports
//! `EEXIST` *before* the "is this bpffs?" check, so pinning onto an existing
//! name in a tmpfs directory is `EEXIST` there and `EPERM` here. Reproducing
//! Linux's order would mean a generic existence probe running ahead of the
//! bpffs downcast. In bpffs the name is looked up before the directory's
//! permission is asked for, as there; `BpfDir::pin_object` checks it once more
//! for a pin made in between.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

use alloc::sync::Arc;

use crate::perf_event::bpf_link::PerfEventLinkFile;
use narf_bpf::link::LinkFile;
use narf_bpf::map::MapFile;
use narf_bpf::prog::ProgFile;
use narf_filesystem::bpffs::{as_bpf_dir, BpfDir};

/// `union bpf_attr`, zero-extended. Same rule and bound as `sys_bpf.rs`.
const ATTR_BUF: usize = 256;

/// `PATH_MAX`.
const PATH_MAX: usize = 4096;

// `struct { … }` (BPF_OBJ_* commands) field offsets within `union bpf_attr`:
//
//     __aligned_u64 pathname;    /*  0 */
//     __u32         bpf_fd;      /*  8 */
//     __u32         file_flags;  /* 12 */
//     __s32         path_fd;     /* 16 */
const OB_PATHNAME: usize = 0;
const OB_BPF_FD: usize = 8;
const OB_FILE_FLAGS: usize = 12;
const OB_PATH_FD: usize = 16;
/// `offsetofend(union bpf_attr, path_fd)` — where `CHECK_ATTR(BPF_OBJ)` starts
/// requiring zeroes.
const OB_END: usize = 20;

/// `BPF_F_RDONLY` / `BPF_F_WRONLY` — a mode restriction on the fd `OBJ_GET`
/// returns.
const BPF_F_RDONLY: u32 = 1 << 3;
const BPF_F_WRONLY: u32 = 1 << 4;
/// `BPF_F_PATH_FD` — resolve `pathname` relative to `path_fd` rather than cwd.
const BPF_F_PATH_FD: u32 = 1 << 14;

fn u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn u64_at(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

/// Copy the caller's `union bpf_attr` into a zeroed buffer of our own.
fn read_attr(attr_uptr: u64, size: usize) -> Result<[u8; ATTR_BUF], i64> {
    if attr_uptr == 0 || size == 0 || size > ATTR_BUF {
        return Err(-EINVAL);
    }
    let mut buf = [0u8; ATTR_BUF];
    // SAFETY: caller-supplied pointer, range-validated inside `copy_from_user`,
    // which opens and closes the SMAP window and converts a fault into
    // `Err(EFAULT)` rather than a kernel panic.
    unsafe { copy_from_user(&mut buf[..size], attr_uptr) }.map_err(|e| -(e as i64))?;
    Ok(buf)
}

/// Linux's `CHECK_ATTR`: every `bpf_attr` byte past the command's last field
/// must be zero, so a future kernel that adds a field there can tell a caller
/// which meant it from one that sent stack garbage.
fn check_attr_tail(attr: &[u8; ATTR_BUF], size: usize) -> Result<(), i64> {
    if size > OB_END && attr[OB_END..size].iter().any(|b| *b != 0) {
        return Err(-EINVAL);
    }
    Ok(())
}

/// The `pathname` / `file_flags` / `path_fd` validation both commands share,
/// returning the resolved absolute path.
///
/// `extra_flag_mask` is the set of flags the command tolerates at all
/// (`CHECK_ATTR`'s `~mask` test); everything outside it is `EINVAL`.
fn common_path(attr: &[u8; ATTR_BUF], size: usize, allowed_flags: u32) -> Result<CheckedPath, i64> {
    check_attr_tail(attr, size)?;

    let file_flags = u32_at(attr, OB_FILE_FLAGS);
    if file_flags & !allowed_flags != 0 {
        return Err(-EINVAL);
    }
    // Linux: "path_fd has to be accompanied by BPF_F_PATH_FD". A stray
    // `path_fd` with the flag clear is garbage, not a silently-ignored field.
    if file_flags & BPF_F_PATH_FD == 0 && u32_at(attr, OB_PATH_FD) != 0 {
        return Err(-EINVAL);
    }
    let path_uptr = u64_at(attr, OB_PATHNAME);
    // `copy_user_cstr` walks user memory a page at a time looking for the NUL;
    // bulk-reading `PATH_MAX` would fault on a path that ends near the end of
    // a mapping. A null pointer, a fault, or a missing NUL all land here.
    let raw = copy_user_cstr_checked(path_uptr, PATH_MAX).map_err(|e| -e)?;
    // `path_fd` is signed in the UAPI. With the flag clear Linux substitutes
    // AT_FDCWD; with it set, ordinary openat(2) rules apply. In particular an
    // absolute path ignores even an invalid fd, while a relative path returns
    // EBADF or ENOTDIR before filesystem lookup. `walk_path_at` is shared
    // with the other *at handlers, so this cannot drift into a BPF-only path
    // interpretation.
    const AT_FDCWD: i64 = -100;
    let path_fd = if file_flags & BPF_F_PATH_FD != 0 {
        i64::from(u32_at(attr, OB_PATH_FD) as i32)
    } else {
        AT_FDCWD
    };
    walk_path_at(current_task_id(), path_fd, &raw)
}

/// Which BPF object class an fd holds, if any.
///
/// Linux's `bpf_fd_probe_obj` tries program, then map, then link, and returns
/// `-EINVAL` when the fd is none of them. A BTF fd is deliberately *not* in
/// that list — a BTF blob has no pinned representation on Linux either — so it
/// falls through to the same `EINVAL` as an ordinary file fd.
// LINUX-GAP: `BPF_OBJ_PIN` of a BTF fd is `EINVAL` on Linux and here.
fn is_pinnable(ops: &TcbArc<dyn narf_filesystem::FileOps>) -> bool {
    let Some(any) = ops.as_any() else {
        return false;
    };
    any.downcast_ref::<ProgFile>().is_some()
        || any.downcast_ref::<MapFile>().is_some()
        || is_link(any)
}

fn is_link(any: &dyn core::any::Any) -> bool {
    any.is::<LinkFile>() || any.is::<PerfEventLinkFile>()
}

/// Run `f` against the bpffs directory that owns `path`'s last component.
///
/// `Err(-ENOENT)` when the parent path resolves to nothing, `Err(-EPERM)` when
/// it resolves to a directory that is not bpffs — Linux's
/// `dir->i_op != &bpf_dir_iops` arm.
fn with_bpf_parent<R>(path: &str, f: impl FnOnce(&BpfDir, &str) -> R) -> Result<R, i64> {
    // The caller's mount namespace, matching `sys_unlink`: a pin created
    // against one view and dropped against another would leak.
    let outcome = current_resolve_parent_absolute(path, |_fs, dir, leaf| {
        as_bpf_dir(&*dir).map(|d| f(d, leaf))
    });
    match outcome {
        Some(Some(r)) => Ok(r),
        Some(None) => Err(-EPERM),
        None => Err(-ENOENT),
    }
}

pub(crate) fn bpf_obj_pin(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < OB_FILE_FLAGS + 4 {
        return -EINVAL;
    }

    // The fd is resolved BEFORE the path, matching `bpf_obj_pin_user`: a caller
    // probing with a bad fd must hear about the fd, not about its pathname.
    let fd = u32_at(&attr, OB_BPF_FD);
    let ops = match fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone())) {
        Some(Some(o)) => o,
        _ => return -EBADF,
    };
    if !is_pinnable(&ops) {
        return -EINVAL;
    }

    // Linux's `bpf_obj_pin` tolerates only `BPF_F_PATH_FD` here.
    let path = match common_path(&attr, size, BPF_F_PATH_FD) {
        Ok(p) => p,
        Err(e) => return e,
    };

    // `bpf_obj_do_pin` -> `security_path_mknod`.
    if crate::landlock::restricts_files(current_task_id()) {
        let kind = narf_filesystem::FileType::File;
        let allowed = current_resolve_parent_absolute(&path, |_fs, parent, _leaf| {
            crate::landlock::path_make(current_task_id(), &path, &*parent, kind)
        });
        match allowed {
            Some(Ok(())) => {}
            Some(Err(errno)) => return -errno,
            None => return -ENOENT,
        }
    }

    // `pin_object` takes a strong reference; the fd keeps its own. This clone
    // IS the pin's reference — the object now outlives `close(fd)`. A map's pin
    // is of the map and not of the file, as in Linux: what goes when the file
    // closes, like the elements of a perf event array, must not wait for it.
    let pinned: TcbArc<dyn narf_filesystem::FileOps> =
        match ops.as_any().and_then(|any| any.downcast_ref::<MapFile>()) {
            Some(file) => Arc::new(MapFile::with_access(file.map(), file.access())),
            None => Arc::clone(&ops),
        };
    let made = with_bpf_parent(&path, |dir, leaf| {
        // `filename_create` looks the name up before `vfs_mkobj` asks for the
        // permission to make it.
        if dir.has_entry(leaf) {
            return Err(-EEXIST);
        }
        may_create_in(dir, current_task_id())
            .map(|()| dir.pin_object(leaf, Arc::clone(&pinned), current_fs_ids()))
    });
    match made.and_then(core::convert::identity) {
        Ok(Ok(_pin)) => 0,
        Ok(Err(narf_filesystem::FsError::Busy)) => -EEXIST,
        // An empty / `.` / `..` / slash-bearing leaf. `resolve_parent_absolute`
        // already rejects most of these by returning `None`; the rest are
        // `EINVAL`, as Linux's `lookup_one_qstr_excl` reports for a bad final
        // component.
        Ok(Err(_)) => -EINVAL,
        Err(e) => e,
    }
}

pub(crate) fn bpf_obj_get(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < OB_FILE_FLAGS + 4 {
        return -EINVAL;
    }
    // Linux: `attr->bpf_fd != 0` is `EINVAL` — this command takes no fd, and a
    // non-zero one means the caller filled in the wrong union member.
    if u32_at(&attr, OB_BPF_FD) != 0 {
        return -EINVAL;
    }

    let file_flags = u32_at(&attr, OB_FILE_FLAGS);
    let access = match super::map_access_from_flags(file_flags) {
        Ok(a) => a,
        Err(e) => return e,
    };
    // `bpf_obj_do_get`: `user_path_at(.., LOOKUP_FOLLOW, ..)`.
    let path = common_path(&attr, size, BPF_F_RDONLY | BPF_F_WRONLY | BPF_F_PATH_FD)
        .and_then(CheckedPath::follow);
    let path = match path {
        Ok(p) => p,
        Err(e) => return e,
    };
    // Two failure shapes, and Linux distinguishes them: a path that does not
    // resolve is `ENOENT` (`user_path_at`), a path that resolves to something
    // which is not a BPF object is `EACCES` (`bpf_inode_type`). Collapsing them
    // would make a loader's probe for a pin indistinguishable from a probe that
    // landed on a directory.
    let pin = match with_bpf_parent(&path, |dir, leaf| (dir.pin(leaf), dir.has_entry(leaf))) {
        Ok((Some(pin), _)) => pin,
        // Present but not a pin (a bpffs subdirectory).
        Ok((None, true)) => return -EACCES,
        Ok((None, false)) => return -ENOENT,
        // Not bpffs at all. `with_bpf_parent` reports that as the `EPERM` a
        // *pin* wants; for `OBJ_GET` the equivalent Linux answer depends on
        // whether the path exists, so re-ask the generic VFS.
        Err(e) if e == -EPERM => {
            return if path_exists(&path) { -EACCES } else { -ENOENT };
        }
        Err(e) => return e,
    };
    // `path_permission(&path, ACC_MODE(flags))`: `bpf_get_file_flag` makes the
    // access O_RDWR where neither flag is given.
    let want_read = file_flags & BPF_F_WRONLY == 0;
    let want_write = file_flags & BPF_F_RDONLY == 0;
    if let Err(errno) = may_open_inode(current_task_id(), &*pin, want_read, want_write) {
        return -errno;
    }
    let obj = pin.object();

    // A pin holds the object, not the access mode of the fd that created it.
    // Reopening a map therefore gets a fresh `MapFile` with this call's mode.
    // Linux ignores these mode flags for programs and refuses them for links.
    if let Some(map_file) = obj.as_any().and_then(|any| any.downcast_ref::<MapFile>()) {
        return super::install_map_fd(map_file.map(), access);
    }
    if obj.as_any().is_some_and(is_link) && file_flags & (BPF_F_RDONLY | BPF_F_WRONLY) != 0 {
        return -EINVAL;
    }

    // A *new fd holding its own reference*: the object now survives this fd's
    // close only if the pin (or another fd) still holds it.
    let task = current_task_id();
    match fd::install(
        task,
        crate::fd::FdEntry {
            ops: obj,
            offset: 0,
            // As `bpf_prog_new_fd` / `bpf_map_new_fd`: `O_CLOEXEC`, because a
            // leaked bpf fd is a leaked capability.
            flags: crate::fd::FD_CLOEXEC,
            status_flags: 0,
        },
    ) {
        Some(n) => {
            super::note_bpf_opener(task, n);
            n as i64
        }
        None => -EMFILE,
    }
}

/// Whether an absolute path names anything at all, of any type.
///
/// Only reached for a path whose parent is *not* bpffs, to tell Linux's
/// `EACCES` ("that exists, and is not a BPF object") from `ENOENT`.
fn path_exists(path: &str) -> bool {
    current_resolve_parent_absolute(path, |_fs, dir, leaf| {
        // Opening what is there is `EACCES` then, as anything behind it is.
        !dir.admits_caller()
            || poll_blocking(dir.lookup_async(leaf))
                .map(|r| r.is_ok())
                .unwrap_or(false)
            || poll_blocking(dir.lookup_dir_async(leaf))
                .map(|r| r.is_ok())
                .unwrap_or(false)
    })
    .unwrap_or(false)
}
