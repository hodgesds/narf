// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// FD mount-root identity checked against Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
// fs/stat.c::vfs_statx_fd and include/linux/fs.h::file::f_path. Pin the
// inode operations and retained description in the same fd-table lookup.
// Cold pressure diagnostics only observe already-failed vfs_statx lookups.
// Followed executable magic links use the retained target mount facts, as
// fs/proc/base.c::proc_exe_link and fs/stat.c::vfs_statx use the jumped path.
#[allow(unused_imports)]
use super::*;

/// `include/uapi/linux/stat.h`: `STATX__RESERVED 0x80000000U` — held back for
/// a future `struct statx` field. `do_statx` rejects it so that a binary
/// built against a newer header cannot silently get a short answer.
const STATX_RESERVED: u32 = 0x8000_0000;

/// `fs/stat.c::SYSCALL_DEFINE5(statx)` and the two helpers it dispatches to
/// fix both the errnos and the order they are decided in:
///
/// ```text
///     CLASS(filename_maybe_null, name)(filename, flags);
///     if (!name && dfd >= 0)
///             return do_statx_fd(dfd, flags & ~AT_NO_AUTOMOUNT, mask, buffer);
///     return do_statx(dfd, name, flags, mask, buffer);
///
/// int do_statx(...)                             /* and do_statx_fd, identically */
/// {
///         if (mask & STATX__RESERVED)                        return -EINVAL;
///         if ((flags & AT_STATX_SYNC_TYPE) == AT_STATX_SYNC_TYPE) return -EINVAL;
///         error = vfs_statx(dfd, filename, flags, &stat, mask);
///         if (error) return error;
///         return cp_statx(&stat, buffer);        /* copy_to_user → -EFAULT */
/// }
///
/// static int vfs_statx(...)
/// {
///         if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH |
///                       AT_STATX_SYNC_TYPE))                 return -EINVAL;
///         error = filename_lookup(dfd, filename, lookup_flags, &path, NULL);
///         ...
/// }
/// ```
///
/// So: the mask and sync-type checks come first — a reserved mask bit beats
/// ENOENT on a missing path, and beats EFAULT on the pathname pointer too,
/// because `getname()`'s error is only surfaced later by `filename_lookup`.
/// The destination buffer is inspected last, in `cp_statx`. And the
/// descriptor branch (`do_statx_fd` → `vfs_statx_fd`) never reaches
/// `vfs_statx`, so it does NOT validate `flags` at all — only the fd's
/// existence, as -EBADF.
///
/// Getting the numbers right matters most on the lookup arm: musl and glibc
/// implement `stat()`/`lstat()`/`fstatat()` on top of `statx` where it is
/// available, so a bare -1 here surfaces as errno 1 = EPERM for every
/// "does this file exist?" probe in userspace — PATH search over a
/// `:`-separated list, a config-file cascade (`/etc/x` then `~/.x`), and
/// every "create it if it is not there" path. Those all key on ENOENT and
/// treat EPERM as a hard, reportable error.
pub(crate) fn sys_statx(ctx: &mut dyn TrapContext) {
    use linux_compat::*;
    let args = *ctx.args();
    // Linux ABI: `int statx(int dirfd, const char *path, int flags,
    // unsigned int mask, struct statx *buf)`. arg2/3/4/5 shift left
    // by one slot now that arg2 is `flags` (not the old NARF-native
    // `path_len`). Widths match the kernel prototype: `int dfd`,
    // `unsigned flags`, `unsigned int mask`.
    let dirfd = args.arg0 as i32;
    let path_uptr = args.arg1;
    let flags = args.arg2 as u32;
    let mask = args.arg3 as u32;
    let out_ptr = args.arg4 as *mut Statx;

    // do_statx / do_statx_fd, before anything is resolved.
    if mask & STATX_RESERVED != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // AT_STATX_SYNC_TYPE is a 2-bit field; asking for FORCE_SYNC and
    // DONT_SYNC at once is contradictory, and only that combination is
    // rejected (each bit on its own is a legal sync mode).
    if flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // AT_EMPTY_PATH + empty path string → operate on dirfd directly.
    // We can detect "empty path" cheaply by reading just the first
    // byte; if it's NUL, no need to call copy_user_cstr. `getname_maybe_null`
    // also maps a NULL `filename` under AT_EMPTY_PATH to "empty".
    let empty = (flags & AT_EMPTY_PATH) != 0
        && (path_uptr == 0 || {
            let mut first = [0u8; 1];
            // SAFETY: `path_uptr` is the user path pointer; copy_from_user
            // range-validates it and SMAP-brackets the 1-byte read into `first`.
            // SAFETY: Valid memory or trusted environment
            unsafe { copy_from_user(&mut first, path_uptr) }.is_ok() && first[0] == 0
        });

    // Resolve to a FileOps. Three cases:
    //   1. empty + dirfd >= 0       → do_statx_fd: look up the fd, -EBADF if
    //                                  the table does not hold it. No flag
    //                                  validation on this branch.
    //   2. empty + dirfd == AT_FDCWD → LOOKUP_EMPTY resolves "" against the
    //                                  cwd; any other negative dirfd is
    //                                  -EBADF from path_init's fdget.
    //   3. otherwise                → vfs_statx: validate `flags`, then walk.
    // `walked_path` carries the resolved pathname out of the branch so the
    // failure arm can re-classify the walk (ENOENT vs ENOTDIR). The fd
    // branch has no pathname and never reaches that arm.
    // `fuse_getattr`: a caller that the filesystem does not admit is refused,
    // unless it asks for nothing (`request_mask` is `mask & STATX_ALL`).
    const STATX_ALL: u32 = 0xfff;
    let request = StatRequest::new(mask & STATX_ALL, flags);
    let mut refused = false;
    let mut failed = None;
    let (fs_stat, mnt_id, is_mount_root, walked_path) = if empty && dirfd >= 0 {
        let task = current_task_id();
        // Clone the FileOps out from under the fd-table lock before querying.
        // `owners()` on a procfs node reaches `proc_task_info` →
        // `with_table(same task)`, and this table lock is a non-reentrant
        // IrqSafeSpinLock, so querying inside the closure self-deadlocks (IF=0)
        // on `statx(AT_EMPTY_PATH)` of a `/proc/self` fd. Cloning the Arc also
        // shortens the critical section to a single refcount bump — the 5
        // read-only FileOps queries no longer run under the lock.
        let opened = fd::with_table(task, |t| {
            t.get(dirfd as u32)
                .map(|entry| entry.ops.clone())
                .zip(t.description(dirfd as u32))
        })
        .flatten();
        let Some((ops, description)) = opened else {
            ctx.set_return(errno_ret(EBADF));
            return;
        };
        refused = !ops.admits_caller();
        if !refused {
            if let Err(errno) = getattr(&*ops, request) {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
        let st = {
            let (uid, gid) = ops.owners();
            (
                ops.stat(),
                ops.ino(),
                ops.rdev(),
                uid,
                gid,
                ops.inode_attrs(),
            )
        };
        // The mount id of the mount this fd resides on. systemd's
        // path_is_root_at / fds_inode_and_mount_same compare STATX_MNT_ID to
        // distinguish a bind/pivoted root from the real root; absent it,
        // statx_mount_same returns -ENODATA and a service's mount-namespace
        // setup fails with 226/EXIT_NAMESPACE (systemd-udevd et al.).
        // The descriptor retains the opened dentry's mount-root bit with
        // that identity. systemd probes O_PATH descriptors using AT_EMPTY_PATH;
        // a later bind over the same pathname cannot change the old fd.
        // Retain the same description as the queried inode: a CLONE_FILES
        // sibling may close/reuse the descriptor number while queries run.
        let name = description.name();
        (
            Ok(st),
            crate::file_handle::kernel_mount_id(&*ops)
                .or_else(|| name.as_ref().and_then(|name| name.mount_id)),
            name.is_some_and(|name| name.mount_root),
            CheckedPath::unwalked(alloc::string::String::new()),
        )
    } else {
        // vfs_statx's flag gate. It precedes filename_lookup, so an unknown
        // flag bit outranks a missing path.
        const ALLOWED_FLAGS: u32 =
            AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE;
        if flags & !ALLOWED_FLAGS != 0 {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        const AT_FDCWD_I32: i32 = AT_FDCWD;
        let raw = if empty {
            // Reached only for a negative dirfd (the >= 0 case is above).
            if dirfd != AT_FDCWD_I32 {
                ctx.set_return(errno_ret(EBADF));
                return;
            }
            // LOOKUP_EMPTY against AT_FDCWD == the cwd itself.
            alloc::string::String::from(".")
        } else {
            // `getname()`: -EFAULT for an unreadable pointer,
            // -ENAMETOOLONG for a path at PATH_MAX with no terminator.
            match copy_user_cstr_checked(path_uptr, 4096) {
                Ok(s) => s,
                Err(errno) => {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
        };
        if raw.is_empty() {
            // A non-AT_EMPTY_PATH empty name never resolves.
            ctx.set_return(errno_ret(ENOENT));
            return;
        }
        // Honour a real directory fd (same shape as sys_readlinkat):
        // resolve a relative path against the directory backing `dirfd`.
        // systemd's chase() walks a path one component at a time via
        // statx(parent_dir_fd, name, AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH,
        // STATX_TYPE); without this branch every such lookup resolved
        // against the CWD instead and ENOENT'd (exec_setup_credentials'
        // mount-ns child → journald 243/EXIT_CREDENTIALS).
        //
        // `path_init` on a relative name: `fdget(nd->dfd)` failing is
        // -EBADF, and an anchor that is not a directory is -ENOTDIR — both
        // before any component is looked up. This used to fall back to a
        // CWD-relative lookup whenever the descriptor had no directory path,
        // so a closed or regular-file dirfd silently statted some other file.
        let task = current_task_id();
        let (effective, start) = match resolve_at_path_from(task, dirfd as i64, &raw) {
            Ok(path) => path,
            Err(errno) => {
                // resolve_at_path reports a negative errno.
                ctx.set_return(errno_ret(-errno));
                return;
            }
        };
        let start = if empty { WalkStart::cwd(task) } else { start };
        // `link_path_walk` sees `file/`, `file/.` and `file/../x` as written
        // (-ENOTDIR); a trailing slash also forces the final link to be
        // followed, so the proven directory is what gets described.
        // The walk goes from the cwd and re-roots under the task's chroot.
        let walked = walk_literal_path(task, &effective, start, PtraceCreds::Fs);
        let (mut walked, dir_named) = match walked {
            Ok(walked) => walked,
            Err(errno) => {
                pressure_ns_diag::report(
                    "statx-components",
                    -errno,
                    &effective,
                    u64::from(flags),
                    None,
                );
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        };
        // AT_SYMLINK_NOFOLLOW → describe the symlink itself (S_IFLNK),
        // not its target; otherwise follow like plain stat.
        let follow_final = flags & AT_SYMLINK_NOFOLLOW == 0;
        // A followed `/proc/<pid>/ns/<flavour>` link describes the nsfs
        // inode (see `stat_linux_path`).
        #[cfg(feature = "container")]
        let ns_stat = if follow_final {
            let proc_prefix = apply_chroot("/proc");
            let nsfd =
                match proc_namespace_fd_from_path(task, &walked, &proc_prefix, PtraceCreds::Fs) {
                    Ok(nsfd) => nsfd,
                    Err(errno) => {
                        ctx.set_return(errno_ret(errno));
                        return;
                    }
                };
            nsfd.map(|nsfd| {
                let (uid, gid) = narf_filesystem::FileOps::owners(&*nsfd);
                (
                    narf_filesystem::FileOps::stat(&*nsfd),
                    narf_filesystem::FileOps::ino(&*nsfd),
                    narf_filesystem::FileOps::rdev(&*nsfd),
                    uid,
                    gid,
                    narf_filesystem::FileOps::inode_attrs(&*nsfd),
                )
            })
        } else {
            None
        };
        #[cfg(not(feature = "container"))]
        let ns_stat = None;
        if ns_stat.is_none() && follow_final && !dir_named {
            walked = match walked.follow_to_open_file(true) {
                Ok(walked) => walked,
                Err(errno) => {
                    ctx.set_return(SyscallReturn::ok(errno as u64));
                    return;
                }
            };
        }
        let follow_final = walked.follows(follow_final || dir_named);
        let (st, executable_mount) = match ns_stat {
            Some(st) => (Ok(st), None),
            None => match stat_walked(&walked, follow_final, request) {
                Ok((st, landing)) => {
                    refused = landing.refused;
                    failed = landing.failed;
                    (Ok(st), landing.mount)
                }
                Err(error) => (Err(error), None),
            },
        };
        // An executable magic link changes the path being described. Never
        // combine its inode with the proc link's mount ID/root attribute.
        // Some((None, false)) deliberately retains an unknown target identity.
        let (mnt, is_mount_root) = executable_mount.unwrap_or_else(|| {
            // One covering-mount lookup returns both facts (#2901 D4b).
            // The old form paid two scans, one of which rebuilt the
            // whole mount list as a fresh Vec<String> on every statx.
            current_mount_identity_at(&walked)
                .map(|(id, root)| (Some(id), root))
                .unwrap_or((None, false))
        });
        (st, mnt, is_mount_root, walked)
    };

    let (s, ino, rdev, uid, gid, attrs) = match fs_stat {
        Ok(tuple) => tuple,
        Err(error) => {
            // File doesn't exist — report ENOENT, not the bare -1 sentinel
            // (which musl maps to EPERM). Callers that probe for a path's
            // existence (e.g. libwayland's wl_socket_lock, which only
            // proceeds when stat() of the socket path returns ENOENT) need
            // the real errno.
            // filename_lookup also yields -ENOTDIR, -ELOOP and -EACCES.
            // The resolver reports no reason, so the walk is re-classified
            // after the fact — see `path_lookup_errno`.
            let errno = path_lookup_errno(&walked_path, Some(error));
            pressure_ns_diag::report("statx-lookup", errno, &walked_path, u64::from(flags), None);
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    if refused && mask & STATX_ALL != 0 {
        failed = Some(EACCES);
    }
    if let Some(errno) = failed {
        ctx.set_return(errno_ret(errno));
        return;
    }
    // dev_t (Linux `new_encode_dev`: minor bits 8+ live at bit 20) →
    // statx major/minor (`new_decode_dev`). Minors above 255 are real:
    // usbfs's `(bus - 1) * 128 + dev - 1` passes 255 from bus 3 on.
    let (rdev_major, rdev_minor) = (
        ((rdev & 0xfff00) >> 8) as u32,
        ((rdev & 0xff) | ((rdev >> 12) & 0xfff00)) as u32,
    );

    let ftype_bits: u16 = match s.mode.file_type {
        narf_filesystem::FileType::File => 0o100000,
        narf_filesystem::FileType::Dir => 0o040000,
        narf_filesystem::FileType::Symlink => 0o120000,
        narf_filesystem::FileType::Special => 0o020000,
        narf_filesystem::FileType::Block => 0o060000,
        narf_filesystem::FileType::Socket => 0o140000,
        narf_filesystem::FileType::Fifo => 0o010000,
    };
    let mode_word: u16 = ftype_bits | (s.mode.perms & 0o7777);

    let stamp = |ns| {
        let (tv_sec, tv_nsec) = narf_filesystem::wall_ns_split(ns);
        StatxTimestamp {
            tv_sec,
            tv_nsec,
            __reserved: 0,
        }
    };
    let (atime, mtime, ctime) = shown_times(s, &attrs);

    // Honour the request mask but only advertise what we filled.
    // STATX_BASIC_STATS = type|mode|nlink|uid|gid|atime|mtime|
    // ctime|ino|size|blocks. Every one of those is filled; atime is real
    // on a filesystem that tracks it and mirrors mtime on one that does
    // not, which is also what a `noatime` mount looks like.
    //
    // LINUX-GAP: past the STATX__RESERVED rejection above, `mask` is
    // advisory here — the handler computes the same fields whatever is
    // requested and reports them all in stx_mask. Linux permits returning
    // MORE than was asked for (and systemd relies on that for STATX_MNT_ID,
    // below), but it also clears result_mask bits it could not fill, whereas
    // NARF has no source for STATX_BTIME, nor for STATX_DIOALIGN but on a
    // block device, and simply never advertises them. A caller asking only
    // for STATX_BTIME therefore gets a successful statx with that bit clear
    // rather than an error — which is legal, just less informative than
    // Linux.
    let filled = STATX_TYPE
        | STATX_MODE
        | STATX_NLINK
        | STATX_UID
        | STATX_GID
        | STATX_INO
        | STATX_SIZE
        | STATX_BLOCKS
        | STATX_MTIME
        | STATX_CTIME
        | STATX_ATIME
        | STATX_MNT_ID;
    // A mount ID is cheap once path resolution has identified the covering
    // mount, and Linux is permitted to return fields beyond the request.
    // systemd intentionally asks only for STATX_TYPE|STATX_INO while deciding
    // whether API filesystems are already mounted, then requires MNT_ID in
    // the reply to make that decision. Advertising it only when explicitly
    // requested made every such probe fail with EUNATCH despite statx(2)
    // itself succeeding.
    let mnt_id_mask = if mnt_id.is_some() { STATX_MNT_ID } else { 0 };
    // Linux advertises STATX_ATTR_MOUNT_ROOT support even when the queried
    // object is not a mount root, and sets the value bit only for the root of
    // the visible mount. systemd 258 uses this attribute (rather than an
    // extra mountinfo scan) for its early API-filesystem mount probe.
    // `vfs_getattr_nosec` advertises automounts and DAX likewise, which no
    // inode here has.
    // `bdev_statx`, which the block node itself knows nothing of.
    let disk = (s.mode.file_type == narf_filesystem::FileType::Block)
        .then(|| narf_filesystem::block_node::limits_of(rdev))
        .flatten();
    let align = disk.filter(|_| mask & STATX_DIOALIGN != 0);
    let out = Statx {
        stx_blksize: disk.map_or(4096, |limits| limits.io_min),
        // `STATX_ATTR_IMMUTABLE` and the like have the bits of `FS_*_FL`.
        stx_attributes: u64::from(attrs.flags.unwrap_or(0) & attrs.statx_flags)
            | if is_mount_root {
                STATX_ATTR_MOUNT_ROOT
            } else {
                0
            },
        stx_mode: mode_word,
        stx_size: s.size,
        stx_blocks: s.blocks,
        stx_mtime: stamp(mtime),
        stx_ctime: stamp(ctime),
        stx_atime: stamp(atime),
        // Every FileOps reports its inode (filesystem::inode_id); there is
        // no synthetic fallback, which aliased same-size files and changed
        // whenever a file did.
        stx_ino: ino,
        // `tracked`, not `nlink != 0`: an O_TMPFILE inode has zero links
        // until `linkat` names it, and that zero is meaningful.
        stx_nlink: if attrs.tracked { attrs.nlink } else { 1 },
        stx_uid: uid_to_user(current_task_id(), uid),
        stx_gid: gid_to_user(current_task_id(), gid),
        stx_rdev_major: rdev_major,
        stx_rdev_minor: rdev_minor,
        stx_mnt_id: mnt_id.unwrap_or(0),
        stx_dio_mem_align: align.map_or(0, |limits| limits.dma_align),
        stx_dio_offset_align: align.map_or(0, |limits| limits.logical),
        // `st_dev` split into the major/minor statx reports separately.
        stx_dev_major: ((attrs.dev >> 8) & 0xfff) as u32,
        stx_dev_minor: ((attrs.dev & 0xff) | ((attrs.dev >> 12) & !0xff)) as u32,
        stx_attributes_mask: u64::from(attrs.statx_flags)
            | STATX_ATTR_AUTOMOUNT
            | STATX_ATTR_MOUNT_ROOT
            | STATX_ATTR_DAX,
        stx_mask: (filled
            & if mask == 0 {
                filled
            } else {
                mask | STATX_BASIC_STATS & filled
            })
            | mnt_id_mask
            | align.map_or(0, |_| STATX_DIOALIGN),
        ..Default::default()
    };
    // `fuse_getattr` gives the refused caller `st_dev` and a `result_mask` of
    // 0, and `vfs_statx_path` adds what the mount knows.
    let out = if refused {
        Statx {
            stx_mask: mnt_id_mask,
            stx_attributes: out.stx_attributes,
            stx_attributes_mask: out.stx_attributes_mask,
            stx_dev_major: out.stx_dev_major,
            stx_dev_minor: out.stx_dev_minor,
            stx_mnt_id: out.stx_mnt_id,
            ..Default::default()
        }
    } else {
        out
    };

    // cp_statx's arm: the destination is inspected only now, after the mask,
    // the flags and the lookup have all been accepted.
    if out_ptr.is_null() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // SAFETY: Statx is repr(C) POD; bytes are valid for read.
    let bytes: &[u8] = unsafe {
        core::slice::from_raw_parts(
            &out as *const Statx as *const u8,
            core::mem::size_of::<Statx>(),
        )
    };
    // SAFETY: `out_ptr` is the user statx buffer (null-checked above);
    // copy_to_user range-validates it and SMAP-brackets the write of `bytes`.
    // SAFETY: Valid memory or trusted environment
    if unsafe { copy_to_user(out_ptr as u64, bytes) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}
