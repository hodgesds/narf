// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// File-mount root classification checked against Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
// fs/namespace.c::clone_mnt/__do_loopback/graft_tree. NARF keeps the
// source inode through its own FileMount adapter; this repair copies no C.
// Cold pressure diagnostics also preserve do_mount/path_mount failure ordering.
#[allow(unused_imports)]
use super::*;

fn current_file_exists(path: &str) -> bool {
    current_resolve_absolute(path, |fs, root, rel| {
        if rel.is_empty() {
            return fs.root_file().is_some();
        }
        matches!(
            poll_blocking(narf_filesystem::resolve_async_dentry_nofollow(root, rel)),
            Some(Ok(_))
        )
    })
    .unwrap_or(false)
}

/// Does `target` name something `mount(2)` could graft onto?
///
/// `do_mount` resolves the target with `user_path_at` before calling
/// `path_mount`, so a target that does not resolve is -ENOENT and nothing
/// else runs. NARF's mount table is flat, so "resolves" means any of: a
/// directory, an existing file (binding a file onto a file is legal — see
/// `graft_tree`), or a path that is already a mount point.
fn mount_target_exists(target: &str) -> bool {
    current_mount_list().iter().any(|mount| mount == target)
        || resolve_dir_absolute(target).is_some()
        || current_file_exists(target)
}

/// `MS_REMOUNT`, the tail of `path_mount` (`fs/namespace.c`):
///
/// ```text
/// /* The default atime for remount is preservation */
/// if ((flags & MS_REMOUNT) &&
///     ((flags & (MS_NOATIME | MS_NODIRATIME | MS_RELATIME |
///                MS_STRICTATIME)) == 0)) {
///         mnt_flags &= ~MNT_ATIME_MASK;
///         mnt_flags |= path->mnt->mnt_flags & MNT_ATIME_MASK;
/// }
/// sb_flags = flags & (SB_RDONLY | SB_SYNCHRONOUS | SB_MANDLOCK | SB_DIRSYNC |
///                     SB_SILENT | SB_POSIXACL | SB_LAZYTIME | SB_I_VERSION);
/// if ((flags & (MS_REMOUNT | MS_BIND)) == (MS_REMOUNT | MS_BIND))
///         return do_reconfigure_mnt(path, mnt_flags);
/// if (flags & MS_REMOUNT)
///         return do_remount(path, sb_flags, mnt_flags, data_page);
/// ```
///
/// Both halves open with `if (!path_mounted(path)) return -EINVAL;` — a
/// remount names a mount, and "mount point not mounted or bad option" is
/// util-linux's text for exactly that -EINVAL — and `if
/// (!can_change_locked_flags(mnt, mnt_flags)) return -EPERM;`. runc and crun
/// answer that one by asking again with the flags `statfs` reports.
/// `do_reconfigure_mnt` only replaces the attachment's flags. `do_remount`
/// reconfigures the SUPERBLOCK first — `fs_context_for_reconfigure(dentry,
/// sb_flags, MS_RMT_MASK)`, then `parse_monolithic_mount_data(fc, data)` (the
/// generic `ro`/`rw`/`sync` keys, then the filesystem's own), then
/// `reconfigure_super` — and sets the mount's flags only once that succeeded.
///
/// This used to write the flags before looking at `data`, so a remount the
/// filesystem refused still changed the mount, and any `data` at all went
/// to the filesystem whole: ext4 had no reconfigure, so `mount -o remount /`
/// with fstab's options was -EINVAL and systemd-remount-fs failed on every
/// boot.
fn remount(target: &str, flags: u64, mnt_flags: u64, data: &str) -> Result<(), i64> {
    use narf_filesystem::{mnt_flags as mnt, sb_flags as sb};
    let target = if target.len() > 1 {
        target.trim_end_matches('/')
    } else {
        target
    };
    // `path_mounted`.
    let Some(current) = current_mount_flags_exact(target) else {
        return Err(EINVAL);
    };
    let mut mnt_flags = mnt_flags;
    if flags & (MS_NOATIME | MS_NODIRATIME | MS_RELATIME | MS_STRICTATIME) == 0 {
        mnt_flags = (mnt_flags & !mnt::ATIME_MASK) | (current & mnt::ATIME_MASK);
    }
    if !mnt::may_change(current, mnt_flags) {
        return Err(EPERM);
    }
    if flags & MS_BIND == 0 {
        let fs = current_fs_arc_at(target).ok_or(EINVAL)?;
        // `fs_context_for_reconfigure(..., sb_flags, MS_RMT_MASK)`: the
        // legacy call restates every reconfigurable superblock flag.
        let mut sb_flags = flags
            & (MS_RDONLY
                | MS_SYNCHRONOUS
                | MS_MANDLOCK
                | MS_DIRSYNC
                | MS_SILENT
                | MS_POSIXACL
                | MS_LAZYTIME
                | MS_I_VERSION);
        let mut sb_mask = sb::RMT_MASK;
        let (set, clear, fs_options) = crate::mount_api::split_monolithic_options(data);
        sb_flags = (sb_flags | set) & !clear;
        sb_mask |= set | clear;
        // LINUX-GAP: a parameter the filesystem does not know is -EINVAL there
        // before the caller's authority over the superblock is asked about.
        crate::mount_api::reconfigure_super(&fs, sb_flags, sb_mask, &fs_options)?;
    }
    // `set_mount_attributes`.
    match current_change_mount_flags(target, false, &|_| mnt_flags) {
        Ok(()) => Ok(()),
        Err(narf_filesystem::FsError::OperationNotPermitted) => Err(EPERM),
        Err(_) => Err(EINVAL),
    }
}

/// `path` positively resolves to something that is not a directory.
fn target_is_non_dir(path: &str) -> bool {
    resolve_dir_absolute(path).is_none() && current_file_exists(path)
}

/// `user_path_at(AT_FDCWD, name, LOOKUP_FOLLOW)` of a mount's source or target,
/// in host coordinates. Errors are negative errnos.
///
/// `mount(2)` resolves symlinks in both. Fedora's `/var/mail -> spool/mail` is
/// one ordinary example: binding the link inode as a file mount makes later
/// namespace remounts fail instead of binding the directory it names. A
/// `/proc/self/fd/N` magic link leads to its descriptor's file; other procfs
/// magic links are left to the procfs-specific resolver.
///
/// The path is all that is returned. The mount table is keyed by it, and is to be
/// asked what is there now, not where the walk ended.
fn walk_mount_path(name: &str, end: MountEnd) -> Result<alloc::string::String, i64> {
    let task = current_task_id();
    let walked = walk_path(task, name, WalkStart::default())?;
    let is_fd_link = matches!(walked.link_at_end(), Some((_, OpenLink::Fd(_))));
    if walked.starts_with("/proc/") && walked.is_in_procfs() && !is_fd_link {
        return Ok(walked.into_path());
    }
    match end {
        MountEnd::Source => Ok(walked.follow()?.into_path()),
        MountEnd::Point => mount_point_of(walked),
        MountEnd::Mounted => {
            let followed = walked.follow_to_open_file(false)?;
            if open_file_at(&followed).is_none() {
                return Ok(followed.into_path());
            }
            // `may_mount`, then `path_mounted`: no name leads to the file, so it is
            // the root of no mount that the table has.
            Err(if mount_admin(task) { -EINVAL } else { -EPERM })
        }
    }
}

/// The flags of `mount(2)` without the legacy magic number, which has bits of others.
fn without_magic(flags: u64) -> u64 {
    if flags & MS_MGC_MSK == MS_MGC_VAL {
        flags & !MS_MGC_MSK
    } else {
        flags
    }
}

/// Whether `mount(2)` with `flags` changes the mount that is at the target.
fn changes_mount(flags: u64) -> bool {
    flags & MS_REMOUNT != 0 || (flags & MS_PROPAGATION != 0 && flags & MS_BIND == 0)
}

/// What a path given to `mount(2)` is to be.
#[derive(Clone, Copy)]
enum MountEnd {
    Source,
    /// What the new mount goes on.
    Point,
    /// The mount that is changed.
    Mounted,
}

/// Where a mount on what `walked` leads to goes, in host coordinates. A mount on a
/// file that has one already goes on top of that (`lock_mount`), so the name of an
/// open file will do while only that covers it. Errors are negative errnos.
///
/// LINUX-GAP: `ENOENT` if a mount on a directory above covers the file.
pub(crate) fn mount_point_of(walked: CheckedPath) -> Result<alloc::string::String, i64> {
    let followed = walked.follow_to_open_file(false)?;
    let is_here = |id| {
        match current_mount_namespace() {
            Some(ns) => ns.mount_by_id(id),
            None => narf_filesystem::registry().mount_by_id(id),
        }
        .is_some()
    };
    let covered = open_file_at(&followed)
        .and_then(|(_, opened)| opened.name())
        .filter(|name| name.leads_there() && name.mount_id.is_some_and(is_here))
        .filter(|name| table_mount_identity_at(&name.path).is_some_and(|(_, is_root)| is_root));
    match covered {
        Some(name) => Ok(alloc::string::String::from(&*name.path)),
        None => Ok(followed.with_a_name()?.into_path()),
    }
}

/// `graft_tree`'s `d_is_dir(mountpoint) != d_is_dir(mnt_root)` for a bind,
/// answered only when both ends resolve (an unresolvable end is `false`).
fn mount_type_mismatch(source: &str, target: &str) -> bool {
    let src_dir = resolve_dir_absolute(source).is_some();
    let tgt_dir = resolve_dir_absolute(target).is_some();
    (src_dir && target_is_non_dir(target)) || (tgt_dir && target_is_non_dir(source))
}

/// `strndup_user` (`mm/util.c`) reports a string longer than its cap as
/// -EINVAL, where `copy_user_cstr_checked` gives the pathname answer.
fn strndup_user_errno(errno: i64) -> i64 {
    if errno == ENAMETOOLONG {
        EINVAL
    } else {
        errno
    }
}

/// Map an `FsError` raised while ATTACHING a built filesystem (or a bind) at
/// the target onto the errno `fs/namespace.c::do_add_mount` / `graft_tree`
/// would report. Notably not EFAULT: an attach failure has nothing to do with
/// the caller's pointers, and reporting "Bad address" for it sends a mount
/// helper hunting for a buffer bug that does not exist (this is exactly how
/// xdg-document-portal's "fuse: mount failed: Bad address" arose).
fn mount_attach_errno(e: narf_filesystem::FsError) -> SyscallReturn {
    errno_ret(crate::mount_api::mount_error_errno(e))
}

// `include/uapi/linux/mount.h`. Neither bit is in the shared `MS_*` block
// because nothing else in NARF acts on them.
//
// MS_MGC_VAL is the pre-2.4 "mount magic": callers used to OR it into the
// flag word and the kernel strips it before ANY flag is interpreted. That
// strip is not cosmetic — MS_MGC_VAL (0xC0ED0000) contains bit 31, which is
// MS_NOUSER, so a legacy caller that still passes the magic would otherwise
// be rejected with EINVAL by the very next check.
const MS_MGC_MSK: u64 = 0xffff_0000;
const MS_MGC_VAL: u64 = 0xC0ED_0000;
const MS_NOUSER: u64 = 1 << 31;

/// `fs/namespace.c::path_mount`, reached from `do_mount` /
/// `SYSCALL_DEFINE5(mount)`, in the order the kernel applies it:
///
/// ```text
///   SYSCALL_DEFINE5(mount): copy_mount_string(type);      /* -EFAULT */
///                           copy_mount_string(dev_name);  /* -EFAULT */
///                           copy_mount_options(data);     /* -EFAULT */
///   do_mount():   user_path_at(AT_FDCWD, dir_name, LOOKUP_FOLLOW, &path);
///                                        /* -EFAULT/-ENOENT/-ENOTDIR/-EACCES */
///   path_mount(): if ((flags & MS_MGC_MSK) == MS_MGC_VAL) flags &= ~MS_MGC_MSK;
///                 if (flags & MS_NOUSER)  return -EINVAL;
///                 if (!may_mount())       return -EPERM;
///                 ... dispatch: remount / bind / change_type / move / new
/// ```
///
/// Getting the errno right matters more for mount(2) than for almost any
/// other syscall, precisely BECAUSE EPERM is one of its legitimate answers:
/// a bare `-1` is indistinguishable from "you lack CAP_SYS_ADMIN". A
/// container runtime branches hard on that — EPERM means "re-exec in a user
/// namespace / give up on this mount", while ENODEV means "load the module
/// or pick another fstype", EBUSY means "retry after the previous tenant
/// leaves", ENOENT means "mkdir the target first" and EINVAL means "the
/// option string is wrong". Collapsing all five into EPERM makes every one
/// of them look like a privilege problem.
///
/// LINUX-GAPs still open in this handler, all noted where they occur:
///   * The target is never required to exist. `do_mount` resolves it with
///     `user_path_at` and returns -ENOENT BEFORE `path_mount` runs, so a
///     missing target outranks both the MS_NOUSER -EINVAL and the
///     `may_mount()` -EPERM. NARF's flat mount table instead registers a
///     mount at a path that has no node, so the call reports success and
///     nothing is there. `do_add_mount`'s -EBUSY for a target that already
///     carries this same mount is likewise absent.
///
///     Closing this needs more than a check here. Mounts are string-prefix
///     routing over a flat `Vec<Mount>`, not a tree, so "does this target
///     exist" can only be answered by a filesystem that covers the path —
///     and NARF mounts a root only when the cmdline carries `root=`. The
///     kernel-test fixtures mount none at all and mount at paths with no
///     node throughout; a root MemFs makes them answerable (measured: no
///     regressions), after which ~65 fixtures still need their bespoke
///     targets created before the check can be turned on.
///   * -ENOTDIR is NOT "the target is not a directory". Linux raises it from
///     `graft_tree`, and it is a MISMATCH test between the two ends:
///
///         if (d_is_dir(mp->mp->m_dentry) != d_is_dir(mnt->mnt.mnt_root))
///                 return -ENOTDIR;
///
///     so a file bound onto a file is legal — that is how a container gets
///     its own /etc/resolv.conf — while a filesystem onto a file, or a file
///     onto a directory, is -ENOTDIR. Reading this arm as "target must be a
///     directory" and enforcing that would break file bind mounts. The
///     mismatch test is applied for binds and new filesystems (see
///     `mount_type_mismatch` / `target_is_non_dir`); overlay, FUSE and
///     block-device mounts do not yet make it.
///   * -ENOTBLK (a block-device fstype whose `source` names a non-block file)
///     has no NARF analogue: the block layer here is a flat name→device
///     registry with no file identity.
///   * MS_RDONLY / MS_NOSUID / MS_NODEV / MS_NOEXEC and the atime flags are
///     translated into the mount's `MNT_*` set and enforced.
pub(crate) fn sys_mount(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // errno replies (negated-long convention). Every failure carries a
    // specific errno (a bare -1 would map to EPERM), matching Linux mount(2).
    let einval = errno_ret(EINVAL); // EINVAL — bad argument
    let enodev = errno_ret(ENODEV); // ENODEV — unknown fstype
    let ebusy = errno_ret(EBUSY); // EBUSY — target in use
    let enoent = errno_ret(ENOENT); // ENOENT — missing source

    // Linux `mount(2)`: (const char *source, const char *target,
    // const char *filesystemtype, unsigned long mountflags, const void *data).
    // All strings are NUL-terminated; there are NO explicit length args.
    //   arg0 = source, arg1 = target, arg2 = fstype, arg3 = flags, arg4 = data.
    // This handler previously used a NARF-native (ptr, len, ...) shape with
    // fstype_len/flags packed into arg5 — so a musl-built caller's Linux-ABI
    // call was mis-parsed (arg1 read as a length, etc.) and returned EPERM.
    // That silently broke every real mount: elogind's per-user tmpfs at
    // /run/user/0 failed → CreateSession failed → no logind session for kwin.
    //
    // `SYSCALL_DEFINE5(mount)` stages the three copyable strings BEFORE it
    // looks at the target, and `copy_mount_string` is `strndup_user`: a NULL
    // pointer yields NULL (no error), a faulting one yields -EFAULT. Folding
    // a fault into an empty string — which is what `unwrap_or_default()` did
    // for `source` and `fstype` — turned "your fstype pointer is garbage"
    // into "unknown filesystem type" (ENODEV) and a faulting `source` into a
    // silent block-device-less mount attempt.
    //
    // The copy ORDER is Linux's: type, then dev_name, then data, then the
    // target path. All four faults are EFAULT, so the order is only visible
    // through which string a handler stops on — but keeping it means a later
    // length/name check added to one of them lands where Linux puts it.
    //
    // fstype may be NULL for MS_REMOUNT / MS_BIND / MS_MOVE. The cap is
    // `copy_mount_string`'s PAGE_SIZE.
    //
    // `strndup_user` answers an over-long string with -EINVAL, not the
    // -ENAMETOOLONG `getname` uses for the target path below: these two are
    // opaque strings, not pathnames (probed on Linux 6.18: a 4096-byte
    // fstype or source is EINVAL, a 4096-byte target is ENAMETOOLONG).
    let fstype = if args.arg2 == 0 {
        alloc::string::String::new()
    } else {
        match copy_user_cstr_checked(args.arg2, 4096) {
            Ok(s) => s,
            Err(errno) => {
                ctx.set_return(errno_ret(strndup_user_errno(errno)));
                return;
            }
        }
    };
    // A NULL source is legal (MS_REMOUNT / propagation changes pass one).
    let source = if args.arg0 == 0 {
        alloc::string::String::new()
    } else {
        match copy_user_cstr_checked(args.arg0, 4096) {
            Ok(s) => s,
            Err(errno) => {
                ctx.set_return(errno_ret(strndup_user_errno(errno)));
                return;
            }
        }
    };
    // arg4 = fs-specific `data` (e.g. tmpfs "mode=0700,size=64M").
    let data = if args.arg4 == 0 {
        alloc::string::String::new()
    } else {
        match copy_user_cstr_checked(args.arg4, 4096) {
            Ok(data) => data,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    };
    let target_raw = match copy_user_cstr_checked(args.arg1, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `getname("")` without LOOKUP_EMPTY is -ENOENT. Resolving the empty
    // string instead would name the cwd and mount over it.
    if target_raw.is_empty() {
        ctx.set_return(enoent);
        return;
    }
    // `do_mount` (fs/namespace.c:4163) resolves the target FIRST and returns
    // the lookup's error before `path_mount` ever runs:
    //
    //     ret = user_path_at(AT_FDCWD, dir_name, LOOKUP_FOLLOW, &path);
    //     if (ret) return ret;
    //     return path_mount(dev_name, &path, type_page, flags, data_page);
    //
    // The order is load-bearing: a missing target is -ENOENT even for an
    // unprivileged caller passing an in-kernel-only flag, because both the
    // MS_NOUSER -EINVAL and the `may_mount()` -EPERM live inside
    // `path_mount`, downstream of this. Resolving here rather than after
    // those checks is what keeps "mkdir the target first" distinguishable
    // from "you may not mount" — the collapse this handler's header comment
    // is about.
    //
    // Resolve target under the calling task's chroot. `user_path_at(AT_FDCWD,
    // dir_name, ...)` is an ordinary lookup: a relative `dir_name` starts at
    // the caller's working directory. bubblewrap builds its root that way —
    // `chdir("/tmp"); mkdir("newroot"); mount("newroot", "newroot", NULL,
    // MS_BIND | MS_REC, NULL)` — and treating "newroot" as "/newroot" made
    // that -ENOENT.
    let end = if changes_mount(without_magic(args.arg3)) {
        MountEnd::Mounted
    } else {
        MountEnd::Point
    };
    let target = match walk_mount_path(&target_raw, end) {
        Ok(target) => target,
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
    };
    // The -ENOENT `user_path_at` would have produced. Without it NARF's flat
    // mount table registered a mount at a path with no node: the call
    // reported success and nothing was there, so a caller that mounts to a
    // path it has not created — the "probe, then mkdir" idiom systemd and
    // every container runtime use — never learned it had to create it.
    if !mount_target_exists(target.as_str()) {
        pressure_ns_diag::report(
            "mount-target",
            ENOENT,
            &target,
            args.arg3,
            Some(&target_raw),
        );
        ctx.set_return(errno_ret(ENOENT));
        return;
    }
    // `path_mount` then discards the legacy mount magic before any flag is
    // read, and rejects MS_NOUSER — the in-kernel-only bit that marks a
    // mount userspace may not request.
    let flags = without_magic(args.arg3);
    if flags & MS_NOUSER != 0 {
        ctx.set_return(einval);
        return;
    }
    // `if (!may_mount()) return -EPERM;` — `may_mount()` is
    // `ns_capable(current->nsproxy->mnt_ns->user_ns, CAP_SYS_ADMIN)`.
    //
    // Its position inside `path_mount` is after the four string copies and
    // after the MS_NOUSER rejection, so a faulting pointer is still -EFAULT
    // and the in-kernel-only flag is still -EINVAL for an unprivileged
    // caller. It sits before any mount state is touched, which is what
    // matters: an unprivileged mount must not partially register.
    //
    // LINUX-GAP: this is `ns_capable` against the MOUNT namespace's owning
    // user namespace, so a task that created a user+mount namespace pair may
    // mount inside it without being globally privileged. NARF checks the
    // effective set only — the restrictive direction.
    // `may_mount`: `ns_capable(current->nsproxy->mnt_ns->user_ns,
    // CAP_SYS_ADMIN)` — the MOUNT namespace's owner, not the host. Asking the
    // host question refuses a container that unshared its own mount
    // namespace, which is the one place mounting is supposed to be allowed.
    if !mount_admin(current_task_id()) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    // `path_mount` -> `security_sb_mount`.
    if let Err(errno) = crate::landlock::change_mounts(current_task_id()) {
        ctx.set_return(errno_ret(errno));
        return;
    }

    // Propagation-only change (MS_SLAVE/MS_SHARED/MS_PRIVATE/MS_UNBINDABLE,
    // optionally |MS_REC) is dispatched AFTER target resolution below (it needs
    // the resolved, chroot-applied target path). It is gated on "a propagation
    // bit is set and no fstype / bind / move / remount work is requested" so a
    // legitimate mount that also carries a propagation bit still falls through
    // to the real dispatch. These calls carry a NULL source and NULL fstype.

    // systemd performs namespace assembly through O_PATH directory handles and
    // passes `/proc/self/fd/N` to mount(2). Linux follows that procfs magic
    // symlink before attaching the mount; treating it as a literal path mounts
    // over the procfs entry instead of the directory and leaves the assembled
    // namespace root absent.
    // Resolve source under chroot too when it's a path (bind / tmpfs
    // source-as-label is harmless to pass through; block-device names
    // don't start with `/` so apply_chroot is a no-op).
    // A bind or move source is a path (`kern_path(dev_name, LOOKUP_FOLLOW)`
    // in `do_loopback` / `do_move_mount_old`), so a relative one is relative
    // to the working directory. For every other mount the source is a device
    // or a label and is left as given. A remount and a change of propagation
    // look at none.
    const SOURCE_IS_PATH: u64 = (1 << 12) | (1 << 13); // MS_BIND | MS_MOVE
    let source_unused = changes_mount(flags);
    let source_resolved = if !source_unused
        && (source.starts_with('/') || (!source.is_empty() && flags & SOURCE_IS_PATH != 0))
    {
        match walk_mount_path(&source, MountEnd::Source) {
            Ok(source) => source,
            // A label may look like a path that leads nowhere.
            Err(_)
                if flags & SOURCE_IS_PATH == 0
                    && fstype != "bind"
                    && narf_filesystem::lookup_fstype(&fstype)
                        .is_none_or(|fs_type| !fs_type.requires_device) =>
            {
                source.clone()
            }
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        }
    } else {
        source.clone()
    };
    // `path_mount` translates the restriction flags into the `MNT_*` set
    // the mount carries, which the VFS then enforces per mount. MS_REC is
    // honoured for bind mounts (the bind branch replicates the source's
    // submounts) and for change_type (below).
    let mnt_flags = mnt_flags_from_ms(flags);

    // `fs/namespace.c::do_change_type` — `mount --make-{shared,private,slave,
    // unbindable}[,rshared,...]`. Reached when a propagation bit is set and no
    // bind/move/remount work is requested (those carry a real source/fstype;
    // a change_type call has NULL source and NULL fstype and only re-types the
    // mount already at `target`). systemd runs `mount(NULL,"/",NULL,MS_REC|
    // MS_SHARED,NULL)` (make-rshared) at early boot, and per-service make-shared
    // during sandbox assembly — the peer groups this establishes are what let a
    // mount created under a shared /run propagate to every namespace sharing it.
    //
    // `path_mount` dispatches remount, then bind, then change_type, then
    // move, so a propagation bit alongside MS_MOVE is a change_type request.
    // `flags_to_propagation_type` takes `flags & ~(MS_REC | MS_SILENT)` —
    // EVERY other bit, not just the propagation subset — and requires it to
    // be exactly one propagation flag: MS_SHARED|MS_MOVE and
    // MS_SHARED|MS_NOSUID are both -EINVAL (probed on Linux 6.18).
    if (flags & MS_PROPAGATION) != 0 && (flags & (MS_BIND | MS_REMOUNT)) == 0 {
        const MS_SILENT: u64 = 1 << 15;
        let prop_bits = flags & !(MS_REC | MS_SILENT);
        let prop = if prop_bits == MS_SHARED {
            narf_filesystem::MntPropagation::Shared
        } else if prop_bits == MS_PRIVATE {
            narf_filesystem::MntPropagation::Private
        } else if prop_bits == MS_SLAVE {
            narf_filesystem::MntPropagation::Slave
        } else if prop_bits == MS_UNBINDABLE {
            narf_filesystem::MntPropagation::Unbindable
        } else {
            // Zero or more-than-one propagation bit set.
            ctx.set_return(einval);
            return;
        };
        let recursive = (flags & MS_REC) != 0;
        // `do_change_type`: `if (!path_mounted(path)) return -EINVAL;`. A
        // runtime that wants the mount its root is on made private asks for
        // each directory above it in turn until one succeeds, so an answer of
        // 0 for a directory nothing is mounted at would leave that mount
        // shared. The path of a chrooted "/" keeps its trailing slash (see
        // `sys_umount2`), and the table's paths have none.
        let mountpoint = if target.len() > 1 {
            target.trim_end_matches('/')
        } else {
            target.as_str()
        };
        if !current_change_propagation(mountpoint, prop, recursive) {
            ctx.set_return(einval);
            return;
        }
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }

    // A bind remount changes flags on an existing mount; `source` and
    // `filesystemtype` are conventionally NULL and must not be interpreted as
    // a request to create another bind. systemd uses this after constructing
    // each service's private mount namespace.
    if (flags & MS_REMOUNT) != 0 {
        ctx.set_return(match remount(&target, flags, mnt_flags, &data) {
            Ok(()) => SyscallReturn::ok(0),
            Err(errno) => {
                pressure_ns_diag::report("mount-remount", errno, &target, flags, Some(&target_raw));
                errno_ret(errno)
            }
        });
        return;
    }

    let auth = narf_filesystem::bootstrap_mount_authority();

    // MS_BIND outranks MS_MOVE in `path_mount`'s dispatch.
    if (flags & MS_MOVE) != 0 && (flags & MS_BIND) == 0 {
        // `do_move_mount_old`: `if (!old_name || !*old_name) return -EINVAL;`
        if source.is_empty() {
            ctx.set_return(einval);
            return;
        }
        // A relative source (systemd's switch-root fallback does
        // `mount(".", "/", MS_MOVE)` after fchdir into the new root) resolves
        // against the caller's cwd, not as a literal path that matches no mount.
        let move_source = if source_resolved.starts_with('/') {
            source_resolved.clone()
        } else {
            resolve_from_pin(current_task_id(), source_resolved.as_str())
        };
        // Trim a trailing slash so the exact mount-path match succeeds — a
        // relative "." at cwd "/" resolves to "<root>/" (see sys_umount2).
        let move_source = if move_source.len() > 1 {
            alloc::string::String::from(move_source.trim_end_matches('/'))
        } else {
            move_source
        };
        let move_target = if target.len() > 1 {
            target.trim_end_matches('/')
        } else {
            target.as_str()
        };
        return match current_move_mount(&auth, move_source.as_str(), move_target) {
            Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
            // `kern_path(old_name)` failing is -ENOENT; a source that resolves
            // but is not the root of a mount is `do_move_mount`'s -EINVAL.
            Err(narf_filesystem::FsError::NotFound) if mount_target_exists(&move_source) => {
                ctx.set_return(einval)
            }
            Err(narf_filesystem::FsError::NotFound) => ctx.set_return(enoent),
            Err(narf_filesystem::FsError::Busy) => ctx.set_return(ebusy),
            // `do_move_mount`: the target is inside the tree being moved.
            Err(narf_filesystem::FsError::SymlinkLoop) => ctx.set_return(errno_ret(ELOOP)),
            // `count_mounts`, for the copies a shared target makes.
            Err(narf_filesystem::FsError::NoSpace) => ctx.set_return(errno_ret(ENOSPC)),
            Err(_) => ctx.set_return(einval),
        };
    }

    // Wave-71: MS_BIND or fstype=="bind" → bind mount. `source` is
    // an absolute path; `target` is the new path. No block device.
    if fstype == "bind" || (flags & MS_BIND) != 0 {
        // `do_loopback`'s first line: `if (!old_name || !*old_name) return
        // -EINVAL;`. A NULL source is legal for MS_REMOUNT and the
        // propagation changes handled above, but a bind has nothing to bind
        // FROM without one — and reaching the lookup with an empty string
        // would resolve it against the cwd and bind something arbitrary.
        if source.is_empty() {
            ctx.set_return(einval);
            return;
        }
        // `graft_tree`: `if (d_is_dir(mp) != d_is_dir(mnt_root)) return
        // -ENOTDIR;` — a mismatch test, so file-on-file stays legal. Only
        // decided when both ends positively resolve; a missing source falls
        // through to the bind below and its -ENOENT.
        if mount_type_mismatch(source_resolved.as_str(), target.as_str()) {
            ctx.set_return(errno_ret(ENOTDIR));
            return;
        }
        let source_base = if source_resolved == "/" {
            "/"
        } else {
            source_resolved.trim_end_matches('/')
        };
        // `__do_loopback`: a recursive bind is `copy_tree` of the source mount
        // and every mount below it, grafted at the target — a self-bind
        // (`mount --rbind /x /x`) included, which stacks a copy of `/x` and of
        // each submount, exactly as mountinfo shows on Linux. An unbindable
        // source is -EINVAL, and an unbindable mount below it is left out. A
        // bind that is not recursive is -EINVAL as well where something is
        // locked in place on the source (`has_locked_children`).
        let recursive = flags & MS_REC != 0;
        // systemd protects procfs control files (ProtectHostname=,
        // ProtectKernelTunables=) by bind-mounting a file over itself before a
        // read-only remount. That must create a REAL mount entry — even for a
        // self-bind — so the path shows up in /proc/self/mountinfo; otherwise
        // systemd's recursive remount loops 32× waiting for it and fails EBUSY
        // (226/EXIT_NAMESPACE). current_bind_mount handles a file source by
        // registering a FileMount, so a self-bind of a file is a real mount
        // whose lookups still resolve to the same file.
        // `fs/namespace.c::do_loopback` reports why a bind failed:
        //
        // ```text
        // if (!old_name || !*old_name)             return -EINVAL;
        // err = kern_path(old_name, LOOKUP_FOLLOW|LOOKUP_AUTOMOUNT, &old_path);
        // if (err)                                 return err;   /* -ENOENT */
        // err = -EINVAL;
        // if (mnt_ns_loop(old_path.dentry))        goto out;
        // if (!check_mnt(...))                     goto out;
        // ```
        //
        // This arm used to report 0 for every failure. A swallowed failure is
        // the worst shape in this whole audit: a wrong errno at least says
        // something went wrong, but "success" for a mount that does not exist
        // sends the caller on to use a path that was never attached. systemd
        // then remounts, or execs into, a directory it believes it isolated.
        //
        // The previous note declined to change it because live paths were
        // thought to depend on the success reply. Re-reading the failure
        // modes, they do not: `bind_mount` fails only when no mount covers
        // the source or `build_bind_fs` cannot resolve the leaf, and the two
        // named cases are both fine — a procfs control file resolves and
        // binds as a FileMount, and overmounting is explicitly supported
        // (see `VfsRegistry::mount`'s doc), so a self-bind succeeds and never
        // reaches this arm at all.
        let bound = current_bind_mount(&auth, source_base, target.as_str(), recursive);
        return match bound {
            Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
            Err(e) => {
                let result = bind_errno(e);
                pressure_ns_diag::report(
                    "mount-bind",
                    result as i64,
                    &target,
                    flags,
                    Some(&source_resolved),
                );
                ctx.set_return(SyscallReturn::ok(result));
            }
        };
    }

    // A NULL type differs from an unknown registered name.
    if args.arg2 == 0 {
        ctx.set_return(einval);
        return;
    }
    super::mount_types::register_mount_types();
    // `get_fs_type` autoload (#3978): explicit-name mounts load
    // the staged `fs-<name>` .ko first; root never autoloads.
    if narf_filesystem::lookup_fstype(&fstype).is_none() {
        narf_modules::request_fs_module(&fstype);
    }
    let Some(fs_type) = narf_filesystem::lookup_fstype(&fstype) else {
        ctx.set_return(enodev);
        return;
    };
    // `do_new_mount`: `if (!err && !mount_capable(fc)) err = -EPERM;`.
    let made_in = ContextNamespaces::of_caller();
    if !mount_capable(&fs_type, &made_in) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    if target_is_non_dir(&target) {
        ctx.set_return(errno_ret(ENOTDIR));
        return;
    }
    if fstype == "tmpfs"
        && data.split(',').any(|option| option == "noswap")
        && !crate::mount_api::may_turn_off_swap()
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let (uid, gid) = current_fs_ids();
    let request = narf_filesystem::MountRequest {
        fs_type: &fstype,
        source: &source_resolved,
        options: &data,
        uid,
        gid,
        umask: current_umask() as u16,
        initial_namespace: current_mount_namespace().is_none(),
        read_only: flags & MS_RDONLY != 0,
    };
    // `do_new_mount` -> `vfs_parse_fs_string(fc, "source", name)` only for a
    // non-NULL name, and `vfs_create_mount` stores `fc->source ?: "none"` as
    // `mnt_devname`: the string as the caller passed it, before any
    // resolution, which is what `/proc/mounts` prints for it.
    let devname = if args.arg0 == 0 {
        "none"
    } else {
        source.as_str()
    };
    ctx.set_return(match fs_type.init_in(&request, &made_in.shown()) {
        // `do_new_mount_fc`: `mount_too_revealing`.
        Ok(fs) => match unrevealing_mount_flags(&*fs, mnt_flags) {
            None => errno_ret(EPERM),
            Some(mnt_flags) => {
                let owner = new_superblock_owner(&fs_type, &made_in);
                narf_filesystem::super_owner::record(&fs, owner);
                match current_mount_arc_with_source(&auth, &target, fs, mnt_flags, Some(devname)) {
                    Ok(_) => SyscallReturn::ok(0),
                    Err(error) => {
                        narf_filesystem::super_owner::release_unused();
                        mount_attach_errno(error)
                    }
                }
            }
        },
        Err(error) => mount_attach_errno(error),
    });
}
