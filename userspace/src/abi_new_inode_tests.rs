// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. Semantics from Linux
// `fs/inode.c` (`inode_init_owner`) and `fs/namei.c` (`vfs_mknod`,
// `vfs_tmpfile`).

//! A new inode has its owner and its mode from the beginning, or it is not
//! made: the file system charges the quota of the one who makes it.

use alloc::vec::Vec;

use crate::abi_test_support::*;

const USER: u32 = 1000;
const S_IFREG: u64 = 0o100000;

const Q_SETQUOTA: u64 = 0x0080_0008;
const USRQUOTA: u64 = 0;

/// Allow [`USER`] `inodes` inodes on the tmpfs at `mount`.
fn limit_inodes(mount: &core::ffi::CStr, inodes: u64) -> Result<(), &'static str> {
    const QIF_ILIMITS: u32 = 4;
    // `struct if_dqblk`: `dqb_ihardlimit` at 24, `dqb_valid` at 64.
    let mut dqblk = [0u8; 72];
    dqblk[24..32].copy_from_slice(&inodes.to_le_bytes());
    dqblk[64..68].copy_from_slice(&QIF_ILIMITS.to_le_bytes());
    let args = a3(
        (Q_SETQUOTA << 8) | USRQUOTA,
        mount.as_ptr() as u64,
        u64::from(USER),
        dqblk.as_ptr() as u64,
    );
    match call(Syscall::Quotactl.raw(), args) {
        Some(0) => Ok(()),
        _ => Err("Q_SETQUOTA failed"),
    }
}

/// Run `body` as [`USER`] without capabilities.
fn as_user<T>(body: impl FnOnce() -> T) -> Result<T, &'static str> {
    drop_to_unprivileged_uid()?;
    let result = body();
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    Ok(result)
}

/// Owner, group and mode bits of `path`, or its errno.
fn owner_and_mode(path: &core::ffi::CStr) -> Result<(u32, u32, u32), i64> {
    let mut stat = Vec::from([0u8; STAT_SIZE]);
    match call_stat(path.as_ptr() as u64, stat.as_mut_ptr() as u64) {
        Some(0) => Ok((stat_uid(&stat), stat_gid(&stat), stat_mode(&stat) & 0o7777)),
        other => Err(other.unwrap_or(0)),
    }
}

fn mknod(path: &core::ffi::CStr, mode: u64) -> Option<i64> {
    call(
        Syscall::Mknodat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, mode, 0),
    )
}

/// `vfs_mknod` of a regular file: it belongs to its creator, with the mode
/// asked for, and a creator who is over the quota gets EDQUOT and no file.
fn smoke_abi_mknod_regular_file_is_its_creators() -> TestResult {
    with_tmpfs("/nin", "usrquota,size=1M,mode=1777", || {
        limit_inodes(c"/nin", 1)?;
        let (own, over) = as_user(|| {
            (
                mknod(c"/nin/own", S_IFREG | 0o4711),
                mknod(c"/nin/over", S_IFREG | 0o4711),
            )
        })?;
        if own != Some(0) {
            return Err("mknod of a regular file failed");
        }
        if owner_and_mode(c"/nin/own") != Ok((USER, 0, 0o4711)) {
            return Err("the file is not its creator's, with the mode asked for");
        }
        if over != Some(EDQUOT) {
            return Err("mknod over the quota is not EDQUOT");
        }
        if owner_and_mode(c"/nin/over") != Err(ENOENT) {
            return Err("a refused mknod left a file");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mknod_regular_file_is_its_creators);

/// `renameat2` with `RENAME_WHITEOUT`, and `vfs_mknod` of a whiteout: both make
/// the character device 0/0 for a user without CAP_MKNOD, as their own. Any other
/// device is EPERM, an exchange with a whiteout EINVAL, and a name that is there
/// refuses `RENAME_NOREPLACE`.
fn smoke_abi_whiteout_is_its_makers() -> TestResult {
    const S_IFMT: u32 = 0o170000;
    const S_IFCHR: u32 = 0o020000;
    const RENAME_NOREPLACE: u64 = 1;
    const RENAME_EXCHANGE: u64 = 2;
    const RENAME_WHITEOUT: u64 = 4;
    let rename = |old: &core::ffi::CStr, new: &core::ffi::CStr, flags| {
        let args = a4(
            AT_FDCWD,
            old.as_ptr() as u64,
            AT_FDCWD,
            new.as_ptr() as u64,
            flags,
        );
        call(Syscall::Renameat2.raw(), args)
    };
    let is_whiteout = |path: &core::ffi::CStr, perms: u32| {
        let mut stat = Vec::from([0u8; STAT_SIZE]);
        call_stat(path.as_ptr() as u64, stat.as_mut_ptr() as u64) == Some(0)
            && stat_mode(&stat) == S_IFCHR | perms
            && stat_rdev(&stat) == 0
            && (stat_uid(&stat), stat_gid(&stat)) == (USER, 0)
    };
    with_tmpfs("/niw", "size=1M,mode=1777", || {
        let made = as_user(|| {
            let files = [c"/niw/a", c"/niw/b"].map(|path| mknod(path, S_IFREG | 0o644));
            let bad = rename(c"/niw/a", c"/niw/b", RENAME_WHITEOUT | RENAME_EXCHANGE);
            let taken = rename(c"/niw/a", c"/niw/b", RENAME_WHITEOUT | RENAME_NOREPLACE);
            let kept = owner_and_mode(c"/niw/a") == Ok((USER, 0, 0o644));
            let moved = [
                rename(c"/niw/a", c"/niw/b", RENAME_WHITEOUT),
                rename(c"/niw/b", c"/niw/c", RENAME_WHITEOUT | RENAME_NOREPLACE),
            ];
            let node = mknod(c"/niw/node", u64::from(S_IFCHR) | 0o600);
            let args = a3(
                AT_FDCWD,
                c"/niw/null".as_ptr() as u64,
                u64::from(S_IFCHR) | 0o600,
                0x0103,
            );
            let device = call(Syscall::Mknodat.raw(), args);
            (files, bad, taken, kept, moved, node, device)
        })?;
        let (files, bad, taken, kept, moved, node, device) = made;
        if files != [Some(0); 2] {
            return Err("fixture: the files could not be made");
        }
        if bad != Some(EINVAL) {
            return Err("RENAME_WHITEOUT | RENAME_EXCHANGE is not EINVAL");
        }
        if taken != Some(EEXIST) || !kept {
            return Err("RENAME_WHITEOUT | RENAME_NOREPLACE over a name is not EEXIST");
        }
        if moved != [Some(0); 2] {
            return Err("renameat2(RENAME_WHITEOUT) failed on tmpfs");
        }
        if !is_whiteout(c"/niw/a", 0) || !is_whiteout(c"/niw/b", 0) {
            return Err("an old name is not the caller's whiteout");
        }
        let mut stat = Vec::from([0u8; STAT_SIZE]);
        if call_stat(c"/niw/c".as_ptr() as u64, stat.as_mut_ptr() as u64) != Some(0)
            || u64::from(stat_mode(&stat) & S_IFMT) != S_IFREG
        {
            return Err("the file has not its new name");
        }
        if node != Some(0) || !is_whiteout(c"/niw/node", 0o600) {
            return Err("mknod of a whiteout takes a privilege");
        }
        if device != Some(EPERM) {
            return Err("mknod of a device without CAP_MKNOD is not EPERM");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_whiteout_is_its_makers);

const O_RDWR: u64 = 0o2;
const O_TMPFILE: u64 = 0o20_000_000 | 0o200_000;

/// Open a file without a name in `dir`.
fn tmpfile(dir: &core::ffi::CStr, mode: u64) -> Option<i64> {
    let args = a3(AT_FDCWD, dir.as_ptr() as u64, O_TMPFILE | O_RDWR, mode);
    call(Syscall::Openat.raw(), args)
}

/// Owner, group and mode bits of what `fd` has open.
fn fd_owner_and_mode(fd: i64) -> Option<(u32, u32, u32)> {
    let mut stat = Vec::from([0u8; STAT_SIZE]);
    match call(
        Syscall::Fstat.raw(),
        a1(fd as u64, stat.as_mut_ptr() as u64),
    ) {
        Some(0) => Some((stat_uid(&stat), stat_gid(&stat), stat_mode(&stat) & 0o7777)),
        _ => None,
    }
}

/// `shmem_tmpfile`: an unnamed file is its creator's from the beginning and
/// counts against their quota; over the quota there is none (EDQUOT). In a
/// setgid directory it has the directory's group, and the mode is the one asked
/// for, 0 too.
fn smoke_abi_tmpfile_is_its_creators() -> TestResult {
    with_tmpfs("/nit", "usrquota,size=1M,mode=1777", || {
        limit_inodes(c"/nit", 2)?;
        let ((own, none), over) = as_user(|| {
            let made = (tmpfile(c"/nit", 0o4755), tmpfile(c"/nit", 0));
            (made, tmpfile(c"/nit", 0o4755))
        })?;
        let (Some(own @ 0..), Some(none @ 0..)) = (own, none) else {
            return Err("O_TMPFILE within the quota failed");
        };
        if fd_owner_and_mode(own) != Some((USER, 0, 0o4755)) {
            return Err("the file is not its creator's, with the mode asked for");
        }
        if fd_owner_and_mode(none) != Some((USER, 0, 0)) {
            return Err("a mode of 0 was not taken as it is");
        }
        if over != Some(EDQUOT) {
            return Err("O_TMPFILE over the quota is not EDQUOT");
        }
        // Closed, the files count no more. A setgid directory of group 7.
        for fd in [own, none] {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        if call_chown(c"/nit".as_ptr() as u64, 0, 7) != Some(0)
            || call_chmod(c"/nit".as_ptr() as u64, 0o2777) != Some(0)
        {
            return Err("fixture: a setgid directory could not be made");
        }
        let shared = as_user(|| tmpfile(c"/nit", 0o640))?;
        let Some(shared @ 0..) = shared else {
            return Err("O_TMPFILE did not come back into the quota");
        };
        if fd_owner_and_mode(shared) != Some((USER, 7, 0o640)) {
            return Err("the file does not have the group of its setgid directory");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_tmpfile_is_its_creators);

/// `vfs_mknod` and `vfs_mkdir` of the other kinds of inode: they too belong to
/// their creator, who pays for them, with the mode asked for, or are not made.
/// `S_IFSOCK` makes a socket inode.
fn smoke_abi_new_nodes_are_their_creators() -> TestResult {
    const S_IFIFO: u64 = 0o010000;
    const S_IFSOCK: u64 = 0o140000;
    with_tmpfs("/nin2", "usrquota,size=1M,mode=1777", || {
        limit_inodes(c"/nin2", 3)?;
        let mkdir = |path: &core::ffi::CStr| call_mkdir(path.as_ptr() as u64, 0o700);
        let (within, over) = as_user(|| {
            let within = [
                mknod(c"/nin2/fifo", S_IFIFO | 0o600),
                mknod(c"/nin2/sock", S_IFSOCK | 0o600),
                mkdir(c"/nin2/dir"),
            ];
            let over = [mknod(c"/nin2/late", S_IFIFO | 0o600), mkdir(c"/nin2/late")];
            (within, over)
        })?;
        if within != [Some(0); 3] {
            return Err("mknod or mkdir within the quota failed");
        }
        for (path, mode) in [
            (c"/nin2/fifo", 0o600),
            (c"/nin2/sock", 0o600),
            (c"/nin2/dir", 0o700),
        ] {
            if owner_and_mode(path) != Ok((USER, 0, mode)) {
                return Err("a new node is not its creator's, with the mode asked for");
            }
        }
        let mut stat = Vec::from([0u8; STAT_SIZE]);
        let sock = c"/nin2/sock".as_ptr() as u64;
        if call_stat(sock, stat.as_mut_ptr() as u64) != Some(0)
            || u64::from(stat_mode(&stat)) & 0o170000 != S_IFSOCK
        {
            return Err("mknod(S_IFSOCK) did not make a socket inode");
        }
        if over != [Some(EDQUOT); 2] || owner_and_mode(c"/nin2/late") != Err(ENOENT) {
            return Err("over the quota, a node was made or refused with another errno");
        }
        // `shmem_setattr` -> `dquot_transfer`: a FIFO given away counts for its
        // new owner.
        if call_chown(c"/nin2/fifo".as_ptr() as u64, 0, 0) != Some(0) {
            return Err("chown of a FIFO failed");
        }
        if as_user(|| mknod(c"/nin2/late", S_IFIFO | 0o600))? != Some(0) {
            return Err("a FIFO that was given away still counts for its maker");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_new_nodes_are_their_creators);

/// `shmem_symlink`: a symlink is its creator's from the beginning and counts
/// against their quota; over the quota there is none (EDQUOT).
fn smoke_abi_symlink_is_its_creators() -> TestResult {
    let symlink = |path: &core::ffi::CStr| {
        let target = c"nowhere".as_ptr() as u64;
        call(
            Syscall::Symlinkat.raw(),
            a2(target, AT_FDCWD, path.as_ptr() as u64),
        )
    };
    let owner = |path: &core::ffi::CStr| {
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        let mut stat = Vec::from([0u8; STAT_SIZE]);
        let args = a3(
            AT_FDCWD,
            path.as_ptr() as u64,
            stat.as_mut_ptr() as u64,
            AT_SYMLINK_NOFOLLOW,
        );
        match call(Syscall::Newfstatat.raw(), args) {
            Some(0) => Ok((stat_uid(&stat), stat_gid(&stat))),
            other => Err(other.unwrap_or(0)),
        }
    };
    with_tmpfs("/nis", "usrquota,size=1M,mode=1777", || {
        limit_inodes(c"/nis", 1)?;
        let (own, over) = as_user(|| (symlink(c"/nis/own"), symlink(c"/nis/over")))?;
        if own != Some(0) || owner(c"/nis/own") != Ok((USER, 0)) {
            return Err("a new symlink is not its creator's");
        }
        if over != Some(EDQUOT) || owner(c"/nis/over") != Err(ENOENT) {
            return Err("over the quota, a symlink was made or refused with another errno");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_symlink_is_its_creators);

/// `posix_acl_create`: what is made in a directory with a default ACL has the
/// access ACL that follows from it, and the mode that goes with it. A new
/// directory keeps the default ACL and an inherited set-group-ID bit.
fn smoke_abi_default_acl_reaches_new_inodes() -> TestResult {
    const DEFAULT: &core::ffi::CStr = c"system.posix_acl_default";
    const ACCESS: &core::ffi::CStr = c"system.posix_acl_access";
    const O_CREAT: u64 = 0o100;
    const S_IFIFO: u64 = 0o010000;
    with_tmpfs("/nia", "size=1M,mode=2777", || {
        // `struct posix_acl_xattr_header`, then tag, permissions and id of each
        // entry: user::rwx user:77:rw- group::--- mask::rw- other::r--.
        let mut acl = Vec::from(2u32.to_le_bytes());
        for (tag, perms, id) in [
            (0x01u16, 7u16, u32::MAX),
            (0x02, 6, 77),
            (0x04, 0, u32::MAX),
            (0x10, 6, u32::MAX),
            (0x20, 4, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perms.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let args = a4(
            c"/nia".as_ptr() as u64,
            DEFAULT.as_ptr() as u64,
            acl.as_ptr() as u64,
            acl.len() as u64,
            0,
        );
        if call(Syscall::Setxattr.raw(), args) != Some(0) {
            return Err("fixture: the default ACL could not be set");
        }
        let (file, unnamed, dir, fifo) = as_user(|| {
            let args = a3(
                AT_FDCWD,
                c"/nia/file".as_ptr() as u64,
                O_CREAT | O_RDWR,
                0o666,
            );
            let file = call(Syscall::Openat.raw(), args);
            let dir = call_mkdir(c"/nia/dir".as_ptr() as u64, 0o777);
            let fifo = mknod(c"/nia/fifo", S_IFIFO | 0o666);
            (file, tmpfile(c"/nia", 0o666), dir, fifo)
        })?;
        let (Some(file @ 0..), Some(unnamed @ 0..), Some(0)) = (file, unnamed, dir) else {
            return Err("creating in a directory with a default ACL failed");
        };
        for fd in [file, unnamed] {
            if fd_owner_and_mode(fd) != Some((USER, 0, 0o664)) {
                return Err("a new file has not the mode that its ACL says");
            }
            let args = a3(fd as u64, ACCESS.as_ptr() as u64, 0, 0);
            if call(Syscall::Fgetxattr.raw(), args) != Some(acl.len() as i64) {
                return Err("a new file has no access ACL");
            }
        }
        if owner_and_mode(c"/nia/dir") != Ok((USER, 0, 0o2764)) {
            return Err("a new directory has not the mode that its ACL says");
        }
        if fifo != Some(0) || owner_and_mode(c"/nia/fifo") != Ok((USER, 0, 0o664)) {
            return Err("a new FIFO has not the mode that its ACL says");
        }
        let args = a3(c"/nia/fifo".as_ptr() as u64, ACCESS.as_ptr() as u64, 0, 0);
        if call(Syscall::Getxattr.raw(), args) != Some(acl.len() as i64) {
            return Err("a new FIFO has no access ACL");
        }
        for name in [ACCESS, DEFAULT] {
            let args = a3(c"/nia/dir".as_ptr() as u64, name.as_ptr() as u64, 0, 0);
            if call(Syscall::Getxattr.raw(), args) != Some(acl.len() as i64) {
                return Err("a new directory lacks an ACL of its parent");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_default_acl_reaches_new_inodes);
