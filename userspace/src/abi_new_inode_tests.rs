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
