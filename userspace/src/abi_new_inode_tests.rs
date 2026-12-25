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
