// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/inode.c (`touch_atime`, `atime_needs_update`,
// `relatime_need_update`) and include/linux/fs.h (`file_accessed`), in Linux
// 6.8; see LICENSES.md#linux-kernel-credits.

//! When a read moves the access time of an inode.
//!
//! As on Linux it is the VFS that reports a read, with the mount that it went
//! through, and not the filesystem: the same inode can be on a `noatime` mount
//! and on another one, and the kernel's own reads (writeback, a fault, a copy
//! into the upper layer of an overlay) are none.

use crate::{mnt_flags, DirOps, FileOps, WallNs};

/// How long an access time holds with `relatime`, when nothing else changes.
const RELATIME_SECS: WallNs = 24 * 60 * 60;

const NSEC_PER_SEC: WallNs = 1_000_000_000;

/// Whether an inode with these times gets another access time by a read at
/// `now`: always, but with `relatime` only if it is not newer than the last
/// change, or a day old.
///
/// Linux takes `now` from a clock that moves once a tick, so that many reads at
/// a time change the inode once.
pub fn needs_update(
    relatime: bool,
    atime: WallNs,
    mtime: WallNs,
    ctime: WallNs,
    now: WallNs,
) -> bool {
    let secs = |ns: WallNs| ns.div_euclid(NSEC_PER_SEC);
    if relatime
        && atime > mtime
        && atime > ctime
        && secs(now).saturating_sub(secs(atime)) < RELATIME_SECS
    {
        return false;
    }
    let tick = |ns: WallNs| ns.div_euclid(narf_time::TICK_NSEC.into());
    tick(atime) != tick(now)
}

/// Whether a mount with the flags `mnt` keeps access times, and if so whether
/// it does by `relatime`.
fn policy(mnt: u64, is_dir: bool) -> Option<bool> {
    let off = if is_dir {
        mnt_flags::NOATIME | mnt_flags::NODIRATIME
    } else {
        mnt_flags::NOATIME
    };
    (mnt & off == 0).then_some(mnt & mnt_flags::RELATIME != 0)
}

/// `touch_atime` of `file` on a mount with the flags `mnt`, on which `writable`
/// says whether anything can be written. It is asked last, as it is seldom
/// needed.
pub fn touch_atime(file: &dyn FileOps, mnt: u64, writable: impl FnOnce() -> bool) {
    let due = policy(mnt, false).is_some_and(|relatime| file.atime_needs_update(relatime));
    if due && mnt & mnt_flags::READONLY == 0 && writable() {
        file.update_atime();
    }
}

/// [`touch_atime`] of a directory.
pub fn touch_dir_atime(dir: &dyn DirOps, mnt: u64, writable: impl FnOnce() -> bool) {
    let due = policy(mnt, true).is_some_and(|relatime| dir.dir_atime_needs_update(relatime));
    if due && mnt & mnt_flags::READONLY == 0 && writable() {
        dir.update_dir_atime();
    }
}
