// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When a read moves an access time ([`crate::atime`]), and through what.

#![cfg(any(test, feature = "kernel-test"))]

use alloc::sync::Arc;
use alloc::vec;
use core::future::Future;
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::atime::{needs_update, touch_atime, touch_dir_atime};
use crate::idmap::{IdMap, IdRange, IdmappedFs};
use crate::{mnt_flags, DirOps, FsInstance, MemFs, OverlayFs, WallNs};
use narf_lib::tcb_arena::TcbArc;

const OLD: WallNs = 1_000_000_000;

/// Every memfs operation completes at the first poll.
fn now<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    match (future.as_mut()).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a memfs operation did not complete at once"),
    }
}

/// `relatime_need_update`, and the tick that `current_time` moves by.
fn smoke_atime_rule() -> TestResult {
    const SEC: WallNs = 1_000_000_000;
    const DAY: WallNs = 24 * 60 * 60 * SEC;
    let t = 1_700_000_000 * SEC + 999_000_000;
    // (relatime, atime, mtime, ctime, now, whether it moves)
    let cases = [
        (true, t, t, t - SEC, t + SEC, true),
        (true, t, t - SEC, t, t + SEC, true),
        (true, t, t + SEC, t - SEC, t + 2 * SEC, true),
        (true, t, t - SEC, t - SEC, t + SEC, false),
        // Whole seconds count for the day: the nanoseconds of `t` are left out.
        (true, t, t - SEC, t - SEC, t + DAY - 999_000_000, true),
        (true, t, t - SEC, t - SEC, t + DAY - SEC, false),
        // An atime in the future holds.
        (true, t, t - SEC, t - SEC, t - DAY, false),
        // Before 1970.
        (true, -t, -t - SEC, -t - SEC, -t + SEC, false),
        (true, -t, -t, -t, -t + SEC, true),
        (false, t, t - SEC, t - SEC, t + SEC, true),
        (false, t, t - SEC, t - SEC, t - SEC, true),
        (false, t, t, t, t + 1, false),
        (true, t, t, t, t + 1, false),
    ];
    for (relatime, atime, mtime, ctime, now, moves) in cases {
        if needs_update(relatime, atime, mtime, ctime, now) != moves {
            return TestResult::Fail("a read moved an access time that holds, or left an old one");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/atime", smoke_atime_rule);

/// The flags of the mount decide, a read-only one or a read-only superblock
/// keeps the time, and so does `chattr +A`.
fn smoke_atime_policy_is_the_mounts() -> TestResult {
    let fs = MemFs::new("atime-policy");
    let root = fs.root();
    let (Ok(file), Ok(dir), Ok(link)) = (
        now(root.create("f")),
        now(root.mkdir("d")),
        now(root.symlink("l", "f")),
    ) else {
        return TestResult::Fail("could not make the files");
    };
    let relatime = mnt_flags::RELATIME;
    // (mount flags, superblock writable, a file's moves, a directory's moves)
    let cases = [
        (0, true, true, true),
        (relatime, true, true, true),
        (mnt_flags::NODIRATIME | relatime, true, true, false),
        (mnt_flags::NOATIME, true, false, false),
        (mnt_flags::READONLY | relatime, true, false, false),
        (relatime, false, false, false),
    ];
    for (flags, writable, file_moves, dir_moves) in cases {
        for file in [&file, &link] {
            if file.set_times(Some(OLD), Some(OLD)).is_err() {
                return TestResult::Fail("set_times failed");
            }
            let before = file.inode_attrs();
            touch_atime(&**file, flags, || writable);
            let after = file.inode_attrs();
            if (after.atime_ns != OLD) != file_moves {
                return TestResult::Fail("a file's access time does not follow the mount");
            }
            if (after.mtime_ns, after.ctime_ns) != (before.mtime_ns, before.ctime_ns) {
                return TestResult::Fail("a read moved mtime or ctime");
            }
        }
        if now(dir.set_dir_times_async(Some(OLD), Some(OLD))).is_err() {
            return TestResult::Fail("set_dir_times failed");
        }
        touch_dir_atime(&*dir, flags, || writable);
        if (dir.inode_attrs().atime_ns != OLD) != dir_moves {
            return TestResult::Fail("a directory's access time does not follow the mount");
        }
    }
    // A read by the kernel itself is not an access.
    if file.set_times(Some(OLD), Some(OLD)).is_err() || now(file.read(0, &mut [0])).is_err() {
        return TestResult::Fail("reading failed");
    }
    if file.inode_attrs().atime_ns != OLD {
        return TestResult::Fail("the filesystem moved the time without the VFS");
    }
    let flags = crate::FileAttr::from_flags(crate::FS_NOATIME_FL);
    if now(file.fileattr_set(flags)).is_err() || file.set_times(Some(OLD), None).is_err() {
        return TestResult::Fail("chattr +A failed");
    }
    touch_atime(&*file, 0, || true);
    if file.inode_attrs().atime_ns != OLD {
        return TestResult::Fail("chattr +A did not keep the access time");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/atime", smoke_atime_policy_is_the_mounts);

/// `ovl_update_time`: what is only in a lower layer keeps its times, and the
/// upper file or directory has them otherwise.
fn smoke_atime_overlay_leaves_the_lower_layer() -> TestResult {
    let lower = MemFs::with_seeds("atime-lower", &[("low", b"data"), ("both", b"data")]);
    let upper = MemFs::new("atime-upper");
    let lower_root = lower.root() as TcbArc<dyn DirOps>;
    let ov = OverlayFs::new("atime-ov", upper.root(), vec![Arc::clone(&lower_root)]);
    let root = ov.root();
    if now(lower_root.mkdir("dir")).is_err() || now(root.create("up")).is_err() {
        return TestResult::Fail("could not make the files");
    }
    let moves = |dir: &TcbArc<dyn DirOps>, name: &str| -> Option<bool> {
        let file = now(dir.lookup_async(name)).ok()?;
        touch_atime(&*file, 0, || true);
        Some(file.inode_attrs().atime_ns != OLD)
    };
    for name in ["low", "both"] {
        let Some(file) = lower_root.lookup(name) else {
            return TestResult::Fail("a lower file is missing");
        };
        if file.set_times(Some(OLD), Some(OLD)).is_err() {
            return TestResult::Fail("set_times failed");
        }
    }
    if moves(&root, "low") != Some(false) {
        return TestResult::Fail("a read moved the time of a lower file");
    }
    // `chmod` copies it up, with its times.
    let copied = now(root.lookup_async("both")).is_ok_and(|f| now(f.set_perms(0o600)).is_ok());
    if !copied || moves(&root, "both") != Some(true) || moves(&root, "up") != Some(true) {
        return TestResult::Fail("a read did not move the time of an upper file");
    }
    if lower_root.lookup("both").map(|f| f.inode_attrs().atime_ns) != Some(OLD) {
        return TestResult::Fail("a read of a copied file moved the time of the lower one");
    }
    let Some(dir) = root.lookup_dir("dir") else {
        return TestResult::Fail("the lower directory is missing");
    };
    for made in [lower_root.lookup_dir("dir"), Some(upper.root() as _)] {
        if made.is_none_or(|dir| now(dir.set_dir_times_async(Some(OLD), Some(OLD))).is_err()) {
            return TestResult::Fail("set_dir_times failed");
        }
    }
    if dir.dir_atime_needs_update(true) || !root.dir_atime_needs_update(true) {
        return TestResult::Fail("only a directory with an upper one has a time to move");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/atime",
    smoke_atime_overlay_leaves_the_lower_layer
);

/// `atime_needs_update` leaves an inode alone whose owner the mount does not
/// know.
fn smoke_atime_idmapped_owner_must_be_known() -> TestResult {
    let fs: TcbArc<dyn FsInstance> = TcbArc::new(MemFs::new("atime-idmap"));
    let root = fs.root();
    for (name, uid) in [("known", 5), ("unknown", 5000)] {
        if now(root.create_with_attrs(name, 0o640, uid, uid)).is_err() {
            return TestResult::Fail("creating a file failed");
        }
    }
    let ids = || {
        vec![IdRange {
            fs: 0,
            mount: 100_000,
            count: 1000,
        }]
    };
    let mapped = IdmappedFs::mapped(&fs, IdMap::new(ids(), ids())).root();
    for (name, moves) in [("known", true), ("unknown", false)] {
        let Some(file) = mapped.lookup(name) else {
            return TestResult::Fail("a file is missing in the mount");
        };
        if (root.lookup(name)).is_none_or(|f| f.set_times(Some(OLD), Some(OLD)).is_err()) {
            return TestResult::Fail("set_times failed");
        }
        touch_atime(&*file, mnt_flags::RELATIME, || true);
        if (file.inode_attrs().atime_ns != OLD) != moves {
            return TestResult::Fail("the owner in the mount was not asked for");
        }
    }
    let backdated = now(root.set_dir_times_async(Some(OLD), Some(OLD))).is_ok();
    if !backdated || !mapped.dir_atime_needs_update(true) {
        return TestResult::Fail("the root of the mount keeps no access time");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/atime", smoke_atime_idmapped_owner_must_be_known);
