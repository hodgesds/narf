// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When the times of a file change, and when they are stored.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;

use narf_block::ram::RamBlockDevice;
use narf_filesystem::writeback::{InodeWritebackOps, WritebackControl};
use narf_filesystem::{DirOps, FileOps, FsError, FsInstance, WallNs};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use super::dir::{MAX_SEC, MIN_SEC};
use super::tests::{build_exfat_image, exfat_file_entry, poll_once};
use super::volume::ExfatVolume;
use narf_lib::tcb_arena::TcbArc;

const SEC: WallNs = 1_000_000_000;
/// 2001-01-01, long before any change that a test makes.
const OLD: WallNs = 978_307_200 * SEC;

/// Now, as the write time holds it.
fn now() -> WallNs {
    let now = narf_time::now_wall().as_nanos();
    now.max(WallNs::from(MIN_SEC) * SEC) / 10_000_000 * 10_000_000
}

type Volume = TcbArc<ExfatVolume<RamBlockDevice>>;

fn mount(device: &Arc<RamBlockDevice>) -> Option<Volume> {
    poll_once(ExfatVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()
}

/// A volume with the file `HELLO.TXT`.
fn mounted() -> Option<(Arc<RamBlockDevice>, Volume)> {
    let image = build_exfat_image("HELLO.TXT", b"hello exfat\n");
    let device = RamBlockDevice::from_image(512, image);
    let volume = mount(&device)?;
    Some((device, volume))
}

/// The file entry of `HELLO.TXT`, as it is on the device.
fn file_entry(device: &RamBlockDevice) -> Vec<u8> {
    exfat_file_entry(&mut device.snapshot()).to_vec()
}

/// Whether `change` moves the modification times of `dir` and `file`, both of
/// which are [`OLD`] before. `None` if it fails, or moves one to another time
/// than now.
fn moved<T>(
    dir: &dyn DirOps,
    file: &dyn FileOps,
    change: impl Future<Output = Result<T, FsError>>,
) -> Option<(bool, bool)> {
    poll_once(dir.set_dir_times_async(Some(OLD), Some(OLD)))?.ok()?;
    poll_once(file.set_times_async(Some(OLD), Some(OLD)))?.ok()?;
    let from = now();
    poll_once(change)?.ok()?;
    let to = now();
    let is_new = |ns: WallNs| match ns {
        OLD => Some(false),
        _ => (from..=to).contains(&ns).then_some(true),
    };
    Some((
        is_new(dir.dir_mtime_ns())?,
        is_new(file.inode_attrs().mtime_ns)?,
    ))
}

/// The flusher's turn.
fn write_back(ops: &dyn InodeWritebackOps) -> bool {
    let wbc = WritebackControl::flush_range(0, u64::MAX);
    matches!(poll_once(ops.write_inode(&wbc)), Some(Ok(())))
}

/// Times that are set show in every open node of the file at once and are in
/// the entry when that returns: to 10 ms, and the access time to two seconds.
fn smoke_exfat_set_times() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Some(Ok(file)), Some(Ok(other))) = (
        poll_once(root.lookup_async("hello.txt")),
        poll_once(root.lookup_async("hello.txt")),
    ) else {
        return TestResult::Fail("lookup failed");
    };
    let shown = |file: &dyn FileOps| (file.inode_attrs().atime_ns, file.inode_attrs().mtime_ns);
    let from = now();
    let set = OLD + 3 * SEC + 456_789_000;
    let want = (OLD + 2 * SEC, OLD + 3 * SEC + 450_000_000);
    if !matches!(
        poll_once(file.set_times_async(Some(set), Some(set))),
        Some(Ok(()))
    ) || shown(&*other) != want
    {
        return TestResult::Fail("the other node does not show the times");
    }
    if !(from..=now()).contains(&other.inode_attrs().ctime_ns) {
        return TestResult::Fail("the change is not from now");
    }
    let reads = |name: &str| {
        let file = poll_once(mount(&device)?.root().lookup_async(name))?.ok()?;
        Some(shown(&*file))
    };
    if reads("hello.txt") != Some(want) {
        return TestResult::Fail("the entry does not have the times");
    }
    let bounds = (WallNs::from(MIN_SEC), WallNs::from(MAX_SEC) / 2 * 2);
    let done = poll_once(file.set_times_async(Some(1 << 80), Some(-1)));
    if done != Some(Ok(())) || shown(&*other) != (bounds.1 * SEC, bounds.0 * SEC) {
        return TestResult::Fail("the times were not held to the bounds");
    }
    // Of the root they change in memory alone: it has no entry.
    let done = poll_once(root.set_dir_times_async(Some(OLD), Some(OLD)));
    if done != Some(Ok(())) || volume.root().dir_mtime_ns() != OLD {
        return TestResult::Fail("the root did not take the times");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_set_times);

/// What changes a file moves its modification time to now, and what changes the
/// names in a directory that of the directory.
fn smoke_exfat_changes_move_times() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let from = now();
    let Some(Ok(dir)) = poll_once(root.mkdir("dir")) else {
        return TestResult::Fail("mkdir failed");
    };
    let Some(Ok(file)) = poll_once(dir.create("a file.txt")) else {
        return TestResult::Fail("create failed");
    };
    let made = from..=now();
    if !made.contains(&dir.dir_mtime_ns()) || !made.contains(&file.inode_attrs().mtime_ns) {
        return TestResult::Fail("a new file or directory is not from now");
    }
    let (d, f) = (&*dir, &*file);
    let checks = [
        (
            "wrong times after write",
            (false, true),
            moved(d, f, file.write(0, b"one")),
        ),
        (
            "wrong times after overwrite",
            (false, true),
            moved(d, f, file.write(0, b"two")),
        ),
        (
            "wrong times after empty write",
            (false, false),
            moved(d, f, file.write(0, b"")),
        ),
        (
            "wrong times after shrink",
            (false, true),
            moved(d, f, file.truncate(1)),
        ),
        (
            "wrong times after grow",
            (false, true),
            moved(d, f, file.truncate(700)),
        ),
        (
            "wrong times after same size",
            (false, true),
            moved(d, f, file.truncate(700)),
        ),
        (
            "wrong times after create",
            (true, false),
            moved(d, f, dir.create("b.txt")),
        ),
        (
            "wrong times after mkdir",
            (true, false),
            moved(d, f, dir.mkdir("c")),
        ),
        (
            "wrong times after rename",
            (true, false),
            moved(d, f, dir.rename("b.txt", "b2.txt")),
        ),
        (
            "wrong times after unlink",
            (true, false),
            moved(d, f, dir.unlink("b2.txt")),
        ),
        (
            "wrong times after rmdir",
            (true, false),
            moved(d, f, dir.rmdir("c")),
        ),
        (
            "fallocate",
            (false, true),
            moved(d, f, file.fallocate(1, 0, 2048)),
        ),
        (
            "wrong times after move away",
            (true, false),
            moved(d, f, dir.rename_to("a file.txt", &*root, "a file.txt", 0)),
        ),
        (
            "wrong times after move here",
            (true, false),
            moved(d, f, root.rename_to("a file.txt", &*dir, "a file.txt", 0)),
        ),
    ];
    for (what, want, got) in checks {
        if got != Some(want) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_changes_move_times);

/// A read moves the access time in memory, and the flusher stores it. It goes
/// along with a rename, and a removed file leaves the entry alone. Directories
/// have none (`SB_NODIRATIME`).
fn smoke_exfat_reads_move_the_access_time() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(Ok(file)) = poll_once(root.lookup_async("hello.txt")) else {
        return TestResult::Fail("lookup failed");
    };
    let even = |ns: WallNs| ns - ns % (2 * SEC);
    let read = |from: WallNs| {
        file.update_atime();
        let attrs = file.inode_attrs();
        (even(from)..=now()).contains(&attrs.atime_ns) && attrs.atime_ns % (2 * SEC) == 0
    };
    let _ = poll_once(file.set_times_async(Some(OLD), Some(OLD)));
    let before = file_entry(&device);
    if !file.atime_needs_update(false) || root.dir_atime_needs_update(false) {
        return TestResult::Fail("the wrong reads move the access time");
    }
    if !read(now()) || file.inode_attrs().mtime_ns != OLD {
        return TestResult::Fail("the access time is not now");
    }
    if file_entry(&device) != before || !write_back(&*volume) {
        return TestResult::Fail("the entry did not wait for the flusher");
    }
    let after = file_entry(&device);
    if after[16..20] == before[16..20]
        || after[4..16] != before[4..16]
        || after[20..] != before[20..]
        || after[2..4] == before[2..4]
    {
        return TestResult::Fail("the entry has other changes than its access time");
    }
    let stored = |name: &str| {
        let file = poll_once(mount(&device)?.root().lookup_async(name))?.ok()?;
        Some(file.inode_attrs().atime_ns)
    };
    if stored("hello.txt") != Some(file.inode_attrs().atime_ns) {
        return TestResult::Fail("the stored entry does not read back");
    }

    let _ = poll_once(file.set_times_async(Some(OLD), Some(OLD)));
    if !read(now()) || !matches!(poll_once(root.rename("hello.txt", "new.txt")), Some(Ok(()))) {
        return TestResult::Fail("rename failed");
    }
    if stored("new.txt") != Some(OLD)
        || !write_back(&*volume)
        || stored("new.txt") != Some(file.inode_attrs().atime_ns)
    {
        return TestResult::Fail("the renamed file lost its access time");
    }
    let _ = poll_once(file.set_times_async(Some(OLD), Some(OLD)));
    if !read(now()) || !matches!(poll_once(root.unlink("new.txt")), Some(Ok(()))) {
        return TestResult::Fail("unlink failed");
    }
    if poll_once(root.create("new.txt")).is_none_or(|file| file.is_err()) {
        return TestResult::Fail("create failed");
    }
    let snapshot = device.snapshot();
    if !write_back(&*volume) || device.snapshot() != snapshot {
        return TestResult::Fail("a removed file wrote to the next one");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_reads_move_the_access_time);
