// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When the times of an inode change, and when they are stored.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;

use narf_block::ram::RamBlockDevice;
use narf_filesystem::writeback::{InodeWritebackOps, WritebackControl};
use narf_filesystem::{DirOps, FileOps, FileType, FsError, FsInstance, WallNs};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use super::tests::{build_minix1_image_writable, build_minix3_image, poll_once};
use super::volume::MinixVolume;
use narf_lib::tcb_arena::TcbArc;

const SEC: WallNs = 1_000_000_000;
/// 2001-01-01, long before any change that a test makes.
const OLD: WallNs = 978_307_200 * SEC;

/// Now, as an inode holds it.
fn now() -> WallNs {
    narf_time::now_wall().as_nanos().max(0) / SEC * SEC
}

type Volume = TcbArc<MinixVolume<RamBlockDevice>>;

fn mount(image: Vec<u8>) -> Option<(Arc<RamBlockDevice>, Volume)> {
    let device = RamBlockDevice::from_image(512, image);
    let volume = poll_once(MinixVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()?;
    Some((device, volume))
}

/// A V3 volume with the file `hi.txt`.
fn mounted() -> Option<(Arc<RamBlockDevice>, Volume)> {
    mount(build_minix3_image(b"hello minix\n"))
}

/// atime, mtime and ctime of inode `ino` on the device.
fn on_disk(volume: &Volume, ino: u64) -> Option<[WallNs; 3]> {
    let inode = poll_once(volume.read_inode(ino as u32))?.ok()?;
    Some([inode.atime_ns(), inode.mtime_ns(), inode.ctime_ns()].map(Into::into))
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

/// What changes a file moves its modification time to now, and what changes the
/// names in a directory that of the directory.
fn smoke_minix_changes_move_times() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let from = now();
    let Some(Ok(dir)) = poll_once(root.mkdir("dir")) else {
        return TestResult::Fail("mkdir failed");
    };
    let Some(Ok(file)) = poll_once(dir.create("a.txt")) else {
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
            "symlink",
            (true, false),
            moved(d, f, dir.symlink("s", "a.txt")),
        ),
        (
            "wrong times after link",
            (true, false),
            moved(d, f, dir.link("a.txt", "a2.txt")),
        ),
        (
            "wrong times after unlink the link",
            (true, false),
            moved(d, f, dir.unlink("a2.txt")),
        ),
        (
            "wrong times after mknod",
            (true, false),
            moved(d, f, dir.mknod("p", FileType::Fifo, 0)),
        ),
        (
            "wrong times after move away",
            (true, false),
            moved(d, f, dir.rename_to("a.txt", &*root, "a.txt", 0)),
        ),
        (
            "wrong times after move here",
            (true, false),
            moved(d, f, root.rename_to("a.txt", &*dir, "a.txt", 0)),
        ),
    ];
    for (what, want, got) in checks {
        if got != Some(want) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_changes_move_times);

/// ctime moves with the data, the names and the count of links, and is on disk
/// with the change.
fn smoke_minix_changes_move_ctime() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(Ok(file)) = poll_once(root.lookup_async("hi.txt")) else {
        return TestResult::Fail("lookup failed");
    };
    // `set_times` would move it.
    let age = |ino: u64| {
        let mut inode = poll_once(volume.read_inode(ino as u32))?.ok()?;
        (inode.atime, inode.mtime, inode.ctime) = (1, 1, 1);
        poll_once(volume.write_inode(ino as u32, &inode))?.ok()
    };
    let check = |what: Option<Result<(), FsError>>, ino: u64, mtime_moves: bool| {
        let from = now() - SEC;
        let Some([atime, mtime, ctime]) = on_disk(&volume, ino) else {
            return false;
        };
        what == Some(Ok(()))
            && atime == SEC
            && (from..=now()).contains(&ctime)
            && mtime == if mtime_moves { ctime } else { SEC }
    };
    let _ = age(file.ino());
    let written = poll_once(file.write(0, b"x")).map(|done| done.map(|_| ()));
    if !check(written, file.ino(), true) {
        return TestResult::Fail("a write did not store mtime and ctime");
    }
    let _ = (age(file.ino()), age(1));
    let linked = poll_once(root.link("hi.txt", "two"));
    if !check(linked, file.ino(), false) || !check(Some(Ok(())), 1, true) {
        return TestResult::Fail("a link did not store the times");
    }
    let _ = (age(file.ino()), age(1));
    let removed = poll_once(root.unlink("two"));
    if !check(removed, file.ino(), false) || !check(Some(Ok(())), 1, true) {
        return TestResult::Fail("an unlink did not store the times");
    }
    // A directory that moves gets another `..`.
    let (Some(Ok(a)), Some(Ok(_))) = (poll_once(root.mkdir("a")), poll_once(root.mkdir("b")))
    else {
        return TestResult::Fail("mkdir failed");
    };
    let Some(Ok(b)) = poll_once(root.lookup_dir_async("b")) else {
        return TestResult::Fail("lookup of a directory failed");
    };
    let _ = age(b.ino());
    if !check(poll_once(root.rename_to("b", &*a, "b", 0)), b.ino(), true) {
        return TestResult::Fail("a moved directory did not store the times");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_changes_move_ctime);

/// A read moves the access time in memory, and the flusher or a sync stores
/// it. A change that has the inode in hand at the time does not undo it.
fn smoke_minix_reads_move_the_access_time() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Some(Ok(file)), Some(Ok(other))) = (
        poll_once(root.lookup_async("hi.txt")),
        poll_once(root.lookup_async("hi.txt")),
    ) else {
        return TestResult::Fail("lookup failed");
    };
    let _ = poll_once(root.set_dir_times_async(Some(OLD), Some(OLD)));
    let _ = poll_once(file.set_times_async(Some(OLD), Some(OLD)));
    if !file.atime_needs_update(false) || !root.dir_atime_needs_update(false) {
        return TestResult::Fail("a read does not move the access time");
    }
    let from = now();
    let before = device.snapshot();
    let Some(old) = file_inode(&volume, file.ino()) else {
        return TestResult::Fail("no inode");
    };
    file.update_atime();
    root.update_dir_atime();
    let read = |ns: WallNs| (from..=now()).contains(&ns);
    if !read(other.inode_attrs().atime_ns) || !read(volume.root().inode_attrs().atime_ns) {
        return TestResult::Fail("the access time is not now");
    }
    if other.inode_attrs().mtime_ns != OLD || device.snapshot() != before {
        return TestResult::Fail("the inode did not wait for the flusher");
    }
    if !write_back(&*volume)
        || !on_disk(&volume, file.ino()).is_some_and(|t| read(t[0]) && t[1] == OLD)
        || !on_disk(&volume, 1).is_some_and(|t| read(t[0]) && t[1] == OLD)
    {
        return TestResult::Fail("the flusher did not store the access times");
    }
    // fsync(2) stores it as well, and fdatasync(2) does not.
    let _ = poll_once(file.set_times_async(Some(OLD), Some(OLD)));
    file.update_atime();
    let stored = |data_only: bool| {
        let _ = poll_once(file.fsync(data_only));
        on_disk(&volume, file.ino()).map(|times| times[0] != OLD)
    };
    if (stored(true), stored(false)) != (Some(false), Some(true)) {
        return TestResult::Fail("fsync does not store the access time, or fdatasync does");
    }
    // `old` is what a change that began before the read has.
    if !matches!(
        poll_once(volume.write_inode(file.ino() as u32, &old)),
        Some(Ok(()))
    ) || !read(file.inode_attrs().atime_ns)
        || !on_disk(&volume, file.ino()).is_some_and(|t| read(t[0]))
    {
        return TestResult::Fail("a change undid the access time");
    }
    // One that is set replaces it.
    let _ = poll_once(file.set_times_async(Some(OLD), None));
    if file.inode_attrs().atime_ns != OLD
        || on_disk(&volume, file.ino()).is_none_or(|t| t[0] != OLD)
    {
        return TestResult::Fail("the read is stronger than a time that was set");
    }
    // What waits does not keep the inode of a removed file.
    file.update_atime();
    let ino = file.ino();
    drop((file, other));
    if !matches!(poll_once(root.unlink("hi.txt")), Some(Ok(())))
        || file_inode(&volume, ino).is_none_or(|inode| inode.mode != 0)
    {
        return TestResult::Fail("a removed file was not freed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/minix", smoke_minix_reads_move_the_access_time);

fn file_inode(volume: &Volume, ino: u64) -> Option<super::inode::Inode> {
    poll_once(volume.read_inode(ino as u32))?.ok()
}

/// V1 has one time, which is the modification time: the others hold for as
/// long as the inode is in memory, and a read has nothing to write.
fn smoke_minix_v1_stores_the_modification_time() -> TestResult {
    let Some((device, volume)) = mount(build_minix1_image_writable()) else {
        return TestResult::Fail("mount failed");
    };
    let Some(Ok(file)) = poll_once(volume.root().lookup_async("hi.txt")) else {
        return TestResult::Fail("lookup failed");
    };
    let done = poll_once(file.set_times_async(Some(OLD), Some(OLD + SEC)));
    let attrs = file.inode_attrs();
    if done != Some(Ok(())) || (attrs.atime_ns, attrs.mtime_ns) != (OLD, OLD + SEC) {
        return TestResult::Fail("the times do not show");
    }
    let before = device.snapshot();
    file.update_atime();
    if file.inode_attrs().atime_ns == OLD || !write_back(&*volume) || device.snapshot() != before {
        return TestResult::Fail("a read of a V1 file was not kept in memory");
    }
    if on_disk(&volume, file.ino()) != Some([OLD + SEC; 3]) {
        return TestResult::Fail("i_time is not the modification time");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/minix",
    smoke_minix_v1_stores_the_modification_time
);
