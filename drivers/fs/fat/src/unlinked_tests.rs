// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Files and directories that are removed while something has them open.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use core::future::Future;

use narf_block::ram::RamBlockDevice;
use narf_filesystem::writeback::sync_inodes_sb;
use narf_filesystem::{sb_flags::RDONLY, DirOps, FileOps, FsError, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use super::mount_opts::{ErrorsMode, FatOpts};
use super::tests::{build_fat12_image, poll_once};
use super::volume::FatVolume;
use narf_lib::tcb_arena::TcbArc;

type Volume = TcbArc<FatVolume<RamBlockDevice>>;

/// Clusters of one sector.
const CLUSTER: usize = 512;

fn mount(device: &Arc<RamBlockDevice>) -> Option<Volume> {
    poll_once(FatVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()
}

fn mounted() -> Option<(Arc<RamBlockDevice>, Volume)> {
    let device = RamBlockDevice::from_image(512, build_fat12_image(128, b"narf\n"));
    let volume = mount(&device)?;
    Some((device, volume))
}

/// A new file of `len` times `byte`.
fn write_new(dir: &dyn DirOps, name: &str, len: usize, byte: u8) -> Option<Arc<dyn FileOps>> {
    let file = poll_once(dir.create(name))?.ok()?;
    let wrote = poll_once(file.write(0, &vec![byte; len]))?.ok()?;
    (wrote == len).then_some(file)
}

fn holds(file: &dyn FileOps, len: usize, byte: u8) -> bool {
    let mut buf = vec![0u8; len + 1];
    matches!(poll_once(file.read(0, &mut buf)), Some(Ok(n)) if n == len)
        && buf[..len].iter().all(|&b| b == byte)
}

fn done(result: Option<Result<(), FsError>>) -> bool {
    matches!(result, Some(Ok(())))
}

/// Wait for a future that may wait for an RCU grace period, which each poll
/// brings nearer.
fn wait_rcu<F: Future>(future: F) -> Option<F::Output> {
    let mut future = Box::pin(future);
    (0..1_000_000).find_map(|_| poll_once(future.as_mut()))
}

fn free(volume: &Volume) -> Option<u64> {
    Some(wait_rcu(volume.statfs())?.ok()?.blocks_free)
}

/// The free clusters by the table on the device, and whether both copies of it
/// say the same.
fn free_on_device(device: &Arc<RamBlockDevice>) -> Option<(u64, bool)> {
    let image = device.snapshot();
    let same = image[CLUSTER..2 * CLUSTER] == image[2 * CLUSTER..3 * CLUSTER];
    Some((free(&mount(device)?)?, same))
}

/// A file that lost its name stays whole for those who have it open
/// (`fat_evict_inode`): it reads and writes as before, no other file gets its
/// clusters, and all of them are free again after the last close.
fn smoke_fat_removed_open_file_keeps_its_clusters() -> TestResult {
    const LEN: usize = 4 * CLUSTER;
    const SMALL: usize = 2 * CLUSTER;
    for replaced in [false, true] {
        let Some((device, volume)) = mounted() else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let moved = replaced.then(|| write_new(&*root, "MOVED", SMALL, b'm'));
        let before = free(&volume);
        let Some(open) = write_new(&*root, "OPEN", LEN, b'o') else {
            return TestResult::Fail("could not write the file");
        };
        let Some(Ok(second)) = poll_once(root.lookup_async("OPEN")) else {
            return TestResult::Fail("lookup failed");
        };
        let (number, removed) = (
            open.ino(),
            if replaced {
                poll_once(root.rename("MOVED", "OPEN"))
            } else {
                poll_once(root.unlink("OPEN"))
            },
        );
        if !done(removed) {
            return TestResult::Fail("the file was not removed");
        }
        // Another file gets every cluster that is free.
        let all = free(&volume).map_or(0, |free| free as usize * CLUSTER);
        let Some(next) = write_new(&*root, "NEXT", all, b'n') else {
            return TestResult::Fail("could not write the next file");
        };
        if !matches!(poll_once(open.write(0, b"o")), Some(Ok(1))) || !holds(&*next, all, b'n') {
            return TestResult::Fail("a write to a removed file went into another one");
        }
        if !holds(&*open, LEN, b'o') || !holds(&*second, LEN, b'o') {
            return TestResult::Fail("an open file lost its data");
        }
        if !done(poll_once(next.truncate(SMALL as u64))) {
            return TestResult::Fail("could not truncate the next file");
        }
        // What the open file does stays its own.
        let changed = matches!(poll_once(open.write(0, &[b'w'; LEN])), Some(Ok(LEN)))
            && holds(&*second, LEN, b'w')
            && matches!(
                poll_once(second.write(LEN as u64, &[b'w'; LEN])),
                Some(Ok(LEN))
            )
            && holds(&*open, 2 * LEN, b'w')
            && done(poll_once(open.truncate(100)))
            && holds(&*second, 100, b'w')
            && done(poll_once(open.truncate(0)))
            && matches!(poll_once(second.write(0, &[b'z'; LEN])), Some(Ok(LEN)))
            && holds(&*open, LEN, b'z')
            && done(poll_once(open.fsync(false)));
        if !changed || !holds(&*next, SMALL, b'n') {
            return TestResult::Fail("a change of a removed file is not its own");
        }
        if open.inode_attrs().nlink != 0 || !open.inode_attrs().tracked {
            return TestResult::Fail("a removed file has a link");
        }
        if moved.is_some_and(|file| !file.is_some_and(|file| holds(&*file, SMALL, b'm'))) {
            return TestResult::Fail("the file that replaced it is damaged");
        }
        if open.ino() != second.ino() || [number, next.ino(), 1].contains(&open.ino()) {
            return TestResult::Fail("a removed file has the number of another one");
        }
        if !done(poll_once(root.unlink("NEXT"))) || free(&volume) == before {
            return TestResult::Fail("the clusters of an open file are free");
        }
        drop(next);
        drop(open);
        if !matches!(
            wait_rcu(volume.reconfigure_sb_async(RDONLY, RDONLY, "")),
            Some(Err(FsError::Busy))
        ) {
            return TestResult::Fail("a remount read-only took the last write from an open file");
        }
        if free(&volume) == before {
            return TestResult::Fail("they are after the first close");
        }
        drop(second);
        // A file that was replaced leaves its clusters to the one that was
        // there before.
        if before.is_none() || free(&volume) != before {
            return TestResult::Fail("a removed file kept clusters after the last close");
        }
        if !done(wait_rcu(volume.reconfigure_sb_async(RDONLY, RDONLY, "")))
            || free_on_device(&device) != before.map(|free| (free, true))
        {
            return TestResult::Fail("the device was not told that they are free");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_removed_open_file_keeps_its_clusters
);

/// A directory that is removed while it is open has no names any more and gets
/// none (`IS_DEADDIR`), and its cluster is no other file's.
fn smoke_fat_removed_open_directory_has_no_names() -> TestResult {
    for replaced in [false, true] {
        let Some((device, volume)) = mounted() else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        if replaced && !matches!(poll_once(root.mkdir("OTHER")), Some(Ok(_))) {
            return TestResult::Fail("mkdir failed");
        }
        let before = free(&volume);
        let Some(Ok(dir)) = poll_once(root.mkdir("DIR")) else {
            return TestResult::Fail("mkdir failed");
        };
        let removed = if replaced {
            poll_once(root.rename("OTHER", "DIR"))
        } else {
            poll_once(root.rmdir("DIR"))
        };
        if !done(removed) {
            return TestResult::Fail("the directory was not removed");
        }
        let all = free(&volume).map_or(0, |free| free as usize * CLUSTER);
        let Some(next) = write_new(&*root, "NEXT", all, b'n') else {
            return TestResult::Fail("could not write the next file");
        };
        fn gone<T>(result: Option<Result<T, FsError>>) -> bool {
            matches!(result, Some(Err(FsError::NotFound)))
        }
        if !gone(poll_once(dir.create("X")))
            || !gone(poll_once(dir.mkdir("X")))
            || !gone(poll_once(dir.lookup_async("..")))
            || !gone(poll_once(dir.lookup_dir_async("..")))
            || !gone(poll_once(dir.unlink("X")))
            || !gone(poll_once(dir.rename("X", "Y")))
            || !gone(poll_once(dir.readdir_async(0, 8)))
            || !gone(poll_once(dir.enumerate_async(0, 8)))
        {
            return TestResult::Fail("a removed directory still has names");
        }
        if !holds(&*next, all, b'n') || !done(poll_once(root.unlink("NEXT"))) {
            return TestResult::Fail("a removed directory changed a file");
        }
        drop((next, dir));
        // The one that replaced it leaves nothing behind.
        if before.is_none()
            || free(&volume) != before
            || !done(poll_once(root.syncfs()))
            || free_on_device(&device) != before.map(|free| (free, true))
        {
            return TestResult::Fail("a removed directory kept its cluster");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_removed_open_directory_has_no_names
);

/// An unmount frees a removed file although its node is still there: only a
/// dentry that is gone can hold one by then.
fn smoke_fat_unmount_frees_what_a_dentry_holds() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let before = free(&volume);
    let Some(file) = write_new(&*root, "F", 3 * CLUSTER, b'f') else {
        return TestResult::Fail("could not write the file");
    };
    if !done(poll_once(root.unlink("F"))) || !done(poll_once(root.syncfs())) {
        return TestResult::Fail("unlink or syncfs failed");
    }
    if free_on_device(&device).map(|(free, _)| free + 3) != before {
        return TestResult::Fail("syncfs freed a file that is open");
    }
    volume.kill_sb();
    if !done(poll_once(root.syncfs()))
        || before.is_none()
        || free_on_device(&device) != before.map(|free| (free, true))
    {
        return TestResult::Fail("an unmount left a removed file allocated");
    }
    // Its node lets go of nothing that another file has by now.
    let all = before.map_or(0, |free| free as usize * CLUSTER);
    let Some(next) = write_new(&*root, "NEXT", all, b'n') else {
        return TestResult::Fail("the clusters were not used again");
    };
    if !holds(&*file, 0, 0) {
        return TestResult::Fail("a node of the freed file reads another one");
    }
    drop(file);
    if !done(poll_once(root.syncfs())) || !holds(&*next, all, b'n') || free(&volume) != Some(0) {
        return TestResult::Fail("a cluster was freed twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_unmount_frees_what_a_dentry_holds
);

/// What a removed file had is there for the next one as soon as it is closed,
/// on a volume that is full too.
fn smoke_fat_full_volume_takes_clusters_of_a_closed_file() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let all = free(&volume).map_or(0, |free| free as usize * CLUSTER);
    let (Some(full), Some(Ok(next))) = (
        write_new(&*root, "FULL", all, b'f'),
        poll_once(root.create("NEXT")),
    ) else {
        return TestResult::Fail("could not fill the volume");
    };
    if !done(poll_once(root.unlink("FULL")))
        || !matches!(wait_rcu(next.write(0, b"x")), Some(Err(FsError::NoSpace)))
        || !holds(&*full, all, b'f')
    {
        return TestResult::Fail("a file got a cluster of one that is open");
    }
    drop(full);
    if !matches!(poll_once(next.write(0, &vec![b'n'; all])), Some(Ok(n)) if n == all) {
        return TestResult::Fail("a file did not get the clusters of one that is closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_full_volume_takes_clusters_of_a_closed_file
);

/// Pages of a file are found by the file, not by the slot of its entry: another
/// one that gets the slot of an open file has its own, and two nodes of a file
/// that is renamed or removed go on with the same.
fn smoke_fat_mmap_identity_outlives_the_entry() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(file) = write_new(&*root, "FILE", 1, b'f') else {
        return TestResult::Fail("could not write the file");
    };
    let (slot, identity) = (file.ino(), file.mmap_backing_identity());
    if !done(poll_once(root.rename("FILE", "MOVED"))) {
        return TestResult::Fail("rename failed");
    }
    let Some(Ok(second)) = poll_once(root.lookup_async("MOVED")) else {
        return TestResult::Fail("lookup failed");
    };
    let slot_of_moved = second.ino();
    let same = || {
        file.mmap_backing_identity() == identity
            && second.mmap_backing_identity() == identity
            && file.mmap_cache_generation().is_some()
            && file.mmap_cache_generation() == second.mmap_cache_generation()
    };
    if !same() {
        return TestResult::Fail("a rename gave the nodes of a file different pages");
    }
    let at_removal = file.mmap_cache_generation();
    if !done(poll_once(root.unlink("MOVED"))) || !same() {
        return TestResult::Fail("its removal gave the nodes of a file different pages");
    }
    for (name, slot) in [("ONE", slot), ("TWO", slot_of_moved)] {
        let Some(other) = write_new(&*root, name, 1, b'o') else {
            return TestResult::Fail("could not write another file");
        };
        if other.ino() != slot {
            return TestResult::Fail("the slot was not used again (test premise)");
        }
        if other.mmap_backing_identity() == identity
            || other.mmap_cache_generation() == at_removal
            || other.mmap_cache_generation() == file.mmap_cache_generation()
        {
            return TestResult::Fail("a new file has the pages of one that is still open");
        }
    }
    let before = file.mmap_cache_generation();
    if !matches!(poll_once(second.write(0, b"x")), Some(Ok(1)))
        || file.mmap_cache_generation() == before
        || !same()
    {
        return TestResult::Fail("a write to a removed file left its pages valid");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_mmap_identity_outlives_the_entry);

/// The flusher frees the clusters of a file that was closed last, for nobody
/// may need one, or sync, before the device is pulled.
fn smoke_fat_flusher_frees_a_closed_file() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let before = free(&volume);
    let Some(file) = write_new(&*root, "F", 3 * CLUSTER, b'f') else {
        return TestResult::Fail("could not write the file");
    };
    let Some(flusher) = volume.bdi() else {
        return TestResult::Fail("the volume has no flusher");
    };
    // Another pass is for the times.
    if !done(poll_once(root.unlink("F")))
        || wait_rcu(sync_inodes_sb(&flusher)).is_none()
        || flusher.has_dirty_io()
    {
        return TestResult::Fail("unlink or the first pass failed");
    }
    drop(file);
    if !flusher.has_dirty_io() {
        return TestResult::Fail("the last close did not tell the flusher");
    }
    if wait_rcu(sync_inodes_sb(&flusher)).is_none()
        || before.is_none()
        || free_on_device(&device) != before.map(|free| (free, true))
    {
        return TestResult::Fail("the flusher left the clusters allocated");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_flusher_frees_a_closed_file);

/// A dentry that is gone holds its file until its grace period ends, which is
/// not an open file: a remount read-only waits for it, and so do `statfs` and
/// a write that finds the volume full.
fn smoke_fat_dentry_that_is_gone_holds_no_clusters() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let before = free(&volume);
    let all = before.map_or(0, |free| free as usize * CLUSTER);
    let removed = |name| {
        let file = write_new(&*root, name, all, b'f')?;
        let gone = done(wait_rcu(root.unlink(name)));
        let reader = narf_rcu::pin();
        narf_rcu::defer_drop(narf_rcu::Owned::new(file), &reader);
        gone.then_some(())
    };
    if removed("A").is_none() || before.is_none() || free(&volume) != before {
        return TestResult::Fail("statfs counts a file that is gone");
    }
    if removed("B").is_none() {
        return TestResult::Fail("could not write the file");
    }
    let Some(Ok(next)) = poll_once(root.create("NEXT")) else {
        return TestResult::Fail("create failed");
    };
    if !matches!(wait_rcu(next.write(0, b"x")), Some(Ok(1))) || !done(wait_rcu(next.truncate(0))) {
        return TestResult::Fail("a file that is gone kept the volume full");
    }
    if removed("C").is_none() || !done(wait_rcu(volume.reconfigure_sb_async(RDONLY, RDONLY, ""))) {
        return TestResult::Fail("a file that is gone kept the volume read-write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_dentry_that_is_gone_holds_no_clusters
);

/// After an error that `errors=remount-ro` takes for the end of writing, no
/// removed file can be freed, and none keeps a remount read-only from it.
fn smoke_fat_remount_after_an_error_waits_for_nothing() -> TestResult {
    let mut opts = FatOpts::defaults(0, 0, 0o022);
    opts.errors = ErrorsMode::RemountRo;
    let device = RamBlockDevice::from_image(512, build_fat12_image(128, b"narf\n"));
    let Some(Ok(volume)) = poll_once(FatVolume::mount_with_opts(device, DomainId::DRIVER_0, opts))
    else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(file) = write_new(&*root, "F", 2 * CLUSTER, b'f') else {
        return TestResult::Fail("could not write the file");
    };
    if !done(poll_once(root.unlink("F"))) {
        return TestResult::Fail("unlink failed");
    }
    volume.note_io_error();
    if !done(wait_rcu(volume.reconfigure_sb_async(RDONLY, RDONLY, ""))) {
        return TestResult::Fail("an open file kept a failed volume read-write");
    }
    drop(file);
    if !done(poll_once(volume.reconfigure_sb_async(RDONLY, RDONLY, "")))
        || poll_once(volume.statfs()).is_none()
    {
        return TestResult::Fail("a closed file is waited for although nothing frees it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_remount_after_an_error_waits_for_nothing
);
