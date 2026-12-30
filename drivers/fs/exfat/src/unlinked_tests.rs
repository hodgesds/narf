// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Files and directories that are removed or renamed while something has them
//! open.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_block::{ram::RamBlockDevice, BlockError};
use narf_filesystem::writeback::sync_inodes_sb;
use narf_filesystem::{sb_flags::RDONLY, DirOps, FileOps, FsError, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use super::mount_opts::{ErrorsPolicy, ExfatOpts};
use super::tests::{build_exfat_image, poll_once};
use super::volume::ExfatVolume;
use narf_lib::tcb_arena::TcbArc;

type Volume = TcbArc<ExfatVolume<RamBlockDevice>>;

/// Clusters of one sector.
const CLUSTER: usize = 512;

fn mount(device: &Arc<RamBlockDevice>) -> Option<Volume> {
    poll_once(ExfatVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()
}

/// A volume whose root has room for the names of a test, so that no change of
/// one needs a cluster.
fn mounted() -> Option<(Arc<RamBlockDevice>, Volume)> {
    let device = RamBlockDevice::from_image(512, build_exfat_image("HELLO.TXT", b"hello"));
    let volume = mount(&device)?;
    let root = volume.root();
    for name in ["1", "2", "3", "4", "5", "6"] {
        poll_once(root.create(name))?.ok()?;
    }
    for name in ["1", "2", "3", "4", "5", "6"] {
        poll_once(root.unlink(name))?.ok()?;
    }
    Some((device, volume))
}

/// A new file of `len` times `byte`.
fn write_new(dir: &dyn DirOps, name: &str, len: usize, byte: u8) -> Option<TcbArc<dyn FileOps>> {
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

/// The free clusters by the bitmap on the device.
fn free_on_device(device: &Arc<RamBlockDevice>) -> Option<u64> {
    free(&mount(device)?)
}

/// A file that lost its name stays whole for those who have it open
/// (`exfat_evict_inode`): it reads and writes as before, no other file gets its
/// clusters or what it writes, and all of them are free again after the last
/// close.
fn smoke_exfat_removed_open_file_keeps_its_clusters() -> TestResult {
    const LEN: usize = 4 * CLUSTER;
    const SMALL: usize = 2 * CLUSTER;
    for replaced in [false, true] {
        let Some((device, volume)) = mounted() else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let moved = replaced.then(|| write_new(&*root, "moved", SMALL, b'm'));
        let before = free(&volume);
        let Some(open) = write_new(&*root, "open", LEN, b'o') else {
            return TestResult::Fail("could not write the file");
        };
        let Some(Ok(second)) = poll_once(root.lookup_async("open")) else {
            return TestResult::Fail("lookup failed");
        };
        let number = open.ino();
        let removed = if replaced {
            poll_once(root.rename("moved", "open"))
        } else {
            poll_once(root.unlink("open"))
        };
        if !done(removed) {
            return TestResult::Fail("the file was not removed");
        }
        // Another file gets every cluster that is free, and the old name if it
        // is free: with the slot, and made in the same second, it was taken for
        // the old one.
        let name = if replaced { "next" } else { "open" };
        let all = free(&volume).map_or(0, |free| free as usize * CLUSTER);
        let Some(next) = write_new(&*root, name, all, b'n') else {
            return TestResult::Fail("could not write the next file");
        };
        if !replaced && next.ino() != number {
            return TestResult::Fail("the slot was not used again (test premise)");
        }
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
            && done(poll_once(open.set_perms(0o444)))
            && second.stat().size == 2 * LEN as u64
            && done(poll_once(open.truncate(100)))
            && holds(&*second, 100, b'w')
            && done(poll_once(open.truncate(0)))
            && matches!(poll_once(second.write(0, &[b'z'; LEN])), Some(Ok(LEN)))
            && holds(&*open, LEN, b'z')
            && done(poll_once(open.fallocate(1, 0, 2 * LEN as u64)))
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
        if open.ino() != second.ino() || [next.ino(), 1].contains(&open.ino()) {
            return TestResult::Fail("a removed file has the number of another one");
        }
        if !done(poll_once(root.unlink(name))) || free(&volume) == before {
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
            || free_on_device(&device) != before
        {
            return TestResult::Fail("the device was not told that they are free");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_removed_open_file_keeps_its_clusters
);

/// A file that is renamed while it is open goes on as the same file, to another
/// directory too, and its pages stay its own when another one gets its slot.
fn smoke_exfat_renamed_open_file_goes_on() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Some(file), Some(Ok(dir))) = (
        write_new(&*root, "file", CLUSTER, b'f'),
        poll_once(root.mkdir("dir")),
    ) else {
        return TestResult::Fail("could not write the file");
    };
    let (slot, identity) = (file.ino(), file.mmap_backing_identity());
    if !done(poll_once(root.rename_to("file", &*dir, "moved", 0))) {
        return TestResult::Fail("rename failed");
    }
    let (Some(Ok(second)), Some(other)) = (
        poll_once(dir.lookup_async("moved")),
        write_new(&*root, "file", CLUSTER, b'n'),
    ) else {
        return TestResult::Fail("lookup or create failed");
    };
    if other.ino() != slot {
        return TestResult::Fail("the slot was not used again (test premise)");
    }
    if !matches!(poll_once(file.write(0, &[b'w'; 2 * CLUSTER])), Some(Ok(n)) if n == 2 * CLUSTER)
        || !holds(&*second, 2 * CLUSTER, b'w')
        || !holds(&*other, CLUSTER, b'n')
    {
        return TestResult::Fail("a write to a renamed file is not its own");
    }
    let same = || {
        file.mmap_backing_identity() == identity
            && second.mmap_backing_identity() == identity
            && file.mmap_cache_generation() == second.mmap_cache_generation()
            && other.mmap_backing_identity() != identity
            && file.mmap_cache_generation() != other.mmap_cache_generation()
    };
    if !same() {
        return TestResult::Fail("the pages of a renamed file are not its own");
    }
    let before = file.mmap_cache_generation();
    if !done(poll_once(dir.unlink("moved")))
        || file.mmap_cache_generation() == before
        || !same()
        || !holds(&*file, 2 * CLUSTER, b'w')
    {
        return TestResult::Fail("those of a removed file are not");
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
kernel_test_in!("drivers/fs/exfat", smoke_exfat_renamed_open_file_goes_on);

/// A directory that is removed while it is open has no names any more and gets
/// none (`IS_DEADDIR`), and its cluster is no other file's.
fn smoke_exfat_removed_open_directory_has_no_names() -> TestResult {
    for replaced in [false, true] {
        let Some((device, volume)) = mounted() else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        if replaced && !matches!(poll_once(root.mkdir("other")), Some(Ok(_))) {
            return TestResult::Fail("mkdir failed");
        }
        let before = free(&volume);
        let Some(Ok(dir)) = poll_once(root.mkdir("dir")) else {
            return TestResult::Fail("mkdir failed");
        };
        let removed = if replaced {
            poll_once(root.rename("other", "dir"))
        } else {
            poll_once(root.rmdir("dir"))
        };
        if !done(removed) {
            return TestResult::Fail("the directory was not removed");
        }
        let all = free(&volume).map_or(0, |free| free as usize * CLUSTER);
        let Some(next) = write_new(&*root, "next", all, b'n') else {
            return TestResult::Fail("could not write the next file");
        };
        fn gone<T>(result: Option<Result<T, FsError>>) -> bool {
            matches!(result, Some(Err(FsError::NotFound)))
        }
        if !gone(poll_once(dir.create("x")))
            || !gone(poll_once(dir.mkdir("x")))
            || !gone(poll_once(dir.lookup_async("x")))
            || !gone(poll_once(dir.lookup_dir_async("x")))
            || !gone(poll_once(dir.unlink("x")))
            || !gone(poll_once(root.rename_to("next", &*dir, "x", 0)))
            || !gone(poll_once(dir.enumerate_async(0, 8)))
        {
            return TestResult::Fail("a removed directory still has names");
        }
        // Its times are the inode's, and still change.
        if !done(poll_once(
            dir.set_dir_times_async(None, Some(1_000_000_000_000_000_000)),
        )) || dir.dir_mtime_ns() != 1_000_000_000_000_000_000
        {
            return TestResult::Fail("a removed directory refused new times");
        }
        if !holds(&*next, all, b'n') || !done(poll_once(root.unlink("next"))) {
            return TestResult::Fail("a removed directory changed a file");
        }
        drop((next, dir));
        // The one that replaced it leaves nothing behind.
        if before.is_none()
            || free(&volume) != before
            || !done(wait_rcu(root.syncfs()))
            || free_on_device(&device) != before
        {
            return TestResult::Fail("a removed directory kept its cluster");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_removed_open_directory_has_no_names
);

/// An unmount frees a removed file although its node is still there: only a
/// dentry that is gone can hold one by then.
fn smoke_exfat_unmount_frees_what_a_dentry_holds() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let before = free(&volume);
    let Some(file) = write_new(&*root, "f", 3 * CLUSTER, b'f') else {
        return TestResult::Fail("could not write the file");
    };
    if !done(poll_once(root.unlink("f"))) || !done(wait_rcu(root.syncfs())) {
        return TestResult::Fail("unlink or syncfs failed");
    }
    if free_on_device(&device).map(|free| free + 3) != before {
        return TestResult::Fail("syncfs freed a file that is open");
    }
    volume.kill_sb();
    if !done(wait_rcu(root.syncfs())) || before.is_none() || free_on_device(&device) != before {
        return TestResult::Fail("an unmount left a removed file allocated");
    }
    // Its node lets go of nothing that another file has by now.
    let all = before.map_or(0, |free| free as usize * CLUSTER);
    let Some(next) = write_new(&*root, "next", all, b'n') else {
        return TestResult::Fail("the clusters were not used again");
    };
    if !holds(&*file, 0, 0) {
        return TestResult::Fail("a node of the freed file reads another one");
    }
    drop(file);
    if !done(wait_rcu(root.syncfs())) || !holds(&*next, all, b'n') || free(&volume) != Some(0) {
        return TestResult::Fail("a cluster was freed twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_unmount_frees_what_a_dentry_holds
);

/// What a removed file had is there for the next one as soon as it is closed,
/// on a volume that is full too.
fn smoke_exfat_full_volume_takes_clusters_of_a_closed_file() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let all = free(&volume).map_or(0, |free| free as usize * CLUSTER);
    let (Some(full), Some(Ok(next))) = (
        write_new(&*root, "full", all, b'f'),
        poll_once(root.create("next")),
    ) else {
        return TestResult::Fail("could not fill the volume");
    };
    if !done(poll_once(root.unlink("full")))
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
    "drivers/fs/exfat",
    smoke_exfat_full_volume_takes_clusters_of_a_closed_file
);

/// The flusher frees the clusters of a file that was closed last, for nobody
/// may need one, or sync, before the device is pulled.
fn smoke_exfat_flusher_frees_a_closed_file() -> TestResult {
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
        || free_on_device(&device) != before
    {
        return TestResult::Fail("the flusher left the clusters allocated");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/exfat", smoke_exfat_flusher_frees_a_closed_file);

/// A dentry that is gone holds its file until its grace period ends, which is
/// not an open file: a remount read-only waits for it, and so do `statfs` and
/// a write that finds the volume full.
fn smoke_exfat_dentry_that_is_gone_holds_no_clusters() -> TestResult {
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
    "drivers/fs/exfat",
    smoke_exfat_dentry_that_is_gone_holds_no_clusters
);

/// After an error that `errors=remount-ro` takes for the end of writing, no
/// removed file can be freed, and none keeps a remount read-only from it.
fn smoke_exfat_remount_after_an_error_waits_for_nothing() -> TestResult {
    let mut opts = ExfatOpts::defaults(0, 0, 0o022);
    opts.errors = ErrorsPolicy::RemountRo;
    let device = RamBlockDevice::from_image(512, build_exfat_image("HELLO.TXT", b"hello"));
    let Some(Ok(volume)) = poll_once(ExfatVolume::mount_with_opts(
        device,
        DomainId::DRIVER_0,
        opts,
    )) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(file) = write_new(&*root, "F", 2 * CLUSTER, b'f') else {
        return TestResult::Fail("could not write the file");
    };
    if !done(poll_once(root.unlink("F"))) {
        return TestResult::Fail("unlink failed");
    }
    let failed: Result<(), _> = Err(FsError::Io(BlockError::IOError));
    let _ = volume.mutation_result(failed);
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
    "drivers/fs/exfat",
    smoke_exfat_remount_after_an_error_waits_for_nothing
);

/// The nodes of a file see one size, so an append through one goes after what
/// another one appended, also when the file was renamed in between, and it has
/// the `st_ino` of its name and not of the file that has the old one now.
fn smoke_exfat_nodes_of_a_file_share_its_size() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(first) = write_new(&*root, "log", 10, b'a') else {
        return TestResult::Fail("could not write the file");
    };
    let append = |file: &dyn FileOps| {
        matches!(
            poll_once(file.write(file.stat().size, &[b'a'; 10])),
            Some(Ok(10))
        )
    };
    let Some(Ok(second)) = poll_once(root.lookup_async("log")) else {
        return TestResult::Fail("lookup failed");
    };
    if !append(&*second) || !append(&*first) || !holds(&*second, 30, b'a') {
        return TestResult::Fail("an append went over another one");
    }
    if !done(poll_once(root.rename("log", "log.1"))) {
        return TestResult::Fail("rename failed");
    }
    let (Some(new), Some(Ok(third))) = (
        write_new(&*root, "log", 1, b'n'),
        poll_once(root.lookup_async("log.1")),
    ) else {
        return TestResult::Fail("create or lookup failed");
    };
    if !append(&*third) || !append(&*first) || !holds(&*second, 50, b'a') {
        return TestResult::Fail("an append after a rename went over another one");
    }
    if first.ino() != third.ino() || first.ino() == new.ino() {
        return TestResult::Fail("a renamed file has the number of another one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_nodes_of_a_file_share_its_size
);

/// The nodes of a directory see it grow, whichever of them a name goes into.
fn smoke_exfat_rename_between_nodes_of_one_directory() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Some(Ok(from)), Some(Ok(to))) = (
        poll_once(root.mkdir("dir")),
        poll_once(root.lookup_dir_async("dir")),
    ) else {
        return TestResult::Fail("mkdir or lookup failed");
    };
    for name in ["a", "b", "c", "d"] {
        if !matches!(poll_once(from.create(name)), Some(Ok(_))) {
            return TestResult::Fail("create failed");
        }
    }
    // Too long for what is left of the first cluster.
    let long = "n".repeat(100);
    if !done(poll_once(from.rename_to("a", &*to, &long, 0))) {
        return TestResult::Fail("rename failed");
    }
    for dir in [&from, &to] {
        if !matches!(poll_once(dir.lookup_async(&long)), Some(Ok(_))) {
            return TestResult::Fail("the renamed file is lost");
        }
    }
    // What was removed still has a mode (`exfat_setattr`).
    let emptied = ["b", "c", "d", &long]
        .iter()
        .all(|name| done(poll_once(from.unlink(name))));
    if !emptied
        || !done(poll_once(root.rmdir("dir")))
        || !done(poll_once(to.set_dir_mode_async(0o555)))
    {
        return TestResult::Fail("chmod of a removed directory failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_rename_between_nodes_of_one_directory
);

/// Syncs a file when it is dropped, as the last of a filesystem does that is
/// mounted from an image.
struct SyncAtEnd {
    image: TcbArc<dyn FileOps>,
    synced: Arc<AtomicBool>,
}

impl Drop for SyncAtEnd {
    fn drop(&mut self) {
        let synced = (0..100_000).any(|_| done(poll_once(self.image.fsync(false))));
        self.synced.store(synced, Ordering::Relaxed);
    }
}

/// Whoever waits for a file that is gone keeps nobody from the volume: another
/// destructor may have to get done first, and need it.
fn smoke_exfat_full_volume_waits_without_the_lock() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Some(image), Some(next)) = (
        write_new(&*root, "IMAGE", CLUSTER, b'i'),
        write_new(&*root, "NEXT", CLUSTER, b'n'),
    ) else {
        return TestResult::Fail("could not write the files");
    };
    for case in 0..4 {
        let all = free(&volume).map_or(0, |free| free as usize * CLUSTER);
        let Some(full) = write_new(&*root, "FULL", all, b'f') else {
            return TestResult::Fail("could not fill the volume");
        };
        if !done(poll_once(root.unlink("FULL"))) {
            return TestResult::Fail("unlink failed");
        }
        let synced = Arc::new(AtomicBool::new(false));
        let reader = narf_rcu::pin();
        narf_rcu::defer_drop(narf_rcu::Owned::new(full), &reader);
        let last = SyncAtEnd {
            image: image.clone(),
            synced: synced.clone(),
        };
        narf_rcu::defer_drop(narf_rcu::Owned::new(last), &reader);
        drop(reader);
        let end = next.stat().size;
        let got_room = match case {
            0 => matches!(wait_rcu(next.write(end, b"x")), Some(Ok(1))),
            1 => done(wait_rcu(next.truncate(end + CLUSTER as u64))),
            2 => done(wait_rcu(next.fallocate(0, end, CLUSTER as u64))),
            _ => matches!(wait_rcu(root.mkdir("dir")), Some(Ok(_))),
        };
        if !got_room {
            return TestResult::Fail("the clusters of a file that is gone were not used");
        }
        if !synced.load(Ordering::Relaxed) {
            return TestResult::Fail("the volume was locked while it waited");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/exfat",
    smoke_exfat_full_volume_waits_without_the_lock
);
