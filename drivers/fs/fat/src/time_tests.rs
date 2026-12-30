// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When the times of a file change, and when they are stored.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::{pin, Pin};
use core::task::{Context, Poll, Waker};

use narf_block::ram::RamBlockDevice;
use narf_filesystem::writeback::{InodeWritebackOps, WritebackControl};
use narf_filesystem::{DirOps, FileOps, FsError, FsInstance, WallNs};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use super::dir::{fat_time_from_unix, fat_time_to_unix_ns, FatTimes};
use super::tests::{build_fat12_image, drive, fat12_root_slot, poll_once, DeferredDmaDevice};
use super::volume::FatVolume;
use narf_lib::tcb_arena::TcbArc;

const SEC: WallNs = 1_000_000_000;
/// 2001-01-01, long before any change that a test makes.
const OLD: WallNs = 978_307_200 * SEC;

/// Now, as the write time holds it.
fn now() -> WallNs {
    FatTimes::mtime_of(narf_time::now_wall().as_nanos(), 0).into()
}

type Volume = TcbArc<FatVolume<RamBlockDevice>>;

fn mount(device: &Arc<RamBlockDevice>) -> Option<Volume> {
    poll_once(FatVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()
}

/// A volume with the file `NARF.TXT`, whose entry is the first of the root.
fn mounted() -> Option<(Arc<RamBlockDevice>, Volume)> {
    let device = RamBlockDevice::from_image(512, build_fat12_image(128, b"narf\n"));
    let volume = mount(&device)?;
    Some((device, volume))
}

/// The first entry of the root, as it is on the device.
fn first_entry(device: &RamBlockDevice) -> Vec<u8> {
    fat12_root_slot(&mut device.snapshot(), 0).to_vec()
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

/// `fat_time_unix2fat` is the inverse of `fat_time_fat2unix` on every day there
/// is, and what is outside of them becomes the first or the last time.
fn smoke_fat_time_encode() -> TestResult {
    let day = 86_400 * SEC;
    let first = 315_532_800 * SEC;
    let last = 4_354_819_198 * SEC;
    let mut ns = first;
    let mut previous = 0;
    while ns <= last {
        let (time, date, hundredths) = fat_time_from_unix(ns + 47_527 * SEC, 0);
        if WallNs::from(fat_time_to_unix_ns(time, date, 0, 0)) != ns + 47_526 * SEC
            || hundredths != 100
            || date <= previous
        {
            return TestResult::Fail("a day does not come back");
        }
        previous = date;
        ns += day;
    }
    if previous != (127 << 9) | (12 << 5) | 31 {
        return TestResult::Fail("the last day is not 2107-12-31");
    }
    let edges = [
        (first - 1, (0, 0x21, 0)),
        (-day, (0, 0x21, 0)),
        (last, (0xBF7D, 0xFF9F, 0)),
        (last + 2 * SEC, (0xBF7D, 0xFF9F, 199)),
        (first + 3 * SEC + 450_000_000, (1, 0x21, 145)),
    ];
    if edges
        .iter()
        .any(|(ns, want)| fat_time_from_unix(*ns, 0) != *want)
    {
        return TestResult::Fail("an edge was not encoded as Linux does");
    }
    // Local time is an hour ahead of UTC, so the new year is one before.
    if fat_time_from_unix(first - 3600 * SEC, -3600) != (0, 0x21, 0)
        || fat_time_from_unix(first + day, 3600) != (23 << 11, 0x21, 0)
    {
        return TestResult::Fail("the time zone was not applied");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_time_encode);

/// Times that are set show in every open node of the file at once, in the
/// steps that the entry has, and get to the entry by a sync or the flusher.
fn smoke_fat_set_times() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Some(Ok(file)), Some(Ok(other))) = (
        poll_once(root.lookup_async("NARF.TXT")),
        poll_once(root.lookup_async("NARF.TXT")),
    ) else {
        return TestResult::Fail("lookup failed");
    };
    let shown = |file: &dyn FileOps| {
        let attrs = file.inode_attrs();
        (attrs.atime_ns, attrs.mtime_ns, attrs.ctime_ns)
    };
    let before = first_entry(&device);
    // 2001-01-01 05:00:03.5
    let set = OLD + 18_003 * SEC + SEC / 2;
    let stored = OLD + 18_002 * SEC;
    if !matches!(
        poll_once(file.set_times_async(Some(set), Some(set))),
        Some(Ok(()))
    ) || shown(&*other) != (OLD, stored, stored)
    {
        return TestResult::Fail("the other node does not show the times");
    }
    if first_entry(&device) != before {
        return TestResult::Fail("the entry did not wait for the sync");
    }
    if !matches!(poll_once(volume.sync()), Some(Ok(()))) {
        return TestResult::Fail("sync failed");
    }
    let (time, date, _) = fat_time_from_unix(set, 0);
    let mut want = before;
    want[18..20].copy_from_slice(&date.to_le_bytes());
    want[22..24].copy_from_slice(&time.to_le_bytes());
    want[24..26].copy_from_slice(&date.to_le_bytes());
    if first_entry(&device) != want {
        return TestResult::Fail("the entry has other bytes than its new times");
    }

    // One of the two leaves the other as it is, and both have their bounds.
    for (atime, mtime, want) in [
        (None, Some(-1), (OLD, 315_532_800 * SEC)),
        (
            Some(1 << 80),
            None,
            (4_354_732_800 * SEC, 315_532_800 * SEC),
        ),
    ] {
        let done = poll_once(file.set_times_async(atime, mtime));
        if done != Some(Ok(())) || shown(&*other) != (want.0, want.1, want.1) {
            return TestResult::Fail("a time was not held to the bounds");
        }
    }

    // What waits goes along with a rename, and is written when the last node
    // is gone.
    let _ = poll_once(file.set_times_async(None, Some(OLD)));
    if !matches!(poll_once(root.rename("NARF.TXT", "NEW.TXT")), Some(Ok(()))) {
        return TestResult::Fail("rename failed");
    }
    drop((file, other));
    if !write_back(&*volume) {
        return TestResult::Fail("the flusher failed");
    }
    let again = mount(&device).and_then(|v| poll_once(v.root().lookup_async("NEW.TXT"))?.ok());
    if again.is_none_or(|file| file.inode_attrs().mtime_ns != OLD) {
        return TestResult::Fail("the renamed file lost its time");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_set_times);

/// A directory has times like a file, but for the root, which has no entry
/// and stays at 0. A removed file takes them, and leaves the entry alone.
fn smoke_fat_set_times_of_directories_and_removed_files() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(Ok(dir)) = poll_once(root.mkdir("DIR")) else {
        return TestResult::Fail("mkdir failed");
    };
    for (dir, want) in [(&dir, OLD), (&root, 0)] {
        let done = poll_once(dir.set_dir_times_async(Some(OLD), Some(OLD)));
        if done != Some(Ok(())) || (dir.inode_attrs().atime_ns, dir.dir_mtime_ns()) != (want, want)
        {
            return TestResult::Fail("a directory shows other times");
        }
    }
    let Some(Ok(gone)) = poll_once(root.lookup_async("NARF.TXT")) else {
        return TestResult::Fail("lookup failed");
    };
    let _ = poll_once(gone.set_times_async(Some(OLD), Some(OLD)));
    if !matches!(poll_once(root.unlink("NARF.TXT")), Some(Ok(()))) {
        return TestResult::Fail("unlink failed");
    }
    let today = FatTimes::atime_of(narf_time::now_wall().as_nanos(), 0);
    if gone.inode_attrs().atime_ns != today.into() || gone.inode_attrs().mtime_ns == OLD {
        return TestResult::Fail("the removal did not move the times of the file");
    }
    if poll_once(root.create("NEXT.TXT")).is_none_or(|file| file.is_err()) {
        return TestResult::Fail("create failed");
    }
    let _ = poll_once(gone.set_times_async(Some(OLD), Some(OLD)));
    let entry = first_entry(&device);
    if gone.inode_attrs().mtime_ns != OLD {
        return TestResult::Fail("a removed file refused new times");
    }
    if !matches!(poll_once(volume.sync()), Some(Ok(()))) || first_entry(&device) != entry {
        return TestResult::Fail("a removed file wrote to the entry of the next one");
    }
    let again = mount(&device).and_then(|v| poll_once(v.root().lookup_dir_async("DIR"))?.ok());
    if again.is_none_or(|dir| dir.dir_mtime_ns() != OLD) {
        return TestResult::Fail("the time of the directory was not stored");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_set_times_of_directories_and_removed_files
);

/// What changes a file moves its modification time to now, and what changes the
/// names in a directory that of the directory.
fn smoke_fat_changes_move_times() -> TestResult {
    let Some((_, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let from = now();
    let Some(Ok(dir)) = poll_once(root.mkdir("DIR")) else {
        return TestResult::Fail("mkdir failed");
    };
    let Some(Ok(file)) = poll_once(dir.create("A.TXT")) else {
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
            moved(d, f, dir.create("B.TXT")),
        ),
        (
            "wrong times after mkdir",
            (true, false),
            moved(d, f, dir.mkdir("C")),
        ),
        (
            "wrong times after rename",
            (true, false),
            moved(d, f, dir.rename("B.TXT", "B2.TXT")),
        ),
        (
            "wrong times after unlink",
            (true, false),
            moved(d, f, dir.unlink("B2.TXT")),
        ),
        (
            "wrong times after rmdir",
            (true, false),
            moved(d, f, dir.rmdir("C")),
        ),
    ];
    for (what, want, got) in checks {
        if got != Some(want) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_changes_move_times);

/// A read moves the access date, which has only a day: the second one of a day
/// changes nothing. Directories have none (`SB_NODIRATIME`).
fn smoke_fat_reads_move_the_access_date() -> TestResult {
    let Some((device, volume)) = mounted() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(Ok(file)) = poll_once(root.lookup_async("NARF.TXT")) else {
        return TestResult::Fail("lookup failed");
    };
    let _ = poll_once(file.set_times_async(Some(OLD), Some(OLD)));
    let _ = poll_once(volume.sync());
    let before = first_entry(&device);
    if !file.atime_needs_update(false) || root.dir_atime_needs_update(false) {
        return TestResult::Fail("the wrong reads move the access date");
    }
    file.update_atime();
    let today = FatTimes::atime_of(narf_time::now_wall().as_nanos(), 0);
    let attrs = file.inode_attrs();
    if (attrs.atime_ns, attrs.mtime_ns) != (today.into(), OLD) || file.atime_needs_update(false) {
        return TestResult::Fail("the access date is not today");
    }
    let (_, date, _) = fat_time_from_unix(today.into(), 0);
    let mut want = before.clone();
    want[18..20].copy_from_slice(&date.to_le_bytes());
    if first_entry(&device) != before || !write_back(&*volume) || first_entry(&device) != want {
        return TestResult::Fail("the flusher did not store the access date");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_reads_move_the_access_date);

type SlowVolume = TcbArc<FatVolume<DeferredDmaDevice>>;

fn mount_slow(device: &Arc<DeferredDmaDevice>) -> Option<SlowVolume> {
    drive(FatVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()
}

/// Poll `first` `ahead` times, and then the two in turn until both are done.
fn race<A: Future, B: Future>(ahead: usize, first: A, second: B) -> Option<(A::Output, B::Output)> {
    let mut context = Context::from_waker(Waker::noop());
    let (mut first, mut second) = (pin!(first), pin!(second));
    let (mut a, mut b) = (None, None);
    for turn in 0..2000 {
        if a.is_none() {
            if let Poll::Ready(done) = first.as_mut().poll(&mut context) {
                a = Some(done);
            }
        }
        if b.is_none() && turn >= ahead {
            if let Poll::Ready(done) = second.as_mut().poll(&mut context) {
                b = Some(done);
            }
        }
        if a.is_some() && b.is_some() {
            break;
        }
    }
    a.zip(b)
}

/// A file that is renamed or removed leaves its slot to the next one, however
/// the two are timed: its open nodes write neither size nor times there, not
/// even one that is looked up meanwhile, and a renamed file has its own.
fn smoke_fat_freed_slot_is_the_next_files() -> TestResult {
    const LONG: &str = "a name that is long enough.txt";
    const MOVED: &str = "another one that is long.txt";
    // The size and the modification time of `name` on the device.
    let stored = |device: &Arc<DeferredDmaDevice>, name: &str| {
        let volume = mount_slow(device)?;
        let file = drive(volume.root().lookup_async(name))?.ok()?;
        Some((file.stat().size, file.inode_attrs().mtime_ns))
    };
    for renamed in [false, true] {
        for ahead in 0..60 {
            let device = DeferredDmaDevice::from_image(512, build_fat12_image(128, b""));
            let Some(volume) = mount_slow(&device) else {
                return TestResult::Fail("mount failed");
            };
            let root = volume.root();
            let Some(Ok(file)) = drive(root.create(LONG)) else {
                return TestResult::Fail("create failed");
            };
            let leave = async {
                if renamed {
                    root.rename(LONG, MOVED).await
                } else {
                    root.unlink(LONG).await
                }
            };
            let come = async {
                let name = if renamed { MOVED } else { LONG };
                let seen = root.lookup_async(name).await.ok();
                let next = root.create("NEXT.TXT").await?;
                next.write(0, b"next").await?;
                Ok::<_, FsError>((seen, next))
            };
            let Some((Ok(()), Ok((seen, next)))) = race(ahead, leave, come) else {
                return TestResult::Fail("one of the two failed");
            };
            // A removed file has no clusters that it could write to.
            let written = !renamed || matches!(drive(file.write(0, b"moved")), Some(Ok(5)));
            // Both nodes of a file have the same times, which it also keeps.
            for node in [Some(&file), seen.as_ref()].into_iter().flatten() {
                let _ = drive(node.set_times_async(Some(OLD), Some(OLD)));
                if file.inode_attrs().mtime_ns != OLD {
                    return TestResult::Fail("two nodes of one file have times of their own");
                }
                let _ = drive(node.set_times_async(None, Some(OLD + 1_000_000_000_000)));
                if renamed && file.inode_attrs().mtime_ns == OLD {
                    return TestResult::Fail("two nodes of one file have times of their own");
                }
            }
            let _ = drive(file.set_times_async(Some(OLD), Some(OLD)));
            let shown = next.inode_attrs().mtime_ns;
            if !written || !matches!(drive(volume.sync()), Some(Ok(()))) {
                return TestResult::Fail("a write or the sync failed");
            }
            if stored(&device, "NEXT.TXT") != Some((4, shown)) || shown == OLD {
                return TestResult::Fail("the next file in a slot got what was the last one's");
            }
            if renamed && stored(&device, MOVED) != Some((5, OLD)) {
                return TestResult::Fail("a renamed file lost its size or its time");
            }
            volume.bdi().inspect(|bdi| bdi.unregister());
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_freed_slot_is_the_next_files);

/// A file that is truncated after its name was found and before it is removed
/// has no clusters left to free: they may be another file's by then.
fn smoke_fat_unlink_frees_what_the_file_has() -> TestResult {
    let mut met = false;
    // How often the truncate is polled alone, and then the two in turn, before
    // the unlink is kept waiting.
    for (ahead, turns) in (0..160).map(|n| (n / 16, n % 16)) {
        let device = DeferredDmaDevice::from_image(512, build_fat12_image(64, b"narf\n"));
        let Some(volume) = mount_slow(&device) else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let (Some(Ok(file)), Some(Ok(other))) = (
            drive(root.lookup_async("NARF.TXT")),
            drive(root.create("OTHER.TXT")),
        ) else {
            return TestResult::Fail("lookup or create failed");
        };
        // The other file gets every cluster there is.
        let mut fill = pin!(async {
            file.truncate(0).await?;
            let mut size = 0;
            while let Ok(done @ 1..) = other.write(size, &[0x5A; 512]).await {
                size += done as u64;
            }
            Ok::<_, FsError>(())
        });
        let mut unlink = pin!(root.unlink("NARF.TXT"));
        let mut context = Context::from_waker(Waker::noop());
        let mut poll = |future: Pin<&mut dyn Future<Output = Result<(), FsError>>>, times| {
            let mut future = future;
            (0..times).any(|_| future.as_mut().poll(&mut context).is_ready())
        };
        if poll(fill.as_mut(), ahead)
            || (0..turns).any(|_| poll(unlink.as_mut(), 1) || poll(fill.as_mut(), 1))
            // Not if it waits for what the unlink holds.
            || !poll(fill.as_mut(), 5000)
            || !poll(unlink.as_mut(), 1000)
        {
            continue;
        }
        // What is left of the entry says whether the truncate was first.
        let entry = fat12_root_slot(&mut device.snapshot(), 0).to_vec();
        if (entry[0], entry[26], entry[27]) != (0xE5, 0, 0) {
            continue;
        }
        met = true;
        let Some(Ok(third)) = drive(root.create("THIRD.TXT")) else {
            return TestResult::Fail("create failed");
        };
        if matches!(drive(third.write(0, b"x")), Some(Ok(_))) {
            return TestResult::Fail("the unlink freed a cluster of another file");
        }
        volume.bdi().inspect(|bdi| bdi.unregister());
    }
    if met {
        TestResult::Pass
    } else {
        TestResult::Fail("no truncate was ahead of the unlink")
    }
}
kernel_test_in!("drivers/fs/fat", smoke_fat_unlink_frees_what_the_file_has);

/// Times that the flusher or a sync writes while the file is renamed go along.
fn smoke_fat_rename_takes_waiting_times() -> TestResult {
    for ahead in 0..40 {
        let device = DeferredDmaDevice::from_image(512, build_fat12_image(128, b"narf\n"));
        let Some(volume) = mount_slow(&device) else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let Some(Ok(file)) = drive(root.lookup_async("NARF.TXT")) else {
            return TestResult::Fail("lookup failed");
        };
        let _ = drive(file.set_times_async(None, Some(OLD)));
        drop(file);
        let moved = race(ahead, root.rename("NARF.TXT", "NEW.TXT"), volume.sync());
        if !matches!(moved, Some((Ok(()), Ok(())))) || !matches!(drive(volume.sync()), Some(Ok(())))
        {
            return TestResult::Fail("the rename or a sync failed");
        }
        let again = mount_slow(&device).and_then(|v| drive(v.root().lookup_async("NEW.TXT"))?.ok());
        if again.is_none_or(|file| file.inode_attrs().mtime_ns != OLD) {
            return TestResult::Fail("the renamed file has its time from before");
        }
        volume.bdi().inspect(|bdi| bdi.unregister());
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_rename_takes_waiting_times);

/// A sync is not done while the flusher has yet to write what it took.
fn smoke_fat_sync_waits_for_the_flusher() -> TestResult {
    let device = DeferredDmaDevice::from_image(512, build_fat12_image(128, b"narf\n"));
    let Some(volume) = mount_slow(&device) else {
        return TestResult::Fail("mount failed");
    };
    let Some(Ok(file)) = drive(volume.root().lookup_async("NARF.TXT")) else {
        return TestResult::Fail("lookup failed");
    };
    let _ = drive(file.set_times_async(None, Some(OLD)));
    let wbc = WritebackControl::flush_range(0, u64::MAX);
    let mut flusher = pin!(InodeWritebackOps::write_inode(&*volume, &wbc));
    let mut context = Context::from_waker(Waker::noop());
    if flusher.as_mut().poll(&mut context).is_ready() {
        return TestResult::Fail("the flusher had nothing to wait for");
    }
    let mut sync = pin!(volume.sync());
    if drive(sync.as_mut()).is_some() {
        return TestResult::Fail("the sync did not wait for the flusher");
    }
    if !matches!(drive(flusher), Some(Ok(()))) || !matches!(drive(sync), Some(Ok(()))) {
        return TestResult::Fail("the flusher or the sync failed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_sync_waits_for_the_flusher);
