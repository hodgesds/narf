// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What becomes of a deleted subvolume (Linux `btrfs_delete_subvolume`,
//! `btrfs_drop_snapshot`): it goes on for whoever has it open or mounted, its
//! space comes back once nobody has, a snapshot of it is not touched, and a
//! drop that was interrupted is finished after the next mount.

use super::snapshots::check_ref_counts;
use super::*;
use crate::volume::Subvol;
use crate::write::drop_tree::{drop_step, Step};
use alloc::string::String;
use narf_filesystem::{DirOps, FileOps, FsInstance};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

type Vol = TcbArc<BtrfsVolume<narf_block::SyncBlock>>;
type Dir = TcbArc<dyn DirOps>;
type Outcome = Result<(), &'static str>;

/// Files of a subvolume: enough for a tree of several leaves.
const FILES: usize = 160;

fn result(r: Outcome) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn done<T>(r: Option<Result<T, FsError>>, why: &'static str) -> Result<T, &'static str> {
    r.and_then(|r| r.ok()).ok_or(why)
}

fn sync(vol: &Vol) -> Outcome {
    done(poll_once(vol.sync_to_disk()), "sync failed")
}

fn put(file: &TcbArc<dyn FileOps>, body: &[u8]) -> Outcome {
    match poll_once(file.write(0, body)) {
        Some(Ok(n)) if n == body.len() => Ok(()),
        _ => Err("write failed"),
    }
}

fn has(dir: &Dir, name: &str, want: &[u8]) -> Outcome {
    let file = done(poll_once(dir.lookup_async(name)), "lookup failed")?;
    if read_all(&file, want.len() + 512).as_deref() == Some(want) {
        Ok(())
    } else {
        Err("a file does not read back")
    }
}

fn name(i: usize) -> String {
    alloc::format!("file-{i:02}-with-a-name-that-fills-the-leaves-faster")
}

/// What file `i` holds; `seed` tells one tree's files from another's.
fn body(i: usize, seed: u8) -> Vec<u8> {
    alloc::vec![seed.wrapping_add(i as u8); 4096]
}

/// Make subvolume `name` in the mounted one: its id and its root directory.
fn make(vol: &Vol, name: &str) -> Result<(u64, Dir), &'static str> {
    let root = vol.root();
    let made = crate::write::create_subvolume(vol, root.ino(), name, false);
    let id = done(poll_once(made), "subvolume creation failed")?;
    let dir = done(poll_once(root.lookup_dir_async(name)), "lookup failed")?;
    Ok((id, dir))
}

fn delete(vol: &Vol, name: &str) -> Outcome {
    let ino = vol.root().ino();
    done(
        poll_once(crate::write::destroy_subvolume(vol, ino, Some(name), None)),
        "the subvolume was not deleted",
    )
}

/// Whether the root tree has subvolume `id`.
fn is_recorded(vol: &Vol, id: u64) -> Result<bool, &'static str> {
    let (root_tree, _) = vol.root_tree_root();
    done(
        poll_once(crate::roots::find_root_item(&**vol, root_tree, id)),
        "the root tree did not read",
    )
    .map(|item| item.is_some())
}

/// The data extent of `file` in subvolume `id`.
fn extent_of(vol: &Vol, id: u64, file: &TcbArc<dyn FileOps>) -> Result<(u64, u64), &'static str> {
    let view = BtrfsVolume::view_for_tree(vol.core(), id);
    file_data_extent(&view, file.ino()).ok_or("the file has no data extent")
}

/// An open file and an open directory of a deleted subvolume go on, over
/// commits and with the reaper about; the space comes back once they are
/// closed, and not before.
fn open_files_go_on() -> Outcome {
    let vol =
        mount_writable(writable_sparse(FIXTURE_FST_SPARSE)).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let (id, dir) = make(&vol, "gone")?;
    let file = done(poll_once(dir.create("file")), "create failed")?;
    put(&file, &body(1, 1))?;
    sync(&vol)?;
    let extent = extent_of(&vol, id, &file)?;
    delete(&vol, "gone")?;
    if !matches!(
        poll_once(root.lookup_dir_async("gone")),
        Some(Err(FsError::NotFound))
    ) {
        return Err("the deleted subvolume still has its name");
    }
    let by_id = BtrfsVolume::mount_view(vol.core(), Some(Subvol::Id(id)), true);
    if !matches!(poll_once(by_id), Some(Err(FsError::NotFound))) {
        return Err("a deleted subvolume was mounted");
    }

    drop_deleted_subvolumes(&vol);
    sync(&vol)?;
    has(&dir, "file", &body(1, 1))?;
    put(&file, &body(2, 7))?;
    let other = done(poll_once(dir.create("other")), "create failed")?;
    put(&other, &body(3, 7))?;
    drop(other);
    done(poll_once(file.fsync(false)), "fsync failed")?;
    has(&dir, "file", &body(2, 7))?;
    has(&dir, "other", &body(3, 7))?;
    if extent_item_present(&vol, extent.0, extent.1) {
        return Err("an overwritten extent was kept");
    }
    let extent = extent_of(&vol, id, &file)?;
    drop(dir);
    drop_deleted_subvolumes(&vol);
    if !is_recorded(&vol, id)? || !extent_item_present(&vol, extent.0, extent.1) {
        return Err("the subvolume was dropped under an open file");
    }

    drop(file);
    drop_deleted_subvolumes(&vol);
    if is_recorded(&vol, id)? || extent_item_present(&vol, extent.0, extent.1) {
        return Err("the space of the deleted subvolume did not come back");
    }
    sync(&vol)?;
    check_ref_counts(&vol)
}

fn smoke_btrfs_deleted_subvolume_open_files_go_on() -> TestResult {
    result(open_files_go_on())
}
kernel_test_in!(
    "drivers/fs/btrfs/deadsubvol",
    smoke_btrfs_deleted_subvolume_open_files_go_on
);

/// A subvolume can be deleted while it is mounted elsewhere, and goes on there
/// until that mount is gone.
fn mounted_elsewhere() -> Outcome {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let (id, dir) = make(&vol, "gone")?;
    drop(dir);
    let mounted = done(
        poll_once(BtrfsVolume::mount_view(
            vol.core(),
            Some(Subvol::Id(id)),
            false,
        )),
        "the subvolume did not mount",
    )?;
    let file = done(poll_once(mounted.root().create("file")), "create failed")?;
    put(&file, &body(1, 1))?;
    drop(file);
    delete(&vol, "gone")?;
    drop_deleted_subvolumes(&vol);
    has(&mounted.root(), "file", &body(1, 1))?;
    let late = done(poll_once(mounted.root().create("late")), "create failed")?;
    put(&late, &body(2, 1))?;
    drop(late);
    sync(&vol)?;
    has(&mounted.root(), "late", &body(2, 1))?;
    if !is_recorded(&vol, id)? {
        return Err("a mounted subvolume was dropped");
    }
    drop(mounted);
    drop_deleted_subvolumes(&vol);
    if is_recorded(&vol, id)? {
        return Err("the subvolume outlived its last mount");
    }
    sync(&vol)?;
    check_ref_counts(&vol)?;
    drop(vol);
    let again = mount_writable(device).map_err(|_| "remount failed")?;
    check_ref_counts(&again)
}

fn smoke_btrfs_deleted_subvolume_mounted_elsewhere() -> TestResult {
    result(mounted_elsewhere())
}
kernel_test_in!(
    "drivers/fs/btrfs/deadsubvol",
    smoke_btrfs_deleted_subvolume_mounted_elsewhere
);

/// A subvolume with files, a snapshot of it, and changes to both since.
fn with_a_snapshot(vol: &Vol) -> Result<(u64, u64), &'static str> {
    let (id, dir) = make(vol, "origin")?;
    for i in 0..FILES {
        let file = done(poll_once(dir.create(&name(i))), "create failed")?;
        put(&file, &body(i, 0x10))?;
    }
    let root = vol.root();
    done(
        poll_once(root.snapshot_async(dir.clone(), "copy", false)),
        "snapshot failed",
    )?;
    let copy = done(poll_once(root.lookup_dir_async("copy")), "lookup failed")?;
    for i in (0..FILES).step_by(7) {
        for (dir, seed) in [(&dir, 0x40), (&copy, 0x80)] {
            let file = done(poll_once(dir.lookup_async(&name(i))), "lookup failed")?;
            put(&file, &body(i, seed))?;
        }
    }
    sync(vol)?;
    let (root_tree, _) = vol.root_tree_root();
    let copy_id = done(
        poll_once(btree::collect_for(
            &**vol,
            root_tree,
            vol.fs_tree_id(),
            format::ROOT_REF_KEY,
        )),
        "the root tree did not read",
    )?
    .iter()
    .map(|(key, _)| key.offset)
    .max()
    .ok_or("the snapshot is not recorded")?;
    Ok((id, copy_id))
}

/// Every file of a tree of [`with_a_snapshot`], the changed ones as `seed`
/// says.
fn intact(dir: &Dir, seed: u8) -> Outcome {
    for i in 0..FILES {
        let seed = if i % 7 == 0 { seed } else { 0x10 };
        has(dir, &name(i), &body(i, seed))?;
    }
    Ok(())
}

/// Deleting a subvolume leaves its snapshot whole, and the other way round,
/// however small the steps are; with both gone nothing of them is left.
fn a_snapshot_is_not_touched(origin_first: bool, budget: usize) -> Outcome {
    let vol =
        mount_writable(writable_sparse(FIXTURE_FST_SPARSE)).map_err(|_| "fixture did not mount")?;
    let (id, copy_id) = with_a_snapshot(&vol)?;
    check_ref_counts(&vol)?;
    let origin = (id, "origin", 0x40);
    let copy = (copy_id, "copy", 0x80);
    let (first, second) = if origin_first {
        (origin, copy)
    } else {
        (copy, origin)
    };
    let root = vol.root();
    let kept = done(poll_once(root.lookup_dir_async(second.1)), "lookup failed")?;
    let file = done(poll_once(kept.lookup_async(&name(1))), "lookup failed")?;
    let shared = extent_of(&vol, second.0, &file)?;
    drop(file);

    delete(&vol, first.1)?;
    let mut at = None;
    let mut steps = 0;
    while done(
        poll_once(drop_step(&vol, first.0, budget, &mut at)),
        "a step failed",
    )? == Step::More
    {
        steps += 1;
        if steps > 10_000 {
            return Err("the drop does not come to an end");
        }
        // What the kept tree writes meanwhile counts from what the step left.
        if steps == 2 {
            let file = done(poll_once(kept.lookup_async(&name(0))), "lookup failed")?;
            put(&file, &body(0, second.2))?;
        }
    }
    if budget < 100 && steps < 2 {
        return Err("the drop took one step only");
    }
    vol.forget_dead_root(first.0);
    sync(&vol)?;
    if is_recorded(&vol, first.0)? {
        return Err("the dropped subvolume is still recorded");
    }
    check_ref_counts(&vol)?;
    intact(&kept, second.2)?;
    if !extent_item_present(&vol, shared.0, shared.1) {
        return Err("a shared extent was freed");
    }

    drop(kept);
    delete(&vol, second.1)?;
    drop_deleted_subvolumes(&vol);
    sync(&vol)?;
    if is_recorded(&vol, second.0)? || extent_item_present(&vol, shared.0, shared.1) {
        return Err("the last holder's space did not come back");
    }
    check_ref_counts(&vol)
}

fn smoke_btrfs_deleted_subvolume_leaves_its_snapshot() -> TestResult {
    for origin_first in [true, false] {
        for budget in [1, 40, 4096] {
            if let Err(why) = a_snapshot_is_not_touched(origin_first, budget) {
                return TestResult::Fail(why);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/btrfs/deadsubvol",
    smoke_btrfs_deleted_subvolume_leaves_its_snapshot
);

/// A drop that a crash interrupts is taken up where the last commit had it:
/// the next mount finds the subvolume and finishes, with its snapshot whole.
fn a_mount_finishes_the_drop() -> Outcome {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let (id, _) = with_a_snapshot(&vol)?;
    delete(&vol, "origin")?;
    let mut at = None;
    for _ in 0..4 {
        let step = poll_once(drop_step(&vol, id, 1, &mut at));
        if done(step, "a step failed")? != Step::More {
            return Err("the drop was over too early for the test");
        }
        sync(&vol)?;
    }
    let image = super::commit_handover::crash_image(&device);
    let again = mount_writable(image).map_err(|_| "the half-dropped filesystem did not mount")?;
    if !again.supports_writes() || again.dead_roots() != [id] {
        return Err("the mount did not find the deleted subvolume");
    }
    drop_deleted_subvolumes(&again);
    sync(&again)?;
    if is_recorded(&again, id)? || again.has_dead_roots() {
        return Err("the mount did not finish the drop");
    }
    check_ref_counts(&again)?;
    let copy = done(
        poll_once(again.root().lookup_dir_async("copy")),
        "lookup failed",
    )?;
    intact(&copy, 0x80)
}

fn smoke_btrfs_deleted_subvolume_dropped_after_a_crash() -> TestResult {
    result(a_mount_finishes_the_drop())
}
kernel_test_in!(
    "drivers/fs/btrfs/deadsubvol",
    smoke_btrfs_deleted_subvolume_dropped_after_a_crash
);

/// The id of a subvolume that the mount found deleted is not given again once
/// its tree is dropped (`btrfs_get_free_objectid`): the next subvolume works.
fn an_id_found_deleted_stays_taken() -> Outcome {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let (id, dir) = make(&vol, "gone")?;
    drop(dir);
    delete(&vol, "gone")?;
    sync(&vol)?;
    let image = super::commit_handover::crash_image(&device);
    let again = mount_writable(image).map_err(|_| "remount failed")?;
    drop_deleted_subvolumes(&again);
    if is_recorded(&again, id)? {
        return Err("the mount did not finish the drop");
    }
    let (next, dir) = make(&again, "next")?;
    if next == id {
        return Err("the id of the deleted subvolume was given again");
    }
    let file = done(poll_once(dir.create("file")), "create failed")?;
    put(&file, &body(1, 1))?;
    has(&dir, "file", &body(1, 1))
}

fn smoke_btrfs_deleted_subvolume_id_stays_taken_over_a_mount() -> TestResult {
    result(an_id_found_deleted_stays_taken())
}
kernel_test_in!(
    "drivers/fs/btrfs/deadsubvol",
    smoke_btrfs_deleted_subvolume_id_stays_taken_over_a_mount
);

/// Once the last mount is gone the drop goes no further: nothing is written to
/// the device any more, and the next mount finds the rest.
fn the_drop_ends_with_the_last_mount() -> Outcome {
    use core::future::Future as _;
    use core::task::{Context, Poll};
    // Polls until a step is through, and spins until a background task that
    // looked in just then has let go.
    const POLLS: usize = 1000;
    const SPINS: usize = 10_000_000;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let mut ids = [0u64; 2];
    for (name, id) in ["one", "two"].into_iter().zip(&mut ids) {
        let (made, dir) = make(&vol, name)?;
        *id = made;
        drop(dir);
        delete(&vol, name)?;
    }
    let weak = Arc::downgrade(vol.core());
    let mut drops = alloc::boxed::Box::pin(crate::write::drop_dead_roots(&weak));
    let waker = noop_waker();
    let mut context = Context::from_waker(&waker);
    // One subvolume is dropped, and the other one waits for the next step.
    for _ in 0..POLLS {
        if drops.as_mut().poll(&mut context).is_ready() {
            return Err("both subvolumes were dropped at once");
        }
        if vol.dead_roots() == [ids[1]] {
            break;
        }
    }
    if vol.dead_roots() != [ids[1]] {
        return Err("no subvolume was dropped");
    }
    drop(vol);
    let mut spins = 0;
    while weak.strong_count() != 0 {
        spins += 1;
        if spins == SPINS {
            return Err("the drop holds the filesystem after its last mount");
        }
        core::hint::spin_loop();
    }
    let written = device.overlay.lock().clone();
    if drops.as_mut().poll(&mut context) != Poll::Ready(()) {
        return Err("the drop goes on without a mount");
    }
    if *device.overlay.lock() != written {
        return Err("the drop wrote to a device that is not mounted");
    }
    let again = mount_writable(device).map_err(|_| "remount failed")?;
    if again.dead_roots() != [ids[1]] || is_recorded(&again, ids[0])? {
        return Err("the next mount does not find what is left");
    }
    drop_deleted_subvolumes(&again);
    if is_recorded(&again, ids[1])? {
        return Err("the next mount did not finish");
    }
    sync(&again)?;
    check_ref_counts(&again)
}

fn smoke_btrfs_deleted_subvolume_drop_ends_with_the_last_mount() -> TestResult {
    result(the_drop_ends_with_the_last_mount())
}
kernel_test_in!(
    "drivers/fs/btrfs/deadsubvol",
    smoke_btrfs_deleted_subvolume_drop_ends_with_the_last_mount
);
