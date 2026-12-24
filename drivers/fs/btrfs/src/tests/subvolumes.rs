// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Several subvolumes in one mount: writes to a subvolume and its snapshot
//! in one transaction, what a snapshot of a nested subvolume holds, and what
//! creating and deleting one refuses (Linux `fs/btrfs/ioctl.c`,
//! `btrfs_ioctl_snap_create`, `btrfs_ioctl_snap_destroy`).

use super::snapshots::check_ref_counts;
use super::*;
use narf_filesystem::{DirOps, FileOps, FsInstance};

type Vol = Arc<BtrfsVolume<narf_block::SyncBlock>>;
type Dir = Arc<dyn DirOps>;

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn done<T>(r: Option<Result<T, FsError>>, why: &'static str) -> Result<T, &'static str> {
    r.and_then(|r| r.ok()).ok_or(why)
}

fn put(file: &Arc<dyn FileOps>, body: &[u8]) -> Result<(), &'static str> {
    match poll_once(file.write(0, body)) {
        Some(Ok(n)) if n == body.len() => Ok(()),
        _ => Err("write failed"),
    }
}

fn sync(vol: &Vol) -> Result<(), &'static str> {
    done(poll_once(vol.sync_to_disk()), "sync failed")
}

fn file_in(dir: &Dir, name: &str) -> Result<Arc<dyn FileOps>, &'static str> {
    done(poll_once(dir.lookup_async(name)), "lookup failed")
}

fn dir_in(dir: &Dir, name: &str) -> Result<Dir, &'static str> {
    done(
        poll_once(dir.lookup_dir_async(name)),
        "directory lookup failed",
    )
}

/// Files written to a subvolume and to its snapshot in one transaction,
/// before anything has separated the two trees: both un-share the same
/// blocks, and each counts its references to them from the committed extent
/// tree. The transaction cannot take both, so the second operation commits
/// the first; neither fails, neither is lost, and the reference counts add
/// up. (It used to be found out at the commit, which failed and made the
/// filesystem read-only with both writes lost.)
fn subvolume_and_snapshot_in_one_transaction() -> Result<(), &'static str> {
    const FILES: usize = 12;
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let name = |i: usize| alloc::format!("file-{i:02}-with-a-name-that-fills-the-leaves-faster");
    // Enough items for a tree of more than one leaf.
    for i in 0..FILES {
        let file = done(poll_once(root.create(&name(i))), "create failed")?;
        put(&file, &alloc::vec![i as u8; 900])?;
    }
    done(
        poll_once(root.snapshot_async(root.clone(), "snap", false)),
        "snapshot failed",
    )?;
    sync(&vol)?;
    let snap = dir_in(&root, "snap")?;
    for i in 0..FILES {
        let (a, b) = (file_in(&root, &name(i))?, file_in(&snap, &name(i))?);
        put(&a, &alloc::vec![0x40 + i as u8; 900])?;
        put(&b, &alloc::vec![0x80 + i as u8; 900])?;
    }
    sync(&vol)?;
    if vol.transaction_aborted() || !vol.supports_writes() {
        return Err("writing a subvolume and its snapshot made the filesystem read-only");
    }
    drop((snap, root, vol));
    let again = mount_writable(device).map_err(|_| "remount failed")?;
    let root = again.root();
    let snap = dir_in(&root, "snap")?;
    for i in 0..FILES {
        for (dir, base) in [(&root, 0x40), (&snap, 0x80)] {
            let want = alloc::vec![base + i as u8; 900];
            if read_all(&file_in(dir, &name(i))?, 4096).as_deref() != Some(&want[..]) {
                return Err("a write to a subvolume or its snapshot was lost");
            }
        }
    }
    check_ref_counts(&again)
}

fn smoke_btrfs_subvolume_and_snapshot_written_in_one_transaction() -> TestResult {
    result(subvolume_and_snapshot_in_one_transaction())
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_subvolume_and_snapshot_written_in_one_transaction
);

/// A snapshot of a nested subvolume holds what was written to it since the
/// directory handle was looked up, not the tree that handle was resolved in.
fn snapshot_of_a_nested_subvolume_is_current() -> Result<(), &'static str> {
    let vol =
        mount_writable(writable_sparse(FIXTURE_FST_SPARSE)).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    done(
        poll_once(crate::write::create_subvolume(
            &vol,
            root.ino(),
            "child",
            false,
        )),
        "subvolume creation failed",
    )?;
    let child = dir_in(&root, "child")?;
    let file = done(poll_once(child.create("inner")), "create failed")?;
    put(&file, b"first")?;
    sync(&vol)?;
    put(&file, b"later")?;
    done(
        poll_once(root.snapshot_async(child.clone(), "snap", false)),
        "snapshot of a nested subvolume failed",
    )?;
    let copy = file_in(&dir_in(&root, "snap")?, "inner")?;
    if read_all(&copy, 64).as_deref() != Some(b"later") {
        return Err("a nested subvolume's snapshot misses its last write");
    }
    sync(&vol)?;
    check_ref_counts(&vol)
}

fn smoke_btrfs_snapshot_of_a_nested_subvolume_is_current() -> TestResult {
    result(snapshot_of_a_nested_subvolume_is_current())
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_snapshot_of_a_nested_subvolume_is_current
);

/// Creating a subvolume or a snapshot over a name that exists, or as `.` or
/// `..`, is EEXIST (`btrfs_mksubvol`: `lookup_one` finds the name).
fn existing_names_are_refused() -> Result<(), &'static str> {
    let vol =
        mount_writable(writable_sparse(FIXTURE_FST_SPARSE)).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    done(poll_once(root.create("taken")), "create failed")?;
    done(poll_once(root.mkdir("taken-dir")), "mkdir failed")?;
    for name in ["taken", "taken-dir", ".", ".."] {
        if !matches!(
            poll_once(crate::write::create_subvolume(
                &vol,
                root.ino(),
                name,
                false
            )),
            Some(Err(FsError::AlreadyExists))
        ) {
            return Err("a subvolume over an existing name is not AlreadyExists");
        }
        if !matches!(
            poll_once(root.snapshot_async(root.clone(), name, false)),
            Some(Err(FsError::AlreadyExists))
        ) {
            return Err("a snapshot over an existing name is not AlreadyExists");
        }
    }
    done(
        poll_once(crate::write::create_subvolume(
            &vol,
            root.ino(),
            "free",
            false,
        )),
        "a refused creation stopped the next one",
    )?;
    sync(&vol)
}

fn smoke_btrfs_subvolume_over_an_existing_name() -> TestResult {
    result(existing_names_are_refused())
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_subvolume_over_an_existing_name
);

/// The default subvolume cannot be deleted (EPERM, `may_destroy_subvol`):
/// the next mount without `subvol=` would have nothing to mount.
fn default_subvolume_is_not_deleted() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_DEFAULTSUBVOL_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let top = done(
        poll_once(BtrfsVolume::mount_view(
            vol.core(),
            Some(crate::volume::Subvol::Id(format::FS_TREE_OBJECTID)),
            false,
        )),
        "the top-level subvolume did not mount",
    )?;
    // Not refused for being mounted.
    drop(vol);
    if !matches!(
        poll_once(crate::write::destroy_subvolume(
            &top,
            format::FIRST_FREE_OBJECTID,
            Some("def"),
            None
        )),
        Some(Err(FsError::OperationNotPermitted))
    ) {
        return Err("deleting the default subvolume is not OperationNotPermitted");
    }
    sync(&top)?;
    mount_writable(device)
        .map(drop)
        .map_err(|_| "the default subvolume no longer mounts")
}

fn smoke_btrfs_default_subvolume_is_not_deleted() -> TestResult {
    result(default_subvolume_is_not_deleted())
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_default_subvolume_is_not_deleted
);
