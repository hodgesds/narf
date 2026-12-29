// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `renameat2(RENAME_EXCHANGE)` (Linux `btrfs_rename_exchange`): of two inodes,
//! of a subvolume with either, and of two subvolumes that different subvolumes
//! have.

use super::commit_handover::crash_image;
use super::snapshots::check_ref_counts;
use super::*;
use crate::volume::Subvol;
use narf_filesystem::{DirOps, FileOps, FileType, FsInstance};

const RENAME_EXCHANGE: u32 = 2;

type Vol = Arc<BtrfsVolume<narf_block::SyncBlock>>;
type Dir = Arc<dyn DirOps>;

fn done<T>(r: Option<Result<T, FsError>>, why: &'static str) -> Result<T, &'static str> {
    r.and_then(|r| r.ok()).ok_or(why)
}

fn mkdir(dir: &Dir, name: &str) -> Result<Dir, &'static str> {
    done(poll_once(dir.mkdir(name)), "mkdir failed")
}

fn dir_in(dir: &Dir, name: &str) -> Result<Dir, &'static str> {
    done(
        poll_once(dir.lookup_dir_async(name)),
        "directory lookup failed",
    )
}

/// A file called `name` that holds its name.
fn create(dir: &Dir, name: &str) -> Result<Arc<dyn FileOps>, &'static str> {
    let file = done(poll_once(dir.create(name)), "create failed")?;
    match poll_once(file.write(0, name.as_bytes())) {
        Some(Ok(n)) if n == name.len() => Ok(file),
        _ => Err("write failed"),
    }
}

/// Whether `name` is a file that holds `body`.
fn holds(dir: &Dir, name: &str, body: &str) -> bool {
    match poll_once(dir.lookup_async(name)) {
        Some(Ok(file)) => read_all(&file, 64).as_deref() == Some(body.as_bytes()),
        _ => false,
    }
}

fn exchange(old: (&Dir, &str), new: (&Dir, &str)) -> Option<Result<(), FsError>> {
    poll_once(old.0.rename_to(old.1, &**new.0, new.1, RENAME_EXCHANGE))
}

/// The names that `dir` lists, in order, with their types.
fn listed(dir: &Dir) -> Result<Vec<(alloc::string::String, FileType)>, &'static str> {
    let mut names = done(poll_once(dir.enumerate_async(0, 64)), "listing failed")?;
    names.retain(|(name, _)| name != "." && name != "..");
    names.sort_by(|one, other| one.0.as_str().cmp(other.0.as_str()));
    Ok(names)
}

fn lists(dir: &Dir, want: &[(&str, FileType)]) -> Result<bool, &'static str> {
    let have = listed(dir)?;
    Ok(have.len() == want.len()
        && (have.iter().zip(want)).all(|(have, want)| have.0 == want.0 && have.1 == want.1))
}

fn after_a_crash(device: &Arc<WritableSparseDevice>) -> Result<Vol, &'static str> {
    mount_writable(crash_image(device)).map_err(|_| "the crashed image did not mount")
}

/// The tree of [`inodes`]: `one` has `file` and `dir`, `two` has `there`.
fn inode_tree_is(vol: &Vol, swapped: bool) -> Result<(), &'static str> {
    let root = vol.root();
    let (one, two) = (dir_in(&root, "one")?, dir_in(&root, "two")?);
    let (file, dir) = (FileType::File, FileType::Dir);
    if swapped {
        // `file` with `dir` in `one`, then what is `file` now with `there`.
        if !lists(&one, &[("dir", file), ("file", file)])? || !lists(&two, &[("there", dir)])? {
            return Err("a directory does not list what it has after the exchange");
        }
        if !holds(&one, "dir", "file") || !holds(&one, "file", "there") {
            return Err("a file is not where the exchange put it");
        }
        if !holds(&dir_in(&two, "there")?, "inner", "inner") {
            return Err("the directory lost what is in it");
        }
    } else {
        if !lists(&one, &[("dir", dir), ("file", file)])? || !lists(&two, &[("there", file)])? {
            return Err("a directory does not list what it had");
        }
        if !holds(&one, "file", "file") || !holds(&two, "there", "there") {
            return Err("a file is not where it was");
        }
    }
    check_ref_counts(vol)
}

fn inodes() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let (one, two) = (mkdir(&root, "one")?, mkdir(&root, "two")?);
    let file = create(&one, "file")?;
    let dir = mkdir(&one, "dir")?;
    create(&dir, "inner")?;
    create(&two, "there")?;
    done(poll_once(vol.sync_to_disk()), "sync failed")?;
    inode_tree_is(&vol, false)?;

    if !one.supports_exchange()
        || exchange((&one, "file"), (&one, "dir")) != Some(Ok(()))
        || exchange((&two, "there"), (&one, "file")) != Some(Ok(()))
    {
        return Err("an exchange failed");
    }
    // Before the commit a crash has none of it, and after an fsync of a file
    // that was exchanged all of it.
    inode_tree_is(&after_a_crash(&device)?, false)?;
    done(poll_once(file.fsync(false)), "fsync failed")?;
    inode_tree_is(&vol, true)?;
    inode_tree_is(&after_a_crash(&device)?, true)?;

    // Neither goes below itself, and both have to be there.
    let inner = dir_in(&two, "there")?;
    if exchange((&root, "two"), (&inner, "inner")) != Some(Err(FsError::InvalidData))
        || exchange((&inner, "inner"), (&root, "two")) != Some(Err(FsError::InvalidData))
        || exchange((&one, "file"), (&two, "absent")) != Some(Err(FsError::NotFound))
        || exchange((&one, "absent"), (&two, "there")) != Some(Err(FsError::NotFound))
    {
        return Err("an exchange that cannot be was not refused");
    }
    // Two names of one inode stay as they are.
    done(poll_once(one.link("file", "again")), "link failed")?;
    if exchange((&one, "file"), (&one, "again")) != Some(Ok(()))
        || !holds(&one, "file", "there")
        || !holds(&one, "again", "there")
    {
        return Err("an exchange of two names of a file changed it");
    }
    // One of several names of an inode moves alone.
    if exchange((&one, "again"), (&two, "there")) != Some(Ok(()))
        || !holds(&two, "there", "there")
        || !holds(&one, "file", "there")
        || !holds(&dir_in(&one, "again")?, "inner", "inner")
    {
        return Err("an exchange took a name that it was not given");
    }
    done(poll_once(vol.sync_to_disk()), "sync failed")?;
    check_ref_counts(&vol)
}

fn smoke_btrfs_exchange_of_inodes() -> TestResult {
    match inodes() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_exchange_of_inodes);

/// Make the subvolume `name` in `dir`, a directory of the subvolume that `vol`
/// is a view of, with a `marker` that holds the name: its id and its root.
fn subvolume(vol: &Vol, dir: &Dir, name: &str) -> Result<(u64, Dir), &'static str> {
    let id = done(
        poll_once(crate::write::create_subvolume(vol, dir.ino(), name, false)),
        "subvolume creation failed",
    )?;
    let made = dir_in(dir, name)?;
    let marker = done(poll_once(made.create("marker")), "create failed")?;
    match poll_once(marker.write(0, name.as_bytes())) {
        Some(Ok(n)) if n == name.len() => Ok((id, made)),
        _ => Err("write failed"),
    }
}

/// Whether the subvolume `name` in `dir` is the one that [`subvolume`] made as
/// `made_as`, its id `id`, and is at `path` by the records of the root tree.
fn subvolume_is(
    vol: &Vol,
    (dir, name): (&Dir, &str),
    (id, made_as): (u64, &str),
    path: &str,
) -> Result<(), &'static str> {
    if !holds(&dir_in(dir, name)?, "marker", made_as) {
        return Err("a name leads to another subvolume");
    }
    let mount = done(
        poll_once(BtrfsVolume::mount_view(
            vol.core(),
            Some(Subvol::Id(id)),
            false,
        )),
        "a subvolume did not mount",
    )?;
    if mount.mounted_subvol_path().as_deref() != Some(path) {
        return Err("the root tree has the subvolume somewhere else");
    }
    Ok(())
}

fn subvolumes() -> Result<(), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount_writable(device.clone()).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let one = mkdir(&root, "one")?;
    create(&one, "plain")?;
    let (first, first_dir) = subvolume(&vol, &root, "first")?;
    let (second, _) = subvolume(&vol, &root, "second")?;
    let (inner, _) = subvolume(&vol.view_for_nested(first), &first_dir, "inner")?;

    // A subvolume with a file.
    if exchange((&root, "second"), (&one, "plain")) != Some(Ok(())) {
        return Err("the exchange of a subvolume and a file failed");
    }
    if !holds(&root, "second", "plain") {
        return Err("the file is not where the subvolume was");
    }
    subvolume_is(&vol, (&one, "plain"), (second, "second"), "/one/plain")?;
    // Two subvolumes, of which one is in a third.
    if exchange((&one, "plain"), (&first_dir, "inner")) != Some(Ok(())) {
        return Err("the exchange between two subvolumes failed");
    }
    subvolume_is(&vol, (&one, "plain"), (inner, "inner"), "/one/plain")?;
    let at = (&first_dir, "inner");
    subvolume_is(&vol, at, (second, "second"), "/first/inner")?;
    // An inode stays in its subvolume, and none goes into itself.
    if exchange((&first_dir, "marker"), (&root, "second")) != Some(Err(FsError::CrossDevice))
        || exchange((&first_dir, "inner"), (&root, "second")) != Some(Err(FsError::CrossDevice))
        || exchange((&root, "first"), (&first_dir, "inner")) != Some(Err(FsError::InvalidData))
        || exchange((&first_dir, "inner"), (&root, "first")) != Some(Err(FsError::InvalidData))
    {
        return Err("an exchange that cannot be was not refused");
    }
    // Two in one subvolume; what is in one goes along.
    if exchange((&root, "first"), (&one, "plain")) != Some(Ok(())) {
        return Err("the exchange of two subvolumes failed");
    }
    done(poll_once(vol.sync_to_disk()), "sync failed")?;
    drop((first_dir, one, root, vol));

    let vol = mount_writable(device).map_err(|_| "remount failed")?;
    let root = vol.root();
    let one = dir_in(&root, "one")?;
    let first_dir = dir_in(&one, "plain")?;
    subvolume_is(&vol, (&root, "first"), (inner, "inner"), "/first")?;
    subvolume_is(&vol, (&one, "plain"), (first, "first"), "/one/plain")?;
    let at = (&first_dir, "inner");
    subvolume_is(&vol, at, (second, "second"), "/one/plain/inner")?;
    check_ref_counts(&vol)?;
    // Deleting one goes by the same records.
    let view = vol.view_for_nested(first);
    done(
        poll_once(crate::write::destroy_subvolume(
            &view,
            first_dir.ino(),
            Some("inner"),
            None,
        )),
        "a subvolume that was exchanged could not be deleted",
    )?;
    if dir_in(&first_dir, "inner").is_ok() {
        return Err("the deleted subvolume kept its name");
    }
    Ok(())
}

fn smoke_btrfs_exchange_of_subvolumes() -> TestResult {
    match subvolumes() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_exchange_of_subvolumes);
