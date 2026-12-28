// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The replay of logs that hold what Linux's `fsync` logs and this driver's
//! does not: directories, renamed and deleted names, extended references and
//! parts of extents (`write::log_replay`). Such a log is made of the items a
//! later state of the same filesystem has, laid over an earlier one with
//! [`crate::write::write_log`].

use super::commit_handover::crash_image;
use super::snapshots::check_ref_counts;
use super::*;
use alloc::string::String;
use narf_filesystem::{DirOps, FileOps, FsInstance};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

type Vol = TcbArc<BtrfsVolume<narf_block::SyncBlock>>;
type Device = TcbArc<WritableSparseDevice>;
type Dir = TcbArc<dyn DirOps>;
type Items = Vec<(BtrfsKey, Vec<u8>)>;
type Outcome = Result<(), &'static str>;

const INODE_SIZE: usize = 16;
const INODE_NLINK: usize = 40;
const INODE_MTIME: usize = 136;

fn result(r: Outcome) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn done<T>(r: Option<Result<T, FsError>>, why: &'static str) -> Result<T, &'static str> {
    r.and_then(|r| r.ok()).ok_or(why)
}

fn mount(device: &Device) -> Result<Vol, &'static str> {
    mount_writable(device.clone()).map_err(|_| "the image did not mount")
}

fn create(dir: &Dir, name: &str) -> Result<TcbArc<dyn FileOps>, &'static str> {
    done(poll_once(dir.create(name)), "create failed")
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

fn sync(vol: &Vol) -> Outcome {
    done(poll_once(vol.sync_to_disk()), "sync failed")
}

/// The names in a directory, sorted.
fn names(dir: &Dir) -> Result<Vec<String>, &'static str> {
    let mut names: Vec<String> = done(poll_once(dir.enumerate_async(0, 256)), "readdir failed")?
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name != "." && name != "..")
        .collect();
    names.sort();
    Ok(names)
}

fn item(vol: &Vol, key: &BtrfsKey) -> Result<Option<Vec<u8>>, &'static str> {
    done(
        poll_once(btree::find_item(&**vol, vol.fs_tree_root().0, key)),
        "the tree did not read",
    )
}

fn inode_key(ino: u64) -> BtrfsKey {
    BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0)
}

fn inode(vol: &Vol, ino: u64) -> Result<Vec<u8>, &'static str> {
    item(vol, &inode_key(ino))?.ok_or("inode item missing")
}

fn nlink(vol: &Vol, ino: u64) -> Result<u32, &'static str> {
    format::le32(&inode(vol, ino)?, INODE_NLINK).map_err(|_| "inode item short")
}

/// Everything a log holds of inode `ino`.
fn logged(vol: &Vol, ino: u64) -> Result<Items, &'static str> {
    let mut out = Items::new();
    for item_type in [
        format::INODE_ITEM_KEY,
        format::INODE_REF_KEY,
        format::INODE_EXTREF_KEY,
        format::XATTR_ITEM_KEY,
        format::DIR_INDEX_KEY,
        format::EXTENT_DATA_KEY,
    ] {
        out.extend(done(
            poll_once(btree::collect_for(
                &**vol,
                vol.fs_tree_root().0,
                ino,
                item_type,
            )),
            "the tree did not read",
        )?);
    }
    Ok(out)
}

/// The item by which the log vouches for every index of directory `dir`.
fn all_of(dir: u64) -> (BtrfsKey, Vec<u8>) {
    (
        BtrfsKey::new(dir, format::DIR_LOG_INDEX_KEY, 0),
        u64::MAX.to_le_bytes().to_vec(),
    )
}

/// A filesystem in the state `setup` left it, and one that goes on from there.
fn two_states(setup: impl FnOnce(&Dir) -> Outcome) -> Result<(Device, Vol), &'static str> {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    setup(&vol.root())?;
    sync(&vol)?;
    Ok((crash_image(&device), vol))
}

/// Log `items` over the filesystem on `device`.
fn log(device: &Device, mut items: Items) -> Outcome {
    items.sort_by(|(a, _), (b, _)| a.cmp(b));
    let vol = mount(device)?;
    done(
        poll_once(crate::write::write_log(&vol, &items)),
        "write_log failed",
    )
}

/// The primary superblock names no log, and every count of references adds up.
fn replayed(device: &Device) -> Result<Vol, &'static str> {
    let vol = mount(device)?;
    let sb = read_super_at(device, format::SUPERBLOCK_OFFSET);
    if format::le64(&sb, format::OFF_LOG_ROOT) != Ok(0) {
        return Err("the superblock still names a log");
    }
    check_ref_counts(&vol)?;
    Ok(vol)
}

/// Two directories are logged after a file moved from one to the other, one
/// was deleted and one was made: the names are where the log has them, the
/// sizes of the directories and the link counts go with them, and the deleted
/// file is gone.
fn names_come_and_go() -> Outcome {
    let (device, vol) = two_states(|root| {
        let (a, b) = (mkdir(root, "a")?, mkdir(root, "b")?);
        create(&a, "one")?;
        create(&a, "two")?;
        create(&b, "stays")?;
        Ok(())
    })?;
    let root = vol.root();
    let (a, b) = (dir_in(&root, "a")?, dir_in(&root, "b")?);
    let one = done(poll_once(a.lookup_async("one")), "lookup failed")?.ino();
    let two = done(poll_once(a.lookup_async("two")), "lookup failed")?.ino();
    done(
        poll_once(a.rename_to("one", &*b, "uno", 0)),
        "rename failed",
    )?;
    done(poll_once(a.unlink("two")), "unlink failed")?;
    let new = create(&b, "new")?.ino();
    sync(&vol)?;
    let mut items = alloc::vec![all_of(a.ino()), all_of(b.ino())];
    for ino in [a.ino(), b.ino(), one, new] {
        items.extend(logged(&vol, ino)?);
    }
    log(&device, items)?;

    let after = replayed(&device)?;
    let root = after.root();
    let (a, b) = (dir_in(&root, "a")?, dir_in(&root, "b")?);
    if !names(&a)?.is_empty() || names(&b)? != ["new", "stays", "uno"] {
        return Err("the directories do not have the names of the log");
    }
    for (dir, size) in [(&a, 0), (&b, 2 * 11)] {
        if format::le64(&inode(&after, dir.ino())?, INODE_SIZE) != Ok(size) {
            return Err("a directory's size does not follow its names");
        }
    }
    if done(poll_once(b.lookup_async("uno")), "lookup failed")?.ino() != one
        || nlink(&after, one)? != 1
        || nlink(&after, new)? != 1
    {
        return Err("a name leads to the wrong inode, or the count is off");
    }
    if item(&after, &inode_key(two))?.is_some() {
        return Err("a file the log deleted is still there");
    }
    if item(&after, &all_of(a.ino()).0)?.is_some() {
        return Err("a range of the log got into the subvolume");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_names_come_and_go() -> TestResult {
    result(names_come_and_go())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_names_come_and_go
);

/// A new directory in a new directory, logged without the one that holds
/// them: their references are enough.
fn new_directories() -> Outcome {
    let (device, vol) = two_states(|_| Ok(()))?;
    let outer = mkdir(&vol.root(), "outer")?;
    let inner = mkdir(&outer, "inner")?;
    let file = create(&inner, "file")?;
    sync(&vol)?;
    let mut items = Items::new();
    for ino in [outer.ino(), inner.ino(), file.ino()] {
        items.extend(logged(&vol, ino)?);
    }
    log(&device, items)?;
    let after = replayed(&device)?;
    let outer = dir_in(&after.root(), "outer")?;
    let inner = dir_in(&outer, "inner")?;
    if names(&outer)? != ["inner"] || names(&inner)? != ["file"] {
        return Err("the new directories do not hold what was logged");
    }
    for ino in [outer.ino(), inner.ino(), file.ino()] {
        if nlink(&after, ino)? != 1 {
            return Err("the link count of a new inode is off");
        }
    }
    Ok(())
}

fn smoke_btrfs_log_replay_new_directories() -> TestResult {
    result(new_directories())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_new_directories
);

/// A logged entry whose inode is there and has no reference to it in the log
/// is added with one; an entry whose inode is not there is left out.
fn entries_without_references() -> Outcome {
    let (device, vol) = two_states(|root| {
        mkdir(root, "d")?;
        create(root, "file").map(|_| ())
    })?;
    let root = vol.root();
    let dir = dir_in(&root, "d")?;
    let file = done(poll_once(root.lookup_async("file")), "lookup failed")?;
    done(
        poll_once(root.link_to("file", &*dir, "second")),
        "link failed",
    )?;
    create(&dir, "never")?;
    sync(&vol)?;
    log(&device, logged(&vol, dir.ino())?)?;
    let after = replayed(&device)?;
    let dir = dir_in(&after.root(), "d")?;
    if names(&dir)? != ["second"] || nlink(&after, file.ino())? != 2 {
        return Err("the directory does not have the one entry it can have");
    }
    if format::le64(&inode(&after, dir.ino())?, INODE_SIZE) != Ok(12) {
        return Err("the directory's size does not follow its names");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_entries_without_references() -> TestResult {
    result(entries_without_references())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_entries_without_references
);

/// The deletion of a directory that the committed tree has full: what was in
/// it goes with it.
fn a_full_directory_is_deleted() -> Outcome {
    let (device, vol) = two_states(|root| {
        let dir = mkdir(root, "full")?;
        create(&dir, "file")?;
        create(&mkdir(&dir, "sub")?, "deep")?;
        Ok(())
    })?;
    let root = vol.root();
    let dir = dir_in(&root, "full")?;
    let sub = dir_in(&dir, "sub")?;
    let mut gone = alloc::vec![dir.ino(), sub.ino()];
    for (dir, name) in [(&dir, "file"), (&sub, "deep")] {
        gone.push(done(poll_once(dir.lookup_async(name)), "lookup failed")?.ino());
        done(poll_once(dir.unlink(name)), "unlink failed")?;
    }
    done(poll_once(dir.rmdir("sub")), "rmdir failed")?;
    done(poll_once(root.rmdir("full")), "rmdir failed")?;
    sync(&vol)?;
    let mut items = logged(&vol, root.ino())?;
    items.push(all_of(root.ino()));
    log(&device, items)?;
    let after = replayed(&device)?;
    if names(&after.root())? != names(&root)? {
        return Err("the directory was not deleted");
    }
    for ino in gone {
        if item(&after, &inode_key(ino))?.is_some() {
            return Err("an inode of the deleted directory is still there");
        }
    }
    Ok(())
}

fn smoke_btrfs_log_replay_deletes_a_full_directory() -> TestResult {
    result(a_full_directory_is_deleted())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_deletes_a_full_directory
);

/// Names in extended references: one the log brings is added, and one the
/// subvolume has and the next log does not is taken away.
fn extended_references() -> Outcome {
    let (device, vol) = two_states(|root| create(root, "file").map(|_| ()))?;
    let root = vol.root();
    let ino = done(poll_once(root.lookup_async("file")), "lookup failed")?.ino();
    let extref = |names: &[&str]| {
        // Names whose hashes agree would share an item; these do not.
        names
            .iter()
            .zip(5000u64..)
            .map(|(name, index)| {
                let mut body = root.ino().to_le_bytes().to_vec();
                body.extend_from_slice(&index.to_le_bytes());
                body.extend_from_slice(&(name.len() as u16).to_le_bytes());
                body.extend_from_slice(name.as_bytes());
                let hash = checksum::crc32c(root.ino() as u32, name.as_bytes());
                let key = BtrfsKey::new(ino, format::INODE_EXTREF_KEY, u64::from(hash));
                (key, body)
            })
            .collect::<Items>()
    };
    let before = names(&root)?;
    let base = logged(&vol, ino)?;

    let mut items = base.clone();
    items.extend(extref(&["x", "y"]));
    log(&device, items)?;
    let after = replayed(&device)?;
    let mut want = before.clone();
    want.extend(["x".into(), "y".into()]);
    want.sort();
    if names(&after.root())? != want || nlink(&after, ino)? != 3 {
        return Err("the names of extended references were not added");
    }
    drop(after);

    // The same item without its name: a file renamed from `y` to `z`.
    let mut items = base;
    items.extend(extref(&["x"]));
    let mut renamed = extref(&["", "z"]).split_off(1);
    // Under the key of the old name, as names of one hash are.
    if let (Some(old), Some(new)) = (extref(&["", "y"]).get(1), renamed.first_mut()) {
        new.0 = old.0;
    }
    items.extend(renamed);
    log(&device, items)?;
    let after = replayed(&device)?;
    let mut want = before;
    want.extend(["x".into(), "z".into()]);
    want.sort();
    if names(&after.root())? != want || nlink(&after, ino)? != 3 {
        return Err("the old name of an extended reference was not replaced");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_extended_references() -> TestResult {
    result(extended_references())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_extended_references
);

/// A name that was taken away and made again went from one kind of reference
/// item into the other: the directory has it once, at its new index.
fn a_name_changes_its_item() -> Outcome {
    let (device, vol) = two_states(|root| create(root, "file").map(|_| ()))?;
    let root = vol.root();
    let ino = done(poll_once(root.lookup_async("file")), "lookup failed")?.ino();
    let mut want = names(&root)?;
    want.push("other".into());
    want.sort();
    // `btrfs_inode_ref`: the index, the length of the name and the name.
    let reference = |index: u64, name: &str| {
        let mut body = index.to_le_bytes().to_vec();
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(name.as_bytes());
        body
    };
    let mut items = logged(&vol, ino)?;
    for (key, body) in &mut items {
        if key.item_type == format::INODE_REF_KEY {
            *body = reference(4000, "other");
        }
    }
    let mut extended = root.ino().to_le_bytes().to_vec();
    extended.extend_from_slice(&reference(5000, "file"));
    let hash = checksum::crc32c(root.ino() as u32, b"file");
    items.push((
        BtrfsKey::new(ino, format::INODE_EXTREF_KEY, u64::from(hash)),
        extended,
    ));
    log(&device, items)?;
    let after = replayed(&device)?;
    if names(&after.root())? != want || nlink(&after, ino)? != 2 {
        return Err("the directory does not have each name once");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_name_changes_its_item() -> TestResult {
    result(a_name_changes_its_item())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_name_changes_its_item
);

/// A directory that moved out of another one, which was deleted then, has both
/// names until the entries of that one go.
fn a_directory_leaves_a_deleted_one() -> Outcome {
    let (device, vol) = two_states(|root| {
        let old = mkdir(root, "old")?;
        create(&mkdir(&old, "sub")?, "deep")?;
        mkdir(root, "new").map(|_| ())
    })?;
    let root = vol.root();
    let (old, new) = (dir_in(&root, "old")?, dir_in(&root, "new")?);
    let (gone, sub) = (old.ino(), dir_in(&old, "sub")?.ino());
    done(
        poll_once(old.rename_to("sub", &*new, "sub", 0)),
        "rename failed",
    )?;
    done(poll_once(root.rmdir("old")), "rmdir failed")?;
    sync(&vol)?;
    let mut items = alloc::vec![all_of(root.ino())];
    for ino in [root.ino(), new.ino(), sub] {
        items.extend(logged(&vol, ino)?);
    }
    log(&device, items)?;
    let after = replayed(&device)?;
    let new = dir_in(&after.root(), "new")?;
    if names(&after.root())? != names(&root)?
        || names(&new)? != ["sub"]
        || names(&dir_in(&new, "sub")?)? != ["deep"]
    {
        return Err("the directories do not have the names of the log");
    }
    if nlink(&after, sub)? != 1 || item(&after, &inode_key(gone))?.is_some() {
        return Err("the deleted directory left something behind");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_directory_leaves_a_deleted_one() -> TestResult {
    result(a_directory_leaves_a_deleted_one())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_directory_leaves_a_deleted_one
);

/// Nothing logged for an inode without a link is replayed.
fn an_unlinked_inode_is_ignored() -> Outcome {
    let (device, vol) = two_states(|root| create(root, "file").map(|_| ()))?;
    let ino = done(poll_once(vol.root().lookup_async("file")), "lookup failed")?.ino();
    let mut items = logged(&vol, ino)?;
    let committed = items[0].1.clone();
    items[0].1[INODE_NLINK..INODE_NLINK + 4].fill(0);
    items[0].1[INODE_MTIME..INODE_MTIME + 8].copy_from_slice(&7u64.to_le_bytes());
    log(&device, items)?;
    let after = replayed(&device)?;
    if inode(&after, ino)? != committed {
        return Err("an inode logged without a link was replayed");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_ignores_an_unlinked_inode() -> TestResult {
    result(an_unlinked_inode_is_ignored())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_ignores_an_unlinked_inode
);

/// A log has the checksums of the part of an extent that the file has: that
/// part reads back, of an extent the log brings and of one that was
/// preallocated and committed before.
fn part_of_an_extent(preallocated: bool) -> Outcome {
    const LEN: usize = 64 * 1024;
    // `btrfs_file_extent_item`: type, address, offset and length.
    const TYPE: usize = 20;
    const BYTENR: usize = 21;
    const OFFSET: usize = 37;
    const NUM_BYTES: usize = 45;
    let data: Vec<u8> = (0..LEN)
        .map(|i| (i as u8).wrapping_mul(37) ^ (i >> 8) as u8)
        .collect();
    let (device, vol) = two_states(|root| {
        let file = create(root, "file")?;
        if preallocated {
            done(
                poll_once(file.fallocate(0, 0, LEN as u64)),
                "fallocate failed",
            )?;
        }
        Ok(())
    })?;
    let file = done(poll_once(vol.root().lookup_async("file")), "lookup failed")?;
    if !preallocated {
        match poll_once(file.write(0, &data)) {
            Some(Ok(n)) if n == LEN => {}
            _ => return Err("write failed"),
        }
        sync(&vol)?;
    }
    let mut items = logged(&vol, file.ino())?;
    let (_, extent) = items
        .iter_mut()
        .find(|(key, _)| key.item_type == format::EXTENT_DATA_KEY)
        .ok_or("the file has no extent")?;
    let at = format::le64(extent, BYTENR).map_err(|_| "extent item short")?;
    let half = LEN / 2;
    extent[TYPE] = format::FILE_EXTENT_REG;
    extent[OFFSET..OFFSET + 8].copy_from_slice(&(half as u64).to_le_bytes());
    extent[NUM_BYTES..NUM_BYTES + 8].copy_from_slice(&(half as u64).to_le_bytes());
    items.retain(|(key, _)| key.item_type != format::EXTENT_DATA_KEY || key.offset == 0);
    items[0].1[INODE_SIZE..INODE_SIZE + 8].copy_from_slice(&(half as u64).to_le_bytes());
    let sums =
        crate::csum::compute_csums(vol.csum_type(), &data[half..], vol.sectorsize() as usize)
            .map_err(|_| "no checksums")?;
    items.push((
        BtrfsKey::new(
            format::EXTENT_CSUM_OBJECTID,
            format::EXTENT_CSUM_KEY,
            at + half as u64,
        ),
        sums,
    ));
    // The data itself is on the device by the time it is logged.
    let base = mount(&device)?;
    if poll_once(base.write_logical(at + half as u64, &data[half..])) != Some(Ok(())) {
        return Err("the data was not written");
    }
    drop(base);
    log(&device, items)?;
    let after = replayed(&device)?;
    let file = done(
        poll_once(after.root().lookup_async("file")),
        "lookup failed",
    )?;
    if read_all(&file, LEN).as_deref() != Some(&data[half..]) {
        return Err("the part of the extent does not read back");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_part_of_an_extent() -> TestResult {
    result(part_of_an_extent(false).and_then(|()| part_of_an_extent(true)))
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_part_of_an_extent
);

/// A log that breaks off in the middle of its replay fails the mount. The
/// superblock is as it was, log and all, and the last commit still mounts
/// without the log.
fn a_broken_log_changes_nothing() -> Outcome {
    let (device, vol) = two_states(|root| {
        create(root, "file")?;
        create(root, "other").map(|_| ())
    })?;
    let root = vol.root();
    let ino = |name| done(poll_once(root.lookup_async(name)), "lookup failed").map(|f| f.ino());
    let (file, other) = (ino("file")?, ino("other")?);
    let mut items = logged(&vol, file)?;
    let committed = items[0].1.clone();
    items[0].1[INODE_MTIME..INODE_MTIME + 8].copy_from_slice(&7u64.to_le_bytes());
    // A reference to a name in a file.
    for (key, _) in &mut items {
        if key.item_type == format::INODE_REF_KEY {
            key.offset = other;
        }
    }
    log(&device, items)?;
    let before = read_super_at(&device, format::SUPERBLOCK_OFFSET);
    if !matches!(mount_writable(device.clone()), Err(FsError::InvalidData)) {
        return Err("a broken log did not fail the mount");
    }
    if read_super_at(&device, format::SUPERBLOCK_OFFSET) != before {
        return Err("the failed replay changed the superblock");
    }
    let last = mount_writable_ro(device.clone()).map_err(|_| "the last commit did not mount")?;
    if inode(&last, file)? != committed || names(&last.root())? != names(&root)? {
        return Err("the failed replay changed the last commit");
    }
    check_ref_counts(&last)
}

fn smoke_btrfs_log_replay_broken_log_changes_nothing() -> TestResult {
    result(a_broken_log_changes_nothing())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_broken_log_changes_nothing
);

/// A log is replayed whatever the limit of its subvolume leaves: one that is
/// used up refuses new files, and never the mount.
fn a_used_up_quota_does_not_stop_the_mount() -> Outcome {
    const MAX_RFER: u64 = 1;
    let (device, vol) = two_states(|_| Ok(()))?;
    let ino = create(&vol.root(), "file")?.ino();
    sync(&vol)?;
    let items = logged(&vol, ino)?;

    let limited = mount(&device)?;
    done(
        poll_once(crate::write::quota_enable(&limited)),
        "quota enable failed",
    )?;
    done(
        poll_once(crate::write::qgroup_limit_admin(
            &limited,
            limited.fs_tree_id(),
            [MAX_RFER, 1, 0, 0, 0],
        )),
        "the limit was not set",
    )?;
    if !matches!(
        poll_once(limited.root().create("refused")),
        Some(Err(FsError::QuotaExceeded))
    ) {
        return Err("the limit is not in force");
    }
    sync(&limited)?;
    drop(limited);

    log(&device, items)?;
    let after = replayed(&device)?;
    if names(&after.root())? != names(&vol.root())? {
        return Err("the file of the log is not there");
    }
    if !matches!(
        poll_once(after.root().create("refused")),
        Some(Err(FsError::QuotaExceeded))
    ) {
        return Err("the limit is gone after the replay");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_goes_past_a_quota_limit() -> TestResult {
    result(a_used_up_quota_does_not_stop_the_mount())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_goes_past_a_quota_limit
);

/// A log is replayed however many extents it brings, as long as there is room
/// for the blocks they take: the bound on what the commit of as many may need,
/// which one transaction of a mounted filesystem has to keep free, is more than
/// this filesystem has.
fn many_extents_on_a_small_filesystem() -> Outcome {
    const EXTENTS: u64 = 192;
    // `btrfs_file_extent_item`: the length of the extent decoded, its address
    // and length, and the length of the part the file has.
    const RAM_BYTES: usize = 8;
    const DISK_BYTENR: usize = 21;
    const DISK_NUM_BYTES: usize = 29;
    const NUM_BYTES: usize = 45;
    let (device, vol) = two_states(|root| create(root, "file").map(|_| ()))?;
    let sector = u64::from(vol.sectorsize());
    let file = done(poll_once(vol.root().lookup_async("file")), "lookup failed")?;
    done(
        poll_once(file.fallocate(0, 0, EXTENTS * sector)),
        "fallocate failed",
    )?;
    sync(&vol)?;
    // The log has an extent of its own for every sector.
    let mut items = Items::new();
    for (key, body) in logged(&vol, file.ino())? {
        if key.item_type != format::EXTENT_DATA_KEY {
            items.push((key, body));
            continue;
        }
        let field = |at| format::le64(&body, at).map_err(|_| "extent item short");
        let (start, len) = (field(DISK_BYTENR)?, field(DISK_NUM_BYTES)?);
        for index in 0..len / sector {
            let at = index * sector;
            let mut one = body.clone();
            for (field, value) in [
                (RAM_BYTES, sector),
                (DISK_BYTENR, start + at),
                (DISK_NUM_BYTES, sector),
                (NUM_BYTES, sector),
            ] {
                one[field..field + 8].copy_from_slice(&value.to_le_bytes());
            }
            let key = BtrfsKey::new(key.objectid, key.item_type, key.offset + at);
            items.push((key, one));
        }
    }
    log(&device, items)?;
    let after = replayed(&device)?;
    let extents = logged(&after, file.ino())?
        .iter()
        .filter(|(key, _)| key.item_type == format::EXTENT_DATA_KEY)
        .count();
    if extents as u64 != EXTENTS {
        return Err("the file does not have the extents of the log");
    }
    Ok(())
}

fn smoke_btrfs_log_replay_many_extents_on_a_small_filesystem() -> TestResult {
    result(many_extents_on_a_small_filesystem())
}
kernel_test_in!(
    "drivers/fs/btrfs/logreplay",
    smoke_btrfs_log_replay_many_extents_on_a_small_filesystem
);
