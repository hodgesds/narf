// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `O_TMPFILE` (Linux `btrfs_tmpfile`): the file has no name and goes with its
//! last close or the next mount, unless `linkat` gave it a name first.

use super::commit_handover::crash_image;
use super::snapshots::check_ref_counts;
use super::*;
use narf_filesystem::{FileOps, FsInstance};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

type Vol = TcbArc<BtrfsVolume<narf_block::SyncBlock>>;
type File = TcbArc<dyn FileOps>;
type Outcome = Result<(), &'static str>;

fn result(r: Outcome) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn done<T>(r: Option<Result<T, FsError>>, why: &'static str) -> Result<T, &'static str> {
    r.and_then(|r| r.ok()).ok_or(why)
}

fn mount(device: &TcbArc<WritableSparseDevice>) -> Result<Vol, &'static str> {
    mount_writable(device.clone()).map_err(|_| "the image did not mount")
}

fn sync(vol: &Vol) -> Outcome {
    done(poll_once(vol.sync_to_disk()), "sync failed")
}

/// An unnamed file of the root directory that holds `body`.
fn unnamed(vol: &Vol, body: &[u8]) -> Result<File, &'static str> {
    let file = done(poll_once(vol.root().tmpfile(0o640, 7, 8)), "O_TMPFILE")?;
    match poll_once(file.write(0, body)) {
        Some(Ok(n)) if n == body.len() => Ok(file),
        _ => Err("write failed"),
    }
}

fn links(file: &File) -> Result<u32, &'static str> {
    done(poll_once(file.statx_async(0, 0x7ff)), "statx failed").map(|stat| stat.nlink)
}

/// Whether the mounted tree has the item `key`.
fn has_item(vol: &Vol, key: &BtrfsKey) -> Result<bool, &'static str> {
    done(
        poll_once(btree::find_item(&**vol, vol.fs_tree_root().0, key)),
        "the tree did not read",
    )
    .map(|item| item.is_some())
}

/// `(inode item, orphan item)` of `ino` are there.
fn items(vol: &Vol, ino: u64) -> Result<(bool, bool), &'static str> {
    Ok((
        has_item(vol, &BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0))?,
        has_item(vol, &crate::orphans::key(ino))?,
    ))
}

fn holds(vol: &Vol, name: &str, want: &[u8]) -> Outcome {
    let file = done(poll_once(vol.root().lookup_async(name)), "lookup failed")?;
    if read_all(&file, want.len() + 512).as_deref() == Some(want) {
        Ok(())
    } else {
        Err("the named file does not read back")
    }
}

/// The file has no name from the start, its directory does not change,
/// and its last close frees what it held.
fn goes_with_its_last_close() -> Outcome {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    if !root.supports_tmpfile() {
        return Err("no O_TMPFILE on a btrfs directory");
    }
    let before = (root.dir_mtime_ns(), vol.orphan_snapshot().len());
    let body = alloc::vec![0x5a; 40_000];
    let file = unnamed(&vol, &body)?;
    let ino = file.ino();
    let stat = file.stat();
    if stat.mode.perms != 0o640 || file.owners() != (7, 8) || links(&file)? != 0 {
        return Err("the file was not born with its mode, its owner and no link");
    }
    if root.dir_mtime_ns() != before.0 {
        return Err("O_TMPFILE changed the directory");
    }
    sync(&vol)?;
    if items(&vol, ino)? != (true, true) {
        return Err("the unnamed file is not recorded as an orphan");
    }
    // Nothing takes it while it is open.
    poll_once(vol.run_delayed_iputs()).ok_or("the reaper did not finish")?;
    if read_all(&file, body.len() + 512).as_deref() != Some(&body[..]) {
        return Err("the open file does not read back");
    }
    let extent = file_data_extent(&vol, ino).ok_or("the file has no data extent")?;
    drop(file);
    poll_once(vol.run_delayed_iputs()).ok_or("the reaper did not finish")?;
    sync(&vol)?;
    if items(&vol, ino)? != (false, false) || vol.orphan_snapshot().len() != before.1 {
        return Err("the closed file was not evicted");
    }
    if extent_item_present(&vol, extent.0, extent.1) {
        return Err("the closed file's data was not freed");
    }
    check_ref_counts(&vol)
}

fn smoke_btrfs_tmpfile_goes_with_its_last_close() -> TestResult {
    result(goes_with_its_last_close())
}
kernel_test_in!(
    "drivers/fs/btrfs/tmpfile",
    smoke_btrfs_tmpfile_goes_with_its_last_close
);

/// `linkat` of the open file names that very inode; it is an ordinary file
/// from then on, over a remount too.
fn takes_a_name() -> Outcome {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let root = vol.root();
    let body = alloc::vec![0x37; 9000];
    let file = unnamed(&vol, &body)?;
    let ino = file.ino();
    // In the tree as an orphan before it gets its name.
    sync(&vol)?;
    let taken = done(poll_once(root.create("taken")), "create failed")?;
    drop(taken);
    if !matches!(
        poll_once(root.link_node("taken", file.clone())),
        Some(Err(FsError::Busy))
    ) {
        return Err("linkat replaced a name");
    }
    done(
        poll_once(root.link_node("named", file.clone())),
        "linkat of the unnamed file failed",
    )?;
    if links(&file)? != 1
        || items(&vol, ino)? != (true, false)
        || vol.is_orphan(vol.fs_tree_id(), ino)
    {
        return Err("the named file is still an orphan");
    }
    done(
        poll_once(root.link_node("again", file.clone())),
        "linkat of a named file failed",
    )?;
    if links(&file)? != 2 {
        return Err("the second name was not counted");
    }
    drop(file);
    poll_once(vol.run_delayed_iputs()).ok_or("the reaper did not finish")?;
    holds(&vol, "named", &body)?;
    sync(&vol)?;
    check_ref_counts(&vol)?;
    drop(root);
    drop(vol);

    let vol = mount(&device)?;
    let root = vol.root();
    holds(&vol, "named", &body)?;
    holds(&vol, "again", &body)?;
    // A file whose names are gone does not come back.
    let file = done(poll_once(root.lookup_async("named")), "lookup failed")?;
    if file.ino() != ino {
        return Err("the name is another inode's");
    }
    for name in ["named", "again"] {
        done(poll_once(root.unlink(name)), "unlink failed")?;
    }
    if !matches!(
        poll_once(root.link_node("late", file.clone())),
        Some(Err(FsError::NotFound))
    ) {
        return Err("an unlinked file got a new name");
    }
    drop(file);
    poll_once(vol.run_delayed_iputs()).ok_or("the reaper did not finish")?;
    if items(&vol, ino)? != (false, false) {
        return Err("the unlinked file was not evicted");
    }
    sync(&vol)?;
    check_ref_counts(&vol)
}

fn smoke_btrfs_tmpfile_takes_a_name() -> TestResult {
    result(takes_a_name())
}
kernel_test_in!("drivers/fs/btrfs/tmpfile", smoke_btrfs_tmpfile_takes_a_name);

/// `O_EXCL` keeps the file without a name, and no name crosses a filesystem or
/// a subvolume.
fn refused_names() -> Outcome {
    let vol = mount(&writable_sparse(FIXTURE_FST_SPARSE))?;
    let other = mount(&writable_sparse(FIXTURE_FST_SPARSE))?;
    let root = vol.root();
    let exclusive = unnamed(&vol, b"exclusive")?;
    exclusive.forbid_first_link();
    if !matches!(
        poll_once(root.link_node("excl", exclusive.clone())),
        Some(Err(FsError::NotFound))
    ) {
        return Err("a file of O_EXCL got a name");
    }
    let file = unnamed(&vol, b"stays here")?;
    done(
        poll_once(crate::write::create_subvolume(
            &vol,
            root.ino(),
            "sub",
            false,
        )),
        "subvolume creation failed",
    )?;
    let sub = done(poll_once(root.lookup_dir_async("sub")), "lookup failed")?;
    for dir in [&sub, &other.root()] {
        if !matches!(
            poll_once(dir.link_node("elsewhere", file.clone())),
            Some(Err(FsError::CrossDevice))
        ) {
            return Err("a name was made in another tree");
        }
    }
    // One of the subvolume's own works there.
    let own = done(poll_once(sub.tmpfile(0o600, 0, 0)), "O_TMPFILE")?;
    done(
        poll_once(sub.link_node("own", own.clone())),
        "linkat in the subvolume failed",
    )?;
    let found = done(poll_once(sub.lookup_async("own")), "lookup failed")?;
    if found.ino() != own.ino() || links(&own)? != 1 || links(&file)? != 0 {
        return Err("the wrong inode got the name");
    }
    drop((exclusive, file, own, found));
    poll_once(vol.run_delayed_iputs()).ok_or("the reaper did not finish")?;
    if vol.orphan_count() != 0 {
        return Err("an unnamed file was left behind");
    }
    sync(&vol)?;
    check_ref_counts(&vol)
}

fn smoke_btrfs_tmpfile_refused_names() -> TestResult {
    result(refused_names())
}
kernel_test_in!(
    "drivers/fs/btrfs/tmpfile",
    smoke_btrfs_tmpfile_refused_names
);

/// After a crash the next mount evicts the file that had no name, and keeps
/// the one that was named and synced.
fn over_a_crash() -> Outcome {
    let device = writable_sparse(FIXTURE_FST_SPARSE);
    let vol = mount(&device)?;
    let body = alloc::vec![0x11; 20_000];
    let nameless = unnamed(&vol, &body)?;
    let named = unnamed(&vol, &body)?;
    sync(&vol)?;
    done(
        poll_once(vol.root().link_node("kept", named.clone())),
        "linkat failed",
    )?;
    done(poll_once(named.fsync(false)), "fsync failed")?;
    // Made, named and synced within one transaction.
    let quick = unnamed(&vol, b"quick")?;
    done(poll_once(quick.fsync(false)), "fsync failed")?;
    done(
        poll_once(vol.root().link_node("quick", quick.clone())),
        "linkat failed",
    )?;
    done(poll_once(quick.fsync(false)), "fsync failed")?;

    let after = mount(&crash_image(&device))?;
    if items(&after, nameless.ino())? != (false, false) {
        return Err("the mount did not evict the unnamed file");
    }
    holds(&after, "kept", &body)?;
    holds(&after, "quick", b"quick")?;
    if after.orphan_count() != 0 {
        return Err("a named file is an orphan after the crash");
    }
    sync(&after)?;
    check_ref_counts(&after)
}

fn smoke_btrfs_tmpfile_over_a_crash() -> TestResult {
    result(over_a_crash())
}
kernel_test_in!("drivers/fs/btrfs/tmpfile", smoke_btrfs_tmpfile_over_a_crash);

/// What is made in a directory takes over its flags for compression and COW,
/// and no others; without COW a regular file has no checksums either.
fn flags_come_from_the_directory() -> Outcome {
    const FLAGS: usize = 64;
    const NODATASUM: u64 = 1;
    const NODATACOW: u64 = 1 << 1;
    const NOCOMPRESS: u64 = 1 << 3;
    const NOATIME: u64 = 1 << 9;
    const COMPRESS: u64 = 1 << 11;
    let vol = mount(&writable_sparse(FIXTURE_FST_SPARSE))?;
    let root = vol.root();
    let item_of = |ino: u64| {
        let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
        let found = poll_once(btree::find_item(&*vol, vol.fs_tree_root().0, &key));
        done(found, "the tree did not read")?.ok_or("inode item missing")
    };
    for (name, of_dir, of_file, of_others) in [
        ("plain", NOATIME, 0, 0),
        ("no-cow", NODATACOW, NODATACOW | NODATASUM, NODATACOW),
        ("packed", COMPRESS, COMPRESS, COMPRESS),
        ("unpacked", NOCOMPRESS, NOCOMPRESS, NOCOMPRESS),
    ] {
        let ino = done(poll_once(root.mkdir(name)), "mkdir failed")?.ino();
        let mut item = item_of(ino)?;
        item[FLAGS..FLAGS + 8].copy_from_slice(&of_dir.to_le_bytes());
        let edit = crate::write::Edit::Upsert(BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0), item);
        done(
            poll_once(crate::write::__test_stage_fs_edits(&vol, &[edit])),
            "the flags were not set",
        )?;
        let dir = done(poll_once(root.lookup_dir_async(name)), "lookup failed")?;
        let file = done(poll_once(dir.create("file")), "create failed")?;
        let nameless = done(poll_once(dir.tmpfile(0o600, 0, 0)), "O_TMPFILE")?;
        let sub = done(poll_once(dir.mkdir("sub")), "mkdir failed")?;
        let link = done(poll_once(dir.symlink("link", "file")), "symlink failed")?;
        for (ino, want) in [
            (file.ino(), of_file),
            (nameless.ino(), of_file),
            (sub.ino(), of_others),
            (link.ino(), of_others),
        ] {
            if format::le64(&item_of(ino)?, FLAGS) != Ok(want) {
                return Err("an inode does not have the flags its directory gives");
            }
        }
        let body = alloc::vec![0x6b; 9000];
        if !matches!(poll_once(file.write(0, &body)), Some(Ok(n)) if n == body.len())
            || read_all(&file, body.len() + 512).as_deref() != Some(&body[..])
        {
            return Err("a file with inherited flags does not read back");
        }
    }
    sync(&vol)?;
    check_ref_counts(&vol)
}

fn smoke_btrfs_new_inodes_take_over_flags_of_their_directory() -> TestResult {
    result(flags_come_from_the_directory())
}
kernel_test_in!(
    "drivers/fs/btrfs/tmpfile",
    smoke_btrfs_new_inodes_take_over_flags_of_their_directory
);
