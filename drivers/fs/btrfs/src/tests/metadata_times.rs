// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Metadata timestamps on namespace and xattr changes (#3610).
//!
//! Linux stamps every inode a metadata operation changes: the parent
//! directory's mtime/ctime when an entry comes or goes
//! (`btrfs_add_link`, `btrfs_del_dir_entry`), the moved/linked/unlinked
//! inode's ctime (`inode_set_ctime_current` in `btrfs_rename2`,
//! `btrfs_link`, `btrfs_unlink`), and an xattr write's inode ctime with
//! `transid`/`sequence` advanced (`btrfs_setxattr_trans`). NARF updated
//! sizes, link counts and sequences but left the times stale, so a
//! directory's `st_mtim` denied its entries had changed.
//!
//! Each step first rewrites the inodes' ctime/mtime to a 2001 sentinel
//! through staged edits, so "moved to now" is distinguishable from
//! "left alone" whenever the wall clock is set; `sequence`/`transid`
//! advance is asserted unconditionally.

use super::*;
use narf_filesystem::FsInstance;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

type Vol = TcbArc<BtrfsVolume<narf_block::ram::RamBlockDevice>>;

/// 2001-09-09, safely before any wall clock a test runs under.
const SENTINEL: (i64, u32) = (1_000_000_000, 0);
const CTIME: usize = 124;
const MTIME: usize = 136;

fn raw_inode(vol: &Vol, ino: u64) -> Vec<u8> {
    let (root, _) = vol.fs_tree_root();
    poll_once(btree::find_item(
        vol,
        root,
        &BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0),
    ))
    .and_then(|r| r.ok())
    .flatten()
    .unwrap_or_default()
}

fn time_of(item: &[u8], off: usize) -> (i64, u32) {
    (
        format::le64(item, off).unwrap_or(0) as i64,
        format::le32(item, off + 8).unwrap_or(0),
    )
}

fn seq_of(item: &[u8]) -> u64 {
    format::le64(item, 72).unwrap_or(0)
}

fn transid_of(item: &[u8]) -> u64 {
    format::le64(item, 8).unwrap_or(0)
}

/// Rewrite `inos`' ctime and mtime to the sentinel and commit, so the
/// next operation's stamps are visible against a known past.
fn sentinel(vol: &Vol, inos: &[u64]) -> Result<(), &'static str> {
    let mut edits = Vec::new();
    for &ino in inos {
        let mut item = raw_inode(vol, ino);
        if item.len() < MTIME + 12 {
            return Err("inode item missing before sentinel");
        }
        for off in [CTIME, MTIME] {
            item[off..off + 8].copy_from_slice(&SENTINEL.0.to_le_bytes());
            item[off + 8..off + 12].copy_from_slice(&SENTINEL.1.to_le_bytes());
        }
        edits.push(crate::write::Edit::Upsert(
            BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0),
            item,
        ));
    }
    if !matches!(
        poll_once(crate::write::__test_stage_fs_edits(vol, &edits)),
        Some(Ok(()))
    ) || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return Err("could not commit the sentinel times");
    }
    Ok(())
}

/// Whether the wall clock is set past the sentinel, so time assertions
/// can tell a stamp from a stale sentinel.
fn clock_set() -> bool {
    crate::write::wall_now().is_some_and(|now| now.0 > SENTINEL.0)
}

/// After an operation: `sequence` (and `transid`, when `transid` is set)
/// advanced past `before`, ctime left the sentinel (when the clock is
/// set), and mtime moved exactly when `mtime` says it should have.
fn check_stamped(
    vol: &Vol,
    ino: u64,
    before: &[u8],
    mtime: bool,
    what: &'static str,
) -> Result<(), &'static str> {
    let after = raw_inode(vol, ino);
    if after.len() < MTIME + 12 {
        return Err(what);
    }
    if seq_of(&after) <= seq_of(before) || transid_of(&after) < transid_of(before) {
        return Err(what);
    }
    if clock_set() {
        if time_of(&after, CTIME) <= SENTINEL {
            return Err(what);
        }
        let mtime_moved = time_of(&after, MTIME) > SENTINEL;
        if mtime_moved != mtime {
            return Err(what);
        }
    }
    Ok(())
}

fn metadata_times_follow_namespace_and_xattr_ops() -> Result<(), &'static str> {
    let vol = match mount_sparse(FIXTURE_FST_SPARSE) {
        Ok(v) => v,
        Err(_) => return Err("fst fixture failed to mount"),
    };
    let root = vol.root();
    let dir = match poll_once(root.mkdir("dir")) {
        Some(Ok(d)) => d,
        _ => return Err("mkdir dir failed"),
    };
    let dir_ino = match poll_once(root.lookup_async("dir")) {
        Some(Ok(n)) => n.ino(),
        _ => return Err("lookup dir failed"),
    };
    let file = match poll_once(dir.create("f.txt")) {
        Some(Ok(f)) => f,
        _ => return Err("create f.txt failed"),
    };
    let file_ino = file.ino();

    // setxattr: the inode's ctime/transid/sequence advance; mtime stays.
    sentinel(&vol, &[file_ino])?;
    let before = raw_inode(&vol, file_ino);
    if !matches!(
        poll_once(file.set_xattr("user.color", b"blue", 0)),
        Some(Ok(()))
    ) {
        return Err("set_xattr failed");
    }
    check_stamped(
        &vol,
        file_ino,
        &before,
        false,
        "setxattr left ctime/transid/sequence stale",
    )?;

    // removexattr: the same stamp.
    sentinel(&vol, &[file_ino])?;
    let before = raw_inode(&vol, file_ino);
    if !matches!(poll_once(file.remove_xattr("user.color")), Some(Ok(()))) {
        return Err("remove_xattr failed");
    }
    check_stamped(
        &vol,
        file_ino,
        &before,
        false,
        "removexattr left ctime/transid/sequence stale",
    )?;

    // Same-directory rename: parent mtime/ctime, moved inode ctime only.
    sentinel(&vol, &[dir_ino, file_ino])?;
    let parent_before = raw_inode(&vol, dir_ino);
    let child_before = raw_inode(&vol, file_ino);
    if !matches!(poll_once(dir.rename("f.txt", "g.txt")), Some(Ok(()))) {
        return Err("rename failed");
    }
    check_stamped(
        &vol,
        dir_ino,
        &parent_before,
        true,
        "rename left the parent directory times stale",
    )?;
    check_stamped(
        &vol,
        file_ino,
        &child_before,
        false,
        "rename left the moved inode ctime stale",
    )?;

    // Hard link: target parent mtime/ctime, linked inode ctime only.
    sentinel(&vol, &[dir_ino, file_ino])?;
    let parent_before = raw_inode(&vol, dir_ino);
    let child_before = raw_inode(&vol, file_ino);
    if !matches!(poll_once(dir.link("g.txt", "h.txt")), Some(Ok(()))) {
        return Err("link failed");
    }
    check_stamped(
        &vol,
        dir_ino,
        &parent_before,
        true,
        "link left the parent directory times stale",
    )?;
    check_stamped(
        &vol,
        file_ino,
        &child_before,
        false,
        "link left the linked inode ctime stale",
    )?;

    // Unlink one of the two names: parent mtime/ctime, surviving inode
    // ctime only.
    sentinel(&vol, &[dir_ino, file_ino])?;
    let parent_before = raw_inode(&vol, dir_ino);
    let child_before = raw_inode(&vol, file_ino);
    if !matches!(poll_once(dir.unlink("h.txt")), Some(Ok(()))) {
        return Err("unlink failed");
    }
    check_stamped(
        &vol,
        dir_ino,
        &parent_before,
        true,
        "unlink left the parent directory times stale",
    )?;
    check_stamped(
        &vol,
        file_ino,
        &child_before,
        false,
        "unlink left the surviving inode ctime stale",
    )?;

    // Cross-directory rename: both parents and the moved inode.
    let dir2 = match poll_once(root.mkdir("dir2")) {
        Some(Ok(d)) => d,
        _ => return Err("mkdir dir2 failed"),
    };
    let dir2_ino = match poll_once(root.lookup_async("dir2")) {
        Some(Ok(n)) => n.ino(),
        _ => return Err("lookup dir2 failed"),
    };
    sentinel(&vol, &[dir_ino, dir2_ino, file_ino])?;
    let old_before = raw_inode(&vol, dir_ino);
    let new_before = raw_inode(&vol, dir2_ino);
    let child_before = raw_inode(&vol, file_ino);
    if !matches!(
        poll_once(dir.rename_to("g.txt", &*dir2, "moved.txt", 0)),
        Some(Ok(()))
    ) {
        return Err("cross-dir rename failed");
    }
    check_stamped(
        &vol,
        dir_ino,
        &old_before,
        true,
        "cross-dir rename left the old parent times stale",
    )?;
    check_stamped(
        &vol,
        dir2_ino,
        &new_before,
        true,
        "cross-dir rename left the new parent times stale",
    )?;
    check_stamped(
        &vol,
        file_ino,
        &child_before,
        false,
        "cross-dir rename left the moved inode ctime stale",
    )?;

    // Rename over a hardlinked target: the overwritten inode survives on
    // its other name, with its ctime moved.
    let victim = match poll_once(root.create("victim.txt")) {
        Some(Ok(f)) => f,
        _ => return Err("create victim failed"),
    };
    let victim_ino = victim.ino();
    if !matches!(
        poll_once(root.link("victim.txt", "victim2.txt")),
        Some(Ok(()))
    ) || !matches!(poll_once(root.create("source.txt")), Some(Ok(_)))
    {
        return Err("overwrite setup failed");
    }
    sentinel(&vol, &[victim_ino])?;
    let victim_before = raw_inode(&vol, victim_ino);
    if !matches!(
        poll_once(root.rename("source.txt", "victim.txt")),
        Some(Ok(()))
    ) {
        return Err("rename over hardlinked target failed");
    }
    check_stamped(
        &vol,
        victim_ino,
        &victim_before,
        false,
        "rename left the overwritten inode ctime stale",
    )?;

    // rmdir: the parent's mtime/ctime move.
    if !matches!(poll_once(root.mkdir("empty")), Some(Ok(_))) {
        return Err("mkdir empty failed");
    }
    let root_ino = format::FIRST_FREE_OBJECTID;
    sentinel(&vol, &[root_ino])?;
    let parent_before = raw_inode(&vol, root_ino);
    if !matches!(poll_once(root.rmdir("empty")), Some(Ok(()))) {
        return Err("rmdir failed");
    }
    check_stamped(
        &vol,
        root_ino,
        &parent_before,
        true,
        "rmdir left the parent directory times stale",
    )?;

    // A subvolume's or snapshot's creation and deletion are changes of the
    // parent too (`btrfs_mksubvol`, `btrfs_delete_subvolume`).
    for snapshot in [false, true] {
        sentinel(&vol, &[root_ino])?;
        let before = raw_inode(&vol, root_ino);
        let made = if snapshot {
            poll_once(root.snapshot_async(root.clone(), "sv", false))
        } else {
            poll_once(crate::write::create_subvolume(&vol, root_ino, "sv", false))
                .map(|r| r.map(drop))
        };
        if !matches!(made, Some(Ok(()))) {
            return Err("creating a subvolume failed");
        }
        check_stamped(
            &vol,
            root_ino,
            &before,
            true,
            "a subvolume's creation left the parent directory times stale",
        )?;
        if snapshot {
            break;
        }
        sentinel(&vol, &[root_ino])?;
        let before = raw_inode(&vol, root_ino);
        if !matches!(
            poll_once(crate::write::destroy_subvolume(
                &vol,
                root_ino,
                Some("sv"),
                None
            )),
            Some(Ok(()))
        ) {
            return Err("deleting a subvolume failed");
        }
        check_stamped(
            &vol,
            root_ino,
            &before,
            true,
            "a subvolume's deletion left the parent directory times stale",
        )?;
    }
    Ok(())
}

fn smoke_btrfs_metadata_times_follow_namespace_and_xattr_ops() -> TestResult {
    match metadata_times_follow_namespace_and_xattr_ops() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_metadata_times_follow_namespace_and_xattr_ops
);
