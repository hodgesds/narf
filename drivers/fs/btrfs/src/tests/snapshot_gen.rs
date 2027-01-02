// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A snapshot's ROOT_ITEM against the root block it names.

use super::*;
use narf_filesystem::FsInstance;

/// Right after a snapshot is created and committed, every subvolume's
/// ROOT_ITEM generation must equal its root block's header generation:
/// Linux reads a subvolume's root with `check.transid` set to that
/// generation and refuses it otherwise (Linux `create_pending_snapshot`
/// copies the source root into a new block of the transaction with
/// `btrfs_copy_root`, so the two agree). A read-only snapshot is never
/// written again, so a disagreement stays.
fn smoke_btrfs_snapshot_root_generation_matches() -> TestResult {
    let vol = match mount_writable(writable_sparse(FIXTURE_TALL_SPARSE)) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("snapgen: fixture did not mount"),
    };
    let at = crate::volume::Subvol::Name("@".into());
    if poll_once(vol.switch_to_subvol(&at)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("subvol @ did not resolve");
    }
    let root = vol.root();
    if !matches!(poll_once(root.create("before")), Some(Ok(_)))
        || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return TestResult::Fail("snapgen: setup failed");
    }
    if !matches!(
        poll_once(root.snapshot_async(root.clone(), "ro-snap", true)),
        Some(Ok(()))
    ) || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return TestResult::Fail("snapgen: snapshot failed");
    }
    let root_tree = vol.superblock().root;
    let first = BtrfsKey::new(format::FIRST_FREE_OBJECTID, format::ROOT_ITEM_KEY, 0);
    let Some(Ok(mut cursor)) = poll_once(btree::Cursor::seek(&*vol, root_tree, &first)) else {
        return TestResult::Fail("snapgen: root tree did not read");
    };
    let mut checked = 0usize;
    loop {
        let (key, body) = match cursor.current() {
            Ok(Some((key, body))) => (key, body.to_vec()),
            Ok(None) => break,
            Err(_) => return TestResult::Fail("snapgen: root tree did not read"),
        };
        if key.item_type == format::ROOT_ITEM_KEY && key.objectid >= format::FIRST_FREE_OBJECTID {
            let (Ok(gen), Ok(bytenr)) = (format::le64(&body, 160), format::le64(&body, 176)) else {
                return TestResult::Fail("snapgen: a root item is short");
            };
            let Some(Ok(node)) = poll_once(vol.read_node_shared(bytenr)) else {
                return TestResult::Fail("snapgen: a subvolume root did not read");
            };
            if format::le64(&node, 80).ok() != Some(gen) {
                return TestResult::Fail(
                    "snapgen: a subvolume's root item and root block disagree on the generation",
                );
            }
            checked += 1;
        }
        if poll_once(cursor.advance()).is_none_or(|r| r.is_err()) {
            return TestResult::Fail("snapgen: root tree did not read");
        }
    }
    if checked < 2 {
        return TestResult::Fail("snapgen: the snapshot's root item was not found");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_snapshot_root_generation_matches
);

/// Every subvolume ROOT_ITEM in the root tree, `(key, body)`.
fn subvol_root_items(
    vol: &TcbArc<BtrfsVolume<narf_block::SyncBlock>>,
) -> Option<Vec<(BtrfsKey, Vec<u8>)>> {
    let root_tree = vol.superblock().root;
    let first = BtrfsKey::new(format::FIRST_FREE_OBJECTID, format::ROOT_ITEM_KEY, 0);
    let mut cursor = poll_once(btree::Cursor::seek(&**vol, root_tree, &first))?.ok()?;
    let mut out = Vec::new();
    loop {
        match cursor.current() {
            Ok(Some((key, body))) => {
                if key.item_type == format::ROOT_ITEM_KEY
                    && key.objectid >= format::FIRST_FREE_OBJECTID
                {
                    out.push((key, body.to_vec()));
                }
            }
            Ok(None) => return Some(out),
            Err(_) => return None,
        }
        if poll_once(cursor.advance()).is_none_or(|r| r.is_err()) {
            return None;
        }
    }
}

/// A snapshot records when it was made the way Linux does
/// (`create_pending_snapshot`): `last_snapshot` is the snapshot
/// transaction on BOTH the source and the snapshot ROOT_ITEM, the
/// snapshot's ROOT_ITEM key offset is that transaction, its directory
/// entry names it with offset -1, and its `ctransid` is the source's.
/// `last_snapshot` is what Linux `btrfs_block_can_be_shared` compares
/// block generations against; leaving it zero makes a Linux kernel
/// COWing either tree treat shared blocks as unshared and free blocks
/// the other tree still uses.
fn smoke_btrfs_snapshot_records_last_snapshot() -> TestResult {
    let vol = match mount_writable(writable_sparse(FIXTURE_TALL_SPARSE)) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("snaplast: fixture did not mount"),
    };
    let at = crate::volume::Subvol::Name("@".into());
    if poll_once(vol.switch_to_subvol(&at)).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("snaplast: subvol @ did not resolve");
    }
    let root = vol.root();
    if !matches!(poll_once(root.create("before")), Some(Ok(_)))
        || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return TestResult::Fail("snaplast: setup failed");
    }
    let Some(before) = subvol_root_items(&vol) else {
        return TestResult::Fail("snaplast: root tree did not read before");
    };
    if !matches!(
        poll_once(root.snapshot_async(root.clone(), "ro-snap", true)),
        Some(Ok(()))
    ) || !matches!(poll_once(vol.sync_to_disk()), Some(Ok(())))
    {
        return TestResult::Fail("snaplast: snapshot failed");
    }
    let Some(after) = subvol_root_items(&vol) else {
        return TestResult::Fail("snaplast: root tree did not read after");
    };
    // The snapshot is the one subvolume that was not there before; its
    // parent_uuid names the source.
    let Some((snap_key, snap)) = after
        .iter()
        .find(|(key, _)| !before.iter().any(|(old, _)| old.objectid == key.objectid))
    else {
        return TestResult::Fail("snaplast: no new subvolume appeared");
    };
    let parent_uuid = &snap[263..279];
    let Some((_, source_before)) = before
        .iter()
        .find(|(_, body)| &body[247..263] == parent_uuid)
    else {
        return TestResult::Fail("snaplast: snapshot has no parent subvolume");
    };
    let Some((_, source_after)) = after
        .iter()
        .find(|(_, body)| &body[247..263] == parent_uuid)
    else {
        return TestResult::Fail("snaplast: source vanished");
    };
    let last = crate::rw_gate::ROOT_ITEM_LAST_SNAPSHOT;
    let (Ok(snap_last), Ok(source_last)) =
        (format::le64(snap, last), format::le64(source_after, last))
    else {
        return TestResult::Fail("snaplast: a root item is short");
    };
    if snap_last == 0 || snap_last != source_last {
        return TestResult::Fail("snaplast: last_snapshot not stamped on source and snapshot");
    }
    if snap_key.offset != snap_last {
        return TestResult::Fail("snaplast: snapshot ROOT_ITEM key offset is not its transaction");
    }
    if format::le64(snap, 295).ok() != format::le64(source_before, 295).ok() {
        return TestResult::Fail("snaplast: snapshot ctransid is not the source's");
    }
    if format::le64(snap, 303).ok() != Some(snap_last) {
        return TestResult::Fail("snaplast: snapshot otransid is not its transaction");
    }
    // The directory entry in the parent tree names the snapshot with
    // location offset -1.
    let (fs_root, _) = vol.fs_tree_root();
    let start = BtrfsKey::new(format::FIRST_FREE_OBJECTID, format::DIR_INDEX_KEY, 0);
    let Some(Ok(mut cursor)) = poll_once(btree::Cursor::seek(&*vol, fs_root, &start)) else {
        return TestResult::Fail("snaplast: parent tree did not read");
    };
    loop {
        let (key, body) = match cursor.current() {
            Ok(Some((key, body))) => (key, body.to_vec()),
            Ok(None) => return TestResult::Fail("snaplast: snapshot entry not found"),
            Err(_) => return TestResult::Fail("snaplast: parent tree did not read"),
        };
        if key.objectid != format::FIRST_FREE_OBJECTID || key.item_type != format::DIR_INDEX_KEY {
            return TestResult::Fail("snaplast: snapshot entry not found");
        }
        let Ok(entries) = crate::dir::decode_dir_items(&body) else {
            return TestResult::Fail("snaplast: a dir entry did not decode");
        };
        for entry in entries {
            if entry.name == "ro-snap" {
                if entry.location.objectid != snap_key.objectid
                    || entry.location.item_type != format::ROOT_ITEM_KEY
                    || entry.location.offset != u64::MAX
                {
                    return TestResult::Fail("snaplast: entry location is not (snapshot, -1)");
                }
                return TestResult::Pass;
            }
        }
        if poll_once(cursor.advance()).is_none_or(|r| r.is_err()) {
            return TestResult::Fail("snaplast: parent tree did not read");
        }
    }
}

kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_snapshot_records_last_snapshot
);
