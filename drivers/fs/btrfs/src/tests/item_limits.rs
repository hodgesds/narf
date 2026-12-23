// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What one leaf can hold and what a directory item can carry: xattrs and
//! back references that outgrow a leaf are refused before anything is
//! staged, names that are not UTF-8 are skipped, not fatal; and what
//! `st_blocks` counts.

use super::*;
use crate::write::Edit;
use narf_filesystem::FsInstance;

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn done<T>(r: Option<Result<T, FsError>>, why: &'static str) -> Result<T, &'static str> {
    r.and_then(|r| r.ok()).ok_or(why)
}

/// An xattr that does not fit a leaf is ENOSPC (`btrfs_setxattr`:
/// `name_len + size > BTRFS_MAX_XATTR_SIZE`), the largest that does is
/// stored, and `XATTR_CREATE` over an existing one is EEXIST.
fn xattr_limits() -> Result<(), &'static str> {
    let vol = mount_sparse(FIXTURE_FST_SPARSE).map_err(|_| "fixture did not mount")?;
    let file = done(poll_once(vol.root().create("attrs")), "create failed")?;
    // BTRFS_MAX_XATTR_SIZE: a leaf's data area less one item header and the
    // directory item header.
    let max = vol.nodesize() as usize - 101 - 25 - 30;
    let name = "user.big";
    let (fits, over) = (
        alloc::vec![7u8; max - name.len()],
        alloc::vec![7u8; max - name.len() + 1],
    );
    if !matches!(
        poll_once(file.set_xattr(name, &over, 0)),
        Some(Err(FsError::NoSpace))
    ) {
        return Err("an xattr larger than a leaf is not NoSpace");
    }
    done(
        poll_once(file.set_xattr(name, &fits, 0)),
        "the largest xattr that fits was refused",
    )?;
    done(poll_once(vol.sync_to_disk()), "sync failed")?;
    if poll_once(file.get_xattr(name)).and_then(|r| r.ok()) != Some(fits) {
        return Err("the largest xattr reads back wrong");
    }
    // XATTR_CREATE
    if !matches!(
        poll_once(file.set_xattr(name, b"x", 1)),
        Some(Err(FsError::Busy))
    ) {
        return Err("XATTR_CREATE over an existing xattr is not Busy (EEXIST)");
    }
    Ok(())
}

fn smoke_btrfs_xattr_limits() -> TestResult {
    result(xattr_limits())
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_xattr_limits);

/// Links of one inode in one directory share its `INODE_REF` item. The one
/// that no longer fits is EMLINK, and leaves the file and the transaction
/// as they were (it used to be found out while splitting the leaf).
fn inode_ref_outgrows_a_leaf() -> Result<(), &'static str> {
    let vol = mount_sparse(FIXTURE_FST_SPARSE).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let long = |i: usize| alloc::format!("{i:03}{}", "n".repeat(252));
    let file = done(poll_once(root.create("one")), "create failed")?;
    let mut made = 0usize;
    let refused = loop {
        match poll_once(root.link("one", &long(made))) {
            Some(Ok(())) => made += 1,
            Some(Err(why)) => break why,
            None => return Err("link did not finish"),
        }
        if made > 200 {
            return Err("the back references never outgrew a leaf");
        }
    };
    if !matches!(refused, FsError::TooManyLinks) {
        return Err("a link whose back reference does not fit is not TooManyLinks");
    }
    done(
        poll_once(vol.sync_to_disk()),
        "sync after the refusal failed",
    )?;
    let last = done(
        poll_once(root.lookup_async(&long(made - 1))),
        "the last link made is missing",
    )?;
    if last.ino() != file.ino() {
        return Err("the last link names another inode");
    }
    // A shorter name in place of one of the long ones still renames.
    done(
        poll_once(root.rename(&long(0), "short")),
        "rename of a much-linked file failed",
    )?;
    done(poll_once(vol.sync_to_disk()), "sync failed")
}

fn smoke_btrfs_inode_ref_outgrows_a_leaf() -> TestResult {
    result(inode_ref_outgrows_a_leaf())
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_inode_ref_outgrows_a_leaf);

/// `st_blocks` counts allocated bytes (`inode_get_bytes`), not the size.
fn blocks_count_allocation() -> Result<(), &'static str> {
    let vol = mount_sparse(FIXTURE_FST_SPARSE).map_err(|_| "fixture did not mount")?;
    let file = done(poll_once(vol.root().create("sparse")), "create failed")?;
    done(poll_once(file.truncate(1 << 20)), "truncate failed")?;
    if file.stat().size != 1 << 20 || file.stat().blocks != 0 {
        return Err("a file that is all hole has blocks");
    }
    let page: Vec<u8> = (0..4096u32).map(|i| ((i * 7) >> 3) as u8).collect();
    done(poll_once(file.write(512 << 10, &page)), "write failed")?;
    if file.stat().blocks != 8 {
        return Err("one sector in a sparse file is not 8 blocks");
    }
    let statx = done(poll_once(file.statx_async(0, 0x7ff)), "statx failed")?;
    if statx.blocks != 8 {
        return Err("statx and stat disagree on the blocks");
    }
    Ok(())
}

/// Without `no-holes` every sector below EOF is covered by an item
/// (`btrfs check`: "file extent discount"): a write into a hole splits the
/// hole's item, and one past EOF records the gap it opens
/// (`btrfs_cont_expand`).
fn hole_items_cover_the_file() -> Result<(), &'static str> {
    let vol = mount_sparse(FIXTURE_FST_SPARSE).map_err(|_| "fixture did not mount")?;
    if vol.superblock().incompat_flags & format::INCOMPAT_NO_HOLES != 0 {
        return Err("the fixture has no-holes: nothing to test");
    }
    let file = done(poll_once(vol.root().create("sparse")), "create failed")?;
    done(poll_once(file.truncate(100_000)), "truncate failed")?;
    let mut model = alloc::vec![0u8; 100_000];
    // The middle, the start and the end of a hole, the seam between a hole
    // and data, past EOF, and past EOF again.
    for (at, len) in [
        (40_000usize, 5_000usize),
        (0, 4096),
        (99_000, 500),
        (44_000, 9_000),
        (150_000, 10),
        (200_704, 4096),
    ] {
        let data: Vec<u8> = (0..len).map(|i| (i * 13 + at) as u8 | 1).collect();
        done(poll_once(file.write(at as u64, &data)), "write failed")?;
        model.resize(model.len().max(at + len), 0);
        model[at..at + len].copy_from_slice(&data);
    }
    done(poll_once(vol.sync_to_disk()), "sync failed")?;
    if read_all(&file, model.len() + 4096) != Some(model) {
        return Err("a sparse file reads back wrong");
    }
    let mut covered = 0;
    let mut allocated = 0;
    for (key, body) in done(
        poll_once(btree::collect_for(
            &*vol,
            vol.fs_tree_root().0,
            file.ino(),
            format::EXTENT_DATA_KEY,
        )),
        "extents did not read",
    )? {
        if key.offset != covered {
            return Err("the file's items leave a gap or overlap");
        }
        let len = format::le64(&body, 45).map_err(|_| "bad file extent")?;
        covered += len;
        if format::le64(&body, 21).map_err(|_| "bad file extent")? != 0 {
            allocated += len;
        }
    }
    if covered != 204_800 {
        return Err("the items do not reach the end of the file");
    }
    if allocated > 13 * 4096 || file.stat().blocks != allocated / 512 {
        return Err("writes into holes allocated more than their own sectors");
    }
    Ok(())
}

fn smoke_btrfs_hole_items_cover_the_file() -> TestResult {
    result(hole_items_cover_the_file())
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_hole_items_cover_the_file);

fn smoke_btrfs_blocks_count_allocation() -> TestResult {
    result(blocks_count_allocation())
}
kernel_test_in!("drivers/fs/btrfs", smoke_btrfs_blocks_count_allocation);

/// A name that is not UTF-8 — any byte string but `/` and NUL is one on
/// Linux — cannot be shown here, and hides nothing but itself: its
/// directory lists and resolves every other entry.
fn unnameable_entries() -> Result<(), &'static str> {
    let vol = mount_sparse(FIXTURE_FST_SPARSE).map_err(|_| "fixture did not mount")?;
    let root = vol.root();
    let dir = done(poll_once(root.mkdir("d")), "mkdir failed")?;
    let file = done(poll_once(dir.create("a")), "create failed")?;
    // Entries at the indexes after `a`'s, the first page of a small readdir.
    let mut edits = Vec::new();
    for index in 100..108u64 {
        let mut body = Vec::new();
        body.extend_from_slice(&file.ino().to_le_bytes());
        body.push(format::INODE_ITEM_KEY);
        body.extend_from_slice(&0u64.to_le_bytes()); // key offset
        body.extend_from_slice(&1u64.to_le_bytes()); // transid
        body.extend_from_slice(&0u16.to_le_bytes()); // data_len
        body.extend_from_slice(&2u16.to_le_bytes()); // name_len
        body.push(1); // BTRFS_FT_REG_FILE
        body.extend_from_slice(&[0xff, index as u8]);
        edits.push(Edit::Upsert(
            BtrfsKey::new(dir.ino(), format::DIR_INDEX_KEY, index),
            body,
        ));
    }
    done(
        poll_once(crate::write::__test_stage_fs_edits(&vol, &edits)),
        "staging the entries failed",
    )?;
    done(poll_once(vol.sync_to_disk()), "sync failed")?;
    // Past the staged ones, as Linux numbers them, is another it can show.
    let last = BtrfsKey::new(dir.ino(), format::DIR_INDEX_KEY, 200);
    let mut body = Vec::new();
    body.extend_from_slice(&file.ino().to_le_bytes());
    body.push(format::INODE_ITEM_KEY);
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&1u64.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.push(1);
    body.push(b'z');
    done(
        poll_once(crate::write::__test_stage_fs_edits(
            &vol,
            &[Edit::Upsert(last, body)],
        )),
        "staging the last entry failed",
    )?;
    let mut seen = Vec::new();
    let mut pos = 0u64;
    loop {
        // Two at a time, so one batch is unnameable from end to end.
        let batch = done(poll_once(dir.readdir_async(pos, 2)), "readdir failed")?;
        let Some(entry) = batch.last() else { break };
        pos = entry.next;
        seen.extend(batch.iter().map(|entry| entry.name.clone()));
        if seen.len() > 16 {
            return Err("readdir does not end");
        }
    }
    seen.retain(|name| name != "." && name != "..");
    if seen != ["a", "z"] {
        return Err("names that are not UTF-8 hid others from readdir");
    }
    // The same through an entry count (`listdir`), one at a time.
    for (n, want) in [Some("a"), Some("z"), None].into_iter().enumerate() {
        let entries = done(poll_once(dir.enumerate_async(n, 1)), "enumerate failed")?;
        if entries.first().map(|(name, _)| name.as_str()) != want || entries.len() > 1 {
            return Err("names that are not UTF-8 shifted the entries after them");
        }
    }
    done(
        poll_once(dir.lookup_async("a")),
        "lookup beside a name that is not UTF-8 failed",
    )
    .map(drop)
}

fn smoke_btrfs_unnameable_entries_hide_nothing() -> TestResult {
    result(unnameable_entries())
}
kernel_test_in!(
    "drivers/fs/btrfs",
    smoke_btrfs_unnameable_entries_hide_nothing
);
