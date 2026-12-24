// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2008 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/tree-log.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/tree-log.c
// Modified for NARF, 2026-12-09. The replay of a logged inode item
// (overwrite_item, replay_xattr_deletes, the truncation in
// replay_one_buffer), of its names (add_inode_ref, unlink_old_inode_refs),
// of a file extent (replay_one_extent) and the link-count fixup
// (fixup_inode_link_counts) are adapted from that file. Staging each step
// through the batch's ordinary operations, and holding the log's blocks and
// extents out of the allocators meanwhile, are NARF's own; the directory
// index and deletion-range replay was written for NARF before this file.

//! Tree-log replay: the mount-time half of [`super::tree_log`].
//!
//! A superblock with `log_root` set names a log root tree: one log tree per
//! subvolume, each holding the items `fsync`s made durable after the
//! superblock's commit. Replay merges them into the subvolume trees and
//! commits; the commit's superblock no longer names the log.
//!
//! The order is Linux's (`btrfs_recover_log_trees`): every logged inode item
//! first (`LOG_WALK_REPLAY_INODES`), then names and file extents
//! (`LOG_WALK_REPLAY_ALL`), then the link counts. Each step is staged as an
//! ordinary operation of one transaction, which commits once at the end.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::fileops::{self, FileItem, Kind};
use super::tree_log::{
    csum_key, inode_ref_names, INODE_GENERATION, INODE_ITEM_SIZE, INODE_MODE, INODE_NBYTES,
    INODE_NLINK, INODE_SIZE, INODE_TRANSID, S_IFDIR, S_IFMT, S_IFREG,
};
use super::{
    align_up, batch_begin, batch_gen, batch_stage_refs, commit_fs_edits, dir_item_body,
    ensure_private_subvol, inode_ref, qgroup_begin_op, qgroup_reserve_meta, rmdir_dir, unlink_file,
    DataRef, DataRefId, Edit,
};
use crate::btree;
use crate::checksum::name_hash;
use crate::dir::{append_dir_item, decode_dir_items, find_dir_item, remove_dir_item};
use crate::format::{self, le64, BtrfsKey};
use crate::roots;
use crate::volume::BtrfsVolume;

/// One subvolume's log, read whole.
struct SubvolLog {
    root_id: u64,
    items: Vec<(BtrfsKey, Vec<u8>)>,
}

/// The data checksums a log carries, by the logical address of each item's
/// first sector.
struct LogCsums {
    items: BTreeMap<u64, Vec<u8>>,
    sectorsize: u64,
    csum_size: usize,
}

impl LogCsums {
    fn of<B: BlockDevice + 'static>(
        vol: &BtrfsVolume<B>,
        items: &[(BtrfsKey, Vec<u8>)],
    ) -> Result<Self, FsError> {
        let csum_size = crate::checksum::size(vol.csum_type())?;
        let mut map = BTreeMap::new();
        for (key, body) in items {
            if *key == csum_key(key.offset) {
                if body.len() % csum_size != 0 {
                    return Err(FsError::InvalidData);
                }
                map.insert(key.offset, body.clone());
            }
        }
        Ok(LogCsums {
            items: map,
            sectorsize: u64::from(vol.sectorsize()),
            csum_size,
        })
    }

    /// The checksum of the sector at `logical`, if the log has it.
    fn sector(&self, logical: u64) -> Option<&[u8]> {
        let (&start, body) = self.items.range(..=logical).next_back()?;
        let slot = usize::try_from((logical - start) / self.sectorsize).ok()?;
        let at = slot.checked_mul(self.csum_size)?;
        body.get(at..at + self.csum_size)
    }

    /// The checksums of the extent `[bytenr, bytenr + len)`: all of them,
    /// or empty when the log has none (`nodatasum`, preallocation). A log
    /// that covers only part of a new extent (Linux logs the referenced
    /// part of an uncompressed one) is not replayed here.
    ///
    /// The work is bounded by the checksums the log holds, not by `len`.
    fn of_extent(&self, bytenr: u64, len: u64) -> Result<Vec<u8>, FsError> {
        let end = bytenr.checked_add(len).ok_or(FsError::InvalidData)?;
        let mut out = Vec::new();
        for i in 0..len / self.sectorsize {
            let Some(sum) = self.sector(bytenr + i * self.sectorsize) else {
                // Nothing for the first sector: is there any further in?
                let partial = i != 0
                    || self
                        .items
                        .range(bytenr..end)
                        .any(|(_, body)| !body.is_empty());
                return if partial {
                    Err(FsError::Unsupported)
                } else {
                    Ok(Vec::new())
                };
            };
            out.extend_from_slice(sum);
        }
        Ok(out)
    }
}

/// Every log tree the log root tree at `log_root` names, and the address of
/// every block of the log.
async fn read_logs<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    log_root: u64,
) -> Result<(Vec<SubvolLog>, BTreeSet<u64>), FsError> {
    let mut blocks = BTreeSet::new();
    tree_blocks(vol, log_root, &mut blocks).await?;
    let start = BtrfsKey::new(format::TREE_LOG_OBJECTID, format::ROOT_ITEM_KEY, 0);
    let mut cursor = btree::Cursor::seek(vol, log_root, &start).await?;
    let mut logs = Vec::new();
    while let Some((key, root_item)) = cursor.current()? {
        if key.objectid != format::TREE_LOG_OBJECTID || key.item_type != format::ROOT_ITEM_KEY {
            break;
        }
        if root_item.len() < 239 {
            return Err(FsError::InvalidData);
        }
        let root = le64(root_item, 176)?;
        tree_blocks(vol, root, &mut blocks).await?;
        let mut items = Vec::new();
        let mut log_cursor = btree::Cursor::seek(vol, root, &BtrfsKey::new(0, 0, 0)).await?;
        while let Some((item_key, body)) = log_cursor.current()? {
            items.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
            items.push((item_key, body.to_vec()));
            log_cursor.advance().await?;
        }
        logs.push(SubvolLog {
            root_id: key.offset,
            items,
        });
        cursor.advance().await?;
    }
    Ok((logs, blocks))
}

/// Add the address of every block of the log tree at `root` to `blocks`.
///
/// Each child is checked against its parent as every tree walk checks it
/// ([`btree::verify_child`]: generation, level, first key), so the levels
/// strictly descend. No block belongs to two places of a log: one that is
/// named twice is corruption, which also bounds the walk by the filesystem's
/// size.
async fn tree_blocks<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root: u64,
    blocks: &mut BTreeSet<u64>,
) -> Result<(), FsError> {
    if !blocks.insert(root) {
        return Err(FsError::InvalidData);
    }
    // The nodes from the root down, each with the next child to visit.
    let mut path = alloc::vec![(vol.read_node_shared(root).await?, 0usize)];
    while let Some((node, next)) = path.last_mut() {
        let slot = *next;
        if btree::level(node)? == 0 || slot >= btree::nritems(node)? as usize {
            path.pop();
            continue;
        }
        *next += 1;
        if !blocks.insert(btree::internal_blockptr(node, slot)?) {
            return Err(FsError::InvalidData);
        }
        let child = btree::read_child_shared(vol, node, slot).await?;
        path.push((child, 0));
    }
    Ok(())
}

/// Whether `[bytenr, bytenr + len)` can be one data extent: whole sectors,
/// inside one chunk (`btrfs_alloc_logged_file_extent` fails for an extent
/// without a block group).
fn is_data_extent<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>, bytenr: u64, len: u64) -> bool {
    let sectorsize = u64::from(vol.sectorsize());
    len != 0
        && bytenr % sectorsize == 0
        && len % sectorsize == 0
        && vol
            .logical_chunk_remaining(bytenr)
            .is_ok_and(|left| len <= left)
}

/// Whether the data extent `(bytenr, len)` has an item in the committed
/// extent tree (Linux `btrfs_lookup_data_extent`).
async fn extent_committed<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    bytenr: u64,
    len: u64,
) -> Result<bool, FsError> {
    let (root_tree, _) = vol.root_tree_root();
    let (extent_root, _) = roots::find_root(vol, root_tree, format::EXTENT_TREE_OBJECTID).await?;
    btree::contains_key(
        vol,
        extent_root,
        &BtrfsKey::new(bytenr, format::EXTENT_ITEM_KEY, len),
    )
    .await
}

/// The disk extent a logged file extent item names, if it names one.
fn disk_extent(key: &BtrfsKey, body: &[u8]) -> Result<Option<(u64, u64)>, FsError> {
    let item = FileItem::decode(*key, body.to_vec())?;
    Ok(match item.kind {
        Kind::Disk { .. } => Some((
            le64(body, fileops::FE_DISK_BYTENR)?,
            le64(body, fileops::FE_DISK_NUM)?,
        )),
        Kind::Inline | Kind::Hole => None,
    })
}

/// Whether every log the superblock names is one this module replays in
/// full: the logs [`super::tree_log`] writes — regular files, with names
/// only for files the committed tree does not have. The read-write gate
/// asks before it lets a filesystem with a pending log be written
/// (`BtrfsVolume::apply_rw_gate`); a log beyond this (a directory's, which
/// Linux writes) is `Unsupported`, one that does not read is what the read
/// failed with. Either fails the mount and leaves the log in place for one
/// that can replay it.
pub(crate) async fn replayable<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Result<(), FsError> {
    match check_logs(vol).await {
        Ok(true) => Ok(()),
        // `NotFound` is a subvolume or tree the log needs, not the device
        // the mount named.
        Ok(false) | Err(FsError::NotFound) => Err(FsError::Unsupported),
        Err(error) => Err(error),
    }
}

async fn check_logs<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> Result<bool, FsError> {
    let (logs, _) = read_logs(vol, vol.superblock().log_root).await?;
    if logs.is_empty() {
        return Ok(false);
    }
    let (root_tree, _) = vol.root_tree_root();
    for log in &logs {
        let (fs_root, _) = roots::find_root(vol, root_tree, log.root_id).await?;
        if !check_log(vol, fs_root, &log.items).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn check_log<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    fs_root: u64,
    items: &[(BtrfsKey, Vec<u8>)],
) -> Result<bool, FsError> {
    let csums = LogCsums::of(vol, items)?;
    let inodes: BTreeSet<u64> = items
        .iter()
        .filter(|(key, _)| key.item_type == format::INODE_ITEM_KEY)
        .map(|(key, _)| key.objectid)
        .collect();
    for (key, body) in items {
        if *key == csum_key(key.offset) {
            continue;
        }
        if !inodes.contains(&key.objectid) {
            return Ok(false);
        }
        match key.item_type {
            format::INODE_ITEM_KEY => {
                if body.len() < INODE_ITEM_SIZE
                    || format::le32(body, INODE_MODE)? & S_IFMT != S_IFREG
                    || format::le32(body, INODE_NLINK)? == 0
                    || le64(body, INODE_GENERATION)? == 0
                {
                    return Ok(false);
                }
            }
            format::XATTR_ITEM_KEY => {}
            format::INODE_EXTREF_KEY => {
                if btree::find_item(vol, fs_root, key).await?.as_deref() != Some(body.as_slice()) {
                    return Ok(false);
                }
            }
            format::INODE_REF_KEY => {
                if btree::find_item(vol, fs_root, key).await?.as_deref() == Some(body.as_slice()) {
                    continue;
                }
                let inode_key = BtrfsKey::new(key.objectid, format::INODE_ITEM_KEY, 0);
                if btree::find_item(vol, fs_root, &inode_key).await?.is_some() {
                    return Ok(false);
                }
                let parent = key.offset;
                let parent_key = BtrfsKey::new(parent, format::INODE_ITEM_KEY, 0);
                if btree::find_item(vol, fs_root, &parent_key).await?.is_none() {
                    return Ok(false);
                }
                for (index, name) in inode_ref_names(body)? {
                    let index_key = BtrfsKey::new(parent, format::DIR_INDEX_KEY, index);
                    if btree::find_item(vol, fs_root, &index_key).await?.is_some() {
                        return Ok(false);
                    }
                    let Ok(name_str) = core::str::from_utf8(name) else {
                        return Ok(false);
                    };
                    let bucket_key =
                        BtrfsKey::new(parent, format::DIR_ITEM_KEY, u64::from(name_hash(name)));
                    if let Some(bucket) = btree::find_item(vol, fs_root, &bucket_key).await? {
                        if let Ok(entry) = find_dir_item(&bucket, name_str) {
                            if entry.location.item_type != format::INODE_ITEM_KEY
                                || entry.ftype == format::FT_DIR
                            {
                                return Ok(false);
                            }
                        }
                    }
                }
            }
            format::EXTENT_DATA_KEY => {
                if let Some((bytenr, len)) = disk_extent(key, body)? {
                    if !extent_committed(vol, bytenr, len).await?
                        && (!is_data_extent(vol, bytenr, len)
                            || csums.of_extent(bytenr, len).is_err())
                    {
                        return Ok(false);
                    }
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// Stage one replay step into the open transaction. No space retry: a
/// retry commits, and replay is one transaction (a commit drops the log,
/// as `btrfs_commit_transaction` does), so running out of space fails the
/// replay, as it does in Linux.
async fn stage<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    edits: &[Edit],
    dropped: Vec<DataRefId>,
    added: Vec<DataRefId>,
    new_data: Vec<DataRef>,
) -> Result<(), FsError> {
    if edits.is_empty() {
        return Ok(());
    }
    let mut guard = batch_begin(vol).await?;
    let batch = guard.as_mut().ok_or(FsError::InvalidData)?;
    qgroup_begin_op(batch);
    qgroup_reserve_meta(vol, batch, vol.fs_tree_id(), edits.len()).await?;
    match batch_stage_refs(vol, batch, edits, dropped, added, new_data).await {
        // Logs of a subvolume and of its snapshot, un-sharing one block: not
        // for one transaction, and replay is one.
        Err(error) if error == super::TXN_CONFLICT => Err(FsError::Unsupported),
        other => other,
    }
}

/// `BTRFS_FT_*` of an inode mode (Linux `btrfs_inode_type`).
fn dir_type(mode: u32) -> u8 {
    match mode & S_IFMT {
        S_IFDIR => format::FT_DIR,
        0o020_000 => format::FT_CHRDEV,
        0o060_000 => format::FT_BLKDEV,
        0o010_000 => format::FT_FIFO,
        0o140_000 => format::FT_SOCK,
        0o120_000 => format::FT_SYMLINK,
        _ => format::FT_REG_FILE,
    }
}

/// Replay one logged inode item with the xattrs logged for it (Linux
/// `replay_one_buffer` at `LOG_WALK_REPLAY_INODES`: `replay_xattr_deletes`,
/// `overwrite_item`, and for a regular file the drop of every extent past
/// its size).
async fn replay_inode<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ino: u64,
    logged: &[u8],
    xattrs: &[(BtrfsKey, Vec<u8>)],
) -> Result<(), FsError> {
    if logged.len() < INODE_ITEM_SIZE {
        return Err(FsError::InvalidData);
    }
    let tree_id = vol.fs_tree_id();
    let gen = batch_gen(vol).await?;
    let (fs_root, _) = vol.fs_tree_root();
    let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
    let existing = btree::find_item(vol, fs_root, &key).await?;
    let mode = format::le32(logged, INODE_MODE)? & S_IFMT;
    let mut edits: Vec<Edit> = Vec::new();

    // The log is authoritative for the inode's xattrs: one the tree has
    // and the log does not was deleted before the fsync.
    for (xattr, _) in btree::collect_for(vol, fs_root, ino, format::XATTR_ITEM_KEY).await? {
        if !xattrs.iter().any(|(logged, _)| *logged == xattr) {
            edits.push(Edit::Delete(xattr));
        }
    }
    edits.extend(
        xattrs
            .iter()
            .map(|(key, body)| Edit::Upsert(*key, body.clone())),
    );

    let mut body = logged.to_vec();
    match &existing {
        Some(old) if old.len() >= INODE_ITEM_SIZE => {
            let old_mode = format::le32(old, INODE_MODE)? & S_IFMT;
            if le64(logged, INODE_GENERATION)? == 0 {
                // Logged only to say the inode exists: the tree's item
                // stays, but for a regular file's logged (non-zero) size.
                body = old.clone();
                let size = le64(logged, INODE_SIZE)?;
                if mode == S_IFREG && old_mode == S_IFREG && size != 0 {
                    body[INODE_SIZE..INODE_SIZE + 8].copy_from_slice(&size.to_le_bytes());
                }
            } else {
                // The replay of the extents brings `nbytes` to the logged
                // file from the tree's; a directory's size follows the
                // entries replay adds and removes.
                body[INODE_NBYTES..INODE_NBYTES + 8]
                    .copy_from_slice(&old[INODE_NBYTES..INODE_NBYTES + 8]);
                if mode == S_IFDIR && old_mode == S_IFDIR {
                    body[INODE_SIZE..INODE_SIZE + 8]
                        .copy_from_slice(&old[INODE_SIZE..INODE_SIZE + 8]);
                }
            }
        }
        Some(_) => return Err(FsError::InvalidData),
        None => {
            body[INODE_NBYTES..INODE_NBYTES + 8].fill(0);
            if mode == S_IFDIR {
                body[INODE_SIZE..INODE_SIZE + 8].fill(0);
            }
            if le64(&body, INODE_GENERATION)? == 0 {
                body[INODE_GENERATION..INODE_GENERATION + 8].copy_from_slice(&gen.to_le_bytes());
            }
        }
    }

    let mut dropped = Vec::new();
    let mut added = Vec::new();
    if mode == S_IFREG {
        // "extents past the new EOF": the logged file ends at its size.
        let from = align_up(le64(&body, INODE_SIZE)?, u64::from(vol.sectorsize()));
        let items = fileops::file_items_in(vol, fs_root, ino, from, u64::MAX).await?;
        for item in items.iter().filter(|item| item.kind == Kind::Inline) {
            if from != 0 {
                return Err(FsError::Unsupported);
            }
            edits.push(Edit::Delete(item.key));
        }
        let carved = fileops::carve(&items, from, u64::MAX, tree_id, ino, |item| {
            item.kind != Kind::Inline
        })?;
        edits.extend(carved.edits);
        dropped = carved.dropped;
        added = carved.added;
    }
    edits.push(Edit::Upsert(key, body));
    stage(vol, &edits, dropped, added, Vec::new()).await
}

/// Replay one logged file extent item (Linux `replay_one_extent`): drop
/// what the tree has in its range, insert it, and give its disk extent a
/// reference — the extent's first, with its checksums from the log, when
/// the extent was created by the transaction that was lost.
async fn replay_extent<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    key: BtrfsKey,
    body: &[u8],
    csums: &LogCsums,
    introduced: &mut BTreeSet<u64>,
) -> Result<(), FsError> {
    let ino = key.objectid;
    let tree_id = vol.fs_tree_id();
    let (fs_root, _) = vol.fs_tree_root();
    let item = FileItem::decode(key, body.to_vec())?;
    // `btrfs_iget_logging`: an extent of an inode the tree does not have
    // (and the log did not bring) is a broken log.
    let inode_key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
    if btree::find_item(vol, fs_root, &inode_key).await?.is_none() {
        return Err(FsError::InvalidData);
    }
    let end = match item.kind {
        Kind::Inline => align_up(item.end, u64::from(vol.sectorsize())),
        Kind::Hole | Kind::Disk { .. } => item.end,
    };
    let existing = fileops::file_items_in(vol, fs_root, ino, item.start, end).await?;
    // "we already have this extent": nothing to do.
    if item.kind != Kind::Inline
        && existing
            .iter()
            .any(|old| old.key == key && old.body == body)
    {
        return Ok(());
    }
    let mut edits: Vec<Edit> = Vec::new();
    for old in existing.iter().filter(|old| old.kind == Kind::Inline) {
        // `btrfs_drop_extents` removes an inline extent the range covers;
        // one it cuts cannot be replayed over.
        if item.start != 0 {
            return Err(FsError::Unsupported);
        }
        edits.push(Edit::Delete(old.key));
    }
    let carved = fileops::carve(&existing, item.start, end, tree_id, ino, |old| {
        old.kind != Kind::Inline
    })?;
    edits.extend(carved.edits);
    let mut added = carved.added;
    let mut new_data = Vec::new();
    match item.kind {
        Kind::Inline => edits.push(Edit::Upsert(key, body.to_vec())),
        // With NO_HOLES a hole is the absence of an item.
        Kind::Hole => {
            if !fileops::no_holes(vol) {
                edits.push(Edit::Upsert(key, body.to_vec()));
            }
        }
        Kind::Disk { .. } => {
            edits.push(Edit::Upsert(key, body.to_vec()));
            let id = item.ref_id(tree_id, ino)?;
            if introduced.contains(&id.bytenr) || extent_committed(vol, id.bytenr, id.len).await? {
                // `btrfs_inc_extent_ref`
                added.push(id);
            } else {
                // `btrfs_alloc_logged_file_extent`, and the checksums the
                // log carries for it.
                introduced.insert(id.bytenr);
                let csums = csums.of_extent(id.bytenr, id.len)?;
                new_data.push(DataRef { id, csums });
            }
        }
    }
    stage(vol, &edits, carved.dropped, added, new_data).await
}

/// Give inode `ino` the name `name` at `index` of directory `parent`
/// (Linux `add_inode_ref` for one name: `__add_inode_ref`'s conflict
/// handling, then `btrfs_add_link`).
async fn add_name<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ino: u64,
    parent: u64,
    index: u64,
    name: &[u8],
) -> Result<(), FsError> {
    let name_str = core::str::from_utf8(name).map_err(|_| FsError::Unsupported)?;
    let parent_key = BtrfsKey::new(parent, format::INODE_ITEM_KEY, 0);
    let bucket_key = BtrfsKey::new(parent, format::DIR_ITEM_KEY, u64::from(name_hash(name)));
    let index_key = BtrfsKey::new(parent, format::DIR_INDEX_KEY, index);
    let is_ours = |entry: &crate::dir::DirEntry| {
        entry.location.objectid == ino && entry.location.item_type == format::INODE_ITEM_KEY
    };
    let (fs_root, _) = vol.fs_tree_root();
    // The parent is gone — deleted, or unlinked under an orphan item by a
    // deletion replayed above: there is nowhere to add the name (not an
    // error in `add_inode_ref` either), and adding it under the orphan
    // would leave eviction an entry it must refuse.
    match btree::find_item(vol, fs_root, &parent_key).await? {
        None => return Ok(()),
        Some(parent) if format::le32(&parent, INODE_NLINK)? == 0 => return Ok(()),
        Some(_) => {}
    }
    // A conflicting name, or a conflicting index: another inode's entry
    // goes first (`drop_one_dir_item`).
    let mut conflicts: Vec<(String, u8)> = Vec::new();
    if let Some(bucket) = btree::find_item(vol, fs_root, &bucket_key).await? {
        if let Ok(entry) = find_dir_item(&bucket, name_str) {
            if !is_ours(&entry) {
                conflicts.push((entry.name.clone(), entry.ftype));
            }
        }
    }
    if let Some(at_index) = btree::find_item(vol, fs_root, &index_key).await? {
        for entry in decode_dir_items(&at_index)? {
            if (!is_ours(&entry) || entry.name != name_str)
                && !conflicts.iter().any(|(other, _)| *other == entry.name)
            {
                conflicts.push((entry.name.clone(), entry.ftype));
            }
        }
    }
    for (other, ftype) in conflicts {
        let gone = if ftype == format::FT_DIR {
            rmdir_dir(vol, parent, &other).await
        } else {
            unlink_file(vol, parent, &other).await
        };
        match gone {
            Ok(()) | Err(FsError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }

    let gen = batch_gen(vol).await?;
    let (fs_root, _) = vol.fs_tree_root();
    let inode_key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
    let inode = btree::find_item(vol, fs_root, &inode_key)
        .await?
        .ok_or(FsError::InvalidData)?;
    let entry_body = dir_item_body(ino, gen, dir_type(format::le32(&inode, INODE_MODE)?), name);
    let mut edits: Vec<Edit> = Vec::new();
    let bucket = btree::find_item(vol, fs_root, &bucket_key).await?;
    let in_bucket = bucket
        .as_deref()
        .is_some_and(|bucket| find_dir_item(bucket, name_str).is_ok());
    if !in_bucket {
        edits.push(Edit::Upsert(
            bucket_key,
            append_dir_item(bucket.as_deref(), name_str, &entry_body)?,
        ));
    }
    let at_index = btree::find_item(vol, fs_root, &index_key).await?;
    if at_index.is_none() {
        edits.push(Edit::Upsert(index_key, entry_body));
    }
    if !in_bucket || at_index.is_none() {
        // `btrfs_add_link`: the directory grows by the name, counted twice.
        let mut dir = btree::find_item(vol, fs_root, &parent_key)
            .await?
            .ok_or(FsError::InvalidData)?;
        let size = le64(&dir, INODE_SIZE)? + 2 * name.len() as u64;
        dir[INODE_TRANSID..INODE_TRANSID + 8].copy_from_slice(&gen.to_le_bytes());
        dir[INODE_SIZE..INODE_SIZE + 8].copy_from_slice(&size.to_le_bytes());
        edits.push(Edit::Upsert(parent_key, dir));
    }
    let ref_key = BtrfsKey::new(ino, format::INODE_REF_KEY, parent);
    let mut refs = btree::find_item(vol, fs_root, &ref_key)
        .await?
        .unwrap_or_default();
    if !inode_ref_names(&refs)?.iter().any(|(_, has)| *has == name) {
        refs.extend_from_slice(&inode_ref(index, name));
        edits.push(Edit::Upsert(ref_key, refs));
    }
    stage(vol, &edits, Vec::new(), Vec::new(), Vec::new()).await
}

/// Replay one logged `INODE_REF` item of an inode the log also holds
/// (Linux `add_inode_ref`): names the tree has for that parent and the log
/// does not are unlinked (`unlink_old_inode_refs`), names the log has and
/// the tree does not are added.
async fn replay_names<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    key: BtrfsKey,
    body: &[u8],
) -> Result<(), FsError> {
    let (fs_root, _) = vol.fs_tree_root();
    let in_tree = btree::find_item(vol, fs_root, &key).await?;
    if in_tree.as_deref() == Some(body) {
        return Ok(());
    }
    let wanted = inode_ref_names(body)?;
    if let Some(old) = &in_tree {
        for (_, name) in inode_ref_names(old)? {
            if wanted.iter().any(|(_, keep)| *keep == name) {
                continue;
            }
            let name = core::str::from_utf8(name).map_err(|_| FsError::Unsupported)?;
            match unlink_file(vol, key.offset, name).await {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
    }
    for (index, name) in wanted {
        add_name(vol, key.objectid, key.offset, index, name).await?;
    }
    Ok(())
}

/// The number of names in a `btrfs_inode_extref` item body (parent, index,
/// name length, name; repeated).
fn extref_count(body: &[u8]) -> Result<u32, FsError> {
    let mut names = 0u32;
    let mut pos = 0usize;
    while pos < body.len() {
        let len = usize::from(format::le16(body, pos + 16)?);
        pos = pos
            .checked_add(18 + len)
            .filter(|&end| end <= body.len())
            .ok_or(FsError::InvalidData)?;
        names += 1;
    }
    Ok(names)
}

/// Bring a replayed inode's link count to its names and a regular file's
/// `nbytes` to its extents (Linux `fixup_inode_link_counts`; `nbytes` is
/// kept as the extents are replayed there, `inode_add_bytes`).
async fn fixup_inode<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ino: u64,
) -> Result<(), FsError> {
    let (fs_root, _) = vol.fs_tree_root();
    let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
    let Some(mut inode) = btree::find_item(vol, fs_root, &key).await? else {
        return Ok(());
    };
    let before = inode.clone();
    let mode = format::le32(&inode, INODE_MODE)? & S_IFMT;
    if mode != S_IFDIR {
        // `count_inode_refs` and `count_inode_extrefs`.
        let mut names = 0u32;
        for (_, body) in btree::collect_for(vol, fs_root, ino, format::INODE_REF_KEY).await? {
            names += inode_ref_names(&body)?.len() as u32;
        }
        for (_, body) in btree::collect_for(vol, fs_root, ino, format::INODE_EXTREF_KEY).await? {
            names += extref_count(&body)?;
        }
        // An inode replay left without a name is an orphan, which the
        // unlink that took its last name has recorded.
        if names != 0 {
            inode[INODE_NLINK..INODE_NLINK + 4].copy_from_slice(&names.to_le_bytes());
        }
    }
    if mode == S_IFREG {
        let nbytes: u64 = fileops::file_items_in(vol, fs_root, ino, 0, u64::MAX)
            .await?
            .iter()
            .map(FileItem::nbytes)
            .sum();
        inode[INODE_NBYTES..INODE_NBYTES + 8].copy_from_slice(&nbytes.to_le_bytes());
    }
    if inode == before {
        return Ok(());
    }
    stage(
        vol,
        &[Edit::Upsert(key, inode)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .await
}

/// Merge one subvolume's log into the mounted subvolume's tree.
///
/// Directory items are replayed as before this module took the inode side
/// from Linux: modern `DIR_LOG_INDEX` authoritative ranges remove each
/// committed `DIR_INDEX` entry whose index/name is absent from the log,
/// using the normal unlink/rmdir COW paths so inode refs, link counts, data
/// extents, checksums and parent metadata stay consistent; logged
/// `DIR_INDEX` items are inserted with their hash-keyed `DIR_ITEM` twin.
/// Log-only range items are never copied into the FS tree.
async fn replay_log_items<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    log_items: Vec<(BtrfsKey, Vec<u8>)>,
    introduced: &mut BTreeSet<u64>,
) -> Result<(), FsError> {
    ensure_private_subvol(vol).await?;
    let csums = LogCsums::of(vol, &log_items)?;
    // Current Linux kernels log directory indexes only. Decode them once up
    // front both to validate the log before applying ranges and to make
    // same-index/name authority checks unambiguous.
    let mut logged_dir_indexes = Vec::new();
    for (key, body) in &log_items {
        if key.item_type != format::DIR_INDEX_KEY {
            continue;
        }
        let entries = decode_dir_items(body)?;
        if entries.len() != 1 {
            return Err(FsError::InvalidData);
        }
        logged_dir_indexes.push((key.objectid, key.offset, entries[0].name.clone()));
    }

    // Linux tree logs describe directory removals indirectly: each range says
    // the log is authoritative for DIR_INDEX offsets [start, end]. A committed
    // entry in that range which has no same-index/name entry in the log was
    // deleted before fsync and must be unlinked during recovery.
    let mut deletions = Vec::new();
    for (range_key, range_body) in &log_items {
        if range_key.item_type != format::DIR_LOG_INDEX_KEY {
            continue;
        }
        if range_body.len() != 8 {
            return Err(FsError::InvalidData);
        }
        let range_end = le64(range_body, 0)?;
        if range_end < range_key.offset {
            return Err(FsError::InvalidData);
        }
        let (fs_root, _) = vol.fs_tree_root();
        for (key, body) in
            btree::collect_for(vol, fs_root, range_key.objectid, format::DIR_INDEX_KEY).await?
        {
            if key.offset < range_key.offset || key.offset > range_end {
                continue;
            }
            let entries = decode_dir_items(&body)?;
            if entries.len() != 1 {
                return Err(FsError::InvalidData); // DIR_INDEX offsets are unique
            }
            let entry = &entries[0];
            let present = logged_dir_indexes.iter().any(|(dir, index, name)| {
                *dir == key.objectid && *index == key.offset && *name == entry.name
            });
            if !present
                && !deletions
                    .iter()
                    .any(|(dir, index, _, _)| *dir == key.objectid && *index == key.offset)
            {
                deletions.push((key.objectid, key.offset, entry.name.clone(), entry.ftype));
            }
        }
    }
    deletions.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    for (parent, _index, name, ftype) in deletions {
        let result = if ftype == format::FT_DIR {
            rmdir_dir(vol, parent, &name).await
        } else {
            unlink_file(vol, parent, &name).await
        };
        match result {
            Ok(()) | Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }

    // `LOG_WALK_REPLAY_INODES`: every logged inode item, with its xattrs.
    // An inode logged with no link is ignored, with everything logged for
    // it (`wc->ignore_cur_inode`).
    let mut inodes: BTreeSet<u64> = BTreeSet::new();
    let mut ignored: BTreeSet<u64> = BTreeSet::new();
    for (key, body) in &log_items {
        if key.item_type != format::INODE_ITEM_KEY {
            continue;
        }
        if body.len() >= INODE_ITEM_SIZE && format::le32(body, INODE_NLINK)? == 0 {
            ignored.insert(key.objectid);
            continue;
        }
        let xattrs: Vec<(BtrfsKey, Vec<u8>)> = log_items
            .iter()
            .filter(|(xattr, _)| {
                xattr.objectid == key.objectid && xattr.item_type == format::XATTR_ITEM_KEY
            })
            .cloned()
            .collect();
        replay_inode(vol, key.objectid, body, &xattrs).await?;
        inodes.insert(key.objectid);
    }

    // `LOG_WALK_REPLAY_ALL`: names and file extents, in key order. The
    // `introduced` set lives across every log of the replay: an extent
    // shared across subvolumes (a snapshot's file) and named by two logs
    // is recorded as new data once, with a refcount, not allocated twice.
    for (key, body) in &log_items {
        if ignored.contains(&key.objectid) {
            continue;
        }
        match key.item_type {
            format::EXTENT_DATA_KEY => {
                replay_extent(vol, *key, body, &csums, introduced).await?;
            }
            format::INODE_REF_KEY if inodes.contains(&key.objectid) => {
                replay_names(vol, *key, body).await?;
            }
            format::INODE_EXTREF_KEY if inodes.contains(&key.objectid) => {
                // Extended references are replayed only where they are
                // what the tree already has.
                let (fs_root, _) = vol.fs_tree_root();
                if btree::find_item(vol, fs_root, key).await?.as_deref() != Some(body.as_slice()) {
                    return Err(FsError::Unsupported);
                }
            }
            _ => {}
        }
    }

    // Merge the remaining logged items. Range markers are log-only
    // metadata and must never appear in the committed FS tree; checksums
    // went to the csum tree with their extents; a logged inode's items were
    // replayed above.
    let mut edits = Vec::new();
    for (key, body) in log_items {
        if ignored.contains(&key.objectid) || key == csum_key(key.offset) {
            continue;
        }
        match key.item_type {
            format::DIR_LOG_ITEM_KEY
            | format::DIR_LOG_INDEX_KEY
            | format::INODE_ITEM_KEY
            | format::EXTENT_DATA_KEY => continue,
            format::XATTR_ITEM_KEY | format::INODE_REF_KEY | format::INODE_EXTREF_KEY
                if inodes.contains(&key.objectid) =>
            {
                continue
            }
            _ => {}
        }
        edits.push(Edit::Upsert(key, body.clone()));
        if key.item_type != format::DIR_INDEX_KEY {
            continue;
        }

        // Linux no longer logs the hash-keyed DIR_ITEM twin. Reconstruct it
        // from the logged DIR_INDEX body so lookup and readdir remain coherent.
        // Merge at record granularity because multiple logged/existing names can
        // share the same CRC32C hash bucket.
        let entries = decode_dir_items(&body)?;
        if entries.len() != 1 {
            return Err(FsError::InvalidData);
        }
        let entry = &entries[0];
        let dir_item_key = BtrfsKey::new(
            key.objectid,
            format::DIR_ITEM_KEY,
            u64::from(name_hash(entry.name.as_bytes())),
        );
        let (fs_root, _) = vol.fs_tree_root();
        let pending = edits.iter().rposition(|edit| edit.key() == &dir_item_key);
        let mut bucket = match pending.map(|slot| match &edits[slot] {
            Edit::Upsert(_, pending_body) => pending_body.clone(),
            Edit::Delete(_) => Vec::new(),
        }) {
            Some(body) => body,
            None => btree::find_item(vol, fs_root, &dir_item_key)
                .await?
                .unwrap_or_default(),
        };
        if find_dir_item(&bucket, &entry.name).is_ok() {
            bucket = remove_dir_item(&bucket, &entry.name)?;
        }
        bucket = append_dir_item(Some(&bucket), &entry.name, &body)?;
        let edit = Edit::Upsert(dir_item_key, bucket);
        if let Some(slot) = pending {
            edits[slot] = edit;
        } else {
            edits.push(edit);
        }
    }
    if !edits.is_empty() {
        commit_fs_edits(vol, &edits, Vec::new(), Vec::new()).await?;
    }

    // `fixup_inode_link_counts`.
    for ino in inodes {
        fixup_inode(vol, ino).await?;
    }
    Ok(())
}

/// If the superblock names an unreplayed tree-log, merge it into the
/// subvolume trees and commit — btrfs crash recovery, run once at mount.
/// Returns whether a log was replayed.
///
/// One transaction, as in Linux (`btrfs_recover_log_trees`): the replay's
/// steps are staged with commits held, and the commit at the end writes the
/// first superblock without the log pointer. Until then the log's own
/// blocks and the data extents it names — free space, as far as the
/// committed trees know — are withheld from every allocator, so a commit
/// that could not be held (the filesystem ran out of metadata space) keeps
/// a log that can be replayed again, the pointer still set.
pub async fn replay_log<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> Result<bool, FsError> {
    let sb = vol.superblock();
    if sb.log_root == 0 {
        return Ok(false);
    }
    let (logs, blocks) = read_logs(vol, sb.log_root).await?;
    if logs.is_empty() {
        return Err(FsError::InvalidData);
    }
    let nodesize = vol.nodesize() as u64;
    let mut holds = Vec::new();
    for &addr in &blocks {
        holds.push(vol.hold_inflight_data(addr, nodesize));
    }
    for log in &logs {
        for (key, body) in &log.items {
            if key.item_type != format::EXTENT_DATA_KEY {
                continue;
            }
            if let Some((bytenr, len)) = disk_extent(key, body)? {
                if !extent_committed(vol, bytenr, len).await? {
                    holds.push(vol.hold_inflight_data(bytenr, len));
                }
            }
        }
    }

    let replayed = async {
        let _one_transaction = vol.hold_commits();
        let original_root = vol.fs_tree_id();
        // One set for the whole replay, so an extent shared across
        // subvolumes is introduced once (see `replay_log_items`).
        let mut introduced: BTreeSet<u64> = BTreeSet::new();
        for log in logs {
            if log.root_id != vol.fs_tree_id() {
                vol.switch_to_subvol(&crate::volume::Subvol::Id(log.root_id))
                    .await?;
            }
            if !vol.supports_writes() {
                return Err(FsError::Unsupported);
            }
            replay_log_items(vol, log.items, &mut introduced).await?;
        }
        if original_root != vol.fs_tree_id() {
            vol.switch_to_subvol(&crate::volume::Subvol::Id(original_root))
                .await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = replayed {
        // Part of the log is staged and the rest is not: nothing of it may
        // be committed (Linux aborts the transaction and fails the mount;
        // the log stays for the next one).
        vol.abort_transaction();
        return Err(error);
    }

    // The replay is whole in the open transaction. From here a commit
    // drops the log pointer (`read_raw_superblock`), and the one below is
    // that commit: the replayed state and the cleared pointer reach the
    // device in one superblock.
    let before = vol.superblock().generation;
    vol.clear_log_root();
    vol.sync_to_disk().await?;
    if vol.superblock().generation == before {
        // Nothing was left to commit (an empty log, or a commit that could
        // not be held took the last step with it): the pointer is cleared
        // on its own.
        let raw = vol.read_raw_superblock().await?;
        vol.flush().await?;
        vol.write_superblock(&raw).await?;
    }
    drop(holds);
    Ok(true)
}
