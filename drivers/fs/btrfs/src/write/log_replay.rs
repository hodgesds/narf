// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2008 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/tree-log.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/tree-log.c
// Modified for NARF, 2026-12-09. The replay of a logged inode item
// (overwrite_item, replay_xattr_deletes, the truncation in
// replay_one_buffer) and of a file extent (replay_one_extent) are adapted from
// that file.
// Modified for NARF, 2026-12-25. The stages of the replay
// (btrfs_recover_log_trees) and the replay of names (replay_dir_deletes,
// check_item_in_log, drop_one_dir_item, replay_one_name, add_inode_ref,
// unlink_old_inode_refs, fixup_inode_link_counts) follow that file from memory
// of it, not from a copy.
// Reading a log whole before anything is staged, staging each step through
// the batch's ordinary operations, keeping the inodes whose names need a
// count in memory (Linux: items of BTRFS_TREE_LOG_FIXUP_OBJECTID), and
// holding the log's blocks and extents out of the allocators meanwhile, are
// NARF's own.

//! Tree-log replay: the mount-time half of [`super::tree_log`].
//!
//! A superblock with `log_root` set names a log root tree: one log tree per
//! subvolume, each holding the items `fsync`s made durable after the
//! superblock's commit. Replay merges them into the subvolume trees and
//! commits; the commit's superblock no longer names the log.
//!
//! The stages are Linux's (`btrfs_recover_log_trees`), each run over every
//! log before the next begins, the highest subvolume first:
//!
//! 1. the log's blocks and the data extents it names are pinned;
//! 2. `LOG_WALK_REPLAY_INODES`: every logged inode item, with the xattrs and
//!    directory entries that the log says are gone;
//! 3. `LOG_WALK_REPLAY_DIR_INDEX`: the logged directory entries;
//! 4. `LOG_WALK_REPLAY_ALL`: names (`INODE_REF`, `INODE_EXTREF`) and file
//!    extents, then the link counts of every inode a name came or went of.
//!
//! Each step is staged as an ordinary operation of one transaction, which
//! commits once at the end.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::fileops::{self, FileItem, Kind};
use super::log_names::{self as names, Linked, NameRef};
use super::tree_log::{
    csum_key, INODE_GENERATION, INODE_ITEM_SIZE, INODE_MODE, INODE_NBYTES, INODE_NLINK, INODE_SIZE,
    S_IFDIR, S_IFMT, S_IFREG,
};
use super::{
    align_up, batch_begin, batch_gen, batch_stage_refs, ensure_private_subvol, qgroup_begin_op,
    DataRef, DataRefId, Edit,
};
use crate::btree;
use crate::format::{self, le32, le64, BtrfsKey};
use crate::out_of_line::boxed;
use crate::roots;
use crate::volume::BtrfsVolume;
use narf_lib::tcb_arena::TcbArc;

type Items = Vec<(BtrfsKey, Vec<u8>)>;

/// One subvolume's log as the device has it, read whole.
struct SubvolLog {
    root_id: u64,
    items: Items,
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

    /// The checksums the log has for `[start, end)`, sector by sector
    /// (`btrfs_lookup_csums_list`). The work is bounded by the checksums the
    /// log holds, not by the length of the range.
    fn sectors(&self, start: u64, end: u64) -> BTreeMap<u64, Vec<u8>> {
        let mut out = BTreeMap::new();
        if start >= end {
            return out;
        }
        let before = self.items.range(..start).next_back();
        for (&first, body) in before.into_iter().chain(self.items.range(start..end)) {
            let mut at = first;
            for sum in body.chunks_exact(self.csum_size) {
                if (start..end).contains(&at) {
                    out.insert(at, sum.to_vec());
                }
                at = at.saturating_add(self.sectorsize);
            }
        }
        out
    }
}

/// Check the root block of a log tree: its level, and its generation where
/// that is recorded, have to be what names it says (`btrfs_read_tree_root`).
async fn check_log_root<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root: u64,
    level: u8,
    generation: Option<u64>,
) -> Result<(), FsError> {
    let node = vol.read_node_shared(root).await?;
    if btree::level(&node)? != level
        || le64(&node, super::HDR_OWNER)? != format::TREE_LOG_OBJECTID
        || generation.is_some_and(|want| le64(&node, super::HDR_GENERATION) != Ok(want))
    {
        return Err(FsError::InvalidData);
    }
    Ok(())
}

/// Every log tree the log root tree of the superblock names, and the address
/// of every block of the log.
async fn read_logs<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Result<(Vec<SubvolLog>, BTreeSet<u64>), FsError> {
    let sb = vol.superblock();
    let mut blocks = BTreeSet::new();
    check_log_root(vol, sb.log_root, sb.log_root_level, None).await?;
    tree_blocks(vol, sb.log_root, &mut blocks).await?;
    let start = BtrfsKey::new(format::TREE_LOG_OBJECTID, format::ROOT_ITEM_KEY, 0);
    let mut cursor = btree::Cursor::seek(vol, sb.log_root, &start).await?;
    let mut logs = Vec::new();
    while let Some((key, root_item)) = cursor.current()? {
        if key.objectid != format::TREE_LOG_OBJECTID || key.item_type != format::ROOT_ITEM_KEY {
            break;
        }
        // A log belongs to a subvolume.
        if root_item.len() < 239 || !crate::tree_checker::is_fstree(key.offset) {
            return Err(FsError::InvalidData);
        }
        let root = le64(root_item, 176)?;
        check_log_root(vol, root, root_item[238], Some(le64(root_item, 160)?)).await?;
        tree_blocks(vol, root, &mut blocks).await?;
        let mut items = Vec::new();
        let mut log_cursor = btree::Cursor::seek(vol, root, &BtrfsKey::new(0, 0, 0)).await?;
        while let Some((item_key, body)) = log_cursor.current()? {
            let mut copy = Vec::new();
            copy.try_reserve_exact(body.len())
                .and_then(|()| items.try_reserve(1))
                .map_err(|_| FsError::OutOfMemory)?;
            copy.extend_from_slice(body);
            items.push((item_key, copy));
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

/// Whether the log the superblock names can be read whole, every item of it
/// is one a log may have ([`crate::tree_checker`], on every block read) and
/// every data extent it names can be one. The read-write gate asks before it
/// lets a filesystem with a pending log be written
/// (`BtrfsVolume::apply_rw_gate`): nothing is staged for a log that is
/// broken, the mount fails with what the read failed with, and the log stays
/// in place.
pub(crate) async fn replayable<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Result<(), FsError> {
    let (logs, _) = match boxed!(read_logs(vol)).await {
        // Not the device the mount named, but a block of the log.
        Err(FsError::NotFound) => return Err(FsError::InvalidData),
        read => read?,
    };
    for log in &logs {
        for (key, body) in &log.items {
            if key.item_type != format::EXTENT_DATA_KEY {
                continue;
            }
            if let Some((bytenr, len)) = disk_extent(key, body)? {
                if !is_data_extent(vol, bytenr, len) {
                    return Err(FsError::InvalidData);
                }
            }
        }
        LogCsums::of(vol, &log.items)?;
    }
    Ok(())
}

/// The data side of a replay step.
#[derive(Default)]
struct DataSide {
    dropped: Vec<DataRefId>,
    added: Vec<DataRefId>,
    new_data: Vec<DataRef>,
    csums: BTreeMap<u64, Vec<u8>>,
}

/// Stage one replay step into the open transaction. No space retry: a
/// retry commits, and replay is one transaction (a commit drops the log,
/// as `btrfs_commit_transaction` does), so running out of space fails the
/// replay, as it does in Linux. Only that does: Linux starts the replay's
/// transaction with nothing reserved, so neither the bound on what the commit
/// may need nor a quota refuses a step, and the commit counts what the
/// subvolume has then.
pub(super) async fn stage<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    edits: &[Edit],
) -> Result<(), FsError> {
    stage_data(vol, edits, DataSide::default()).await
}

async fn stage_data<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    edits: &[Edit],
    data: DataSide,
) -> Result<(), FsError> {
    if edits.is_empty() {
        return Ok(());
    }
    let mut guard = batch_begin(vol).await?;
    let batch = guard.as_mut().ok_or(FsError::InvalidData)?;
    qgroup_begin_op(batch);
    batch.replays_log = true;
    let DataSide {
        dropped,
        added,
        new_data,
        csums,
    } = data;
    alloc::boxed::Box::pin(batch_stage_refs(
        vol, batch, edits, dropped, added, new_data,
    ))
    .await?;
    batch.new_csums.extend(csums);
    Ok(())
}

/// `BTRFS_FT_*` of an inode mode (Linux `btrfs_inode_type`).
pub(super) fn dir_type(mode: u32) -> u8 {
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
    let mode = le32(logged, INODE_MODE)? & S_IFMT;
    let mut edits: Vec<Edit> = Vec::new();

    // The log is authoritative for the inode's xattrs: one the tree has
    // and the log does not was deleted before the fsync.
    for (xattr, _) in btree::collect_for(vol, fs_root, ino, format::XATTR_ITEM_KEY).await? {
        if xattrs
            .binary_search_by(|(logged, _)| logged.cmp(&xattr))
            .is_err()
        {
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
            let old_mode = le32(old, INODE_MODE)? & S_IFMT;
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

    let mut data = DataSide::default();
    if mode == S_IFREG {
        // "extents past the new EOF": the logged file ends at its size.
        let from = align_up(le64(&body, INODE_SIZE)?, u64::from(vol.sectorsize()));
        let items = fileops::file_items_in(vol, fs_root, ino, from, u64::MAX).await?;
        for item in items.iter().filter(|item| item.kind == Kind::Inline) {
            // An inline extent is in the first sector.
            if from != 0 {
                return Err(FsError::InvalidData);
            }
            edits.push(Edit::Delete(item.key));
        }
        let carved = fileops::carve(&items, from, u64::MAX, tree_id, ino, |item| {
            item.kind != Kind::Inline
        })?;
        edits.extend(carved.edits);
        data.dropped = carved.dropped;
        data.added = carved.added;
    }
    edits.push(Edit::Upsert(key, body));
    stage_data(vol, &edits, data).await
}

/// Replay one logged file extent item (Linux `replay_one_extent`): drop
/// what the tree has in its range, insert it, and give its disk extent a
/// reference — the extent's first when it was created by the transaction
/// that was lost — and the checksums the log has for it.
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
    let mut data = DataSide {
        dropped: carved.dropped,
        added: carved.added,
        ..Default::default()
    };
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
                data.added.push(id);
            } else {
                // `btrfs_alloc_logged_file_extent`
                introduced.insert(id.bytenr);
                data.new_data.push(DataRef {
                    id,
                    csums: Vec::new(),
                });
            }
            // The checksums the log has: of the whole extent if it is
            // compressed, of the part the file has if not. They replace what
            // the checksum tree has there: an extent that was preallocated
            // and committed before gets its first ones here.
            let (from, to) = if body[fileops::FE_COMPRESSION] != 0 {
                (id.bytenr, id.bytenr.saturating_add(id.len))
            } else {
                let from = id
                    .bytenr
                    .checked_add(le64(body, fileops::FE_OFFSET)?)
                    .ok_or(FsError::InvalidData)?;
                (from, from.saturating_add(item.end - item.start))
            };
            data.csums = csums.sectors(from, to);
        }
    }
    stage_data(vol, &edits, data).await
}

/// One subvolume's log as it is replayed: its items in key order, and a view
/// of the subvolume.
struct Log<B: BlockDevice + 'static> {
    view: TcbArc<BtrfsVolume<B>>,
    items: Items,
    csums: LogCsums,
    /// Inodes logged without a link, a file of `O_TMPFILE` that never got a
    /// name: nothing logged for them is replayed (`wc->ignore_cur_inode`).
    ignored: BTreeSet<u64>,
}

/// The inodes of one subvolume whose names have to be counted
/// (`link_to_fixup_dir`).
type Fixup = BTreeSet<u64>;

impl<B: BlockDevice + 'static> Log<B> {
    fn new(view: TcbArc<BtrfsVolume<B>>, items: Items) -> Result<Self, FsError> {
        let csums = LogCsums::of(&view, &items)?;
        let mut ignored = BTreeSet::new();
        for (key, body) in &items {
            if key.item_type == format::INODE_ITEM_KEY && le32(body, INODE_NLINK)? == 0 {
                ignored.insert(key.objectid);
            }
        }
        Ok(Log {
            view,
            items,
            csums,
            ignored,
        })
    }

    fn find(&self, key: &BtrfsKey) -> Option<&[u8]> {
        let at = self.items.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        self.items.get(at).map(|(_, body)| body.as_slice())
    }

    /// The items of one type of one object.
    fn of(&self, objectid: u64, item_type: u8) -> &[(BtrfsKey, Vec<u8>)] {
        let kind = (objectid, item_type);
        let from = self
            .items
            .partition_point(|(key, _)| (key.objectid, key.item_type) < kind);
        let to = self
            .items
            .partition_point(|(key, _)| (key.objectid, key.item_type) <= kind);
        &self.items[from..to]
    }

    /// The items of the inodes that are replayed.
    fn replayed(&self) -> impl Iterator<Item = &(BtrfsKey, Vec<u8>)> {
        self.items
            .iter()
            .filter(|(key, _)| !self.ignored.contains(&key.objectid))
    }

    /// Whether the log's item `key` of references names `name` in directory
    /// `parent` (`backref_in_log`).
    fn has_name_in(&self, key: &BtrfsKey, parent: u64, name: &[u8]) -> Result<bool, FsError> {
        let Some(body) = self.find(key) else {
            return Ok(false);
        };
        Ok(names::names_of(key, body)?
            .iter()
            .any(|one| one.parent == parent && one.name == name))
    }

    /// Whether the log has a reference from inode `ino` to its name `name` in
    /// directory `parent`, of either kind.
    fn has_name(&self, ino: u64, parent: u64, name: &[u8]) -> Result<bool, FsError> {
        let [plain, extended] = names::ref_keys(ino, parent, name);
        Ok(self.has_name_in(&plain, parent, name)? || self.has_name_in(&extended, parent, name)?)
    }

    /// Remove an entry of directory `dir` (`drop_one_dir_item`): the inode it
    /// names has to be there, and may be left without a name.
    async fn drop_entry(
        &self,
        dir: u64,
        location: BtrfsKey,
        name: &[u8],
        index: Option<u64>,
        fixup: &mut Fixup,
    ) -> Result<(), FsError> {
        let ino = location.objectid;
        // A subvolume is deleted by a commit, never by a log.
        if location.item_type != format::INODE_ITEM_KEY
            || names::inode(&self.view, ino).await?.is_none()
        {
            return Err(FsError::InvalidData);
        }
        fixup.insert(ino);
        names::unlink(&self.view, dir, ino, name, index).await
    }

    /// Remove the entries of directory `dir` in the range of indexes
    /// `[from, to]` that the log does not have, or all of them if `all`.
    async fn delete_range(
        &self,
        dir: u64,
        (from, to): (u64, u64),
        all: bool,
        fixup: &mut Fixup,
    ) -> Result<(), FsError> {
        let mut doomed = Vec::new();
        {
            let (fs_root, _) = self.view.fs_tree_root();
            let start = names::dir_index_key(dir, from);
            let mut cursor = btree::Cursor::seek(&self.view, fs_root, &start).await?;
            while let Some((key, body)) = cursor.current()? {
                if key.objectid != dir || key.item_type != format::DIR_INDEX_KEY || key.offset > to
                {
                    break;
                }
                let entry = names::index_entry(body)?;
                let kept = match self.find(&key).filter(|_| !all) {
                    Some(logged) => names::index_entry(logged)?.name == entry.name,
                    None => false,
                };
                if !kept {
                    doomed.push((key.offset, entry.location, entry.name.to_vec()));
                }
                cursor.advance().await?;
            }
        }
        for (index, location, name) in doomed {
            boxed!(self.drop_entry(dir, location, &name, Some(index), fixup)).await?;
        }
        Ok(())
    }

    /// `replay_dir_deletes`: in every range of indexes the log vouches for
    /// (`DIR_LOG_INDEX`), an entry it does not have is gone.
    async fn replay_dir_deletes(&self, dir: u64, fixup: &mut Fixup) -> Result<(), FsError> {
        // The directory may be new: its inode is replayed after this.
        if names::inode(&self.view, dir).await?.is_none() {
            return Ok(());
        }
        for (key, body) in self.of(dir, format::DIR_LOG_INDEX_KEY) {
            let end = le64(body, 0)?;
            if body.len() != 8 || end < key.offset {
                return Err(FsError::InvalidData);
            }
            boxed!(self.delete_range(dir, (key.offset, end), false, fixup)).await?;
        }
        Ok(())
    }

    /// `LOG_WALK_REPLAY_INODES`.
    async fn replay_inodes(&self, fixup: &mut Fixup) -> Result<(), FsError> {
        for (key, body) in self
            .replayed()
            .filter(|(key, _)| key.item_type == format::INODE_ITEM_KEY)
        {
            let ino = key.objectid;
            if le32(body, INODE_MODE)? & S_IFMT == S_IFDIR {
                boxed!(self.replay_dir_deletes(ino, fixup)).await?;
            }
            let xattrs = self.of(ino, format::XATTR_ITEM_KEY);
            boxed!(replay_inode(&self.view, ino, body, xattrs)).await?;
            fixup.insert(ino);
        }
        Ok(())
    }

    /// `LOG_WALK_REPLAY_DIR_INDEX`: every logged directory entry.
    /// `DIR_ITEM`s, which old kernels logged as well, say nothing more.
    async fn replay_dir_index(&self, fixup: &mut Fixup) -> Result<(), FsError> {
        for (key, body) in self
            .replayed()
            .filter(|(key, _)| key.item_type == format::DIR_INDEX_KEY)
        {
            boxed!(self.replay_entry(key.objectid, key.offset, body, fixup)).await?;
        }
        Ok(())
    }

    /// `replay_one_name`.
    async fn replay_entry(
        &self,
        dir: u64,
        index: u64,
        body: &[u8],
        fixup: &mut Fixup,
    ) -> Result<(), FsError> {
        let vol = &*self.view;
        let entry = names::index_entry(body)?;
        if names::inode(vol, dir).await?.is_none() {
            return Err(FsError::InvalidData);
        }
        // An entry for a subvolume is there already, or never will be:
        // making one commits.
        if !names::is_inode(&entry) {
            return Ok(());
        }
        let child = entry.location.objectid;
        // An entry in the way goes only if the inode of the logged one is
        // there to take its place.
        let exists = names::inode(vol, child).await?.is_some();
        let same = (entry.location, entry.ftype);
        let by_name = names::lookup(vol, dir, entry.name).await?;
        if let Some((location, _)) = by_name.filter(|found| exists && *found != same) {
            self.drop_entry(dir, location, entry.name, None, fixup)
                .await?;
        }
        let mut by_index = None;
        if let Some(found) = names::item(vol, &names::dir_index_key(dir, index)).await? {
            let found = names::index_entry(&found)?;
            if found.name == entry.name {
                by_index = Some((found.location, found.ftype));
                if exists && by_index != Some(same) {
                    self.drop_entry(dir, found.location, found.name, Some(index), fixup)
                        .await?;
                }
            }
        }
        if by_name == Some(same) && by_index == Some(same) {
            return Ok(());
        }
        // The name comes with the inode's reference to it, in the next stage.
        if self.has_name(child, dir, entry.name)? {
            return Ok(());
        }
        let at = NameRef {
            parent: dir,
            index,
            name: entry.name,
        };
        if names::link(vol, at, child, true).await? == Linked::Added {
            fixup.insert(child);
        }
        Ok(())
    }

    /// Unlink the names in the subvolume's item `key` of references that the
    /// log's item of that key does not have (`unlink_old_inode_refs`), all of
    /// them or those in directory `only`. A name the log has in the other kind
    /// of item goes too: that item brings it back, at its own index.
    async fn unlink_absent(
        &self,
        key: &BtrfsKey,
        only: Option<u64>,
        fixup: &mut Fixup,
    ) -> Result<(), FsError> {
        let ino = key.objectid;
        let Some(body) = names::item(&self.view, key).await? else {
            return Ok(());
        };
        for old in names::names_of(key, &body)? {
            if old.parent == ino
                || only.is_some_and(|parent| parent != old.parent)
                || self.has_name_in(key, old.parent, old.name)?
            {
                continue;
            }
            fixup.insert(ino);
            names::unlink(&self.view, old.parent, ino, old.name, Some(old.index)).await?;
        }
        Ok(())
    }

    /// Replay one logged item of references (`add_inode_ref`): every name in
    /// it whose directory exists is given to the inode, and the inode loses
    /// the names there that the log does not have.
    async fn replay_refs(
        &self,
        key: &BtrfsKey,
        body: &[u8],
        fixup: &mut Fixup,
    ) -> Result<(), FsError> {
        let vol = &*self.view;
        let ino = key.objectid;
        if names::inode(vol, ino).await?.is_none() {
            return Err(FsError::InvalidData);
        }
        let mut kept = Vec::new();
        for at in names::names_of(key, body)? {
            // The reference of the subvolume's root to itself.
            if at.parent == ino {
                return Ok(());
            }
            // Not every parent is logged. One that is not there has no names:
            // the link count goes by those that are.
            let Some(dir) = names::inode(vol, at.parent).await? else {
                continue;
            };
            if le32(&dir, INODE_MODE)? & S_IFMT != S_IFDIR {
                return Err(FsError::InvalidData);
            }
            // A directory without a name of its own keeps no entries.
            if le32(&dir, INODE_NLINK)? == 0 {
                fixup.insert(at.parent);
            }
            kept.push(at);
            boxed!(self.replay_ref(ino, at, fixup)).await?;
        }
        self.unlink_absent(key, None, fixup).await?;
        let body = names::refs_body(key.item_type, &kept);
        if kept.is_empty() || names::item(vol, key).await?.as_deref() == Some(body.as_slice()) {
            return Ok(());
        }
        stage(vol, &[Edit::Upsert(*key, body)]).await
    }

    /// `__add_inode_ref` and `btrfs_add_link` for one name.
    async fn replay_ref(
        &self,
        ino: u64,
        at: NameRef<'_>,
        fixup: &mut Fixup,
    ) -> Result<(), FsError> {
        let vol = &*self.view;
        let is_ours = |location: BtrfsKey| {
            location.objectid == ino && location.item_type == format::INODE_ITEM_KEY
        };
        let index_key = names::dir_index_key(at.parent, at.index);
        let by_name = names::lookup(vol, at.parent, at.name).await?;
        if by_name.is_some_and(|(location, _)| is_ours(location)) {
            if let Some(found) = names::item(vol, &index_key).await? {
                let found = names::index_entry(&found)?;
                if is_ours(found.location) && found.name == at.name {
                    return Ok(());
                }
            }
        }
        // Names of the inode in this directory that the log does not have.
        for key in names::ref_keys(ino, at.parent, at.name) {
            self.unlink_absent(&key, Some(at.parent), fixup).await?;
        }
        // An entry at the same index, and one with the same name.
        if let Some(found) = names::item(vol, &index_key).await? {
            let found = names::index_entry(&found)?;
            self.drop_entry(at.parent, found.location, found.name, Some(at.index), fixup)
                .await?;
        }
        if let Some((location, _)) = names::lookup(vol, at.parent, at.name).await? {
            self.drop_entry(at.parent, location, at.name, None, fixup)
                .await?;
        }
        fixup.insert(ino);
        match names::link(vol, at, ino, false).await? {
            Linked::Added => Ok(()),
            Linked::Exists | Linked::NoInode => Err(FsError::InvalidData),
        }
    }

    /// `LOG_WALK_REPLAY_ALL`: names and file extents, in key order.
    /// `introduced` lives across every log of the replay: an extent that two
    /// logs name is recorded as new data once, with a count, not twice.
    async fn replay_all(
        &self,
        introduced: &mut BTreeSet<u64>,
        fixup: &mut Fixup,
    ) -> Result<(), FsError> {
        for (key, body) in self.replayed() {
            match key.item_type {
                format::INODE_REF_KEY | format::INODE_EXTREF_KEY => {
                    boxed!(self.replay_refs(key, body, fixup)).await?;
                }
                format::EXTENT_DATA_KEY => {
                    boxed!(replay_extent(
                        &self.view,
                        *key,
                        body,
                        &self.csums,
                        introduced
                    ))
                    .await?;
                    fixup.insert(key.objectid);
                }
                // Replayed with the inode, which is logged with them.
                format::XATTR_ITEM_KEY => {
                    let inode = BtrfsKey::new(key.objectid, format::INODE_ITEM_KEY, 0);
                    self.find(&inode).ok_or(FsError::InvalidData)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// `fixup_inode_link_counts`: every inode a name came or went of gets the
    /// count of its names. One left without is an orphan, for the mount to
    /// evict, and the entries of a directory left without go too, which can
    /// leave more inodes without: each of them is taken up in turn.
    ///
    /// A directory that moved out of one that is deleted has two names until
    /// the entries of that one go. Every step is checked as it is staged, and
    /// no directory may have two links, so it waits for that.
    async fn fixup(&self, mut fixup: Fixup) -> Result<(), FsError> {
        let mut waiting = Fixup::new();
        while let Some(ino) = fixup.pop_last() {
            if boxed!(self.fixup_inode(ino, &mut fixup)).await? {
                waiting.remove(&ino);
            } else {
                waiting.insert(ino);
            }
        }
        if waiting.is_empty() {
            Ok(())
        } else {
            Err(FsError::InvalidData)
        }
    }

    /// Whether inode `ino` has its count now: not a directory that has more
    /// than one name. It is in `fixup` again once one of them goes.
    async fn fixup_inode(&self, ino: u64, fixup: &mut Fixup) -> Result<bool, FsError> {
        let vol = &*self.view;
        let mut inode = names::inode(vol, ino).await?.ok_or(FsError::InvalidData)?;
        let before = inode.clone();
        let (fs_root, _) = vol.fs_tree_root();
        let mode = le32(&inode, INODE_MODE)? & S_IFMT;
        // `count_inode_refs` and `count_inode_extrefs`.
        let mut nlink = 0u32;
        for item_type in [format::INODE_REF_KEY, format::INODE_EXTREF_KEY] {
            for (key, body) in btree::collect_for(vol, fs_root, ino, item_type).await? {
                let found = names::names_of(&key, &body)?.len();
                nlink = u32::try_from(found)
                    .ok()
                    .and_then(|found| nlink.checked_add(found))
                    .ok_or(FsError::InvalidData)?;
            }
        }
        if mode == S_IFDIR && nlink > 1 {
            return Ok(false);
        }
        inode[INODE_NLINK..INODE_NLINK + 4].copy_from_slice(&nlink.to_le_bytes());
        // Linux keeps `nbytes` as the extents are replayed.
        if mode == S_IFREG {
            let nbytes: u64 = fileops::file_items_in(vol, fs_root, ino, 0, u64::MAX)
                .await?
                .iter()
                .map(FileItem::nbytes)
                .sum();
            inode[INODE_NBYTES..INODE_NBYTES + 8].copy_from_slice(&nbytes.to_le_bytes());
        }
        let mut edits = Vec::new();
        if inode != before {
            let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
            edits.push(Edit::Upsert(key, inode));
        }
        if nlink == 0 {
            // `btrfs_insert_orphan_item`; one may be there already.
            let orphan = crate::orphans::key(ino);
            if names::item(vol, &orphan).await?.is_none() {
                edits.push(Edit::Upsert(orphan, Vec::new()));
            }
        }
        stage(vol, &edits).await?;
        if nlink == 0 && mode == S_IFDIR {
            self.delete_range(ino, (0, u64::MAX), true, fixup).await?;
        }
        Ok(true)
    }
}

/// Stage the replay of `logs`, which are in ascending order of their
/// subvolumes.
async fn replay_stages<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    logs: Vec<SubvolLog>,
) -> Result<(), FsError> {
    let (root_tree, _) = vol.root_tree_root();
    let mut opened: Vec<(Log<B>, Fixup)> = Vec::new();
    for log in logs.into_iter().rev() {
        let id = log.root_id;
        // A subvolume deleted since has nothing to replay into.
        let live = boxed!(roots::find_live_root(vol, root_tree, id)).await?;
        let Some((root, level, flags)) = live else {
            continue;
        };
        // Nothing is logged for a read-only subvolume, and none becomes one
        // without a commit.
        if flags & format::ROOT_SUBVOL_RDONLY != 0 {
            return Err(FsError::InvalidData);
        }
        vol.track_subvol(id, root, level, flags);
        let view = BtrfsVolume::view_for_tree(vol.core(), id);
        boxed!(ensure_private_subvol(&view)).await?;
        opened.push((Log::new(view, log.items)?, Fixup::new()));
    }
    for (log, fixup) in &mut opened {
        boxed!(log.replay_inodes(fixup)).await?;
    }
    for (log, fixup) in &mut opened {
        boxed!(log.replay_dir_index(fixup)).await?;
    }
    let mut introduced: BTreeSet<u64> = BTreeSet::new();
    for (log, mut fixup) in opened {
        boxed!(log.replay_all(&mut introduced, &mut fixup)).await?;
        boxed!(log.fixup(fixup)).await?;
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
/// committed trees know — are withheld from every allocator. A replay that
/// fails has written to free space only: no superblock names any of it, and
/// the log can be replayed again.
pub async fn replay_log<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> Result<bool, FsError> {
    if vol.superblock().log_root == 0 {
        return Ok(false);
    }
    let (logs, blocks) = boxed!(read_logs(vol)).await?;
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

    let replayed = {
        let _one_transaction = vol.hold_commits();
        boxed!(replay_stages(vol, logs)).await
    };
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
