// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007, 2008 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/tree-log.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/tree-log.c
// - fs/btrfs/file.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/file.c
// Modified for NARF, 2026-12-09. The on-disk form of the log (log trees
// owned by BTRFS_TREE_LOG_OBJECTID, the log root tree, the superblock's
// log_root), what a logged regular file consists of (btrfs_log_inode,
// copy_items, log_csums, btrfs_log_holes, btrfs_log_all_xattrs), the cases
// that force a commit instead (btrfs_log_inode_parent,
// btrfs_check_ref_name_override) and the order of a log sync
// (btrfs_sync_log) are adapted from those files. Deriving the logged items
// by comparing the running tree with the committed one, and carving and
// pinning log blocks from the open batch, are NARF's own.

//! The tree-log: `fsync` without a transaction commit.
//!
//! An `fsync` makes one file durable. Committing the transaction for it
//! makes everything durable, at the cost of the commit — and of every writer
//! waiting while it freezes. Linux instead writes the file's changed items
//! into a small *log tree* beside the transaction, names that tree from a
//! rewrite of the last committed superblock (`log_root`), and replays it at
//! the next mount if the transaction never committed. The commit, when it
//! comes, writes a superblock without the pointer and the log is gone.
//!
//! # On disk (as Linux writes and replays it)
//!
//! - Log tree blocks are owned by `BTRFS_TREE_LOG_OBJECTID` and carry the
//!   running transaction's generation (the superblock's plus one). They live
//!   in space the committed free-space tree calls free, as do the data
//!   extents the log names that the transaction created.
//! - One log tree per subvolume, holding items keyed as in the subvolume's
//!   own tree, plus `EXTENT_CSUM` items for the new data extents.
//! - The log root tree holds one `ROOT_ITEM` per log tree, keyed
//!   `(TREE_LOG, ROOT_ITEM, subvolume id)`; the superblock's `log_root` and
//!   `log_root_level` name it.
//!
//! # What is logged
//!
//! Every operation here goes into the subvolume tree as it is staged, so
//! the state to log is the tree itself. A logged inode is the difference
//! between its items in the running tree and in the committed one (the tree
//! the log is replayed over), in the vocabulary of Linux's replay: the inode
//! item, its name references and all its xattrs (the log is authoritative
//! for those: `replay_xattr_deletes`), every file extent item that is new or
//! changed or lies past the end of the file (`copy_items`), a hole for every
//! range that lost its data (`btrfs_log_holes`), and the checksums of the
//! data extents the transaction created (`log_csums`).
//!
//! # What commits instead
//!
//! Linux's own cases — `notreelog`, a subvolume created in this
//! transaction, the log out of space, any error — and those Linux serves by
//! logging more than the one inode, which this module does not do yet:
//! anything that is not a regular file (a directory's `fsync` needs its
//! entries logged), an inode whose names changed in this transaction
//! (`btrfs_log_all_parents`), a new inode in a directory that is itself new
//! (`log_all_new_ancestors`), and a new inode taking a name another inode
//! held and still needs (`add_conflicting_inode`). A commit is always at
//! least as durable as the log.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::fileops::{self, Kind};
use super::{log_root_item, pack_owned_tree, stamp_node, DataRef, Edit, PathCow};
use crate::btree;
use crate::checksum::name_hash;
use crate::dir::find_dir_item;
use crate::format::{self, le64, BtrfsKey};
use crate::roots;
use crate::volume::BtrfsVolume;

/// `S_IFMT` / `S_IFREG` / `S_IFDIR` of an inode item's mode.
pub(super) const S_IFMT: u32 = 0o170_000;
pub(super) const S_IFREG: u32 = 0o100_000;
pub(super) const S_IFDIR: u32 = 0o040_000;
/// `struct btrfs_inode_item` offsets.
pub(super) const INODE_GENERATION: usize = 0;
pub(super) const INODE_TRANSID: usize = 8;
pub(super) const INODE_SIZE: usize = 16;
pub(super) const INODE_NBYTES: usize = 24;
pub(super) const INODE_NLINK: usize = 40;
pub(super) const INODE_MODE: usize = 52;
/// `sizeof(struct btrfs_inode_item)`.
pub(super) const INODE_ITEM_SIZE: usize = 160;

/// The log trees of the running transaction (Linux `root->log_root` and
/// `fs_info->log_root_tree`, with `log_transid` / `log_transid_committed`).
#[derive(Debug, Default)]
pub(crate) struct LogState {
    /// The transaction the log belongs to; a log of an older one is dead
    /// (its commit's superblock replaced it).
    gen: u64,
    /// Counts loggings. A sync makes every logging up to the count it
    /// sampled durable, so `fsync`s that logged before it share it.
    transid: u64,
    /// The newest `transid` a superblock on the device covers.
    synced: u64,
    trees: BTreeMap<u64, LogTree>,
}

/// One subvolume's log tree.
#[derive(Debug, Default)]
struct LogTree {
    root: Option<(u64, u8)>,
    inodes: BTreeMap<u64, LoggedInode>,
}

/// What the log holds of one inode.
#[derive(Debug, Default)]
struct LoggedInode {
    /// The staged-operation count ([`BtrfsVolume::stage_seq`]) the logged
    /// items are at least as new as: the inode is stale in the log once an
    /// operation past it has changed it (Linux `last_sub_trans` against
    /// `last_log_commit`).
    seq: u64,
    /// The log's `transid` when the inode was last logged.
    transid: u64,
    /// The inode's keys in the log tree, to drop when it is logged again
    /// (Linux `truncate_inode_items` on the log before a full log).
    keys: Vec<BtrfsKey>,
    /// The names the log gives it, `(directory, name)`.
    names: Vec<(u64, Vec<u8>)>,
}

/// What became of an inode's logging (Linux `btrfs_log_dentry_safe`).
pub(crate) enum Logged {
    /// Nothing of it needs a log or a commit: it has no link left
    /// (`BTRFS_NO_LOG_SYNC`).
    Nothing,
    /// Its state is in the log tree of generation `gen` as of `transid`;
    /// [`sync_log`] makes that durable.
    InLog { gen: u64, transid: u64 },
    /// The log cannot carry the change: commit (`BTRFS_LOG_FORCE_COMMIT`).
    Commit,
}

/// One inode's log items, derived from the trees.
enum Derived {
    /// No such inode, or no link to it: nothing to log.
    Gone,
    Commit,
    /// The items, in key order, and the disk extents `(bytenr, len)` the
    /// file extent items among them name.
    Items(Vec<(BtrfsKey, Vec<u8>)>, Vec<(u64, u64)>),
}

/// The names in a `btrfs_inode_ref` item body: `(dir index, name)`.
pub(super) fn inode_ref_names(body: &[u8]) -> Result<Vec<(u64, &[u8])>, FsError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let index = le64(body, pos)?;
        let len = usize::from(format::le16(body, pos + 8)?);
        let start = pos + 10;
        let end = start.checked_add(len).ok_or(FsError::InvalidData)?;
        out.push((index, body.get(start..end).ok_or(FsError::InvalidData)?));
        pos = end;
    }
    Ok(out)
}

/// The key of the checksum item of the data extent at `bytenr`.
pub(super) fn csum_key(bytenr: u64) -> BtrfsKey {
    BtrfsKey::new(
        format::EXTENT_CSUM_OBJECTID,
        format::EXTENT_CSUM_KEY,
        bytenr,
    )
}

/// Whether inode `other`, which a new inode's name displaces at replay,
/// holds only names the committed tree has too. Replay unlinks the
/// displaced name; a name `other` gained in this transaction is in no tree
/// replay sees, so the inode would be left with none (Linux logs `other` as
/// well: `add_conflicting_inode`).
async fn keeps_its_names<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    live: u64,
    committed: u64,
    other: u64,
) -> Result<bool, FsError> {
    if !btree::collect_for(vol, live, other, format::INODE_EXTREF_KEY)
        .await?
        .is_empty()
    {
        return Ok(false);
    }
    for (key, body) in btree::collect_for(vol, live, other, format::INODE_REF_KEY).await? {
        let Some(was) = btree::find_item(vol, committed, &key).await? else {
            return Ok(false);
        };
        let before = inode_ref_names(&was)?;
        if inode_ref_names(&body)?
            .iter()
            .any(|name| !before.contains(name))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether replay can give a new inode the names of one of its `INODE_REF`
/// items (`parent`, `body`) from the item alone.
async fn new_names_replayable<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    live: u64,
    committed: u64,
    parent: u64,
    body: &[u8],
) -> Result<bool, FsError> {
    // A parent the committed tree does not have is new as well, and needs
    // logging of its own (`log_all_new_ancestors`).
    let parent_key = BtrfsKey::new(parent, format::INODE_ITEM_KEY, 0);
    if btree::find_item(vol, committed, &parent_key)
        .await?
        .is_none()
    {
        return Ok(false);
    }
    for (index, name) in inode_ref_names(body)? {
        let index_key = BtrfsKey::new(parent, format::DIR_INDEX_KEY, index);
        if btree::find_item(vol, committed, &index_key)
            .await?
            .is_some()
        {
            return Ok(false);
        }
        let Ok(name_str) = core::str::from_utf8(name) else {
            return Ok(false);
        };
        let bucket_key = BtrfsKey::new(parent, format::DIR_ITEM_KEY, u64::from(name_hash(name)));
        let Some(bucket) = btree::find_item(vol, committed, &bucket_key).await? else {
            continue;
        };
        // The committed tree has the name, for another inode
        // (`btrfs_check_ref_name_override`): replay unlinks it there.
        if let Ok(entry) = find_dir_item(&bucket, name_str) {
            if entry.location.item_type != format::INODE_ITEM_KEY
                || entry.ftype == format::FT_DIR
                || !keeps_its_names(vol, live, committed, entry.location.objectid).await?
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Whether the tree at `live` has one of `names`, logged for inode `ino`, for
/// some other inode.
async fn names_taken<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    live: u64,
    ino: u64,
    names: &[(u64, Vec<u8>)],
) -> Result<bool, FsError> {
    for (parent, name) in names {
        let Ok(name_str) = core::str::from_utf8(name) else {
            return Ok(true);
        };
        let key = BtrfsKey::new(*parent, format::DIR_ITEM_KEY, u64::from(name_hash(name)));
        let Some(bucket) = btree::find_item(vol, live, &key).await? else {
            continue;
        };
        match find_dir_item(&bucket, name_str) {
            Ok(entry) if entry.location.objectid != ino => return Ok(true),
            Ok(_) | Err(FsError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Derive the log items of inode `ino`: what replay must apply to the tree
/// at `committed` to give the inode the state it has in the tree at `live`.
async fn derive<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    live: u64,
    committed: u64,
    gen: u64,
    ino: u64,
) -> Result<Derived, FsError> {
    let inode_key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
    let Some(inode) = btree::find_item(vol, live, &inode_key).await? else {
        return Ok(Derived::Gone);
    };
    if inode.len() < INODE_ITEM_SIZE {
        return Err(FsError::InvalidData);
    }
    // Replay ignores an inode logged with no link (`replay_one_buffer`),
    // and Linux does not log one (`btrfs_log_inode_parent`).
    if format::le32(&inode, INODE_NLINK)? == 0 {
        return Ok(Derived::Gone);
    }
    if format::le32(&inode, INODE_MODE)? & S_IFMT != S_IFREG {
        return Ok(Derived::Commit);
    }
    // A logged inode item with generation zero tells replay only that the
    // inode exists, and replay then keeps the tree's item (`overwrite_item`;
    // Linux logs one for `LOG_INODE_EXISTS`). An inode whose own item says
    // zero cannot be logged in full.
    if le64(&inode, INODE_GENERATION)? == 0 {
        return Ok(Derived::Commit);
    }
    let was = btree::find_item(vol, committed, &inode_key).await?;
    let refs = btree::collect_for(vol, live, ino, format::INODE_REF_KEY).await?;
    let extrefs = btree::collect_for(vol, live, ino, format::INODE_EXTREF_KEY).await?;
    if was.is_some() {
        // Linux skips the parents of a file that was on disk before this
        // transaction and has had no name change in it (`generation <
        // transid && last_unlink_trans < transid`); otherwise it logs
        // them, which this module does not.
        if refs != btree::collect_for(vol, committed, ino, format::INODE_REF_KEY).await?
            || extrefs != btree::collect_for(vol, committed, ino, format::INODE_EXTREF_KEY).await?
        {
            return Ok(Derived::Commit);
        }
    } else {
        if refs.is_empty() || !extrefs.is_empty() {
            return Ok(Derived::Commit);
        }
        for (key, body) in &refs {
            if !new_names_replayable(vol, live, committed, key.offset, body).await? {
                return Ok(Derived::Commit);
            }
        }
    }

    let mut items = alloc::vec![(inode_key, inode.clone())];
    items.extend(refs);
    items.extend(extrefs);
    // All of them, whether changed or not: replay deletes every xattr the
    // log does not have (`btrfs_log_all_xattrs`, `replay_xattr_deletes`).
    items.extend(btree::collect_for(vol, live, ino, format::XATTR_ITEM_KEY).await?);

    let size = le64(&inode, INODE_SIZE)?;
    let now = fileops::file_items_in(vol, live, ino, 0, u64::MAX).await?;
    let before = match was {
        Some(_) => fileops::file_items_in(vol, committed, ino, 0, u64::MAX).await?,
        None => Vec::new(),
    };
    let mut data = Vec::new();
    let mut at = 0usize;
    for item in &now {
        while at < before.len() && before[at].key < item.key {
            at += 1;
        }
        let unchanged = before
            .get(at)
            .is_some_and(|old| old.key == item.key && old.body == item.body);
        // An unchanged extent is in the tree replay starts from. One past
        // the end of the file is logged regardless: replay drops everything
        // from the file's size on (`copy_items`: "we must always log
        // prealloc extents that start at or beyond eof").
        if unchanged && item.start < size {
            continue;
        }
        if matches!(item.kind, Kind::Disk { .. }) {
            data.push((
                le64(&item.body, fileops::FE_DISK_BYTENR)?,
                le64(&item.body, fileops::FE_DISK_NUM)?,
            ));
        }
        items.push((item.key, item.body.clone()));
    }
    // Ranges that had data and have none now: replay knows a range was
    // emptied only from a hole item (`btrfs_log_holes`). An inline extent is
    // the whole file, and replay drops what the committed file had past it.
    if !now.iter().any(|item| item.kind == Kind::Inline) {
        let end = super::align_up(size, u64::from(vol.sectorsize()));
        for (start, stop) in fileops::gaps(&now, 0, end, true) {
            let had_data = before
                .iter()
                .any(|old| old.kind != Kind::Hole && old.start < stop && old.end > start);
            if stop > start && had_data {
                items.push((
                    BtrfsKey::new(ino, format::EXTENT_DATA_KEY, start),
                    fileops::hole_item(gen, stop - start),
                ));
            }
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Derived::Items(items, data))
}

/// Log inode `ino` of the mounted subvolume into the running transaction's
/// log tree (Linux `btrfs_log_inode` with `LOG_INODE_ALL`, after the checks
/// of `btrfs_log_inode_parent`). The caller holds the inode's lock and has
/// joined the transaction, and stays joined until [`sync_log`] returns.
///
/// Inodes already in the log that have changed since are logged again with
/// it: every sync leaves a log whose inodes are each as some operation left
/// them (Linux keeps a logged inode current as it changes:
/// `btrfs_log_new_name`). One that has been unlinked since stays as it was
/// logged.
pub(crate) async fn log_inode<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ino: u64,
) -> Result<Logged, FsError> {
    // `notreelog`, or a filesystem that takes no more writes (aborted): the
    // commit path answers for both.
    if !vol.treelog_enabled() || !vol.supports_writes() {
        return Ok(Logged::Commit);
    }
    let tree_id = vol.fs_tree_id();
    let mut log = vol.tree_log().lock().await;
    let reader = vol.begin_reader();
    // One sample of the tree, the count of operations it holds and the
    // transaction it belongs to. An operation publishes its root and counts
    // itself under the batch's lock, so with that lock held the tree holds
    // exactly the operations up to `seq`.
    let (seq, live, base) = {
        let guard = vol.fs_batch().lock().await;
        (
            vol.stage_seq(),
            vol.fs_tree_root().0,
            guard.as_ref().and_then(|batch| batch.log_base(tree_id)),
        )
    };
    let Some((gen, base)) = base else {
        return Ok(Logged::Commit);
    };
    // Changes in a transaction already committing are that commit's to
    // make durable, not a log's.
    if vol.log_full_commit(gen) || vol.dirty_generation(tree_id, ino) != Some(gen) {
        return Ok(Logged::Commit);
    }
    // The log is replayed over the subvolume's committed tree. A subvolume
    // the committed root tree does not have (created in this transaction)
    // has none (Linux: `btrfs_root_generation == transid` forces a commit).
    let (root_tree, _) = vol.root_tree_root();
    if !matches!(roots::find_root(vol, root_tree, tree_id).await, Ok(root) if root == base) {
        return Ok(Logged::Commit);
    }
    if log.gen != gen {
        *log = LogState {
            gen,
            ..LogState::default()
        };
    }
    // In the log already, and unchanged since (Linux `btrfs_inode_in_log`):
    // only the sync is owed, if even that.
    let in_log = log
        .trees
        .get(&tree_id)
        .and_then(|tree| tree.inodes.get(&ino))
        .filter(|logged| vol.staged_seq(tree_id, ino) <= logged.seq)
        .map(|logged| logged.transid);
    if let Some(transid) = in_log {
        return Ok(Logged::InLog { gen, transid });
    }

    let mut targets = alloc::vec![ino];
    if let Some(tree) = log.trees.get(&tree_id) {
        targets.extend(
            tree.inodes
                .iter()
                .filter(|&(&other, logged)| {
                    other != ino && vol.staged_seq(tree_id, other) > logged.seq
                })
                .map(|(&other, _)| other),
        );
    }
    let mut derived = Vec::with_capacity(targets.len());
    for &target in &targets {
        match derive(vol, live, base.0, gen, target).await? {
            Derived::Commit => return Ok(Logged::Commit),
            Derived::Gone if target == ino => return Ok(Logged::Nothing),
            // Logged by an earlier `fsync` and unlinked since: its items
            // stay. Replay then gives the file back as that `fsync` left
            // it, the unlink lost with the transaction. Taking it out of
            // the log would leave replay the committed inode — older than
            // what the `fsync` made durable. (Linux keeps a logged inode's
            // items as well, and removes only the name:
            // `btrfs_del_inode_ref_in_log`.) The extents those items name
            // stay unallocated until the commit (`batch_stage_refs`).
            //
            // Not if another file has its name by now. Replay goes by inode
            // number and gives a name to the last inode logged with it: this
            // one, if its number is the higher — over the file that replaced
            // it, whose own `fsync` may be the one running. (Linux takes the
            // name out of the log: `btrfs_del_inode_ref_in_log`.)
            Derived::Gone => {
                let names = log
                    .trees
                    .get(&tree_id)
                    .and_then(|tree| tree.inodes.get(&target))
                    .map_or(&[][..], |logged| logged.names.as_slice());
                if names_taken(vol, live, target, names).await? {
                    return Ok(Logged::Commit);
                }
            }
            Derived::Items(items, data) => derived.push((target, items, data)),
        }
    }
    drop(reader);

    let mut guard = vol.fs_batch().lock().await;
    let batch = match guard.as_mut() {
        Some(batch) if batch.gen == gen => batch,
        _ => return Ok(Logged::Commit),
    };
    let (extent_root, _) = roots::find_root(vol, root_tree, format::EXTENT_TREE_OBJECTID).await?;
    let tree = log.trees.entry(tree_id).or_default();
    let mut deletes: BTreeSet<BtrfsKey> = BTreeSet::new();
    let mut upserts: BTreeMap<BtrfsKey, Vec<u8>> = BTreeMap::new();
    let mut logged: Vec<(u64, LoggedInode)> = Vec::new();
    {
        let born: BTreeMap<u64, &DataRef> = batch
            .new_data
            .iter()
            .map(|data| (data.id.bytenr, data))
            .collect();
        for (target, items, data) in derived {
            let old = tree
                .inodes
                .get(&target)
                .map_or(&[][..], |inode| inode.keys.as_slice());
            for (bytenr, len) in data {
                match born.get(&bytenr) {
                    // Born in this transaction: its checksums are in no
                    // tree yet, and replay takes them from the log
                    // (`log_csums`). An extent without any (`nodatasum`,
                    // preallocation) logs none.
                    Some(born) if born.id.len == len => {
                        if !born.csums.is_empty() {
                            upserts.insert(csum_key(bytenr), born.csums.clone());
                        }
                    }
                    Some(_) => return Ok(Logged::Commit),
                    // Otherwise a piece of a committed extent, whose
                    // extent item and checksums replay finds in place.
                    None => {
                        let extent = BtrfsKey::new(bytenr, format::EXTENT_ITEM_KEY, len);
                        if !btree::contains_key(vol, extent_root, &extent).await? {
                            return Ok(Logged::Commit);
                        }
                    }
                }
            }
            let keys: Vec<BtrfsKey> = items.iter().map(|(key, _)| *key).collect();
            let mut names = Vec::new();
            for (key, body) in &items {
                if key.item_type == format::INODE_REF_KEY {
                    names.extend(
                        inode_ref_names(body)?
                            .into_iter()
                            .map(|(_, name)| (key.offset, name.to_vec())),
                    );
                }
            }
            deletes.extend(old.iter().copied());
            upserts.extend(items);
            logged.push((
                target,
                LoggedInode {
                    seq,
                    transid: 0, // set once the items are in the log
                    keys,
                    names,
                },
            ));
        }
    }
    deletes.retain(|key| !upserts.contains_key(key));
    if upserts.is_empty() && tree.root.is_none() {
        return Ok(Logged::Nothing);
    }

    // The log's blocks come out of the batch's allocator, in space the
    // commit never records: free again once the commit's superblock has
    // replaced the log, and pinned until then. Linux reserves them like any
    // tree block and pins those it frees (`btrfs_pin_extent`).
    let nodesize = vol.nodesize() as u64;
    let snapshot = batch.alloc.clone();
    let built = async {
        match tree.root {
            None => {
                let items: Vec<(BtrfsKey, Vec<u8>)> = upserts.into_iter().collect();
                pack_owned_tree(
                    vol,
                    &mut batch.alloc,
                    gen,
                    format::TREE_LOG_OBJECTID,
                    &items,
                )
                .await
            }
            // A block of the log is never written twice: the superblock on
            // the device may name it. Every change copies its path.
            Some((root, level)) => {
                let mut edits: Vec<Edit> = deletes.into_iter().map(Edit::Delete).collect();
                edits.extend(
                    upserts
                        .into_iter()
                        .map(|(key, body)| Edit::Upsert(key, body)),
                );
                let out = PathCow::new(vol, gen, root, level)
                    .await?
                    .apply(&mut batch.alloc, &edits)
                    .await?;
                let mut nodes = Vec::with_capacity(out.nodes.len());
                for (addr, mut buf, _level) in out.nodes {
                    stamp_node(&mut buf, addr, gen, vol.csum_type())?;
                    nodes.push((addr, buf));
                }
                Ok((nodes, out.root_addr, out.root_level))
            }
        }
    }
    .await;
    let (nodes, root, level) = match built {
        Ok(built) => built,
        Err(error) => {
            batch.alloc = snapshot;
            return Err(error);
        }
    };
    // Out of space for the log: commit instead (Linux: -ENOSPC from the
    // log sets `btrfs_set_log_full_commit`). What the commit keeps back for
    // itself is not the log's to take, nor is the block the log root tree
    // needs at the sync.
    let keep = batch
        .commit_need_bytes(nodesize)
        .saturating_add(2 * nodesize);
    if batch.alloc.free_bytes(format::BLOCK_GROUP_METADATA) < keep {
        batch.alloc = snapshot;
        return Ok(Logged::Commit);
    }
    // From here a log of this generation names extents: one the batch
    // drops is pinned, not reused (`batch_stage_refs`). Under the batch's
    // lock, so no operation stages between the sample above and this.
    vol.note_log_written(gen);
    for (addr, _) in &nodes {
        vol.pin_extent(gen, *addr, nodesize);
    }
    let refs: Vec<(u64, &[u8])> = nodes.iter().map(|(a, b)| (*a, b.as_slice())).collect();
    // A failed write leaves the blocks carved and pinned: part of them may
    // be on the device, and nothing may take their place there.
    vol.write_nodes(&refs, false).await?;
    drop(guard);
    let transid = log.transid + 1;
    let tree = log.trees.entry(tree_id).or_default();
    tree.root = Some((root, level));
    for (target, inode) in logged {
        tree.inodes.insert(target, LoggedInode { transid, ..inode });
    }
    log.transid = transid;
    Ok(Logged::InLog { gen, transid })
}

/// Make the log of generation `gen` durable up to logging `transid` (Linux
/// `btrfs_sync_log`): write a log root tree naming every log tree, wait for
/// the last commit's superblock, and rewrite that superblock with
/// `log_root` set. `Ok(false)` when the log cannot be synced and the caller
/// must commit.
///
/// Concurrent callers share a sync: one that finds its logging covered by
/// a superblock already written returns at once (`log_transid_committed`).
///
/// The order is the crash contract. The file's data and the log tree's
/// blocks were written before this was called; the log root tree's block is
/// written here; the superblock write flushes every device first
/// (`write_all_supers`: `barrier_all_devices`) and goes out FUA, so nothing
/// the superblock names is younger than it on the device. No block the
/// previous log superblock names is touched: an interrupted sync leaves the
/// previous log, whole.
pub(crate) async fn sync_log<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    gen: u64,
    transid: u64,
) -> Result<bool, FsError> {
    narf_memory::context::nofs(sync_log_in_scope(vol, gen, transid)).await
}

/// [`sync_log`], with reclaim kept out of filesystems.
async fn sync_log_in_scope<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    gen: u64,
    transid: u64,
) -> Result<bool, FsError> {
    let _sync = vol.log_sync_lock().lock().await;
    let nodesize = vol.nodesize() as u64;
    let (root, level, upto) = {
        let log = vol.tree_log().lock().await;
        if log.gen != gen {
            return Ok(false);
        }
        if log.synced >= transid {
            return Ok(true);
        }
        let items: Vec<(BtrfsKey, Vec<u8>)> = log
            .trees
            .iter()
            .filter_map(|(&id, tree)| {
                tree.root.map(|(root, level)| {
                    (
                        BtrfsKey::new(format::TREE_LOG_OBJECTID, format::ROOT_ITEM_KEY, id),
                        log_root_item(gen, root, level),
                    )
                })
            })
            .collect();
        if items.is_empty() {
            return Ok(false);
        }
        let mut guard = vol.fs_batch().lock().await;
        let batch = match guard.as_mut() {
            Some(batch) if batch.gen == gen => batch,
            _ => return Ok(false),
        };
        let snapshot = batch.alloc.clone();
        let packed = pack_owned_tree(
            vol,
            &mut batch.alloc,
            gen,
            format::TREE_LOG_OBJECTID,
            &items,
        )
        .await;
        let (nodes, root, level) = match packed {
            Ok(packed) => packed,
            Err(FsError::NoSpace) => {
                batch.alloc = snapshot;
                return Ok(false);
            }
            Err(error) => {
                batch.alloc = snapshot;
                return Err(error);
            }
        };
        for (addr, _) in &nodes {
            vol.pin_extent(gen, *addr, nodesize);
        }
        let refs: Vec<(u64, &[u8])> = nodes.iter().map(|(a, b)| (*a, b.as_slice())).collect();
        vol.write_nodes(&refs, false).await?;
        (root, level, log.transid)
    };

    // The log hangs off the last committed superblock, which must be on
    // the device with everything it names first (Linux takes
    // `tree_log_mutex`, which a commit holds until `write_all_supers`).
    vol.finish_write_out().await?;
    if vol.durable_gen().checked_add(1) != Some(gen) {
        vol.write_staged_super().await?;
        if vol.durable_gen().checked_add(1) != Some(gen) {
            return Ok(false);
        }
    }
    // `BTRFS_FS_ERROR` before the superblock: an aborted filesystem gets no
    // new log.
    if !vol.supports_writes() {
        return Ok(false);
    }
    let mut raw = vol.read_raw_superblock().await?;
    if format::super_generation(&raw).and_then(|g| g.checked_add(1)) != Some(gen) {
        return Ok(false);
    }
    // `btrfs_set_super_log_root`, `btrfs_set_super_log_root_level` and
    // `btrfs_set_super_log_root_transid`: the running transaction's transid
    // — the generation the log tree's blocks carry, which recovery reads
    // the log-root tree with (Linux `open_ctree`).
    raw[format::OFF_LOG_ROOT..format::OFF_LOG_ROOT + 8].copy_from_slice(&root.to_le_bytes());
    raw[format::OFF_LOG_ROOT_LEVEL] = level;
    raw[format::OFF_LOG_ROOT_TRANSID..format::OFF_LOG_ROOT_TRANSID + 8]
        .copy_from_slice(&gen.to_le_bytes());
    crate::checksum::stamp_block(vol.csum_type(), &mut raw)?;
    vol.write_log_superblock(&raw).await?;
    vol.note_log_synced();
    let mut log = vol.tree_log().lock().await;
    if log.gen == gen {
        log.synced = log.synced.max(upto);
    }
    Ok(true)
}
