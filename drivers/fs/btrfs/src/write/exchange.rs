// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/inode.c, fs/btrfs/root-tree.c, fs/btrfs/inode-item.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/fs/btrfs/inode.c
// Modified for NARF, 2026-12-29: the order and the refusals of
// btrfs_rename_exchange, and of btrfs_rename for a subvolume, and the steps
// they are made of (__btrfs_unlink_inode, btrfs_unlink_subvol, btrfs_add_link,
// btrfs_insert_inode_ref, btrfs_add_root_ref, btrfs_del_root_ref), on copies of
// the items instead of extent buffers.

//! `renameat2(RENAME_EXCHANGE)`: two names of the filesystem swap what they
//! lead to, in one transaction. And the plain rename of a subvolume, which is
//! made of the same steps ([`rename_subvol`]).
//!
//! Two inodes swap inside one subvolume ([`exchange_inodes`]), as an ordinary
//! operation of the running transaction. A subvolume is a link that the root
//! tree records too, so a swap that has one commits a transaction of its own
//! ([`exchange_subvols`]), as making and deleting a subvolume do; two
//! subvolumes also swap between two subvolumes that hold them.
//!
//! The entry of an exchanged name gets a new index in its directory, as with
//! any rename: a reader of the directory that is past the old one still
//! sees each name once.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::log_names::{dir_index_key, dir_item_key, names_of, ref_keys, refs_body, NameRef};
use super::{
    add_whiteout, batch_gen, check_inode_ref_fits, commit_fs_edits, commit_txn, dir_item_body_at,
    ensure_private_subvol, flush_batch, fs_commit_from, is_ancestor_or_self, next_dir_index,
    prepare_rename_target, require_live_dir_parent, root_ref, stamp_inode_update, BoxFut, Edit,
    ExtraTree, PathCow, RenameOpts, RenameTarget, Txn,
};
use crate::allocator::Allocator;
use crate::btree;
use crate::dir::{append_dir_item, find_dir_item, remove_dir_item, DirEntry};
use crate::format::{self, le16, le64, BtrfsKey};
use crate::volume::BtrfsVolume;

/// A name and the inode number of its directory.
type Name<'a> = (u64, &'a str);

/// The items of one subvolume that an exchange changes, as it leaves them. The
/// two names may share a directory, an item of colliding names or an item of
/// references, so each step works on what the one before it left.
struct Items<'a, B: BlockDevice + 'static> {
    vol: &'a BtrfsVolume<B>,
    root: u64,
    gen: u64,
    /// An empty body is an item that goes.
    changed: Vec<(BtrfsKey, Vec<u8>)>,
    /// Edits of items that no step here reads: those of a new inode, and of one
    /// that goes.
    others: Vec<Edit>,
}

impl<'a, B: BlockDevice + 'static> Items<'a, B> {
    fn new(vol: &'a BtrfsVolume<B>, gen: u64) -> Self {
        Self {
            vol,
            root: vol.fs_tree_root().0,
            gen,
            changed: Vec::new(),
            others: Vec::new(),
        }
    }

    /// The body of `key`, empty when the subvolume does not have the item.
    async fn get(&self, key: &BtrfsKey) -> Result<Vec<u8>, FsError> {
        if let Some((_, body)) = self.changed.iter().find(|(have, _)| have == key) {
            return Ok(body.clone());
        }
        let found = btree::find_item(self.vol, self.root, key).await?;
        Ok(found.unwrap_or_default())
    }

    fn put(&mut self, key: BtrfsKey, body: Vec<u8>) {
        match self.changed.iter_mut().find(|(have, _)| *have == key) {
            Some((_, old)) => *old = body,
            None => self.changed.push((key, body)),
        }
    }

    fn edits(self) -> Vec<Edit> {
        let edit = |(key, body): (BtrfsKey, Vec<u8>)| {
            if body.is_empty() {
                Edit::Delete(key)
            } else {
                Edit::Upsert(key, body)
            }
        };
        let mut edits = self.others;
        edits.extend(self.changed.into_iter().map(edit));
        edits
    }

    /// What `name` leads to.
    async fn find(&self, (dir, name): Name<'_>) -> Result<DirEntry, FsError> {
        let bucket = self.get(&dir_item_key(dir, name.as_bytes())).await?;
        find_dir_item(&bucket, name)
    }

    /// Stamp inode `ino` for this change: its ctime, and as a directory whose
    /// entries change (`grow` bytes, each name twice) its mtime and size.
    async fn stamp(&mut self, ino: u64, grow: Option<i64>) -> Result<(), FsError> {
        let key = BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0);
        let mut inode = self.get(&key).await?;
        if inode.is_empty() {
            return Err(FsError::NotFound);
        }
        if let Some(grow) = grow {
            require_live_dir_parent(&inode)?;
            let size = le64(&inode, 16)?.saturating_add_signed(grow);
            inode[16..24].copy_from_slice(&size.to_le_bytes());
        }
        stamp_inode_update(&mut inode, self.gen, grow.is_some())?;
        self.put(key, inode);
        Ok(())
    }

    /// Take `name`, which the directory has at `index`, out of it
    /// (`btrfs_del_dir_entry`).
    async fn take_entry(&mut self, (dir, name): Name<'_>, index: u64) -> Result<(), FsError> {
        let key = dir_item_key(dir, name.as_bytes());
        let left = remove_dir_item(&self.get(&key).await?, name)?;
        self.put(key, left);
        let key = dir_index_key(dir, index);
        find_dir_item(&self.get(&key).await?, name)?;
        self.put(key, Vec::new());
        self.stamp(dir, Some(-2 * name.len() as i64)).await
    }

    /// Give `name` at `index` to what `entry` leads to
    /// (`btrfs_insert_dir_item`).
    async fn give_entry(
        &mut self,
        (dir, name): Name<'_>,
        index: u64,
        entry: &DirEntry,
    ) -> Result<(), FsError> {
        let record = dir_item_body_at(entry.location, self.gen, entry.ftype, name.as_bytes());
        let key = dir_item_key(dir, name.as_bytes());
        let bucket = append_dir_item(Some(&self.get(&key).await?), name, &record)?;
        self.put(key, bucket);
        self.put(dir_index_key(dir, index), record);
        self.stamp(dir, Some(2 * name.len() as i64)).await
    }

    /// Take `name` from `target`, which it leads to, for another to have it.
    async fn replace(
        &mut self,
        (dir, name): Name<'_>,
        target: RenameTarget,
    ) -> Result<(), FsError> {
        let key = dir_item_key(dir, name.as_bytes());
        let left = remove_dir_item(&self.get(&key).await?, name)?;
        self.put(key, left);
        self.stamp(dir, Some(-2 * name.len() as i64)).await?;
        target.append_edits(&mut self.others);
        Ok(())
    }

    /// Give `name` to a new whiteout of `owner`.
    async fn give_whiteout(
        &mut self,
        (dir, name): Name<'_>,
        owner: (u32, u32),
    ) -> Result<(), FsError> {
        let inode = self
            .get(&BtrfsKey::new(dir, format::INODE_ITEM_KEY, 0))
            .await?;
        let record = add_whiteout(
            self.vol,
            self.root,
            (dir, &inode),
            name.as_bytes(),
            self.gen,
            owner,
            &mut self.others,
        )
        .await?;
        let key = dir_item_key(dir, name.as_bytes());
        let bucket = append_dir_item(Some(&self.get(&key).await?), name, &record)?;
        self.put(key, bucket);
        self.stamp(dir, Some(2 * name.len() as i64)).await
    }

    /// Take the reference of inode `ino` to its name `name`
    /// (`btrfs_del_inode_ref`): the index the directory has the name at.
    async fn take_ref(&mut self, ino: u64, (dir, name): Name<'_>) -> Result<u64, FsError> {
        for key in ref_keys(ino, dir, name.as_bytes()) {
            let body = self.get(&key).await?;
            let mut names = names_of(&key, &body)?;
            let is_it = |one: &NameRef<'_>| one.parent == dir && one.name == name.as_bytes();
            if let Some(at) = names.iter().position(is_it) {
                let index = names.remove(at).index;
                let left = refs_body(key.item_type, &names);
                self.put(key, left);
                return Ok(index);
            }
        }
        Err(FsError::NotFound)
    }

    /// Give inode `ino` a reference to `name` at `index`
    /// (`btrfs_insert_inode_ref`).
    async fn give_ref(
        &mut self,
        ino: u64,
        (dir, name): Name<'_>,
        index: u64,
    ) -> Result<(), FsError> {
        let key = BtrfsKey::new(ino, format::INODE_REF_KEY, dir);
        let mut body = self.get(&key).await?;
        let name = NameRef {
            parent: dir,
            index,
            name: name.as_bytes(),
        };
        body.extend_from_slice(&refs_body(key.item_type, &[name]));
        check_inode_ref_fits(self.vol, &body)?;
        self.put(key, body);
        Ok(())
    }

    /// `lock_rename`'s trap: what `entry` leads to does not go into directory
    /// `into` if that is the same directory or below it.
    async fn check_not_below(&self, entry: &DirEntry, into: u64) -> Result<(), FsError> {
        if is_inode(entry)
            && entry.ftype == format::FT_DIR
            && is_ancestor_or_self(self.vol, self.root, entry.location.objectid, into).await?
        {
            return Err(FsError::InvalidData);
        }
        Ok(())
    }
}

/// Whether `entry` leads to an inode of its own subvolume, not to another
/// subvolume.
fn is_inode(entry: &DirEntry) -> bool {
    entry.location.item_type == format::INODE_ITEM_KEY
}

/// Exchange `old` and `new`, names of inodes of the subvolume that `vol` is a
/// view of. The caller holds the filesystem's rename lock and the locks of the
/// directories and of the inodes. A name that has come to lead to a subvolume
/// meanwhile is `NotFound`, as one that went.
pub(crate) async fn exchange_inodes<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    old: Name<'_>,
    new: Name<'_>,
) -> Result<(), FsError> {
    ensure_private_subvol(vol).await?;
    let mut items = Items::new(vol, batch_gen(vol).await?);
    let old_entry = items.find(old).await?;
    let new_entry = items.find(new).await?;
    if !is_inode(&old_entry) || !is_inode(&new_entry) {
        return Err(FsError::NotFound);
    }
    let (old_ino, new_ino) = (old_entry.location.objectid, new_entry.location.objectid);
    // `vfs_rename`: "source == target".
    if old_ino == new_ino {
        return Ok(());
    }
    items.check_not_below(&old_entry, new.0).await?;
    items.check_not_below(&new_entry, old.0).await?;
    // "We need to find a free sequence number both in the source and in the
    // destination directory for the exchange."
    let old_index = next_dir_index(vol, items.root, new.0).await?;
    let new_index = next_dir_index(vol, items.root, old.0).await?;

    let index = items.take_ref(old_ino, old).await?;
    items.take_entry(old, index).await?;
    let index = items.take_ref(new_ino, new).await?;
    items.take_entry(new, index).await?;
    items.give_ref(old_ino, new, old_index).await?;
    items.give_entry(new, old_index, &old_entry).await?;
    items.give_ref(new_ino, old, new_index).await?;
    items.give_entry(old, new_index, &new_entry).await?;
    items.stamp(old_ino, None).await?;
    items.stamp(new_ino, None).await?;
    commit_fs_edits(vol, &items.edits(), Vec::new(), Vec::new()).await
}

/// Whether subvolume `tree` is subvolume `id` or is somewhere below it.
async fn subvol_holds<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    id: u64,
    mut tree: u64,
) -> Result<bool, FsError> {
    // A tree of trees is bounded by the subvolume count; a loop in the
    // backrefs is corruption.
    for _ in 0..1u32 << 16 {
        if tree == id {
            return Ok(true);
        }
        let refs = btree::collect_for(vol, root_tree, tree, format::ROOT_BACKREF_KEY).await?;
        let Some((key, _)) = refs.last() else {
            return Ok(false);
        };
        tree = key.offset;
    }
    Err(FsError::InvalidData)
}

/// The index in `body`, a `ROOT_REF` or a `ROOT_BACKREF`, if it is of the name
/// `name` in directory `dir`.
fn root_ref_index(body: &[u8], (dir, name): Name<'_>) -> Result<Option<u64>, FsError> {
    let have = body
        .get(18..18 + usize::from(le16(body, 16)?))
        .ok_or(FsError::InvalidData)?;
    let is_it = le64(body, 0)? == dir && have == name.as_bytes();
    Ok(if is_it { Some(le64(body, 8)?) } else { None })
}

/// The index of `name`, which leads to subvolume `id`, in subvolume `tree`, if
/// the root tree has the subvolume there (`fixup_tree_root_location`). `None`
/// for a name that a snapshot took over from its source: the subvolume stays
/// in the source, and Linux shows an empty directory
/// (`BTRFS_EMPTY_SUBVOL_DIR_OBJECTID`).
pub(super) async fn subvol_link<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    tree: u64,
    name: Name<'_>,
    id: u64,
) -> Result<Option<u64>, FsError> {
    let (root_tree, _) = vol.root_tree_root();
    let key = BtrfsKey::new(tree, format::ROOT_REF_KEY, id);
    match btree::find_item(vol, root_tree, &key).await? {
        Some(body) => root_ref_index(&body, name),
        None => Ok(None),
    }
}

/// Subvolume `id` gets another parent, which `vfs_rename` asks for write
/// permission: `btrfs_permission` is `EROFS` for one marked read-only.
async fn check_may_move<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    id: u64,
) -> Result<(), FsError> {
    let (_, _, flags) = crate::roots::find_live_root(vol, root_tree, id)
        .await?
        .ok_or(FsError::NotFound)?;
    if flags & format::ROOT_SUBVOL_RDONLY != 0 {
        return Err(FsError::ReadOnly);
    }
    Ok(())
}

/// Move the root tree's records of where subvolume `id` is from `from` in
/// subvolume `from_tree` to `to` at `index` in subvolume `to_tree`
/// (`btrfs_del_root_ref`, `btrfs_add_root_ref`). Returns the index that the
/// directory had the name at.
async fn move_root_ref<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    id: u64,
    (from_tree, from): (u64, Name<'_>),
    (to_tree, to, index): (u64, Name<'_>, u64),
    edits: &mut Vec<Edit>,
) -> Result<u64, FsError> {
    let (root_tree, _) = vol.root_tree_root();
    let forward = BtrfsKey::new(from_tree, format::ROOT_REF_KEY, id);
    let back = BtrfsKey::new(id, format::ROOT_BACKREF_KEY, from_tree);
    let mut had = 0;
    for key in [forward, back] {
        let body = btree::find_item(vol, root_tree, &key)
            .await?
            .ok_or(FsError::InvalidData)?;
        had = root_ref_index(&body, from)?.ok_or(FsError::InvalidData)?;
        edits.push(Edit::Delete(key));
    }
    let body = root_ref(to.0, index, to.1.as_bytes());
    edits.push(Edit::Upsert(
        BtrfsKey::new(to_tree, format::ROOT_REF_KEY, id),
        body.clone(),
    ));
    edits.push(Edit::Upsert(
        BtrfsKey::new(id, format::ROOT_BACKREF_KEY, to_tree),
        body,
    ));
    Ok(had)
}

/// Commit what is open, which a change of subvolumes cannot go into, and start
/// on the items of the subvolumes that `vol` and `new_vol` are views of: the
/// new generation, and one [`Items`] or, for two subvolumes, two.
async fn close_and_open<'a, B: BlockDevice + 'static>(
    vol: &'a BtrfsVolume<B>,
    new_vol: &'a BtrfsVolume<B>,
) -> Result<(u64, Vec<Items<'a, B>>), FsError> {
    // Not a batchable operation (see `create_subvolume_with_qgroup`): what the
    // open batch holds is committed first.
    flush_batch(vol).await?;
    ensure_private_subvol(vol).await?;
    ensure_private_subvol(new_vol).await?;
    flush_batch(vol).await?;
    let gen = vol
        .superblock()
        .generation
        .checked_add(1)
        .ok_or(FsError::InvalidData)?;
    let mut trees = alloc::vec![Items::new(vol, gen)];
    if new_vol.fs_tree_id() != vol.fs_tree_id() {
        trees.push(Items::new(new_vol, gen));
    }
    Ok((gen, trees))
}

/// Exchange two names of which one at least leads to a subvolume: `old` in the
/// subvolume that `vol` is a view of, and `new` in that of `new_vol`. Between two subvolumes only
/// subvolumes change places: `CrossDevice` for an inode. The caller holds the
/// locks of [`exchange_inodes`] and keeps the transaction closed.
///
/// Boxed out of line, so that the state of the commit is not in the caller's
/// frame.
#[inline(never)]
pub(crate) fn exchange_subvols<'a, B: BlockDevice + 'static>(
    vol: &'a BtrfsVolume<B>,
    old: Name<'a>,
    new_vol: &'a BtrfsVolume<B>,
    new: Name<'a>,
) -> BoxFut<'a, ()> {
    Box::pin(exchange_subvols_closed(vol, old, new_vol, new))
}

async fn exchange_subvols_closed<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    old: Name<'_>,
    new_vol: &BtrfsVolume<B>,
    new: Name<'_>,
) -> Result<(), FsError> {
    let (gen, mut trees) = close_and_open(vol, new_vol).await?;
    let (root_tree, _) = vol.root_tree_root();
    let (old_tree, new_tree) = (vol.fs_tree_id(), new_vol.fs_tree_id());
    // Where in `trees` the items of the new name are.
    let there = trees.len() - 1;

    let old_entry = trees[0].find(old).await?;
    let new_entry = trees[there].find(new).await?;
    if there != 0 && (is_inode(&old_entry) || is_inode(&new_entry)) {
        return Err(FsError::CrossDevice);
    }
    if there == 0 && old_entry.location == new_entry.location {
        return Ok(());
    }
    for (entry, tree, into) in [(&old_entry, new_tree, new.0), (&new_entry, old_tree, old.0)] {
        if is_inode(entry) {
            trees[0].check_not_below(entry, into).await?;
        } else if subvol_holds(vol, root_tree, entry.location.objectid, tree).await? {
            return Err(FsError::InvalidData);
        }
        if !is_inode(entry) && (old_tree, old.0) != (new_tree, new.0) {
            check_may_move(vol, root_tree, entry.location.objectid).await?;
        }
    }
    let old_index = next_dir_index(new_vol, trees[there].root, new.0).await?;
    let new_index = next_dir_index(vol, trees[0].root, old.0).await?;

    // Both names go before either comes back: they may be in one directory.
    let mut root_edits = Vec::new();
    let sides = [
        (&old_entry, 0, (old_tree, old), (new_tree, new, old_index)),
        (
            &new_entry,
            there,
            (new_tree, new),
            (old_tree, old, new_index),
        ),
    ];
    for (entry, tree, from, to) in sides {
        let id = entry.location.objectid;
        let index = if is_inode(entry) {
            trees[tree].stamp(id, None).await?;
            trees[tree].take_ref(id, from.1).await?
        } else {
            move_root_ref(vol, id, from, to, &mut root_edits).await?
        };
        trees[tree].take_entry(from.1, index).await?;
    }
    for (tree, name, index, entry) in [
        (there, new, old_index, &old_entry),
        (0, old, new_index, &new_entry),
    ] {
        if is_inode(entry) {
            let ino = entry.location.objectid;
            trees[tree].give_ref(ino, name, index).await?;
        }
        trees[tree].give_entry(name, index, entry).await?;
    }
    commit_trees(vol, gen, trees, root_edits).await
}

/// `btrfs_rename` of a subvolume: `old`, its name in the subvolume that `vol`
/// is a view of, becomes `new` in that of `new_vol`, which may be another one.
/// An empty directory that has the new name is replaced, a subvolume is not
/// (`Busy`). The caller holds the filesystem's rename lock and the locks of the
/// directories and of the inode replaced, and keeps the transaction closed.
///
/// Boxed out of line, as [`exchange_subvols`] is.
#[inline(never)]
pub(crate) fn rename_subvol<'a, B: BlockDevice + 'static>(
    vol: &'a BtrfsVolume<B>,
    old: Name<'a>,
    new_vol: &'a BtrfsVolume<B>,
    new: Name<'a>,
    opts: RenameOpts,
) -> BoxFut<'a, ()> {
    Box::pin(rename_subvol_closed(vol, old, new_vol, new, opts))
}

async fn rename_subvol_closed<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    old: Name<'_>,
    new_vol: &BtrfsVolume<B>,
    new: Name<'_>,
    opts: RenameOpts,
) -> Result<(), FsError> {
    let (old_tree, new_tree) = (vol.fs_tree_id(), new_vol.fs_tree_id());
    super::check_subvol_name(new.1)?;
    if (old_tree, old) == (new_tree, new) {
        return Ok(());
    }
    let (gen, mut trees) = close_and_open(vol, new_vol).await?;
    let (root_tree, _) = vol.root_tree_root();
    // Where in `trees` the items of the new name are.
    let there = trees.len() - 1;

    let entry = trees[0].find(old).await?;
    if is_inode(&entry) {
        return Err(FsError::NotFound);
    }
    let id = entry.location.objectid;
    let replaced = match trees[there].find(new).await {
        Ok(_) if opts.noreplace => return Err(FsError::AlreadyExists),
        Ok(replaced) => Some(replaced),
        Err(FsError::NotFound) => None,
        Err(error) => return Err(error),
    };
    if subvol_link(vol, old_tree, old, id).await?.is_none() {
        // `BTRFS_EMPTY_SUBVOL_DIR_OBJECTID` does not move: ENOTEMPTY.
        return Err(FsError::Busy);
    }
    if subvol_holds(vol, root_tree, id, new_tree).await? {
        return Err(FsError::InvalidData);
    }
    if (old_tree, old.0) != (new_tree, new.0) {
        check_may_move(vol, root_tree, id).await?;
    }
    let target = match &replaced {
        Some(entry) => {
            let root = trees[there].root;
            Some(prepare_rename_target(new_vol, root, new.0, new.1, entry, true, gen).await?)
        }
        None => None,
    };
    let index = next_dir_index(new_vol, trees[there].root, new.0).await?;

    let mut root_edits = Vec::new();
    let to = (new_tree, new, index);
    let had = move_root_ref(vol, id, (old_tree, old), to, &mut root_edits).await?;
    trees[0].take_entry(old, had).await?;
    let orphan = target.as_ref().and_then(RenameTarget::orphaned);
    if let Some(target) = target {
        trees[there].replace(new, target).await?;
    }
    trees[there].give_entry(new, index, &entry).await?;
    if let Some(owner) = opts.whiteout {
        trees[0].give_whiteout(old, owner).await?;
    }
    commit_trees(vol, gen, trees, root_edits).await?;
    if let Some(ino) = orphan {
        new_vol.retire_inode_number(new_tree, ino);
        new_vol.note_orphan(new_tree, ino);
    }
    Ok(())
}

/// Commit the changes of one or two subvolumes, the first of which `vol` is a
/// view of, and `root_edits` of the root tree in one transaction.
async fn commit_trees<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    gen: u64,
    trees: Vec<Items<'_, B>>,
    root_edits: Vec<Edit>,
) -> Result<(), FsError> {
    let mut alloc = Allocator::build(vol).await?;
    // What the two trees change of the references of blocks. One for both, as
    // Linux has one set of delayed refs for a transaction: they may share
    // blocks, and the second has to count from what the first one did.
    let mut refs = crate::backref::RefOverlay::default();
    let mut commits = Vec::with_capacity(trees.len());
    for items in trees {
        let owner = items.vol.fs_tree_id();
        let (root, level) = items.vol.fs_tree_root();
        let mut cow = PathCow::new_shared(items.vol, gen, root, level, owner).await?;
        cow.state.shared.as_mut().ok_or(FsError::InvalidData)?.refs = core::mem::take(&mut refs);
        let mut out = Box::pin(cow.apply(&mut alloc, &items.edits())).await?;
        refs = core::mem::take(&mut out.refs);
        let commit = fs_commit_from(out, gen, vol.csum_type())?;
        commits.push(ExtraTree { owner, commit });
    }
    let mut commits = commits.into_iter();
    let mut fs = commits.next().ok_or(FsError::InvalidData)?.commit;
    fs.refs = refs;
    commit_txn(
        vol,
        gen,
        alloc,
        Txn {
            chunk_alloc: None,
            fs,
            dropped_data: Vec::new(),
            added_data: Vec::new(),
            added_meta: Vec::new(),
            dropped_meta: Vec::new(),
            new_data: Vec::new(),
            new_csums: BTreeMap::new(),
            root_flags: None,
            extra_trees: commits.collect(),
            root_edits,
            retired_meta: Vec::new(),
            qgroup_create: None,
            qgroup_delete: None,
            qgroup_edits: Vec::new(),
            skip_qgroup_recount: false,
            incompat_flags_add: 0,
        },
    )
    .await
}
