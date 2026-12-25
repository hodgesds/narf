// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/extent-tree.c (GPL-2.0-only)
// Written for NARF, 2026-12-25, after that file, from memory of it and not from
// a copy, so no revision is given: the walk that drops a subvolume's tree
// (btrfs_drop_snapshot, walk_down_tree, walk_up_tree, do_walk_down with its
// update of the back references of shared blocks, check_ref_exists).
// Its two stages are two walks here, each over a stack of its own, a step
// starts from the root item's progress every time as Linux does after a
// restart, and the reference changes go through `backref::RefOverlay`.

//! Dropping the tree of a deleted subvolume (Linux `btrfs_drop_snapshot`).
//!
//! The walk goes down to the first block that is not dropped yet. A block that
//! only this tree refers to is freed after what it refers to. A block that a
//! snapshot has as well only loses this tree's reference; if this tree made
//! it, the blocks and extents below it are recorded under its owner's name, and
//! are recorded under the block's own first (`FULL_BACKREF`): the owner is
//! about to be gone.
//!
//! The tree itself is never written. How far the walk came is in the root item
//! (`drop_progress`, `drop_level`), committed with what it freed.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::{commit_txn, flush_batch, unchanged_fs_commit, Edit, Txn, HDR_OWNER};
use crate::allocator::Allocator;
use crate::backref::{child_refs, Dropped, RefKind, RefOverlay, Target, BLOCK_FLAG_FULL_BACKREF};
use crate::btree;
use crate::format::{self, le32, le64, BtrfsKey};
use crate::orphans;
use crate::out_of_line::boxed;
use crate::roots;
use crate::volume::BtrfsVolume;

/// `btrfs_root_item.drop_progress` and `drop_level`.
const ROOT_ITEM_DROP_PROGRESS: usize = 220;
const ROOT_ITEM_DROP_LEVEL: usize = 237;

/// The end of the fields a deletion changes.
pub(super) const ROOT_ITEM_DROP_END: usize = ROOT_ITEM_DROP_LEVEL + 1;

/// Mark a root item deleted, with nothing of its tree dropped yet
/// (`btrfs_delete_subvolume`). Returns its flags, `BTRFS_ROOT_SUBVOL_DEAD`
/// among them.
pub(super) fn mark_deleted(root_item: &mut [u8]) -> Result<u64, FsError> {
    let flags = le64(root_item, roots::ROOT_ITEM_FLAGS)? | format::ROOT_SUBVOL_DEAD;
    let changed = root_item
        .get_mut(roots::ROOT_ITEM_FLAGS..ROOT_ITEM_DROP_END)
        .ok_or(FsError::InvalidData)?;
    // Flags, references, progress and level are one after the other.
    changed.fill(0);
    changed[..8].copy_from_slice(&flags.to_le_bytes());
    Ok(flags)
}

/// Whether part of the tree a root item names is freed already.
pub(super) fn is_dropping(root_item: &[u8]) -> Result<bool, FsError> {
    Ok(le64(root_item, ROOT_ITEM_DROP_PROGRESS)? != 0)
}

/// Where a walk goes on: the key of the next child pointer, and the level of
/// its node (`drop_progress` and `drop_level`).
type Progress = (BtrfsKey, u8);

/// Where the update of a shared block's back references is to go on
/// (`walk_control.update_progress`). It is kept in memory only; without it the
/// update starts over, over blocks that are updated already.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UpdateAt {
    /// The shared block. Somebody else may let go of it between two steps,
    /// and then it is not updated any further.
    block: u64,
    next: Progress,
}

/// How a step ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// There is more to drop.
    More,
    /// The subvolume is gone, root item and all.
    Done,
}

/// A block on the walk's path, and the child it is at.
struct Frame {
    addr: u64,
    node: Arc<Vec<u8>>,
    level: u8,
    slot: usize,
    full: bool,
}

impl Frame {
    fn owner(&self) -> Result<u64, FsError> {
        le64(&self.node, HDR_OWNER)
    }

    /// The child pointer it is at, if it is a node with one left.
    fn child(&self) -> Result<Option<(u64, u64)>, FsError> {
        if self.level == 0 || self.slot >= btree::nritems(&self.node)? as usize {
            return Ok(None);
        }
        Ok(Some((
            btree::internal_blockptr(&self.node, self.slot)?,
            btree::internal_ptr_gen(&self.node, self.slot)?,
        )))
    }

    fn target(&self) -> Target {
        Target::TreeBlock {
            bytenr: self.addr,
            level: self.level,
        }
    }

    /// Go to the child that has `key`.
    fn seek(&mut self, key: &BtrfsKey) -> Result<(), FsError> {
        let n = btree::nritems(&self.node)? as usize;
        self.slot = btree::internal_child_slot(&self.node, n, key)?;
        Ok(())
    }
}

struct Walk<'a, B: BlockDevice + 'static> {
    vol: &'a BtrfsVolume<B>,
    extent_root: u64,
    /// The subvolume.
    id: u64,
    /// The transaction a snapshot was made in: it owns no older block
    /// (`btrfs_root_origin_generation`).
    origin: u64,
    refs: RefOverlay,
    freed: Vec<(u64, u8)>,
    /// References changed and blocks read, and how many a step may.
    spent: usize,
    budget: usize,
    /// The step got further than where it started: it may end.
    moved: bool,
    /// The step goes on from the root item's progress, and no child that the
    /// tree still holds was met yet (`walk_control.restarted`).
    resumed: bool,
    update_at: &'a mut Option<UpdateAt>,
}

impl<B: BlockDevice + 'static> Walk<'_, B> {
    fn is_spent(&self) -> bool {
        self.moved && self.spent >= self.budget
    }

    /// `(references, FULL_BACKREF)` of a tree block that is referred to.
    async fn info(&mut self, bytenr: u64, level: u8) -> Result<(u64, bool), FsError> {
        self.spent += 1;
        let target = Target::TreeBlock { bytenr, level };
        let (refs, flags) = self.refs.info(self.vol, self.extent_root, target).await?;
        if refs == 0 {
            return Err(FsError::InvalidData);
        }
        Ok((refs, flags & BLOCK_FLAG_FULL_BACKREF != 0))
    }

    /// The reference by which the tree holds a child of `parent`, or its root.
    fn held_by(&self, parent: Option<&Frame>) -> Result<RefKind, FsError> {
        match parent {
            Some(parent) if parent.full => Ok(RefKind::SharedBlock {
                parent: parent.addr,
            }),
            // A block of another tree that nothing else holds has its
            // children under its own name.
            Some(parent) if parent.owner()? != self.id => Err(FsError::InvalidData),
            _ => Ok(RefKind::Tree { root: self.id }),
        }
    }

    /// `walk_down_proc` in the update stage: put what the block `frame`
    /// refers to under the block's name instead of its owner's.
    async fn update_block(&mut self, frame: &mut Frame) -> Result<(), FsError> {
        if frame.full {
            return Ok(());
        }
        let (vol, ext) = (self.vol, self.extent_root);
        for (target, kind) in child_refs(&frame.node, frame.addr, self.id, true)? {
            self.refs.add(vol, ext, target, kind).await?;
            self.spent += 1;
        }
        for (target, kind) in child_refs(&frame.node, frame.addr, self.id, false)? {
            if self.refs.drop_ref(vol, ext, target, kind).await? != Dropped::Remaining {
                return Err(FsError::InvalidData);
            }
            self.spent += 1;
        }
        self.refs
            .set_full_backref(vol, ext, frame.addr, frame.level)
            .await?;
        frame.full = true;
        self.moved = true;
        Ok(())
    }

    /// The update stage: `update_block` for the shared block `top` and every
    /// block below it that the subvolume made. Whether it is through; if not,
    /// `update_at` says where to go on.
    async fn update_shared(&mut self, mut top: Frame) -> Result<bool, FsError> {
        self.update_block(&mut top).await?;
        let block = top.addr;
        let resume = self.update_at.take().filter(|at| at.block == block);
        let mut path = alloc::vec![top];
        if let Some((key, level)) = resume.map(|at| at.next) {
            while let Some(at) = path.last_mut() {
                at.seek(&key)?;
                if at.level <= level {
                    break;
                }
                let next = self.read_child(at).await?;
                path.push(next);
            }
        }
        while let Some(at) = path.last_mut() {
            let Some((bytenr, gen)) = at.child()? else {
                path.pop();
                if let Some(parent) = path.last_mut() {
                    parent.slot += 1;
                }
                continue;
            };
            if self.is_spent() {
                *self.update_at = Some(UpdateAt {
                    block,
                    next: (btree::internal_key(&at.node, at.slot)?, at.level),
                });
                return Ok(false);
            }
            self.moved = true;
            let full = self.info(bytenr, at.level - 1).await?.1;
            if gen <= self.origin || (at.level == 1 && full) {
                at.slot += 1;
                continue;
            }
            let mut child = self.read_child(at).await?;
            if child.owner()? != self.id {
                at.slot += 1;
                continue;
            }
            self.update_block(&mut child).await?;
            path.push(child);
        }
        Ok(true)
    }

    /// The child `parent` is at, checked against its pointer.
    async fn read_child(&mut self, parent: &Frame) -> Result<Frame, FsError> {
        let (addr, _) = parent.child()?.ok_or(FsError::InvalidData)?;
        let level = parent.level - 1;
        let (_, full) = self.info(addr, level).await?;
        let node = btree::read_child_shared(self.vol, &parent.node, parent.slot).await?;
        Ok(Frame {
            addr,
            node,
            level,
            slot: 0,
            full,
        })
    }

    /// `do_walk_down` for the block `frame`, a child of `parent`. The block
    /// itself if nothing but this tree holds it: it is to be walked. Else the
    /// tree's reference to it is dropped, or, with the budget spent in the
    /// update of its back references, `Visit::Unfinished`.
    async fn visit(
        &mut self,
        parent: Option<&Frame>,
        frame: Frame,
        gen: u64,
    ) -> Result<Visit, FsError> {
        let (refs, full) = self.info(frame.addr, frame.level).await?;
        let held = self.held_by(parent)?;
        // An older kernel may have let go of the next blocks already and not
        // have recorded it: what is left of them is somebody else's.
        if self.resumed && parent.is_some() {
            let (vol, ext) = (self.vol, self.extent_root);
            if !self.refs.holds(vol, ext, frame.target(), held).await? {
                self.moved = true;
                return Ok(Visit::Dropped);
            }
            self.resumed = false;
        }
        if refs == 1 {
            return Ok(Visit::Walk(frame));
        }
        let target = frame.target();
        let ours = frame.owner()? == self.id && gen > self.origin;
        if ours && !(frame.level == 0 && full) && !self.update_shared(frame).await? {
            return Ok(Visit::Unfinished);
        }
        self.spent += 1;
        self.moved = true;
        match self
            .refs
            .drop_ref(self.vol, self.extent_root, target, held)
            .await?
        {
            Dropped::Remaining => Ok(Visit::Dropped),
            Dropped::Last => Err(FsError::InvalidData),
        }
    }

    /// `walk_up_proc`: free the block `frame`, a child of `parent`, whose own
    /// children are dropped; a leaf's extents go here.
    async fn free(&mut self, parent: Option<&Frame>, frame: &Frame) -> Result<(), FsError> {
        let (vol, ext) = (self.vol, self.extent_root);
        if frame.level == 0 {
            for (target, kind) in child_refs(&frame.node, frame.addr, frame.owner()?, frame.full)? {
                self.spent += 1;
                if self.refs.drop_ref(vol, ext, target, kind).await? == Dropped::Last {
                    if let Target::Data { bytenr, len } = target {
                        self.refs.released_data.push((bytenr, len));
                    }
                }
            }
        }
        let body = self.refs.body(vol, ext, frame.target()).await?;
        let held = self.held_by(parent)?;
        if self.refs.drop_ref(vol, ext, frame.target(), held).await? != Dropped::Last {
            return Err(FsError::InvalidData);
        }
        // The commit's freed-block path deletes the item and returns the
        // space; the state before is for its audit.
        self.refs.freed_bodies.insert(frame.addr, body);
        self.refs.full_released.insert(frame.addr);
        self.refs.forget(&BtrfsKey::new(
            frame.addr,
            format::METADATA_ITEM_KEY,
            u64::from(frame.level),
        ));
        self.freed.push((frame.addr, frame.level));
        self.spent += 1;
        self.moved = true;
        Ok(())
    }

    /// Walk the tree at `root` on from `from`, the root item's progress. Where
    /// the next step starts, or `None`: nothing is left.
    async fn run(
        &mut self,
        (root, level): (u64, u8),
        from: Option<Progress>,
    ) -> Result<Option<Progress>, FsError> {
        let node = self.vol.read_node_shared(root).await?;
        if btree::level(&node)? != level {
            return Err(FsError::InvalidData);
        }
        let full = self.info(root, level).await?.1;
        let frame = Frame {
            addr: root,
            node,
            level,
            slot: 0,
            full,
        };
        let gen = le64(&frame.node, super::HDR_GENERATION)?;
        let mut path = match self.visit(None, frame, gen).await? {
            Visit::Walk(frame) => alloc::vec![frame],
            Visit::Dropped => return Ok(None),
            // No key says "at the root"; an update that spent a step's budget
            // is kept, and the next step goes through what is updated.
            Visit::Unfinished => return Ok(from.or(Some((BtrfsKey::new(0, 0, 0), level.max(1))))),
        };
        if let Some((key, drop_level)) = from.filter(|(key, _)| key.objectid != 0) {
            while let Some(at) = path.last_mut() {
                at.seek(&key)?;
                if at.level <= drop_level {
                    break;
                }
                let next = self.read_child(at).await?;
                if self.info(next.addr, next.level).await?.0 != 1 {
                    return Err(FsError::InvalidData);
                }
                path.push(next);
            }
        }
        loop {
            let Some(at) = path.last() else {
                return Ok(None);
            };
            let Some((_, gen)) = at.child()? else {
                let Some(done) = path.pop() else {
                    return Ok(None);
                };
                self.free(path.last(), &done).await?;
                if let Some(parent) = path.last_mut() {
                    parent.slot += 1;
                }
                continue;
            };
            let here = (btree::internal_key(&at.node, at.slot)?, at.level);
            if self.is_spent() {
                return Ok(Some(here));
            }
            let child = self.read_child(at).await?;
            match self.visit(path.last(), child, gen).await? {
                Visit::Walk(child) => path.push(child),
                Visit::Dropped => {
                    if let Some(at) = path.last_mut() {
                        at.slot += 1;
                    }
                }
                Visit::Unfinished => return Ok(Some(here)),
            }
        }
    }
}

/// What became of a block the walk came to.
enum Visit {
    /// Only this tree holds it: it is walked and freed.
    Walk(Frame),
    /// Others hold it: this tree does not any more.
    Dropped,
    /// Others hold it, and the step ended before this tree could let go.
    Unfinished,
}

/// A transaction that changes the root tree and the references in `refs`
/// only.
fn admin_txn<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    refs: RefOverlay,
    freed: Vec<(u64, u8)>,
    root_edits: Vec<Edit>,
    qgroup_delete: Option<u64>,
) -> Txn {
    let mut fs = unchanged_fs_commit(vol);
    fs.refs = refs;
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
        extra_trees: Vec::new(),
        root_edits,
        retired_meta: freed,
        qgroup_create: None,
        qgroup_delete,
        qgroup_edits: Vec::new(),
        skip_qgroup_recount: false,
        incompat_flags_add: 0,
    }
}

/// One transaction of the drop of the deleted subvolume `id`: about `budget`
/// changes of references from where its root item says. The caller holds the
/// transaction closed and has made sure that nothing uses the subvolume.
pub(crate) async fn drop_step<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    id: u64,
    budget: usize,
    update_at: &mut Option<UpdateAt>,
) -> Result<Step, FsError> {
    // What was written to it up to the end is in the open transaction.
    flush_batch(vol).await?;
    let (root_tree, _) = vol.root_tree_root();
    let Some((root_key, mut item)) = roots::find_root_item(vol, root_tree, id).await? else {
        return Ok(Step::Done);
    };
    if le32(&item, roots::ROOT_ITEM_REFS)? != 0 {
        return Err(FsError::InvalidData);
    }
    let (root, level, _) = roots::decode_root(&item)?;
    let progress = BtrfsKey::decode(&item, ROOT_ITEM_DROP_PROGRESS)?;
    let from = (progress.objectid != 0).then_some((progress, item[ROOT_ITEM_DROP_LEVEL]));
    if from.is_some_and(|(_, drop_level)| drop_level == 0 || drop_level > level) {
        return Err(FsError::InvalidData);
    }
    let (extent_root, _) = roots::find_root(vol, root_tree, format::EXTENT_TREE_OBJECTID).await?;
    let mut walk = Walk {
        vol,
        extent_root,
        id,
        origin: root_key.offset,
        refs: RefOverlay::default(),
        freed: Vec::new(),
        spent: 0,
        budget,
        moved: false,
        resumed: from.is_some(),
        update_at,
    };
    let next = boxed!(walk.run((root, level), from)).await?;
    let (refs, freed) = (walk.refs, walk.freed);

    let mut root_edits = alloc::vec![Edit::Delete(root_key)];
    if let Some((key, drop_level)) = next {
        if key.objectid != 0 {
            let at = ROOT_ITEM_DROP_PROGRESS;
            item[at..at + 8].copy_from_slice(&key.objectid.to_le_bytes());
            item[at + 8] = key.item_type;
            item[at + 9..at + 17].copy_from_slice(&key.offset.to_le_bytes());
            item[ROOT_ITEM_DROP_LEVEL] = drop_level;
        }
        root_edits.push(Edit::Upsert(root_key, item));
    } else {
        // `btrfs_del_root` and `btrfs_del_orphan_item`.
        let orphan = orphans::key(id);
        if btree::find_item(vol, root_tree, &orphan).await?.is_some() {
            root_edits.push(Edit::Delete(orphan));
        }
    }
    let done = next.is_none();
    let gen = vol
        .superblock()
        .generation
        .checked_add(1)
        .ok_or(FsError::InvalidData)?;
    let alloc = Allocator::build(vol).await?;
    let txn = admin_txn(vol, refs, freed, root_edits, done.then_some(id));
    commit_txn(vol, gen, alloc, txn).await?;
    Ok(if done { Step::Done } else { Step::More })
}

/// Delete the root tree's orphan items of `ids`, subvolumes that are gone.
pub(crate) async fn forget_orphan_roots<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ids: &[u64],
) -> Result<(), FsError> {
    flush_batch(vol).await?;
    let gen = vol
        .superblock()
        .generation
        .checked_add(1)
        .ok_or(FsError::InvalidData)?;
    let alloc = Allocator::build(vol).await?;
    let edits = ids
        .iter()
        .map(|&id| Edit::Delete(orphans::key(id)))
        .collect();
    let txn = admin_txn(vol, RefOverlay::default(), Vec::new(), edits, None);
    commit_txn(vol, gen, alloc, txn).await
}
