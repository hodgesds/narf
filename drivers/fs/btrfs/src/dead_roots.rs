// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/transaction.c, fs/btrfs/root-tree.c, fs/btrfs/disk-io.c
//   (GPL-2.0-only)
// Written for NARF, 2026-12-25, after those files, from memory of them and not
// from a copy, so no revision is given: finding deleted subvolumes at mount
// (btrfs_find_orphan_roots) and dropping them one after the other in the
// background (btrfs_clean_one_deleted_snapshot, cleaner_kthread). Telling from
// the inode anchors and the mounts whether anything holds a subvolume is NARF's
// own: Linux counts the inodes in its inode table and adds a root to the list
// once the last one is evicted.

//! Deleted subvolumes (Linux `fs_info->dead_roots`).
//!
//! Deleting a subvolume takes its name away and marks its root item
//! ([`crate::write::destroy_subvolume`]). Its tree stays, readable and writable
//! as before, for as long as an inode of it is open or mapped or a mount is
//! rooted in it. After that the reaper gives its blocks back a few at a time
//! ([`crate::write::drop_tree`]), and a mount goes on where the last one
//! stopped.

use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::format;
use crate::orphans::{ORPHAN_ITEM_KEY, ORPHAN_OBJECTID};
use crate::out_of_line::boxed;
use crate::volume::BtrfsVolume;
use crate::write::drop_tree::{self, Step, UpdateAt};
use crate::{btree, roots, tree_checker};

/// References one step of a drop may change ([`drop_tree::drop_step`]): what a
/// commit takes in its stride. The second is for a filesystem without the
/// metadata space for that.
const STEP_BUDGETS: [usize; 2] = [2048, 128];

/// How far a pass over the deleted subvolumes is
/// ([`BtrfsVolume::clean_dead_roots_step`]).
#[derive(Debug, Default)]
pub(crate) struct Pass {
    /// The subvolumes to look at, the next one last; `None` before the first
    /// step.
    left: Option<Vec<u64>>,
    /// The one that is being dropped, the budget of a step, and where the
    /// update of a shared block goes on.
    now: Option<(u64, usize, Option<UpdateAt>)>,
}

impl<B: BlockDevice + 'static> BtrfsVolume<B> {
    /// `btrfs_find_orphan_roots`: the subvolumes whose deletion was not
    /// finished when the filesystem was last written, by the root tree's orphan
    /// items. One of a subvolume that is gone is deleted, if there is room for
    /// that. The caller holds the transaction closed.
    pub(crate) async fn find_dead_roots(&self) -> Result<(), FsError> {
        let (root_tree, _) = self.root_tree_root();
        let mut stale = Vec::new();
        for (key, _) in
            btree::collect_for(self, root_tree, ORPHAN_OBJECTID, ORPHAN_ITEM_KEY).await?
        {
            let id = key.offset;
            match roots::find_root_item(self, root_tree, id).await? {
                None => stale.push(id),
                Some((_, item))
                    if tree_checker::is_fstree(id)
                        && format::le32(&item, roots::ROOT_ITEM_REFS)? == 0 =>
                {
                    let (root, level, flags) = roots::decode_root(&item)?;
                    self.note_subvol_deleted(id, (root, level), flags);
                }
                // Not deleted, or no subvolume: nothing to drop, and no sign of
                // what is wrong.
                Some(_) => {}
            }
        }
        if !stale.is_empty() {
            match drop_tree::forget_orphan_roots(self, &stale).await {
                Ok(()) => {}
                // It does no harm, and a later mount finds it again.
                Err(FsError::NoSpace) if !self.transaction_aborted() => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Drop every deleted subvolume that nothing holds any more
    /// (`btrfs_clean_one_deleted_snapshot`), all steps of a pass one after the
    /// other.
    #[cfg(feature = "kernel-test")]
    pub(crate) async fn clean_dead_roots(&self) {
        let mut pass = Pass::default();
        while self.clean_dead_roots_step(&mut pass).await {
            crate::write::step_break().await;
        }
    }

    /// One transaction of such a pass: a subvolume takes as many as it needs,
    /// and other work runs between them. Whether there is more to do. One that
    /// cannot be dropped keeps its orphan item for the next pass or mount.
    pub(crate) async fn clean_dead_roots_step(&self, pass: &mut Pass) -> bool {
        let [full, small] = STEP_BUDGETS;
        let (id, budget, at) = match pass.now.take() {
            Some(now) => now,
            None => {
                let left = pass.left.get_or_insert_with(|| {
                    let mut ids = self.dead_roots();
                    ids.reverse();
                    ids
                });
                loop {
                    let Some(id) = left.pop() else {
                        return false;
                    };
                    if self.begin_drop(id) {
                        break (id, full, None);
                    }
                }
            }
        };
        // Kept only if the step was: what it did not commit is to do again.
        let mut next_at = at;
        let step = {
            let Ok(_closed) = self.begin_admin().await else {
                return false;
            };
            // Not on a filesystem that takes no writes.
            if !self.admits_admin_writes() {
                return false;
            }
            boxed!(drop_tree::drop_step(self, id, budget, &mut next_at)).await
        };
        match step {
            Ok(Step::Done) => self.forget_dead_root(id),
            Ok(Step::More) => pass.now = Some((id, budget, next_at)),
            // What the steps before freed can be had once their superblock is
            // on the device.
            Err(FsError::NoSpace) if budget != small => {
                if self.sync_to_disk_exclusive().await.is_err() {
                    return false;
                }
                pass.now = Some((id, small, at));
            }
            // Another time, when there is more.
            Err(FsError::NoSpace) => {}
            // The next mount tries again.
            Err(error) => {
                self.forget_dead_root(id);
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "btrfs: deleted subvolume {id} was not dropped ({error:?}); its space stays in use"
                );
            }
        }
        true
    }
}
