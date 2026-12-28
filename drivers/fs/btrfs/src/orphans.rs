// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux's orphan-inode lifetime: unlink changes names, final eviction frees
//! data. The on-disk record makes the same distinction survive a crash.

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::{btree, format::BtrfsKey, volume::BtrfsVolume};

pub(crate) const ORPHAN_OBJECTID: u64 = (-5i64) as u64;
pub(crate) const ORPHAN_ITEM_KEY: u8 = 48;

/// Steps of an orphan's eviction one operation takes on
/// ([`BtrfsVolume::reap_orphans`]): 64 steps of 16 extent items.
const REAP_STEP_BUDGET: usize = 64;

/// Steps of an eviction one join of the transaction takes
/// ([`BtrfsVolume::run_delayed_iputs`]).
const EVICT_STEPS_PER_JOIN: usize = 4;

/// Orphans a pass of the delayed iputs reads from the set at a time.
const PASS_BATCH: usize = 128;

/// Orphans waiting beyond which an unlink helps evict others' too
/// ([`BtrfsVolume::evict_unlinked`]).
pub(crate) const ORPHAN_BACKLOG: usize = 256;

/// Others' orphans one unlink evicts once the backlog is past
/// [`ORPHAN_BACKLOG`]: more than the one orphan an unlink adds, so the
/// backlog of orphans nothing holds shrinks while a mass delete runs.
const HELP_EVICTIONS: usize = 2;

/// Orphans an unlink looks at for ones nothing holds (deleted files still
/// open stay in the set and are passed over).
const HELP_SCAN: usize = 32;

/// How one eviction went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evicted {
    /// The orphan is gone.
    Done,
    /// Something holds it (a handle, a mapping, another eviction), or its
    /// tree takes no writes; its last reference wakes the reaper.
    Held,
    /// Its eviction failed; the item stays for the next pass or mount.
    Failed,
    /// The filesystem stopped taking writes (read-only, frozen, the task
    /// killed): the pass ends.
    Stopped,
}

pub(crate) fn key(ino: u64) -> BtrfsKey {
    BtrfsKey::new(ORPHAN_OBJECTID, ORPHAN_ITEM_KEY, ino)
}

impl<B: BlockDevice + 'static> BtrfsVolume<B> {
    /// Discover persisted orphans when opening a writable subvolume. Live
    /// nodes on other views of this core still pin their inode anchors.
    pub(crate) async fn recover_orphans(&self) -> Result<(), FsError> {
        if self.admits_admin_writes() {
            let _op = self.begin_admin().await?;
            alloc::boxed::Box::pin(self.find_dead_roots()).await?;
        }
        if !self.admits_writes() {
            return Ok(());
        }
        let _op = self.begin_admin().await?;
        let (root, _) = self.fs_tree_root();
        for (key, body) in btree::collect_for(self, root, ORPHAN_OBJECTID, ORPHAN_ITEM_KEY).await? {
            if !body.is_empty() {
                return Err(FsError::InvalidData);
            }
            self.note_orphan(self.fs_tree_id(), key.offset);
        }
        let had_orphans = self.orphan_count() != 0;
        // At mount, evict them whole, as Linux `btrfs_orphan_cleanup` does.
        self.reap_orphans_budget(usize::MAX).await?;
        if had_orphans {
            self.sync_to_disk().await?;
        }
        Ok(())
    }

    /// Evict the orphan `(tree, ino)` whole if nothing holds it (Linux
    /// `btrfs_evict_inode` at the last `iput`): a few steps per join of the
    /// running transaction (`evict_refill_and_join`), so commits and other
    /// operations run between its steps. The claim
    /// ([`Self::claim_for_eviction`]) makes it the only eviction of that
    /// inode; evictions of different inodes run side by side, as Linux's
    /// unlinking tasks evict theirs.
    async fn evict_orphan(&self, tree: u64, ino: u64) -> Evicted {
        // Claimed once for the whole eviction: a claim moves the counter
        // every lookup in flight restarts on (`lookup_child`), so claiming
        // per step would restart them all the way through a large file's
        // eviction. Nothing can open the inode meanwhile — it has no name —
        // but a lookup that resolved the name before the unlink, which the
        // moved counter sends back to the tree.
        if !self.claim_for_eviction(tree, ino) {
            return Evicted::Held;
        }
        let view = Self::view_for_tree(self.core(), tree);
        // With a deleted subvolume that is being dropped its inodes go too.
        if !view.supports_writes() || view.subvol_is_dropped(tree) {
            self.end_eviction(tree, ino);
            return Evicted::Held;
        }
        loop {
            let step = {
                let Ok(_joined) = view.begin_data_op().await else {
                    self.end_eviction(tree, ino);
                    return Evicted::Stopped;
                };
                if !view.admits_writes() {
                    self.end_eviction(tree, ino);
                    return Evicted::Stopped;
                }
                crate::write::reclaim_orphan_steps(&view, ino, EVICT_STEPS_PER_JOIN).await
            };
            match step {
                Ok(true) => {
                    self.forget_orphan(tree, ino);
                    self.note_orphan_evicted();
                    return Evicted::Done;
                }
                Ok(false) => crate::write::step_break().await,
                // An orphan that cannot be evicted (a name or entry its
                // eviction must refuse, an error) keeps its item for the
                // next pass or the next mount.
                Err(_) => {
                    self.end_eviction(tree, ino);
                    self.note_orphan_failed();
                    return Evicted::Failed;
                }
            }
        }
    }

    /// The delayed iputs (Linux `btrfs_run_delayed_iputs`): evict every
    /// orphan no handle or mapping holds any more, from outside any
    /// operation — before a `syncfs`, and in the background reaper
    /// ([`Self::run_delayed_iputs_waiting`]). One pass at a time; this one
    /// returns at once if another is running. An orphan still held is
    /// passed over: its last reference wakes the reaper.
    pub(crate) async fn run_delayed_iputs(&self) {
        let Some(reaper) = self.try_reaper() else {
            return;
        };
        self.delayed_iputs_pass().await;
        drop(reaper);
    }

    /// [`Self::run_delayed_iputs`] for the background reaper: waits for a
    /// pass already running to end and then makes its own, so an inode
    /// whose last reference went after that pass looked at it is not left
    /// behind until something else wakes the reaper.
    pub(crate) async fn run_delayed_iputs_waiting(&self) {
        let Ok(reaper) = self.reaper_lock().await else {
            return;
        };
        self.delayed_iputs_pass().await;
        drop(reaper);
    }

    /// One pass over the orphans, [`PASS_BATCH`] at a time in `(tree, ino)`
    /// order: the set is never copied whole, so a backlog of millions costs
    /// the pass a bounded buffer and the set's lock a bounded hold.
    async fn delayed_iputs_pass(&self) {
        let mut after = None;
        loop {
            let batch = self.orphans_after(after, PASS_BATCH);
            let Some(&last) = batch.last() else {
                return;
            };
            after = Some(last);
            for (tree, ino) in batch {
                if self.evict_orphan(tree, ino).await == Evicted::Stopped {
                    return;
                }
            }
        }
    }

    /// The end of an unlink, an rmdir or a rename that replaced a name,
    /// outside its locks and its transaction join (Linux `do_unlinkat`'s
    /// `iput` after `inode_unlock`): evict the inodes in `victims` that it
    /// left without links if nothing holds them any more (otherwise their
    /// last reference queues them for the reaper). With more than
    /// [`ORPHAN_BACKLOG`] orphans waiting, it also evicts up to
    /// [`HELP_EVICTIONS`] others, so a mass delete whose inodes the reaper
    /// has not caught up with cannot outrun reclamation without bound
    /// (Linux evicts in the unlinking task; the throttled
    /// `btrfs_end_transaction` runs the delayed iputs).
    pub(crate) async fn evict_unlinked(&self, victims: &[u64]) {
        let tree = self.fs_tree_id();
        for &ino in victims {
            if self.is_orphan(tree, ino) && self.evict_orphan(tree, ino).await == Evicted::Stopped {
                return;
            }
        }
        if self.orphan_count() <= ORPHAN_BACKLOG {
            return;
        }
        let mut evicted = 0;
        for (tree, ino) in self.orphans_after(None, HELP_SCAN) {
            match self.evict_orphan(tree, ino).await {
                Evicted::Done => evicted += 1,
                Evicted::Stopped => return,
                Evicted::Held | Evicted::Failed => {}
            }
            if evicted == HELP_EVICTIONS {
                return;
            }
        }
    }

    pub(crate) async fn reap_orphans(&self) -> Result<(), FsError> {
        self.reap_orphans_budget(REAP_STEP_BUDGET).await
    }

    /// [`Self::reap_orphans`], each orphan's eviction taking at most `budget`
    /// steps that keep its inode: a large file's eviction goes on over the
    /// operations that follow, with other work between, as Linux evicts in
    /// transactions other work runs between.
    pub(crate) async fn reap_orphans_budget(&self, budget: usize) -> Result<(), FsError> {
        // Operations run side by side and each reaps on its way in; one at a
        // time evicts, and the others go on with their own work.
        let Some(_reaper) = self.try_reaper() else {
            return Ok(());
        };
        let mut first_error = None;
        let mut after = None;
        loop {
            let batch = self.orphans_after(after, PASS_BATCH);
            let Some(&last) = batch.last() else {
                break;
            };
            after = Some(last);
            for (tree, ino) in batch {
                let view = Self::view_for_tree(self.core(), tree);
                if !view.supports_writes() || view.subvol_is_dropped(tree) {
                    continue;
                }
                if !self.claim_for_eviction(tree, ino) {
                    continue;
                }
                let reclaimed = crate::write::reclaim_orphan_steps(&view, ino, budget).await;
                match reclaimed {
                    Ok(true) => {
                        self.forget_orphan(tree, ino);
                        self.note_orphan_evicted();
                    }
                    Ok(false) => self.end_eviction(tree, ino),
                    // As in `run_delayed_iputs`: one orphan's failure does
                    // not abandon the rest. The first error still reaches
                    // the caller (mount recovery, an out-of-space retry)
                    // once every orphan has had its pass.
                    Err(error) => {
                        self.end_eviction(tree, ino);
                        self.note_orphan_failed();
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
