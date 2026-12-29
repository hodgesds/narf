// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/ext4/inode.c and fs/ext4/extents.c (`i_data_sem`,
// which keeps a lookup in the block map and a change to it apart), in Linux
// 6.8; see LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/volume/dir_seq.rs at 93caaea6,
// https://github.com/hodgesds/narf (the same check for directories).

//! Reads of a file's block map that a change to the map overlapped.
//!
//! Linux looks a block up with the inode's `i_data_sem` held shared, and
//! changes the map with it held exclusive. NARF fills a page of a file
//! without a lock (`inode_update_lock` is no help: the task that holds it
//! may be waiting for that very page). A fill copies the inode and walks the
//! map from the copy, so what it meets can be from before a change and from
//! after it:
//!
//! - A tree block does not fit the copy: the first key of a leaf moved, or
//!   the block was freed and holds something else. That looks like damage
//!   and is none.
//! - Extents are no longer where the copy leads: a leaf was split, a range
//!   was collapsed, or the blocks were freed. What the read finds, a hole or
//!   a block, may never have been the file's.
//!
//! So a change to tree blocks marks the inode from before its first write
//! until the root that leads to them is in the cached inode ([`Ext2Volume::map_change`], or
//! [`Ext2Volume::map_move`] for the second kind). A read ([`MapRead`]) takes
//! a stamp before it copies the inode, and asks
//! [`Ext2Volume::map_read_done`] about its result. When a change overlapped
//! it, it waits for the change to end and goes again. It can wait, page in
//! hand: a marked change waits for no page of a file.
//!
//! After [`MAP_READ_TRIES`] overlapped tries a read has its turn: the next
//! change waits until it is done, as a writer of `i_data_sem` waits for the
//! readers that came first. A change waits before it is marked and before it
//! writes anything, and a read waits for no `inode_update_lock`, which the
//! change holds.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};

use narf_block::BlockDevice;
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use super::sb_state::ErrorSite;
use super::Ext2Volume;

/// Overlapped tries before changes wait for a read.
pub(crate) const MAP_READ_TRIES: u32 = 3;

/// Changes of one kind: how many are running, and a count bumped as each
/// starts and as it ends.
#[derive(Debug, Default)]
struct Changes {
    active: AtomicU32,
    generation: AtomicU64,
}

impl Changes {
    fn start(&self) {
        self.active.fetch_add(1, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Whether this was the last one running.
    fn end(&self) -> bool {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.active.fetch_sub(1, Ordering::SeqCst) == 1
    }

    /// `None` while one is running.
    fn stamp(&self) -> Option<u64> {
        // The generation first: a change that starts after it was read bumps
        // it before writing anything; one that started before is still
        // counted active.
        let generation = self.generation.load(Ordering::SeqCst);
        (self.active.load(Ordering::SeqCst) == 0).then_some(generation)
    }

    fn none_since(&self, stamp: Option<u64>) -> bool {
        // `read_seqcount_retry`'s `smp_rmb`: the read's loads complete
        // before the generation is loaded again.
        core::sync::atomic::fence(Ordering::Acquire);
        stamp == Some(self.generation.load(Ordering::SeqCst))
    }
}

/// The changes to one inode, and the reads that wait for them to end.
struct Inode {
    /// Every change.
    all: Changes,
    /// Those that move or free what the map leads to.
    moves: Changes,
    waiters: IrqSafeSpinLock<Waiters>,
}

/// Who waits for whom at an inode.
#[derive(Default)]
struct Waiters {
    /// Reads that have their turn, which no new change may overlap.
    turns: u32,
    /// Reads that wait for a change to end, and changes that wait for the
    /// turns to end.
    wakers: TcbChunks<Waker>,
}

impl Waiters {
    fn wait(&mut self, waker: &Waker) {
        if !self.wakers.iter().any(|known| known.will_wake(waker)) {
            self.wakers.push(waker.clone());
        }
    }
}

impl Inode {
    fn wake(&self) {
        let wakers = core::mem::take(&mut self.waiters.lock().wakers);
        for waker in wakers {
            waker.wake();
        }
    }
}

/// The block map changes of a volume, by inode number, for the inodes that a
/// change or a read is busy with.
pub(crate) struct MapChanges {
    /// With the number of [`Held`]s.
    inodes: IrqSafeSpinLock<BTreeMap<u32, (usize, Arc<Inode>)>>,
}

impl Default for MapChanges {
    fn default() -> Self {
        Self {
            inodes: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }
}

impl core::fmt::Debug for MapChanges {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MapChanges")
            .field("busy", &self.inodes.lock().len())
            .finish_non_exhaustive()
    }
}

impl MapChanges {
    fn hold(&self, inode_no: u32) -> Held<'_> {
        let mut inodes = self.inodes.lock();
        let (users, inode) = inodes.entry(inode_no).or_insert_with(|| {
            let inode = Inode {
                all: Changes::default(),
                moves: Changes::default(),
                waiters: IrqSafeSpinLock::new(Waiters::default()),
            };
            (0, Arc::new(inode))
        });
        *users += 1;
        Held {
            changes: self,
            inode_no,
            inode: inode.clone(),
        }
    }

    /// Mark a change, once no read has its turn. One that is part of a
    /// change already marked goes on: `inode_update_lock` lets only one task
    /// at a time change a map.
    async fn change(&self, inode_no: u32, moves: bool) -> MapChange<'_> {
        let held = self.hold(inode_no);
        core::future::poll_fn(|cx| {
            let inode = &held.inode;
            // Checked and marked under the lock, where a read takes its turn.
            let mut waiters = inode.waiters.lock();
            if waiters.turns != 0 && inode.all.active.load(Ordering::SeqCst) == 0 {
                waiters.wait(cx.waker());
                return Poll::Pending;
            }
            inode.all.start();
            if moves {
                inode.moves.start();
            }
            Poll::Ready(())
        })
        .await;
        MapChange { held, moves }
    }
}

/// An inode's changes, for as long as somebody looks at them.
struct Held<'a> {
    changes: &'a MapChanges,
    inode_no: u32,
    inode: Arc<Inode>,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut inodes = self.changes.inodes.lock();
        let Some((users, _)) = inodes.get_mut(&self.inode_no) else {
            return;
        };
        *users -= 1;
        if *users == 0 {
            inodes.remove(&self.inode_no);
        }
    }
}

/// A change to a block map in progress, until dropped.
pub(crate) struct MapChange<'a> {
    held: Held<'a>,
    moves: bool,
}

impl Drop for MapChange<'_> {
    fn drop(&mut self) {
        if self.moves {
            self.held.inode.moves.end();
        }
        if self.held.inode.all.end() {
            self.held.inode.wake();
        }
    }
}

/// A read of a block map, over all its tries.
pub(crate) struct MapRead<'a> {
    held: Held<'a>,
    /// Tries that a change overlapped.
    tries: u32,
    /// When the current try began: the count of changes of each kind.
    all: Option<u64>,
    moves: Option<u64>,
}

impl MapRead<'_> {
    /// Begin a try, before it copies the inode.
    pub(crate) fn begin(&mut self) {
        self.all = self.held.inode.all.stamp();
        self.moves = self.held.inode.moves.stamp();
    }

    /// Count a try that a change overlapped. The last one gives the read its
    /// turn.
    fn overlapped(&mut self) {
        self.tries = self.tries.saturating_add(1);
        if self.tries == MAP_READ_TRIES {
            self.held.inode.waiters.lock().turns += 1;
        }
    }
}

impl Drop for MapRead<'_> {
    fn drop(&mut self) {
        if self.tries < MAP_READ_TRIES {
            return;
        }
        let last = {
            let mut waiters = self.held.inode.waiters.lock();
            waiters.turns -= 1;
            waiters.turns == 0
        };
        if last {
            self.held.inode.wake();
        }
    }
}

/// Why a block could not be looked up.
#[derive(Debug)]
pub(crate) struct MapError {
    pub(crate) error: FsError,
    /// The damage to record, when that is what it is.
    pub(crate) site: Option<ErrorSite>,
}

impl From<FsError> for MapError {
    fn from(error: FsError) -> Self {
        Self { error, site: None }
    }
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// Mark the block map of `inode_no` as changing until the guard drops.
    /// The caller holds `inode_update_lock`, and waits for no page of a file
    /// meanwhile. Waits first for the reads that have their turn.
    pub(crate) async fn map_change(&self, inode_no: u32) -> MapChange<'_> {
        self.map_changes.change(inode_no, false).await
    }

    /// [`Self::map_change`] for a change that moves mapped blocks to another
    /// tree block or another place in the file, or frees them.
    pub(crate) async fn map_move(&self, inode_no: u32) -> MapChange<'_> {
        self.map_changes.change(inode_no, true).await
    }

    /// A read of the map, which has to [begin](MapRead::begin) each try.
    pub(crate) fn map_read(&self, inode_no: u32) -> MapRead<'_> {
        MapRead {
            held: self.map_changes.hold(inode_no),
            tries: 0,
            all: None,
            moves: None,
        }
    }

    /// What a try of `read` found, or `None` when the read has to go again:
    /// it found something and a move overlapped it, or it met what looks
    /// like damage and any change did. Returns that once the change has
    /// ended. Damage that no change explains is recorded
    /// (`ext4_error_inode`).
    pub(crate) async fn map_read_done<T>(
        &self,
        read: &mut MapRead<'_>,
        found: Result<T, MapError>,
    ) -> Result<Option<T>, FsError> {
        let inode = read.held.inode.clone();
        match found {
            Ok(found) if inode.moves.none_since(read.moves) => return Ok(Some(found)),
            Ok(_) => {}
            Err(failed) => {
                let damage = matches!(failed.error, FsError::Corrupted | FsError::BadChecksum);
                if !damage || inode.all.none_since(read.all) {
                    return Err(self.record_map_error(failed).await);
                }
            }
        }
        let count = inode.all.generation.load(Ordering::SeqCst);
        read.overlapped();
        core::future::poll_fn(|cx| {
            let mut waiters = inode.waiters.lock();
            // Under the lock: the change that ends takes the waiters after
            // it has stopped counting. When the next one runs already, the
            // one waited for has still ended.
            if inode.all.active.load(Ordering::SeqCst) == 0
                || inode.all.generation.load(Ordering::SeqCst) != count
            {
                return Poll::Ready(());
            }
            waiters.wait(cx.waker());
            Poll::Pending
        })
        .await;
        Ok(None)
    }

    /// Record the damage a lookup met, for a caller that no change can
    /// overlap. Returns the lookup's error.
    pub(super) async fn record_map_error(&self, failed: MapError) -> FsError {
        if let Some(site) = failed.site {
            self.fs_error(site).await;
        }
        failed.error
    }
}
