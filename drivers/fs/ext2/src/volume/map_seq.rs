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
//! [`Ext2Volume::map_move`] for the second kind). A read takes a stamp
//! before it copies the inode, and asks [`Ext2Volume::map_read_done`] about
//! its result. When a change overlapped it, it waits for the change to end
//! and goes again. It can wait, page in hand: a marked change waits for no
//! page of a file.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};

use narf_block::BlockDevice;
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use super::sb_state::ErrorSite;
use super::Ext2Volume;

/// Buckets inodes are hashed to by number.
const BUCKETS: usize = 64;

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

/// The changes to the inodes of one bucket, and the reads that wait for
/// them to end.
struct Bucket {
    /// Every change.
    all: Changes,
    /// Those that move or free what the map leads to.
    moves: Changes,
    waiters: IrqSafeSpinLock<Vec<Waker>>,
}

/// The block map changes of a volume, by inode number (hashed: a change to
/// another inode in the bucket can send a read round again). On the heap, as a
/// volume is put together on the kernel stack.
pub(crate) struct MapChanges {
    /// [`BUCKETS`] of them.
    buckets: Box<[Bucket]>,
}

impl Default for MapChanges {
    fn default() -> Self {
        Self {
            buckets: (0..BUCKETS)
                .map(|_| Bucket {
                    all: Changes::default(),
                    moves: Changes::default(),
                    waiters: IrqSafeSpinLock::new(Vec::new()),
                })
                .collect(),
        }
    }
}

impl core::fmt::Debug for MapChanges {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let active = |bucket: &Bucket| u64::from(bucket.all.active.load(Ordering::Relaxed));
        f.debug_struct("MapChanges")
            .field("active", &self.buckets.iter().map(active).sum::<u64>())
            .finish_non_exhaustive()
    }
}

impl MapChanges {
    fn bucket(&self, inode_no: u32) -> &Bucket {
        &self.buckets[inode_no as usize % BUCKETS]
    }
}

/// A change to a block map in progress, until dropped.
pub(crate) struct MapChange<'a> {
    bucket: &'a Bucket,
    moves: bool,
}

impl Drop for MapChange<'_> {
    fn drop(&mut self) {
        if self.moves {
            self.bucket.moves.end();
        }
        if self.bucket.all.end() {
            let waiters = core::mem::take(&mut *self.bucket.waiters.lock());
            for waiter in waiters {
                waiter.wake();
            }
        }
    }
}

/// When a read of a block map began.
#[derive(Copy, Clone, Debug)]
pub(crate) struct MapStamp {
    all: Option<u64>,
    moves: Option<u64>,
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
    /// meanwhile.
    pub(crate) fn map_change(&self, inode_no: u32) -> MapChange<'_> {
        let bucket = self.map_changes.bucket(inode_no);
        bucket.all.start();
        MapChange {
            bucket,
            moves: false,
        }
    }

    /// [`Self::map_change`] for a change that moves mapped blocks to another
    /// tree block or another place in the file, or frees them.
    pub(crate) fn map_move(&self, inode_no: u32) -> MapChange<'_> {
        let bucket = self.map_changes.bucket(inode_no);
        bucket.all.start();
        bucket.moves.start();
        MapChange {
            bucket,
            moves: true,
        }
    }

    /// Start a read of the map, before it copies the inode.
    pub(crate) fn map_read_stamp(&self, inode_no: u32) -> MapStamp {
        let bucket = self.map_changes.bucket(inode_no);
        MapStamp {
            all: bucket.all.stamp(),
            moves: bucket.moves.stamp(),
        }
    }

    /// The result of a read stamped `stamp`, or `None` when the read has to
    /// go again: it found something and a move overlapped it, or it met
    /// what looks like damage and any change did. Returns that once the
    /// change has ended. Damage that no change explains is recorded
    /// (`ext4_error_inode`).
    pub(crate) async fn map_read_done<T>(
        &self,
        inode_no: u32,
        stamp: MapStamp,
        read: Result<T, MapError>,
    ) -> Result<Option<T>, FsError> {
        let bucket = self.map_changes.bucket(inode_no);
        match read {
            Ok(found) if bucket.moves.none_since(stamp.moves) => return Ok(Some(found)),
            Ok(_) => {}
            Err(failed) => {
                let damage = matches!(failed.error, FsError::Corrupted | FsError::BadChecksum);
                if !damage || bucket.all.none_since(stamp.all) {
                    return Err(self.record_map_error(failed).await);
                }
            }
        }
        core::future::poll_fn(|cx| {
            let mut waiters = bucket.waiters.lock();
            // Under the lock: the change that ends takes the waiters after
            // it has stopped counting.
            if bucket.all.active.load(Ordering::SeqCst) == 0 {
                return Poll::Ready(());
            }
            if !waiters.iter().any(|waker| waker.will_wake(cx.waker())) {
                waiters.push(cx.waker().clone());
            }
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
