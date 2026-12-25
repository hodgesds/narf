// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/namei.c (lookup_slow and iterate_dir take the
// directory's i_rwsem shared, the namespace operations exclusive),
// fs/ext4/namei.c:do_split (the leaf split it keeps lookups away from) and
// include/linux/seqlock.h (read_seqcount_begin/retry, the shape of the read
// check), at b90c984d615e; see LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/dir_mut.rs at 84787f2e98da,
// https://github.com/hodgesds/narf (the directory changes guarded here).

//! Directory reads that no change overlapped.
//!
//! Linux keeps a lookup or readdir of a directory away from a change to it
//! with the directory's `i_rwsem`: shared for the read, exclusive for the
//! change. NARF's reads take no lock. Every change to a directory's entries
//! (`dir_insert`, `dir_delete`, `dir_setent`, `set_dotdot`, all under
//! `inode_update_lock`) marks the directory as changing while it runs
//! ([`Ext2Volume::dir_change`]), and a read checks afterwards that none
//! overlapped it ([`Ext2Volume::dir_read_stamp`],
//! [`Ext2Volume::dir_read_unchanged`]). One that was overlapped is read
//! again: a leaf split moves the upper half of a leaf to a block past the
//! directory inode the read copied, and what such a read returns
//! (`ENOENT` for a name that exists, which the VFS caches as a negative
//! dentry; `EUCLEAN` from an index pointing past it; a listing without the
//! moved names) is not the directory's state at any moment
//! ([`Ext2Volume::dir_read`]). A read that finds a change running waits for
//! it on `inode_update_lock`, which every change holds; after
//! [`DIR_READ_TRIES`] overlapped reads one runs holding that lock, so no
//! read is starved.

use alloc::boxed::Box;
use core::future::Future;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::Ext2Volume;

/// Buckets directories are hashed to by inode number.
const BUCKETS: usize = 64;

/// Overlapped reads before a read takes `inode_update_lock`.
pub(crate) const DIR_READ_TRIES: usize = 3;

/// One bucket's changes: how many are running, and a count bumped as each
/// starts and as it ends.
#[derive(Debug, Default)]
struct Bucket {
    active: AtomicU32,
    generation: AtomicU64,
}

/// Directory change state of a volume, by directory inode number (hashed:
/// a change to one directory also sends readers of the others in its
/// bucket round again, which is only a retry). On the heap, as a volume is
/// put together on the kernel stack.
#[derive(Debug)]
pub(crate) struct DirChanges {
    /// [`BUCKETS`] of them.
    buckets: Box<[Bucket]>,
}

impl Default for DirChanges {
    fn default() -> Self {
        Self {
            buckets: (0..BUCKETS).map(|_| Bucket::default()).collect(),
        }
    }
}

impl DirChanges {
    fn bucket(&self, dir_no: u32) -> &Bucket {
        &self.buckets[dir_no as usize % BUCKETS]
    }
}

/// A change to a directory's entries in progress, until dropped.
pub(crate) struct DirChange<'a>(&'a Bucket);

impl Drop for DirChange<'_> {
    fn drop(&mut self) {
        self.0.generation.fetch_add(1, Ordering::SeqCst);
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// Mark directory `dir_no` as changing until the guard drops: from
    /// before the first block or inode write of the change to after the
    /// last. The caller holds `inode_update_lock`.
    pub(crate) fn dir_change(&self, dir_no: u32) -> DirChange<'_> {
        let bucket = self.dir_changes.bucket(dir_no);
        bucket.active.fetch_add(1, Ordering::SeqCst);
        bucket.generation.fetch_add(1, Ordering::SeqCst);
        DirChange(bucket)
    }

    /// Start a read of directory `dir_no`'s entries, before it copies the
    /// directory's inode: the stamp to check it with, or `None` while a
    /// change to it is running.
    pub(crate) fn dir_read_stamp(&self, dir_no: u32) -> Option<u64> {
        let bucket = self.dir_changes.bucket(dir_no);
        // The generation first: a change that starts after it was read
        // bumps it before writing anything; one that started before is
        // still counted active.
        let generation = bucket.generation.load(Ordering::SeqCst);
        (bucket.active.load(Ordering::SeqCst) == 0).then_some(generation)
    }

    /// Whether no change to directory `dir_no` overlapped the read stamped
    /// `stamp`.
    pub(crate) fn dir_read_unchanged(&self, dir_no: u32, stamp: u64) -> bool {
        // `read_seqcount_retry`'s `smp_rmb`: the read's loads complete
        // before the generation is loaded again.
        core::sync::atomic::fence(Ordering::Acquire);
        self.dir_changes
            .bucket(dir_no)
            .generation
            .load(Ordering::SeqCst)
            == stamp
    }

    /// Run `read` of directory `dir_no`'s entries until no change to the
    /// directory overlaps it. A read that finds a change running waits for
    /// it (every change holds `inode_update_lock`) and starts again; after
    /// [`DIR_READ_TRIES`] overlapped reads, one runs holding the lock, which
    /// no change can then overlap. Not to be called with the lock held.
    pub(crate) async fn dir_read<T, F, Fut>(&self, dir_no: u32, mut read: F) -> Result<T, FsError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, FsError>>,
    {
        for _ in 0..DIR_READ_TRIES {
            let stamp = match self.dir_read_stamp(dir_no) {
                Some(stamp) => stamp,
                None => {
                    drop(self.inode_update_lock.lock().await);
                    match self.dir_read_stamp(dir_no) {
                        Some(stamp) => stamp,
                        None => continue,
                    }
                }
            };
            let result = read().await;
            if self.dir_read_unchanged(dir_no, stamp) {
                return result;
            }
        }
        let _changes = self.inode_update_lock.lock().await;
        read().await
    }
}

/// Pause points for the host harness (`narf-ext4-host`), built only with
/// the `test-hooks` feature: one read of a chosen directory stops right
/// after copying the directory's inode, so the harness can change the
/// directory under it and see the read come out right.
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    static ARMED: AtomicU32 = AtomicU32::new(0);
    static PARKED: AtomicBool = AtomicBool::new(false);
    static RELEASED: AtomicBool = AtomicBool::new(false);

    /// The next read of directory `dir_no` (lookup or readdir) parks once.
    pub fn pause_next_dir_read(dir_no: u32) {
        PARKED.store(false, Ordering::SeqCst);
        RELEASED.store(false, Ordering::SeqCst);
        ARMED.store(dir_no, Ordering::SeqCst);
    }

    /// Whether the read has parked.
    pub fn dir_read_parked() -> bool {
        PARKED.load(Ordering::SeqCst)
    }

    /// Let the parked read go on.
    pub fn release_dir_read() {
        RELEASED.store(true, Ordering::SeqCst);
    }

    /// Called by a read of `dir_no` after it copied the directory's inode.
    /// Polled to completion by the harness's spinning executor, so it waits
    /// without a waker.
    pub(crate) async fn dir_read_pause_point(dir_no: u32) {
        if dir_no == 0
            || ARMED
                .compare_exchange(dir_no, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return;
        }
        PARKED.store(true, Ordering::SeqCst);
        core::future::poll_fn(|_| {
            if RELEASED.load(Ordering::SeqCst) {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
    }
}
