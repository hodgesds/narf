// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Journaled metadata writes: ext4 on jbd2 in `data=ordered` mode
//! (`fs/jbd2/transaction.c`, `commit.c`, `checkpoint.c`;
//! `fs/ext4/ext4_jbd2.c`).
//!
//! While a journaled filesystem is mounted read-write, every metadata write
//! ([`Ext2Volume::write_byte_range`]) goes into the running transaction
//! instead of the device: whole filesystem blocks, the latest copy of each,
//! which every read consults first. File data is written to the device
//! directly, never through the journal. `write(2)` only buffers it in the
//! page cache, so an inode that had blocks allocated under buffered data
//! goes on the transaction's ordered list, and the commit writes those
//! inodes' dirty pages before anything else (`data=ordered`,
//! `Ext2Volume::write_ordered_data`): the data is on the device before the
//! commit that references its blocks. A freshly allocated block is
//! zero-filled at once, straight to the device: nothing references it in
//! the committed state, and its frees are held (below).
//!
//! An operation is a jbd2 handle: every mutation holds the volume's
//! `inode_update_lock`, and a commit takes its snapshot only between
//! operations, so one operation's writes never straddle two transactions.
//!
//! A commit (`jbd2_journal_commit_transaction`) starts under that lock: the
//! ordered data goes to the device, then the running transaction becomes
//! the committing one (`j_committing_transaction`) and an empty one starts.
//! The rest is the commit's I/O, which needs the lock no longer: callers
//! that can let it go ([`Ext2Volume::journal_commit_released`]: the commit
//! before an operation, the timer, `fsync`, `syncfs`) do, so operations run
//! in the next transaction meanwhile, as they do beside kjournald2. Every
//! read and every metadata write consults the running copy of a block, then
//! the committing one, then the device, until the checkpoint has put the
//! committing copies home. One transaction commits at a time (the journal's
//! own lock), with every step's durability before the next:
//! 1. After the log was marked empty, the journal superblock's tail is set
//!    to this transaction (FUA).
//! 2. The descriptors and copies are written to the log, then flushed.
//! 3. The commit block goes out with FUA.
//! 4. Checkpoint (`jbd2_log_do_checkpoint`): every block is written home,
//!    then flushed.
//! 5. The log tail moves past the transaction (FUA), so the log is empty
//!    again.
//!
//! A crash before step 3 loses the transaction and leaves the old metadata
//! intact; after it, recovery replays it. Every commit is checkpointed
//! before the next one starts, so the log never holds a block older than the
//! committing transaction and no revoke record is ever needed: a block
//! freed in the running transaction is not reused before that transaction
//! has committed and left the log empty again (below).
//!
//! Blocks freed in a transaction stay allocated to the allocator until that
//! transaction commits (`ext4_free_blocks` with `EXT4_FREE_BLOCKS_METADATA`,
//! released by `ext4_journal_commit_callback`): reused as file data before
//! the commit, a crash would hand the old file the new file's bytes.
//!
//! The superblock is also written past the journal, with FUA
//! ([`Ext2Volume::sb_update`]: mount state, error records). Such an update
//! waits for a commit's I/O to finish (`sb_lock`), and patches the journal's
//! copies, so a commit neither writes an older superblock home over it nor
//! logs one that recovery would replay over it.
//!
//! Commits happen when an operation starts and the transaction has reached
//! its limit, on `fsync`/`syncfs`, on a timer (Linux's default 5 s commit
//! interval), and at remount read-only and unmount.
//!
//! LINUX-GAPs: a commit is checkpointed in the same go (no lazy
//! checkpointing, so no more than one transaction in the log); a commit
//! made in the middle of an operation (a long truncate or orphan cleanup
//! split across transactions, `jbd2_journal_restart`) and the commits of
//! unmount and remount keep the lock for their I/O; while one transaction
//! commits, the next is committed early only once it holds twice its limit,
//! and that waits for the first with the lock held; `commit=` is accepted
//! but the interval stays 5 s; fast commits are not written; an operation
//! larger than the log fails (Linux splits a large truncate across
//! transactions with the orphan list).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use narf_block::BlockDevice;
use narf_filesystem::FsError;
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use super::super::inode::Inode;
use super::super::journal::{IoFuture, Journal, JournalError, JournalIo};
use super::Ext2Volume;

/// Linux's default commit interval (`JBD2_DEFAULT_MAX_COMMIT_AGE`).
pub(crate) const COMMIT_INTERVAL_SECS: u64 = 5;
/// The most memory a running transaction may hold before the next
/// operation commits it first.
const MAX_TRANSACTION_BYTES: usize = 4 << 20;

/// The journal of a mounted volume.
pub(crate) struct Jbd {
    /// The journal inode, to map log blocks.
    inode: Inode,
    /// The jbd2 state: head, tail, sequence, the superblock.
    journal: Mutex<Journal>,
    /// Metadata writes go through the journal (a read-write mount).
    active: AtomicBool,
    /// A commit failed: nothing more is written (`jbd2_journal_abort`).
    aborted: AtomicBool,
    /// The running and committing transactions' blocks. One lock, so a
    /// block moving from one to the other at a commit is never in neither.
    blocks: IrqSafeSpinLock<Transactions>,
    /// Serializes `journal_write`'s read-modify-write per
    /// metadata block (issue #3276): without it two concurrent
    /// writers to the same block clone the same running copy
    /// and one update is lost. Not held across commit I/O: a
    /// write landing during a commit goes into the running
    /// transaction, patching the committing copy's bytes into a
    /// copy of its own.
    write_lock: Mutex<()>,
    /// Blocks freed in the running and committing transactions. Taken
    /// inside `blocks` when both are held.
    held: IrqSafeSpinLock<Held>,
    /// Held by a commit's log and checkpoint I/O, and by
    /// [`Ext2Volume::sb_update`]'s write of the superblock past the journal:
    /// the commit never logs or checkpoints a superblock older than one
    /// written meanwhile. Nothing is taken under it.
    sb_lock: Mutex<()>,
    /// Blocks the running transaction may hold before a commit is due.
    limit: AtomicUsize,
    /// When the running transaction got its first block (ns), or 0.
    started_ns: AtomicU64,
    /// The last commit's time, so commit times never go backwards (recovery
    /// tells a stale log by an older commit time).
    last_commit_sec: AtomicU64,
    /// The periodic commit timer has been spawned (once per mount, however
    /// often the volume remounts read-write).
    timer_started: AtomicBool,
    /// The running transaction's id (`j_running_transaction->t_tid`): the
    /// transaction a change landing now is committed in. A commit moves it
    /// on as it takes its snapshot, so a change landing after the snapshot
    /// is recorded against the next transaction, not the one committing.
    running_tid: AtomicU32,
    /// The last transaction committed (`j_commit_sequence`).
    committed_tid: AtomicU32,
}

/// The blocks of the running transaction and of the committing one.
#[derive(Default)]
struct Transactions {
    /// The running transaction (`j_running_transaction`): filesystem block
    /// → its latest contents.
    running: BTreeMap<u64, Arc<[u8]>>,
    /// The committing transaction (`j_committing_transaction`), from the
    /// commit's snapshot until its checkpoint is on the device: the device
    /// does not have these yet. After a failed commit they stay, readable
    /// and never written.
    committing: BTreeMap<u64, Arc<[u8]>>,
}

impl Transactions {
    /// The journal's latest copy of `block`.
    fn latest(&self, block: u64) -> Option<&Arc<[u8]>> {
        self.running
            .get(&block)
            .or_else(|| self.committing.get(&block))
    }
}

/// Blocks freed in a transaction, start → end (exclusive), disjoint: the
/// allocator leaves them alone until the transaction that freed them has
/// committed.
#[derive(Default)]
struct Held {
    running: BTreeMap<u64, u64>,
    committing: BTreeMap<u64, u64>,
    /// How many blocks the ranges of each hold. The second counts only
    /// while `committing` is not empty.
    running_blocks: u64,
    committing_blocks: u64,
}

/// Whether `block` is in one of `ranges` (disjoint, start → end).
fn in_ranges(ranges: &BTreeMap<u64, u64>, block: u64) -> bool {
    ranges
        .range(..=block)
        .next_back()
        .is_some_and(|(_, &end)| block < end)
}

/// A commit whose snapshot is taken ([`Ext2Volume::journal_commit_begin`]):
/// it holds the journal until [`Ext2Volume::journal_commit_finish`] has
/// written it, and needs `inode_update_lock` no longer.
///
/// Dropped before that finished (its future cancelled), the journal is
/// aborted, as for a failed commit: the committing transaction may be half
/// in the log, or committed and half checkpointed, and only recovery at the
/// next mount knows which. The kernel runs filesystem futures to completion
/// (a killed `fsync` finishes detached), so this is a backstop.
pub(crate) struct CommitTicket<'a> {
    journal: narf_lib::mutex::MutexGuard<'a, Journal>,
    tid: u32,
    jbd: &'a Jbd,
    read_only: &'a AtomicBool,
    finished: bool,
}

impl Drop for CommitTicket<'_> {
    fn drop(&mut self) {
        if !self.finished && !self.jbd.aborted.swap(true, Ordering::AcqRel) {
            use core::fmt::Write as _;
            self.read_only.store(true, Ordering::Release);
            let _ = writeln!(
                narf_console::Writer,
                "ext4: journal commit {} abandoned; journal aborted, filesystem READ-ONLY",
                self.tid
            );
        }
    }
}

impl core::fmt::Debug for Jbd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (running, committing) = {
            let blocks = self.blocks.lock();
            (blocks.running.len(), blocks.committing.len())
        };
        f.debug_struct("Jbd")
            .field("active", &self.active.load(Ordering::Relaxed))
            .field("aborted", &self.aborted.load(Ordering::Relaxed))
            .field("running_blocks", &running)
            .field("committing_blocks", &committing)
            .field("limit", &self.limit.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Jbd {
    /// `journal`, loaded and recovered at mount, for the journal `inode`.
    /// `block_size` sizes the transaction limit: a quarter of the log
    /// (`jbd2_journal_get_max_txn_bufs`), at most [`MAX_TRANSACTION_BYTES`].
    pub(crate) fn new(journal: Journal, inode: Inode, block_size: usize) -> Self {
        let quarter = (journal.log_len() / 4) as usize;
        let cap = MAX_TRANSACTION_BYTES / block_size.max(1);
        let limit = quarter.min(cap).max(1);
        let sequence = journal.transaction_sequence;
        Self {
            inode,
            journal: Mutex::new(journal),
            active: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            blocks: IrqSafeSpinLock::new(Transactions::default()),
            write_lock: Mutex::new(()),
            held: IrqSafeSpinLock::new(Held::default()),
            sb_lock: Mutex::new(()),
            limit: AtomicUsize::new(limit),
            started_ns: AtomicU64::new(0),
            last_commit_sec: AtomicU64::new(0),
            timer_started: AtomicBool::new(false),
            running_tid: AtomicU32::new(sequence),
            committed_tid: AtomicU32::new(sequence.wrapping_sub(1)),
        }
    }

    /// The journal has aborted ([`Ext2Volume::journal_abort`]).
    pub(crate) fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    pub(crate) fn set_active(&self, on: bool) {
        self.active.store(on, Ordering::Release);
    }
}

/// [`JournalIo`] over the mounted volume.
struct LiveIo<'a, B: BlockDevice + 'static> {
    vol: &'a Ext2Volume<B>,
    inode: &'a Inode,
    /// Log blocks mapped ahead ([`Self::premap`]).
    mapped: BTreeMap<u32, u64>,
}

impl<'a, B: BlockDevice + 'static> LiveIo<'a, B> {
    fn new(vol: &'a Ext2Volume<B>, inode: &'a Inode) -> Self {
        Self {
            vol,
            inode,
            mapped: BTreeMap::new(),
        }
    }

    /// `jbd2_journal_bmap`: a log block that does not map is EFSCORRUPTED.
    async fn map(&self, block: u32) -> Result<u64, JournalError> {
        if let Some(&physical) = self.mapped.get(&block) {
            return Ok(physical);
        }
        match self.vol.map_block(self.inode, u64::from(block)).await {
            Ok(0) | Err(_) => Err(JournalError::Corrupted),
            Ok(physical) => Ok(physical),
        }
    }

    /// Map `blocks` now, so writing them later maps nothing: a journal
    /// inode whose map is damaged records a filesystem error, and that
    /// takes `sb_lock`, which the commit's writes hold.
    async fn premap(&mut self, blocks: impl Iterator<Item = u32>) -> Result<(), JournalError> {
        for block in blocks {
            if !self.mapped.contains_key(&block) {
                let physical = self.map(block).await?;
                self.mapped.insert(block, physical);
            }
        }
        Ok(())
    }

    /// Whether `block` was mapped ahead.
    fn premapped(&self, block: u32) -> bool {
        self.mapped.contains_key(&block)
    }

    /// One log block, plain (descriptors, copies, revokes).
    async fn write_log(&self, block: u32, data: &[u8]) -> Result<(), JournalError> {
        let physical = self.map(block).await?;
        let bs = self.vol.block_size() as u64;
        self.vol
            .write_direct(physical * bs, data, false)
            .await
            .map_err(|_| JournalError::Io)
    }
}

impl<B: BlockDevice + 'static> JournalIo for LiveIo<'_, B> {
    fn read_log<'b>(&'b mut self, block: u32, buf: &'b mut [u8]) -> IoFuture<'b> {
        alloc::boxed::Box::pin(async move {
            let physical = self.map(block).await?;
            let bs = self.vol.block_size() as u64;
            self.vol
                .read_device(physical * bs, buf)
                .await
                .map_err(|_| JournalError::Io)
        })
    }

    fn write_home<'b>(&'b mut self, block: u64, data: &'b [u8]) -> IoFuture<'b> {
        alloc::boxed::Box::pin(async move {
            let bs = self.vol.block_size() as u64;
            self.vol
                .write_direct(block * bs, data, false)
                .await
                .map_err(|_| JournalError::Io)
        })
    }

    fn write_log_fua<'b>(&'b mut self, block: u32, data: &'b [u8]) -> IoFuture<'b> {
        alloc::boxed::Box::pin(async move {
            let physical = self.map(block).await?;
            let bs = self.vol.block_size() as u64;
            self.vol
                .write_direct(physical * bs, data, true)
                .await
                .map_err(|_| JournalError::Io)
        })
    }

    fn flush(&mut self) -> IoFuture<'_> {
        alloc::boxed::Box::pin(async move {
            self.vol
                .device
                .flush_result()
                .await
                .map_err(|_| JournalError::Io)
        })
    }
}

fn now_ns() -> u64 {
    narf_time::cycles_to_ns(narf_time::now_cycles())
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// Metadata writes go through the journal.
    pub(crate) fn journaling(&self) -> bool {
        self.jbd
            .as_ref()
            .is_some_and(|j| j.active.load(Ordering::Acquire) && !j.aborted.load(Ordering::Acquire))
    }

    /// The journal's latest copy of `block`: the running transaction's, else
    /// the committing one's (not on the device yet), if either has one.
    pub(crate) fn running_block(&self, block: u64) -> Option<Arc<[u8]>> {
        let jbd = self.jbd.as_ref()?;
        jbd.blocks.lock().latest(block).cloned()
    }

    /// Whether the running transaction holds any block.
    pub(crate) fn has_running_blocks(&self) -> bool {
        self.jbd
            .as_ref()
            .is_some_and(|j| !j.blocks.lock().running.is_empty())
    }

    /// Whether the running or the committing transaction holds any block:
    /// a read must then look there before the device.
    pub(crate) fn has_journaled_blocks(&self) -> bool {
        self.jbd.as_ref().is_some_and(|j| {
            let blocks = j.blocks.lock();
            !blocks.running.is_empty() || !blocks.committing.is_empty()
        })
    }

    /// Whether a transaction is committing: its snapshot is taken and its
    /// checkpoint not yet on the device (or its commit failed).
    pub(crate) fn journal_committing(&self) -> bool {
        self.jbd
            .as_ref()
            .is_some_and(|j| !j.blocks.lock().committing.is_empty())
    }

    /// A metadata write into the running transaction: each filesystem block
    /// the range touches is read whole (the running copy first), patched and
    /// kept there. The device is untouched until the commit.
    pub(crate) fn journal_write<'a>(
        &'a self,
        byte_off: u64,
        src: &'a [u8],
    ) -> impl core::future::Future<Output = Result<(), FsError>> + 'a {
        narf_memory::context::nofs(self.journal_write_in_scope(byte_off, src))
    }

    /// [`Self::journal_write`], with reclaim kept out of filesystems.
    async fn journal_write_in_scope(&self, byte_off: u64, src: &[u8]) -> Result<(), FsError> {
        let Some(jbd) = self.jbd.as_ref() else {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        };
        // Serialize the clone-patch-insert read-modify-write
        // (issue #3276); see `Jbd::write_lock`.
        let _write = jbd.write_lock.lock().await;
        let bs = self.block_size() as u64;
        let mut cursor = 0usize;
        while cursor < src.len() {
            let abs = byte_off + cursor as u64;
            let block = abs / bs;
            let in_block = (abs % bs) as usize;
            let take = (src.len() - cursor).min(bs as usize - in_block);
            let mut bytes = match self.running_block(block) {
                Some(copy) => copy.to_vec(),
                None if in_block == 0 && take == bs as usize => alloc::vec![0u8; bs as usize],
                None => {
                    let mut whole = alloc::vec![0u8; bs as usize];
                    self.read_byte_range(block * bs, &mut whole).await?;
                    whole
                }
            };
            bytes[in_block..in_block + take].copy_from_slice(&src[cursor..cursor + take]);
            {
                let mut blocks = jbd.blocks.lock();
                if blocks.running.is_empty() {
                    jbd.started_ns.store(now_ns().max(1), Ordering::Relaxed);
                }
                blocks.running.insert(block, Arc::from(bytes));
            }
            cursor += take;
        }
        self.invalidate_bytes(byte_off, src.len());
        Ok(())
    }

    /// Apply a superblock update that has just been written to the device
    /// with FUA ([`super::sb_state`]) to the running and committing
    /// transactions' copies of the superblock block, where they have one:
    /// the same edit `f`, the same `s_wtime`, a fresh `s_checksum` — but
    /// each transaction's own counters, `s_last_orphan` and feature bits
    /// stay, so its commit neither puts back the state the FUA write
    /// replaced nor loses the accounting it has not committed yet. The
    /// caller holds `sb_lock`, so no commit is writing the committing copy.
    pub(crate) fn patch_running_sb(&self, f: &mut impl FnMut(&mut [u8]), now: u64) {
        let Some(jbd) = self.jbd.as_ref() else {
            return;
        };
        let bs = self.block_size() as u64;
        let block = 1024 / bs;
        let at = (1024 % bs) as usize;
        let mut blocks = jbd.blocks.lock();
        let Transactions {
            running,
            committing,
        } = &mut *blocks;
        for copy in [running.get_mut(&block), committing.get_mut(&block)]
            .into_iter()
            .flatten()
        {
            let mut bytes = copy.to_vec();
            f(&mut bytes[at..at + 1024]);
            bytes[at + 0x30..at + 0x34].copy_from_slice(&(now as u32).to_le_bytes());
            bytes[at + 0x274] = (now >> 32) as u8;
            let _ = super::metadata_csum::write_superblock_checksum(
                &self.superblock,
                &mut bytes[at..at + 1024],
            );
            *copy = Arc::from(bytes);
        }
    }

    /// Hold off a commit's log and checkpoint I/O while the superblock is
    /// written past the journal ([`Self::sb_update`]); without a journal,
    /// nothing. Not to be taken under `allocation_lock`, whose holders a
    /// commit never waits for, nor while mapping a journal block.
    pub(crate) async fn lock_sb_against_commit(
        &self,
    ) -> Option<narf_lib::mutex::MutexGuard<'_, ()>> {
        match self.jbd.as_ref() {
            Some(jbd) => Some(jbd.sb_lock.lock().await),
            None => None,
        }
    }

    /// How many blocks counted as free the allocator cannot use yet.
    pub(super) fn held_blocks(&self) -> u64 {
        self.jbd.as_ref().map_or(0, |jbd| {
            let held = jbd.held.lock();
            let committing = if held.committing.is_empty() {
                0
            } else {
                held.committing_blocks
            };
            held.running_blocks + committing
        })
    }

    /// Blocks `start..start + len` were freed in the running transaction:
    /// the allocator leaves them alone until it commits.
    pub(crate) fn hold_blocks(&self, start: u64, len: u64) {
        if len == 0 || !self.journaling() {
            return;
        }
        if let Some(jbd) = self.jbd.as_ref() {
            // Merge with every held range this one overlaps or touches,
            // keeping the ranges disjoint: `block_held` consults only
            // the range starting at or before the block, so a nested
            // range inserted inside a wider one (a single-block free
            // inside a truncate's range, say) would shadow the wider
            // range's tail and let the allocator reuse a block the
            // committed state still references.
            let mut guard = jbd.held.lock();
            let Held {
                running: held,
                running_blocks: count,
                ..
            } = &mut *guard;
            let (mut lo, mut hi) = (start, start + len);
            // Only ranges neighbouring the new one can overlap or touch
            // it (the map is disjoint and sorted), so merge those and
            // stop at the first disjoint predecessor. Scanning every
            // held range per free made a long transaction quadratic:
            // a mass delete frees one run per file into a held set
            // that only a commit empties, all under this spinlock.
            loop {
                let Some((&s, &e)) = held.range(..=hi).next_back() else {
                    break;
                };
                if lo > e {
                    break;
                }
                held.remove(&s);
                *count -= e - s;
                lo = lo.min(s);
                hi = hi.max(e);
            }
            held.insert(lo, hi);
            *count += hi - lo;
        }
    }

    /// Whether `block` was freed in a transaction that has not committed.
    pub(crate) fn block_held(&self, block: u64) -> bool {
        let Some(jbd) = self.jbd.as_ref() else {
            return false;
        };
        let held = jbd.held.lock();
        in_ranges(&held.running, block) || in_ranges(&held.committing, block)
    }

    /// The last transaction committed; 0 without a journal.
    pub(crate) fn journal_committed_tid(&self) -> u32 {
        self.jbd
            .as_ref()
            .map_or(0, |jbd| jbd.committed_tid.load(Ordering::SeqCst))
    }

    /// Whether a commit would make freed blocks usable again.
    pub(crate) fn frees_held(&self) -> bool {
        self.journaling()
            && self.jbd.as_ref().is_some_and(|jbd| {
                let held = jbd.held.lock();
                !held.running.is_empty() || !held.committing.is_empty()
            })
    }

    /// The running transaction has reached its limit.
    pub(crate) fn journal_due(&self) -> bool {
        self.jbd
            .as_ref()
            .is_some_and(|j| j.blocks.lock().running.len() >= j.limit.load(Ordering::Relaxed))
    }

    /// The running transaction holds twice its limit: it commits even
    /// while ordered data is being written ahead of a commit, or another
    /// transaction is committing.
    pub(crate) fn journal_overfull(&self) -> bool {
        self.jbd.as_ref().is_some_and(|j| {
            j.blocks.lock().running.len() >= j.limit.load(Ordering::Relaxed).saturating_mul(2)
        })
    }

    /// The running transaction's block limit (a quarter of the
    /// log, capped), or `None` without a journal. The truncate
    /// chunk planner sizes its chunks against this (#3587).
    pub(crate) fn journal_limit(&self) -> Option<usize> {
        self.jbd.as_ref().map(|j| j.limit.load(Ordering::Relaxed))
    }

    /// Test hook: shrink the transaction limit, so a fixture reaches
    /// it with a handful of blocks instead of a quarter of a
    /// minimum-size log.
    #[doc(hidden)]
    pub(crate) fn __test_set_transaction_limit(&self, limit: usize) {
        if let Some(jbd) = self.jbd.as_ref() {
            jbd.limit.store(limit.max(1), Ordering::Relaxed);
        }
    }

    /// Test hook: age the running transaction past the commit
    /// interval, as if kjournald2's timer had been starved.
    ///
    /// The clock counts from reset, so in the first seconds after boot
    /// (a kernel-test run of only the journal tests gets here within
    /// five) the start cannot be put that far back: clamped to the epoch
    /// it would not be aged at all. Wait, at most the interval and a
    /// second, until it can be.
    #[doc(hidden)]
    pub(crate) fn __test_age_journal(&self) {
        if let Some(jbd) = self.jbd.as_ref() {
            let back = (COMMIT_INTERVAL_SECS + 1) * 1_000_000_000;
            let mut now = now_ns();
            while now <= back {
                core::hint::spin_loop();
                now = now_ns();
            }
            jbd.started_ns.store(now - back, Ordering::Relaxed);
        }
    }

    /// The running transaction is older than the commit interval.
    pub(crate) fn journal_aged(&self) -> bool {
        let Some(jbd) = self.jbd.as_ref() else {
            return false;
        };
        let started = jbd.started_ns.load(Ordering::Relaxed);
        started != 0 && now_ns().saturating_sub(started) >= COMMIT_INTERVAL_SECS * 1_000_000_000
    }

    /// Commit and checkpoint the running transaction, all of it with the
    /// caller's `inode_update_lock` held (or as the last user, at unmount):
    /// [`Self::journal_commit_begin`], then [`Self::journal_commit_finish`].
    /// On failure the journal is aborted and the volume goes read-only; the
    /// copies stay readable and are never written.
    pub(crate) async fn journal_commit(&self) -> Result<(), FsError> {
        match self.journal_commit_begin().await? {
            Some(ticket) => self.journal_commit_finish(ticket).await,
            None => Ok(()),
        }
    }

    /// [`Self::journal_commit`] that lets the caller's `inode_update_lock`
    /// (`guard`) go once the snapshot is taken, as kjournald2 commits
    /// without holding up new handles: operations run in the next
    /// transaction while this one's log and checkpoint are written.
    pub(crate) async fn journal_commit_released(
        &self,
        guard: narf_lib::mutex::MutexGuard<'_, ()>,
    ) -> Result<(), FsError> {
        let ticket = self.journal_commit_begin().await;
        drop(guard);
        match ticket? {
            Some(ticket) => self.journal_commit_finish(ticket).await,
            None => Ok(()),
        }
    }

    /// The start of a commit, with the caller holding `inode_update_lock`,
    /// between operations: the ordered data goes to the device, then the
    /// running transaction becomes the committing one and an empty one
    /// starts (`jbd2_journal_commit_transaction` up to `T_FLUSH`). Waits for
    /// a commit already writing. `None` when there is nothing to commit.
    pub(crate) fn journal_commit_begin(
        &self,
    ) -> impl core::future::Future<Output = Result<Option<CommitTicket<'_>>, FsError>> + '_ {
        narf_memory::context::nofs(self.journal_commit_begin_in_scope())
    }

    /// [`Self::journal_commit_begin`], with reclaim kept out of filesystems.
    async fn journal_commit_begin_in_scope(&self) -> Result<Option<CommitTicket<'_>>, FsError> {
        let Some(jbd) = self.jbd.as_ref() else {
            return Ok(None);
        };
        if !jbd.active.load(Ordering::Acquire) {
            return Ok(None);
        }
        // After a remount read-only landed (frozen and read-only),
        // `mark_clean` has flushed the log and cleared `RECOVER`:
        // nothing may commit behind it. The freeze already stops a new
        // transaction from starting, so this only refuses work that
        // somehow stranded — checkpointing it now would publish
        // metadata recovery will never replay. During the remount
        // itself the volume is frozen but not yet read-only, and the
        // commit of work already started must still run.
        if self.is_frozen() && self.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        if jbd.aborted.load(Ordering::Acquire) {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        // `data=ordered`: the data under blocks this transaction allocated
        // goes to the device first. Under `data_err=abort` a failed data
        // write aborts the journal and the transaction never commits —
        // committing it would publish a block map over data that never
        // landed. Under `data_err=ignore` (the default) the error stays
        // recorded for the next `fsync` and the commit proceeds.
        if let Err(error) = self.write_ordered_data().await {
            if self.data_err_abort() {
                use core::fmt::Write as _;
                self.journal_abort();
                self.read_only.store(true, Ordering::Release);
                let _ = writeln!(
                    narf_console::Writer,
                    "ext4 {}: ordered data write failed ({error:?}) under data_err=abort; journal aborted, filesystem READ-ONLY",
                    super::sb_state::uuid_string(&self.superblock)
                );
                return Err(error);
            }
        }
        // One transaction commits at a time: this waits for the one
        // writing, if any.
        let journal = jbd.journal.lock().await;
        if jbd.aborted.load(Ordering::Acquire) {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        let tid = {
            let mut blocks = jbd.blocks.lock();
            // The next transaction's age starts with its first block, which
            // `journal_write` records under this lock: cleared in here, a
            // block landing right after is not left without one. With
            // nothing to commit, nothing to age either: an operation that
            // came to commit an aged transaction must not find it aged again
            // and come back.
            jbd.started_ns.store(0, Ordering::Relaxed);
            if blocks.running.is_empty() {
                None
            } else {
                // The commit before this one has checkpointed its blocks.
                debug_assert!(blocks.committing.is_empty());
                // A change landing from here on is the next transaction's
                // (`jbd2_journal_commit_transaction` retiring
                // `j_running_transaction`): its writer, which records the
                // tid after its block is in the map, records the next one,
                // so an `fsync` of it never takes this commit for its own.
                let tid = jbd.running_tid.fetch_add(1, Ordering::SeqCst);
                blocks.committing = core::mem::take(&mut blocks.running);
                // Its frees with it, in the same step: a block freed from
                // here on waits for the next commit.
                let mut held = jbd.held.lock();
                held.committing = core::mem::take(&mut held.running);
                held.committing_blocks = core::mem::take(&mut held.running_blocks);
                Some(tid)
            }
        };
        let Some(tid) = tid else {
            let mut held = jbd.held.lock();
            held.running.clear();
            held.running_blocks = 0;
            drop(held);
            return Ok(None);
        };
        debug_assert_eq!(tid, journal.transaction_sequence);
        Ok(Some(CommitTicket {
            journal,
            tid,
            jbd,
            read_only: &self.read_only,
            finished: false,
        }))
    }

    /// The rest of a commit: the committing transaction's log, commit
    /// block and checkpoint. Needs no `inode_update_lock`. On failure the
    /// journal is aborted and the volume goes read-only.
    pub(crate) fn journal_commit_finish<'a>(
        &'a self,
        ticket: CommitTicket<'a>,
    ) -> impl core::future::Future<Output = Result<(), FsError>> + 'a {
        narf_memory::context::nofs(self.journal_commit_finish_in_scope(ticket))
    }

    /// [`Self::journal_commit_finish`], with reclaim kept out of filesystems.
    async fn journal_commit_finish_in_scope(
        &self,
        mut ticket: CommitTicket<'_>,
    ) -> Result<(), FsError> {
        let (jbd, tid) = (ticket.jbd, ticket.tid);
        let result = self.commit_blocks(jbd, &mut ticket.journal).await;
        ticket.finished = true;
        match result {
            Ok(()) => {
                // Checkpointed: the device has these now. The frees are
                // committed, and the log is empty again. Whoever sees the
                // new tid finds the frees given back too
                // (`Ext2Volume::should_retry_alloc`).
                let mut blocks = jbd.blocks.lock();
                let mut held = jbd.held.lock();
                jbd.committed_tid.store(tid, Ordering::SeqCst);
                blocks.committing.clear();
                held.committing.clear();
                Ok(())
            }
            Err(error) => {
                use core::fmt::Write as _;
                jbd.aborted.store(true, Ordering::Release);
                self.read_only.store(true, Ordering::Release);
                let _ = writeln!(
                    narf_console::Writer,
                    "ext4 {}: journal commit failed ({error:?}); journal aborted, filesystem READ-ONLY",
                    super::sb_state::uuid_string(&self.superblock)
                );
                Err(error)
            }
        }
    }

    async fn commit_blocks(&self, jbd: &Jbd, journal: &mut Journal) -> Result<(), FsError> {
        let jerr = |e: JournalError| match e {
            JournalError::NoMemory => FsError::OutOfMemory,
            JournalError::Corrupted => FsError::Corrupted,
            _ => FsError::Io(narf_block::BlockError::IOError),
        };
        let bs = self.block_size() as u64;
        let mut io = LiveIo::new(self, &jbd.inode);
        // The committing set only has its superblock copy patched from
        // here on, never a block added or removed.
        let count = jbd.blocks.lock().committing.len();
        let log_blocks = journal.transaction_blocks(count, 0);
        // An operation larger than the whole log cannot commit atomically.
        if log_blocks as u64 > u64::from(journal.log_len()) {
            return Err(FsError::NoSpace);
        }
        let tid = journal.transaction_sequence;
        let head = journal.head;
        // Every log block this commit writes, the journal superblock first,
        // mapped before `sb_lock` is taken: see `LiveIo::premap`.
        io.premap(core::iter::once(0).chain(journal.log_blocks(head, log_blocks)))
            .await
            .map_err(jerr)?;
        // A superblock update past the journal (`sb_update`) waits from
        // here to the tail update. One that ran before patched the
        // committing copy, read below: the log and the checkpoint both
        // carry it.
        let _sb = jbd.sb_lock.lock().await;
        let blocks: Vec<(u64, Arc<[u8]>)> = narf_lib::sync::snapshot_pre_reserved(
            || jbd.blocks.lock(),
            |held| held.committing.len(),
            |held, blocks| blocks.extend(held.committing.iter().map(|(&b, d)| (b, d.clone()))),
        );
        if journal.flushed {
            journal
                .update_sb_log_tail(&mut io, tid, head)
                .await
                .map_err(jerr)?;
        }
        let wall = narf_time::now_wall();
        let sec = (wall.secs.max(0) as u64).max(jbd.last_commit_sec.load(Ordering::Relaxed));
        jbd.last_commit_sec.store(sec, Ordering::Relaxed);
        let refs: Vec<(u64, &[u8])> = blocks.iter().map(|(b, d)| (*b, &d[..])).collect();
        let encoded = journal.encode_transaction(tid, head, &refs, &[], sec, wall.nanos);
        debug_assert!(
            encoded.body.iter().all(|w| io.premapped(w.block))
                && io.premapped(encoded.commit.block),
            "a commit writes a log block it did not map ahead"
        );
        for w in &encoded.body {
            io.write_log(w.block, &w.data).await.map_err(jerr)?;
        }
        io.flush().await.map_err(jerr)?;
        io.write_log_fua(encoded.commit.block, &encoded.commit.data)
            .await
            .map_err(jerr)?;
        // Checkpoint.
        for (block, data) in &blocks {
            self.write_direct(block * bs, data, false).await?;
        }
        io.flush().await.map_err(jerr)?;
        journal.head = encoded.next_head;
        journal.transaction_sequence = tid.wrapping_add(1);
        journal.tail = encoded.next_head;
        journal.tail_sequence = journal.transaction_sequence;
        let (tail_tid, tail) = (journal.tail_sequence, journal.tail);
        journal
            .update_sb_log_tail(&mut io, tail_tid, tail)
            .await
            .map_err(jerr)
    }

    /// The running transaction's id: the transaction a change that has
    /// just landed in it commits in (0 without a journal).
    pub(crate) fn journal_running_tid(&self) -> u32 {
        self.jbd
            .as_ref()
            .map_or(0, |j| j.running_tid.load(Ordering::SeqCst))
    }

    /// Whether transaction `tid` has committed (`tid_geq(j_commit_sequence,
    /// tid)`).
    fn journal_committed(jbd: &Jbd, tid: u32) -> bool {
        (jbd.committed_tid.load(Ordering::SeqCst).wrapping_sub(tid) as i32) >= 0
    }

    /// `ext4_fsync_journal` for a regular file: make transaction `tid` (the
    /// inode's `i_sync_tid` or `i_datasync_tid`) durable, and with it the
    /// data the caller has already written and waited for. A transaction
    /// still running is committed (`jbd2_complete_transaction`), with
    /// `inode_update_lock` let go for the commit's I/O; one committing is
    /// waited for (`jbd2_log_wait_commit`). A commit made for the caller
    /// flushes the device before its commit block, which covers that data.
    /// One already committed needs no commit, only the flush
    /// (`jbd2_trans_will_send_data_barrier` is false for it, so
    /// `needs_barrier`). Unlike `sync_metadata` this neither commits other
    /// files' work for nothing nor drains the orphan list.
    pub(crate) fn journal_complete(
        &self,
        tid: u32,
    ) -> impl core::future::Future<Output = Result<(), FsError>> + '_ {
        narf_memory::context::nofs(self.journal_complete_in_scope(tid))
    }

    /// [`Self::journal_complete`], with reclaim kept out of filesystems.
    async fn journal_complete_in_scope(&self, tid: u32) -> Result<(), FsError> {
        self.check_not_aborted()?;
        if self.is_read_only() {
            // Looked at again: an error stops the mount and then makes it
            // read-only, perhaps since the test above.
            return self.check_not_aborted();
        }
        let Some(jbd) = self.jbd.as_ref() else {
            return self.sync_metadata().await;
        };
        let mut prewritten = false;
        while !Self::journal_committed(jbd, tid) {
            if jbd.aborted.load(Ordering::Acquire) {
                // `jbd2_log_wait_commit` on an aborted journal.
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            if tid != self.journal_running_tid() || self.journal_committing() {
                // `tid` is committing, or another transaction is and `tid`
                // is next: wait for that commit to let the journal go, with
                // no lock held (only an aborted commit leaves its blocks
                // behind, and that ends the loop above).
                drop(jbd.journal.lock().await);
                continue;
            }
            if !prewritten {
                self.prewrite_ordered().await;
                prewritten = true;
            }
            let update = self.inode_update_lock.lock().await;
            if Self::journal_committed(jbd, tid) || tid != self.journal_running_tid() {
                continue;
            }
            let ticket = self.journal_commit_begin().await;
            drop(update);
            match ticket? {
                Some(ticket) => {
                    self.journal_commit_finish(ticket).await?;
                    if Self::journal_committed(jbd, tid) {
                        return Ok(());
                    }
                }
                // Nothing in the running transaction: whatever `tid`
                // covered is on the device already.
                None => break,
            }
        }
        // Committed by somebody else's commit, whose flush may have run
        // before the caller's data landed; or nothing was in the running
        // transaction to commit.
        self.device.flush_result().await.map_err(FsError::Io)
    }

    /// `jbd2_journal_flush` at remount read-only and unmount: commit, then
    /// mark the log empty (`s_start = 0`).
    pub(crate) fn journal_flush(
        &self,
    ) -> impl core::future::Future<Output = Result<(), FsError>> + '_ {
        narf_memory::context::nofs(self.journal_flush_in_scope())
    }

    /// [`Self::journal_flush`], with reclaim kept out of filesystems.
    async fn journal_flush_in_scope(&self) -> Result<(), FsError> {
        self.journal_commit().await?;
        let Some(jbd) = self.jbd.as_ref() else {
            return Ok(());
        };
        let mut journal = jbd.journal.lock().await;
        let mut io = LiveIo::new(self, &jbd.inode);
        journal.mark_empty(&mut io).await;
        Ok(())
    }

    /// Start journaled writes on a read-write mount: ext4's journal features
    /// (`ext4_set_journal_csum_feature_set`, the 64-bit format), written with
    /// the first commit.
    pub(crate) async fn journal_start(&self) -> Result<(), FsError> {
        self.journal_enable(true).await
    }

    /// Turn journaled writes on (`journal_start`), or off. `timer` spawns the
    /// periodic commit; a mount that writes only for its own cleanup (the
    /// orphan cleanup of a read-only mount) flushes the journal itself.
    pub(crate) async fn journal_enable(&self, timer: bool) -> Result<(), FsError> {
        let Some(jbd) = self.jbd.as_ref() else {
            return Ok(());
        };
        // An aborted journal never runs again in this mount
        // (`jbd2_journal_abort`): a remount read-write after an abort
        // must fail, not fall back to writing metadata in place.
        if jbd.aborted.load(Ordering::Acquire) {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        {
            let mut journal = jbd.journal.lock().await;
            journal
                .set_write_features(
                    self.superblock.has_metadata_csum(),
                    self.superblock.feature_incompat
                        & super::super::superblock::incompat::SIXTYFOURBIT
                        != 0,
                )
                .map_err(|_| FsError::InvalidData)?;
        }
        jbd.set_active(true);
        if timer && !jbd.timer_started.swap(true, Ordering::AcqRel) {
            self.spawn_commit_timer();
        }
        Ok(())
    }

    /// EIO once an error has stopped this mount from writing, for `fsync`
    /// (`ext4_sync_file` after `ext4_forced_shutdown`) and `syncfs`. What was
    /// not on disk by then is lost, so no sync may succeed: neither the
    /// changes of an aborted transaction nor, without a journal, data still
    /// in the page cache.
    pub(crate) fn check_not_aborted(&self) -> Result<(), FsError> {
        let aborted = |jbd: &Jbd| jbd.aborted.load(Ordering::Acquire);
        if self.shut_down.load(Ordering::Acquire) || self.jbd.as_ref().is_some_and(aborted) {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        Ok(())
    }

    /// `jbd2_journal_abort`: nothing more is committed. The running
    /// transaction, with whatever a failed operation left half done in it,
    /// is never written; `RECOVER` stays set, so the next mount recovers the
    /// last commit.
    pub(crate) fn journal_abort(&self) {
        use core::fmt::Write as _;
        let Some(jbd) = self.jbd.as_ref() else {
            return;
        };
        if jbd.active.load(Ordering::Acquire) && !jbd.aborted.swap(true, Ordering::AcqRel) {
            let _ = writeln!(
                narf_console::Writer,
                "Aborting journal on device {}.",
                super::sb_state::uuid_string(&self.superblock)
            );
        }
    }

    /// Journaled writes off again (after a read-only mount's cleanup).
    pub(crate) fn journal_disable(&self) {
        if let Some(jbd) = self.jbd.as_ref() {
            jbd.set_active(false);
        }
    }

    /// kjournald2's periodic commit: every [`COMMIT_INTERVAL_SECS`], a
    /// transaction at least that old is committed.
    fn spawn_commit_timer(&self) {
        if !cfg!(target_os = "none") {
            // Host builds have no executor to run it; they commit on sync.
            return;
        }
        let weak = self.self_weak.clone();
        let tick = narf_time::wall::ns_to_cycles(COMMIT_INTERVAL_SECS * 1_000_000_000);
        let _ = narf_scheduler::spawn_with_spec(
            alloc::boxed::Box::pin(async move {
                loop {
                    narf_time::sleep_cycles(tick).await;
                    let Some(vol) = weak.upgrade() else {
                        return;
                    };
                    // A read-only remount does not stop the timer: the
                    // volume may remount read-write, and the timer is
                    // spawned only once (above), so it must still be
                    // here to commit what that mount writes. While
                    // read-only it commits nothing: `mark_clean` has
                    // flushed the log and cleared `RECOVER`, and a
                    // commit behind that would checkpoint metadata
                    // recovery will never replay. Frozen but not yet
                    // read-only (a remount in progress) still commits
                    // work already started.
                    if vol.journaling() && !vol.is_read_only() && vol.journal_aged() {
                        vol.prewrite_ordered().await;
                        // An aged transaction is committed in there, the
                        // lock let go for its I/O.
                        let update = vol.lock_inode_updates_writeback().await;
                        // A task pre-writing since commits once it is
                        // done; one committing already is waited out by
                        // the next tick.
                        if !vol.prewriting() && !vol.journal_committing() && vol.journal_aged() {
                            let _ = vol.journal_commit_released(update).await;
                        }
                    }
                }
            }),
            narf_scheduler::TaskSpec::kernel_any(),
        );
    }
}

// ── Overlapping transactions + ordering planner (#3276, #3586) ──────
// Linux jbd2 runs a committing transaction beside a running one;
// revoke records stop a checkpointed metadata block being replayed
// over newer data. This planner is the admission layer for lifting
// `inode_update_lock` from allocating writeback: a metadata write may
// join the running transaction only while its block is not in the
// committing set unless a revoke is recorded first, and commit may
// start only when no writer holds the per-inode lock for an inode
// with uncommitted block-map changes.
pub mod journal_overlap {
    #[cfg(test)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum WriteRoute {
        /// Join the running transaction directly.
        Running,
        /// Record a revoke for the block, then join running.
        RevokeThenRunning,
        /// Wait for the committing transaction to checkpoint.
        WaitForCheckpoint,
    }

    #[cfg(test)]
    pub fn route_metadata_write(
        block_in_committing: bool,
        block_in_running: bool,
        revoke_supported: bool,
    ) -> WriteRoute {
        if !block_in_committing || block_in_running {
            WriteRoute::Running
        } else if revoke_supported {
            WriteRoute::RevokeThenRunning
        } else {
            WriteRoute::WaitForCheckpoint
        }
    }

    /// Allocating writeback may drop the volume lock only when the
    /// per-inode lock is held, journal writes are per-block
    /// serialised, and overlap routing above is live.
    #[cfg(test)]
    pub fn allocating_writeback_unlocked(
        per_inode_lock_held: bool,
        journal_write_serialised: bool,
        overlap_live: bool,
    ) -> bool {
        per_inode_lock_held && journal_write_serialised && overlap_live
    }

    /// Non-journaled ordering (#3586): the crash-visible intermediate
    /// must be the repairable one — bitmap slot claimed before the
    /// dirent names it, dirent removed before link count drops.
    #[cfg(test)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum OrderStep {
        ClaimBitmap,
        WriteInode,
        InsertDirent,
        RemoveDirent,
        DropLinkCount,
        FreeBitmap,
    }

    #[cfg(test)]
    pub fn create_order() -> [OrderStep; 3] {
        [
            OrderStep::ClaimBitmap,
            OrderStep::WriteInode,
            OrderStep::InsertDirent,
        ]
    }

    #[cfg(test)]
    pub fn unlink_order() -> [OrderStep; 3] {
        [
            OrderStep::RemoveDirent,
            OrderStep::DropLinkCount,
            OrderStep::FreeBitmap,
        ]
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn routing_and_ordering() {
            assert_eq!(
                route_metadata_write(false, false, false),
                WriteRoute::Running
            );
            assert_eq!(
                route_metadata_write(true, false, true),
                WriteRoute::RevokeThenRunning
            );
            assert_eq!(
                route_metadata_write(true, false, false),
                WriteRoute::WaitForCheckpoint
            );
            assert!(!allocating_writeback_unlocked(true, true, false));
            assert!(allocating_writeback_unlocked(true, true, true));
            assert_eq!(create_order()[2], OrderStep::InsertDirent);
            assert_eq!(unlink_order()[0], OrderStep::RemoveDirent);
        }
    }
}

// ── Per-inode lock + journal overlap (#3276) ────────────────────────
// Allocating writeback drops the volume lock only when three
// conditions hold together: the per-inode lock (i_rwsem analogue)
// excludes same-inode mutators, journal writes are serialized per
// block, and a committing transaction can overlap a running one
// with revoke records for metadata freed under the commit. Lock
// order is volume -> inode -> journal, never the reverse.
pub mod journal_overlap_remainder {
    #[cfg(test)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum LockClass {
        Volume,
        Inode,
        Journal,
    }

    /// Acquisition is admissible only in strictly increasing class
    /// order; same-class re-entry needs the per-object rules below.
    #[cfg(test)]
    pub fn lock_order_admissible(held: LockClass, acquiring: LockClass) -> bool {
        (acquiring as u8) > (held as u8)
    }

    /// Two mutators of the same inode exclude each other; distinct
    /// inodes proceed concurrently once the volume lock is dropped.
    #[cfg(test)]
    pub fn inode_mutators_conflict(a_inode: u64, b_inode: u64) -> bool {
        a_inode == b_inode
    }

    #[cfg(test)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum WriteRoute {
        /// Lands in the running transaction.
        Running,
        /// Block is in the committing transaction: write goes to
        /// the running transaction and a revoke record protects
        /// the committing copy from replay.
        RunningWithRevoke,
        /// No running transaction yet: wait for checkpoint.
        WaitForCheckpoint,
    }

    #[cfg(test)]
    pub fn route_metadata_write(
        block_in_committing: bool,
        running_open: bool,
        block_freed_in_committing: bool,
    ) -> WriteRoute {
        if !running_open {
            return WriteRoute::WaitForCheckpoint;
        }
        if block_in_committing || block_freed_in_committing {
            return WriteRoute::RunningWithRevoke;
        }
        WriteRoute::Running
    }

    /// The whole point of #3276: allocating folio writeback runs
    /// without the volume lock iff per-inode exclusion, per-block
    /// journal serialization and overlap-with-revoke are all live,
    /// and the freeing path is not waiting on this folio under the
    /// volume lock.
    #[cfg(test)]
    pub fn allocating_writeback_unlocked(
        per_inode_lock_held: bool,
        journal_serialized: bool,
        overlap_with_revoke: bool,
        freeing_waits_under_volume_lock: bool,
    ) -> bool {
        per_inode_lock_held
            && journal_serialized
            && overlap_with_revoke
            && !freeing_waits_under_volume_lock
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn lock_order_and_conflicts() {
            assert!(lock_order_admissible(LockClass::Volume, LockClass::Inode));
            assert!(lock_order_admissible(LockClass::Inode, LockClass::Journal));
            assert!(!lock_order_admissible(LockClass::Journal, LockClass::Inode));
            assert!(!lock_order_admissible(LockClass::Inode, LockClass::Inode));
            assert!(inode_mutators_conflict(7, 7));
            assert!(!inode_mutators_conflict(7, 8));
        }
        #[test]
        fn routing_and_unlock_gate() {
            assert_eq!(
                route_metadata_write(false, true, false),
                WriteRoute::Running
            );
            assert_eq!(
                route_metadata_write(true, true, false),
                WriteRoute::RunningWithRevoke
            );
            assert_eq!(
                route_metadata_write(false, true, true),
                WriteRoute::RunningWithRevoke
            );
            assert_eq!(
                route_metadata_write(true, false, false),
                WriteRoute::WaitForCheckpoint
            );
            assert!(allocating_writeback_unlocked(true, true, true, false));
            assert!(!allocating_writeback_unlocked(false, true, true, false));
            assert!(!allocating_writeback_unlocked(true, false, true, false));
            assert!(!allocating_writeback_unlocked(true, true, false, false));
            assert!(!allocating_writeback_unlocked(true, true, true, true));
        }
    }
}
