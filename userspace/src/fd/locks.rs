// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference (v7.1-rc5, ecd997b0189a): fs/locks.c (`posix_lock_inode`,
// `posix_test_lock`, `locks_remove_posix`, `fcntl_setlk`).

//! Advisory record locks: `fcntl(F_SETLK, F_SETLKW, F_GETLK)` and their
//! `F_OFD_*` counterparts.
//!
//! A lock is attached to the file ([`FileKey`]), so every open of one file
//! sees the same locks. A traditional POSIX lock belongs to a descriptor
//! table (Linux `fl_owner = current->files`): all threads that share the table
//! own it together, a fork child with a table of its own owns none of it, and
//! closing any descriptor of the file through that table drops it. An
//! `F_OFD_*` lock belongs to the open file description.

use super::FileOps;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

/// `l_type` values from POSIX `struct flock`.
pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;

/// `OFFSET_MAX`: the last byte of a lock that reaches to the end of the file,
/// however far that moves.
pub const OFFSET_MAX: i64 = i64::MAX;

/// What an advisory lock, `fcntl` or `flock`, is attached to.
///
/// Linux attaches it to the INODE (`file_inode(filp)->i_flctx`): every open
/// of one file shares one lock list, so independent `open()`s conflict.
/// Keying by the `FileOps` object instead was wrong twice over: a filesystem
/// that builds a fresh `FileOps` per open never conflicted, and a freed
/// object's address could be reused by an unrelated file, which then
/// inherited a phantom holder and blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileKey {
    pub dev: u64,
    pub ino: u64,
    // LINUX-GAP: synthetic files that report no inode (ino == 0) cannot be
    // identified across opens, so their locks are per object. 0 otherwise.
    object: usize,
}

impl FileKey {
    pub fn new(object: usize, dev: u64, ino: u64) -> Self {
        Self {
            dev,
            ino,
            object: if ino == 0 { object } else { 0 },
        }
    }

    pub fn of(ops: &Arc<dyn FileOps>) -> Self {
        Self::new(
            Arc::as_ptr(ops) as *const () as usize,
            ops.inode_attrs().dev,
            ops.ino(),
        )
    }

    /// The queue F_SETLKW waits on for this file; never 0. Two files may share
    /// one: a waiter that is woken tries its lock again.
    pub fn wait_queue(self) -> usize {
        let mut hash = 0u64;
        for word in [self.dev, self.ino, self.object as u64] {
            hash = (hash ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            hash ^= hash >> 32;
        }
        hash as usize | 1
    }
}

/// Which OWNER NAMESPACE a lock's `owner` field names. A process's own OFD
/// lock and its own POSIX lock have different owners, and do conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    /// Owned by a descriptor table ([`super::FdTable::record_lock_owner`]).
    Posix,
    /// `FL_OFDLCK`, `fl_owner = filp` — released only when the last
    /// descriptor referring to that open file description is closed,
    /// and inherited across fork because the description is shared.
    Ofd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub owner: u64,
    pub kind: LockKind,
    /// `flc_pid`: the ProcessId (tgid) that took the lock, for F_GETLK and
    /// `/proc/locks`. It has no part in who owns it.
    pub pid: u64,
    /// F_RDLCK or F_WRLCK; F_UNLCK in a request to unlock.
    pub ty: i16,
    /// First and last byte; [`OFFSET_MAX`] is the end of the file.
    pub start: i64,
    pub end: i64,
}

impl Lock {
    pub fn overlaps(&self, other: &Lock) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// `posix_same_owner`.
    pub fn same_owner(&self, other: &Lock) -> bool {
        self.kind == other.kind && self.owner == other.owner
    }

    /// `posix_locks_conflict`.
    pub fn conflicts(&self, other: &Lock) -> bool {
        !self.same_owner(other)
            && self.overlaps(other)
            && (self.ty == F_WRLCK || other.ty == F_WRLCK)
    }
}

/// Every lock, by file. The locks of one owner on one file never overlap, and
/// two of one type never touch: [`set`] joins them.
static TABLE: IrqSafeSpinLock<BTreeMap<FileKey, Vec<Lock>>> = IrqSafeSpinLock::new(BTreeMap::new());

/// `posix_lock_inode`: install `request`, or unlock its range for F_UNLCK.
///
/// A request conflicts only with other owners. For the same owner it decides
/// the type of every byte in its range: what reaches out of an older lock at
/// either side keeps that lock's type, and a neighbour of the same type is
/// joined. Returns whether it gave up any lock or turned a write lock into a
/// read lock, so that waiters must be woken; or the lock in the way.
pub fn set(file: FileKey, request: Lock) -> Result<bool, Lock> {
    let mut table = TABLE.lock();
    let Some(locks) = table.get_mut(&file) else {
        if request.ty != F_UNLCK {
            table.insert(file, Vec::from([request]));
        }
        return Ok(false);
    };
    if request.ty != F_UNLCK {
        if let Some(blocker) = locks.iter().find(|lock| lock.conflicts(&request)) {
            return Err(*blocker);
        }
    }
    let mut joined = request;
    let mut weaker = false;
    let mut kept = Vec::with_capacity(locks.len() + 2);
    for lock in locks.drain(..) {
        if !lock.same_owner(&request) {
            kept.push(lock);
        } else if lock.ty == request.ty {
            // "start - 1" and not "end + 1", which overflows at OFFSET_MAX.
            if lock.end < request.start - 1 || lock.start - 1 > request.end {
                kept.push(lock);
            } else {
                joined.start = joined.start.min(lock.start);
                joined.end = joined.end.max(lock.end);
            }
        } else if !lock.overlaps(&request) {
            kept.push(lock);
        } else {
            weaker |= request.ty != F_WRLCK;
            if lock.start < request.start {
                kept.push(Lock {
                    end: request.start - 1,
                    ..lock
                });
            }
            if lock.end > request.end {
                kept.push(Lock {
                    start: request.end + 1,
                    ..lock
                });
            }
        }
    }
    if request.ty != F_UNLCK {
        kept.push(joined);
    }
    kept.sort_by_key(|lock| lock.start);
    if kept.is_empty() {
        table.remove(&file);
    } else {
        *locks = kept;
    }
    Ok(weaker)
}

/// `posix_test_lock`: the first lock that `request` would conflict with. Asked
/// about F_UNLCK (`F_OFD_GETLK` only), the first lock its owner has there.
pub fn probe(file: FileKey, request: Lock) -> Option<Lock> {
    TABLE.lock().get(&file)?.iter().copied().find(|lock| {
        if request.ty == F_UNLCK {
            lock.same_owner(&request) && lock.overlaps(&request)
        } else {
            lock.conflicts(&request)
        }
    })
}

/// Every record lock currently held, for `/proc/locks`.
pub fn snapshot() -> Vec<(FileKey, Lock)> {
    TABLE
        .lock()
        .iter()
        .flat_map(|(file, locks)| locks.iter().map(|lock| (*file, *lock)))
        .collect()
}

/// `locks_remove_posix`: the descriptor table `owner` closed a descriptor of
/// `file`, which drops every POSIX lock it has there, whichever descriptor
/// they were taken through.
pub(crate) fn remove_posix(file: FileKey, owner: u64) {
    let everything = Lock {
        owner,
        kind: LockKind::Posix,
        pid: 0,
        ty: F_UNLCK,
        start: 0,
        end: OFFSET_MAX,
    };
    if set(file, everything) == Ok(true) {
        wake_waiters(file);
    }
}

/// Drop every POSIX lock of a descriptor table that is gone.
pub(crate) fn release_posix_owner(owner: u64) {
    for file in release_owner(owner, LockKind::Posix) {
        wake_waiters(file);
    }
}

/// Drop every OFD lock held by one open file description. Called from
/// that description's `Drop`, which is precisely "the last descriptor
/// referring to it was closed" — the release rule an OFD lock has
/// instead of the process-exit one.
///
/// That may be under a descriptor table's lock, where nothing can be woken:
/// a waiter finds out by the timeout of its park.
pub(crate) fn release_ofd_owner(owner: u64) {
    release_owner(owner, LockKind::Ofd);
}

fn release_owner(owner: u64, kind: LockKind) -> Vec<FileKey> {
    let mut released = Vec::new();
    TABLE.lock().retain(|file, locks| {
        let before = locks.len();
        locks.retain(|lock| !(lock.kind == kind && lock.owner == owner));
        if locks.len() != before {
            released.push(*file);
        }
        !locks.is_empty()
    });
    released
}

// ── F_SETLKW waiters ─────────────────────────────────────────────
//
// queue → (tid → waker). Registered by `park_should_block` while a
// task is parked in a blocked F_SETLKW (the uctx `flock_key` field
// routes it here, exactly like `futex_uaddr` routes to the futex
// queue); drained-and-woken by the unlock paths so a waiter retries
// IMMEDIATELY instead of riding out its 1 ms wheel backstop. The
// backstop stays armed — it bounds the register-vs-unlock race
// window to one period, so a missed wake degrades, never wedges.
type Waiters = BTreeMap<u64, core::task::Waker>;
static WAITERS: IrqSafeSpinLock<BTreeMap<usize, Waiters>> = IrqSafeSpinLock::new(BTreeMap::new());

pub fn register_waiter(queue: usize, tid: u64, waker: core::task::Waker) {
    WAITERS.lock().entry(queue).or_default().insert(tid, waker);
}

pub fn drop_waiter(queue: usize, tid: u64) {
    let mut queues = WAITERS.lock();
    if let Some(waiters) = queues.get_mut(&queue) {
        waiters.remove(&tid);
        if waiters.is_empty() {
            queues.remove(&queue);
        }
    }
}

/// Drop `tid` from every queue (task exit).
pub fn drop_waiter_owner(tid: u64) {
    WAITERS.lock().retain(|_, waiters| {
        waiters.remove(&tid);
        !waiters.is_empty()
    });
}

/// Take every waiter parked on `queue`. The caller fires the wakes
/// AFTER this lock is dropped (wake() may re-enter the scheduler).
pub fn drain_waiters(queue: usize) -> Vec<(u64, core::task::Waker)> {
    WAITERS
        .lock()
        .remove(&queue)
        .map(|waiters| waiters.into_iter().collect())
        .unwrap_or_default()
}

/// Have everyone who waits for a lock on `file` try again.
pub(crate) fn wake_waiters(file: FileKey) {
    for (waiter, waker) in drain_waiters(file.wait_queue()) {
        crate::handlers::wake_one(waiter, waker);
    }
}

#[doc(hidden)]
pub fn __test_reset() {
    TABLE.lock().clear();
    WAITERS.lock().clear();
}
