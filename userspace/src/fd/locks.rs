// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference (v7.1-rc5, ecd997b0189a): fs/locks.c (`posix_lock_inode`,
// `flock_lock_inode`, `locks_insert_block`, `posix_locks_deadlock`,
// `locks_remove_file`, `locks_show`).

//! Advisory locks: `flock(2)`, `fcntl(F_SETLK, F_SETLKW, F_GETLK)` and the
//! `F_OFD_*` commands.
//!
//! A lock is attached to the file ([`FileKey`]), so every open of one file
//! sees the same locks. A traditional POSIX lock belongs to a descriptor
//! table (Linux `fl_owner = current->files`): all threads that share the table
//! own it together, a fork child with a table of its own owns none of it, and
//! closing any descriptor of the file through that table drops it. An
//! `F_OFD_*` lock and a `flock` belong to the open file description.
//!
//! A request that has to wait waits for one lock, or for an earlier request
//! that is in its way too. It is recorded as blocked under the same lock under
//! which the conflict was found, and is woken when that lock changes or goes,
//! so it never has to look again by itself.

use super::FileOps;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::task::Waker;
use narf_filesystem::{InodeKey, SuperActive};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_map::TcbChunks;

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
#[derive(Clone, Copy, Debug)]
pub struct FileKey {
    /// [`SuperActive::inode_identity`] of its superblock, which the open file
    /// description of every lock holds. 0 for a file on no mount, or with an
    /// `st_dev` of its own.
    inodes: usize,
    /// The inode's [`InodeKey`], or `st_dev` and the inode number.
    key: InodeKey,
    // LINUX-GAP: synthetic files that report no inode (ino == 0) cannot be
    // identified across opens, so their locks are per object. 0 otherwise.
    object: usize,
    /// `st_dev` and `st_ino` when the key was made, for `/proc/locks`. No part of
    /// what the key names: an overlay file gets others when it is copied up.
    shown: (u64, u64),
}

impl PartialEq for FileKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for FileKey {}

impl PartialOrd for FileKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FileKey {
    fn cmp(&self, other: &Self) -> Ordering {
        let names = |file: &Self| (file.inodes, file.key, file.object);
        names(self).cmp(&names(other))
    }
}

impl FileKey {
    /// The open file `ops` on the superblock `active`, if it is on one.
    ///
    /// LINUX-GAP: a file in the upper layer of an overlay is that layer's own, so
    /// on a filesystem with an `st_dev` (tmpfs) a lock through the overlay meets
    /// one in the layer.
    pub fn of(ops: &TcbArc<dyn FileOps>, active: Option<&TcbArc<SuperActive>>) -> Self {
        let object = TcbArc::as_ptr(ops) as *const () as usize;
        let (dev, ino) = (ops.inode_attrs().dev, ops.ino());
        let mut key = ops.inode_key();
        let mut inodes = active.map_or(0, |active| active.inode_identity());
        // The key of an overlay's lower file has a `dev`, as its `st_dev` changes.
        if key.ino == 0 || (key.dev == 0 && dev != 0) {
            inodes = 0;
            key = InodeKey { dev, space: 0, ino };
        }
        Self {
            inodes,
            key,
            object: if key.ino == 0 { object } else { 0 },
            shown: (dev, ino),
        }
    }

    /// The key of a file that is known by its object alone.
    #[doc(hidden)]
    pub fn __test_object(object: usize) -> Self {
        let key = InodeKey {
            dev: 0,
            space: 0,
            ino: 0,
        };
        Self {
            inodes: 0,
            key,
            object,
            shown: (0, 0),
        }
    }

    /// `st_dev` and `st_ino`, for `/proc/locks`.
    pub fn numbers(&self) -> (u64, u64) {
        self.shown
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
    /// `flock(2)`: a lock on the whole file that the open file description
    /// owns. It never meets a record lock.
    Flock,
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
    /// `flock_make_lock`. `ty` is `flock_translate_cmd`'s: F_RDLCK for LOCK_SH,
    /// F_WRLCK for LOCK_EX, F_UNLCK for LOCK_UN.
    pub fn flock(owner: u64, pid: u64, ty: i16) -> Self {
        Self {
            owner,
            kind: LockKind::Flock,
            pid,
            ty,
            start: 0,
            end: OFFSET_MAX,
        }
    }

    pub fn overlaps(&self, other: &Lock) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// `posix_same_owner`, and `flc_file` for a `flock`.
    pub fn same_owner(&self, other: &Lock) -> bool {
        self.kind == other.kind && self.owner == other.owner
    }

    /// `posix_locks_conflict`, `flock_locks_conflict`.
    pub fn conflicts(&self, other: &Lock) -> bool {
        self.is_flock() == other.is_flock()
            && !self.same_owner(other)
            && self.overlaps(other)
            && (self.ty == F_WRLCK || other.ty == F_WRLCK)
    }

    fn is_flock(&self) -> bool {
        self.kind == LockKind::Flock
    }
}

/// What Linux calls a `struct file_lock`, held or asked for, has an identity:
/// requests wait for one of them.
type LockId = u64;

#[derive(Clone, Copy, Debug)]
struct Held {
    id: LockId,
    lock: Lock,
}

/// `struct file_lock_context`.
#[derive(Debug, Default)]
struct FileLocks {
    /// `flc_posix`: POSIX and OFD locks. Those of one owner are together, by
    /// start; they never overlap, and two of one type never touch.
    records: Vec<Held>,
    /// `flc_flock`.
    flocks: Vec<Held>,
}

impl FileLocks {
    fn list(&self, kind: LockKind) -> &Vec<Held> {
        match kind {
            LockKind::Posix | LockKind::Ofd => &self.records,
            LockKind::Flock => &self.flocks,
        }
    }

    fn held(&self) -> impl Iterator<Item = &Held> {
        self.records.iter().chain(&self.flocks)
    }

    fn is_empty(&self) -> bool {
        self.records.is_empty() && self.flocks.is_empty()
    }
}

/// What somebody asks for.
#[derive(Clone, Copy, Debug)]
struct Ask {
    id: LockId,
    file: FileKey,
    lock: Lock,
    task: u64,
}

/// A request that had to wait: an entry of some `flc_blocked_requests`.
#[derive(Debug)]
struct Waiting {
    ask: Ask,
    /// `flc_blocker`: the held lock, or the earlier request, in the way. None
    /// once that is gone: the request was woken and will ask again.
    blocker: Option<LockId>,
    waker: Option<Waker>,
}

/// Every advisory lock, and every request that waits for one. Linux has a lock
/// per file and `blocked_lock_lock` across all of them for the second part,
/// which the deadlock check needs.
#[derive(Debug)]
struct Table {
    files: BTreeMap<FileKey, FileLocks>,
    /// In the order in which they began to wait.
    waiting: Vec<Waiting>,
    last_id: LockId,
}

static TABLE: IrqSafeSpinLock<Table> = IrqSafeSpinLock::new(Table {
    files: BTreeMap::new(),
    waiting: Vec::new(),
    last_id: 0,
});

/// Requests to wake once [`TABLE`] is unlocked: a wake enters the scheduler.
#[derive(Debug, Default)]
#[must_use]
struct Wakes(Vec<(u64, Waker)>);

impl Wakes {
    fn fire(self) {
        for (task, waker) in self.0 {
            crate::handlers::wake_one(task, waker);
        }
    }
}

/// `MAX_DEADLK_ITERATIONS`.
const MAX_DEADLK_ITERATIONS: usize = 10;

impl Table {
    fn new_id(&mut self) -> LockId {
        self.last_id += 1;
        self.last_id
    }

    /// `locks_wake_up_blocks`: whatever waits for `id` asks again.
    fn wake_blocks(&mut self, id: LockId, wakes: &mut Wakes) {
        for request in &mut self.waiting {
            if request.blocker == Some(id) {
                request.blocker = None;
                let waker = request.waker.take();
                wakes.0.extend(waker.map(|waker| (request.ask.task, waker)));
            }
        }
    }

    /// `locks_move_blocks`: request `from` was granted as lock `to`.
    fn move_blocks(&mut self, to: LockId, from: LockId) {
        for request in &mut self.waiting {
            if request.blocker == Some(from) {
                request.blocker = Some(to);
            }
        }
    }

    /// `locks_insert_block`: wait for `blocker`, or for a request that waits
    /// for it already and is in the way too.
    fn insert_block(&mut self, mut blocker: LockId, ask: &Ask, wakes: &mut Wakes) {
        self.waiting.retain(|request| request.ask.id != ask.id);
        while let Some(earlier) = self
            .waiting
            .iter()
            .find(|other| other.blocker == Some(blocker) && other.ask.lock.conflicts(&ask.lock))
        {
            blocker = earlier.ask.id;
        }
        self.waiting.push(Waiting {
            ask: *ask,
            blocker: Some(blocker),
            waker: None,
        });
        // They conflict with this request, but perhaps not with what it waits
        // for.
        self.wake_blocks(ask.id, wakes);
    }

    fn request(&self, id: LockId) -> Option<&Waiting> {
        self.waiting.iter().find(|request| request.ask.id == id)
    }

    fn find(&self, file: FileKey, id: LockId) -> Option<Lock> {
        if let Some(request) = self.request(id) {
            return Some(request.ask.lock);
        }
        let held = self.files.get(&file)?.held().find(|held| held.id == id)?;
        Some(held.lock)
    }

    /// `what_owner_is_waiting_for`: the lock that keeps the owner of `lock`
    /// waiting. Only a wait for a POSIX lock counts; an open file description
    /// is nobody who could wait.
    fn owner_waits_for(&self, lock: &Lock) -> Option<Lock> {
        let request = self.waiting.iter().rev().find(|request| {
            let blocker = request
                .blocker
                .and_then(|id| self.find(request.ask.file, id));
            request.ask.lock.same_owner(lock)
                && blocker.is_some_and(|blocker| blocker.kind == LockKind::Posix)
        })?;
        let mut root = request.blocker?;
        while let Some(earlier) = self.request(root).and_then(|request| request.blocker) {
            root = earlier;
        }
        self.find(request.ask.file, root)
    }

    /// `posix_locks_deadlock`: would `caller`, waiting for `blocker`, wait for
    /// itself?
    fn deadlock(&self, caller: &Lock, blocker: &Lock) -> bool {
        if caller.kind != LockKind::Posix {
            return false;
        }
        let mut next = self.owner_waits_for(blocker);
        for _ in 0..=MAX_DEADLK_ITERATIONS {
            match next {
                Some(blocker) if blocker.same_owner(caller) => return true,
                Some(blocker) => next = self.owner_waits_for(&blocker),
                None => return false,
            }
        }
        false
    }

    /// `posix_lock_inode`, `flock_lock_inode`: grant a request, or unlock for
    /// F_UNLCK. If another lock is in the way, the request waits for it if it
    /// `sleeps`.
    fn set(&mut self, ask: &Ask, sleeps: bool, wakes: &mut Wakes) -> Result<(), Refused> {
        let lock = ask.lock;
        if lock.is_flock() && !self.drop_flock(ask, wakes) {
            return Ok(());
        }
        if lock.ty == F_UNLCK {
            if !lock.is_flock() {
                self.set_range(ask, wakes);
            }
            return Ok(());
        }
        let held = self.files.get(&ask.file).map(|file| file.list(lock.kind));
        let blocker = held.and_then(|held| held.iter().find(|held| held.lock.conflicts(&lock)));
        if let Some(blocker) = blocker.copied() {
            if !sleeps {
                return Err(Refused::Conflict(blocker.lock));
            }
            // None of them may count in the check below.
            self.wake_blocks(ask.id, wakes);
            if self.deadlock(&lock, &blocker.lock) {
                return Err(Refused::Deadlock);
            }
            self.insert_block(blocker.id, ask, wakes);
            return Err(Refused::Blocked);
        }
        if lock.is_flock() {
            let id = self.new_id();
            let file = self.files.entry(ask.file).or_default();
            file.flocks.push(Held { id, lock });
            self.move_blocks(id, ask.id);
        } else {
            self.set_range(ask, wakes);
        }
        Ok(())
    }

    /// The first part of `flock_lock_inode`: a description that has a lock of
    /// another type gives that up, before it is known whether it can have the
    /// new one. False if it has what it asks for.
    fn drop_flock(&mut self, ask: &Ask, wakes: &mut Wakes) -> bool {
        let Some(file) = self.files.get_mut(&ask.file) else {
            return true;
        };
        let own = |held: &Held| held.lock.same_owner(&ask.lock);
        let Some(index) = file.flocks.iter().position(own) else {
            return true;
        };
        if file.flocks[index].lock.ty == ask.lock.ty {
            return false;
        }
        let old = file.flocks.remove(index);
        if file.is_empty() {
            self.files.remove(&ask.file);
        }
        self.wake_blocks(old.id, wakes);
        true
    }

    /// The rest of `posix_lock_inode`: the request decides the type of every
    /// byte in its range. What reaches out of an older lock of its owner at
    /// either side keeps that lock's type, and a neighbour of the same type is
    /// joined. Waiters of a lock that lost bytes or its type ask again.
    fn set_range(&mut self, ask: &Ask, wakes: &mut Wakes) {
        let lock = ask.lock;
        if lock.ty == F_UNLCK && !self.files.contains_key(&ask.file) {
            return;
        }
        let file = self.files.entry(ask.file).or_default();
        let own = |held: &Held| held.lock.same_owner(&lock);
        let place = file.records.iter().position(own);
        let place = place.unwrap_or(file.records.len());
        let count = file.records[place..].iter().take_while(|h| own(h)).count();
        let old: Vec<Held> = file.records.drain(place..place + count).collect();

        let mut joined: Option<Held> = None;
        let (mut start, mut end) = (lock.start, lock.end);
        let mut kept = Vec::with_capacity(old.len() + 2);
        let mut changed = Vec::new();
        for mut held in old {
            if held.lock.ty == lock.ty {
                // "start - 1" and not "end + 1", which overflows at OFFSET_MAX.
                if held.lock.end < start - 1 || held.lock.start - 1 > end {
                    kept.push(held);
                    continue;
                }
                start = start.min(held.lock.start);
                end = end.max(held.lock.end);
                match joined {
                    None => joined = Some(held),
                    Some(_) => changed.push(held.id),
                }
                continue;
            }
            if !held.lock.overlaps(&lock) {
                kept.push(held);
                continue;
            }
            changed.push(held.id);
            let left = held.lock.start < lock.start;
            let right = held.lock.end > lock.end;
            if left && right {
                self.last_id += 1;
                let mut part = Held {
                    id: self.last_id,
                    ..held
                };
                part.lock.end = lock.start - 1;
                kept.push(part);
            } else if left {
                held.lock.end = lock.start - 1;
            }
            if right {
                held.lock.start = lock.end + 1;
            }
            if left || right {
                kept.push(held);
            }
        }
        let mut granted = None;
        if lock.ty != F_UNLCK {
            let mut held = joined.unwrap_or_else(|| {
                self.last_id += 1;
                granted = Some(self.last_id);
                Held {
                    id: self.last_id,
                    lock,
                }
            });
            (held.lock.start, held.lock.end) = (start, end);
            kept.push(held);
        }
        kept.sort_by_key(|held| held.lock.start);
        file.records.splice(place..place, kept);
        if file.is_empty() {
            self.files.remove(&ask.file);
        }
        if let Some(id) = granted {
            self.move_blocks(id, ask.id);
        }
        for id in changed {
            self.wake_blocks(id, wakes);
        }
    }

    /// `locks_delete_block`: the request is over.
    fn delete_block(&mut self, id: LockId, wakes: &mut Wakes) {
        self.wake_blocks(id, wakes);
        self.waiting.retain(|request| request.ask.id != id);
    }
}

/// Why a request was not granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// -EAGAIN. The lock in the way.
    Conflict(Lock),
    /// `FILE_LOCK_DEFERRED`: it waits.
    Blocked,
    /// -EDEADLK.
    Deadlock,
}

/// One lock request of a system call: `struct file_lock` on its stack. Dropping
/// it ends its wait.
#[derive(Debug)]
pub struct Request(Ask);

impl Request {
    /// `lock` is what `task` asks for, or the range to unlock for F_UNLCK.
    pub fn new(file: FileKey, lock: Lock, task: u64) -> Self {
        let id = TABLE.lock().new_id();
        Self(Ask {
            id,
            file,
            lock,
            task,
        })
    }

    pub(crate) fn id(&self) -> usize {
        self.0.id as usize
    }

    /// Ask for the lock. [`Refused::Blocked`] means that the request waits
    /// until [`Request::woken`], and has to ask again then.
    pub fn set(&self, sleeps: bool) -> Result<(), Refused> {
        let mut wakes = Wakes::default();
        let result = TABLE.lock().set(&self.0, sleeps, &mut wakes);
        wakes.fire();
        result
    }

    /// `list_empty(&fl->c.flc_blocked_member)`.
    pub fn woken(&self) -> bool {
        let table = TABLE.lock();
        table.request(self.0.id).is_none_or(|r| r.blocker.is_none())
    }

    /// Who to wake. Check [`Request::woken`] after this and before sleeping.
    pub fn arm(&self, waker: &Waker) {
        let mut table = TABLE.lock();
        if let Some(request) = table.waiting.iter_mut().find(|r| r.ask.id == self.0.id) {
            request.waker = Some(waker.clone());
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        let mut wakes = Wakes::default();
        TABLE.lock().delete_block(self.0.id, &mut wakes);
        wakes.fire();
    }
}

/// Install or unlock `lock` at once, or return the lock in the way.
pub fn set(file: FileKey, lock: Lock) -> Result<(), Lock> {
    let mut wakes = Wakes::default();
    let mut table = TABLE.lock();
    let ask = Ask {
        id: table.new_id(),
        file,
        lock,
        task: 0,
    };
    let result = table.set(&ask, false, &mut wakes);
    drop(table);
    wakes.fire();
    match result {
        Err(Refused::Conflict(blocker)) => Err(blocker),
        _ => Ok(()),
    }
}

/// `posix_test_lock`: the first lock that `request` would conflict with. Asked
/// about F_UNLCK (`F_OFD_GETLK` only), the first lock its owner has there.
pub fn probe(file: FileKey, request: Lock) -> Option<Lock> {
    let table = TABLE.lock();
    let mut held = table.files.get(&file)?.records.iter().map(|held| held.lock);
    held.find(|lock| {
        if request.ty == F_UNLCK {
            lock.same_owner(&request) && lock.overlaps(&request)
        } else {
            lock.conflicts(&request)
        }
    })
}

/// One line of `/proc/locks`.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub file: FileKey,
    pub lock: Lock,
    /// The number of the held lock, from 1. Requests that wait for it have the
    /// same.
    pub number: usize,
    /// 0 for a held lock, 1 for a request that waits for it, 2 for one that
    /// waits for that request.
    pub depth: usize,
}

/// Every lock, each with the requests that wait for it (`locks_show`).
pub fn snapshot() -> Vec<Row> {
    fn blocked_on(table: &Table, id: LockId, row: Row, rows: &mut Vec<Row>) {
        for request in table.waiting.iter().filter(|r| r.blocker == Some(id)) {
            let row = Row {
                lock: request.ask.lock,
                depth: row.depth + 1,
                ..row
            };
            rows.push(row);
            blocked_on(table, request.ask.id, row, rows);
        }
    }
    let table = TABLE.lock();
    let mut rows = Vec::new();
    let mut number = 0;
    for (file, locks) in &table.files {
        for held in locks.held() {
            number += 1;
            let row = Row {
                file: *file,
                lock: held.lock,
                number,
                depth: 0,
            };
            rows.push(row);
            blocked_on(&table, held.id, row, &mut rows);
        }
    }
    rows
}

/// `locks_remove_posix`: the descriptor table `owner` closed a descriptor of
/// `file`, which drops every POSIX lock it has there, whichever descriptor
/// they were taken through.
pub(crate) fn remove_posix(file: FileKey, owner: u64) {
    remove(file, owner, LockKind::Posix);
}

/// `locks_remove_file`: the last descriptor of open file description `owner`
/// was closed.
pub(super) fn remove_description(file: FileKey, owner: u64) {
    remove(file, owner, LockKind::Ofd);
    remove(file, owner, LockKind::Flock);
}

fn remove(file: FileKey, owner: u64, kind: LockKind) {
    let everything = Lock {
        kind,
        ..Lock::flock(owner, 0, F_UNLCK)
    };
    let _ = set(file, everything);
}

/// Drop every POSIX lock of a descriptor table that is gone.
pub(crate) fn release_posix_owner(owner: u64) {
    let own = |held: &Held| held.lock.kind == LockKind::Posix && held.lock.owner == owner;
    let files: TcbChunks<FileKey> = (TABLE.lock().files.iter())
        .filter(|(_, file)| file.records.iter().any(own))
        .map(|(file, _)| *file)
        .collect();
    for file in files {
        remove_posix(file, owner);
    }
}

/// A task that the executor dropped in the middle of its wait leaves its
/// request behind.
pub(crate) fn forget_task(task: u64) {
    let mut wakes = Wakes::default();
    let mut table = TABLE.lock();
    while let Some(request) = table.waiting.iter().find(|r| r.ask.task == task) {
        let id = request.ask.id;
        table.delete_block(id, &mut wakes);
    }
    drop(table);
    wakes.fire();
}

#[doc(hidden)]
pub fn __test_reset() {
    let mut table = TABLE.lock();
    table.files.clear();
    table.waiting.clear();
}
