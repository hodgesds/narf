// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The running transaction's door: operations join it side by side, a
//! commit closes it.
//!
//! Linux's `btrfs_start_transaction` joins the running transaction
//! (`num_writers += 1`) unless a commit has started closing it
//! (`TRANS_STATE_COMMIT_START`), in which case the new writer waits for
//! that commit; `btrfs_commit_transaction` stops new joins and waits for
//! `num_writers` to reach zero. [`TxnGate`] is that shape as an async
//! reader-writer lock with writer preference:
//!
//! - [`TxnGate::join`] — an operation's read-to-stage span. Any number at
//!   once; a new one waits while a commit is waiting or running, so a stream
//!   of operations cannot hold a commit off for ever.
//! - [`TxnGate::close`] — a commit, or anything else that must see no
//!   operation in flight. One at a time, in arrival order, once every
//!   joined operation has left.
//!
//! A commit holds the gate closed for its critical section only, as Linux
//! blocks `btrfs_start_transaction` from `TRANS_STATE_COMMIT_START` to
//! `TRANS_STATE_UNBLOCKED` and no longer:
//!
//! | Linux (`fs/btrfs/transaction.c`) | here |
//! | --- | --- |
//! | `TRANS_STATE_RUNNING`: writers join | gate open, [`TxnGate::join`] |
//! | `COMMIT_START`/`COMMIT_DOING`: no new joins, `num_writers` drains, the trees of the commit are built | [`TxnGate::close`], then the freeze (`write::commit_txn_inner`) |
//! | `UNBLOCKED`: `running_transaction = NULL`, `transaction_wait` woken; writers start the next transaction | the close is dropped once the commit is published (`VolCore::commit_handing_over`); the next batch opens at `gen + 1` |
//! | `btrfs_write_and_wait_transaction`, `write_all_supers` | the write-out lane (`BtrfsVolume::finish_write_out`), with the gate open on the handing-over path; callers that already hold the close run their write-out under it |
//! | `SUPER_COMMITTED`/`COMPLETED`: pinned extents released | `note_durable`, `unpin_through(gen)` |
//!
//! What Linux does before `COMMIT_START` with writers still joined
//! (`btrfs_run_delayed_refs` at `COMMIT_PREP`, and the delayed-ref throttle
//! of every transaction handle) happens inside the freeze here: the commit
//! is closed-form over the batch's reference changes, so its critical
//! section grows with the transaction.
//!
//! The lock order the filesystem keeps: an inode's or directory's lock is
//! always taken *before* joining, never while joined (Linux takes
//! `inode_lock` before `btrfs_start_transaction`). An operation joined here
//! therefore never waits for anything a commit waiting on it could hold.

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The hung-task detector's name for a join waiting behind a commit (Linux
/// `wait_current_trans`, TASK_UNINTERRUPTIBLE). The detail is the task
/// holding the transaction closed, 0 while the close is only queued.
pub(crate) static JOIN_WAIT: narf_lib::hung_task::WaitKind = narf_lib::hung_task::WaitKind {
    name: "btrfs txn join",
    detail: "closer",
};

/// A close waiting for the running operations to leave (Linux
/// `btrfs_commit_transaction` waiting for `num_writers`). The detail is how
/// many operations are still joined.
pub(crate) static CLOSE_WAIT: narf_lib::hung_task::WaitKind = narf_lib::hung_task::WaitKind {
    name: "btrfs txn close",
    detail: "joined",
};

/// The caller's identity: the task whose operation is running — the
/// scheduler task being polled on this CPU, or, for a killed task's
/// operation handed off to another scheduler task to finish
/// ([`narf_filesystem::killable::operation_owner`]), the task it started in —
/// or, where there is no task (a boot initcall driven by `block_on`, the host
/// harness's one thread), the CPU, which such a caller does not leave. Never
/// 0, and never shared with a task: an anonymous caller must not be taken for
/// one that holds a close or a join. It once was: the boot-time btrfs write
/// smoke, run under `block_on`, took itself for the commit timer task while
/// the timer held the transaction closed, and committed inside the timer's
/// commit (aarch64, whose slower boot let the 30 s timer fire mid-smoke).
///
/// The hand-off case is load-bearing for data. An operation joins (or a
/// commit closes) as its task; when that task is killed mid-operation, the
/// operation finishes in another scheduler task. Asked by that task's id,
/// the gate answered "not joined, not closed": a commit's reads took the
/// killable path a commit must never take and gave up (`Busy`), losing every
/// operation in the batch, and `exclusive` waited to close a transaction
/// the operation itself held.
fn task() -> u64 {
    match narf_filesystem::killable::operation_owner() {
        0 => match narf_scheduler::current_task_id().raw() {
            0 => (1 << 63) | narf_lib::percpu::current_cpu() as u64,
            id => id,
        },
        owner => owner,
    }
}

/// Test-only: the identity the gate records for the running code.
#[cfg(feature = "kernel-test")]
pub(crate) fn identity() -> u64 {
    task()
}

#[derive(Default)]
struct State {
    /// Operations joined.
    joined: usize,
    /// Joins per task, so code deep in an operation can tell whether the
    /// task running it is joined ([`TxnGate::joined_by_current`]).
    owners: TcbChunks<(u64, usize)>,
    /// A close is held, and by which task.
    closed: bool,
    closer: u64,
    /// Closes waiting, in arrival order: they go before any new join.
    closers: TcbQueue<u64>,
    /// Every parked future, to wake when the state changes.
    wakers: TcbQueue<(u64, Waker)>,
}

impl State {
    fn park(&mut self, id: u64, waker: &Waker) {
        match self.wakers.iter_mut().find(|(w, _)| *w == id) {
            Some((_, w)) if w.will_wake(waker) => {}
            Some((_, w)) => *w = waker.clone(),
            None => self.wakers.push_back((id, waker.clone())),
        }
    }

    fn unpark(&mut self, id: u64) {
        self.wakers.retain(|(w, _)| *w != id);
    }

    fn own(&mut self, task: u64) {
        self.joined += 1;
        match self.owners.iter_mut().find(|(t, _)| *t == task) {
            Some((_, n)) => *n += 1,
            None => self.owners.push((task, 1)),
        }
    }

    fn disown(&mut self, task: u64) {
        self.joined = self.joined.saturating_sub(1);
        if let Some(at) = self.owners.iter().position(|(t, _)| *t == task) {
            self.owners[at].1 -= 1;
            if self.owners[at].1 == 0 {
                self.owners.swap_remove(at);
            }
        }
    }

    fn take_wakers(&mut self) -> TcbQueue<(u64, Waker)> {
        core::mem::take(&mut self.wakers)
    }
}

/// See the module documentation.
pub(crate) struct TxnGate {
    state: IrqSafeSpinLock<State>,
}

impl core::fmt::Debug for TxnGate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let state = self.state.lock();
        f.debug_struct("TxnGate")
            .field("joined", &state.joined)
            .field("closed", &state.closed)
            .field("closers", &state.closers.len())
            .finish()
    }
}

impl TxnGate {
    pub(crate) fn new() -> Self {
        Self {
            state: IrqSafeSpinLock::new(State::default()),
        }
    }

    /// Join the running transaction for one operation's read-to-stage span.
    #[track_caller]
    pub(crate) fn join(&self) -> JoinFuture<'_> {
        JoinFuture {
            gate: self,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            site: core::panic::Location::caller(),
            blocked: narf_lib::hung_task::BlockedWait::new(),
        }
    }

    /// Close the transaction: wait for every joined operation to leave and
    /// keep new ones out until the guard drops.
    #[track_caller]
    pub(crate) fn close(&self) -> CloseFuture<'_> {
        CloseFuture {
            gate: self,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            queued: false,
            site: core::panic::Location::caller(),
            blocked: narf_lib::hung_task::BlockedWait::new(),
        }
    }

    /// Whether the caller ([`task`]) holds the close.
    pub(crate) fn closed_by_current(&self) -> bool {
        let state = self.state.lock();
        state.closed && state.closer == task()
    }

    /// Whether the caller ([`task`]) is joined.
    pub(crate) fn joined_by_current(&self) -> bool {
        let state = self.state.lock();
        let me = task();
        state.owners.iter().any(|(t, _)| *t == me)
    }

    /// Whether an operation other than the caller's own is joined. A joined
    /// operation may be walking a root it sampled before the caller's
    /// staging replaced it, so staging must not return the blocks that root
    /// named to the allocator while this holds (#3941). The caller's own
    /// joins — however many its nested steps took — do not count: it is not
    /// walking the root its own staging is about to replace.
    pub(crate) fn others_joined(&self) -> bool {
        let state = self.state.lock();
        let me = task();
        let own = state
            .owners
            .iter()
            .find(|(t, _)| *t == me)
            .map_or(0, |&(_, n)| n);
        state.joined > own
    }

    fn wake_all(&self) {
        let wakers = self.state.lock().take_wakers();
        for (_, waker) in wakers {
            waker.wake();
        }
    }

    /// Count one join back in at once, even past a waiting or held close:
    /// only for [`Upgrade`]'s cancellation, which leaves again right after.
    fn force_join(&self, task: u64) {
        self.state.lock().own(task);
    }

    /// Leave without a guard ([`Upgrade`]).
    fn leave(&self, task: u64) {
        {
            let mut state = self.state.lock();
            state.disown(task);
            if state.joined != 0 {
                return;
            }
        }
        self.wake_all();
    }
}

/// [`TxnGate::join`].
pub(crate) struct JoinFuture<'a> {
    gate: &'a TxnGate,
    id: u64,
    /// Where `join()` was called, for the hung-task report.
    site: &'static core::panic::Location<'static>,
    blocked: narf_lib::hung_task::BlockedWait,
}

impl<'a> Future for JoinFuture<'a> {
    type Output = Joined<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Joined<'a>> {
        let this = self.get_mut();
        let mut state = this.gate.state.lock();
        if !state.closed && state.closers.is_empty() {
            let me = task();
            state.own(me);
            state.unpark(this.id);
            drop(state);
            this.blocked.wake();
            return Poll::Ready(Joined {
                gate: this.gate,
                task: me,
            });
        }
        state.park(this.id, cx.waker());
        let closer = state.closer;
        drop(state);
        this.blocked.block(
            &JOIN_WAIT,
            this.site,
            core::ptr::from_ref(this.gate) as usize,
            closer,
        );
        Poll::Pending
    }
}

impl Drop for JoinFuture<'_> {
    fn drop(&mut self) {
        self.gate.state.lock().unpark(self.id);
    }
}

/// One operation joined to the running transaction.
pub(crate) struct Joined<'a> {
    gate: &'a TxnGate,
    task: u64,
}

impl Drop for Joined<'_> {
    fn drop(&mut self) {
        self.gate.leave(self.task);
    }
}

/// [`TxnGate::close`].
pub(crate) struct CloseFuture<'a> {
    gate: &'a TxnGate,
    id: u64,
    queued: bool,
    /// Where `close()` was called, for the hung-task report.
    site: &'static core::panic::Location<'static>,
    blocked: narf_lib::hung_task::BlockedWait,
}

impl<'a> Future for CloseFuture<'a> {
    type Output = Closed<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Closed<'a>> {
        let this = self.get_mut();
        let mut state = this.gate.state.lock();
        if !this.queued {
            state.closers.push_back(this.id);
            this.queued = true;
        }
        if !state.closed && state.joined == 0 && state.closers.front() == Some(&this.id) {
            state.closers.pop_front();
            state.closed = true;
            state.closer = task();
            state.unpark(this.id);
            this.queued = false;
            drop(state);
            this.blocked.wake();
            return Poll::Ready(Closed { gate: this.gate });
        }
        state.park(this.id, cx.waker());
        let joined = state.joined as u64;
        drop(state);
        this.blocked.block(
            &CLOSE_WAIT,
            this.site,
            core::ptr::from_ref(this.gate) as usize,
            joined,
        );
        Poll::Pending
    }
}

impl Drop for CloseFuture<'_> {
    fn drop(&mut self) {
        let front = {
            let mut state = self.gate.state.lock();
            state.unpark(self.id);
            if !self.queued {
                return;
            }
            let front = state.closers.front() == Some(&self.id);
            state.closers.retain(|&c| c != self.id);
            front
        };
        // The next closer, or the joins held back behind this one, may go.
        if front {
            self.gate.wake_all();
        }
    }
}

/// The transaction closed: no operation is joined, none can join.
pub(crate) struct Closed<'a> {
    gate: &'a TxnGate,
}

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.gate.state.lock();
            state.closed = false;
            state.closer = 0;
        }
        self.gate.wake_all();
    }
}

/// A joined operation stepping out to close the transaction itself (a
/// commit it needs, a chunk it must allocate) and back in: Linux's
/// `btrfs_commit_transaction` called with a handle, which waits for every
/// other writer and lets none join meanwhile. The caller's own join is
/// handed in, not held, so the count stays right if the caller's future is
/// dropped half-way: `Drop` counts the join back before the caller's guard
/// counts it out.
pub(crate) struct Upgrade<'a> {
    gate: &'a TxnGate,
    task: u64,
    out: bool,
}

impl<'a> Upgrade<'a> {
    /// Step out of the join the caller holds.
    pub(crate) fn step_out(gate: &'a TxnGate) -> Self {
        let task = task();
        gate.leave(task);
        Upgrade {
            gate,
            task,
            out: true,
        }
    }

    /// Join again, waiting behind any close.
    pub(crate) async fn step_in(mut self) {
        core::mem::forget(self.gate.join().await);
        self.out = false;
    }
}

impl Drop for Upgrade<'_> {
    fn drop(&mut self) {
        if self.out {
            self.gate.force_join(self.task);
        }
    }
}
