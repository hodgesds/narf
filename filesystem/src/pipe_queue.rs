// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sleepable ownership for payload work; lockless snapshots for poll/close.
use crate::pipe_buffer::PipeBufs;
use crate::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};
use core::{
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use narf_lib::mutex::{Mutex, MutexGuard};

const FULL: u64 = 1 << 63;

/// What one completed pipe transfer changed, sampled under the payload mutex.
///
/// These are the locals Linux `anon_pipe_read`/`anon_pipe_write` keep
/// (fs/pipe.c): a write wakes readers only when the ring `was_empty`; a read
/// wakes writers only when it freed a slot of a full ring (`wake_writer |=
/// pipe_full(...)` before each retired buffer); once poll/select/epoll has
/// registered (`poll_usage`) every transfer notifies. A task that slept during
/// this call passes the baton to the next exclusive waiter on its own side
/// when work remains (`wake_next_reader` / `wake_next_writer`). `level` marks a
/// transfer that moved the opposite readiness bit down (a write that filled
/// the ring, a read that drained it): the durable readiness cell must publish
/// that level, but Linux wakes nobody for it.
///
/// No wake carries a preemption request: Linux issues the same `WF_SYNC`
/// `wake_up_interruptible_sync_poll` for every transfer size, and with
/// `NEXT_BUDDY` off (kernel/sched/features.h) a sync wake never asks the
/// scheduler to preempt the waker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// `POLL_IN` for bytes added, `POLL_OUT` for room freed, 0 for a pure
    /// level reconciliation.
    pub event: u32,
    /// Linux's wake condition for the opposite side.
    pub wake_peer: bool,
    /// The opposite readiness bit fell: publish without waking.
    pub level: bool,
    /// Wake the next exclusive waiter on the caller's own side.
    pub relay: bool,
}

impl Transfer {
    /// Reconcile the durable level only (first activation of the cell).
    pub const LEVEL: Self = Self {
        event: 0,
        wake_peer: false,
        level: true,
        relay: false,
    };

    /// `F_SETPIPE_SZ`: `pipe_resize_ring` ends with
    /// `wake_up_interruptible(&pipe->wr_wait)`, and a shrink can make the
    /// ring full.
    pub const RESIZED: Self = Self {
        event: POLL_OUT,
        wake_peer: true,
        level: true,
        relay: false,
    };

    /// Bytes were added. `slept`: this caller blocked during the call, or
    /// cannot tell (a re-executed syscall); passing `true` only permits a
    /// relay to a writer that can make progress.
    pub fn write(was_empty: bool, now_full: bool, slept: bool) -> Self {
        Self {
            event: POLL_IN,
            wake_peer: was_empty,
            level: now_full,
            relay: slept && !now_full,
        }
    }

    /// Bytes were consumed. `freed_room`: the ring was full and is no longer.
    pub fn read(freed_room: bool, now_empty: bool, slept: bool) -> Self {
        Self {
            event: POLL_OUT,
            wake_peer: freed_room,
            level: now_empty,
            relay: slept && !now_empty,
        }
    }

    /// Linux makes no wake call at all for such a transfer.
    pub fn is_silent(&self, poll_usage: bool) -> bool {
        !(self.wake_peer || self.level || self.relay || poll_usage)
    }
}

/// Publish `transfer` into a pipe's durable readiness cell whose current
/// level is `add` (bits to set) / `clear` (bits to clear). Callers hold their
/// publication lock so a delayed older transfer cannot overwrite a newer level.
/// The peer to wake goes into `wakes`, which they drop after that lock.
pub fn publish(
    cell: &narf_lib::readiness::Readiness,
    add: u32,
    clear: u32,
    transfer: Transfer,
    poll_usage: bool,
    wakes: &mut narf_scheduler::SyncWakes,
) {
    // A wake event is an explicit wait-queue wakeup: it reaches ordinary
    // observers and one exclusive blocker even when the level did not rise.
    let notify = if transfer.wake_peer || poll_usage {
        (transfer.event | POLL_HUP | POLL_ERR) & add
    } else {
        0
    };
    let continuation = if transfer.relay && transfer.event != 0 {
        (POLL_IN | POLL_OUT) & !transfer.event
    } else {
        0
    };
    // WF_SYNC-shaped handoff (#3111): on the empty-to-non-empty (write) or
    // freed-room (read) edge — the transfer that wakes the peer — route the
    // selected exclusive waiter through the scheduler's synchronous handoff
    // (`wake_urgent_task`) instead of the generic wake, so a ping-pong peer
    // is co-located with its producer instead of being kicked remotely
    // (IPI + HLT exit + remote dispatch). The handoff never preempts the
    // waker: it only moves the wakee's slot onto the waker's CPU (when the
    // wakee is eligible and the CPU has capacity) and publishes a next-buddy
    // hint, so a streaming writer keeps filling the ring until it blocks
    // (#2710). It runs once the caller has dropped its lock and interrupts
    // are on again, because a wake with interrupts masked is not placed on an
    // idle CPU. Non-edge transfers — same-level poll-observer notifies and
    // relays — keep the plain wake. No size gate: Linux issues the same
    // WF_SYNC wake for every transfer size, and the no-preemption property
    // above (not size) is what protects streaming.
    let sync_handoff = transfer.wake_peer;
    let _ = cell.set_event_with_continuation(add, clear, notify, continuation, |id, waker| {
        if sync_handoff {
            wakes.add(id, waker);
        } else {
            waker.wake_by_ref();
        }
    });
}

#[derive(Debug)]
pub struct Queue {
    data: Mutex<PipeBufs>,
    state: AtomicU64,
    capacity: AtomicUsize,
    // Advisory only: readers can wait briefly without repeatedly taking the
    // mutex's internal waiter lock. Ownership still comes only from data.
    busy: AtomicBool,
    // At most one optional spinner per pipe. Other contenders park normally.
    spinner: AtomicBool,
}

impl Queue {
    pub fn new(data: PipeBufs) -> Self {
        let capacity = data.capacity();
        Self {
            data: Mutex::new(data),
            state: AtomicU64::new(0),
            capacity: AtomicUsize::new(capacity),
            busy: AtomicBool::new(false),
            spinner: AtomicBool::new(false),
        }
    }
    pub async fn lock_async(&self) -> Guard<'_> {
        let data = self.data.lock().await;
        self.guard(data)
    }
    pub fn try_lock(&self) -> Option<Guard<'_>> {
        Some(self.guard(self.data.try_lock()?))
    }

    /// A bounded optimistic wait for short payload operations. At most one
    /// contender spins, for at most 32 pauses, and it defers to queued mutex
    /// waiters. Preempted/faulting owners cannot create an unbounded spin.
    /// The busy hint never proves ownership: only the mutex grants the guard.
    pub fn try_lock_optimistic(&self) -> Option<Guard<'_>> {
        self.spinner
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let _reservation = SpinReservation(&self.spinner);
        for _ in 0..32 {
            core::hint::spin_loop();
            if !self.busy.load(Ordering::Relaxed) {
                // One authoritative retry. On either a new owner or queued
                // sleepers, leave the spin path and use the normal mutex path.
                return Some(self.guard(self.data.try_lock_unqueued()?));
            }
        }
        None
    }

    fn guard<'a>(&'a self, data: MutexGuard<'a, PipeBufs>) -> Guard<'a> {
        self.busy.store(true, Ordering::Relaxed);
        Guard { queue: self, data }
    }
    pub fn snapshot(&self) -> (usize, bool) {
        let state = self.state.load(Ordering::Acquire);
        ((state & !FULL) as usize, state & FULL != 0)
    }
    pub fn capacity(&self) -> usize {
        self.capacity.load(Ordering::Acquire)
    }
}

struct SpinReservation<'a>(&'a AtomicBool);

impl Drop for SpinReservation<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub struct Guard<'a> {
    queue: &'a Queue,
    data: MutexGuard<'a, PipeBufs>,
}
impl core::fmt::Debug for Guard<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("PipeQueueGuard").field(&*self.data).finish()
    }
}
impl Deref for Guard<'_> {
    type Target = PipeBufs;
    fn deref(&self) -> &PipeBufs {
        &self.data
    }
}
impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut PipeBufs {
        &mut self.data
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        // Publish before releasing ownership. Poll and final fd destruction
        // never wait for the payload mutex (fd destruction may hold a table
        // spinlock). The mutator publishes readiness after dropping this guard.
        self.queue.state.store(
            self.data.len() as u64 | if self.data.is_full() { FULL } else { 0 },
            Ordering::Release,
        );
        self.queue
            .capacity
            .store(self.data.capacity(), Ordering::Release);
        // Clear before the mutex guard releases ownership. A successor cannot
        // set its hint until that release, so this owner cannot clear its hint.
        self.queue.busy.store(false, Ordering::Relaxed);
    }
}

mod tests {
    use super::*;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_pipe_optimistic_wait_defers_and_releases_reservation() -> TestResult {
        let queue = Queue::new(PipeBufs::new());
        let holder = queue.try_lock().unwrap();
        if queue.try_lock_optimistic().is_some() {
            return TestResult::Fail("optimistic wait acquired a held payload mutex");
        }
        let mut a = pin!(queue.lock_async());
        let mut b = pin!(queue.lock_async());
        let mut cx = Context::from_waker(Waker::noop());
        if a.as_mut().poll(&mut cx).is_ready() || b.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("contended pipe waiters unexpectedly acquired ownership");
        }
        drop(holder);
        // A was selected by release; B is still queued. An optimistic
        // contender must defer and release its optional spin reservation.
        if queue.try_lock_optimistic().is_some() {
            return TestResult::Fail("optimistic pipe wait bypassed a queued sleeper");
        }
        let Poll::Ready(a_guard) = a.as_mut().poll(&mut cx) else {
            return TestResult::Fail("optimistic wait displaced the selected pipe waiter");
        };
        drop(a_guard);
        let Poll::Ready(b_guard) = b.as_mut().poll(&mut cx) else {
            return TestResult::Fail("optimistic wait stranded the remaining pipe waiter");
        };
        drop(b_guard);
        if queue.try_lock_optimistic().is_none() {
            return TestResult::Fail("a failed optimistic wait retained its spin reservation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/pipe",
        smoke_pipe_optimistic_wait_defers_and_releases_reservation
    );
}
