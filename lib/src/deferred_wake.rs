// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Deferred-wake queue.
//!
//! IRQ handlers that want to wake parked async tasks (timer ticks,
//! IRQ vector wakers) can't call `Waker::wake()` directly: wake()
//! consumes the Waker, which drops the inner Arc — if that's the
//! last reference, the slab dealloc trips the alloc-context check
//! (`memory::context::is_sleepable` returns false while
//! `narf_lib::context::in_irq` is true).
//!
//! Instead, IRQ handlers `push_pending(wakers)` here and the
//! scheduler's idle path calls `drain_and_wake` from non-IRQ
//! context. The queue is a fixed-size stash; overflow is dropped
//! (a missed wake is recoverable — the next timer tick re-fires
//! the still-pending wheel slot).
//!
//! Per-CPU storage avoids cross-CPU contention. Bounded size means
//! no allocation in IRQ context.
//!
//! Besides wakers there are a few fixed jobs ([`Work`]), as Linux's `irq_work`
//! has them: code that must not take a lock, because it may itself run under
//! any lock, raises one, and the CPU does it at the same places where it wakes
//! what is queued.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use core::task::Waker;

use crate::sync::{IrqSafeSpinLock, OnceLock};

/// Max wakers stashed per CPU. 64 covers one burst of device-IRQ wakes
/// without overflow. Bursts beyond
/// that are recoverable: the wake source (timer tick) re-fires on
/// the next deadline; missed wakers stay parked until then.
const MAX_PENDING: usize = 64;

/// Per-CPU pending-wake slot array. Indexed by `current_cpu()`.
/// Bounded by `MAX_CPUS` from `crate::percpu`.
const N_CPUS: usize = crate::percpu::MAX_CPUS;

struct Queue {
    /// Wakers waiting to be woken outside IRQ context.
    slots: [Option<Waker>; MAX_PENDING],
}

impl Queue {
    const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_PENDING],
        }
    }
}

static QUEUES: [IrqSafeSpinLock<Queue>; N_CPUS] = {
    const Q: IrqSafeSpinLock<Queue> = IrqSafeSpinLock::new(Queue::new());
    [Q; N_CPUS]
};

/// Padding keeps independent IRQ producers from sharing the cache line read at
/// every user return.
#[repr(align(64))]
struct PendingFlag {
    /// Published under the corresponding queue lock.
    wakers: AtomicBool,
    /// A bit for each [`Work`] that was raised.
    work: AtomicU32,
}
static PENDING: [PendingFlag; N_CPUS] = [const {
    PendingFlag {
        wakers: AtomicBool::new(false),
        work: AtomicU32::new(0),
    }
}; N_CPUS];

/// A job that a CPU does as soon as it runs neither an interrupt nor anything
/// that holds a lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Work {
    /// Tell the reader of the staged tracepoint records of new ones.
    TraceRecords = 0,
    /// Tell the readers of BPF ring buffers of new records.
    BpfRecords = 1,
    /// Tell the reader of the perf samples of context switches.
    PerfSwitches = 2,
    /// Wake the kswapd threads whose pending bits the allocator set while
    /// it held a lock (or ran in IRQ): waking takes the waker lock and the
    /// scheduler's locks, so under an allocator lock it is deferred here.
    KswapdWake = 3,
    /// Wake allocation waiters whose node free memory crossed back
    /// above its high watermark on a free (not a reclaim cycle).
    AllocWaiters = 4,
    /// Write what `vm.overcommit_memory` refused to the kernel log, which it did
    /// under the lock of an address space.
    CommitLog = 5,
    /// Tell the watchers of `memory.events` of events, which happen where a page is
    /// charged, under any lock.
    MemcgEvents = 6,
}
const WORK_KINDS: usize = 7;
static WORK: [OnceLock<fn()>; WORK_KINDS] = [const { OnceLock::new() }; WORK_KINDS];

/// Set what [`raise_work`] has done, once.
pub fn set_work(work: Work, run: fn()) {
    let _ = WORK[work as usize].set(run);
}

/// Have this CPU do `work` soon (`irq_work_queue`). A single atomic operation,
/// so for any context.
pub fn raise_work(work: Work) {
    if let Some(pending) = PENDING.get(crate::percpu::current_cpu()) {
        pending.work.fetch_or(1 << work as u32, Ordering::Release);
    }
}

/// Take back `work` if it is raised on this CPU, for a caller that does it.
pub fn take_work(work: Work) -> bool {
    let bit = 1 << work as u32;
    PENDING
        .get(crate::percpu::current_cpu())
        .is_some_and(|pending| {
            pending.work.load(Ordering::Relaxed) & bit != 0
                && pending.work.fetch_and(!bit, Ordering::AcqRel) & bit != 0
        })
}

/// Do what was raised on `cpu`, this CPU.
fn run_work(cpu: usize) {
    if PENDING[cpu].work.load(Ordering::Relaxed) == 0 {
        return;
    }
    let raised = PENDING[cpu].work.swap(0, Ordering::AcqRel);
    for (index, work) in WORK.iter().enumerate() {
        if raised & (1 << index) != 0 {
            if let Some(run) = work.get() {
                run();
            }
        }
    }
}

/// Diagnostic: total wakers that overflowed (lost). Surfaced for
/// debugging — non-zero suggests sleep deadlines are firing
/// faster than the idle path drains them.
pub static OVERFLOWED_WAKERS: AtomicUsize = AtomicUsize::new(0);

/// Diagnostic: total wakers successfully queued.
pub static QUEUED_WAKERS: AtomicUsize = AtomicUsize::new(0);

/// Diagnostic: total wakers drained (i.e. wake() called on them).
pub static DRAINED_WAKERS: AtomicUsize = AtomicUsize::new(0);

/// Push wakers onto the current CPU's pending queue. Safe to call
/// from IRQ context — uses bounded array, no allocation. Overflow
/// silently drops (counted in `OVERFLOWED_WAKERS`).
pub fn push_pending<I: IntoIterator<Item = Option<Waker>>>(wakers: I) {
    push_pending_iter(wakers.into_iter().flatten());
}

/// Lower-level: push wakers from an iterator that yields `Waker`
/// directly (not `Option<Waker>`). Used by `dispatch::on_irq`
/// which drains a `Vec<Waker>` and shouldn't pay the Option wrap.
pub fn push_pending_iter<I: IntoIterator<Item = Waker>>(wakers: I) {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    let mut q = QUEUES[cpu].lock();
    for w in wakers {
        let mut placed = false;
        for slot in q.slots.iter_mut() {
            if slot.is_none() {
                *slot = Some(w);
                PENDING[cpu].wakers.store(true, Ordering::Release);
                QUEUED_WAKERS.fetch_add(1, Ordering::Relaxed);
                placed = true;
                break;
            }
        }
        if !placed {
            OVERFLOWED_WAKERS.fetch_add(1, Ordering::Relaxed);
            // `w` drops here — IRQ context. Dropping a Waker
            // calls drop_raw which decrements the Arc. If that's
            // the last reference, this trips the same panic the
            // queue is meant to avoid. In practice the overflow
            // path is rare (need >64 simultaneous expired
            // sleepers); peer SleepUntils hold the Arc above
            // refcount=1 in the common case. If real-HW boots
            // overflow, bump MAX_PENDING.
        }
    }
}

/// Push ONE waker; on a full queue return it to the caller instead of
/// dropping it. IRQ-safe (bounded array, no allocation). The caller owns
/// the recovery (re-queueing the wake on its source) so the wake is
/// deferred, never lost. Timer expiry no longer uses this queue: hrtimer
/// sleepers wake by reference from their own CPU's base
/// (`narf_time::hrtimer`).
pub fn try_push_one(w: Waker) -> Result<(), Waker> {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    let mut q = QUEUES[cpu].lock();
    for slot in q.slots.iter_mut() {
        if slot.is_none() {
            *slot = Some(w);
            PENDING[cpu].wakers.store(true, Ordering::Release);
            QUEUED_WAKERS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    }
    // Full: counted as an overflow EVENT (the waker itself is handed back
    // to the caller, which may recover it — unlike `push_pending`'s drop).
    OVERFLOWED_WAKERS.fetch_add(1, Ordering::Relaxed);
    Err(w)
}

/// Non-destructive, LOCK-FREE: are there wakers queued but not yet drained?
/// Two relaxed atomic loads — cheap enough for the 1000 Hz timer-preempt hot
/// path to ask "would yielding to the executor service pending work?". The
/// counters are global (not per-CPU); on a single-CPU build that's exact, and
/// a cross-CPU false positive only costs one extra (harmless) preempt.
pub fn has_pending() -> bool {
    QUEUED_WAKERS.load(Ordering::Relaxed) != DRAINED_WAKERS.load(Ordering::Relaxed)
}

/// Whether THIS CPU's own deferred-wake queue holds an undrained waker, or a
/// [`Work`] was raised here.
///
/// Every push targets the pushing CPU's queue (an IRQ handler stashes into
/// `current_cpu()`'s slots), and only that CPU can `drain_and_wake` it — so the
/// idle/halt-commit re-scan must ask the PER-CPU question, not the global
/// [`has_pending`]. Using the global counter there is a correctness+liveness
/// bug: an empty-queue CPU sees "pending" because a DIFFERENT CPU has an
/// undrained waker it cannot reach, so it never halts and spins in `run_forever`
/// (observed as a core stuck at CPL=0 in the steal loop). One acquire load of
/// each published presence flag; no lock, scan, or cross-CPU counter.
pub fn has_pending_local() -> bool {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    PENDING[cpu].wakers.load(Ordering::Acquire) || PENDING[cpu].work.load(Ordering::Acquire) != 0
}

/// Drain this CPU's pending queue and call wake() on each, and do the raised
/// [`Work`]. Must
/// be called from non-IRQ context (the scheduler's
/// `run_until_empty` idle path is the canonical caller).
///
/// Returns the number woken.
pub fn drain_and_wake() -> usize {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    run_work(cpu);
    // Take the array out under the lock, then drop the lock
    // before calling wake() — wake() may itself want to register
    // a new pending entry (re-entrant scheduling), and the lock
    // we'd be holding is on the per-CPU queue.
    let mut taken: [Option<Waker>; MAX_PENDING] = [const { None }; MAX_PENDING];
    {
        let mut q = QUEUES[cpu].lock();
        for (i, slot) in q.slots.iter_mut().enumerate() {
            taken[i] = slot.take();
        }
        // Clear before releasing the lock/calling wakers: a callback that
        // queues another wake publishes its own durable true for the next pass.
        PENDING[cpu].wakers.store(false, Ordering::Release);
    }
    let mut n = 0usize;
    for w in taken.into_iter().flatten() {
        w.wake();
        n += 1;
    }
    DRAINED_WAKERS.fetch_add(n, Ordering::Relaxed);
    n
}
