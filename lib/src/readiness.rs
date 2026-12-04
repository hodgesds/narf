// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Durable, per-fd readiness with a lost-wake-free wait primitive.
//!
//! # The bug class this eliminates
//!
//! The classic poll/epoll lost-wakeup race is *check readiness → (data
//! arrives here) → register waker → sleep forever*. NARF historically closed
//! it only by convention (a global generation counter re-checked after
//! registering) backed by a ~10 ms fallback tick, and it split a file's
//! readiness across separate, drift-prone `FileOps` methods (`poll_readiness`
//! level plus a per-provider edge token, and `readiness_notifies` a
//! hand-maintained "do I even wake anyone" boolean). Any one of them getting
//! out of sync is a lost wake or a busy-spin.
//!
//! [`Readiness`] makes the whole class **unrepresentable**:
//!
//! * The waiter set is **private**. The only ways to register a waker are
//!   [`Readiness::arm`] and [`Readiness::arm_exclusive`], which *always* check
//!   the level first, under the lock. You cannot register without checking —
//!   the racy shape does not compile.
//! * [`Readiness::set`] and its event/wake-all variants bump the edge sequence
//!   and wake every intersecting ordinary waiter plus the oldest intersecting
//!   exclusive waiter **under the same lock**. So arm-vs-set is serialized:
//!   either `set` wins and `arm` observes the new level (→ `Ready`), or `arm`
//!   wins and `set` wakes it. No wake is ever lost, by construction — no
//!   fallback tick required. Exclusive waiters mirror Linux pipe wait queues
//!   and prevent a one-token pipe event from waking a whole reader herd.
//! * Waking is *intrinsic* to every state change, not an opt-in flag, so a
//!   file physically cannot change readiness without notifying its waiters.
//!   The `readiness_notifies` mismatch class ceases to exist.
//! * Level (`mask`) and edge (`seq`) move together inside the one `set`, so
//!   they cannot drift.
//!
//! # Durability of the wake itself
//!
//! `set` fires satisfied waiters with [`Waker::wake_by_ref`], *under* the lock,
//! and never drops a waiter. In NARF the park waker's `wake_by_ref` is
//! the Linux `try_to_wake_up` op: an atomic runnable-bit store plus a
//! lock-free reschedule IPI, touching no allocation. So the wake is durable
//! and IRQ-safe even when `set` runs from a device-IRQ readiness source — it
//! drops no `Arc` (a `WakeCell` dealloc, illegal in IRQ) and deadlocks against
//! no lock; Linux likewise wakes under the wait-queue lock. A woken ordinary
//! waiter stays eligible until the task's re-arm or [`disarm`]; a woken
//! exclusive waiter stays stored but is dequeued until re-arm, which is the
//! drop-free equivalent of Linux's autoremove wake function. `Readiness` stays
//! waker-agnostic and only ever calls `wake_by_ref` — never a dropping `wake`.

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Poll, Waker};

use crate::sync::IrqSafeSpinLock;

/// One registered waiter: the readiness bits it cares about, and the waker to
/// fire when any of them become set.
struct Waiter {
    interest: u32,
    waker: Waker,
    /// Linux `WQ_FLAG_EXCLUSIVE`: wake at most one such waiter for an event.
    exclusive: bool,
    /// Persistent exclusive waiters are epoll registrations. They stay on the
    /// provider wait queue and rotate to the FIFO tail after selection; blocking
    /// syscall waiters remain logically dequeued until they explicitly re-arm.
    persistent: bool,
}

struct Inner {
    /// Current level: the OR of the readiness bits presently satisfied. The
    /// bit meanings (`POLL_IN`/`POLL_OUT`/…) are the caller's; `Readiness`
    /// treats `mask` as an opaque bitset.
    mask: u32,
    /// Monotonic edge counter, bumped on every rising edge. Edge-triggered
    /// consumers snapshot it and compare; it can never be behind `mask`
    /// because both move under the same lock in [`Readiness::set`].
    seq: u64,
    /// Registered waiters, keyed by a caller-chosen id (a task id in the
    /// kernel) so a re-arm from the same waiter *replaces* rather than
    /// accumulates. PRIVATE: the arm methods are the only inserters, and they
    /// always check `mask` first.
    waiters: BTreeMap<u64, Waiter>,
    /// FIFO of exclusive waiter ids which have not yet been selected. Waking
    /// pops the selected id but retains its `Waiter`, avoiding a waker drop in
    /// IRQ context. Re-arm puts the id back at the tail, matching Linux's
    /// exclusive wait-queue fairness.
    exclusive_order: VecDeque<u64>,
}

impl Inner {
    /// Remove an id from the exclusive FIFO. This runs only from arm/disarm in
    /// task context; the readiness event path never shrinks or reallocates the
    /// FIFO.
    fn remove_exclusive_id(&mut self, id: u64) {
        self.exclusive_order.retain(|queued| *queued != id);
    }

    /// Linux wait-queue wake policy: notify every non-exclusive observer (poll
    /// and epoll) followed by at most one exclusive blocking-I/O waiter.
    fn wake_waiters(&mut self, bits: u32, wake_exclusive: impl FnOnce(u64, &Waker)) -> Option<u64> {
        for waiter in self.waiters.values() {
            if !waiter.exclusive && waiter.interest & bits != 0 {
                waiter.waker.wake_by_ref();
            }
        }

        self.wake_exclusive(bits, wake_exclusive)
    }

    fn wake_exclusive(&mut self, bits: u32, wake: impl FnOnce(u64, &Waker)) -> Option<u64> {
        // Rotate non-matching exclusive waiters without exceeding the FIFO's
        // existing length/capacity, so this path cannot allocate in IRQ
        // context. Stale entries are discarded defensively.
        let queued = self.exclusive_order.len();
        for _ in 0..queued {
            let Some(id) = self.exclusive_order.pop_front() else {
                break;
            };
            let Some(waiter) = self.waiters.get(&id) else {
                continue;
            };
            if !waiter.exclusive {
                continue;
            }
            if waiter.interest & bits != 0 {
                let persistent = waiter.persistent;
                wake(id, &waiter.waker);
                if persistent {
                    self.exclusive_order.push_back(id);
                }
                return Some(id);
            }
            self.exclusive_order.push_back(id);
        }
        None
    }

    /// Terminal-state wake policy: notify every waiter, including all
    /// exclusive blockers, while retaining their allocation-bearing wakers.
    fn wake_all_waiters(&mut self, bits: u32) {
        for waiter in self.waiters.values() {
            if waiter.interest & bits != 0 {
                waiter.waker.wake_by_ref();
            }
        }

        // Logically dequeue only the exclusive waiters selected by this wake.
        // Rotate unmatched entries without growing the queue, so the IRQ path
        // neither allocates nor drops a waker. Stale entries are discarded.
        let queued = self.exclusive_order.len();
        for _ in 0..queued {
            let Some(id) = self.exclusive_order.pop_front() else {
                break;
            };
            let keep = self
                .waiters
                .get(&id)
                .is_some_and(|waiter| waiter.exclusive && waiter.interest & bits == 0);
            if keep {
                self.exclusive_order.push_back(id);
            }
        }
    }
}

/// A durable readiness cell owned by a blocking file/socket/pipe/etc.
pub struct Readiness {
    inner: IrqSafeSpinLock<Inner>,
    /// Lock-free waiter-presence signal for providers that must decide
    /// whether a publication is observable without taking the cell lock.
    /// Maintained exactly under `inner` at every `waiters` insert/remove:
    /// +1 when an id is newly registered, -1 when a registered id leaves.
    /// Over-counting would only publish more often (safe); under-counting
    /// would skip a wake, so every mutation site below keeps it exact. A
    /// stale read is harmless: a waiter that registers concurrently checks
    /// the (current) level under the cell lock before parking, and the
    /// skip it gates only fires when the level did not change.
    waiters_present: AtomicUsize,
}

impl core::fmt::Debug for Readiness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let g = self.inner.lock();
        f.debug_struct("Readiness")
            .field("mask", &g.mask)
            .field("seq", &g.seq)
            .field("waiters", &g.waiters.len())
            .finish()
    }
}

impl Readiness {
    /// A cell whose initial level is `mask` and with no waiters.
    #[must_use]
    pub const fn new(mask: u32) -> Self {
        Readiness {
            inner: IrqSafeSpinLock::new(Inner {
                mask,
                seq: 0,
                waiters: BTreeMap::new(),
                exclusive_order: VecDeque::new(),
            }),
            waiters_present: AtomicUsize::new(0),
        }
    }

    /// Current level (the OR of satisfied readiness bits).
    #[must_use]
    pub fn mask(&self) -> u32 {
        self.inner.lock().mask
    }

    /// Current monotonic edge sequence.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.inner.lock().seq
    }

    /// Set `add` bits and clear `clear` bits. On any
    /// *rising* edge (a bit in the new level that was not set before) bumps
    /// `seq`, wakes every ordinary waiter whose `interest` intersects the new
    /// level, and wakes the oldest one intersecting exclusive waiter.
    /// `clear`-only transitions (readiness going away) touch neither `seq` nor
    /// waiters — a poller waits for readiness to *appear*, never to leave.
    pub fn set(&self, add: u32, clear: u32) {
        self.set_event(add, clear, 0);
    }

    /// Publish a readiness level plus one provider event atomically. A rising
    /// level or nonzero currently-ready `event` bumps `seq` and performs one
    /// wake operation. This represents Linux providers such as pipes which
    /// notify poll waiters on a same-level write after `poll_usage` is set,
    /// without selecting two exclusive blockers for a single operation when
    /// that write also creates a rising edge.
    pub fn set_event(&self, add: u32, clear: u32, event: u32) {
        let _ = self.set_event_with_exclusive_id(add, clear, event);
    }

    /// [`set_event`](Self::set_event), additionally returning the id of the
    /// exclusive waiter selected by this event. The waker has already fired
    /// before this returns. Providers with synchronous producer/consumer
    /// semantics (notably Linux pipes' `WF_SYNC` wakeups) can feed that exact id
    /// into a scheduler handoff hint without changing ordinary poll observers or
    /// making the readiness primitive depend on a scheduler.
    pub fn set_event_with_exclusive_id(&self, add: u32, clear: u32, event: u32) -> Option<u64> {
        self.set_event_with_exclusive_wake(add, clear, event, |_, waker| waker.wake_by_ref())
    }

    /// [`set_event`](Self::set_event), allowing the provider to perform the
    /// selected exclusive wake through a specialized scheduler path. The
    /// callback runs at most once, under the readiness lock, and must wake the
    /// supplied waker by reference. Non-exclusive observers retain the normal
    /// wake path. This keeps provider-specific handoff policy out of the
    /// readiness primitive while preserving the single selected waiter.
    pub fn set_event_with_exclusive_wake(
        &self,
        add: u32,
        clear: u32,
        event: u32,
        wake_exclusive: impl FnOnce(u64, &Waker),
    ) -> Option<u64> {
        let mut g = self.inner.lock();
        let old = g.mask;
        let new = (old & !clear) | add;
        g.mask = new;
        let rising = new & !old;
        let ready_event = event & new;
        if rising == 0 && ready_event == 0 {
            return None;
        }
        g.seq = g.seq.wrapping_add(1);
        // Wake satisfied waiters BY REFERENCE, UNDER the lock. This is the
        // end-to-end durable, IRQ-safe wake:
        //
        // * `wake_by_ref` is the Linux-TTWU op — an atomic runnable-bit store
        //   plus a lock-free reschedule IPI (`resched_remote`). It touches no
        //   allocation and takes no lock, so calling it under this spinlock
        //   neither deadlocks nor drops an `Arc` — the latter being illegal
        //   from an IRQ-context readiness source (a `Sleepable`/`WakeCell`
        //   dealloc). Linux likewise wakes under the wait-queue lock.
        // * Waiters are NOT dropped here. Removing would drop the waker's
        //   `Arc<WakeCell>`, the very IRQ-illegal dealloc we must avoid. An
        //   exclusive waiter is removed only from the u64 FIFO, leaving its
        //   waker stored until task-context re-arm/disarm.
        g.wake_waiters(if rising != 0 { new } else { ready_event }, wake_exclusive)
    }

    /// Publish a directed provider event, then relay available work to one
    /// exclusive waiter in the other direction. Pipe readers use OUT as the
    /// event and IN as the continuation; writers do the reverse. Continuations
    /// do not synthesize poll edges, and each direction selects at most one
    /// exclusive waiter. The callback must obey set_event_with_exclusive_wake's
    /// under-lock, allocation-free wake contract.
    pub fn set_event_with_continuation(
        &self,
        add: u32,
        clear: u32,
        event: u32,
        continuation: u32,
        mut wake: impl FnMut(u64, &Waker),
    ) -> Option<u64> {
        let mut g = self.inner.lock();
        let old = g.mask;
        let new = (old & !clear) | add;
        g.mask = new;
        let changed = (new & !old) | (event & new);
        let first = if changed != 0 {
            g.seq = g.seq.wrapping_add(1);
            g.wake_waiters(changed, &mut wake)
        } else {
            None
        };
        let relay = continuation & new & !changed;
        let second = if relay != 0 {
            g.wake_exclusive(relay, wake)
        } else {
            None
        };
        first.or(second)
    }

    /// Publish a level transition and wake every matching waiter on a rising
    /// edge, including all exclusive blockers. This is reserved for terminal
    /// state such as the final peer of a pipe closing: every sleeper must run
    /// to observe EOF or `EPIPE`, matching Linux `wake_up_interruptible_all`.
    pub fn set_wake_all(&self, add: u32, clear: u32) {
        let mut g = self.inner.lock();
        let old = g.mask;
        let new = (old & !clear) | add;
        g.mask = new;
        if new & !old == 0 {
            return;
        }
        g.seq = g.seq.wrapping_add(1);
        g.wake_all_waiters(new);
    }

    /// The ONLY wait primitive, and the reason the lost-wake race is
    /// unrepresentable. Atomically, under the lock:
    ///
    /// * if `mask & interest != 0` → return [`Poll::Ready`] with the satisfied
    ///   bits (no waiter is left registered);
    /// * else register (or replace) this waiter under `id` and return
    ///   [`Poll::Pending`].
    ///
    /// A [`set`](Self::set) racing this call is serialized by the same lock, so
    /// a readiness edge in the check→register window is never missed: `set`
    /// either ran first (and `arm` observes it here) or runs next (and finds
    /// this waiter to wake).
    #[must_use = "a Pending arm means the caller must park; a Ready arm carries the revents"]
    pub fn arm(&self, id: u64, interest: u32, waker: &Waker) -> Poll<u32> {
        self.arm_with_mode(id, interest, waker, false)
    }

    /// Atomically check readiness and, when not ready, enqueue a Linux-style
    /// exclusive waiter. Each matching event wakes all ordinary/persistent
    /// observers but only the oldest exclusive waiter. The selected waiter is
    /// logically dequeued without dropping its waker; re-arm places it at the
    /// FIFO tail and [`disarm`](Self::disarm) removes it completely.
    #[must_use = "a Pending arm means the caller must park; a Ready arm carries the revents"]
    pub fn arm_exclusive(&self, id: u64, interest: u32, waker: &Waker) -> Poll<u32> {
        self.arm_with_mode(id, interest, waker, true)
    }

    fn arm_with_mode(&self, id: u64, interest: u32, waker: &Waker, exclusive: bool) -> Poll<u32> {
        let mut g = self.inner.lock();
        let ready = g.mask & interest;
        if ready != 0 {
            // Satisfied now: do not register — nothing to wake later.
            g.remove_exclusive_id(id);
            if g.waiters.remove(&id).is_some() {
                self.waiters_present.fetch_sub(1, Ordering::Relaxed);
            }
            return Poll::Ready(ready);
        }
        g.remove_exclusive_id(id);
        if g.waiters
            .insert(
                id,
                Waiter {
                    interest,
                    waker: waker.clone(),
                    exclusive,
                    persistent: false,
                },
            )
            .is_none()
        {
            self.waiters_present.fetch_add(1, Ordering::Relaxed);
        }
        if exclusive {
            g.exclusive_order.push_back(id);
        }
        Poll::Pending
    }

    /// Register a PERSISTENT waiter — the Linux `eppoll_entry` model: the waker
    /// stays in the wait queue for the fd's whole lifetime in the poll set and
    /// is NEVER removed on readiness. Unlike [`arm`](Self::arm), a satisfied
    /// level does not consume the registration: the same waker keeps firing on
    /// every future [`set`](Self::set)/[`notify`](Self::notify) until an explicit
    /// [`disarm`](Self::disarm). Returns the currently-satisfied bits
    /// (`mask & interest`) so the caller can seed an initial edge WITHOUT
    /// dropping the registration. This is what lets epoll's per-fd ready-list
    /// waker capture events between `epoll_wait` calls (including non-parking
    /// `timeout==0` polls) — a one-shot [`arm`](Self::arm) would be gone by the
    /// time the next event fired.
    pub fn arm_persistent(&self, id: u64, interest: u32, waker: &Waker) -> u32 {
        let mut g = self.inner.lock();
        g.remove_exclusive_id(id);
        if g.waiters
            .insert(
                id,
                Waiter {
                    interest,
                    waker: waker.clone(),
                    exclusive: false,
                    persistent: true,
                },
            )
            .is_none()
        {
            self.waiters_present.fetch_add(1, Ordering::Relaxed);
        }
        g.mask & interest
    }

    /// Persistently register a Linux `EPOLLEXCLUSIVE` observer. Each provider
    /// event selects one matching exclusive registration and rotates it to the
    /// FIFO tail, while ordinary persistent observers still all wake. Selection
    /// is therefore attached to the source wait queue rather than to a numeric
    /// fd in an epoll instance.
    pub fn arm_persistent_exclusive(&self, id: u64, interest: u32, waker: &Waker) -> u32 {
        let mut g = self.inner.lock();
        g.remove_exclusive_id(id);
        if g.waiters
            .insert(
                id,
                Waiter {
                    interest,
                    waker: waker.clone(),
                    exclusive: true,
                    persistent: true,
                },
            )
            .is_none()
        {
            self.waiters_present.fetch_add(1, Ordering::Relaxed);
        }
        g.exclusive_order.push_back(id);
        g.mask & interest
    }

    /// Signal an EVENT on `bits` — a Linux wait-queue wakeup. Bumps `seq` and
    /// wakes every ordinary waiter and the oldest one exclusive waiter whose
    /// interest intersects `bits`, UNCONDITIONALLY:
    /// unlike [`set`](Self::set), it does not gate on a rising level edge and
    /// does not touch `mask`. This is what makes the epoll ready-list capture
    /// events the level cannot represent — a follow-up write on an already
    /// `POLL_IN` ring, or a new connection on an already-pending listener —
    /// exactly as Linux wakes its wait queue on every such event. Used at the
    /// real I/O event sites; the level-reconcile path stays on `set` (rising-
    /// edge-gated) so a passive re-sync never spuriously fires. `bits == 0` is
    /// a no-op. Retires the per-provider edge token, whose only job was to
    /// carry these same-level events.
    pub fn notify(&self, bits: u32) {
        if bits == 0 {
            return;
        }
        let mut g = self.inner.lock();
        g.seq = g.seq.wrapping_add(1);
        let _ = g.wake_waiters(bits, |_, waker| waker.wake_by_ref());
    }

    /// Remove any waiter registered under `id`. Called when a wait ends for a
    /// reason other than this cell (timeout, EINTR, the fd leaving the set, or
    /// task exit) so a stale waker is never fired.
    pub fn disarm(&self, id: u64) {
        let mut g = self.inner.lock();
        g.remove_exclusive_id(id);
        if g.waiters.remove(&id).is_some() {
            self.waiters_present.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Number of currently-registered waiters. Diagnostics/tests only.
    #[must_use]
    pub fn waiter_count(&self) -> usize {
        self.inner.lock().waiters.len()
    }

    /// Whether any waiter is currently registered, WITHOUT taking the cell
    /// lock. Providers use this on their publish fast path to decide
    /// whether a level-unchanged publication is observable at all: with no
    /// waiter armed, a same-level event has nobody to wake and the level
    /// itself is already current, so the cell update can be skipped.
    #[must_use]
    pub fn has_waiters(&self) -> bool {
        self.waiters_present.load(Ordering::Relaxed) != 0
    }
}

/// A Linux `wait_queue_head_t` for providers whose readiness is COMPUTED by
/// the provider's own `->poll` (a sequence number, a per-open cursor, a line
/// discipline) rather than stored as a level a [`Readiness`] cell could hold.
///
/// The waiter set is a [`Readiness`] whose level is permanently zero, so every
/// arm registers. The arm methods take the provider's level function and run
/// it AFTER registering: Linux's `poll_wait(); mask = compute();` order. A
/// producer that publishes its state change and then calls [`wake`] can
/// therefore never slip between a waiter's check and its registration — the
/// check happens after the registration is visible under the queue lock.
///
/// [`wake`]: WaitQueue::wake
pub struct WaitQueue {
    waiters: Readiness,
}

impl core::fmt::Debug for WaitQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WaitQueue")
            .field("waiters", &self.waiters.waiter_count())
            .finish()
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl WaitQueue {
    /// An empty wait queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            waiters: Readiness::new(0),
        }
    }

    /// `poll_wait` + `->poll` for a one-shot waiter (`poll(2)`, `select(2)`):
    /// register `id`, then evaluate `level`. Returns [`Poll::Ready`] (and
    /// removes the registration) when `level() & interest` is non-zero,
    /// otherwise leaves `id` registered and returns [`Poll::Pending`].
    #[must_use = "a Pending arm means the caller must park; a Ready arm carries the revents"]
    pub fn arm(
        &self,
        id: u64,
        interest: u32,
        waker: &Waker,
        level: impl FnOnce() -> u32,
    ) -> Poll<u32> {
        // The level is zero, so this always registers.
        let _ = self.waiters.arm(id, interest, waker);
        let ready = level() & interest;
        if ready != 0 {
            self.waiters.disarm(id);
            Poll::Ready(ready)
        } else {
            Poll::Pending
        }
    }

    /// `ep_insert`'s `ep_item_poll` for a persistent (epoll) waiter: register
    /// `id` for the waiter's lifetime in the set, then return `level() &
    /// interest` so the caller can seed its ready list.
    pub fn arm_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &Waker,
        level: impl FnOnce() -> u32,
    ) -> u32 {
        let _ = self.waiters.arm_persistent(id, interest, waker);
        level() & interest
    }

    /// Remove `id` from the queue.
    pub fn disarm(&self, id: u64) {
        self.waiters.disarm(id);
    }

    /// `wake_up_poll(wq, bits)`: wake every waiter whose interest intersects
    /// `bits`. Call AFTER the state change the waiters recompute is visible.
    /// Wakes by reference under the queue lock (see [`Readiness::notify`]), so
    /// it is IRQ-safe and allocation-free.
    pub fn wake(&self, bits: u32) {
        self.waiters.notify(bits);
    }

    /// Number of registered waiters. Diagnostics/tests only.
    #[must_use]
    pub fn waiter_count(&self) -> usize {
        self.waiters.waiter_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    // A host-test waker that counts how many times it was woken, via an
    // Arc<AtomicU32> smuggled through the RawWaker data pointer. This mirrors
    // the kernel's shape (wake() = a cheap side effect on a shared cell) while
    // being observable in a `#[test]`.
    fn counting_waker(counter: &Arc<AtomicU32>) -> Waker {
        fn clone(p: *const ()) -> RawWaker {
            // SAFETY: `p` is an Arc<AtomicU32> raw pointer we created below.
            let arc = unsafe { Arc::from_raw(p as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc); // don't drop the original
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
        }
        fn wake(p: *const ()) {
            // SAFETY: consumes one ref (the Waker's), incrementing the counter.
            let arc = unsafe { Arc::from_raw(p as *const AtomicU32) };
            arc.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(p: *const ()) {
            // SAFETY: borrows without consuming.
            let arc = unsafe { Arc::from_raw(p as *const AtomicU32) };
            arc.fetch_add(1, Ordering::SeqCst);
            let _ = Arc::into_raw(arc);
        }
        fn drop_fn(p: *const ()) {
            // SAFETY: drops the Waker's ref.
            unsafe { drop(Arc::from_raw(p as *const AtomicU32)) };
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_fn);
        let raw = Arc::into_raw(counter.clone()) as *const ();
        // SAFETY: `raw` + VTABLE form a valid RawWaker per the fns above.
        unsafe { Waker::from_raw(RawWaker::new(raw, &VTABLE)) }
    }

    const IN: u32 = 1;
    const OUT: u32 = 2;

    #[test]
    fn arm_then_set_wakes_no_lost_wakeup() {
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        // Not ready → parks.
        assert_eq!(r.arm(1, IN, &w), Poll::Pending);
        assert_eq!(r.waiter_count(), 1);
        // The edge arrives AFTER we registered: the durable case.
        r.set(IN, 0);
        assert_eq!(
            n.load(Ordering::SeqCst),
            1,
            "set must wake the armed waiter"
        );
        assert_eq!(
            r.waiter_count(),
            1,
            "set is drop-free: the woken waiter is kept"
        );
        // The level is now visible; re-arm returns Ready and clears the entry.
        assert_eq!(r.arm(1, IN, &w), Poll::Ready(IN));
        assert_eq!(
            r.waiter_count(),
            0,
            "re-arm on Ready clears the registration"
        );
    }

    #[test]
    fn persistent_waiter_survives_stale_external_reconcile() {
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);

        // Providers whose authoritative level lives outside Readiness (for
        // example signalfd) publish the waiter first, then sample and reconcile
        // that external state. Model an event landing after a false sample but
        // before its stale clear: the level may be cleared, but the wake must
        // already be durable and the persistent waiter must remain installed.
        assert_eq!(r.arm_persistent(1, IN, &w), 0);
        r.set(IN, 0);
        r.set(0, IN);

        assert_eq!(n.load(Ordering::SeqCst), 1, "the racing event must wake");
        assert_eq!(r.mask(), 0, "the stale sample may win the level");
        assert_eq!(r.waiter_count(), 1, "the persistent arm must survive");
    }

    #[test]
    fn set_then_arm_returns_ready_never_parks() {
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        // The edge arrives BEFORE anyone parks: the other side of the race.
        r.set(IN, 0);
        assert_eq!(r.arm(1, IN, &w), Poll::Ready(IN), "must observe the level");
        assert_eq!(r.waiter_count(), 0, "Ready must not leave a registration");
    }

    #[test]
    fn interest_is_respected_no_spurious_wake() {
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        assert_eq!(r.arm(1, OUT, &w), Poll::Pending); // waiting for OUT
        r.set(IN, 0); // an IN edge must NOT wake an OUT-only waiter
        assert_eq!(n.load(Ordering::SeqCst), 0);
        assert_eq!(r.waiter_count(), 1);
        r.set(OUT, 0); // the OUT edge does
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert_eq!(r.waiter_count(), 1, "drop-free: the woken waiter is kept");
    }

    #[test]
    fn set_is_drop_free_and_keeps_waiter() {
        // `set` must NEVER remove/drop a waiter — dropping the waker's Arc is an
        // IRQ-illegal dealloc. The woken waiter stays registered (and re-fires
        // on a later edge) until `disarm` clears it in task context.
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        assert_eq!(r.arm(1, IN, &w), Poll::Pending);
        r.set(IN, 0);
        assert_eq!(r.waiter_count(), 1, "set keeps the waiter");
        // A later rising edge (after a clear) re-fires the SAME kept waiter —
        // an idempotent runnable-bit store, harmless.
        r.set(0, IN); // clear (no wake, no bump)
        r.set(IN, 0); // rise again
        assert_eq!(
            n.load(Ordering::SeqCst),
            2,
            "kept waiter re-fires on next edge"
        );
        // Only disarm (task context) removes it.
        r.disarm(1);
        assert_eq!(r.waiter_count(), 0);
        r.set(0, IN);
        r.set(IN, 0);
        assert_eq!(
            n.load(Ordering::SeqCst),
            2,
            "disarmed waiter never fires again"
        );
    }

    #[test]
    fn rearm_same_id_dedups() {
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        assert_eq!(r.arm(7, IN, &w), Poll::Pending);
        assert_eq!(r.arm(7, IN, &w), Poll::Pending); // same id replaces
        assert_eq!(r.waiter_count(), 1, "re-arm must not accumulate");
        r.set(IN, 0);
        assert_eq!(n.load(Ordering::SeqCst), 1, "woken exactly once");
    }

    #[test]
    fn exclusive_wake_is_one_at_a_time_fifo_and_keeps_observers() {
        let r = Readiness::new(0);
        let first = Arc::new(AtomicU32::new(0));
        let second = Arc::new(AtomicU32::new(0));
        let observer = Arc::new(AtomicU32::new(0));
        let first_waker = counting_waker(&first);
        let second_waker = counting_waker(&second);
        let observer_waker = counting_waker(&observer);

        assert_eq!(r.arm_exclusive(10, IN, &first_waker), Poll::Pending);
        assert_eq!(r.arm_exclusive(20, IN, &second_waker), Poll::Pending);
        assert_eq!(r.arm(30, IN, &observer_waker), Poll::Pending);

        r.set(IN, 0);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 0);
        assert_eq!(observer.load(Ordering::SeqCst), 1);

        // The selected waiter re-arms at the tail after consuming the event.
        r.set(0, IN);
        assert_eq!(r.arm_exclusive(10, IN, &first_waker), Poll::Pending);
        r.set(IN, 0);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 2);

        r.set(0, IN);
        assert_eq!(r.arm_exclusive(20, IN, &second_waker), Poll::Pending);
        r.set(IN, 0);
        assert_eq!(first.load(Ordering::SeqCst), 2);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn persistent_exclusive_rotates_at_the_source() {
        let r = Readiness::new(0);
        let first = Arc::new(AtomicU32::new(0));
        let second = Arc::new(AtomicU32::new(0));
        let observer = Arc::new(AtomicU32::new(0));

        assert_eq!(
            r.arm_persistent_exclusive(0x101, IN, &counting_waker(&first)),
            0
        );
        assert_eq!(
            r.arm_persistent_exclusive(0x202, IN, &counting_waker(&second)),
            0
        );
        assert_eq!(r.arm_persistent(0x303, IN, &counting_waker(&observer)), 0);

        r.notify(IN);
        r.notify(IN);
        r.notify(IN);
        assert_eq!(first.load(Ordering::SeqCst), 2);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 3);
        assert_eq!(r.waiter_count(), 3, "persistent selections retain wakers");

        r.disarm(0x101);
        r.notify(IN);
        assert_eq!(first.load(Ordering::SeqCst), 2);
        assert_eq!(second.load(Ordering::SeqCst), 2);
        assert_eq!(observer.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn notify_selects_next_exclusive_without_dropping_wakers() {
        let r = Readiness::new(0);
        let first = Arc::new(AtomicU32::new(0));
        let second = Arc::new(AtomicU32::new(0));
        let observer = Arc::new(AtomicU32::new(0));

        assert_eq!(
            r.arm_exclusive(1, IN, &counting_waker(&first)),
            Poll::Pending
        );
        assert_eq!(
            r.arm_exclusive(2, IN, &counting_waker(&second)),
            Poll::Pending
        );
        r.arm_persistent(3, IN, &counting_waker(&observer));

        r.notify(IN);
        r.notify(IN);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 2);
        assert_eq!(
            r.waiter_count(),
            3,
            "IRQ-safe wake must retain every stored waker"
        );
    }

    #[test]
    fn pipe_continuation_relays_readers_without_fabricating_poll_edges() {
        const OUT: u32 = 4;
        let r = Readiness::new(OUT);
        let first = Arc::new(AtomicU32::new(0));
        let second = Arc::new(AtomicU32::new(0));
        let observer = Arc::new(AtomicU32::new(0));
        assert_eq!(
            r.arm_exclusive(1, IN, &counting_waker(&first)),
            Poll::Pending
        );
        assert_eq!(
            r.arm_exclusive(2, IN, &counting_waker(&second)),
            Poll::Pending
        );
        r.arm_persistent(3, IN, &counting_waker(&observer));
        r.set_event_with_continuation(IN | OUT, 0, IN, OUT, |_, w| w.wake_by_ref());
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 0);
        assert_eq!(observer.load(Ordering::SeqCst), 1);
        // The selected reader consumes only part of the data. OUT was already
        // ready; the remaining reader still needs an explicit exclusive relay.
        r.set_event_with_continuation(IN | OUT, 0, OUT, IN, |_, w| w.wake_by_ref());
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn set_event_performs_one_exclusive_wake_per_operation() {
        let r = Readiness::new(0);
        let first = Arc::new(AtomicU32::new(0));
        let second = Arc::new(AtomicU32::new(0));
        let observer = Arc::new(AtomicU32::new(0));

        assert_eq!(
            r.arm_exclusive(1, IN, &counting_waker(&first)),
            Poll::Pending
        );
        assert_eq!(
            r.arm_exclusive(2, IN, &counting_waker(&second)),
            Poll::Pending
        );
        r.arm_persistent(3, IN, &counting_waker(&observer));

        // One operation both raises the level and carries an event. It must
        // not select one exclusive waiter for each representation.
        assert_eq!(r.set_event_with_exclusive_id(IN, 0, IN), Some(1));
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 0);
        assert_eq!(observer.load(Ordering::SeqCst), 1);

        // A later same-level operation selects the next exclusive waiter.
        assert_eq!(r.set_event_with_exclusive_id(IN, 0, IN), Some(2));
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn set_event_routes_selected_exclusive_waker_through_callback() {
        let r = Readiness::new(0);
        let exclusive = Arc::new(AtomicU32::new(0));
        let observer = Arc::new(AtomicU32::new(0));

        assert_eq!(
            r.arm_exclusive(41, IN, &counting_waker(&exclusive)),
            Poll::Pending
        );
        assert_eq!(r.arm(42, IN, &counting_waker(&observer)), Poll::Pending);

        let mut callback_id = None;
        let selected = r.set_event_with_exclusive_wake(IN, 0, IN, |id, waker| {
            callback_id = Some(id);
            waker.wake_by_ref();
        });

        assert_eq!(selected, Some(41));
        assert_eq!(callback_id, Some(41));
        assert_eq!(exclusive.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn set_event_reports_no_exclusive_id_for_observers_only() {
        let r = Readiness::new(0);
        let observer = Arc::new(AtomicU32::new(0));
        assert_eq!(r.arm(30, IN, &counting_waker(&observer)), Poll::Pending);

        assert_eq!(r.set_event_with_exclusive_id(IN, 0, IN), None);
        assert_eq!(observer.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn terminal_transition_wakes_all_exclusive_waiters() {
        let r = Readiness::new(0);
        let first = Arc::new(AtomicU32::new(0));
        let second = Arc::new(AtomicU32::new(0));
        let observer = Arc::new(AtomicU32::new(0));

        assert_eq!(
            r.arm_exclusive(1, IN, &counting_waker(&first)),
            Poll::Pending
        );
        assert_eq!(
            r.arm_exclusive(2, IN, &counting_waker(&second)),
            Poll::Pending
        );
        assert_eq!(r.arm(3, IN, &counting_waker(&observer)), Poll::Pending);

        r.set_wake_all(IN, 0);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 1);
        assert_eq!(r.waiter_count(), 3, "wake-all must remain drop-free");

        // Exclusive waiters were logically dequeued by the terminal wake.
        r.notify(IN);
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(observer.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn wake_all_preserves_unmatched_exclusive_waiters() {
        let r = Readiness::new(0);
        let reader = Arc::new(AtomicU32::new(0));
        let writer = Arc::new(AtomicU32::new(0));

        assert_eq!(
            r.arm_exclusive(1, IN, &counting_waker(&reader)),
            Poll::Pending
        );
        assert_eq!(
            r.arm_exclusive(2, OUT, &counting_waker(&writer)),
            Poll::Pending
        );

        r.set_wake_all(IN, 0);
        assert_eq!(reader.load(Ordering::SeqCst), 1);
        assert_eq!(writer.load(Ordering::SeqCst), 0);

        // The unrelated terminal transition must not silently dequeue the
        // writer; a later matching event still selects it.
        r.notify(OUT);
        assert_eq!(reader.load(Ordering::SeqCst), 1);
        assert_eq!(writer.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn seq_bumps_only_on_rising_edge() {
        let r = Readiness::new(0);
        assert_eq!(r.seq(), 0);
        r.set(IN, 0);
        assert_eq!(r.seq(), 1);
        r.set(IN, 0); // already set: no rising edge, no bump
        assert_eq!(r.seq(), 1);
        r.set(0, IN); // clearing: no bump
        assert_eq!(r.seq(), 1);
        r.set(IN, 0); // rising again
        assert_eq!(r.seq(), 2);
    }

    #[test]
    fn has_waiters_tracks_arm_and_disarm_exactly() {
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        assert!(!r.has_waiters());
        // One-shot arm registers.
        assert_eq!(r.arm(1, IN, &w), Poll::Pending);
        assert!(r.has_waiters());
        assert_eq!(r.waiter_count(), 1);
        // Re-arming the same id replaces, not accumulates.
        assert_eq!(r.arm(1, IN, &w), Poll::Pending);
        assert!(r.has_waiters());
        assert_eq!(r.waiter_count(), 1);
        // A second id counts too; disarming one leaves the other.
        assert_eq!(r.arm_exclusive(2, IN, &w), Poll::Pending);
        assert_eq!(r.waiter_count(), 2);
        r.disarm(1);
        assert!(r.has_waiters());
        assert_eq!(r.waiter_count(), 1);
        // Disarming an absent id is a no-op (no under-count).
        r.disarm(99);
        assert!(r.has_waiters());
        assert_eq!(r.waiter_count(), 1);
        r.disarm(2);
        assert!(!r.has_waiters());
        assert_eq!(r.waiter_count(), 0);
        // A satisfied arm never registers.
        r.set(IN, 0);
        assert_eq!(r.arm(3, IN, &w), Poll::Ready(IN));
        assert!(!r.has_waiters());
        // Persistent arms register too.
        assert_eq!(r.arm_persistent(4, IN, &w), IN);
        assert!(r.has_waiters());
        r.disarm(4);
        assert!(!r.has_waiters());
    }

    #[test]
    fn wait_queue_checks_after_registering() {
        // The producer publishes and wakes BETWEEN a waiter's first look and
        // its registration. The arm's own post-registration evaluation must
        // observe the published state: that is the whole point of the order.
        let q = WaitQueue::new();
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        let published = core::cell::Cell::new(false);
        // First look: nothing. The event lands and the producer wakes an
        // empty queue.
        assert!(!published.get());
        published.set(true);
        q.wake(IN);
        // The arm registers first, then re-evaluates: Ready, no waiter left.
        let got = q.arm(7, IN, &w, || if published.get() { IN } else { 0 });
        assert_eq!(got, Poll::Ready(IN));
        assert_eq!(q.waiter_count(), 0);
    }

    #[test]
    fn wait_queue_wakes_registered_waiter_by_interest() {
        let q = WaitQueue::new();
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        assert_eq!(q.arm(1, IN, &w, || 0), Poll::Pending);
        q.wake(OUT);
        assert_eq!(
            n.load(Ordering::SeqCst),
            0,
            "disjoint interest must not wake"
        );
        q.wake(IN);
        assert_eq!(n.load(Ordering::SeqCst), 1, "matching wake must fire");
        q.disarm(1);
        q.wake(IN);
        assert_eq!(n.load(Ordering::SeqCst), 1, "disarmed waiter must not fire");
    }

    #[test]
    fn wait_queue_persistent_survives_wakes_and_seeds_level() {
        let q = WaitQueue::new();
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        assert_eq!(q.arm_persistent(9, IN | OUT, &w, || OUT), OUT);
        q.wake(IN);
        q.wake(IN);
        assert_eq!(n.load(Ordering::SeqCst), 2);
        assert_eq!(q.waiter_count(), 1, "persistent waiter is never consumed");
    }

    #[test]
    fn disarm_prevents_stale_wake() {
        let r = Readiness::new(0);
        let n = Arc::new(AtomicU32::new(0));
        let w = counting_waker(&n);
        assert_eq!(r.arm(1, IN, &w), Poll::Pending);
        r.disarm(1);
        assert_eq!(r.waiter_count(), 0);
        r.set(IN, 0);
        assert_eq!(n.load(Ordering::SeqCst), 0, "disarmed waiter must not fire");
    }
}
