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
//!
//! # Waiter-owned entries
//!
//! A blocking system call waits with a [`WaitNode`] it owns instead of a
//! keyed registration: Linux's `wait_queue_entry` with
//! `autoremove_wake_function` (kernel/sched/wait.c, v7.1-rc5). The cell keeps
//! only list links to it. The wake that selects the node unlinks it under the
//! cell lock, so later events neither find nor wake a task that is already
//! runnable, and the owner's [`WaitNode::finish`] then takes no lock at all.
//! Queuing allocates nothing and clones no waker, and since the node — waker
//! included — stays the owner's, the wake still drops nothing.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::cell::{Cell, UnsafeCell};
use core::marker::PhantomPinned;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Poll, Waker};

use crate::sync::{with_shared_alloc, IrqSafeSpinLock};
use crate::tcb_arena::TcbDeque;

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
    /// always check `mask` first. They go through [`Inner::register`], which
    /// keeps the map out of the waiter's protection domain.
    waiters: BTreeMap<u64, Waiter>,
    /// FIFO of exclusive waiter ids which have not yet been selected. Waking
    /// pops the selected id but retains its `Waiter`, avoiding a waker drop in
    /// IRQ context. Re-arm puts the id back at the tail, matching Linux's
    /// exclusive wait-queue fairness.
    exclusive_order: TcbDeque<u64>,
    /// Waiter-owned entries ([`WaitNode`]), oldest first.
    nodes: NodeList,
    /// Number of the newest level sample applied by the `publish_sample*`
    /// calls; 0 before the first. See [`Readiness::publish_sample`].
    sample: u64,
}

/// The object a [`WaitNode`] waits on. It owns the [`Readiness`] cell, and the
/// node holds a reference to it for as long as it is queued — the `struct
/// file` or `struct sock` reference a sleeping Linux task holds over its
/// `wait_queue_head`.
pub trait ReadinessOwner: Send + Sync {
    /// The cell this object's blocking waiters queue on.
    fn readiness(&self) -> &Readiness;
}

/// What a [`WaitNode`] waits for. Its owner writes it while the node is off
/// every list; while the node is queued it is only read, under the cell lock.
struct Wait {
    /// Handed to the exclusive-wake callback (a task id in the kernel).
    id: u64,
    interest: u32,
    /// Linux `WQ_FLAG_EXCLUSIVE`.
    exclusive: bool,
    waker: Option<Waker>,
    owner: Option<Arc<dyn ReadinessOwner>>,
}

/// A wait entry owned by the waiter — Linux `wait_queue_entry` with
/// `autoremove_wake_function` (kernel/sched/wait.c).
///
/// The owner queues it with [`WaitNode::prepare`], sleeps, and calls
/// [`WaitNode::finish`]. A wake that selects the node takes it off the cell's
/// list, so `finish` after a wake takes no lock (Linux `finish_wait` with
/// `list_empty_careful`), and the events that follow the wake do not find the
/// node again.
///
/// The node must not move while it is queued, hence the `Pin` on `prepare`.
/// It does not have to be resumed to stay sound: a task that is torn down
/// while parked drops its node, and `Drop` unlinks it. It is `Send` but not
/// `Sync`: one owner at a time prepares and finishes it.
pub struct WaitNode {
    /// On a cell's list. Written under that cell's lock; the owner also reads
    /// it without the lock.
    queued: AtomicBool,
    prev: Cell<*const WaitNode>,
    next: Cell<*const WaitNode>,
    wait: UnsafeCell<Wait>,
    _pinned: PhantomPinned,
}

// SAFETY: the node has one owner at a time (it is not `Sync`). The raw links
// are followed only under the lock of the cell the node is queued on, and
// `wait` holds `Send` values.
unsafe impl Send for WaitNode {}

impl core::fmt::Debug for WaitNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WaitNode")
            .field("queued", &self.is_queued())
            .finish()
    }
}

impl Default for WaitNode {
    fn default() -> Self {
        Self::new()
    }
}

impl WaitNode {
    #[must_use]
    pub const fn new() -> Self {
        WaitNode {
            queued: AtomicBool::new(false),
            prev: Cell::new(core::ptr::null()),
            next: Cell::new(core::ptr::null()),
            wait: UnsafeCell::new(Wait {
                id: 0,
                interest: 0,
                exclusive: false,
                waker: None,
                owner: None,
            }),
            _pinned: PhantomPinned,
        }
    }

    /// Whether the node is on a cell's list. `false` once a wake has taken it
    /// off, and before it was ever queued. Lock-free (Linux
    /// `list_empty_careful(&wq_entry->entry)`).
    #[must_use]
    pub fn is_queued(&self) -> bool {
        self.queued.load(Ordering::Acquire)
    }

    /// Check `owner`'s level and, when none of `interest` is set, queue the
    /// node at the tail — both under the cell lock, so no event between the
    /// check and the queuing is lost (Linux `prepare_to_wait` /
    /// `prepare_to_wait_exclusive` followed by the condition check).
    ///
    /// `Ready` carries the set bits and leaves the node off the list. After
    /// `Pending` the caller sleeps and then calls [`Self::finish`]. `waker`
    /// is moved in, not cloned; the waker of the previous wait is dropped
    /// here, in the caller's context. `id` is what an exclusive wake reports
    /// (see [`Readiness::set_event_with_exclusive_wake`]).
    #[must_use = "a Pending prepare means the caller must sleep and then finish"]
    pub fn prepare(
        self: Pin<&Self>,
        owner: Arc<dyn ReadinessOwner>,
        id: u64,
        interest: u32,
        exclusive: bool,
        waker: Waker,
    ) -> Poll<u32> {
        let this = self.get_ref();
        this.finish();
        let cell: *const Readiness = owner.readiness();
        // SAFETY: `finish` left the node off every list, and it is not
        // `Sync`, so nothing else reads or writes `wait`.
        let stale = unsafe {
            let wait = &mut *this.wait.get();
            wait.id = id;
            wait.interest = interest;
            wait.exclusive = exclusive;
            wait.owner = Some(owner);
            wait.waker.replace(waker)
        };
        drop(stale);
        let ready = {
            // SAFETY: `owner`, now held by the node, keeps its cell alive.
            let cell = unsafe { &*cell };
            let mut g = cell.inner.lock();
            let ready = g.mask & interest;
            if ready == 0 {
                // SAFETY: the node is pinned, and `finish` — which `Drop`
                // runs too — unlinks it under this lock before it can move or
                // be freed.
                unsafe { g.nodes.push_back(this) };
                cell.waiters_present.fetch_add(1, Ordering::Relaxed);
                return Poll::Pending;
            }
            ready
        };
        this.release_owner();
        Poll::Ready(ready)
    }

    /// Leave the wait: take the node off the list if no wake has done so, and
    /// let go of the owner. After a wake that removed the node this takes no
    /// lock (Linux `finish_wait`).
    pub fn finish(&self) {
        if self.queued.load(Ordering::Acquire) {
            // SAFETY: a queued node's `wait` is only read, here and by wakes.
            let wait = unsafe { &*self.wait.get() };
            if let Some(owner) = wait.owner.as_ref() {
                let cell = owner.readiness();
                let mut g = cell.inner.lock();
                // A wake may have taken the node off while this waited for
                // the lock.
                if self.queued.load(Ordering::Relaxed) {
                    // SAFETY: queued, on the cell whose lock is held.
                    unsafe { g.nodes.remove(self) };
                    cell.waiters_present.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
        self.release_owner();
    }

    /// Drop the reference that kept the cell alive. Only off the list.
    fn release_owner(&self) {
        // SAFETY: off every list and not `Sync`: nothing else touches `wait`.
        let owner = unsafe { (*self.wait.get()).owner.take() };
        drop(owner);
    }
}

impl Drop for WaitNode {
    fn drop(&mut self) {
        self.finish();
    }
}

/// The intrusive list of the [`WaitNode`]s queued on one cell.
struct NodeList {
    head: *const WaitNode,
    tail: *const WaitNode,
    len: usize,
}

// SAFETY: the list is read and written only under the cell lock that contains
// it, and a node on it stays valid until it is unlinked under that lock
// (`WaitNode::finish`, which the node's `Drop` runs).
unsafe impl Send for NodeList {}

impl NodeList {
    const fn new() -> Self {
        NodeList {
            head: core::ptr::null(),
            tail: core::ptr::null(),
            len: 0,
        }
    }

    /// # Safety
    /// `node` is on no list, and neither moves nor is freed while on this one.
    unsafe fn push_back(&mut self, node: *const WaitNode) {
        // SAFETY: `node` is valid per the contract; a listed node is valid
        // under the cell lock, which the caller holds.
        unsafe {
            (*node).prev.set(self.tail);
            (*node).next.set(core::ptr::null());
            if self.tail.is_null() {
                self.head = node;
            } else {
                (*self.tail).next.set(node);
            }
            self.tail = node;
            self.len += 1;
            (*node).queued.store(true, Ordering::Release);
        }
    }

    /// Unlink `node` and publish that. The store is the last access: once it
    /// is visible the owner may reuse or free the node without the lock.
    ///
    /// # Safety
    /// `node` is on this list.
    unsafe fn remove(&mut self, node: *const WaitNode) {
        // SAFETY: listed nodes are valid under the cell lock.
        unsafe {
            let prev = (*node).prev.get();
            let next = (*node).next.get();
            if prev.is_null() {
                self.head = next;
            } else {
                (*prev).next.set(next);
            }
            if next.is_null() {
                self.tail = prev;
            } else {
                (*next).prev.set(prev);
            }
            (*node).prev.set(core::ptr::null());
            (*node).next.set(core::ptr::null());
            self.len -= 1;
            (*node).queued.store(false, Ordering::Release);
        }
    }
}

impl Inner {
    /// Whether level sample `sample` is newer than every one applied so far.
    /// A newer sample keeps its level change; an older one loses it.
    fn admit(&mut self, sample: u64, add: u32, clear: u32) -> (u32, u32) {
        if sample > self.sample {
            self.sample = sample;
            (add, clear)
        } else {
            (0, 0)
        }
    }

    /// Wake a queued node and take it off the list — Linux
    /// `autoremove_wake_function`: wake first, unlink after, so the owner's
    /// lock-free [`WaitNode::finish`] never frees a node the wake still uses.
    ///
    /// # Safety
    /// `node` is on `self.nodes`.
    unsafe fn wake_node(&mut self, node: *const WaitNode, wake: impl FnOnce(u64, &Waker)) -> u64 {
        // SAFETY: a queued node is valid and its `wait` is not written.
        let id = unsafe {
            let wait = &*(*node).wait.get();
            if let Some(waker) = wait.waker.as_ref() {
                wake(wait.id, waker);
            }
            wait.id
        };
        // SAFETY: on this list per the contract.
        unsafe { self.nodes.remove(node) };
        id
    }

    /// The oldest queued exclusive node that waits for any of `bits`.
    fn first_exclusive_node(&self, bits: u32) -> *const WaitNode {
        let mut cur = self.nodes.head;
        while !cur.is_null() {
            // SAFETY: listed nodes are valid under the cell lock.
            let (next, hit) = unsafe {
                let wait = &*(*cur).wait.get();
                (
                    (*cur).next.get(),
                    wait.exclusive && wait.interest & bits != 0,
                )
            };
            if hit {
                return cur;
            }
            cur = next;
        }
        core::ptr::null()
    }

    /// Wake and unlink every queued node that waits for any of `bits`: the
    /// ordinary ones, and with `exclusive` the exclusive ones as well.
    fn wake_nodes(&mut self, bits: u32, exclusive: bool) {
        let mut cur = self.nodes.head;
        while !cur.is_null() {
            // SAFETY: listed nodes are valid under the cell lock.
            let (next, hit) = unsafe {
                let wait = &*(*cur).wait.get();
                (
                    (*cur).next.get(),
                    wait.interest & bits != 0 && (exclusive || !wait.exclusive),
                )
            };
            if hit {
                // SAFETY: `cur` is on the list.
                unsafe { self.wake_node(cur, |_, waker| waker.wake_by_ref()) };
            }
            cur = next;
        }
    }

    /// Enter `waiter` under `id`; whether the id is new. The map is shared by
    /// the waiters of every protection domain and by whoever wakes them, so its
    /// nodes come from the shared heap, not from the heap of the domain whose
    /// task waits.
    fn register(&mut self, id: u64, waiter: Waiter) -> bool {
        with_shared_alloc(|| self.waiters.insert(id, waiter)).is_none()
    }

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
        self.wake_nodes(bits, false);

        self.wake_exclusive(bits, wake_exclusive)
    }

    fn wake_exclusive(&mut self, bits: u32, wake: impl FnOnce(u64, &Waker)) -> Option<u64> {
        // Waiter-owned entries are blocked system calls. They are served
        // before the keyed exclusive registrations (`EPOLLEXCLUSIVE`), which
        // never leave the queue and would otherwise take every event.
        let node = self.first_exclusive_node(bits);
        if !node.is_null() {
            // SAFETY: just found on the list, under the cell lock.
            return Some(unsafe { self.wake_node(node, wake) });
        }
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
        self.wake_nodes(bits, true);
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
    #[track_caller]
    pub const fn new(mask: u32) -> Self {
        Readiness {
            inner: IrqSafeSpinLock::new(Inner {
                mask,
                seq: 0,
                waiters: BTreeMap::new(),
                exclusive_order: TcbDeque::new(),
                nodes: NodeList::new(),
                sample: 0,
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
    /// supplied waker by reference, or keep a clone and wake that as soon as
    /// the lock is gone (Linux `wake_q_add`): the waiter is off the queue, so
    /// no other event wakes it. Non-exclusive observers retain the normal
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
        self.event_locked(&mut g, add, clear, event, wake_exclusive)
    }

    /// The body of
    /// [`set_event_with_exclusive_wake`](Self::set_event_with_exclusive_wake),
    /// under the lock.
    fn event_locked(
        &self,
        g: &mut Inner,
        add: u32,
        clear: u32,
        event: u32,
        wake_exclusive: impl FnOnce(u64, &Waker),
    ) -> Option<u64> {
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
        //   waker stored until task-context re-arm/disarm. A `WaitNode` is
        //   unlinked, but it and its waker stay its owner's.
        let queued = g.nodes.len;
        let selected = g.wake_waiters(if rising != 0 { new } else { ready_event }, wake_exclusive);
        self.note_woken(queued, g);
        selected
    }

    /// Publish a level that was sampled outside this lock.
    ///
    /// A provider that samples its state under its own lock and publishes
    /// after releasing it numbers each sample; the numbers grow with every
    /// change of that state. The cell takes the level only from a sample
    /// newer than the last one it took, so two publishers that overtake each
    /// other between sampling and publishing cannot leave the older level
    /// behind. The provider then needs no lock of its own around the
    /// publication, and its wake runs holding this cell's lock and nothing
    /// else. That is what Linux holds when `sk_data_ready` runs after
    /// `unix_state_unlock` (net/unix/af_unix.c): the wait-queue lock, in
    /// `__wake_up`.
    ///
    /// An older sample still delivers its `event`, against the level now in
    /// the cell. Otherwise this is [`set_event`](Self::set_event). A cell
    /// takes its levels either through these calls or through the unnumbered
    /// ones, not both.
    pub fn publish_sample(&self, sample: u64, add: u32, clear: u32, event: u32) {
        let _ = self.publish_sample_with_exclusive_wake(sample, add, clear, event, |_, waker| {
            waker.wake_by_ref();
        });
    }

    /// [`publish_sample`](Self::publish_sample) of a cell whose event another
    /// cell made at the same place may be passing on, with its lock held: an
    /// epoll that is watched by another epoll. The caller says with this that no
    /// cell is reached from itself.
    pub fn publish_sample_chained(&self, sample: u64, add: u32, clear: u32, event: u32) {
        let mut g = self.inner.lock_chained();
        let (add, clear) = g.admit(sample, add, clear);
        self.event_locked(&mut g, add, clear, event, |_, waker| waker.wake_by_ref());
    }

    /// [`publish_sample`](Self::publish_sample) with the exclusive wake of
    /// [`set_event_with_exclusive_wake`](Self::set_event_with_exclusive_wake).
    pub fn publish_sample_with_exclusive_wake(
        &self,
        sample: u64,
        add: u32,
        clear: u32,
        event: u32,
        wake_exclusive: impl FnOnce(u64, &Waker),
    ) -> Option<u64> {
        let mut g = self.inner.lock();
        let (add, clear) = g.admit(sample, add, clear);
        self.event_locked(&mut g, add, clear, event, wake_exclusive)
    }

    /// [`publish_sample`](Self::publish_sample) for a terminal level: a
    /// rising edge wakes every waiter, as [`set_wake_all`](Self::set_wake_all)
    /// does.
    pub fn publish_sample_wake_all(&self, sample: u64, add: u32, clear: u32) {
        let mut g = self.inner.lock();
        let (add, clear) = g.admit(sample, add, clear);
        self.wake_all_locked(&mut g, add, clear);
    }

    /// Count the waiter-owned entries a wake just took off the list out of
    /// [`Self::has_waiters`].
    fn note_woken(&self, queued_before: usize, g: &Inner) {
        let woken = queued_before - g.nodes.len;
        if woken != 0 {
            self.waiters_present.fetch_sub(woken, Ordering::Relaxed);
        }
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
        let queued = g.nodes.len;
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
        self.note_woken(queued, &g);
        first.or(second)
    }

    /// Publish a level transition and wake every matching waiter on a rising
    /// edge, including all exclusive blockers. This is reserved for terminal
    /// state such as the final peer of a pipe closing: every sleeper must run
    /// to observe EOF or `EPIPE`, matching Linux `wake_up_interruptible_all`.
    pub fn set_wake_all(&self, add: u32, clear: u32) {
        let mut g = self.inner.lock();
        self.wake_all_locked(&mut g, add, clear);
    }

    fn wake_all_locked(&self, g: &mut Inner, add: u32, clear: u32) {
        let old = g.mask;
        let new = (old & !clear) | add;
        g.mask = new;
        if new & !old == 0 {
            return;
        }
        g.seq = g.seq.wrapping_add(1);
        let queued = g.nodes.len;
        g.wake_all_waiters(new);
        self.note_woken(queued, g);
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
        if g.register(
            id,
            Waiter {
                interest,
                waker: waker.clone(),
                exclusive,
                persistent: false,
            },
        ) {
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
        if g.register(
            id,
            Waiter {
                interest,
                waker: waker.clone(),
                exclusive: false,
                persistent: true,
            },
        ) {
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
        if g.register(
            id,
            Waiter {
                interest,
                waker: waker.clone(),
                exclusive: true,
                persistent: true,
            },
        ) {
            self.waiters_present.fetch_add(1, Ordering::Relaxed);
        }
        g.exclusive_order.push_back(id);
        g.mask & interest
    }

    /// Another cell takes the place of this one: take the persistent registrations
    /// off, and give each to `to` with its id, interest, waker and whether it is
    /// exclusive. `to` runs with this cell unlocked.
    pub fn move_persistent(&self, mut to: impl FnMut(u64, u32, &Waker, bool)) {
        let mut moved = alloc::vec::Vec::new();
        {
            let mut g = self.inner.lock();
            let ids: alloc::vec::Vec<u64> = g
                .waiters
                .iter()
                .filter(|(_, waiter)| waiter.persistent)
                .map(|(id, _)| *id)
                .collect();
            for id in ids {
                g.remove_exclusive_id(id);
                if let Some(waiter) = g.waiters.remove(&id) {
                    self.waiters_present.fetch_sub(1, Ordering::Relaxed);
                    moved.push((id, waiter));
                }
            }
        }
        for (id, waiter) in &moved {
            to(*id, waiter.interest, &waiter.waker, waiter.exclusive);
        }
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
        let queued = g.nodes.len;
        let _ = g.wake_waiters(bits, |_, waker| waker.wake_by_ref());
        self.note_woken(queued, &g);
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
        let g = self.inner.lock();
        g.waiters.len() + g.nodes.len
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
    #[track_caller]
    fn default() -> Self {
        Self::new()
    }
}

impl WaitQueue {
    /// An empty wait queue.
    #[must_use]
    #[track_caller]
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

    const HUP: u32 = 4;

    struct Holder {
        cell: Readiness,
    }

    impl ReadinessOwner for Holder {
        fn readiness(&self) -> &Readiness {
            &self.cell
        }
    }

    fn holder(mask: u32) -> Arc<Holder> {
        Arc::new(Holder {
            cell: Readiness::new(mask),
        })
    }

    fn node() -> Pin<alloc::boxed::Box<WaitNode>> {
        alloc::boxed::Box::pin(WaitNode::new())
    }

    fn counter() -> Arc<AtomicU32> {
        Arc::new(AtomicU32::new(0))
    }

    #[test]
    fn node_wake_unlinks_so_later_events_do_not_wake_again() {
        let h = holder(0);
        let wakes = counter();
        let n = node();
        assert!(n
            .as_ref()
            .prepare(h.clone(), 7, IN, true, counting_waker(&wakes))
            .is_pending());
        assert!(n.is_queued());
        assert!(h.cell.has_waiters());
        assert_eq!(h.cell.waiter_count(), 1);

        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), Some(7));
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert!(!n.is_queued(), "the wake takes the node off the list");
        assert!(!h.cell.has_waiters());
        assert_eq!(h.cell.waiter_count(), 0);

        // More data arrives before the woken task has run: it is runnable
        // already and must not be woken again.
        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), None);
        h.cell.notify(IN);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn node_finish_after_wake_takes_no_lock() {
        let h = holder(0);
        let wakes = counter();
        let n = node();
        assert!(n
            .as_ref()
            .prepare(h.clone(), 1, IN, true, counting_waker(&wakes))
            .is_pending());
        assert_eq!(Arc::strong_count(&h), 2, "a queued node keeps its owner");
        h.cell.set(IN, 0);
        assert!(!n.is_queued());

        // With the cell lock held, a `finish` that took it would never return.
        let held = h.cell.inner.lock();
        n.finish();
        drop(held);
        assert_eq!(Arc::strong_count(&h), 1, "finish lets go of the owner");
    }

    #[test]
    fn node_prepare_checks_the_level_under_the_lock() {
        let h = holder(IN);
        let wakes = counter();
        let n = node();
        assert_eq!(
            n.as_ref()
                .prepare(h.clone(), 1, IN, false, counting_waker(&wakes)),
            Poll::Ready(IN)
        );
        assert!(!n.is_queued());
        assert!(!h.cell.has_waiters());
        assert_eq!(Arc::strong_count(&h), 1);
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn nodes_wake_every_ordinary_and_one_exclusive_in_queue_order() {
        let h = holder(0);
        let (a, b, o, keyed) = (counter(), counter(), counter(), counter());
        let (na, nb, no) = (node(), node(), node());
        assert!(na
            .as_ref()
            .prepare(h.clone(), 1, IN, true, counting_waker(&a))
            .is_pending());
        assert!(nb
            .as_ref()
            .prepare(h.clone(), 2, IN, true, counting_waker(&b))
            .is_pending());
        assert!(no
            .as_ref()
            .prepare(h.clone(), 3, IN, false, counting_waker(&o))
            .is_pending());
        assert_eq!(h.cell.arm_persistent(9, IN, &counting_waker(&keyed)), 0);
        assert_eq!(h.cell.waiter_count(), 4);

        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), Some(1));
        assert_eq!(a.load(Ordering::SeqCst), 1);
        assert_eq!(
            b.load(Ordering::SeqCst),
            0,
            "one exclusive waiter per event"
        );
        assert_eq!(o.load(Ordering::SeqCst), 1);
        assert_eq!(keyed.load(Ordering::SeqCst), 1);
        assert!(nb.is_queued());
        assert!(!no.is_queued());

        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), Some(2));
        assert_eq!(a.load(Ordering::SeqCst), 1);
        assert_eq!(b.load(Ordering::SeqCst), 1);
        assert_eq!(o.load(Ordering::SeqCst), 1, "a removed node is not woken");
        assert_eq!(keyed.load(Ordering::SeqCst), 2, "a keyed observer stays");

        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), None);
        assert_eq!(h.cell.waiter_count(), 1);
    }

    #[test]
    fn node_dropped_while_queued_leaves_the_list() {
        let h = holder(0);
        let wakes = counter();
        {
            let n = node();
            assert!(n
                .as_ref()
                .prepare(h.clone(), 1, IN, true, counting_waker(&wakes))
                .is_pending());
            assert_eq!(h.cell.waiter_count(), 1);
        }
        assert_eq!(h.cell.waiter_count(), 0);
        assert!(!h.cell.has_waiters());
        assert_eq!(Arc::strong_count(&h), 1);
        h.cell.set(IN, 0);
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn node_finish_before_a_wake_unlinks_from_the_middle() {
        let h = holder(0);
        let (a, b, c) = (counter(), counter(), counter());
        let (na, nb, nc) = (node(), node(), node());
        for (n, id, wakes) in [(&na, 1, &a), (&nb, 2, &b), (&nc, 3, &c)] {
            assert!(n
                .as_ref()
                .prepare(h.clone(), id, IN, true, counting_waker(wakes))
                .is_pending());
        }
        nb.finish();
        assert!(!nb.is_queued());
        assert_eq!(h.cell.waiter_count(), 2);
        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), Some(1));
        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), Some(3));
        assert_eq!(h.cell.set_event_with_exclusive_id(IN, 0, IN), None);
        assert_eq!(b.load(Ordering::SeqCst), 0);
        assert!(!h.cell.has_waiters());
    }

    #[test]
    fn terminal_wake_removes_every_matching_node() {
        let h = holder(0);
        let (a, b, w) = (counter(), counter(), counter());
        let (na, nb, nw) = (node(), node(), node());
        assert!(na
            .as_ref()
            .prepare(h.clone(), 1, IN | HUP, true, counting_waker(&a))
            .is_pending());
        assert!(nb
            .as_ref()
            .prepare(h.clone(), 2, IN | HUP, true, counting_waker(&b))
            .is_pending());
        assert!(nw
            .as_ref()
            .prepare(h.clone(), 3, OUT, true, counting_waker(&w))
            .is_pending());
        h.cell.set_wake_all(IN | HUP, 0);
        assert_eq!(a.load(Ordering::SeqCst), 1);
        assert_eq!(b.load(Ordering::SeqCst), 1);
        assert_eq!(w.load(Ordering::SeqCst), 0);
        assert!(!na.is_queued() && !nb.is_queued());
        assert!(nw.is_queued());
        assert_eq!(h.cell.waiter_count(), 1);
    }

    #[test]
    fn continuation_relays_to_the_next_exclusive_node() {
        let h = holder(0);
        let (a, b) = (counter(), counter());
        let (na, nb) = (node(), node());
        assert!(na
            .as_ref()
            .prepare(h.clone(), 1, IN, true, counting_waker(&a))
            .is_pending());
        assert!(nb
            .as_ref()
            .prepare(h.clone(), 2, IN, true, counting_waker(&b))
            .is_pending());
        let by_ref = |_: u64, waker: &Waker| waker.wake_by_ref();
        assert_eq!(
            h.cell.set_event_with_continuation(IN, 0, IN, 0, by_ref),
            Some(1)
        );
        // The first reader left data behind: it hands the wake on.
        assert_eq!(
            h.cell.set_event_with_continuation(0, 0, 0, IN, by_ref),
            Some(2)
        );
        assert_eq!(a.load(Ordering::SeqCst), 1);
        assert_eq!(b.load(Ordering::SeqCst), 1);
        assert!(!h.cell.has_waiters());
    }

    #[test]
    fn node_prepared_again_moves_to_the_new_cell() {
        let (h1, h2) = (holder(0), holder(0));
        let wakes = counter();
        let n = node();
        assert!(n
            .as_ref()
            .prepare(h1.clone(), 1, IN, true, counting_waker(&wakes))
            .is_pending());
        assert!(n
            .as_ref()
            .prepare(h2.clone(), 1, IN, true, counting_waker(&wakes))
            .is_pending());
        assert_eq!(h1.cell.waiter_count(), 0);
        assert!(!h1.cell.has_waiters());
        assert_eq!(Arc::strong_count(&h1), 1);
        assert_eq!(h2.cell.waiter_count(), 1);
        h1.cell.set(IN, 0);
        assert_eq!(wakes.load(Ordering::SeqCst), 0);
        h2.cell.set(IN, 0);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn older_sample_does_not_overwrite_a_newer_level() {
        const IN: u32 = 1;
        const OUT: u32 = 2;
        let cell = Readiness::new(OUT);
        // The reader drained (sample 1: no data), then a writer queued a byte
        // (sample 2: data). The writer publishes first.
        cell.publish_sample(2, IN | OUT, 0, IN);
        cell.publish_sample(1, OUT, IN, OUT);
        assert_eq!(
            cell.mask(),
            IN | OUT,
            "the stale empty level must not hide the data"
        );
        // In order, the same two samples leave the newer level too.
        let cell = Readiness::new(OUT);
        cell.publish_sample(1, OUT, IN, OUT);
        cell.publish_sample(2, IN | OUT, 0, IN);
        assert_eq!(cell.mask(), IN | OUT);
    }

    #[test]
    fn older_sample_delivers_its_event_against_the_current_level() {
        const IN: u32 = 1;
        let cell = Readiness::new(0);
        let first_wakes = counter();
        let second_wakes = counter();
        let first = counting_waker(&first_wakes);
        let second = counting_waker(&second_wakes);
        assert!(cell.arm_exclusive(1, IN, &first).is_pending());
        assert!(cell.arm_exclusive(2, IN, &second).is_pending());
        // Two writes; the second one's sample is published first.
        assert_eq!(
            cell.publish_sample_with_exclusive_wake(6, IN, 0, IN, |_, w| w.wake_by_ref()),
            Some(1)
        );
        assert_eq!(
            cell.publish_sample_with_exclusive_wake(5, IN, 0, IN, |_, w| w.wake_by_ref()),
            Some(2)
        );
        assert_eq!(first_wakes.load(Ordering::Relaxed), 1);
        assert_eq!(
            second_wakes.load(Ordering::Relaxed),
            1,
            "each write wakes one reader"
        );
        // A stale event for a level that is gone wakes nobody.
        let cell = Readiness::new(0);
        assert!(cell.arm_exclusive(1, IN, &first).is_pending());
        cell.publish_sample(9, 0, IN, 0);
        assert_eq!(
            cell.publish_sample_with_exclusive_wake(8, IN, 0, IN, |_, w| w.wake_by_ref()),
            None
        );
        assert_eq!(first_wakes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn terminal_sample_wakes_everyone_and_survives_an_older_one() {
        const IN: u32 = 1;
        let cell = Readiness::new(0);
        let first_wakes = counter();
        let second_wakes = counter();
        let first = counting_waker(&first_wakes);
        let second = counting_waker(&second_wakes);
        assert!(cell.arm_exclusive(1, IN, &first).is_pending());
        assert!(cell.arm_exclusive(2, IN, &second).is_pending());
        cell.publish_sample_wake_all(4, IN | HUP, 0);
        assert_eq!(
            first_wakes.load(Ordering::Relaxed) + second_wakes.load(Ordering::Relaxed),
            2
        );
        // A sample taken before the close must not clear the hangup.
        cell.publish_sample(3, 0, IN | HUP, 0);
        assert_eq!(cell.mask(), IN | HUP);
    }
}
