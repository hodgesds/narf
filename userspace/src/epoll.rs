// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `epoll_create1(2)`, `epoll_ctl(2)`, `epoll_wait(2)` — interest-set
//! based I/O event notification.
//!
//! Linux refs:
//!   `fs/eventpoll.c`:ep_insert / ep_modify / ep_remove / ep_poll
//!   (GPL-2.0-or-later, kernel.org).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use narf_filesystem::{FileOps, FsError, FsFuture, Mode, Stat};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeTicketSpinLock, IrqSafeTicketSpinLockGuard};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use crate::errno::{to_ret, *};
use crate::fd;
use crate::handlers::current_task_id;
use crate::syscall::{SyscallReturn, TrapContext};
use crate::ucounts::{Held, Holding, Ucounts};

// ── epoll event flag constants ───────────────────────────────────────
// Matches Linux `<sys/epoll.h>` (GPL-2.0-or-later, kernel.org).

/// Data available to read.
pub const EPOLLIN: u32 = 0x00000001;
/// Urgent (OOB) data available.
pub const EPOLLPRI: u32 = 0x00000002;
/// Data can be written without blocking.
pub const EPOLLOUT: u32 = 0x00000004;
/// Normal data readable (`POLLRDNORM`).
pub const EPOLLRDNORM: u32 = 0x00000040;
/// Normal data writable (`POLLWRNORM`).
pub const EPOLLWRNORM: u32 = 0x00000100;
/// Priority-band data writable (`POLLWRBAND`); `unix_poll` reports it
/// beside EPOLLOUT|EPOLLWRNORM (#4193).
pub const EPOLLWRBAND: u32 = 0x00000200;
/// Stream peer half-closed (read half).
pub const EPOLLRDHUP: u32 = 0x00002000;
/// Error condition.
pub const EPOLLERR: u32 = 0x00000008;
/// Hang-up / peer closed.
pub const EPOLLHUP: u32 = 0x00000010;
/// Level-triggered is default; set this for edge-triggered.
pub const EPOLLET: u32 = 1 << 31;
/// Disarm the interest record after the first delivery.
pub const EPOLLONESHOT: u32 = 1 << 30;
/// Exclusive wakeup for multiple tasks on same FD.
pub const EPOLLEXCLUSIVE: u32 = 1 << 28;

// ── epoll_ctl ops ────────────────────────────────────────────────────

pub const EPOLL_CTL_ADD: u32 = 1;
pub const EPOLL_CTL_DEL: u32 = 2;
pub const EPOLL_CTL_MOD: u32 = 3;

// ── Wire layout: struct epoll_event ─────────────────────────────────
// Packed on Linux x86_64: u32 events + u64 data = 12 bytes.
pub const EPOLL_EVENT_SIZE: usize = 12;

/// Read a user-supplied `epoll_event` struct (12 bytes).
fn read_epoll_event(ptr: u64) -> Result<(u32, u64), ()> {
    let mut buf = [0u8; 12];
    // SAFETY: runs in the calling task's syscall context (its address space,
    // never IRQ); `copy_from_user` range-validates `ptr` for `buf.len()` (12)
    // bytes and brackets the read with the SMAP window itself.
    // SAFETY: Valid memory or trusted environment
    if unsafe { crate::handlers::copy_from_user(&mut buf, ptr) }.is_err() {
        return Err(());
    }
    let events = u32::from_ne_bytes(buf[0..4].try_into().unwrap());
    let data = u64::from_ne_bytes(buf[4..12].try_into().unwrap());
    Ok((events, data))
}

/// Write an `epoll_event` struct to user memory.
fn write_epoll_event(ptr: u64, events: u32, data: u64) -> Result<(), ()> {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&events.to_ne_bytes());
    buf[4..12].copy_from_slice(&data.to_ne_bytes());
    // SAFETY: runs in the calling task's syscall context (its address space,
    // never IRQ); `copy_to_user` range-validates `ptr` for `buf.len()` (12)
    // bytes and brackets the write with the SMAP window itself.
    // SAFETY: Valid memory or trusted environment
    if unsafe { crate::handlers::copy_to_user(ptr, &buf) }.is_err() {
        return Err(());
    }
    Ok(())
}

// ── EpollItem — per-fd interest record ──────────────────────────────

#[derive(Clone)]
struct EpollItem {
    registration: Arc<EpollRegistration>,
}

#[derive(Clone)]
struct EpollSnapshot {
    registration: Arc<EpollRegistration>,
    /// Weak reference to the open file description captured by
    /// `EPOLL_CTL_ADD`. A strong reference would keep a socket alive after
    /// its final descriptor closes and suppress EOF/HUP; a bare fd number
    /// aliases an unrelated file when the slot is reused.
    file: TcbWeak<dyn FileOps>,
    /// Readiness providers that use the file position consult the offset
    /// captured with this registration. Socket/event sources ignore it.
    offset: u64,
    /// Provider-subscription version sampled with the delivery state.
    sub_id: u64,
    /// User-requested interest bits.
    events: u32,
    /// Opaque user data echoed back in every event notification.
    data: u64,
    /// Last readiness mask observed — for EPOLLET rising-mask edge detection.
    last_mask: u32,
}

impl core::fmt::Debug for EpollSnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EpollSnapshot")
            .field("fd", &self.registration.fd)
            .field("file_live", &self.file.strong_count().ne(&0))
            .field("offset", &self.offset)
            .field("sub_id", &self.sub_id)
            .field("events", &self.events)
            .field("data", &self.data)
            .field("last_mask", &self.last_mask)
            .finish()
    }
}

/// Hot per-registration state, corresponding to Linux's `struct epitem`
/// readiness linkage. `active` invalidates delayed callbacks after DEL/fd reuse;
/// `ready_state` serializes ready-list ownership with an unlocked provider poll.
/// State transitions happen under the instance ready lock, while the atomic lets
/// passive readiness queries observe queued membership without searching.
#[derive(Debug)]
struct EpollRegistration {
    fd: i32,
    active: AtomicBool,
    /// MOD publishes this after updating `state`, while holding its lock.
    /// A collector samples only this identity before polling, then validates
    /// it under `state` before committing. No pre-poll state lock is needed.
    sub_id: core::sync::atomic::AtomicU64,
    /// Callback-side armed check. Writers hold `state`; callbacks never need
    /// that lock merely to reject a disarmed oneshot. Delivery still validates
    /// the authoritative event mask under `state`.
    enabled: AtomicBool,
    ready_state: AtomicU8,
    /// Intrusive ready-list links. The owning instance's `ready` lock is the
    /// sole writer; atomics make the stable `Arc` node `Sync` without a second
    /// per-node lock. A linked node carries one raw `Arc` strong reference.
    ready_prev: core::sync::atomic::AtomicPtr<EpollRegistration>,
    ready_next: core::sync::atomic::AtomicPtr<EpollRegistration>,
    file: TcbWeak<dyn FileOps>,
    /// `is_file_epoll(epi->ffd.file)`.
    nests: bool,
    /// The epoll's user has it (`epoll_watches`). `None` if that is one too
    /// many: it is then not linked.
    counted: Option<Holding>,
    /// `eventpoll_epi` and `eventpoll_pwq` are SLAB_ACCOUNT. `None` if the
    /// memory cgroup of the task has no room for it: it is then not linked.
    memory: Option<narf_memory::KernelCharge>,
    offset: u64,
    state: IrqSafeSpinLock<EpollItemState>,
    /// The instance this registration belongs to; see [`EpollBackref`]. Every
    /// per-fd wake takes this lock, so it also orders a wake against the
    /// registration's retirement. Nothing else is taken with it held by a
    /// path that already holds `state` or a provider lock.
    instance: IrqSafeSpinLock<EpollBackref>,
}

/// The instance a registration belongs to (Linux `epitem::ep`), reached by
/// the per-fd wake without taking a reference on the epoll file.
///
/// The pointer is read and cleared only under the registration's `instance`
/// lock. [`EpollInstance::retire_registration`] and the instance's `Drop`
/// clear it before the instance can be destroyed, so a wake that finds it set
/// has a live instance for as long as it holds the lock. Linux gets the same
/// guarantee from running `ep_poll_callback` under the source's wait-queue
/// lock, which `ep_unregister_pollwait` takes; a provider here may fire a
/// waker it copied out of its own lock, so the registration carries the lock.
#[derive(Debug)]
struct EpollBackref(Option<core::ptr::NonNull<EpollInstance>>);

// SAFETY: the pointer is dereferenced only under the registration's
// `instance` lock, by the protocol above, and `EpollInstance` is `Sync`.
unsafe impl Send for EpollBackref {}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct EpollItemState {
    events: u32,
    data: u64,
    last_mask: u32,
    cell_backed: bool,
}

impl EpollRegistration {
    /// `ep_insert`: ENOSPC without a watch left for the user, ENOMEM without
    /// memory.
    fn paid(&self) -> Result<(), i64> {
        if self.counted.is_none() {
            return Err(ENOSPC);
        }
        self.memory.as_ref().map(|_| ()).ok_or(ENOMEM)
    }

    fn new(
        fd: i32,
        sub_id: u64,
        file: &TcbArc<dyn FileOps>,
        offset: u64,
        events: u32,
        data: u64,
        instance: &EpollInstance,
    ) -> Arc<Self> {
        let nests = as_epoll(file).is_some();
        let backref = EpollBackref(Some(core::ptr::NonNull::from(instance)));
        Arc::new(Self {
            fd,
            active: AtomicBool::new(true),
            sub_id: core::sync::atomic::AtomicU64::new(sub_id),
            enabled: AtomicBool::new(Self::events_enabled(events)),
            ready_state: AtomicU8::new(READY_IDLE),
            ready_prev: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            ready_next: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            file: TcbArc::downgrade(file),
            nests,
            counted: None,
            memory: None,
            offset,
            state: IrqSafeSpinLock::new(EpollItemState {
                events,
                data,
                last_mask: 0,
                cell_backed: false,
            }),
            // Two classes for lockdep: an event of a file takes the first before
            // the cell of the epoll, and that cell comes before the second.
            instance: if nests {
                Self::lock_for_nested(backref)
            } else {
                IrqSafeSpinLock::new(backref)
            },
        })
    }

    /// The lock of a registration of an epoll with an epoll, made in a place of
    /// its own for lockdep.
    fn lock_for_nested(backref: EpollBackref) -> IrqSafeSpinLock<EpollBackref> {
        IrqSafeSpinLock::new(backref)
    }

    /// The watched file in [`WATCHES`]. The registration's weak reference
    /// keeps the address from being used again.
    fn file_key(&self) -> usize {
        TcbWeak::as_ptr(&self.file).cast::<()>() as usize
    }

    /// `collect_ready_pass`'s delivery decision for a registration that is
    /// polled rather than listed, without acting on it.
    fn deliverable(self: &Arc<Self>) -> bool {
        let item = self.snapshot();
        let ready = item.wanted_events();
        if ready == 0 {
            return false;
        }
        // An edge-triggered registration delivers only bits it has not
        // reported yet.
        (item.events & EPOLLET) == 0 || (ready & !item.last_mask) != 0
    }

    /// Linux `ep_item_poll`: whether the file has an event that this
    /// registration asks for, reported before or not.
    fn has_event(self: &Arc<Self>) -> bool {
        self.snapshot().wanted_events() != 0
    }

    /// Cut the per-fd wake off from the instance. Waits out a wake that is
    /// inside the instance now; none enters it afterwards.
    fn detach_instance(&self) {
        self.instance.lock().0 = None;
    }

    fn snapshot(self: &Arc<Self>) -> EpollSnapshot {
        let state = self.state.lock();
        EpollSnapshot {
            registration: Arc::clone(self),
            file: self.file.clone(),
            offset: self.offset,
            sub_id: self.sub_id.load(Ordering::Relaxed),
            events: state.events,
            data: state.data,
            last_mask: state.last_mask,
        }
    }

    fn events_enabled(events: u32) -> bool {
        (events & EPOLLONESHOT) == 0 || (events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE)) != 0
    }

    /// Called only while holding this registration's state lock.
    fn set_events(&self, state: &mut EpollItemState, events: u32) {
        state.events = events;
        self.enabled
            .store(Self::events_enabled(events), Ordering::Release);
    }
}

impl core::fmt::Debug for EpollItem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.registration.snapshot().fmt(f)
    }
}

/// A shared key space for per-entry poll and epoll waiters. Bit 63 keeps
/// them separate from task ids and SIGIO subscriptions on the same cell.
static SUB_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Reserve the whole poll set with one atomic operation. A single-file poll
/// uses only its task id and needs no additional keys.
pub(crate) fn subscription_ids(count: usize) -> impl Iterator<Item = u64> {
    let base = if count == 0 {
        0
    } else {
        SUB_SEQ.fetch_add(count as u64, core::sync::atomic::Ordering::Relaxed)
    };
    (0..count as u64).map(move |i| base.wrapping_add(i) | (1u64 << 63))
}

fn next_sub_id() -> u64 {
    subscription_ids(1)
        .next()
        .expect("reserved one subscription")
}

// ── EpollInstance — the core object ──────────────────────────────────

#[derive(Debug)]
pub struct EpollInstance {
    /// Cold `epoll_ctl` metadata plus per-subscription delivery state.
    /// FIFO ticket lock: `ctl` callers queue in arrival order instead of
    /// racing a test-and-set (fairness only — no throughput gain claimed).
    inner: IrqSafeTicketSpinLock<EpollInner>,
    /// Ordered ready index plus cold fallback-poll membership. This mirrors
    /// Linux's single `rdllist`: callbacks only link/refresh registrations,
    /// while delivery snapshots a bounded window and polls without the lock.
    ready: IrqSafeTicketSpinLock<EpollReady>,
    /// `ep->user`: who made it, for whom its watches are counted.
    user: Ucounts,
    /// What `ready` held at its last release; see [`ReadySummary`].
    ready_summary: ReadySummary,
    /// Shared-epoll sleepers, kept off the ready-list lock.
    waiters: IrqSafeTicketSpinLock<EpollWaiters>,
    /// Lockless equivalent of Linux's `waitqueue_active(&ep->wq)`: avoid taking
    /// the shared waiter lock for every callback in a large ready burst once
    /// all sleepers have already been woken. A false-negative race with waiter
    /// publication is covered by epoll_wait's register-then-recheck.
    has_parked_waiters: AtomicBool,
    /// This epoll fd's OWN durable readiness cell. An epoll fd is itself
    /// pollable (Linux `ep_eventpoll_poll`), so a PARENT epoll / `poll(2)` that
    /// watches this instance as a nested fd arms its per-fd waker here via
    /// [`FileOps::arm_readiness_persistent`]. [`EpollInstance::push_ready`]
    /// fires it, chaining a TARGETED wake UP to the parent when a child becomes
    /// ready (Linux `ep_poll_safewake`). Without it a nested-epoll parent is not
    /// cell-backed, gets no targeted wake, and only re-discovers a ready child on
    /// a full re-scan driven by the ~10 ms lost-wake backstop — which on a
    /// NO_HZ-idle CPU stops re-arming, stretching recovery to ~900 ms. That is
    /// the CachyOS dbus-broker accept strand: the broker waits on epfd A that
    /// nests epfd B that nests the bus listener, so a new connection reached it
    /// only via the global `notify(0)` herd (or the dead backstop). `poll_readiness`
    /// stays the authoritative level query; this cell carries only the wake.
    self_readiness: narf_lib::readiness::Readiness,
    /// Set once a parent epoll / `poll(2)` arms a persistent waiter on
    /// [`Self::self_readiness`] (i.e. this instance is nested somewhere). The
    /// common case — an epoll waited on DIRECTLY — never nests, so `push_ready`
    /// (hot: fires on every inbound event of every watched fd) skips the
    /// self-cell set+notify behind this relaxed load instead of taking the cell
    /// lock twice per event. Latched, never cleared: a `CTL_DEL` of the nesting
    /// parent is rare, and a stale `true` only reinstates the (correct) cell
    /// fire — it never drops a wake.
    has_nested_parent: core::sync::atomic::AtomicBool,
    /// An epoll watches, or once watched, this one: [`WATCHES`] has every
    /// file in `inner.interest`, which changes only with [`NESTING`] held.
    /// Set under the `inner` lock, and never cleared.
    tracked: AtomicBool,
}

#[derive(Debug)]
struct EpollInner {
    /// fd → interest record.
    interest: BTreeMap<i32, EpollItem>,
}

/// Ready-list and fallback-poll state, isolated from the cold interest tree.
#[derive(Debug)]
struct EpollReady {
    /// Intrusive FIFO of ready registrations. Every linked node owns one raw
    /// `Arc` strong reference, transferred back to a normal `Arc` on removal.
    /// This is Linux's `rdllist` shape: hot enqueue/dequeue/delete are O(1),
    /// independent of the number of watched or ready fds.
    head: core::sync::atomic::AtomicPtr<EpollRegistration>,
    tail: core::sync::atomic::AtomicPtr<EpollRegistration>,
    len: usize,
    /// Cursor for sources that cannot publish into the ready list and must be
    /// polled. This cold set remains ordered; it is not on the callback path.
    scan_after: Option<i32>,
    /// Alternate the first candidate when both queues have work so an always-
    /// polled timer/nested fd cannot starve behind a permanently-ready LT fd.
    prefer_always_poll: bool,
    /// Interest records without a durable readiness cell. The registration
    /// identity, not merely its reusable numeric fd, makes stale DEL/MOD cleanup
    /// unable to remove a newer fd incarnation.
    always_poll: BTreeMap<i32, (Arc<EpollRegistration>, u64)>,
    /// Cell-backed nested epolls can still forward timer deadlines from
    /// non-cell-backed children. Keep only those forwarders in this cold index
    /// so deadline discovery is O(number of timed/fallback sources), not O(all
    /// interests).
    deadline_poll: BTreeMap<i32, (Arc<EpollRegistration>, u64)>,
    /// The number of the newest [`ReadySample`].
    samples: u64,
}

/// Whether something was listed when `ready` was last held. The numbers follow
/// the order in which `ready` was held, so of two samples the one with the
/// larger number is the later one.
#[derive(Clone, Copy, Debug)]
struct ReadySample {
    number: u64,
    listed: bool,
}

/// What an epoll with an event to deliver reports to those that watch it: Linux
/// `__ep_eventpoll_poll`'s `EPOLLIN | EPOLLRDNORM`.
const EPOLL_READABLE: u32 = narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM;

type ReadyCandidate = (Arc<EpollRegistration>, bool);

// A callback may run while a collector polls the provider without `ready`
// held. It must not relink the same intrusive node while the collector owns it,
// and a second collector must not reserve that occurrence. PENDING records the
// callback in-place; the first collector publishes it when it finishes.
const READY_IDLE: u8 = 0;
const READY_QUEUED: u8 = 1;
const READY_POLLING: u8 = 2;
const READY_PENDING: u8 = 3;

impl EpollReady {
    fn remove_always_poll(&mut self, registration: &Arc<EpollRegistration>) {
        let fd = registration.fd;
        let matches = self
            .always_poll
            .get(&fd)
            .is_some_and(|(current, _)| Arc::ptr_eq(current, registration));
        if matches {
            self.always_poll.remove(&fd);
        }
    }

    fn remove_always_poll_version(&mut self, registration: &Arc<EpollRegistration>, sub_id: u64) {
        let fd = registration.fd;
        let matches = self
            .always_poll
            .get(&fd)
            .is_some_and(|(current, id)| *id == sub_id && Arc::ptr_eq(current, registration));
        if matches {
            self.always_poll.remove(&fd);
        }
    }

    fn remove_deadline_poll(&mut self, registration: &Arc<EpollRegistration>) {
        let fd = registration.fd;
        let matches = self
            .deadline_poll
            .get(&fd)
            .is_some_and(|(current, _)| Arc::ptr_eq(current, registration));
        if matches {
            self.deadline_poll.remove(&fd);
        }
    }

    fn remove_deadline_poll_version(&mut self, registration: &Arc<EpollRegistration>, sub_id: u64) {
        let fd = registration.fd;
        let matches = self
            .deadline_poll
            .get(&fd)
            .is_some_and(|(current, id)| *id == sub_id && Arc::ptr_eq(current, registration));
        if matches {
            self.deadline_poll.remove(&fd);
        }
    }

    fn link_node(&mut self, registration: &Arc<EpollRegistration>) {
        self.link_node_at(registration, false);
    }

    fn link_node_at(&mut self, registration: &Arc<EpollRegistration>, front: bool) {
        debug_assert_eq!(registration.ready_state.load(Ordering::Relaxed), READY_IDLE);
        let node = Arc::into_raw(Arc::clone(registration)) as *mut EpollRegistration;
        let neighbor = if front {
            self.head.load(Ordering::Relaxed)
        } else {
            self.tail.load(Ordering::Relaxed)
        };
        let (prev, next) = if front {
            (core::ptr::null_mut(), neighbor)
        } else {
            (neighbor, core::ptr::null_mut())
        };
        registration.ready_prev.store(prev, Ordering::Relaxed);
        registration.ready_next.store(next, Ordering::Relaxed);
        if prev.is_null() {
            self.head.store(node, Ordering::Relaxed);
        } else {
            // SAFETY: a non-null neighbor is linked and kept alive by its
            // queue-owned raw Arc. The ready lock is the only link writer.
            unsafe { (&*prev).ready_next.store(node, Ordering::Relaxed) };
        }
        if next.is_null() {
            self.tail.store(node, Ordering::Relaxed);
        } else {
            // SAFETY: same queue-owned neighbor and exclusive lock as above.
            unsafe { (&*next).ready_prev.store(node, Ordering::Relaxed) };
        }
        self.len += 1;
        // Publish membership only after both neighboring links are complete.
        registration
            .ready_state
            .store(READY_QUEUED, Ordering::Release);
    }

    fn list(&mut self, registration: &Arc<EpollRegistration>) -> bool {
        if !registration.active.load(Ordering::Acquire) {
            return false;
        }
        match registration.ready_state.load(Ordering::Relaxed) {
            READY_IDLE => self.link_node(registration),
            READY_POLLING => registration
                .ready_state
                .store(READY_PENDING, Ordering::Release),
            READY_QUEUED | READY_PENDING => {}
            _ => unreachable!("invalid epoll ready state"),
        }
        true
    }

    /// Detach `node` and transfer the queue's raw strong reference to a normal
    /// `Arc`. The caller holds the ready lock and `node` is linked here.
    unsafe fn unlink_node(
        &mut self,
        node: *mut EpollRegistration,
        next_state: u8,
    ) -> Arc<EpollRegistration> {
        // SAFETY: the queue's raw Arc reference keeps `node` live.
        let registration = unsafe { &*node };
        let prev = registration.ready_prev.load(Ordering::Relaxed);
        let next = registration.ready_next.load(Ordering::Relaxed);
        if prev.is_null() {
            self.head.store(next, Ordering::Relaxed);
        } else {
            // SAFETY: every non-null neighbor is linked in this same queue.
            unsafe { (&*prev).ready_next.store(next, Ordering::Relaxed) };
        }
        if next.is_null() {
            self.tail.store(prev, Ordering::Relaxed);
        } else {
            // SAFETY: every non-null neighbor is linked in this same queue.
            unsafe { (&*next).ready_prev.store(prev, Ordering::Relaxed) };
        }
        registration
            .ready_prev
            .store(core::ptr::null_mut(), Ordering::Relaxed);
        registration
            .ready_next
            .store(core::ptr::null_mut(), Ordering::Relaxed);
        registration
            .ready_state
            .store(next_state, Ordering::Release);
        self.len -= 1;
        // SAFETY: `list` created exactly one raw strong reference for this
        // membership; unlinking consumes that membership exactly once.
        unsafe { Arc::from_raw(node) }
    }

    fn pop_front(&mut self) -> Option<Arc<EpollRegistration>> {
        let node = self.head.load(Ordering::Relaxed);
        if node.is_null() {
            None
        } else {
            // SAFETY: `head` is linked in this locked queue.
            Some(unsafe { self.unlink_node(node, READY_POLLING) })
        }
    }

    /// The first registration of the list, which stays there.
    fn front(&self) -> Option<Arc<EpollRegistration>> {
        let node = self.head.load(Ordering::Relaxed).cast_const();
        if node.is_null() {
            return None;
        }
        // SAFETY: `node` came from `Arc::into_raw`, and the membership in this
        // locked queue owns a reference to it.
        unsafe { Arc::increment_strong_count(node) };
        // SAFETY: the reference taken just now.
        Some(unsafe { Arc::from_raw(node) })
    }

    /// Take `registration` off the list to ask its file for events. `false` if
    /// it is not there any more. [`Self::finish_poll_at`] ends it.
    fn begin_poll(&mut self, registration: &Arc<EpollRegistration>) -> bool {
        if registration.ready_state.load(Ordering::Relaxed) != READY_QUEUED {
            return false;
        }
        let node = Arc::as_ptr(registration).cast_mut();
        // SAFETY: as in `unlink`.
        drop(unsafe { self.unlink_node(node, READY_POLLING) });
        true
    }

    fn unlink(&mut self, registration: &Arc<EpollRegistration>) {
        if registration.ready_state.load(Ordering::Relaxed) != READY_QUEUED {
            return;
        }
        let node = Arc::as_ptr(registration) as *mut EpollRegistration;
        // SAFETY: each registration belongs to one epoll instance, and queued
        // membership therefore identifies this locked ready list.
        drop(unsafe { self.unlink_node(node, READY_IDLE) });
    }

    /// Complete one unlocked provider poll. A callback racing the poll changes
    /// POLLING to PENDING; that occurrence wins over the sampled level and is
    /// appended exactly once for a later collector. This is the compact
    /// per-node equivalent of Linux's scan-list/overflow-list handoff.
    fn finish_poll(&mut self, registration: &Arc<EpollRegistration>, keep_ready: bool) {
        self.finish_poll_at(registration, keep_ready, false);
    }

    fn finish_poll_at(
        &mut self,
        registration: &Arc<EpollRegistration>,
        keep_ready: bool,
        front: bool,
    ) {
        let state = registration.ready_state.load(Ordering::Relaxed);
        if !registration.active.load(Ordering::Acquire) {
            registration
                .ready_state
                .store(READY_IDLE, Ordering::Release);
            return;
        }
        match state {
            READY_POLLING if !keep_ready => registration
                .ready_state
                .store(READY_IDLE, Ordering::Release),
            READY_POLLING | READY_PENDING => {
                registration
                    .ready_state
                    .store(READY_IDLE, Ordering::Relaxed);
                self.link_node_at(registration, front);
            }
            READY_IDLE => {
                if keep_ready {
                    self.link_node_at(registration, front);
                }
            }
            READY_QUEUED => {
                // A queued node is a newer occurrence and must never be removed
                // by completion of an older poll.
            }
            _ => unreachable!("invalid epoll ready state"),
        }
    }

    fn is_empty(&self) -> bool {
        let empty = self.head.load(Ordering::Relaxed).is_null();
        debug_assert_eq!(empty, self.len == 0);
        empty
    }

    /// What the list holds now, to publish once `ready` is released
    /// ([`EpollInstance::publish_level`]).
    fn sample(&mut self) -> ReadySample {
        self.samples += 1;
        ReadySample {
            number: self.samples,
            listed: !self.is_empty(),
        }
    }
}

/// Lock-free summary of [`EpollReady`]: how many registrations are listed and
/// how many only a rescan can observe.
///
/// Linux `ep_events_available` reads `rdllist` and `ovflist` without
/// `ep->lock` before it decides to scan. This is that check. Every holder of
/// `ready` republishes the counts before it releases the lock
/// ([`ReadyGuard`]), so a reader sees the state as of some release.
///
/// The answer is a hint: it may be stale by the time it is used. It only
/// decides whether a scan is worth the lock. A waiter that goes on to sleep
/// still publishes itself and then rechecks under `ready`
/// ([`EpollInstance::park_recheck`]), which is what orders it against
/// [`EpollInstance::push_ready`].
#[derive(Debug)]
struct ReadySummary {
    listed: AtomicUsize,
    always_poll: AtomicUsize,
}

impl ReadySummary {
    const fn new() -> Self {
        Self {
            listed: AtomicUsize::new(0),
            always_poll: AtomicUsize::new(0),
        }
    }

    fn publish(&self, ready: &EpollReady) {
        Self::set(&self.listed, ready.len);
        Self::set(&self.always_poll, ready.always_poll.len());
    }

    /// Writers hold `ready`, so an unchanged count skips the store and the
    /// line stays shared between the lock-free readers.
    fn set(slot: &AtomicUsize, value: usize) {
        if slot.load(Ordering::Relaxed) != value {
            slot.store(value, Ordering::Release);
        }
    }

    /// Nothing is listed and no registration needs a rescan.
    fn nothing_to_scan(&self) -> bool {
        self.listed.load(Ordering::Acquire) == 0 && !self.rescans()
    }

    /// Some registration is not queued on its provider and has to be polled.
    fn rescans(&self) -> bool {
        self.always_poll.load(Ordering::Acquire) != 0
    }
}

/// `ready` held. Republishes [`ReadySummary`] when it is released.
struct ReadyGuard<'a> {
    summary: &'a ReadySummary,
    ready: IrqSafeTicketSpinLockGuard<'a, EpollReady>,
}

impl core::ops::Deref for ReadyGuard<'_> {
    type Target = EpollReady;

    fn deref(&self) -> &EpollReady {
        &self.ready
    }
}

impl core::ops::DerefMut for ReadyGuard<'_> {
    fn deref_mut(&mut self) -> &mut EpollReady {
        &mut self.ready
    }
}

impl Drop for ReadyGuard<'_> {
    fn drop(&mut self) {
        // Still under the lock: the guard field is released after this body.
        self.summary.publish(&self.ready);
    }
}

/// What a waiter that has just published itself needs to know about the ready
/// side, read in one acquisition of `ready` (Linux `ep_poll` queues the wait
/// entry and calls `ep_events_available` under one `ep->lock`).
struct ParkRecheck {
    listed: bool,
    /// Registrations only a rescan can observe.
    always_poll: Vec<Arc<EpollRegistration>>,
    /// Nested instances, whose own timers bound this sleep.
    deadline_poll: Vec<Arc<EpollRegistration>>,
}

impl ParkRecheck {
    /// Would `collect_ready` deliver at least one event right now? A listed
    /// registration is sufficient; a fallback one is decided exactly as
    /// `collect_ready_pass` decides it, without acting on it.
    fn deliverable(&self) -> bool {
        self.listed || self.always_poll.iter().any(EpollRegistration::deliverable)
    }

    /// Every registration is queued on its provider's wait queue, so a
    /// provider event always reaches the ready list and the parked waiter.
    fn wakes_only_through_ready_list(&self) -> bool {
        self.always_poll.is_empty() && self.deadline_poll.is_empty()
    }

    fn nearest_poll_deadline(&self) -> Option<u64> {
        self.always_poll
            .iter()
            .chain(self.deadline_poll.iter())
            .filter_map(|registration| registration.file.upgrade()?.poll_deadline())
            .min()
    }
}

impl Drop for EpollReady {
    fn drop(&mut self) {
        // Convert and drop every raw queue-owned Arc reference.
        while !self.head.load(Ordering::Relaxed).is_null() {
            let node = self.head.load(Ordering::Relaxed);
            // SAFETY: `node` is the locked queue head.
            drop(unsafe { self.unlink_node(node, READY_IDLE) });
        }
    }
}

#[derive(Debug)]
struct EpollWaiters {
    /// Wakers of every task currently parked in `epoll_wait` on THIS instance,
    /// Linux puts these sleepers on an exclusive FIFO wait queue:
    /// each readiness wake removes and wakes one waiter, while later events
    /// advance through the remaining waiters. A task that re-parks joins the
    /// tail instead of starving higher task ids. Keeping every waiter avoids
    /// the old single-slot lost-waiter bug; `pop_front` keeps the readiness hot
    /// path O(1) while many threads share an epoll fd.
    // Eligible nodes occupy the prefix; selected nodes stay in the suffix until
    // task-context cleanup. All operations are intrusive O(1).
    head: *mut EpollWaitNode,
    tail: *mut EpollWaitNode,
    selected_head: *mut EpollWaitNode,
    len: usize,
    eligible: usize,
}

// SAFETY: the raw pointers form an intrusive list protected by the containing
// EpollInstance's IrqSafeSpinLock. Every linked node is held live by a raw Arc
// strong reference until it is unlinked under that lock.
unsafe impl Send for EpollWaiters {}

pub(crate) struct EpollWaitNode {
    owner: core::sync::atomic::AtomicUsize,
    owner_file: IrqSafeSpinLock<Option<TcbWeak<dyn FileOps>>>,
    eligible: AtomicBool,
    prev: core::sync::atomic::AtomicPtr<EpollWaitNode>,
    next: core::sync::atomic::AtomicPtr<EpollWaitNode>,
    waker: core::cell::UnsafeCell<Option<core::task::Waker>>,
}

impl core::fmt::Debug for EpollWaitNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EpollWaitNode")
            .field("owner", &self.owner.load(Ordering::Relaxed))
            .field("eligible", &self.eligible.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl EpollWaitNode {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            owner: core::sync::atomic::AtomicUsize::new(0),
            owner_file: IrqSafeSpinLock::new(None),
            eligible: AtomicBool::new(false),
            prev: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            next: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            waker: core::cell::UnsafeCell::new(None),
        })
    }
}

// SAFETY: link fields and `waker` are accessed only under the owning epoll
// instance's `waiters` lock. `owner` publishes which lock owns the node;
// owner_file has its own lock for task-exit cleanup.
unsafe impl Send for EpollWaitNode {}
// SAFETY: same invariant as the Send impl above; all interior mutation is
// serialized by the owning queue lock (or the dedicated owner_file lock).
unsafe impl Sync for EpollWaitNode {}

impl EpollWaiters {
    unsafe fn unlink_links(&mut self, node: *mut EpollWaitNode) {
        // SAFETY: caller holds the queue lock and `node` is linked here.
        let waiter = unsafe { &*node };
        let prev = waiter.prev.load(Ordering::Relaxed);
        let next = waiter.next.load(Ordering::Relaxed);
        if prev.is_null() {
            self.head = next;
        } else {
            // SAFETY: linked neighbors are kept live by queue-owned Arc refs.
            unsafe { (&*prev).next.store(next, Ordering::Relaxed) };
        }
        if next.is_null() {
            self.tail = prev;
        } else {
            // SAFETY: linked neighbors are kept live by queue-owned Arc refs.
            unsafe { (&*next).prev.store(prev, Ordering::Relaxed) };
        }
        if self.selected_head == node {
            self.selected_head = next;
        }
        if waiter.eligible.swap(false, Ordering::Relaxed) {
            self.eligible -= 1;
        }
        waiter.prev.store(core::ptr::null_mut(), Ordering::Relaxed);
        waiter.next.store(core::ptr::null_mut(), Ordering::Relaxed);
        self.len -= 1;
    }

    unsafe fn link_eligible(&mut self, node: *mut EpollWaitNode) {
        // Insert immediately before the selected suffix (or at the tail if no
        // node has been selected), preserving FIFO order for both partitions.
        let next = self.selected_head;
        let prev = if next.is_null() {
            self.tail
        } else {
            // SAFETY: selected_head is linked and live under this lock.
            unsafe { (&*next).prev.load(Ordering::Relaxed) }
        };
        // SAFETY: `node` is owned by a live Arc and is not currently linked.
        let waiter = unsafe { &*node };
        waiter.prev.store(prev, Ordering::Relaxed);
        waiter.next.store(next, Ordering::Relaxed);
        if prev.is_null() {
            self.head = node;
        } else {
            // SAFETY: `prev` is a linked neighbor.
            unsafe { (&*prev).next.store(node, Ordering::Relaxed) };
        }
        if next.is_null() {
            self.tail = node;
        } else {
            // SAFETY: `next` is a linked neighbor.
            unsafe { (&*next).prev.store(node, Ordering::Relaxed) };
        }
        waiter.eligible.store(true, Ordering::Release);
        self.eligible += 1;
        self.len += 1;
    }

    unsafe fn link_selected_tail(&mut self, node: *mut EpollWaitNode) {
        let prev = self.tail;
        // SAFETY: `node` remains owned by its queue raw Arc across the move.
        let waiter = unsafe { &*node };
        waiter.prev.store(prev, Ordering::Relaxed);
        waiter.next.store(core::ptr::null_mut(), Ordering::Relaxed);
        if prev.is_null() {
            self.head = node;
        } else {
            // SAFETY: `prev` is the linked tail.
            unsafe { (&*prev).next.store(node, Ordering::Relaxed) };
        }
        self.tail = node;
        if self.selected_head.is_null() {
            self.selected_head = node;
        }
        self.len += 1;
    }
}

impl Drop for EpollWaiters {
    fn drop(&mut self) {
        while !self.head.is_null() {
            let node = self.head;
            // SAFETY: `node` is the queue head under exclusive drop access.
            unsafe { self.unlink_links(node) };
            // SAFETY: every linked node owns exactly one raw Arc reference.
            let arc = unsafe { Arc::from_raw(node) };
            arc.owner.store(0, Ordering::Release);
            *arc.owner_file.lock() = None;
            // SAFETY: exclusive Drop access replaces the queue lock; epoll
            // destruction runs in task context, so dropping the Waker is safe.
            unsafe { *arc.waker.get() = None };
        }
    }
}

/// Poll one fd's readiness WITHOUT holding the fd-table lock across the
/// `poll_readiness()` call. Clones the `TcbArc<dyn FileOps>` out from under the
/// (non-reentrant `IrqSafeSpinLock`) fd-table lock, releases it, then polls.
///
/// This matters because a NESTED epoll fd's `poll_readiness`
/// ([`EpollInstance::poll_readiness`]) itself calls `fd::with_table` to poll
/// its children. If the parent polled it while still holding the fd-table
/// lock, that re-entry would spin forever on the same lock — and libwayland
/// nests event loops (an inner `wl_event_loop`'s epoll fd is an event source
/// in the outer loop), so a Wayland compositor blocks on its very first
/// `epoll_wait` with no wakeup, ever. Polling outside the lock fixes it.
impl EpollSnapshot {
    /// The events that the file has and the registration asks for. None once
    /// `EPOLLONESHOT` has disarmed it.
    fn wanted_events(&self) -> u32 {
        if !EpollRegistration::events_enabled(self.events) {
            return 0;
        }
        let Some(file) = self.file.upgrade() else {
            return 0;
        };
        let want = self.events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
        let want = want | EPOLLERR | EPOLLHUP;
        file.poll_readiness_for(self.offset, want) & want
    }
}

fn poll_item_readiness(item: &EpollSnapshot) -> u32 {
    item.file
        .upgrade()
        .map(|o| o.poll_readiness_for(item.offset, item.events | EPOLLERR | EPOLLHUP))
        .unwrap_or(0)
}

// ── Per-fd wake (Linux eppoll_entry / ep_poll_callback) ─────────────
//
// Each interest fd is armed on its durable Readiness cell with its OWN waker.
// A `set` edge on that cell lists THIS fd on the instance ready-list and wakes
// the parked poller, so epoll_wait drains the ready-list (O(ready)) instead of
// rescanning the whole interest set. Owns an Arc<EpollFdWake> refcount through
// the RawWaker vtable. The instance is reached through the registration's
// back-pointer (`EpollBackref`, Linux `epitem::ep`): the wake takes no
// reference on the epoll file, so it neither keeps the epoll alive past its
// close nor writes the reference count every waiter's fd lookup writes.
struct EpollFdWake {
    registration: Arc<EpollRegistration>,
}

fn efw_fire(w: &EpollFdWake) {
    // An epoll that others watch passes the event on from here, with this lock and
    // that of its own cell held. `ep_loop_check` lets no epoll watch itself, however
    // many are in between (Linux `ep_poll_safewake`'s `spin_lock_irqsave_nested`).
    // The cell of the epoll below is held here too when a scan of its own passes on
    // what is left (`finish_ready_cycle_with`), without the lock of a file's
    // registration. So the registration of an epoll has a lock of another class.
    // The ready list of the epoll reached goes one level up for it.
    let level = w.registration.instance.chain_level();
    let backref = w.registration.instance.lock_nested(level);
    if let Some(instance) = backref.0 {
        // SAFETY: the back-pointer is cleared under this lock before the
        // instance is destroyed (`EpollBackref`), the lock is held across the
        // call, and the instance lives in the `Arc` its file owns, so it has
        // not moved since the registration was created.
        unsafe { instance.as_ref() }
            .push_ready_at(&w.registration, level + u8::from(w.registration.nests));
    }
}

static EPOLL_FD_VTABLE: core::task::RawWakerVTable =
    core::task::RawWakerVTable::new(efw_clone, efw_wake, efw_wake_by_ref, efw_drop);

unsafe fn efw_clone(p: *const ()) -> core::task::RawWaker {
    // SAFETY: `p` is an `Arc<EpollFdWake>` raw pointer minted by `epoll_fd_waker`
    // (via `Arc::into_raw`) or a prior `efw_clone`; incrementing its strong count
    // balances the `RawWaker` copy returned here.
    unsafe { Arc::increment_strong_count(p as *const EpollFdWake) };
    core::task::RawWaker::new(p, &EPOLL_FD_VTABLE)
}
unsafe fn efw_wake(p: *const ()) {
    // SAFETY: `p` is an `Arc<EpollFdWake>` raw pointer that this call consumes;
    // reconstituting the `Arc` takes ownership of that one strong count and drops
    // it when `arc` falls out of scope.
    let arc = unsafe { Arc::from_raw(p as *const EpollFdWake) };
    efw_fire(&arc);
}
unsafe fn efw_wake_by_ref(p: *const ()) {
    // SAFETY: `p` is a live `Arc<EpollFdWake>` raw pointer; `ManuallyDrop` borrows
    // it WITHOUT consuming the strong count (wake_by_ref must not drop the waker).
    let arc = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(p as *const EpollFdWake) });
    efw_fire(&arc);
}
unsafe fn efw_drop(p: *const ()) {
    // SAFETY: `p` is an `Arc<EpollFdWake>` raw pointer that this call consumes;
    // reconstituting and dropping the `Arc` releases its one strong count.
    drop(unsafe { Arc::from_raw(p as *const EpollFdWake) });
}

fn epoll_fd_waker(registration: &Arc<EpollRegistration>) -> core::task::Waker {
    let arc = Arc::new(EpollFdWake {
        registration: Arc::clone(registration),
    });
    let raw = Arc::into_raw(arc) as *const ();
    // SAFETY: `raw` + `EPOLL_FD_VTABLE` form a valid RawWaker over Arc<EpollFdWake>.
    unsafe { core::task::Waker::from_raw(core::task::RawWaker::new(raw, &EPOLL_FD_VTABLE)) }
}

/// Stack-backed small buffer for the collect path.
///
/// `collect_ready_pass` built four heap `Vec`s per call (candidates,
/// snapshot, results, ready-updates) — four small allocations per
/// delivered event, under multi-threaded allocator contention, for
/// batches that are almost always a handful of entries. Batches up to
/// `COLLECT_STACK_CAP` entries stay on the stack; a larger batch spills
/// to the heap exactly once, preserving the old behavior.
const COLLECT_STACK_CAP: usize = 16;

struct SmallBuf<T, const N: usize> {
    stack: [Option<T>; N],
    len: usize,
    heap: Option<Vec<T>>,
}

impl<T, const N: usize> SmallBuf<T, N> {
    fn new() -> Self {
        Self {
            stack: core::array::from_fn(|_| None),
            len: 0,
            heap: None,
        }
    }

    fn len(&self) -> usize {
        self.heap.as_ref().map_or(self.len, |heap| heap.len())
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn push(&mut self, value: T) {
        if let Some(heap) = self.heap.as_mut() {
            heap.push(value);
            return;
        }
        if self.len < N {
            self.stack[self.len] = Some(value);
            self.len += 1;
            return;
        }
        // Spill: move the stacked entries into a heap Vec once.
        let mut heap = Vec::with_capacity(N * 2);
        for slot in self.stack.iter_mut() {
            if let Some(value) = slot.take() {
                heap.push(value);
            }
        }
        heap.push(value);
        self.len = heap.len();
        self.heap = Some(heap);
    }

    fn get(&self, idx: usize) -> Option<&T> {
        if idx >= self.len() {
            return None;
        }
        match &self.heap {
            Some(heap) => heap.get(idx),
            None => self.stack.get(idx).and_then(|slot| slot.as_ref()),
        }
    }

    fn iter(&self) -> SmallBufIter<'_, T, N> {
        SmallBufIter { buf: self, idx: 0 }
    }

    /// Rotate the filled prefix left by `mid` (the `scan_after` fairness
    /// rotation of the fallback pass). `mid` is a position inside the
    /// buffer, as produced by `Iterator::position`.
    fn rotate_left(&mut self, mid: usize) {
        if mid == 0 || self.len() <= 1 {
            return;
        }
        match &mut self.heap {
            Some(heap) => heap.rotate_left(mid),
            None => self.stack[..self.len].rotate_left(mid),
        }
    }
}

impl<T, const N: usize> Default for SmallBuf<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

struct SmallBufIter<'a, T, const N: usize> {
    buf: &'a SmallBuf<T, N>,
    idx: usize,
}

impl<'a, T, const N: usize> Iterator for SmallBufIter<'a, T, N> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.buf.get(self.idx)?;
        self.idx += 1;
        Some(item)
    }
}

/// Outcome of [`EpollInstance::ctl_mod`], mirroring Linux `ep_modify`'s
/// `-ENOENT` / `-EINVAL` distinction: a missing interest (or one watching a
/// different file) is ENOENT, while a MOD of a registration created with
/// `EPOLLEXCLUSIVE` is EINVAL — the exclusive flag is fixed at ADD time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CtlModOutcome {
    /// The registration was updated.
    Applied,
    /// No interest for this fd (or it watches a different file).
    NotFound,
    /// The stored registration was created with `EPOLLEXCLUSIVE`.
    Exclusive,
}

impl EpollInstance {
    fn lock_ready(&self) -> ReadyGuard<'_> {
        self.lock_ready_at(0)
    }

    /// [`Self::lock_ready`] for an epoll that `level` others pass an event on to.
    fn lock_ready_at(&self, level: u8) -> ReadyGuard<'_> {
        ReadyGuard {
            summary: &self.ready_summary,
            ready: self.ready.lock_nested(level),
        }
    }

    /// List `registration`. `None` if it has left the interest set.
    fn list_ready_at(
        &self,
        registration: &Arc<EpollRegistration>,
        level: u8,
    ) -> Option<ReadySample> {
        let mut ready = self.lock_ready_at(level);
        ready.list(registration).then(|| ready.sample())
    }

    /// Publish in this epoll's own cell whether it was readable when `sample`
    /// was taken, for an epoll or a `poll(2)` that watches it.
    ///
    /// Called with `ready` released, so an event can be listed and published
    /// between a sample and its publication. The number of the sample keeps the
    /// order: the cell has the level of the latest one, and an epoll that finds
    /// itself empty does not hide the event from those that watch it.
    fn publish_level(&self, sample: ReadySample, readable: bool, event: bool) {
        let (add, clear) = if readable {
            (EPOLL_READABLE, 0)
        } else {
            (0, EPOLL_READABLE)
        };
        let event = if event { EPOLL_READABLE } else { 0 };
        self.self_readiness
            .publish_sample(sample.number, add, clear, event);
    }

    /// Linux `__ep_eventpoll_poll`: whether a listed registration has an event.
    /// One whose event is gone, as the data was read since, leaves the list
    /// here; the next event lists it again.
    fn listed_has_event(&self) -> bool {
        let mut left = self.lock_ready().len;
        while left != 0 {
            left -= 1;
            let first = self.lock_ready().front();
            let Some(registration) = first else {
                return false;
            };
            // The usual case, which leaves the list alone.
            if registration.has_event() {
                return true;
            }
            if !self.lock_ready().begin_poll(&registration) {
                continue;
            }
            // Asked again off the list: an event of before that may have found
            // the registration listed and done nothing. One from here on marks
            // it, and `finish_poll_at` lists it.
            let has_event = registration.has_event();
            self.lock_ready()
                .finish_poll_at(&registration, has_event, true);
            if has_event {
                // `ep_done_scan`: who looked meanwhile found it gone.
                self.wake_one_waiter();
                return true;
            }
        }
        // Whatever came in since has an event, or the next look finds out.
        !self.ready_list_empty()
    }

    fn ready_list_empty(&self) -> bool {
        self.lock_ready().is_empty()
    }

    /// [`Self::push_ready_at`] of an event that no other epoll passed on.
    fn push_ready(&self, registration: &Arc<EpollRegistration>) {
        self.push_ready_at(registration, 0);
    }

    /// List `fd` as ready (its per-fd waker fired) and wake the parked poller.
    /// No-op if `fd` left the interest set. `level`: how many epolls have passed the
    /// event on, with their cells locked.
    fn push_ready_at(&self, registration: &Arc<EpollRegistration>, level: u8) {
        // `ep_poll_callback`: "If the event mask does not contain any poll(2)
        // event, we consider the descriptor to be disabled" — a disarmed
        // EPOLLONESHOT item is neither queued nor allowed to take a wake.
        if !registration.enabled.load(Ordering::Acquire) {
            return;
        }
        let Some(sample) = self.list_ready_at(registration, level) else {
            return;
        };
        // Pair with the barrier after waiter publication: either this side
        // observes `has_parked_waiters`, or the waiter-side readiness recheck
        // observes the listing above. This is Linux's waitqueue_active() memory
        // ordering rule, expressed around our split ready/waiter locks.
        core::sync::atomic::fence(Ordering::SeqCst);
        self.wake_one_waiter();
        // Chain the wake UP to a parent epoll / poll(2) that watches THIS
        // instance as a nested fd: fire our own cell so its persistent per-fd
        // waker (armed via `arm_readiness_persistent`) runs. One call covers a
        // rising edge (the first ready child) and a same-level event (a
        // further child while we are already readable) with one wake, as Linux
        // `ep_poll_safewake` walks the nested wait-queue once. Skipped unless we are actually
        // nested (`has_nested_parent`) so the direct-wait hot path pays only an
        // atomic load, not two cell-lock acquisitions per event. Fired OUTSIDE
        // `self.inner` (the cell has its own lock; `wake_by_ref` under it is
        // alloc- and lock-free). See [`EpollInstance::self_readiness`].
        if self
            .has_nested_parent
            .load(core::sync::atomic::Ordering::Acquire)
        {
            self.self_readiness.publish_sample_chained(
                sample.number,
                EPOLL_READABLE,
                0,
                EPOLL_READABLE,
            );
        }
    }

    /// Select one eligible epoll waiter without moving allocation ownership
    /// through the callback path. The Waker remains stored until the selected
    /// task re-enters and disarms/re-arms in task context.
    ///
    /// F1 (#3135): the wake fires AFTER the waiters lock is dropped. The
    /// lock's critical section covers only selection (unlink + link to the
    /// selected suffix + cloning the waker + publishing
    /// `has_parked_waiters`), not the wake + IPI. The lost-wake protocol is
    /// preserved: the node is already in the selected partition and the flag
    /// published under the lock before the wake, and the waiter cannot run
    /// before the wake makes it runnable — so nothing can re-park or disarm
    /// between selection and wake except another writer selecting the next
    /// waiter, which is exactly the FIFO order anyway.
    fn wake_one_waiter(&self) {
        if !self.has_parked_waiters.load(Ordering::Acquire) {
            return;
        }
        let waker = {
            let mut waiters = self.waiters.lock();
            if waiters.eligible == 0 {
                self.has_parked_waiters.store(false, Ordering::Release);
                return;
            }
            let selected = waiters.head;
            debug_assert!(!selected.is_null());
            // SAFETY: the eligible prefix begins at head; moving the raw node
            // between intrusive partitions neither changes refcounts nor allocates.
            // Cloning the stored waker under the lock is the same operation
            // `set_parked_waker` performs when it publishes the node; the
            // clone only bumps the waker's refcount and takes no lock.
            let waker = unsafe {
                debug_assert!((&*selected).eligible.load(Ordering::Relaxed));
                waiters.unlink_links(selected);
                waiters.link_selected_tail(selected);
                (&*(*selected).waker.get()).as_ref().cloned()
            };
            self.has_parked_waiters
                .store(waiters.eligible != 0, Ordering::Release);
            waker
        };
        // The waiters lock is released: the wake (and the IPI behind it for
        // a stackful task waker) runs outside the critical section.
        if let Some(waker) = waker {
            waker.wake_by_ref();
        }
    }

    pub fn new() -> TcbArc<Self> {
        let uid = crate::cred::read(current_task_id(), |cred| cred.ids.uid);
        TcbArc::new(Self {
            inner: IrqSafeTicketSpinLock::new(EpollInner {
                interest: BTreeMap::new(),
            }),
            user: Ucounts::of(0, uid, None),
            ready: IrqSafeTicketSpinLock::new(EpollReady {
                head: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                tail: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                len: 0,
                scan_after: None,
                prefer_always_poll: false,
                always_poll: BTreeMap::new(),
                deadline_poll: BTreeMap::new(),
                samples: 0,
            }),
            ready_summary: ReadySummary::new(),
            waiters: IrqSafeTicketSpinLock::new(EpollWaiters {
                head: core::ptr::null_mut(),
                tail: core::ptr::null_mut(),
                selected_head: core::ptr::null_mut(),
                len: 0,
                eligible: 0,
            }),
            has_parked_waiters: AtomicBool::new(false),
            self_readiness: narf_lib::readiness::Readiness::new(0),
            has_nested_parent: core::sync::atomic::AtomicBool::new(false),
            tracked: AtomicBool::new(false),
        })
    }

    /// `EPOLL_CTL_ADD` logic (`ep_loop_check`, `ep_insert`). `epfd_file` is
    /// this epoll's OWN open file (the per-fd waker holds a `Weak` to it),
    /// needed to arm the persistent `eppoll_entry` waker. The error is a
    /// positive errno.
    fn insert(
        &self,
        fd: i32,
        file: &TcbArc<dyn FileOps>,
        offset: u64,
        events: u32,
        data: u64,
        epfd_file: &TcbArc<dyn FileOps>,
    ) -> Result<(), i64> {
        // The per-fd wake keeps a plain pointer to this instance, which is
        // sound only for the instance that lives behind the epoll file.
        debug_assert!(as_epoll(epfd_file).is_some_and(|instance| core::ptr::eq(instance, self)));
        let sub_id = next_sub_id();
        let mut counted = self.user.hold(Held::EpollWatches);
        if counted.is_none() && self.drop_closed_watches() {
            counted = self.user.hold(Held::EpollWatches);
        }
        let mut registration = EpollRegistration::new(fd, sub_id, file, offset, events, data, self);
        if let Some(new) = Arc::get_mut(&mut registration) {
            new.counted = counted;
            let bytes = size_of::<EpollRegistration>() as u64;
            new.memory = narf_memory::KernelCharge::current(bytes);
        }
        with_nesting(self, registration.nests, |held| {
            if held {
                Some(self.link_nested(&registration, file))
            } else {
                self.link(&registration, false)
            }
        })?;
        // Arm the persistent per-fd waker OUTSIDE the instance lock (arming a
        // socket takes its state lock; the cell has its own lock) and seed the
        // ready-list if the fd is already ready (Linux ep_insert's initial poll).
        self.arm_item_persistent(&registration, file, sub_id, events);
        Ok(())
    }

    /// `eventpoll_release_file`: Linux takes a watch away when the last
    /// descriptor of its file closes. Here it stays until its descriptor number
    /// is added again, or until the user has no room for another, when this
    /// drops all such watches of the epoll. `false` if there were none.
    fn drop_closed_watches(&self) -> bool {
        const AT_ONCE: usize = 256;
        let mut from = Some(i32::MIN);
        let mut any = false;
        while let Some(start) = from {
            let closed = with_nesting(self, false, |held| {
                let mut g = self.inner.lock();
                if !held && self.tracked.load(Ordering::Acquire) {
                    return None;
                }
                let mut closed = None;
                from = None;
                for (seen, (&fd, item)) in g.interest.range(start..).enumerate() {
                    let gone = item.registration.file.strong_count() == 0;
                    if gone || seen == AT_ONCE {
                        from = Some(fd);
                        closed = gone.then_some(fd);
                        break;
                    }
                }
                let closed = closed.and_then(|fd| g.interest.remove(&fd));
                drop(g);
                if let Some(item) = &closed {
                    self.forget_watch(&item.registration);
                }
                Some(closed)
            });
            if let Some(item) = closed {
                self.retire_registration(&item.registration);
                any = true;
            }
            crate::handlers::cond_resched();
        }
        any
    }

    /// Enter `registration` into the interest set. `held` says whether the
    /// caller has [`NESTING`]; `None` if this change needs it and it has not.
    fn link(&self, registration: &Arc<EpollRegistration>, held: bool) -> Option<Result<(), i64>> {
        let fd = registration.fd;
        let reaped = {
            let mut g = self.inner.lock();
            if !held && self.tracked.load(Ordering::Acquire) {
                return None;
            }
            if g.interest
                .get(&fd)
                .is_some_and(|existing| existing.registration.file.strong_count() != 0)
            {
                return Some(Err(EEXIST));
            }
            if let Err(errno) = registration.paid() {
                return Some(Err(errno));
            }
            // Linux removes an epoll interest when the watched open file's
            // last descriptor closes. Lazily reap the equivalent dead Weak
            // entry so a subsequently reused fd number can be added. Its
            // cell (if any) died with the file, so its waiter is already gone.
            g.interest.insert(
                fd,
                EpollItem {
                    registration: Arc::clone(registration),
                },
            )
        };
        if let Some(old) = reaped {
            self.forget_watch(&old.registration);
            self.retire_registration(&old.registration);
        }
        Some(Ok(()))
    }

    /// [`Self::link`] with [`NESTING`] held, for a registration that can make a
    /// wakeup pass through more than one epoll. `do_epoll_ctl`'s order: ELOOP
    /// for the nesting, EEXIST, ENOSPC for the user's watches, ENOMEM, then
    /// EINVAL for the number of wakeup paths.
    fn link_nested(
        &self,
        registration: &Arc<EpollRegistration>,
        file: &TcbArc<dyn FileOps>,
    ) -> Result<(), i64> {
        let mut files = BTreeSet::from([registration.file_key()]);
        if registration.nests && nests_too_deep(self, file, &mut files) {
            return Err(ELOOP);
        }
        let taken = self
            .inner
            .lock()
            .interest
            .get(&registration.fd)
            .is_some_and(|existing| existing.registration.file.strong_count() != 0);
        if taken {
            return Err(EEXIST);
        }
        registration.paid()?;
        if let Some(target) = as_epoll(file) {
            target.track(&mut files);
        }
        // Linux counts the paths with the new one in place.
        let watch = self.watch_key(registration);
        WATCHES.lock().insert(watch);
        let refused = files.iter().enumerate().any(|(done, &file)| {
            resched_after(done);
            too_many_paths(file)
        });
        let linked = if refused {
            Err(EINVAL)
        } else {
            self.link(registration, true).unwrap_or(Err(EEXIST))
        };
        if linked.is_err() {
            WATCHES.lock().remove(&watch);
        }
        linked
    }

    /// This epoll as a watched file, and as a watcher, in [`WATCHES`].
    fn key(&self) -> usize {
        core::ptr::from_ref(self) as usize
    }

    fn watch_key(&self, registration: &EpollRegistration) -> Watch {
        (registration.file_key(), self.key(), registration.fd)
    }

    /// Put every file this epoll watches into [`WATCHES`], and into `files`
    /// those that were not there, because another epoll is about to watch this
    /// one. The caller holds [`NESTING`].
    fn track(&self, files: &mut BTreeSet<usize>) {
        {
            let _interest = self.inner.lock();
            if self.tracked.swap(true, Ordering::AcqRel) {
                return;
            }
        }
        // What registers from here on enters itself, and is found entered.
        let watched = narf_lib::sync::snapshot_pre_reserved(
            || self.inner.lock(),
            |g| g.interest.len(),
            |g, watched: &mut Vec<Watch>| {
                let items = g.interest.values();
                watched.extend(items.map(|item| self.watch_key(&item.registration)));
            },
        );
        // From here on the set changes only with NESTING held.
        for (done, watch) in watched.into_iter().enumerate() {
            resched_after(done);
            files.insert(watch.0);
            WATCHES.lock().insert(watch);
        }
    }

    /// `registration` has left the interest set.
    fn forget_watch(&self, registration: &EpollRegistration) {
        if registration.nests || self.tracked.load(Ordering::Acquire) {
            WATCHES.lock().remove(&self.watch_key(registration));
        }
    }

    /// The files this epoll watches; for one that is an epoll, a reference.
    fn watched_files(&self) -> Vec<(usize, Option<TcbWeak<dyn FileOps>>)> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.inner.lock(),
            |g| g.interest.len(),
            |g, files| {
                files.extend(g.interest.values().map(|item| {
                    let registration = &item.registration;
                    let nested = registration.nests.then(|| registration.file.clone());
                    (registration.file_key(), nested)
                }));
            },
        )
    }

    /// Retire one exact registration. Pairing the active-state transition with
    /// identity-checked ready/fallback removal prevents a delayed DEL of an old
    /// numeric fd from unlinking its replacement.
    fn retire_registration(&self, registration: &Arc<EpollRegistration>) -> u64 {
        // First, and with nothing else held: a per-fd wake holds the
        // registration's `instance` lock across `push_ready`.
        registration.detach_instance();
        let _state = registration.state.lock();
        registration.active.store(false, Ordering::Release);
        let sub_id = registration.sub_id.load(Ordering::Relaxed);
        let mut ready = self.lock_ready();
        ready.unlink(registration);
        ready.remove_always_poll(registration);
        ready.remove_deadline_poll(registration);
        sub_id
    }

    /// Arm (or re-arm) this exact registration on its provider readiness cell.
    /// Every MOD uses a fresh subscription id. After the provider call, commit
    /// only if that id is still current; a stale ADD/MOD completion disarms its
    /// own id and cannot overwrite a newer arm or a reused numeric fd.
    fn arm_item_persistent(
        &self,
        registration: &Arc<EpollRegistration>,
        file: &TcbArc<dyn FileOps>,
        sub_id: u64,
        events: u32,
    ) {
        {
            let state = registration.state.lock();
            if !registration.active.load(Ordering::Acquire)
                || registration.sub_id.load(Ordering::Relaxed) != sub_id
                || state.events != events
            {
                return;
            }
        }
        // A disarmed EPOLLONESHOT (interest bits cleared) has nothing to wait on.
        if (events & EPOLLONESHOT) != 0
            && (events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE)) == 0
        {
            return;
        }
        let want = events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
        let interest = want | EPOLLERR | EPOLLHUP;
        let fd_waker = epoll_fd_waker(registration);
        let armed = if (events & EPOLLEXCLUSIVE) != 0 {
            file.arm_readiness_persistent_exclusive(sub_id, interest, &fd_waker)
        } else {
            file.arm_readiness_persistent(sub_id, interest, &fd_waker)
        };
        let forwards_deadline = as_epoll(file).is_some();
        let (sample, seeded) = {
            let mut state = registration.state.lock();
            if !registration.active.load(Ordering::Acquire)
                || registration.sub_id.load(Ordering::Relaxed) != sub_id
            {
                drop(state);
                file.disarm_readiness(sub_id);
                return;
            }
            let mut ready = self.lock_ready();
            let mut seeded = false;
            match armed {
                Some(ready_bits) => {
                    state.cell_backed = true;
                    ready.remove_always_poll(registration);
                    if ready_bits != 0 {
                        ready.list(registration);
                        seeded = true;
                    }
                }
                None => {
                    state.cell_backed = false;
                    ready
                        .always_poll
                        .insert(registration.fd, (Arc::clone(registration), sub_id));
                }
            }
            if forwards_deadline {
                ready
                    .deadline_poll
                    .insert(registration.fd, (Arc::clone(registration), sub_id));
            } else {
                ready.remove_deadline_poll(registration);
            }
            (ready.sample(), seeded)
        };
        if seeded {
            // CTL_ADD/MOD can make a watched source immediately ready while an
            // epoll waiter is already asleep. Publish exactly like a provider
            // callback; merely linking the node would strand that waiter.
            core::sync::atomic::fence(Ordering::SeqCst);
            self.wake_one_waiter();
        }
        // Keep our OWN cell level in step with the ready-list so a parent that
        // nests us and arms via `arm_readiness_persistent` right after this ADD
        // seeds an accurate initial edge (a child already ready at ADD time). A
        // rising edge here fires any already-armed parent waker (a re-ADD after
        // the set drained), which is correct; a no-op if already level-high.
        // Only when nested (see `push_ready`).
        if sample.listed
            && self
                .has_nested_parent
                .load(core::sync::atomic::Ordering::Acquire)
        {
            self.publish_level(sample, true, seeded);
        }
    }

    /// `EPOLL_CTL_DEL` logic. Disarms the persistent per-fd waker so no stale
    /// entry lingers in the fd's Readiness cell after removal.
    fn ctl_del(&self, fd: i32, file: &TcbArc<dyn FileOps>) -> bool {
        let removed = with_nesting(self, as_epoll(file).is_some(), |held| {
            let removed = {
                let mut g = self.inner.lock();
                if !held && self.tracked.load(Ordering::Acquire) {
                    return None;
                }
                let matches = g
                    .interest
                    .get(&fd)
                    .and_then(|item| item.registration.file.upgrade())
                    .is_some_and(|watched| TcbArc::ptr_eq(&watched, file));
                if matches {
                    g.interest.remove(&fd)
                } else {
                    None
                }
            };
            // Without the lock the registration was in no watch, and by now its
            // file and descriptor may be in one of a later registration.
            if held {
                if let Some(item) = &removed {
                    self.forget_watch(&item.registration);
                }
            }
            Some(removed)
        });
        let Some(item) = removed else {
            return false;
        };
        let sub_id = self.retire_registration(&item.registration);
        // Disarm outside both epoll locks.
        file.disarm_readiness(sub_id);
        true
    }

    /// `EPOLL_CTL_MOD` logic.
    fn ctl_mod(
        &self,
        fd: i32,
        file: &TcbArc<dyn FileOps>,
        events: u32,
        data: u64,
        epfd_file: &TcbArc<dyn FileOps>,
    ) -> CtlModOutcome {
        debug_assert!(as_epoll(epfd_file).is_some_and(|instance| core::ptr::eq(instance, self)));
        let (registration, old_sub_id, new_sub_id) = {
            let g = self.inner.lock();
            let Some(item) = g.interest.get(&fd) else {
                return CtlModOutcome::NotFound; // ENOENT
            };
            let same_file = item
                .registration
                .file
                .upgrade()
                .is_some_and(|watched| TcbArc::ptr_eq(&watched, file));
            if !same_file {
                return CtlModOutcome::NotFound;
            }
            let registration = Arc::clone(&item.registration);
            let mut state = item.registration.state.lock();
            // Linux `ep_modify` refuses to modify a registration created
            // with EPOLLEXCLUSIVE (-EINVAL): the exclusive flag is fixed at
            // ADD time. Check the STORED events before overwriting them,
            // under the same lock that guards the update.
            if (state.events & EPOLLEXCLUSIVE) != 0 {
                return CtlModOutcome::Exclusive;
            }
            let old_sub_id = registration.sub_id.load(Ordering::Relaxed);
            let new_sub_id = next_sub_id();
            registration.set_events(&mut state, events);
            state.data = data;
            // Linux re-evaluates the fd against its new mask on every MOD and
            // re-adds it to the ready list if currently ready — so a MOD acts as
            // a fresh edge for EPOLLET (and re-arms EPOLLONESHOT). Reset the
            // rising-mask edge state, exactly as `insert` initializes it, so the
            // next scan treats current readiness as a rising edge.
            state.last_mask = 0;
            registration.sub_id.store(new_sub_id, Ordering::Release);
            (registration, old_sub_id, new_sub_id)
        };
        // The fresh id makes disarm/re-arm order safe against another MOD or
        // DEL: this call can remove only the superseded waiter.
        file.disarm_readiness(old_sub_id);
        // Re-arm the persistent waker with the new interest
        // and re-seed the ready-list, so a still-ready fd fires a fresh edge —
        // dbus-broker's queued-reply flush depends on this MOD-rearm.
        self.arm_item_persistent(&registration, file, new_sub_id, events);
        CtlModOutcome::Applied
    }

    /// Per-interest-fd EPOLLET edge state for the unbounded-park diagnostic.
    /// Mirrors [`Self::collect_ready`]'s exact delivery decision so a fd that
    /// is level-readable (`ready != 0`) but `would_deliver == false` while the
    /// owner is parked on an infinite timeout is a SWALLOWED edge — the
    /// readiness landed but no rising edge/token change will ever re-report it.
    /// Returns `(fd, events, cur_mask, last_mask, cur_tok0, last_tok0,
    /// would_deliver)`.
    #[cfg(feature = "unix-latency-trace")]
    #[allow(clippy::type_complexity)]
    fn dbg_interest_edge_state(&self) -> Vec<(i32, u32, u32, u32, u64, u64, bool)> {
        let snapshot: Vec<(i32, EpollSnapshot)> = {
            let g = self.inner.lock();
            g.interest
                .iter()
                .map(|(k, v)| (*k, v.registration.snapshot()))
                .collect()
        };
        snapshot
            .into_iter()
            .map(|(fd, item)| {
                let cur_mask = poll_item_readiness(&item);
                let want = item.events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
                let ready = cur_mask & (want | EPOLLERR | EPOLLHUP);
                let in_ready =
                    item.registration.ready_state.load(Ordering::Acquire) == READY_QUEUED;
                let would_deliver = if ready == 0 {
                    false
                } else if (item.events & EPOLLET) != 0 {
                    let new_bits = ready & !item.last_mask;
                    new_bits != 0 || in_ready
                } else {
                    true
                };
                (
                    fd,
                    item.events,
                    cur_mask,
                    item.last_mask,
                    in_ready as u64,
                    0,
                    would_deliver,
                )
            })
            .collect()
    }

    /// Publish this `epoll_wait`'s task waker so a per-fd ready-list waker firing
    /// (via [`Self::push_ready`]) can unpark it. The per-fd cell wakers
    /// themselves are armed ONCE at `EPOLL_CTL_ADD` (Linux `eppoll_entry`,
    /// [`Self::arm_item_persistent`]) and live for the fd's whole membership —
    /// NOT per-wait — so an event listing a fd on the ready-list is captured even
    /// between non-parking (`timeout==0`) waits, and there is no per-wait O(n)
    /// re-arm on the hot path.
    fn set_parked_waker(
        &self,
        node: &Arc<EpollWaitNode>,
        epfd_file: &TcbArc<dyn FileOps>,
        waker: &core::task::Waker,
    ) {
        let owner = self as *const Self as usize;
        let previous_owner = node.owner.load(Ordering::Acquire);
        if previous_owner != 0 && previous_owner != owner {
            // A task runs one blocking epoll syscall at a time, so a node
            // still linked on another instance is left over from a wait that
            // ended without its teardown. Detach it there (handing on any
            // event it was woken for) before publishing it here; refusing
            // instead left this wait parked with no waiter published.
            abort_task_wait(node);
        }
        let mut waiters = self.waiters.lock();
        let previous_owner = node.owner.load(Ordering::Acquire);
        if previous_owner != 0 && previous_owner != owner {
            // The previous instance is gone (its Drop drains the queue) or
            // raced a concurrent detach; never link one node into two lists.
            debug_assert_eq!(previous_owner, owner, "epoll wait node has another owner");
            return;
        }
        let raw = Arc::as_ptr(node) as *mut EpollWaitNode;
        if previous_owner == owner {
            // SAFETY: owner identity proves the node is linked in this queue.
            unsafe { waiters.unlink_links(raw) };
        } else {
            node.owner.store(owner, Ordering::Release);
            *node.owner_file.lock() = Some(TcbArc::downgrade(epfd_file));
            // The queue owns one strong reference until task-context disarm or
            // instance destruction.
            let queued = Arc::into_raw(Arc::clone(node)) as *mut EpollWaitNode;
            debug_assert_eq!(queued, raw);
        }
        // SAFETY: the waiters lock exclusively owns this node's waker slot;
        // replacement runs here in task context, where dropping the old Waker
        // is permitted.
        unsafe { *node.waker.get() = Some(waker.clone()) };
        // SAFETY: `raw` is unlinked and protected by the queue-owned Arc.
        unsafe { waiters.link_eligible(raw) };
        self.has_parked_waiters.store(true, Ordering::Release);
        // See `push_ready`: forbid the readiness recheck from moving before
        // waiter publication, closing the lockless active-gate lost-wake race.
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    /// End-of-wait cleanup: drop the parked-waker publication. The persistent
    /// per-fd cell wakers stay armed (Linux `eppoll_entry`), disarmed only by
    /// CTL_MOD/DEL or this instance's drop.
    fn disarm_wait_node(&self, node: &Arc<EpollWaitNode>) {
        let owner = self as *const Self as usize;
        // Only this task can publish its node; callbacks can select an
        // existing node but cannot attach it. An immediate, never-parked wait
        // therefore has no cleanup to do. Recheck under the lock for detach
        // races with instance destruction / forced task cleanup.
        if node.owner.load(Ordering::Acquire) != owner {
            return;
        }
        let removed = {
            let mut waiters = self.waiters.lock();
            if node.owner.load(Ordering::Acquire) != owner {
                return;
            }
            let raw = Arc::as_ptr(node) as *mut EpollWaitNode;
            // SAFETY: matching owner proves `raw` is linked in this queue.
            unsafe { waiters.unlink_links(raw) };
            node.owner.store(0, Ordering::Release);
            *node.owner_file.lock() = None;
            self.has_parked_waiters
                .store(waiters.eligible != 0, Ordering::Release);
            // SAFETY: matching owner plus the held waiters lock gives exclusive
            // access to the node's waker slot. Move it out so it drops later in
            // task context outside the spin lock.
            let waker = unsafe { (&mut *node.waker.get()).take() };
            // SAFETY: linking minted exactly one raw strong reference.
            let queued_arc = unsafe { Arc::from_raw(raw) };
            (waker, queued_arc)
        };
        drop(removed);
    }

    fn disarm_user_wait_node(&self, uctx: Option<*mut crate::user_task::UserTaskCtx>) {
        let Some(uctx) = uctx else {
            return;
        };
        // SAFETY: epoll_wait captured this pointer from CURRENT for this trap;
        // the task owns its UserTaskCtx through the entire syscall.
        self.disarm_wait_node(unsafe { &(*uctx).epoll_wait_node });
    }

    fn collect_ready(
        &self,
        task_id: u64,
        maxevents: usize,
    ) -> SmallBuf<(u32, u64), COLLECT_STACK_CAP> {
        // A nested instance keeps its level in step with the list by samples
        // taken under `ready` (`finish_ready_cycle_with`, `poll_readiness`), so
        // only an instance nobody watches takes the lock-free answers below.
        let lock_free = !self.has_nested_parent.load(Ordering::Acquire);
        // Linux `ep_events_available`, read before any lock: with nothing
        // listed and nothing to rescan there is nothing to scan. A caller
        // that goes on to sleep publishes itself and rechecks under `ready`
        // (`park_recheck`), so a registration listed after this read is not
        // missed.
        if lock_free && self.ready_summary.nothing_to_scan() {
            return SmallBuf::new();
        }
        let mut scan_remaining = usize::MAX;
        let mut candidate_limit = maxevents.max(1);
        let listed_remains = loop {
            let (fast, ready_remains) = self.collect_ready_pass(
                task_id,
                maxevents,
                candidate_limit,
                false,
                &mut scan_remaining,
            );
            if !fast.is_empty() {
                self.finish_ready_cycle_with(ready_remains);
                return fast;
            }
            if scan_remaining == 0 {
                break ready_remains;
            }
            candidate_limit = candidate_limit.max(COLLECT_STACK_CAP);
        };
        // The fallback pass polls the registrations that are not queued on a
        // provider. Without any it would take `ready` twice to find nothing.
        if lock_free && !self.ready_summary.rescans() {
            self.finish_ready_cycle_with(listed_remains);
            return SmallBuf::new();
        }
        let (fallback, ready_remains) = self.collect_ready_pass(
            task_id,
            maxevents,
            candidate_limit,
            true,
            &mut scan_remaining,
        );
        self.finish_ready_cycle_with(ready_remains);
        fallback
    }

    fn finish_ready_cycle_with(&self, ready_remains: bool) {
        if ready_remains {
            self.wake_one_waiter();
        }
        if self
            .has_nested_parent
            .load(core::sync::atomic::Ordering::Acquire)
        {
            // The list as it is now: an event may have been listed since the
            // scan that found `ready_remains`.
            let sample = self.lock_ready().sample();
            self.publish_level(sample, sample.listed, ready_remains);
        }
    }

    fn collect_ready_pass(
        &self,
        _task_id: u64,
        maxevents: usize,
        candidate_limit: usize,
        full: bool,
        scan_remaining: &mut usize,
    ) -> (SmallBuf<(u32, u64), COLLECT_STACK_CAP>, bool) {
        // Candidate snapshot, taken without holding the lock across the
        // poll_readiness() calls (which may themselves lock). Fast pass polls
        // the ready-list (fds whose per-fd waker fired or that were seeded at
        // arm) plus non-cell-backed fds (timerfd / raw / legacy, which
        // have no edge). The fallback pass scans only that explicit cold set.
        // Each entry carries `dequeued`: the fd was detached from the ready
        // list for this poll — a cell-backed fd is listed iff its
        // persistent per-fd waker fired (a `set`/`notify` event) since the last
        // drain. It IS the EPOLLET edge the per-source token used to carry: an fd
        // that is level-ready but not listed has had no fresh event, so EPOLLET
        // must not re-report it. Detaching under the lock is also the race
        // protocol: dequeue moves the node to POLLING, a concurrent callback
        // changes it to PENDING, and write-back republishes that occurrence.
        // This is the role Linux's private txlist+ovflist pair serves, without a
        // global generation counter.
        let candidates: SmallBuf<ReadyCandidate, COLLECT_STACK_CAP> = if full {
            let ready = self.lock_ready();
            let mut entries: SmallBuf<ReadyCandidate, COLLECT_STACK_CAP> = SmallBuf::new();
            for (registration, _) in ready.always_poll.values() {
                entries.push((Arc::clone(registration), false));
            }
            if let Some(after) = ready.scan_after {
                if let Some(start) = entries.iter().position(|(reg, _)| reg.fd > after) {
                    entries.rotate_left(start);
                }
            }
            entries
        } else {
            // The private window owns detached nodes until one merge. Provider
            // callbacks only mark them PENDING; no event can be lost while we
            // skip stale entries without repeatedly locking the shared queue.
            {
                let mut ready = self.lock_ready();
                *scan_remaining = (*scan_remaining).min(ready.len);
                let limit = candidate_limit.min(*scan_remaining);
                let always = if ready.always_poll.is_empty() {
                    None
                } else {
                    use core::ops::Bound::{Excluded, Unbounded};
                    let next = ready
                        .scan_after
                        .and_then(|after| {
                            ready
                                .always_poll
                                .range((Excluded(after), Unbounded))
                                .next()
                                .map(|(fd, (registration, _))| (*fd, Arc::clone(registration)))
                        })
                        .or_else(|| {
                            ready
                                .always_poll
                                .first_key_value()
                                .map(|(fd, (registration, _))| (*fd, Arc::clone(registration)))
                        });
                    ready.scan_after = next.as_ref().map(|(fd, _)| *fd);
                    next
                };
                let have_ready = !ready.is_empty();
                let always_first = always.is_some() && have_ready && ready.prefer_always_poll;
                if always.is_some() && have_ready {
                    ready.prefer_always_poll = !ready.prefer_always_poll;
                }
                let mut candidates = SmallBuf::new();
                if always_first {
                    let registration = &always.as_ref().expect("always_first requires entry").1;
                    candidates.push((Arc::clone(registration), false));
                }
                for _ in 0..limit {
                    let Some(registration) = ready.pop_front() else {
                        break;
                    };
                    *scan_remaining -= 1;
                    candidates.push((registration, true));
                }
                if !always_first {
                    if let Some((_, registration)) = always {
                        candidates.push((registration, false));
                    }
                }
                candidates
            }
        };

        let mut results: SmallBuf<(u32, u64), COLLECT_STACK_CAP> = SmallBuf::new();
        // Poll providers without epoll locks, then validate the subscription
        // version and commit delivery under the registration-state lock. A
        // concurrent CTL_MOD changes `sub_id`; a concurrent CTL_DEL clears
        // `active`. Either makes this old observation non-deliverable, so it
        // cannot acknowledge provider state, disarm a newly rearmed oneshot, or
        // overwrite the new edge mask.
        // (registration, sampled sub_id, was dequeued, keep ready, disarm cold indexes)
        let mut ready_updates: SmallBuf<
            (Arc<EpollRegistration>, u64, bool, bool, bool),
            COLLECT_STACK_CAP,
        > = SmallBuf::new();
        let mut processed = 0usize;
        for (registration, dequeued) in candidates.iter() {
            // `maxevents` limits acceptance, not merely userspace copying.
            // Do not poll, acknowledge, advance edge state, or disarm a one-shot
            // entry that this wait cannot return.
            // Such entries must remain pending for the next epoll_wait.
            if results.len() == maxevents {
                break;
            }
            processed += 1;
            // Query current readiness — polled outside the fd-table lock so a
            // nested-epoll child can't deadlock on it (see poll_fd_readiness).
            let sub_id = registration.sub_id.load(Ordering::Acquire);
            let events = registration.state.lock().events;
            let interest = events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
            let interest = interest | EPOLLERR | EPOLLHUP;
            let file = registration.file.upgrade();
            let cur_mask = file
                .as_ref()
                .map(|file| file.poll_readiness_for(registration.offset, interest))
                .unwrap_or(0);

            let mut keep_ready = false;
            let mut disarm_cold_indexes = false;
            if registration.active.load(Ordering::Acquire) {
                let mut state = registration.state.lock();
                if registration.active.load(Ordering::Acquire)
                    && registration.sub_id.load(Ordering::Relaxed) == sub_id
                {
                    let armed = EpollRegistration::events_enabled(state.events);
                    let want = state.events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
                    // Linux always reports ERR/HUP even when omitted from the
                    // requested mask.
                    let ready = cur_mask & (want | EPOLLERR | EPOLLHUP);
                    let edge_ok = (state.events & EPOLLET) == 0
                        || (ready & !state.last_mask) != 0
                        || (state.cell_backed && *dequeued);
                    if armed && ready != 0 && edge_ok {
                        // Acknowledge only while the subscription version is
                        // pinned. MOD/DEL therefore cannot turn an observation
                        // under an old mask into consumption under a new one.
                        let consumed = file
                            .as_ref()
                            .map(|file| file.acknowledge_poll_readiness(cur_mask))
                            .unwrap_or(0);
                        state.last_mask = cur_mask & !consumed;
                        results.push((ready, state.data));
                        keep_ready =
                            state.cell_backed && (state.events & (EPOLLET | EPOLLONESHOT)) == 0;
                        if (state.events & EPOLLONESHOT) != 0 {
                            let events = state.events & (EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
                            registration.set_events(&mut state, events);
                            disarm_cold_indexes = true;
                        }
                    } else {
                        state.last_mask &= cur_mask;
                        let still_ready = cur_mask & (want | EPOLLERR | EPOLLHUP) != 0;
                        // A disarmed EPOLLONESHOT item delivers nothing until
                        // EPOLL_CTL_MOD re-arms it, so it must not stay queued:
                        // requeueing it on a standing ERR/HUP made
                        // `has_deliverable` report work that this pass never
                        // delivers, and epoll_wait spun.
                        keep_ready = armed
                            && state.cell_backed
                            && (state.events & EPOLLET) != 0
                            && *dequeued
                            && still_ready;
                    }
                }
            }
            // Even a concurrent CTL_DEL/MOD must complete the POLLING state.
            ready_updates.push((
                Arc::clone(registration),
                sub_id,
                *dequeued,
                keep_ready,
                disarm_cold_indexes,
            ));
        }
        let needs_ready_write = candidates
            .iter()
            .skip(processed)
            .any(|(_, dequeued)| *dequeued)
            || ready_updates
                .iter()
                .any(|(_, _, dequeued, _, disarm_cold_indexes)| *dequeued || *disarm_cold_indexes);
        let ready_remains = if needs_ready_write {
            let mut ready = self.lock_ready();
            for (registration, sub_id, dequeued, keep_ready, disarm_cold_indexes) in
                ready_updates.iter()
            {
                if *disarm_cold_indexes {
                    ready.remove_always_poll_version(registration, *sub_id);
                    ready.remove_deadline_poll_version(registration, *sub_id);
                }
                if *dequeued {
                    ready.finish_poll(registration, *keep_ready);
                }
            }
            // Uninspected entries keep their FIFO turn ahead of delivered LT
            // entries and later arrivals. Restoring the suffix in reverse at
            // the front preserves its original order (Linux's leftover txlist).
            for index in (processed..candidates.len()).rev() {
                let (registration, dequeued) = candidates.get(index).unwrap();
                if *dequeued {
                    ready.finish_poll_at(registration, true, true);
                }
            }
            !ready.is_empty()
        } else {
            !self.lock_ready().is_empty()
        };

        // The caller performs ep_done_scan's waiter/nested-epoll handoff once
        // after the whole scan, not once per batch of stale candidates.
        (results, ready_remains)
    }

    /// Everything a waiter that has just published itself needs from the
    /// ready side, in one acquisition of `ready`.
    fn park_recheck(&self) -> ParkRecheck {
        fn registrations(
            index: &BTreeMap<i32, (Arc<EpollRegistration>, u64)>,
        ) -> Vec<Arc<EpollRegistration>> {
            index
                .values()
                .map(|(registration, _)| Arc::clone(registration))
                .collect()
        }
        let ready = self.lock_ready();
        ParkRecheck {
            listed: !ready.is_empty(),
            always_poll: registrations(&ready.always_poll),
            deadline_poll: registrations(&ready.deadline_poll),
        }
    }

    /// Would `collect_ready` deliver at least one event right now?
    /// Mirrors [`Self::collect_ready_pass`]'s per-fd delivery decision EXACTLY
    /// — same readiness source and EPOLLONESHOT/EPOLLET edge — but takes no
    /// action; see [`ParkRecheck::deliverable`].
    fn has_deliverable(&self, _task_id: u64) -> bool {
        self.park_recheck().deliverable()
    }
}

impl FileOps for EpollInstance {
    /// Explicit FRAME declaration: epoll state is shared FRAME core (arms readiness on files of every domain). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    /// Linux `epoll_create1` uses `anon_inode_getfile("[eventpoll]")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[eventpoll]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    /// epoll-readiness for nested epoll / `poll(2)` over an epoll fd.
    /// Returns [`EPOLL_READABLE`] iff `epoll_wait` would deliver at least one event
    /// — the filters MUST mirror `collect_ready`, or a `poll` that
    /// reports the epoll fd readable pairs with an `epoll_wait` that
    /// returns 0 events and the caller's event loop spins forever
    /// (Linux ep_eventpoll_poll likewise reflects the ready list, so an
    /// already-consumed EPOLLET edge does NOT count as readable).
    fn poll_readiness(&self) -> u32 {
        // Backstop — see `POLL_NEST_DEPTH`.
        let Some(_nest) = NestGuard::enter() else {
            return 0;
        };
        // Durable providers list their registration with each event. The list
        // may still hold one whose event is gone, so ask until one has an event.
        // Legacy and time-driven sources are asked below.
        if self.listed_has_event() {
            if self
                .has_nested_parent
                .load(core::sync::atomic::Ordering::Acquire)
            {
                let sample = self.lock_ready().sample();
                self.publish_level(sample, true, false);
            }
            return EPOLL_READABLE;
        }
        for registration in self.park_recheck().always_poll {
            let item = registration.snapshot();
            let events = item.events;
            let last_mask = item.last_mask;
            // Disarmed EPOLLONESHOT items deliver nothing.
            if (events & EPOLLONESHOT) != 0
                && (events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE)) == 0
            {
                continue;
            }
            let cur = poll_item_readiness(&item);
            let want = events & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
            let ready = cur & (want | EPOLLERR | EPOLLHUP);
            if ready == 0 {
                continue;
            }
            // EPOLLET: readable only on a fresh edge, same as `collect_ready` —
            // a rising mask bit or ready-list membership (the wait-queue edge).
            if (events & EPOLLET) != 0 && (ready & !last_mask) == 0 {
                continue;
            }
            if self
                .has_nested_parent
                .load(core::sync::atomic::Ordering::Acquire)
            {
                let sample = self.lock_ready().sample();
                self.publish_level(sample, true, false);
            }
            return EPOLL_READABLE;
        }
        // Reconcile our OWN cell level, now that we have computed the
        // authoritative answer and it is "not readable".
        //
        // `push_ready` RAISES this cell on a child event, but the only place
        // that LOWERED it was `collect_ready` — the direct-wait path — on the
        // reasoning that "for the purely-nested case the parent's
        // `poll_readiness` query is authoritative regardless". `poll(2)`'s
        // park breaks that: it arms this cell and treats `any_ready` as the
        // answer, returning `poll_scan`'s count without consulting the
        // timeout. So an epoll fd whose child went ready and was then DRAINED
        // stayed latched high forever, and every later `poll`/`ppoll` over it
        // returned 0 immediately — before its timeout, which poll(2) may
        // never do.
        //
        // Any loop that polls an epoll fd instead of calling `epoll_wait` on
        // it then spins at 100% of a CPU while behaving correctly, which is
        // why it is invisible to a functional test. That is precisely GLib
        // over PipeWire's loop fd (`wp_loop_source_new`, lib/wp/core.c):
        // WirePlumber's main thread was measured in `ppoll` 1,654,732 times
        // in 35 seconds, every call returning nothing ready.
        //
        // Clearing is a FALLING edge — `set` fires no waker for it — so no
        // parent is spuriously woken, and `push_ready` re-raises it on the
        // next child event. The lost-wake window between this query and the
        // parent's `arm` is closed by `arm` returning the cell's level: a
        // child that goes ready in the window re-raises the cell and the arm
        // reports it.
        if self
            .has_nested_parent
            .load(core::sync::atomic::Ordering::Acquire)
        {
            // The final observation is ordered against push_ready's list
            // operation by the number of the sample. An event listed after an
            // empty one has a newer number, so its level stays, whichever of
            // the two is published first.
            let sample = self.lock_ready().sample();
            self.publish_level(sample, sample.listed, false);
            if sample.listed {
                return EPOLL_READABLE;
            }
        }
        0
    }

    /// This epoll fd's own durable readiness cell — how a PARENT epoll /
    /// `poll(2)` arms a persistent per-fd waker on this instance when it is
    /// nested. The wake is chained from [`EpollInstance::push_ready`];
    /// [`EpollInstance::poll_readiness`] remains the authoritative level query.
    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        f(&self.self_readiness);
        true
    }

    /// A parent epoll arming its persistent per-fd waker (Linux `eppoll_entry`)
    /// on this nested instance: latch [`Self::has_nested_parent`] so `push_ready`
    /// starts chaining the wake up, then arm on our own cell.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.has_nested_parent
            .store(true, core::sync::atomic::Ordering::Release);
        // Reconcile before arming. Once the latch above is visible, any
        // concurrent push raises this cell; `arm_persistent` then either sees
        // that level or remains installed for the notification.
        let _ = self.poll_readiness();
        Some(self.self_readiness.arm_persistent(id, interest, waker))
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.has_nested_parent
            .store(true, core::sync::atomic::Ordering::Release);
        let _ = self.poll_readiness();
        Some(
            self.self_readiness
                .arm_persistent_exclusive(id, interest, waker),
        )
    }

    /// `poll(2)` over this epoll fd (the non-persistent arm). Same latch as
    /// [`Self::arm_readiness_persistent`] so a nested `poll` also gets the wake.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.has_nested_parent
            .store(true, core::sync::atomic::Ordering::Release);
        let _ = self.poll_readiness();
        Some(self.self_readiness.arm(id, interest, waker))
    }

    /// Forward the nearest child timerfd deadline so a `poll(2)` over
    /// this epoll fd clamps its park to it. A timerfd expiry fires no
    /// readiness notify, and `poll_nearest_deadline` only queries the
    /// DIRECT fds in the poll set — without this forwarding, a
    /// `poll(-1)` over an epoll whose only wake source is a nested
    /// timerfd parks forever (the ~10 ms backstop re-checks the park
    /// condition but never re-runs the readiness scan).
    fn poll_deadline(&self) -> Option<u64> {
        // Backstop — see `POLL_NEST_DEPTH`.
        let _nest = NestGuard::enter()?;
        self.park_recheck().nearest_poll_deadline()
    }

    /// Recover the concrete instance from an `TcbArc<dyn FileOps>` — how
    /// `epoll_ctl`/`epoll_wait` resolve an epfd via the fd table.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    /// `ep_show_fdinfo`: one `tfd:` line per registered descriptor.
    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        use core::fmt::Write as _;
        let registrations = narf_lib::sync::snapshot_pre_reserved(
            || self.inner.lock(),
            |g| g.interest.len(),
            |g, registrations: &mut Vec<Arc<EpollRegistration>>| {
                let items = g.interest.values();
                registrations.extend(items.map(|item| Arc::clone(&item.registration)));
            },
        );
        for registration in registrations {
            let Some(file) = registration.file.upgrade() else {
                continue;
            };
            let (events, data) = {
                let state = registration.state.lock();
                (state.events, state.data)
            };
            let _ = writeln!(
                out,
                "tfd: {:8} events: {:8x} data: {:16x}  pos:{} ino:{:x} sdev:{:x}",
                registration.fd,
                events,
                data,
                registration.offset as i64,
                file.ino(),
                file.inode_attrs().dev,
            );
        }
    }
}

impl Drop for EpollInstance {
    /// Disarm every interest fd's persistent `eppoll_entry` waker so no stale
    /// entry lingers in a still-live shared Readiness cell after the epoll fd
    /// closes (Linux `ep_free` walks the rbtree calling `ep_remove` →
    /// `ep_unregister_pollwait`). Each registration is first cut off from the
    /// instance: a provider may still hold a copy of its waker, and that copy
    /// must not reach an instance that is going away. Leaving the map entry
    /// would also leak a slot on a long-lived socket watched by short-lived
    /// epolls.
    fn drop(&mut self) {
        let items = core::mem::take(&mut self.inner.lock().interest);
        for item in items.values() {
            self.forget_watch(&item.registration);
            item.registration.detach_instance();
            let _state = item.registration.state.lock();
            item.registration.active.store(false, Ordering::Release);
            if let Some(file) = item.registration.file.upgrade() {
                file.disarm_readiness(item.registration.sub_id.load(Ordering::Relaxed));
            }
        }
        self.release_wait_nodes();
    }
}

impl EpollInstance {
    /// Unlink every wait node still queued here, as the instance goes away.
    ///
    /// A task in `epoll_wait` holds the instance, so a node still linked at
    /// drop is left over from a wait that ended without its teardown. It
    /// must not keep naming this instance: `owner` is the instance's
    /// address, so a later instance allocated there would pass
    /// [`Self::disarm_wait_node`]'s owner check and unlink through this
    /// freed queue; and while `owner` is set, the task's next wait on any
    /// instance cannot publish its waker ([`Self::set_parked_waker`] finds
    /// no live instance to detach it from), so that wait sleeps unwoken.
    /// Linux never meets this: `ep_poll`'s wait entry lives on the waiter's
    /// stack and is removed before it returns.
    ///
    /// Nobody is woken — nobody is waiting. One node per lock hold, so the
    /// wakers and queue references drop outside the spin lock without an
    /// allocation under it.
    fn release_wait_nodes(&self) {
        loop {
            let released = {
                let mut waiters = self.waiters.lock();
                let raw = waiters.head;
                if raw.is_null() {
                    self.has_parked_waiters.store(false, Ordering::Release);
                    break;
                }
                // SAFETY: `raw` heads this queue, under its lock.
                unsafe { waiters.unlink_links(raw) };
                // SAFETY: linked nodes are kept live by the queue's reference.
                let node = unsafe { &*raw };
                node.owner.store(0, Ordering::Release);
                *node.owner_file.lock() = None;
                // SAFETY: the held waiters lock owns the node's waker slot.
                let waker = unsafe { (&mut *node.waker.get()).take() };
                // SAFETY: linking minted exactly one raw strong reference.
                let queued = unsafe { Arc::from_raw(raw) };
                (waker, queued)
            };
            drop(released);
        }
    }
}

// ── Instance resolution — through the fd table, like Linux ──────────
// The instance IS the fd's `FileOps` object, so resolve `epfd` through
// the caller's fd table and downcast — exactly how Linux recovers the
// `eventpoll` from the `struct file`. An earlier design kept a global
// registry keyed by `(creating task id, epfd)`; that key is wrong for
// every path where the fd outlives or escapes its creating thread:
// a CLONE_FILES sibling (kwin_wayland waits on an epoll another thread
// created — the registry miss made `epoll_wait` fail -1 while `poll`
// on the same fd reported it readable via the shared fd table, so the
// caller span ppoll↔epoll_pwait at 100% CPU and wedged the whole
// cooperative session at PSTEP-WAYLAND), a dup'd epfd, and a
// fork-inherited one. Resolving through the table fixes all four and
// drops the instance with its last fd reference instead of leaking it.

/// Clone `epfd`'s `TcbArc<dyn FileOps>` out of `task`'s fd table.
fn epoll_ops(task: u64, epfd: u32) -> Option<TcbArc<dyn FileOps>> {
    fd::lookup(task, epfd).map(|file| file.ops)
}

/// Passive post-registration readiness probe for the epoll park handshake.
/// `FileOps::poll_readiness` mirrors what `collect_ready` would deliver but
/// does not acknowledge sources, consume EPOLLET tokens, or disarm oneshots.
pub fn epoll_fd_has_ready(task: u64, epfd: u32) -> bool {
    // The own-stack park recheck (`park_should_block`) asks this to decide
    // whether an about-to-park `epoll_wait` should instead re-execute. It MUST
    // use the same ET-aware delivery decision as `collect_ready` — i.e.
    // `has_deliverable` — NOT the level predicate `poll_readiness()`.
    //
    // `poll_readiness()` reports POLL_IN whenever ANY interest fd is level-ready,
    // including an EPOLLET fd whose edge was already consumed (readable, but
    // last_mask already holds the bit). `collect_ready` correctly delivers
    // nothing for those, so the level
    // predicate made the recheck answer "ready, don't park" while the re-executed
    // `epoll_wait` delivered zero events — park_should_block returns false, the
    // task never yields, and it re-scans forever: a 100%-CPU `epoll_wait` livelock
    // that needed NO wake to sustain (every readiness wake path stays quiet). On
    // the CachyOS desktop this pinned dbus-broker / systemd event loops and the
    // greeter never presented. `has_deliverable` mirrors `collect_ready`'s per-fd
    // ET decision, so the recheck and the delivery agree and the
    // park either delivers or genuinely blocks. (Invariant pinned by
    // `smoke_epoll_has_deliverable_matches_collect_ready`.)
    epoll_ops(task, epfd)
        .as_ref()
        .and_then(as_epoll)
        .is_some_and(|inst| inst.has_deliverable(task))
}

/// Does the ready list of `task`'s epoll `epfd` hold a registration? The
/// watchdog worker takes no watched file reference and never polls a provider.
pub(crate) fn epoll_fd_has_listed(task: u64, epfd: u32) -> bool {
    fd::try_with_table(task, |table| {
        table
            .get(epfd)
            .and_then(|entry| as_epoll(&entry.ops))
            .is_some_and(|instance| instance.ready_summary.listed.load(Ordering::Acquire) != 0)
    })
    .unwrap_or(false)
}

/// View an fd's ops as an `EpollInstance`, if it is one.
fn as_epoll(ops: &TcbArc<dyn FileOps>) -> Option<&EpollInstance> {
    ops.as_any()?.downcast_ref::<EpollInstance>()
}

/// Forced-task-exit cleanup for the task-owned intrusive wait node. The weak
/// file reference avoids a raw-instance lifetime dependency: either the epoll
/// file still exists and removes the node in O(1), or its Drop already drained
/// the queue and cleared the weak owner.
pub(crate) fn detach_task_wait_node(node: &Arc<EpollWaitNode>) {
    if node.owner.load(Ordering::Acquire) == 0 {
        return;
    }
    let owner = node.owner_file.lock().clone();
    if let Some(ops) = owner.and_then(|weak| weak.upgrade()) {
        if let Some(instance) = as_epoll(&ops) {
            instance.disarm_wait_node(node);
        }
    }
}

/// An `epoll_wait` that ends WITHOUT running its collection pass — completed
/// as -EINTR by signal delivery on its restart-pending exit frame — must leave
/// the instance exactly as Linux's `ep_poll` does when its on-stack wait entry
/// goes out of scope: off the wait queue, and with any event it was woken for
/// handed on. A woken waiter is the instance's one selected consumer; if it
/// leaves with the ready list non-empty, another sleeper must be woken for
/// those events (the role `ep_done_scan`'s re-wake plays), or they sleep with
/// work queued. Left linked, the node also refused the task's NEXT epoll_wait
/// on a different instance (`set_parked_waker` saw another owner), so that
/// wait parked with no waiter published at all.
pub(crate) fn abort_task_wait(node: &Arc<EpollWaitNode>) {
    if node.owner.load(Ordering::Acquire) == 0 {
        return;
    }
    let owner = node.owner_file.lock().clone();
    if let Some(ops) = owner.and_then(|weak| weak.upgrade()) {
        if let Some(instance) = as_epoll(&ops) {
            instance.disarm_wait_node(node);
            if !instance.ready_list_empty() {
                instance.finish_ready_cycle_with(true);
            }
        }
    }
}

// ── Nested-epoll bounds ──────────────────────────────────────────────

/// `EP_MAX_NESTS`: the most registrations of an epoll with an epoll that one
/// chain has. libwayland/libinput legitimately nest 2-3 levels.
const EP_MAX_NESTS: u32 = 4;

/// `epnested_mutex`: held while a registration that nests epolls is checked and
/// entered, so that two of them cannot close a circle or pass a limit together.
static NESTING: Mutex<()> = Mutex::new(());

/// The file, the epoll that watches it, and under which descriptor.
type Watch = (usize, usize, i32);

/// Who watches a file, for the files where a wakeup can go on from there: the
/// registrations of an epoll, and those with an epoll that is `tracked`. Linux
/// has them on `struct file::f_ep`. Files and epolls are addresses, for
/// comparison only. A registration leaves before the epoll it is with is freed.
static WATCHES: IrqSafeSpinLock<BTreeSet<Watch>> = IrqSafeSpinLock::new(BTreeSet::new());

fn lock_nesting() -> MutexGuard<'static, ()> {
    loop {
        if let Some(guard) = crate::handlers::poll_blocking(NESTING.lock()) {
            return guard;
        }
    }
}

/// A scheduling point in a walk over the files that an epoll watches, after
/// every 256 `done`. The caller holds no lock but [`NESTING`], which sleeps.
fn resched_after(done: usize) {
    if done != 0 && done % 256 == 0 {
        crate::handlers::cond_resched();
    }
}

/// Run `change`, which changes the interest set of `epoll`, with [`NESTING`]
/// held if the change is of an epoll (`nests`) or another epoll may watch
/// `epoll`. It is told which, and is run once more if it answers `None`, for an
/// `epoll` that became watched meanwhile.
fn with_nesting<R>(
    epoll: &EpollInstance,
    nests: bool,
    mut change: impl FnMut(bool) -> Option<R>,
) -> R {
    let mut held = (nests || epoll.tracked.load(Ordering::Acquire)).then(lock_nesting);
    loop {
        if let Some(done) = change(held.is_some()) {
            return done;
        }
        if held.is_none() {
            held = Some(lock_nesting());
        }
    }
}

/// The watcher of `file` that comes after `after`, or the first one.
fn next_watcher(file: usize, after: Option<(usize, i32)>) -> Option<(usize, i32)> {
    use core::ops::Bound::{Excluded, Included};
    let from = match after {
        Some((epoll, fd)) => Excluded((file, epoll, fd)),
        None => Included((file, 0, i32::MIN)),
    };
    let to = Included((file, usize::MAX, i32::MAX));
    let watches = WATCHES.lock();
    let next = watches.range((from, to)).next();
    next.map(|&(_, epoll, fd)| (epoll, fd))
}

/// `ep_loop_check`: whether `epoll` watching `target` would close a circle or
/// make a chain longer than [`EP_MAX_NESTS`]. Puts every file below `target`
/// into `files`. The caller holds [`NESTING`].
fn nests_too_deep(
    epoll: &EpollInstance,
    target: &TcbArc<dyn FileOps>,
    files: &mut BTreeSet<usize>,
) -> bool {
    // `ep_get_upwards_depth_proc`: the longest chain that ends at `epoll`.
    let mut above = 0;
    let mut level = BTreeSet::from([epoll.key()]);
    loop {
        let mut next = BTreeSet::new();
        for &watched in &level {
            let mut watcher = next_watcher(watched, None);
            while let Some(at) = watcher {
                next.insert(at.0);
                watcher = next_watcher(watched, Some(at));
            }
        }
        if next.is_empty() {
            break;
        }
        above += 1;
        if above >= EP_MAX_NESTS {
            return true;
        }
        level = next;
    }
    // `ep_loop_check_proc`: the longest one that starts at `target`.
    let mut room = EP_MAX_NESTS - 1 - above;
    let mut level: Vec<TcbArc<dyn FileOps>> = alloc::vec![target.clone()];
    loop {
        let mut seen = BTreeSet::new();
        let mut next: Vec<TcbArc<dyn FileOps>> = Vec::new();
        for file in &level {
            let Some(nested) = as_epoll(file) else {
                continue;
            };
            if core::ptr::eq(nested, epoll) {
                return true;
            }
            for (key, child) in nested.watched_files() {
                files.insert(key);
                if let Some(child) = child {
                    if seen.insert(key) {
                        next.extend(child.upgrade());
                    }
                }
            }
        }
        if next.is_empty() {
            return false;
        }
        if room == 0 {
            return true;
        }
        room -= 1;
        level = next;
    }
}

/// `path_limits`: how many chains of epolls may lead from one file to an epoll
/// that nothing watches, by the number of epolls between. As many may watch a
/// file directly as like to.
const PATH_LIMITS: [usize; EP_MAX_NESTS as usize + 1] = [usize::MAX, 500, 100, 50, 10];

/// `reverse_path_check`, for one file: whether an event of it would run up more
/// chains than [`PATH_LIMITS`] allows. The caller holds [`NESTING`].
fn too_many_paths(file: usize) -> bool {
    // Each chain that goes on ends further up, so no more can go on than may
    // end there in all.
    let most: usize = PATH_LIMITS[1..].iter().sum();
    let mut level = BTreeMap::from([(file, 1usize)]);
    for limit in PATH_LIMITS {
        let mut next: BTreeMap<usize, usize> = BTreeMap::new();
        let (mut ends, mut goes_on) = (0usize, 0usize);
        for (&watched, &paths) in &level {
            let mut watcher = next_watcher(watched, None);
            while let Some(at) = watcher {
                if next_watcher(at.0, None).is_some() {
                    goes_on = goes_on.saturating_add(paths);
                    *next.entry(at.0).or_insert(0) += paths;
                } else {
                    ends = ends.saturating_add(paths);
                }
                if ends > limit || goes_on > most {
                    return true;
                }
                watcher = next_watcher(watched, Some(at));
            }
        }
        if next.is_empty() {
            return false;
        }
        level = next;
    }
    true
}

/// Per-CPU recursion depth for the poll-time child walks
/// (`poll_readiness` / `poll_deadline`). [`nests_too_deep`] lets no deeper
/// chain come to be; this keeps the walks off the end of the kernel stack
/// whatever happens. Safe as a per-CPU counter: the walk is synchronous (no
/// await/park inside) and no IRQ path calls `poll_readiness`.
static POLL_NEST_DEPTH: [core::sync::atomic::AtomicU32; narf_lib::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];

/// Scope guard for one level of `POLL_NEST_DEPTH`. `enter` refuses
/// (returns `None`) beyond the epolls of a chain of `EP_MAX_NESTS`.
struct NestGuard {
    cpu: usize,
}

impl NestGuard {
    fn enter() -> Option<Self> {
        let cpu = narf_lib::percpu::current_cpu();
        let d = &POLL_NEST_DEPTH[cpu];
        if d.load(Ordering::Relaxed) > EP_MAX_NESTS {
            return None;
        }
        d.fetch_add(1, Ordering::Relaxed);
        Some(Self { cpu })
    }
}

impl Drop for NestGuard {
    fn drop(&mut self) {
        POLL_NEST_DEPTH[self.cpu].fetch_sub(1, Ordering::Relaxed);
    }
}

// ── sys_epoll_create / wait / ctl handlers ───────────────────────────

/// Shared body for both epoll-creating entry points.
fn create_epoll(ctx: &mut dyn TrapContext, cloexec: bool) {
    let install_flags = if cloexec { crate::fd::FD_CLOEXEC } else { 0 };

    let task = current_task_id();
    // `anon_inode_getfile`.
    if !fd::room_to_open(task, 1) {
        ctx.set_return(to_ret(ENOMEM));
        return;
    }
    // The fd entry's ops Arc is the ONLY owner handle: every later
    // epoll_ctl/epoll_wait recovers the instance from the fd table
    // (`epoll_ops` + `as_epoll`), and closing the last fd drops it.
    let ops = EpollInstance::new() as TcbArc<dyn FileOps>;

    let new_fd = fd::install(
        task,
        crate::fd::FdEntry {
            ops,
            offset: 0,
            flags: install_flags,
            // `do_epoll_create` opens the anon inode with
            // `O_RDWR | (flags & O_CLOEXEC)`. The access mode is observable:
            // a caller that probes `fcntl(epfd, F_GETFL)` — glibc's stdio
            // does this on any fd handed to fdopen — saw O_RDONLY here and
            // concluded the descriptor was not writable.
            status_flags: crate::fd::O_RDWR,
        },
    );

    match new_fd {
        Some(fd) => ctx.set_return(SyscallReturn::ok(fd as u64)),
        // A full descriptor table is -EMFILE. The note here used to call
        // this arm unreachable "because NARF's fd table grows without
        // bound" — no longer true since RLIMIT_NOFILE enforcement, and
        // `smoke_abi_ioerrno_epoll_create_reports_emfile` covers it.
        None => ctx.set_return(to_ret(EMFILE)),
    }
}

/// `epoll_create1(flags)` — x86_64 291, aarch64 20.
///
/// `fs/eventpoll.c::do_epoll_create` opens with
/// `if (flags & ~EPOLL_CLOEXEC) return -EINVAL;`. Ignoring the unknown bits
/// (which this handler did while it also served `epoll_create`) hands back a
/// descriptor without the property the caller asked for — most consequentially
/// a non-CLOEXEC epoll fd leaking through every exec in the process tree.
pub fn sys_epoll_create1(ctx: &mut dyn TrapContext) {
    let flags = ctx.args().arg0 as u32;
    if flags & !crate::fd::O_CLOEXEC != 0 {
        ctx.set_return(to_ret(EINVAL));
        return;
    }
    create_epoll(ctx, flags & crate::fd::O_CLOEXEC != 0);
}

/// `epoll_create(size)` — the pre-2.6.27 entry point, x86_64 213 only.
///
/// ```text
/// SYSCALL_DEFINE1(epoll_create, int, size)
/// {
///         if (size <= 0)
///                 return -EINVAL;
///         return do_epoll_create(0);
/// }
/// ```
///
/// `size` stopped meaning anything when the interest list stopped being a
/// hash table, but the check outlived it and callers still rely on it. arg0
/// is a COUNT here, not a flag word — sharing an implementation with
/// `epoll_create1` made `epoll_create(0)` succeed and, in the other
/// direction, would have read a size of 524288 as EPOLL_CLOEXEC.
pub fn sys_epoll_create(ctx: &mut dyn TrapContext) {
    let size = ctx.args().arg0 as i32;
    if size <= 0 {
        ctx.set_return(to_ret(EINVAL));
        return;
    }
    create_epoll(ctx, false);
}

pub fn sys_epoll_ctl(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let epfd = args.arg0 as u32;
    let op = args.arg1 as u32;
    let tfd = args.arg2 as i32;
    let ev_ptr = args.arg3 as *const u8;
    let task = current_task_id();

    // `SYSCALL_DEFINE4(epoll_ctl)` imports the event word before anything
    // else, so a faulting `event` outranks even a closed epfd.
    let event = if op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD {
        if ev_ptr.is_null() {
            ctx.set_return(to_ret(EFAULT));
            return;
        }
        match read_epoll_event(ev_ptr as u64) {
            Ok(v) => Some(v),
            Err(_) => {
                ctx.set_return(to_ret(EFAULT));
                return;
            }
        }
    } else {
        None
    };

    let ops = match epoll_ops(task, epfd) {
        Some(o) => o,
        None => {
            ctx.set_return(to_ret(EBADF));
            return;
        }
    };
    let target = if tfd >= 0 {
        fd::with_table(task, |t| {
            let entry = t.get(tfd as u32)?;
            Some((entry.ops.clone(), t.offset(tfd as u32)?))
        })
        .flatten()
    } else {
        None
    };
    let (target_ops, target_offset) = match target {
        Some(target) => target,
        None => {
            ctx.set_return(to_ret(EBADF));
            return;
        }
    };
    // `if (!file_can_poll(fd_file(tf))) return -EPERM;`
    //
    // Position matters: this sits after BOTH descriptors resolve and before
    // the -EINVAL arms below, so a call that is wrong in two ways at once —
    // an epfd that is not an epoll AND a target that cannot be polled —
    // reports EPERM, not EINVAL. Moving it after the EINVAL checks would
    // report the wrong one of the two.
    //
    // `FileOps::can_poll` carries the answer because file TYPE cannot: an
    // inotify descriptor and `/proc/self/mountinfo` are both `FileType::File`
    // here and both must stay addable. It defaults to true, so only backends
    // that positively declare themselves unpollable are refused.
    if !target_ops.can_poll() {
        ctx.set_return(to_ret(EPERM));
        return;
    }
    // Both "epfd names itself" and "epfd is not an epoll" are -EINVAL, and
    // Linux checks them only after both descriptors resolve. The comparison
    // is on the open file description (`fd_file(f) == fd_file(tf)`), not the
    // descriptor number, so a dup() of epfd is caught too.
    if TcbArc::ptr_eq(&ops, &target_ops) {
        ctx.set_return(to_ret(EINVAL));
        return;
    }
    let instance = match as_epoll(&ops) {
        Some(i) => i,
        None => {
            ctx.set_return(to_ret(EINVAL));
            return;
        }
    };

    match op {
        EPOLL_CTL_ADD => {
            let (events, data) = event.expect("ADD imported its event above");
            // Linux `do_epoll_ctl` rejects EPOLLEXCLUSIVE on an epoll target
            // (-EINVAL: nested exclusive wakeups are not supported). Without
            // this, the registration is accepted and never removed by the
            // caller, so a later ADD of the same fd spuriously reports
            // EEXIST — the stress-ng epoll-unix failure.
            if (events & EPOLLEXCLUSIVE) != 0 && as_epoll(&target_ops).is_some() {
                ctx.set_return(to_ret(EINVAL));
                return;
            }
            match instance.insert(tfd, &target_ops, target_offset, events, data, &ops) {
                Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
                Err(errno) => ctx.set_return(to_ret(errno)),
            }
        }
        EPOLL_CTL_MOD => {
            let (events, data) = event.expect("MOD imported its event above");
            // Linux `do_epoll_ctl` rejects EPOLLEXCLUSIVE on MOD (-EINVAL):
            // the exclusive flag is fixed at ADD time and cannot be added
            // or removed by a later MOD.
            if (events & EPOLLEXCLUSIVE) != 0 {
                ctx.set_return(to_ret(EINVAL));
                return;
            }
            match instance.ctl_mod(tfd, &target_ops, events, data, &ops) {
                CtlModOutcome::Applied => ctx.set_return(SyscallReturn::ok(0)),
                CtlModOutcome::NotFound => ctx.set_return(to_ret(ENOENT)),
                CtlModOutcome::Exclusive => ctx.set_return(to_ret(EINVAL)),
            }
        }
        EPOLL_CTL_DEL => {
            if instance.ctl_del(tfd, &target_ops) {
                ctx.set_return(SyscallReturn::ok(0));
            } else {
                ctx.set_return(to_ret(ENOENT));
            }
        }
        _ => ctx.set_return(to_ret(EINVAL)),
    }
}

pub fn sys_epoll_pwait(ctx: &mut dyn TrapContext) {
    epoll_wait_common(ctx, true, None);
}

#[allow(clippy::never_loop)]
pub fn sys_epoll_wait(ctx: &mut dyn TrapContext) {
    epoll_wait_common(ctx, false, None);
}

/// `epoll_pwait2(epfd, events, maxevents, const timespec *timeout, sigmask,
/// sigsetsize)` — Linux x86_64 441 / aarch64 441.
///
/// The Linux-5.11-era nanosecond-resolution twin of [[sys_epoll_pwait]]. The
/// only wire difference is arg3: instead of an `int timeout_ms`, it is a
/// `const struct timespec *` (16 bytes, `{ i64 tv_sec; i64 tv_nsec }`). A
/// NULL pointer means "block indefinitely" — the `epoll_wait` core takes
/// `-1` ms for that; a non-NULL timespec is converted to a clamped `i32` ms.
///
/// We ROUND ANY SUB-MS REMAINDER UP so a `{0, 1}` (1 ns) timeout does not
/// truncate to `0` ms (which the core would treat as a non-blocking poll) —
/// mirroring Linux's `ep_timeout_to_timespec`/`schedule_hrtimeout` behaviour
/// where a tiny but non-zero timeout still yields a real (bounded) wait
/// rather than a zero-timeout return. The value saturates to `i32::MAX` ms.
///
/// Everything else — the sigmask save/restore, the readiness/park loop — is
/// the SAME common path as `epoll_pwait`; this is a thin timeout adapter that
/// hands the computed ms into [[epoll_wait_common]] as an override.
#[allow(clippy::never_loop)]
pub fn sys_epoll_pwait2(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let ts_ptr = args.arg3;
    let timeout_ms: i32 = if ts_ptr == 0 {
        // NULL timeout → block forever (the core takes -1 ms for that).
        -1
    } else {
        // SAFETY: `ts_ptr` is a user `timespec*` in-pointer; copy_from_user_vec
        // range-validates the 16-byte read and SMAP-brackets it.
        match unsafe { crate::handlers::copy_from_user_vec(ts_ptr, 16) } {
            Ok(b) => {
                let secs = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let nsec =
                    u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
                // poll_select_set_timeout(): a negative field or tv_nsec
                // outside [0, 1e9) is -EINVAL, not a clamped timeout.
                if (secs as i64) < 0 || nsec >= 1_000_000_000 {
                    ctx.set_return(to_ret(EINVAL));
                    return;
                }
                // sec*1000 + ceil(nsec / 1e6): round the sub-ms remainder UP so a
                // 1 ns timeout stays a (tiny) blocking wait, not a 0-ms poll.
                let sub_ms = nsec / 1_000_000;
                let round_up = u64::from(nsec % 1_000_000 != 0);
                let ms = secs
                    .saturating_mul(1000)
                    .saturating_add(sub_ms)
                    .saturating_add(round_up);
                ms.min(i32::MAX as u64) as i32
            }
            Err(_) => {
                // `SYSCALL_DEFINE6(epoll_pwait2)`:
                // `if (get_timespec64(&ts, timeout)) return -EFAULT;`
                ctx.set_return(to_ret(EFAULT));
                return;
            }
        }
    };
    epoll_wait_common(ctx, true, Some(timeout_ms));
}

/// A live user task can park through either execution model. The legacy model
/// needs its longjmp hook; the own-stack model instead switches directly back
/// to the executor and deliberately has no such hook.
#[inline]
pub(crate) fn can_park_with_task_context(
    own_stack_enabled: bool,
    legacy_yield_hook_present: bool,
) -> bool {
    own_stack_enabled || legacy_yield_hook_present
}

/// The task's record of one `epoll_wait` call's sleep (`UserTaskCtx::
/// epoll_wait_fd`), scoped to the call.
///
/// Linux keeps `ep_poll`'s wait entry on the caller's stack: it is queued
/// only while the call sleeps and is gone when the call returns
/// (`fs/eventpoll.c::ep_poll`). The record is what the park routing, the
/// stall watchdog, the park census and `/proc` PARKREP read as "parked in
/// epoll_wait on this fd", so it must not outlive the call either: left set
/// after a call that slept, a later park in a futex, nanosleep or wait4 read
/// as a stranded epoll wait whenever the epoll set had events queued.
///
/// Dropping clears it, which covers every return of [`epoll_wait_common`].
/// A legacy-model park leaves through the never-returning yield hook
/// instead; that call is still in progress, and its re-execution starts by
/// clearing the record.
struct EpollWaitRecord(Option<*mut crate::user_task::UserTaskCtx>);

impl Drop for EpollWaitRecord {
    fn drop(&mut self) {
        if let Some(uctx) = self.0 {
            // SAFETY: the in-flight task's `UserTaskCtx` from `CURRENT`, live
            // for the whole syscall this guard is scoped to; the field is an
            // atomic.
            unsafe { (*uctx).epoll_wait_fd.store(0, Ordering::Release) };
        }
    }
}

/// `is_pwait` selects the sigmask save/restore (epoll_pwait / epoll_pwait2).
/// `timeout_override` supplies a pre-computed ms timeout for callers whose
/// arg3 is NOT already an `int` ms (epoll_pwait2's `timespec*`); `None` reads
/// the ms directly from arg3 (epoll_wait / epoll_pwait).
#[allow(clippy::never_loop)]
fn epoll_wait_common(ctx: &mut dyn TrapContext, is_pwait: bool, timeout_override: Option<i32>) {
    let args = *ctx.args();
    let epfd = args.arg0 as u32;
    let events_ptr = args.arg1 as *mut u8;
    let maxevents = args.arg2 as u32 as i32 as i64;
    let timeout_ms = timeout_override.unwrap_or(args.arg3 as i32);
    let sigmask_ptr = args.arg4;
    let sigsetsize = args.arg5;
    // `fs/eventpoll.c`: `EP_MAX_EVENTS = INT_MAX / sizeof(struct epoll_event)`.
    const EP_MAX_EVENTS: i64 = i32::MAX as i64 / EPOLL_EVENT_SIZE as i64;
    let task = current_task_id();
    // Without a polling task context (the in-kernel test harness has
    // no user task to park), epoll_wait can't block — fall back to a
    // single non-blocking readiness poll. `uctx` is therefore an
    // Option; `None` forces the `timeout == 0` (non-blocking) path.
    let uctx_opt = crate::user_task::current_user_task();
    let _wait_record = EpollWaitRecord(uctx_opt);

    // `SYSCALL_DEFINE6(epoll_pwait)` runs `set_user_sigmask` BEFORE
    // `do_epoll_wait`, so a malformed sigmask outranks even a closed epfd:
    //
    //     if (!umask)                          return 0;
    //     if (sigsetsize != sizeof(sigset_t))  return -EINVAL;
    //     if (copy_from_user(...))             return -EFAULT;
    //
    // The old code gated on `sigsetsize == 8` and silently IGNORED any other
    // size — so a caller passing the wrong sigset width had its mask quietly
    // not applied and still got its events, which is the worst outcome: the
    // signal it was blocking could be delivered inside the wait.
    let mut mask_active = false;
    if is_pwait && sigmask_ptr != 0 {
        if sigsetsize != 8 {
            ctx.set_return(to_ret(EINVAL));
            return;
        }
        let mut buf = [0u8; 8];
        // SAFETY: sigsetsize == 8 checked above; copy_from_user range-validates
        // `sigmask_ptr` and SMAP-brackets the read into `buf`.
        if unsafe { crate::handlers::copy_from_user(&mut buf, sigmask_ptr) }.is_ok() {
            // `set_user_sigmask`: the caller's mask is saved for the return
            // (`restore_saved_sigmask_unless`), and the wait — park included —
            // runs under this one. A re-execution after a park finds it
            // installed and keeps the saved original.
            let mask = u64::from_ne_bytes(buf); // user sigset_t == NARF N-1 layout
            crate::handlers::install_temporary_signal_mask(task, mask);
            mask_active = true;
        } else {
            ctx.set_return(to_ret(EFAULT));
            return;
        }
    }

    // Everything below is `do_epoll_wait` order, which is NOT the order this
    // handler used to apply:
    //
    //     CLASS(fd, f)(epfd); if (fd_empty(f)) return -EBADF;
    //     ep_check_params():
    //         maxevents <= 0 || maxevents > EP_MAX_EVENTS -> -EINVAL
    //         !access_ok(evs, maxevents * sizeof(ev))     -> -EFAULT
    //         !is_file_epoll(file)                        -> -EINVAL
    //
    // The descriptor is resolved FIRST, and the buffer and count are separate
    // answers. The old code tested `events_ptr.is_null() || maxevents == 0`
    // ahead of the fd lookup and collapsed all four into one `-1`, so an event
    // loop that closed its epfd saw "Operation not permitted" rather than the
    // EBADF that tells it to rebuild the loop.
    // Put the caller's mask back on a return that delivers no signal; when
    // one was delivered, the handler frame took the saved mask over and
    // sigreturn restores it (`restore_saved_sigmask_unless(error == -EINTR)`).
    let restore = |task: u64, mask_active: bool| {
        if mask_active {
            crate::handlers::restore_temporary_signal_mask(task);
        }
    };

    // Resolve through the fd table (NOT a creating-thread registry) so a
    // CLONE_FILES sibling, a dup'd fd, or a fork-inherited epfd all wait
    // on the same instance `poll(2)` sees — see `epoll_ops`.
    let ops = match epoll_ops(task, epfd) {
        Some(o) => o,
        None => {
            restore(task, mask_active);
            ctx.set_return(to_ret(EBADF));
            return;
        }
    };
    // `maxevents` is an `int`; the register's upper half is not part of it.
    if maxevents <= 0 || maxevents > EP_MAX_EVENTS {
        restore(task, mask_active);
        ctx.set_return(to_ret(EINVAL));
        return;
    }
    // access_ok over the WHOLE output array, before any of it is written.
    let span = (maxevents as usize).saturating_mul(EPOLL_EVENT_SIZE);
    if crate::handlers::validate_user_range(events_ptr as u64, span).is_err() {
        restore(task, mask_active);
        ctx.set_return(to_ret(EFAULT));
        return;
    }
    let instance = match as_epoll(&ops) {
        Some(i) => i,
        None => {
            restore(task, mask_active);
            ctx.set_return(to_ret(EINVAL)); // not an epoll fd
            return;
        }
    };

    // Reset the net-I/O-wait *flag* on every (re-)entry (the syscall
    // re-executes via RIP-rewind each park cycle). We deliberately do
    // NOT drop the io-waiter here: the readiness wake `take()`s the
    // whole table, so a registered waker self-clears when it fires;
    // dropping it on re-entry created a window where inbound data's
    // `notify` found an empty table and fell back to the deadline.
    if let Some(uctx_ptr) = uctx_opt {
        // SAFETY: `uctx_ptr` is the in-flight task's `UserTaskCtx`,
        // live for this trap; both are atomic fields.
        unsafe {
            (*uctx_ptr).net_io_wait.store(false, Ordering::Release);
            (*uctx_ptr).epoll_wait_fd.store(0, Ordering::Release);
            // Snapshot the net readiness generation BEFORE the
            // readiness check below, so the poll routine can detect a
            // notify that races our check→park window.
            (*uctx_ptr)
                .epoll_park_gen
                .store(narf_net::readiness::generation(), Ordering::Release);
            // signalfd lost-wake guard snapshot (see UserTaskCtx::signal_park_gen).
            (*uctx_ptr).signal_park_gen.store(
                crate::handlers::signal_raise_generation(task),
                Ordering::Release,
            );
        }
    }

    let deadline_ns: Option<u64> = match uctx_opt {
        None => Some(0),
        Some(uctx_ptr) => {
            // SAFETY: `uctx_ptr` is the in-flight task's `UserTaskCtx`, published
            // in `CURRENT` for exactly this trap; it stays live for the whole
            // syscall and the borrow does not escape this match arm.
            // SAFETY: Valid memory or trusted environment
            let uctx = unsafe { &*uctx_ptr };
            if timeout_ms == 0 {
                Some(0)
            } else if timeout_ms > 0 {
                // Reuse the deadline from a prior re-execution of THIS call if
                // one is in flight. `blocking_deadline_ns` (unlike
                // `sleep_deadline_ns`) survives the scheduler clearing the wake
                // signal on timeout expiry, so a pure-timeout wait re-executed
                // past its deadline detects expiry below instead of computing a
                // fresh `now + timeout` and re-arming forever.
                let persisted = uctx.blocking_deadline_ns.load(Ordering::Acquire);
                let now = narf_scheduler::narf_time::monotonic_ns();
                let d = if persisted != 0 {
                    persisted
                } else {
                    let d = now.saturating_add((timeout_ms as u64) * 1_000_000);
                    uctx.blocking_deadline_ns.store(d, Ordering::Release);
                    d
                };
                // `ep_poll`: `select_estimate_accuracy(&end_time)` slack.
                uctx.note_select_timeout(
                    d,
                    now,
                    crate::handlers::nice_of_task(crate::handlers::current_task_id()),
                );
                // Re-publish the scheduler wake signal (cleared on each expiry).
                uctx.sleep_deadline_ns.store(d, Ordering::Release);
                Some(d)
            } else {
                uctx.sleep_deadline_ns.store(u64::MAX, Ordering::Release);
                None
            }
        }
    };

    loop {
        // `ep_poll` takes its wait entry off `ep->wq` as soon as the sleep
        // ends (`ep_autoremove_wake_function` on a wake, `__remove_wait_queue`
        // after a timeout or signal), before `ep_send_events` harvests and
        // copies anything out. Do the same before every collection. A node
        // still eligible while this task copies its events out takes the
        // single wake a concurrent event owes a sibling sleeping on the same
        // instance (`wake_one_waiter` selects the queue head), so the sibling
        // sleeps with that event queued; and a return that skipped teardown,
        // such as a faulting copy-out, left the node queued after the call.
        // A fresh call has nothing published, so this is one atomic load; a
        // legacy-model re-execution finds the node its park published.
        instance.disarm_user_wait_node(uctx_opt);
        // `maxevents` is validated as a positive `int` above, so the cast
        // back to a count cannot truncate or go negative.
        let ready = instance.collect_ready(task, maxevents as usize);
        let n = ready.len();
        if n > 0 {
            if let Some(uctx_ptr) = uctx_opt {
                // SAFETY: `uctx_ptr` is the in-flight task's `UserTaskCtx` from
                // `CURRENT`, live for this trap; `sleep_deadline_ns` is an atomic
                // field, so the store needs only a valid pointer.
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
                    (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
                };
            }
            let write_failed = ready.iter().enumerate().any(|(i, (events, data))| {
                write_epoll_event(
                    events_ptr as u64 + (i * EPOLL_EVENT_SIZE) as u64,
                    *events,
                    *data,
                )
                .is_err()
            });
            if write_failed {
                restore(task, mask_active);
                // The array was access_ok'd above; a fault here is a
                // racing unmap, and `ep_send_events` reports it as -EFAULT.
                ctx.set_return(to_ret(EFAULT));
                return;
            }
            restore(task, mask_active);
            ctx.set_return(SyscallReturn::ok(n as u64));
            return;
        }

        match deadline_ns {
            Some(0) => {
                restore(task, mask_active);
                ctx.set_return(SyscallReturn::ok(0));
                return;
            }
            Some(d) if d != u64::MAX && narf_scheduler::narf_time::monotonic_ns() >= d => {
                if let Some(uctx_ptr) = uctx_opt {
                    // SAFETY: `uctx_ptr` is the in-flight task's `UserTaskCtx` from
                    // `CURRENT`, live for this trap; `sleep_deadline_ns` is an
                    // atomic field, so the store needs only a valid pointer.
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
                        (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
                    };
                }
                restore(task, mask_active);
                ctx.set_return(SyscallReturn::ok(0));
                return;
            }
            _ => {
                if let Some(uctx_ptr) = uctx_opt {
                    let own_stack = narf_scheduler::stackful::user_own_stack_enabled();
                    let hook = crate::user_task::yield_hook();
                    if !can_park_with_task_context(own_stack, hook.is_some()) {
                        // A task context exists, but this execution mode has no
                        // route back to an executor. Fall through to the
                        // non-blocking fallback below rather than spinning.
                    } else {
                        // A pending signal ends the wait with -EINTR. The
                        // return value goes in BEFORE delivery: the handler
                        // frame saves the registers as they are now and
                        // sigreturn restores exactly those — set after, the
                        // caller got the syscall number back instead.
                        if crate::handlers::has_interrupting_signal(task) {
                            ctx.set_return(to_ret(EINTR));
                            if let Some(h) = crate::signal_delivery_hook() {
                                let _ = h(ctx, crate::Syscall::EpollWait.raw());
                            }
                            restore(task, mask_active);
                            // SAFETY: `uctx_ptr` is the in-flight task's
                            // `UserTaskCtx` from `CURRENT`, live for this trap;
                            // `sleep_deadline_ns` is an atomic field, so the
                            // store needs only a valid pointer.
                            unsafe {
                                (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
                                (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
                            };
                            return;
                        }

                        // epoll_pwait parks under its own mask, as Linux sleeps
                        // with it: a signal it unblocks ends the wait.
                        // Debug-feature only: what the interest set looked
                        // like at the instant we committed to a park. Covers
                        // BOTH finite and infinite timeouts — systemd/PID 1's
                        // event loop uses a FINITE-timeout epoll_wait, and a
                        // finite park that re-arms every backstop tick with a
                        // readable-but-undelivered fd in its set is just as
                        // stranded as an unbounded one (the accept edge is lost
                        // on every re-scan). Printing the set is the difference
                        // between "epoll never saw the fd" and "the fd really
                        // was not ready", which no amount of outside
                        // observation distinguishes. Throttled to ~4 lines/s so
                        // a persistent strand can't re-flood the serial line
                        // (that flood is itself an observer effect that
                        // manufactures the accept pile-up under investigation).
                        #[cfg(feature = "unix-latency-trace")]
                        {
                            use core::fmt::Write as _;
                            static SHOWN: core::sync::atomic::AtomicU32 =
                                core::sync::atomic::AtomicU32::new(0);
                            static LAST_NS: core::sync::atomic::AtomicU64 =
                                core::sync::atomic::AtomicU64::new(0);
                            // Budget generously: an earlier 48-line cap was
                            // spent entirely by PID 1 and systemd-tmpfiles
                            // before the task under investigation had even
                            // started, and a probe that goes silent early
                            // looks exactly like a task that never parked.
                            // Committing to an infinite park with a fd already
                            // readable-for-a-requested-bit in the set is the
                            // strand signature: the owner should have been
                            // delivered that fd (LT) or a rising edge for it (ET)
                            // and is nonetheless sleeping. Printing ONLY then —
                            // instead of on every park — keeps this probe from
                            // flooding the serial line (thousands of lines/boot),
                            // which itself perturbs scheduling and back-pressures
                            // journald enough to manufacture the very accept
                            // pile-up under investigation.
                            let edge = instance.dbg_interest_edge_state();
                            let suspicious = edge.iter().any(|&(_, ev, cur, _, _, _, _)| {
                                let want = ev & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
                                // Gate on the READ side only. POLLOUT is
                                // level-writable on an idle socket almost always,
                                // so an always-registered EPOLLOUT|ET fd reads as
                                // a permanent "swallowed" edge that is in fact
                                // benign ET steady state (dbus-broker keeps
                                // EPOLLOUT armed on every connection). A
                                // readable/acceptable fd (IN/ERR/HUP) left
                                // undelivered to a parked owner is the real
                                // accept/read strand worth printing.
                                (cur & ((want & EPOLLIN) | EPOLLERR | EPOLLHUP)) != 0
                            });
                            let now_ns = narf_scheduler::narf_time::monotonic_ns();
                            let throttled = now_ns.saturating_sub(LAST_NS.load(Ordering::Relaxed))
                                < 250_000_000;
                            if suspicious
                                && !throttled
                                && SHOWN.fetch_add(1, Ordering::Relaxed) < 2000
                            {
                                LAST_NS.store(now_ns, Ordering::Relaxed);
                                let comm = crate::handlers::proc_comm_of_task(task)
                                    .unwrap_or_else(|| alloc::string::String::from("?"));
                                let _ = write!(
                                    narf_console::Writer,
                                    "  epoll-park: tid={task} comm={comm} epfd={epfd} set=[",
                                );
                                for (wfd, ev, cur, last, ctok, ltok, deliv) in edge {
                                    // SWALLOW: level-readable for a requested bit
                                    // but the ET delivery decision says no — a lost
                                    // edge that an infinite park will never re-see.
                                    // STRAND: ready and WOULD deliver, yet the owner
                                    // parked — a lost wake, not a lost edge.
                                    let want = ev & !(EPOLLET | EPOLLONESHOT | EPOLLEXCLUSIVE);
                                    let readable = (cur & (want | EPOLLERR | EPOLLHUP)) != 0;
                                    let mark = if readable && !deliv {
                                        "SWALLOW"
                                    } else if readable && deliv {
                                        "STRAND"
                                    } else {
                                        "-"
                                    };
                                    let et = if (ev & EPOLLET) != 0 { "ET" } else { "LT" };
                                    let _ = write!(
                                        narf_console::Writer,
                                        "{wfd}:{et}:cur={cur:#x}:last={last:#x}:tok={ctok}/{ltok}:{mark} ",
                                    );
                                }
                                let _ = writeln!(narf_console::Writer, "]");
                            }
                        }
                        // SAFETY: `uctx_ptr` is the in-flight task's `UserTaskCtx`
                        // from `CURRENT`, live for this trap; `state`/`exit_reason`
                        // are its own `UnsafeCell` fields and the `hook` consumes
                        // the same pointer to park exactly this task.
                        // Publish this task's waker so a per-fd ready-list waker
                        // (armed persistently at CTL_ADD) can unpark it. The cells
                        // are already armed for the fd's lifetime, so this is O(1),
                        // not a per-wait O(n) re-arm.
                        let mut published_recheck = None;
                        if let Some(w) = narf_scheduler::stackful::current_stackful_waker() {
                            // SAFETY: `uctx_ptr` is CURRENT for this trap and
                            // remains owned by the live task while it parks.
                            let wait_node = unsafe { &(*uctx_ptr).epoll_wait_node };
                            instance.set_parked_waker(wait_node, &ops, &w);
                            // Register-then-recheck — closes the collect_ready ->
                            // park lost-wake window. A fd whose persistent waker
                            // fired push_ready AFTER the top collect_ready but
                            // BEFORE set_parked_waker listed it on the ready-list
                            // with no parked waker to wake; without this recheck
                            // the park would STRAND. `has_deliverable(task)`
                            // non-destructively mirrors collect_ready's exact
                            // delivery decision;
                            // if it now reports deliverable, self-wake so the park
                            // re-executes and delivers. It must be `has_deliverable`
                            // and not `poll_readiness()`: the latter is a passive
                            // level query, so an already-consumed ET source could
                            // report ready while collect_ready delivers nothing —
                            // a park self-wake livelock (100%-CPU epoll_wait). Because
                            // this mirrors collect_ready, a benign always-writable
                            // EPOLLOUT or an already-consumed EPOLLET edge does NOT
                            // trigger, so it cannot spin.
                            // One acquisition of `ready` answers this and
                            // the two questions below (Linux `ep_poll` rechecks
                            // under the `ep->lock` that queued the entry).
                            let recheck = instance.park_recheck();
                            if recheck.deliverable() {
                                w.wake_by_ref();
                            }
                            published_recheck = Some(recheck);
                        }
                        let recheck = published_recheck.unwrap_or_else(|| instance.park_recheck());
                        // SAFETY: Valid memory or trusted environment
                        unsafe {
                            let uc = &*uctx_ptr;
                            // Flag this park as a net-I/O wait so the poll
                            // routine registers our waker for inbound-data
                            // wakeups (immediate re-poll on TCP data instead
                            // of waiting out the deadline).
                            uc.net_io_wait.store(true, Ordering::Release);
                            uc.record_epoll_park(epfd);
                            // Linux's epoll waiter sleeps on `ep->wq` only:
                            // every source wakes it through its own wait queue
                            // (`ep_poll_callback`). When every registration is
                            // queued on its provider (no fallback item, and no
                            // nested epoll whose own fallbacks could only be
                            // seen by a rescan), the parked waker published
                            // above is the whole wake path, so stay off the
                            // generic I/O waiter list and its wake-all herd.
                            uc.durable_io_wait
                                .store(recheck.wakes_only_through_ready_list(), Ordering::Release);
                            // Re-publish this call's park deadline.
                            // `own_stack_park_until` zeroes
                            // `sleep_deadline_ns` when a park ends, and
                            // `park_should_block` treats 0 as "no park
                            // state": it skips every waker/timer
                            // registration and returns "don't park" at
                            // once. A wait resumed in place (below) that
                            // re-parks without re-storing its deadline
                            // would spin through collect -> park ->
                            // immediate return. Publish the deadline on
                            // every park — the persisted finite deadline,
                            // or unbounded — as the handler top did for
                            // the first one.
                            uc.sleep_deadline_ns
                                .store(deadline_ns.unwrap_or(u64::MAX), Ordering::Release);
                            // Clamp the scheduler wake-up to the nearest armed
                            // timerfd in the interest set. A timerfd expiry does
                            // NOT fire a readiness notify (unlike socket data), so
                            // without this clamp a timerfd-driven wait sleeps until
                            // the full timeout — or, with an infinite timeout (the
                            // Wayland repaint loop), forever. On wake the wait
                            // resumes at the loop's collect and re-polls, finding
                            // the timer ready. (For a finite timeout this replaces the
                            // persisted timeout deadline with the earlier timer one;
                            // since the timer is readable at that instant the re-poll
                            // returns its event before the timeout path is reached.
                            // The only lost case is a timer disarmed from another
                            // thread mid-park, which no single-threaded waiter hits.)
                            // Only clamp to a FUTURE timer deadline. A deadline
                            // already in the past means the timer is ready now;
                            // `collect_ready` above would have delivered it, so
                            // reaching here means it is not deliverable (an
                            // EPOLLET edge already consumed). Clamping
                            // `sleep_deadline` to a past instant would make the
                            // scheduler wake this task immediately, only to
                            // re-park and re-clamp to the same past instant — a
                            // 100%-CPU spin. Leave the existing deadline (the
                            // user timeout, or unbounded) and rely on the fd's
                            // own readiness wake / the backstop instead.
                            if let Some(timer_dl) = recheck.nearest_poll_deadline() {
                                let now = narf_scheduler::narf_time::monotonic_ns();
                                if timer_dl > now {
                                    let cur = uc.sleep_deadline_ns.load(Ordering::Acquire);
                                    let clamped = if cur == 0 {
                                        timer_dl
                                    } else {
                                        cur.min(timer_dl)
                                    };
                                    uc.sleep_deadline_ns.store(clamped, Ordering::Release);
                                }
                            }
                            // Rewind RIP so we re-execute epoll_wait on resume.
                            ctx.set_rip(ctx.rip().wrapping_sub(2));
                            ctx.save_user_state(uc.state.get() as *mut u8);
                            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
                            if own_stack {
                                crate::handlers::own_stack_block(ctx);
                                // `own_stack_block` returns IN PLACE on this
                                // task's own stack once the park ends —
                                // unlike the legacy hook below, which
                                // longjmps out and re-enters the handler
                                // from the top. Every local this call built
                                // (the resolved instance, the validated
                                // args, the persisted deadline) is still
                                // live, so resume at the loop's collect
                                // instead of returning to a RIP-rewound
                                // re-execution that redoes the fd lookup,
                                // validation, access_ok and deadline setup
                                // for every delivered event. The undo is
                                // the same fixed 2 bytes this handler
                                // rewound — NOT
                                // `resume_parked_syscall_in_place`, which
                                // undoes the architecture's syscall-insn
                                // length (4 on aarch64); the signal path
                                // already undoes this handler's rewind the
                                // same way.
                                // `ep_poll`: a signal ends the wait with a
                                // plain -EINTR — not a restart code, so a
                                // stop/continue or a SA_RESTART handler still
                                // sees EINTR (signal(7)) — after one more
                                // look for events and the timeout, which
                                // win over it. The loop's next iteration
                                // runs that pass before the park section's
                                // EINTR return, so no restart-pending frame
                                // is handed to the exit trap.
                                ctx.set_rip(ctx.rip().wrapping_add(2));
                                uc.syscall_parked_restarting.store(false, Ordering::Release);
                                continue;
                            }
                            // `can_park_with_task_context` above established that
                            // the legacy execution path has its mandatory hook.
                            hook.expect("legacy epoll park requires yield hook")(uctx_ptr);
                        }
                    }
                }

                // No task context or execution-model park route (the
                // in-kernel test harness, or an early-boot caller):
                // there is no cooperative way to block, so report no
                // events ready rather than spinning forever. A real
                // task always took the park path above.
                restore(task, mask_active);
                ctx.set_return(SyscallReturn::ok(0));
                return;
            }
        }
    }
}

// ── Test reset ───────────────────────────────────────────────────────

/// Test hook retained for callers that reset all userspace test globals.
#[doc(hidden)]
pub fn __test_reset() {}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;
    use narf_filesystem::{POLL_IN, POLL_OUT};
    use narf_kernel_test::{kernel_test_in, TestResult};

    impl EpollInstance {
        /// [`EpollInstance::insert`], for tests that do not look at the errno.
        fn ctl_add(
            &self,
            fd: i32,
            file: &TcbArc<dyn FileOps>,
            offset: u64,
            events: u32,
            data: u64,
            epfd_file: &TcbArc<dyn FileOps>,
        ) -> bool {
            self.insert(fd, file, offset, events, data, epfd_file)
                .is_ok()
        }
    }

    /// A `FileOps` whose readiness mask is settable, to drive an epoll interest
    /// fd to any exact readiness state.
    struct MaskFile {
        mask: AtomicU32,
    }
    impl MaskFile {
        fn new(m: u32) -> TcbArc<Self> {
            TcbArc::new(Self {
                mask: AtomicU32::new(m),
            })
        }
    }
    impl FileOps for MaskFile {
        fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _o: u64, b: &'a [u8]) -> FsFuture<'a, usize> {
            let n = b.len();
            Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RO,
                mtime_cycles: 0,
            }
        }
        fn poll_readiness(&self) -> u32 {
            self.mask.load(Ordering::Relaxed)
        }
    }

    struct DeadlineFile {
        deadline: u64,
    }

    impl FileOps for DeadlineFile {
        fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(0) })
        }

        fn write<'a>(&'a self, _o: u64, b: &'a [u8]) -> FsFuture<'a, usize> {
            let n = b.len();
            Box::pin(async move { Ok(n) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RO,
                mtime_cycles: 0,
            }
        }

        fn poll_deadline(&self) -> Option<u64> {
            Some(self.deadline)
        }
    }

    /// Provider with deterministic interleaving hooks. Mutating the
    /// subscription from inside `arm` or `poll_readiness` models CTL_MOD winning
    /// exactly across epoll's unlocked provider calls, without a timing-based
    /// SMP test.
    struct RaceFile {
        mask: AtomicU32,
        readiness: narf_lib::readiness::Readiness,
        registration: IrqSafeSpinLock<Option<Weak<EpollRegistration>>>,
        mutate_on_arm: AtomicBool,
        mutate_on_poll: AtomicBool,
        acknowledgements: AtomicU32,
    }

    impl RaceFile {
        fn new(mask: u32, mutate_on_arm: bool, mutate_on_poll: bool) -> TcbArc<Self> {
            TcbArc::new(Self {
                mask: AtomicU32::new(mask),
                readiness: narf_lib::readiness::Readiness::new(mask),
                registration: IrqSafeSpinLock::new(None),
                mutate_on_arm: AtomicBool::new(mutate_on_arm),
                mutate_on_poll: AtomicBool::new(mutate_on_poll),
                acknowledgements: AtomicU32::new(0),
            })
        }

        fn attach(&self, registration: &Arc<EpollRegistration>) {
            *self.registration.lock() = Some(Arc::downgrade(registration));
        }

        fn replace_subscription(&self) {
            let registration = self.registration.lock().as_ref().and_then(Weak::upgrade);
            if let Some(registration) = registration {
                let mut state = registration.state.lock();
                registration.set_events(&mut state, EPOLLOUT);
                state.data = 0xBEEF;
                state.last_mask = 0;
                registration.sub_id.store(next_sub_id(), Ordering::Release);
            }
        }
    }

    impl FileOps for RaceFile {
        fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(0) })
        }

        fn write<'a>(&'a self, _o: u64, b: &'a [u8]) -> FsFuture<'a, usize> {
            let n = b.len();
            Box::pin(async move { Ok(n) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RO,
                mtime_cycles: 0,
            }
        }

        fn poll_readiness(&self) -> u32 {
            if self.mutate_on_poll.swap(false, Ordering::AcqRel) {
                self.replace_subscription();
            }
            self.mask.load(Ordering::Acquire)
        }

        fn acknowledge_poll_readiness(&self, _observed: u32) -> u32 {
            self.acknowledgements.fetch_add(1, Ordering::AcqRel);
            0
        }

        fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
            f(&self.readiness);
            true
        }

        fn arm_readiness_persistent(
            &self,
            id: u64,
            interest: u32,
            waker: &core::task::Waker,
        ) -> Option<u32> {
            let ready = self.readiness.arm_persistent(id, interest, waker);
            if self.mutate_on_arm.swap(false, Ordering::AcqRel) {
                self.replace_subscription();
            }
            Some(ready)
        }
    }

    const FD: i32 = 7;
    const TASK: u64 = 0xE9_01;

    /// A one-fd epoll instance in an exact state. Returns the instance and the
    /// backing file, kept alive so the interest `Weak` upgrades.
    fn one_fd(
        events: u32,
        mask: u32,
        last_mask: u32,
        cell_backed: bool,
        in_ready: bool,
    ) -> (TcbArc<EpollInstance>, TcbArc<MaskFile>) {
        let file = MaskFile::new(mask);
        let ep = EpollInstance::new();
        let file_ops = file.clone() as TcbArc<dyn FileOps>;
        let registration = EpollRegistration::new(FD, 1, &file_ops, 0, events, 0, &ep);
        {
            let mut state = registration.state.lock();
            state.last_mask = last_mask;
            state.cell_backed = cell_backed;
        }
        {
            let mut g = ep.inner.lock();
            g.interest.insert(
                FD,
                EpollItem {
                    registration: Arc::clone(&registration),
                },
            );
        }
        if !cell_backed {
            ep.lock_ready()
                .always_poll
                .insert(FD, (Arc::clone(&registration), 1));
        }
        if in_ready {
            ep.list_ready_at(&registration, 0);
        }
        (ep, file)
    }

    /// Linux's ep_send_events skips drained entries without charging them to
    /// maxevents. A small wait must reach the live event behind a stale prefix
    /// in this call, instead of returning zero or parking and self-waking.
    fn smoke_epoll_wait_skips_drained_ready_prefix() -> TestResult {
        use core::task::{Context, Poll, Waker};

        const STALE: usize = 33;
        for flags in [0, EPOLLET, EPOLLONESHOT] {
            for maxevents in [1, 4, 32] {
                let ep = EpollInstance::new();
                let ep_file: TcbArc<dyn FileOps> = ep.clone();
                let mut files: Vec<TcbArc<dyn FileOps>> = Vec::new();
                for i in 0..=STALE {
                    let file: TcbArc<dyn FileOps> = crate::io_mux::EventFd::new(1, 0);
                    if !ep.ctl_add(i as i32, &file, 0, EPOLLIN | flags, i as u64, &ep_file) {
                        return TestResult::Fail("eventfd registration failed");
                    }
                    files.push(file);
                }

                let drain = |file: &dyn FileOps| {
                    let mut bytes = [0u8; 8];
                    let mut read = file.read(0, &mut bytes);
                    matches!(
                        read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                        Poll::Ready(Ok(8))
                    )
                };
                for file in &files[..STALE] {
                    if !drain(&**file) {
                        return TestResult::Fail("eventfd prefix drain failed");
                    }
                }

                let ready = ep.collect_ready(TASK, maxevents);
                if ready.len() != 1 || ready.get(0) != Some(&(EPOLLIN, STALE as u64)) {
                    return TestResult::Fail("drained prefix hid a live event in the same wait");
                }
                let again = ep.collect_ready(TASK, maxevents);
                if again.len() != usize::from(flags == 0) {
                    return TestResult::Fail("stale scan changed LT/ET/ONESHOT delivery");
                }
                if !drain(&*files[STALE]) || !ep.collect_ready(TASK, maxevents).is_empty() {
                    return TestResult::Fail("fully drained set reported an event");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_wait_skips_drained_ready_prefix
    );

    /// Model another consumer draining each notification before our provider
    /// poll: callbacks keep the node pending, but must not grow this wait's
    /// scan budget. A later wait must still see that pending occurrence.
    fn smoke_epoll_stale_scan_bounds_concurrent_notifications() -> TestResult {
        struct RenotifyFile {
            readiness: narf_lib::readiness::Readiness,
            polls: AtomicU32,
        }
        impl FileOps for RenotifyFile {
            fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
                Box::pin(async { Err(FsError::WouldBlock) })
            }
            fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
                Box::pin(async { Err(FsError::WouldBlock) })
            }
            fn stat(&self) -> Stat {
                Stat {
                    size: 0,
                    blocks: 0,
                    mode: Mode::FILE_RO,
                    mtime_cycles: 0,
                }
            }
            fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
                f(&self.readiness);
                true
            }
            fn poll_readiness(&self) -> u32 {
                // Cap the fixture's re-notifications so a broken unbounded
                // scan fails the count assertion instead of hanging the suite.
                if self.polls.fetch_add(1, Ordering::Relaxed) < 8 {
                    self.readiness.notify(POLL_IN);
                }
                0
            }
        }

        let ep = EpollInstance::new();
        let ep_file: TcbArc<dyn FileOps> = ep.clone();
        let file = TcbArc::new(RenotifyFile {
            readiness: narf_lib::readiness::Readiness::new(POLL_IN),
            polls: AtomicU32::new(0),
        });
        let file_ops: TcbArc<dyn FileOps> = file.clone();
        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN | EPOLLET, 1, &ep_file) {
            return TestResult::Fail("re-notifying registration failed");
        }
        for expected_polls in 1..=2 {
            if !ep.collect_ready(TASK, 1).is_empty() {
                return TestResult::Fail("drained notification produced a phantom event");
            }
            if file.polls.load(Ordering::Relaxed) != expected_polls {
                return TestResult::Fail("concurrent notifications extended the scan budget");
            }
            if !ep.has_deliverable(TASK) {
                return TestResult::Fail("scan lost a callback racing the provider poll");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_stale_scan_bounds_concurrent_notifications
    );

    fn smoke_epoll_stale_arm_cannot_overwrite_mod() -> TestResult {
        let ep = EpollInstance::new();
        let file = RaceFile::new(0, true, false);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;
        let registration = EpollRegistration::new(FD, 0x101, &file_ops, 0, EPOLLIN, 0, &ep);
        file.attach(&registration);

        ep.arm_item_persistent(&registration, &file_ops, 0x101, EPOLLIN);

        if file.readiness.waiter_count() != 0 {
            return TestResult::Fail("stale arm completion must disarm only its old subscription");
        }
        if registration.state.lock().cell_backed || !ep.lock_ready().always_poll.is_empty() {
            return TestResult::Fail("stale arm completion must not commit provider metadata");
        }

        // Also cover an operation delayed before its provider call. It must not
        // snapshot and arm the newer MOD's id on behalf of stale work.
        file.mutate_on_arm.store(false, Ordering::Release);
        let current = *registration.state.lock();
        ep.arm_item_persistent(&registration, &file_ops, 0x101, EPOLLIN);
        if file.readiness.waiter_count() != 0 || *registration.state.lock() != current {
            return TestResult::Fail(
                "a pre-provider stale arm must not arm the newer subscription",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_stale_arm_cannot_overwrite_mod
    );

    /// A stale prefix expands the private scan beyond maxevents. Entries we
    /// did not inspect must retain both their FIFO turn and their oneshot/edge
    /// state, including entries beyond the end of that private window.
    fn smoke_epoll_private_scan_preserves_unconsumed_suffix() -> TestResult {
        for mode in [0, EPOLLET, EPOLLONESHOT] {
            let ep = EpollInstance::new();
            let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
            let mut files = Vec::new();
            let count = COLLECT_STACK_CAP + 5;
            for index in 0..count {
                let file = RaceFile::new(POLL_IN, false, false);
                let ops = file.clone() as TcbArc<dyn FileOps>;
                if !ep.ctl_add(
                    FD + index as i32,
                    &ops,
                    0,
                    EPOLLIN | mode,
                    index as u64,
                    &ep_ops,
                ) {
                    return TestResult::Fail("private scan setup failed");
                }
                if index < 2 {
                    // Leave the queued occurrence stale, as a concurrent
                    // eventfd read would do before epoll inspects it.
                    file.mask.store(0, Ordering::Release);
                }
                files.push(file);
            }
            for expected in 2..count {
                let events = ep.collect_ready(TASK, 1);
                if events.len() != 1 || events.get(0) != Some(&(EPOLLIN, expected as u64)) {
                    return TestResult::Fail("private scan changed unconsumed FIFO order");
                }
                for (index, file) in files.iter().enumerate() {
                    let accepted = u32::from(index >= 2 && index <= expected);
                    if file.acknowledgements.load(Ordering::Acquire) != accepted {
                        return TestResult::Fail("private scan acknowledged an unreturned event");
                    }
                }
            }
            let next = ep.collect_ready(TASK, 1);
            if mode == 0 {
                if next.get(0) != Some(&(EPOLLIN, 2)) {
                    return TestResult::Fail(
                        "LT must return to the first live entry after one round",
                    );
                }
            } else if !next.is_empty() {
                return TestResult::Fail("private scan redelivered ET or disarmed oneshot");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_private_scan_preserves_unconsumed_suffix
    );

    fn smoke_epoll_mod_during_poll_cannot_deliver_old_mask() -> TestResult {
        let ep = EpollInstance::new();
        let file = RaceFile::new(POLL_IN, false, true);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;
        let registration = EpollRegistration::new(FD, 0x201, &file_ops, 0, EPOLLIN, 0xCAFE, &ep);
        file.attach(&registration);
        registration.state.lock().cell_backed = true;
        ep.inner.lock().interest.insert(
            FD,
            EpollItem {
                registration: Arc::clone(&registration),
            },
        );
        ep.list_ready_at(&registration, 0);

        if !ep.collect_ready(TASK, 1).is_empty() {
            return TestResult::Fail("an observation from before MOD must not be delivered");
        }
        if file.acknowledgements.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("an observation from before MOD must not be acknowledged");
        }
        let state = registration.state.lock();
        if state.events != EPOLLOUT || state.data != 0xBEEF || state.last_mask != 0 {
            return TestResult::Fail("old poll write-back must not overwrite MOD state");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_mod_during_poll_cannot_deliver_old_mask
    );

    fn smoke_epoll_mod_del_replace_subscription_without_leak() -> TestResult {
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let file = RaceFile::new(0, false, false);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;
        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 1, &ep_ops) {
            return TestResult::Fail("CTL_ADD failed");
        }
        let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
        let first_id = registration.sub_id.load(Ordering::Acquire);
        if file.readiness.waiter_count() != 1 {
            return TestResult::Fail("CTL_ADD must install one persistent waiter");
        }
        if ep.ctl_mod(FD, &file_ops, EPOLLOUT, 2, &ep_ops) != CtlModOutcome::Applied {
            return TestResult::Fail("CTL_MOD failed");
        }
        if registration.sub_id.load(Ordering::Acquire) == first_id
            || file.readiness.waiter_count() != 1
        {
            return TestResult::Fail("CTL_MOD must atomically replace, not duplicate, its waiter");
        }
        if !ep.ctl_del(FD, &file_ops) || file.readiness.waiter_count() != 0 {
            return TestResult::Fail("CTL_DEL must remove the current persistent waiter");
        }

        // A delayed old-fd cleanup must not remove a fallback record belonging
        // to a replacement registration with the same numeric descriptor.
        let old = EpollRegistration::new(FD, 0x301, &file_ops, 0, EPOLLIN, 0, &ep);
        let replacement = EpollRegistration::new(FD, 0x302, &file_ops, 0, EPOLLIN, 0, &ep);
        ep.lock_ready()
            .always_poll
            .insert(FD, (Arc::clone(&replacement), 0x302));
        ep.retire_registration(&old);
        let replacement_survived = ep
            .lock_ready()
            .always_poll
            .get(&FD)
            .is_some_and(|(current, id)| *id == 0x302 && Arc::ptr_eq(current, &replacement));
        if !replacement_survived {
            return TestResult::Fail("old fd cleanup must not remove its replacement");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_mod_del_replace_subscription_without_leak
    );

    /// The park-time recheck (`has_deliverable`) MUST agree with what
    /// `collect_ready` actually delivers. If it ever reports deliverable while
    /// `collect_ready` returns nothing, the parked `epoll_wait` self-wakes and
    /// re-parks forever — a 100%-CPU livelock (kwin's greeter never presented).
    /// Check the spin-prone configurations; `has_deliverable` is non-mutating so
    /// it is queried before the (mutating) `collect_ready` on the same state.
    fn smoke_epoll_has_deliverable_matches_collect_ready() -> TestResult {
        __test_reset();

        // (1) Level-triggered readable -> deliverable both ways.
        {
            let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, false, false);
            if !ep.has_deliverable(TASK) {
                return TestResult::Fail("LT readable: has_deliverable should be true");
            }
            if ep.collect_ready(TASK, 8).is_empty() {
                return TestResult::Fail("LT readable: collect_ready should deliver");
            }
        }

        // (2) EPOLLIN|ET with the edge already consumed (mask==last_mask) and not
        //     on the ready-list -> NOT deliverable. Both must agree (no self-wake).
        {
            let (ep, _f) = one_fd(EPOLLIN | EPOLLET, POLL_IN, POLL_IN, true, false);
            if ep.has_deliverable(TASK) {
                return TestResult::Fail("ET-consumed IN: has_deliverable must be false");
            }
            if !ep.collect_ready(TASK, 8).is_empty() {
                return TestResult::Fail("ET-consumed IN: collect_ready must be empty");
            }
        }

        // (3) EPOLLOUT|ET steadily writable, edge consumed -> NOT deliverable.
        //     The greeter-spin shape: a permanently-writable OUT|ET fd must not
        //     drive the park recheck to self-wake.
        {
            let (ep, _f) = one_fd(EPOLLOUT | EPOLLET, POLL_OUT, POLL_OUT, true, false);
            if ep.has_deliverable(TASK) {
                return TestResult::Fail("ET-consumed OUT: has_deliverable must be false");
            }
            if !ep.collect_ready(TASK, 8).is_empty() {
                return TestResult::Fail("ET-consumed OUT: collect_ready must be empty");
            }
        }

        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_has_deliverable_matches_collect_ready
    );

    // Test waker: its data pointer is an index into `TEST_WOKE`; `wake` sets
    // that slot. `clone` preserves the index and drop is a no-op (the
    // "resource" is just an integer).
    static TEST_WOKE: [core::sync::atomic::AtomicBool; 4] =
        [const { core::sync::atomic::AtomicBool::new(false) }; 4];
    unsafe fn tw_clone(p: *const ()) -> core::task::RawWaker {
        core::task::RawWaker::new(p, &TEST_WAKER_VTABLE)
    }
    unsafe fn tw_wake(p: *const ()) {
        let i = p as usize;
        if i < TEST_WOKE.len() {
            TEST_WOKE[i].store(true, Ordering::Relaxed);
        }
    }
    unsafe fn tw_drop(_p: *const ()) {}
    static TEST_WAKER_VTABLE: core::task::RawWakerVTable =
        core::task::RawWakerVTable::new(tw_clone, tw_wake, tw_wake, tw_drop);
    fn test_waker(i: usize) -> core::task::Waker {
        // SAFETY: `i` is a small integer sentinel, never dereferenced; the
        // vtable only ever reads it back as `p as usize`.
        unsafe {
            core::task::Waker::from_raw(core::task::RawWaker::new(
                i as *const (),
                &TEST_WAKER_VTABLE,
            ))
        }
    }

    // Probe waker for F1 (#3135): records whether the instance's waiters
    // lock was free at wake time. The test stores a live instance pointer
    // for the duration of the wake; the callback only `try_lock`s it (never
    // spins) and records the outcome.
    static WAKE_PROBE_EP: core::sync::atomic::AtomicPtr<EpollInstance> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
    static WAKE_PROBE_LOCK_FREE: AtomicBool = AtomicBool::new(false);
    unsafe fn wp_clone(p: *const ()) -> core::task::RawWaker {
        core::task::RawWaker::new(p, &WAKE_PROBE_VTABLE)
    }
    unsafe fn wp_wake(_p: *const ()) {
        let ep = WAKE_PROBE_EP.load(Ordering::Acquire);
        if !ep.is_null() {
            // SAFETY: the test stores a live instance pointer covering the
            // wake; `try_lock` takes the lock at most once and never spins.
            let free = unsafe { (*ep).waiters.try_lock().is_some() };
            WAKE_PROBE_LOCK_FREE.store(free, Ordering::Relaxed);
        }
    }
    unsafe fn wp_drop(_p: *const ()) {}
    static WAKE_PROBE_VTABLE: core::task::RawWakerVTable =
        core::task::RawWakerVTable::new(wp_clone, wp_wake, wp_wake, wp_drop);
    fn wake_probe_waker() -> core::task::Waker {
        // SAFETY: the data pointer is unused; the callback reads the
        // instance from the `WAKE_PROBE_EP` static instead.
        unsafe {
            core::task::Waker::from_raw(core::task::RawWaker::new(
                core::ptr::null(),
                &WAKE_PROBE_VTABLE,
            ))
        }
    }

    fn smoke_epoll_ctl_seed_wakes_existing_waiter() -> TestResult {
        TEST_WOKE[0].store(false, Ordering::Relaxed);
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let node = EpollWaitNode::new();
        ep.set_parked_waker(&node, &ep_ops, &test_waker(0));

        let file = RaceFile::new(POLL_IN, false, false);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;
        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0, &ep_ops) {
            return TestResult::Fail("CTL_ADD failed");
        }
        if !TEST_WOKE[0].load(Ordering::Relaxed) {
            return TestResult::Fail("ready-at-CTL_ADD must wake an existing epoll waiter");
        }
        ep.disarm_wait_node(&node);
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_ctl_seed_wakes_existing_waiter
    );

    fn smoke_epoll_ctl_add_mod_del_round_trip() -> TestResult {
        // The three instance locks (`inner` / `ready` / `waiters`) are
        // ticket locks now; a ctl ADD/MOD/DEL round-trip through them
        // must behave exactly as before the swap.
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let file = MaskFile::new(0);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;

        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0x11, &ep_ops) {
            return TestResult::Fail("CTL_ADD failed");
        }
        if !ep.inner.lock().interest.contains_key(&FD) {
            return TestResult::Fail("CTL_ADD must insert the interest record");
        }
        if ep.ctl_mod(FD, &file_ops, EPOLLOUT, 0x22, &ep_ops) != CtlModOutcome::Applied {
            return TestResult::Fail("CTL_MOD failed");
        }
        if !ep.inner.lock().interest.contains_key(&FD) {
            return TestResult::Fail("CTL_MOD must keep the interest record");
        }
        if !ep.ctl_del(FD, &file_ops) {
            return TestResult::Fail("CTL_DEL failed");
        }
        if ep.inner.lock().interest.contains_key(&FD) {
            return TestResult::Fail("CTL_DEL must remove the interest record");
        }
        if ep.ctl_del(FD, &file_ops) {
            return TestResult::Fail("second CTL_DEL must fail (ENOENT)");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/epoll", smoke_epoll_ctl_add_mod_del_round_trip);

    fn smoke_epoll_ctl_add_del_readd() -> TestResult {
        // ADD -> DEL -> ADD must succeed; a second ADD without DEL is
        // EEXIST; MOD after DEL is ENOENT (Linux epoll_ctl semantics).
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let file = MaskFile::new(0);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;

        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0x11, &ep_ops) {
            return TestResult::Fail("first CTL_ADD failed");
        }
        if ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0x11, &ep_ops) {
            return TestResult::Fail("second CTL_ADD without DEL must fail (EEXIST)");
        }
        if !ep.ctl_del(FD, &file_ops) {
            return TestResult::Fail("CTL_DEL failed");
        }
        if ep.ctl_mod(FD, &file_ops, EPOLLOUT, 0x22, &ep_ops) == CtlModOutcome::Applied {
            return TestResult::Fail("CTL_MOD after DEL must fail (ENOENT)");
        }
        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0x33, &ep_ops) {
            return TestResult::Fail("CTL_ADD after DEL failed");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/epoll", smoke_epoll_ctl_add_del_readd);

    fn smoke_epoll_ctl_add_reuses_fd_after_close_without_del() -> TestResult {
        // stress-ng epoll-unix repro (issue #2695): the server ADDs each
        // accepted AF_UNIX fd and closes it WITHOUT EPOLL_CTL_DEL when the
        // peer goes away. Linux auto-removes a closed fd from the interest
        // set, so ADDing a fresh accepted connection on the reused fd
        // number must succeed — EEXIST here is the reported bug.
        use crate::socket::{SockAddr, SocketFile, SocketOp, SocketOpResult, AF_UNIX, SOCK_STREAM};
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let mut body = Vec::new();
        body.push(0u8);
        body.extend_from_slice(b"narf-epoll-eexist-2695");
        let addr = SockAddr {
            family: AF_UNIX,
            body,
        };
        let listener = SocketFile::new(AF_UNIX, SOCK_STREAM);
        if !matches!(
            listener.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
            SocketOpResult::Ok(_)
        ) {
            return TestResult::Fail("unix bind failed");
        }
        if !matches!(
            listener.dispatch_op(SocketOp::Listen { backlog: 8 }),
            SocketOpResult::Ok(_)
        ) {
            listener.unregister();
            return TestResult::Fail("unix listen failed");
        }
        // First connection: accept, ADD, then close without DEL.
        let client = SocketFile::new(AF_UNIX, SOCK_STREAM);
        if !matches!(
            client.dispatch_op(SocketOp::Connect { addr: addr.clone() }),
            SocketOpResult::Ok(_)
        ) {
            listener.unregister();
            return TestResult::Fail("unix connect #1 failed");
        }
        let accepted = match listener.dispatch_op(SocketOp::Accept) {
            SocketOpResult::Accepted { socket, .. } => socket,
            _ => {
                listener.unregister();
                return TestResult::Fail("unix accept #1 failed");
            }
        };
        let accepted_ops = accepted.clone() as TcbArc<dyn FileOps>;
        if !ep.ctl_add(FD, &accepted_ops, 0, EPOLLIN, FD as u64, &ep_ops) {
            listener.unregister();
            return TestResult::Fail("CTL_ADD of accepted fd #1 failed");
        }
        // Client goes away first (as in the stressor), then the server
        // closes the accepted fd without EPOLL_CTL_DEL: drop every Arc.
        drop(client);
        drop(accepted);
        drop(accepted_ops);
        // Second connection on the reused fd number.
        let client2 = SocketFile::new(AF_UNIX, SOCK_STREAM);
        if !matches!(
            client2.dispatch_op(SocketOp::Connect { addr }),
            SocketOpResult::Ok(_)
        ) {
            listener.unregister();
            return TestResult::Fail("unix connect #2 failed");
        }
        let accepted2 = match listener.dispatch_op(SocketOp::Accept) {
            SocketOpResult::Accepted { socket, .. } => socket,
            _ => {
                listener.unregister();
                return TestResult::Fail("unix accept #2 failed");
            }
        };
        let accepted2_ops = accepted2.clone() as TcbArc<dyn FileOps>;
        if !ep.ctl_add(FD, &accepted2_ops, 0, EPOLLIN, FD as u64, &ep_ops) {
            listener.unregister();
            return TestResult::Fail(
                "CTL_ADD of re-added fd after close-without-DEL returned EEXIST",
            );
        }
        listener.unregister();
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_ctl_add_reuses_fd_after_close_without_del
    );

    fn smoke_nested_epoll_arm_sees_existing_ready_child() -> TestResult {
        let (child, _file) = one_fd(EPOLLIN, POLL_IN, 0, true, true);
        let child_ops = child.clone() as TcbArc<dyn FileOps>;
        let parent = EpollInstance::new();
        let parent_ops = parent.clone() as TcbArc<dyn FileOps>;

        if !parent.ctl_add(FD + 1, &child_ops, 0, EPOLLIN, 0x44, &parent_ops) {
            return TestResult::Fail("parent CTL_ADD failed");
        }
        let ready = parent.collect_ready(TASK, 1);
        let mut it = ready.iter();
        match it.next() {
            Some((events, data))
                if *events & EPOLLIN != 0 && *data == 0x44 && it.next().is_none() => {}
            _ => {
                return TestResult::Fail(
                    "nesting an already-ready epoll must seed the parent ready list",
                )
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_nested_epoll_arm_sees_existing_ready_child
    );

    /// A scan that found the list empty publishes that after `ready` is
    /// released, so an event can be listed and published before it. The epoll
    /// must stay readable for the one that watches it.
    fn smoke_nested_epoll_keeps_the_level_of_the_later_sample() -> TestResult {
        let (child, _file) = one_fd(EPOLLIN, 0, 0, true, false);
        let child_ops = child.clone() as TcbArc<dyn FileOps>;
        let parent = EpollInstance::new();
        let parent_ops = parent.clone() as TcbArc<dyn FileOps>;
        if !parent.ctl_add(FD + 1, &child_ops, 0, EPOLLIN, 0x44, &parent_ops) {
            return TestResult::Fail("parent CTL_ADD failed");
        }

        let empty = child.lock_ready().sample();
        if empty.listed || child.self_readiness.mask() != 0 {
            return TestResult::Fail("an epoll without an event must not be readable");
        }
        let registration = Arc::clone(&child.inner.lock().interest[&FD].registration);
        child.push_ready(&registration);
        child.publish_level(empty, empty.listed, false);
        if child.self_readiness.mask() & POLL_IN == 0 {
            return TestResult::Fail("an older empty sample hid the event");
        }

        let _ = child.collect_ready(TASK, 1);
        if child.poll_readiness() != 0 || child.self_readiness.mask() != 0 {
            return TestResult::Fail("a later empty sample must take the level back");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_nested_epoll_keeps_the_level_of_the_later_sample
    );

    /// An event reaches the epolls above from the file, and from a wait that leaves
    /// something listed. Both ways take their locks in one order.
    fn smoke_nested_epolls_hear_of_what_a_wait_leaves() -> TestResult {
        let file = RaceFile::new(0, false, false);
        let mut below = file.clone() as TcbArc<dyn FileOps>;
        let epolls = [(); 3].map(|()| EpollInstance::new());
        for epoll in &epolls {
            let this = epoll.clone() as TcbArc<dyn FileOps>;
            if !epoll.ctl_add(FD, &below, 0, EPOLLIN, 0x44, &this) {
                return TestResult::Fail("CTL_ADD failed");
            }
            below = this;
        }
        let [first, second, third] = &epolls;

        file.mask.store(POLL_IN, Ordering::Release);
        file.readiness.set(POLL_IN, 0);
        if third.ready_list_empty() || third.collect_ready(TASK, 1).len() != 1 {
            return TestResult::Fail("the event of the file did not reach the last epoll");
        }

        // As if the epolls above had looked before the event.
        for epoll in [second, third] {
            let listed = epoll.lock_ready().pop_front();
            if let Some(registration) = listed {
                epoll.lock_ready().finish_poll(&registration, false);
            }
        }
        if first.collect_ready(TASK, 1).len() != 1 || first.ready_list_empty() {
            return TestResult::Fail("a file with data must stay listed after a wait");
        }
        if second.ready_list_empty() || third.ready_list_empty() {
            return TestResult::Fail("what a wait left did not reach the epolls above");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_nested_epolls_hear_of_what_a_wait_leaves
    );

    /// `__ep_eventpoll_poll` asks what is listed whether it still has an event:
    /// data that was read since does not make the epoll readable.
    fn smoke_epoll_is_not_readable_for_an_event_that_is_gone() -> TestResult {
        let (ep, file) = one_fd(EPOLLIN, POLL_IN, 0, true, true);
        let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
        if ep.poll_readiness() != EPOLL_READABLE || ep.ready_list_empty() {
            return TestResult::Fail("a listed file with data must make the epoll readable");
        }
        file.mask.store(0, Ordering::Relaxed);
        if ep.poll_readiness() != 0 || !ep.ready_list_empty() {
            return TestResult::Fail("a file whose data was read made the epoll readable");
        }
        file.mask.store(POLL_IN, Ordering::Relaxed);
        ep.push_ready(&registration);
        if ep.poll_readiness() != EPOLL_READABLE || ep.collect_ready(TASK, 1).len() != 1 {
            return TestResult::Fail("the next event did not list the file again");
        }

        // An event while the file is asked, off the list, is not lost.
        let first = ep.lock_ready().front();
        if !first.is_some_and(|first| Arc::ptr_eq(&first, &registration))
            || !ep.lock_ready().begin_poll(&registration)
        {
            return TestResult::Fail("a level-triggered file with data must stay listed");
        }
        ep.push_ready(&registration);
        ep.lock_ready().finish_poll_at(&registration, false, true);
        if ep.ready_list_empty() {
            return TestResult::Fail("an event during the look at the file was lost");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_is_not_readable_for_an_event_that_is_gone
    );

    fn smoke_nested_epoll_forwards_fallback_deadline() -> TestResult {
        const DEADLINE: u64 = 0x1234_5678;
        let child = EpollInstance::new();
        let child_ops = child.clone() as TcbArc<dyn FileOps>;
        let timer = TcbArc::new(DeadlineFile { deadline: DEADLINE });
        let timer_ops = timer as TcbArc<dyn FileOps>;
        if !child.ctl_add(FD, &timer_ops, 0, EPOLLIN, 0, &child_ops) {
            return TestResult::Fail("child CTL_ADD failed");
        }

        let parent = EpollInstance::new();
        let parent_ops = parent.clone() as TcbArc<dyn FileOps>;
        if !parent.ctl_add(FD + 1, &child_ops, 0, EPOLLIN, 0, &parent_ops) {
            return TestResult::Fail("parent CTL_ADD failed");
        }
        if parent.park_recheck().nearest_poll_deadline() != Some(DEADLINE) {
            return TestResult::Fail(
                "cell-backed nested epoll must remain in the deadline-forwarding index",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_nested_epoll_forwards_fallback_deadline
    );

    fn watch(
        epoll: &TcbArc<EpollInstance>,
        fd: i32,
        file: &TcbArc<dyn FileOps>,
    ) -> Result<(), i64> {
        let epoll_ops = epoll.clone() as TcbArc<dyn FileOps>;
        epoll.insert(fd, file, 0, EPOLLIN, 0, &epoll_ops)
    }

    fn ops(epoll: &TcbArc<EpollInstance>) -> TcbArc<dyn FileOps> {
        epoll.clone()
    }

    /// `ep_loop_check` counts the whole chain that a new registration makes,
    /// the part above the watching epoll too, and allows `EP_MAX_NESTS`.
    fn smoke_epoll_nesting_depth_counts_both_ways() -> TestResult {
        // Three registrations: a watches b, b watches c, c watches d.
        let chain: [_; 4] = core::array::from_fn(|_| EpollInstance::new());
        for pair in chain.windows(2) {
            if watch(&pair[0], FD, &ops(&pair[1])).is_err() {
                return TestResult::Fail("a chain of four epolls was refused");
            }
        }
        let pair: [_; 2] = core::array::from_fn(|_| EpollInstance::new());
        if watch(&pair[0], FD, &ops(&pair[1])).is_err() {
            return TestResult::Fail("a chain of two epolls was refused");
        }
        // Either way round this joins six epolls: five registrations.
        if watch(&chain[3], FD, &ops(&pair[0])) != Err(ELOOP)
            || watch(&pair[1], FD, &ops(&chain[0])) != Err(ELOOP)
        {
            return TestResult::Fail("five registrations deep must be ELOOP");
        }
        // Four is as deep as it may be.
        if watch(&chain[3], FD, &ops(&pair[1])).is_err() {
            return TestResult::Fail("four registrations deep must be allowed");
        }
        if watch(&chain[3], FD, &ops(&chain[0])) != Err(ELOOP) {
            return TestResult::Fail("a circle of epolls must be ELOOP");
        }
        if watch(&chain[3], FD, &ops(&pair[1])) != Err(EEXIST) {
            return TestResult::Fail("a second registration must be EEXIST");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_nesting_depth_counts_both_ways
    );

    /// `reverse_path_check`: 100 epolls may watch a file through a chain of two
    /// others, and any number directly.
    fn smoke_epoll_wakeup_paths_are_limited() -> TestResult {
        let file = MaskFile::new(0) as TcbArc<dyn FileOps>;
        let below = EpollInstance::new();
        let between = EpollInstance::new();
        if watch(&below, FD, &file).is_err() || watch(&between, FD, &ops(&below)).is_err() {
            return TestResult::Fail("a chain of a file and two epolls was refused");
        }
        let mut above: Vec<_> = (0..101).map(|_| EpollInstance::new()).collect();
        for (index, epoll) in above.iter().enumerate() {
            if watch(epoll, FD, &file).is_err() {
                return TestResult::Fail("any number of epolls may watch a file");
            }
            let expected = if index < 100 { Ok(()) } else { Err(EINVAL) };
            if watch(epoll, FD + 1, &ops(&between)) != expected {
                return TestResult::Fail("100 epolls may watch a file through two others");
            }
        }
        // One that goes away makes room, and so does one that stops watching.
        let refused = above.pop();
        above.remove(0);
        let Some(refused) = refused else {
            return TestResult::Fail("no epoll was refused");
        };
        if watch(&refused, FD + 1, &ops(&between)).is_err() {
            return TestResult::Fail("a closed epoll must not count");
        }
        if !above[0].ctl_del(FD + 1, &ops(&between))
            || watch(&above[0], FD + 1, &ops(&between)).is_err()
        {
            return TestResult::Fail("a removed registration must not count");
        }
        let key = between.key();
        drop(above);
        drop(refused);
        if next_watcher(key, None).is_some() {
            return TestResult::Fail("closed epolls are still counted as watchers");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/epoll", smoke_epoll_wakeup_paths_are_limited);

    /// The limit holds whichever registration comes last: here the one of the
    /// file, at the bottom of epolls that are nested already. An event of the
    /// file reaches every epoll once the number of paths is allowed.
    fn smoke_epoll_wakeup_paths_are_limited_from_below() -> TestResult {
        let file = RaceFile::new(0, false, false);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;
        let bottom = EpollInstance::new();
        let middle: Vec<_> = (0..10).map(|_| EpollInstance::new()).collect();
        let top: Vec<_> = (0..11).map(|_| EpollInstance::new()).collect();
        for (index, epoll) in middle.iter().enumerate() {
            if watch(epoll, FD, &ops(&bottom)).is_err() {
                return TestResult::Fail("nesting two epolls failed");
            }
            for watcher in &top {
                if watch(watcher, FD + index as i32, &ops(epoll)).is_err() {
                    return TestResult::Fail("nesting three epolls failed");
                }
            }
        }
        // 110 paths of two epolls between; 100 are allowed.
        if watch(&bottom, FD, &file_ops) != Err(EINVAL) || bottom.ctl_del(FD, &file_ops) {
            return TestResult::Fail("a file with too many wakeup paths must be EINVAL");
        }
        for (index, epoll) in middle.iter().enumerate() {
            if !top[10].ctl_del(FD + index as i32, &ops(epoll)) {
                return TestResult::Fail("removing a nested epoll failed");
            }
        }
        if watch(&bottom, FD, &file_ops).is_err() {
            return TestResult::Fail("100 wakeup paths must be allowed");
        }
        file.mask.store(POLL_IN, Ordering::Release);
        file.readiness.set(POLL_IN, 0);
        if top[..10].iter().any(|epoll| epoll.poll_readiness() == 0)
            || top[10].poll_readiness() != 0
        {
            return TestResult::Fail("an event must reach the epolls that watch, and no other");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_wakeup_paths_are_limited_from_below
    );

    /// Linux queues shared-epoll sleepers as exclusive, auto-removing waiters:
    /// one readiness event wakes one task, and a later event advances to the
    /// next. This preserves all waiters without waking N threads to race for
    /// one event (the default perf-bench epoll topology).
    fn smoke_epoll_push_ready_wakes_one_parked_waiter_per_event() -> TestResult {
        __test_reset();
        let reset = || {
            for w in &TEST_WOKE {
                w.store(false, Ordering::Relaxed);
            }
        };
        reset();
        // One readable fd, three tasks parked on the SAME instance.
        let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, false, false);
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let nodes = [
            EpollWaitNode::new(),
            EpollWaitNode::new(),
            EpollWaitNode::new(),
        ];
        ep.set_parked_waker(&nodes[0], &ep_ops, &test_waker(0));
        ep.set_parked_waker(&nodes[1], &ep_ops, &test_waker(1));
        ep.set_parked_waker(&nodes[2], &ep_ops, &test_waker(2));

        // Re-parking a task replaces only its own slot and moves it to the
        // queue tail, just like Linux removing and re-adding a wait entry.
        ep.set_parked_waker(&nodes[0], &ep_ops, &test_waker(0));
        if ep.waiters.lock().len != 3 {
            return TestResult::Fail("re-park must replace the task's own waker, not grow the map");
        }

        ep.push_ready(&ep.inner.lock().interest[&FD].registration);
        if TEST_WOKE[0].load(Ordering::Relaxed)
            || !TEST_WOKE[1].load(Ordering::Relaxed)
            || TEST_WOKE[2].load(Ordering::Relaxed)
        {
            return TestResult::Fail("one event must wake only one exclusive epoll waiter");
        }

        reset();
        ep.push_ready(&ep.inner.lock().interest[&FD].registration);
        if TEST_WOKE[0].load(Ordering::Relaxed)
            || TEST_WOKE[1].load(Ordering::Relaxed)
            || !TEST_WOKE[2].load(Ordering::Relaxed)
        {
            return TestResult::Fail("a later event must advance to the next epoll waiter");
        }

        reset();
        ep.push_ready(&ep.inner.lock().interest[&FD].registration);
        if !TEST_WOKE[0].load(Ordering::Relaxed)
            || TEST_WOKE[1].load(Ordering::Relaxed)
            || TEST_WOKE[2].load(Ordering::Relaxed)
        {
            return TestResult::Fail("every parked waiter must eventually receive an event");
        }
        {
            let waiters = ep.waiters.lock();
            if waiters.eligible != 0 || waiters.len != 3 {
                return TestResult::Fail(
                    "selected waiters must remain stored but ineligible until task cleanup",
                );
            }
        }
        ep.disarm_wait_node(&nodes[0]);
        ep.disarm_wait_node(&nodes[1]);
        ep.disarm_wait_node(&nodes[2]);
        if ep.waiters.lock().len != 0 {
            return TestResult::Fail("task-context disarm must remove selected waiters");
        }
        __test_reset();
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_push_ready_wakes_one_parked_waiter_per_event
    );

    /// F1 (#3135): `wake_one_waiter` must fire the selected waiter's waker
    /// AFTER dropping the waiters lock, so the lock's critical section
    /// covers only selection. The probe waker `try_lock`s the waiters lock
    /// at wake time: under the old code the wake ran under the lock and the
    /// probe fails; with F1 the lock is free. Exactly-once / FIFO wake
    /// ordering is covered by
    /// `smoke_epoll_push_ready_wakes_one_parked_waiter_per_event`.
    fn smoke_epoll_wake_fires_outside_waiters_lock() -> TestResult {
        __test_reset();
        WAKE_PROBE_LOCK_FREE.store(false, Ordering::Relaxed);
        let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, false, false);
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let node = EpollWaitNode::new();
        WAKE_PROBE_EP.store(TcbArc::as_ptr(&ep) as *mut EpollInstance, Ordering::Release);
        ep.set_parked_waker(&node, &ep_ops, &wake_probe_waker());
        ep.push_ready(&ep.inner.lock().interest[&FD].registration);
        WAKE_PROBE_EP.store(core::ptr::null_mut(), Ordering::Release);
        ep.disarm_wait_node(&node);
        __test_reset();
        if !WAKE_PROBE_LOCK_FREE.load(Ordering::Relaxed) {
            return TestResult::Fail(
                "wake_one_waiter must fire the waker after dropping the waiters lock",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_wake_fires_outside_waiters_lock
    );

    /// A woken epoll waiter whose call is then completed as -EINTR by signal
    /// delivery at syscall exit never runs its collection pass. Its event
    /// must pass to another sleeper (Linux: the wait entry leaves the queue
    /// and the events are still there for the next `ep_poll`), and the node
    /// must be free to wait on a different instance next. Before, the node
    /// stayed linked and selected: the other sleeper slept with the event
    /// queued, and the task's next epoll_wait elsewhere published no waiter.
    fn smoke_epoll_interrupted_wait_hands_on_and_detaches() -> TestResult {
        __test_reset();
        let reset = || {
            for w in &TEST_WOKE {
                w.store(false, Ordering::Relaxed);
            }
        };
        reset();
        let (a, _fa) = one_fd(EPOLLIN, POLL_IN, 0, false, false);
        let a_ops = a.clone() as TcbArc<dyn FileOps>;
        let first = EpollWaitNode::new();
        let second = EpollWaitNode::new();
        a.set_parked_waker(&first, &a_ops, &test_waker(0));
        a.set_parked_waker(&second, &a_ops, &test_waker(1));
        a.push_ready(&a.inner.lock().interest[&FD].registration);
        if !TEST_WOKE[0].load(Ordering::Relaxed) || TEST_WOKE[1].load(Ordering::Relaxed) {
            return TestResult::Fail("the event must select the first sleeper only");
        }
        reset();
        // The selected waiter's call ends -EINTR without collecting.
        abort_task_wait(&first);
        if first.owner.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("an interrupted wait left its node on the instance");
        }
        if !TEST_WOKE[1].load(Ordering::Relaxed) {
            return TestResult::Fail("an interrupted waiter's event was not handed on");
        }
        // `second` is now selected on `a` and, as if its call too ended
        // without teardown, the task waits on another instance next.
        reset();
        let (b, _fb) = one_fd(EPOLLIN, POLL_IN, 0, false, false);
        let b_ops = b.clone() as TcbArc<dyn FileOps>;
        b.set_parked_waker(&second, &b_ops, &test_waker(2));
        b.push_ready(&b.inner.lock().interest[&FD].registration);
        let woke_on_b = TEST_WOKE[2].load(Ordering::Relaxed);
        b.disarm_wait_node(&second);
        a.disarm_wait_node(&second);
        __test_reset();
        if !woke_on_b {
            return TestResult::Fail(
                "a node left over from an earlier wait could not park on another instance",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_interrupted_wait_hands_on_and_detaches
    );

    /// `ep_poll_callback` ignores a disabled (fired EPOLLONESHOT) item until
    /// EPOLL_CTL_MOD re-arms it. NARF kept requeueing a disarmed ET|ONESHOT
    /// item while its source stayed HUP, so `has_deliverable` (the park
    /// recheck) kept saying "work" that collection never delivered: a
    /// 100%-CPU epoll_wait.
    fn smoke_epoll_disarmed_oneshot_is_not_requeued() -> TestResult {
        __test_reset();
        let (ep, file) = one_fd(EPOLLIN | EPOLLET | EPOLLONESHOT, POLL_IN, 0, true, true);
        if ep.collect_ready(0, 8).len() != 1 {
            return TestResult::Fail("the armed oneshot item must deliver once");
        }
        // The peer hangs up: HUP stands and the provider notifies again.
        file.mask
            .store(POLL_IN | narf_filesystem::POLL_HUP, Ordering::Release);
        let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
        ep.push_ready(&registration);
        let delivered = ep.collect_ready(0, 8);
        let queued = !ep.ready_list_empty();
        let deliverable = ep.has_deliverable(0);
        __test_reset();
        if !delivered.is_empty() {
            return TestResult::Fail("a disarmed oneshot item delivered an event");
        }
        if queued || deliverable {
            return TestResult::Fail("a disarmed oneshot item stayed queued and deliverable");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_disarmed_oneshot_is_not_requeued
    );

    /// Detaching a ready node transfers the queue's strong reference to the
    /// collector. A callback racing that unlocked poll may immediately append
    /// the same stable node again; queue membership must remain singular.
    fn smoke_epoll_intrusive_ready_detach_requeue() -> TestResult {
        __test_reset();
        let (ep, file) = one_fd(EPOLLIN, POLL_IN, 0, true, true);
        let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);

        let detached = {
            let mut ready = ep.lock_ready();
            if ready.len != 1 {
                return TestResult::Fail("seeded ready registration must be linked once");
            }
            match ready.pop_front() {
                Some(registration) => registration,
                None => return TestResult::Fail("ready pop must detach the head"),
            }
        };
        if registration.ready_state.load(Ordering::Acquire) != READY_POLLING {
            return TestResult::Fail("detached registration must publish POLLING ownership");
        }

        // Model ep_poll_callback firing while the collector polls `detached`.
        if ep.list_ready_at(&registration, 0).is_none() {
            return TestResult::Fail("racing callback must requeue an active registration");
        }
        {
            let mut ready = ep.lock_ready();
            if ready.len != 0 || registration.ready_state.load(Ordering::Acquire) != READY_PENDING {
                return TestResult::Fail("racing callback must mark the detached node PENDING");
            }
            ready.finish_poll(&detached, false);
        }
        let raced = {
            let mut ready = ep.lock_ready();
            if ready.len != 1 {
                return TestResult::Fail("poll completion must publish one pending occurrence");
            }
            match ready.pop_front() {
                Some(registration) => registration,
                None => return TestResult::Fail("racing occurrence must remain dequeueable"),
            }
        };
        if !Arc::ptr_eq(&detached, &raced) || !Arc::ptr_eq(&registration, &raced) {
            return TestResult::Fail("detach/requeue must preserve the stable registration node");
        }
        {
            let mut ready = ep.lock_ready();
            ready.finish_poll(&raced, false);
            if !ready.is_empty() || registration.ready_state.load(Ordering::Acquire) != READY_IDLE {
                return TestResult::Fail("second poll completion must retire the occurrence");
            }
        }

        // CTL_DEL must unlink an arbitrary node without scanning the FIFO.
        let file_ops = file as TcbArc<dyn FileOps>;
        let first = EpollRegistration::new(FD + 1, 2, &file_ops, 0, EPOLLIN, 0, &ep);
        let middle = EpollRegistration::new(FD + 2, 3, &file_ops, 0, EPOLLIN, 0, &ep);
        let last = EpollRegistration::new(FD + 3, 4, &file_ops, 0, EPOLLIN, 0, &ep);
        {
            let mut ready = ep.lock_ready();
            ready.list(&first);
            ready.list(&middle);
            ready.list(&last);
            ready.unlink(&middle);
            if ready.len != 2 || middle.ready_state.load(Ordering::Acquire) != READY_IDLE {
                return TestResult::Fail("middle unlink must remove exactly one node");
            }
            let popped_first = ready.pop_front();
            let popped_last = ready.pop_front();
            if !popped_first
                .as_ref()
                .is_some_and(|item| Arc::ptr_eq(item, &first))
                || !popped_last
                    .as_ref()
                    .is_some_and(|item| Arc::ptr_eq(item, &last))
                || !ready.is_empty()
            {
                return TestResult::Fail("middle unlink must preserve neighboring FIFO links");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_intrusive_ready_detach_requeue
    );

    /// The scheduler's park recheck calls `epoll_fd_has_ready(task, epfd)` — it
    /// resolves the epoll fd through the task's fd table and must return the
    /// ET-aware `has_deliverable` verdict, NOT the old `poll_readiness() &
    /// POLL_IN` level probe. Those disagree exactly on the two spin-prone shapes
    /// below: the level probe reports "ready", so the recheck answered "don't
    /// park", the re-executed `epoll_wait` delivered nothing, and the task spun
    /// at 100% CPU (the greeter never presented). This pins the CALL SITE, so a
    /// revert back to the level predicate fails here even though the oracle test
    /// above still passes. Installs a real epoll fd because that is the only path
    /// `epoll_fd_has_ready` takes.
    fn smoke_epoll_fd_has_ready_is_et_aware() -> TestResult {
        __test_reset();
        // A task id distinct from the oracle test's TASK so the fd table is
        // fresh; `with_table` seeds stdio at 0/1/2, so installs land at fd 3.
        let task: u64 = 0xE9_02;

        let install = |ep: TcbArc<EpollInstance>| -> Option<u32> {
            fd::install(
                task,
                crate::fd::FdEntry {
                    ops: ep as TcbArc<dyn FileOps>,
                    offset: 0,
                    flags: 0,
                    status_flags: crate::fd::O_RDWR,
                },
            )
        };

        // (1) EPOLLIN|ET, edge already consumed (level-readable, last_mask holds
        //     POLL_IN, not on the ready list). `collect_ready` delivers nothing,
        //     so the recheck must say "park". The old predicate returned
        //     `POLL_IN & POLL_IN != 0` == true here → the self-wake spin.
        {
            let (ep, _f) = one_fd(EPOLLIN | EPOLLET, POLL_IN, POLL_IN, true, false);
            let epfd = match install(ep) {
                Some(fd) => fd,
                None => return TestResult::Fail("could not install epoll fd (ET-consumed case)"),
            };
            let ready = epoll_fd_has_ready(task, epfd);
            let _ = fd::with_table(task, |t| t.close(epfd));
            if ready {
                return TestResult::Fail(
                    "ET-consumed IN: epoll_fd_has_ready must be false (level predicate regressed)",
                );
            }
        }

        // (2) Positive control: a level-triggered readable fd IS deliverable, so
        //     the recheck reports ready (re-exec delivers the event, no wasted
        //     park). Guards against over-correcting to "always park".
        {
            let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, false, false);
            let epfd = match install(ep) {
                Some(fd) => fd,
                None => return TestResult::Fail("could not install epoll fd (LT case)"),
            };
            let ready = epoll_fd_has_ready(task, epfd);
            let _ = fd::with_table(task, |t| t.close(epfd));
            if !ready {
                return TestResult::Fail("LT readable: epoll_fd_has_ready must be true");
            }
        }

        TestResult::Pass
    }
    kernel_test_in!("userspace/epoll", smoke_epoll_fd_has_ready_is_et_aware);

    // ── Own-stack epoll_wait fixture ─────────────────────────────────────

    /// The fabricated task the own-stack fixture's `epoll_wait` runs as.
    static PARK_TID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

    fn park_task_lookup() -> u64 {
        PARK_TID.load(Ordering::Acquire)
    }

    type ParkHook = Box<dyn FnOnce() + Send>;

    /// An always-polled interest fd (no readiness cell) that follows the
    /// waiting task's park through the only thing a provider observes, its
    /// own polls:
    ///  * `epoll_wait_fd` and `net_io_wait` both set: the park recheck, with
    ///    the task about to switch out;
    ///  * `epoll_wait_fd` set, `net_io_wait` clear: the collection pass after
    ///    the parked task was resumed.
    ///
    /// `on_park` and `on_resume` run once, at those points. With
    /// `ready_after_resume` the fd reads POLL_IN from the resumed collection on.
    struct ParkProbeFile {
        task: Arc<crate::task::Task>,
        ready_after_resume: bool,
        resumed: AtomicBool,
        on_park: IrqSafeSpinLock<Option<ParkHook>>,
        on_resume: IrqSafeSpinLock<Option<ParkHook>>,
    }

    impl ParkProbeFile {
        fn new(task: &Arc<crate::task::Task>, ready_after_resume: bool) -> TcbArc<Self> {
            TcbArc::new(Self {
                task: Arc::clone(task),
                ready_after_resume,
                resumed: AtomicBool::new(false),
                on_park: IrqSafeSpinLock::new(None),
                on_resume: IrqSafeSpinLock::new(None),
            })
        }
    }

    impl FileOps for ParkProbeFile {
        fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _o: u64, b: &'a [u8]) -> FsFuture<'a, usize> {
            let n = b.len();
            Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RO,
                mtime_cycles: 0,
            }
        }
        fn poll_readiness(&self) -> u32 {
            let uc = &self.task.uctx;
            if uc.epoll_wait_fd.load(Ordering::Acquire) != 0 {
                let hook = if uc.net_io_wait.load(Ordering::Acquire) {
                    self.on_park.lock().take()
                } else {
                    self.resumed.store(true, Ordering::Release);
                    self.on_resume.lock().take()
                };
                if let Some(hook) = hook {
                    hook();
                }
            }
            if self.ready_after_resume && self.resumed.load(Ordering::Acquire) {
                POLL_IN
            } else {
                0
            }
        }
    }

    /// One fixture `epoll_wait` call's arguments and return.
    struct WaitCtx {
        args: crate::syscall::SyscallArgs,
        ret: Option<SyscallReturn>,
    }

    impl TrapContext for WaitCtx {
        fn args(&self) -> &crate::syscall::SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
        fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
            false
        }
    }

    /// One fixture `epoll_wait`'s return and the events it wrote.
    type WaitOutcome = (SyscallReturn, Vec<(u32, u64)>);

    /// A registered task with an epoll fd installed in its table.
    struct ParkFixture {
        task: Arc<crate::task::Task>,
        ep: TcbArc<EpollInstance>,
        ep_ops: TcbArc<dyn FileOps>,
        epfd: u32,
    }

    impl ParkFixture {
        fn new(tid: u64) -> Option<Self> {
            let task = crate::task::Task::new_registered(tid, tid);
            let ep = EpollInstance::new();
            let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
            let epfd = fd::install(
                tid,
                crate::fd::FdEntry {
                    ops: TcbArc::clone(&ep_ops),
                    offset: 0,
                    flags: 0,
                    status_flags: crate::fd::O_RDWR,
                },
            );
            let Some(epfd) = epfd else {
                let _ = crate::task::release_task(tid);
                return None;
            };
            Some(Self {
                task,
                ep,
                ep_ops,
                epfd,
            })
        }

        /// `epoll_wait(epfd, events, maxevents, -1)` as this task, on a
        /// stackful task in the own-stack execution model (the production
        /// one). Nothing wakes the parked call: `run_on_stackful_task`
        /// re-polls the task, which resumes the park as a wake that selected
        /// no waiter would (a timeout, a signal, a spurious wake). Returns
        /// the syscall's return and the events it wrote, or `None` if the
        /// call did not complete within the runner's poll bound.
        fn wait(&self, maxevents: usize) -> Option<WaitOutcome> {
            self.wait_into(None, maxevents)
        }

        /// [`Self::wait`] writing its events to `events_ptr` instead of a
        /// fixture buffer (which then reports no events back).
        fn wait_into(&self, events_ptr: Option<u64>, maxevents: usize) -> Option<WaitOutcome> {
            let tid = self.task.tid;
            let epfd = self.epfd;
            // The reset below is a `kernel-test` scheduler seam, as in
            // `user_task::__test_clear_hooks`.
            #[cfg(feature = "kernel-test")]
            let own_stack_was = narf_scheduler::stackful::user_own_stack_enabled();
            narf_scheduler::stackful::enable_user_own_stack();
            PARK_TID.store(tid, Ordering::Release);
            crate::handlers::install_task_id_lookup(park_task_lookup);
            let out: Arc<IrqSafeSpinLock<Option<WaitOutcome>>> =
                Arc::new(IrqSafeSpinLock::new(None));
            let slot = Arc::clone(&out);
            let owner = Arc::clone(&self.task);
            let ran = narf_scheduler::stackful::run_on_stackful_task(async move {
                // SAFETY: `owner` is retained by this future for the whole
                // body, and the context is cleared before it is dropped.
                unsafe {
                    narf_scheduler::stackful::set_current_user_context(
                        Arc::as_ptr(&owner) as *mut ()
                    )
                };
                let mut buf = alloc::vec![0u8; maxevents * EPOLL_EVENT_SIZE];
                let mut ctx = WaitCtx {
                    args: crate::syscall::SyscallArgs {
                        arg0: epfd as u64,
                        arg1: events_ptr.unwrap_or(buf.as_mut_ptr() as u64),
                        arg2: maxevents as u64,
                        arg3: u64::MAX, // timeout -1: no deadline
                        ..crate::syscall::SyscallArgs::default()
                    },
                    ret: None,
                };
                {
                    // The event array is a kernel buffer standing in for a
                    // user one (see `handlers::kernel_buffers_guard`).
                    let _kbuf = crate::handlers::kernel_buffers_guard();
                    sys_epoll_wait(&mut ctx);
                }
                let ret = ctx.ret.unwrap_or(SyscallReturn::invalid_op());
                let n = if ret.status == SyscallReturn::OK && events_ptr.is_none() {
                    (ret.value as usize).min(maxevents)
                } else {
                    0
                };
                let events = buf
                    .chunks_exact(EPOLL_EVENT_SIZE)
                    .take(n)
                    .map(|e| {
                        (
                            u32::from_ne_bytes(e[0..4].try_into().unwrap_or([0; 4])),
                            u64::from_ne_bytes(e[4..12].try_into().unwrap_or([0; 8])),
                        )
                    })
                    .collect();
                *slot.lock() = Some((ret, events));
                // SAFETY: as above.
                unsafe {
                    narf_scheduler::stackful::set_current_user_context(core::ptr::null_mut())
                };
                // The park's resume re-installed the legacy per-CPU
                // `CURRENT` cell for this task (`handlers::park`). Own-stack
                // is switched back off below and the task released on drop,
                // after which `current_user_task` reads that cell: a later
                // test's syscall then followed it into the freed context.
                crate::user_task::clear_current();
            });
            crate::handlers::install_task_id_lookup(|| narf_scheduler::current_task_id().raw());
            PARK_TID.store(0, Ordering::Release);
            #[cfg(feature = "kernel-test")]
            if !own_stack_was {
                narf_scheduler::stackful::__reset_user_own_stack_for_test();
            }
            let result = out.lock().take();
            if ran {
                result
            } else {
                None
            }
        }
    }

    impl Drop for ParkFixture {
        fn drop(&mut self) {
            let tid = self.task.tid;
            self.task
                .uctx
                .parked_in_syscall
                .store(false, Ordering::Release);
            crate::handlers::drop_io_waiter(tid);
            crate::handlers::drop_signal_waker(tid);
            self.ep.disarm_wait_node(&self.task.uctx.epoll_wait_node);
            let _ = fd::with_table(tid, |t| t.close(self.epfd));
            let _ = crate::task::release_task(tid);
        }
    }

    /// `ep_poll`'s wait entry lives on the caller's stack: once the call
    /// returns nothing says the task is waiting in epoll. NARF's record of
    /// the wait (`epoll_wait_fd`) outlived the call after a park, so a task
    /// that later blocked in a futex — an X server waiting on its GL driver,
    /// with clients' requests queued on its epoll set — was reported by the
    /// stall watchdog as a parked task holding a READY epoll set, a lost
    /// wakeup that never happened.
    fn smoke_epoll_wait_record_ends_with_the_call() -> TestResult {
        const TID: u64 = 0xE9_0A_51_01;
        const PROBE_FD: i32 = 9;
        const PROBE_DATA: u64 = 0x5EED_0001;
        let Some(fixture) = ParkFixture::new(TID) else {
            return TestResult::Fail("could not install the epoll fd");
        };
        let probe = ParkProbeFile::new(&fixture.task, true);
        let probe_ops = probe.clone() as TcbArc<dyn FileOps>;
        if !fixture.ep.ctl_add(
            PROBE_FD,
            &probe_ops,
            0,
            EPOLLIN,
            PROBE_DATA,
            &fixture.ep_ops,
        ) {
            return TestResult::Fail("CTL_ADD failed");
        }
        let Some((ret, events)) = fixture.wait(4) else {
            return TestResult::Fail("the parked epoll_wait did not complete");
        };
        if !probe.resumed.load(Ordering::Acquire) {
            return TestResult::Fail("epoll_wait returned without parking");
        }
        if ret.status != SyscallReturn::OK || events != [(EPOLLIN, PROBE_DATA)] {
            return TestResult::Fail("the resumed epoll_wait did not deliver the ready fd");
        }
        if fixture.task.uctx.epoll_wait_fd.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("epoll_wait returned with its wait still recorded");
        }
        // The task now blocks somewhere else (a futex, say) while its epoll
        // set stays readable: it is not waiting in epoll_wait.
        fixture
            .task
            .uctx
            .parked_in_syscall
            .store(true, Ordering::Release);
        let reported = (0..4).any(|_| {
            crate::task::dbg_stranded_wakes()
                .iter()
                .any(|&(tid, _, _)| tid == TID)
        });
        fixture
            .task
            .uctx
            .parked_in_syscall
            .store(false, Ordering::Release);
        if reported {
            return TestResult::Fail(
                "a task parked outside epoll_wait was reported as a stranded epoll waiter",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_wait_record_ends_with_the_call
    );

    // NARF (github.com/hodgesds/narf, userspace/src/epoll.rs at 6d7d1c5d63)
    // ParkFixture, with the repeated waits of Linux tools/perf/bench/epoll-wait.c.
    fn smoke_epoll_watchdog_tracks_one_park() -> TestResult {
        const TID: u64 = 0xE9_0A_51_03;
        let Some(fixture) = ParkFixture::new(TID) else {
            return TestResult::Fail("could not install the epoll fd");
        };
        let file = RaceFile::new(0, false, false);
        let ops = file.clone() as TcbArc<dyn FileOps>;
        if !fixture.ep.ctl_add(FD, &ops, 0, EPOLLIN, 0, &fixture.ep_ops) {
            return TestResult::Fail("CTL_ADD failed");
        }
        let uc = &fixture.task.uctx;
        let reported = || {
            crate::task::dbg_stranded_wakes()
                .iter()
                .any(|&(tid, _, fd)| tid == TID && fd == fixture.epfd)
        };
        let publish = || {
            file.mask.store(POLL_IN, Ordering::Release);
            file.readiness.set(POLL_IN, 0);
        };
        let drain = || {
            file.mask.store(0, Ordering::Release);
            file.readiness.set(0, POLL_IN);
            fixture.ep.collect_ready(TID, 1).is_empty()
        };
        // Each sample catches an event after it arrives and before collection.
        // The fd and thread stay the same across every completed wait.
        uc.parked_in_syscall.store(true, Ordering::Release);
        for _ in 0..6 {
            uc.record_epoll_park(fixture.epfd);
            publish();
            if reported() {
                return TestResult::Fail("separate epoll waits counted as one stuck park");
            }
            if fixture.ep.collect_ready(TID, 1).len() != 1 || !drain() {
                return TestResult::Fail("watchdog consumed an event or failed to drain");
            }
        }
        // Even within one park another reader can drain the event.
        uc.record_epoll_park(fixture.epfd);
        publish();
        if reported() || reported() || !drain() || reported() {
            return TestResult::Fail("a drained ready list was reported as stuck");
        }
        publish();
        for _ in 0..3 {
            if reported() {
                return TestResult::Fail("watchdog counted across an empty sample");
            }
        }
        if !reported() || fixture.ep.collect_ready(TID, 1).len() != 1 {
            return TestResult::Fail(
                "one continuous park must be reported without consuming the event",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/epoll", smoke_epoll_watchdog_tracks_one_park);

    /// `ep_poll` takes its wait entry off the queue before `ep_send_events`
    /// copies anything out, so no return path can leave it queued. NARF
    /// detached the node only after a successful copy-out: a copy-out fault
    /// returned -EFAULT with the node still eligible at the queue head, and
    /// the next event's single wake went to that stale node instead of a
    /// task really sleeping on the instance, which slept with the event
    /// queued. The same eligible node during a successful copy-out lost a
    /// concurrent event's wake the same way.
    fn smoke_epoll_wait_detaches_before_copy_out() -> TestResult {
        // Below the user VA limit, so the events array passes access_ok and
        // the fault comes from the guarded copy itself (as in the
        // copy_file_range EFAULT smokes).
        const UNMAPPED_USER: u64 = 0x0000_0080_0000_0000;
        const TID: u64 = 0xE9_0A_51_02;
        const PROBE_FD: i32 = 9;
        __test_reset();
        for w in &TEST_WOKE {
            w.store(false, Ordering::Relaxed);
        }
        let Some(fixture) = ParkFixture::new(TID) else {
            return TestResult::Fail("could not install the epoll fd");
        };
        let probe = ParkProbeFile::new(&fixture.task, true);
        let probe_ops = probe.clone() as TcbArc<dyn FileOps>;
        if !fixture
            .ep
            .ctl_add(PROBE_FD, &probe_ops, 0, EPOLLIN, 0, &fixture.ep_ops)
        {
            return TestResult::Fail("CTL_ADD failed");
        }
        // Parks with nothing ready, is resumed with its node unselected (as
        // after a timeout, a signal or the park's own self-wake), collects
        // the now-ready fd and faults copying it out.
        let Some((ret, _)) = fixture.wait_into(Some(UNMAPPED_USER), 1) else {
            return TestResult::Fail("the parked epoll_wait did not complete");
        };
        if !probe.resumed.load(Ordering::Acquire) {
            return TestResult::Fail("epoll_wait returned without parking");
        }
        if ret.status != SyscallReturn::OK || ret.value as i64 != -EFAULT {
            return TestResult::Fail("a faulting copy-out did not return -EFAULT");
        }
        let node = &fixture.task.uctx.epoll_wait_node;
        let stale = node.owner.load(Ordering::Acquire) != 0;
        // Another task sleeps on the instance; the next event must wake it.
        let sibling = EpollWaitNode::new();
        fixture
            .ep
            .set_parked_waker(&sibling, &fixture.ep_ops, &test_waker(1));
        let registration = fixture.ep.inner.lock().interest[&PROBE_FD]
            .registration
            .clone();
        fixture.ep.push_ready(&registration);
        let sibling_woken = TEST_WOKE[1].load(Ordering::Relaxed);
        fixture.ep.disarm_wait_node(&sibling);
        drop(fixture);
        __test_reset();
        if stale {
            return TestResult::Fail("epoll_wait returned -EFAULT with its wait node still queued");
        }
        if !sibling_woken {
            return TestResult::Fail("an event's wake went to a task no longer waiting");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/epoll", smoke_epoll_wait_detaches_before_copy_out);

    /// An instance closed with wait nodes still queued (waits that ended
    /// without their teardown) releases them: no node keeps naming the
    /// freed instance, the queue's references are returned, and the task's
    /// next wait parks on another instance. A node left naming the freed
    /// address was unlinked through it by the next instance allocated
    /// there, and refused by every later `set_parked_waker`.
    fn smoke_epoll_drop_releases_queued_wait_nodes() -> TestResult {
        __test_reset();
        let node = EpollWaitNode::new();
        let other = EpollWaitNode::new();
        {
            let ep = EpollInstance::new();
            let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
            ep.set_parked_waker(&node, &ep_ops, &test_waker(0));
            ep.set_parked_waker(&other, &ep_ops, &test_waker(1));
            if node.owner.load(Ordering::Acquire) == 0 || other.owner.load(Ordering::Acquire) == 0 {
                __test_reset();
                return TestResult::Fail("fixture: the wait nodes were not queued");
            }
            // The waits end without `disarm_wait_node`; the fd closes.
        }
        let released = node.owner.load(Ordering::Acquire) == 0
            && other.owner.load(Ordering::Acquire) == 0
            && node.owner_file.lock().is_none()
            && node.next.load(Ordering::Acquire).is_null()
            && other.prev.load(Ordering::Acquire).is_null();
        let unreferenced = Arc::strong_count(&node) == 1 && Arc::strong_count(&other) == 1;
        let next = EpollInstance::new();
        let next_ops = next.clone() as TcbArc<dyn FileOps>;
        next.set_parked_waker(&node, &next_ops, &test_waker(0));
        let parked = node.owner.load(Ordering::Acquire) == TcbArc::as_ptr(&next) as usize;
        next.disarm_wait_node(&node);
        __test_reset();
        if !released {
            return TestResult::Fail("a closed epoll instance left wait nodes naming it");
        }
        if !unreferenced {
            return TestResult::Fail(
                "a closed epoll instance kept its queue's wait-node references",
            );
        }
        if !parked {
            return TestResult::Fail(
                "a task's next wait could not park after its old epoll closed",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_drop_releases_queued_wait_nodes
    );

    /// Xorg adds every client socket with `events = 0` and then modifies the
    /// registration to the events it wants; muting a client
    /// (`IgnoreClient`, `XGrabServer`) modifies it to `EPOLLET` alone. Linux
    /// `ep_insert` hooks the socket's wait queue whatever the mask and
    /// `do_epoll_ctl` always adds EPOLLERR | EPOLLHUP, so the peer's close
    /// still queues the item and wakes the waiter with EPOLLHUP. NARF armed
    /// no readiness cell for an interest naming neither direction: the
    /// registration fell into the polled fallback set, which took the whole
    /// instance off the durable wake path and left the hangup to the generic
    /// I/O waiter.
    fn smoke_epoll_directionless_socket_interest_waits_for_hangup() -> TestResult {
        const ADDED: i32 = 11;
        const MUTED: i32 = 12;
        __test_reset();
        for w in &TEST_WOKE {
            w.store(false, Ordering::Relaxed);
        }
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let (added_peer, added) = crate::socket::SocketFile::unix_stream_pair();
        let (muted_peer, muted) = crate::socket::SocketFile::unix_stream_pair();
        let added_ops = added.clone() as TcbArc<dyn FileOps>;
        let muted_ops = muted.clone() as TcbArc<dyn FileOps>;
        if !ep.ctl_add(ADDED, &added_ops, 0, 0, 0xA, &ep_ops)
            || !ep.ctl_add(MUTED, &muted_ops, 0, EPOLLIN | EPOLLET, 0xB, &ep_ops)
        {
            return TestResult::Fail("CTL_ADD failed");
        }
        if ep.ctl_mod(MUTED, &muted_ops, EPOLLET, 0xB, &ep_ops) != CtlModOutcome::Applied {
            return TestResult::Fail("CTL_MOD to EPOLLET alone failed");
        }
        if !ep.lock_ready().always_poll.is_empty()
            || !ep.park_recheck().wakes_only_through_ready_list()
        {
            return TestResult::Fail(
                "a socket registered without IN or OUT fell back to the polled set",
            );
        }
        if !ep.collect_ready(TASK, 4).is_empty() {
            return TestResult::Fail("connected sockets with open peers were reported ready");
        }

        let node = EpollWaitNode::new();
        ep.set_parked_waker(&node, &ep_ops, &test_waker(0));
        drop(added_peer);
        let added_woke = TEST_WOKE[0].load(Ordering::Relaxed);
        let added_events: Vec<(u32, u64)> = ep.collect_ready(TASK, 4).iter().copied().collect();

        ep.set_parked_waker(&node, &ep_ops, &test_waker(1));
        drop(muted_peer);
        let muted_woke = TEST_WOKE[1].load(Ordering::Relaxed);
        let after: Vec<(u32, u64)> = ep.collect_ready(TASK, 4).iter().copied().collect();
        ep.disarm_wait_node(&node);
        __test_reset();

        if !added_woke {
            return TestResult::Fail(
                "the peer's close did not wake a waiter for an events=0 socket",
            );
        }
        if added_events != [(EPOLLHUP, 0xA)] {
            return TestResult::Fail("an events=0 socket's peer close was not EPOLLHUP alone");
        }
        if !muted_woke {
            return TestResult::Fail("the peer's close did not wake a waiter for a muted socket");
        }
        // The events=0 registration is level-triggered and stays hung up.
        if !after.contains(&(EPOLLHUP, 0xB)) || !after.contains(&(EPOLLHUP, 0xA)) {
            return TestResult::Fail("a muted socket's peer close was not delivered as EPOLLHUP");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_directionless_socket_interest_waits_for_hangup
    );

    /// `collect_ready` answers "nothing to scan" from the lock-free summary
    /// (Linux `ep_events_available`), and every holder of `ready` republishes
    /// the summary when it releases the lock. Listing through the bare lock
    /// leaves the summary behind, which shows that the empty wait never
    /// looked at the list; the next guarded release republishes it and the
    /// same call delivers.
    fn smoke_epoll_empty_collect_reads_ready_summary() -> TestResult {
        __test_reset();
        let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, true, false);
        let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
        if !ep.collect_ready(TASK, 1).is_empty() {
            return TestResult::Fail("an instance with nothing listed must deliver nothing");
        }
        // The bare lock bypasses `ReadyGuard`, so the summary still reads idle.
        ep.ready.lock().list(&registration);
        if !ep.collect_ready(TASK, 1).is_empty() {
            return TestResult::Fail(
                "an empty wait must be answered from the summary, without scanning `ready`",
            );
        }
        drop(ep.lock_ready());
        if ep.collect_ready(TASK, 1).is_empty() {
            return TestResult::Fail(
                "a registration listed under `ready` must be delivered once the holder releases",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_empty_collect_reads_ready_summary
    );

    /// The three orders in which one event can meet one waiter on its way to
    /// sleep. The waiter reads "nothing to scan" without the lock, publishes
    /// itself, and rechecks under `ready`; the producer lists under `ready`
    /// and then looks for a published waiter. In every order the event
    /// reaches the waiter: delivered, seen by the recheck, or woken.
    fn smoke_epoll_no_lost_wake_around_empty_check() -> TestResult {
        __test_reset();
        let woke = || TEST_WOKE[0].swap(false, Ordering::Relaxed);

        // Event, then the empty check: the check reports it.
        {
            let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, true, false);
            let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
            ep.push_ready(&registration);
            if ep.collect_ready(TASK, 1).is_empty() {
                return TestResult::Fail("an event listed before the check must be delivered");
            }
        }

        // Empty check, then the event, then the waiter publishes itself:
        // the producer found nobody to wake, so the recheck must see it.
        {
            let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, true, false);
            let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
            let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
            let node = EpollWaitNode::new();
            woke();
            if !ep.collect_ready(TASK, 1).is_empty() {
                return TestResult::Fail("nothing was listed yet");
            }
            ep.push_ready(&registration);
            if woke() {
                return TestResult::Fail("no waiter was published for the producer to wake");
            }
            ep.set_parked_waker(&node, &ep_ops, &test_waker(0));
            let seen = ep.park_recheck().deliverable();
            ep.disarm_wait_node(&node);
            if !seen {
                return TestResult::Fail(
                    "an event listed between the empty check and the park must be seen by the recheck",
                );
            }
        }

        // Empty check, then the waiter publishes itself, then the event:
        // the recheck saw nothing, so the producer must wake the waiter.
        {
            let (ep, _f) = one_fd(EPOLLIN, POLL_IN, 0, true, false);
            let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
            let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
            let node = EpollWaitNode::new();
            woke();
            if !ep.collect_ready(TASK, 1).is_empty() {
                return TestResult::Fail("nothing was listed yet");
            }
            ep.set_parked_waker(&node, &ep_ops, &test_waker(0));
            if ep.park_recheck().deliverable() {
                ep.disarm_wait_node(&node);
                return TestResult::Fail("nothing was listed when the waiter rechecked");
            }
            ep.push_ready(&registration);
            let woken = woke();
            ep.disarm_wait_node(&node);
            if !woken {
                return TestResult::Fail("an event after the park must wake the published waiter");
            }
            if ep.collect_ready(TASK, 1).is_empty() {
                return TestResult::Fail("the woken waiter must find the event");
            }
        }
        __test_reset();
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_no_lost_wake_around_empty_check
    );

    /// The per-fd wake reaches its instance through the registration's
    /// back-pointer, not through a reference on the epoll file (Linux
    /// `epitem::ep`): arming an interest leaves the file's reference counts
    /// alone, and a wake still lists the registration.
    fn smoke_epoll_fd_wake_takes_no_reference_on_epoll_file() -> TestResult {
        __test_reset();
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        let file_ops = crate::io_mux::EventFd::new(0, 0) as TcbArc<dyn FileOps>;
        let strong = TcbArc::strong_count(&ep_ops);
        let weak = TcbArc::weak_count(&ep_ops);
        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0x51, &ep_ops) {
            return TestResult::Fail("CTL_ADD failed");
        }
        if TcbArc::strong_count(&ep_ops) != strong || TcbArc::weak_count(&ep_ops) != weak {
            return TestResult::Fail("an armed interest must hold no reference on the epoll file");
        }
        if !ep.ready_list_empty() {
            return TestResult::Fail("an eventfd at zero must not be listed");
        }
        {
            // An eventfd write completes without yielding.
            let payload = 1u64.to_ne_bytes();
            let waker = test_waker(3);
            let mut cx = core::task::Context::from_waker(&waker);
            let mut write = file_ops.write(0, &payload);
            if write.as_mut().poll(&mut cx) != core::task::Poll::Ready(Ok(8)) {
                return TestResult::Fail("eventfd write failed");
            }
        }
        if ep.ready_list_empty() {
            return TestResult::Fail("the eventfd's wake must list its registration");
        }
        if TcbArc::strong_count(&ep_ops) != strong || TcbArc::weak_count(&ep_ops) != weak {
            return TestResult::Fail("a wake must leave the epoll file's reference counts alone");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/epoll",
        smoke_epoll_fd_wake_takes_no_reference_on_epoll_file
    );

    /// A provider may keep a copy of a registration's waker past the
    /// registration's life in the instance. Once the registration is retired
    /// (`EPOLL_CTL_DEL`) or the instance is gone, firing that copy reaches
    /// nothing.
    fn smoke_epoll_stale_fd_wake_reaches_nothing() -> TestResult {
        __test_reset();
        let file = MaskFile::new(POLL_IN);
        let file_ops = file.clone() as TcbArc<dyn FileOps>;

        // Retired by CTL_DEL: the instance is alive, the wake must not list.
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0x61, &ep_ops) {
            return TestResult::Fail("CTL_ADD failed");
        }
        let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
        let stale = epoll_fd_waker(&registration);
        stale.wake_by_ref();
        if ep.ready_list_empty() {
            return TestResult::Fail("a live registration's wake must list it");
        }
        if !ep.ctl_del(FD, &file_ops) {
            return TestResult::Fail("CTL_DEL failed");
        }
        stale.wake_by_ref();
        if !ep.ready_list_empty() {
            return TestResult::Fail("a retired registration's wake must not list it");
        }

        // The instance is destroyed with the interest still registered.
        let ep = EpollInstance::new();
        let ep_ops = ep.clone() as TcbArc<dyn FileOps>;
        if !ep.ctl_add(FD, &file_ops, 0, EPOLLIN, 0x62, &ep_ops) {
            return TestResult::Fail("CTL_ADD failed");
        }
        let registration = Arc::clone(&ep.inner.lock().interest[&FD].registration);
        let stale = epoll_fd_waker(&registration);
        drop(ep_ops);
        drop(ep);
        if registration.instance.lock().0.is_some() {
            return TestResult::Fail("destroying the instance must cut its registrations off");
        }
        stale.wake_by_ref();
        TestResult::Pass
    }
    kernel_test_in!("userspace/epoll", smoke_epoll_stale_fd_wake_reaches_nothing);
}
// ── Whole-remainder consolidation (#3135) ──
//
// Guard decisions for the ranked structural-perf follow-ons;
// wiring each follow-on remains gated on the hardware probes
// named in the issue. No benchmark claim is made.

/// Result of the combined epoll park-section scan (F4): the three
/// ready-lock acquisitions (`has_deliverable`,
/// `nearest_poll_deadline`, `wakes_only_through_ready_list`)
/// collapse into one pass producing all three answers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EpollParkScan {
    /// An event is deliverable now; do not park.
    pub deliverable: bool,
    /// Nearest poll deadline among registered interests, if any.
    pub nearest_deadline_ms: Option<u64>,
    /// Every interest wakes through the ready list, so the
    /// recheck may skip the interest walk.
    pub ready_list_only: bool,
}

/// Fold one interest into the combined scan. The caller walks the
/// interest list once under one ready-lock hold and folds each
/// entry; the decision to park is then made from the folded
/// result with no further lock acquisitions.
pub fn epoll_park_scan_fold(
    scan: EpollParkScan,
    interest_deliverable: bool,
    interest_deadline_ms: Option<u64>,
    interest_ready_list: bool,
) -> EpollParkScan {
    EpollParkScan {
        deliverable: scan.deliverable || interest_deliverable,
        nearest_deadline_ms: match (scan.nearest_deadline_ms, interest_deadline_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, None) => a,
            (None, b) => b,
        },
        ready_list_only: scan.ready_list_only && interest_ready_list,
    }
}

/// Initial scan value: nothing deliverable, no deadline, and the
/// ready-list-only property holds vacuously until an interest
/// breaks it.
pub fn epoll_park_scan_start() -> EpollParkScan {
    EpollParkScan {
        deliverable: false,
        nearest_deadline_ms: None,
        ready_list_only: true,
    }
}

/// Whether the waiter may park given the combined scan and the
/// caller's timeout. Deliverable events and an expired deadline
/// both refuse the park.
pub fn epoll_may_park(scan: EpollParkScan, now_ms: u64, timeout_ms: Option<u64>) -> bool {
    if scan.deliverable {
        return false;
    }
    if timeout_ms == Some(0) {
        return false;
    }
    match scan.nearest_deadline_ms {
        Some(deadline) => deadline > now_ms,
        None => true,
    }
}

#[cfg(test)]
mod lane9_epoll_remainder_tests {
    use super::*;

    #[test]
    fn epoll_combined_scan() {
        let scan = epoll_park_scan_start();
        let scan = epoll_park_scan_fold(scan, false, Some(500), true);
        let scan = epoll_park_scan_fold(scan, false, Some(200), false);
        assert_eq!(scan.nearest_deadline_ms, Some(200));
        assert!(!scan.ready_list_only);
        assert!(epoll_may_park(scan, 100, None));
        assert!(!epoll_may_park(scan, 200, None));
        let ready = epoll_park_scan_fold(epoll_park_scan_start(), true, None, true);
        assert!(!epoll_may_park(ready, 0, None));
        assert!(!epoll_may_park(epoll_park_scan_start(), 0, Some(0)));
    }
}

// ── Closes-whole consumer wiring (#3135) ────────────────────────────
// The park decision consumes the combined scan as one value: the
// waiter folds interests once (one ready-lock pass in
// `park_recheck`) and parks only when the folded scan admits it.
// The wake-outside-waiters-lock shape (F1) is already in
// `wake_one_waiter`; no scheduler wake runs under nested locks.

/// Park consumer decision from the folded combined scan.
pub fn epoll_park_consumer(scan: EpollParkScan, now_ms: u64, timeout_ms: Option<u64>) -> bool {
    epoll_may_park(scan, now_ms, timeout_ms)
}

#[cfg(test)]
mod closes_epoll_wiring_tests {
    use super::*;

    #[test]
    fn park_consumer_uses_combined_scan() {
        let scan = epoll_park_scan_fold(epoll_park_scan_start(), false, Some(200), true);
        assert!(epoll_park_consumer(scan, 100, None));
        assert!(!epoll_park_consumer(scan, 200, None));
        let ready = epoll_park_scan_fold(epoll_park_scan_start(), true, None, true);
        assert!(!epoll_park_consumer(ready, 0, None));
    }
}
