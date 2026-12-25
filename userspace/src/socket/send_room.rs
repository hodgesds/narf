// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/unix/af_unix.c (unix_dgram_sendmsg,
// unix_writable, unix_write_space, unix_dgram_peer_wake_me), net/core/sock.c
// (sock_alloc_send_pskb, sock_wfree), mm/memcontrol.c (consume_stock,
// refill_stock)
// Linux kernel credits: see LICENSES.md.

//! Room to send, for the sockets that put a message straight into the queue of
//! another socket: AF_UNIX datagrams and AF_NETLINK.
//!
//! A queued message is charged to its sender (`sk_wmem_alloc`) until it is
//! received or discarded, and a sender with `sk_sndbuf` charged has to wait.
//! It also waits while the receiver's own queue is full. For both it sleeps on
//! the cell of its [`SendRoom`].
//!
//! Tasks that share a socket may wait for different things there, so the level
//! of the cell, which is what `poll` reports, says nothing to a send that
//! failed. That one goes by wakes, as a sleeper on a Linux wait queue does:
//!
//! - Whatever may let a send go on is a wake: messages received down to a
//!   quarter of `sk_sndbuf`, a receiver with room again or gone, another peer,
//!   a shutdown. It wakes all that sleep on the cell and gets a number.
//! - A send reads the last number ([`SendRoom::last_wake`]) before it looks at
//!   anything, so it sees all that led to a wake up to that one. If it finds no
//!   room it keeps the number ([`SendRoom::note_failed_send`]), and once queued
//!   on the cell it does not sleep if there was a later wake
//!   ([`SendRoom::failed_send_may_retry`]).
//! - A send that fails is no wake, and leaves the charge as it was. So tasks
//!   that all find no room do not wake each other.
//! - What a wake is about is changed before the wake, and for a receiver's
//!   queue under the lock under which a sender finds it full and is added to
//!   the [`SendWaiters`]. (AF_NETLINK looks once more after that instead.)

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU64, Ordering};
use narf_filesystem::{POLL_OUT, POLL_WRNORM};
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;

use crate::perf_event::KernelCharge;

pub(super) const WRITABLE: u32 = POLL_OUT | POLL_WRNORM;

/// The number of the last wake of any [`SendRoom`]. Never 0.
static LAST_WAKE: AtomicU64 = AtomicU64::new(1);

/// The sending side of a socket. Messages on their way keep it alive.
pub(super) struct SendRoom {
    inner: IrqSafeSpinLock<Inner>,
    /// `POLL_OUT` while a poll finds room.
    cell: Readiness,
}

struct Inner {
    /// `sk_wmem_alloc`.
    wmem: usize,
    /// `sk_sndbuf`.
    sndbuf: usize,
    /// A poll found the queue of the connected peer full.
    peer_full: bool,
    /// What the cell says.
    open: bool,
    /// The number of the last wake here.
    woken: u64,
}

impl Inner {
    /// `unix_writable`.
    fn writable(&self) -> bool {
        self.wmem.saturating_mul(4) <= self.sndbuf
    }

    /// `sock_alloc_send_pskb`: until all of `sk_sndbuf` is charged. The last
    /// message may go beyond it.
    fn has_room(&self) -> bool {
        self.wmem < self.sndbuf
    }
}

impl SendRoom {
    pub(super) fn new(sndbuf: usize) -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Inner {
                wmem: 0,
                sndbuf,
                peer_full: false,
                open: true,
                woken: 0,
            }),
            cell: Readiness::new(WRITABLE),
        }
    }

    pub(super) fn cell(&self) -> &Readiness {
        &self.cell
    }

    /// Change the state and make the cell follow it, in one hold of the lock
    /// so that the last change is the one the cell shows. It is a wake if
    /// `wake` says so or if the socket became writable.
    fn update(&self, wake: bool, change: impl FnOnce(&mut Inner)) {
        let mut inner = self.inner.lock();
        let writable = inner.writable();
        change(&mut inner);
        let wake = wake || (!writable && inner.writable());
        let open = inner.writable() && !inner.peer_full;
        if wake {
            inner.woken = LAST_WAKE.fetch_add(1, Ordering::AcqRel) + 1;
            self.cell.set_event(WRITABLE, 0, WRITABLE);
        }
        // Also after a wake for sends that a poll knows nothing of.
        if !open && (wake || inner.open) {
            self.cell.set(0, WRITABLE);
        }
        inner.open = open;
    }

    /// Whether a message can be charged. Only a look ahead, before the receiver
    /// is known; [`Self::charge`] decides.
    pub(super) fn has_room(&self) -> bool {
        self.inner.lock().has_room()
    }

    /// Charge a message of `truesize` that is about to be queued, if there is
    /// room. A send must not fail after this. `memory` is what its cgroup has
    /// been charged for it.
    pub(super) fn charge(
        self: &Arc<Self>,
        truesize: usize,
        memory: KernelCharge,
    ) -> Option<WmemCharge> {
        let mut charged = false;
        self.update(false, |inner| {
            charged = inner.has_room();
            if charged {
                inner.wmem += truesize;
            }
        });
        charged.then(|| WmemCharge {
            room: self.clone(),
            truesize,
            _memory: memory,
        })
    }

    /// `sk_wmem_alloc_get`.
    pub(super) fn charged(&self) -> usize {
        self.inner.lock().wmem
    }

    /// `unix_writable`: a quarter of `sk_sndbuf` is charged at most.
    pub(super) fn writable(&self) -> bool {
        self.inner.lock().writable()
    }

    pub(super) fn set_sndbuf(&self, sndbuf: usize) {
        self.update(false, |inner| inner.sndbuf = sndbuf);
    }

    /// A poll found the queue of the connected peer full, and this room is in
    /// its [`SendWaiters`].
    pub(super) fn close_for_peer(&self) {
        self.update(false, |inner| inner.peer_full = true);
    }

    /// A receiver has room again or is gone, or a send that waits has another
    /// reason to look again.
    pub(super) fn wake(&self) {
        self.update(true, |inner| inner.peer_full = false);
    }

    /// The calling task's send, begun when `last_wake` was the last one, found
    /// no room.
    pub(super) fn note_failed_send(last_wake: u64) {
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: the live context of the task executing this system call;
            // only an atomic is touched.
            let uc = unsafe { &*uctx };
            uc.send_failed_after_wake
                .store(last_wake, Ordering::Release);
        }
    }

    pub(super) fn last_wake() -> u64 {
        LAST_WAKE.load(Ordering::Acquire)
    }

    /// Whether there was a wake here after the one with the number `wake`.
    pub(super) fn woken_since(&self, wake: u64) -> bool {
        self.inner.lock().woken > wake
    }

    /// For a task that is queued on the cell and about to sleep: whether there
    /// was a wake since its send began. `None` if no send failed.
    pub(super) fn failed_send_may_retry(&self) -> Option<bool> {
        let uctx = crate::user_task::current_user_task()?;
        // SAFETY: as in `note_failed_send`.
        let uc = unsafe { &*uctx };
        let noted = uc.send_failed_after_wake.swap(0, Ordering::AcqRel);
        (noted != 0).then(|| self.woken_since(noted))
    }
}

/// The charge of one queued message, given back when it goes (`sock_wfree`).
pub(crate) struct WmemCharge {
    room: Arc<SendRoom>,
    truesize: usize,
    _memory: KernelCharge,
}

impl Drop for WmemCharge {
    fn drop(&mut self) {
        self.room.update(false, |inner| inner.wmem -= self.truesize);
    }
}

/// The memory that the cgroups of the senders have been charged for what waits
/// in one direction of a connected pair. It is charged in batches, so that few
/// messages need a charge of their own, and is never less than what waits. The
/// oldest batch is given back first, as messages are received.
#[derive(Default)]
pub(super) struct MemoryStock {
    charges: VecDeque<(KernelCharge, usize)>,
    /// Sum of `charges`.
    bytes: usize,
}

/// What a [`MemoryStock`] has to be charged with: the bytes that it lacks, and
/// how many to ask for.
#[derive(Clone, Copy)]
pub(super) struct MemoryNeed {
    least: usize,
    batch: usize,
}

impl MemoryNeed {
    /// Charge the cgroup of the calling task. `None` if it may not have as
    /// much. No lock may be held here, since this may give up page cache of the
    /// cgroup.
    #[cold]
    #[inline(never)]
    pub(super) fn charge(self) -> Option<(KernelCharge, usize)> {
        let charge = |bytes: usize| Some((KernelCharge::current(bytes as u64)?, bytes));
        charge(self.batch).or_else(|| {
            (self.least < self.batch)
                .then(|| charge(self.least))
                .flatten()
        })
    }
}

impl MemoryStock {
    /// The first batch, which an empty queue keeps: a message of a page fits.
    const KEPT: usize = 8192;
    const BATCH: usize = 32 * 1024;

    /// What is missing for `queued` bytes, for [`MemoryNeed::charge`] and then
    /// [`Self::add`].
    #[inline]
    pub(super) fn need(&self, queued: usize) -> Option<MemoryNeed> {
        let least = queued.saturating_sub(self.bytes);
        (least != 0).then(|| MemoryNeed {
            least,
            batch: if self.bytes == 0 && least <= Self::KEPT {
                Self::KEPT
            } else {
                least.next_multiple_of(Self::BATCH)
            },
        })
    }

    /// `false`, with nothing charged, if there is no memory to note it.
    pub(super) fn add(&mut self, charge: (KernelCharge, usize)) -> bool {
        if self.charges.try_reserve(1).is_err() {
            return false;
        }
        self.bytes += charge.1;
        self.charges.push_back(charge);
        true
    }

    /// Give back what `queued` bytes do not need.
    #[inline]
    pub(super) fn trim(&mut self, queued: usize) {
        while self.bytes > Self::KEPT {
            let oldest = self.charges.front().map_or(0, |(_, bytes)| *bytes);
            if oldest == 0 || self.bytes - oldest < queued {
                break;
            }
            self.bytes -= oldest;
            self.charges.pop_front();
        }
    }
}

/// Senders that found the queue of a socket full (`unix_sock::peer_wait`,
/// `netlink_sock::wait`). They are woken when it has room and when it goes.
/// Whoever finds the queue full adds the sender in the same hold of the lock
/// under which messages leave it, or looks at the queue again afterwards.
#[derive(Default)]
pub(super) struct SendWaiters {
    /// By address. An entry keeps the address from being used again.
    rooms: BTreeMap<usize, Weak<SendRoom>>,
    /// Look for entries of closed sockets when there are this many.
    sweep_at: usize,
}

impl SendWaiters {
    /// `room` waits here.
    pub(super) fn add(&mut self, room: &Arc<SendRoom>) {
        if self.rooms.len() >= self.sweep_at {
            self.rooms.retain(|_, room| room.strong_count() != 0);
            self.sweep_at = self.rooms.len() * 2 + 16;
        }
        self.rooms
            .insert(Arc::as_ptr(room) as usize, Arc::downgrade(room));
    }

    pub(super) fn wake(&mut self) {
        while let Some((_, room)) = self.rooms.pop_first() {
            if let Some(room) = room.upgrade() {
                room.wake();
            }
        }
    }
}

impl Drop for SendWaiters {
    fn drop(&mut self) {
        self.wake();
    }
}

/// `SKB_MAX_ALLOC`: what `unix_dgram_sendmsg` puts in the head of an skb.
const SKB_MAX_ALLOC: usize = (4096 << 2) - super::SKB_SHINFO_SIZE;

/// `MAX_SKB_FRAGS * PAGE_SIZE`.
const SKB_MAX_FRAGS: usize = 17 * 4096;

/// The `truesize` of an AF_UNIX datagram or seqpacket record of `len` bytes
/// (`unix_dgram_sendmsg`): past the first 16 KiB it is in whole pages, as far
/// as an skb has room for them.
pub(super) fn dgram_truesize(len: usize) -> usize {
    let paged = len.saturating_sub(SKB_MAX_ALLOC).min(SKB_MAX_FRAGS);
    super::skb_truesize(len - paged, paged)
}
