// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/netlink/af_netlink.c
// (netlink_attachskb, netlink_broadcast_deliver, netlink_overrun,
// netlink_rcv_wake, netlink_dump, netlink_rcv_skb)
// Linux kernel credits: see LICENSES.md.

//! What waits to be received on an AF_NETLINK socket: messages of other
//! sockets, and the kernel's replies and events. All of it is charged against
//! the receiver's `SO_RCVBUF`.

use super::{
    skb_truesize, SockError, SocketFile, SocketState, AF_NETLINK, NETLINK_NETFILTER,
    NETLINK_SOCKETS,
};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::Cell;
use core::sync::atomic::Ordering;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_net::netlink_netfilter::{Dump, Sender};
use narf_scheduler::narf_time;

const NLMSG_HDRLEN: usize = 16;
const NLM_F_MULTI: u16 = 2;
const NLMSG_DONE: u16 = 3;

/// `NFNL_MSG_BATCH_BEGIN` (`include/uapi/linux/netfilter/nfnetlink.h`).
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;

/// The type and flags of the first message in `bytes`.
fn type_and_flags(bytes: &[u8]) -> (u16, u16) {
    match bytes {
        [_, _, _, _, t0, t1, f0, f1, ..] => (
            u16::from_ne_bytes([*t0, *t1]),
            u16::from_ne_bytes([*f0, *f1]),
        ),
        _ => (0, 0),
    }
}

/// The messages of one datagram, one at a time as `netlink_rcv_skb` handles
/// them, so that the replies to one are charged before the next is looked at.
/// What does not start with a valid header comes as it is, for the protocol to
/// judge. So does the rest from the start of an nfnetlink batch, which the
/// protocol handles as a whole, if `batches` says so.
pub(super) fn requests(datagram: &[u8], batches: bool) -> impl Iterator<Item = &[u8]> {
    let mut rest = datagram;
    core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let len = match rest.first_chunk::<4>() {
            Some(len) if rest.len() >= NLMSG_HDRLEN => u32::from_ne_bytes(*len) as usize,
            _ => 0,
        };
        let whole = len < NLMSG_HDRLEN
            || len > rest.len()
            || (batches && type_and_flags(rest).0 == NFNL_MSG_BATCH_BEGIN);
        let end = if whole {
            rest.len()
        } else {
            len.next_multiple_of(4).min(rest.len())
        };
        let (request, others) = rest.split_at(end);
        rest = others;
        Some(request)
    })
}

/// The listing that a socket is reading (`nlk->cb_running`).
#[derive(Debug)]
pub(super) enum RunningDump {
    None,
    /// A task makes its next messages (`nlk->nl_cb_mutex`).
    Busy,
    /// It goes on when the socket has room.
    Waiting(Box<Dump>),
}

/// The calling task and the netfilter socket that it uses, for the time of one
/// request or datagram.
pub(super) struct CurrentTask<'a> {
    socket: &'a SocketFile,
    /// When it last had a scheduling point, in monotonic ns.
    rested: Cell<u64>,
    killed: Cell<bool>,
}

impl<'a> CurrentTask<'a> {
    /// How long it works on between two scheduling points.
    const SLICE_NS: u64 = 1_000_000;

    pub(super) fn new(socket: &'a SocketFile) -> Self {
        Self {
            socket,
            rested: Cell::new(narf_time::monotonic_ns()),
            killed: Cell::new(false),
        }
    }

    /// The netfilter sockets of the socket's namespace in `group`.
    fn members(&self, group: u32) -> Vec<Arc<SocketFile>> {
        let sockets: Vec<Arc<SocketFile>> = {
            let mut sockets = NETLINK_SOCKETS.lock();
            sockets.retain(|weak| weak.strong_count() != 0);
            sockets.iter().filter_map(Weak::upgrade).collect()
        };
        let namespace = self.socket.net_ns_id();
        let is_member = |socket: &Arc<SocketFile>| {
            socket.protocol == NETLINK_NETFILTER
                && socket.net_ns_id() == namespace
                && socket.netlink_memberships.lock().contains(&group)
        };
        sockets.into_iter().filter(is_member).collect()
    }
}

impl Sender for CurrentTask<'_> {
    fn rest(&self) -> bool {
        if narf_time::monotonic_ns().saturating_sub(self.rested.get()) >= Self::SLICE_NS {
            crate::handlers::cond_resched();
            self.rested.set(narf_time::monotonic_ns());
            let task = crate::handlers::current_task_id();
            self.killed
                .set(crate::handlers::task_fatal_signal_pending(task));
        }
        self.killed.get()
    }

    fn lock<'a>(&self, mutex: &'a Mutex<()>) -> MutexGuard<'a, ()> {
        loop {
            if let Some(guard) = crate::handlers::poll_blocking(mutex.lock()) {
                return guard;
            }
        }
    }

    fn task(&self) -> (u32, String) {
        let task = crate::handlers::current_task_id();
        let name = crate::handlers::proc_comm_of_task(task).unwrap_or_default();
        (crate::handlers::linux_tid_for_task(task) as u32, name)
    }

    fn portid(&self) -> u32 {
        self.socket.ensure_netlink_portid()
    }

    fn has_listeners(&self, group: u32) -> bool {
        !self.members(group).is_empty()
    }

    fn notify(&self, group: u32, datagrams: &[(bool, Vec<u8>)]) {
        let members = self.members(group);
        for (echo, message) in datagrams {
            for member in &members {
                // `nlmsg_notify`: the sender hears of it once.
                if !(*echo && core::ptr::eq(Arc::as_ptr(member), self.socket)) {
                    member.queue_netlink_message(group, message);
                }
            }
            if *echo {
                self.socket.queue_netlink_message(0, message);
            }
            self.rest();
        }
    }

    fn lost(&self, group: u32) {
        for member in self.members(group) {
            member.netlink_overrun();
        }
    }
}

impl SocketState {
    /// Where a netlink socket keeps what the kernel sent it.
    fn netlink_queue(&mut self) -> Option<&mut VecDeque<Vec<u8>>> {
        match self {
            Self::NetlinkRoute { replies }
            | Self::NetlinkGeneric { replies }
            | Self::NetlinkSockDiag { replies }
            | Self::NetlinkNetfilter { replies }
            | Self::NetlinkAudit { replies }
            | Self::NetlinkCrypto { replies }
            | Self::NetlinkXfrm { replies } => Some(replies),
            _ => None,
        }
    }
}

impl SocketFile {
    /// Charge a message of `len` bytes that this socket is to receive. `false`
    /// if that is more than `SO_RCVBUF`, or if messages were lost and what was
    /// queued before them is not all read yet. A single message always fits.
    pub(super) fn netlink_charge(&self, len: usize) -> bool {
        if self.netlink_congested.load(Ordering::Acquire) {
            if self.netlink_rmem.load(Ordering::Acquire) != 0 {
                return false;
            }
            self.netlink_congested.store(false, Ordering::Release);
        }
        let rcvbuf = self.options.lock().rcvbuf as usize;
        let truesize = skb_truesize(len, 0);
        // In one step: what is not queued is never seen as charged, which
        // could make another sender wait with nobody to wake it.
        self.netlink_rmem
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |rmem| {
                (rmem == 0 || rmem + truesize <= rcvbuf).then_some(rmem + truesize)
            })
            .is_ok()
    }

    /// A message of `len` bytes left the queue: `skb_orphan` and
    /// `netlink_rcv_wake`.
    pub(super) fn netlink_uncharge(&self, len: usize) {
        self.netlink_rmem
            .fetch_sub(skb_truesize(len, 0), Ordering::AcqRel);
        self.netlink_send_waiters.lock().wake();
    }

    /// `netlink_overrun`: a message from the kernel, or to a group, was lost.
    /// The next receive says so, once until everything before it was read.
    pub(super) fn netlink_overrun(&self) {
        if self.netlink_no_enobufs.load(Ordering::Acquire)
            || self.netlink_congested.swap(true, Ordering::AcqRel)
        {
            return;
        }
        self.set_pending_error(SockError::NoBufs);
        // One of the two is what a poller of this socket waits on.
        self.netlink_readiness.notify(narf_filesystem::POLL_ERR);
        self.uevent_readiness.notify(narf_filesystem::POLL_ERR);
    }

    /// `datagram_poll`: a pending `sk_err` of a netlink socket is `POLL_ERR`.
    pub(super) fn netlink_error_bits(&self) -> u32 {
        if self.domain == AF_NETLINK && self.pending_error.lock().is_some() {
            narf_filesystem::POLL_ERR
        } else {
            0
        }
    }

    /// Queue `message` from the kernel to `group`, or to this socket alone
    /// with 0. `false` if it is lost.
    pub(super) fn queue_netlink_message(&self, group: u32, message: &[u8]) -> bool {
        if !self.netlink_charge(message.len()) {
            self.netlink_overrun();
            return false;
        }
        if let Some(queue) = self.state.lock().netlink_queue() {
            queue.push_back(message.to_vec());
            self.netlink_reply_groups.lock().push_back(group);
        } else {
            self.netlink_uncharge(message.len());
            return false;
        }
        self.wake_netlink_readable();
        true
    }

    /// Queue the kernel's `replies` to one request of this socket. Those that
    /// do not fit are lost.
    ///
    /// Linux makes a dump as it is read, and starts as long as the socket has
    /// room. Here all of it is made at once, so once it starts it is queued to
    /// its end, whatever its size.
    pub(super) fn queue_netlink_replies(&self, mut replies: Vec<Vec<u8>>) -> Result<(), SockError> {
        let mut dump: Option<bool> = None;
        let mut lost = false;
        replies.retain(|reply| {
            let (kind, flags) = type_and_flags(reply);
            let kept = match dump {
                Some(true) if flags & NLM_F_MULTI != 0 => {
                    self.netlink_rmem
                        .fetch_add(skb_truesize(reply.len(), 0), Ordering::AcqRel);
                    true
                }
                Some(false) if flags & NLM_F_MULTI != 0 => false,
                _ => self.netlink_charge(reply.len()),
            };
            dump = (flags & NLM_F_MULTI != 0 && kind != NLMSG_DONE).then_some(kept);
            lost |= !kept;
            kept
        });
        if lost {
            self.netlink_overrun();
        }
        if replies.is_empty() {
            return Ok(());
        }
        if let Some(queue) = self.state.lock().netlink_queue() {
            self.netlink_reply_groups
                .lock()
                .extend(core::iter::repeat_n(0, replies.len()));
            queue.extend(replies);
        } else {
            for reply in &replies {
                self.netlink_uncharge(reply.len());
            }
            return Err(SockError::InvalidArg);
        }
        self.wake_netlink_readable();
        Ok(())
    }

    /// `netlink_dump_start`: have this socket read `dump`. The error is
    /// `EBUSY` while it still reads another, and `ENOBUFS` when it has no room;
    /// then `dump` goes on once it has.
    pub(super) fn netlink_dump_start(
        &self,
        dump: Box<Dump>,
        task: &CurrentTask<'_>,
    ) -> Result<(), i32> {
        const EBUSY: i32 = 16;
        const ENOBUFS: i32 = 105;
        {
            let mut running = self.netlink_dump.lock();
            if !matches!(*running, RunningDump::None) {
                return Err(EBUSY);
            }
            *running = RunningDump::Busy;
        }
        if self.netlink_dump_fill(dump, task) {
            Ok(())
        } else {
            Err(ENOBUFS)
        }
    }

    /// `netlink_recvmsg`: after a message was read, the listing goes on if half
    /// of the receive buffer is free.
    pub(super) fn netlink_dump_continue(&self) {
        let half = self.options.lock().rcvbuf as usize / 2;
        if self.netlink_rmem.load(Ordering::Acquire) > half {
            return;
        }
        if let Some(dump) = self.netlink_dump_take() {
            self.netlink_dump_fill(dump, &CurrentTask::new(self));
        }
    }

    /// The listing that waits for room, which is `Busy` then.
    fn netlink_dump_take(&self) -> Option<Box<Dump>> {
        let mut running = self.netlink_dump.lock();
        match core::mem::replace(&mut *running, RunningDump::Busy) {
            RunningDump::Waiting(dump) => Some(dump),
            other => {
                *running = other;
                None
            }
        }
    }

    /// `netlink_dump`: queue the next messages of `dump`, which is `Busy`.
    /// False when the socket has no room for any.
    fn netlink_dump_fill(&self, mut dump: Box<Dump>, task: &CurrentTask<'_>) -> bool {
        loop {
            let rcvbuf = self.options.lock().rcvbuf as usize;
            let room = self.netlink_rmem.load(Ordering::Acquire) < rcvbuf;
            if room {
                let mut messages = dump.fill(task);
                Self::stamp_netlink_reply_portid(&mut messages, self.ensure_netlink_portid());
                let ended = dump.ended();
                self.queue_netlink_dump(messages, ended);
                if ended {
                    return true;
                }
            }
            *self.netlink_dump.lock() = RunningDump::Waiting(dump);
            if self.netlink_rmem.load(Ordering::Acquire) != 0 {
                return room;
            }
            // All was read meanwhile, by a reader that found the listing busy.
            match self.netlink_dump_take() {
                Some(next) => dump = next,
                None => return true,
            }
        }
    }

    /// Queue `messages` of a listing, the last ones if it has `ended`. They may
    /// exceed the receive buffer by as much as one [`Dump::fill`], as an skb of
    /// `netlink_dump` may.
    fn queue_netlink_dump(&self, messages: Vec<Vec<u8>>, ended: bool) {
        let mut state = self.state.lock();
        if let Some(queue) = state.netlink_queue() {
            let truesize: usize = messages
                .iter()
                .map(|message| skb_truesize(message.len(), 0))
                .sum();
            self.netlink_rmem.fetch_add(truesize, Ordering::AcqRel);
            self.netlink_reply_groups
                .lock()
                .extend(core::iter::repeat_n(0, messages.len()));
            queue.extend(messages);
        }
        if ended {
            // With the queue locked: a reader that sees the end can ask for
            // another listing, whose messages come behind these.
            *self.netlink_dump.lock() = RunningDump::None;
        }
        drop(state);
        self.wake_netlink_readable();
    }
}
