// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/netlink/af_netlink.c
// (netlink_attachskb, netlink_broadcast_deliver, netlink_overrun,
// netlink_rcv_wake, __netlink_dump_start, netlink_dump, netlink_rcv_skb,
// netlink_ack)
// Linux kernel credits: see LICENSES.md.

//! What waits to be received on an AF_NETLINK socket: messages of other
//! sockets, and the kernel's replies and events. All of it is charged against
//! the receiver's `SO_RCVBUF`.

use super::netlink_nsid::Origin;
use super::{
    skb_truesize, SockError, SocketFile, SocketOpResult, SocketState, AF_NETLINK, MSG_PEEK,
    NETLINK_NETFILTER, NETLINK_SOCKETS,
};
use crate::errno;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;
use core::sync::atomic::Ordering;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_net::netlink_dump::{Answer, Dump, Reader, LARGE};
use narf_net::netlink_netfilter::Sender;
use narf_net::netlink_route::link_ops::LinkNets;
use narf_scheduler::narf_time;

const NLMSG_HDRLEN: usize = 16;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_CAPPED: u16 = 0x100;
const NLMSG_ERROR: u16 = 2;
const NLMSG_MIN_TYPE: u16 = 0x10;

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

/// `netlink_ack`: what `request` led to, for the socket at `portid`. An error
/// comes with the request, unless `NETLINK_CAP_ACK` is set (`cap`).
fn acknowledge(request: &[u8], errno: i64, cap: bool, portid: u32) -> Vec<u8> {
    let declared = request.first_chunk::<4>().map_or(0, |len| {
        (u32::from_ne_bytes(*len) as usize).min(request.len())
    });
    let (echoed, flags) = if errno == 0 || cap {
        (declared.min(NLMSG_HDRLEN), NLM_F_CAPPED)
    } else {
        (declared, 0)
    };
    let len = NLMSG_HDRLEN + 4 + echoed;
    let mut message = Vec::with_capacity(len.next_multiple_of(4));
    message.extend_from_slice(&(len as u32).to_ne_bytes());
    message.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(request.get(8..12).unwrap_or(&[0; 4]));
    message.extend_from_slice(&portid.to_ne_bytes());
    message.extend_from_slice(&(-(errno as i32)).to_ne_bytes());
    message.extend_from_slice(&request[..echoed]);
    message.resize(len.next_multiple_of(4), 0);
    message
}

/// `netlink_ack` for a socket with `NETLINK_CAP_ACK`: errors among `replies`
/// come with the header of their request only.
pub(super) fn cap_errors(replies: &mut [Vec<u8>]) {
    /// `struct nlmsghdr` and `struct nlmsgerr`.
    const CAPPED: usize = NLMSG_HDRLEN + 4 + NLMSG_HDRLEN;
    for reply in replies {
        let (kind, flags) = type_and_flags(reply);
        if kind == NLMSG_ERROR && reply.len() >= CAPPED {
            reply.truncate(CAPPED);
            reply[0..4].copy_from_slice(&(CAPPED as u32).to_ne_bytes());
            reply[6..8].copy_from_slice(&(flags | NLM_F_CAPPED).to_ne_bytes());
        }
    }
}

/// The messages of one datagram from the socket at `portid`, one at a time as
/// `netlink_rcv_skb` handles them, so that the replies to one are charged
/// before the next is looked at. They end where no valid header follows, and
/// the send does not learn of that.
///
/// With a message comes the whole answer to it if it is not for the protocol,
/// because it is no request or one of the control messages.
///
/// The rest from the start of an nfnetlink batch comes as one message if
/// `batches` says so, because the protocol handles that as a whole.
pub(super) fn requests(
    datagram: &[u8],
    portid: u32,
    batches: bool,
) -> impl Iterator<Item = (&[u8], Option<Vec<Vec<u8>>>)> {
    let mut rest = datagram;
    core::iter::from_fn(move || {
        if rest.len() < NLMSG_HDRLEN {
            return None;
        }
        let len = u32::from_ne_bytes(*rest.first_chunk::<4>()?) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return None;
        }
        let (kind, flags) = type_and_flags(rest);
        if batches && kind == NFNL_MSG_BATCH_BEGIN {
            return Some((core::mem::take(&mut rest), None));
        }
        let (request, others) = rest.split_at(len.next_multiple_of(4).min(rest.len()));
        rest = others;
        let answer = (flags & NLM_F_REQUEST == 0 || kind < NLMSG_MIN_TYPE).then(|| {
            if flags & NLM_F_ACK != 0 {
                alloc::vec![acknowledge(request, 0, true, portid)]
            } else {
                Vec::new()
            }
        });
        Some((request, answer))
    })
}

/// The dump that a socket reads (`nlk->cb_running`).
pub(super) enum RunningDump {
    None,
    /// A task makes or queues its next messages (`nlk->nl_cb_mutex`).
    Busy,
    /// It goes on when the socket has room.
    Waiting(Box<Dump>),
}

/// The calling task and the netlink socket that it uses, for the time of one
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

    /// The netfilter sockets in `group` that hear the socket's namespace.
    fn members(&self, group: u32) -> Vec<(TcbArc<SocketFile>, Origin)> {
        let sockets: Vec<TcbArc<SocketFile>> = {
            let mut sockets = NETLINK_SOCKETS.lock();
            sockets.retain(|weak| weak.strong_count() != 0);
            sockets.iter().filter_map(TcbWeak::upgrade).collect()
        };
        let namespace = self.socket.net_ns_id();
        let as_member = |socket: TcbArc<SocketFile>| {
            if socket.protocol != NETLINK_NETFILTER
                || !socket.netlink_memberships.lock().contains(&group)
            {
                return None;
            }
            let origin = socket.hear_namespace(namespace, group)?;
            Some((socket, origin))
        };
        sockets.into_iter().filter_map(as_member).collect()
    }
}

impl Reader for CurrentTask<'_> {
    fn cond_resched(&self) {
        Sender::rest(self);
    }

    fn nets(&self) -> Option<&dyn LinkNets> {
        Some(self.socket)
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
            for (member, origin) in &members {
                // `nlmsg_notify`: the sender hears of it once.
                if !(*echo && core::ptr::eq(TcbArc::as_ptr(member), self.socket)) {
                    member.queue_netlink_multicast(*origin, message);
                }
            }
            if *echo {
                self.socket.queue_netlink_message(0, message);
            }
            self.rest();
        }
    }

    fn lost(&self, group: u32) {
        for (member, _) in self.members(group) {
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

    /// A message with a charge of `truesize` left the queue: `skb_orphan` and
    /// `netlink_rcv_wake`.
    pub(super) fn netlink_uncharge(&self, truesize: usize) {
        self.netlink_rmem.fetch_sub(truesize, Ordering::AcqRel);
        // They wake as they are dropped, with nothing locked.
        let waiters = core::mem::take(&mut *self.netlink_send_waiters.lock());
        drop(waiters);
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
        self.queue_netlink_multicast(Origin { group, nsid: None }, message)
    }

    /// Queue `message` of a multicast that this socket hears
    /// ([`Self::hear_namespace`]).
    pub(super) fn queue_netlink_multicast(&self, origin: Origin, message: &[u8]) -> bool {
        if !self.netlink_charge(message.len()) {
            self.netlink_overrun();
            return false;
        }
        let truesize = skb_truesize(message.len(), 0);
        if let Some(queue) = self.state.lock().netlink_queue() {
            queue.push_back(message.to_vec());
            let mut origins = self.netlink_reply_groups.lock();
            origins.push_back((origin, truesize));
        } else {
            self.netlink_uncharge(truesize);
            return false;
        }
        self.wake_netlink_readable();
        true
    }

    /// `netlink_recvmsg` of what the kernel queued. Of a datagram that is longer
    /// than `buf` the rest is lost.
    pub(super) fn recv_netlink_kernel(&self, buf: &mut [u8], flags: u32) -> SocketOpResult {
        let peek = flags & MSG_PEEK != 0;
        let (message, origin) = {
            let mut state = self.state.lock();
            let Some(queue) = state.netlink_queue() else {
                return SocketOpResult::Err(SockError::InvalidArg);
            };
            // Both at once, so that two receives do not mix up theirs.
            let mut origins = self.netlink_reply_groups.lock();
            if peek {
                (queue.front().cloned(), origins.front().copied())
            } else {
                (queue.pop_front(), origins.pop_front())
            }
        };
        let Some(message) = message else {
            return SocketOpResult::Err(SockError::WouldBlock);
        };
        let (Origin { group, nsid }, truesize) = origin.unwrap_or_default();
        self.record_netlink_nsid(nsid);
        self.record_kernel_netlink_group(group);
        if !peek {
            self.netlink_uncharge(truesize);
        }
        self.fill_from_netlink_dump(buf.len());
        let n = buf.len().min(message.len());
        buf[..n].copy_from_slice(&message[..n]);
        // Kernel unicast replies use groups=0; multicast notifications expose
        // their legacy membership mask.
        let peer = Some(Self::netlink_sockaddr(0, Self::netlink_group_mask(group)));
        if n < message.len() {
            SocketOpResult::ReceivedTruncated {
                copied: n,
                full_len: message.len(),
                peer,
            }
        } else {
            SocketOpResult::Received { n, peer }
        }
    }

    /// Queue the kernel's `answer` to `request` of this socket, or begin with it.
    pub(super) fn queue_netlink_answer(
        &self,
        request: &[u8],
        answer: Answer,
        task: &CurrentTask<'_>,
    ) -> Result<(), SockError> {
        match answer {
            Answer::Messages(mut replies) => {
                Self::stamp_netlink_reply_portid(&mut replies, self.ensure_netlink_portid());
                self.queue_netlink_replies(&replies)
            }
            Answer::Dump(dump) => {
                self.start_netlink_dump(request, dump, task);
                Ok(())
            }
        }
    }

    /// Queue the kernel's `replies`. Those that do not fit are lost.
    pub(super) fn queue_netlink_replies(&self, replies: &[Vec<u8>]) -> Result<(), SockError> {
        if self.state.lock().netlink_queue().is_none() {
            return Err(SockError::InvalidArg);
        }
        for reply in replies {
            self.queue_netlink_message(0, reply);
        }
        Ok(())
    }

    /// `__netlink_dump_start`: a socket has one dump at a time, and another
    /// request for one is -EBUSY. One that finds no room for its first datagram
    /// is answered with -ENOBUFS, and goes on when the queue was read.
    pub(super) fn start_netlink_dump(
        &self,
        request: &[u8],
        mut dump: Box<Dump>,
        task: &CurrentTask<'_>,
    ) {
        let idle = {
            let mut running = self.netlink_dump.lock();
            let idle = matches!(*running, RunningDump::None);
            if idle {
                *running = RunningDump::Busy;
            }
            idle
        };
        let errno = if !idle {
            errno::EBUSY
        } else if let Err(errno) = dump.start(task) {
            *self.netlink_dump.lock() = RunningDump::None;
            i64::from(errno)
        } else if self.run_netlink_dump(dump, true, task) {
            return;
        } else {
            errno::ENOBUFS
        };
        let cap = self.netlink_cap_ack.load(Ordering::Acquire);
        let portid = self.netlink_portid.load(Ordering::Acquire);
        self.queue_netlink_message(0, &acknowledge(request, errno, cap, portid));
    }

    /// `netlink_recvmsg`: a receive with room for `len` bytes took something from
    /// the queue, so put more of the dump there, if one waits.
    pub(super) fn fill_from_netlink_dump(&self, len: usize) {
        self.netlink_max_recv
            .fetch_max(len.min(LARGE), Ordering::Relaxed);
        if let Some(dump) = self.take_netlink_dump() {
            self.run_netlink_dump(dump, false, &CurrentTask::new(self));
        }
    }

    /// The dump that waits for room, which is `Busy` then.
    fn take_netlink_dump(&self) -> Option<Box<Dump>> {
        let mut running = self.netlink_dump.lock();
        match core::mem::replace(&mut *running, RunningDump::Busy) {
            RunningDump::Waiting(dump) => Some(dump),
            other => {
                *running = other;
                None
            }
        }
    }

    /// `netlink_dump`: queue the next datagram of `dump`, which is `Busy`, and say
    /// whether there was room for one.
    fn run_netlink_dump(&self, mut dump: Box<Dump>, start: bool, task: &CurrentTask<'_>) -> bool {
        let mut any = false;
        loop {
            let datagram = self.next_of_dump(&mut dump, start && !any, task);
            any |= datagram.is_some();
            let ended = dump.ended();
            self.queue_netlink_dump(datagram, ended);
            if ended {
                return any;
            }
            *self.netlink_dump.lock() = RunningDump::Waiting(dump);
            if self.netlink_rmem.load(Ordering::Acquire) != 0 {
                return any;
            }
            // All was read meanwhile, by a reader that found the dump busy.
            match self.take_netlink_dump() {
                Some(next) => dump = next,
                None => return any,
            }
        }
    }

    /// The next datagram of `dump`, with what it is charged to this socket: all of
    /// its room. A dump goes on while half of `SO_RCVBUF` is free; at the `start`
    /// there only has to be some of it free.
    fn next_of_dump(
        &self,
        dump: &mut Dump,
        start: bool,
        task: &CurrentTask<'_>,
    ) -> Option<(Vec<u8>, usize)> {
        let rcvbuf = self.options.lock().rcvbuf as usize;
        let rmem = self.netlink_rmem.load(Ordering::Acquire);
        let has_room = if start {
            rmem < rcvbuf
        } else {
            rmem <= rcvbuf / 2
        };
        if !has_room {
            return None;
        }
        let next = dump.next_datagram(
            self.netlink_max_recv.load(Ordering::Relaxed),
            self.ensure_netlink_portid(),
            self.netlink_ext_ack.load(Ordering::Acquire),
            task,
        );
        let truesize = skb_truesize(next.room, 0);
        self.netlink_rmem.fetch_add(truesize, Ordering::AcqRel);
        Some((next.messages, truesize))
    }

    /// Queue `datagram` of a dump, which is charged, the last one if it has
    /// `ended`.
    fn queue_netlink_dump(&self, datagram: Option<(Vec<u8>, usize)>, ended: bool) {
        let queued = datagram.is_some();
        let mut state = self.state.lock();
        if let Some((queue, (datagram, truesize))) = state.netlink_queue().zip(datagram) {
            let mut origins = self.netlink_reply_groups.lock();
            queue.push_back(datagram);
            origins.push_back((Origin::default(), truesize));
        }
        if ended {
            // With the queue locked: a reader that sees the end can ask for
            // another dump, whose messages come behind these.
            *self.netlink_dump.lock() = RunningDump::None;
        }
        drop(state);
        if queued {
            self.wake_netlink_readable();
        }
    }
}
