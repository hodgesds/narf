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
    skb_truesize, SockError, SocketFile, SocketState, AF_NETLINK, NETLINK_AUDIT, NETLINK_NETFILTER,
    NETLINK_SOCKETS,
};
use crate::errno;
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
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_CAPPED: u16 = 0x100;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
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
    Waiting(Waiting),
}

/// What is left of a dump.
pub(super) enum Waiting {
    /// All of it was made at once.
    Made {
        messages: VecDeque<Vec<u8>>,
        #[cfg(feature = "cgroup")]
        _memory: narf_memory::KernelCharge,
    },
    /// It is made as it is read.
    Source(Box<Dump>),
}

impl Waiting {
    /// `None` if the memory cgroup of the calling task has no memory for it.
    fn new(messages: Vec<Vec<u8>>) -> Option<Self> {
        #[cfg(feature = "cgroup")]
        let bytes: usize = messages.iter().map(|m| skb_truesize(m.len(), 0)).sum();
        Some(Self::Made {
            messages: messages.into(),
            #[cfg(feature = "cgroup")]
            _memory: narf_memory::KernelCharge::current(bytes as u64)?,
        })
    }

    fn ended(&self) -> bool {
        match self {
            Self::Made { messages, .. } => messages.is_empty(),
            Self::Source(dump) => dump.ended(),
        }
    }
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

    /// The netfilter sockets in `group` that hear the socket's namespace.
    fn members(&self, group: u32) -> Vec<(Arc<SocketFile>, Origin)> {
        let sockets: Vec<Arc<SocketFile>> = {
            let mut sockets = NETLINK_SOCKETS.lock();
            sockets.retain(|weak| weak.strong_count() != 0);
            sockets.iter().filter_map(Weak::upgrade).collect()
        };
        let namespace = self.socket.net_ns_id();
        let as_member = |socket: Arc<SocketFile>| {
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
                if !(*echo && core::ptr::eq(Arc::as_ptr(member), self.socket)) {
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
        self.queue_netlink_multicast(Origin { group, nsid: None }, message)
    }

    /// Queue `message` of a multicast that this socket hears
    /// ([`Self::hear_namespace`]).
    pub(super) fn queue_netlink_multicast(&self, origin: Origin, message: &[u8]) -> bool {
        if !self.netlink_charge(message.len()) {
            self.netlink_overrun();
            return false;
        }
        if let Some(queue) = self.state.lock().netlink_queue() {
            queue.push_back(message.to_vec());
            self.netlink_reply_groups.lock().push_back(origin);
        } else {
            self.netlink_uncharge(message.len());
            return false;
        }
        self.wake_netlink_readable();
        true
    }

    /// Queue the kernel's `replies` to `request` of this socket. Those that do
    /// not fit are lost, but for a dump, which is queued as it is read. It ends
    /// with its `NLMSG_DONE`, and is not acknowledged as well. The rules of
    /// audit are no dump (`audit_list_rules_send`).
    pub(super) fn queue_netlink_replies(
        &self,
        request: &[u8],
        mut replies: Vec<Vec<u8>>,
    ) -> Result<(), SockError> {
        let dump = replies
            .iter()
            .position(|reply| type_and_flags(reply).1 & NLM_F_MULTI != 0)
            .filter(|_| self.protocol != NETLINK_AUDIT)
            .map(|start| {
                let mut dump = replies.split_off(start);
                if let Some(done) = dump
                    .iter()
                    .position(|message| type_and_flags(message).0 == NLMSG_DONE)
                {
                    dump.truncate(done + 1);
                }
                dump
            });
        if self.state.lock().netlink_queue().is_none() {
            return Err(SockError::InvalidArg);
        }
        for reply in &replies {
            self.queue_netlink_message(0, reply);
        }
        if let Some(dump) = dump {
            self.start_netlink_dump(request, Waiting::new(dump), &CurrentTask::new(self));
        }
        Ok(())
    }

    /// `__netlink_dump_start`: a socket has one dump at a time, and another
    /// request for one is -EBUSY. One that finds no room for its first message
    /// is answered with -ENOBUFS, and goes on when the queue was read; one that
    /// there is no memory for (`None`) is not begun.
    pub(super) fn start_netlink_dump(
        &self,
        request: &[u8],
        dump: Option<Waiting>,
        task: &CurrentTask<'_>,
    ) {
        let idle = {
            let mut running = self.netlink_dump.lock();
            let idle = matches!(*running, RunningDump::None);
            if idle && dump.is_some() {
                *running = RunningDump::Busy;
            }
            idle
        };
        let errno = if !idle {
            errno::EBUSY
        } else if dump.is_some_and(|dump| self.run_netlink_dump(dump, true, task)) {
            return;
        } else {
            errno::ENOBUFS
        };
        let cap = self.netlink_cap_ack.load(Ordering::Acquire);
        let portid = self.netlink_portid.load(Ordering::Acquire);
        self.queue_netlink_message(0, &acknowledge(request, errno, cap, portid));
    }

    /// `netlink_recvmsg`: a receive took something from the queue, so put more
    /// of the dump there, if one waits.
    pub(super) fn fill_from_netlink_dump(&self) {
        if let Some(dump) = self.take_netlink_dump() {
            self.run_netlink_dump(dump, false, &CurrentTask::new(self));
        }
    }

    /// The dump that waits for room, which is `Busy` then.
    fn take_netlink_dump(&self) -> Option<Waiting> {
        let mut running = self.netlink_dump.lock();
        match core::mem::replace(&mut *running, RunningDump::Busy) {
            RunningDump::Waiting(dump) => Some(dump),
            other => {
                *running = other;
                None
            }
        }
    }

    /// `netlink_dump`: queue the next messages of `dump`, which is `Busy`, and
    /// say whether there were any.
    fn run_netlink_dump(&self, mut dump: Waiting, start: bool, task: &CurrentTask<'_>) -> bool {
        let mut any = false;
        loop {
            let messages = self.next_of_dump(&mut dump, start && !any, task);
            any |= !messages.is_empty();
            let ended = dump.ended();
            self.queue_netlink_dump(messages, ended);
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

    /// The next messages of `dump`, charged to this socket. A dump goes on while
    /// half of `SO_RCVBUF` is free. At the `start` the first message only has to
    /// fit, below `SO_RCVBUF` with all that is queued, or alone. A part that is
    /// made here is queued as a whole, as an skb of `netlink_dump` is.
    fn next_of_dump(
        &self,
        dump: &mut Waiting,
        start: bool,
        task: &CurrentTask<'_>,
    ) -> Vec<Vec<u8>> {
        /// How many at a time. The next receive goes on from there.
        const AT_ONCE: usize = 64;
        let rcvbuf = self.options.lock().rcvbuf as usize;
        match dump {
            Waiting::Made { messages, .. } => {
                let mut next = Vec::new();
                while let Some(message) = messages.front().filter(|_| next.len() < AT_ONCE) {
                    let truesize = skb_truesize(message.len(), 0);
                    let first = start && next.is_empty();
                    let charged = self.netlink_rmem.fetch_update(
                        Ordering::AcqRel,
                        Ordering::Acquire,
                        |rmem| {
                            let fits = if first {
                                rmem == 0 || rmem + truesize < rcvbuf
                            } else {
                                rmem <= rcvbuf / 2
                            };
                            fits.then_some(rmem + truesize)
                        },
                    );
                    if charged.is_err() {
                        break;
                    }
                    next.extend(messages.pop_front());
                }
                next
            }
            Waiting::Source(source) => {
                let rmem = self.netlink_rmem.load(Ordering::Acquire);
                let room = if start {
                    rmem < rcvbuf
                } else {
                    rmem <= rcvbuf / 2
                };
                if !room {
                    return Vec::new();
                }
                let mut next = source.fill(task);
                Self::stamp_netlink_reply_portid(&mut next, self.ensure_netlink_portid());
                let truesize: usize = next.iter().map(|m| skb_truesize(m.len(), 0)).sum();
                self.netlink_rmem.fetch_add(truesize, Ordering::AcqRel);
                next
            }
        }
    }

    /// Queue `messages` of a dump, which are charged, the last ones if it has
    /// `ended`.
    fn queue_netlink_dump(&self, messages: Vec<Vec<u8>>, ended: bool) {
        let queued = !messages.is_empty();
        let mut state = self.state.lock();
        if let Some(queue) = state.netlink_queue() {
            self.netlink_reply_groups
                .lock()
                .extend(core::iter::repeat_n(Origin::default(), messages.len()));
            queue.extend(messages);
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
