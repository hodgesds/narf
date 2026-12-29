// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netlink/af_netlink.c (do_one_broadcast,
// netlink_cmsg_listen_all_nsid).
// Linux kernel credits: see LICENSES.md.

//! `NETLINK_LISTEN_ALL_NSID`: a netlink socket that hears the multicasts of every
//! network namespace that its own one has an id for, and which one each is from.

use super::{SocketFile, SocketState, NETLINK_LISTEN_ALL_NSID};
use crate::handlers::current_task_id;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use narf_filesystem::uevent::UeventEar;
use narf_net::netlink_route::nsid::{peernet2id, peers_of, NOT_ASSIGNED};

const CAP_NET_BROADCAST: u32 = 11;

/// A multicast of a namespace to a socket that hears it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Origin {
    pub(super) group: u32,
    /// `NETLINK_CB(skb).nsid`: the id that the socket's namespace has for the
    /// message's one.
    pub(super) nsid: Option<i32>,
}

/// What decides which namespaces a socket with the option hears.
#[derive(Clone, Copy, Debug)]
struct Ear {
    /// The socket's own namespace.
    own: u64,
    /// `file->f_cred` of the socket.
    #[cfg(feature = "container")]
    opener: crate::handlers::CapCred,
}

impl Ear {
    /// `do_one_broadcast`: the id that the socket's namespace has for the
    /// namespace `net_ns_id`, `None` if the socket does not hear that one.
    fn hear(&self, net_ns_id: u64) -> Option<Option<i32>> {
        let nsid = Some(peernet2id(self.own, net_ns_id)).filter(|id| *id != NOT_ASSIGNED);
        let hears = self.own == net_ns_id || nsid.is_some() && self.may_hear(net_ns_id);
        hears.then_some(nsid)
    }

    #[cfg(feature = "container")]
    fn may_hear(&self, net_ns_id: u64) -> bool {
        let owner = owner_of(net_ns_id);
        owner.is_some_and(|owner| self.opener.ns_capable(&owner, CAP_NET_BROADCAST))
    }

    /// A build without namespaces has the initial one only.
    #[cfg(not(feature = "container"))]
    fn may_hear(&self, _net_ns_id: u64) -> bool {
        false
    }
}

/// The user namespace that the network namespace `net_ns_id` belongs to.
#[cfg(feature = "container")]
fn owner_of(net_ns_id: u64) -> Option<Arc<crate::namespaces::UserNamespace>> {
    use crate::namespaces::{initial_net_ns, ns_tree_lookup, user_ns_by_id};
    // Not the namespace itself: its end is not for one who sends here.
    let owner = match net_ns_id {
        0 => 0,
        _ => ns_tree_lookup(net_ns_id)?.owner_user_ns,
    };
    match owner {
        0 => Some(initial_net_ns().owner_user_ns()),
        owner => user_ns_by_id(owner),
    }
}

/// Whether uevents that have no network namespace go to `net_ns_id`
/// (`uevent_net_init`): to those that the initial user namespace owns.
#[cfg(feature = "container")]
fn has_common_uevents(net_ns_id: u64) -> bool {
    owner_of(net_ns_id).is_some_and(|owner| owner.is_initial())
}

/// A build without namespaces has the initial one only.
#[cfg(not(feature = "container"))]
fn has_common_uevents(net_ns_id: u64) -> bool {
    net_ns_id == 0
}

impl UeventEar for Ear {
    fn heard_from(&self, net_ns: Option<u64>) -> Vec<Option<i32>> {
        if let Some(net_ns_id) = net_ns {
            return self.hear(net_ns_id).into_iter().collect();
        }
        // `uevent_sock_list`, in the order in which the namespaces were made.
        let mut nets = peers_of(self.own);
        nets.push(self.own);
        nets.sort_unstable();
        nets.dedup();
        nets.retain(|net_ns_id| has_common_uevents(*net_ns_id));
        let heard = nets
            .into_iter()
            .filter_map(|net_ns_id| self.hear(net_ns_id));
        heard.collect()
    }
}

impl SocketFile {
    fn ear(&self) -> Ear {
        Ear {
            own: self.net_ns_id(),
            #[cfg(feature = "container")]
            opener: *self.opener_cred.lock(),
        }
    }

    /// The kernel's uevents that this socket gets, after its group or the option
    /// has changed.
    pub(super) fn listen_to_uevents(&self) {
        let listens = self.netlink_listen_all_nsid.load(Ordering::Acquire)
            && self.netlink_uevent_subscribed.load(Ordering::Acquire);
        let ear = listens.then(|| Arc::new(self.ear()) as Arc<dyn UeventEar>);
        if let SocketState::NetlinkUevent { reader } = &mut *self.state.lock() {
            reader.listen_all(ear);
        }
    }

    /// `do_one_broadcast`: a message of `group` in namespace `net_ns_id`, `None`
    /// if this socket does not hear that namespace. One of another namespace needs
    /// the option, an id for the namespace, and a socket whose opener has
    /// CAP_NET_BROADCAST over it.
    pub(super) fn hear_namespace(&self, net_ns_id: u64, group: u32) -> Option<Origin> {
        let listens = self.netlink_listen_all_nsid.load(Ordering::Acquire);
        if self.net_ns_id() != net_ns_id && !listens {
            return None;
        }
        let nsid = self.ear().hear(net_ns_id)?;
        Some(Origin { group, nsid })
    }

    /// `netlink_setsockopt(NETLINK_LISTEN_ALL_NSID)`; whether the caller may.
    pub(super) fn set_listen_all_nsid(&self, on: bool) -> bool {
        let allowed = self.task_net_capable(current_task_id(), CAP_NET_BROADCAST);
        if allowed {
            self.netlink_listen_all_nsid.store(on, Ordering::Release);
            self.listen_to_uevents();
        }
        allowed
    }

    /// The message that this task received last is from the namespace `nsid`.
    pub(super) fn record_netlink_nsid(&self, nsid: Option<i32>) {
        let listens = self.netlink_listen_all_nsid.load(Ordering::Acquire);
        let mut received = self.netlink_recv_nsids.lock();
        match nsid.filter(|_| listens) {
            Some(nsid) => received.insert(current_task_id(), nsid),
            None => received.remove(&current_task_id()),
        };
    }

    /// `netlink_cmsg_listen_all_nsid`: the control message `(type, id)` for the
    /// message that this task just received.
    pub(crate) fn take_netlink_nsid(&self) -> Option<(i32, i32)> {
        let nsid = self.netlink_recv_nsids.lock().remove(&current_task_id())?;
        Some((NETLINK_LISTEN_ALL_NSID as i32, nsid))
    }
}

#[cfg(all(feature = "kernel-test", feature = "container"))]
mod tests {
    use super::super::{
        SockError, SocketOp, SocketOpResult, AF_NETLINK, NETLINK_ADD_MEMBERSHIP,
        NETLINK_KOBJECT_UEVENT, NETLINK_ROUTE, SOCK_RAW, SOL_NETLINK,
    };
    use super::*;
    use crate::namespaces::NetNamespace;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_net::netlink_route::link_ops::{LinkNets, NetNsRef};

    /// `RTNLGRP_LINK` as a mask.
    const LINK: u32 = 1;

    /// The message and the id that `socket` receives with it.
    fn received(socket: &TcbArc<SocketFile>) -> Option<(usize, Option<i32>)> {
        let mut buf = [0u8; 32];
        let got = socket.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        });
        let nsid = socket.take_netlink_nsid().map(|(_, nsid)| nsid);
        match got {
            SocketOpResult::Received { n, .. } => Some((n, nsid)),
            _ => None,
        }
    }

    /// `nlmsg_notify` with NLM_F_ECHO: a sender that is told of its change by an answer
    /// does not hear of it as a listener too.
    fn smoke_netlink_echo_is_heard_once() -> TestResult {
        let open = || {
            let socket = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
            let group = 1u32.to_ne_bytes();
            let joined = socket.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group);
            matches!(joined, SocketOpResult::Ok(0)).then_some(socket)
        };
        let (Some(sender), Some(other)) = (open(), open()) else {
            return TestResult::Fail("no group");
        };
        let port = sender.ensure_netlink_portid();
        if port == other.ensure_netlink_portid() {
            return TestResult::Fail("two sockets have one port");
        }
        SocketFile::broadcast_netlink_route_except(0, LINK, b"echo", port);
        if received(&sender).is_some() || received(&other) != Some((4, None)) {
            return TestResult::Fail("a sender heard its own change twice");
        }
        SocketFile::broadcast_netlink_route_except(0, LINK, b"all", 0);
        if received(&sender) != Some((3, None)) || received(&other) != Some((3, None)) {
            return TestResult::Fail("a listener did not hear of a change");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/socket", smoke_netlink_echo_is_heard_once);

    /// `do_one_broadcast`: a multicast reaches the sockets of its namespace, and
    /// one that listens to all if its namespace has an id for that one.
    fn smoke_netlink_listens_to_namespaces_with_an_id() -> TestResult {
        let result = (|| -> Result<(), &'static str> {
            let theirs = NetNamespace::new_with_loopback();
            let net = theirs.id();
            let open = || {
                let socket = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
                let group = 1u32.to_ne_bytes();
                let joined = socket.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group);
                matches!(joined, SocketOpResult::Ok(0)).then_some(socket)
            };
            let plain = open().ok_or("no group")?;
            let all = open().ok_or("no group")?;
            let on = 1u32.to_ne_bytes();
            let task = current_task_id();
            let full = crate::handlers::CAP_FULL_SET;
            crate::handlers::__test_set_caps(task, full & !(1 << CAP_NET_BROADCAST), full);
            let refused = all.handle_setsockopt(SOL_NETLINK, NETLINK_LISTEN_ALL_NSID, &on);
            crate::handlers::__test_set_caps(task, full, full);
            all.record_opener_net_admin(task);
            let set = all.handle_setsockopt(SOL_NETLINK, NETLINK_LISTEN_ALL_NSID, &on);
            crate::handlers::__test_caps_reset();
            if !matches!(refused, SocketOpResult::Err(SockError::PermDenied))
                || !matches!(set, SocketOpResult::Ok(0))
            {
                return Err("NETLINK_LISTEN_ALL_NSID needs CAP_NET_BROADCAST and nothing else");
            }

            SocketFile::broadcast_netlink_route_kernel(net, LINK, b"unknown");
            if received(&all).is_some() || received(&plain).is_some() {
                return Err("a message of a namespace without an id was heard");
            }
            let peer = all
                .link_net(NetNsRef::Net(net))
                .map_err(|_| "no namespace")?;
            let id = narf_net::netlink_route::nsid::peernet2id_alloc(0, peer.net_ns_id);
            SocketFile::broadcast_netlink_route_kernel(net, LINK, b"theirs");
            SocketFile::broadcast_netlink_route_kernel(0, LINK, b"own");
            if received(&all) != Some((6, Some(id))) {
                return Err("a message of another namespace has not its id");
            }
            if received(&all) != Some((3, None)) || received(&plain) != Some((3, None)) {
                return Err("a message of the own namespace is not heard as before");
            }
            if received(&plain).is_some() {
                return Err("a socket without the option hears another namespace");
            }
            Ok(())
        })();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!(
        "userspace/socket",
        smoke_netlink_listens_to_namespaces_with_an_id
    );

    /// `kobject_uevent_net_broadcast`: an event of no network namespace is sent once
    /// for each, so a uevent socket that listens to all gets it from its own and
    /// from each that its own has an id for.
    fn smoke_uevent_socket_listens_to_namespaces_with_an_id() -> TestResult {
        use narf_filesystem::uevent::{emit, UeventAction};
        let result = (|| -> Result<(), &'static str> {
            let theirs = NetNamespace::new_with_loopback();
            let socket = SocketFile::with_protocol(AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT);
            let on = 1u32.to_ne_bytes();
            let task = current_task_id();
            let full = crate::handlers::CAP_FULL_SET;
            crate::handlers::__test_set_caps(task, full, full);
            socket.record_opener_net_admin(task);
            let joined = socket.handle_setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &on);
            let set = socket.handle_setsockopt(SOL_NETLINK, NETLINK_LISTEN_ALL_NSID, &on);
            crate::handlers::__test_caps_reset();
            if !matches!(joined, SocketOpResult::Ok(0)) || !matches!(set, SocketOpResult::Ok(0)) {
                return Err("no socket that listens to all");
            }
            // The ids that come with one event about something of no namespace.
            let heard = || {
                let path = alloc::string::String::from("/devices/virtual/nsid-smoke");
                emit(UeventAction::Change, path, "nsid-smoke".into());
                let mut ids = Vec::new();
                let mut buf = alloc::vec![0u8; 4096];
                while let SocketOpResult::Received { n, .. } = socket.dispatch_op(SocketOp::Recv {
                    buf: &mut buf,
                    flags: 0,
                }) {
                    let nsid = socket.take_netlink_nsid().map(|(_, nsid)| nsid);
                    if buf[..n].starts_with(b"change@/devices/virtual/nsid-smoke\0") {
                        ids.push(nsid);
                    }
                }
                ids
            };
            let times = |ids: &[Option<i32>], id| ids.iter().filter(|at| **at == id).count();
            let own = Some(peernet2id(0, 0)).filter(|id| *id != NOT_ASSIGNED);
            let before = heard();
            let id = Some(narf_net::netlink_route::nsid::peernet2id_alloc(
                0,
                theirs.id(),
            ));
            let after = heard();
            if times(&before, own) != 1 || times(&before, id) != 0 {
                return Err("an event of no namespace is not heard as before");
            }
            if times(&after, own) != 1 || times(&after, id) != 1 {
                return Err("an event of no namespace is not heard from each one");
            }
            let off = 0u32.to_ne_bytes();
            crate::handlers::__test_set_caps(task, full, full);
            let set = socket.handle_setsockopt(SOL_NETLINK, NETLINK_LISTEN_ALL_NSID, &off);
            crate::handlers::__test_caps_reset();
            if !matches!(set, SocketOpResult::Ok(0)) || heard() != [None] {
                return Err("a socket without the option hears an event more than once");
            }
            Ok(())
        })();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!(
        "userspace/socket",
        smoke_uevent_socket_listens_to_namespaces_with_an_id
    );
}
