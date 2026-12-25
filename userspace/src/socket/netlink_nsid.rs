// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netlink/af_netlink.c (do_one_broadcast,
// netlink_cmsg_listen_all_nsid).
// Linux kernel credits: see LICENSES.md.

//! `NETLINK_LISTEN_ALL_NSID`: a netlink socket that hears the multicasts of every
//! network namespace that its own one has an id for, and which one each is from.

use super::{SocketFile, NETLINK_LISTEN_ALL_NSID};
use crate::handlers::current_task_id;
use core::sync::atomic::Ordering;
use narf_net::netlink_route::nsid::{peernet2id, NOT_ASSIGNED};

const CAP_NET_BROADCAST: u32 = 11;

/// A multicast of a namespace to a socket that hears it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Origin {
    pub(super) group: u32,
    /// `NETLINK_CB(skb).nsid`: the id that the socket's namespace has for the
    /// message's one.
    pub(super) nsid: Option<i32>,
}

impl SocketFile {
    /// `do_one_broadcast`: a message of `group` in namespace `net_ns_id`, `None`
    /// if this socket does not hear that namespace. One of another namespace needs
    /// the option, an id for the namespace, and a socket whose opener has
    /// CAP_NET_BROADCAST over it.
    pub(super) fn hear_namespace(&self, net_ns_id: u64, group: u32) -> Option<Origin> {
        let own = self.net_ns_id();
        let listens = self.netlink_listen_all_nsid.load(Ordering::Acquire);
        if own != net_ns_id && !listens {
            return None;
        }
        let nsid = Some(peernet2id(own, net_ns_id)).filter(|id| *id != NOT_ASSIGNED);
        if own != net_ns_id && (nsid.is_none() || !self.opened_for_broadcasts_of(net_ns_id)) {
            return None;
        }
        Some(Origin { group, nsid })
    }

    #[cfg(feature = "container")]
    fn opened_for_broadcasts_of(&self, net_ns_id: u64) -> bool {
        use crate::namespaces::{initial_net_ns, ns_tree_lookup, user_ns_by_id};
        // Not the namespace itself: its end is not for one who sends here.
        let owner = if net_ns_id == 0 {
            0
        } else {
            match ns_tree_lookup(net_ns_id) {
                Some(ns) => ns.owner_user_ns,
                None => return false,
            }
        };
        let owner = match owner {
            0 => Some(initial_net_ns().owner_user_ns()),
            owner => user_ns_by_id(owner),
        };
        let opener = *self.opener_cred.lock();
        owner.is_some_and(|owner| opener.ns_capable(&owner, CAP_NET_BROADCAST))
    }

    /// A build without namespaces has the initial one only.
    #[cfg(not(feature = "container"))]
    fn opened_for_broadcasts_of(&self, _net_ns_id: u64) -> bool {
        false
    }

    /// `netlink_setsockopt(NETLINK_LISTEN_ALL_NSID)`; whether the caller may.
    pub(super) fn set_listen_all_nsid(&self, on: bool) -> bool {
        let allowed = self.task_net_capable(current_task_id(), CAP_NET_BROADCAST);
        if allowed {
            self.netlink_listen_all_nsid.store(on, Ordering::Release);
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
        SockError, SocketOp, SocketOpResult, AF_NETLINK, NETLINK_ADD_MEMBERSHIP, NETLINK_ROUTE,
        SOCK_RAW, SOL_NETLINK,
    };
    use super::*;
    use crate::namespaces::NetNamespace;
    use alloc::sync::Arc;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_net::netlink_route::link_ops::{LinkNets, NetNsRef};

    /// `RTNLGRP_LINK` as a mask.
    const LINK: u32 = 1;

    /// The message and the id that `socket` receives with it.
    fn received(socket: &Arc<SocketFile>) -> Option<(usize, Option<i32>)> {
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
}
