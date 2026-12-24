// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_connection_sock.c (inet_bind_conflict,
// inet_csk_bind_conflict, inet_csk_listen_start), net/ipv4/inet_hashtables.c
// (inet_lhash2_lookup).
// Linux kernel credits: see LICENSES.md.

//! Which TCP sockets share a port, and which of them listen on it, for AF_INET
//! and AF_INET6.

use super::{
    Inet6TcpBind, InetTcpBind, SockError, SocketFile, AF_INET, AF_INET6, INET6_LISTENERS,
    INET6_TCP_BINDS, INET_LISTENERS, INET_TCP_BINDS, SOCK_STREAM,
};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

/// The listening sockets by (network namespace, address, port): several with
/// SO_REUSEPORT, or bound to different devices.
pub(super) type ListenerMap<A> = BTreeMap<(u64, A, u16), Vec<Arc<SocketFile>>>;

/// What `inet_bind_conflict` goes by of a socket that has a port, as the
/// socket's options are now.
#[derive(Clone, Copy, Debug)]
pub(super) struct BindTerms {
    /// `sk_uid`.
    uid: u32,
    oif: u32,
    reuseaddr: bool,
    reuseport: bool,
}

impl BindTerms {
    /// `inet_bind_conflict`: whether sockets with these terms and with `other`
    /// may not both have one port of one address. They may on two devices, when
    /// both set SO_REUSEPORT and belong to one user, and when both set
    /// SO_REUSEADDR and the other one is not listening. Without `relax` only the
    /// devices count.
    fn conflicts(self, other: Self, other_listens: bool, relax: bool) -> bool {
        if self.oif != 0 && other.oif != 0 && self.oif != other.oif {
            return false;
        }
        if !relax {
            return true;
        }
        let one_group = self.reuseport && other.reuseport && self.uid == other.uid;
        let both_reuse = self.reuseaddr && other.reuseaddr && !other_listens;
        !(one_group || both_reuse)
    }
}

/// Whether `owner` is a listener of `(ns, addr, port)`.
fn listens<A: Ord>(
    map: Option<&ListenerMap<A>>,
    ns: u64,
    addr: A,
    port: u16,
    owner: &Weak<SocketFile>,
) -> bool {
    map.and_then(|map| map.get(&(ns, addr, port)))
        .is_some_and(|group| group.iter().any(|l| Arc::as_ptr(l) == owner.as_ptr()))
}

/// `inet_lhash2_lookup`: the listener of `port` that takes a connection which
/// arrives on device `dev`, on the first of `addrs` that has one. One bound to
/// the device comes before one that is not bound to any, and those of an
/// SO_REUSEPORT group share the connections (`reuseport_select_sock`).
pub(super) fn listener_for<A: Ord + Copy>(
    map: Option<&ListenerMap<A>>,
    ns: u64,
    addrs: [A; 2],
    port: u16,
    dev: u32,
) -> Option<Arc<SocketFile>> {
    let map = map?;
    // Whether it is bound to `dev`, or `None` if it is to another device.
    let takes = |listener: &Arc<SocketFile>| {
        let bound = listener.options.lock().bindtodevice_index;
        (bound == 0 || bound == dev).then_some(bound != 0)
    };
    addrs.into_iter().find_map(|addr| {
        let group = map.get(&(ns, addr, port))?;
        let best = group.iter().filter_map(takes).max()?;
        let mut equal: Vec<_> = group.iter().filter(|&l| takes(l) == Some(best)).collect();
        let pick = match equal.len() {
            0 => return None,
            1 => 0,
            n => usize::from(narf_net::ip_output::get_random_u16()) % n,
        };
        Some(equal.swap_remove(pick).clone())
    })
}

/// `sk_acceptq_is_full`: a listener holds one connection more than its backlog,
/// which `listen` limits to `net.core.somaxconn`.
pub(super) fn accept_queue_is_full(pending: &VecDeque<Arc<SocketFile>>, backlog: u32) -> bool {
    pending.len() > narf_lib::sysctl::ipv4::clamp_backlog(backlog as usize)
}

impl SocketFile {
    /// This socket's terms, for a caller that holds the lock of its family's
    /// bind records.
    pub(super) fn bind_terms(&self) -> BindTerms {
        let o = self.options.lock();
        BindTerms {
            uid: self.sk_uid,
            oif: o.bindtodevice_index,
            reuseaddr: o.reuseaddr,
            reuseport: o.reuseport,
        }
    }

    /// An option that a conflict goes by was set: other sockets see it from now
    /// on, as `inet_bind_conflict` reads `sk_reuse`, `sk_reuseport` and
    /// `sk_bound_dev_if` of both sockets. (Linux skips that test on a port whose
    /// sockets all had the option when they were bound.)
    pub(super) fn update_bind_terms(&self) {
        let me: *const Self = self;
        if self.kind == SOCK_STREAM && self.domain == AF_INET {
            let mut binds = INET_TCP_BINDS.lock();
            if let Some(bind) = binds.iter_mut().find(|b| b.owner.as_ptr() == me) {
                bind.terms = self.bind_terms();
            }
        } else if self.kind == SOCK_STREAM && self.domain == AF_INET6 {
            let mut binds = INET6_TCP_BINDS.lock();
            if let Some(bind) = binds.iter_mut().find(|b| b.owner.as_ptr() == me) {
                bind.terms = self.bind_terms();
            }
        }
    }

    /// `inet_csk_bind_conflict`: whether another socket keeps this one from
    /// `(ip, port)`, 0 being every address. `relax` is for a port that the
    /// program names: `inet_csk_find_open_port` shares none. `listeners` and
    /// `binds` are INET_LISTENERS and INET_TCP_BINDS, locked.
    pub(super) fn inet_tcp_bind_conflict(
        &self,
        listeners: Option<&ListenerMap<u32>>,
        binds: &[InetTcpBind],
        ip: u32,
        port: u16,
        relax: bool,
    ) -> bool {
        let (ns, terms) = (self.net_ns_id(), self.bind_terms());
        let me: *const Self = self;
        binds.iter().any(|b| {
            b.port == port
                && b.ns == ns
                && (b.ip == ip || b.ip == 0 || ip == 0)
                && b.owner.as_ptr() != me
                && terms.conflicts(b.terms, listens(listeners, ns, b.ip, port, &b.owner), relax)
        })
    }

    /// [`Self::inet_tcp_bind_conflict`] among the AF_INET6 sockets.
    pub(super) fn inet6_bind_conflict(
        &self,
        listeners: Option<&ListenerMap<[u8; 16]>>,
        binds: &[Inet6TcpBind],
        ip: [u8; 16],
        port: u16,
        relax: bool,
    ) -> bool {
        const ANY: [u8; 16] = [0; 16];
        let (ns, terms) = (self.net_ns_id(), self.bind_terms());
        let me: *const Self = self;
        binds.iter().any(|b| {
            b.port == port
                && b.ns == ns
                && (b.ip == ip || b.ip == ANY || ip == ANY)
                && b.owner.as_ptr() != me
                && terms.conflicts(b.terms, listens(listeners, ns, b.ip, port, &b.owner), relax)
        })
    }

    /// Join the listeners of `(addr, port)`, which this socket holds, unless
    /// another socket began to listen there since the bind: EADDRINUSE. Linux
    /// `inet_csk_listen_start` asks `get_port` a second time for this. The
    /// caller holds this socket's state lock until it is a listener, so a
    /// connect that finds it here waits for that.
    pub(super) fn inet_tcp_start_listening(
        self: &Arc<Self>,
        addr: u32,
        port: u16,
    ) -> Result<(), SockError> {
        let mut listeners = INET_LISTENERS.lock();
        let binds = INET_TCP_BINDS.lock();
        if self.inet_tcp_bind_conflict(listeners.as_ref(), &binds, addr, port, true) {
            return Err(SockError::AddrInUse);
        }
        self.join_listeners(&mut listeners, addr, port);
        Ok(())
    }

    /// [`Self::inet_tcp_start_listening`] for AF_INET6.
    pub(super) fn inet6_start_listening(
        self: &Arc<Self>,
        addr: [u8; 16],
        port: u16,
    ) -> Result<(), SockError> {
        let mut listeners = INET6_LISTENERS.lock();
        let binds = INET6_TCP_BINDS.lock();
        if self.inet6_bind_conflict(listeners.as_ref(), &binds, addr, port, true) {
            return Err(SockError::AddrInUse);
        }
        self.join_listeners(&mut listeners, addr, port);
        Ok(())
    }

    fn join_listeners<A: Ord>(
        self: &Arc<Self>,
        listeners: &mut Option<ListenerMap<A>>,
        addr: A,
        port: u16,
    ) {
        listeners
            .get_or_insert_with(BTreeMap::new)
            .entry((self.net_ns_id(), addr, port))
            .or_default()
            .push(self.clone());
    }

    /// Take this socket out of the listeners of `(addr, port)`, if it is one.
    pub(super) fn leave_listeners<A: Ord>(
        &self,
        listeners: &IrqSafeSpinLock<Option<ListenerMap<A>>>,
        addr: A,
        port: u16,
    ) {
        let mut listeners = listeners.lock();
        let Some(map) = listeners.as_mut() else {
            return;
        };
        let key = (self.net_ns_id(), addr, port);
        if let Some(group) = map.get_mut(&key) {
            group.retain(|l| !core::ptr::eq(Arc::as_ptr(l), self));
            if group.is_empty() {
                map.remove(&key);
            }
        }
    }
}
