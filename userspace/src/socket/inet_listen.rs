// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_connection_sock.c (inet_csk_listen_start),
// net/ipv4/inet_hashtables.c (inet_lhash2_lookup).
// Linux kernel credits: see LICENSES.md.

//! The TCP sockets that listen on a port, for AF_INET and AF_INET6. Which of
//! them may share it is for `tcp_port` to say.

use super::{SockError, SockOptions, SocketFile, INET6_LISTENERS, INET_LISTENERS};
use alloc::collections::BTreeMap;
use core::net::Ipv4Addr;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

/// The listening sockets by (network namespace, address, port): several with
/// SO_REUSEPORT, or bound to different devices. That may be any number.
pub(super) type ListenerMap<A> = BTreeMap<(u64, A, u16), TcbChunks<TcbArc<SocketFile>>>;

/// Where a connection within the host arrives.
#[derive(Clone, Copy)]
pub(super) struct Arriving {
    pub(super) ns: u64,
    pub(super) port: u16,
    pub(super) dev: u32,
}

/// `inet_lhash2_lookup`: the listener on `addr`, for which `serves` holds, that
/// takes a connection. One bound to the device comes before one that is not
/// bound to any, and those of an SO_REUSEPORT group share the connections
/// (`reuseport_select_sock`).
fn listener_on<A: Ord>(
    listeners: &IrqSafeSpinLock<Option<ListenerMap<A>>>,
    addr: A,
    Arriving { ns, port, dev }: Arriving,
    serves: fn(&SockOptions) -> bool,
) -> Option<TcbArc<SocketFile>> {
    let listeners = listeners.lock();
    let group = listeners.as_ref()?.get(&(ns, addr, port))?;
    // Whether it is bound to `dev`, or `None` if it is to another device.
    let takes = |listener: &TcbArc<SocketFile>| {
        let options = listener.options.lock();
        let bound = options.bindtodevice_index;
        (serves(&options) && (bound == 0 || bound == dev)).then_some(bound != 0)
    };
    let best = group.iter().filter_map(takes).max()?;
    let equal = |listener: &&TcbArc<SocketFile>| takes(listener) == Some(best);
    let pick = match group.iter().filter(equal).count() {
        0 => return None,
        1 => 0,
        n => usize::from(narf_net::ip_output::get_random_u16()) % n,
    };
    group.iter().filter(equal).nth(pick).cloned()
}

/// The listener for an IPv4 connection to `ip`: of those on this address, and
/// then of those on any, an AF_INET one before an AF_INET6 one
/// (`compute_score`). That one is on a v4-mapped address, or on `::` without
/// IPV6_V6ONLY.
pub(super) fn listener4(ip: u32, to: Arriving) -> Option<TcbArc<SocketFile>> {
    let mapped = |ip: u32| Ipv4Addr::from(ip).to_ipv6_mapped().octets();
    let inet = |ip| listener_on(&INET_LISTENERS, ip, to, |_| true);
    let inet6 = |ip| listener_on(&INET6_LISTENERS, ip, to, |options| !options.ipv6_v6only);
    inet(ip)
        .or_else(|| inet6(mapped(ip)))
        .or_else(|| inet(0))
        .or_else(|| inet6(mapped(0)))
        .or_else(|| inet6([0; 16]))
}

/// The listener for an IPv6 connection to `ip`.
pub(super) fn listener6(ip: [u8; 16], to: Arriving) -> Option<TcbArc<SocketFile>> {
    let inet6 = |ip| listener_on(&INET6_LISTENERS, ip, to, |_| true);
    inet6(ip).or_else(|| inet6([0; 16]))
}

/// `sk_acceptq_is_full`: a listener holds one connection more than its backlog,
/// which `listen` limits to `net.core.somaxconn` of the listener's namespace.
pub(super) fn accept_queue_is_full(
    pending: &TcbQueue<TcbArc<SocketFile>>,
    backlog: u32,
    net_ns_id: u64,
) -> bool {
    pending.len() > narf_lib::sysctl::tcp::of(net_ns_id).clamp_backlog(backlog as usize)
}

impl SocketFile {
    /// Join the listeners of `(addr, port)`, which this socket holds, unless
    /// another socket began to listen there since the bind: EADDRINUSE
    /// (`inet_csk_listen_start`). The caller holds this socket's state lock
    /// until it is a listener, so a connect that finds it here waits for that.
    pub(super) fn start_listening<A: Ord>(
        self: &TcbArc<Self>,
        listeners: &IrqSafeSpinLock<Option<ListenerMap<A>>>,
        addr: A,
        port: u16,
    ) -> Result<(), SockError> {
        if !self.tcp_start_listening() {
            return Err(SockError::AddrInUse);
        }
        listeners
            .lock()
            .get_or_insert_with(BTreeMap::new)
            .entry((self.net_ns_id(), addr, port))
            .or_default()
            .push(self.clone());
        Ok(())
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
            group.retain(|l| !core::ptr::eq(TcbArc::as_ptr(l), self));
            if group.is_empty() {
                map.remove(&key);
            }
        }
    }
}
