// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_connection_sock.c (inet_csk_listen_start),
// net/ipv4/inet_hashtables.c (inet_lhash2_lookup).
// Linux kernel credits: see LICENSES.md.

//! The TCP sockets that listen on a port, for AF_INET and AF_INET6. Which of
//! them may share it is for `tcp_port` to say.

use super::reuseport::Candidates;
use super::{
    SockError, SockOptions, SocketFile, AF_INET, INET6_LISTENERS, INET_LISTENERS, IPPROTO_TCP,
};
use alloc::collections::BTreeMap;
use core::net::{Ipv4Addr, SocketAddr};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_map::TcbChunks;
use narf_net::reuseport::{self, Packet};

/// The listening sockets by (network namespace, address, port): several with
/// SO_REUSEPORT, or bound to different devices. That may be any number.
pub(super) type ListenerMap<A> = BTreeMap<(u64, A, u16), TcbChunks<TcbArc<SocketFile>>>;

/// A connection within the host that looks for its listener.
#[derive(Clone, Copy, Debug)]
pub(super) struct Arriving {
    pub(super) ns: u64,
    /// The device that it arrives on.
    pub(super) dev: u32,
    pub(super) from: SocketAddr,
    pub(super) to: SocketAddr,
}

impl Arriving {
    /// Add those of `listeners` on `addr` that take it to `found`.
    fn look_on<A: Ord>(
        &self,
        listeners: &IrqSafeSpinLock<Option<ListenerMap<A>>>,
        (addr, exact): (A, bool),
        serves: fn(&SockOptions) -> bool,
        found: &mut Candidates,
    ) {
        let listeners = listeners.lock();
        let on_port = listeners
            .as_ref()
            .and_then(|map| map.get(&(self.ns, addr, self.to.port())));
        found.extend(on_port.into_iter().flatten().filter_map(|listener| {
            let bound = {
                let options = listener.options.lock();
                let bound = options.bindtodevice_index;
                if !serves(&options) || (bound != 0 && bound != self.dev) {
                    return None;
                }
                bound != 0
            };
            let inet = self.to.is_ipv4() && listener.domain == AF_INET;
            let score = 1 + u32::from(bound) + u32::from(inet);
            Some(listener.candidate(exact, score, false))
        }));
    }

    /// The one of `found` that takes it, as the SYN that it stands for.
    fn choose(&self, found: Candidates) -> Option<TcbArc<SocketFile>> {
        const SYN: [u8; 2] = [5 << 4, 2];
        let (src, dst) = (self.from.ip().to_canonical(), self.to.ip().to_canonical());
        let mut header = [0; 20];
        header[..2].copy_from_slice(&self.from.port().to_be_bytes());
        header[2..4].copy_from_slice(&self.to.port().to_be_bytes());
        header[12..14].copy_from_slice(&SYN);
        let packet = Packet {
            src,
            dst,
            protocol: IPPROTO_TCP as u8,
            ttl: 64,
            tos: 0,
            ifindex: self.dev,
            header: &header,
            payload: &[],
        };
        let hash = reuseport::flow_hash(self.ns, (src, self.from.port()), (dst, self.to.port()));
        reuseport::lookup(found, hash, Some(&packet))
    }
}

/// `__inet_lookup_listener`: the listener for an IPv4 connection to `ip`, of
/// those on this address or else of those on any. An AF_INET6 one is on a
/// v4-mapped address, or on `::` without IPV6_V6ONLY.
pub(super) fn listener4(ip: u32, conn: &Arriving) -> Option<TcbArc<SocketFile>> {
    let mapped = |ip: u32| Ipv4Addr::from(ip).to_ipv6_mapped().octets();
    let serves4 = |options: &SockOptions| !options.ipv6_v6only;
    let mut found = Candidates::new();
    for (ip, exact) in [(ip, true), (0, false)] {
        conn.look_on(&INET_LISTENERS, (ip, exact), |_| true, &mut found);
        conn.look_on(&INET6_LISTENERS, (mapped(ip), exact), serves4, &mut found);
    }
    conn.look_on(&INET6_LISTENERS, ([0; 16], false), serves4, &mut found);
    conn.choose(found)
}

/// `inet6_lookup_listener`: the listener for an IPv6 connection to `ip`.
pub(super) fn listener6(ip: [u8; 16], conn: &Arriving) -> Option<TcbArc<SocketFile>> {
    let mut found = Candidates::new();
    for on in [(ip, true), ([0; 16], false)] {
        conn.look_on(&INET6_LISTENERS, on, |_| true, &mut found);
    }
    conn.choose(found)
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
        let mut listeners = listeners.lock();
        let on_port = listeners
            .get_or_insert_with(BTreeMap::new)
            .entry((self.net_ns_id(), addr, port))
            .or_default();
        // `inet_hash`.
        self.enter_chain(on_port.iter().rev());
        on_port.push(self.clone());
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
            let before = group.len();
            group.retain(|l| !core::ptr::eq(TcbArc::as_ptr(l), self));
            if group.len() < before {
                self.leave_group();
            }
            if group.is_empty() {
                map.remove(&key);
            }
        }
    }
}
