// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/udp.c (compute_score, __udp4_lib_lookup,
// __udp_is_mcast_sock), net/ipv6/udp.c (compute_score, __udp6_lib_lookup,
// __udp_v6_is_mcast_sock).
// Linux kernel credits: see LICENSES.md.

//! Which bound UDP sockets get a datagram. AF_INET and AF_INET6 sockets have a
//! table each, and an IPv4 datagram looks in both: an AF_INET6 socket takes it
//! on `::` without IPV6_V6ONLY and on a v4-mapped address. One table is locked
//! at a time, and nothing here drops the last reference to a socket under a lock.

use super::inet6_dgram::{self, INET6_DGRAM_BOUND};
use super::inet_dgram::{self, INET_DGRAM_BOUND};
use super::reuseport::Candidates;
use super::*;
use core::net::IpAddr;
use narf_net::reuseport::{self, Packet};
use narf_net::udp_sock::RxIpMeta;

/// Every datagram socket of a family bound to a port, per `(net_ns_id, port)`,
/// newest first. A lookup goes by their places in the hash chain (`InChain`). Any
/// number of them may share one, and get the copies of a datagram to a group.
pub(super) type DgramMap = BTreeMap<(u64, u16), TcbQueue<TcbArc<SocketFile>>>;

/// Sockets that were found under the lock of a table.
pub(super) type Found = TcbChunks<TcbArc<SocketFile>>;

type DgramTable = IrqSafeSpinLock<Option<DgramMap>>;

/// A datagram as it arrives, with addresses of its own family.
#[derive(Clone, Copy)]
pub(super) struct Arrival<A> {
    pub(super) ns: u64,
    pub(super) from: (A, u16),
    pub(super) to: (A, u16),
    /// The arrival device, 0 for a caller that does not know it, which matches
    /// any binding.
    pub(super) dev: u32,
}

/// What a lookup needs to know of a bound socket, with addresses of the
/// datagram's family. The default of `A` is any address.
#[derive(Clone, Copy)]
pub(super) struct BindView<A> {
    pub(super) addr: A,
    pub(super) peer: Option<(A, u16)>,
    pub(super) dev: u32,
    /// `sk->sk_family == PF_INET`.
    pub(super) inet: bool,
}

impl<A: Copy + PartialEq + Default> BindView<A> {
    /// Whether the socket takes `packet` at all: its address is the
    /// destination or any, a connected peer is the sender, and a bound device
    /// is the one of arrival.
    fn takes(&self, packet: &Arrival<A>) -> bool {
        (self.addr == packet.to.0 || self.addr == A::default())
            && self.peer.is_none_or(|peer| peer == packet.from)
            && (self.dev == 0 || packet.dev == 0 || self.dev == packet.dev)
    }
}

impl BindView<u32> {
    /// `compute_score` of `net/ipv4/udp.c`, but for SO_INCOMING_CPU.
    fn score(&self) -> u32 {
        1 + u32::from(self.inet) + 8 * u32::from(self.peer.is_some()) + 4 * u32::from(self.dev != 0)
    }
}

impl BindView<[u8; 16]> {
    /// `compute_score` of `net/ipv6/udp.c`, but for SO_INCOMING_CPU.
    fn score(&self) -> u32 {
        2 * u32::from(self.peer.is_some()) + u32::from(self.dev != 0)
    }
}

/// How a socket is bound for datagrams with addresses `A`, `None` for one that
/// takes none of them.
type View<A> = fn(&SocketFile) -> Option<BindView<A>>;

/// The sockets of `table` that can take `packet` (`udp4_lib_lookup2`).
fn candidates_of<A: Copy + PartialEq + Default>(
    table: &DgramTable,
    packet: &Arrival<A>,
    view: View<A>,
    score: fn(&BindView<A>) -> u32,
    found: &mut Candidates,
) {
    let table = table.lock();
    let sockets = table
        .as_ref()
        .and_then(|map| map.get(&(packet.ns, packet.to.1)));
    found.extend(sockets.into_iter().flatten().filter_map(|socket| {
        let view = view(socket).filter(|view| view.takes(packet))?;
        let exact = view.addr == packet.to.0;
        Some(socket.candidate(exact, score(&view), view.peer.is_some()))
    }));
}

/// A datagram that a socket is looked up for, as the program of a group sees
/// it: what its IP header said, and what is in it.
pub(super) type Datagram<'a> = (RxIpMeta, &'a [u8]);

/// The one of `found` that takes a datagram `from` one end `to` the other.
fn choose(
    found: Candidates,
    (ns, ifindex): (u64, u32),
    from: (IpAddr, u16),
    to: (IpAddr, u16),
    datagram: Option<Datagram<'_>>,
) -> Option<TcbArc<SocketFile>> {
    let len = datagram.map_or(0, |(_, payload)| payload.len());
    let mut header = [0; 8];
    header[..2].copy_from_slice(&from.1.to_be_bytes());
    header[2..4].copy_from_slice(&to.1.to_be_bytes());
    header[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
    let packet = datagram.map(|(meta, payload)| Packet {
        src: from.0,
        dst: to.0,
        protocol: IPPROTO_UDP as u8,
        ttl: meta.ttl,
        tos: meta.tos,
        ifindex,
        header: &header,
        payload,
    });
    reuseport::lookup(found, reuseport::flow_hash(ns, from, to), packet.as_ref())
}

/// Add the sockets of `table` that get a copy of a datagram to several
/// (`__udp_is_mcast_sock`, `__udp_v6_is_mcast_sock`) to `found`.
fn copies_of<A: Copy + PartialEq + Default>(
    table: &DgramTable,
    packet: &Arrival<A>,
    view: View<A>,
    found: &mut Found,
) {
    let table = table.lock();
    let sockets = table
        .as_ref()
        .and_then(|map| map.get(&(packet.ns, packet.to.1)));
    let taking = sockets
        .into_iter()
        .flatten()
        .filter(|socket| view(socket).is_some_and(|view| view.takes(packet)));
    found.extend(taking.cloned());
}

/// `__udp4_lib_lookup`: the socket that an IPv4 datagram is for. One that an
/// ICMP error is about has no `datagram`.
pub(super) fn lookup4(
    packet: &Arrival<u32>,
    datagram: Option<Datagram<'_>>,
) -> Option<TcbArc<SocketFile>> {
    let mut found = Candidates::new();
    let score = BindView::<u32>::score;
    let (inet, inet6): (View<u32>, View<u32>) = (inet_dgram::view_of, inet6_dgram::view4_of);
    candidates_of(&INET_DGRAM_BOUND, packet, inet, score, &mut found);
    candidates_of(&INET6_DGRAM_BOUND, packet, inet6, score, &mut found);
    let end = |(ip, port): (u32, u16)| (IpAddr::V4(ip.into()), port);
    let on = (packet.ns, packet.dev);
    choose(found, on, end(packet.from), end(packet.to), datagram)
}

/// The sockets that get a copy of an IPv4 datagram to a group or a broadcast
/// address (`__udp4_lib_mcast_deliver`, `ip_mc_sf_allow`).
pub(super) fn copies4(packet: &Arrival<u32>) -> Found {
    let mut found = Found::new();
    copies_of(&INET_DGRAM_BOUND, packet, inet_dgram::view_of, &mut found);
    copies_of(
        &INET6_DGRAM_BOUND,
        packet,
        inet6_dgram::view4_of,
        &mut found,
    );
    found.retain(|socket| sockopt::ip_mc_sf_allow(socket, packet.to.0, packet.from.0, packet.dev));
    found
}

/// `__udp6_lib_lookup`: the socket that an IPv6 datagram is for.
pub(super) fn lookup6(
    packet: &Arrival<[u8; 16]>,
    datagram: Option<Datagram<'_>>,
) -> Option<TcbArc<SocketFile>> {
    let mut found = Candidates::new();
    let score = BindView::<[u8; 16]>::score;
    let view: View<[u8; 16]> = inet6_dgram::view_of;
    candidates_of(&INET6_DGRAM_BOUND, packet, view, score, &mut found);
    let end = |(ip, port): ([u8; 16], u16)| (IpAddr::V6(ip.into()), port);
    let on = (packet.ns, packet.dev);
    choose(found, on, end(packet.from), end(packet.to), datagram)
}

/// The sockets that get a copy of an IPv6 datagram to a group
/// (`__udp6_lib_mcast_deliver`, `inet6_mc_check`).
pub(super) fn copies6(packet: &Arrival<[u8; 16]>) -> Found {
    let mut found = Found::new();
    copies_of(&INET6_DGRAM_BOUND, packet, inet6_dgram::view_of, &mut found);
    found.retain(|socket| sockopt::inet6_mc_check(socket, &packet.to.0, &packet.from.0));
    found
}
