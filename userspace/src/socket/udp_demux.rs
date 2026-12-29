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
use super::*;

/// Every datagram socket of a family bound to a port, per `(net_ns_id, port)`,
/// newest first. Newest-first is the order `udp_lib_get_port` leaves the hash
/// chain in (`hlist_add_head_rcu`), and it decides score ties. Any number of
/// them may share one, and get the copies of a datagram to a group.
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
    /// The SO_REUSEPORT group of the socket, by what its address and device do
    /// not tell: the uid and IPV6_V6ONLY (`udp_reuseport_add_sock`).
    pub(super) group: Option<(u32, bool)>,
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

    /// `compute_score`, `None` for a socket that does not take the datagram.
    /// Sockets on the very address count more than any on the wildcard one,
    /// which Linux looks at only when there is none of those.
    fn score(&self, packet: &Arrival<A>) -> Option<u32> {
        self.takes(packet).then(|| {
            32 * u32::from(self.addr == packet.to.0)
                + 8 * u32::from(self.peer.is_some())
                + 4 * u32::from(self.dev != 0)
                + u32::from(self.inet)
        })
    }
}

/// The highest score that a socket of `table` has for `packet`, and the first
/// with it, or the whole SO_REUSEPORT group of that one.
fn best_of<A: Copy + PartialEq + Default>(
    table: &DgramTable,
    packet: &Arrival<A>,
    view: fn(&SocketFile) -> Option<BindView<A>>,
) -> Option<(u32, Found)> {
    let table = table.lock();
    let sockets = table.as_ref()?.get(&(packet.ns, packet.to.1))?;
    let scored: TcbChunks<_> = sockets
        .iter()
        .filter_map(|socket| {
            let view = view(socket)?;
            let group = view.group.filter(|_| view.peer.is_none());
            Some((view.score(packet)?, group, socket))
        })
        .collect();
    let best = scored.iter().map(|(score, ..)| *score).max()?;
    let mut equal = scored.into_iter().filter(|(score, ..)| *score == best);
    let (_, group, first) = equal.next()?;
    let mut found = Found::from_iter([first.clone()]);
    if group.is_some() {
        let others = equal.filter(|(_, theirs, _)| *theirs == group);
        found.extend(others.map(|(.., socket)| socket.clone()));
    }
    Some((best, found))
}

/// `reuseport_select_sock`: the socket of `group` for a flow from `src` and
/// `sport`, the same for all of its datagrams.
fn pick(mut group: Found, src: u32, sport: u16) -> Option<TcbArc<SocketFile>> {
    if group.is_empty() {
        return None;
    }
    let hash = src.wrapping_mul(0x9E37_79B9) ^ u32::from(sport).wrapping_mul(0x85EB_CA6B);
    Some(group.swap_remove(hash as usize % group.len()))
}

/// Add the sockets of `table` that get a copy of a datagram to several
/// (`__udp_is_mcast_sock`, `__udp_v6_is_mcast_sock`) to `found`.
fn copies_of<A: Copy + PartialEq + Default>(
    table: &DgramTable,
    packet: &Arrival<A>,
    view: fn(&SocketFile) -> Option<BindView<A>>,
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

/// `__udp4_lib_lookup`: the socket that an IPv4 datagram is for.
pub(super) fn lookup4(packet: &Arrival<u32>) -> Option<TcbArc<SocketFile>> {
    let inet = best_of(&INET_DGRAM_BOUND, packet, inet_dgram::view_of);
    let inet6 = best_of(&INET6_DGRAM_BOUND, packet, inet6_dgram::view4_of);
    let (_, group) = [inet, inet6]
        .into_iter()
        .flatten()
        .max_by_key(|(score, _)| *score)?;
    pick(group, packet.from.0, packet.from.1)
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
    found.retain(|socket| sockopt::ip_mc_sf_allow(socket, packet.to.0, packet.dev));
    found
}

/// `__udp6_lib_lookup`: the socket that an IPv6 datagram is for.
pub(super) fn lookup6(packet: &Arrival<[u8; 16]>) -> Option<TcbArc<SocketFile>> {
    let (_, group) = best_of(&INET6_DGRAM_BOUND, packet, inet6_dgram::view_of)?;
    let src = packet.from.0.chunks_exact(4).fold(0u32, |hash, word| {
        hash.rotate_left(5) ^ u32::from_be_bytes([word[0], word[1], word[2], word[3]])
    });
    pick(group, src, packet.from.1)
}

/// The sockets that get a copy of an IPv6 datagram to a group
/// (`__udp6_lib_mcast_deliver`, `inet6_mc_check`).
pub(super) fn copies6(packet: &Arrival<[u8; 16]>) -> Found {
    let mut found = Found::new();
    copies_of(&INET6_DGRAM_BOUND, packet, inet6_dgram::view_of, &mut found);
    found.retain(|socket| sockopt::inet6_mc_check(socket, &packet.to.0));
    found
}
