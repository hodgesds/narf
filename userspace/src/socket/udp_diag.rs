// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/ipv4/udp_diag.c (udp_dump)
// Linux kernel credits: see LICENSES.md.

//! The UDP sockets of programs a few at a time, for `NETLINK_SOCK_DIAG` and
//! `/proc/net/udp`.

use super::*;
use narf_net::netlink_diag::{
    DiagTraits, UdpDiagRecord, UserUdpPlace, UserUdpSockets, AF_INET, AF_INET6,
};

/// Bound sockets, each with the place behind it.
pub(super) type Bound = Vec<(UserUdpPlace, Arc<SocketFile>)>;

/// The next few sockets of namespace `net_ns_id` behind `from` in the table `map`,
/// in the order of their ports; none when there are no more.
pub(super) fn next_of(
    map: &BTreeMap<(u64, u16), Vec<Arc<SocketFile>>>,
    net_ns_id: u64,
    from: UserUdpPlace,
) -> Bound {
    /// So many are taken with the lock over the table held.
    const TAKEN: usize = 32;
    let mut taken = Vec::new();
    for (&(_, port), sockets) in map.range((net_ns_id, from.port)..=(net_ns_id, u16::MAX)) {
        let mut first = 0;
        if port == from.port && from.inode != 0 {
            first = narf_net::netlink_dump::behind(sockets, from.index, |socket| {
                socket.inode.ino == from.inode
            });
        }
        for (index, socket) in sockets.iter().enumerate().skip(first) {
            let inode = socket.inode.ino;
            taken.push((UserUdpPlace { port, index, inode }, socket.clone()));
            if taken.len() == TAKEN {
                return taken;
            }
        }
    }
    taken
}

/// All sockets that `next` gives.
pub(super) fn all_of(net_ns_id: u64, next: fn(u64, UserUdpPlace) -> Bound) -> Vec<Arc<SocketFile>> {
    let mut all = Vec::new();
    let mut place = UserUdpPlace::default();
    loop {
        let bound = next(net_ns_id, place);
        let Some((last, _)) = bound.last() else {
            return all;
        };
        place = *last;
        all.extend(bound.into_iter().map(|(_, socket)| socket));
    }
}

/// [`narf_net::netlink_diag::UserSockets::udp`].
pub(super) fn sockets_from(net_ns_id: u64, family: u8, from: UserUdpPlace) -> UserUdpSockets {
    let (bound, record): (Bound, fn(&SocketFile) -> Option<UdpDiagRecord>) = match family {
        AF_INET => (inet_dgram::bound_from(net_ns_id, from), record4),
        AF_INET6 => (inet6_dgram::bound_from(net_ns_id, from), record6),
        _ => return Vec::new(),
    };
    bound
        .into_iter()
        .map(|(place, socket)| (place, record(&socket)))
        .collect()
}

/// The device that the socket is bound to, and what else a filter may ask.
fn traits(socket: &SocketFile) -> (u32, DiagTraits) {
    let port_named = match &*socket.state.lock() {
        SocketState::InetDgram { port_locked, .. }
        | SocketState::Inet6Dgram { port_locked, .. } => *port_locked,
        _ => false,
    };
    let options = socket.options.lock();
    let traits = DiagTraits {
        port_named,
        mark: options.ext.mark,
        cgroup: socket.cgroup_id(),
    };
    (options.bindtodevice_index, traits)
}

fn record4(socket: &SocketFile) -> Option<UdpDiagRecord> {
    let (ifindex, traits) = traits(socket);
    let socket = inet_dgram::snapshot_of(socket)?;
    // `inet_diag_sockid` carries IPv4 in the first word.
    let widen = |addr: [u8; 4]| {
        let mut out = [0; 16];
        out[..4].copy_from_slice(&addr);
        out
    };
    Some(UdpDiagRecord {
        state: socket.state_code,
        local_addr: widen(socket.local_addr),
        local_port: socket.local_port,
        remote_addr: widen(socket.remote_addr),
        remote_port: socket.remote_port,
        tx_queue: socket.tx_queue,
        rx_queue: socket.rx_queue,
        uid: socket.uid,
        inode: socket.inode,
        v6only: false,
        ifindex,
        traits,
    })
}

fn record6(socket: &SocketFile) -> Option<UdpDiagRecord> {
    let (ifindex, traits) = traits(socket);
    let socket = inet6_dgram::snapshot_of(socket)?;
    Some(UdpDiagRecord {
        state: socket.state_code,
        local_addr: socket.local_addr,
        local_port: socket.local_port,
        remote_addr: socket.remote_addr,
        remote_port: socket.remote_port,
        tx_queue: socket.tx_queue,
        rx_queue: socket.rx_queue,
        uid: socket.uid,
        inode: socket.inode,
        v6only: socket.v6only,
        ifindex,
        traits,
    })
}
