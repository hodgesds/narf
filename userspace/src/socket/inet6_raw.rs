// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where the messages of raw IPv6 sockets go (`rawv6_sendmsg`, net/ipv6/raw.c of v7.4).

use alloc::string::String;

use narf_net::ipv6::addrs;
use narf_net::ipv6::icmp6_sock::{self, Alert};
use narf_net::ipv6::route::{self, Flow6, NextHop};

use super::inet6_dgram::Inet6Peer;
use super::sockopt::{ifindex_name, is_multicast_v6, LOOPBACK_IFINDEX};
use super::{SockError, SockOptions, SocketFile, SocketState};

/// How a message leaves: the device, the neighbour that it goes to, and its source.
pub(super) struct Way {
    pub(super) iface: String,
    pub(super) nexthop: [u8; 16],
    pub(super) source: [u8; 16],
}

/// The address that a send names. In the place of a port there is a protocol: that of the
/// socket, `protocol`, or none (EINVAL).
pub(super) fn named(dest: Inet6Peer, protocol: u32) -> Result<Inet6Peer, SockError> {
    const IPPROTO_RAW: u32 = 255;
    let (to, named, scope) = dest;
    let named = u32::from(named);
    if named > IPPROTO_RAW || (named != 0 && named != protocol && protocol != IPPROTO_RAW) {
        return Err(SockError::InvalidArg);
    }
    Ok((to, 0, scope))
}

/// `::` stands for this host.
pub(super) fn or_loopback(dest: Inet6Peer) -> Inet6Peer {
    let (mut to, port, scope) = dest;
    if to == [0; 16] {
        to[15] = 1;
    }
    (to, port, scope)
}

/// `flowi6_oif`: the scope of an address that needs one, the device that the socket is
/// bound to, or what IPV6_MULTICAST_IF and IPV6_UNICAST_IF say. 0 if there is none.
fn output_device(dest: &Inet6Peer, options: &SockOptions) -> u32 {
    let (to, _, scope) = dest;
    let group = is_multicast_v6(to);
    // `__ipv6_addr_needs_scope_id`.
    let needs_scope = (group && matches!(to[1] & 0xf, 1 | 2))
        || addrs::scope_of(to) == addrs::AddrScope::LinkLocal;
    let own = if group {
        options.ext.ipv6_mcast_oif
    } else {
        options.ext.ipv6_ucast_oif
    };
    let scope = if needs_scope { *scope } else { 0 };
    [scope, options.bindtodevice_index, own]
        .into_iter()
        .find(|index| *index != 0)
        .unwrap_or(0)
}

/// `ip6_dst_lookup_flow`: the way of what `flow` says to `dest`. Without a route it is
/// ENETUNREACH, and EADDRNOTAVAIL if there is no address to send from.
pub(super) fn way_to(
    ns: u64,
    dest: &Inet6Peer,
    options: &SockOptions,
    flow: &Flow6<'_>,
) -> Result<Way, SockError> {
    let to = &dest.0;
    let found = match output_device(dest, options) {
        0 => route::find_in(ns, to, None, flow),
        // No route for groups goes out of it (`addrconf_add_mroute`).
        LOOPBACK_IFINDEX if is_multicast_v6(to) => Err(None),
        index => match ifindex_name(ns, index) {
            Some(name) => route::find_on_in(ns, to, &name, flow),
            None => Err(None),
        },
    };
    let (iface, nexthop) = match found {
        Ok(NextHop::Direct(iface)) => (iface, *to),
        Ok(NextHop::Gateway { iface, gateway }) => (iface, gateway),
        Ok(NextHop::Unreachable) | Err(None) => return Err(super::inet6_dgram::no_route(ns)),
        Err(Some(errno)) => return Err(SockError::from_stack(errno)),
    };
    let source = if flow.src != [0; 16] {
        flow.src
    } else {
        addrs::source_preferring(ns, &iface, to, flow.prefs).ok_or(SockError::AddrNotAvail)?
    };
    Ok(Way {
        iface,
        nexthop,
        source,
    })
}

impl SocketFile {
    fn alert(&self, sel: i32) -> Alert {
        let options = self.options.lock();
        Alert {
            sel,
            device: options.bindtodevice_index,
            isolated: options.ext.ipv6_router_alert_isolate,
        }
    }

    /// `ip6_ra_control`: from now on the socket, one of IPPROTO_RAW, gets the packets that a
    /// router passes on whose Router Alert has the value `sel`, or with one below 0 none.
    pub(super) fn router_alert(&self, sel: i32) -> Result<(), SockError> {
        use narf_lib::errno::{EADDRINUSE, EINVAL, ENOBUFS};
        let (net_ns_id, alert) = (self.net_ns_id(), self.alert(sel));
        let mut state = self.state.lock();
        let SocketState::Inet6Raw { icmp6_sock_id, .. } = &mut *state else {
            return Err(SockError::from_stack(EINVAL as i32));
        };
        match *icmp6_sock_id {
            Some(_) if sel >= 0 => Err(SockError::from_stack(EADDRINUSE as i32)),
            None if sel >= 0 => {
                *icmp6_sock_id = Some(icmp6_sock::open_alert(net_ns_id, alert));
                Ok(())
            }
            Some(id) => {
                *icmp6_sock_id = None;
                icmp6_sock::close(id);
                Ok(())
            }
            None => Err(SockError::from_stack(ENOBUFS as i32)),
        }
    }

    /// The socket is bound to another device, or isolated or not: what
    /// [`Self::router_alert`] has asked for goes by that.
    pub(crate) fn router_alert_follows(&self) {
        if self.protocol != super::IPPROTO_RAW {
            return;
        }
        let now = self.alert(0);
        if let SocketState::Inet6Raw {
            icmp6_sock_id: Some(id),
            ..
        } = &*self.state.lock()
        {
            icmp6_sock::set_alert(*id, |old| Alert {
                sel: old.map_or(-1, |old| old.sel),
                ..now
            });
        }
    }
}

/// `ipv6_raw_deliver`, `rawv6_rcv`: the payload of a packet goes to every raw socket of its
/// protocol that it is for. Returns whether there is one, which may have no room for it.
pub(super) fn deliver(packet: &narf_net::ipv6::raw6::Arrived<'_>) -> bool {
    let protocol = u32::from(packet.protocol);
    let link_local = packet.src[0] == 0xfe && packet.src[1] & 0xc0 == 0x80;
    let mut wanted = false;
    for socket in super::proc_sockets::raw6_sockets_in(packet.net_ns_id, protocol) {
        let (limit, bound) = {
            let options = socket.options.lock();
            (options.rcvbuf as usize, options.bindtodevice_index)
        };
        if bound != 0 && bound != packet.ifindex {
            continue;
        }
        let mut state = socket.state.lock();
        let SocketState::Inet6Raw {
            local_addr,
            peer,
            inbox,
            rx_bytes,
            ..
        } = &mut *state
        else {
            continue;
        };
        if (*local_addr != [0; 16] && *local_addr != packet.dst)
            || peer.is_some_and(|(peer, _)| peer != packet.src)
        {
            continue;
        }
        wanted = true;
        if *rx_bytes >= limit {
            continue;
        }
        *rx_bytes += packet.payload.len() + narf_net::raw_sock::SKB_TRUESIZE_OVERHEAD;
        inbox.push_back(super::DgramPacket6 {
            peer_addr: packet.src,
            peer_port: 0,
            dport: 0,
            scope_id: if link_local { packet.ifindex } else { 0 },
            ifindex: packet.ifindex,
            destination: packet.dst,
            hop_limit: i32::from(packet.hop_limit),
            traffic_class: packet.traffic_class,
            flow_label: packet.flow_label,
            payload: packet.payload.to_vec(),
            gso_size: 0,
            tstamp_ns: super::rx_tstamp_now_ns(),
            hwtstamp_ns: narf_net::sock_tstamp::current_rx_hwtstamp(),
            pkt_len: 0,
            inet4_rx: None,
        });
        socket.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
        drop(state);
        socket.dgram_readiness.notify(narf_filesystem::POLL_IN);
    }
    if wanted {
        narf_net::readiness::notify(0);
    }
    wanted
}
