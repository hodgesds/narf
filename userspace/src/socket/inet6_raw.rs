// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where the messages of raw IPv6 sockets go (`rawv6_sendmsg`, net/ipv6/raw.c of v7.4).

use alloc::string::String;

use narf_net::ipv6::addrs;
use narf_net::ipv6::route::{self, Flow6, NextHop};

use super::inet6_dgram::Inet6Peer;
use super::sockopt::{ifindex_name, is_multicast_v6, LOOPBACK_IFINDEX};
use super::{SockError, SockOptions};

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
