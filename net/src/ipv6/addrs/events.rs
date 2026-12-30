// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What follows from an address that comes into use, changes or goes
//! (`__ipv6_ifa_notify`, `inet6_addr_modify`, `addrconf_prefix_route` and
//! `cleanup_prefix_route`, net/ipv6/addrconf.c of v7.4): the messages, and the routes to
//! its prefix and to its peer.

use super::*;
use crate::ipv6::route::Route;
use crate::netlink_route::{Told6, RTM_DELADDR, RTM_DELROUTE, RTM_NEWROUTE, RTN_UNICAST};

/// The metric of the route to the prefix of `ifa` or to its peer: `IP6_RT_PRIO_ADDRCONF`
/// where `rt_priority` is 0.
fn metric_of(rt_priority: u32) -> u32 {
    match rt_priority {
        0 => 256,
        metric => metric,
    }
}

/// `inet6_ifa_notify`: the listeners are told of the address as it is.
pub(super) fn tell(net_ns_id: u64, msg_type: u16, ifa: &Ifa) {
    crate::netlink_route::rtmsg_ifaddr6(net_ns_id, msg_type, ifa);
}

/// `ipv6_ifa_notify(RTM_NEWADDR)`: `ifa` is in use, a router shares the anycast address of
/// its subnet, and its peer is on the link.
#[inline(never)]
pub(super) fn came_into_use(net_ns_id: u64, ifa: &Ifa) {
    tell(net_ns_id, RTM_NEWADDR, ifa);
    let iface = &ifa.addr.iface;
    join_groups(net_ns_id, iface);
    if let Some(peer) = ifa.peer.filter(|_| takes_routes(net_ns_id, iface)) {
        add_route(net_ns_id, iface, &peer, 128, ifa.rt_priority, 0);
    }
}

/// `ipv6_ifa_notify(RTM_DELADDR)`: `ifa` is no longer in the table, its groups are left,
/// and the route to its peer goes.
#[inline(never)]
pub(super) fn left(net_ns_id: u64, ifa: &Ifa) {
    let iface = &ifa.addr.iface;
    tell(net_ns_id, RTM_DELADDR, ifa);
    leave_groups(net_ns_id, &ifa.addr, ifa.brought);
    let to_peer = ifa
        .peer
        .and_then(|peer| prefix_route(net_ns_id, iface, &peer, 128));
    if let Some(route) = to_peer {
        delete_route(net_ns_id, route);
    }
    route::forget_source_in(net_ns_id, &ifa.addr.addr);
}

/// `fib6_nh_init`: a device that is down, or that IPv6 is disabled on, gets no route.
pub(super) fn takes_routes(net_ns_id: u64, iface: &str) -> bool {
    crate::iface::lookup_in(net_ns_id, iface).is_none_or(|dev| dev.link_up)
        && !crate::ipv6::conf::is_disabled(net_ns_id, iface)
}

/// `addrconf_get_prefix_route`: the first route out of `iface` to the first `len` bits of
/// `to` that leads through no gateway.
fn prefix_route(net_ns_id: u64, iface: &str, to: &[u8; 16], len: u8) -> Option<Route> {
    let routes = route::list_prefix_in(net_ns_id, &prefix_of(to, len), len);
    routes
        .into_iter()
        .find(|r| r.iface == iface && r.gateway.is_none())
}

fn delete_route(net_ns_id: u64, route: Route) {
    route::own_prefix_route_in(net_ns_id, &route, None);
    tell_prefix_route(net_ns_id, Told6::of(RTM_DELROUTE), route);
}

/// `addrconf_prefix_route`: the first `len` bits of `to` are on the link of `iface` until
/// `deadline_ns`, 0 for ever. The listeners are told of a new route. One with the same
/// metric is enough, and one that has no end keeps none.
#[inline(never)]
fn add_route(
    net_ns_id: u64,
    iface: &str,
    to: &[u8; 16],
    len: u8,
    rt_priority: u32,
    deadline_ns: u64,
) {
    let new = Route {
        prefix: prefix_of(to, len),
        prefix_len: len,
        gateway: None,
        iface: String::from(iface),
        metric: metric_of(rt_priority),
        valid_deadline_ns: deadline_ns,
        protocol: route::RTPROT_KERNEL,
        pref: route::PREF_MEDIUM,
    };
    if let Some(flags) = route::add_own_in(net_ns_id, new.clone()) {
        tell_prefix_route(net_ns_id, Told6::with_flags(RTM_NEWROUTE, flags), new);
    }
    if deadline_ns != 0 {
        crate::ipv6::timer::arm_gc();
    }
}

/// The prefix of `ifa` is on the link for as long as that is valid.
pub(super) fn add_prefix_route(net_ns_id: u64, addr: &Ipv6IfAddr, rt_priority: u32) {
    let ends = route_deadline(addr.valid_deadline_ns);
    let len = addr.prefix_len;
    add_route(net_ns_id, &addr.iface, &addr.addr, len, rt_priority, ends);
}

/// `modify_prefix_route`: the route to `to`, the address or the peer of `ifa`, gets the
/// metric and the end that `ifa` has now. Returns false where there is none.
fn modify_prefix_route(net_ns_id: u64, ifa: &Ifa, to: &[u8; 16]) -> bool {
    let (iface, len) = (&ifa.addr.iface, ifa.addr.prefix_len);
    let ends = route_deadline(ifa.addr.valid_deadline_ns);
    let Some(route) = prefix_route(net_ns_id, iface, to, len) else {
        return false;
    };
    if route.metric != metric_of(ifa.rt_priority) {
        delete_route(net_ns_id, route);
        add_route(net_ns_id, iface, to, len, ifa.rt_priority, ends);
        return true;
    }
    route::own_prefix_route_in(net_ns_id, &route, Some(ends));
    if ends != 0 {
        crate::ipv6::timer::arm_gc();
    }
    true
}

/// What `inet6_addr_modify` does once the table has `ifa`, which was as `before` says:
/// the listeners hear of an address that is no longer tentative, and the routes follow.
#[inline(never)]
pub(super) fn modified(net_ns_id: u64, ifa: &Ifa, before: &Known) {
    let (iface, len) = (&ifa.addr.iface, ifa.addr.prefix_len);
    // Linux looks for the old peer with the length of the address's prefix.
    let old_peer = before
        .other_peer
        .and_then(|peer| prefix_route(net_ns_id, iface, &peer, len));
    if let Some(route) = old_peer {
        delete_route(net_ns_id, route);
    }
    if !matches!(ifa.addr.state, AddrState::Tentative | AddrState::Duplicate) {
        tell(net_ns_id, RTM_NEWADDR, ifa);
    }
    if ifa.flags & IFA_F_NOPREFIXROUTE != 0 {
        if before.had_prefix_route {
            drop_prefix_route(net_ns_id, &ifa.addr);
        }
        return;
    }
    if !takes_routes(net_ns_id, iface) {
        return;
    }
    let ends = route_deadline(ifa.addr.valid_deadline_ns);
    for to in [Some(ifa.addr.addr), ifa.peer].into_iter().flatten() {
        if !before.had_prefix_route || !modify_prefix_route(net_ns_id, ifa, &to) {
            add_route(net_ns_id, iface, &to, len, ifa.rt_priority, ends);
        }
    }
}

/// `inet6_rt_notify` for the kernel's own route to the prefix of an address.
fn tell_prefix_route(net_ns_id: u64, told: Told6, own: Route) {
    let group = route::Group::of_one(crate::route::TABLE_MAIN, RTN_UNICAST, own);
    crate::netlink_route::rtmsg_routes6(net_ns_id, told, &[group]);
}

/// An address's deadline as a route's, where 0 is none.
fn route_deadline(deadline_ns: u64) -> u64 {
    if deadline_ns == u64::MAX {
        0
    } else {
        deadline_ns
    }
}

/// `check_cleanup_prefix_route`, `cleanup_prefix_route`: `addr` is gone, or has
/// no prefix route any more. The route stays while another address in the
/// prefix needs it, and no longer than that one is valid.
#[inline(never)]
pub(super) fn drop_prefix_route(net_ns_id: u64, addr: &Ipv6IfAddr) {
    let mut needed_until = None;
    for e in ADDRS.of(net_ns_id).lock().iter().filter(|e| {
        e.addr.iface == addr.iface
            && e.addr.prefix_len == addr.prefix_len
            && e.addr.addr != addr.addr
            && route::match_prefix(&e.addr.addr, &addr.addr, addr.prefix_len)
    }) {
        if e.permanent() || e.noprefixroute {
            return;
        }
        needed_until = needed_until.max(Some(e.addr.valid_deadline_ns));
    }
    let own = prefix_route(net_ns_id, &addr.iface, &addr.addr, addr.prefix_len);
    match (own, needed_until) {
        (Some(own), None) => delete_route(net_ns_id, own),
        (Some(own), Some(valid_deadline_ns)) if own.valid_deadline_ns == 0 => {
            route::own_prefix_route_in(net_ns_id, &own, Some(valid_deadline_ns));
            crate::ipv6::timer::arm_gc();
        }
        _ => {}
    }
}
