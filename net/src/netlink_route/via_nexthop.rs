// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `net/ipv6/route.c`, `net/ipv4/nexthop.c`).

//! RTA_NH_ID: routes through a next hop object ([`crate::nexthop`]) as requests
//! describe them and messages show them.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;

use narf_lib::errno;
use narf_lib::sysctl::multipath::nexthop_compat_mode;
use narf_lib::tcb_arena::TcbArc;

use super::nexthop::{explained, RTNH_F_ONLINK};
use super::{
    build_newroute, build_route_v6, find_attr, ifindex_for_name_in, multipath, next_hop,
    push_rtattr, Answers, Hop6, MutationAuthority, Node6, Sender, AF_INET6, EINVAL, EPERM, ESRCH,
    NLMSG_HDRLEN, NLM_F_REPLACE, RTATTR_MAX, RTA_GATEWAY, RTA_OIF, RTM_DELROUTE, RTM_NEWROUTE,
    RTN_BLACKHOLE,
};
use crate::ipv6::route::{Group, RouteKey};
use crate::nexthop::{self, Info, Nexthop, Shape, Users};
use crate::prefix_trie::Place;
use crate::route::{refusal, FibAlias};

const RTA_NH_ID: u16 = 30;

type Event = super::RouteEvent;

const NO_OBJECT: (i32, &str) = (EINVAL, "Nexthop id does not exist");

/// The number of the object that a route request names, 0 for none
/// (`rtm_to_fib_config`, `rtm_to_fib6_config`). It has the device and the gateway, so
/// the request names none. For a delete it has to be there.
#[inline(never)]
pub(super) fn named(
    authority: &MutationAuthority<'_>,
    request: &[u8],
    msg_type: u16,
    msg: &mut Option<&'static str>,
) -> Result<u32, i32> {
    const RTA_ENCAP: u16 = 22;
    let Some(raw) = find_attr(request, 12, RTA_NH_ID) else {
        return Ok(0);
    };
    let id = u32::from_ne_bytes(raw.try_into().map_err(|_| EINVAL)?);
    // To IPv4 a device or a gateway of 0 is none, and so is an object.
    let v6 = request[NLMSG_HDRLEN] == AF_INET6;
    let has = |kind: u16| {
        let value = find_attr(request, 12, kind);
        value.is_some_and(|value| v6 || value.iter().any(|byte| *byte != 0))
    };
    let others = [
        RTA_OIF,
        RTA_GATEWAY,
        next_hop::RTA_VIA,
        multipath::RTA_MULTIPATH,
        RTA_ENCAP,
    ];
    if (v6 || id != 0) && others.into_iter().any(has) {
        *msg = Some("Nexthop specification and nexthop id are mutually exclusive");
        return Err(EINVAL);
    }
    // Its routes lead out of any device.
    if id != 0 && !authority.net_admin {
        return Err(EPERM);
    }
    let there = || crate::nexthop::find(authority.net_ns_id, id).is_some();
    if id != 0 && msg_type == RTM_DELROUTE && !there() {
        return Err(explained(NO_OBJECT, msg));
    }
    Ok(id)
}

/// `fib_create_info` with RTA_NH_ID `id`: add `route` through that object. Returns what
/// [`insert4`] does.
#[inline(never)]
pub(super) fn add4(
    net_ns_id: u64,
    route: &crate::AdminIpv4Route,
    id: u32,
    nlflags: u16,
    msg: &mut Option<&'static str>,
) -> Result<Option<Event>, i32> {
    // No object is deleted or replaced meanwhile.
    let _rtnl = crate::rtnl::rtnl_lock();
    let nh = crate::nexthop::for_route(net_ns_id, id);
    let nh = nh.ok_or_else(|| explained(NO_OBJECT, msg))?;
    if refusal(route.kind).is_none() {
        let fits = nh.shape().fits4(route.scope);
        fits.map_err(|refusal| explained(refusal, msg))?;
        next_hop::check_source4(net_ns_id, route.preferred_src, msg)?;
    }
    let alias = FibAlias {
        nh: Some(nh.clone()),
        ..route.out_of(net_ns_id, String::new())
    };
    let event = insert4(alias, nlflags, true)?;
    // Its device went down meanwhile, and nobody saw this route.
    if nh.is_dead() {
        crate::route::forget_objects(net_ns_id);
    }
    Ok(event)
}

/// `ip6_route_info_create_nh` with RTA_NH_ID `id`, as [`add4`].
#[inline(never)]
pub(super) fn add6(
    net_ns_id: u64,
    route: &crate::AdminIpv6Route,
    id: u32,
    nlflags: u16,
    msg: &mut Option<&'static str>,
) -> Result<Event, i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let nh = crate::nexthop::for_route(net_ns_id, id);
    let nh = nh.ok_or_else(|| explained(NO_OBJECT, msg))?;
    let fits = nh.shape().fits6();
    fits.map_err(|refusal| explained(refusal, msg))?;
    // `nexthop_fib6_nh`: a blackhole is out of lo.
    let dev = nh.shape().infos().next().map(|info| info.iface.clone());
    let dev = dev.as_deref().filter(|dev| !dev.is_empty()).unwrap_or("lo");
    next_hop::check_source6(net_ns_id, route.preferred_src, dev, msg)?;
    let (table, share) = (route.table, route.share(1));
    let entry = route.out_of(String::new());
    let added =
        crate::ipv6::route::insert_via_in(net_ns_id, table, share, entry, nh.clone(), nlflags)?;
    if nh.is_dead() {
        crate::ipv6::route::forget_objects(net_ns_id);
    }
    Ok(super::ipv6_route_added(net_ns_id, &added))
}

/// `ip6_route_del`: delete the first route that `which` names if that is one through an
/// object, which has the number `nh_id` if that is not 0. Returns the message for the
/// listeners, or `None` where it is another route, which stays.
pub(super) fn delete6(
    authority: &MutationAuthority<'_>,
    which: &RouteKey<'_>,
    nh_id: u32,
) -> Result<Option<Event>, i32> {
    if !authority.net_admin {
        return Ok(None);
    }
    let gone = crate::ipv6::route::take_through_in(authority.net_ns_id, which, nh_id);
    if gone.is_none() && nh_id != 0 {
        return Err(ESRCH);
    }
    Ok(gone.map(|gone| event6(&gone, RTM_DELROUTE, 0)))
}

/// Add the object of a route to the message `body`, which begins with its
/// `struct rtmsg`, and with `nexthop_compat_mode` what the object says
/// (`fib_dump_info`, `rt6_fill_node_nexthop`). Next hops that one attribute does not
/// hold are left out; who is asked for the route looks for that with [`check_size`].
pub(super) fn push(body: &mut Vec<u8>, nh: &Nexthop) {
    push_rtattr(body, RTA_NH_ID, &nh.id.to_ne_bytes());
    let shape = nh.shape();
    if shape.is_blackhole() {
        body[7] = RTN_BLACKHOLE;
    }
    if !nexthop_compat_mode(nh.net_ns_id) {
        return;
    }
    let v6 = body[0] == AF_INET6;
    // To IPv4 a group of one is no route with several next hops.
    let several = v6 || shape.infos().nth(1).is_some();
    match &shape {
        Shape::Group(group) if several => {
            if size_of_hops(group, v6) > RTATTR_MAX {
                return;
            }
            let hops = group.members.iter().map(|member| {
                let (gateway, via) = router_of(&member.info, v6);
                multipath::Shown {
                    flags: flags_of(&member.info),
                    weight: member.weight,
                    ifindex: member.info.ifindex,
                    gateway,
                    via,
                }
            });
            multipath::push(body, hops);
        }
        _ => {
            let Some(info) = shape.infos().next() else {
                return;
            };
            let flags = u32::from(flags_of(info));
            body[8..12].copy_from_slice(&flags.to_ne_bytes());
            push_rtattr(body, RTA_OIF, &info.ifindex.to_ne_bytes());
            let (gateway, via) = router_of(info, v6);
            if let Some(gateway) = gateway {
                push_rtattr(body, RTA_GATEWAY, gateway);
            }
            if let Some(router) = via {
                next_hop::push_via(body, &router);
            }
        }
    }
}

/// How long RTA_MULTIPATH is with the members of `group` (`fib_add_nexthop`).
fn size_of_hops(group: &nexthop::Group, v6: bool) -> usize {
    let size = |member: &nexthop::Member| {
        let router = match router_of(&member.info, v6) {
            // `struct rtvia`, and two bytes to fill it up.
            (_, Some(router)) => 4 + 2 + router.len() + 2,
            (Some(router), None) => 4 + router.len(),
            (None, None) => 0,
        };
        multipath::RTNH_LEN + router
    };
    group.members.iter().map(size).sum()
}

/// `nexthop_mpath_fill_node`: `EMSGSIZE` for a route through `nh` whose next hops do not
/// fit a message.
pub(super) fn check_size(nh: Option<&Nexthop>, v6: bool) -> Result<(), i32> {
    let Some(nh) = nh.filter(|nh| nexthop_compat_mode(nh.net_ns_id)) else {
        return Ok(());
    };
    match nh.shape() {
        Shape::Group(group) if size_of_hops(&group, v6) > RTATTR_MAX => Err(errno::EMSGSIZE as i32),
        _ => Ok(()),
    }
}

/// `inet_rtm_getroute`, `inet6_rtm_getroute`: the answer about one route, which leads
/// through `nh` if it leads through an object, has the room of `NLMSG_GOODSIZE`.
pub(super) fn check_answer(nh: Option<&Nexthop>, message: &[u8]) -> Result<(), i32> {
    if message.len() > crate::netlink_dump::GOODSIZE {
        return Err(errno::EMSGSIZE as i32);
    }
    check_size(nh, message.get(NLMSG_HDRLEN) == Some(&AF_INET6))
}

/// The values of RTA_GATEWAY and RTA_VIA for a next hop of a route, which is an IPv6 one
/// if `v6` is set (`fib_nexthop_info`).
fn router_of(info: &Info, v6: bool) -> (Option<&[u8]>, Option<[u8; 16]>) {
    match info.gateway6().filter(|_| !v6) {
        Some(router) => (None, Some(router)),
        None => (info.router(), None),
    }
}

/// `fib_nexthop_info`: no object is out of a device that is down or without carrier.
fn flags_of(info: &Info) -> u8 {
    if info.onlink {
        RTNH_F_ONLINK as u8
    } else {
        0
    }
}

/// `fib_table_insert`: add `alias` as a request with `nlflags` asks, which may take a route
/// out of another device away with `any_iface`. Returns the message for the listeners, or
/// `None` where the very same route is there already.
pub(super) fn insert4(
    alias: FibAlias,
    nlflags: u16,
    any_iface: bool,
) -> Result<Option<Event>, i32> {
    let (group, mut message) = event4(&alias, RTM_NEWROUTE, 0);
    let flags = crate::route::fib_table_insert(alias, nlflags, any_iface)?;
    Ok(flags.map(|flags| {
        message[6..8].copy_from_slice(&flags.to_ne_bytes());
        (group, message)
    }))
}

/// `rtmsg_fib`: the message about the IPv4 route `alias` for the listeners.
pub(super) fn event4(alias: &FibAlias, msg_type: u16, flags: u16) -> Event {
    /// `RTNLGRP_IPV4_ROUTE` as a legacy group mask.
    const IPV4_ROUTE_GROUP: u32 = 1 << (7 - 1);
    // Several next hops, and an object, have their devices themselves.
    let route = &alias.route;
    let single = alias.hops.is_empty() && alias.nh.is_none() && !route.iface.is_empty();
    let ifindex = single.then(|| ifindex_for_name_in(route.net_ns_id, &route.iface));
    let mut message = build_newroute(alias, ifindex.flatten().unwrap_or(0), 0, 0);
    message[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
    (IPV4_ROUTE_GROUP, message)
}

/// `inet6_rt_notify`: the message about the IPv6 route `group`, which leads through an
/// object, for the listeners.
pub(super) fn event6(group: &Group, msg_type: u16, flags: u16) -> Event {
    let mut message = message6(group, 0, 0);
    message[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
    (super::IPV6_ROUTE_GROUP, message)
}

/// The IPv6 route `group`, which leads through an object, in a dump.
pub(super) fn message6(group: &Group, seq: u32, pid: u32) -> Vec<u8> {
    let alone = Hop6 {
        route: &group.routes[0].route,
        ifindex: 0,
        weight: 1,
        flags: 0,
    };
    let node = Node6 {
        table: group.table,
        kind: group.kind,
        rtm_flags: 0,
        metrics: group.metrics,
        mtu: None,
        prefsrc: group.prefsrc,
        hops: &[alone],
        nh: group.nh.as_deref(),
        packets: None,
    };
    build_route_v6(&node, seq, pid)
}

/// `nexthop_replace_notify`: the objects `users` lead elsewhere now. The listeners that
/// see routes with their next hops are told each route through these, and a `sender`
/// with NLM_F_ECHO by `answers`: of one object after the other its IPv4 routes, and then
/// its IPv6 ones, of which the one that was added last is the first.
pub(super) fn tell_replaced(net_ns_id: u64, users: &Users, sender: &Sender, answers: &mut Answers) {
    if !nexthop_compat_mode(net_ns_id) {
        return;
    }
    let place_of = |nh: &Option<TcbArc<Nexthop>>| users.place_of(nh.as_ref()?);
    let mut routes4 = Vec::new();
    let mut next = Some(Place::start_of(0));
    while let Some(place) = next {
        let (routes, more) = crate::route::aliases_from(net_ns_id, place, None);
        let own = routes.into_iter();
        routes4.extend(own.filter_map(|(_, alias)| Some((place_of(&alias.nh)?, alias))));
        next = more;
    }
    routes4.sort_by_key(|(place, _)| *place);
    let mut routes6 = Vec::new();
    let mut next = Some(Place::start_of(0));
    while let Some(place) = next {
        let (groups, more) = crate::ipv6::route::groups_from(net_ns_id, place, None);
        let own = groups.into_iter();
        routes6.extend(own.filter_map(|(_, group)| Some((place_of(&group.nh)?, group))));
        next = more;
    }
    routes6.sort_unstable_by_key(|(place, group)| (*place, Reverse(group.added)));
    let mut tell = |(mask, message): Event| sender.notify(net_ns_id, mask, message, answers);
    let mut routes4 = routes4.iter().peekable();
    let mut routes6 = routes6.iter().peekable();
    for own in 0..users.end() {
        while let Some((_, alias)) = routes4.next_if(|(place, _)| *place == own) {
            tell(event4(alias, RTM_NEWROUTE, NLM_F_REPLACE));
        }
        while let Some((_, group)) = routes6.next_if(|(place, _)| *place == own) {
            tell(event6(group, RTM_NEWROUTE, NLM_F_REPLACE));
        }
    }
}
