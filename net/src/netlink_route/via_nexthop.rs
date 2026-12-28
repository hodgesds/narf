// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `net/ipv4/nexthop.c`).

//! RTA_NH_ID: routes through a next hop object ([`crate::nexthop`]) as requests
//! describe them and messages show them.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sysctl::multipath::nexthop_compat_mode;
use narf_lib::tcb_arena::TcbArc;

use super::nexthop::{explained, RTNH_F_ONLINK};
use super::{
    build_newroute, find_attr, multipath, next_hop, push_rtattr, MutationAuthority, AF_INET6,
    EINVAL, EOPNOTSUPP, EPERM, NLMSG_HDRLEN, NLM_F_REPLACE, RTA_GATEWAY, RTA_OIF, RTM_DELROUTE,
    RTM_NEWROUTE, RTN_BLACKHOLE,
};
use crate::nexthop::{Info, Nexthop, Shape};
use crate::prefix_trie::Place;
use crate::route::{refusal, FibAlias};

const RTA_NH_ID: u16 = 30;

/// A message for the listeners, and the mask of their group.
type Event = (u32, Vec<u8>);

const NO_OBJECT: (i32, &str) = (EINVAL, "Nexthop id does not exist");

/// The number of the object that a route request names, 0 for none
/// (`rtm_to_fib_config`). It has the device and the gateway, so the request names none.
/// For a delete it has to be there. LINUX-GAP: IPv6 routes.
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
    if request[NLMSG_HDRLEN] == AF_INET6 {
        return Err(EOPNOTSUPP);
    }
    // A device or a gateway of 0 is none, and so is an object.
    let has = |kind: u16| {
        let value = find_attr(request, 12, kind);
        value.is_some_and(|value| value.iter().any(|byte| *byte != 0))
    };
    let others = [RTA_OIF, RTA_GATEWAY, multipath::RTA_MULTIPATH, RTA_ENCAP];
    if id != 0 && others.into_iter().any(has) {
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

/// `fib_create_info` with RTA_NH_ID `id`: add `route` through that object. Returns the
/// message for the listeners.
#[inline(never)]
pub(super) fn add4(
    net_ns_id: u64,
    route: &crate::AdminIpv4Route,
    id: u32,
    nlflags: u16,
    msg: &mut Option<&'static str>,
) -> Result<Event, i32> {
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
    let event = event4(&alias, RTM_NEWROUTE, 0);
    crate::route::table_insert(alias, nlflags, true)?;
    // Its device went down meanwhile, and nobody saw this route.
    if nh.is_dead() {
        crate::route::forget_objects(net_ns_id);
    }
    Ok(event)
}

/// Add the object of a route to the message `body`, which begins with its
/// `struct rtmsg`, and with `nexthop_compat_mode` what the object says
/// (`fib_dump_info`).
pub(super) fn push(body: &mut Vec<u8>, nh: &Nexthop) {
    /// The next hops of one message, less than 32 KiB. Those of a larger group are
    /// left out.
    const HOPS: usize = 1024;
    push_rtattr(body, RTA_NH_ID, &nh.id.to_ne_bytes());
    let shape = nh.shape();
    if shape.is_blackhole() {
        body[7] = RTN_BLACKHOLE;
    }
    if !nexthop_compat_mode() {
        return;
    }
    // A group of one is no route with several next hops.
    let several = shape.infos().nth(1).is_some();
    match &shape {
        Shape::Group(group) if several => {
            if group.members.len() > HOPS {
                return;
            }
            let hops = group.members.iter().map(|member| multipath::Shown {
                flags: flags_of(&member.info),
                weight: member.weight,
                ifindex: member.info.ifindex,
                gateway: member.info.router(),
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
            if let Some(router) = info.router() {
                push_rtattr(body, RTA_GATEWAY, router);
            }
        }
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

/// `rtmsg_fib`: the message about the IPv4 route `alias` for the listeners.
pub(super) fn event4(alias: &FibAlias, msg_type: u16, flags: u16) -> Event {
    /// `RTNLGRP_IPV4_ROUTE` as a legacy group mask.
    const IPV4_ROUTE_GROUP: u32 = 1 << (7 - 1);
    let mut message = build_newroute(alias, 0, 0, 0);
    message[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
    (IPV4_ROUTE_GROUP, message)
}

/// `nexthop_replace_notify`: the objects `users` lead elsewhere now. The listeners that
/// see routes with their next hops are told each route through these.
pub(super) fn tell_replaced(net_ns_id: u64, users: &[TcbArc<Nexthop>]) {
    if !nexthop_compat_mode() {
        return;
    }
    let of_users = |nh: &Option<TcbArc<Nexthop>>| {
        let nh = nh.as_ref();
        nh.is_some_and(|nh| crate::nexthop::is_among(users, nh))
    };
    let tell = |(mask, message): Event| super::multicast(net_ns_id, mask, &message);
    let mut next = Some(Place::start_of(0));
    while let Some(place) = next {
        let (routes, more) = crate::route::aliases_from(net_ns_id, place, None);
        for (_, alias) in routes.iter().filter(|(_, alias)| of_users(&alias.nh)) {
            tell(event4(alias, RTM_NEWROUTE, NLM_F_REPLACE));
        }
        next = more;
    }
}
