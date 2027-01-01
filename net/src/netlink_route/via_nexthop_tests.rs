// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`).

//! Routes through next hop objects, as `ip route add ... nhid ...` asks for them.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::multipath::set_nexthop_compat_mode;

use super::multipath_tests::{hops, shares, with_devices, DEVS};
use super::nexthop_tests::{
    add, answers, body, del, group, via4, via6, CREATE, NHA_BLACKHOLE, NHA_FDB, NHA_GATEWAY,
    NHA_ID, NHA_OIF, PORT, REPLACE, ROUTER, ROUTER6,
};
use super::rule_tests::route_body;
use super::tests::{find_rtattr, request_in};
use super::*;
use crate::iface::{change_namespace_loopback, set_link_state, LoopbackChange};
use crate::ipv4::Ipv4Addr;
use crate::ipv6::ndp::{self, Neigh, NeighState};
use crate::ipv6::route::{
    find_in, neighbours_failed, redirect_in, redirects_held_in, Flow6, NextHop,
};
use crate::route::{
    alias_list_in, fib_lookup, lookup_raw, source_to, way_shown, Flow4, TABLE_MAIN,
};

const RTA_MULTIPATH: u16 = 9;
const RTA_NH_ID: u16 = 30;
const NEAR: [u8; 4] = [198, 51, 100, 0];
const NEAR6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// A route through the object `id`.
fn route4(id: u32) -> Vec<u8> {
    let id = id.to_ne_bytes();
    let attrs = [(RTA_NH_ID, &id[..])];
    route_body(AF_INET, 24, TABLE_MAIN, RTN_UNICAST, &NEAR, &attrs)
}

fn route6(id: u32) -> Vec<u8> {
    let id = id.to_ne_bytes();
    let attrs = [(RTA_NH_ID, &id[..])];
    route_body(AF_INET6, 64, TABLE_MAIN, RTN_UNICAST, &NEAR6, &attrs)
}

fn new(net_ns_id: u64, body: &[u8]) -> i32 {
    request_in(net_ns_id, RTM_NEWROUTE, CREATE, body)
}

/// What the listeners in the namespaces of these tests are told while `f` runs.
pub(super) fn told(f: impl FnOnce()) -> Vec<Vec<u8>> {
    static HEARD: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
    fn hear(net_ns_id: u64, _group_mask: u32, message: &[u8]) {
        if (0x6e73_7290..=0x6e73_72af).contains(&net_ns_id) {
            HEARD.lock().push(message.to_vec());
        }
    }
    HEARD.lock().clear();
    let prior = install_event_sink(hear);
    f();
    match prior {
        Some(sink) => {
            install_event_sink(sink);
        }
        None => clear_event_sink(),
    }
    core::mem::take(&mut *HEARD.lock())
}

/// What the listeners are told of the route request `body`: the notifications that its
/// sender hands to them (`rtnl_notify`).
fn told_of(net_ns_id: u64, msg_type: u16, flags: u16, body: &[u8]) -> Vec<Vec<u8>> {
    let request = frame_message(msg_type, NLM_F_REQUEST | flags, 7, 0, body);
    let options = ReplyOptions {
        net_admin: true,
        ..ReplyOptions::default()
    };
    let done = build_replies_and_notifications_in(net_ns_id, &request, None, options);
    let (_, told) = done.unwrap_or_default();
    told.into_iter().map(|(_, message)| message).collect()
}

/// The routes among `messages`: the type and the flags of each, and its object.
fn routes_in(messages: &[Vec<u8>]) -> Vec<(u16, u16, u32)> {
    let route = |m: &Vec<u8>| {
        let word = |at: usize| u16::from_ne_bytes([m[at], m[at + 1]]);
        if !matches!(word(4), RTM_NEWROUTE | RTM_DELROUTE) {
            return None;
        }
        let id: [u8; 4] = find_rtattr(m, 12, RTA_NH_ID)?.try_into().ok()?;
        Some((word(4), word(6), u32::from_ne_bytes(id)))
    };
    messages.iter().filter_map(route).collect()
}

fn flow4(net_ns_id: u64, i: u32) -> Flow4<'static> {
    Flow4 {
        src: Ipv4Addr((0x0a00_0000 | i).to_be_bytes()),
        ..Flow4::to(net_ns_id, Ipv4Addr([198, 51, 100, 7]))
    }
}

/// An IPv4 route leads where its object says, also when that says something else, and
/// goes with it.
fn an_ipv4_route_follows_its_object() -> TestResult {
    const NET: u64 = 0x6e73_7294;
    let way = |i| lookup_raw(&flow4(NET, i)).map(|alias| alias.route.iface);
    with_devices(NET, |oifs| {
        let made = [
            add(NET, CREATE, &via4(1, oifs[0])),
            add(NET, CREATE, &via4(2, oifs[1])),
            add(NET, CREATE, &group(10, &[(1, 1), (2, 3)])),
        ];
        if made != [0; 3] || new(NET, &route4(1)) != 0 {
            return Err("a route through an object was refused");
        }
        let taken = lookup_raw(&flow4(NET, 1)).map(|alias| alias.route);
        let taken = taken.map(|route| (route.iface, route.gateway));
        if taken != Some((String::from(DEVS[0]), Some(Ipv4Addr(ROUTER).into()))) {
            return Err("a route does not lead where its object says");
        }
        // With what the object says, and with its number alone.
        let shown = || {
            let held = alias_list_in(NET);
            let through = held.iter().find(|alias| alias.nh.is_some());
            through.map(|alias| build_newroute(alias, 0, 0, 0))
        };
        let whole = shown();
        // Another namespace has a value of its own.
        set_nexthop_compat_mode(NET + 1, false);
        let same = shown() == whole;
        set_nexthop_compat_mode(NET + 1, true);
        set_nexthop_compat_mode(NET, false);
        let bare = shown();
        set_nexthop_compat_mode(NET, true);
        if !same {
            return Err("nexthop_compat_mode of one namespace holds for another");
        }
        let has = |message: &Option<Vec<u8>>, kind: u16, value: &[u8]| {
            let message = message.as_ref();
            let held = message.and_then(|message| find_rtattr(message, 12, kind));
            held.as_deref() == Some(value)
        };
        let (id, oif) = (1u32.to_ne_bytes(), oifs[0].to_ne_bytes());
        if !has(&whole, RTA_NH_ID, &id)
            || !has(&whole, RTA_OIF, &oif)
            || !has(&whole, RTA_GATEWAY, &ROUTER)
            || !has(&bare, RTA_NH_ID, &id)
            || has(&bare, RTA_OIF, &oif)
        {
            return Err("a route through an object is not shown as in Linux");
        }
        // Where the object leads no route of it can go, or it goes elsewhere.
        let fdb = body(AF_INET, false, 1, &[(NHA_FDB, &[]), (NHA_GATEWAY, &ROUTER)]);
        if add(NET, REPLACE, &fdb) != -EINVAL || way(1).as_deref() != Some(DEVS[0]) {
            return Err("an object was replaced by one that its route cannot take");
        }
        let heard = told(|| {
            add(NET, REPLACE, &via4(1, oifs[1]));
        });
        if way(1).as_deref() != Some(DEVS[1])
            || routes_in(&heard) != [(RTM_NEWROUTE, NLM_F_REPLACE, 1)]
        {
            return Err("a route does not follow its object, or nobody is told");
        }
        let mut elsewhere = route4(0);
        elsewhere.truncate(elsewhere.len() - 8);
        push_rtattr(&mut elsewhere, RTA_OIF, &oifs[1].to_ne_bytes());
        let deleted = [&route4(2), &elsewhere, &route4(77), &route4(1), &route4(1)]
            .map(|body| request_in(NET, RTM_DELROUTE, 0, body));
        if deleted != [-ESRCH, -ESRCH, -EINVAL, 0, -ESRCH] {
            return Err("a route is not deleted by its object");
        }
        // A group shares the flows by its weights.
        if add(NET, REPLACE, &via4(1, oifs[0])) != 0 || new(NET, &route4(10)) != 0 {
            return Err("a route through a group was refused");
        }
        let taken = shares(way);
        if !(350..650).contains(&taken[0]) || taken[0] + taken[1] != 2000 {
            return Err("the members of a group do not share the flows by weight");
        }
        for dev in DEVS {
            let bound = Flow4 {
                oif: Some(dev),
                ..flow4(NET, 1)
            };
            if lookup_raw(&bound).is_none_or(|alias| alias.route.iface != dev) {
                return Err("a flow for a device took a member out of another");
            }
        }
        if del(NET, 2) != 0 || shares(way) != [2000, 0] {
            return Err("a flow took a member that is gone");
        }
        if del(NET, 1) != 0 || way(1).is_some() || alias_list_in(NET).iter().any(|a| a.nh.is_some())
        {
            return Err("a route outlived its object");
        }
        // And with its device.
        if add(NET, CREATE, &via4(1, oifs[0])) != 0 || new(NET, &route4(1)) != 0 {
            return Err("a route through an object was refused");
        }
        set_link_state(DEVS[0], false);
        if way(1).is_some() {
            return Err("a route outlived the device of its object");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", an_ipv4_route_follows_its_object);

/// `nh_rt_cache_flush`, `fib_nh_common_release`: whoever keeps a way looks it up again when
/// the object on it says something else or goes, and what is known of the path MTU there is
/// forgotten.
fn kept_ways_follow_an_object() -> TestResult {
    const NET: u64 = 0x6e73_72ae;
    const FAR: [u8; 4] = [198, 51, 100, 7];
    let changes = || {
        let of_ipv6 = crate::ipv6::route::changes_in(NET);
        (crate::route::changes_in(NET), of_ipv6)
    };
    with_devices(NET, |oifs| {
        let made = [
            add(NET, CREATE, &via4(1, oifs[0])),
            add(NET, CREATE, &via6(2, oifs[0])),
            new(NET, &route4(1)),
            new(NET, &route6(2)),
        ];
        if made != [0; 4] {
            return Err("a route through an object was refused");
        }
        let learns = || {
            crate::ip_pmtu::update(NET, FAR, 1200);
            crate::ip_pmtu::known(NET, FAR).is_some()
        };
        let before = changes();
        if !learns() || add(NET, REPLACE, &via4(1, oifs[1])) != 0 {
            return Err("an object was not replaced, or no path MTU is learned");
        }
        if changes().0 == before.0 || crate::ip_pmtu::known(NET, FAR).is_some() {
            return Err("a kept way stays where the object led before");
        }
        let before = changes();
        if add(NET, REPLACE, &via6(2, oifs[1])) != 0 || changes().1 == before.1 {
            return Err("a kept IPv6 way stays where the object led before");
        }
        let before = changes();
        if !learns() || del(NET, 1) != 0 || del(NET, 2) != 0 {
            return Err("an object was not deleted");
        }
        let after = changes();
        if after.0 == before.0 || after.1 == before.1 {
            return Err("a kept way outlived the object on it");
        }
        if crate::ip_pmtu::known(NET, FAR).is_some() {
            return Err("a path MTU outlived the object on its way");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", kept_ways_follow_an_object);

/// `fib_compute_spec_dst`, `fnhe_dump_bucket`: who asks where a route leads to, and sends no
/// packet there, is not counted by the group on it. A packet is.
fn a_group_counts_packets_and_not_questions() -> TestResult {
    const NET: u64 = 0x6e73_72a3;
    const FAR: Ipv4Addr = Ipv4Addr([198, 51, 100, 7]);
    let counted = || {
        let group = crate::nexthop::find(NET, 10)?;
        let crate::nexthop::Shape::Group(group) = &group.shape else {
            return None;
        };
        Some(group.members.iter().map(|m| m.packets()).sum::<u64>())
    };
    with_devices(NET, |oifs| {
        let made = [
            add(NET, CREATE, &via4(1, oifs[0])),
            add(NET, CREATE, &via4(2, oifs[1])),
            add(NET, CREATE, &group(10, &[(1, 1), (2, 1)])),
            new(NET, &route4(10)),
        ];
        if made != [0; 4] {
            return Err("a route through a group was refused");
        }
        let flow = Flow4::to(NET, FAR);
        if way_shown(&flow).is_none() || source_to(&flow).is_none() || counted() != Some(0) {
            return Err("a question about the way counts as a packet");
        }
        if lookup_raw(&flow).is_none() || counted() != Some(1) {
            return Err("a packet through a group is not counted once");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_group_counts_packets_and_not_questions);

/// `fib_check_nexthop`, `fib6_check_nexthop`: which objects a route can lead through.
fn a_route_takes_no_object_that_does_not_fit() -> TestResult {
    const NET: u64 = 0x6e73_7295;
    with_devices(NET, |oifs| {
        let blackhole = body(AF_INET, false, 5, &[(NHA_BLACKHOLE, &[])]);
        let fdb = body(AF_INET, false, 4, &[(NHA_FDB, &[]), (NHA_GATEWAY, &ROUTER)]);
        if change_namespace_loopback(NET, LoopbackChange::Link(true)) != Ok(true) {
            return Err("lo did not come up");
        }
        let made = [
            add(NET, CREATE, &via4(1, oifs[0])),
            add(NET, CREATE, &via6(3, oifs[0])),
            add(NET, CREATE, &fdb),
            add(NET, CREATE, &blackhole),
            add(NET, CREATE, &group(10, &[(1, 1)])),
        ];
        if made != [0; 5] {
            return Err("an object was refused");
        }
        let mut with_device = route4(1);
        push_rtattr(&mut with_device, RTA_OIF, &oifs[0].to_ne_bytes());
        let host = |id: u32| {
            let mut body = route4(id);
            body[6] = crate::route::Scope::Host as u8;
            body
        };
        let refused = [
            (route4(77), -EINVAL),
            (with_device, -EINVAL),
            (route4(4), -EINVAL),
            (host(1), -EINVAL),
            (host(3), -EINVAL),
            (host(10), -EINVAL),
            (route6(77), -EINVAL),
            (route6(1), -EINVAL),
            (route6(10), -EINVAL),
        ];
        if refused.iter().any(|(body, errno)| new(NET, body) != *errno) {
            return Err("a route took an object that does not fit");
        }
        // A blackhole has the packets dropped, whatever the type of the route.
        let errno = || fib_lookup(&flow4(NET, 1)).map(|_| ()).err().flatten();
        if new(NET, &route4(5)) != 0 || errno() != Some(EINVAL) {
            return Err("packets got through a blackhole");
        }
        if request_in(NET, RTM_DELROUTE, 0, &route4(5)) != 0 {
            return Err("a route through a blackhole was not deleted");
        }
        let mut unreachable = route4(1);
        unreachable[7] = RTN_UNREACHABLE;
        if new(NET, &unreachable) != 0
            || errno() != Some(narf_lib::errno::EHOSTUNREACH as i32)
            || del(NET, 1) != 0
            || errno().is_some()
        {
            return Err("a route that refuses its packets kept an object");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_route_takes_no_object_that_does_not_fit);

/// An IPv6 route through a group is one route, has the members that answer, and goes
/// with the group.
fn an_ipv6_route_follows_its_object() -> TestResult {
    const NET: u64 = 0x6e73_7296;
    let mut dst = NEAR6;
    dst[15] = 7;
    let find = |i: u32| {
        let mut src = [0xfd; 16];
        src[12..].copy_from_slice(&i.to_be_bytes());
        let flow = Flow6 {
            src,
            ..Flow6::default()
        };
        find_in(NET, &dst, None, &flow)
    };
    let way = |i: u32| -> Option<String> {
        match find(i) {
            Ok(NextHop::Gateway { iface, gateway }) if gateway == ROUTER6 => Some(iface),
            _ => None,
        }
    };
    with_devices(NET, |oifs| {
        let made = [
            add(NET, CREATE, &via6(1, oifs[0])),
            add(NET, CREATE, &via6(2, oifs[1])),
            add(NET, CREATE, &group(10, &[(1, 1), (2, 3)])),
        ];
        let before = crate::ipv6::route::held_in(NET);
        if made != [0; 3]
            || new(NET, &route6(10)) != 0
            || crate::ipv6::route::held_in(NET) != before + 1
        {
            return Err("an IPv6 route through a group was refused");
        }
        let taken = shares(way);
        if !(350..650).contains(&taken[0]) || taken[0] + taken[1] != 2000 {
            return Err("the members of a group do not share the IPv6 flows by weight");
        }
        // `nexthop_is_good_nh`: a router that is being asked for its address.
        ndp::begin_resolution(NET, DEVS[1], ROUTER6);
        let asked = shares(way);
        ndp::neigh_remove_in(NET, DEVS[1], &ROUTER6);
        if asked != [2000, 0] || shares(way) != taken {
            return Err("a flow took a member whose router does not answer");
        }
        let mut all = alloc::vec![0; 12];
        all[0] = AF_INET6;
        let listed = answers(NET, RTM_GETROUTE, NLM_F_DUMP, &all);
        let through: Vec<_> = listed
            .iter()
            .filter(|m| m[4..6] == RTM_NEWROUTE.to_ne_bytes())
            .filter_map(|m| Some((find_rtattr(m, 12, RTA_NH_ID)?, m)))
            .collect();
        let [(id, message)] = &through[..] else {
            return Err("a dump does not have the route through a group once");
        };
        // Two `struct rtnexthop`, each with a gateway.
        let paths = find_rtattr(message, 12, RTA_MULTIPATH);
        if *id != 10u32.to_ne_bytes() || paths.map(|paths| paths.len()) != Some(2 * (8 + 20)) {
            return Err("an IPv6 route through a group is not shown as in Linux");
        }
        // Another route of the prefix has no part in it.
        if request_in(NET, RTM_NEWROUTE, NLM_F_CREATE, &route6(10)) != -EEXIST
            || request_in(NET, RTM_DELROUTE, 0, &route6(1)) != -ESRCH
        {
            return Err("a route through an object was taken for another one");
        }
        // `fib6_nh_redirect_match`: only a router of the group redirects its packets.
        let mut better = ROUTER6;
        better[15] = 9;
        if redirect_in(NET, DEVS[0], better, dst, better)
            || !redirect_in(NET, DEVS[0], ROUTER6, dst, better)
            || redirects_held_in(NET) != 1
        {
            return Err("a redirect was not taken from a router of a group alone");
        }
        let mut redirects = 1;
        let heard = told(|| {
            del(NET, 1);
            redirects = redirects_held_in(NET);
            del(NET, 10);
        });
        if redirects != 0 {
            return Err("a redirect outlived its router in a group");
        }
        if routes_in(&heard) != [(RTM_DELROUTE, 0, 10)] || find(1) != Err(None) {
            return Err("an IPv6 route outlived its object, or nobody is told");
        }
        if new(NET, &route6(2)) != 0
            || way(1).as_deref() != Some(DEVS[1])
            || request_in(NET, RTM_DELROUTE, 0, &route6(2)) != 0
            || find(1) != Err(None)
        {
            return Err("an IPv6 route through an object is not deleted by that");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", an_ipv6_route_follows_its_object);

/// `rt6_nh_find_match`: packets pass by a route through an object while none of its
/// routers answers, and there is another route.
fn an_ipv6_route_waits_for_the_last_router_of_its_object() -> TestResult {
    const NET: u64 = 0x6e73_7298;
    let mut dst = NEAR6;
    dst[15] = 7;
    let flow = |i: u32| {
        let mut src = [0xfd; 16];
        src[12..].copy_from_slice(&i.to_be_bytes());
        Flow6 {
            src,
            ..Flow6::default()
        }
    };
    let find = |i: u32| find_in(NET, &dst, None, &flow(i));
    let way = |i: u32| match find(i) {
        Ok(NextHop::Gateway { iface, .. }) => Some(iface),
        _ => None,
    };
    let router = |dev: &str, mac: Option<[u8; 6]>| {
        let state = match mac {
            Some(_) => NeighState::Reachable,
            None => NeighState::Failed,
        };
        let neigh = Neigh {
            iface: String::from(dev),
            ip: ROUTER6,
            mac,
            state,
            is_router: true,
            deadline_ns: 0,
        };
        ndp::neigh_upsert_in(NET, neigh);
        if mac.is_none() {
            neighbours_failed(alloc::vec![(NET, String::from(dev), ROUTER6)]);
        }
    };
    with_devices(NET, |oifs| {
        let second = oifs[1].to_ne_bytes();
        let made = [
            add(NET, CREATE, &via6(1, oifs[0])),
            add(NET, CREATE, &via6(2, oifs[1])),
            add(
                NET,
                CREATE,
                &body(AF_INET6, false, 3, &[(NHA_OIF, &second)]),
            ),
            add(NET, CREATE, &group(10, &[(1, 1), (2, 3)])),
        ];
        let id = 3u32.to_ne_bytes();
        let attrs = [(RTA_NH_ID, &id[..])];
        let mut wide = NEAR6;
        wide[4..].fill(0);
        let less = route_body(AF_INET6, 32, TABLE_MAIN, RTN_UNICAST, &wide, &attrs);
        if made != [0; 4] || [new(NET, &route6(10)), new(NET, &less)] != [0; 2] {
            return Err("an IPv6 route through an object was refused");
        }
        router(DEVS[0], None);
        if shares(way) != [0, 2000] {
            return Err("a flow took a member whose router does not answer");
        }
        router(DEVS[1], None);
        if (0..50).any(|i| find(i) != Ok(NextHop::Direct(String::from(DEVS[1])))) {
            return Err("a route none of whose routers answers was not passed by");
        }
        router(DEVS[0], Some([2, 0, 0, 0, 0, 1]));
        if shares(way) != [2000, 0] {
            return Err("a route was passed by although a router of it answered");
        }
        // An object that leads elsewhere leads to other routers.
        router(DEVS[0], None);
        let other = oifs[0].to_ne_bytes();
        let mut ip = ROUTER6;
        ip[15] = 2;
        let attrs = [(NHA_OIF, &other[..]), (NHA_GATEWAY, &ip[..])];
        if add(NET, REPLACE, &body(AF_INET6, false, 1, &attrs)) != 0 || shares(way) != [2000, 0] {
            return Err("a route was passed by after its object was replaced");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/nexthop",
    an_ipv6_route_waits_for_the_last_router_of_its_object
);

/// `fib6_rule_suppress`: with FRA_SUPPRESS_IFGROUP a rule looks at the device that the
/// packets of the flow would leave by.
fn a_rule_asks_for_the_device_that_a_flow_takes() -> TestResult {
    const NET: u64 = 0x6e73_7299;
    const GROUP: u32 = 0x5e8;
    const FRA_SUPPRESS_IFGROUP: u16 = 13;
    let mut dst = NEAR6;
    dst[15] = 7;
    let way = |i: u32| {
        let mut src = [0xfd; 16];
        src[12..].copy_from_slice(&i.to_be_bytes());
        let flow = Flow6 {
            src,
            ..Flow6::default()
        };
        match find_in(NET, &dst, None, &flow) {
            Ok(NextHop::Gateway { iface, .. }) => Some(iface),
            _ => None,
        }
    };
    with_devices(NET, |oifs| {
        let made = [
            add(NET, CREATE, &via6(1, oifs[0])),
            add(NET, CREATE, &via6(2, oifs[1])),
            add(NET, CREATE, &group(10, &[(1, 1), (2, 3)])),
        ];
        let id = 10u32.to_ne_bytes();
        let attrs = [(RTA_NH_ID, &id[..])];
        let shared = route_body(AF_INET6, 64, 100, RTN_UNICAST, &NEAR6, &attrs);
        // FR_ACT_TO_TBL.
        let mut rule = alloc::vec![AF_INET6, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        push_rtattr(&mut rule, FRA_TABLE, &100u32.to_ne_bytes());
        push_rtattr(&mut rule, FRA_PRIORITY, &100u32.to_ne_bytes());
        push_rtattr(&mut rule, FRA_SUPPRESS_IFGROUP, &GROUP.to_ne_bytes());
        if made != [0; 3]
            || [new(NET, &shared), new(NET, &route6(1))] != [0; 2]
            || request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0
        {
            return Err("a route or a rule was refused");
        }
        let taken = shares(way);
        if !(350..650).contains(&taken[0]) || taken[0] + taken[1] != 2000 {
            return Err("a rule did not lead to the route through a group");
        }
        let _ = crate::iface::with_features(DEVS[1], |dev| dev.netdev_group = GROUP);
        if shares(way) != [2000, 0] {
            return Err("a flow left by a device that its rule suppresses");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_rule_asks_for_the_device_that_a_flow_takes);

/// `nlmsg_notify`: NLM_F_ECHO has the sender told of its change before the ACK, with the
/// message that the listeners get. It has the port of the sender and the number of the
/// request, but for changes of IPv6 addresses, which have none and no echo.
fn a_sender_is_told_of_its_change() -> TestResult {
    const NET: u64 = 0x6e73_729e;
    const ECHO: u16 = CREATE | NLM_F_ECHO | NLM_F_ACK;
    const SEQ: u32 = 9;
    let ask = |msg_type: u16, flags: u16, body: &[u8]| -> Vec<(u16, u32, u32)> {
        let heads = answers(NET, msg_type, flags, body);
        let heads = heads.iter().filter_map(|message| parse_hdr(message));
        heads.map(|hdr| (hdr.msg_type, hdr.seq, hdr.pid)).collect()
    };
    let ack = (NLMSG_ERROR, SEQ, 0);
    let told = |msg_type: u16| (msg_type, SEQ, PORT);
    with_devices(NET, |oifs| {
        let address = |family: u8, len: u8, ip: &[u8]| {
            let mut body = alloc::vec![family, len, 0, 0];
            body.extend_from_slice(&oifs[0].to_ne_bytes());
            push_rtattr(&mut body, IFA_ADDRESS, ip);
            push_rtattr(&mut body, IFA_LOCAL, ip);
            body
        };
        // FR_ACT_TO_TBL.
        let mut rule = alloc::vec![AF_INET, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        push_rtattr(&mut rule, FRA_TABLE, &100u32.to_ne_bytes());
        let mut mine = NEAR6;
        mine[15] = 1;
        let asked = [
            ask(RTM_NEWNEXTHOP, ECHO, &via4(1, oifs[0])),
            ask(RTM_NEWROUTE, ECHO, &route4(1)),
            ask(RTM_NEWRULE, ECHO, &rule),
            ask(RTM_NEWADDR, ECHO, &address(AF_INET, 24, &[10, 9, 8, 7])),
        ];
        let kinds = [RTM_NEWNEXTHOP, RTM_NEWROUTE, RTM_NEWRULE, RTM_NEWADDR];
        if asked != kinds.map(|kind| alloc::vec![told(kind), ack]) {
            return Err("a sender with NLM_F_ECHO is not told of its change");
        }
        // The routes that follow the object are told to it too.
        let follows = ask(RTM_NEWNEXTHOP, REPLACE | NLM_F_ECHO, &via4(1, oifs[1]));
        if follows != [told(RTM_NEWNEXTHOP), told(RTM_NEWROUTE)] {
            return Err("a sender is not told which routes follow an object");
        }
        // No more is kept for it than its queue takes, and one.
        let flags = NLM_F_REQUEST | REPLACE | NLM_F_ECHO;
        let request = frame_message(RTM_NEWNEXTHOP, flags, SEQ, 0, &via4(1, oifs[0]));
        let options = ReplyOptions {
            net_admin: true,
            portid: PORT,
            room: Some(0),
            ..ReplyOptions::default()
        };
        let kept = build_replies_with_options_in(NET, &request, None, options);
        if kept.map(|kept| kept.len()) != Ok(1) {
            return Err("a sender has more answers than its queue takes");
        }
        if ask(RTM_NEWADDR, ECHO, &address(AF_INET6, 64, &mine)) != [ack]
            || ask(RTM_DELROUTE, NLM_F_ACK, &route4(1)) != [ack]
        {
            return Err("a sender is told what it did not ask for");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_sender_is_told_of_its_change);

/// The value of RTA_VIA for the router `ip`.
fn via(ip: &[u8]) -> Vec<u8> {
    let family = if ip.len() == 4 { AF_INET } else { AF_INET6 };
    let mut raw = u16::from(family).to_ne_bytes().to_vec();
    raw.extend_from_slice(ip);
    raw
}

/// `struct rtnexthop` out of `oif` with the attribute `kind`.
fn hop(oif: u32, kind: u16, value: &[u8]) -> Vec<u8> {
    let mut raw = alloc::vec![0; 8];
    raw[4..].copy_from_slice(&oif.to_ne_bytes());
    push_rtattr(&mut raw, kind, value);
    let len = raw.len() as u16;
    raw[..2].copy_from_slice(&len.to_ne_bytes());
    raw
}

/// An IPv4 route goes through a router with an IPv6 address, which RTA_VIA or its object
/// names (`fib_gw_from_via`, `fib_check_nh_v6_gw`). Its packets have the hardware
/// address of that neighbour (`ip_neigh_gw6`).
fn an_ipv4_route_has_an_ipv6_router() -> TestResult {
    use super::next_hop::RTA_VIA;
    const NET: u64 = 0x6e73_729f;
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x66];
    let route =
        |attrs: &[(u16, &[u8])]| route_body(AF_INET, 24, TABLE_MAIN, RTN_UNICAST, &NEAR, attrs);
    // The device and the next hop as those who send packets have it.
    let way = |i: u32| {
        let route = lookup_raw(&flow4(NET, i))?.route;
        Some((route.iface, route.gateway?))
    };
    let has = |message: Option<&Vec<u8>>, kind: u16, value: &[u8]| {
        let held = message.and_then(|message| find_rtattr(message, 12, kind));
        held.as_deref() == Some(value)
    };
    with_devices(NET, |oifs| {
        let oif = oifs[0].to_ne_bytes();
        let router = via(&ROUTER6);
        let single = route(&[(RTA_VIA, &router), (RTA_OIF, &oif)]);
        let both = route(&[(RTA_VIA, &router), (RTA_GATEWAY, &ROUTER), (RTA_OIF, &oif)]);
        let short = route(&[(RTA_VIA, &router[..10]), (RTA_OIF, &oif)]);
        let nowhere = route(&[(RTA_VIA, &router)]);
        let v6 = [(RTA_VIA, &router[..]), (RTA_OIF, &oif)];
        let v6 = route_body(AF_INET6, 64, TABLE_MAIN, RTN_UNICAST, &NEAR6, &v6);
        if [&both, &short, &nowhere, &v6].map(|body| new(NET, body)) != [-EINVAL; 4] {
            return Err("a malformed router was taken");
        }
        if request_in(NET, RTM_DELROUTE, 0, &single) != -ESRCH {
            return Err("a route that is not there was deleted");
        }
        let heard = told_of(NET, RTM_NEWROUTE, CREATE, &single);
        if heard.len() != 1
            || !has(heard.last(), RTA_VIA, &router)
            || !has(heard.last(), RTA_OIF, &oif)
        {
            return Err("an IPv6 router of an IPv4 route is not shown");
        }
        if heard
            .iter()
            .any(|m| find_rtattr(m, 12, RTA_GATEWAY).is_some())
        {
            return Err("an IPv6 router is shown as an IPv4 address");
        }
        let (dev, next_hop) = way(1).ok_or("a route through an IPv6 router leads nowhere")?;
        let mac = || crate::arp_cache::lookup(&dev, next_hop);
        // The device is a dummy, which asks nobody (IFF_NOARP): a neighbour that nobody told
        // of has the address of the device (`ndisc_constructor`).
        let of_device = crate::iface::flags::noarp_ha(&dev);
        if dev != DEVS[0] || of_device.is_none() || mac() != of_device {
            return Err("a neighbour that nobody told of has an address of its own");
        }
        let neigh = Neigh {
            iface: dev.clone(),
            ip: ROUTER6,
            mac: Some(MAC),
            state: NeighState::Reachable,
            is_router: true,
            deadline_ns: 0,
        };
        ndp::neigh_upsert_in(NET, neigh);
        if mac() != Some(MAC) {
            return Err("packets do not go to the IPv6 router");
        }
        let gateway_of = |dst: [u8; 4]| {
            let table = crate::route::snapshot_in(NET);
            let held = table.iter().find(|route| route.dst == dst);
            held.map(|route| route.gateway)
        };
        if gateway_of(NEAR) != Some([0; 4]) {
            return Err("/proc/net/route has an IPv4 address for an IPv6 router");
        }
        if request_in(NET, RTM_DELROUTE, 0, &single) != 0 || way(1).is_some() {
            return Err("a route was not deleted by its IPv6 router");
        }

        // Next hops of both families.
        let mut hops = hop(oifs[0], RTA_VIA, &router);
        hops.extend_from_slice(&hop(oifs[1], RTA_VIA, &via(&ROUTER)));
        let several = route(&[(RTA_MULTIPATH, &hops)]);
        // The IPv6 router is link-local. The IPv4 router needs a connected route.
        if new(NET, &several) != -ENETUNREACH || way(1).is_some() {
            return Err("an unreachable IPv4 router was accepted in a multipath route");
        }
        crate::iface::add_addr(DEVS[1], [192, 0, 2, 2], 24);
        let heard = told_of(NET, RTM_NEWROUTE, CREATE, &several);
        let mut shown = hop(oifs[0], RTA_VIA, &router);
        shown.extend_from_slice(&hop(oifs[1], RTA_GATEWAY, &ROUTER));
        if heard.len() != 1 || !has(heard.last(), RTA_MULTIPATH, &shown) {
            return Err("next hops of both families are not shown as such");
        }
        if request_in(NET, RTM_DELROUTE, 0, &several) != 0 || way(1).is_some() {
            return Err("a route was not deleted by its next hops");
        }

        // An object with such a router.
        if add(NET, CREATE, &via6(1, oifs[0])) != 0 || new(NET, &route4(1)) != 0 {
            return Err("an IPv4 route took no object with an IPv6 gateway");
        }
        let (dev, next_hop) = way(1).ok_or("a route through its object leads nowhere")?;
        if dev != DEVS[0] || crate::arp_cache::lookup(&dev, next_hop) != Some(MAC) {
            return Err("a route through an object does not go to its IPv6 router");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", an_ipv4_route_has_an_ipv6_router);

/// `rtmsg_fib`: the message about an IPv4 route has what the table has of it, and its flags
/// say how it came there (`fib_table_insert`). Nobody is told of a request that changes
/// nothing.
fn a_message_about_a_route_is_that_of_the_table() -> TestResult {
    const NET: u64 = 0x6e73_72a8;
    const APPEND: u16 = NLM_F_CREATE | NLM_F_APPEND;
    let word = |m: &Vec<u8>, at: usize| u16::from_ne_bytes([m[at], m[at + 1]]);
    with_devices(NET, |oifs| {
        let oif = [oifs[0].to_ne_bytes(), oifs[1].to_ne_bytes()];
        let out_of = |dev: usize| {
            // To IPv4 a gateway of 0 is none.
            let attrs = [(RTA_GATEWAY, &[0u8; 4][..]), (RTA_OIF, &oif[dev][..])];
            let mut route = route_body(AF_INET, 24, TABLE_MAIN, RTN_UNICAST, &NEAR, &attrs);
            // RT_SCOPE_LINK.
            route[6] = 253;
            route
        };
        let steps = [
            (RTM_NEWROUTE, CREATE, 0, Some(NLM_F_CREATE | NLM_F_EXCL)),
            (RTM_NEWROUTE, APPEND, 1, Some(APPEND)),
            // The very same route as the first, and then another in its place.
            (RTM_NEWROUTE, REPLACE, 0, None),
            (RTM_DELROUTE, 0, 1, Some(0)),
            (RTM_NEWROUTE, REPLACE, 1, Some(NLM_F_REPLACE)),
            (RTM_DELROUTE, 0, 1, Some(0)),
        ];
        for (msg_type, flags, dev, want) in steps {
            let heard = told_of(NET, msg_type, flags, &out_of(dev));
            let about: Vec<_> = heard.iter().map(|m| (word(m, 4), word(m, 6))).collect();
            let want: Vec<_> = want.into_iter().map(|flags| (msg_type, flags)).collect();
            if about != want {
                return Err("the messages do not say how the table changed");
            }
            let is_whole = |m: &Vec<u8>| {
                find_rtattr(m, 12, RTA_OIF).as_deref() == Some(&oif[dev][..])
                    && find_rtattr(m, 12, RTA_TABLE).as_deref()
                        == Some(&TABLE_MAIN.to_ne_bytes()[..])
                    && find_rtattr(m, 12, RTA_GATEWAY).is_none()
            };
            if !heard.iter().all(is_whole) {
                return Err("a message has not what the table has of the route");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_message_about_a_route_is_that_of_the_table);

/// The device and the last byte of the router of each next hop that the message `m` about
/// an IPv6 route shows, in its order.
fn hops6_in(m: &[u8]) -> Vec<(u32, u8)> {
    let word = |raw: &[u8], at: usize| {
        let raw = raw.get(at..at + 4).and_then(|raw| raw.try_into().ok());
        raw.map_or(0, u32::from_ne_bytes)
    };
    let Some(paths) = find_rtattr(m, 12, RTA_MULTIPATH) else {
        let oif = find_rtattr(m, 12, RTA_OIF).unwrap_or_default();
        let router = find_rtattr(m, 12, RTA_GATEWAY).unwrap_or_default();
        return Vec::from([(word(&oif, 0), router.last().copied().unwrap_or(0))]);
    };
    // `struct rtnexthop` with one RTA_GATEWAY.
    let of = |path: &[u8]| (word(path, 4), path.last().copied().unwrap_or(0));
    paths.chunks(8 + 4 + 16).map(of).collect()
}

/// `rt6_fill_node`, `inet6_rt_notify`: the message about an IPv6 route has what the table
/// has of it, the new next hop before those that it joins, and its flags say how it came
/// there (`fib6_add_rt2node`). One message tells of several next hops that come or go
/// together (`ip6_route_mpath_notify`, `__ip6_del_rt_siblings`), and if one of them is
/// refused, others tell that those before it went again.
fn a_message_about_an_ipv6_route_is_that_of_the_table() -> TestResult {
    const NET: u64 = 0x6e73_72a9;
    const APPEND: u16 = NLM_F_CREATE | NLM_F_APPEND;
    let router = |last: u8| {
        let mut router = ROUTER6;
        router[15] = last;
        router
    };
    let route =
        |attrs: &[(u16, &[u8])]| route_body(AF_INET6, 64, TABLE_MAIN, RTN_UNICAST, &NEAR6, attrs);
    with_devices(NET, |oifs| {
        let [a, b] = oifs;
        let one = |(oif, last): (u32, u8)| {
            route(&[(RTA_OIF, &oif.to_ne_bytes()), (RTA_GATEWAY, &router(last))])
        };
        let two = |first: (u32, u8), second: (u32, u8)| {
            let routers = [router(first.1), router(second.1)];
            let raw = hops(&[(first.0, 1, &routers[0]), (second.0, 1, &routers[1])]);
            route(&[(RTA_MULTIPATH, &raw)])
        };
        type Step = (u16, u16, Vec<u8>, Vec<(u16, Vec<(u32, u8)>)>);
        let all = Vec::from([(a, 1), (b, 2), (a, 3), (b, 4)]);
        let steps: [Step; 12] = [
            (
                RTM_NEWROUTE,
                CREATE,
                one((a, 1)),
                Vec::from([(CREATE, Vec::from([(a, 1)]))]),
            ),
            (
                RTM_NEWROUTE,
                APPEND,
                one((b, 2)),
                Vec::from([(APPEND, Vec::from([(b, 2), (a, 1)]))]),
            ),
            // Nothing changes.
            (RTM_NEWROUTE, NLM_F_CREATE, one((a, 1)), Vec::new()),
            (
                RTM_NEWROUTE,
                REPLACE,
                one((a, 3)),
                Vec::from([(NLM_F_REPLACE, Vec::from([(a, 3)]))]),
            ),
            (
                RTM_DELROUTE,
                0,
                route(&[]),
                Vec::from([(0, Vec::from([(a, 3)]))]),
            ),
            (
                RTM_NEWROUTE,
                CREATE,
                two((a, 1), (b, 2)),
                Vec::from([(NLM_F_CREATE, all[..2].to_vec())]),
            ),
            (
                RTM_NEWROUTE,
                APPEND,
                two((a, 3), (b, 4)),
                Vec::from([(APPEND, all.clone())]),
            ),
            (RTM_DELROUTE, 0, route(&[]), Vec::from([(0, all)])),
            // A next hop that is named twice.
            (RTM_NEWROUTE, NLM_F_CREATE, two((a, 5), (a, 5)), Vec::new()),
            (
                RTM_NEWROUTE,
                CREATE,
                one((a, 5)),
                Vec::from([(CREATE, Vec::from([(a, 5)]))]),
            ),
            (
                RTM_NEWROUTE,
                NLM_F_CREATE,
                two((a, 6), (a, 5)),
                Vec::from([
                    (NLM_F_CREATE, Vec::from([(a, 6), (a, 5)])),
                    (0, Vec::from([(a, 6)])),
                ]),
            ),
            (
                RTM_DELROUTE,
                0,
                route(&[]),
                Vec::from([(0, Vec::from([(a, 5)]))]),
            ),
        ];
        for (msg_type, flags, body, want) in steps {
            let heard = told_of(NET, msg_type, flags, &body);
            let about = |m: &Vec<u8>| (u16::from_ne_bytes([m[6], m[7]]), hops6_in(m));
            if heard.iter().map(about).collect::<Vec<_>>() != want {
                return Err("the messages do not say how the IPv6 routes changed");
            }
            let is_whole = |m: &Vec<u8>| {
                find_rtattr(m, 12, RTA_TABLE).as_deref() == Some(&TABLE_MAIN.to_ne_bytes()[..])
                    && find_rtattr(m, 12, RTA_PRIORITY).as_deref()
                        == Some(&1024u32.to_ne_bytes()[..])
                    && find_rtattr(m, 12, RTA_DST).as_deref() == Some(&NEAR6[..])
            };
            if !heard.iter().all(is_whole) {
                return Err("a message has not what the table has of the IPv6 route");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/nexthop",
    a_message_about_an_ipv6_route_is_that_of_the_table
);

/// `ip6_route_info_create_nh`: the source that an IPv6 route prefers is an address of this
/// host. What tells of the route shows it, and `ip -6 route get` takes it.
fn an_ipv6_route_prefers_an_address_of_the_host() -> TestResult {
    use crate::ipv6::addrs::{configure_in, Ifa6Config, IFA_F_NODAD};
    const NET: u64 = 0x6e73_72aa;
    let own = |last: u8| {
        let mut own = NEAR6;
        (own[5], own[15]) = (2, last);
        own
    };
    with_devices(NET, |oifs| {
        for last in [1, 2] {
            let config = Ifa6Config {
                flags: IFA_F_NODAD,
                ..Ifa6Config::default()
            };
            if configure_in(NET, DEVS[1], own(last), 128, config).is_err() {
                return Err("a device takes no address");
            }
        }
        let oif = oifs[0].to_ne_bytes();
        let route = |source: &[u8; 16]| {
            let attrs = [(RTA_OIF, &oif[..]), (RTA_PREFSRC, &source[..])];
            route_body(AF_INET6, 64, TABLE_MAIN, RTN_UNICAST, &NEAR6, &attrs)
        };
        if new(NET, &route(&own(9))) != -EINVAL {
            return Err("a route prefers an address that the host has not");
        }
        let source = |m: &[u8]| find_rtattr(m, 12, RTA_PREFSRC);
        for (flags, last) in [(CREATE, 1), (REPLACE, 2)] {
            let heard = told_of(NET, RTM_NEWROUTE, flags, &route(&own(last)));
            let shown = heard.first().and_then(|m| source(m));
            if shown.as_deref() != Some(&own(last)[..]) {
                return Err("the message about a route has not the source that it prefers");
            }
            let mut dst = NEAR6;
            dst[15] = 7;
            let mut ask = Vec::from([AF_INET6, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            push_rtattr(&mut ask, RTA_DST, &dst);
            let ask = frame_message(RTM_GETROUTE, NLM_F_REQUEST, 8, 0, &ask);
            let answer = build_dump_in(NET, &ask);
            let taken = answer.first().and_then(|m| source(m));
            if taken.as_deref() != Some(&own(last)[..]) {
                return Err("packets do not take the source that their route prefers");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", an_ipv6_route_prefers_an_address_of_the_host);

/// `fib_check_nh_v4_gw`, `ip_neigh_gw4`: 255.0.0.1 and up, but for the broadcast address,
/// are routers and destinations like others, with routes through IPv6 routers beside
/// them.
fn a_router_from_255_0_0_1_is_one_like_others() -> TestResult {
    use super::next_hop::RTA_VIA;
    use crate::route::{route_output, Gateway};
    const NET: u64 = 0x6e73_72a4;
    const HIGH: [u8; 4] = [255, 0, 0, 1];
    const FAR: [u8; 4] = [203, 0, 113, 0];
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x67];
    with_devices(NET, |oifs| {
        let oif = oifs[0].to_ne_bytes();
        let router = via(&ROUTER6);
        let through = |dst: &[u8; 4], attrs: &[(u16, &[u8])]| {
            let mut route = route_body(AF_INET, 24, TABLE_MAIN, RTN_UNICAST, dst, attrs);
            // RTNH_F_ONLINK.
            route[8] = 4;
            route
        };
        let high = [(NHA_OIF, &oif[..]), (NHA_GATEWAY, &HIGH[..])];
        let made = [
            new(NET, &through(&NEAR, &[(RTA_VIA, &router), (RTA_OIF, &oif)])),
            new(
                NET,
                &through(&FAR, &[(RTA_GATEWAY, &HIGH), (RTA_OIF, &oif)]),
            ),
            add(NET, CREATE, &body(AF_INET, true, 5, &high)),
        ];
        if made != [0; 3] {
            return Err("a router from 255.0.0.1 up was refused");
        }
        let broadcast = [(RTA_GATEWAY, &[255u8; 4][..]), (RTA_OIF, &oif)];
        if new(NET, &through(&[203, 0, 114, 0], &broadcast)) != -EINVAL {
            return Err("the broadcast address was taken for a router");
        }
        let next_hop = |dst: [u8; 4], oif: Option<&str>| {
            let flow = Flow4 {
                oif,
                ..Flow4::to(NET, Ipv4Addr(dst))
            };
            route_output(&flow).ok().map(|found| found.nexthop)
        };
        let high = Some(Gateway::from(HIGH));
        if next_hop([203, 0, 113, 7], None) != high
            || next_hop(HIGH, Some(DEVS[0])) != high
            || next_hop([198, 51, 100, 7], None) != Some(Gateway::V6(ROUTER6))
        {
            return Err("a packet does not go to the router of its route");
        }
        // Its neighbour is one of ARP, and none of the IPv6 router, which has the address of
        // the device, as nobody is asked on a dummy (IFF_NOARP).
        let of_device = crate::iface::flags::noarp_ha(DEVS[0]);
        crate::arp_cache::insert(DEVS[0], HIGH, MAC);
        let known = crate::arp_cache::lookup(DEVS[0], HIGH);
        let other = crate::arp_cache::lookup(DEVS[0], Gateway::V6(ROUTER6));
        crate::arp_cache::remove(DEVS[0], HIGH);
        if known != Some(MAC) || of_device.is_none() || other != of_device {
            return Err("two routers have one neighbour");
        }
        let table = crate::route::snapshot_in(NET);
        if !table.iter().any(|route| route.gateway == HIGH) {
            return Err("/proc/net/route does not show the router");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_router_from_255_0_0_1_is_one_like_others);

/// `remove_nexthop`, `remove_nexthop_from_groups`: of the groups that lose a member the
/// one comes first that was the last to get its members or to lose one, and the IPv6
/// routes of each object that goes come behind it.
fn a_removal_is_told_in_its_order() -> TestResult {
    const NET: u64 = 0x6e73_72a2;
    let what = |m: &Vec<u8>| {
        let kind = u16::from_ne_bytes([m[4], m[5]]);
        let id = match kind {
            RTM_NEWROUTE | RTM_DELROUTE => find_rtattr(m, 12, RTA_NH_ID),
            _ => find_rtattr(m, nexthop::HDR_LEN, NHA_ID),
        };
        let id = id.and_then(|raw| raw.try_into().ok());
        (kind, id.map_or(0, u32::from_ne_bytes))
    };
    let removal = |id: u32| -> Vec<(u16, u32)> {
        let heard = told(|| {
            del(NET, id);
        });
        heard.iter().map(what).collect()
    };
    with_devices(NET, |oifs| {
        let wider = 12u32.to_ne_bytes();
        let wider = [(RTA_NH_ID, &wider[..])];
        let wider = route_body(AF_INET6, 56, TABLE_MAIN, RTN_UNICAST, &NEAR6, &wider);
        let made = [
            add(NET, CREATE, &via6(1, oifs[0])),
            add(NET, CREATE, &via6(2, oifs[1])),
            add(NET, CREATE, &group(10, &[(1, 1), (2, 1)])),
            add(NET, CREATE, &group(11, &[(1, 1), (2, 1)])),
            add(NET, CREATE, &group(12, &[(1, 1)])),
            new(NET, &route6(1)),
            new(NET, &wider),
        ];
        if made != [0; 7] {
            return Err("an object or a route was refused");
        }
        let want = [
            (RTM_DELNEXTHOP, 1),
            (RTM_DELROUTE, 1),
            (RTM_DELNEXTHOP, 12),
            (RTM_DELROUTE, 12),
            (RTM_NEWNEXTHOP, 11),
            (RTM_NEWNEXTHOP, 10),
        ];
        if removal(1) != want {
            return Err("a removal is told in another order");
        }
        let want = [
            (RTM_DELNEXTHOP, 2),
            (RTM_DELNEXTHOP, 10),
            (RTM_DELNEXTHOP, 11),
        ];
        if removal(2) != want {
            return Err("a group that lost a member keeps its place");
        }
        Ok(())
    })
}
kernel_test_in!("net/nexthop", a_removal_is_told_in_its_order);

/// `nexthop_mpath_fill_node`: with `nexthop_compat_mode` a route has the next hops of its
/// group in a message to the listeners and in a dump, however many these are. The answer
/// about one route has less room, and says `EMSGSIZE`.
fn a_route_through_a_large_group_has_all_next_hops() -> TestResult {
    const NET: u64 = 0x6e73_72a6;
    const MEMBERS: u32 = 1100;
    let paths = |m: &Vec<u8>| find_rtattr(m, 12, RTA_MULTIPATH).map(|paths| paths.len());
    // `struct rtnexthop` with RTA_GATEWAY.
    let whole = Some(16 * MEMBERS as usize);
    with_devices(NET, |oifs| {
        let oif = oifs[0].to_ne_bytes();
        let members: Vec<(u32, u16)> = (1..=MEMBERS).map(|id| (id, 1)).collect();
        for (id, _) in &members {
            let ip = (0x0a00_0000 | id).to_be_bytes();
            let attrs = [(NHA_OIF, &oif[..]), (NHA_GATEWAY, &ip[..])];
            if add(NET, CREATE, &body(AF_INET, true, *id, &attrs)) != 0 {
                return Err("an object was refused");
            }
        }
        if add(NET, CREATE, &group(9000, &members)) != 0 {
            return Err("a large group was refused");
        }
        let heard = told_of(NET, RTM_NEWROUTE, CREATE, &route4(9000));
        if heard.last().and_then(paths) != whole {
            return Err("the listeners do not see all next hops");
        }
        let mut all = alloc::vec![0; 12];
        all[0] = AF_INET;
        let listed = answers(NET, RTM_GETROUTE, NLM_F_DUMP, &all);
        if !listed.iter().any(|m| paths(m) == whole) {
            return Err("a dump does not have all next hops");
        }
        // RTM_F_FIB_MATCH.
        let mut one = alloc::vec![AF_INET, 32, 0, 0, 0, 0, 0, 0];
        one.extend_from_slice(&0x2000u32.to_ne_bytes());
        push_rtattr(&mut one, RTA_DST, &[198, 51, 100, 7]);
        if request_in(NET, RTM_GETROUTE, 0, &one) != -(narf_lib::errno::EMSGSIZE as i32) {
            return Err("the answer about a route has not all next hops, and does not say so");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/nexthop",
    a_route_through_a_large_group_has_all_next_hops
);

/// `__remove_nexthop_fib`, `nexthop_replace_notify`: of the IPv6 routes of an object the
/// listeners hear of the one first that was added last, behind the IPv4 ones, and of the
/// routes of a group behind those of its member. With a device its objects go from the
/// one on that was made last.
fn the_last_ipv6_route_of_an_object_is_told_first() -> TestResult {
    const NET: u64 = 0x6e73_72a7;
    // The type, the family and the length of the prefix of each route through an object.
    let told_of = |f: &dyn Fn()| -> Vec<(u16, u8, u8)> {
        let heard = told(f);
        let through = heard.iter().filter(|m| {
            let kind = u16::from_ne_bytes([m[4], m[5]]);
            matches!(kind, RTM_NEWROUTE | RTM_DELROUTE) && find_rtattr(m, 12, RTA_NH_ID).is_some()
        });
        through
            .map(|m| (u16::from_ne_bytes([m[4], m[5]]), m[16], m[17]))
            .collect()
    };
    let route = |len: u8, id: u32| {
        let mut dst = NEAR6;
        dst[usize::from(len / 8)..].fill(0);
        let id = id.to_ne_bytes();
        let attrs = [(RTA_NH_ID, &id[..])];
        route_body(AF_INET6, len, TABLE_MAIN, RTN_UNICAST, &dst, &attrs)
    };
    with_devices(NET, |oifs| {
        let made = [
            add(NET, CREATE, &via6(1, oifs[0])),
            add(NET, CREATE, &via6(2, oifs[1])),
            add(NET, CREATE, &group(10, &[(1, 1)])),
            add(NET, CREATE, &group(11, &[(1, 1)])),
        ];
        let ways = [(56, 1), (48, 1), (64, 1), (40, 10), (32, 11), (24, 2)];
        if made != [0; 4]
            || ways.map(|(len, id)| new(NET, &route(len, id))) != [0; 6]
            || new(NET, &route4(10)) != 0
        {
            return Err("an object or a route was refused");
        }
        let six = |kind: u16, len: u8| (kind, AF_INET6, len);
        let replaced = told_of(&|| {
            add(NET, REPLACE, &via6(1, oifs[1]));
        });
        let [a, b, c, d, e] = [64, 48, 56, 32, 40].map(|len| six(RTM_NEWROUTE, len));
        if replaced != [a, b, c, d, (RTM_NEWROUTE, AF_INET, 24), e] {
            return Err("the routes of a replaced object are told in another order");
        }
        // The object 1 is the one that was made last now.
        let gone = told_of(&|| {
            set_link_state(DEVS[1], false);
        });
        if gone != [64, 48, 56, 32, 40, 24].map(|len| six(RTM_DELROUTE, len)) {
            return Err("the routes that go with a device are told in another order");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/nexthop",
    the_last_ipv6_route_of_an_object_is_told_first
);
