// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `net/ipv6/route.c`).

//! Routes with several next hops, as `ip route add ... nexthop ...` asks for
//! them.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::rule_tests::route_body;
use super::tests::{find_rtattr, request_in};
use super::*;
use crate::ipv4::Ipv4Addr;
use crate::route::{alias_list_in, device_down, device_up, lookup_raw, Flow4, TABLE_MAIN};

const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
const RTA_MULTIPATH: u16 = 9;
const DEVS: [&str; 2] = ["mphop0", "mphop1"];
const NEAR: [u8; 4] = [198, 51, 100, 0];
const NEAR6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// `struct rtnexthop` for each device, weight and gateway.
fn hops(hops: &[(u32, u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (ifindex, weight, gateway) in hops {
        let len = 8 + if gateway.is_empty() {
            0
        } else {
            4 + gateway.len()
        };
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&[0, weight - 1]);
        out.extend_from_slice(&ifindex.to_ne_bytes());
        if !gateway.is_empty() {
            push_rtattr(&mut out, RTA_GATEWAY, gateway);
        }
    }
    out
}

/// Run `f` with two devices of namespace `net_ns_id` that are up.
fn with_devices(
    net_ns_id: u64,
    f: impl FnOnce([u32; 2]) -> Result<(), &'static str>,
) -> TestResult {
    crate::create_network_namespace(net_ns_id);
    let make = |name: &str| {
        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let req = link_ops::LinkReq {
            ifname: Some(name),
            net_ns_id,
            ..link_ops::LinkReq::default()
        };
        (ops.newlink)(&req, None).map_err(|_| "dummy newlink")?;
        crate::iface::set_link_state(name, true);
        crate::iface::ifindex_of(name).ok_or("no dummy")
    };
    let result = make(DEVS[0])
        .and_then(|first| Ok([first, make(DEVS[1])?]))
        .and_then(f);
    crate::release_network_namespace(net_ns_id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// How many of 2000 flows from different sources take each of [`DEVS`].
fn shares(way: impl Fn(u32) -> Option<String>) -> [u32; 2] {
    let mut taken = [0; 2];
    for i in 0..2000 {
        let at = way(i).and_then(|dev| DEVS.iter().position(|name| *name == dev));
        if let Some(at) = at {
            taken[at] += 1;
        }
    }
    taken
}

/// Next hops of an IPv4 route have the flows by their weights
/// (`fib_select_multipath`); one whose device is down has none, and the route goes
/// with the last (`fib_sync_down_dev`, `fib_sync_up`).
fn ipv4_next_hops_share_the_flows() -> TestResult {
    const NET: u64 = 0x6e73_7284;
    let flow = |i: u32| Flow4 {
        src: Ipv4Addr((0x0a00_0000 | i).to_be_bytes()),
        ..Flow4::to(NET, Ipv4Addr([198, 51, 100, 7]))
    };
    let way = |i| lookup_raw(&flow(i)).map(|alias| alias.route.iface);
    with_devices(NET, |oifs| {
        let two = hops(&[(oifs[0], 1, &[]), (oifs[1], 3, &[])]);
        let add = |raw: &[u8]| {
            let attrs = [(RTA_MULTIPATH, raw)];
            let mut body = route_body(AF_INET, 24, TABLE_MAIN, RTN_UNICAST, &NEAR, &attrs);
            // RT_SCOPE_LINK: no gateways.
            body[6] = 253;
            body
        };
        if request_in(NET, RTM_NEWROUTE, CREATE, &add(&two)) != 0 {
            return Err("a route with two next hops was refused");
        }
        let taken = shares(way);
        if !(350..650).contains(&taken[0]) || taken[0] + taken[1] != 2000 {
            return Err("the next hops do not share the flows by weight");
        }
        if (0..50).any(|i| way(i) != way(i)) {
            return Err("the packets of one flow went different ways");
        }
        for dev in DEVS {
            let bound = Flow4 {
                oif: Some(dev),
                ..flow(1)
            };
            if lookup_raw(&bound).is_none_or(|alias| alias.route.iface != dev) {
                return Err("a flow for a device took a next hop out of another");
            }
        }
        let held = alias_list_in(NET);
        let shown = held.first().map(|alias| build_newroute(alias, 0, 0, 0));
        let shown = shown.and_then(|message| find_rtattr(&message, 12, RTA_MULTIPATH));
        if shown != Some(two.clone()) {
            return Err("the next hops are not shown as they were given");
        }
        device_down(NET, DEVS[1]);
        if shares(way) != [2000, 0] {
            return Err("a flow took a next hop whose device is down");
        }
        device_up(NET, DEVS[1]);
        if shares(way) != taken {
            return Err("a next hop did not come back with its device");
        }
        let turned = hops(&[(oifs[1], 1, &[]), (oifs[0], 1, &[])]);
        if request_in(NET, RTM_DELROUTE, 0, &add(&turned)) != -ESRCH
            || request_in(NET, RTM_DELROUTE, 0, &add(&two)) != 0
            || way(1).is_some()
        {
            return Err("a route is not deleted by its next hops");
        }
        if request_in(NET, RTM_NEWROUTE, CREATE, &add(&two)) != 0 {
            return Err("the route was not added again");
        }
        device_down(NET, DEVS[0]);
        device_down(NET, DEVS[1]);
        if !alias_list_in(NET).is_empty() {
            return Err("a route outlived the last of its next hops");
        }
        device_up(NET, DEVS[0]);
        let refused = [
            // Nothing, half a next hop, a dead one, and one without a device.
            Vec::new(),
            two[..12].to_vec(),
            {
                let mut dead = two.clone();
                dead[2] = 1;
                dead
            },
        ];
        if refused
            .iter()
            .any(|raw| request_in(NET, RTM_NEWROUTE, CREATE, &add(raw)) != -EINVAL)
            || request_in(NET, RTM_NEWROUTE, CREATE, &add(&hops(&[(0, 1, &[])]))) != -ENODEV
        {
            return Err("next hops that make no sense were taken");
        }
        let mut foreign = add(&two);
        push_rtattr(&mut foreign, RTA_PREFSRC, &[203, 0, 113, 9]);
        if request_in(NET, RTM_NEWROUTE, CREATE, &foreign) != -EINVAL {
            return Err("a source that this host does not have was taken");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", ipv4_next_hops_share_the_flows);

/// The next hops of an IPv6 request become siblings that share the flows by their
/// weights (`ip6_route_multipath_add`), and go as they came. Each needs a
/// gateway.
fn ipv6_next_hops_share_the_flows() -> TestResult {
    use crate::ipv6::route::{find_in, held_in, Flow6, NextHop};
    use narf_lib::sysctl::ipv6 as sysctl6;
    const NET: u64 = 0x6e73_7285;
    let mut dst = NEAR6;
    dst[15] = 7;
    let mut gateway = [0u8; 16];
    (gateway[0], gateway[1], gateway[15]) = (0xfe, 0x80, 1);
    let way = |i: u32| {
        let mut flow = Flow6::default();
        flow.src[12..].copy_from_slice(&(i + 1).to_be_bytes());
        match find_in(NET, &dst, None, &flow) {
            Ok(NextHop::Gateway { iface, .. }) => Some(iface),
            _ => None,
        }
    };
    with_devices(NET, |oifs| {
        // The devices have routes of their own.
        let before = held_in(NET);
        let of = |raw: &[u8]| {
            let attrs = [(RTA_MULTIPATH, raw)];
            route_body(AF_INET6, 40, TABLE_MAIN, RTN_UNICAST, &NEAR6, &attrs)
        };
        let two = hops(&[(oifs[0], 1, &gateway), (oifs[1], 3, &gateway)]);
        if request_in(NET, RTM_NEWROUTE, CREATE, &of(&two)) != 0 || held_in(NET) != before + 2 {
            return Err("an IPv6 route with two next hops was refused");
        }
        let taken = shares(way);
        if !(350..650).contains(&taken[0]) || taken[0] + taken[1] != 2000 {
            return Err("the IPv6 next hops do not share the flows by weight");
        }
        let dead = || -> Option<Vec<String>> {
            let groups = crate::ipv6::route::list_groups_in(NET);
            let group = groups.into_iter().find(|group| group.routes.len() == 2)?;
            // RTNH_F_DEAD.
            let dead = group.routes.into_iter().filter(|s| s.flags & 1 != 0);
            Some(dead.map(|sibling| sibling.route.iface).collect())
        };
        crate::ipv6::route::device_down(NET, DEVS[1]);
        if shares(way) != [2000, 0] || dead().is_none_or(|dead| dead != [DEVS[1]]) {
            return Err("an IPv6 flow took a next hop whose device is down");
        }
        crate::ipv6::route::device_up(NET, DEVS[1]);
        if shares(way) != taken || dead().is_none_or(|dead| !dead.is_empty()) {
            return Err("an IPv6 next hop did not come back with its device");
        }
        crate::ipv6::route::carrier_changed(NET, DEVS[1], false);
        if shares(way) != taken {
            return Err("an IPv6 next hop without carrier went unused");
        }
        sysctl6::set_device(DEVS[1], sysctl6::Key::IgnoreRoutesWithLinkdown, 1);
        if shares(way) != [2000, 0] || dead().is_none_or(|dead| dead != [DEVS[1]]) {
            return Err("ignore_routes_with_linkdown does not count for IPv6");
        }
        crate::ipv6::route::carrier_changed(NET, DEVS[1], true);
        if shares(way) != taken {
            return Err("an IPv6 next hop did not come back with its carrier");
        }
        let before = held_in(NET) - 2;
        // Another one and a known one: neither is there then.
        let mut third = gateway;
        third[15] = 3;
        let half = hops(&[(oifs[0], 1, &third), (oifs[1], 1, &gateway)]);
        if request_in(NET, RTM_NEWROUTE, NLM_F_CREATE, &of(&half)) != -EEXIST
            || held_in(NET) != before + 2
        {
            return Err("half of a refused IPv6 route stayed");
        }
        let bare = hops(&[(oifs[0], 1, &[])]);
        if request_in(NET, RTM_NEWROUTE, NLM_F_CREATE, &of(&bare)) != -EINVAL {
            return Err("an IPv6 next hop without a gateway was taken");
        }
        if request_in(NET, RTM_DELROUTE, 0, &of(&two)) != 0
            || held_in(NET) != before
            || request_in(NET, RTM_DELROUTE, 0, &of(&two)) != -ESRCH
        {
            return Err("an IPv6 route is not deleted by its next hops");
        }
        if request_in(NET, RTM_NEWROUTE, CREATE, &of(&two)) != 0 {
            return Err("the IPv6 route was not added again");
        }
        crate::ipv6::route::device_down(NET, DEVS[0]);
        crate::ipv6::route::device_down(NET, DEVS[1]);
        if way(1).is_some() || dead().is_some() {
            return Err("an IPv6 route outlived the last of its next hops");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", ipv6_next_hops_share_the_flows);
