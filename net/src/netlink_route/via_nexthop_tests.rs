// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`).

//! Routes through next hop objects, as `ip route add ... nhid ...` asks for them.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::multipath::NEXTHOP_COMPAT_MODE;

use super::multipath_tests::{shares, with_devices, DEVS};
use super::nexthop_tests::{
    add, body, del, group, via4, via6, CREATE, NHA_BLACKHOLE, NHA_FDB, NHA_GATEWAY, REPLACE, ROUTER,
};
use super::rule_tests::route_body;
use super::tests::{find_rtattr, request_in};
use super::*;
use crate::iface::{change_namespace_loopback, set_link_state, LoopbackChange};
use crate::ipv4::Ipv4Addr;
use crate::route::{alias_list_in, fib_lookup, lookup_raw, Flow4, TABLE_MAIN};

const RTA_NH_ID: u16 = 30;
const NEAR: [u8; 4] = [198, 51, 100, 0];

/// A route through the object `id`.
fn route4(id: u32) -> Vec<u8> {
    let id = id.to_ne_bytes();
    let attrs = [(RTA_NH_ID, &id[..])];
    route_body(AF_INET, 24, TABLE_MAIN, RTN_UNICAST, &NEAR, &attrs)
}

fn new(net_ns_id: u64, body: &[u8]) -> i32 {
    request_in(net_ns_id, RTM_NEWROUTE, CREATE, body)
}

/// What the listeners in the namespaces of these tests are told while `f` runs.
fn told(f: impl FnOnce()) -> Vec<Vec<u8>> {
    static HEARD: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
    fn hear(net_ns_id: u64, _group_mask: u32, message: &[u8]) {
        if (0x6e73_7294..=0x6e73_7296).contains(&net_ns_id) {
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
        if taken != Some((String::from(DEVS[0]), Some(Ipv4Addr(ROUTER)))) {
            return Err("a route does not lead where its object says");
        }
        // With what the object says, and with its number alone.
        let shown = || {
            let held = alias_list_in(NET);
            let through = held.iter().find(|alias| alias.nh.is_some());
            through.map(|alias| build_newroute(alias, 0, 0, 0))
        };
        let before = NEXTHOP_COMPAT_MODE.swap(1, Ordering::Relaxed);
        let whole = shown();
        NEXTHOP_COMPAT_MODE.store(0, Ordering::Relaxed);
        let bare = shown();
        NEXTHOP_COMPAT_MODE.store(before, Ordering::Relaxed);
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
        if add(NET, REPLACE, &fdb) != -EINVAL
            || add(NET, REPLACE, &via6(1, oifs[0])) != -EOPNOTSUPP
            || way(1).as_deref() != Some(DEVS[0])
        {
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

/// `fib_check_nexthop`: which objects a route can lead through.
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
            (host(10), -EINVAL),
            (route4(3), -EOPNOTSUPP),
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
