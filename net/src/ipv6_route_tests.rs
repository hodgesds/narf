// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! The IPv6 routes, compared with a plain list of the same routes.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::ipv6::route::{
    add_in, delete_in, held_in, insert_in, learn_in, list_all_in, list_groups_in, lookup_flow_in,
    lookup_in, remove_in, remove_namespace, Flow6, NextHop, Route, RouteKey, PREF_HIGH, PREF_LOW,
    PREF_MEDIUM, RTPROT_BOOT,
};
use crate::netlink_route::RTN_UNICAST;
use crate::prefix_trie::{Place, PrefixTrie};
use crate::route::TABLE_MAIN;
use crate::route_tests::{in_pieces, mask, result, Numbers};

/// `fib6_walk`: a prefix comes after all within it, and prefixes apart by
/// address, while entries come and go.
fn prefix_trie_lists_inner_prefixes_first() -> TestResult {
    let mut n = Numbers(0x0069_7036);
    let mut trie: PrefixTrie<(u128, u8)> = PrefixTrie::new();
    let mut list: Vec<(u128, u8)> = Vec::new();
    for step in 0..600 {
        if n.below(3) != 0 || list.is_empty() {
            let len = n.below(11) as u8;
            let entry = (n.address(10) & mask(len), len);
            trie.insert(entry.0, len, entry, |held| held.len());
            list.push(entry);
        } else {
            let entry = list.swap_remove(n.below(list.len() as u64) as usize);
            let Some(at) = trie.find(entry.0, entry.1) else {
                return TestResult::Fail("a prefix that was added is not found");
            };
            trie.remove(at, 0);
        }
        if step % 50 == 0 {
            // The last address of a prefix orders it behind those within it.
            list.sort_unstable_by_key(|(key, len)| (key | !mask(*len), core::cmp::Reverse(*len)));
            if !trie.inner_first().eq(list.iter()) {
                return TestResult::Fail("a prefix is listed before one within it");
            }
            if in_pieces(|place| trie.inner_first_from(place)) != list {
                return TestResult::Fail("a listing in pieces is another one");
            }
        }
    }
    // The place behind each value, though its prefix goes.
    let mut places = Vec::new();
    let mut walk = trie.inner_first_from(Place::start_of(0));
    while let Some(value) = walk.next() {
        places.push((*value, walk.place(0)));
    }
    trie.retain(|(_, len)| *len % 3 == 0);
    list.retain(|(_, len)| *len % 3 == 0);
    let order = |(key, len): &(u128, u8)| (key | !mask(*len), core::cmp::Reverse(*len));
    for (value, place) in places.into_iter().filter(|(value, _)| value.1 % 3 != 0) {
        let gone = order(&value);
        let behind = list.iter().map(order).filter(|left| *left > gone).min();
        if trie.inner_first_from(place).next().map(order) != behind {
            return TestResult::Fail("a listing does not go on behind a prefix that is gone");
        }
    }
    trie.iter_mut().for_each(|entry| entry.1 = 200);
    if trie.inner_first().filter(|entry| entry.1 == 200).count() != list.len() {
        return TestResult::Fail("not every value is reached once");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", prefix_trie_lists_inner_prefixes_first);

fn route(prefix: u128, prefix_len: u8, iface: &str, metric: u32, pref: u8) -> Route {
    let mut gateway = [0; 16];
    gateway[0] = 0xfe;
    gateway[1] = 0x80;
    gateway[15] = iface.as_bytes()[iface.len() - 1];
    Route {
        prefix: prefix.to_be_bytes(),
        prefix_len,
        gateway: Some(gateway),
        iface: String::from(iface),
        metric,
        valid_deadline_ns: 0,
        protocol: RTPROT_BOOT,
        pref,
    }
}

/// `fib6_table_lookup` over many routes: the longest prefix, of it the lowest
/// metric, and of that the highest router preference.
fn many_ipv6_routes_are_found_as_in_a_list() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0020;
    const DEVS: [&str; 3] = ["fib6t1", "fib6t2", "fib6t3"];
    let mut n = Numbers(0x3666_6962);
    // 2001:db8::/32 and nine bits.
    let address = |n: &mut Numbers| (0x2001_0db8 << 96) | (n.address(9) >> 32);
    let mut list: Vec<Route> = Vec::new();
    for i in 0..500 {
        let len = 32 + n.below(10) as u8;
        let prefix = address(&mut n) & mask(len);
        let pref = [PREF_LOW, PREF_MEDIUM, PREF_HIGH][n.below(3) as usize];
        // Different metrics, so that no two routes are of the same rank but
        // for a pair of preferences.
        let metric = i / 2;
        let r = route(prefix, len, DEVS[n.below(3) as usize], metric, pref);
        list.retain(|old| old.prefix != r.prefix || old.prefix_len != len || old.iface != r.iface);
        list.push(r.clone());
        add_in(NS, r);
        if i % 5 == 0 {
            let gone = list.swap_remove(n.below(list.len() as u64) as usize);
            if !remove_in(NS, &gone.prefix, gone.prefix_len, &gone.iface) {
                remove_namespace(NS);
                return TestResult::Fail("a route that was added is not there");
            }
        }
    }
    let mut failed = held_in(NS) != list.len() || list_all_in(NS).len() != list.len();
    for _ in 0..500 {
        let dst = address(&mut n);
        let rank = |r: &Route| (core::cmp::Reverse(r.prefix_len), r.metric);
        let within = |r: &&Route| (u128::from_be_bytes(r.prefix) ^ dst) & mask(r.prefix_len) == 0;
        let best = list.iter().filter(within).map(rank).min();
        let equals: Vec<&Route> = list
            .iter()
            .filter(within)
            .filter(|r| Some(rank(r)) == best)
            .collect();
        let highest = equals.iter().map(|r| r.pref ^ 2).max();
        failed |= match lookup_in(NS, &dst.to_be_bytes(), None) {
            NextHop::Gateway { iface, .. } => !equals.iter().any(|r| {
                // Two of one metric share the packets, whatever they prefer.
                r.iface == iface && (equals.len() > 1 || Some(r.pref ^ 2) == highest)
            }),
            _ => best.is_some(),
        };
    }
    remove_namespace(NS);
    if failed {
        return TestResult::Fail("a lookup found another route than the list has");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", many_ipv6_routes_are_found_as_in_a_list);

/// `fib6_walk`: the routes within a prefix before those to it, so that the
/// default route is last, and those of one prefix by metric.
fn ipv6_routes_are_listed_as_in_linux() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0021;
    let run = || {
        for (prefix, len, iface, metric) in [
            (0, 0, "fib6t1", 1024),
            (0x2001_0db8_0001 << 80, 48, "fib6t2", 5),
            (0x2001_0db8 << 96, 32, "fib6t1", 9),
            (0x2001_0db8_0001 << 80, 48, "fib6t1", 1),
            (0xfe80 << 112, 64, "fib6t1", 256),
        ] {
            let mut r = route(prefix, len, iface, metric, PREF_MEDIUM);
            r.gateway = None;
            add_in(NS, r);
        }
        let listed: Vec<_> = list_all_in(NS)
            .iter()
            .map(|r| (r.prefix_len, r.metric))
            .collect();
        if listed != [(48, 1), (48, 5), (32, 9), (64, 256), (0, 1024)] {
            return Err("routes are not listed inner prefixes first, then by metric");
        }
        Ok(())
    };
    let r = run();
    remove_namespace(NS);
    result(r)
}
kernel_test_in!("net/route", ipv6_routes_are_listed_as_in_linux);

/// `fib6_add_rt2node`: what the flags of RTM_NEWROUTE do with routes of one
/// prefix and metric, and that one to the same next hop is EEXIST.
fn ipv6_route_flags_do_as_in_linux() -> TestResult {
    use crate::netlink_route::{NLM_F_APPEND as APPEND, NLM_F_REPLACE as REPLACE};
    use crate::netlink_route::{NLM_F_CREATE as CREATE, NLM_F_EXCL as EXCL};
    use narf_lib::errno::{EEXIST, ENOENT, EPERM};
    const NS: u64 = 0x5eed_0007_0000_0022;
    const PREFIX: u128 = 0x2001_0db8 << 96;
    let add = |iface: &str, metric: u32, flags: u16, any_iface: bool| {
        // One whose name begins with a capital goes through no gateway.
        let mut r = route(PREFIX, 32, iface, metric, PREF_MEDIUM);
        if iface.starts_with(|c: char| c.is_ascii_uppercase()) {
            r.gateway = None;
        }
        insert_in(NS, TABLE_MAIN, RTN_UNICAST, 1, r, flags, any_iface)
            .err()
            .map_or(0, i64::from)
    };
    /// Device, metric, flags, whether other devices' routes may go, the errno,
    /// and the devices of the routes that are there then.
    type Step = (&'static str, u32, u16, bool, i64, &'static [&'static str]);
    let steps: [Step; 11] = [
        ("a", 5, REPLACE, true, ENOENT, &[]),
        ("a", 5, 0, true, 0, &["a"]),
        ("b", 5, CREATE | EXCL, true, EEXIST, &["a"]),
        ("a", 5, CREATE, true, EEXIST, &["a"]),
        ("b", 5, CREATE | APPEND, true, 0, &["a", "b"]),
        ("C", 5, CREATE, true, 0, &["a", "b", "C"]),
        ("d", 1, CREATE | EXCL, true, 0, &["d", "a", "b", "C"]),
        ("e", 5, REPLACE, false, EPERM, &["d", "a", "b", "C"]),
        ("F", 5, REPLACE, true, 0, &["d", "a", "b", "F"]),
        ("e", 5, REPLACE, true, 0, &["d", "e", "F"]),
        ("G", 1, REPLACE | CREATE, true, 0, &["G", "e", "F"]),
    ];
    let mut failed = false;
    for (iface, metric, flags, any_iface, errno, left) in steps {
        failed |= add(iface, metric, flags, any_iface) != errno;
        let held = list_all_in(NS);
        failed |= !held
            .iter()
            .map(|r| r.iface.as_str())
            .eq(left.iter().copied());
    }
    remove_namespace(NS);
    if failed {
        return TestResult::Fail(
            "a flag of an IPv6 RTM_NEWROUTE does something else than in Linux",
        );
    }
    TestResult::Pass
}
kernel_test_in!("net/route", ipv6_route_flags_do_as_in_linux);

/// Routes of one prefix and metric through gateways share the packets by
/// their flow (`fib6_select_path`), are shown as one route, and go together
/// unless a delete names a gateway. One an advertisement gave has no part.
fn ipv6_siblings_share_the_flows() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0023;
    const DEVS: [&str; 3] = ["fib6m1", "fib6m2", "fib6m3"];
    const PREFIX: u128 = 0x2001_0db8 << 96;
    let dst = (PREFIX | 9).to_be_bytes();
    let of = |dev: &str| route(PREFIX, 32, dev, 7, PREF_MEDIUM);
    let way = |flow: &Flow6<'_>| match lookup_flow_in(NS, &dst, None, flow) {
        NextHop::Gateway { iface, .. } => DEVS.iter().position(|dev| *dev == iface),
        _ => None,
    };
    let run = || {
        for dev in DEVS {
            let flags = crate::netlink_route::NLM_F_CREATE;
            insert_in(NS, TABLE_MAIN, RTN_UNICAST, 1, of(dev), flags, true)
                .map_err(|_| "a sibling is refused")?;
        }
        if !learn_in(NS, of("fib6m4")) {
            return Err("an advertised route is refused");
        }
        let mut taken = [0u32; 3];
        for i in 0..600u32 {
            let mut flow = Flow6::default();
            flow.src[12..].copy_from_slice(&i.to_be_bytes());
            let Some(at) = way(&flow) else {
                return Err("a flow took no sibling");
            };
            if way(&flow) != Some(at) {
                return Err("the packets of one flow went different ways");
            }
            // An error about a packet of the flow, which is for its sender.
            let mut about = [0u8; 40];
            about[0] = 0x60;
            about[8..24].copy_from_slice(&dst);
            about[24..].copy_from_slice(&flow.src);
            let error = Flow6 {
                packet: Some(&about),
                ..Flow6::default()
            };
            if way(&error) != Some(at) {
                return Err("an error did not go the way of the flow it is about");
            }
            taken[at] += 1;
        }
        if taken.iter().any(|n| *n < 100) {
            return Err("the siblings do not share the flows evenly");
        }
        let groups = list_groups_in(NS);
        let sizes: Vec<usize> = groups.iter().map(|group| group.routes.len()).collect();
        if sizes != [3, 1] {
            return Err("siblings are not shown as one route");
        }
        let first = of(DEVS[0]);
        let mut which = RouteKey {
            table: TABLE_MAIN,
            prefix: first.prefix,
            prefix_len: 32,
            iface: Some(DEVS[0]),
            gateway: first.gateway,
            metric: 0,
            protocol: 0,
        };
        if !delete_in(NS, &which, true) || held_in(NS) != 3 {
            return Err("a delete that names a gateway took more than that hop");
        }
        which.gateway = None;
        if delete_in(NS, &which, true) {
            return Err("a delete took a route out of another device");
        }
        which.iface = Some(DEVS[1]);
        if !delete_in(NS, &which, true) || list_all_in(NS).iter().any(|r| r.iface != "fib6m4") {
            return Err("a delete left a sibling, or took an advertised route");
        }
        Ok(())
    };
    let r = run();
    remove_namespace(NS);
    result(r)
}
kernel_test_in!("net/route", ipv6_siblings_share_the_flows);

/// Packets sent from here take a sibling by the source their socket is bound
/// to, always the same one, and one of the device that is asked for.
fn ipv6_siblings_share_what_is_sent_from_here() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0024;
    const DEVS: [&str; 2] = ["fib6l1", "fib6l2"];
    const PREFIX: u128 = 0x2001_0db8 << 96;
    const UDP: u8 = 17;
    let dst = (PREFIX | 9).to_be_bytes();
    let way = |src: [u8; 16], dev: Option<&str>| {
        let flow = Flow6 {
            src,
            proto: UDP,
            ..Flow6::default()
        };
        match lookup_flow_in(NS, &dst, dev, &flow) {
            NextHop::Gateway { iface, .. } => DEVS.iter().position(|dev| *dev == iface),
            _ => None,
        }
    };
    let run = || {
        for dev in DEVS {
            let flags = crate::netlink_route::NLM_F_CREATE;
            let sibling = route(PREFIX, 32, dev, 7, PREF_MEDIUM);
            insert_in(NS, TABLE_MAIN, RTN_UNICAST, 1, sibling, flags, true)
                .map_err(|_| "a sibling is refused")?;
        }
        let mut taken = [0u32; 2];
        for i in 0..200u128 {
            let src = (PREFIX | (1 << 64) | i).to_be_bytes();
            let Some(at) = way(src, None) else {
                return Err("a packet sent from here took no sibling");
            };
            if way(src, None) != Some(at) {
                return Err("the packets of one socket went different ways");
            }
            taken[at] += 1;
            for (at, dev) in DEVS.into_iter().enumerate() {
                if way(src, Some(dev)) != Some(at) {
                    return Err("a lookup for a device gave the route of another");
                }
            }
        }
        if taken.iter().any(|n| *n < 50) {
            return Err("the siblings do not share what is sent from here");
        }
        if way([0; 16], None).is_none() || way([0; 16], None) != way([0; 16], None) {
            return Err("the packets of a socket bound to nothing went different ways");
        }
        Ok(())
    };
    let r = run();
    remove_namespace(NS);
    result(r)
}
kernel_test_in!("net/route", ipv6_siblings_share_what_is_sent_from_here);

/// Tables without a route go where there are many, but for those that a rule names
/// (`fib6_new_table`).
fn ipv6_tables_that_a_rule_names_stay() -> TestResult {
    use crate::fib_rules::FibRule;
    use crate::ipv6::route::{make_table_in, table_exists_in, with_rules};
    const NS: u64 = 0x5eed_0007_0000_0025;
    const NAMED: u32 = 1000;
    let rule = FibRule {
        table: NAMED,
        ..FibRule::default()
    };
    let added = with_rules(NS, |rules| {
        rules.insert(rule, None, false, &mut None, Default::default())
    });
    for id in NAMED..=NAMED + 256 {
        make_table_in(NS, id);
    }
    let there = [0, 1, 256].map(|n| table_exists_in(NS, NAMED + n));
    remove_namespace(NS);
    if added.is_err() || there != [true, false, true] {
        return TestResult::Fail("other tables stay than those that a rule names, and the new one");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", ipv6_tables_that_a_rule_names_stay);
