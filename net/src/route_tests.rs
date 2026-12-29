// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! The routing tables, compared with a plain list of the same routes.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::ipv4::Ipv4Addr;
use crate::prefix_trie::{Place, PrefixTrie, Walk};
use crate::route::{
    alias_list_in, carrier_changed, held_in, lookup_raw, only_through_gateway_in, remove_namespace,
    route_add, route_delete_in, route_delete_matching_in, route_list_in, route_lookup_marked_in,
    route_lookup_raw_in, snapshot_in, table_exists_in, table_insert, with_rules, FibAlias, FibRule,
    Flow4, Ipv4Net, Route, RouteMatch, Scope, SocketFlow, RTPROT_KERNEL, TABLE_DEFAULT,
    TABLE_LOCAL, TABLE_MAIN,
};

/// Made-up numbers, the same in every run (xorshift64*).
pub(crate) struct Numbers(pub(crate) u64);

impl Numbers {
    pub(crate) fn draw(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub(crate) fn below(&mut self, n: u64) -> u64 {
        (self.draw() >> 32) % n
    }

    /// An address of which the first `bits` bits differ, and the last one.
    pub(crate) fn address(&mut self, bits: u32) -> u128 {
        let high = u128::from(self.draw()) << 64;
        let low = u128::from(self.below(2));
        (high & (u128::MAX << (128 - bits))) | low
    }
}

pub(crate) fn mask(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

pub(crate) fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// The values of a trie as `walk_from` lists them, three at a time from the place
/// behind the ones before.
pub(crate) fn in_pieces<'a, T: Copy + 'a>(walk_from: impl Fn(Place) -> Walk<'a, T>) -> Vec<T> {
    let mut all = Vec::new();
    let mut place = Place::start_of(7);
    loop {
        let mut walk = walk_from(place);
        for _ in 0..3 {
            let Some(value) = walk.next() else {
                return all;
            };
            all.push(*value);
            place = walk.place(7);
        }
    }
}

/// The trie finds the same prefixes in the same order as a list that is read
/// whole, while entries come and go, and lists them by address.
fn prefix_trie_agrees_with_a_list() -> TestResult {
    let mut n = Numbers(0x6e61_7266);
    let mut trie: PrefixTrie<(u128, u8, u32)> = PrefixTrie::new();
    let mut list: Vec<(u128, u8, u32)> = Vec::new();
    for step in 0..1_200u32 {
        if n.below(5) < 3 || list.is_empty() {
            // Close together, so that many are within others.
            let len = if n.below(8) == 0 {
                128
            } else {
                n.below(13) as u8
            };
            let entry = (n.address(12) & mask(len), len, step);
            trie.insert(entry.0, len, entry, |held| held.len());
            list.push(entry);
        } else {
            let entry = list.swap_remove(n.below(list.len() as u64) as usize);
            let Some(at) = trie.find(entry.0, entry.1) else {
                return TestResult::Fail("a prefix that was added is not found");
            };
            let Some(index) = trie.items(at).iter().position(|e| *e == entry) else {
                return TestResult::Fail("a value is not with its prefix");
            };
            trie.remove(at, index);
        }
        if trie.len() != list.len() {
            return TestResult::Fail("the trie holds another number of values");
        }
        let addr = n.address(12);
        let mut expected: Vec<u8> = list
            .iter()
            .filter(|(key, len, _)| (key ^ addr) & mask(*len) == 0)
            .map(|(_, len, _)| *len)
            .collect();
        expected.sort_unstable_by(|a, b| b.cmp(a));
        expected.dedup();
        let mut found = Vec::new();
        let mut at = trie.longest(addr);
        while let Some(node) = at {
            found.push(trie.items(node)[0].1);
            at = trie.shorter(node);
        }
        if found != expected {
            return TestResult::Fail(
                "a lookup does not go from the longest prefix to the shortest",
            );
        }
        if step % 100 == 0 {
            list.sort_unstable_by_key(|(key, len, _)| (*key, core::cmp::Reverse(*len)));
            let order = trie.by_address().map(|(key, len, _)| (*key, *len));
            if !order.eq(list.iter().map(|(key, len, _)| (*key, *len))) {
                return TestResult::Fail("the values are not listed by address");
            }
            let pieces = in_pieces(|place| trie.by_address_from(place));
            if !trie.by_address().eq(pieces.iter()) {
                return TestResult::Fail("a listing in pieces is another one");
            }
        }
    }
    // The place behind each value.
    let mut places = Vec::new();
    let mut walk = trie.by_address_from(Place::start_of(0));
    while let Some(value) = walk.next() {
        places.push((*value, walk.place(0)));
    }
    trie.retain(|(_, _, step)| *step % 3 == 0);
    list.retain(|(_, _, step)| *step % 3 == 0);
    if trie.len() != list.len() || trie.by_address().count() != list.len() {
        return TestResult::Fail("retain left other values");
    }
    let order = |(key, len, _): &(u128, u8, u32)| (*key, core::cmp::Reverse(*len));
    for (value, place) in places {
        let gone = order(&value);
        if list.iter().any(|left| order(left) == gone) {
            continue;
        }
        let behind = list.iter().map(order).filter(|left| *left > gone).min();
        if trie.by_address_from(place).next().map(order) != behind {
            return TestResult::Fail("a listing does not go on behind a prefix that is gone");
        }
    }
    trie.retain(|_| false);
    if trie.len() != 0 || trie.longest(0).is_some() || trie.by_address().next().is_some() {
        return TestResult::Fail("an emptied trie holds something");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", prefix_trie_agrees_with_a_list);

/// Values that go leave the others in the trie, whichever of its nodes are free.
fn prefix_trie_keeps_what_retain_leaves() -> TestResult {
    let prefix = |n: u32| (u128::from(n) << 96, 32);
    let mut trie: PrefixTrie<u32> = PrefixTrie::new();
    for n in 1..=3 {
        let (key, len) = prefix(n);
        trie.insert(key, len, n, |held| held.len());
    }
    // The node of the first prefix is free now.
    let (key, len) = prefix(1);
    let Some(at) = trie.find(key, len) else {
        return TestResult::Fail("a prefix that was added is not found");
    };
    trie.remove(at, 0);
    trie.retain(|n| *n != 2);
    let found = trie.longest(prefix(3).0).map(|at| trie.items(at)[0]);
    if trie.len() != 1 || found != Some(3) || !trie.by_address().eq(&[3]) {
        return TestResult::Fail("retain lost a value that it was to keep");
    }
    trie.insert(key, len, 1, |held| held.len());
    if !trie.by_address().eq(&[1, 3]) {
        return TestResult::Fail("a value that is added after retain is not listed");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", prefix_trie_keeps_what_retain_leaves);

/// More values on one prefix than one piece of contiguous memory holds, put in
/// under a spinlock as RTM_NEWROUTE does it.
fn prefix_trie_holds_many_values_of_one_prefix() -> TestResult {
    const VALUES: u64 = 9_000;
    type Value = [u64; 64];
    let trie = IrqSafeSpinLock::new(PrefixTrie::<Value>::new());
    for n in 0..VALUES {
        let last = |held: &TcbChunks<Value>| held.partition_point(|value| value[0] < n);
        trie.lock().insert(0, 0, [n; 64], last);
    }
    let mut trie = trie.lock();
    if !trie.by_address().map(|value| value[63]).eq(0..VALUES) {
        return TestResult::Fail("the values of a prefix are not in their order");
    }
    trie.retain(|value| value[0] % 3 == 0);
    let left = trie.by_address().map(|value| value[0]);
    if !left.eq((0..VALUES).step_by(3)) || trie.len() as u64 != VALUES.div_ceil(3) {
        return TestResult::Fail("retain left other values of a prefix");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", prefix_trie_holds_many_values_of_one_prefix);

fn route(net_ns_id: u64, addr: [u8; 4], prefix_len: u8, table: u32, metric: u32) -> Route {
    Route {
        net_ns_id,
        dst: Ipv4Net {
            addr: Ipv4Addr(addr),
            prefix_len,
        },
        gateway: None,
        iface: String::from("fibtest0"),
        src_hint: Some(Ipv4Addr([192, 0, 2, table as u8])),
        metric,
        scope: Scope::Link,
        table,
        protocol: RTPROT_KERNEL,
    }
}

/// `fib_table_lookup` over many routes: the longest prefix, and of it the
/// lowest metric, whatever order they were added in.
fn many_routes_are_found_as_in_a_list() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0010;
    let mut n = Numbers(0x0066_6962);
    let mut run = || {
        let some_address =
            |n: &mut Numbers| (10 << 24) | ((n.below(1 << 12) as u32) << 12) | n.below(64) as u32;
        let mut list: Vec<Route> = Vec::new();
        for _ in 0..600 {
            let len = 8 + n.below(25) as u8;
            let bits = some_address(&mut n) & crate::ifaddr::prefix_to_mask(len);
            let r = route(NS, bits.to_be_bytes(), len, TABLE_MAIN, n.below(4) as u32);
            list.retain(|old| old.dst != r.dst || old.metric != r.metric);
            list.push(r.clone());
            route_add(r);
        }
        if held_in(NS) != list.len() {
            return Err("another number of routes than were added");
        }
        for i in 0..600 {
            if i % 3 == 0 {
                // A delete that names no metric takes the lowest one.
                let at = n.below(list.len() as u64) as usize;
                let dst = list[at].dst;
                let same = list.iter().filter(|r| r.dst == dst);
                let lowest = same.map(|r| r.metric).min();
                list.retain(|r| r.dst != dst || Some(r.metric) != lowest);
                route_delete_in(NS, dst, "fibtest0", TABLE_MAIN);
            }
            let ip = Ipv4Addr::from_u32(some_address(&mut n));
            let best = list
                .iter()
                .filter(|r| r.dst.contains(ip))
                .min_by_key(|r| (core::cmp::Reverse(r.dst.prefix_len), r.metric));
            let found = route_lookup_raw_in(NS, ip);
            if found.map(|r| (r.dst, r.metric)) != best.map(|r| (r.dst, r.metric)) {
                return Err("a lookup found another route than the list has");
            }
        }
        Ok(())
    };
    let r = run();
    remove_namespace(NS);
    result(r)
}
kernel_test_in!("net/route", many_routes_are_found_as_in_a_list);

/// `fib_default_rules_init`: local, then the tables of the matching rules by
/// priority, then main, then default. A table without a route to the
/// destination leaves it to the next, and one no rule names is not read.
fn the_rules_order_the_tables() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0011;
    const FIRST: u32 = 100;
    const SECOND: u32 = 101;
    let ip = Ipv4Addr([198, 51, 100, 9]);
    let table = |mark| route_lookup_marked_in(NS, ip, mark).map(|r| u32::from(r.src.0[3]));
    let run = || {
        for (priority, mark, table) in [(200, 7, SECOND), (100, 7, FIRST), (50, 8, TABLE_DEFAULT)] {
            let rule = FibRule {
                mark,
                mask: u32::MAX,
                table,
                ..FibRule::default()
            };
            with_rules(NS, |rules| {
                rules.insert(rule, Some(priority), true, &mut None, Default::default())
            })
            .map_err(|_| "a rule was refused")?;
        }
        route_add(route(NS, [198, 51, 100, 0], 24, SECOND, 0));
        if table(0).is_some() || route_lookup_raw_in(NS, ip).is_some() {
            return Err("a table that no rule names was read");
        }
        if table(7) != Some(SECOND) {
            return Err("a rule's table without a route hid that of the next rule");
        }
        route_add(route(NS, [198, 0, 0, 0], 8, FIRST, 0));
        route_add(route(NS, [0; 4], 0, TABLE_DEFAULT, 0));
        if table(7) != Some(FIRST) || table(0) != Some(TABLE_DEFAULT) {
            return Err("the first rule's table, or the default one, does not answer");
        }
        route_add(route(NS, [0; 4], 0, TABLE_MAIN, 0));
        if table(0) != Some(TABLE_MAIN) || table(8) != Some(TABLE_DEFAULT) {
            return Err("main does not come between the rules and default");
        }
        route_add(route(NS, [198, 51, 100, 9], 32, TABLE_LOCAL, 0));
        if table(0) != Some(TABLE_LOCAL) || table(7) != Some(TABLE_LOCAL) {
            return Err("the local table is not first");
        }
        route_delete_in(
            NS,
            route(NS, [198, 0, 0, 0], 8, FIRST, 0).dst,
            "fibtest0",
            FIRST,
        );
        if !table_exists_in(NS, FIRST) || table_exists_in(NS, 77) {
            return Err("a table does not last from its first route to its namespace's end");
        }
        Ok(())
    };
    let r = run();
    remove_namespace(NS);
    if table_exists_in(NS, FIRST) {
        return TestResult::Fail("a table outlived its namespace");
    }
    result(r)
}
kernel_test_in!("net/route", the_rules_order_the_tables);

/// `fib_table_dump`: tables by ID, addresses ascending, and of one address the
/// longest prefix first, by metric. `/proc/net/route` lists main only, and
/// marks a host route (RTF_HOST).
fn routes_are_listed_in_linux_order() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0012;
    let expected = [
        ([0, 0, 0, 0], 0, 5, TABLE_MAIN),
        ([10, 0, 0, 0], 16, 0, TABLE_MAIN),
        ([10, 0, 0, 0], 8, 1, TABLE_MAIN),
        ([10, 0, 0, 0], 8, 2, TABLE_MAIN),
        ([10, 0, 7, 0], 24, 0, TABLE_MAIN),
        ([10, 128, 0, 1], 32, 0, TABLE_MAIN),
        ([127, 0, 0, 0], 8, 0, TABLE_LOCAL),
    ];
    for at in [3, 6, 0, 5, 1, 4, 2] {
        let (addr, len, metric, table) = expected[at];
        route_add(route(NS, addr, len, table, metric));
    }
    let listed: Vec<_> = route_list_in(NS)
        .iter()
        .map(|r| (r.dst.addr.0, r.dst.prefix_len, r.metric, r.table))
        .collect();
    let rows: Vec<_> = snapshot_in(NS)
        .iter()
        .map(|r| (r.dst, r.metric, r.flags))
        .collect();
    remove_namespace(NS);
    if listed != expected {
        return TestResult::Fail("routes are not listed by table, address, length and metric");
    }
    let main = expected.iter().filter(|r| r.3 == TABLE_MAIN);
    if !rows
        .into_iter()
        .eq(main.map(|(addr, len, metric, _)| (*addr, *metric, if *len == 32 { 5 } else { 1 })))
    {
        return TestResult::Fail("/proc/net/route is not the main table in the same order");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", routes_are_listed_in_linux_order);

/// `fib_table_insert`: what NLM_F_EXCL, NLM_F_REPLACE, NLM_F_APPEND and none of
/// them do with routes of one prefix and metric, and that the same route twice
/// is EEXIST.
fn route_flags_do_as_in_linux() -> TestResult {
    use crate::netlink_route::{
        NLM_F_APPEND as APPEND, NLM_F_CREATE as CREATE, NLM_F_EXCL as EXCL,
        NLM_F_REPLACE as REPLACE,
    };
    use narf_lib::errno::{EEXIST, ENOENT};
    const NS: u64 = 0x5eed_0007_0000_0013;
    let add = |iface: &str, metric: u32, flags: u16| {
        let mut r = route(NS, [198, 51, 100, 0], 24, TABLE_MAIN, metric);
        r.iface = String::from(iface);
        table_insert(r.into(), flags, true)
            .err()
            .map_or(0, i64::from)
    };
    let steps: [(&str, u32, u16, i64, &[&str]); 12] = [
        ("a", 5, 0, ENOENT, &[]),
        ("a", 5, REPLACE, ENOENT, &[]),
        ("a", 5, REPLACE | CREATE, 0, &["a"]),
        ("b", 5, CREATE | EXCL, EEXIST, &["a"]),
        ("a", 5, CREATE, EEXIST, &["a"]),
        ("b", 5, 0, ENOENT, &["a"]),
        ("b", 5, CREATE | APPEND, 0, &["a", "b"]),
        ("c", 5, CREATE, 0, &["c", "a", "b"]),
        ("d", 5, REPLACE, 0, &["d", "a", "b"]),
        ("d", 5, REPLACE, 0, &["d", "a", "b"]),
        ("b", 5, REPLACE, EEXIST, &["d", "a", "b"]),
        ("b", 1, CREATE | EXCL, 0, &["b", "d", "a", "b"]),
    ];
    // A handle for one device does not replace a route out of another one.
    let mut failed = {
        let mut other = route(NS, [198, 51, 100, 0], 24, TABLE_MAIN, 5);
        other.iface = String::from("z");
        route_add(other);
        let mine = route(NS, [198, 51, 100, 0], 24, TABLE_MAIN, 5);
        let refused = table_insert(mine.into(), REPLACE, false);
        remove_namespace(NS);
        refused != Err(narf_lib::errno::EPERM as i32)
    };
    for (iface, metric, flags, errno, left) in steps {
        failed |= add(iface, metric, flags) != errno;
        let held = route_list_in(NS);
        failed |= !held
            .iter()
            .map(|r| r.iface.as_str())
            .eq(left.iter().copied());
    }
    remove_namespace(NS);
    if failed {
        return TestResult::Fail("a flag of RTM_NEWROUTE does something else than in Linux");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", route_flags_do_as_in_linux);

/// A route with a type of service is for packets of that one, and is looked at
/// first; a delete names it. SO_DONTROUTE takes only a route to the link.
fn type_of_service_and_scope_choose_a_route() -> TestResult {
    const NS: u64 = 0x5eed_0007_0000_0014;
    const TOS: u8 = 0x10;
    let ip = Ipv4Addr([198, 51, 100, 9]);
    let metric = |tos, onlink| {
        lookup_raw(&Flow4 {
            tos,
            onlink,
            ..Flow4::to(NS, ip)
        })
        .map(|a| a.route.metric)
    };
    let run = || {
        let mut via = route(NS, [198, 51, 100, 0], 24, TABLE_MAIN, 1);
        via.gateway = Some(Ipv4Addr([192, 0, 2, 1]));
        via.scope = Scope::Universe;
        let dst = via.dst;
        route_add(via);
        if !only_through_gateway_in(NS, ip, &SocketFlow::default()) || metric(0, true).is_some() {
            return Err("a route through a gateway served a sender that wants none");
        }
        route_add(route(NS, [198, 51, 0, 0], 16, TABLE_MAIN, 2));
        let special = FibAlias {
            tos: TOS,
            ..route(NS, [198, 51, 100, 0], 24, TABLE_MAIN, 9).into()
        };
        table_insert(special, crate::netlink_route::NLM_F_CREATE, true).map_err(|_| "tos route")?;
        if metric(0, false) != Some(1) || metric(TOS, false) != Some(9) {
            return Err("a route did not serve exactly its type of service");
        }
        // The precedence bits do not take part.
        if metric(TOS | 0xe3, false) != Some(9) || metric(0x08, false) != Some(1) {
            return Err("the type of service was not compared by its own bits");
        }
        if metric(0, true) != Some(2) || only_through_gateway_in(NS, ip, &SocketFlow::default()) {
            return Err("a shorter prefix on the link was not taken");
        }
        if alias_list_in(NS).iter().map(|a| a.tos).ne([0, TOS, 0]) {
            return Err("a route with a type of service is not listed first of its prefix");
        }
        let by_tos = RouteMatch {
            tos: TOS,
            ..RouteMatch::default()
        };
        let wide = RouteMatch {
            scope: Some(Scope::Link as u8),
            ..RouteMatch::default()
        };
        if route_delete_matching_in(NS, dst, TABLE_MAIN, wide)
            || !route_delete_matching_in(NS, dst, TABLE_MAIN, by_tos)
            || route_delete_matching_in(NS, dst, TABLE_MAIN, by_tos)
        {
            return Err("a delete took a route of another type of service or scope");
        }
        Ok(())
    };
    let r = run();
    remove_namespace(NS);
    result(r)
}
kernel_test_in!("net/route", type_of_service_and_scope_choose_a_route);

/// `fib_select_default`: of two default routes of one metric the first is taken
/// until its gateway has failed to answer, and again once that is forgotten.
/// While both have failed, each is taken in turn. A forwarded packet takes the
/// first (`ip_mkroute_input`).
fn a_silent_gateway_gives_way_to_another_default() -> TestResult {
    use crate::arp_cache;
    const NS: u64 = 0x5eed_0007_0000_0015;
    const DEV: &str = "fibgw0";
    let gateways = [[192, 0, 2, 1], [192, 0, 2, 2]];
    let gateway_for = |input| {
        lookup_raw(&Flow4 {
            input,
            ..Flow4::to(NS, Ipv4Addr([198, 51, 100, 9]))
        })
        .and_then(|a| a.route.gateway)
        .map(|gateway| gateway.0)
    };
    // The gateways of three packets, one after the other.
    let taken = || [(); 3].map(|()| gateway_for(false));
    let fail = |ip| {
        arp_cache::mark_incomplete(DEV, ip);
        loop {
            arp_cache::__force_retrans_due(DEV, ip);
            if arp_cache::poll_resolution(DEV, ip) != arp_cache::ResolutionStep::Retransmit {
                break;
            }
        }
    };
    let run = || {
        for gateway in gateways {
            let mut r = route(NS, [0; 4], 0, TABLE_MAIN, 7);
            r.iface = String::from(DEV);
            r.gateway = Some(Ipv4Addr(gateway));
            r.scope = Scope::Universe;
            let flags = crate::netlink_route::NLM_F_CREATE | crate::netlink_route::NLM_F_APPEND;
            table_insert(r.into(), flags, true).map_err(|_| "default route")?;
        }
        if taken() != [Some(gateways[0]); 3] {
            return Err("the first default route is not taken");
        }
        arp_cache::mark_incomplete(DEV, gateways[0]);
        if taken() != [Some(gateways[0]); 3] {
            return Err("packets left a gateway that is being asked for its address");
        }
        fail(gateways[0]);
        if taken() != [Some(gateways[1]); 3] {
            return Err("a gateway that does not answer was taken");
        }
        if gateway_for(true) != Some(gateways[0]) {
            return Err("a forwarded packet does not take the first default route");
        }
        fail(gateways[1]);
        let both = taken();
        if both[0] == both[1] || both[1] == both[2] {
            return Err("gateways that do not answer are not tried in turn");
        }
        arp_cache::insert(DEV, gateways[1], [2, 0, 0, 0, 0, 2]);
        if taken() != [Some(gateways[1]); 3] {
            return Err("the only gateway that answers was not taken");
        }
        arp_cache::remove(DEV, gateways[0]);
        if taken() != [Some(gateways[0]); 3] {
            return Err("the first default route did not come back");
        }
        Ok(())
    };
    let r = run();
    remove_namespace(NS);
    arp_cache::remove_interface(DEV);
    result(r)
}
kernel_test_in!("net/route", a_silent_gateway_gives_way_to_another_default);

/// `fib_sync_down_dev`, `fib_sync_up` with RTNH_F_LINKDOWN: a route out of a
/// device without carrier only goes unused where `ignore_routes_with_linkdown`
/// says so.
fn routes_follow_the_carrier_of_their_device() -> TestResult {
    use narf_lib::sysctl::ipv4::{forget_device_conf, set_device_ignore_linkdown};
    const NS: u64 = 0x5eed_0007_0000_0016;
    const DEV: &str = "fibtest0";
    let ip = Ipv4Addr([198, 51, 100, 9]);
    let metric = || route_lookup_raw_in(NS, ip).map(|r| r.metric);
    let run = || {
        route_add(route(NS, [198, 51, 100, 0], 24, TABLE_MAIN, 1));
        let mut other = route(NS, [198, 51, 0, 0], 16, TABLE_MAIN, 2);
        other.iface = String::from("fibtest1");
        route_add(other);
        carrier_changed(NS, DEV, false);
        if metric() != Some(1) || alias_list_in(NS).iter().filter(|a| a.linkdown).count() != 1 {
            return Err("a route out of a device without carrier is not kept as such");
        }
        set_device_ignore_linkdown(DEV, 1);
        if metric() != Some(2) {
            return Err("ignore_routes_with_linkdown was not obeyed");
        }
        carrier_changed(NS, DEV, true);
        if metric() != Some(1) || alias_list_in(NS).iter().any(|a| a.linkdown) {
            return Err("a route did not come back with its device");
        }
        Ok(())
    };
    let r = run();
    forget_device_conf(DEV);
    remove_namespace(NS);
    result(r)
}
kernel_test_in!("net/route", routes_follow_the_carrier_of_their_device);

/// `fib_netdev_event`: the routes out of a device go when it is set down
/// (`fib_disable_ip`), those of other devices stay, and those to the prefixes
/// of its addresses come back when it is up (`fib_add_ifaddr`).
fn the_routes_of_a_device_set_down_go() -> TestResult {
    use crate::iface;
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const DEV: &str = "fibdown0";
    let net = |third: u8| Ipv4Net {
        addr: Ipv4Addr([198, 18, third, 0]),
        prefix_len: 24,
    };
    // Prefix, metric and whether the device has no carrier.
    let held = || -> Vec<(Ipv4Net, u32, bool)> {
        alias_list_in(0)
            .iter()
            .filter(|a| a.route.iface == DEV)
            .map(|a| (a.route.dst, a.route.metric, a.linkdown))
            .collect()
    };
    iface::register(DEV, [2, 0, 0, 0, 0x66, 1], discard);
    let run = || {
        iface::set_link_state(DEV, true);
        for (third, host, prefix_route) in [(1, 1, true), (1, 2, true), (2, 1, false)] {
            iface::add_addr_with(DEV, [198, 18, third, host], 24, prefix_route);
        }
        let mut through = route(0, net(3).addr.0, 24, TABLE_MAIN, 9);
        through.iface = String::from(DEV);
        through.gateway = Some(Ipv4Addr([198, 18, 1, 9]));
        route_add(through);
        if held() != [(net(1), 0, false), (net(3), 9, false)] {
            return Err("the device does not have its two routes");
        }
        let others = held_in(0) - 2;
        iface::set_link_state(DEV, false);
        if !held().is_empty() || held_in(0) != others {
            return Err("not exactly the routes of the device went with it");
        }
        // The driver tells of its carrier for the first time.
        iface::set_link_metadata(DEV, false, None, None);
        iface::set_link_state(DEV, true);
        if held() != [(net(1), 0, true)] {
            return Err("the route to the prefix of an address did not come back");
        }
        iface::set_link_metadata(DEV, true, None, None);
        if held() != [(net(1), 0, false)] {
            return Err("a route did not follow the carrier of its device");
        }
        // An address of this host needs no device that is up.
        let mut own = route(0, net(4).addr.0, 24, TABLE_LOCAL, 0);
        own.iface = String::from(DEV);
        own.scope = Scope::Host;
        route_add(own);
        iface::set_link_state(DEV, false);
        if held() != [(net(4), 0, false)] {
            return Err("a local route did not stay when its device was set down");
        }
        Ok(())
    };
    let r = run();
    iface::unregister(DEV);
    result(r)
}
kernel_test_in!("net/route", the_routes_of_a_device_set_down_go);
