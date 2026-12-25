// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! The routing tables, compared with a plain list of the same routes.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::ipv4::Ipv4Addr;
use crate::prefix_trie::PrefixTrie;
use crate::route::{
    fib_rule_add, held_in, remove_namespace, route_add, route_delete_in, route_list_in,
    route_lookup_marked_in, route_lookup_raw_in, snapshot_in, table_exists_in, FibRule, Ipv4Net,
    Route, Scope, RTPROT_KERNEL, TABLE_DEFAULT, TABLE_LOCAL, TABLE_MAIN,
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
        }
    }
    trie.retain(|(_, _, step)| *step % 3 == 0);
    list.retain(|(_, _, step)| *step % 3 == 0);
    if trie.len() != list.len() || trie.by_address().count() != list.len() {
        return TestResult::Fail("retain left other values");
    }
    trie.retain(|_| false);
    if trie.len() != 0 || trie.longest(0).is_some() || trie.by_address().next().is_some() {
        return TestResult::Fail("an emptied trie holds something");
    }
    TestResult::Pass
}
kernel_test_in!("net/route", prefix_trie_agrees_with_a_list);

fn route(net_ns_id: u64, addr: [u8; 4], prefix_len: u8, table: u8, metric: u32) -> Route {
    Route {
        net_ns_id,
        dst: Ipv4Net {
            addr: Ipv4Addr(addr),
            prefix_len,
        },
        gateway: None,
        iface: String::from("fibtest0"),
        src_hint: Some(Ipv4Addr([192, 0, 2, table])),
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
    const FIRST: u8 = 100;
    const SECOND: u8 = 101;
    let ip = Ipv4Addr([198, 51, 100, 9]);
    let table = |mark| route_lookup_marked_in(NS, ip, mark).map(|r| r.src.0[3]);
    let run = || {
        for (priority, mark, table) in [(200, 7, SECOND), (100, 7, FIRST), (50, 8, TABLE_DEFAULT)] {
            fib_rule_add(FibRule {
                net_ns_id: NS,
                priority,
                mark,
                mask: u32::MAX,
                table,
            });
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
