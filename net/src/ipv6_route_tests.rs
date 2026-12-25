// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! The IPv6 routes, compared with a plain list of the same routes.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::ipv6::route::{
    add_in, held_in, list_all_in, lookup_in, remove_in, remove_namespace, NextHop, Route,
    PREF_HIGH, PREF_LOW, PREF_MEDIUM, RTPROT_BOOT,
};
use crate::prefix_trie::PrefixTrie;
use crate::route_tests::{mask, result, Numbers};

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
            NextHop::Gateway { iface, .. } => !equals
                .iter()
                .any(|r| r.iface == iface && Some(r.pref ^ 2) == highest),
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
