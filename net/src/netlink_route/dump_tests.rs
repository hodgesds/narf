// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_trie.c`,
// `net/ipv6/ip6_fib.c`, `net/core/fib_rules.c`, `net/core/rtnetlink.c`).

//! Listings that are read a datagram at a time while their tables change.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::multipath_tests::{with_devices, DEVS};
use super::tests::{find_rtattr, request_in};
use super::*;
use crate::netlink_dump::{messages, Dump};

const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;

fn next(dump: &mut Dump) -> Vec<Vec<u8>> {
    let datagram = dump.next_datagram(0, 0, false, &NoSocket);
    messages(&datagram.messages).map(<[u8]>::to_vec).collect()
}

/// The messages of a dump in namespace `net_ns_id`, and how many of them came before
/// `between` runs, which gets them: those of as many datagrams as have `least` messages.
fn read(
    net_ns_id: u64,
    msg_type: u16,
    body: &[u8],
    least: usize,
    between: impl FnOnce(&[Vec<u8>]) -> Result<(), &'static str>,
) -> Result<(Vec<Vec<u8>>, usize), &'static str> {
    let request = frame_message(msg_type, NLM_F_REQUEST | NLM_F_DUMP, 9, 0, body);
    let options = ReplyOptions::default();
    let mut dump = dump_of(net_ns_id, &request, options).ok_or("the request begins no dump")?;
    let mut told = next(&mut dump);
    while told.len() < least && !dump.ended() {
        told.append(&mut next(&mut dump));
    }
    let first = told.len();
    if dump.ended() {
        return Err("a long listing is one datagram");
    }
    between(&told)?;
    while !dump.ended() {
        told.append(&mut next(&mut dump));
    }
    let done = told.pop().ok_or("a listing without an end")?;
    if done.get(4..6) != Some(&NLMSG_DONE.to_ne_bytes()[..]) || done.get(16..20) != Some(&[0; 4]) {
        return Err("a listing does not end well");
    }
    Ok((told, first))
}

/// A dump of routes goes on behind the last one that it told, though that is gone.
/// Of the others each comes once: a new one behind the place too, and one in front
/// of it not.
fn route_dumps_go_on_where_they_were() -> TestResult {
    const NET: u64 = 0x6e73_6475;
    const COUNT: u8 = 200;
    with_devices(NET, |[oif, _]| {
        for family in [AF_INET, AF_INET6] {
            // The address of route `number`, which stands at `at` in it.
            let (whole, at, scope) = if family == AF_INET {
                (vec![10, 88, 0, 0], 2usize, 253)
            } else {
                let mut whole = vec![0x20, 1, 0x0d, 0xb8, 0x88, 0x88];
                whole.resize(16, 0);
                (whole, 7, 0)
            };
            let route = |number: u8, narrower: u8| {
                let len = (at as u8 + 1) * 8 + narrower;
                let mut dst = whole.clone();
                dst[at] = number;
                let mut body = vec![family, len, 0, 0, 254, 4, scope, 1, 0, 0, 0, 0];
                push_rtattr(&mut body, RTA_DST, &dst);
                push_rtattr(&mut body, RTA_OIF, &oif.to_ne_bytes());
                body
            };
            let numbers = |told: &[Vec<u8>]| -> Vec<u8> {
                told.iter()
                    .filter_map(|message| find_rtattr(message, 12, RTA_DST))
                    .filter(|dst| dst.starts_with(&whole[..at]))
                    .map(|dst| dst[at])
                    .collect()
            };
            for number in 0..COUNT {
                if request_in(NET, RTM_NEWROUTE, CREATE, &route(number, 0)) != 0 {
                    return Err("a route was not added");
                }
            }
            let mut last = 0;
            let asked = [family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let (told, _) = read(NET, RTM_GETROUTE, &asked, 1, |told| {
                last = *numbers(told).last().ok_or("no route is told")?;
                let answers = [
                    request_in(NET, RTM_DELROUTE, 0, &route(last, 0)),
                    request_in(NET, RTM_DELROUTE, 0, &route(last + 3, 0)),
                    request_in(NET, RTM_NEWROUTE, CREATE, &route(0, 1)),
                    request_in(NET, RTM_NEWROUTE, CREATE, &route(COUNT + 9, 0)),
                ];
                if answers != [0; 4] {
                    return Err("the routes were not changed");
                }
                Ok(())
            })?;
            let expected = (0..COUNT).filter(|number| *number != last + 3);
            if !numbers(&told).into_iter().eq(expected.chain([COUNT + 9])) {
                return Err("a route is told twice, or not at all");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", route_dumps_go_on_where_they_were);

/// Rules of one priority are told by their number among them, whatever comes in
/// front of that priority (`dump_rules`). When they are gone, the next priority
/// follows.
fn rule_dumps_go_on_where_they_were() -> TestResult {
    const NET: u64 = 0x6e73_6476;
    const COUNT: u32 = 150;
    let rule = |priority: u32, mark: u32| {
        let mut body = vec![AF_INET, 0, 0, 0, 100, 0, 0, 1, 0, 0, 0, 0];
        push_rtattr(&mut body, FRA_PRIORITY, &priority.to_ne_bytes());
        push_rtattr(&mut body, FRA_FWMARK, &mark.to_ne_bytes());
        body
    };
    let marks = |told: &[Vec<u8>]| -> Vec<u32> {
        told.iter()
            .filter_map(|message| find_rtattr(message, 12, FRA_FWMARK))
            .filter_map(|mark| Some(u32::from_ne_bytes(*mark.first_chunk::<4>()?)))
            .collect()
    };
    with_devices(NET, |_| {
        for mark in 1..=COUNT {
            if request_in(NET, RTM_NEWRULE, CREATE, &rule(1000, mark)) != 0 {
                return Err("a rule was not added");
            }
        }
        let mut last = 0;
        let asked = [AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let (told, _) = read(NET, RTM_GETRULE, &asked, 1, |told| {
            last = *marks(told).last().ok_or("no rule is told")?;
            let answers = [
                request_in(NET, RTM_NEWRULE, CREATE, &rule(5, 900)),
                request_in(NET, RTM_DELRULE, 0, &rule(1000, last + 3)),
                request_in(NET, RTM_NEWRULE, CREATE, &rule(1000, 901)),
            ];
            if answers != [0; 3] {
                return Err("the rules were not changed");
            }
            Ok(())
        })?;
        let expected = (1..=COUNT).filter(|mark| *mark != last + 3);
        if !marks(&told).into_iter().eq(expected.chain([901])) {
            return Err("a rule is told twice, or not at all");
        }
        if request_in(NET, RTM_NEWRULE, CREATE, &rule(2000, 902)) != 0 {
            return Err("a rule was not added");
        }
        let (told, _) = read(NET, RTM_GETRULE, &asked, 1, |_| {
            let there = (1..=COUNT).filter(|mark| *mark != last + 3);
            for mark in there.chain([901]) {
                if request_in(NET, RTM_DELRULE, 0, &rule(1000, mark)) != 0 {
                    return Err("a rule was not deleted");
                }
            }
            Ok(())
        })?;
        if marks(&told).last() != Some(&902) {
            return Err("the rule behind those that are gone is not told");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", rule_dumps_go_on_where_they_were);

/// A dump of links goes on behind the last device that it told, though that and
/// the one before it are gone, and the message behind the change has
/// `NLM_F_DUMP_INTR` (`nl_dump_check_consistent`).
fn link_dumps_tell_of_a_change() -> TestResult {
    const NET: u64 = 0x6e73_6477;
    const NLM_F_DUMP_INTR: u8 = 0x10;
    const COUNT: usize = 16;
    let names = |told: &[Vec<u8>]| -> Vec<String> {
        told.iter()
            .filter_map(|message| find_rtattr(message, 16, IFLA_IFNAME))
            .filter_map(|mut name| {
                name.pop();
                String::from_utf8(name).ok()
            })
            .filter(|name| name != "lo")
            .collect()
    };
    with_devices(NET, |_| {
        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let gone = ops.dellink.ok_or("dummies are not deleted")?;
        let mut all: Vec<String> = DEVS.map(String::from).to_vec();
        all.extend((10..10 + COUNT).map(|i| format!("dmpd{i}")));
        for name in &all[DEVS.len()..] {
            let req = link_ops::LinkReq {
                ifname: Some(name.as_str()),
                net_ns_id: NET,
                ..link_ops::LinkReq::default()
            };
            (ops.newlink)(&req, None).map_err(|_| "dummy newlink")?;
        }
        // `lo`, those of [`with_devices`], and two of these: a datagram has few of them.
        let least = 1 + DEVS.len() + 2;
        let (told, first) = read(NET, RTM_GETLINK, &[0; 16], least, |told| {
            let names = names(told);
            let made_here = names.iter().filter(|name| name.starts_with("dmpd"));
            let last: Vec<&String> = made_here.rev().take(2).collect();
            if last.len() != 2 {
                return Err("the messages so far do not have two devices of this test");
            }
            for name in last {
                gone(name).map_err(|_| "a device was not deleted")?;
            }
            Ok(())
        })?;
        if names(&told) != all {
            return Err("a device is told twice, or not at all");
        }
        let marked = |message: &Vec<u8>| message[6] & NLM_F_DUMP_INTR != 0;
        if told.iter().position(marked) != Some(first)
            || told.iter().filter(|m| marked(m)).count() != 1
        {
            return Err("the message behind a change is not marked alone");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", link_dumps_tell_of_a_change);
