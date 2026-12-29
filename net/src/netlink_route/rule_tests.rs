// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/core/fib_rules.c`).

//! Policy rules as `ip rule` asks for them: which table packets are led to.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::rule::{build_newrule, Shown};
use super::tests::{find_rtattr, request_in};
use super::*;
use crate::fib_rules::{ACT_BLACKHOLE, ACT_GOTO, ACT_NOP, ACT_PROHIBIT, ACT_UNREACHABLE};
use crate::ipv4::Ipv4Addr;
use crate::route::{fib_lookup, Flow4, Ipv4Net, Route, Scope, TABLE_MAIN};

const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
const FAR: [u8; 4] = [198, 51, 100, 7];

/// The body of a rule request for `table`, and its attributes.
fn body(family: u8, action: u8, flags: u32, table: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = alloc::vec![family, 0, 0, 0, 0, 0, 0, action];
    body.extend_from_slice(&flags.to_ne_bytes());
    push_rtattr(&mut body, FRA_TABLE, &table.to_ne_bytes());
    for (kind, value) in attrs {
        push_rtattr(&mut body, *kind, value);
    }
    body
}

fn default_route(net_ns_id: u64, table: u32) {
    crate::route::route_add(Route {
        net_ns_id,
        dst: Ipv4Net {
            addr: Ipv4Addr([0; 4]),
            prefix_len: 0,
        },
        gateway: None,
        iface: String::from("rule4test0"),
        src_hint: None,
        metric: 0,
        scope: Scope::Link,
        table,
        protocol: 4,
    });
}

/// Run `f` in namespace `net_ns_id`, which has a default route in main and in
/// table 100.
fn in_namespace(net_ns_id: u64, f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    crate::create_network_namespace(net_ns_id);
    default_route(net_ns_id, TABLE_MAIN);
    default_route(net_ns_id, 100);
    let result = f();
    crate::release_network_namespace(net_ns_id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn table_of(flow: &Flow4<'_>) -> Result<u32, Option<i32>> {
    fib_lookup(flow).map(|alias| alias.route.table)
}

/// Each selector of a rule leads exactly the packets it names to its table, and
/// `not` all others (`fib_rule_match`, `fib4_rule_match`).
fn a_rule_is_for_the_packets_it_names() -> TestResult {
    const NET: u64 = 0x6e73_7278;
    let any = || Flow4::to(NET, Ipv4Addr(FAR));
    let port = |first: u16, last: u16| {
        let ([a, b], [c, d]) = (first.to_ne_bytes(), last.to_ne_bytes());
        [a, b, c, d]
    };
    let users = {
        let mut range = 1000u32.to_ne_bytes().to_vec();
        range.extend_from_slice(&1999u32.to_ne_bytes());
        range
    };
    let mark = 7u32.to_ne_bytes();
    let (udp, dscp) = ([17u8], [46u8]);
    // The attribute, the packets it is for, and others.
    let cases: [(u16, &[u8], Flow4<'_>, Flow4<'_>); 9] = [
        (10, &mark, Flow4 { mark: 7, ..any() }, any()),
        (
            3,
            b"rulein0\0",
            Flow4 {
                iif: "rulein0",
                ..any()
            },
            any(),
        ),
        (
            3,
            b"lo\0",
            any(),
            Flow4 {
                iif: "rulein0",
                ..any()
            },
        ),
        (
            17,
            b"rule4test0\0",
            Flow4 {
                oif: Some("rule4test0"),
                ..any()
            },
            any(),
        ),
        (
            20,
            &users,
            Flow4 { uid: 1999, ..any() },
            Flow4 { uid: 2000, ..any() },
        ),
        (
            22,
            &udp,
            Flow4 { proto: 17, ..any() },
            Flow4 { proto: 6, ..any() },
        ),
        (
            23,
            &port(500, 600),
            Flow4 {
                sport: 600,
                ..any()
            },
            Flow4 {
                sport: 601,
                ..any()
            },
        ),
        (
            24,
            &port(53, 53),
            Flow4 { dport: 53, ..any() },
            Flow4 { dport: 54, ..any() },
        ),
        (
            25,
            &dscp,
            Flow4 { tos: 0xb9, ..any() },
            Flow4 { tos: 0x18, ..any() },
        ),
    ];
    in_namespace(NET, || {
        for (kind, value, inside, outside) in &cases {
            for invert in [false, true] {
                let flags = if invert {
                    crate::fib_rules::RULE_INVERT
                } else {
                    0
                };
                let rule = body(AF_INET, FR_ACT_TO_TBL, flags, 100, &[(*kind, *value)]);
                if request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0 {
                    return Err("a selector was refused");
                }
                let (to, other) = match invert {
                    false => (100, TABLE_MAIN),
                    true => (TABLE_MAIN, 100),
                };
                if table_of(outside) != Ok(other) || table_of(inside) != Ok(to) {
                    return Err("a rule took other packets than those it names");
                }
                if request_in(NET, RTM_DELRULE, 0, &rule) != 0
                    || crate::route::fib_rules_in(NET).len() != 3
                {
                    return Err("a rule is not deleted by what it was added with");
                }
            }
        }
        // `from` and `to` a prefix.
        for (at, kind) in [(1, 1u16), (2, 2)] {
            let mut rule = body(AF_INET, FR_ACT_TO_TBL, 0, 100, &[(kind, &[198, 51, 0, 0])]);
            rule[at] = 16;
            if request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0 {
                return Err("a rule by address was refused");
            }
            let near = Ipv4Addr([198, 51, 9, 9]);
            let far = Ipv4Addr([198, 52, 9, 9]);
            let of = |addr: Ipv4Addr| match kind {
                1 => Flow4::to(NET, addr),
                _ => Flow4 { src: addr, ..any() },
            };
            if table_of(&of(near)) != Ok(100) || table_of(&of(far)) != Ok(TABLE_MAIN) {
                return Err("a rule by address took other packets");
            }
            if request_in(NET, RTM_DELRULE, 0, &rule) != 0 {
                return Err("a rule by address was not deleted");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", a_rule_is_for_the_packets_it_names);

/// A rule for a device is for the one that programs in its namespace call so
/// (`attach_rules`), whatever the kernel calls it. One that gets another name or
/// moves away leaves the rule without a device (`detach_rules`), and the routes out
/// of one that moves stay behind and go (`fib_disable_ip`).
fn a_rule_names_a_device_as_programs_do() -> TestResult {
    use crate::iface::{dev_change_name, dev_change_net_namespace_as, dev_get_by_name};
    const NET: u64 = 0x6e73_7287;
    const OTHER: u64 = 0x6e73_7288;
    const NAME: &str = "rulename0";
    let make = |net_ns_id: u64| -> Result<String, &'static str> {
        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let req = link_ops::LinkReq {
            ifname: Some(NAME),
            net_ns_id,
            ..link_ops::LinkReq::default()
        };
        (ops.newlink)(&req, None).map_err(|_| "dummy newlink")?;
        let dev = dev_get_by_name(net_ns_id, NAME).ok_or("no dummy")?;
        Ok(dev.name)
    };
    let from = |dev: &str| {
        table_of(&Flow4 {
            iif: dev,
            ..Flow4::to(NET, Ipv4Addr(FAR))
        })
    };
    let detached = || {
        let shown = Shown {
            family: AF_INET,
            net_ns_id: NET,
            followed: true,
            uid_to_user: &|uid: u32| uid,
        };
        let rules = crate::route::fib_rules_in(NET);
        let rule = rules.iter().find(|rule| !rule.iif.is_empty());
        let told = rule.map(|rule| build_newrule(rule, &shown, 0, 0));
        // FIB_RULE_IIF_DETACHED.
        told.map(|message| message[NLMSG_HDRLEN + 8] & 8 != 0)
    };
    crate::create_network_namespace(OTHER);
    let result = in_namespace(NET, || {
        let far = make(OTHER)?;
        let own = make(NET)?;
        if own == far {
            return Err("two devices have one key");
        }
        let rule = body(AF_INET, FR_ACT_TO_TBL, 0, 100, &[(3, b"rulename0\0")]);
        if request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0 {
            return Err("a rule for a device was refused");
        }
        if from(&own) != Ok(100) || detached() != Some(false) {
            return Err("a rule is not for the device that has the name");
        }
        dev_change_name(NET, &own, "rulename1").map_err(|_| "no other name")?;
        if from(&own) != Ok(TABLE_MAIN) || detached() != Some(true) {
            return Err("a rule followed a device to another name");
        }
        dev_change_name(NET, &own, NAME).map_err(|_| "no name again")?;
        if from(&own) != Ok(100) || detached() != Some(false) {
            return Err("a rule did not find the device that got its name");
        }
        crate::route::route_add(Route {
            net_ns_id: NET,
            dst: Ipv4Net {
                addr: Ipv4Addr([192, 0, 2, 0]),
                prefix_len: 24,
            },
            gateway: None,
            iface: own.clone(),
            src_hint: None,
            metric: 0,
            scope: Scope::Link,
            table: 100,
            protocol: 4,
        });
        dev_change_net_namespace_as(&own, OTHER, Some("rulename2"), None).map_err(|_| "no move")?;
        if detached() != Some(true) {
            return Err("a rule kept a device that moved away");
        }
        let has_route = |net_ns_id: u64| {
            let routes = crate::route::route_list_in(net_ns_id);
            routes.iter().any(|route| route.iface == own)
        };
        if has_route(NET) || has_route(OTHER) {
            return Err("a route went with its device to another namespace");
        }
        Ok(())
    });
    crate::release_network_namespace(OTHER);
    result
}
kernel_test_in!("net/netlink_route", a_rule_names_a_device_as_programs_do);

/// The actions of a rule: an errno, the next rule, or one further on
/// (`fib_rules_lookup`). A goto without its target is passed by, and goes there
/// once it is added.
fn a_rule_does_what_it_says() -> TestResult {
    const NET: u64 = 0x6e73_7279;
    let any = Flow4::to(NET, Ipv4Addr(FAR));
    in_namespace(NET, || {
        let priority = |n: u32| n.to_ne_bytes();
        let add = |action: u8, at: u32, more: &[(u16, &[u8])]| {
            let at = priority(at);
            let mut attrs: Vec<(u16, &[u8])> = alloc::vec![(FRA_PRIORITY, &at[..])];
            attrs.extend_from_slice(more);
            let rule = body(AF_INET, action, 0, 0, &attrs);
            request_in(NET, RTM_NEWRULE, CREATE, &rule)
        };
        let remove = |at: u32| {
            let rule = body(AF_INET, 0, 0, 0, &[(FRA_PRIORITY, &priority(at))]);
            request_in(NET, RTM_DELRULE, 0, &rule)
        };
        for (action, errno) in [
            (ACT_BLACKHOLE, EINVAL),
            (ACT_UNREACHABLE, ENETUNREACH),
            (ACT_PROHIBIT, 13),
        ] {
            if add(action, 10, &[]) != 0 || table_of(&any) != Err(Some(errno)) {
                return Err("a rule that refuses packets has another errno");
            }
            if remove(10) != 0 || table_of(&any) != Ok(TABLE_MAIN) {
                return Err("a rule still refuses packets after it was deleted");
            }
        }
        // 20 goes to 40 and passes by the refusal at 30.
        if add(ACT_NOP, 5, &[]) != 0
            || add(ACT_PROHIBIT, 30, &[]) != 0
            || add(ACT_GOTO, 20, &[(4, &priority(40))]) != 0
        {
            return Err("nop or goto was refused");
        }
        if table_of(&any) != Err(Some(13)) {
            return Err("a goto without a target was not passed by");
        }
        if add(ACT_NOP, 40, &[]) != 0 || table_of(&any) != Ok(TABLE_MAIN) {
            return Err("a goto did not follow its target");
        }
        if remove(40) != 0 || table_of(&any) != Err(Some(13)) {
            return Err("a goto went on without its target");
        }
        if add(ACT_GOTO, 50, &[(4, &priority(50))]) != -EINVAL
            || add(ACT_GOTO, 50, &[]) != -EINVAL
            || add(ACT_NOP, 50, &[(4, &priority(60))]) != -EINVAL
        {
            return Err("a goto backwards, without or in place of a target was added");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", a_rule_does_what_it_says);

/// The rules of wg-quick(8), `not fwmark M table T` and `table main
/// suppress_prefixlength 0`: a destination with a route of its own in main keeps
/// it, and the others go by T, but for packets with the mark.
fn rules_lead_unmarked_packets_to_a_table() -> TestResult {
    const NET: u64 = 0x6e73_7277;
    const NEAR: [u8; 4] = [192, 0, 2, 7];
    const MARK: u32 = 100;
    in_namespace(NET, || {
        crate::route::route_add(Route {
            dst: Ipv4Net {
                addr: Ipv4Addr([192, 0, 2, 0]),
                prefix_len: 24,
            },
            table: TABLE_MAIN,
            ..crate::route::route_list_in(NET).remove(0)
        });
        let marked = MARK.to_ne_bytes();
        let not_marked = body(AF_INET, 1, 2, MARK, &[(FRA_FWMARK, &marked)]);
        let not_default = body(AF_INET, 1, 0, TABLE_MAIN, &[(14, &[0; 4])]);
        for body in [&not_marked, &not_default] {
            if request_in(NET, RTM_NEWRULE, CREATE, body) != 0 {
                return Err("a rule was refused");
            }
        }
        let table = |dst: [u8; 4], mark: u32| {
            table_of(&Flow4 {
                mark,
                ..Flow4::to(NET, Ipv4Addr(dst))
            })
        };
        let tables = [table(NEAR, 0), table(FAR, 0), table(FAR, MARK)];
        if tables != [Ok(TABLE_MAIN), Ok(MARK), Ok(TABLE_MAIN)] {
            return Err("the rules do not lead to their tables");
        }
        let shown = Shown {
            family: AF_INET,
            net_ns_id: NET,
            followed: true,
            uid_to_user: &|uid: u32| uid,
        };
        let told: Vec<_> = crate::route::fib_rules_in(NET)
            .iter()
            .map(|rule| build_newrule(rule, &shown, 0, 0))
            .map(|m| (m[NLMSG_HDRLEN + 8], find_rtattr(&m, 12, 14)))
            .collect();
        let none = Some(alloc::vec![0xff; 4]);
        if told.get(1..3) != Some(&[(0, Some(alloc::vec![0; 4])), (2, none)][..]) {
            return Err("the rules are not told as they are");
        }
        let gone = [
            request_in(NET, RTM_DELRULE, 0, &not_default),
            request_in(NET, RTM_DELRULE, 0, &not_default),
            request_in(NET, RTM_DELRULE, 0, &not_marked),
        ];
        if gone != [0, -ENOENT, 0] {
            return Err("the rules are not deleted by what they name");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", rules_lead_unmarked_packets_to_a_table);

/// `IP4_REPLY_MARK`, `IP6_REPLY_MARK`: with `fwmark_reflect` an error and an echo reply go by the
/// mark of the packet that they are about, here to a rule that refuses it; else by none.
fn answers_have_the_mark_of_the_question() -> TestResult {
    use crate::icmp_sock::{on_icmp_rx_meta, EchoRxMeta};
    use crate::ipv6_net_tests::{echo, global, icmp4_sent, packet, sent, with_net, PEER_MAC};
    use crate::ipv6_stack::{self, Icmp6ErrorKind};
    use narf_lib::sysctl::{ipv4_net, ipv6_net};
    const NET: u64 = 0x7636_00b4;
    const NAME: &str = "v6net-mark";
    const OWN: [u8; 4] = [10, 79, 0, 1];
    const PEER: [u8; 4] = [10, 79, 0, 2];
    with_net(NET, &[NAME], |net| {
        crate::iface::add_addr(NAME, OWN, 24);
        crate::arp_cache::insert(NAME, PEER, PEER_MAC);
        let mark = 7u32.to_ne_bytes();
        for family in [AF_INET, AF_INET6] {
            let prohibit = body(family, ACT_PROHIBIT, 0, 0, &[(FRA_FWMARK, &mark)]);
            if request_in(net, RTM_NEWRULE, CREATE, &prohibit) != 0 {
                return Err("a rule was refused");
            }
        }
        let error4 = |mark| {
            let mut tell = crate::ip_forward::Tell::to_sender(net, PEER);
            tell.mark = mark;
            let mut about = alloc::vec![0; 28];
            crate::pkt::write_ipv4_header(&mut about, 28, 17, PEER, OWN);
            let body = crate::pkt_icmp_extra::build_time_exceeded(0, &about);
            crate::ip_forward::send_icmp_error(&tell, body);
            icmp4_sent()
        };
        let echo4 = |mark| {
            let mut request = [8, 0, 0, 0, 0, 1, 0, 1];
            let sum = crate::pkt::ip_checksum(&request);
            request[2..4].copy_from_slice(&sum.to_be_bytes());
            let meta = EchoRxMeta {
                dst: OWN,
                mark,
                ..EchoRxMeta::default()
            };
            on_icmp_rx_meta(net, PEER, OWN, &request, meta);
            icmp4_sent()
        };
        let (own6, peer6) = (global(0, 1), global(0, 2));
        let error6 = |mark| {
            let about = packet(peer6, own6, 17, &[0; 8]);
            let kind = Icmp6ErrorKind::DestinationUnreachable(4);
            let _ = ipv6_stack::send_marked_error(net, NAME, own6, kind, &about, mark);
            sent().len()
        };
        let marked = |mark| [error4(mark), echo4(mark), error6(mark)];
        if (marked(0), marked(7)) != ([1; 3], [1; 3]) {
            return Err("an answer goes by a mark although fwmark_reflect is off");
        }
        ipv4_net::set(net, ipv4_net::NetKey::FwmarkReflect, 1);
        ipv6_net::set(net, ipv6_net::NetKey::FwmarkReflect, 1);
        if (marked(0), marked(7)) != ([1; 3], [0; 3]) {
            return Err("an answer does not go by the mark of what it is about");
        }
        let _ = ipv6_stack::rx_frame_csum(net, NAME, &echo(peer6, own6), false);
        if sent().len() != 1 {
            return Err("an echo request without a mark is not answered");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", answers_have_the_mark_of_the_question);

/// `ip_send_unicast_reply`, `tcp_v6_send_response`: the same for the reset that a segment gets
/// from a closed port, and from a listener that knows no connection of it.
fn resets_have_the_mark_of_the_segment() -> TestResult {
    use crate::ipv6_net_tests::{global, sent, sent4, with_net, PEER_MAC};
    use crate::pkt_tcp::{TcpHeader, FLAG_ACK, FLAG_SYN};
    use crate::tcp::core as tcp;
    use crate::tcp::ip_fields::Arrived;
    use narf_lib::sysctl::{ipv4_net, ipv6_net};
    const NET: u64 = 0x7636_01f5;
    const NAME: &str = "v6net-rstmark";
    const OWN: [u8; 4] = [10, 79, 1, 1];
    const PEER: [u8; 4] = [10, 79, 1, 2];
    const CLOSED: u16 = 80;
    const LISTENS: u16 = 81;
    with_net(NET, &[NAME], |net| {
        crate::iface::add_addr(NAME, OWN, 24);
        crate::arp_cache::insert(NAME, PEER, PEER_MAC);
        let mark = 7u32.to_ne_bytes();
        for family in [AF_INET, AF_INET6] {
            let prohibit = body(family, ACT_PROHIBIT, 0, 0, &[(FRA_FWMARK, &mark)]);
            if request_in(net, RTM_NEWRULE, CREATE, &prohibit) != 0 {
                return Err("a rule was refused");
            }
        }
        let (own6, peer6) = (global(0, 1), global(0, 2));
        if tcp::listen_in(net, OWN, LISTENS, 1).is_err()
            || tcp::listen6_in(net, own6, LISTENS, 1).is_err()
        {
            return Err("nobody listens");
        }
        let segment = |port: u16, flags: u8| {
            let header = TcpHeader {
                src_port: 40_000,
                dst_port: port,
                sequence: 1,
                acknowledgement: 1,
                header_len: 20,
                flags,
                window: 1000,
                checksum: 0,
                urgent_ptr: 0,
                options: Vec::new(),
            };
            header.encode()
        };
        // How many resets each segment gets, over IPv4 and IPv6.
        let resets = |mark| {
            let rx = Arrived {
                mark,
                ..Arrived::on(0)
            };
            [(CLOSED, FLAG_SYN), (LISTENS, FLAG_ACK)].map(|(port, flags)| {
                let segment = segment(port, flags);
                tcp::handle_segment_from(net, PEER, OWN, &segment, rx);
                let over4 = sent4(crate::pkt::IP_PROTO_TCP);
                tcp::handle_segment6_from(net, peer6, own6, &segment, rx);
                (over4, sent().len())
            })
        };
        if (resets(0), resets(7)) != ([(1, 1); 2], [(1, 1); 2]) {
            return Err("a reset goes by a mark although fwmark_reflect is off");
        }
        ipv4_net::set(net, ipv4_net::NetKey::FwmarkReflect, 1);
        if resets(7) != [(0, 1); 2] {
            return Err("fwmark_reflect of IPv4 is not for its resets alone");
        }
        ipv6_net::set(net, ipv6_net::NetKey::FwmarkReflect, 1);
        if (resets(0), resets(7)) != ([(1, 1); 2], [(0, 0); 2]) {
            return Err("a reset does not go by the mark of the segment");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", resets_have_the_mark_of_the_segment);

/// A connection is refused with the errno of the rule for its user or its port
/// (`tcp_v4_connect`), and datagrams likewise.
fn a_rule_refuses_the_sockets_it_names() -> TestResult {
    use crate::route::{RouteBy, SocketFlow};
    use crate::tcp::core::{connect_start_in, ConnectOptions};
    const NET: u64 = 0x6e73_727a;
    let connect = |uid: u32, port: u16| {
        let options = ConnectOptions {
            route_by: RouteBy {
                uid,
                ..Default::default()
            },
            ..Default::default()
        };
        connect_start_in(NET, FAR, port, options).err()
    };
    in_namespace(NET, || {
        let mut users = 1000u32.to_ne_bytes().to_vec();
        users.extend_from_slice(&1000u32.to_ne_bytes());
        let port = [443u16.to_ne_bytes(), 443u16.to_ne_bytes()].concat();
        for rule in [
            body(AF_INET, ACT_PROHIBIT, 0, 0, &[(20, &users)]),
            body(AF_INET, ACT_BLACKHOLE, 0, 0, &[(22, &[6]), (24, &port)]),
        ] {
            if request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0 {
                return Err("a rule was refused");
            }
        }
        // The routes here lead out of a device that is not there.
        let answers = [connect(0, 443), connect(1000, 80), connect(0, 80)];
        if answers != [Some(EINVAL), Some(13), Some(ENETUNREACH)] {
            return Err("a connection does not go by the rule for its user or port");
        }
        let sent = SocketFlow {
            by: RouteBy {
                uid: 1000,
                ..Default::default()
            },
            proto: 17,
            ..Default::default()
        };
        if crate::iface::output_route_in(NET, FAR, 0, &sent).err() != Some(13) {
            return Err("a datagram does not go by the rule for its user");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", a_rule_refuses_the_sockets_it_names);

/// A packet that comes in is looked up by its device, its source, protocol and
/// ports, and the way back to its source by the same turned around
/// (`ip_route_input_slow`, `fib_validate_source`). A fragment has no ports.
fn a_received_packet_is_looked_up_by_its_header() -> TestResult {
    let mut packet = [0u8; 28];
    packet[0] = 0x45;
    packet[1] = 0x10;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&FAR);
    packet[20..24].copy_from_slice(&[0, 53, 0x10, 0]);
    let flow = Flow4::received(7, "rulein0", &packet, 9);
    let seen = |f: &Flow4<'_>| (f.src.0, f.dst.0, f.sport, f.dport, f.proto, f.tos, f.mark);
    if seen(&flow) != ([192, 0, 2, 1], FAR, 53, 4096, 17, 0x10, 9) || flow.iif != "rulein0" {
        return TestResult::Fail("a packet is looked up by something else than its header");
    }
    let back = flow.reversed(None);
    if seen(&back) != (FAR, [192, 0, 2, 1], 4096, 53, 17, 0x10, 9) || back.iif != "lo" {
        return TestResult::Fail("the way back is not the way there turned around");
    }
    packet[6] = 0x20;
    let flow = Flow4::received(7, "rulein0", &packet, 9);
    if (flow.sport, flow.dport, flow.proto) != (0, 0, 17) {
        return TestResult::Fail("a fragment has ports");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/netlink_route",
    a_received_packet_is_looked_up_by_its_header
);

/// Run `f` in namespace `net_ns_id`, which has an IPv6 default route in main out
/// of "rule6main0", and in table 100 out of "rule6test0".
fn in_namespace6(net_ns_id: u64, f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    crate::create_network_namespace(net_ns_id);
    let added = [(TABLE_MAIN, "rule6main0"), (100, "rule6test0")]
        .into_iter()
        .all(|(table, dev)| {
            let route = crate::ipv6::route::Route {
                prefix: [0; 16],
                prefix_len: 0,
                gateway: None,
                iface: String::from(dev),
                metric: 1024,
                valid_deadline_ns: 0,
                protocol: 4,
                pref: crate::ipv6::route::PREF_MEDIUM,
            };
            crate::ipv6::route::insert_in(net_ns_id, table, RTN_UNICAST, 1, route, CREATE, true)
                .is_ok()
        });
    let result = if added {
        f()
    } else {
        Err("a route of another table was refused")
    };
    crate::release_network_namespace(net_ns_id);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// The rules for IPv6 lead packets to a table by their addresses, mark, user,
/// device, protocol, ports, traffic class and flow label, and refuse them with
/// an errno (`fib6_rule_match`, `__fib6_rule_action`).
fn a_rule_is_for_the_ipv6_packets_it_names() -> TestResult {
    use crate::ipv6::route::{find_in, Flow6, NextHop};
    use crate::route::RouteBy;
    const NET: u64 = 0x6e73_7280;
    const DST: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let any = Flow6::default();
    let by = |by: RouteBy| Flow6 { by, ..any };
    let device = |flow: &Flow6<'_>| match find_in(NET, &DST, None, flow) {
        Ok(NextHop::Direct(dev)) => Ok(dev),
        Ok(_) => Err(0),
        Err(why) => Err(why.unwrap_or(0)),
    };
    let leads = |flow: &Flow6<'_>, dev: &str| device(flow).is_ok_and(|found| found == dev);
    let mark = 7u32.to_ne_bytes();
    let users = [1000u32.to_ne_bytes(), 1000u32.to_ne_bytes()].concat();
    let port = [53u16.to_ne_bytes(), 53u16.to_ne_bytes()].concat();
    let label = 0x0001_2345u32.to_be_bytes();
    let whole = 0x000f_ffffu32.to_be_bytes();
    let source = [0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    // The attributes, the length of a source, and the packets the rule is for.
    type Case<'a> = (&'a [(u16, &'a [u8])], u8, Flow6<'a>);
    let cases: [Case<'_>; 8] = [
        (
            &[(FRA_FWMARK, &mark)],
            0,
            by(RouteBy {
                mark: 7,
                ..RouteBy::default()
            }),
        ),
        (
            &[(20, &users)],
            0,
            by(RouteBy {
                uid: 1000,
                ..RouteBy::default()
            }),
        ),
        (
            &[(25, &[46])],
            0,
            by(RouteBy {
                tos: 0xb8,
                ..RouteBy::default()
            }),
        ),
        (
            &[(3, b"rulein0\0")],
            0,
            Flow6 {
                iif: "rulein0",
                ..any
            },
        ),
        (&[(22, &[17])], 0, Flow6 { proto: 17, ..any }),
        (&[(24, &port)], 0, Flow6 { dport: 53, ..any }),
        (
            &[(26, &label), (27, &whole)],
            0,
            Flow6 {
                label: 0x0001_2345,
                ..any
            },
        ),
        (&[(2, &source)], 64, Flow6 { src: source, ..any }),
    ];
    in_namespace6(NET, || {
        for (attrs, src_len, inside) in &cases {
            let mut rule = body(AF_INET6, FR_ACT_TO_TBL, 0, 100, attrs);
            rule[2] = *src_len;
            if request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0 {
                return Err("a selector was refused");
            }
            if !leads(inside, "rule6test0") || !leads(&any, "rule6main0") {
                return Err("a rule took other packets than those it names");
            }
            let shown = Shown {
                family: AF_INET6,
                net_ns_id: NET,
                followed: false,
                uid_to_user: &|uid: u32| uid,
            };
            let held = crate::ipv6::route::fib_rules_in(NET);
            let told = held.get(1).map(|rule| build_newrule(rule, &shown, 0, 0));
            let told = told.ok_or("a rule is not listed")?;
            if attrs
                .iter()
                .any(|(kind, value)| find_rtattr(&told, 12, *kind).as_deref() != Some(*value))
            {
                return Err("a rule is not told as it is");
            }
            if request_in(NET, RTM_DELRULE, 0, &rule) != 0
                || crate::ipv6::route::fib_rules_in(NET).len() != 2
            {
                return Err("a rule is not deleted by what it was added with");
            }
        }
        let prohibit = body(AF_INET6, ACT_PROHIBIT, 0, 0, &[(FRA_FWMARK, &mark)]);
        if request_in(NET, RTM_NEWRULE, CREATE, &prohibit) != 0
            || device(&cases[0].2) != Err(13)
            || !leads(&any, "rule6main0")
        {
            return Err("a rule does not refuse the packets it names");
        }
        // A default route of the first table is left out, so main is next.
        let not_default = body(AF_INET6, FR_ACT_TO_TBL, 0, 100, &[(14, &[0; 4])]);
        if request_in(NET, RTM_NEWRULE, CREATE, &not_default) != 0 || !leads(&any, "rule6main0") {
            return Err("a route that is too wide was taken");
        }
        let refused = [
            body(AF_INET6, FR_ACT_TO_TBL, 0, 0, &[]),
            body(AF_INET6, FR_ACT_TO_TBL, 0, 100, &[(26, &label)]),
            body(
                AF_INET6,
                FR_ACT_TO_TBL,
                0,
                100,
                &[(26, &label), (27, &[0; 4])],
            ),
            body(
                AF_INET,
                FR_ACT_TO_TBL,
                0,
                100,
                &[(26, &label), (27, &whole)],
            ),
        ];
        if refused
            .iter()
            .any(|rule| request_in(NET, RTM_NEWRULE, CREATE, rule) != -EINVAL)
        {
            return Err("a rule without a table, or with half a flow label, was added");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", a_rule_is_for_the_ipv6_packets_it_names);

/// A rule for some sources with FIB_RULE_FIND_SADDR leaves its table to a packet
/// without one only if the address it would then take is one of them
/// (`fib6_rule_saddr`).
fn a_rule_finds_the_source_of_ipv6_packets() -> TestResult {
    use crate::ipv6::addrs::{configure_in, Ifa6Config, IFA_F_NODAD, IFA_F_NOPREFIXROUTE};
    use crate::ipv6::route::{lookup_in, NextHop};
    const NET: u64 = 0x6e73_7281;
    const DST: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let own = |subnet: u8| {
        let mut addr = DST;
        addr[5] = subnet;
        addr
    };
    in_namespace6(NET, || {
        let config = Ifa6Config {
            flags: IFA_F_NODAD | IFA_F_NOPREFIXROUTE,
            ..Ifa6Config::default()
        };
        let _ = configure_in(NET, "rule6test0", own(1), 64, config);
        for (subnet, dev) in [(2, "rule6main0"), (1, "rule6test0")] {
            let mut rule = body(
                AF_INET6,
                FR_ACT_TO_TBL,
                crate::fib_rules::RULE_FIND_SADDR,
                100,
                &[(2, &own(subnet))],
            );
            rule[2] = 64;
            if request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0 {
                return Err("a rule by source was refused");
            }
            if lookup_in(NET, &DST, None) != NextHop::Direct(String::from(dev)) {
                return Err("a table was read for a source its rule does not name");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", a_rule_finds_the_source_of_ipv6_packets);

/// IPv6 connections and datagrams are refused with the errno of the rule for
/// their user, port or traffic class (`tcp_v6_connect`, `udpv6_sendmsg`).
fn a_rule_refuses_the_ipv6_sockets_it_names() -> TestResult {
    use crate::ipv6_stack::{send_udp, Udp6SendError, Udp6TxOpts};
    use crate::route::RouteBy;
    use crate::tcp::core::{connect6_start_in, ConnectOptions};
    const NET: u64 = 0x6e73_7282;
    const DST: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let connect_as = |route_by: RouteBy, port: u16| {
        let options = ConnectOptions {
            route_by,
            ..ConnectOptions::default()
        };
        connect6_start_in(NET, DST, port, options).err()
    };
    let connect = |uid: u32, port: u16| {
        let by = RouteBy {
            uid,
            ..RouteBy::default()
        };
        connect_as(by, port)
    };
    let send = |uid: u32| {
        let tx = Udp6TxOpts {
            uid,
            ..Udp6TxOpts::default()
        };
        send_udp(NET, None, 1, DST, 2, b"x", 0, 64, 0, None, 0, false, tx).err()
    };
    in_namespace6(NET, || {
        let users = [1000u32.to_ne_bytes(), 1000u32.to_ne_bytes()].concat();
        let port = [443u16.to_ne_bytes(), 443u16.to_ne_bytes()].concat();
        let mut of_class = body(AF_INET6, ACT_PROHIBIT, 0, 0, &[]);
        of_class[3] = 0x10;
        for rule in [
            body(AF_INET6, ACT_PROHIBIT, 0, 0, &[(20, &users)]),
            body(AF_INET6, ACT_BLACKHOLE, 0, 0, &[(22, &[6]), (24, &port)]),
            of_class,
        ] {
            if request_in(NET, RTM_NEWRULE, CREATE, &rule) != 0 {
                return Err("a rule was refused");
            }
        }
        // The routes here lead out of a device that is not there.
        let answers = [connect(0, 443), connect(1000, 80), connect(0, 80)];
        if answers != [Some(EINVAL), Some(13), Some(ENETUNREACH)] {
            return Err("a connection does not go by the rule for its user or port");
        }
        let class = RouteBy {
            tos: 0x10,
            ..RouteBy::default()
        };
        if connect_as(class, 80) != Some(13) {
            return Err("a connection does not go by the rule for its traffic class");
        }
        let refused = [send(1000), send(0)];
        if refused
            != [
                Some(Udp6SendError::Refused(13)),
                Some(Udp6SendError::NetworkUnreachable),
            ]
        {
            return Err("a datagram does not go by the rule for its user");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/netlink_route",
    a_rule_refuses_the_ipv6_sockets_it_names
);

/// An IPv6 packet that comes in is looked up by its device, its addresses, flow
/// label and traffic class, and by the protocol and ports behind its extension
/// headers. A fragment has no ports.
fn a_received_ipv6_packet_is_looked_up_by_its_headers() -> TestResult {
    use crate::ipv6::route::Flow6;
    let mut packet = [0u8; 40 + 8 + 40 + 8];
    packet[..4].copy_from_slice(&[0x6b, 0x81, 0x23, 0x45]);
    packet[8] = 0x20;
    packet[24] = 0x30;
    // Eight bytes of destination options, then UDP.
    packet[6] = 60;
    packet[40] = 17;
    packet[48..52].copy_from_slice(&[0, 53, 0x10, 0]);
    let flow = Flow6::received("rulein0", &packet);
    let seen = |f: &Flow6<'_>| (f.src[0], f.label, f.by.tos, f.proto, f.sport, f.dport);
    if seen(&flow) != (0x20, 0x0001_2345, 0xb8, 17, 53, 4096) || flow.iif != "rulein0" {
        return TestResult::Fail("a packet is looked up by something else than its headers");
    }
    packet[6] = 44;
    if seen(&Flow6::received("rulein0", &packet)) != (0x20, 0x0001_2345, 0xb8, 17, 0, 0) {
        return TestResult::Fail("a fragment has ports");
    }
    packet[6] = 58;
    let flow = Flow6::received("rulein0", &packet);
    if (flow.src[0], flow.proto, flow.packet) != (0x20, 58, Some(&packet[..])) {
        return TestResult::Fail("an error is not looked up as what it is");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/netlink_route",
    a_received_ipv6_packet_is_looked_up_by_its_headers
);

/// The body of a route request of type `kind` for `table`, and its attributes.
pub(super) fn route_body(
    family: u8,
    len: u8,
    table: u32,
    kind: u8,
    dst: &[u8],
    attrs: &[(u16, &[u8])],
) -> Vec<u8> {
    let mut body = alloc::vec![family, len, 0, 0, 0, 4, 0, kind, 0, 0, 0, 0];
    push_rtattr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    if len != 0 {
        push_rtattr(&mut body, RTA_DST, dst);
    }
    for (attr, value) in attrs {
        push_rtattr(&mut body, *attr, value);
    }
    body
}

/// Routes of the types that refuse packets (`fib_props`, `fib6_prop`): the errno,
/// and for throw the next rule. They have no device to IPv4 and lo to IPv6.
fn a_route_refuses_its_packets_by_type() -> TestResult {
    use crate::ipv6::route::{find_in, Flow6, NextHop};
    const NET: u64 = 0x6e73_7283;
    const NEAR: [u8; 4] = [198, 51, 100, 0];
    const DST6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let find4 = || fib_lookup(&Flow4::to(NET, Ipv4Addr(FAR))).map(|a| a.route.table);
    let find6 = || match find_in(NET, &DST6, None, &Flow6::default()) {
        Ok(NextHop::Direct(dev)) => Ok(dev),
        Ok(_) => Err(None),
        Err(why) => Err(why),
    };
    let types = [
        (RTN_BLACKHOLE, EINVAL),
        (RTN_UNREACHABLE, 113),
        (RTN_PROHIBIT, 13),
    ];
    let v4 = in_namespace(NET, || {
        for (kind, errno) in types {
            let route = |kind| route_body(AF_INET, 24, TABLE_MAIN, kind, &NEAR, &[]);
            if request_in(NET, RTM_NEWROUTE, CREATE, &route(kind)) != 0 {
                return Err("an IPv4 route that refuses packets was refused");
            }
            if find4() != Err(Some(errno)) {
                return Err("an IPv4 route refuses packets with another errno");
            }
            let shown = crate::route::snapshot_in(NET);
            if !shown.iter().any(|r| r.dst == NEAR && r.iface == "*") {
                return Err("an IPv4 route that refuses packets has a device");
            }
            if request_in(NET, RTM_DELROUTE, 0, &route(RTN_UNICAST)) != -ESRCH
                || request_in(NET, RTM_DELROUTE, 0, &route(kind)) != 0
                || find4() != Ok(TABLE_MAIN)
            {
                return Err("an IPv4 route is not deleted by its type");
            }
        }
        let gateway = [(RTA_GATEWAY, &[192, 0, 2, 1][..])];
        let with_hop = route_body(AF_INET, 24, TABLE_MAIN, RTN_PROHIBIT, &NEAR, &gateway);
        if request_in(NET, RTM_NEWROUTE, CREATE, &with_hop) != -EINVAL {
            return Err("an IPv4 route that refuses packets got a gateway");
        }
        // Table 100 has a default route, which packets thrown out do not take.
        let first = body(AF_INET, FR_ACT_TO_TBL, 0, 100, &[]);
        let throw = route_body(AF_INET, 24, 100, RTN_THROW, &NEAR, &[]);
        if request_in(NET, RTM_NEWRULE, CREATE, &first) != 0 || find4() != Ok(100) {
            return Err("a rule for all packets was refused");
        }
        if request_in(NET, RTM_NEWROUTE, CREATE, &throw) != 0 || find4() != Ok(TABLE_MAIN) {
            return Err("an IPv4 throw route did not leave packets to the next rule");
        }
        Ok(())
    });
    if v4 != TestResult::Pass {
        return v4;
    }
    in_namespace6(NET, || {
        for (kind, errno) in types {
            let route = route_body(AF_INET6, 128, TABLE_MAIN, kind, &DST6, &[]);
            if request_in(NET, RTM_NEWROUTE, CREATE, &route) != 0 {
                return Err("an IPv6 route that refuses packets was refused");
            }
            if find6() != Err(Some(errno)) {
                return Err("an IPv6 route refuses packets with another errno");
            }
            let shown = crate::ipv6::route::list_groups_in(NET);
            let of_lo = shown.iter().any(|group| {
                let route = &group.routes[0].route;
                (group.kind, route.iface.as_str(), route.metric) == (kind, "lo", 1024)
            });
            if !of_lo {
                return Err("an IPv6 route that refuses packets is not shown as one");
            }
            if request_in(NET, RTM_DELROUTE, 0, &route) != 0 || find6().is_err() {
                return Err("an IPv6 route that refuses packets was not deleted");
            }
            // With its device, as a dump shows it and `ip route flush` returns it.
            let index = 1u32.to_ne_bytes();
            let lo = [(RTA_OIF, &index[..])];
            let route = route_body(AF_INET6, 128, TABLE_MAIN, kind, &DST6, &lo);
            if request_in(NET, RTM_NEWROUTE, CREATE, &route) != 0
                || find6() != Err(Some(errno))
                || request_in(NET, RTM_DELROUTE, 0, &route) != 0
                || find6().is_err()
            {
                return Err("an IPv6 route that refuses packets was refused with its device");
            }
        }
        let first = body(AF_INET6, FR_ACT_TO_TBL, 0, 100, &[]);
        let throw = route_body(AF_INET6, 128, 100, RTN_THROW, &DST6, &[]);
        if request_in(NET, RTM_NEWRULE, CREATE, &first) != 0
            || find6().as_deref() != Ok("rule6test0")
        {
            return Err("a rule for all IPv6 packets was refused");
        }
        if request_in(NET, RTM_NEWROUTE, CREATE, &throw) != 0
            || find6().as_deref() != Ok("rule6main0")
        {
            return Err("an IPv6 throw route did not leave packets to the next rule");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", a_route_refuses_its_packets_by_type);
