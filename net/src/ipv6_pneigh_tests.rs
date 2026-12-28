// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Proxy neighbours and packets for other hosts (net/ipv6/ndisc.c, ip6_output.c,
//! net/core/neighbour.c): each test has a network namespace of its own ([`with_net`]).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv6::{Key, Target};
use narf_lib::sysctl::neigh6::{self, Var};
use narf_scheduler::narf_time::monotonic_ns;

use crate::ipv6::addrs::{self, Ifa6Config};
use crate::ipv6::{conf, icmp_limit, ndp, pneigh, route};
use crate::ipv6_conf_tests::{attr, told};
use crate::ipv6_net_tests::{
    echo, global, icmp_type, link_local, neighbour, packet, sent, with_net, Outcome, MAC, PEER_MAC,
};
use crate::netlink_route as rt;
use crate::{ip_forward, ipv6_stack};

const NTF_PROXY: u8 = 0x08;

/// A request about the neighbour `ip` on `ifindex`, and its answer's errno.
fn ask(net: u64, kind: u16, ifindex: u32, ip: &[u8], flags: u8) -> i32 {
    let mut request = Vec::new();
    // `struct nlmsghdr`, `struct ndmsg` and NDA_DST.
    let len = (16 + 12 + 4 + ip.len()) as u32;
    request.extend_from_slice(&len.to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    let how = rt::NLM_F_REQUEST | rt::NLM_F_ACK | rt::NLM_F_CREATE;
    request.extend_from_slice(&how.to_ne_bytes());
    request.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    request.extend_from_slice(&[rt::AF_INET6, 0, 0, 0]);
    request.extend_from_slice(&ifindex.to_ne_bytes());
    request.extend_from_slice(&[0, 0, flags | NTF_PROXY, 0]);
    request.extend_from_slice(&(4 + ip.len() as u16).to_ne_bytes());
    request.extend_from_slice(&1u16.to_ne_bytes());
    request.extend_from_slice(ip);
    let options = rt::ReplyOptions {
        net_admin: true,
        ..Default::default()
    };
    let replies = rt::build_replies_with_options_in(net, &request, None, options);
    let replies = replies.unwrap_or_default();
    let errno = replies.first().and_then(|reply| reply.get(16..20));
    errno.map_or(i32::MIN, |e| -i32::from_ne_bytes([e[0], e[1], e[2], e[3]]))
}

/// Turn the namespace into a router.
fn route_packets(net: u64) -> Outcome {
    conf::write(net, Target::All, Key::Forwarding, 1).map_err(|_| "it does not forward")
}

/// `ndisc_recv_ns`: a solicitation for a proxy neighbour is answered on a router with
/// `proxy_ndp`, at once if it was sent to this host, else within `proxy_delay`.
fn proxy_neighbours_are_answered_for() -> TestResult {
    const NAME: &str = "v6proxy-ns";
    with_net(0x7636_0050, &[NAME], |net| {
        let far = global(9, 7);
        let ifindex = crate::iface::ifindex_of_in(net, NAME).ok_or("no device")?;
        route_packets(net)?;
        let ask_for = |to: [u8; 16]| {
            let body = ndp::build_ns(far, PEER_MAC);
            let mut question = packet(global(0, 2), to, 58, &body);
            question[7] = 255;
            let _ = ipv6_stack::rx_frame_csum(net, NAME, &question, true);
        };
        let answer = || {
            let packets = sent();
            packets.into_iter().find(|p| icmp_type(p) == Some(136))
        };
        let group = addrs::solicited_node_multicast(&far);
        if ask(net, rt::RTM_NEWNEIGH, ifindex, &far, rt::NTF_ROUTER) != 0 {
            return Err("a proxy neighbour is not taken");
        }
        neigh6::set(net, NAME, Var::ProxyDelay, 0);
        ask_for(group);
        if answer().is_some() {
            return Err("it is answered for without proxy_ndp");
        }
        let heard = told(net, 1 << 24, || {
            let _ = conf::write(net, Target::Device(NAME), Key::ProxyNdp, 1);
        });
        if heard.len() != 1 || attr(&heard[0], 4, 5) != Some(&1i32.to_ne_bytes()[..]) {
            return Err("nobody is told of proxy_ndp");
        }
        ask_for(group);
        // Router and Solicited, but not Override, from an address of this host, and with
        // its hardware address.
        let right = |p: &Vec<u8>| {
            p[8..24] == global(0, 1)
                && p[44..48] == [0xc0, 0, 0, 0]
                && p[48..64] == far
                && p.get(66..72) == Some(&MAC[..])
        };
        if !answer().is_some_and(|p| right(&p)) {
            return Err("the answer for a proxy neighbour is not right");
        }
        neigh6::set(net, NAME, Var::ProxyDelay, 60_000);
        ask_for(group);
        if answer().is_some() {
            return Err("the node itself is not let answer first");
        }
        let _ = pneigh::timer_pass(monotonic_ns() + 60_000_000_000);
        if !answer().is_some_and(|p| right(&p)) {
            return Err("there is no answer after proxy_delay");
        }
        if ask(net, rt::RTM_DELNEIGH, ifindex, &far, 0) != 0
            || ask(net, rt::RTM_DELNEIGH, ifindex, &far, 0) != narf_lib::errno::ENOENT as i32
        {
            return Err("a proxy neighbour is not taken away once");
        }
        neigh6::set(net, NAME, Var::ProxyDelay, 0);
        ask_for(group);
        if answer().is_some() {
            return Err("one that was taken away is answered for");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_proxy", proxy_neighbours_are_answered_for);

/// `ip6_forward_proxy_check`: of what comes for a proxy neighbour, solicitations are for
/// this host, other packets go on, and the sender is told of one that the link does not
/// have.
fn packets_for_proxy_neighbours_go_on() -> TestResult {
    const IN: &str = "v6proxy-in";
    const OUT: &str = "v6proxy-out";
    with_net(0x7636_0051, &[IN, OUT], |net| {
        route_packets(net)?;
        let _ = conf::write(net, Target::All, Key::ProxyNdp, 1);
        let (far, gone) = (global(1, 2), link_local(9));
        for ip in [far, gone] {
            let proxy = pneigh::Proxy {
                iface: IN.into(),
                ip,
                flags: 0,
                protocol: 0,
            };
            if pneigh::enter(net, proxy).is_err() {
                return Err("a proxy neighbour is not taken");
            }
        }
        let kinds = |packet: &[u8]| {
            let _ = ip_forward::try_forward6(net, IN, packet);
            let kinds: Vec<Option<u8>> = sent().iter().map(|p| icmp_type(p)).collect();
            kinds
        };
        let mut question = packet(global(0, 2), far, 58, &ndp::build_ns(far, PEER_MAC));
        question[7] = 255;
        let cks = crate::pkt_ipv6::pseudo_checksum(global(0, 2), far, 58, &question[40..]);
        question[42..44].copy_from_slice(&cks.to_be_bytes());
        ipv6_stack::icmp6_error_rate_limiter().__reset_for_test();
        if kinds(&question) != [Some(136)] {
            return Err("a solicitation that was sent to it is not answered");
        }
        if kinds(&echo(global(0, 2), far)) != [Some(128)] {
            return Err("a packet for it does not go on");
        }
        if kinds(&echo(global(0, 2), gone)) != [Some(1)] {
            return Err("nobody is told that it is not on the link");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_proxy", packets_for_proxy_neighbours_go_on);

/// `ndisc_send_redirect`: a sender whose packet leaves by the device that it came in on is
/// told of the better first hop, now and then. A link-local source does not go on to
/// another link.
fn senders_are_told_of_a_better_router() -> TestResult {
    const NAME: &str = "v6proxy-rd";
    const OTHER: &str = "v6proxy-rd1";
    with_net(0x7636_0052, &[NAME, OTHER], |net| {
        route_packets(net)?;
        let (better, dst) = (link_local(3), global(9, 9));
        let config = Ifa6Config {
            flags: addrs::IFA_F_NODAD,
            ..Ifa6Config::default()
        };
        if addrs::configure_in(net, NAME, link_local(1), 64, config).is_err() {
            return Err("the device takes no link-local address");
        }
        neighbour(net, NAME, better);
        neighbour(net, NAME, link_local(2));
        route::add_in(
            net,
            route::Route {
                prefix: [0; 16],
                prefix_len: 0,
                gateway: Some(better),
                iface: NAME.into(),
                metric: 1024,
                valid_deadline_ns: 0,
                protocol: route::RTPROT_BOOT,
                pref: route::PREF_MEDIUM,
            },
        );
        let _ = sent();
        icmp_limit::__reset_for_test();
        let _ = ip_forward::try_forward6(net, NAME, &echo(global(0, 2), dst));
        let packets = sent();
        let redirect = packets.iter().find(|p| icmp_type(p) == Some(137));
        let Some(redirect) = redirect else {
            return Err("the sender is not told of the better router");
        };
        if redirect[8..24] != link_local(1)
            || redirect[24..40] != global(0, 2)
            || redirect[48..64] != better
            || redirect[64..80] != dst
            // Its hardware address, and the packet, whose hop limit is as it came.
            || redirect[80..88] != [2, 1, 2, 0, 0, 0, 0x6e, 2]
            || redirect[88..90] != [4, 7]
            || redirect.get(96 + 7) != Some(&64)
        {
            return Err("the Redirect does not say what is right");
        }
        if !packets
            .iter()
            .any(|p| icmp_type(p) == Some(128) && p[7] == 63)
        {
            return Err("the packet itself does not go on");
        }
        let kinds = |packet: &[u8]| {
            let _ = ip_forward::try_forward6(net, NAME, packet);
            let kinds: Vec<Option<u8>> = sent().iter().map(|p| icmp_type(p)).collect();
            kinds
        };
        // To another link: beyond the scope of the source.
        ipv6_stack::icmp6_error_rate_limiter().__reset_for_test();
        if kinds(&echo(link_local(2), global(1, 2))) != [Some(1)] {
            return Err("a link-local source leaves its link");
        }
        for _ in 0..6 {
            let _ = kinds(&echo(global(0, 2), dst));
        }
        if kinds(&echo(global(0, 2), dst)) != [Some(128)] {
            return Err("a sender is told more often than now and then");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_proxy", senders_are_told_of_a_better_router);
