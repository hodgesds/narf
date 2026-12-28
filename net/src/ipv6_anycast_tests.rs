// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Anycast addresses (net/ipv6/anycast.c): each test has its own device, whose name begins
//! with `mcast::TEST_DEVICE`, and its own subnet, and takes them away at the end.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EADDRNOTAVAIL, EINVAL, ENODEV, ENOENT};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{Key, Target};
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};
use narf_lib::sysctl::neigh6::{self, Var};
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;
use crate::ipv6::addrs::{self, Ifa6Config};
use crate::ipv6::{anycast, conf, mcast, ndp, pneigh};
use crate::ipv6_mcast_tests::{answer, request, told};
use crate::netlink_route::{self as rt, addr_groups as ag};
use crate::pkt_ipv6::pseudo_checksum;

type Outcome = Result<(), &'static str>;
type Addr = [u8; 16];

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x72];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x99];
/// `proxy_delay` of the device, long enough for a test, and that as nanoseconds.
const DELAY_MS: i32 = 60_000;
const DELAY_NS: u64 = 60_000_000_000;

/// The frames that the device of the test sent.
static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// `2001:db8:72:<net>::<last>`.
fn global(net: u8, last: u8) -> Addr {
    let mut addr = [0; 16];
    addr[..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0x72, 0, net]);
    addr[15] = last;
    addr
}

fn result(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Run `body` with a device that is up and has the address `global(net, 1)`.
fn with_device(name: &str, net: u8, body: impl FnOnce(&str) -> Outcome) -> TestResult {
    iface::register(name, MAC, keep);
    iface::set_link_state(name, true);
    configure(name, global(net, 1), 64);
    SENT.lock().clear();
    let outcome = body(name);
    iface::unregister(name);
    SENT.lock().clear();
    result(outcome)
}

fn configure(name: &str, addr: Addr, prefix_len: u8) {
    let config = Ifa6Config {
        flags: addrs::IFA_F_NODAD,
        ..Ifa6Config::default()
    };
    let _ = addrs::configure_in(0, name, addr, prefix_len, config);
}

fn forward(name: &str, on: bool) {
    let _ = conf::write(0, Target::Device(name), Key::Forwarding, i32::from(on));
}

/// Have the device receive `payload` of protocol `next` from the neighbour `global(net, 9)`.
fn receive(name: &str, net: u8, to: Addr, next: u8, hop_limit: u8, payload: &[u8]) {
    let mut packet = alloc::vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[next, hop_limit]);
    packet.extend_from_slice(&global(net, 9));
    packet.extend_from_slice(&to);
    packet.extend_from_slice(payload);
    let mut frame = Vec::new();
    frame.extend_from_slice(&MAC);
    frame.extend_from_slice(&PEER_MAC);
    frame.extend_from_slice(&[0x86, 0xdd]);
    frame.extend_from_slice(&packet);
    crate::tcp_stack::rx_handler(name, &mut frame);
}

/// `body` with its checksum as an ICMPv6 message from that neighbour.
fn icmp(net: u8, to: Addr, mut body: Vec<u8>) -> Vec<u8> {
    body[2..4].copy_from_slice(&[0, 0]);
    let sum = pseudo_checksum(global(net, 9), to, 58, &body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    body
}

/// The ICMPv6 messages of type `kind` that were sent, each with its source.
fn sent(kind: u8) -> Vec<(Addr, Vec<u8>)> {
    let frames = core::mem::take(&mut *SENT.lock());
    frames
        .iter()
        .filter(|f| f.get(12..14) == Some(&[0x86, 0xdd][..]) && f.get(54) == Some(&kind))
        .filter_map(|f| Some((f.get(22..38)?.try_into().ok()?, f[54..].to_vec())))
        .collect()
}

fn know_the_neighbour(name: &str, net: u8) {
    ndp::neigh_upsert(ndp::Neigh {
        iface: String::from(name),
        ip: global(net, 9),
        mac: Some(PEER_MAC),
        state: ndp::NeighState::Reachable,
        is_router: false,
        deadline_ns: 0,
    });
}

/// `addrconf_join_anycast`, `addrconf_leave_anycast`: a device that forwards has the
/// anycast address of the routers of each of its subnets, as long as it has an address
/// there.
fn a_router_has_the_address_of_its_subnet() -> TestResult {
    with_device("mldt-acr", 1, |name| {
        let held = |addr: Addr| anycast::is_held(0, Some(name), &addr);
        if held(global(1, 0)) {
            return Err("a host has the address of the routers");
        }
        // An address of a link between two routers brings none (RFC 6164).
        configure(name, global(2, 3), 127);
        forward(name, true);
        if !held(global(1, 0)) || held(global(2, 2)) {
            return Err("a router has not the address of its subnet alone");
        }
        configure(name, global(1, 2), 64);
        configure(name, global(3, 1), 64);
        if !held(global(3, 0)) {
            return Err("a new address of a router does not bring that of its subnet");
        }
        // It listens to solicitations for it.
        let group = addrs::solicited_node_multicast(&global(3, 0));
        if mcast::is_member(0, name, &group, None) != Some(true) {
            return Err("nobody would hear who asks for the address");
        }
        let _ = addrs::remove_in(0, name, &global(1, 1));
        let _ = addrs::remove_in(0, name, &global(3, 1));
        if !held(global(1, 0)) || held(global(3, 0)) {
            return Err("the address of a subnet does not go with the last one there");
        }
        iface::set_link_state(name, false);
        let while_down = held(global(1, 0));
        iface::set_link_state(name, true);
        configure(name, global(1, 2), 64);
        if while_down || !held(global(1, 0)) {
            return Err("a device that is down has the address of a subnet");
        }
        forward(name, false);
        if held(global(1, 0)) {
            return Err("a host kept the address of the routers");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_anycast", a_router_has_the_address_of_its_subnet);

/// `ipv6_sock_ac_join`: which addresses a socket may ask for, and on which device it gets
/// them.
fn a_socket_may_ask_for_addresses_of_the_subnet() -> TestResult {
    const EADDR: i32 = EADDRNOTAVAIL as i32;
    with_device("mldt-acs", 4, |name| {
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        let refused = [global(4, 1), addrs::ALL_NODES_MULTICAST, addrs::LOOPBACK];
        let refuses = |addr: &Addr| anycast::may_join(0, ifindex, addr) == Err(EINVAL as i32);
        if !refused.iter().all(refuses) || anycast::may_join(0, ifindex, &global(4, 7)).is_err() {
            return Err("a group, or an address of the host itself, may be shared");
        }
        let join = |ifindex, addr: &Addr| anycast::join_from_socket(0, ifindex, addr);
        if join(ifindex, &global(5, 7)) != Err(EADDR) || join(0x7fff_fff0, &global(4, 7)).is_ok() {
            return Err("a host takes an address of another subnet, or on no device");
        }
        if join(0x7fff_fff0, &global(4, 7)) != Err(ENODEV as i32) {
            return Err("a device that is not there is not ENODEV");
        }
        // The device that packets for it would leave through, and a second time.
        if join(0, &global(4, 7)) != Ok(ifindex) || join(ifindex, &global(4, 7)) != Ok(ifindex) {
            return Err("an address of the subnet is refused");
        }
        let line = alloc::format!("{ifindex:<4} {name:<15} 20010db8007200040000000000000007     2");
        if !anycast::render(0).lines().any(|shown| shown == line) {
            return Err("anycast6 does not show the address with its two users");
        }
        anycast::leave_from_socket(0, ifindex, &global(4, 7));
        let still = anycast::is_held(0, None, &global(4, 7));
        anycast::leave_from_socket(0, ifindex, &global(4, 7));
        if !still || anycast::is_held(0, None, &global(4, 7)) {
            return Err("the address does not go with the last one who wants it");
        }
        if anycast::leave(0, name, &global(4, 7)) != Err(ENOENT as i32) {
            return Err("an address that is not there was given up");
        }
        // A router may have any.
        forward(name, true);
        if join(ifindex, &global(5, 7)) != Ok(ifindex) {
            return Err("a router does not take an address of another subnet");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_anycast",
    a_socket_may_ask_for_addresses_of_the_subnet
);

/// `ndisc_recv_ns`, `pneigh_enqueue`: who asks for the address is told after a while if
/// others have been asked too, from an address of the host alone, and without overriding
/// what the others say.
fn neighbours_are_told_of_a_shared_address() -> TestResult {
    with_device("mldt-acn", 6, |name| {
        const OVERRIDE: u8 = 0x20;
        const SOLICITED: u8 = 0x40;
        let shared = global(6, 7);
        neigh6::set(0, name, Var::ProxyDelay, DELAY_MS);
        let _ = anycast::join(0, name, &shared);
        let ask = |to: Addr| {
            let body = icmp(6, to, ndp::build_ns(shared, PEER_MAC));
            receive(name, 6, to, 58, 255, &body);
        };
        let sound = |answers: &[(Addr, Vec<u8>)]| {
            answers.len() == 1
                && answers[0].0 == global(6, 1)
                && answers[0].1[4] & (OVERRIDE | SOLICITED) == SOLICITED
                && answers[0].1[8..24] == shared
        };
        ask(addrs::solicited_node_multicast(&shared));
        if !sent(136).is_empty() {
            return Err("a solicitation to a group is answered at once");
        }
        let _ = pneigh::timer_pass(monotonic_ns() + DELAY_NS);
        if !sound(&sent(136)) {
            return Err("a solicitation for a shared address is not answered as such");
        }
        ask(shared);
        if !sound(&sent(136)) {
            return Err("a solicitation to the address itself is not answered at once");
        }
        ask(addrs::solicited_node_multicast(&shared));
        let _ = anycast::leave(0, name, &shared);
        let _ = pneigh::timer_pass(monotonic_ns() + DELAY_NS);
        if !sent(136).is_empty() {
            return Err("a neighbour is told of an address that is gone");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_anycast", neighbours_are_told_of_a_shared_address);

/// `ip6_route_input`, `icmpv6_echo_reply`, `tcp_v6_conn_request`: the host takes packets
/// for the address, but nothing leaves from it, and no connection is made to it.
fn packets_for_a_shared_address_are_taken() -> TestResult {
    with_device("mldt-acp", 7, |name| {
        let shared = global(7, 7);
        know_the_neighbour(name, 7);
        let ping = || {
            let body = icmp(7, shared, alloc::vec![128, 0, 0, 0, 0, 1, 0, 2, 0x55]);
            receive(name, 7, shared, 58, 64, &body);
            sent(129)
        };
        if !ping().is_empty() {
            return Err("a packet for an address that is not there is answered");
        }
        let _ = anycast::join(0, name, &shared);
        let replies = ping();
        if replies.len() != 1
            || replies[0].0 != global(7, 1)
            || replies[0].1[4..] != [0, 1, 0, 2, 0x55]
        {
            return Err("an echo is not answered from an address of the host alone");
        }
        net6::set(0, NetKey::AnycastSrcEchoReply, 1);
        let replies = ping();
        net6::set(0, NetKey::AnycastSrcEchoReply, 0);
        if replies.len() != 1 || replies[0].0 != shared {
            return Err("anycast_src_echo_reply does not answer from the shared address");
        }
        net6::set(0, NetKey::IcmpEchoIgnoreAnycast, 1);
        let replies = ping();
        net6::set(0, NetKey::IcmpEchoIgnoreAnycast, 0);
        if !replies.is_empty() {
            return Err("echo_ignore_anycast lets a request have its answer");
        }
        // A SYN to a port that is closed: no RST.
        let mut syn = alloc::vec![0x30, 0x39, 0x7a, 0x69, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 4, 0];
        syn.extend_from_slice(&[0; 4]);
        let sum = pseudo_checksum(global(7, 9), shared, 6, &syn);
        syn[16..18].copy_from_slice(&sum.to_be_bytes());
        receive(name, 7, shared, 6, 64, &syn);
        if !SENT.lock().is_empty() {
            return Err("a segment for a shared address is answered");
        }
        if addrs::source_for(0, name, &shared) == Some(shared) {
            return Err("a shared address is the source of a packet");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_anycast", packets_for_a_shared_address_are_taken);

/// `icmpv6_route_lookup`: more than one host would get an error for a packet that claims
/// to come from an anycast address.
fn no_error_goes_to_a_shared_address() -> TestResult {
    with_device("mldt-ace", 8, |name| {
        know_the_neighbour(name, 8);
        // To a port that is closed.
        let quoted = |from: Addr| {
            let mut packet = alloc::vec![0x60, 0, 0, 0, 0, 8, 17, 64];
            packet.extend_from_slice(&from);
            packet.extend_from_slice(&global(8, 1));
            packet.extend_from_slice(&[0x30, 0x39, 0x7a, 0x69, 0, 8, 0, 0]);
            packet
        };
        let tell = |from: Addr| {
            let kind = crate::ipv6_stack::Icmp6ErrorKind::DestinationUnreachable(4);
            crate::ipv6_stack::send_icmp6_error_in(0, name, global(8, 1), kind, &quoted(from))
        };
        crate::ipv6_stack::icmp6_error_rate_limiter().__reset_for_test();
        if tell(global(8, 9)).is_err() {
            return Err("a neighbour gets no error");
        }
        let suppressed = Err(crate::ipv6_stack::Icmp6SendError::ErrorSuppressed);
        // That of the routers of the subnet, which this host is in.
        if tell(global(8, 0)) != suppressed {
            return Err("an error goes to the address that the routers of a subnet share");
        }
        let _ = anycast::join(0, name, &global(8, 9));
        if tell(global(8, 9)) != suppressed {
            return Err("an error goes to an address that this host shares");
        }
        net6::set(0, NetKey::IcmpErrorAnycastAsUnicast, 1);
        crate::ipv6_stack::icmp6_error_rate_limiter().__reset_for_test();
        let told = tell(global(8, 9));
        net6::set(0, NetKey::IcmpErrorAnycastAsUnicast, 0);
        if told.is_err() {
            return Err("error_anycast_as_unicast does not let a shared address hear errors");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_anycast", no_error_goes_to_a_shared_address);

/// `inet6_dump_ifacaddr`, `inet6_ifacaddr_notify`, `rt6_fill_node`: the addresses of a
/// device over netlink, what `RTNLGRP_IPV6_ACADDR` hears, and the route to one.
fn shared_addresses_are_listed_and_told_over_netlink() -> TestResult {
    with_device("mldt-acl", 10, |name| {
        let shared = global(10, 7);
        let on = told(ag::RTNLGRP_IPV6_ACADDR, &shared, || {
            let _ = anycast::join(0, name, &shared);
            let _ = anycast::join(0, name, &shared);
        });
        let ifindex = iface::ifindex_of(name).ok_or("no device")?;
        // NLM_F_REQUEST | NLM_F_DUMP.
        let dump = answer(&request(ag::RTM_GETANYCAST, 0x301, ifindex));
        let ours: Vec<&Vec<u8>> = dump
            .iter()
            .filter(|m| m.get(4..6) == Some(&ag::RTM_GETANYCAST.to_ne_bytes()[..]))
            .collect();
        // IFA_ANYCAST with a prefix of 128 bits, for ever.
        let right = |m: &Vec<u8>| {
            m[16..20] == [rt::AF_INET6, 128, 0x80, 0]
                && m[20..24] == ifindex.to_ne_bytes()
                && m[26..28] == [5, 0]
                && m[28..44] == shared
        };
        if ours.len() != 1 || !right(ours[0]) {
            return Err("a dump has not the shared address of the device alone");
        }
        let mut get = alloc::vec![0u8; 28];
        get[4..6].copy_from_slice(&rt::RTM_GETROUTE.to_ne_bytes());
        get[6] = 1;
        get[16..18].copy_from_slice(&[rt::AF_INET6, 128]);
        // RTA_DST.
        get.extend_from_slice(&[20, 0, 1, 0]);
        get.extend_from_slice(&shared);
        get[..4].copy_from_slice(&48u32.to_ne_bytes());
        let route = answer(&get);
        // `rtm_type`.
        if route.first().and_then(|m| m.get(23)) != Some(&rt::RTN_ANYCAST) {
            return Err("the route to a shared address is not of its kind");
        }
        let off = told(ag::RTNLGRP_IPV6_ACADDR, &shared, || {
            let _ = anycast::leave(0, name, &shared);
            let _ = anycast::leave(0, name, &shared);
        });
        if on != [ag::RTM_NEWANYCAST] || off != [ag::RTM_DELANYCAST] {
            return Err("the listeners do not hear once of an address that comes or goes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_anycast",
    shared_addresses_are_listed_and_told_over_netlink
);
