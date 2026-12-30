// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the keys of `net.ipv6` do (net/ipv6/sysctl_net_ipv6.c, route.c, icmp.c,
//! reassembly.c): each test has a network namespace of its own with a device, and takes
//! both away at the end.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4_net;
use narf_lib::sysctl::ipv6_net::{self as sysctl, NetKey};
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;
use crate::ipv6::addrs::{self, Ifa6Config};
use crate::ipv6::{dst_gc, mib, ndp, route};
use crate::ipv6_conf_tests::told;
use crate::ipv6_stack::{self, Icmp6ErrorKind};
use crate::pkt::ETH_HDR_LEN;
use crate::pkt_ipv6::{Ipv6Header, IPV6_HDR_LEN};

pub(crate) type Outcome = Result<(), &'static str>;

pub(crate) const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6e, 0x01];
pub(crate) const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6e, 0x02];

/// The frames that the devices here sent.
static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

/// Whether the devices here have no room for a frame.
static FULL: AtomicBool = AtomicBool::new(false);

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    if FULL.load(Ordering::Relaxed) {
        return Err(());
    }
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// The IPv6 packets that were sent since the last look, each with the hardware address
/// it went to.
pub(crate) fn sent_to() -> Vec<([u8; 6], Vec<u8>)> {
    let frames = core::mem::take(&mut *SENT.lock());
    let packets = frames.into_iter().filter_map(|frame| {
        let to = frame.get(..6)?.try_into().ok()?;
        let packet = frame.get(ETH_HDR_LEN..)?.to_vec();
        (frame[12..14] == [0x86, 0xdd]).then_some((to, packet))
    });
    packets.collect()
}

/// The IPv6 packets that were sent since the last look.
pub(crate) fn sent() -> Vec<Vec<u8>> {
    sent_to().into_iter().map(|(_, packet)| packet).collect()
}

/// `2001:db8:0:76:<net>::<last>`.
pub(crate) fn global(net: u8, last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0x76, 0, net]);
    a[15] = last;
    a
}

/// `fe80::<last>`.
pub(crate) fn link_local(last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    (a[0], a[1], a[15]) = (0xfe, 0x80, last);
    a
}

/// How many IPv4 packets with the protocol ICMP were sent since the last look.
pub(crate) fn icmp4_sent() -> usize {
    sent4(crate::pkt::IP_PROTO_ICMP)
}

/// How many IPv4 packets with the protocol `protocol` were sent since the last look.
pub(crate) fn sent4(protocol: u8) -> usize {
    let frames = core::mem::take(&mut *SENT.lock());
    let is_one =
        |frame: &&Vec<u8>| frame[12..14] == [8, 0] && frame.get(ETH_HDR_LEN + 9) == Some(&protocol);
    frames.iter().filter(is_one).count()
}

/// Run `body` with a new namespace `net` that has the devices `names`, each up, with an
/// address `global(<its place>, 1)` of 64 bits and the neighbour `global(<its place>, 2)`.
pub(crate) fn with_net(net: u64, names: &[&str], body: impl FnOnce(u64) -> Outcome) -> TestResult {
    crate::create_network_namespace(net);
    let mut outcome = Ok(());
    for (at, name) in names.iter().enumerate() {
        iface::register(name, MAC, keep);
        iface::set_net_ns(name, net);
        iface::set_link_state(name, true);
        let at = at as u8;
        let config = Ifa6Config {
            flags: addrs::IFA_F_NODAD,
            ..Ifa6Config::default()
        };
        if addrs::configure_in(net, name, global(at, 1), 64, config).is_err() {
            outcome = Err("a device takes no address");
        }
        neighbour(net, name, global(at, 2));
    }
    SENT.lock().clear();
    let outcome = outcome.and_then(|()| body(net));
    for name in names {
        iface::unregister(name);
    }
    crate::release_network_namespace(net);
    SENT.lock().clear();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `ip` is a neighbour on the link of `name`, for ever.
pub(crate) fn neighbour(net: u64, name: &str, ip: [u8; 16]) {
    ndp::neigh_upsert_in(
        net,
        ndp::Neigh {
            iface: name.into(),
            ip,
            mac: Some(PEER_MAC),
            state: ndp::NeighState::Reachable,
            is_router: false,
            deadline_ns: 0,
        },
    );
}

/// An IPv6 packet with `body` behind its header.
pub(crate) fn packet(from: [u8; 16], to: [u8; 16], next_header: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = Ipv6Header {
        version: 6,
        payload_length: body.len() as u16,
        next_header,
        hop_limit: 64,
        src_ip: from,
        dst_ip: to,
        ..Default::default()
    }
    .encode()
    .to_vec();
    packet.extend_from_slice(body);
    packet
}

/// An echo request, with its checksum.
pub(crate) fn echo(from: [u8; 16], to: [u8; 16]) -> Vec<u8> {
    let body = ipv6_stack::build_echo_request(from, to, 7, 1, b"narf");
    packet(from, to, 58, &body)
}

/// The type of the ICMPv6 message in a packet without extension headers.
pub(crate) fn icmp_type(packet: &[u8]) -> Option<u8> {
    (packet.get(6) == Some(&58))
        .then(|| packet.get(IPV6_HDR_LEN).copied())
        .flatten()
}

/// `ip6_frags_ns_sysctl_register`: a reassembly has `ip6frag_time` to complete, and none is
/// begun while all have more than `ip6frag_high_thresh`.
fn reassembly_keeps_to_its_keys() -> TestResult {
    const NAME: &str = "v6net-frag";
    const SECOND: u64 = 1_000_000_000;
    with_net(0x7636_0020, &[NAME], |net| {
        let now = monotonic_ns();
        let piece = |id: u8, at: u64| {
            // The first eight bytes of a UDP datagram, and more to come.
            let header = [17, 0, 0, 1, 0, 0, 0, id];
            let fragment = ipv6_stack::Fragment6 {
                net_ns_id: net,
                iface: NAME,
                ifindex: 0,
                src: global(0, 2),
                dst: global(0, 1),
                header: &header,
                payload: &[0; 8],
                invoking: &[0x60; 56],
                csum_unnecessary: true,
            };
            ipv6_stack::process_fragment_in(at, fragment).1.len()
        };
        let waiting = || ipv6_stack::reassembly_usage_in(net).0;
        sysctl::set(net, NetKey::FragTime, 5);
        if piece(1, now) != 0 || piece(2, now + 4 * SECOND) != 0 || waiting() != 2 {
            return Err("a reassembly does not wait for ip6frag_time");
        }
        sysctl::set(net, NetKey::FragTime, 1);
        // The third is given up before the second, which came before it.
        if piece(3, now + 5 * SECOND) != 1 || piece(4, now + 6 * SECOND) != 1 || waiting() != 2 {
            return Err("a reassembly is not given up when its time is over");
        }
        sysctl::set(net, NetKey::FragHighThresh, 1);
        piece(5, now + 6 * SECOND);
        if waiting() != 2 {
            return Err("a reassembly began above ip6frag_high_thresh");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", reassembly_keeps_to_its_keys);

/// `icmpv6_echo_reply`: `net.ipv6.icmp.echo_ignore_*` leave requests without an answer.
fn echo_requests_are_ignored_as_the_keys_say() -> TestResult {
    const NAME: &str = "v6net-echo";
    const ALL_NODES: [u8; 16] = addrs::ALL_NODES_MULTICAST;
    with_net(0x7636_0021, &[NAME], |net| {
        let answered = |to: [u8; 16]| {
            let _ = ipv6_stack::rx_frame_csum(net, NAME, &echo(global(0, 2), to), false);
            sent().iter().any(|p| icmp_type(p) == Some(129))
        };
        if !answered(global(0, 1)) || !answered(ALL_NODES) {
            return Err("an echo request has no answer");
        }
        sysctl::set(net, NetKey::IcmpEchoIgnoreMulticast, 1);
        if answered(ALL_NODES) || !answered(global(0, 1)) {
            return Err("echo_ignore_multicast is not about groups alone");
        }
        sysctl::set(net, NetKey::IcmpEchoIgnoreAll, 1);
        if answered(global(0, 1)) {
            return Err("echo_ignore_all lets a request have its answer");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", echo_requests_are_ignored_as_the_keys_say);

/// `icmpv6_global_allow`, `icmpv6_xrlim_allow`: errors to one destination are limited, and
/// only those that `ratemask` names. Nobody hears of errors at the address of the routers
/// of a prefix unless `error_anycast_as_unicast` is set.
fn errors_are_limited_for_each_destination() -> TestResult {
    const NAME: &str = "v6net-xrl";
    with_net(0x7636_0022, &[NAME], |net| {
        let errors = |from: [u8; 16], kind: Icmp6ErrorKind| {
            let about = packet(from, global(0, 1), 17, &[0; 8]);
            for _ in 0..8 {
                let _ = ipv6_stack::send_icmp6_error_in(net, NAME, global(0, 1), kind, &about);
            }
            sent().len()
        };
        let unreachable = Icmp6ErrorKind::DestinationUnreachable(4);
        neighbour(net, NAME, global(0, 3));
        neighbour(net, NAME, global(0, 0));
        crate::icmp_limit::__reset_for_test();
        // No time passes for a token of an hour.
        sysctl::set(net, NetKey::IcmpRatelimit, 3_600_000);
        if errors(global(0, 2), unreachable) != 6 {
            return Err("a destination does not get six errors and no more");
        }
        if errors(global(0, 3), unreachable) != 6 {
            return Err("one destination uses up the errors of another");
        }
        if counter(net, None, "Icmp6OutRateLimitHost") != 4 {
            return Err("errors that a destination has had enough of are not counted");
        }
        // The limit of the host, which IPv4 has with it, comes first.
        neighbour(net, NAME, global(0, 4));
        let before = crate::icmp_limit::refused_in(net).0;
        crate::icmp_limit::__reset_for_test();
        ipv4_net::set(net, ipv4_net::NetKey::IcmpMsgsPerSec, 0);
        let none = errors(global(0, 4), unreachable);
        ipv4_net::set(net, ipv4_net::NetKey::IcmpMsgsPerSec, 10_000);
        let some = errors(global(0, 4), unreachable);
        let refused = crate::icmp_limit::refused_in(net).0 - before;
        if (none, some, refused) != (0, 6, 8) {
            return Err("the limits of the host and of a destination do not go together");
        }
        if counter(net, None, "Icmp6OutRateLimitHost") != 6 {
            return Err("errors above the limit of the host count for a destination");
        }
        if errors(global(0, 2), Icmp6ErrorKind::PacketTooBig(1280)) != 8 {
            return Err("Packet Too Big, which ratemask does not name, is limited");
        }
        sysctl::set_ratemask(net, [0; 4]);
        if errors(global(0, 2), unreachable) != 8 {
            return Err("errors are limited that ratemask does not name");
        }
        if errors(global(0, 0), unreachable) != 0 {
            return Err("the routers of a prefix hear of errors");
        }
        sysctl::set(net, NetKey::IcmpErrorAnycastAsUnicast, 1);
        if errors(global(0, 0), unreachable) != 8 {
            return Err("error_anycast_as_unicast does not let them hear");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", errors_are_limited_for_each_destination);

/// `icmpv6_rcv`, `icmpv6_echo_reply`: an extended echo request (RFC 8335) is answered with the
/// state of the device that it names, while `net.ipv4.icmp_echo_enable_probe` is on. An echo
/// reply has the code of the request.
fn extended_echo_requests_are_answered() -> TestResult {
    const NAME: &str = "v6net-probe";
    with_net(0x7636_00b5, &[NAME], |net| {
        let (from, ours) = (global(0, 2), global(0, 1));
        let ask = |kind: u8, code: u8, rest: &[u8]| {
            let mut body = alloc::vec![kind, code, 0, 0, 0, 7, 3, 1];
            body.extend_from_slice(rest);
            let sum = ipv6_stack::icmp6_checksum(from, ours, &body);
            body[2..4].copy_from_slice(&sum.to_be_bytes());
            let _ = ipv6_stack::rx_frame_csum(net, NAME, &packet(from, ours, 58, &body), false);
            let answer = sent().pop()?;
            let right = ipv6_stack::icmp6_checksum(ours, from, &answer[IPV6_HDR_LEN..]) == 0;
            right.then(|| answer[IPV6_HDR_LEN..].to_vec())
        };
        // By the number of the device.
        let mut object = alloc::vec![0x20, 0, 0, 0, 0, 8, 3, 2];
        object.extend_from_slice(&iface::ifindex_of(NAME).unwrap_or(0).to_be_bytes());
        if ask(160, 0, &object).is_some() {
            return Err("a probe is answered although icmp_echo_enable_probe is off");
        }
        ipv4_net::set(net, ipv4_net::NetKey::IcmpEchoEnableProbe, 1);
        let answer = ask(160, 0, &object).ok_or("a probe is not answered")?;
        // Up, with an IPv6 address and no IPv4 one.
        if answer[..2] != [161, 0] || answer[4..8] != [0, 7, 3, 0b101] || answer[8..] != object {
            return Err("the answer to a probe does not say what state the device is in");
        }
        let echo = ask(128, 5, b"narf").ok_or("an echo request is not answered")?;
        if echo[..2] != [129, 5] || echo[4..] != [0, 7, 3, 1, b'n', b'a', b'r', b'f'] {
            return Err("an echo reply is not what the request was");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", extended_echo_requests_are_answered);

/// `icmp6_ext_append`: with `errors_extension_mask` an error has 128 bytes of the packet and
/// then the number, an address, the name and the MTU of the device that this came in on.
fn errors_name_the_device_if_asked_to() -> TestResult {
    const NAME: &str = "v6net-iio";
    with_net(0x7636_0093, &[NAME], |net| {
        let about = packet(global(0, 2), global(0, 1), 17, &[7; 20]);
        let error = |kind: Icmp6ErrorKind| {
            crate::icmp_limit::__reset_for_test();
            let _ = ipv6_stack::send_icmp6_error_in(net, NAME, global(0, 1), kind, &about);
            let packet = sent().pop().unwrap_or_default();
            packet.get(IPV6_HDR_LEN..).unwrap_or(&[]).to_vec()
        };
        sysctl::set(net, NetKey::IcmpRatelimit, 0);
        if error(Icmp6ErrorKind::TimeExceeded(0)).len() != 8 + about.len() {
            return Err("an error has more than the packet without being asked to");
        }
        sysctl::set(net, NetKey::IcmpErrorsExtensionMask, 1);
        if error(Icmp6ErrorKind::ParameterProblem(0, 4)).len() != 8 + about.len() {
            return Err("an error of another type is extended");
        }
        let body = error(Icmp6ErrorKind::TimeExceeded(0));
        let Some((quoted, extension)) = body.split_at_checked(8 + 128) else {
            return Err("the packet is not filled up to 128 bytes");
        };
        if quoted[4..8] != [16, 0, 0, 0]
            || quoted[8..8 + about.len()] != about[..]
            || quoted[8 + about.len()..].iter().any(|b| *b != 0)
        {
            return Err("the error does not quote the packet");
        }
        if extension.len() != 4 + 52
            || extension[0] != 0x20
            || crate::pkt::ones_complement_sum(extension) != 0xffff
        {
            return Err("the extension has not its length, version or checksum");
        }
        let dev = iface::ifindex_of(NAME).unwrap_or(0);
        let object = &extension[4..];
        if object[..4] != [0, 52, 2, 0b1111]
            || object[4..8] != dev.to_be_bytes()
            || object[8..12] != [0, 2, 0, 0]
            || object[12..28] != global(0, 1)
            || object[28] != 20
            || !object[29..].starts_with(NAME.as_bytes())
            || object[48..] != 1500u32.to_be_bytes()
        {
            return Err("the object is not about the device");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", errors_name_the_device_if_asked_to);

/// The counter `name` of the namespace, or of its device `dev`.
fn counter(net: u64, dev: Option<&str>, name: &str) -> u64 {
    let text = mib::render(net, dev);
    let mut lines = text.lines().map(str::split_whitespace);
    let found = lines.find_map(|mut words| (words.next()? == name).then(|| words.next())?);
    found.and_then(|n| n.parse().ok()).unwrap_or(u64::MAX)
}

/// `ip6_xmit`, `ip6_rcv_core`: packets from this host to itself are counted as others are,
/// though the socket layer hands them over without sending them on `lo`.
fn packets_within_the_host_are_counted() -> TestResult {
    use core::net::{IpAddr, Ipv6Addr, SocketAddr};
    const NAME: &str = "v6net-own";
    const ECT0: u8 = 2;
    with_net(0x7636_0091, &[NAME], |net| {
        let names = [
            "Ip6OutRequests",
            "Ip6OutTransmits",
            "Ip6OutOctets",
            "Ip6InReceives",
            "Ip6InOctets",
            "Ip6InDelivers",
            "Ip6InNoECTPkts",
            "Ip6InECT0Pkts",
        ];
        let counters = |dev| names.map(|name| counter(net, dev, name));
        let lo = || counters(Some("lo"));
        let own = addrs::LOOPBACK;
        let plain = crate::ipv6::tx_headers::TxHeaders::default();
        let datagram = |to, class| {
            ipv6_stack::udp_passes_loopback(net, own, to, 1, 2, 64, class, &plain, &[0; 100])
        };
        if datagram(own, ECT0).is_err() || lo() != [1, 1, 148, 1, 148, 1, 0, 1] {
            return Err("a datagram to ::1 is not counted for lo");
        }
        if ipv6_stack::raw_passes_loopback(net, own, 58, (64, 0), &plain, &[0; 8]).is_err()
            || lo() != [2, 2, 196, 2, 196, 2, 1, 1]
        {
            return Err("a packet of a raw socket is not counted");
        }
        // SYN, SYN-ACK and ACK.
        let end = |port| SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        let says = crate::tcp_stack::OwnHeaders::default();
        if !crate::tcp_stack::loopback_handshake_passes(net, end(1), end(2), &says, Some(&says))
            || lo() != [5, 5, 428, 5, 428, 5, 4, 1]
        {
            return Err("the handshake of a connection is not counted");
        }
        mib::stream_within_host(net, &own, 0, 1000, 0);
        if lo() != [6, 6, 1500, 6, 1500, 6, 5, 1] {
            return Err("the data of a connection is not counted");
        }
        // To the address of a device: it leaves and is delivered there, but arrives on lo.
        let (now, device) = (lo(), counters(Some(NAME)));
        if datagram(global(0, 1), 0).is_err() {
            return Err("a datagram to an address of this host does not pass");
        }
        let [sent, left, out, came, octets, delivered, ..] = device;
        let expected = [sent + 1, left + 1, out + 148, came, octets, delivered + 1];
        if counters(Some(NAME))[..6] != expected {
            return Err("a datagram is not counted for the device of the address");
        }
        if lo()[..6] != [now[0], now[1], now[2], 7, 1648, now[5]] {
            return Err("a datagram to a device's address does not arrive on lo");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", packets_within_the_host_are_counted);

/// `rawv6_send_hdrinc`, `ip6_finish_output2`: a packet that a raw socket sends with a header
/// of its own is counted, comes back from a group that the device is in, and does not leave
/// for a group of this node alone.
fn packets_with_their_own_header_are_sent_as_others() -> TestResult {
    use crate::ipv6::raw::{send_whole, SendError, Whole};
    const NAME: &str = "v6net-whole";
    const THIS_NODE: [u8; 16] = [0xff, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    with_net(0x7636_0093, &[NAME], |net| {
        let names = ["Ip6OutRequests", "Ip6OutDiscards", "Ip6InMcastPkts"];
        let counters = || names.map(|name| counter(net, Some(NAME), name));
        let send = |to, loops| {
            let packet = packet(global(0, 1), to, 253, &[0; 8]);
            let flow = crate::ipv6::route::Flow6::default();
            let whole = Whole {
                loops,
                ..Whole::default()
            };
            let sent = send_whole(net, &packet, &to, Some(NAME), &flow, whole);
            (sent, sent_to().len())
        };
        let [requests, discards, copies] = counters();
        if send(global(0, 2), true) != (Ok(()), 1) {
            return Err("a packet to a neighbour does not leave");
        }
        if send(addrs::ALL_NODES_MULTICAST, true) != (Ok(()), 1)
            || counters() != [requests + 2, discards, copies + 1]
        {
            return Err("this host gets no copy of a packet to a group that it is in");
        }
        if send(addrs::ALL_NODES_MULTICAST, false) != (Ok(()), 1)
            || counters() != [requests + 3, discards, copies + 1]
        {
            return Err("a copy comes back though the socket wants none");
        }
        if send(THIS_NODE, false) != (Ok(()), 0) {
            return Err("a packet for this node alone leaves");
        }
        FULL.store(true, Ordering::Relaxed);
        let one = send(global(0, 2), false).0;
        let group = send(addrs::ALL_NODES_MULTICAST, false).0;
        FULL.store(false, Ordering::Relaxed);
        let refused = Err(SendError::NoRoom);
        if (one, group) != (refused, refused) || counters()[1] != discards + 2 {
            return Err("a packet that the device has no room for is not counted");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_net",
    packets_with_their_own_header_are_sent_as_others
);

/// `ip6_dst_lookup_tail`, `udp_v6_send_skb`: what has no route, and what the device has no
/// room for, is counted, and is no datagram that was sent.
fn datagrams_that_do_not_leave_are_counted() -> TestResult {
    const NAME: &str = "v6net-lost";
    with_net(0x7636_0092, &[NAME], |net| {
        let names = ["Ip6OutNoRoutes", "Udp6SndbufErrors", "Udp6OutDatagrams"];
        let counters = || names.map(|name| counter(net, None, name));
        let send = |to| {
            let tx = ipv6_stack::Udp6TxOpts::default();
            ipv6_stack::send_udp(net, None, 1, to, 2, b"x", 0, 64, 0, None, 0, false, tx)
        };
        if send(global(0, 2)).is_err() || counters() != [0, 0, 1] {
            return Err("a datagram to a neighbour is not counted");
        }
        if send(global(9, 9)).is_ok() || counters() != [1, 0, 1] {
            return Err("a datagram without a route is not counted as one");
        }
        FULL.store(true, Ordering::Relaxed);
        let sent = send(global(0, 2));
        FULL.store(false, Ordering::Relaxed);
        if sent != Err(ipv6_stack::Udp6SendError::DeviceFailure) || counters() != [1, 1, 1] {
            return Err("a datagram that the device refuses is not counted as one");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", datagrams_that_do_not_leave_are_counted);

/// `ip6_rt_gc_interval`, `ip6_dst_gc`: a redirect that nobody uses is forgotten, and
/// `skip_notify_on_dev_down` keeps the routes of a device that goes down to itself.
fn routes_keep_to_their_keys() -> TestResult {
    const NAME: &str = "v6net-rt";
    /// `RTNLGRP_IPV6_ROUTE`.
    const GROUP: u32 = 1 << 10;
    with_net(0x7636_0023, &[NAME], |net| {
        let far = global(9, 9);
        let (router, better) = (link_local(2), link_local(3));
        let through = |gateway| route::NextHop::Gateway {
            iface: NAME.into(),
            gateway,
        };
        let add_default = || {
            route::add_in(
                net,
                route::Route {
                    prefix: [0; 16],
                    prefix_len: 0,
                    gateway: Some(router),
                    iface: NAME.into(),
                    metric: 1024,
                    valid_deadline_ns: 0,
                    protocol: route::RTPROT_BOOT,
                    pref: route::PREF_MEDIUM,
                },
            );
        };
        add_default();
        let redirect = || route::redirect_in(net, NAME, router, far, better);
        if !redirect() || route::lookup_in(net, &far, None) != through(better) {
            return Err("a redirect is not followed");
        }
        // More than `gc_thresh`, and no patience with those that nobody uses.
        for (key, v) in [
            (NetKey::RouteGcThresh, 0),
            (NetKey::RouteGcMinInterval, 0),
            (NetKey::RouteGcTimeout, 0),
            (NetKey::RouteGcElasticity, 0),
        ] {
            sysctl::set(net, key, v);
        }
        let used = monotonic_ns();
        while monotonic_ns() < used + 2_000_000 {
            core::hint::spin_loop();
        }
        for _ in 0..3 {
            dst_gc::exception_came(net);
        }
        if route::lookup_in(net, &far, None) != through(router) {
            return Err("above gc_thresh, nothing is collected");
        }
        sysctl::set(net, NetKey::RouteGcThresh, 1024);
        sysctl::set(net, NetKey::RouteGcInterval, 0);
        if !redirect() || route::lookup_in(net, &far, None) != through(router) {
            return Err("a redirect outlives gc_interval");
        }
        let gone = || {
            told(net, GROUP, || {
                iface::set_link_state(NAME, false);
            })
            .len()
        };
        let heard = gone();
        iface::set_link_state(NAME, true);
        add_default();
        sysctl::set(net, NetKey::RouteSkipNotifyOnDevDown, 1);
        if heard == 0 || gone() != 0 {
            return Err("skip_notify_on_dev_down does not decide who hears");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", routes_keep_to_their_keys);

/// `icmpv6_rt_has_prefsrc`, `ip6_route_get_saddr`: an error about a packet for another host
/// has the source that the route to its sender prefers, as other packets by that route have,
/// and else the best one by the device that the packet came in on. A route prefers no address
/// that the host has no longer.
fn packets_have_the_source_that_their_route_prefers() -> TestResult {
    const NAMES: [&str; 2] = ["v6net-src0", "v6net-src1"];
    with_net(0x7636_0033, &NAMES, |net| {
        let error_to = |sender: [u8; 16]| -> Option<[u8; 16]> {
            crate::icmp_limit::__reset_for_test();
            let about = packet(sender, global(9, 9), 17, &[7; 20]);
            let kind = Icmp6ErrorKind::TimeExceeded(0);
            crate::ip_forward::ip6_forward_error(net, NAMES[0], &about, kind, 0);
            sent().pop()?.get(8..24)?.try_into().ok()
        };
        let echo_to = |to: [u8; 16]| -> Option<[u8; 16]> {
            let _ = ipv6_stack::send_echo_request_in(net, NAMES[0], to, 7, 1, b"narf");
            sent().pop()?.get(8..24)?.try_into().ok()
        };
        let (near, own, other) = (global(0, 2), global(0, 1), global(1, 1));
        if error_to(near) != Some(own) || echo_to(near) != Some(own) {
            return Err("a packet has not the address of its device");
        }
        // The error leaves by the other device, but the packet did not come in there.
        neighbour(net, NAMES[0], global(0, 3));
        let by_first = addrs::source_for(net, NAMES[0], &global(1, 2));
        if by_first.is_none() || error_to(global(1, 2)) != by_first {
            return Err("the device that a packet came in on does not choose the source");
        }
        let to_sender = route::Route {
            prefix: near,
            prefix_len: 128,
            gateway: None,
            iface: NAMES[0].into(),
            metric: 1024,
            valid_deadline_ns: 0,
            protocol: route::RTPROT_BOOT,
            pref: route::PREF_MEDIUM,
        };
        let share = route::Share {
            kind: crate::netlink_route::RTN_UNICAST,
            weight: 1,
            metrics: Default::default(),
            prefsrc: Some(other),
        };
        let (main, create) = (crate::route::TABLE_MAIN, crate::netlink_route::NLM_F_CREATE);
        if route::insert_share_in(net, main, share, to_sender, create, true).is_err() {
            return Err("the route was refused");
        }
        if error_to(near) != Some(other) || echo_to(near) != Some(other) {
            return Err("a packet has not the source that its route prefers");
        }
        if error_to(global(0, 3)) != Some(own) {
            return Err("the source of one route is that of another");
        }
        addrs::remove_in(net, NAMES[1], &other);
        if error_to(near) != Some(own) || echo_to(near) != Some(own) {
            return Err("a route prefers an address that is gone");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_net",
    packets_have_the_source_that_their_route_prefers
);

/// `icmp6_send`, `icmpv6_route_lookup`: whoever sent a packet from where no route leads
/// hears of no error about it, and hears again once there is a route.
fn an_error_needs_a_route_to_the_sender() -> TestResult {
    const NAME: &str = "v6net-noway";
    with_net(0x7636_0034, &[NAME], |net| {
        let far = global(9, 9);
        let errors = || {
            crate::icmp_limit::__reset_for_test();
            let about = packet(far, global(0, 1), 17, &[7; 20]);
            let kind = Icmp6ErrorKind::DestinationUnreachable(4);
            let told = ipv6_stack::send_icmp6_error_in(net, NAME, global(0, 1), kind, &about);
            (told, sent_to())
        };
        let lost = || counter(net, None, "Ip6OutNoRoutes");
        let before = lost();
        let unreachable = Err(ipv6_stack::Icmp6SendError::NetworkUnreachable);
        if errors() != (unreachable, Vec::new()) || lost() != before + 1 {
            return Err("an error left without a route");
        }
        let way = route::Route {
            prefix: global(9, 0),
            prefix_len: 64,
            gateway: Some(global(0, 2)),
            iface: NAME.into(),
            metric: 1024,
            valid_deadline_ns: 0,
            protocol: route::RTPROT_BOOT,
            pref: route::PREF_MEDIUM,
        };
        route::add_in(net, way);
        let (told, frames) = errors();
        if told.is_err() || !matches!(&frames[..], [(PEER_MAC, error)] if error[24..40] == far) {
            return Err("an error does not take the route to the sender");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", an_error_needs_a_route_to_the_sender);

/// `ip6_default_advmss`: the offered MSS is what the device has room for, and no less
/// than `min_adv_mss`.
fn the_offered_mss_has_a_floor() -> TestResult {
    const NAME: &str = "v6net-mss";
    with_net(0x7636_0024, &[NAME], |net| {
        let offered = || {
            let mtu = crate::ipv6::conf::mtu(&iface::lookup_in(net, NAME)?);
            Some(crate::tcp::dst::default_advmss6(net, mtu))
        };
        if offered() != Some(1440) {
            return Err("the MSS is not that of the device");
        }
        sysctl::set(net, NetKey::RouteMinAdvMss, 4000);
        if offered() != Some(4000) {
            return Err("the MSS is below min_adv_mss");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_net", the_offered_mss_has_a_floor);
