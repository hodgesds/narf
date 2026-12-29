// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/raw.c (raw_v4_input, raw_sock_seq_show), net/ipv6/raw.c
// (ipv6_raw_deliver, rawv6_rcv_skb), net/core/sock.c (__sock_queue_rcv_skb) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What raw sockets tell of the packets that they had to drop.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::ipv6::icmp6_sock::{self, Icmp6Rx};
use narf_net::ipv6::raw::Received;
use narf_net::pkt::EthHeader;

type Outcome = Result<(), &'static str>;

/// "Use for experimentation and testing".
const PROTOCOL: u8 = 253;
const OURS: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0xd1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const PEER: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0xd1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn packet_of_ipv4(ns: u64) {
    let mut packet = [0; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[8] = 64;
    packet[9] = PROTOCOL;
    packet[12..16].copy_from_slice(&[192, 0, 2, 0xd2]);
    packet[16..20].copy_from_slice(&[192, 0, 2, 0xd1]);
    let checksum = narf_net::pkt::ip_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    let eth = EthHeader {
        dst: [0; 6],
        src: [0; 6],
        ethertype: narf_net::pkt::ETHERTYPE_IPV4,
    };
    let _ = inet_raw::deliver(ns, "", &eth, &packet);
}

fn packet_of_ipv6(ns: u64) {
    let _ = inet6_raw::deliver(&Received {
        net_ns_id: ns,
        iface: "",
        source: PEER,
        destination: OURS,
        protocol: PROTOCOL,
        hop_limit: 64,
        traffic_class: 0,
        body: &[0; 8],
    });
}

/// An unreachable that quotes nothing.
fn message_of_icmpv6(ns: u64) {
    icmp6_sock::deliver(ns, &Icmp6Rx::between(PEER, OURS), &[1, 0, 0, 0, 0, 0, 0, 0]);
}

/// What `/proc/net/raw` or `raw6` has in the last column.
fn drops_in_proc(socket: &SocketFile, ns: u64) -> Option<u32> {
    let inode = socket.inode.ino;
    let of_ipv4 = proc_sockets::raw4_snapshot_in(ns);
    let of_ipv6 = proc_sockets::raw6_snapshot_in(ns);
    let mut rows = of_ipv4.iter().map(|row| (row.inode, row.drops));
    let mut rows6 = of_ipv6.iter().map(|row| (row.inode, row.drops));
    let row = rows.find(|row| row.0 == inode);
    row.or_else(|| rows6.find(|row| row.0 == inode))
        .map(|row| row.1)
}

/// A socket of `domain` and `protocol`, whose receive buffer is full with one packet, gets
/// those that `arrives` makes.
fn drops_are_told(domain: u16, protocol: u32, arrives: fn(u64)) -> Outcome {
    let socket = SocketFile::with_protocol(domain, SOCK_RAW, protocol);
    let ns = socket.net_ns_id();
    let mut buf = [0; 64];
    let set = |rxq_ovfl| {
        {
            let mut options = socket.options.lock();
            options.rcvbuf = 1;
            options.ext.rxq_ovfl = rxq_ovfl;
        }
        // As after `setsockopt`.
        socket.raw6_moved();
    };
    set(false);
    for _ in 0..3 {
        arrives(ns);
    }
    let mut memory = [0; 36];
    let _ = socket.handle_getsockopt(SOL_SOCKET, sockopt::SO_MEMINFO, &mut memory);
    if memory[32..] != 2u32.to_ne_bytes() {
        return Err("SO_MEMINFO does not say how many packets had no room");
    }
    if drops_in_proc(&socket, ns) != Some(2) {
        return Err("/proc/net/raw or raw6 does not say how many packets had no room");
    }
    let mut receive = || {
        let received = socket.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        });
        let dropcount = match domain {
            AF_INET => socket.take_inet4_recv_ancillary().map(|rx| rx.dropcount),
            _ => socket.take_inet6_recv_ancillary().map(|rx| rx.dropcount),
        };
        matches!(received, SocketOpResult::Received { .. })
            .then_some(dropcount)
            .flatten()
    };
    if receive() != Some(0) || receive().is_some() {
        return Err("not the first packet alone was kept");
    }
    set(true);
    arrives(ns);
    if receive() != Some(2) {
        return Err("a packet does not say how many were dropped before it");
    }
    Ok(())
}

/// Lets a packet arrive in a network namespace.
type Arrival = fn(u64);

/// `sk_drops_inc`: a raw socket counts the packets for which its receive buffer had no room,
/// and keeps those that came first.
fn a_raw_socket_tells_what_it_dropped() -> TestResult {
    let kinds: [(u16, u32, Arrival); 3] = [
        (AF_INET, PROTOCOL.into(), packet_of_ipv4),
        (AF_INET6, PROTOCOL.into(), packet_of_ipv6),
        (AF_INET6, IPPROTO_ICMPV6, message_of_icmpv6),
    ];
    for (domain, protocol, arrives) in kinds {
        if let Err(why) = drops_are_told(domain, protocol, arrives) {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket-raw", a_raw_socket_tells_what_it_dropped);

/// A policy for IPsec that lets nothing of `family` in.
fn refusal(family: u16) -> Vec<u8> {
    use narf_net::xfrm::uapi::{Selector, UserpolicyInfo, USERPOLICY_INFO_LEN, XFRM_POLICY_BLOCK};
    let policy = UserpolicyInfo {
        sel: Selector {
            family,
            ..Default::default()
        },
        action: XFRM_POLICY_BLOCK,
        ..Default::default()
    };
    let mut bytes = alloc::vec![0; USERPOLICY_INFO_LEN];
    policy.write(&mut bytes);
    bytes
}

/// `raw_rcv`, `rawv6_rcv`: a packet that the policy of a raw socket does not let in is one that
/// was dropped. Without the policy the socket gets it.
fn a_packet_that_the_policy_refuses_is_a_drop() -> TestResult {
    use narf_net::xfrm::sock::{IPV6_XFRM_POLICY, IP_XFRM_POLICY};
    let kinds: [(u16, u32, i32, Arrival); 3] = [
        (AF_INET, PROTOCOL.into(), IP_XFRM_POLICY, packet_of_ipv4),
        (AF_INET6, PROTOCOL.into(), IPV6_XFRM_POLICY, packet_of_ipv6),
        (
            AF_INET6,
            IPPROTO_ICMPV6,
            IPV6_XFRM_POLICY,
            message_of_icmpv6,
        ),
    ];
    for (domain, protocol, option, arrives) in kinds {
        let socket = SocketFile::with_protocol(domain, SOCK_RAW, protocol);
        let ns = socket.net_ns_id();
        let receives = || {
            let mut buf = [0; 64];
            let received = socket.dispatch_op(SocketOp::Recv {
                buf: &mut buf,
                flags: 0,
            });
            matches!(received, SocketOpResult::Received { .. })
        };
        if socket.set_xfrm_policy(option, Some(&refusal(domain))) != Ok(()) {
            return TestResult::Fail("a raw socket takes no policy");
        }
        arrives(ns);
        if drops_in_proc(&socket, ns) != Some(1) || receives() {
            return TestResult::Fail("a raw socket gets what its policy refuses");
        }
        if socket.set_xfrm_policy(option, None) != Ok(()) {
            return TestResult::Fail("a raw socket keeps its policy");
        }
        arrives(ns);
        if drops_in_proc(&socket, ns) != Some(1) || !receives() {
            return TestResult::Fail("a raw socket without a policy does not get a packet");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket-raw",
    a_packet_that_the_policy_refuses_is_a_drop
);

/// `rawv6_rcv_skb`: a message with a wrong checksum is one that was dropped, but not for a
/// socket that has no checksum.
fn a_wrong_checksum_is_a_drop() -> TestResult {
    const NET: u64 = 0x7636_0d42;
    let rx = Icmp6Rx::between(PEER, OURS);
    let [checks, any] = [true, false].map(|checks| {
        let id = icmp6_sock::open_in(NET, 0);
        icmp6_sock::set_checks(id, checks);
        id
    });
    icmp6_sock::deliver_damaged(NET, &rx, &[1, 0, 0, 0, 0, 0, 0, 0]);
    let seen = [checks, any].map(|id| {
        let drops = icmp6_sock::queued_and_drops(id).1;
        let got = icmp6_sock::next_msg(id).is_some();
        icmp6_sock::close(id);
        (drops, got)
    });
    if seen != [(1, false), (0, true)] {
        return TestResult::Fail("a wrong checksum does not count as a drop where it is one");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/socket-raw", a_wrong_checksum_is_a_drop);
