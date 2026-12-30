// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What is counted of IPv4 packets (net/ipv4/ip_input.c, ip_output.c, ip_forward.c of v7.4).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv4_conf::{self, Key};

use crate::arp_cache;
use crate::arp_neigh_tests::{sent4, with_net4, MAC, PEER};
use crate::ip_mib::{self, Ip};
use crate::pkt::{ip_checksum, write_eth_header, ETHERTYPE_IPV4, ETH_HDR_LEN, IPV4_HDR_LEN};

const NET: u64 = 0x7636_00d1;
const DEV: &str = "v4mib-a";
const OURS: [u8; 4] = [10, 78, 0, 1];
const OTHER: [u8; 4] = [10, 78, 0, 2];
const FAR: [u8; 4] = [203, 0, 113, 9];

/// A frame with a UDP datagram to port 9 of `to`, with the type of service `tos`, whose header
/// `change` has a hand in before its checksum is made.
fn frame(to: [u8; 4], tos: u8, change: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut frame = alloc::vec![0; ETH_HDR_LEN + 28];
    let _ = write_eth_header(&mut frame, MAC, PEER, ETHERTYPE_IPV4);
    let packet = &mut frame[ETH_HDR_LEN..];
    packet[..4].copy_from_slice(&[0x45, tos, 0, 28]);
    packet[8..10].copy_from_slice(&[64, 17]);
    packet[12..16].copy_from_slice(&OTHER);
    packet[16..20].copy_from_slice(&to);
    // From port 7 to port 9, without a checksum.
    packet[20..28].copy_from_slice(&[0, 7, 0, 9, 0, 8, 0, 0]);
    change(packet);
    let sum = ip_checksum(&packet[..IPV4_HDR_LEN]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    frame
}

/// What the namespace counts of `wanted` when `frame` comes in is what `wanted` says.
fn counts(mut frame: Vec<u8>, wanted: &[(Ip, u64)]) -> bool {
    let before: Vec<u64> = wanted.iter().map(|(ip, _)| ip_mib::get(NET, *ip)).collect();
    crate::tcp_stack::rx_handler(DEV, &mut frame);
    let after = wanted.iter().map(|(ip, _)| ip_mib::get(NET, *ip));
    let more = after.zip(before).map(|(after, before)| after - before);
    more.eq(wanted.iter().map(|(_, n)| *n))
}

/// `ip_rcv_core`, `ip_error`, `ip_forward`, `ip_protocol_deliver_rcu`, `__ip_local_out`,
/// `ip_finish_output2`: each namespace counts its packets where v7.4 does.
fn packets_are_counted_on_their_way() -> TestResult {
    with_net4(NET, &[DEV], || {
        arp_cache::insert(DEV, OTHER, PEER);
        ipv4_conf::set_device(DEV, Key::Forwarding, 0);
        // Its sender hears that nobody has the port: 28 bytes, quoted behind 28 others.
        let delivered = [
            (Ip::InReceives, 1),
            (Ip::InOctets, 28),
            (Ip::InEct0Pkts, 1),
            (Ip::InNoEctPkts, 0),
            (Ip::InDelivers, 1),
            (Ip::OutRequests, 1),
            (Ip::OutTransmits, 1),
            (Ip::OutOctets, 56),
            (Ip::OutMcastPkts, 0),
        ];
        if !counts(frame(OURS, 2, |_| ()), &delivered) {
            return Err("a datagram for this host and its answer are not counted");
        }
        let mut damaged = frame(OURS, 0, |_| ());
        damaged[ETH_HDR_LEN + 10] ^= 1;
        let refused = [
            (Ip::InCsumErrors, 1),
            (Ip::InHdrErrors, 1),
            (Ip::InDelivers, 0),
        ];
        if !counts(damaged, &refused) {
            return Err("a header with a wrong checksum is not counted");
        }
        let short = frame(OURS, 0, |packet| packet[3] = 200);
        if !counts(short, &[(Ip::InTruncatedPkts, 1), (Ip::InHdrErrors, 0)]) {
            return Err("a packet that is not all there is not counted");
        }
        let missed = [
            (Ip::InAddrErrors, 1),
            (Ip::InNoRoutes, 0),
            (Ip::InReceives, 1),
        ];
        if !counts(frame(FAR, 0, |_| ()), &missed) {
            return Err("a packet for another host is not counted by one that is no router");
        }
        ipv4_conf::set_device(DEV, Key::Forwarding, 1);
        let lost = [
            (Ip::InAddrErrors, 0),
            (Ip::InNoRoutes, 1),
            (Ip::ForwDatagrams, 0),
        ];
        if !counts(frame(FAR, 0, |_| ()), &lost) {
            return Err("a packet that no route is for is not counted");
        }
        let old = frame(FAR, 0, |packet| packet[8] = 1);
        if !counts(old, &[(Ip::InHdrErrors, 1), (Ip::InNoRoutes, 0)]) {
            return Err("a packet at the end of its hops is not counted");
        }
        let near = frame([10, 78, 0, 3], 0, |_| ());
        if !counts(near, &[(Ip::ForwDatagrams, 1), (Ip::InDelivers, 0)]) {
            return Err("a packet that is passed on is not counted");
        }
        let _ = sent4();
        let line = ip_mib::extended(NET);
        if line[12] != 1 || line[1] != 1 || ip_mib::get(NET + 1, Ip::InReceives) != 0 {
            return Err("the counters are not those of the namespace");
        }
        Ok(())
    })
}
kernel_test_in!("net/ip-input", packets_are_counted_on_their_way);

/// A device whose queue takes nothing.
fn refuses(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Err(())
}

/// `ip_send_skb`, `__ip_append_data`, `ip_rcv_options`: what does not get out, and what there
/// is no memory for, counts.
fn what_is_lost_here_is_counted() -> TestResult {
    use crate::iface;
    use crate::packet_memory::without_memory_for;
    use crate::udp_sock::{udp_send_from, SocketAddrV4, UdpOptions};
    const FULL: &str = "v4mib-full";
    const BEHIND: [u8; 4] = [10, 79, 0, 2];
    let send = |to, len: usize| {
        let before = ip_mib::get(NET, Ip::OutDiscards);
        let to = SocketAddrV4::new(to, 9);
        let data = alloc::vec![7; len];
        let sent = udp_send_from(NET, 40_381, to, &data, &UdpOptions::default(), None);
        (
            sent.is_ok(),
            ip_mib::get(NET, Ip::OutDiscards) - before,
            sent4().len(),
        )
    };
    let run = || {
        arp_cache::insert(DEV, OTHER, PEER);
        arp_cache::insert(FULL, BEHIND, PEER);
        if send(OTHER, 37) != (true, 0, 1) {
            return Err("setup: a datagram did not leave");
        }
        if send(BEHIND, 37) != (false, 1, 0) {
            return Err("a datagram that the device refuses is not counted");
        }
        let whole = ETH_HDR_LEN + IPV4_HDR_LEN + 8 + 37;
        if without_memory_for(whole, || send(OTHER, 37)) != (false, 1, 0) {
            return Err("a datagram without memory is not counted");
        }
        if crate::udp_rx::mib_in(NET).sndbuf_errors != 2 {
            return Err("SndbufErrors does not count what there was no room for");
        }
        // 24 bytes of header with options that say nothing, and 41 of a datagram.
        let mut frame = alloc::vec![0; ETH_HDR_LEN + 65];
        let _ = write_eth_header(&mut frame, MAC, PEER, ETHERTYPE_IPV4);
        let packet = &mut frame[ETH_HDR_LEN..];
        packet[..4].copy_from_slice(&[0x46, 0, 0, 65]);
        packet[8..10].copy_from_slice(&[64, 17]);
        packet[12..16].copy_from_slice(&OTHER);
        packet[16..20].copy_from_slice(&OURS);
        packet[20..32].copy_from_slice(&[1, 1, 1, 0, 0, 7, 0, 9, 0, 41, 0, 0]);
        let sum = ip_checksum(&packet[..24]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        let lost = [(Ip::InDiscards, 1), (Ip::InDelivers, 0)];
        let taken = [(Ip::InDiscards, 0), (Ip::InDelivers, 1)];
        let is_lost = without_memory_for(65, || counts(frame.clone(), &lost));
        if !is_lost || !counts(frame, &taken) {
            return Err("a packet with options that there is no memory for is not counted");
        }
        Ok(())
    };
    with_net4(NET, &[DEV], || {
        iface::register(FULL, MAC, refuses);
        iface::set_net_ns(FULL, NET);
        iface::set_link_state(FULL, true);
        iface::add_addr(FULL, [10, 79, 0, 1], 24);
        let _ = sent4();
        let outcome = run();
        iface::unregister(FULL);
        outcome
    })
}
kernel_test_in!("net/ip-input", what_is_lost_here_is_counted);
