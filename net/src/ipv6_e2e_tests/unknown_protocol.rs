// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/ip6_input.c (ip6_protocol_deliver_rcu) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! IPv6 packets of a protocol that nobody here speaks.

use super::*;
use crate::pkt_ipv6::NEXT_HEADER_DESTINATION_OPTIONS;

/// `ip6_protocol_deliver_rcu`: the sender of a packet of an unknown protocol is told where in
/// the packet its number is, also behind destination options, but not of a packet that has
/// nothing behind its header.
fn smoke_v6_an_unknown_protocol_is_told_of() -> TestResult {
    const IFACE: &str = "v6e2e-unknown";
    const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7f, 0x01];
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7f, 0x99];
    const PEER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7f, 0x99];
    const EXPERIMENT: u8 = 253;
    const NOTHING: u8 = 59;

    reset_v6(IFACE, MAC);
    let own = addrs::link_local_from_mac(MAC);
    slaac::link_local(IFACE, MAC, 0);
    slaac::dad_passed(IFACE, &own);
    seed_peer(IFACE, PEER, PEER_MAC);
    crate::icmp_limit::__reset_for_test();
    let answers = |next_header: u8, body: &[u8]| {
        let ip = Ipv6Header {
            version: 6,
            payload_length: body.len() as u16,
            next_header,
            hop_limit: 64,
            src_ip: PEER,
            dst_ip: own,
            ..Default::default()
        };
        let mut packet = ip.encode().to_vec();
        packet.extend_from_slice(body);
        drain_v6();
        ipv6_stack::rx_frame(IFACE, &packet);
        let sent = drain_v6();
        let sent = sent.iter().filter_map(|frame| decode_v6_frame(frame));
        // Reports about groups may leave meanwhile.
        let sent = sent.filter(|(_, _, ip, _)| ip.dst_ip == PEER);
        // The type, the code and the place, and whether the rest is as it is to be.
        sent.map(|(to, _, ip, body)| {
            let sound = to == PEER_MAC
                && (ip.src_ip, ip.dst_ip) == (own, PEER)
                && icmp6_checksum_ok(ip.src_ip, ip.dst_ip, &body)
                && body.get(8..) == Some(&packet[..]);
            (sound, body.first_chunk::<8>().copied().unwrap_or_default())
        })
        .collect::<Vec<_>>()
    };
    let told = answers(EXPERIMENT, b"unknown.");
    let options = [EXPERIMENT, 0, 1, 4, 0, 0, 0, 0, b'n', b'a', b'r', b'f'];
    let behind = answers(NEXT_HEADER_DESTINATION_OPTIONS, &options);
    let nothing = answers(NOTHING, &[]);
    iface::unregister(IFACE);

    let names = |answers: &[(bool, [u8; 8])], place: u8| match answers {
        [(true, [4, 1, _, _, rest @ ..])] => *rest == [0, 0, 0, place],
        _ => false,
    };
    if !names(&told, 6) {
        return TestResult::Fail("the sender is not told of the number in the IPv6 header");
    }
    if !names(&behind, 40) {
        return TestResult::Fail("the sender is not told of the number in the options");
    }
    if !nothing.is_empty() {
        return TestResult::Fail("a packet with nothing behind its header has an answer");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_an_unknown_protocol_is_told_of);
