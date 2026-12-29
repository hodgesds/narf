// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which UDP datagrams have their checksum looked at as they arrive (`udp4_csum_init`,
//! `udp6_csum_init` and `udp_queue_rcv_one_skb` of Linux v7.4). What a program sees of the
//! others is in `userspace/udp_rcv`.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::pkt::IP_PROTO_UDP;
use crate::udp_rx::{encap_is_right, length_of, UdpSum, CHECKSUM_BREAK};

/// The ends of a datagram, of either family.
const ENDS4: [[u8; 4]; 2] = [[192, 0, 2, 1], [192, 0, 2, 2]];
const ENDS6: [[u8; 16]; 2] = [[0x20; 16], [0x3f; 16]];

/// An IP packet with a datagram of `len` bytes behind the header, whose length comes too. Its
/// checksum has the bits `wrong` the other way round.
fn packet(ipv6: bool, len: usize, wrong: u16) -> (Vec<u8>, usize) {
    let mut datagram: Vec<u8> = (0..len).map(|at| at as u8).collect();
    datagram[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    datagram[6..8].fill(0);
    let sum = if ipv6 {
        crate::pkt_ipv6::pseudo_checksum(ENDS6[0], ENDS6[1], IP_PROTO_UDP, &datagram)
    } else {
        crate::pkt_tcp::ipv4_pseudo_checksum_proto(ENDS4[0], ENDS4[1], IP_PROTO_UDP, &datagram)
    };
    datagram[6..8].copy_from_slice(&(sum ^ wrong).to_be_bytes());
    let mut packet;
    if ipv6 {
        packet = alloc::vec![0; 8];
        packet[0] = 0x60;
        packet.extend_from_slice(ENDS6.as_flattened());
    } else {
        packet = alloc::vec![0; 12];
        packet[0] = 0x45;
        packet.extend_from_slice(ENDS4.as_flattened());
    }
    let header = packet.len();
    packet.extend_from_slice(&datagram);
    (packet, header)
}

/// `__skb_checksum_validate_complete`: up to `CHECKSUM_BREAK` bytes at once, more later, and
/// once is enough.
fn the_checksum_of_a_long_datagram_waits() -> TestResult {
    for ipv6 in [false, true] {
        for (len, wrong) in [(CHECKSUM_BREAK, 0), (CHECKSUM_BREAK, 4)] {
            let (packet, at) = packet(ipv6, len, wrong);
            let known = UdpSum::init(pseudo(ipv6, len), &packet[at..]);
            if known != (wrong == 0).then_some(UdpSum::Right) {
                return TestResult::Fail("the checksum of a short datagram is not looked at");
            }
        }
        for (len, wrong) in [(CHECKSUM_BREAK + 1, 0), (CHECKSUM_BREAK + 1, 4), (1400, 4)] {
            let (packet, at) = packet(ipv6, len, wrong);
            let Some(mut sum) = UdpSum::init(pseudo(ipv6, len), &packet[at..]) else {
                return TestResult::Fail("the checksum of a long datagram does not wait");
            };
            let before = sum;
            let right = sum.is_right(&packet[at + 8..]);
            if before == UdpSum::Right || right != (wrong == 0) || (sum == UdpSum::Right) != right {
                return TestResult::Fail("a checksum that waited is not found right or wrong");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", the_checksum_of_a_long_datagram_waits);

fn pseudo(ipv6: bool, len: usize) -> u16 {
    if ipv6 {
        crate::udp_rx::pseudo6(ENDS6[0], ENDS6[1], len)
    } else {
        crate::udp_rx::pseudo4(ENDS4[0], ENDS4[1], len)
    }
}

/// "Verify checksum before giving to encap", in a packet of either family. Over IPv4 there may
/// be none.
fn a_tunnel_gets_right_datagrams_alone() -> TestResult {
    for ipv6 in [false, true] {
        let (right, at) = packet(ipv6, 300, 0);
        let (wrong, _) = packet(ipv6, 300, 4);
        let mut none = right.clone();
        none[at + 6..at + 8].fill(0);
        if !encap_is_right(&right, at) || encap_is_right(&wrong, at) {
            return TestResult::Fail("a tunnel gets a wrong datagram, or not a right one");
        }
        if encap_is_right(&none, at) == ipv6 {
            return TestResult::Fail("a datagram without a checksum is for IPv4 alone");
        }
        if length_of(&right[at..]) != Some(300) || length_of(&right[at..at + 299]).is_some() {
            return TestResult::Fail("a datagram that is cut short is taken");
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", a_tunnel_gets_right_datagrams_alone);
