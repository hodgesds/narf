// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What is done about extension headers (net/ipv6/exthdrs.c, ip6_input.c): each test has a
//! network namespace of its own ([`with_net`]).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv6_net::{self as sysctl, NetKey};

use crate::ipv6::{addrs, icmp_limit};
use crate::ipv6_net_tests::{echo, global, icmp_type, packet, sent, with_net};
use crate::ipv6_stack;

/// An echo request to `to` that has the headers `headers` in front. `first` is the number
/// of the first one.
fn behind(to: [u8; 16], first: u8, headers: &[u8]) -> Vec<u8> {
    let from = global(0, 2);
    let mut body = headers.to_vec();
    body.extend_from_slice(&echo(from, to)[40..]);
    packet(from, to, first, &body)
}

/// What this host answers `packet` with: the type of a message, and, for an error, its code
/// and its pointer.
fn answer(net: u64, name: &str, packet: &[u8]) -> Option<(u8, u8, u32)> {
    crate::icmp_limit::__reset_for_test();
    icmp_limit::__reset_for_test();
    let _ = ipv6_stack::rx_frame_csum(net, name, packet, false);
    let answers = sent();
    let answer = answers.first()?;
    let kind = icmp_type(answer)?;
    if kind == 129 {
        return Some((kind, 0, 0));
    }
    let pointer = answer.get(44..48)?;
    let pointer = u32::from_be_bytes([pointer[0], pointer[1], pointer[2], pointer[3]]);
    Some((kind, answer[41], pointer))
}

const ANSWERED: Option<(u8, u8, u32)> = Some((129, 0, 0));

/// `ipv6_frag_rcv`, `ip6_frag_queue`: the sender is told of a fragment that cannot be part
/// of a packet, and of a first one without all headers.
fn fragments_that_fit_nowhere_are_answered() -> TestResult {
    const NAME: &str = "v6ext-frag";
    with_net(0x7636_0094, &[NAME], |net| {
        let (from, ours) = (global(0, 2), global(0, 1));
        let fragment = |next: u8, word: u16, payload: &[u8]| {
            let mut body = alloc::vec![next, 0];
            body.extend_from_slice(&word.to_be_bytes());
            body.extend_from_slice(&[0, 0, 0, 9]);
            body.extend_from_slice(payload);
            answer(net, NAME, &packet(from, ours, 44, &body))
        };
        if fragment(17, 0xfff8, &[0; 16]) != Some((4, 0, 42)) {
            return Err("the sender of a fragment past the longest packet is not told");
        }
        if fragment(17, 8 | 1, &[0; 12]) != Some((4, 0, 4)) {
            return Err("the sender of a fragment that ends anywhere is not told");
        }
        // A TCP header has 20 bytes; the 4 options in front of a UDP header take 8.
        for (next, payload) in [(6u8, &[0; 16][..]), (60, &[17, 0, 1, 4, 0, 0, 0, 0][..])] {
            if fragment(next, 1, payload) != Some((4, 3, 0)) {
                return Err("the sender of a fragment without all headers is not told");
            }
        }
        if fragment(17, 1, &[0; 8]).is_some() {
            return Err("a first fragment with all headers is refused");
        }
        let cut = packet(from, ours, 44, &[17, 0, 0, 1]);
        if answer(net, NAME, &cut) != Some((4, 0, 40)) {
            return Err("the sender of half a fragment header is not told");
        }
        // Together a packet with a Fragment header.
        let mut first = alloc::vec![44, 0, 0, 1, 0, 0, 0, 10, 17, 0, 0, 1, 0, 0, 0, 11];
        first.extend_from_slice(&[0; 8]);
        let mut last = alloc::vec![44, 0, 0, 16, 0, 0, 0, 10];
        last.extend_from_slice(&[0; 8]);
        let told = [first, last].map(|body| answer(net, NAME, &packet(from, ours, 44, &body)));
        if told != [None, Some((4, 0, 40))] {
            return Err("the sender of a fragment of a fragment is not told");
        }
        if ipv6_stack::reassembly_usage_in(net).0 != 1 {
            return Err("a fragment that fits nowhere is kept");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_exthdrs", fragments_that_fit_nowhere_are_answered);

/// `ipv6_frag_rcv`: the Fragment header of a packet in one piece stays, so that an error about
/// what is behind it says where that is in the packet as it was sent, and quotes all of it.
fn errors_count_the_header_of_a_whole_fragment() -> TestResult {
    const NAME: &str = "v6ext-whole";
    with_net(0x7636_0095, &[NAME], |net| {
        let ours = global(0, 1);
        // The number of a protocol that nobody has is the first byte of that header, and an
        // unknown option that is to be told of the third behind it.
        let nobody = behind(ours, 44, &[253, 0, 0, 0, 0, 0, 0, 7]);
        if answer(net, NAME, &nobody) != Some((4, 1, 40)) {
            return Err("the number in the Fragment header is not what an error points to");
        }
        let option = [60, 0, 0, 0, 0, 0, 0, 7, 58, 0, 0x9e, 4, 0, 0, 0, 0];
        let option = behind(ours, 44, &option);
        crate::icmp_limit::__reset_for_test();
        icmp_limit::__reset_for_test();
        let _ = ipv6_stack::rx_frame_csum(net, NAME, &option, false);
        let told = sent();
        let told = told.first().ok_or("an unknown option is not answered")?;
        if told
            .get(40..48)
            .is_none_or(|h| h[..2] != [4, 2] || h[4..] != [0, 0, 0, 50])
        {
            return Err("an error does not count the Fragment header in front");
        }
        if told.get(48..) != Some(&option[..]) {
            return Err("an error quotes the packet without its Fragment header");
        }
        let whole = behind(ours, 44, &[58, 0, 0, 0, 0, 0, 0, 7]);
        if answer(net, NAME, &whole) != ANSWERED {
            return Err("a packet in one piece with a Fragment header is not taken");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_exthdrs",
    errors_count_the_header_of_a_whole_fragment
);

/// `ip6_parse_tlv`, `ip6_tlvopt_unknown`: the upper bits of an unknown option say what is
/// done, padding says nothing, and `net.ipv6.max_*` limit how many options there are and how
/// long they are.
fn options_are_looked_at() -> TestResult {
    const NAME: &str = "v6ext-opt";
    const GROUP: [u8; 16] = addrs::ALL_NODES_MULTICAST;
    const PROBLEM: Option<(u8, u8, u32)> = Some((4, 2, 42));
    with_net(0x7636_0061, &[NAME], |net| {
        let ours = global(0, 1);
        // For every hop, and for the destination.
        for first in [0u8, 60] {
            let with = |to: [u8; 16], options: [u8; 6]| {
                let mut header = [58, 0, 0, 0, 0, 0, 0, 0];
                header[2..].copy_from_slice(&options);
                answer(net, NAME, &behind(to, first, &header))
            };
            let unknown = |to, bits: u8| with(to, [bits | 0x1e, 4, 1, 2, 3, 4]);
            if unknown(ours, 0) != ANSWERED {
                return Err("an option that may be passed over is not");
            }
            if unknown(ours, 0x40).is_some() {
                return Err("an option that is to have the packet dropped has not");
            }
            if unknown(ours, 0x80) != PROBLEM || unknown(GROUP, 0x80) != PROBLEM {
                return Err("the sender of an unknown option is not told");
            }
            if unknown(ours, 0xc0) != PROBLEM || unknown(GROUP, 0xc0).is_some() {
                return Err("the sender to a group is told of an unknown option");
            }
            if with(ours, [1, 4, 0, 0, 0, 0]) != ANSWERED
                || with(ours, [1, 4, 0, 0, 9, 0]).is_some()
                || with(ours, [1, 5, 0, 0, 0, 0]).is_some()
            {
                return Err("padding is not looked at");
            }
            let (number, length) = match first {
                0 => (NetKey::MaxHbhOptsNumber, NetKey::MaxHbhLength),
                _ => (NetKey::MaxDstOptsNumber, NetKey::MaxDstOptsLength),
            };
            let two = [0x1e, 1, 0, 0x1e, 1, 0];
            for (key, v, two_pass, unknown_passes) in [
                (number, 2, true, true),
                (number, 1, false, true),
                (number, -2, false, false),
                (length, 7, false, false),
                (length, 8, true, true),
            ] {
                sysctl::set(net, number, 8);
                sysctl::set(net, key, v);
                if (with(ours, two) == ANSWERED) != two_pass
                    || (unknown(ours, 0) == ANSWERED) != unknown_passes
                {
                    return Err("the keys do not limit the options");
                }
            }
            sysctl::set(net, number, 8);
            if with(ours, [1, 1, 0, 5, 1, 0]) == ANSWERED && first == 0 {
                return Err("a Router Alert of another length is taken");
            }
        }
        // `ipv6_hop_jumbo`: 1280 bytes need none.
        let jumbo = behind(ours, 0, &[58, 0, 194, 4, 0, 0, 5, 0]);
        if answer(net, NAME, &jumbo) != Some((4, 0, 44)) {
            return Err("a jumbo payload that is none is taken");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_exthdrs", options_are_looked_at);

/// `ip6_protocol_deliver_rcu`: headers follow each other in any order, a header that nobody
/// knows is told of with where it is named, and a source route of a type that this host does
/// not follow is one only while something of it is left.
fn headers_are_followed_to_the_protocol() -> TestResult {
    const NAME: &str = "v6ext-hdr";
    with_net(0x7636_0062, &[NAME], |net| {
        let hears =
            |first: u8, headers: &[u8]| answer(net, NAME, &behind(global(0, 1), first, headers));
        // Destination options, a fragment that is a whole packet, and options in that.
        let chain = [
            44, 0, 1, 4, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 58, 0, 1, 4, 0, 0, 0, 0,
        ];
        if hears(60, &chain) != ANSWERED {
            return Err("the headers are not followed to the echo request");
        }
        if hears(253, &[]) != Some((4, 1, 6))
            || hears(60, &[253, 0, 1, 4, 0, 0, 0, 0]) != Some((4, 1, 40))
        {
            return Err("nobody is told where an unknown header is named");
        }
        if hears(59, &[]).is_some() {
            return Err("a packet without a protocol is answered");
        }
        // Options for every hop come first, or are not known.
        let late = [0, 0, 1, 4, 0, 0, 0, 0, 58, 0, 1, 4, 0, 0, 0, 0];
        if hears(60, &late) != Some((4, 1, 40)) {
            return Err("options for every hop are taken behind other headers");
        }
        // Type 0, with a segment left and with none.
        let mut route = [0u8; 24];
        (route[0], route[1], route[3]) = (58, 2, 1);
        if hears(43, &route) != Some((4, 0, 42)) {
            return Err("a type 0 routing header is not refused");
        }
        route[3] = 0;
        if hears(43, &route) != ANSWERED {
            return Err("a routing header that has nothing left is not passed over");
        }
        // Type 2, for which IPsec has no state.
        (route[2], route[3]) = (2, 1);
        if hears(43, &route).is_some() {
            return Err("a home address is taken that nobody knows");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_exthdrs", headers_are_followed_to_the_protocol);

/// `nf_ct_frag6_gather`: with connections tracked, a datagram of fragments is put together
/// before anything looks at it. One that begins with options for every hop, or with less
/// than their header, is for a protocol that nobody has, as it is without tracking.
fn datagrams_do_not_begin_with_options_for_every_hop() -> TestResult {
    const NAME: &str = "v6ext-track";
    with_net(0x7636_0097, &[NAME], |net| {
        let (from, ours) = (global(0, 2), global(0, 1));
        let whole = |id: u8, payload: &[u8]| {
            let mut body = alloc::vec![0, 0, 0, 0, 0, 0, 0, id];
            body.extend_from_slice(payload);
            packet(from, ours, 44, &body)
        };
        let options = [58, 0, 1, 4, 0, 0, 0, 0];
        if answer(net, NAME, &whole(1, &options)) != Some((4, 1, 40)) {
            return Err("options for every hop are taken behind a Fragment header");
        }
        if !crate::netlink_nft_tests::read_state(net) {
            return Err("no rule reads the state of connections");
        }
        for (id, payload) in [(2, &options[..]), (3, &options[..1]), (4, &options[..0])] {
            // Without its Fragment header, it is the IPv6 one that names the protocol.
            if answer(net, NAME, &whole(id, payload)) != Some((4, 1, 6)) {
                return Err("a datagram that begins with options for every hop is taken");
            }
        }
        // Those in front of the Fragment header stay what they are.
        let mut first = alloc::vec![44, 0, 1, 4, 0, 0, 0, 0, 58, 0, 0, 0, 0, 0, 0, 5];
        first.extend_from_slice(&echo(from, ours)[40..]);
        if answer(net, NAME, &packet(from, ours, 0, &first)) != ANSWERED {
            return Err("options for every hop in front of a fragment are not passed over");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_exthdrs",
    datagrams_do_not_begin_with_options_for_every_hop
);
