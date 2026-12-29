// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Segment routing (net/ipv6/exthdrs.c, seg6.c, seg6_hmac.c): each test has a network
//! namespace of its own ([`with_net`]).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};

use crate::ipv6::seg6::push;
use crate::ipv6::{conf, icmp_limit, ndp, pneigh};
use crate::ipv6_conf_tests::attr;
use crate::ipv6_net_tests::{
    echo, global, icmp4_sent, icmp_type, packet, sent, with_net, PEER_MAC,
};
use crate::ipv6_stack;
use crate::netlink_generic::{self as genl, RequestContext};

const SEG6: u16 = 0x21;

/// Ask the generic netlink family `family` to do `command` as an administrator of the host,
/// or as nobody, and return the errno.
pub(crate) fn command(net: u64, family: u16, command: u8, attrs: &[u8], admin: bool) -> i32 {
    let mut request = Vec::new();
    request.extend_from_slice(&(20 + attrs.len() as u32).to_ne_bytes());
    request.extend_from_slice(&family.to_ne_bytes());
    // NLM_F_REQUEST, NLM_F_ACK.
    request.extend_from_slice(&5u16.to_ne_bytes());
    request.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, command, 1, 0, 0]);
    request.extend_from_slice(attrs);
    let context = context(net, admin);
    let replies = genl::build_replies_with_context(&request, Default::default(), context);
    let replies = replies.unwrap_or_default();
    // NLMSG_ERROR.
    let error = replies.iter().find(|m| m.get(4..6) == Some(&[2, 0][..]));
    let errno = error.and_then(|m| m.get(16..20));
    errno.map_or(i32::MIN, |e| -i32::from_ne_bytes([e[0], e[1], e[2], e[3]]))
}

pub(crate) fn context(net: u64, admin: bool) -> RequestContext<'static> {
    RequestContext {
        net_ns_id: net,
        init_net_admin: admin,
        net_admin: admin,
        ..RequestContext::default()
    }
}

/// A segment routing header in front of the protocol `next`: `left` of `segments`, the last
/// one first, are left. One that is `signed` has room for a signature with the key `7`.
fn route(next: u8, left: u8, segments: &[[u8; 16]], signed: bool) -> Vec<u8> {
    let count = segments.len() as u8;
    let len = count * 2 + if signed { 5 } else { 0 };
    let flags = if signed { 8 } else { 0 };
    let mut header = alloc::vec![next, len, 4, left, count - 1, flags, 0, 0];
    for segment in segments {
        header.extend_from_slice(segment);
    }
    if signed {
        header.extend_from_slice(&[5, 38, 0, 0, 0, 0, 0, 7]);
        header.extend_from_slice(&[0; 32]);
    }
    header
}

/// An echo request to the last segment on its way to `to`, behind `header`.
pub(crate) fn routed(to: [u8; 16], last: [u8; 16], header: &[u8]) -> Vec<u8> {
    let from = global(0, 2);
    let mut body = header.to_vec();
    body.extend_from_slice(&echo(from, last)[40..]);
    packet(from, to, 43, &body)
}

/// `ipv6_srh_rcv`: a packet goes from segment to segment, those of this host, those of
/// others, and what the last one takes out of it, where `seg6_enabled` of all devices and of
/// its own are on.
fn segments_are_followed() -> TestResult {
    const IN: &str = "v6seg-in";
    const OUT: &str = "v6seg-out";
    with_net(0x7636_0063, &[IN, OUT], |net| {
        let (ours, other, far) = (global(0, 1), global(1, 1), global(1, 2));
        let send = |packet: &[u8]| {
            crate::icmp_limit::__reset_for_test();
            icmp_limit::__reset_for_test();
            let _ = ipv6_stack::rx_frame_csum(net, IN, packet, false);
            sent()
        };
        let last = routed(ours, ours, &route(58, 0, &[ours, global(5, 5)], false));
        sysctl::set_device_in(net, IN, Key::Seg6Enabled, 1);
        if !send(&last).is_empty() {
            return Err("segments are followed although not all devices do");
        }
        sysctl::set_all(net, Key::Seg6Enabled, 1);
        let from = |packets: &[Vec<u8>], source: [u8; 16]| matches!(packets, [p] if icmp_type(p) == Some(129) && p[8..24] == source);
        if !from(&send(&last), ours) {
            return Err("the last segment does not take the packet");
        }
        let next = routed(ours, other, &route(58, 1, &[other, ours], false));
        if !from(&send(&next), other) {
            return Err("the packet does not come to the next segment of this host");
        }
        let mut tired = next;
        tired[7] = 1;
        if !matches!(&send(&tired)[..], [p] if p[40..42] == [3, 0]) {
            return Err("a segment takes no hop");
        }
        let onward = routed(ours, far, &route(58, 1, &[far, ours], false));
        if !send(&onward).is_empty() {
            return Err("a host that does not forward sends a packet on");
        }
        let _ = conf::write(net, Target::All, Key::Forwarding, 1);
        let packets = send(&onward);
        let [p] = &packets[..] else {
            return Err("the packet does not go on to the next segment");
        };
        // One hop less, to the segment that was next, of which none is left.
        if p[24..40] != far || p[7] != 63 || p[43] != 0 || p[48..64] != far {
            return Err("the packet that goes on is not right");
        }
        let wrong = routed(ours, ours, &route(58, 2, &[ours, ours], false));
        if !matches!(&send(&wrong)[..], [p] if p[40..42] == [4, 0] && p[44..48] == [0, 0, 0, 43]) {
            return Err("more segments are left than there are");
        }
        // What is in the packet comes in on the same device.
        let mut body = route(41, 0, &[ours], false);
        body.extend_from_slice(&echo(global(0, 2), other));
        if !from(&send(&packet(far, ours, 43, &body)), other) {
            return Err("the last segment does not take out the packet inside");
        }
        // One of IPv4, an echo request, only if that is what the header names.
        const OWN: [u8; 4] = [10, 79, 1, 1];
        const PEER: [u8; 4] = [10, 79, 1, 2];
        crate::iface::add_addr(IN, OWN, 24);
        crate::arp_cache::insert(IN, PEER, PEER_MAC);
        let mut inner = alloc::vec![0; 28];
        crate::pkt::write_ipv4_header(&mut inner, 28, crate::pkt::IP_PROTO_ICMP, PEER, OWN);
        crate::pkt::set_ipv4_checksum(&mut inner);
        inner[20..].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        let sum = crate::pkt::ip_checksum(&inner[20..]);
        inner[22..24].copy_from_slice(&sum.to_be_bytes());
        for (named, answers) in [(4, 1), (41, 0)] {
            let mut body = route(named, 0, &[ours], false);
            body.extend_from_slice(&inner);
            let packet = packet(far, ours, 43, &body);
            let _ = icmp4_sent();
            let _ = ipv6_stack::rx_frame_csum(net, IN, &packet, false);
            if icmp4_sent() != answers {
                return Err("the packet inside is not of the protocol that the header names");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_seg6", segments_are_followed);

/// `ip6_forward_proxy_check`: a route whose segments are all of a node that this host answers
/// for is followed to its end, however many they are. A solicitation behind it still has all
/// its hops, and is answered once.
fn segments_of_a_proxy_neighbour_are_followed() -> TestResult {
    const IN: &str = "v6seg-pin";
    const OUT: &str = "v6seg-pout";
    const MOST: usize = 126;
    with_net(0x7636_009b, &[IN, OUT], |net| {
        let (from, ours, far) = (global(0, 2), global(0, 1), global(1, 2));
        sysctl::set_device_in(net, IN, Key::Seg6Enabled, 1);
        sysctl::set_all(net, Key::Seg6Enabled, 1);
        let _ = conf::write(net, Target::All, Key::Forwarding, 1);
        let _ = conf::write(net, Target::All, Key::ProxyNdp, 1);
        let proxy = pneigh::Proxy {
            iface: IN.into(),
            ip: far,
            flags: 0,
            protocol: 0,
        };
        if pneigh::enter(net, proxy).is_err() {
            return Err("a proxy neighbour is not taken");
        }
        let mut question = ndp::build_ns(far, PEER_MAC);
        question[2..4].fill(0);
        let sum = crate::pkt_ipv6::pseudo_checksum(from, far, 58, &question);
        question[2..4].copy_from_slice(&sum.to_be_bytes());
        for left in [1, MOST as u8 - 1] {
            let mut body = route(58, left, &[far; MOST], false);
            body.extend_from_slice(&question);
            let mut packet = packet(from, ours, 43, &body);
            packet[7] = 255;
            crate::icmp_limit::__reset_for_test();
            let _ = ipv6_stack::rx_frame_csum(net, IN, &packet, false);
            let kinds: Vec<Option<u8>> = sent().iter().map(|p| icmp_type(p)).collect();
            if kinds != [Some(136)] {
                return Err("a solicitation at the end of a route is not answered once");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_seg6", segments_of_a_proxy_neighbour_are_followed);

/// `seg6_genl_sethmac`, `seg6_hmac_validate_skb`: a key signs the source, the flags and the
/// segments, and `seg6_require_hmac` says whether somebody looks.
fn segments_are_signed() -> TestResult {
    const NAME: &str = "v6seg-hmac";
    const SECRET: &[u8] = b"narf segment secret";
    with_net(0x7636_0064, &[NAME], |net| {
        let ours = global(0, 1);
        sysctl::set_all(net, Key::Seg6Enabled, 1);
        sysctl::set_device_in(net, NAME, Key::Seg6Enabled, 1);
        // The number of the key, its length, its algorithm and its secret.
        let key = |id: u32, len: u8, algorithm: u8| {
            let mut attrs = Vec::new();
            push(&mut attrs, 3, &id.to_ne_bytes());
            push(&mut attrs, 5, &[len]);
            push(&mut attrs, 6, &[algorithm]);
            push(&mut attrs, 4, SECRET);
            attrs
        };
        let len = SECRET.len() as u8;
        let set = |attrs: &[u8]| command(net, SEG6, 1, attrs, true);
        if command(net, SEG6, 1, &key(7, len, 2), false) != 1 {
            return Err("anybody sets a key");
        }
        if set(&key(0, len, 2)) != 22
            || set(&key(7, len + 1, 2)) != 22
            || set(&key(7, len, 9)) != 22
        {
            return Err("a wrong key is taken");
        }
        if set(&key(7, 0, 2)) != 2 || set(&key(7, len, 2)) != 0 {
            return Err("a key is not set");
        }
        let listed = genl::__dump(SEG6, 2, &[], context(net, true)).unwrap_or_default();
        let shown = listed.first().map(|key| {
            // `attr` looks behind a netlink header.
            let mut message = alloc::vec![0; 16];
            message.extend_from_slice(&key.attrs);
            attr(&message, 0, 3) == Some(&7u32.to_ne_bytes()[..])
                && attr(&message, 0, 4) == Some(SECRET)
                && attr(&message, 0, 6) == Some(&[2][..])
        });
        if listed.len() != 1 || shown != Some(true) {
            return Err("the key is not listed");
        }

        let mut header = route(58, 0, &[ours], true);
        let mut text = global(0, 2).to_vec();
        text.extend_from_slice(&[0, 8, 0, 0, 0, 7]);
        text.extend_from_slice(&ours);
        let sum = narf_crypto::api::alloc_hash("hmac(sha256)").and_then(|mut tfm| {
            tfm.setkey(SECRET)?;
            tfm.digest_sync(&text)
        });
        let sum = sum.map_err(|_| "no hmac(sha256)")?;
        let at = header.len() - 32;
        header[at..].copy_from_slice(&sum);
        let signed = routed(ours, ours, &header);
        header[at] ^= 1;
        let forged = routed(ours, ours, &header);
        let unsigned = routed(ours, ours, &route(58, 0, &[ours], false));
        let takes = |packet: &[u8]| {
            let _ = ipv6_stack::rx_frame_csum(net, NAME, packet, false);
            sent().iter().any(|p| icmp_type(p) == Some(129))
        };
        for (require, right) in [
            (0, [true, false, true]),
            (1, [true, false, false]),
            (-1, [true, true, true]),
        ] {
            sysctl::set_device_in(net, NAME, Key::Seg6RequireHmac, require);
            if [takes(&signed), takes(&forged), takes(&unsigned)] != right {
                return Err("seg6_require_hmac does not say which packets are taken");
            }
        }
        sysctl::set_device_in(net, NAME, Key::Seg6RequireHmac, 0);
        if set(&key(7, 0, 2)) != 0 || takes(&signed) {
            return Err("a signature with a key that was taken away is taken");
        }
        // The source of tunnels is there to be set and read.
        let mut attrs = Vec::new();
        push(&mut attrs, 1, &ours);
        if command(net, SEG6, 3, &attrs, true) != 0 || command(net, SEG6, 3, &[], true) != 22 {
            return Err("the source of tunnels is not set");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_seg6", segments_are_signed);
