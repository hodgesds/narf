// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/udp.c (udp_rcv, udp4_csum_init, udp_recvmsg,
// first_packet_length), net/ipv6/udp.c, net/core/datagram.c
// (__skb_checksum_complete), include/linux/skbuff.h (__skb_checksum_validate_complete).
// Linux kernel credits: see LICENSES.md.

//! What UDP does with a datagram from a device before a socket has it, as Linux v7.4 does it,
//! and the counters of UDP over IPv4 (`udp_statistics`).
//!
//! The checksum of a short datagram is looked at when it arrives. That of a longer one waits
//! ([`UdpSum`]): the program that reads the datagram has all of its bytes in the cache then.
//! Until that time it is charged to the receive buffer of its socket as any other. What
//! something in the kernel takes is looked at before, and so is what nobody takes, as an
//! error is sent only about a datagram that is right.

use alloc::vec::Vec;

use crate::icmp_sock::kept_of;
use crate::ip_options::RxOptions;
use crate::per_net::PerNet;
use crate::pkt::{
    ones_complement_add, ones_complement_sum, set_ipv4_checksum, write_ipv4_header, Ipv4Header,
    ETHERTYPE_IPV4, IPV4_HDR_LEN, IP_PROTO_UDP,
};
use crate::pkt_icmp_extra::DUR_PORT_UNREACHABLE;
use crate::pkt_udp::UDP_HDR_LEN;
use crate::raw_sock::SkFilter;
use crate::udp_sock::RxIpMeta;

/// `CHECKSUM_BREAK`: up to this length the checksum is looked at on arrival.
pub const CHECKSUM_BREAK: usize = 76;

/// What is known of the checksum of a received datagram (`skb->ip_summed`, `skb->csum`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UdpSum {
    /// `CHECKSUM_UNNECESSARY`: it is right, or the datagram has none.
    #[default]
    Right,
    /// Nobody has looked at it. The sum of the pseudo-header and of the UDP header.
    Unknown(u16),
    /// There is none, though the datagram came over IPv6. Only a socket with
    /// `UDP_NO_CHECK6_RX` takes it (RFC 6935).
    Missing,
}

impl UdpSum {
    /// `skb_checksum_init_zero_check` for a whole `datagram` that has a checksum, with the
    /// sum of its pseudo-header. `None` if it is short and its checksum is wrong.
    pub(crate) fn init(pseudo: u16, datagram: &[u8]) -> Option<Self> {
        let (header, payload) = datagram.split_at(UDP_HDR_LEN);
        let mut sum = Self::Unknown(ones_complement_add(pseudo, ones_complement_sum(header)));
        (datagram.len() > CHECKSUM_BREAK || sum.is_right(payload)).then_some(sum)
    }

    /// `udp_lib_checksum_complete`, the other way round: whether the checksum of the datagram
    /// with this `payload` is right. That it is so is remembered.
    pub fn is_right(&mut self, payload: &[u8]) -> bool {
        let right = match *self {
            Self::Right => true,
            Self::Unknown(rest) => {
                ones_complement_add(rest, ones_complement_sum(payload)) == 0xffff
            }
            Self::Missing => false,
        };
        if right {
            *self = Self::Right;
        }
        right
    }
}

/// `inet_compute_pseudo` of a datagram of `len` bytes.
pub(crate) fn pseudo4(src: [u8; 4], dst: [u8; 4], len: usize) -> u16 {
    let mut header = [0; 12];
    header[..4].copy_from_slice(&src);
    header[4..8].copy_from_slice(&dst);
    header[9] = IP_PROTO_UDP;
    header[10..].copy_from_slice(&(len as u16).to_be_bytes());
    ones_complement_sum(&header)
}

/// `ip6_compute_pseudo`, likewise.
pub(crate) fn pseudo6(src: [u8; 16], dst: [u8; 16], len: usize) -> u16 {
    crate::pkt_ipv6::pseudo_seed(src, dst, IP_PROTO_UDP, len as u32)
}

/// The length that the header of `datagram` names, unless it is a `short_packet`.
pub(crate) fn length_of(datagram: &[u8]) -> Option<usize> {
    let length = usize::from(u16::from_be_bytes([*datagram.get(4)?, *datagram.get(5)?]));
    (UDP_HDR_LEN..=datagram.len())
        .contains(&length)
        .then_some(length)
}

/// The address of `N` bytes at `at` of the IP header of `packet`.
fn address<const N: usize>(packet: &[u8], at: usize) -> [u8; N] {
    core::array::from_fn(|i| packet[at + i])
}

/// "Verify checksum before giving to encap": whether the datagram at `at` of the IP packet
/// `packet` has a right checksum or, over IPv4, none.
pub(crate) fn encap_is_right(packet: &[u8], at: usize) -> bool {
    let whole = packet.get(at..).unwrap_or_default();
    let Some(length) = length_of(whole) else {
        return false;
    };
    let datagram = &whole[..length];
    let pseudo = match packet[0] >> 4 {
        4 if datagram[6..8] == [0, 0] => return true,
        4 => {
            let ends = [address(packet, 12), address(packet, 16)];
            pseudo4(ends[0], ends[1], length)
        }
        _ => {
            let ends = [address(packet, 8), address(packet, 24)];
            pseudo6(ends[0], ends[1], length)
        }
    };
    ones_complement_add(pseudo, ones_complement_sum(datagram)) == 0xffff
}

// ── Socket filters ──────────────────────────────────────────────

/// A datagram that a socket is about to get, for its filter (`sk_filter_trim_cap` with room
/// for the UDP header).
#[derive(Clone, Copy, Debug)]
pub struct Filtered<'a, A> {
    pub net_ns_id: u64,
    /// The addresses and ports.
    pub from: (A, u16),
    pub to: (A, u16),
    /// The TTL or hop limit, and the type of service or traffic class.
    pub fields: (u8, u8),
    pub ifindex: u32,
    pub payload: &'a [u8],
}

impl<A> Filtered<'_, A> {
    /// The datagram with its header. `pseudo` is the sum of its pseudo-header.
    fn whole(&self, pseudo: impl Fn(usize) -> u16) -> Vec<u8> {
        let len = UDP_HDR_LEN + self.payload.len();
        let mut whole = Vec::with_capacity(len);
        for field in [self.from.1, self.to.1, len as u16, 0] {
            whole.extend_from_slice(&field.to_be_bytes());
        }
        whole.extend_from_slice(self.payload);
        let sum = !ones_complement_add(pseudo(len), ones_complement_sum(&whole));
        let sum = if sum == 0 { 0xffff } else { sum };
        whole[6..8].copy_from_slice(&sum.to_be_bytes());
        whole
    }
}

/// How much of the payload stays if a filter keeps `kept` bytes of the datagram, `None` for
/// one that is dropped.
fn trimmed(kept: usize) -> Option<usize> {
    (kept != 0).then(|| kept.saturating_sub(UDP_HDR_LEN))
}

impl Filtered<'_, [u8; 4]> {
    /// How much of the payload `filter` lets the socket have. It sees the datagram from its
    /// UDP header on, and the IP header at `SKF_NET_OFF`.
    #[must_use]
    pub fn kept(&self, filter: &SkFilter) -> Option<usize> {
        let (src, dst) = (self.from.0, self.to.0);
        let datagram = self.whole(|len| pseudo4(src, dst, len));
        let mut packet = alloc::vec![0; IPV4_HDR_LEN];
        let len = (IPV4_HDR_LEN + datagram.len()) as u16;
        write_ipv4_header(&mut packet, len, IP_PROTO_UDP, src, dst);
        (packet[8], packet[1]) = self.fields;
        set_ipv4_checksum(&mut packet);
        packet.extend_from_slice(&datagram);
        let parts = (&packet[..], &datagram[..]);
        let kept = kept_of(filter, self.net_ns_id, parts, ETHERTYPE_IPV4, self.ifindex);
        trimmed(kept)
    }
}

impl Filtered<'_, [u8; 16]> {
    /// The same over IPv6.
    #[must_use]
    pub fn kept(&self, filter: &SkFilter) -> Option<usize> {
        let (src, dst) = (self.from.0, self.to.0);
        let datagram = self.whole(|len| pseudo6(src, dst, len));
        let arrived = crate::ipv6::icmp6_sock::Icmp6Rx {
            src,
            dst,
            ifindex: self.ifindex,
            hop_limit: self.fields.0,
            flowinfo: u32::from(self.fields.1) << 20,
            ..Default::default()
        };
        trimmed(arrived.kept_by(filter, self.net_ns_id, IP_PROTO_UDP, &datagram))
    }
}

// ── Counters ────────────────────────────────────────────────────

/// `net->mib.udp_statistics`, but for what the receive queues refuse ([`crate::sk_mem`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpMib {
    pub in_datagrams: u64,
    pub no_ports: u64,
    pub in_errors: u64,
    pub out_datagrams: u64,
    pub sndbuf_errors: u64,
    pub in_csum_errors: u64,
    pub ignored_multi: u64,
}

static MIB: PerNet<UdpMib> = PerNet::new(UdpMib {
    in_datagrams: 0,
    no_ports: 0,
    in_errors: 0,
    out_datagrams: 0,
    sndbuf_errors: 0,
    in_csum_errors: 0,
    ignored_multi: 0,
});

/// What namespace `net_ns_id` has counted.
pub fn mib_in(net_ns_id: u64) -> UdpMib {
    *MIB.of(net_ns_id).lock()
}

fn count(net_ns_id: u64, f: impl FnOnce(&mut UdpMib)) {
    f(&mut MIB.of_mut(net_ns_id).lock());
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    MIB.remove(net_ns_id);
}

/// `udp_recvmsg`: a program has read a datagram that came over IPv4.
pub fn datagram_read(net_ns_id: u64) {
    count(net_ns_id, |mib| mib.in_datagrams += 1);
}

/// `udp_send_skb`: a socket has sent over IPv4.
pub fn datagram_sent(net_ns_id: u64) {
    count(net_ns_id, |mib| mib.out_datagrams += 1);
}

/// `udp_send_skb`, `udp_sendmsg`: there was no room for a datagram over IPv4, in the device
/// or in memory.
pub(crate) fn no_room_to_send(net_ns_id: u64) {
    count(net_ns_id, |mib| mib.sndbuf_errors += 1);
}

/// `udp_rcv`: nobody has the port of a datagram that a socket sent to this host.
pub fn datagram_unclaimed(net_ns_id: u64) {
    count(net_ns_id, |mib| mib.no_ports += 1);
}

/// `drop` of `udp_queue_rcv_one_skb` and `udpv6_queue_rcv_one_skb`: the filter of a socket has
/// refused a datagram.
#[cold]
pub fn filter_refused(net_ns_id: u64, ipv6: bool) {
    if ipv6 {
        crate::ipv6::mib::datagram_refused(net_ns_id);
    } else {
        count(net_ns_id, |mib| mib.in_errors += 1);
    }
}

/// `csum_error`: a datagram was dropped as its checksum is wrong. `ipv6` says whose counters
/// tell so.
#[cold]
pub fn checksum_is_wrong(net_ns_id: u64, ipv6: bool) {
    if ipv6 {
        crate::ipv6::mib::checksum_is_wrong(net_ns_id);
        return;
    }
    count(net_ns_id, |mib| {
        mib.in_csum_errors += 1;
        mib.in_errors += 1;
    });
}

// ── udp_rcv ─────────────────────────────────────────────────────

/// Who took a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Taken {
    /// A socket of a program, whether or not it had room, or something in the kernel.
    Yes,
    /// `encap_rcv` of a tunnel.
    ByTunnel,
    /// What would have taken it saw that its checksum is wrong.
    Wrong,
    /// Nobody has the port.
    No,
}

/// An IPv4 packet with a datagram for this host.
pub(crate) struct Packet<'a> {
    pub(crate) net_ns_id: u64,
    pub(crate) iface: &'a str,
    pub(crate) ip: &'a Ipv4Header,
    pub(crate) whole: &'a [u8],
    /// `skb->mark`.
    pub(crate) mark: u32,
    /// Its frame was for this host alone (`PACKET_HOST`).
    pub(crate) for_us: bool,
    /// The device has looked at the checksum.
    pub(crate) csum_unnecessary: bool,
}

/// `udp_rcv` for the `datagram` in `packet`.
pub(crate) fn receive(packet: &Packet<'_>, datagram: &[u8], (ttl, tos): (u8, u8)) {
    let (net_ns_id, ip) = (packet.net_ns_id, packet.ip);
    let Some(length) = length_of(datagram) else {
        count(net_ns_id, |mib| mib.in_errors += 1);
        return;
    };
    let datagram = &datagram[..length];
    // `udp4_csum_init`: none was computed if it is zero (RFC 768).
    let sum = if packet.csum_unnecessary || datagram[6..8] == [0, 0] {
        Some(UdpSum::Right)
    } else {
        UdpSum::init(pseudo4(ip.src_ip, ip.dst_ip, length), datagram)
    };
    let Some(mut sum) = sum else {
        checksum_is_wrong(net_ns_id, false);
        return;
    };
    let meta = RxIpMeta {
        ttl,
        tos,
        options: RxOptions::new(ip.src_ip, crate::ip_options::of(packet.whole)),
        sum,
    };
    let ifindex = crate::iface::ifindex_of(packet.iface).unwrap_or(0);
    let (src, dst) = (ip.src_ip, ip.dst_ip);
    let taken = crate::udp_sock::deliver_to(net_ns_id, src, dst, datagram, meta, ifindex);
    let src_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let dst_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let payload = &datagram[UDP_HDR_LEN..];
    // From a server to the DHCP client of the kernel, which has no socket.
    let of_dhcp = (src_port, dst_port) == (67, 68);
    if of_dhcp && sum.is_right(payload) {
        crate::dhcp::on_udp_in_in(net_ns_id, src, dst, src_port, dst_port, payload);
    }
    match taken {
        Taken::Yes => {}
        Taken::ByTunnel => datagram_read(net_ns_id),
        Taken::Wrong => checksum_is_wrong(net_ns_id, false),
        // `__udp4_lib_mcast_deliver`.
        Taken::No if dst[0] >> 4 == 0xe || crate::iface::is_broadcast_in(net_ns_id, dst) => {
            count(net_ns_id, |mib| mib.ignored_multi += 1);
        }
        // "No socket. Drop packet silently, if checksum is wrong".
        Taken::No if !sum.is_right(payload) => checksum_is_wrong(net_ns_id, false),
        Taken::No if of_dhcp => {}
        Taken::No => {
            datagram_unclaimed(net_ns_id);
            crate::ip_unknown::unreachable(
                net_ns_id,
                packet.iface,
                (ip, packet.whole),
                packet.mark,
                packet.for_us,
                DUR_PORT_UNREACHABLE,
            );
        }
    }
}
