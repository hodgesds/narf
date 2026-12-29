// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Software TCP segmentation offload (GSO): split one large "super-frame"
//! (a single TCP segment carrying up to `max_tso_bytes` of payload, as the
//! stack hands to a TSO-capable NIC) into the sequence of MSS-sized wire
//! segments. This is the software fallback a driver without hardware TSO runs
//! on a super-frame, and the reference oracle the TSO path is validated
//! against: `gso(super_frame) == the individually-built wire segments`.
//!
//! Each output segment gets its own IPv4 total-length / identification (for v4)
//! or IPv6 payload-length, its TCP sequence number advanced by the bytes that
//! precede it, PSH/FIN cleared on every segment but the last, CWR on every
//! segment but the first, and freshly
//! computed L3 (v4) and L4 checksums. Input must be a complete
//! Ethernet+IPv4/IPv6+TCP frame.
//!
//! [`segment`] does the same for a packet that names its own segmentation
//! ([`Gso`]): TCP and UDP over IPv4 and IPv6 behind VLAN tags, IP options and
//! extension headers, inside a UDP tunnel too, and a UDP datagram that becomes
//! IP fragments. Linux: `skb_mac_gso_segment` with `inet_gso_segment`,
//! `ipv6_gso_segment`, `tcp_gso_segment`, `__udp_gso_segment`,
//! `udp4_ufo_fragment`, `udp6_ufo_fragment` and `__skb_udp_tunnel_segment`.

extern crate alloc;

use alloc::vec::Vec;

use crate::pkt::{ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HDR_LEN, IP_PROTO_TCP, IP_PROTO_UDP};
use crate::pkt_ipv6::IPV6_HDR_LEN;
use crate::pkt_tcp::{ipv4_pseudo_checksum, FLAG_FIN, FLAG_PSH};
use crate::pkt_udp::UDP_HDR_LEN;

/// TCP's congestion window reduced flag.
pub(crate) const FLAG_CWR: u8 = 0x80;

/// The flags of one segment (`tcp_gso_segment`): PSH and FIN are the last
/// one's, so that a pushed or closing super-frame pushes or closes at its end,
/// and CWR, which answers one congestion mark, is the first one's.
fn segment_flags(base: u8, is_first: bool, is_last: bool) -> u8 {
    let mut flags = base;
    if !is_last {
        flags &= !(FLAG_PSH | FLAG_FIN);
    }
    if !is_first {
        flags &= !FLAG_CWR;
    }
    flags
}

/// Split an IPv4 TCP super-frame into MSS-sized wire segments. Returns `None`
/// if the frame is not a well-formed Ethernet/IPv4/TCP frame or `mss == 0`.
/// A frame whose payload already fits in one `mss` is returned unchanged as a
/// single segment.
pub fn segment_ipv4_tcp(frame: &[u8], mss: usize) -> Option<Vec<Vec<u8>>> {
    if mss == 0 || frame.len() < ETH_HDR_LEN + 20 {
        return None;
    }
    let eth = ETH_HDR_LEN;
    if frame[eth] >> 4 != 4 {
        return None;
    }
    let ihl = (frame[eth] & 0x0f) as usize * 4;
    if ihl < 20 || frame[eth + 9] != IP_PROTO_TCP {
        return None;
    }
    let tcp_off = eth + ihl;
    if frame.len() < tcp_off + 20 {
        return None;
    }
    let data_off = (frame[tcp_off + 12] >> 4) as usize * 4;
    let hdr_end = tcp_off + data_off;
    if data_off < 20 || frame.len() < hdr_end {
        return None;
    }
    let payload = &frame[hdr_end..];
    if payload.len() <= mss {
        return Some(alloc::vec![frame.to_vec()]);
    }

    let src_ip: [u8; 4] = frame[eth + 12..eth + 16].try_into().ok()?;
    let dst_ip: [u8; 4] = frame[eth + 16..eth + 20].try_into().ok()?;
    let base_seq = u32::from_be_bytes(frame[tcp_off + 4..tcp_off + 8].try_into().ok()?);
    let base_flags = frame[tcp_off + 13];
    let base_id = u16::from_be_bytes(frame[eth + 4..eth + 6].try_into().ok()?);
    let template = &frame[..hdr_end];

    let mut out = Vec::new();
    let mut off = 0usize;
    let mut idx = 0u16;
    while off < payload.len() {
        let end = (off + mss).min(payload.len());
        let is_last = end == payload.len();
        let chunk = &payload[off..end];
        let mut seg = Vec::with_capacity(hdr_end + chunk.len());
        seg.extend_from_slice(template);
        seg.extend_from_slice(chunk);
        // IPv4: total length, identification, header checksum.
        let ip_total = (ihl + data_off + chunk.len()) as u16;
        seg[eth + 2..eth + 4].copy_from_slice(&ip_total.to_be_bytes());
        seg[eth + 4..eth + 6].copy_from_slice(&base_id.wrapping_add(idx).to_be_bytes());
        seg[eth + 10] = 0;
        seg[eth + 11] = 0;
        crate::pkt::set_ipv4_checksum(&mut seg[eth..eth + ihl]);
        // TCP: sequence, flags, checksum (field zeroed before the sum).
        let seq = base_seq.wrapping_add(off as u32);
        seg[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        seg[tcp_off + 13] = segment_flags(base_flags, off == 0, is_last);
        seg[tcp_off + 16] = 0;
        seg[tcp_off + 17] = 0;
        let cs = ipv4_pseudo_checksum(src_ip, dst_ip, &seg[tcp_off..]);
        seg[tcp_off + 16..tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
        out.push(seg);
        off = end;
        idx += 1;
    }
    Some(out)
}

/// Split an IPv6 TCP super-frame into MSS-sized wire segments. Only a frame
/// with no IPv6 extension headers (next-header == TCP) is segmented.
pub fn segment_ipv6_tcp(frame: &[u8], mss: usize) -> Option<Vec<Vec<u8>>> {
    if mss == 0 || frame.len() < ETH_HDR_LEN + 40 {
        return None;
    }
    let eth = ETH_HDR_LEN;
    if frame[eth] >> 4 != 6 || frame[eth + 6] != crate::pkt_ipv6::NEXT_HEADER_TCP {
        return None;
    }
    let tcp_off = eth + 40;
    if frame.len() < tcp_off + 20 {
        return None;
    }
    let data_off = (frame[tcp_off + 12] >> 4) as usize * 4;
    let hdr_end = tcp_off + data_off;
    if data_off < 20 || frame.len() < hdr_end {
        return None;
    }
    let payload = &frame[hdr_end..];
    if payload.len() <= mss {
        return Some(alloc::vec![frame.to_vec()]);
    }

    let src_ip: [u8; 16] = frame[eth + 8..eth + 24].try_into().ok()?;
    let dst_ip: [u8; 16] = frame[eth + 24..eth + 40].try_into().ok()?;
    let base_seq = u32::from_be_bytes(frame[tcp_off + 4..tcp_off + 8].try_into().ok()?);
    let base_flags = frame[tcp_off + 13];
    let template = &frame[..hdr_end];

    let mut out = Vec::new();
    let mut off = 0usize;
    while off < payload.len() {
        let end = (off + mss).min(payload.len());
        let is_last = end == payload.len();
        let chunk = &payload[off..end];
        let mut seg = Vec::with_capacity(hdr_end + chunk.len());
        seg.extend_from_slice(template);
        seg.extend_from_slice(chunk);
        // IPv6 payload length = TCP header + this chunk.
        let plen = (data_off + chunk.len()) as u16;
        seg[eth + 4..eth + 6].copy_from_slice(&plen.to_be_bytes());
        let seq = base_seq.wrapping_add(off as u32);
        seg[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        seg[tcp_off + 13] = segment_flags(base_flags, off == 0, is_last);
        seg[tcp_off + 16] = 0;
        seg[tcp_off + 17] = 0;
        let cs = crate::pkt_ipv6::pseudo_checksum(
            src_ip,
            dst_ip,
            crate::pkt_ipv6::NEXT_HEADER_TCP,
            &seg[tcp_off..],
        );
        seg[tcp_off + 16..tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
        out.push(seg);
        off = end;
    }
    Some(out)
}

// ── Segmentation that the packet names itself ────────────────────

/// What a packet is to be cut into (`skb_shinfo(skb)->gso_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GsoKind {
    /// `SKB_GSO_TCPV4`.
    Tcp4,
    /// `SKB_GSO_TCPV6`.
    Tcp6,
    /// `SKB_GSO_UDP`: the IP fragments of one UDP datagram.
    UdpFragments,
    /// `SKB_GSO_UDP_L4`: UDP datagrams.
    UdpL4,
}

/// `SKB_GSO_UDP_TUNNEL`: what is cut is inside a UDP datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tunnel {
    /// `SKB_GSO_UDP_TUNNEL` over IPv6.
    pub outer_v6: bool,
    /// Where the UDP header of the tunnel starts.
    pub outer_l4: usize,
    /// Where the inner IP header starts.
    pub inner_l3: usize,
    /// `SKB_GSO_UDP_TUNNEL_CSUM`: the tunnel's UDP header has a checksum.
    pub csum: bool,
}

/// `gso_type` and `gso_size` of a packet longer than one segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Gso {
    pub kind: GsoKind,
    /// The payload of each segment but the last.
    pub size: u16,
    /// `SKB_GSO_TCP_ECN`: the first segment has CWR and no other may.
    pub ecn: bool,
    /// The bytes before the payload.
    pub hdr_len: usize,
    pub tunnel: Option<Tunnel>,
}

/// `CHECKSUM_PARTIAL`: the sum from `start` to the end of the packet is still
/// to be stored `offset` bytes after `start`, where the pseudo header's is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PartialCsum {
    pub start: usize,
    pub offset: usize,
}

/// What the sender of a packet left for somebody else to do. All offsets are
/// from the start of the packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Offload {
    pub csum: Option<PartialCsum>,
    pub gso: Option<Gso>,
    /// `CHECKSUM_UNNECESSARY`: whoever received the packet found its checksum
    /// right.
    pub valid: bool,
}

impl Offload {
    /// What `meta` asks of the device that the stack sends the Ethernet frame
    /// `frame` on. `Err` for a frame that is not what `meta` says.
    pub(crate) fn of_tx(frame: &[u8], meta: &crate::TxMeta) -> Result<Self, ()> {
        use crate::L4CsumKind;
        let none = Self {
            valid: meta.csum_valid,
            ..Self::default()
        };
        let kind = match (meta.tso_mss, meta.csum_l4) {
            (_, Some(kind)) => kind,
            (Some(_), None) => L4CsumKind::Tcp,
            (None, None) => return Ok(none),
        };
        let outer = headers_of(frame).ok_or(())?;
        let (at, tunnel) = match meta.tunnel.filter(|_| meta.tso_mss.is_some()) {
            None => (outer, None),
            Some(tunnel) => {
                let inner_l3 = outer.l3 + usize::from(tunnel.inner_l3);
                let outer_l4 = outer.l3 + usize::from(tunnel.outer_l4);
                let at = headers_inside(frame, &outer, outer_l4, inner_l3);
                let tunnel = Tunnel {
                    outer_v6: outer.v6,
                    outer_l4: outer.l4,
                    inner_l3,
                    csum: tunnel.csum,
                };
                (at.ok_or(())?, Some(tunnel))
            }
        };
        let offset = match (kind, at.proto) {
            (L4CsumKind::Tcp, IP_PROTO_TCP) => TCP_CSUM,
            (L4CsumKind::Udp, IP_PROTO_UDP) => UDP_CSUM,
            // A CRC32c is no such sum.
            _ => return Err(()),
        };
        if frame.len() < at.l4 + offset + 2 {
            return Err(());
        }
        let mut offload = Self {
            csum: Some(PartialCsum {
                start: at.l4,
                offset,
            }),
            ..none
        };
        if let Some(size) = meta.tso_mss {
            let (kind, hdr_len, ecn) = if at.proto == IP_PROTO_UDP {
                (GsoKind::UdpL4, at.l4 + UDP_HDR_LEN, false)
            } else {
                let hdr_len = at.tcp_payload(frame).ok_or(())?;
                let kind = if at.v6 { GsoKind::Tcp6 } else { GsoKind::Tcp4 };
                (kind, hdr_len, frame[at.l4 + TCP_FLAGS] & FLAG_CWR != 0)
            };
            if size == 0 {
                return Err(());
            }
            offload.gso = (frame.len() - hdr_len > usize::from(size)).then_some(Gso {
                kind,
                size,
                ecn,
                hdr_len,
                tunnel,
            });
        }
        Ok(offload)
    }

    /// The same for a packet that starts `by` bytes earlier (or later, if `by`
    /// is negative).
    pub(crate) fn moved(self, by: isize) -> Self {
        let moved = |at: usize| at.saturating_add_signed(by);
        Self {
            csum: self.csum.map(|csum| PartialCsum {
                start: moved(csum.start),
                ..csum
            }),
            gso: self.gso.map(|gso| Gso {
                hdr_len: moved(gso.hdr_len),
                tunnel: gso.tunnel.map(|tunnel| Tunnel {
                    outer_l4: moved(tunnel.outer_l4),
                    inner_l3: moved(tunnel.inner_l3),
                    ..tunnel
                }),
                ..gso
            }),
            ..self
        }
    }

    /// What is left of it once the packet is cut to `len` bytes.
    pub(crate) fn cut_to(self, len: usize) -> Self {
        Self {
            csum: self.csum.filter(|csum| csum.start + csum.offset + 2 <= len),
            gso: self
                .gso
                .filter(|gso| len.saturating_sub(gso.hdr_len) > usize::from(gso.size)),
            ..self
        }
    }
}

/// `offsetof(struct tcphdr, check)` and of the byte with its flags.
const TCP_CSUM: usize = 16;
const TCP_FLAGS: usize = 13;
/// `offsetof(struct udphdr, check)`.
const UDP_CSUM: usize = 6;
/// `NEXTHDR_HOP`, `NEXTHDR_ROUTING`, `NEXTHDR_FRAGMENT` and `NEXTHDR_DEST`.
const NEXTHDR_HOP: u8 = 0;
const NEXTHDR_ROUTING: u8 = 43;
const NEXTHDR_FRAGMENT: u8 = 44;
const NEXTHDR_DEST: u8 = 60;
/// `IP_MF`, and it with `IP_OFFSET`.
const IP_MF: u16 = 0x2000;
const IP_FRAGMENT: u16 = 0x3fff;

/// Where an IP packet's headers are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Headers {
    pub v6: bool,
    pub l3: usize,
    /// Past the options or extension headers.
    pub l4: usize,
    /// The protocol of the header at `l4`.
    pub proto: u8,
}

impl Headers {
    /// Where the payload of a TCP segment starts, which is within `packet`.
    fn tcp_payload(&self, packet: &[u8]) -> Option<usize> {
        if self.proto != IP_PROTO_TCP {
            return None;
        }
        let doff = usize::from(*packet.get(self.l4 + 12)? >> 4) * 4;
        let end = self.l4 + doff;
        (doff >= 20 && end <= packet.len()).then_some(end)
    }
}

/// The headers of the packet whose header of protocol `protocol`, an IP header
/// or a VLAN tag before one, starts at `l3` (`virtio_net_l4_start`). `None` if
/// they are not whole and sound, and for a fragment.
pub(crate) fn headers_at(packet: &[u8], mut l3: usize, mut protocol: u16) -> Option<Headers> {
    for _ in 0..crate::rx_core::VLAN_MAX_DEPTH {
        if !crate::raw_sock::eth_type_vlan(protocol) {
            break;
        }
        let tag = packet.get(l3..l3 + crate::rx_core::VLAN_HLEN)?;
        protocol = u16::from_be_bytes([tag[2], tag[3]]);
        l3 += crate::rx_core::VLAN_HLEN;
    }
    match protocol {
        ETHERTYPE_IPV4 => {
            let ip = packet.get(l3..l3 + 20)?;
            let l4 = l3 + usize::from(ip[0] & 0x0f) * 4;
            let fragment = u16::from_be_bytes([ip[6], ip[7]]) & IP_FRAGMENT != 0;
            let sound = ip[0] >> 4 == 4 && l4 >= l3 + 20 && l4 <= packet.len() && !fragment;
            sound.then_some(Headers {
                v6: false,
                l3,
                l4,
                proto: ip[9],
            })
        }
        ETHERTYPE_IPV6 => {
            let ip = packet.get(l3..l3 + IPV6_HDR_LEN)?;
            if ip[0] >> 4 != 6 {
                return None;
            }
            let (mut proto, mut l4) = (ip[6], l3 + IPV6_HDR_LEN);
            while matches!(proto, NEXTHDR_HOP | NEXTHDR_ROUTING | NEXTHDR_DEST) {
                let ext = packet.get(l4..l4 + 2)?;
                proto = ext[0];
                l4 += (usize::from(ext[1]) + 1) * 8;
            }
            (l4 <= packet.len()).then_some(Headers {
                v6: true,
                l3,
                l4,
                proto,
            })
        }
        _ => None,
    }
}

/// [`headers_at`] for an Ethernet frame.
pub(crate) fn headers_of(frame: &[u8]) -> Option<Headers> {
    headers_at(frame, ETH_HDR_LEN, crate::raw_sock::tx_protocol(frame))
}

/// The headers of the packet at `inner_l3` inside the UDP tunnel whose own are
/// `outer`. `None` if the tunnel's UDP header is not at `outer_l4`.
fn headers_inside(
    packet: &[u8],
    outer: &Headers,
    outer_l4: usize,
    inner_l3: usize,
) -> Option<Headers> {
    if outer.proto != IP_PROTO_UDP || outer.l4 != outer_l4 || inner_l3 < outer_l4 + UDP_HDR_LEN {
        return None;
    }
    let protocol = match packet.get(inner_l3)? >> 4 {
        6 => ETHERTYPE_IPV6,
        _ => ETHERTYPE_IPV4,
    };
    headers_at(packet, inner_l3, protocol)
}

/// `skb_checksum_help`: do the sum that `csum` left. `packet` holds the field.
pub(crate) fn complete_checksum(packet: &mut [u8], csum: PartialCsum) {
    let sum = match crate::pkt::ip_checksum(&packet[csum.start..]) {
        // `CSUM_MANGLED_0`.
        0 => 0xffff,
        sum => sum,
    };
    let field = csum.start + csum.offset;
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
}

/// The destination that the checksum of an IPv6 packet has: with a routing header
/// that names nodes still to visit, the last of them (RFC 8200, 8.1). It is the first
/// address of a header of type 2, which has no other, and of type 4.
fn final_destination(packet: &[u8], at: &Headers) -> [u8; 16] {
    let mut destination = [0u8; 16];
    destination.copy_from_slice(&packet[at.l3 + 24..at.l3 + 40]);
    let (mut proto, mut ext) = (packet[at.l3 + 6], at.l3 + IPV6_HDR_LEN);
    while ext < at.l4 {
        let address = packet.get(ext + 8..ext + 24).filter(|_| ext + 24 <= at.l4);
        if proto == NEXTHDR_ROUTING && matches!(packet[ext + 2], 2 | 4) && packet[ext + 3] != 0 {
            if let Some(address) = address {
                destination.copy_from_slice(address);
            }
        }
        proto = packet[ext];
        ext += (usize::from(packet[ext + 1]) + 1) * 8;
    }
    destination
}

/// Compute the whole checksum of the TCP or UDP header at `at.l4`.
fn write_l4_checksum(packet: &mut [u8], at: &Headers) {
    let udp = at.proto == IP_PROTO_UDP;
    let field = at.l4 + if udp { UDP_CSUM } else { TCP_CSUM };
    packet[field..field + 2].fill(0);
    let sum = if at.v6 {
        let mut src = [0u8; 16];
        src.copy_from_slice(&packet[at.l3 + 8..at.l3 + 24]);
        let dst = final_destination(packet, at);
        crate::pkt_ipv6::pseudo_checksum(src, dst, at.proto, &packet[at.l4..])
    } else {
        let (mut src, mut dst) = ([0u8; 4], [0u8; 4]);
        src.copy_from_slice(&packet[at.l3 + 12..at.l3 + 16]);
        dst.copy_from_slice(&packet[at.l3 + 16..at.l3 + 20]);
        crate::pkt_tcp::ipv4_pseudo_checksum_proto(src, dst, at.proto, &packet[at.l4..])
    };
    let sum = if udp && sum == 0 { 0xffff } else { sum };
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
}

/// Set the length fields of an IP header, and an IPv4 header's checksum.
fn write_ip_length(packet: &mut [u8], at: &Headers) {
    let len = packet.len() - at.l3;
    if at.v6 {
        let payload = (len - IPV6_HDR_LEN) as u16;
        packet[at.l3 + 4..at.l3 + 6].copy_from_slice(&payload.to_be_bytes());
    } else {
        packet[at.l3 + 2..at.l3 + 4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[at.l3 + 10..at.l3 + 12].fill(0);
        crate::pkt::set_ipv4_checksum(&mut packet[at.l3..at.l4]);
    }
}

/// The lengths, the IPv4 ID and the checksums of segment number `index`.
fn finish_segment(seg: &mut [u8], at: &Headers, index: u16, csum: bool) {
    if at.proto == IP_PROTO_UDP {
        let len = (seg.len() - at.l4) as u16;
        seg[at.l4 + 4..at.l4 + 6].copy_from_slice(&len.to_be_bytes());
    }
    if csum {
        write_l4_checksum(seg, at);
    }
    if !at.v6 {
        let id = u16::from_be_bytes([seg[at.l3 + 4], seg[at.l3 + 5]]).wrapping_add(index);
        seg[at.l3 + 4..at.l3 + 6].copy_from_slice(&id.to_be_bytes());
    }
    write_ip_length(seg, at);
}

/// Cut a packet as `gso` says and hand each piece, whole and with all its
/// checksums, to `out`. The header of protocol `protocol` starts at `l3`.
/// `None`, with nothing handed out, if the packet is not of that kind.
pub(crate) fn segment(
    packet: &[u8],
    l3: usize,
    protocol: u16,
    gso: &Gso,
    out: &mut dyn FnMut(Vec<u8>),
) -> Option<()> {
    let outer = headers_at(packet, l3, protocol)?;
    let inner = match gso.tunnel {
        None => outer,
        Some(tunnel) => headers_inside(packet, &outer, tunnel.outer_l4, tunnel.inner_l3)?,
    };
    let tcp = matches!(gso.kind, GsoKind::Tcp4 | GsoKind::Tcp6);
    let hdr_len = if tcp {
        if inner.v6 != (gso.kind == GsoKind::Tcp6) {
            return None;
        }
        inner.tcp_payload(packet)?
    } else {
        if inner.proto != IP_PROTO_UDP {
            return None;
        }
        inner.l4 + UDP_HDR_LEN
    };
    let payload = packet.get(hdr_len..)?;
    let size = usize::from(gso.size);
    if size == 0 || payload.is_empty() {
        return None;
    }
    if gso.kind == GsoKind::UdpFragments {
        return fragment_udp(packet, &inner, size, out);
    }
    for (index, chunk) in payload.chunks(size).enumerate() {
        let mut seg = Vec::with_capacity(hdr_len + chunk.len());
        seg.extend_from_slice(&packet[..hdr_len]);
        seg.extend_from_slice(chunk);
        if tcp {
            let seq = inner.l4 + 4..inner.l4 + 8;
            let mut base = [0u8; 4];
            base.copy_from_slice(&seg[seq.clone()]);
            let next = u32::from_be_bytes(base).wrapping_add((index * size) as u32);
            seg[seq].copy_from_slice(&next.to_be_bytes());
            let last = (index + 1) * size >= payload.len();
            let flags = &mut seg[inner.l4 + TCP_FLAGS];
            *flags = segment_flags(*flags, index == 0, last);
        }
        finish_segment(&mut seg, &inner, index as u16, true);
        if let Some(tunnel) = gso.tunnel {
            finish_segment(&mut seg, &outer, index as u16, tunnel.csum);
        }
        out(seg);
    }
    Some(())
}

/// `ip6_find_1stfragopt`: where the part of an IPv6 packet starts that is cut
/// into fragments, and where the next-header field that names it is.
fn first_fragmentable(packet: &[u8], l3: usize) -> Option<(usize, usize)> {
    let (mut named_at, mut at) = (l3 + 6, l3 + IPV6_HDR_LEN);
    let mut routing = false;
    loop {
        match *packet.get(named_at)? {
            NEXTHDR_HOP => {}
            NEXTHDR_ROUTING => routing = true,
            NEXTHDR_DEST if !routing => {}
            _ => return Some((at, named_at)),
        }
        named_at = at;
        at += (usize::from(*packet.get(at + 1)?) + 1) * 8;
    }
}

/// `udp4_ufo_fragment` and `udp6_ufo_fragment`: the datagram gets its checksum
/// and leaves in IP fragments of `size` bytes, rounded down to what a fragment
/// offset can say.
fn fragment_udp(
    packet: &[u8],
    at: &Headers,
    size: usize,
    out: &mut dyn FnMut(Vec<u8>),
) -> Option<()> {
    let size = size & !7;
    if size == 0 {
        return None;
    }
    let mut whole = packet.to_vec();
    write_l4_checksum(&mut whole, at);
    let mut fragment_header = [0u8; 8];
    let split = if at.v6 {
        let (split, named_at) = first_fragmentable(&whole, at.l3)?;
        fragment_header[0] = core::mem::replace(&mut whole[named_at], NEXTHDR_FRAGMENT);
        // `ipv6_proxy_select_ident`.
        let id = crate::ip_output::get_random_u32();
        fragment_header[4..].copy_from_slice(&id.to_be_bytes());
        split
    } else {
        at.l4
    };
    let (head, body) = whole.split_at(split);
    for (index, chunk) in body.chunks(size).enumerate() {
        let offset = (index * size) as u16;
        let more = (index + 1) * size < body.len();
        let mut piece = Vec::with_capacity(split + fragment_header.len() + chunk.len());
        piece.extend_from_slice(head);
        if at.v6 {
            fragment_header[2..4].copy_from_slice(&(offset | u16::from(more)).to_be_bytes());
            piece.extend_from_slice(&fragment_header);
        } else {
            let word = (offset >> 3) | if more { IP_MF } else { 0 };
            piece[at.l3 + 6..at.l3 + 8].copy_from_slice(&word.to_be_bytes());
        }
        piece.extend_from_slice(chunk);
        write_ip_length(&mut piece, at);
        out(piece);
    }
    Some(())
}

/// What GRO made a packet of: several TCP segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Merged {
    segs: u16,
    /// The payload of each but the last, 0 if it is not known.
    size: u16,
}

impl Merged {
    /// `None` for a packet that came as it is.
    pub(crate) fn of(meta: &crate::RxMeta) -> Option<Self> {
        (meta.gro_segs > 1).then_some(Self {
            segs: meta.gro_segs,
            size: meta.gro_size,
        })
    }

    /// How the packet is cut again. The arguments are those of [`segment`].
    /// `None` if it is no such packet.
    fn gso(self, packet: &[u8], l3: usize, protocol: u16) -> Option<(Headers, Gso)> {
        let at = headers_at(packet, l3, protocol)?;
        let hdr_len = at.tcp_payload(packet)?;
        let size = match self.size {
            0 => (packet.len() - hdr_len).div_ceil(usize::from(self.segs)),
            size => usize::from(size),
        };
        let gso = Gso {
            kind: if at.v6 { GsoKind::Tcp6 } else { GsoKind::Tcp4 },
            size: u16::try_from(size).ok().filter(|size| *size != 0)?,
            ecn: packet[at.l4 + TCP_FLAGS] & FLAG_CWR != 0,
            hdr_len,
            tunnel: None,
        };
        Some((at, gso))
    }

    /// `skb_gso_network_seglen`: the length of a segment's IP packet.
    pub(crate) fn segment_len(self, packet: &[u8], l3: usize, protocol: u16) -> Option<usize> {
        let (at, gso) = self.gso(packet, l3, protocol)?;
        Some(gso.hdr_len - at.l3 + usize::from(gso.size))
    }

    /// Cut the packet into the segments again.
    pub(crate) fn cut(
        self,
        packet: &[u8],
        l3: usize,
        protocol: u16,
        out: &mut dyn FnMut(Vec<u8>),
    ) -> Option<()> {
        let (_, gso) = self.gso(packet, l3, protocol)?;
        segment(packet, l3, protocol, &gso, out)
    }

    /// Make the packet one that the device it leaves by cuts again
    /// (`tcp4_gro_complete`, `tcp6_gro_complete`): its checksum is left to that
    /// device. What a device cannot do is done for it
    /// (`crate::vlan::sw_fallback`). `None`, with nothing changed, if it is no
    /// such packet.
    pub(crate) fn tx(self, packet: &mut [u8], l3: usize, protocol: u16) -> Option<crate::TxMeta> {
        let (at, gso) = self.gso(packet, l3, protocol)?;
        let len = packet.len() - at.l4;
        let seed = if at.v6 {
            let (mut src, mut dst) = ([0u8; 16], [0u8; 16]);
            src.copy_from_slice(&packet[at.l3 + 8..at.l3 + 24]);
            dst.copy_from_slice(&packet[at.l3 + 24..at.l3 + 40]);
            crate::pkt_ipv6::pseudo_seed(src, dst, IP_PROTO_TCP, len as u32)
        } else {
            let (mut src, mut dst) = ([0u8; 4], [0u8; 4]);
            src.copy_from_slice(&packet[at.l3 + 12..at.l3 + 16]);
            dst.copy_from_slice(&packet[at.l3 + 16..at.l3 + 20]);
            crate::pkt_tcp::ipv4_tcp_pseudo_seed(src, dst, len as u16)
        };
        let field = at.l4 + TCP_CSUM;
        packet[field..field + 2].copy_from_slice(&seed.to_be_bytes());
        Some(crate::TxMeta::with_tso(gso.size))
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod gso_tests {
    use super::*;
    use crate::pkt::{ip_checksum, IPV4_HDR_LEN};
    use crate::pkt_tcp::{FLAG_ACK, TCP_HDR_MIN};
    use narf_kernel_test::{kernel_test_in, TestResult};

    // Build a minimal IPv4/TCP super-frame: eth + ipv4 + tcp + payload, with
    // valid L3/L4 checksums (as the stack would hand a TSO NIC).
    fn super_frame_v4(src: [u8; 4], dst: [u8; 4], seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        let total = tcp_off + TCP_HDR_MIN + payload.len();
        let mut f = alloc::vec![0u8; total];
        // Ethernet: dst, src, ethertype IPv4.
        f[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        // IPv4.
        f[ETH_HDR_LEN] = 0x45;
        let ip_total = (IPV4_HDR_LEN + TCP_HDR_MIN + payload.len()) as u16;
        f[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&ip_total.to_be_bytes());
        f[ETH_HDR_LEN + 8] = 64; // TTL
        f[ETH_HDR_LEN + 9] = IP_PROTO_TCP;
        f[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16].copy_from_slice(&src);
        f[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20].copy_from_slice(&dst);
        crate::pkt::set_ipv4_checksum(&mut f[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
        // TCP.
        f[tcp_off..tcp_off + 2].copy_from_slice(&1234u16.to_be_bytes());
        f[tcp_off + 2..tcp_off + 4].copy_from_slice(&80u16.to_be_bytes());
        f[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        f[tcp_off + 12] = (TCP_HDR_MIN as u8 / 4) << 4;
        f[tcp_off + 13] = flags;
        f[tcp_off + 14..tcp_off + 16].copy_from_slice(&65535u16.to_be_bytes());
        f[tcp_off + TCP_HDR_MIN..].copy_from_slice(payload);
        let cs = ipv4_pseudo_checksum(src, dst, &f[tcp_off..]);
        f[tcp_off + 16..tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
        f
    }

    fn smoke_gso_ipv4_tcp_segments() -> TestResult {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let mss = 100usize;
        let mut payload = alloc::vec![0u8; 250];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = i as u8;
        }
        let base_seq = 1_000u32;
        let sf = super_frame_v4(src, dst, base_seq, FLAG_ACK | FLAG_PSH, &payload);
        let segs = match segment_ipv4_tcp(&sf, mss) {
            Some(s) => s,
            None => return TestResult::Fail("GSO v4 returned None for a valid frame"),
        };
        // 250 / 100 -> 3 segments (100, 100, 50).
        if segs.len() != 3 {
            return TestResult::Fail("wrong segment count");
        }
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        let mut reassembled = Vec::new();
        for (i, seg) in segs.iter().enumerate() {
            let is_last = i == segs.len() - 1;
            // L3 checksum valid (sum over header == 0).
            if ip_checksum(&seg[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]) != 0 {
                return TestResult::Fail("segment IPv4 header checksum invalid");
            }
            // L4 checksum valid (pseudo-sum over segment == 0).
            if ipv4_pseudo_checksum(src, dst, &seg[tcp_off..]) != 0 {
                return TestResult::Fail("segment TCP checksum invalid");
            }
            // Sequence contiguous.
            let seq = u32::from_be_bytes(seg[tcp_off + 4..tcp_off + 8].try_into().unwrap());
            if seq != base_seq.wrapping_add(reassembled.len() as u32) {
                return TestResult::Fail("segment sequence not contiguous");
            }
            // PSH only on the last segment; ACK on all.
            let flags = seg[tcp_off + 13];
            if flags & FLAG_ACK == 0 {
                return TestResult::Fail("segment missing ACK");
            }
            if (flags & FLAG_PSH != 0) != is_last {
                return TestResult::Fail("PSH must be set only on the final segment");
            }
            reassembled.extend_from_slice(&seg[tcp_off + TCP_HDR_MIN..]);
        }
        if reassembled != payload {
            return TestResult::Fail("reassembled payload != original");
        }
        // A sub-MSS payload is returned as a single unchanged segment.
        let small = super_frame_v4(src, dst, base_seq, FLAG_ACK, &payload[..50]);
        match segment_ipv4_tcp(&small, mss) {
            Some(s) if s.len() == 1 && s[0] == small => TestResult::Pass,
            _ => TestResult::Fail("sub-MSS frame not returned as a single segment"),
        }
    }
    kernel_test_in!("net/gso", smoke_gso_ipv4_tcp_segments);

    /// `tcp_gso_segment`: CWR answers one mark, so one segment has it.
    fn smoke_gso_cwr_is_on_the_first_segment() -> TestResult {
        let flags = FLAG_ACK | FLAG_PSH | FLAG_CWR;
        let frame = super_frame_v4([10, 0, 0, 1], [10, 0, 0, 2], 1, flags, &[7; 250]);
        let got: Option<Vec<u8>> = segment_ipv4_tcp(&frame, 100)
            .map(|segs| segs.iter().map(|s| s[34 + TCP_FLAGS]).collect());
        let want = [FLAG_ACK | FLAG_CWR, FLAG_ACK, FLAG_ACK | FLAG_PSH];
        if got.as_deref() != Some(&want[..]) {
            return TestResult::Fail("CWR or PSH on another segment than the one it is for");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gso", smoke_gso_cwr_is_on_the_first_segment);

    /// Headers behind VLAN tags, IPv4 options and IPv6 extension headers are
    /// found, and broken ones and fragments are not taken for any.
    fn smoke_gso_finds_the_headers() -> TestResult {
        let mut tagged = alloc::vec![0u8; 8];
        tagged[2..4].copy_from_slice(&0x8100u16.to_be_bytes());
        tagged[6..8].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        // Four bytes of options.
        let mut ip = alloc::vec![0x46u8, 0, 0, 44, 0, 0, 0x40, 0, 64, IP_PROTO_TCP];
        ip.resize(44, 0);
        tagged.extend_from_slice(&ip);
        let at = Headers {
            v6: false,
            l3: 8,
            l4: 32,
            proto: IP_PROTO_TCP,
        };
        if headers_at(&tagged, 0, 0x88a8) != Some(at) {
            return TestResult::Fail("an IPv4 header with options behind two tags");
        }
        let broken = [(0, 0x44), (0, 0x66), (0, 0x4f), (6, 0x20), (7, 1)];
        for (byte, value) in broken {
            let mut ip = ip.clone();
            ip[byte] = value;
            if headers_at(&ip[..24], 0, ETHERTYPE_IPV4).is_some() {
                return TestResult::Fail("a broken IPv4 header or a fragment was taken");
            }
        }
        let mut v6 = alloc::vec![0u8; 40 + 8 + 16 + 8];
        (v6[0], v6[6]) = (0x60, NEXTHDR_HOP);
        (v6[40], v6[48], v6[49]) = (NEXTHDR_DEST, IP_PROTO_UDP, 1);
        let at = Headers {
            v6: true,
            l3: 0,
            l4: 64,
            proto: IP_PROTO_UDP,
        };
        if headers_at(&v6, 0, ETHERTYPE_IPV6) != Some(at)
            || headers_at(&v6[..60], 0, ETHERTYPE_IPV6).is_some()
            || headers_at(&v6, 0, 0x0806).is_some()
        {
            return TestResult::Fail("IPv6 extension headers");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gso", smoke_gso_finds_the_headers);
}
