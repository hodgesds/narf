// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/linux/virtio_net.h (__virtio_net_hdr_to_skb,
// virtio_net_hdr_tnl_to_skb, virtio_net_hdr_from_skb),
// drivers/net/tun_vnet.h, include/uapi/linux/virtio_net.h (v7.4).
// Linux kernel credits: see LICENSES.md.

//! `struct virtio_net_hdr`, which stands before a packet and says what its
//! sender left to do: a checksum, and the cutting into segments. A program
//! writes it before a packet on `/dev/net/tun` and reads it there
//! ([`crate::tun_pi`]), so nothing in it is believed: [`VnetHdr::offload`]
//! holds each length and offset against the packet.

use crate::gso::{headers_at, Gso, GsoKind, Offload, PartialCsum, Tunnel};
use crate::pkt::{ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HDR_LEN, IP_PROTO_TCP, IP_PROTO_UDP};
use crate::pkt_udp::UDP_HDR_LEN;

/// `sizeof(struct virtio_net_hdr)`.
pub(crate) const HDR_LEN: usize = 10;
/// `sizeof(struct virtio_net_hdr_v1_hash_tunnel)`: a header at least this long
/// has the offsets of a UDP tunnel.
pub(crate) const TUNNEL_HDR_LEN: usize = 24;

/// `VIRTIO_NET_HDR_F_NEEDS_CSUM` and `VIRTIO_NET_HDR_F_UDP_TUNNEL_CSUM`.
pub(crate) const F_NEEDS_CSUM: u8 = 1;
/// `VIRTIO_NET_HDR_F_DATA_VALID`: nobody has to look at the checksum again.
pub(crate) const F_DATA_VALID: u8 = 2;
pub(crate) const F_UDP_TUNNEL_CSUM: u8 = 8;
/// `VIRTIO_NET_HDR_GSO_*`.
const GSO_NONE: u8 = 0;
pub(crate) const GSO_TCPV4: u8 = 1;
const GSO_UDP: u8 = 3;
pub(crate) const GSO_TCPV6: u8 = 4;
pub(crate) const GSO_UDP_L4: u8 = 5;
pub(crate) const GSO_UDP_TUNNEL_IPV4: u8 = 0x20;
const GSO_UDP_TUNNEL_IPV6: u8 = 0x40;
const GSO_UDP_TUNNEL: u8 = GSO_UDP_TUNNEL_IPV4 | GSO_UDP_TUNNEL_IPV6;
pub(crate) const GSO_ECN: u8 = 0x80;

/// `TCP_MIN_GSO_SIZE`.
const TCP_MIN_GSO_SIZE: u16 = 8;
/// `GSO_BY_FRAGS`.
const GSO_BY_FRAGS: u16 = 0xffff;
/// `sizeof(struct iphdr)`, `struct ipv6hdr` and `struct tcphdr`.
const IPHDR_LEN: usize = 20;
const IPV6HDR_LEN: usize = 40;
const TCPHDR_LEN: usize = 20;
/// `offsetof(struct tcphdr, check)` and `offsetof(struct udphdr, check)`.
const TCP_CSUM: usize = 16;
const UDP_CSUM: usize = 6;

/// `struct virtio_net_hdr`, with the two offsets that
/// `struct virtio_net_hdr_v1_hash_tunnel` adds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub outer_th_offset: u16,
    pub inner_nh_offset: u16,
}

impl VnetHdr {
    /// The header in `raw`, which is zero where the program's header ended
    /// before. The tunnel's offsets are little-endian whatever `little` says.
    pub(crate) fn parse(raw: &[u8; TUNNEL_HDR_LEN], little: bool) -> Self {
        let word = |at: usize| {
            let word = [raw[at], raw[at + 1]];
            if little {
                u16::from_le_bytes(word)
            } else {
                u16::from_be_bytes(word)
            }
        };
        Self {
            flags: raw[0],
            gso_type: raw[1],
            hdr_len: word(2),
            gso_size: word(4),
            csum_start: word(6),
            csum_offset: word(8),
            outer_th_offset: u16::from_le_bytes([raw[20], raw[21]]),
            inner_nh_offset: u16::from_le_bytes([raw[22], raw[23]]),
        }
    }

    /// `struct virtio_net_hdr` without the tunnel's offsets.
    pub(crate) fn encode(&self, little: bool) -> [u8; HDR_LEN] {
        let mut raw = [0u8; HDR_LEN];
        raw[0] = self.flags;
        raw[1] = self.gso_type;
        let words = [
            self.hdr_len,
            self.gso_size,
            self.csum_start,
            self.csum_offset,
        ];
        for (at, word) in raw[2..].chunks_exact_mut(2).zip(words) {
            at.copy_from_slice(&if little {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            });
        }
        raw
    }

    /// `struct virtio_net_hdr_v1_hash_tunnel`. A packet with a tunnel has it in
    /// little-endian words whatever `little` says.
    pub(crate) fn encode_tunnel(&self, little: bool) -> [u8; TUNNEL_HDR_LEN] {
        let mut raw = [0u8; TUNNEL_HDR_LEN];
        let little = little || self.gso_type & GSO_UDP_TUNNEL != 0;
        raw[..HDR_LEN].copy_from_slice(&self.encode(little));
        raw[20..22].copy_from_slice(&self.outer_th_offset.to_le_bytes());
        raw[22..24].copy_from_slice(&self.inner_nh_offset.to_le_bytes());
        raw
    }

    /// `__tun_vnet_hdr_get`: the bytes at the front of the packet that the
    /// header speaks of, all of which have to be there.
    pub(crate) fn header_len(&self) -> usize {
        let hdr_len = usize::from(self.hdr_len);
        if self.flags & F_NEEDS_CSUM == 0 {
            return hdr_len;
        }
        hdr_len.max(usize::from(self.csum_start) + usize::from(self.csum_offset) + 2)
    }

    /// `virtio_net_hdr_tnl_from_skb`: the header for a packet with this left to
    /// do. `None` for one that no header describes, as a tunnel without
    /// `tunnels`.
    pub(crate) fn of(offload: &Offload, tunnels: bool) -> Option<Self> {
        let mut hdr = Self::default();
        if let Some(gso) = &offload.gso {
            hdr.gso_type = match gso.kind {
                GsoKind::Tcp4 => GSO_TCPV4,
                GsoKind::Tcp6 => GSO_TCPV6,
                GsoKind::UdpL4 => GSO_UDP_L4,
                GsoKind::UdpFragments => return None,
            };
            if gso.ecn {
                hdr.gso_type |= GSO_ECN;
            }
            hdr.gso_size = gso.size;
            hdr.hdr_len = u16::try_from(gso.hdr_len).ok()?;
        }
        if let Some(csum) = &offload.csum {
            hdr.flags = F_NEEDS_CSUM;
            hdr.csum_start = u16::try_from(csum.start).ok()?;
            hdr.csum_offset = u16::try_from(csum.offset).ok()?;
        } else if offload.valid {
            hdr.flags = F_DATA_VALID;
        }
        if let Some(tunnel) = offload.gso.and_then(|gso| gso.tunnel) {
            if !tunnels {
                return None;
            }
            hdr.gso_type |= if tunnel.outer_v6 {
                GSO_UDP_TUNNEL_IPV6
            } else {
                GSO_UDP_TUNNEL_IPV4
            };
            if tunnel.csum {
                hdr.flags |= F_UDP_TUNNEL_CSUM;
            }
            hdr.outer_th_offset = u16::try_from(tunnel.outer_l4).ok()?;
            hdr.inner_nh_offset = u16::try_from(tunnel.inner_l3).ok()?;
        }
        Some(hdr)
    }

    /// `virtio_net_hdr_tnl_to_skb`: what the header asks to be done with
    /// `packet`, `None` if the two do not fit (-EINVAL). `protocol` is that of
    /// the packet if it starts with its IP header; one that starts with an
    /// Ethernet header says it itself (`None`). A tunnel is refused unless
    /// `tunnels`.
    pub(crate) fn offload(
        &self,
        packet: &[u8],
        protocol: Option<u16>,
        tunnels: bool,
    ) -> Option<Offload> {
        let (l3, protocol) = match protocol {
            Some(protocol) => (0, protocol),
            None => (ETH_HDR_LEN, crate::raw_sock::tx_protocol(packet)),
        };
        let tunnel_type = self.gso_type & GSO_UDP_TUNNEL;
        if tunnel_type == 0 {
            return self.plain(packet, l3, protocol, self.gso_type);
        }
        // Not agreed on, or over both IPv4 and IPv6.
        if !tunnels || tunnel_type == GSO_UDP_TUNNEL {
            return None;
        }
        // What is inside is cut, and not into fragments; and it has its own
        // checksum left to do.
        let inner_type = self.gso_type & !(GSO_ECN | GSO_UDP_TUNNEL);
        if matches!(inner_type, GSO_NONE | GSO_UDP) || self.flags & F_NEEDS_CSUM == 0 {
            return None;
        }
        let ip_len = |v6: bool| if v6 { IPV6HDR_LEN } else { IPHDR_LEN };
        let outer_v6 = tunnel_type == GSO_UDP_TUNNEL_IPV6;
        let outer_l4 = usize::from(self.outer_th_offset);
        let inner_l3 = usize::from(self.inner_nh_offset);
        let inner_l4 = usize::from(self.csum_start);
        if outer_l4 < ETH_HDR_LEN + ip_len(outer_v6)
            || inner_l3 < outer_l4 + UDP_HDR_LEN
            || inner_l4 < inner_l3 + ip_len(inner_type == GSO_TCPV6)
        {
            return None;
        }
        let mut offload = self.plain(packet, l3, protocol, self.gso_type & !GSO_UDP_TUNNEL)?;
        // `virtio_net_tnl_offsets_ok`.
        let outer = headers_at(packet, l3, protocol)?;
        if outer.v6 != outer_v6 || outer.proto != IP_PROTO_UDP || outer.l4 != outer_l4 {
            return None;
        }
        // Only the packet says which IP is around a UDP datagram.
        if inner_type == GSO_UDP_L4 {
            let inner_v6 = packet.get(inner_l3)? >> 4 == 6;
            if inner_l4 < inner_l3 + ip_len(inner_v6) {
                return None;
            }
        }
        let csum = self.flags & F_UDP_TUNNEL_CSUM != 0;
        if let Some(gso) = &mut offload.gso {
            gso.tunnel = Some(Tunnel {
                outer_v6,
                outer_l4,
                inner_l3,
                csum,
            });
        }
        Some(offload)
    }

    /// `__virtio_net_hdr_to_skb`, for `gso_type` without a tunnel. The header
    /// of protocol `protocol` starts at `l3`.
    fn plain(&self, packet: &[u8], l3: usize, protocol: u16, gso_type: u8) -> Option<Offload> {
        // The kind, the shortest IP header, and the protocol with the length of
        // its header.
        let kind = match gso_type & !GSO_ECN {
            // ECN of nothing is no type.
            GSO_NONE if gso_type == GSO_NONE => None,
            GSO_TCPV4 => Some((GsoKind::Tcp4, IPHDR_LEN, IP_PROTO_TCP, TCPHDR_LEN)),
            GSO_TCPV6 => Some((GsoKind::Tcp6, IPV6HDR_LEN, IP_PROTO_TCP, TCPHDR_LEN)),
            GSO_UDP => Some((GsoKind::UdpFragments, IPHDR_LEN, IP_PROTO_UDP, UDP_HDR_LEN)),
            GSO_UDP_L4 => Some((GsoKind::UdpL4, IPHDR_LEN, IP_PROTO_UDP, UDP_HDR_LEN)),
            _ => return None,
        };
        let (_, ip_len, _, l4_len) = kind.unwrap_or((GsoKind::Tcp4, IPHDR_LEN, 0, 0));
        if kind.is_some() && self.gso_size == 0 {
            return None;
        }

        let mut offload = Offload::default();
        if self.flags & F_NEEDS_CSUM != 0 {
            let start = usize::from(self.csum_start);
            let offset = usize::from(self.csum_offset);
            if start + l4_len.max(offset + 2) > packet.len() || start < ip_len {
                return None;
            }
            offload.csum = Some(PartialCsum { start, offset });
        }
        let Some((kind, _, proto, _)) = kind else {
            return Some(offload);
        };
        let l4 = match offload.csum {
            Some(csum) => csum.start,
            None => {
                // UFO does not say whether it is IPv4 or IPv6.
                let at = headers_at(packet, l3, protocol)?;
                let v6 = match kind {
                    GsoKind::Tcp4 => false,
                    GsoKind::Tcp6 => true,
                    GsoKind::UdpFragments | GsoKind::UdpL4 => at.v6,
                };
                if at.proto != proto || at.v6 != v6 {
                    return None;
                }
                at.l4
            }
        };
        let hdr_len = l4 + l4_len;
        let payload = packet.len().checked_sub(hdr_len)?;
        let mut size = self.gso_size;
        let mut cut = payload;
        match kind {
            // The UDP header is in the first fragment.
            GsoKind::UdpFragments => cut += l4_len,
            GsoKind::UdpL4 => {
                let sound = offload.csum.is_some_and(|csum| csum.offset == UDP_CSUM)
                    && payload <= usize::from(size) * crate::udp_gso::UDP_MAX_SEGMENTS
                    && gso_type & GSO_ECN == 0;
                if !sound {
                    return None;
                }
            }
            GsoKind::Tcp4 | GsoKind::Tcp6 => {
                if offload.csum.is_some_and(|csum| csum.offset != TCP_CSUM) {
                    return None;
                }
                size = size.max(TCP_MIN_GSO_SIZE);
            }
        }
        if size == GSO_BY_FRAGS {
            return None;
        }
        // "Too small packets are not really GSO ones."
        offload.gso = (cut > usize::from(size)).then_some(Gso {
            kind,
            size,
            ecn: gso_type & GSO_ECN != 0,
            hdr_len,
            tunnel: None,
        });
        Some(offload)
    }
}

/// The EtherType that an IP packet without a link header has by its version
/// (`tun_get_user` for `IFF_NO_PI`).
pub(crate) fn ip_ethertype(packet: &[u8]) -> Option<u16> {
    match packet.first()? >> 4 {
        4 => Some(ETHERTYPE_IPV4),
        6 => Some(ETHERTYPE_IPV6),
        _ => None,
    }
}
