// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Packet builders + parsers for the minimal ARP / IPv4 / ICMP
//! stack the kernel uses to be ping-able under QEMU's user-mode
//! network backend.
//!
//! Layouts are spec-direct (no_std structs with `repr(C)`, big-
//! endian wire fields explicitly converted via `to_be` / `from_be`
//! at the boundary). No allocations — everything works against a
//! caller-supplied byte buffer.

// ── Ethernet ────────────────────────────────────────────────────────

pub const ETH_HDR_LEN: usize = 14;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

/// Build an Ethernet header at `out[0..14]`. Returns the byte
/// slice extending past the header so callers can write the
/// payload immediately after.
pub fn write_eth_header(
    out: &mut [u8],
    dst: [u8; 6],
    src: [u8; 6],
    ethertype: u16,
) -> Option<&mut [u8]> {
    if out.len() < ETH_HDR_LEN {
        return None;
    }
    out[0..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    out[12..14].copy_from_slice(&ethertype.to_be_bytes());
    Some(&mut out[ETH_HDR_LEN..])
}

/// Decoded Ethernet header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ethertype: u16,
}

pub fn parse_eth_header(buf: &[u8]) -> Option<(EthHeader, &[u8])> {
    if buf.len() < ETH_HDR_LEN {
        return None;
    }
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    dst.copy_from_slice(&buf[0..6]);
    src.copy_from_slice(&buf[6..12]);
    let ethertype = u16::from_be_bytes([buf[12], buf[13]]);
    Some((
        EthHeader {
            dst,
            src,
            ethertype,
        },
        &buf[ETH_HDR_LEN..],
    ))
}

/// The source address of the IPv4 packet in the Ethernet frame `frame`, all zero where
/// there is none.
pub(crate) fn source_of(frame: &[u8]) -> [u8; 4] {
    match frame.get(ETH_HDR_LEN + 12..ETH_HDR_LEN + 16) {
        Some(raw) if frame[12..14] == ETHERTYPE_IPV4.to_be_bytes() => {
            [raw[0], raw[1], raw[2], raw[3]]
        }
        _ => [0; 4],
    }
}

// ── ARP ─────────────────────────────────────────────────────────────

pub const ARP_PAYLOAD_LEN: usize = 28;
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

/// Decoded ARP packet (Ethernet + IPv4 only — htype=1, ptype=0x0800).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub op: u16,
    pub sha: [u8; 6],
    pub spa: [u8; 4],
    pub tha: [u8; 6],
    pub tpa: [u8; 4],
}

pub fn parse_arp(buf: &[u8]) -> Option<ArpPacket> {
    if buf.len() < ARP_PAYLOAD_LEN {
        return None;
    }
    let htype = u16::from_be_bytes([buf[0], buf[1]]);
    let ptype = u16::from_be_bytes([buf[2], buf[3]]);
    let hlen = buf[4];
    let plen = buf[5];
    if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
        return None;
    }
    let op = u16::from_be_bytes([buf[6], buf[7]]);
    let mut sha = [0u8; 6];
    sha.copy_from_slice(&buf[8..14]);
    let mut spa = [0u8; 4];
    spa.copy_from_slice(&buf[14..18]);
    let mut tha = [0u8; 6];
    tha.copy_from_slice(&buf[18..24]);
    let mut tpa = [0u8; 4];
    tpa.copy_from_slice(&buf[24..28]);
    Some(ArpPacket {
        op,
        sha,
        spa,
        tha,
        tpa,
    })
}

pub fn write_arp(buf: &mut [u8], pkt: &ArpPacket) -> Option<usize> {
    if buf.len() < ARP_PAYLOAD_LEN {
        return None;
    }
    buf[0..2].copy_from_slice(&1u16.to_be_bytes()); // htype = Ethernet
    buf[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // ptype = IPv4
    buf[4] = 6;
    buf[5] = 4; // hlen, plen
    buf[6..8].copy_from_slice(&pkt.op.to_be_bytes());
    buf[8..14].copy_from_slice(&pkt.sha);
    buf[14..18].copy_from_slice(&pkt.spa);
    buf[18..24].copy_from_slice(&pkt.tha);
    buf[24..28].copy_from_slice(&pkt.tpa);
    Some(ARP_PAYLOAD_LEN)
}

/// Build a complete ARP request frame (Ethernet header + ARP body)
/// in `out`. Returns the total byte count.
pub fn build_arp_request(
    out: &mut [u8],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    target_ip: [u8; 4],
) -> Option<usize> {
    let body = write_eth_header(out, [0xFF; 6], src_mac, ETHERTYPE_ARP)?;
    let _ = write_arp(
        body,
        &ArpPacket {
            op: ARP_OP_REQUEST,
            sha: src_mac,
            spa: src_ip,
            tha: [0; 6],
            tpa: target_ip,
        },
    )?;
    Some(ETH_HDR_LEN + ARP_PAYLOAD_LEN)
}

/// Build a complete ARP reply frame (Ethernet + ARP) targeted at
/// the request's sender. Returns the total byte count.
pub fn build_arp_reply(
    out: &mut [u8],
    our_mac: [u8; 6],
    our_ip: [u8; 4],
    request: &ArpPacket,
) -> Option<usize> {
    let body = write_eth_header(out, request.sha, our_mac, ETHERTYPE_ARP)?;
    let _ = write_arp(
        body,
        &ArpPacket {
            op: ARP_OP_REPLY,
            sha: our_mac,
            spa: our_ip,
            tha: request.sha,
            tpa: request.spa,
        },
    )?;
    Some(ETH_HDR_LEN + ARP_PAYLOAD_LEN)
}

// ── IPv4 ────────────────────────────────────────────────────────────

pub const IPV4_HDR_LEN: usize = 20;
pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_UDP: u8 = 17;
pub const IP_PROTO_TCP: u8 = 6;

/// Compute the ones-complement IP checksum (RFC 1071).
pub fn ip_checksum(buf: &[u8]) -> u16 {
    !ones_complement_sum(buf)
}

/// RFC 1071 one's-complement sum of `buf` taken as big-endian 16-bit words
/// (an odd trailing byte is padded with a zero low byte), folded to 16 bits
/// but **not** complemented. `ip_checksum(buf) == !ones_complement_sum(buf)`.
///
/// Partial sums of disjoint buffers combine with [`ones_complement_add`] as
/// long as every buffer but the last has even length, which lets callers sum
/// a pseudo-header and an L4 segment in place instead of first copying both
/// into a scratch `Vec`.
///
/// Speed: buffers of 256 bytes or more first try the vector path
/// in `narf_crypto::simd` (#3616: AVX-512BW/AVX2 in the wide-SIMD
/// guard on x86, NEON on aarch64); below that the section entry
/// would cost more than it saves, and where no vector path is
/// available the scalar path below runs. The scalar
/// sum is accumulated 8 bytes per step into a `u64` (as two 32-bit
/// halves, so it cannot overflow for any buffer under 16 GiB) rather than 2
/// bytes per step into a `u32`. Two RFC 1071 properties make this exact: the sum is
/// independent of word width (2^16 ≡ 1 mod 0xFFFF, so a 32-bit word sums to
/// the same residue as its two 16-bit halves), and of byte order (summing
/// native-endian words yields the byte-swapped sum, undone once at the end by
/// `u16::from_be`).
#[inline]
pub fn ones_complement_sum(buf: &[u8]) -> u16 {
    if buf.len() >= 256 {
        if let Some(sum) = narf_crypto::simd::ones_complement_sum(buf) {
            return sum;
        }
    }
    ones_complement_sum_scalar(buf)
}

/// The scalar [`ones_complement_sum`], kept as the small-buffer and
/// no-vector path and as the fixture oracle for the vector path.
#[inline]
pub(crate) fn ones_complement_sum_scalar(buf: &[u8]) -> u16 {
    let mut acc: u64 = 0;
    let mut words = buf.chunks_exact(8);
    for w in &mut words {
        let w = u64::from_ne_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
        acc += (w & 0xFFFF_FFFF) + (w >> 32);
    }
    // The remainder starts at an 8-byte (hence 2-byte) aligned offset, so its
    // native-endian 32/16-bit words line up with the wire's 16-bit words.
    let mut rem = words.remainder();
    if rem.len() >= 4 {
        acc += u64::from(u32::from_ne_bytes([rem[0], rem[1], rem[2], rem[3]]));
        rem = &rem[4..];
    }
    if rem.len() >= 2 {
        acc += u64::from(u16::from_ne_bytes([rem[0], rem[1]]));
        rem = &rem[2..];
    }
    if let [last] = rem {
        acc += u64::from(u16::from_ne_bytes([*last, 0]));
    }
    // Fold 64 -> 32 -> 16 bits with end-around carry.
    let s = (acc & 0xFFFF_FFFF) + (acc >> 32);
    let s = (s & 0xFFFF_FFFF) + (s >> 32);
    let mut s = s as u32;
    s = (s & 0xFFFF) + (s >> 16);
    s = (s & 0xFFFF) + (s >> 16);
    u16::from_be(s as u16)
}

/// One's-complement (end-around-carry) addition of two folded 16-bit sums
/// from [`ones_complement_sum`].
#[inline]
pub const fn ones_complement_add(a: u16, b: u16) -> u16 {
    let s = a as u32 + b as u32;
    ((s & 0xFFFF) + (s >> 16)) as u16
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    pub total_len: u16,
    pub protocol: u8,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
}

pub fn parse_ipv4(buf: &[u8]) -> Option<(Ipv4Header, &[u8])> {
    if buf.len() < IPV4_HDR_LEN {
        return None;
    }
    let ver_ihl = buf[0];
    if ver_ihl >> 4 != 4 {
        return None;
    }
    let ihl = (ver_ihl & 0xF) as usize * 4;
    if ihl < IPV4_HDR_LEN || buf.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]);
    // RFC 791: Total Length counts the header too, so it can never be
    // smaller than IHL. Without the lower bound a hostile `total_len`
    // below `ihl` made the payload slice `buf[ihl..total_len]` panic —
    // a remote kernel panic from a single malformed frame.
    if (total_len as usize) < ihl || total_len as usize > buf.len() {
        return None;
    }
    let protocol = buf[9];
    let mut src = [0u8; 4];
    src.copy_from_slice(&buf[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&buf[16..20]);
    Some((
        Ipv4Header {
            total_len,
            protocol,
            src_ip: src,
            dst_ip: dst,
        },
        &buf[ihl..total_len as usize],
    ))
}

/// Write a 20-byte IPv4 header. Caller fills in the payload after
/// the header window then calls `set_ipv4_checksum` to finalize. The TTL is
/// that of the initial network namespace ([`crate::ip_sysctl::default_ttl`]).
pub fn write_ipv4_header(
    out: &mut [u8],
    total_len: u16,
    protocol: u8,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
) -> Option<&mut [u8]> {
    if out.len() < IPV4_HDR_LEN {
        return None;
    }
    out[0] = (4 << 4) | 5; // ver=4, IHL=5
    out[1] = 0; // ToS = 0
    out[2..4].copy_from_slice(&total_len.to_be_bytes());
    out[4..6].copy_from_slice(&0u16.to_be_bytes()); // ID = 0
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF flag, frag = 0
    out[8] = narf_lib::sysctl::ipv4::ip_default_ttl(); // net.ipv4.ip_default_ttl
    out[9] = protocol;
    out[10..12].copy_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    out[12..16].copy_from_slice(&src_ip);
    out[16..20].copy_from_slice(&dst_ip);
    Some(&mut out[IPV4_HDR_LEN..])
}

/// Compute + install the IPv4 header checksum at `out[0..20]`.
/// Call after the header is fully populated and before sending.
pub fn set_ipv4_checksum(out: &mut [u8]) {
    out[10] = 0;
    out[11] = 0;
    let cs = ip_checksum(&out[..IPV4_HDR_LEN]);
    out[10..12].copy_from_slice(&cs.to_be_bytes());
}

// ── ICMP echo ───────────────────────────────────────────────────────

pub const ICMP_ECHO_REQUEST: u8 = 8;
pub const ICMP_ECHO_REPLY: u8 = 0;

/// Decoded ICMP echo header (8 bytes; payload follows).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IcmpEcho {
    pub kind: u8, // 8 = request, 0 = reply
    pub code: u8,
    pub identifier: u16,
    pub seq: u16,
}

pub fn parse_icmp_echo(buf: &[u8]) -> Option<(IcmpEcho, &[u8])> {
    if buf.len() < 8 {
        return None;
    }
    let kind = buf[0];
    let code = buf[1];
    let identifier = u16::from_be_bytes([buf[4], buf[5]]);
    let seq = u16::from_be_bytes([buf[6], buf[7]]);
    Some((
        IcmpEcho {
            kind,
            code,
            identifier,
            seq,
        },
        &buf[8..],
    ))
}

/// Build a complete ICMP echo-request frame (Ethernet + IPv4 +
/// ICMP, no payload). Returns total byte count.
pub fn build_icmp_echo_request(
    out: &mut [u8],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    identifier: u16,
    seq: u16,
) -> Option<usize> {
    let total = ETH_HDR_LEN + IPV4_HDR_LEN + 8;
    if out.len() < total {
        return None;
    }
    let _ = write_eth_header(out, dst_mac, src_mac, ETHERTYPE_IPV4)?;
    {
        let ip_buf = &mut out[ETH_HDR_LEN..];
        let _ = write_ipv4_header(
            ip_buf,
            (IPV4_HDR_LEN + 8) as u16,
            IP_PROTO_ICMP,
            src_ip,
            dst_ip,
        )?;
    }
    {
        let icmp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        out[icmp_off] = ICMP_ECHO_REQUEST;
        out[icmp_off + 1] = 0;
        out[icmp_off + 2] = 0;
        out[icmp_off + 3] = 0;
        out[icmp_off + 4..icmp_off + 6].copy_from_slice(&identifier.to_be_bytes());
        out[icmp_off + 6..icmp_off + 8].copy_from_slice(&seq.to_be_bytes());
        let cs = ip_checksum(&out[icmp_off..icmp_off + 8]);
        out[icmp_off + 2..icmp_off + 4].copy_from_slice(&cs.to_be_bytes());
    }
    set_ipv4_checksum(&mut out[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
    Some(total)
}
