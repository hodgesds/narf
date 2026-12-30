// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Software generic receive offload (GRO): coalesce consecutive in-order
//! segments of one TCP flow into a single larger frame before the stack
//! processes them, the receive-side mirror of TSO/GSO. Fewer trips through
//! `handle_segment` per byte is the win at high RX rates.
//!
//! Linux `net/core/gro.c` (`gro_receive_skb`, `dev_gro_receive`,
//! `gro_list_prepare`, `gro_flush_oldest`, `__gro_flush`) with the protocol
//! layers it calls: `vlan_gro_receive` (net/8021q/vlan_core.c),
//! `inet_gro_receive` (net/ipv4/af_inet.c), `ipv6_gro_receive` and
//! `ipv6_gro_pull_exthdrs` (net/ipv6/ip6_offload.c), `tcp4_gro_receive` /
//! `tcp6_gro_receive` and `tcp_gro_receive` (net/ipv4/tcp_offload.c,
//! net/ipv6/tcpv6_offload.c).
//!
//! [`napi_gro_receive`] is where a received frame whose XDP verdict was
//! PASS enters the stack, as in Linux: GRO first, then RPS steering
//! (`netif_receive_skb_internal`), then the receive core
//! (`__netif_receive_skb_core`: the AF_PACKET taps, VLAN, the protocol
//! handlers). The taps therefore see the merged frame, as `tcpdump` on a
//! Linux GRO device does. GRO is skipped (`netif_elide_gro`) on a device
//! without `NETIF_F_GRO` or with a generic XDP program attached, on
//! loopback (no NAPI poll to flush it), and for a frame with no device.
//!
//! The merge rules are Linux's: only a checksum-valid, unfragmented,
//! unpadded IPv4 or IPv6 TCP segment is eligible, and it joins a held flow
//! only when it continues the sequence and every other header field — ACK,
//! window, TCP options, and the network-layer fields (IPv4: TTL, TOS, DF
//! and the IP ID pattern; IPv6: traffic class and hop limit) — matches.
//! Anything else is passed through untouched or flushes the flow, so GRO
//! never reorders a connection, hides a control flag, or launders a
//! corrupted segment with a fresh checksum.
//!
//! Held flows live in `GRO_HASH_BUCKETS` buckets chosen by the frame's raw
//! hash, at most `MAX_GRO_SKBS` per bucket (the oldest goes first); a flush
//! walks the buckets in order and each from its oldest flow. Tables are per
//! CPU: a driver offers and flushes a burst on the same CPU, as its pinned
//! RX poller does.
//!
//! LINUX-GAP: a merged segment carries a full TCP checksum, not
//! `tcp_gro_complete`'s `CHECKSUM_PARTIAL` pseudo-header sum, so a tap reads
//! a valid checksum in it (the auxdata status is `TP_STATUS_CSUMNOTREADY`,
//! as for Linux's `CHECKSUM_PARTIAL` skb). NARF has no `CHECKSUM_PARTIAL`
//! receive path for a forwarded merged frame to finish the sum on.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::iface::NetIfaceSnapshot;
use crate::pkt::{
    ip_checksum, set_ipv4_checksum, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HDR_LEN, IPV4_HDR_LEN,
    IP_PROTO_TCP,
};
use crate::pkt_ipv6::IPV6_HDR_LEN;
use crate::pkt_tcp::{
    ipv4_pseudo_checksum, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN, FLAG_URG,
};

/// `GRO_HASH_BUCKETS`.
const GRO_HASH_BUCKETS: usize = 8;
/// `MAX_GRO_SKBS`: flows held per bucket; one more evicts the bucket's
/// oldest (`gro_flush_oldest`).
const MAX_GRO_SKBS: usize = 8;
/// `GRO_LEGACY_MAX_SIZE` (the default `gro_max_size` and
/// `gro_ipv4_max_size`): `skb_gro_receive` refuses a segment that would
/// take the merged packet, from its network header, to this size.
const GRO_LEGACY_MAX_SIZE: usize = 65_536;
/// TCP flags that end a batch (`tcp_gro_receive`'s `out_check_final`). FIN,
/// SYN, RST and URG segments are never held; PSH may join a flow, then flushes
/// it.
const NON_COALESCE_FLAGS: u8 = FLAG_SYN | FLAG_FIN | FLAG_RST | FLAG_URG;
/// IPv4 "don't fragment".
const IP_DF: u16 = 0x4000;
/// `IP6_MAX_EXT_HDRS_CNT`: `ipv6_gro_pull_exthdrs` stops after this many
/// extension headers, leaving the packet unaggregated.
const IP6_MAX_EXT_HDRS_CNT: usize = 12;
/// The IPv6 extension headers with `INET6_PROTO_GSO_EXTHDR` offloads
/// (`ipv6_exthdrs_offload_init`): hop-by-hop, routing, destination options.
const NEXTHDR_HOP: u8 = 0;
const NEXTHDR_ROUTING: u8 = 43;
const NEXTHDR_DEST: u8 = 60;

/// A flow's identity below the MAC header: the network-layer fields every
/// segment of it shares (`inet_gro_receive` / `ipv6_gro_receive`'s
/// `same_flow` checks) and the ports `tcp_gro_lookup` compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FlowKey {
    /// IPv6 (the addresses fill all 16 bytes) rather than IPv4 (the first 4).
    v6: bool,
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    /// IPv6: version and flow label (`first_word & htonl(0xF00FFFFF)`) and
    /// the first next header; 0 for IPv4.
    v6_word: u32,
    v6_nexthdr: u8,
}

/// What Linux compares besides the IP and TCP headers before two frames
/// can be one flow (`gro_list_prepare`), plus the frame's checksum state.
#[derive(Clone, Copy, Debug, Default)]
pub struct GroSkb<'a> {
    /// `skb->dev`: the interface the frame is delivered on.
    pub iface: &'a str,
    /// The namespace of `iface`.
    pub net_ns_id: u64,
    /// `p->vlan_all ^ skb->vlan_all` and the in-frame tags
    /// `vlan_gro_receive` compares (`compare_vlan_header`), outermost first.
    pub tags: crate::rx_core::TagTrail,
    /// `skb_get_hash_raw`: frames whose hashes differ are never one flow,
    /// and the hash picks the bucket (`& (GRO_HASH_BUCKETS - 1)`).
    pub hash: u32,
    /// `skb_network_offset`: the MAC header (`compare_ether_header` over
    /// `frame[..net_off]`) ends here and the IP header starts.
    pub net_off: usize,
    /// `skb_record_rx_queue`: kept on the merged frame (`skb_get_rx_queue`
    /// survives GRO), from its first segment.
    pub queue: Option<u16>,
    /// `skb->ip_summed == CHECKSUM_UNNECESSARY` from the driver:
    /// `NAPI_GRO_CB(skb)->csum_cnt` is non-zero, so `tcp4_gro_receive` /
    /// `tcp6_gro_receive`'s `skb_gro_checksum_validate` does not sum the TCP
    /// checksum. The IPv4 header is summed regardless (`inet_gro_receive`).
    pub csum_unnecessary: bool,
    /// The other skb fields the driver set; the merged frame keeps its
    /// first segment's (`skb_gro_receive` grows the first skb).
    pub meta: crate::RxMeta,
}

impl GroSkb<'_> {
    fn same_l2(&self, h: &Held, frame: &[u8]) -> bool {
        h.iface == self.iface
            && h.net_ns_id == self.net_ns_id
            && h.tags == self.tags
            && h.hash == self.hash
            && h.net_off == self.net_off
            && h.frame.get(..self.net_off) == frame.get(..self.net_off)
    }

    fn bucket(&self) -> usize {
        self.hash as usize & (GRO_HASH_BUCKETS - 1)
    }
}

#[derive(Debug)]
struct Held {
    /// Interface the held frames are delivered on; a flushed frame is
    /// dispatched back to it (the per-CPU table may interleave ifaces via the
    /// busy-wait drain fan-out, so flows are tagged, not assumed).
    iface: String,
    net_ns_id: u64,
    tags: crate::rx_core::TagTrail,
    hash: u32,
    queue: Option<u16>,
    meta: crate::RxMeta,
    net_off: usize,
    key: FlowKey,
    frame: Vec<u8>,
    tcp_off: usize,
    tcp_header_len: usize,
    next_seq: u32,
    /// Segments merged so far (`NAPI_GRO_CB(p)->count`).
    segs: u16,
    /// Payload length of the first segment: the flow's MSS (`gso_size`).
    mss: usize,
    /// IPv4: IP ID of the first segment.
    ip_id: u16,
    /// IPv4: whether the flow's IP ID stays fixed (`ip_fixedid`), decided by
    /// the second segment; `None` while only one segment is held.
    fixed_id: Option<bool>,
    /// The jiffy of the first segment (`NAPI_GRO_CB(skb)->age`).
    since: u64,
}

/// What became of a frame passed to [`Gro::offer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// GRO kept (a copy of) the frame; a later offer or `flush` releases it.
    Held,
    /// The caller delivers the frame it offered, unchanged, after the frames
    /// `offer` flushed (`GRO_NORMAL`). `verified` is true when GRO validated
    /// its IP header and either summed its TCP checksum or the driver had
    /// (`CHECKSUM_UNNECESSARY`): `skb_gro_incr_csum_unnecessary` leaves the
    /// skb `CHECKSUM_UNNECESSARY`, so the stack need not sum it again.
    Deliver { verified: bool },
}

/// A frame GRO releases from its table. Its IP header passed GRO's check
/// and its TCP checksum GRO's (or the driver's) validation.
#[derive(Debug)]
pub struct Released {
    /// The interface the frame is delivered on.
    pub iface: String,
    pub net_ns_id: u64,
    /// The frame from its MAC header.
    pub frame: Vec<u8>,
    /// Where the IP header starts.
    pub net_off: usize,
    /// `skb->hash` of the first segment.
    pub hash: u32,
    /// The RX queue the first segment recorded.
    pub queue: Option<u16>,
    /// The first segment's skb fields, `CHECKSUM_UNNECESSARY` and with
    /// `gro_segs` the number of segments merged (`NAPI_GRO_CB(skb)->count`).
    pub meta: crate::RxMeta,
}

/// Per-RX-queue GRO coalescer (`struct gro_node`). Create one per RX pump;
/// `offer` each frame and `flush` at poll-complete.
#[derive(Debug, Default)]
pub struct Gro {
    /// `gro->hash[]`: each bucket's held flows, oldest first.
    hash: [Vec<Held>; GRO_HASH_BUCKETS],
}

/// A parsed view of an eligible TCP data segment.
struct Parsed {
    key: FlowKey,
    tcp_off: usize,
    tcp_header_len: usize,
    seq: u32,
    flags: u8,
    payload_len: usize,
    /// IPv4 ID; 0 for IPv6.
    ip_id: u16,
}

/// The network protocol of a frame whose IP header starts at `eth`: the
/// type field in front of it (`skb->protocol`, or a VLAN header's
/// encapsulated protocol).
fn l3_proto(frame: &[u8], eth: usize) -> Option<u16> {
    let ty = frame.get(eth.checked_sub(2)?..eth)?;
    Some(u16::from_be_bytes([ty[0], ty[1]]))
}

/// The TCP header of a segment at `tcp_off`: its length (`th->doff * 4`,
/// `tcp_gro_pull_header`), or `None` when it does not fit.
fn tcp_header_len(frame: &[u8], tcp_off: usize) -> Option<usize> {
    if frame.len() < tcp_off + 20 {
        return None;
    }
    let data_off = (frame[tcp_off + 12] >> 4) as usize * 4;
    if !(20..=60).contains(&data_off) || frame.len() < tcp_off + data_off {
        return None;
    }
    Some(data_off)
}

fn parsed_tcp(frame: &[u8], key: FlowKey, tcp_off: usize, data_off: usize, ip_id: u16) -> Parsed {
    Parsed {
        key,
        tcp_off,
        tcp_header_len: data_off,
        seq: u32::from_be_bytes([
            frame[tcp_off + 4],
            frame[tcp_off + 5],
            frame[tcp_off + 6],
            frame[tcp_off + 7],
        ]),
        flags: frame[tcp_off + 13],
        payload_len: frame.len() - tcp_off - data_off,
        ip_id,
    }
}

fn ports(frame: &[u8], tcp_off: usize) -> Option<(u16, u16)> {
    let p = frame.get(tcp_off..tcp_off + 4)?;
    Some((
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
    ))
}

fn v4_key(frame: &[u8], eth: usize, tcp_off: usize) -> Option<FlowKey> {
    let (src_port, dst_port) = ports(frame, tcp_off)?;
    let mut key = FlowKey {
        v6: false,
        src: [0; 16],
        dst: [0; 16],
        src_port,
        dst_port,
        v6_word: 0,
        v6_nexthdr: 0,
    };
    key.src[..4].copy_from_slice(frame.get(eth + 12..eth + 16)?);
    key.dst[..4].copy_from_slice(frame.get(eth + 16..eth + 20)?);
    Some(key)
}

fn parse_ipv4_tcp(frame: &[u8], eth: usize, csum_unnecessary: bool) -> Option<Parsed> {
    if frame.len() < eth + IPV4_HDR_LEN {
        return None;
    }
    // `inet_gro_receive`: `*(u8 *)iph != 0x45` — IPv4 with no options.
    if frame[eth] != 0x45 || frame[eth + 9] != IP_PROTO_TCP {
        return None;
    }
    // `ip_is_fragment`: neither more-fragments nor an offset.
    let frag = u16::from_be_bytes([frame[eth + 6], frame[eth + 7]]);
    if frag & 0x3fff != 0 {
        return None;
    }
    // The IPv4 total length must cover the frame exactly: Ethernet padding
    // after the datagram (`tot_len != skb_gro_len`) is never coalesced.
    let ip_total = u16::from_be_bytes([frame[eth + 2], frame[eth + 3]]) as usize;
    if eth + ip_total != frame.len() {
        return None;
    }
    // `ip_fast_csum`: a corrupt header goes to the stack, which drops it.
    if ip_checksum(&frame[eth..eth + IPV4_HDR_LEN]) != 0 {
        return None;
    }
    let tcp_off = eth + IPV4_HDR_LEN;
    let data_off = tcp_header_len(frame, tcp_off)?;
    let key = v4_key(frame, eth, tcp_off)?;
    // `skb_gro_checksum_validate`: only a segment whose TCP checksum verifies
    // may be merged. `finalize` writes a fresh checksum over the merged frame,
    // so merging an unverified segment would turn corruption into valid data.
    // Under the driver's `CHECKSUM_UNNECESSARY` the sum is not taken
    // (`__skb_gro_checksum_validate_needed` is false while `csum_cnt` is
    // non-zero): Linux trusts the device.
    let mut src = [0u8; 4];
    let mut dst = [0u8; 4];
    src.copy_from_slice(&key.src[..4]);
    dst.copy_from_slice(&key.dst[..4]);
    if !csum_unnecessary && ipv4_pseudo_checksum(src, dst, &frame[tcp_off..]) != 0 {
        return None;
    }
    let ip_id = u16::from_be_bytes([frame[eth + 4], frame[eth + 5]]);
    Some(parsed_tcp(frame, key, tcp_off, data_off, ip_id))
}

/// `ipv6_gro_pull_exthdrs` from the first next header `proto` at `off`:
/// hop-by-hop, routing and destination-options headers are stepped over,
/// at most `IP6_MAX_EXT_HDRS_CNT`. Returns the protocol after them and
/// where it starts; a header past the limit or out of the frame leaves the
/// protocol at that header, which no transport offload takes.
fn ipv6_pull_exthdrs(frame: &[u8], mut off: usize, mut proto: u8) -> (u8, usize) {
    let mut count = 0;
    while matches!(proto, NEXTHDR_HOP | NEXTHDR_ROUTING | NEXTHDR_DEST) {
        if count >= IP6_MAX_EXT_HDRS_CNT {
            break;
        }
        count += 1;
        let Some(h) = frame.get(off..off + 2) else {
            break;
        };
        // `ipv6_optlen`: `(hdrlen + 1) << 3`.
        let len = (usize::from(h[1]) + 1) * 8;
        if frame.len() < off + len {
            break;
        }
        proto = h[0];
        off += len;
    }
    (proto, off)
}

fn v6_key(frame: &[u8], eth: usize, tcp_off: usize) -> Option<FlowKey> {
    let ip = frame.get(eth..eth + IPV6_HDR_LEN)?;
    let (src_port, dst_port) = ports(frame, tcp_off)?;
    let mut key = FlowKey {
        v6: true,
        src: [0; 16],
        dst: [0; 16],
        src_port,
        dst_port,
        v6_word: u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]]) & 0xF00F_FFFF,
        v6_nexthdr: ip[6],
    };
    key.src.copy_from_slice(&ip[8..24]);
    key.dst.copy_from_slice(&ip[24..40]);
    Some(key)
}

/// `ipv6_gro_receive` + `tcp6_gro_receive` for the segment whose IPv6
/// header starts at `eth`.
fn parse_ipv6_tcp(frame: &[u8], eth: usize, csum_unnecessary: bool) -> Option<Parsed> {
    let ip = frame.get(eth..eth + IPV6_HDR_LEN)?;
    if ip[0] >> 4 != 6 {
        return None;
    }
    // `flush += ntohs(iph->payload_len) != skb->len - hlen`: Ethernet
    // padding (or a jumbogram's zero length) is never coalesced.
    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    if eth + IPV6_HDR_LEN + payload_len != frame.len() {
        return None;
    }
    let (proto, tcp_off) = ipv6_pull_exthdrs(frame, eth + IPV6_HDR_LEN, ip[6]);
    if proto != IP_PROTO_TCP {
        return None;
    }
    let data_off = tcp_header_len(frame, tcp_off)?;
    let key = v6_key(frame, eth, tcp_off)?;
    // `skb_gro_checksum_validate(skb, IPPROTO_TCP, ip6_gro_compute_pseudo)`.
    if !csum_unnecessary
        && crate::pkt_ipv6::pseudo_checksum(key.src, key.dst, IP_PROTO_TCP, &frame[tcp_off..]) != 0
    {
        return None;
    }
    Some(parsed_tcp(frame, key, tcp_off, data_off, 0))
}

/// `dev_gro_receive` → the `packet_offload` for the frame's protocol.
fn parse_tcp(frame: &[u8], eth: usize, csum_unnecessary: bool) -> Option<Parsed> {
    match l3_proto(frame, eth)? {
        ETHERTYPE_IPV4 => parse_ipv4_tcp(frame, eth, csum_unnecessary),
        ETHERTYPE_IPV6 => parse_ipv6_tcp(frame, eth, csum_unnecessary),
        _ => None,
    }
}

/// The TCP flow an ineligible frame belongs to, if it has one at all.
fn flow_key_of(frame: &[u8], eth: usize) -> Option<FlowKey> {
    match l3_proto(frame, eth)? {
        ETHERTYPE_IPV4 => {
            if frame.len() < eth + IPV4_HDR_LEN
                || frame[eth] >> 4 != 4
                || frame[eth + 9] != IP_PROTO_TCP
            {
                return None;
            }
            v4_key(frame, eth, eth + (frame[eth] & 0x0f) as usize * 4)
        }
        ETHERTYPE_IPV6 => {
            let ip = frame.get(eth..eth + IPV6_HDR_LEN)?;
            if ip[0] >> 4 != 6 {
                return None;
            }
            let (proto, tcp_off) = ipv6_pull_exthdrs(frame, eth + IPV6_HDR_LEN, ip[6]);
            if proto != IP_PROTO_TCP {
                return None;
            }
            v6_key(frame, eth, tcp_off)
        }
        _ => None,
    }
}

/// Whether `frame` belongs to the held flow `h` at all (`same_flow`): its
/// MAC-level identity, its network identity and ports, and for IPv6 the
/// same extension headers byte for byte (`ipv6_gro_receive`'s `memcmp`).
fn same_flow(h: &Held, skb: &GroSkb<'_>, key: &FlowKey, frame: &[u8], tcp_off: usize) -> bool {
    if h.key != *key || !skb.same_l2(h, frame) {
        return false;
    }
    if key.v6 {
        let ext = h.net_off + IPV6_HDR_LEN;
        return h.tcp_off == tcp_off && h.frame.get(ext..h.tcp_off) == frame.get(ext..tcp_off);
    }
    true
}

/// `tcp_gro_receive` + the network flush (`inet_gro_flush` /
/// `ipv6_gro_flush`) + `skb_gro_receive`'s size bound: may segment `p` (in
/// `frame`) join the held flow `h`? Everything but the sequence-advancing
/// fields must match.
fn can_merge(h: &Held, frame: &[u8], p: &Parsed) -> bool {
    let eth = h.net_off;
    let held = &h.frame;
    let (ht, pt) = (h.tcp_off, p.tcp_off);
    // TCP: contiguous sequence; identical header length, flags (but PSH),
    // ACK, window, and option bytes (TSval/TSecr included).
    if p.seq != h.next_seq
        || p.tcp_header_len != h.tcp_header_len
        || (held[ht + 13] ^ p.flags) & !FLAG_PSH != 0
        || held[ht + 8..ht + 12] != frame[pt + 8..pt + 12]
        || held[ht + 14..ht + 16] != frame[pt + 14..pt + 16]
        || held[ht + 20..ht + h.tcp_header_len] != frame[pt + 20..pt + p.tcp_header_len]
    {
        return false;
    }
    // `(len - 1) >= mss`: a segment larger than the flow's MSS starts anew.
    if p.payload_len > h.mss {
        return false;
    }
    if h.key.v6 {
        // `ipv6_gro_flush`: the traffic class and hop limit match.
        let tclass = |f: &[u8]| {
            (u32::from_be_bytes([f[eth], f[eth + 1], f[eth + 2], f[eth + 3]]) >> 20) & 0xff
        };
        if tclass(held) != tclass(frame) || held[eth + 7] != frame[eth + 7] {
            return false;
        }
    } else {
        // `inet_gro_flush`: TTL, TOS and DF match; the ID is either fixed or
        // increments by one per merged segment.
        let df = |f: &[u8]| u16::from_be_bytes([f[eth + 6], f[eth + 7]]) & IP_DF;
        if held[eth + 8] != frame[eth + 8]
            || held[eth + 1] != frame[eth + 1]
            || df(held) != df(frame)
        {
            return false;
        }
        let fixed = h.fixed_id.unwrap_or(p.ip_id == h.ip_id);
        let expected = if fixed {
            h.ip_id
        } else {
            h.ip_id.wrapping_add(h.segs)
        };
        if p.ip_id != expected {
            return false;
        }
    }
    // `skb_gro_receive`: `p->len + len >= gro_max_size` is -E2BIG.
    held.len() - eth + p.payload_len < GRO_LEGACY_MAX_SIZE
}

/// `gro_complete`: recompute the coalesced frame's IP length (and IPv4
/// header checksum) and its TCP checksum, and return it for delivery.
fn finalize(mut h: Held) -> Released {
    if h.segs > 1 {
        let eth = h.net_off;
        let cs = if h.key.v6 {
            // `ipv6_gro_complete`: `iph->payload_len = htons(payload_len)`.
            let payload = (h.frame.len() - eth - IPV6_HDR_LEN) as u16;
            h.frame[eth + 4..eth + 6].copy_from_slice(&payload.to_be_bytes());
            h.frame[h.tcp_off + 16] = 0;
            h.frame[h.tcp_off + 17] = 0;
            crate::pkt_ipv6::pseudo_checksum(
                h.key.src,
                h.key.dst,
                IP_PROTO_TCP,
                &h.frame[h.tcp_off..],
            )
        } else {
            // `inet_gro_complete`: `csum_replace2` for the new `tot_len`.
            let ip_total = (h.frame.len() - eth) as u16;
            h.frame[eth + 2..eth + 4].copy_from_slice(&ip_total.to_be_bytes());
            h.frame[eth + 10] = 0;
            h.frame[eth + 11] = 0;
            set_ipv4_checksum(&mut h.frame[eth..eth + IPV4_HDR_LEN]);
            let mut src = [0u8; 4];
            let mut dst = [0u8; 4];
            src.copy_from_slice(&h.key.src[..4]);
            dst.copy_from_slice(&h.key.dst[..4]);
            h.frame[h.tcp_off + 16] = 0;
            h.frame[h.tcp_off + 17] = 0;
            ipv4_pseudo_checksum(src, dst, &h.frame[h.tcp_off..])
        };
        h.frame[h.tcp_off + 16..h.tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
    }
    // A single segment (nothing merged) is delivered exactly as received.
    let mut meta = h.meta;
    if !meta.csum_unnecessary() {
        // `skb_gro_incr_csum_unnecessary`: GRO summed the TCP checksum.
        meta.incr_checksum_unnecessary();
    }
    meta.gro_segs = h.segs;
    meta.gro_size = if h.segs > 1 { h.mss as u16 } else { 0 };
    Released {
        iface: h.iface,
        net_ns_id: h.net_ns_id,
        frame: h.frame,
        net_off: h.net_off,
        hash: h.hash,
        queue: h.queue,
        meta,
    }
}

impl Gro {
    pub const fn new() -> Self {
        Self {
            hash: [const { Vec::new() }; GRO_HASH_BUCKETS],
        }
    }

    /// Offer one untagged Ethernet frame, without a driver checksum verdict,
    /// from ingress interface `iface` in the initial namespace (see
    /// [`Self::offer_skb`]).
    pub fn offer(&mut self, iface: &str, frame: &[u8], flushed: &mut Vec<Released>) -> Disposition {
        let skb = GroSkb {
            iface,
            net_off: ETH_HDR_LEN,
            ..GroSkb::default()
        };
        self.offer_skb(&skb, frame, flushed)
    }

    /// Offer one received frame (`dev_gro_receive`).
    ///
    /// Flows this frame forces out are appended to `flushed`, which the caller
    /// delivers first. The frame itself is either held (GRO copies it) or
    /// returned to the caller to deliver as-is — so a frame GRO does not hold,
    /// the common case for anything but bulk TCP data, is never copied and
    /// allocates nothing.
    pub fn offer_skb(
        &mut self,
        skb: &GroSkb<'_>,
        frame: &[u8],
        flushed: &mut Vec<Released>,
    ) -> Disposition {
        let eth = skb.net_off;
        let list = &mut self.hash[skb.bucket()];
        let Some(p) = parse_tcp(frame, eth, skb.csum_unnecessary) else {
            // Not an eligible segment: deliver as-is, after any segments held
            // for its flow so the stack still sees the flow in order.
            if let Some(key) = flow_key_of(frame, eth) {
                let tcp_off = ipv6_tcp_off(frame, eth, &key);
                if let Some(i) = list
                    .iter()
                    .position(|h| same_flow(h, skb, &key, frame, tcp_off))
                {
                    flushed.push(finalize(list.remove(i)));
                }
            }
            return Disposition::Deliver { verified: false };
        };
        let held_idx = list
            .iter()
            .position(|h| same_flow(h, skb, &p.key, frame, p.tcp_off));
        // A control/urgent segment, a pure ACK, or one without ACK is never
        // coalesced: it flushes any held flow for its key, then is delivered
        // itself, in order.
        if p.flags & NON_COALESCE_FLAGS != 0 || p.payload_len == 0 || p.flags & FLAG_ACK == 0 {
            if let Some(i) = held_idx {
                flushed.push(finalize(list.remove(i)));
            }
            return Disposition::Deliver { verified: true };
        }

        if let Some(i) = held_idx {
            if can_merge(&list[i], frame, &p) {
                let data_start = p.tcp_off + p.tcp_header_len;
                let h = &mut list[i];
                // `tcp_flag_word(th2) |= flags & (FIN | PSH)`.
                h.frame[h.tcp_off + 13] |= p.flags & FLAG_PSH;
                h.frame.extend_from_slice(&frame[data_start..]);
                h.next_seq = h.next_seq.wrapping_add(p.payload_len as u32);
                if h.segs == 1 {
                    h.fixed_id = Some(p.ip_id == h.ip_id);
                }
                h.segs = h.segs.saturating_add(1);
                // `out_check_final`: a pushed or short segment ends the batch.
                if p.flags & FLAG_PSH != 0 || p.payload_len < h.mss {
                    flushed.push(finalize(list.remove(i)));
                }
                return Disposition::Held;
            }
            // Mismatch: flush the held flow, then handle this frame as a fresh
            // offer (hold it, unless it is pushed).
            flushed.push(finalize(list.remove(i)));
        }

        self.start(skb, frame, p, flushed)
    }

    /// Begin holding a new flow, or deliver immediately when pushed. Evicts the
    /// bucket's oldest held flow when it holds `MAX_GRO_SKBS`
    /// (`gro_flush_oldest`).
    fn start(
        &mut self,
        skb: &GroSkb<'_>,
        frame: &[u8],
        p: Parsed,
        flushed: &mut Vec<Released>,
    ) -> Disposition {
        if p.flags & FLAG_PSH != 0 {
            return Disposition::Deliver { verified: true };
        }
        let list = &mut self.hash[skb.bucket()];
        if list.len() >= MAX_GRO_SKBS {
            flushed.push(finalize(list.remove(0)));
        }
        let next_seq = p.seq.wrapping_add(p.payload_len as u32);
        list.push(Held {
            iface: String::from(skb.iface),
            net_ns_id: skb.net_ns_id,
            tags: skb.tags,
            hash: skb.hash,
            queue: skb.queue,
            meta: skb.meta,
            net_off: skb.net_off,
            key: p.key,
            frame: frame.to_vec(),
            tcp_off: p.tcp_off,
            tcp_header_len: p.tcp_header_len,
            next_seq,
            segs: 1,
            mss: p.payload_len,
            ip_id: p.ip_id,
            fixed_id: None,
            since: narf_scheduler::narf_time::timer::jiffies(),
        });
        Disposition::Held
    }

    /// Flush every held flow (`__gro_flush`; call at NAPI-complete / end of a
    /// poll burst): bucket by bucket, each from its oldest flow. Each
    /// returned frame is tagged with the iface it arrived on.
    pub fn flush(&mut self) -> Vec<Released> {
        let mut out = Vec::new();
        for list in &mut self.hash {
            out.extend(list.drain(..).map(finalize));
        }
        out
    }

    /// `__gro_flush` with `flush_old`: the flows begun before the jiffy `now`. One begun
    /// in it stays, to grow until the next poll.
    pub fn flush_old(&mut self, now: u64) -> Vec<Released> {
        let mut out = Vec::new();
        for list in &mut self.hash {
            // Oldest first.
            let old = list.iter().take_while(|held| held.since != now).count();
            out.extend(list.drain(..old).map(finalize));
        }
        out
    }

    /// Whether any flow is currently held (needs a later flush).
    pub fn pending(&self) -> bool {
        self.hash.iter().any(|list| !list.is_empty())
    }
}

/// Where the TCP header of an IPv6 `key`'s frame starts (past the
/// extension headers); 0 for IPv4, whose identity does not depend on it.
fn ipv6_tcp_off(frame: &[u8], eth: usize, key: &FlowKey) -> usize {
    if !key.v6 {
        return 0;
    }
    ipv6_pull_exthdrs(frame, eth + IPV6_HDR_LEN, key.v6_nexthdr).1
}

// ── The per-CPU node and the receive entry ──────────────────────────────

const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;

/// One `gro_node` per CPU (a NAPI instance's, `napi->gro`): a driver offers
/// and flushes on the CPU its RX poller is pinned to. The lock guards a
/// mid-poll task migration or a nested RX only, and is never held while a
/// frame is delivered.
static NODES: [IrqSafeSpinLock<Gro>; MAX_CPUS] =
    [const { IrqSafeSpinLock::new(Gro::new()) }; MAX_CPUS];

fn cpu() -> usize {
    narf_lib::percpu::current_cpu().min(MAX_CPUS - 1)
}

/// `netif_elide_gro`: no GRO on a device without `NETIF_F_GRO` or with a
/// generic XDP program (`dev->xdp_prog`), which must see every frame as it
/// arrived. NARF also passes loopback straight through (it has no poll loop
/// to flush held flows; Linux's loopback goes through `netif_rx` →
/// `process_backlog`, which does not run GRO either) and an unnamed legacy
/// ingress.
fn netif_elide_gro(dev: &NetIfaceSnapshot, name: Option<&str>) -> bool {
    !dev.software_gro
        || name.is_none_or(|n| n.is_empty() || n == "lo")
        || crate::bypass::xdp_dev::generic_prog(&dev.name).is_some()
}

/// `vlan_gro_receive`'s walk: where the network header of `frame` starts
/// behind its in-frame 802.1Q / 802.1ad headers, and the tags as GRO keys
/// them (the hardware-stripped one in `vlan_tag` first).
fn gro_network_offset(frame: &[u8], vlan_tag: Option<u16>) -> (usize, crate::rx_core::TagTrail) {
    let mut tags = alloc::vec::Vec::new();
    if let Some(tci) = vlan_tag {
        tags.push((tci, crate::raw_sock::ETH_P_8021Q));
    }
    let mut off = ETH_HDR_LEN;
    let mut proto = l3_proto(frame, off).unwrap_or(0);
    while crate::raw_sock::eth_type_vlan(proto) && tags.len() <= crate::rx_core::VLAN_MAX_DEPTH {
        let Some(h) = frame.get(off..off + crate::rx_core::VLAN_HLEN) else {
            break;
        };
        tags.push((u16::from_be_bytes([h[0], h[1]]), proto));
        proto = u16::from_be_bytes([h[2], h[3]]);
        off += crate::rx_core::VLAN_HLEN;
    }
    (off, crate::rx_core::TagTrail::from_tags(&tags))
}

/// `napi_gro_receive` → `gro_receive_skb` → `dev_gro_receive` for a frame
/// received on `dev` whose XDP verdict was PASS, then `gro_normal_one` →
/// `netif_receive_skb_list_internal` for whatever GRO releases: RPS
/// steering and the receive core ([`crate::rx_core::netif_receive_skb`]).
/// The flows the frame forces out go first, then the frame itself unless
/// GRO held it. `name` is the ingress name the stack's handlers see.
pub fn napi_gro_receive(
    dev: Option<&NetIfaceSnapshot>,
    name: Option<&str>,
    net_ns_id: u64,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    let Some(gro_dev) = dev.filter(|d| !netif_elide_gro(d, name)) else {
        crate::rx_core::netif_receive_skb(dev, name, net_ns_id, frame, meta, queue);
        return;
    };
    let iface = name.unwrap_or("");
    let (net_off, tags) = gro_network_offset(frame, meta.vlan_tag);
    let skb = GroSkb {
        iface,
        net_ns_id,
        tags,
        hash: meta.rx_hash,
        net_off,
        queue,
        csum_unnecessary: meta.csum_unnecessary(),
        meta: *meta,
    };
    // An empty Vec does not allocate: a frame GRO neither holds nor flushes
    // for costs no copy and no allocation.
    let mut released = Vec::new();
    let disposition = NODES[cpu()].lock().offer_skb(&skb, frame, &mut released);
    for r in &released {
        deliver(r);
    }
    if let Disposition::Deliver { verified } = disposition {
        let mut meta = *meta;
        if verified && !meta.csum_unnecessary() {
            // `skb_gro_incr_csum_unnecessary`.
            meta.incr_checksum_unnecessary();
        }
        crate::rx_core::netif_receive_skb(Some(gro_dev), name, net_ns_id, frame, &meta, queue);
    }
}

/// `gro_complete` → `gro_normal_one`: hand a released frame to RPS and the
/// receive core on the device it was held for (gone: dropped).
fn deliver(r: &Released) {
    let Some(dev) = crate::iface::lookup_in(r.net_ns_id, &r.iface) else {
        return;
    };
    crate::rx_core::netif_receive_skb(
        Some(&dev),
        Some(r.iface.as_str()),
        r.net_ns_id,
        &r.frame,
        &r.meta,
        r.queue,
    );
}

/// `napi_complete_done` → `gro_flush_normal`: drain every flow this CPU
/// holds (NAPI-complete / RX-pump park). Each frame goes to the interface
/// and namespace it was held for, since a drain can span flows from several
/// ifaces handled on this core. A driver calls it in its own protection
/// domain; what the sockets get is shared memory, as for a frame that is not
/// held.
pub fn gro_flush() {
    gro_flush_normal(false);
}

fn flush_node(cpu: usize) {
    let drained = NODES[cpu].lock().flush();
    for r in &drained {
        deliver(r);
    }
}

/// `gro_flush_normal(gro, flush_old)`: [`gro_flush`], or with `flush_old` only of what is
/// held since an earlier jiffy, for a NAPI instance that will be polled again soon.
pub(crate) fn gro_flush_normal(flush_old: bool) {
    let _stack = crate::crossing::into_stack();
    let drained = {
        let mut node = NODES[cpu()].lock();
        if flush_old {
            node.flush_old(narf_scheduler::narf_time::timer::jiffies())
        } else {
            node.flush()
        }
    };
    for r in &drained {
        deliver(r);
    }
}

/// `dev_cpu_dead`: a pump that had to leave a CPU left there what it held.
pub(crate) fn register_cpu_dead() {
    use narf_scheduler::cpu_hotplug::{register_step, Step};
    register_step(Step {
        online: |_| {},
        offline: |_| {},
        dead: |cpu| flush_node((cpu.0 as usize).min(MAX_CPUS - 1)),
    });
}

/// `napi->gro.bitmask`: whether GRO holds a flow of this CPU.
pub(crate) fn gro_pending() -> bool {
    NODES[cpu()].lock().pending()
}

#[cfg(any(test, feature = "kernel-test"))]
mod gro_tests {
    use super::*;
    use crate::pkt::ip_checksum;
    use crate::pkt_tcp::TCP_HDR_MIN;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Offer `frame` and return everything the caller would now deliver, in
    /// order: flushed flows first, then the frame itself unless it was held.
    fn offer_all(gro: &mut Gro, iface: &str, frame: Vec<u8>) -> Vec<Released> {
        let mut out = Vec::new();
        if let Disposition::Deliver { .. } = gro.offer(iface, &frame, &mut out) {
            out.push(Released {
                iface: String::from(iface),
                net_ns_id: 0,
                frame,
                net_off: ETH_HDR_LEN,
                hash: 0,
                queue: None,
                meta: crate::RxMeta::default(),
            });
        }
        out
    }

    fn seg(src: [u8; 4], dst: [u8; 4], seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        let total = tcp_off + TCP_HDR_MIN + payload.len();
        let mut f = alloc::vec![0u8; total];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[ETH_HDR_LEN] = 0x45;
        let ip_total = (IPV4_HDR_LEN + TCP_HDR_MIN + payload.len()) as u16;
        f[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&ip_total.to_be_bytes());
        f[ETH_HDR_LEN + 9] = IP_PROTO_TCP;
        f[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16].copy_from_slice(&src);
        f[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20].copy_from_slice(&dst);
        set_ipv4_checksum(&mut f[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
        f[tcp_off..tcp_off + 2].copy_from_slice(&1111u16.to_be_bytes());
        f[tcp_off + 2..tcp_off + 4].copy_from_slice(&80u16.to_be_bytes());
        f[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        f[tcp_off + 12] = (TCP_HDR_MIN as u8 / 4) << 4;
        f[tcp_off + 13] = flags;
        f[tcp_off + TCP_HDR_MIN..].copy_from_slice(payload);
        let cs = ipv4_pseudo_checksum(src, dst, &f[tcp_off..]);
        f[tcp_off + 16..tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
        f
    }

    #[allow(clippy::too_many_arguments)]
    fn timestamped_seg(
        src: [u8; 4],
        dst: [u8; 4],
        seq: u32,
        ack: u32,
        window: u16,
        flags: u8,
        tsval: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        const TCP_TS_HEADER_LEN: usize = TCP_HDR_MIN + 12;
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        let total = tcp_off + TCP_TS_HEADER_LEN + payload.len();
        let mut frame = alloc::vec![0u8; total];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[ETH_HDR_LEN] = 0x45;
        let ip_total = (IPV4_HDR_LEN + TCP_TS_HEADER_LEN + payload.len()) as u16;
        frame[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&ip_total.to_be_bytes());
        frame[ETH_HDR_LEN + 9] = IP_PROTO_TCP;
        frame[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16].copy_from_slice(&src);
        frame[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20].copy_from_slice(&dst);
        set_ipv4_checksum(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
        frame[tcp_off..tcp_off + 2].copy_from_slice(&1111u16.to_be_bytes());
        frame[tcp_off + 2..tcp_off + 4].copy_from_slice(&80u16.to_be_bytes());
        frame[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        frame[tcp_off + 8..tcp_off + 12].copy_from_slice(&ack.to_be_bytes());
        frame[tcp_off + 12] = (TCP_TS_HEADER_LEN as u8 / 4) << 4;
        frame[tcp_off + 13] = flags;
        frame[tcp_off + 14..tcp_off + 16].copy_from_slice(&window.to_be_bytes());
        frame[tcp_off + 20..tcp_off + 24].copy_from_slice(&[1, 1, 8, 10]);
        frame[tcp_off + 24..tcp_off + 28].copy_from_slice(&tsval.to_be_bytes());
        frame[tcp_off + 28..tcp_off + 32].copy_from_slice(&77u32.to_be_bytes());
        frame[tcp_off + TCP_TS_HEADER_LEN..].copy_from_slice(payload);
        let checksum = ipv4_pseudo_checksum(src, dst, &frame[tcp_off..]);
        frame[tcp_off + 16..tcp_off + 18].copy_from_slice(&checksum.to_be_bytes());
        frame
    }

    fn smoke_gro_ipv4_coalesce() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        let mut gro = Gro::new();
        // Two full-size contiguous ACK segments, no PSH: held, nothing
        // delivered.
        if !offer_all(&mut gro, "eth0", seg(src, dst, 1000, FLAG_ACK, &[1u8; 100])).is_empty()
            || !offer_all(&mut gro, "eth0", seg(src, dst, 1100, FLAG_ACK, &[2u8; 100])).is_empty()
        {
            return TestResult::Fail("coalescable segments were not held");
        }
        if !gro.pending() {
            return TestResult::Fail("GRO reports nothing pending after holding");
        }
        // A short segment (below the flow's MSS) joins and ends the batch
        // (`tcp_gro_receive`: `flush = len < mss`).
        let flushed = offer_all(&mut gro, "eth0", seg(src, dst, 1200, FLAG_ACK, &[3u8; 50]));
        if flushed.len() != 1 || gro.pending() {
            return TestResult::Fail("short segment did not flush one merged frame");
        }
        if flushed[0].iface != "eth0" {
            return TestResult::Fail("flushed frame lost its ingress iface tag");
        }
        let f = &flushed[0].frame;
        // Coalesced payload = 250 bytes, seq = first, valid checksums.
        let payload = &f[tcp_off + TCP_HDR_MIN..];
        if payload.len() != 250 {
            return TestResult::Fail("coalesced payload length wrong");
        }
        if payload[..100].iter().any(|&b| b != 1)
            || payload[100..200].iter().any(|&b| b != 2)
            || payload[200..].iter().any(|&b| b != 3)
        {
            return TestResult::Fail("coalesced payload content wrong");
        }
        if u32::from_be_bytes(f[tcp_off + 4..tcp_off + 8].try_into().unwrap()) != 1000 {
            return TestResult::Fail("coalesced seq != first segment seq");
        }
        if ip_checksum(&f[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]) != 0 {
            return TestResult::Fail("coalesced IPv4 checksum invalid");
        }
        if ipv4_pseudo_checksum(src, dst, &f[tcp_off..]) != 0 {
            return TestResult::Fail("coalesced TCP checksum invalid");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_ipv4_coalesce);

    fn smoke_gro_timestamped_ipv4_coalesce() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        let mut gro = Gro::new();
        if !offer_all(
            &mut gro,
            "eth0",
            timestamped_seg(src, dst, 1000, 50, 4096, FLAG_ACK, 10, &[1u8; 100]),
        )
        .is_empty()
        {
            return TestResult::Fail("first timestamped segment was not held");
        }
        // Same ACK, window and timestamps: mergeable. PSH joins, then ends
        // the batch, and is carried on the coalesced header.
        let out = offer_all(
            &mut gro,
            "eth0",
            timestamped_seg(
                src,
                dst,
                1100,
                50,
                4096,
                FLAG_ACK | FLAG_PSH,
                10,
                &[2u8; 50],
            ),
        );
        if out.len() != 1 || gro.pending() {
            return TestResult::Fail("timestamped PSH did not flush one coalesced frame");
        }
        let frame = &out[0].frame;
        if frame[tcp_off + 12] >> 4 != 8
            || frame[tcp_off + 13] & FLAG_PSH == 0
            || u32::from_be_bytes(frame[tcp_off + 8..tcp_off + 12].try_into().unwrap()) != 50
            || u16::from_be_bytes(frame[tcp_off + 14..tcp_off + 16].try_into().unwrap()) != 4096
            || u32::from_be_bytes(frame[tcp_off + 24..tcp_off + 28].try_into().unwrap()) != 10
        {
            return TestResult::Fail("coalesced frame changed the shared TCP header");
        }
        if frame.len() - tcp_off - 32 != 150 {
            return TestResult::Fail("timestamped coalesced payload length wrong");
        }
        if ipv4_pseudo_checksum(src, dst, &frame[tcp_off..]) != 0 {
            return TestResult::Fail("timestamped coalesced TCP checksum invalid");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_timestamped_ipv4_coalesce);

    /// `__gro_flush` with `flush_old`: what is held since this jiffy stays.
    fn smoke_gro_flush_old_leaves_what_is_young() -> TestResult {
        let mut gro = Gro::new();
        for (dst, since) in [([10, 0, 0, 9], 7), ([10, 0, 0, 10], 8)] {
            let segment = seg([10, 0, 0, 5], dst, 1000, FLAG_ACK, &[1u8; 100]);
            if !offer_all(&mut gro, "eth0", segment).is_empty() {
                return TestResult::Fail("a segment was not held");
            }
            for held in gro.hash.iter_mut().flat_map(|list| list.iter_mut()) {
                if held.key.dst[..4] == dst {
                    held.since = since;
                }
            }
        }
        if gro.flush_old(8).len() != 1 || !gro.pending() {
            return TestResult::Fail("not just the older flow was flushed");
        }
        if gro.flush_old(9).len() != 1 || gro.pending() {
            return TestResult::Fail("a flow of an earlier jiffy stayed");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_flush_old_leaves_what_is_young);

    fn smoke_gro_malformed_tcp_data_offset_bypasses() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        for words in [1u8, 15] {
            let mut frame = seg(src, dst, 1, FLAG_ACK, &[7u8; 20]);
            frame[tcp_off + 12] = words << 4;
            let mut gro = Gro::new();
            if offer_all(&mut gro, "eth0", frame).len() != 1 || gro.pending() {
                return TestResult::Fail("malformed TCP data offset did not bypass GRO");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_malformed_tcp_data_offset_bypasses);

    fn smoke_gro_flush_conditions() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let mut gro = Gro::new();
        // PSH delivers immediately (not held).
        let out = offer_all(
            &mut gro,
            "eth0",
            seg(src, dst, 1, FLAG_ACK | FLAG_PSH, &[7u8; 20]),
        );
        if out.len() != 1 || gro.pending() {
            return TestResult::Fail("pushed segment should pass straight through");
        }
        // A sequence gap flushes the held flow and starts a new one.
        let _ = offer_all(&mut gro, "eth0", seg(src, dst, 100, FLAG_ACK, &[1u8; 50])); // held
        let gap = offer_all(&mut gro, "eth0", seg(src, dst, 500, FLAG_ACK, &[2u8; 50])); // non-contiguous
        if gap.len() != 1 {
            return TestResult::Fail("sequence gap did not flush the held flow");
        }
        // SYN/FIN/RST are never coalesced and flush any held flow.
        let fin = offer_all(
            &mut gro,
            "eth0",
            seg(src, dst, 550, FLAG_ACK | FLAG_FIN, &[3u8; 10]),
        );
        if fin.len() != 2 {
            return TestResult::Fail("FIN should flush held + deliver itself");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_flush_conditions);

    /// Set IPv4 TTL/ID on a built segment and refresh its header checksum.
    fn with_ip(mut f: Vec<u8>, ttl: u8, id: u16) -> Vec<u8> {
        f[ETH_HDR_LEN + 8] = ttl;
        f[ETH_HDR_LEN + 4..ETH_HDR_LEN + 6].copy_from_slice(&id.to_be_bytes());
        f[ETH_HDR_LEN + 10] = 0;
        f[ETH_HDR_LEN + 11] = 0;
        set_ipv4_checksum(&mut f[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
        f
    }

    /// `tcp_gro_receive` merges only segments whose ACK, window and TCP options
    /// (TSval included) are identical. Linux flushes on any difference instead
    /// of keeping the newest values, so each segment reaches the stack with
    /// the header it was sent with.
    fn smoke_gro_header_mismatch_does_not_merge() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let base = |ack, window, tsval, payload: &[u8], seq| {
            timestamped_seg(src, dst, seq, ack, window, FLAG_ACK, tsval, payload)
        };
        for (what, second) in [
            ("ACK", base(51, 4096, 10, &[2u8; 100], 1100)),
            ("window", base(50, 8192, 10, &[2u8; 100], 1100)),
            ("TSval", base(50, 4096, 11, &[2u8; 100], 1100)),
        ] {
            let mut gro = Gro::new();
            let _ = offer_all(&mut gro, "eth0", base(50, 4096, 10, &[1u8; 100], 1000));
            let out = offer_all(&mut gro, "eth0", second);
            if out.len() != 1 || !gro.pending() {
                return TestResult::Fail(match what {
                    "ACK" => "segments with different ACKs were merged",
                    "window" => "segments with different windows were merged",
                    _ => "segments with different TSvals were merged",
                });
            }
            let flushed = gro.flush();
            if flushed.len() != 1 {
                return TestResult::Fail("mismatched segment was not held as its own flow");
            }
        }
        // Identical header fields do merge.
        let mut gro = Gro::new();
        let _ = offer_all(&mut gro, "eth0", base(50, 4096, 10, &[1u8; 100], 1000));
        if !offer_all(&mut gro, "eth0", base(50, 4096, 10, &[2u8; 100], 1100)).is_empty() {
            return TestResult::Fail("identical timestamped segments were not merged");
        }
        let flushed = gro.flush();
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        if flushed.len() != 1 || flushed[0].frame.len() - tcp_off - 32 != 200 {
            return TestResult::Fail("identical timestamped segments lost payload");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_header_mismatch_does_not_merge);

    /// `skb_gro_checksum_validate`: a segment whose TCP checksum fails is never
    /// merged. Merging it would let `finalize` stamp a valid checksum over
    /// corrupted bytes; passing it through lets the stack drop it so the peer
    /// retransmits.
    fn smoke_gro_bad_checksum_passes_through_unchanged() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let mut gro = Gro::new();
        let _ = offer_all(&mut gro, "eth0", seg(src, dst, 1000, FLAG_ACK, &[1u8; 100]));
        let mut corrupt = seg(src, dst, 1100, FLAG_ACK, &[2u8; 100]);
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        let out = offer_all(&mut gro, "eth0", corrupt.clone());
        // The held segment goes first (flow order), then the corrupted one
        // exactly as received.
        if out.len() != 2
            || out[0].frame.len() != ETH_HDR_LEN + IPV4_HDR_LEN + TCP_HDR_MIN + 100
            || out[1].frame != corrupt
            || gro.pending()
        {
            return TestResult::Fail("a corrupted segment was merged or reordered");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_bad_checksum_passes_through_unchanged);

    /// `inet_gro_receive` flushes when the IPv4 total length disagrees with the
    /// frame (`tot_len != skb_gro_len`): Ethernet padding after a short
    /// datagram must never be appended to the stream as payload.
    fn smoke_gro_padded_frame_is_not_coalesced() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let mut padded = seg(src, dst, 1000, FLAG_ACK, &[1u8; 4]);
        padded.extend_from_slice(&[0u8; 6]);
        let mut gro = Gro::new();
        let out = offer_all(&mut gro, "eth0", padded.clone());
        if out.len() != 1 || out[0].frame != padded || gro.pending() {
            return TestResult::Fail("a padded frame was held for coalescing");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_padded_frame_is_not_coalesced);

    /// The first segment sets the flow's MSS (`gso_size`): a larger segment
    /// starts a new batch, and a shorter one joins and then ends the batch.
    fn smoke_gro_mss_bounds_the_batch() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let mut gro = Gro::new();
        let _ = offer_all(&mut gro, "eth0", seg(src, dst, 1000, FLAG_ACK, &[1u8; 50]));
        let out = offer_all(&mut gro, "eth0", seg(src, dst, 1050, FLAG_ACK, &[2u8; 100]));
        if out.len() != 1 || !gro.pending() {
            return TestResult::Fail("a segment larger than the flow MSS was merged");
        }
        let _ = gro.flush();
        let _ = offer_all(&mut gro, "eth0", seg(src, dst, 2000, FLAG_ACK, &[1u8; 100]));
        let out = offer_all(&mut gro, "eth0", seg(src, dst, 2100, FLAG_ACK, &[2u8; 40]));
        if out.len() != 1 || gro.pending() {
            return TestResult::Fail("a short segment did not end the batch");
        }
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        if out[0].frame.len() - tcp_off - TCP_HDR_MIN != 140 {
            return TestResult::Fail("the short segment was not merged before the flush");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_mss_bounds_the_batch);

    /// `inet_gro_flush`: TTL must match, and the IP ID must either stay fixed
    /// or increment by one per segment.
    fn smoke_gro_ipv4_header_rules() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let s = |seq, ttl, id| with_ip(seg(src, dst, seq, FLAG_ACK, &[1u8; 100]), ttl, id);
        let mut gro = Gro::new();
        let _ = offer_all(&mut gro, "eth0", s(1000, 64, 7));
        if !offer_all(&mut gro, "eth0", s(1100, 64, 8)).is_empty()
            || !offer_all(&mut gro, "eth0", s(1200, 64, 9)).is_empty()
        {
            return TestResult::Fail("incrementing IP IDs did not merge");
        }
        if offer_all(&mut gro, "eth0", s(1300, 64, 42)).len() != 1 {
            return TestResult::Fail("an out-of-pattern IP ID was merged");
        }
        let _ = gro.flush();
        let _ = offer_all(&mut gro, "eth0", s(2000, 64, 7));
        if offer_all(&mut gro, "eth0", s(2100, 63, 8)).len() != 1 {
            return TestResult::Fail("segments with different TTLs were merged");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_ipv4_header_rules);

    /// `offer` borrows the frame: it reports `Held` only for a frame it kept,
    /// and hands everything else back to deliver as-is, flagged verified only
    /// when GRO itself validated the checksums. A frame GRO did not validate
    /// must never be vouched for, or the stack would skip its own check.
    fn smoke_gro_disposition_reports_verification() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let mut gro = Gro::new();
        let mut out = Vec::new();
        let held = seg(src, dst, 1000, FLAG_ACK, &[1u8; 100]);
        if gro.offer("eth0", &held, &mut out) != Disposition::Held || !out.is_empty() {
            return TestResult::Fail("a coalescable segment was not held");
        }
        let pushed = seg(src, dst, 5000, FLAG_ACK | FLAG_PSH, &[2u8; 10]);
        if gro.offer("eth0", &pushed, &mut out) != (Disposition::Deliver { verified: true }) {
            return TestResult::Fail("a validated pushed segment was not delivered as verified");
        }
        let mut corrupt = seg(src, dst, 9000, FLAG_ACK, &[3u8; 10]);
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        if gro.offer("eth0", &corrupt, &mut out) != (Disposition::Deliver { verified: false }) {
            return TestResult::Fail("an unvalidated segment was vouched for");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_disposition_reports_verification);

    /// Offer through [`Gro::offer_skb`] and collect what the caller
    /// delivers, the offered frame last unless it was held.
    fn offer_with(gro: &mut Gro, skb: &GroSkb<'_>, frame: Vec<u8>) -> Vec<Released> {
        let mut out = Vec::new();
        if let Disposition::Deliver { .. } = gro.offer_skb(skb, &frame, &mut out) {
            out.push(Released {
                iface: String::from(skb.iface),
                net_ns_id: skb.net_ns_id,
                frame,
                net_off: skb.net_off,
                hash: skb.hash,
                queue: skb.queue,
                meta: skb.meta,
            });
        }
        out
    }

    fn eth0() -> GroSkb<'static> {
        GroSkb {
            iface: "eth0",
            net_off: ETH_HDR_LEN,
            ..GroSkb::default()
        }
    }

    /// `gro_list_prepare`: frames whose `vlan_all` (or in-frame VLAN
    /// headers) differ are not the same flow; the same tag merges.
    fn smoke_gro_vlan_tags_key_the_flow() -> TestResult {
        use crate::rx_core::TagTrail;
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let vid100 = GroSkb {
            tags: TagTrail::from_tags(&[(0x0064, 0x8100)]),
            ..eth0()
        };
        let vid200 = GroSkb {
            tags: TagTrail::from_tags(&[(0x00c8, 0x8100)]),
            ..eth0()
        };
        let pcp = GroSkb {
            tags: TagTrail::from_tags(&[(0x2064, 0x8100)]),
            ..eth0()
        };
        let mut gro = Gro::new();
        if !offer_with(
            &mut gro,
            &vid100,
            seg(src, dst, 1000, FLAG_ACK, &[1u8; 100]),
        )
        .is_empty()
            || !offer_with(
                &mut gro,
                &vid100,
                seg(src, dst, 1100, FLAG_ACK, &[2u8; 100]),
            )
            .is_empty()
        {
            return TestResult::Fail("two segments with the same tag were not merged");
        }
        // The same 5-tuple and sequence on VID 200, and on VID 100 with
        // another PCP (`vlan_all` covers the whole TCI): new flows.
        if !offer_with(
            &mut gro,
            &vid200,
            seg(src, dst, 1200, FLAG_ACK, &[3u8; 100]),
        )
        .is_empty()
            || !offer_with(&mut gro, &pcp, seg(src, dst, 1200, FLAG_ACK, &[3u8; 100])).is_empty()
        {
            return TestResult::Fail("a segment on another VLAN flushed or joined the flow");
        }
        let flushed = gro.flush();
        if flushed.len() != 3 {
            return TestResult::Fail("flows on different VLANs were merged");
        }
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        if flushed[0].frame.len() - tcp_off - TCP_HDR_MIN != 200 {
            return TestResult::Fail("the VID 100 flow lost payload");
        }
        // Untagged vs tagged: different flows too.
        let _ = offer_with(
            &mut gro,
            &eth0(),
            seg(src, dst, 1000, FLAG_ACK, &[1u8; 100]),
        );
        let _ = offer_with(
            &mut gro,
            &vid100,
            seg(src, dst, 1100, FLAG_ACK, &[2u8; 100]),
        );
        if gro.flush().len() != 2 {
            return TestResult::Fail("a tagged and an untagged segment were merged");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_vlan_tags_key_the_flow);

    /// `gro_list_prepare` also compares `skb_get_hash_raw` and the MAC
    /// header (`compare_ether_header`).
    fn smoke_gro_hash_and_mac_header_key_the_flow() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let hashed = GroSkb {
            hash: 0x1234_5678,
            ..eth0()
        };
        let mut gro = Gro::new();
        let _ = offer_with(
            &mut gro,
            &hashed,
            seg(src, dst, 1000, FLAG_ACK, &[1u8; 100]),
        );
        let _ = offer_with(
            &mut gro,
            &eth0(),
            seg(src, dst, 1100, FLAG_ACK, &[2u8; 100]),
        );
        if gro.flush().len() != 2 {
            return TestResult::Fail("segments with different hashes were merged");
        }
        let mut other_mac = seg(src, dst, 1100, FLAG_ACK, &[2u8; 100]);
        other_mac[6] = 0x02;
        let _ = offer_with(
            &mut gro,
            &eth0(),
            seg(src, dst, 1000, FLAG_ACK, &[1u8; 100]),
        );
        let _ = offer_with(&mut gro, &eth0(), other_mac);
        if gro.flush().len() != 2 {
            return TestResult::Fail("segments from different source MACs were merged");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_hash_and_mac_header_key_the_flow);

    /// `tcp4_gro_receive` under the driver's `CHECKSUM_UNNECESSARY`
    /// (`csum_cnt` non-zero): the TCP checksum is not summed, so a segment
    /// the device vouched for merges even when its checksum field is wrong,
    /// and the coalesced frame gets a fresh checksum (`tcp_gro_complete`).
    /// The IPv4 header is still summed (`inet_gro_receive`).
    fn smoke_gro_honours_checksum_unnecessary() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
        let trusted = GroSkb {
            csum_unnecessary: true,
            ..eth0()
        };
        let bad_tcp = |seq, b| {
            let mut f = seg(src, dst, seq, FLAG_ACK, &[b; 100]);
            f[tcp_off + 16] ^= 0x5a;
            f
        };
        let mut gro = Gro::new();
        let mut out = Vec::new();
        if gro.offer_skb(&trusted, &bad_tcp(1000, 1), &mut out) != Disposition::Held
            || gro.offer_skb(&trusted, &bad_tcp(1100, 2), &mut out) != Disposition::Held
        {
            return TestResult::Fail("CHECKSUM_UNNECESSARY segments were re-verified");
        }
        let flushed = gro.flush();
        if flushed.len() != 1
            || ipv4_pseudo_checksum(src, dst, &flushed[0].frame[tcp_off..]) != 0
            || flushed[0].frame.len() - tcp_off - TCP_HDR_MIN != 200
        {
            return TestResult::Fail("trusted segments were not merged with a fresh checksum");
        }
        // Without the verdict the same segment is summed and passed on.
        if gro.offer_skb(&eth0(), &bad_tcp(2000, 3), &mut out)
            != (Disposition::Deliver { verified: false })
        {
            return TestResult::Fail("an unverified bad segment was held");
        }
        // A bad IPv4 header is never trusted.
        let mut bad_ip = seg(src, dst, 3000, FLAG_ACK, &[4u8; 100]);
        bad_ip[ETH_HDR_LEN + 10] ^= 0x5a;
        if gro.offer_skb(&trusted, &bad_ip, &mut out) != (Disposition::Deliver { verified: false })
        {
            return TestResult::Fail("a bad IPv4 header passed GRO under CHECKSUM_UNNECESSARY");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_honours_checksum_unnecessary);

    /// A VLAN device without `REORDER_HDR` keeps the tag in the frame: the
    /// MAC header is 18 bytes and GRO merges at that network offset.
    fn smoke_gro_merges_at_network_offset() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        let tag = |f: Vec<u8>| {
            let mut v = Vec::with_capacity(f.len() + 4);
            v.extend_from_slice(&f[..12]);
            v.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
            v.extend_from_slice(&f[12..]);
            v
        };
        let inner = GroSkb {
            net_off: ETH_HDR_LEN + 4,
            tags: crate::rx_core::TagTrail::from_tags(&[(0x0064, 0x8100)]),
            ..eth0()
        };
        let mut gro = Gro::new();
        let _ = offer_with(
            &mut gro,
            &inner,
            tag(seg(src, dst, 1000, FLAG_ACK, &[1u8; 100])),
        );
        let out = offer_with(
            &mut gro,
            &inner,
            tag(seg(src, dst, 1100, FLAG_ACK, &[2u8; 50])),
        );
        if out.len() != 1 || out[0].net_off != 18 {
            return TestResult::Fail("segments behind an in-frame tag were not merged");
        }
        let f = &out[0].frame;
        let ip_total = u16::from_be_bytes([f[18 + 2], f[18 + 3]]) as usize;
        if ip_total != IPV4_HDR_LEN + TCP_HDR_MIN + 150
            || ip_checksum(&f[18..18 + IPV4_HDR_LEN]) != 0
            || ipv4_pseudo_checksum(src, dst, &f[18 + IPV4_HDR_LEN..]) != 0
            || f[12..16] != [0x81, 0x00, 0x00, 0x64]
        {
            return TestResult::Fail("the merged frame's headers are wrong at offset 18");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_merges_at_network_offset);

    const V6_SRC: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    const V6_DST: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];

    /// An Ethernet/IPv6/TCP ACK segment: traffic class `tclass`, flow label
    /// `label`, hop limit `hops`, `ext` (whole extension headers, the first
    /// byte of each its next header) between the IPv6 and TCP headers.
    fn seg6(seq: u32, tclass: u8, label: u32, hops: u8, ext: &[u8], payload: &[u8]) -> Vec<u8> {
        let ip = ETH_HDR_LEN;
        let tcp_off = ip + IPV6_HDR_LEN + ext.len();
        let mut f = alloc::vec![0u8; tcp_off + TCP_HDR_MIN + payload.len()];
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let word = 6u32 << 28 | u32::from(tclass) << 20 | (label & 0xf_ffff);
        f[ip..ip + 4].copy_from_slice(&word.to_be_bytes());
        let plen = (ext.len() + TCP_HDR_MIN + payload.len()) as u16;
        f[ip + 4..ip + 6].copy_from_slice(&plen.to_be_bytes());
        f[ip + 6] = if ext.is_empty() {
            IP_PROTO_TCP
        } else {
            NEXTHDR_DEST
        };
        f[ip + 7] = hops;
        f[ip + 8..ip + 24].copy_from_slice(&V6_SRC);
        f[ip + 24..ip + 40].copy_from_slice(&V6_DST);
        f[ip + IPV6_HDR_LEN..tcp_off].copy_from_slice(ext);
        f[tcp_off..tcp_off + 2].copy_from_slice(&1111u16.to_be_bytes());
        f[tcp_off + 2..tcp_off + 4].copy_from_slice(&80u16.to_be_bytes());
        f[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        f[tcp_off + 12] = (TCP_HDR_MIN as u8 / 4) << 4;
        f[tcp_off + 13] = FLAG_ACK;
        f[tcp_off + TCP_HDR_MIN..].copy_from_slice(payload);
        let cs = crate::pkt_ipv6::pseudo_checksum(V6_SRC, V6_DST, IP_PROTO_TCP, &f[tcp_off..]);
        f[tcp_off + 16..tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
        f
    }

    /// `ipv6_gro_receive` + `tcp6_gro_receive`: contiguous segments merge
    /// and `ipv6_gro_complete` rewrites the payload length; the merged TCP
    /// checksum verifies.
    fn smoke_gro_ipv6_coalesce() -> TestResult {
        let mut gro = Gro::new();
        let s = |seq, b, n| seg6(seq, 0, 0x12345, 64, &[], &alloc::vec![b; n]);
        if !offer_all(&mut gro, "eth0", s(1000, 1, 100)).is_empty()
            || !offer_all(&mut gro, "eth0", s(1100, 2, 100)).is_empty()
        {
            return TestResult::Fail("contiguous IPv6 segments were not held");
        }
        let out = offer_all(&mut gro, "eth0", s(1200, 3, 40));
        if out.len() != 1 || gro.pending() {
            return TestResult::Fail("a short IPv6 segment did not end the batch");
        }
        let f = &out[0].frame;
        let tcp_off = ETH_HDR_LEN + IPV6_HDR_LEN;
        let plen = usize::from(u16::from_be_bytes([f[ETH_HDR_LEN + 4], f[ETH_HDR_LEN + 5]]));
        if plen != TCP_HDR_MIN + 240 || f.len() != tcp_off + TCP_HDR_MIN + 240 {
            return TestResult::Fail("the merged IPv6 payload length is wrong");
        }
        if crate::pkt_ipv6::pseudo_checksum(V6_SRC, V6_DST, IP_PROTO_TCP, &f[tcp_off..]) != 0 {
            return TestResult::Fail("the merged IPv6 TCP checksum is invalid");
        }
        if out[0].meta.gro_segs != 3 || !out[0].meta.csum_unnecessary() {
            return TestResult::Fail("the merged frame lost its segment count or checksum state");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_ipv6_coalesce);

    /// `ipv6_gro_receive`'s `same_flow`: another flow label, or other
    /// extension-header bytes, is another flow (both stay held); a
    /// different traffic class or hop limit flushes the held flow
    /// (`ipv6_gro_flush`); a padded frame (`payload_len != skb->len - hlen`)
    /// is delivered as is.
    fn smoke_gro_ipv6_flow_rules() -> TestResult {
        let p = [1u8; 100];
        let mut gro = Gro::new();
        let _ = offer_all(&mut gro, "eth0", seg6(1000, 0, 7, 64, &[], &p));
        if !offer_all(&mut gro, "eth0", seg6(1100, 0, 8, 64, &[], &p)).is_empty()
            || gro.flush().len() != 2
        {
            return TestResult::Fail("IPv6 segments with other flow labels were not two flows");
        }
        for (tclass, hops, what) in [
            (4, 64, "another traffic class did not flush the flow"),
            (0, 63, "another hop limit did not flush the flow"),
        ] {
            let _ = offer_all(&mut gro, "eth0", seg6(1000, 0, 7, 64, &[], &p));
            let out = offer_all(&mut gro, "eth0", seg6(1100, tclass, 7, hops, &[], &p));
            if out.len() != 1 || out[0].frame.len() != ETH_HDR_LEN + IPV6_HDR_LEN + 120 {
                return TestResult::Fail(what);
            }
            let _ = gro.flush();
        }
        // Destination options (next header TCP, 8 bytes): same bytes merge,
        // other bytes are another flow.
        let ext = [IP_PROTO_TCP, 0, 1, 4, 0, 0, 0, 0];
        let other = [IP_PROTO_TCP, 0, 1, 4, 9, 9, 9, 9];
        let _ = offer_all(&mut gro, "eth0", seg6(1000, 0, 7, 64, &ext, &p));
        if !offer_all(&mut gro, "eth0", seg6(1100, 0, 7, 64, &ext, &p)).is_empty() {
            return TestResult::Fail("segments behind the same extension header did not merge");
        }
        let _ = offer_all(&mut gro, "eth0", seg6(1200, 0, 7, 64, &other, &p));
        let flushed = gro.flush();
        if flushed.len() != 2 || flushed[0].meta.gro_segs != 2 {
            return TestResult::Fail("other extension-header bytes joined the flow");
        }
        let mut padded = seg6(1000, 0, 7, 64, &[], &[1u8; 4]);
        padded.extend_from_slice(&[0u8; 6]);
        let out = offer_all(&mut gro, "eth0", padded.clone());
        if out.len() != 1 || out[0].frame != padded || gro.pending() {
            return TestResult::Fail("a padded IPv6 frame was held");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_ipv6_flow_rules);

    /// `dev_gro_receive`: a flow lands in bucket `hash & (GRO_HASH_BUCKETS -
    /// 1)`, which holds `MAX_GRO_SKBS`; one more evicts the bucket's oldest
    /// (`gro_flush_oldest`). `__gro_flush` drains bucket by bucket, each
    /// from its oldest.
    fn smoke_gro_buckets_and_oldest_eviction() -> TestResult {
        let src = [10, 0, 0, 5];
        let mut gro = Gro::new();
        let with_hash = |hash| GroSkb { hash, ..eth0() };
        // Nine flows (other destinations) in bucket 1.
        for i in 0..MAX_GRO_SKBS as u8 {
            let out = offer_with(
                &mut gro,
                &with_hash(1),
                seg(src, [10, 0, 1, i], 1000, FLAG_ACK, &[1u8; 100]),
            );
            if !out.is_empty() {
                return TestResult::Fail("a bucket below MAX_GRO_SKBS flushed a flow");
            }
        }
        let out = offer_with(
            &mut gro,
            &with_hash(1),
            seg(src, [10, 0, 1, 99], 1000, FLAG_ACK, &[1u8; 100]),
        );
        if out.len() != 1 || out[0].frame[ETH_HDR_LEN + 19] != 0 {
            return TestResult::Fail("a full bucket did not evict its oldest flow");
        }
        // A flow in bucket 0 flushes before bucket 1's.
        let _ = offer_with(
            &mut gro,
            &with_hash(8),
            seg(src, [10, 0, 2, 1], 1000, FLAG_ACK, &[1u8; 100]),
        );
        let flushed = gro.flush();
        if flushed.len() != MAX_GRO_SKBS + 1
            || flushed[0].hash != 8
            || flushed[1].frame[ETH_HDR_LEN + 19] != 1
        {
            return TestResult::Fail("__gro_flush did not walk buckets in order, oldest first");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_buckets_and_oldest_eviction);

    /// `skb_gro_receive`: a segment that would take the merged packet to
    /// `GRO_LEGACY_MAX_SIZE` from its network header is refused (-E2BIG):
    /// the held flow is flushed and the segment starts a new one.
    fn smoke_gro_size_limit() -> TestResult {
        let src = [10, 0, 0, 5];
        let dst = [10, 0, 0, 9];
        const MSS: usize = 1400;
        let mut gro = Gro::new();
        let mut seq = 1u32;
        let mut merged = 0;
        loop {
            let out = offer_all(&mut gro, "eth0", seg(src, dst, seq, FLAG_ACK, &[7u8; MSS]));
            seq = seq.wrapping_add(MSS as u32);
            if let Some(r) = out.first() {
                let ip_len = r.frame.len() - ETH_HDR_LEN;
                if out.len() != 1 || ip_len + MSS < GRO_LEGACY_MAX_SIZE || !gro.pending() {
                    return TestResult::Fail("the size limit did not flush and restart the flow");
                }
                break;
            }
            merged += 1;
            if merged > 64 {
                return TestResult::Fail("the merged packet grew past 64 KiB");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/gro", smoke_gro_size_limit);
}
