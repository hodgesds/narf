//! Software generic receive offload (GRO): coalesce consecutive in-order
//! segments of one TCP flow into a single larger frame before the stack
//! processes them, the receive-side mirror of TSO/GSO. Fewer trips through
//! `handle_segment` per byte is the win at high RX rates.
//!
//! This is a bounded, stateful coalescer. A driver's RX path `offer`s each
//! received Ethernet/IPv4/TCP frame; the engine either holds it (merging into
//! an in-progress flow) or returns the frames the stack should process now,
//! and `flush` drains everything held at the end of a poll round (the
//! NAPI-complete equivalent).
//!
//! The merge rules are Linux's (`inet_gro_receive`, `tcp4_gro_receive`,
//! `tcp_gro_receive`): only a checksum-valid, unfragmented, unpadded IPv4
//! segment is eligible, and it joins a held flow only when it continues the
//! sequence and every other header field — ACK, window, TCP options, TTL,
//! TOS, DF, and the IP ID pattern — matches. Anything else is passed through
//! untouched or flushes the flow, so GRO never reorders a connection, hides a
//! control flag, or launders a corrupted segment with a fresh checksum.
//!
//! Tables are per CPU (see `tcp_stack::gro_rx`); a driver must offer and
//! flush a burst on the same CPU, as its pinned RX poller does.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::pkt::{ip_checksum, set_ipv4_checksum, ETH_HDR_LEN, IPV4_HDR_LEN, IP_PROTO_TCP};
use crate::pkt_tcp::{
    ipv4_pseudo_checksum, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN, FLAG_URG,
};

/// Max flows held in progress at once; a new flow beyond this flushes the
/// oldest. Small — GRO batches within a single poll burst, not forever.
const MAX_FLOWS: usize = 8;
/// Max coalesced payload before a forced flush (one IPv4 datagram's worth).
const MAX_GRO_BYTES: usize = 65_000;
/// TCP flags that end a batch (`tcp_gro_receive`'s `out_check_final`). FIN,
/// SYN, RST and URG segments are never held; PSH may join a flow, then flushes
/// it.
const NON_COALESCE_FLAGS: u8 = FLAG_SYN | FLAG_FIN | FLAG_RST | FLAG_URG;
/// IPv4 "don't fragment".
const IP_DF: u16 = 0x4000;

#[derive(Debug, PartialEq, Eq)]
struct FlowKey {
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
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
    /// `skb_get_hash_raw`: frames whose hashes differ are never one flow.
    pub hash: u32,
    /// `skb_network_offset`: the MAC header (`compare_ether_header` over
    /// `frame[..net_off]`) ends here and the IPv4 header starts.
    pub net_off: usize,
    /// `skb_record_rx_queue`: kept on the merged frame (`skb_get_rx_queue`
    /// survives GRO), from its first segment.
    pub queue: Option<u16>,
    /// `skb->ip_summed == CHECKSUM_UNNECESSARY` from the driver:
    /// `NAPI_GRO_CB(skb)->csum_cnt` is non-zero, so `tcp4_gro_receive`'s
    /// `skb_gro_checksum_validate` does not sum the TCP checksum. The IPv4
    /// header is summed regardless (`inet_gro_receive`).
    pub csum_unnecessary: bool,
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
    /// IP ID of the first segment.
    ip_id: u16,
    /// Whether the flow's IP ID stays fixed (`ip_fixedid`), decided by the
    /// second segment; `None` while only one segment is held.
    fixed_id: Option<bool>,
}

/// What became of a frame passed to [`Gro::offer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// GRO kept (a copy of) the frame; a later offer or `flush` releases it.
    Held,
    /// The caller delivers the frame it offered, unchanged, after the frames
    /// `offer` flushed. `verified` is true when GRO validated its IPv4 header
    /// and either summed its TCP checksum or the driver had
    /// (`CHECKSUM_UNNECESSARY`), so the stack need not sum it again.
    Deliver { verified: bool },
}

/// A frame GRO releases from its table. Its IPv4 header passed GRO's check
/// and its TCP checksum GRO's (or the driver's) validation.
#[derive(Debug)]
pub struct Released {
    /// The interface the frame is delivered on.
    pub iface: String,
    pub net_ns_id: u64,
    /// The frame from its MAC header.
    pub frame: Vec<u8>,
    /// Where the IPv4 header starts.
    pub net_off: usize,
    /// `skb->hash` of the first segment.
    pub hash: u32,
    /// The RX queue the first segment recorded.
    pub queue: Option<u16>,
}

/// Per-RX-queue GRO coalescer. Create one per RX pump; `offer` each frame and
/// `flush` at poll-complete.
#[derive(Debug, Default)]
pub struct Gro {
    held: Vec<Held>,
}

/// A parsed view of an eligible IPv4/TCP data segment.
struct Parsed {
    key: FlowKey,
    tcp_off: usize,
    tcp_header_len: usize,
    seq: u32,
    flags: u8,
    payload_len: usize,
    ip_id: u16,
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
    if frame.len() < tcp_off + 20 {
        return None;
    }
    let data_off = (frame[tcp_off + 12] >> 4) as usize * 4;
    if !(20..=60).contains(&data_off) || frame.len() < tcp_off + data_off {
        return None;
    }
    let src: [u8; 4] = frame[eth + 12..eth + 16].try_into().ok()?;
    let dst: [u8; 4] = frame[eth + 16..eth + 20].try_into().ok()?;
    // `skb_gro_checksum_validate`: only a segment whose TCP checksum verifies
    // may be merged. `finalize` writes a fresh checksum over the merged frame,
    // so merging an unverified segment would turn corruption into valid data.
    // Under the driver's `CHECKSUM_UNNECESSARY` the sum is not taken
    // (`__skb_gro_checksum_validate_needed` is false while `csum_cnt` is
    // non-zero): Linux trusts the device.
    if !csum_unnecessary && ipv4_pseudo_checksum(src, dst, &frame[tcp_off..]) != 0 {
        return None;
    }
    Some(Parsed {
        key: FlowKey {
            src,
            dst,
            src_port: u16::from_be_bytes([frame[tcp_off], frame[tcp_off + 1]]),
            dst_port: u16::from_be_bytes([frame[tcp_off + 2], frame[tcp_off + 3]]),
        },
        tcp_off,
        tcp_header_len: data_off,
        seq: u32::from_be_bytes(frame[tcp_off + 4..tcp_off + 8].try_into().ok()?),
        flags: frame[tcp_off + 13],
        payload_len: frame.len() - tcp_off - data_off,
        ip_id: u16::from_be_bytes([frame[eth + 4], frame[eth + 5]]),
    })
}

/// The TCP/IPv4 flow an ineligible frame belongs to, if it has one at all.
fn flow_key_of(frame: &[u8], eth: usize) -> Option<FlowKey> {
    if frame.len() < eth + IPV4_HDR_LEN || frame[eth] >> 4 != 4 || frame[eth + 9] != IP_PROTO_TCP {
        return None;
    }
    let tcp_off = eth + (frame[eth] & 0x0f) as usize * 4;
    if frame.len() < tcp_off + 4 {
        return None;
    }
    Some(FlowKey {
        src: frame[eth + 12..eth + 16].try_into().ok()?,
        dst: frame[eth + 16..eth + 20].try_into().ok()?,
        src_port: u16::from_be_bytes([frame[tcp_off], frame[tcp_off + 1]]),
        dst_port: u16::from_be_bytes([frame[tcp_off + 2], frame[tcp_off + 3]]),
    })
}

/// `tcp_gro_receive` + `inet_gro_flush`: may segment `p` (in `frame`) join
/// the held flow `h`? Everything but the sequence-advancing fields must match.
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
    // IPv4: TTL, TOS and DF match; the ID is either fixed or increments by
    // one per merged segment.
    let df = |f: &[u8]| u16::from_be_bytes([f[eth + 6], f[eth + 7]]) & IP_DF;
    if held[eth + 8] != frame[eth + 8] || held[eth + 1] != frame[eth + 1] || df(held) != df(frame) {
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
    held.len() - ht - h.tcp_header_len + p.payload_len <= MAX_GRO_BYTES
}

/// Recompute the coalesced frame's IPv4 total-length / header checksum and the
/// TCP checksum, and return it for delivery to the stack.
fn finalize(mut h: Held) -> Released {
    if h.segs > 1 {
        let eth = h.net_off;
        let ip_total = (h.frame.len() - eth) as u16;
        h.frame[eth + 2..eth + 4].copy_from_slice(&ip_total.to_be_bytes());
        h.frame[eth + 10] = 0;
        h.frame[eth + 11] = 0;
        set_ipv4_checksum(&mut h.frame[eth..eth + IPV4_HDR_LEN]);
        let src: [u8; 4] = h.frame[eth + 12..eth + 16].try_into().unwrap();
        let dst: [u8; 4] = h.frame[eth + 16..eth + 20].try_into().unwrap();
        h.frame[h.tcp_off + 16] = 0;
        h.frame[h.tcp_off + 17] = 0;
        let cs = ipv4_pseudo_checksum(src, dst, &h.frame[h.tcp_off..]);
        h.frame[h.tcp_off + 16..h.tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
    }
    // A single segment (nothing merged) is delivered exactly as received.
    Released {
        iface: h.iface,
        net_ns_id: h.net_ns_id,
        frame: h.frame,
        net_off: h.net_off,
        hash: h.hash,
        queue: h.queue,
    }
}

impl Gro {
    pub const fn new() -> Self {
        Self { held: Vec::new() }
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
        let Some(p) = parse_ipv4_tcp(frame, eth, skb.csum_unnecessary) else {
            // Not an eligible segment: deliver as-is, after any segments held
            // for its flow so the stack still sees the flow in order.
            if let Some(key) = flow_key_of(frame, eth) {
                if let Some(i) = self
                    .held
                    .iter()
                    .position(|h| h.key == key && skb.same_l2(h, frame))
                {
                    flushed.push(finalize(self.held.remove(i)));
                }
            }
            return Disposition::Deliver { verified: false };
        };
        let held_idx = self
            .held
            .iter()
            .position(|h| h.key == p.key && skb.same_l2(h, frame));
        // A control/urgent segment, a pure ACK, or one without ACK is never
        // coalesced: it flushes any held flow for its key, then is delivered
        // itself, in order.
        if p.flags & NON_COALESCE_FLAGS != 0 || p.payload_len == 0 || p.flags & FLAG_ACK == 0 {
            if let Some(i) = held_idx {
                flushed.push(finalize(self.held.remove(i)));
            }
            return Disposition::Deliver { verified: true };
        }

        if let Some(i) = held_idx {
            if can_merge(&self.held[i], frame, &p) {
                let data_start = p.tcp_off + p.tcp_header_len;
                let h = &mut self.held[i];
                // `tcp_flag_word(th2) |= flags & (FIN | PSH)`.
                h.frame[h.tcp_off + 13] |= p.flags & FLAG_PSH;
                h.frame.extend_from_slice(&frame[data_start..]);
                h.next_seq = h.next_seq.wrapping_add(p.payload_len as u32);
                if h.segs == 1 {
                    h.fixed_id = Some(p.ip_id == h.ip_id);
                }
                h.segs = h.segs.saturating_add(1);
                // `out_check_final`: a pushed or short segment ends the batch,
                // as does reaching the size ceiling.
                let full = h.frame.len() - h.tcp_off - h.tcp_header_len >= MAX_GRO_BYTES;
                if p.flags & FLAG_PSH != 0 || p.payload_len < h.mss || full {
                    flushed.push(finalize(self.held.remove(i)));
                }
                return Disposition::Held;
            }
            // Mismatch: flush the held flow, then handle this frame as a fresh
            // offer (hold it, unless it is pushed).
            flushed.push(finalize(self.held.remove(i)));
        }

        self.start(skb, frame, p, flushed)
    }

    /// Begin holding a new flow, or deliver immediately when pushed. Evicts the
    /// oldest held flow if the table is full.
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
        if self.held.len() >= MAX_FLOWS {
            flushed.push(finalize(self.held.remove(0)));
        }
        let next_seq = p.seq.wrapping_add(p.payload_len as u32);
        self.held.push(Held {
            iface: String::from(skb.iface),
            net_ns_id: skb.net_ns_id,
            tags: skb.tags,
            hash: skb.hash,
            queue: skb.queue,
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
        });
        Disposition::Held
    }

    /// Flush every held flow (call at NAPI-complete / end of a poll burst).
    /// Each returned frame is tagged with the iface it arrived on.
    pub fn flush(&mut self) -> Vec<Released> {
        self.held.drain(..).map(finalize).collect()
    }

    /// Whether any flow is currently held (needs a later flush).
    pub fn pending(&self) -> bool {
        !self.held.is_empty()
    }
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
}
