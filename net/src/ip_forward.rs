// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv4 forwarding — the router path, gated on `net.ipv4.ip_forward`.
//!
//! Linux ref: `ip_forward()` and `ip_forward_finish()` in
//! `net/ipv4/ip_forward.c`, reached from `ip_route_input_noref()` when the
//! destination resolves to `RTN_UNICAST` rather than `RTN_LOCAL`.
//!
//! [`crate::ip_local::deliver_locally_in`] makes that classification; this
//! module is the branch it cannot take on its own. Before this existed the
//! branch did not exist either: the netfilter FORWARD chain was registered
//! but never traversed, nothing ever decremented a TTL, no received packet
//! was ever retransmitted, and `net.ipv4.ip_forward` was stored where the
//! network stack could not even read it. Writing the knob changed nothing.
//!
//! Forwarding is decided per ingress interface, so one interface can route
//! while another does not — the usual shape for a box with an untrusted
//! side.
//!
//! ## What this does, in Linux's order
//!
//! 1. Refuse unless the INGRESS interface forwards. Linux's
//!    `IN_DEV_FORWARD` reads `conf.<dev>.forwarding` alone; writing
//!    `net.ipv4.ip_forward` reaches the datapath by propagating into every
//!    interface. Default 0, as in Linux.
//! 2. TTL: a packet arriving with TTL <= 1 dies here, and the sender is told
//!    with ICMP Time Exceeded / TTL exceeded in transit. This is what makes
//!    `traceroute` through the box work, and it is the loop bound — every
//!    other check may pass and a routing loop still terminates.
//! 3. Route the destination. No route is ICMP Destination Unreachable /
//!    net unreachable, not a silent drop, so the sender learns immediately.
//! 4. Run the FORWARD chain, then POST_ROUTING, matching
//!    `NF_INET_FORWARD` → `NF_INET_POST_ROUTING`.
//! 5. Decrement the TTL, run the hooks, repair the header checksum, then
//!    emit on the egress interface with the next hop's MAC, fragmenting if
//!    the packet does not fit.
//!
//! ## What it deliberately does not do
//!
//! Broadcast and multicast never arrive here — `deliver_locally_in` claims
//! them as local first, which matches Linux dropping anything that is not
//! `PACKET_HOST` in `ip_forward()`. There is no ICMP Redirect generation
//! (Linux sends one when a packet leaves by the interface it arrived on),
//! no per-interface `conf/<dev>/forwarding`.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4 as sysctl;
use narf_scheduler::narf_time;

use crate::gso::Merged;
use crate::iface;
use crate::ifaddr;
use crate::ipv4::Ipv4Addr;
use crate::macvlan::port::xmit_lower;
use crate::netfilter::conntrack::CtRef;
use crate::pkt::{
    ip_checksum, write_eth_header, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HDR_LEN, IP_PROTO_ICMP,
};
use crate::pkt_icmp_extra::{
    build_error, build_fragmentation_needed, build_redirect, build_time_exceeded,
    DUR_NET_UNREACHABLE, ICMP_DEST_UNREACHABLE, TE_TTL_EXCEEDED_IN_TRANSIT,
};
use crate::route;

/// IPv4 fragment-control bits, in the flags/offset word at byte 6.
const IP_DF: u16 = 0x4000;
const FRAG_OFF_MASK: u16 = 0x1FFF;

/// Offsets into the IPv4 header.
const TTL_OFF: usize = 8;
const FRAG_OFF: usize = 6;
const CHECKSUM_OFF: usize = 10;
const MIN_HDR: usize = 20;

/// Try to forward `packet` (an IPv4 packet, no Ethernet header) that arrived
/// on `iface_in` and is not addressed to us.
///
/// Returns `true` if the packet was handled — forwarded, or answered with an
/// ICMP error. `false` means the caller should drop it, which is also what
/// happens whenever forwarding is disabled.
pub fn try_forward(net_ns_id: u64, iface_in: &str, packet: &[u8]) -> bool {
    try_forward_from(net_ns_id, iface_in, packet, Transit::default(), None)
}

/// What the receive path knows of a packet that goes on.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Transit {
    /// `skb->mark`, which the rules may ask for.
    pub mark: u32,
    /// The RX queue that the driver recorded (`skb_record_rx_queue`): the
    /// forwarded frame keeps it, and the egress queue follows it
    /// (`netdev_pick_tx` → `skb_tx_hash` → `skb_get_rx_queue`).
    pub rx_queue: Option<u16>,
    /// The length of the largest fragment of a datagram that was reassembled
    /// here, 0 for any other.
    pub frag_max_size: usize,
    /// `CHECKSUM_UNNECESSARY`: the transport checksum was found right.
    pub csum_valid: bool,
    /// What GRO made the packet of.
    pub merged: Option<Merged>,
}

impl Transit {
    /// What the device it leaves by is told of a packet that leaves as it came.
    fn meta(&self) -> crate::TxMeta {
        crate::TxMeta {
            csum_valid: self.csum_valid,
            ..crate::TxMeta::plain()
        }
    }
}

/// [`try_forward`] for a packet of which the receive path knows `rx`. Its
/// `skb->priority` is the TOS's (`ip_forward`: `skb->priority =
/// rt_tos2priority(iph->tos)`, the `ip_forward_update_priority` default). `ct`
/// is the flow that PRE_ROUTING found the packet to be of.
pub(crate) fn try_forward_from(
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    rx: Transit,
    ct: Option<CtRef>,
) -> bool {
    // `IN_DEV_FORWARD(in_dev)` — the INGRESS interface's own setting, not
    // the global knob. `net.ipv4.ip_forward` reaches this only by having
    // been propagated into every interface when it was written.
    if !sysctl::device_forwarding(iface_in) {
        return false;
    }
    if packet.len() < MIN_HDR {
        return false;
    }
    // RFC 1812 §5.2.2: a router MUST validate the version, header length,
    // header checksum and total length before forwarding. The receive path
    // above us checks none of them, and this function recomputes the header
    // checksum on the way out — so a header corrupted on the wire would be
    // re-emitted with a fresh, VALID checksum, laundering the corruption to
    // every downstream hop.
    if packet[0] >> 4 != 4 {
        return false;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < MIN_HDR || packet.len() < ihl {
        return false;
    }
    if ip_checksum(&packet[..ihl]) != 0 {
        return false;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || total_len > packet.len() {
        return false;
    }
    // Anything past Total Length is link-layer padding (a short IPv4 packet
    // in a minimum-size 60-byte Ethernet frame). Linux trims it in
    // `ip_rcv_core` (`pskb_trim_rcsum`); forwarding it would carry the pad
    // onto the next link, count it against the egress MTU, and — once
    // fragmented — splice it into the datagram as payload.
    let packet = &packet[..total_len];
    // `xfrm4_policy_check(NULL, XFRM_POLICY_FWD, skb)`.
    if crate::xfrm::active() && !crate::xfrm::input::forward_check4(net_ns_id, iface_in, packet) {
        return true;
    }
    let icmp_ok = icmp_error_permitted(packet, ihl);
    let src = Ipv4Addr([packet[12], packet[13], packet[14], packet[15]]);

    // ── TTL ──
    //
    // Linux tests `ip_hdr(skb)->ttl <= 1` before the route lookup, so a
    // packet that has run out of hops is reported even when it was going
    // nowhere reachable. The ICMP reply carries the original header plus 8
    // bytes, which is what identifies the probe to traceroute.
    if packet[TTL_OFF] <= 1 {
        if icmp_ok {
            send_icmp_error(
                net_ns_id,
                src,
                ct.as_ref(),
                build_time_exceeded(TE_TTL_EXCEEDED_IN_TRANSIT, packet),
            );
        }
        return true;
    }

    // ── Route ──
    let flow = route::Flow4::received(net_ns_id, iface_in, packet, rx.mark);
    let route = match route::route_output(&flow) {
        Ok(route) => route,
        Err(why) => {
            if let Some(code) = unreachable_code(route::no_route_errno(why)).filter(|_| icmp_ok) {
                let error = build_error(ICMP_DEST_UNREACHABLE, code, 0, packet);
                send_icmp_error(net_ns_id, src, ct.as_ref(), error);
            }
            return true;
        }
    };
    let egress = match iface::lookup_in(net_ns_id, &route.iface) {
        Some(e) => e,
        None => return false,
    };
    if !egress.link_up {
        return false;
    }

    // Too big for the egress link. With DF set the packet must not be split,
    // so the sender is told the next-hop MTU — `ip_exceeds_mtu` gates on
    // exactly that bit, and this is the reply path-MTU discovery depends on.
    // Without DF the packet is fragmented at send time instead.
    // A datagram that was reassembled here leaves in fragments again, so it is
    // the largest of those it came in that has to fit; and one that GRO merged
    // leaves in segments (`skb_gso_validate_network_len`).
    let df = u16::from_be_bytes([packet[FRAG_OFF], packet[FRAG_OFF + 1]]) & IP_DF != 0;
    let segment = rx
        .merged
        .and_then(|merged| merged.segment_len(packet, 0, ETHERTYPE_IPV4));
    let largest = match (segment, rx.frag_max_size) {
        (Some(segment), _) => segment,
        (None, 0) => packet.len(),
        (None, largest) => largest,
    };
    // `ip_forward`: that of the route counts before that of its device.
    let destination = [packet[16], packet[17], packet[18], packet[19]];
    let mtu = crate::ip_pmtu::forward_mtu(net_ns_id, destination, egress.mtu, &route.metrics);
    if largest > mtu as usize && df {
        if icmp_ok {
            send_icmp_error(
                net_ns_id,
                src,
                ct.as_ref(),
                build_fragmentation_needed(mtu as u16, packet),
            );
        }
        return true;
    }

    // ── Decrement the TTL ──
    //
    // Before the hooks, as `ip_forward()` does: a FORWARD rule matching on
    // TTL must see the value this hop is passing on, not the one that
    // arrived. The header checksum is repaired after the hooks instead,
    // since they may rewrite the addresses too.
    //
    // Both hooks may rewrite (a NAT rule is the point of POST_ROUTING), so
    // they work on an owned copy.
    let mut owned: Vec<u8> = packet.to_vec();
    owned[TTL_OFF] -= 1;
    let info = iface::TxSkbInfo {
        priority: crate::txq::rt_tos2priority(packet[1]),
        rx_queue: rx.rx_queue,
        edt_ns: 0,
        ..Default::default()
    };

    // A packet leaving by the interface it arrived on means the sender chose
    // the wrong first hop. Tell it — after the decrement and before the
    // FORWARD hook, where `ip_forward()` does it — and forward the packet
    // anyway, as Linux does.
    if icmp_ok {
        maybe_send_redirect(
            net_ns_id,
            iface_in,
            &egress,
            src,
            route.nexthop,
            ct.as_ref(),
            &owned,
        );
    }

    let ct = {
        let mut ctx = crate::netfilter::PktCtx::new_ipv4(
            crate::netfilter::HookPoint::Forward,
            iface_in,
            &egress.name,
            &mut owned,
        )
        .with_net_ns(net_ns_id)
        .with_conntrack(ct);
        if crate::netfilter::nf_dispatch(&mut ctx) != crate::netfilter::Verdict::Accept {
            return true;
        }
        ctx.ct
    };
    {
        let mut ctx = crate::netfilter::PktCtx::new_ipv4(
            crate::netfilter::HookPoint::PostRouting,
            iface_in,
            &egress.name,
            &mut owned,
        )
        .with_net_ns(net_ns_id)
        .with_conntrack(ct);
        if crate::netfilter::nf_dispatch(&mut ctx) != crate::netfilter::Verdict::Accept {
            return true;
        }
    }
    if owned.len() < MIN_HDR {
        return false;
    }

    // ── Repair the checksum ──
    //
    // Recomputed over the whole header rather than patched incrementally:
    // the TTL changed above and a POST_ROUTING NAT rewrite may have changed
    // the addresses since, so the incremental update RFC 1624 describes has
    // no valid starting checksum to adjust.
    let hdr_len = (((owned[0] & 0x0F) as usize) * 4).min(owned.len());
    if hdr_len < MIN_HDR {
        return false;
    }
    owned[CHECKSUM_OFF..CHECKSUM_OFF + 2].copy_from_slice(&[0, 0]);
    let cs = ip_checksum(&owned[..hdr_len]);
    owned[CHECKSUM_OFF..CHECKSUM_OFF + 2].copy_from_slice(&cs.to_be_bytes());

    // IPsec: a forwarded packet an outbound policy covers leaves
    // transformed (`xfrm_lookup` on the forward route).
    if crate::xfrm::active()
        && crate::xfrm::output::forward(net_ns_id, &owned) == crate::xfrm::output::Out::Consumed
    {
        return true;
    }

    // ── Emit ──
    // `ip_finish_output2` → `neigh_output`: forwarding runs in the RX path, so
    // an unresolved next hop queues the packet on the neighbour rather than
    // waiting for it; resolution failing drops it.
    let len = ETH_HDR_LEN + owned.len();
    crate::tcp_stack::neigh_output_on(
        net_ns_id,
        &route.iface,
        route.nexthop.0,
        len,
        alloc::boxed::Box::new(move |mac| {
            if let Some(mac) = mac {
                send_ipv4(net_ns_id, &egress, mac, &owned, info, mtu, &rx);
            }
        }),
    );
    true
}

/// `ip_error`: the code of the Destination Unreachable for a packet whose route
/// says `errno`; none for one that is to go without a word.
fn unreachable_code(errno: i32) -> Option<u8> {
    use narf_lib::errno::{EACCES, EHOSTUNREACH, ENETUNREACH};
    /// `ICMP_PKT_FILTERED`.
    const PKT_FILTERED: u8 = 13;
    /// `ICMP_HOST_UNREACH`.
    const HOST_UNREACHABLE: u8 = 1;
    match i64::from(errno) {
        ENETUNREACH => Some(DUR_NET_UNREACHABLE),
        EHOSTUNREACH => Some(HOST_UNREACHABLE),
        EACCES => Some(PKT_FILTERED),
        _ => None,
    }
}

/// True iff an ICMP error may be sent about `packet` (header length `ihl`).
///
/// RFC 1122 §3.2.2 / RFC 1812 §4.3.2.7: an ICMP error MUST NOT be sent in
/// response to another ICMP error, to a fragment other than the first, or to
/// a datagram whose source does not name a single host (unspecified,
/// loopback, limited broadcast, multicast or class E). The first rule stops
/// two routers bouncing errors about errors forever; the second, one error
/// per fragment of a single datagram; the last, an error aimed at an address
/// that is either nobody or everybody. Linux's `__icmp_send` applies the same
/// set.
pub(crate) fn icmp_error_permitted(packet: &[u8], ihl: usize) -> bool {
    let frag = u16::from_be_bytes([packet[FRAG_OFF], packet[FRAG_OFF + 1]]);
    if frag & FRAG_OFF_MASK != 0 {
        return false;
    }
    let src0 = packet[12];
    if src0 == 0 || src0 == 127 || src0 >= 224 {
        return false;
    }
    if packet[9] == IP_PROTO_ICMP && packet.len() > ihl {
        use crate::pkt_icmp_extra::{
            ICMP_PARAMETER_PROBLEM, ICMP_REDIRECT, ICMP_SOURCE_QUENCH, ICMP_TIME_EXCEEDED,
        };
        if matches!(
            packet[ihl],
            ICMP_DEST_UNREACHABLE
                | ICMP_SOURCE_QUENCH
                | ICMP_REDIRECT
                | ICMP_TIME_EXCEEDED
                | ICMP_PARAMETER_PROBLEM
        ) {
            return false;
        }
    }
    true
}

/// Emit one IPv4 packet on `egress`, splitting it into fragments if it
/// exceeds the link MTU.
///
/// Linux ref: `ip_forward_finish` → `ip_output` → `__ip_finish_output` →
/// `ip_fragment()` / `ip_do_fragment()` in net/ipv4/ip_output.c, reached
/// after the FORWARD hook. A packet with DF set never arrives here oversized
/// — `try_forward` has already answered it with Fragmentation Needed.
///
/// Fragments of an already-fragmented packet are handled by the shared
/// fragmenter: the incoming offset is the base each piece's offset is added
/// to, and an incoming More Fragments bit forces MF on every piece. Options
/// without the copied bit are kept only in the first fragment
/// (`ip_options_fragment`). A datagram that was reassembled here
/// ([`Transit::frag_max_size`] not 0) leaves as it came, in fragments
/// ([`crate::ip_output::ip_refragment`]). One that GRO merged is cut by the
/// device or for it (`ip_finish_output_gso`).
fn send_ipv4(
    net_ns_id: u64,
    egress: &iface::NetIfaceSnapshot,
    dst_mac: [u8; 6],
    packet: &[u8],
    info: iface::TxSkbInfo,
    // `ip_skb_dst_mtu`: a forwarded skb has no socket, and `ignore_df` is clear.
    mtu: u32,
    rx: &Transit,
) {
    let frag_max_size = rx.frag_max_size;
    // A packet that leaves whole is written straight into a buffer of the
    // egress queue's zero-copy pool and sent owned; a fragmented one is
    // built in memory.
    if packet.len() <= mtu as usize && frag_max_size == 0 && rx.merged.is_none() {
        let mut probe = [0u8; 58];
        write_eth_header(&mut probe, dst_mac, egress.mac, ETHERTYPE_IPV4);
        let head = packet.len().min(probe.len() - ETH_HDR_LEN);
        probe[ETH_HDR_LEN..ETH_HDR_LEN + head].copy_from_slice(&packet[..head]);
        let mut frame = egress.tx_buf(ETH_HDR_LEN + packet.len(), &probe, info);
        frame[..ETH_HDR_LEN].copy_from_slice(&probe[..ETH_HDR_LEN]);
        frame[ETH_HDR_LEN..].copy_from_slice(packet);
        let _ = frame.xmit(egress, rx.meta(), info);
        return;
    }
    let mut frame = alloc::vec![0u8; ETH_HDR_LEN + packet.len()];
    write_eth_header(&mut frame, dst_mac, egress.mac, ETHERTYPE_IPV4);
    frame[ETH_HDR_LEN..].copy_from_slice(packet);
    let output = |f: &[u8]| egress.xmit_meta_info(f, crate::TxMeta::plain(), info);
    if let Some(merged) = rx.merged {
        let segment = merged.segment_len(&frame, ETH_HDR_LEN, ETHERTYPE_IPV4);
        if segment.is_some_and(|len| len <= mtu as usize) {
            if let Some(meta) = merged.tx(&mut frame, ETH_HDR_LEN, ETHERTYPE_IPV4) {
                let _ = xmit_lower(egress, &frame, meta, info);
                return;
            }
        }
        // `ip_finish_output_gso`: each segment is cut into fragments.
        let cut = merged.cut(&frame, ETH_HDR_LEN, ETHERTYPE_IPV4, &mut |segment| {
            let _ = crate::ip_output::ip_finish_output(
                net_ns_id,
                &segment,
                ETH_HDR_LEN,
                mtu,
                false,
                output,
            );
        });
        if cut.is_some() {
            return;
        }
    }
    let _ = if frag_max_size != 0 {
        crate::ip_output::ip_refragment(net_ns_id, &frame, ETH_HDR_LEN, mtu, frag_max_size, output)
    } else {
        crate::ip_output::ip_finish_output(net_ns_id, &frame, ETH_HDR_LEN, mtu, false, output)
    };
}

/// Send an ICMP error built by `pkt_icmp_extra` back to `dst`.
///
/// The reply is sourced from the interface the route to `dst` picks, which is
/// how the sender learns which hop dropped the packet. ARP resolves the
/// route's NEXT HOP, not `dst` itself — the sender of a forwarded packet is
/// by definition somewhere else, and for an off-link one its own address has
/// no MAC on this segment to find.
///
/// `about` is the flow of the packet that the error quotes, of which the error is
/// then too.
fn send_icmp_error(net_ns_id: u64, dst: Ipv4Addr, about: Option<&CtRef>, icmp_body: Vec<u8>) {
    send_icmp_error_with(net_ns_id, dst, None, about, icmp_body);
}

/// [`send_icmp_error`] with a source address override. Neither waits on
/// ARP (both run in the RX path or the net timer pump): an unresolved next
/// hop queues the error on the neighbour.
///
/// `src` overrides the source address: an error about a datagram that was
/// addressed to this host is sourced from that destination address
/// (`__icmp_send`: `saddr = iph->daddr` when the route is `RTCF_LOCAL`).
///
/// Both send only what [`crate::icmp_limit`] allows.
pub(crate) fn send_icmp_error_nonblocking(
    net_ns_id: u64,
    dst: Ipv4Addr,
    src: Option<[u8; 4]>,
    icmp_body: Vec<u8>,
) {
    send_icmp_error_with(net_ns_id, dst, src, None, icmp_body);
}

fn send_icmp_error_with(
    net_ns_id: u64,
    dst: Ipv4Addr,
    src_override: Option<[u8; 4]>,
    about: Option<&CtRef>,
    icmp_body: Vec<u8>,
) {
    let allowed = icmp_body
        .first_chunk::<2>()
        .is_some_and(|&[kind, code]| crate::icmp_limit::allows(net_ns_id, kind, code, dst.0));
    if !allowed {
        return;
    }
    // `__icmp_send`: the type of service of the packet it is about, with
    // IPTOS_PREC_INTERNETCONTROL.
    let tos = icmp_body.get(9).map_or(0, |tos| (tos & 0x1e) | 0xc0);
    // `icmp_route_lookup`: by both addresses, and with no mark
    // (`fwmark_reflect` is off).
    let sent = route::SocketFlow {
        by: route::RouteBy {
            tos,
            ..Default::default()
        },
        src: src_override.unwrap_or([0; 4]),
        proto: IP_PROTO_ICMP,
        ..Default::default()
    };
    let flow = route::Flow4 {
        packet: icmp_body.get(8..),
        ..route::Flow4::sent(net_ns_id, dst.0, &sent)
    };
    let (egress, nexthop, src, metrics) = match route::route_output(&flow) {
        Ok(r) => match iface::lookup_in(net_ns_id, &r.iface) {
            Some(e) => {
                let src = if r.src.is_unspecified() {
                    e.ipv4
                } else {
                    r.src.0
                };
                (e, r.nexthop, src, r.metrics)
            }
            None => return,
        },
        // A rule wants no packets to the sender.
        Err(Some(_)) => return,
        // No route to the sender either. Fall back to the interface that
        // would carry traffic toward it, treating the destination as on-link.
        Err(None) => match iface::for_dst_in(net_ns_id, dst.0) {
            Some(e) => {
                let src = e.ipv4;
                (e, dst, src, Default::default())
            }
            None => return,
        },
    };
    let src = src_override.unwrap_or(src);
    let ip_total = MIN_HDR + icmp_body.len();
    let mut frame = alloc::vec![0u8; ETH_HDR_LEN + ip_total];
    // The destination MAC is filled in once the next hop resolves.
    write_eth_header(&mut frame, [0u8; 6], egress.mac, ETHERTYPE_IPV4);
    crate::pkt::write_ipv4_header(
        &mut frame[ETH_HDR_LEN..],
        ip_total as u16,
        IP_PROTO_ICMP,
        src,
        dst.0,
    );
    frame[ETH_HDR_LEN + 1] = tos;
    frame[ETH_HDR_LEN + 8] = metrics.ttl(net_ns_id);
    crate::pkt::set_ipv4_checksum(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + MIN_HDR]);
    frame[ETH_HDR_LEN + MIN_HDR..].copy_from_slice(&icmp_body);
    // `icmp_push_reply`: the error passes LOCAL_OUT and POST_ROUTING as one of the
    // flow that it is about (`nf_ct_attach`), so it is translated with that.
    let verdict = crate::tcp_stack::nf_tx_filter_ct_in(
        net_ns_id,
        &egress.name,
        &mut frame[ETH_HDR_LEN..],
        false,
        about.map(CtRef::of_error),
    );
    if verdict != crate::netfilter::Verdict::Accept {
        return;
    }
    let len = frame.len();
    let name = egress.name.clone();
    crate::tcp_stack::neigh_output_on(
        net_ns_id,
        &name,
        nexthop.0,
        len,
        alloc::boxed::Box::new(move |mac| {
            if let Some(mac) = mac {
                frame[..6].copy_from_slice(&mac);
                let _ = egress.xmit(&frame);
            }
        }),
    );
}

// ── ICMP Redirect ───────────────────────────────────────────────────────────

/// ICMP Redirect code 1 — redirect datagrams for the host.
const ICMP_REDIR_HOST: u8 = 1;

/// Linux's `ip_rt_redirect_number`: how many redirects one destination is
/// told before we stop repeating ourselves.
const REDIRECT_MAX: u32 = 9;

/// Roughly Linux's `ip_rt_redirect_silence` — quiet for this long and the
/// count resets, so a host that stops provoking redirects can be told again
/// later.
const REDIRECT_SILENCE_NS: u64 = 20_000_000_000;

/// Per-destination redirect budget. Linux keeps this on the `inet_peer`
/// entry; NARF has no peer table, so a small fixed ring stands in. Overflow
/// evicts the oldest, which at worst costs a host a redirect it would have
/// been sent — never a wrong one.
const REDIRECT_PEERS: usize = 16;

#[derive(Clone, Copy)]
struct RedirectPeer {
    addr: [u8; 4],
    count: u32,
    last_ns: u64,
}

static REDIRECT_LOG: IrqSafeSpinLock<[RedirectPeer; REDIRECT_PEERS]> = IrqSafeSpinLock::new(
    [RedirectPeer {
        addr: [0, 0, 0, 0],
        count: 0,
        last_ns: 0,
    }; REDIRECT_PEERS],
);

/// Test helper: clear the per-sender redirect budget. The budget is a
/// process-global with a 20 s silence window, and `full_reset` never cleared it,
/// so an earlier case that provoked redirects from the same sender left its count
/// at the ceiling — the next test's first redirect was then rate-limited away.
/// Masked on x86_64 (enough wall-clock elapses between cases to clear the
/// window); deterministic on aarch64, whose smaller test set runs a redirect
/// case first, inside the window of whatever ran before it.
#[doc(hidden)]
pub fn __reset_redirect_log_for_test() {
    crate::icmp_limit::__reset_for_test();
    *REDIRECT_LOG.lock() = [RedirectPeer {
        addr: [0, 0, 0, 0],
        count: 0,
        last_ns: 0,
    }; REDIRECT_PEERS];
}

/// Claim a redirect for `dst`, or refuse because it has had enough.
fn redirect_budget(dst: [u8; 4]) -> bool {
    let now = narf_time::monotonic_ns();
    let mut g = REDIRECT_LOG.lock();

    if let Some(p) = g.iter_mut().find(|p| p.addr == dst) {
        if now.saturating_sub(p.last_ns) > REDIRECT_SILENCE_NS {
            p.count = 0;
        }
        if p.count >= REDIRECT_MAX {
            // Linux still stamps the time here, so the silence window is
            // measured from the last provoking packet, not the last redirect.
            p.last_ns = now;
            return false;
        }
        p.count += 1;
        p.last_ns = now;
        return true;
    }

    // Take a free slot, or evict the least recently used one.
    let idx = match g.iter().position(|p| p.addr == [0, 0, 0, 0]) {
        Some(i) => i,
        None => {
            let mut oldest = 0;
            for (i, p) in g.iter().enumerate() {
                if p.last_ns < g[oldest].last_ns {
                    oldest = i;
                }
            }
            oldest
        }
    };
    g[idx] = RedirectPeer {
        addr: dst,
        count: 1,
        last_ns: now,
    };
    true
}

/// True iff `a` and `b` share a subnet configured on `iface`.
///
/// Linux's `inet_addr_onlink(out_dev, saddr, gw)`: find the address whose
/// subnet holds the gateway, then ask whether it also holds the sender. If it
/// does, the sender could have reached the next hop directly and this hop is
/// a detour worth reporting.
fn same_link(iface: &str, a: [u8; 4], b: [u8; 4]) -> bool {
    let a_raw = u32::from_be_bytes(a);
    let b_raw = u32::from_be_bytes(b);
    ifaddr::iface_addrs(iface).iter().any(|ia| {
        let mask = ifaddr::prefix_to_mask(ia.prefix_len);
        let net = ia.addr.to_u32() & mask;
        (a_raw & mask) == net && (b_raw & mask) == net
    })
}

/// Tell `src` that `nexthop` is the better first hop for `dst`.
///
/// Linux ref: `ip_rt_send_redirect()` (net/ipv4/route.c), reached from
/// `ip_forward()` when `__mkroute_input` flagged IPSKB_DOREDIRECT.
///
/// The conditions there are: the packet leaves by the interface it arrived
/// on, `send_redirects` allows it, and the sender is on the same link as the
/// next hop. NARF does not model `conf.<dev>.shared_media`, which in Linux
/// defaults to 1 and short-circuits that last test, so NARF sends strictly
/// fewer redirects than a stock Linux would — never a redirect Linux would
/// not have sent.
fn maybe_send_redirect(
    net_ns_id: u64,
    iface_in: &str,
    egress: &iface::NetIfaceSnapshot,
    src: Ipv4Addr,
    nexthop: Ipv4Addr,
    about: Option<&CtRef>,
    packet: &[u8],
) {
    if egress.name != iface_in {
        return;
    }
    if !sysctl::device_send_redirects(&egress.name) {
        return;
    }
    if !same_link(&egress.name, src.0, nexthop.0) {
        return;
    }
    if about.is_some_and(|ct| crate::netfilter::nat::may_translate(net_ns_id, ct)) {
        return;
    }
    if !redirect_budget(src.0) {
        return;
    }
    send_icmp_error(
        net_ns_id,
        src,
        about,
        build_redirect(ICMP_REDIR_HOST, nexthop.0, packet),
    );
}

// ── IPv6 forwarding (#2034) ─────────────────────────────────────────
//
// Linux `ip6_forward` (net/ipv6/ip6_output.c) checks hop limit
// first (`icmpv6_send(..., ICMPV6_TIME_EXCEED,
// ICMPV6_EXC_HOPLIMIT, ...)`), then the egress MTU
// (`ICMPV6_PKT_TOOBIG` with the next-hop MTU — IPv6 routers never
// fragment), and only then decrements the hop limit and transmits.
// The decision below is pure and fixture-tested; `try_forward6`
// is the route/egress half that consumes it: route lookup picks
// the egress interface (and therefore the MTU Packet Too Big
// reports), the error arms originate through
// `ipv6_stack::send_icmp6_error_in`, and the Forward arm emits
// the packet with its hop limit decremented.

/// What `ip6_forward` would do with one transit packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Ip6ForwardDecision {
    /// Not forwardable at all: malformed header, multicast or
    /// unspecified source/destination, or forwarding disabled.
    /// Silent drop, as Linux drops what `ip6_route_input` never
    /// hands to the forward path.
    Drop,
    /// Hop limit exhausted in transit: ICMPv6 Time Exceeded,
    /// code 0 (hop limit exceeded), to the source.
    TimeExceeded,
    /// Packet exceeds the egress MTU: ICMPv6 Packet Too Big
    /// carrying the next-hop MTU. IPv6 routers do not fragment.
    PacketTooBig(u32),
    /// Forward with this decremented hop limit.
    Forward { hop_limit: u8 },
}

/// The `ip6_forward` decision for `packet` (IPv6 header onward, no
/// Ethernet header) leaving by a link of `egress_mtu` bytes.
/// `forwarding` is the ingress interface's forwarding setting
/// (`net.ipv6.conf.<dev>.forwarding`); when it is off the packet
/// is dropped silently, exactly as a non-forwarding host behaves.
pub fn ip6_forward_decision(
    forwarding: bool,
    packet: &[u8],
    egress_mtu: u32,
) -> Ip6ForwardDecision {
    const HDR: usize = 40;
    if !forwarding || packet.len() < HDR || packet[0] >> 4 != 6 {
        return Ip6ForwardDecision::Drop;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if HDR + payload_len > packet.len() {
        return Ip6ForwardDecision::Drop;
    }
    let src = &packet[8..24];
    let dst = &packet[24..40];
    // A multicast or unspecified source names nobody to answer, and
    // multicast destinations are never unicast-forwarded.
    if src[0] == 0xff || src.iter().all(|&b| b == 0) || dst[0] == 0xff {
        return Ip6ForwardDecision::Drop;
    }
    // Hop limit first, as in Linux: a packet that has run out of
    // hops is reported even if it also exceeds the egress MTU.
    let hop_limit = packet[7];
    if hop_limit <= 1 {
        return Ip6ForwardDecision::TimeExceeded;
    }
    if (HDR + payload_len) as u32 > egress_mtu {
        return Ip6ForwardDecision::PacketTooBig(egress_mtu);
    }
    Ip6ForwardDecision::Forward {
        hop_limit: hop_limit - 1,
    }
}

/// Transit packets emitted on an egress interface (#2034).
pub static IP6_FORWARDED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Packet Too Big errors originated at the egress-MTU check.
pub static IP6_PACKET_TOO_BIG_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Time Exceeded (hop limit) errors originated in transit.
pub static IP6_TIME_EXCEEDED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Forwardable packets whose next hop was not resolved yet: they wait on the
/// neighbour's queue while it is asked for.
pub static IP6_FORWARD_NEIGH_MISS_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Build the egress Ethernet frame for a forwarded IPv6 packet:
/// next-hop MAC, egress MAC, ethertype IPv6, the packet trimmed to
/// its payload length (link padding never crosses a router, as in
/// the v4 path) with the hop limit replaced. Pure; `None` on a
/// malformed packet.
pub fn ip6_forward_frame(
    packet: &[u8],
    hop_limit: u8,
    next_hop_mac: [u8; 6],
    egress_mac: [u8; 6],
) -> Option<Vec<u8>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let total = 40usize.checked_add(payload_len)?;
    if total > packet.len() {
        return None;
    }
    let mut frame = alloc::vec![0u8; ETH_HDR_LEN + total];
    write_eth_header(
        &mut frame,
        next_hop_mac,
        egress_mac,
        crate::pkt::ETHERTYPE_IPV6,
    )?;
    frame[ETH_HDR_LEN..].copy_from_slice(&packet[..total]);
    frame[ETH_HDR_LEN + 7] = hop_limit;
    Some(frame)
}

/// Originate an ICMPv6 error about a transit packet from a source
/// address on the ingress interface (Linux reports from the
/// ingress side for hop-limit, and the same source selection
/// serves Packet Too Big here). No source address: silent, as
/// Linux drops when it cannot pick one.
fn ip6_forward_error(
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    kind: crate::ipv6_stack::Icmp6ErrorKind,
) {
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);
    let Some(src) = crate::ipv6::addrs::pick_source_in(net_ns_id, iface_in, &dst) else {
        return;
    };
    let _ = crate::ipv6_stack::send_icmp6_error_in(net_ns_id, iface_in, src, kind, packet);
}

/// `icmpv6_send` for a packet that has no route: the code for `why`, or `None`
/// where the sender is told nothing (`ip6_rt_init_dst_reject`).
fn unreachable_code6(why: crate::route::NoRoute) -> Option<u8> {
    use narf_lib::errno::{EACCES, EINVAL};
    match why {
        // `ip6_pkt_prohibit`: ICMPV6_ADM_PROHIBITED.
        Some(errno) if errno == EACCES as i32 => Some(1),
        // `dst_discard`.
        Some(errno) if errno == EINVAL as i32 => None,
        // `ip6_pkt_discard`: ICMPV6_NOROUTE.
        _ => Some(0),
    }
}

/// Try to forward `packet` (an IPv6 packet, no Ethernet header)
/// that arrived on `iface_in` and is not addressed to us — the
/// `ip6_forward` path (#2034).
///
/// Returns `true` if the packet was handled: forwarded, answered
/// with an ICMPv6 error, or queued until its neighbour is
/// resolved. `false` means the caller drops it silently, which
/// is also what happens whenever forwarding is disabled on the
/// ingress interface (`net.ipv6.conf.<dev>.forwarding`, default
/// off as in Linux).
///
/// Order, as in Linux: forwarding gate, route lookup (no route is
/// Destination Unreachable / no route, code 0 — the sender learns
/// immediately rather than timing out; one that a rule refuses is
/// answered as [`unreachable_code6`] says), then the pure decision
/// against the egress MTU: hop limit before MTU, Packet Too Big
/// carrying the egress MTU, never fragment. A link-local
/// destination is never forwarded past its link (RFC 4291
/// §2.5.6): the route table resolves it Direct on the ingress
/// scope, and forwarding it back out would loop it.
pub fn try_forward6(net_ns_id: u64, iface_in: &str, packet: &[u8]) -> bool {
    try_forward6_from(net_ns_id, iface_in, packet, Transit::default())
}

/// [`try_forward6`] for a packet of which the receive path knows `rx`.
pub(crate) fn try_forward6_from(
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    rx: Transit,
) -> bool {
    use core::sync::atomic::Ordering;

    use crate::ipv6::mib::{self, Ip6};
    use crate::ipv6::route::NextHop;
    use crate::ipv6_stack::Icmp6ErrorKind;

    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return false;
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);
    // `ip6_rcv_core` drops these ahead of the routing decision.
    let counters = mib::of(net_ns_id, iface_in);
    counters.received(packet);
    if crate::ipv6::conf::is_disabled(net_ns_id, iface_in) {
        counters.ip(Ip6::InDiscards, 1);
        return false;
    }
    if crate::ip_local::is_martian6(iface_in, &src, &dst) {
        counters.ip(Ip6::InHdrErrors, 1);
        return false;
    }
    // `ipv6_rcv`: the first hook comes before the routing decision.
    let first = [crate::netfilter::HookPoint::PreRouting];
    let Some(crate::netfilter::Passed6 { ct, .. }) =
        crate::netfilter::ipv6_hooks(net_ns_id, &first, iface_in, "", packet, rx.csum_valid, None)
    else {
        return false;
    };
    if !narf_lib::sysctl::ipv6::forwards(net_ns_id, iface_in) {
        counters.ip(Ip6::InAddrErrors, 1);
        return false;
    }
    // Multicast destinations are never unicast-forwarded and a
    // link-local destination belongs to the ingress link alone;
    // the decision drops the former, this guard the latter.
    if dst[0] == 0xff
        || crate::ipv6::addrs::scope_of(&dst) == crate::ipv6::addrs::AddrScope::LinkLocal
    {
        return false;
    }
    let flow = crate::ipv6::route::Flow6::received(iface_in, packet);
    let found = match crate::ipv6::route::find_in(net_ns_id, &dst, None, &flow) {
        Ok(NextHop::Direct(iface)) => Ok((iface, dst)),
        Ok(NextHop::Gateway { iface, gateway }) => Ok((iface, gateway)),
        Ok(NextHop::Unreachable) => Err(None),
        Err(why) => Err(why),
    };
    let (egress_name, next_hop) = match found {
        Ok(found) => found,
        Err(why) => {
            counters.ip(Ip6::InNoRoutes, 1);
            let Some(code) = unreachable_code6(why) else {
                return true;
            };
            // Hop limit still wins over no-route reporting only
            // when the packet is otherwise reportable; the pure
            // decision with an unbounded MTU isolates that arm.
            let kind = match ip6_forward_decision(true, packet, u32::MAX) {
                Ip6ForwardDecision::Drop => return true,
                Ip6ForwardDecision::TimeExceeded => {
                    IP6_TIME_EXCEEDED_COUNT.fetch_add(1, Ordering::Relaxed);
                    Icmp6ErrorKind::TimeExceeded(0)
                }
                _ => Icmp6ErrorKind::DestinationUnreachable(code),
            };
            ip6_forward_error(net_ns_id, iface_in, packet, kind);
            return true;
        }
    };
    let Some(egress) = iface::lookup_in(net_ns_id, &egress_name) else {
        return false;
    };
    if !egress.link_up {
        return false;
    }
    // `ip6_dst_mtu_maybe_forward`: only the MTU that a route locks counts here.
    let mtu = crate::ipv6::route::packet_metrics_in(net_ns_id, &dst, &egress_name, &flow);
    let mtu = mtu.mtu().filter(|_| mtu.mtu_locked);
    let mtu = mtu.unwrap_or_else(|| crate::ipv6::conf::mtu(&egress));
    // `ip6_pkt_too_big`: of a packet that GRO merged, each segment has to fit.
    let segment = rx
        .merged
        .and_then(|merged| merged.segment_len(packet, 0, ETHERTYPE_IPV6));
    let fits = segment.is_some_and(|len| len <= mtu as usize);
    match ip6_forward_decision(true, packet, if fits { u32::MAX } else { mtu }) {
        Ip6ForwardDecision::Drop => false,
        Ip6ForwardDecision::TimeExceeded => {
            counters.ip(Ip6::InHdrErrors, 1);
            IP6_TIME_EXCEEDED_COUNT.fetch_add(1, Ordering::Relaxed);
            ip6_forward_error(net_ns_id, iface_in, packet, Icmp6ErrorKind::TimeExceeded(0));
            true
        }
        Ip6ForwardDecision::PacketTooBig(mtu) => {
            counters.ip(Ip6::InTooBigErrors, 1);
            counters.ip(Ip6::FragFails, 1);
            IP6_PACKET_TOO_BIG_COUNT.fetch_add(1, Ordering::Relaxed);
            ip6_forward_error(
                net_ns_id,
                iface_in,
                packet,
                Icmp6ErrorKind::PacketTooBig(mtu),
            );
            true
        }
        Ip6ForwardDecision::Forward { hop_limit } => {
            // `ip6_forward` and `ip6_output` show the hooks the packet as it
            // leaves.
            if crate::netfilter::filter::meets_ipv6(net_ns_id) {
                let mut leaving = packet.to_vec();
                leaving[7] = hop_limit;
                let points = [
                    crate::netfilter::HookPoint::Forward,
                    crate::netfilter::HookPoint::PostRouting,
                ];
                let passed = crate::netfilter::ipv6_hooks(
                    net_ns_id,
                    &points,
                    iface_in,
                    &egress_name,
                    &leaving,
                    true,
                    ct,
                );
                if passed.is_none() {
                    return true;
                }
            }
            let outgoing = mib::of(net_ns_id, &egress_name);
            outgoing.ip(Ip6::OutForwDatagrams, 1);
            if crate::ipv6_stack::is_discarded(&egress) {
                return true;
            }
            outgoing.sent(packet.len(), false, false);
            let mac = crate::ipv6::ndp::neigh_lookup_in(net_ns_id, &egress_name, &next_hop);
            let Some(mut frame) =
                ip6_forward_frame(packet, hop_limit, mac.unwrap_or([0; 6]), egress.mac)
            else {
                return false;
            };
            let meta = rx
                .merged
                .and_then(|merged| merged.tx(&mut frame, ETH_HDR_LEN, ETHERTYPE_IPV6))
                .unwrap_or_else(|| rx.meta());
            if mac.is_none() {
                IP6_FORWARD_NEIGH_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
                ip6_forward_queue(net_ns_id, iface_in, egress_name, next_hop, frame, meta);
                return true;
            }
            if xmit_lower(&egress, &frame, meta, iface::TxSkbInfo::default()).is_ok() {
                IP6_FORWARDED_COUNT.fetch_add(1, Ordering::Relaxed);
            }
            true
        }
    }
}

/// `ip6_finish_output2` for a transit packet whose next hop is not known:
/// `frame`, which lacks only the destination MAC, waits for the neighbour. If
/// that does not answer, the sender is told (`ndisc_error_report`).
#[inline(never)]
fn ip6_forward_queue(
    net_ns_id: u64,
    iface_in: &str,
    egress: alloc::string::String,
    next_hop: [u8; 16],
    mut frame: Vec<u8>,
    meta: crate::TxMeta,
) {
    let Some(src) = crate::ipv6::addrs::pick_source_in(net_ns_id, &egress, &next_hop) else {
        return;
    };
    let (iface_in, out) = (alloc::string::String::from(iface_in), egress.clone());
    let len = frame.len();
    let cont: crate::arp_cache::NeighCont = alloc::boxed::Box::new(move |mac| {
        let Some(mac) = mac else {
            ip6_forward_error(
                net_ns_id,
                &iface_in,
                &frame[ETH_HDR_LEN..],
                crate::ipv6_stack::Icmp6ErrorKind::DestinationUnreachable(3),
            );
            return;
        };
        frame[..6].copy_from_slice(&mac);
        let Some(egress) = iface::lookup_in(net_ns_id, &out) else {
            return;
        };
        if xmit_lower(&egress, &frame, meta, iface::TxSkbInfo::default()).is_ok() {
            IP6_FORWARDED_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    });
    crate::ipv6_stack::neigh_output6(net_ns_id, &egress, src, next_hop, len, cont);
}

#[cfg(any(test, feature = "kernel-test"))]
mod ip6_forward_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn packet(hop_limit: u8, payload_len: u16) -> Vec<u8> {
        let mut p = alloc::vec![0u8; 40 + payload_len as usize];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&payload_len.to_be_bytes());
        p[7] = hop_limit;
        p[8] = 0x20; // src 2001:...
        p[24] = 0x20; // dst 2001:...
        p
    }

    fn smoke_ip6_forward_decision() -> TestResult {
        let ok = packet(64, 100);
        if ip6_forward_decision(true, &ok, 1500) != (Ip6ForwardDecision::Forward { hop_limit: 63 })
        {
            return TestResult::Fail("ordinary transit packet must forward, hop limit -1");
        }
        if ip6_forward_decision(false, &ok, 1500) != Ip6ForwardDecision::Drop {
            return TestResult::Fail("forwarding off must drop silently");
        }
        // Hop limit beats MTU, as in ip6_forward.
        if ip6_forward_decision(true, &packet(1, 2000), 1500) != Ip6ForwardDecision::TimeExceeded {
            return TestResult::Fail("hop limit 1 must yield Time Exceeded code 0");
        }
        if ip6_forward_decision(true, &packet(64, 2000), 1500)
            != Ip6ForwardDecision::PacketTooBig(1500)
        {
            return TestResult::Fail("oversize transit packet must yield Packet Too Big + MTU");
        }
        // Malformed / multicast / unspecified never generate errors.
        let mut mcast_dst = packet(64, 0);
        mcast_dst[24] = 0xff;
        let mut unspec_src = packet(64, 0);
        unspec_src[8] = 0;
        if ip6_forward_decision(true, &mcast_dst, 1500) != Ip6ForwardDecision::Drop
            || ip6_forward_decision(true, &unspec_src, 1500) != Ip6ForwardDecision::Drop
            || ip6_forward_decision(true, &ok[..20], 1500) != Ip6ForwardDecision::Drop
        {
            return TestResult::Fail("multicast/unspecified/malformed must drop");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ip-forward", smoke_ip6_forward_decision);

    fn smoke_ip6_forward_frame() -> TestResult {
        // Packet with link padding past its payload length: the
        // egress frame carries exactly header + payload, the
        // decremented hop limit, and the next hop's MAC.
        let mut p = packet(64, 4);
        p.extend_from_slice(&[0xee; 18]);
        let Some(frame) = ip6_forward_frame(&p, 63, [2; 6], [3; 6]) else {
            return TestResult::Fail("forward frame must build");
        };
        if frame.len() != ETH_HDR_LEN + 44
            || frame[..6] != [2; 6]
            || frame[6..12] != [3; 6]
            || frame[12..14] != crate::pkt::ETHERTYPE_IPV6.to_be_bytes()
            || frame[ETH_HDR_LEN + 7] != 63
            || frame[ETH_HDR_LEN..ETH_HDR_LEN + 7] != p[..7]
            || frame[ETH_HDR_LEN + 8..] != p[8..44]
        {
            return TestResult::Fail("forward frame shape drift");
        }
        // Malformed packets build nothing.
        if ip6_forward_frame(&p[..20], 63, [2; 6], [3; 6]).is_some()
            || ip6_forward_frame(&packet(64, 2000)[..100], 63, [2; 6], [3; 6]).is_some()
        {
            return TestResult::Fail("malformed packet must not build a frame");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ip-forward", smoke_ip6_forward_frame);
}
