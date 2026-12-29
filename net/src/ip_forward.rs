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
use narf_lib::sysctl::{ipv4 as sysctl, ipv4_conf};
use narf_scheduler::narf_time;

use crate::gso::Merged;
use crate::iface;
use crate::ifaddr;
use crate::ip_mib::{self, Ip};
use crate::ip_options::Compiled;
use crate::ip_srr::SourceRoute;
use crate::ipv4::Ipv4Addr;
use crate::macvlan::port::xmit_lower;
use crate::netfilter::conntrack::CtRef;
use crate::pkt::{ip_checksum, write_eth_header, ETHERTYPE_IPV4, ETH_HDR_LEN, IP_PROTO_ICMP};
use crate::pkt_icmp_extra::{
    build_error, build_fragmentation_needed, build_redirect, build_time_exceeded,
    DUR_NET_UNREACHABLE, ICMP_DEST_UNREACHABLE, TE_TTL_EXCEEDED_IN_TRANSIT,
};
use crate::route;

/// `ICMP_SR_FAILED`.
const DUR_SOURCE_ROUTE_FAILED: u8 = 5;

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
    try_forward_from(net_ns_id, iface_in, packet, Passing::default())
}

/// What the receive path found of a packet that goes on, and tells the device that it
/// leaves by.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Received {
    /// `CHECKSUM_UNNECESSARY`: the transport checksum was found right.
    pub(crate) csum_valid: bool,
    /// What GRO made the packet of.
    pub(crate) merged: Option<Merged>,
}

impl Received {
    /// For a packet that leaves as it came.
    pub(crate) fn meta(&self) -> crate::TxMeta {
        crate::TxMeta {
            csum_valid: self.csum_valid,
            ..crate::TxMeta::plain()
        }
    }
}

/// What is known of a packet that is to be passed on.
#[derive(Debug, Default)]
pub(crate) struct Passing {
    /// `skb->mark`, which the rules may ask for.
    pub(crate) mark: u32,
    pub(crate) rx_queue: Option<u16>,
    /// The length of the largest fragment of a datagram that was reassembled here, for any
    /// other 0.
    pub(crate) frag_max_size: usize,
    pub(crate) rx: Received,
    /// The flow that PRE_ROUTING found the packet to be of.
    pub(crate) ct: Option<CtRef>,
    pub(crate) source_route: SourceRoute,
    /// What the options of the packet ask of a router.
    pub(crate) options: Compiled,
    /// For all hosts of a subnet of this host (`bc_forwarding`).
    pub(crate) to_all: bool,
}

/// [`try_forward`] for a packet whose RX queue the driver recorded
/// (`skb_record_rx_queue`): the forwarded frame keeps it, and the egress
/// queue follows it (`netdev_pick_tx` → `skb_tx_hash` →
/// `skb_get_rx_queue`). Its `skb->priority` is the TOS's
/// (`ip_forward`: `skb->priority = rt_tos2priority(iph->tos)`, the
/// `ip_forward_update_priority` default).
pub(crate) fn try_forward_from(
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    passing: Passing,
) -> bool {
    let Passing {
        mark,
        rx_queue,
        frag_max_size,
        rx,
        ct,
        source_route,
        options,
        to_all,
    } = passing;
    // `IN_DEV_FORWARD(in_dev)` — the INGRESS interface's own setting, not
    // the global knob. `net.ipv4.ip_forward` reaches this only by having
    // been propagated into every interface when it was written.
    // A broadcast has asked `bc_forwarding` instead.
    if !to_all && !sysctl::device_forwarding(iface_in) {
        // `ip_error`: `EHOSTUNREACH`.
        ip_mib::count(net_ns_id, Ip::InAddrErrors);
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
    let tell = Tell {
        net_ns_id,
        to: src,
        from: None,
        iif: Some(iface_in),
        mark,
        about: ct.as_ref(),
        known: crate::ip_srr::ALL,
    };

    // `ip_call_ra_chain`: a packet with a Router Alert goes to the programs that ask for it.
    if options.router_alert && crate::icmp_sock::raw::on_alert(net_ns_id, iface_in, packet) {
        return true;
    }

    // ── TTL ──
    //
    // Linux tests `ip_hdr(skb)->ttl <= 1` before the route lookup, so a
    // packet that has run out of hops is reported even when it was going
    // nowhere reachable. The ICMP reply carries the original header plus 8
    // bytes, which is what identifies the probe to traceroute.
    if packet[TTL_OFF] <= 1 {
        ip_mib::count(net_ns_id, Ip::InHdrErrors);
        if icmp_ok {
            let error = build_time_exceeded(TE_TTL_EXCEEDED_IN_TRANSIT, packet);
            send_icmp_error(&tell, error);
        }
        return true;
    }

    // ── Route ──
    let mut flow = route::Flow4::received(net_ns_id, iface_in, packet, mark);
    if let SourceRoute::Onward { to, .. } = source_route {
        flow.dst = Ipv4Addr(to);
    }
    let route = match route::route_output(&flow) {
        Ok(route) => route,
        Err(why) => {
            let errno = route::no_route_errno(why);
            if i64::from(errno) == narf_lib::errno::ENETUNREACH {
                ip_mib::count(net_ns_id, Ip::InNoRoutes);
            }
            let code = unreachable_code(errno)
                .filter(|_| crate::icmp_limit::may_hear_of_no_route(net_ns_id, src.0))
                .filter(|_| icmp_ok);
            if let Some(code) = code {
                let error = build_error(ICMP_DEST_UNREACHABLE, code, 0, packet);
                send_icmp_error(&tell, error);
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

    // Strict routing permits no gateway.
    if matches!(source_route, SourceRoute::Onward { strict: true, .. }) && route.gateway.is_some() {
        if icmp_ok {
            let error = build_error(ICMP_DEST_UNREACHABLE, DUR_SOURCE_ROUTE_FAILED, 0, packet);
            send_icmp_error(&tell, error);
        }
        return true;
    }

    ip_mib::count(net_ns_id, Ip::ForwDatagrams);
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
    let largest = match (segment, frag_max_size) {
        (Some(segment), _) => segment,
        (None, 0) => packet.len(),
        (None, largest) => largest,
    };
    // `ip_forward`: that of the route counts before that of its device.
    let destination = [packet[16], packet[17], packet[18], packet[19]];
    let mtu = crate::ip_pmtu::forward_mtu(net_ns_id, destination, egress.mtu, &route.metrics);
    if largest > mtu as usize && df {
        crate::ip_output::count_frag_failure(net_ns_id);
        if icmp_ok {
            let error = build_fragmentation_needed(mtu as u16, packet);
            send_icmp_error(&tell, error);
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
        rx_queue,
        edt_ns: 0,
        ..Default::default()
    };

    // A packet leaving by the interface it arrived on means the sender chose
    // the wrong first hop. Tell it — after the decrement and before the
    // FORWARD hook, where `ip_forward()` does it — and forward the packet
    // anyway, as Linux does.
    // Not to a sender that has chosen the way itself.
    if icmp_ok && source_route == SourceRoute::Nothing && !to_all {
        maybe_send_redirect(&tell, &egress, route.nexthop, &owned);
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
    if owned.len() >= ihl {
        crate::ip_srr::go_on(&mut owned, source_route, route.src.0);
        let routed = matches!(source_route, SourceRoute::Onward { .. });
        crate::ip_options::go_on(&mut owned, options, routed, route.src.0);
    }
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
        && crate::xfrm::output::forward4(net_ns_id, &egress.name, &owned)
            == crate::xfrm::output::Out::Consumed
    {
        return true;
    }
    ip_mib::sent(net_ns_id, &owned);
    if to_all {
        // `arp_constructor`: RTN_BROADCAST.
        let sizes = (mtu, frag_max_size);
        send_ipv4(net_ns_id, &egress, [0xff; 6], &owned, info, sizes, rx);
        return true;
    }

    // ── Emit ──
    // `ip_finish_output2` → `neigh_output`: forwarding runs in the RX path, so
    // an unresolved next hop queues the packet on the neighbour rather than
    // waiting for it; resolution failing drops it.
    let len = ETH_HDR_LEN + owned.len();
    let source = [owned[12], owned[13], owned[14], owned[15]];
    let send: crate::arp_cache::NeighCont = alloc::boxed::Box::new(move |mac| {
        if let Some(mac) = mac {
            let sizes = (mtu, frag_max_size);
            send_ipv4(net_ns_id, &egress, mac, &owned, info, sizes, rx);
        }
    });
    crate::tcp_stack::neigh_output_for(net_ns_id, &route.iface, route.nexthop, source, (len, send));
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
/// ([`Passing::frag_max_size`] not 0) leaves as it came, in fragments
/// ([`crate::ip_output::ip_refragment`]). One that GRO merged is cut by the
/// device or for it (`ip_finish_output_gso`).
fn send_ipv4(
    net_ns_id: u64,
    egress: &iface::NetIfaceSnapshot,
    dst_mac: [u8; 6],
    packet: &[u8],
    info: iface::TxSkbInfo,
    // `ip_skb_dst_mtu`: a forwarded skb has no socket, and `ignore_df` is clear.
    (mtu, frag_max_size): (u32, usize),
    rx: Received,
) {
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

/// An ICMP message about a packet, which its sender `to` is to get.
#[derive(Debug)]
pub(crate) struct Tell<'a> {
    pub(crate) net_ns_id: u64,
    pub(crate) to: Ipv4Addr,
    /// The address that it comes from instead of the one that the route picks: that which a
    /// packet for this host was sent to (`__icmp_send`: `saddr = iph->daddr` when the route
    /// is `RTCF_LOCAL`).
    pub(crate) from: Option<[u8; 4]>,
    /// The device that the packet came in on (`IPCB(skb)->iif`).
    pub(crate) iif: Option<&'a str>,
    /// The mark of the packet, which the message has too with `net.ipv4.fwmark_reflect`.
    pub(crate) mark: u32,
    /// The flow of the packet, of which the message is then too.
    pub(crate) about: Option<&'a CtRef>,
    /// Up to where in the header the options of the packet are right. The message has those
    /// that an answer has to them ([`crate::ip_options::echo`]).
    pub(crate) known: usize,
}

impl Tell<'_> {
    /// About a packet from `src` that came in on no device, or it is not known on which.
    pub(crate) fn to_sender(net_ns_id: u64, src: [u8; 4]) -> Self {
        Self {
            net_ns_id,
            to: Ipv4Addr(src),
            from: None,
            iif: None,
            mark: 0,
            about: None,
            known: crate::ip_srr::ALL,
        }
    }
}

/// `__icmp_send`: send an ICMP error built by `pkt_icmp_extra`, if the limits allow it
/// ([`crate::icmp_limit`]).
///
/// The reply is sourced from the interface the route to the sender picks, which is
/// how the sender learns which hop dropped the packet, or with
/// `icmp_errors_use_inbound_ifaddr` from the one that the packet came in on. ARP resolves the
/// route's NEXT HOP, not the sender itself — the sender of a forwarded packet is
/// by definition somewhere else, and for an off-link one its own address has
/// no MAC on this segment to find.
///
/// It doesn't wait for ARP (it runs in the RX path or the net timer pump): an unresolved
/// next hop queues the error on the neighbour.
pub(crate) fn send_icmp_error(tell: &Tell<'_>, icmp_body: Vec<u8>) {
    use narf_lib::sysctl::ipv4_net::{is_on, NetKey};
    let (net_ns_id, asker) = (tell.net_ns_id, tell.to);
    let Some(&[kind, code]) = icmp_body.first_chunk::<2>() else {
        return;
    };
    // `ip_options_echo`: the packet that it is about is behind the header.
    let quoted = icmp_body.get(8..).unwrap_or_default();
    let header = crate::ip_options::header_len(quoted).min(tell.known);
    let options = quoted.get(MIN_HDR..header).unwrap_or_default();
    let Some(options) = crate::ip_options::echo(net_ns_id, asker.0, options) else {
        return;
    };
    // The first hop of a source route takes it.
    let dst = options.first_hop().map_or(asker, Ipv4Addr);
    let of_lo = tell.iif == Some("lo");
    let Some(limited) = crate::icmp_limit::allows(net_ns_id, kind, code, of_lo) else {
        return;
    };
    let inbound = || {
        let iif = tell.iif?;
        is_on(net_ns_id, NetKey::IcmpErrorsUseInboundIfaddr)
            .then(|| crate::icmp_ext4::address_for(iif, asker))
            .flatten()
    };
    let src_override = tell.from.or_else(inbound);
    // `__icmp_send`: the type of service of the packet it is about, with
    // IPTOS_PREC_INTERNETCONTROL.
    let tos = icmp_body.get(9).map_or(0, |tos| (tos & 0x1e) | 0xc0);
    // `IP4_REPLY_MARK`.
    let mark = if tell.mark != 0 && is_on(net_ns_id, NetKey::FwmarkReflect) {
        tell.mark
    } else {
        0
    };
    // `icmp_route_lookup`: by both addresses.
    let sent = route::SocketFlow {
        by: route::RouteBy {
            tos,
            mark,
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
                (e, route::Gateway::V4(dst), src, Default::default())
            }
            None => return,
        },
    };
    if !limited.allows(net_ns_id, dst.0, &egress.name) {
        return;
    }
    let src = src_override.unwrap_or(src);
    let (mtu, _) = crate::ip_pmtu::dst_mtu(net_ns_id, dst.0, egress.mtu, &metrics);
    let Some(icmp_body) = crate::icmp_ext4::fit(net_ns_id, tell.iif, icmp_body, mtu, options.len())
    else {
        return;
    };
    let header = MIN_HDR + options.len();
    let ip_total = header + icmp_body.len();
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
    options.write(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + header], src, asker.0);
    frame[ETH_HDR_LEN + header..].copy_from_slice(&icmp_body);
    crate::icmp_mib::sent(net_ns_id, kind);
    // `icmp_push_reply`: the error passes LOCAL_OUT and POST_ROUTING as one of the
    // flow that it is about (`nf_ct_attach`), so it is translated with that.
    let verdict = crate::tcp_stack::nf_tx_filter_ct_in(
        net_ns_id,
        &egress.name,
        &mut frame[ETH_HDR_LEN..],
        false,
        tell.about.map(CtRef::of_error),
    );
    if verdict != crate::netfilter::Verdict::Accept {
        if verdict == crate::netfilter::Verdict::Drop {
            ip_mib::count(net_ns_id, Ip::OutDiscards);
        }
        return;
    }
    let len = frame.len();
    let name = egress.name.clone();
    let source = crate::pkt::source_of(&frame);
    // Whether one that waits for its neighbour leaves in the end is not told.
    let at_once = crate::arp_cache::lookup(&name, nexthop).is_some();
    let send: crate::arp_cache::NeighCont = alloc::boxed::Box::new(move |mac| {
        if let Some(mac) = mac {
            frame[..6].copy_from_slice(&mac);
            if egress.xmit(&frame).is_err() && at_once {
                ip_mib::count(net_ns_id, Ip::OutDiscards);
            }
        }
    });
    crate::tcp_stack::neigh_output_for(net_ns_id, &name, nexthop, source, (len, send));
}

// ── ICMP Redirect ───────────────────────────────────────────────────────────

/// ICMP Redirect code 1 — redirect datagrams for the host.
const ICMP_REDIR_HOST: u8 = 1;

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

/// Claim a redirect for `dst`, or refuse because it has had enough: one gets
/// `redirect_number` of them, `redirect_load` apart and with each one twice as far, and
/// again after `redirect_silence` without a cause (`net.ipv4.route`).
fn redirect_budget(dst: [u8; 4]) -> bool {
    use narf_lib::sysctl::route4::{get, Key};
    let value = |key| u64::try_from(get(key)).unwrap_or(0);
    let (load_ns, silence_ns) = (
        value(Key::RedirectLoad) * 1_000_000,
        value(Key::RedirectSilence) * 1_000_000,
    );
    let most = value(Key::RedirectNumber);
    if most == 0 {
        return false;
    }
    let now = narf_time::monotonic_ns();
    let mut g = REDIRECT_LOG.lock();

    if let Some(p) = g.iter_mut().find(|p| p.addr == dst) {
        if now.saturating_sub(p.last_ns) > silence_ns {
            p.count = 0;
        }
        if u64::from(p.count) >= most {
            // Linux still stamps the time here, so the silence window is
            // measured from the last provoking packet, not the last redirect.
            p.last_ns = now;
            return false;
        }
        let apart_ns = load_ns.saturating_mul(1u64.checked_shl(p.count).unwrap_or(u64::MAX));
        if p.count != 0 && now.saturating_sub(p.last_ns) <= apart_ns {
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
/// on, `send_redirects` allows it, and no gateway leads to the sender
/// (`fib_validate_source`). Without `shared_media` the sender also has to be
/// in a subnet of the device with the next hop.
fn maybe_send_redirect(
    tell: &Tell<'_>,
    egress: &iface::NetIfaceSnapshot,
    nexthop: route::Gateway,
    packet: &[u8],
) {
    let src = tell.to;
    if tell.iif != Some(egress.name.as_str()) {
        return;
    }
    if !sysctl::device_send_redirects(&egress.name) {
        return;
    }
    let to_sender = route::Flow4 {
        oif: Some(egress.name.as_str()),
        ..route::Flow4::to(tell.net_ns_id, src)
    };
    if !route::find(&to_sender).is_ok_and(|found| found.is_direct()) {
        return;
    }
    // `__mkroute_input`, `rt_nexthop`: where the router has an IPv6 address the sender
    // is on this link, and the message names the destination itself.
    let nexthop = nexthop.v4();
    let shared = ipv4_conf::either(&egress.name, ipv4_conf::Key::SharedMedia);
    if !shared && !same_link(&egress.name, src.0, nexthop.unwrap_or(src.0)) {
        return;
    }
    let nexthop = nexthop.unwrap_or([packet[16], packet[17], packet[18], packet[19]]);
    let translated = |ct| crate::netfilter::nat::may_translate(tell.net_ns_id, ct);
    if tell.about.is_some_and(translated) {
        return;
    }
    if !redirect_budget(src.0) {
        return;
    }
    send_icmp_error(tell, build_redirect(ICMP_REDIR_HOST, nexthop, packet));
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
pub(crate) fn ip6_forward_error(
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    kind: crate::ipv6_stack::Icmp6ErrorKind,
    mark: u32,
) {
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&packet[24..40]);
    let Some(src) = crate::ipv6::addrs::pick_source_in(net_ns_id, iface_in, &dst) else {
        return;
    };
    let _ = crate::ipv6_stack::send_marked_error(net_ns_id, iface_in, src, kind, packet, mark);
}

/// `icmpv6_send` for a packet that has no route: the code for `why`, or `None`
/// where the sender is told nothing (`ip6_rt_init_dst_reject`).
pub(crate) fn unreachable_code6(why: crate::route::NoRoute) -> Option<u8> {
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
/// What `ip6_rcv_core` and the first hook do is done here, the rest, from the
/// route lookup on, in [`crate::ipv6::forward::forward`].
pub fn try_forward6(net_ns_id: u64, iface_in: &str, packet: &[u8]) -> bool {
    try_forward6_from(net_ns_id, iface_in, packet, Received::default())
}

/// [`try_forward6`] for a packet of which the receive path knows `rx`.
pub(crate) fn try_forward6_from(
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    rx: Received,
) -> bool {
    use crate::ipv6::forward::{forward, Fate, Transit};
    use crate::ipv6::mib::{self, Ip6};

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
    if crate::ipv6::conf::drops_all(net_ns_id, iface_in) {
        counters.ip(Ip6::InDiscards, 1);
        return false;
    }
    if crate::ip_local::is_martian6(iface_in, &src, &dst) {
        counters.ip(Ip6::InHdrErrors, 1);
        return false;
    }
    let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let Some(packet) = packet.get(..total) else {
        counters.ip(Ip6::InTruncatedPkts, 1);
        return false;
    };
    let l2_dst = crate::ipv6_stack::L2Dst::Unicast;
    let looked_at = crate::ipv6::exthdrs::hop_by_hop(net_ns_id, iface_in, packet, l2_dst);
    let Some(packet) = looked_at else {
        return false;
    };
    let packet = &*packet;
    // `ipv6_rcv`: the first hook comes before the routing decision.
    let first = [crate::netfilter::HookPoint::PreRouting];
    let Some(passed) =
        crate::netfilter::ipv6_hooks(net_ns_id, &first, iface_in, "", packet, rx.csum_valid, None)
    else {
        return false;
    };
    let transit = Transit {
        net_ns_id,
        iface_in,
        packet,
        ct: passed.ct,
        mark: passed.mark,
        source_routed: false,
        rx,
    };
    match forward(transit) {
        Fate::Handled => true,
        Fate::Dropped => false,
        Fate::Input => crate::ipv6_stack::input(net_ns_id, iface_in, packet),
    }
}

/// `ip6_finish_output2` for a transit packet whose next hop is not known:
/// `frame`, which lacks only the destination MAC, waits for the neighbour. If
/// that does not answer, the sender is told (`ndisc_error_report`); `mark` is that of the
/// packet.
#[inline(never)]
pub(crate) fn ip6_forward_queue(
    net_ns_id: u64,
    iface_in: &str,
    egress: alloc::string::String,
    next_hop: [u8; 16],
    mut frame: Vec<u8>,
    mark: u32,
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
                mark,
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
