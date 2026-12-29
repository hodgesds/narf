// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Packets for other hosts (`ip6_route_input`, `ip6_forward`, net/ipv6/ip6_output.c, and
//! `ndisc_send_redirect`, net/ipv6/ndisc.c of v6.17). Those that a device received come
//! here by [`crate::ip_forward::try_forward6`], and those that a routing header sends on
//! from the extension headers.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_lib::sysctl::ipv6 as sysctl;

use super::addrs::{self, AddrScope};
use super::mib::{self, Ip6};
use super::route::{self, Flow6, NextHop};
use super::{exthdrs, icmp_limit, ndp, pneigh};
use crate::iface;
use crate::ip_forward::{self as ipf, Ip6ForwardDecision};
use crate::ipv6_stack::{self, Icmp6ErrorKind};
use crate::macvlan::port::xmit_lower;
use crate::netfilter::conntrack::CtRef;
use crate::netfilter::HookPoint;
use crate::pkt::{ETHERTYPE_IPV6, ETH_HDR_LEN};
use crate::pkt_ipv6::{
    append_nd_option, ICMPV6_REDIRECT, ICMPV6_ROUTER_SOLICITATION, IPV6_HDR_LEN,
    ND_OPT_REDIRECTED_HEADER, ND_OPT_TARGET_LINK_LAYER_ADDR,
};

/// What every link carries whole.
const IPV6_MIN_MTU: u32 = 1280;

/// A packet for another host.
pub(crate) struct Transit<'a> {
    pub(crate) net_ns_id: u64,
    pub(crate) iface_in: &'a str,
    /// It, whole, from its IPv6 header on.
    pub(crate) packet: &'a [u8],
    /// The flow that the first hook found it to be of.
    pub(crate) ct: Option<CtRef<[u8; 16]>>,
    /// The mark that it left the hook with (`skb->mark`).
    pub(crate) mark: u32,
    /// A routing header has sent it here (`opt->srcrt`).
    pub(crate) source_routed: bool,
    pub(crate) rx: ipf::Received,
}

/// What becomes of a [`Transit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    /// It was forwarded, answered with an error, or waits for its neighbour.
    Handled,
    /// It is dropped, and nobody is told.
    Dropped,
    /// It is for this host to handle (`ip6_input`), as neighbour discovery with a node that
    /// this host answers for is.
    Input,
}

/// What `ip6_forward` does with a packet for an address that this host answers for.
enum Proxied {
    /// Neighbour discovery, which is for this host to handle.
    Input,
    /// The sender is told that the node is not on its link.
    Unreachable,
    Forward,
}

fn addr_at(packet: &[u8], at: usize) -> [u8; 16] {
    let mut addr = [0; 16];
    addr.copy_from_slice(&packet[at..at + 16]);
    addr
}

/// `ip6_forward_proxy_check`.
fn proxied(packet: &[u8], dst: &[u8; 16]) -> Proxied {
    const DISCOVERY: core::ops::RangeInclusive<u8> = ICMPV6_ROUTER_SOLICITATION..=ICMPV6_REDIRECT;
    if let Some((58, at, _)) = exthdrs::skip(packet) {
        if packet.get(at).is_some_and(|kind| DISCOVERY.contains(kind)) {
            return Proxied::Input;
        }
    }
    if ndp::is_link_local(dst) {
        Proxied::Unreachable
    } else {
        Proxied::Forward
    }
}

/// `ip6_route_input` and `dst_input` for a packet that is for no address of this host.
#[inline(never)]
pub(crate) fn forward(transit: Transit<'_>) -> Fate {
    let Transit {
        net_ns_id,
        iface_in,
        packet,
        ref ct,
        mark,
        source_routed,
        rx,
    } = transit;
    let counters = mib::of(net_ns_id, iface_in);
    let (src, dst) = (addr_at(packet, 8), addr_at(packet, 24));
    let tell = |kind| ipf::ip6_forward_error(net_ns_id, iface_in, packet, kind, mark);
    // An address of the link alone is on the one that the packet came from.
    let scope = ndp::is_link_local(&dst).then_some(iface_in);
    let mut flow = Flow6::received(iface_in, packet);
    flow.by.mark = mark;
    let found = match route::find_in(net_ns_id, &dst, scope, &flow) {
        Ok(NextHop::Direct(iface)) => Ok((iface, dst)),
        Ok(NextHop::Gateway { iface, gateway }) => Ok((iface, gateway)),
        Ok(NextHop::Unreachable) => Err(None),
        Err(why) => Err(why),
    };
    let (egress_name, next_hop) = match found {
        Ok(found) => found,
        Err(why) => {
            // `ip6_pkt_drop`.
            counters.ip(Ip6::InNoRoutes, 1);
            if let Some(code) = ipf::unreachable_code6(why) {
                tell(Icmp6ErrorKind::DestinationUnreachable(code));
            }
            return Fate::Handled;
        }
    };
    if !sysctl::forwards(net_ns_id, iface_in) {
        counters.ip(Ip6::InAddrErrors, 1);
        return Fate::Dropped;
    }
    // `xfrm6_policy_check(NULL, XFRM_POLICY_FWD, skb)`.
    if crate::xfrm::active() && !crate::xfrm::input::forward_check6(net_ns_id, iface_in, packet) {
        counters.ip(Ip6::InDiscards, 1);
        return Fate::Dropped;
    }
    // Packets with a Router Alert go to the programs that ask for them as they are.
    if let Some(value) = ipv6_stack::router_alert(packet) {
        let ifindex = crate::iface::lookup_in(net_ns_id, iface_in).map_or(0, |dev| dev.ifindex);
        if super::icmp6_sock::on_alert(net_ns_id, ifindex, value, packet) {
            return Fate::Handled;
        }
    }
    if packet[7] <= 1 {
        counters.ip(Ip6::InHdrErrors, 1);
        ipf::IP6_TIME_EXCEEDED_COUNT.fetch_add(1, Ordering::Relaxed);
        tell(Icmp6ErrorKind::TimeExceeded(0));
        return Fate::Handled;
    }
    if pneigh::is_proxied(net_ns_id, iface_in, &dst) {
        match proxied(packet, &dst) {
            Proxied::Input => return Fate::Input,
            Proxied::Unreachable => {
                // `dst_link_failure`.
                tell(Icmp6ErrorKind::DestinationUnreachable(3));
                counters.ip(Ip6::InDiscards, 1);
                return Fate::Handled;
            }
            Proxied::Forward => {}
        }
    }
    let Some(egress) = iface::lookup_in(net_ns_id, &egress_name) else {
        return Fate::Dropped;
    };
    if !egress.link_up {
        return Fate::Dropped;
    }
    let decision = ipf::ip6_forward_decision(true, packet, u32::MAX);
    if decision == Ip6ForwardDecision::Drop {
        counters.ip(Ip6::InAddrErrors, 1);
        return Fate::Dropped;
    }
    if egress_name == iface_in && !source_routed && !crate::xfrm::input::has_sec_path() {
        if icmp_limit::allows_redirect(net_ns_id, &dst) {
            send_redirect(net_ns_id, iface_in, packet, next_hop);
        }
    } else if addrs::scope_of(&src) == AddrScope::Host {
        counters.ip(Ip6::InAddrErrors, 1);
        return Fate::Dropped;
    } else if ndp::is_link_local(&src) {
        // ICMPV6_NOT_NEIGHBOUR: beyond the scope of its source.
        tell(Icmp6ErrorKind::DestinationUnreachable(2));
        counters.ip(Ip6::InAddrErrors, 1);
        return Fate::Handled;
    }
    let outgoing = mib::of(net_ns_id, &egress_name);
    outgoing.ip(Ip6::OutForwDatagrams, 1);
    // `ip6_dst_mtu_maybe_forward`: only the MTU that a route locks counts here.
    let of_route = route::packet_metrics_in(net_ns_id, &dst, &egress_name, &flow);
    let locked = of_route.mtu().filter(|_| of_route.mtu_locked);
    let mtu = locked.unwrap_or_else(|| super::conf::mtu(&egress));
    let mtu = mtu.max(IPV6_MIN_MTU);
    // `ip6_pkt_too_big`: of a packet that GRO merged, each segment has to fit.
    let segment = rx
        .merged
        .and_then(|merged| merged.segment_len(packet, 0, ETHERTYPE_IPV6));
    let fits = segment.is_some_and(|len| len <= mtu as usize);
    let hop_limit = match ipf::ip6_forward_decision(true, packet, if fits { u32::MAX } else { mtu })
    {
        Ip6ForwardDecision::Forward { hop_limit } => hop_limit,
        Ip6ForwardDecision::PacketTooBig(mtu) => {
            counters.ip(Ip6::InTooBigErrors, 1);
            outgoing.ip(Ip6::FragFails, 1);
            ipf::IP6_PACKET_TOO_BIG_COUNT.fetch_add(1, Ordering::Relaxed);
            tell(Icmp6ErrorKind::PacketTooBig(mtu));
            return Fate::Handled;
        }
        Ip6ForwardDecision::Drop | Ip6ForwardDecision::TimeExceeded => return Fate::Dropped,
    };
    let xfrm = crate::xfrm::active();
    if xfrm || crate::netfilter::filter::meets_ipv6(net_ns_id) {
        // `ip6_forward` and `ip6_output` show the hooks the packet as it leaves.
        let Some(mut leaving) = crate::packet_memory::copy_of(packet) else {
            outgoing.ip(Ip6::OutDiscards, 1);
            return Fate::Dropped;
        };
        leaving[7] = hop_limit;
        let points = [HookPoint::Forward, HookPoint::PostRouting];
        let passed = crate::netfilter::ipv6_hooks(
            net_ns_id,
            &points,
            iface_in,
            &egress_name,
            &leaving,
            true,
            ct.clone(),
        );
        if passed.is_none() {
            return Fate::Handled;
        }
        // One that an outbound policy covers leaves transformed (`xfrm6_route_forward`).
        if xfrm
            && crate::xfrm::output::forward(net_ns_id, &leaving)
                == crate::xfrm::output::Out::Consumed
        {
            return Fate::Handled;
        }
    }
    if ipv6_stack::is_discarded(&egress) {
        return Fate::Handled;
    }
    outgoing.sent(packet.len(), false, false);
    let mac = ndp::neigh_lookup_in(net_ns_id, &egress_name, &next_hop);
    let Some(mut frame) =
        ipf::ip6_forward_frame(packet, hop_limit, mac.unwrap_or([0; 6]), egress.mac)
    else {
        return Fate::Dropped;
    };
    let meta = rx
        .merged
        .and_then(|merged| merged.tx(&mut frame, ETH_HDR_LEN, ETHERTYPE_IPV6))
        .unwrap_or_else(|| rx.meta());
    if mac.is_none() {
        ipf::IP6_FORWARD_NEIGH_MISS_COUNT.fetch_add(1, Ordering::Relaxed);
        ipf::ip6_forward_queue(
            net_ns_id,
            iface_in,
            egress_name,
            next_hop,
            frame,
            mark,
            meta,
        );
        return Fate::Handled;
    }
    if xmit_lower(&egress, &frame, meta, iface::TxSkbInfo::default()).is_ok() {
        ipf::IP6_FORWARDED_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    Fate::Handled
}

/// `ndisc_send_redirect`: `packet` leaves by the device that it came in on, so that its
/// sender, if that is on the link, does better to send to `next_hop`: another router, or
/// its destination.
#[inline(never)]
fn send_redirect(net_ns_id: u64, iface: &str, packet: &[u8], next_hop: [u8; 16]) {
    let (src, dst) = (addr_at(packet, 8), addr_at(packet, 24));
    let Some(own) = addrs::link_local_of(net_ns_id, iface) else {
        return;
    };
    if next_hop != dst && !ndp::is_link_local(&next_hop) {
        return;
    }
    let way = route::find_in(net_ns_id, &src, Some(iface), &Flow6::default());
    if !matches!(way, Ok(NextHop::Direct(name)) if name == iface) {
        return;
    }
    if !icmp_limit::allows_redirect(net_ns_id, &src) {
        return;
    }
    let most = IPV6_MIN_MTU as usize - IPV6_HDR_LEN;
    let mut body = Vec::with_capacity(most);
    body.extend_from_slice(&[ICMPV6_REDIRECT, 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(&next_hop);
    body.extend_from_slice(&dst);
    if let Some(mac) = ndp::known_address(net_ns_id, iface, &next_hop) {
        let _ = append_nd_option(&mut body, ND_OPT_TARGET_LINK_LAYER_ADDR, &mac);
    }
    // As much of the packet as fits, in units of eight bytes.
    let len = (most - body.len()).min(packet.len() + 8) & !7;
    let mut quoted = alloc::vec![0u8; 6];
    quoted.extend_from_slice(&packet[..len - 8]);
    let _ = append_nd_option(&mut body, ND_OPT_REDIRECTED_HEADER, &quoted);
    let _ = ipv6_stack::send_icmp6_in(net_ns_id, iface, own, src, &body, 255);
}
