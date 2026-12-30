// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_ipv4.c (tcp_v4_err, tcp_v4_mtu_reduced),
// net/ipv4/tcp_output.c (tcp_current_mss, tcp_sync_mss, tcp_mtu_to_mss).
// Linux kernel credits: see LICENSES.md.

//! The MTU of the way to a connection's peer, and what a segment may hold of it.

use narf_lib::errno;

use super::congestion::{seq_geq, seq_leq};
use super::core::{conn_index_on, conn_key, lookup_tcb, path_mss, retransmit_lost, Tcb};
use super::recovery;
use super::state_machine::TcpState;
use crate::ip_output::{ip_dont_fragment, ip_sk_accept_pmtu, IP_PMTUDISC_DONT};
use crate::ip_pmtu::{self, PathMtu};
use crate::pkt::IPV4_HDR_LEN;
use crate::pkt_ipv6::IPV6_HDR_LEN;
use crate::pkt_tcp::TCP_HDR_MIN;
use crate::route::metrics::PacketMetrics;
use crate::route::Gateway;

/// What an ICMP error said of the way to the peer of `t`, while that lasts.
fn told(t: &Tcb) -> Option<PathMtu> {
    t.path_mtu
        .filter(|told| narf_scheduler::narf_time::monotonic_ns() < told.expires_ns)
}

/// What the route of `t` says of the MTU and the TTL.
pub(super) fn of_route(t: &Tcb) -> PacketMetrics {
    t.dst
        .for_packets(!t.is_ipv6 && t.nexthop != Gateway::from(t.remote_addr))
}

/// `dst_mtu` of a connection: the MTU of its route, or else of its device, or of the way
/// if an ICMP error said that this is smaller.
pub(super) fn mtu(t: &Tcb) -> Option<u32> {
    let link = t.egress.as_ref().map(|egress| egress.dev.mtu);
    mtu_by(t, link)
}

/// [`mtu`] where the device has the MTU `link`.
pub(super) fn mtu_by(t: &Tcb, link: Option<u32>) -> Option<u32> {
    let route = of_route(t);
    let locked = route.mtu_locked && route.by_gateway;
    let own = route.mtu();
    let own = own.or_else(|| match t.is_ipv6 {
        true => link,
        false => link.map(|link| ip_pmtu::mtu_or(None, link, locked)),
    });
    own.into_iter().chain(told(t).map(|told| told.mtu)).min()
}

/// `net.ipv4.tcp_min_snd_mss`.
const MIN_SND_MSS: u32 = 48;

/// `tcp_mtu_to_mss`: what a segment of `t` holds where packets are at most `mtu`, the
/// options of TCP included and the extension headers not.
pub(super) fn mss_of(t: &Tcb, mtu: u32) -> u32 {
    let header = if t.is_ipv6 {
        IPV6_HDR_LEN
    } else {
        IPV4_HDR_LEN
    };
    mtu.saturating_sub((header + TCP_HDR_MIN) as u32 + t.ext_headers.len())
        .max(MIN_SND_MSS)
}

/// `ip_dont_fragment` for the segments of `t`: its mode asks for it, and the MTU of the
/// way is not locked.
pub(super) fn dont_fragment(t: &Tcb) -> bool {
    let asked = ip_dont_fragment(t.ip.pmtudisc);
    let always = t.ip.pmtudisc == crate::ip_output::IP_PMTUDISC_DO;
    let locked = || of_route(t).mtu_locked || told(t).is_some_and(|told| told.locked);
    asked && (always || !locked())
}

/// What is known of the way to the peer, for a connection that begins and for one that
/// has not looked since an error said something new (`dst_check`).
pub(super) fn look(t: &mut Tcb) {
    t.path_mtu_seen = ip_pmtu::generation();
    let known = if t.is_ipv6 {
        let known = crate::ipv6_stack::path_mtu_to(t.net_ns_id, &t.remote_addr6);
        known.map(|(mtu, expires_ns)| PathMtu {
            mtu,
            locked: false,
            expires_ns,
        })
    } else {
        ip_pmtu::known(t.net_ns_id, t.remote_addr)
    };
    if known.is_some() {
        t.path_mtu = known;
    }
}

/// `tcp_current_mss`, before segments are cut: another connection may have heard of a
/// smaller MTU of the same way.
pub(super) fn refresh(t: &mut Tcb) {
    if t.path_mtu_seen == ip_pmtu::generation() {
        return;
    }
    look(t);
    let mss = path_mss(t);
    if mss < t.cong.mss {
        t.cong.set_mss(mss);
    }
}

/// `tcp_v4_err` for ICMP_FRAG_NEEDED about the segment `seq` of the connection between
/// `local` and `peer`: if that can be on its way, the way takes packets of `mtu` at most,
/// and what went out in larger ones is sent again (`tcp_v4_mtu_reduced`). The error
/// arrived on the device `dif`.
#[inline(never)]
pub(crate) fn fragmentation_needed(
    net_ns_id: u64,
    dif: u32,
    (local, peer): (([u8; 4], u16), ([u8; 4], u16)),
    seq: u32,
    mtu: u32,
) {
    let key = conn_key(net_ns_id, peer.0, peer.1, local.0, local.1);
    let Some(arc) = conn_index_on(key, dif) else {
        crate::icmp_mib::count(net_ns_id, crate::icmp_mib::Count::InErrors);
        return;
    };
    // "We are not interested in TCP_LISTEN and open_requests (SYN-ACKs send out by
    // Linux are always <576bytes so they should go through unfragmented)."
    let concerned = |t: &Tcb| {
        let request = t.state == TcpState::SynReceived && t.in_syn_queue;
        let gone = matches!(
            t.state,
            TcpState::Closed | TcpState::Listen | TcpState::TimeWait
        );
        !request && !gone && seq_geq(seq, t.snd_una) && seq_leq(seq, t.snd_nxt)
    };
    if !concerned(&arc.lock()) {
        return;
    }
    // `inet_csk_update_pmtu` looks for the route, without the connection's lock here.
    ip_pmtu::update(net_ns_id, peer.0, mtu);
    let resend = {
        let mut t = arc.lock();
        if !concerned(&t) {
            return;
        }
        let before = path_mss(&t);
        look(&mut t);
        let Some(now) = self::mtu(&t) else {
            return;
        };
        // "Remember soft error for the case, if this connection will not able to
        // recover."
        if mtu < now && dont_fragment(&t) {
            t.sk_err_soft = errno::EMSGSIZE as i32;
        }
        let follows = t.ip.pmtudisc != IP_PMTUDISC_DONT && ip_sk_accept_pmtu(t.ip.pmtudisc);
        let mss = mss_of(&t, now);
        // A SYN holds nothing that could be cut.
        follows
            && t.state != TcpState::SynSent
            && path_mss(&t) < before
            && recovery::simple_retransmit(&mut t, mss)
    };
    if resend {
        retransmit_lost(&arc);
    }
}

/// `dst_mtu(__sk_dst_get(sk))` of the connection `id` (`IP_MTU`, `IPV6_MTU`).
pub fn of_connection(id: u32) -> Option<u32> {
    let arc = lookup_tcb(id)?;
    let t = arc.lock();
    mtu(&t)
}
