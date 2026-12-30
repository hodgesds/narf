// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (tcp_connect_init, tcp_ca_dst_init),
// net/ipv4/tcp_input.c (tcp_init_cwnd, tcp_in_quickack_mode), net/ipv4/tcp_minisocks.c
// (tcp_ca_openreq_child), include/net/tcp.h (tcp_rto_min) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What a connection takes from the metrics of its route (`__sk_dst_get(sk)`).

use core::net::{IpAddr, SocketAddr};

use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;
use crate::pkt::IP_PROTO_TCP;
use crate::route::metrics::{Metric, Metrics};
use crate::route::{Flow4, RouteBy, SocketFlow};

use super::core::{lookup_tcb, send_mss, tcp_info, Tcb};
use super::ext_headers::routed_to;
use super::options::TCP_MIN_MSS;
use super::pmtu;
use super::state_machine::TcpState;
use super::tunables;
use super::{txhash, window};

/// `TCP_INIT_CWND`.
const INIT_CWND: u32 = 10;

/// The metrics of the route that the segments from `here` to `peer` take, out of the
/// device `oif` alone if that is not 0. `hash` is the transmit hash of the connection.
#[inline(never)]
pub(super) fn between(
    net_ns_id: u64,
    by: RouteBy,
    oif: u32,
    here: SocketAddr,
    peer: SocketAddr,
    hash: u32,
) -> Metrics {
    let bound = match oif {
        0 => None,
        oif => iface::by_index_in(net_ns_id, oif),
    };
    let oif = bound.as_ref().map(|dev| dev.name.as_str());
    let (sport, dport) = (here.port(), peer.port());
    match (here.ip(), peer.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let sent = SocketFlow {
                by,
                src: source.octets(),
                proto: IP_PROTO_TCP,
                sport,
                dport,
            };
            let flow = Flow4 {
                oif,
                ..Flow4::sent(net_ns_id, destination.octets(), &sent)
            };
            // Whatever the next hop: a packet that takes one would count.
            let route = crate::route::find(&flow);
            route.map(|alias| alias.metrics.get()).unwrap_or_default()
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let flow = crate::ipv6::route::Flow6 {
                by,
                src: source.octets(),
                proto: IP_PROTO_TCP,
                sport,
                dport,
                mp_hash: txhash::path(hash),
                ..Default::default()
            };
            crate::ipv6::route::metrics_in(net_ns_id, &destination.octets(), oif, &flow)
        }
        _ => Metrics::default(),
    }
}

/// The metrics of the route that the segments of `t` take.
fn of_route(t: &Tcb) -> Metrics {
    let (here, peer): (IpAddr, IpAddr) = if t.is_ipv6 {
        (t.route_src6.into(), routed_to(t).into())
    } else {
        (t.local_addr.into(), t.remote_addr.into())
    };
    let here = SocketAddr::new(here, t.local_port);
    let peer = SocketAddr::new(peer, t.remote_port);
    between(t.net_ns_id, t.route_by, t.oif, here, peer, t.txhash.hash)
}

/// The headers of a segment without options.
fn headers(t: &Tcb) -> u32 {
    if t.is_ipv6 {
        60
    } else {
        40
    }
}

/// `sk_dst_set`: the route may have changed.
pub(super) fn refresh(t: &mut Tcb) {
    let metrics = of_route(t);
    // `tcp_rto_min`: only one that is locked counts.
    if metrics.is_locked(Metric::RtoMin) {
        t.rtt.rto_min_ns = u64::from(metrics.get(Metric::RtoMin)) * 1_000_000;
    }
    t.dst = metrics.into();
}

/// `ip6_default_advmss`: the MSS that this host offers over IPv6 for a way with the MTU
/// `mtu`, at least `net.ipv6.route.min_adv_mss`.
pub(crate) fn default_advmss6(net_ns_id: u64, mtu: u32) -> u32 {
    use narf_lib::sysctl::ipv6_net::{get, NetKey};
    /// `GSO_BY_FRAGS - 1`: "any MSS, rely only on pmtu discovery".
    const ANY: u32 = 0xFFFE;
    let least = u32::try_from(get(net_ns_id, NetKey::RouteMinAdvMss)).unwrap_or(0);
    match mtu.saturating_sub(60).max(least) {
        mss if mss > 65_535 - 20 => ANY,
        mss => mss,
    }
}

/// `tcp_dst_advmss`: the largest segment that the peer may send a connection whose device
/// has the MTU `link`.
fn advmss(t: &Tcb, link: Option<u32>) -> u32 {
    let given = t.dst.metric(Metric::AdvMss);
    let mss = if given != 0 {
        given
    } else {
        let mtu = pmtu::mtu_by(t, link).unwrap_or(1500);
        match t.is_ipv6 {
            true => default_advmss6(t.net_ns_id, mtu),
            false => crate::ip_pmtu::default_advmss(t.net_ns_id, mtu, headers(t)),
        }
    };
    mss.clamp(u32::from(TCP_MIN_MSS), u32::from(u16::MAX))
}

/// `do_tcp_getsockopt` for `TCP_MAXSEG`: what the segments of connection `t` hold, also once
/// it is over. Where there is none now, what was asked for goes first.
pub(super) fn shown_mss(t: &Tcb) -> i32 {
    /// `TCP_MSS_DEFAULT`, which `mss_cache` begins with.
    const DEFAULT: u16 = 536;
    let listens = t.state == TcpState::Listen;
    match t.opts.user_mss {
        own if own != 0 && (listens || t.is_over()) => i32::from(own),
        _ if listens => i32::from(DEFAULT),
        _ => send_mss(t) as i32,
    }
}

/// `mss_cache` of connection `id`, also once that is over. Its socket keeps it when it gives
/// the connection up (`tcp_disconnect`).
pub fn mss_cache(id: u32) -> Option<u32> {
    tcp_info(id).map(|info| info.snd_mss)
}

/// `tcp_connect_init`, `tcp_openreq_init_rwin`: the connection is about to send its SYN
/// or SYN-ACK out of a device with the MTU `link`, or a cookie opened it.
pub(super) fn begin(t: &mut Tcb, link: Option<u32>) {
    refresh(t);
    // `tcp_mss_clamp`.
    let announced = match (advmss(t, link), u32::from(t.opts.user_mss)) {
        (way, 0) => way,
        (way, own) => way.min(own),
    };
    t.opts.our_mss = match t.total_retrans {
        0 => announced as u16,
        // `tcp_advertise_mss`: a SYN that is sent again may announce less.
        _ => announced.min(u32::from(t.opts.our_mss)) as u16,
    };
    if t.total_retrans == 0 {
        take_congestion_control(t);
        window::begin(t);
    }
}

/// `tcp_ca_dst_init`: the route says which congestion control its connections have.
fn take_congestion_control(t: &mut Tcb) -> Option<&'static str> {
    let name = t.dst.get().congestion_control()?;
    if t.cc.name() != name {
        t.cong.reset_model(monotonic_ns(), t.snd_nxt);
        t.cc = tunables::congestion_control(name);
    }
    Some(name)
}

/// `tcp_init_cwnd`, in segments.
pub(super) fn init_cwnd(t: &Tcb) -> u32 {
    match t.dst.metric(Metric::InitCwnd) {
        0 => INIT_CWND,
        segments => segments,
    }
}

/// `RTAX_WINDOW`: the most that is offered to a peer behind the route, 0 for no limit.
pub(super) fn most_window(t: &Tcb) -> u32 {
    t.dst.metric(Metric::Window)
}

/// `RTAX_INITRWND`: how many segments the first window is for at most, 0 for no limit.
pub(super) fn init_rwnd(t: &Tcb) -> u32 {
    t.dst.metric(Metric::InitRwnd)
}

/// `tcp_in_quickack_mode`: the route wants every segment acknowledged at once.
pub(super) fn wants_quick_acks(t: &Tcb) -> bool {
    t.dst.metric(Metric::QuickAck) != 0
}

/// The congestion control that its route gives connection `id`, which has that then
/// instead of the one of its socket.
pub fn congestion_control_of_route(id: u32) -> Option<&'static str> {
    take_congestion_control(&mut lookup_tcb(id)?.lock())
}

/// What the congestion control of connection `id` says of itself
/// ([`super::congestion::CongestionControl::info`]).
pub fn congestion_control_info(id: u32) -> Option<[u32; 5]> {
    let arc = lookup_tcb(id)?;
    let t = arc.lock();
    t.cc.info(&t.cong)
}

/// `icsk_ca_dst_locked`: the socket of connection `id` may not choose another one.
pub fn congestion_control_locked(id: u32) -> bool {
    lookup_tcb(id).is_some_and(|arc| arc.lock().dst.get().is_locked(Metric::CcAlgo))
}
