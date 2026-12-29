// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (tcp_connect_init, tcp_ca_dst_init),
// net/ipv4/tcp_input.c (tcp_init_cwnd, tcp_in_quickack_mode), net/ipv4/tcp_minisocks.c
// (tcp_ca_openreq_child), include/net/tcp.h (tcp_rto_min) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! What a connection takes from the metrics of its route (`__sk_dst_get(sk)`).

use core::net::{IpAddr, SocketAddr};

use crate::iface;
use crate::pkt::IP_PROTO_TCP;
use crate::route::metrics::{Metric, Metrics};
use crate::route::{Flow4, RouteBy, SocketFlow};

use super::core::{lookup_tcb, Tcb};
use super::options::TCP_MIN_MSS;
use super::tunables;
use super::window;

/// `TCP_INIT_CWND`.
const INIT_CWND: u32 = 10;

/// The metrics of the route that the segments from `here` to `peer` take, out of the
/// device `oif` alone if that is not 0.
#[inline(never)]
pub(super) fn between(
    net_ns_id: u64,
    by: RouteBy,
    oif: u32,
    here: SocketAddr,
    peer: SocketAddr,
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
            let route = crate::route::lookup_raw(&flow);
            route.map(|alias| alias.metrics.get()).unwrap_or_default()
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let flow = crate::ipv6::route::Flow6 {
                by,
                src: source.octets(),
                proto: IP_PROTO_TCP,
                sport,
                dport,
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
        (t.route_src6.into(), t.remote_addr6.into())
    } else {
        (t.local_addr.into(), t.remote_addr.into())
    };
    let here = SocketAddr::new(here, t.local_port);
    let peer = SocketAddr::new(peer, t.remote_port);
    between(t.net_ns_id, t.route_by, t.oif, here, peer)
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

/// `tcp_connect_init`, `tcp_openreq_init_rwin`: the connection is about to send its SYN
/// or SYN-ACK, or a cookie opened it.
pub(super) fn begin(t: &mut Tcb) {
    refresh(t);
    let metrics = t.dst.get();
    // `dst_metric_advmss`, `ipv4_default_advmss`, `ip6_default_advmss`.
    let least = if t.is_ipv6 { 1220 } else { 256 };
    let announced = match (metrics.get(Metric::AdvMss), metrics.get(Metric::Mtu)) {
        (0, 0) => u32::MAX,
        (0, mtu) => mtu.saturating_sub(headers(t)).max(least),
        // `tcp_dst_advmss`.
        (mss, _) => mss.max(u32::from(TCP_MIN_MSS)),
    };
    t.opts.our_mss = u32::from(t.opts.our_mss).min(announced) as u16;
    if t.total_retrans == 0 {
        take_congestion_control(t);
        window::begin(t);
    }
}

/// `tcp_ca_dst_init`: the route says which congestion control its connections have.
fn take_congestion_control(t: &mut Tcb) -> Option<&'static str> {
    let name = t.dst.get().congestion_control()?;
    if t.cc.name() != name {
        t.cong.reset_bbr();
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

/// The largest segment, options included, that the MTU of the route leaves room for
/// (`dst_mtu`).
pub(super) fn mss_of_route(t: &Tcb) -> Option<u32> {
    match t.dst.metric(Metric::Mtu) {
        0 => None,
        mtu => Some(mtu.saturating_sub(headers(t))),
    }
}

/// The congestion control that its route gives connection `id`, which has that then
/// instead of the one of its socket.
pub fn congestion_control_of_route(id: u32) -> Option<&'static str> {
    take_congestion_control(&mut lookup_tcb(id)?.lock())
}

/// `icsk_ca_dst_locked`: the socket of connection `id` may not choose another one.
pub fn congestion_control_locked(id: u32) -> bool {
    lookup_tcb(id).is_some_and(|arc| arc.lock().dst.get().is_locked(Metric::CcAlgo))
}
