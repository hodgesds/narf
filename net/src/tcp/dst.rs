// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (tcp_connect_init, tcp_ca_dst_init),
// net/ipv4/tcp_input.c (tcp_init_cwnd, tcp_in_quickack_mode), net/ipv4/tcp_minisocks.c
// (tcp_ca_openreq_child), include/net/tcp.h (tcp_rto_min) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! What a connection takes from the metrics of its route (`__sk_dst_get(sk)`).

use crate::iface;
use crate::pkt::IP_PROTO_TCP;
use crate::route::metrics::{Metric, Metrics};
use crate::route::{Flow4, SocketFlow};

use super::core::{lookup_tcb, Tcb};
use super::tunables;

/// `TCP_INIT_CWND`.
const INIT_CWND: u32 = 10;

/// The metrics of the route that the segments of `t` take.
#[inline(never)]
fn of_route(t: &Tcb) -> Metrics {
    let bound = match t.oif {
        0 => None,
        oif => iface::by_index_in(t.net_ns_id, oif),
    };
    let oif = bound.as_ref().map(|dev| dev.name.as_str());
    if t.is_ipv6 {
        let flow = crate::ipv6::route::Flow6 {
            by: t.route_by,
            src: t.route_src6,
            proto: IP_PROTO_TCP,
            sport: t.local_port,
            dport: t.remote_port,
            ..Default::default()
        };
        return crate::ipv6::route::metrics_in(t.net_ns_id, &t.remote_addr6, oif, &flow);
    }
    let sent = SocketFlow {
        by: t.route_by,
        src: t.local_addr,
        proto: IP_PROTO_TCP,
        sport: t.local_port,
        dport: t.remote_port,
    };
    let flow = Flow4 {
        oif,
        ..Flow4::sent(t.net_ns_id, t.remote_addr, &sent)
    };
    crate::route::lookup_raw(&flow)
        .map(|alias| alias.metrics.get())
        .unwrap_or_default()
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
        (mss, _) => mss,
    };
    t.opts.our_mss = u32::from(t.opts.our_mss).min(announced) as u16;
    if t.total_retrans == 0 {
        take_congestion_control(t);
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
