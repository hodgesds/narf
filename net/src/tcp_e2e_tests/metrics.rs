// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_metrics.c, net/ipv4/tcp_output.c
// (tcp_connect_init), include/net/dst.h of v6.17.
// Linux kernel credits: see LICENSES.md.

//! What a connection begins with because of its route.

use super::*;
use crate::ipv4::Ipv4Addr;
use crate::netlink_route::NLM_F_CREATE;
use crate::route::metrics::{Metric, Metrics};
use crate::route::{table_insert, FibAlias, Ipv4Net, Route, Scope, TABLE_MAIN};

/// Give the way to the server these metrics.
fn route_with(metrics: &[(Metric, u32)]) -> Result<(), &'static str> {
    let mut all = Metrics::default();
    for (metric, value) in metrics {
        all.set(*metric, *value);
    }
    let route = Route {
        net_ns_id: 0,
        dst: Ipv4Net {
            addr: Ipv4Addr(SERVER_IP),
            prefix_len: 32,
        },
        gateway: None,
        iface: IFACE.into(),
        src_hint: None,
        metric: 0,
        scope: Scope::Link,
        table: TABLE_MAIN,
        protocol: 4,
    };
    let alias = FibAlias {
        metrics: all.into(),
        ..route.into()
    };
    table_insert(alias, NLM_F_CREATE, true).map_err(|_| "the route was refused")
}

fn metrics_of_the_route() -> Result<(), &'static str> {
    reset();
    let locks = 1 << Metric::RtoMin as u32;
    route_with(&[
        (Metric::Lock, locks),
        (Metric::RtoMin, 50),
        (Metric::InitCwnd, 4),
        (Metric::AdvMss, 800),
        (Metric::CcAlgo, 1),
    ])?;
    let c = open()?;
    let of_client = __with_tcb(c.client, |t| {
        let mss = t.cong.mss.min(tcp_core::path_mss(t));
        (t.cong.cwnd / mss, t.rtt.rto_min_ns, t.cc.name())
    });
    let peer_mss = __with_tcb(c.server, |t| t.opts.peer_mss);
    if of_client != Some((4, 50_000_000, "reno")) {
        return Err("a connection does not begin with the metrics of its route");
    }
    if peer_mss != Some(800) {
        return Err("the SYN does not announce the advmss of the route");
    }
    Ok(())
}

/// `tcp_connect_init`, `tcp_init_cwnd`, `tcp_rto_min`: the route says how large the first
/// window and the segments of the peer are, how short a timeout may be, and which
/// congestion control there is.
fn smoke_tcp_e2e_route_metrics() -> TestResult {
    finish(metrics_of_the_route())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_route_metrics);
