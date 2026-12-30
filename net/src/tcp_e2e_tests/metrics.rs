// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_metrics.c, net/ipv4/tcp_output.c
// (tcp_connect_init), include/net/dst.h of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What a connection begins with because of its route.

use super::*;
use crate::ipv4::Ipv4Addr;
use crate::netlink_route::NLM_F_CREATE;
use crate::route::metrics::{Metric, Metrics};
use crate::route::{table_insert, FibAlias, Ipv4Net, Route, Scope, TABLE_MAIN};
use narf_lib::sysctl::tcp::{Tunables, INITIAL};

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

/// `tp->advmss`: the segments of the peer have the option of timestamps in place of 12 bytes
/// of what the SYN announced, once both ends have the option.
fn smoke_tcp_e2e_advmss_is_less_the_timestamps() -> TestResult {
    let advmss_of_client = |timestamps| {
        reset();
        INITIAL.timestamps.set(timestamps);
        route_with(&[(Metric::AdvMss, 800)])?;
        let c = open()?;
        let announced = __with_tcb(c.server, |t| t.opts.peer_mss);
        let info = tcp_core::tcp_info(c.client).ok_or("the client is gone")?;
        Ok::<_, &'static str>((announced, info.advmss))
    };
    finish((|| {
        if advmss_of_client(1)? != (Some(800), 788) {
            return Err("tcpi_advmss has the option of timestamps in it");
        }
        if advmss_of_client(0)? != (Some(800), 800) {
            return Err("tcpi_advmss is less an option that there is not");
        }
        Ok(())
    })())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_advmss_is_less_the_timestamps);

/// What the next connection to the server begins with, after one that had a round trip of
/// a second, and a window of 20 segments with the threshold at 12: its threshold and its
/// window in segments (the most for none), and its timeout. `set` changes sysctls.
fn after_a_connection(
    metrics: &[(Metric, u32)],
    set: impl FnOnce(&Tunables),
) -> Result<(u32, u32, u64), &'static str> {
    reset();
    set(&INITIAL);
    route_with(metrics)?;
    let first = open()?;
    settle();
    __with_tcb_mut(first.client, |t| {
        t.rtt.valid = true;
        t.rtt.srtt_ns = 1_000_000_000;
        t.cong.cwnd = 20 * t.cong.mss;
        t.cong.ssthresh = 12 * t.cong.mss;
    });
    close(first.client).map_err(|_| "client close failed")?;
    close(first.server).map_err(|_| "server close failed")?;
    settle();
    expire_time_wait();
    tcp_core::remove_tcb(first.listener);
    let next = open()?;
    __with_tcb(next.client, |t| {
        let threshold = match t.cong.ssthresh {
            u32::MAX => u32::MAX,
            bytes => bytes / t.cong.mss,
        };
        (threshold, t.cong.cwnd / t.cong.mss, t.rtt.rto_ns)
    })
    .ok_or("no second connection")
}

fn metrics_of_the_last_connection() -> Result<(), &'static str> {
    const SECOND: u64 = 1_000_000_000;
    let (threshold, window, timeout) = after_a_connection(&[], |_| ())?;
    // The FIN measured a round trip as well, so a little less than three seconds.
    if !(2 * SECOND..=3 * SECOND).contains(&timeout) {
        return Err("the first timeout does not go by the round trip that is known");
    }
    if (threshold, window) != (u32::MAX, 10) {
        return Err("the threshold is kept against tcp_no_ssthresh_metrics_save");
    }
    let saved = |ctl: &Tunables| ctl.no_ssthresh_metrics_save.set(0);
    if after_a_connection(&[], saved)?.0 != 12 {
        return Err("a connection does not begin with the threshold of the last one");
    }
    let locks = 1 << Metric::Cwnd as u32;
    let locked = after_a_connection(&[(Metric::Lock, locks), (Metric::Cwnd, 4)], saved)?;
    if (locked.0, locked.1) != (4, 4) {
        return Err("a window that the route locks is not the most there is");
    }
    let (threshold, _, timeout) = after_a_connection(&[], |ctl| {
        ctl.no_ssthresh_metrics_save.set(0);
        ctl.no_metrics_save.set(1);
    })?;
    if threshold != u32::MAX || timeout >= SECOND {
        return Err("tcp_no_metrics_save does not keep a connection from being remembered");
    }
    Ok(())
}

/// `tcp_update_metrics`, `tcp_init_metrics`: a connection begins with what the last one
/// to the same peer found out, as far as the sysctls and the route let it.
fn smoke_tcp_e2e_metrics_of_the_last_connection() -> TestResult {
    let result = metrics_of_the_last_connection();
    narf_lib::sysctl::tcp::__reset_for_test();
    finish(result)
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_metrics_of_the_last_connection);
