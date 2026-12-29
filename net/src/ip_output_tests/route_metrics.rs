// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/ip.h (ip_dst_mtu_maybe_forward), include/net/route.h
// (ip4_dst_hoplimit), net/ipv4/route.c (__ip_rt_update_pmtu, ipv4_default_advmss) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! `RTAX_MTU` and `RTAX_HOPLIMIT` of a route count for each packet that takes it.

use super::*;
use crate::ip_pmtu;
use crate::ipv4::Ipv4Addr;
use crate::netlink_route::{NLM_F_CREATE, NLM_F_REPLACE};
use crate::route::metrics::{Metric, Metrics};
use crate::route::{table_insert, FibAlias, Ipv4Net, Route, Scope, TABLE_MAIN};
use crate::tcp::core::{connect_start_in, remove_tcb, ConnectOptions};

/// Behind the gateway [`PEER`].
const FAR: [u8; 4] = [198, 51, 100, 92];

/// Give the way to [`FAR`] these metrics.
fn route_with(metrics: &[(Metric, u32)]) -> Result<(), &'static str> {
    let mut all = Metrics::default();
    for (metric, value) in metrics {
        all.set(*metric, *value);
    }
    let route = Route {
        net_ns_id: 0,
        dst: Ipv4Net {
            addr: Ipv4Addr(FAR),
            prefix_len: 32,
        },
        gateway: Some(Ipv4Addr(PEER)),
        iface: IFACE.into(),
        src_hint: None,
        metric: 0,
        scope: Scope::Universe,
        table: TABLE_MAIN,
        protocol: 4,
    };
    let alias = FibAlias {
        metrics: all.into(),
        ..route.into()
    };
    table_insert(alias, NLM_F_CREATE | NLM_F_REPLACE, true)
        .map_err(|_| "setup: the route was refused")
}

/// The data and the TTL of each packet that `send` sends to [`FAR`], and whether it may
/// not be fragmented on its way.
fn sent(
    send: impl FnOnce() -> Result<(), &'static str>,
) -> Result<Vec<(usize, u8, bool)>, &'static str> {
    TX.lock().clear();
    send()?;
    let packets = drain_ipv4();
    let of = |p: &Vec<u8>| (p.len() - IPV4_HDR_LEN, p[8], frag_word(p) & DF != 0);
    Ok(packets.iter().map(of).collect())
}

/// What a datagram of `len` bytes of a socket with `pmtudisc` becomes, whose TTL is `ttl`
/// unless that is 0.
fn datagram(
    port: u16,
    pmtudisc: i32,
    ttl: u8,
    len: usize,
) -> Result<Vec<(usize, u8, bool)>, &'static str> {
    let options = UdpOptions {
        ip_pmtudisc: pmtudisc,
        ip_ttl: ttl,
        ..UdpOptions::default()
    };
    let to = SocketAddrV4::new(FAR, 9);
    sent(|| {
        udp_send_from(0, port, to, &pattern(len), &options, None)
            .map(|_| ())
            .map_err(|_| "a datagram was refused")
    })
}

fn metrics_of_a_route() -> Result<(), &'static str> {
    const PORT: u16 = 39_230;
    reset();
    ip_pmtu::__forget_for_test(0, FAR);
    route_with(&[(Metric::Mtu, 1000), (Metric::HopLimit, 7)])?;
    // 976 bytes of data fit behind each header.
    if datagram(PORT, IP_PMTUDISC_WANT, 0, 1500)? != [(976, 7, false), (532, 7, false)] {
        return Err("a datagram does not go by the MTU and the hop limit of its route");
    }
    if datagram(PORT, IP_PMTUDISC_WANT, 9, 100)? != [(108, 9, true)] {
        return Err("IP_TTL does not count before the hop limit of the route");
    }
    if datagram(PORT, IP_PMTUDISC_INTERFACE, 0, 1200)? != [(1208, 7, false)] {
        return Err("IP_PMTUDISC_INTERFACE does not go by the MTU of the device");
    }
    if datagram(PORT, IP_PMTUDISC_DO, 0, 1200).is_ok() {
        return Err("IP_PMTUDISC_DO sends more than the MTU of the route");
    }
    let syn = sent(|| {
        let id = connect_start_in(0, FAR, 80, ConnectOptions::default())
            .map_err(|_| "setup: connect failed")?;
        remove_tcb(id);
        Ok(())
    })?;
    if syn.first().map(|(_, ttl, _)| *ttl) != Some(7) {
        return Err("a segment does not have the hop limit of its route");
    }

    // What an ICMP error says counts before the route, unless that locks its MTU.
    ip_pmtu::update(0, FAR, 900);
    if datagram(PORT, IP_PMTUDISC_WANT, 0, 900)?.len() != 2 {
        return Err("a smaller path MTU does not count before that of the route");
    }
    ip_pmtu::__forget_for_test(0, FAR);
    let lock = 1 << Metric::Mtu as u32;
    route_with(&[(Metric::Lock, lock), (Metric::Mtu, 1000)])?;
    ip_pmtu::update(0, FAR, 900);
    if datagram(PORT, IP_PMTUDISC_WANT, 0, 900)? != [(908, 64, false)] {
        return Err("a locked MTU changes, or its packets may not be fragmented");
    }
    // Locked, and no number: 576 through a gateway.
    route_with(&[(Metric::Lock, lock)])?;
    if datagram(PORT, IP_PMTUDISC_WANT, 0, 600)?.len() != 2 {
        return Err("a lock without an MTU is not one of 576 bytes");
    }
    Ok(())
}

/// `ipv4_mtu`, `ip_select_ttl`, `__ip_rt_update_pmtu`: the MTU and the hop limit of a
/// route count for datagrams and segments, behind what the socket says and what an ICMP
/// error said.
fn smoke_ipout_route_metrics_count_for_packets() -> TestResult {
    let result = metrics_of_a_route();
    ip_pmtu::__forget_for_test(0, FAR);
    crate::route::__reset_for_test();
    crate::tcp::core::__reset_for_test();
    TX.lock().clear();
    run(result)
}
kernel_test_in!("net/ip_output", smoke_ipout_route_metrics_count_for_packets);
