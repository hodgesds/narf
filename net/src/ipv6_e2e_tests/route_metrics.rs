// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/ip6_route.h (ip6_dst_mtu_maybe_forward),
// net/ipv6/ip6_output.c (ip6_dst_hoplimit), net/ipv6/route.c (__ip6_rt_update_pmtu,
// rt6_mtu_change) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! `RTAX_MTU` and `RTAX_HOPLIMIT` of an IPv6 route count for each packet that takes it.

use super::*;
use crate::ip_pmtu::mtus6;
use crate::ipv6::route::{insert_share_in, Flow6, Share, PREF_MEDIUM, RTPROT_BOOT};
use crate::netlink_route::{NLM_F_CREATE, NLM_F_REPLACE, RTN_UNICAST};
use crate::route::metrics::{Metric, Metrics};
use crate::route::TABLE_MAIN;
use crate::tcp::core::{connect6_start_in, remove_tcb};

/// Give the way to the host behind the router these metrics.
fn route_with(hosts: &Routed, given: &[(Metric, u32)]) -> Result<(), &'static str> {
    let mut metrics = Metrics::default();
    for (metric, value) in given {
        metrics.set(*metric, *value);
    }
    let route = crate::ipv6::route::Route {
        prefix: hosts.remote,
        prefix_len: 128,
        gateway: Some(Routed::ROUTER),
        iface: String::from(hosts.iface),
        metric: 100,
        valid_deadline_ns: 0,
        protocol: RTPROT_BOOT,
        pref: PREF_MEDIUM,
    };
    let share = Share {
        kind: RTN_UNICAST,
        weight: 1,
        metrics,
        prefsrc: None,
    };
    let flags = NLM_F_CREATE | NLM_F_REPLACE;
    insert_share_in(0, TABLE_MAIN, share, route, flags, true)
        .map(|_| ())
        .map_err(|_| "setup: the route was refused")
}

/// The length and the hop limit of each packet of an echo request with 2000 bytes.
fn echo(hosts: &Routed, seq: u16) -> Result<Vec<(usize, u8)>, &'static str> {
    let _ = drain_v6();
    ipv6_stack::send_echo_request(hosts.iface, hosts.remote, 0x78, seq, &[0x5a; 2000])
        .map_err(|_| "an echo request was not sent")?;
    let of = |f: &Vec<u8>| (f.len() - ETH_HDR_LEN, f[ETH_HDR_LEN + 7]);
    Ok(drain_v6().iter().map(of).collect())
}

fn metrics_of_a_route(hosts: &Routed) -> Result<(), &'static str> {
    let way = || mtus6(0, &hosts.remote, 0, &Flow6::default());
    route_with(hosts, &[(Metric::Mtu, 1300), (Metric::HopLimit, 7)])?;
    if way() != Some((1500, 1300)) {
        return Err("the MTU of the way is not that of its route");
    }
    let packets = echo(hosts, 1)?;
    if packets.len() != 2 || packets.iter().any(|&(len, hops)| len > 1300 || hops != 7) {
        return Err("a message does not go by the MTU and the hop limit of its route");
    }
    let id = connect6_start_in(0, hosts.remote, TCP6_PORT, Default::default())
        .map_err(|_| "setup: connect failed")?;
    let syn = drain_v6();
    remove_tcb(id);
    if syn.first().map(|f| f[ETH_HDR_LEN + 7]) != Some(7) {
        return Err("a segment does not have the hop limit of its route");
    }
    route_with(hosts, &[])?;
    if way() != Some((1500, 1500)) || echo(hosts, 2)?.iter().any(|&(_, hops)| hops != 64) {
        return Err("a route without metrics does not go by its device");
    }
    Ok(())
}

/// `ip6_mtu`, `ip6_sk_dst_hoplimit`: the MTU and the hop limit of a route count for
/// messages and segments.
fn smoke_v6_route_metrics_count_for_packets() -> TestResult {
    let hosts = Routed::new("v6e2e-rtax");
    let result = metrics_of_a_route(&hosts);
    crate::ipv6::route::remove_in(0, &hosts.remote, 128, hosts.iface);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_route_metrics_count_for_packets);

fn a_device_changes_its_mtu(hosts: &Routed) -> Result<(), &'static str> {
    let way = || mtus6(0, &hosts.remote, 0, &Flow6::default()).map(|(_, way)| way);
    let changes = |mtu| match crate::iface::set_mtu(hosts.iface, mtu) {
        true => Ok(()),
        false => Err("setup: the device has no new MTU"),
    };
    // What the route says, whether it is locked, and the MTU of the way after the device
    // went from 1500 to 1400 and to 1600.
    let lock = (Metric::Lock, 1 << Metric::Mtu as u32);
    for (given, smaller, larger) in [
        (&[(Metric::Mtu, 1500)][..], 1400, 1600),
        (&[(Metric::Mtu, 1450)][..], 1400, 1600),
        (&[(Metric::Mtu, 1300)][..], 1300, 1300),
        (&[(Metric::Mtu, 1450), lock][..], 1450, 1450),
    ] {
        route_with(hosts, given)?;
        changes(1400)?;
        if way() != Some(smaller) {
            return Err("a smaller MTU of the device does not count for the way");
        }
        changes(1600)?;
        let raised = way();
        changes(1500)?;
        if raised != Some(larger) {
            return Err("a larger MTU counts for a way that had less, or not for one that had all");
        }
    }
    Ok(())
}

/// `rt6_mtu_change`: a route with the MTU of its device, or more, has the new one when that
/// changes, unless its own is locked. One with less keeps it.
fn smoke_v6_routes_follow_the_mtu_of_the_device() -> TestResult {
    let hosts = Routed::new("v6e2e-mtu");
    let result = a_device_changes_its_mtu(&hosts);
    let _ = crate::iface::set_mtu(hosts.iface, 1500);
    crate::ipv6::route::remove_in(0, &hosts.remote, 128, hosts.iface);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_routes_follow_the_mtu_of_the_device);
