// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/route.c (rt6_mtu_change, fib6_nh_mtu_change,
// rt6_exceptions_update_pmtu, rt6_mtu_change_route_allowed), net/ipv6/ndisc.c
// (ndisc_router_discovery) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What a new MTU of a device means for the routes through it. A smaller path MTU is found
//! out from errors, a larger one is not, so that whoever raises the MTU of a link raises it
//! for the paths that had all of the old one.

use super::ROUTES;
use crate::route::metrics::{Held, Metric};

/// `rt6_mtu_change_route_allowed` and `fib6_nh_mtu_change`: whether a path with the MTU
/// `known` has the `mtu` of its device from now on. IPv6 went by `mtu6` there before.
pub(crate) fn follows(known: u32, mtu: u32, mtu6: u32) -> bool {
    known != 0 && (known >= mtu || known == mtu6)
}

/// `rt6_mtu_change`: the device `iface` sends `mtu` bytes now, where it was `mtu6` as far
/// as IPv6 knew. A route that locks its MTU keeps it.
pub(crate) fn device_changed(net_ns_id: u64, iface: &str, mtu: u32, mtu6: u32) {
    for r in ROUTES.of(net_ns_id).lock().iter_mut() {
        let metrics = r.metrics.get();
        if r.route.iface == iface
            && !metrics.is_locked(Metric::Mtu)
            && follows(metrics.get(Metric::Mtu), mtu, mtu6)
        {
            r.metrics = with_mtu(&r.metrics, mtu);
        }
    }
    crate::ipv6_stack::path_mtus_follow(net_ns_id, iface, mtu, mtu6);
    crate::ip_pmtu::changed();
    super::cache_flush(net_ns_id);
}

/// `ndisc_router_discovery`: the `router` says that its link has this MTU, which its default
/// route has then.
pub(crate) fn router_said(net_ns_id: u64, iface: &str, router: [u8; 16], mtu: u32) {
    for r in ROUTES.of(net_ns_id).lock().iter_mut() {
        if r.is_learned(net_ns_id, &[0; 16], 0, iface, Some(router)) {
            r.metrics = with_mtu(&r.metrics, mtu);
        }
    }
    super::cache_flush(net_ns_id);
}

/// `fib6_metric_set`.
fn with_mtu(held: &Held, mtu: u32) -> Held {
    let mut metrics = held.get();
    metrics.set(Metric::Mtu, mtu);
    metrics.into()
}
