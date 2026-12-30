// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv6/route.c`).

//! Which route packets take, for one who asks to see it (`inet6_rtm_getroute`).

use alloc::string::String;
use core::sync::atomic::Ordering;

use super::{
    ask_soon, find_in, redirected, Flow6, Group, NextHop, Oif, Route, PREF_MEDIUM, ROUTES,
    RTPROT_KERNEL, SOURCED,
};
use crate::ipv6::addrs::{self, LOOPBACK};
use crate::ipv6::anycast;
use crate::netlink_route::{RTN_ANYCAST, RTN_LOCAL, RTN_MULTICAST};
use crate::route::metrics::{count_for_packets, Metrics, PacketMetrics};
use crate::route::{NoRoute, TABLE_LOCAL};

/// The route that some packets take.
#[derive(Clone, Debug)]
pub(crate) struct Taken {
    /// As the table has it, with its siblings.
    pub(crate) whole: Group,
    /// As the packets take it (`struct rt6_info`): through one next hop, which
    /// may be that of a redirect.
    pub(crate) own: Route,
    /// The path MTU to the destination, where that is known.
    pub(crate) mtu: Option<u32>,
    /// RTF_CACHE: a redirect or a path MTU counts.
    pub(crate) cached: bool,
}

/// `ip6_route_output`, `ip6_route_input_lookup`: the route of the packets of `flow`
/// to `dst`, or why there is none ([`find_in`]). One out of `oif` is preferred.
pub(crate) fn taken_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: Option<&str>,
    flow: &Flow6<'_>,
) -> Result<Taken, NoRoute> {
    if *dst == LOOPBACK || addrs::is_local_in(net_ns_id, dst) {
        let own = kernel_route(*dst, 128, String::from("lo"), 0);
        return Ok(Taken::alone(RTN_LOCAL, own));
    }
    if anycast::is_held(net_ns_id, None, dst) {
        let own = kernel_route(*dst, 128, String::from("lo"), 0);
        return Ok(Taken::alone(RTN_ANYCAST, own));
    }
    if dst[0] == 0xff {
        let NextHop::Direct(iface) = find_in(net_ns_id, dst, oif, flow)? else {
            return Err(None);
        };
        let mut group = [0; 16];
        group[0] = 0xff;
        // `addrconf_add_mroute`.
        let own = kernel_route(group, 8, iface, 256);
        return Ok(Taken::alone(RTN_MULTICAST, own));
    }
    let mut ask = false;
    let found = {
        let tables = ROUTES.of(net_ns_id);
        let mut tables = tables.lock();
        match tables.lookup(net_ns_id, dst, Oif::first(oif), flow, &mut ask) {
            Some(Ok((id, node, at))) => {
                let held = tables.table(id).map(|table| table.items(node));
                held.and_then(|held| {
                    let own = held[at].taken(dst, Oif::first(oif), flow)?;
                    Some((Group::around(id, held, at), own))
                })
                .ok_or(None)
            }
            Some(Err(errno)) => Err(Some(errno)),
            None => Err(None),
        }
    };
    if ask {
        ask_soon();
    }
    let (whole, mut own) = found?;
    let mut cached = false;
    // `rt6_find_cached_rt`.
    if let Some(router) = own.gateway {
        if let Some(target) = redirected(net_ns_id, dst, &own.iface, &router) {
            own.gateway = (target != *dst).then_some(target);
            cached = true;
        }
    }
    let known = crate::ipv6_stack::path_mtu_to(net_ns_id, dst);
    if let Some((_, expires_ns)) = known {
        own.valid_deadline_ns = expires_ns;
        cached = true;
    }
    Ok(Taken {
        whole,
        own,
        mtu: known.map(|(mtu, _)| mtu),
        cached,
    })
}

/// `rt6_get_prefsrc`: the source that the route of the packets of `flow` to `dst`, out of
/// `oif` alone if that is given, prefers for those without one.
pub(crate) fn preferred_source_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: Option<&str>,
    flow: &Flow6<'_>,
) -> Option<[u8; 16]> {
    // Groups, link-local addresses and those of this host have routes that no table here
    // has, and that prefer none.
    if !SOURCED.load(Ordering::Acquire)
        || dst[0] == 0xff
        || addrs::scope_of(dst) == addrs::AddrScope::LinkLocal
        || addrs::is_local_in(net_ns_id, dst)
    {
        return None;
    }
    let tables = ROUTES.of(net_ns_id);
    let mut tables = tables.lock();
    let oif = oif.map_or(Oif::Any, Oif::Only);
    let found = tables.lookup(net_ns_id, dst, oif, flow, &mut false)?;
    let (id, node, at) = found.ok()?;
    tables.table(id)?.items(node)[at].prefsrc
}

/// `ip6_route_get_saddr`: the source of the packets of `flow` to `dst`, which leave by
/// `device` and have none yet: the one that their route prefers, else the best by the
/// device ([`addrs::source_preferring`]).
pub fn source_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    device: &str,
    flow: &Flow6<'_>,
) -> Option<[u8; 16]> {
    preferred_source_in(net_ns_id, dst, Some(device), flow)
        .or_else(|| addrs::source_preferring(net_ns_id, device, dst, flow.prefs))
}

/// The metrics of the route of the packets of `flow` to `dst`, out of `oif` alone if
/// that is given; none where there is no route.
pub(crate) fn metrics_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: Option<&str>,
    flow: &Flow6<'_>,
) -> Metrics {
    let tables = ROUTES.of(net_ns_id);
    let mut tables = tables.lock();
    let oif = oif.map_or(Oif::Any, Oif::Only);
    match tables.lookup(net_ns_id, dst, oif, flow, &mut false) {
        Some(Ok((id, node, at))) => tables
            .table(id)
            .map(|table| table.items(node)[at].metrics.get())
            .unwrap_or_default(),
        _ => Metrics::default(),
    }
}

/// What the route of the packets of `flow` to `dst` out of `device` says of the MTU and
/// the hop limit. Groups and link-local addresses have routes that no table here has.
pub fn packet_metrics_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    device: &str,
    flow: &Flow6<'_>,
) -> PacketMetrics {
    if !count_for_packets() || dst[0] == 0xff || addrs::scope_of(dst) == addrs::AddrScope::LinkLocal
    {
        return PacketMetrics::default();
    }
    // None of IPv6 goes by the gateway.
    metrics_in(net_ns_id, dst, Some(device), flow).for_packets(false)
}

/// `ip6_dst_hoplimit`: the hop limit of the packets of `flow` to `dst` out of `device`,
/// where their socket names none.
pub fn hop_limit_in(net_ns_id: u64, dst: &[u8; 16], device: &str, flow: &Flow6<'_>) -> u8 {
    packet_metrics_in(net_ns_id, dst, device, flow).hop_limit6(net_ns_id, device)
}

impl Taken {
    /// A route that no table here has, but the local one of Linux.
    fn alone(kind: u8, own: Route) -> Self {
        Self {
            whole: Group::of_one(TABLE_LOCAL, kind, own.clone()),
            own,
            mtu: None,
            cached: false,
        }
    }
}

fn kernel_route(prefix: [u8; 16], prefix_len: u8, iface: String, metric: u32) -> Route {
    Route {
        prefix,
        prefix_len,
        gateway: None,
        iface,
        metric,
        valid_deadline_ns: 0,
        protocol: RTPROT_KERNEL,
        pref: PREF_MEDIUM,
    }
}
