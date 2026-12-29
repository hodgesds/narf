// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`).

//! Next hops that cannot be used now: the device of a route is down or has no
//! carrier (`fib_sync_down_dev`, `fib_sync_up`), or the gateway of a default
//! route does not answer (`fib_select_default`).
//!
//! Devices and neighbours tell the routes when they change, so a lookup asks
//! neither.

use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::tcb_map::TcbChunks;

use super::{
    key, lookup_raw, table_lookup, Fib, FibAlias, Flow4, Gateway, Route, Scope, ROUTE_TABLE,
    TABLE_MAIN,
};
use crate::arp_cache;
use crate::iface::NetIfaceSnapshot;
use crate::ipv4::Ipv4Addr;
use crate::ipv6::ndp::{self, NeighState};
use crate::prefix_trie::PrefixTrie;

/// Whether some table has had more than one default route
/// (`tb->tb_num_default`): only then does the state of a gateway matter.
static SEVERAL_DEFAULTS: AtomicBool = AtomicBool::new(false);

/// Whether the gateway of `alias` has left all questions for its address
/// unanswered (NUD_FAILED). Lock order: the routes, then the neighbours.
fn is_silent(alias: &FibAlias) -> bool {
    let net_ns_id = alias.route.net_ns_id;
    alias.with_first(|iface, gateway| match gateway {
        Some(Gateway::V4(router)) => arp_cache::resolution_failed(iface, router.0),
        Some(Gateway::V6(router)) => {
            ndp::state_in(net_ns_id, iface, &router) == Some(NeighState::Failed)
        }
        None => false,
    })
}

/// A default route came to `place` in `table`: note what is known of its
/// gateway, and of that of the only one there was before.
pub(super) fn default_added(table: &mut PrefixTrie<FibAlias>, place: usize) {
    let Some(node) = table.find(key(Ipv4Addr::UNSPECIFIED), 0) else {
        return;
    };
    let held = table.items_mut(node);
    if held.len() < 2 {
        return;
    }
    SEVERAL_DEFAULTS.store(true, Ordering::Release);
    let fresh = if held.len() == 2 {
        0..2
    } else {
        place..place + 1
    };
    for at in fresh {
        held[at].silent = is_silent(&held[at]);
    }
}

/// The neighbour `router` of `iface` got an address, could not be resolved, or is
/// gone: note it at the default routes through it. Never under the lock of the
/// routes or of the neighbours.
pub(crate) fn gateway_changed(iface: &str, router: Gateway) {
    if !SEVERAL_DEFAULTS.load(Ordering::Acquire) {
        return;
    }
    let note = |fib: &mut Fib| {
        for_defaults(fib, |alias| {
            let through = Some(router);
            if alias.with_first(|dev, gateway| gateway == through && dev == iface) {
                alias.silent = is_silent(alias);
            }
        });
    };
    match crate::iface::net_ns_of(iface) {
        Some(net_ns_id) => {
            let fib = ROUTE_TABLE.of(net_ns_id);
            note(&mut fib.lock());
        }
        None => ROUTE_TABLE.for_each(note),
    }
}

/// Neighbours that did not answer were forgotten: routes through them may be
/// tried again.
pub(crate) fn gateways_forgotten() {
    if !SEVERAL_DEFAULTS.load(Ordering::Acquire) {
        return;
    }
    ROUTE_TABLE.for_each(|fib| {
        for_defaults(fib, |alias| {
            if alias.silent {
                alias.silent = is_silent(alias);
            }
        });
    });
}

/// Objects of namespace `net_ns_id` lead elsewhere: note what is known of the
/// gateways of the default routes through them.
pub(super) fn note_objects(net_ns_id: u64) {
    if !SEVERAL_DEFAULTS.load(Ordering::Acquire) {
        return;
    }
    let fib = ROUTE_TABLE.of(net_ns_id);
    for_defaults(&mut fib.lock(), |alias| {
        if alias.nh.is_some() {
            alias.silent = is_silent(alias);
        }
    });
}

/// Run `f` on the default routes of each table that has more than one.
fn for_defaults(fib: &mut Fib, mut f: impl FnMut(&mut FibAlias)) {
    for (_, table) in &mut fib.tables {
        let Some(node) = table.find(key(Ipv4Addr::UNSPECIFIED), 0) else {
            continue;
        };
        let held = table.items_mut(node);
        if held.len() > 1 {
            held.iter_mut().for_each(&mut f);
        }
    }
}

/// `fib_netdev_event`, NETDEV_DOWN: every route that is only out of `iface` goes
/// (`fib_disable_ip`: `fib_sync_down_dev`, `fib_flush`), but for those to
/// addresses of this host. Those to the prefixes of its addresses come back when
/// it is up ([`crate::ifaddr::device_up`]).
pub(crate) fn device_down(net_ns_id: u64, iface: &str) {
    super::redirect::forget(Some(net_ns_id), Some(iface), None);
    crate::ip_pmtu::forget_device(iface);
    let fib = ROUTE_TABLE.of(net_ns_id);
    let mut fib = fib.lock();
    fib.changed();
    fib.retain(|alias| {
        if alias.hops.is_empty() {
            !depends_on(alias, iface)
        } else {
            alias.device_gone(iface)
        }
    });
}

/// Whether the state of `iface` counts for `alias` (`fib_nh_scope` is not
/// RT_SCOPE_NOWHERE): an address of this host is reached without the device.
fn depends_on(alias: &FibAlias, iface: &str) -> bool {
    alias.route.iface == iface && alias.route.scope != Scope::Host
}

/// `fib_netdev_event`, NETDEV_CHANGE: note at the routes out of `iface` whether
/// it has carrier (`fib_sync_down_dev`, `fib_sync_up` with RTNH_F_LINKDOWN). A
/// route out of a device without is taken unless `ignore_routes_with_linkdown`
/// is set for the device.
pub(crate) fn carrier_changed(net_ns_id: u64, iface: &str, carrier: bool) {
    let fib = ROUTE_TABLE.of(net_ns_id);
    let mut fib = fib.lock();
    fib.changed();
    fib.retain(|alias| {
        alias.carrier_of(iface, carrier);
        if depends_on(alias, iface) {
            alias.linkdown = !carrier;
        }
        true
    });
}

/// A request gave `iface` an address: a device that is down has no route to its
/// prefix (`fib_add_ifaddr`), and one without carrier has a route that says so.
pub(crate) fn address_added(iface: &str) {
    let Some(dev) = crate::iface::lookup(iface) else {
        return;
    };
    if !dev.link_up {
        device_down(dev.net_ns_id, iface);
    } else if dev.no_carrier() {
        carrier_changed(dev.net_ns_id, iface, false);
    }
    recheck_device(&dev);
}

/// Routes out of a device that was as `read` were added: where it is not so any
/// more, do what its changes would have done to them. On Linux nothing can
/// change in between (rtnl).
pub(crate) fn recheck_device(read: &NetIfaceSnapshot) {
    let mut noted = (read.link_up, !read.no_carrier());
    while let Some(dev) = crate::iface::lookup(&read.name) {
        let now = (dev.link_up, !dev.no_carrier());
        if now == noted {
            return;
        }
        match (noted.0, now.0) {
            (true, false) => device_down(dev.net_ns_id, &dev.name),
            (false, true) => crate::ifaddr::device_up(dev.net_ns_id, &dev.name),
            _ => {}
        }
        carrier_changed(dev.net_ns_id, &dev.name, now.1);
        noted = now;
    }
}

/// `fib_check_nh_v4_gw`: the route to `gateway` for a new route of `table` and
/// `scope`: one to a destination on the link, or for a route to the link itself
/// one to this host. The table is asked first, then the rules' tables.
pub(crate) fn gateway_route(
    net_ns_id: u64,
    gateway: Ipv4Addr,
    oif: Option<&str>,
    table: u32,
    scope: Scope,
) -> Option<Route> {
    let flow = Flow4 {
        oif,
        onlink: true,
        any_carrier: true,
        ..Flow4::to(net_ns_id, gateway)
    };
    let own = || {
        let fib = ROUTE_TABLE.of(net_ns_id);
        let fib = fib.lock();
        let table = fib.table(table)?;
        let (node, at) = table_lookup(table, &flow)?;
        let found = &table.items(node)[at];
        found.errno().is_none().then(|| found.clone())
    };
    let found = if table == TABLE_MAIN { None } else { own() };
    found
        .and_then(|alias| alias.for_flow(&flow))
        .or_else(|| lookup_raw(&flow))
        .map(|alias| alias.route)
        .filter(|route| scope == Scope::Universe || route.scope == Scope::Host)
}

/// `fib_select_default`: of the default routes as good as the one at
/// `chosen`, the first whose gateway may answer. While none does, one after
/// the other is taken, so that each is asked again.
///
/// LINUX-GAP: `fib_detect_death` also passes by a gateway that is being asked
/// for its address, and lets one that is not NUD_REACHABLE take turns with the
/// others. On Linux that is a choice for new flows, since a socket keeps the
/// route it has (`sk_dst_cache`). Here most packets are looked up one by one,
/// so a gateway is used until it has failed.
pub(super) fn select_default(
    held: &mut TcbChunks<FibAlias>,
    chosen: usize,
    flow: &Flow4<'_>,
) -> usize {
    let scope = held[chosen].route.scope;
    let before = held[chosen].default_at;
    let (mut last_metric, mut last_tos) = (held[chosen].route.metric, 0);
    let mut order = -1;
    // The one to take, and the ones for when no gateway answers: the first
    // after the one taken last, or the first of all.
    let (mut good, mut next, mut first) = (None, None, None);
    for (at, alias) in held.iter().enumerate() {
        if !alias.serves_tos(flow.tos) || alias.unusable() {
            continue;
        }
        if alias.route.metric > last_metric && alias.tos == last_tos {
            if last_tos != 0 {
                continue;
            }
            break;
        }
        last_tos = alias.tos;
        last_metric = alias.route.metric;
        let direct = alias.with_first(|_, gateway| gateway.is_none());
        if alias.route.scope != scope || direct {
            continue;
        }
        if order < 0 && at != chosen {
            break;
        }
        order += 1;
        if !alias.silent {
            good = Some((at, order));
            break;
        }
        first = first.or(Some((at, order)));
        if order > before {
            next = next.or(Some((at, order)));
        }
    }
    let (at, order) = good.or(next).or(first).unwrap_or((chosen, -1));
    held[chosen].default_at = order;
    at
}
