// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv6/ip6_fib.c`,
// `net/ipv6/route.c`).

//! What RTM_NEWROUTE and RTM_DELROUTE do to the IPv6 routes, and routes to one
//! destination through several gateways.
//!
//! Routes of one prefix and metric that go through a gateway, and that no
//! advertisement gave, are siblings (`rt6_qualify_for_ecmp`): each packet takes
//! one of them by a hash of its flow, and rtnetlink shows them as one route.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::Ordering;

use narf_lib::errno::{EEXIST, ENOENT, ENOMEM, EPERM};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::narf_time::monotonic_ns;

use super::{
    forget_orphaned_redirects, insert_sorted, key, Fib6, NamespacedRoute, Oif, Route, ROUTES,
    ROUTE_MEMORY,
};
use crate::fib_rules::{RuleFlow, THIS_HOST};
use crate::multipath::Keys;
use crate::netlink_route::{NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
use crate::nexthop::Nexthop;
use crate::obj_memory::ObjMemory;
use crate::prefix_trie::{At, Place};
use crate::route::metrics::Metrics;
use crate::route::{RouteBy, TABLE_MAIN};

/// The routes an RTM_DELROUTE names (`struct fib6_config`).
#[derive(Copy, Clone, Debug)]
pub(crate) struct RouteKey<'a> {
    pub(crate) table: u32,
    pub(crate) prefix: [u8; 16],
    pub(crate) prefix_len: u8,
    /// `None` is any.
    pub(crate) iface: Option<&'a str>,
    pub(crate) gateway: Option<[u8; 16]>,
    /// 0 is any.
    pub(crate) metric: u32,
    /// 0 (RTPROT_UNSPEC) is any.
    pub(crate) protocol: u8,
}

impl RouteKey<'_> {
    /// The place of the first route of `held` that this names, but for those through
    /// an object ([`super::take_through_in`]).
    fn first(&self, held: &TcbChunks<NamespacedRoute>) -> Option<usize> {
        held.iter()
            .position(|r| r.nh.is_none() && self.names(&r.route))
    }

    /// Whether `r` is as this says, whatever the next hop.
    pub(super) fn fits(&self, r: &Route) -> bool {
        (self.metric == 0 || r.metric == self.metric)
            && (self.protocol == 0 || r.protocol == self.protocol)
    }

    pub(super) fn names(&self, r: &Route) -> bool {
        self.iface.is_none_or(|iface| r.iface == iface)
            && self.gateway.is_none_or(|gw| r.gateway == Some(gw))
            && self.fits(r)
    }
}

impl NamespacedRoute {
    /// `rt6_qualify_for_ecmp`.
    pub(super) fn shares(&self) -> bool {
        !self.learned && self.route.gateway.is_some()
    }
}

/// The routes of one prefix with `metric`, which are by metric.
fn of_metric(held: &TcbChunks<NamespacedRoute>, metric: u32) -> Range<usize> {
    held.partition_point(|r| r.route.metric < metric)
        ..held.partition_point(|r| r.route.metric <= metric)
}

/// What a route to insert has besides its next hop.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Share {
    /// Its type, `RTN_*`.
    pub(crate) kind: u8,
    /// Its share of the packets among its siblings.
    pub(crate) weight: u16,
    pub(crate) metrics: Metrics,
    /// `fib6_prefsrc`: the source of its packets where their sender names none.
    pub(crate) prefsrc: Option<[u8; 16]>,
}

/// A new route as the listeners are told of it.
#[derive(Clone, Debug)]
pub(crate) struct Added {
    /// The route, and its siblings after it.
    pub(crate) group: Group,
    /// The `nlmsg_flags`: NLM_F_REPLACE, or NLM_F_CREATE with NLM_F_EXCL for the first of
    /// its prefix and metric and with NLM_F_APPEND where that was asked for.
    pub(crate) flags: u16,
}

/// `fib6_add_rt2node`: add `route`, which has `share` besides its next hop, to
/// `table` as an RTM_NEWROUTE with `nlflags` asks.
///
/// Another route of the prefix and metric is `EEXIST` under NLM_F_EXCL, and one
/// to the same next hop always. NLM_F_REPLACE puts the new one in the place of
/// the first of its kind (through a gateway or not), else of the first, and all
/// siblings of that one go; with nothing to replace it is `ENOENT` unless
/// NLM_F_CREATE is set too. Without NLM_F_CREATE a route is still added. A
/// caller that may not change `any_iface` takes no route out of another device
/// away (`EPERM`). `ENOMEM` when the memory cgroup of the task has no room for it.
/// The message for the listeners is the caller's to send.
pub(crate) fn insert_share_in(
    net_ns_id: u64,
    table: u32,
    share: Share,
    route: Route,
    nlflags: u16,
    any_iface: bool,
) -> Result<Added, i32> {
    let entry = NamespacedRoute {
        kind: share.kind,
        weight: share.weight,
        metrics: share.metrics.into(),
        prefsrc: share.prefsrc,
        ..NamespacedRoute::new(net_ns_id, route, false)
    };
    insert(table, entry, nlflags, any_iface)
}

/// [`insert_share_in`] for a route that is made already.
pub(super) fn insert(
    table: u32,
    entry: NamespacedRoute,
    nlflags: u16,
    any_iface: bool,
) -> Result<Added, i32> {
    if entry.prefsrc.is_some() {
        super::SOURCED.store(true, Ordering::Release);
    }
    let memory = ObjMemory::take(ROUTE_MEMORY, ENOMEM as i32)?;
    let (net_ns_id, iface) = (entry.net_ns_id, entry.route.iface.clone());
    let linkdown = super::without_carrier(net_ns_id, &iface);
    let routes = ROUTES.of_mut(net_ns_id);
    let mut tables = routes.lock();
    let g = tables.new_table(table);
    let (prefix, len) = (entry.route.prefix, entry.route.prefix_len);
    let entry = NamespacedRoute {
        linkdown,
        _memory: memory,
        ..entry
    };
    let replace = nlflags & NLM_F_REPLACE != 0;
    let mut added = Added {
        group: Group::with(table, &entry, [Sibling::of(&entry)].into_iter().collect()),
        flags: NLM_F_CREATE | NLM_F_EXCL | (nlflags & NLM_F_APPEND),
    };
    let node = g.find(key(&entry.route.prefix), entry.route.prefix_len);
    let equals = node.map(|node| (node, of_metric(g.items(node), entry.route.metric)));
    if let Some((node, mut equals)) = equals.filter(|(_, equals)| !equals.is_empty()) {
        if nlflags & NLM_F_EXCL != 0 {
            return Err(EEXIST as i32);
        }
        if replace {
            replace_at(g, node, equals, entry, any_iface)?;
            crate::ipv6_stack::path_mtus_forget(net_ns_id, &prefix, len);
            tables.changed();
            drop(tables);
            super::recheck_carrier(net_ns_id, &iface, linkdown);
            forget_orphaned_redirects();
            added.flags = NLM_F_REPLACE;
            return Ok(added);
        }
        added.flags &= !NLM_F_EXCL;
        // `rt6_duplicate_nexthop`.
        let held = g.items_mut(node);
        if entry.shares() {
            let siblings = equals.clone().map(|at| &held[at]).filter(|r| r.shares());
            added.group.routes.extend(siblings.map(Sibling::of));
        }
        let twin = equals.find(|at| {
            let r = &held[*at];
            r.route.iface == entry.route.iface
                && r.route.gateway == entry.route.gateway
                && r.object_id() == entry.object_id()
        });
        if let Some(twin) = twin {
            held[twin].route.end_with(&entry.route);
            return Err(EEXIST as i32);
        }
    }
    if replace && nlflags & NLM_F_CREATE == 0 {
        return Err(ENOENT as i32);
    }
    insert_sorted(g, entry);
    crate::ipv6_stack::path_mtus_forget(net_ns_id, &prefix, len);
    tables.changed();
    drop(tables);
    super::recheck_carrier(net_ns_id, &iface, linkdown);
    Ok(added)
}

/// [`insert_share_in`] for a route without metrics.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn insert_in(
    net_ns_id: u64,
    table: u32,
    kind: u8,
    weight: u16,
    route: Route,
    nlflags: u16,
    any_iface: bool,
) -> Result<(), i32> {
    let share = Share {
        kind,
        weight,
        metrics: Metrics::default(),
        prefsrc: None,
    };
    insert_share_in(net_ns_id, table, share, route, nlflags, any_iface).map(|_| ())
}

/// Put `entry` in the place of one of `equals`, and take away the siblings of
/// the one that was there.
fn replace_at(
    routes: &mut Fib6,
    node: At,
    equals: Range<usize>,
    entry: NamespacedRoute,
    any_iface: bool,
) -> Result<(), i32> {
    let held = routes.items(node);
    let at = equals
        .clone()
        .find(|at| held[*at].shares() == entry.shares())
        .unwrap_or(equals.start);
    let siblings = held[at].shares();
    let goes = |i: usize| i == at || (siblings && held[i].shares());
    if !any_iface
        && equals
            .clone()
            .any(|i| goes(i) && held[i].route.iface != entry.route.iface)
    {
        return Err(EPERM as i32);
    }
    routes.items_mut(node)[at] = entry;
    if siblings {
        routes.retain_at(node, |i, r| i == at || !equals.contains(&i) || !r.shares());
    }
    Ok(())
}

/// `ip6_route_del`: remove the first route that `which` names, and its siblings
/// if it names no gateway: those out of the same device, or with `any_iface`
/// all. Returns what is gone, the first one before its siblings.
pub(crate) fn take_in(net_ns_id: u64, which: &RouteKey<'_>, any_iface: bool) -> Option<Group> {
    let routes = ROUTES.of(net_ns_id);
    let mut tables = routes.lock();
    let g = tables.table_mut(which.table)?;
    let node = g.find(key(&which.prefix), which.prefix_len)?;
    let held = g.items(node);
    let first = which.first(held)?;
    let siblings = which.gateway.is_none() && held[first].shares();
    let equals = of_metric(held, held[first].route.metric);
    let goes = |i: usize, r: &NamespacedRoute| {
        let sibling = siblings && equals.contains(&i) && r.shares();
        i == first || (sibling && (any_iface || which.iface == Some(r.route.iface.as_str())))
    };
    let around = (first..equals.end).chain(equals.start..first);
    let gone = around.map(|i| (i, &held[i])).filter(|&(i, r)| goes(i, r));
    let gone = gone.map(|(_, r)| Sibling::of(r)).collect();
    let gone = Group::with(which.table, &held[first], gone);
    g.retain_at(node, |i, r| !goes(i, r));
    crate::ipv6_stack::path_mtus_forget(net_ns_id, &which.prefix, which.prefix_len);
    tables.changed();
    drop(tables);
    forget_orphaned_redirects();
    Some(gone)
}

/// Whether [`take_in`] took one away.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn delete_in(net_ns_id: u64, which: &RouteKey<'_>, any_iface: bool) -> bool {
    take_in(net_ns_id, which, any_iface).is_some()
}

/// `ip6_route_mpath_notify`: `route` of the table `table` with its siblings after it, or
/// `from_first` with the first of them before the others.
pub(crate) fn siblings_of_in(
    net_ns_id: u64,
    table: u32,
    route: &Route,
    from_first: bool,
) -> Option<Group> {
    let routes = ROUTES.of(net_ns_id);
    let tables = routes.lock();
    let g = tables.table(table)?;
    let held = g.items(g.find(key(&route.prefix), route.prefix_len)?);
    let equals = of_metric(held, route.metric);
    let of = |i: &usize| {
        let r = &held[*i];
        r.shares()
            && (from_first || (r.route.iface == route.iface && r.route.gateway == route.gateway))
    };
    let at = equals.clone().find(of)?;
    let around = (at..equals.end).chain(equals.start..at);
    let siblings = around.map(|i| &held[i]).filter(|r| r.shares());
    Some(Group::with(
        table,
        &held[at],
        siblings.map(Sibling::of).collect(),
    ))
}

/// `rt6_remove_prefsrc`: `addr` is gone from a device, and the routes that prefer it as a
/// source prefer none if it is no address of this host for them any more.
pub(crate) fn forget_source_in(net_ns_id: u64, addr: &[u8; 16]) {
    if !super::SOURCED.load(Ordering::Acquire) {
        return;
    }
    let routes = ROUTES.of(net_ns_id);
    let mut tables = routes.lock();
    let mut any = false;
    for r in tables.iter_mut() {
        if r.nh.is_none()
            && r.prefsrc.as_ref() == Some(addr)
            && !crate::ipv6::addrs::is_local_for(net_ns_id, &r.route.iface, addr)
        {
            r.prefsrc = None;
            any = true;
        }
    }
    if any {
        tables.changed();
    }
}

/// The device of the first route that `which` names.
pub(crate) fn device_of_in(net_ns_id: u64, which: &RouteKey<'_>) -> Option<String> {
    let routes = ROUTES.of(net_ns_id);
    let tables = routes.lock();
    let g = tables.table(which.table)?;
    let held = g.items(g.find(key(&which.prefix), which.prefix_len)?);
    Some(held[which.first(held)?].route.iface.clone())
}

/// `ip6_route_check_nh` for a route of `table`: the device of the route to
/// `gateway`, out of `oif` if that is given; `None` when there is none, or it
/// leads through a gateway too. Another table than main is asked first, and
/// then those that the rules name, by the source that the new route prefers if it does
/// (`ip6_nh_lookup_table`).
pub(crate) fn gateway_device_in(
    net_ns_id: u64,
    table: u32,
    gateway: &[u8; 16],
    oif: Option<&str>,
    prefsrc: Option<[u8; 16]>,
) -> Option<String> {
    let routes = ROUTES.of(net_ns_id);
    let tables = routes.lock();
    if table != TABLE_MAIN {
        let found = tables.table(table).and_then(|g| on_link(g, gateway, oif));
        if let Some(Some(dev)) = found {
            return Some(dev);
        }
    }
    let flow = Flow6 {
        src: prefsrc.unwrap_or_default(),
        ..Flow6::default()
    };
    let found = tables.rules.lookup(
        || flow.for_rules(net_ns_id, gateway, oif),
        |id, _| on_link(tables.table(id)?, gateway, oif).map(Ok),
    );
    found?.ok()?
}

/// The device of the route to `gateway` in one table, `Some(None)` if it leads
/// through a gateway or refuses its packets.
fn on_link(g: &Fib6, gateway: &[u8; 16], oif: Option<&str>) -> Option<Option<String>> {
    let now = monotonic_ns();
    let mut up = g.longest(key(gateway));
    while let Some(node) = up {
        let found = g.items(node).iter().find(|r| {
            let deadline = r.route.valid_deadline_ns;
            !r.dead && (deadline == 0 || now < deadline) && oif.is_none_or(|oif| r.leaves_by(oif))
        });
        if let Some(r) = found {
            let named = oif.map_or(Oif::Any, Oif::Only);
            let way = r.taken(gateway, named, &Flow6::default());
            let direct = way.filter(|way| way.gateway.is_none() && r.errno().is_none());
            return Some(direct.map(|way| way.iface));
        }
        up = g.shorter(node);
    }
    None
}

impl Route {
    /// `fib6_add_rt2node` for a route that is there already: it ends when the same one that
    /// comes now does, unless it has no end.
    pub(super) fn end_with(&mut self, new: &Self) {
        if self.valid_deadline_ns != 0 {
            self.valid_deadline_ns = new.valid_deadline_ns;
        }
    }
}

/// The `nlmsg_flags` of the message about `route`, which the kernel is about to add to `g`
/// on its own ([`Added::flags`]).
pub(super) fn flags_of_new(g: &Fib6, route: &Route) -> u16 {
    let node = g.find(key(&route.prefix), route.prefix_len);
    match node.is_some_and(|node| !of_metric(g.items(node), route.metric).is_empty()) {
        true => NLM_F_CREATE,
        false => NLM_F_CREATE | NLM_F_EXCL,
    }
}

/// `addrconf_prefix_route`: `route` is one that the kernel makes for an address, which
/// stands beside those with another metric or out of another device. Returns the flags of
/// the message about it if it is new; one that is there keeps who made it.
pub(crate) fn add_own_in(net_ns_id: u64, route: Route) -> Option<u16> {
    let iface = route.iface.clone();
    let linkdown = super::without_carrier(net_ns_id, &iface);
    let flags;
    {
        let routes = ROUTES.of_mut(net_ns_id);
        let mut tables = routes.lock();
        let g = &mut tables.main;
        let twin = super::position(g, &route.prefix, route.prefix_len, |r| {
            r.route.iface == route.iface
                && r.route.metric == route.metric
                && r.route.gateway.is_none()
        });
        if let Some((node, at)) = twin {
            g.items_mut(node)[at].route.end_with(&route);
            return None;
        }
        flags = flags_of_new(g, &route);
        let entry = NamespacedRoute {
            linkdown,
            ..NamespacedRoute::new(net_ns_id, route, false)
        };
        insert_sorted(g, entry);
        tables.changed();
    }
    super::recheck_carrier(net_ns_id, &iface, linkdown);
    Some(flags)
}

/// The kernel's own route to the prefix of an address: the address is valid
/// until `deadline_ns` (0 is for ever), or with `None` gone
/// (`cleanup_prefix_route`).
pub(crate) fn own_prefix_route_in(net_ns_id: u64, own: &Route, deadline_ns: Option<u64>) {
    let routes = ROUTES.of(net_ns_id);
    let mut tables = routes.lock();
    let g = &mut tables.main;
    let found = super::position(g, &own.prefix, own.prefix_len, |r| {
        r.route.iface == own.iface
            && r.route.protocol == own.protocol
            && r.route.metric == own.metric
            && r.route.gateway == own.gateway
    });
    let Some((node, at)) = found else {
        return;
    };
    match deadline_ns {
        Some(deadline_ns) => g.items_mut(node)[at].route.valid_deadline_ns = deadline_ns,
        None => {
            g.remove(node, at);
            tables.changed();
        }
    }
}

/// `fib6_select_path`: the sibling of the route at `at` that packets with
/// `hash` (31 bits) take. One whose router is silent is not taken instead of
/// it, but for a router (`answering` is false).
pub(super) fn select_path(
    held: &TcbChunks<NamespacedRoute>,
    at: usize,
    hash: u32,
    answering: bool,
) -> usize {
    if !held[at].shares() {
        return at;
    }
    let equals = of_metric(held, held[at].route.metric);
    let siblings = || {
        let equals = equals.clone();
        equals.filter(move |i| held[*i].shares() && !held[*i].unusable())
    };
    let total: u64 = siblings().map(|i| u64::from(held[i].weight)).sum();
    let hash = u64::from(hash & 0x7fff_ffff);
    // `rt6_upper_bound_set`: each has as many of the hashes as its weight says.
    let mut upto = 0;
    let path = siblings().find(|i| {
        upto += u64::from(held[*i].weight);
        hash < ((upto << 31) + total / 2) / total
    });
    path.filter(|i| !answering || held[*i].silent_since.is_none())
        .unwrap_or(at)
}

/// What tells the packets to one destination apart (`struct flowi6`); all 0
/// where only the destination is known.
#[derive(Copy, Clone, Debug, Default)]
pub struct Flow6<'a> {
    /// The mark, the user and the traffic class.
    pub by: RouteBy,
    /// The device that packets came in from; empty for those of this host
    /// (`flowi6_iif`).
    pub iif: &'a str,
    /// All 0 while the sender has no source yet.
    pub src: [u8; 16],
    /// `flowlabel`, 20 bits.
    pub label: u32,
    /// The protocol, and the ports where it has some.
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// What the socket asks of a source while it has none (`rt6_srcprefs2flags`), see
    /// [`crate::ipv6::addrs::source_preferring`].
    pub prefs: u32,
    /// The packet itself if it came in, and for an ICMPv6 error from here the
    /// one that it is about: that goes the way of its flow (`mp_hash`).
    pub packet: Option<&'a [u8]>,
    /// `mp_hash`: with `net.ipv6.fib_multipath_hash_policy` 0, what chooses between equal
    /// routes instead of the rest; 0 for nothing.
    pub mp_hash: u32,
}

impl<'a> Flow6<'a> {
    /// What the rules ask of the packets, which go to `dst` and, if that is
    /// given, out of `oif`.
    pub(super) fn for_rules<'f>(
        &'f self,
        net_ns_id: u64,
        dst: &[u8; 16],
        oif: Option<&'f str>,
    ) -> RuleFlow<'f> {
        RuleFlow {
            net_ns_id,
            iif: if self.iif.is_empty() {
                THIS_HOST
            } else {
                self.iif
            },
            oif: oif.unwrap_or(""),
            mark: self.by.mark,
            uid: self.by.uid,
            tos: self.by.tos,
            label: self.label,
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
            src: key(&self.src),
            dst: key(dst),
            // `RT6_LOOKUP_F_HAS_SADDR`.
            sourceless: self.src == [0; 16],
        }
    }

    /// `packet`, whose IPv6 header is whole, as it came in from `iface`
    /// (`ip6_route_input`, `fib6_rules_early_flow_dissect`).
    pub(crate) fn received(iface: &'a str, packet: &'a [u8]) -> Self {
        let keys = Keys::dissect(packet).map_or_else(Keys::default, |(keys, _)| keys);
        Self {
            by: RouteBy {
                tos: (packet[0] << 4) | (packet[1] >> 4),
                ..RouteBy::default()
            },
            iif: iface,
            src: keys.src.to_be_bytes(),
            label: keys.label,
            proto: keys.proto,
            sport: keys.sport,
            dport: keys.dport,
            prefs: 0,
            packet: Some(packet),
            mp_hash: 0,
        }
    }

    /// `rt6_multipath_hash`, for the packets to `dst`.
    pub(super) fn multipath_hash(&self, net_ns_id: u64, dst: &[u8; 16]) -> u32 {
        if self.mp_hash != 0 && narf_lib::sysctl::multipath::hash_policy(net_ns_id, true).0 == 0 {
            return self.mp_hash;
        }
        let own = Keys {
            v6: true,
            src: key(&self.src),
            dst: key(dst),
            label: self.label,
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
        };
        crate::multipath::hash(net_ns_id, &own, self.packet)
    }
}

/// A route as rtnetlink shows it.
#[derive(Clone, Debug)]
pub(crate) struct Group {
    pub(crate) table: u32,
    /// `fib6_type`.
    pub(crate) kind: u8,
    /// Those of the first.
    pub(crate) metrics: Metrics,
    /// `fib6_prefsrc` of the first.
    pub(crate) prefsrc: Option<[u8; 16]>,
    /// The siblings, or the one route. In pieces, as they are listed with the
    /// tables locked.
    pub(crate) routes: TcbChunks<Sibling>,
    /// The object that has the next hops of the one route.
    pub(crate) nh: Option<TcbArc<Nexthop>>,
    /// Of the routes of that object the one with the highest number was added last.
    pub(crate) added: u64,
}

/// One of the routes that rtnetlink shows as one.
#[derive(Clone, Debug)]
pub(crate) struct Sibling {
    pub(crate) route: Route,
    pub(crate) weight: u16,
    /// RTNH_F_DEAD, RTNH_F_LINKDOWN.
    pub(crate) flags: u8,
}

impl Sibling {
    fn of(r: &NamespacedRoute) -> Self {
        Self {
            route: r.route.clone(),
            weight: r.weight,
            flags: r.flags(),
        }
    }
}

impl Group {
    /// `routes` of the table `table`, of which `first` is the first.
    fn with(table: u32, first: &NamespacedRoute, routes: TcbChunks<Sibling>) -> Self {
        Self {
            table,
            kind: first.kind,
            metrics: first.metrics.get(),
            prefsrc: first.prefsrc,
            routes,
            nh: first.nh.clone(),
            added: first.added,
        }
    }

    /// The route at `at` of `held` in the table `table`, with its siblings.
    pub(super) fn around(table: u32, held: &TcbChunks<NamespacedRoute>, at: usize) -> Self {
        let shares = held[at].shares();
        let equals = if shares {
            of_metric(held, held[at].route.metric)
        } else {
            at..at + 1
        };
        let siblings = equals.map(|at| &held[at]);
        let siblings = siblings.filter(|r| !shares || r.shares());
        Self::with(table, &held[at], siblings.map(Sibling::of).collect())
    }

    /// The route at `at` of `held` in the table `table`, with the siblings behind
    /// it. `None` if it is itself one of those of a route in front of it.
    fn beginning(table: u32, held: &TcbChunks<NamespacedRoute>, at: usize) -> Option<Self> {
        let first = &held[at];
        let equals = of_metric(held, first.route.metric);
        let shares = first.shares();
        if shares && (equals.start..at).any(|before| held[before].shares()) {
            return None;
        }
        let end = if shares { equals.end } else { at + 1 };
        let siblings = (at..end).map(|at| &held[at]);
        let siblings = siblings.filter(|r| !shares || r.shares());
        Some(Self::with(
            table,
            first,
            siblings.map(Sibling::of).collect(),
        ))
    }

    /// `r` of the table `table` without its siblings.
    pub(super) fn alone(table: u32, r: &NamespacedRoute) -> Self {
        Self {
            metrics: r.metrics.get(),
            prefsrc: r.prefsrc,
            nh: r.nh.clone(),
            added: r.added,
            ..Self::of_one(table, r.kind, r.route.clone())
        }
    }

    /// `route` alone.
    pub(crate) fn of_one(table: u32, kind: u8, route: Route) -> Self {
        let alone = Sibling {
            route,
            weight: 1,
            flags: 0,
        };
        Self {
            table,
            kind,
            metrics: Metrics::default(),
            prefsrc: None,
            routes: [alone].into_iter().collect(),
            nh: None,
            added: 0,
        }
    }
}

/// Every route as [`groups_from`] gives them.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn list_groups_in(net_ns_id: u64) -> Vec<Group> {
    let mut groups = Vec::new();
    let mut next = Some(Place::start_of(0));
    while let Some(place) = next {
        let (more, behind) = groups_from(net_ns_id, place, None);
        groups.extend(more.into_iter().map(|(_, group)| group));
        next = behind;
    }
    groups
}

/// The next few routes of `net_ns_id` from `place` on, of all tables or of `only`
/// one, as rtnetlink shows them: siblings together, the others each for itself, in
/// the order of [`super::list_all`]. Each comes with the place behind it. Then the
/// place to go on from; `None` behind the last (`fib6_dump_table`).
pub(crate) fn groups_from(
    net_ns_id: u64,
    mut place: Place,
    only: Option<u32>,
) -> (Vec<(Place, Group)>, Option<Place>) {
    /// So many groups are taken, and routes and tables looked at, with the lock
    /// held.
    const TAKEN: usize = 32;
    const LOOKED_AT: usize = 256;
    let tables = ROUTES.of(net_ns_id);
    let tables = tables.lock();
    let mut taken = Vec::with_capacity(TAKEN);
    let mut looked_at = 0;
    if let Some(only) = only.filter(|only| *only != place.table) {
        place = Place::start_of(only);
    }
    for (id, table) in tables.all() {
        if id < place.table || only.is_some_and(|only| only != id) {
            continue;
        }
        if id != place.table {
            place = Place::start_of(id);
        }
        let mut walk = table.inner_first_from(place);
        while walk.next().is_some() {
            if taken.len() == TAKEN || looked_at >= LOOKED_AT {
                return (taken, Some(place));
            }
            looked_at += 1;
            place = walk.place(id);
            let (node, at) = walk.at();
            if let Some(group) = Group::beginning(id, table.items(node), at) {
                taken.push((place, group));
            }
        }
        looked_at += 1;
    }
    (taken, None)
}
