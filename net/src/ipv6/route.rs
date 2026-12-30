// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 routing table — longest-prefix-match over `(prefix, len)` tuples
//! (Linux `net/ipv6/ip6_fib.c`, `net/ipv6/route.c`).
//!
//! References (public-only):
//! - RFC 8200 — Internet Protocol, Version 6 (IPv6) Specification.
//!   §3 (header), §4 (extension headers — Hop-by-Hop / Fragment).
//!   <https://datatracker.ietf.org/doc/html/rfc8200>
//! - RFC 4291 — IP Version 6 Addressing Architecture. §2.5.6 (link-local
//!   never routed past the originating link), §2.5.4 (global unicast
//!   format), §2.7 (multicast scoped routing).
//!   <https://datatracker.ietf.org/doc/html/rfc4291>
//! - RFC 4861 — Neighbor Discovery for IP version 6. §6.3.4 (default
//!   router list maintained from RA Router Lifetime), §6.3.5 (Prefix
//!   List from PIO).
//!   <https://datatracker.ietf.org/doc/html/rfc4861>
//!
//! - RFC 4191 — Default Router Preferences and More-Specific Routes.
//!   <https://datatracker.ietf.org/doc/html/rfc4191>
//!
//! Each namespace has a radix tree over address prefixes
//! ([`crate::prefix_trie`]), with the routes of one prefix by metric. A search
//! goes from the longest prefix that has the address to shorter ones, and ends
//! with the first group of routes that has one to use, so it takes no longer
//! when there are more routes elsewhere.
//!
//! Which tables a lookup reads, and in which order, the policy rules say
//! ([`crate::fib_rules`], `net/ipv6/fib6_rules.c`): by default local, then main,
//! where the kernel's own routes and those of advertisements are.
//!
//! Special cases:
//! - `fe80::/10`: always `Direct(iface)`. Link-local traffic is never
//!   forwarded; the scope-id (= iface name) is mandatory.
//! - `ff00::/8`: multicast; always `Direct(iface)` per the scope rules.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbVec};
use narf_lib::tcb_map::{TcbChunks, TcbSet};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6 as sysctl;
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};
use narf_scheduler::narf_time::monotonic_ns;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use super::addrs::AddrScope;
use super::exception::ExceptionTable;
use crate::fib_rules::{FibRule, RuleSet, Shown};
use crate::netlink_route::{Told6, NLM_F_REPLACE, RTM_DELROUTE, RTM_NEWROUTE, RTN_UNICAST};
use crate::obj_memory::ObjMemory;
use crate::per_net::PerNet;
use crate::prefix_trie::{At, PrefixTrie};
use crate::route::metrics::{Held, Metric, Metrics};
use crate::route::{refusal, refused, NoRoute, TABLE_LOCAL, TABLE_MAIN};
use crate::tcb_map::TcbMap;

mod change;
mod info;
pub(crate) mod mtu;
mod object;
mod query;

pub use change::Flow6;
pub(crate) use change::{
    add_own_in, device_of_in, forget_source_in, gateway_device_in, groups_from, insert_share_in,
    own_prefix_route_in, siblings_of_in, take_in, Added, Group, RouteKey, Share,
};
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) use change::{delete_in, insert_in, list_groups_in};
pub(crate) use info::learn_info_in;
pub(crate) use object::{
    any_through, forget_objects, insert_via_in, objects_changed, take_objects, take_through_in,
    tell_gone,
};
pub use query::{hop_limit_in, packet_metrics_in, source_in};
pub(crate) use query::{metrics_in, preferred_source_in, taken_in};

/// Next-hop classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NextHop {
    /// Destination is on-link — send directly via the iface.
    Direct(String),
    /// Destination is off-link — send to `gateway` via `iface`.
    Gateway { iface: String, gateway: [u8; 16] },
    /// No route — drop and let the upper layer surface ENETUNREACH.
    Unreachable,
}

/// A routing entry.
#[derive(Clone, Debug)]
pub struct Route {
    pub prefix: [u8; 16],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 16]>,
    pub iface: String,
    /// Metric — smaller is preferred when prefix_len ties.
    pub metric: u32,
    /// Deadline (monotonic-ns) past which the route is dropped. 0 =
    /// never expires (e.g. statically configured connected routes).
    pub valid_deadline_ns: u64,
    /// `fib6_protocol`, reported as `rtm_protocol`: RTPROT_KERNEL for the
    /// kernel's own routes, RTPROT_RA for an RA's default router, and what
    /// an RTM_NEWROUTE asked for (RTPROT_BOOT when it named none).
    pub protocol: u8,
    /// RFC 4191 router preference (`RTF_PREF`, reported as RTA_PREF):
    /// [`PREF_MEDIUM`], [`PREF_HIGH`] or [`PREF_LOW`].
    pub pref: u8,
}

/// `RTPROT_KERNEL`.
pub const RTPROT_KERNEL: u8 = 2;
/// `RTPROT_BOOT`: an RTM_NEWROUTE that named no protocol.
pub const RTPROT_BOOT: u8 = 3;
/// `RTPROT_RA`: installed from a Router Advertisement.
pub const RTPROT_RA: u8 = 9;
/// `ICMPV6_ROUTER_PREF_MEDIUM`.
pub const PREF_MEDIUM: u8 = 0;
/// `ICMPV6_ROUTER_PREF_HIGH`.
pub const PREF_HIGH: u8 = 1;
/// `ICMPV6_ROUTER_PREF_LOW`.
pub const PREF_LOW: u8 = 3;

/// The default routers, as many on-link prefixes and as many prefixes behind routers, one
/// interface keeps from Router Advertisements at least. It is `max_addresses`' default: an
/// interface takes an address from no more prefixes than that, and one that
/// may have more addresses keeps more of these ([`learned_limit`]).
///
/// LINUX-GAP: Linux has no such limit, and any station on the link can
/// advertise as many as it likes.
pub const MAX_LEARNED: usize = 16;

/// `router_probe_interval` of `iface`: how long after it left a question unanswered a
/// router is asked again, if a packet would have gone to it.
pub(super) fn router_probe_ns(net_ns_id: u64, iface: &str) -> u64 {
    let seconds = sysctl::device_in(net_ns_id, iface, sysctl::Key::RtrProbeInterval);
    u64::try_from(seconds)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
}

#[derive(Clone, Debug)]
struct NamespacedRoute {
    net_ns_id: u64,
    route: Route,
    /// `fib6_type`, an `RTN_*`. A route that refuses its packets
    /// ([`refusal`]) is one out of lo (`RTF_REJECT`).
    kind: u8,
    /// `fib_nh_weight`: its share of the flows among its siblings, 1 to 256.
    weight: u16,
    /// From a Router Advertisement (`RTF_ADDRCONF`). Another advertisement
    /// changes or removes it, and changes no route that is not one.
    learned: bool,
    /// When the gateway last left a question for its address unanswered, or
    /// was asked again; `None` once it has answered (`NUD_FAILED`).
    silent_since: Option<u64>,
    /// [`ask_silent_routers`] is to ask the gateway again.
    ask: bool,
    /// RTNH_F_DEAD: the device is down. A sibling stays so while another one is
    /// not (`fib6_ifdown`).
    dead: bool,
    /// RTNH_F_LINKDOWN: the device has no carrier.
    linkdown: bool,
    /// `fib6_metrics`.
    metrics: Held,
    /// `fib6_prefsrc`: the source of its packets where their sender names none.
    prefsrc: Option<[u8; 16]>,
    /// The object that has the next hops (`f6i->nh`): `route` has then no device and
    /// no gateway.
    nh: Option<TcbArc<crate::nexthop::Nexthop>>,
    /// Its place in the list of the routes of that object (`f6i_list`), where the one
    /// with the highest number is the first; 0 without one.
    added: u64,
    /// `fib6_node_kmem` is SLAB_ACCOUNT. Empty for a route of the kernel's own.
    _memory: ObjMemory,
}

/// What a route of its own prefix takes.
pub(super) const ROUTE_MEMORY: usize = Fib6::NODE + size_of::<NamespacedRoute>();

impl NamespacedRoute {
    fn new(net_ns_id: u64, route: Route, learned: bool) -> Self {
        Self {
            net_ns_id,
            route,
            kind: RTN_UNICAST,
            weight: 1,
            learned,
            silent_since: None,
            ask: false,
            dead: false,
            linkdown: false,
            metrics: Held::default(),
            prefsrc: None,
            nh: None,
            added: 0,
            _memory: ObjMemory::default(),
        }
    }

    /// Whether no packet takes it now (`rt6_is_dead`): its device is down, or has
    /// no carrier where such routes are ignored.
    fn unusable(&self) -> bool {
        self.dead || (self.linkdown && sysctl::ignores_routes_with_linkdown(&self.route.iface))
    }

    /// `fib_nexthop_info`: RTNH_F_DEAD and RTNH_F_LINKDOWN as rtnetlink shows them.
    fn flags(&self) -> u8 {
        let linkdown = self.dead || self.linkdown;
        u8::from(self.unusable()) | (u8::from(linkdown) << 4)
    }

    /// `fib6_rule_suppress` and `fib6_rule_saddr`: whether `rule` leaves this
    /// route to `dst` to a packet of `flow`.
    fn may_serve(&self, rule: &FibRule, dst: &[u8; 16], oif: Oif<'_>, flow: &Flow6<'_>) -> bool {
        let Some(route) = self.would_take(dst, oif, flow) else {
            return false;
        };
        if rule.suppresses(route.prefix_len, &route.iface) {
            return false;
        }
        if !rule.finds_source() || flow.src != [0; 16] {
            return true;
        }
        super::addrs::source_preferring(self.net_ns_id, &route.iface, dst, flow.prefs)
            .is_some_and(|source| rule.has_source(key(&source)))
    }

    fn goes_through(&self, net_ns_id: u64, iface: &str, gateway: &[u8; 16]) -> bool {
        self.net_ns_id == net_ns_id
            && self.route.iface == iface
            && self.route.gateway.as_ref() == Some(gateway)
    }

    /// The route an advertisement of `prefix/prefix_len` through `gateway`
    /// installed (`addrconf_get_prefix_route`, `rt6_get_dflt_router`).
    fn is_learned(
        &self,
        net_ns_id: u64,
        prefix: &[u8; 16],
        prefix_len: u8,
        iface: &str,
        gateway: Option<[u8; 16]>,
    ) -> bool {
        self.learned
            && self.net_ns_id == net_ns_id
            && &self.route.prefix == prefix
            && self.route.prefix_len == prefix_len
            && self.route.iface == iface
            && self.route.gateway == gateway
    }
}

type Fib6 = PrefixTrie<NamespacedRoute>;

/// `fib6_rules_net_init`: the priority and the table of each rule.
const DEFAULT_RULES: &[(u32, u32)] = &[(0, TABLE_LOCAL), (32_766, TABLE_MAIN)];

/// The routes of a namespace.
#[derive(Clone, Debug)]
struct Tables {
    /// RT6_TABLE_MAIN: the kernel's own routes and those that advertisements
    /// gave go here (RT6_TABLE_DFLT, RT6_TABLE_PREFIX).
    main: Fib6,
    /// The other tables by their number.
    others: TcbMap<u32, Fib6>,
    /// Which of them a packet is looked up in (`net->ipv6.fib6_rules_ops`).
    rules: RuleSet,
    /// `RT6_TABLE_HAS_DFLT_ROUTER` of the main table: a default router was advertised
    /// since the namespace became a router.
    default_router: bool,
    /// `net->ipv6.fib6_sernum`.
    changes: u64,
}

/// Where a route is: its table, and its place there.
type Place = (u32, At, usize);

impl Default for Tables {
    fn default() -> Self {
        Self::new()
    }
}

impl Tables {
    const fn new() -> Self {
        Self {
            main: PrefixTrie::new(),
            others: TcbMap::new(),
            rules: RuleSet::new(DEFAULT_RULES),
            default_router: false,
            changes: 0,
        }
    }

    /// `fib6_update_sernum`, `rt_genid_bump_ipv6`: whoever keeps a way that it has looked up
    /// looks it up again.
    fn changed(&mut self) {
        self.changes += 1;
        CHANGES.fetch_add(1, Ordering::Release);
    }

    /// `fib6_get_table`.
    fn table(&self, id: u32) -> Option<&Fib6> {
        if id == TABLE_MAIN {
            return Some(&self.main);
        }
        self.others.get(&id)
    }

    fn table_mut(&mut self, id: u32) -> Option<&mut Fib6> {
        if id == TABLE_MAIN {
            return Some(&mut self.main);
        }
        self.others.get_mut(&id)
    }

    /// `fib6_new_table`. One that had a route stays, while there are few.
    fn new_table(&mut self, id: u32) -> &mut Fib6 {
        /// So many are kept although they may have no route any more, and those
        /// that a rule names always. The others go each time that there are twice as
        /// many, so that a request seldom looks at all of them.
        const KEPT: usize = 256;
        if id == TABLE_MAIN {
            return &mut self.main;
        }
        let count = self.others.len();
        if count >= KEPT && count.is_power_of_two() && self.table(id).is_none() {
            let named = self.rules.named_tables();
            self.others
                .retain(|id, table| table.len() != 0 || named.binary_search(id).is_ok());
        }
        self.others.entry(id).or_default()
    }

    /// The tables by their number.
    fn all(&self) -> impl Iterator<Item = (u32, &Fib6)> {
        let before = self.others.range(..TABLE_MAIN);
        let after = self.others.range(TABLE_MAIN..);
        before
            .chain(core::iter::once((&TABLE_MAIN, &self.main)))
            .chain(after)
            .map(|(id, table)| (*id, table))
    }

    fn all_mut(&mut self) -> impl Iterator<Item = &mut Fib6> {
        core::iter::once(&mut self.main).chain(self.others.values_mut())
    }

    /// Every route of every table.
    fn iter_mut(&mut self) -> impl Iterator<Item = &mut NamespacedRoute> {
        self.all_mut().flat_map(|table| table.iter_mut())
    }

    /// The routes as Linux lists them: the tables by their number, and in each
    /// of them a prefix after those within it (`fib6_walk`).
    fn routes(&self) -> impl Iterator<Item = &NamespacedRoute> {
        self.all().flat_map(|(_, table)| table.inner_first())
    }

    fn len(&self) -> usize {
        self.all().map(|(_, table)| table.len()).sum()
    }

    /// `fib6_rule_lookup`: the place of the route to `dst` in the first table,
    /// in the order of the rules, that has one, or the errno of the rule that
    /// refuses the packets. With [`Oif::First`], a route out of another device is
    /// taken only if none of these tables has one out of that.
    fn lookup(
        &mut self,
        net_ns_id: u64,
        dst: &[u8; 16],
        oif: Oif<'_>,
        flow: &Flow6<'_>,
        ask: &mut bool,
    ) -> Option<Result<Place, i32>> {
        let Self {
            main,
            others,
            rules,
            default_router: _,
            changes: _,
        } = self;
        let mut elsewhere: Option<Result<Place, i32>> = None;
        let found = rules.lookup(
            || flow.for_rules(net_ns_id, dst, oif.name()),
            |id, rule| {
                let table = if id == TABLE_MAIN {
                    &mut *main
                } else {
                    others.get_mut(&id)?
                };
                let (node, at) = pol_route(net_ns_id, table, dst, oif, flow, ask)?;
                let found = &table.items(node)[at];
                let answer = match found.errno() {
                    Some(errno) => refused(errno)?,
                    None if rule.is_some_and(|rule| !found.may_serve(rule, dst, oif, flow)) => {
                        return None;
                    }
                    None => Ok((id, node, at)),
                };
                if matches!(oif, Oif::First(name) if !found.leaves_by(name)) {
                    elsewhere.get_or_insert(answer);
                    return None;
                }
                Some(answer)
            },
        );
        found.or(elsewhere)
    }
}

static ROUTES: PerNet<Tables> = PerNet::new(Tables::new());

/// How often the ways of any namespace have changed, as in [`crate::route::changes`].
static CHANGES: AtomicU64 = AtomicU64::new(0);

/// See [`CHANGES`].
pub(crate) fn changes() -> u64 {
    CHANGES.load(Ordering::Acquire)
}

/// `rt6_get_cookie`: another number than before if a way that was looked up in namespace
/// `net_ns_id` may be another one now.
pub(crate) fn changes_in(net_ns_id: u64) -> u64 {
    ROUTES.of(net_ns_id).lock().changes
}

/// Something that ways depend on has changed in namespace `net_ns_id`.
pub(crate) fn cache_flush(net_ns_id: u64) {
    ROUTES.of(net_ns_id).lock().changed();
}
/// Whether a route has ever preferred a source: until then none is looked for.
static SOURCED: AtomicBool = AtomicBool::new(false);

/// Whether some route's gateway may be silent: an answer looks for its routes
/// only then.
static SILENT: AtomicBool = AtomicBool::new(false);

/// `addr` as a [`PrefixTrie`] key.
fn key(addr: &[u8; 16]) -> u128 {
    u128::from_be_bytes(*addr)
}

/// `net.ipv6.route.gc_interval`: a redirect that no packet has used for this long is
/// forgotten (`fib6_run_gc`, `rt6_age_examine_exception`).
fn redirect_idle_ns(net_ns_id: u64) -> u64 {
    net6::seconds_ns(net_ns_id, NetKey::RouteGcInterval)
}

/// A better first hop for one destination (`rt6_do_redirect`).
#[derive(Clone, Debug)]
struct Redirect {
    iface: String,
    /// The gateway of the route the redirect belongs to: packets that would
    /// go to another one are not redirected.
    router: [u8; 16],
    /// The neighbour to send to; the destination itself when it is on-link.
    target: [u8; 16],
    used_ns: u64,
}

impl Redirect {
    /// `rt6_age_examine_exception`.
    fn in_use(&self, now_ns: u64, idle_ns: u64) -> bool {
        now_ns.saturating_sub(self.used_ns) < idle_ns
    }
}

/// The routers whose redirects for one destination are kept at once; a
/// further one replaces the oldest.
const MAX_REDIRECTORS: usize = 4;

// Lock order: never held together with `ROUTES`.
static REDIRECTS: IrqSafeSpinLock<ExceptionTable<TcbVec<Redirect>>> =
    IrqSafeSpinLock::new(ExceptionTable::new());
/// Whether `REDIRECTS` holds anything: a lookup takes its lock only then.
static REDIRECTED: AtomicBool = AtomicBool::new(false);

fn iface_namespace(iface: &str) -> u64 {
    crate::iface::lookup(iface)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0)
}

/// Install a route in the main table, replacing any existing entry with the
/// same `(prefix, prefix_len, iface)`.
pub fn add(route: Route) {
    add_in(iface_namespace(&route.iface), route);
}

pub fn add_in(net_ns_id: u64, route: Route) {
    let iface = route.iface.clone();
    let linkdown = without_carrier(net_ns_id, &iface);
    let routes = ROUTES.of_mut(net_ns_id);
    let mut g = routes.lock();
    let _ = remove_from(&mut g.main, &route.prefix, route.prefix_len, |r| {
        r.route.iface == route.iface
    });
    let entry = NamespacedRoute {
        linkdown,
        ..NamespacedRoute::new(net_ns_id, route, false)
    };
    insert_sorted(&mut g.main, entry);
    g.changed();
    drop(g);
    recheck_carrier(net_ns_id, &iface, linkdown);
    forget_orphaned_redirects();
}

/// Whether `iface` has no carrier (`!netif_carrier_ok`).
#[inline(never)]
fn without_carrier(net_ns_id: u64, iface: &str) -> bool {
    crate::iface::lookup_in(net_ns_id, iface).is_some_and(|dev| dev.no_carrier())
}

/// A route out of `iface` was added as one of a device that was so: where it is
/// not any more, the routes hear of it. On Linux nothing can change in between
/// (rtnl).
fn recheck_carrier(net_ns_id: u64, iface: &str, linkdown: bool) {
    let now = without_carrier(net_ns_id, iface);
    if now != linkdown {
        carrier_changed(net_ns_id, iface, !now);
    }
}

/// `rt6_sync_up` and `rt6_sync_down_dev` for NETDEV_CHANGE: note at the routes out
/// of `iface` whether it has carrier. Those out of a device without are used all
/// the same unless its `ignore_routes_with_linkdown` is set.
pub(crate) fn carrier_changed(net_ns_id: u64, iface: &str, carrier: bool) {
    let routes = ROUTES.of(net_ns_id);
    let mut tables = routes.lock();
    for r in tables.iter_mut().filter(|r| r.route.iface == iface) {
        r.linkdown = !carrier;
    }
    tables.changed();
}

/// Add `entry` behind the routes of its prefix that are as good: they are by
/// metric ascending (`fib6_add_rt2node`).
fn insert_sorted(routes: &mut Fib6, entry: NamespacedRoute) {
    let (prefix, len, metric) = (
        key(&entry.route.prefix),
        entry.route.prefix_len,
        entry.route.metric,
    );
    routes.insert(prefix, len, entry, |held| {
        held.partition_point(|r| r.route.metric <= metric)
    });
}

/// The place of the first route to exactly `prefix/len` for which `f` holds.
fn position(
    routes: &Fib6,
    prefix: &[u8; 16],
    len: u8,
    f: impl Fn(&NamespacedRoute) -> bool,
) -> Option<(At, usize)> {
    let node = routes.find(key(prefix), len)?;
    let at = routes
        .items(node)
        .iter()
        .position(|r| r.route.prefix == *prefix && f(r))?;
    Some((node, at))
}

/// Remove the routes to exactly `prefix/len` for which `gone` holds. Returns
/// whether there was one.
fn remove_from(
    routes: &mut Fib6,
    prefix: &[u8; 16],
    len: u8,
    gone: impl Fn(&NamespacedRoute) -> bool,
) -> bool {
    let Some(node) = routes.find(key(prefix), len) else {
        return false;
    };
    let before = routes.len();
    routes.retain_at(node, |_, r| r.route.prefix != *prefix || !gone(r));
    routes.len() != before
}

/// How many default routers, on-link prefixes, and prefixes behind routers `iface` keeps
/// from advertisements: as many as it takes addresses (`max_addresses`, where 0 is
/// no limit), and never less than [`MAX_LEARNED`].
fn learned_limit(iface: &str) -> usize {
    match usize::try_from(sysctl::max_addresses(iface)) {
        Ok(0) => usize::MAX,
        Ok(n) => n.max(MAX_LEARNED),
        Err(_) => MAX_LEARNED,
    }
}

/// Install or refresh a route a Router Advertisement gave. It stands beside
/// a configured route to the same prefix instead of replacing it. Returns
/// false, and installs nothing, when the interface has [`learned_limit`] of
/// its kind (default routers or on-link prefixes) already. The listeners are told of a
/// new one, and of another preference; one with another metric takes the place of it.
pub(crate) fn learn_in(net_ns_id: u64, route: Route) -> bool {
    let limit = learned_limit(&route.iface);
    let replaced;
    let flags;
    {
        let routes = ROUTES.of_mut(net_ns_id);
        let mut tables = routes.lock();
        let g = &mut tables.main;
        let known = position(g, &route.prefix, route.prefix_len, |r| {
            r.is_learned(
                net_ns_id,
                &route.prefix,
                route.prefix_len,
                &route.iface,
                route.gateway,
            )
        });
        let same = known.filter(|(node, at)| g.items(*node)[*at].route.metric == route.metric);
        if let Some((node, at)) = same {
            let r = &mut g.items_mut(node)[at];
            r.route.valid_deadline_ns = route.valid_deadline_ns;
            let old = core::mem::replace(&mut r.route.pref, route.pref);
            if old != route.pref {
                tables.changed();
            }
            drop(tables);
            if old != route.pref {
                let told = Told6::with_flags(RTM_NEWROUTE, NLM_F_REPLACE);
                tell(net_ns_id, told, route);
            }
            return true;
        }
        replaced = known.map(|(node, at)| g.items(node)[at].route.clone());
        if known.is_some() {
            remove_from(g, &route.prefix, route.prefix_len, |r| {
                let (prefix, len) = (&route.prefix, route.prefix_len);
                r.is_learned(net_ns_id, prefix, len, &route.iface, route.gateway)
            });
        }
        let held = g
            .inner_first()
            .filter(|r| {
                r.learned
                    && r.route.iface == route.iface
                    && info::kind(&r.route) == info::kind(&route)
            })
            .count();
        if held >= limit {
            return false;
        }
        flags = change::flags_of_new(g, &route);
        insert_sorted(g, NamespacedRoute::new(net_ns_id, route.clone(), true));
        tables.changed();
    }
    if let Some(replaced) = replaced {
        tell(net_ns_id, Told6::of(RTM_DELROUTE), replaced);
    }
    tell(net_ns_id, Told6::with_flags(RTM_NEWROUTE, flags), route);
    super::timer::arm_gc();
    true
}

/// `inet6_rt_notify` for a route that a router advertised.
fn tell(net_ns_id: u64, told: Told6, route: Route) {
    let group = Group::of_one(TABLE_MAIN, RTN_UNICAST, route);
    crate::netlink_route::rtmsg_routes6(net_ns_id, told, &[group]);
}

/// The neighbours `failed` did not answer. A route through one is used only
/// while there is no other (`rt6_check_neigh`), and a redirect to one ends.
pub(crate) fn neighbours_failed(mut failed: Vec<super::ndp::FailedNeigh>) {
    if failed.is_empty() {
        return;
    }
    failed.sort_unstable();
    // `ip_neigh_gw6`: it may be the router of IPv4 routes too.
    for (_, iface, router) in &failed {
        crate::route::gateway_changed(iface, crate::route::Gateway::V6(*router));
    }
    let has_failed = |net_ns_id: u64, iface: &str, ip: &[u8; 16]| {
        failed
            .binary_search_by(|(ns, name, addr)| {
                (*ns, name.as_str(), addr).cmp(&(net_ns_id, iface, ip))
            })
            .is_ok()
    };
    let now = monotonic_ns();
    let silent = object::silent_routers();
    ROUTES.for_each(|routes| {
        let mut found = object::note_silence(routes, &silent, &failed, now);
        for r in routes.iter_mut() {
            let gateway = r.route.gateway.as_ref();
            if gateway.is_some_and(|gateway| has_failed(r.net_ns_id, &r.route.iface, gateway)) {
                r.silent_since = Some(now);
                SILENT.store(true, Ordering::Release);
                found = true;
            }
        }
        // `ip6_link_failure`: there may be another router.
        if found {
            routes.changed();
        }
    });
    forget_redirects(|ns, _, r| has_failed(ns, &r.iface, &r.target));
}

/// The neighbour `gateway` has an address: routes through it are as good as
/// others again.
pub(crate) fn neighbour_answered(net_ns_id: u64, iface: &str, gateway: &[u8; 16]) {
    crate::route::gateway_changed(iface, crate::route::Gateway::V6(*gateway));
    if !SILENT.load(Ordering::Acquire) {
        return;
    }
    let silent = object::silent_routers();
    let routes = ROUTES.of(net_ns_id);
    let mut routes = routes.lock();
    object::note_silence(&mut routes, &silent, &[], monotonic_ns());
    for r in routes.iter_mut() {
        if r.silent_since.is_some() && r.goes_through(net_ns_id, iface, gateway) {
            r.silent_since = None;
            r.ask = false;
        }
    }
}

static ASK_WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(ask_silent_routers), false);

/// Have the routers asked that a lookup marked: asking looks for a route itself,
/// and the caller may hold locks.
fn ask_soon() {
    // SAFETY: the delayed work is a static.
    unsafe { workqueue::queue_delayed_work(workqueue::system_power_efficient_wq(), &ASK_WORK, 1) };
}

/// `rt6_probe_deferred`: ask the routers a lookup marked for their address.
fn ask_silent_routers(_: WorkRef) {
    let mut routers = object::Ways::default();
    ROUTES.for_each(|routes| {
        for r in routes.iter_mut().filter(|r| r.ask) {
            r.ask = false;
            routers.note(r);
        }
    });
    // Of an object with several routers each is asked by the interval of its own device.
    let due = super::ndp::to_ask_again();
    for (net_ns_id, iface, gateway) in routers.sorted(&due) {
        if let Some(source) = super::addrs::pick_source_in(net_ns_id, &iface, &gateway) {
            crate::ipv6_stack::start_neighbor_resolution(net_ns_id, &iface, source, gateway);
        }
    }
}

/// `rt6_clean_tohost`: the neighbour `addr` is a router no longer. The default
/// route it advertised ends, and so does every redirect to it as a router.
pub(crate) fn clean_tohost_in(net_ns_id: u64, iface: &str, addr: &[u8; 16]) {
    let told = Told6::of(RTM_DELROUTE);
    forget_learned_in(net_ns_id, &[0; 16], 0, iface, Some(*addr), told);
    forget_redirects(|ns, dst, r| {
        ns == net_ns_id && r.iface == iface && &r.target == addr && dst != addr
    });
}

/// `rt6_add_dflt_router`: a router of the namespace has advertised itself.
pub(crate) fn has_default_router(net_ns_id: u64) {
    ROUTES.of_mut(net_ns_id).lock().default_router = true;
}

/// `__rt6_purge_dflt_routers`: remove what routers advertised, their prefixes too, except
/// for the routes of a device that still `listens` to them. Nothing goes unless one of them
/// was a default router.
pub(crate) fn purge_learned_in(net_ns_id: u64, listens: impl Fn(&str) -> bool) {
    let mut deaf: Vec<String> = {
        let routes = ROUTES.of(net_ns_id);
        let mut tables = routes.lock();
        if !core::mem::take(&mut tables.default_router) {
            return;
        }
        let learned = tables.main.inner_first().filter(|r| r.learned);
        learned.map(|r| r.route.iface.clone()).collect()
    };
    deaf.sort_unstable();
    deaf.dedup();
    deaf.retain(|iface| !listens(iface));
    let gone = {
        let routes = ROUTES.of(net_ns_id);
        let mut tables = routes.lock();
        let mut gone = Vec::new();
        tables.main.retain(|r| {
            let stays = !r.learned || deaf.binary_search(&r.route.iface).is_err();
            if !stays {
                gone.push(r.route.clone());
            }
            stays
        });
        tables.changed();
        gone
    };
    for route in gone {
        tell(net_ns_id, Told6::of(RTM_DELROUTE), route);
    }
    forget_orphaned_redirects();
}

/// Remove the route [`learn_in`] installed, and what its router redirected:
/// its router or prefix was advertised with a lifetime of 0 ([`Told6::withdrawn`]), or its
/// router is none any more. The listeners hear what `told` says.
pub(crate) fn forget_learned_in(
    net_ns_id: u64,
    prefix: &[u8; 16],
    prefix_len: u8,
    iface: &str,
    gateway: Option<[u8; 16]>,
    told: Told6,
) {
    let is_it = |r: &NamespacedRoute| r.is_learned(net_ns_id, prefix, prefix_len, iface, gateway);
    let gone = {
        let routes = ROUTES.of(net_ns_id);
        let mut tables = routes.lock();
        let g = &mut tables.main;
        let known = position(g, prefix, prefix_len, is_it);
        let gone = known.map(|(node, at)| g.items(node)[at].route.clone());
        remove_from(g, prefix, prefix_len, is_it);
        if gone.is_some() {
            crate::ipv6_stack::path_mtus_forget(net_ns_id, prefix, prefix_len);
            tables.changed();
        }
        gone
    };
    if let Some(gone) = gone {
        tell(net_ns_id, told, gone);
    }
    forget_orphaned_redirects();
}

/// Remove a route of the main table by `(prefix, prefix_len, iface)`. Returns
/// true iff a matching entry existed.
pub fn remove(prefix: &[u8; 16], prefix_len: u8, iface: &str) -> bool {
    remove_in(iface_namespace(iface), prefix, prefix_len, iface)
}

pub fn remove_in(net_ns_id: u64, prefix: &[u8; 16], prefix_len: u8, iface: &str) -> bool {
    let routes = ROUTES.of(net_ns_id);
    let removed = remove_from(&mut routes.lock().main, prefix, prefix_len, |r| {
        r.route.iface == iface
    });
    if removed {
        crate::ipv6_stack::path_mtus_forget(net_ns_id, prefix, prefix_len);
        cache_flush(net_ns_id);
        forget_orphaned_redirects();
    }
    removed
}

/// Snapshot every route, as Linux lists them: the tables by their number, and
/// in each of them a prefix after those within it, and otherwise by address, so
/// that the default route is last (`fib6_walk`).
pub fn list_all() -> Vec<Route> {
    list_all_in(0)
}

pub fn list_all_in(net_ns_id: u64) -> Vec<Route> {
    let routes = ROUTES.of(net_ns_id);
    narf_lib::sync::snapshot_pre_reserved(
        || routes.lock(),
        |tables| tables.len(),
        |tables, listed| listed.extend(tables.routes().map(|entry| entry.route.clone())),
    )
}

/// The routes of the main table to exactly `prefix/prefix_len`, but for those
/// that refuse their packets. One through an object names no device.
pub(crate) fn list_prefix_in(net_ns_id: u64, prefix: &[u8; 16], prefix_len: u8) -> Vec<Route> {
    let routes = ROUTES.of(net_ns_id);
    narf_lib::sync::snapshot_pre_reserved(
        || routes.lock(),
        |tables| {
            let node = tables.main.find(key(prefix), prefix_len);
            node.map_or(0, |node| tables.main.items(node).len())
        },
        |tables, listed| {
            let Some(node) = tables.main.find(key(prefix), prefix_len) else {
                return;
            };
            let held = tables.main.items(node).iter();
            listed.extend(
                held.filter(|entry| entry.route.prefix == *prefix && entry.errno().is_none())
                    .map(|entry| entry.route.clone()),
            );
        },
    )
}

/// How many routes and rules namespace `net_ns_id` has.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    let tables = ROUTES.of(net_ns_id);
    let tables = tables.lock();
    tables.len() + tables.rules.len()
}

/// Whether there is a table `id`; the local table and main are always there.
pub(crate) fn table_exists_in(net_ns_id: u64, id: u32) -> bool {
    id == TABLE_LOCAL || ROUTES.of(net_ns_id).lock().table(id).is_some()
}

/// Change the rules of namespace `net_ns_id`.
pub(crate) fn with_rules<T>(net_ns_id: u64, f: impl FnOnce(&mut RuleSet) -> T) -> T {
    let tables = ROUTES.of_mut(net_ns_id);
    let mut tables = tables.lock();
    let answer = f(&mut tables.rules);
    tables.changed();
    answer
}

/// Whether the ports of a flow may count in namespace `net_ns_id`: to its rules,
/// or where a route has several next hops.
pub(crate) fn ports_count_in(net_ns_id: u64) -> bool {
    crate::multipath::ports_count(net_ns_id, true) || ROUTES.of(net_ns_id).lock().rules.is_changed()
}

/// [`RuleSet::list_from`] of the rules of namespace `net_ns_id`.
pub(crate) fn fib_rules_from(net_ns_id: u64, place: (u32, usize)) -> Vec<Shown> {
    ROUTES.of(net_ns_id).lock().rules.list_from(place)
}

/// The rules of namespace `net_ns_id` in their order, the default ones too.
#[cfg(any(test, feature = "kernel-test"))]
pub fn fib_rules_in(net_ns_id: u64) -> Vec<FibRule> {
    ROUTES.of(net_ns_id).lock().rules.list()
}

/// Make table `id` if there is none: a rule that leads there does that too
/// (`fib6_rule_configure`).
pub(crate) fn make_table_in(net_ns_id: u64, id: u32) {
    let tables = ROUTES.of_mut(net_ns_id);
    tables.lock().new_table(id);
}

/// Snapshot for `/proc/net/ipv6_route`. Linux's format:
/// `<dst> <plen> <src> <splen> <next-hop> <metric> <ref> <use>
///  <flags> <iface>`.
#[derive(Clone, Debug)]
pub struct Ipv6RouteSnapshot {
    pub dst: [u8; 16],
    pub dst_prefix_len: u8,
    pub src: [u8; 16],
    pub src_prefix_len: u8,
    pub gateway: [u8; 16],
    pub metric: u32,
    pub refcnt: u32,
    pub use_count: u32,
    pub flags: u32,
    pub iface: String,
}

/// Snapshot every IPv6 route, in the order of [`list_all`]
/// (`ipv6_route_seq_ops`).
pub fn snapshot() -> Vec<Ipv6RouteSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> Vec<Ipv6RouteSnapshot> {
    let routes = ROUTES.of(net_ns_id);
    narf_lib::sync::snapshot_pre_reserved(
        || routes.lock(),
        |tables| tables.len(),
        |tables, out| out.extend(tables.routes().filter_map(snapshot_of)),
    )
}

fn snapshot_of(entry: &NamespacedRoute) -> Option<Ipv6RouteSnapshot> {
    let r = entry.first_way()?;
    let gateway = r.gateway.unwrap_or([0u8; 16]);
    let mut flags: u32 = if refusal(entry.kind).is_some() {
        0x0020_0200 // RTF_NONEXTHOP | RTF_REJECT
    } else {
        0x0001 // RTF_UP
    };
    if r.gateway.is_some() {
        flags |= 0x0002; // RTF_GATEWAY
    }
    Some(Ipv6RouteSnapshot {
        dst: r.prefix,
        dst_prefix_len: r.prefix_len,
        src: [0u8; 16],
        src_prefix_len: 0,
        gateway,
        metric: r.metric,
        refcnt: 0,
        use_count: 0,
        flags,
        iface: r.iface,
    })
}

/// Walk routes and drop any whose deadline has elapsed (`fib6_age`), of which the
/// listeners are told. Returns whether a route that expires is left.
pub fn age_tick(now_ns: u64) -> bool {
    let mut left = false;
    let mut gone: Vec<(u64, Group)> = Vec::new();
    ROUTES.for_each(|tables| {
        let before = gone.len();
        let Tables { main, others, .. } = &mut *tables;
        let others = others.iter_mut().map(|(id, table)| (*id, table));
        for (id, g) in core::iter::once((TABLE_MAIN, main)).chain(others) {
            g.retain(|r| {
                let stays = r.route.valid_deadline_ns == 0 || now_ns < r.route.valid_deadline_ns;
                if !stays {
                    gone.push((r.net_ns_id, Group::alone(id, r)));
                }
                stays
            });
            left |= g.inner_first().any(|r| r.route.valid_deadline_ns != 0);
        }
        if gone.len() != before {
            tables.changed();
        }
    });
    forget_orphaned_redirects();
    for (net_ns_id, group) in &gone {
        let group = core::slice::from_ref(group);
        crate::netlink_route::rtmsg_routes6(*net_ns_id, Told6::expired(), group);
    }
    left
}

/// Test whether the first `prefix_len` bits of `addr` match `prefix`.
pub fn match_prefix(addr: &[u8; 16], prefix: &[u8; 16], prefix_len: u8) -> bool {
    let full = (prefix_len / 8) as usize;
    let rem = prefix_len % 8;
    if full > 16 {
        return false;
    }
    if addr[..full] != prefix[..full] {
        return false;
    }
    if rem == 0 {
        return true;
    }
    if full >= 16 {
        return true;
    }
    let mask: u8 = !((1u8 << (8 - rem)) - 1);
    (addr[full] & mask) == (prefix[full] & mask)
}

/// Look up a route for `dst`. `scope_iface` is the caller-supplied
/// scope-id for link-local destinations; `None` means "any iface".
///
/// Returns the most specific match that has not expired and whose router
/// answers; among several of the same metric, the one of the highest router
/// preference. Link-local routes are honoured
/// even without a matching entry in the table — the iface is taken
/// from `scope_iface`. Multicast is similarly direct.
pub fn lookup(dst: &[u8; 16], scope_iface: Option<&str>) -> NextHop {
    lookup_in(0, dst, scope_iface)
}

/// What an output device (`flowi6_oif`) means to a lookup.
#[derive(Clone, Copy)]
enum Oif<'a> {
    /// None was given.
    Any,
    /// Of the routes that are equally good, one out of this device
    /// (`rt6_score_route`).
    Prefer(&'a str),
    /// A route out of this device, also a less specific one, before the others.
    First(&'a str),
    /// No route out of another device counts (`RT6_LOOKUP_F_IFACE`).
    Only(&'a str),
}

impl<'a> Oif<'a> {
    fn first(name: Option<&'a str>) -> Self {
        name.map_or(Self::Any, Self::First)
    }

    /// `flowi6_oif`.
    fn name(self) -> Option<&'a str> {
        match self {
            Self::Any => None,
            Self::Prefer(name) | Self::First(name) | Self::Only(name) => Some(name),
        }
    }

    fn is_only(self) -> bool {
        matches!(self, Self::Only(_))
    }
}

/// [`find_in`] for a socket bound to the device `oif`: the most specific route
/// out of that device (`ip6_route_output_flags` with `sk_bound_dev_if`).
/// Without one, `dst` is not reachable.
pub fn find_on_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: &str,
    flow: &Flow6<'_>,
) -> Result<NextHop, NoRoute> {
    first_hop(net_ns_id, dst, Oif::Only(oif), flow)
}

/// [`find_in`] for an answer that no socket sends (`tcp_v6_send_response`):
/// `oif` decides between routes that are equally good.
pub(crate) fn find_preferring_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: &str,
    flow: &Flow6<'_>,
) -> Result<NextHop, NoRoute> {
    first_hop(net_ns_id, dst, Oif::Prefer(oif), flow)
}

/// [`lookup`] in a namespace, for packets of which only the destination is
/// known: where several routes share them, all go one way.
pub fn lookup_in(net_ns_id: u64, dst: &[u8; 16], scope_iface: Option<&str>) -> NextHop {
    lookup_flow_in(net_ns_id, dst, scope_iface, &Flow6::default())
}

/// [`lookup_in`], for the packets of `flow`. One that a socket bound to no
/// address sends has 0 as its source there (`fl6->saddr`): the address it then
/// carries is one of the device found here.
pub(crate) fn lookup_flow_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    scope_iface: Option<&str>,
    flow: &Flow6<'_>,
) -> NextHop {
    find_in(net_ns_id, dst, scope_iface, flow).unwrap_or(NextHop::Unreachable)
}

/// [`lookup_flow_in`], and why there is no way: the errno of the rule that
/// refuses the packets, or `None` when no table has a route
/// (`fib6_rule_lookup`).
pub fn find_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    scope_iface: Option<&str>,
    flow: &Flow6<'_>,
) -> Result<NextHop, NoRoute> {
    first_hop(net_ns_id, dst, Oif::first(scope_iface), flow)
}

/// The next hop of the route to `dst`, or where a redirect moved it.
fn first_hop(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: Oif<'_>,
    flow: &Flow6<'_>,
) -> Result<NextHop, NoRoute> {
    // Link-local — always direct, scope required.
    if super::addrs::scope_of(dst) == AddrScope::LinkLocal {
        let direct = oif.name().map(|iface| NextHop::Direct(String::from(iface)));
        return direct.ok_or(None);
    }
    // Multicast — always direct on whatever iface the caller named.
    if dst[0] == 0xFF {
        if let Some(iface) = oif.name() {
            return Ok(NextHop::Direct(String::from(iface)));
        }
        // That of the route to the group, else of some route.
        return match table_lookup(net_ns_id, dst, Oif::Any, flow) {
            Ok((iface, _)) => Ok(NextHop::Direct(iface)),
            Err(None) => {
                let routes = ROUTES.of(net_ns_id);
                let g = routes.lock();
                let mut routes = g.main.inner_first();
                let first = routes.find(|r| r.nh.is_none() && refusal(r.kind).is_none());
                first
                    .map(|r| NextHop::Direct(r.route.iface.clone()))
                    .ok_or(None)
            }
            Err(refused) => Err(refused),
        };
    }
    let (iface, gateway) = table_lookup(net_ns_id, dst, oif, flow)?;
    let Some(router) = gateway else {
        return Ok(NextHop::Direct(iface));
    };
    Ok(match redirected(net_ns_id, dst, &iface, &router) {
        Some(target) if target == *dst => NextHop::Direct(iface),
        Some(target) => NextHop::Gateway {
            iface,
            gateway: target,
        },
        None => NextHop::Gateway {
            iface,
            gateway: router,
        },
    })
}

/// The interface and gateway of the route to `dst` ([`Tables::lookup`]).
#[inline(never)]
fn table_lookup(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: Oif<'_>,
    flow: &Flow6<'_>,
) -> Result<(String, Option<[u8; 16]>), NoRoute> {
    let mut ask = false;
    let found = {
        let routes = ROUTES.of(net_ns_id);
        let mut g = routes.lock();
        match g.lookup(net_ns_id, dst, oif, flow, &mut ask) {
            Some(Ok((id, node, at))) => {
                let route = g.table(id).map(|table| &table.items(node)[at]);
                route
                    .and_then(|route| route.taken(dst, oif, flow))
                    .map(|route| (route.iface, route.gateway))
                    .ok_or(None)
            }
            Some(Err(errno)) => Err(Some(errno)),
            None => Err(None),
        }
    };
    if ask {
        ask_soon();
    }
    found
}

/// `ip6_pol_route`: the place in one table of the route that the packets of
/// `flow` take to `dst` (`fib6_table_lookup`, `fib6_select_path`). One of several
/// that share the packets is picked out of any device but with [`Oif::Only`].
fn pol_route(
    net_ns_id: u64,
    g: &mut Fib6,
    dst: &[u8; 16],
    oif: Oif<'_>,
    flow: &Flow6<'_>,
    ask: &mut bool,
) -> Option<(At, usize)> {
    let best = match oif {
        Oif::First(_) => Oif::Any,
        oif => oif,
    };
    let (node, at) = choose(net_ns_id, g, dst, best, ask)?;
    let held = g.items(node);
    let picked = if held.len() > 1 {
        let hash = flow.multipath_hash(net_ns_id, dst);
        let answering = sysctl::all(net_ns_id, sysctl::Key::Forwarding) == 0;
        change::select_path(held, at, hash, answering)
    } else {
        at
    };
    let leaves_by = |name: &str| held[picked].leaves_by(name);
    match oif {
        Oif::Only(name) if !leaves_by(name) => Some((node, at)),
        Oif::First(name) if !leaves_by(name) => {
            choose(net_ns_id, g, dst, Oif::Only(name), ask).or(Some((node, picked)))
        }
        _ => Some((node, picked)),
    }
}

/// The place of the route to `dst`: one through a router that does not answer
/// only if there is no other, not even a less specific one. A router
/// itself does not look at that (`net->ipv6.devconf_all->forwarding`).
fn choose(
    net_ns_id: u64,
    routes: &mut Fib6,
    dst: &[u8; 16],
    oif: Oif<'_>,
    ask: &mut bool,
) -> Option<(At, usize)> {
    let now = monotonic_ns();
    let answering = if sysctl::all(net_ns_id, sysctl::Key::Forwarding) == 0 {
        select_up(routes, dst, oif, now, Some(ask))
    } else {
        None
    };
    answering.or_else(|| select_up(routes, dst, oif, now, None))
}

/// `fib6_node_lookup`, then `rt6_select` for one prefix after the other, from
/// the longest up (`fib6_backtrack`).
fn select_up(
    routes: &mut Fib6,
    dst: &[u8; 16],
    oif: Oif<'_>,
    now_ns: u64,
    mut ask: Option<&mut bool>,
) -> Option<(At, usize)> {
    let mut up = routes.longest(key(dst));
    while let Some(node) = up {
        if let Some(at) = find_rr_leaf(routes.items_mut(node), oif, now_ns, ask.as_deref_mut()) {
            return Some((node, at));
        }
        up = routes.shorter(node);
    }
    None
}

/// `find_rr_leaf` for the routes of one prefix: of those with the lowest
/// metric, else of all others, the first of the highest preference that has
/// not expired, one out of the device that `oif` prefers before others. With
/// `ask`, one whose router is silent does not count, and `ask` is set if that
/// router is to be asked again (`rt6_probe`).
fn find_rr_leaf(
    routes: &mut TcbChunks<NamespacedRoute>,
    oif: Oif<'_>,
    now_ns: u64,
    mut ask: Option<&mut bool>,
) -> Option<usize> {
    let lowest = routes.first()?.route.metric;
    let others = routes.partition_point(|r| r.route.metric <= lowest);
    for range in [0..others, others..routes.len()] {
        // The place and the score of the best so far.
        let mut best: Option<(usize, u8)> = None;
        for at in range {
            let r = &mut routes[at];
            let elsewhere = matches!(oif, Oif::Only(name) if !r.leaves_by(name));
            if r.unusable() || (elsewhere && !r.is_blackhole()) {
                continue;
            }
            // `fib6_check_expired`.
            if r.route.valid_deadline_ns != 0 && now_ns >= r.route.valid_deadline_ns {
                continue;
            }
            if r.is_blackhole() {
                return Some(at);
            }
            if let (Some(ask), Some(since)) = (ask.as_deref_mut(), r.silent_since) {
                // `time_after`.
                let wait_ns = r.probe_wait_ns();
                if now_ns.saturating_sub(since) > wait_ns {
                    r.silent_since = Some(now_ns);
                    r.ask = true;
                    *ask = true;
                }
                continue;
            }
            // `IPV6_DECODE_PREF`: 1 low, 2 medium, 3 high.
            let preferred = matches!(oif, Oif::Prefer(name) if r.leaves_by(name));
            let score = ((r.route.pref ^ 2) << 1) | u8::from(preferred);
            if best.is_none_or(|(_, highest)| score > highest) {
                best = Some((at, score));
            }
        }
        if let Some((at, _)) = best {
            return Some(at);
        }
    }
    None
}

/// Where a redirect sends packets for `dst`, whose route leads to `router`.
fn redirected(net_ns_id: u64, dst: &[u8; 16], iface: &str, router: &[u8; 16]) -> Option<[u8; 16]> {
    if !REDIRECTED.load(Ordering::Relaxed) {
        return None;
    }
    let now = monotonic_ns();
    let key = (net_ns_id, *dst);
    let mut table = REDIRECTS.lock();
    let redirects = table.get_mut(&key)?;
    let idle = redirect_idle_ns(net_ns_id);
    redirects.retain(|r| r.in_use(now, idle));
    if let Some(r) = redirects
        .iter_mut()
        .find(|r| r.iface == iface && &r.router == router)
    {
        r.used_ns = now;
        return Some(r.target);
    }
    if redirects.is_empty() {
        table.remove(&key);
        REDIRECTED.store(!table.is_empty(), Ordering::Relaxed);
    }
    None
}

/// `from` says that `target` is the better first hop for `dst`
/// (`ip6_route_redirect`, `rt6_do_redirect`). Only a router that packets for
/// `dst` can go to may say so (RFC 4861 §8.1): the gateway of a route to it,
/// or where such a route's gateway has redirected them. The redirect holds for
/// the packets of that route. Returns whether the redirect was taken.
pub(crate) fn redirect_in(
    net_ns_id: u64,
    iface: &str,
    from: [u8; 16],
    dst: [u8; 16],
    target: [u8; 16],
) -> bool {
    let now = monotonic_ns();
    // The routers that may be meant: `from`, and one that redirected the packets there.
    let mut meant = alloc::vec![from];
    if let Some(redirects) = REDIRECTS.lock().get_mut(&(net_ns_id, dst)) {
        let there = redirects
            .iter()
            .filter(|r| r.iface == iface && r.target == from);
        meant.extend(there.map(|r| r.router));
    }
    // The gateways on `iface`, the most specific route's first. Of those that a route has
    // through an object, which may be many, only the ones that may be meant.
    let mut routers: Vec<[u8; 16]> = Vec::new();
    {
        let routes = ROUTES.of(net_ns_id);
        let tables = routes.lock();
        let flow = Flow6::default();
        // Each table that packets for `dst` are looked up in.
        let _: Option<Result<(), i32>> = tables.rules.lookup(
            || flow.for_rules(net_ns_id, &dst, Some(iface)),
            |id, _| {
                let g = tables.table(id)?;
                let mut up = g.longest(key(&dst));
                while let Some(node) = up {
                    for r in g.items(node) {
                        let deadline = r.route.valid_deadline_ns;
                        if deadline != 0 && now >= deadline {
                            continue;
                        }
                        let own = r
                            .route
                            .gateway
                            .filter(|_| r.nh.is_none() && r.route.iface == iface);
                        let through = meant
                            .iter()
                            .copied()
                            .filter(|ip| r.nh.is_some() && r.leads_through(iface, ip));
                        for gateway in own.into_iter().chain(through) {
                            // Without memory for more it is no router's word.
                            if routers.try_reserve(1).is_ok() {
                                routers.push(gateway);
                            }
                        }
                    }
                    up = g.shorter(node);
                }
                None
            },
        );
    }
    let key = (net_ns_id, dst);
    let mut table = REDIRECTS.lock();
    let mut kept = table.get_mut(&key).map(core::mem::take).unwrap_or_default();
    let idle = redirect_idle_ns(net_ns_id);
    kept.retain(|r| r.in_use(now, idle));
    let router = routers.into_iter().find(|router| {
        *router == from
            || kept
                .iter()
                .any(|r| r.iface == iface && r.router == *router && r.target == from)
    });
    if let Some(router) = router {
        kept.retain(|r| r.iface != iface || r.router != router);
        if kept.len() >= MAX_REDIRECTORS {
            kept.remove(0);
        }
        kept.push(Redirect {
            iface: String::from(iface),
            router,
            target,
            used_ns: now,
        });
        table.insert(key, kept);
    } else if kept.is_empty() {
        table.remove(&key);
    } else if let Some(redirects) = table.get_mut(&key) {
        *redirects = kept;
    }
    REDIRECTED.store(!table.is_empty(), Ordering::Relaxed);
    drop(table);
    if router.is_some() {
        // `rt6_insert_exception`: every connection to the destination goes by it.
        cache_flush(net_ns_id);
    }
    super::dst_gc::exception_came(net_ns_id);
    router.is_some()
}

/// Forget the redirects of `net_ns_id` that no packet has used for `idle_ns`.
pub(super) fn forget_idle_redirects(net_ns_id: u64, now_ns: u64, idle_ns: u64) {
    forget_redirects(|ns, _, r| ns == net_ns_id && !r.in_use(now_ns, idle_ns));
}

/// Destinations with a redirect in `net_ns_id`.
pub(crate) fn redirects_held_in(net_ns_id: u64) -> usize {
    REDIRECTS.lock().held_in(net_ns_id)
}

/// Forget the redirects `gone` picks by namespace, destination and content.
fn forget_redirects(gone: impl Fn(u64, &[u8; 16], &Redirect) -> bool) {
    if !REDIRECTED.load(Ordering::Relaxed) {
        return;
    }
    // The namespace of those that went, and whether there were others.
    let mut one: Option<u64> = None;
    let mut several = false;
    {
        let mut table = REDIRECTS.lock();
        table.retain(|(net_ns_id, dst), redirects| {
            let held = redirects.len();
            redirects.retain(|r| !gone(*net_ns_id, dst, r));
            if redirects.len() != held {
                several |= one.is_some_and(|one| one != *net_ns_id);
                one = Some(*net_ns_id);
            }
            !redirects.is_empty()
        });
        REDIRECTED.store(!table.is_empty(), Ordering::Relaxed);
    }
    // `rt6_remove_exception`: whoever goes by one looks again.
    match one {
        Some(_) if several => ROUTES.for_each(Tables::changed),
        Some(net_ns_id) => cache_flush(net_ns_id),
        None => {}
    }
}

/// A route takes the redirects of its router with it (`fib6_del_route`).
fn forget_orphaned_redirects() {
    if !REDIRECTED.load(Ordering::Relaxed) {
        return;
    }
    // The routers that redirected something, of which there are few. The routes are
    // as many as programs make.
    let mut routers: Vec<(u64, String, [u8; 16])> = narf_lib::sync::snapshot_pre_reserved(
        || REDIRECTS.lock(),
        |table| table.iter().map(|(_, redirects)| redirects.len()).sum(),
        |table, routers| {
            for ((net_ns_id, _), redirects) in table.iter() {
                routers.extend(
                    redirects
                        .iter()
                        .map(|r| (*net_ns_id, r.iface.clone(), r.router)),
                );
            }
        },
    );
    routers.sort_unstable();
    routers.dedup();
    let place = |ns: u64, iface: &str, router: &[u8; 16]| {
        let found = routers.binary_search_by(|(net_ns_id, name, addr)| {
            (*net_ns_id, name.as_str(), addr).cmp(&(ns, iface, router))
        });
        found.ok()
    };
    let mut has_route = alloc::vec![false; routers.len()];
    let mut seen = TcbSet::new();
    ROUTES.for_each(|routes| {
        for r in routes.routes() {
            r.each_way(&mut seen, |iface, router| {
                if let Some(at) = place(r.net_ns_id, iface, router) {
                    has_route[at] = true;
                }
            });
        }
    });
    forget_redirects(|ns, _, r| place(ns, &r.iface, &r.router).is_some_and(|at| !has_route[at]));
}

/// A destination that a route does not treat like the others (`RTF_CACHE`).
pub(crate) struct Exception {
    /// The number of its route's table.
    pub(crate) table: u32,
    /// As a route of its own.
    pub(crate) route: Route,
    /// Those of its route (`ip6_rt_copy_init`), with its path MTU if that is known.
    pub(crate) metrics: Metrics,
    /// The source that its route prefers.
    pub(crate) prefsrc: Option<[u8; 16]>,
}

/// `rt6_nh_dump_exceptions`: the next few destinations of `net_ns_id` behind
/// `last`, or the first ones, each with its exceptions, which may be none. No
/// destinations when there are no more.
pub(crate) fn exceptions_from(
    net_ns_id: u64,
    last: Option<[u8; 16]>,
) -> Vec<([u8; 16], Vec<Exception>)> {
    /// So many destinations at a time.
    const TAKEN: usize = 32;
    let now = monotonic_ns();
    let mut redirected: BTreeMap<[u8; 16], Vec<Redirect>> = REDIRECTS
        .lock()
        .iter_behind(net_ns_id, last)
        .take(TAKEN)
        .map(|(dst, redirects)| (*dst, redirects.clone().into()))
        .collect();
    let mut mtus: BTreeMap<[u8; 16], (u32, u64)> =
        crate::ipv6_stack::path_mtus_behind(net_ns_id, last, TAKEN)
            .into_iter()
            .map(|(dst, mtu, expires_ns)| (dst, (mtu, expires_ns)))
            .collect();
    let mut dsts: Vec<[u8; 16]> = redirected.keys().chain(mtus.keys()).copied().collect();
    dsts.sort_unstable();
    dsts.dedup();
    dsts.truncate(TAKEN);
    let mut found = Vec::with_capacity(dsts.len());
    if dsts.is_empty() {
        return found;
    }
    let mut ask = false;
    let routes = ROUTES.of(net_ns_id);
    let mut routes = routes.lock();
    for dst in dsts {
        let redirects = redirected.remove(&dst).unwrap_or_default();
        let mtu = mtus.remove(&dst);
        let exceptions = routes.exceptions_of(net_ns_id, &dst, &redirects, mtu, now, &mut ask);
        found.push((dst, exceptions));
    }
    drop(routes);
    if ask {
        ask_soon();
    }
    found
}

impl Tables {
    /// The exceptions for `dst`: what is left of its `redirects`, and its path
    /// `mtu` with the time when it is forgotten.
    fn exceptions_of(
        &mut self,
        net_ns_id: u64,
        dst: &[u8; 16],
        redirects: &[Redirect],
        mtu: Option<(u32, u64)>,
        now: u64,
        ask: &mut bool,
    ) -> Vec<Exception> {
        let cached = |route: &Route, gateway, expires_ns| Route {
            prefix: *dst,
            prefix_len: 128,
            gateway,
            valid_deadline_ns: expires_ns,
            ..route.clone()
        };
        // Each with the gateway of the route it belongs to.
        let mut found: Vec<(Option<[u8; 16]>, Exception)> = Vec::new();
        let idle = redirect_idle_ns(net_ns_id);
        for redirect in redirects.iter().filter(|r| r.in_use(now, idle)) {
            let of_router = |routes: &Fib6| {
                let mut up = routes.longest(key(dst));
                while let Some(node) = up {
                    let mut held = routes.items(node).iter();
                    let route = held.find_map(|r| {
                        let route = r.through(&redirect.iface, &redirect.router)?;
                        Some((route, r.metrics.get(), r.prefsrc))
                    });
                    if route.is_some() {
                        return route;
                    }
                    up = routes.shorter(node);
                }
                None
            };
            let from = self
                .all()
                .find_map(|(id, table)| Some((id, of_router(table)?)));
            if let Some((table, (from, metrics, prefsrc))) = from {
                let gateway = (redirect.target != *dst).then_some(redirect.target);
                let exception = Exception {
                    table,
                    route: cached(&from, gateway, 0),
                    metrics,
                    prefsrc,
                };
                found.push((from.gateway, exception));
            }
        }
        if let Some((mtu, expires_ns)) = mtu {
            let flow = Flow6::default();
            let place = self.lookup(net_ns_id, dst, Oif::Any, &flow, ask);
            if let Some(Ok((id, node, at))) = place {
                let whole = self.table(id).map(|table| &table.items(node)[at]);
                let from = whole.and_then(|r| Some((r, r.taken(dst, Oif::Any, &flow)?)));
                if let Some((whole, from)) = from {
                    let same = found.iter_mut().find(|(router, exception)| {
                        *router == from.gateway && exception.route.iface == from.iface
                    });
                    if let Some((_, exception)) = same {
                        exception.route.valid_deadline_ns = expires_ns;
                        exception.metrics.set(Metric::Mtu, mtu);
                    } else {
                        let mut metrics = whole.metrics.get();
                        metrics.set(Metric::Mtu, mtu);
                        let exception = Exception {
                            table: id,
                            route: cached(&from, from.gateway, expires_ns),
                            metrics,
                            prefsrc: whole.prefsrc,
                        };
                        found.push((from.gateway, exception));
                    }
                }
            }
        }
        found.into_iter().map(|(_, exception)| exception).collect()
    }
}

/// All exceptions of `net_ns_id`.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn exceptions_in(net_ns_id: u64) -> Vec<Exception> {
    let mut all = Vec::new();
    let mut last = None;
    loop {
        let found = exceptions_from(net_ns_id, last);
        if found.is_empty() {
            return all;
        }
        for (dst, mut exceptions) in found {
            all.append(&mut exceptions);
            last = Some(dst);
        }
    }
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    ROUTES.remove(net_ns_id);
    forget_redirects(|ns, _, _| ns == net_ns_id);
}

/// `rt6_disable_ip`: `iface` was set down, and the routes out of it go. One with
/// siblings out of devices that are up stays, and has no flow until `iface` is up
/// again.
pub(crate) fn device_down(net_ns_id: u64, iface: &str) {
    let mut gone = TcbChunks::new();
    {
        let routes = ROUTES.of(net_ns_id);
        let mut tables = routes.lock();
        without_device(TABLE_MAIN, &mut tables.main, iface, &mut gone);
        for (id, table) in &mut tables.others {
            without_device(*id, table, iface, &mut gone);
        }
        tables.changed();
    }
    forget_orphaned_redirects();
    // `fib6_clean_all_skip_notify`.
    if !net6::is_on(net_ns_id, NetKey::RouteSkipNotifyOnDevDown) {
        let gone: Vec<Group> = gone.into_iter().collect();
        crate::netlink_route::rtmsg_routes6(net_ns_id, Told6::of(RTM_DELROUTE), &gone);
    }
}

/// [`device_down`] for the table `id`. What is no longer in it is added to `gone`.
fn without_device(id: u32, table: &mut Fib6, iface: &str, gone: &mut TcbChunks<Group>) {
    let of = |r: &NamespacedRoute| (r.route.prefix, r.route.prefix_len, r.route.metric);
    for r in table.iter_mut() {
        r.dead |= r.route.iface == iface;
    }
    let alive = table.inner_first().filter(|r| r.shares() && !r.dead);
    let alive: TcbSet<_> = alive.map(of).collect();
    table.retain(|r| {
        let stays = !r.dead || (r.shares() && alive.contains(&of(r)));
        if !stays {
            let (ns, route) = (r.net_ns_id, &r.route);
            crate::ipv6_stack::path_mtus_forget(ns, &route.prefix, route.prefix_len);
            gone.push(Group::alone(id, r));
        }
        stays
    });
}

/// `rt6_sync_up`: `iface` is up, and the routes out of it are used again.
pub(crate) fn device_up(net_ns_id: u64, iface: &str) {
    let linkdown = without_carrier(net_ns_id, iface);
    {
        let routes = ROUTES.of(net_ns_id);
        let mut tables = routes.lock();
        for r in tables.iter_mut().filter(|r| r.route.iface == iface) {
            r.dead = false;
            r.linkdown = linkdown;
        }
        tables.changed();
    }
    recheck_carrier(net_ns_id, iface, linkdown);
}

/// Drop every route out of an interface that is unregistered.
pub(crate) fn remove_interface(iface: &str) {
    ROUTES.for_each(|tables| {
        let held = tables.len();
        for routes in tables.all_mut() {
            // One through an object goes with that ([`forget_objects`]).
            routes.retain(|entry| entry.route.iface != iface);
        }
        if tables.len() != held {
            tables.changed();
        }
    });
    forget_redirects(|_, _, redirect| redirect.iface == iface);
}

/// Reset the table. Test-only.
#[doc(hidden)]
pub fn __reset_for_test() {
    ROUTES.for_each(|tables| {
        tables.main = Fib6::new();
        tables.others.clear();
    });
    forget_redirects(|_, _, _| true);
}

#[cfg(any(test, feature = "kernel-test"))]
mod silent_router_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// `rt6_probe`: a router that did not answer is asked again when a packet
    /// would have gone to it, once a minute or as often as `router_probe_interval` says.
    fn smoke_v6_silent_router_is_asked_again() -> TestResult {
        const NS: u64 = 1;
        const SINCE: u64 = 5;
        let route = Route {
            prefix: [0; 16],
            prefix_len: 0,
            gateway: Some([0xfe; 16]),
            iface: String::from("v6-ask"),
            metric: 1024,
            valid_deadline_ns: 0,
            protocol: RTPROT_RA,
            pref: PREF_MEDIUM,
        };
        let mut routes = TcbChunks::from_iter([NamespacedRoute::new(NS, route, true)]);
        let mut asked_after = |wait_ns: u64| {
            routes[0].silent_since = Some(SINCE);
            for (now, due) in [
                (SINCE + wait_ns, false),
                (SINCE + wait_ns + 1, true),
                (SINCE + wait_ns + 2, false),
            ] {
                let mut ask = false;
                let found = find_rr_leaf(&mut routes, Oif::Any, now, Some(&mut ask));
                if found.is_some() {
                    return Err("a silent router counted as one that answers");
                }
                if ask != due || core::mem::take(&mut routes[0].ask) != due {
                    return Err("a silent router is not asked again when it should be");
                }
            }
            Ok(())
        };
        let minute = asked_after(60_000_000_000);
        sysctl::set_device_in(NS, "v6-ask", sysctl::Key::RtrProbeInterval, 5);
        let as_set = asked_after(5_000_000_000);
        sysctl::forget_device_conf("v6-ask");
        if let Err(why) = minute.and(as_set) {
            return TestResult::Fail(why);
        }
        if find_rr_leaf(&mut routes, Oif::Any, SINCE, None) != Some(0) {
            return TestResult::Fail("the only router is not used");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ipv6_limits", smoke_v6_silent_router_is_asked_again);
}
