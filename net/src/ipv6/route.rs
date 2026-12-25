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
//! Special cases:
//! - `fe80::/10`: always `Direct(iface)`. Link-local traffic is never
//!   forwarded; the scope-id (= iface name) is mandatory.
//! - `ff00::/8`: multicast; always `Direct(iface)` per the scope rules.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6 as sysctl;
use narf_scheduler::narf_time::monotonic_ns;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use super::addrs::AddrScope;
use super::exception::ExceptionTable;
use crate::per_net::PerNet;
use crate::prefix_trie::{At, PrefixTrie};

mod change;

pub(crate) use change::{
    delete_in, device_of_in, gateway_device_in, insert_in, list_groups_in, own_prefix_route_in,
    Flow6, RouteKey,
};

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

/// The default routers, and as many on-link prefixes, one interface keeps
/// from Router Advertisements at least. It is `max_addresses`' default: an
/// interface takes an address from no more prefixes than that, and one that
/// may have more addresses keeps more of these ([`learned_limit`]).
///
/// LINUX-GAP: Linux has no such limit, and any station on the link can
/// advertise as many as it likes.
pub const MAX_LEARNED: usize = 16;

/// `rtr_probe_interval`: a router that did not answer is asked again after a
/// minute, if a packet would have gone to it.
const ROUTER_PROBE_NS: u64 = 60_000_000_000;

#[derive(Clone, Debug)]
struct NamespacedRoute {
    net_ns_id: u64,
    route: Route,
    /// From a Router Advertisement (`RTF_ADDRCONF`). Another advertisement
    /// changes or removes it, and changes no route that is not one.
    learned: bool,
    /// When the gateway last left a question for its address unanswered, or
    /// was asked again; `None` once it has answered (`NUD_FAILED`).
    silent_since: Option<u64>,
    /// [`ask_silent_routers`] is to ask the gateway again.
    ask: bool,
}

impl NamespacedRoute {
    fn new(net_ns_id: u64, route: Route, learned: bool) -> Self {
        Self {
            net_ns_id,
            route,
            learned,
            silent_since: None,
            ask: false,
        }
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

static ROUTES: PerNet<Fib6> = PerNet::new(PrefixTrie::new());
/// Whether some route's gateway may be silent: an answer looks for its routes
/// only then.
static SILENT: AtomicBool = AtomicBool::new(false);

/// `addr` as a [`PrefixTrie`] key.
fn key(addr: &[u8; 16]) -> u128 {
    u128::from_be_bytes(*addr)
}

/// `net->ipv6.sysctl.ip6_rt_gc_timeout`: a redirect that no packet has used
/// for this long is forgotten (`rt6_age_examine_exception`).
const REDIRECT_IDLE_NS: u64 = 60_000_000_000;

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
    fn in_use(&self, now_ns: u64) -> bool {
        now_ns.saturating_sub(self.used_ns) < REDIRECT_IDLE_NS
    }
}

/// The routers whose redirects for one destination are kept at once; a
/// further one replaces the oldest.
const MAX_REDIRECTORS: usize = 4;

// Lock order: never held together with `ROUTES`.
static REDIRECTS: IrqSafeSpinLock<ExceptionTable<Vec<Redirect>>> =
    IrqSafeSpinLock::new(ExceptionTable::new());
/// Whether `REDIRECTS` holds anything: a lookup takes its lock only then.
static REDIRECTED: AtomicBool = AtomicBool::new(false);

fn iface_namespace(iface: &str) -> u64 {
    crate::iface::lookup(iface)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0)
}

/// Install a route, replacing any existing entry with the same
/// `(prefix, prefix_len, iface)`.
pub fn add(route: Route) {
    add_in(iface_namespace(&route.iface), route);
}

pub fn add_in(net_ns_id: u64, route: Route) {
    let routes = ROUTES.of_mut(net_ns_id);
    let mut g = routes.lock();
    let _ = remove_from(&mut g, &route.prefix, route.prefix_len, |r| {
        r.route.iface == route.iface
    });
    insert_sorted(&mut g, NamespacedRoute::new(net_ns_id, route, false));
    drop(g);
    forget_orphaned_redirects();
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

/// How many default routers, and on-link prefixes, `iface` keeps from
/// advertisements: as many as it takes addresses (`max_addresses`, where 0 is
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
/// its kind (default routers or on-link prefixes) already.
pub(crate) fn learn_in(net_ns_id: u64, route: Route) -> bool {
    let limit = learned_limit(&route.iface);
    {
        let routes = ROUTES.of_mut(net_ns_id);
        let mut g = routes.lock();
        let known = position(&g, &route.prefix, route.prefix_len, |r| {
            r.is_learned(
                net_ns_id,
                &route.prefix,
                route.prefix_len,
                &route.iface,
                route.gateway,
            )
        });
        if let Some((node, at)) = known {
            let r = &mut g.items_mut(node)[at];
            r.route.valid_deadline_ns = route.valid_deadline_ns;
            r.route.pref = route.pref;
            return true;
        }
        let held = g
            .inner_first()
            .filter(|r| {
                r.learned
                    && r.route.iface == route.iface
                    && r.route.gateway.is_some() == route.gateway.is_some()
            })
            .count();
        if held >= limit {
            return false;
        }
        insert_sorted(&mut g, NamespacedRoute::new(net_ns_id, route, true));
    }
    super::timer::arm_gc();
    true
}

/// The neighbours `failed` did not answer. A route through one is used only
/// while there is no other (`rt6_check_neigh`), and a redirect to one ends.
pub(crate) fn neighbours_failed(mut failed: Vec<super::ndp::FailedNeigh>) {
    if failed.is_empty() {
        return;
    }
    failed.sort_unstable();
    let has_failed = |net_ns_id: u64, iface: &str, ip: &[u8; 16]| {
        failed
            .binary_search_by(|(ns, name, addr)| {
                (*ns, name.as_str(), addr).cmp(&(net_ns_id, iface, ip))
            })
            .is_ok()
    };
    let now = monotonic_ns();
    ROUTES.for_each(|routes| {
        for r in routes.iter_mut() {
            let gateway = r.route.gateway.as_ref();
            if gateway.is_some_and(|gateway| has_failed(r.net_ns_id, &r.route.iface, gateway)) {
                r.silent_since = Some(now);
                SILENT.store(true, Ordering::Release);
            }
        }
    });
    forget_redirects(|ns, _, r| has_failed(ns, &r.iface, &r.target));
}

/// The neighbour `gateway` has an address: routes through it are as good as
/// others again.
pub(crate) fn neighbour_answered(net_ns_id: u64, iface: &str, gateway: &[u8; 16]) {
    if !SILENT.load(Ordering::Acquire) {
        return;
    }
    for r in ROUTES.of(net_ns_id).lock().iter_mut() {
        if r.silent_since.is_some() && r.goes_through(net_ns_id, iface, gateway) {
            r.silent_since = None;
            r.ask = false;
        }
    }
}

static ASK_WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(ask_silent_routers), false);

/// `rt6_probe_deferred`: ask the routers a lookup marked for their address.
fn ask_silent_routers(_: WorkRef) {
    let mut routers = Vec::new();
    ROUTES.for_each(|routes| {
        for r in routes.iter_mut().filter(|r| r.ask) {
            r.ask = false;
            if let Some(gateway) = r.route.gateway {
                routers.push((r.net_ns_id, r.route.iface.clone(), gateway));
            }
        }
    });
    for (net_ns_id, iface, gateway) in routers {
        if let Some(source) = super::addrs::pick_source_in(net_ns_id, &iface, &gateway) {
            crate::ipv6_stack::start_neighbor_resolution(net_ns_id, &iface, source, gateway);
        }
    }
}

/// `rt6_clean_tohost`: the neighbour `addr` is a router no longer. The default
/// route it advertised ends, and so does every redirect to it as a router.
pub(crate) fn clean_tohost_in(net_ns_id: u64, iface: &str, addr: &[u8; 16]) {
    forget_learned_in(net_ns_id, &[0; 16], 0, iface, Some(*addr));
    forget_redirects(|ns, dst, r| {
        ns == net_ns_id && r.iface == iface && &r.target == addr && dst != addr
    });
}

/// Remove the route [`learn_in`] installed, and what its router redirected:
/// its router or prefix was advertised with a lifetime of 0.
pub(crate) fn forget_learned_in(
    net_ns_id: u64,
    prefix: &[u8; 16],
    prefix_len: u8,
    iface: &str,
    gateway: Option<[u8; 16]>,
) {
    let _ = remove_from(&mut ROUTES.of(net_ns_id).lock(), prefix, prefix_len, |r| {
        r.is_learned(net_ns_id, prefix, prefix_len, iface, gateway)
    });
    forget_orphaned_redirects();
}

/// Remove a route by `(prefix, prefix_len, iface)`. Returns true iff a
/// matching entry existed.
pub fn remove(prefix: &[u8; 16], prefix_len: u8, iface: &str) -> bool {
    remove_in(iface_namespace(iface), prefix, prefix_len, iface)
}

pub fn remove_in(net_ns_id: u64, prefix: &[u8; 16], prefix_len: u8, iface: &str) -> bool {
    let routes = ROUTES.of(net_ns_id);
    let removed = remove_from(&mut routes.lock(), prefix, prefix_len, |r| {
        r.route.iface == iface
    });
    if removed {
        forget_orphaned_redirects();
    }
    removed
}

/// Snapshot every route, as Linux lists them: each prefix after those within
/// it, and otherwise by address, so that the default route is last
/// (`fib6_walk`).
pub fn list_all() -> Vec<Route> {
    list_all_in(0)
}

pub fn list_all_in(net_ns_id: u64) -> Vec<Route> {
    ROUTES
        .of(net_ns_id)
        .lock()
        .inner_first()
        .map(|entry| entry.route.clone())
        .collect()
}

/// The routes to exactly `prefix/prefix_len`.
pub(crate) fn list_prefix_in(net_ns_id: u64, prefix: &[u8; 16], prefix_len: u8) -> Vec<Route> {
    let routes = ROUTES.of(net_ns_id);
    let g = routes.lock();
    let Some(node) = g.find(key(prefix), prefix_len) else {
        return Vec::new();
    };
    let held = g.items(node).iter().map(|entry| &entry.route);
    held.filter(|r| r.prefix == *prefix).cloned().collect()
}

/// How many routes namespace `net_ns_id` has.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    ROUTES.of(net_ns_id).lock().len()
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
    let g = routes.lock();
    let mut out = Vec::with_capacity(g.len());
    for r in g.inner_first().map(|entry| &entry.route) {
        let gateway = r.gateway.unwrap_or([0u8; 16]);
        let mut flags: u32 = 0x0001; // RTF_UP
        if r.gateway.is_some() {
            flags |= 0x0002; // RTF_GATEWAY
        }
        out.push(Ipv6RouteSnapshot {
            dst: r.prefix,
            dst_prefix_len: r.prefix_len,
            src: [0u8; 16],
            src_prefix_len: 0,
            gateway,
            metric: r.metric,
            refcnt: 0,
            use_count: 0,
            flags,
            iface: r.iface.clone(),
        });
    }
    out
}

/// Walk routes and drop any whose deadline has elapsed. Returns whether a
/// route that expires is left.
pub fn age_tick(now_ns: u64) -> bool {
    let mut left = false;
    ROUTES.for_each(|g| {
        g.retain(|r| r.route.valid_deadline_ns == 0 || now_ns < r.route.valid_deadline_ns);
        left |= g.inner_first().any(|r| r.route.valid_deadline_ns != 0);
    });
    forget_orphaned_redirects();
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

/// [`lookup_flow_in`] for a socket bound to the device `oif`: the most
/// specific route out of that device (`ip6_route_output_flags` with
/// `sk_bound_dev_if`). Without one, `dst` is not reachable.
pub(crate) fn lookup_on_in(net_ns_id: u64, dst: &[u8; 16], oif: &str, flow: &Flow6) -> NextHop {
    if super::addrs::scope_of(dst) == AddrScope::LinkLocal || dst[0] == 0xFF {
        return NextHop::Direct(String::from(oif));
    }
    first_hop(net_ns_id, dst, Oif::Only(oif), flow)
}

/// [`lookup_flow_in`] for an answer that no socket sends
/// (`tcp_v6_send_response`): `oif` decides between routes that are equally
/// good.
pub(crate) fn lookup_preferring_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: &str,
    flow: &Flow6,
) -> NextHop {
    if super::addrs::scope_of(dst) == AddrScope::LinkLocal || dst[0] == 0xFF {
        return NextHop::Direct(String::from(oif));
    }
    first_hop(net_ns_id, dst, Oif::Prefer(oif), flow)
}

/// [`lookup`] in a namespace, for packets of which only the destination is
/// known: where several routes share them, all go one way.
pub fn lookup_in(net_ns_id: u64, dst: &[u8; 16], scope_iface: Option<&str>) -> NextHop {
    lookup_flow_in(net_ns_id, dst, scope_iface, &Flow6::default())
}

/// [`lookup_in`], for the packets of protocol `proto` that a socket bound to
/// `src` sends. One bound to none has 0 there (`fl6->saddr`): the address its
/// packets then carry is one of the device found here.
pub fn lookup_from_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    scope_iface: Option<&str>,
    src: [u8; 16],
    proto: u8,
) -> NextHop {
    let flow = Flow6 {
        src,
        proto,
        ..Flow6::default()
    };
    lookup_flow_in(net_ns_id, dst, scope_iface, &flow)
}

/// [`lookup_in`], for the packets of `flow`.
pub(crate) fn lookup_flow_in(
    net_ns_id: u64,
    dst: &[u8; 16],
    scope_iface: Option<&str>,
    flow: &Flow6,
) -> NextHop {
    // Link-local — always direct, scope required.
    if super::addrs::scope_of(dst) == AddrScope::LinkLocal {
        return match scope_iface {
            Some(iface) => NextHop::Direct(String::from(iface)),
            None => NextHop::Unreachable,
        };
    }
    // Multicast — always direct on whatever iface the caller named.
    if dst[0] == 0xFF {
        return match scope_iface {
            Some(iface) => NextHop::Direct(String::from(iface)),
            None => {
                // That of the route to the group, else of some route.
                if let Some((iface, _)) = table_lookup(net_ns_id, dst, Oif::Any, flow) {
                    return NextHop::Direct(iface);
                }
                let routes = ROUTES.of(net_ns_id);
                let g = routes.lock();
                let first = g.inner_first().next().map(|r| r.route.iface.clone());
                match first {
                    Some(iface) => NextHop::Direct(iface),
                    None => NextHop::Unreachable,
                }
            }
        };
    }
    first_hop(
        net_ns_id,
        dst,
        scope_iface.map_or(Oif::Any, Oif::First),
        flow,
    )
}

/// The next hop of the route to `dst`, or where a redirect moved it.
fn first_hop(net_ns_id: u64, dst: &[u8; 16], oif: Oif<'_>, flow: &Flow6) -> NextHop {
    let Some((iface, gateway)) = table_lookup(net_ns_id, dst, oif, flow) else {
        return NextHop::Unreachable;
    };
    let Some(router) = gateway else {
        return NextHop::Direct(iface);
    };
    match redirected(net_ns_id, dst, &iface, &router) {
        Some(target) if target == *dst => NextHop::Direct(iface),
        Some(target) => NextHop::Gateway {
            iface,
            gateway: target,
        },
        None => NextHop::Gateway {
            iface,
            gateway: router,
        },
    }
}

/// `ip6_pol_route`: the interface and gateway of the route to `dst`.
fn table_lookup(
    net_ns_id: u64,
    dst: &[u8; 16],
    oif: Oif<'_>,
    flow: &Flow6,
) -> Option<(String, Option<[u8; 16]>)> {
    let mut ask = false;
    let found = {
        let routes = ROUTES.of(net_ns_id);
        let mut g = routes.lock();
        pol_route(&mut g, dst, oif, flow, &mut ask).map(|(node, at)| {
            let route = &g.items(node)[at].route;
            (route.iface.clone(), route.gateway)
        })
    };
    if ask {
        // Asking looks for a route itself, and the caller may hold locks.
        // SAFETY: the delayed work is a static.
        unsafe {
            workqueue::queue_delayed_work(workqueue::system_power_efficient_wq(), &ASK_WORK, 1)
        };
    }
    found
}

/// The place of the route that the packets of `flow` take to `dst`
/// (`fib6_table_lookup`, `fib6_select_path`). One of several that share the
/// packets is picked out of any device but with [`Oif::Only`].
fn pol_route(
    g: &mut Fib6,
    dst: &[u8; 16],
    oif: Oif<'_>,
    flow: &Flow6,
    ask: &mut bool,
) -> Option<(At, usize)> {
    let best = match oif {
        Oif::First(_) => Oif::Any,
        oif => oif,
    };
    let (node, at) = choose(g, dst, best, ask)?;
    let held = g.items(node);
    let picked = if held.len() > 1 {
        let hash = change::multipath_hash(dst, flow);
        let answering = sysctl::all(sysctl::Key::Forwarding) == 0;
        change::select_path(held, at, hash, answering)
    } else {
        at
    };
    let leaves_by = |name: &str| held[picked].route.iface == name;
    match oif {
        Oif::Only(name) if !leaves_by(name) => Some((node, at)),
        Oif::First(name) if !leaves_by(name) => {
            choose(g, dst, Oif::Only(name), ask).or(Some((node, picked)))
        }
        _ => Some((node, picked)),
    }
}

/// The place of the route to `dst`: one through a router that does not answer
/// only if there is no other, not even a less specific one. A router
/// itself does not look at that (`net->ipv6.devconf_all->forwarding`).
fn choose(routes: &mut Fib6, dst: &[u8; 16], oif: Oif<'_>, ask: &mut bool) -> Option<(At, usize)> {
    let now = monotonic_ns();
    let answering = if sysctl::all(sysctl::Key::Forwarding) == 0 {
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
    routes: &mut [NamespacedRoute],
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
            if matches!(oif, Oif::Only(name) if r.route.iface != name) {
                continue;
            }
            // `fib6_check_expired`.
            if r.route.valid_deadline_ns != 0 && now_ns >= r.route.valid_deadline_ns {
                continue;
            }
            if let (Some(ask), Some(since)) = (ask.as_deref_mut(), r.silent_since) {
                if now_ns.saturating_sub(since) >= ROUTER_PROBE_NS {
                    r.silent_since = Some(now_ns);
                    r.ask = true;
                    *ask = true;
                }
                continue;
            }
            // `IPV6_DECODE_PREF`: 1 low, 2 medium, 3 high.
            let preferred = matches!(oif, Oif::Prefer(name) if r.route.iface == name);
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
    redirects.retain(|r| r.in_use(now));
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
    // The gateways on `iface`, the most specific route's first.
    let mut routers: Vec<[u8; 16]> = Vec::new();
    {
        let routes = ROUTES.of(net_ns_id);
        let g = routes.lock();
        let mut up = g.longest(key(&dst));
        while let Some(node) = up {
            routers.extend(
                g.items(node)
                    .iter()
                    .map(|r| &r.route)
                    .filter(|r| r.iface == iface)
                    .filter(|r| r.valid_deadline_ns == 0 || now < r.valid_deadline_ns)
                    .filter_map(|r| r.gateway),
            );
            up = g.shorter(node);
        }
    }
    let key = (net_ns_id, dst);
    let mut table = REDIRECTS.lock();
    let mut kept = table.get_mut(&key).map(core::mem::take).unwrap_or_default();
    kept.retain(|r| r.in_use(now));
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
    router.is_some()
}

/// Forget the redirects `gone` picks by namespace, destination and content.
fn forget_redirects(gone: impl Fn(u64, &[u8; 16], &Redirect) -> bool) {
    if !REDIRECTED.load(Ordering::Relaxed) {
        return;
    }
    let mut table = REDIRECTS.lock();
    table.retain(|(net_ns_id, dst), redirects| {
        redirects.retain(|r| !gone(*net_ns_id, dst, r));
        !redirects.is_empty()
    });
    REDIRECTED.store(!table.is_empty(), Ordering::Relaxed);
}

/// A route takes the redirects of its router with it (`fib6_del_route`).
fn forget_orphaned_redirects() {
    if !REDIRECTED.load(Ordering::Relaxed) {
        return;
    }
    let mut routers: Vec<(u64, String, [u8; 16])> = Vec::new();
    ROUTES.for_each(|routes| {
        routers.extend(
            routes
                .inner_first()
                .filter_map(|r| Some((r.net_ns_id, r.route.iface.clone(), r.route.gateway?))),
        );
    });
    routers.sort_unstable();
    forget_redirects(|ns, _, r| {
        routers
            .binary_search_by(|(net_ns_id, iface, router)| {
                (*net_ns_id, iface.as_str(), router).cmp(&(ns, r.iface.as_str(), &r.router))
            })
            .is_err()
    });
}

/// `rt6_nh_dump_exceptions`: each destination that a route of `net_ns_id`
/// does not treat like the others, as a route of its own (`RTF_CACHE`), with
/// its path MTU if that is known.
pub(crate) fn exceptions_in(net_ns_id: u64) -> Vec<(Route, Option<u32>)> {
    let now = monotonic_ns();
    let mut routes: Fib6 = ROUTES.of(net_ns_id).lock().clone();
    let redirected: Vec<([u8; 16], Vec<Redirect>)> = REDIRECTS
        .lock()
        .iter_in(net_ns_id)
        .map(|(dst, redirects)| (*dst, redirects.clone()))
        .collect();
    let cached = |route: &Route, dst: [u8; 16], gateway, expires_ns| Route {
        prefix: dst,
        prefix_len: 128,
        gateway,
        valid_deadline_ns: expires_ns,
        ..route.clone()
    };
    // Each destination's, with the gateway of the route they belong to.
    type Cached = (Option<[u8; 16]>, Route, Option<u32>);
    let mut found: BTreeMap<[u8; 16], Vec<Cached>> = BTreeMap::new();
    for (dst, redirects) in redirected {
        for redirect in redirects.iter().filter(|r| r.in_use(now)) {
            let mut up = routes.longest(key(&dst));
            let from = loop {
                let Some(node) = up else {
                    break None;
                };
                let mut held = routes.items(node).iter().map(|r| &r.route);
                let of_router =
                    held.find(|r| r.iface == redirect.iface && r.gateway == Some(redirect.router));
                if of_router.is_some() {
                    break of_router;
                }
                up = routes.shorter(node);
            };
            if let Some(from) = from {
                let gateway = (redirect.target != dst).then_some(redirect.target);
                found.entry(dst).or_default().push((
                    from.gateway,
                    cached(from, dst, gateway, 0),
                    None,
                ));
            }
        }
    }
    for (dst, mtu, expires_ns) in crate::ipv6_stack::path_mtus_in(net_ns_id) {
        let Some((node, at)) = choose(&mut routes, &dst, Oif::Any, &mut false) else {
            continue;
        };
        let from = &routes.items(node)[at].route;
        let of_dst = found.entry(dst).or_default();
        if let Some((_, route, known)) = of_dst
            .iter_mut()
            .find(|(router, route, _)| *router == from.gateway && route.iface == from.iface)
        {
            route.valid_deadline_ns = expires_ns;
            *known = Some(mtu);
        } else {
            of_dst.push((
                from.gateway,
                cached(from, dst, from.gateway, expires_ns),
                Some(mtu),
            ));
        }
    }
    found
        .into_values()
        .flatten()
        .map(|(_, route, mtu)| (route, mtu))
        .collect()
}

/// Redirects held in `net_ns_id`.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn redirects_held_in(net_ns_id: u64) -> usize {
    REDIRECTS.lock().held_in(net_ns_id)
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    ROUTES.remove(net_ns_id);
    forget_redirects(|ns, _, _| ns == net_ns_id);
}

/// Drop every route out of an interface that is unregistered.
pub(crate) fn remove_interface(iface: &str) {
    ROUTES.for_each(|routes| routes.retain(|entry| entry.route.iface != iface));
    forget_redirects(|_, _, redirect| redirect.iface == iface);
}

/// Reset the table. Test-only.
#[doc(hidden)]
pub fn __reset_for_test() {
    ROUTES.for_each(|routes| *routes = Fib6::new());
    forget_redirects(|_, _, _| true);
}

#[cfg(any(test, feature = "kernel-test"))]
mod silent_router_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// `rt6_probe`: a router that did not answer is asked again when a packet
    /// would have gone to it, once a minute.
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
        let mut routes = [NamespacedRoute::new(NS, route, true)];
        routes[0].silent_since = Some(SINCE);
        for (now, due) in [
            (SINCE + ROUTER_PROBE_NS - 1, false),
            (SINCE + ROUTER_PROBE_NS, true),
            (SINCE + ROUTER_PROBE_NS + 1, false),
        ] {
            let mut ask = false;
            let found = find_rr_leaf(&mut routes, Oif::Any, now, Some(&mut ask));
            if found.is_some() {
                return TestResult::Fail("a silent router counted as one that answers");
            }
            if ask != due || core::mem::take(&mut routes[0].ask) != due {
                return TestResult::Fail("a silent router is not asked again once a minute");
            }
        }
        if find_rr_leaf(&mut routes, Oif::Any, SINCE, None) != Some(0) {
            return TestResult::Fail("the only router is not used");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ipv6_limits", smoke_v6_silent_router_is_asked_again);
}
