// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 routing table — longest-prefix-match over `(prefix, len)` tuples.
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
//! Stage-1 scope: a single ordered `Vec` of entries. Longest-prefix
//! search is O(N), trivially adequate for the dozen-entry tables that
//! arise from a couple of on-link prefixes plus a default route. The
//! search is bounded by `prefix_len` (longer first) so the first
//! match wins.
//!
//! Special cases:
//! - `fe80::/10`: always `Direct(iface)`. Link-local traffic is never
//!   forwarded; the scope-id (= iface name) is mandatory.
//! - `ff00::/8`: multicast; always `Direct(iface)` per the scope rules.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::addrs::AddrScope;
use super::exception::ExceptionTable;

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
/// from Router Advertisements. It is `max_addresses`' default: an interface
/// takes an address from no more prefixes than that.
pub const MAX_LEARNED: usize = 16;

#[derive(Clone, Debug)]
struct NamespacedRoute {
    net_ns_id: u64,
    route: Route,
    /// From a Router Advertisement (`RTF_ADDRCONF`). Another advertisement
    /// changes or removes it, and changes no route that is not one.
    learned: bool,
}

impl NamespacedRoute {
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

static ROUTES: IrqSafeSpinLock<Vec<NamespacedRoute>> = IrqSafeSpinLock::new(Vec::new());

/// `net->ipv6.sysctl.ip6_rt_gc_timeout`: a redirect that no packet has used
/// for this long is forgotten (`rt6_age_examine_exception`).
const REDIRECT_IDLE_NS: u64 = 60_000_000_000;

/// A better first hop for one destination (`rt6_do_redirect`).
#[derive(Debug)]
struct Redirect {
    iface: String,
    /// The gateway of the destination's route when the redirect came. The
    /// redirect ends when the route has another one.
    router: [u8; 16],
    /// The neighbour to send to; the destination itself when it is on-link.
    target: [u8; 16],
    used_ns: u64,
}

// Lock order: never held together with `ROUTES`.
static REDIRECTS: IrqSafeSpinLock<ExceptionTable<Redirect>> =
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
    let mut g = ROUTES.lock();
    g.retain(|r| {
        !(r.net_ns_id == net_ns_id
            && r.route.prefix == route.prefix
            && r.route.prefix_len == route.prefix_len
            && r.route.iface == route.iface)
    });
    insert_sorted(
        &mut g,
        NamespacedRoute {
            net_ns_id,
            route,
            learned: false,
        },
    );
}

/// Add `entry` behind the routes that are as good.
fn insert_sorted(routes: &mut Vec<NamespacedRoute>, entry: NamespacedRoute) {
    routes.push(entry);
    sort(routes);
}

/// Keep the table sorted longest-prefix-first so lookup is a
/// straight forward scan. Routes that are as good keep their order.
fn sort(routes: &mut [NamespacedRoute]) {
    routes.sort_by(|a, b| {
        b.route
            .prefix_len
            .cmp(&a.route.prefix_len)
            .then(a.route.metric.cmp(&b.route.metric))
    });
}

/// Install or refresh a route a Router Advertisement gave. It stands beside
/// a configured route to the same prefix instead of replacing it. Returns
/// false, and installs nothing, when the interface has [`MAX_LEARNED`] of
/// its kind (default routers or on-link prefixes) already.
pub(crate) fn learn_in(net_ns_id: u64, route: Route) -> bool {
    {
        let mut g = ROUTES.lock();
        if let Some(r) = g.iter_mut().find(|r| {
            r.is_learned(
                net_ns_id,
                &route.prefix,
                route.prefix_len,
                &route.iface,
                route.gateway,
            )
        }) {
            r.route.valid_deadline_ns = route.valid_deadline_ns;
            r.route.pref = route.pref;
            return true;
        }
        let held = g
            .iter()
            .filter(|r| {
                r.learned
                    && r.net_ns_id == net_ns_id
                    && r.route.iface == route.iface
                    && r.route.gateway.is_some() == route.gateway.is_some()
            })
            .count();
        if held >= MAX_LEARNED {
            return false;
        }
        insert_sorted(
            &mut g,
            NamespacedRoute {
                net_ns_id,
                route,
                learned: true,
            },
        );
    }
    super::timer::arm_gc();
    true
}

/// The neighbours `failed` did not answer. A learned route through one goes
/// behind those that are as good, so that the next advertised router is tried
/// (`find_rr_leaf`), and a redirect to one ends.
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
    let through_failed = |r: &NamespacedRoute| {
        r.learned
            && r.route
                .gateway
                .is_some_and(|gateway| has_failed(r.net_ns_id, &r.route.iface, &gateway))
    };
    {
        let mut g = ROUTES.lock();
        if g.iter().any(through_failed) {
            g.sort_by_key(through_failed);
            sort(&mut g);
        }
    }
    if REDIRECTED.load(Ordering::Relaxed) {
        forget_redirects(|ns, r| has_failed(ns, &r.iface, &r.target));
    }
}

/// Remove the route [`learn_in`] installed: its router or prefix was
/// advertised with a lifetime of 0.
pub(crate) fn forget_learned_in(
    net_ns_id: u64,
    prefix: &[u8; 16],
    prefix_len: u8,
    iface: &str,
    gateway: Option<[u8; 16]>,
) {
    ROUTES
        .lock()
        .retain(|r| !r.is_learned(net_ns_id, prefix, prefix_len, iface, gateway));
}

/// Remove a route by `(prefix, prefix_len, iface)`. Returns true iff a
/// matching entry existed.
pub fn remove(prefix: &[u8; 16], prefix_len: u8, iface: &str) -> bool {
    remove_in(iface_namespace(iface), prefix, prefix_len, iface)
}

pub fn remove_in(net_ns_id: u64, prefix: &[u8; 16], prefix_len: u8, iface: &str) -> bool {
    let mut g = ROUTES.lock();
    let before = g.len();
    g.retain(|r| {
        !(r.net_ns_id == net_ns_id
            && &r.route.prefix == prefix
            && r.route.prefix_len == prefix_len
            && r.route.iface == iface)
    });
    g.len() != before
}

/// Snapshot every route. Diagnostic use.
pub fn list_all() -> Vec<Route> {
    list_all_in(0)
}

pub fn list_all_in(net_ns_id: u64) -> Vec<Route> {
    ROUTES
        .lock()
        .iter()
        .filter(|entry| entry.net_ns_id == net_ns_id)
        .map(|entry| entry.route.clone())
        .collect()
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

/// Snapshot every IPv6 route.
pub fn snapshot() -> Vec<Ipv6RouteSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> Vec<Ipv6RouteSnapshot> {
    let g = ROUTES.lock();
    let mut out = Vec::with_capacity(g.len());
    for r in g
        .iter()
        .filter(|entry| entry.net_ns_id == net_ns_id)
        .map(|entry| &entry.route)
    {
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
    let mut g = ROUTES.lock();
    g.retain(|r| r.route.valid_deadline_ns == 0 || now_ns < r.route.valid_deadline_ns);
    g.iter().any(|r| r.route.valid_deadline_ns != 0)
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
/// Returns the most specific match. Link-local routes are honoured
/// even without a matching entry in the table — the iface is taken
/// from `scope_iface`. Multicast is similarly direct.
pub fn lookup(dst: &[u8; 16], scope_iface: Option<&str>) -> NextHop {
    lookup_in(0, dst, scope_iface)
}

pub fn lookup_in(net_ns_id: u64, dst: &[u8; 16], scope_iface: Option<&str>) -> NextHop {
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
                // Default: try to pick the first iface from the table.
                let g = ROUTES.lock();
                match g.iter().find(|route| route.net_ns_id == net_ns_id) {
                    Some(r) => NextHop::Direct(r.route.iface.clone()),
                    None => NextHop::Unreachable,
                }
            }
        };
    }
    let Some((iface, gateway)) = table_lookup(net_ns_id, dst) else {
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

/// The interface and gateway of the most specific route to `dst`.
fn table_lookup(net_ns_id: u64, dst: &[u8; 16]) -> Option<(String, Option<[u8; 16]>)> {
    let g = ROUTES.lock();
    g.iter()
        .filter(|route| route.net_ns_id == net_ns_id)
        .map(|route| &route.route)
        .find(|r| match_prefix(dst, &r.prefix, r.prefix_len))
        .map(|r| (r.iface.clone(), r.gateway))
}

/// Where a redirect sends packets for `dst`, whose route leads to `router`.
fn redirected(net_ns_id: u64, dst: &[u8; 16], iface: &str, router: &[u8; 16]) -> Option<[u8; 16]> {
    if !REDIRECTED.load(Ordering::Relaxed) {
        return None;
    }
    let now = narf_scheduler::narf_time::monotonic_ns();
    let key = (net_ns_id, *dst);
    let mut table = REDIRECTS.lock();
    let redirect = table.get_mut(&key)?;
    if now.saturating_sub(redirect.used_ns) < REDIRECT_IDLE_NS
        && redirect.iface == iface
        && &redirect.router == router
    {
        redirect.used_ns = now;
        return Some(redirect.target);
    }
    table.remove(&key);
    REDIRECTED.store(!table.is_empty(), Ordering::Relaxed);
    None
}

/// `from` says that `target` is the better first hop for `dst`
/// (`ip6_route_redirect`, `rt6_do_redirect`). Only the router that packets
/// for `dst` go to now can say so (RFC 4861 §8.1). Returns whether the
/// redirect was taken.
pub(crate) fn redirect_in(
    net_ns_id: u64,
    iface: &str,
    from: [u8; 16],
    dst: [u8; 16],
    target: [u8; 16],
) -> bool {
    let from_first_hop = matches!(
        lookup_in(net_ns_id, &dst, None),
        NextHop::Gateway { iface: out, gateway } if out == iface && gateway == from
    );
    if !from_first_hop {
        return false;
    }
    let Some((_, Some(router))) = table_lookup(net_ns_id, &dst) else {
        return false;
    };
    let mut table = REDIRECTS.lock();
    table.insert(
        (net_ns_id, dst),
        Redirect {
            iface: String::from(iface),
            router,
            target,
            used_ns: narf_scheduler::narf_time::monotonic_ns(),
        },
    );
    REDIRECTED.store(true, Ordering::Relaxed);
    true
}

/// Forget the redirects `gone` picks by namespace and content.
fn forget_redirects(gone: impl Fn(u64, &Redirect) -> bool) {
    let mut table = REDIRECTS.lock();
    table.retain(|(net_ns_id, _), redirect| !gone(*net_ns_id, redirect));
    REDIRECTED.store(!table.is_empty(), Ordering::Relaxed);
}

/// Redirects held in `net_ns_id`.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn redirects_held_in(net_ns_id: u64) -> usize {
    REDIRECTS.lock().held_in(net_ns_id)
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    ROUTES.lock().retain(|route| route.net_ns_id != net_ns_id);
    forget_redirects(|ns, _| ns == net_ns_id);
}

/// Drop every route out of an interface that is unregistered.
pub(crate) fn remove_interface(iface: &str) {
    ROUTES.lock().retain(|entry| entry.route.iface != iface);
    forget_redirects(|_, redirect| redirect.iface == iface);
}

/// Reset the table. Test-only.
#[doc(hidden)]
pub fn __reset_for_test() {
    ROUTES.lock().clear();
    forget_redirects(|_, _| true);
}
