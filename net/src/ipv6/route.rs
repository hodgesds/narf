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

use narf_lib::sync::IrqSafeSpinLock;

use super::addrs::AddrScope;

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

#[derive(Clone, Debug)]
struct NamespacedRoute {
    net_ns_id: u64,
    route: Route,
}

static ROUTES: IrqSafeSpinLock<Vec<NamespacedRoute>> = IrqSafeSpinLock::new(Vec::new());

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
    g.push(NamespacedRoute { net_ns_id, route });
    // Keep the table sorted longest-prefix-first so lookup is a
    // straight forward scan.
    g.sort_by(|a, b| {
        b.route
            .prefix_len
            .cmp(&a.route.prefix_len)
            .then(a.route.metric.cmp(&b.route.metric))
    });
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

/// Walk routes and drop any whose deadline has elapsed.
pub fn age_tick(now_ns: u64) {
    let mut g = ROUTES.lock();
    g.retain(|r| r.route.valid_deadline_ns == 0 || now_ns < r.route.valid_deadline_ns);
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
    // Normal LPM lookup.
    let g = ROUTES.lock();
    for r in g
        .iter()
        .filter(|route| route.net_ns_id == net_ns_id)
        .map(|route| &route.route)
    {
        if match_prefix(dst, &r.prefix, r.prefix_len) {
            return match r.gateway {
                None => NextHop::Direct(r.iface.clone()),
                Some(gw) => NextHop::Gateway {
                    iface: r.iface.clone(),
                    gateway: gw,
                },
            };
        }
    }
    NextHop::Unreachable
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    ROUTES.lock().retain(|route| route.net_ns_id != net_ns_id);
}

/// Drop every route out of an interface that is unregistered.
pub(crate) fn remove_interface(iface: &str) {
    ROUTES.lock().retain(|entry| entry.route.iface != iface);
}

/// Reset the table. Test-only.
#[doc(hidden)]
pub fn __reset_for_test() {
    ROUTES.lock().clear();
}
