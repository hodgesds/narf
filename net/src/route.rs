// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! IPv4 Forwarding Information Base (FIB) — routing table, longest-prefix-
//! match lookup, and source-address selection.
//!
//! ## Design rationale
//!
//! The table is a `Vec<Route>` kept sorted by `prefix_len` descending.
//! Lookup is O(n) linear scan — sufficient for a microkernel with at most a
//! handful of routes (loopback, two or three NICs, a default gateway). A
//! Patricia/CIDR trie (`fib_trie.c`) is the right data structure for a
//! full OS with thousands of routes, but it requires significant allocation
//! and complexity that has no payoff here. Document the choice so the
//! next engineer knows where to look.
//!
//! ## Linux references
//!
//! - `net/ipv4/fib_trie.c` `fib_table_lookup()` — performs LPM over the
//!   level-compressed trie. Our Vec scan replaces the trie.
//! - `net/ipv4/fib_semantics.c` `fib_check_nh()` — validates nexthop
//!   reachability; we do a lighter version (just prefix check).
//! - `net/ipv4/route.c` `ip_route_output_key_hash_rcu()` (around line 2780)
//!   calls `inet_select_addr` for source selection — our `src_for` mirrors
//!   that sequence.
//! - `net/ipv4/fib_semantics.c` `inet_select_addr()` (line 1294–1297) —
//!   picks the first local address in the same scope as the nexthop; we
//!   implement the same precedence: subnet-match first, then any local
//!   address on the egress interface.
//!
//! ## Loopback
//!
//! 127.0.0.0/8 is a special connected route installed at boot on the "lo"
//! interface. `route_lookup` for any 127.x.x.x address hits this route and
//! returns the loopback interface — the frame never goes to a NIC.
//!
//! ## Source-address selection (RFC 1122 §3.3.5)
//!
//! 1. Look up the route for `dst`.
//! 2. If `route.src_hint` is set, use it directly.
//! 3. Otherwise scan the egress interface's addresses for one that is in
//!    the same subnet as the gateway (or as `dst` if there is no gateway).
//! 4. Fall back to the first address on the interface.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::ifaddr::{iface_addrs, prefix_to_mask, IfaceAddr};
use crate::ipv4::Ipv4Addr;
use crate::per_net::PerNet;

// ── Types ──────────────────────────────────────────────────────────────

/// IPv4 network (address + CIDR prefix length).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Net {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Net {
    /// True iff `ip` falls within this network.
    #[inline]
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = prefix_to_mask(self.prefix_len);
        (self.addr.to_u32() & mask) == (ip.to_u32() & mask)
    }
}

/// Route scope — mirrors Linux `RT_SCOPE_*`.
/// Ref: `include/uapi/linux/rtnetlink.h` enum rt_scope_t.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Route to a specific host directly reachable.
    Host = 254,
    /// Link-scope — direct delivery, no gateway.
    Link = 253,
    /// Universe — requires a gateway to reach.
    Universe = 0,
}

/// Route table IDs (subset of Linux RT_TABLE_*).
pub const TABLE_MAIN: u8 = 254;
pub const TABLE_LOCAL: u8 = 255;
pub const TABLE_DEFAULT: u8 = 253;

/// A single routing table entry.
#[derive(Clone, Debug)]
pub struct Route {
    /// Network namespace that owns this FIB entry.
    pub net_ns_id: u64,
    /// Destination network (address + prefix length).
    pub dst: Ipv4Net,
    /// Next-hop router. `None` means the destination is directly connected
    /// (link-local delivery). Ref: Linux `fib_nh.fib_nh_gw4`.
    pub gateway: Option<Ipv4Addr>,
    /// Egress interface name.
    pub iface: String,
    /// Preferred source address hint. When set, `src_for` skips the
    /// address scan and uses this directly.
    pub src_hint: Option<Ipv4Addr>,
    /// Route metric (lower is better). Used for tie-breaking when two
    /// routes have equal prefix length.
    pub metric: u32,
    pub scope: Scope,
    pub table: u8,
    /// `rtm_protocol`: who installed the route (`RTPROT_KERNEL` for the
    /// kernel's own connected and local routes, `RTPROT_BOOT` for an
    /// administrator's, `RTPROT_DHCP`, `RTPROT_RA`, ...). Reported back in
    /// dumps exactly as installed; NetworkManager's platform cache matches
    /// its routes by it.
    pub protocol: u8,
}

/// `RTPROT_KERNEL`: a route the kernel installed itself.
pub const RTPROT_KERNEL: u8 = 2;

/// Which existing routes an `RTM_DELROUTE` names. `fib_table_delete`
/// removes the first alias matching every attribute the request carried;
/// an omitted attribute matches anything.
#[derive(Clone, Copy, Debug, Default)]
pub struct RouteMatch<'a> {
    pub iface: Option<&'a str>,
    pub metric: Option<u32>,
    pub gateway: Option<Ipv4Addr>,
    /// 0 (`RTPROT_UNSPEC`) matches any protocol.
    pub protocol: u8,
}

impl RouteMatch<'_> {
    fn matches(&self, route: &Route) -> bool {
        self.iface.is_none_or(|iface| route.iface == iface)
            && self.metric.is_none_or(|metric| route.metric == metric)
            && self
                .gateway
                .is_none_or(|gateway| route.gateway == Some(gateway))
            && (self.protocol == 0 || route.protocol == self.protocol)
    }
}

/// Result of a successful route lookup.
#[derive(Clone, Debug)]
pub struct RouteResult {
    /// Egress interface.
    pub iface: String,
    /// Next-hop IP (gateway, or `dst` itself for direct delivery).
    pub nexthop: Ipv4Addr,
    /// Preferred source address (after `src_for` is run).
    pub src: Ipv4Addr,
    /// The raw gateway (for callers that need to distinguish direct from
    /// routed delivery).
    pub gateway: Option<Ipv4Addr>,
}

// ── Global table ───────────────────────────────────────────────────────

/// The routing table of each network namespace. Maintained sorted by
/// `prefix_len` descending so the first match in a linear scan is always the
/// longest prefix.
static ROUTE_TABLE: PerNet<Route> = PerNet::new();

// ── Public API ─────────────────────────────────────────────────────────

/// Add a route, replacing the same destination/interface/table/metric
/// in this namespace.
///
/// It goes behind those with as long a prefix and as low a metric, so
/// `route_lookup` always finds the longest match first.
pub fn route_add(route: Route) {
    insert_route(&mut ROUTE_TABLE.of_mut(route.net_ns_id).lock(), route);
}

fn insert_route(g: &mut Vec<Route>, route: Route) {
    // Replace only the same alias: Linux keys a FIB alias by (table, dst/len,
    // tos, priority), so a default route at another metric is a separate
    // route that must survive. NetworkManager installs a device's default at
    // a temporary metric and then the final one before deleting the
    // temporary: replacing across metrics made that delete remove the only
    // default route.
    g.retain(|r| {
        !(r.dst == route.dst
            && r.iface == route.iface
            && r.table == route.table
            && r.metric == route.metric)
    });
    // Longest prefix first; ties by metric ascending, then the older one.
    let rank = |r: &Route| (core::cmp::Reverse(r.dst.prefix_len), r.metric);
    let at = g.partition_point(|r| rank(r) <= rank(&route));
    g.insert(at, route);
}

/// Delete the first route whose (dst, iface, table) matches.
pub fn route_delete(dst: Ipv4Net, iface_name: &str, table: u8) {
    route_delete_in(0, dst, iface_name, table);
}

pub fn route_delete_in(net_ns_id: u64, dst: Ipv4Net, iface_name: &str, table: u8) {
    let _ = route_delete_matching_in(
        net_ns_id,
        dst,
        table,
        RouteMatch {
            iface: Some(iface_name),
            ..RouteMatch::default()
        },
    );
}

/// `fib_table_delete`: remove the first route at `dst` in `table` whose
/// attributes satisfy `m`. Returns whether one was removed (`-ESRCH` when not).
pub fn route_delete_matching_in(
    net_ns_id: u64,
    dst: Ipv4Net,
    table: u8,
    m: RouteMatch<'_>,
) -> bool {
    let table_of = ROUTE_TABLE.of(net_ns_id);
    let mut g = table_of.lock();
    if let Some(pos) = g
        .iter()
        .position(|r| r.dst == dst && r.table == table && m.matches(r))
    {
        g.remove(pos);
        true
    } else {
        false
    }
}

/// Snapshot of all routes (cheapest debug / test tool).
pub fn route_list() -> Vec<Route> {
    route_list_in(0)
}

pub fn route_list_in(net_ns_id: u64) -> Vec<Route> {
    ROUTE_TABLE.of(net_ns_id).lock().to_vec()
}

/// How many routes and rules namespace `net_ns_id` has.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    ROUTE_TABLE.of(net_ns_id).lock().len() + FIB_RULES.of(net_ns_id).lock().len()
}

/// `fib_net_exit`: the routes and the rules go with their namespace.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    ROUTE_TABLE.remove(net_ns_id);
    FIB_RULES.remove(net_ns_id);
}

/// Drop every route out of an interface that is unregistered (Linux
/// `fib_flush` after `fib_sync_down_dev`).
pub(crate) fn remove_interface(iface_name: &str) {
    ROUTE_TABLE.for_each(|routes| routes.retain(|route| route.iface != iface_name));
}

/// Re-home every route whose egress device is being moved to another network
/// namespace. Called in the same interface-admin transaction as ownership.
pub(crate) fn move_iface_routes(iface_name: &str, net_ns_id: u64) {
    let mut moved = Vec::new();
    ROUTE_TABLE.for_each(|routes| {
        moved.extend(
            routes
                .iter()
                .filter(|route| route.iface == iface_name && route.net_ns_id != net_ns_id)
                .cloned(),
        );
        routes.retain(|route| route.iface != iface_name || route.net_ns_id == net_ns_id);
    });
    for mut route in moved {
        route.net_ns_id = net_ns_id;
        route_add(route);
    }
}

/// Snapshot of one route in the form `/proc/net/route` expects.
/// Mirrors what Linux's `rt_cache_seq_show` emits per row.
#[derive(Clone, Debug)]
pub struct RouteSnapshot {
    pub iface: String,
    pub dst: [u8; 4],
    pub gateway: [u8; 4],
    /// Linux flag bits: 1=UP, 2=GATEWAY, 4=HOST, 0x10=DYNAMIC, ...
    pub flags: u16,
    pub refcnt: u32,
    pub use_count: u32,
    pub metric: u32,
    pub mask: [u8; 4],
    pub mtu: u32,
    pub window: u32,
    pub irtt: u32,
}

/// Snapshot the routing table in `/proc/net/route` row shape.
pub fn snapshot() -> Vec<RouteSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> Vec<RouteSnapshot> {
    let table = ROUTE_TABLE.of(net_ns_id);
    let g = table.lock();
    let mut out = Vec::new();
    for r in g.iter() {
        // RTF_UP is always set; RTF_GATEWAY when a gateway exists.
        let mut flags: u16 = 0x0001;
        if r.gateway.is_some() {
            flags |= 0x0002;
        }
        let gateway = r.gateway.map(|g| g.0).unwrap_or([0u8; 4]);
        let mask = u32::to_be_bytes(prefix_to_mask(r.dst.prefix_len));
        out.push(RouteSnapshot {
            iface: r.iface.clone(),
            dst: r.dst.addr.0,
            gateway,
            flags,
            refcnt: 0,
            use_count: 0,
            metric: r.metric,
            mask,
            mtu: 0,
            window: 0,
            irtt: 0,
        });
    }
    out
}

/// Longest-prefix-match lookup for `dst`.
///
/// Returns the first `Route` (highest prefix_len) whose `dst` network
/// contains `ip`. Falls back to the default route (0.0.0.0/0) if
/// present. Returns `None` only if no route matches at all.
///
/// Ref: Linux `fib_table_lookup()` in `net/ipv4/fib_trie.c` — same
/// semantics, much simpler implementation.
pub fn route_lookup_raw(ip: Ipv4Addr) -> Option<Route> {
    route_lookup_raw_in(0, ip)
}

pub fn route_lookup_raw_in(net_ns_id: u64, ip: Ipv4Addr) -> Option<Route> {
    route_lookup_raw_oif_in(net_ns_id, ip, None)
}

pub(crate) fn route_lookup_raw_oif_in(
    net_ns_id: u64,
    ip: Ipv4Addr,
    oif: Option<&str>,
) -> Option<Route> {
    lookup_raw(net_ns_id, ip, oif, None)
}

fn lookup_raw(
    net_ns_id: u64,
    ip: Ipv4Addr,
    oif: Option<&str>,
    preferred: Option<&str>,
) -> Option<Route> {
    let table = ROUTE_TABLE.of(net_ns_id);
    let table = table.lock();
    let mut matches = table
        .iter()
        .filter(|r| oif.is_none_or(|name| r.iface == name) && r.dst.contains(ip));
    let best = matches.next()?;
    if let Some(name) = preferred.filter(|name| *name != best.iface) {
        // The FIB is sorted by longest prefix, then lowest metric. Only
        // equally ranked routes can use the arrival device as a tiebreaker.
        if let Some(route) = matches
            .take_while(|r| r.dst.prefix_len == best.dst.prefix_len && r.metric == best.metric)
            .find(|r| r.table == best.table && r.iface == name)
        {
            return Some(route.clone());
        }
    }
    Some(best.clone())
}

/// Full lookup: returns a `RouteResult` with the egress iface, nexthop
/// IP, and chosen source address. This is what the send paths call.
///
/// Source-address selection steps (RFC 1122 §3.3.5):
/// 1. `route.src_hint` if set.
/// 2. An address on the egress iface that covers the nexthop / dst.
/// 3. The first address on the egress iface.
pub fn route_lookup(dst: Ipv4Addr) -> Option<RouteResult> {
    route_lookup_in(0, dst)
}

pub fn route_lookup_in(net_ns_id: u64, dst: Ipv4Addr) -> Option<RouteResult> {
    route_lookup_preferred_in(net_ns_id, dst, None)
}

/// One fwmark policy rule (`ip rule add fwmark M table T`,
/// Linux `fib_rules`): packets whose mark matches select `table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FibRule {
    pub net_ns_id: u64,
    pub priority: u32,
    pub mark: u32,
    pub mask: u32,
    pub table: u8,
}

static FIB_RULES: PerNet<FibRule> = PerNet::new();

pub fn fib_rule_add(rule: FibRule) {
    let rules = FIB_RULES.of_mut(rule.net_ns_id);
    let mut rules = rules.lock();
    rules.retain(|r| r.priority != rule.priority);
    rules.push(rule);
    rules.sort_by_key(|r| r.priority);
}

pub fn fib_rule_delete(net_ns_id: u64, priority: u32) -> bool {
    let rules = FIB_RULES.of(net_ns_id);
    let mut rules = rules.lock();
    let before = rules.len();
    rules.retain(|r| r.priority != priority);
    rules.len() != before
}

pub fn fib_rules_in(net_ns_id: u64) -> Vec<FibRule> {
    FIB_RULES.of(net_ns_id).lock().to_vec()
}

/// Table a packet mark selects, if any rule matches.
pub fn fib_rule_table(net_ns_id: u64, mark: u32) -> Option<u8> {
    if mark == 0 {
        return None;
    }
    FIB_RULES
        .of(net_ns_id)
        .lock()
        .iter()
        .find(|r| mark & r.mask == r.mark & r.mask)
        .map(|r| r.table)
}

/// `ip_route_output` with `flowi4_mark` (SO_MARK, #4093): a
/// matching fwmark rule restricts the lookup to its table; no
/// match (or no route in that table) falls through to the main
/// lookup, as Linux's rule walk does.
pub fn route_lookup_marked_in(net_ns_id: u64, dst: Ipv4Addr, mark: u32) -> Option<RouteResult> {
    if let Some(table_id) = fib_rule_table(net_ns_id, mark) {
        let route = ROUTE_TABLE
            .of(net_ns_id)
            .lock()
            .iter()
            .find(|r| r.table == table_id && r.dst.contains(dst))
            .cloned();
        if let Some(route) = route {
            let nexthop = route.gateway.unwrap_or(dst);
            let src = choose_src(&route, nexthop);
            return Some(RouteResult {
                iface: route.iface,
                nexthop,
                src,
                gateway: route.gateway,
            });
        }
    }
    route_lookup_in(net_ns_id, dst)
}

pub(crate) fn route_lookup_preferred_in(
    net_ns_id: u64,
    dst: Ipv4Addr,
    preferred: Option<&str>,
) -> Option<RouteResult> {
    let route = lookup_raw(net_ns_id, dst, None, preferred)?;
    let nexthop = route.gateway.unwrap_or(dst);
    let src = choose_src(&route, nexthop);
    Some(RouteResult {
        iface: route.iface,
        nexthop,
        src,
        gateway: route.gateway,
    })
}

/// `ip_route_output_key_hash_rcu` with `flowi4_oif` set (SO_BINDTODEVICE,
/// IP_UNICAST_IF, an IP_PKTINFO ifindex): `fib_lookup` takes only a route
/// whose nexthop device is `oif` (`fib_lookup_good_nhc`: `flp->flowi4_oif !=
/// nhc->nhc_oif` → skip). With no such route the destination is taken as
/// on-link through `oif` ("Apparently, routing tables are wrong. Assume,
/// that the destination is on link."), sourced from the device's first
/// address (`inet_select_addr(dev_out, 0, RT_SCOPE_LINK)`).
pub fn route_lookup_oif_in(net_ns_id: u64, dst: Ipv4Addr, oif: &str) -> RouteResult {
    let route = route_lookup_raw_oif_in(net_ns_id, dst, Some(oif));
    match route {
        Some(route) => {
            let nexthop = route.gateway.unwrap_or(dst);
            let src = choose_src(&route, nexthop);
            RouteResult {
                iface: route.iface,
                nexthop,
                src,
                gateway: route.gateway,
            }
        }
        None => RouteResult {
            iface: String::from(oif),
            nexthop: dst,
            src: iface_addrs(oif)
                .first()
                .map(|ia| ia.addr)
                .unwrap_or(Ipv4Addr::UNSPECIFIED),
            gateway: None,
        },
    }
}

/// Source-address selection function — exported so `tcp_stack` and
/// `udp_sock` can call it directly without repeating the lookup.
///
/// Returns `(iface_name, src_ip, gateway_ip)` or `None` if no route
/// and no source address exist.
pub fn src_for(dst: Ipv4Addr) -> Option<(String, Ipv4Addr, Option<Ipv4Addr>)> {
    let r = route_lookup(dst)?;
    Some((r.iface, r.src, r.gateway))
}

// ── Connected-route helpers (called from ifaddr) ────────────────────────

/// Install a connected (link-scope) route for `addr/prefix_len` on
/// `iface_name`. Called by `ifaddr::iface_add_addr`.
/// Ref: Linux `fib_frontend.c:fib_add_ifaddr`.
pub fn install_connected_route(iface_name: &str, addr: Ipv4Addr, prefix_len: u8) {
    let ns = crate::iface::lookup(iface_name).map_or(0, |dev| dev.net_ns_id);
    update_connected_route(
        ns,
        iface_name,
        IfaceAddr { addr, prefix_len },
        None,
        Some(addr),
    );
}

/// The first address in each prefix supplies the kernel connected route's
/// preferred source, as in Linux `fib_add_ifaddr`. Address updates share
/// the address-table lock while applying this change to the routing table.
pub(crate) fn update_connected_route(
    ns: u64,
    iface_name: &str,
    address: IfaceAddr,
    old: Option<Ipv4Addr>,
    new: Option<Ipv4Addr>,
) {
    let dst = Ipv4Net {
        addr: address.network(),
        prefix_len: address.prefix_len,
    };
    let (table, scope) = connected_route_placement(iface_name);
    let routes = ROUTE_TABLE.of_mut(ns);
    let mut routes = routes.lock();
    if old == new {
        // Re-adding an unchanged address normally finds its connected
        // route already installed — but a FIB flush (route::__reset_for_test,
        // or an RTM_DELROUTE of the prefix route) can remove the route
        // while the address survives, and this is the only path that can
        // put it back: the caller sees the address as already present. A
        // flushed 127.0.0.0/8 left `for_dst(127.0.0.1)` matching a stray
        // default route and egressing the physical NIC. Install the route
        // when it is missing; an existing route — including one an
        // administrator installed with its own prefsrc — is left alone.
        if let Some(src) = new {
            let missing = !routes.iter().any(|r| {
                r.dst == dst && r.iface == iface_name && r.table == table && r.metric == 0
            });
            if missing {
                insert_route(
                    &mut routes,
                    Route {
                        net_ns_id: ns,
                        dst,
                        gateway: None,
                        iface: String::from(iface_name),
                        src_hint: Some(src),
                        metric: 0,
                        scope,
                        table,
                        protocol: RTPROT_KERNEL,
                    },
                );
            }
        }
        return;
    }
    if let Some(i) = routes
        .iter()
        .position(|r| r.dst == dst && r.iface == iface_name && r.table == table && r.metric == 0)
    {
        // Preserve a route installed independently, including an administrator's prefsrc.
        let r = &mut routes[i];
        if r.protocol == RTPROT_KERNEL && r.gateway.is_none() && r.src_hint == old {
            if new.is_some() {
                r.src_hint = new;
            } else {
                routes.remove(i);
            }
        }
    } else if let Some(src) = new {
        insert_route(
            &mut routes,
            Route {
                net_ns_id: ns,
                dst,
                gateway: None,
                iface: String::from(iface_name),
                src_hint: Some(src),
                metric: 0,
                scope,
                table,
                protocol: RTPROT_KERNEL,
            },
        );
    }
}

/// Where an address's prefix route goes (Linux `fib_add_ifaddr` →
/// `fib_magic`): on a loopback device the prefix is RTN_LOCAL, which
/// `fib_magic` files in the local table at host scope (`local 127.0.0.0/8
/// dev lo table local scope host`, the same route `install_loopback_route`
/// installs); every other device gets a link-scope main-table route.
fn connected_route_placement(iface_name: &str) -> (u8, Scope) {
    if iface_name == "lo" {
        (TABLE_LOCAL, Scope::Host)
    } else {
        (TABLE_MAIN, Scope::Link)
    }
}

/// Remove the connected route that was auto-installed for `addr/prefix_len`.
/// Called by `ifaddr::iface_del_addr`.
///
/// `fib_del_ifaddr` removes the kernel's own prefix route only — metric 0,
/// RTPROT_KERNEL — so a route to the same prefix that another owner
/// installed (NetworkManager's, at the device metric) survives, and an
/// address added with IFA_F_NOPREFIXROUTE removes nothing.
pub fn remove_connected_route(iface_name: &str, addr: Ipv4Addr, prefix_len: u8) {
    let ns = crate::iface::lookup(iface_name).map_or(0, |dev| dev.net_ns_id);
    update_connected_route(
        ns,
        iface_name,
        IfaceAddr { addr, prefix_len },
        Some(addr),
        None,
    );
}

/// Install the loopback route (127.0.0.0/8 → "lo"). Must be called at
/// network init after the loopback interface is registered. Idempotent.
pub fn install_loopback_route() {
    route_add(Route {
        net_ns_id: 0,
        dst: Ipv4Net {
            addr: Ipv4Addr([127, 0, 0, 0]),
            prefix_len: 8,
        },
        gateway: None,
        iface: String::from("lo"),
        src_hint: Some(Ipv4Addr([127, 0, 0, 1])),
        metric: 0,
        scope: Scope::Host,
        table: TABLE_LOCAL,
        protocol: crate::route::RTPROT_KERNEL,
    });
}

// ── Internal helpers ───────────────────────────────────────────────────

/// Pick the best source address for the given route + nexthop. Returns
/// `Ipv4Addr::UNSPECIFIED` as a last resort (caller should treat that as
/// "no address configured on the egress interface").
fn choose_src(route: &Route, nexthop: Ipv4Addr) -> Ipv4Addr {
    // Step 1: explicit hint.
    if let Some(h) = route.src_hint {
        return h;
    }

    iface_src_for(&route.iface, nexthop)
}

/// Select a sender address on this link for a next hop (Linux `inet_select_addr`).
pub(crate) fn iface_src_for(iface_name: &str, nexthop: Ipv4Addr) -> Ipv4Addr {
    let addrs: Vec<IfaceAddr> = iface_addrs(iface_name);
    for ia in &addrs {
        if ia.covers(nexthop) {
            return ia.addr;
        }
    }

    // Step 3: first address on the interface.
    addrs
        .first()
        .map(|ia| ia.addr)
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

// ── Test helpers ───────────────────────────────────────────────────────

/// Give namespace `net_ns_id` `n` rules.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn fill_rules_for_test(net_ns_id: u64, n: usize) {
    let rule = |priority| FibRule {
        net_ns_id,
        priority,
        mark: 1,
        mask: 0,
        table: 0,
    };
    let rules = FIB_RULES.of_mut(net_ns_id);
    rules.lock().extend((0..n as u32).map(rule));
}

/// Flush the routing table. For unit tests only.
#[doc(hidden)]
pub fn __reset_for_test() {
    ROUTE_TABLE.for_each(Vec::clear);
}
