// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! IPv4 Forwarding Information Base (FIB) — routing table, longest-prefix-
//! match lookup, and source-address selection.
//!
//! ## Design rationale
//!
//! Each namespace has its tables (`net->ipv4.fib_table_hash`), and each table
//! is a trie over address prefixes ([`crate::prefix_trie`]). The routes of
//! one prefix are together, by metric. A lookup goes from the longest prefix
//! that has the address to shorter ones, so it takes at most 33 steps however
//! many routes there are, and allocates nothing.
//!
//! Which tables a lookup reads, and in which order, the policy rules say: the
//! local table, the tables of the matching rules, main, default
//! (`fib_default_rules_init`).
//!
//! ## Linux references
//!
//! - `net/ipv4/fib_trie.c` `fib_table_lookup()` — performs LPM over the
//!   level-compressed trie. Here each node has two children.
//! - `net/core/fib_rules.c` `fib_rules_lookup()` — the order of the tables.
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
use crate::prefix_trie::PrefixTrie;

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

/// `ip` as a [`PrefixTrie`] key.
fn key(ip: Ipv4Addr) -> u128 {
    u128::from(ip.to_u32()) << 96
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

/// The routing tables of a network namespace (`net->ipv4.fib_table_hash`).
/// One that had a route stays, as in Linux (`fib_new_table`).
#[derive(Debug, Default)]
struct Fib {
    /// By table ID.
    tables: Vec<(u8, PrefixTrie<Route>)>,
}

impl Fib {
    const fn new() -> Self {
        Self { tables: Vec::new() }
    }

    /// `fib_get_table`.
    fn table(&self, id: u8) -> Option<&PrefixTrie<Route>> {
        let at = self.tables.binary_search_by_key(&id, |t| t.0).ok()?;
        Some(&self.tables[at].1)
    }

    fn table_mut(&mut self, id: u8) -> Option<&mut PrefixTrie<Route>> {
        let at = self.tables.binary_search_by_key(&id, |t| t.0).ok()?;
        Some(&mut self.tables[at].1)
    }

    /// `fib_new_table`.
    fn new_table(&mut self, id: u8) -> &mut PrefixTrie<Route> {
        let at = match self.tables.binary_search_by_key(&id, |t| t.0) {
            Ok(at) => at,
            Err(at) => {
                self.tables.insert(at, (id, PrefixTrie::new()));
                at
            }
        };
        &mut self.tables[at].1
    }

    /// Every route in the order Linux lists them: the tables by their ID, and
    /// each as [`PrefixTrie::by_address`] says (`fib_table_dump`).
    fn routes(&self) -> impl Iterator<Item = &Route> {
        self.tables.iter().flat_map(|(_, table)| table.by_address())
    }

    fn len(&self) -> usize {
        self.tables.iter().map(|(_, table)| table.len()).sum()
    }

    fn retain(&mut self, mut keep: impl FnMut(&mut Route) -> bool) {
        for (_, table) in &mut self.tables {
            table.retain(&mut keep);
        }
    }
}

static ROUTE_TABLE: PerNet<Fib> = PerNet::new(Fib::new());

// ── Public API ─────────────────────────────────────────────────────────

/// Add a route, replacing the same destination/interface/table/metric
/// in this namespace.
///
/// It goes behind those with as long a prefix and as low a metric, so
/// `route_lookup` always finds the longest match first.
pub fn route_add(route: Route) {
    insert_route(&mut ROUTE_TABLE.of_mut(route.net_ns_id).lock(), route);
}

fn insert_route(fib: &mut Fib, route: Route) {
    // Replace only the same alias: Linux keys a FIB alias by (table, dst/len,
    // tos, priority), so a default route at another metric is a separate
    // route that must survive. NetworkManager installs a device's default at
    // a temporary metric and then the final one before deleting the
    // temporary: replacing across metrics made that delete remove the only
    // default route.
    let table = fib.new_table(route.table);
    let same = |r: &Route| r.dst == route.dst && r.iface == route.iface && r.metric == route.metric;
    if let Some(node) = table.find(key(route.dst.addr), route.dst.prefix_len) {
        if let Some(at) = table.items(node).iter().position(same) {
            table.remove(node, at);
        }
    }
    // By metric ascending, then the older one.
    let (dst, metric) = (route.dst, route.metric);
    table.insert(key(dst.addr), dst.prefix_len, route, |routes| {
        routes.partition_point(|r| r.metric <= metric)
    });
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
    let mut fib = table_of.lock();
    let Some(table) = fib.table_mut(table) else {
        return false;
    };
    let Some(node) = table.find(key(dst.addr), dst.prefix_len) else {
        return false;
    };
    let found = table
        .items(node)
        .iter()
        .position(|r| r.dst == dst && m.matches(r));
    if let Some(at) = found {
        table.remove(node, at);
    }
    found.is_some()
}

/// Snapshot of all routes (cheapest debug / test tool).
pub fn route_list() -> Vec<Route> {
    route_list_in(0)
}

pub fn route_list_in(net_ns_id: u64) -> Vec<Route> {
    ROUTE_TABLE.of(net_ns_id).lock().routes().cloned().collect()
}

/// Whether there is a table `id` (`fib_get_table`). The local table and main
/// are always there.
pub(crate) fn table_exists_in(net_ns_id: u64, id: u8) -> bool {
    matches!(id, TABLE_LOCAL | TABLE_MAIN) || ROUTE_TABLE.of(net_ns_id).lock().table(id).is_some()
}

/// How many routes and rules namespace `net_ns_id` has.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    // One lock after the other: a lookup takes the routes' while it holds the
    // rules'.
    let routes = ROUTE_TABLE.of(net_ns_id).lock().len();
    routes + FIB_RULES.of(net_ns_id).lock().len()
}

/// `fib_net_exit`: the routes and the rules go with their namespace.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    ROUTE_TABLE.remove(net_ns_id);
    FIB_RULES.remove(net_ns_id);
}

/// Drop every route out of an interface that is unregistered (Linux
/// `fib_flush` after `fib_sync_down_dev`).
pub(crate) fn remove_interface(iface_name: &str) {
    ROUTE_TABLE.for_each(|fib| fib.retain(|route| route.iface != iface_name));
}

/// Re-home every route whose egress device is being moved to another network
/// namespace. Called in the same interface-admin transaction as ownership.
pub(crate) fn move_iface_routes(iface_name: &str, net_ns_id: u64) {
    let mut moved = Vec::new();
    ROUTE_TABLE.for_each(|fib| {
        moved.extend(
            fib.routes()
                .filter(|route| route.iface == iface_name && route.net_ns_id != net_ns_id)
                .cloned(),
        );
        fib.retain(|route| route.iface != iface_name || route.net_ns_id == net_ns_id);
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

/// Snapshot the main table in `/proc/net/route` row shape: `fib_route_seq_ops`
/// lists no other one, in the order of [`PrefixTrie::by_address`].
pub fn snapshot() -> Vec<RouteSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> Vec<RouteSnapshot> {
    let fib = ROUTE_TABLE.of(net_ns_id);
    let fib = fib.lock();
    let mut out = Vec::new();
    for r in fib
        .table(TABLE_MAIN)
        .into_iter()
        .flat_map(|t| t.by_address())
    {
        // `fib_flag_trans`: RTF_UP is always set; RTF_GATEWAY when a gateway
        // exists; RTF_HOST for a full prefix.
        let mut flags: u16 = 0x0001;
        if r.gateway.is_some() {
            flags |= 0x0002;
        }
        if r.dst.prefix_len >= 32 {
            flags |= 0x0004;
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
/// The local table is asked first, then main, then default, and the first one
/// with a route to `ip` answers (`fib_default_rules_init`). Within a table it
/// is the longest prefix, and of its routes the first of the lowest metric.
/// Returns `None` only if no route matches at all.
///
/// Ref: Linux `fib_table_lookup()` in `net/ipv4/fib_trie.c`.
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
    lookup_raw(net_ns_id, ip, oif, None, 0)
}

/// What `fib_default_rules_init` gives the rules for main and default. The one
/// for the local table has 0, and is before any other.
const MAIN_PRIORITY: u32 = 32_766;
const DEFAULT_PRIORITY: u32 = 32_767;

/// `fib_rules_lookup`: the first table, in the order of the rules, that has a
/// route.
fn lookup_raw(
    net_ns_id: u64,
    ip: Ipv4Addr,
    oif: Option<&str>,
    preferred: Option<&str>,
    mark: u32,
) -> Option<Route> {
    let find = |fib: &Fib, id: u8| {
        let table = fib.table(id)?;
        table_lookup(table, ip, oif, preferred).cloned()
    };
    let fib = ROUTE_TABLE.of(net_ns_id);
    if mark == 0 {
        let fib = fib.lock();
        return [TABLE_LOCAL, TABLE_MAIN, TABLE_DEFAULT]
            .into_iter()
            .find_map(|id| find(&fib, id));
    }
    // Lock order: the rules, then the routes.
    let rules = FIB_RULES.of(net_ns_id);
    let rules = rules.lock();
    let fib = fib.lock();
    let of_rules = |priorities: core::ops::RangeInclusive<u32>| {
        rules
            .iter()
            .filter(move |r| priorities.contains(&r.priority) && r.selects(mark))
            .map(|r| r.table)
    };
    let mut tables = core::iter::once(TABLE_LOCAL)
        .chain(of_rules(0..=MAIN_PRIORITY - 1))
        .chain(core::iter::once(TABLE_MAIN))
        .chain(of_rules(MAIN_PRIORITY..=DEFAULT_PRIORITY - 1))
        .chain(core::iter::once(TABLE_DEFAULT))
        .chain(of_rules(DEFAULT_PRIORITY..=u32::MAX));
    tables.find_map(|id| find(&fib, id))
}

/// `fib_table_lookup`: the route of the longest prefix that has one out of
/// `oif`. Of those with its metric, one out of `preferred` goes first.
fn table_lookup<'a>(
    table: &'a PrefixTrie<Route>,
    ip: Ipv4Addr,
    oif: Option<&str>,
    preferred: Option<&str>,
) -> Option<&'a Route> {
    let mut at = table.longest(key(ip));
    while let Some(node) = at {
        let mut routes = table
            .items(node)
            .iter()
            .filter(|r| oif.is_none_or(|name| r.iface == name));
        if let Some(best) = routes.next() {
            // Only equally ranked routes can use the arrival device as a
            // tiebreaker.
            let liked = preferred
                .filter(|name| *name != best.iface)
                .and_then(|name| {
                    routes
                        .take_while(|r| r.metric == best.metric)
                        .find(|r| r.iface == name)
                });
            return Some(liked.unwrap_or(best));
        }
        at = table.shorter(node);
    }
    None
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

impl FibRule {
    /// `fib_rule_match` for a packet with `mark`.
    fn selects(&self, mark: u32) -> bool {
        mark & self.mask == self.mark & self.mask
    }
}

static FIB_RULES: PerNet<Vec<FibRule>> = PerNet::new(Vec::new());

pub fn fib_rule_add(rule: FibRule) {
    let rules = FIB_RULES.of_mut(rule.net_ns_id);
    let mut rules = rules.lock();
    rules.retain(|r| r.priority != rule.priority);
    rules.push(rule);
    rules.sort_by_key(|r| r.priority);
}

/// `fib_nl_newrule`: add `rule` behind those of its priority; without a
/// `priority`, ahead of all but the one for the local table
/// (`fib_default_rule_pref`). `false` when `exclusive` (NLM_F_EXCL) and there
/// is one just like it.
pub(crate) fn fib_rule_insert(rule: FibRule, priority: Option<u32>, exclusive: bool) -> bool {
    let rules = FIB_RULES.of_mut(rule.net_ns_id);
    let mut rules = rules.lock();
    let first = rules
        .first()
        .map_or(MAIN_PRIORITY, |r| r.priority.min(MAIN_PRIORITY));
    let priority = priority.unwrap_or(first.saturating_sub(1));
    let rule = FibRule { priority, ..rule };
    if exclusive && rules.contains(&rule) {
        return false;
    }
    let at = rules.partition_point(|r| r.priority <= priority);
    rules.insert(at, rule);
    true
}

/// `fib_nl_delrule`: remove the first rule for which `named` holds.
pub(crate) fn fib_rule_delete_if(net_ns_id: u64, named: impl Fn(&FibRule) -> bool) -> bool {
    let rules = FIB_RULES.of(net_ns_id);
    let mut rules = rules.lock();
    let Some(at) = rules.iter().position(named) else {
        return false;
    };
    rules.remove(at);
    true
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

/// `ip_route_output` with `flowi4_mark` (SO_MARK, #4093): the table of
/// every matching fwmark rule is asked before main, in the order of the
/// rules, and one without a route leaves it to the next.
pub fn route_lookup_marked_in(net_ns_id: u64, dst: Ipv4Addr, mark: u32) -> Option<RouteResult> {
    let route = lookup_raw(net_ns_id, dst, None, None, mark)?;
    let nexthop = route.gateway.unwrap_or(dst);
    let src = choose_src(&route, nexthop);
    Some(RouteResult {
        iface: route.iface,
        nexthop,
        src,
        gateway: route.gateway,
    })
}

pub(crate) fn route_lookup_preferred_in(
    net_ns_id: u64,
    dst: Ipv4Addr,
    preferred: Option<&str>,
) -> Option<RouteResult> {
    let route = lookup_raw(net_ns_id, dst, None, preferred, 0)?;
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
    let fib = ROUTE_TABLE.of_mut(ns);
    let mut fib = fib.lock();
    let kernel_route = |src| Route {
        net_ns_id: ns,
        dst,
        gateway: None,
        iface: String::from(iface_name),
        src_hint: Some(src),
        metric: 0,
        scope,
        table,
        protocol: RTPROT_KERNEL,
    };
    let trie = fib.new_table(table);
    let found = trie.find(key(dst.addr), dst.prefix_len).and_then(|node| {
        let at = trie
            .items(node)
            .iter()
            .position(|r| r.dst == dst && r.iface == iface_name && r.metric == 0)?;
        Some((node, at))
    });
    let Some((node, at)) = found else {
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
            insert_route(&mut fib, kernel_route(src));
        }
        return;
    };
    if old == new {
        return;
    }
    // Preserve a route installed independently, including an administrator's prefsrc.
    let r = &mut trie.items_mut(node)[at];
    if r.protocol == RTPROT_KERNEL && r.gateway.is_none() && r.src_hint == old {
        if new.is_some() {
            r.src_hint = new;
        } else {
            trie.remove(node, at);
        }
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
    ROUTE_TABLE.for_each(|fib| *fib = Fib::new());
}
