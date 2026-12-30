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
//! Which tables a lookup reads, and in which order, the policy rules say
//! ([`crate::fib_rules`]): by default local, main, default
//! (`fib_default_rules_init`).
//!
//! ## Linux references
//!
//! - `net/ipv4/fib_trie.c` `fib_table_lookup()` — performs LPM over the
//!   level-compressed trie. Here each node has two children.
//! - `net/core/fib_rules.c` `fib_rules_lookup()` — the order of the tables.
//! - `net/ipv4/fib_semantics.c` `fib_check_nh()` — whether the next hop of a
//!   route that a request adds can be reached (`netlink_route::next_hop`).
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
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use crate::fib_rules::{RuleFlow, RuleSet, Shown, THIS_HOST};
use crate::ifaddr::{iface_addrs, prefix_to_mask, IfaceAddr};
use crate::ipv4::Ipv4Addr;
use crate::nexthop::Nexthop;
use crate::obj_memory::ObjMemory;
use crate::per_net::PerNet;
use crate::prefix_trie::{At, Place, PrefixTrie};
use crate::tcb_map::TcbMap;
use narf_lib::tcb_map::TcbChunks;

mod hops;
pub mod metrics;
mod nexthop;
mod object;
pub(crate) mod redirect;

pub use crate::fib_rules::FibRule;
pub use crate::nexthop::Gateway;
pub use hops::HopMatch;
pub(crate) use hops::{device_up, Hop, Hops};
pub(crate) use nexthop::{
    address_added, carrier_changed, device_down, gateway_changed, gateway_route,
    gateways_forgotten, recheck_device,
};
pub(crate) use object::{forget_objects, objects_changed, scopes_through};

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
pub(crate) fn key(ip: Ipv4Addr) -> u128 {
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
pub const TABLE_MAIN: u32 = 254;
pub const TABLE_LOCAL: u32 = 255;
pub const TABLE_DEFAULT: u32 = 253;

/// A single routing table entry.
#[derive(Clone, Debug)]
pub struct Route {
    /// Network namespace that owns this FIB entry.
    pub net_ns_id: u64,
    /// Destination network (address + prefix length).
    pub dst: Ipv4Net,
    /// Next-hop router. `None` means the destination is directly connected
    /// (link-local delivery). Ref: Linux `fib_nh_common.nhc_gw`.
    pub gateway: Option<Gateway>,
    /// Egress interface name.
    pub iface: String,
    /// Preferred source address hint. When set, `src_for` skips the
    /// address scan and uses this directly.
    pub src_hint: Option<Ipv4Addr>,
    /// Route metric (lower is better). Used for tie-breaking when two
    /// routes have equal prefix length.
    pub metric: u32,
    pub scope: Scope,
    pub table: u32,
    /// `rtm_protocol`: who installed the route (`RTPROT_KERNEL` for the
    /// kernel's own connected and local routes, `RTPROT_BOOT` for an
    /// administrator's, `RTPROT_DHCP`, `RTPROT_RA`, ...). Reported back in
    /// dumps exactly as installed; NetworkManager's platform cache matches
    /// its routes by it.
    pub protocol: u8,
}

/// `RTPROT_KERNEL`: a route the kernel installed itself.
pub const RTPROT_KERNEL: u8 = 2;

/// A [`Route`] as its table holds it (`struct fib_alias`).
#[derive(Clone, Debug)]
pub struct FibAlias {
    pub route: Route,
    /// `rtm_tos`: a route with one is for packets with this type of service
    /// only, and is looked at before those with none.
    pub tos: u8,
    /// `fa_type`, an `RTN_*`. A route that refuses its packets ([`refusal`]) has
    /// no device: `route.iface` is empty.
    pub(crate) kind: u8,
    /// RTNH_F_LINKDOWN: the device has no carrier.
    pub(crate) linkdown: bool,
    /// The gateway does not answer (NUD_FAILED). Kept for a default route that
    /// is not the only one.
    pub(crate) silent: bool,
    /// RTNH_F_ONLINK: the gateway was not looked for among the routes.
    pub(crate) onlink: bool,
    /// `fa_default`: which of the default routes was taken last.
    pub(crate) default_at: i32,
    /// The next hops where there are several; the device and the gateway of
    /// `route` are then those of the first (`fib_info_nhc`). Empty where `route`
    /// has the only one.
    pub(crate) hops: Hops,
    /// The object that has the next hops (`fi->nh`): `route` has then no device and no
    /// gateway, and `hops` is empty. `None` in what a lookup returns, which is the
    /// route through the one that the flow takes.
    pub(crate) nh: Option<TcbArc<Nexthop>>,
    /// `fib_metrics`.
    pub(crate) metrics: metrics::Held,
    /// `fn_alias_kmem` and `trie_leaf_kmem` are SLAB_ACCOUNT. Empty for a
    /// kernel's own route, whose address has room for it ([`Self::MEMORY`]).
    pub(crate) _memory: ObjMemory,
}

/// The type of a route of `table` for which none is named.
pub(crate) fn default_kind(table: u32) -> u8 {
    if table == TABLE_LOCAL {
        crate::netlink_route::RTN_LOCAL
    } else {
        crate::netlink_route::RTN_UNICAST
    }
}

/// `fib_props[].error`, `fib6_prop`: the errno for the packets of a route of
/// type `kind`. `EAGAIN` leaves them to the next rule (`RTN_THROW`).
pub(crate) fn refusal(kind: u8) -> Option<i32> {
    use crate::netlink_route::{RTN_BLACKHOLE, RTN_PROHIBIT, RTN_THROW, RTN_UNREACHABLE};
    use narf_lib::errno::{EACCES, EAGAIN, EHOSTUNREACH, EINVAL};
    match kind {
        RTN_BLACKHOLE => Some(EINVAL as i32),
        RTN_UNREACHABLE => Some(EHOSTUNREACH as i32),
        RTN_PROHIBIT => Some(EACCES as i32),
        RTN_THROW => Some(EAGAIN as i32),
        _ => None,
    }
}

/// What a table answers for a route that refuses its packets with `errno`: that,
/// or to go on with the next rule (`fib_rules_lookup`).
pub(crate) fn refused<T>(errno: i32) -> Option<Result<T, i32>> {
    (errno != narf_lib::errno::EAGAIN as i32).then_some(Err(errno))
}

impl From<Route> for FibAlias {
    fn from(route: Route) -> Self {
        Self {
            kind: default_kind(route.table),
            route,
            tos: 0,
            linkdown: false,
            silent: false,
            onlink: false,
            default_at: -1,
            hops: Hops::default(),
            nh: None,
            metrics: metrics::Held::default(),
            _memory: ObjMemory::default(),
        }
    }
}

impl FibAlias {
    /// What a route of its own prefix takes.
    pub(crate) const MEMORY: usize = PrefixTrie::<Self>::NODE + size_of::<Self>();

    /// `fib_find_alias`: the order of the routes of one prefix, the highest
    /// type of service first, then the lowest metric.
    fn rank(&self) -> (core::cmp::Reverse<u8>, u32) {
        (core::cmp::Reverse(self.tos), self.route.metric)
    }

    /// `fib_find_info`: whether both lead to the same place in the same way.
    fn same_info(&self, other: &Self) -> bool {
        let (a, b) = (&self.route, &other.route);
        self.onlink == other.onlink
            && self.kind == other.kind
            && self.same_hops(other)
            && self.object_id() == other.object_id()
            && self.metrics == other.metrics
            && a.gateway == b.gateway
            && a.iface == b.iface
            && a.src_hint == b.src_hint
            && a.metric == b.metric
            && a.scope == b.scope
            && a.protocol == b.protocol
    }

    /// `fib_dscp_masked_match`.
    fn serves_tos(&self, tos: u8) -> bool {
        /// `INET_DSCP_LEGACY_TOS_MASK`.
        const TOS_MASK: u8 = 0x1c;
        self.tos == 0 || self.tos == tos & TOS_MASK
    }

    /// Whether the route goes unused because its device has no carrier, where
    /// such are ignored.
    pub(crate) fn unusable(&self) -> bool {
        self.linkdown && narf_lib::sysctl::ipv4::ignores_routes_with_linkdown(&self.route.iface)
    }

    /// What `fib_table_lookup` asks of a route of the longest prefix.
    fn serves(&self, flow: &Flow4<'_>) -> bool {
        self.serves_tos(flow.tos)
            && (!flow.onlink || self.route.scope >= Scope::Link)
            && (self.errno().is_some()
                || self.a_hop_serves(flow)
                || (self.hops.is_empty()
                    && self.nh.is_none()
                    && (flow.any_carrier || !self.unusable())
                    && flow.oif.is_none_or(|name| self.route.iface == name)))
    }
}

/// What a route is looked up for (`struct flowi4`).
#[derive(Copy, Clone, Debug)]
pub(crate) struct Flow4<'a> {
    pub(crate) net_ns_id: u64,
    pub(crate) dst: Ipv4Addr,
    /// Only a route out of this device will do (`flowi4_oif`).
    pub(crate) oif: Option<&'a str>,
    /// Of equally good routes, one out of this device goes first.
    pub(crate) preferred: Option<&'a str>,
    /// The device the packets came in from, [`THIS_HOST`] for those of this
    /// host (`flowi4_iif`).
    pub(crate) iif: &'a str,
    /// Unspecified while the sender has no source yet.
    pub(crate) src: Ipv4Addr,
    /// `flowi4_mark`.
    pub(crate) mark: u32,
    /// `flowi4_uid`: the user of the sending socket, 0 where there is none.
    pub(crate) uid: u32,
    /// The protocol, and the ports where it has some.
    pub(crate) proto: u8,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    /// The type of service of the packets (`flowi4_dscp`).
    pub(crate) tos: u8,
    /// `flowi4_scope` is RT_SCOPE_LINK (SO_DONTROUTE): only a route to a
    /// destination on the link will do.
    pub(crate) onlink: bool,
    /// Whether carrier does not count (`FIB_LOOKUP_IGNORE_LINKSTATE`).
    pub(crate) any_carrier: bool,
    /// A packet that came in: `ip_mkroute_input` and `fib_validate_source` take
    /// the first default route whatever its gateway does.
    pub(crate) input: bool,
    /// The packet itself if it came in, and for an ICMP error from here the one
    /// that it is about: that goes the way of its flow (`fib_multipath_hash`).
    pub(crate) packet: Option<&'a [u8]>,
}

/// What of a socket its packets are routed by (`sk_mark`, `sk_uid`, `sk_tos`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteBy {
    pub mark: u32,
    pub uid: u32,
    pub tos: u8,
}

/// The packets of a socket, but for where they go (`flowi4_init_output`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketFlow {
    pub by: RouteBy,
    /// 0.0.0.0 while the route is to choose it.
    pub src: [u8; 4],
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

impl<'a> Flow4<'a> {
    /// The packets `sent` to `dst`.
    pub(crate) fn sent(net_ns_id: u64, dst: [u8; 4], sent: &SocketFlow) -> Self {
        Self {
            src: Ipv4Addr(sent.src),
            mark: sent.by.mark,
            uid: sent.by.uid,
            tos: sent.by.tos,
            proto: sent.proto,
            sport: sent.sport,
            dport: sent.dport,
            ..Self::to(net_ns_id, Ipv4Addr(dst))
        }
    }

    /// `packet`, whose IPv4 header is whole, as it came in from `iface`
    /// (`ip_route_input_slow`, `fib4_rules_early_flow_dissect`).
    pub(crate) fn received(net_ns_id: u64, iface: &'a str, packet: &'a [u8], mark: u32) -> Self {
        let address = |at: usize| {
            let mut a = [0u8; 4];
            a.copy_from_slice(&packet[at..at + 4]);
            Ipv4Addr(a)
        };
        // The dissector looks for no ports in a fragment, not even the first.
        let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
        let segment = packet.get(usize::from(packet[0] & 0x0f) * 4..);
        let segment = segment.filter(|_| !fragment).unwrap_or(&[]);
        let (sport, dport) = ports_of(packet[9], segment);
        Self {
            iif: iface,
            src: address(12),
            mark,
            proto: packet[9],
            sport,
            dport,
            tos: packet[1],
            input: true,
            packet: Some(packet),
            ..Self::to(net_ns_id, address(16))
        }
    }

    /// The way back to where the packets of this flow come from
    /// (`__fib_validate_source`), which are to leave by `out`, or stay here.
    pub(crate) fn reversed(&self, out: Option<&'a str>) -> Self {
        Self {
            iif: out.unwrap_or(THIS_HOST),
            dst: self.src,
            src: self.dst,
            sport: self.dport,
            dport: self.sport,
            packet: None,
            ..*self
        }
    }

    /// What the rules ask of the packets.
    fn for_rules(&self) -> RuleFlow<'a> {
        RuleFlow {
            net_ns_id: self.net_ns_id,
            iif: self.iif,
            oif: self.oif.unwrap_or(""),
            mark: self.mark,
            uid: self.uid,
            tos: self.tos,
            label: 0,
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
            src: key(self.src),
            dst: key(self.dst),
            sourceless: false,
        }
    }

    pub(crate) fn to(net_ns_id: u64, dst: Ipv4Addr) -> Self {
        Self {
            net_ns_id,
            dst,
            oif: None,
            preferred: None,
            iif: THIS_HOST,
            src: Ipv4Addr::UNSPECIFIED,
            mark: 0,
            uid: 0,
            proto: 0,
            sport: 0,
            dport: 0,
            tos: 0,
            onlink: false,
            any_carrier: false,
            input: false,
            packet: None,
        }
    }
}

/// The ports at the start of `segment` of protocol `proto`, 0 where it has none
/// (`proto_ports_offset`).
pub(crate) fn ports_of(proto: u8, segment: &[u8]) -> (u16, u16) {
    match segment {
        [a, b, c, d, ..] if matches!(proto, 6 | 17 | 33 | 50 | 132 | 136) => {
            (u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *d]))
        }
        _ => (0, 0),
    }
}

/// Which existing routes an `RTM_DELROUTE` names. `fib_table_delete`
/// removes the first alias matching every attribute the request carried;
/// an omitted attribute matches anything, but for the type of service.
#[derive(Clone, Copy, Debug, Default)]
pub struct RouteMatch<'a> {
    pub iface: Option<&'a str>,
    pub metric: Option<u32>,
    pub gateway: Option<Gateway>,
    /// 0 (`RTPROT_UNSPEC`) matches any protocol.
    pub protocol: u8,
    /// 0 (`RTN_UNSPEC`) matches any type.
    pub kind: u8,
    pub tos: u8,
    /// RT_SCOPE_NOWHERE (255) is `None`.
    pub scope: Option<u8>,
    pub preferred_src: Option<Ipv4Addr>,
    /// The next hops of a route with several, in their order; empty is any.
    pub hops: &'a [HopMatch],
    /// Only a route with one next hop.
    pub single: bool,
    /// The number of its next hop object (RTA_NH_ID), 0 is any or none.
    pub nh_id: u32,
    /// The RTA_METRICS of the request, whose values the route has to have.
    pub metrics: Option<&'a [u8]>,
}

impl RouteMatch<'_> {
    fn matches(&self, alias: &FibAlias) -> bool {
        let route = &alias.route;
        self.tos == alias.tos
            && self.scope.is_none_or(|scope| route.scope as u8 == scope)
            && self
                .preferred_src
                .is_none_or(|src| route.src_hint == Some(src))
            && self.iface.is_none_or(|iface| route.iface == iface)
            && self.metric.is_none_or(|metric| route.metric == metric)
            && self
                .gateway
                .is_none_or(|gateway| route.gateway == Some(gateway))
            && (self.protocol == 0 || route.protocol == self.protocol)
            && (self.kind == 0 || alias.kind == self.kind)
            && (self.hops.is_empty() || alias.has_hops(self.hops))
            && (!self.single || (alias.hops.is_empty() && alias.nh.is_none()))
            && (self.nh_id == 0 || alias.object_id() == Some(self.nh_id))
            && self
                .metrics
                .is_none_or(|asked| alias.metrics.get().matches(asked))
    }
}

/// Result of a successful route lookup.
#[derive(Clone, Debug)]
pub struct RouteResult {
    /// Egress interface.
    pub iface: String,
    /// Next-hop IP (gateway, or `dst` itself for direct delivery).
    pub nexthop: Gateway,
    /// Preferred source address (after `src_for` is run).
    pub src: Ipv4Addr,
    /// The raw gateway (for callers that need to distinguish direct from
    /// routed delivery).
    pub gateway: Option<Gateway>,
    /// What the route says of the MTU and the TTL.
    pub metrics: metrics::PacketMetrics,
}

// ── Global table ───────────────────────────────────────────────────────

/// The tables by their ID.
type Tables = TcbMap<u32, PrefixTrie<FibAlias>>;

/// The routing tables of a network namespace (`net->ipv4.fib_table_hash`).
/// One that had a route stays, as in Linux (`fib_new_table`), while there are few.
#[derive(Debug)]
struct Fib {
    tables: Tables,
    /// Which of them a packet is looked up in (`net->ipv4.rules_ops`).
    rules: RuleSet,
    /// `net->ipv4.rt_genid`.
    changes: u64,
}

impl Default for Fib {
    fn default() -> Self {
        Self::new()
    }
}

/// `fib_default_rules_init`: the priority and the table of each rule.
const DEFAULT_RULES: &[(u32, u32)] = &[
    (0, TABLE_LOCAL),
    (32_766, TABLE_MAIN),
    (32_767, TABLE_DEFAULT),
];

impl Fib {
    const fn new() -> Self {
        Self {
            tables: TcbMap::new(),
            rules: RuleSet::new(DEFAULT_RULES),
            changes: 0,
        }
    }

    /// `rt_genid_bump_ipv4`: whoever keeps a way that it has looked up looks it up again.
    fn changed(&mut self) {
        self.changes += 1;
        CHANGES.fetch_add(1, Ordering::Release);
    }

    /// [`Self::changed`] for a route to `dst` that came or went, and what errors said of the
    /// ways there with it.
    fn changed_at(&mut self, net_ns_id: u64, dst: Ipv4Net) {
        crate::ip_pmtu::forget(net_ns_id, dst);
        self.changed();
    }

    /// `fib_get_table`.
    fn table(&self, id: u32) -> Option<&PrefixTrie<FibAlias>> {
        self.tables.get(&id)
    }

    fn table_mut(&mut self, id: u32) -> Option<&mut PrefixTrie<FibAlias>> {
        self.tables.get_mut(&id)
    }

    /// `fib_new_table`.
    fn new_table(&mut self, id: u32) -> &mut PrefixTrie<FibAlias> {
        /// So many are kept although they may have no route any more, and those
        /// that a rule names always. The others go each time that there are twice as
        /// many, so that a request seldom looks at all of them.
        const KEPT: usize = 256;
        let count = self.tables.len();
        if count >= KEPT && count.is_power_of_two() && self.table(id).is_none() {
            let named = self.rules.named_tables();
            self.tables
                .retain(|id, table| table.len() != 0 || named.binary_search(id).is_ok());
        }
        self.tables.entry(id).or_default()
    }

    /// Every route in the order Linux lists them: the tables by their ID, and
    /// each as [`PrefixTrie::by_address`] says (`fib_table_dump`).
    fn aliases(&self) -> impl Iterator<Item = &FibAlias> {
        self.tables.values().flat_map(PrefixTrie::by_address)
    }

    fn len(&self) -> usize {
        self.tables.values().map(PrefixTrie::len).sum()
    }

    fn retain(&mut self, mut keep: impl FnMut(&mut FibAlias) -> bool) {
        for table in self.tables.values_mut() {
            table.retain(&mut keep);
        }
    }
}

static ROUTE_TABLE: PerNet<Fib> = PerNet::new(Fib::new());

/// How often the ways of any namespace have changed: only then does whoever keeps one ask for
/// [`changes_in`] its own, which takes a lock.
static CHANGES: AtomicU64 = AtomicU64::new(0);

/// See [`CHANGES`].
pub(crate) fn changes() -> u64 {
    CHANGES.load(Ordering::Acquire)
}

/// `rt_genid_ipv4`: another number than before if a way that was looked up in namespace
/// `net_ns_id` may be another one now.
pub(crate) fn changes_in(net_ns_id: u64) -> u64 {
    ROUTE_TABLE.of(net_ns_id).lock().changes
}

/// `rt_cache_flush`: something that ways depend on has changed in namespace `net_ns_id`.
pub(crate) fn cache_flush(net_ns_id: u64) {
    ROUTE_TABLE.of(net_ns_id).lock().changed();
}

/// Whether a namespace has, or had, other rules than the default ones. Until then
/// no packet takes a lock to ask for them.
static RULES_CHANGED: AtomicBool = AtomicBool::new(false);

// ── Public API ─────────────────────────────────────────────────────────

/// Add a route, replacing the same destination/interface/table/metric
/// in this namespace.
///
/// It goes behind those with as long a prefix and as low a metric, so
/// `route_lookup` always finds the longest match first.
pub fn route_add(route: Route) {
    let fib = ROUTE_TABLE.of_mut(route.net_ns_id);
    insert_alias(&mut fib.lock(), route.into());
}

fn insert_alias(fib: &mut Fib, alias: FibAlias) {
    // Replace only the same alias: Linux keys a FIB alias by (table, dst/len,
    // tos, priority), so a default route at another metric is a separate
    // route that must survive. NetworkManager installs a device's default at
    // a temporary metric and then the final one before deleting the
    // temporary: replacing across metrics made that delete remove the only
    // default route.
    let net_ns_id = alias.route.net_ns_id;
    let table = fib.new_table(alias.route.table);
    let (dst, rank) = (alias.route.dst, alias.rank());
    let same =
        |a: &FibAlias| a.rank() == rank && a.route.dst == dst && a.route.iface == alias.route.iface;
    if let Some(node) = table.find(key(dst.addr), dst.prefix_len) {
        if let Some(at) = table.items(node).iter().position(same) {
            table.remove(node, at);
        }
    }
    // Behind the older ones of its rank.
    let mut place = 0;
    table.insert(key(dst.addr), dst.prefix_len, alias, |held| {
        place = held.partition_point(|a| a.rank() <= rank);
        place
    });
    if dst.prefix_len == 0 {
        nexthop::default_added(table, place);
    }
    fib.changed_at(net_ns_id, dst);
}

/// `fib_table_insert`: add `alias` as an `RTM_NEWROUTE` with `nlflags` asks.
///
/// The routes of one table, prefix, type of service and metric are one entry
/// to the flags, whatever device they go out of: NLM_F_EXCL refuses another
/// (`EEXIST`), NLM_F_REPLACE puts the new one in the place of the first,
/// NLM_F_APPEND puts it behind them, and none of these before them. The very
/// same route twice is `EEXIST`. A route is made only with NLM_F_CREATE
/// (`ENOENT`). A caller that may not change `any_iface` takes no route out of
/// another device away (`EPERM`). `ENOBUFS` when the memory cgroup of the task
/// has no room for it.
///
/// Returns the `nlmsg_flags` of the message about it: NLM_F_REPLACE, or NLM_F_CREATE with
/// NLM_F_EXCL for the first of its entry and with NLM_F_APPEND where that was asked for.
/// `None` where NLM_F_REPLACE finds that the first is the very same route: nothing
/// changes, and nobody is told.
pub(crate) fn fib_table_insert(
    alias: FibAlias,
    nlflags: u16,
    any_iface: bool,
) -> Result<Option<u16>, i32> {
    use crate::netlink_route::{NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
    use narf_lib::errno::{EEXIST, ENOBUFS, ENOENT, EPERM};
    let has = |flag: u16| nlflags & flag != 0;
    let alias = FibAlias {
        _memory: ObjMemory::take(FibAlias::MEMORY, ENOBUFS as i32)?,
        ..alias
    };
    let net_ns_id = alias.route.net_ns_id;
    let fib = ROUTE_TABLE.of_mut(net_ns_id);
    let mut fib = fib.lock();
    let table = fib.new_table(alias.route.table);
    let (dst, rank) = (alias.route.dst, alias.rank());
    let node = table.find(key(dst.addr), dst.prefix_len);
    let equals = node.map_or(0..0, |node| {
        let held = table.items(node);
        held.partition_point(|a| a.rank() < rank)..held.partition_point(|a| a.rank() <= rank)
    });
    let first = equals.start;
    let mut place = first;
    let mut told = NLM_F_CREATE | NLM_F_EXCL;
    if let Some(node) = node.filter(|_| !equals.is_empty()) {
        told = NLM_F_CREATE;
        let held = table.items(node);
        if has(NLM_F_EXCL) {
            return Err(EEXIST as i32);
        }
        let twin = equals.clone().find(|at| held[*at].same_info(&alias));
        if has(NLM_F_REPLACE) {
            return match twin {
                Some(at) if at == first => Ok(None),
                Some(_) => Err(EEXIST as i32),
                None if !any_iface
                    && (held[first].route.iface != alias.route.iface
                        || !held[first].hops.is_empty()) =>
                {
                    Err(EPERM as i32)
                }
                None => {
                    table.items_mut(node)[first] = alias;
                    if dst.prefix_len == 0 {
                        nexthop::default_added(table, first);
                    }
                    fib.changed_at(net_ns_id, dst);
                    Ok(Some(NLM_F_REPLACE))
                }
            };
        }
        if twin.is_some() {
            return Err(EEXIST as i32);
        }
        if has(NLM_F_APPEND) {
            told |= NLM_F_APPEND;
            place = equals.end;
        }
    }
    if !has(NLM_F_CREATE) {
        return Err(ENOENT as i32);
    }
    table.insert(key(dst.addr), dst.prefix_len, alias, |_| place);
    if dst.prefix_len == 0 {
        nexthop::default_added(table, place);
    }
    fib.changed_at(net_ns_id, dst);
    Ok(Some(told))
}

/// [`fib_table_insert`] for who tells nobody.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn table_insert(alias: FibAlias, nlflags: u16, any_iface: bool) -> Result<(), i32> {
    fib_table_insert(alias, nlflags, any_iface).map(|_| ())
}

/// Delete the first route whose (dst, iface, table) matches.
pub fn route_delete(dst: Ipv4Net, iface_name: &str, table: u32) {
    route_delete_in(0, dst, iface_name, table);
}

pub fn route_delete_in(net_ns_id: u64, dst: Ipv4Net, iface_name: &str, table: u32) {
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
    table: u32,
    m: RouteMatch<'_>,
) -> bool {
    take_matching_in(net_ns_id, dst, table, m).is_some()
}

/// [`route_delete_matching_in`], and the route that was removed.
pub(crate) fn take_matching_in(
    net_ns_id: u64,
    dst: Ipv4Net,
    table: u32,
    m: RouteMatch<'_>,
) -> Option<FibAlias> {
    let table_of = ROUTE_TABLE.of(net_ns_id);
    let mut fib = table_of.lock();
    let table = fib.table_mut(table)?;
    let node = table.find(key(dst.addr), dst.prefix_len)?;
    let mut held = table.items(node).iter();
    let at = held.position(|a| a.route.dst == dst && m.matches(a))?;
    let gone = table.remove(node, at);
    fib.changed_at(net_ns_id, dst);
    drop(fib);
    if gone.route.gateway.is_some() {
        redirect::forget(Some(net_ns_id), Some(&gone.route.iface), gone.route.gateway);
    }
    Some(gone)
}

/// The device of the route that [`route_delete_matching_in`] would remove.
pub(crate) fn device_of_in(
    net_ns_id: u64,
    dst: Ipv4Net,
    table: u32,
    m: RouteMatch<'_>,
) -> Option<String> {
    let fib = ROUTE_TABLE.of(net_ns_id);
    let fib = fib.lock();
    let table = fib.table(table)?;
    let node = table.find(key(dst.addr), dst.prefix_len)?;
    let mut held = table.items(node).iter();
    let found = held.find(|a| a.route.dst == dst && m.matches(a))?;
    Some(found.route.iface.clone())
}

/// Snapshot of all routes (cheapest debug / test tool).
pub fn route_list() -> Vec<Route> {
    route_list_in(0)
}

pub fn route_list_in(net_ns_id: u64) -> Vec<Route> {
    let fib = ROUTE_TABLE.of(net_ns_id);
    narf_lib::sync::snapshot_pre_reserved(
        || fib.lock(),
        |fib| fib.len(),
        |fib, listed| listed.extend(fib.aliases().map(|a| a.route.clone())),
    )
}

/// [`route_list_in`] with what the tables know of the routes besides.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn alias_list_in(net_ns_id: u64) -> Vec<FibAlias> {
    ROUTE_TABLE
        .of(net_ns_id)
        .lock()
        .aliases()
        .cloned()
        .collect()
}

/// The next few routes of namespace `net_ns_id` from `place` on, of all tables or
/// of `only` one, each with the place behind it, and the place to go on from;
/// `None` behind the last (`fib_table_dump`).
pub(crate) fn aliases_from(
    net_ns_id: u64,
    mut place: Place,
    only: Option<u32>,
) -> (Vec<(Place, FibAlias)>, Option<Place>) {
    /// So many routes are taken, and tables without one looked at, with the lock
    /// held.
    const TAKEN: usize = 32;
    let fib = ROUTE_TABLE.of(net_ns_id);
    let fib = fib.lock();
    let mut taken = Vec::with_capacity(TAKEN);
    if let Some(only) = only.filter(|only| *only != place.table) {
        place = Place::start_of(only);
    }
    for (looked_at, (id, table)) in fib.tables.range(place.table..).enumerate() {
        if only.is_some_and(|only| only != *id) {
            break;
        }
        if *id != place.table {
            place = Place::start_of(*id);
        }
        let mut walk = table.by_address_from(place);
        while let Some(alias) = walk.next() {
            if taken.len() == TAKEN {
                return (taken, Some(place));
            }
            place = walk.place(*id);
            taken.push((place, alias.clone()));
        }
        if looked_at == TAKEN {
            return (taken, id.checked_add(1).map(Place::start_of));
        }
    }
    (taken, None)
}

/// Whether the local table of namespace `net_ns_id` has 127.0.0.0/8 out of `lo`.
pub(crate) fn has_loopback_in(net_ns_id: u64) -> bool {
    let fib = ROUTE_TABLE.of(net_ns_id);
    let fib = fib.lock();
    let Some(local) = fib.table(TABLE_LOCAL) else {
        return false;
    };
    let at = local.find(key(Ipv4Addr([127, 0, 0, 0])), 8);
    at.is_some_and(|at| local.items(at).iter().any(|a| a.route.iface == "lo"))
}

/// Whether there is a table `id` (`fib_get_table`). The local table and main
/// are always there.
pub(crate) fn table_exists_in(net_ns_id: u64, id: u32) -> bool {
    matches!(id, TABLE_LOCAL | TABLE_MAIN) || ROUTE_TABLE.of(net_ns_id).lock().table(id).is_some()
}

/// How many routes and rules namespace `net_ns_id` has.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    let fib = ROUTE_TABLE.of(net_ns_id);
    let fib = fib.lock();
    fib.len() + fib.rules.len()
}

/// How many next hops the routes of namespace `net_ns_id` with several have.
pub(crate) fn hops_in(net_ns_id: u64) -> usize {
    let fib = ROUTE_TABLE.of(net_ns_id);
    let fib = fib.lock();
    fib.aliases().map(|a| a.hops.len()).sum()
}

/// `fib_net_exit`: the routes and the rules go with their namespace.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    redirect::forget(Some(net_ns_id), None, None);
    ROUTE_TABLE.remove(net_ns_id);
}

/// Change the rules of namespace `net_ns_id`.
pub(crate) fn with_rules<T>(net_ns_id: u64, f: impl FnOnce(&mut RuleSet) -> T) -> T {
    let fib = ROUTE_TABLE.of_mut(net_ns_id);
    let mut fib = fib.lock();
    let answer = f(&mut fib.rules);
    // `fib4_rule_flush_cache`.
    fib.changed();
    if fib.rules.is_changed() {
        RULES_CHANGED.store(true, Ordering::Relaxed);
    }
    answer
}

/// Whether the ports of a flow may count in namespace `net_ns_id`: to its rules,
/// or where a route has several next hops.
pub(crate) fn ports_count_in(net_ns_id: u64) -> bool {
    crate::multipath::ports_count(net_ns_id, false) || has_rules_in(net_ns_id)
}

/// Whether namespace `net_ns_id` has other rules than the default ones, so that
/// more than the destination may count (`fib_has_custom_rules`).
pub(crate) fn has_rules_in(net_ns_id: u64) -> bool {
    RULES_CHANGED.load(Ordering::Relaxed) && ROUTE_TABLE.of(net_ns_id).lock().rules.is_changed()
}

/// [`RuleSet::list_from`] of the rules of namespace `net_ns_id`.
pub(crate) fn fib_rules_from(net_ns_id: u64, place: (u32, usize)) -> Vec<Shown> {
    ROUTE_TABLE.of(net_ns_id).lock().rules.list_from(place)
}

/// The rules of namespace `net_ns_id` in their order, the default ones too.
#[cfg(any(test, feature = "kernel-test"))]
pub fn fib_rules_in(net_ns_id: u64) -> Vec<FibRule> {
    ROUTE_TABLE.of(net_ns_id).lock().rules.list()
}

/// `fib_empty_table`: make the first table there is not, for a rule that names
/// none.
pub(crate) fn empty_table_in(net_ns_id: u64) -> Option<u32> {
    let fib = ROUTE_TABLE.of_mut(net_ns_id);
    let mut fib = fib.lock();
    let known = |id: u32| matches!(id, TABLE_LOCAL | TABLE_MAIN) || fib.table(id).is_some();
    let id = (1..=u32::MAX).find(|id| !known(*id))?;
    fib.new_table(id);
    Some(id)
}

/// Drop every route out of an interface that is unregistered or leaves its
/// namespace (Linux `fib_flush` after `fib_sync_down_dev`), also one that has
/// other next hops.
pub(crate) fn remove_interface(iface_name: &str) {
    redirect::forget(None, Some(iface_name), None);
    crate::ip_pmtu::forget_device(iface_name);
    ROUTE_TABLE.for_each(|fib| {
        let held = fib.len();
        // One through an object goes with that ([`forget_objects`]).
        fib.retain(|a| a.nh.is_some() || !a.leaves_by(iface_name));
        if fib.len() != held {
            fib.changed();
        }
    });
}

/// `fib_sync_down_addr` and `fib_flush`: the routes of the main table whose preferred
/// source is `src`, an address that namespace `net_ns_id` has no more, go, and who listens
/// is told.
pub(crate) fn source_gone(net_ns_id: u64, src: Ipv4Addr) {
    let mut gone: Vec<FibAlias> = Vec::new();
    if let Some(table) = ROUTE_TABLE.of(net_ns_id).lock().table_mut(TABLE_MAIN) {
        table.retain(|alias: &mut FibAlias| {
            let goes = alias.route.src_hint == Some(src);
            if goes {
                gone.push(alias.clone());
            }
            !goes
        });
    }
    if !gone.is_empty() {
        cache_flush(net_ns_id);
    }
    for alias in &gone {
        let route = &alias.route;
        crate::ip_pmtu::forget(net_ns_id, route.dst);
        if route.gateway.is_some() {
            redirect::forget(Some(net_ns_id), Some(&route.iface), route.gateway);
        }
        crate::netlink_route::route_gone(net_ns_id, alias);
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
    // In pieces, as there are as many as programs make.
    let mut out = TcbChunks::new();
    for a in fib
        .table(TABLE_MAIN)
        .into_iter()
        .flat_map(|t| t.by_address())
    {
        use crate::netlink_route::{RTN_PROHIBIT, RTN_UNREACHABLE};
        let r = &a.route;
        // `fib_flag_trans`: RTF_UP is always set; RTF_GATEWAY when a gateway
        // exists; RTF_HOST for a full prefix; RTF_REJECT for two of the types
        // that refuse their packets.
        let mut flags: u16 = 0x0001;
        if matches!(a.kind, RTN_UNREACHABLE | RTN_PROHIBIT) {
            flags |= 0x0200;
        }
        // That of the first next hop.
        let (iface, gateway) = a.with_first(|iface, gateway| (String::from(iface), gateway));
        if gateway.is_some() {
            flags |= 0x0002;
        }
        if r.dst.prefix_len >= 32 {
            flags |= 0x0004;
        }
        // `fib_route_seq_show`: an IPv6 one is not shown.
        let gateway = gateway.and_then(Gateway::v4).unwrap_or([0u8; 4]);
        let mask = u32::to_be_bytes(prefix_to_mask(r.dst.prefix_len));
        out.push(RouteSnapshot {
            iface: if iface.is_empty() {
                String::from("*")
            } else {
                iface
            },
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
    drop(fib);
    out.into_iter().collect()
}

/// Longest-prefix-match lookup for `dst`.
///
/// The local table is asked first, then main, then default, unless there are
/// other rules, and the first one
/// with a route to `ip` answers (`fib_default_rules_init`). Within a table it
/// is the longest prefix, and of its routes one for the type of service of the
/// packets, else the first of the lowest metric.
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
    let flow = Flow4 {
        oif,
        ..Flow4::to(net_ns_id, ip)
    };
    lookup_raw(&flow).map(|a| a.route)
}

/// Why there is no route: the errno of the rule that refuses the packets, or
/// `None` when no table that they are looked up in has one.
pub type NoRoute = Option<i32>;

/// The errno for a sender (`fib_lookup`).
pub(crate) fn no_route_errno(why: NoRoute) -> i32 {
    why.unwrap_or(narf_lib::errno::ENETUNREACH as i32)
}

pub(crate) fn lookup_raw(flow: &Flow4<'_>) -> Option<FibAlias> {
    fib_lookup(flow).ok()
}

/// `fib_lookup` and `fib_select_path`: the route of the first table, in the order
/// of the rules, that has one, through the next hop that the flow takes.
pub(crate) fn fib_lookup(flow: &Flow4<'_>) -> Result<FibAlias, NoRoute> {
    find(flow)?.for_flow(flow).ok_or(None)
}

/// [`lookup_raw`] for who asks about the way and sends no packet.
pub(crate) fn way_shown(flow: &Flow4<'_>) -> Option<FibAlias> {
    find(flow).ok()?.shown_to(flow)
}

/// `fib_result_prefsrc`: the address that this host has for whom `flow` goes to.
pub(crate) fn source_to(flow: &Flow4<'_>) -> Option<Ipv4Addr> {
    let route = way_shown(flow)?.route;
    let nexthop = route.gateway.unwrap_or(Gateway::V4(flow.dst));
    Some(choose_src(&route, nexthop))
}

/// `fib_lookup`: the route with all its next hops.
pub(crate) fn find(flow: &Flow4<'_>) -> Result<FibAlias, NoRoute> {
    let fib = ROUTE_TABLE.of(flow.net_ns_id);
    let mut fib = fib.lock();
    let Fib { tables, rules, .. } = &mut *fib;
    let found = rules.lookup(
        || flow.for_rules(),
        |id, rule| {
            let table = tables.get_mut(&id)?;
            let (node, mut at) = table_lookup(table, flow)?;
            let held = table.items_mut(node);
            if let Some(errno) = held[at].errno() {
                return refused(errno);
            }
            let len = held[at].route.dst.prefix_len;
            let suppressed =
                |rule: &FibRule| held[at].with_first(|dev, _| rule.suppresses(len, dev));
            if rule.is_some_and(suppressed) {
                return None;
            }
            // `fib_select_default`.
            if held.len() > 1
                && held[at].has_one_way()
                && held[at].route.dst.prefix_len == 0
                && flow.oif.is_none()
                && flow.preferred.is_none()
                && !flow.input
            {
                at = nexthop::select_default(held, at, flow);
            }
            Some(Ok(held[at].clone()))
        },
    );
    match found {
        Some(Ok(alias)) => Ok(alias),
        Some(Err(errno)) => Err(Some(errno)),
        None => Err(None),
    }
}

/// `fib_table_lookup`: the route of the longest prefix that has one for
/// `flow`. Of those with its metric, one out of `flow.preferred` goes first.
fn table_lookup(table: &PrefixTrie<FibAlias>, flow: &Flow4<'_>) -> Option<(At, usize)> {
    let mut at = table.longest(key(flow.dst));
    while let Some(node) = at {
        let held = table.items(node);
        let mut serving = (0..held.len()).filter(|at| held[*at].serves(flow));
        if let Some(best) = serving.next() {
            // Only equally ranked routes can use the arrival device as a
            // tiebreaker.
            let liked = flow
                .preferred
                .filter(|_| held[best].errno().is_none())
                .filter(|name| !held[best].leaves_by(name))
                .and_then(|name| {
                    serving
                        .take_while(|at| held[*at].rank() == held[best].rank())
                        .find(|at| held[*at].leaves_by(name))
                });
            return Some((node, liked.unwrap_or(best)));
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

/// `ip_route_output` with `flowi4_mark` (SO_MARK, #4093): the table of
/// every matching fwmark rule is asked before main, in the order of the
/// rules, and one without a route leaves it to the next.
pub fn route_lookup_marked_in(net_ns_id: u64, dst: Ipv4Addr, mark: u32) -> Option<RouteResult> {
    let flow = Flow4 {
        mark,
        ..Flow4::to(net_ns_id, dst)
    };
    route_output(&flow).ok()
}

pub(crate) fn route_lookup_preferred_in(
    net_ns_id: u64,
    dst: Ipv4Addr,
    preferred: Option<&str>,
) -> Option<RouteResult> {
    let flow = Flow4 {
        preferred,
        ..Flow4::to(net_ns_id, dst)
    };
    route_output(&flow).ok()
}

/// Whether `dst` is only reached through a gateway: there is a route, and none
/// for a sender with SO_DONTROUTE (`flowi4_scope` RT_SCOPE_LINK).
pub fn only_through_gateway_in(net_ns_id: u64, dst: Ipv4Addr, sent: &SocketFlow) -> bool {
    let any = Flow4::sent(net_ns_id, dst.0, sent);
    let onlink = Flow4 {
        onlink: true,
        ..any
    };
    lookup_raw(&onlink).is_none() && lookup_raw(&any).is_some()
}

/// `ip_route_output_key_hash_rcu`: the route for `flow`, and where it leads.
///
/// With `flow.oif` (SO_BINDTODEVICE, IP_UNICAST_IF, an IP_PKTINFO ifindex)
/// `fib_lookup` takes only a route whose nexthop device is that one
/// (`fib_lookup_good_nhc`: `flp->flowi4_oif != nhc->nhc_oif` → skip). With no
/// such route the destination is taken as on-link through it ("Apparently,
/// routing tables are wrong. Assume, that the destination is on link."),
/// sourced from the device's first address (`inet_select_addr(dev_out, 0,
/// RT_SCOPE_LINK)`).
pub(crate) fn route_output(flow: &Flow4<'_>) -> Result<RouteResult, NoRoute> {
    match (fib_lookup(flow), flow.oif) {
        (Ok(FibAlias { route, metrics, .. }), _) => {
            let nexthop = route.gateway.unwrap_or(Gateway::V4(flow.dst));
            let src = choose_src(&route, nexthop);
            // `rt_bind_exception`.
            let better = route
                .gateway
                .and_then(Gateway::v4)
                .map(Ipv4Addr)
                .and_then(|via| redirect::instead_of(flow.net_ns_id, flow.dst, &route.iface, via))
                .map(Gateway::V4);
            Ok(RouteResult {
                iface: route.iface,
                nexthop: better.unwrap_or(nexthop),
                src,
                gateway: better.or(route.gateway),
                metrics: metrics.for_packets(route.gateway.is_some()),
            })
        }
        (Err(_), Some(oif)) => Ok(on_link(oif, flow.dst)),
        (Err(why), None) => Err(why),
    }
}

fn on_link(oif: &str, dst: Ipv4Addr) -> RouteResult {
    RouteResult {
        iface: String::from(oif),
        nexthop: Gateway::V4(dst),
        src: iface_addrs(oif)
            .first()
            .map(|ia| ia.addr)
            .unwrap_or(Ipv4Addr::UNSPECIFIED),
        gateway: None,
        metrics: Default::default(),
    }
}

/// [`route_output`] out of `oif`.
pub fn route_lookup_oif_in(net_ns_id: u64, dst: Ipv4Addr, oif: &str) -> RouteResult {
    let flow = Flow4 {
        oif: Some(oif),
        ..Flow4::to(net_ns_id, dst)
    };
    route_output(&flow).unwrap_or_else(|_| on_link(oif, dst))
}

/// Source-address selection function — exported so `tcp_stack` and
/// `udp_sock` can call it directly without repeating the lookup.
///
/// Returns `(iface_name, src_ip, gateway_ip)` or `None` if no route
/// and no source address exist.
pub fn src_for(dst: Ipv4Addr) -> Option<(String, Ipv4Addr, Option<Gateway>)> {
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
    // `fib_inetaddr_event`.
    fib.changed();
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
            .map(|a| &a.route)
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
            insert_alias(&mut fib, kernel_route(src).into());
        }
        return;
    };
    if old == new {
        return;
    }
    // Preserve a route installed independently, including an administrator's prefsrc.
    let r = &mut trie.items_mut(node)[at].route;
    if r.protocol == RTPROT_KERNEL && r.gateway.is_none() && r.src_hint == old {
        if new.is_some() {
            r.src_hint = new;
        } else {
            trie.remove(node, at);
            crate::ip_pmtu::forget(ns, dst);
        }
    }
}

/// Where an address's prefix route goes (Linux `fib_add_ifaddr` →
/// `fib_magic`): on a loopback device the prefix is RTN_LOCAL, which
/// `fib_magic` files in the local table at host scope (`local 127.0.0.0/8
/// dev lo table local scope host`, the same route `install_loopback_route`
/// installs); every other device gets a link-scope main-table route.
fn connected_route_placement(iface_name: &str) -> (u32, Scope) {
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
fn choose_src(route: &Route, nexthop: Gateway) -> Ipv4Addr {
    // Step 1: explicit hint.
    if let Some(h) = route.src_hint {
        return h;
    }

    let src = iface_src_for(&route.iface, nexthop);
    if src != Ipv4Addr::UNSPECIFIED || matches!(nexthop, Gateway::V4(_)) {
        return src;
    }
    // `inet_select_addr`: the link to a router with an IPv6 address may have no IPv4
    // address, and then it is one of another device.
    crate::iface::names_in(route.net_ns_id)
        .iter()
        .flat_map(|name| iface_addrs(name))
        .map(|ia| ia.addr)
        .find(|addr| addr.0[0] != 127)
        .unwrap_or(src)
}

/// Select a sender address on this link for a next hop (Linux `inet_select_addr`). One
/// with an IPv6 address is in no prefix of the link (`fib_info_update_nhc_saddr`).
pub(crate) fn iface_src_for(iface_name: &str, nexthop: Gateway) -> Ipv4Addr {
    let addrs: Vec<IfaceAddr> = iface_addrs(iface_name);
    if let Gateway::V4(nexthop) = nexthop {
        for ia in &addrs {
            if ia.covers(nexthop) {
                return ia.addr;
            }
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
    with_rules(net_ns_id, |rules| rules.fill_for_test(n));
}

/// Flush the routing table. For unit tests only.
#[doc(hidden)]
pub fn __reset_for_test() {
    ROUTE_TABLE.for_each(|fib| fib.tables.clear());
}
