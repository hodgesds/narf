// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-interface IPv6 address registry + lifetimes.
//!
//! References (public-only):
//! - RFC 4862 — IPv6 Stateless Address Autoconfiguration (S. Thomson,
//!   T. Narten, T. Jinmei, Sep 2007). §5.4 (DAD) and §5.5 (lifetime
//!   handling for valid/preferred timers).
//!   <https://datatracker.ietf.org/doc/html/rfc4862>
//! - RFC 4291 — IP Version 6 Addressing Architecture (R. Hinden, S.
//!   Deering, Feb 2006). §2.5.1 (interface identifiers) and §2.5.6
//!   (link-local).
//!   <https://datatracker.ietf.org/doc/html/rfc4291>
//! - RFC 7217 — Stable Privacy-Enhanced IIDs (F. Gont, Apr 2014).
//!   <https://datatracker.ietf.org/doc/html/rfc7217>
//! - RFC 8981 — Temporary IPv6 Addresses (F. Gont et al, Feb 2021).
//!   <https://datatracker.ietf.org/doc/html/rfc8981>
//!
//! Per-system lifetime fields are stored as monotonic-ns deadlines so
//! the scheduler's `narf_time::monotonic_ns()` clock is the only time
//! source. Each network namespace has a list and a lock of its own
//! ([`crate::per_net`]).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::errno::{EACCES, EINVAL, ENOBUFS};
use narf_lib::sync::{lock_with_spare, snapshot_pre_reserved};
use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface::walk::{changed, Counted};
use crate::netlink_dump::behind;
use crate::obj_memory::ObjMemory;
use crate::per_net::PerNet;

use super::route;
use super::tempaddr::{self, Ends};
use crate::netlink_route::{addrlabel, RTM_NEWADDR};

mod events;
mod loopback;

pub(crate) use loopback::{
    came_or_went as loopback_came_or_went, is_built_in as has_built_in_loopback,
};
pub use loopback::{has_loopback, is_loopback_in};

/// IPv6 address state (RFC 4862 §5.5.4).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AddrState {
    /// Tentative: DAD is running. Outbound traffic from this source
    /// is suppressed.
    Tentative,
    /// Preferred: address is fully usable as a source.
    Preferred,
    /// Deprecated: still valid for receiving but no longer preferred
    /// as a source.
    Deprecated,
    /// Another node has the address (`IFA_F_DADFAILED`): it was configured by
    /// hand, so it stays with the interface, but is not used.
    Duplicate,
    /// Invalid: address has expired or DAD found a conflict.
    Invalid,
}

/// IPv6 address scope (RFC 4291 §2.7).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AddrScope {
    /// This node only (`::1`).
    Host,
    LinkLocal,
    UniqueLocal,
    Global,
}

/// An IPv6 address bound to an interface.
#[derive(Clone, Debug)]
pub struct Ipv6IfAddr {
    pub iface: String,
    pub addr: [u8; 16],
    pub prefix_len: u8,
    pub state: AddrState,
    pub scope: AddrScope,
    /// Deadline (monotonic-ns) past which the address is `Deprecated`.
    /// `u64::MAX` for infinite.
    pub preferred_deadline_ns: u64,
    /// Deadline (monotonic-ns) past which the address is `Invalid`.
    /// `u64::MAX` for infinite.
    pub valid_deadline_ns: u64,
    /// Was this generated from RFC 8981 privacy extensions?
    pub temporary: bool,
}

#[derive(Clone, Debug)]
pub(super) struct NamespacedAddr {
    net_ns_id: u64,
    pub(super) addr: Ipv6IfAddr,
    /// Duplicate address detection, while the stack runs it for this address.
    dad: Option<Dad>,
    /// The address came into use without it, and [`dad_pass`] is to say so.
    announce: bool,
    /// The address has no on-link route of its own for its prefix
    /// (`IFA_F_NOPREFIXROUTE`).
    pub(super) noprefixroute: bool,
    /// The address is used without duplicate address detection
    /// ([`IFA_F_NODAD`]).
    nodad: bool,
    /// Those of [`IFA_F_KEPT`] that it has.
    pub(super) flags: u32,
    /// It ends with the token of its device.
    tokenized: bool,
    /// It was kept while the device was down, and comes into use again when that is up.
    restarts: bool,
    /// `ifp->peer_addr`: the one address at the other end of the link.
    peer: Option<[u8; 16]>,
    /// Packets to it are taken in whatever the IPsec policies say (`f6i->dst_nopolicy`).
    nopolicy: bool,
    /// `ifp->rt_priority`: the metric of its prefix route, 0 for the usual one.
    rt_priority: u32,
    /// Who gave it (`IFAPROT_*`), 0 for nobody in particular.
    proto: u8,
    /// When it was made, and when it was given its lifetimes (`cstamp`, `tstamp`).
    pub(super) cstamp_ns: u64,
    pub(super) tstamp_ns: u64,
    /// The address that a temporary one was made for (`ifpub`).
    pub(super) public: Option<[u8; 16]>,
    /// How many temporary addresses were tried for this one, or whether the next was
    /// made for a temporary one (`regen_count`).
    pub(super) regen_count: i32,
    /// `ifp->idev->dev->ifindex`: 0 where the device is not registered.
    pub(super) ifindex: u32,
    /// What the device is in for its sake.
    brought: Brought,
    /// `ipv6_add_addr` allocates with `__GFP_ACCOUNT`. Empty for an address that
    /// the kernel gave itself.
    _memory: ObjMemory,
}

/// The groups and the like that a device is in for the sake of an address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Brought {
    /// The solicited-node group of the address (`addrconf_join_solict`).
    solicited: bool,
    /// The anycast address of the routers of its subnet (`addrconf_join_anycast`).
    routed: bool,
}

/// `struct inet6_ifaddr` as `inet6_fill_ifaddr` shows it.
#[derive(Clone, Debug)]
pub(crate) struct Ifa {
    pub(crate) addr: Ipv6IfAddr,
    /// `ifp->peer_addr`.
    pub(crate) peer: Option<[u8; 16]>,
    /// `ifp->flags`, all of them.
    pub(crate) flags: u32,
    /// `ifp->rt_priority`, 0 for none.
    pub(crate) rt_priority: u32,
    /// `ifp->ifa_proto`, 0 for none.
    pub(crate) proto: u8,
    pub(crate) cstamp_ns: u64,
    pub(crate) tstamp_ns: u64,
    brought: Brought,
}

impl NamespacedAddr {
    /// A new address of the kernel's own: used from now on where no duplicate address
    /// detection runs for it. Not to be called with the lock over the addresses, since it
    /// looks for the device.
    pub(super) fn new(net_ns_id: u64, mut addr: Ipv6IfAddr, dad: Option<Dad>, now_ns: u64) -> Self {
        addr.state = match dad {
            Some(_) => AddrState::Tentative,
            None => addr.usable_state(now_ns),
        };
        let ifindex = crate::netlink_route::ifindex_for_name_in(net_ns_id, &addr.iface);
        Self {
            dad,
            // `addrconf_f6i_alloc`.
            nopolicy: sysctl::disables_policy(net_ns_id, &addr.iface),
            announce: dad.is_none(),
            cstamp_ns: now_ns,
            tstamp_ns: now_ns,
            ifindex: ifindex.unwrap_or(0),
            ..Self::detached(net_ns_id, addr)
        }
    }

    /// `addr` as it is, of no device yet.
    fn detached(net_ns_id: u64, addr: Ipv6IfAddr) -> Self {
        Self {
            net_ns_id,
            addr,
            dad: None,
            nopolicy: false,
            announce: false,
            noprefixroute: false,
            nodad: false,
            flags: 0,
            tokenized: false,
            restarts: false,
            peer: None,
            rt_priority: 0,
            proto: 0,
            cstamp_ns: 0,
            tstamp_ns: 0,
            public: None,
            regen_count: 0,
            ifindex: 0,
            brought: Brought::default(),
            _memory: ObjMemory::default(),
        }
    }

    pub(super) fn shown(&self) -> Ifa {
        Ifa {
            addr: self.addr.clone(),
            peer: self.peer,
            flags: ifa_flags(&self.addr) | self.flags,
            rt_priority: self.rt_priority,
            proto: self.proto,
            cstamp_ns: self.cstamp_ns,
            tstamp_ns: self.tstamp_ns,
            brought: self.brought,
        }
    }

    /// Configured by hand, without an end, also if routers have given it one since
    /// (`IFA_F_PERMANENT`).
    pub(super) fn permanent(&self) -> bool {
        self.addr.permanent() || self.flags & IFA_F_PERMANENT != 0
    }

    /// The anycast address that the routers of its subnet share (RFC 4291 §2.6.1), once
    /// the address is in use, or an `optimistic` one begins to be. A link between two
    /// routers has none (RFC 6164).
    fn routers_anycast(&self, optimistic: bool) -> Option<[u8; 16]> {
        let used = matches!(
            self.addr.state,
            AddrState::Preferred | AddrState::Deprecated
        ) || (optimistic && self.optimistic() && self.dad.is_some_and(|dad| !dad.held));
        let subnet = prefix_of(&self.addr.addr, self.addr.prefix_len);
        (used && self.addr.prefix_len < 127 && subnet != [0; 16]).then_some(subnet)
    }

    /// Tentative, and used all the same.
    fn optimistic(&self) -> bool {
        self.addr.state == AddrState::Tentative && self.flags & IFA_F_OPTIMISTIC != 0
    }

    /// `ipv6_chk_addr`: the address is one of the host.
    fn in_use(&self) -> bool {
        matches!(
            self.addr.state,
            AddrState::Preferred | AddrState::Deprecated
        ) || self.optimistic()
    }
}

impl From<Ipv6IfAddr> for Ifa {
    fn from(addr: Ipv6IfAddr) -> Self {
        Self {
            peer: None,
            flags: ifa_flags(&addr),
            rt_priority: 0,
            proto: if addr.addr == LOOPBACK {
                IFAPROT_KERNEL_LO
            } else {
                0
            },
            addr,
            cstamp_ns: 0,
            tstamp_ns: 0,
            brought: Brought::default(),
        }
    }
}

/// The addresses of the namespace in their order.
pub(crate) fn shown_in(net_ns_id: u64) -> Vec<Ifa> {
    let addrs = ADDRS.of(net_ns_id);
    snapshot_pre_reserved(
        || addrs.lock(),
        |addrs| addrs.len(),
        |addrs, listed| listed.extend(addrs.iter().map(NamespacedAddr::shown)),
    )
}

/// What a configured address and the route to its prefix take.
const ADDR_MEMORY: usize = size_of::<NamespacedAddr>() + route::ROUTE_MEMORY;

/// What an RTM_NEWADDR asks for beside the address (`struct ifa6_config`).
#[derive(Copy, Clone, Debug)]
pub struct Ifa6Config {
    /// IFA_F_*: [`IFA_F_NODAD`] and [`IFA_F_NOPREFIXROUTE`] are obeyed.
    pub flags: u32,
    /// Seconds; `u32::MAX` (`INFINITY_LIFE_TIME`) for ever.
    pub preferred_lft: u32,
    pub valid_lft: u32,
    /// The metric of the prefix route (`IFA_RT_PRIORITY`); 0 is
    /// `IP6_RT_PRIO_ADDRCONF`.
    pub rt_priority: u32,
    /// `IFA_PROTO`: who gives the address.
    pub proto: u8,
    /// IFA_ADDRESS beside another IFA_LOCAL: the address at the other end of the link, all
    /// 0 for none. `None` leaves a known address the one that it has.
    pub peer: Option<[u8; 16]>,
}

impl Default for Ifa6Config {
    fn default() -> Self {
        Self {
            flags: 0,
            preferred_lft: u32::MAX,
            valid_lft: u32::MAX,
            rt_priority: 0,
            proto: 0,
            peer: None,
        }
    }
}

/// Use the address at once, without duplicate address detection.
pub const IFA_F_NODAD: u32 = 0x02;
/// Add no on-link route for the address's prefix.
pub const IFA_F_NOPREFIXROUTE: u32 = 0x200;
/// Mobile IPv6: the address is a home address (RFC 6275).
pub const IFA_F_HOMEADDRESS: u32 = 0x10;
/// The identifier is one that RFC 7217 makes; another takes its place where another
/// node has it.
pub const IFA_F_STABLE_PRIVACY: u32 = 0x800;
/// RFC 4429: the address is used, though not first, while duplicate address detection
/// runs.
pub const IFA_F_OPTIMISTIC: u32 = 0x04;

/// The kernel makes temporary addresses for this one (RFC 8981).
pub const IFA_F_MANAGETEMPADDR: u32 = 0x100;
/// The address is a group, which the device joins for as long as it has it.
pub const IFA_F_MCAUTOJOIN: u32 = 0x400;

/// `IFAPROT_KERNEL_LO`, `_RA` and `_LL`: `::1`, an address from an advertised prefix,
/// and one that is made on the link.
const IFAPROT_KERNEL_LO: u8 = 1;
const IFAPROT_KERNEL_RA: u8 = 2;
const IFAPROT_KERNEL_LL: u8 = 3;

/// The deadline of a lifetime without an end that a router gave: unlike `u64::MAX`, one
/// that the next advertisement may shorten.
pub(crate) const FOREVER_NS: u64 = u64::MAX - 1;

/// What `ifp->flags` keeps as it was given, and nothing else of an address tells.
const IFA_F_KEPT: u32 = IFA_F_NODAD
    | IFA_F_NOPREFIXROUTE
    | IFA_F_HOMEADDRESS
    | IFA_F_STABLE_PRIVACY
    | IFA_F_OPTIMISTIC
    | IFA_F_MANAGETEMPADDR
    | IFA_F_MCAUTOJOIN;

/// Duplicate address detection of a tentative address (RFC 4862 §5.4).
#[derive(Copy, Clone, Debug)]
pub(super) struct Dad {
    /// Sent with the probe, which shows when the link returns it (RFC 7527); all 0 for
    /// none (`enhanced_dad`).
    nonce: [u8; 6],
    /// The probes still to send (`ifp->dad_probes`).
    probes: u8,
    /// When the next one is due, 0 for at once; after the last, when the address is
    /// taken into use.
    pub(super) next_ns: u64,
    /// The link was not ready when the address came: [`dad_run`] starts it.
    held: bool,
    /// Identifiers of RFC 7217 tried before this one (`stable_privacy_retry`).
    regenerated: u8,
}

/// `IF_READY`: the device is up and has carrier, as far as its driver says.
fn link_ready(net_ns_id: u64, iface: &str) -> bool {
    crate::iface::lookup_in(net_ns_id, iface)
        .is_some_and(|dev| dev.link_up && (dev.carrier || !dev.carrier_known))
}

/// `IFF_NOARP`: the device does no neighbour discovery.
pub(super) fn asks_nobody(iface: &str) -> bool {
    super::ifid::has_no_address(iface)
        || crate::dummy::is_dummy(iface)
        || crate::ipvlan::is_noarp(iface)
}

impl Dad {
    /// `addrconf_dad_begin`: what to do for a new address of `iface`; `None`
    /// if it can be used at once, because the device asks no neighbours
    /// (`IFF_NOARP`, `IFF_LOOPBACK`) or DAD is turned off for it.
    pub(super) fn begin(net_ns_id: u64, iface: &str, held: bool, regenerated: u8) -> Option<Self> {
        let nobody = iface == "lo" || asks_nobody(iface);
        if nobody || sysctl::either(net_ns_id, iface, Key::AcceptDad) < 1 {
            return None;
        }
        Some(Self {
            held,
            regenerated,
            ..Self::kick(net_ns_id, iface)
        })
    }

    /// `addrconf_dad_kick`: `dad_transmits` probes, the first after a random part of
    /// `router_solicitation_delay`, so that not every node on the link asks at once.
    fn kick(net_ns_id: u64, iface: &str) -> Self {
        let mut nonce = [0u8; 6];
        if sysctl::is_on(net_ns_id, iface, Key::EnhancedDad) {
            while nonce == [0; 6] {
                crate::ip_output::get_random_bytes(&mut nonce);
            }
        }
        let delay = sysctl::device_in(net_ns_id, iface, Key::RtrSolicitDelay);
        let delay = u64::try_from(delay).unwrap_or(0) * SECOND_NS;
        Self {
            nonce,
            // `ifp->dad_probes` is a u8.
            probes: sysctl::device_in(net_ns_id, iface, Key::DadTransmits) as u8,
            next_ns: match random_below(delay) {
                0 => 0,
                wait => monotonic_ns().saturating_add(wait),
            },
            held: false,
            regenerated: 0,
        }
    }
}

/// `ipv6_allow_optimistic_dad`.
pub(crate) fn allows_optimistic(net_ns_id: u64, iface: &str) -> bool {
    sysctl::is_on(net_ns_id, iface, Key::OptimisticDad)
}

/// `IFA_F_OPTIMISTIC` where a new address that the device makes itself has it: not on a
/// router.
pub(crate) fn optimistic_flag(net_ns_id: u64, iface: &str) -> u32 {
    if allows_optimistic(net_ns_id, iface) && sysctl::all(net_ns_id, Key::Forwarding) == 0 {
        IFA_F_OPTIMISTIC
    } else {
        0
    }
}

/// `get_random_u32_below`, 0 for a `limit` of 0.
pub(crate) fn random_below(limit: u64) -> u64 {
    let mut random = [0u8; 8];
    crate::ip_output::get_random_bytes(&mut random);
    u64::from_ne_bytes(random).checked_rem(limit).unwrap_or(0)
}

impl Ipv6IfAddr {
    /// The state of the address once nobody else has it.
    fn usable_state(&self, now_ns: u64) -> AddrState {
        if now_ns < self.preferred_deadline_ns {
            AddrState::Preferred
        } else {
            AddrState::Deprecated
        }
    }

    /// Configured by hand, without an end (`IFA_F_PERMANENT`).
    fn permanent(&self) -> bool {
        self.valid_deadline_ns == u64::MAX
    }
}

/// A solicitation that asks whether another node has `target`.
#[derive(Clone, Debug)]
pub(crate) struct DadProbe {
    pub(crate) net_ns_id: u64,
    pub(crate) iface: String,
    pub(crate) target: [u8; 16],
    pub(crate) nonce: [u8; 6],
}

const SECOND_NS: u64 = 1_000_000_000;

/// How long an answer to a probe may take (`addrconf_dad_work`).
fn dad_wait_ns(net_ns_id: u64, iface: &str) -> u64 {
    super::ndp::retrans_ns(net_ns_id, iface)
}

pub(super) static ADDRS: PerNet<TcbVec<NamespacedAddr>> = PerNet::new(TcbVec::new());

/// `MIN_VALID_LIFETIME`: an advertisement does not shorten the life left to
/// an address below two hours (RFC 4862 §5.5.3 e).
const MIN_VALID_LIFETIME_NS: u64 = 2 * 3600 * 1_000_000_000;

pub(super) fn iface_namespace(iface: &str) -> u64 {
    crate::iface::lookup(iface)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0)
}

/// Ethernet multicast MAC for an IPv6 multicast group (RFC 2464
/// §7): `33:33:` || low 32 bits of the group address.
pub fn multicast_mac(group: &[u8; 16]) -> [u8; 6] {
    [0x33, 0x33, group[12], group[13], group[14], group[15]]
}

/// Have `iface` in what its addresses bring with them, and in nothing else of the kind:
/// the solicited-node group of each address, which probes and solicitations for it go to
/// (`addrconf_join_solict`), and on a router the anycast address of each subnet, once the
/// address there is in use (`addrconf_join_anycast`).
#[inline(never)]
pub(super) fn join_groups(net_ns_id: u64, iface: &str) {
    let solicited = iface != "lo" && !asks_nobody(iface);
    let routes = sysctl::device_in(net_ns_id, iface, Key::Forwarding) != 0;
    // `ipv6_use_optimistic_addr`.
    let optimistic = sysctl::is_on(net_ns_id, iface, Key::UseOptimistic);
    let mut wanted = Vec::new();
    let mut anycast = Vec::new();
    for e in ADDRS
        .of(net_ns_id)
        .lock()
        .iter_mut()
        .filter(|e| e.addr.iface == iface)
    {
        if solicited && !e.brought.solicited {
            e.brought.solicited = true;
            wanted.push(e.addr.addr);
        }
        let subnet = e.routers_anycast(optimistic);
        let shares = routes && subnet.is_some();
        // An address that is no longer in use keeps it, as only its end takes it away.
        if e.brought.routed != shares && (shares || !routes) {
            e.brought.routed = shares;
            let subnet = prefix_of(&e.addr.addr, e.addr.prefix_len);
            anycast.push((subnet, shares));
        }
    }
    for addr in &wanted {
        super::mcast::solicited(net_ns_id, iface, addr, true);
    }
    for (addr, joins) in &anycast {
        let _ = if *joins {
            super::anycast::join(net_ns_id, iface, addr)
        } else {
            super::anycast::leave(net_ns_id, iface, addr)
        };
    }
}

/// `__ipv6_ifa_notify` for RTM_DELADDR: `addr` is gone from its device, and with it what
/// it had `brought`.
fn leave_groups(net_ns_id: u64, addr: &Ipv6IfAddr, brought: Brought) {
    if brought.routed {
        let subnet = prefix_of(&addr.addr, addr.prefix_len);
        let _ = super::anycast::leave(net_ns_id, &addr.iface, &subnet);
    }
    if brought.solicited {
        super::mcast::solicited(net_ns_id, &addr.iface, &addr.addr, false);
    }
}

/// `ipv6_link_dev_addr`: enter `new` where a listing and the choice of a source find it,
/// the devices by their numbers, the addresses of one with the largest scope first, and
/// the newest of those of one scope before the others.
fn enter(table: &mut TcbVec<NamespacedAddr>, new: NamespacedAddr) {
    let key = |e: &NamespacedAddr| (e.ifindex, -scope_bits(&e.addr.addr));
    let at = table.partition_point(|e| key(e) < key(&new));
    table.insert(at, new);
}

/// Add an IPv6 address binding (RFC 4862 §5.5.3).
pub fn add(addr: Ipv6IfAddr) {
    add_in(iface_namespace(&addr.iface), addr);
}

pub fn add_in(net_ns_id: u64, addr: Ipv6IfAddr) {
    insert_in(net_ns_id, addr);
}

fn insert_in(net_ns_id: u64, addr: Ipv6IfAddr) {
    let new = NamespacedAddr {
        addr: addr.clone(),
        announce: false,
        // Its owner installs its routes.
        noprefixroute: true,
        nodad: true,
        ..NamespacedAddr::new(net_ns_id, addr.clone(), None, monotonic_ns())
    };
    let before = {
        let addrs = ADDRS.of_mut(net_ns_id);
        let mut g = lock_with_spare(|| addrs.lock(), 1);
        changed(net_ns_id, Counted::Ipv6);
        let same = |e: &NamespacedAddr| e.addr.iface == addr.iface && e.addr.addr == addr.addr;
        let before = g.iter().find(|e| same(e)).map(NamespacedAddr::shown);
        g.retain(|e| !same(e));
        enter(&mut g, new);
        before
    };
    join_groups(net_ns_id, &addr.iface);
    // Only now, so that the device does not leave what it is to be in.
    if let Some(before) = before {
        leave_groups(net_ns_id, &before.addr, before.brought);
    }
}

/// `inet6_addr_add`, `inet6_addr_modify`: configure `addr` by hand. A new one
/// is tentative until nobody on the link claims it, or used at once with
/// [`IFA_F_NODAD`]; a known one takes the new lifetimes and keeps its prefix
/// length and what the detection found. Its prefix is on the link while it is
/// valid, unless [`IFA_F_NOPREFIXROUTE`] is given, and so is its peer while it is
/// in use. The listeners are told. `ENOBUFS` when the memory
/// cgroup of the task has no room for a new one.
pub(crate) fn configure_in(
    net_ns_id: u64,
    iface: &str,
    addr: [u8; 16],
    prefix_len: u8,
    config: Ifa6Config,
) -> Result<(), i32> {
    if iface == "lo" && addr == LOOPBACK {
        loopback::enter_in_table(net_ns_id);
    }
    configure(net_ns_id, iface, addr, prefix_len, config, true)
}

/// [`configure_in`], or where not `by_hand` `addrconf_add_linklocal`, which tells of an
/// address only once it is in use.
#[inline(never)]
fn configure(
    net_ns_id: u64,
    iface: &str,
    addr: [u8; 16],
    prefix_len: u8,
    config: Ifa6Config,
    by_hand: bool,
) -> Result<(), i32> {
    super::conf::may_have_addresses(net_ns_id, iface)?;
    let memory = ObjMemory::take(ADDR_MEMORY, ENOBUFS as i32)?;
    let now_ns = monotonic_ns();
    let deadline = |lifetime_s: u32| match lifetime_s {
        u32::MAX => u64::MAX,
        s => now_ns.saturating_add(u64::from(s) * 1_000_000_000),
    };
    // `inet6_rtm_newaddr`, `inet6_addr_add`.
    let mut flags = config.flags & IFA_F_KEPT;
    if !allows_optimistic(net_ns_id, iface) {
        flags &= !IFA_F_OPTIMISTIC;
    }
    let mut dad = if flags & IFA_F_NODAD != 0 {
        None
    } else {
        Dad::begin(net_ns_id, iface, !link_ready(net_ns_id, iface), 0)
    };
    if let Some(dad) = dad.as_mut().filter(|_| flags & IFA_F_OPTIMISTIC != 0) {
        dad.next_ns = 0;
    }
    let ends = Ends {
        valid_ns: deadline(config.valid_lft),
        preferred_ns: deadline(config.preferred_lft),
    };
    let entry = Ipv6IfAddr {
        iface: String::from(iface),
        addr,
        prefix_len,
        state: AddrState::Tentative,
        scope: scope_of(&addr),
        preferred_deadline_ns: ends.preferred_ns,
        valid_deadline_ns: ends.valid_ns,
        temporary: false,
    };
    let new = NamespacedAddr {
        announce: false,
        noprefixroute: flags & IFA_F_NOPREFIXROUTE != 0,
        nodad: flags & IFA_F_NODAD != 0,
        flags,
        peer: config.peer,
        rt_priority: config.rt_priority,
        proto: config.proto,
        _memory: memory,
        ..NamespacedAddr::new(net_ns_id, entry, dad, now_ns)
    };
    let (ifa, known) = add_configured(new, now_ns)?;
    match &known {
        Some(before) => events::modified(net_ns_id, &ifa, before),
        // Linux says nothing of these two before they are in use.
        None => {
            let tells = by_hand && flags & (IFA_F_OPTIMISTIC | IFA_F_NODAD) == 0;
            added(net_ns_id, &ifa, dad, tells);
        }
    }
    if ends.preferred_ns != u64::MAX || ends.valid_ns != u64::MAX {
        super::timer::arm_tick();
    }
    let managing = flags & IFA_F_MANAGETEMPADDR != 0;
    let managed = known.is_some_and(|known| known.managed);
    if managing {
        tempaddr::manage(net_ns_id, iface, &addr, ends, !managed, now_ns);
    } else if managed {
        end_temporaries(net_ns_id, iface, &addr);
    }
    Ok(())
}

/// The rest of `inet6_addr_add`, and `addrconf_dad_begin`: `ifa` is in the table now. The
/// listeners are told of it as a tentative one where `tells`.
#[inline(never)]
fn added(net_ns_id: u64, ifa: &Ifa, dad: Option<Dad>, tells: bool) {
    let iface = &ifa.addr.iface;
    join_groups(net_ns_id, iface);
    // Without a route now, that of an address without an end comes when the device is up
    // ([`device_up`]).
    if ifa.flags & IFA_F_NOPREFIXROUTE == 0 && events::takes_routes(net_ns_id, iface) {
        events::add_prefix_route(net_ns_id, &ifa.addr, ifa.rt_priority);
    }
    if tells {
        let flags = ifa.flags | IFA_F_TENTATIVE;
        let ifa = Ifa {
            flags,
            ..ifa.clone()
        };
        events::tell(net_ns_id, RTM_NEWADDR, &ifa);
    }
    match dad {
        // The link may have become ready since it was looked at.
        Some(dad) if dad.held => dad_run(net_ns_id, iface),
        Some(dad) => {
            if used_while_asked_for(net_ns_id, ifa) {
                events::came_into_use(net_ns_id, ifa);
            }
            super::timer::arm_at(dad.next_ns);
        }
        // `addrconf_dad_begin`: it is in use now.
        None => {
            events::came_into_use(net_ns_id, ifa);
            if ifa.addr.scope == AddrScope::LinkLocal && link_ready(net_ns_id, iface) {
                super::conf::solicit_routers(net_ns_id, iface);
            }
        }
    }
}

/// `ipv6_use_optimistic_addr` for an address whose duplicate address detection begins: the
/// listeners are told of it as one in use.
fn used_while_asked_for(net_ns_id: u64, ifa: &Ifa) -> bool {
    ifa.flags & IFA_F_OPTIMISTIC != 0
        && sysctl::is_on(net_ns_id, &ifa.addr.iface, Key::UseOptimistic)
}

/// What an address that is configured again was before.
#[derive(Clone, Copy, Debug)]
struct Known {
    /// It had a prefix route without an end.
    had_prefix_route: bool,
    /// It had temporary addresses made for it.
    managed: bool,
    /// The peer it had, if it has another one now, or none.
    other_peer: Option<[u8; 16]>,
}

/// Enter `new`, or change the one that is known to it. Returns the address as the table
/// has it then, and for a known one what it was. EINVAL where temporary addresses are asked
/// for without a /64 to make them in.
fn add_configured(mut new: NamespacedAddr, now_ns: u64) -> Result<(Ifa, Option<Known>), i32> {
    let managing = new.flags & IFA_F_MANAGETEMPADDR != 0;
    let addrs = ADDRS.of_mut(new.net_ns_id);
    let mut g = lock_with_spare(|| addrs.lock(), 1);
    changed(new.net_ns_id, Counted::Ipv6);
    let known = g
        .iter_mut()
        .find(|e| e.addr.iface == new.addr.iface && e.addr.addr == new.addr.addr);
    if let Some(e) = known {
        // `inet6_addr_modify`.
        if managing && (e.addr.temporary || e.addr.prefix_len != 64) {
            return Err(EINVAL as i32);
        }
        let peer = e.peer.unwrap_or_default();
        let another = new.peer.filter(|asked| *asked != peer);
        let before = Known {
            had_prefix_route: e.permanent() && !e.noprefixroute,
            managed: e.flags & IFA_F_MANAGETEMPADDR != 0,
            other_peer: another.and(e.peer),
        };
        if let Some(peer) = another {
            e.peer = Some(peer).filter(|peer| *peer != [0; 16]);
        }
        if e.addr.state != AddrState::Tentative {
            new.flags &= !IFA_F_OPTIMISTIC;
        }
        e.addr.preferred_deadline_ns = new.addr.preferred_deadline_ns;
        e.addr.valid_deadline_ns = new.addr.valid_deadline_ns;
        if matches!(e.addr.state, AddrState::Preferred | AddrState::Deprecated) {
            e.addr.state = e.addr.usable_state(now_ns);
        }
        e.noprefixroute = new.noprefixroute;
        e.nodad = new.nodad;
        let stay = IFA_F_STABLE_PRIVACY | IFA_F_OPTIMISTIC | IFA_F_MCAUTOJOIN;
        e.flags = new.flags | (e.flags & stay);
        if new.rt_priority != 0 {
            e.rt_priority = new.rt_priority;
        }
        e.proto = new.proto;
        e.tstamp_ns = now_ns;
        return Ok((e.shown(), Some(before)));
    }
    if managing && new.addr.prefix_len != 64 {
        return Err(EINVAL as i32);
    }
    // `ipv6_add_addr`. Under the lock, which whoever disables IPv6 takes the addresses
    // away with after that.
    if super::conf::is_disabled(new.net_ns_id, &new.addr.iface) {
        return Err(EACCES as i32);
    }
    if new.dad.is_none() {
        new.flags &= !IFA_F_OPTIMISTIC;
    }
    new.peer = new.peer.filter(|peer| *peer != [0; 16]);
    let ifa = new.shown();
    enter(&mut g, new);
    Ok((ifa, None))
}

/// `delete_tempaddrs`: the temporary addresses that were made for `public` end with it.
fn end_temporaries(net_ns_id: u64, iface: &str, public: &[u8; 16]) {
    remove_where(net_ns_id, iface, |e| e.public.as_ref() == Some(public));
}

/// The first `prefix_len` bits of `addr`.
pub(crate) fn prefix_of(addr: &[u8; 16], prefix_len: u8) -> [u8; 16] {
    let host_bits = 128 - u32::from(prefix_len.min(128));
    let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
    (u128::from_be_bytes(*addr) & mask).to_be_bytes()
}

/// `addrconf_dad_run`: `iface` may have become ready; start duplicate address
/// detection for the addresses that wait for that.
pub(super) fn dad_run(net_ns_id: u64, iface: &str) {
    if !link_ready(net_ns_id, iface) {
        return;
    }
    let kick = Dad::kick(net_ns_id, iface);
    let mut first = None;
    let mut optimistic = Vec::new();
    for e in ADDRS
        .of(net_ns_id)
        .lock()
        .iter_mut()
        .filter(|e| e.addr.iface == iface)
    {
        if let Some(dad) = e.dad.as_mut().filter(|dad| dad.held) {
            *dad = Dad {
                regenerated: dad.regenerated,
                ..kick
            };
            if e.flags & IFA_F_OPTIMISTIC != 0 {
                dad.next_ns = 0;
            }
            first = first.into_iter().chain([dad.next_ns]).min();
            if e.flags & IFA_F_OPTIMISTIC != 0 {
                optimistic.push(e.shown());
            }
        }
    }
    optimistic.retain(|ifa| used_while_asked_for(net_ns_id, ifa));
    for ifa in &optimistic {
        events::came_into_use(net_ns_id, ifa);
    }
    if let Some(first) = first {
        super::timer::arm_at(first);
    }
}

/// `addrconf_ifdown`: the device is set down, or IPv6 is over on it. The routes out of
/// `iface` go and its neighbours are forgotten (`rt6_disable_ip`), and its addresses go
/// too. Where `keep_addr_on_down` is set, those without an end stay when it is set down,
/// but for link-local ones: they are tentative until the device is up and has asked for
/// them again.
#[inline(never)]
pub(crate) fn device_down(net_ns_id: u64, iface: &str) {
    super::conf::went_down(net_ns_id, iface);
    route::device_down(net_ns_id, iface);
    super::ndp::device_down(net_ns_id, iface);
    let keeps = sysctl::keep_addr_on_down(net_ns_id, iface);
    let dad = Dad::begin(net_ns_id, iface, true, 0);
    let mut gone = TcbChunks::new();
    let mut kept = TcbChunks::new();
    {
        let table = ADDRS.of(net_ns_id);
        let mut addrs = table.lock();
        let mut at = 0;
        while at < addrs.len() {
            let e = &mut addrs.as_mut_slice()[at];
            if e.addr.iface != iface {
                at += 1;
                continue;
            }
            // `addr_is_local`.
            let local = matches!(e.addr.scope, AddrScope::LinkLocal | AddrScope::Host);
            if !keeps || local || !e.permanent() {
                gone.push(e.shown());
                addrs.remove(at);
                continue;
            }
            // [`device_up`] has the device join them again.
            kept.push((e.addr.clone(), core::mem::take(&mut e.brought)));
            if dad.is_some() && !e.nodad {
                e.dad = dad;
                e.addr.state = AddrState::Tentative;
            } else {
                e.restarts = true;
            }
            at += 1;
        }
    }
    changed(net_ns_id, Counted::Ipv6);
    for (addr, brought) in &kept {
        leave_groups(net_ns_id, addr, *brought);
    }
    for ifa in &gone {
        events::left(net_ns_id, ifa);
    }
    super::mcast::down(net_ns_id, iface);
}

/// `addrconf_notify` for NETDEV_UP: the prefixes of the addresses without an end
/// are on the link again (`addrconf_permanent_addr`), those that were kept come into use
/// again, and next hops out of `iface`
/// are used again. The rest of it is [`super::conf`]'s.
#[inline(never)]
pub(crate) fn device_up(net_ns_id: u64, iface: &str) {
    route::device_up(net_ns_id, iface);
    if iface == "lo" {
        loopback::set_up(net_ns_id);
    }
    let mut restarted = false;
    let mut kept: TcbChunks<(Ipv6IfAddr, u32)> = TcbChunks::new();
    for e in ADDRS
        .of(net_ns_id)
        .lock()
        .iter_mut()
        .filter(|e| e.addr.iface == iface && e.permanent())
    {
        if core::mem::take(&mut e.restarts) {
            e.announce = true;
            restarted = true;
        }
        if !e.noprefixroute {
            kept.push((e.addr.clone(), e.rt_priority));
        }
    }
    for (addr, metric) in &kept {
        events::add_prefix_route(net_ns_id, addr, *metric);
    }
    if restarted {
        super::timer::arm_at(0);
    }
    join_groups(net_ns_id, iface);
    if iface == "lo" {
        // [`super::conf`] does it for the others, once they have carrier.
        super::mcast::up(net_ns_id, iface);
    }
}

/// `addrconf_add_linklocal`: `iface` takes the link-local address `addr`, unless it has
/// it already (`ipv6_add_addr`: EEXIST).
pub(super) fn add_link_local(net_ns_id: u64, iface: &str, addr: [u8; 16], flags: u32) {
    let known = |e: &NamespacedAddr| e.addr.iface == iface && e.addr.addr == addr;
    if ADDRS.of(net_ns_id).lock().iter().any(known) {
        return;
    }
    let config = Ifa6Config {
        flags: flags | optimistic_flag(net_ns_id, iface),
        proto: IFAPROT_KERNEL_LL,
        ..Ifa6Config::default()
    };
    // Without memory it comes when the device is up the next time.
    let _ = configure(net_ns_id, iface, addr, 64, config, false);
}

/// Take the addresses of `iface` away that `gone` says, and tell of it.
fn remove_where(net_ns_id: u64, iface: &str, gone: impl Fn(&NamespacedAddr) -> bool) {
    let mut taken = TcbChunks::new();
    ADDRS.of(net_ns_id).lock().retain(|e| {
        let stays = e.addr.iface != iface || !gone(e);
        if !stays {
            taken.push((e.shown(), e.permanent() && !e.noprefixroute));
        }
        stays
    });
    if !taken.is_empty() {
        changed(net_ns_id, Counted::Ipv6);
    }
    for (ifa, has_route) in &taken {
        events::left(net_ns_id, ifa);
        if *has_route {
            events::drop_prefix_route(net_ns_id, &ifa.addr);
        }
    }
}

/// Every address of `iface` goes: it has no IPv6 any more.
pub(super) fn flush(net_ns_id: u64, iface: &str) {
    remove_where(net_ns_id, iface, |_| true);
}

/// The addresses of `iface` that end with the token it had go
/// (`inet6_set_iftoken`: their lifetimes are over).
pub(super) fn drop_tokenized(net_ns_id: u64, iface: &str) {
    remove_where(net_ns_id, iface, |e| e.tokenized);
}

/// `ipv6_get_lladdr`: a link-local address of `iface` that is in use.
pub(crate) fn link_local_of(net_ns_id: u64, iface: &str) -> Option<[u8; 16]> {
    let table = ADDRS.of(net_ns_id);
    let table = table.lock();
    let usable = table.iter().map(|e| &e.addr).find(|a| {
        a.iface == iface
            && a.scope == AddrScope::LinkLocal
            && matches!(a.state, AddrState::Preferred | AddrState::Deprecated)
    });
    usable.map(|a| a.addr)
}

/// Take an address from an advertised prefix, or refresh the lifetimes of
/// one the interface has (`addrconf_prefix_rcv_add_addr`); its state stays.
/// Returns whether the interface has the address now: it takes no more once
/// it holds `max_addresses` (0: no limit), nor one whose lifetime is 0.
/// Duplicate address detection starts for a new one (`addrconf_dad_start`), which is
/// made like `made`.
pub(super) fn autoconf_in(
    net_ns_id: u64,
    addr: Ipv6IfAddr,
    made: super::ifid::Made,
    max_addresses: i32,
    now_ns: u64,
) -> bool {
    let mut dad = Dad::begin(net_ns_id, &addr.iface, false, 0);
    let mut flags = made.flags | IFA_F_MANAGETEMPADDR;
    let used_now =
        flags & IFA_F_OPTIMISTIC != 0 && sysctl::is_on(net_ns_id, &addr.iface, Key::UseOptimistic);
    if let Some(dad) = dad.as_mut() {
        if flags & IFA_F_OPTIMISTIC != 0 {
            dad.next_ns = 0;
        }
    } else {
        flags &= !IFA_F_OPTIMISTIC;
    }
    let mut ends = Ends {
        valid_ns: addr.valid_deadline_ns,
        preferred_ns: addr.preferred_deadline_ns,
    };
    let new = NamespacedAddr {
        announce: dad.is_none() || used_now,
        flags,
        tokenized: made.tokenized,
        proto: IFAPROT_KERNEL_RA,
        ..NamespacedAddr::new(net_ns_id, addr.clone(), dad, now_ns)
    };
    let known = {
        let addrs = ADDRS.of_mut(net_ns_id);
        let mut g = lock_with_spare(|| addrs.lock(), 1);
        let known = g
            .iter_mut()
            .find(|e| e.addr.iface == addr.iface && e.addr.addr == addr.addr);
        if let Some(e) = known {
            let left = e.addr.valid_deadline_ns.saturating_sub(now_ns);
            if left != 0 {
                changed(net_ns_id, Counted::Ipv6);
                if e.permanent() {
                    e.flags |= IFA_F_PERMANENT;
                }
                let least = match sysctl::device_in(net_ns_id, &addr.iface, Key::RaHonorPioLife) {
                    0 => left.min(MIN_VALID_LIFETIME_NS),
                    _ => 0,
                };
                ends.valid_ns = ends.valid_ns.max(now_ns.saturating_add(least));
                e.addr.valid_deadline_ns = ends.valid_ns;
                e.addr.preferred_deadline_ns = ends.preferred_ns;
                e.tstamp_ns = now_ns;
                if matches!(e.addr.state, AddrState::Preferred | AddrState::Deprecated) {
                    e.addr.state = e.addr.usable_state(now_ns);
                }
            }
            Some((e.shown(), left != 0))
        } else {
            // As in [`add_configured`].
            if addr.valid_deadline_ns <= now_ns || super::conf::is_disabled(net_ns_id, &addr.iface)
            {
                return false;
            }
            // `ipv6_count_addresses`: every address counts, configured ones too.
            let held = g.iter().filter(|e| e.addr.iface == addr.iface).count();
            if max_addresses != 0 && i32::try_from(held).is_ok_and(|n| n >= max_addresses) {
                return false;
            }
            // Without memory for it the next advertisement brings it again.
            if g.try_reserve(1).is_err() {
                return false;
            }
            changed(net_ns_id, Counted::Ipv6);
            enter(&mut g, new);
            None
        }
    };
    match &known {
        // `IFA_F_TENTATIVE`, which one that another node has too keeps.
        Some((ifa, true)) if ifa.flags & IFA_F_TENTATIVE == 0 => {
            crate::netlink_route::rtmsg_ifaddr6(net_ns_id, RTM_NEWADDR, ifa);
        }
        Some(_) => {}
        None => {
            join_groups(net_ns_id, &addr.iface);
            super::timer::arm_at(dad.map_or(0, |dad| dad.next_ns));
        }
    }
    let new = known.is_none();
    tempaddr::manage(net_ns_id, &addr.iface, &addr.addr, ends, new, now_ns);
    true
}

/// `addrconf_dad_work`: returns the probes that are due, and takes the
/// addresses into use none of whose probes was answered in time. Announces
/// those, and the ones that needed no probe. Also returns when the next step is due
/// for an address.
pub(crate) fn dad_pass(now_ns: u64) -> (Vec<DadProbe>, Option<u64>) {
    let mut probes = TcbChunks::new();
    let mut completed = TcbChunks::new();
    let mut next: Option<u64> = None;
    let mut pass = |e: &mut NamespacedAddr| {
        if core::mem::take(&mut e.announce) {
            completed.push(Completed::new(e, false));
        }
        if e.addr.state != AddrState::Tentative {
            return;
        }
        let Some(dad) = e.dad.as_mut().filter(|dad| !dad.held) else {
            return;
        };
        if now_ns >= dad.next_ns {
            if dad.probes == 0 {
                let announce = e.flags & IFA_F_OPTIMISTIC == 0;
                e.addr.state = e.addr.usable_state(now_ns);
                e.flags &= !IFA_F_OPTIMISTIC;
                e.dad = None;
                completed.push(Completed::new(e, announce));
                return;
            }
            dad.probes -= 1;
            dad.next_ns = now_ns.saturating_add(dad_wait_ns(e.net_ns_id, &e.addr.iface));
            probes.push(DadProbe {
                net_ns_id: e.net_ns_id,
                iface: e.addr.iface.clone(),
                target: e.addr.addr,
                nonce: dad.nonce,
            });
        }
        next = next.into_iter().chain([dad.next_ns]).min();
    };
    ADDRS.for_each(|addrs| addrs.iter_mut().for_each(&mut pass));
    for done in &completed {
        dad_completed(done);
    }
    (probes.into_iter().collect(), next)
}

/// An address that has come into use.
struct Completed {
    net_ns_id: u64,
    ifa: Ifa,
    /// The link has not heard of it before (`send_na`).
    announce: bool,
}

impl Completed {
    fn new(e: &NamespacedAddr, announce: bool) -> Self {
        Self {
            net_ns_id: e.net_ns_id,
            ifa: e.shown(),
            announce,
        }
    }
}

/// `addrconf_dad_completed`: the listeners are told, the link too where `ndisc_notify`
/// asks for that, and with the first link-local address of the device it asks for
/// routers.
fn dad_completed(done: &Completed) {
    let (net_ns_id, addr) = (done.net_ns_id, &done.ifa.addr);
    changed(net_ns_id, Counted::Ipv6);
    events::came_into_use(net_ns_id, &done.ifa);
    if done.announce && sysctl::is_on(net_ns_id, &addr.iface, Key::NdiscNotify) {
        let _ = crate::ipv6_stack::send_unsolicited_na_for_in(net_ns_id, &addr.iface, addr.addr);
    }
    // `ipv6_lonely_lladdr`.
    let others = || {
        ADDRS.of(net_ns_id).lock().iter().any(|e| {
            e.addr.iface == addr.iface
                && e.addr.addr != addr.addr
                && e.addr.scope == AddrScope::LinkLocal
                && e.permanent()
                && matches!(e.addr.state, AddrState::Preferred | AddrState::Deprecated)
        })
    };
    if addr.scope == AddrScope::LinkLocal && !others() {
        super::conf::solicit_routers(net_ns_id, &addr.iface);
    }
}

/// `addrconf_dad_failure`: another node has the tentative address `addr`. The next
/// identifier of RFC 7217 takes the place of one, as long as `net.ipv6.idgen_retries`
/// has another.
pub(super) fn dad_failed_in(net_ns_id: u64, iface: &str, addr: &[u8; 16]) {
    let stable = {
        let table = ADDRS.of(net_ns_id);
        let table = table.lock();
        let failed = table.iter().find(|e| {
            e.addr.iface == iface && &e.addr.addr == addr && e.addr.state == AddrState::Tentative
        });
        let Some(failed) = failed else {
            return;
        };
        (failed.flags & IFA_F_STABLE_PRIVACY != 0)
            .then(|| (failed.shown(), failed.noprefixroute, failed.dad))
    };
    dad_stop(net_ns_id, iface, addr);
    if stable.is_none() {
        super::conf::address_failed(net_ns_id, iface, addr);
    }
    let Some((failed, noprefixroute, dad)) = stable else {
        return;
    };
    let flags = failed.flags & (IFA_F_STABLE_PRIVACY | IFA_F_MANAGETEMPADDR);
    let (failed, proto) = (failed.addr, failed.proto);
    let retry = dad.map_or(1, |dad| dad.regenerated.saturating_add(1));
    if i64::from(retry) > net6::get(net_ns_id, NetKey::IdgenRetries) {
        return;
    }
    let Some(next) = super::ifid::stable(net_ns_id, iface, addr, retry) else {
        return;
    };
    let max_addresses = sysctl::max_addresses(iface);
    let held = list_iface_in(net_ns_id, iface).len();
    if max_addresses != 0 && i32::try_from(held).is_ok_and(|n| n >= max_addresses) {
        return;
    }
    let mut dad = Dad::begin(net_ns_id, iface, false, retry);
    if let Some(dad) = &mut dad {
        let wait = net6::seconds_ns(net_ns_id, NetKey::IdgenDelay);
        dad.next_ns = dad.next_ns.max(monotonic_ns()).saturating_add(wait);
    }
    let addr = Ipv6IfAddr {
        addr: next,
        ..failed
    };
    let new = NamespacedAddr {
        noprefixroute,
        flags,
        proto,
        ..NamespacedAddr::new(net_ns_id, addr, dad, monotonic_ns())
    };
    push(new, iface);
}

/// `iface` takes `new`, which it has made itself, unless it has that address already
/// (`ipv6_add_addr`: EEXIST).
pub(super) fn push(new: NamespacedAddr, iface: &str) {
    let (net_ns_id, addr) = (new.net_ns_id, new.addr.addr);
    let due = new.dad.map_or(0, |dad| dad.next_ns);
    {
        let table = ADDRS.of_mut(net_ns_id);
        let mut table = lock_with_spare(|| table.lock(), 1);
        let known = |e: &NamespacedAddr| e.addr.iface == iface && e.addr.addr == addr;
        if table.iter().any(known) || super::conf::is_disabled(net_ns_id, iface) {
            return;
        }
        changed(net_ns_id, Counted::Ipv6);
        enter(&mut table, new);
    }
    join_groups(net_ns_id, iface);
    super::timer::arm_at(due);
}

/// `addrconf_dad_stop`: another node has the tentative address `addr`. One
/// that was configured by hand for ever stays, marked; another random one
/// replaces a temporary one ([`tempaddr::make`]); any other is given up until its
/// prefix is advertised again.
fn dad_stop(net_ns_id: u64, iface: &str, addr: &[u8; 16]) {
    let gone = {
        let addrs = ADDRS.of(net_ns_id);
        let mut g = addrs.lock();
        let Some(at) = g.iter().position(|e| {
            e.addr.iface == iface && &e.addr.addr == addr && e.addr.state == AddrState::Tentative
        }) else {
            return;
        };
        changed(net_ns_id, Counted::Ipv6);
        if g[at].permanent() {
            g[at].addr.state = AddrState::Duplicate;
            g[at].flags &= !IFA_F_OPTIMISTIC;
            g[at].dad = None;
            let marked = g[at].shown();
            drop(g);
            crate::netlink_route::rtmsg_ifaddr6(net_ns_id, RTM_NEWADDR, &marked);
            return;
        }
        g.remove(at)
    };
    events::left(net_ns_id, &gone.shown());
    if let Some(public) = gone.public {
        tempaddr::make(net_ns_id, iface, &public, monotonic_ns());
    }
}

/// Whether `nonce` is the one of our own probe for `addr`: the link returned
/// the probe, and no other node asks (`ndisc_recv_ns`).
pub(super) fn is_own_probe(net_ns_id: u64, iface: &str, addr: &[u8; 16], nonce: &[u8]) -> bool {
    ADDRS.of(net_ns_id).lock().iter().any(|e| {
        e.addr.iface == iface
            && &e.addr.addr == addr
            && e.dad
                .is_some_and(|dad| dad.nonce != [0; 6] && dad.nonce[..] == *nonce)
    })
}

/// `ipv6_chk_addr` for the addresses of `iface`.
pub(super) fn has_in_use(net_ns_id: u64, iface: &str, addr: &[u8; 16]) -> bool {
    ADDRS
        .of(net_ns_id)
        .lock()
        .iter()
        .any(|e| e.addr.iface == iface && &e.addr.addr == addr && e.in_use())
}

/// Whether `addr` of `iface` is used although duplicate address detection runs for it
/// (RFC 4429).
pub(crate) fn is_optimistic(net_ns_id: u64, iface: &str, addr: &[u8; 16]) -> bool {
    ADDRS
        .of(net_ns_id)
        .lock()
        .iter()
        .any(|e| e.addr.iface == iface && &e.addr.addr == addr && e.optimistic())
}

/// Remove an address by `(iface, addr)`.
pub fn remove(iface: &str, addr: &[u8; 16]) -> bool {
    remove_in(iface_namespace(iface), iface, addr)
}

/// `ipv6_del_addr`: the kernel's route to its prefix goes with a configured
/// address, unless another one needs it, and so does that to its peer. The listeners are
/// told.
pub fn remove_in(net_ns_id: u64, iface: &str, addr: &[u8; 16]) -> bool {
    if iface == "lo" && *addr == LOOPBACK {
        loopback::enter_in_table(net_ns_id);
    }
    let known = find_in(net_ns_id, addr, Some(iface));
    if known.is_some_and(|ifa| ifa.flags & IFA_F_MANAGETEMPADDR != 0) {
        end_temporaries(net_ns_id, iface, addr);
    }
    let removed = {
        let addrs = ADDRS.of(net_ns_id);
        let mut g = addrs.lock();
        let at = g
            .iter()
            .position(|e| e.addr.iface == iface && &e.addr.addr == addr);
        if at.is_some() {
            changed(net_ns_id, Counted::Ipv6);
        }
        at.map(|at| g.remove(at))
    };
    let Some(gone) = removed else {
        return false;
    };
    events::left(net_ns_id, &gone.shown());
    if gone.permanent() && !gone.noprefixroute {
        events::drop_prefix_route(net_ns_id, &gone.addr);
    }
    true
}

/// Transition an address to a new state (e.g. Tentative → Preferred
/// after DAD passes, or Tentative → Invalid on DAD conflict).
pub fn set_state(iface: &str, addr: &[u8; 16], state: AddrState) -> bool {
    set_state_in(iface_namespace(iface), iface, addr, state)
}

pub fn set_state_in(net_ns_id: u64, iface: &str, addr: &[u8; 16], state: AddrState) -> bool {
    let addrs = ADDRS.of(net_ns_id);
    let mut g = addrs.lock();
    if let Some(e) = g
        .iter_mut()
        .find(|e| e.addr.iface == iface && &e.addr.addr == addr)
    {
        e.addr.state = state;
        changed(net_ns_id, Counted::Ipv6);
        true
    } else {
        false
    }
}

/// List addresses on an interface. Returns a clone to avoid holding
/// the lock during render.
pub fn list_iface(iface: &str) -> Vec<Ipv6IfAddr> {
    list_iface_in(iface_namespace(iface), iface)
}

pub fn list_iface_in(net_ns_id: u64, iface: &str) -> Vec<Ipv6IfAddr> {
    let addrs = ADDRS.of(net_ns_id);
    snapshot_pre_reserved(
        || addrs.lock(),
        |addrs| addrs.iter().filter(|e| e.addr.iface == iface).count(),
        |addrs, listed| {
            let of_it = addrs.iter().filter(|e| e.addr.iface == iface);
            listed.extend(of_it.map(|e| e.addr.clone()));
        },
    )
}

/// List every address in every interface. Boot-time / diagnostic.
pub fn list_all() -> Vec<Ipv6IfAddr> {
    list_all_in(0)
}

pub fn list_all_in(net_ns_id: u64) -> Vec<Ipv6IfAddr> {
    let addrs = ADDRS.of(net_ns_id);
    snapshot_pre_reserved(
        || addrs.lock(),
        |addrs| addrs.len(),
        |addrs, listed| listed.extend(addrs.iter().map(|entry| entry.addr.clone())),
    )
}

/// The next few addresses of namespace `net_ns_id`, each with its number: behind
/// `last`, which had the number `index`, or the first ones.
pub(crate) fn list_from(net_ns_id: u64, index: usize, last: Option<[u8; 16]>) -> Vec<(usize, Ifa)> {
    const TAKEN: usize = 32;
    let addrs = ADDRS.of(net_ns_id);
    let addrs = addrs.lock();
    let from = last.map_or(0, |last| {
        behind(addrs.iter(), index, |e| e.addr.addr == last)
    });
    let next = addrs.iter().enumerate().skip(from).take(TAKEN);
    next.map(|(at, e)| (at, e.shown())).collect()
}

/// `ipv6_get_ifaddr`: the address `addr` of `iface`, or of any device.
pub(crate) fn find_in(net_ns_id: u64, addr: &[u8; 16], iface: Option<&str>) -> Option<Ifa> {
    let is_of = |name: &str| iface.is_none_or(|iface| iface == name);
    if *addr == LOOPBACK && is_of("lo") && has_built_in_loopback(net_ns_id) {
        return Some(loopback_ifaddr().into());
    }
    let table = ADDRS.of(net_ns_id);
    let table = table.lock();
    let mut known = table.iter();
    let found = known.find(|e| e.addr.addr == *addr && is_of(&e.addr.iface));
    found.map(NamespacedAddr::shown)
}

/// How many addresses namespace `net_ns_id` has.
pub(crate) fn held_in(net_ns_id: u64) -> usize {
    ADDRS.of(net_ns_id).lock().len()
}

/// Snapshot for `/proc/net/if_inet6`. The Linux format is one
/// line per address with fields `<32-hex-addr> <ifindex-hex>
/// <prefix-hex> <scope-hex> <flags-hex> <iface>`.
#[derive(Clone, Debug)]
pub struct Ipv6IfAddrSnapshot {
    pub iface: String,
    pub addr: [u8; 16],
    /// The device's ifindex (`ifp->idev->dev->ifindex`).
    pub ifindex: u32,
    pub prefix_len: u8,
    /// `ifp->scope`: Linux's [`ipv6_addr_scope`] bits (0 global, 0x10
    /// loopback, 0x20 link-local, 0x40 site-local).
    pub scope: u8,
    /// `(u8)ifp->flags`, the low byte.
    pub flags: u8,
}

/// The loopback address `::1`.
pub const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// `IPV6_ADDR_LOOPBACK` / `IFA_HOST`.
pub const IFA_HOST: u8 = 0x10;
/// `IPV6_ADDR_LINKLOCAL` / `IFA_LINK`.
pub const IFA_LINK: u8 = 0x20;
/// `IPV6_ADDR_SITELOCAL` / `IFA_SITE`.
pub const IFA_SITE: u8 = 0x40;

/// Linux `ipv6_addr_scope()` (`include/net/ipv6.h`) for a unicast address:
/// `__ipv6_addr_type(addr) & IPV6_ADDR_SCOPE_MASK`. `::1` is
/// IPV6_ADDR_LOOPBACK, fe80::/10 IPV6_ADDR_LINKLOCAL, fec0::/10
/// IPV6_ADDR_SITELOCAL; every other unicast address, a ULA (fc00::/7)
/// included, is global scope and has no scope bit. This is the value
/// `inet6_ifaddr.scope` holds and `/proc/net/if_inet6` prints.
pub fn ipv6_addr_scope(addr: &[u8; 16]) -> u8 {
    if *addr == LOOPBACK {
        IFA_HOST
    } else if addr[0] == 0xfe && addr[1] & 0xc0 == 0x80 {
        IFA_LINK
    } else if addr[0] == 0xfe && addr[1] & 0xc0 == 0xc0 {
        IFA_SITE
    } else {
        0
    }
}

/// Linux `rt_scope()` (`include/net/addrconf.h`): the `RT_SCOPE_*` value
/// `inet6_fill_ifaddr` puts in `ifa_scope` for an [`ipv6_addr_scope`].
pub fn rt_scope(ifa_scope: u8) -> u8 {
    const RT_SCOPE_UNIVERSE: u8 = 0;
    const RT_SCOPE_SITE: u8 = 200;
    const RT_SCOPE_LINK: u8 = 253;
    const RT_SCOPE_HOST: u8 = 254;
    if ifa_scope & IFA_HOST != 0 {
        RT_SCOPE_HOST
    } else if ifa_scope & IFA_LINK != 0 {
        RT_SCOPE_LINK
    } else if ifa_scope & IFA_SITE != 0 {
        RT_SCOPE_SITE
    } else {
        RT_SCOPE_UNIVERSE
    }
}

/// Duplicate address detection runs, or found another node with the address.
const IFA_F_TENTATIVE: u32 = 0x40;
/// Configured by hand, without an end.
const IFA_F_PERMANENT: u32 = 0x80;

/// The 32-bit `inet6_ifaddr.flags` (IFA_F_*) of an address: TENTATIVE (0x40)
/// while DAD runs, with DADFAILED (0x08) once that found another node with the
/// address, DEPRECATED (0x20) past its preferred lifetime, TEMPORARY
/// (0x01) for an RFC 8981 address, and PERMANENT (0x80) for an address with
/// no lifetime at all (`inet6_addr_add` sets it when `valid_lft ==
/// INFINITY_LIFE_TIME`). A SLAAC address carries its router-advertised
/// lifetimes and is not permanent (`addrconf_prefix_rcv_add_addr`).
pub fn ifa_flags(addr: &Ipv6IfAddr) -> u32 {
    const IFA_F_TEMPORARY: u32 = 0x01;
    const IFA_F_DADFAILED: u32 = 0x08;
    const IFA_F_DEPRECATED: u32 = 0x20;
    let mut flags = match addr.state {
        AddrState::Tentative => IFA_F_TENTATIVE,
        AddrState::Duplicate => IFA_F_TENTATIVE | IFA_F_DADFAILED,
        AddrState::Deprecated => IFA_F_DEPRECATED,
        AddrState::Preferred | AddrState::Invalid => 0,
    };
    // Its preferred lifetime does not wait for the detection.
    let ends = addr.preferred_deadline_ns < FOREVER_NS;
    if ends && flags & IFA_F_TENTATIVE != 0 && addr.preferred_deadline_ns <= monotonic_ns() {
        flags |= IFA_F_DEPRECATED;
    }
    if addr.temporary {
        flags |= IFA_F_TEMPORARY;
    }
    if addr.permanent() {
        flags |= IFA_F_PERMANENT;
    }
    flags
}

/// The loopback device's `::1/128` (`init_loopback` → `add_addr(idev,
/// &in6addr_loopback, 128, IFA_HOST)`, IFA_F_PERMANENT).
pub fn loopback_ifaddr() -> Ipv6IfAddr {
    Ipv6IfAddr {
        iface: String::from("lo"),
        addr: LOOPBACK,
        prefix_len: 128,
        state: AddrState::Preferred,
        scope: AddrScope::Host,
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    }
}

/// Snapshot every IPv6 address bound to any interface.
pub fn snapshot() -> Vec<Ipv6IfAddrSnapshot> {
    snapshot_in(0)
}

/// `/proc/net/if_inet6` (`if6_seq_show`) for `net_ns_id`: `::1` on lo, then
/// every configured address, with the device's ifindex, its
/// [`ipv6_addr_scope`] and the low byte of its flags.
pub fn snapshot_in(net_ns_id: u64) -> Vec<Ipv6IfAddrSnapshot> {
    // Copy the table out before resolving ifindexes: the interface registry
    // has its own lock, which is never taken under ADDRS.
    let loopback = has_built_in_loopback(net_ns_id).then(|| Ifa::from(loopback_ifaddr()));
    let entries = loopback.into_iter().chain(shown_in(net_ns_id));
    entries
        .filter(|e| e.addr.state != AddrState::Invalid)
        .map(|Ifa { addr: e, flags, .. }| Ipv6IfAddrSnapshot {
            ifindex: crate::iface::ifindex_of(&e.iface).unwrap_or(0),
            prefix_len: e.prefix_len,
            scope: ipv6_addr_scope(&e.addr),
            flags: flags as u8,
            addr: e.addr,
            iface: e.iface,
        })
        .collect()
}

/// True iff `addr` is an address of this host, on *any* interface
/// (`ipv6_chk_addr`): not while it is tentative (RFC 4862 §2), unless it is optimistic.
pub fn is_local(addr: &[u8; 16]) -> bool {
    is_local_in(0, addr)
}

pub fn is_local_in(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    ADDRS
        .of(net_ns_id)
        .lock()
        .iter()
        .any(|e| &e.addr.addr == addr && e.in_use())
}

/// `ipv6_chk_addr` with a device: an address that counts on its link alone has to be one of
/// `iface`.
pub(crate) fn is_local_for(net_ns_id: u64, iface: &str, addr: &[u8; 16]) -> bool {
    match ipv6_addr_scope(addr) {
        IFA_HOST | IFA_LINK => has_in_use(net_ns_id, iface, addr),
        _ => is_local_in(net_ns_id, addr),
    }
}

/// `ipv6_chk_home_addr`: whether `addr` is the home address of this host, a mobile node.
pub(super) fn is_home_address(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    let table = ADDRS.of(net_ns_id);
    let table = table.lock();
    let is = |e: &NamespacedAddr| e.addr.addr == *addr && e.flags & IFA_F_HOMEADDRESS != 0;
    table.iter().any(is)
}

/// True iff `addr` is bound to a specific interface, or will be unless another
/// node turns out to have it.
pub fn is_local_on(iface: &str, addr: &[u8; 16]) -> bool {
    is_local_on_in(iface_namespace(iface), iface, addr)
}

pub fn is_local_on_in(net_ns_id: u64, iface: &str, addr: &[u8; 16]) -> bool {
    ADDRS.of(net_ns_id).lock().iter().any(|e| {
        e.addr.iface == iface
            && &e.addr.addr == addr
            && !matches!(e.addr.state, AddrState::Duplicate | AddrState::Invalid)
    })
}

/// The interfaces, in any namespace, that have `addr`, or will have it unless
/// another node turns out to.
pub(crate) fn holders(addr: &[u8; 16]) -> Vec<String> {
    let mut names = TcbChunks::new();
    ADDRS.for_each(|table| names.extend(holders_among(table, addr)));
    names.into_iter().collect()
}

/// [`holders`] in namespace `net_ns_id`.
pub(crate) fn holders_in(net_ns_id: u64, addr: &[u8; 16]) -> Vec<String> {
    let table = ADDRS.of(net_ns_id);
    let names: TcbChunks<String> = holders_among(&table.lock(), addr).collect();
    names.into_iter().collect()
}

/// Whether an interface of namespace `net_ns_id` is one of [`holders_in`].
pub(super) fn has_holder_in(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    let table = ADDRS.of(net_ns_id);
    let table = table.lock();
    table.iter().any(|e| holds(e, addr))
}

fn holds(e: &NamespacedAddr, addr: &[u8; 16]) -> bool {
    e.addr.addr == *addr && !matches!(e.addr.state, AddrState::Duplicate | AddrState::Invalid)
}

fn holders_among<'a>(
    table: &'a [NamespacedAddr],
    addr: &'a [u8; 16],
) -> impl Iterator<Item = String> + 'a {
    let on = table.iter().filter(move |e| holds(e, addr));
    on.map(|e| e.addr.iface.clone())
}

/// Walk every address and demote/expire per the current time
/// (`addrconf_verify_rtnl`), and make the next temporary address before one is
/// deprecated. The listeners are told. Returns when the next lifetime ends.
pub fn age_tick(now_ns: u64) -> Option<u64> {
    let mut ended: TcbChunks<(u64, Ifa, bool)> = TcbChunks::new();
    let mut deprecated: TcbChunks<(u64, Ifa)> = TcbChunks::new();
    let mut successors: TcbChunks<(u64, String, [u8; 16])> = TcbChunks::new();
    let mut next = FOREVER_NS;
    ADDRS.for_each(|g| {
        for e in g.iter_mut() {
            if e.addr.valid_deadline_ns <= now_ns || e.addr.state == AddrState::Invalid {
                let has_route = e.permanent() && !e.noprefixroute;
                ended.push((e.net_ns_id, e.shown(), has_route));
                e.addr.state = AddrState::Invalid;
                continue;
            }
            next = next.min(e.addr.valid_deadline_ns);
            if e.addr.state == AddrState::Preferred && now_ns >= e.addr.preferred_deadline_ns {
                e.addr.state = AddrState::Deprecated;
                deprecated.push((e.net_ns_id, e.shown()));
            }
            if now_ns < e.addr.preferred_deadline_ns {
                next = next.min(e.addr.preferred_deadline_ns);
            }
            let Some(public) = e.public.filter(|_| e.regen_count == 0) else {
                continue;
            };
            if matches!(e.addr.state, AddrState::Preferred | AddrState::Deprecated) {
                let advance = tempaddr::regen_advance_ns(e.net_ns_id, &e.addr.iface);
                let at = e.addr.preferred_deadline_ns.saturating_sub(advance);
                if now_ns >= at {
                    e.regen_count = 1;
                    successors.push((e.net_ns_id, e.addr.iface.clone(), public));
                } else {
                    next = next.min(at);
                }
            }
        }
        g.retain(|e| e.addr.state != AddrState::Invalid);
        for (_, iface, public) in &successors {
            let of = |e: &&mut NamespacedAddr| e.addr.iface == *iface && e.addr.addr == *public;
            if let Some(e) = g.iter_mut().find(of) {
                e.regen_count = 0;
            }
        }
    });
    for (net_ns_id, iface, public) in &successors {
        tempaddr::make(*net_ns_id, iface, public, now_ns);
    }
    for (net_ns_id, ifa) in &deprecated {
        changed(*net_ns_id, Counted::Ipv6);
        crate::netlink_route::rtmsg_ifaddr6(*net_ns_id, RTM_NEWADDR, ifa);
    }
    // Expiry drops the address's multicast groups like an
    // explicit remove; the iface lock is never taken under ADDRS.
    for (net_ns_id, ifa, has_route) in &ended {
        changed(*net_ns_id, Counted::Ipv6);
        events::left(*net_ns_id, ifa);
        if *has_route {
            events::drop_prefix_route(*net_ns_id, &ifa.addr);
        }
    }
    (next < FOREVER_NS).then_some(next)
}

/// [`pick_source_in`] for a device of the initial namespace.
pub fn pick_source(iface: &str, dst: &[u8; 16]) -> Option<[u8; 16]> {
    pick_source_in(iface_namespace(iface), iface, dst)
}

/// The best source on `iface` for packets to `dst`, which is a neighbour.
pub fn pick_source_in(net_ns_id: u64, iface: &str, dst: &[u8; 16]) -> Option<[u8; 16]> {
    best_source(net_ns_id, iface, dst, true, 0)
}

/// `addrconf_disable_policy_idev`: whether packets to the addresses of `iface`, or of
/// every device, are taken in whatever the IPsec policies say.
pub(super) fn set_nopolicy(net_ns_id: u64, iface: Option<&str>, on: bool) {
    let table = ADDRS.of_mut(net_ns_id);
    let mut table = table.lock();
    let of_device = |e: &&mut NamespacedAddr| iface.is_none_or(|iface| e.addr.iface == iface);
    for e in table.iter_mut().filter(of_device) {
        e.nopolicy = on;
    }
}

/// `DST_NOPOLICY`: whether a packet to `addr`, one of this host, is taken in whatever the
/// IPsec policies say.
pub(crate) fn has_no_policy(net_ns_id: u64, addr: &[u8; 16]) -> bool {
    let table = ADDRS.of(net_ns_id);
    let table = table.lock();
    table.iter().any(|e| e.nopolicy && e.addr.addr == *addr)
}

/// `ipv6_dev_get_saddr`: the best source for packets to `dst` that leave through `iface`
/// (RFC 6724 §5): an address of any device, unless `dst` is of this link alone or
/// `iface` uses its own only (`use_oif_addrs_only`).
pub fn source_for(net_ns_id: u64, iface: &str, dst: &[u8; 16]) -> Option<[u8; 16]> {
    source_preferring(net_ns_id, iface, dst, 0)
}

/// `IPV6_PREFER_SRC_TMP`, `_PUBLIC` and `_COA`: a socket that asks for temporary
/// addresses, or for public ones, whatever `use_tempaddr` says, and for a care-of address
/// instead of a home address (RFC 5014).
pub const PREFER_SRC_TMP: u32 = 0x1;
pub const PREFER_SRC_PUBLIC: u32 = 0x2;
pub const PREFER_SRC_COA: u32 = 0x4;

/// [`source_for`] a socket with the preferences `prefs`
/// (`IPV6_ADDR_PREFERENCES`, `inet6_sk(sk)->srcprefs`), 0 for none.
pub fn source_preferring(
    net_ns_id: u64,
    iface: &str,
    dst: &[u8; 16],
    prefs: u32,
) -> Option<[u8; 16]> {
    best_source(
        net_ns_id,
        iface,
        dst,
        dst[0] == 0xff
            || scope_bits(dst) <= 2
            || sysctl::device_in(net_ns_id, iface, Key::UseOifAddrsOnly) != 0,
        prefs,
    )
}

/// The scope of an address as a multicast one has it (`__ipv6_addr_src_scope`).
fn scope_bits(addr: &[u8; 16]) -> i32 {
    match ipv6_addr_scope(addr) {
        _ if addr[0] == 0xff => i32::from(addr[1] & 0x0f),
        IFA_HOST | IFA_LINK => 2,
        IFA_SITE => 5,
        _ => 14,
    }
}

/// `ipv6_addr_orchid`: 2001:10::/28.
fn is_orchid(addr: &[u8; 16]) -> bool {
    addr[..3] == [0x20, 0x01, 0x00] && addr[3] & 0xf0 == 0x10
}

/// `ipv6_get_saddr_eval`: how good a source is, by the rules of `IPV6_SADDR_RULE_*` in
/// their order; the greatest is the best.
type Score = (bool, i32, bool, bool, bool, bool, bool, bool, u32, bool);

/// Of the addresses in use the first of those with the best [`Score`].
#[inline(never)]
fn best_source(
    net_ns_id: u64,
    iface: &str,
    dst: &[u8; 16],
    this_device: bool,
    prefs: u32,
) -> Option<[u8; 16]> {
    // A destination and a source with one label go together.
    let label = |addr: &[u8; 16], ifindex| addrlabel::label_of(net_ns_id, addr, ifindex);
    let ifindex = crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0);
    let (dst_scope, dst_label) = (scope_bits(dst), label(dst, ifindex));
    let dst_bits = u128::from_be_bytes(*dst);
    let prefers_home = prefs & PREFER_SRC_COA == 0;
    let score = |e: &NamespacedAddr| -> Score {
        let a = &e.addr;
        // The settings are those of the device that has the address, unless the socket
        // says something else.
        let prefers_temporary = match prefs & (PREFER_SRC_PUBLIC | PREFER_SRC_TMP) {
            0 => sysctl::device_in(net_ns_id, &a.iface, Key::UseTempaddr) >= 2,
            asked => asked & PREFER_SRC_TMP != 0,
        };
        // The smallest scope that reaches as far as the destination, or the largest.
        let scope = match scope_bits(&a.addr) {
            scope if scope >= dst_scope => -scope,
            scope => scope - 128,
        };
        let avoided = a.state == AddrState::Deprecated
            || (e.optimistic() && !sysctl::is_on(net_ns_id, &a.iface, Key::UseOptimistic));
        let same = (u128::from_be_bytes(a.addr) ^ dst_bits).leading_zeros();
        (
            a.addr == *dst,
            scope,
            // `ipv6_saddr_preferred`: `::1`, and what stands for an IPv4 address.
            !avoided || addrlabel::special_type(&a.addr) != 0,
            (e.flags & IFA_F_HOMEADDRESS != 0) == prefers_home,
            a.iface == iface,
            label(&a.addr, e.ifindex) == dst_label,
            a.temporary == prefers_temporary,
            is_orchid(&a.addr) == is_orchid(dst),
            same.min(u32::from(a.prefix_len)),
            !e.optimistic(),
        )
    };
    let best = {
        let table = ADDRS.of(net_ns_id);
        let table = table.lock();
        let candidates = table.iter().filter(|e| {
            e.in_use() && e.addr.addr[0] != 0xff && (!this_device || e.addr.iface == iface)
        });
        // The last of equal ones would be taken.
        let best = candidates.rev().max_by_key(|e| score(e));
        best.map(|e| (score(e), e.addr.addr))
    };
    // `::1`, which the table does not have, is among them too: where `lo` is the device,
    // and where nothing reaches as far as the destination.
    let reaches = best.is_some_and(|((_, scope, ..), _)| scope > -100);
    let lo_counts = if this_device { iface == "lo" } else { !reaches };
    if lo_counts && has_built_in_loopback(net_ns_id) {
        let lo = NamespacedAddr {
            ifindex: 1,
            ..NamespacedAddr::detached(net_ns_id, loopback_ifaddr())
        };
        let score = score(&lo);
        if best.is_none_or(|(best, _)| score > best) {
            return Some(LOOPBACK);
        }
    }
    best.map(|(_, addr)| addr)
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    ADDRS.remove(net_ns_id);
    loopback::remove_namespace(net_ns_id);
}

/// Forget the addresses of an interface that is unregistered. The multicast
/// groups they held are the device's and went with it.
pub(crate) fn remove_interface(iface: &str) {
    ADDRS.for_each(|addrs| addrs.retain(|entry| entry.addr.iface != iface));
}

/// Classify an address by its scope (RFC 4291).
pub fn scope_of(addr: &[u8; 16]) -> AddrScope {
    if *addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] {
        AddrScope::Host // ::1
    } else if addr[0] == 0xFE && (addr[1] & 0xC0) == 0x80 {
        AddrScope::LinkLocal // fe80::/10
    } else if addr[0] == 0xFC || addr[0] == 0xFD {
        AddrScope::UniqueLocal // fc00::/7
    } else {
        AddrScope::Global
    }
}

/// Build an EUI-64 modified interface identifier from a MAC (RFC 4291
/// Appendix A): insert `0xFF 0xFE` in the middle, flip the U/L bit
/// (bit 1 of the first byte).
pub fn eui64_from_mac(mac: [u8; 6]) -> [u8; 8] {
    let mut iid = [0u8; 8];
    iid[0] = mac[0] ^ 0x02; // flip U/L
    iid[1] = mac[1];
    iid[2] = mac[2];
    iid[3] = 0xFF;
    iid[4] = 0xFE;
    iid[5] = mac[3];
    iid[6] = mac[4];
    iid[7] = mac[5];
    iid
}

/// `addrconf_ifid_eui48`: the identifier of `iface`, whose address is `mac`.
/// Devices that share an address have a number each (`dev->dev_id`), which goes
/// in the middle then.
pub(super) fn ifid_eui48(iface: &str, mac: [u8; 6]) -> [u8; 8] {
    let mut iid = eui64_from_mac(mac);
    let dev_id = crate::iface::lookup(iface).map_or(0, |dev| dev.dev_id);
    if dev_id != 0 {
        iid[0] = mac[0];
        iid[3..5].copy_from_slice(&(dev_id as u16).to_be_bytes());
    }
    iid
}

/// Synthesise a link-local address from a MAC: `fe80::<EUI-64>`.
pub fn link_local_from_mac(mac: [u8; 6]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0xFE;
    a[1] = 0x80;
    a[8..16].copy_from_slice(&eui64_from_mac(mac));
    a
}

/// The all-nodes link-local multicast address ff02::1 (RFC 4291
/// §2.7.1). Unsolicited Neighbor Advertisements go here (RFC 4861
/// §7.2.6); so do DAD-probe replies (RFC 4861 §7.2.4).
pub const ALL_NODES_MULTICAST: [u8; 16] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];

/// Form the solicited-node multicast address for `target`
/// (RFC 4291 §2.7.1): `ff02::1:ff` || target[13..16].
pub fn solicited_node_multicast(target: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 0xFF;
    out[1] = 0x02;
    out[11] = 0x01;
    out[12] = 0xFF;
    out[13] = target[13];
    out[14] = target[14];
    out[15] = target[15];
    out
}

/// Form a SLAAC address by concatenating `prefix` (high `prefix_len`
/// bits) and `iid` (low 64 bits). The function tolerates any
/// `prefix_len <= 64`; longer prefixes are clamped because the IID
/// must occupy the low 64 bits.
pub fn slaac_compose(prefix: &[u8; 16], prefix_len: u8, iid: &[u8; 8]) -> [u8; 16] {
    let mut out = *prefix;
    let pl = if prefix_len > 64 { 64 } else { prefix_len };
    // Zero everything past the prefix-length boundary up to byte 8.
    let mut byte = (pl / 8) as usize;
    let bit_in_byte = pl % 8;
    if bit_in_byte != 0 && byte < 8 {
        // Mask the partial byte: keep the top `bit_in_byte` bits.
        let mask: u8 = !((1u8 << (8 - bit_in_byte)) - 1);
        out[byte] &= mask;
        byte += 1;
    }
    while byte < 8 {
        out[byte] = 0;
        byte += 1;
    }
    out[8..16].copy_from_slice(iid);
    out
}

/// Reset the registry. Test-only.
#[doc(hidden)]
pub fn __reset_for_test() {
    ADDRS.for_each(|addrs| addrs.clear());
}
