// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Per-interface IPv4 address table.
//!
//! Each network interface can hold multiple IPv4 addresses (uncommon but
//! valid — e.g. multi-homed servers). This module stores them as
//! `Vec<(Ipv4Addr, u8)>` (address + prefix length) and provides the CRUD
//! API that higher layers (DHCP, static config, `route.rs`) call.
//!
//! When an address is added, a connected (link-scope) route is
//! automatically installed in the global routing table via
//! `route::route_add`. When an address is removed the corresponding
//! connected route is deleted.
//!
//! ## Linux reference
//!
//! `net/ipv4/fib_frontend.c` `inet_rtm_newaddr()` (around line 600) — the
//! kernel calls `fib_add_ifaddr` immediately after setting the address,
//! which inserts the connected route. We mirror that behaviour here.
//! `net/ipv4/fib_semantics.c` `fib_check_nh_addr()` — validates that each
//! nexthop address is reachable via an on-link connected route; our
//! `route_add` call satisfies that contract for locally-owned prefixes.

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{lock_with_spare_in, IrqSafeSpinLock, IrqSafeSpinLockGuard};

use crate::iface::walk::{changed, Counted};
use crate::ipv4::Ipv4Addr;
use crate::obj_memory::ObjMemory;

// ── IfaceAddr ──────────────────────────────────────────────────────────

/// A single IPv4 address assigned to an interface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IfaceAddr {
    pub addr: Ipv4Addr,
    /// CIDR prefix length (0–32). e.g. 24 for a /24 netmask.
    pub prefix_len: u8,
}

impl IfaceAddr {
    /// Compute the network address for this binding (addr & mask).
    #[inline]
    pub fn network(self) -> Ipv4Addr {
        let mask = prefix_to_mask(self.prefix_len);
        Ipv4Addr::from_u32(self.addr.to_u32() & mask)
    }

    /// True iff `other` is within the subnet described by this address.
    #[inline]
    pub fn covers(self, other: Ipv4Addr) -> bool {
        let mask = prefix_to_mask(self.prefix_len);
        (self.addr.to_u32() & mask) == (other.to_u32() & mask)
    }
}

// ── Helpers ────────────────────────────────────────────────────────────

/// Convert a CIDR prefix length to a 32-bit network mask.
/// prefix 24 → 0xFFFFFF00.
#[inline]
pub fn prefix_to_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !((1u32 << (32 - prefix_len)) - 1)
    }
}

// ── Global table ───────────────────────────────────────────────────────

struct Binding {
    address: IfaceAddr,
    /// `ifa_address`: the other end of a point-to-point link, by which the
    /// prefix goes; the address itself where there is none.
    peer: Ipv4Addr,
    prefix_route: bool,
    /// `inet_alloc_ifa` allocates with GFP_KERNEL_ACCOUNT. Empty for an address
    /// that no program asked for.
    _memory: ObjMemory,
}

impl Binding {
    /// What an address and the route to its prefix take.
    const MEMORY: usize = size_of::<Self>() + crate::route::FibAlias::MEMORY;

    /// What the connected route of this address leads to.
    fn prefix(&self) -> IfaceAddr {
        IfaceAddr {
            addr: self.peer,
            ..self.address
        }
    }
}

fn prefix_source(addrs: &[Binding], prefix: IfaceAddr) -> Option<Ipv4Addr> {
    addrs
        .iter()
        .find(|b| b.address.prefix_len == prefix.prefix_len && prefix.covers(b.peer))
        .filter(|b| b.prefix_route)
        .map(|b| b.address.addr)
}

/// The addresses of each interface that has one, by its name.
static IFACE_ADDRS: IrqSafeSpinLock<TcbMap<String, TcbVec<Binding>>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// [`IFACE_ADDRS`] with room for one address more on `iface_name`: a program may
/// give a device as many as it likes.
fn addrs_with_spare(
    iface_name: &str,
) -> IrqSafeSpinLockGuard<'static, TcbMap<String, TcbVec<Binding>>> {
    lock_with_spare_in(
        || IFACE_ADDRS.lock(),
        |table| table.get_or_insert_default(String::from(iface_name)),
        1,
    )
}

/// Memory for one address more, asked for by the current task (`ENOBUFS`).
pub(crate) fn addr_memory() -> Result<ObjMemory, i32> {
    ObjMemory::take(Binding::MEMORY, narf_lib::errno::ENOBUFS as i32)
}

// ── Public API ─────────────────────────────────────────────────────────

/// Add an IPv4 address to the named interface. If the same (addr,
/// prefix_len) pair already exists it is silently ignored (idempotent).
///
/// After inserting, a connected route (`Scope::Link`) for the subnet is
/// automatically registered. Ref: Linux `fib_frontend.c:fib_add_ifaddr`.
pub fn iface_add_addr(iface_name: &str, addr: Ipv4Addr, prefix_len: u8) {
    iface_add_addr_with(iface_name, addr, prefix_len, true);
}

/// [`iface_add_addr`], installing the kernel's prefix route only when
/// `prefix_route` is set: `fib_add_ifaddr` skips it for an address added
/// with IFA_F_NOPREFIXROUTE, whose owner (NetworkManager) installs its own
/// at the device's metric.
pub fn iface_add_addr_with(iface_name: &str, addr: Ipv4Addr, prefix_len: u8, prefix_route: bool) {
    let memory = ObjMemory::default();
    iface_add_peer(iface_name, addr, addr, prefix_len, prefix_route, memory);
}

/// [`iface_add_addr_with`] for an address whose link leads to `peer`: the
/// connected route is the one to `peer/prefix_len`. An address that is there
/// already keeps its peer.
pub(crate) fn iface_add_peer(
    iface_name: &str,
    addr: Ipv4Addr,
    peer: Ipv4Addr,
    prefix_len: u8,
    prefix_route: bool,
    memory: ObjMemory,
) {
    let dev = crate::iface::lookup(iface_name);
    let ns = dev.as_ref().map_or(0, |dev| dev.net_ns_id);
    let address = IfaceAddr { addr, prefix_len };
    let mut g = addrs_with_spare(iface_name);
    changed(ns, Counted::Ipv4);
    let addrs = g.entry(String::from(iface_name)).or_default();
    let at = addrs.iter().position(|b| b.address == address);
    let own = Binding {
        address,
        peer: at.map_or(peer, |at| addrs[at].peer),
        prefix_route,
        _memory: memory,
    };
    let prefix = own.prefix();
    let old = prefix_source(addrs, prefix);
    match at {
        Some(at) => addrs[at] = own,
        None => addrs.push(own),
    }
    let new = prefix_source(addrs, prefix);
    crate::route::update_connected_route(ns, iface_name, prefix, old, new);
    drop(g);
    if let Some(dev) = dev {
        if dev.no_carrier() {
            crate::route::carrier_changed(ns, iface_name, false);
        }
        crate::route::recheck_device(&dev);
    }
}

/// `fib_netdev_event`, NETDEV_UP: the routes to the prefixes of the addresses
/// of `iface_name` are there again (`fib_add_ifaddr` for each address), and next
/// hops out of it are used again.
pub(crate) fn device_up(net_ns_id: u64, iface_name: &str) {
    let g = IFACE_ADDRS.lock();
    let mut seen = BTreeSet::new();
    for b in g.get(iface_name).into_iter().flatten() {
        // Only the first address of a prefix has a route ([`prefix_source`]).
        let prefix = b.prefix();
        let first = seen.insert((prefix.network().0, prefix.prefix_len));
        if first && b.prefix_route {
            let source = Some(b.address.addr);
            crate::route::update_connected_route(net_ns_id, iface_name, prefix, source, source);
        }
    }
    crate::route::device_up(net_ns_id, iface_name);
}

/// Replace the primary in place. A delete followed by an append would
/// promote a secondary and choose it as the connected route's source.
/// Uses the prefix-source rules of hodgesds/narf net/src/ifaddr.rs @ 100d233d6.
pub(crate) fn replace_primary(
    ns: u64,
    name: &str,
    current: Ipv4Addr,
    address: IfaceAddr,
    memory: ObjMemory,
) {
    let mut g = addrs_with_spare(name);
    changed(ns, Counted::Ipv4);
    let addrs = g.entry(String::from(name)).or_default();
    let old = addrs.iter().find(|b| b.address.addr == current);
    let prefix_route = old.is_none_or(|b| b.prefix_route);
    let previous = old.map(|b| b.address);
    let previous_prefix = old.map(Binding::prefix);
    let before = prefix_source(addrs, address);
    let prior_source = previous_prefix.and_then(|a| prefix_source(addrs, a));
    // A boot-time address may exist only in the device snapshot.
    addrs.retain(|b| Some(b.address) != previous && b.address != address);
    addrs.insert(
        0,
        Binding {
            address,
            peer: address.addr,
            prefix_route,
            _memory: memory,
        },
    );
    if let Some(prev) = previous_prefix {
        if prev.prefix_len != address.prefix_len || !prev.covers(address.addr) {
            let left = prefix_source(addrs, prev);
            crate::route::update_connected_route(ns, name, prev, prior_source, left);
        }
    }
    let new = prefix_source(addrs, address);
    crate::route::update_connected_route(ns, name, address, before, new);
}

/// Remove an address, promoting the first remaining address in its prefix
/// if the primary was removed. Removing a secondary preserves the route.
pub fn iface_del_addr(iface_name: &str, addr: Ipv4Addr, prefix_len: u8) {
    let ns = crate::iface::lookup(iface_name).map_or(0, |dev| dev.net_ns_id);
    let address = IfaceAddr { addr, prefix_len };
    let mut g = IFACE_ADDRS.lock();
    if let Some(addrs) = g.get_mut(iface_name) {
        changed(ns, Counted::Ipv4);
        let own = addrs.iter().find(|b| b.address == address);
        let prefix = own.map_or(address, Binding::prefix);
        let old = prefix_source(addrs, prefix);
        addrs.retain(|b| b.address != address);
        let new = prefix_source(addrs, prefix);
        crate::route::update_connected_route(ns, iface_name, prefix, old, new);
    }
}

/// Forget the addresses of an interface that is unregistered. Its connected
/// routes go with [`crate::route::remove_interface`].
pub(crate) fn remove_interface(iface_name: &str) {
    IFACE_ADDRS.lock().remove(iface_name);
}

/// `ifa_address` of `address` on `iface_name`: the other end of its link, or
/// the address itself.
pub(crate) fn peer_of(iface_name: &str, address: IfaceAddr) -> Ipv4Addr {
    let g = IFACE_ADDRS.lock();
    let mut addrs = g.get(iface_name).into_iter().flatten();
    let own = addrs.find(|b| b.address == address);
    own.map_or(address.addr, |b| b.peer)
}

/// How many addresses the interfaces `names` have.
pub(crate) fn held_by<'a>(names: impl Iterator<Item = &'a str>) -> usize {
    let g = IFACE_ADDRS.lock();
    names
        .filter_map(|name| g.get(name))
        .map(|addrs| addrs.len())
        .sum()
}

/// Return a snapshot of all IPv4 addresses on the named interface.
pub fn iface_addrs(iface_name: &str) -> Vec<IfaceAddr> {
    narf_lib::sync::snapshot_pre_reserved(
        || IFACE_ADDRS.lock(),
        |table| table.get(iface_name).map_or(0, |addrs| addrs.len()),
        |table, listed| {
            let addrs = table.get(iface_name).into_iter().flatten();
            listed.extend(addrs.map(|b| b.address));
        },
    )
}

/// The interfaces that have the address `addr`.
pub(crate) fn holders(addr: Ipv4Addr) -> Vec<String> {
    let holds = |addrs: &TcbVec<Binding>| addrs.iter().any(|b| b.address.addr == addr);
    narf_lib::sync::snapshot_pre_reserved(
        || IFACE_ADDRS.lock(),
        |table| table.values().filter(|addrs| holds(addrs)).count(),
        |table, names| {
            let holders = table.iter().filter(|(_, addrs)| holds(addrs));
            names.extend(holders.map(|(name, _)| name.clone()));
        },
    )
}

/// Which of `names` is the first interface that has the address `addr`.
pub(crate) fn position_of<'a>(
    addr: Ipv4Addr,
    mut names: impl Iterator<Item = &'a str>,
) -> Option<usize> {
    let g = IFACE_ADDRS.lock();
    names.position(|name| {
        g.get(name)
            .is_some_and(|addrs| addrs.iter().any(|b| b.address.addr == addr))
    })
}

/// Return the first address on the named interface, or `None`.
pub fn iface_primary_addr(iface_name: &str) -> Option<IfaceAddr> {
    let g = IFACE_ADDRS.lock();
    g.get(iface_name)
        .and_then(|addrs| addrs.first().map(|b| b.address))
}

/// Test helper: flush all per-interface address state.
#[doc(hidden)]
pub fn __reset_for_test() {
    IFACE_ADDRS.lock().clear();
}
