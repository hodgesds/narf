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

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::ipv4::Ipv4Addr;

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

struct IfaceAddrs {
    iface_name: String,
    addrs: Vec<Binding>,
}

struct Binding {
    address: IfaceAddr,
    prefix_route: bool,
}

impl IfaceAddrs {
    fn prefix_source(&self, prefix: IfaceAddr) -> Option<Ipv4Addr> {
        self.addrs
            .iter()
            .find(|b| b.address.prefix_len == prefix.prefix_len && prefix.covers(b.address.addr))
            .filter(|b| b.prefix_route)
            .map(|b| b.address.addr)
    }
}

static IFACE_ADDRS: IrqSafeSpinLock<Vec<IfaceAddrs>> = IrqSafeSpinLock::new(Vec::new());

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
    let ns = crate::iface::lookup(iface_name).map_or(0, |dev| dev.net_ns_id);
    let address = IfaceAddr { addr, prefix_len };
    let mut g = IFACE_ADDRS.lock();
    let ia = get_or_create(&mut g, iface_name);
    let old = ia.prefix_source(address);
    if let Some(b) = ia.addrs.iter_mut().find(|b| b.address == address) {
        b.prefix_route = prefix_route;
    } else {
        ia.addrs.push(Binding {
            address,
            prefix_route,
        });
    }
    crate::route::update_connected_route(ns, iface_name, address, old, ia.prefix_source(address));
}

fn get_or_create<'a>(g: &'a mut Vec<IfaceAddrs>, iface_name: &str) -> &'a mut IfaceAddrs {
    let idx = g
        .iter()
        .position(|ia| ia.iface_name == iface_name)
        .unwrap_or_else(|| {
            g.push(IfaceAddrs {
                iface_name: String::from(iface_name),
                addrs: Vec::new(),
            });
            g.len() - 1
        });
    &mut g[idx]
}

/// Replace the primary in place. A delete followed by an append would
/// promote a secondary and choose it as the connected route's source.
/// Uses the prefix-source rules of hodgesds/narf net/src/ifaddr.rs @ 100d233d6.
pub(crate) fn replace_primary(ns: u64, name: &str, current: Ipv4Addr, address: IfaceAddr) {
    let mut g = IFACE_ADDRS.lock();
    let ia = get_or_create(&mut g, name);
    let old = ia.addrs.iter().find(|b| b.address.addr == current);
    let prefix_route = old.is_none_or(|b| b.prefix_route);
    let previous = old.map(|b| b.address);
    let before = ia.prefix_source(address);
    let prior_source = previous.and_then(|a| ia.prefix_source(a));
    // A boot-time address may exist only in the device snapshot.
    ia.addrs
        .retain(|b| Some(b.address) != previous && b.address != address);
    ia.addrs.insert(
        0,
        Binding {
            address,
            prefix_route,
        },
    );
    if let Some(prev) = previous {
        if prev.prefix_len != address.prefix_len || !prev.covers(address.addr) {
            crate::route::update_connected_route(
                ns,
                name,
                prev,
                prior_source,
                ia.prefix_source(prev),
            );
        }
    }
    crate::route::update_connected_route(ns, name, address, before, ia.prefix_source(address));
}

/// Remove an address, promoting the first remaining address in its prefix
/// if the primary was removed. Removing a secondary preserves the route.
pub fn iface_del_addr(iface_name: &str, addr: Ipv4Addr, prefix_len: u8) {
    let ns = crate::iface::lookup(iface_name).map_or(0, |dev| dev.net_ns_id);
    let address = IfaceAddr { addr, prefix_len };
    let mut g = IFACE_ADDRS.lock();
    if let Some(ia) = g.iter_mut().find(|ia| ia.iface_name == iface_name) {
        let old = ia.prefix_source(address);
        ia.addrs.retain(|b| b.address != address);
        crate::route::update_connected_route(
            ns,
            iface_name,
            address,
            old,
            ia.prefix_source(address),
        );
    }
}

/// Forget the addresses of an interface that is unregistered. Its connected
/// routes go with [`crate::route::remove_interface`].
pub(crate) fn remove_interface(iface_name: &str) {
    IFACE_ADDRS
        .lock()
        .retain(|addrs| addrs.iface_name != iface_name);
}

/// Return a snapshot of all IPv4 addresses on the named interface.
pub fn iface_addrs(iface_name: &str) -> Vec<IfaceAddr> {
    let g = IFACE_ADDRS.lock();
    g.iter()
        .find(|ia| ia.iface_name == iface_name)
        .map(|ia| ia.addrs.iter().map(|b| b.address).collect())
        .unwrap_or_default()
}

/// The interfaces that have the address `addr`.
pub(crate) fn holders(addr: Ipv4Addr) -> Vec<String> {
    let g = IFACE_ADDRS.lock();
    g.iter()
        .filter(|ia| ia.addrs.iter().any(|b| b.address.addr == addr))
        .map(|ia| ia.iface_name.clone())
        .collect()
}

/// Return the first address on the named interface, or `None`.
pub fn iface_primary_addr(iface_name: &str) -> Option<IfaceAddr> {
    let g = IFACE_ADDRS.lock();
    g.iter()
        .find(|ia| ia.iface_name == iface_name)
        .and_then(|ia| ia.addrs.first().map(|b| b.address))
}

/// Test helper: flush all per-interface address state.
#[doc(hidden)]
pub fn __reset_for_test() {
    IFACE_ADDRS.lock().clear();
}
