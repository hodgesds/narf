// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `include/net/route.h`).

//! Routers with an IPv6 address for IPv4 packets (RTA_VIA, `nhc_gw_family` AF_INET6).
//!
//! Whoever sends an IPv4 packet has its next hop as an IPv4 address, from the route down
//! to the neighbour. A router with an IPv6 address has a number in the place of one:
//! 255.0.0.1 and up, reserved addresses that are neither a gateway nor on a link here
//! ([`is_number`]). The neighbour tables turn it into the router again
//! (`ip_neigh_for_gw`), and so do the messages that show a route.
//!
//! Each namespace gives its own numbers, one for each router. When there are many, those
//! that no route and no next hop object has any more are taken back.

use alloc::vec::Vec;

use narf_lib::errno::ENOMEM;

use super::ROUTE_TABLE;
use crate::ipv4::Ipv4Addr;
use crate::ipv6::ndp::{self, NeighState};
use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

/// The first byte of all numbers.
const FIRST: u8 = 255;
/// The last number; the next one is the broadcast address.
const LAST: u32 = 0x00ff_fffe;
/// With fewer routers none is taken back.
const FEW: usize = 64;

#[derive(Debug)]
struct Routers {
    by_number: TcbMap<u32, [u8; 16]>,
    /// The number of each, and whether somebody asked for it since numbers were taken
    /// back: a route with it may be about to be added.
    by_router: TcbMap<[u8; 16], (u32, bool)>,
    last: u32,
    /// With so many routers those without a route are looked for.
    limit: usize,
}

impl Default for Routers {
    fn default() -> Self {
        Self::new()
    }
}

impl Routers {
    const fn new() -> Self {
        Self {
            by_number: TcbMap::new(),
            by_router: TcbMap::new(),
            last: 0,
            limit: FEW,
        }
    }

    /// The number that `router` has, for a new route.
    fn known(&mut self, router: &[u8; 16]) -> Option<u32> {
        let (number, asked) = self.by_router.get_mut(router)?;
        *asked = true;
        Some(*number)
    }

    fn give(&mut self, router: [u8; 16]) -> Option<u32> {
        if let Some(number) = self.known(&router) {
            return Some(number);
        }
        if self.by_number.len() >= LAST as usize {
            return None;
        }
        let mut number = self.last;
        loop {
            number = number % LAST + 1;
            if !self.by_number.contains_key(&number) {
                break;
            }
        }
        self.last = number;
        self.by_number.insert(number, router);
        self.by_router.insert(router, (number, true));
        Some(number)
    }

    /// Take back the numbers that are not among `used`, which are in their order, and
    /// that nobody asked for since the last time.
    fn take_back(&mut self, used: &[u32]) {
        self.by_router.retain(|_, (number, asked)| {
            core::mem::take(asked) || used.binary_search(number).is_ok()
        });
        let by_router = &self.by_router;
        self.by_number
            .retain(|_, router| by_router.contains_key(router));
        self.limit = FEW.max(2 * self.by_number.len());
    }
}

/// Lock order: after the routes, and before the neighbours.
static ROUTERS: PerNet<Routers> = PerNet::new(Routers::new());

fn address(number: u32) -> Ipv4Addr {
    let [_, b, c, d] = number.to_be_bytes();
    Ipv4Addr([FIRST, b, c, d])
}

/// The number that `ip` is, if it can be one.
fn number(ip: [u8; 4]) -> Option<u32> {
    let [first, b, c, d] = ip;
    (first == FIRST && ip != Ipv4Addr::BROADCAST.0).then(|| u32::from_be_bytes([0, b, c, d]))
}

/// Whether `ip` is one of the addresses that stand for routers, in use or not. No
/// request names one as a gateway, and no packet goes to one on a link.
pub(crate) fn is_number(ip: [u8; 4]) -> bool {
    number(ip).is_some_and(|number| number != 0)
}

/// The numbers that routes and objects of namespace `net_ns_id` have, in their order.
fn used_in(net_ns_id: u64) -> Vec<u32> {
    let mut used: Vec<u32> = Vec::new();
    {
        let fib = ROUTE_TABLE.of(net_ns_id);
        let fib = fib.lock();
        for alias in fib.aliases() {
            used.extend(alias.route.gateway.and_then(|ip| number(ip.0)));
            let hops = alias.hops.iter();
            used.extend(hops.filter_map(|hop| number(hop.gateway?.0)));
        }
    }
    let objects = crate::nexthop::routers_in(net_ns_id);
    used.extend(objects.iter().filter_map(|ip| number(ip.0)));
    used.sort_unstable();
    used.dedup();
    used
}

/// What a new route or object of namespace `net_ns_id` through `router` has as its
/// gateway. The caller holds the rtnl lock until that is in its table, so that nobody
/// takes it back before.
pub(crate) fn gateway_for(net_ns_id: u64, router: [u8; 16]) -> Result<Ipv4Addr, i32> {
    let routers = ROUTERS.of_mut(net_ns_id);
    let is_full = {
        let mut routers = routers.lock();
        if let Some(number) = routers.known(&router) {
            return Ok(address(number));
        }
        routers.by_number.len() >= routers.limit
    };
    if is_full {
        let used = used_in(net_ns_id);
        routers.lock().take_back(&used);
    }
    let number = routers.lock().give(router);
    number.map(address).ok_or(ENOMEM as i32)
}

/// What the routes of namespace `net_ns_id` through `router` have as their gateway, if
/// there are any.
pub(crate) fn gateway_of(net_ns_id: u64, router: &[u8; 16]) -> Option<Ipv4Addr> {
    let routers = ROUTERS.of(net_ns_id);
    let routers = routers.lock();
    let known = routers.by_router.get(router);
    known.map(|(number, _)| address(*number))
}

/// The router that the gateway or next hop `ip` stands for; `None` where it is an IPv4
/// address.
pub(crate) fn router_of(net_ns_id: u64, ip: [u8; 4]) -> Option<[u8; 16]> {
    let number = number(ip)?;
    let routers = ROUTERS.of(net_ns_id);
    let routers = routers.lock();
    routers.by_number.get(&number).copied()
}

/// The hardware address of the router on the device `iface` that `ip` stands for.
pub(crate) fn hardware_address(iface: &str, ip: [u8; 4]) -> Option<[u8; 6]> {
    let net_ns_id = crate::iface::net_ns_of(iface)?;
    let router = router_of(net_ns_id, ip)?;
    ndp::neigh_lookup_in(net_ns_id, iface, &router)
}

/// The router that `ip` stands for, and the address to ask for it from out of the device
/// `iface`. `None` if there is none, or no route leads to the router any more.
pub(crate) fn to_ask(net_ns_id: u64, iface: &str, ip: [u8; 4]) -> Option<([u8; 16], [u8; 16])> {
    let router = router_of(net_ns_id, ip)?;
    let source = crate::ipv6::addrs::pick_source_in(net_ns_id, iface, &router)?;
    Some((router, source))
}

/// The state of `router` as a neighbour.
pub(super) fn state(net_ns_id: u64, iface: &str, router: &[u8; 16]) -> Option<NeighState> {
    ndp::state_in(net_ns_id, iface, router)
}

/// The neighbour `router` of the device `iface` answered or failed: tell the IPv4
/// default routes through it.
pub(crate) fn neighbour_changed(net_ns_id: u64, iface: &str, router: &[u8; 16]) {
    if let Some(ip) = gateway_of(net_ns_id, router) {
        super::gateway_changed(iface, ip.0);
    }
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    ROUTERS.remove(net_ns_id);
}
