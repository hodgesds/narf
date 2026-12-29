// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`).

//! A route with several next hops, which share its flows by their weights
//! (`fib_select_multipath`). One whose device is down has no part, and the route
//! goes with the last of them (`fib_sync_down_dev`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

use narf_lib::sysctl::ipv4::ignores_routes_with_linkdown;

use super::{iface_src_for, key, via6, FibAlias, Flow4, ROUTE_TABLE};
use crate::arp_cache::{self, ArpState};
use crate::ipv4::Ipv4Addr;

/// One of several next hops of a route (`struct fib_nh`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hop {
    pub(crate) iface: String,
    pub(crate) gateway: Option<Ipv4Addr>,
    /// `fib_nh_weight`: its share of the flows, 1 to 256.
    pub(crate) weight: u16,
    /// RTNH_F_ONLINK.
    pub(crate) onlink: bool,
    /// RTNH_F_LINKDOWN: the device has no carrier.
    pub(crate) linkdown: bool,
    /// RTNH_F_DEAD: the device is down.
    pub(crate) dead: bool,
}

/// The next hops of a route with several, and none for another route. The copy of a
/// route that a lookup returns shares them.
#[derive(Clone, Debug, Default)]
pub(crate) struct Hops(Option<Arc<Vec<Hop>>>);

impl Deref for Hops {
    type Target = [Hop];

    fn deref(&self) -> &[Hop] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }
}

impl DerefMut for Hops {
    /// A copy that somebody holds stays as it is.
    fn deref_mut(&mut self) -> &mut [Hop] {
        self.0
            .as_mut()
            .map_or(&mut [], |hops| Arc::make_mut(hops).as_mut_slice())
    }
}

/// A next hop that an RTM_DELROUTE names: the device and the gateway, where
/// `None` is any.
pub type HopMatch = (Option<String>, Option<Ipv4Addr>);

impl Hop {
    /// Whether no flow is given to it now.
    pub(crate) fn unusable(&self) -> bool {
        self.dead || (self.linkdown && ignores_routes_with_linkdown(&self.iface))
    }

    /// `fib_lookup_good_nhc`.
    fn serves(&self, flow: &Flow4<'_>) -> bool {
        !self.dead
            && (flow.any_carrier || !self.unusable())
            && flow.oif.is_none_or(|name| self.iface == name)
    }

    /// `nh_comp`: whether both lead to the same place in the same way.
    fn same(&self, other: &Self) -> bool {
        self.iface == other.iface
            && self.gateway == other.gateway
            && self.weight == other.weight
            && self.onlink == other.onlink
    }

    /// `fib_good_nh`: the neighbour is not one that has no answer so far.
    fn answers(&self, net_ns_id: u64) -> bool {
        use crate::ipv6::ndp::NeighState;
        let ip = self.gateway.map(|gateway| gateway.0);
        if let Some(router) = ip.and_then(|ip| via6::router_of(net_ns_id, ip)) {
            let state = via6::state(net_ns_id, &self.iface, &router);
            return !matches!(state, Some(NeighState::Incomplete | NeighState::Failed));
        }
        let state = self
            .gateway
            .and_then(|gateway| arp_cache::entry_state(&self.iface, gateway.0));
        !matches!(state, Some(ArpState::Incomplete | ArpState::Failed))
    }
}

impl FibAlias {
    /// This route through `hops` instead; one alone is no other kind of route.
    pub(crate) fn through(mut self, hops: Vec<Hop>) -> Self {
        let Some(first) = hops.first() else {
            return self;
        };
        self.route.iface = first.iface.clone();
        self.route.gateway = first.gateway;
        self.onlink = first.onlink;
        self.linkdown = first.linkdown;
        self.hops = Hops((hops.len() > 1).then(|| Arc::new(hops)));
        self
    }

    /// Whether some next hop is out of `iface` (`fib_info_nh_uses_dev`).
    pub(crate) fn leaves_by(&self, iface: &str) -> bool {
        match &self.nh {
            Some(nh) => nh.shape().leaves_by(iface),
            None => self.route.iface == iface || self.hops.iter().any(|hop| hop.iface == iface),
        }
    }

    pub(super) fn a_hop_serves(&self, flow: &Flow4<'_>) -> bool {
        match &self.nh {
            // `nexthop_get_nhc_lookup`: it goes with its device, so that is up.
            Some(nh) => flow.oif.is_none_or(|name| nh.shape().leaves_by(name)),
            None => self.hops.iter().any(|hop| hop.serves(flow)),
        }
    }

    /// Whether both have the same next hops, where they have several.
    pub(super) fn same_hops(&self, other: &Self) -> bool {
        self.hops.len() == other.hops.len()
            && self.hops.iter().zip(&*other.hops).all(|(a, b)| a.same(b))
    }

    /// `fib_nh_match` with RTA_MULTIPATH: whether the next hops are those of
    /// `asked`, in their order.
    pub(super) fn has_hops(&self, asked: &[HopMatch]) -> bool {
        let named = |at: usize, iface: &str, gateway: Option<Ipv4Addr>| {
            asked.get(at).is_some_and(|(dev, gw)| {
                dev.as_ref().is_none_or(|dev| dev == iface) && (gw.is_none() || *gw == gateway)
            })
        };
        if self.hops.is_empty() {
            return self.nh.is_none() && named(0, &self.route.iface, self.route.gateway);
        }
        let mut hops = self.hops.iter().enumerate();
        hops.all(|(at, hop)| named(at, &hop.iface, hop.gateway))
    }

    /// `fib_select_multipath`: this route through the one next hop that `flow`
    /// takes. One out of a device that the flow names goes first; else each has
    /// as many of the hashes as its weight says, but for one whose source
    /// address the sender has already. `None` where an object that it leads through
    /// has changed since the route was found, and has no way for `flow` any more.
    pub(super) fn for_flow(self, flow: &Flow4<'_>) -> Option<Self> {
        if self.nh.is_some() {
            return self.through_object(flow);
        }
        if self.hops.is_empty() {
            return Some(self);
        }
        let first = |name: Option<&str>| {
            let mut hops = self.hops.iter();
            hops.position(|hop| hop.serves(flow) && name.is_none_or(|name| hop.iface == name))
        };
        let named = flow.oif.or(flow.preferred);
        let at = named
            .and_then(|name| first(Some(name)))
            .or_else(|| self.by_hash(flow))
            .or_else(|| first(None));
        Some(self.only(at.unwrap_or(0)))
    }

    fn by_hash(&self, flow: &Flow4<'_>) -> Option<usize> {
        let hash = u64::from(flow.multipath_hash());
        let own = Some(flow.src).filter(|src| !flow.input && !src.is_unspecified());
        let ask = narf_lib::sysctl::multipath::ipv4_uses_neigh();
        let usable = || self.hops.iter().enumerate().filter(|(_, h)| !h.unusable());
        let total: u64 = usable().map(|(_, hop)| u64::from(hop.weight)).sum();
        let mut upto = 0;
        // The place and the score of the best so far.
        let mut best: Option<(usize, u8)> = None;
        for (at, hop) in usable() {
            upto += u64::from(hop.weight);
            if ask && !hop.answers(flow.net_ns_id) {
                continue;
            }
            let mut score = 0;
            // `fib_rebalance`: DIV_ROUND_CLOSEST_ULL.
            if hash < ((upto << 31) + total / 2) / total {
                score += 1;
            }
            if own.is_some_and(|own| {
                iface_src_for(&hop.iface, hop.gateway.unwrap_or(flow.dst)) == own
            }) {
                score += 2;
            }
            if best.is_none_or(|(_, highest)| score > highest) {
                best = Some((at, score));
            }
        }
        best.map(|(at, _)| at)
    }

    /// This route through its next hop at `at` alone.
    fn only(mut self, at: usize) -> Self {
        let hop = core::mem::take(&mut self.hops)[at].clone();
        self.route.iface = hop.iface;
        self.route.gateway = hop.gateway;
        self.onlink = hop.onlink;
        self.linkdown = hop.linkdown;
        self
    }

    /// `fib_sync_down_dev` for a route with several next hops: those out of
    /// `iface` are dead. Returns whether another one is left.
    pub(super) fn device_gone(&mut self, iface: &str) -> bool {
        for hop in self.hops.iter_mut().filter(|hop| hop.iface == iface) {
            hop.dead = true;
            hop.linkdown = true;
        }
        self.hops.iter().any(|hop| !hop.dead)
    }

    pub(super) fn carrier_of(&mut self, iface: &str, carrier: bool) {
        for hop in self.hops.iter_mut().filter(|hop| hop.iface == iface) {
            hop.linkdown = hop.dead || !carrier;
        }
    }
}

impl Flow4<'_> {
    /// `fib_multipath_hash`.
    pub(super) fn multipath_hash(&self) -> u32 {
        let own = crate::multipath::Keys {
            v6: false,
            src: key(self.src),
            dst: key(self.dst),
            label: 0,
            proto: self.proto,
            sport: self.sport,
            dport: self.dport,
        };
        crate::multipath::hash(&own, self.packet)
    }
}

/// `fib_sync_up`: `iface` is up, so the next hops out of it are used again.
pub(crate) fn device_up(net_ns_id: u64, iface: &str) {
    ROUTE_TABLE.of(net_ns_id).lock().retain(|alias| {
        for hop in alias.hops.iter_mut().filter(|hop| hop.iface == iface) {
            hop.dead = false;
            hop.linkdown = false;
        }
        true
    });
}
