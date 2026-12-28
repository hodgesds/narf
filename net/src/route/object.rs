// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `net/ipv4/nexthop.c`).

//! IPv4 routes through a next hop object ([`crate::nexthop`]). They follow what it
//! says, and go when it goes.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::errno::EINVAL;
use narf_lib::tcb_arena::TcbArc;

use super::{refusal, FibAlias, Flow4, Scope, ROUTE_TABLE};
use crate::ipv4::Ipv4Addr;
use crate::nexthop::Nexthop;

impl FibAlias {
    /// The number of the object that it leads through.
    pub(super) fn object_id(&self) -> Option<u32> {
        self.nh.as_ref().map(|nh| nh.id)
    }

    /// The errno for its packets if it refuses them, by its own type or because its
    /// object is a blackhole (`nexthop_is_blackhole`).
    pub(super) fn errno(&self) -> Option<i32> {
        let blackhole = || self.nh.as_ref().is_some_and(|nh| nh.shape().is_blackhole());
        refusal(self.kind).or_else(|| blackhole().then_some(EINVAL as i32))
    }

    /// Call `f` with the device and the gateway of its first next hop
    /// (`fib_info_nhc(fi, 0)`). Without one the device is empty.
    pub(super) fn with_first<T>(&self, f: impl FnOnce(&str, Option<Ipv4Addr>) -> T) -> T {
        let Some(nh) = &self.nh else {
            return f(&self.route.iface, self.route.gateway);
        };
        let shape = nh.shape();
        let first = shape.infos().next();
        match first {
            Some(info) => f(&info.iface, info.gateway4()),
            None => f("", None),
        }
    }

    /// `fib_info_num_path(fi) == 1`.
    pub(super) fn has_one_way(&self) -> bool {
        let object = self.nh.as_ref();
        self.hops.is_empty() && object.is_none_or(|nh| nh.shape().has_one_way())
    }

    /// `nexthop_path_fib_result`: this route through the next hop of its object that
    /// `flow` takes.
    pub(super) fn through_object(mut self, flow: &Flow4<'_>) -> Option<Self> {
        let shape = self.nh.take()?.shape();
        let named = flow.oif.or(flow.preferred);
        let info = shape.select(named, flow.oif.is_some(), || flow.multipath_hash())?;
        self.route.iface = String::from(&*info.iface);
        self.route.gateway = info.gateway4();
        self.onlink = info.onlink;
        Some(self)
    }
}

/// Some object is gone: its routes go too (`fib_flush`), also those that refuse
/// their packets, which would keep it.
pub(crate) fn forget_objects(net_ns_id: u64) {
    let fib = ROUTE_TABLE.of(net_ns_id);
    fib.lock()
        .retain(|alias| alias.nh.as_ref().is_none_or(|nh| !nh.is_dead()));
}

/// The scopes of the routes through the objects that `of` picks.
pub(crate) fn scopes_through(net_ns_id: u64, of: impl Fn(&TcbArc<Nexthop>) -> bool) -> Vec<Scope> {
    let fib = ROUTE_TABLE.of(net_ns_id);
    let fib = fib.lock();
    let mut scopes = Vec::new();
    for alias in fib
        .aliases()
        .filter(|alias| alias.nh.as_ref().is_some_and(&of))
    {
        // `fib_create_info` asks no route that refuses its packets.
        if refusal(alias.kind).is_none() && !scopes.contains(&alias.route.scope) {
            scopes.push(alias.route.scope);
        }
    }
    scopes
}
