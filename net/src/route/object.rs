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
use crate::nexthop::{Gateway, Nexthop};
use crate::prefix_trie::Prefixes;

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
    pub(super) fn with_first<T>(&self, f: impl FnOnce(&str, Option<Gateway>) -> T) -> T {
        let Some(nh) = &self.nh else {
            return f(&self.route.iface, self.route.gateway);
        };
        let shape = nh.shape();
        let first = shape.infos().next();
        match first {
            Some(info) => f(&info.iface, info.gateway),
            None => f("", None),
        }
    }

    /// Whether its first next hop leads to the destination itself, without a gateway.
    pub(crate) fn is_direct(&self) -> bool {
        self.with_first(|_, gateway| gateway.is_none())
    }

    /// `fib_info_num_path(fi) == 1`.
    pub(super) fn has_one_way(&self) -> bool {
        let object = self.nh.as_ref();
        self.hops.is_empty() && object.is_none_or(|nh| nh.shape().has_one_way())
    }

    /// `nexthop_path_fib_result`: this route through the next hop of its object that
    /// `flow` takes. A packet that `sends` this way counts.
    pub(super) fn through_object(mut self, flow: &Flow4<'_>, sends: bool) -> Option<Self> {
        let shape = self.nh.take()?.shape();
        let through =
            |name: Option<&str>| shape.choose(name, name.is_some(), || flow.multipath_hash());
        let choice = match (flow.oif, flow.preferred) {
            (None, Some(name)) => {
                // As in [`Self::for_flow`].
                let by_hash = through(None)?;
                if *by_hash.info.iface == *name {
                    by_hash
                } else {
                    through(Some(name)).unwrap_or(by_hash)
                }
            }
            (oif, _) => through(oif)?,
        };
        let info = if sends { choice.take() } else { choice.info };
        self.route.iface = String::from(&*info.iface);
        self.route.gateway = info.gateway;
        self.onlink = info.onlink;
        Some(self)
    }
}

/// Some object is gone: its routes go too (`fib_flush`), also those that refuse
/// their packets, which would keep it.
pub(crate) fn forget_objects(net_ns_id: u64) {
    let mut gone = Prefixes::default();
    {
        let fib = ROUTE_TABLE.of(net_ns_id);
        fib.lock().retain(|alias| {
            let stays = alias.nh.as_ref().is_none_or(|nh| !nh.is_dead());
            if !stays {
                note(&mut gone, alias);
            }
            stays
        });
    }
    ways_changed(net_ns_id, &gone);
}

/// The routes to `nets` have gone, or lead elsewhere: nothing is known of the ways there
/// yet (`fib_nh_common_release`), and whoever keeps one looks it up again.
fn ways_changed(net_ns_id: u64, nets: &Prefixes) {
    crate::ip_pmtu::forget_within(net_ns_id, nets);
    super::cache_flush(net_ns_id);
}

fn note(nets: &mut Prefixes, alias: &FibAlias) {
    let dst = alias.route.dst;
    nets.note(super::key(dst.addr), dst.prefix_len);
}

/// The objects of namespace `net_ns_id` that `of` picks lead elsewhere
/// (`nh_rt_cache_flush`).
pub(crate) fn objects_changed(net_ns_id: u64, of: impl Fn(&TcbArc<Nexthop>) -> bool) {
    super::nexthop::note_objects(net_ns_id);
    let mut nets = Prefixes::default();
    {
        let fib = ROUTE_TABLE.of(net_ns_id);
        let fib = fib.lock();
        let picked = |alias: &&FibAlias| alias.nh.as_ref().is_some_and(&of);
        for alias in fib.aliases().filter(picked) {
            note(&mut nets, alias);
        }
    }
    ways_changed(net_ns_id, &nets);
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
