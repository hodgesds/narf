// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv6/route.c`,
// `net/ipv4/nexthop.c`).

//! IPv6 routes through a next hop object ([`crate::nexthop`]). They follow what it
//! says, go when it goes, and have no siblings.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::errno::EINVAL;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_map::{TcbChunks, TcbSet};
use narf_scheduler::narf_time::monotonic_ns;

use super::change::{insert, Added};
use super::{
    forget_orphaned_redirects, key, Fib6, Flow6, Group, NamespacedRoute, Oif, Route, RouteKey,
    Share, Tables, ROUTES, SILENT,
};
use crate::ipv6::ndp::{self, FailedNeigh, NeighState};
use crate::netlink_route::{Told6, RTM_DELROUTE};
use crate::nexthop::{Info, Nexthop, Shape};
use crate::prefix_trie::Prefixes;
use crate::route::{refusal, TABLE_MAIN};

impl NamespacedRoute {
    /// The number of the object that it leads through.
    pub(super) fn object_id(&self) -> Option<u32> {
        self.nh.as_ref().map(|nh| nh.id)
    }

    /// `nexthop_is_blackhole`.
    pub(super) fn is_blackhole(&self) -> bool {
        self.nh.as_ref().is_some_and(|nh| nh.shape().is_blackhole())
    }

    /// The errno for its packets if it refuses them, by its own type or because its
    /// object is a blackhole.
    pub(super) fn errno(&self) -> Option<i32> {
        refusal(self.kind).or_else(|| self.is_blackhole().then_some(EINVAL as i32))
    }

    /// Whether some next hop is out of `iface` (`fib6_info_uses_dev`).
    pub(super) fn leaves_by(&self, iface: &str) -> bool {
        match &self.nh {
            Some(nh) => nh.shape().leaves_by(iface),
            None => self.route.iface == iface,
        }
    }

    /// The route as if `info` were its own next hop.
    fn by(&self, info: &Info) -> Route {
        Route {
            iface: String::from(&*info.iface),
            gateway: info.gateway6(),
            ..self.route.clone()
        }
    }

    /// The route with the first of its next hops (`nexthop_fib6_nh`).
    pub(super) fn first_way(&self) -> Option<Route> {
        let Some(nh) = &self.nh else {
            return Some(self.route.clone());
        };
        let shape = nh.shape();
        let first = shape.infos().next()?;
        Some(self.by(first))
    }

    /// `fib6_select_path`: the route with the one next hop that the packets of `flow`
    /// to `dst` take. `None` where the object has changed since the route was found,
    /// and has none for them any more.
    pub(super) fn taken(&self, dst: &[u8; 16], oif: Oif<'_>, flow: &Flow6<'_>) -> Option<Route> {
        let Some(nh) = &self.nh else {
            return Some(self.route.clone());
        };
        let shape = nh.shape();
        let info = shape.select(oif.name(), oif.is_only(), || {
            flow.multipath_hash(self.net_ns_id, dst)
        })?;
        Some(self.by(info))
    }

    /// [`Self::taken`] for a packet that a rule may still keep from this route: it does
    /// not count.
    pub(super) fn would_take(
        &self,
        dst: &[u8; 16],
        oif: Oif<'_>,
        flow: &Flow6<'_>,
    ) -> Option<Cow<'_, Route>> {
        let Some(nh) = &self.nh else {
            return Some(Cow::Borrowed(&self.route));
        };
        let shape = nh.shape();
        let choice = shape.choose(oif.name(), oif.is_only(), || {
            flow.multipath_hash(self.net_ns_id, dst)
        })?;
        Some(Cow::Owned(self.by(choice.info)))
    }

    /// The route with its next hop out of `iface` through `router`, if it has that.
    pub(super) fn through(&self, iface: &str, router: &[u8; 16]) -> Option<Route> {
        let Some(nh) = &self.nh else {
            let own = self.route.iface == iface && self.route.gateway == Some(*router);
            return own.then(|| self.route.clone());
        };
        let shape = nh.shape();
        let info = shape.through(iface, router)?;
        Some(self.by(info))
    }

    /// How long after it left a question unanswered its router is asked again; of those of
    /// an object, the one that is asked again first.
    pub(super) fn probe_wait_ns(&self) -> u64 {
        let wait_ns = |iface: &str| super::router_probe_ns(self.net_ns_id, iface);
        let Some(nh) = &self.nh else {
            return wait_ns(&self.route.iface);
        };
        let mut first = u64::MAX;
        nh.shape()
            .each_device(|iface| first = first.min(wait_ns(iface)));
        first
    }

    /// Whether some next hop is out of `iface` through `router`.
    pub(super) fn leads_through(&self, iface: &str, router: &[u8; 16]) -> bool {
        match &self.nh {
            Some(nh) => nh.shape().through(iface, router).is_some(),
            None => self.route.iface == iface && self.route.gateway == Some(*router),
        }
    }

    /// Call `f` with the device and the router of each next hop that has one. Those of
    /// an object that is among `seen` are left out, and it is one of `seen` after this.
    pub(super) fn each_way(
        &self,
        seen: &mut TcbSet<*const Nexthop>,
        mut f: impl FnMut(&str, &[u8; 16]),
    ) {
        let Some(nh) = &self.nh else {
            if let Some(router) = &self.route.gateway {
                f(&self.route.iface, router);
            }
            return;
        };
        if !seen.insert(TcbArc::as_ptr(nh)) {
            return;
        }
        for info in nh.shape().infos() {
            if let Some(router) = info.gateway6() {
                f(&info.iface, &router);
            }
        }
    }
}

/// The devices and the routers that some routes lead through. Many routes may lead
/// through one object, whose next hops count once.
#[derive(Default)]
pub(super) struct Ways {
    own: TcbChunks<Way>,
    objects: TcbChunks<TcbArc<Nexthop>>,
}

/// The namespace, the device and the router.
pub(super) type Way = (u64, String, [u8; 16]);

impl Ways {
    /// Add those of `r`.
    pub(super) fn note(&mut self, r: &NamespacedRoute) {
        if let Some(nh) = &r.nh {
            self.objects.push(nh.clone());
        } else if let Some(router) = r.route.gateway {
            self.own.push((r.net_ns_id, r.route.iface.clone(), router));
        }
    }

    /// Those that a route of its own leads through, and those of the objects whose router
    /// is one of `due`: each once, and in their order.
    pub(super) fn sorted(self, due: &[FailedNeigh]) -> Vec<Way> {
        let mut own: Vec<Way> = self.own.into_iter().collect();
        let mut objects: Vec<_> = self.objects.into_iter().collect();
        objects.sort_unstable_by_key(TcbArc::as_ptr);
        objects.dedup_by_key(|nh| TcbArc::as_ptr(nh));
        for nh in &objects {
            let shape = nh.shape();
            let of = |info: &TcbArc<Info>| {
                let router = info.gateway6()?;
                Some((info.net_ns_id, String::from(&*info.iface), router))
            };
            let asked = shape.infos().filter(|info| info.is_through(due));
            own.extend(asked.filter_map(of));
        }
        own.sort_unstable();
        own.dedup();
        own
    }
}

/// The routers that left all questions for their address unanswered
/// (`rt6_check_neigh`), for [`note_silence`].
pub(super) fn silent_routers() -> Vec<FailedNeigh> {
    ndp::in_state(|state| state == NeighState::Failed)
}

/// `rt6_nh_find_match`: a route through an object is silent while all its routers are
/// among `silent`. Each object is asked once, however many routes lead through it. Returns
/// whether one of `failed`, which are in their order, is a router of some route.
pub(super) fn note_silence(
    routes: &mut Tables,
    silent: &[FailedNeigh],
    failed: &[FailedNeigh],
    now_ns: u64,
) -> bool {
    let mut found = false;
    let mut known: BTreeMap<*const Nexthop, (bool, bool)> = BTreeMap::new();
    // Whether all routers of an object are silent, and whether one has just failed.
    let mut look = |shape: Shape| {
        let has_failed = shape.infos().any(|info| info.is_through(failed));
        found |= has_failed;
        let is_silent = shape.infos().all(|info| info.is_through(silent));
        (is_silent, has_failed)
    };
    for r in routes.iter_mut() {
        let Some(nh) = &r.nh else {
            continue;
        };
        let (is_silent, has_failed) = *known
            .entry(TcbArc::as_ptr(nh))
            .or_insert_with(|| look(nh.shape()));
        if is_silent {
            if has_failed || r.silent_since.is_none() {
                r.silent_since = Some(now_ns);
            }
            SILENT.store(true, Ordering::Release);
        } else {
            r.silent_since = None;
        }
    }
    found
}

/// The objects of namespace `net_ns_id` that `of` picks lead elsewhere: their routes may
/// answer now, nothing is known of the path MTUs there yet (`fib6_nh_release`), what
/// routers no longer in them redirected is forgotten, and whoever keeps a way through them
/// looks it up again (`nh_rt_cache_flush`).
pub(crate) fn objects_changed(net_ns_id: u64, of: impl Fn(&TcbArc<Nexthop>) -> bool) {
    if SILENT.load(Ordering::Acquire) {
        let silent = silent_routers();
        let routes = ROUTES.of(net_ns_id);
        note_silence(&mut routes.lock(), &silent, &[], monotonic_ns());
    }
    let mut nets = Prefixes::default();
    {
        let routes = ROUTES.of(net_ns_id);
        let tables = routes.lock();
        let picked = |r: &&NamespacedRoute| r.nh.as_ref().is_some_and(&of);
        for r in tables.routes().filter(picked) {
            nets.note(key(&r.route.prefix), r.route.prefix_len);
        }
    }
    ways_changed(net_ns_id, &nets);
}

/// The routes to `nets` have gone, or lead elsewhere.
fn ways_changed(net_ns_id: u64, nets: &Prefixes) {
    crate::ipv6_stack::path_mtus_forget_within(net_ns_id, nets);
    super::cache_flush(net_ns_id);
    forget_orphaned_redirects();
}

/// [`super::insert_share_in`] for a route that leads through `nh`. It is the first of the
/// routes of that (`fib6_add_rt2node_nh`). The caller holds the rtnl lock.
pub(crate) fn insert_via_in(
    net_ns_id: u64,
    table: u32,
    share: Share,
    route: Route,
    nh: TcbArc<Nexthop>,
    nlflags: u16,
) -> Result<Added, i32> {
    static ADDED: AtomicU64 = AtomicU64::new(0);
    let entry = NamespacedRoute {
        kind: share.kind,
        weight: share.weight,
        metrics: share.metrics.into(),
        prefsrc: share.prefsrc,
        nh: Some(nh),
        added: ADDED.fetch_add(1, Ordering::Relaxed) + 1,
        ..NamespacedRoute::new(net_ns_id, route, false)
    };
    insert(table, entry, nlflags, true)
}

/// `ip6_route_del`: take away the first route that `which` names if that is one
/// through an object, for which the next hop in `which` does not count. With an
/// `nh_id` other than 0 it has to be the object of this number.
pub(crate) fn take_through_in(net_ns_id: u64, which: &RouteKey<'_>, nh_id: u32) -> Option<Group> {
    let routes = ROUTES.of(net_ns_id);
    let mut tables = routes.lock();
    let g = tables.table_mut(which.table)?;
    let node = g.find(key(&which.prefix), which.prefix_len)?;
    let held = g.items(node);
    let at = held.iter().position(|r| match r.object_id() {
        Some(id) => (nh_id == 0 || nh_id == id) && which.fits(&r.route),
        None => nh_id == 0 && which.names(&r.route),
    })?;
    held[at].nh.as_ref()?;
    let gone = Group::around(which.table, held, at);
    g.remove(node, at);
    crate::ipv6_stack::path_mtus_forget(net_ns_id, &which.prefix, which.prefix_len);
    tables.changed();
    drop(tables);
    forget_orphaned_redirects();
    Some(gone)
}

/// Whether some route leads through one of the objects that `of` picks.
pub(crate) fn any_through(net_ns_id: u64, of: impl Fn(&TcbArc<Nexthop>) -> bool) -> bool {
    let routes = ROUTES.of(net_ns_id);
    let tables = routes.lock();
    let mut held = tables.routes();
    held.any(|r| r.nh.as_ref().is_some_and(&of))
}

/// Some object is gone: its routes go too, and the listeners are told.
pub(crate) fn forget_objects(net_ns_id: u64) {
    let gone = take_objects(net_ns_id);
    tell_gone(net_ns_id, &gone);
}

/// `ip6_del_rt` in `__remove_nexthop_fib`: the listeners are told of the routes `gone`
/// where they see routes with their next hops.
pub(crate) fn tell_gone(net_ns_id: u64, gone: &[Group]) {
    if !gone.is_empty() && narf_lib::sysctl::multipath::nexthop_compat_mode(net_ns_id) {
        crate::netlink_route::rtmsg_routes6(net_ns_id, Told6::of(RTM_DELROUTE), gone);
    }
}

/// Take away the routes through objects that are gone (`__remove_nexthop_fib`): those of
/// one object in the order in which the listeners hear of them, the last one first.
pub(crate) fn take_objects(net_ns_id: u64) -> Vec<Group> {
    let mut gone = TcbChunks::new();
    let mut nets = Prefixes::default();
    {
        let routes = ROUTES.of(net_ns_id);
        let mut tables = routes.lock();
        let mut forget = |id: u32, table: &mut Fib6| {
            table.retain(|r| {
                let stays = r.nh.as_ref().is_none_or(|nh| !nh.is_dead());
                if !stays {
                    nets.note(key(&r.route.prefix), r.route.prefix_len);
                    gone.push(Group::alone(id, r));
                }
                stays
            });
        };
        forget(TABLE_MAIN, &mut tables.main);
        for (id, table) in &mut tables.others {
            forget(*id, table);
        }
    }
    ways_changed(net_ns_id, &nets);
    let mut gone: Vec<Group> = gone.into_iter().collect();
    gone.sort_unstable_by_key(|group| Reverse(group.added));
    gone
}
