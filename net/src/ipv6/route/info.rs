// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv6/route.c`).

//! Routes from the Route Information options of router advertisements (RFC 4191 §2.3).

use super::*;

/// `rt6_get_route_info`, `rt6_get_dflt_router` and `rt6_add_route_info`: `route` leads
/// through a router that advertised its prefix. One that is known takes the preference and
/// the end of `route`, and nobody is told. Of a new one the listeners are. Returns false
/// where the device has [`learned_limit`] of its kind already, or somebody else has made the
/// same route, which then ends no sooner.
pub(crate) fn learn_info_in(net_ns_id: u64, route: Route) -> bool {
    let limit = learned_limit(&route.iface);
    let mut flags = 0;
    let known = {
        let routes = ROUTES.of_mut(net_ns_id);
        let mut tables = routes.lock();
        let g = &mut tables.main;
        let (prefix, len) = (&route.prefix, route.prefix_len);
        let known = position(g, prefix, len, |r| {
            r.is_learned(net_ns_id, prefix, len, &route.iface, route.gateway)
        });
        if let Some((node, at)) = known {
            let known = &mut g.items_mut(node)[at].route;
            known.valid_deadline_ns = route.valid_deadline_ns;
            if core::mem::replace(&mut known.pref, route.pref) != route.pref {
                tables.changed();
            }
        } else {
            let twin = position(g, prefix, len, |r| {
                let twin = &r.route;
                twin.iface == route.iface
                    && twin.gateway == route.gateway
                    && twin.metric == route.metric
            });
            if let Some((node, at)) = twin {
                g.items_mut(node)[at].route.end_with(&route);
                return false;
            }
            let same_kind = |r: &&NamespacedRoute| {
                r.learned && r.route.iface == route.iface && kind(&r.route) == kind(&route)
            };
            if g.inner_first().filter(same_kind).count() >= limit {
                return false;
            }
            flags = change::flags_of_new(g, &route);
            insert_sorted(g, NamespacedRoute::new(net_ns_id, route.clone(), true));
            tables.changed();
        }
        known.is_some()
    };
    if route.valid_deadline_ns != 0 {
        crate::ipv6::timer::arm_gc();
    }
    if !known {
        tell(net_ns_id, Told6::with_flags(RTM_NEWROUTE, flags), route);
    }
    true
}

/// What [`learned_limit`] counts: default routers, on-link prefixes and the prefixes behind
/// routers each for themselves.
pub(super) fn kind(route: &Route) -> (bool, bool) {
    (route.gateway.is_some(), route.prefix_len == 0)
}
