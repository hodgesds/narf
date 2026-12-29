// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When what single destinations do differently from their routes is looked over for what
//! has ended (`ip6_dst_gc`, `fib6_run_gc`, net/ipv6/{route,ip6_fib}.c of v6.17), as
//! `net.ipv6.route.gc_*` say. The periodic work ([`super::timer`]) does so anyway; a
//! namespace that holds more than `gc_thresh` of them does it for each new one, and has
//! less and less patience with those that nobody uses.

use narf_lib::sysctl::ipv6_net::{self as sysctl, NetKey};
use narf_scheduler::narf_time::monotonic_ns;

use super::route;
use crate::ipv6_stack;
use crate::per_net::PerNet;

/// `net->ipv6.ip6_rt_last_gc` and `ip6_rt_gc_expire`.
#[derive(Clone, Copy, Debug)]
struct Gc {
    last_ns: u64,
    /// How long a redirect may go unused, in milliseconds.
    expire_ms: i64,
}

/// `ip6_route_net_init`.
const START: Gc = Gc {
    last_ns: 0,
    expire_ms: 30_000,
};

impl Default for Gc {
    fn default() -> Self {
        START
    }
}

static GC: PerNet<Gc> = PerNet::new(START);

const NS_PER_MS: u64 = 1_000_000;

fn milliseconds(ms: i64) -> u64 {
    u64::try_from(ms).unwrap_or(0).saturating_mul(NS_PER_MS)
}

/// How many destinations of the namespace are treated differently from their route.
fn held(net_ns_id: u64) -> i64 {
    let held = ipv6_stack::path_mtus_held_in(net_ns_id) + route::redirects_held_in(net_ns_id);
    i64::try_from(held).unwrap_or(i64::MAX)
}

/// `dst_alloc`, `ip6_dst_gc`: the namespace has learned something about a destination.
pub(crate) fn exception_came(net_ns_id: u64) {
    let thresh = sysctl::get(net_ns_id, NetKey::RouteGcThresh);
    if held(net_ns_id) <= thresh {
        return;
    }
    let now = monotonic_ns();
    let patience = {
        let min_interval = milliseconds(sysctl::get(net_ns_id, NetKey::RouteGcMinInterval));
        let gc = GC.of_mut(net_ns_id);
        let mut gc = gc.lock();
        if gc.last_ns != 0 && gc.last_ns.saturating_add(min_interval) > now {
            None
        } else {
            gc.last_ns = now;
            gc.expire_ms = gc.expire_ms.saturating_add(1);
            Some(milliseconds(gc.expire_ms))
        }
    };
    if let Some(idle_ns) = patience {
        collect(net_ns_id, now, idle_ns);
    }
    let few = patience.is_some() && held(net_ns_id) < thresh;
    let timeout = sysctl::get(net_ns_id, NetKey::RouteGcTimeout).saturating_mul(1000);
    let elasticity = sysctl::get(net_ns_id, NetKey::RouteGcElasticity).clamp(0, 31);
    let gc = GC.of(net_ns_id);
    let mut gc = gc.lock();
    if few {
        gc.expire_ms = timeout / 2;
    }
    gc.expire_ms -= gc.expire_ms >> elasticity;
}

/// `fib6_age_exceptions`.
fn collect(net_ns_id: u64, now_ns: u64, idle_ns: u64) {
    ipv6_stack::forget_old_path_mtus(net_ns_id, now_ns);
    route::forget_idle_redirects(net_ns_id, now_ns, idle_ns);
}

/// A write to `net.ipv6.route.flush`, whatever it is (`ipv6_sysctl_rtcache_flush`): the
/// routes that ended go now, and not with the next periodic work.
pub(crate) fn flush(net_ns_id: u64) {
    let now = monotonic_ns();
    let idle_ns = sysctl::seconds_ns(net_ns_id, NetKey::RouteGcInterval);
    collect(net_ns_id, now, idle_ns);
    let _ = route::age_tick(now);
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    GC.remove(net_ns_id);
}
