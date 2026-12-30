// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Route Information options of a router advertisement (RFC 4191 §2.3;
//! `ndisc_router_discovery` and `rt6_route_rcv`, net/ipv6/{ndisc,route}.c of v6.17): the
//! router is the way to the prefix of each.

use alloc::string::String;

use narf_lib::sysctl::ipv6::{device_in, Key};

use super::{addrs, ndp, route, word, Route, Told6, SECOND_NS};

/// `ND_OPT_ROUTE_INFO`.
pub(super) const ND_OPT_ROUTE_INFO: u8 = 24;

/// Whether `iface` takes routes from the options of `router`: not without
/// `accept_ra_rtr_pref`, and from this host only with `accept_ra_from_local`.
pub(super) fn takes_any(net_ns_id: u64, iface: &str, router: &[u8; 16]) -> bool {
    let conf = |key| device_in(net_ns_id, iface, key);
    conf(Key::AcceptRaRtrPref) != 0
        && (conf(Key::AcceptRaFromLocal) != 0 || !addrs::has_in_use(net_ns_id, iface, router))
}

/// `rt6_route_rcv` for the option `data`, without its type and length: there is a route to
/// its prefix through `router` for as long as it says, or none any longer. With the
/// length 0 that is the default route.
pub(super) fn received(
    net_ns_id: u64,
    iface: &str,
    router: [u8; 16],
    data: &[u8],
    now_ns: u64,
) -> Option<()> {
    let conf = |key| device_in(net_ns_id, iface, key);
    let (len, flags, lifetime_s) = (*data.first()?, *data.get(1)?, word(data, 2)?);
    if len == 0 && conf(Key::AcceptRaDefrtr) == 0 {
        return None;
    }
    // Linux compares without a sign.
    if lifetime_s != 0 && lifetime_s < conf(Key::AcceptRaMinLft) as u32 {
        return None;
    }
    let taken = conf(Key::AcceptRaRtInfoMinPlen)..=conf(Key::AcceptRaRtInfoMaxPlen);
    if !taken.contains(&i32::from(len)) {
        return None;
    }
    // The option has 8, 16 or 24 bytes, enough for its prefix.
    let given = data.get(6..)?;
    if len > 128 || given.len() > 16 || given.len() < usize::from(len).div_ceil(64) * 8 {
        return None;
    }
    let pref = (flags >> 3) & 3;
    // `ICMPV6_ROUTER_PREF_INVALID`.
    if pref == 2 {
        return None;
    }
    let mut prefix = [0; 16];
    prefix[..given.len()].copy_from_slice(given);
    let prefix = addrs::prefix_of(&prefix, len);
    let valid_deadline_ns = match lifetime_s {
        0 => {
            if len == 0 {
                ndp::router_remove_in(net_ns_id, iface, &router);
            }
            route::forget_learned_in(
                net_ns_id,
                &prefix,
                len,
                iface,
                Some(router),
                Told6::withdrawn(),
            );
            return Some(());
        }
        // For ever.
        u32::MAX => 0,
        s => now_ns.saturating_add(u64::from(s) * SECOND_NS),
    };
    let new = Route {
        prefix,
        prefix_len: len,
        gateway: Some(router),
        iface: String::from(iface),
        // `IP6_RT_PRIO_USER`, whatever `ra_defrtr_metric` says.
        metric: 1024,
        valid_deadline_ns,
        protocol: route::RTPROT_RA,
        pref,
    };
    if route::learn_info_in(net_ns_id, new) && len == 0 {
        let router = ndp::DefaultRouter {
            iface: String::from(iface),
            addr: router,
            deadline_ns: match valid_deadline_ns {
                0 => u64::MAX,
                ends => ends,
            },
        };
        ndp::router_upsert_in(net_ns_id, router);
    }
    Some(())
}
