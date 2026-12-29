// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/route.c (rt_fill_info, fib_dump_info_fnhe).
// Linux kernel credits: see LICENSES.md.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::multipath_tests::with_devices;
use super::rule_tests::route_body;
use super::tests::{find_rtattr, request_in};
use super::*;

/// A destination whose path MTU is known is shown with that, and for how long it counts:
/// by `ip route get` as the route that packets take, and in a dump as a cloned route
/// beside the others.
fn path_mtu_is_shown_as_a_cached_route() -> TestResult {
    const NET: u64 = 0x6e73_7291;
    const NEAR: [u8; 4] = [198, 51, 100, 0];
    const FAR: [u8; 4] = [203, 0, 113, 0];
    const GATEWAY: [u8; 4] = [198, 51, 100, 1];
    const RTA_METRICS: u16 = 8;
    const RTA_CACHEINFO: u16 = 12;
    const RTM_F_CLONED: u32 = 0x200;
    let host = |last: u8| [FAR[0], FAR[1], FAR[2], last];
    with_devices(NET, |[oif, _]| {
        let oif = oif.to_ne_bytes();
        let main = crate::route::TABLE_MAIN;
        let link = [(RTA_OIF, &oif[..])];
        let routed = [(RTA_OIF, &oif[..]), (RTA_GATEWAY, &GATEWAY[..])];
        for (net, attrs) in [(NEAR, &link[..]), (FAR, &routed[..])] {
            let mut route = route_body(AF_INET, 24, main, RTN_UNICAST, &net, attrs);
            // RT_SCOPE_LINK: no gateways.
            route[6] = if attrs.len() == 1 { 253 } else { 0 };
            let flags = NLM_F_CREATE | NLM_F_EXCL;
            if request_in(NET, RTM_NEWROUTE, flags, &route) != 0 {
                return Err("a route was refused");
            }
        }
        crate::ip_pmtu::update(NET, host(7), 1300);
        crate::ip_pmtu::update(NET, host(8), 100);
        // RTAX_LOCK (1) of RTAX_MTU (2), and RTAX_MTU.
        let metric = |name: u16, value: u32| {
            let mut attr = Vec::new();
            push_rtattr(&mut attr, name, &value.to_ne_bytes());
            attr
        };
        let expected = [
            (host(7), metric(2, 1300)),
            (host(8), [metric(1, 1 << 2), metric(2, 552)].concat()),
        ];
        let is = |message: &[u8], dst: [u8; 4], metrics: &[u8]| {
            let attr = |kind: u16| find_rtattr(message, 12, kind);
            let at = NLMSG_HDRLEN + 8;
            let expires = attr(RTA_CACHEINFO).map(|info| [info[8], info[9], info[10], info[11]]);
            message[NLMSG_HDRLEN + 1] == 32
                && message[at..at + 4] == RTM_F_CLONED.to_ne_bytes()
                && attr(RTA_DST).as_deref() == Some(&dst[..])
                && attr(RTA_GATEWAY).as_deref() == Some(&GATEWAY[..])
                && attr(RTA_OIF).as_deref() == Some(&oif[..])
                && attr(RTA_METRICS).as_deref() == Some(metrics)
                && expires.map(u32::from_ne_bytes).is_some_and(|left| {
                    // Ten minutes in ticks of a hundredth of a second.
                    (1..=60_000).contains(&left)
                })
        };
        for (dst, metrics) in &expected {
            let mut body = Vec::from([AF_INET, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            push_rtattr(&mut body, RTA_DST, dst);
            let request = frame_message(RTM_GETROUTE, NLM_F_REQUEST, 1, 1, &body);
            if !is(&build_dump_in(NET, &request).remove(0), *dst, metrics) {
                return Err("the MTU of the way is not with the route that packets take");
            }
        }
        let request = [AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let request = frame_message(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 1, 1, &request);
        let listed = build_dump_in(NET, &request);
        let cached: Vec<_> = listed
            .iter()
            .filter(|m| m.len() > NLMSG_HDRLEN + 12 && m[NLMSG_HDRLEN + 9] & 2 != 0)
            .collect();
        if cached.len() != 2 || !cached.iter().zip(&expected).all(|(m, (d, x))| is(m, *d, x)) {
            return Err("the destinations with an MTU of their own are not listed");
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", path_mtu_is_shown_as_a_cached_route);
