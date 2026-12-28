// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/metrics.c, net/ipv4/fib_semantics.c
// (fib_metrics_match), net/core/rtnetlink.c (rtnetlink_put_metrics) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! RTA_METRICS in the requests for routes and in the answers.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::multipath_tests::with_devices;
use super::rule_tests::route_body;
use super::tests::{find_rtattr, request_in};
use super::*;
use crate::route::TABLE_MAIN;

/// RTA_METRICS with a lock on the window, and the window.
fn window(cwnd: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    push_rtattr(&mut raw, Metric::Lock as u16, &(1u32 << 7).to_ne_bytes());
    push_rtattr(&mut raw, Metric::Cwnd as u16, &cwnd.to_ne_bytes());
    raw
}

/// A route of either family shows the metrics that it was made with, in a dump and to
/// `ip route get`. A delete of an IPv4 route that names other ones finds none.
fn routes_keep_their_metrics() -> TestResult {
    const NET: u64 = 0x6e73_7290;
    const NEAR: [u8; 4] = [198, 51, 100, 0];
    const NEAR6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    with_devices(NET, |oifs| {
        let oif = oifs[0].to_ne_bytes();
        let given = window(20);
        for (family, len, dst) in [(AF_INET, 24, &NEAR[..]), (AF_INET6, 40, &NEAR6[..])] {
            let route = |metrics: &[u8]| {
                let attrs = [(RTA_OIF, &oif[..]), (RTA_METRICS, metrics)];
                let mut body = route_body(family, len, TABLE_MAIN, RTN_UNICAST, dst, &attrs);
                // RT_SCOPE_LINK: no gateway.
                body[6] = if family == AF_INET { 253 } else { 0 };
                body
            };
            let create = NLM_F_CREATE | NLM_F_EXCL;
            let mut unknown = Vec::new();
            push_rtattr(&mut unknown, 18, &[0; 4]);
            if request_in(NET, RTM_NEWROUTE, create, &route(&unknown)) != -EINVAL {
                return Err("a metric that there is not was taken");
            }
            if request_in(NET, RTM_NEWROUTE, create, &route(&given)) != 0 {
                return Err("a route with metrics was refused");
            }
            let dump = frame_message(
                RTM_GETROUTE,
                NLM_F_REQUEST | NLM_F_DUMP,
                1,
                1,
                &[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            );
            let mut get = alloc::vec![family, dst.len() as u8 * 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            push_rtattr(&mut get, RTA_DST, &[&dst[..dst.len() - 1], &[7]].concat());
            let get = frame_message(RTM_GETROUTE, NLM_F_REQUEST, 1, 1, &get);
            for request in [dump, get] {
                let shown = build_dump_in(NET, &request)
                    .iter()
                    .filter(|m| m[4..6] == RTM_NEWROUTE.to_ne_bytes())
                    .find_map(|m| find_rtattr(m, 12, RTA_METRICS));
                if shown.as_ref() != Some(&given) {
                    return Err("a route does not show its metrics");
                }
            }
            if family == AF_INET && request_in(NET, RTM_DELROUTE, 0, &route(&window(21))) != -ESRCH
            {
                return Err("a delete took a route with other metrics");
            }
            if request_in(NET, RTM_DELROUTE, 0, &route(&given)) != 0 {
                return Err("a delete did not find its route");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/netlink_route", routes_keep_their_metrics);
