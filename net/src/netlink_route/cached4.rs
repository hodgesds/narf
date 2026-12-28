// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/route.c (rt_fill_info, fnhe_dump_bucket,
// fib_dump_info_fnhe).
// Linux kernel credits: see LICENSES.md.

//! What the kernel says of an IPv4 destination whose path MTU it knows:
//! `ip route show cache`, `ip route get`.

use alloc::string::String;
use alloc::vec::Vec;

use super::{
    frame_message, push_rtattr, table_byte, AF_INET, NLM_F_MULTI, RTA_DST, RTA_GATEWAY, RTA_OIF,
    RTA_TABLE, RTM_NEWROUTE, RTN_UNICAST,
};
use crate::ip_pmtu::PathMtu;
use crate::route::metrics::{Metric, Metrics};

/// The metrics of a route with the MTU that an ICMP error said of the way in place of its
/// own, and that it is locked.
pub(super) fn with_known(mut metrics: Metrics, known: Option<&PathMtu>) -> Metrics {
    if let Some(known) = known {
        if known.locked {
            let lock = metrics.get(Metric::Lock) | 1 << Metric::Mtu as u16;
            metrics.set(Metric::Lock, lock);
        }
        metrics.set(Metric::Mtu, known.mtu);
    }
    metrics
}

/// `rtnl_put_cacheinfo` of a route of `rt_fill_info`: for how long, in `clock_t`, what is
/// `known` still counts.
pub(super) fn push_cacheinfo(body: &mut Vec<u8>, known: Option<&PathMtu>) {
    const RTA_CACHEINFO: u16 = 12;
    let now = narf_scheduler::narf_time::monotonic_ns();
    let expires = known.map_or(0, |known| known.expires_ns.saturating_sub(now) / 10_000_000);
    let mut info = [0u8; 32];
    info[8..12].copy_from_slice(&(expires.min(i32::MAX as u64) as u32).to_ne_bytes());
    push_rtattr(body, RTA_CACHEINFO, &info);
}

/// The route to one destination that a dump shows for what is `known` of the way to it.
pub(super) struct Cached {
    dst: [u8; 4],
    known: PathMtu,
    metrics: Metrics,
    pub(super) table: u32,
    /// Those of the route that it is an exception of.
    pub(super) protocol: u8,
    pub(super) iface: String,
    gateway: Option<[u8; 4]>,
}

impl Cached {
    /// The one for `dst`, `None` where no route goes there any more.
    pub(super) fn of(net_ns_id: u64, dst: [u8; 4], known: PathMtu) -> Option<Self> {
        let sent = crate::route::SocketFlow::default();
        let flow = crate::route::Flow4::sent(net_ns_id, dst, &sent);
        let alias = crate::route::lookup_raw(&flow)?;
        let (metrics, route) = (alias.metrics.get(), alias.route);
        Some(Self {
            dst,
            known,
            metrics,
            table: route.table,
            protocol: route.protocol,
            iface: route.iface,
            gateway: route.gateway.map(|gateway| gateway.0),
        })
    }

    pub(super) fn message(&self, ifindex: u32, seq: u32) -> Vec<u8> {
        const RTM_F_CLONED: u32 = 0x200;
        // rtm_dst_len, rtm_src_len, rtm_tos; RTPROT_UNSPEC, RT_SCOPE_UNIVERSE.
        let mut body = Vec::from([AF_INET, 32, 0, 0, table_byte(self.table), 0, 0, RTN_UNICAST]);
        body.extend_from_slice(&RTM_F_CLONED.to_ne_bytes());
        push_rtattr(&mut body, RTA_TABLE, &self.table.to_ne_bytes());
        push_rtattr(&mut body, RTA_DST, &self.dst);
        push_rtattr(&mut body, RTA_OIF, &ifindex.to_ne_bytes());
        if let Some(gateway) = self.gateway {
            push_rtattr(&mut body, RTA_GATEWAY, &gateway);
        }
        with_known(self.metrics, Some(&self.known)).push(&mut body);
        push_cacheinfo(&mut body, Some(&self.known));
        frame_message(RTM_NEWROUTE, NLM_F_MULTI, seq, 0, &body)
    }
}
