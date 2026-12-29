// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A connection whose way to the peer becomes another one.

use super::*;
use crate::ipv4::Ipv4Addr;
use crate::ipv6::{ndp, route as route6};
use crate::netlink_route::NLM_F_CREATE;
use crate::route::metrics::{Metric, Metrics};
use crate::route::{FibAlias, Ipv4Net, Route, Scope, TABLE_MAIN};

const IFACE: &str = "tcp-rob-way";
const LOCAL: [u8; 4] = [10, 0, 143, 1];
const GATEWAY: [u8; 4] = [10, 0, 143, 9];
const PORT: u16 = 40_370;
const PEER_MAC: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
const GATEWAY_MAC: [u8; 6] = [0x52, 0x54, 0, 0, 0, 9];

/// Send `len` bytes. Returns the hardware address that each segment goes to, and its length.
fn segments(id: u32, len: usize) -> Vec<([u8; 6], usize)> {
    let _ = drain();
    let _ = send(id, &pattern(len));
    let of = |f: &Vec<u8>| {
        let mut mac = [0; 6];
        mac.copy_from_slice(&f[..6]);
        let ends = match ethertype(f) {
            0x0800 if f[ETH_HDR_LEN + 9] == 6 => ETH_HDR_LEN + IPV4_HDR_LEN,
            0x86dd if f[ETH_HDR_LEN + 6] == 6 => ETH_HDR_LEN + 40,
            _ => return None,
        };
        Some((mac, f.len() - ends - 20))
    };
    drain().iter().filter_map(of).collect()
}

/// Whether segments went to `mac` alone, the longest of them with `longest` bytes.
fn went(sent: &[([u8; 6], usize)], mac: [u8; 6], longest: usize) -> bool {
    sent.iter().all(|(to, _)| *to == mac) && sent.iter().map(|(_, len)| *len).max() == Some(longest)
}

fn to_the_peer(peer: [u8; 4]) -> FibAlias {
    let mut metrics = Metrics::default();
    metrics.set(Metric::Mtu, 1000);
    let route = Route {
        net_ns_id: 0,
        dst: Ipv4Net {
            addr: Ipv4Addr(peer),
            prefix_len: 32,
        },
        gateway: Some(Ipv4Addr(GATEWAY).into()),
        iface: IFACE.into(),
        src_hint: None,
        metric: 0,
        scope: Scope::Universe,
        table: TABLE_MAIN,
        protocol: 4,
    };
    FibAlias {
        metrics: metrics.into(),
        ..route.into()
    }
}

fn routes_change(id: u32, peer: [u8; 4]) -> Result<(), &'static str> {
    if !went(&segments(id, 2000), PEER_MAC, 1460) {
        return Err("setup: segments do not go to the peer");
    }
    arp_cache::insert(IFACE, GATEWAY, GATEWAY_MAC);
    let alias = to_the_peer(peer);
    let dst = alias.route.dst;
    route::table_insert(alias, NLM_F_CREATE, true).map_err(|_| "setup: the route was refused")?;
    if !went(&segments(id, 2000), GATEWAY_MAC, 960) {
        return Err("the next segments do not take a new route, or are too long for it");
    }
    route::route_delete(dst, IFACE, TABLE_MAIN);
    if !went(&segments(id, 2000), PEER_MAC, 1460) {
        return Err("the next segments still take a route that is gone, or its MTU");
    }
    iface::set_mtu(IFACE, 1100);
    if !went(&segments(id, 2000), PEER_MAC, 1060) {
        return Err("the next segments are too long for the new MTU of the device");
    }
    route::remove_connected_route(IFACE, Ipv4Addr(LOCAL), 24);
    if !segments(id, 10).is_empty() {
        return Err("a segment leaves by a route that is gone");
    }
    route::install_connected_route(IFACE, Ipv4Addr(LOCAL), 24);
    if !went(&segments(id, 10), PEER_MAC, 20) {
        return Err("the connection does not go on by the route that is there again");
    }
    Ok(())
}

/// `__sk_dst_check`, `ipv4_dst_check`: the next segment of a connection goes by the routes as
/// they are, with their MTU.
fn smoke_the_next_segment_takes_the_new_route() -> TestResult {
    let peer = reset(IFACE, LOCAL);
    let id = connection(peer);
    let result = routes_change(id, peer);
    ends();
    verdict(result)
}
kernel_test_in!("net/tcp/robust", smoke_the_next_segment_takes_the_new_route);

fn connection(peer: [u8; 4]) -> u32 {
    let id = established(LOCAL, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.nagle_enabled = false;
        t.opts.peer_mss = 1460;
        t.cong.set_mss(1460);
        t.cong.cwnd = 40 * 1460;
    });
    id
}

fn ends() {
    tcp_core::__reset_for_test();
    arp_cache::__reset_for_test();
    iface::unregister(IFACE);
    let _ = drain();
}

/// 2001:db8:143::`last`.
fn addr6(last: u8) -> [u8; 16] {
    let mut addr = [0; 16];
    addr[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x01, 0x43]);
    addr[15] = last;
    addr
}

fn route6_to(prefix: [u8; 16], prefix_len: u8, gateway: Option<[u8; 16]>) -> route6::Route {
    route6::Route {
        prefix,
        prefix_len,
        gateway,
        iface: IFACE.into(),
        metric: 1024,
        valid_deadline_ns: 0,
        protocol: route6::RTPROT_BOOT,
        pref: route6::PREF_MEDIUM,
    }
}

fn routes6_change(id: u32) -> Result<(), &'static str> {
    let (link, peer, gateway) = (addr6(0), addr6(2), addr6(9));
    for (ip, mac) in [(peer, PEER_MAC), (gateway, GATEWAY_MAC)] {
        ndp::neigh_upsert(ndp::Neigh {
            iface: IFACE.into(),
            ip,
            mac: Some(mac),
            state: ndp::NeighState::Reachable,
            is_router: false,
            deadline_ns: 0,
        });
    }
    route6::add(route6_to(link, 64, None));
    let _ = __with_tcb_mut(id, |t| {
        t.is_ipv6 = true;
        t.local_addr6 = addr6(1);
        t.remote_addr6 = peer;
    });
    if !went(&segments(id, 2000), PEER_MAC, 1440) {
        return Err("setup: IPv6 segments do not go to the peer");
    }
    route6::add(route6_to(peer, 128, Some(gateway)));
    if !went(&segments(id, 10), GATEWAY_MAC, 10) {
        return Err("the next segment does not take a new route of IPv6");
    }
    route6::remove(&peer, 128, IFACE);
    if !went(&segments(id, 10), PEER_MAC, 10) {
        return Err("the next segment still takes a route of IPv6 that is gone");
    }
    route6::remove(&link, 64, IFACE);
    if !segments(id, 10).is_empty() {
        return Err("a segment leaves by a route of IPv6 that is gone");
    }
    let unreachable = narf_lib::errno::ENETUNREACH as i32;
    if __with_tcb(id, |t| t.sk_err_soft) != Some(unreachable) {
        return Err("a connection over IPv6 without a route has no soft error");
    }
    Ok(())
}

/// `ip6_dst_check`, `inet6_csk_xmit`: the same over IPv6.
fn smoke_the_next_segment_takes_the_new_route6() -> TestResult {
    let peer = reset(IFACE, LOCAL);
    let id = connection(peer);
    let result = routes6_change(id);
    let _ = __with_tcb_mut(id, |t| t.is_ipv6 = false);
    let _ = route6::remove(&addr6(2), 128, IFACE);
    let _ = route6::remove(&addr6(0), 64, IFACE);
    for last in [2, 9] {
        let _ = ndp::neigh_remove(IFACE, &addr6(last));
    }
    ends();
    verdict(result)
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_the_next_segment_takes_the_new_route6
);

/// `fib_nh_common_release`, `fib_sync_mtu`, `rt6_flush_exceptions`: what an error said of the
/// MTU of a way goes with its route, and follows the MTU of its device.
fn path_mtus_of_routes(peer: [u8; 4]) -> Result<(), &'static str> {
    use crate::ip_pmtu::{known, update};
    use crate::ipv6_stack::{__note_path_mtu_for_test, path_mtu_to};
    let mtu = || known(0, peer).map(|way| way.mtu);
    let dst = to_the_peer(peer).route.dst;
    let hears = |says: u32| {
        update(0, peer, says);
        mtu() == Some(says)
    };
    if !hears(900) {
        return Err("setup: what an error says is not kept");
    }
    let mut alias = to_the_peer(peer);
    alias.metrics = Metrics::default().into();
    route::table_insert(alias, NLM_F_CREATE, true).map_err(|_| "setup: the route was refused")?;
    if mtu().is_some() {
        return Err("a new route has the path MTU of the old one");
    }
    if !hears(900) {
        return Err("setup: what an error says is not kept again");
    }
    iface::set_mtu(IFACE, 1400);
    let stays = mtu();
    iface::set_mtu(IFACE, 800);
    let shrinks = mtu();
    iface::set_mtu(IFACE, 1500);
    if (stays, shrinks, mtu()) != (Some(900), Some(800), Some(1500)) {
        return Err("a path MTU does not follow that of the device");
    }
    route::route_delete(dst, IFACE, TABLE_MAIN);
    if mtu().is_some() {
        return Err("a path MTU outlives its route");
    }
    let far = addr6(2);
    route6::add(route6_to(far, 128, None));
    __note_path_mtu_for_test(0, far, 1300);
    let was_known = path_mtu_to(0, &far).is_some();
    route6::remove(&far, 128, IFACE);
    if !was_known || path_mtu_to(0, &far).is_some() {
        return Err("a path MTU of IPv6 outlives its route, or was not known");
    }
    Ok(())
}

fn smoke_path_mtus_go_with_their_routes() -> TestResult {
    let peer = reset(IFACE, LOCAL);
    let result = path_mtus_of_routes(peer);
    crate::ip_pmtu::__forget_for_test(0, peer);
    let _ = route6::remove(&addr6(2), 128, IFACE);
    ends();
    verdict(result)
}
kernel_test_in!("net/tcp/robust", smoke_path_mtus_go_with_their_routes);
