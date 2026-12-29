// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A connection whose route goes, and comes back.

use super::*;
use crate::ip_mib::{self, Ip};
use crate::ipv4::Ipv4Addr;

const IFACE: &str = "tcp-rob-lost";
const LOCAL: [u8; 4] = [10, 0, 142, 1];
const PORT: u16 = 40_360;

/// The timer has run out so often that the route is looked up again. Returns how many
/// segments leave, and how many had no route.
fn times_out(id: u32) -> (usize, u64) {
    let before = ip_mib::get(0, Ip::OutNoRoutes);
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| {
        t.loss.route_stale = true;
        t.loss.timer = XmitTimer::Rto;
    });
    force_rto(id);
    let left = tcp_frames(&drain()).len();
    (left, ip_mib::get(0, Ip::OutNoRoutes) - before)
}

fn comes_and_goes(id: u32) -> Result<(), &'static str> {
    if send(id, b"one") != Ok(3) || tcp_frames(&drain()).len() != 1 {
        return Err("setup: a segment did not leave");
    }
    if times_out(id) != (1, 0) {
        return Err("a segment is not sent again by its route");
    }
    route::remove_connected_route(IFACE, Ipv4Addr(LOCAL), 24);
    if times_out(id) != (0, 1) {
        return Err("a segment without a route leaves, or is not counted once");
    }
    if times_out(id) != (0, 1) {
        return Err("the next segment without a route leaves, or is not counted once");
    }
    route::install_connected_route(IFACE, Ipv4Addr(LOCAL), 24);
    if times_out(id) != (1, 0) {
        return Err("a segment does not take the route that is there again");
    }
    Ok(())
}

/// `__ip_queue_xmit`: a segment of a connection that has lost its route is not sent, and
/// OutNoRoutes counts it. Once there is a route again the connection goes on.
fn smoke_segments_without_a_route_are_counted() -> TestResult {
    let peer = reset(IFACE, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    let result = comes_and_goes(id);
    tcp_core::__reset_for_test();
    arp_cache::__reset_for_test();
    iface::unregister(IFACE);
    let _ = drain();
    verdict(result)
}
kernel_test_in!("net/tcp/robust", smoke_segments_without_a_route_are_counted);
