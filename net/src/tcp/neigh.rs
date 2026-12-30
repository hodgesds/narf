// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/sock.h (sk_dst_confirm, sock_confirm_neigh),
// net/ipv4/ip_output.c (ip_finish_output2), net/ipv6/ip6_output.c (ip6_finish_output2),
// net/ipv4/tcp_input.c (tcp_ack) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The neighbour that the segments of a connection go to. Each segment uses it, so that the
//! table asks whether it is still there. What the peer acknowledges has come by it, so that
//! it need not be asked: the next segment says so to the table.

use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::monotonic_ns;

use super::core::{flow6, nexthop6, Tcb};
use super::ext_headers::routed_to;
use crate::iface::NetIfaceSnapshot;
use crate::{arp_cache, ipv6::ndp};

/// What a connection keeps of it.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Neighbour {
    /// `sk_dst_pending_confirm`: the peer has got something since the table was told.
    confirms: bool,
    /// When a segment last looked at the table.
    looked_ns: u64,
    /// The table had it then.
    is_known: bool,
    /// The next hop over IPv6, once a segment has looked for it.
    next6: Option<[u8; 16]>,
    /// There was no route to it when it was last looked for.
    pub(super) route_is_lost: bool,
}

impl Neighbour {
    /// `sk_dst_confirm`.
    pub(super) fn confirm(&mut self) {
        self.confirms = true;
    }

    /// `__sk_dst_set`: the connection has another way, and what the peer has got came by
    /// the old one.
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    /// `__sk_dst_check`: the same for a way that leads to the same neighbour.
    pub(super) fn forget_progress(&mut self) {
        self.confirms = false;
    }
}

/// Whether the next segment of `t` looks at the table: once in a jiffy one does, as times
/// are not kept any finer there.
pub(super) fn is_due(t: &Tcb) -> bool {
    const JIFFY_NS: u64 = 1_000_000_000 / narf_lib::perf_limits::HZ;
    t.remote_mac != [0; 6] && monotonic_ns().saturating_sub(t.neigh.looked_ns) >= JIFFY_NS
}

/// `sock_confirm_neigh` and `neigh_output` for a segment of a connection that leaves by `dev`.
/// Returns the hardware address of the neighbour if it is another one now. A neighbour that
/// is gone or has not answered is asked for anew, as one that was never known: the connection
/// has no address of it then.
#[inline(never)]
pub(super) fn output(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    dev: &NetIfaceSnapshot,
) -> Option<[u8; 6]> {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    let (confirms, next4, next6, way6) = {
        let mut t = arc.lock();
        t.neigh.looked_ns = monotonic_ns();
        let confirms = core::mem::take(&mut t.neigh.confirms);
        let next6 = t.neigh.next6;
        let way6 = (t.is_ipv6 && next6.is_none()).then(|| (routed_to(&t), t.oif, flow6(&t)));
        (confirms, t.nexthop, next6, way6)
    };
    let next6 = match way6 {
        Some((remote, oif, flow)) => {
            let next = nexthop6(net_ns_id, name, &remote, oif, &flow);
            arc.lock().neigh.next6 = Some(next);
            Some(next)
        }
        None => next6,
    };
    let mac = match next6 {
        Some(next) => {
            if confirms {
                ndp::neigh_confirm(net_ns_id, name, &next);
            }
            ndp::neigh_lookup_in(net_ns_id, name, &next)
        }
        None => {
            if confirms {
                arp_cache::confirm(name, next4);
            }
            arp_cache::lookup(name, next4)
        }
    };
    let mut t = arc.lock();
    let was_known = core::mem::replace(&mut t.neigh.is_known, mac.is_some());
    match mac {
        Some(mac) if t.remote_mac != mac => {
            t.remote_mac = mac;
            Some(mac)
        }
        None if was_known => {
            t.remote_mac = [0; 6];
            None
        }
        _ => None,
    }
}
