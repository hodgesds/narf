// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sock.c (__sk_dst_check), net/ipv4/route.c (ipv4_dst_check),
// net/ipv6/route.c (ip6_dst_check), net/ipv4/tcp_output.c (tcp_sync_mss) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! Whether the way that a connection has is still the one that the routes give. A connection
//! keeps its way from segment to segment, and with it the number that says how often the
//! routes of its namespace had changed before it was looked up.

use super::core::{path_mss, Tcb};
use super::pmtu;

/// `rt->rt_genid`, `np->dst_cookie`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Cookie {
    /// How often the ways of any namespace had changed.
    any: u64,
    /// Those of the namespace of the connection.
    own: u64,
}

impl Cookie {
    /// For a way that is looked up after this: what changes meanwhile is noticed.
    pub(super) fn now(net_ns_id: u64, is_ipv6: bool) -> Self {
        // In this order: a change between the two is looked at once more.
        let any = changes(is_ipv6);
        Self {
            any,
            own: changes_in(net_ns_id, is_ipv6),
        }
    }
}

fn changes(is_ipv6: bool) -> u64 {
    match is_ipv6 {
        true => crate::ipv6::route::changes(),
        false => crate::route::changes(),
    }
}

fn changes_in(net_ns_id: u64, is_ipv6: bool) -> u64 {
    match is_ipv6 {
        true => crate::ipv6::route::changes_in(net_ns_id),
        false => crate::route::changes_in(net_ns_id),
    }
}

/// `ipv4_dst_check`, `ip6_dst_check`: whether the routes of the namespace have changed since
/// `t` looked for its way.
pub(super) fn is_obsolete(t: &mut Tcb) -> bool {
    let any = changes(t.is_ipv6);
    if any == t.way.any {
        return false;
    }
    if changes_in(t.net_ns_id, t.is_ipv6) != t.way.own {
        return true;
    }
    // It was another namespace.
    t.way.any = any;
    false
}

/// `tcp_current_mss`, `tcp_sync_mss`: `t` has another way than the one whose MTU was `before`.
pub(super) fn follow_mtu(t: &mut Tcb, before: Option<u32>) {
    // What errors said was said of the old one, unless the table still has it.
    t.path_mtu = None;
    pmtu::look(t);
    let now = pmtu::mtu(t);
    if now == before {
        return;
    }
    let mss = path_mss(t);
    if mss != t.cong.mss {
        t.cong.scale_mss(mss);
    }
}
