// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/raw.c (raw_rcv), net/ipv6/raw.c (rawv6_rcv),
// include/net/xfrm.h (__xfrm_policy_check2) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The inbound policy check of raw sockets. They get a packet before its transport, whose
//! check goes by the policies of the namespace: each raw socket has one of its own, by its
//! own policy if it has one (`IP_XFRM_POLICY`).

use narf_lib::tcb_arena::TcbWeak;

use super::input::{current, decode_if_id, disables_policy4, set_verified};
use super::policy::policy_check;
use super::selector::{flow4, l4_ports, Flow};
use super::sock::{policy_of, XfrmSock};
use super::uapi::{AF_INET6, XFRM_POLICY_IN};
use super::Mib;
use crate::ipv6::raw::Received;

/// `xfrm4_policy_check(sk, XFRM_POLICY_IN, skb)`: whether the raw socket `sock` may have the
/// IPv4 packet `packet`, which `iface` received.
pub fn lets_in4(sock: &TcbWeak<dyn XfrmSock>, net_ns_id: u64, iface: &str, packet: &[u8]) -> bool {
    if !super::active() {
        return true;
    }
    // `IPSKB_NOPOLICY`.
    let exempt = || disables_policy4(net_ns_id, iface);
    lets_in(Some(sock), net_ns_id, iface, &|| flow4(packet), &exempt)
}

/// `xfrm6_policy_check(sk, XFRM_POLICY_IN, skb)`: whether a raw socket may have the IPv6
/// packet. `sock` is `None` for one without a policy of its own.
pub fn lets_in6(sock: Option<&TcbWeak<dyn XfrmSock>>, packet: &Received<'_>) -> bool {
    if !super::active() {
        return true;
    }
    let flow = || {
        let (sport, dport) = l4_ports(packet.protocol, packet.body);
        Some(Flow {
            family: AF_INET6,
            daddr: packet.destination,
            saddr: packet.source,
            proto: packet.protocol,
            sport,
            dport,
            oif: 0,
            mark: 0,
        })
    };
    // `DST_NOPOLICY`.
    let exempt = || crate::ipv6::addrs::has_no_policy(packet.net_ns_id, &packet.destination);
    lets_in(sock, packet.net_ns_id, packet.iface, &flow, &exempt)
}

/// `__xfrm_policy_check2`.
#[inline(never)]
fn lets_in(
    sock: Option<&TcbWeak<dyn XfrmSock>>,
    net_ns_id: u64,
    iface: &str,
    flow: &dyn Fn() -> Option<Flow>,
    exempt: &dyn Fn() -> bool,
) -> bool {
    let Some(n) = super::net_if_exists(net_ns_id) else {
        return true;
    };
    let own = sock.and_then(|sock| policy_of(sock, XFRM_POLICY_IN));
    if own.is_none() {
        // The transport of the packet still asks for the word of the device.
        if let Some(accepted) = super::device::rx_packet_accepted(net_ns_id, iface) {
            return accepted;
        }
        if exempt() {
            return true;
        }
    }
    let Some(flow) = flow() else {
        n.inc(Mib::InHdrError);
        return false;
    };
    let if_id = decode_if_id(iface);
    let path = current();
    let through = path.entries();
    match policy_check(
        &n,
        XFRM_POLICY_IN,
        &flow,
        through,
        path.verified,
        own,
        if_id,
    ) {
        Some(verified) => {
            set_verified(verified);
            true
        }
        None => false,
    }
}
