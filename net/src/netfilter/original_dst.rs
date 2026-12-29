// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netfilter/nf_conntrack_proto.c (getorigdst,
// ipv6_getorigdst).
// Linux kernel credits: see LICENSES.md.

//! Where a connection went before its destination was translated.

use super::{conntrack, Tuple};

/// An address and a port.
pub type Place<A> = (A, u16);

/// The tuple of the packets that the socket at `local` sends to `peer`.
fn tuple_of<A>(protocol: u8, local: Place<A>, peer: Place<A>) -> Tuple<A> {
    Tuple {
        src_ip: local.0,
        dst_ip: peer.0,
        src_port: local.1,
        dst_port: peer.1,
        proto: protocol,
    }
}

/// `getorigdst`: the destination of the first packet of the flow, in namespace
/// `net_ns_id`, that the socket at `local` with peer `peer` is an end of. `None` when
/// no such flow is tracked.
pub fn original_dst(
    net_ns_id: u64,
    protocol: u8,
    local: Place<[u8; 4]>,
    peer: Place<[u8; 4]>,
) -> Option<Place<[u8; 4]>> {
    let flow = conntrack::find_in(net_ns_id, &tuple_of(protocol, local, peer))?;
    Some((flow.orig_dst, flow.orig_dport))
}

/// [`original_dst`] for an IPv6 flow (`ipv6_getorigdst`).
pub fn original_dst6(
    net_ns_id: u64,
    protocol: u8,
    local: Place<[u8; 16]>,
    peer: Place<[u8; 16]>,
) -> Option<Place<[u8; 16]>> {
    let flow = conntrack::find6_in(net_ns_id, &tuple_of(protocol, local, peer))?;
    Some((flow.orig_dst, flow.orig_dport))
}

/// Whether the flows of namespace `net_ns_id` over IPv4, or over IPv6, are tracked.
pub fn is_tracked(net_ns_id: u64, ipv6: bool) -> bool {
    match ipv6 {
        true => conntrack::in_use6(net_ns_id),
        false => conntrack::in_use(net_ns_id),
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::super::{filter, namespace, nf_dispatch, HookPoint, PktCtx, Verdict};
    use super::*;
    use crate::netfilter::conntrack::CtState;
    use crate::netfilter::rules::Match;

    const CLIENT: Place<[u8; 4]> = ([10, 99, 0, 2], 4000);
    /// Where the client sends to, and where that goes.
    const NAMED: Place<[u8; 4]> = ([10, 99, 0, 7], 53);
    const SERVER: Place<[u8; 4]> = ([10, 99, 0, 1], 5353);
    const UDP: u8 = 17;

    /// A datagram without payload or checksum.
    fn datagram(from: Place<[u8; 4]>, to: Place<[u8; 4]>) -> Vec<u8> {
        let mut packet = Vec::from([0x45, 0, 0, 28, 0, 1, 0, 0, 64, UDP, 0, 0]);
        packet.extend_from_slice(&from.0);
        packet.extend_from_slice(&to.0);
        let sum = crate::pkt::ip_checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(&from.1.to_be_bytes());
        packet.extend_from_slice(&to.1.to_be_bytes());
        packet.extend_from_slice(&[0, 8, 0, 0]);
        packet
    }

    /// A flow whose destination a translation changed, as its answers show: both ends
    /// learn where it was sent.
    fn a_redirected_flow(net_ns_id: u64) -> TestResult {
        let reads_state = Match {
            ct_state: Some(CtState::Invalid),
            ..Match::any()
        };
        filter::nf_table_add_in(net_ns_id, "filter", "input", reads_state, Verdict::Drop);
        kt_assert!(is_tracked(net_ns_id, false) && !is_tracked(net_ns_id, true));
        kt_assert_eq!(original_dst(net_ns_id, UDP, SERVER, CLIENT), None);

        let mut packet = datagram(CLIENT, NAMED);
        let mut ctx = PktCtx::new_ipv4(HookPoint::PreRouting, "", "", &mut packet)
            .with_net_ns(net_ns_id)
            .with_conntrack(None);
        kt_assert_eq!(nf_dispatch(&mut ctx), Verdict::Accept);
        let Some(ct) = ctx.ct.take() else {
            return TestResult::Fail("the datagram is of no flow");
        };
        ct.set_reply(tuple_of(UDP, SERVER, CLIENT));
        let mut ctx = PktCtx::new_ipv4(HookPoint::LocalIn, "", "", &mut packet)
            .with_net_ns(net_ns_id)
            .with_conntrack(Some(ct));
        kt_assert_eq!(nf_dispatch(&mut ctx), Verdict::Accept);

        kt_assert_eq!(original_dst(net_ns_id, UDP, SERVER, CLIENT), Some(NAMED));
        kt_assert_eq!(original_dst(net_ns_id, UDP, CLIENT, NAMED), Some(NAMED));
        // Of another protocol, port or namespace there is none.
        kt_assert!(original_dst(net_ns_id, 6, SERVER, CLIENT).is_none());
        kt_assert!(original_dst(net_ns_id, UDP, (SERVER.0, 53), CLIENT).is_none());
        kt_assert!(original_dst(net_ns_id + 1, UDP, SERVER, CLIENT).is_none());
        TestResult::Pass
    }

    fn original_dst_is_where_the_first_packet_went() -> TestResult {
        const NS: u64 = 0x7566_7a01;
        let as_at_boot = || {
            namespace::remove(NS);
            crate::netfilter::__reset_all_for_test();
            filter::init_all_default_hooks();
        };
        as_at_boot();
        let result = a_redirected_flow(NS);
        as_at_boot();
        result
    }
    kernel_test_in!(
        "net/netfilter/conntrack",
        original_dst_is_where_the_first_packet_went
    );
}
