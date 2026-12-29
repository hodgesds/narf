// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The flow labels of IPv6 segments (`ip6_xmit`, net/ipv6/ip6_output.c, and `np->repflow`,
//! net/ipv6/tcp_ipv6.c of v7.4): that which the peer chose, if the socket has the labels of
//! its peers, or the one that a program named, else one that [`crate::ipv6::flowlabel`] makes
//! of the transmit hash ([`super::txhash`]).

use super::core::{lookup_tcb, Tcb};
use super::ip_fields::IpFields;
use crate::ipv6::flowlabel::{self, Auto, Reflect};

/// What a socket says of the labels of its segments. A connection that a listener accepts
/// has that of the listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketLabel {
    /// `IPV6_AUTOFLOWLABEL`.
    pub auto: Auto,
    /// `np->repflow`: a connection that it accepts has the label of the SYN.
    pub reflects: bool,
    /// `np->flow_label` that `connect` named (`IPV6_FLOWINFO_SEND`), 0 for none.
    pub own: u32,
}

/// The labels of a connection, besides what its socket says ([`IpFields::label`]).
#[derive(Clone, Copy, Debug)]
pub(super) struct ConnLabel {
    /// `np->flow_label`, 0 for none.
    own: u32,
    /// The label of `np->rcv_flowinfo`: that of the SYN.
    peer: u32,
}

impl ConnLabel {
    /// Those of a connection that a program opens.
    pub(super) fn new(socket: SocketLabel) -> Self {
        Self {
            own: socket.own & flowlabel::MASK,
            peer: 0,
        }
    }

    /// `tcp_v6_syn_recv_sock`: those of a connection by a SYN with `label`, which came to
    /// a listener whose socket says `listener`.
    pub(super) fn of_child(listener: SocketLabel, label: u32) -> Self {
        Self {
            own: if listener.reflects { label } else { 0 },
            peer: label,
        }
    }

    pub(super) fn own(&self) -> u32 {
        self.own
    }
}

/// The socket of `t` says `fields` from now on.
pub(super) fn set(t: &mut Tcb, fields: &IpFields) {
    if t.ip.label.reflects && !fields.label.reflects {
        t.label6.own = 0;
    }
}

/// `np->flow_label` and the label of `np->rcv_flowinfo` of connection `id`.
pub fn of(id: u32) -> Option<(u32, u32)> {
    let label = lookup_tcb(id)?.lock().label6;
    Some((label.own, label.peer))
}

/// `ip6_make_flowlabel`: the label of the segment `packet`, whole from its IPv6 header on, in
/// namespace `net_ns_id`. `own` is the label that it is to have, 0 for none, `auto` what its
/// socket says of others, and `hash` its transmit hash. Without one (0), its addresses and
/// ports count.
pub(super) fn make(net_ns_id: u64, own: u32, auto: Auto, hash: u32, packet: &[u8]) -> u32 {
    flowlabel::make(net_ns_id, own, auto, || match hash {
        0 => flowlabel::hash_of_packet(packet),
        hash => hash,
    })
}

/// The label of a reset for a segment with `label` that belongs to no socket.
pub(super) fn of_reset(net_ns_id: u64, label: u32) -> u32 {
    if flowlabel::reflects(net_ns_id, Reflect::TcpReset) {
        label
    } else {
        0
    }
}

/// That of a reset with which the socket of `t` answers the segment that came last.
pub(super) fn of_answer(t: &Tcb) -> u32 {
    if t.ip.label.reflects {
        t.txhash.arrived
    } else {
        0
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::boxed::Box;

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};

    use super::super::ip_fields;
    use super::*;
    use crate::pkt::ETH_HDR_LEN;
    use crate::pkt_ipv6::IPV6_HDR_LEN;
    use crate::pkt_tcp::FLAG_RST;

    /// `ip6_make_flowlabel`: `net.ipv6.auto_flowlabels` and `IPV6_AUTOFLOWLABEL` say whether a
    /// segment that names no flow label gets one, and `flowlabel_state_ranges` which. It comes
    /// of the transmit hash, or without one of the addresses and ports.
    fn a_flow_label_comes_from_the_hash() -> TestResult {
        const NET: u64 = 0x7636_0f1a;
        const HASH: u32 = 0x1234_5678;
        crate::create_network_namespace(NET);
        let of = |own, auto: Option<bool>| make(NET, own, auto.into(), HASH, &[]);
        let made = flowlabel::of_hash(NET, HASH);
        let start = (of(0, None), of(0x54321, None), of(0, Some(false)));
        let mut found = alloc::vec::Vec::new();
        for mode in 0..=3 {
            net6::set(NET, NetKey::AutoFlowlabels, mode);
            let asked = [None, Some(false), Some(true)];
            found.push(asked.map(|auto| of(0, auto) == made));
        }
        // Two segments of one flow, and one of another, without a transmit hash.
        let mut packet = [0x60; 60];
        let first = make(NET, 0, Auto::Host, 0, &packet);
        packet[50] = 1;
        let same = make(NET, 0, Auto::Host, 0, &packet);
        packet[41] = 1;
        let other = make(NET, 0, Auto::Host, 0, &packet);
        net6::set(NET, NetKey::FlowlabelStateRanges, 1);
        let stateless = of(0, None);
        crate::release_network_namespace(NET);
        kt_assert!(made != 0 && made <= flowlabel::MASK);
        kt_assert_eq!(start, (made, 0x54321, 0));
        kt_assert_eq!(
            found,
            [
                [false; 3],
                [true, false, true],
                [false, false, true],
                [true; 3],
            ]
        );
        kt_assert_eq!(first, same);
        kt_assert!(first != other, "two flows have one label");
        kt_assert_eq!(stateless, made | flowlabel::STATELESS);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/flow_label", a_flow_label_comes_from_the_hash);

    /// `tcp_v6_send_reset`: the reset with which a socket answers a segment has the label of
    /// that segment, if the socket has the labels of its peers.
    fn a_reset_has_the_label_of_a_reflecting_socket() -> TestResult {
        /// Not a namespace any test creates.
        const NET: u64 = u64::MAX - 11;
        const ASKED: u32 = 0x1_2345;
        let t = Tcb::new_active6(1, [1; 16], 1, [2; 16], 2, [0; 6], 0);
        let mut t = Box::new(t.with_net_ns(NET));
        t.txhash.arrived = ASKED;
        let label = |t: &Tcb| {
            let mut frame = [0; ETH_HDR_LEN + IPV6_HDR_LEN + 20];
            frame[ETH_HDR_LEN] = 0x60;
            ip_fields::stamp(t, FLAG_RST, true, &mut frame);
            let word = frame[ETH_HDR_LEN..].first_chunk::<4>();
            word.map_or(0, |word| u32::from_be_bytes(*word) & flowlabel::MASK)
        };
        let own = label(&t);
        t.ip.label.reflects = true;
        let reflected = label(&t);
        kt_assert_eq!(own, flowlabel::of_hash(NET, t.txhash.hash));
        kt_assert_eq!(reflected, ASKED);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/flow_label",
        a_reset_has_the_label_of_a_reflecting_socket
    );
}
