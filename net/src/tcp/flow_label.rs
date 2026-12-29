// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The flow labels of IPv6 segments (`ip6_xmit`, net/ipv6/ip6_output.c, `sk->sk_txhash` and
//! `np->repflow`, net/ipv6/tcp_ipv6.c of v6.17).
//!
//! The frame builders of [`super::core`] write a header without a label. [`stamp`] puts in
//! that of the connection: one that its peer chose, if the socket has the labels of its
//! peers, else one that is made up for the connection and stays the same until a segment
//! times out, since the path may be why.

use super::core::{lookup_tcb, Tcb};
use super::mib::{self, Mib};
use super::state_machine::TcpState;
use crate::ip_output::get_random_u32;
use crate::ipv6::flowlabel::{self, Auto, Reflect};
use crate::pkt::ETH_HDR_LEN;

/// What a socket says of the labels of its segments. A connection that a listener accepts
/// has that of the listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketLabel {
    /// `IPV6_AUTOFLOWLABEL`.
    pub auto: Auto,
    /// `np->repflow`: a connection that it accepts has the label of the SYN.
    pub reflects: bool,
    /// `SO_TXREHASH` is off: the label stays when a segment times out.
    pub keeps: bool,
    /// `np->flow_label` that `connect` named (`IPV6_FLOWINFO_SEND`), 0 for none.
    pub own: u32,
}

/// The labels of a connection.
#[derive(Clone, Copy, Debug)]
pub(super) struct ConnLabel {
    pub(super) socket: SocketLabel,
    /// `np->flow_label`, 0 for none.
    own: u32,
    /// The label of `np->rcv_flowinfo`: that of the SYN.
    peer: u32,
    /// `sk->sk_txhash`.
    hash: u32,
}

impl ConnLabel {
    /// `sk_set_txhash`.
    pub(super) fn new(socket: SocketLabel) -> Self {
        Self {
            socket,
            own: socket.own & flowlabel::MASK,
            peer: 0,
            hash: get_random_u32(),
        }
    }

    /// `tcp_v6_syn_recv_sock`: those of a connection by a SYN with `label`, which came to
    /// the listener with these.
    pub(super) fn of_child(&self, label: u32) -> Self {
        Self {
            own: if self.socket.reflects { label } else { 0 },
            peer: label,
            ..Self::new(self.socket)
        }
    }

    pub(super) fn own(&self) -> u32 {
        self.own
    }
}

/// How a segment came in by IPv6: on which device, or 0 where that is not known, and with
/// which flow label.
#[derive(Clone, Copy, Debug)]
pub struct Arrived6 {
    pub dif: u32,
    pub label: u32,
}

/// Connection or listener `id` has a socket that says `socket`.
pub fn set(id: u32, socket: SocketLabel) {
    let Some(arc) = lookup_tcb(id) else {
        return;
    };
    let mut t = arc.lock();
    if t.label6.socket.reflects && !socket.reflects {
        t.label6.own = 0;
    }
    t.label6.socket = socket;
}

/// `np->flow_label` and the label of `np->rcv_flowinfo` of connection `id`.
pub fn of(id: u32) -> Option<(u32, u32)> {
    let label = lookup_tcb(id)?.lock().label6;
    Some((label.own, label.peer))
}

/// `sk_rethink_txhash` in `tcp_write_timeout` and `tcp_rtx_synack`: a segment of `t` has timed
/// out.
pub(super) fn timed_out(t: &mut Tcb) {
    if t.label6.socket.keeps {
        return;
    }
    t.label6.hash = get_random_u32();
    let is_request = t.parent_listener.is_some() && t.state == TcpState::SynReceived;
    if !is_request {
        mib::count(t, Mib::TimeoutRehash, 1);
    }
}

/// Write the label into the IPv6 header of the segment `frame` of `t`, if it has none.
pub(super) fn stamp(t: &Tcb, frame: &mut [u8]) {
    let label = &t.label6;
    let packet = frame.get_mut(ETH_HDR_LEN..).unwrap_or_default();
    write(
        t.net_ns_id,
        label.own,
        label.socket.auto,
        label.hash,
        packet,
    );
}

/// `tcp_v6_send_reset`: [`stamp`] for a reset that no connection sends, with the label
/// `own` or one for its flow.
pub(super) fn stamp_reset(net_ns_id: u64, own: u32, packet: &mut [u8]) {
    let hash = flowlabel::hash_of_packet(packet);
    write(net_ns_id, own, Auto::Host, hash, packet);
}

/// The label of a reset for a segment with `label` that belongs to no socket.
pub(super) fn of_reset(net_ns_id: u64, label: u32) -> u32 {
    if flowlabel::reflects(net_ns_id, Reflect::TcpReset) {
        label
    } else {
        0
    }
}

fn write(net_ns_id: u64, own: u32, auto: Auto, hash: u32, packet: &mut [u8]) {
    let Some(word) = packet.first_chunk_mut::<4>().filter(|w| w[0] >> 4 == 6) else {
        return;
    };
    let flowinfo = u32::from_be_bytes(*word);
    if flowinfo & flowlabel::MASK == 0 {
        let label = flowlabel::make(net_ns_id, own, auto, || hash);
        *word = (flowinfo | label).to_be_bytes();
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use narf_kernel_test::TestResult;

    /// `sk_rethink_txhash`: a timeout gives a connection another label, unless
    /// `SO_TXREHASH` is off.
    fn a_timeout_changes_the_label() -> TestResult {
        /// Not a namespace any test creates.
        const NET: u64 = u64::MAX - 11;
        let (ours, peer) = ([1; 16], [2; 16]);
        let t = Tcb::new_active6(1, ours, 1, peer, 2, [0; 6], 0);
        let mut t = Box::new(t.with_net_ns(NET));
        let before = t.label6.hash;
        // One in four thousand million draws is the same.
        let mut others = 0;
        for _ in 0..3 {
            timed_out(&mut t);
            others += u32::from(t.label6.hash != before);
        }
        t.label6.socket.keeps = true;
        let kept = t.label6.hash;
        timed_out(&mut t);
        let counted = mib::get(NET, Mib::TimeoutRehash);
        let stays = t.label6.hash == kept;
        drop(t);
        mib::remove_namespace(NET);
        if others < 2 || counted != 3 {
            return TestResult::Fail("a timeout keeps the label");
        }
        if !stays {
            return TestResult::Fail("SO_TXREHASH does not keep the label");
        }
        TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/flow_label", a_timeout_changes_the_label);
}
