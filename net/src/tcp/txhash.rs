// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/sock.h (sk_set_txhash, sk_rethink_txhash),
// include/net/ipv6.h (ip6_make_flowlabel, ip6_ecmp_set_mp_hash), net/ipv6/ip6_output.c
// (ip6_autoflowlabel), net/ipv4/tcp_timer.c (tcp_write_timeout), net/ipv4/tcp_output.c
// (tcp_rtx_synack), net/ipv4/tcp_input.c (tcp_rcv_spurious_retrans) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The transmit hash of a connection: a random number that chooses between ways that are
//! equally good. Over IPv6 the flow label comes from it, by which routers share the packets
//! out, and the one of several equal routes. A connection that hears nothing takes another
//! number, and with it another way.

use super::core::Tcb;
use super::mib::Mib;
use super::recovery::CaState;
use crate::ip_output::get_random_u32;
use crate::ip_sysctl;
use crate::ipv6::tx_headers::FLOWLABEL_MASK;
use crate::pkt::ETHERTYPE_IPV6;

/// What a connection has of it.
#[derive(Clone, Copy, Debug)]
pub struct TxHash {
    /// `sk_txhash`, 0 for none.
    pub(crate) hash: u32,
    /// `timeout_rehash`: how often a timeout changed it.
    pub(super) timeouts: u32,
    /// The flow label of the segment that is handled now.
    pub(super) arrived: u32,
    /// `lrcv_flowlabel`: that of the last segment with data.
    last: u32,
    /// `np->flow_label` where the socket has the labels of its peer
    /// (`net.ipv6.flowlabel_reflect`), 0 for none.
    pub(super) reflected: u32,
}

impl Default for TxHash {
    /// `net_tx_rndhash`.
    fn default() -> Self {
        Self::of(get_random_u32().max(1))
    }
}

impl TxHash {
    /// That of a connection which begins with `hash`.
    pub(super) fn of(hash: u32) -> Self {
        Self {
            hash,
            timeouts: 0,
            arrived: 0,
            last: 0,
            reflected: 0,
        }
    }

    /// The same with another hash, before the first segment.
    pub(super) fn with_hash(self, hash: u32) -> Self {
        Self {
            reflected: self.reflected,
            ..Self::of(hash)
        }
    }

    /// `tcp_save_lrcv_flowlabel`: the segment that is handled now has data to keep.
    pub(super) fn keep_label(&mut self) {
        self.last = self.arrived;
    }
}

/// `np->flow_label`: the flow label that the segments of `t` have, 0 for the one that comes
/// from its hash.
pub(super) fn own_label(t: &Tcb) -> u32 {
    match t.txhash.reflected {
        0 => t.ip.flow_label,
        reflected => reflected,
    }
}

/// The socket of `t` has the flow labels of its peer: from now on that of the segment which
/// arrived with `label` (`tcp_v6_syn_recv_sock`, `tcp_v6_do_rcv`).
pub(super) fn reflect(t: &mut Tcb, label: u32) {
    if t.is_ipv6 && t.ip.reflects {
        t.txhash.reflected = label;
    }
}

/// `tcp_v6_send_reset`: the label of a reset with which the socket of `t` answers the segment
/// that is handled now, 0 for none of its own.
pub(super) fn answer_label(t: &Tcb) -> u32 {
    match t.ip.reflects {
        true => t.txhash.arrived,
        false => 0,
    }
}

/// `ip6_ecmp_set_mp_hash`: what a transmit hash of `hash` chooses a route by, 0 if there is
/// none.
pub(super) fn path(hash: u32) -> u32 {
    match hash {
        0 => 0,
        hash => (hash >> 1).max(1),
    }
}

/// `ip6_make_flowlabel`: the flow label of the IPv6 packet `packet` that a socket sends in
/// namespace `net_ns_id`. `own` is the label that the socket has for it, `auto` its
/// `IPV6_AUTOFLOWLABEL` if that was set, and `hash` its transmit hash. Without one, the
/// addresses and ports of the packet count.
pub(super) fn flow_label(
    net_ns_id: u64,
    own: u32,
    auto: Option<bool>,
    hash: u32,
    packet: &[u8],
) -> u32 {
    let own = own & FLOWLABEL_MASK;
    if own != 0 || !ip_sysctl::makes_flow_label(net_ns_id, auto) {
        return own;
    }
    let hash = match hash {
        0 => crate::rps::skb_get_hash_symmetric(packet, 0, ETHERTYPE_IPV6),
        hash => hash,
    };
    ip_sysctl::flow_label_of(net_ns_id, hash)
}

/// `__sk_rethink_txhash_reset_dst`: `t` takes another hash, unless `SO_TXREHASH` forbids it.
/// Its route is looked up again then.
fn rethink(t: &mut Tcb) -> bool {
    if t.txhash.hash == 0 || !t.ip.txrehash {
        return false;
    }
    t.txhash.hash = get_random_u32().max(1);
    if t.is_inet6() {
        t.loss.route_stale = true;
    }
    super::core::may_change_queue(t);
    true
}

/// `tcp_write_timeout`, `tcp_rtx_synack`: a timeout of `t`, which goes on. A SYN-ACK is only
/// sent another way.
pub(super) fn timed_out(t: &mut Tcb) {
    let request = super::ip_fields::is_request(t);
    if rethink(t) && !request {
        t.txhash.timeouts = t.txhash.timeouts.wrapping_add(1);
        super::mib::count(t, Mib::TimeoutRehash, 1);
    }
}

/// `tcp_rcv_spurious_retrans`: the segment that is handled now has only data that came
/// before. If its flow label is another one, the peer had a timeout, so our ACKs do not reach
/// it. Whether they go another way from now on.
pub(super) fn came_again(t: &mut Tcb) -> bool {
    let moved = t.is_ipv6 && t.txhash.arrived != t.txhash.last;
    let repath = t.loss.ca_state != CaState::Loss && moved && rethink(t);
    if repath {
        super::mib::count(t, Mib::DuplicateDataRehash, 1);
    }
    t.txhash.keep_label();
    repath
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::super::core::{__install_test_tcb, __with_tcb_mut, remove_tcb};
    use super::super::mib;
    use super::super::state_machine::TcpState;
    use super::*;

    /// `tcp_write_timeout`, `tcp_rtx_synack`: a timeout changes the hash and is counted, but
    /// not with `SO_TXREHASH` 0. The SYN-ACK of a request changes it uncounted.
    fn a_timeout_changes_the_transmit_hash() -> TestResult {
        let (here, there) = ([10, 0, 136, 1], [10, 0, 136, 2]);
        let id = __install_test_tcb(here, 40_431, there, 80, TcpState::Established);
        let before = mib::get(0, Mib::TimeoutRehash);
        let seen = __with_tcb_mut(id, |t| {
            // Whether three timeouts changed it, and what was counted so far.
            let time_out = |t: &mut Tcb| {
                let first = t.txhash.hash;
                let mut changed = false;
                for _ in 0..3 {
                    timed_out(t);
                    changed |= t.txhash.hash != first;
                }
                (changed, super::super::traffic::of(t).rehash)
            };
            let plain = time_out(t);
            t.ip.txrehash = false;
            let forbidden = time_out(t);
            t.ip.txrehash = true;
            (t.state, t.in_syn_queue) = (TcpState::SynReceived, true);
            let request = time_out(t);
            (t.state, t.in_syn_queue) = (TcpState::Established, false);
            (plain, forbidden, request)
        });
        let counted = mib::get(0, Mib::TimeoutRehash) - before;
        remove_tcb(id);
        kt_assert_eq!(seen, Some(((true, 3), (false, 3), (true, 3))));
        kt_assert_eq!(counted, 3);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/txhash", a_timeout_changes_the_transmit_hash);

    /// `netdev_pick_tx`: a connection keeps its transmit queue until its hash is another one
    /// and nothing of it is in the device (`skb->ooo_okay`).
    fn a_connection_leaves_its_queue_once_it_is_empty() -> TestResult {
        use super::super::core::{may_change_queue, TxBinding};
        use super::super::retransmit::OutSeg;
        use crate::txq::{TxAccount, TxQueue, TxQueueGeometry};
        let (here, there) = ([10, 0, 138, 1], [10, 0, 138, 2]);
        let id = __install_test_tcb(here, 40_433, there, 80, TcpState::Established);
        let seen = __with_tcb_mut(id, |t| {
            let queue = TxQueue::new(TxQueueGeometry {
                ring_len: 256,
                max_frame_descs: 20,
            });
            let account = TxAccount::new(id, queue);
            let in_device = account.charge(1000);
            t.tx_bind = Some(TxBinding {
                queue: 1,
                hash: t.txhash.hash,
                account,
                chosen_ns: 0,
            });
            t.retx_queue.push_back(OutSeg {
                seq: t.snd_una,
                len: 1000,
                seglen: 1000,
                sent_at_cycles: narf_scheduler::narf_time::now_cycles(),
                spread_cycles: 0,
                retransmitted: false,
                lost: false,
                resent: false,
                sacked: false,
                flags: 0,
                delivered: 0,
                mark: Default::default(),
            });
            let mut stays = [false; 3];
            may_change_queue(t);
            stays[0] = t.tx_bind.is_some();
            // Another hash asks for another queue.
            rethink(t);
            stays[1] = t.tx_bind.is_some();
            drop(in_device);
            may_change_queue(t);
            stays[2] = t.tx_bind.is_some();
            stays
        });
        remove_tcb(id);
        kt_assert_eq!(seen, Some([true, true, false]));
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/txhash",
        a_connection_leaves_its_queue_once_it_is_empty
    );

    /// `tcp_rcv_spurious_retrans`: data that came before changes the hash if its flow label
    /// is not that of the last data, but not while a timeout of our own is repaired, and not
    /// over IPv4.
    fn old_data_with_a_new_flow_label_changes_it() -> TestResult {
        let (here, there) = ([10, 0, 137, 1], [10, 0, 137, 2]);
        let id = __install_test_tcb(here, 40_432, there, 80, TcpState::Established);
        let before = mib::get(0, Mib::DuplicateDataRehash);
        let seen = __with_tcb_mut(id, |t| {
            t.txhash.arrived = 1;
            let over_ipv4 = came_again(t);
            t.is_ipv6 = true;
            t.txhash.arrived = 2;
            t.txhash.keep_label();
            let same = came_again(t);
            t.txhash.arrived = 3;
            let (other, again) = (came_again(t), came_again(t));
            t.txhash.arrived = 4;
            t.loss.ca_state = CaState::Loss;
            let in_loss = came_again(t);
            t.loss.ca_state = CaState::Open;
            t.is_ipv6 = false;
            ([over_ipv4, same, other, again, in_loss], t.loss.route_stale)
        });
        let counted = mib::get(0, Mib::DuplicateDataRehash) - before;
        remove_tcb(id);
        let Some((changed, route_stale)) = seen else {
            return TestResult::Fail("setup: no connection");
        };
        kt_assert_eq!(changed, [false, false, true, false, false]);
        kt_assert_eq!(counted, 1);
        kt_assert!(route_stale, "the route is not looked up again");
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/txhash", old_data_with_a_new_flow_label_changes_it);

    /// `ip6_make_flowlabel`: `net.ipv6.auto_flowlabels` and `IPV6_AUTOFLOWLABEL` say whether a
    /// packet that names no flow label gets one, and `flowlabel_state_ranges` which.
    fn a_flow_label_comes_from_the_hash() -> TestResult {
        use ip_sysctl::Key;
        const NET: u64 = 0xf10_1ab;
        const HASH: u32 = 0x1234_5678;
        let of = |own, auto| flow_label(NET, own, auto, HASH, &[]);
        let made = ip_sysctl::flow_label_of(NET, HASH);
        let mut found = alloc::vec::Vec::new();
        let start = (of(0, None), of(0x54321, None), of(0, Some(false)));
        for mode in ["0", "1", "2", "3"] {
            let stored = ip_sysctl::store(NET, Key::AutoFlowLabels, mode).is_ok();
            let asked = [None, Some(false), Some(true)];
            found.push((stored, asked.map(|auto| of(0, auto) == made)));
        }
        let beyond = ip_sysctl::store(NET, Key::AutoFlowLabels, "4");
        let _ = ip_sysctl::store(NET, Key::FlowLabelStateRanges, "1");
        let stateless = of(0, None);
        ip_sysctl::remove_namespace(NET);
        kt_assert!(made != 0 && made <= FLOWLABEL_MASK);
        kt_assert_eq!(start, (made, 0x54321, 0));
        kt_assert_eq!(
            found,
            [
                (true, [false; 3]),
                (true, [true, false, true]),
                (true, [false, false, true]),
                (true, [true; 3]),
            ]
        );
        kt_assert!(beyond.is_err(), "a mode that does not exist");
        kt_assert_eq!(stateless, made | 0x0008_0000);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/txhash", a_flow_label_comes_from_the_hash);
}
