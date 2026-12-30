// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/ipv6_sockglue.c (ipv6_update_options),
// net/ipv6/tcp_ipv6.c (tcp_v6_connect, tcp_v6_send_synack, tcp_v6_syn_recv_sock),
// net/ipv6/inet6_connection_sock.c (inet6_csk_xmit), net/ipv4/tcp_output.c
// (__tcp_mtu_to_mss) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The extension headers that an AF_INET6 socket has for its packets (`IPV6_HOPOPTS`,
//! `IPV6_RTHDRDSTOPTS`, `IPV6_RTHDR` and `IPV6_DSTOPTS`), on its connections.
//!
//! Every segment of a connection has them, but for a reset that answers a segment and an
//! ACK that a request or TIME-WAIT sends. They take the place of data in a segment. With a
//! routing header the packets go to the node that it names first. The connections of a
//! listener have its headers.

use alloc::sync::Arc;

use narf_lib::sync::{shared_arc, with_shared_alloc, IrqSafeSpinLock};
use narf_lib::tcb_arena::TcbArc;

use super::core::{dst_reset, lookup_tcb, path_mss, Tcb};
use super::state_machine::TcpState;
use crate::iface::NetIfaceSnapshot;
use crate::ipv6::tx_headers::TxHeaders;

/// Those of a connection or listener (`np->opt`).
#[derive(Clone, Debug, Default)]
pub struct ExtHeaders {
    headers: Option<Arc<TxHeaders>>,
    /// `icsk_ext_hdr_len`: what they take of each segment.
    len: u32,
}

impl ExtHeaders {
    /// Those of a new connection, which counts them.
    pub(super) fn new(headers: Option<Arc<TxHeaders>>) -> Self {
        let len = headers.as_ref().map_or(0, |headers| headers.len() as u32);
        Self { headers, len }
    }

    pub(super) fn get(&self) -> Option<Arc<TxHeaders>> {
        self.headers.clone()
    }

    /// What they take of each segment.
    pub(super) fn len(&self) -> u32 {
        self.len
    }

    fn same_as(&self, headers: Option<&TxHeaders>) -> bool {
        self.headers.as_deref() == headers
    }
}

/// A copy of `headers` for a connection, whose timers send with them too.
pub(super) fn shared(headers: &TxHeaders) -> Arc<TxHeaders> {
    shared_arc(with_shared_alloc(|| headers.clone()))
}

/// `fl6_update_dst`: the node that packets to `peer` with `headers` are routed to.
pub(super) fn first_hop(headers: Option<&TxHeaders>, peer: &[u8; 16]) -> [u8; 16] {
    headers.map_or(*peer, |headers| headers.first_hop(peer))
}

/// [`first_hop`] for the segments of `t`.
pub(super) fn routed_to(t: &Tcb) -> [u8; 16] {
    first_hop(t.ext_headers.headers.as_deref(), &t.remote_addr6)
}

/// Whether its segments go to another node than the peer first.
pub(super) fn lead_elsewhere(t: &Tcb) -> bool {
    t.is_ipv6 && routed_to(t) != t.remote_addr6
}

/// `gso_features_check`: a device that computes checksums or cuts a super-frame expects
/// the TCP header right behind that of IPv6. Where the segments of `t` have others between
/// them, `dev` does neither.
pub(super) fn limit_offloads(t: &Tcb, dev: &mut NetIfaceSnapshot) {
    let has_some = |headers: &Arc<TxHeaders>| !headers.is_empty();
    if t.is_ipv6 && t.ext_headers.headers.as_ref().is_some_and(has_some) {
        dev.offloads.tx_checksum = false;
        dev.offloads.max_tso_bytes = 0;
        dev.offloads.max_tso6_bytes = 0;
    }
}

/// `tcp_sync_mss`.
fn sync_mss(t: &mut Tcb) {
    let mss = path_mss(t);
    if mss != t.cong.mss {
        t.cong.set_mss(mss);
    }
}

/// `ipv6_update_options`: the socket of connection or listener `id` has `headers` now, for
/// every segment from the next one on.
///
/// An IPv4 connection of an AF_INET6 socket sends none and has less data in a segment, as in
/// Linux. So has one whose last header is taken away. A connection that a listener has
/// accepted counts them too, which Linux leaves out: its full segments would be longer than
/// the way takes, and none of them would arrive.
pub fn set(id: u32, headers: Option<&TxHeaders>) {
    let Some(arc) = lookup_tcb(id) else {
        return;
    };
    let routes_anew = {
        let mut t = arc.lock();
        if t.ext_headers.same_as(headers) {
            return;
        }
        let is_open = !matches!(t.state, TcpState::Listen | TcpState::Closed);
        if let Some(headers) = headers.filter(|_| is_open) {
            t.ext_headers.len = headers.len() as u32;
        }
        t.ext_headers.headers = headers.map(shared);
        if is_open {
            sync_mss(&mut t);
        }
        is_open && t.is_ipv6 && !t.unheard
    };
    if routes_anew {
        // `sk_dst_reset`. One that finds no route looks again with each segment.
        let _ = dst_reset(&arc);
    }
}

/// [`set`] for what a socket had before `id` was its connection or listener. An IPv4
/// connection begins without any.
pub fn begin(id: u32, headers: Option<&TxHeaders>) {
    if lookup_tcb(id).is_some_and(|arc| arc.lock().is_ipv6) {
        set(id, headers);
    }
}

/// Those that connection `id` has, for the socket that accept(2) makes.
pub fn of(id: u32) -> Option<Arc<TxHeaders>> {
    lookup_tcb(id)?.lock().ext_headers.get()
}

/// `tcp_v6_send_synack`, `tcp_v6_syn_recv_sock`: a SYN-ACK that is sent again, and a
/// connection that is opened, has the headers that its listener has by then.
pub(super) fn follow_listener(
    listener: &TcbArc<IrqSafeSpinLock<Tcb>>,
    child: &TcbArc<IrqSafeSpinLock<Tcb>>,
) {
    let (id, headers) = {
        let listener = listener.lock();
        (listener.id, listener.ext_headers.get())
    };
    let mut t = child.lock();
    let same = match (&t.ext_headers.headers, &headers) {
        (Some(own), Some(theirs)) => Arc::ptr_eq(own, theirs),
        (None, None) => true,
        _ => false,
    };
    if same || !t.is_ipv6 || t.parent_listener != Some(id) {
        return;
    }
    t.ext_headers = ExtHeaders::new(headers);
    sync_mss(&mut t);
    drop(t);
    let _ = dst_reset(child);
}
