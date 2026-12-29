// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_ipv4.c (tcp_v4_syn_recv_sock), net/ipv6/tcp_ipv6.c
// (tcp_v6_do_rcv, tcp_v6_init_req, tcp_v6_syn_recv_sock, ipv6_opt_accepted).
// Linux kernel credits: see LICENSES.md.

//! What a connection keeps of the packets that its segments came in, for `IP_PKTOPTIONS`
//! and `IPV6_2292PKTOPTIONS`. A stream has no control messages of its own, so those two
//! options say what the last packet had.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::core::Tcb;
use super::ip_fields::Arrived;
use super::state_machine::TcpState;
use crate::rx_headers::{self, Asked, RxHeaders};

/// What an AF_INET6 socket asked to know of the packets that it receives (`np->rxopt`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// `IPV6_RECVPKTINFO`, `IPV6_2292PKTINFO`.
    pub info: bool,
    /// `IPV6_RECVHOPLIMIT`, `IPV6_2292HOPLIMIT`.
    pub hop_limit: bool,
    /// `IPV6_RECVTCLASS`.
    pub class: bool,
    pub headers: Asked,
}

impl Wanted {
    fn any(&self) -> bool {
        *self != Self::default()
    }
}

/// What a connection knows of the packets that its segments came in.
#[derive(Clone, Debug)]
pub struct Packets {
    /// `inet->mc_index`, `np->mcast_oif`: the device, 0 while there is none.
    pub ifindex: u32,
    /// `inet->mc_ttl`, `np->mcast_hops`: the TTL or the hop limit.
    pub ttl: u8,
    /// `inet->rcv_tos`: the type of service.
    pub tos: u8,
    /// `np->rcv_flowinfo`: the traffic class and the flow label.
    pub flowinfo: u32,
    /// `np->pktoptions`: a whole packet, if it had what the socket asked for.
    pub kept: Option<Box<Kept>>,
}

/// What is kept of a packet.
#[derive(Clone, Debug)]
pub struct Kept {
    pub ifindex: u32,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub headers: RxHeaders,
}

impl Default for Packets {
    /// Those of a connection that this host opens: what `inet_create` and `inet6_create`
    /// set for packets to a group.
    fn default() -> Self {
        Self {
            ifindex: 0,
            ttl: 1,
            tos: 0,
            flowinfo: 0,
            kept: None,
        }
    }
}

impl Packets {
    /// Those of a connection that a SYN asked for, which arrived as `rx` says, over IPv6
    /// with `v6`. A listener that wants to know keeps it (`tcp_v6_init_req`).
    pub fn of_syn(wanted: Wanted, v6: bool, rx: Arrived, headers: &RxHeaders) -> Self {
        let keep = v6 && (wanted.info || wanted.hop_limit || headers.has(&wanted.headers));
        Self {
            kept: keep.then(|| Box::new(Kept::of(rx, headers))),
            ..Self::default()
        }
    }

    /// The connection is opened by a segment that arrived as `rx` says
    /// (`tcp_v4_syn_recv_sock`, `tcp_v6_syn_recv_sock`).
    pub fn open(&mut self, v6: bool, rx: Arrived) {
        self.ifindex = rx.dif;
        self.ttl = rx.ttl;
        self.tos = rx.tos;
        self.flowinfo = if v6 { rx.flowinfo() } else { 0 };
    }
}

impl Kept {
    fn of(rx: Arrived, headers: &RxHeaders) -> Self {
        Self {
            ifindex: rx.dif,
            hop_limit: rx.ttl,
            traffic_class: rx.tos,
            headers: headers.clone(),
        }
    }
}

/// A socket has asked for something since the boot. Until then no segment is looked at.
static WANTED: AtomicBool = AtomicBool::new(false);

/// The socket of a connection or listener asked for `wanted`.
pub(super) fn want(wanted: &Wanted) {
    if wanted.any() {
        WANTED.store(true, Ordering::Relaxed);
    }
}

/// Whether segments are of use with the headers of their packets ([`rx_headers::current`]).
pub(crate) fn wanted() -> bool {
    WANTED.load(Ordering::Relaxed)
}

/// `ipv6_pktoptions` in `tcp_v6_do_rcv`: a segment that ends at `end`, of a packet of IPv6
/// that arrived as `rx` says, is processed. If it was the next one, the connection keeps
/// what its socket asked for. The segment that opens a connection for a listener is not
/// looked at (`tcp_child_process`).
pub(super) fn after_segment(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, end: u32, rx: Arrived) {
    let mut t = arc.lock();
    let gone = matches!(
        t.state,
        TcpState::Closed | TcpState::Listen | TcpState::TimeWait
    );
    let wanted = t.ip.wanted;
    if gone || end != t.rcv_nxt || !wanted.any() {
        return;
    }
    super::txhash::reflect(&mut t, rx.flow_label);
    if wanted.info {
        t.packets.ifindex = rx.dif;
    }
    if wanted.hop_limit {
        t.packets.ttl = rx.ttl;
    }
    if wanted.class || wanted.headers.flowinfo {
        t.packets.flowinfo = rx.flowinfo();
    }
    let headers = rx_headers::current();
    let keep = headers.has(&wanted.headers);
    t.packets.kept = keep.then(|| Box::new(Kept::of(rx, &headers)));
}

/// What connection `id` knows of its packets.
pub fn packets_of(id: u32) -> Option<Packets> {
    super::core::lookup_tcb(id).map(|arc| arc.lock().packets.clone())
}
