// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_output.c (__ip_queue_xmit,
// ip_build_and_send_pkt, ip_send_unicast_reply), net/ipv6/ip6_output.c
// (ip6_xmit), net/ipv4/tcp_ipv4.c, net/ipv6/tcp_ipv6.c.
// Linux kernel credits: see LICENSES.md.

//! What a socket says for the IP headers of its segments, and what it asks of
//! those of the segments that arrive.
//!
//! The frame builders of [`super::core`] write a header as for a socket that says
//! nothing. [`stamp`] puts in what differs.

use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::core::{conn_index6_on, conn_index_on, conn_key, Tcb};
use super::mib::{self, Mib};
use super::pmtu::of_route;
use super::state_machine::TcpState;
use super::txhash;
use crate::ip_output::IP_PMTUDISC_WANT;
use crate::ip_sysctl::{self, Key};
use crate::ipv6::tx_headers::flowinfo;
use crate::pkt::{set_ipv4_checksum, ETH_HDR_LEN, IPV4_HDR_LEN};
use crate::pkt_ipv6::IPV6_HDR_LEN;
use crate::pkt_tcp::FLAG_SYN;
use crate::route::metrics::PacketMetrics;

/// `INET_ECN_MASK`.
pub(super) const ECN_MASK: u8 = 3;

/// The options of a socket that are about IP headers. Those of IPv4 count for an
/// IPv4 connection, whatever the family of the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpFields {
    /// `inet->uc_ttl` (`IP_TTL`); `None` takes that of the route, or else
    /// `net.ipv4.ip_default_ttl`.
    pub ttl: Option<u8>,
    /// `inet->tos` (`IP_TOS`).
    pub tos: u8,
    /// `inet->min_ttl` (`IP_MINTTL`).
    pub min_ttl: u8,
    /// `inet->pmtudisc` (`IP_MTU_DISCOVER`).
    pub pmtudisc: i32,
    /// `np->hop_limit` (`IPV6_UNICAST_HOPS`); `None` takes that of the route, or else of
    /// the device.
    pub hop_limit: Option<u8>,
    /// `np->tclass` (`IPV6_TCLASS`).
    pub tclass: u8,
    /// `np->min_hopcount` (`IPV6_MINHOPCOUNT`).
    pub min_hop_limit: u8,
    /// `np->flow_label`: that of the address which the socket was connected to
    /// (`IPV6_FLOWINFO_SEND`).
    pub flow_label: u32,
    /// `IPV6_AUTOFLOWLABEL`, once it was set: whether packets without a flow label get one of
    /// the transmit hash ([`super::txhash`]).
    pub auto_flow_label: Option<bool>,
    /// `REPFLOW`: the connections that the socket accepts have the flow labels of their peers.
    pub reflects: bool,
    /// `sk_txrehash` (`SO_TXREHASH`): whether a timeout changes the transmit hash.
    pub txrehash: bool,
    /// `IP_RECVERR` and `IPV6_RECVERR`: the socket hears of ICMP errors at once.
    pub recverr: bool,
    pub recverr6: bool,
    /// What an AF_INET6 socket asked to know of the packets.
    pub wanted: super::pkt_options::Wanted,
}

impl Default for IpFields {
    fn default() -> Self {
        Self {
            ttl: None,
            tos: 0,
            min_ttl: 0,
            pmtudisc: IP_PMTUDISC_WANT,
            hop_limit: None,
            tclass: 0,
            min_hop_limit: 0,
            flow_label: 0,
            auto_flow_label: None,
            reflects: false,
            txrehash: true,
            recverr: false,
            recverr6: false,
            wanted: Default::default(),
        }
    }
}

impl IpFields {
    /// Those of a connection that a listener with these takes, from the SYN whose
    /// type of service, or traffic class with `v6`, was `tos`
    /// (`tcp_v4_syn_recv_sock`, `tcp_v6_syn_recv_sock`).
    pub fn of_child(mut self, net_ns_id: u64, v6: bool, tos: u8) -> Self {
        if ip_sysctl::get(net_ns_id, Key::TcpReflectTos) != 0 {
            let own = if v6 { &mut self.tclass } else { &mut self.tos };
            *own = (tos & !ECN_MASK) | (*own & ECN_MASK);
        }
        self.flow_label = 0;
        self
    }

    /// Those of the reset that a SYN with these gets for an answer.
    pub(super) fn of_reset(self) -> Self {
        Self {
            tos: self.tos & !ECN_MASK,
            tclass: self.tclass & !ECN_MASK,
            ..Self::default()
        }
    }

    /// The TTL of a packet of namespace `net_ns_id` with these.
    fn ttl_in(&self, net_ns_id: u64) -> u8 {
        self.ttl
            .unwrap_or_else(|| ip_sysctl::default_ttl(net_ns_id))
    }

    /// The flow label of the IPv6 packet `packet` of a connection with the transmit hash
    /// `hash` and the flow label `own`, 0 for none.
    fn label(&self, net_ns_id: u64, own: u32, hash: u32, packet: &[u8]) -> u32 {
        txhash::flow_label(net_ns_id, own, self.auto_flow_label, hash, packet)
    }

    /// That of the first segment of a new connection in namespace `net_ns_id`.
    pub fn first_flow_label(&self, net_ns_id: u64) -> u32 {
        let hash = txhash::TxHash::default().hash;
        self.label(net_ns_id, self.flow_label, hash, &[])
    }

    /// Write them into the IP header of `packet`, one of a handshake in namespace
    /// `net_ns_id`.
    pub(super) fn write(&self, net_ns_id: u64, packet: &mut [u8]) {
        match packet.first().map(|byte| byte >> 4) {
            Some(6) => {
                let label = self.label(net_ns_id, self.flow_label, 0, packet);
                write6(packet, (self.tclass, label), self.hop_limit);
            }
            _ => write4(packet, self.tos, self.ttl_in(net_ns_id), true, 0),
        }
    }

    /// Whether a socket with these takes the segments of one of this host with
    /// `sender` (`IP_MINTTL`, `IPV6_MINHOPCOUNT`), over IPv6 with `v6`. A drop is
    /// counted.
    pub fn takes_from(&self, net_ns_id: u64, v6: bool, sender: &Self) -> bool {
        let takes = if v6 {
            let default = || crate::ipv6::conf::hop_limit(net_ns_id, "lo");
            sender.hop_limit.unwrap_or_else(default) >= self.min_hop_limit
        } else {
            sender.ttl_in(net_ns_id) >= self.min_ttl
        };
        if !takes {
            mib::add(net_ns_id, Mib::MinTtlDrop, 1);
        }
        takes
    }
}

/// How a segment arrived.
#[derive(Clone, Copy, Debug)]
pub struct Arrived {
    /// On which device; 0 when that is not known.
    pub dif: u32,
    /// Its TTL or hop limit.
    pub ttl: u8,
    /// Its type of service or traffic class.
    pub tos: u8,
    /// The flow label of a packet of IPv6.
    pub flow_label: u32,
    /// `skb->mark`.
    pub mark: u32,
}

impl Arrived {
    /// One on device `dif` of whose IP header nothing is known.
    pub fn on(dif: u32) -> Self {
        Self {
            dif,
            ttl: u8::MAX,
            tos: 0,
            flow_label: 0,
            mark: 0,
        }
    }

    /// `ip6_flowinfo`: the traffic class and the flow label.
    pub fn flowinfo(&self) -> u32 {
        flowinfo(self.tos, self.flow_label)
    }
}

/// `ip4_min_ttl`, `ip6_min_hopcount`: a socket has asked for a least TTL or hop
/// limit since the boot. Until then no segment is looked at for it.
static MINIMUM_ASKED: AtomicBool = AtomicBool::new(false);

/// Give connection or listener `t` the options `fields`.
pub(super) fn set(t: &mut Tcb, fields: IpFields) {
    if fields.min_ttl != 0 || fields.min_hop_limit != 0 {
        MINIMUM_ASKED.store(true, Ordering::Relaxed);
    }
    super::pkt_options::want(&fields.wanted);
    t.ip = fields;
}

/// Whether `arc` drops a segment that arrived with the TTL `ttl`, or with the hop
/// limit `ttl` over IPv6 (`v6`): it asks for more. Connections that a listener has not
/// opened yet ask for nothing, nor does what is left of one ([`super::tw`]).
pub(super) fn refuses(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, v6: bool, ttl: u8) -> bool {
    if !MINIMUM_ASKED.load(Ordering::Relaxed) {
        return false;
    }
    let t = arc.lock();
    let least = if v6 { t.ip.min_hop_limit } else { t.ip.min_ttl };
    if ttl >= least || is_request(&t) {
        return false;
    }
    mib::count(&t, Mib::MinTtlDrop, 1);
    true
}

/// [`refuses`] for an ICMP error about a segment from `local` to `peer` that arrived
/// on device `dif`; `ttl` is what the quoted header still has (`tcp_v4_err`).
pub(crate) fn refuses_error4(
    net_ns_id: u64,
    dif: u32,
    local: ([u8; 4], u16),
    peer: ([u8; 4], u16),
    ttl: u8,
) -> bool {
    MINIMUM_ASKED.load(Ordering::Relaxed)
        && conn_index_on(conn_key(net_ns_id, peer.0, peer.1, local.0, local.1), dif)
            .is_some_and(|arc| refuses(&arc, false, ttl))
}

/// [`refuses_error4`] for ICMPv6; `hop_limit` is that of the error itself
/// (`tcp_v6_err`).
pub(crate) fn refuses_error6(
    net_ns_id: u64,
    dif: u32,
    local: ([u8; 16], u16),
    peer: ([u8; 16], u16),
    hop_limit: u8,
) -> bool {
    MINIMUM_ASKED.load(Ordering::Relaxed)
        && conn_index6_on((net_ns_id, peer.0, peer.1, local.0, local.1), dif)
            .is_some_and(|arc| refuses(&arc, true, hop_limit))
}

/// Whether Linux has a request sock for `t` (TCP_NEW_SYN_RECV), not a full one.
pub(super) fn is_request(t: &Tcb) -> bool {
    t.state == TcpState::SynReceived && t.in_syn_queue
}

/// Write what the socket of `t` says into the IP header of its segment `frame`,
/// which has the TCP flags `flags`.
///
/// A request says nothing but the type of service: then, and with `answers`, for a
/// reset that a segment gets for an answer, the segment is one of the namespace's own
/// socket (`tcp_v4_send_ack`, `tcp_v4_send_reset`, `tcp_v6_send_response`).
pub(super) fn stamp(t: &Tcb, flags: u8, answers: bool, frame: &mut [u8]) {
    // One that could not be encrypted is empty.
    let Some(packet) = frame.get_mut(ETH_HDR_LEN..).filter(|p| !p.is_empty()) else {
        return;
    };
    let own = if t.is_ipv6 { t.ip.tclass } else { t.ip.tos };
    let syn = flags & FLAG_SYN != 0;
    if answers || (is_request(t) && !syn) {
        let label = if answers { txhash::answer_label(t) } else { 0 };
        let fields = (t.rcv_tos & !ECN_MASK, label, t.txhash.hash);
        stamp_answer(t.net_ns_id, fields, &of_route(t), packet);
        return;
    }
    if t.is_ipv6 {
        let hop_limit = t.ip.hop_limit.or_else(|| of_route(t).hop_limit());
        let own_label = txhash::own_label(t);
        let label = t.ip.label(t.net_ns_id, own_label, t.txhash.hash, packet);
        write6(packet, (own, label), hop_limit);
        return;
    }
    // `ip_build_and_send_pkt`: a SYN-ACK of a request is never fragmented and
    // needs no identification.
    let synack = syn && t.state != TcpState::SynSent && is_passive(t);
    let whole = synack || super::pmtu::dont_fragment(t);
    // `ip_select_ident_segs`.
    let id = if synack { 0 } else { take_ident(t, packet) };
    let ttl = t.ip.ttl.unwrap_or_else(|| of_route(t).ttl(t.net_ns_id));
    write4(packet, own, ttl, whole, id);
}

/// Whether `t` is the child of a listener. Where both ends connect to each other, the
/// SYN-ACK is a segment like any other (`tcp_send_synack`). A child that is answered with
/// a SYN cookie alone has no id.
fn is_passive(t: &Tcb) -> bool {
    t.parent_listener.is_some() || t.id == 0
}

/// The identification of the segment `packet`, or of the first of those that the
/// device makes of it: each has one of its own.
fn take_ident(t: &Tcb, packet: &[u8]) -> u16 {
    // `doff`.
    let tcp_header = packet
        .get(IPV4_HDR_LEN + 12)
        .map_or(0, |byte| usize::from(byte >> 4) * 4);
    let payload = packet.len().saturating_sub(IPV4_HDR_LEN + tcp_header) as u32;
    let segments = payload.div_ceil(t.cong.mss.max(1)).max(1);
    t.ip_id.fetch_add(segments as u16, Ordering::Relaxed)
}

/// The header of an answer that no socket of namespace `net_ns_id` sends, `packet`
/// being of either version: it has the type of service `tos`, the TTL of its route
/// `route`, and the rest as the builders left it. Over IPv6 it has the label `flow_label`, or
/// without one that of the transmit hash `hash`.
pub(super) fn stamp_answer(
    net_ns_id: u64,
    (tos, flow_label, hash): (u8, u32, u32),
    route: &PacketMetrics,
    packet: &mut [u8],
) {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => write4(packet, tos, route.ttl(net_ns_id), true, 0),
        Some(6) => {
            let label = txhash::flow_label(net_ns_id, flow_label, None, hash, packet);
            write6(packet, (tos, label), route.hop_limit());
        }
        _ => {}
    }
}

fn write4(packet: &mut [u8], tos: u8, ttl: u8, whole: bool, id: u16) {
    const IP_DF: u16 = 0x4000;
    let Some(header) = packet.get_mut(..IPV4_HDR_LEN) else {
        return;
    };
    header[1] = tos;
    header[4..6].copy_from_slice(&id.to_be_bytes());
    let frag_off = if whole { IP_DF } else { 0 };
    header[6..8].copy_from_slice(&frag_off.to_be_bytes());
    header[8] = ttl;
    set_ipv4_checksum(header);
}

fn write6(packet: &mut [u8], (tclass, flow_label): (u8, u32), hop_limit: Option<u8>) {
    let Some(header) = packet.get_mut(..IPV6_HDR_LEN) else {
        return;
    };
    let word = (6 << 28) | flowinfo(tclass, flow_label);
    header[..4].copy_from_slice(&word.to_be_bytes());
    if let Some(hop_limit) = hop_limit {
        header[7] = hop_limit;
    }
}
