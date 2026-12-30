// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_ipv4.c (tcp_v4_err), net/ipv6/tcp_ipv6.c
// (tcp_v6_err).
// Linux kernel credits: see LICENSES.md.

//! What a connection does with an ICMP error about one of its segments.

use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::core::{conn_index6_on, conn_index_on, conn_key, Tcb};
use super::ip_fields::is_request;
use super::state_machine::TcpState;
use crate::icmp_err::{tell_opening4, tell_opening6, ErrorRx, Quoted};
use crate::pkt::{IPV4_HDR_LEN, IP_PROTO_TCP};
use crate::pkt_ipv6::Ipv6Header;

/// What an error is worth to a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Worth {
    /// It says nothing: it is not about a segment on its way.
    Nothing,
    /// It ends the handshake.
    End,
    /// The socket hears of it, and the connection goes on: at once with IP_RECVERR, or
    /// IPV6_RECVERR over IPv6 (`sk_err`), else with a timeout (`sk_err_soft`).
    Told { at_once: bool },
}

/// Of an error about the segment `seq` of `t`; `hard` if it ends the handshake of a
/// connection that a listener has not opened yet (`tcp_req_err`).
pub(super) fn worth(t: &Tcb, seq: u32, hard: bool) -> Worth {
    // `between(seq, snd_una, snd_nxt)`.
    let on_its_way = t.snd_nxt.wrapping_sub(t.snd_una) >= seq.wrapping_sub(t.snd_una);
    match t.state {
        _ if !on_its_way => Worth::Nothing,
        TcpState::Closed | TcpState::TimeWait => Worth::Nothing,
        _ if is_request(t) && !hard => Worth::Nothing,
        TcpState::SynSent | TcpState::SynReceived => Worth::End,
        _ => Worth::Told {
            at_once: if t.is_ipv6 {
                t.ip.recverr6
            } else {
                t.ip.recverr
            },
        },
    }
}

/// The number of the connection whose handshake an error about the segment `seq` from
/// `local` to `peer` ends, if it is that of a socket. It arrived on the device `dif`.
pub(crate) fn opening4(
    net_ns_id: u64,
    dif: u32,
    local: ([u8; 4], u16),
    peer: ([u8; 4], u16),
    seq: u32,
) -> Option<u32> {
    let key = conn_key(net_ns_id, peer.0, peer.1, local.0, local.1);
    opening(&conn_index_on(key, dif)?, seq)
}

/// [`opening4`] over IPv6.
pub(crate) fn opening6(
    net_ns_id: u64,
    dif: u32,
    local: ([u8; 16], u16),
    peer: ([u8; 16], u16),
    seq: u32,
) -> Option<u32> {
    let key = (net_ns_id, peer.0, peer.1, local.0, local.1);
    opening(&conn_index6_on(key, dif)?, seq)
}

/// [`opening4`] of the connection `arc`.
pub(super) fn opening(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, seq: u32) -> Option<u32> {
    let t = arc.lock();
    (!is_request(&t) && worth(&t, seq, true) == Worth::End).then_some(t.id)
}

/// `ipv4_link_failure`, `ip6_link_failure`: nobody answers for the next hop of `packet`, a
/// segment of the connection `id`, which is being opened. This host tells itself that the
/// peer is unreachable.
pub(super) fn next_hop_failed(net_ns_id: u64, id: u32, packet: &[u8]) {
    /// `lo`.
    const IFINDEX: u32 = 1;
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= IPV4_HDR_LEN => {
            const DEST_UNREACH: u8 = 3;
            const HOST_UNREACH: u8 = 1;
            let address = |at: usize| [packet[at], packet[at + 1], packet[at + 2], packet[at + 3]];
            let local = address(12);
            let ttl = crate::ip_sysctl::default_ttl(net_ns_id);
            // `RT_TOS(iph->tos) | IPTOS_PREC_INTERNETCONTROL`.
            let tos = packet[1] & 0x1e | 0xc0;
            tell_opening4(
                id,
                &Quoted {
                    net_ns_id,
                    offender: local,
                    icmp_type: DEST_UNREACH,
                    icmp_code: HOST_UNREACH,
                    info: 0,
                    packet,
                    transport: usize::from(packet[0] & 0x0f) * 4,
                    protocol: IP_PROTO_TCP,
                    local,
                    peer: address(16),
                    rx: ErrorRx::now(local, IFINDEX, ttl, tos),
                },
            );
        }
        Some(6) => {
            const ADDR_UNREACH: u8 = 3;
            let Ok(header) = Ipv6Header::decode(packet) else {
                return;
            };
            let Some((_, transport, _)) = crate::ipv6::exthdrs::skip(packet) else {
                return;
            };
            tell_opening6(
                id,
                &Quoted {
                    net_ns_id,
                    offender: header.src_ip,
                    icmp_type: crate::pkt_ipv6::ICMPV6_DESTINATION_UNREACHABLE,
                    icmp_code: ADDR_UNREACH,
                    info: 0,
                    packet,
                    transport,
                    protocol: IP_PROTO_TCP,
                    local: header.src_ip,
                    peer: header.dst_ip,
                    rx: ErrorRx::now(
                        header.src_ip,
                        IFINDEX,
                        crate::ipv6::conf::hop_limit(net_ns_id, "lo"),
                        0,
                    ),
                },
            );
        }
        _ => {}
    }
}
