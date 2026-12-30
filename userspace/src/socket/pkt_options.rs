// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_sockglue.c (do_ip_getsockopt), net/ipv6/ipv6_sockglue.c
// (do_ipv6_getsockopt), net/core/scm.c (put_cmsg).
// Linux kernel credits: see LICENSES.md.

//! `IP_PKTOPTIONS` and `IPV6_2292PKTOPTIONS`: what a stream socket says of the packets that
//! it received, as control messages in the buffer of getsockopt(2).

use core::net::{IpAddr, SocketAddr};

use narf_net::ipv6::tx_headers::TxHeaders;
use narf_net::rx_headers::RxHeaders;
use narf_net::sock_tstamp::Cmsg;
use narf_net::tcp::ip_fields::{Arrived, IpFields};
use narf_net::tcp::pkt_options::{packets_of, Packets};

use super::original_dst::{place4, place6};
use super::*;

/// `LOOPBACK4_IPV6`: the IPv4 address of a socket with an IPv6 one.
const LOOPBACK4_IPV6: [u8; 4] = [127, 0, 0, 6];
const SOL_IP: i32 = 0;
const SOL_IPV6: i32 = 41;

/// `put_cmsg` for each of `records` into `buf`: how much of it they take. One that has not
/// enough room is cut.
fn put_all(buf: &mut [u8], records: &[Cmsg]) -> usize {
    const HEADER: usize = 16;
    let mut at = 0;
    for (level, kind, data) in records {
        let room = &mut buf[at..];
        if room.len() < HEADER {
            break;
        }
        let len = (HEADER + data.len()).min(room.len());
        room[..8].copy_from_slice(&(len as u64).to_ne_bytes());
        room[8..12].copy_from_slice(&level.to_ne_bytes());
        room[12..HEADER].copy_from_slice(&kind.to_ne_bytes());
        room[HEADER..len].copy_from_slice(&data[..len - HEADER]);
        at += (HEADER + data.len()).next_multiple_of(8).min(room.len());
    }
    at
}

/// What the end of a connection within the host that accepts it knows of the first segment,
/// which has the header `syn` and arrives on the device `ifindex`. `listener` is what the
/// listener says.
pub(super) fn of_accepted(
    net_ns_id: u64,
    OwnHeaders { ip: syn, extension }: &OwnHeaders,
    listener: &IpFields,
    to: SocketAddr,
    ifindex: u32,
) -> Packets {
    let hop_limit = || narf_lib::sysctl::ipv6::hop_limit(net_ns_id, "lo");
    let ttl = || narf_net::ip_sysctl::default_ttl(net_ns_id);
    let v6 = to.is_ipv6();
    let arrived = match v6 {
        true => Arrived {
            ttl: syn.hop_limit.unwrap_or_else(hop_limit),
            tos: syn.tclass,
            flow_label: syn.first_flow_label(net_ns_id),
            ..Arrived::on(ifindex)
        },
        false => Arrived {
            ttl: syn.ttl.unwrap_or_else(ttl),
            tos: syn.tos,
            ..Arrived::on(ifindex)
        },
    };
    let extension = extension.as_deref().filter(|_| v6);
    let sent = TxHeaders {
        flow_label: arrived.flow_label,
        ..extension.cloned().unwrap_or_default()
    };
    let peer = match to.ip() {
        IpAddr::V6(ip) => ip.octets(),
        IpAddr::V4(_) => [0; 16],
    };
    let headers = RxHeaders::of_sent(&sent, &peer, IPPROTO_TCP as u8, arrived.tos);
    let mut packets = Packets::of_syn(listener.wanted, v6, arrived, &headers);
    packets.open(v6, arrived);
    packets
}

impl SocketFile {
    fn packets(&self) -> Packets {
        let known = match self.kernel_tcb_id() {
            Some(id) => packets_of(id),
            None => self.packets_within_host.lock().clone(),
        };
        known.unwrap_or_default()
    }

    /// The address of this end, and of the other of a connection.
    fn addresses(&self) -> (Option<SockAddr>, Option<SockAddr>) {
        match self.both_ends() {
            Some((local, peer)) => (Some(local), Some(peer)),
            None => (self.local_addr(), None),
        }
    }

    /// `IP_PKTOPTIONS`. A connection over IPv6 says what its socket began with.
    pub(super) fn ip_pktoptions(&self, buf: &mut [u8]) -> SocketOpResult {
        const IP_TOS: i32 = 1;
        const IP_TTL: i32 = 2;
        const IP_PKTINFO: i32 = 8;
        let asked = self.inet4_cmsg_options();
        let (local, _) = self.addresses();
        let four = local.as_ref().and_then(place4).map(|(ip, _)| ip);
        let six = local.as_ref().and_then(place6).map(|(ip, _)| ip);
        let (packets, local) = match (four, six) {
            (Some(ip), _) => (self.packets(), ip),
            (None, Some(ip)) if ip != [0; 16] => (Packets::default(), LOOPBACK4_IPV6),
            _ => (Packets::default(), [0; 4]),
        };
        let mut records = Vec::new();
        if asked.pktinfo {
            let index = packets.ifindex.to_ne_bytes();
            records.push((SOL_IP, IP_PKTINFO, [index, local, local].concat()));
        }
        if asked.recvttl {
            let ttl = i32::from(packets.ttl).to_ne_bytes().to_vec();
            records.push((SOL_IP, IP_TTL, ttl));
        }
        if asked.recvtos {
            let tos = i32::from(packets.tos).to_ne_bytes().to_vec();
            records.push((SOL_IP, IP_TOS, tos));
        }
        SocketOpResult::OptValue {
            n: put_all(buf, &records),
        }
    }

    /// `IPV6_2292PKTOPTIONS`: the messages of the packet that the connection keeps, else
    /// those of the values that it noted.
    pub(super) fn ipv6_pktoptions(&self, buf: &mut [u8]) -> SocketOpResult {
        const IPV6_2292PKTINFO: i32 = 2;
        const IPV6_2292HOPLIMIT: i32 = 8;
        const IPV6_FLOWINFO: i32 = 11;
        const IPV6_PKTINFO: i32 = 50;
        const IPV6_HOPLIMIT: i32 = 52;
        const IPV6_TCLASS: i32 = 67;
        let asked = self.inet6_cmsg_options();
        let packets = self.packets();
        let (local, peer) = self.addresses();
        let mut records = Vec::new();
        if let Some(kept) = &packets.kept {
            let (destination, dport) = local.as_ref().and_then(place6).unwrap_or_default();
            let rx = Inet6RecvAncillary {
                destination,
                dport,
                ifindex: kept.ifindex,
                hop_limit: i32::from(kept.hop_limit),
                traffic_class: kept.traffic_class,
                headers: kept.headers.clone(),
                ..Default::default()
            };
            push_ip6_cmsgs(&mut records, &rx, asked);
        } else {
            let (address, ifindex) = match packets.ifindex {
                0 => self.options.lock().ext.ipv6_sticky_pktinfo,
                // `sk_v6_daddr`.
                ifindex => {
                    let peer = peer.as_ref();
                    let four = peer.and_then(place4).map(|(ip, _)| u32::from_be_bytes(ip));
                    let six = peer.and_then(place6).map(|(ip, _)| ip);
                    let mapped = four.map(inet6_dgram::v4_mapped);
                    (six.or(mapped).unwrap_or_default(), ifindex)
                }
            };
            let info = || [&address[..], &ifindex.to_ne_bytes()].concat();
            let hops = || i32::from(packets.ttl).to_ne_bytes().to_vec();
            let class = || (packets.flowinfo >> 20) as i32;
            let all = [
                (asked.pktinfo, IPV6_PKTINFO, info()),
                (asked.hoplimit, IPV6_HOPLIMIT, hops()),
                (asked.tclass, IPV6_TCLASS, class().to_ne_bytes().to_vec()),
                (asked.old_pktinfo, IPV6_2292PKTINFO, info()),
                (asked.old_hoplimit, IPV6_2292HOPLIMIT, hops()),
                (
                    asked.headers.flowinfo,
                    IPV6_FLOWINFO,
                    packets.flowinfo.to_be_bytes().to_vec(),
                ),
            ];
            let wanted = all.into_iter().filter(|(asked, ..)| *asked);
            records.extend(wanted.map(|(_, kind, data)| (SOL_IPV6, kind, data)));
        }
        SocketOpResult::OptValue {
            n: put_all(buf, &records),
        }
    }
}
