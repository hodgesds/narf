// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/datagram.c (ip6_datagram_recv_common_ctl,
// ip6_datagram_recv_specific_ctl, ipv6_recv_error), net/ipv4/ip_sockglue.c
// (ip_recv_error).
// Linux kernel credits: see LICENSES.md.

//! The control messages of a receive: those of `IPPROTO_IPV6`, and all that go with an
//! entry of the error queue.

use narf_net::sock_tstamp::{self as ts, Cmsg, RxSkbTstamp};

use super::*;

const SOL_IPV6: i32 = 41;

/// Adds what `ip_cmsg_recv` says of a packet that a socket asked for.
pub(crate) type IpCmsgs = fn(&mut Vec<Cmsg>, &Inet4RxInfo, Inet4CmsgOptions);

/// `__ipv6_addr_needs_scope_id`.
fn on_one_device(addr: &[u8; 16]) -> bool {
    match addr {
        [0xfe, scope, ..] => scope & 0xc0 == 0x80,
        [0xff, scope, ..] => matches!(scope & 0xf, 1 | 2),
        _ => false,
    }
}

/// `ip6_datagram_recv_common_ctl`, and for what came over IPv6
/// `ip6_datagram_recv_specific_ctl`: what `asked` wants of a packet.
pub(crate) fn push_ip6_cmsgs(
    records: &mut Vec<Cmsg>,
    rx: &Inet6RecvAncillary,
    asked: Inet6CmsgOptions,
) {
    const IPV6_2292PKTINFO: i32 = 2;
    const IPV6_2292HOPLIMIT: i32 = 8;
    const IPV6_PKTINFO: i32 = 50;
    const IPV6_HOPLIMIT: i32 = 52;
    const IPV6_TCLASS: i32 = 67;
    const IPV6_ORIGDSTADDR: i32 = 74;
    const IPV6_RECVFRAGSIZE: i32 = 77;
    let pktinfo = || {
        let mut payload = rx.destination.to_vec();
        payload.extend_from_slice(&rx.ifindex.to_ne_bytes());
        payload
    };
    if asked.pktinfo {
        records.push((SOL_IPV6, IPV6_PKTINFO, pktinfo()));
    }
    if rx.inet4.is_some() {
        return;
    }
    if asked.hoplimit {
        records.push((SOL_IPV6, IPV6_HOPLIMIT, rx.hop_limit.to_ne_bytes().to_vec()));
    }
    if asked.tclass {
        let class = i32::from(rx.traffic_class);
        records.push((SOL_IPV6, IPV6_TCLASS, class.to_ne_bytes().to_vec()));
    }
    rx.headers.push_cmsgs(records, &asked.headers);
    if asked.old_pktinfo {
        records.push((SOL_IPV6, IPV6_2292PKTINFO, pktinfo()));
    }
    if asked.old_hoplimit {
        let limit = rx.hop_limit.to_ne_bytes().to_vec();
        records.push((SOL_IPV6, IPV6_2292HOPLIMIT, limit));
    }
    rx.headers.push_old_cmsgs(records, &asked.headers);
    if asked.origdstaddr {
        let scope_id = match on_one_device(&rx.destination) {
            true => rx.ifindex,
            false => 0,
        };
        let mut sin6 = alloc::vec![0u8; 28];
        sin6[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        sin6[2..4].copy_from_slice(&rx.dport.to_be_bytes());
        sin6[8..24].copy_from_slice(&rx.destination);
        sin6[24..].copy_from_slice(&scope_id.to_ne_bytes());
        records.push((SOL_IPV6, IPV6_ORIGDSTADDR, sin6));
    }
    if asked.fragsize && rx.headers.frag_max != 0 {
        let size = (rx.headers.frag_max as i32).to_ne_bytes().to_vec();
        records.push((SOL_IPV6, IPV6_RECVFRAGSIZE, size));
    }
}

/// The port that `IP_ORIGDSTADDR` and `IPV6_ORIGDSTADDR` say of an ICMP error. They read
/// it behind what they take for the transport header, which here is what the entry
/// holds. There is no message for less than four bytes.
fn port_of(payload: &[u8]) -> Option<u16> {
    let port = payload.get(2..4)?;
    Some(u16::from_be_bytes([port[0], port[1]]))
}

impl SockOptExt {
    /// The extension headers and the flow label that `np->rxopt` asks for.
    pub(super) fn asked_headers(&self) -> narf_net::rx_headers::Asked {
        narf_net::rx_headers::Asked {
            flowinfo: self.ipv6_flowinfo,
            hop: self.ipv6_recvhopopts,
            destination: self.ipv6_recvdstopts,
            routing: self.ipv6_recvrthdr,
            old_hop: self.ipv6_2292hopopts,
            old_destination: self.ipv6_2292dstopts,
            old_routing: self.ipv6_2292rthdr,
        }
    }
}

impl SocketFile {
    /// `ip_recv_error` and `ipv6_recv_error`: the control messages of `entry`. The
    /// timestamps come first, then for an ICMP error what the socket asked for of the
    /// packet that it came in, and `IP_RECVERR` or `IPV6_RECVERR` last.
    pub(crate) fn recv_error_cmsgs(&self, entry: &ErrQueueEntry, ip_cmsgs: IpCmsgs) -> Vec<Cmsg> {
        let family = self.domain;
        let asked4 = self.inet4_cmsg_options();
        match entry {
            ErrQueueEntry::Tstamp(skb) if family == AF_INET6 => {
                self.ipv6_recv_error_tstamp_cmsgs(skb, |rx, records| ip_cmsgs(records, rx, asked4))
            }
            ErrQueueEntry::Tstamp(skb) => {
                self.ip_recv_error_tstamp_cmsgs(skb, |rx, records| ip_cmsgs(records, rx, asked4))
            }
            ErrQueueEntry::PathMtu(info) => {
                let mut records = self.error_tstamps(0, None);
                records.push(info.cmsg());
                records
            }
            ErrQueueEntry::Ext(error) => {
                let mut records = self.error_tstamps(error.rx.tstamp_ns, error.rx.hwtstamp_ns);
                if error.origin == SO_EE_ORIGIN_ICMP {
                    let port = port_of(&error.payload);
                    let rx = Inet4RxInfo {
                        dst: u32::from_be_bytes(error.rx.dst),
                        dport: port.unwrap_or(0),
                        ifindex: error.rx.ifindex,
                        spec_dst: 0,
                        ttl: error.rx.ttl,
                        tos: error.rx.tos,
                        options: Default::default(),
                        gso_size: 0,
                        tstamp_ns: 0,
                        hwtstamp_ns: None,
                        pkt_len: 0,
                        frag_max: 0,
                        dropcount: 0,
                    };
                    if family == AF_INET6 {
                        let mapped = Inet6RecvAncillary {
                            destination: inet6_dgram::v4_mapped(rx.dst),
                            ifindex: rx.ifindex,
                            inet4: Some(rx),
                            ..Default::default()
                        };
                        push_ip6_cmsgs(&mut records, &mapped, self.inet6_cmsg_options());
                    }
                    let asked = Inet4CmsgOptions {
                        origdstaddr: asked4.origdstaddr && port.is_some(),
                        ..asked4
                    };
                    ip_cmsgs(&mut records, &rx, asked);
                }
                records.push(error.cmsg(family));
                records
            }
            ErrQueueEntry::Ext6(error) => {
                let mut records = self.error_tstamps(error.rx.tstamp_ns, error.rx.hwtstamp_ns);
                if error.origin == SO_EE_ORIGIN_ICMP6 {
                    let port = port_of(&error.payload);
                    let mut asked = self.inet6_cmsg_options();
                    asked.origdstaddr &= port.is_some();
                    let rx = Inet6RecvAncillary {
                        destination: error.rx.dst,
                        dport: port.unwrap_or(0),
                        ifindex: error.rx.ifindex,
                        hop_limit: i32::from(error.rx.ttl),
                        traffic_class: error.rx.tos,
                        headers: error.headers.clone(),
                        ..Default::default()
                    };
                    push_ip6_cmsgs(&mut records, &rx, asked);
                }
                records.push(error.cmsg());
                records
            }
        }
    }

    /// `sock_recv_timestamp` for an ICMP or a local error.
    fn error_tstamps(&self, tstamp_ns: i64, hwtstamp_ns: Option<u64>) -> Vec<Cmsg> {
        let stamps = RxSkbTstamp {
            tstamp_ns,
            hwtstamp_ns,
            err_queue: true,
            opt_stats: false,
            pktinfo: None,
        };
        let flags = self.sock_tstamp().tsflags();
        ts::sock_recv_timestamp(self.rcv_ts_mode(), flags, &stamps, &[])
    }
}
