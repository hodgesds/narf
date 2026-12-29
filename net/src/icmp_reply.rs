// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/icmp.c`).

//! The answers to the ICMP messages that ask something: echo requests, extended ones and
//! timestamp requests (`icmp_echo`, `icmp_timestamp` and `icmp_reply` of Linux v7.4).

use narf_lib::sysctl::ipv4_net::{is_on, NetKey};

use crate::icmp_mib::{count, Count};
use crate::icmp_sock::{finish_output, raw, EchoRxMeta, EchoSendOpts};
use crate::iface;
use crate::ip_output::{self, IP_PMTUDISC_DONT};
use crate::netfilter::Verdict;
use crate::pkt::{
    ip_checksum, write_eth_header, write_ipv4_header, ETHERTYPE_IPV4, ETH_HDR_LEN, ICMP_ECHO_REPLY,
    IPV4_HDR_LEN, IP_PROTO_ICMP,
};
use crate::pkt_icmp_extra::ICMP_TIMESTAMP_REPLY;

/// The header of an ICMP message.
const HEADER: usize = 8;

/// A message that asks something, and where it came from.
#[derive(Debug)]
pub(crate) struct Question<'a> {
    pub(crate) net_ns_id: u64,
    pub(crate) src: [u8; 4],
    pub(crate) dst: [u8; 4],
    pub(crate) meta: &'a EchoRxMeta,
}

impl Question<'_> {
    /// `icmp_echo`: `message`, which has a whole header, comes back as it is, or with what
    /// it asks about a device.
    pub(crate) fn echo(&self, message: &[u8]) {
        // `net.ipv4.icmp_echo_ignore_all`, before anything is done for an answer.
        if is_on(self.net_ns_id, NetKey::IcmpEchoIgnoreAll) {
            return;
        }
        let Some((head, payload)) = message.split_first_chunk::<HEADER>() else {
            return;
        };
        let mut head = *head;
        if head[0] == crate::icmp_probe::REQUEST {
            let Some((code, state)) = crate::icmp_probe::answer(self.net_ns_id, message) else {
                return;
            };
            head[..2].copy_from_slice(&[crate::icmp_probe::REPLY, code]);
            head[7] = state;
        } else {
            head[0] = ICMP_ECHO_REPLY;
        }
        self.reply(&head, payload);
    }

    /// `icmp_timestamp`: when the sender asked, as `message` says, and when this host got it
    /// and answers.
    pub(crate) fn timestamp(&self, message: &[u8]) {
        let Some((head, asked)) = message.split_first_chunk::<HEADER>() else {
            return;
        };
        let Some(asked) = asked.first_chunk::<4>() else {
            count(self.net_ns_id, Count::InErrors);
            return;
        };
        let now = crate::ip_options::current_timestamp();
        let mut answer = [0; HEADER + 12];
        answer[..HEADER].copy_from_slice(head);
        answer[..2].copy_from_slice(&[ICMP_TIMESTAMP_REPLY, 0]);
        answer[8..12].copy_from_slice(asked);
        answer[12..16].copy_from_slice(&now);
        answer[16..20].copy_from_slice(&now);
        self.reply(&answer, &[]);
    }

    /// `icmp_reply`: `head`, an ICMP header whose checksum is made here, and `payload` go to
    /// who asked, if the limits allow it.
    fn reply(&self, head: &[u8], payload: &[u8]) {
        let (net_ns_id, asker, asked, meta) = (self.net_ns_id, self.src, self.dst, self.meta);
        let Some(options) = meta.options.echo(net_ns_id) else {
            return;
        };
        // The limit of the host first.
        let limited = crate::icmp_limit::allows(net_ns_id, head[0], head[1], false);
        let Some(limited) = limited else {
            return;
        };
        // `IP4_REPLY_MARK`.
        let mark = if meta.mark != 0 && is_on(net_ns_id, NetKey::FwmarkReflect) {
            meta.mark
        } else {
            0
        };
        // From the address that was asked, with the type of service of the request, and with
        // `fwmark_reflect` its mark.
        let own = Some(asked).filter(|ip| iface::is_local_addr_in(net_ns_id, *ip));
        let sent = EchoSendOpts {
            src: own,
            route_by: crate::route::RouteBy {
                tos: meta.tos,
                mark,
                ..Default::default()
            },
            ..Default::default()
        };
        // The first hop of a source route takes it.
        let first = options.first_hop().unwrap_or(asker);
        let Ok(route) = raw::route(net_ns_id, first, 0, false, &sent.flow(IP_PROTO_ICMP)) else {
            return;
        };
        let iface::Ipv4Egress {
            dev,
            nexthop,
            src,
            metrics,
        } = route;
        if !limited.allows(net_ns_id, first, &dev.name) {
            return;
        }
        // This runs in the RX path: an unresolved neighbour queues the reply rather than
        // waiting for it.
        let dst_mac = if dev.name == "lo" {
            Some(dev.mac)
        } else {
            crate::arp_cache::lookup(&dev.name, nexthop)
        };

        let icmp_len = head.len() + payload.len();
        let header = IPV4_HDR_LEN + options.len();
        let ip_total = header + icmp_len;
        // The socket that ICMP sends by has IP_PMTUDISC_DONT (`icmp_sk_init`): no DF, an ID
        // from `__ip_select_ident`, and fragments when the echoed payload exceeds the MTU.
        let (mtu, _) = ip_output::fragsize(net_ns_id, first, IP_PMTUDISC_DONT, dev.mtu, &metrics);
        let fits = ip_output::append_check(IP_PMTUDISC_DONT, mtu, options.len() + icmp_len).is_ok();
        let Some(wire_len) = u16::try_from(ip_total).ok().filter(|_| fits) else {
            count(net_ns_id, Count::OutErrors);
            return;
        };
        crate::icmp_mib::sent(net_ns_id, head[0]);
        let frame_len = ETH_HDR_LEN + ip_total;
        // A reply to a resolved neighbour that leaves whole is built straight in
        // a buffer of the zero-copy pool of the queue the driver picks.
        let mut frame = if dst_mac.is_some() && ip_total <= dev.mtu as usize {
            let id = u16::from_be_bytes([head[4], head[5]]);
            let probe = crate::rss::flow_probe_ipv4(dev.ipv4, first, IP_PROTO_ICMP, id, 0);
            dev.tx_buf(frame_len, &probe, iface::TxSkbInfo::default())
        } else {
            iface::TxBuf::mem(frame_len)
        };
        write_eth_header(
            &mut frame,
            dst_mac.unwrap_or([0u8; 6]),
            dev.mac,
            ETHERTYPE_IPV4,
        );
        let packet = &mut frame[ETH_HDR_LEN..];
        let reply_src = own.unwrap_or(src);
        write_ipv4_header(packet, wire_len, IP_PROTO_ICMP, reply_src, first);
        packet[1] = meta.tos;
        packet[8] = metrics.ttl(net_ns_id);
        let ip = &mut packet[..IPV4_HDR_LEN];
        ip_output::make_header(net_ns_id, ip, IP_PMTUDISC_DONT, mtu, None);
        options.write(&mut packet[..header], reply_src, asker);

        let icmp = &mut packet[header..ip_total];
        icmp[..head.len()].copy_from_slice(head);
        icmp[head.len()..].copy_from_slice(payload);
        icmp[2..4].fill(0);
        let sum = ip_checksum(icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());

        let packet = &mut frame[ETH_HDR_LEN..];
        let verdict = crate::tcp_stack::nf_tx_filter_in(net_ns_id, &dev.name, packet);
        if verdict != Verdict::Accept {
            if verdict == Verdict::Drop {
                // `ip_send_skb`.
                crate::ip_mib::count(net_ns_id, crate::ip_mib::Ip::OutDiscards);
            }
            frame.discard(&dev);
            return;
        }
        let info = iface::TxSkbInfo::default();
        let sent = finish_output(
            net_ns_id, frame, dev, nexthop, dst_mac, mtu, true, info, None,
        );
        let _ = crate::ip_mib::sent_or_discarded(net_ns_id, sent);
    }
}
