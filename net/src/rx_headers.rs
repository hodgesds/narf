// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/datagram.c (ip6_datagram_recv_specific_ctl),
// net/ipv6/exthdrs.c (ipv6_destopt_rcv, ipv6_rthdr_rcv), net/ipv6/reassembly.c
// (ip6_frag_queue, ipv6_frag_rcv).
// Linux kernel credits: see LICENSES.md.

//! What a received IPv6 packet has beside its addresses, traffic class and hop limit: the
//! flow label and the extension headers, which control messages show (RFC 3542, and
//! RFC 2292 before it). Of an IPv4 packet it is the options.
//!
//! The protocol handlers get the transport header alone. While they run for a packet, its
//! headers are in [`current`] of the CPU, as its hardware timestamp is
//! ([`crate::sock_tstamp::RxTstampScope`]).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;

use crate::ip_options::RxOptions;
use crate::ipv6::tx_headers::{flowinfo, TxHeaders};
use crate::pkt_ipv6::{
    IPV6_HDR_LEN, NEXT_HEADER_DESTINATION_OPTIONS, NEXT_HEADER_HBH, NEXT_HEADER_ROUTING,
};
use crate::sock_tstamp::Cmsg;

const NEXT_HEADER_AH: u8 = 51;

const SOL_IPV6: i32 = 41;
const IPV6_2292HOPOPTS: i32 = 3;
const IPV6_2292DSTOPTS: i32 = 4;
const IPV6_2292RTHDR: i32 = 5;
const IPV6_FLOWINFO: i32 = 11;
const IPV6_HOPOPTS: i32 = 54;
const IPV6_RTHDR: i32 = 57;
const IPV6_DSTOPTS: i32 = 59;

/// Which of the headers a socket asked for (`np->rxopt`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    pub flowinfo: bool,
    pub hop: bool,
    pub destination: bool,
    pub routing: bool,
    /// The options of RFC 2292.
    pub old_hop: bool,
    pub old_destination: bool,
    pub old_routing: bool,
}

/// The headers of a packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RxHeaders {
    /// `ip6_flowinfo`: the traffic class and the flow label.
    flowinfo: u32,
    /// The extension headers, and the protocol of the first one.
    chain: Option<(u8, Arc<[u8]>)>,
    /// `IP6CB(skb)->frag_max_size`, and that of `IPCB(skb)`: the length of the longest
    /// fragment that it came in, 0 for a packet that was whole.
    pub frag_max: u32,
    /// The options of an IPv4 header.
    pub options: RxOptions,
}

impl RxHeaders {
    const NONE: Self = Self {
        flowinfo: 0,
        chain: None,
        frag_max: 0,
        options: RxOptions::NONE,
    };

    /// Those of `packet`, whose transport header is at `transport`.
    #[must_use]
    pub fn of(packet: &[u8], transport: usize, frag_max: u32) -> Self {
        let word = packet.first_chunk::<4>();
        let first = packet.get(6).copied().unwrap_or(0);
        let chain = packet.get(IPV6_HDR_LEN..transport);
        Self {
            flowinfo: word.map_or(0, |word| u32::from_be_bytes(*word) & 0x0fff_ffff),
            chain: chain
                .filter(|chain| !chain.is_empty())
                .map(|chain| (first, Arc::from(chain))),
            frag_max,
            options: RxOptions::NONE,
        }
    }

    /// Those of an IPv4 packet whose longest fragment had the length `frag_max`, 0 for one
    /// that was whole, with `options`.
    #[must_use]
    pub fn of_ipv4(frag_max: u32, options: RxOptions) -> Self {
        Self {
            frag_max,
            options,
            ..Self::NONE
        }
    }

    /// Those of a packet of `protocol` that is sent with `headers` to `destination`.
    #[must_use]
    pub fn of_sent(
        headers: &TxHeaders,
        destination: &[u8; 16],
        protocol: u8,
        traffic_class: u8,
    ) -> Self {
        if headers.is_empty() {
            return Self {
                flowinfo: flowinfo(traffic_class, headers.flow_label),
                ..Self::NONE
            };
        }
        let packet = headers.whole(&[0; 16], destination, protocol, 0, traffic_class, &[]);
        Self::of(&packet, packet.len(), 0)
    }

    /// The flow label.
    #[must_use]
    pub fn flow_label(&self) -> u32 {
        self.flowinfo & crate::ipv6::tx_headers::FLOWLABEL_MASK
    }

    /// The length of the extension headers, which a receive queue holds with the packet.
    #[must_use]
    pub fn size(&self) -> usize {
        self.chain.as_ref().map_or(0, |(_, chain)| chain.len())
    }

    /// `ipv6_opt_accepted`: whether the packet has one of those that are `asked` for.
    #[must_use]
    pub fn has(&self, asked: &Asked) -> bool {
        (asked.flowinfo && self.flowinfo != 0)
            || self.each().any(|(protocol, _)| match protocol {
                NEXT_HEADER_HBH => asked.hop || asked.old_hop,
                NEXT_HEADER_DESTINATION_OPTIONS => asked.destination || asked.old_destination,
                NEXT_HEADER_ROUTING => asked.routing || asked.old_routing,
                _ => false,
            })
    }

    /// The extension headers with their protocols, in their order.
    fn each(&self) -> impl Iterator<Item = (u8, &[u8])> {
        let (mut protocol, mut rest): (u8, &[u8]) = match &self.chain {
            Some((first, chain)) => (*first, chain),
            None => (0, &[]),
        };
        core::iter::from_fn(move || {
            let [next, len, ..] = *rest else {
                return None;
            };
            let len = match protocol {
                NEXT_HEADER_AH => (usize::from(len) + 2) * 4,
                _ => (usize::from(len) + 1) * 8,
            };
            let header = rest.get(..len)?;
            rest = &rest[len..];
            Some((core::mem::replace(&mut protocol, next), header))
        })
    }

    /// The hop-by-hop options, which only the first header has.
    fn hop_by_hop(&self) -> Option<&[u8]> {
        self.each()
            .next()
            .filter(|(protocol, _)| *protocol == NEXT_HEADER_HBH)
            .map(|(_, header)| header)
    }

    /// `ip6_datagram_recv_specific_ctl`: the messages of RFC 3542 that are `asked` for,
    /// destination options and routing headers as they come.
    pub fn push_cmsgs(&self, records: &mut Vec<Cmsg>, asked: &Asked) {
        if asked.flowinfo && self.flowinfo != 0 {
            let word = self.flowinfo.to_be_bytes().to_vec();
            records.push((SOL_IPV6, IPV6_FLOWINFO, word));
        }
        if let Some(header) = self.hop_by_hop().filter(|_| asked.hop) {
            records.push((SOL_IPV6, IPV6_HOPOPTS, header.to_vec()));
        }
        for (protocol, header) in self.each() {
            let kind = match protocol {
                NEXT_HEADER_DESTINATION_OPTIONS if asked.destination => IPV6_DSTOPTS,
                NEXT_HEADER_ROUTING if asked.routing => IPV6_RTHDR,
                _ => continue,
            };
            records.push((SOL_IPV6, kind, header.to_vec()));
        }
    }

    /// The messages of RFC 2292 that are `asked` for: hop-by-hop options, the destination
    /// options ahead of the routing header, that, and those behind it.
    pub fn push_old_cmsgs(&self, records: &mut Vec<Cmsg>, asked: &Asked) {
        // `opt->dst0`, `opt->srcrt` and `opt->dst1`.
        let (mut before, mut routing, mut behind) = (None, None, None);
        for (protocol, header) in self.each() {
            match protocol {
                NEXT_HEADER_DESTINATION_OPTIONS => behind = Some(header),
                NEXT_HEADER_ROUTING => {
                    routing = Some(header);
                    before = behind.take();
                }
                _ => {}
            }
        }
        let found = [
            (asked.old_hop, IPV6_2292HOPOPTS, self.hop_by_hop()),
            (asked.old_destination, IPV6_2292DSTOPTS, before),
            (asked.old_routing, IPV6_2292RTHDR, routing),
            (asked.old_destination, IPV6_2292DSTOPTS, behind),
        ];
        for (asked, kind, header) in found {
            if let Some(header) = header.filter(|_| asked) {
                records.push((SOL_IPV6, kind, header.to_vec()));
            }
        }
    }
}

/// Those of the packet that each CPU runs the protocol handlers for.
static CURRENT: [IrqSafeSpinLock<RxHeaders>; MAX_CPUS] =
    [const { IrqSafeSpinLock::new(RxHeaders::NONE) }; MAX_CPUS];

/// While alive, this CPU runs the protocol handlers for a packet with these headers.
///
/// It is on the stack under all that they do, so it is small, and what makes and ends it is
/// out of line.
#[derive(Debug)]
pub struct RxHeadersScope {
    cpu: usize,
    /// Those of the packet whose handlers run already, if they are not [`RxHeaders::NONE`].
    before: Option<Box<RxHeaders>>,
}

impl RxHeadersScope {
    #[must_use]
    #[inline(never)]
    pub fn enter(headers: RxHeaders) -> Self {
        let cpu = current_cpu().min(MAX_CPUS - 1);
        let before = core::mem::replace(&mut *CURRENT[cpu].lock(), headers);
        let before = (before != RxHeaders::NONE).then(|| Box::new(before));
        Self { cpu, before }
    }

    /// For [`RxHeaders::of`].
    #[must_use]
    #[inline(never)]
    pub(crate) fn of(packet: &[u8], transport: usize, frag_max: u32) -> Self {
        Self::enter(RxHeaders::of(packet, transport, frag_max))
    }

    /// For the IPv4 `packet` from `src`, whose longest fragment had the length `frag_max`.
    #[must_use]
    #[inline(never)]
    pub(crate) fn of_ipv4(packet: &[u8], src: [u8; 4], frag_max: u32) -> Self {
        let options = RxOptions::new(src, crate::ip_options::of(packet));
        Self::enter(RxHeaders::of_ipv4(frag_max, options))
    }
}

impl Drop for RxHeadersScope {
    #[inline(never)]
    fn drop(&mut self) {
        let before = self.before.take().map_or(RxHeaders::NONE, |before| *before);
        let headers = core::mem::replace(&mut *CURRENT[self.cpu].lock(), before);
        // Freed without the lock.
        drop(headers);
    }
}

/// The headers of the packet that is being delivered on this CPU ([`RxHeadersScope`]).
#[must_use]
pub fn current() -> RxHeaders {
    let cpu = current_cpu().min(MAX_CPUS - 1);
    CURRENT[cpu].lock().clone()
}

/// Where the Fragment header of a packet is in `payload`, which begins with a header of
/// `protocol`: behind the headers that every fragment has. `None` for a packet without.
pub(crate) fn fragment_header_at(mut protocol: u8, payload: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        match protocol {
            crate::pkt_ipv6::NEXT_HEADER_FRAGMENT => return Some(at),
            NEXT_HEADER_HBH | NEXT_HEADER_DESTINATION_OPTIONS | NEXT_HEADER_ROUTING => {
                let header = payload.get(at..at + 2)?;
                protocol = header[0];
                at += (usize::from(header[1]) + 1) * 8;
            }
            _ => return None,
        }
    }
}

/// `before`, the headers ahead of a Fragment header, with `next` as the protocol of what
/// follows them (`ip6_frag_reasm`).
pub(crate) fn followed_by(mut before: Vec<u8>, next: u8) -> Vec<u8> {
    let (mut at, mut last) = (0, None);
    while let Some(len) = before.get(at + 1) {
        last = Some(at);
        at += (usize::from(*len) + 1) * 8;
    }
    if let Some(last) = last {
        before[last] = next;
    }
    before
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    const ALL: Asked = Asked {
        flowinfo: true,
        hop: true,
        destination: true,
        routing: true,
        old_hop: true,
        old_destination: true,
        old_routing: true,
    };

    /// Hop-by-hop options, destination options, a routing header and destination options,
    /// each with another last byte, behind an IPv6 header with a flow label.
    fn packet() -> Vec<u8> {
        let mut packet = Vec::from([0x6b, 0x81, 0x23, 0x45, 0, 0, NEXT_HEADER_HBH, 9]);
        packet.resize(IPV6_HDR_LEN, 0);
        let next = [
            NEXT_HEADER_DESTINATION_OPTIONS,
            NEXT_HEADER_ROUTING,
            NEXT_HEADER_DESTINATION_OPTIONS,
            17,
        ];
        for (n, next) in next.into_iter().enumerate() {
            packet.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, n as u8]);
        }
        packet
    }

    /// The type and the last byte of each message.
    fn told(records: &[Cmsg]) -> Vec<(i32, Option<u8>)> {
        let last = |data: &Vec<u8>| data.last().copied();
        records
            .iter()
            .map(|(_, kind, data)| (*kind, last(data)))
            .collect()
    }

    fn rx_headers_become_control_messages() -> TestResult {
        let packet = packet();
        let headers = RxHeaders::of(&packet, packet.len(), 0);
        let mut records = Vec::new();
        headers.push_cmsgs(&mut records, &Asked::default());
        headers.push_old_cmsgs(&mut records, &Asked::default());
        kt_assert!(records.is_empty());

        headers.push_cmsgs(&mut records, &ALL);
        let expected = [
            (IPV6_FLOWINFO, Some(0x45)),
            (IPV6_HOPOPTS, Some(0)),
            (IPV6_DSTOPTS, Some(1)),
            (IPV6_RTHDR, Some(2)),
            (IPV6_DSTOPTS, Some(3)),
        ];
        kt_assert_eq!(told(&records), expected);
        kt_assert_eq!(records[0].2, [0x0b, 0x81, 0x23, 0x45]);

        records.clear();
        headers.push_old_cmsgs(&mut records, &ALL);
        let expected = [
            (IPV6_2292HOPOPTS, Some(0)),
            (IPV6_2292DSTOPTS, Some(1)),
            (IPV6_2292RTHDR, Some(2)),
            (IPV6_2292DSTOPTS, Some(3)),
        ];
        kt_assert_eq!(told(&records), expected);

        // Options that no routing header follows are for the destination.
        let mut plain = packet[..IPV6_HDR_LEN + 8].to_vec();
        plain[..4].copy_from_slice(&[0x60, 0, 0, 0]);
        plain[6] = NEXT_HEADER_DESTINATION_OPTIONS;
        records.clear();
        RxHeaders::of(&plain, plain.len(), 0).push_cmsgs(&mut records, &ALL);
        kt_assert_eq!(told(&records), [(IPV6_DSTOPTS, Some(0))]);
        TestResult::Pass
    }
    kernel_test_in!("net/rx-headers", rx_headers_become_control_messages);

    fn rx_headers_are_of_the_packet_being_delivered() -> TestResult {
        let packet = packet();
        let headers = RxHeaders::of(&packet, packet.len(), 0);
        let before = current();
        {
            let _outer = RxHeadersScope::enter(headers.clone());
            kt_assert_eq!(current(), headers);
            {
                let _inner = RxHeadersScope::enter(RxHeaders::default());
                kt_assert_eq!(current(), RxHeaders::default());
            }
            kt_assert_eq!(current(), headers);
        }
        kt_assert_eq!(current(), before);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/rx-headers",
        rx_headers_are_of_the_packet_being_delivered
    );
}
