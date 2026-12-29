// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ping.c (ping_rcv), net/ipv6/ping.c, net/ipv6/icmp.c
// (icmpv6_echo_reply).
// Linux kernel credits: see LICENSES.md.

//! What ping sockets receive over IPv6, and ICMPv6 messages that stay within this host.
//! Neither the ends of `lo` nor a copy of what goes to a group pass a device, so the
//! sender hands them to the receiving side here, through the netfilter hooks.

extern crate alloc;

use alloc::vec::Vec;

use super::flowlabel::{self, Auto};
use super::icmp6_sock::{self, Icmp6Rx};
use super::tx_headers::TxHeaders;
use crate::icmp_sock::{EchoReply, ReplyIp};
use crate::ipv6_stack::{icmp6_checksum, passes_loopback, Icmp6SendError};
use crate::pkt_ipv6::{ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST, NEXT_HEADER_ICMPV6};
use crate::rx_headers::{RxHeaders, RxHeadersScope};

/// `ICMPV6_EXT_ECHO_REQUEST`, `ICMPV6_EXT_ECHO_REPLY` (RFC 8335).
const EXT_ECHO_REQUEST: u8 = 160;
const EXT_ECHO_REPLY: u8 = 161;
const ECHO_HDR_LEN: usize = 8;

/// `ping_supported`: the messages that a ping socket sends.
#[must_use]
pub fn supported(icmp_type: u8, icmp_code: u8) -> bool {
    matches!(icmp_type, ICMPV6_ECHO_REQUEST | EXT_ECHO_REQUEST) && icmp_code == 0
}

/// `ping_rcv`: queue the message on the ping socket with its identifier, if it is a reply.
pub(super) fn received(net_ns_id: u64, rx: &Icmp6Rx, message: &[u8]) {
    let [ICMPV6_ECHO_REPLY | EXT_ECHO_REPLY, _, _, _, high, low, _, _, ..] = message else {
        return;
    };
    let identifier = u16::from_be_bytes([*high, *low]);
    let sock = crate::ping_table::lookup(net_ns_id, true, identifier, rx.dst, rx.ifindex);
    if let Some(sock) = sock {
        sock.queue(EchoReply {
            message: message.to_vec(),
            ip: ReplyIp::V6(*rx),
            headers: crate::rx_headers::current(),
        });
    }
}

/// `ip6_rcv_core`: the device that what comes to `addr`, an address of this host, through
/// `lo` is said to arrive on: the one that has the address (`ip6_dst_idev`).
fn arrival_ifindex(net_ns_id: u64, addr: &[u8; 16]) -> u32 {
    super::addrs::snapshot_in(net_ns_id)
        .into_iter()
        .find(|at| at.addr == *addr && at.ifindex != 0)
        .map_or(crate::iface::LOOPBACK_IFINDEX, |at| at.ifindex)
}

/// Where an ICMPv6 message has its checksum.
pub const CHECKSUM_AT: usize = 2;

/// `message` with the checksum for `rx` at the offset `at`, if the kernel gives it one.
fn stamped(rx: &Icmp6Rx, message: &[u8], at: Option<usize>) -> Vec<u8> {
    let mut message = message.to_vec();
    let Some(field) = at.map(|at| at..at + 2) else {
        return message;
    };
    if message.len() >= field.end {
        message[field.clone()].fill(0);
        let sum = icmp6_checksum(rx.src, rx.dst, &message);
        message[field].copy_from_slice(&sum.to_be_bytes());
    }
    message
}

/// Take `message`, which has its checksum, out of `device` and in again, and give it to the
/// sockets that it is for. An Echo Request is answered. An error is that of the sender.
fn deliver(
    net_ns_id: u64,
    device: &str,
    rx: &Icmp6Rx,
    headers: &TxHeaders,
    message: Vec<u8>,
) -> Result<(), Icmp6SendError> {
    if headers.len() + message.len() > usize::from(u16::MAX) {
        return Err(Icmp6SendError::MessageTooLong);
    }
    let sum_is_right = icmp6_checksum(rx.src, rx.dst, &message) == 0;
    if crate::netfilter::filter::meets_ipv6(net_ns_id) {
        let class = (rx.flowinfo >> 20) as u8;
        let (src, dst) = (&rx.src, &rx.dst);
        let packet = headers.whole(src, dst, NEXT_HEADER_ICMPV6, rx.hop_limit, class, &message);
        match passes_loopback(net_ns_id, device, &packet) {
            Some(true) => {}
            // Dropped on its way in, which the sender does not see.
            Some(false) => return Ok(()),
            None => return Err(Icmp6SendError::NotPermitted),
        }
    }
    {
        let class = (rx.flowinfo >> 20) as u8;
        let headers = RxHeaders::of_sent(headers, &rx.dst, NEXT_HEADER_ICMPV6, class);
        let _headers = RxHeadersScope::enter(headers);
        match sum_is_right {
            true => icmp6_sock::deliver(net_ns_id, rx, &message),
            false => icmp6_sock::deliver_damaged(net_ns_id, rx, &message),
        }
    }
    if sum_is_right && message.len() >= ECHO_HDR_LEN && message[0] == ICMPV6_ECHO_REQUEST {
        answer(net_ns_id, device, rx, message);
    }
    Ok(())
}

/// `icmpv6_echo_reply` to an address of this host.
fn answer(net_ns_id: u64, device: &str, asked: &Icmp6Rx, mut message: Vec<u8>) {
    // A group is no source.
    let source = if asked.dst[0] == 0xff {
        super::addrs::source_for(net_ns_id, device, &asked.src)
    } else {
        Some(asked.dst)
    };
    let Some(src) = source else {
        return;
    };
    let headers = flowlabel::labelled(
        net_ns_id,
        &flowlabel::echo_reply(net_ns_id, asked.flowinfo),
        Auto::Host,
        (&src, &asked.src),
        NEXT_HEADER_ICMPV6,
        (0, 0),
    );
    let rx = Icmp6Rx {
        ifindex: arrival_ifindex(net_ns_id, &asked.src),
        hop_limit: super::conf::hop_limit(net_ns_id, "lo"),
        // With the traffic class of the request.
        flowinfo: (asked.flowinfo & 0x0ff0_0000) | headers.flow_label,
        ..Icmp6Rx::between(src, asked.src)
    };
    (message[0], message[1]) = (ICMPV6_ECHO_REPLY, 0);
    let message = stamped(&rx, &message, Some(CHECKSUM_AT));
    let _ = deliver(net_ns_id, "lo", &rx, &headers, message);
}

/// How an ICMPv6 message leaves that stays within the host.
#[derive(Clone, Copy, Debug)]
pub struct Within<'a> {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    /// The scope of `dst` where it is a link-local address, else 0.
    pub scope_id: u32,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub headers: &'a TxHeaders,
    /// Where the kernel puts the checksum, [`CHECKSUM_AT`] unless a raw socket has another
    /// `IPV6_CHECKSUM`.
    pub checksum: Option<usize>,
}

impl Within<'_> {
    /// Its headers with the flow label that it leaves with in namespace `net_ns_id`, where the
    /// socket says `auto`.
    #[must_use]
    pub fn labelled(&self, net_ns_id: u64, auto: Auto) -> TxHeaders {
        let ends = (&self.src, &self.dst);
        flowlabel::labelled(
            net_ns_id,
            self.headers,
            auto,
            ends,
            NEXT_HEADER_ICMPV6,
            (0, 0),
        )
    }

    fn rx(&self, ifindex: u32) -> Icmp6Rx {
        Icmp6Rx {
            ifindex,
            hop_limit: self.hop_limit,
            flowinfo: u32::from(self.traffic_class) << 20 | self.headers.flow_label,
            ..Icmp6Rx::between(self.src, self.dst)
        }
    }

    /// The packet of `message`, with its checksum, as `lo` sees it.
    #[must_use]
    pub fn packet(&self, message: &[u8]) -> Vec<u8> {
        self.headers.whole(
            &self.src,
            &self.dst,
            NEXT_HEADER_ICMPV6,
            self.hop_limit,
            self.traffic_class,
            &stamped(&self.rx(0), message, self.checksum),
        )
    }

    /// Send `message` to `dst`, an address of this host. An Echo Request is answered
    /// before this returns.
    pub fn send(&self, net_ns_id: u64, message: &[u8]) -> Result<(), Icmp6SendError> {
        let ifindex = match self.scope_id {
            0 => arrival_ifindex(net_ns_id, &self.dst),
            scope => scope,
        };
        let rx = self.rx(ifindex);
        let message = stamped(&rx, message, self.checksum);
        deliver(net_ns_id, "lo", &rx, self.headers, message)
    }

    /// The copy of `message` to the group `dst` out of the device `ifindex` that comes
    /// back to this host (`ip6_finish_output2`), a member of the group.
    pub fn copy(&self, net_ns_id: u64, ifindex: u32, message: &[u8]) -> Result<(), Icmp6SendError> {
        let device = crate::iface::name_of_in(net_ns_id, ifindex);
        let rx = self.rx(ifindex);
        let message = stamped(&rx, message, self.checksum);
        deliver(net_ns_id, &device, &rx, self.headers, message)
    }
}
