// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/exthdrs.c (ipv6_push_nfrag_opts,
// ipv6_push_frag_opts, fl6_update_dst), net/ipv6/ip6_output.c (__ip6_make_skb).
// Linux kernel credits: see LICENSES.md.

//! What a socket puts into its IPv6 packets beside the addresses, the traffic class
//! and the hop limit: the flow label, and the extension headers
//! (`struct ipv6_txoptions`).

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::pkt_ipv6::{
    Ipv6Header, NEXT_HEADER_DESTINATION_OPTIONS, NEXT_HEADER_FRAGMENT, NEXT_HEADER_HBH,
    NEXT_HEADER_ROUTING,
};

/// `IPV6_FLOWLABEL_MASK`.
pub const FLOWLABEL_MASK: u32 = 0x000f_ffff;

/// `ip6_make_flowinfo`: the first word of an IPv6 header, without the version.
pub(crate) fn flowinfo(traffic_class: u8, flow_label: u32) -> u32 {
    (u32::from(traffic_class) << 20) | (flow_label & FLOWLABEL_MASK)
}

/// The flow label and the extension headers of a send, `struct ipv6_txoptions`. Each
/// header is whole and as the socket gave it, or empty for none; what follows it is
/// written when the packet is made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxHeaders {
    pub flow_label: u32,
    /// `hopopt`.
    pub hop: Vec<u8>,
    /// `dst0opt`, for the nodes that `routing` names. It is not sent without one.
    pub dst0: Vec<u8>,
    /// `srcrt`: of type 2, or of type 4 for segment routing.
    pub routing: Vec<u8>,
    /// `dst1opt`, for the destination.
    pub dst1: Vec<u8>,
}

/// A packet behind its IPv6 header.
pub(crate) struct Packet<'a> {
    /// The destination in the IPv6 header.
    pub first_hop: [u8; 16],
    /// The headers that every fragment has, each with the protocol of the next one.
    before: Vec<u8>,
    /// The protocol of the first of them, and where the last one says what follows.
    first: u8,
    link: usize,
    /// The protocol of `payload`.
    pub next_header: u8,
    /// What may be cut into fragments.
    pub payload: Cow<'a, [u8]>,
}

/// The headers between that of IPv6 and another one, in a packet that is never cut.
pub(crate) struct Front {
    /// The destination in the IPv6 header.
    pub(crate) first_hop: [u8; 16],
    /// The protocol of the first of them.
    pub(crate) next_header: u8,
    pub(crate) bytes: Vec<u8>,
}

impl TxHeaders {
    /// Where the address of the node is in a routing header that the packet is to be
    /// sent to first. The final destination takes the place of the first address.
    fn first_address(&self) -> Option<usize> {
        const SEGMENTS: u8 = 4;
        match self.routing.get(2..4)? {
            [SEGMENTS, left] => Some(8 + 16 * usize::from(*left)),
            _ => Some(8),
        }
    }

    /// `fl6_update_dst`: the node that a packet for `destination` is routed to.
    pub fn first_hop(&self, destination: &[u8; 16]) -> [u8; 16] {
        self.first_address()
            .and_then(|at| self.routing.get(at..at + 16)?.try_into().ok())
            .unwrap_or(*destination)
    }

    /// `opt_nflen`: the length of the headers that every fragment has.
    pub fn unfragmentable_len(&self) -> usize {
        let dst0 = if self.routing.is_empty() {
            0
        } else {
            self.dst0.len()
        };
        self.hop.len() + dst0 + self.routing.len()
    }

    /// `opt_nflen + opt_flen`.
    pub fn len(&self) -> usize {
        self.unfragmentable_len() + self.dst1.len()
    }

    /// Whether there are no extension headers.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether there is not even a `dst0` that is not sent for want of `routing`.
    pub fn is_none(&self) -> bool {
        self.is_empty() && self.dst0.is_empty()
    }

    /// The headers and `l4`, of `protocol`, for `destination`.
    pub(crate) fn packet<'a>(
        &self,
        destination: &[u8; 16],
        protocol: u8,
        l4: &'a [u8],
    ) -> Packet<'a> {
        let (next_header, payload) = if self.dst1.is_empty() {
            (protocol, Cow::Borrowed(l4))
        } else {
            let mut payload = self.dst1.clone();
            payload[0] = protocol;
            payload.extend_from_slice(l4);
            (NEXT_HEADER_DESTINATION_OPTIONS, Cow::Owned(payload))
        };
        let mut packet = Packet {
            first_hop: self.first_hop(destination),
            before: Vec::new(),
            first: next_header,
            link: 0,
            next_header,
            payload,
        };
        if self.unfragmentable_len() == 0 {
            return packet;
        }
        packet.push(NEXT_HEADER_HBH, &self.hop);
        if !self.routing.is_empty() {
            packet.push(NEXT_HEADER_DESTINATION_OPTIONS, &self.dst0);
            packet.push(NEXT_HEADER_ROUTING, &self.routing);
            if let Some(last) = packet.before.get_mut(packet.link + 8..packet.link + 24) {
                last.copy_from_slice(destination);
            }
        }
        packet
    }

    /// What is before a header of `protocol` in a packet to `destination`.
    pub(crate) fn front(&self, destination: &[u8; 16], protocol: u8) -> Front {
        let packet = self.packet(destination, protocol, &[]);
        let (next_header, bytes) = packet.body();
        Front {
            first_hop: packet.first_hop,
            next_header,
            bytes: bytes.into_owned(),
        }
    }

    /// The whole packet from `source` to `destination`, with `l4` of `protocol`.
    #[must_use]
    pub fn whole(
        &self,
        source: &[u8; 16],
        destination: &[u8; 16],
        protocol: u8,
        hop_limit: u8,
        traffic_class: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let packet = self.packet(destination, protocol, l4);
        let (next_header, body) = packet.body();
        let header = Ipv6Header {
            version: 6,
            traffic_class,
            flow_label: self.flow_label & FLOWLABEL_MASK,
            payload_length: body.len() as u16,
            next_header,
            hop_limit,
            src_ip: *source,
            dst_ip: packet.first_hop,
        };
        let mut whole = header.encode().to_vec();
        whole.extend_from_slice(&body);
        whole
    }
}

impl Packet<'_> {
    /// `ipv6_push_exthdr`, from the first header to the last.
    fn push(&mut self, protocol: u8, header: &[u8]) {
        if header.is_empty() {
            return;
        }
        match self.before.get_mut(self.link) {
            Some(link) => *link = protocol,
            None => self.first = protocol,
        }
        self.link = self.before.len();
        self.before.extend_from_slice(header);
    }

    /// The length of the headers that every fragment has.
    pub(crate) fn unfragmentable_len(&self) -> usize {
        self.before.len()
    }

    /// What `payload` of protocol `next_header` makes behind the IPv6 header, and the
    /// protocol that the IPv6 header names.
    fn behind<'a>(&self, next_header: u8, payload: Cow<'a, [u8]>) -> (u8, Cow<'a, [u8]>) {
        if self.before.is_empty() {
            return (next_header, payload);
        }
        let mut body = Vec::with_capacity(self.before.len() + payload.len());
        body.extend_from_slice(&self.before);
        body[self.link] = next_header;
        body.extend_from_slice(&payload);
        (self.first, Cow::Owned(body))
    }

    /// The packet when it leaves whole.
    pub(crate) fn body(&self) -> (u8, Cow<'_, [u8]>) {
        self.behind(self.next_header, Cow::Borrowed(&*self.payload))
    }

    /// The packet with `fragment` of the payload, which is behind its Fragment header.
    pub(crate) fn fragment(&self, mut fragment: Vec<u8>) -> (u8, Vec<u8>) {
        if let Some(protocol) = fragment.first_mut() {
            *protocol = self.next_header;
        }
        let (first, body) = self.behind(NEXT_HEADER_FRAGMENT, Cow::Owned(fragment));
        (first, body.into_owned())
    }
}
