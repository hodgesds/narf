// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Flow labels (RFC 6437; `ip6_make_flowlabel`, include/net/ipv6.h of v7.4): the labels that
//! this host gives its packets.

use narf_lib::siphash::siphash24;

use super::tx_headers::{TxHeaders, FLOWLABEL_MASK};
use crate::ip_output::OnceKey;
use crate::ip_sysctl;

/// `IPV6_FLOWLABEL_MASK`.
pub const MASK: u32 = FLOWLABEL_MASK;

/// Who says whether a packet without a flow label is given one (`ip6_autoflowlabel`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Auto {
    /// `net.ipv6.auto_flowlabels`.
    #[default]
    Host,
    /// `IPV6_AUTOFLOWLABEL` of its socket, where the former leaves that a choice.
    Socket(bool),
    /// Nobody: neighbour discovery and tunnels have none.
    Never,
}

impl From<Option<bool>> for Auto {
    /// What the option of a socket says, which is `None` until it is set.
    fn from(option: Option<bool>) -> Self {
        option.map_or(Self::Host, Self::Socket)
    }
}

/// `ip6_make_flowlabel`: the label of a packet that has the label `own`, or 0, and is of
/// the flow that `hash` tells from others.
pub(crate) fn make(net_ns_id: u64, own: u32, auto: Auto, hash: impl FnOnce() -> u32) -> u32 {
    let own = own & MASK;
    let given = match auto {
        Auto::Host => ip_sysctl::makes_flow_label(net_ns_id, None),
        Auto::Socket(on) => ip_sysctl::makes_flow_label(net_ns_id, Some(on)),
        Auto::Never => false,
    };
    if own != 0 || !given {
        return own;
    }
    ip_sysctl::flow_label_of(net_ns_id, hash())
}

/// `skb_get_hash_flowi6`: tells the flow of a packet from others.
fn hash(ends: (&[u8; 16], &[u8; 16]), proto: u8, ports: (u16, u16)) -> u32 {
    static KEY: OnceKey = OnceKey::new();
    let half = |address: &[u8; 16], at: usize| {
        let mut word = [0; 8];
        word.copy_from_slice(&address[at..at + 8]);
        u64::from_le_bytes(word)
    };
    let (source, destination) = ends;
    let words = [
        half(source, 0),
        half(source, 8),
        half(destination, 0),
        half(destination, 8),
        (u64::from(proto) << 32) | (u64::from(ports.0) << 16) | u64::from(ports.1),
    ];
    siphash24(&KEY.get(), &words) as u32
}

/// `headers` of a packet of `proto` between `ends`, with the flow label that it leaves with:
/// theirs, or else the one that [`make`] gives it.
#[must_use]
pub fn labelled(
    net_ns_id: u64,
    headers: &TxHeaders,
    auto: Auto,
    ends: (&[u8; 16], &[u8; 16]),
    proto: u8,
    ports: (u16, u16),
) -> TxHeaders {
    let mut headers = headers.clone();
    headers.flow_label = make(net_ns_id, headers.flow_label, auto, || {
        hash(ends, proto, ports)
    });
    headers
}

/// `FLOWLABEL_REFLECT_ESTABLISHED`, `_TCP_RESET`, `_ICMPV6_ECHO_REPLIES`: the bits of
/// `net.ipv6.flowlabel_reflect`, for what an answer has the label of what it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reflect {
    Established = 1,
    TcpReset = 2,
    EchoReplies = 4,
}

pub fn reflects(net_ns_id: u64, what: Reflect) -> bool {
    ip_sysctl::reflected_flow_labels(net_ns_id) & what as u8 != 0
}

/// `icmpv6_echo_reply`: the headers of the reply to a request with the traffic class and the
/// flow label `flowinfo`.
pub(crate) fn echo_reply(net_ns_id: u64, flowinfo: u32) -> TxHeaders {
    TxHeaders {
        flow_label: match reflects(net_ns_id, Reflect::EchoReplies) {
            true => flowinfo & MASK,
            false => 0,
        },
        ..TxHeaders::default()
    }
}
