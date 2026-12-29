// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RTM_NEWNDUSEROPT: the options of a router advertisement that are for programs
//! (`ndisc_is_useropt`, `ndisc_ra_useropt`, net/ipv6/ndisc.c of v6.17), such as the name
//! servers that systemd-networkd or rdnssd set.

use super::{ifindex_for_name_in, push_rtattr, AF_INET6, ROUTE_EVENT_SINK};
use crate::pkt_ipv6::{NdOption, ICMPV6_ROUTER_ADVERTISEMENT, ND_OPT_PREFIX_INFORMATION};

/// `RTNLGRP_ND_USEROPT` as a legacy group mask.
const ND_USEROPT_GROUP: u32 = 1 << (20 - 1);
const RTM_NEWNDUSEROPT: u16 = 68;
const NDUSEROPT_SRCADDR: u16 = 1;

/// `ndisc_is_useropt`: whether a program is told of the options of type `kind`.
fn is_for_programs(kind: u8) -> bool {
    /// `ND_OPT_RDNSS`, `ND_OPT_DNSSL`, `ND_OPT_6CO`, `ND_OPT_CAPTIVE_PORTAL` and
    /// `ND_OPT_PREF64` (RFC 8106, 6775, 8910 and 8781).
    const OTHERS: [u8; 5] = [25, 31, 34, 37, 38];
    kind == ND_OPT_PREFIX_INFORMATION || OTHERS.contains(&kind)
}

/// `ndisc_ra_useropt`: `router` advertised `option` on the device `iface`.
pub(crate) fn notify(net_ns_id: u64, iface: &str, router: &[u8; 16], option: &NdOption<'_>) {
    let len = option.data.len() + 2;
    if !is_for_programs(option.typ) {
        return;
    }
    let sink = *ROUTE_EVENT_SINK.lock();
    let (Some(sink), Some(ifindex)) = (sink, ifindex_for_name_in(net_ns_id, iface)) else {
        return;
    };
    // `struct nduseroptmsg`: the family, the length of the option, the device, the type and
    // the code of the message. The option comes behind it as it was, before the attributes.
    let mut body = alloc::vec![AF_INET6, 0];
    body.extend_from_slice(&(len as u16).to_ne_bytes());
    body.extend_from_slice(&ifindex.to_ne_bytes());
    body.extend_from_slice(&[ICMPV6_ROUTER_ADVERTISEMENT, 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(&[option.typ, (len / 8) as u8]);
    body.extend_from_slice(option.data);
    push_rtattr(&mut body, NDUSEROPT_SRCADDR, router);
    let message = super::frame_message(RTM_NEWNDUSEROPT, 0, 0, 0, &body);
    sink(net_ns_id, ND_USEROPT_GROUP, &message);
}
