// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `RTM_NEWNEIGH`, `RTM_DELNEIGH` and `RTM_GETNEIGH` for the IPv6 neighbours that this
//! host answers for (`NTF_PROXY`; `neigh_add`, `neigh_delete` and `pneigh_fill_info`,
//! net/core/neighbour.c of v6.17).

use alloc::vec::Vec;

use narf_lib::tcb_arena::TcbString;

use super::{
    find_attr, frame_message, iface_name_for_index_in, push_rtattr, AF_INET6, EINVAL, ENODEV,
    ENOENT, NDA_DST, NLMSG_HDRLEN, NLM_F_MULTI, RTM_NEWNEIGH,
};
use crate::ipv6::pneigh::{self, Proxy};

const NTF_PROXY: u8 = 0x08;
const NDA_PROTOCOL: u16 = 12;
/// `struct ndmsg`.
const NDMSG_LEN: usize = 12;
const FLAGS_AT: usize = NLMSG_HDRLEN + 10;

/// Whether `request` is about such a neighbour.
pub(super) fn is_named(request: &[u8]) -> bool {
    request.get(NLMSG_HDRLEN) == Some(&AF_INET6)
        && request
            .get(FLAGS_AT)
            .is_some_and(|flags| flags & NTF_PROXY != 0)
}

/// Enter or take away the neighbour of `request`.
pub(super) fn apply(
    net_ns_id: u64,
    request: &[u8],
    enters: bool,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    if request.len() < NLMSG_HDRLEN + NDMSG_LEN {
        return Err(EINVAL);
    }
    let Some(dst) = find_attr(request, NDMSG_LEN, NDA_DST) else {
        *msg = Some("Network address not specified");
        return Err(EINVAL);
    };
    let at = NLMSG_HDRLEN + 4;
    let ifindex = u32::from_ne_bytes(request[at..at + 4].try_into().map_err(|_| EINVAL)?);
    let iface = match ifindex {
        0 => None,
        _ => Some(iface_name_for_index_in(net_ns_id, ifindex).ok_or(ENODEV)?),
    };
    let Some(ip) = dst.get(..16).and_then(|ip| <[u8; 16]>::try_from(ip).ok()) else {
        *msg = Some("Invalid network address");
        return Err(EINVAL);
    };
    // An entry for every device is none that `pndisc_constructor` takes.
    let Some(iface) = iface else {
        return Err(if enters {
            narf_lib::errno::ENOBUFS as i32
        } else {
            ENOENT
        });
    };
    if !enters {
        let removed = pneigh::remove(net_ns_id, &iface, &ip);
        return removed.then_some(()).ok_or(ENOENT);
    }
    let protocol = find_attr(request, NDMSG_LEN, NDA_PROTOCOL);
    let proxy = Proxy {
        iface: TcbString::from(iface),
        ip,
        flags: request[FLAGS_AT],
        protocol: protocol.and_then(|v| v.first().copied()).unwrap_or(0),
    };
    pneigh::enter(net_ns_id, proxy)
}

/// `pneigh_fill_info`.
pub(super) fn build(proxy: &Proxy, ifindex: u32, seq: u32) -> Vec<u8> {
    const RTN_UNICAST: u8 = 1;
    let mut body = alloc::vec![AF_INET6, 0, 0, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    // NUD_NONE.
    body.extend_from_slice(&[0, 0, proxy.flags | NTF_PROXY, RTN_UNICAST]);
    push_rtattr(&mut body, NDA_DST, &proxy.ip);
    if proxy.protocol != 0 {
        push_rtattr(&mut body, NDA_PROTOCOL, &[proxy.protocol]);
    }
    frame_message(RTM_NEWNEIGH, NLM_F_MULTI, seq, 0, &body)
}
