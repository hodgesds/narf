// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `RTM_NEWNEIGH`, `RTM_DELNEIGH` and `RTM_GETNEIGH` for the neighbours of both families
//! that this host answers for (`NTF_PROXY`; `neigh_add`, `neigh_delete` and
//! `pneigh_fill_info`, net/core/neighbour.c of v7.4).

use alloc::vec::Vec;

use narf_lib::tcb_arena::TcbString;

use super::{
    find_attr, frame_message, iface_name_for_index_in, push_rtattr, AF_INET, AF_INET6, EINVAL,
    ENODEV, ENOENT, NDA_DST, NDA_LLADDR, NLMSG_HDRLEN, NLM_F_MULTI, NUD_PERMANENT, RTM_NEWNEIGH,
};
use crate::arp_pneigh::{self, Proxy4};
use crate::ipv6::pneigh::{self, Proxy};

const NTF_PROXY: u8 = 0x08;
const NDA_PROTOCOL: u16 = 12;
const NDA_FLAGS_EXT: u16 = 15;
/// `NTF_EXT_MANAGED` and `NTF_EXT_EXT_VALIDATED`, which no such neighbour has.
const NTF_EXT_NEVER: u8 = 0x05;
/// `struct ndmsg`.
const NDMSG_LEN: usize = 12;
const FLAGS_AT: usize = NLMSG_HDRLEN + 10;

/// Whether `request` is about such a neighbour.
pub(super) fn is_named(request: &[u8]) -> bool {
    matches!(request.get(NLMSG_HDRLEN), Some(&(AF_INET | AF_INET6)))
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
    if enters {
        let lladdr = find_attr(request, NDMSG_LEN, NDA_LLADDR);
        if iface.is_some() && lladdr.is_some_and(|lladdr| lladdr.len() < 6) {
            *msg = Some("Invalid link address");
            return Err(EINVAL);
        }
    }
    let protocol = find_attr(request, NDMSG_LEN, NDA_PROTOCOL);
    let protocol = protocol.and_then(|v| v.first().copied()).unwrap_or(0);
    let flags = request[FLAGS_AT];
    let ext = find_attr(request, NDMSG_LEN, NDA_FLAGS_EXT).and_then(|v| v.first().copied());
    let is_combined = enters && ext.is_some_and(|ext| ext & NTF_EXT_NEVER != 0);
    let combined = || {
        // NTF_MANAGED, NTF_EXT_VALIDATED.
        is_combined.then_some("Invalid NTF_* flag combination")
    };
    if request[NLMSG_HDRLEN] == AF_INET {
        let Some(ip) = dst.get(..4).and_then(|ip| <[u8; 4]>::try_from(ip).ok()) else {
            *msg = Some("Invalid network address");
            return Err(EINVAL);
        };
        if let Some(why) = combined() {
            *msg = Some(why);
            return Err(EINVAL);
        }
        if !enters {
            let removed = arp_pneigh::remove(net_ns_id, iface.as_deref(), ip);
            return removed.then_some(()).ok_or(ENOENT);
        }
        let state = u16::from_ne_bytes([request[FLAGS_AT - 2], request[FLAGS_AT - 1]]);
        let proxy = Proxy4 {
            iface: iface.map(TcbString::from),
            ip,
            flags,
            protocol,
            permanent: state & NUD_PERMANENT != 0,
        };
        return arp_pneigh::enter(net_ns_id, proxy);
    }
    let Some(ip) = dst.get(..16).and_then(|ip| <[u8; 16]>::try_from(ip).ok()) else {
        *msg = Some("Invalid network address");
        return Err(EINVAL);
    };
    if let Some(why) = combined() {
        *msg = Some(why);
        return Err(EINVAL);
    }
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
    let proxy = Proxy {
        iface: TcbString::from(iface),
        ip,
        flags,
        protocol,
    };
    pneigh::enter(net_ns_id, proxy)
}

/// `pneigh_fill_info` of an entry of `nd_tbl`.
pub(super) fn build(proxy: &Proxy, ifindex: u32, seq: u32) -> Vec<u8> {
    fill(&proxy.ip, proxy.flags, proxy.protocol, ifindex, seq)
}

/// And of one of `arp_tbl`, whose `ifindex` is 0 for every device.
pub(super) fn build4(proxy: &Proxy4, ifindex: u32, seq: u32) -> Vec<u8> {
    fill(&proxy.ip, proxy.flags, proxy.protocol, ifindex, seq)
}

fn fill(ip: &[u8], flags: u8, protocol: u8, ifindex: u32, seq: u32) -> Vec<u8> {
    const RTN_UNICAST: u8 = 1;
    let family = if ip.len() == 4 { AF_INET } else { AF_INET6 };
    let mut body = alloc::vec![family, 0, 0, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    // NUD_NONE.
    body.extend_from_slice(&[0, 0, flags | NTF_PROXY, RTN_UNICAST]);
    push_rtattr(&mut body, NDA_DST, ip);
    if protocol != 0 {
        push_rtattr(&mut body, NDA_PROTOCOL, &[protocol]);
    }
    frame_message(RTM_NEWNEIGH, NLM_F_MULTI, seq, 0, &body)
}
