// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv6/route.c`).

//! `ip -6 route get`: which route the packets take that an RTM_GETROUTE for IPv6
//! describes (`inet6_rtm_getroute`).

use alloc::vec::Vec;

use super::{
    asked_flow, build_route_v6, clear_multipart, link_ops, valid_getroute_req, via_nexthop, Hop6,
    LinkInfo, Node6, EINVAL, ENETUNREACH, ENODEV, NLMSG_HDRLEN, RTA_DST, RTA_IIF, RTA_OIF, RTA_SRC,
    RTN_ANYCAST, RTN_LOCAL,
};
use crate::ipv6::addrs::{scope_of, source_for, AddrScope};
use crate::ipv6::route::{taken_in, Flow6};
use crate::route::no_route_errno;

/// The packets that a route is shown for (`rt6_fill_node` with `dst`).
#[derive(Copy, Clone, Debug)]
pub(super) struct Packets {
    pub(super) dst: [u8; 16],
    pub(super) src: [u8; 16],
    /// The source that they get, unless they came in.
    pub(super) prefsrc: Option<[u8; 16]>,
    /// The device they came in from, 0 for those of this host.
    pub(super) iif: u32,
}

/// The answer to `req`, or its errno. `links` are the devices of `net_ns_id`.
pub(super) fn answer(
    net_ns_id: u64,
    links: &[LinkInfo],
    req: &[u8],
    strict: bool,
    nets: Option<&dyn link_ops::LinkNets>,
    seq: u32,
    pid: u32,
) -> Result<Vec<u8>, i32> {
    const RTA_FLOWLABEL: u16 = 31;
    const RTM_F_FIB_MATCH: u32 = 0x2000;
    let tb = valid_getroute_req(req, strict)?;
    let raw = |kind: u16| {
        let (at, len) = tb.get(usize::from(kind)).copied().flatten()?;
        req.get(at..at + len)
    };
    let word = |kind: u16| -> Option<[u8; 4]> { raw(kind)?.get(..4)?.try_into().ok() };
    let address = |kind: u16| -> Result<[u8; 16], i32> {
        let Some(raw) = raw(kind) else {
            return Ok([0; 16]);
        };
        let raw = raw.get(..16).ok_or(EINVAL)?;
        raw.try_into().map_err(|_| EINVAL)
    };
    let (src, dst) = (address(RTA_SRC)?, address(RTA_DST)?);
    let sent = asked_flow(req, &tb, None, nets)?;
    let index = |kind: u16| word(kind).map_or(0, u32::from_ne_bytes);
    let (iif, oif) = (index(RTA_IIF), index(RTA_OIF));
    let label = word(RTA_FLOWLABEL).map_or(0, u32::from_be_bytes);
    // `IPV6_FLOWLABEL_MASK`.
    if label & !0x000f_ffff != 0 {
        return Err(EINVAL);
    }
    let name_of = |index: u32| {
        let link = links.iter().find(|link| link.ifindex == index);
        link.map(|link| link.name.as_str())
    };
    let arrived = match iif {
        0 => "",
        iif => name_of(iif).ok_or(ENODEV)?,
    };
    let bound = name_of(oif).filter(|_| iif == 0);
    let flow = Flow6 {
        by: sent.by,
        iif: arrived,
        src,
        label,
        proto: sent.proto,
        sport: sent.sport,
        dport: sent.dport,
        packet: None,
        prefs: 0,
        mp_hash: 0,
    };
    let taken = taken_in(net_ns_id, &dst, bound, &flow).map_err(no_route_errno)?;
    let kind = taken.whole.kind;
    // RT6_LOOKUP_F_IFACE (`ip6_route_output_flags`, `rt6_need_strict`): packets
    // without a source, to a group or to the link take no route out of another device.
    let only_there = src == [0; 16] || dst[0] == 0xff || scope_of(&dst) == AddrScope::LinkLocal;
    if iif == 0
        && oif != 0
        && only_there
        && !matches!(kind, RTN_LOCAL | RTN_ANYCAST)
        && bound != Some(taken.own.iface.as_str())
    {
        return Err(ENETUNREACH);
    }
    let index_of = |iface: &str| {
        let link = links.iter().find(|link| link.name == iface);
        link.map(|link| link.ifindex)
    };
    let flags = u32::from_ne_bytes(
        req[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12]
            .try_into()
            .unwrap_or([0; 4]),
    );
    let whole = flags & RTM_F_FIB_MATCH != 0;
    if whole && taken.whole.nh.is_some() {
        let mut message = via_nexthop::message6(&taken.whole, seq, pid);
        clear_multipart(&mut message);
        via_nexthop::check_answer(taken.whole.nh.as_deref(), &message)?;
        return Ok(message);
    }
    let hops: Vec<_> = if whole {
        let siblings = taken.whole.routes.iter();
        siblings
            .filter_map(|sibling| {
                Some(Hop6 {
                    route: &sibling.route,
                    ifindex: index_of(&sibling.route.iface)?,
                    weight: sibling.weight,
                    flags: sibling.flags,
                })
            })
            .collect()
    } else {
        let ifindex = index_of(&taken.own.iface).ok_or(ENODEV)?;
        alloc::vec![Hop6 {
            route: &taken.own,
            ifindex,
            weight: 1,
            flags: 0,
        }]
    };
    if hops.is_empty() {
        return Err(ENODEV);
    }
    // One message has all of them, and an attribute holds 64 KiB.
    if hops.len() > 1024 {
        return Err(narf_lib::errno::EMSGSIZE as i32);
    }
    // `ip6_route_get_saddr`.
    let preferred = taken.whole.prefsrc;
    let prefsrc = match (iif, kind) {
        (0, RTN_LOCAL) => Some(dst),
        (0, _) => preferred.or_else(|| source_for(net_ns_id, &taken.own.iface, &dst)),
        _ => None,
    };
    let packets = Packets {
        dst,
        src,
        prefsrc,
        iif,
    };
    const RTM_F_CLONED: u32 = 0x200;
    let node = Node6 {
        table: taken.whole.table,
        kind,
        rtm_flags: if taken.cached && !whole {
            RTM_F_CLONED
        } else {
            0
        },
        metrics: taken.whole.metrics,
        mtu: taken.mtu.filter(|_| !whole),
        prefsrc: preferred,
        hops: &hops,
        nh: None,
        packets: Some(packets).filter(|_| !whole),
    };
    let mut message = build_route_v6(&node, seq, pid);
    clear_multipart(&mut message);
    via_nexthop::check_answer(None, &message)?;
    Ok(message)
}
