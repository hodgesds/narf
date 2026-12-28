// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`,
// `include/uapi/linux/nexthop.h`).

//! RTM_NEWNEXTHOP, RTM_DELNEXTHOP and RTM_GETNEXTHOP: next hop objects
//! ([`crate::nexthop`]) as requests describe them and messages show them.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::errno;
use narf_lib::tcb_arena::TcbString;

use super::rule::Attrs;
use super::{
    dump, frame_message, next_hop, push_rtattr, MutationAuthority, NlMsgHdr, AF_INET, AF_INET6,
    EINVAL, ENOENT, EOPNOTSUPP, EPERM, NLMSG_HDRLEN, NLM_F_CREATE, NLM_F_REPLACE, RTM_DELNEXTHOP,
    RTM_NEWNEXTHOP,
};
use crate::ipv4::Ipv4Addr;
use crate::nexthop::{self, Config, Gateway, Info, Shown};
use crate::route::{Scope, TABLE_MAIN};

/// `struct nhmsg`: family, scope, protocol, one byte that is 0, flags.
pub(super) const HDR_LEN: usize = 8;

const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_GROUP_TYPE: u16 = 3;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const NHA_ENCAP_TYPE: u16 = 7;
const NHA_ENCAP: u16 = 8;
const NHA_FDB: u16 = 11;
const NHA_RES_GROUP: u16 = 12;
const NHA_OP_FLAGS: u16 = 14;
const NHA_HW_STATS_ENABLE: u16 = 16;

/// `NHA_OP_FLAG_*`: what else a request wants to see of a group.
const DUMP_STATS: u32 = 1 << 0;
const DUMP_HW_STATS: u32 = 1 << 1;
const RTNH_F_ONLINK: u32 = 4;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;

/// `RTNLGRP_NEXTHOP` as a legacy group mask.
const NEXTHOP_GROUP: u32 = 1 << (32 - 1);

/// `rtm_nh_policy_new`.
const NEW_POLICY: dump::Policy = dump::Policy {
    maxtype: NHA_HW_STATS_ENABLE,
    strict_start: 0,
    entry: |ty| match ty {
        NHA_ID | NHA_OIF => dump::Pol::U32,
        NHA_GROUP | NHA_GATEWAY => dump::Pol::Binary(0),
        NHA_GROUP_TYPE | NHA_ENCAP_TYPE => dump::Pol::U16,
        NHA_BLACKHOLE | NHA_FDB => dump::Pol::Flag,
        NHA_ENCAP | NHA_RES_GROUP => dump::Pol::Nested,
        NHA_HW_STATS_ENABLE => dump::Pol::MaxU32(1),
        _ => dump::Pol::Unspec(0),
    },
};

/// `rtm_nh_policy_get`.
const GET_POLICY: dump::Policy = dump::Policy {
    maxtype: NHA_OP_FLAGS,
    strict_start: 0,
    entry: |ty| match ty {
        NHA_ID => dump::Pol::U32,
        NHA_OP_FLAGS => dump::Pol::MaskU32(DUMP_STATS | DUMP_HW_STATS),
        _ => dump::Pol::Unspec(0),
    },
};

/// `rtm_nh_policy_del`.
const DEL_POLICY: dump::Policy = dump::Policy {
    maxtype: NHA_ID,
    strict_start: 0,
    entry: |_| dump::Pol::U32,
};

/// Refuse a request with `text` as its extended ACK (`NL_SET_ERR_MSG`).
fn refuse<T>(msg: &mut Option<&'static str>, text: &'static str) -> Result<T, i32> {
    *msg = Some(text);
    Err(EINVAL)
}

/// `nlmsg_parse`. The header is there then.
fn parse<'a>(
    request: &'a [u8],
    policy: &dump::Policy,
    msg: &mut Option<&'static str>,
) -> Result<Attrs<'a>, i32> {
    let mut extack = dump::ExtAck::default();
    let strict = dump::NL_VALIDATE_STRICT;
    let tb = dump::nlmsg_parse(request, HDR_LEN, policy, strict, &mut extack);
    let tb = tb.inspect_err(|_| *msg = extack.msg)?;
    Ok(Attrs { request, tb })
}

/// Apply an RTM_NEWNEXTHOP or RTM_DELNEXTHOP. The listeners are told what changed;
/// returns the same message, for a sender with NLM_F_ECHO.
#[inline(never)]
pub(super) fn change(
    request: &[u8],
    hdr: &NlMsgHdr,
    authority: &MutationAuthority<'_>,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    // An object is for packets of every device (`rtnetlink_rcv_msg`).
    if !authority.net_admin {
        return Err(EPERM);
    }
    let net_ns_id = authority.net_ns_id;
    // `nexthop_notify`.
    let tell = |shown: &Shown, msg_type: u16| {
        let message = build(shown, msg_type, hdr.flags, hdr.seq);
        super::multicast(net_ns_id, NEXTHOP_GROUP, &message);
        message
    };
    if hdr.msg_type == RTM_NEWNEXTHOP {
        let attrs = parse(request, &NEW_POLICY, msg)?;
        let config = config(hdr, &attrs, msg)?;
        let _rtnl = crate::rtnl::rtnl_lock();
        let config = with_device(net_ns_id, config, &attrs, msg)?;
        let dev = (!config.info.fdb && !config.info.blackhole).then(|| config.info.iface.clone());
        let shown = nexthop::insert(net_ns_id, config, super::room_in(net_ns_id), msg)?;
        let message = tell(&shown, RTM_NEWNEXTHOP);
        if let Some(dev) = dev {
            nexthop::recheck_device(net_ns_id, &dev);
        }
        Ok(message)
    } else {
        let attrs = parse(request, &DEL_POLICY, msg)?;
        let id = named(&attrs, msg)?;
        let _rtnl = crate::rtnl::rtnl_lock();
        let gone = nexthop::remove(net_ns_id, id).ok_or(ENOENT)?;
        Ok(tell(&gone, RTM_DELNEXTHOP))
    }
}

/// `rtm_to_nh_config`: what a request asks for, but for what depends on the device it
/// names.
fn config(
    hdr: &NlMsgHdr,
    attrs: &Attrs<'_>,
    msg: &mut Option<&'static str>,
) -> Result<Config, i32> {
    let nhm = &attrs.request[NLMSG_HDRLEN..NLMSG_HDRLEN + HDR_LEN];
    let (family, scope, protocol, unused) = (nhm[0], nhm[1], nhm[2], nhm[3]);
    let flags = u32::from_ne_bytes([nhm[4], nhm[5], nhm[6], nhm[7]]);
    let has = |kind: u16| attrs.raw(kind).is_some();
    let has_encap = has(NHA_ENCAP) || has(NHA_ENCAP_TYPE);
    if unused != 0 || scope != 0 {
        return refuse(msg, "Invalid values in ancillary header");
    }
    if flags & !RTNH_F_ONLINK != 0 {
        return refuse(msg, "Invalid nexthop flags in ancillary header");
    }
    if !matches!(family, AF_INET | AF_INET6) && (family != 0 || !has(NHA_GROUP)) {
        return refuse(msg, "Invalid address family");
    }
    if has(NHA_FDB) {
        if has(NHA_OIF) || has(NHA_BLACKHOLE) || has_encap {
            return refuse(
                msg,
                "Fdb attribute can not be used with encap, oif or blackhole",
            );
        }
        if flags != 0 {
            return refuse(msg, "Unsupported nexthop flags in ancillary header");
        }
    }
    // LINUX-GAP: groups.
    if has(NHA_GROUP) {
        return Err(EOPNOTSUPP);
    }
    let info = single(attrs, family, flags, msg)?;
    let id = attrs.u32(NHA_ID).unwrap_or(0);
    let replace = hdr.flags & NLM_F_REPLACE != 0;
    if replace && id == 0 {
        return refuse(msg, "Replace requires nexthop id");
    }
    Ok(Config {
        id,
        protocol,
        replace,
        create: hdr.flags & NLM_F_CREATE != 0,
        info,
    })
}

/// What a request for an object says of it, but for its device.
fn single(
    attrs: &Attrs<'_>,
    family: u8,
    flags: u32,
    msg: &mut Option<&'static str>,
) -> Result<Info, i32> {
    let has = |kind: u16| attrs.raw(kind).is_some();
    let blackhole = has(NHA_BLACKHOLE);
    let fdb = has(NHA_FDB);
    let mut info = Info {
        family,
        iface: TcbString::new(),
        ifindex: 0,
        gateway: None,
        onlink: flags & RTNH_F_ONLINK != 0,
        blackhole,
        fdb,
    };
    if blackhole {
        if [NHA_GATEWAY, NHA_OIF, NHA_ENCAP, NHA_ENCAP_TYPE]
            .into_iter()
            .any(has)
        {
            return refuse(
                msg,
                "Blackhole attribute can not be used with gateway, oif, encap or fdb",
            );
        }
        return Ok(info);
    }
    if !fdb && !has(NHA_OIF) {
        return refuse(
            msg,
            "Device attribute required for non-blackhole and non-fdb nexthops",
        );
    }
    match attrs.raw(NHA_GATEWAY) {
        Some(raw) => {
            let gateway = match family {
                AF_INET => <[u8; 4]>::try_from(raw).map(|ip| Gateway::V4(Ipv4Addr(ip))),
                _ => <[u8; 16]>::try_from(raw).map(Gateway::V6),
            };
            let Ok(gateway) = gateway else {
                return refuse(msg, "Invalid gateway");
            };
            // The unspecified address is none, but the other end of a tunnel over
            // IPv6 (`nh_create_ipv4`, `fib6_nh_init`).
            let none = match gateway {
                Gateway::V4(ip) => ip.is_unspecified(),
                Gateway::V6(ip) => ip == [0; 16] && !fdb,
            };
            info.gateway = Some(gateway).filter(|_| !none);
        }
        None if info.onlink => {
            return refuse(
                msg,
                "ONLINK flag can not be set for nexthop without a gateway",
            );
        }
        None => {}
    }
    match (has(NHA_ENCAP), has(NHA_ENCAP_TYPE)) {
        (true, true) => {
            *msg = Some("lwt encapsulation type not supported");
            return Err(EOPNOTSUPP);
        }
        (true, false) => return refuse(msg, "LWT encapsulation type is missing"),
        (false, true) => return refuse(msg, "LWT encapsulation attribute is missing"),
        (false, false) => {}
    }
    if has(NHA_HW_STATS_ENABLE) {
        return refuse(
            msg,
            "Cannot enable nexthop hardware statistics for non-group nexthops",
        );
    }
    Ok(info)
}

/// `rtm_to_nh_config_rtnl`, `nh_create_ipv4` and `nh_create_ipv6`: `config` with the
/// device that the packets leave by. It is up and has carrier, and the gateway can be
/// reached there.
#[inline(never)]
fn with_device(
    net_ns_id: u64,
    mut config: Config,
    attrs: &Attrs<'_>,
    msg: &mut Option<&'static str>,
) -> Result<Config, i32> {
    let info = &mut config.info;
    if info.fdb {
        return Ok(config);
    }
    if info.blackhole {
        info.iface = "lo".into();
        info.ifindex = crate::iface::LOOPBACK_IFINDEX;
        // To IPv6 it is a route that refuses its packets (`fib6_is_reject`).
        if info.family == AF_INET {
            let universe = Scope::Universe;
            next_hop::check4(
                net_ns_id,
                TABLE_MAIN,
                universe,
                None,
                Some("lo"),
                false,
                msg,
            )?;
        }
        return Ok(config);
    }
    let ifindex = attrs.u32(NHA_OIF).filter(|ifindex| *ifindex != 0);
    let name = ifindex.and_then(|ifindex| super::iface_name_for_index_in(net_ns_id, ifindex));
    let dev = name.and_then(|name| crate::iface::lookup_in(net_ns_id, &name));
    let (Some(dev), Some(ifindex)) = (dev, ifindex) else {
        return refuse(msg, "Invalid device index");
    };
    let refused = match (dev.link_up, dev.no_carrier()) {
        (false, _) => Some("Nexthop device is not up"),
        (true, true) => Some("Carrier for nexthop device is down"),
        (true, false) => None,
    };
    if refused.is_some() {
        *msg = refused;
        return Err(errno::ENETDOWN as i32);
    }
    let (oif, onlink) = (Some(dev.name.as_str()), info.onlink);
    let iface: String = match info.gateway {
        Some(Gateway::V6(ip)) => {
            next_hop::check6(net_ns_id, TABLE_MAIN, Some(ip), oif, onlink, msg)?
        }
        None if info.family == AF_INET6 => {
            next_hop::check6(net_ns_id, TABLE_MAIN, None, oif, onlink, msg)?
        }
        gateway => {
            let gateway = match gateway {
                Some(Gateway::V4(ip)) => Some(ip.0),
                _ => None,
            };
            let universe = Scope::Universe;
            next_hop::check4(net_ns_id, TABLE_MAIN, universe, gateway, oif, onlink, msg)?
        }
    };
    info.iface = iface.into();
    info.ifindex = ifindex;
    Ok(config)
}

/// `nh_valid_get_del_req`: the number that a request names.
fn named(attrs: &Attrs<'_>, msg: &mut Option<&'static str>) -> Result<u32, i32> {
    let nhm = &attrs.request[NLMSG_HDRLEN..NLMSG_HDRLEN + HDR_LEN];
    if nhm[1..].iter().any(|byte| *byte != 0) {
        return refuse(msg, "Invalid values in header");
    }
    match attrs.u32(NHA_ID) {
        None => refuse(msg, "Nexthop id is missing"),
        Some(0) => refuse(msg, "Invalid nexthop id"),
        Some(id) => Ok(id),
    }
}

/// `rtm_get_nexthop`.
#[inline(never)]
pub(super) fn get(
    net_ns_id: u64,
    request: &[u8],
    hdr: &NlMsgHdr,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    let attrs = parse(request, &GET_POLICY, msg)?;
    let id = named(&attrs, msg)?;
    let shown = nexthop::find(net_ns_id, id).ok_or(ENOENT)?;
    Ok(build(&shown, RTM_NEWNEXTHOP, 0, hdr.seq))
}

/// `nh_fill_node`.
fn build(shown: &Shown, msg_type: u16, flags: u16, seq: u32) -> Vec<u8> {
    let info = &shown.info;
    let scope = match info.gateway {
        _ if info.blackhole || info.fdb => 0,
        None if info.family == AF_INET => RT_SCOPE_HOST,
        _ => RT_SCOPE_LINK,
    };
    let nh_flags = if info.onlink { RTNH_F_ONLINK } else { 0 };
    let mut body = alloc::vec![info.family, scope, shown.protocol, 0];
    body.extend_from_slice(&nh_flags.to_ne_bytes());
    push_rtattr(&mut body, NHA_ID, &shown.id.to_ne_bytes());
    if info.blackhole {
        push_rtattr(&mut body, NHA_BLACKHOLE, &[]);
    } else if info.fdb {
        push_rtattr(&mut body, NHA_FDB, &[]);
    } else {
        push_rtattr(&mut body, NHA_OIF, &info.ifindex.to_ne_bytes());
    }
    match info.gateway {
        Some(Gateway::V4(ip)) => push_rtattr(&mut body, NHA_GATEWAY, &ip.0),
        Some(Gateway::V6(ip)) => push_rtattr(&mut body, NHA_GATEWAY, &ip),
        None => {}
    }
    frame_message(msg_type, flags, seq, 0, &body)
}
