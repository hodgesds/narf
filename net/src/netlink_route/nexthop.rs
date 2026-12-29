// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`,
// `include/uapi/linux/nexthop.h`).

//! RTM_NEWNEXTHOP, RTM_DELNEXTHOP, RTM_GETNEXTHOP and RTM_GETNEXTHOPBUCKET: next hop
//! objects ([`crate::nexthop`]) as requests describe them and messages show them.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::errno;
use narf_lib::tcb_arena::{TcbArc, TcbString};

use super::rule::Attrs;
use super::{
    dump, frame_message, next_hop, push_rtattr, Answers, MutationAuthority, NlMsgHdr, AF_INET,
    AF_INET6, EINVAL, ENETUNREACH, ENOENT, EOPNOTSUPP, EPERM, NLMSG_HDRLEN, NLM_F_CREATE,
    NLM_F_REPLACE, RTM_DELNEXTHOP, RTM_NEWNEXTHOP, RTM_NEWNEXTHOPBUCKET,
};
use crate::ipv4::Ipv4Addr;
use crate::ipv6::route::Group as Group6;
use crate::nexthop::resilient::{self, Bucket, Table};
use crate::nexthop::{self, Config, Gateway, Group, Info, Refusal, Shape, Shown, What};
use crate::route::{Scope, TABLE_MAIN};

/// `struct nhmsg`: family, scope, protocol, one byte that is 0, flags.
pub(super) const HDR_LEN: usize = 8;

const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_GROUP_TYPE: u16 = 3;
const NHA_BLACKHOLE: u16 = 4;
pub(super) const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const NHA_ENCAP_TYPE: u16 = 7;
const NHA_ENCAP: u16 = 8;
pub(super) const NHA_GROUPS: u16 = 9;
pub(super) const NHA_MASTER: u16 = 10;
const NHA_FDB: u16 = 11;
const NHA_RES_GROUP: u16 = 12;
const NHA_RES_BUCKET: u16 = 13;
pub(super) const NHA_OP_FLAGS: u16 = 14;
const NHA_GROUP_STATS: u16 = 15;
const NHA_HW_STATS_ENABLE: u16 = 16;
const NHA_HW_STATS_USED: u16 = 17;
const NHA_DST_PORT: u16 = 18;

/// `NHA_RES_GROUP_*`. The times are in hundredths of a second, as all that follow.
const RES_GROUP_BUCKETS: u16 = 1;
const RES_GROUP_IDLE_TIMER: u16 = 2;
const RES_GROUP_UNBALANCED_TIMER: u16 = 3;
const RES_GROUP_UNBALANCED_TIME: u16 = 4;
/// `NHA_RES_BUCKET_*`.
const RES_BUCKET_INDEX: u16 = 1;
const RES_BUCKET_IDLE_TIME: u16 = 2;
const RES_BUCKET_NH_ID: u16 = 3;

/// The nanoseconds of a `clock_t` (USER_HZ is 100).
const CLOCK_NS: u64 = 10_000_000;

/// `NHA_OP_FLAG_*`: what else a request wants to see of a group.
const DUMP_STATS: u32 = 1 << 0;
const DUMP_HW_STATS: u32 = 1 << 1;
/// NHA_OP_FLAG_RESP_GRP_RESVD_0: the byte behind the weight of a member is the upper
/// half of the weight.
const WIDE_WEIGHTS: u32 = 1 << 31;

/// NEXTHOP_GRP_TYPE_MPATH: the hash of a flow falls to a member by the weights.
const TYPE_MPATH: u16 = 0;
/// NEXTHOP_GRP_TYPE_RES: to a bucket, which stays with its member.
const TYPE_RESILIENT: u16 = 1;

const NLA_F_NESTED: u16 = 1 << 15;

pub(super) const RTNH_F_ONLINK: u32 = 4;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;

/// `RTNLGRP_NEXTHOP` as a legacy group mask.
const NEXTHOP_GROUP: u32 = 1 << (32 - 1);

/// `rtm_nh_policy_new`.
const NEW_POLICY: dump::Policy = dump::Policy {
    maxtype: NHA_DST_PORT,
    strict_start: 0,
    entry: |ty| match ty {
        NHA_ID | NHA_OIF => dump::Pol::U32,
        NHA_GROUP | NHA_GATEWAY => dump::Pol::Binary(0),
        NHA_GROUP_TYPE | NHA_ENCAP_TYPE => dump::Pol::U16,
        NHA_BLACKHOLE | NHA_FDB => dump::Pol::Flag,
        NHA_ENCAP | NHA_RES_GROUP => dump::Pol::Nested,
        NHA_HW_STATS_ENABLE => dump::Pol::MaxU32(1),
        NHA_DST_PORT => dump::Pol::MinBe16(1),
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

/// `rtm_nh_res_policy_new`.
const NEW_RES_POLICY: dump::Policy = dump::Policy {
    maxtype: RES_GROUP_UNBALANCED_TIMER,
    strict_start: 0,
    entry: |ty| match ty {
        RES_GROUP_BUCKETS => dump::Pol::U16,
        RES_GROUP_IDLE_TIMER | RES_GROUP_UNBALANCED_TIMER => dump::Pol::U32,
        _ => dump::Pol::Unspec(0),
    },
};

/// `rtm_nh_policy_get_bucket`.
const GET_BUCKET_POLICY: dump::Policy = dump::Policy {
    maxtype: NHA_RES_BUCKET,
    strict_start: 0,
    entry: |ty| match ty {
        NHA_ID => dump::Pol::U32,
        NHA_RES_BUCKET => dump::Pol::Nested,
        _ => dump::Pol::Unspec(0),
    },
};

/// `rtm_nh_res_bucket_policy_get`.
const GET_RES_BUCKET_POLICY: dump::Policy = dump::Policy {
    maxtype: RES_BUCKET_INDEX,
    strict_start: 0,
    entry: |_| dump::Pol::U16,
};

/// `rtm_nh_policy_dump_bucket`.
const DUMP_BUCKET_POLICY: dump::Policy = dump::Policy {
    maxtype: NHA_RES_BUCKET,
    strict_start: 0,
    entry: |ty| match ty {
        NHA_ID | NHA_OIF | NHA_MASTER => dump::Pol::U32,
        NHA_RES_BUCKET => dump::Pol::Nested,
        _ => dump::Pol::Unspec(0),
    },
};

/// `rtm_nh_res_bucket_policy_dump`.
const DUMP_RES_BUCKET_POLICY: dump::Policy = dump::Policy {
    maxtype: RES_BUCKET_NH_ID,
    strict_start: 0,
    entry: |ty| match ty {
        RES_BUCKET_NH_ID => dump::Pol::U32,
        _ => dump::Pol::Unspec(0),
    },
};

/// Refuse a request with `text` as its extended ACK (`NL_SET_ERR_MSG`).
fn refuse<T>(msg: &mut Option<&'static str>, text: &'static str) -> Result<T, i32> {
    *msg = Some(text);
    Err(EINVAL)
}

/// The errno of a refusal, whose text the sender gets.
pub(super) fn explained((errno, text): Refusal, msg: &mut Option<&'static str>) -> i32 {
    *msg = Some(text);
    errno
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

/// `nla_parse_nested`: what is in the attribute `kind` of `outer`, if that is there.
fn parse_nested<'a>(
    outer: &Attrs<'a>,
    kind: u16,
    policy: &dump::Policy,
    msg: &mut Option<&'static str>,
) -> Result<Option<Attrs<'a>>, i32> {
    let Some(attr) = outer.tb.get(usize::from(kind)).copied().flatten() else {
        return Ok(None);
    };
    let mut extack = dump::ExtAck::default();
    let tb = dump::nla_parse_nested(outer.request, attr, policy, &mut extack);
    let tb = tb.inspect_err(|_| *msg = extack.msg)?;
    let request = outer.request;
    Ok(Some(Attrs { request, tb }))
}

/// Apply an RTM_NEWNEXTHOP or RTM_DELNEXTHOP. The listeners are told what changed, and
/// a sender with NLM_F_ECHO by the answers that this returns.
#[inline(never)]
pub(super) fn change(
    request: &[u8],
    hdr: &NlMsgHdr,
    authority: &MutationAuthority<'_>,
    msg: &mut Option<&'static str>,
) -> Result<Vec<Vec<u8>>, i32> {
    // An object leads packets of every device (`rtnetlink_rcv_msg`).
    if !authority.net_admin {
        return Err(EPERM);
    }
    let net_ns_id = authority.net_ns_id;
    let sender = &authority.sender;
    let mut told = Answers::default();
    // `nexthop_notify`.
    let tell = |shown: &Shown, msg_type: u16, told: &mut Answers| {
        let message = build(shown, msg_type, hdr.flags, hdr.seq, 0);
        sender.notify(net_ns_id, NEXTHOP_GROUP, message, told);
    };
    if hdr.msg_type == RTM_NEWNEXTHOP {
        let attrs = parse(request, &NEW_POLICY, msg)?;
        let config = config(hdr, &attrs, msg)?;
        let _rtnl = crate::rtnl::rtnl_lock();
        let config = with_device(net_ns_id, config, &attrs, msg)?;
        let dev = match &config.what {
            What::Single(info) if !info.fdb && !info.blackhole => Some(info.iface.clone()),
            _ => None,
        };
        let users = if config.replace {
            nexthop::users_of(net_ns_id, config.id)
        } else {
            Vec::new()
        };
        if !users.is_empty() {
            let accepted = nexthop::users_accept(net_ns_id, &users, &config.what);
            accepted.map_err(|refusal| explained(refusal, msg))?;
        }
        let shown = nexthop::insert(net_ns_id, config, super::room_in(net_ns_id), msg)?;
        tell(&shown, RTM_NEWNEXTHOP, &mut told);
        if !users.is_empty() {
            crate::route::objects_changed(net_ns_id);
            crate::ipv6::route::objects_changed(net_ns_id);
            super::via_nexthop::tell_replaced(net_ns_id, &users, sender, &mut told);
        }
        if let Some(dev) = dev {
            nexthop::recheck_device(net_ns_id, &dev);
        }
    } else {
        let attrs = parse(request, &DEL_POLICY, msg)?;
        let id = named(&attrs, msg)?;
        let _rtnl = crate::rtnl::rtnl_lock();
        let changed = nexthop::remove(net_ns_id, id);
        if changed.is_empty() {
            return Err(ENOENT);
        }
        // `remove_nexthop`: the IPv6 routes of each come behind it.
        let mut routes = nexthop::forget_routes(net_ns_id, &changed);
        let ids = changed.iter().map(|object| object.shown.id);
        let mut places: Vec<(u32, usize)> = ids.zip(0..).collect();
        places.sort_unstable();
        let place = |route: &Group6| {
            let id = route.nh.as_ref().map_or(0, |nh| nh.id);
            let at = places.binary_search_by_key(&id, |(id, _)| *id);
            at.map_or(usize::MAX, |at| places[at].1)
        };
        routes.sort_by_key(place);
        let mut rest = &routes[..];
        for (at, object) in changed.iter().enumerate() {
            let msg_type = if object.gone {
                RTM_DELNEXTHOP
            } else {
                RTM_NEWNEXTHOP
            };
            tell(&object.shown, msg_type, &mut told);
            let (own, others) = rest.split_at(rest.partition_point(|route| place(route) <= at));
            crate::ipv6::route::tell_gone(net_ns_id, own);
            rest = others;
        }
        crate::ipv6::route::tell_gone(net_ns_id, rest);
    }
    Ok(told.messages)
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
    if has(NHA_DST_PORT) && !(has(NHA_FDB) && has(NHA_GATEWAY)) {
        return refuse(
            msg,
            "Destination port can only be set on fdb nexthops that have a gateway",
        );
    }
    let what = if let Some(raw) = attrs.raw(NHA_GROUP) {
        if family != 0 {
            return refuse(msg, "Invalid family for group");
        }
        group(attrs, raw, msg)?
    } else {
        What::Single(single(attrs, family, flags, msg)?)
    };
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
        what,
    })
}

/// `nh_check_attr_group`: the members in the value of NHA_GROUP
/// (`struct nexthop_grp`).
fn group(attrs: &Attrs<'_>, raw: &[u8], msg: &mut Option<&'static str>) -> Result<What, i32> {
    let is_resilient = match attrs.u16(NHA_GROUP_TYPE).unwrap_or(TYPE_MPATH) {
        TYPE_MPATH => false,
        TYPE_RESILIENT => true,
        _ => return refuse(msg, "Invalid group type"),
    };
    if raw.is_empty() || raw.len() % 8 != 0 {
        return refuse(msg, "Invalid length for nexthop group attribute");
    }
    let mut members = Vec::with_capacity(raw.len() / 8);
    for entry in raw.chunks_exact(8) {
        let [a, b, c, d, low, high, unused @ ..] = entry else {
            continue;
        };
        if unused != [0; 2] {
            return refuse(msg, "Reserved field in nexthop_grp must be 0");
        }
        // `nexthop_grp_weight`.
        let weight = u16::from_le_bytes([*low, *high]).wrapping_add(1);
        if weight == 0 {
            return refuse(msg, "Invalid value for weight");
        }
        members.push((u32::from_ne_bytes([*a, *b, *c, *d]), weight));
    }
    let mut ids: Vec<u32> = members.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return refuse(msg, "Nexthop id can not be used twice in a group");
    }
    let others = [
        NHA_BLACKHOLE,
        NHA_OIF,
        NHA_GATEWAY,
        NHA_ENCAP_TYPE,
        NHA_ENCAP,
        NHA_DST_PORT,
    ];
    let has = |kind: u16| attrs.raw(kind).is_some();
    if others.into_iter().any(has) || (!is_resilient && has(NHA_RES_GROUP)) {
        return refuse(msg, "No other attributes can be set in nexthop groups");
    }
    let resilient = if is_resilient {
        Some(buckets(attrs, msg)?)
    } else {
        None
    };
    Ok(What::Group {
        members,
        fdb: attrs.raw(NHA_FDB).is_some(),
        hw_stats: attrs.u32(NHA_HW_STATS_ENABLE).unwrap_or(0) != 0,
        resilient,
    })
}

/// `rtm_to_nh_config_grp_res`: what a request says of the buckets of a group.
fn buckets(attrs: &Attrs<'_>, msg: &mut Option<&'static str>) -> Result<resilient::Config, i32> {
    let Some(attrs) = parse_nested(attrs, NHA_RES_GROUP, &NEW_RES_POLICY, msg)? else {
        return Ok(resilient::Config::default());
    };
    let buckets = attrs.u16(RES_GROUP_BUCKETS);
    if buckets == Some(0) {
        return refuse(msg, "Number of buckets needs to be non-0");
    }
    // `clock_t_to_jiffies`.
    let timer = |kind: u16| attrs.u32(kind).map(|ticks| u64::from(ticks) * CLOCK_NS);
    Ok(resilient::Config {
        buckets,
        idle_ns: timer(RES_GROUP_IDLE_TIMER),
        unbalanced_ns: timer(RES_GROUP_UNBALANCED_TIMER),
    })
}

/// What a request for an object that is no group says of it, but for its device.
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
        net_ns_id: 0,
        family,
        iface: TcbString::new(),
        ifindex: 0,
        gateway: None,
        stands_for: None,
        own_gateway: false,
        onlink: flags & RTNH_F_ONLINK != 0,
        blackhole,
        fdb,
        dst_port: attrs.u16(NHA_DST_PORT).map_or(0, u16::from_be),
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
    let What::Single(info) = &mut config.what else {
        return Ok(config);
    };
    info.net_ns_id = net_ns_id;
    let dev = if info.fdb || info.blackhole {
        None
    } else {
        Some(device(net_ns_id, attrs, msg)?)
    };
    if config.id == 0 {
        let id = nexthop::take_id(net_ns_id);
        config.id = id.map_err(|refusal| explained(refusal, msg))?;
    }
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
    let Some(dev) = dev else {
        return Ok(config);
    };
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
            if gateway.is_some_and(crate::route::via6::is_number) {
                *msg = Some("Nexthop has invalid gateway");
                return Err(ENETUNREACH);
            }
            let universe = Scope::Universe;
            next_hop::check4(net_ns_id, TABLE_MAIN, universe, gateway, oif, onlink, msg)?
        }
    };
    if let Some(router) = info.gateway6() {
        let ip = crate::route::via6::gateway_for(net_ns_id, router)?;
        info.stands_for = Some(ip);
    }
    if let Some(Gateway::V4(ip)) = info.gateway {
        let own = crate::ifaddr::iface_addrs(&iface);
        info.own_gateway = own.iter().any(|own| own.addr == ip);
    }
    info.iface = iface.into();
    info.ifindex = dev.ifindex;
    Ok(config)
}

/// `rtm_to_nh_config_rtnl`: the device that a request names, which is up and has
/// carrier.
fn device(
    net_ns_id: u64,
    attrs: &Attrs<'_>,
    msg: &mut Option<&'static str>,
) -> Result<Device, i32> {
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
    Ok(Device {
        name: dev.name,
        ifindex,
    })
}

/// A device that packets can leave by.
#[derive(Debug)]
struct Device {
    name: String,
    ifindex: u32,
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
    let op_flags = attrs.u32(NHA_OP_FLAGS).unwrap_or(0);
    Ok(build(&shown, RTM_NEWNEXTHOP, 0, hdr.seq, op_flags))
}

/// `nexthop_find_group_resilient`: the group `id`, and its buckets.
fn find_resilient(net_ns_id: u64, id: u32, msg: &mut Option<&'static str>) -> Result<Buckets, i32> {
    let shown = nexthop::find(net_ns_id, id).ok_or(ENOENT)?;
    let Shape::Group(group) = &shown.shape else {
        return refuse(msg, "Not a nexthop group");
    };
    let group = group.clone();
    let Some(table) = group.table.clone() else {
        return refuse(msg, "Nexthop group not of type resilient");
    };
    Ok((shown, group, table))
}

/// `rtm_get_nexthop_bucket`.
#[inline(never)]
pub(super) fn get_bucket(
    net_ns_id: u64,
    request: &[u8],
    hdr: &NlMsgHdr,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    let attrs = parse(request, &GET_BUCKET_POLICY, msg)?;
    let id = named(&attrs, msg)?;
    let which = parse_nested(&attrs, NHA_RES_BUCKET, &GET_RES_BUCKET_POLICY, msg)?;
    let Some(which) = which else {
        return refuse(msg, "Bucket information is missing");
    };
    let Some(at) = which.u16(RES_BUCKET_INDEX) else {
        return refuse(msg, "Bucket index is missing");
    };
    let (shown, _, table) = find_resilient(net_ns_id, id, msg)?;
    if at >= table.count() {
        *msg = Some("Bucket index out of bounds");
        return Err(ENOENT);
    }
    Ok(build_bucket(&shown, at, table.bucket(at), 0, hdr.seq))
}

/// What a dump is of (`struct nh_dump_filter`); 0 is any.
#[derive(Clone, Copy, Debug)]
pub(super) struct Filter {
    pub(super) groups: bool,
    pub(super) family: u8,
    pub(super) dev: u32,
    pub(super) master: u32,
}

impl Filter {
    /// `!nh_dump_filtered`.
    pub(super) fn passes(&self, shown: &Shown) -> bool {
        let info = match &shown.shape {
            Shape::Single(info) => info,
            Shape::Group(_) => return self.family == 0 && self.dev == 0 && self.master == 0,
        };
        !self.groups && self.passes_info(info)
    }

    fn passes_info(&self, info: &Info) -> bool {
        (self.family == 0 || self.family == info.family)
            && (self.dev == 0 || self.dev == info.ifindex)
            && (self.master == 0 || super::master_ifindex(&info.iface) == Some(self.master))
    }
}

/// What a dump of buckets is of.
#[derive(Clone, Copy, Debug)]
pub(super) struct BucketFilter {
    /// The one group, 0 for all.
    group: u32,
    /// The member that they lead to, 0 for any.
    member: u32,
    /// Of that member.
    filter: Filter,
}

impl BucketFilter {
    /// `nh_valid_dump_bucket_req`.
    pub(super) fn of(request: &[u8], msg: &mut Option<&'static str>) -> Result<Self, i32> {
        // An attribute that is wrong has no text.
        let attrs = parse(request, &DUMP_BUCKET_POLICY, &mut None)?;
        // `nh_valid_dump_nhid`.
        let id_of = |id: Option<u32>, msg: &mut Option<&'static str>| match id {
            Some(0) => refuse(msg, "Invalid nexthop id"),
            id => Ok(id.unwrap_or(0)),
        };
        let group = id_of(attrs.u32(NHA_ID), msg)?;
        let nested = parse_nested(&attrs, NHA_RES_BUCKET, &DUMP_RES_BUCKET_POLICY, msg)?;
        let member = nested.and_then(|nested| nested.u32(RES_BUCKET_NH_ID));
        let filter = Filter {
            groups: false,
            family: request[NLMSG_HDRLEN],
            dev: attrs.u32(NHA_OIF).unwrap_or(0),
            master: attrs.u32(NHA_MASTER).unwrap_or(0),
        };
        let member = id_of(member, msg)?;
        filter.check(request, msg)?;
        Ok(Self {
            group,
            member,
            filter,
        })
    }
}

impl Filter {
    /// `__nh_valid_dump_req`.
    pub(super) fn check(&self, request: &[u8], msg: &mut Option<&'static str>) -> Result<(), i32> {
        if self.dev > i32::MAX as u32 {
            return refuse(msg, "Invalid device index");
        }
        if self.master > i32::MAX as u32 {
            return refuse(msg, "Invalid master device index");
        }
        let nhm = &request[NLMSG_HDRLEN..NLMSG_HDRLEN + HDR_LEN];
        if nhm[1..].iter().any(|byte| *byte != 0) {
            return refuse(msg, "Invalid values in header for nexthop dump request");
        }
        Ok(())
    }
}

/// A group and its buckets.
type Buckets = (Shown, TcbArc<Group>, TcbArc<Table>);

impl BucketFilter {
    /// The first group of the dump with a number from `from` on.
    pub(super) fn group_from(
        &self,
        net_ns_id: u64,
        from: usize,
        msg: &mut Option<&'static str>,
    ) -> Result<Option<Buckets>, i32> {
        if self.group != 0 {
            if from > self.group as usize {
                return Ok(None);
            }
            return find_resilient(net_ns_id, self.group, msg).map(Some);
        }
        let mut from = from;
        while let Some(id) = nexthop::next_resilient(net_ns_id, from) {
            // It may be gone since.
            if let Ok(found) = find_resilient(net_ns_id, id, &mut None) {
                return Ok(Some(found));
            }
            from = id as usize + 1;
        }
        Ok(None)
    }

    /// The message about the bucket `at`, if the dump is of it.
    pub(super) fn message(
        &self,
        (shown, group, table): &Buckets,
        at: u16,
        seq: u32,
    ) -> Option<Vec<u8>> {
        let bucket = table.bucket(at);
        let member = group.member_of(bucket)?;
        let passes =
            self.filter.passes_info(&member.info) && (self.member == 0 || self.member == member.id);
        passes.then(|| build_bucket(shown, at, bucket, super::NLM_F_MULTI, seq))
    }
}

/// `nh_fill_node`. `op_flags` are the NHA_OP_FLAGS of who asks.
pub(super) fn build(shown: &Shown, msg_type: u16, flags: u16, seq: u32, op_flags: u32) -> Vec<u8> {
    let (family, scope, nh_flags) = match &shown.shape {
        Shape::Group(_) => (0, 0, 0),
        Shape::Single(info) => {
            let scope = match info.gateway {
                _ if info.blackhole => 0,
                // `nexthop_create`: nobody looks for the way to the end of a tunnel.
                None if info.family == AF_INET && !info.fdb => RT_SCOPE_HOST,
                // `fib_check_nh_v4_gw`: the scope of the route to it.
                Some(_) if info.own_gateway => RT_SCOPE_HOST,
                _ => RT_SCOPE_LINK,
            };
            let onlink = if info.onlink { RTNH_F_ONLINK } else { 0 };
            (info.family, scope, onlink)
        }
    };
    let mut body = alloc::vec![family, scope, shown.protocol, 0];
    body.extend_from_slice(&nh_flags.to_ne_bytes());
    push_rtattr(&mut body, NHA_ID, &shown.id.to_ne_bytes());
    match &shown.shape {
        Shape::Group(group) => push_group(&mut body, group, op_flags),
        Shape::Single(info) => {
            if info.blackhole {
                push_rtattr(&mut body, NHA_BLACKHOLE, &[]);
            } else if info.fdb {
                push_rtattr(&mut body, NHA_FDB, &[]);
                if info.dst_port != 0 {
                    push_rtattr(&mut body, NHA_DST_PORT, &info.dst_port.to_be_bytes());
                }
            } else {
                push_rtattr(&mut body, NHA_OIF, &info.ifindex.to_ne_bytes());
            }
            match info.gateway {
                Some(Gateway::V4(ip)) => push_rtattr(&mut body, NHA_GATEWAY, &ip.0),
                Some(Gateway::V6(ip)) => push_rtattr(&mut body, NHA_GATEWAY, &ip),
                None => {}
            }
        }
    }
    frame_message(msg_type, flags, seq, 0, &body)
}

/// `nla_put_nh_group`.
fn push_group(body: &mut Vec<u8>, group: &Group, op_flags: u32) {
    if group.fdb {
        push_rtattr(body, NHA_FDB, &[]);
    }
    let group_type = match group.table {
        Some(_) => TYPE_RESILIENT,
        None => TYPE_MPATH,
    };
    push_rtattr(body, NHA_GROUP_TYPE, &group_type.to_ne_bytes());
    let mut entries = Vec::with_capacity(8 * group.members.len());
    for member in group.members.iter() {
        entries.extend_from_slice(&member.id.to_ne_bytes());
        entries.extend_from_slice(&(member.weight - 1).to_le_bytes());
        entries.extend_from_slice(&[0; 2]);
    }
    push_rtattr(body, NHA_GROUP, &entries);
    if let Some(table) = &group.table {
        push_table(body, table);
    }
    if op_flags & DUMP_STATS != 0 {
        push_stats(body, group, op_flags & DUMP_HW_STATS != 0);
    }
    push_rtattr(body, NHA_OP_FLAGS, &WIDE_WEIGHTS.to_ne_bytes());
}

/// `nla_put_nh_group_res`.
fn push_table(body: &mut Vec<u8>, table: &Table) {
    let ticks = |ns: u64| ((ns / CLOCK_NS) as u32).to_ne_bytes();
    let (idle, unbalanced) = table.timers();
    let since = table.unbalanced_for() / CLOCK_NS;
    let mut nest = Vec::new();
    push_rtattr(&mut nest, RES_GROUP_BUCKETS, &table.count().to_ne_bytes());
    push_rtattr(&mut nest, RES_GROUP_IDLE_TIMER, &ticks(idle));
    push_rtattr(&mut nest, RES_GROUP_UNBALANCED_TIMER, &ticks(unbalanced));
    push_rtattr(&mut nest, RES_GROUP_UNBALANCED_TIME, &since.to_ne_bytes());
    push_rtattr(body, NHA_RES_GROUP | NLA_F_NESTED, &nest);
}

/// `nh_fill_res_bucket`: the bucket `at` of the group `shown`.
fn build_bucket(shown: &Shown, at: u16, bucket: &Bucket, flags: u16, seq: u32) -> Vec<u8> {
    let mut body = alloc::vec![0, 0, shown.protocol, 0, 0, 0, 0, 0];
    push_rtattr(&mut body, NHA_ID, &shown.id.to_ne_bytes());
    let idle = bucket.idle_ns() / CLOCK_NS;
    let mut nest = Vec::new();
    push_rtattr(&mut nest, RES_BUCKET_INDEX, &at.to_ne_bytes());
    push_rtattr(
        &mut nest,
        RES_BUCKET_NH_ID,
        &bucket.member_id().to_ne_bytes(),
    );
    push_rtattr(&mut nest, RES_BUCKET_IDLE_TIME, &idle.to_ne_bytes());
    push_rtattr(&mut body, NHA_RES_BUCKET | NLA_F_NESTED, &nest);
    frame_message(RTM_NEWNEXTHOPBUCKET, flags, seq, 0, &body)
}

/// `nexthop_bucket_notify`: the buckets `moved` of the group `shown` lead to another
/// member now.
pub(crate) fn tell_buckets(net_ns_id: u64, shown: &Shown, moved: &[u16]) {
    let Shape::Group(group) = &shown.shape else {
        return;
    };
    let Some(table) = &group.table else {
        return;
    };
    for at in moved {
        let message = build_bucket(shown, *at, table.bucket(*at), NLM_F_REPLACE, 0);
        super::multicast(net_ns_id, NEXTHOP_GROUP, &message);
    }
}

/// `nla_put_nh_group_stats`: how many packets each member was chosen for. No device
/// counts them itself.
fn push_stats(body: &mut Vec<u8>, group: &Group, hardware: bool) {
    const NHA_GROUP_STATS_ENTRY: u16 = 1;
    const ENTRY_ID: u16 = 1;
    const ENTRY_PACKETS: u16 = 2;
    const ENTRY_PACKETS_HW: u16 = 3;
    push_rtattr(
        body,
        NHA_HW_STATS_ENABLE,
        &u32::from(group.hw_stats).to_ne_bytes(),
    );
    if hardware && group.hw_stats {
        push_rtattr(body, NHA_HW_STATS_USED, &0u32.to_ne_bytes());
    }
    let mut stats = Vec::new();
    for member in group.members.iter() {
        let mut entry = Vec::new();
        push_rtattr(&mut entry, ENTRY_ID, &member.id.to_ne_bytes());
        // `nla_put_uint`.
        let packets = member.packets();
        match u32::try_from(packets) {
            Ok(packets) => push_rtattr(&mut entry, ENTRY_PACKETS, &packets.to_ne_bytes()),
            Err(_) => push_rtattr(&mut entry, ENTRY_PACKETS, &packets.to_ne_bytes()),
        }
        if hardware {
            push_rtattr(&mut entry, ENTRY_PACKETS_HW, &0u32.to_ne_bytes());
        }
        push_rtattr(&mut stats, NHA_GROUP_STATS_ENTRY | NLA_F_NESTED, &entry);
    }
    // An attribute holds 64 KiB: those of a larger group are left out.
    if stats.len() <= usize::from(u16::MAX) - 4 {
        push_rtattr(body, NHA_GROUP_STATS | NLA_F_NESTED, &stats);
    }
}
