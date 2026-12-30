// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `net/ipv6/route.c`).

//! RTA_MULTIPATH: routes with several next hops, which one request adds, deletes
//! or is told of.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;

use super::{
    iface_name_for_index_in, next_hop, push_rtattr, rta_align, via_nexthop, MutationAuthority,
    RouteEvent, EEXIST, EINVAL, ENODEV, EOPNOTSUPP, EPERM, ESRCH, MAX_CONFIGURED, NLM_F_APPEND,
    NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, RTA_GATEWAY,
};
use crate::route::{refusal, Gateway, Hop, HopMatch, Scope};

pub(super) const RTA_MULTIPATH: u16 = 9;
/// `sizeof(struct rtnexthop)`: the length, the flags, the weight less one, and
/// the device.
pub(super) const RTNH_LEN: usize = 8;

const RTNH_F_DEAD: u8 = 1;
const RTNH_F_ONLINK: u8 = 4;
const RTNH_F_LINKDOWN: u8 = 16;

/// One next hop of a request.
struct Asked<'a> {
    onlink: bool,
    weight: u16,
    /// 0 is none.
    ifindex: u32,
    gateway: Option<&'a [u8]>,
    /// RTA_VIA, which IPv6 does not look at.
    via: Option<&'a [u8]>,
}

impl Asked<'_> {
    /// `fib_get_nhs`: the gateway of an IPv4 next hop.
    fn gateway4(&self, msg: &mut Option<&'static str>) -> Result<Option<Gateway>, i32> {
        next_hop::gateway4(self.gateway, self.via, msg)
    }

    fn device(&self, net_ns_id: u64) -> Result<Option<String>, i32> {
        match self.ifindex {
            0 => Ok(None),
            ifindex => iface_name_for_index_in(net_ns_id, ifindex)
                .map(Some)
                .ok_or(ENODEV),
        }
    }

    /// The gateway of an IPv6 next hop, `None` for none and for the unspecified address.
    fn gateway6(&self) -> Result<Option<[u8; 16]>, i32> {
        let Some(raw) = self.gateway else {
            return Ok(None);
        };
        let gateway: [u8; 16] = raw.try_into().map_err(|_| EINVAL)?;
        Ok(Some(gateway).filter(|gateway| *gateway != [0; 16]))
    }
}

/// The value of RTA_MULTIPATH, if the route request has one.
pub(super) fn attr(request: &[u8]) -> Option<&[u8]> {
    super::find_attr(request, 12, RTA_MULTIPATH)
}

/// `fib_count_nexthops`, `fib_get_nhs`, `rtm_to_fib6_multipath_config`: the next
/// hops in the value of RTA_MULTIPATH, at least one.
fn parse<'a>(mut raw: &'a [u8], msg: &mut Option<&'static str>) -> Result<Vec<Asked<'a>>, i32> {
    let mut refuse = |text: &'static str| {
        *msg = Some(text);
        Err(EINVAL)
    };
    let mut hops = Vec::new();
    while !raw.is_empty() {
        // `rtnh_ok`.
        let len = raw
            .get(..2)
            .map_or(0, |len| usize::from(u16::from_ne_bytes([len[0], len[1]])));
        let Some(hop) = raw.get(..len).filter(|hop| hop.len() >= RTNH_LEN) else {
            return refuse("Invalid nexthop configuration - extra data after nexthops");
        };
        if hop[2] & (RTNH_F_DEAD | RTNH_F_LINKDOWN) != 0 {
            return refuse("Invalid flags for nexthop - can not contain DEAD or LINKDOWN");
        }
        let (gateway, via) = gateway_of(&hop[RTNH_LEN..])?;
        hops.push(Asked {
            onlink: hop[2] & RTNH_F_ONLINK != 0,
            weight: u16::from(hop[3]) + 1,
            ifindex: u32::from_ne_bytes([hop[4], hop[5], hop[6], hop[7]]),
            gateway,
            via,
        });
        raw = raw.get(rta_align(len)..).unwrap_or(&[]);
    }
    if hops.is_empty() {
        return refuse("Invalid nexthop configuration - no valid nexthops");
    }
    Ok(hops)
}

/// The values of RTA_GATEWAY and RTA_VIA.
type Gateways<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

/// RTA_GATEWAY and RTA_VIA among the attributes of a next hop. A tunnel (RTA_ENCAP) is
/// `EOPNOTSUPP`.
fn gateway_of(mut attrs: &[u8]) -> Result<Gateways<'_>, i32> {
    const RTA_ENCAP_TYPE: u16 = 21;
    const RTA_ENCAP: u16 = 22;
    let (mut gateway, mut via) = (None, None);
    while let [a, b, c, d, ..] = *attrs {
        let len = usize::from(u16::from_ne_bytes([a, b]));
        let Some(value) = attrs.get(4..len) else {
            break;
        };
        match u16::from_ne_bytes([c, d]) & 0x3fff {
            RTA_GATEWAY => gateway = Some(value),
            next_hop::RTA_VIA => via = Some(value),
            RTA_ENCAP_TYPE | RTA_ENCAP => return Err(EOPNOTSUPP),
            _ => {}
        }
        attrs = attrs.get(rta_align(len)..).unwrap_or(&[]);
    }
    Ok((gateway, via))
}

/// `fib_create_info` with RTA_MULTIPATH `raw`: add `route` with these next hops.
/// `oif`, if given, has to be the device of the first, as the gateway of `route`
/// has to be its gateway. Returns what [`via_nexthop::insert4`] does.
#[inline(never)]
pub(super) fn add4(
    authority: &MutationAuthority<'_>,
    route: &crate::AdminIpv4Route,
    raw: &[u8],
    oif: Option<&str>,
    nlflags: u16,
    msg: &mut Option<&'static str>,
) -> Result<Option<RouteEvent>, i32> {
    // Its routes lead out of more than one device.
    if !authority.net_admin {
        return Err(EPERM);
    }
    let net_ns_id = authority.net_ns_id;
    let mut hops = Vec::new();
    let asked = parse(raw, msg)?;
    if route.scope == Scope::Host && asked.len() != 1 {
        *msg = Some("Route with host scope can not have multiple nexthops");
        return Err(EINVAL);
    }
    // `check_room` counts the route as one.
    if net_ns_id != 0 && crate::route::hops_in(net_ns_id) + asked.len() > MAX_CONFIGURED {
        return Err(narf_lib::errno::ENOBUFS as i32);
    }
    for asked in &asked {
        let gateway = asked.gateway4(msg)?;
        let named = asked.device(net_ns_id)?;
        if hops.is_empty() {
            if oif.is_some_and(|oif| named.as_deref() != Some(oif)) {
                *msg = Some("Nexthop device index does not match RTA_OIF");
                return Err(EINVAL);
            }
            if route.gateway.is_some() && route.gateway != gateway {
                *msg = Some("Nexthop gateway does not match RTA_GATEWAY or RTA_VIA");
                return Err(EINVAL);
            }
        }
        let iface = next_hop::check4(
            net_ns_id,
            route.table,
            route.scope,
            gateway,
            named.as_deref(),
            asked.onlink,
            msg,
        )?;
        let dev = crate::iface::lookup_in(net_ns_id, &iface).ok_or(ENODEV)?;
        hops.push(Hop {
            gateway,
            weight: asked.weight,
            onlink: asked.onlink,
            linkdown: AtomicBool::new(dev.no_carrier()),
            dead: AtomicBool::new(false),
            iface,
        });
    }
    next_hop::check_source4(net_ns_id, route.preferred_src, msg)?;
    let devices: Vec<_> = hops
        .iter()
        .filter_map(|hop| crate::iface::lookup_in(net_ns_id, &hop.iface))
        .collect();
    let alias = route.out_of(net_ns_id, String::new()).through(hops);
    let event = via_nexthop::insert4(alias, nlflags, true)?;
    devices.iter().for_each(crate::route::recheck_device);
    Ok(event)
}

/// The next hops that an RTM_DELROUTE of an IPv4 route names in RTA_MULTIPATH
/// (`fib_nh_match`).
pub(super) fn named4(
    net_ns_id: u64,
    request: &[u8],
    msg: &mut Option<&'static str>,
) -> Result<Vec<HopMatch>, i32> {
    let Some(raw) = attr(request) else {
        return Ok(Vec::new());
    };
    let hops = parse(raw, msg)?;
    let named = |hop: &Asked<'_>| -> Result<HopMatch, i32> {
        let gateway = hop.gateway4(msg)?;
        Ok((hop.device(net_ns_id)?, gateway))
    };
    hops.iter().map(named).collect()
}

/// `ip6_route_multipath_add`: `route` with each next hop in `raw`, and the weight of that.
/// They are to become siblings, so each needs a gateway, and none is named twice
/// (`ip6_route_info_append`).
#[inline(never)]
pub(super) fn hops6(
    authority: &MutationAuthority<'_>,
    route: &crate::AdminIpv6Route,
    raw: &[u8],
    oif: Option<&str>,
    onlink: bool,
    msg: &mut Option<&'static str>,
) -> Result<Vec<(crate::ipv6::route::Route, u16)>, i32> {
    if !authority.net_admin {
        return Err(EPERM);
    }
    let net_ns_id = authority.net_ns_id;
    let mut entries: Vec<(crate::ipv6::route::Route, u16)> = Vec::new();
    for asked in &parse(raw, msg)? {
        let gateway = asked.gateway6()?.or(route.gateway);
        if gateway.is_none() || refusal(route.kind).is_some() {
            *msg = Some("Device only routes can not be added for IPv6 using the multipath API.");
            return Err(EINVAL);
        }
        let named = asked.device(net_ns_id)?;
        let dev = next_hop::check6(
            net_ns_id,
            route.table,
            gateway,
            route.preferred_src,
            named.as_deref().or(oif),
            onlink || asked.onlink,
            msg,
        )?;
        next_hop::check_source6(net_ns_id, route.preferred_src, &dev, msg)?;
        if entries
            .iter()
            .any(|(other, _)| other.iface == dev && other.gateway == gateway)
        {
            return Err(EEXIST);
        }
        let hop = crate::AdminIpv6Route { gateway, ..*route };
        entries.push((hop.out_of(dev), asked.weight));
    }
    Ok(entries)
}

/// The second half of `ip6_route_multipath_add`: add `route` once for each of `hops`. If
/// one is refused, those before it go again, but what they replaced does not come back.
/// One of `events` tells of the route with all its next hops, or if one is refused with
/// those before it, whose ends the others tell of then.
#[inline(never)]
pub(super) fn add6(
    net_ns_id: u64,
    route: &crate::AdminIpv6Route,
    hops: Vec<(crate::ipv6::route::Route, u16)>,
    mut nlflags: u16,
    events: &mut Vec<RouteEvent>,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    use crate::ipv6::route::{insert_share_in, siblings_of_in, take_in};
    let table = route.table;
    let replaces = nlflags & NLM_F_REPLACE != 0;
    let told = (nlflags & NLM_F_APPEND)
        | match replaces {
            true => NLM_F_REPLACE,
            false => NLM_F_CREATE,
        };
    let mut added: Vec<crate::ipv6::route::Route> = Vec::new();
    let mut result = Ok(());
    for (entry, weight) in hops {
        let (sibling, share) = (entry.clone(), route.share(weight));
        if let Err(errno) = insert_share_in(net_ns_id, table, share, sibling, nlflags, true) {
            if replaces && !added.is_empty() {
                *msg = Some(
                    "ipv6: multipath route replace failed (check consistency of installed routes)",
                );
            }
            result = Err(errno);
            break;
        }
        added.push(entry);
        // The flags are for the route as a whole.
        nlflags &= !(NLM_F_EXCL | NLM_F_REPLACE);
        nlflags |= NLM_F_CREATE;
    }
    // `ip6_route_mpath_notify`: those that were appended to others are told of with them.
    let appended = told & NLM_F_APPEND != 0;
    let first = added.first();
    if let Some(group) = first.and_then(|first| siblings_of_in(net_ns_id, table, first, appended)) {
        let whole = crate::ipv6::route::Added { group, flags: told };
        events.push(super::ipv6_route_added(net_ns_id, &whole));
    }
    if result.is_err() {
        for entry in &added {
            let gone = take_in(net_ns_id, &key_of(table, entry), true);
            events.extend(gone.map(|gone| super::ipv6_route_deleted(net_ns_id, &gone)));
        }
    }
    result
}

fn key_of(table: u32, route: &crate::ipv6::route::Route) -> crate::ipv6::route::RouteKey<'_> {
    crate::ipv6::route::RouteKey {
        table,
        prefix: route.prefix,
        prefix_len: route.prefix_len,
        iface: Some(&route.iface),
        gateway: route.gateway,
        metric: route.metric,
        protocol: route.protocol,
    }
}

/// `ip6_route_multipath_del`: delete the route that `key` names for each next hop
/// in `raw`. The errno is that of the last one that is not there.
#[inline(never)]
pub(super) fn delete6(
    authority: &MutationAuthority<'_>,
    key: &crate::ipv6::route::RouteKey<'_>,
    raw: &[u8],
    events: &mut Vec<RouteEvent>,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    if !authority.net_admin {
        return Err(EPERM);
    }
    let net_ns_id = authority.net_ns_id;
    let mut result = Ok(());
    for asked in &parse(raw, msg)? {
        let named = asked.device(net_ns_id)?;
        let which = crate::ipv6::route::RouteKey {
            iface: named.as_deref().or(key.iface),
            gateway: asked.gateway6()?.or(key.gateway),
            ..*key
        };
        match crate::ipv6::route::take_in(net_ns_id, &which, true) {
            Some(gone) => events.push(super::ipv6_route_deleted(net_ns_id, &gone)),
            None => result = Err(ESRCH),
        }
    }
    result
}

/// `fib_add_nexthop`: a next hop as RTA_MULTIPATH shows it.
pub(super) struct Shown<'a> {
    pub(super) flags: u8,
    pub(super) weight: u16,
    pub(super) ifindex: u32,
    /// Of the family of the route.
    pub(super) gateway: Option<&'a [u8]>,
    /// The IPv6 address of the router of an IPv4 route.
    pub(super) via: Option<[u8; 16]>,
}

/// Add RTA_MULTIPATH with `hops` to the message `body`.
pub(super) fn push<'a>(body: &mut Vec<u8>, hops: impl Iterator<Item = Shown<'a>>) {
    let mut paths = Vec::new();
    for hop in hops {
        let mut path = alloc::vec![0, 0, hop.flags, (hop.weight - 1) as u8];
        path.extend_from_slice(&hop.ifindex.to_ne_bytes());
        if let Some(gateway) = hop.gateway {
            push_rtattr(&mut path, RTA_GATEWAY, gateway);
        }
        if let Some(router) = &hop.via {
            next_hop::push_via(&mut path, router);
        }
        let len = path.len() as u16;
        path[..2].copy_from_slice(&len.to_ne_bytes());
        paths.append(&mut path);
    }
    push_rtattr(body, RTA_MULTIPATH, &paths);
}

/// The next hops of an IPv4 route that has several (`fib_add_multipath`).
pub(super) fn push4(body: &mut Vec<u8>, hops: &[Hop]) {
    let shown = hops.iter().map(|hop| {
        let mut flags = 0;
        for (set, flag) in [
            (hop.unusable(), RTNH_F_DEAD),
            (hop.is_linkdown(), RTNH_F_LINKDOWN),
            (hop.onlink, RTNH_F_ONLINK),
        ] {
            if set {
                flags |= flag;
            }
        }
        let (gateway, via) = match &hop.gateway {
            Some(Gateway::V4(ip)) => (Some(&ip.0[..]), None),
            Some(Gateway::V6(router)) => (None, Some(*router)),
            None => (None, None),
        };
        Shown {
            flags,
            weight: hop.weight,
            ifindex: crate::iface::ifindex_of(&hop.iface).unwrap_or(0),
            gateway,
            via,
        }
    });
    push(body, shown);
}
