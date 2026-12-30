// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `net/ipv6/route.c`).

//! Whether the next hop of a route that RTM_NEWROUTE asks for can be reached,
//! and the device it is reached through (`fib_check_nh`, `fib6_nh_init`).

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::errno;

use super::{
    find_attr, push_rtattr, AF_INET, AF_INET6, EINVAL, ENETUNREACH, ENODEV, RTA_GATEWAY,
    RTA_PREFSRC, RTN_LOCAL, RTN_UNICAST,
};
use crate::ipv4::Ipv4Addr;
use crate::nexthop::Gateway;
use crate::route::{default_kind, refusal, Scope};

const ENETDOWN: i32 = errno::ENETDOWN as i32;

/// RTNH_F_ONLINK in `rtm_flags`: the gateway is on the link whatever the
/// routes say.
const RTNH_F_ONLINK: u32 = 4;

pub(super) fn wants_onlink(request: &[u8]) -> bool {
    const AT: usize = super::NLMSG_HDRLEN + 8;
    let flags = request.get(AT..AT + 4).and_then(|raw| raw.try_into().ok());
    flags.is_some_and(|raw| u32::from_ne_bytes(raw) & RTNH_F_ONLINK != 0)
}

/// The gateway of a next hop with the family of that.
pub(super) const RTA_VIA: u16 = 18;

/// Whether a route request has a next hop that there is no support for: a tunnel
/// (RTA_ENCAP_TYPE).
pub(super) fn unsupported(request: &[u8]) -> bool {
    const RTA_ENCAP_TYPE: u16 = 21;
    find_attr(request, 12, RTA_ENCAP_TYPE).is_some()
}

/// `fib_gw_from_via`: the router in the value of RTA_VIA (`struct rtvia`).
fn router_of_via(raw: &[u8], msg: &mut Option<&'static str>) -> Result<Gateway, i32> {
    let mut refuse = |text: &'static str| {
        *msg = Some(text);
        Err(EINVAL)
    };
    let Some((family, ip)) = raw.split_first_chunk::<2>() else {
        return refuse("Invalid attribute length for RTA_VIA");
    };
    let family = u16::from_ne_bytes(*family);
    if family == u16::from(AF_INET) {
        match <[u8; 4]>::try_from(ip) {
            Ok(ip) => Ok(Gateway::V4(Ipv4Addr(ip))),
            Err(_) => refuse("Invalid IPv4 address in RTA_VIA"),
        }
    } else if family == u16::from(AF_INET6) {
        match <[u8; 16]>::try_from(ip) {
            Ok(ip) => Ok(Gateway::V6(ip)),
            Err(_) => refuse("Invalid IPv6 address in RTA_VIA"),
        }
    } else {
        refuse("Unsupported address family in RTA_VIA")
    }
}

/// `rtm_to_fib_config`, `fib_get_nhs`: the router of an IPv4 next hop with these values
/// of RTA_GATEWAY and RTA_VIA, of which there may be one. 0.0.0.0 is none.
pub(super) fn gateway4(
    gateway: Option<&[u8]>,
    via: Option<&[u8]>,
    msg: &mut Option<&'static str>,
) -> Result<Option<Gateway>, i32> {
    let router = match (gateway, via) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => {
            *msg = Some("Nexthop configuration can not contain both GATEWAY and VIA");
            return Err(EINVAL);
        }
        (Some(raw), None) => {
            let ip: [u8; 4] = raw.try_into().map_err(|_| EINVAL)?;
            Gateway::from(ip)
        }
        (None, Some(raw)) => router_of_via(raw, msg)?,
    };
    Ok(Some(router).filter(|router| *router != Gateway::V4(Ipv4Addr::UNSPECIFIED)))
}

/// `fib_nexthop_info`: add the gateway of an IPv4 next hop to the message `body`, one
/// with an IPv6 address as RTA_VIA.
pub(super) fn push_gateway4(body: &mut Vec<u8>, gateway: Gateway) {
    match gateway {
        Gateway::V4(ip) => push_rtattr(body, RTA_GATEWAY, &ip.0),
        Gateway::V6(router) => push_via(body, &router),
    }
}

/// RTA_VIA with the IPv6 address `router`.
pub(super) fn push_via(body: &mut Vec<u8>, router: &[u8; 16]) {
    let mut via = [0; 18];
    via[..2].copy_from_slice(&u16::from(AF_INET6).to_ne_bytes());
    via[2..].copy_from_slice(router);
    push_rtattr(body, RTA_VIA, &via);
}

/// `fib_valid_prefsrc`: the source that a new IPv4 route prefers is an address of
/// this host.
pub(super) fn check_source4(
    net_ns_id: u64,
    source: Option<[u8; 4]>,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    if source.is_some_and(|source| !crate::iface::is_local_addr_in(net_ns_id, source)) {
        *msg = Some("Invalid prefsrc address");
        return Err(EINVAL);
    }
    Ok(())
}

/// RTA_PREFSRC of a request about an IPv6 route (`rtm_to_fib6_config`); all 0 is none.
pub(super) fn source6(request: &[u8]) -> Result<Option<[u8; 16]>, i32> {
    let Some(raw) = find_attr(request, 12, RTA_PREFSRC) else {
        return Ok(None);
    };
    let source: [u8; 16] = raw.try_into().map_err(|_| EINVAL)?;
    Ok((source != [0; 16]).then_some(source))
}

/// `ip6_route_info_create_nh`: the source that a new IPv6 route out of `dev` prefers is an
/// address of this host, and of `dev` if it counts on its link alone.
pub(super) fn check_source6(
    net_ns_id: u64,
    source: Option<[u8; 16]>,
    dev: &str,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    if source.is_some_and(|source| !crate::ipv6::addrs::is_local_for(net_ns_id, dev, &source)) {
        *msg = Some("Invalid source address");
        return Err(EINVAL);
    }
    Ok(())
}

/// `fib_create_info`: the type of a new IPv4 route, which is that of its table
/// if the request names none. Returns whether it refuses its packets
/// (`fib_props`): such a route has no next hop. `has_hops` says that the request
/// names a device or several next hops.
#[inline(never)]
pub(super) fn check_type4(
    route: &mut crate::AdminIpv4Route,
    has_hops: bool,
    msg: &mut Option<&'static str>,
) -> Result<bool, i32> {
    if route.kind == 0 {
        route.kind = default_kind(route.table);
        return Ok(false);
    }
    // `fib_props[].scope`: local; broadcast and anycast; NAT and xresolve.
    let least = match route.kind {
        RTN_LOCAL => 254,
        3 | 4 => 253,
        10 | 11 => 255,
        _ => 0,
    };
    if least > route.scope as u8 {
        *msg = Some("Invalid scope");
        return Err(EINVAL);
    }
    let refuses = refusal(route.kind).is_some();
    if refuses && (route.gateway.is_some() || has_hops) {
        *msg = Some("Gateway, device and multipath can not be specified for this route type");
        return Err(EINVAL);
    }
    Ok(refuses)
}

/// `ip6_route_info_create`: the type of a new IPv6 route, unicast if the request
/// names none. Returns whether it refuses its packets (`RTF_REJECT`): the
/// gateway and the device of such a one do not count, it is a route out of lo.
#[inline(never)]
pub(super) fn check_type6(
    route: &mut crate::AdminIpv6Route,
    msg: &mut Option<&'static str>,
) -> Result<bool, i32> {
    /// `RTN_MAX`.
    const RTN_MAX: u8 = 11;
    if route.kind > RTN_MAX {
        *msg = Some("Invalid route type");
        return Err(EINVAL);
    }
    if route.kind == 0 {
        route.kind = RTN_UNICAST;
    }
    let refuses = refusal(route.kind).is_some();
    if refuses {
        route.gateway = None;
    }
    Ok(refuses)
}

fn is_up(net_ns_id: u64, dev: &str) -> bool {
    crate::iface::lookup_in(net_ns_id, dev).is_some_and(|dev| dev.link_up)
}

/// `fib_check_nh`: the device of a new IPv4 route of `table`. `oif` is the one
/// that the request names.
#[inline(never)]
pub(super) fn check4(
    net_ns_id: u64,
    table: u32,
    scope: Scope,
    gateway: Option<Gateway>,
    oif: Option<&str>,
    onlink: bool,
    msg: &mut Option<&'static str>,
) -> Result<String, i32> {
    let mut refuse = |text: &'static str, errno: i32| {
        *msg = Some(text);
        Err(errno)
    };
    let Some(gateway) = gateway else {
        // `fib_check_nh_nongw`. A local address (scope host) may be there
        // before its device is up.
        let dev = oif.ok_or(ENODEV)?;
        if scope != Scope::Host && onlink {
            return refuse(
                "Invalid flags for nexthop - PERVASIVE and ONLINK can not be set",
                EINVAL,
            );
        }
        if scope != Scope::Host && !is_up(net_ns_id, dev) {
            return refuse("Device for nexthop is not up", ENETDOWN);
        }
        return Ok(String::from(dev));
    };
    if scope == Scope::Host {
        return refuse("Route with host scope can not have a gateway", EINVAL);
    }
    let gateway = match gateway {
        // `fib_check_nh_v6_gw`.
        Gateway::V6(router) => {
            return check6(net_ns_id, table, Some(router), None, oif, onlink, msg);
        }
        Gateway::V4(ip) => ip,
    };
    // `fib_check_nh_v4_gw`.
    if onlink {
        if scope != Scope::Universe {
            return refuse("Nexthop has invalid scope", EINVAL);
        }
        let Some(dev) = oif else {
            return refuse("Nexthop device required for onlink", ENODEV);
        };
        if !is_up(net_ns_id, dev) {
            return refuse("Nexthop device is not up", ENETDOWN);
        }
        // `inet_addr_type_dev_table`: not of type RTN_UNICAST.
        let other = matches!(gateway.0[0], 0 | 224..=239) || gateway == Ipv4Addr::BROADCAST;
        if other || crate::iface::is_local_addr_in(net_ns_id, gateway.0) {
            return refuse("Nexthop has invalid gateway", EINVAL);
        }
        return Ok(String::from(dev));
    }
    let Some(found) = crate::route::gateway_route(net_ns_id, gateway, oif, table, scope) else {
        return refuse("Nexthop has invalid gateway", ENETUNREACH);
    };
    if !is_up(net_ns_id, &found.iface) {
        return Err(ENETDOWN);
    }
    Ok(found.iface)
}

/// `fib6_nh_init`: the device of a new IPv6 route of `table` that prefers `prefsrc` as a
/// source.
#[inline(never)]
pub(super) fn check6(
    net_ns_id: u64,
    table: u32,
    gateway: Option<[u8; 16]>,
    prefsrc: Option<[u8; 16]>,
    oif: Option<&str>,
    onlink: bool,
    msg: &mut Option<&'static str>,
) -> Result<String, i32> {
    let mut refuse = |text: &'static str, errno: i32| {
        *msg = Some(text);
        Err(errno)
    };
    if onlink && oif.is_none() {
        return refuse("Nexthop device required for onlink", ENODEV);
    }
    let mut dev = oif.map(String::from);
    // `ip6_validate_gw`.
    if let Some(gateway) = gateway {
        let link_local = gateway[0] == 0xfe && gateway[1] & 0xc0 == 0x80;
        if gateway[0] == 0xff {
            return refuse("Invalid gateway address", EINVAL);
        }
        if !link_local && !onlink {
            // `ip6_route_check_nh`.
            let found =
                crate::ipv6::route::gateway_device_in(net_ns_id, table, &gateway, oif, prefsrc);
            dev = Some(found.ok_or(errno::EHOSTUNREACH as i32)?);
        }
        let Some(dev) = dev.as_deref() else {
            return refuse("Egress device not specified", EINVAL);
        };
        if dev == "lo" {
            return refuse(
                "Egress device can not be loopback device for this route",
                EINVAL,
            );
        }
        let own = if link_local {
            crate::ipv6::addrs::is_local_on_in(net_ns_id, dev, &gateway)
        } else {
            crate::ipv6::addrs::is_local_in(net_ns_id, &gateway)
        };
        if own {
            return refuse("Gateway can not be a local address", EINVAL);
        }
    }
    let dev = dev.ok_or(ENODEV)?;
    if crate::ipv6::conf::drops_all(net_ns_id, &dev) {
        return refuse("IPv6 is disabled on nexthop device", errno::EACCES as i32);
    }
    if !is_up(net_ns_id, &dev) {
        return refuse("Nexthop device is not up", ENETDOWN);
    }
    Ok(dev)
}
