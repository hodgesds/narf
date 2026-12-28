// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_semantics.c`,
// `net/ipv6/route.c`).

//! Whether the next hop of a route that RTM_NEWROUTE asks for can be reached,
//! and the device it is reached through (`fib_check_nh`, `fib6_nh_init`).

use alloc::string::String;

use narf_lib::errno;

use super::{EINVAL, ENETUNREACH, ENODEV, RTN_LOCAL, RTN_UNICAST};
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

/// Whether a route request has a next hop that there is no support for: a tunnel
/// (RTA_ENCAP_TYPE) or a gateway of the other family (RTA_VIA).
pub(super) fn unsupported(request: &[u8]) -> bool {
    const RTA_VIA: u16 = 18;
    const RTA_ENCAP_TYPE: u16 = 21;
    [RTA_VIA, RTA_ENCAP_TYPE]
        .iter()
        .any(|kind| super::find_attr(request, 12, *kind).is_some())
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
    gateway: Option<[u8; 4]>,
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
        if gateway[0] >= 224 || crate::iface::is_local_addr_in(net_ns_id, gateway) {
            return refuse("Nexthop has invalid gateway", EINVAL);
        }
        return Ok(String::from(dev));
    }
    let gateway = crate::ipv4::Ipv4Addr(gateway);
    let Some(found) = crate::route::gateway_route(net_ns_id, gateway, oif, table, scope) else {
        return refuse("Nexthop has invalid gateway", ENETUNREACH);
    };
    if !is_up(net_ns_id, &found.iface) {
        return Err(ENETDOWN);
    }
    Ok(found.iface)
}

/// `fib6_nh_init`: the device of a new IPv6 route of `table`.
#[inline(never)]
pub(super) fn check6(
    net_ns_id: u64,
    table: u32,
    gateway: Option<[u8; 16]>,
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
            let found = crate::ipv6::route::gateway_device_in(net_ns_id, table, &gateway, oif);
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
    if !is_up(net_ns_id, &dev) {
        return refuse("Nexthop device is not up", ENETDOWN);
    }
    Ok(dev)
}
