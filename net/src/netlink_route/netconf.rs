// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `RTM_GETNETCONF` and `RTM_NEWNETCONF` for IPv6 (`inet6_netconf_*`,
//! net/ipv6/addrconf.c): the `net.ipv6.conf` settings that routing daemons follow
//! (`ip -6 monitor netconf`).

use alloc::vec::Vec;

use narf_lib::sysctl::ipv6::{self as sysctl, Key};

use super::dump::{
    nlmsg_parse, Pol, Policy, Tb, NL_VALIDATE_DEPRECATED_STRICT, NL_VALIDATE_LIBERAL,
};
use super::{
    frame_message, iface_name_for_index_in, ifindex_for_name_in, multicast, push_rtattr, AF_INET6,
    EINVAL, NLMSG_HDRLEN, NLM_F_MULTI,
};

pub const RTM_NEWNETCONF: u16 = 80;
pub const RTM_DELNETCONF: u16 = 81;
pub const RTM_GETNETCONF: u16 = 82;

const NETCONFA_IFINDEX: u16 = 1;
const NETCONFA_FORWARDING: u16 = 2;
const NETCONFA_MC_FORWARDING: u16 = 4;
const NETCONFA_PROXY_NEIGH: u16 = 5;
const NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN: u16 = 6;
const NETCONFA_FORCE_FORWARDING: u16 = 9;

pub(super) const NETCONFA_IFINDEX_ALL: i32 = -1;
pub(super) const NETCONFA_IFINDEX_DEFAULT: i32 = -2;

/// `RTNLGRP_IPV6_NETCONF` as a legacy group mask.
const IPV6_NETCONF_GROUP: u32 = 1 << (25 - 1);

/// `devconf_ipv6_policy`.
const DEVCONF_IPV6_POLICY: Policy = Policy {
    maxtype: 9,
    strict_start: 0,
    entry: |ty| match ty {
        NETCONFA_IFINDEX => Pol::S32,
        _ => Pol::Unspec(0),
    },
};

/// The settings a message is about, the device by the kernel's own name.
#[derive(Clone, Copy, Debug)]
pub enum Place<'a> {
    All,
    Default,
    Device(&'a str),
}

/// What of them a message has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changed {
    /// `NETCONFA_ALL`.
    Everything,
    Forwarding,
    IgnoreLinkdown,
    ForceForwarding,
    ProxyNeigh,
}

/// `inet6_netconf_fill_devconf`.
fn fill(
    net_ns_id: u64,
    place: Place<'_>,
    ifindex: i32,
    what: Changed,
    seq: u32,
    flags: u16,
) -> Vec<u8> {
    let value = |key: Key| match place {
        Place::All => sysctl::all(net_ns_id, key),
        Place::Default => sysctl::default_value(net_ns_id, key),
        Place::Device(iface) => sysctl::device_in(net_ns_id, iface, key),
    };
    // `struct netconfmsg`, aligned.
    let mut body = Vec::new();
    body.extend_from_slice(&[AF_INET6, 0, 0, 0]);
    let mut put = |kind: u16, v: i32| push_rtattr(&mut body, kind, &v.to_ne_bytes());
    put(NETCONFA_IFINDEX, ifindex);
    let all = what == Changed::Everything;
    if all || what == Changed::Forwarding {
        put(NETCONFA_FORWARDING, value(Key::Forwarding));
    }
    if all {
        put(NETCONFA_MC_FORWARDING, value(Key::McForwarding));
    }
    if all || what == Changed::ProxyNeigh {
        put(NETCONFA_PROXY_NEIGH, value(Key::ProxyNdp));
    }
    if all || what == Changed::IgnoreLinkdown {
        let v = value(Key::IgnoreRoutesWithLinkdown);
        put(NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN, v);
    }
    if all || what == Changed::ForceForwarding {
        put(NETCONFA_FORCE_FORWARDING, value(Key::ForceForwarding));
    }
    frame_message(RTM_NEWNETCONF, flags, seq, 0, &body)
}

/// `inet6_netconf_notify_devconf`: tell the listeners of the namespace what `place`
/// has now.
pub(crate) fn notify(net_ns_id: u64, place: Place<'_>, what: Changed) {
    let ifindex = match place {
        Place::All => NETCONFA_IFINDEX_ALL,
        Place::Default => NETCONFA_IFINDEX_DEFAULT,
        Place::Device(iface) => match ifindex_for_name_in(net_ns_id, iface) {
            Some(ifindex) => ifindex as i32,
            None => return,
        },
    };
    let message = fill(net_ns_id, place, ifindex, what, 0, 0);
    multicast(net_ns_id, IPV6_NETCONF_GROUP, &message);
}

/// `__addrconf_sysctl_unregister`: the device of number `ifindex` has no settings any
/// more.
pub(crate) fn notify_gone(net_ns_id: u64, ifindex: u32) {
    let mut body = Vec::new();
    body.extend_from_slice(&[AF_INET6, 0, 0, 0]);
    push_rtattr(&mut body, NETCONFA_IFINDEX, &ifindex.to_ne_bytes());
    let message = frame_message(RTM_DELNETCONF, 0, 0, 0, &body);
    multicast(net_ns_id, IPV6_NETCONF_GROUP, &message);
}

/// `inet6_netconf_get_devconf`: the settings that the request names.
pub(super) fn get(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    seq: u32,
    msg: &mut Option<&'static str>,
) -> Result<Vec<u8>, i32> {
    // `inet6_netconf_valid_get_req`.
    if req.len() <= NLMSG_HDRLEN {
        *msg = Some("ipv6: Invalid header for netconf get request");
        return Err(EINVAL);
    }
    let validate = if strict {
        NL_VALIDATE_DEPRECATED_STRICT
    } else {
        NL_VALIDATE_LIBERAL
    };
    let mut extack = super::dump::ExtAck::default();
    let tb: Tb = nlmsg_parse(req, 1, &DEVCONF_IPV6_POLICY, validate, &mut extack)
        .inspect_err(|_| *msg = extack.msg)?;
    let mut others = tb.iter().enumerate();
    if strict && others.any(|(i, attr)| attr.is_some() && i != NETCONFA_IFINDEX as usize) {
        *msg = Some("ipv6: Unsupported attribute in netconf get request");
        return Err(EINVAL);
    }
    let attr = tb[NETCONFA_IFINDEX as usize].ok_or(EINVAL)?;
    let ifindex = super::dump::attr_u32(req, attr) as i32;
    let of = |place| fill(net_ns_id, place, ifindex, Changed::Everything, seq, 0);
    match ifindex {
        NETCONFA_IFINDEX_ALL => Ok(of(Place::All)),
        NETCONFA_IFINDEX_DEFAULT => Ok(of(Place::Default)),
        _ => {
            let name = iface_name_for_index_in(net_ns_id, ifindex as u32)
                .filter(|name| crate::ipv6::conf::is_there(net_ns_id, name))
                .ok_or(EINVAL)?;
            Ok(of(Place::Device(&name)))
        }
    }
}

/// `inet6_netconf_dump_devconf`: the message of a dump about `place`, whose number is
/// `ifindex`.
pub(super) fn dumped(net_ns_id: u64, place: Place<'_>, ifindex: i32, seq: u32) -> Vec<u8> {
    let all = Changed::Everything;
    fill(net_ns_id, place, ifindex, all, seq, NLM_F_MULTI)
}
