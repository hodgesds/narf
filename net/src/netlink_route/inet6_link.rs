// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What IPv6 has to say about a device (`inet6_ops`, `inet6_fill_ifinfo`,
//! net/ipv6/addrconf.c): `IFLA_AF_SPEC` of a link message, and the messages to
//! `RTNLGRP_IPV6_IFINFO`.

use alloc::vec::Vec;

use narf_lib::sysctl::ipv6 as sysctl;
use narf_lib::sysctl::neigh6;

use super::{
    enumerate_in, find_nla, frame_message, link_ops, multicast, push_rtattr, LinkInfo, AF_INET6,
    EINVAL, IFF_LOWER_UP, IFF_RUNNING, IFF_UP, IFLA_ADDRESS, IFLA_IFNAME, IFLA_LINK, IFLA_MTU,
    IFLA_OPERSTATE, IFLA_PROTINFO, IF_OPER_DOWN, IF_OPER_UP, RTM_NEWLINK,
};
use crate::ipv6::conf;

const IFLA_INET6_FLAGS: u16 = 1;
const IFLA_INET6_CONF: u16 = 2;
const IFLA_INET6_STATS: u16 = 3;
const IFLA_INET6_CACHEINFO: u16 = 5;
const IFLA_INET6_ICMP6STATS: u16 = 6;
const IFLA_INET6_TOKEN: u16 = 7;
const IFLA_INET6_ADDR_GEN_MODE: u16 = 8;
const IFLA_INET6_RA_MTU: u16 = 9;

/// `RTNLGRP_IPV6_IFINFO` as a legacy group mask.
const IPV6_IFINFO_GROUP: u32 = 1 << (12 - 1);
/// `RTNLGRP_IPV6_PREFIX`.
const IPV6_PREFIX_GROUP: u32 = 1 << (18 - 1);

/// `inet6_fill_ifla6_attrs` for the device `name`, empty if it has no IPv6.
fn fill_attrs(net_ns_id: u64, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if !conf::is_there(net_ns_id, name) {
        return out;
    }
    let dev = conf::get(net_ns_id, name);
    push_rtattr(&mut out, IFLA_INET6_FLAGS, &dev.flags.to_ne_bytes());
    // `struct ifla_cacheinfo`: the longest packet that is put together, when the
    // state of the device last changed in hundredths of a second since boot, and the
    // times of its neighbours in milliseconds.
    let mut times = Vec::with_capacity(16);
    for v in [
        65_535,
        (dev.tstamp_ns / 10_000_000) as u32,
        crate::ipv6::ndp::reachable_ms(net_ns_id, name),
        neigh6::count(net_ns_id, name, neigh6::Var::RetransTime),
    ] {
        times.extend_from_slice(&v.to_ne_bytes());
    }
    push_rtattr(&mut out, IFLA_INET6_CACHEINFO, &times);
    let values = sysctl::devconf(net_ns_id, name);
    let values: Vec<u8> = values.iter().flat_map(|v| v.to_ne_bytes()).collect();
    push_rtattr(&mut out, IFLA_INET6_CONF, &values);
    let (ip, icmp) = crate::ipv6::mib::link_stats(net_ns_id, name);
    for (kind, stats) in [
        (IFLA_INET6_STATS, &ip[..]),
        (IFLA_INET6_ICMP6STATS, &icmp[..]),
    ] {
        let raw: Vec<u8> = stats.iter().flat_map(|n| n.to_ne_bytes()).collect();
        push_rtattr(&mut out, kind, &raw);
    }
    push_rtattr(&mut out, IFLA_INET6_TOKEN, &dev.token);
    let mode = sysctl::device_in(net_ns_id, name, sysctl::Key::AddrGenMode);
    push_rtattr(&mut out, IFLA_INET6_ADDR_GEN_MODE, &[mode as u8]);
    if dev.ra_mtu != 0 {
        push_rtattr(&mut out, IFLA_INET6_RA_MTU, &dev.ra_mtu.to_ne_bytes());
    }
    out
}

/// `rtnl_fill_link_af`: the payload of `IFLA_AF_SPEC`.
pub(super) fn fill_link_af(link: &LinkInfo) -> Vec<u8> {
    let mut out = Vec::new();
    let attrs = fill_attrs(link.nets.0, &link.name);
    if !attrs.is_empty() {
        push_rtattr(&mut out, u16::from(AF_INET6), &attrs);
    }
    out
}

/// `inet6_fill_ifinfo`.
pub(super) fn fill_ifinfo(link: &LinkInfo, seq: u32, flags: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[AF_INET6, 0]);
    body.extend_from_slice(&link.arphrd.to_ne_bytes());
    body.extend_from_slice(&link.ifindex.to_ne_bytes());
    let running = link.flags & IFF_RUNNING != 0;
    let lower_up = if running { IFF_LOWER_UP } else { 0 };
    body.extend_from_slice(&(link.flags | lower_up).to_ne_bytes());
    body.extend_from_slice(&[0; 4]);
    let mut name = link.ifname.as_bytes().to_vec();
    name.push(0);
    push_rtattr(&mut body, IFLA_IFNAME, &name);
    if !link.mac.is_empty() {
        push_rtattr(&mut body, IFLA_ADDRESS, &link.mac);
    }
    push_rtattr(&mut body, IFLA_MTU, &link.mtu.to_ne_bytes());
    // `dev_get_iflink`.
    let iflink = link_ops::ops_of(&link.name).and_then(|ops| (ops.get_iflink)(&link.name));
    if let Some(iflink) = iflink.filter(|iflink| *iflink != link.ifindex) {
        push_rtattr(&mut body, IFLA_LINK, &iflink.to_ne_bytes());
    }
    let up = link.flags & IFF_UP != 0 && link.carrier;
    let state = if up { IF_OPER_UP } else { IF_OPER_DOWN };
    push_rtattr(&mut body, IFLA_OPERSTATE, &[state]);
    let attrs = fill_attrs(link.nets.0, &link.name);
    push_rtattr(&mut body, IFLA_PROTINFO, &attrs);
    frame_message(RTM_NEWLINK, flags, seq, 0, &body)
}

/// `inet6_ifinfo_notify`: something of IPv6 on the device `name` is another now.
pub(crate) fn notify(net_ns_id: u64, name: &str) {
    if super::ROUTE_EVENT_SINK.lock().is_none() {
        return;
    }
    let links = enumerate_in(net_ns_id).0;
    if let Some(link) = links.iter().find(|link| link.name == name) {
        let message = fill_ifinfo(link, 0, 0);
        multicast(net_ns_id, IPV6_IFINFO_GROUP, &message);
    }
}

/// `inet6_prefix_notify`: a router advertised `pio` on the device `name`.
pub(crate) fn notify_prefix(net_ns_id: u64, name: &str, pio: &crate::ipv6::ndp::RaPrefix) {
    const RTM_NEWPREFIX: u16 = 52;
    const PREFIX_ADDRESS: u16 = 1;
    const PREFIX_CACHEINFO: u16 = 2;
    let Some(ifindex) = super::ifindex_for_name_in(net_ns_id, name) else {
        return;
    };
    // `struct prefixmsg`: IF_PREFIX_ONLINK, IF_PREFIX_AUTOCONF.
    let flags = u8::from(pio.on_link) | (u8::from(pio.autonomous) << 1);
    let mut body = alloc::vec![AF_INET6, 0, 0, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    let kind = crate::pkt_ipv6::ND_OPT_PREFIX_INFORMATION;
    body.extend_from_slice(&[kind, pio.prefix_len, flags, 0]);
    push_rtattr(&mut body, PREFIX_ADDRESS, &pio.prefix);
    // `struct prefix_cacheinfo`.
    let mut times = [0u8; 8];
    times[..4].copy_from_slice(&pio.preferred_lifetime_s.to_ne_bytes());
    times[4..].copy_from_slice(&pio.valid_lifetime_s.to_ne_bytes());
    push_rtattr(&mut body, PREFIX_CACHEINFO, &times);
    let message = frame_message(RTM_NEWPREFIX, 0, 0, 0, &body);
    multicast(net_ns_id, IPV6_PREFIX_GROUP, &message);
}

/// What a link request has for IPv6 in its `IFLA_AF_SPEC`.
/// LINUX-GAP: `inet_set_link_af`, for what it has for IPv4.
pub(super) fn of_link(af_spec: &[u8]) -> Option<&[u8]> {
    find_nla(af_spec, u16::from(AF_INET6))
}

/// `inet6_validate_link_af`, before anything of the request is done.
pub(super) fn validate<'a>(net_ns_id: u64, name: &str, raw: &'a [u8]) -> Result<&'a [u8], i32> {
    let token = find_nla(raw, IFLA_INET6_TOKEN);
    let mode = find_nla(raw, IFLA_INET6_ADDR_GEN_MODE);
    if !conf::is_there(net_ns_id, name) {
        return Err(super::EAFNOSUPPORT);
    }
    let known = token.is_some() || mode.is_some();
    if !known || token.is_some_and(|token| token.len() < 16) {
        return Err(EINVAL);
    }
    if find_nla(raw, IFLA_INET6_RA_MTU).is_some() {
        return Err(EINVAL);
    }
    if let Some(mode) = mode {
        let mode = i32::from(*mode.first().ok_or(EINVAL)?);
        conf::check_gen_mode(net_ns_id, name, mode)?;
    }
    Ok(raw)
}

/// `inet6_set_link_af`: the next address that is made for the device follows the mode;
/// those it has stay.
pub(super) fn set_link_af(
    net_ns_id: u64,
    name: &str,
    raw: &[u8],
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    if let Some(token) = find_nla(raw, IFLA_INET6_TOKEN).and_then(|raw| raw.first_chunk()) {
        conf::set_token(net_ns_id, name, *token).map_err(|text| {
            *msg = Some(text);
            EINVAL
        })?;
    }
    if let Some(mode) = find_nla(raw, IFLA_INET6_ADDR_GEN_MODE).and_then(|raw| raw.first()) {
        let mode = i32::from(*mode);
        sysctl::set_device_in(net_ns_id, name, sysctl::Key::AddrGenMode, mode);
    }
    Ok(())
}
