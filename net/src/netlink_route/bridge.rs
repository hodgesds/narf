// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The link requests of the bridge family (`AF_BRIDGE`), which `bridge link`
//! sends: `rtnl_bridge_getlink`, `rtnl_bridge_setlink` and
//! `rtnl_bridge_dellink` (`net/core/rtnetlink.c`) with `br_fill_ifinfo`,
//! `br_setlink`, `br_dellink` and `br_afspec` (`net/bridge/br_netlink.c`).

use alloc::vec::Vec;

use super::dump::AF_BRIDGE;
use super::{
    clear_multipart, enumerate_in, frame_message, link_ops, push_rtattr, LinkInfo, EINVAL, ENODEV,
    EOPNOTSUPP, IFF_LOWER_UP, IFF_RUNNING, IFF_UP, IFLA_ADDRESS, IFLA_IFNAME, IFLA_MASTER,
    IFLA_MTU, IFLA_OPERSTATE, IFLA_PROTINFO, IF_OPER_DOWN, IF_OPER_UP, NLMSG_HDRLEN, NLM_F_MULTI,
    RTM_NEWLINK, RTM_SETLINK,
};

const IFLA_AF_SPEC: u16 = 26;
const NLA_F_NESTED: u16 = 1 << 15;

/// `IFLA_BRIDGE_*` (include/uapi/linux/if_bridge.h).
const IFLA_BRIDGE_FLAGS: u16 = 0;
const IFLA_BRIDGE_MODE: u16 = 1;
const IFLA_BRIDGE_VLAN_INFO: u16 = 2;
const IFLA_BRIDGE_VLAN_TUNNEL_INFO: u16 = 3;
const IFLA_BRIDGE_MST: u16 = 7;
/// `BRIDGE_FLAGS_*`: which side of a link the request is for.
const BRIDGE_FLAGS_MASTER: u16 = 1;
const BRIDGE_FLAGS_SELF: u16 = 2;
/// `BRIDGE_VLAN_INFO_PVID | BRIDGE_VLAN_INFO_UNTAGGED`.
const VLAN_PVID_UNTAGGED: u16 = 0x6;
/// `RTEXT_FILTER_BRVLAN` and `RTEXT_FILTER_BRVLAN_COMPRESSED`.
const RTEXT_FILTER_BRVLAN: u32 = 1 << 1;
const RTEXT_FILTER_BRVLAN_COMPRESSED: u32 = 1 << 2;

/// `br_fill_ifinfo` for a bridge port or a bridge; `None` for another device,
/// and for a bridge without `RTEXT_FILTER_BRVLAN` in `filter`
/// (`br_getlink`).
fn fill_ifinfo(link: &LinkInfo, msg_type: u16, seq: u32, filter: u32) -> Option<Vec<u8>> {
    let vlans = filter & (RTEXT_FILTER_BRVLAN | RTEXT_FILTER_BRVLAN_COMPRESSED) != 0;
    let port = crate::bridge::port_info(link.ifindex);
    let (master, pvid) = match &port {
        Some(port) => (port.bridge, port.pvid),
        None if vlans => (link.ifindex, crate::bridge::default_pvid(&link.name)?),
        None => return None,
    };
    let mut body = Vec::new();
    body.push(AF_BRIDGE);
    body.push(0);
    body.extend_from_slice(&link.arphrd.to_ne_bytes());
    body.extend_from_slice(&link.ifindex.to_ne_bytes());
    let lower_up = if link.flags & IFF_RUNNING != 0 {
        IFF_LOWER_UP
    } else {
        0
    };
    body.extend_from_slice(&(link.flags | lower_up).to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    let mut name = Vec::from(link.ifname.as_bytes());
    name.push(0);
    push_rtattr(&mut body, IFLA_IFNAME, &name);
    push_rtattr(&mut body, IFLA_MASTER, &master.to_ne_bytes());
    push_rtattr(&mut body, IFLA_MTU, &link.mtu.to_ne_bytes());
    let operstate = if link.flags & IFF_UP != 0 && link.carrier {
        IF_OPER_UP
    } else {
        IF_OPER_DOWN
    };
    push_rtattr(&mut body, IFLA_OPERSTATE, &[operstate]);
    if !link.mac.is_empty() {
        push_rtattr(&mut body, IFLA_ADDRESS, &link.mac);
    }
    let iflink = link_ops::ops_of(&link.name).and_then(|ops| (ops.get_iflink)(&link.name));
    if let Some(iflink) = iflink.filter(|iflink| *iflink != link.ifindex) {
        push_rtattr(&mut body, link_ops::IFLA_LINK, &iflink.to_ne_bytes());
    }
    if let Some(port) = port.filter(|_| msg_type == RTM_NEWLINK) {
        push_rtattr(&mut body, IFLA_PROTINFO | NLA_F_NESTED, &port.attrs);
    }
    if vlans && pvid != 0 {
        // `br_fill_ifvlaninfo` for the one VLAN a port has.
        let mut af_spec = Vec::new();
        let mut info = [0u8; 4];
        info[..2].copy_from_slice(&VLAN_PVID_UNTAGGED.to_ne_bytes());
        info[2..].copy_from_slice(&pvid.to_ne_bytes());
        push_rtattr(&mut af_spec, IFLA_BRIDGE_VLAN_INFO, &info);
        push_rtattr(&mut body, IFLA_AF_SPEC, &af_spec);
    }
    Some(frame_message(msg_type, NLM_F_MULTI, seq, 0, &body))
}

/// `rtnl_bridge_getlink`: the messages of a dump over `links`.
pub(super) fn getlink(links: &[LinkInfo], seq: u32, filter: u32) -> Vec<Vec<u8>> {
    links
        .iter()
        .filter_map(|link| fill_ifinfo(link, RTM_NEWLINK, seq, filter))
        .collect()
}

/// `br_ifinfo_notify` for the bridge port that is device `ifindex`.
pub(crate) fn ifinfo_notify(msg_type: u16, ifindex: u32) {
    let Some(sink) = *super::ROUTE_EVENT_SINK.lock() else {
        return;
    };
    let Some(net_ns_id) = crate::iface::lookup_ifindex(ifindex).map(|dev| dev.net_ns_id) else {
        return;
    };
    let (links, _) = enumerate_in(net_ns_id);
    let link = links.iter().find(|link| link.ifindex == ifindex);
    let message =
        link.and_then(|link| fill_ifinfo(link, msg_type, 0, RTEXT_FILTER_BRVLAN_COMPRESSED));
    if let Some(mut message) = message {
        clear_multipart(&mut message);
        // RTNLGRP_LINK.
        sink(net_ns_id, 1, &message);
    }
}

/// The attributes of `raw`, each with its type as sent. It ends at the first
/// malformed one (`nla_ok`).
fn attributes(mut raw: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let head = raw.first_chunk::<4>()?;
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        let payload = raw.get(4..len)?;
        let kind = u16::from_ne_bytes([head[2], head[3]]);
        raw = raw.get((len + 3) & !3..).unwrap_or_default();
        Some((kind, payload))
    })
}

/// `nlmsg_find_attr`: the first attribute of type `kind`.
fn find_attr(attrs: &[u8], kind: u16) -> Option<(u16, &[u8])> {
    attributes(attrs).find(|(ty, _)| ty & 0x3fff == kind)
}

/// What a request holds; the flags are `IFLA_BRIDGE_FLAGS`.
#[derive(Debug)]
struct Request<'a> {
    ifindex: u32,
    protinfo: Option<(u16, &'a [u8])>,
    af_spec: Option<&'a [u8]>,
    flags: u16,
}

/// The checks `rtnl_bridge_setlink` and `rtnl_bridge_dellink` begin with. Only
/// a SETLINK has its mode looked at.
fn parse<'a>(
    request: &'a [u8],
    msg_type: u16,
    net_ns_id: u64,
    msg: &mut Option<&'static str>,
) -> Result<Request<'a>, i32> {
    let attrs = request.get(NLMSG_HDRLEN + 16..).ok_or(EINVAL)?;
    let index = &request[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8];
    let ifindex = u32::from_ne_bytes([index[0], index[1], index[2], index[3]]);
    let dev = crate::iface::lookup_ifindex(ifindex).filter(|dev| dev.net_ns_id == net_ns_id);
    if dev.is_none() {
        *msg = Some("unknown ifindex");
        return Err(ENODEV);
    }
    let af_spec = find_attr(attrs, IFLA_AF_SPEC).map(|(_, payload)| payload);
    let mut flags = None;
    for (kind, payload) in attributes(af_spec.unwrap_or_default()) {
        let short = payload.len() < 2;
        match kind & 0x3fff {
            IFLA_BRIDGE_FLAGS if flags.is_none() => {
                if short {
                    return Err(EINVAL);
                }
                flags = Some(u16::from_ne_bytes([payload[0], payload[1]]));
            }
            IFLA_BRIDGE_MODE if short && msg_type == RTM_SETLINK => return Err(EINVAL),
            _ => {}
        }
    }
    Ok(Request {
        ifindex,
        protinfo: find_attr(attrs, IFLA_PROTINFO),
        af_spec,
        flags: flags.unwrap_or(0),
    })
}

/// `br_afspec`. The flags and the mode (of a NIC's own switch) mean nothing to
/// a bridge. A port of NARF's has the one VLAN it joined with, and there is no
/// MRP, CFM or MST.
fn af_spec(raw: &[u8]) -> Result<(), i32> {
    for (kind, payload) in attributes(raw) {
        match kind & 0x3fff {
            IFLA_BRIDGE_VLAN_INFO if payload.len() != 4 => return Err(EINVAL),
            // It needs `vlan_tunnel` on the port, which is always off.
            IFLA_BRIDGE_VLAN_TUNNEL_INFO => return Err(EINVAL),
            IFLA_BRIDGE_VLAN_INFO..=IFLA_BRIDGE_MST => {
                link_ops::set_extack("bridge: the VLANs of a port cannot be changed");
                return Err(EOPNOTSUPP);
            }
            _ => {}
        }
    }
    Ok(())
}

/// `br_setlink`: port options in `IFLA_PROTINFO`, which without the nested
/// flag is only a state ("Binary compatibility with old RSTP").
fn br_setlink(request: &Request<'_>) -> Result<(), i32> {
    if request.protinfo.is_none() && request.af_spec.is_none() {
        return Ok(());
    }
    let port = crate::bridge::port_info(request.ifindex).is_some();
    if !port && request.af_spec.is_none() {
        return Err(EINVAL);
    }
    let mut changed = false;
    if let Some((kind, raw)) = request.protinfo.filter(|_| port) {
        if kind & NLA_F_NESTED != 0 {
            crate::bridge::set_port_attrs(request.ifindex, raw)?;
        } else {
            let state = raw.first().ok_or(EINVAL)?;
            crate::bridge::set_port_state(request.ifindex, *state)?;
        }
        changed = true;
    }
    let result = request.af_spec.map_or(Ok(()), af_spec);
    if changed {
        ifinfo_notify(RTM_NEWLINK, request.ifindex);
    }
    result
}

/// `rtnl_bridge_setlink`, and with RTM_DELLINK `rtnl_bridge_dellink`. No NIC
/// of NARF's has a switch of its own, so `self` works for a bridge only.
#[inline(never)] // Keeps `apply_mutation`'s frame small.
pub(super) fn change(
    request: &[u8],
    msg_type: u16,
    net_ns_id: u64,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let request = parse(request, msg_type, net_ns_id, msg)?;
    let _ = link_ops::take_extack();
    let op = || {
        if msg_type == RTM_SETLINK {
            br_setlink(&request)
        } else {
            // `br_dellink`.
            request.af_spec.map_or(Ok(()), af_spec)
        }
    };
    let mut result = Err(EOPNOTSUPP);
    if request.flags == 0 || request.flags & BRIDGE_FLAGS_MASTER != 0 {
        if crate::bridge::port_info(request.ifindex).is_none() {
            return Err(EOPNOTSUPP);
        }
        result = op();
    }
    if (result.is_ok() || request.flags & BRIDGE_FLAGS_MASTER == 0)
        && request.flags & BRIDGE_FLAGS_SELF != 0
    {
        let bridge = crate::iface::lookup_ifindex(request.ifindex)
            .is_some_and(|dev| crate::bridge::is_bridge_master(&dev.name));
        result = if bridge { op() } else { Err(EOPNOTSUPP) };
    }
    if result.is_err() {
        *msg = link_ops::take_extack();
    }
    result
}
