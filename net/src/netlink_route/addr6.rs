// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 addresses by rtnetlink: `inet6_rtm_newaddr`, `inet6_rtm_deladdr` and
//! `inet6_rtm_getaddr` (net/ipv6/addrconf.c of v6.17), with their checks in Linux's order.
//! What follows from a change, the messages included, is [`crate::ipv6::addrs`]'s.

use alloc::vec::Vec;

use super::dump::{
    attr_u32, nlmsg_parse, ExtAck, Tb, IFA_IPV6_POLICY, NL_VALIDATE_DEPRECATED_STRICT,
    NL_VALIDATE_LIBERAL,
};
use super::link_ops::LinkNets;
use super::{
    admin_errno, build_ifaddr6, clear_multipart, iface_name_for_index_in, ifindex_for_name_in,
    nsid, prepend_attr, validate_new_addr_flags, MutationAuthority, EACCES, EADDRNOTAVAIL, EINVAL,
    ENODEV, IFA_ADDRESS, IFA_CACHEINFO, IFA_FLAGS, IFA_LOCAL, IFA_PROTO, IFA_RT_PRIORITY,
    NLMSG_HDRLEN,
};
use crate::ipv6::addrs::{
    self, allows_optimistic, Ifa6Config, IFA_F_MANAGETEMPADDR, IFA_F_MCAUTOJOIN, IFA_F_NODAD,
    IFA_F_OPTIMISTIC, LOOPBACK,
};
use crate::ipv6::{conf, mcast};

/// `sizeof(struct ifaddrmsg)`.
const IFADDRMSG_LEN: usize = 8;
pub(super) const IFA_TARGET_NETNSID: u16 = 10;

const ENXIO: i32 = narf_lib::errno::ENXIO as i32;
const EADDRINUSE: i32 = narf_lib::errno::EADDRINUSE as i32;
const ENOBUFS: i32 = narf_lib::errno::ENOBUFS as i32;

type Text = Option<&'static str>;

/// The errno of a request that is refused, whose reason is `text`.
fn refuse<T>(msg: &mut Text, errno: i32, text: &'static str) -> Result<T, i32> {
    *msg = Some(text);
    Err(errno)
}

/// The attributes of the request by `ifa_ipv6_policy`.
fn parse(req: &[u8], validate: u32, msg: &mut Text) -> Result<Tb, i32> {
    let mut extack = ExtAck::default();
    nlmsg_parse(req, IFADDRMSG_LEN, &IFA_IPV6_POLICY, validate, &mut extack)
        .inspect_err(|_| *msg = extack.msg)
}

/// `extract_addr`: the address that the request is about, IFA_LOCAL if that is there, and
/// the one at the other end where IFA_ADDRESS is another.
fn extract(req: &[u8], tb: &Tb) -> (Option<[u8; 16]>, Option<[u8; 16]>) {
    let get = |kind: u16| {
        let (at, _) = tb[usize::from(kind)]?;
        req.get(at..)?.first_chunk::<16>().copied()
    };
    let (address, local) = (get(IFA_ADDRESS), get(IFA_LOCAL));
    let peer = address.filter(|address| local.is_some_and(|local| local != *address));
    (local.or(address), peer)
}

/// `ifa_index` of the request, and the device with that number.
fn device(
    req: &[u8],
    authority: &MutationAuthority<'_>,
    msg: &mut Text,
) -> Result<alloc::string::String, i32> {
    let ifindex = attr_u32(req, (NLMSG_HDRLEN + 4, 4));
    match iface_name_for_index_in(authority.net_ns_id, ifindex) {
        Some(iface) => Ok(iface),
        None => refuse(msg, ENODEV, "ipv6: Unable to find the interface"),
    }
}

/// `inet6_rtm_newaddr`.
#[inline(never)]
pub(super) fn newaddr(
    req: &[u8],
    nlflags: u16,
    authority: &MutationAuthority<'_>,
    msg: &mut Text,
) -> Result<(), i32> {
    let tb = parse(req, NL_VALIDATE_LIBERAL, msg)?;
    let (addr, peer) = extract(req, &tb);
    let addr = addr.ok_or(EINVAL)?;
    let word = |kind: u16| tb[usize::from(kind)].map(|attr| attr_u32(req, attr));
    let prefix_len = req[NLMSG_HDRLEN + 1];
    let mut config = Ifa6Config {
        // IFA_FLAGS instead of `ifa_flags` where it is there.
        flags: word(IFA_FLAGS).unwrap_or(u32::from(req[NLMSG_HDRLEN + 2])),
        rt_priority: word(IFA_RT_PRIORITY).unwrap_or(0),
        proto: tb[usize::from(IFA_PROTO)].map_or(0, |(at, _)| req[at]),
        peer,
        ..Ifa6Config::default()
    };
    // `struct ifa_cacheinfo`.
    if let Some((at, _)) = tb[usize::from(IFA_CACHEINFO)] {
        config.preferred_lft = attr_u32(req, (at, 4));
        config.valid_lft = attr_u32(req, (at + 4, 4));
        if config.valid_lft == 0 || config.preferred_lft > config.valid_lft {
            return refuse(msg, EINVAL, "ipv6: address lifetime invalid");
        }
    }
    let iface = device(req, authority, msg)?;
    let net_ns_id = authority.net_ns_id;
    let admin = match authority.own_loopback(&iface)? {
        Some(_) => None,
        None => Some(authority.for_iface(&iface)?),
    };
    // `ipv6_find_idev`: IPv6 has nothing to do with a device whose MTU is below 1280.
    let room = conf::may_have_addresses(net_ns_id, &iface);
    if room == Err(EINVAL) {
        return Err(EINVAL);
    }
    if !allows_optimistic(net_ns_id, &iface) {
        config.flags &= !IFA_F_OPTIMISTIC;
    }
    if config.flags & IFA_F_NODAD != 0 && config.flags & IFA_F_OPTIMISTIC != 0 {
        const TEXT: &str = "IFA_F_NODAD and IFA_F_OPTIMISTIC are mutually exclusive";
        return refuse(msg, EINVAL, TEXT);
    }
    // `ipv6_get_ifaddr`: the address alone counts, not the length of its prefix.
    let known = addrs::find_in(net_ns_id, &addr, Some(&iface));
    let prefix_len = match &known {
        Some(known) => {
            if let Err(errno) = validate_new_addr_flags(true, nlflags) {
                return refuse(msg, errno, "ipv6: address already assigned");
            }
            known.addr.prefix_len
        }
        None => {
            check_new(&iface, &addr, prefix_len, config.flags, room, msg)?;
            prefix_len
        }
    };
    let done = match admin {
        Some(admin) => admin
            .add_ipv6(addr, prefix_len, config)
            .map_err(admin_errno),
        None => {
            let add = || addrs::configure_in(net_ns_id, &iface, addr, prefix_len, config);
            match known {
                Some(_) => add(),
                None => mcast::add_address(net_ns_id, &iface, &addr, config.flags, add),
            }
        }
    };
    let joins = known.is_none() && config.flags & IFA_F_MCAUTOJOIN != 0;
    done.inspect_err(|errno| match *errno {
        EACCES => *msg = Some("ipv6: IPv6 is disabled on this device"),
        ENOBUFS => {}
        _ if joins => *msg = Some("ipv6: Multicast auto join failed"),
        EADDRINUSE => *msg = Some("Address already assigned to an ipvlan device"),
        _ => {}
    })
}

/// The checks of `inet6_addr_add` and `ipv6_add_addr`: whether `iface` may have the new
/// address `addr`. `room` is what [`conf::may_have_addresses`] says.
fn check_new(
    iface: &str,
    addr: &[u8; 16],
    prefix_len: u8,
    flags: u32,
    room: Result<(), i32>,
    msg: &mut Text,
) -> Result<(), i32> {
    let joins = flags & IFA_F_MCAUTOJOIN != 0;
    let is_group = addr[0] == 0xff;
    if prefix_len > 128 {
        return refuse(msg, EINVAL, "ipv6: Invalid prefix length");
    }
    if flags & IFA_F_MANAGETEMPADDR != 0 && prefix_len != 64 {
        const TEXT: &str = "ipv6: address with \"mngtmpaddr\" flag must have a prefix length of 64";
        return refuse(msg, EINVAL, TEXT);
    }
    if let Err(errno) = room {
        return refuse(msg, errno, "ipv6: IPv6 is disabled on this device");
    }
    // `ipv6_mc_config`, which joins no other address.
    if joins && !is_group {
        return refuse(msg, EINVAL, "ipv6: Multicast auto join failed");
    }
    if *addr == [0; 16] {
        return refuse(msg, EADDRNOTAVAIL, "ipv6: Invalid address");
    }
    if is_group && !joins {
        const TEXT: &str =
            "ipv6: Cannot assign multicast address without \"IFA_F_MCAUTOJOIN\" flag";
        return refuse(msg, EADDRNOTAVAIL, TEXT);
    }
    if *addr == LOOPBACK && iface != "lo" {
        const TEXT: &str = "ipv6: Cannot assign loopback address on this device";
        return refuse(msg, EADDRNOTAVAIL, TEXT);
    }
    Ok(())
}

/// `inet6_rtm_deladdr`, `inet6_addr_del`: the address goes that has the prefix length of
/// the request.
#[inline(never)]
pub(super) fn deladdr(
    req: &[u8],
    authority: &MutationAuthority<'_>,
    msg: &mut Text,
) -> Result<(), i32> {
    let tb = parse(req, NL_VALIDATE_LIBERAL, msg)?;
    let (addr, _) = extract(req, &tb);
    let addr = addr.ok_or(EINVAL)?;
    let prefix_len = req[NLMSG_HDRLEN + 1];
    let iface = device(req, authority, msg)?;
    let net_ns_id = authority.net_ns_id;
    let admin = match authority.own_loopback(&iface)? {
        Some(_) => None,
        None => Some(authority.for_iface(&iface)?),
    };
    if prefix_len > 128 {
        return refuse(msg, EINVAL, "ipv6: Invalid prefix length");
    }
    if conf::may_have_addresses(net_ns_id, &iface) == Err(EINVAL) {
        return refuse(msg, ENXIO, "ipv6: IPv6 is disabled on this device");
    }
    let known = addrs::find_in(net_ns_id, &addr, Some(&iface));
    if known.is_none_or(|known| known.addr.prefix_len != prefix_len) {
        return refuse(msg, EADDRNOTAVAIL, "ipv6: address not found");
    }
    match admin {
        Some(admin) => admin.del_ipv6(addr, prefix_len).map_err(admin_errno),
        None => {
            addrs::remove_in(net_ns_id, &iface, &addr);
            mcast::end_address(net_ns_id, &iface, &addr);
            Ok(())
        }
    }
}

/// `inet6_rtm_getaddr`: the address of the request, on the device `ifa_index` if that says
/// one, in the namespace that IFA_TARGET_NETNSID names.
#[inline(never)]
pub(super) fn get(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    nets: Option<&dyn LinkNets>,
    seq: u32,
    msg: &mut Text,
) -> Result<Vec<u8>, i32> {
    // `inet6_rtm_valid_getaddr_req`.
    if req.len() < NLMSG_HDRLEN + IFADDRMSG_LEN {
        return refuse(msg, EINVAL, "ipv6: Invalid header for get address request");
    }
    let mut validate = NL_VALIDATE_LIBERAL;
    if strict {
        validate = NL_VALIDATE_DEPRECATED_STRICT;
        // `ifa_prefixlen`, `ifa_flags` and `ifa_scope`.
        if req[NLMSG_HDRLEN + 1..NLMSG_HDRLEN + 4] != [0; 3] {
            const TEXT: &str = "ipv6: Invalid values in header for get address request";
            return refuse(msg, EINVAL, TEXT);
        }
    }
    let tb = parse(req, validate, msg)?;
    let asks = [IFA_TARGET_NETNSID, IFA_ADDRESS, IFA_LOCAL].map(usize::from);
    let mut given = tb.iter().enumerate().filter(|(_, attr)| attr.is_some());
    if strict && given.any(|(kind, _)| !asks.contains(&kind)) {
        const TEXT: &str = "ipv6: Unsupported attribute in get address request";
        return refuse(msg, EINVAL, TEXT);
    }
    let target = match tb[usize::from(IFA_TARGET_NETNSID)] {
        Some(attr) => {
            let id = attr_u32(req, attr) as i32;
            Some((nsid::net_by_id_capable(nets, net_ns_id, id)?, id))
        }
        None => None,
    };
    let net_ns_id = target.as_ref().map_or(net_ns_id, |(net, _)| net.net_ns_id);
    let addr = extract(req, &tb).0.ok_or(EINVAL)?;
    // A device that is not there restricts nothing.
    let iface = match attr_u32(req, (NLMSG_HDRLEN + 4, 4)) {
        0 => None,
        ifindex => iface_name_for_index_in(net_ns_id, ifindex),
    };
    let ifa = addrs::find_in(net_ns_id, &addr, iface.as_deref()).ok_or(EADDRNOTAVAIL)?;
    let ifindex = ifindex_for_name_in(net_ns_id, &ifa.addr.iface).ok_or(EADDRNOTAVAIL)?;
    let mut message = build_ifaddr6(&ifa, ifindex, seq, 0);
    clear_multipart(&mut message);
    if let Some((_, id)) = &target {
        prepend_attr(
            &mut message,
            IFADDRMSG_LEN,
            IFA_TARGET_NETNSID,
            &id.to_ne_bytes(),
        );
    }
    Ok(message)
}
