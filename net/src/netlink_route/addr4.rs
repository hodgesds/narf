// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What rtnetlink tells of the IPv4 addresses of a device when one of them comes or goes
//! (`rtmsg_ifa`, net/ipv4/devinet.c of Linux v7.4).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::{
    build_newaddr, clear_multipart, find_attr, iface_name_for_index_in, multicast, rta_align,
    AddrInfo, IFA_FLAGS, IFA_F_SECONDARY, IFA_LOCAL, NLMSG_HDRLEN, RTM_DELADDR, RTM_NEWADDR,
};

/// `RTNLGRP_IPV4_IFADDR` as a legacy group mask.
const IPV4_IFADDR_GROUP: u32 = 1 << (5 - 1);
const IFADDRMSG_LEN: usize = 8;

/// The addresses of the device `iface` of namespace `net_ns_id`, whose number and name for
/// users are `ifindex` and `ifname`.
pub(super) fn held(net_ns_id: u64, iface: &str, ifindex: u32, ifname: &str) -> Vec<AddrInfo> {
    let info = |addr, peer, prefix_len, secondary| AddrInfo {
        ifindex,
        prefix_len,
        addr,
        peer,
        secondary,
        label: String::from(ifname),
    };
    let own_lo = Some(net_ns_id).filter(|ns| *ns != 0 && iface == "lo");
    if let Some(lo) = own_lo.and_then(crate::iface::namespace_loopback) {
        let addrs = lo.ipv4.iter().zip(&lo.secondary);
        return addrs
            .map(|(&(addr, prefix_len), &secondary)| info(addr, addr, prefix_len, secondary))
            .collect();
    }
    let addrs = crate::ifaddr::held(iface).into_iter();
    addrs
        .map(|a| {
            info(
                a.address.addr.0,
                a.peer.0,
                a.address.prefix_len,
                a.secondary,
            )
        })
        .collect()
}

fn place(a: &AddrInfo) -> ([u8; 4], u8) {
    (a.addr, a.prefix_len)
}

/// Those of `addrs` that `pick` takes, to be looked up: a device may have thousands.
fn places(addrs: &[AddrInfo], pick: impl Fn(&AddrInfo) -> bool) -> BTreeSet<([u8; 4], u8)> {
    addrs.iter().filter(|a| pick(a)).map(place).collect()
}

fn message(info: &AddrInfo, msg_type: u16) -> (u32, Vec<u8>) {
    let mut message = build_newaddr(info, 0, 0);
    message[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    clear_multipart(&mut message);
    (IPV4_IFADDR_GROUP, message)
}

/// The messages of `__inet_del_ifa` for a device that had `before` and has `left`: first
/// the secondary addresses that went with the one that somebody deleted, then this, then
/// the one that is the primary now.
pub(super) fn told(
    before: &[AddrInfo],
    left: &[AddrInfo],
    deleted: ([u8; 4], u8),
) -> Vec<(u32, Vec<u8>)> {
    let still = places(left, |_| true);
    let gone = |a: &&AddrInfo| !still.contains(&place(a));
    let (own, others): (Vec<_>, Vec<_>) = before
        .iter()
        .filter(gone)
        .partition(|a| place(a) == deleted);
    let secondary = places(before, |a| a.secondary);
    let promoted = left
        .iter()
        .filter(|a| !a.secondary && secondary.contains(&place(a)));
    let went = others.into_iter().chain(own);
    let mut messages: Vec<_> = went.map(|a| message(a, RTM_DELADDR)).collect();
    messages.extend(promoted.map(|a| message(a, RTM_NEWADDR)));
    messages
}

/// [`super::IFA_F_SECONDARY`] in the message `told` about an address of `net_ns_id` that is
/// one. IFA_FLAGS is there already.
pub(super) fn note_secondary(net_ns_id: u64, told: &mut [u8]) {
    let secondary = || {
        let raw = told.get(NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8)?;
        let ifindex = u32::from_ne_bytes(raw.try_into().ok()?);
        let prefix_len = told[NLMSG_HDRLEN + 1];
        let local = find_attr(told, IFADDRMSG_LEN, IFA_LOCAL)?;
        let name = iface_name_for_index_in(net_ns_id, ifindex)?;
        let held = held(net_ns_id, &name, ifindex, "");
        let own = held
            .iter()
            .find(|a| a.addr[..] == *local && a.prefix_len == prefix_len)?;
        Some(own.secondary)
    };
    if secondary() != Some(true) {
        return;
    }
    told[NLMSG_HDRLEN + 2] |= IFA_F_SECONDARY as u8;
    let mut at = NLMSG_HDRLEN + IFADDRMSG_LEN;
    while let Some(head) = told.get(at..at + 4) {
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        let kind = u16::from_ne_bytes([head[2], head[3]]);
        if kind == IFA_FLAGS && len == 8 && at + len <= told.len() {
            let mut flags = [0; 4];
            flags.copy_from_slice(&told[at + 4..at + 8]);
            let flags = u32::from_ne_bytes(flags) | IFA_F_SECONDARY;
            told[at + 4..at + 8].copy_from_slice(&flags.to_ne_bytes());
        }
        if len < 4 {
            return;
        }
        at += rta_align(len);
    }
}

/// Everybody who listens hears that the device `dev` had `before` and has other addresses
/// now, `deleted` no more (`devinet_ioctl`).
pub(crate) fn replaced(dev: &crate::iface::NetIfaceSnapshot, before: &Snapshot) {
    let left = held(dev.net_ns_id, &dev.name, dev.ifindex, &dev.ifname);
    let deleted = before.first.unwrap_or(([0; 4], 0));
    let mut messages = told(&before.held, &left, deleted);
    let old = places(&before.held, |_| true);
    let new = |a: &&AddrInfo| !old.contains(&place(a));
    let new = left.iter().filter(new);
    messages.extend(new.map(|a| message(a, RTM_NEWADDR)));
    for (group, message) in messages {
        multicast(dev.net_ns_id, group, &message);
    }
}

/// The addresses of a device before one takes the place of its first.
pub(crate) struct Snapshot {
    held: Vec<AddrInfo>,
    first: Option<([u8; 4], u8)>,
}

impl Snapshot {
    pub(crate) fn of(dev: &crate::iface::NetIfaceSnapshot) -> Self {
        let held = held(dev.net_ns_id, &dev.name, dev.ifindex, &dev.ifname);
        let first = held.iter().find(|a| a.addr == dev.ipv4);
        let first = first.map(place);
        Self { held, first }
    }
}
