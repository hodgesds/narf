// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The IPv4 multicast groups of a device over rtnetlink (`inet_fill_ifmcaddr`,
//! `inet_ifmcaddr_notify`, net/ipv4/igmp.c of v7.4): `ip -4 maddr`, `ip monitor maddress`.

use alloc::vec::Vec;

use super::addr_groups::{self, Change, RTM_DELMULTICAST, RTM_GETMULTICAST, RTM_NEWMULTICAST};
use super::{
    frame_message, ifa_cacheinfo, push_rtattr, AF_INET, IFA_CACHEINFO, INFINITY_LIFE_TIME,
    NLM_F_MULTI,
};

/// No bit of a legacy mask names it.
pub const RTNLGRP_IPV4_MCADDR: u32 = 37;

const IFA_MULTICAST: u16 = 7;
const IFA_MC_USERS: u16 = 12;

/// A group of the device `ifindex`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) ifindex: u32,
    pub(crate) addr: [u8; 4],
    /// How many are in it.
    pub(crate) users: u32,
    /// When it was joined.
    pub(crate) cstamp_ns: u64,
}

/// `inet_fill_ifmcaddr`.
fn message(msg_type: u16, flags: u16, seq: u32, entry: &Entry) -> Vec<u8> {
    /// `IFA_F_PERMANENT`.
    const PERMANENT: u8 = 0x80;
    let mut body = Vec::with_capacity(44);
    body.extend_from_slice(&[AF_INET, 32, PERMANENT, 0]);
    body.extend_from_slice(&entry.ifindex.to_ne_bytes());
    push_rtattr(&mut body, IFA_MULTICAST, &entry.addr);
    push_rtattr(&mut body, IFA_MC_USERS, &entry.users.to_ne_bytes());
    let mut times = ifa_cacheinfo(INFINITY_LIFE_TIME, INFINITY_LIFE_TIME);
    let joined = ((entry.cstamp_ns / 10_000_000) as u32).to_ne_bytes();
    times[8..12].copy_from_slice(&joined);
    times[12..].copy_from_slice(&joined);
    push_rtattr(&mut body, IFA_CACHEINFO, &times);
    frame_message(msg_type, flags, seq, 0, &body)
}

/// The message of a dump about `entry`: its type is that of the request.
pub(super) fn dumped(seq: u32, entry: &Entry) -> Vec<u8> {
    message(RTM_GETMULTICAST, NLM_F_MULTI, seq, entry)
}

/// The groups of the device `name` in the order in which they are listed.
pub(super) fn of_device(net_ns_id: u64, name: &str) -> Vec<Entry> {
    let groups = crate::igmp::shown(net_ns_id, name);
    groups.iter().map(|group| group.entry).collect()
}

/// `inet_ifmcaddr_notify`: a device has got `entry` first, or has given it up.
pub(crate) fn notify(net_ns_id: u64, change: Change, entry: &Entry) {
    let msg_type = match change {
        Change::New => RTM_NEWMULTICAST,
        Change::Gone => RTM_DELMULTICAST,
    };
    addr_groups::tell(net_ns_id, RTNLGRP_IPV4_MCADDR, || {
        message(msg_type, 0, 0, entry)
    });
}
