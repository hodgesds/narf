// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The multicast groups of a device over rtnetlink
//! (`inet6_fill_ifmcaddr`, `inet6_ifmcaddr_notify`, net/ipv6 of v6.17): `ip -6 maddr`,
//! `ip monitor maddress`.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use super::{
    frame_message, ifa_cacheinfo, push_rtattr, AF_INET6, IFA_CACHEINFO, INFINITY_LIFE_TIME,
    NLM_F_MULTI,
};
use crate::ipv6::mcast;

pub const RTM_NEWMULTICAST: u16 = 56;
pub const RTM_DELMULTICAST: u16 = 57;
pub const RTM_GETMULTICAST: u16 = 58;

/// `RTNLGRP_IPV6_MCADDR`: no bit of a legacy mask names it.
pub const RTNLGRP_IPV6_MCADDR: u32 = 38;

const IFA_MULTICAST: u16 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Multicast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    New,
    Gone,
}

/// A group of the device `ifindex`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) ifindex: u32,
    pub(crate) addr: [u8; 16],
    /// When it was joined, and changed last.
    pub(crate) cstamp_ns: u64,
    pub(crate) tstamp_ns: u64,
}

/// `inet6_fill_ifmcaddr`. Only an answer has the scope of the
/// address, and only where that is the site.
fn message(kind: Kind, msg_type: u16, flags: u16, seq: u32, scope: u8, entry: &Entry) -> Vec<u8> {
    /// `IFA_F_PERMANENT`.
    const PERMANENT: u8 = 0x80;
    let mut body = Vec::with_capacity(48);
    body.extend_from_slice(&[AF_INET6, 128, PERMANENT, scope]);
    body.extend_from_slice(&entry.ifindex.to_ne_bytes());
    let attr = match kind {
        Kind::Multicast => IFA_MULTICAST,
    };
    push_rtattr(&mut body, attr, &entry.addr);
    let mut times = ifa_cacheinfo(INFINITY_LIFE_TIME, INFINITY_LIFE_TIME);
    // `cstamp_delta`.
    let hundredths = |ns: u64| ((ns / 10_000_000) as u32).to_ne_bytes();
    times[8..12].copy_from_slice(&hundredths(entry.cstamp_ns));
    times[12..].copy_from_slice(&hundredths(entry.tstamp_ns));
    push_rtattr(&mut body, IFA_CACHEINFO, &times);
    frame_message(msg_type, flags, seq, 0, &body)
}

/// Those of the device `name` in the order in which they are listed.
pub(super) fn of_device(net_ns_id: u64, kind: Kind, name: &str) -> Vec<Entry> {
    match kind {
        Kind::Multicast => mcast::shown(net_ns_id, name)
            .iter()
            .map(|group| group.entry)
            .collect(),
    }
}

/// The message of a dump about `entry`: its type is that of the request.
pub(super) fn dumped(kind: Kind, seq: u32, entry: &Entry) -> Vec<u8> {
    /// `RT_SCOPE_SITE`.
    const SITE: u8 = 200;
    let of_site = match kind {
        Kind::Multicast => entry.addr[1] & 0x0f == 5,
    };
    let msg_type = match kind {
        Kind::Multicast => RTM_GETMULTICAST,
    };
    let scope = if of_site { SITE } else { 0 };
    message(kind, msg_type, NLM_F_MULTI, seq, scope, entry)
}

/// Sends a message to the sockets that hear namespace `net_ns_id` and are in the group
/// with this number.
pub type GroupSink = fn(net_ns_id: u64, group: u32, message: &[u8]);

static GROUP_SINK: IrqSafeSpinLock<Option<GroupSink>> = IrqSafeSpinLock::new(None);

/// Install what [`notify`] hands its messages to. Returns the one before.
pub fn install_group_sink(sink: GroupSink) -> Option<GroupSink> {
    GROUP_SINK.lock().replace(sink)
}

/// Nobody gets them any more. Only for a test that has installed the first one.
pub fn clear_group_sink() {
    *GROUP_SINK.lock() = None;
}

/// `inet6_ifmcaddr_notify`: a device has got `entry` first, or has given it up.
pub(crate) fn notify(net_ns_id: u64, kind: Kind, change: Change, entry: &Entry) {
    let sink = *GROUP_SINK.lock();
    let Some(sink) = sink else {
        return;
    };
    let (group, msg_type) = match (kind, change) {
        (Kind::Multicast, Change::New) => (RTNLGRP_IPV6_MCADDR, RTM_NEWMULTICAST),
        (Kind::Multicast, Change::Gone) => (RTNLGRP_IPV6_MCADDR, RTM_DELMULTICAST),
    };
    sink(net_ns_id, group, &message(kind, msg_type, 0, 0, 0, entry));
}
