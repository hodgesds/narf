// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NL80211_CMD_SET_HW_TIMESTAMP (`nl80211_set_hw_timestamp`,
//! `NL80211_FLAG_NEED_NETDEV_UP`, `GENL_UNS_ADMIN_PERM`) and the wiphy's
//! NL80211_ATTR_MAX_HW_TIMESTAMP_PEERS. The driver's result is the ACK
//! (deferred), as cfg80211 returns `rdev_set_hw_timestamp`'s.
use super::*;

/// `NL80211_CMD_SET_HW_TIMESTAMP`.
pub(super) const SET_HW_TIMESTAMP: u8 = 153;
/// `NL80211_ATTR_MAX_HW_TIMESTAMP_PEERS` / `NL80211_ATTR_HW_TIMESTAMP_ENABLED`.
pub(in crate::nl80211) const ATTR_MAX_HW_TIMESTAMP_PEERS: u16 = 323;
const ATTR_HW_TIMESTAMP_ENABLED: u16 = 324;
/// `CFG80211_HW_TIMESTAMP_ALL_PEERS`.
pub const ALL_PEERS: u16 = 0xffff;

/// The request after `nl80211_set_hw_timestamp`'s checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Request {
    peer: Option<[u8; 6]>,
    enable: bool,
}

/// `nl80211_set_hw_timestamp`'s checks against `max_peers`.
fn parse(attrs: &[(u16, &[u8])], max_peers: u16) -> Result<Request, i32> {
    if max_peers == 0 {
        return Err(EOPNOTSUPP);
    }
    let peer = mac_attr(attrs, 6)?;
    // Without a MAC address the request covers every peer.
    if peer.is_none() && max_peers != ALL_PEERS {
        return Err(EOPNOTSUPP);
    }
    Ok(Request {
        peer,
        enable: attr(attrs, ATTR_HW_TIMESTAMP_ENABLED).is_some(),
    })
}

pub(super) fn handle(
    bytes: &[u8],
    context: RequestContext<'_>,
    deferred: Option<&narf_net::netlink_generic::DeferredRequest>,
) -> Result<Vec<GenlReply>, i32> {
    let attrs = attributes(bytes)?;
    reject_unknown(&attrs, &[1, 3, 6, ATTR_HW_TIMESTAMP_ENABLED])?;
    let (_, iface) = netdev_from_attrs(&attrs, context.net_ns_id)?;
    authority(&context, iface.as_ref())?;
    station::netdev_up(iface.as_ref())?;
    let request = parse(&attrs, iface.hw_timestamp_max_peers())?;
    let slot = deferred.ok_or(EOPNOTSUPP)?;
    slot.defer(alloc::boxed::Box::pin(async move {
        iface.set_hw_timestamp(request.peer, request.enable).await
    }))?;
    Ok(Vec::new())
}

#[cfg(feature = "kernel-test")]
#[path = "hw_timestamp_tests.rs"]
mod tests;
