// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Non-AP MLD link control after association: NL80211_CMD_SET_TID_TO_LINK_MAPPING
//! (cfg80211 `nl80211_set_ttlm`). The driver applies mac80211's negotiated
//! TTLM rules (`ieee80211_req_neg_ttlm`).
use super::*;

pub(super) const SET_TID_TO_LINK_MAPPING: u8 = 155;

const ATTR_MLO_TTLM_DLINK: u16 = 328;
const ATTR_MLO_TTLM_ULINK: u16 = 329;

/// `NLA_POLICY_EXACT_LEN(sizeof(u16) * 8)`: eight host-order link masks.
fn link_map(attrs: &[(u16, &[u8])], kind: u16) -> Result<Option<[u16; 8]>, i32> {
    let Some(raw) = attr(attrs, kind) else {
        return Ok(None);
    };
    if raw.len() != 16 {
        return Err(ERANGE);
    }
    let mut map = [0u16; 8];
    for (tid, word) in raw.chunks_exact(2).enumerate() {
        map[tid] = u16::from_ne_bytes([word[0], word[1]]);
    }
    Ok(Some(map))
}

/// `nl80211_set_ttlm`: the attribute policy, the NEED_NETDEV_UP
/// pre_doit, then [`ttlm_request`].
pub(super) fn set_ttlm(bytes: &[u8], context: RequestContext<'_>) -> Result<Vec<GenlReply>, i32> {
    let attrs = message_attributes(bytes)?;
    let dlink = link_map(&attrs, ATTR_MLO_TTLM_DLINK)?;
    let ulink = link_map(&attrs, ATTR_MLO_TTLM_ULINK)?;
    let (_index, iface) = netdev_from_attrs(&attrs, context.net_ns_id)?;
    let _admin = authority(&context, iface.as_ref())?;
    station::netdev_up(iface.as_ref())?;
    ttlm_request(iface.as_ref(), dlink, ulink)
}

/// The body of `nl80211_set_ttlm`: a station or P2P-client netdev
/// (-EOPNOTSUPP), connected (-ENOLINK), both maps present (-EINVAL), then
/// `rdev_set_ttlm`.
fn ttlm_request(
    iface: &dyn crate::WirelessNetIface,
    dlink: Option<[u16; 8]>,
    ulink: Option<[u16; 8]>,
) -> Result<Vec<GenlReply>, i32> {
    // NL80211_IFTYPE_STATION (2) or NL80211_IFTYPE_P2P_CLIENT (8).
    if !matches!(iface.current_iftype(), 2 | 8) {
        return Err(EOPNOTSUPP);
    }
    if iface.connected_bssid().is_none() {
        return Err(station::ENOLINK);
    }
    let (Some(dlink), Some(ulink)) = (dlink, ulink) else {
        return Err(EINVAL);
    };
    iface.set_ttlm(crate::TtlmParams { dlink, ulink })?;
    Ok(Vec::new())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mlo_ttlm_tests.rs"]
mod tests;
