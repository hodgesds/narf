// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `NL80211_CMD_JOIN_IBSS` / `NL80211_CMD_LEAVE_IBSS` (cfg80211
//! `nl80211_join_ibss`, `__cfg80211_join_ibss`, `nl80211_leave_ibss`) and
//! the IBSS events a driver emits (`cfg80211_ibss_joined`,
//! `cfg80211_new_sta` / `cfg80211_del_sta` for IBSS peers).
use super::*;
use crate::ibss::{self, IbssParams};

pub(super) const JOIN_IBSS: u8 = 43;
pub(super) const LEAVE_IBSS: u8 = 44;

/// NL80211_ATTR_* JOIN_IBSS accepts: IFINDEX, MAC, BEACON_INTERVAL,
/// BSS_BASIC_RATES, WIPHY_FREQ, WIPHY_CHANNEL_TYPE, IE, SSID, FREQ_FIXED,
/// CONTROL_PORT, PRIVACY, KEYS, CONTROL_PORT_ETHERTYPE,
/// CONTROL_PORT_NO_ENCRYPT, MCAST_RATE, HT_CAPABILITY(_MASK),
/// CHANNEL_WIDTH, CENTER_FREQ1/2, HANDLE_DFS, SOCKET_OWNER,
/// CONTROL_PORT_OVER_NL80211, WIPHY_FREQ_OFFSET.
const JOIN_ATTRS: &[u16] = &[
    3, 6, 12, 31, 36, 38, 39, 42, 52, 60, 68, 70, 81, 102, 103, 107, 148, 159, 160, 161, 191, 204,
    264, 290,
];

/// `nl80211_parse_chandef` for the bounded set: WIPHY_FREQ is required;
/// CHANNEL_WIDTH or the legacy CHANNEL_TYPE select the width.
fn chandef(attrs: &[(u16, &[u8])]) -> Result<(u32, u32, u32), i32> {
    let frequency = u32_attr(attrs, 38)?.ok_or(EINVAL)?;
    if u32_attr(attrs, 290)?.is_some_and(|offset| offset != 0) {
        // ieee80211_ibss_join: a frequency offset "may work, but is untested".
        return Err(EOPNOTSUPP);
    }
    ibss::channel_number(frequency).ok_or(EINVAL)?;
    if let Some(width) = u32_attr(attrs, 159)? {
        let center1 = u32_attr(attrs, 160)?.unwrap_or(frequency);
        return Ok((width, center1, u32_attr(attrs, 161)?.unwrap_or(0)));
    }
    let width = match u32_attr(attrs, 39)?.unwrap_or(0) {
        0 => 0,     // NL80211_CHAN_NO_HT -> 20_NOHT
        1 => 1,     // HT20 -> 20
        2 | 3 => 2, // HT40-/+ -> 40
        _ => return Err(EINVAL),
    };
    Ok((width, frequency, 0))
}

fn parse(attrs: &[(u16, &[u8])], iface: &dyn crate::WirelessNetIface) -> Result<IbssParams, i32> {
    if attrs.iter().any(|(kind, _)| !JOIN_ATTRS.contains(kind)) {
        return Err(EOPNOTSUPP);
    }
    let ssid = attr(attrs, 52).filter(|s| !s.is_empty()).ok_or(EINVAL)?;
    if ssid.len() > 32 {
        return Err(EINVAL);
    }
    let beacon_interval = u32_attr(attrs, 12)?.unwrap_or(100);
    if !ibss::beacon_interval_valid(beacon_interval) {
        return Err(EINVAL);
    }
    let bssid = mac_attr(attrs, 6)?;
    if bssid.is_some_and(|b| b == [0; 6] || b[0] & 1 != 0) {
        return Err(EINVAL);
    }
    let (channel_width, center_freq1_mhz, center2) = chandef(attrs)?;
    let frequency_mhz = u32_attr(attrs, 38)?.ok_or(EINVAL)?;
    // NL80211_FEATURE_HT_IBSS / NL80211_EXT_FEATURE_VHT_IBSS are not
    // advertised by the NARF wiphy path, so only 20 MHz no-HT is valid.
    if channel_width != 0 || center2 != 0 || center_freq1_mhz != frequency_mhz {
        return Err(EINVAL);
    }
    let privacy = attr(attrs, 70).is_some();
    let basic_rates = match attr(attrs, 36) {
        Some(rates) => ibss::validate_rates(frequency_mhz, rates).ok_or(EINVAL)?,
        None => ibss::mandatory_basic_rates(frequency_mhz),
    };
    if attr(attrs, 31).is_some() && attr(attrs, 148).is_none() {
        return Err(EINVAL);
    }
    let mcast_rate = u32_attr(attrs, 107)?;
    if mcast_rate.is_some_and(|rate| !ibss::validate_mcast_rate(frequency_mhz, rate)) {
        return Err(EINVAL);
    }
    if privacy && attr(attrs, 81).is_some() {
        // nl80211_parse_connkeys: static WEP keys need a WEP cipher suite,
        // which no NARF Wi-Fi driver installs.
        return Err(EINVAL);
    }
    let control_port_over_nl80211 = attr(attrs, 264).is_some();
    if control_port_over_nl80211
        && !(iface.supports_external_supplicant() || iface.supports_ap_authenticator())
    {
        // validate_pae_over_nl80211.
        return Err(EINVAL);
    }
    Ok(IbssParams {
        ssid: ssid.to_vec(),
        bssid,
        frequency_mhz,
        channel_width,
        center_freq1_mhz,
        channel_fixed: attr(attrs, 60).is_some(),
        beacon_interval: beacon_interval as u16,
        ie: attr(attrs, 42).unwrap_or(&[]).to_vec(),
        privacy,
        basic_rates,
        mcast_rate,
        control_port: attr(attrs, 68).is_some(),
        control_port_over_nl80211,
        userspace_handles_dfs: attr(attrs, 191).is_some(),
    })
}

/// JOIN_IBSS / LEAVE_IBSS, after the `NL80211_FLAG_NEED_NETDEV_UP`
/// pre_doit. JOIN returns once the driver accepted the request; the join
/// itself completes asynchronously (`cfg80211_ibss_joined`).
pub(super) fn handle(
    command: u8,
    bytes: &[u8],
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let attrs = message_attributes(bytes)?;
    let (_index, iface) = netdev_from_attrs(&attrs, context.net_ns_id)?;
    let _admin = authority(&context, iface.as_ref())?;
    station::netdev_up(iface.as_ref())?;
    if !iface.supports_ibss() || iface.current_iftype() != ibss::IFTYPE_ADHOC {
        return Err(EOPNOTSUPP);
    }
    match command {
        JOIN_IBSS => {
            let params = parse(&attrs, iface.as_ref())?;
            if crate::rfkill::blocked(iface.wiphy_id()) {
                return Err(ERFKILL);
            }
            crate::wiphy_work::spawn(iface.wiphy_id(), async move {
                if let Err(error) = iface.join_ibss(params).await {
                    narf_console::klog!("nl80211: {}: JOIN_IBSS failed: {:?}", iface.name(), error);
                }
            });
            Ok(Vec::new())
        }
        LEAVE_IBSS => {
            if attrs.iter().any(|(kind, _)| *kind != 3) {
                return Err(EOPNOTSUPP);
            }
            crate::wiphy_work::spawn(iface.wiphy_id(), async move {
                let _ = iface.leave_ibss().await;
            });
            Ok(Vec::new())
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// `nl80211_send_ibss_bssid` (from `cfg80211_ibss_joined`):
/// NL80211_CMD_JOIN_IBSS with WIPHY, IFINDEX and the BSSID on `mlme`.
pub fn notify_ibss_joined(name: &str, bssid: [u8; 6]) {
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = super::super::wiphy_for_name(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 1, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, 3, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, 6, &bssid);
    publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: JOIN_IBSS,
            attrs,
        },
    );
}

/// `cfg80211_new_sta` / `cfg80211_del_sta` (`nl80211_send_station` with
/// an empty `station_info`): NL80211_CMD_NEW_STATION / DEL_STATION with
/// IFINDEX, MAC, GENERATION and an empty STA_INFO nest, on `mlme`.
pub fn notify_station(name: &str, peer: [u8; 6], added: bool) {
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 3, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, 6, &peer);
    push_attr(&mut attrs, 46, &0u32.to_ne_bytes());
    push_attr(&mut attrs, 21 | (1 << 15), &[]);
    publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: if added { 19 } else { 20 },
            attrs,
        },
    );
}

#[cfg(any(test, feature = "kernel-test"))]
pub(super) fn parse_for_test(
    attrs: &[(u16, &[u8])],
    iface: &dyn crate::WirelessNetIface,
) -> Result<IbssParams, i32> {
    parse(attrs, iface)
}
