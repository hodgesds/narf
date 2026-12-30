// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cfg80211's management-frame registrations (`wdev->mgmt_registrations`,
//! net/wireless/mlme.c) for a driver that lets nl80211 own them
//! ([`crate::WirelessNetIface::mgmt_rx_stypes`]):
//!
//! - NL80211_CMD_REGISTER_FRAME (`nl80211_register_mgmt` ->
//!   `cfg80211_mlme_register_mgmt`), which needs no administrative UP,
//! - the socket release (`cfg80211_mlme_unregister_socket` from
//!   `nl80211_netlink_notify`) and the purge on an interface type change or
//!   unregistration (`cfg80211_mlme_purge_registrations`),
//! - RX delivery to the registering socket only (`cfg80211_rx_mgmt_ext` ->
//!   `nl80211_send_mgmt`, a genlmsg_unicast to `reg->nlportid`),
//! - NL80211_CMD_FRAME_WAIT_CANCEL (`nl80211_tx_mgmt_cancel_wait`),
//! - the station half of `cfg80211_mlme_mgmt_tx`'s FRAME checks.
use super::*;

const ENOTCONN: i32 = 107;
const ENOMEM: i32 = 12;
/// `IEEE80211_STYPE_AUTH`.
const STYPE_AUTH: u16 = 0xb0;
/// `IEEE80211_STYPE_ACTION`.
const STYPE_ACTION: u16 = 0xd0;
/// `IEEE80211_MAX_DATA_LEN`: NL80211_ATTR_FRAME_MATCH's policy bound.
const MAX_MATCH: usize = 2304;
/// A NARF bound on one wdev's list (cfg80211 allocates until -ENOMEM).
const MAX_PER_WDEV: usize = 64;
/// `NL80211_ATTR_RECEIVE_MULTICAST`.
const ATTR_RECEIVE_MULTICAST: u16 = 289;
/// `NL80211_ATTR_WIPHY_FREQ_OFFSET`.
const ATTR_WIPHY_FREQ_OFFSET: u16 = 290;
/// `NL80211_ATTR_MLO_LINK_ID`.
const ATTR_MLO_LINK_ID: u16 = 313;
/// `NL80211_ATTR_TX_HW_TIMESTAMP` / `NL80211_ATTR_RX_HW_TIMESTAMP`.
pub(super) const ATTR_TX_HW_TIMESTAMP: u16 = 319;
pub(super) const ATTR_RX_HW_TIMESTAMP: u16 = 320;
/// `WLAN_CATEGORY_PUBLIC`.
const CATEGORY_PUBLIC: u8 = 4;

/// One `struct cfg80211_mgmt_registration`, keyed by its wdev (netdev
/// name, ifindex, namespace) and the interface type it was made in.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Registration {
    name: String,
    ifindex: u32,
    namespace: u64,
    iftype: u32,
    portid: u32,
    frame_type: u16,
    matched: Vec<u8>,
}

static REGISTRATIONS: SharedRegistryLock<Vec<Registration>> = SharedRegistryLock::new(Vec::new());

/// The driver lets nl80211 own this interface type's registrations.
pub(super) fn supported(iface: &dyn crate::WirelessNetIface) -> bool {
    iface.mgmt_rx_stypes() != 0
}

/// `nl80211_register_mgmt` + `cfg80211_mlme_register_mgmt`.
pub(super) fn register(
    iface: &dyn crate::WirelessNetIface,
    index: u32,
    attrs: &[(u16, &[u8])],
    context: &RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    reject_unknown(attrs, &[3, 91, 101, 153, ATTR_RECEIVE_MULTICAST])?;
    let matched = attr(attrs, 91).ok_or(EINVAL)?;
    // NLA_POLICY_RANGE(NLA_BINARY, 0, IEEE80211_MAX_DATA_LEN).
    if matched.len() > MAX_MATCH {
        return Err(ERANGE);
    }
    // The default is an Action frame.
    let frame_type = u16_attr(attrs, 101)?.unwrap_or(STYPE_ACTION);
    let iftype = iface.current_iftype();
    // STATION, ADHOC, P2P_CLIENT, AP, AP_VLAN, MESH_POINT, P2P_GO,
    // P2P_DEVICE; NAN only with SECURE_NAN, which NARF never advertises.
    if !matches!(iftype, 1..=4 | 7..=10) {
        return Err(EOPNOTSUPP);
    }
    // NL80211_EXT_FEATURE_MULTICAST_REGISTRATIONS is not advertised.
    if attr(attrs, ATTR_RECEIVE_MULTICAST).is_some() {
        return Err(EOPNOTSUPP);
    }
    check_frame_type(iface.mgmt_rx_stypes(), iftype, frame_type, matched)?;
    let entry = Registration {
        name: String::from(iface.name()),
        ifindex: index,
        namespace: context.net_ns_id,
        iftype,
        portid: context.portid,
        frame_type,
        matched: matched.to_vec(),
    };
    insert(entry)?;
    Ok(Vec::new())
}

/// `cfg80211_mlme_register_mgmt`'s frame-type and PASN rules.
fn check_frame_type(stypes: u16, iftype: u32, frame_type: u16, matched: &[u8]) -> Result<(), i32> {
    // Only a management type, with no bits beyond FTYPE | STYPE.
    if frame_type & 0x000c != 0 || frame_type & !0x00fc != 0 {
        return Err(EINVAL);
    }
    if stypes & (1 << (frame_type >> 4)) == 0 {
        return Err(EINVAL);
    }
    // PASN: a station registers for Authentication frames of one
    // algorithm only (a match of at least the algorithm number).
    if iftype == 2 && frame_type == STYPE_AUTH && matched.len() < 2 {
        return Err(EINVAL);
    }
    Ok(())
}

/// The duplicate check and `list_add` (newest first) under the lock.
fn insert(entry: Registration) -> Result<(), i32> {
    let mut list = REGISTRATIONS.lock();
    let same_wdev = |reg: &Registration| {
        reg.name == entry.name && reg.ifindex == entry.ifindex && reg.namespace == entry.namespace
    };
    let mut count = 0;
    for reg in list.iter().filter(|reg| same_wdev(reg)) {
        count += 1;
        let mlen = reg.matched.len().min(entry.matched.len());
        if reg.frame_type == entry.frame_type && reg.matched[..mlen] == entry.matched[..mlen] {
            return Err(EALREADY);
        }
    }
    if count >= MAX_PER_WDEV {
        return Err(ENOMEM);
    }
    list.insert(0, entry);
    Ok(())
}

/// `cfg80211_mlme_unregister_socket` for every wdev
/// (`nl80211_netlink_notify`, NETLINK_URELEASE).
pub(crate) fn release(namespace: u64, portid: u32) {
    if portid != 0 {
        REGISTRATIONS
            .lock()
            .retain(|reg| reg.portid != portid || reg.namespace != namespace);
    }
}

/// `cfg80211_mlme_purge_registrations`: the type of `name` changed or it
/// is being unregistered.
pub(crate) fn purge(name: &str) {
    REGISTRATIONS.lock().retain(|reg| reg.name != name);
}

fn netdev_event(event: u32, info: &narf_net::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    if event == narf_net::netdev_notifier::NETDEV_UNREGISTER {
        purge(&info.dev.name);
    }
    0
}

/// `_cfg80211_unregister_wdev`'s purge.
pub(in crate::nl80211) static NETDEV_NOTIFIER: narf_net::netdev_notifier::NotifierBlock =
    narf_net::netdev_notifier::NotifierBlock {
        notifier_call: netdev_event,
        priority: 0,
    };

/// One received management frame (`struct cfg80211_rx_info`), as the
/// driver hands it over after its own handlers declined it.
#[derive(Clone, Copy, Debug)]
pub struct RxMgmt<'a> {
    /// The receiving channel, in MHz.
    pub frequency_mhz: u32,
    /// `info->sig_dbm` (0: none).
    pub signal_dbm: i32,
    /// The whole frame, MAC header first, as mac80211 passes it up: a
    /// decrypted robust frame keeps the Protected bit and loses its
    /// CCMP header and MIC.
    pub frame: &'a [u8],
    /// The receiving link of an MLO interface (`info->link_id`).
    pub link_id: Option<u8>,
    /// `info->rx_tstamp` / `info->ack_tstamp` in ns (0: none), reported
    /// for timing measurement and FTM frames (`NL80211_ATTR_RX_HW_TIMESTAMP`
    /// / `NL80211_ATTR_TX_HW_TIMESTAMP`).
    pub rx_timestamp_ns: u64,
    pub ack_timestamp_ns: u64,
}

/// `ieee80211_hdrlen` of a management frame: the HT Control field follows
/// a set +HTC/Order bit.
fn header_length(frame: &[u8]) -> usize {
    if frame[1] & 0x80 != 0 {
        28
    } else {
        24
    }
}

/// `cfg80211_rx_mgmt_ext`: unicast `info` to the newest registration of
/// `name` whose frame type and match prefix fit, skipping a socket that is
/// gone. Returns whether a socket took it (the frame was handled).
pub fn rx_mgmt(name: &str, info: &RxMgmt<'_>) -> bool {
    let frame = info.frame;
    if frame.len() < 24 || frame[0] & 0x0c != 0 {
        return false;
    }
    let Some(iface) = crate::registry::list()
        .into_iter()
        .find(|iface| iface.name() == name)
    else {
        return false;
    };
    let stype = u16::from(frame[0] & 0xf0);
    if iface.mgmt_rx_stypes() & (1 << (stype >> 4)) == 0 {
        return false;
    }
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return false;
    };
    let Some(wiphy) = crate::registry::wiphy_index(iface.wiphy_id()) else {
        return false;
    };
    let Some(data) = frame.get(header_length(frame)..) else {
        return false;
    };
    let iftype = iface.current_iftype();
    let candidates: Vec<(u64, u32)> = REGISTRATIONS
        .lock()
        .iter()
        .filter(|reg| {
            reg.name == name
                && reg.ifindex == ifindex
                && reg.iftype == iftype
                && reg.frame_type == stype
                && data.starts_with(&reg.matched)
        })
        .map(|reg| (reg.namespace, reg.portid))
        .collect();
    if candidates.is_empty() {
        return false;
    }
    let attrs = message(wiphy, ifindex, info);
    // nl80211_send_mgmt failing (the socket went away) tries the next.
    candidates.into_iter().any(|(namespace, portid)| {
        portid != 0
            && narf_net::netlink_generic::unicast_event(
                NL80211_FAMILY_ID,
                namespace,
                portid,
                GenlReply {
                    command: FRAME,
                    attrs: attrs.clone(),
                },
            )
            .is_ok()
    })
}

/// `nl80211_send_mgmt`'s attributes, in its order.
fn message(wiphy: u32, ifindex: u32, info: &RxMgmt<'_>) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 1, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, 3, &ifindex.to_ne_bytes());
    push_attr(
        &mut attrs,
        153,
        &station::wdev_id(wiphy, ifindex).to_ne_bytes(),
    );
    push_attr(&mut attrs, 38, &info.frequency_mhz.to_ne_bytes());
    // KHZ offset of a whole-MHz channel.
    push_attr(&mut attrs, ATTR_WIPHY_FREQ_OFFSET, &0u32.to_ne_bytes());
    if info.signal_dbm != 0 {
        push_attr(&mut attrs, 151, &(info.signal_dbm as u32).to_ne_bytes());
    }
    push_attr(&mut attrs, 51, info.frame);
    if let Some(link) = info.link_id {
        push_attr(&mut attrs, ATTR_MLO_LINK_ID, &[link]);
    }
    if info.rx_timestamp_ns != 0 {
        push_attr(
            &mut attrs,
            ATTR_RX_HW_TIMESTAMP,
            &info.rx_timestamp_ns.to_ne_bytes(),
        );
    }
    if info.ack_timestamp_ns != 0 {
        push_attr(
            &mut attrs,
            ATTR_TX_HW_TIMESTAMP,
            &info.ack_timestamp_ns.to_ne_bytes(),
        );
    }
    attrs
}

/// `nl80211_tx_mgmt_cancel_wait` (NL80211_FLAG_NEED_WDEV_UP).
pub(super) fn cancel_wait(
    bytes: &[u8],
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let attrs = attributes(bytes)?;
    reject_unknown(&attrs, &[3, 88, 153])?;
    let (iface, index) = p2p_async::interface(&attrs, context.net_ns_id)?;
    authority(&context, iface.as_ref())?;
    if index.is_some() {
        station::netdev_up(iface.as_ref())?;
    }
    if !iface.supports_mgmt_tx_cancel_wait() {
        return Err(EOPNOTSUPP);
    }
    let cookie = u64_attr(&attrs, 88)?.ok_or(EINVAL)?;
    // STATION, ADHOC, P2P_CLIENT, AP, AP_VLAN, P2P_GO, P2P_DEVICE.
    if !matches!(iface.current_iftype(), 1..=4 | 8..=10) {
        return Err(EOPNOTSUPP);
    }
    iface.mgmt_tx_cancel_wait(cookie)?;
    Ok(Vec::new())
}

/// `nl80211_tx_mgmt` and [`station_tx_check`] for a station whose driver sends
/// FRAME through [`crate::WirelessNetIface::mgmt_tx`]. `wait` is
/// NL80211_ATTR_DURATION.
pub(super) fn station_request_check(
    iface: &dyn crate::WirelessNetIface,
    request: &crate::MgmtTxRequest,
    wait: Option<u32>,
) -> Result<(), i32> {
    let offchannel = iface.supports_offchannel_mgmt_tx();
    // NL80211_MIN_REMAIN_ON_CHANNEL_TIME.
    let waits = 10..=iface.max_remain_on_channel_duration_ms();
    if wait.is_some_and(|ms| !offchannel || !waits.contains(&ms))
        || request.offchannel_ok && (!offchannel || request.frequency_mhz == 0)
    {
        return Err(EINVAL);
    }
    station_tx_check(&request.frame, iface.mac(), iface.connected_bssid())
}

/// The station (`NL80211_IFTYPE_STATION`) half of `cfg80211_mlme_mgmt_tx`:
/// at least a header and a category, a management frame without +HTC, a
/// non-Public Action frame only to the connected AP, and the interface's
/// own source address (NARF advertises no random-TA extended feature).
pub(super) fn station_tx_check(
    frame: &[u8],
    own: [u8; 6],
    connected: Option<[u8; 6]>,
) -> Result<(), i32> {
    if frame.len() < 25 || frame[0] & 0x0c != 0 || frame[1] & 0x80 != 0 {
        return Err(EINVAL);
    }
    if u16::from(frame[0] & 0xf0) == STYPE_ACTION && frame[24] != CATEGORY_PUBLIC {
        let ap = connected.ok_or(ENOTCONN)?;
        // The BSSID (A3) and the DA (A1) must both be the AP.
        if frame[16..22] != ap || frame[4..10] != ap {
            return Err(ENOTCONN);
        }
    }
    if frame[10..16] != own {
        return Err(EINVAL);
    }
    Ok(())
}

/// The registrations of `name` (frame type, match, port id).
#[cfg(feature = "kernel-test")]
pub(in crate::nl80211) fn registered(name: &str) -> Vec<(u16, Vec<u8>, u32)> {
    REGISTRATIONS
        .lock()
        .iter()
        .filter(|reg| reg.name == name)
        .map(|reg| (reg.frame_type, reg.matched.clone(), reg.portid))
        .collect()
}

#[cfg(feature = "kernel-test")]
#[path = "mgmt_rx_tests.rs"]
mod tests;
