// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `nl80211` discovery and explicitly delegated station control.

mod control;

pub(crate) use control::{module_scheduled_results, scheduled_results};

#[cfg(any(test, feature = "kernel-test"))]
pub use control::connect_for_test;
pub use control::hw_timestamp::ALL_PEERS as ALL_HW_TIMESTAMP_PEERS;
pub use control::ibss::{notify_ibss_joined, notify_station};
pub use control::mgmt_rx::{rx_mgmt, RxMgmt};
pub use control::notify_assoc_comeback;
pub use control::pmsr::{
    complete as pmsr_complete, report as pmsr_report, wdev_down as pmsr_wdev_down,
};
pub use control::tdls::notify_tdls_oper_request;

pub use control::station::{
    control_port_over_nl80211, notify_control_port_tx_status, notify_gtk_rekey,
    notify_michael_mic_failure, notify_mlme_disconnect, notify_mlme_frame, rx_control_port,
};

extern crate alloc;

use alloc::vec::Vec;
use narf_net::netlink_generic::{
    DumpSkb, GenlFamily, GenlMulticastGroup, GenlOperation, GenlReply, NetlinkCallback,
    RequestContext,
};

pub const NL80211_FAMILY_ID: u16 = 0x13;
pub const NL80211_CMD_GET_WIPHY: u8 = 1;
pub const NL80211_CMD_SET_WIPHY: u8 = 2;
pub const NL80211_CMD_NEW_WIPHY: u8 = 3;
pub const NL80211_CMD_GET_INTERFACE: u8 = 5;
pub const NL80211_CMD_NEW_INTERFACE: u8 = 7;
pub const NL80211_CMD_DEL_INTERFACE: u8 = 8;
pub const NL80211_CMD_GET_PROTOCOL_FEATURES: u8 = 95;
/// Per-channel noise/airtime snapshot dump.
pub const NL80211_CMD_GET_SURVEY: u8 = 50;
pub const NL80211_CMD_NEW_SURVEY_RESULTS: u8 = 51;
/// Restrict the rate-control set for one netdev.
pub const NL80211_CMD_SET_TX_BITRATE_MASK: u8 = 57;
/// WoWLAN query / configuration (`nl80211_commands`).
pub const NL80211_CMD_GET_WOWLAN: u8 = 73;
pub const NL80211_CMD_SET_WOWLAN: u8 = 74;
/// `NL80211_CMD_SET_SAR_SPECS`.
pub const NL80211_CMD_SET_SAR_SPECS: u8 = 140;

const NL80211_ATTR_WIPHY: u16 = 1;
const NL80211_ATTR_WIPHY_NAME: u16 = 2;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFNAME: u16 = 4;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_MAC: u16 = 6;
const NL80211_ATTR_KEY_IDX: u16 = 8;
const NL80211_ATTR_KEY_TYPE: u16 = 55;
const NL80211_ATTR_4ADDR: u16 = 83;
const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_SUPPORTED_IFTYPES: u16 = 32;
const NL80211_ATTR_SUPPORTED_COMMANDS: u16 = 50;
const NL80211_ATTR_FRAME: u16 = 51;
const NL80211_ATTR_WDEV: u16 = 153;
const NL80211_ATTR_PROTOCOL_FEATURES: u16 = 173;
const NL80211_ATTR_WIPHY_RETRY_SHORT: u16 = 61;
const NL80211_ATTR_WIPHY_RETRY_LONG: u16 = 62;
const NL80211_ATTR_MAX_NUM_PMKIDS: u16 = 86;
const NL80211_ATTR_DURATION: u16 = 87;
const NL80211_ATTR_COOKIE: u16 = 88;
const NL80211_ATTR_ACK: u16 = 92;
pub(super) const NL80211_ATTR_SURVEY_INFO: u16 = 84;
const NL80211_ATTR_WIPHY_FRAG_THRESHOLD: u16 = 63;
const NL80211_ATTR_WIPHY_RTS_THRESHOLD: u16 = 64;
const NL80211_ATTR_WIPHY_COVERAGE_CLASS: u16 = 89;
const NL80211_ATTR_WIPHY_ANTENNA_TX: u16 = 105;
const NL80211_ATTR_WIPHY_ANTENNA_RX: u16 = 106;
const NL80211_ATTR_WIPHY_ANTENNA_AVAIL_TX: u16 = 113;
const NL80211_ATTR_WIPHY_ANTENNA_AVAIL_RX: u16 = 114;
pub(super) const NL80211_ATTR_TX_RATES: u16 = 90;
const NL80211_ATTR_WIPHY_TX_POWER_LEVEL: u16 = 98;
const NL80211_ATTR_MAX_REMAIN_ON_CHANNEL_DURATION: u16 = 111;
const NL80211_ATTR_SUPPORT_AP_UAPSD: u16 = 130;
const NL80211_ATTR_MAX_AP_ASSOC_STA: u16 = 202;
const NL80211_ATTR_EXT_CAPA: u16 = 169;
const NL80211_ATTR_EXT_CAPA_MASK: u16 = 170;
const NL80211_ATTR_IFTYPE_EXT_CAPA: u16 = 230;
const NL80211_ATTR_BSSID: u16 = 245;
const NL80211_ATTR_MLO_LINKS: u16 = 312;
const NL80211_ATTR_MLO_LINK_ID: u16 = 313;
const NL80211_ATTR_MLD_ADDR: u16 = 314;
const NL80211_ATTR_MLO_SUPPORT: u16 = 315;
const NL80211_ATTR_EML_CAPABILITY: u16 = 317;
const NL80211_ATTR_MLD_CAPA_AND_OPS: u16 = 318;
const NL80211_ATTR_EXT_MLD_CAPA_AND_OPS: u16 = 337;
const NL80211_ATTR_MAC_ADDRS: u16 = 166;
const NL80211_ATTR_OFFCHANNEL_TX_OK: u16 = 108;
const NL80211_ATTR_MAX_CSA_COUNTERS: u16 = 206;
const NLA_F_NESTED: u16 = 1 << 15;
const NL80211_IFTYPE_STATION: u32 = 2;
const NL80211_IFTYPE_AP: u32 = 3;
const NL80211_IFTYPE_MONITOR: u32 = 6;
const NL80211_IFTYPE_P2P_DEVICE: u32 = 10;
const NL80211_IFTYPE_P2P_CLIENT: u32 = 8;
const NL80211_IFTYPE_P2P_GO: u32 = 9;
const GENL_CMD_CAP_DO: u32 = 1 << 1;
const GENL_CMD_CAP_DUMP: u32 = 1 << 2;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// `NL80211_ATTR_REASON_CODE`.
const NL80211_ATTR_REASON_CODE: u16 = 54;
/// `NL80211_ATTR_DISCONNECTED_BY_AP`.
const NL80211_ATTR_DISCONNECTED_BY_AP: u16 = 71;
/// `NL80211_ATTR_OBSS_COLOR_BITMAP`.
const NL80211_ATTR_OBSS_COLOR_BITMAP: u16 = 302;

/// `cfg80211_obss_color_collision_notify`: the firmware found a BSS color
/// collision for this interface.  The ath11k runtime has already applied
/// mac80211's 500-ms coalescing rule before it reaches this publisher.
pub fn notify_obss_color_collision(name: &str, bitmap: u64) {
    const OBSS_COLOR_COLLISION: u8 = 141;
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    // `nla_put_u64_64bit` conditionally inserts PAD. Generic-netlink's
    // nlmsghdr + genl header make the u64 payload aligned after IFINDEX, so
    // the normal Linux encoding here has no filler attribute.
    push_attr(
        &mut attrs,
        NL80211_ATTR_OBSS_COLOR_BITMAP,
        &bitmap.to_ne_bytes(),
    );
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: OBSS_COLOR_COLLISION,
            attrs,
        },
    );
}

/// `cfg80211_color_change_started_notify`,
/// `cfg80211_color_change_aborted_notify`, and
/// `cfg80211_color_change_notify`. `state` is 0=started, 1=aborted,
/// 2=completed; only STARTED carries `NL80211_ATTR_COLOR_CHANGE_COUNT`,
/// encoded as u32 exactly as cfg80211 does.
pub fn notify_color_change(name: &str, state: u8, count: u8) {
    const COLOR_CHANGE_STARTED: u8 = 143;
    const COLOR_CHANGE_ABORTED: u8 = 144;
    const COLOR_CHANGE_COMPLETED: u8 = 145;
    const ATTR_COLOR_CHANGE_COUNT: u16 = 303;
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let command = match state {
        0 => COLOR_CHANGE_STARTED,
        1 => COLOR_CHANGE_ABORTED,
        2 => COLOR_CHANGE_COMPLETED,
        _ => return,
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    if state == 0 {
        push_attr(
            &mut attrs,
            ATTR_COLOR_CHANGE_COUNT,
            &(count as u32).to_ne_bytes(),
        );
    }
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply { command, attrs },
    );
}

/// `nl80211_send_sched_scan`: multicast a scheduled-scan event (START,
/// RESULTS = 77 or STOPPED = 78) for `name` on the "scan" group with its
/// wiphy-independent IFINDEX.
pub(crate) fn notify_sched_scan(name: &str, index: u32, command: u8) {
    let Some(iface) = narf_net::iface::lookup(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 3, &index.to_ne_bytes());
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        18,
        iface.net_ns_id,
        GenlReply { command, attrs },
    );
}

/// `cfg80211_sched_scan_results`: the running scheduled scan found matches
/// (`NL80211_CMD_SCHED_SCAN_RESULTS`); userspace then dumps GET_SCAN.
pub fn notify_sched_scan_results(name: &str) {
    if let Some(index) = narf_net::netlink_route::ifindex_for_name(name) {
        notify_sched_scan(name, index, 77);
    }
}

/// `cfg80211_sched_scan_stopped`: the driver or firmware ended the
/// scheduled scan (`NL80211_CMD_SCHED_SCAN_STOPPED`).
pub fn notify_sched_scan_stopped(name: &str) {
    if let Some(index) = narf_net::netlink_route::ifindex_for_name(name) {
        notify_sched_scan(name, index, 78);
    }
}

/// `cfg80211_report_wowlan_wakeup` (`ieee80211_report_wowlan_wakeup` for
/// mac80211 drivers): after a WoWLAN resume, multicast why the radio
/// woke the host on the "mlme" group. Linux reuses
/// `NL80211_CMD_SET_WOWLAN` for the notification; the reason rides in
/// `NL80211_ATTR_WOWLAN_TRIGGERS`, and a `None` report (Linux's NULL
/// wakeup: wireless did not cause the wake, or the firmware reason maps
/// to no trigger) omits that attribute entirely.
pub fn report_wowlan_wakeup(name: &str, wakeup: Option<&crate::WowlanWakeup>) {
    let Some(index) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(iface) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = wiphy_for_name(name) else {
        return;
    };
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        iface.net_ns_id,
        GenlReply {
            command: NL80211_CMD_SET_WOWLAN,
            attrs: wowlan_wakeup_attrs(wiphy, index, wakeup),
        },
    );
}

/// Attributes of the `cfg80211_report_wowlan_wakeup` notification:
/// WIPHY and IFINDEX, then the nested triggers (`enum
/// nl80211_wowlan_triggers`) for a non-NULL report. The wakeup packet
/// carries its original length beside it, as Linux's
/// `WAKEUP_PKT_80211`/`WAKEUP_PKT_8023` pair does; net-detect matches
/// ride in `NET_DETECT_RESULTS`, each with its SSID and the frequencies
/// it was found on.
pub fn wowlan_wakeup_attrs(
    wiphy: u32,
    ifindex: u32,
    wakeup: Option<&crate::WowlanWakeup>,
) -> Vec<u8> {
    const ATTR_WOWLAN_TRIGGERS: u16 = 117;
    const TRIG_DISCONNECT: u16 = 2;
    const TRIG_MAGIC_PKT: u16 = 3;
    const TRIG_PKT_PATTERN: u16 = 4;
    const TRIG_GTK_REKEY_FAILURE: u16 = 6;
    const TRIG_EAP_IDENTITY_REQUEST: u16 = 7;
    const TRIG_FOUR_WAY_HANDSHAKE: u16 = 8;
    const TRIG_RFKILL_RELEASE: u16 = 9;
    const TRIG_WAKEUP_PKT_80211: u16 = 10;
    const TRIG_WAKEUP_PKT_80211_LEN: u16 = 11;
    const TRIG_WAKEUP_PKT_8023: u16 = 12;
    const TRIG_WAKEUP_PKT_8023_LEN: u16 = 13;
    const TRIG_NET_DETECT_RESULTS: u16 = 18;
    const ATTR_SCAN_FREQUENCIES: u16 = 44;
    const ATTR_SSID: u16 = 52;
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    let Some(wakeup) = wakeup else {
        return attrs;
    };
    let mut triggers = Vec::new();
    if wakeup.disconnect {
        push_attr(&mut triggers, TRIG_DISCONNECT, &[]);
    }
    if wakeup.magic_packet {
        push_attr(&mut triggers, TRIG_MAGIC_PKT, &[]);
    }
    if let Some(pattern_idx) = wakeup.pattern_idx {
        push_attr(&mut triggers, TRIG_PKT_PATTERN, &pattern_idx.to_ne_bytes());
    }
    if wakeup.gtk_rekey_failure {
        push_attr(&mut triggers, TRIG_GTK_REKEY_FAILURE, &[]);
    }
    if wakeup.eap_identity_request {
        push_attr(&mut triggers, TRIG_EAP_IDENTITY_REQUEST, &[]);
    }
    if wakeup.four_way_handshake {
        push_attr(&mut triggers, TRIG_FOUR_WAY_HANDSHAKE, &[]);
    }
    if wakeup.rfkill_release {
        push_attr(&mut triggers, TRIG_RFKILL_RELEASE, &[]);
    }
    if !wakeup.packet.is_empty() {
        let (packet, len) = if wakeup.packet_80211 {
            (TRIG_WAKEUP_PKT_80211, TRIG_WAKEUP_PKT_80211_LEN)
        } else {
            (TRIG_WAKEUP_PKT_8023, TRIG_WAKEUP_PKT_8023_LEN)
        };
        push_attr(&mut triggers, packet, &wakeup.packet);
        push_attr(
            &mut triggers,
            len,
            &(wakeup.packet.len() as u32).to_ne_bytes(),
        );
    }
    if let Some(matches) = &wakeup.net_detect {
        let mut results = Vec::new();
        for (index, matched) in matches.iter().enumerate() {
            let mut one = Vec::new();
            if !matched.ssid.is_empty() {
                push_attr(&mut one, ATTR_SSID, &matched.ssid);
            }
            if !matched.frequencies_mhz.is_empty() {
                let mut frequencies = Vec::new();
                for (at, frequency) in matched.frequencies_mhz.iter().enumerate() {
                    push_attr(&mut frequencies, at as u16 + 1, &frequency.to_ne_bytes());
                }
                push_attr(&mut one, ATTR_SCAN_FREQUENCIES | NLA_F_NESTED, &frequencies);
            }
            push_attr(&mut results, (index as u16 + 1) | NLA_F_NESTED, &one);
        }
        push_attr(
            &mut triggers,
            TRIG_NET_DETECT_RESULTS | NLA_F_NESTED,
            &results,
        );
    }
    push_attr(&mut attrs, ATTR_WOWLAN_TRIGGERS | NLA_F_NESTED, &triggers);
    attrs
}

/// One kernel-log line per `NL80211_CMD_DISCONNECT` emitted (the generic
/// netlink layer names only the first event of each kind per boot): the
/// reason, whether the AP sent it (`NL80211_ATTR_DISCONNECTED_BY_AP`) or it
/// was generated locally, and what caused it. A disconnect is rare; every
/// one must be attributable from the log alone.
#[cold]
#[inline(never)]
pub(crate) fn note_disconnect_event(name: &str, reason: u16, from_ap: bool, cause: &str) {
    let origin = if from_ap {
        "by AP"
    } else {
        "locally generated"
    };
    narf_console::klog!("nl80211: {name}: DISCONNECT event (reason {reason}, {origin}): {cause}");
}

/// Report a driver's completed link-down transition
/// (`nl80211_send_disconnected` from `__cfg80211_disconnected`): the
/// reason code (omitted when 0) and, when the AP sent the
/// Deauthentication / Disassociation, the `DISCONNECTED_BY_AP` flag.
/// Called after dropping any network-registry lock; no device state is
/// queried by the socket sink.
pub fn notify_disconnect(name: &str, reason: u16, from_ap: bool) {
    let Some(index) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(iface) = narf_net::iface::lookup(name) else {
        return;
    };
    note_disconnect_event(name, reason, from_ap, "the driver reported the link down");
    // `__cfg80211_disconnected`: the connection owner is released
    // (`wdev->conn_owner_nlportid = 0`) before `nl80211_send_disconnected`,
    // which leads with NL80211_ATTR_WIPHY.
    control::clear_connection_owner(name);
    let mut attrs = Vec::new();
    if let Some(wiphy) = wiphy_for_name(name) {
        push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    }
    attrs.extend_from_slice(&disconnect_attrs(index, reason, from_ap));
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        iface.net_ns_id,
        GenlReply { command: 48, attrs },
    );
    control::regulatory_disconnect();
}

/// Report a netdev the driver removed on its own after `NEW_INTERFACE`
/// returned (e.g. its deferred firmware vif creation failed):
/// `_cfg80211_unregister_wdev` -> `nl80211_notify_iface(rdev, wdev,
/// NL80211_CMD_DEL_INTERFACE)` on the `config` group, with the
/// `nl80211_send_iface` attributes. Call while the netdev is still
/// registered (its ifindex resolves), then unpublish it; this also drops
/// the nl80211 per-netdev state a user `DEL_INTERFACE` would.
pub fn notify_interface_removed(iface: &dyn crate::WirelessNetIface) {
    let name = iface.name();
    let published = narf_net::iface::lookup(name);
    if let (Some(net), Some(wiphy)) = (published, crate::registry::wiphy_index(iface.wiphy_id())) {
        let attrs = interface_attrs(wiphy, iface, iface.current_iftype());
        if !attrs.is_empty() {
            narf_net::netlink_generic::publish_event(
                NL80211_FAMILY_ID,
                17,
                net.net_ns_id,
                GenlReply {
                    command: NL80211_CMD_DEL_INTERFACE,
                    attrs,
                },
            );
        }
    }
    control::forget_interface(name);
}

/// Report a driver-completed roam (`cfg80211_roamed` →
/// `nl80211_send_roamed`, NL80211_CMD_ROAM = 47): the new BSSID, its
/// operating frequency and the (re)association request/response elements.
/// FullMAC firmware roaming calls this after its own key/port confirmation.
pub fn notify_roamed(
    name: &str,
    bssid: [u8; 6],
    frequency_mhz: u32,
    req_ie: &[u8],
    resp_ie: &[u8],
) {
    let Some(index) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(iface) = narf_net::iface::lookup(name) else {
        return;
    };
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        iface.net_ns_id,
        GenlReply {
            command: 47,
            attrs: roamed_attrs(index, bssid, frequency_mhz, req_ie, resp_ie),
        },
    );
}

/// Attributes of `nl80211_send_roamed`: IFINDEX, MAC, WIPHY_FREQ and the
/// non-empty REQ_IE / RESP_IE elements.
pub fn roamed_attrs(
    ifindex: u32,
    bssid: [u8; 6],
    frequency_mhz: u32,
    req_ie: &[u8],
    resp_ie: &[u8],
) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, 6, &bssid); // NL80211_ATTR_MAC
    push_attr(&mut attrs, 38, &frequency_mhz.to_ne_bytes()); // WIPHY_FREQ
    if !req_ie.is_empty() {
        push_attr(&mut attrs, 77, req_ie); // NL80211_ATTR_REQ_IE
    }
    if !resp_ie.is_empty() {
        push_attr(&mut attrs, 78, resp_ie); // NL80211_ATTR_RESP_IE
    }
    attrs
}

/// `cfg80211_cqm_pktloss_notify`: firmware reported that `peer` did not
/// acknowledge `packets` consecutive frames. The AP station remains present;
/// userspace owns any resulting inactivity/disassociation decision.
pub fn notify_cqm_packet_loss(name: &str, peer: [u8; 6], packets: u32) {
    const NOTIFY_CQM: u8 = 64;
    const ATTR_CQM: u16 = 94;
    const CQM_PKT_LOSS_EVENT: u16 = 4;
    const NLA_F_NESTED: u16 = 1 << 15;
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = wiphy_for_name(name) else {
        return;
    };
    let mut cqm = Vec::new();
    push_attr(&mut cqm, CQM_PKT_LOSS_EVENT, &packets.to_ne_bytes());
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_MAC, &peer);
    push_attr(&mut attrs, ATTR_CQM | NLA_F_NESTED, &cqm);
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: NOTIFY_CQM,
            attrs,
        },
    );
}

/// `cfg80211_cqm_beacon_loss_notify`: the driver's beacon-loss threshold
/// was crossed (`cfg80211_prepare_cqm` with no peer address, then the
/// `NL80211_ATTR_CQM_BEACON_LOSS_EVENT` flag). Userspace owns any roam.
/// `cfg80211_links_removed`: NL80211_CMD_LINKS_REMOVED (154) on the MLME
/// group with `NL80211_ATTR_MLO_LINKS` nesting entry `link_id + 1` per
/// removed link with its `NL80211_ATTR_MLO_LINK_ID`.
pub fn notify_links_removed(name: &str, links: u16) {
    const LINKS_REMOVED: u8 = 154;
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = wiphy_for_name(name) else {
        return;
    };
    if links == 0 {
        return;
    }
    let mut nested = Vec::new();
    for link_id in (0..15u8).filter(|link| links & (1 << link) != 0) {
        let mut entry = Vec::new();
        push_attr(&mut entry, NL80211_ATTR_MLO_LINK_ID, &[link_id]);
        push_attr(&mut nested, (u16::from(link_id) + 1) | NLA_F_NESTED, &entry);
    }
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_MLO_LINKS | NLA_F_NESTED, &nested);
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: LINKS_REMOVED,
            attrs,
        },
    );
}

pub fn notify_cqm_beacon_loss(name: &str) {
    const NOTIFY_CQM: u8 = 64;
    const ATTR_CQM: u16 = 94;
    const CQM_BEACON_LOSS_EVENT: u16 = 8;
    const NLA_F_NESTED: u16 = 1 << 15;
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = wiphy_for_name(name) else {
        return;
    };
    let mut cqm = Vec::new();
    push_attr(&mut cqm, CQM_BEACON_LOSS_EVENT, &[]);
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, ATTR_CQM | NLA_F_NESTED, &cqm);
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: NOTIFY_CQM,
            attrs,
        },
    );
}

/// `cfg80211_cqm_rssi_notify` → `NL80211_CMD_NOTIFY_CQM` on the MLME
/// multicast group. The level is the mac80211-style averaged beacon RSSI;
/// `high = false` / `true` maps to the LOW / HIGH threshold event values.
pub fn notify_cqm_rssi(name: &str, high: bool, level_dbm: i32) {
    const NOTIFY_CQM: u8 = 64;
    const ATTR_CQM: u16 = 94;
    const CQM_RSSI_THRESHOLD_EVENT: u16 = 3;
    const CQM_RSSI_LEVEL: u16 = 9;
    const NLA_F_NESTED: u16 = 1 << 15;
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = wiphy_for_name(name) else {
        return;
    };
    let mut cqm = Vec::new();
    push_attr(
        &mut cqm,
        CQM_RSSI_THRESHOLD_EVENT,
        &(high as u32).to_ne_bytes(),
    );
    push_attr(&mut cqm, CQM_RSSI_LEVEL, &level_dbm.to_ne_bytes());
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_attr(&mut attrs, ATTR_CQM | NLA_F_NESTED, &cqm);
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: NOTIFY_CQM,
            attrs,
        },
    );
}

/// `cfg80211_ready_on_channel` / `cfg80211_remain_on_channel_expired`.
/// ath11k emits these after the WMI scan has actually entered the requested
/// channel and after its completion/cancellation, rather than claiming a
/// scheduled ROC request has already started.
pub fn notify_remain_on_channel(
    name: &str,
    cookie: u64,
    frequency_mhz: u32,
    duration_ms: u32,
    started: bool,
) {
    let (command, duration_ms) = if started {
        (55, Some(duration_ms))
    } else {
        (56, None)
    };
    notify_off_channel(name, command, cookie, frequency_mhz, duration_ms);
}

/// `cfg80211_tx_mgmt_expired`: the stay on the channel of the FRAME sent under
/// `cookie` ended (NL80211_CMD_FRAME_WAIT_CANCEL as an event).
pub fn notify_frame_wait_expired(name: &str, cookie: u64, frequency_mhz: u32) {
    notify_off_channel(name, 67, cookie, frequency_mhz, None);
}

/// `nl80211_send_remain_on_chan_event`.
fn notify_off_channel(
    name: &str,
    command: u8,
    cookie: u64,
    frequency_mhz: u32,
    duration_ms: Option<u32>,
) {
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = wiphy_for_name(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_attr(
        &mut attrs,
        NL80211_ATTR_WDEV,
        &control::station::wdev_id(wiphy, ifindex).to_ne_bytes(),
    );
    push_attr(
        &mut attrs,
        NL80211_ATTR_WIPHY_FREQ,
        &frequency_mhz.to_ne_bytes(),
    );
    // NL80211_ATTR_WIPHY_CHANNEL_TYPE: NL80211_CHAN_NO_HT.
    push_attr(&mut attrs, 39, &0u32.to_ne_bytes());
    push_attr(&mut attrs, NL80211_ATTR_COOKIE, &cookie.to_ne_bytes());
    if let Some(ms) = duration_ms {
        push_attr(&mut attrs, NL80211_ATTR_DURATION, &ms.to_ne_bytes());
    }
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply { command, attrs },
    );
}

/// `cfg80211_ch_switch_started_notify` / `cfg80211_ch_switch_notify` for a
/// locally initiated AP or P2P-GO channel switch.  Linux puts IFINDEX and the
/// exact chandef in these MLME multicast messages; the countdown and quiet
/// flag are present only in the started notification.
#[allow(clippy::too_many_arguments)]
pub fn notify_channel_switch(
    name: &str,
    frequency_mhz: u32,
    channel_width: u32,
    center_freq1_mhz: u32,
    center_freq2_mhz: u32,
    count: u8,
    block_tx: bool,
    started: bool,
) {
    notify_link_channel_switch(
        name,
        None,
        frequency_mhz,
        channel_width,
        center_freq1_mhz,
        center_freq2_mhz,
        count,
        block_tx,
        started,
    );
}

/// [`notify_channel_switch`] for one link of a multi-link (MLO) interface:
/// `nl80211_ch_switch_notify` adds `NL80211_ATTR_MLO_LINK_ID` after IFINDEX
/// whenever the interface has valid links (`link_id` is `Some`).
#[allow(clippy::too_many_arguments)]
pub fn notify_link_channel_switch(
    name: &str,
    link_id: Option<u8>,
    frequency_mhz: u32,
    channel_width: u32,
    center_freq1_mhz: u32,
    center_freq2_mhz: u32,
    count: u8,
    block_tx: bool,
    started: bool,
) {
    const CH_SWITCH_NOTIFY: u8 = 88;
    const CH_SWITCH_STARTED_NOTIFY: u8 = 110;
    const ATTR_CHANNEL_WIDTH: u16 = 159;
    const ATTR_CENTER_FREQ1: u16 = 160;
    const ATTR_CENTER_FREQ2: u16 = 161;
    const ATTR_CH_SWITCH_COUNT: u16 = 183;
    const ATTR_CH_SWITCH_BLOCK_TX: u16 = 184;
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
        return;
    };
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    if let Some(link_id) = link_id {
        push_attr(&mut attrs, NL80211_ATTR_MLO_LINK_ID, &[link_id]);
    }
    push_attr(
        &mut attrs,
        NL80211_ATTR_WIPHY_FREQ,
        &frequency_mhz.to_ne_bytes(),
    );
    push_attr(&mut attrs, ATTR_CHANNEL_WIDTH, &channel_width.to_ne_bytes());
    push_attr(
        &mut attrs,
        ATTR_CENTER_FREQ1,
        &center_freq1_mhz.to_ne_bytes(),
    );
    if center_freq2_mhz != 0 {
        push_attr(
            &mut attrs,
            ATTR_CENTER_FREQ2,
            &center_freq2_mhz.to_ne_bytes(),
        );
    }
    if started {
        push_attr(
            &mut attrs,
            ATTR_CH_SWITCH_COUNT,
            &(count as u32).to_ne_bytes(),
        );
        if block_tx {
            push_attr(&mut attrs, ATTR_CH_SWITCH_BLOCK_TX, &[]);
        }
    }
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: if started {
                CH_SWITCH_STARTED_NOTIFY
            } else {
                CH_SWITCH_NOTIFY
            },
            attrs,
        },
    );
}

/// `nl80211_radar_notify` for radar detection, CAC state changes, and NOP
/// expiry. `event` is the matching `enum nl80211_radar_event` value.
pub fn notify_dfs_event(
    name: &str,
    frequency_mhz: u32,
    channel_width: u32,
    center_freq1_mhz: u32,
    center_freq2_mhz: u32,
    event: u32,
    netdev: bool,
) {
    const RADAR_DETECT: u8 = 94;
    const ATTR_CHANNEL_WIDTH: u16 = 159;
    const ATTR_CENTER_FREQ1: u16 = 160;
    const ATTR_CENTER_FREQ2: u16 = 161;
    const ATTR_RADAR_EVENT: u16 = 168;
    let Some(net) = narf_net::iface::lookup(name) else {
        return;
    };
    let Some(wiphy) = wiphy_for_name(name) else {
        return;
    };
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    if netdev {
        let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(name) else {
            return;
        };
        push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        push_attr(
            &mut attrs,
            NL80211_ATTR_WDEV,
            &control::station::wdev_id(wiphy, ifindex).to_ne_bytes(),
        );
    }
    push_attr(&mut attrs, ATTR_RADAR_EVENT, &event.to_ne_bytes());
    push_attr(
        &mut attrs,
        NL80211_ATTR_WIPHY_FREQ,
        &frequency_mhz.to_ne_bytes(),
    );
    push_attr(&mut attrs, ATTR_CHANNEL_WIDTH, &channel_width.to_ne_bytes());
    push_attr(
        &mut attrs,
        ATTR_CENTER_FREQ1,
        &center_freq1_mhz.to_ne_bytes(),
    );
    if center_freq2_mhz != 0 {
        push_attr(
            &mut attrs,
            ATTR_CENTER_FREQ2,
            &center_freq2_mhz.to_ne_bytes(),
        );
    }
    narf_net::netlink_generic::publish_event(
        NL80211_FAMILY_ID,
        19,
        net.net_ns_id,
        GenlReply {
            command: RADAR_DETECT,
            attrs,
        },
    );
}

/// The attributes of `NL80211_CMD_DISCONNECT` (`nl80211_send_disconnected`
/// order: ifindex, reason code if non-zero, the by-AP flag).
pub fn disconnect_attrs(ifindex: u32, reason: u16, from_ap: bool) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    if reason != 0 {
        push_attr(&mut attrs, NL80211_ATTR_REASON_CODE, &reason.to_ne_bytes());
    }
    if from_ap {
        push_attr(&mut attrs, NL80211_ATTR_DISCONNECTED_BY_AP, &[]);
    }
    attrs
}

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_attr(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(align(body.len()), 0);
}

fn named_attr(body: &mut Vec<u8>, kind: u16, name: &str) {
    let mut value = name.as_bytes().to_vec();
    value.push(0);
    push_attr(body, kind, &value);
}

fn find_attr(attrs: &[u8], requested_kind: u16) -> Option<&[u8]> {
    let mut offset = 0;
    while offset + 4 <= attrs.len() {
        let len = u16::from_ne_bytes(attrs[offset..offset + 2].try_into().ok()?) as usize;
        let kind = u16::from_ne_bytes(attrs[offset + 2..offset + 4].try_into().ok()?);
        if len < 4 || offset + len > attrs.len() {
            return None;
        }
        if kind == requested_kind {
            return Some(&attrs[offset + 4..offset + len]);
        }
        offset += align(len);
    }
    None
}

fn interface_attrs(wiphy: u32, iface: &dyn crate::WirelessNetIface, iftype: u32) -> Vec<u8> {
    let control = if iface.control_namespace().is_some() {
        match crate::registry::control_for(iface).filter(|entry| entry.current_for(iface)) {
            Some(entry) => Some(entry),
            None => return Vec::new(),
        }
    } else {
        None
    };
    let info = iface.get_wireless_info();
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &wiphy.to_ne_bytes());
    let ifindex = narf_net::netlink_route::ifindex_for_name(&info.base_name).unwrap_or(0);
    if control.is_none() {
        push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    }
    let ifname = narf_net::iface::ifname_of(&info.base_name);
    named_attr(&mut attrs, NL80211_ATTR_IFNAME, &ifname);
    push_attr(&mut attrs, NL80211_ATTR_IFTYPE, &iftype.to_ne_bytes());
    // nl80211_send_iface: NL80211_ATTR_WDEV = wdev_id(wdev) (u64).
    push_attr(
        &mut attrs,
        NL80211_ATTR_WDEV,
        &control
            .map_or_else(
                || control::station::wdev_id(wiphy, ifindex),
                |entry| entry.id(),
            )
            .to_ne_bytes(),
    );
    push_attr(&mut attrs, NL80211_ATTR_MAC, &info.base_mac);
    // `nl80211_send_iface` emits this unconditionally, including for
    // interface types that cannot enable it.
    push_attr(
        &mut attrs,
        NL80211_ATTR_4ADDR,
        &[iface.four_addr_enabled() as u8],
    );
    if let Some(dbm) = iface.tx_power_dbm() {
        // `DBM_TO_MBM(dbm)`: Linux's GET_INTERFACE encoder uses a u32
        // attribute even though the documented mBm value is signed.
        push_attr(
            &mut attrs,
            NL80211_ATTR_WIPHY_TX_POWER_LEVEL,
            &dbm.saturating_mul(100).to_ne_bytes(),
        );
    }
    if let Some(mlo) = iface.mlo_connection() {
        push_interface_mlo_links(&mut attrs, &mlo);
    }
    attrs
}

/// `nl80211_send_chandef` for one MLO link's channel (no S1G, NPCA or
/// fractional-MHz members: `WIPHY_FREQ_OFFSET` is always 0 here).
fn push_link_chandef(out: &mut Vec<u8>, channel: &crate::LinkChannel) {
    const ATTR_WIPHY_CHANNEL_TYPE: u16 = 39;
    const ATTR_CHANNEL_WIDTH: u16 = 159;
    const ATTR_CENTER_FREQ1: u16 = 160;
    const ATTR_CENTER_FREQ2: u16 = 161;
    const ATTR_WIPHY_FREQ_OFFSET: u16 = 290;
    push_attr(
        out,
        NL80211_ATTR_WIPHY_FREQ,
        &channel.frequency_mhz.to_ne_bytes(),
    );
    push_attr(out, ATTR_WIPHY_FREQ_OFFSET, &0u32.to_ne_bytes());
    // cfg80211_get_chandef_type: NO_HT=0, HT20=1, HT40MINUS=2, HT40PLUS=3.
    let channel_type = match channel.width {
        0 => Some(0u32),
        1 => Some(1),
        2 if channel.center_freq1_mhz > channel.frequency_mhz => Some(3),
        2 => Some(2),
        _ => None,
    };
    if let Some(channel_type) = channel_type {
        push_attr(out, ATTR_WIPHY_CHANNEL_TYPE, &channel_type.to_ne_bytes());
    }
    push_attr(out, ATTR_CHANNEL_WIDTH, &channel.width.to_ne_bytes());
    push_attr(
        out,
        ATTR_CENTER_FREQ1,
        &channel.center_freq1_mhz.to_ne_bytes(),
    );
    if channel.center_freq2_mhz != 0 {
        push_attr(
            out,
            ATTR_CENTER_FREQ2,
            &channel.center_freq2_mhz.to_ne_bytes(),
        );
    }
}

/// `nl80211_send_iface`'s `wdev->valid_links` block: one nested entry
/// (`link_id + 1`) per valid link with its link id, our link address and
/// its chandef. Rejected requested links are not valid links.
fn push_interface_mlo_links(out: &mut Vec<u8>, mlo: &crate::MloConnection) {
    let mut links = Vec::new();
    for link in mlo.links.iter().filter(|link| link.status == 0) {
        let mut entry = Vec::new();
        push_attr(&mut entry, NL80211_ATTR_MLO_LINK_ID, &[link.link_id]);
        push_attr(&mut entry, NL80211_ATTR_MAC, &link.address);
        if let Some(channel) = &link.channel {
            push_link_chandef(&mut entry, channel);
        }
        push_attr(
            &mut links,
            (u16::from(link.link_id) + 1) | NLA_F_NESTED,
            &entry,
        );
    }
    if !links.is_empty() {
        push_attr(out, NL80211_ATTR_MLO_LINKS | NLA_F_NESTED, &links);
    }
}

/// `nl80211_send_connect_result` / `nl80211_send_roamed` for
/// `cr->valid_links`: entries numbered from 1 for every requested link
/// (rejected ones too) with link id, the AP link BSSID, our link address
/// and that link's status code.
pub(crate) fn push_connect_mlo_links(out: &mut Vec<u8>, mlo: &crate::MloConnection) {
    let mut links = Vec::new();
    for (index, link) in mlo.links.iter().enumerate() {
        let mut entry = Vec::new();
        push_attr(&mut entry, NL80211_ATTR_MLO_LINK_ID, &[link.link_id]);
        push_attr(&mut entry, NL80211_ATTR_BSSID, &link.bssid);
        push_attr(&mut entry, NL80211_ATTR_MAC, &link.address);
        push_attr(&mut entry, 72, &link.status.to_ne_bytes()); // STATUS_CODE
        push_attr(&mut links, (index as u16 + 1) | NLA_F_NESTED, &entry);
    }
    push_attr(out, NL80211_ATTR_MLO_LINKS | NLA_F_NESTED, &links);
}

/// `nl80211_send_station`'s `sinfo->mlo_params_valid` tail: the
/// association link id and the AP MLD address.
pub(crate) fn push_station_mlo_params(out: &mut Vec<u8>, mlo: &crate::MloConnection) {
    push_attr(out, NL80211_ATTR_MLO_LINK_ID, &[mlo.assoc_link_id]);
    if mlo.ap_mld != [0; 6] {
        push_attr(out, NL80211_ATTR_MLD_ADDR, &mlo.ap_mld);
    }
}

fn wiphy_attrs(
    index: u32,
    info: &crate::WirelessIfaceInfo,
    iface: Option<&dyn crate::WirelessNetIface>,
) -> Vec<u8> {
    let mut attrs = Vec::new();
    let p2p_go_power = iface.is_some_and(p2p_go_power_save_supported);
    push_attr(&mut attrs, NL80211_ATTR_WIPHY, &index.to_ne_bytes());
    named_attr(
        &mut attrs,
        NL80211_ATTR_WIPHY_NAME,
        &alloc::format!("phy{index}"),
    );
    // `nl80211_send_wiphy` reports the physical permanent address separately
    // from every netdev's current interface address.
    push_attr(&mut attrs, NL80211_ATTR_MAC, &info.base_mac);
    // These are the `wiphy_new()` defaults mac80211 leaves in place for
    // ath11k: ath11k has no retry or coverage-class callback, and rejects a
    // fragmentation-threshold update.  They remain visible discovery state
    // in Linux even though only RTS is mutable on this target.
    push_attr(&mut attrs, NL80211_ATTR_WIPHY_RETRY_SHORT, &[7]);
    push_attr(&mut attrs, NL80211_ATTR_WIPHY_RETRY_LONG, &[4]);
    push_attr(&mut attrs, NL80211_ATTR_WIPHY_COVERAGE_CLASS, &[0]);
    // `nl80211_send_wiphy` / `nl80211_send_band_rateinfo` open every level of
    // this subtree with `nla_nest_start_noflag`: the band, channel and rate
    // attribute types are plain indices (`enum nl80211_band` for a band).
    // Userspace reads them raw — `iw phy` printed "Band 32769:" for the
    // 2.4 GHz band while the flag was set — so NLA_F_NESTED must not leak
    // into them.
    let mut bands = Vec::new();
    for band in &info.bands {
        let band_id = match band.freq_mhz {
            2400..=2500 => 0,
            4900..=5900 => 1,
            // enum nl80211_band: 6 GHz follows the legacy 60 GHz ordinal.
            5901..=7200 => 3,
            _ => continue,
        };
        let mut frequencies = Vec::new();
        for (i, channel) in band.channels.iter().enumerate() {
            let frequency = match band_id {
                0 if *channel == 14 => 2484,
                0 => 2407 + channel * 5,
                1 => 5000 + channel * 5,
                // 6 GHz channel two is the 5935 MHz special case; all
                // ordinary 6 GHz channels use `5950 + 5 * channel`.
                3 if *channel == 2 => 5935,
                3 => 5950 + channel * 5,
                _ => unreachable!("band id was selected above"),
            };
            let mut entry = Vec::new();
            push_attr(&mut entry, 1, &frequency.to_ne_bytes());
            push_attr(&mut frequencies, i as u16, &entry);
        }
        let mut body = Vec::new();
        push_attr(&mut body, 1, &frequencies);
        let rates: &[u32] = match band_id {
            0 => &[10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540],
            // Linux ath11k uses ath11k_a_rates for both 5 and 6 GHz
            // supported-band records, despite 6 GHz associations requiring
            // HE on air.
            1 | 3 => &[60, 90, 120, 180, 240, 360, 480, 540],
            _ => unreachable!("band id was selected above"),
        };
        let mut bitrates = Vec::new();
        for (i, rate) in rates.iter().enumerate() {
            let mut entry = Vec::new();
            push_attr(&mut entry, 1, &rate.to_ne_bytes());
            push_attr(&mut bitrates, i as u16, &entry);
        }
        push_attr(&mut body, 2, &bitrates);
        if let Some(caps) = iface.and_then(|iface| iface.phy_capabilities(band.freq_mhz)) {
            push_attr(&mut body, 3, &caps.ht[3..19]); // HT MCS set
            push_attr(
                &mut body,
                4,
                &u16::from_le_bytes(caps.ht[..2].try_into().unwrap()).to_ne_bytes(),
            );
            push_attr(&mut body, 5, &[caps.ht[2] & 3]);
            push_attr(&mut body, 6, &[(caps.ht[2] >> 2) & 7]);
            if let Some(vht) = caps.vht {
                push_attr(&mut body, 7, &vht[4..12]);
                push_attr(
                    &mut body,
                    8,
                    &u32::from_le_bytes(vht[..4].try_into().unwrap()).to_ne_bytes(),
                );
            }
        }
        push_attr(&mut bands, band_id, &body);
    }
    push_attr(&mut attrs, 22, &bands);
    push_attr(
        &mut attrs,
        43,
        &[iface.map_or(0, |iface| iface.max_scan_ssids())],
    );
    push_attr(
        &mut attrs,
        56,
        &iface
            .map_or(512, |iface| iface.max_scan_ie_len())
            .to_ne_bytes(),
    );
    if let Some(max) = iface
        .map(|iface| iface.max_remain_on_channel_duration_ms())
        .filter(|max| *max != 0)
    {
        push_attr(
            &mut attrs,
            NL80211_ATTR_MAX_REMAIN_ON_CHANNEL_DURATION,
            &max.to_ne_bytes(),
        );
    }
    if iface.is_some_and(|iface| iface.supports_offchannel_mgmt_tx()) {
        push_attr(&mut attrs, NL80211_ATTR_OFFCHANNEL_TX_OK, &[]);
    }
    // nl80211_send_pmsr_capa (split dump part 14).
    if let Some(capa) = iface.and_then(|iface| iface.pmsr_capabilities()) {
        push_attr(
            &mut attrs,
            control::pmsr::ATTR_PEER_MEASUREMENTS | NLA_F_NESTED,
            &control::pmsr::capability_attrs(&capa),
        );
    }
    // WIPHY_FLAG_SUPPORTS_TDLS; mac80211 adds WIPHY_FLAG_TDLS_EXTERNAL_SETUP.
    if iface.is_some_and(|iface| iface.supports_tdls()) {
        push_attr(&mut attrs, 139, &[]); // NL80211_ATTR_TDLS_SUPPORT
        push_attr(&mut attrs, 140, &[]); // NL80211_ATTR_TDLS_EXTERNAL_SETUP
    }
    if let Some(antenna) = iface.and_then(|iface| iface.antenna_info()) {
        push_attr(
            &mut attrs,
            NL80211_ATTR_WIPHY_ANTENNA_TX,
            &antenna.tx.to_ne_bytes(),
        );
        push_attr(
            &mut attrs,
            NL80211_ATTR_WIPHY_ANTENNA_RX,
            &antenna.rx.to_ne_bytes(),
        );
        push_attr(
            &mut attrs,
            NL80211_ATTR_WIPHY_ANTENNA_AVAIL_TX,
            &antenna.available_tx.to_ne_bytes(),
        );
        push_attr(
            &mut attrs,
            NL80211_ATTR_WIPHY_ANTENNA_AVAIL_RX,
            &antenna.available_rx.to_ne_bytes(),
        );
    }
    // `wiphy_new()`'s disabled default is observable even when a driver
    // offers no fragmentation callback. A driver with a real setting
    // replaces that one value, never adds a duplicate attribute.
    let fragmentation = iface
        .and_then(|iface| iface.fragmentation_threshold())
        .unwrap_or(u32::MAX);
    push_attr(
        &mut attrs,
        NL80211_ATTR_WIPHY_FRAG_THRESHOLD,
        &fragmentation.to_ne_bytes(),
    );
    if let Some(rts) = iface.and_then(|iface| iface.rts_threshold()) {
        push_attr(
            &mut attrs,
            NL80211_ATTR_WIPHY_RTS_THRESHOLD,
            &rts.to_ne_bytes(),
        );
    }
    let mut modes = Vec::new();
    if info.modes.contains(crate::iface::WirelessModes::ADHOC) {
        push_attr(&mut modes, 1, &[]); // NL80211_IFTYPE_ADHOC
    }
    if info.modes.contains(crate::iface::WirelessModes::STATION) {
        push_attr(&mut modes, NL80211_IFTYPE_STATION as u16, &[]);
    }
    if info.modes.contains(crate::iface::WirelessModes::AP) {
        push_attr(&mut modes, NL80211_IFTYPE_AP as u16, &[]);
    }
    if info.modes.contains(crate::iface::WirelessModes::MONITOR) {
        push_attr(&mut modes, NL80211_IFTYPE_MONITOR as u16, &[]);
    }
    if info.modes.contains(crate::iface::WirelessModes::P2P) {
        let mut advertised = 0u16;
        for iftype in iface.map_or_else(
            || {
                alloc::vec![
                    NL80211_IFTYPE_P2P_DEVICE,
                    NL80211_IFTYPE_P2P_CLIENT,
                    NL80211_IFTYPE_P2P_GO
                ]
            },
            crate::WirelessNetIface::p2p_interface_types,
        ) {
            if !matches!(iftype, 8..=10) || advertised & (1 << iftype) != 0 {
                continue;
            }
            advertised |= 1 << iftype;
            push_attr(&mut modes, iftype as u16, &[]);
        }
    }
    push_attr(
        &mut attrs,
        NL80211_ATTR_SUPPORTED_IFTYPES | NLA_F_NESTED,
        &modes,
    );
    if let Some(iface) = iface {
        if let Some(capability) = iface
            .wiphy_extended_capabilities()
            .filter(|capability| capability.capabilities.len() == capability.mask.len())
        {
            push_attr(&mut attrs, NL80211_ATTR_EXT_CAPA, &capability.capabilities);
            push_attr(&mut attrs, NL80211_ATTR_EXT_CAPA_MASK, &capability.mask);
        }
        let mac_addresses = iface.wiphy_mac_addresses();
        if mac_addresses.len() > 1 {
            let mut addresses = Vec::new();
            for (index, mac) in mac_addresses.iter().enumerate() {
                push_attr(&mut addresses, index as u16 + 1, mac);
            }
            push_attr(
                &mut attrs,
                NL80211_ATTR_MAC_ADDRS | NLA_F_NESTED,
                &addresses,
            );
        }
        let extended_capabilities = iface.iftype_extended_capabilities();
        if !extended_capabilities.is_empty() {
            let mut records = Vec::new();
            for (index, capability) in extended_capabilities.iter().enumerate() {
                // cfg80211 uses `nla_nest_start_noflag` for both container
                // levels here. The attributes within each record are its
                // regular IFTYPE / EXT_CAPA / EXT_CAPA_MASK members.
                if capability.capabilities.len() != capability.mask.len() {
                    continue;
                }
                let mut record = Vec::new();
                push_attr(
                    &mut record,
                    NL80211_ATTR_IFTYPE,
                    &capability.iftype.to_ne_bytes(),
                );
                push_attr(&mut record, NL80211_ATTR_EXT_CAPA, &capability.capabilities);
                push_attr(&mut record, NL80211_ATTR_EXT_CAPA_MASK, &capability.mask);
                // nl80211_send_wiphy: the MLD capabilities of this type
                // only on a WIPHY_FLAG_SUPPORTS_MLO wiphy, EXT_MLD_CAPA only
                // when non-zero.
                if iface.supports_mlo() {
                    push_attr(
                        &mut record,
                        NL80211_ATTR_EML_CAPABILITY,
                        &capability.eml_capabilities.to_ne_bytes(),
                    );
                    push_attr(
                        &mut record,
                        NL80211_ATTR_MLD_CAPA_AND_OPS,
                        &capability.mld_capa_and_ops.to_ne_bytes(),
                    );
                    if capability.ext_mld_capa_and_ops != 0 {
                        push_attr(
                            &mut record,
                            NL80211_ATTR_EXT_MLD_CAPA_AND_OPS,
                            &capability.ext_mld_capa_and_ops.to_ne_bytes(),
                        );
                    }
                }
                push_attr(&mut records, index as u16, &record);
            }
            if !records.is_empty() {
                push_attr(&mut attrs, NL80211_ATTR_IFTYPE_EXT_CAPA, &records);
            }
        }
        let combinations = iface.interface_combinations();
        if !combinations.is_empty() {
            let mut records = Vec::new();
            for (index, combination) in combinations.iter().enumerate() {
                let mut record = Vec::new();
                let mut limits = Vec::new();
                for (limit_index, limit) in combination.limits.iter().enumerate() {
                    let mut one = Vec::new();
                    push_attr(&mut one, 1, &limit.max.to_ne_bytes());
                    let mut types = Vec::new();
                    for iftype in &limit.iftypes {
                        push_attr(&mut types, *iftype as u16, &[]);
                    }
                    push_attr(&mut one, 2 | NLA_F_NESTED, &types);
                    push_attr(&mut limits, (limit_index as u16 + 1) | NLA_F_NESTED, &one);
                }
                // enum nl80211_if_combination_attrs: LIMITS=1, MAXNUM=2,
                // STA_AP_BI_MATCH=3, NUM_CHANNELS=4, RADAR_DETECT_WIDTHS=5,
                // BI_MIN_GCD=7.
                push_attr(&mut record, 1 | NLA_F_NESTED, &limits);
                push_attr(&mut record, 2, &combination.max_interfaces.to_ne_bytes());
                if combination.sta_ap_beacon_interval_match {
                    push_attr(&mut record, 3, &[]);
                }
                push_attr(&mut record, 4, &combination.max_channels.to_ne_bytes());
                if let Some(widths) = combination.radar_detect_widths {
                    push_attr(&mut record, 5, &widths.to_ne_bytes());
                }
                if let Some(gcd) = combination.beacon_interval_min_gcd {
                    push_attr(&mut record, 7, &gcd.to_ne_bytes());
                }
                push_attr(&mut records, (index as u16 + 1) | NLA_F_NESTED, &record);
            }
            // NL80211_ATTR_INTERFACE_COMBINATIONS.
            push_attr(&mut attrs, 120 | NLA_F_NESTED, &records);
        }
    }
    // `if (rdev->wiphy.flags & WIPHY_FLAG_SUPPORTS_MLO)
    // nla_put_flag(msg, NL80211_ATTR_MLO_SUPPORT)`.
    if iface.is_some_and(|iface| iface.supports_mlo()) {
        push_attr(&mut attrs, NL80211_ATTR_MLO_SUPPORT, &[]);
    }
    // wiphy->hw_timestamp_max_peers.
    if let Some(peers) = iface
        .map(|iface| iface.hw_timestamp_max_peers())
        .filter(|peers| *peers != 0)
    {
        push_attr(
            &mut attrs,
            control::hw_timestamp::ATTR_MAX_HW_TIMESTAMP_PEERS,
            &peers.to_ne_bytes(),
        );
    }
    if iface.is_some_and(|iface| iface.supports_ap_uapsd()) {
        push_attr(&mut attrs, NL80211_ATTR_SUPPORT_AP_UAPSD, &[]);
    }
    if let Some(max) = iface
        .map(|iface| iface.max_ap_assoc_sta())
        .filter(|max| *max != 0)
    {
        // ath11k_mac_register: wiphy->max_ap_assoc_sta.
        push_attr(
            &mut attrs,
            NL80211_ATTR_MAX_AP_ASSOC_STA,
            &max.to_ne_bytes(),
        );
    }
    if let Some(max) = iface
        .map(|iface| iface.max_csa_counters())
        .filter(|max| *max != 0)
    {
        push_attr(&mut attrs, NL80211_ATTR_MAX_CSA_COUNTERS, &[max]);
    }
    // `nl80211_put_mbssid_support`: this is capability metadata on the
    // physical wiphy, not the configuration of any one AP netdev.  The
    // request-side attribute uses the same nested enum, but carries INDEX /
    // TX_IFINDEX / EMA instead of these two maximums.
    if let Some(mbssid) = iface.and_then(|iface| iface.mbssid_support()) {
        let mut config = Vec::new();
        push_attr(&mut config, 1, &[mbssid.max_interfaces]);
        if mbssid.ema_max_profile_periodicity != 0 {
            push_attr(&mut config, 2, &[mbssid.ema_max_profile_periodicity]);
        }
        push_attr(&mut attrs, 306 | NLA_F_NESTED, &config);
    }
    // `nl80211_put_sar_specs`: WCN6855 exposes its fixed BIOS SAR range
    // table under one nested `NL80211_ATTR_SAR_SPEC`.  Unlike a current
    // power setting this is capability metadata; each SET replaces the
    // complete target table and is sent through the driver separately.
    if let Some(sar) = iface.and_then(|iface| iface.sar_capability()) {
        let mut sar_attrs = Vec::new();
        push_attr(&mut sar_attrs, 1, &sar.sar_type.to_ne_bytes());
        let mut ranges = Vec::new();
        for (index, range) in sar.frequency_ranges.iter().enumerate() {
            let mut one = Vec::new();
            push_attr(&mut one, 3, &range.start_freq.to_ne_bytes());
            push_attr(&mut one, 4, &range.end_freq.to_ne_bytes());
            push_attr(&mut ranges, (index as u16 + 1) | NLA_F_NESTED, &one);
        }
        push_attr(&mut sar_attrs, 2 | NLA_F_NESTED, &ranges);
        push_attr(&mut attrs, 300 | NLA_F_NESTED, &sar_attrs);
    }
    // `nl80211_send_wowlan`: ath11k exposes disconnect/magic-packet wake,
    // GTK rekey capability/failure and 22 byte-pattern slots.  The pattern
    // support body is `struct nl80211_pattern_support` (four native u32s).
    if let Some(wowlan) = iface.and_then(|iface| iface.wowlan_support()) {
        let mut triggers = Vec::new();
        if wowlan.disconnect {
            push_attr(&mut triggers, 2, &[]); // DISCONNECT
        }
        if wowlan.magic_packet {
            push_attr(&mut triggers, 3, &[]); // MAGIC_PKT
        }
        if wowlan.gtk_rekey {
            push_attr(&mut triggers, 5, &[]); // GTK_REKEY_SUPPORTED
        }
        if wowlan.gtk_rekey_failure {
            push_attr(&mut triggers, 6, &[]); // GTK_REKEY_FAILURE
        }
        if wowlan.max_patterns != 0 {
            let mut pattern = Vec::new();
            for value in [
                wowlan.max_patterns as u32,
                wowlan.min_pattern_len as u32,
                wowlan.max_pattern_len as u32,
                wowlan.max_packet_offset as u32,
            ] {
                pattern.extend_from_slice(&value.to_ne_bytes());
            }
            push_attr(&mut triggers, 4, &pattern); // PKT_PATTERN support
        }
        if let Some(limits) = iface
            .filter(|_| wowlan.net_detect_max_match_sets != 0)
            .and_then(|iface| iface.wowlan_net_detect_limits())
            .filter(|limits| limits.max_match_sets != 0)
        {
            let matches = limits.max_match_sets.min(wowlan.net_detect_max_match_sets);
            // WIPHY_WOWLAN_NET_DETECT is represented by the maximum number
            // of cfg80211 match sets, not a nested capability structure.
            push_attr(
                &mut triggers,
                17, // NL80211_WOWLAN_TRIG_NET_DETECT
                &u32::from(matches).to_ne_bytes(),
            );
            // ath11k publishes its PNO limits on the wiphy even though it
            // implements NLO only as the WoWLAN NET_DETECT path, not as a
            // general scheduled-scan operation.
            // `nl80211_send_wiphy` uses u8/u16/u8 for these three limits;
            // their attribute widths are part of the netlink ABI.
            // A wiphy with `sched_scan_support()` publishes its own limits.
            if iface.is_none_or(|iface| iface.sched_scan_support().is_none()) {
                push_attr(&mut attrs, 123, &[limits.max_ssids]);
                push_attr(&mut attrs, 124, &limits.max_ie_len.to_ne_bytes());
                push_attr(&mut attrs, 133, &[matches]);
                push_attr(&mut attrs, 222, &limits.max_scan_plans.to_ne_bytes());
                push_attr(
                    &mut attrs,
                    223,
                    &limits.max_plan_interval_secs.to_ne_bytes(),
                );
                push_attr(&mut attrs, 224, &limits.max_plan_iterations.to_ne_bytes());
            }
        }
        push_attr(&mut attrs, 118 | NLA_F_NESTED, &triggers);
    }
    if let Some(sched) = iface.and_then(|iface| iface.sched_scan_support()) {
        // `nl80211_send_wiphy` widths: u8 SSIDs, u16 IE length, u8 match
        // sets, u32 plan limits and request count.
        push_attr(&mut attrs, 123, &[sched.max_ssids]);
        push_attr(&mut attrs, 124, &sched.max_ie_len.to_ne_bytes());
        push_attr(&mut attrs, 133, &[sched.max_match_sets]);
        push_attr(&mut attrs, 222, &sched.max_scan_plans.to_ne_bytes());
        push_attr(&mut attrs, 223, &sched.max_plan_interval_secs.to_ne_bytes());
        push_attr(&mut attrs, 224, &sched.max_plan_iterations.to_ne_bytes());
        push_attr(&mut attrs, 256, &1u32.to_ne_bytes()); // SCHED_SCAN_MAX_REQS
    }
    let mut command_list: Vec<u32> = alloc::vec![
        NL80211_CMD_GET_WIPHY as u32,
        NL80211_CMD_GET_INTERFACE as u32,
        NL80211_CMD_GET_PROTOCOL_FEATURES as u32,
        32, // GET_SCAN
        33, // TRIGGER_SCAN
        46, // CONNECT
        48, // DISCONNECT
        6,  // SET_INTERFACE
        17, // GET_STATION
    ];
    if iface.is_some_and(|iface| {
        iface.antenna_info().is_some()
            || iface.rts_threshold().is_some()
            || iface.fragmentation_threshold().is_some()
    }) {
        command_list.push(NL80211_CMD_SET_WIPHY as u32);
    }
    if iface.is_some_and(|iface| iface.supports_survey()) {
        command_list.push(NL80211_CMD_GET_SURVEY as u32);
    }
    if iface.is_some_and(|iface| iface.sched_scan_support().is_some()) {
        command_list.extend_from_slice(&[75, 76]); // START/STOP_SCHED_SCAN
    }
    if iface.is_some_and(|iface| iface.supports_tx_bitrate_mask()) {
        command_list.push(NL80211_CMD_SET_TX_BITRATE_MASK as u32);
    }
    if iface.is_some_and(|iface| iface.supports_virtual_interfaces()) {
        command_list.extend_from_slice(&[
            NL80211_CMD_NEW_INTERFACE as u32,
            NL80211_CMD_DEL_INTERFACE as u32,
        ]);
    }
    if iface.is_some_and(|iface| iface.async_p2p_device_control()) {
        command_list.extend_from_slice(&[89, 90]); // START/STOP_P2P_DEVICE
    }
    // A userspace-SME driver additionally advertises the low-level MLME /
    // management-frame commands wpa_supplicant uses when it runs its own SME.
    if iface.is_some_and(|iface| iface.supports_userspace_mlme()) {
        command_list.extend_from_slice(&[
            37,  // AUTHENTICATE
            38,  // ASSOCIATE
            39,  // DEAUTHENTICATE
            40,  // DISASSOCIATE
            127, // EXTERNAL_AUTH
        ]);
    }
    if let Some(iface) = iface {
        let legacy = iface.supports_userspace_mlme() || iface.supports_ap_userspace_mlme();
        let p2p_netdev = info.modes.contains(crate::iface::WirelessModes::P2P)
            && iface
                .p2p_interface_types()
                .iter()
                .any(|mode| matches!(mode, 8 | 9));
        if legacy
            || iface.async_radio_management_rx_control()
            || p2p_netdev && iface.async_p2p_netdev_management_rx_control()
            || iface.mgmt_rx_stypes() != 0
        {
            command_list.push(58); // REGISTER_FRAME.
        }
        if legacy
            || iface.supports_station_mgmt_tx()
            || iface.async_radio_management_tx_control()
            || p2p_netdev && iface.async_p2p_netdev_management_tx_control()
        {
            command_list.push(59); // FRAME.
        }
        if iface.supports_mgmt_tx_cancel_wait() {
            command_list.push(67); // FRAME_WAIT_CANCEL.
        }
    }
    if iface.is_some_and(|iface| iface.max_remain_on_channel_duration_ms() != 0) {
        command_list.extend_from_slice(&[
            55, // REMAIN_ON_CHANNEL
            56, // CANCEL_REMAIN_ON_CHANNEL
        ]);
    }
    // An external-supplicant driver has `add_key` (CMD(add_key, NEW_KEY)).
    if iface
        .is_some_and(|iface| iface.supports_ap_authenticator() && iface.supports_ap_key_sequence())
    {
        command_list.push(9); // GET_KEY: installed AP transmit sequence only.
    }
    if iface.is_some_and(|iface| {
        iface.supports_external_supplicant() || iface.supports_ap_authenticator()
    }) {
        command_list.push(11); // NEW_KEY
    }
    if iface.is_some_and(|iface| iface.supports_gtk_rekey_offload()) {
        command_list.push(79); // SET_REKEY_OFFLOAD
    }
    if iface.is_some_and(|iface| iface.wowlan_support().is_some()) {
        command_list
            .extend_from_slice(&[NL80211_CMD_GET_WOWLAN as u32, NL80211_CMD_SET_WOWLAN as u32]);
    }
    if iface.is_some_and(|iface| iface.sar_capability().is_some()) {
        command_list.push(NL80211_CMD_SET_SAR_SPECS as u32);
    }
    // `set_power_mgmt`.
    if iface.is_some_and(|iface| iface.power_save_default().is_some()) {
        command_list.push(61); // SET_POWER_SAVE
    }
    if iface.is_some_and(|iface| iface.supports_cqm_rssi()) {
        command_list.push(63); // SET_CQM
    }
    // An AP-capable driver advertises the beacon + station-table commands.
    if iface.is_some_and(|iface| iface.supports_ap()) {
        command_list.extend_from_slice(&[
            14, // SET_BEACON
            15, // START_AP
            16, // STOP_AP
            18, // SET_STATION
            19, // NEW_STATION
            20, // DEL_STATION
        ]);
    }
    if iface.is_some_and(|iface| iface.supports_ibss()) {
        command_list.extend_from_slice(&[
            43, // JOIN_IBSS
            44, // LEAVE_IBSS
        ]);
    }
    if iface.is_some_and(|iface| iface.pmsr_capabilities().is_some()) {
        command_list.push(131); // PEER_MEASUREMENT_START
    }
    if iface.is_some_and(|iface| iface.supports_tdls()) {
        command_list.extend_from_slice(&[81, 82]); // TDLS_OPER, TDLS_MGMT
        if !iface.is_some_and(|iface| iface.supports_ap()) {
            // change_station / add_station for TDLS peers.
            command_list.extend_from_slice(&[18, 19]);
        }
    }
    if p2p_go_power {
        command_list.push(25);
    } // bounded P2P GO SET_BSS.
    if iface.is_some_and(|iface| iface.supports_channel_switch()) {
        command_list.push(107); // CHANNEL_SWITCH
    }
    if iface.is_some_and(|iface| iface.supports_bss_color()) {
        command_list.push(142); // COLOR_CHANGE_REQUEST
    }
    let mut commands = Vec::new();
    for (index, command) in command_list.iter().enumerate() {
        push_attr(&mut commands, index as u16 + 1, &command.to_ne_bytes());
    }
    push_attr(
        &mut attrs,
        NL80211_ATTR_SUPPORTED_COMMANDS | NLA_F_NESTED,
        &commands,
    );
    attrs
}

fn p2p_go_power_save_supported(iface: &dyn crate::WirelessNetIface) -> bool {
    iface.supports_p2p_go_power_save()
        && iface.supports_ap()
        && iface.ap_control_generation().is_some()
        && iface
            .get_wireless_info()
            .modes
            .contains(crate::iface::WirelessModes::P2P)
        && iface.p2p_interface_types().contains(&9)
}

/// A wiphy's ciphers and the features wpa_supplicant keys its driver
/// mode off (`wpa_driver_nl80211_get_info`): `NL80211_ATTR_CIPHER_SUITES`,
/// `NL80211_ATTR_FEATURE_FLAGS` (generic SAE/random-MAC and physical-driver
/// feature bits) and
/// `NL80211_ATTR_EXT_FEATURES` (a little-endian bitmap). A driver whose SME
/// runs in userspace never advertises the handshake offloads: with
/// `WPA_DRIVER_FLAGS_SME` wpa_supplicant passes no PMK, yet with
/// `4WAY_HANDSHAKE_STA_PSK` it would also ignore EAPOL.
fn wiphy_security_attrs(attrs: &mut Vec<u8>, iface: &dyn crate::WirelessNetIface) {
    let suites = control::station::cipher_suites(iface);
    if !suites.is_empty() {
        let raw: Vec<u8> = suites.iter().flat_map(|c| c.to_ne_bytes()).collect();
        push_attr(attrs, 57, &raw);
    }
    // `nl80211_send_wiphy` serializes this u8 unconditionally. ath11k has
    // no firmware PMKSA cache, so its Linux value is zero.
    push_attr(attrs, NL80211_ATTR_MAX_NUM_PMKIDS, &[0]);
    let sme = iface.supports_userspace_mlme();
    let external = iface.supports_external_supplicant();
    if let Some(capabilities) = iface.ap_sme_capabilities().filter(|_| iface.supports_ap()) {
        // DEVICE_AP_SME is a u32 even when no optional capability is set.
        // Only the currently defined SA_QUERY_OFFLOAD bit is meaningful.
        push_attr(attrs, 141, &(capabilities & 1).to_ne_bytes());
    }
    // These two flags promise the explicit native GO settings contract.
    // Raw legacy feature words cannot bypass the role/generation opt-in.
    let mut feature_flags = iface.nl80211_feature_flags() & !((1 << 11) | (1 << 12));
    if p2p_go_power_save_supported(iface) {
        feature_flags |= (1 << 11) | (1 << 12);
    }
    if sme && external {
        // NL80211_FEATURE_SAE: SAE over AUTHENTICATE.
        feature_flags |= 1 << 5;
    }
    let scan_features = iface.scan_features();
    if scan_features.low_priority {
        // NL80211_FEATURE_LOW_PRIORITY_SCAN.
        feature_flags |= 1 << 6;
    }
    if iface.supports_scan_random_mac() {
        // NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR.  The request parser applies
        // the same feature gating before ath11k reaches WMI.
        feature_flags |= 1 << 29;
    }
    if iface
        .sched_scan_support()
        .is_some_and(|support| support.random_mac)
    {
        // NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR.
        feature_flags |= 1 << 30;
    }
    if iface
        .wowlan_support()
        .is_some_and(|support| support.net_detect_random_mac)
        && iface
            .wowlan_net_detect_limits()
            .is_some_and(|limits| limits.random_mac)
    {
        // NL80211_FEATURE_ND_RANDOM_MAC_ADDR.  This applies only to the
        // low-power NET_DETECT payload, independently of normal scans.
        feature_flags |= 1 << 31;
    }
    if feature_flags != 0 {
        push_attr(attrs, 143, &feature_flags.to_ne_bytes());
    }
    let mut bits: Vec<u32> = Vec::new();
    if iface.supports_handshake_offload() && !sme {
        bits.push(15); // 4WAY_HANDSHAKE_STA_PSK
        if iface.supports_wpa2_mfp_offload() && iface.supports_optional_mfp() {
            bits.push(21); // MFP_OPTIONAL, explicit native policy contract.
        }
    }
    if iface.supports_sae_offload() && !sme {
        bits.push(38); // SAE_OFFLOAD
    }
    if external || iface.supports_ap_authenticator() {
        bits.push(26); // CONTROL_PORT_OVER_NL80211
        if iface.supports_control_port_no_preauth() {
            bits.push(42);
        } // CONTROL_PORT_NO_PREAUTH
        if iface.supports_control_port_tx_status() {
            bits.push(48); // CONTROL_PORT_OVER_NL80211_TX_STATUS
        }
    }
    if iface.supports_fils_discovery() {
        bits.push(52); // FILS_DISCOVERY
    }
    if iface.supports_unsol_bcast_probe_resp() {
        bits.push(53); // UNSOL_BCAST_PROBE_RESP
    }
    if iface.supports_ftm_responder() {
        bits.push(32); // ENABLE_FTM_RESPONDER
    }
    if iface.supports_bss_color() {
        bits.push(58); // BSS_COLOR
    }
    if iface.supports_station_tx_power() {
        bits.push(37); // STA_TX_PWR
    }
    if iface.supports_ack_signal() {
        bits.push(27); // ACK_SIGNAL_SUPPORT
    }
    if iface.supports_scan_dwell() {
        bits.push(5); // SET_SCAN_DWELL
    }
    if iface.supports_mu_mimo_air_sniffer() {
        bits.push(2); // MU_MIMO_AIR_SNIFFER
    }
    if iface.supports_scan_random_sn() {
        bits.push(29); // SCAN_RANDOM_SN
    }
    for (supported, bit) in [
        (scan_features.fils_max_channel_time, 17), // FILS_MAX_CHANNEL_TIME
        (scan_features.accept_bcast_probe_resp, 18), // ACCEPT_BCAST_PROBE_RESP
        (scan_features.oce_probe_req_high_tx_rate, 19), // OCE_PROBE_REQ_HIGH_TX_RATE
        (scan_features.oce_probe_req_deferral_suppression, 20), // ..._DEFERRAL_SUPPRESSION
        (scan_features.min_preq_content, 30),      // SCAN_MIN_PREQ_CONTENT
    ] {
        if supported {
            bits.push(bit);
        }
    }
    if iface.supports_cqm_rssi_list() {
        bits.push(13); // CQM_RSSI_LIST
    }
    if iface.supports_protected_twt() {
        bits.push(43); // PROTECTED_TWT
    }
    if let Some(max) = bits.iter().max() {
        let mut ext = alloc::vec![0u8; (*max as usize) / 8 + 1];
        for bit in bits {
            ext[bit as usize / 8] |= 1 << (bit % 8);
        }
        push_attr(attrs, 217, &ext);
    }
}

fn handle(command: u8, attrs: &[u8], dump: bool) -> Result<Vec<GenlReply>, i32> {
    let all = Window::all();
    handle_in(command, attrs, dump.then_some(&all), 0)
}

/// The objects of a listing that one step of a dump takes: those behind the first
/// `skip`, `take` of them at most.
pub(crate) struct Window {
    skip: usize,
    take: usize,
    /// `cb->seq`: the generation of what is listed, for a table that has one.
    generation: core::cell::Cell<u32>,
}

impl Window {
    /// A message with this command stands for an object that the listing leaves
    /// out: it counts, and is not sent.
    const LEFT_OUT: u8 = 0;

    fn new(skip: usize, take: usize) -> Self {
        Self {
            skip,
            take,
            generation: core::cell::Cell::new(0),
        }
    }

    fn all() -> Self {
        Self::new(0, usize::MAX)
    }

    /// The part of `list` in the window.
    fn of<I: Iterator>(&self, list: I) -> core::iter::Take<core::iter::Skip<I>> {
        list.skip(self.skip).take(self.take)
    }

    fn left_out() -> GenlReply {
        GenlReply {
            command: Self::LEFT_OUT,
            attrs: Vec::new(),
        }
    }
}

/// The dumpit of each command: the messages of the objects from number
/// `cb->args[0]` on, as Linux counts them, while they fit.
fn dump_pass(
    command: u8,
    attrs: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    context: RequestContext<'_>,
) -> Result<(), i32> {
    /// So many messages are made at a time.
    const TAKEN: usize = 8;
    loop {
        let window = Window::new(cb.args[0] as usize, TAKEN);
        let replies = control::dump(command, attrs, &window, context)?;
        cb.seq = window.generation.get();
        let more = replies.len() == TAKEN;
        for reply in &replies {
            if reply.command != Window::LEFT_OUT && !skb.put(cb, reply, true) {
                return Ok(());
            }
            cb.args[0] += 1;
        }
        if !more {
            return Ok(());
        }
    }
}

fn in_namespace(iface: &dyn crate::WirelessNetIface, namespace: u64) -> bool {
    if let Some(actual) = iface.control_namespace() {
        return actual == namespace
            && crate::registry::control_for(iface).is_some_and(|entry| entry.current_for(iface));
    }
    narf_net::iface::lookup(iface.name())
        .map(|i| i.net_ns_id)
        .unwrap_or(0)
        == namespace
}
fn interface_wdev(iface: &dyn crate::WirelessNetIface) -> Option<u64> {
    if iface.control_namespace().is_some() {
        return crate::registry::control_for(iface)
            .filter(|entry| entry.current_for(iface))
            .map(|entry| entry.id());
    }
    let wiphy = crate::registry::wiphy_index(iface.wiphy_id())?;
    let ifindex = narf_net::netlink_route::ifindex_for_name(iface.name()).unwrap_or(0);
    Some(control::station::wdev_id(wiphy, ifindex))
}

/// Resolve a registered netdev to the index of its physical wiphy.  Virtual
/// interfaces carry distinct ifindexes/WDEVs but share this value.
fn wiphy_for_name(name: &str) -> Option<u32> {
    crate::registry::list()
        .iter()
        .find(|iface| iface.name() == name)
        .and_then(|iface| crate::registry::wiphy_index(iface.wiphy_id()))
}

fn u32_of(raw: &[u8]) -> Result<u32, i32> {
    raw.try_into().map(u32::from_ne_bytes).map_err(|_| EINVAL)
}

/// `nl80211_pre_doit` for `NL80211_FLAG_NEED_WIPHY`
/// (`__cfg80211_rdev_from_attrs`): the wiphy named by `NL80211_ATTR_WIPHY`,
/// `NL80211_ATTR_WDEV` or the netdev `NL80211_ATTR_IFINDEX` — wpa_supplicant
/// asks by ifindex. Legacy netdev WDEV halves resolve to the same live
/// wireless interface; an actual control-only WDEV instead resolves its
/// exact opaque registry identity and namespace to the physical wiphy.
/// A netdev that is not wireless, or
/// names disagreeing on the wiphy, is -EINVAL; nothing found, or a wiphy in
/// another namespace, is -ENODEV.
fn wiphy_from_attrs(
    interfaces: &[narf_lib::tcb_arena::TcbArc<dyn crate::WirelessNetIface>],
    attrs: &[u8],
    namespace: u64,
) -> Result<u32, i32> {
    let by_index = find_attr(attrs, NL80211_ATTR_WIPHY)
        .map(u32_of)
        .transpose()?;
    let wdev = find_attr(attrs, NL80211_ATTR_WDEV)
        .map(|raw| {
            <[u8; 8]>::try_from(raw)
                .map(u64::from_ne_bytes)
                .map_err(|_| EINVAL)
        })
        .transpose()?;
    let ifindex = find_attr(attrs, NL80211_ATTR_IFINDEX)
        .map(u32_of)
        .transpose()?;
    if by_index.is_none() && wdev.is_none() && ifindex.is_none() {
        return Err(EINVAL);
    }
    let mut wiphy = by_index.filter(|index| crate::registry::wiphys().len() > *index as usize);
    if let Some(wdev) = wdev {
        let from_wdev = if let Some(iface) = crate::registry::control_by_id(wdev, namespace) {
            crate::registry::wiphy_index(iface.wiphy_id()).ok_or(ENODEV)?
        } else {
            let from_wdev = (wdev >> 32) as u32;
            if from_wdev > i32::MAX as u32 {
                return Err(ENODEV);
            }
            let wdev_ifindex = wdev as u32;
            let from_wdev_netdev =
                narf_net::netlink_route::iface_name_for_index_in(namespace, wdev_ifindex)
                    .and_then(|name| {
                        interfaces
                            .iter()
                            .find(|iface| iface.name() == name)
                            .and_then(|iface| crate::registry::wiphy_index(iface.wiphy_id()))
                    })
                    .ok_or(ENODEV)?;
            if from_wdev_netdev != from_wdev {
                return Err(EINVAL);
            }
            from_wdev
        };
        if wiphy.is_some_and(|wiphy| wiphy != from_wdev) {
            return Err(EINVAL);
        }
        wiphy = Some(from_wdev);
    }
    if let Some(ifindex) = ifindex {
        if let Some(name) = narf_net::netlink_route::iface_name_for_index_in(namespace, ifindex) {
            let from_netdev = interfaces
                .iter()
                .find(|iface| iface.name() == name)
                .and_then(|iface| crate::registry::wiphy_index(iface.wiphy_id()))
                .ok_or(EINVAL)?;
            if wiphy.is_some_and(|wiphy| wiphy != from_netdev) {
                return Err(EINVAL);
            }
            wiphy = Some(from_netdev);
        }
    }
    let wiphy = wiphy.ok_or(ENODEV)?;
    if !interfaces.iter().any(|iface| {
        crate::registry::wiphy_index(iface.wiphy_id()) == Some(wiphy)
            && in_namespace(iface.as_ref(), namespace)
    }) {
        return Err(ENODEV);
    }
    Ok(wiphy)
}

/// `nl80211_dump_wiphy_parse`: a GET_WIPHY dump (NetworkManager's split
/// dump) is narrowed by NL80211_ATTR_WIPHY, NL80211_ATTR_WDEV (its upper 32
/// bits) or the wiphy of the netdev NL80211_ATTR_IFINDEX names; an ifindex
/// with no netdev in the namespace is -ENODEV, a non-wireless one filters
/// nothing. Malformed attributes are ignored, as Linux does.
fn dump_wiphy_filter(
    interfaces: &[narf_lib::tcb_arena::TcbArc<dyn crate::WirelessNetIface>],
    attrs: &[u8],
    namespace: u64,
) -> Result<Option<u32>, i32> {
    let mut filter = find_attr(attrs, NL80211_ATTR_WIPHY).and_then(|raw| u32_of(raw).ok());
    if let Some(wdev) = find_attr(attrs, NL80211_ATTR_WDEV)
        .and_then(|raw| <[u8; 8]>::try_from(raw).ok())
        .map(u64::from_ne_bytes)
    {
        filter = if let Some(iface) = crate::registry::control_by_id(wdev, namespace) {
            crate::registry::wiphy_index(iface.wiphy_id())
        } else {
            Some((wdev >> 32) as u32)
        };
    }
    if let Some(ifindex) = find_attr(attrs, NL80211_ATTR_IFINDEX).and_then(|raw| u32_of(raw).ok()) {
        let name =
            narf_net::netlink_route::iface_name_for_index_in(namespace, ifindex).ok_or(ENODEV)?;
        if let Some(index) = interfaces
            .iter()
            .find(|iface| iface.name() == name)
            .and_then(|iface| crate::registry::wiphy_index(iface.wiphy_id()))
        {
            filter = Some(index);
        }
    }
    Ok(filter)
}

fn handle_in(
    command: u8,
    attrs: &[u8],
    dump: Option<&Window>,
    namespace: u64,
) -> Result<Vec<GenlReply>, i32> {
    let all = Window::all();
    let window = dump.unwrap_or(&all);
    let dump = dump.is_some();
    let interfaces = crate::registry::list();
    let replies: Vec<GenlReply> = match command {
        NL80211_CMD_GET_WIPHY => {
            let wanted = if dump {
                dump_wiphy_filter(&interfaces, attrs, namespace)?
            } else {
                Some(wiphy_from_attrs(&interfaces, attrs, namespace)?)
            };
            let wiphys = crate::registry::wiphys();
            let wanted = wiphys
                .iter()
                .enumerate()
                .filter(|(_, iface)| {
                    interfaces.iter().any(|candidate| {
                        candidate.wiphy_id() == iface.wiphy_id()
                            && in_namespace(candidate.as_ref(), namespace)
                    })
                })
                .filter(|(index, _iface)| wanted.is_none_or(|wanted| wanted == *index as u32));
            window
                .of(wanted)
                .map(|(index, iface)| {
                    let mut attrs = wiphy_attrs(
                        index as u32,
                        &iface.get_wireless_info(),
                        Some(iface.as_ref()),
                    );
                    wiphy_security_attrs(&mut attrs, iface.as_ref());
                    GenlReply {
                        command: NL80211_CMD_NEW_WIPHY,
                        attrs,
                    }
                })
                .collect()
        }
        NL80211_CMD_GET_INTERFACE => window
            .of(interfaces
                .iter()
                .filter(|iface| in_namespace(iface.as_ref(), namespace))
                .filter(|iface| {
                    dump || find_attr(attrs, NL80211_ATTR_WDEV).is_some_and(|raw| {
                        raw.len() == 8
                            && interface_wdev(iface.as_ref())
                                == Some(u64::from_ne_bytes(raw.try_into().unwrap_or([0; 8])))
                    }) || find_attr(attrs, NL80211_ATTR_IFINDEX).is_some_and(|raw| {
                        raw.len() == 4
                            && narf_net::netlink_route::ifindex_for_name(
                                &iface.get_wireless_info().base_name,
                            ) == Some(u32::from_ne_bytes(raw.try_into().unwrap_or([0; 4])))
                    }) || find_attr(attrs, NL80211_ATTR_IFNAME).is_some_and(|raw| {
                        let key = iface.get_wireless_info().base_name;
                        raw.strip_suffix(&[0]).unwrap_or(raw)
                            == narf_net::iface::ifname_of(&key).as_bytes()
                    })
                })
                .filter(|iface| {
                    dump || find_attr(attrs, NL80211_ATTR_WDEV).is_none_or(|raw| {
                        raw.len() == 8
                            && interface_wdev(iface.as_ref())
                                == Some(u64::from_ne_bytes(raw.try_into().unwrap_or([0; 8])))
                    })
                }))
            .filter_map(|iface| {
                let attrs = interface_attrs(
                    crate::registry::wiphy_index(iface.wiphy_id()).unwrap_or(0),
                    iface.as_ref(),
                    iface.current_iftype(),
                );
                if attrs.is_empty() {
                    return dump.then(Window::left_out);
                }
                Some(GenlReply {
                    command: NL80211_CMD_NEW_INTERFACE,
                    attrs,
                })
            })
            .collect(),
        NL80211_CMD_GET_PROTOCOL_FEATURES => {
            if dump {
                return Err(EOPNOTSUPP);
            }
            let mut attrs = Vec::new();
            // No optional protocol features are claimed: in particular,
            // replies are not split across multiple wiphy records.
            push_attr(
                &mut attrs,
                NL80211_ATTR_PROTOCOL_FEATURES,
                &0u32.to_ne_bytes(),
            );
            alloc::vec![GenlReply {
                command: NL80211_CMD_GET_PROTOCOL_FEATURES,
                attrs,
            }]
        }
        _ => return Err(EOPNOTSUPP),
    };
    if !dump && replies.is_empty() {
        Err(ENODEV)
    } else {
        Ok(replies)
    }
}

/// One `nl80211_ops` / `nl80211_small_ops` entry: the command, whether it
/// has a doit / dumpit, and its Linux permission flag (`.flags`).
const fn op(command: u8, kinds: u32, perm: u32) -> GenlOperation {
    GenlOperation {
        command,
        flags: kinds | perm,
    }
}
const DO: u32 = GENL_CMD_CAP_DO;
const DUMP: u32 = GENL_CMD_CAP_DUMP;
/// No `.flags`: anyone may send it.
const OPEN: u32 = 0;
const UNS: u32 = narf_net::netlink_generic::GENL_UNS_ADMIN_PERM;
const ADMIN: u32 = narf_net::netlink_generic::GENL_ADMIN_PERM;

/// The commands NARF implements, each with the `.flags` Linux gives it in
/// `net/wireless/nl80211.c`. The generic-netlink layer enforces the
/// permission bit before the handler runs, and reports the whole word in
/// `CTRL_ATTR_OP_FLAGS`. Per-wiphy support (userspace MLME, AP mode) is
/// checked by the handler after the permission check, as cfg80211 does.
pub(crate) const OPERATIONS: &[GenlOperation] = &[
    op(NL80211_CMD_GET_WIPHY, DO | DUMP, OPEN),
    op(NL80211_CMD_SET_WIPHY, DO, UNS),
    op(NL80211_CMD_GET_INTERFACE, DO | DUMP, OPEN),
    op(NL80211_CMD_GET_PROTOCOL_FEATURES, DO, OPEN),
    op(NL80211_CMD_NEW_INTERFACE, DO, UNS),
    op(NL80211_CMD_DEL_INTERFACE, DO, UNS),
    op(NL80211_CMD_GET_WOWLAN, DO, OPEN),
    op(NL80211_CMD_SET_WOWLAN, DO, UNS),
    op(75, DO, UNS),         // START_SCHED_SCAN
    op(76, DO, UNS),         // STOP_SCHED_SCAN
    op(89, DO, UNS),         // START_P2P_DEVICE
    op(90, DO, UNS),         // STOP_P2P_DEVICE
    op(55, DO, UNS),         // REMAIN_ON_CHANNEL
    op(56, DO, UNS),         // CANCEL_REMAIN_ON_CHANNEL
    op(6, DO, UNS),          // SET_INTERFACE
    op(17, DO | DUMP, OPEN), // GET_STATION
    op(32, DUMP, OPEN),      // GET_SCAN
    op(NL80211_CMD_GET_SURVEY, DUMP, OPEN),
    op(NL80211_CMD_SET_TX_BITRATE_MASK, DO, UNS),
    op(63, DO, UNS), // SET_CQM
    op(33, DO, UNS), // TRIGGER_SCAN
    op(46, DO, UNS), // CONNECT
    op(48, DO, UNS), // DISCONNECT
    // Userspace-SME MLME + management-frame commands.
    op(37, DO, UNS),    // AUTHENTICATE
    op(38, DO, UNS),    // ASSOCIATE
    op(39, DO, UNS),    // DEAUTHENTICATE
    op(40, DO, UNS),    // DISASSOCIATE
    op(58, DO, UNS),    // REGISTER_FRAME
    op(59, DO, UNS),    // FRAME
    op(67, DO, UNS),    // FRAME_WAIT_CANCEL
    op(153, DO, UNS),   // SET_HW_TIMESTAMP
    op(127, DO, ADMIN), // EXTERNAL_AUTH
    // Access-Point mode commands.
    op(14, DO, UNS),  // SET_BEACON
    op(15, DO, UNS),  // START_AP
    op(16, DO, UNS),  // STOP_AP
    op(18, DO, UNS),  // SET_STATION
    op(19, DO, UNS),  // NEW_STATION
    op(20, DO, UNS),  // DEL_STATION
    op(25, DO, UNS),  // bounded P2P GO SET_BSS
    op(107, DO, UNS), // CHANNEL_SWITCH
    op(142, DO, UNS), // COLOR_CHANGE_REQUEST
    // IBSS (ad-hoc) commands.
    op(43, DO, UNS),  // JOIN_IBSS
    op(44, DO, UNS),  // LEAVE_IBSS
    op(131, DO, UNS), // PEER_MEASUREMENT_START
    // External-supplicant station commands.
    op(9, DO, UNS),          // GET_KEY: AP transmit sequence only
    op(10, DO, UNS),         // SET_KEY
    op(11, DO, UNS),         // NEW_KEY
    op(12, DO, UNS),         // DEL_KEY
    op(52, DO, UNS),         // SET_PMKSA
    op(53, DO, UNS),         // DEL_PMKSA
    op(54, DO, UNS),         // FLUSH_PMKSA
    op(129, DO, UNS),        // CONTROL_PORT_FRAME
    op(61, DO, UNS),         // SET_POWER_SAVE
    op(62, DO, OPEN),        // GET_POWER_SAVE
    op(79, DO, UNS),         // SET_REKEY_OFFLOAD
    op(31, DO | DUMP, OPEN), // GET_REG
    op(27, DO, ADMIN),       // REQ_SET_REG: global regulatory policy
];
/// `nl80211_mcgrps`, in Linux's order. None carries `GENL_MCAST_CAP_*`, so
/// `genl_bind` lets any socket join any of them. NARF publishes on config,
/// scan and mlme; regulatory, vendor and nan exist so tools that join them
/// (iw's event listener, wpa_supplicant) resolve every name Linux offers.
const GROUPS: &[GenlMulticastGroup] = &[
    GenlMulticastGroup {
        name: "config",
        id: 17,
    },
    GenlMulticastGroup {
        name: "scan",
        id: 18,
    },
    GenlMulticastGroup {
        name: "regulatory",
        id: 20,
    },
    GenlMulticastGroup {
        name: "mlme",
        id: 19,
    },
    GenlMulticastGroup {
        name: "vendor",
        id: 21,
    },
    GenlMulticastGroup {
        name: "nan",
        id: 22,
    },
];

pub fn register() -> bool {
    let registered = narf_net::netlink_generic::register_family(GenlFamily {
        id: NL80211_FAMILY_ID,
        name: "nl80211",
        version: 1,
        max_attr: 254,
        operations: OPERATIONS,
        groups: GROUPS,
        handler: handle,
    });
    if registered {
        let _ =
            narf_net::netlink_generic::register_context_handler(NL80211_FAMILY_ID, control::handle);
        for op in OPERATIONS.iter().filter(|op| op.flags & DUMP != 0) {
            let _ = narf_net::netlink_generic::register_dump_handler(
                NL80211_FAMILY_ID,
                op.command,
                dump_pass,
            );
        }
        let _ = narf_net::netlink_generic::register_deferred_context_handler(
            NL80211_FAMILY_ID,
            control::deferred_handle,
        );
        // nl80211_netlink_notifier.
        narf_net::netlink_generic::register_release_notifier(control::station::release);
        // cfg80211_release_pmsr, and cfg80211_leave's cfg80211_pmsr_wdev_down.
        narf_net::netlink_generic::register_release_notifier(control::pmsr::release);
        let _ =
            narf_net::netdev_notifier::register_netdevice_notifier(&control::pmsr::NETDEV_NOTIFIER);
        // cfg80211_mlme_unregister_socket / _cfg80211_unregister_wdev's purge.
        narf_net::netlink_generic::register_release_notifier(control::mgmt_rx::release);
        let _ = narf_net::netdev_notifier::register_netdevice_notifier(
            &control::mgmt_rx::NETDEV_NOTIFIER,
        );
    }
    registered
}

/// Private driver fixtures stage only cfg80211's socket-owner metadata. This
/// grants no network authority and does not perform or simulate driver work.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __connection_owner_for_test(
    name: &str,
    namespace: u64,
    portid: u32,
    bssid: [u8; 6],
) -> ConnectionOwnerFixture {
    control::set_owner_for_test(name, namespace, portid, bssid);
    ConnectionOwnerFixture(alloc::string::String::from(name))
}

#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub struct ConnectionOwnerFixture(alloc::string::String);
#[cfg(any(test, feature = "kernel-test"))]
impl Drop for ConnectionOwnerFixture {
    fn drop(&mut self) {
        control::unregister_owner_for_test(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiphy_description_maps_modes_and_identity() {
        let info = crate::WirelessIfaceInfo {
            base_name: "wlan-test".into(),
            base_mac: [2, 0, 0, 0, 0, 1],
            bands: alloc::vec![],
            modes: crate::iface::WirelessModes::STATION | crate::iface::WirelessModes::MONITOR,
            hw_caps: crate::iface::HwCaps {
                ht_supported: true,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        };
        let attrs = wiphy_attrs(4, &info, None);
        assert!(attrs.windows(5).any(|window| window == b"phy4\0"));
        assert!(attrs
            .windows(info.base_mac.len())
            .any(|window| window == info.base_mac));
        assert!(attrs.windows(2).any(|window| {
            u16::from_ne_bytes(window.try_into().unwrap())
                == NL80211_ATTR_SUPPORTED_IFTYPES | NLA_F_NESTED
        }));
        assert!(find_attr(&attrs, NL80211_ATTR_SUPPORTED_COMMANDS).is_some());
    }

    #[test]
    fn protocol_features_reports_no_unimplemented_flags() {
        let replies = handle(NL80211_CMD_GET_PROTOCOL_FEATURES, &[], false).unwrap();
        assert_eq!(replies.len(), 1);
        assert_eq!(
            find_attr(&replies[0].attrs, NL80211_ATTR_PROTOCOL_FEATURES),
            Some(&0u32.to_ne_bytes()[..])
        );
        assert_eq!(
            handle(NL80211_CMD_GET_PROTOCOL_FEATURES, &[], true).unwrap_err(),
            EOPNOTSUPP
        );
    }

    #[test]
    fn wowlan_wakeup_attrs_carry_reason_and_pattern_index() {
        // A NULL report: wiphy/ifindex only, no triggers attribute.
        let attrs = wowlan_wakeup_attrs(2, 7, None);
        assert_eq!(
            find_attr(&attrs, NL80211_ATTR_WIPHY),
            Some(&2u32.to_ne_bytes()[..])
        );
        assert_eq!(
            find_attr(&attrs, NL80211_ATTR_IFINDEX),
            Some(&7u32.to_ne_bytes()[..])
        );
        assert!(find_attr(&attrs, 117 | NLA_F_NESTED).is_none());
        // A pattern wake with its packet and a net-detect match.
        let wakeup = crate::WowlanWakeup {
            magic_packet: true,
            pattern_idx: Some(3),
            packet: alloc::vec![0xff; 6],
            net_detect: Some(alloc::vec![crate::WowlanNetDetectMatch {
                ssid: b"home".to_vec(),
                frequencies_mhz: alloc::vec![2412, 5180],
            }]),
            ..Default::default()
        };
        let attrs = wowlan_wakeup_attrs(2, 7, Some(&wakeup));
        let triggers = find_attr(&attrs, 117 | NLA_F_NESTED).expect("triggers nested");
        assert_eq!(find_attr(triggers, 3), Some(&[][..])); // MAGIC_PKT flag
        assert_eq!(
            find_attr(triggers, 4),
            Some(&3u32.to_ne_bytes()[..]) // PKT_PATTERN index
        );
        assert_eq!(find_attr(triggers, 12), Some(&[0xff; 6][..])); // PKT_8023
        assert_eq!(find_attr(triggers, 13), Some(&6u32.to_ne_bytes()[..]));
        assert!(find_attr(triggers, 2).is_none()); // no DISCONNECT
        let results = find_attr(triggers, 18 | NLA_F_NESTED).expect("net-detect results");
        let one = find_attr(results, 1 | NLA_F_NESTED).expect("first match");
        assert_eq!(find_attr(one, 52), Some(&b"home"[..])); // SSID
        let frequencies = find_attr(one, 44 | NLA_F_NESTED).expect("frequencies");
        assert_eq!(find_attr(frequencies, 2), Some(&5180u32.to_ne_bytes()[..]));
        // A disconnect wake's deauth is an 802.11 packet.
        let wakeup = crate::WowlanWakeup {
            disconnect: true,
            packet: alloc::vec![0xc0, 0],
            packet_80211: true,
            ..Default::default()
        };
        let attrs = wowlan_wakeup_attrs(0, 5, Some(&wakeup));
        let triggers = find_attr(&attrs, 117 | NLA_F_NESTED).expect("triggers nested");
        assert_eq!(find_attr(triggers, 2), Some(&[][..]));
        assert_eq!(find_attr(triggers, 10), Some(&[0xc0, 0][..]));
        assert!(find_attr(triggers, 12).is_none());
    }

    #[test]
    fn family_registration_is_idempotent() {
        assert!(register() || !register());
        assert!(!register());
    }
}
