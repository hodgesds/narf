//! Decisions the module build (`ath11k.ko`, `iface_module.rs`) takes,
//! kept free of the KABI so the built-in kernel tests can pin them against
//! Linux. The module binds only WCN6855 (`pci_kabi.rs`), so the hardware
//! facts here are that chip's `ath11k_hw_params` entry (Linux
//! `drivers/net/wireless/ath/ath11k/core.c`, `ATH11K_HW_WCN6855_HW21`,
//! core.c:489-578).

use super::mac::Disconnect;
use super::mac_frame as frame;

/// What the station reports once a firmware restart completed.
///
/// WCN6855 has `.support_fw_mac_sequence = true` (core.c:571): the
/// firmware owns the 802.11 sequence counter, which restarts from zero
/// with the firmware, so the AP would discard the station's frames as
/// duplicates. Linux `ath11k_mac_op_reconfig_complete` (mac.c:9284-9288)
/// therefore calls `ieee80211_hw_restart_disconnect` for every up STA vif,
/// and mac80211's work runs `ieee80211_sta_connection_lost(sdata,
/// WLAN_REASON_UNSPECIFIED, true)` (mlme.c:8907-8913): a locally generated
/// deauthentication that cfg80211 reports to userspace, which reconnects.
/// A station that was not associated reports nothing.
pub fn restart_disconnect(sta_up: bool, bssid: [u8; 6]) -> Option<Disconnect> {
    sta_up.then_some(Disconnect {
        reason: frame::WLAN_REASON_UNSPECIFIED,
        from_ap: false,
        deauth: true,
        bssid,
    })
}
