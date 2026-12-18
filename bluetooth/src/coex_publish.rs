// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wi-Fi/BT coexistence activity publish/import seam (#4065
//! remainder).
//!
//! The arbitration core ([`crate::coex_pta`]) decides who gets
//! the shared antenna; this module is the contract surface the
//! two radios publish into and read from, so a wifi driver
//! (iwlwifi/ath11k/mt76 shape in Linux) and the BT pump never
//! reach into each other's state:
//!
//! * BT publishes activity: SCO/eSCO voice active, ACL link
//!   count, advertising/scanning active.
//! * Wi-Fi publishes activity: channel, bulk transfer active,
//!   beacon reception pending.
//! * Either side asks [`arbitrate_now`] for the current grant;
//!   channel overlap is derived from the wifi channel vs the BT
//!   band (2.4 GHz wifi channels overlap BT hopping; 5/6 GHz do
//!   not).
//!
//! Per-vendor firmware coex commands remain gated on Daniel's
//! combo-chip call (P14s QCNFA765 vs Alder Lake MT7925) plus
//! hardware validation; no vendor command bytes are invented
//! here. What this seam guarantees is that when that call
//! lands, the inputs those commands program already exist in
//! one audited place.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::coex_pta::{Grant, Priority, PtaArbiter, Request, Requester};

/// BT activity snapshot published by the pump/mgmt layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BtActivity {
    /// SCO/eSCO voice link up (highest PTA priority).
    pub sco_active: bool,
    /// ACL links up.
    pub acl_count: u32,
    /// Advertising or scanning active (time-critical windows).
    pub adv_scan_active: bool,
}

/// Wi-Fi activity snapshot published by the wifi driver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WifiActivity {
    /// Operating channel number; 0 = unknown/down. Channels
    /// 1..=14 are 2.4 GHz and overlap the BT band.
    pub channel: u32,
    /// Bulk transfer in flight.
    pub bulk_active: bool,
    /// Beacon reception pending (time-critical).
    pub beacon_pending: bool,
}

static BT_SCO: AtomicBool = AtomicBool::new(false);
static BT_ACL: AtomicU32 = AtomicU32::new(0);
static BT_ADV_SCAN: AtomicBool = AtomicBool::new(false);
static WIFI_CHANNEL: AtomicU32 = AtomicU32::new(0);
static WIFI_BULK: AtomicBool = AtomicBool::new(false);
static WIFI_BEACON: AtomicBool = AtomicBool::new(false);
static ARBITER_WINDOWS: AtomicUsize = AtomicUsize::new(0);

/// Publish current BT activity (pump/mgmt call site).
pub fn publish_bt(activity: BtActivity) {
    BT_SCO.store(activity.sco_active, Ordering::Release);
    BT_ACL.store(activity.acl_count, Ordering::Release);
    BT_ADV_SCAN.store(activity.adv_scan_active, Ordering::Release);
}

/// Publish current Wi-Fi activity (wifi driver call site).
pub fn publish_wifi(activity: WifiActivity) {
    WIFI_CHANNEL.store(activity.channel, Ordering::Release);
    WIFI_BULK.store(activity.bulk_active, Ordering::Release);
    WIFI_BEACON.store(activity.beacon_pending, Ordering::Release);
}

/// Current BT activity snapshot.
pub fn bt_activity() -> BtActivity {
    BtActivity {
        sco_active: BT_SCO.load(Ordering::Acquire),
        acl_count: BT_ACL.load(Ordering::Acquire),
        adv_scan_active: BT_ADV_SCAN.load(Ordering::Acquire),
    }
}

/// Current Wi-Fi activity snapshot.
pub fn wifi_activity() -> WifiActivity {
    WifiActivity {
        channel: WIFI_CHANNEL.load(Ordering::Acquire),
        bulk_active: WIFI_BULK.load(Ordering::Acquire),
        beacon_pending: WIFI_BEACON.load(Ordering::Acquire),
    }
}

/// Whether the wifi channel overlaps the BT 2.4 GHz band.
/// Unknown channel (0) is treated as overlapping: arbitration
/// must fail toward protecting voice, not toward bulk wifi.
pub fn channels_overlap(channel: u32) -> bool {
    channel == 0 || channel <= 14
}

/// BT antenna request implied by an activity snapshot, if any.
/// Voice outranks everything; adv/scan windows are
/// time-critical; plain ACL is maintenance.
pub fn bt_request(activity: BtActivity) -> Option<Request> {
    let priority = if activity.sco_active {
        Priority::Voice
    } else if activity.adv_scan_active {
        Priority::TimeCritical
    } else if activity.acl_count > 0 {
        Priority::Maintenance
    } else {
        return None;
    };
    Some(Request {
        who: Requester::Bluetooth,
        priority,
        duration_us: 1_000,
    })
}

/// Wi-Fi antenna request implied by an activity snapshot.
pub fn wifi_request(activity: WifiActivity) -> Option<Request> {
    let priority = if activity.beacon_pending {
        Priority::TimeCritical
    } else if activity.bulk_active {
        Priority::Bulk
    } else {
        return None;
    };
    Some(Request {
        who: Requester::Wifi,
        priority,
        duration_us: 1_000,
    })
}

/// Arbitrate the current published activity through `arbiter`
/// (caller-owned fairness accounting).
pub fn arbitrate_now(arbiter: &mut PtaArbiter) -> Grant {
    ARBITER_WINDOWS.fetch_add(1, Ordering::Relaxed);
    let wifi = wifi_activity();
    arbiter.arbitrate(
        bt_request(bt_activity()),
        wifi_request(wifi),
        channels_overlap(wifi.channel),
    )
}

/// Arbitration windows served (diagnostics).
pub fn arbitration_windows() -> usize {
    ARBITER_WINDOWS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_outranks_bulk_wifi_on_overlap() {
        let bt = BtActivity {
            sco_active: true,
            acl_count: 1,
            adv_scan_active: false,
        };
        let wifi = WifiActivity {
            channel: 6,
            bulk_active: true,
            beacon_pending: false,
        };
        let mut arbiter = PtaArbiter::new();
        let grant = arbiter.arbitrate(
            bt_request(bt),
            wifi_request(wifi),
            channels_overlap(wifi.channel),
        );
        assert_eq!(grant, Grant::Granted(Requester::Bluetooth));
    }

    #[test]
    fn five_ghz_wifi_does_not_block_bt() {
        assert!(!channels_overlap(36));
        assert!(channels_overlap(11));
        assert!(channels_overlap(0));
        let bt = BtActivity {
            sco_active: true,
            acl_count: 0,
            adv_scan_active: false,
        };
        let wifi = WifiActivity {
            channel: 149,
            bulk_active: true,
            beacon_pending: false,
        };
        let mut arbiter = PtaArbiter::new();
        assert_eq!(
            arbiter.arbitrate(
                bt_request(bt),
                wifi_request(wifi),
                channels_overlap(wifi.channel)
            ),
            Grant::Both
        );
    }

    #[test]
    fn idle_radios_request_nothing() {
        assert_eq!(bt_request(BtActivity::default()), None);
        assert_eq!(wifi_request(WifiActivity::default()), None);
    }

    #[test]
    fn publish_roundtrip() {
        publish_bt(BtActivity {
            sco_active: true,
            acl_count: 2,
            adv_scan_active: true,
        });
        publish_wifi(WifiActivity {
            channel: 1,
            bulk_active: true,
            beacon_pending: true,
        });
        assert_eq!(bt_activity().acl_count, 2);
        assert!(wifi_activity().beacon_pending);
        publish_bt(BtActivity::default());
        publish_wifi(WifiActivity::default());
    }
}
