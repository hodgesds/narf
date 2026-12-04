// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! BT coexistence against Linux mvm/coex.c, mld/coex.c and fw/api/coex.h.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn old_notif(grading: u32, primary_lut: u32, rrc: u8) -> [u8; 40] {
    let mut body = [0u8; 40];
    body[24..28].copy_from_slice(&primary_lut.to_le_bytes());
    body[28..32].copy_from_slice(&lut::TX_DIS.to_le_bytes());
    body[32..36].copy_from_slice(&grading.to_le_bytes());
    body[36] = 0x5;
    body[37] = rrc;
    body
}

fn link(channel: u8) -> Link {
    Link {
        sta_id: 0,
        phy_id: 0,
        two_ghz: channel <= 14,
        channel,
        width_mhz: 20,
        center: channel,
        associated: true,
    }
}

/// `BT_CONFIG` bodies of `iwl_mvm_send_bt_init_conf` and
/// `iwl_mld_send_bt_init_conf`.
fn smoke_iwl_coex_init_conf_matches_linux() -> TestResult {
    if init_conf(Family::Mvm22000, true) != [1, 0, 0, 0, 0x15, 0, 0, 0]
        || init_conf(Family::MvmAx210, false) != [1, 0, 0, 0, 0x14, 0, 0, 0]
        || init_conf(Family::Mld, false) != [1, 0, 0, 0, 0x11, 0, 0, 0]
    {
        return TestResult::Fail("BT_CONFIG modules differ from Linux");
    }
    TestResult::Pass
}

/// `struct iwl_bt_coex_prof_old_notif` offsets, the 40-byte minimum, and
/// mld's all-zero "BT off" profile notification.
fn smoke_iwl_coex_notification_layouts() -> TestResult {
    let body = old_notif(grading::BT_HIGH_TRAFFIC, lut::LOOSE, 0x2);
    let Some(profile) = Profile::parse(&body) else {
        return TestResult::Fail("40-byte BT profile notification rejected");
    };
    if profile.bt_activity_grading != 3
        || profile.primary_ch_lut != lut::LOOSE
        || profile.secondary_ch_lut != lut::TX_DIS
        || profile.rrc_status != 2
    {
        return TestResult::Fail("BT profile notification fields misread");
    }
    if Profile::parse(&body[..39]).is_some() {
        return TestResult::Fail("short BT profile notification accepted");
    }
    if mld_bt_active(&[0; 12]) != Some(false)
        || mld_bt_active(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]) != Some(true)
        || mld_bt_active(&[1; 11]).is_some()
    {
        return TestResult::Fail("mld BT activity misread");
    }
    TestResult::Pass
}

/// `iwl_mvm_bt_notif_per_link` SMPS: grading thresholds with and without
/// `COEX_SCHEMA_2`, relaxed off 2.4GHz, unassociated, or with RRC on.
fn smoke_iwl_coex_smps_request() -> TestResult {
    let grade = |g: u32| Profile {
        bt_activity_grading: g,
        ..Profile::default()
    };
    let two = link(6);
    for (g, schema2, want) in [
        (grading::BT_OFF, false, Mode::Automatic),
        (grading::BT_ON_NO_CONNECTION, false, Mode::Automatic),
        (grading::BT_LOW_TRAFFIC, false, Mode::Dynamic),
        (grading::BT_HIGH_TRAFFIC, false, Mode::Static),
        (grading::BT_HIGH_TRAFFIC, true, Mode::Dynamic),
        (grading::BT_VERY_HIGH_TRAFFIC, true, Mode::Static),
    ] {
        if smps(&grade(g), schema2, &two) != want {
            return TestResult::Fail("BT grading SMPS mode differs from Linux");
        }
    }
    let busy = grade(grading::BT_VERY_HIGH_TRAFFIC);
    if smps(&busy, true, &link(36)) != Mode::Automatic {
        return TestResult::Fail("5GHz link kept a BT SMPS constraint");
    }
    let unassociated = Link {
        associated: false,
        ..two
    };
    if smps(&busy, true, &unassociated) != Mode::Automatic {
        return TestResult::Fail("unassociated link kept a BT SMPS constraint");
    }
    let rrc = Profile {
        rrc_status: 1,
        ..busy
    };
    if smps(&rrc, true, &two) != Mode::Automatic {
        return TestResult::Fail("RRC on the PHY kept a BT SMPS constraint");
    }
    let mld = Device::new(Family::Mld, true);
    if mld.smps(&two) != Mode::Automatic {
        return TestResult::Fail("mld has no driver BT SMPS requester");
    }
    TestResult::Pass
}

/// `iwl_ci_mask` selection and the packed `struct iwl_bt_coex_ci_cmd`; the
/// command is sent only on a change and only before AX210.
fn smoke_iwl_coex_channel_inhibition() -> TestResult {
    let mut device = Device::new(Family::Mvm22000, false);
    device.station(Some(link(1)));
    let Some(ci) = device.pending_ci else {
        return TestResult::Fail("2.4GHz station produced no BT_COEX_CI");
    };
    if ci.primary_ci != 0x1FFF || ci.primary_phy != 0 || ci.secondary_ci != 0 {
        return TestResult::Fail("20MHz channel 1 inhibition mask differs");
    }
    let body = ci.encode();
    if body[..8] != 0x1FFFu64.to_le_bytes() || body[8..] != [0; 16] {
        return TestResult::Fail("BT_COEX_CI layout differs from BT_CI_MSG_API_S_VER_2");
    }
    device.ci_sent(ci);
    if device.pending() {
        return TestResult::Fail("unchanged BT_COEX_CI resent");
    }
    let above = Link {
        width_mhz: 40,
        center: 7,
        phy_id: 1,
        ..link(5)
    };
    device.station(Some(above));
    let ci = device.pending_ci.unwrap_or_default();
    if ci.primary_ci != 0x01FFFFFF80 || ci.encode()[8..12] != 1u32.to_le_bytes() {
        return TestResult::Fail("40MHz-above mask or PHY id differs");
    }
    device.ci_sent(ci);
    let below = Link { center: 3, ..above };
    device.station(Some(below));
    if device.pending_ci.map(|ci| ci.primary_ci) != Some(0x00007FFFFF) {
        return TestResult::Fail("40MHz-below mask differs");
    }
    device.ci_sent(device.pending_ci.unwrap());
    device.station(Some(link(36)));
    if device.pending_ci != Some(Ci::default()) {
        return TestResult::Fail("leaving 2.4GHz did not clear the inhibition");
    }
    let mut ax210 = Device::new(Family::MvmAx210, false);
    ax210.station(Some(link(1)));
    ax210.old_notif(Profile::parse(&old_notif(3, 0, 0)).unwrap());
    if ax210.pending() {
        return TestResult::Fail("AX210 sent a pre-AX210 BT command");
    }
    TestResult::Pass
}

/// Reduced TX power toward the AP: beacon RSSI against the -62/-65 dBm
/// thresholds, the LOOSE LUT and BT off, and the RSSI-event hysteresis.
fn smoke_iwl_coex_reduced_txp_and_rssi_events() -> TestResult {
    if ReducedTxp::command(3, true) != [0x83, 0, 0, 0]
        || ReducedTxp::command(3, false) != [3, 0, 0, 0]
    {
        return TestResult::Fail("BT_COEX_UPDATE_REDUCED_TXP layout differs");
    }
    let mut device = Device::new(Family::Mvm22000, false);
    device.station(Some(link(6)));
    device.signal(-50);
    device.old_notif(Profile::parse(&old_notif(grading::BT_LOW_TRAFFIC, lut::TIGHT, 0)).unwrap());
    if device.txp.pending != Some(true) {
        return TestResult::Fail("strong beacon under tight BT did not reduce TX power");
    }
    device.txp.sent(true);
    // Hysteresis: -63 is between the thresholds, -70 crosses the low one.
    device.signal(-63);
    if device.txp.pending.is_some() {
        return TestResult::Fail("RSSI between thresholds changed reduced TX power");
    }
    device.signal(-70);
    if device.txp.pending != Some(false) {
        return TestResult::Fail("weak beacon did not restore TX power");
    }
    device.txp.sent(false);
    device.signal(-55);
    if device.txp.pending != Some(true) {
        return TestResult::Fail("RSSI high event did not reduce TX power");
    }
    device.txp.sent(true);
    device.old_notif(Profile::parse(&old_notif(grading::BT_LOW_TRAFFIC, lut::LOOSE, 0)).unwrap());
    if device.txp.pending != Some(false) {
        return TestResult::Fail("LOOSE LUT kept reduced TX power");
    }
    device.txp.sent(false);
    device.old_notif(Profile::default());
    device.signal(-40);
    if device.txp.pending.is_some() {
        return TestResult::Fail("BT off still reacted to RSSI");
    }
    // A new association starts without the reduced state or a signal.
    device.station(Some(Link {
        sta_id: 1,
        ..link(6)
    }));
    if device.txp.enabled || device.txp.ave_beacon_signal != 0 {
        return TestResult::Fail("new station inherited reduced TX power");
    }
    device.init_conf();
    if device.profile != Profile::default() || device.last_ci != Ci::default() {
        return TestResult::Fail("BT_CONFIG did not clear the coex state");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/wireless/iwlwifi/coex",
    smoke_iwl_coex_init_conf_matches_linux
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/coex",
    smoke_iwl_coex_notification_layouts
);
kernel_test_in!("drivers/wireless/iwlwifi/coex", smoke_iwl_coex_smps_request);
kernel_test_in!(
    "drivers/wireless/iwlwifi/coex",
    smoke_iwl_coex_channel_inhibition
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/coex",
    smoke_iwl_coex_reduced_txp_and_rssi_events
);
