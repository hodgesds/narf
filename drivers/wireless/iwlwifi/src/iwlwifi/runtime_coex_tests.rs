// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The transport's BT coexistence owner over the RAM model: receive-path
//! intake per op-mode and the station link's SMPS request and commands.
use super::super::super::coex::{self, Link};
use super::super::super::smps::Mode;
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn packet(group: u8, cmd: u8, payload: &[u8]) -> Packet {
    Packet {
        header: rx::RxPacketHeader {
            len_n_flags: (payload.len() + 4) as u32,
            cmd,
            group_id: group,
            sequence: 0,
        },
        payload: payload.to_vec(),
        receive_epoch: None,
        receive_queue: 0,
    }
}

/// The model transport and the firmware side that owns its RAM registers.
struct Model(Option<Hardware>, model::Firmware);
impl Model {
    fn new(format: rx_rfh::CompletionFormat, capabilities: &[usize]) -> Result<Self, &'static str> {
        let (mut hw, firmware, _trace) = model::station_model_for_format(format)?;
        hw.platform_facts =
            super::super::super::firmware_api::PlatformFacts::with(capabilities, &[], 0x4d);
        Ok(Self(Some(hw), firmware))
    }
    fn hw(&mut self) -> &mut Hardware {
        self.0.as_mut().unwrap()
    }
}
impl Drop for Model {
    fn drop(&mut self) {
        if let Some(hw) = self.0.take() {
            // SAFETY: the RAM model owns every endpoint; nothing borrowed
            // survives this scope.
            unsafe { model::destroy(hw) };
        }
    }
}

fn station(channel: u8) -> Link {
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

fn profile(grading: u32) -> [u8; 40] {
    let mut body = [0; 40];
    body[32..36].copy_from_slice(&grading.to_le_bytes());
    body
}

/// mvm consumes `BT_PROFILE_NOTIFICATION` (40 bytes), drives the station's
/// BT SMPS request and, on AX200/AX201, queues `BT_COEX_CI` for the 2.4GHz
/// channel; mld ignores it.
fn smoke_iwl_coex_transport_mvm_notification_and_station() -> TestResult {
    let Ok(mut model) = Model::new(rx_rfh::CompletionFormat::Qu, &[coex::CAPA_COEX_SCHEMA_2])
    else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    let hw = model.hw();
    if hw.coex_station(Some(station(6))) != Mode::Automatic {
        return TestResult::Fail("BT-off station link constrained");
    }
    let (group, cmd) = coex::BT_PROFILE_NOTIFICATION;
    if !hw.coex_notification(&packet(
        group,
        cmd,
        &profile(coex::grading::BT_HIGH_TRAFFIC),
    )) {
        return TestResult::Fail("mvm BT_PROFILE_NOTIFICATION not consumed");
    }
    // COEX_SCHEMA_2: HIGH traffic is DYNAMIC, VERY_HIGH STATIC.
    if hw.coex_station(Some(station(6))) != Mode::Dynamic {
        return TestResult::Fail("BT grading SMPS request differs from mvm");
    }
    hw.coex_notification(&packet(
        group,
        cmd,
        &profile(coex::grading::BT_VERY_HIGH_TRAFFIC),
    ));
    if hw.coex_station(Some(station(6))) != Mode::Static
        || hw.coex_station(Some(station(36))) != Mode::Automatic
    {
        return TestResult::Fail("BT SMPS request ignores band or grading");
    }
    // A short notification is still the BT notification, but ignored.
    if !hw.coex_notification(&packet(group, cmd, &[0; 39]))
        || hw.coex_station(Some(station(6))) != Mode::Static
    {
        return TestResult::Fail("short BT notification changed the coex state");
    }
    let Ok(mut mld) = Model::new(rx_rfh::CompletionFormat::Bz, &[]) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    if mld.hw().coex_notification(&packet(
        group,
        cmd,
        &profile(coex::grading::BT_HIGH_TRAFFIC),
    )) {
        return TestResult::Fail("mld consumed the mvm BT notification");
    }
    TestResult::Pass
}

/// mld consumes `BT_COEX_GROUP` `PROFILE_NOTIF`, and acts on it only when
/// firmware advertises notification version 1 (`iwl_mld_notif_is_valid`).
fn smoke_iwl_coex_transport_mld_bt_activity() -> TestResult {
    let (group, cmd) = coex::PROFILE_NOTIF;
    let active = [0, 0, 0, 0, 0, 0, 30, 0, 0, 0, 0, 0];
    let Ok(mut model) = Model::new(rx_rfh::CompletionFormat::Bz, &[]) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    if !model.hw().coex_notification(&packet(group, cmd, &active)) || model.hw().bt_active() {
        return TestResult::Fail("unversioned mld BT notification acted on");
    }
    model.hw().versions.extend_from_slice(&[cmd, group, 0, 1]);
    let hw = model.hw();
    hw.coex_notification(&packet(group, cmd, &active));
    if !hw.bt_active() || hw.coex_station(Some(station(1))) != Mode::Automatic {
        return TestResult::Fail("mld BT activity misread or a driver SMPS request made");
    }
    hw.coex_notification(&packet(group, cmd, &[0; 12]));
    if hw.bt_active() {
        return TestResult::Fail("all-zero mld BT notification kept BT active");
    }
    let Ok(mut mvm) = Model::new(rx_rfh::CompletionFormat::Ax210, &[]) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    if mvm.hw().coex_notification(&packet(group, cmd, &active)) {
        return TestResult::Fail("mvm consumed the mld BT notification");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/wireless/iwlwifi/coex",
    smoke_iwl_coex_transport_mvm_notification_and_station
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/coex",
    smoke_iwl_coex_transport_mld_bt_activity
);
