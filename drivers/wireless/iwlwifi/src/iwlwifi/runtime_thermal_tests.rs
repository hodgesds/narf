// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The transport's thermal / hardware-kill owner over the RAM model: CT-kill
//! from the receive path and the RF-kill switch, as cfg80211 sees them.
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

/// The model transport and the firmware side that owns its RAM registers;
/// the registers outlive the transport (fields drop after `Drop::drop`).
struct Model(Option<Hardware>, model::Firmware);
impl Model {
    fn new(format: rx_rfh::CompletionFormat, capabilities: &[usize]) -> Result<Self, &'static str> {
        let (mut hw, firmware, _trace) = model::station_model_for_format(format)?;
        hw.platform_facts =
            super::super::super::firmware_api::PlatformFacts::with(capabilities, &[], 0x4d);
        Ok(Self(Some(hw), firmware))
    }
    fn mvm(capabilities: &[usize]) -> Result<Self, &'static str> {
        Self::new(rx_rfh::CompletionFormat::Ax210, capabilities)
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

/// `iwl_mvm_ct_kill_notif` -> `iwl_mvm_set_hw_ctkill_state`: the receive
/// path consumes thermal notifications, fails the transport on CT-kill and
/// reports the hardware block exactly once.
fn smoke_iwl_thermal_transport_ct_kill_reports_hard_block() -> TestResult {
    let Ok(mut model) = Model::mvm(&[74, 75, 76]) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    let hw = model.hw();
    if hw.radio_kill_changed().is_some()
        || hw.thermal_smps() != (super::super::super::smps::Mode::Automatic, false)
    {
        return TestResult::Fail("hardware-kill state reported before any thermal owner");
    }
    hw.thermal_initialize();
    if hw.thermal_notification(&packet(0, 0xc5, &[0; 8])) != Ok(false) {
        return TestResult::Fail("a non-thermal notification was consumed");
    }
    if hw.thermal_notification(&packet(4, 0xff, &[60, 0, 0, 0, 0, 0, 0, 0, 0xff, 0, 0, 0]))
        != Ok(true)
    {
        return TestResult::Fail("DTS measurement not consumed");
    }
    if hw.thermal_notification(&packet(4, 0xfe, &[0x77, 0, 1, 0])) != Err("Wi-Fi thermal CT-kill") {
        return TestResult::Fail("CT-kill did not fail the transport");
    }
    if !hw.radio_killed()
        || hw.radio_kill_changed() != Some(true)
        || hw.radio_kill_changed().is_some()
    {
        return TestResult::Fail("CT-kill hardware block not reported exactly once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_transport_ct_kill_reports_hard_block
);

/// `iwl_pcie_handle_rfkill_irq` -> `iwl_m{vm,ld}_set_hw_rfkill_state`:
/// the switch state is a hardware block independent of CT-kill, reported
/// on each change.
fn smoke_iwl_rfkill_switch_reports_hardware_block() -> TestResult {
    let Ok(mut model) = Model::mvm(&[]) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    let hw = model.hw();
    hw.set_hw_rfkill(true);
    if !hw.radio_killed() || hw.radio_kill_changed() != Some(true) {
        return TestResult::Fail("RF-kill switch not reported as a hardware block");
    }
    hw.set_hw_rfkill(true);
    if hw.radio_kill_changed().is_some() {
        return TestResult::Fail("unchanged RF-kill switch reported again");
    }
    hw.set_hw_rfkill(false);
    if hw.radio_killed() || hw.radio_kill_changed() != Some(false) {
        return TestResult::Fail("RF-kill release not reported");
    }
    // The RAM model has no switch: sampling leaves the state unchanged.
    hw.read_hw_rfkill();
    if hw.radio_killed() {
        return TestResult::Fail("model register read as a killed switch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/rfkill",
    smoke_iwl_rfkill_switch_reports_hardware_block
);

/// mvm/rfi.c `iwl_rfi_deactivate_notif_handler`: mvm consumes (and logs)
/// SYSTEM_GROUP `RFI_DEACTIVATE_NOTIF`; mld has no handler; a notification
/// shorter than its 4-byte reason is not consumed.
fn smoke_iwl_rfi_deactivate_notification_is_mvm_only() -> TestResult {
    let Ok(mut model) = Model::mvm(&[]) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    if !model.hw().rfi_notification(&packet(2, 0xff, &[3, 0, 0, 0]))
        || model.hw().rfi_notification(&packet(2, 0xff, &[3]))
        || model.hw().rfi_notification(&packet(2, 0xfe, &[3, 0, 0, 0]))
    {
        return TestResult::Fail("mvm RFI_DEACTIVATE_NOTIF intake differs");
    }
    let Ok(mut mld) = Model::new(rx_rfh::CompletionFormat::Bz, &[]) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    if mld.hw().rfi_notification(&packet(2, 0xff, &[3, 0, 0, 0])) {
        return TestResult::Fail("mld consumed RFI_DEACTIVATE_NOTIF");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/rfi",
    smoke_iwl_rfi_deactivate_notification_is_mvm_only
);
