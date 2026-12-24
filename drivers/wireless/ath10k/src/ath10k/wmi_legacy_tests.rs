// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
fn smoke_ath10k_legacy_wmi_ids_match_linux_main_enum() -> TestResult {
    // Independent enum oracle compiles local Linux's entire wmi_cmd_group,
    // wmi_cmd_id, wmi_event_id and wmi_vdev_param declarations in C.
    for (kind, raw) in [
        (WmiCmdId::Init, 1),
        (WmiCmdId::StartScan, 0x3001),
        (WmiCmdId::StopScan, 0x3002),
        (WmiCmdId::PdevSetParam, 0x4003),
        (WmiCmdId::PdevSetChannel, 0x4002),
        (WmiCmdId::VdevCreate, 0x5001),
        (WmiCmdId::VdevDelete, 0x5002),
        (WmiCmdId::VdevStart, 0x5003),
        (WmiCmdId::PeerCreate, 0x6001),
        (WmiCmdId::VdevSetParam, 0x5008),
    ] {
        if kind as u32 != raw || WmiCmdId::from_raw(raw) != Some(kind) {
            return TestResult::Fail("legacy MAIN command enum differs from native C oracle");
        }
    }
    for raw in [0x3000, 0x4000, 0x5000, 0x6000] {
        if WmiCmdId::from_raw(raw).is_some() {
            return TestResult::Fail("reserved zero-index group base classified as a command");
        }
    }
    if WmiEventId::from_raw(0x3001) != Some(WmiEventId::Scan)
        || WmiEventId::from_raw(0x1d003) != Some(WmiEventId::DebugMessage)
        || vdev_param::RTS_THRESHOLD != 1
        || vdev_param::FRAGMENTATION_THRESHOLD != 2
        || vdev_param::BEACON_INTERVAL != 3
        || vdev_param::DTIM_PERIOD != 13
    {
        return TestResult::Fail("MAIN event/parameter IDs alias another firmware operation");
    }
    let frame = build_vdev_set_param(1, vdev_param::BEACON_INTERVAL, 100);
    if frame != [8, 0x50, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 100, 0, 0, 0] {
        return TestResult::Fail("legacy helper serializes start instead of VDEV_SET_PARAM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/wmi",
    smoke_ath10k_legacy_wmi_ids_match_linux_main_enum
);

fn smoke_ath10k_monitor_vdev_lifecycle_encode() -> TestResult {
    // Issue #2981: monitor vdev create/delete frames.
    let mac: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let frame = build_monitor_vdev_create(3, mac);
    if frame.len() != 24 {
        return TestResult::Fail("monitor vdev_create frame size wrong");
    }
    let cmd_id = u32::from_le_bytes(frame[0..4].try_into().unwrap()) & 0x00FF_FFFF;
    let vdev_id = u32::from_le_bytes(frame[4..8].try_into().unwrap());
    let vdev_type = u32::from_le_bytes(frame[8..12].try_into().unwrap());
    if cmd_id != WmiCmdId::VdevCreate as u32 || vdev_id != 3 || vdev_type != 4 {
        return TestResult::Fail("monitor vdev_create header/type wrong");
    }
    if frame[16..22] != mac {
        return TestResult::Fail("monitor vdev_create mac wrong");
    }
    let frame = build_vdev_delete(3);
    if frame.len() != 8 {
        return TestResult::Fail("vdev_delete frame size wrong");
    }
    let cmd_id = u32::from_le_bytes(frame[0..4].try_into().unwrap()) & 0x00FF_FFFF;
    let vdev_id = u32::from_le_bytes(frame[4..8].try_into().unwrap());
    if cmd_id != WmiCmdId::VdevDelete as u32 || vdev_id != 3 {
        return TestResult::Fail("vdev_delete header/id wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/wmi",
    smoke_ath10k_monitor_vdev_lifecycle_encode
);
