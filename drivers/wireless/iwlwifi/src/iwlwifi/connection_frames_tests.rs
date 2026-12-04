// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! The Gen3 station's cfg80211_rx_mgmt collection over real v3 MPDUs.
use super::super::super::rx::RxPacketHeader;
use super::super::super::{boot_context::put16, boot_context::put32, runtime::Packet};
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const LOCAL: [u8; 6] = [2; 6];
const AP: [u8; 6] = [4; 6];

/// An AX210 v3 RX_MPDU on channel 1 (status RX-OK, no padding/trailer).
fn mpdu(da: [u8; 6], sa: [u8; 6], bssid: [u8; 6], body: &[u8]) -> Packet {
    let mut frame = alloc::vec![0u8; 24];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&da);
    frame[10..16].copy_from_slice(&sa);
    frame[16..22].copy_from_slice(&bssid);
    frame.extend_from_slice(body);
    let mut payload = alloc::vec![0u8; 64];
    put16(&mut payload, 0, frame.len() as u16);
    put32(&mut payload, 12, 3);
    payload[42] = 1;
    payload.extend_from_slice(&frame);
    Packet {
        header: RxPacketHeader {
            len_n_flags: payload.len() as u32 + 4,
            cmd: 0xc1,
            group_id: 0,
            sequence: 0x8000,
        },
        payload,
        receive_epoch: Some(0),
        receive_queue: 0,
    }
}

fn smoke_iwl_station_management_rx_collection() -> TestResult {
    let mut c = Connection::open_model();
    let wnm = mpdu(LOCAL, AP, AP, &[10, 7, 1, 0, 0]);
    // Not collecting (the module build): nothing is kept.
    let _ = c.receive_packet(&wnm);
    if !c.take_management_rx().is_empty() {
        return TestResult::Fail("frames kept without a collector");
    }
    c.collect_management_rx(None);
    let gas = mpdu(LOCAL, [6; 6], [6; 6], &[4, 11, 1, 0, 0]);
    let foreign_wnm = mpdu(LOCAL, [6; 6], [6; 6], &[10, 7, 1, 0, 0]);
    let addba = mpdu(LOCAL, AP, AP, &[3, 0, 1, 2, 16, 0, 0, 0x40, 6]);
    for packet in [&wnm, &gas, &foreign_wnm, &addba] {
        if c.receive_packet(packet).is_err() {
            return TestResult::Fail("receive failed");
        }
    }
    let taken = c.take_management_rx();
    // WNM from the AP and GAS from another BSS reach userspace; WNM from
    // a non-AP transmitter (no rx->sta) and Block Ack never do.
    if taken.len() != 2
        || taken[0].frame[10..16] != AP
        || taken[0].frame[24..] != [10, 7, 1, 0, 0]
        || taken[1].frame[24..26] != [4, 11]
        || taken
            .iter()
            .any(|f| f.frequency_mhz != 2412 || f.link_id.is_some())
    {
        return TestResult::Fail("collected frames");
    }
    // Under PMF an unprotected robust frame is dropped, a public one kept.
    c.pmf_negotiated = true;
    let public = mpdu(LOCAL, AP, AP, &[4, 10, 1, 0, 0]);
    for packet in [&wnm, &public] {
        let _ = c.receive_packet(packet);
    }
    let taken = c.take_management_rx();
    if taken.len() != 1 || taken[0].frame[24] != 4 {
        return TestResult::Fail("PMF unprotected rule");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/frames",
    smoke_iwl_station_management_rx_collection
);
