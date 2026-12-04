// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! mac80211's station Action-frame consumers, the station FRAME route of
//! ieee80211_mgmt_tx / iwl_mvm_mac_tx / iwl_mld_get_tx_queue_id, and the
//! frame the AP station's queue sends.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const AP: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

fn action(da: [u8; 6], body: &[u8]) -> Vec<u8> {
    let mut frame = alloc::vec![0u8; 24];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&da);
    frame[10..16].copy_from_slice(&OWN);
    frame[16..22].copy_from_slice(&da);
    frame.extend_from_slice(body);
    frame
}

fn smoke_iwl_station_frames_rx_classification() -> TestResult {
    // ieee80211_rx_h_action consumes these on a station.
    let consumed: [&[u8]; 11] = [
        &[3, 0, 1],    // ADDBA request
        &[7, 1, 0],    // HT SMPS
        &[8, 0, 1, 2], // SA Query request
        &[0, 0, 1],    // spectrum measurement request
        &[0, 4, 1],    // channel switch announcement
        &[4, 4, 0],    // public ECSA from the AP
        &[9, 4, 0],    // protected dual ECSA
        &[21, 2, 0],   // VHT operating mode notification
        &[37, 1, 0],   // TTLM response
        &[37, 12, 0],  // link reconfiguration response
        &[10],         // no action code
    ];
    if consumed.iter().any(|body| !kernel_action(body, true)) {
        return TestResult::Fail("a mac80211-consumed action reaches userspace");
    }
    // ieee80211_rx_h_userspace_mgmt sees these.
    let passed: [&[u8]; 7] = [
        &[4, 10, 1],   // GAS initial request
        &[4, 11, 1],   // GAS initial response
        &[8, 1, 1, 2], // SA Query response
        &[10, 7, 1],   // WNM BSS Transition Management request
        &[5, 0, 1],    // radio measurement request
        &[37, 3, 0],   // EPCS enable request (not a station consumer)
        &[127, 0x50, 0x6f],
    ];
    if passed.iter().any(|body| kernel_action(body, true)) {
        return TestResult::Fail("a userspace action consumed");
    }
    // A public ECSA from another transmitter is not the AP's switch.
    if kernel_action(&[4, 4, 0], false) {
        return TestResult::Fail("foreign public ECSA consumed");
    }
    // _ieee80211_is_robust_mgmt_frame.
    if robust(4) || robust(127) || robust(7) || !robust(10) || !robust(8) || !robust(5) {
        return TestResult::Fail("robust category set");
    }
    // A foreign transmitter: Public, Self-Protected and Spectrum actions,
    // and PASN Authentication; never protected, never WNM.
    let mut gas = action(OWN, &[4, 10, 1]);
    let wnm = action(OWN, &[10, 7, 1]);
    let mut auth = alloc::vec![0u8; 30];
    auth[0] = 0xb0;
    if !foreign_eligible(&gas) || foreign_eligible(&wnm) || !foreign_eligible(&auth) {
        return TestResult::Fail("foreign frame eligibility");
    }
    gas[1] |= 0x40;
    if foreign_eligible(&gas) {
        return TestResult::Fail("protected foreign frame admitted");
    }
    // The header keeps its bits, the body follows.
    let frame = reassemble(&wnm, &[10, 8]);
    if frame.len() != 26 || frame[..24] != wnm[..24] || frame[24..] != [10, 8] {
        return TestResult::Fail("reassembled frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/frames",
    smoke_iwl_station_frames_rx_classification
);

fn smoke_iwl_station_frames_tx_route() -> TestResult {
    let to_ap = action(AP, &[10, 6, 1]);
    let other = action([0x02, 9, 9, 9, 9, 9], &[4, 10, 1]);
    // Not associated: need_offchan.
    if route(&to_ap, 0, None, &[], false, true) != Err(EINVAL)
        || route(&to_ap, 2437, None, &[], false, true) != Err(EBUSY)
    {
        return TestResult::Fail("unassociated route");
    }
    // Associated, non-MLO: the operating channel or none.
    for frequency in [0, 2437] {
        if route(&to_ap, frequency, Some(AP), &[2437], false, false) != Ok(Route::Ap) {
            return TestResult::Fail("on-channel frame to the AP");
        }
    }
    if route(&to_ap, 5180, Some(AP), &[2437], false, true) != Err(EBUSY) {
        return TestResult::Fail("off-channel frame without ROC");
    }
    // To another peer: mvm sends through the AP, mld drops it.
    if route(&other, 0, Some(AP), &[2437], false, true) != Ok(Route::Ap)
        || route(&other, 0, Some(AP), &[2437], false, false) != Ok(Route::Drop)
    {
        return TestResult::Fail("frame to a non-AP peer");
    }
    // MLO: any active link's channel to the AP MLD; another peer has no
    // chanctx (need_offchan).
    if route(&to_ap, 5180, Some(AP), &[2437, 5180], true, false) != Ok(Route::Ap)
        || route(&other, 0, Some(AP), &[2437, 5180], true, false) != Err(EBUSY)
    {
        return TestResult::Fail("MLO route");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/frames",
    smoke_iwl_station_frames_tx_route
);

fn smoke_iwl_station_frames_tx_frame_and_rate() -> TestResult {
    let mut wnm = action(AP, &[10, 6, 1]);
    wnm[22] = 0x0f; // a fragment number the user supplied
    let sent = prepare(&wnm, 0x123, true);
    if sent[22..24] != [0x30, 0x12] || sent[1] & 0x40 == 0 {
        return TestResult::Fail("sequence / PMF protection of a robust action");
    }
    if prepare(&action(AP, &[4, 10, 1]), 1, true)[1] & 0x40 != 0
        || prepare(&wnm, 1, false)[1] & 0x40 != 0
    {
        return TestResult::Fail("public action or no key protected");
    }
    // 2.4 GHz basic 1/2 Mb/s: CCK unless NO_CCK, then 6 Mb/s OFDM.
    let rates = Rates {
        supported: 0xfff,
        basic: 0b11,
    };
    if rate(rates, 1, false) != rates.management_rate(1)
        || rate(rates, 1, true) != (1 << 14) | 0x100
    {
        return TestResult::Fail("NO_CCK management rate");
    }
    // Basic 1 Mb/s and 12 Mb/s: the lowest basic OFDM rate.
    let mixed = Rates {
        supported: 0xfff,
        basic: 0b100_0001,
    };
    if rate(mixed, 2, true) != (2 << 14) | 0x100 | 2 {
        return TestResult::Fail("lowest basic OFDM rate");
    }
    // A bounded inbox drops the newest frame once full.
    let mut inbox = Inbox::default();
    for n in 0..20u8 {
        inbox.push(Received {
            frame: alloc::vec![n],
            frequency_mhz: 2437,
            signal_dbm: -40,
            link_id: None,
            times: None,
        });
    }
    let taken = inbox.take();
    if taken.len() != 16 || taken[15].frame != [15] || !inbox.take().is_empty() {
        return TestResult::Fail("inbox bound");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/frames",
    smoke_iwl_station_frames_tx_frame_and_rate
);
