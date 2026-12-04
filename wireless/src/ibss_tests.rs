// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

fn params(frequency_mhz: u32) -> IbssParams {
    IbssParams {
        ssid: b"adhoc".to_vec(),
        bssid: None,
        frequency_mhz,
        channel_width: 0,
        center_freq1_mhz: frequency_mhz,
        channel_fixed: false,
        beacon_interval: 100,
        ie: Vec::new(),
        privacy: false,
        basic_rates: mandatory_basic_rates(frequency_mhz),
        mcast_rate: None,
        control_port: false,
        control_port_over_nl80211: false,
        userspace_handles_dfs: false,
    }
}

/// `ieee80211_ibss_build_presp` on 2.4 GHz: 8 Supported Rates (CCK basic
/// by default), DS, IBSS Parameter Set, 4 Extended Rates, then WMM info.
fn smoke_ibss_presp_layout_2ghz() -> TestResult {
    let p = params(2437);
    let bss = Bss::create(&p, create_bssid(OWN, [0xa5; 6]));
    let Some(presp) = build_presp(OWN, &p.ssid, &bss, &[]) else {
        return TestResult::Fail("presp not built");
    };
    if presp[0] != 0x50 || presp[4..10] != [0xff; 6] || presp[10..16] != OWN {
        return TestResult::Fail("presp header");
    }
    if bss.bssid[0] & 3 != 2 || presp[16..22] != bss.bssid {
        return TestResult::Fail("created BSSID not local unicast");
    }
    if presp[32..34] != [100, 0] || presp[34..36] != [2, 0] {
        return TestResult::Fail("beacon interval / IBSS capability");
    }
    let expected: alloc::vec::Vec<u8> = [
        &[0u8, 5][..],
        b"adhoc",
        &[1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36],
        &[3, 1, 6],
        &[6, 2, 0, 0],
        &[50, 4, 48, 72, 96, 108],
        &[221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0],
    ]
    .concat();
    if presp[36..] != expected[..] {
        return TestResult::Fail("presp elements differ from mac80211");
    }
    let beacon = beacon_from_presp(&presp);
    if beacon[0] != 0x80 || beacon[1..] != presp[1..] {
        return TestResult::Fail("beacon template subtype");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/ibss", smoke_ibss_presp_layout_2ghz);

/// 5 GHz: no DS element, eight OFDM rates (6/12/24 basic), privacy bit.
fn smoke_ibss_presp_layout_5ghz_privacy() -> TestResult {
    let mut p = params(5180);
    p.privacy = true;
    let bss = Bss::create(&p, [2, 0, 0, 0, 0, 1]);
    let Some(presp) = build_presp(OWN, &p.ssid, &bss, &[48, 2, 1, 0]) else {
        return TestResult::Fail("presp not built");
    };
    if presp[34..36] != [0x12, 0] {
        return TestResult::Fail("privacy capability");
    }
    let expected: alloc::vec::Vec<u8> = [
        &[0u8, 5][..],
        b"adhoc",
        &[1, 8, 0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108],
        &[6, 2, 0, 0],
        &[48, 2, 1, 0],
        &[221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0],
    ]
    .concat();
    if presp[36..] != expected[..] {
        return TestResult::Fail("5GHz presp elements differ from mac80211");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/ibss", smoke_ibss_presp_layout_5ghz_privacy);

/// Join/merge rules of `ieee80211_rx_bss_info` and `ieee80211_sta_find_ibss`.
fn smoke_ibss_merge_and_select_rules() -> TestResult {
    let p = params(2412);
    let own = Bss::create(&p, [2, 1, 1, 1, 1, 1]);
    let other = Bss {
        bssid: [2, 9, 9, 9, 9, 9],
        ..own.clone()
    };
    let mut frame = build_presp([2, 7, 7, 7, 7, 7], &p.ssid, &other, &[]).unwrap();
    frame[24..32].copy_from_slice(&5000u64.to_le_bytes());
    let Some(heard) = Frame::parse(&frame) else {
        return TestResult::Fail("own presp does not parse");
    };
    if heard.bssid != other.bssid || heard.timestamp != 5000 || !heard.wmm {
        return TestResult::Fail("parsed IBSS frame facts");
    }
    if heard.ds_channel != Some(1) || heard.rates.len() != 12 {
        return TestResult::Fail("parsed DS/rates");
    }
    if !merge_wanted(&p, &own, &heard, 2412, 4000) {
        return TestResult::Fail("older local TSF did not merge");
    }
    if merge_wanted(&p, &own, &heard, 2412, 6000) {
        return TestResult::Fail("newer local TSF merged");
    }
    let mut fixed = p.clone();
    fixed.bssid = Some(own.bssid);
    if merge_wanted(&fixed, &own, &heard, 2412, 4000) {
        return TestResult::Fail("fixed BSSID merged");
    }
    let mut pinned = p.clone();
    pinned.channel_fixed = true;
    if merge_wanted(&pinned, &own, &heard, 2437, 4000) {
        return TestResult::Fail("fixed channel merged across channels");
    }
    if !selectable(&p, &heard, 2412) {
        return TestResult::Fail("matching IBSS not selectable");
    }
    let mut private = p.clone();
    private.privacy = true;
    if selectable(&private, &heard, 2412) {
        return TestResult::Fail("privacy mismatch selectable");
    }
    let joined = Bss::join(&heard, 2412);
    if joined.creator || joined.basic_rates != vec![2, 4, 11, 22] || joined.bssid != other.bssid {
        return TestResult::Fail("joined BSS facts");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/ibss", smoke_ibss_merge_and_select_rules);

/// Probe responses (`ieee80211_rx_mgmt_probe_req`), rates and timestamps.
fn smoke_ibss_probe_reply_rates_timestamp() -> TestResult {
    let p = params(2412);
    let bss = Bss::create(&p, [2, 1, 1, 1, 1, 1]);
    let presp = build_presp(OWN, &p.ssid, &bss, &[]).unwrap();
    let mut request = vec![0x40, 0, 0, 0];
    request.extend_from_slice(&[0xff; 6]);
    request.extend_from_slice(&[2, 3, 3, 3, 3, 3]);
    request.extend_from_slice(&[0xff; 6]);
    request.extend_from_slice(&[0, 0, 0, 0]);
    if probe_reply(&presp, bss.bssid, &p.ssid, &request, false).is_some() {
        return TestResult::Fail("group probe answered without tx_last_beacon");
    }
    let Some(reply) = probe_reply(&presp, bss.bssid, &p.ssid, &request, true) else {
        return TestResult::Fail("wildcard probe unanswered as beacon sender");
    };
    if reply[4..10] != [2, 3, 3, 3, 3, 3] || reply[10..] != presp[10..] {
        return TestResult::Fail("probe reply addressing");
    }
    let mut foreign = request.clone();
    foreign[25] = 2;
    foreign.extend_from_slice(b"xx");
    if probe_reply(&presp, bss.bssid, &p.ssid, &foreign, true).is_some() {
        return TestResult::Fail("foreign SSID probe answered");
    }
    if validate_rates(2412, &[2, 4, 11, 22]) != Some(vec![2, 4, 11, 22])
        || validate_rates(5180, &[2]).is_some()
        || validate_rates(2412, &[]).is_some()
    {
        return TestResult::Fail("basic-rate mask validation");
    }
    if peer_rates(5180, &[0x8c, 18, 2]) != vec![12, 24, 48, 18] {
        return TestResult::Fail("peer rates keep band + mandatory");
    }
    if !validate_mcast_rate(2412, 55) || validate_mcast_rate(5180, 10) {
        return TestResult::Fail("mcast rate validation");
    }
    // 2.4 GHz long preamble at 1 Mbps: 192 us + 24 octets * 8 us.
    if rx_timestamp(1000, 2412, false, 10, 24) != Some(1000 + 192 + 192) {
        return TestResult::Fail("2.4GHz rx timestamp");
    }
    // 5 GHz at 6 Mbps: 20 us + 26 octets * 8 / 6.
    if rx_timestamp(0, 5180, false, 60, 24) != Some(20 + 26 * 80 / 60) {
        return TestResult::Fail("5GHz rx timestamp");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/ibss", smoke_ibss_probe_reply_rates_timestamp);
