// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! IBSS firmware command layouts against Linux fw/api structs.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const BSSID: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

fn word(body: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(body[at..at + 4].try_into().unwrap())
}

fn bss(frequency_mhz: u32) -> Bss {
    Bss {
        bssid: BSSID,
        frequency_mhz,
        beacon_interval: 100,
        capability: ibss::CAPABILITY_IBSS,
        basic_rates: ibss::mandatory_basic_rates(frequency_mhz),
        creator: true,
    }
}

/// iwl_mac_config_cmd: id_and_color 0, action, FW_MAC_TYPE_IBSS (4),
/// local_mld_addr, filter GRP|BEACON|PROBE_REQ (iwl_mld_fill_mac_cmd_ibss).
fn smoke_iwl_ibss_mac_config_layout() -> TestResult {
    let body = mac(1, OWN);
    if word(&body, 0) != 0 || word(&body, 4) != 1 || word(&body, 8) != 4 {
        return TestResult::Fail("MAC id/action/type");
    }
    if body[12..18] != OWN || word(&body, 20) != 0x2c {
        return TestResult::Fail("MAC address/filter");
    }
    if body[24..].iter().any(|&b| b != 0) {
        return TestResult::Fail("IBSS MAC set client/wifi-gen fields");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ibss",
    smoke_iwl_ibss_mac_config_layout
);

/// iwl_link_config_cmd: ibss_bssid_addr at 168, basic rates, slot by band,
/// long preamble and AIFSN 2 (ieee80211_set_wmm_default without QoS).
fn smoke_iwl_ibss_link_config_layout() -> TestResult {
    let two = Channel::legacy(6).unwrap();
    let five = Channel::legacy(36).unwrap();
    let rates = Rates {
        supported: 0xfff,
        basic: 0xf,
    };
    let body = link(2, OWN, true, two, &bss(2437), &rates);
    if word(&body, 0) != 2 || word(&body, 12) != 0 || body[16..22] != OWN {
        return TestResult::Fail("link action/phy/address");
    }
    if word(&body, 24) != 0x1f || word(&body, 28) != 1 {
        return TestResult::Fail("link modify mask / active");
    }
    if word(&body, 36) != 0xf || word(&body, 40) != 0 {
        return TestResult::Fail("link CCK/OFDM basic rates");
    }
    if word(&body, 44) != 0 || word(&body, 48) != 0 {
        return TestResult::Fail("2.4GHz IBSS preamble/slot");
    }
    if (0..5).any(|ac| body[60 + 8 * ac + 4] != 2) || word(&body, 56) != 0 {
        return TestResult::Fail("IBSS EDCA AIFSN / qos_flags");
    }
    if word(&body, 136) != 100 || body[168..174] != BSSID {
        return TestResult::Fail("beacon interval / ibss_bssid_addr");
    }
    let body = link(2, OWN, true, five, &bss(5180), &rates);
    if word(&body, 48) != 1 {
        return TestResult::Fail("5GHz IBSS short slot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ibss",
    smoke_iwl_ibss_link_config_layout
);

/// iwl_mac_beacon_cmd: byte_cnt, CCK flag BIT(5) on the 1 Mbps basic rate,
/// link 0 and no TIM/CSA offsets, then the frame.
fn smoke_iwl_ibss_beacon_template_layout() -> TestResult {
    let rates = Rates {
        supported: 0xfff,
        basic: 0xf,
    };
    let frame = ibss::beacon_from_presp(&ibss::build_presp(OWN, b"net", &bss(2412), &[]).unwrap());
    let Ok(body) = beacon_command(14, &frame, &rates) else {
        return TestResult::Fail("beacon template refused");
    };
    if u16::from_le_bytes([body[0], body[1]]) as usize != frame.len()
        || u16::from_le_bytes([body[2], body[3]]) != 1 << 5
    {
        return TestResult::Fail("beacon byte count / rate flags");
    }
    if body[4..32].iter().any(|&b| b != 0) || body[32..] != frame[..] {
        return TestResult::Fail("beacon offsets / frame");
    }
    let ofdm = Rates {
        supported: 0xff0,
        basic: 0x150,
    };
    let body = beacon_command(13, &frame, &ofdm).unwrap();
    if u16::from_le_bytes([body[2], body[3]]) != 0 {
        return TestResult::Fail("6 Mbps OFDM beacon rate index");
    }
    if beacon_command(9, &frame, &ofdm).is_ok() {
        return TestResult::Fail("unknown beacon template version accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ibss",
    smoke_iwl_ibss_beacon_template_layout
);

/// iwl_sta_cfg_cmd: broadcast station at the BSSID (iwl_mld_add_bcast_sta
/// for ADHOC), multicast at 03:00:00:00:00:00, peers type PEER with AID 0.
fn smoke_iwl_ibss_station_layouts() -> TestResult {
    let bcast = internal(1, 1, BSSID);
    if word(&bcast, 0) != 1 || bcast[8..14] != BSSID || bcast[16..22] != BSSID {
        return TestResult::Fail("IBSS bcast station address");
    }
    if word(&bcast, 24) != 1 || word(&bcast, 36) != 1 {
        return TestResult::Fail("bcast station type / MFP");
    }
    let mcast = internal(0, 2, BSSID);
    if mcast[8..14] != [3, 0, 0, 0, 0, 0] || word(&mcast, 24) != 2 {
        return TestResult::Fail("mcast station");
    }
    let peer_mac = [2, 9, 8, 7, 6, 5];
    let wmm = peer(3, peer_mac, true);
    if word(&wmm, 0) != 3 || wmm[8..14] != peer_mac || word(&wmm, 24) != 0 {
        return TestResult::Fail("peer id/address/type");
    }
    if word(&wmm, 28) != 0 || word(&wmm, 36) != 0 || word(&wmm, 64) != 128 {
        return TestResult::Fail("peer AID/MFP/SP length");
    }
    if word(&peer(3, peer_mac, false), 64) != 0 {
        return TestResult::Fail("non-WMM peer SP length");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ibss",
    smoke_iwl_ibss_station_layouts
);

/// rate_n_flags v2 legacy decoding and the descriptor TSF (TSF_OVERLOAD).
fn smoke_iwl_ibss_rx_rate_and_tsf() -> TestResult {
    if legacy_rate(0) != Some(10)
        || legacy_rate(3) != Some(110)
        || legacy_rate(0x100) != Some(60)
        || legacy_rate(0x107) != Some(540)
        || legacy_rate(0x200).is_some()
    {
        return TestResult::Fail("legacy rate_n_flags decode");
    }
    let mut desc = alloc::vec![0u8; 64];
    desc[48..56].copy_from_slice(&0x1122_3344_5566u64.to_le_bytes());
    if rx_tsf(&desc, true) != Some(0x1122_3344_5566) {
        return TestResult::Fail("v3 tsf_on_air_rise");
    }
    desc[40..48].copy_from_slice(&7u64.to_le_bytes());
    if rx_tsf(&desc, false) != Some(7) {
        return TestResult::Fail("v1 tsf_on_air_rise");
    }
    desc[6] = 1; // phy_info bit 8: IWL_RX_MPDU_PHY_TSF_OVERLOAD
    if rx_tsf(&desc, true).is_some() {
        return TestResult::Fail("TSF overload used as a timestamp");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ibss",
    smoke_iwl_ibss_rx_rate_and_tsf
);
