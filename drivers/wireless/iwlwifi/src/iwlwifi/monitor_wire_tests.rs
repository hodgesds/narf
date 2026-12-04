// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn local(flags: &[u32]) -> Local {
    Local::from_nvm(0x1c, 3, 3).with_nvm_channels(flags)
}

/// MAC_CONFIG_CMD LISTENER and the BCAST_MGMT monitor station literals.
fn smoke_iwl_monitor_wire_listener_mac_and_station() -> TestResult {
    let own = [2, 0, 0, 0, 0, 7];
    let body = mac(1, own, true, true);
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    if word(&body, 4) != 1
        || word(&body, 8) != 2
        || body[12..18] != own
        || word(&body, 20) != 0x2f
        || body[24] != 1
        || body[26] != 1
    {
        return TestResult::Fail("MLD listener MAC differs from mld/iface.c");
    }
    let mvm = mac(2, own, false, true);
    if word(&mvm, 4) != 2 || word(&mvm, 20) != 0x2f || mvm[24..32] != [0; 8] {
        return TestResult::Fail("mvm MLD-API listener advertised link-less HE");
    }
    let sta = station(3);
    if word(&sta, 0) != 3
        || word(&sta, 4) != 0
        || sta[8..22] != [0; 14]
        || word(&sta, 24) != 1
        || word(&sta, 36) != 1
        || sta[40..] != [0; 64]
    {
        return TestResult::Fail("monitor station differs from iwl_mld_add_mon_sta");
    }
    if !flags_supported(0)
        || !flags_supported((1 << 3) | (1 << 4))
        || flags_supported(1 << 1)
        || flags_supported(1 << 6)
        || flags_supported(1 << 7)
    {
        return TestResult::Fail("monitor flag admission differs from the listener profile");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_wire_listener_mac_and_station
);

/// cfg80211_chandef_usable on the NVM facts and iwl_mvm_get_ctrl_pos.
fn smoke_iwl_monitor_wire_channel_plans() -> TestResult {
    let mut flags = vec![0u32; 51];
    for (i, f) in flags.iter_mut().enumerate() {
        *f = match i {
            // 2.4GHz 1..11: valid, 40MHz.
            0..=10 => 1 | (1 << 9),
            // 36..48: valid, 40/80MHz; 52 valid only.
            14..=17 => 1 | (1 << 9) | (1 << 10),
            18 => 1,
            _ => 0,
        };
    }
    let phy = local(&flags);
    let channels = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 40, 44, 48, 52];
    let plan = |frequency_mhz, width, center1_mhz| {
        Plan::new(
            Channel {
                frequency_mhz,
                width,
                center1_mhz,
                center2_mhz: 0,
            },
            phy,
            &channels,
            &[],
        )
    };
    // 80MHz with control channel 44 (third subchannel): offs +10 -> ABOVE.
    let Ok(p) = plan(5220, 3, 5210) else {
        return TestResult::Fail("valid 80MHz monitor channel refused");
    };
    let body = p.phy(1);
    if p.primary.number != 44 || body[8] != 44 || body[12] != 0 || body[13] != 2 || body[14] != 4 {
        return TestResult::Fail("80MHz PHY context differs from iwl_mvm_get_ctrl_pos");
    }
    if ctrl_pos(5180, 5210) != 1
        || ctrl_pos(5220, 5210) != 4
        || ctrl_pos(5180, 5250) != 3
        || ctrl_pos(5320, 5250) != 7
        || ctrl_pos(5975, 6125) != 3 | 8
        || ctrl_pos(5180, 5180) != 0
    {
        return TestResult::Fail("iwl_mvm_get_ctrl_pos offsets differ");
    }
    // 5GHz HT40 pairs are fixed: 36 pairs above, 40 below.
    if plan(5180, 2, 5190).is_err() || plan(5200, 2, 5190).is_err() || plan(5200, 2, 5210).is_ok() {
        return TestResult::Fail("5GHz HT40 pairing differs from iwl_get_channel_flags");
    }
    // 2.4GHz: HT40+ up to channel 9, HT40- from channel 5.
    if plan(2412, 2, 2422).is_err() || plan(2412, 2, 2402).is_ok() || plan(2462, 2, 2472).is_ok() {
        return TestResult::Fail("2.4GHz HT40 direction differs from iwl_get_channel_flags");
    }
    // 52 lacks the 80MHz flag; 149 is absent; 80+80 and 320 unsupported.
    if plan(5260, 3, 5250).is_ok()
        || plan(5745, 1, 5745).is_ok()
        || plan(5180, 4, 5210).is_ok()
        || plan(5180, 13, 5210).is_ok()
        || plan(5180, 1, 5190).is_ok()
        || plan(5181, 1, 5181).is_ok()
    {
        return TestResult::Fail("unusable monitor chandef admitted");
    }
    if plan(2437, 0, 2437).map(|p| (p.primary.number, p.width, p.phy(1)[12])) != Ok((6, 0, 1)) {
        return TestResult::Fail("20MHz NOHT 2.4GHz plan wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_wire_channel_plans
);
