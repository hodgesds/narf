// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn frame(radiotap: &[u8]) -> Vec<u8> {
    let mut out = radiotap.to_vec();
    let mut mgmt = [0u8; 24];
    mgmt[0] = 0xd0;
    out.extend_from_slice(&mgmt);
    out
}

/// Default and injected legacy rates against iwl_*_get_lowest_rate and
/// the CCK/OFDM rate_n_flags encoding, with the start management antenna.
fn smoke_iwl_monitor_inject_legacy_rates() -> TestResult {
    let two = Injector {
        width_mhz: 20,
        two_ghz: true,
        tx_chains: 3,
        rates_version: 3,
    };
    let five = Injector {
        two_ghz: false,
        ..two
    };
    // No radiotap rate: 1Mbps CCK (2.4GHz) / 6Mbps OFDM (5GHz), antenna B.
    let plain = frame(&[0, 0, 8, 0, 0, 0, 0, 0]);
    if two.prepare(&plain).map(|p| (p.0, p.1, p.2)) != Some((8..32, 24, 2 << 14))
        || five.prepare(&plain).map(|p| p.2) != Some((1 << 8) | (2 << 14))
    {
        return TestResult::Fail("default monitor injection rate differs from Linux");
    }
    // RATE 11Mbps (22) and 54Mbps (108); 5.5Mbps is CCK-only on 5GHz.
    let rate = |value: u8| frame(&[0, 0, 9, 0, 4, 0, 0, 0, value]);
    if two.prepare(&rate(22)).map(|p| p.2) != Some(3 | (2 << 14))
        || five.prepare(&rate(108)).map(|p| p.2) != Some((1 << 8) | 7 | (2 << 14))
        || five.prepare(&rate(11)).map(|p| p.2) != Some((1 << 8) | (2 << 14))
    {
        return TestResult::Fail("injected legacy rate encoding differs");
    }
    // ANTENNA 0 selects chain A explicitly.
    let antenna = frame(&[0, 0, 9, 0, 0, 8, 0, 0, 0]);
    if two.prepare(&antenna).map(|p| p.2) != Some(1 << 14)
        || management_antenna(1) != 0
        || management_antenna(2) != 1
        || legacy_index(108, true) != Some(11)
        || legacy_index(2, false).is_some()
    {
        return TestResult::Fail("injection antenna selection differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_inject_legacy_rates
);

/// HT/VHT injected rates, the v2 NSS position and the chandef width bound.
fn smoke_iwl_monitor_inject_ht_vht_rates() -> TestResult {
    let mvm = Injector {
        width_mhz: 80,
        two_ghz: false,
        tx_chains: 3,
        rates_version: 2,
    };
    let mld = Injector {
        rates_version: 3,
        ..mvm
    };
    // MCS 9 (2 streams), 40MHz, SGI, LDPC.
    let ht = frame(&[0, 0, 11, 0, 0, 0, 8, 0, 0x17, 0x01 | 0x04 | 0x10, 9]);
    let expected = (2 << 8) | 1 | (1 << 20) | (1 << 11) | (1 << 16) | (2 << 14);
    if mld.prepare(&ht).map(|p| p.2) != Some(expected | (1 << 5))
        || mvm.prepare(&ht).map(|p| p.2) != Some(expected | (1 << 4))
    {
        return TestResult::Fail("injected HT rate encoding differs");
    }
    // VHT MCS 7 NSS1 at 80MHz, then NSS2.
    let mut vht = frame(&[
        0,
        0,
        20,
        0,
        0,
        0,
        0x20,
        0,
        0x40,
        0,
        0,
        4,
        (7 << 4) | 1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    if mld.prepare(&vht).map(|p| p.2) != Some((3 << 8) | 7 | (2 << 11) | (2 << 14)) {
        return TestResult::Fail("injected VHT NSS1 rate encoding differs");
    }
    vht[12] = (7 << 4) | 2;
    if mld.prepare(&vht).map(|p| p.2) != Some((3 << 8) | 7 | (1 << 5) | (2 << 11) | (2 << 14)) {
        return TestResult::Fail("injected VHT NSS2 rate encoding differs");
    }
    let narrow = Injector {
        width_mhz: 40,
        ..mld
    };
    if narrow.prepare(&vht).is_some() {
        return TestResult::Fail("80MHz injected rate admitted on a 40MHz monitor");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/monitor",
    smoke_iwl_monitor_inject_ht_vht_rates
);
