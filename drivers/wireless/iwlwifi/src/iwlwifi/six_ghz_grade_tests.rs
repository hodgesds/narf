// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Vectors for the 6 GHz link-grade RSSI adjustment, worked by hand from
//! Linux mld/link.c and mac80211 parse.c / mlme.c; they claim no RF
//! behaviour.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn span(primary: u8, width: u8, center: u8) -> Span {
    Span::new(primary, width, center).expect("valid 6 GHz span")
}

/// HE Operation with the 6 GHz Operation Information (no VHT/co-hosted
/// fields) and the given control byte.
fn he_operation(control: u8, primary: u8, ccfs0: u8) -> [u8; 14] {
    [
        255, 12, 36, 0x00, 0x00, 0x02, 0x00, 0xff, 0xff, primary, control, ccfs0, 0, 0,
    ]
}

/// link.c iwl_mld_get_dup_beacon_rssi_adjust: 3 dB per doubling of the
/// used width, only with IEEE80211_HE_6GHZ_OPER_CTRL_DUP_BEACON.
fn smoke_iwl_mld_6ghz_dup_beacon_rssi_adjust() -> TestResult {
    let used = span(1, 2, 7);
    let dup = he_operation(0x04 | 2, 1, 7);
    let plain = he_operation(2, 1, 7);
    if dup_beacon_adjust(&dup, used) != 6
        || dup_beacon_adjust(&dup, span(1, 0, 1)) != 0
        || dup_beacon_adjust(&dup, span(1, 3, 15)) != 9
        || dup_beacon_adjust(&plain, used) != 0
        || rssi_adjust(&dup, used, used, false) != 6
    {
        return TestResult::Fail("duplicated-beacon adjustment");
    }
    // No TPE and no duplicated beacon: the 4 dB default.
    if rssi_adjust(&plain, used, used, false) != 4 || rssi_adjust(&[], used, used, true) != 4 {
        return TestResult::Fail("default 6 GHz adjustment");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_6ghz_dup_beacon_rssi_adjust
);

/// link.c iwl_mld_get_psd_eirp_rssi_adjust on an 80 MHz link: PSD
/// 10 dBm/MHz everywhere and local EIRP 18/21/24 dBm give a 10 dBm primary
/// 20 MHz floor and min(23, 24, 10 + 6) = 16 dBm at 80 MHz.
fn smoke_iwl_mld_6ghz_psd_eirp_rssi_adjust() -> TestResult {
    let used = span(1, 2, 7);
    // Local PSD (interpretation 1), count 3 -> N = 4 half-dB entries.
    let psd = [195, 5, 0x0b, 20, 20, 20, 20];
    // Local EIRP (interpretation 0), count 2 -> 20/40/80 MHz entries.
    let eirp = [195, 4, 0x02, 36, 42, 48];
    let ies = [&psd[..], &eirp[..]].concat();
    if rssi_adjust(&ies, used, used, false) != 6 {
        return TestResult::Fail("PSD/EIRP adjustment at 80 MHz");
    }
    // PSD 12 dBm/MHz alone: the VLP 14 dBm ceiling bounds the 80 MHz
    // power (14 - 12 = 2); the 23 dBm class allows 12 + 6 (adjust 6).
    let psd = [195, 5, 0x0b, 24, 24, 24, 24];
    let mut tpe = Tpe::parse(&psd);
    tpe.rearrange(used, used);
    if psd_eirp_adjust(&tpe, used, true) != 2 || psd_eirp_adjust(&tpe, used, false) != 6 {
        return TestResult::Fail("VLP/standard AP power ceiling");
    }
    // An absent TPE grades nothing and falls back to the default.
    if psd_eirp_adjust(&Tpe::default(), used, false) != 0 {
        return TestResult::Fail("absent TPE adjusted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_6ghz_psd_eirp_rssi_adjust
);

/// mlme.c ieee80211_rearrange_tpe_psd: a 160 MHz AP whose HE channel is
/// the upper 80 MHz carries N = 4 entries for that HE channel, then K = 4
/// for the rest; the used 80 MHz channel takes the N entries and the full
/// 160 MHz channel takes K then N in frequency order.
fn smoke_iwl_mld_6ghz_tpe_psd_rearrange() -> TestResult {
    let ap = span(17, 3, 15);
    let psd = [195, 10, 0x0b, 10, 11, 12, 13, 4, 20, 21, 22, 23];
    let mut narrow = Tpe::parse(&psd);
    narrow.rearrange(ap, span(17, 2, 23));
    if narrow.psd_local.power[..4] != [10, 11, 12, 13]
        || narrow.psd_local.power[4] != 127
        || narrow.psd_local.count != 4
    {
        return TestResult::Fail("used 80 MHz PSD subset");
    }
    let mut full = Tpe::parse(&psd);
    full.rearrange(ap, ap);
    if full.psd_local.power[..8] != [20, 21, 22, 23, 10, 11, 12, 13] || full.psd_local.count != 8 {
        return TestResult::Fail("full 160 MHz PSD order");
    }
    // A count-zero PSD applies one value everywhere and is not reordered.
    let mut flat = Tpe::parse(&[195, 2, 0x08, 30]);
    flat.rearrange(ap, span(17, 2, 23));
    if flat.psd_local.power[..4] != [30; 4] || flat.psd_local.count != 4 {
        return TestResult::Fail("count-zero PSD");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_6ghz_tpe_psd_rearrange
);
