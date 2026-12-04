// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// cfg80211's rates for known points (`iw` prints these as Mb/s), and
/// `None` for every out-of-table index instead of a panic.
fn smoke_rate_cfg80211_bitrates_and_bounds() -> TestResult {
    let known = [
        (ht_bitrate_100kbps(7, 1, 20, false), 650),
        (ht_bitrate_100kbps(7, 1, 20, true), 722),
        (ht_bitrate_100kbps(7, 2, 40, true), 3000),
        (vht_bitrate_100kbps(9, 2, 80, true), 8667),
        (vht_bitrate_100kbps(0, 1, 20, false), 65),
        (he_bitrate_100kbps(11, 2, 0, 80, None), 12009),
        (he_bitrate_100kbps(0, 1, 2, 20, None), 73),
        (he_bitrate_100kbps(11, 1, 0, 0, Some(2)), 500),
    ];
    for (got, want) in known {
        if got != Some(want) {
            return TestResult::Fail("bitrate differs from cfg80211_calculate_bitrate");
        }
    }
    if ht_bitrate_100kbps(8, 1, 20, false).is_some()
        || ht_bitrate_100kbps(0, 0, 20, false).is_some()
        || ht_bitrate_100kbps(0, 1, 80, false).is_some()
        || vht_bitrate_100kbps(10, 1, 20, false).is_some()
        || vht_bitrate_100kbps(0, 9, 20, false).is_some()
        || he_bitrate_100kbps(12, 1, 0, 20, None).is_some()
        || he_bitrate_100kbps(0, 1, 3, 20, None).is_some()
        || he_bitrate_100kbps(0, 1, 0, 20, Some(7)).is_some()
    {
        return TestResult::Fail("out-of-table rate index produced a bitrate");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/rate", smoke_rate_cfg80211_bitrates_and_bounds);

/// mac80211 `sta_estimate_expected_throughput` (airtime.c tables) for
/// legacy, HT, VHT and HE rates; RU and out-of-table rates give no estimate.
fn smoke_rate_expected_throughput_mac80211_airtime() -> TestResult {
    let rate = |bitrate: u32| crate::RateInfo {
        bitrate_100kbps: bitrate,
        width_mhz: 20,
        ..Default::default()
    };
    let ht = |mcs: u8, width: u16, sgi: bool| crate::RateInfo {
        ht_mcs: Some(mcs),
        width_mhz: width,
        short_gi: sgi,
        ..Default::default()
    };
    let vht = |mcs: u8, nss: u8, width: u16, sgi: bool| crate::RateInfo {
        vht_mcs: Some((mcs, nss)),
        width_mhz: width,
        short_gi: sgi,
        ..Default::default()
    };
    let he = |mcs: u8, nss: u8, gi: u8, width: u16| crate::RateInfo {
        he_mcs: Some((mcs, nss, gi)),
        width_mhz: width,
        ..Default::default()
    };
    // Reference values from the airtime.c macros (C integer arithmetic).
    let known = [
        (expected_throughput_kbps(&rate(540), false), Some(40264)),
        (expected_throughput_kbps(&rate(10), true), Some(896)),
        (expected_throughput_kbps(&rate(10), false), None),
        (
            expected_throughput_kbps(&ht(7, 20, false), true),
            Some(58576),
        ),
        (
            expected_throughput_kbps(&ht(15, 40, true), false),
            Some(262536),
        ),
        (
            expected_throughput_kbps(&vht(9, 2, 80, true), false),
            Some(695352),
        ),
        (
            expected_throughput_kbps(&vht(0, 1, 20, false), false),
            Some(5880),
        ),
        (
            expected_throughput_kbps(&he(11, 2, 0, 80), false),
            Some(1002200),
        ),
        (
            expected_throughput_kbps(&he(7, 2, 1, 160), false),
            Some(1122800),
        ),
        (expected_throughput_kbps(&vht(9, 5, 80, false), false), None),
        (expected_throughput_kbps(&he(12, 1, 0, 20), false), None),
        (
            expected_throughput_kbps(
                &crate::RateInfo {
                    he_ru_alloc: Some(2),
                    ..he(7, 1, 0, 20)
                },
                false,
            ),
            None,
        ),
    ];
    if known.iter().any(|(got, want)| got != want) {
        return TestResult::Fail("expected throughput differs from mac80211's estimate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/rate",
    smoke_rate_expected_throughput_mac80211_airtime
);
