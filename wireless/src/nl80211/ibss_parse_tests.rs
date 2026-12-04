// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `nl80211_join_ibss` attribute contract (cfg80211 validation order).
use super::*;

fn stub() -> InterfaceStub {
    InterfaceStub {
        name: "wlan-ibss-parse",
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    }
}

fn smoke_nl80211_join_ibss_parse_contract() -> TestResult {
    let iface = stub();
    let freq = 2437u32.to_ne_bytes();
    let base: Vec<(u16, &[u8])> =
        alloc::vec![(3, &[1, 0, 0, 0][..]), (52, &b"adhoc"[..]), (38, &freq[..])];
    let Ok(params) = ibss::parse_for_test(&base, &iface) else {
        return TestResult::Fail("minimal JOIN_IBSS refused");
    };
    if params.beacon_interval != 100
        || params.basic_rates != alloc::vec![2, 4, 11, 22]
        || params.channel_width != 0
        || params.bssid.is_some()
        || params.privacy
    {
        return TestResult::Fail("JOIN_IBSS defaults differ from cfg80211");
    }
    let mut no_ssid = base.clone();
    no_ssid.retain(|(kind, _)| *kind != 52);
    if ibss::parse_for_test(&no_ssid, &iface) != Err(EINVAL) {
        return TestResult::Fail("missing SSID accepted");
    }
    let short = 5u32.to_ne_bytes();
    let mut interval = base.clone();
    interval.push((12, &short[..]));
    if ibss::parse_for_test(&interval, &iface) != Err(EINVAL) {
        return TestResult::Fail("beacon interval 5 accepted");
    }
    let ht20 = 1u32.to_ne_bytes();
    let mut ht = base.clone();
    ht.push((39, &ht20[..]));
    if ibss::parse_for_test(&ht, &iface) != Err(EINVAL) {
        return TestResult::Fail("HT20 accepted without NL80211_FEATURE_HT_IBSS");
    }
    let mut group = base.clone();
    group.push((6, &[1, 2, 3, 4, 5, 6][..]));
    if ibss::parse_for_test(&group, &iface) != Err(EINVAL) {
        return TestResult::Fail("multicast BSSID accepted");
    }
    let mut rates = base.clone();
    rates.push((36, &[12, 24][..]));
    if ibss::parse_for_test(&rates, &iface).map(|p| p.basic_rates) != Ok(alloc::vec![12, 24]) {
        return TestResult::Fail("explicit basic rates");
    }
    let mut bad_rate = base.clone();
    bad_rate.push((36, &[13][..]));
    if ibss::parse_for_test(&bad_rate, &iface) != Err(EINVAL) {
        return TestResult::Fail("unknown basic rate accepted");
    }
    let mut wep = base.clone();
    wep.push((70, &[][..]));
    wep.push((81, &[0, 0, 0, 0][..]));
    if ibss::parse_for_test(&wep, &iface) != Err(EINVAL) {
        return TestResult::Fail("static WEP keys accepted");
    }
    let mut unknown = base.clone();
    unknown.push((99, &[][..]));
    if ibss::parse_for_test(&unknown, &iface) != Err(EOPNOTSUPP) {
        return TestResult::Fail("unknown attribute accepted");
    }
    let mut fixed = base;
    fixed.push((60, &[][..]));
    fixed.push((6, &[2, 1, 1, 1, 1, 1][..]));
    match ibss::parse_for_test(&fixed, &iface) {
        Ok(p) if p.channel_fixed && p.bssid == Some([2, 1, 1, 1, 1, 1]) => TestResult::Pass,
        _ => TestResult::Fail("fixed channel/BSSID"),
    }
}
kernel_test_in!("wireless/ibss", smoke_nl80211_join_ibss_parse_contract);
