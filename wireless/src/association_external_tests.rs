// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SecurityMode::External`: an external supplicant's RSNA through the
//! shared plan (mac80211 `ieee80211_mgd_assoc` with `req->ie` and
//! `req->crypto`, `ieee80211_send_assoc`).
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const AP: [u8; 6] = [2, 0, 0, 0, 0, 2];

fn rsne(akm: u8, mfpc: bool) -> Vec<u8> {
    let mut ie = RsnIe::wpa2_psk_ccmp();
    ie.akms = vec![Suite::standard(akm)];
    if mfpc {
        ie.rsn_capabilities |= rsn::RSN_CAP_MFP_CAPABLE;
    }
    ie.encode_body()
}

fn protected_bss() -> Bss {
    protected_bss_with(1)
}

/// A protected BSS whose RSNE offers `akm` (1 802.1X, 2 PSK).
fn protected_bss_with(akm: u8) -> Bss {
    let mut ies = vec![0, 4, b'n', b'a', b'r', b'f', 1, 4, 0x82, 0x84, 0x8b, 0x96];
    let body = rsne(akm, true);
    ies.extend_from_slice(&[48, body.len() as u8]);
    ies.extend_from_slice(&body);
    Bss {
        bssid: AP,
        ssid: b"narf".to_vec(),
        channel: 1,
        band: None,
        signal_dbm: None,
        capability: 1 | 0x10,
        beacon_interval: 100,
        information_elements: ies,
    }
}

fn smoke_shared_join_external_rsna_goes_out_as_given() -> TestResult {
    let ciphers = rsn::Ciphers::LEGACY;
    let options = JoinOptions::default().with_ciphers(ciphers);
    let mode = SecurityMode::External {
        mfp: true,
        privacy: true,
    };
    let Ok(mut plan) =
        JoinPlan::prepare_with_options(&protected_bss(), OWN, b"narf", mode, None, options)
    else {
        return TestResult::Fail("external RSNA refused on a protected BSS");
    };
    if !plan.pmf() || plan.akm().is_some() || plan.rsn_body().is_some() || plan.ciphers() != ciphers
    {
        return TestResult::Fail("external plan negotiated its own RSNA");
    }
    // 802.1X RSNE, RSNXE and an MDE, exactly as the supplicant sent them.
    let station = rsne(1, true);
    let mut elements = vec![48, station.len() as u8];
    elements.extend_from_slice(&station);
    elements.extend_from_slice(&[244, 1, 0x20, 54, 3, 0x12, 0x34, 0x01]);
    if plan.append_sme_ies(&elements).is_err() {
        return TestResult::Fail("supplicant RSNE/RSNXE/MDE refused");
    }
    if plan.start_authentication().is_err() {
        return TestResult::Fail("external plan refused authentication");
    }
    let mut response = management(0xb0, AP, OWN);
    response[16..22].copy_from_slice(&AP);
    response.extend_from_slice(&[0, 0, 2, 0, 0, 0]);
    let assoc = plan
        .authentication_response(&response)
        .ok()
        .flatten()
        .map(<[u8]>::to_vec);
    let Some(assoc) = assoc else {
        return TestResult::Fail("external plan built no association request");
    };
    if u16::from_le_bytes([assoc[24], assoc[25]]) & 0x10 == 0
        || !assoc
            .windows(elements.len())
            .any(|w| w == elements.as_slice())
        || assoc.iter().filter(|&&b| b == 48).count() == 0
    {
        return TestResult::Fail("Privacy or the supplicant's elements missing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/association",
    smoke_shared_join_external_rsna_goes_out_as_given
);

fn smoke_shared_join_external_rsna_admission() -> TestResult {
    let mode = SecurityMode::External {
        mfp: false,
        privacy: true,
    };
    let mut open = protected_bss();
    open.capability = 1;
    open.information_elements.truncate(12);
    if JoinPlan::prepare(&open, OWN, b"narf", mode).is_ok() {
        return TestResult::Fail("external RSNA admitted on an open BSS");
    }
    let Ok(mut plan) = JoinPlan::prepare(&protected_bss(), OWN, b"narf", mode) else {
        return TestResult::Fail("external RSNA refused");
    };
    if plan.pmf() {
        return TestResult::Fail("MFP without NL80211_ATTR_USE_MFP");
    }
    // WEP (NL80211_ATTR_PRIVACY without an RSNE) carries no security
    // element; the owner decides what it admits.
    let Ok(mut wep) = JoinPlan::prepare(&protected_bss(), OWN, b"narf", mode) else {
        return TestResult::Fail("external RSNA refused");
    };
    if wep.append_sme_ies(&[127, 2, 0, 0]).is_err() {
        return TestResult::Fail("external SME elements without an RSNE refused");
    }
    if validate_sme_ies_for(&[221, 6, 0, 0x50, 0xf2, 1, 1, 0], SmeRsna::Wpa2Psk).is_ok() {
        return TestResult::Fail("WPA element admitted for an in-driver PSK owner");
    }
    let station = rsne(1, false);
    let mut twice = vec![48, station.len() as u8];
    twice.extend_from_slice(&station);
    twice.extend_from_slice(&twice.clone());
    if plan.append_sme_ies(&twice).is_ok() {
        return TestResult::Fail("duplicate supplicant RSNE admitted");
    }
    if validate_sme_ies_for(&[54, 3, 1, 2, 3], SmeRsna::Wpa2Psk).is_ok() {
        return TestResult::Fail("MDE admitted for an in-driver PSK owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/association",
    smoke_shared_join_external_rsna_admission
);

/// WEP and WPA (TKIP) through an external supplicant: a Privacy BSS without
/// an RSNE is joinable, the request carries the supplicant's WPA element (or
/// none) as given, and the plan holds no RSNE of its own.
fn smoke_shared_join_external_wep_and_wpa() -> TestResult {
    let mut wep = protected_bss();
    wep.information_elements.truncate(12);
    let mode = SecurityMode::External {
        mfp: false,
        privacy: true,
    };
    let Ok(mut plan) = JoinPlan::prepare(&wep, OWN, b"narf", mode) else {
        return TestResult::Fail("external join refused on a WEP BSS");
    };
    if plan.rsn_body().is_some() || plan.append_sme_ies(&[127, 1, 0]).is_err() {
        return TestResult::Fail("WEP external join elements");
    }
    // WPA IE: version 1, TKIP group, one TKIP pairwise, AKM 802.1X.
    let wpa = [
        221, 22, 0, 0x50, 0xf2, 1, 1, 0, 0, 0x50, 0xf2, 2, 1, 0, 0, 0x50, 0xf2, 2, 1, 0, 0, 0x50,
        0xf2, 1,
    ];
    let mut wpa_bss = protected_bss();
    wpa_bss.information_elements.truncate(12);
    wpa_bss.information_elements.extend_from_slice(&wpa);
    let Ok(mut plan) = JoinPlan::prepare(&wpa_bss, OWN, b"narf", mode) else {
        return TestResult::Fail("external join refused on a WPA BSS");
    };
    if plan.append_sme_ies(&wpa).is_err() {
        return TestResult::Fail("supplicant WPA element refused");
    }
    if plan.start_authentication().is_err() {
        return TestResult::Fail("external WPA plan refused authentication");
    }
    let mut response = management(0xb0, AP, OWN);
    response[16..22].copy_from_slice(&AP);
    response.extend_from_slice(&[0, 0, 2, 0, 0, 0]);
    let Some(assoc) = plan
        .authentication_response(&response)
        .ok()
        .flatten()
        .map(<[u8]>::to_vec)
    else {
        return TestResult::Fail("external WPA plan built no association request");
    };
    if u16::from_le_bytes([assoc[24], assoc[25]]) & 0x10 == 0
        || !assoc.windows(wpa.len()).any(|w| w == wpa.as_slice())
        || assoc
            .windows(2)
            .any(|w| w[0] == 48 && usize::from(w[1]) == 20)
    {
        return TestResult::Fail("WPA request: Privacy, element or a stray RSNE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/association",
    smoke_shared_join_external_wep_and_wpa
);

/// Userspace MLME: an externally authenticated plan (Open or External)
/// skips its own authentication and returns the association request; the
/// in-driver PSK/SAE plans keep theirs, and the phase is enforced.
fn smoke_shared_join_external_authentication() -> TestResult {
    let mode = SecurityMode::External {
        mfp: false,
        privacy: true,
    };
    let Ok(mut plan) = JoinPlan::prepare(&protected_bss(), OWN, b"narf", mode) else {
        return TestResult::Fail("external plan refused");
    };
    let station = rsne(8, true);
    let mut elements = vec![48, station.len() as u8];
    elements.extend_from_slice(&station);
    if plan.append_sme_ies(&elements).is_err() {
        return TestResult::Fail("supplicant SAE RSNE refused");
    }
    let Ok(assoc) = plan.authenticated_externally().map(<[u8]>::to_vec) else {
        return TestResult::Fail("external authentication refused");
    };
    if assoc.first() != Some(&0x00)
        || !assoc
            .windows(elements.len())
            .any(|w| w == elements.as_slice())
        || plan.phase() != Phase::AwaitAssociation
    {
        return TestResult::Fail("association request after external authentication");
    }
    if plan.authenticated_externally().is_ok() || plan.start_authentication().is_ok() {
        return TestResult::Fail("external authentication outside the prepared phase");
    }
    // A WPA2-PSK plan needs a BSS offering AKM 2 (protected_bss is 802.1X).
    let Ok(mut psk) =
        JoinPlan::prepare(&protected_bss_with(2), OWN, b"narf", SecurityMode::Wpa2Psk)
    else {
        return TestResult::Fail("PSK plan refused");
    };
    if psk.authenticated_externally() != Err(Error::UnsupportedSecurity) {
        return TestResult::Fail("in-driver PSK plan skipped its authentication");
    }
    let mut open = protected_bss();
    open.capability = 1;
    open.information_elements.truncate(12);
    let Ok(mut open) = JoinPlan::prepare(&open, OWN, b"narf", SecurityMode::Open) else {
        return TestResult::Fail("open plan refused");
    };
    if open.authenticated_externally().is_err() {
        return TestResult::Fail("open plan refused external authentication");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/association",
    smoke_shared_join_external_authentication
);

/// The open WPS enrollee association through the shared plan: External
/// with `privacy: false` joins an open BSS, sends no Privacy capability
/// and carries the supplicant's WPS element as given; the same mode on
/// a protected BSS, and a protected external mode on an open BSS, are
/// refused.
fn smoke_shared_join_external_open_wps_enrollee() -> TestResult {
    let mut open = protected_bss();
    open.capability = 1;
    open.information_elements.truncate(12);
    let mode = SecurityMode::External {
        mfp: false,
        privacy: false,
    };
    let Ok(mut plan) = JoinPlan::prepare(&open, OWN, b"narf", mode) else {
        return TestResult::Fail("open external (WPS enrollee) plan refused");
    };
    if plan.pmf() || plan.akm().is_some() || plan.rsn_body().is_some() {
        return TestResult::Fail("open external plan negotiated security");
    }
    // WPS element (221 / 00:50:f2 / 4), Version + Request Type enrollee,
    // as hostap builds it; carried opaquely.
    let wps = [
        221, 14, 0x00, 0x50, 0xf2, 4, 0x10, 0x4a, 0x00, 0x01, 0x20, 0x10, 0x3a, 0x00, 0x01, 0x01,
    ];
    if plan.append_sme_ies(&wps).is_err() {
        return TestResult::Fail("WPS element refused by the open external plan");
    }
    if plan.start_authentication().is_err() {
        return TestResult::Fail("open external plan refused authentication");
    }
    let mut response = management(0xb0, AP, OWN);
    response[16..22].copy_from_slice(&AP);
    response.extend_from_slice(&[0, 0, 2, 0, 0, 0]);
    let Some(assoc) = plan
        .authentication_response(&response)
        .ok()
        .flatten()
        .map(<[u8]>::to_vec)
    else {
        return TestResult::Fail("open external plan built no association request");
    };
    if u16::from_le_bytes([assoc[24], assoc[25]]) & 0x10 != 0
        || !assoc.windows(wps.len()).any(|w| w == wps.as_slice())
    {
        return TestResult::Fail("open external request: Privacy set or WPS element lost");
    }
    if JoinPlan::prepare(&protected_bss(), OWN, b"narf", mode).is_ok() {
        return TestResult::Fail("open external plan admitted on a protected BSS");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/association",
    smoke_shared_join_external_open_wps_enrollee
);
