// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

use super::*;
use crate::mt7921::firmware_transport::{NicCapabilities, PhyCapabilities, RadioInfo, Report};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::reg::{RegFlags, RegRule, RegulatoryDomain};
const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const AP: [u8; 6] = [2, 0, 0, 0, 0, 2];

/// WMM Parameter element (subtype 1), copied from
/// `wmm_tests::PARAMETERS` (that module is private to
/// `firmware_transport_tests`). The WMM Information element
/// (`wmm::INFORMATION`, subtype 0) does NOT engage the native
/// path: `wmm::Parameters::parse` returns `None` for an
/// Information-only stream, so `prepare_native` sees
/// `wmm_present == false` and builds the plan with no local PHY —
/// no HT profile. A real AP beacon carries the Parameter element.
const WMM_PARAMETERS: [u8; 26] = [
    221, 24, 0, 0x50, 0xf2, 2, 1, 1, 0x81, 0, 0x62, 0x32, 47, 0, 0x03, 0xa4, 0, 0, 0x42, 0x43, 94,
    0, 0x27, 0xa4, 0, 0,
];
fn bss(wpa2: bool) -> ScanBss {
    let mut information_elements = vec![
        0, 4, b'n', b'a', b'r', b'f', 1, 4, 0x82, 0x84, 0x8b, 0x96, 3, 1, 6,
    ];
    if wpa2 {
        let rsn = RsnIe::wpa2_psk_ccmp().encode_body();
        information_elements.extend_from_slice(&[48, rsn.len() as u8]);
        information_elements.extend_from_slice(&rsn);
    }
    ScanBss {
        bssid: AP,
        ssid: b"narf".to_vec(),
        channel: 6,
        band: None,
        signal_dbm: Some(-50),
        capability: if wpa2 { 0x11 } else { 1 },
        beacon_interval: 100,
        information_elements,
    }
}
fn reply(subtype: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = management(subtype, AP, OWN);
    frame[16..22].copy_from_slice(&AP);
    frame.extend_from_slice(body);
    frame
}
fn mt76_join_plan_encodes_rates_and_exact_wpa2_rsn() -> TestResult {
    let mut plan = JoinPlan::prepare(
        &bss(true),
        OWN,
        b"narf",
        Security::Wpa2Psk { psk: [0x55; 32] },
    )
    .unwrap();
    if plan.peer_record(42, true) != Err(Error::Busy) {
        return TestResult::Fail("station marked associated before AP response");
    }
    let initial = plan.peer_record(0, false).unwrap();
    if initial[16] != 2 || initial[64] != 0 || initial[18..20] != [0, 0] {
        return TestResult::Fail("initial firmware peer differs from Linux sta_add NONE state");
    }
    let auth = plan.start_authentication().unwrap().to_vec();
    if auth.len() != 30
        || auth[24..] != [0, 0, 1, 0, 0, 0]
        || auth[4..10] != AP
        || auth[10..16] != OWN
    {
        return TestResult::Fail("open auth frame");
    }
    let assoc = plan
        .authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0]))
        .unwrap()
        .unwrap();
    if assoc[..2] != [0, 0]
        || assoc[24..28] != [0x11, 0, 5, 0]
        || assoc[28..40] != [0, 4, b'n', b'a', b'r', b'f', 1, 4, 0x82, 0x84, 0x8b, 0x96]
    {
        return TestResult::Fail("association missing SSID/rates/privacy");
    }
    if assoc[40] != 48 || RsnIe::decode_body(&assoc[42..]) != Some(RsnIe::wpa2_psk_ccmp()) {
        return TestResult::Fail("RSN negotiation differs from exact PSK/CCMP profile");
    }
    if plan.association_response(&reply(
        0x10,
        &[0x11, 0, 0, 0, 42, 0xc0, 1, 4, 0x82, 0x84, 0x8b, 0x96],
    )) != Ok(Some(42))
        || plan.phase() != (Phase::Associated { aid: 42 })
    {
        return TestResult::Fail("association response state");
    }
    let record = plan.peer_record(42, true).unwrap();
    if record.len() != 120
        || record[..8] != [0, 1, 5, 0, 1, 0, 0, 0]
        || record[8..16] != [0, 0, 20, 0, 2, 0, 1, 0]
        || record[16] != 2
        || record[64] != 2
        || record[18..20] != [42, 0]
        || record[20..26] != AP
        || record[26..28] != [1, 0]
        || record[68..80] != [13, 0, 52, 0, 1, 1, 3, 0, 0, 0, 0, 0]
        || record[112..120] != [6, 0, 8, 0, 1, 0, 1, 0]
    {
        return TestResult::Fail("station/WTBL layout or firmware enabled-peer state");
    }
    let key = [0xabu8; 16];
    let sec_rec = plan.secure_peer_record(42, &key).unwrap();
    if sec_rec.len() != 164
        || sec_rec[..8] != [0, 1, 6, 0, 1, 0, 0, 0]
        || sec_rec[120..128] != [17, 0, 44, 0, 0, 1, 0, 0]
        || sec_rec[128..132] != [5, 36, 0, 16]
        || sec_rec[132..148] != key
        || sec_rec[16] != 2
        || sec_rec[64] != 2
    {
        return TestResult::Fail("secure_peer_record STA_REC_KEY_V2 layout mismatch");
    }
    for len in [0, 1, 15, 17, 32] {
        if plan.secure_peer_record(42, &vec![0x55; len]).is_ok() {
            return TestResult::Fail("short/long CCMP key silently truncated or zero-padded");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_join_plan_encodes_rates_and_exact_wpa2_rsn
);
fn mt76_join_plan_rejects_downgrades_and_unsupported_basic_rates() -> TestResult {
    if !matches!(
        JoinPlan::prepare(&bss(true), OWN, b"narf", Security::Open),
        Err(Error::UnsupportedSecurity)
    ) || !matches!(
        JoinPlan::prepare(
            &bss(false),
            OWN,
            b"narf",
            Security::Wpa2Psk { psk: [0x55; 32] }
        ),
        Err(Error::UnsupportedSecurity)
    ) || !matches!(
        JoinPlan::prepare(
            &bss(true),
            OWN,
            b"wrong",
            Security::Wpa2Psk { psk: [0x55; 32] }
        ),
        Err(Error::InvalidBss)
    ) {
        return TestResult::Fail("SSID/security downgrade accepted");
    }
    let mut ap = bss(true);
    let mut rsn = RsnIe::wpa2_psk_ccmp();
    rsn.rsn_capabilities |= rsn::RSN_CAP_MFP_REQUIRED;
    ap.information_elements.truncate(15);
    let body = rsn.encode_body();
    ap.information_elements
        .extend_from_slice(&[48, body.len() as u8]);
    ap.information_elements.extend_from_slice(&body);
    if !matches!(
        JoinPlan::prepare(&ap, OWN, b"narf", Security::Wpa2Psk { psk: [0x55; 32] }),
        Err(Error::UnsupportedSecurity)
    ) {
        return TestResult::Fail("mandatory PMF silently ignored");
    }
    let mut ap = bss(false);
    ap.information_elements[8] = 0xff;
    if !matches!(
        JoinPlan::prepare(&ap, OWN, b"narf", Security::Open),
        Err(Error::UnsupportedRates)
    ) {
        return TestResult::Fail("unknown mandatory rate accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_join_plan_rejects_downgrades_and_unsupported_basic_rates
);
fn mt76_join_responses_bind_peer_phase_status_and_aid() -> TestResult {
    let mut plan = JoinPlan::prepare(&bss(false), OWN, b"narf", Security::Open).unwrap();
    plan.start_authentication().unwrap();
    let mut wrong = reply(0xb0, &[0, 0, 2, 0, 0, 0]);
    wrong[10] = 4;
    if plan.authentication_response(&wrong) != Ok(None)
        || plan.phase() != Phase::AwaitAuthentication
    {
        return TestResult::Fail("wrong peer advanced authentication");
    }
    if plan.authentication_response(&reply(0xb0, &[0, 0, 2, 0, 17, 0])) != Err(Error::Rejected(17))
        || plan.phase() != Phase::Failed
    {
        return TestResult::Fail("AP rejection lost");
    }
    if plan.start_authentication() != Err(Error::Busy) {
        return TestResult::Fail("failed join replayed");
    }
    let mut plan = JoinPlan::prepare(&bss(false), OWN, b"narf", Security::Open).unwrap();
    plan.start_authentication().unwrap();
    plan.authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0]))
        .unwrap();
    if plan.association_response(&reply(0x10, &[1, 0, 0, 0, 0, 0xc0])) != Err(Error::Protocol)
        || plan.phase() != Phase::Failed
    {
        return TestResult::Fail("zero AID accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_join_responses_bind_peer_phase_status_and_aid
);
fn mt76_join_truncated_response_and_cancel_cannot_advance() -> TestResult {
    for length in 24..30 {
        let mut plan = JoinPlan::prepare(&bss(false), OWN, b"narf", Security::Open).unwrap();
        plan.start_authentication().unwrap();
        let response = reply(0xb0, &[0, 0, 2, 0, 0, 0]);
        if plan.authentication_response(&response[..length]) != Err(Error::Protocol) {
            return TestResult::Fail("truncated matching auth response");
        }
    }
    let mut plan = JoinPlan::prepare(&bss(false), OWN, b"narf", Security::Open).unwrap();
    plan.start_authentication().unwrap();
    plan.cancel();
    if plan.authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0])) != Err(Error::Busy)
        || plan.peer_record(0, false) != Err(Error::Busy)
    {
        return TestResult::Fail("cancelled join resumed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_join_truncated_response_and_cancel_cannot_advance
);
fn mt76_disconnect_record_layout() -> TestResult {
    let disc = disconnect_record(AP);
    if disc.len() != 40
        || disc[..8] != [0, 1, 2, 0, 1, 0, 0, 0]
        || disc[8..16] != [0, 0, 20, 0, 2, 0, 1, 0]
        || disc[16] != 0
        || disc[26..28] != [1, 0]
        || disc[20..26] != AP
        || disc[28..36] != [13, 0, 12, 0, 1, 1, 0, 0]
        || disc[36] != 0
    {
        return TestResult::Fail("disconnect STA_REC wire layout");
    }
    if group_disconnect_record()
        != [
            0, 19, 1, 0, 1, 14, 0, 0, 13, 0, 12, 0, 19, 1, 0, 0, 0, 0, 0, 0,
        ]
    {
        return TestResult::Fail("BMC WTBL reset does not match NULL-station update");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_disconnect_record_layout
);

fn mt76_group_wtbl_and_key_request_match_linux_null_station() -> TestResult {
    let group = group_record(AP, 42).unwrap();
    if group.len() != 60
        || group[..20]
            != [
                0, 19, 1, 0, 1, 14, 0, 0, 13, 0, 52, 0, 19, 1, 3, 0, 0, 0, 0, 0,
            ]
        || group[20..24] != [0, 0, 20, 0]
        || group[24..30] != AP
        || group[30..40] != [14, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        || group[40..52] != [1, 0, 12, 0, 0, 1, 1, 1, 0, 0, 0, 0]
        || group[52..] != [6, 0, 8, 0, 1, 0, 1, 0]
    {
        return TestResult::Fail("VIF/BMC native RX WTBL layout");
    }
    let record = key_record(19, 2, Some(&[0x77; 16])).unwrap();
    if record.len() != 52
        || record[..20]
            != [
                0, 19, 1, 0, 1, 14, 0, 0, 17, 0, 44, 0, 0, 1, 0, 0, 5, 36, 2, 16,
            ]
        || record[20..36] != [0x77; 16]
        || record[36..] != [0; 16]
    {
        return TestResult::Fail("group key MCU request geometry/index/MUAR");
    }
    // mt7921/main.c::mt7921_set_key selects Unified STA_REC_UPDATE;
    // mt76_connac_mcu_sta_key_tlv uses KEY_V2 (17), never MURU (18),
    // and copies enum set_key_cmd: SET_KEY=0, DISABLE_KEY=1.
    let pairwise = key_record(1, 0, Some(&[0x66; 16])).unwrap();
    if pairwise.len() != 52
        || pairwise[..20]
            != [
                0, 1, 1, 0, 1, 0, 0, 0, 17, 0, 44, 0, 0, 1, 0, 0, 5, 36, 0, 16,
            ]
        || pairwise[20..36] != [0x66; 16]
        || pairwise[36..] != [0; 16]
        || key_record(1, 0, None).unwrap() != [0, 1, 1, 0, 1, 0, 0, 0, 17, 0, 8, 0, 1, 0, 0, 0]
        || key_record(19, 0, None).unwrap() != [0, 19, 1, 0, 1, 14, 0, 0, 17, 0, 8, 0, 1, 0, 0, 0]
    {
        return TestResult::Fail("pairwise install or PTK/GTK removal uses wrong native key TLV");
    }
    if key_record(1, 1, Some(&[0; 16])).is_ok()
        || key_record(19, 4, Some(&[0; 16])).is_ok()
        || key_record(19, 0, Some(&[0; 15])).is_ok()
    {
        return TestResult::Fail("invalid CCMP key request accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_group_wtbl_and_key_request_match_linux_null_station
);

fn mt76_sme_ies_bind_security_and_reach_native_assoc_once() -> TestResult {
    let canonical = RsnIe::wpa2_psk_ccmp().encode_body();
    let mut requested = vec![48, canonical.len() as u8];
    requested.extend_from_slice(&canonical);
    let vendor = [221, 5, 0, 1, 2, 3, 4];
    requested.extend_from_slice(&vendor);
    let mut plan =
        JoinPlan::prepare(&bss(true), OWN, b"narf", Security::Wpa2Psk { psk: [7; 32] }).unwrap();
    if plan.append_sme_ies(&requested).is_err() {
        return TestResult::Fail("canonical offload IE rejected");
    }
    plan.start_authentication().unwrap();
    if plan.append_sme_ies(&[]).is_ok() {
        return TestResult::Fail("association elements changed after auth publication");
    }
    let assoc = plan
        .authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0]))
        .unwrap()
        .unwrap();
    if !assoc.ends_with(&vendor) {
        return TestResult::Fail("optional SME IE dropped");
    }
    let mut rsns = 0;
    if ies(&assoc[28..], |id, _| {
        rsns += usize::from(id == 48);
        Ok(())
    })
    .is_err()
        || rsns != 1
    {
        return TestResult::Fail("SME RSNE duplicated rather than negotiated");
    }
    if validate_sme_ies(&requested, false) != Err(Error::UnsupportedSecurity) {
        return TestResult::Fail("RSNE accepted for open connection");
    }
    for bytes in [&[48, 20, 1][..], &[255, 0], &[221, 2, 0, 1], &[0, 1, 0]] {
        if validate_sme_ies(bytes, true) != Err(Error::InvalidBss) {
            return TestResult::Fail("malformed or generated SME IE accepted");
        }
    }
    for bytes in [
        &[244, 1, 0][..],
        &[54, 3, 0, 0, 0],
        &[45, 1, 0],
        &[221, 4, 0, 0x50, 0xf2, 1],
    ] {
        if validate_sme_ies(bytes, true).is_ok() {
            return TestResult::Fail("unsupported security/PHY request silently discarded");
        }
    }
    let mut pmf = RsnIe::wpa2_psk_ccmp();
    pmf.rsn_capabilities = rsn::RSN_CAP_MFP_REQUIRED;
    let mut group = RsnIe::wpa2_psk_ccmp();
    group.group_cipher = Suite::standard(rsn::CIPHER_TKIP);
    let mut cached = RsnIe::wpa2_psk_ccmp();
    cached.pmkids.push([7; 16]);
    for rsn in [RsnIe::wpa3_sae_ccmp(), pmf, group, cached] {
        let body = rsn.encode_body();
        let mut bytes = vec![48, body.len() as u8];
        bytes.extend_from_slice(&body);
        if validate_sme_ies(&bytes, true) != Err(Error::UnsupportedSecurity) {
            return TestResult::Fail("unsupported requested RSNA downgraded");
        }
    }
    let mut duplicate = requested.clone();
    duplicate.extend_from_slice(&requested);
    if validate_sme_ies(&duplicate, true) != Err(Error::InvalidBss) {
        return TestResult::Fail("duplicate RSNE accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_sme_ies_bind_security_and_reach_native_assoc_once
);

fn mt76_all_legacy_basic_rates_encode_native_txd_and_band_records() -> TestResult {
    // Independent literal Linux mt76_rates values: CCK0..3, OFDM hardware codes.
    let hardware = [0u16, 1, 2, 3, 75, 79, 74, 78, 73, 77, 72, 76];
    for (index, (&rate, &expected)) in RATES.iter().zip(hardware.iter()).enumerate() {
        for channel in [6, 36] {
            let mut ap = bss(false);
            ap.channel = channel;
            ap.information_elements = vec![
                0,
                4,
                b'n',
                b'a',
                b'r',
                b'f',
                1,
                1,
                rate | 128,
                3,
                1,
                channel,
            ];
            let result = JoinPlan::prepare(&ap, OWN, b"narf", Security::Open);
            if channel == 36 && index < 4 {
                if !matches!(result, Err(Error::UnsupportedRates)) {
                    return TestResult::Fail("5 GHz accepted mandatory CCK");
                }
                continue;
            }
            let mut plan = match result {
                Ok(plan) => plan,
                Err(_) => return TestResult::Fail("supported basic rate rejected"),
            };
            let selected = plan.management_rate();
            let auth = plan.start_authentication().unwrap();
            let txd = super::super::packet_tx::management(auth, 0x1000, 1, 1, selected).unwrap();
            if u32::from_le_bytes(txd[24..28].try_into().unwrap())
                != 4 | (u32::from(expected) << 16)
            {
                return TestResult::Fail("basic rate did not reach native TXD6");
            }
            let record = plan.peer_record(0, false).unwrap();
            let expected_basic = 1u16 << if channel == 36 { index - 4 } else { index };
            if record[32..34] != expected_basic.to_le_bytes()
                || record[34] != if channel == 36 { 8 } else { 3 }
            {
                return TestResult::Fail("band-local STA PHY/basic rates");
            }
            let record = bss_record(&ap, false).unwrap();
            if record[29] != if channel == 36 { 1 } else { 6 }
                || record[32] != if channel == 36 { 8 } else { 3 }
            {
                return TestResult::Fail("band-specific BSS PHY mode");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_all_legacy_basic_rates_encode_native_txd_and_band_records
);

fn mt76_response_rates_reach_peer_records_and_management_rate() -> TestResult {
    let mut ap = bss(false);
    // Bitmap order places CCK11Mbps before OFDM6Mbps. Both are basic;
    // 12/54Mbps are optional offers that the association response removes.
    ap.information_elements = vec![0, 4, b'n', b'a', b'r', b'f', 1, 4, 0x96, 0x8c, 24, 108];
    let mut plan = JoinPlan::prepare(&ap, OWN, b"narf", Security::Open).unwrap();
    if plan.management_rate().hardware() != 75 {
        return TestResult::Fail("bitmap order selected 11Mbps ahead of actual lower6Mbps");
    }
    let before = plan.peer_record(0, false).unwrap();
    if before[44..46] != [0x48, 0x21] {
        return TestResult::Fail("initial legacy offer differs from literal CONNAC2 rate map");
    }
    plan.start_authentication().unwrap();
    plan.authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0]))
        .unwrap();
    if plan.association_response(&reply(0x10, &[1, 0, 0, 0, 42, 0xc0, 1, 2, 0x96, 0x8c]))
        != Ok(Some(42))
    {
        return TestResult::Fail("supported AP rate downgrade rejected");
    }
    let after = plan.peer_record(42, true).unwrap();
    if after[32..34] != [0x18, 0]
        || after[44..46] != [0x48, 0]
        || plan.management_rate().hardware() != 75
    {
        return TestResult::Fail("firmware peer retained stale scan-time supported/basic rates");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_response_rates_reach_peer_records_and_management_rate
);

fn mt76_uni_station_records_per_link() -> TestResult {
    use crate::mt7925::mcu::{
        MldLink, MldLinks, STA_REC_MLD_TLV_SIZE, STA_REC_PHY, STA_REC_RA, UNI_STA_UPDATE_BOUND,
    };
    let mut plan = JoinPlan::prepare(&bss(false), OWN, b"narf", Security::Open).unwrap();
    // Pre-association add (`mt7925_mac_link_sta_add`, state NONE):
    // BASIC + PHY + RA + STATE_V2 + HDR_TRANS, tlv_num 5. BASIC is
    // CONNECTION_INFRA_AP (the peer of a station vif) with
    // EXTRA_INFO_VER | EXTRA_INFO_NEW; STATE_V2 carries NONE at +4.
    let add = plan.peer_record_uni_on(Link::HOME, 0, false, None).unwrap();
    if add.len() != UNI_STA_UPDATE_BOUND
        || u16::from_le_bytes([add[2], add[3]]) != 5
        || add[12..16] != 0x10002u32.to_le_bytes()
        || add[16] != 2
        || add[26..28] != [3, 0]
        || add[56..58] != [7, 0]
        || add[58..60] != [16, 0]
        || add[60] != 0
        || add[72..80] != [0x2b, 0, 8, 0, 0, 1, 1, 0]
    {
        return TestResult::Fail("UNI pre-association station record wrong");
    }
    // The legacy rates are known before authentication
    // (`ieee80211_mgd_setup_link_sta`): `bss(false)` is 2.4 GHz with
    // 1/2/5.5/11 Mbps all basic, so PHY is HR_DSSS | ERP with basic
    // rates 0x000f and no A-MPDU fields, and RA keeps CCK in bits 0..3.
    if find_tlv(&add, 8, STA_REC_PHY) != Some(&[0x15, 0, 12, 0, 0x0f, 0, 3, 0, 0, 0, 0, 0][..])
        || find_tlv(&add, 8, STA_REC_RA)
            != Some(&[1, 0, 16, 0, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..])
    {
        return TestResult::Fail("UNI pre-association PHY/RA TLVs wrong");
    }
    // Associated add before the AP response is Busy, as for CONNAC2.
    if plan.peer_record_uni_on(Link::HOME, 42, true, None) != Err(Error::Busy) {
        return TestResult::Fail("UNI station record associated before AP response");
    }
    plan.start_authentication().unwrap();
    plan.authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0]))
        .unwrap();
    // The response's Supported Rates must repeat the BSS's basic set
    // (`bss(false)` advertises 1/2/5.5/11): `negotiate_response`
    // refuses any basic rate missing from the negotiated intersection,
    // so the rates-test reply bytes (11/6 Mbps) do not work here.
    if plan.association_response(&reply(
        0x10,
        &[1, 0, 0, 0, 42, 0xc0, 1, 4, 0x82, 0x84, 0x8b, 0x96],
    )) != Ok(Some(42))
    {
        return TestResult::Fail("UNI test association response rejected");
    }
    let mld = MldLinks {
        own_mac: OWN,
        primary: MldLink {
            wcid_idx: 1,
            bss_idx: 0,
        },
        secondary: Some(MldLink {
            wcid_idx: 2,
            bss_idx: 1,
        }),
        eml_cap: 0,
        emlsr: false,
    };
    let assoc = plan
        .peer_record_uni_on(Link::HOME, 42, true, Some(mld))
        .unwrap();
    // + MLD (28) + EHT MLD (16) once the state is ASSOC; no
    // capability TLVs (this plan negotiated no HT).
    if assoc.len() != UNI_STA_UPDATE_BOUND + STA_REC_MLD_TLV_SIZE + 16
        || u16::from_le_bytes([assoc[2], assoc[3]]) != 7
        || assoc[60] != 2
        || assoc[26..28] != [1, 0]
    {
        return TestResult::Fail("UNI associated MLD station record wrong");
    }
    // A non-MLD association still carries STA_REC_MLD (link_num 0)
    // and no EHT MLD.
    let plain = plan.peer_record_uni_on(Link::HOME, 42, true, None).unwrap();
    if plain.len() != UNI_STA_UPDATE_BOUND + STA_REC_MLD_TLV_SIZE
        || u16::from_le_bytes([plain[2], plain[3]]) != 6
        || find_tlv(&plain, 8, 0x20).is_none_or(|mld| mld[4..10] != AP || mld[16] != 0)
        || find_tlv(&plain, 8, 0x21).is_some()
    {
        return TestResult::Fail("UNI associated non-MLD station record wrong");
    }
    // Remove: hdr + REMOVE + MLD_OFF, valid from any phase.
    let remove = plan.sta_remove_uni_on(Link::HOME);
    if remove.len() != 20 || u16::from_le_bytes([remove[2], remove[3]]) != 2 {
        return TestResult::Fail("UNI station remove record wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_uni_station_records_per_link
);

fn mt76_uni_bss_record_per_link() -> TestResult {
    use crate::mt7925::mcu::{
        UniBssHe, UniBssMld, UniBssRlm, UniBssSec, BSS_SEC_MODE_OPEN, RLM_BAND_2G, RLM_BW_20,
        UNI_BSS_UPDATE_BOUND,
    };
    let sec = UniBssSec {
        mode: BSS_SEC_MODE_OPEN,
        status: 1,
        cipher: 0,
    };
    let mld = UniBssMld {
        is_mld: false,
        link_id: 0,
        primary_bss_idx: 0,
        own_mac: OWN,
        eml_enable: false,
    };
    // Disconnected (disable) with no HE: no HE/COLOR/RLM/MBSSID,
    // conn_state 1. Bound minus HE 16, COLOR 8, RLM 16, MBSSID 8.
    let off = bss_record_uni_on(
        Link::HOME,
        &bss(false),
        false,
        false,
        sec,
        mld,
        None,
        None,
        20,
    )
    .unwrap();
    if off.len() != UNI_BSS_UPDATE_BOUND - 48 || off[4 + 12] != 1 {
        return TestResult::Fail("UNI BSS record (disable) wrong");
    }
    // Connected 2.4 GHz: BASIC phymode 6, non-HT 3, basic rate 0x000f.
    let rlm = UniBssRlm {
        control_channel: 6,
        center_chan: 6,
        center_chan2: 0,
        bw: RLM_BW_20,
        tx_streams: 2,
        rx_streams: 2,
        band: RLM_BAND_2G,
    };
    let on = bss_record_uni_on(
        Link::HOME,
        &bss(false),
        true,
        true,
        sec,
        mld,
        Some(UniBssHe {
            pe_duration: 4,
            rts_thres: 1023,
            max_nss_mcs: [0, 0, 0],
            color_enabled: false,
            color: 0,
        }),
        Some(rlm),
        20,
    )
    .unwrap();
    if on.len() != UNI_BSS_UPDATE_BOUND || on[4 + 12] != 0 {
        return TestResult::Fail("UNI BSS record (enable) wrong");
    }
    let qos = |record: &[u8]| {
        let mut tlvs = record.get(4..)?;
        while tlvs.len() >= 4 {
            let tag = u16::from_le_bytes([tlvs[0], tlvs[1]]);
            let len = usize::from(u16::from_le_bytes([tlvs[2], tlvs[3]]));
            if len < 4 {
                return None;
            }
            let body = tlvs.get(4..len)?;
            if tag == 15 {
                return body.first().copied();
            }
            tlvs = &tlvs[len..];
        }
        None
    };
    if qos(&off) != Some(0) || qos(&on) != Some(1) {
        return TestResult::Fail("station BSS QoS must follow the negotiated WMM state");
    }
    // BASIC at 4: phymode 6 at +25, nonht 3 at +28..30, link_idx 0.
    if on[4 + 25] != 6 || u16::from_le_bytes([on[4 + 28], on[4 + 29]]) != 3 {
        return TestResult::Fail("UNI BSS record 2.4 GHz PHY fields wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_uni_bss_record_per_link
);

/// HT Capabilities (45) + HT Operation (61), copied from
/// `ht20_tests::elements` (that module is private to `ht20.rs`).
fn ht_elements(channel: u8) -> Vec<u8> {
    let mut ht = [0; 26];
    ht[0] = 0x77;
    ht[2] = 30;
    ht[3] = 0xff;
    ht[4] = 0xff;
    let mut operation = [0; 22];
    operation[0] = channel;
    operation[1] = 5;
    operation[6] = 0xff;
    let mut bytes = vec![45, 26];
    bytes.extend_from_slice(&ht);
    bytes.extend_from_slice(&[61, 22]);
    bytes.extend_from_slice(&operation);
    bytes
}

/// Walk the TLV stream in `body` starting at `start` (`len` is the
/// total TLV size, header included — the same walk as
/// `vht_tests::record`).
fn find_tlv(body: &[u8], start: usize, tag: u16) -> Option<&[u8]> {
    let mut offset = start;
    while let Some(header) = body.get(offset..offset + 4) {
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if len < 4 {
            return None;
        }
        let tlv = body.get(offset..offset + len)?;
        if header[..2] == tag.to_le_bytes() {
            return Some(tlv);
        }
        offset += len;
    }
    None
}

/// 7925 RadioInfo fixture, mirroring `eht_tests::info7925` (that
/// module is private to `firmware_transport_tests.rs`).
fn info7925(streams: u8) -> RadioInfo {
    RadioInfo {
        chip_id: 0x7925,
        firmware: Report {
            version: [0; 10],
            build_date: [0; 15],
            patch_already_loaded: false,
            bytes_transferred: 0,
        },
        capabilities: NicCapabilities {
            mac: [2, 0, 0xde, 0xad, 0xbe, 0xef],
            phy: PhyCapabilities {
                ht: true,
                vht: true,
                he: true,
                max_bandwidth: 3,
                spatial_streams: streams,
                bands: 3,
                tx_ldpc: true,
                rx_ldpc: true,
                tx_stbc: true,
                rx_stbc: true,
            },
            has_6ghz: true,
            chip_capabilities: 0,
        },
        hardware_type: 0,
        world_limit_commands: 0,
        channel_configuration: None,
    }
}

/// 2.4 GHz regulatory domain (US, 2402-2472 @ 20 MHz), copied from
/// `active_scan_tests::policy` (that module is private to
/// `firmware_transport_tests.rs`).
fn domain_24ghz() -> RegulatoryDomain {
    RegulatoryDomain {
        country_code: *b"US",
        rules: vec![RegRule {
            freq_start_mhz: 2402,
            freq_end_mhz: 2472,
            max_bandwidth_mhz: 20,
            max_power_dbm: 17,
            flags: RegFlags::empty(),
            dfs_cac_ms: 0,
        }],
    }
}

fn mt76_uni_station_join_caps_mirror() -> TestResult {
    // HT-only open BSS: the UNI station update must carry the same
    // HT + HW_AMSDU TLV bytes as the CONNAC2 peer record, and no
    // EHT TLV (no EHT negotiated) and no WTBL TLV (no WTBL nesting
    // on UNI).
    //
    // Built through the production native path (`prepare_native`):
    // the test-facing `JoinPlan::prepare` never negotiates PHY
    // (local PHY is `None`), so a plan built on it carries no HT
    // profile and both records lack the HT TLV. The BSS carries a
    // WMM Parameter element: without it the HT branch never
    // engages (`prepare_native_common` and `offer_ht20` both
    // require `wmm_present`, and an Information IE alone parses
    // to `None`); the association response carries one too (the
    // response re-parses WMM and cancels without it).
    let mut ies = bss(false).information_elements;
    ies.extend_from_slice(&ht_elements(6));
    ies.extend_from_slice(&WMM_PARAMETERS);
    let bss = ScanBss {
        information_elements: ies,
        ..bss(false)
    };
    let info = info7925(2);
    let Some(permission) = TxPermission::from_ap(&domain_24ghz(), info, &bss) else {
        return TestResult::Fail("HT BSS grants no transmit permission");
    };
    let mut plan = match JoinPlan::prepare_native(
        &bss,
        OWN,
        b"narf",
        Security::Open,
        info,
        permission,
        None,
    ) {
        Ok(plan) => plan,
        Err(_) => return TestResult::Fail("native HT join rejected"),
    };
    plan.start_authentication().unwrap();
    plan.authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0]))
        .unwrap();
    let mut body = vec![1, 0, 0, 0, 42, 0xc0, 1, 4, 0x82, 0x84, 0x8b, 0x96];
    body.extend_from_slice(&WMM_PARAMETERS);
    body.extend_from_slice(&ht_elements(6));
    if plan.association_response(&reply(0x10, &body)) != Ok(Some(42)) {
        return TestResult::Fail("HT association response rejected");
    }
    let uni = plan.peer_record_uni_on(Link::HOME, 42, true, None).unwrap();
    let connac2 = plan.peer_record(42, true).unwrap();
    let Some(uni_ht) = find_tlv(&uni, 8, 9) else {
        return TestResult::Fail("UNI station record has no HT TLV");
    };
    let Some(c2_ht) = find_tlv(&connac2, 8, 9) else {
        return TestResult::Fail("CONNAC2 peer record has no HT TLV");
    };
    if uni_ht != c2_ht {
        return TestResult::Fail("UNI HT TLV differs from the CONNAC2 one");
    }
    let Some(uni_amsdu) = find_tlv(&uni, 8, 15) else {
        return TestResult::Fail("UNI station record has no HW_AMSDU TLV");
    };
    let Some(c2_amsdu) = find_tlv(&connac2, 8, 15) else {
        return TestResult::Fail("CONNAC2 peer record has no HW_AMSDU TLV");
    };
    if uni_amsdu != c2_amsdu {
        return TestResult::Fail("UNI HW_AMSDU TLV differs from the CONNAC2 one");
    }
    if find_tlv(&uni, 8, 0x22).is_some() || find_tlv(&uni, 8, 13).is_some() {
        return TestResult::Fail("UNI station record carries EHT or WTBL TLVs");
    }
    // BASIC conn_type is CONNECTION_INFRA_AP on both generations.
    if uni[12..16] != connac2[12..16] || uni[12..16] != 0x10002u32.to_le_bytes() {
        return TestResult::Fail("UNI BASIC conn_type differs from the CONNAC2 one");
    }
    // PHY: basic rate, phy_type (HR_DSSS | ERP | HT) and the HT ampdu
    // byte match the CONNAC2 record; CONNAC3 adds max_ampdu_len = the
    // HT factor (`ht_elements` advertises factor 2, density 7).
    let (Some(uni_phy), Some(c2_phy)) = (find_tlv(&uni, 8, 0x15), find_tlv(&connac2, 8, 0x15))
    else {
        return TestResult::Fail("UNI or CONNAC2 record has no PHY TLV");
    };
    if uni_phy.len() != 12
        || uni_phy[4..8] != c2_phy[4..8]
        || uni_phy[6] != 0x13
        || uni_phy[7] != 2 | (7 << 2)
        || uni_phy[9] != 0
        || uni_phy[10] != 2
    {
        return TestResult::Fail("UNI PHY TLV wrong");
    }
    // RA: the same legacy map and HT MCS mask as the CONNAC2 record.
    if find_tlv(&uni, 8, 1).is_none() || find_tlv(&uni, 8, 1) != find_tlv(&connac2, 8, 1) {
        return TestResult::Fail("UNI RA TLV differs from the CONNAC2 one");
    }
    // STATE_V2 (16 bytes, ASSOC at +4, no VHT opmode), the MLD TLV of
    // a non-MLD vif and the HDR_TRANS tail; never the CONNAC2 HE.
    if find_tlv(&uni, 8, 7).is_none_or(|s| s.len() != 16 || s[4] != 2 || s[12] != 0)
        || find_tlv(&uni, 8, 0x20).is_none_or(|m| m[16] != 0)
        || find_tlv(&uni, 8, 0x2b) != Some(&[0x2b, 0, 8, 0, 0, 1, 1, 0][..])
        || find_tlv(&uni, 8, 14).is_some()
    {
        return TestResult::Fail("UNI STATE_V2/MLD/HDR_TRANS TLVs wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_uni_station_join_caps_mirror
);

fn mt76_uni_key_records_v3() -> TestResult {
    use narf_wireless::rsn;
    let mut plan = JoinPlan::prepare(&bss(false), OWN, b"narf", Security::Open).unwrap();
    plan.start_authentication().unwrap();
    plan.authentication_response(&reply(0xb0, &[0, 0, 2, 0, 0, 0]))
        .unwrap();
    if plan.association_response(&reply(
        0x10,
        &[1, 0, 0, 0, 42, 0xc0, 1, 4, 0x82, 0x84, 0x8b, 0x96],
    )) != Ok(Some(42))
    {
        return TestResult::Fail("key test association response rejected");
    }
    // Pairwise: its own STA_REC_UPDATE, one KEY_V3 TLV.
    let key = [0xabu8; 16];
    let rec = plan
        .secure_peer_record_uni_on(Link::HOME, 42, &key, rsn::CIPHER_CCMP_128)
        .unwrap();
    if rec.len() != 76 || u16::from_le_bytes([rec[2], rec[3]]) != 1 {
        return TestResult::Fail("pairwise KEY_V3 record length or tlv_num wrong");
    }
    let tlv = &rec[8..];
    if tlv[0..2] != [0x27, 0]
        || u16::from_le_bytes([tlv[2], tlv[3]]) != 68
        || tlv[4] != 1
        || tlv[5] != 1
        || tlv[6] != 1
        || tlv[7] != 0
        || tlv[8..14] != AP
        || tlv[14] != 0
        || tlv[15] != 4
        || tlv[16] != 0
        || tlv[17] != 16
        || tlv[18] != 1
        || tlv[19] != 1
        || tlv[20..36] != key
        || tlv[36..52] != [0; 16]
        || tlv[52..68] != [0; 16]
    {
        return TestResult::Fail("pairwise KEY_V3 TLV fields wrong");
    }
    // TKIP is refused (MIC swap not implemented) and short keys fail.
    if plan
        .secure_peer_record_uni_on(Link::HOME, 42, &[0x55; 32], rsn::CIPHER_TKIP)
        .is_ok()
        || plan
            .secure_peer_record_uni_on(Link::HOME, 42, &[0x55; 15], rsn::CIPHER_CCMP_128)
            .is_ok()
    {
        return TestResult::Fail("TKIP or short pairwise key accepted");
    }
    // Group: BMC WCID, tx_key/key_type 0, peer = BSSID, key_id = GTK index.
    let gtk = [0x55u8; 16];
    let grec =
        JoinPlan::key_record_uni_on(Link::HOME, 19, 1, &gtk, rsn::CIPHER_CCMP_128, AP).unwrap();
    let g = &grec[8..];
    if grec.len() != 76
        || grec[5] != 0xe
        || g[4] != 1
        || g[5] != 0
        || g[6] != 0
        || g[8..14] != AP
        || g[15] != 4
        || g[16] != 1
        || g[17] != 16
        || g[18] != 19
        || g[20..36] != gtk
    {
        return TestResult::Fail("group KEY_V3 TLV fields wrong");
    }
    if JoinPlan::key_record_uni_on(Link::HOME, 1, 1, &gtk, rsn::CIPHER_CCMP_128, AP).is_ok() {
        return TestResult::Fail("group key accepted on the peer WCID");
    }
    // IGTK: BIP batch, key = GTK(16) || IGTK(16), cipher 6.
    let igtk = [0x66u8; 16];
    let irec =
        JoinPlan::igtk_record_uni_on(Link::HOME, 1, &gtk, rsn::CIPHER_CCMP_128, &igtk, AP).unwrap();
    let i = &irec[8..];
    if irec.len() != 76
        || irec[5] != 0xe
        || i[15] != 6
        || i[16] != 1
        || i[17] != 32
        || i[18] != 19
        || i[20..36] != gtk
        || i[36..52] != igtk
    {
        return TestResult::Fail("IGTK KEY_V3 TLV fields wrong");
    }
    if JoinPlan::igtk_record_uni_on(Link::HOME, 1, &[0x55; 32], rsn::CIPHER_CCMP_256, &igtk, AP)
        .is_ok()
    {
        return TestResult::Fail("256-bit group cipher accepted for the IGTK batch");
    }
    // Removal: add 0, cipher/key zeroed, peer + wcid kept.
    let rrec = JoinPlan::key_remove_uni_on(Link::HOME, 1, AP);
    let r = &rrec[8..];
    if rrec.len() != 76
        || rrec[5] != Link::HOME.omac()
        || JoinPlan::key_remove_uni_on(Link::HOME, 19, AP)[5] != 0xe
        || r[4] != 0
        || r[8..14] != AP
        || r[15] != 0
        || r[16] != 0
        || r[17] != 0
        || r[18] != 1
        || r[20..52] != [0; 32]
    {
        return TestResult::Fail("KEY_V3 removal fields wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/association",
    mt76_uni_key_records_v3
);
