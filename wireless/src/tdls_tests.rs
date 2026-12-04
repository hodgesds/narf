// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const BSSID: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

fn local(frequency_mhz: u32) -> Local {
    let ac = |aifsn, cw_min, cw_max, txop| Edca {
        aifsn,
        acm: false,
        cw_min,
        cw_max,
        txop,
    };
    Local {
        own: OWN,
        bssid: BSSID,
        frequency_mhz,
        rates: vec![2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108],
        channels: (0..11).map(|i| 2412 + 5 * i).collect(),
        oper_class: operating_class(0, frequency_mhz, frequency_mhz),
        wmm: true,
        // BE, BK, VI, VO (ieee80211_set_wmm_default for a QoS BSS).
        edca: [
            ac(3, 15, 1023, 0),
            ac(7, 15, 1023, 0),
            ac(2, 7, 15, 94),
            ac(2, 3, 7, 47),
        ],
    }
}

fn station(mac: [u8; 6]) -> StationConfig {
    StationConfig {
        mac,
        aid: 1,
        listen_interval: 0,
        supported_rates: Vec::new(),
        wme: None,
        uapsd_queues: None,
        uapsd_max_sp: None,
        mfp: None,
        capability: None,
        ext_capability: None,
        ht_capability: None,
        vht_capability: None,
        he_capability: None,
        he_6ghz_capability: None,
        authorized: None,
        station_tx_power: None,
    }
}

fn mgmt(action: u8, status: u16, ies: Vec<u8>) -> Mgmt {
    Mgmt {
        peer: PEER,
        link_id: None,
        action,
        dialog_token: 7,
        status,
        peer_capability: 0,
        initiator: false,
        ies,
    }
}

/// Element ids of an IE list, in order.
fn ids(mut ies: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while !ies.is_empty() {
        let len = usize::from(*ies.get(1)?);
        out.push(ies[0]);
        ies = ies.get(2 + len..)?;
    }
    Some(out)
}

/// `ieee80211_tdls_prep_mgmt_packet` SETUP_REQUEST on 2.4 GHz: encap
/// header, ERP capability, rates split 8+4, the supported channel
/// subband, the user RSN before Extended Capabilities, WMM info, the user
/// Timeout Interval before the operating classes, then the Link ID with
/// us as initiator, sent through the AP at AC_BK.
fn smoke_tdls_setup_request_layout() -> TestResult {
    let mut peers = Peers::new();
    if peers.add(&station(PEER), OWN, true, 4).is_err() {
        return TestResult::Fail("peer add");
    }
    let rsn = [48, 2, 1, 0];
    let timeout = [56, 5, 2, 0, 0, 0, 0];
    let mut extra = rsn.to_vec();
    extra.extend_from_slice(&timeout);
    let Ok(tx) = peers.mgmt(&local(2437), &mgmt(SETUP_REQUEST, 0, extra), true, false, 0) else {
        return TestResult::Fail("setup request refused");
    };
    let Frame::Data {
        ethernet,
        tid,
        direct,
    } = tx.frame
    else {
        return TestResult::Fail("setup request is not data");
    };
    if tid != 2 || direct || tx.protect_discovery {
        return TestResult::Fail("setup request route");
    }
    if ethernet[..6] != PEER || ethernet[6..12] != OWN || ethernet[12..14] != [0x89, 0x0d] {
        return TestResult::Fail("encap header");
    }
    if ethernet[14..20] != [SNAP_RFTYPE, CATEGORY_TDLS, SETUP_REQUEST, 7, 0x20, 0x04] {
        return TestResult::Fail("setup request fixed fields");
    }
    let ies = &ethernet[20..];
    if ids(ies) != Some(vec![1, 50, 36, 48, 127, 221, 56, 59, 101]) {
        return TestResult::Fail("setup request element order");
    }
    if ies[..10] != [1, 8, 2, 4, 11, 22, 12, 18, 24, 36] || ies[10..16] != [50, 4, 48, 72, 96, 108]
    {
        return TestResult::Fail("supported rates split");
    }
    if ies[16..20] != [36, 2, 1, 11] {
        return TestResult::Fail("supported channels subband");
    }
    let link = &ies[ies.len() - 20..];
    if link[..2] != [101, 18] || link[2..8] != BSSID || link[8..14] != OWN || link[14..] != PEER {
        return TestResult::Fail("link identifier");
    }
    if !peers.get(PEER).is_some_and(|peer| peer.we_initiated) {
        return TestResult::Fail("initiator flag");
    }
    // A second concurrent setup with another peer is refused.
    let mut other = mgmt(SETUP_REQUEST, 0, Vec::new());
    other.peer = [0x02, 9, 9, 9, 9, 9];
    if peers.mgmt(&local(2437), &other, true, false, 0) != Err(EBUSY) {
        return TestResult::Fail("concurrent setup admitted");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/tdls", smoke_tdls_setup_request_layout);

/// The peer table: cfg.c add/change rules, `ieee80211_lookup_ra_sta`,
/// ENABLE/DISABLE_LINK, teardown clearing the direct path, and the
/// 15 s setup timeout.
fn smoke_tdls_peer_state_machine() -> TestResult {
    let mut peers = Peers::new();
    if peers.add(&station(PEER), OWN, false, 4) != Err(EINVAL)
        || peers.add(&station(OWN), OWN, true, 4) != Err(EINVAL)
    {
        return TestResult::Fail("unassociated/own add admitted");
    }
    if peers.add(&station(PEER), OWN, true, 1).is_err()
        || peers.add(&station(PEER), OWN, true, 4) != Err(EEXIST)
        || peers.add(&station([0x02, 1, 1, 1, 1, 1]), OWN, true, 1) != Err(EBUSY)
    {
        return TestResult::Fail("table bounds");
    }
    let mut data = vec![0u8; 20];
    data[..6].copy_from_slice(&PEER);
    data[12..14].copy_from_slice(&[0x08, 0x00]);
    let mut setup = data.clone();
    setup[12..15].copy_from_slice(&[0x89, 0x0d, 2]);
    if peers.route(&data) != Route::Drop || peers.route(&setup) != Route::Ap {
        return TestResult::Fail("setup-time routing");
    }
    let mut authorize = station(PEER);
    authorize.authorized = Some(true);
    authorize.wme = Some(true);
    if peers.change(&authorize) != Err(EINVAL) {
        return TestResult::Fail("authorize without rates");
    }
    authorize.supported_rates = vec![0x82, 0x84, 12, 24];
    if peers.change(&authorize) != Ok(Change { authorized: true })
        || peers.change(&authorize) != Err(EINVAL)
        || !peers.receives_from(PEER)
    {
        return TestResult::Fail("authorize transition");
    }
    if peers
        .mgmt(
            &local(5180),
            &mgmt(SETUP_RESPONSE, 0, Vec::new()),
            true,
            false,
            100,
        )
        .is_err()
    {
        return TestResult::Fail("setup response refused");
    }
    if peers.oper(PEER, Oper::Setup, true, false) != Err(EOPNOTSUPP)
        || peers.oper([0x02, 3, 3, 3, 3, 3], Oper::EnableLink, true, false) != Err(ENOLINK)
        || peers.oper(PEER, Oper::EnableLink, true, true) != Err(EBUSY)
        || peers.oper(PEER, Oper::EnableLink, true, false) != Ok(OperOutcome::Enabled(PEER))
    {
        return TestResult::Fail("enable link");
    }
    if peers.route(&data) != Route::Direct || peers.expire(100 + SETUP_TIMEOUT_MS).is_some() {
        return TestResult::Fail("enabled link route / cancelled timeout");
    }
    let Ok(teardown) = peers.mgmt(
        &local(5180),
        &mgmt(TEARDOWN, REASON_TEARDOWN_UNSPECIFIED, Vec::new()),
        true,
        false,
        200,
    ) else {
        return TestResult::Fail("teardown refused");
    };
    if !teardown.link_cleared
        || !matches!(
            teardown.frame,
            Frame::Data {
                direct: true,
                tid: 5,
                ..
            }
        )
        || peers.route(&data) != Route::Drop
    {
        return TestResult::Fail("teardown direct then via AP");
    }
    if !matches!(
        peers.oper(PEER, Oper::DisableLink, true, false),
        Ok(OperOutcome::Removed(_))
    ) || !peers.is_empty()
    {
        return TestResult::Fail("disable link");
    }
    // An unfinished setup is destroyed after TDLS_PEER_SETUP_TIMEOUT.
    let _ = peers.add(&station(PEER), OWN, true, 4);
    let _ = peers.mgmt(
        &local(5180),
        &mgmt(SETUP_REQUEST, 0, Vec::new()),
        true,
        false,
        1000,
    );
    if peers.expire(1000 + SETUP_TIMEOUT_MS - 1).is_some()
        || peers.expire(1000 + SETUP_TIMEOUT_MS).map(|peer| peer.mac) != Some(PEER)
    {
        return TestResult::Fail("setup timeout");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/tdls", smoke_tdls_peer_state_machine);

/// SETUP_CONFIRM carries the BSS EDCA as a WMM Parameter element for a
/// WMM peer; a failed SETUP_RESPONSE has capability 0 and no elements;
/// the discovery response is a public action frame without WMM info;
/// the discovery request asks for session protection.
fn smoke_tdls_confirm_and_discovery() -> TestResult {
    let mut peers = Peers::new();
    let mut peer = station(PEER);
    peer.wme = Some(true);
    let _ = peers.add(&peer, OWN, true, 4);
    let Ok(confirm) = peers.mgmt(
        &local(5180),
        &mgmt(SETUP_CONFIRM, 0, Vec::new()),
        true,
        false,
        0,
    ) else {
        return TestResult::Fail("confirm refused");
    };
    let Frame::Data { ethernet, .. } = confirm.frame else {
        return TestResult::Fail("confirm is not data");
    };
    if ethernet[17..20] != [0, 0, 7] || ids(&ethernet[20..]) != Some(vec![221, 101]) {
        return TestResult::Fail("confirm layout");
    }
    let wmm = &ethernet[20..46];
    if wmm[..10] != [221, 24, 0, 0x50, 0xf2, 2, 1, 1, 0, 0]
        || wmm[10..14] != [0x03, 0xa4, 0, 0]
        || wmm[14..18] != [0x27, 0xa4, 0, 0]
        || wmm[18..22] != [0x42, 0x43, 94, 0]
        || wmm[22..26] != [0x62, 0x32, 47, 0]
    {
        return TestResult::Fail("WMM parameter encoding");
    }
    // The initiator of a confirm is us: Link ID initiator = own.
    if ethernet[ethernet.len() - 12..ethernet.len() - 6] != OWN {
        return TestResult::Fail("confirm initiator");
    }
    let Ok(refuse) = peers.mgmt(
        &local(2412),
        &mgmt(SETUP_RESPONSE, 37, Vec::new()),
        true,
        false,
        0,
    ) else {
        return TestResult::Fail("failed response refused");
    };
    let Frame::Data { ethernet, .. } = refuse.frame else {
        return TestResult::Fail("response is not data");
    };
    if ethernet[14..] != [SNAP_RFTYPE, CATEGORY_TDLS, SETUP_RESPONSE, 37, 0, 7, 0, 0] {
        return TestResult::Fail("failed response layout");
    }
    let Ok(response) = peers.mgmt(
        &local(2412),
        &mgmt(PUB_ACTION_DISCOVER_RES, 0, Vec::new()),
        true,
        false,
        0,
    ) else {
        return TestResult::Fail("discovery response refused");
    };
    let Frame::Management(frame) = response.frame else {
        return TestResult::Fail("discovery response is not management");
    };
    if frame[0] != 0xd0
        || frame[4..10] != PEER
        || frame[10..16] != OWN
        || frame[16..22] != BSSID
        || frame[24..29] != [CATEGORY_PUBLIC, PUB_ACTION_DISCOVER_RES, 7, 0x20, 0x04]
        || ids(&frame[29..]) != Some(vec![1, 50, 36, 127, 59, 101])
    {
        return TestResult::Fail("discovery response layout");
    }
    let Ok(request) = peers.mgmt(
        &local(2412),
        &mgmt(DISCOVERY_REQUEST, 0, Vec::new()),
        true,
        false,
        0,
    ) else {
        return TestResult::Fail("discovery request refused");
    };
    if !request.protect_discovery
        || peers.mgmt(
            &local(2412),
            &mgmt(CHANNEL_SWITCH_REQUEST, 0, Vec::new()),
            true,
            false,
            0,
        ) != Err(EOPNOTSUPP)
        || peers.mgmt(
            &local(2412),
            &mgmt(TEARDOWN, 26, Vec::new()),
            false,
            false,
            0,
        ) != Err(EINVAL)
    {
        return TestResult::Fail("discovery request / refusals");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/tdls", smoke_tdls_confirm_and_discovery);

/// `ieee80211_ie_split` with an extension-id list and
/// `ieee80211_chandef_to_operating_class`.
fn smoke_tdls_ie_split_and_operating_class() -> TestResult {
    // RSN, Timeout, then an extension element (id 255, ext 2) and a
    // vendor element.
    let ies = [48, 2, 1, 0, 56, 1, 2, 255, 2, 2, 0, 221, 1, 0];
    if ie_split(&ies, &[48], 0) != 4
        || ie_split(&ies, &[48, 56], 0) != 7
        || ie_split(&ies, &[255, 2, 239], 7) != 11
        || ie_split(&ies, &[255, 2, 239], 11) != 11
    {
        return TestResult::Fail("ie_split");
    }
    if operating_class(0, 2437, 2437) != Some(81)
        || operating_class(2, 2447, 2437) != Some(83)
        || operating_class(1, 2484, 2484).is_some()
        || operating_class(1, 5180, 5180) != Some(115)
        || operating_class(2, 5190, 5180) != Some(116)
        || operating_class(3, 5210, 5180) != Some(128)
        || operating_class(1, 5825, 5825) != Some(125)
        || operating_class(1, 5955, 5955).is_some()
    {
        return TestResult::Fail("operating class");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/tdls", smoke_tdls_ie_split_and_operating_class);
