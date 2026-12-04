// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::{KeyParams, StationConfig};

const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const BSSID: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

fn word(body: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(body[at..at + 4].try_into().unwrap())
}

/// mld/sta.c `iwl_mld_add_modify_sta_cmd` for a TDLS peer: id, both
/// addresses, STATION_TYPE_PEER, MFP until AUTHORIZED, assoc_id after,
/// the WMM SP length.
fn smoke_iwl_tdls_station_config_layout() -> TestResult {
    let added = station_config(2, PEER, true, None);
    if word(&added, 0) != 2
        || added[8..14] != PEER
        || added[16..22] != PEER
        || word(&added, 24) != 0
        || word(&added, 28) != 0
        || word(&added, 36) != 1
        || word(&added, 64) != 128
    {
        return TestResult::Fail("TDLS NONE station layout");
    }
    let authorized = station_config(2, PEER, false, Some(5));
    if word(&authorized, 28) != 5 || word(&authorized, 36) != 0 || word(&authorized, 64) != 0 {
        return TestResult::Fail("TDLS AUTHORIZED station layout");
    }
    let protect = discovery_protection(3, 100);
    if word(&protect, 0) != 0
        || word(&protect, 4) != 1
        || word(&protect, 8) != 0
        || word(&protect, 12) != 585
    {
        return TestResult::Fail("discovery session protection");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_tdls_station_config_layout
);

fn config(mac: [u8; 6]) -> StationConfig {
    StationConfig {
        mac,
        aid: 1,
        listen_interval: 0,
        supported_rates: Vec::new(),
        wme: Some(true),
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

fn local() -> Local {
    Local {
        own: OWN,
        bssid: BSSID,
        frequency_mhz: 5180,
        rates: band_rates(5180),
        channels: alloc::vec![5180],
        oper_class: Some(115),
        wmm: true,
        edca: edca(None),
    }
}

/// The interface admission: not associated -> EINVAL; the peer table;
/// the action order mac80211 would drive (add, authorize, TPK, enable);
/// an unsupported TPK cipher; a new association drops everything.
fn smoke_iwl_tdls_control_actions() -> TestResult {
    let control = Control::new();
    let ciphers = [narf_wireless::rsn::CIPHER_CCMP_128];
    if control.request(
        Request::AddPeer(alloc::boxed::Box::new(config(PEER))),
        0,
        &ciphers,
    ) != Err(tdls::EINVAL)
    {
        return TestResult::Fail("unassociated add admitted");
    }
    control.sync(Some(BSSID), local);
    if control
        .request(
            Request::AddPeer(alloc::boxed::Box::new(config(PEER))),
            0,
            &ciphers,
        )
        .is_err()
    {
        return TestResult::Fail("add refused");
    }
    let mut authorize = config(PEER);
    authorize.authorized = Some(true);
    authorize.supported_rates = alloc::vec![0x8c, 0x98, 0xb0];
    if control
        .request(
            Request::ChangePeer(alloc::boxed::Box::new(authorize)),
            0,
            &ciphers,
        )
        .is_err()
    {
        return TestResult::Fail("authorize refused");
    }
    let key = |cipher: u32| KeyParams {
        idx: 0,
        pairwise: true,
        peer: Some(PEER),
        cipher,
        key: alloc::vec![0x5a; 16],
        seq: Vec::new(),
        default_mgmt: false,
    };
    if control.request(Request::AddKey(key(0x000f_ac02)), 0, &ciphers) != Err(tdls::EOPNOTSUPP) {
        return TestResult::Fail("TKIP TPK admitted");
    }
    if control
        .request(Request::AddKey(key(0x000f_ac04)), 0, &ciphers)
        .is_err()
        || control
            .request(Request::Oper(PEER, tdls::Oper::EnableLink), 0, &ciphers)
            .is_err()
    {
        return TestResult::Fail("TPK / enable refused");
    }
    let actions = control.take(16);
    let order: Vec<u8> = actions
        .iter()
        .map(|action| match action {
            Action::Add { .. } => 0,
            Action::Authorize { rates, .. } if rates.len() == 3 => 1,
            Action::Key { .. } => 2,
            Action::Link { enabled: true, .. } => 3,
            _ => 9,
        })
        .collect();
    if order != [0, 1, 2, 3] {
        return TestResult::Fail("action order");
    }
    for i in 0..MAX_PEERS - 1 {
        let _ = control.request(
            Request::AddPeer(alloc::boxed::Box::new(config([0x02, 1, 1, 1, 1, i as u8]))),
            0,
            &ciphers,
        );
    }
    if control.request(
        Request::AddPeer(alloc::boxed::Box::new(config([0x02, 9, 9, 9, 9, 9]))),
        0,
        &ciphers,
    ) != Err(tdls::EBUSY)
    {
        return TestResult::Fail("IWL_TDLS_STA_COUNT not enforced");
    }
    control.sync(Some([0x02, 7, 7, 7, 7, 7]), local);
    if control.pending()
        || control.request(Request::Oper(PEER, tdls::Oper::DisableLink), 0, &ciphers)
            != Err(tdls::ENOLINK)
    {
        return TestResult::Fail("new association kept old peers");
    }
    if admit(
        true,
        8,
        &Request::AddPeer(alloc::boxed::Box::new(config(PEER))),
    ) != Err(tdls::EBUSY)
        || admit(
            false,
            2,
            &Request::AddPeer(alloc::boxed::Box::new(config(PEER))),
        ) != Err(tdls::EOPNOTSUPP)
    {
        return TestResult::Fail("interface admission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_tdls_control_actions
);

/// v3 MPDU envelope around a raw frame with `status`.
fn mpdu_payload(frame: &[u8], status: u32) -> Vec<u8> {
    let mut p = alloc::vec![0u8; 64 + frame.len()];
    p[0..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    p[12..16].copy_from_slice(&status.to_le_bytes());
    p[42] = 36;
    p[64..].copy_from_slice(frame);
    p
}

/// tx.c/rx.c for an enabled TDLS link: direct QoS data (DA SA BSSID, no
/// DS bits) on the peer's AC queue; RX of the peer's CCMP data with PN
/// replay protection; a setup frame to a peer in setup takes the AP path
/// while other frames to it are dropped.
fn smoke_iwl_tdls_direct_data_path() -> TestResult {
    let mut links = Links::new();
    links.insert(PEER, 1, [10, 11, 12, 13], true);
    let mut ip = alloc::vec![0u8; 34];
    ip[..6].copy_from_slice(&PEER);
    ip[6..12].copy_from_slice(&OWN);
    ip[12..14].copy_from_slice(&[0x08, 0x00]);
    ip[14] = 0x45;
    let mut setup = ip.clone();
    setup[12..15].copy_from_slice(&[0x89, 0x0d, 2]);
    if links.route(&ip) != Some(None) || links.route(&setup).is_some() {
        return TestResult::Fail("setup-time routing");
    }
    links.links[0].enabled = true;
    links.links[0].authorized = true;
    let qos = super::super::qos::Parameters::default();
    let Some((queue, frame, header)) = links.direct_frame(0, BSSID, &ip, Some(&qos), None) else {
        return TestResult::Fail("direct frame not built");
    };
    if queue != 11
        || header != 26
        || frame[0] != 0x88
        || frame[1] != 0
        || frame[4..10] != PEER
        || frame[10..16] != OWN
        || frame[16..22] != BSSID
        || frame[24..26] != [0, 0]
        || frame[26..32] != [0xaa, 0xaa, 3, 0, 0, 0]
    {
        return TestResult::Fail("direct QoS data header");
    }
    links.set_key(
        0,
        super::super::security::Key::new(narf_wireless::rsn::CIPHER_CCMP_128, &[1; 16]),
    );
    let mut rx = alloc::vec![0x88, 0x40, 0, 0];
    rx.extend_from_slice(&OWN);
    rx.extend_from_slice(&PEER);
    rx.extend_from_slice(&BSSID);
    rx.extend_from_slice(&[0x10, 0, 0, 0]);
    rx.extend_from_slice(&[5, 0, 0, 0x20, 0, 0, 0, 0]);
    rx.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0x00, 0x45]);
    let payload = mpdu_payload(&rx, 0x243);
    let Some(mpdu) = super::super::scan_api::mpdu(&payload) else {
        return TestResult::Fail("test MPDU");
    };
    let Some(Some(ethernet)) = links.receive(&mpdu, OWN, BSSID, 0) else {
        return TestResult::Fail("peer data not delivered");
    };
    if ethernet[..6] != OWN || ethernet[6..12] != PEER || ethernet[12..] != [0x08, 0x00, 0x45] {
        return TestResult::Fail("decapsulated addresses");
    }
    if links.receive(&mpdu, OWN, BSSID, 0) != Some(None) {
        return TestResult::Fail("replayed PN delivered");
    }
    // Plaintext data on a keyed link is the peer's but never delivered.
    let mut clear = alloc::vec![0x08, 0, 0, 0];
    clear.extend_from_slice(&OWN);
    clear.extend_from_slice(&PEER);
    clear.extend_from_slice(&BSSID);
    clear.extend_from_slice(&[0x20, 0, 0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0x00, 0x45]);
    let plain = mpdu_payload(&clear, 3);
    let Some(other) = super::super::scan_api::mpdu(&plain) else {
        return TestResult::Fail("test MPDU 2");
    };
    let mut ap = rx.clone();
    ap[1] = 0x42;
    let from_ap = mpdu_payload(&ap, 0x243);
    let Some(from_ap) = super::super::scan_api::mpdu(&from_ap) else {
        return TestResult::Fail("test MPDU 3");
    };
    if links.receive(&other, OWN, BSSID, 0) != Some(None)
        || links.receive(&from_ap, OWN, BSSID, 0).is_some()
    {
        return TestResult::Fail("RX claim rules");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/tdls",
    smoke_iwl_tdls_direct_data_path
);
