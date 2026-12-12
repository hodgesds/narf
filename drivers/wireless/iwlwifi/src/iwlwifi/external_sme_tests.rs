// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! External-supplicant contract: CONNECT element handling
//! (`ieee80211_mgd_assoc` / `ieee80211_send_assoc`), the controlled port
//! (rx.c `ieee80211_frame_allowed`, `ieee80211_deliver_skb_to_local_stack`;
//! tx.c `ieee80211_build_hdr`, `ieee80211_tx_h_check_control_port_protocol`)
//! and the synchronous request admission (`ieee80211_add_key`,
//! `ieee80211_del_key`, `ieee80211_change_station`,
//! `ieee80211_tx_control_port`).
use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::rsn::{self, Suite};

const AP: [u8; 6] = [2, 1, 2, 3, 4, 5];
const STA: [u8; 6] = [2, 9, 9, 9, 9, 9];
const DATA: [u8; 3] = [
    rsn::CIPHER_CCMP_128,
    rsn::CIPHER_GCMP_128,
    rsn::CIPHER_GCMP_256,
];
const MGMT: [u8; 3] = [
    rsn::CIPHER_BIP_CMAC_128,
    rsn::CIPHER_BIP_GMAC_128,
    rsn::CIPHER_BIP_GMAC_256,
];
const ALL: [u8; 6] = [
    rsn::CIPHER_CCMP_128,
    rsn::CIPHER_GCMP_128,
    rsn::CIPHER_GCMP_256,
    rsn::CIPHER_BIP_CMAC_128,
    rsn::CIPHER_BIP_GMAC_128,
    rsn::CIPHER_BIP_GMAC_256,
];

fn security(enabled: bool, over_nl80211: bool, use_mfp: bool) -> ExternalSecurity {
    ExternalSecurity {
        use_mfp,
        privacy: true,
        control_port: ControlPort {
            enabled,
            over_nl80211,
            ..ControlPort::default()
        },
    }
}

/// An 802.1X (AKM 1) station RSNE with the given suites.
fn station_rsne(pairwise: u8, group: u8, mfpc: bool) -> Vec<u8> {
    let mut ie = RsnIe::wpa2_psk_ccmp();
    ie.akms = vec![Suite::standard(1)];
    ie.group_cipher = Suite::standard(group);
    ie.pairwise_ciphers = vec![Suite::standard(pairwise)];
    if mfpc {
        ie.rsn_capabilities |= RSN_CAP_MFP_CAPABLE;
    }
    ie.encode_body()
}

fn outcome(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}

fn element(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![id, body.len() as u8];
    out.extend_from_slice(body);
    out
}

fn ethernet(dest: [u8; 6], src: [u8; 6], proto: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&dest);
    out.extend_from_slice(&src);
    out.extend_from_slice(&proto.to_be_bytes());
    out.extend_from_slice(&[1, 3, 0, 0]);
    out
}

fn key(idx: u8, pairwise: bool, peer: Option<[u8; 6]>, cipher: u8, len: usize) -> KeyParams {
    KeyParams {
        idx,
        pairwise,
        peer,
        cipher: 0x000f_ac00 | u32::from(cipher),
        key: vec![0x5a; len],
        seq: vec![1, 0, 0, 0, 0, 0],
        default_mgmt: false,
    }
}

fn check_join_keeps_supplicant_elements() -> Result<(), &'static str> {
    let rsne = station_rsne(rsn::CIPHER_GCMP_256, rsn::CIPHER_GCMP_256, true);
    let mut ie = element(48, &rsne);
    ie.extend(element(244, &[0x20]));
    // MDE and OWE DH (ext 32) pass; HT (45), WMM (221/2), HE cap (ext 35)
    // and the Basic MLE (ext 107) are the native owner's.
    ie.extend(element(54, &[0x12, 0x34, 0x01]));
    ie.extend(element(45, &[0; 26]));
    ie.extend(element(221, &[0x00, 0x50, 0xf2, 2, 0, 1, 0]));
    ie.extend(element(255, &[35, 1, 2, 3]));
    ie.extend(element(255, &[107, 0, 0]));
    ie.extend(element(255, &[32, 19, 0, 0xaa]));
    let join = Join::new(security(true, true, true), &ie, &DATA, &MGMT).map_err(|_| "join")?;
    if join.rsne.as_deref() != Some(&rsne[..]) || join.rsnxe.as_deref() != Some(&[0x20][..]) {
        return Err("supplicant RSNE/RSNXE not retained as given");
    }
    let mut expected = element(54, &[0x12, 0x34, 0x01]);
    expected.extend(element(255, &[32, 19, 0, 0xaa]));
    if join.elements != expected {
        return Err("driver-owned elements not dropped or supplicant ones lost");
    }
    let ciphers = join.ciphers.ok_or("external ciphers")?;
    if ciphers.pairwise != rsn::CIPHER_GCMP_256
        || ciphers.group != rsn::CIPHER_GCMP_256
        || ciphers.group_mgmt != rsn::CIPHER_BIP_CMAC_128
    {
        return Err("CONNECT RSNE suites not followed");
    }
    Ok(())
}
fn smoke_iwl_ext_join_keeps_supplicant_elements() -> TestResult {
    outcome(check_join_keeps_supplicant_elements())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_join_keeps_supplicant_elements
);

fn check_join_rejects_unsupported_requests() -> Result<(), &'static str> {
    let ccmp = element(
        48,
        &station_rsne(rsn::CIPHER_CCMP_128, rsn::CIPHER_CCMP_128, false),
    );
    // An unprotected external association (WPS enrollee) is admitted
    // with no ciphers; MFP on it is not.
    let mut open = security(true, false, false);
    open.privacy = false;
    let join = Join::new(open, &[], &DATA, &MGMT).map_err(|_| "open external join")?;
    if join.ciphers.is_some() || join.legacy() {
        return Err("open external join invented ciphers");
    }
    open.use_mfp = true;
    if Join::new(open, &[], &DATA, &MGMT).is_ok() {
        return Err("MFP admitted on an unprotected external join");
    }
    let mut twice = ccmp.clone();
    twice.extend_from_slice(&ccmp);
    if Join::new(security(true, false, false), &twice, &DATA, &MGMT).is_ok() {
        return Err("duplicate RSNE admitted");
    }
    if Join::new(security(true, false, true), &ccmp, &DATA, &MGMT).is_ok() {
        return Err("use_mfp without MFPC admitted");
    }
    // Pre-new-RX-API firmware installs CCMP/AES-CMAC only.
    let gcmp = element(
        48,
        &station_rsne(rsn::CIPHER_GCMP_128, rsn::CIPHER_GCMP_128, false),
    );
    if Join::new(security(true, false, false), &gcmp, &DATA[..1], &MGMT[..1]).is_ok() {
        return Err("GCMP admitted on a CCMP-only firmware");
    }
    // A TKIP group (mixed mode) needs a firmware list with TKIP.
    let tkip = element(
        48,
        &station_rsne(rsn::CIPHER_CCMP_128, rsn::CIPHER_TKIP, false),
    );
    if Join::new(security(true, false, false), &tkip, &DATA, &MGMT).is_ok() {
        return Err("TKIP group admitted without TKIP in the firmware list");
    }
    // A malformed WPA element (no group suite after the version).
    let mut wpa = ccmp.clone();
    wpa.extend(element(221, &[0x00, 0x50, 0xf2, 1, 1, 0, 0]));
    if Join::new(security(true, false, false), &wpa, &DATA, &MGMT).is_ok() {
        return Err("malformed WPA1 vendor element admitted");
    }
    if Join::new(security(true, false, false), &[48, 20, 1], &DATA, &MGMT).is_ok() {
        return Err("truncated element admitted");
    }
    Ok(())
}
fn smoke_iwl_ext_join_rejects_unsupported_requests() -> TestResult {
    outcome(check_join_rejects_unsupported_requests())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_join_rejects_unsupported_requests
);

fn check_port_rx_follows_frame_allowed() -> Result<(), &'static str> {
    let mut port = Port::new(&security(true, true, false));
    if port.open {
        return Err("CONTROL_PORT association started authorized");
    }
    // Closed port: EAPOL to us passes to the owner; data is dropped.
    if port
        .receive(STA, ethernet(STA, AP, 0x888e), false)
        .is_some()
        || port.receive(STA, ethernet(STA, AP, 0x0800), true).is_some()
    {
        return Err("closed port delivered a frame on the data path");
    }
    // EAPOL to another unicast address is never allowed; the PAE group is.
    let _ = port.receive(STA, ethernet([2, 7, 7, 7, 7, 7], AP, 0x888e), false);
    let _ = port.receive(STA, ethernet(PAE_GROUP, AP, 0x888e), true);
    // Pre-authentication needs an authorized port.
    let _ = port.receive(STA, ethernet(STA, AP, ETH_P_PREAUTH), false);
    let rx = port.take_rx();
    if rx.len() != 2
        || rx[0].ethernet[..6] != STA
        || !rx[0].unencrypted
        || !rx[0].to_owner
        || rx[1].ethernet[..6] != PAE_GROUP
        || rx[1].unencrypted
    {
        return Err("control-port frames not retained in order for the owner");
    }
    port.open = true;
    if port.receive(STA, ethernet(STA, AP, 0x0800), true).is_none() {
        return Err("authorized port dropped data");
    }
    // Authorized: pre-authentication goes to the owner (no_preauth unset).
    if port
        .receive(STA, ethernet(STA, AP, ETH_P_PREAUTH), true)
        .is_some()
        || port.take_rx().first().is_none_or(|rx| !rx.to_owner)
    {
        return Err("pre-authentication not sent over nl80211");
    }
    // Without control_port_over_nl80211 EAPOL stays ordered but netdev-bound.
    let mut netdev = Port::new(&security(true, false, false));
    let _ = netdev.receive(STA, ethernet(STA, AP, 0x888e), false);
    if netdev.take_rx().first().is_none_or(|rx| rx.to_owner) {
        return Err("netdev control port routed to nl80211");
    }
    if !Port::new(&security(false, true, false)).open {
        return Err("association without CONTROL_PORT not authorized");
    }
    Ok(())
}
fn smoke_iwl_ext_port_rx_follows_frame_allowed() -> TestResult {
    outcome(check_port_rx_follows_frame_allowed())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_port_rx_follows_frame_allowed
);

fn check_port_tx_follows_build_hdr() -> Result<(), &'static str> {
    let mut port = Port::new(&security(true, true, false));
    let eapol = ethernet(AP, STA, 0x888e);
    let data = ethernet(AP, STA, 0x0800);
    if port.transmit(STA, &data, true, false).is_some() {
        return Err("data left a closed port");
    }
    if port
        .transmit(STA, &ethernet(AP, [2, 3, 3, 3, 3, 3], 0x888e), false, false)
        .is_some()
    {
        return Err("EAPOL from another source left a closed port");
    }
    if port.transmit(STA, &eapol, false, false) != Some(false)
        || port.transmit(STA, &eapol, true, false) != Some(true)
        || port.transmit(STA, &eapol, true, true) != Some(false)
    {
        return Err("EAPOL protection does not follow the PTK and no_encrypt");
    }
    port.open = true;
    if port.transmit(STA, &data, true, false) != Some(true) {
        return Err("authorized data not protected");
    }
    port.control.no_encrypt = true;
    if port.transmit(STA, &eapol, true, false) != Some(false)
        || port.transmit(STA, &data, true, false) != Some(true)
    {
        return Err("control_port_no_encrypt not limited to the control protocol");
    }
    Ok(())
}
fn smoke_iwl_ext_port_tx_follows_build_hdr() -> TestResult {
    outcome(check_port_tx_follows_build_hdr())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_port_tx_follows_build_hdr
);

fn check_requests_mirror_mac80211_errors() -> Result<(), &'static str> {
    let requests = Requests::new();
    if requests.add_key(key(0, true, Some(AP), rsn::CIPHER_CCMP_128, 16), &ALL) != Err(ENOENT) {
        return Err("key before association not -ENOENT");
    }
    if requests.authorize(AP, true) != Err(EINVAL) {
        return Err("authorization before association not -EINVAL");
    }
    if requests.transmit(STA, AP, 0x888e, vec![1], false, None) != Err(EINVAL) {
        return Err("control-port TX without an association admitted");
    }
    requests.begin(
        AP,
        &ControlPort {
            enabled: true,
            ..ControlPort::default()
        },
    );
    let other = [2, 6, 6, 6, 6, 6];
    if requests.add_key(key(0, true, Some(other), rsn::CIPHER_CCMP_128, 16), &ALL) != Err(ENOENT)
        || requests.del_key(0, true, Some(AP)) != Err(ENOENT)
        || requests.authorize(other, true) != Err(ENOENT)
    {
        return Err("another peer or a missing key not -ENOENT");
    }
    if requests.add_key(key(1, true, Some(AP), rsn::CIPHER_CCMP_128, 16), &ALL) != Err(EINVAL)
        || requests.add_key(key(4, false, None, rsn::CIPHER_CCMP_128, 16), &ALL) != Err(EINVAL)
        || requests.add_key(key(1, false, None, rsn::CIPHER_BIP_CMAC_128, 16), &ALL) != Err(EINVAL)
        || requests.add_key(key(1, false, None, rsn::CIPHER_GCMP_256, 16), &ALL) != Err(EINVAL)
    {
        return Err("invalid key index/length admitted");
    }
    if requests.add_key(key(1, false, None, rsn::CIPHER_GCMP_128, 16), &ALL[..1]) != Err(EOPNOTSUPP)
        || requests.add_key(key(1, false, None, rsn::CIPHER_TKIP, 32), &ALL[..6]) != Err(EOPNOTSUPP)
    {
        return Err("uninstallable cipher not -EOPNOTSUPP");
    }
    if requests.transmit(STA, AP, 0x0800, vec![1], false, None) != Err(EINVAL) {
        return Err("non-control-port protocol admitted");
    }
    // The 4-way handshake order: M2 TX, PTK, GTK, IGTK, M4 TX, authorize.
    requests
        .transmit(STA, AP, 0x888e, vec![2], false, Some(7))
        .map_err(|_| "m2")?;
    requests
        .add_key(key(0, true, Some(AP), rsn::CIPHER_CCMP_128, 16), &ALL)
        .map_err(|_| "ptk")?;
    requests
        .add_key(key(1, false, None, rsn::CIPHER_CCMP_128, 16), &ALL)
        .map_err(|_| "gtk")?;
    requests
        .add_key(key(4, false, None, rsn::CIPHER_BIP_CMAC_128, 16), &ALL)
        .map_err(|_| "igtk")?;
    requests
        .transmit(STA, AP, ETH_P_PREAUTH, vec![4], true, None)
        .map_err(|_| "preauth")?;
    requests.authorize(AP, true).map_err(|_| "authorize")?;
    requests.del_key(1, false, None).map_err(|_| "del gtk")?;
    if requests.del_key(1, false, None) != Err(ENOENT) {
        return Err("deleted key deleted twice");
    }
    let taken = requests.take(16);
    let order: Vec<u8> = taken
        .iter()
        .map(|request| match request {
            Request::Transmit { .. } => 0,
            Request::AddKey(_) => 1,
            Request::Authorize(_) => 2,
            Request::DelKey { .. } => 3,
            Request::DefaultKey { .. } => 4,
        })
        .collect();
    if order != [0, 1, 1, 1, 0, 2, 3] {
        return Err("requests not applied in request order");
    }
    match &taken[0] {
        Request::Transmit {
            ethernet,
            cookie: Some(7),
            no_encrypt: false,
        } if ethernet[..6] == AP && ethernet[6..12] == STA && ethernet[12..] == [0x88, 0x8e, 2] => {
        }
        _ => return Err("control-port frame not built as dest|src|proto|pdu"),
    }
    requests.authorize(AP, false).map_err(|_| "deauthorize")?;
    requests.end();
    if requests.pending() || requests.current() {
        return Err("association end left requests behind");
    }
    Ok(())
}
fn smoke_iwl_ext_requests_mirror_mac80211_errors() -> TestResult {
    outcome(check_requests_mirror_mac80211_errors())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_requests_mirror_mac80211_errors
);

fn check_key_sequence_and_suite_decoding() -> Result<(), &'static str> {
    if rx_pn(&[1, 2, 3, 4, 5, 6]) != Ok(0x0605_0403_0201)
        || rx_pn(&[]) != Ok(0)
        || rx_pn(&[0; 7]).is_ok()
    {
        return Err("RSC not decoded as a 48-bit little-endian PN");
    }
    if suite_type(0x000f_ac04) != Some(4)
        || suite_type(0x0050_f204).is_some()
        || suite_type(0x000f_ab04).is_some()
    {
        return Err("non-RSN cipher selector accepted");
    }
    Ok(())
}
fn smoke_iwl_ext_key_sequence_and_suite_decoding() -> TestResult {
    outcome(check_key_sequence_and_suite_decoding())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_key_sequence_and_suite_decoding
);

/// TKIP and WEP through the external supplicant (§3.89): an RSNE naming
/// TKIP, a WPA (vendor) element and Privacy alone (WEP) each make a join,
/// the pairwise TKIP/WEP ones legacy (`ieee80211_mgd_assoc` disables
/// HT/VHT/HE); WEP keys use group indices 0..=3 and SET_KEY's default.
fn check_tkip_and_wep_joins_and_keys() -> Result<(), &'static str> {
    use super::super::sc_security::{EXTERNAL_DATA_CIPHERS, EXTERNAL_KEY_CIPHERS};
    let tkip = element(48, &station_rsne(rsn::CIPHER_TKIP, rsn::CIPHER_TKIP, false));
    let join = Join::new(
        security(true, false, false),
        &tkip,
        &EXTERNAL_DATA_CIPHERS,
        &MGMT,
    )?;
    if !join.legacy()
        || join.ciphers.map(|c| c.pairwise) != Some(rsn::CIPHER_TKIP)
        || join.rsne.is_none()
    {
        return Err("RSN TKIP join");
    }
    // Mixed mode: CCMP pairwise with a TKIP group stays HT-capable.
    let mixed = element(
        48,
        &station_rsne(rsn::CIPHER_CCMP_128, rsn::CIPHER_TKIP, false),
    );
    let join = Join::new(
        security(true, false, false),
        &mixed,
        &EXTERNAL_DATA_CIPHERS,
        &MGMT,
    )?;
    if join.legacy() || join.ciphers.map(|c| c.group) != Some(rsn::CIPHER_TKIP) {
        return Err("mixed CCMP/TKIP join");
    }
    // WPA1: version 1, TKIP group, one TKIP pairwise, AKM PSK; sent as given.
    let wpa = element(
        221,
        &[
            0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00,
            0x50, 0xf2, 2,
        ],
    );
    let join = Join::new(
        security(true, false, false),
        &wpa,
        &EXTERNAL_DATA_CIPHERS,
        &MGMT,
    )?;
    if !join.legacy() || join.rsne.is_some() || join.elements != wpa {
        return Err("WPA1 join");
    }
    if Join::new(
        security(true, false, true),
        &wpa,
        &EXTERNAL_DATA_CIPHERS,
        &MGMT,
    )
    .is_ok()
    {
        return Err("MFP admitted without an RSNE");
    }
    let join = Join::new(
        security(true, false, false),
        &[127, 1, 4],
        &EXTERNAL_DATA_CIPHERS,
        &MGMT,
    )?;
    if !join.legacy() || join.rsne.is_some() || join.elements != [127, 1, 4] {
        return Err("WEP join");
    }
    // Keys: WEP-40/104 at group index 0..=3 (index 0 has its own slot) and
    // as a pairwise key-mapping key; TKIP needs its 32-octet key.
    let requests = Requests::new();
    requests.begin(AP, &ControlPort::default());
    let ciphers = &EXTERNAL_KEY_CIPHERS;
    if requests.add_key(key(0, false, None, rsn::CIPHER_WEP40, 5), ciphers) != Ok(())
        || requests.add_key(key(3, false, None, rsn::CIPHER_WEP104, 13), ciphers) != Ok(())
        || requests.add_key(key(0, true, Some(AP), rsn::CIPHER_WEP40, 5), ciphers) != Ok(())
        || requests.add_key(key(0, true, Some(AP), rsn::CIPHER_TKIP, 32), ciphers) != Ok(())
        || requests.add_key(key(1, false, None, rsn::CIPHER_TKIP, 32), ciphers) != Ok(())
    {
        return Err("TKIP/WEP keys refused");
    }
    if requests.add_key(key(0, false, None, rsn::CIPHER_WEP40, 13), ciphers) != Err(EINVAL)
        || requests.add_key(key(0, false, None, rsn::CIPHER_TKIP, 32), ciphers) != Err(EINVAL)
        || requests.add_key(key(1, false, None, rsn::CIPHER_TKIP, 16), ciphers) != Err(EINVAL)
    {
        return Err("invalid TKIP/WEP key admitted");
    }
    if requests.default_key(3, true, true) != Ok(())
        || requests.del_key(0, false, None) != Ok(())
        || requests.del_key(0, false, None) != Err(ENOENT)
    {
        return Err("WEP default key / removal");
    }
    let queued = requests.take(16);
    if !matches!(
        queued.get(5),
        Some(Request::DefaultKey {
            idx: 3,
            unicast: true,
            multicast: true
        })
    ) || !matches!(
        queued.get(6),
        Some(Request::DelKey {
            idx: 0,
            pairwise: false
        })
    ) {
        return Err("TKIP/WEP request order");
    }
    Ok(())
}
fn smoke_iwl_ext_tkip_and_wep_joins_and_keys() -> TestResult {
    outcome(check_tkip_and_wep_joins_and_keys())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_tkip_and_wep_joins_and_keys
);

/// The supplicant's WPS element for an enrollee (Re)Association Request,
/// byte-exact from hostap `src/wps/wps_defs.h` (attribute ids are
/// big-endian type/length): element 221, OUI `00:50:f2`, type 4
/// (`WLAN_OUI_TYPE_MICROSOFT_WPS`), Version `0x104a` = `0x20`,
/// Request Type `0x103a` = 1 (`WPS_REQ_ENROLLEE`), Device Password ID
/// `0x1012` = 4 (`DEV_PW_PUSHBUTTON`). The driver carries these bytes
/// opaquely; no UUID, PIN or credential is part of the fixture.
const WPS_ASSOC_IE: [u8; 22] = [
    221, 20, 0x00, 0x50, 0xf2, 4, 0x10, 0x4a, 0x00, 0x01, 0x20, 0x10, 0x3a, 0x00, 0x01, 0x01, 0x10,
    0x12, 0x00, 0x02, 0x00, 0x04,
];

fn check_wps_open_enrollee_join_and_eap_wsc_port() -> Result<(), &'static str> {
    // The enrollee association is open: External with privacy false,
    // the WPS element rides `Join.elements` (driver-owned WMM beside it
    // dropped), and no ciphers are invented -- in particular not WEP.
    let mut ie = element(221, &[0x00, 0x50, 0xf2, 2, 0, 1, 0]);
    ie.extend_from_slice(&WPS_ASSOC_IE);
    let mut open = security(true, true, false);
    open.privacy = false;
    let join = Join::new(open, &ie, &DATA, &MGMT).map_err(|_| "open WPS join")?;
    if join.elements != WPS_ASSOC_IE || join.rsne.is_some() || join.ciphers.is_some() {
        return Err("open WPS join elements or ciphers");
    }
    if user_elements(&WPS_ASSOC_IE[..8]).is_ok() {
        return Err("truncated WPS element admitted");
    }
    // EAP-WSC is EAPOL type 0 (EAP-Packet), not EAPOL-Key: an EAP
    // Request, Expanded type 254, vendor `00:37:2a` (WFA), vendor type
    // 1 (SimpleConfig), opcode 1 (`WSC_Start`), flags 0. The closed
    // controlled port of the open association retains it for the owner
    // (mac80211 `cfg80211_rx_control_port` has no packet-type check);
    // ordinary data still does not pass.
    let mut frame = Vec::new();
    frame.extend_from_slice(&STA);
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&0x888eu16.to_be_bytes());
    frame.extend_from_slice(&[1, 0, 0, 14]);
    frame.extend_from_slice(&[1, 1, 0, 14, 254, 0x00, 0x37, 0x2a]);
    frame.extend_from_slice(&[0, 0, 0, 1, 1, 0]);
    let mut port = Port::new(&open);
    if port.open || port.receive(STA, frame.clone(), false).is_some() {
        return Err("closed port delivered EAP-WSC on the data path");
    }
    if port
        .receive(STA, ethernet(STA, AP, 0x0800), false)
        .is_some()
    {
        return Err("closed port delivered data beside EAP-WSC");
    }
    let rx = port.take_rx();
    if rx.len() != 1 || rx[0].ethernet != frame || !rx[0].unencrypted || !rx[0].to_owner {
        return Err("EAP-WSC frame not retained for the owner");
    }
    Ok(())
}
fn smoke_iwl_ext_wps_open_enrollee_join_and_eap_wsc_port() -> TestResult {
    outcome(check_wps_open_enrollee_join_and_eap_wsc_port())
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_wps_open_enrollee_join_and_eap_wsc_port
);
