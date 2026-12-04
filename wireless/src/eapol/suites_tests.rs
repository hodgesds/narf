// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The cipher / protocol-dependent supplicant rules (`suites.rs`) against
//! a hostapd-side authenticator written out here: frames built field by
//! field in hostapd `__wpa_send_eapol` order, MICs with the RFC-pinned
//! primitives directly (`hmac_md5`, `hmac_sha1`), Key Data wrapped with
//! RC4 (`Key IV || KEK`, 256 skipped) or AES key wrap.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const AA: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
const SA: [u8; 6] = [0x00, 0x03, 0x7F, 0x12, 0x34, 0x56];
const PMK: [u8; 32] = [0x5A; 32];
const ANONCE: [u8; 32] = [0x11; 32];
const SNONCE: [u8; 32] = [0x22; 32];
const KEY_IV: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
];
const GTK32: [u8; 32] = [0x6B; 32];
const GTK16: [u8; 16] = [0x7C; 16];

/// RSNE: version 1, group `g`, pairwise `p`, AKM PSK, capabilities 0.
fn rsne(g: u8, p: u8) -> Vec<u8> {
    vec![
        0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, g, 0x01, 0x00, 0x00, 0x0F, 0xAC, p, 0x01, 0x00,
        0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00,
    ]
}

/// GTK KDE (dd len 00-0F-AC:1, KeyID, reserved, GTK).
fn gtk_kde(key_id: u8, gtk: &[u8]) -> Vec<u8> {
    let mut v = vec![
        0xDD,
        (6 + gtk.len()) as u8,
        0x00,
        0x0F,
        0xAC,
        0x01,
        key_id,
        0x00,
    ];
    v.extend_from_slice(gtk);
    v
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrap {
    None,
    AesKw,
    Rc4,
}

/// One authenticator EAPOL-Key frame. `wrap` encrypts the Key Data
/// (AES key wrap pads with `dd 00…` to 8 / at least 16 first, as hostapd
/// does); the MIC is HMAC-MD5 (version 1), HMAC-SHA1-128 (2) or
/// AES-128-CMAC (3) over the frame with a zero MIC field.
#[allow(clippy::too_many_arguments)]
fn ap_frame(
    desc: u8,
    ki: u16,
    rc: u64,
    nonce: [u8; 32],
    key_len: u16,
    kd: &[u8],
    wrap: Wrap,
    ptk: Option<&Ptk>,
) -> Vec<u8> {
    let mut k = KeyFrame::empty(16);
    k.descriptor_type = desc;
    k.key_information = ki;
    k.key_length = key_len;
    k.replay_counter = rc;
    k.key_nonce = nonce;
    k.key_data = match wrap {
        Wrap::None => kd.to_vec(),
        Wrap::AesKw => {
            let mut d = kd.to_vec();
            if d.len() % 8 != 0 || d.len() < 16 {
                d.push(0xDD);
                while d.len() % 8 != 0 || d.len() < 16 {
                    d.push(0);
                }
            }
            let kek: [u8; 16] = ptk.unwrap().kek.as_slice().try_into().unwrap();
            narf_crypto::aes_kw::aes_wrap(&kek, &d).unwrap()
        }
        Wrap::Rc4 => {
            k.key_iv = KEY_IV;
            let mut ek = KEY_IV.to_vec();
            ek.extend_from_slice(&ptk.unwrap().kek);
            let mut d = kd.to_vec();
            narf_crypto::rc4::rc4_skip(&ek, 256, &mut d);
            d
        }
    };
    let mut b = k.into_eapol();
    b[0] = 2; // hostapd eapol_version 2
    if ki & KI_KEY_MIC != 0 {
        let m = mic(ki & KI_VERSION_MASK, &ptk.unwrap().kck, &b);
        b[81..97].copy_from_slice(&m);
    }
    b
}

/// The Key MIC by descriptor version, from the primitives directly.
fn mic(ver: u16, kck: &[u8], pdu: &[u8]) -> [u8; 16] {
    let mut z = pdu.to_vec();
    z[81..97].fill(0);
    let mut out = [0u8; 16];
    match ver {
        1 => out = narf_crypto::md5::hmac_md5(kck, &z),
        2 => out.copy_from_slice(&narf_crypto::pbkdf2_sha1::hmac_sha1(kck, &z)[..16]),
        3 => out = narf_crypto::cmac_aes128::cmac_aes128(kck.try_into().unwrap(), &z),
        _ => {}
    }
    out
}

fn sup(suites: Suites, ap_rsn_ie: Vec<u8>, assoc_ie: Vec<u8>) -> Supplicant {
    let (pl, gl) = (suites.pairwise.key_len(), suites.group.key_len());
    Supplicant::new(AA, SA, [0; 32])
        .with_rsna(RsnaParams {
            key_mgmt: KeyMgmt::Psk,
            pmk: PMK.to_vec(),
            assoc_ie,
            ap_rsn_ie,
            ap_rsnxe: None,
            pairwise_key_len: pl,
            group_key_len: gl,
            mgmt_group_key_len: None,
            pmf: false,
        })
        .with_suites(suites)
}

fn ptk(tk_len: usize) -> Ptk {
    wpa_pmk_to_ptk(KeyMgmt::Psk, &PMK, &AA, &SA, &ANONCE, &SNONCE, tk_len)
}

/// `wpa_sm_rx_eapol`'s version table per cipher, hostapd's version
/// choice, the TKIP Michael key order, the WPA1 element codec and the
/// cipher constants (IEEE 802.11-2020 Table 9-180 / Table 12-8).
fn smoke_eapol_suites_version_table_and_codecs() -> TestResult {
    use Cipher::*;
    let pw = KI_KEY_TYPE_PAIRWISE;
    // (AKM, pairwise, group, key_info, [ver 0, 1, 2, 3])
    let table = [
        (KeyMgmt::Psk, Ccmp, Ccmp, pw, [false, false, true, true]),
        (KeyMgmt::Psk, Ccmp, Ccmp, 0, [false, false, true, true]),
        // Group frame, non-CCMP group: "Backwards compatibility".
        (KeyMgmt::Psk, Ccmp, Tkip, 0, [false, true, true, true]),
        (KeyMgmt::Psk, Ccmp, Tkip, pw, [false, false, true, true]),
        (KeyMgmt::Psk, Tkip, Tkip, pw, [false, true, true, true]),
        (KeyMgmt::Psk, Gcmp, Gcmp, pw, [false, false, true, false]),
        (
            KeyMgmt::Psk,
            Ccmp256,
            Ccmp256,
            pw,
            [false, true, true, true],
        ),
        (
            KeyMgmt::PskSha256,
            Gcmp,
            Tkip,
            0,
            [false, false, false, true],
        ),
        (
            KeyMgmt::Sae,
            Gcmp256,
            Gcmp256,
            pw,
            [true, false, false, false],
        ),
    ];
    for (km, p, g, ki, want) in table {
        for (ver, &w) in want.iter().enumerate() {
            if key_ver_allowed_for(km, p, g, ki, ver as u16) != w {
                return TestResult::Fail("descriptor version table");
            }
        }
    }
    if authenticator_key_version(KeyMgmt::Psk, Tkip) != 1
        || authenticator_key_version(KeyMgmt::Psk, Ccmp) != 2
        || authenticator_key_version(KeyMgmt::Psk, Gcmp256) != 2
        || authenticator_key_version(KeyMgmt::PskSha256, Tkip) != 3
        || authenticator_key_version(KeyMgmt::Sae, Ccmp) != 0
    {
        return TestResult::Fail("hostapd descriptor version choice");
    }
    let lens = [
        (Tkip, 32, 2),
        (Ccmp, 16, 4),
        (Gcmp, 16, 8),
        (Gcmp256, 32, 9),
    ];
    for (c, len, t) in lens.into_iter().chain([(Ccmp256, 32, 10)]) {
        if c.key_len() != len
            || c.rsn_suite_type() != t
            || Cipher::from_rsn_suite_type(t) != Some(c)
            || c.rsc_len() != 6
            || c.suite() != 0x000f_ac00 | t as u32
        {
            return TestResult::Fail("cipher key length / selector");
        }
    }
    if pick_pairwise_cipher(&[Tkip, Ccmp]) != Some(Ccmp)
        || pick_pairwise_cipher(&[Gcmp, Ccmp256, Tkip]) != Some(Ccmp256)
        || pick_pairwise_cipher(&[Tkip]) != Some(Tkip)
        || pick_pairwise_cipher(&[]).is_some()
    {
        return TestResult::Fail("wpa_pick_pairwise_cipher order");
    }
    // Supplicant TKIP key: Tx (Supplicant→Authenticator, PTK 24..32) at 16.
    let mut tk = [0u8; 32];
    tk[16..24].fill(0xA1);
    tk[24..32].fill(0xB2);
    let k = tkip_supplicant_key(&tk);
    if k[..16] != tk[..16] || k[16..24] != [0xB2; 8] || k[24..32] != [0xA1; 8] {
        return TestResult::Fail("TKIP Michael key swap");
    }
    if *tkip_supplicant_key(&GTK16) != GTK16 {
        return TestResult::Fail("non-TKIP key changed");
    }
    // wpa_gen_wpa_ie_wpa: dd 16 | 00 50 f2 01 | 01 00 | group | 01 00 |
    // pairwise | 01 00 | 00 50 f2 02.
    let want = [
        0xDD, 0x16, 0x00, 0x50, 0xF2, 0x01, 0x01, 0x00, 0x00, 0x50, 0xF2, 0x02, 0x01, 0x00, 0x00,
        0x50, 0xF2, 0x04, 0x01, 0x00, 0x00, 0x50, 0xF2, 0x02,
    ];
    if suites::wpa_ie(Ccmp, Tkip).as_deref() != Some(&want[..])
        || suites::wpa_ie(Gcmp, Tkip).is_some()
    {
        return TestResult::Fail("WPA IE generation");
    }
    let parsed = suites::parse_wpa_ie(&want[2..]);
    if parsed
        != Some(suites::WpaIe {
            group: Some(Tkip),
            pairwise: vec![Ccmp],
            akms: vec![2],
        })
    {
        return TestResult::Fail("WPA IE parse");
    }
    // Defaults for omitted fields: TKIP / TKIP / 802.1X.
    let short = suites::parse_wpa_ie(&[0x00, 0x50, 0xF2, 0x01, 0x01, 0x00]);
    if short
        != Some(suites::WpaIe {
            group: Some(Tkip),
            pairwise: vec![Tkip],
            akms: vec![1],
        })
    {
        return TestResult::Fail("WPA IE defaults");
    }
    let mut zero_count = want[2..].to_vec();
    zero_count[10] = 0; // pairwise count 0: "ie count botch"
    let mut v2 = want[2..].to_vec();
    v2[4] = 2; // unknown version
    if suites::parse_wpa_ie(&zero_count).is_some()
        || suites::parse_wpa_ie(&v2).is_some()
        || suites::parse_wpa_ie(&want[2..9]).is_some()
    {
        return TestResult::Fail("malformed WPA IE accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/eapol",
    smoke_eapol_suites_version_table_and_codecs
);

/// WPA2 with TKIP pairwise and group (hostapd Key Descriptor Version 1):
/// HMAC-MD5 MICs on M2 / M4, the RC4-encrypted M3 Key Data with a
/// 32-octet TKIP GTK, a version-1 Group Key rekey, and the Michael MIC
/// failure Key Request.
fn smoke_eapol_rsn_tkip_v1_handshake_and_mic_report() -> TestResult {
    let suites = Suites {
        pairwise: Cipher::Tkip,
        group: Cipher::Tkip,
        ..Suites::default()
    };
    let ap_rsne = rsne(2, 2);
    let mut s = sup(suites, ap_rsne.clone(), ap_rsne.clone());
    let p = ptk(32);
    // M1: ver 1 | Pairwise | Ack, Key Length 32.
    let m1 = ap_frame(2, 0x0089, 1, ANONCE, 32, &[], Wrap::None, None);
    let r = match s.rx_eapol(&m1, false, SNONCE) {
        Ok(EapolRx::Pairwise1(r)) => r,
        _ => return TestResult::Fail("TKIP M1"),
    };
    // M2: ver 1 | Pairwise | MIC = 0x0109, Key Length 0, HMAC-MD5.
    if r.reply[5..9] != [0x01, 0x09, 0x00, 0x00] || r.reply[81..97] != mic(1, &p.kck, &r.reply) {
        return TestResult::Fail("TKIP M2 (ver 1, HMAC-MD5)");
    }
    // M3: ver 1 | Pairwise | Install | Ack | MIC | Secure | Encr, RC4.
    let mut kd = ap_rsne.clone();
    kd.extend_from_slice(&gtk_kde(1, &GTK32));
    let m3 = ap_frame(2, 0x13C9, 2, ANONCE, 32, &kd, Wrap::Rc4, Some(&p));
    let r = match s.rx_eapol(&m3, false, [0x33; 32]) {
        Ok(EapolRx::Pairwise3(r)) => r,
        _ => return TestResult::Fail("TKIP M3 (RC4 key data)"),
    };
    if r.tk.as_deref() != Some(&p.tk[..])
        || r.tk.as_ref().map(|t| t.len()) != Some(32)
        || r.gtk.as_ref().map(|g| (g.key_id, g.key.clone())) != Some((1, GTK32.to_vec()))
        || r.reply[5..7] != [0x03, 0x09]
        || r.reply[81..97] != mic(1, &p.kck, &r.reply)
    {
        return TestResult::Fail("TKIP M4 / TK / GTK");
    }
    s.pairwise_key_installed();
    s.group_keys_installed(Some(&GTK32), None);
    // Group Key 1/2, version 1: RC4 Key Data with a new 32-octet GTK.
    let new_gtk = [0x3D; 32];
    let g1 = ap_frame(
        2,
        0x1381,
        3,
        [0; 32],
        0,
        &gtk_kde(2, &new_gtk),
        Wrap::Rc4,
        Some(&p),
    );
    match s.rx_eapol(&g1, true, [0x44; 32]) {
        Ok(EapolRx::Group1(m)) if m.gtk.as_ref().map(|g| &g.key[..]) == Some(&new_gtk[..]) => {
            if m.reply[5..7] != [0x03, 0x01] || m.reply[81..97] != mic(1, &p.kck, &m.reply) {
                return TestResult::Fail("TKIP 2/2 (ver 1)");
            }
        }
        _ => return TestResult::Fail("TKIP Group 1/2 (RC4)"),
    }
    // wpa_sm_key_request(error = 1, pairwise = 1): Request | Error |
    // Secure | MIC | Pairwise | ver 1 = 0x0F09, Key Length 0, counter 0,
    // then 1 for the next request.
    let req = s.key_request(true, true).unwrap();
    let mut want = vec![0x01, 0x03, 0x00, 95, 0x02, 0x0F, 0x09, 0x00, 0x00];
    want.extend_from_slice(&0u64.to_be_bytes());
    want.extend_from_slice(&[0u8; 32 + 16 + 8 + 8 + 16 + 2]);
    let m = mic(1, &p.kck, &want);
    want[81..97].copy_from_slice(&m);
    if req != want {
        return TestResult::Fail("MIC failure report golden");
    }
    let req2 = s.key_request(true, false).unwrap();
    if req2[5..7] != [0x0F, 0x01] || req2[9..17] != 1u64.to_be_bytes() {
        return TestResult::Fail("group MIC failure report / counter");
    }
    if Supplicant::new(AA, SA, [0; 32])
        .key_request(true, true)
        .is_some()
    {
        return TestResult::Fail("Key Request without a PTK");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/eapol",
    smoke_eapol_rsn_tkip_v1_handshake_and_mic_report
);

/// The mixed-mode router: RSN with CCMP pairwise and a TKIP group (the
/// 32-octet GTK in M3 under version 2, AES key wrap), and its rekey in
/// the version-1 "backwards compatibility" form; GCMP-256 pairwise and
/// group lengths; and the length negatives.
fn smoke_eapol_mixed_ciphers_and_256_bit_keys() -> TestResult {
    let suites = Suites {
        group: Cipher::Tkip,
        ..Suites::default()
    };
    let ap_rsne = rsne(2, 4);
    let mut s = sup(suites.clone(), ap_rsne.clone(), rsne(2, 4));
    let p = ptk(16);
    let m1 = ap_frame(2, 0x008A, 1, ANONCE, 16, &[], Wrap::None, None);
    if !matches!(s.rx_eapol(&m1, false, SNONCE), Ok(EapolRx::Pairwise1(_))) {
        return TestResult::Fail("CCMP/TKIP M1");
    }
    let mut kd = ap_rsne.clone();
    kd.extend_from_slice(&gtk_kde(1, &GTK32));
    let m3 = ap_frame(2, 0x13CA, 2, ANONCE, 16, &kd, Wrap::AesKw, Some(&p));
    match s.rx_eapol(&m3, false, [0x33; 32]) {
        Ok(EapolRx::Pairwise3(r))
            if r.tk.as_ref().map(|t| t.len()) == Some(16)
                && r.gtk.as_ref().map(|g| g.key.len()) == Some(32) => {}
        _ => return TestResult::Fail("CCMP pairwise + 32-octet TKIP GTK"),
    }
    s.pairwise_key_installed();
    s.group_keys_installed(Some(&GTK32), None);
    // A version-1 group rekey: allowed because the group is not CCMP.
    let g1 = ap_frame(
        2,
        0x1381,
        3,
        [0; 32],
        0,
        &gtk_kde(2, &[0x3D; 32]),
        Wrap::Rc4,
        Some(&p),
    );
    if !matches!(s.rx_eapol(&g1, true, [0x44; 32]), Ok(EapolRx::Group1(_))) {
        return TestResult::Fail("ver 1 group rekey under CCMP/TKIP");
    }
    // ...but never on a pairwise frame (the next M1 with version 1).
    let bad = ap_frame(2, 0x0089, 4, [0x55; 32], 16, &[], Wrap::None, None);
    if s.rx_eapol(&bad, true, [0x66; 32]) != Err(EapolRxError::Drop(GroupKeyDrop::BadVersion)) {
        return TestResult::Fail("ver 1 pairwise frame under CCMP");
    }
    // A 16-octet GTK for a TKIP group: wpa_supplicant_check_group_cipher.
    let mut t = sup(suites, ap_rsne.clone(), rsne(2, 4));
    let _ = t.rx_eapol(&m1, false, SNONCE);
    let mut kd16 = ap_rsne.clone();
    kd16.extend_from_slice(&gtk_kde(1, &GTK16));
    let m3 = ap_frame(2, 0x13CA, 2, ANONCE, 16, &kd16, Wrap::AesKw, Some(&p));
    if t.rx_eapol(&m3, false, [0x33; 32])
        != Err(EapolRxError::Pairwise {
            reason: 1,
            why: PairwiseFail::GtkCipherLength,
        })
    {
        return TestResult::Fail("16-octet GTK for TKIP group");
    }
    // GCMP-256 pairwise + group: TK 32 octets, Key Length 32 in M3.
    let suites = Suites {
        pairwise: Cipher::Gcmp256,
        group: Cipher::Gcmp256,
        ..Suites::default()
    };
    let ap_rsne = rsne(9, 9);
    let p = ptk(32);
    let fresh = || {
        let mut g = sup(suites.clone(), ap_rsne.clone(), rsne(9, 9));
        let _ = g.rx_eapol(&m1, false, SNONCE);
        g
    };
    let mut kd = ap_rsne.clone();
    kd.extend_from_slice(&gtk_kde(1, &GTK32));
    let m3 = ap_frame(2, 0x13CA, 2, ANONCE, 32, &kd, Wrap::AesKw, Some(&p));
    match fresh().rx_eapol(&m3, false, [0x33; 32]) {
        Ok(EapolRx::Pairwise3(r)) if r.tk.as_deref() == Some(&p.tk[..]) && p.tk.len() == 32 => {}
        _ => return TestResult::Fail("GCMP-256 M3"),
    }
    // Key Length 16 under GCMP-256: "Invalid ... key length".
    let m3 = ap_frame(2, 0x13CA, 2, ANONCE, 16, &kd, Wrap::AesKw, Some(&p));
    if fresh().rx_eapol(&m3, false, [0x33; 32])
        != Err(EapolRxError::Pairwise {
            reason: 1,
            why: PairwiseFail::KeyLength,
        })
    {
        return TestResult::Fail("GCMP-256 with Key Length 16");
    }
    // GCMP-128 pairwise refuses the version-3 workaround CCMP allows.
    let gcmp = Suites {
        pairwise: Cipher::Gcmp,
        group: Cipher::Gcmp,
        ..Suites::default()
    };
    let m1v3 = ap_frame(2, 0x008B, 1, ANONCE, 16, &[], Wrap::None, None);
    if sup(gcmp, rsne(8, 8), rsne(8, 8)).rx_eapol(&m1v3, false, SNONCE)
        != Err(EapolRxError::Drop(GroupKeyDrop::BadVersion))
    {
        return TestResult::Fail("GCMP with descriptor version 3");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/eapol", smoke_eapol_mixed_ciphers_and_256_bit_keys);

/// WPA1 (vendor element, descriptor 254) with TKIP: M2 carries our WPA
/// element and M1's Key Length; M3 is unencrypted, has no GTK and no
/// Secure bit; M4 copies Key Length; the GTK comes in the WPA1 Group Key
/// message (RC4 Key Data = the raw GTK, index in Key Information); and
/// the WPA1-specific negatives.
fn smoke_eapol_wpa1_tkip_handshake() -> TestResult {
    let ap_wpa = suites::wpa_ie(Cipher::Tkip, Cipher::Tkip).unwrap();
    let suites = Suites {
        proto: Proto::Wpa,
        pairwise: Cipher::Tkip,
        group: Cipher::Tkip,
        ap_wpa_ie: Some(ap_wpa.clone()),
    };
    let new = || sup(suites.clone(), Vec::new(), ap_wpa.clone());
    let p = ptk(32);
    let m1 = ap_frame(254, 0x0089, 1, ANONCE, 32, &[], Wrap::None, None);
    let mut s = new();
    let r = match s.rx_eapol(&m1, false, SNONCE) {
        Ok(EapolRx::Pairwise1(r)) => r,
        _ => return TestResult::Fail("WPA1 M1"),
    };
    // M2: descriptor 254, ver 1 | Pairwise | MIC, Key Length 32 (M1's),
    // Key Data = our WPA element.
    if r.reply[4] != 254
        || r.reply[5..9] != [0x01, 0x09, 0x00, 0x20]
        || r.reply[99..] != ap_wpa[..]
        || r.reply[81..97] != mic(1, &p.kck, &r.reply)
    {
        return TestResult::Fail("WPA1 M2");
    }
    // M3: ver 1 | Pairwise | Install | Ack | MIC, no Secure, no Encr.
    let m3 = ap_frame(254, 0x01C9, 2, ANONCE, 32, &ap_wpa, Wrap::None, Some(&p));
    let r = match s.rx_eapol(&m3, false, [0x33; 32]) {
        Ok(EapolRx::Pairwise3(r)) => r,
        _ => return TestResult::Fail("WPA1 M3"),
    };
    if r.tk.as_deref() != Some(&p.tk[..])
        || r.gtk.is_some()
        || r.secure
        || r.reply[4] != 254
        || r.reply[5..9] != [0x01, 0x09, 0x00, 0x20]
        || r.reply[81..97] != mic(1, &p.kck, &r.reply)
    {
        return TestResult::Fail("WPA1 M4 / no GTK / not secure");
    }
    s.pairwise_key_installed();
    // WPA1 Group 1/2 (hostapd: no Encr bit for WPA1): ver 1 | Key Index 1
    // | Ack | MIC | Secure, Key Length 32, RC4(GTK).
    let g1 = ap_frame(254, 0x0391, 3, [0; 32], 32, &GTK32, Wrap::Rc4, Some(&p));
    match s.rx_eapol(&g1, true, [0x44; 32]) {
        Ok(EapolRx::Group1(m)) => {
            let ok_gtk = m.gtk.as_ref().map(|g| (g.key_id, &g.key[..])) == Some((1, &GTK32[..]));
            // 2/2: 254, Key Index 1 | ver 1 | Secure | MIC = 0x0311,
            // Key Length 32.
            if !ok_gtk
                || m.reply[4] != 254
                || m.reply[5..9] != [0x03, 0x11, 0x00, 0x20]
                || m.reply[81..97] != mic(1, &p.kck, &m.reply)
            {
                return TestResult::Fail("WPA1 2/2");
            }
        }
        _ => return TestResult::Fail("WPA1 Group 1/2"),
    }
    // WPA1 with CCMP pairwise: version 2, the GTK AES-wrapped.
    let ccmp = Suites {
        proto: Proto::Wpa,
        pairwise: Cipher::Ccmp,
        group: Cipher::Ccmp,
        ap_wpa_ie: suites::wpa_ie(Cipher::Ccmp, Cipher::Ccmp),
    };
    let wpa_ccmp = ccmp.ap_wpa_ie.clone().unwrap();
    let mut c = sup(ccmp, Vec::new(), wpa_ccmp.clone());
    let q = ptk(16);
    let m1 = ap_frame(254, 0x008A, 1, ANONCE, 16, &[], Wrap::None, None);
    let m3 = ap_frame(254, 0x01CA, 2, ANONCE, 16, &wpa_ccmp, Wrap::None, Some(&q));
    let g1 = ap_frame(254, 0x0392, 3, [0; 32], 16, &GTK16, Wrap::AesKw, Some(&q));
    if c.rx_eapol(&m1, false, SNONCE).is_err()
        || c.rx_eapol(&m3, false, [0x33; 32]).is_err()
        || !matches!(
            c.rx_eapol(&g1, true, [0x44; 32]),
            Ok(EapolRx::Group1(m)) if m.gtk.as_ref().map(|g| &g.key[..]) == Some(&GTK16[..])
        )
    {
        return TestResult::Fail("WPA1 CCMP (AES-wrapped GTK)");
    }
    // Negatives (reason 17 = WLAN_REASON_IE_IN_4WAY_DIFFERS).
    let differs = Err(EapolRxError::Pairwise {
        reason: 17,
        why: PairwiseFail::RsnIeMismatch,
    });
    let m1 = ap_frame(254, 0x0089, 1, ANONCE, 32, &[], Wrap::None, None);
    let after_m1 = || {
        let mut s = new();
        let _ = s.rx_eapol(&m1, false, SNONCE);
        s
    };
    let m3 = |kd: &[u8]| ap_frame(254, 0x01C9, 2, ANONCE, 32, kd, Wrap::None, Some(&p));
    if after_m1().rx_eapol(&m3(&[]), false, SNONCE) != differs {
        return TestResult::Fail("WPA1 M3 without the WPA element");
    }
    let ccmp_ie = suites::wpa_ie(Cipher::Ccmp, Cipher::Tkip).unwrap();
    if after_m1().rx_eapol(&m3(&ccmp_ie), false, SNONCE) != differs {
        return TestResult::Fail("WPA1 M3 with a different WPA element");
    }
    // An RSNE in 3/4 while the Beacon had none: downgrade attack.
    let mut down = ap_wpa.clone();
    down.extend_from_slice(&rsne(2, 2));
    if after_m1().rx_eapol(&m3(&down), false, SNONCE) != differs {
        return TestResult::Fail("WPA1 downgrade (RSNE only in 3/4)");
    }
    // An RSN-typed frame in a WPA1 association is dropped.
    let rsn_m1 = ap_frame(2, 0x0089, 1, ANONCE, 32, &[], Wrap::None, None);
    if new().rx_eapol(&rsn_m1, false, SNONCE)
        != Err(EapolRxError::Drop(GroupKeyDrop::BadDescriptor))
    {
        return TestResult::Fail("descriptor 2 in a WPA1 association");
    }
    // A 16-octet GTK for the TKIP group cipher.
    let mut s = after_m1();
    let _ = s.rx_eapol(&m3(&ap_wpa), false, SNONCE);
    let g16 = ap_frame(254, 0x0391, 3, [0; 32], 16, &GTK16, Wrap::Rc4, Some(&p));
    if s.rx_eapol(&g16, true, [0x44; 32]) != Err(EapolRxError::Group(GroupKeyFail::GtkCipherLength))
    {
        return TestResult::Fail("WPA1 16-octet TKIP GTK");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/eapol", smoke_eapol_wpa1_tkip_handshake);
