// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

//! The in-driver supplicant beyond CCMP-128 (audit SEC-1): the mixed-mode
//! WPA/WPA2 router (CCMP pairwise, TKIP group), GCMP-256 / CCMP-256,
//! TKIP pairwise (legacy mode, Key Descriptor Version 1) and WPA1, against
//! a hostapd-side authenticator plugged into the fake AP
//! (`FwCfg::eth_hook`). The authenticator follows hostapd
//! `__wpa_send_eapol`: the descriptor version of `authenticator_key_version`
//! (1 for TKIP pairwise), M3 Key Data = the AP's security elements (its
//! `wpa_auth->wpa_ie`: RSNE then WPA element on a mixed AP) + GTK KDE,
//! RC4 (version 1) or AES key wrap, and for WPA1 an unencrypted M3 and a
//! separate Group Key message. MICs come from the RFC-pinned primitives.
//! Expected key material is laid out by hand from wpa_supplicant's
//! "Supplicant: swap tx/rx Mic keys" (`wpa_derive_ptk`,
//! `wpa_supplicant_install_gtk`) and ath11k `ath11k_install_key`.

use super::*;
use narf_wireless::eapol::{suites as wpa, Cipher, KeyMgmt, Proto};

const KEY_IV: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
];

/// A 32-octet TKIP GTK with distinguishable halves: TK, Authenticator Tx
/// Michael key, Authenticator Rx Michael key.
fn tkip_gtk() -> Vec<u8> {
    let mut g = vec![0x6B; 16];
    g.extend_from_slice(&[0xA1; 8]);
    g.extend_from_slice(&[0xB2; 8]);
    g
}

/// The driver-order TKIP key: our TX Michael key (the 802.11 key's
/// second Michael half, `Supplicant → Authenticator`) at 16.
fn swapped(k: &[u8]) -> Vec<u8> {
    let mut v = k[..16].to_vec();
    v.extend_from_slice(&k[24..32]);
    v.extend_from_slice(&k[16..24]);
    v
}

#[derive(Clone)]
struct Auth {
    proto: Proto,
    pairwise: Cipher,
    group: Cipher,
    /// The AP's security elements hostapd puts in M3.
    m3_ies: Vec<u8>,
    /// The element the AP expects in M2 (our RSNE / WPA element).
    sta_ie: Vec<u8>,
    gtk: Vec<u8>,
    bad_m3_mic: bool,
    ptk: Option<eapol::Ptk>,
    m2_ok: bool,
    m4_ok: bool,
    g2_ok: bool,
    /// An IGTK KDE in an RSN 3/4 (key 4, IPN 1).
    igtk: Option<Vec<u8>>,
}

static AUTH: IrqSafeSpinLock<Option<Auth>> = IrqSafeSpinLock::new(None);

/// The Key MIC by descriptor version, from the primitives.
fn mic(ver: u16, kck: &[u8], pdu: &[u8]) -> [u8; 16] {
    let mut z = pdu.to_vec();
    z[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16].fill(0);
    let mut out = [0u8; 16];
    match ver {
        1 => out = narf_crypto::md5::hmac_md5(kck, &z),
        2 => out.copy_from_slice(&narf_crypto::pbkdf2_sha1::hmac_sha1(kck, &z)[..16]),
        _ => out = narf_crypto::cmac_aes128::cmac_aes128(kck.try_into().unwrap(), &z),
    }
    out
}

fn ver_of(a: &Auth) -> u16 {
    eapol::authenticator_key_version(KeyMgmt::Psk, a.pairwise)
}

/// One authenticator EAPOL-Key PDU (eapol_version 2). `wrap`: 0 = clear,
/// 1 = RC4 (`Key IV || KEK`, 256 skipped), 2 = AES key wrap (padded
/// `dd 00…` to 8 / at least 16).
#[allow(clippy::too_many_arguments)]
fn ap_pdu(
    proto: Proto,
    ki: u16,
    rc: u64,
    nonce: [u8; 32],
    key_len: usize,
    kd: &[u8],
    wrap: u8,
    ptk: &eapol::Ptk,
    bad_mic: bool,
) -> Vec<u8> {
    let mut k = KeyFrame::empty(16);
    k.descriptor_type = proto.descriptor_type();
    k.key_information = ki;
    k.key_length = key_len as u16;
    k.replay_counter = rc;
    k.key_nonce = nonce;
    let kek: [u8; 16] = ptk.kek.as_slice().try_into().unwrap();
    k.key_data = match wrap {
        1 => {
            k.key_iv = KEY_IV;
            let mut ek = KEY_IV.to_vec();
            ek.extend_from_slice(&kek);
            let mut d = kd.to_vec();
            narf_crypto::rc4::rc4_skip(&ek, 256, &mut d);
            d
        }
        2 => {
            let mut d = kd.to_vec();
            if d.len() % 8 != 0 || d.len() < 16 {
                d.push(0xDD);
                while d.len() % 8 != 0 || d.len() < 16 {
                    d.push(0);
                }
            }
            aes_key_wrap(&kek, &d)
        }
        _ => kd.to_vec(),
    };
    let mut b = k.into_eapol();
    b[0] = 2;
    if ki & eapol::KI_KEY_MIC != 0 {
        let mut m = mic(ki & eapol::KI_VERSION_MASK, &ptk.kck, &b);
        if bad_mic {
            m[0] ^= 1;
        }
        b[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16].copy_from_slice(&m);
    }
    b
}

/// Message 1/4 of [`Auth`]: Pairwise | Ack, Key Length = the pairwise
/// cipher's.
fn m1_of(a: &Auth) -> Vec<u8> {
    let mut k = KeyFrame::empty(16);
    k.descriptor_type = a.proto.descriptor_type();
    k.key_information = 0x0088 | ver_of(a);
    k.key_length = a.pairwise.key_len() as u16;
    k.replay_counter = 1;
    k.key_nonce = ANONCE;
    frame::eapol_eth(&OWN, &BSSID, &k.into_eapol())
}

/// `FwCfg::eth_hook`: M2 → M3, M4 → (WPA1) Group 1/2, 2/2 → done.
fn authenticator(w: &mut World, f: &[u8]) {
    let mut g = AUTH.lock();
    let Some(a) = g.as_mut() else {
        return;
    };
    let Some((_, pdu)) = frame::parse_eapol_eth(f) else {
        return;
    };
    let Some(k) = KeyFrame::decode(&pdu[4..], 16) else {
        return;
    };
    let ver = ver_of(a);
    let desc_ok = k.descriptor_type == a.proto.descriptor_type();
    let wpa1 = a.proto == Proto::Wpa;
    // wpa_supplicant_send_{2,4}_of_4: Key Length 0 (RSN) or copied (WPA1).
    let klen = if wpa1 { a.pairwise.key_len() as u16 } else { 0 };
    let wrap = if ver == 1 { 1 } else { 2 };
    let pairwise = k.key_information & eapol::KI_KEY_TYPE_PAIRWISE != 0;
    if pairwise && k.key_nonce != [0; 32] {
        let ptk = eapol::wpa_pmk_to_ptk(
            KeyMgmt::Psk,
            &PMK,
            &BSSID,
            &OWN,
            &ANONCE,
            &k.key_nonce,
            a.pairwise.key_len(),
        );
        a.m2_ok = desc_ok
            && k.key_information == 0x0108 | ver
            && k.key_length == klen
            && k.key_data == a.sta_ie
            && mic(ver, &ptk.kck, pdu)[..] == pdu[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16];
        let m3 = if wpa1 {
            // WPA1 3/4: Install | Ack | MIC, the WPA element in the clear.
            let ki = 0x01C8 | ver;
            ap_pdu(
                a.proto,
                ki,
                2,
                ANONCE,
                a.pairwise.key_len(),
                &a.m3_ies,
                0,
                &ptk,
                a.bad_m3_mic,
            )
        } else {
            let mut kd = a.m3_ies.clone();
            kd.extend_from_slice(&[0xDD, (6 + a.gtk.len()) as u8, 0x00, 0x0F, 0xAC, 0x01]);
            kd.extend_from_slice(&[GTK_IDX, 0x00]);
            kd.extend_from_slice(&a.gtk);
            if let Some(igtk) = a.igtk.as_ref() {
                // IGTK KDE: dd len 00-0F-AC:9 | Key ID 4 (LE) | IPN | IGTK.
                kd.extend_from_slice(&[0xDD, (12 + igtk.len()) as u8, 0x00, 0x0F, 0xAC, 0x09]);
                kd.extend_from_slice(&[4, 0, 1, 0, 0, 0, 0, 0]);
                kd.extend_from_slice(igtk);
            }
            ap_pdu(
                a.proto,
                0x13C8 | ver,
                2,
                ANONCE,
                a.pairwise.key_len(),
                &kd,
                wrap,
                &ptk,
                a.bad_m3_mic,
            )
        };
        w.eapol_rx.push_back(frame::eapol_eth(&OWN, &BSSID, &m3));
        a.ptk = Some(ptk);
    } else if pairwise {
        let Some(ptk) = a.ptk.clone() else {
            return;
        };
        let secure = if wpa1 { 0 } else { eapol::KI_SECURE };
        a.m4_ok = desc_ok
            && k.key_information == 0x0108 | ver | secure
            && k.key_length == klen
            && k.replay_counter == 2
            && mic(ver, &ptk.kck, pdu)[..] == pdu[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16];
        if wpa1 {
            // WPA1 Group 1/2: Secure | MIC | Ack | Key Index, Key Length
            // = the GTK's, the raw GTK encrypted (hostapd sets no Encrypted
            // Key Data bit for WPA1).
            let ki = 0x0380 | ((GTK_IDX as u16) << 4) | ver;
            let g1 = ap_pdu(
                a.proto,
                ki,
                3,
                [0; 32],
                a.gtk.len(),
                &a.gtk,
                wrap,
                &ptk,
                false,
            );
            w.eapol_rx.push_back(frame::eapol_eth(&OWN, &BSSID, &g1));
        }
    } else if k.key_information & eapol::KI_KEY_MIC != 0 {
        let Some(ptk) = a.ptk.as_ref() else {
            return;
        };
        // wpa_supplicant_send_2_of_2 (WPA1): Key Index | ver | Secure | MIC,
        // Key Length copied.
        a.g2_ok = desc_ok
            && k.key_information == ((GTK_IDX as u16) << 4) | ver | 0x0300
            && k.key_length == a.gtk.len() as u16
            && k.replay_counter == 3
            && mic(ver, &ptk.kck, pdu)[..] == pdu[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16];
    }
}

/// A started, scanned station whose AP advertises `sec` and runs `auth`;
/// M1 is queued for the 4-way.
fn scanned_with(sec: &[u8], auth: Auth) -> (TestMac, Shared) {
    let reg = us_reg(false);
    let cfg = FwCfg {
        beacons: vec![(6, 50, beacon_sec(&BSSID, SSID, 6, Some(sec)))],
        send_m1: false,
        eth_hook: Some(authenticator),
        ..Default::default()
    };
    let (mut m, w) = started_mac(default_caps(), Some(&reg), cfg);
    block(m.hw_scan(&[], &[2412, 2437], None, false)).unwrap();
    take_sent(&w);
    w.lock().mgmt.clear();
    w.lock().eapol_rx.push_back(m1_of(&auth));
    *AUTH.lock() = Some(auth);
    (m, w)
}

fn auth_state() -> Auth {
    AUTH.lock().clone().unwrap()
}

/// `WMI_VDEV_INSTALL_KEY` as `ath11k_install_key` builds it.
fn install(idx: u32, pairwise: bool, wmi_cipher: u32, key: &[u8], mic_len: u32) -> WmiCmd {
    vdev_install_key_cmd(&VdevInstallKeyArg {
        vdev_id: 0,
        macaddr: BSSID,
        key_idx: idx,
        key_flags: if pairwise {
            WMI_KEY_PAIRWISE
        } else {
            WMI_KEY_GROUP
        },
        key_cipher: wmi_cipher,
        key_data: key.to_vec(),
        key_txmic_len: mic_len,
        key_rxmic_len: mic_len,
        ..Default::default()
    })
}

fn authorize() -> WmiCmd {
    peer_set_param_cmd(&BSSID, 0, peer_param::AUTHORIZE, 1)
}

/// The element `id` of the Association Request we sent.
fn assoc_elem(w: &Shared, id: u8) -> Option<Vec<u8>> {
    let g = w.lock();
    let f = g
        .mgmt
        .iter()
        .find(|f| f[0] == frame::stype::ASSOC_REQ as u8)?;
    frame::find_elem(&f[28..], id).map(|e| e.to_vec())
}

/// RSNE body: version 1, group `g`, pairwise list `p`, AKMs `akms`,
/// capabilities `caps`.
fn rsne(g: u8, p: &[u8], akms: &[u8], caps: u16) -> Vec<u8> {
    let mut b = vec![0x01, 0x00, 0x00, 0x0F, 0xAC, g];
    b.extend_from_slice(&(p.len() as u16).to_le_bytes());
    for &c in p {
        b.extend_from_slice(&[0x00, 0x0F, 0xAC, c]);
    }
    b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
    for &a in akms {
        b.extend_from_slice(&[0x00, 0x0F, 0xAC, a]);
    }
    b.extend_from_slice(&caps.to_le_bytes());
    let mut e = vec![0x30, b.len() as u8];
    e.extend_from_slice(&b);
    e
}

/// Our RSNE for a PSK join (`wpa_gen_wpa_ie_rsn`): the AP's group cipher,
/// our one pairwise cipher, PSK, MFPC + 16 PTKSA replay counters (the
/// beacon has WMM), no PMF.
fn our_rsne(g: u8, p: u8) -> Vec<u8> {
    rsne(g, &[p], &[2], 0x008C)
}

/// The WPA/WPA2 mixed-mode home router: RSN with CCMP + TKIP pairwise,
/// a TKIP group cipher, and a TKIP WPA1 element. wpa_supplicant picks
/// RSN, CCMP pairwise, the TKIP group; HT stays (only a TKIP pairwise
/// cipher limits mac80211 to legacy); the GTK is installed as TKIP with
/// its Michael keys in driver order.
fn smoke_ath11k_sec_mixed_mode_tkip_group() -> TestResult {
    run(|| {
        let ap_rsne = rsne(2, &[2, 4], &[2], 0);
        let ap_wpa = wpa::wpa_ie(Cipher::Tkip, Cipher::Tkip).unwrap();
        let mut sec = ap_rsne.clone();
        sec.extend_from_slice(&ap_wpa);
        let auth = Auth {
            proto: Proto::Rsn,
            pairwise: Cipher::Ccmp,
            group: Cipher::Tkip,
            m3_ies: sec.clone(),
            sta_ie: our_rsne(2, 4),
            gtk: tkip_gtk(),
            bad_m3_mic: false,
            ptk: None,
            m2_ok: false,
            m4_ok: false,
            g2_ok: false,
            igtk: None,
        };
        let (mut m, w) = scanned_with(&sec, auth);
        ensure!(block(m.connect(&wpa2_req())).is_ok(), "mixed-mode connect");
        let a = auth_state();
        ensure!(a.m2_ok && a.m4_ok, "M2 / M4 (version 2, our RSNE)");
        let l = m.link().ok_or("link")?;
        let p = l.rsn.as_ref().ok_or("plan")?;
        ensure!(
            p.proto == Proto::Rsn && p.pairwise == Cipher::Ccmp && p.group == Cipher::Tkip,
            "RSN, CCMP pairwise, TKIP group"
        );
        ensure!(l.mode == peer::ConnMode::Ht, "TKIP group keeps HT");
        ensure!(
            assoc_elem(&w, 48) == Some(our_rsne(2, 4)[2..].to_vec()),
            "our RSNE in the Association Request"
        );
        let sent = take_sent(&w);
        let tk = a.ptk.unwrap().tk;
        let gtk_cmd = install(
            GTK_IDX as u32,
            false,
            cipher::TKIP,
            &swapped(&tkip_gtk()),
            8,
        );
        ensure!(
            sent.contains(&install(0, true, cipher::AES_CCM, &tk, 0)),
            "PTK: AES-CCM, 16 octets"
        );
        ensure!(sent.contains(&gtk_cmd), "GTK: TKIP, Michael keys swapped");
        ensure!(l.authorized && sent.contains(&authorize()), "authorized");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_mixed_mode_tkip_group
);

/// GCMP-256 and CCMP-256 (pairwise and group): 32-octet keys through
/// ath11k's AES-GCM / AES-CCM selectors (`ath11k_install_key`).
fn smoke_ath11k_sec_256_bit_ciphers() -> TestResult {
    run(|| {
        for (suite, c, wmi) in [
            (9u8, Cipher::Gcmp256, cipher::AES_GCM),
            (10, Cipher::Ccmp256, cipher::AES_CCM),
            (8, Cipher::Gcmp, cipher::AES_GCM),
        ] {
            let ap_rsne = rsne(suite, &[suite], &[2], 0);
            let gtk = vec![0x3C; c.key_len()];
            let auth = Auth {
                proto: Proto::Rsn,
                pairwise: c,
                group: c,
                m3_ies: ap_rsne.clone(),
                sta_ie: our_rsne(suite, suite),
                gtk: gtk.clone(),
                bad_m3_mic: false,
                ptk: None,
                m2_ok: false,
                m4_ok: false,
                g2_ok: false,
                igtk: None,
            };
            let (mut m, w) = scanned_with(&ap_rsne, auth);
            ensure!(block(m.connect(&wpa2_req())).is_ok(), "connect");
            let a = auth_state();
            ensure!(a.m2_ok && a.m4_ok, "M2 / M4");
            let tk = a.ptk.unwrap().tk;
            ensure!(tk.len() == c.key_len(), "TK length = cipher key length");
            let sent = take_sent(&w);
            ensure!(
                sent.contains(&install(0, true, wmi, &tk, 0)),
                "PTK with the cipher's WMI selector"
            );
            ensure!(
                sent.contains(&install(GTK_IDX as u32, false, wmi, &gtk, 0)),
                "GTK with the cipher's WMI selector"
            );
            ensure!(m.link().is_some_and(|l| l.authorized), "authorized");
        }
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_sec_256_bit_ciphers);

/// WPA2 with TKIP pairwise only: mac80211 "WEP/TKIP use, limiting to
/// legacy" (no HT Capabilities in the Association Request), a version-1
/// handshake (HMAC-MD5, RC4 Key Data), PTK and GTK as TKIP with swapped
/// Michael keys.
fn smoke_ath11k_sec_tkip_pairwise_legacy() -> TestResult {
    run(|| {
        let ap_rsne = rsne(2, &[2], &[2], 0);
        let auth = Auth {
            proto: Proto::Rsn,
            pairwise: Cipher::Tkip,
            group: Cipher::Tkip,
            m3_ies: ap_rsne.clone(),
            sta_ie: our_rsne(2, 2),
            gtk: tkip_gtk(),
            bad_m3_mic: false,
            ptk: None,
            m2_ok: false,
            m4_ok: false,
            g2_ok: false,
            igtk: None,
        };
        let (mut m, w) = scanned_with(&ap_rsne, auth);
        ensure!(block(m.connect(&wpa2_req())).is_ok(), "TKIP connect");
        let a = auth_state();
        ensure!(a.m2_ok && a.m4_ok, "version-1 M2 / M4");
        ensure!(
            m.link().is_some_and(|l| l.mode == peer::ConnMode::Legacy),
            "legacy mode"
        );
        ensure!(
            assoc_elem(&w, frame::eid::HT_CAPABILITY).is_none(),
            "no HT Capabilities element"
        );
        let tk = a.ptk.unwrap().tk;
        let sent = take_sent(&w);
        ensure!(
            sent.contains(&install(0, true, cipher::TKIP, &swapped(&tk), 8)),
            "PTK: TKIP, Michael keys swapped"
        );
        ensure!(
            sent.contains(&install(
                GTK_IDX as u32,
                false,
                cipher::TKIP,
                &swapped(&tkip_gtk()),
                8
            )),
            "GTK: TKIP"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_tkip_pairwise_legacy
);

/// WPA1 (vendor element only, TKIP): our WPA element in the Association
/// Request and M2, descriptor 254, the PTK after 4/4, the GTK from the
/// WPA1 Group Key message, and only then `WMI_PEER_AUTHORIZE`.
fn smoke_ath11k_sec_wpa1_tkip() -> TestResult {
    run(|| {
        let ap_wpa = wpa::wpa_ie(Cipher::Tkip, Cipher::Tkip).unwrap();
        let auth = Auth {
            proto: Proto::Wpa,
            pairwise: Cipher::Tkip,
            group: Cipher::Tkip,
            m3_ies: ap_wpa.clone(),
            sta_ie: ap_wpa.clone(),
            gtk: tkip_gtk(),
            bad_m3_mic: false,
            ptk: None,
            m2_ok: false,
            m4_ok: false,
            g2_ok: false,
            igtk: None,
        };
        let (mut m, w) = scanned_with(&ap_wpa, auth);
        ensure!(block(m.connect(&wpa2_req())).is_ok(), "WPA1 connect");
        let a = auth_state();
        ensure!(a.m2_ok && a.m4_ok && a.g2_ok, "M2 / M4 / Group 2/2");
        let l = m.link().ok_or("link")?;
        ensure!(
            l.rsn.as_ref().is_some_and(|p| p.proto == Proto::Wpa),
            "WPA1 plan"
        );
        ensure!(l.mode == peer::ConnMode::Legacy, "legacy (TKIP)");
        ensure!(l.gtk_idx == Some(GTK_IDX), "GTK index from Key Information");
        ensure!(
            assoc_elem(&w, 48).is_none()
                && w.lock().mgmt.iter().any(|f| {
                    f[0] == frame::stype::ASSOC_REQ as u8
                        && f.windows(ap_wpa.len()).any(|x| x == &ap_wpa[..])
                }),
            "WPA element, no RSNE, in the Association Request"
        );
        let tk = a.ptk.unwrap().tk;
        let sent = take_sent(&w);
        let ptk_at = sent
            .iter()
            .position(|c| *c == install(0, true, cipher::TKIP, &swapped(&tk), 8));
        let gtk_at = sent.iter().position(|c| {
            *c == install(
                GTK_IDX as u32,
                false,
                cipher::TKIP,
                &swapped(&tkip_gtk()),
                8,
            )
        });
        let auth_at = sent.iter().position(|c| *c == authorize());
        ensure!(
            matches!((ptk_at, gtk_at, auth_at), (Some(p), Some(g), Some(z)) if p < g && g < z),
            "PTK, then GTK (group message), then authorize"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_sec_wpa1_tkip);

/// The failures wpa_supplicant deauthenticates for, and the MIC it never
/// answers: a WPA1 M3 with an RSNE the Beacon lacked ("Possible downgrade
/// attack detected", reason 17), a mixed-mode M3 whose WPA element
/// differs from the Beacon's (17), and a bad version-1 M3 MIC (dropped
/// until the 4-way times out).
fn smoke_ath11k_sec_handshake_negatives() -> TestResult {
    run(|| {
        let ap_wpa = wpa::wpa_ie(Cipher::Tkip, Cipher::Tkip).unwrap();
        let base = Auth {
            proto: Proto::Wpa,
            pairwise: Cipher::Tkip,
            group: Cipher::Tkip,
            m3_ies: ap_wpa.clone(),
            sta_ie: ap_wpa.clone(),
            gtk: tkip_gtk(),
            bad_m3_mic: false,
            ptk: None,
            m2_ok: false,
            m4_ok: false,
            g2_ok: false,
            igtk: None,
        };
        // Downgrade: RSNE in 3/4, none in the Beacon.
        let mut down = ap_wpa.clone();
        down.extend_from_slice(&rsne(2, &[2], &[2], 0));
        let (mut m, w) = scanned_with(
            &ap_wpa,
            Auth {
                m3_ies: down,
                ..base.clone()
            },
        );
        let (r, err, detail) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err_and(|e| e.errno == errno::EPROTO) && err == step::EAPOL_PROTO && detail == 4,
            "downgrade → EAPOL_PROTO / RSN IE mismatch"
        );
        ensure!(
            deauth_reason(&w) == Some(17),
            "deauthenticated with WLAN_REASON_IE_IN_4WAY_DIFFERS"
        );
        // Mixed-mode AP whose 3/4 WPA element is not the Beacon's.
        let ap_rsne = rsne(2, &[2, 4], &[2], 0);
        let mut sec = ap_rsne.clone();
        sec.extend_from_slice(&ap_wpa);
        let mut other = ap_rsne.clone();
        other.extend_from_slice(&wpa::wpa_ie(Cipher::Ccmp, Cipher::Tkip).unwrap());
        let (mut m, w) = scanned_with(
            &sec,
            Auth {
                proto: Proto::Rsn,
                pairwise: Cipher::Ccmp,
                m3_ies: other,
                sta_ie: our_rsne(2, 4),
                ..base.clone()
            },
        );
        let (r, err, detail) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err() && err == step::EAPOL_PROTO && detail == 4,
            "WPA element mismatch in 3/4"
        );
        ensure!(deauth_reason(&w) == Some(17), "reason 17");
        // A bad HMAC-MD5 on a TKIP 3/4: dropped, the 4-way times out.
        let ap_rsne = rsne(2, &[2], &[2], 0);
        let (mut m, _w) = scanned_with(
            &ap_rsne,
            Auth {
                proto: Proto::Rsn,
                m3_ies: ap_rsne.clone(),
                sta_ie: our_rsne(2, 2),
                bad_m3_mic: true,
                ..base
            },
        );
        let (r, err, _) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err_and(|e| e.errno == errno::ETIMEDOUT) && err == step::EAPOL_MIC,
            "bad M3 MIC → EAPOL_MIC timeout"
        );
        ensure!(
            m.link().is_none() && !auth_state().m4_ok,
            "no M4, torn down"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_handshake_negatives
);

/// The reason of the last Deauthentication we sent.
fn deauth_reason(w: &Shared) -> Option<u16> {
    let g = w.lock();
    g.mgmt
        .iter()
        .rev()
        .find(|f| f[0] == frame::stype::DEAUTH as u8)
        .map(|f| u16::from_le_bytes([f[24], f[25]]))
}

/// `wpa_supplicant_ssid_bss_match` / `wpa_supplicant_set_suites` without
/// I/O: RSN over WPA1, WPA1 when RSN does not match a PSK, the
/// `wpa_pick_pairwise_cipher` order, unsupported ciphers, TKIP and PMF.
fn smoke_ath11k_sec_select_rsn_suites() -> TestResult {
    use super::mac::sec::{self, refuse};
    run(|| {
        let psk = SecurityConfig::Wpa2 { psk: PMK };
        let sae = SecurityConfig::Wpa3 {
            password: b"pw".to_vec(),
        };
        let ap_wpa = wpa::wpa_ie(Cipher::Tkip, Cipher::Tkip).unwrap();
        let ies = |parts: &[&[u8]]| frame::ParsedIes::parse(&parts.concat());
        let pick = |p: &[&[u8]], s: &SecurityConfig| {
            sec::select_rsn(&ies(p), 0x0411, s).map(|r| r.map(|(plan, _)| plan))
        };
        // RSN preferred on a mixed AP; the AP's WPA element is retained.
        let mixed = rsne(2, &[2, 4], &[2], 0);
        let p = pick(&[&mixed, &ap_wpa], &psk).unwrap().unwrap();
        ensure!(
            p.proto == Proto::Rsn
                && p.pairwise == Cipher::Ccmp
                && p.group == Cipher::Tkip
                && p.ap_wpa_ie.as_deref() == Some(&ap_wpa[..])
                && p.ap_rsn_ie == mixed,
            "RSN on a mixed AP"
        );
        // wpa_pick_pairwise_cipher: CCMP-256 > GCMP-256 > CCMP > GCMP > TKIP.
        let p = pick(&[&rsne(4, &[2, 4, 9, 8], &[2], 0)], &psk)
            .unwrap()
            .unwrap();
        ensure!(p.pairwise == Cipher::Gcmp256, "GCMP-256 over CCMP");
        let p = pick(&[&rsne(4, &[8, 10], &[2], 0)], &psk).unwrap().unwrap();
        ensure!(p.pairwise == Cipher::Ccmp256, "CCMP-256 over GCMP-128");
        // A WPA3-only RSNE with a PSK WPA1 element: a PSK joins WPA1.
        let sae_only = rsne(4, &[4], &[8], 0x00C0);
        let p = pick(&[&sae_only, &ap_wpa], &psk).unwrap().unwrap();
        ensure!(
            p.proto == Proto::Wpa && p.pairwise == Cipher::Tkip && !p.mfp,
            "WPA1 fallback"
        );
        ensure!(
            p.ap_rsn_ie == sae_only,
            "the RSNE is kept for the 3/4 downgrade check"
        );
        // ...but SAE never uses WPA1.
        ensure!(
            pick(&[&ap_wpa], &sae) == Err(refuse::RSN),
            "SAE with only a WPA element"
        );
        // WEP-40 group, no WPA element: no usable element.
        ensure!(
            pick(&[&rsne(1, &[4], &[2], 0)], &psk) == Err(refuse::RSN),
            "WEP-40 group refused"
        );
        // Only a "use group cipher" pairwise selector: nothing to pick.
        ensure!(
            pick(&[&rsne(4, &[0], &[2], 0)], &psk) == Err(refuse::RSN),
            "no supported pairwise cipher"
        );
        // A WPA1 element with an 802.1X AKM only.
        let mut eap = ap_wpa.clone();
        let n = eap.len();
        eap[n - 1] = 1;
        ensure!(pick(&[&eap], &psk) == Err(refuse::RSN), "WPA1 without PSK");
        // TKIP pairwise cannot carry MFP: off with MFPC, refused with MFPR.
        let p = pick(&[&rsne(2, &[2], &[2], 0x0080)], &psk)
            .unwrap()
            .unwrap();
        ensure!(!p.mfp, "TKIP: no MFP");
        ensure!(
            pick(&[&rsne(2, &[2], &[2], 0x00C0)], &psk) == Err(refuse::PMF),
            "TKIP with MFPR refused"
        );
        // Our WPA1 element (wpa_gen_wpa_ie_wpa) for the association.
        let wpa1 = pick(&[&ap_wpa], &psk).unwrap().unwrap();
        ensure!(sec::assoc_ies(&wpa1, &[]) == ap_wpa, "our WPA element");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_select_rsn_suites
);

/// RSNE with PMF fields: [`rsne`] + PMKID count 0 + group management
/// cipher 00-0F-AC:`gmc`.
fn rsne_pmf(g: u8, p: u8, caps: u16, gmc: u8) -> Vec<u8> {
    let mut e = rsne(g, &[p], &[2], caps);
    e.extend_from_slice(&[0x00, 0x00, 0x00, 0x0F, 0xAC, gmc]);
    e[1] += 6;
    e
}

/// A group-addressed Deauthentication from the AP protected with `cipher`
/// under `igtk` (key 4); `bad` flips a MIC bit.
fn bip_deauth(cipher: narf_crypto::bip::Cipher, igtk: &[u8], ipn: u64, bad: bool) -> Vec<u8> {
    let hdr = frame::mgmt_hdr(frame::stype::DEAUTH, &[0xFF; 6], &BSSID, &BSSID);
    let mut body = vec![3, 0];
    let mut tx = ipn - 1;
    narf_crypto::bip::protect_mmie(cipher, igtk, 4, &mut tx, &hdr, &mut body).unwrap();
    if bad {
        let n = body.len();
        body[n - 1] ^= 1;
    }
    let mut f = hdr;
    f.extend_from_slice(&body);
    f
}

/// SEC-3, PMF beyond BIP-CMAC-128: wpas_set_mgmt_group_cipher takes the
/// AP's BIP-GMAC-256 (ath11k advertises all four BIP suites and leaves
/// them to software, `ath11k_mac_op_set_key` returns 1); our RSNE names
/// it, the 32-octet IGTK from 3/4 verifies a group-addressed
/// Deauthentication (accepted → link loss), and a bad MIC or a CMAC-128
/// MMIE is dropped. A 16-octet IGTK KDE under GMAC-256 fails the 4-way
/// ("Invalid IGTK KDE length", EAPOL_GTK detail 5).
fn smoke_ath11k_sec_pmf_bip_gmac256() -> TestResult {
    use narf_crypto::bip::Cipher as Bip;
    run(|| {
        let ap_rsne = rsne_pmf(4, 4, 0x0080, 12);
        let igtk = vec![0x9E; 32];
        let base = Auth {
            proto: Proto::Rsn,
            pairwise: Cipher::Ccmp,
            group: Cipher::Ccmp,
            m3_ies: ap_rsne.clone(),
            sta_ie: rsne_pmf(4, 4, 0x008C, 12),
            gtk: GTK.to_vec(),
            bad_m3_mic: false,
            ptk: None,
            m2_ok: false,
            m4_ok: false,
            g2_ok: false,
            igtk: Some(igtk.clone()),
        };
        let (mut m, w) = scanned_with(&ap_rsne, base.clone());
        ensure!(block(m.connect(&wpa2_req())).is_ok(), "PMF connect");
        ensure!(
            auth_state().m2_ok,
            "M2 carries our RSNE naming BIP-GMAC-256"
        );
        let l = m.link().ok_or("link")?;
        ensure!(
            l.sta.mfp
                && l.rsn
                    .as_ref()
                    .is_some_and(|p| p.mgmt_group == Some(Bip::Gmac256)),
            "MFP with BIP-GMAC-256"
        );
        for f in [
            bip_deauth(Bip::Gmac256, &igtk, 2, true),
            bip_deauth(Bip::Cmac128, &igtk[..16], 3, false),
        ] {
            w.lock()
                .events
                .push_back(super::mgmt_rx_event(6, 60, 2437, 0, &f));
            ensure!(block(m.poll()).is_none(), "bad / wrong-suite MMIE dropped");
        }
        w.lock().events.push_back(super::mgmt_rx_event(
            6,
            60,
            2437,
            0,
            &bip_deauth(Bip::Gmac256, &igtk, 4, false),
        ));
        ensure!(
            matches!(block(m.poll()), Some(LinkLoss::Deauth { reason: 3, .. })),
            "BIP-GMAC-256 protected deauth accepted"
        );
        // A 16-octet IGTK where GMAC-256 needs 32.
        let (mut m, _w) = scanned_with(
            &ap_rsne,
            Auth {
                igtk: Some(vec![0x9E; 16]),
                ..base
            },
        );
        let (r, err, detail) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err() && err == step::EAPOL_GTK && detail == 5,
            "IGTK KDE length"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_sec_pmf_bip_gmac256);

/// SEC-6: the supplicant's EAPOL goes out as wpa_supplicant's
/// `wpa_ether_send` sends it over the nl80211 control port —
/// `NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT` while no PTK is installed
/// (`!wpa_sm_has_ptk_installed`) — so 4/4, queued before the PTK it
/// completes is installed, can never be encrypted with it; once the PTK
/// is in, EAPOL (here the WPA1 Group 2/2) is protected.
fn smoke_ath11k_sec_eapol_no_encrypt() -> TestResult {
    run(|| {
        // WPA2-PSK through the built-in CCMP authenticator: M2, M4.
        let (mut m, w) = scanned_mac(FwCfg {
            eapol: true,
            ..Default::default()
        });
        ensure!(block(m.connect(&wpa2_req())).is_ok(), "WPA2 connect");
        ensure!(
            w.lock().eapol_no_encrypt == [true, true],
            "2/4 and 4/4 with DONT_ENCRYPT"
        );
        // WPA1: M2, M4 unprotected; Group 2/2 after the PTK protected.
        let ap_wpa = wpa::wpa_ie(Cipher::Tkip, Cipher::Tkip).unwrap();
        let (mut m, w) = scanned_with(
            &ap_wpa,
            Auth {
                proto: Proto::Wpa,
                pairwise: Cipher::Tkip,
                group: Cipher::Tkip,
                m3_ies: ap_wpa.clone(),
                sta_ie: ap_wpa.clone(),
                gtk: tkip_gtk(),
                bad_m3_mic: false,
                ptk: None,
                m2_ok: false,
                m4_ok: false,
                g2_ok: false,
                igtk: None,
            },
        );
        ensure!(block(m.connect(&wpa2_req())).is_ok(), "WPA1 connect");
        ensure!(
            w.lock().eapol_no_encrypt == [true, true, false],
            "4/4 clear, 2/2 under the PTK"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_sec_eapol_no_encrypt);

/// The last EAPOL-Key frame the station sent, as (Key Information,
/// replay counter, MIC ok under `kck` with version `ver`).
fn last_key_frame(w: &Shared, kck: &[u8], ver: u16) -> Option<(u16, u64, bool)> {
    let g = w.lock();
    let (_, pdu) = frame::parse_eapol_eth(g.eth_tx.last()?)?;
    let k = KeyFrame::decode(&pdu[4..], 16)?;
    let ok = mic(ver, kck, pdu)[..] == pdu[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + 16];
    Some((k.key_information, k.replay_counter, ok))
}

/// wpa_supplicant `wpa_supplicant_event_michael_mic_failure` on a TKIP
/// group: every failure is reported (EAPOL-Key Request | Error | Secure
/// | MIC, request counter 0, 1, 2…; Key Type for a pairwise failure); a
/// failure 60 s after the last is only reported; a second within 60 s
/// starts countermeasures — the report is flushed out, then a
/// Deauthentication with `WLAN_REASON_MICHAEL_MIC_FAILURE` (14) — and a
/// TKIP join is refused (EBUSY) until 60 s have passed, then allowed.
fn smoke_ath11k_sec_tkip_countermeasures() -> TestResult {
    run(|| {
        let ap_rsne = rsne(2, &[2, 4], &[2], 0);
        let auth = Auth {
            proto: Proto::Rsn,
            pairwise: Cipher::Ccmp,
            group: Cipher::Tkip,
            m3_ies: ap_rsne.clone(),
            sta_ie: our_rsne(2, 4),
            gtk: tkip_gtk(),
            bad_m3_mic: false,
            ptk: None,
            m2_ok: false,
            m4_ok: false,
            g2_ok: false,
            igtk: None,
        };
        let (mut m, w) = scanned_with(&ap_rsne, auth.clone());
        ensure!(block(m.connect(&wpa2_req())).is_ok(), "connect");
        let kck = auth_state().ptk.unwrap().kck;
        // First (group) failure: reported, the association stays.
        w.lock().mic_failures.push((BSSID, true));
        ensure!(block(m.poll()).is_none(), "one failure: still associated");
        ensure!(
            last_key_frame(&w, &kck, 2) == Some((0x0F02, 0, true)),
            "group report: Request | Error | Secure | MIC | ver 2, counter 0"
        );
        // 61 s later: again only a report.
        w.lock().now += 61_000;
        w.lock().mic_failures.push((BSSID, true));
        ensure!(block(m.poll()).is_none(), "61 s apart: no countermeasures");
        ensure!(
            last_key_frame(&w, &kck, 2).is_some_and(|(_, rc, ok)| rc == 1 && ok),
            "second report, counter 1"
        );
        // A pairwise failure right after: countermeasures.
        w.lock().dp_calls.clear();
        w.lock().mic_failures.push((BSSID, false));
        let loss = block(m.poll());
        ensure!(
            matches!(
                loss,
                Some(LinkLoss::Supplicant {
                    reason: 14,
                    step: 296,
                    detail: 1
                })
            ),
            "deauthenticated for Michael MIC failure"
        );
        ensure!(
            w.lock()
                .eth_tx
                .iter()
                .rev()
                .find_map(|f| {
                    let (_, pdu) = frame::parse_eapol_eth(f)?;
                    KeyFrame::decode(&pdu[4..], 16)
                })
                .is_some_and(|k| k.key_information == 0x0F0A && k.replay_counter == 2),
            "pairwise report (Key Type), counter 2, before the deauth"
        );
        ensure!(w.lock().dp_calls.contains(&"flush"), "report flushed out");
        ensure!(deauth_reason(&w) == Some(14), "reason 14 on the air");
        // A TKIP join during the 60 s: refused.
        let (r, err, detail) = latched(|| block(m.connect(&wpa2_req())));
        ensure!(
            r.is_err_and(|e| e.errno == errno::EBUSY)
                && err == step::CONNECT_UNSUPPORTED
                && detail == 5,
            "TKIP join refused during countermeasures"
        );
        // After them: allowed again.
        w.lock().now += 60_001;
        w.lock().eapol_rx.push_back(m1_of(&auth));
        *AUTH.lock() = Some(auth);
        ensure!(
            block(m.connect(&wpa2_req())).is_ok(),
            "TKIP join after the countermeasure window"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_tkip_countermeasures
);

/// SEC-3, SAE-EXT-KEY (AKM 24) over group 19: with an H2E AP offering
/// AKMs 8 and 24 a password picks 24 (wpa_supplicant's order), the SAE
/// Commits carry the AKM Suite Selector element and the 4-way runs with
/// descriptor version 0 and HMAC-SHA-256 MICs (the fake AP verifies M2 /
/// M4 for AKM 24). Without H2E the same AP is joined with AKM 8; an
/// AKM-24-only AP without H2E is refused (NO_SAE).
fn smoke_ath11k_sec_sae_ext_key() -> TestResult {
    use super::mac::sec::{self, refuse};
    run(|| {
        let pw = b"wpa3-ext-key".to_vec();
        let rsnxe = [0xF4, 0x01, 0x20];
        let ap_rsne = rsne(4, &[4], &[8, 24], 0x00CC);
        let mut sec_ies = ap_rsne.clone();
        sec_ies.extend_from_slice(&rsnxe);
        // Our RSNE: AKM 24, MFPC | MFPR | 16 PTKSA, PMKID count 0,
        // BIP-CMAC-128; then our RSNXE (H2E).
        let mut ours = rsne(4, &[4], &[24], 0x00CC);
        ours.extend_from_slice(&[0x00, 0x00, 0x00, 0x0F, 0xAC, 0x06]);
        ours[1] += 6;
        ours.extend_from_slice(&rsnxe);
        let reg = us_reg(false);
        let cfg = FwCfg {
            beacons: vec![(6, 50, beacon_sec(&BSSID, SSID, 6, Some(&sec_ies)))],
            eapol: true,
            ap_sec_ies: Some(sec_ies.clone()),
            sta_ies: Some(ours),
            sae: Some(SaeAp {
                password: pw.clone(),
                h2e: true,
                ext_key: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let (mut m, w) = started_mac(default_caps(), Some(&reg), cfg);
        block(m.hw_scan(&[], &[2412, 2437], None, false)).unwrap();
        let req = AssociateRequest {
            security: SecurityConfig::Wpa3 {
                password: pw.clone(),
            },
            ..wpa2_req()
        };
        ensure!(block(m.connect(&req)).is_ok(), "AKM 24 connect");
        ensure!(
            m.link()
                .and_then(|l| l.rsn.as_ref())
                .is_some_and(|p| p.key_mgmt == KeyMgmt::SaeExtKey && p.pmf_required),
            "AKM 24 chosen, PMF required"
        );
        let g = w.lock();
        ensure!(
            g.ap.sae_rx.first().is_some_and(|(t, st, body)| *t == 1
                && *st == 126
                && body.len() > 98
                && body.windows(4).any(|x| x == [0x00, 0x0F, 0xAC, 24])),
            "H2E Commit with the AKM Suite Selector"
        );
        ensure!(
            g.ap.km == Some(KeyMgmt::SaeExtKey) && g.ap.m2_mic_ok && g.ap.m2_rsn_ok && g.ap.m4_ok,
            "AKM-24 4-way (HMAC-SHA-256 MICs) with the SAE PMK"
        );
        drop(g);
        // Selection without H2E.
        let wpa3 = SecurityConfig::Wpa3 { password: pw };
        let ies = |parts: &[&[u8]]| frame::ParsedIes::parse(&parts.concat());
        let p = sec::select_rsn(&ies(&[&ap_rsne]), 0x0411, &wpa3)
            .unwrap()
            .unwrap()
            .0;
        ensure!(p.key_mgmt == KeyMgmt::Sae, "no H2E: AKM 8");
        ensure!(
            sec::select_rsn(&ies(&[&rsne(4, &[4], &[24], 0x00CC)]), 0x0411, &wpa3)
                == Err(refuse::NO_SAE),
            "AKM 24 only, no H2E: refused"
        );
        let p = sec::select_rsn(&ies(&[&ap_rsne, &rsnxe]), 0x0411, &wpa3)
            .unwrap()
            .unwrap()
            .0;
        ensure!(
            p.key_mgmt == KeyMgmt::SaeExtKey
                && p.sae_h2e
                && sec::sta_rsnxe(&p) == Some(rsnxe.to_vec()),
            "H2E: AKM 24 with our RSNXE"
        );
        Ok(())
    })
}
kernel_test_in!("drivers/wireless/ath11k", smoke_ath11k_sec_sae_ext_key);

/// SEC-4, PMKSA caching for the in-kernel SAE SME (wpa_supplicant
/// `pmksa_cache` + `sme_send_authentication`): after a full SAE join the
/// PMKSA is cached; the next join to the same AP and network uses Open
/// System authentication, names the PMKID in its RSNE (Association
/// Request and M2) and runs the 4-way with the cached PMK. A changed
/// password does not match the entry (full SAE). An AP that rejects the
/// cached association (WLAN_STATUS_INVALID_PMKID) makes the join drop the
/// entry and fall back to full SAE at once (`sme_event_assoc_reject`); the
/// PMKSA of that SAE stays (wpa_supplicant adds it when SAE completes,
/// before the association) and serves the next join.
fn smoke_ath11k_sec_sae_pmksa_caching() -> TestResult {
    run(|| {
        let pw = b"wpa3-pmksa".to_vec();
        let rsnxe = [0xF4, 0x01, 0x20];
        let ap_rsne = rsne(4, &[4], &[8], 0x00CC);
        let mut sec_ies = ap_rsne.clone();
        sec_ies.extend_from_slice(&rsnxe);
        // Our RSNE: AKM 8, MFPC | MFPR | 16 PTKSA, then `pmkid` (count 1 +
        // PMKID) or count 0, BIP-CMAC-128; then our RSNXE.
        let ours = |pmkid: Option<[u8; 16]>| {
            let mut e = rsne(4, &[4], &[8], 0x00CC);
            match pmkid {
                Some(id) => {
                    e.extend_from_slice(&[0x01, 0x00]);
                    e.extend_from_slice(&id);
                    e[1] += 18;
                }
                None => {
                    e.extend_from_slice(&[0x00, 0x00]);
                    e[1] += 2;
                }
            }
            e.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x06]);
            e[1] += 4;
            e.extend_from_slice(&rsnxe);
            e
        };
        let reg = us_reg(false);
        let cfg = FwCfg {
            beacons: vec![(6, 50, beacon_sec(&BSSID, SSID, 6, Some(&sec_ies)))],
            eapol: true,
            ap_sec_ies: Some(sec_ies.clone()),
            sta_ies: Some(ours(None)),
            sae: Some(SaeAp {
                password: pw.clone(),
                h2e: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let (mut m, w) = started_mac(default_caps(), Some(&reg), cfg);
        block(m.hw_scan(&[], &[2412, 2437], None, false)).unwrap();
        let req = |pw: &[u8]| AssociateRequest {
            security: SecurityConfig::Wpa3 {
                password: pw.to_vec(),
            },
            ..wpa2_req()
        };
        let sae_frames = |w: &Shared| w.lock().ap.sae_rx.len();
        let open_auths = |w: &Shared| {
            w.lock()
                .mgmt
                .iter()
                .filter(|f| f[0] == frame::stype::AUTH as u8 && f[24] == 0)
                .count()
        };
        // 1. Full SAE; the PMKSA is cached.
        ensure!(block(m.connect(&req(&pw))).is_ok(), "first SAE join");
        let pmkid = w.lock().ap.pmkid.ok_or("AP PMKID")?;
        ensure!(
            sae_frames(&w) == 2 && open_auths(&w) == 0,
            "Commit + Confirm"
        );
        ensure!(w.lock().ap.m4_ok, "4-way with the SAE PMK");
        block(m.disassociate()).map_err(|_| "disassociate")?;
        // 2. PMKSA caching: Open System, the PMKID in the RSNE.
        w.lock().mgmt.clear();
        w.lock().ap.m4_ok = false;
        set_cfg(&w, |c| c.sta_ies = Some(ours(Some(pmkid))));
        ensure!(block(m.connect(&req(&pw))).is_ok(), "cached join");
        ensure!(
            sae_frames(&w) == 2 && open_auths(&w) == 1,
            "no SAE frames, one Open System authentication"
        );
        let mut want = ours(Some(pmkid));
        want.truncate(want.len() - rsnxe.len());
        ensure!(
            assoc_elem(&w, 48) == Some(want[2..].to_vec()),
            "PMKID in the Association Request RSNE"
        );
        let g = w.lock();
        ensure!(
            g.ap.m2_rsn_ok && g.ap.m2_mic_ok && g.ap.m4_ok,
            "M2 names the PMKID; 4-way with the cached PMK"
        );
        drop(g);
        block(m.disassociate()).map_err(|_| "disassociate")?;
        // 3. Another password: no match, full SAE (the AP then has this
        // password too).
        w.lock().mgmt.clear();
        set_cfg(&w, |c| {
            c.sta_ies = Some(ours(None));
            c.sae.as_mut().unwrap().password = b"another-pw".to_vec();
        });
        ensure!(
            block(m.connect(&req(b"another-pw"))).is_ok(),
            "new password"
        );
        ensure!(sae_frames(&w) == 4 && open_auths(&w) == 0, "full SAE again");
        block(m.disassociate()).map_err(|_| "disassociate")?;
        // 4. The AP rejects the cached association (status 53): the entry
        // goes and the join falls back to SAE, whose association is then
        // accepted.
        w.lock().mgmt.clear();
        let pmkid2 = w.lock().ap.pmkid.ok_or("second PMKID")?;
        set_cfg(&w, |c| {
            c.assoc_status = Some(53);
            c.sta_ies = Some(ours(Some(pmkid2)));
        });
        // The fake AP answers every association with `assoc_status`; flip
        // it to success once the cached attempt has been rejected.
        let (r, _, _) = latched(|| block(m.connect(&req(b"another-pw"))));
        ensure!(r.is_err(), "both attempts rejected by the 53-AP");
        ensure!(
            open_auths(&w) == 1 && sae_frames(&w) == 6,
            "Open System + rejected association, then full SAE"
        );
        let pmkid3 = w.lock().ap.pmkid.ok_or("fallback PMKID")?;
        set_cfg(&w, |c| {
            c.assoc_status = Some(0);
            c.sta_ies = Some(ours(Some(pmkid3)));
        });
        w.lock().mgmt.clear();
        ensure!(
            block(m.connect(&req(b"another-pw"))).is_ok(),
            "the fallback SAE's PMKSA serves the next join"
        );
        ensure!(
            sae_frames(&w) == 6 && open_auths(&w) == 1 && w.lock().ap.m2_rsn_ok,
            "Open System with the new PMKID"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_sae_pmksa_caching
);

/// `ath11k_install_key(DISABLE_KEY)` of the PTK as Linux builds it: cipher
/// NONE, no key data, but `key_len = key->keylen` (mac.c:4364-4384) and
/// so a zeroed `ARRAY_BYTE` of that length (wmi.c:1834-1870).
fn delete_ptk(key_len: u32) -> WmiCmd {
    vdev_install_key_cmd(&VdevInstallKeyArg {
        vdev_id: 0,
        macaddr: BSSID,
        key_idx: 0,
        key_flags: WMI_KEY_PAIRWISE,
        key_cipher: cipher::NONE,
        null_key_len: key_len,
        ..Default::default()
    })
}

/// F-CMD-04 call sites: every DISABLE_KEY carries the deleted key's
/// `key->keylen` — mac80211's `WLAN_KEY_LEN_*`: 16 for CCMP-128, 32 for
/// GCMP-256 and TKIP (TK + both Michael keys) — on the in-kernel
/// supplicant's teardown, and on an external supplicant's PTK replacement
/// (`ieee80211_key_replace`) and DEL_KEY. A zero-length delete (the old
/// NARF form) is never sent.
fn smoke_ath11k_sec_disable_key_lengths() -> TestResult {
    run(|| {
        for (suite, c, len) in [
            (4u8, Cipher::Ccmp, 16u32),
            (9, Cipher::Gcmp256, 32),
            (2, Cipher::Tkip, 32),
        ] {
            let ap_rsne = rsne(suite, &[suite], &[2], 0);
            let gtk = if c == Cipher::Tkip {
                tkip_gtk()
            } else {
                vec![0x3C; c.key_len()]
            };
            let auth = Auth {
                proto: Proto::Rsn,
                pairwise: c,
                group: c,
                m3_ies: ap_rsne.clone(),
                sta_ie: our_rsne(suite, suite),
                gtk,
                bad_m3_mic: false,
                ptk: None,
                m2_ok: false,
                m4_ok: false,
                g2_ok: false,
                igtk: None,
            };
            let (mut m, w) = scanned_with(&ap_rsne, auth);
            ensure!(block(m.connect(&wpa2_req())).is_ok(), "connect");
            take_sent(&w);
            block(m.disassociate()).map_err(|_| "disassociate")?;
            let sent = take_sent(&w);
            ensure!(
                sent.contains(&delete_ptk(len)),
                "teardown DISABLE_KEY length"
            );
            ensure!(!sent.contains(&delete_ptk(0)), "no zero-length delete");
        }
        // External supplicant: CCMP-256 PTK, a replacement, then DEL_KEY.
        let ap_rsne = rsne(10, &[10], &[2], 0);
        let reg = us_reg(false);
        let cfg = FwCfg {
            beacons: vec![(6, 50, beacon_sec(&BSSID, SSID, 6, Some(&ap_rsne)))],
            ..Default::default()
        };
        let (mut m, w) = started_mac(default_caps(), Some(&reg), cfg);
        block(m.hw_scan(&[], &[2412, 2437], None, false)).unwrap();
        let ext = ExternalSecurity {
            use_mfp: false,
            privacy: true,
            control_port: ControlPort {
                enabled: true,
                ethertype: 0x888e,
                no_encrypt: true,
                over_nl80211: true,
                no_preauth: false,
            },
        };
        let req = AssociateRequest {
            security: SecurityConfig::External(ext),
            ie: our_rsne(10, 10),
            ..wpa2_req()
        };
        ensure!(block(m.connect(&req)).is_ok(), "external connect");
        let ptk = |b: u8| narf_wireless::KeyParams {
            idx: 0,
            pairwise: true,
            peer: Some(BSSID),
            cipher: narf_wireless::CIPHER_SUITE_CCMP_256,
            key: vec![b; 32],
            seq: Vec::new(),
            default_mgmt: false,
        };
        take_sent(&w);
        ensure!(block(m.ext_add_key(&ptk(0x11))).is_ok(), "PTK");
        ensure!(
            !take_sent(&w)
                .iter()
                .any(|c| *c == delete_ptk(32) || *c == delete_ptk(0)),
            "first PTK: nothing deleted"
        );
        ensure!(block(m.ext_add_key(&ptk(0x22))).is_ok(), "PTK replacement");
        ensure!(
            take_sent(&w).contains(&delete_ptk(32)),
            "replacement deletes the old 32-octet PTK"
        );
        ensure!(block(m.ext_del_key(0, true)).is_ok(), "DEL_KEY");
        let sent = take_sent(&w);
        ensure!(
            sent.contains(&delete_ptk(32)) && !sent.contains(&delete_ptk(0)),
            "DEL_KEY carries key_len 32"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_disable_key_lengths
);

/// The autoconnect's BSS choice for a PMK (`ath11k.ssid=` +
/// `ath11k.psk=`): RSN (WPA2) and WPA1 BSSes alike, the strongest wins —
/// wpa_supplicant's default `proto=WPA RSN` network matches either
/// (`wpa_supplicant_ssid_bss_match`) and ranks WPA-capable BSSes together
/// (`wpa_scan_result_compar`); WEP, WPA3-only and Open stay out, and a
/// WPA1 BSS is not picked without a key.
fn smoke_ath11k_sec_autoconnect_picks_wpa1() -> TestResult {
    use narf_wireless::scan::BssSecurity;
    use narf_wireless::BssInfo;
    run(|| {
        let b = |last: u8, rssi: i8, security: BssSecurity| BssInfo {
            bssid: [2, 0, 0, 0, 0, last],
            ssid: SSID.to_vec(),
            frequency_mhz: 2437,
            channel: 6,
            rssi,
            security,
        };
        let pick = |list: &[BssInfo], key: bool| {
            super::super::autoconnect::pick(list, SSID, key).map(|x| x.bssid[5])
        };
        let list = [
            b(1, -70, BssSecurity::Wpa2),
            b(2, -40, BssSecurity::Wpa),
            b(3, -20, BssSecurity::Wep),
            b(4, -10, BssSecurity::Wpa3),
        ];
        ensure!(pick(&list, true) == Some(2), "stronger WPA1 over WPA2");
        ensure!(pick(&list[..1], true) == Some(1), "WPA2 alone");
        ensure!(
            pick(&list[2..], true).is_none(),
            "WEP / WPA3-only refused for a PMK"
        );
        ensure!(pick(&list[1..2], false).is_none(), "WPA1 needs a key");
        let open = [b(5, -60, BssSecurity::Open), b(2, -40, BssSecurity::Wpa)];
        ensure!(pick(&open, false) == Some(5), "Open without a key");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_autoconnect_picks_wpa1
);

/// The advertised wiphy ciphers are exactly Linux ath11k's
/// `cipher_suites[]` (mac.c `__ath11k_mac_register`), in its order, for
/// both builds (the built-in netdev's `cipher_suites()` and the module's
/// REGISTER_WIPHY use this one list): WLAN_CIPHER_SUITE_TKIP, CCMP,
/// AES_CMAC, BIP_CMAC_256, BIP_GMAC_128, BIP_GMAC_256, GCMP, GCMP_256,
/// CCMP_256. Each data suite has a WMI key selector, each BIP suite the
/// host BIP; WEP (not in ath11k's list) has neither.
fn smoke_ath11k_sec_cipher_suites_match_linux() -> TestResult {
    use super::mac::sec::bip_cipher;
    run(|| {
        let linux: [u32; 9] = [
            0x000f_ac02,
            0x000f_ac04,
            0x000f_ac06,
            0x000f_ac0d,
            0x000f_ac0b,
            0x000f_ac0c,
            0x000f_ac08,
            0x000f_ac09,
            0x000f_ac0a,
        ];
        ensure!(super::mac::CIPHER_SUITES == linux, "ath11k cipher_suites[]");
        for s in linux {
            let data = super::mac::firmware_key_cipher(s).is_some();
            let bip = bip_cipher(s).is_some();
            ensure!(
                data != bip,
                "each suite is a WMI data cipher xor a host BIP"
            );
        }
        for wep in [0x000f_ac01, 0x000f_ac05] {
            ensure!(
                super::mac::firmware_key_cipher(wep).is_none() && bip_cipher(wep).is_none(),
                "WEP is not advertised or installed"
            );
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_sec_cipher_suites_match_linux
);
