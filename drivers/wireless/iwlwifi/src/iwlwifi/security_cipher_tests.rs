// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! GCMP-128/256 and BIP-GMAC-128/256 station keys: the negotiated suites'
//! key lengths through the 4-way handshake, SEC_KEY_CMD v1 cipher flags
//! (Linux mld/key.c `iwl_mld_get_key_flags`, fw/api/datapath.h) and the AP
//! offer selection. The handshake peer below derives its PTK with the shared
//! `narf_wireless::eapol::wpa_pmk_to_ptk`, wraps with `narf_crypto::aes_kw`
//! and signs with AES-CMAC, independently of the driver's own KDF.
use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::rsn::{self, Ciphers, RsnIe, Suite};

const AP: [u8; 6] = [2, 1, 2, 3, 4, 5];
const STA: [u8; 6] = [2, 9, 9, 9, 9, 9];
const PMK: [u8; 32] = [0x11; 32];
const SNONCE: [u8; 32] = [0x33; 32];
const ANONCE: [u8; 32] = [0x22; 32];

const GCMP256: Ciphers = Ciphers {
    pairwise: rsn::CIPHER_GCMP_256,
    group: rsn::CIPHER_GCMP_256,
    group_mgmt: rsn::CIPHER_BIP_GMAC_256,
};

fn ap_rsn() -> Vec<u8> {
    let mut ie = RsnIe::wpa3_sae_ccmp();
    ie.group_cipher = Suite::standard(rsn::CIPHER_GCMP_256);
    ie.pairwise_ciphers = vec![Suite::standard(rsn::CIPHER_GCMP_256)];
    ie.group_management_cipher = Some(Suite::standard(rsn::CIPHER_BIP_GMAC_256));
    ie.encode_body()
}

fn message1(key_length: u16) -> Vec<u8> {
    let mut key = KeyFrame::empty(16);
    key.key_information = KI_KEY_ACK | KI_KEY_TYPE_PAIRWISE;
    key.key_length = key_length;
    key.key_nonce = ANONCE;
    key.replay_counter = 1;
    key.into_eapol()
}

fn message3(kck: &[u8], kek: &[u8; 16], gtk: &[u8], igtk: &[u8]) -> Vec<u8> {
    let rsn = ap_rsn();
    let mut data = vec![48, rsn.len() as u8];
    data.extend_from_slice(&rsn);
    // GTK KDE: DD len 00-0F-AC:1 | KeyID 1 (Tx=0) | reserved | GTK.
    data.extend_from_slice(&[221, (6 + gtk.len()) as u8, 0, 15, 172, 1, 1, 0]);
    data.extend_from_slice(gtk);
    // IGTK KDE: DD len 00-0F-AC:9 | KeyID 4 | IPN 7 | IGTK.
    data.extend_from_slice(&[221, (12 + igtk.len()) as u8, 0, 15, 172, 9, 4, 0]);
    data.extend_from_slice(&[7, 0, 0, 0, 0, 0]);
    data.extend_from_slice(igtk);
    if data.len() % 8 != 0 {
        data.push(221);
    }
    while data.len() % 8 != 0 {
        data.push(0);
    }
    let mut key = KeyFrame::empty(16);
    key.key_information = KI_KEY_ACK
        | KI_KEY_MIC
        | KI_SECURE
        | KI_ENCRYPTED_KEY_DATA
        | KI_KEY_TYPE_PAIRWISE
        | KI_INSTALL;
    key.key_length = 32;
    key.replay_counter = 2;
    key.key_nonce = ANONCE;
    key.key_rsc = [5, 0, 0, 0, 0, 0, 0, 0];
    key.key_data = narf_crypto::aes_kw::aes_wrap(kek, &data).unwrap();
    let mut pdu = key.into_eapol();
    let kck: &[u8; 16] = kck.try_into().unwrap();
    let mic = narf_crypto::cmac_aes128::cmac_aes128(kck, &pdu);
    pdu[81..97].copy_from_slice(&mic);
    pdu
}

fn session() -> Session {
    Session::new(Akm::Wpa3Sae, PMK, AP, STA, SNONCE, ap_rsn())
        .with_pmf(true)
        .with_ciphers(GCMP256)
        .unwrap()
}

fn smoke_iwl_sec_gcmp256_session_installs_32_octet_keys() -> TestResult {
    // M1 must name the pairwise cipher's Key Length (32 for GCMP-256).
    if session().process(&message1(16)).is_ok() {
        return TestResult::Fail("GCMP-256 M1 accepted CCMP Key Length");
    }
    let mut owner = session();
    if owner.process(&message1(32)).is_err() {
        return TestResult::Fail("GCMP-256 M1 rejected");
    }
    let ptk = narf_wireless::eapol::wpa_pmk_to_ptk(
        narf_wireless::eapol::KeyMgmt::Sae,
        &PMK,
        &AP,
        &STA,
        &ANONCE,
        &SNONCE,
        32,
    );
    if ptk.tk.len() != 32 {
        return TestResult::Fail("reference GCMP-256 TK length");
    }
    let kek: [u8; 16] = ptk.kek.as_slice().try_into().unwrap();
    let gtk: Vec<u8> = (0u8..32).collect();
    let igtk: Vec<u8> = (0u8..32).map(|i| i ^ 0xa5).collect();
    // A 16-octet GTK under a GCMP-256 group cipher fails closed.
    let mut short = session();
    let _ = short.process(&message1(32));
    if short
        .process(&message3(&ptk.kck, &kek, &gtk[..16], &igtk))
        .is_ok()
    {
        return TestResult::Fail("GCMP-256 M3 accepted a 16-octet GTK");
    }
    let reply = match owner.process(&message3(&ptk.kck, &kek, &gtk, &igtk)) {
        Ok(reply) => reply,
        Err(error) => return TestResult::Fail(error),
    };
    let Some(keys) = reply.keys else {
        return TestResult::Fail("GCMP-256 M3 delivered no keys");
    };
    let pairwise = keys.pairwise.unwrap();
    let (igtk_key, igtk_id, ipn) = keys.igtk.unwrap();
    if pairwise.cipher() != rsn::CIPHER_GCMP_256
        || pairwise.material() != ptk.tk.as_slice()
        || keys.group.cipher() != rsn::CIPHER_GCMP_256
        || keys.group.material() != gtk.as_slice()
        || keys.group_id != 1
        || keys.group_rx_pn != 5
        || igtk_key.cipher() != rsn::CIPHER_BIP_GMAC_256
        || igtk_key.material() != igtk.as_slice()
        || igtk_id != 4
        || ipn != 7
    {
        return TestResult::Fail("GCMP-256/BIP-GMAC-256 key material differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/security",
    smoke_iwl_sec_gcmp256_session_installs_32_octet_keys
);

fn smoke_iwl_sec_key_cmd_gcmp_flags_match_linux() -> TestResult {
    use super::super::sc_security::{key_command, key_command_for};
    let get = |body: &[u8], at: usize| u32::from_le_bytes(body[at..at + 4].try_into().unwrap());
    let ptk = Key::new(rsn::CIPHER_GCMP_256, &[0x5a; 32]).unwrap();
    let gtk = Key::new(rsn::CIPHER_GCMP_128, &[0x6b; 16]).unwrap();
    let igtk = Key::new(rsn::CIPHER_BIP_GMAC_256, &[0x7c; 32]).unwrap();
    let gmac = Key::new(rsn::CIPHER_BIP_GMAC_128, &[0x7d; 16]).unwrap();
    // Pairwise GCMP-256 of an MFP station: CIPHER_GCMP | KEY_SIZE | MFP,
    // the full 32-octet key at offset 16, rx_seq at 64.
    let Ok(body) = key_command_for(3, 0, false, true, &ptk, true, 9) else {
        return TestResult::Fail("SEC_KEY ADD refused GCMP-256");
    };
    if get(&body[..], 0) != 1
        || get(&body[..], 4) != 3
        || get(&body[..], 12) != 0x35
        || body[16..48] != [0x5a; 32]
        || body[64] != 9
    {
        return TestResult::Fail("SEC_KEY GCMP-256 pairwise body differs from Linux");
    }
    // GTK GCMP-128: CIPHER_GCMP | NO_TX | MCAST; zero beyond 16 octets.
    let body = key_command(1, true, false, &gtk, true, 0).unwrap();
    if get(&body[..], 12) != 0x4d || body[16..32] != [0x6b; 16] || body[32..48] != [0; 16] {
        return TestResult::Fail("SEC_KEY GCMP GTK body differs from Linux");
    }
    // IGTK BIP-GMAC-256 / -128: CIPHER_GCMP (| KEY_SIZE) | NO_TX | MFP | MCAST.
    let wide = key_command(4, true, false, &igtk, true, 0).unwrap();
    let narrow = key_command(5, true, false, &gmac, true, 0).unwrap();
    if get(&wide[..], 12) != 0x7d || get(&narrow[..], 12) != 0x6d {
        return TestResult::Fail("SEC_KEY BIP-GMAC IGTK flags differ from Linux");
    }
    // REMOVE keeps the key's flags and carries no material.
    let removed = key_command(1, true, false, &gtk, false, 0).unwrap();
    if get(&removed[..], 0) != 3 || get(&removed[..], 12) != 0x4d || removed[16..] != [0; 64] {
        return TestResult::Fail("SEC_KEY GCMP REMOVE body differs from Linux");
    }
    // A data key at an IGTK index, a BIP key at a GTK index and CCMP-256
    // (not in Linux's iwlwifi cipher lists) have no native form.
    let ccmp256 = Key::new(rsn::CIPHER_CCMP_256, &[1; 32]).unwrap();
    if key_command(4, true, false, &gtk, true, 0).is_ok()
        || key_command(1, true, false, &igtk, true, 0).is_ok()
        || key_command(0, false, false, &ccmp256, true, 0).is_ok()
    {
        return TestResult::Fail("SEC_KEY accepted a key outside its native role");
    }
    // Key lengths are the cipher's own.
    if Key::new(rsn::CIPHER_GCMP_256, &[0; 16]).is_some()
        || Key::new(rsn::CIPHER_BIP_GMAC_128, &[0; 32]).is_some()
    {
        return TestResult::Fail("Key accepted a wrong-length material");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/security",
    smoke_iwl_sec_key_cmd_gcmp_flags_match_linux
);

fn smoke_iwl_sec_cipher_selection_follows_ap_offer() -> TestResult {
    use super::super::sc_security::select_ciphers;
    let offer = |pairwise: &[u8], group: u8, mgmt: Option<u8>, caps: u16| {
        let mut ie = RsnIe::wpa2_psk_ccmp();
        ie.pairwise_ciphers = pairwise.iter().map(|c| Suite::standard(*c)).collect();
        ie.group_cipher = Suite::standard(group);
        ie.group_management_cipher = mgmt.map(Suite::standard);
        ie.rsn_capabilities = caps;
        ie.encode_body()
    };
    let mfpc = rsn::RSN_CAP_MFP_CAPABLE;
    let mfpr = rsn::RSN_CAP_MFP_REQUIRED | mfpc;
    // CCMP stays preferred when offered beside GCMP-256.
    let both = offer(
        &[rsn::CIPHER_GCMP_256, rsn::CIPHER_CCMP_128],
        rsn::CIPHER_CCMP_128,
        None,
        0,
    );
    if select_ciphers(&both, false) != Some((Ciphers::LEGACY, false)) {
        return TestResult::Fail("CCMP offer did not keep CCMP");
    }
    // A GCMP-256-only AP with BIP-GMAC-256 under PMF.
    let gcmp = offer(
        &[rsn::CIPHER_GCMP_256],
        rsn::CIPHER_GCMP_256,
        Some(rsn::CIPHER_BIP_GMAC_256),
        mfpr,
    );
    if select_ciphers(&gcmp, true) != Some((GCMP256, true)) {
        return TestResult::Fail("GCMP-256/BIP-GMAC-256 offer not selected");
    }
    // GCMP-128 data with a CCMP group cipher.
    let mixed = offer(&[rsn::CIPHER_GCMP_128], rsn::CIPHER_CCMP_128, None, 0);
    if select_ciphers(&mixed, false).map(|(c, _)| (c.pairwise, c.group))
        != Some((rsn::CIPHER_GCMP_128, rsn::CIPHER_CCMP_128))
    {
        return TestResult::Fail("GCMP-128 pairwise with CCMP group not selected");
    }
    // BIP-CMAC-256 is unsupported: optional PMF drops PMF, required fails.
    let cmac256 = |caps| {
        offer(
            &[rsn::CIPHER_CCMP_128],
            rsn::CIPHER_CCMP_128,
            Some(rsn::CIPHER_BIP_CMAC_256),
            caps,
        )
    };
    if select_ciphers(&cmac256(mfpc), true) != Some((Ciphers::LEGACY, false))
        || select_ciphers(&cmac256(mfpr), true).is_some()
    {
        return TestResult::Fail("unsupported BIP-CMAC-256 PMF offer handled wrongly");
    }
    // CCMP-256 and TKIP-only offers have no supported data suite.
    if select_ciphers(
        &offer(&[rsn::CIPHER_CCMP_256], rsn::CIPHER_CCMP_256, None, 0),
        false,
    )
    .is_some()
        || select_ciphers(
            &offer(&[rsn::CIPHER_TKIP], rsn::CIPHER_TKIP, None, 0),
            false,
        )
        .is_some()
    {
        return TestResult::Fail("unsupported data suite selected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/security",
    smoke_iwl_sec_cipher_selection_follows_ap_offer
);

/// SEC_KEY_CMD v1 for TKIP and WEP (mld/key.c `iwl_mld_add_key_to_fw`,
/// mvm/mld-key.c `iwl_mvm_mld_send_key`): TKIP is CIPHER_TKIP with the
/// whole 32-octet key and its Michael RX/TX keys at 48/56; WEP is
/// CIPHER_WEP (WEP-104 with KEY_SIZE) at IWL_SEC_WEP_KEY_OFFSET, multicast
/// without NO_TX, then the same key as unicast (MCAST_KEY toggled).
fn smoke_iwl_sec_key_cmd_tkip_wep_layout_matches_linux() -> TestResult {
    use super::super::sc_security::{key_command, key_command_for, wep_unicast_command};
    let get = |body: &[u8], at: usize| u32::from_le_bytes(body[at..at + 4].try_into().unwrap());
    let mut material = [0x11; 32];
    material[16..24].fill(0x22);
    material[24..32].fill(0x33);
    let tkip = Key::new(rsn::CIPHER_TKIP, &material).unwrap();
    let Ok(ptk) = key_command_for(1, 0, false, false, &tkip, true, 0x0102_0304_0506) else {
        return TestResult::Fail("SEC_KEY ADD refused TKIP");
    };
    if get(&ptk[..], 12) != 3
        || ptk[16..48] != material
        || ptk[48..56] != [0x33; 8]
        || ptk[56..64] != [0x22; 8]
        || ptk[64..70] != [6, 5, 4, 3, 2, 1]
    {
        return TestResult::Fail("SEC_KEY TKIP pairwise body differs from Linux");
    }
    let gtk = key_command(2, true, false, &tkip, true, 0).unwrap();
    if get(&gtk[..], 12) != 3 | 0x48 || get(&gtk[..], 8) != 2 {
        return TestResult::Fail("SEC_KEY TKIP GTK flags");
    }
    let wep = Key::new(rsn::CIPHER_WEP104, &[0x44; 13]).unwrap();
    let group = key_command(0, true, false, &wep, true, 0).unwrap();
    let Ok(unicast) = wep_unicast_command(1, 0, &wep, true) else {
        return TestResult::Fail("WEP unicast copy refused");
    };
    if get(&group[..], 12) != 1 | 0x10 | 0x40
        || group[16..19] != [0; 3]
        || group[19..32] != [0x44; 13]
        || group[32..48] != [0; 16]
        || get(&unicast[..], 12) != 1 | 0x10
        || unicast[16..48] != group[16..48]
    {
        return TestResult::Fail("SEC_KEY WEP bodies differ from iwl_mvm_mld_send_key");
    }
    let removed = wep_unicast_command(1, 0, &wep, false).unwrap();
    if get(&removed[..], 0) != 3 || get(&removed[..], 12) != 1 | 0x10 || removed[16..] != [0; 64] {
        return TestResult::Fail("SEC_KEY WEP unicast REMOVE");
    }
    if wep_unicast_command(1, 0, &tkip, true).is_ok()
        || wep_unicast_command(1, 4, &wep, true).is_ok()
    {
        return TestResult::Fail("WEP unicast copy of a non-WEP key or index");
    }
    if Key::new(rsn::CIPHER_WEP40, &[1; 5]).is_none()
        || Key::new(rsn::CIPHER_WEP40, &[1; 13]).is_some()
        || Key::new(rsn::CIPHER_TKIP, &[1; 16]).is_some()
    {
        return TestResult::Fail("TKIP/WEP key lengths");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/security",
    smoke_iwl_sec_key_cmd_tkip_wep_layout_matches_linux
);
