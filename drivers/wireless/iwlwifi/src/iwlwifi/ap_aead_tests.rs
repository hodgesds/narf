// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! AP/GO AEAD suites: the RSNE ciphers the AP key path installs (mvm/mld
//! set_key on an AP vif), the GO host GCMP group encapsulation (mac80211
//! wpa.c `gcmp_special_blocks`: nonce A2 || PN5..PN0, CCMP AAD and header,
//! 16-octet MIC) and the host BIP-GMAC MMIE.
use super::super::ap_wire::rsn_ciphers_native;
use super::super::p2p_go_key::{gcmp_nonce, Gtk};
use super::super::security::Key;
use super::bip;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::rsn::*;

const GO: [u8; 6] = [0x02, 0, 0, 0, 0, 0x10];

fn rsn(pairwise: u8, group: u8, mgmt: Option<u8>) -> RsnIe {
    let mut ie = RsnIe::wpa2_psk_ccmp();
    ie.group_cipher = Suite::standard(group);
    ie.pairwise_ciphers = alloc::vec![Suite::standard(pairwise)];
    ie.group_management_cipher = mgmt.map(Suite::standard);
    ie
}

fn check_ciphers() -> Result<(), &'static str> {
    let ccmp = rsn(CIPHER_CCMP_128, CIPHER_CCMP_128, Some(CIPHER_BIP_CMAC_128));
    let gcmp = rsn(CIPHER_GCMP_256, CIPHER_GCMP_256, Some(CIPHER_BIP_GMAC_256));
    let mixed = rsn(CIPHER_GCMP_128, CIPHER_CCMP_128, Some(CIPHER_BIP_GMAC_128));
    if !rsn_ciphers_native(&ccmp, false) || !rsn_ciphers_native(&ccmp, true) {
        return Err("CCMP/AES-CMAC AP refused");
    }
    if !rsn_ciphers_native(&gcmp, true) || !rsn_ciphers_native(&mixed, true) {
        return Err("GCMP/BIP-GMAC AP refused with the new RX API");
    }
    if rsn_ciphers_native(&gcmp, false) || rsn_ciphers_native(&mixed, false) {
        return Err("GCMP/BIP-GMAC AP admitted without the new RX API");
    }
    // Neither op-mode lists CCMP-256, BIP-CMAC-256, TKIP or WEP for an AP.
    if rsn_ciphers_native(&rsn(CIPHER_CCMP_256, CIPHER_CCMP_128, None), true)
        || rsn_ciphers_native(&rsn(CIPHER_CCMP_128, CIPHER_TKIP, None), true)
        || rsn_ciphers_native(
            &rsn(CIPHER_CCMP_128, CIPHER_CCMP_128, Some(CIPHER_BIP_CMAC_256)),
            true,
        )
    {
        return Err("AP suite outside the Linux AP set admitted");
    }
    Ok(())
}
fn smoke_iwl_ap_aead_cipher_admission() -> TestResult {
    match check_ciphers() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ap",
    smoke_iwl_ap_aead_cipher_admission
);

/// A group-addressed FromDS QoS-less data frame from the GO.
fn group_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = alloc::vec![0x08, 0x42, 0, 0];
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&GO);
    frame.extend_from_slice(&GO);
    frame.extend_from_slice(&[0x10, 0]);
    frame.extend_from_slice(payload);
    frame
}

fn check_gcmp_gtk() -> Result<(), &'static str> {
    if gcmp_nonce(&GO, 0x0102_0304_0506) != [0x02, 0, 0, 0, 0, 0x10, 1, 2, 3, 4, 5, 6] {
        return Err("GCMP nonce is not A2 || PN5..PN0");
    }
    for (suite, len) in [(CIPHER_GCMP_128, 16), (CIPHER_GCMP_256, 32)] {
        let material = [0x5a; 32];
        let key = Key::new(suite, &material[..len]).ok_or("GCMP key")?;
        let mut gtk = Gtk::new(1, &key, GO, 7)?;
        if gtk.cipher() != suite {
            return Err("GO GTK lost its suite");
        }
        let payload = [0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0, 0x45, 0, 0, 1];
        let mut frame = group_frame(&payload);
        gtk.protect(&mut frame, 24)?;
        if frame.len() != 24 + 8 + payload.len() + 16 {
            return Err("GCMP frame is not header + 8 + body + 16");
        }
        let (pn, id) = narf_wireless::ccmp::decode_ccmp_header(frame[24..32].try_into().unwrap())
            .map_err(|_| "GCMP header")?;
        if pn != 8 || id != 1 || gtk.sequence() != [8, 0, 0, 0, 0, 0] {
            return Err("GCMP header PN/key ID or reported RSC");
        }
        let aad = narf_wireless::ccmp::build_aad(&frame[..24]);
        let tag: [u8; 16] = frame[frame.len() - 16..].try_into().unwrap();
        let mut body = frame[32..frame.len() - 16].to_vec();
        narf_crypto::gcm::open(key.material(), &gcmp_nonce(&GO, pn), &aad, &mut body, &tag)
            .map_err(|_| "GCMP group frame does not authenticate")?;
        if body != payload {
            return Err("GCMP group frame plaintext differs");
        }
    }
    if Gtk::new(1, &Key::new(CIPHER_BIP_GMAC_128, &[1; 16]).unwrap(), GO, 0).is_ok() {
        return Err("GO GTK admitted a management suite");
    }
    Ok(())
}
fn smoke_iwl_go_host_gcmp_group_round_trip() -> TestResult {
    match check_gcmp_gtk() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ap",
    smoke_iwl_go_host_gcmp_group_round_trip
);

fn check_bip_gmac() -> Result<(), &'static str> {
    for (suite, len, cipher) in [
        (CIPHER_BIP_GMAC_128, 16, narf_crypto::bip::Cipher::Gmac128),
        (CIPHER_BIP_GMAC_256, 32, narf_crypto::bip::Cipher::Gmac256),
    ] {
        let material = [0x37; 32];
        let key = Key::new(suite, &material[..len]).ok_or("GMAC key")?;
        let mut igtk = bip::Key::new(4, &key)?;
        if igtk.cipher() != suite || igtk.id() != 4 {
            return Err("host BIP-GMAC identity");
        }
        // Broadcast Deauthentication from the AP.
        let mut frame = alloc::vec![0xc0, 0, 0, 0];
        frame.extend_from_slice(&[0xff; 6]);
        frame.extend_from_slice(&GO);
        frame.extend_from_slice(&GO);
        frame.extend_from_slice(&[0, 0, 3, 0]);
        igtk.protect(&mut frame, GO)?;
        // MMIE: 2 + 2 key ID + 6 IPN + 16 MIC.
        if frame.len() != 26 + 26 || igtk.sequence() != [1, 0, 0, 0, 0, 0] {
            return Err("BIP-GMAC MMIE length or IPN");
        }
        let mmie =
            narf_crypto::bip::verify_mmie(cipher, key.material(), &frame[..24], &frame[24..])
                .map_err(|_| "BIP-GMAC MMIE does not verify")?;
        if mmie.ipn != 1 || mmie.key_id != 4 {
            return Err("BIP-GMAC MMIE IPN/key ID");
        }
    }
    Ok(())
}
fn smoke_iwl_ap_host_bip_gmac_mmie() -> TestResult {
    match check_bip_gmac() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ap",
    smoke_iwl_ap_host_bip_gmac_mmie
);
