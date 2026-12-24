// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

struct Ccm;
impl AesCcm for Ccm {
    fn encrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; 8], CcmpError> {
        narf_crypto::aes_ccm::seal(key, nonce, aad, body).map_err(|error| match error {
            narf_crypto::aes_ccm::Error::Length => CcmpError::TooLong,
            narf_crypto::aes_ccm::Error::Authentication => CcmpError::AuthFailed,
        })
    }
    fn decrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), CcmpError> {
        narf_crypto::aes_ccm::open(key, nonce, aad, body, tag).map_err(|_| CcmpError::AuthFailed)
    }
}
fn header() -> [u8; 36] {
    let mut h = [0; 36];
    h[0] = 0xf8; // QoS data; subtype bits4..6 must be muted.
    h[1] = 0xbb; // A4, Retry/PM/MoreData, Order, Protected initially clear.
    h[2..4].copy_from_slice(&[0xcd, 0xab]);
    for (target, start) in [(4, 0x10), (10, 0x20), (16, 0x30), (24, 0x40)] {
        for i in 0..6 {
            h[target + i] = start + i as u8;
        }
    }
    h[22..24].copy_from_slice(&[0xb0, 0xfe]);
    h[30..32].copy_from_slice(&[0x67, 0xa5]);
    h[32..].copy_from_slice(&[0x55; 4]); // HT Control is not authenticated.
    h
}
fn smoke_ccmp_independent_aad_and_nonce_vectors() -> TestResult {
    let h = header();
    let expected = [
        0x88, 0x43, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x30,
        0x31, 0x32, 0x33, 0x34, 0x35, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 7, 0,
    ];
    if build_aad(&h) != expected
        || build_nonce(
            7,
            false,
            &[0x20, 0x21, 0x22, 0x23, 0x24, 0x25],
            0x010203040506,
        ) != [7, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 1, 2, 3, 4, 5, 6]
    {
        return TestResult::Fail("independent QoS/A4 AAD or PN-order nonce vector");
    }
    let mut base = [0; 24];
    base.copy_from_slice(&h[..24]);
    base[0] = 0x78;
    base[1] = 0xb9;
    let aad = build_aad(&base);
    if aad.len() != 22 || aad[..2] != [0x08, 0xc1] {
        return TestResult::Fail("non-QoS Order retained, data subtype muted, Protected forced");
    }
    base[0] = 0xd0; // Management Action subtype must not be muted.
    if build_aad(&base)[..2] != [0xd0, 0xc1] {
        return TestResult::Fail("management subtype must remain authenticated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/ccmp",
    smoke_ccmp_independent_aad_and_nonce_vectors
);

fn smoke_ccmp_composed_independent_ciphertext_vector() -> TestResult {
    // Python cryptography/OpenSSL AESCCM, frozen independently of these helpers:
    // key00..0f, nonce07202122232425010203040506, AAD as above, message00..13.
    let expected = [
        0x29, 0x20, 0x9e, 0x94, 0xa2, 0xb9, 0x49, 0xde, 0xae, 0x26, 0x01, 0xe9, 0xb7, 0xc7, 0x37,
        0x86, 0xf8, 0x5b, 0x62, 0xf0, 0x03, 0xb7, 0x43, 0x90, 0xa1, 0x25, 0xbd, 0x6b,
    ];
    let mut key = [0; 16];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut body = [0; 20];
    for (i, b) in body.iter_mut().enumerate() {
        *b = i as u8;
    }
    let plain = body;
    let h = header();
    let mut wire = protect(&Ccm, &h, &key, 0x010203040506, 2, 7, false, &mut body).unwrap();
    if wire[..8] != [6, 5, 0, 0xa0, 4, 3, 2, 1] || wire[8..] != expected {
        return TestResult::Fail("independent CCMP ciphertext/header/MIC vector");
    }
    let mut replay = ReplayWindow::default();
    if unprotect(&Ccm, &h, &key, 7, false, &mut replay, &mut wire) != Ok(plain.to_vec())
        || replay.last_seen_pn != 0x010203040506
    {
        return TestResult::Fail("composed CCM open/replay commit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/ccmp",
    smoke_ccmp_composed_independent_ciphertext_vector
);

fn smoke_ccmp_forged_high_pn_keeps_ciphertext_and_replay() -> TestResult {
    let h = header();
    let key = [7; 16];
    let mut replay = ReplayWindow { last_seen_pn: 9 };
    let mut body = [0x42; 20];
    let mut bad = protect(&Ccm, &h, &key, 0xabcdef, 0, 7, false, &mut body).unwrap();
    *bad.last_mut().unwrap() ^= 1;
    let saved = bad.clone();
    if unprotect(&Ccm, &h, &key, 7, false, &mut replay, &mut bad) != Err(CcmpError::AuthFailed)
        || bad != saved
        || replay.last_seen_pn != 9
    {
        return TestResult::Fail("forged MIC changed ciphertext or replay state");
    }
    let mut body = [0x42; 20];
    let mut good = protect(&Ccm, &h, &key, 10, 0, 7, false, &mut body).unwrap();
    let original = good.clone();
    if unprotect(&Ccm, &h, &key, 7, false, &mut replay, &mut good).is_err()
        || replay.last_seen_pn != 10
    {
        return TestResult::Fail("forged high PN blocked later authentic lower PN");
    }
    let mut duplicate = original;
    let saved = duplicate.clone();
    if unprotect(&Ccm, &h, &key, 7, false, &mut replay, &mut duplicate) != Err(CcmpError::Replay)
        || duplicate != saved
    {
        return TestResult::Fail("replayed authentic frame was decrypted/mutated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/ccmp",
    smoke_ccmp_forged_high_pn_keeps_ciphertext_and_replay
);

fn smoke_ccmp_muted_fields_do_not_break_authentication() -> TestResult {
    let h = header();
    let key = [3; 16];
    let mut body = [0x5a; 13];
    let wire = protect(&Ccm, &h, &key, 1, 0, 7, false, &mut body).unwrap();
    let mut changed = h;
    changed[0] ^= 0x70;
    changed[1] ^= 0xb8;
    changed[2..4].fill(0);
    changed[22] ^= 0xf0;
    changed[23] ^= 0xff;
    changed[30] ^= 0x60;
    changed[31] ^= 0xff;
    changed[32..].fill(0);
    let mut candidate = wire.clone();
    if unprotect(
        &Ccm,
        &changed,
        &key,
        7,
        false,
        &mut ReplayWindow::default(),
        &mut candidate,
    )
    .is_err()
    {
        return TestResult::Fail("muted retransmission/QoS/HTC fields entered AAD");
    }
    for offset in [4, 10, 16, 24, 30] {
        let mut changed = h;
        changed[offset] ^= 1;
        let mut candidate = wire.clone();
        let mut replay = ReplayWindow::default();
        if unprotect(&Ccm, &changed, &key, 7, false, &mut replay, &mut candidate)
            != Err(CcmpError::AuthFailed)
            || candidate != wire
            || replay.last_seen_pn != 0
        {
            return TestResult::Fail("address or QoS TID was not authenticated");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/ccmp",
    smoke_ccmp_muted_fields_do_not_break_authentication
);

fn smoke_ccmp_protect_propagates_seal_failure() -> TestResult {
    // A body beyond the CCM two-octet length bound (65535) cannot
    // seal. protect must surface the backend's refusal as a typed
    // CcmpError and leave the body untouched — never panic.
    let h = header();
    let key = [7; 16];
    let mut body = alloc::vec![0x42u8; 65_536];
    let saved = body.clone();
    if protect(&Ccm, &h, &key, 1, 0, 7, false, &mut body) != Err(CcmpError::TooLong)
        || body != saved
    {
        return TestResult::Fail("oversized protect did not fail typed/untouched");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/ccmp", smoke_ccmp_protect_propagates_seal_failure);

fn unhex(text: &str) -> Vec<u8> {
    let digit = |v: u8| {
        if v <= b'9' {
            v - b'0'
        } else {
            (v | 0x20) - b'a' + 10
        }
    };
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect()
}

/// IEEE Std 802.11-2020 Annex J.6.4 CCMP test MPDU (Data, Retry +
/// Protected, PN 0xb5039776e70c, KeyID 0): the published CCMP-128 CCMP
/// header, ciphertext and MIC through `protect` (an `AesCcm` backend) and
/// `protect_tk`; then CCMP-256 over the same MPDU with TK `TK || 00..0f`
/// and a 16-octet MIC (expected bytes from OpenSSL's AES-CCM, see
/// `narf_crypto`'s `aes_ccm` tests), and both through `unprotect_tk`.
fn smoke_ccmp_j64_mpdu_both_suites() -> TestResult {
    let header = unhex("0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033");
    let plain = unhex("f8ba1a55d02f85ae967bb62fb6cda8eb7e78a050");
    let tk: [u8; 16] = unhex("c97c1f67ce371185514a8a19f2bdd52f")
        .try_into()
        .unwrap();
    let mut tk256 = [0u8; 32];
    tk256[..16].copy_from_slice(&tk);
    for (i, b) in tk256[16..].iter_mut().enumerate() {
        *b = i as u8;
    }
    let pn = 0xb503_9776_e70c;
    let ccmp_header = unhex("0ce70020769703b5");
    let mut want128 = ccmp_header.clone();
    want128.extend(unhex(
        "f3d0a2fe9a3dbf2342a643e43246e80c3c04d0197845ce0b16f97623",
    ));
    let mut want256 = ccmp_header;
    want256.extend(unhex(
        "6d155d8832668256d6a92b78e11d8e54495dd17480aa56c9492e882b97642f80d50fe97b",
    ));

    let mut body = plain.clone();
    let Ok(via_backend) = protect(&Ccm, &header, &tk, pn, 0, 0, false, &mut body) else {
        return TestResult::Fail("CCMP-128 protect failed");
    };
    let mut body = plain.clone();
    let Ok(wire128) = protect_tk(Tk::Ccmp128(&tk), &header, pn, 0, 0, false, &mut body) else {
        return TestResult::Fail("CCMP-128 protect_tk failed");
    };
    if via_backend != want128 || wire128 != want128 {
        return TestResult::Fail("802.11 J.6.4 CCMP-128 MPDU differs");
    }
    let mut body = plain.clone();
    let Ok(wire256) = protect_tk(Tk::Ccmp256(&tk256), &header, pn, 0, 0, false, &mut body) else {
        return TestResult::Fail("CCMP-256 protect_tk failed");
    };
    if wire256 != want256 {
        return TestResult::Fail("CCMP-256 MPDU differs");
    }

    for (tk, wire) in [(Tk::Ccmp128(&tk), want128), (Tk::Ccmp256(&tk256), want256)] {
        let mut replay = ReplayWindow::default();
        let mut forged = wire.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        if unprotect_tk(tk, &header, 0, false, &mut replay, &mut forged)
            != Err(CcmpError::AuthFailed)
            || replay.last_seen_pn != 0
            || forged[8..last] != wire[8..last]
        {
            return TestResult::Fail("a forged CCMP MIC opened or moved the replay state");
        }
        let mut good = wire.clone();
        if unprotect_tk(tk, &header, 0, false, &mut replay, &mut good) != Ok(plain.clone())
            || replay.last_seen_pn != pn
        {
            return TestResult::Fail("CCMP open/replay commit");
        }
        let mut again = wire.clone();
        if unprotect_tk(tk, &header, 0, false, &mut replay, &mut again) != Err(CcmpError::Replay) {
            return TestResult::Fail("CCMP accepted a replayed PN");
        }
    }
    // A CCMP-256 frame does not open under the CCMP-128 half of its key.
    let mut body = plain.clone();
    let mut wire = protect_tk(Tk::Ccmp256(&tk256), &header, pn, 0, 0, false, &mut body).unwrap();
    let mut replay = ReplayWindow::default();
    if unprotect_tk(Tk::Ccmp128(&tk), &header, 0, false, &mut replay, &mut wire).is_ok() {
        return TestResult::Fail("CCMP-256 frame opened as CCMP-128");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/ccmp", smoke_ccmp_j64_mpdu_both_suites);

/// Selector / RSN type / key-length mapping of the CCMP suites, the
/// CCMP-256 minimum frame (header + 16-octet MIC) and its SPP A-MSDU AAD.
fn smoke_ccmp_suite_selection_and_bounds() -> TestResult {
    if Suite::from_cipher_suite(0x000f_ac0a) != Some(Suite::Ccmp256)
        || Suite::from_cipher_suite(0x000f_ac04) != Some(Suite::Ccmp128)
        || Suite::from_cipher_suite(crate::CIPHER_SUITE_GCMP_256).is_some()
        || Suite::from_rsn_type(crate::rsn::CIPHER_CCMP_256) != Some(Suite::Ccmp256)
        || Suite::from_rsn_type(crate::rsn::CIPHER_CCMP_128) != Some(Suite::Ccmp128)
        || Suite::from_rsn_type(crate::rsn::CIPHER_GCMP_128).is_some()
        || Suite::Ccmp256.cipher_suite() != crate::CIPHER_SUITE_CCMP_256
        || Suite::Ccmp256.key_len() != 32
        || Suite::Ccmp256.mic_len() != 16
        || Suite::Ccmp128.key_len() != 16
        || Suite::Ccmp128.mic_len() != 8
    {
        return TestResult::Fail("CCMP suite mapping");
    }
    let key = [0x5a; 32];
    if Tk::new(Suite::Ccmp256, &key[..16]).is_some()
        || Tk::new(Suite::Ccmp128, &key).is_some()
        || Tk::new(Suite::Ccmp256, &key).map(|t| t.suite()) != Some(Suite::Ccmp256)
    {
        return TestResult::Fail("CCMP temporal key length check");
    }
    let tk = Tk::Ccmp256(&key);
    let h = header();
    let mut replay = ReplayWindow::default();
    let mut short = [0u8; CCMP_HDR_LEN + CCMP_256_MIC_LEN - 1];
    short[3] = 0x20;
    if unprotect_tk(tk, &h, 7, false, &mut replay, &mut short) != Err(CcmpError::TooShort) {
        return TestResult::Fail("CCMP-256 accepted a frame shorter than its MIC");
    }
    // Empty body: header + MIC only.
    let mut wire = protect_tk(tk, &h, 9, 1, 7, false, &mut []).unwrap();
    if wire.len() != CCMP_HDR_LEN + CCMP_256_MIC_LEN
        || unprotect_tk(tk, &h, 7, false, &mut replay, &mut wire) != Ok(Vec::new())
    {
        return TestResult::Fail("CCMP-256 empty body");
    }
    // SPP A-MSDU: the A-MSDU Present bit is authenticated only there.
    let mut amsdu = h;
    amsdu[30] |= 0x80;
    let mut body = [1u8, 2, 3];
    let mut spp = protect_tk_spp_amsdu(tk, &amsdu, 10, 0, 7, &mut body).unwrap();
    let mut plain_aad = spp.clone();
    let mut replay = ReplayWindow::default();
    if unprotect_tk(tk, &amsdu, 7, false, &mut replay, &mut plain_aad).is_ok()
        || unprotect_tk_spp_amsdu(tk, &amsdu, 7, &mut replay, &mut spp) != Ok(alloc::vec![1, 2, 3])
    {
        return TestResult::Fail("CCMP-256 SPP A-MSDU AAD");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/ccmp", smoke_ccmp_suite_selection_and_bounds);
