// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/mac80211/aes_cmac.c,
// net/mac80211/aes_gmac.c.
// Linux kernel credits: see LICENSES.md.

//! The BIP management-frame integrity variants implemented by mac80211.
//!
//! IEEE 802.11 makes AES-CMAC-128 mandatory, but ath11k advertises the
//! complete CMAC-128/CMAC-256/GMAC-128/GMAC-256 set.  The firmware leaves
//! these keys to the host, so this module owns the common MMIE layout,
//! replay-number encoding, and their CMAC / GMAC constructions.
//!
//! References: IEEE 802.11-2020 §12.5.4 and NIST SP 800-38B/-38D.
//!
//! The MICs run on the library AES-CMAC (`crate::cmac_aes128` /
//! `crate::cmac_aes256`) and AES-GCM (`crate::gcm`), which take AES-NI
//! (x86_64) or the ARMv8 Crypto Extensions (aarch64) where the CPU has
//! them, as mac80211's BIP takes `cmac(aes)` / `gcm(aes)` on Linux.

#![allow(dead_code)]

extern crate alloc;

use alloc::vec::Vec;

use crate::{bip_cmac, cmac_aes128, cmac_aes256, gcm};

/// The host-protected BIP suite selected by an IGTK.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Cipher {
    Cmac128,
    Cmac256,
    Gmac128,
    Gmac256,
}

impl Cipher {
    /// Required IGTK size for this BIP construction.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Cmac128 | Self::Gmac128 => 16,
            Self::Cmac256 | Self::Gmac256 => 32,
        }
    }

    /// MMIE MIC size.  CMAC-128 truncates the full CMAC to 64 bits; all
    /// other BIP suites retain 128 bits.
    pub const fn mic_len(self) -> usize {
        match self {
            Self::Cmac128 => 8,
            Self::Cmac256 | Self::Gmac128 | Self::Gmac256 => 16,
        }
    }

    /// Complete MMIE size including Element ID and Length.
    pub const fn mmie_len(self) -> usize {
        2 + 2 + bip_cmac::BIP_IPN_LEN + self.mic_len()
    }
}

/// A decoded Management MIC Element.  `mic` is left-aligned and only the
/// first `mic_len` octets are meaningful.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Mmie {
    pub key_id: u16,
    pub ipn: u64,
    pub mic: [u8; 16],
    pub mic_len: usize,
}

/// Failure returned by BIP encode/verify helpers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    BadKey,
    BadKeyId,
    BadFrame,
    BadMmie,
    MicFailed,
    CryptoFailed,
    IpnExhausted,
}

fn valid_key(cipher: Cipher, key: &[u8]) -> bool {
    key.len() == cipher.key_len()
}

fn valid_key_id(key_id: u16) -> bool {
    (bip_cmac::IGTK_KEY_INDEX_MIN..=bip_cmac::IGTK_KEY_INDEX_MAX).contains(&key_id)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn gmac_nonce(aad: &[u8; 20], ipn: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    // A2 || IPN in big-endian order (§12.5.4.3).  `build_bip_aad` places
    // A2 at bytes 8..14 and wire IPNs are little-endian.
    nonce[..6].copy_from_slice(&aad[8..14]);
    nonce[6..].copy_from_slice(&ipn.to_be_bytes()[2..]);
    nonce
}

fn compute_mic(
    cipher: Cipher,
    key: &[u8],
    aad: &[u8; 20],
    ipn: u64,
    body: &[u8],
) -> Result<[u8; 16], Error> {
    if !valid_key(cipher, key) {
        return Err(Error::BadKey);
    }
    let mut out = [0u8; 16];
    match cipher {
        Cipher::Cmac128 => {
            let key: [u8; 16] = key.try_into().map_err(|_| Error::BadKey)?;
            let input = bip_cmac::authenticated_bytes(aad, body);
            out[..8].copy_from_slice(&cmac_aes128::cmac_aes128(&key, &input)[..8]);
        }
        Cipher::Cmac256 => {
            let key: [u8; 32] = key.try_into().map_err(|_| Error::BadKey)?;
            let input = bip_cmac::authenticated_bytes(aad, body);
            out.copy_from_slice(&cmac_aes256::cmac_aes256(&key, &input));
        }
        // GMAC: GCM with an empty plaintext over `BIP AAD || body`
        // (§12.5.4.3) on NARF's GCM (`crate::gcm`: VAES/AES-NI with
        // PCLMULQDQ, or the Crypto Extensions with PMULL, where the CPU
        // has them), as mac80211's `ieee80211_aes_gmac` takes the
        // kernel's `gcm(aes)`.
        Cipher::Gmac128 | Cipher::Gmac256 => {
            let nonce = gmac_nonce(aad, ipn);
            let data = zeroize::Zeroizing::new(bip_cmac::authenticated_bytes(aad, body));
            out = gcm::gmac(key, &nonce, &data).map_err(|_| Error::CryptoFailed)?;
        }
    }
    Ok(out)
}

/// Decode the trailing MMIE in a management-frame body.  Both 18-byte and
/// 26-byte MMIEs are accepted; key-suite matching is performed by
/// [`verify_mmie`].
pub fn parse_mmie(body: &[u8]) -> Result<Mmie, Error> {
    // Prefer the longer form: its trailing 18 octets can otherwise happen to
    // resemble a short MMIE if attacker-controlled key/IPN bytes align so.
    for (total_len, mic_len) in [(26usize, 16usize), (18, 8)] {
        if body.len() < total_len {
            continue;
        }
        let start = body.len() - total_len;
        let mmie = &body[start..];
        if mmie[0] != bip_cmac::ELEMENT_ID_MMIE || mmie[1] as usize != total_len - 2 {
            continue;
        }
        let mut mic = [0u8; 16];
        mic[..mic_len].copy_from_slice(&mmie[10..10 + mic_len]);
        return Ok(Mmie {
            key_id: u16::from_le_bytes([mmie[2], mmie[3]]),
            ipn: bip_cmac::decode_ipn(&mmie[4..10]),
            mic,
            mic_len,
        });
    }
    Err(Error::BadMmie)
}

/// Append and authenticate an MMIE, advancing the caller-owned transmit IPN.
/// `body` is the management payload only; `hdr` is its 24-byte 802.11 header.
pub fn protect_mmie(
    cipher: Cipher,
    key: &[u8],
    key_id: u16,
    tx_ipn: &mut u64,
    hdr: &[u8],
    body: &mut Vec<u8>,
) -> Result<u64, Error> {
    if hdr.len() < 24 || !valid_key(cipher, key) {
        return Err(if hdr.len() < 24 {
            Error::BadFrame
        } else {
            Error::BadKey
        });
    }
    if !valid_key_id(key_id) {
        return Err(Error::BadKeyId);
    }
    // IPN is a 48-bit counter on the wire.  Reuse after exhaustion would
    // undermine replay protection, so the caller must rekey instead.
    if *tx_ipn >= (1u64 << 48) - 1 {
        return Err(Error::IpnExhausted);
    }
    *tx_ipn += 1;
    let ipn = *tx_ipn;
    let mic_len = cipher.mic_len();
    body.push(bip_cmac::ELEMENT_ID_MMIE);
    body.push((8 + mic_len) as u8);
    body.extend_from_slice(&key_id.to_le_bytes());
    body.extend_from_slice(&bip_cmac::encode_ipn(ipn));
    body.extend(core::iter::repeat_n(0u8, mic_len));
    let aad = bip_cmac::build_bip_aad(hdr).map_err(|_| Error::BadFrame)?;
    let mic = compute_mic(cipher, key, &aad, ipn, body)?;
    let end = body.len();
    body[end - mic_len..].copy_from_slice(&mic[..mic_len]);
    Ok(ipn)
}

/// Authenticate the trailing MMIE against `cipher` and `key`.  This does not
/// update a replay window; callers must compare and commit `Mmie::ipn` only
/// after this operation succeeds.
pub fn verify_mmie(cipher: Cipher, key: &[u8], hdr: &[u8], body: &[u8]) -> Result<Mmie, Error> {
    if hdr.len() < 24 || !valid_key(cipher, key) {
        return Err(if hdr.len() < 24 {
            Error::BadFrame
        } else {
            Error::BadKey
        });
    }
    let mmie = parse_mmie(body)?;
    if !valid_key_id(mmie.key_id) {
        return Err(Error::BadKeyId);
    }
    if mmie.mic_len != cipher.mic_len() {
        return Err(Error::BadMmie);
    }
    let mut authenticated = body.to_vec();
    let end = authenticated.len();
    authenticated[end - mmie.mic_len..].fill(0);
    let aad = bip_cmac::build_bip_aad(hdr).map_err(|_| Error::BadFrame)?;
    let expected = compute_mic(cipher, key, &aad, mmie.ipn, &authenticated)?;
    if !constant_time_eq(&expected[..mmie.mic_len], &mmie.mic[..mmie.mic_len]) {
        return Err(Error::MicFailed);
    }
    Ok(mmie)
}

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn round_trip(cipher: Cipher, key: &[u8]) -> bool {
        let mut hdr = [0u8; 24];
        hdr[0] = 0xd0; // Action management frame.
        hdr[4..10].copy_from_slice(&[0xff; 6]);
        hdr[10..16].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        hdr[16..22].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        let mut body = alloc::vec![8, 0, 0x12, 0x34];
        if protect_mmie(cipher, key, 4, &mut 7, &hdr, &mut body) != Ok(8) {
            return false;
        }
        let Ok(mmie) = verify_mmie(cipher, key, &hdr, &body) else {
            return false;
        };
        if mmie.key_id != 4 || mmie.ipn != 8 || mmie.mic_len != cipher.mic_len() {
            return false;
        }
        body[3] ^= 1;
        matches!(verify_mmie(cipher, key, &hdr, &body), Err(Error::MicFailed))
    }

    fn smoke_bip_all_advertised_suites_round_trip() -> TestResult {
        let key128 = [0x42; 16];
        let key256 = [0x24; 32];
        if !round_trip(Cipher::Cmac128, &key128)
            || !round_trip(Cipher::Cmac256, &key256)
            || !round_trip(Cipher::Gmac128, &key128)
            || !round_trip(Cipher::Gmac256, &key256)
        {
            return TestResult::Fail("BIP suite round-trip or MIC rejection failed");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/bip", smoke_bip_all_advertised_suites_round_trip);

    fn smoke_bip_beacon_timestamp_is_not_authenticated() -> TestResult {
        let mut hdr = [0u8; 24];
        hdr[0] = 0x80; // Beacon.
        hdr[4..10].copy_from_slice(&[0xff; 6]);
        hdr[10..16].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        hdr[16..22].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        let mut first = alloc::vec![0; 12];
        let mut second = first.clone();
        second[..8].copy_from_slice(&0xfeed_face_cafe_beefu64.to_le_bytes());
        let key = [0x53; 16];
        if protect_mmie(Cipher::Cmac128, &key, 4, &mut 0, &hdr, &mut first).is_err() {
            return TestResult::Fail("first beacon protect failed");
        }
        if protect_mmie(Cipher::Cmac128, &key, 4, &mut 0, &hdr, &mut second).is_err() {
            return TestResult::Fail("second beacon protect failed");
        }
        if first[first.len() - 8..] != second[second.len() - 8..] {
            return TestResult::Fail("Beacon timestamp changed BIP-CMAC");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "crypto/bip",
        smoke_bip_beacon_timestamp_is_not_authenticated
    );

    fn smoke_bip_refuses_bad_key_id_and_ipn_wrap() -> TestResult {
        let hdr = [0u8; 24];
        let key = [0x77; 16];
        let mut body = alloc::vec![];
        if protect_mmie(Cipher::Cmac128, &key, 3, &mut 0, &hdr, &mut body) != Err(Error::BadKeyId) {
            return TestResult::Fail("BIP accepted non-IGTK key index");
        }
        let mut body = alloc::vec![];
        let mut ipn = (1u64 << 48) - 1;
        if protect_mmie(Cipher::Cmac128, &key, 4, &mut ipn, &hdr, &mut body)
            != Err(Error::IpnExhausted)
        {
            return TestResult::Fail("BIP reused an exhausted IPN");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/bip", smoke_bip_refuses_bad_key_id_and_ipn_wrap);

    /// BIP-GMAC-128/256 over a broadcast Deauthentication (802.11ac D7.0
    /// M.9.1, the vectors hostap `wlantest/test_vectors.c` carries and
    /// `gcm_tests` checks on raw GMAC): IGTK 4ea9543e… (the 256-bit key
    /// appends 00..0f), Key ID 4, IPN 4, reason 2. Through
    /// `protect_mmie` / `verify_mmie` on the dispatching GCM and on the
    /// portable cipher.
    fn bip_gmac_m91() -> Result<(), &'static str> {
        let igtk128: [u8; 16] = [
            0x4e, 0xa9, 0x54, 0x3e, 0x09, 0xcf, 0x2b, 0x1e, 0xca, 0x66, 0xff, 0xc5, 0x8b, 0xde,
            0xcb, 0xcf,
        ];
        let mut igtk256 = [0u8; 32];
        igtk256[..16].copy_from_slice(&igtk128);
        for (i, b) in igtk256[16..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let hdr: [u8; 24] = [
            0xc0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00,
        ];
        let vectors: [(Cipher, &[u8], [u8; 16]); 2] = [
            (
                Cipher::Gmac128,
                &igtk128,
                [
                    0x3e, 0xd8, 0x62, 0xfb, 0x0f, 0x33, 0x38, 0xdd, 0x33, 0x86, 0xc8, 0x97, 0xe2,
                    0xed, 0x05, 0x3d,
                ],
            ),
            (
                Cipher::Gmac256,
                &igtk256,
                [
                    0x23, 0xbe, 0x59, 0xdc, 0xc7, 0x02, 0x2e, 0xe3, 0x83, 0x62, 0x7e, 0xbb, 0x10,
                    0x17, 0xdd, 0xfc,
                ],
            ),
        ];
        for forced in [false, true] {
            crate::simd::force_portable_for_test(forced);
            for (cipher, key, mic) in vectors {
                let mut body = alloc::vec![0x02, 0x00];
                let mut ipn = 3;
                if protect_mmie(cipher, key, 4, &mut ipn, &hdr, &mut body) != Ok(4) {
                    crate::simd::force_portable_for_test(false);
                    return Err("BIP-GMAC protect failed");
                }
                let mmie = [0x4c, 0x18, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
                if body[..2] != [0x02, 0x00] || body[2..12] != mmie || body[12..] != mic {
                    crate::simd::force_portable_for_test(false);
                    return Err("BIP-GMAC M.9.1 MMIE or MIC");
                }
                let ok = verify_mmie(cipher, key, &hdr, &body).map(|m| m.ipn) == Ok(4);
                body[1] ^= 1;
                let forged = verify_mmie(cipher, key, &hdr, &body) == Err(Error::MicFailed);
                if !ok || !forged {
                    crate::simd::force_portable_for_test(false);
                    return Err("BIP-GMAC verify");
                }
            }
        }
        crate::simd::force_portable_for_test(false);
        Ok(())
    }

    fn smoke_bip_gmac_ieee_m91_vectors() -> TestResult {
        bip_gmac_m91().map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!("crypto/bip", smoke_bip_gmac_ieee_m91_vectors);

    #[cfg(test)]
    #[test]
    fn kernel_smokes_pass_on_the_host() {
        assert_eq!(bip_gmac_m91(), Ok(()));
        assert_eq!(
            smoke_bip_all_advertised_suites_round_trip(),
            TestResult::Pass
        );
    }
}
