// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/aes.c (the library AES
// this runs on).
// Linux kernel credits: see LICENSES.md.

//! AES Key Wrap (RFC 3394) with a 128-bit KEK.
//!
//! The EAPOL-Key Key Data encryption of IEEE 802.11-2020 §12.7.2 (Key
//! Descriptor Versions 2 and 3: "AES Key Wrap, defined in IETF RFC 3394")
//! — what wpa_supplicant's `aes_unwrap` / hostapd's `aes_wrap` do for the
//! GTK / IGTK KDEs of 4-way message 3 and Group Key message 1.
//!
//! ## References
//!
//! - RFC 3394 §2.2.1 (wrap), §2.2.2 (unwrap), §2.2.3.1 (default IV),
//!   §4.1-§4.6 (the test vectors: 128-, 192- and 256-bit KEKs).
//!   <https://datatracker.ietf.org/doc/html/rfc3394>
//! - NIST SP 800-38F §6.2 (KW).
//!
//! The block cipher is the library AES (`crate::aes_lib`): AES-NI on
//! x86_64 and the Crypto Extensions on aarch64 where the CPU has them,
//! as Linux's `lib/crypto` AES dispatch does, else the portable
//! fixsliced cipher. Every engine is constant time.

extern crate alloc;

use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::aes_lib::Aes;

/// RFC 3394 §2.2.3.1 default initial value.
pub const AES_KW_IV: [u8; 8] = [0xA6; 8];

/// RFC 3394 §2.2.1 `W`: wrap `plain` (a multiple of 8 bytes, at least
/// 16) under `kek`. `None` for an invalid length.
pub fn aes_wrap(kek: &[u8; 16], plain: &[u8]) -> Option<Vec<u8>> {
    wrap_with(kek, plain)
}

/// RFC 3394 §2.2.2 `W⁻¹`: unwrap `wrapped` (a multiple of 8 bytes, at
/// least 24) under `kek`. `None` for an invalid length or when the
/// integrity check value is not [`AES_KW_IV`].
pub fn aes_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Option<Vec<u8>> {
    unwrap_with(kek, wrapped)
}

/// [`aes_wrap`] under a 128-, 192- or 256-bit KEK, on the library AES
/// (`crate::aes_lib`: AES-NI, the ARMv8 Crypto Extensions, else the
/// portable cipher). The whole computation is one serial chain of
/// `6n` block encryptions.
pub(crate) fn wrap_with(kek: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
    if plain.len() < 16 || plain.len() % 8 != 0 {
        return None;
    }
    let cipher = Aes::new(kek)?;
    let n = plain.len() / 8;
    let mut a = AES_KW_IV;
    let mut r = Zeroizing::new(plain.to_vec());
    let mut b = Zeroizing::new([0u8; 16]);
    for j in 0..6u64 {
        for (i, ri) in r.chunks_exact_mut(8).enumerate() {
            b[..8].copy_from_slice(&a);
            b[8..].copy_from_slice(ri);
            cipher.encrypt_block(&mut b);
            let t = (n as u64) * j + i as u64 + 1;
            for (x, (y, z)) in a.iter_mut().zip(b[..8].iter().zip(t.to_be_bytes().iter())) {
                *x = y ^ z;
            }
            ri.copy_from_slice(&b[8..]);
        }
    }
    let mut out = Vec::with_capacity(8 + plain.len());
    out.extend_from_slice(&a);
    out.extend_from_slice(&r);
    Some(out)
}

/// [`aes_unwrap`] under a 128-, 192- or 256-bit KEK, on the library
/// AES. The intermediate key data is zeroed, and nothing is returned,
/// when the integrity check fails.
pub(crate) fn unwrap_with(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let cipher = Aes::new_decrypt(kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r = Zeroizing::new(wrapped[8..].to_vec());
    let mut b = Zeroizing::new([0u8; 16]);
    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = (n as u64) * j + i as u64 + 1;
            for (x, (y, z)) in b[..8].iter_mut().zip(a.iter().zip(t.to_be_bytes().iter())) {
                *x = y ^ z;
            }
            let ri = &mut r[8 * i..8 * i + 8];
            b[8..].copy_from_slice(ri);
            cipher.decrypt_block(&mut b);
            a.copy_from_slice(&b[..8]);
            ri.copy_from_slice(&b[8..]);
        }
    }
    // Constant-time comparison of the integrity check value.
    let diff = a
        .iter()
        .zip(AES_KW_IV.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    a.zeroize();
    if diff != 0 {
        return None;
    }
    Some(r.to_vec())
}

// ── Tests ───────────────────────────────────────────────────────────

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// RFC 3394 §4.1: KEK 000102…0F, key data 00112233…FF.
    const KEK: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F,
    ];
    const KEY_DATA: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ];
    const CIPHERTEXT: [u8; 24] = [
        0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B,
        0x82, 0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5,
    ];

    fn smoke_aes_kw_rfc3394_4_1() -> TestResult {
        if aes_wrap(&KEK, &KEY_DATA).as_deref() != Some(&CIPHERTEXT[..]) {
            return TestResult::Fail("RFC 3394 §4.1 wrap");
        }
        if aes_unwrap(&KEK, &CIPHERTEXT).as_deref() != Some(&KEY_DATA[..]) {
            return TestResult::Fail("RFC 3394 §4.1 unwrap");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/aes_kw", smoke_aes_kw_rfc3394_4_1);

    fn smoke_aes_kw_rejects() -> TestResult {
        let mut bad = CIPHERTEXT;
        bad[0] ^= 1;
        if aes_unwrap(&KEK, &bad).is_some() {
            return TestResult::Fail("tampered ICV accepted");
        }
        let mut k = KEK;
        k[15] ^= 1;
        if aes_unwrap(&k, &CIPHERTEXT).is_some() {
            return TestResult::Fail("wrong KEK accepted");
        }
        if aes_unwrap(&KEK, &CIPHERTEXT[..16]).is_some()
            || aes_unwrap(&KEK, &CIPHERTEXT[..23]).is_some()
            || aes_wrap(&KEK, &KEY_DATA[..8]).is_some()
            || aes_wrap(&KEK, &KEY_DATA[..12]).is_some()
        {
            return TestResult::Fail("invalid lengths accepted");
        }
        // Round trip of a 32-byte payload (GTK KDE + padding size).
        let p: Vec<u8> = (0u8..32).collect();
        let w = match aes_wrap(&KEK, &p) {
            Some(w) => w,
            None => return TestResult::Fail("wrap 32 bytes"),
        };
        if w.len() != 40 || aes_unwrap(&KEK, &w).as_deref() != Some(&p[..]) {
            return TestResult::Fail("32-byte round trip");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/aes_kw", smoke_aes_kw_rejects);

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
            .collect()
    }

    /// RFC 3394 §4.1-§4.6: (KEK bytes, key data bytes, ciphertext). The
    /// KEK is 000102…, the key data 00112233…FF followed by 000102….
    const RFC3394_4: [(usize, usize, &str); 6] = [
        (16, 16, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"),
        (24, 16, "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d"),
        (32, 16, "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7"),
        (
            24,
            24,
            "031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2",
        ),
        (
            32,
            24,
            "a8f9bc1612c68b3ff6e6f4fbe30e71e4769c8b80a32cb8958cd5d17d6b254da1",
        ),
        (
            32,
            32,
            "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
        ),
    ];

    fn rfc3394_all() -> Result<(), &'static str> {
        for (kl, dl, ct) in RFC3394_4 {
            let kek: Vec<u8> = (0..kl as u8).collect();
            let mut data = KEY_DATA.to_vec();
            data.extend((0..(dl - 16) as u8).collect::<Vec<u8>>());
            let ct = unhex(ct);
            if wrap_with(&kek, &data).as_deref() != Some(&ct[..]) {
                return Err("RFC 3394 §4 wrap");
            }
            if unwrap_with(&kek, &ct).as_deref() != Some(&data[..]) {
                return Err("RFC 3394 §4 unwrap");
            }
            let mut bad = ct.clone();
            bad[ct.len() - 1] ^= 0x80;
            if unwrap_with(&kek, &bad).is_some() {
                return Err("RFC 3394 §4 tampered ciphertext accepted");
            }
        }
        Ok(())
    }

    /// All six RFC 3394 §4 vectors on the library AES (the CPU engine
    /// where there is one) and on the portable cipher.
    fn smoke_aes_kw_rfc3394_all_kek_sizes() -> TestResult {
        let accel = rfc3394_all();
        crate::simd::force_portable_for_test(true);
        let portable = rfc3394_all();
        crate::simd::force_portable_for_test(false);
        match (accel, portable) {
            (Ok(()), Ok(())) => TestResult::Pass,
            (Err(e), _) | (_, Err(e)) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("crypto/aes_kw", smoke_aes_kw_rfc3394_all_kek_sizes);

    /// Wrap/unwrap on the CPU engine equals the portable cipher for
    /// every KEK size and key-data lengths up to 25 semiblocks.
    fn smoke_aes_kw_cpu_matches_portable() -> TestResult {
        let mut x = 0x2545_f491u32;
        let mut next = || {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        };
        for kl in [16usize, 24, 32] {
            let kek: Vec<u8> = (0..kl).map(|_| next()).collect();
            for semis in [2usize, 3, 4, 5, 8, 25] {
                let data: Vec<u8> = (0..8 * semis).map(|_| next()).collect();
                let fast = wrap_with(&kek, &data);
                crate::simd::force_portable_for_test(true);
                let slow = wrap_with(&kek, &data);
                let slow_back = slow.as_deref().and_then(|w| unwrap_with(&kek, w));
                crate::simd::force_portable_for_test(false);
                if fast.is_none() || fast != slow {
                    return TestResult::Fail("key wrap: CPU engine != portable");
                }
                let back = fast.as_deref().and_then(|w| unwrap_with(&kek, w));
                if back.as_deref() != Some(&data[..]) || slow_back != back {
                    return TestResult::Fail("key unwrap: CPU engine != portable");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/aes_kw", smoke_aes_kw_cpu_matches_portable);

    #[cfg(test)]
    #[test]
    fn kernel_smokes_pass_on_the_host() {
        assert_eq!(smoke_aes_kw_rfc3394_4_1(), TestResult::Pass);
        assert_eq!(smoke_aes_kw_rejects(), TestResult::Pass);
        assert_eq!(smoke_aes_kw_rfc3394_all_kek_sizes(), TestResult::Pass);
        assert_eq!(smoke_aes_kw_cpu_matches_portable(), TestResult::Pass);
    }
}
