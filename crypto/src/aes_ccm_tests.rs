// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/mac80211/aes_ccm.h,
// lib/crypto/tests/aes_ccm_kunit.c (the RFC 3610 vectors).
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

fn decode<const N: usize>(hex: &str) -> [u8; N] {
    let mut result = [0; N];
    for (byte, pair) in result.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let digit = |v: u8| if v <= b'9' { v - b'0' } else { v - b'a' + 10 };
        *byte = digit(pair[0]) << 4 | digit(pair[1]);
    }
    result
}
// RFC 3610 §8 Packet Vector #1: 8 octets cleartext AAD, 23 message,
// 13-byte nonce, detached 8-octet authentication tag.
fn smoke_aes_ccm_rfc3610_vector_one() -> TestResult {
    let key = decode::<16>("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    let nonce = decode::<13>("00000003020100a0a1a2a3a4a5");
    let aad = decode::<8>("0001020304050607");
    let plain = decode::<23>("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
    let encrypted = decode::<23>("588c979a61c663d2f066d0c2c0f989806d5f6b61dac384");
    let expected = decode::<8>("17e8d12cfdf926e0");
    let mut body = plain;
    if seal(&key, &nonce, &aad, &mut body) != Ok(expected) || body != encrypted {
        return TestResult::Fail("RFC3610 CCM ciphertext/tag differ");
    }
    if open(&key, &nonce, &aad, &mut body, &expected) != Ok(()) || body != plain {
        return TestResult::Fail("RFC3610 CCM known ciphertext did not authenticate");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_ccm", smoke_aes_ccm_rfc3610_vector_one);

fn smoke_aes_ccm_auth_failure_never_exposes_plaintext() -> TestResult {
    let key = decode::<16>("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    let nonce = decode::<13>("00000003020100a0a1a2a3a4a5");
    let aad = decode::<8>("0001020304050607");
    let encrypted = decode::<23>("588c979a61c663d2f066d0c2c0f989806d5f6b61dac384");
    let tag = decode::<8>("17e8d12cfdf926e0");
    for field in 0..5 {
        let (mut key, mut nonce, mut aad, mut body, mut tag) = (key, nonce, aad, encrypted, tag);
        match field {
            0 => key[7] ^= 1,
            1 => nonce[3] ^= 1,
            2 => aad[4] ^= 1,
            3 => body[11] ^= 1,
            _ => tag[5] ^= 1,
        }
        let before = body;
        if open(&key, &nonce, &aad, &mut body, &tag) != Err(Error::Authentication) || body != before
        {
            return TestResult::Fail("CCM auth failure modified caller ciphertext");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "crypto/aes_ccm",
    smoke_aes_ccm_auth_failure_never_exposes_plaintext
);

fn smoke_aes_ccm_message_length_rejects_before_mutation() -> TestResult {
    let mut body = vec![0xa5; MAX_MESSAGE_LEN + 1];
    if seal(&[0; 16], &[0; 13], &[], &mut body) != Err(Error::Length)
        || open(&[0; 16], &[0; 13], &[], &mut body, &[0; 8]) != Err(Error::Length)
        || body.iter().any(|byte| *byte != 0xa5)
    {
        return TestResult::Fail("L=2 overflow mutated plaintext/ciphertext");
    }
    TestResult::Pass
}
kernel_test_in!(
    "crypto/aes_ccm",
    smoke_aes_ccm_message_length_rejects_before_mutation
);

fn smoke_aes_ccm_rfc3610_additional_vectors() -> TestResult {
    let key = decode::<16>("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    // RFC3610 §8 Packet Vector #2 (24-byte message).
    let nonce = decode::<13>("00000004030201a0a1a2a3a4a5");
    let aad = decode::<8>("0001020304050607");
    let mut body = decode::<24>("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    if seal(&key, &nonce, &aad, &mut body) != Ok(decode::<8>("a091d56e10400916"))
        || body != decode::<24>("72c91a36e135f8cf291ca894085c87e3cc15c439c9e43a3b")
    {
        return TestResult::Fail("RFC3610 vector2 differs");
    }
    // RFC3610 §8 Packet Vector #4 (12-byte AAD, 19-byte message).
    let nonce = decode::<13>("00000006050403a0a1a2a3a4a5");
    let aad = decode::<12>("000102030405060708090a0b");
    let mut body = decode::<19>("0c0d0e0f101112131415161718191a1b1c1d1e");
    if seal(&key, &nonce, &aad, &mut body) != Ok(decode::<8>("96c861b9c9e61ef1"))
        || body != decode::<19>("a28c6865939a9a79faaa5c4c2a9d4a91cdac8c")
    {
        return TestResult::Fail("RFC3610 vector4 differs");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_ccm", smoke_aes_ccm_rfc3610_additional_vectors);

// Independent OpenSSL AES-CCM oracle, via Python cryptography AESCCM with
// key=00..0f, nonce=00..0c, body[i]=i%256, aad[i]=i%256, tag_length=8.
// Includes independent AAD/message pad boundaries and RFC's 0xff00 AAD
// length-encoding transition; expected tags are frozen, not self-roundtrips.
fn smoke_aes_ccm_independent_boundary_vectors() -> TestResult {
    let key = decode::<16>("000102030405060708090a0b0c0d0e0f");
    let nonce = decode::<13>("000102030405060708090a0b0c");
    for (message_len, aad_len, tag) in [
        (0, 0, "9fbef26dcc34fce5"),
        (0, 16, "9e936fa265330a0f"),
        (16, 0, "7033fd7b5f2ad5b2"),
        (16, 14, "5aab3bef9f50a108"),
        (17, 30, "f4df8342d1842642"),
        (1, 65279, "3ae00a8cbc3a0b13"),
        (1, 65280, "9890bc270fad2a72"),
        (65535, 0, "87c00f421b8120ba"),
    ] {
        let plain: Vec<u8> = (0..message_len).map(|n| n as u8).collect();
        let aad: Vec<u8> = (0..aad_len).map(|n| n as u8).collect();
        let mut body = plain.clone();
        let expected = decode::<8>(tag);
        if seal(&key, &nonce, &aad, &mut body) != Ok(expected) {
            return TestResult::Fail("independent AES-CCM boundary tag differs");
        }
        if !body.is_empty() && body[0] != 0x16 {
            return TestResult::Fail("independent AES-CCM counter start differs");
        }
        if open(&key, &nonce, &aad, &mut body, &expected) != Ok(()) || body != plain {
            return TestResult::Fail("independent AES-CCM boundary open failed");
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_ccm", smoke_aes_ccm_independent_boundary_vectors);

// IEEE Std 802.11-2020 Annex J.6.4 (802.11-2012 M.6.4) CCMP test MPDU:
// QoS-less Data, Retry + Protected, A1 0f:d2:e1:28:a5:7c, A2
// 50:30:f1:84:44:08, A3 ab:ae:a5:b8:fc:ba, PN 0xb5039776e70c, KeyID 0.
const J64_AAD: &str = "08400fd2e128a57c5030f1844408abaea5b8fcba0000";
const J64_NONCE: &str = "005030f1844408b5039776e70c";
const J64_PLAIN: &str = "f8ba1a55d02f85ae967bb62fb6cda8eb7e78a050";
const J64_TK: &str = "c97c1f67ce371185514a8a19f2bdd52f";

/// CCMP-128: the published J.6.4 ciphertext and MIC. CCMP-256 over the
/// same MPDU with TK `J64_TK || 00..0f` (the 256-bit extension of this
/// TK that `gcm_tests`' 802.11ac GCMP-256 vector uses): no published
/// CCMP-256 MPDU is at hand, so the expected bytes were computed outside
/// NARF with OpenSSL's AES-CCM (Python `cryptography` AESCCM, 16-octet
/// tag) and a separate CCMP AAD/nonce model, which reproduces the J.6.4
/// CCMP-128 bytes above.
fn smoke_aes_ccm_ccmp_ieee80211_vectors() -> TestResult {
    let aad = decode::<22>(J64_AAD);
    let nonce = decode::<13>(J64_NONCE);
    let plain = decode::<20>(J64_PLAIN);
    let tk = decode::<16>(J64_TK);
    let mut tk256 = [0u8; 32];
    tk256[..16].copy_from_slice(&tk);
    for (i, b) in tk256[16..].iter_mut().enumerate() {
        *b = i as u8;
    }
    for forced in [false, true] {
        crate::simd::force_portable_for_test(forced);
        let mut body = plain;
        let tag = seal(&tk, &nonce, &aad, &mut body);
        let ok128 = tag == Ok(decode::<8>("7845ce0b16f97623"))
            && body == decode::<20>("f3d0a2fe9a3dbf2342a643e43246e80c3c04d019")
            && open(
                &tk,
                &nonce,
                &aad,
                &mut body,
                &decode::<8>("7845ce0b16f97623"),
            ) == Ok(())
            && body == plain;
        let mut body = plain;
        let mic = decode::<16>("80aa56c9492e882b97642f80d50fe97b");
        let tag = seal_256(&tk256, &nonce, &aad, &mut body);
        let ok256 = tag == Ok(mic)
            && body == decode::<20>("6d155d8832668256d6a92b78e11d8e54495dd174")
            && open_256(&tk256, &nonce, &aad, &mut body, &mic) == Ok(())
            && body == plain;
        crate::simd::force_portable_for_test(false);
        if !ok128 {
            return TestResult::Fail("802.11 J.6.4 CCMP-128 MPDU differs");
        }
        if !ok256 {
            return TestResult::Fail("802.11 CCMP-256 MPDU differs");
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_ccm", smoke_aes_ccm_ccmp_ieee80211_vectors);

// Independent OpenSSL AES-CCM oracle for CCMP-256, as the CCMP-128 set
// above: Python cryptography AESCCM, key=00..1f, nonce=00..0c,
// body[i]=i%256, aad[i]=i%256, tag_length=16; tags are frozen.
fn smoke_aes_ccm_ccmp256_boundary_vectors() -> TestResult {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce = decode::<13>("000102030405060708090a0b0c");
    for (message_len, aad_len, tag) in [
        (0, 0, "5ca387835c0d63b16110f45241370da8"),
        (0, 16, "f8dea94e65e92bba4a8ce55438c48c2d"),
        (16, 0, "cbbff391a29c516dfcff1e5ec8599f9f"),
        (16, 14, "6d3bb25ce601b513f700d9c9c9cc04ca"),
        (17, 30, "af76a1425331d82f79c51c199758d6e6"),
        (1, 65279, "bbe01fa445760bf93513e8b7701e91cd"),
        (1, 65280, "d3982b67f3519c293d33739776391bae"),
        (65535, 0, "20ff3d24f60518d77e8d14bcdaf59cc1"),
    ] {
        let plain: Vec<u8> = (0..message_len).map(|n| n as u8).collect();
        let aad: Vec<u8> = (0..aad_len).map(|n| n as u8).collect();
        let mut body = plain.clone();
        let expected = decode::<16>(tag);
        if seal_256(&key, &nonce, &aad, &mut body) != Ok(expected) {
            return TestResult::Fail("CCMP-256 boundary tag differs");
        }
        if !body.is_empty() && body[0] != 0x1c {
            return TestResult::Fail("CCMP-256 counter start differs");
        }
        if open_256(&key, &nonce, &aad, &mut body, &expected) != Ok(()) || body != plain {
            return TestResult::Fail("CCMP-256 boundary open failed");
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_ccm", smoke_aes_ccm_ccmp256_boundary_vectors);

/// CCMP-256 refuses a changed key, nonce, AAD, body or any MIC octet
/// (all 16 are checked) without touching the ciphertext, and an
/// over-long body before mutation.
fn smoke_aes_ccm_ccmp256_rejects_without_mutation() -> TestResult {
    let key: [u8; 32] = core::array::from_fn(|i| (i * 3) as u8);
    let nonce = decode::<13>("00000003020100a0a1a2a3a4a5");
    let aad = decode::<8>("0001020304050607");
    let mut encrypted = decode::<23>("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
    let Ok(tag) = seal_256(&key, &nonce, &aad, &mut encrypted) else {
        return TestResult::Fail("CCMP-256 seal failed");
    };
    for field in 0..20 {
        let (mut key, mut nonce, mut aad, mut body, mut tag) = (key, nonce, aad, encrypted, tag);
        match field {
            0 => key[31] ^= 1,
            1 => nonce[12] ^= 1,
            2 => aad[0] ^= 1,
            3 => body[22] ^= 1,
            n => tag[n - 4] ^= 0x80,
        }
        let before = body;
        if open_256(&key, &nonce, &aad, &mut body, &tag) != Err(Error::Authentication)
            || body != before
        {
            return TestResult::Fail("CCMP-256 accepted a change or modified the ciphertext");
        }
    }
    let mut body = vec![0xa5; MAX_MESSAGE_LEN + 1];
    if seal_256(&key, &nonce, &[], &mut body) != Err(Error::Length)
        || open_256(&key, &nonce, &[], &mut body, &[0; 16]) != Err(Error::Length)
        || body.iter().any(|byte| *byte != 0xa5)
    {
        return TestResult::Fail("CCMP-256 L=2 overflow mutated the body");
    }
    TestResult::Pass
}
kernel_test_in!(
    "crypto/aes_ccm",
    smoke_aes_ccm_ccmp256_rejects_without_mutation
);

/// Both CCMP suites give the same bytes on the CPU path (AES-NI, the
/// Crypto Extensions) as on the portable cipher, over lengths around the
/// block and interleave sizes.
fn smoke_aes_ccm_cpu_matches_portable() -> TestResult {
    let k16: [u8; 16] = core::array::from_fn(|i| (i * 7 + 1) as u8);
    let k32: [u8; 32] = core::array::from_fn(|i| (i * 11 + 5) as u8);
    let nonce: [u8; 13] = core::array::from_fn(|i| (i * 13 + 2) as u8);
    let data: Vec<u8> = (0..2400u32).map(|i| (i * 31 + 3) as u8).collect();
    for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1500, 2400] {
        for aad_len in [0usize, 22, 30, 33] {
            let aad = &data[..aad_len];
            let run = |forced: bool| {
                crate::simd::force_portable_for_test(forced);
                let mut a = data[..len].to_vec();
                let mut b = a.clone();
                let ta = seal(&k16, &nonce, aad, &mut a);
                let tb = seal_256(&k32, &nonce, aad, &mut b);
                let mut back = b.clone();
                let opened = tb.is_ok_and(|t| open_256(&k32, &nonce, aad, &mut back, &t).is_ok());
                crate::simd::force_portable_for_test(false);
                (a, ta, b, tb, opened && back == data[..len])
            };
            let cpu = run(false);
            let soft = run(true);
            if cpu.0 != soft.0 || cpu.1 != soft.1 {
                return TestResult::Fail("CCMP-128: CPU path differs from portable");
            }
            if cpu.2 != soft.2 || cpu.3 != soft.3 || !cpu.4 || !soft.4 {
                return TestResult::Fail("CCMP-256: CPU path differs from portable");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/aes_ccm", smoke_aes_ccm_cpu_matches_portable);

#[cfg(test)]
#[test]
fn ccmp_smokes_pass_on_the_host() {
    assert_eq!(smoke_aes_ccm_rfc3610_vector_one(), TestResult::Pass);
    assert_eq!(
        smoke_aes_ccm_independent_boundary_vectors(),
        TestResult::Pass
    );
    assert_eq!(smoke_aes_ccm_ccmp_ieee80211_vectors(), TestResult::Pass);
    assert_eq!(smoke_aes_ccm_ccmp256_boundary_vectors(), TestResult::Pass);
    assert_eq!(
        smoke_aes_ccm_ccmp256_rejects_without_mutation(),
        TestResult::Pass
    );
    assert_eq!(smoke_aes_ccm_cpu_matches_portable(), TestResult::Pass);
}
