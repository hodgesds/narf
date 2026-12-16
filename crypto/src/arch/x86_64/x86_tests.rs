// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c (self-test and
// fuzz shape), lib/crypto/tests/ (library KUnit tests).
// Linux kernel credits: see LICENSES.md.

//! Smokes for the x86 hash, MAC and CRC paths (subsystem `crypto/x86`).
//!
//! Each driver is skipped when the CPU lacks its feature, checked
//! against the generic driver over the lengths the SIMD loops branch on,
//! and fuzzed against it; the library entry points are compared with
//! SIMD on and forced off ([`force_portable_for_test`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::api::{alloc_hash, alloc_hash_driver, fuzz_driver, list};
use crate::simd::{caps, force_portable_for_test};

/// Lengths around the block sizes and section chunks.
const LENS: &[usize] = &[
    0, 1, 3, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 255, 256, 511, 512, 1000, 2047, 2048,
    2049, 4095, 4096, 4097, 9000,
];

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8)
        .collect()
}

/// A failure naming what failed. Leaks the message, on the failure path
/// only, since [`TestResult::Fail`] carries a `&'static str`.
fn fail(msg: String) -> TestResult {
    TestResult::Fail(msg.leak())
}

fn registered(driver: &str) -> bool {
    list().iter().any(|r| r.info.driver == driver)
}

/// `driver` agrees with `generic` (keyed with `key` if given) on every
/// length in [`LENS`] and on 2000 fuzzed requests.
fn check_against_generic(driver: &str, generic: &str, key: Option<&[u8]>) -> Result<(), String> {
    let mut d = alloc_hash_driver(driver).map_err(|e| format!("{driver}: {e:?}"))?;
    let mut g = alloc_hash_driver(generic).map_err(|e| format!("{generic}: {e:?}"))?;
    if let Some(k) = key {
        d.setkey(k).map_err(|e| format!("{driver} setkey: {e:?}"))?;
        g.setkey(k)
            .map_err(|e| format!("{generic} setkey: {e:?}"))?;
    }
    for &n in LENS {
        let m = pattern(n, n as u8);
        let (a, b) = (d.digest_sync(&m), g.digest_sync(&m));
        if a.is_err() || a != b {
            return Err(format!("{driver} differs from {generic} at {n} bytes"));
        }
    }
    match fuzz_driver(driver, 2000) {
        Ok(true) => Ok(()),
        other => Err(format!("{driver} fuzz: {other:?}")),
    }
}

fn smoke_x86_sha_drivers() -> TestResult {
    let c = caps();
    if !c.ssse3 && !c.sha256 {
        return TestResult::Skip("no SSSE3 or SHA-NI");
    }
    let isas = [
        ("ssse3", c.ssse3),
        ("avx", c.avx),
        ("avx2", c.avx2),
        ("ni", c.sha256),
    ];
    for name in ["sha1", "sha224", "sha256", "sha384", "sha512"] {
        for (suffix, has) in isas {
            let driver = format!("{name}-{suffix}");
            let wide = name == "sha384" || name == "sha512";
            // The SHA512 extension registers only after its first-use
            // check against the portable code.
            let expect = if wide && suffix == "ni" {
                super::sha512::ext_verified()
            } else {
                has
            };
            if registered(&driver) != expect {
                return fail(format!("{driver}: registered != {expect}"));
            }
            if !expect {
                continue;
            }
            if let Err(e) = check_against_generic(&driver, &format!("{name}-generic"), None) {
                return fail(e);
            }
        }
    }
    if c.sha256 {
        let best = alloc_hash("sha256").map(|h| h.info().driver.clone());
        kt_assert_eq!(best.as_deref(), Ok("sha256-ni"));
        let best = alloc_hash("sha1").map(|h| h.info().driver.clone());
        kt_assert_eq!(best.as_deref(), Ok("sha1-ni"));
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_sha_drivers);

/// The library hashes (`sha256.rs`, `sha512.rs`, the SHA-1 in
/// `pbkdf2_sha1.rs`) give the same digests with the x86 paths on and off,
/// one-shot and streamed in uneven pieces.
fn smoke_x86_sha_library_matches_portable() -> TestResult {
    let c = caps();
    if !c.ssse3 && !c.sha256 {
        return TestResult::Skip("no SSSE3 or SHA-NI");
    }
    /// SHA-1, streamed SHA-256 and SHA-512, one-shot SHA-256 and SHA-512.
    type Digests = ([u8; 20], [u8; 32], [u8; 64], [u8; 32], [u8; 64]);
    fn all(m: &[u8]) -> Digests {
        let mut s256 = crate::sha256::Sha256::new();
        let mut s512 = crate::sha512::Sha512::new();
        for piece in m.chunks(77) {
            s256.update(piece);
            s512.update(piece);
        }
        let mut o256 = crate::sha256::Sha256::new();
        o256.update(m);
        let mut o512 = crate::sha512::Sha512::new();
        o512.update(m);
        (
            crate::pbkdf2_sha1::sha1(m),
            s256.finalize(),
            s512.finalize(),
            o256.finalize(),
            o512.finalize(),
        )
    }
    for &n in LENS.iter().chain(&[64 * 33, 64 * 70 + 5, 128 * 17 + 1]) {
        let m = pattern(n, 0x5c);
        let fast = all(&m);
        force_portable_for_test(true);
        let slow = all(&m);
        force_portable_for_test(false);
        if fast != slow {
            return fail(format!("SHA library differs from portable at {n} bytes"));
        }
        // The streamed digests equal the one-shot ones.
        kt_assert!(fast.1 == fast.3 && fast.2 == fast.4);
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_sha_library_matches_portable);

/// PBKDF2-HMAC-SHA1 (SHA-NI) and -SHA512 (SSSE3 / AVX) iterate the same
/// as the portable loop, across section-chunk boundaries.
fn smoke_x86_pbkdf2_sha1_sha512() -> TestResult {
    let c = caps();
    if !c.ssse3 && !c.sha256 {
        return TestResult::Skip("no SSSE3 or SHA-NI");
    }
    for iters in [1u32, 2, 1000, 4099] {
        let (mut f1, mut s1) = ([0u8; 45], [0u8; 45]);
        let (mut f5, mut s5) = ([0u8; 80], [0u8; 80]);
        crate::pbkdf2::pbkdf2_hmac_sha1(b"passphrase", &[0x3c; 16], iters, &mut f1);
        crate::pbkdf2::pbkdf2_hmac_sha512(b"passphrase", &[0x3c; 16], iters, &mut f5);
        force_portable_for_test(true);
        crate::pbkdf2::pbkdf2_hmac_sha1(b"passphrase", &[0x3c; 16], iters, &mut s1);
        crate::pbkdf2::pbkdf2_hmac_sha512(b"passphrase", &[0x3c; 16], iters, &mut s5);
        force_portable_for_test(false);
        kt_assert!(f1 == s1);
        kt_assert!(f5 == s5);
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_pbkdf2_sha1_sha512);

/// `driver` agrees with `generic` on every length in [`LENS`], keyed
/// with `key` if given (no fuzzing).
fn compare_lengths(driver: &str, generic: &str, key: &[u8]) -> Result<(), String> {
    let mut d = alloc_hash_driver(driver).map_err(|e| format!("{driver}: {e:?}"))?;
    let mut g = alloc_hash_driver(generic).map_err(|e| format!("{generic}: {e:?}"))?;
    d.setkey(key)
        .map_err(|e| format!("{driver} setkey: {e:?}"))?;
    g.setkey(key)
        .map_err(|e| format!("{generic} setkey: {e:?}"))?;
    for &n in LENS {
        let m = pattern(n, n as u8 ^ 0x77);
        let (a, b) = (d.digest_sync(&m), g.digest_sync(&m));
        if a.is_err() || a != b {
            return Err(format!(
                "{driver} keyed({}) differs from {generic} at {n} bytes",
                key.len()
            ));
        }
    }
    Ok(())
}

fn smoke_x86_blake2s_drivers() -> TestResult {
    let c = caps();
    if !c.ssse3 {
        return TestResult::Skip("no SSSE3");
    }
    let avx512 = c.avx512 && super::blake2s::avx512_verified();
    for (sfx, has) in [("ssse3", c.ssse3), ("avx512", avx512)] {
        for bits in [128, 160, 224, 256] {
            let name = format!("blake2s-{bits}");
            let driver = format!("{name}-{sfx}");
            if registered(&driver) != has {
                return fail(format!("{driver}: registered != {has}"));
            }
            if !has {
                continue;
            }
            let generic = format!("{name}-generic");
            for key in [&[][..], &[0xA5][..], &[0x3C; 32][..]] {
                if let Err(e) = compare_lengths(&driver, &generic, key) {
                    return fail(e);
                }
            }
            if let Err(e) = check_against_generic(&driver, &generic, None) {
                return fail(e);
            }
        }
    }
    let best = alloc_hash("blake2s-256").map(|h| h.info().driver.clone());
    let want = if avx512 {
        "blake2s-256-avx512"
    } else {
        "blake2s-256-ssse3"
    };
    kt_assert_eq!(best.as_deref(), Ok(want));
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_blake2s_drivers);

/// The BLAKE2s library (one-shot and streamed) gives the same digests
/// with the x86 compression on and forced off.
fn smoke_x86_blake2s_library_matches_portable() -> TestResult {
    if !caps().ssse3 {
        return TestResult::Skip("no SSSE3");
    }
    fn both(m: &[u8], key: &[u8]) -> ([u8; 32], [u8; 32]) {
        let mut one = [0u8; 32];
        crate::blake2::blake2s(&mut one, m, key);
        let mut s = crate::blake2::Blake2s::new_keyed(32, key);
        for piece in m.chunks(100) {
            s.update(piece);
        }
        let mut streamed = [0u8; 32];
        s.finalize_into(&mut streamed);
        (one, streamed)
    }
    for &n in LENS {
        let m = pattern(n, 9);
        for key in [&[][..], &[7u8; 32][..]] {
            let fast = both(&m, key);
            force_portable_for_test(true);
            let slow = both(&m, key);
            force_portable_for_test(false);
            if fast != slow || fast.0 != fast.1 {
                return fail(format!(
                    "BLAKE2s library differs at {n} bytes, key {}",
                    key.len()
                ));
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_blake2s_library_matches_portable);
