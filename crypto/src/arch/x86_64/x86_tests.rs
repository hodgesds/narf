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

/// The generic driver registered for `name`, if any (the arm64 lane
/// brings several; their driver names are theirs).
fn generic_of(name: &str) -> Option<String> {
    list()
        .iter()
        .find(|r| r.info.name == name && r.info.priority == crate::api::PRIORITY_GENERIC)
        .map(|r| r.info.driver.clone())
}

fn smoke_x86_chacha_drivers() -> TestResult {
    use super::chacha::{supported, ChaIsa};
    use crate::api::{alloc_aead_driver, alloc_skcipher_driver};
    if !caps().ssse3 {
        return TestResult::Skip("no SSSE3");
    }
    let key = pattern(32, 0x42);
    for isa in ChaIsa::ALL {
        let sfx = isa.suffix();
        let aead = format!("rfc7539-chacha20-poly1305-{sfx}");
        if registered(&aead) != supported(isa) {
            return fail(format!("{aead}: registered != {}", supported(isa)));
        }
        if !supported(isa) {
            continue;
        }
        let (Ok(mut a), Ok(mut g)) = (
            alloc_aead_driver(&aead),
            alloc_aead_driver("rfc7539-chacha20-poly1305-generic"),
        ) else {
            return fail(format!("{aead}: allocation failed"));
        };
        kt_assert!(a.setkey(&key).is_ok() && g.setkey(&key).is_ok());
        let nonce = pattern(12, 3);
        for &n in LENS {
            let pt = pattern(n, 5);
            let aad = pattern(n % 37, 6);
            let sealed = a.seal_sync(&nonce, &aad, &pt);
            if sealed.is_err() || sealed != g.seal_sync(&nonce, &aad, &pt) {
                return fail(format!("{aead} seal differs at {n} bytes"));
            }
            let sealed = sealed.unwrap_or_default();
            kt_assert_eq!(a.open_sync(&nonce, &aad, &sealed), Ok(pt.clone()));
            let mut bad = sealed.clone();
            if let Some(b) = bad.last_mut() {
                *b ^= 1;
            }
            kt_assert_eq!(
                a.open_sync(&nonce, &aad, &bad),
                Err(crate::api::CryptoError::Auth)
            );
        }
        match fuzz_driver(&aead, 2000) {
            Ok(true) => {}
            other => return fail(format!("{aead} fuzz: {other:?}")),
        }
        // The plain skciphers register once their generic drivers and
        // vectors exist (arm64 lane); check them when they do.
        for name in ["chacha20", "xchacha20", "xchacha12"] {
            let driver = format!("{name}-{sfx}");
            let (true, Some(generic)) = (registered(&driver), generic_of(name)) else {
                continue;
            };
            let iv = pattern(if name == "chacha20" { 16 } else { 32 }, 1);
            let (Ok(mut d), Ok(mut gen)) = (
                alloc_skcipher_driver(&driver),
                alloc_skcipher_driver(&generic),
            ) else {
                return fail(format!("{driver}: allocation failed"));
            };
            kt_assert!(d.setkey(&key).is_ok() && gen.setkey(&key).is_ok());
            for &n in LENS {
                let m = pattern(n, 2);
                let c = d.encrypt_sync(&iv, &m);
                if c.is_err() || c != gen.encrypt_sync(&iv, &m) {
                    return fail(format!("{driver} differs at {n} bytes"));
                }
            }
            match fuzz_driver(&driver, 2000) {
                Ok(true) => {}
                other => return fail(format!("{driver} fuzz: {other:?}")),
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_chacha_drivers);

/// The library ChaCha20, Poly1305 and ChaCha20-Poly1305 give the same
/// output with the x86 paths on and forced off.
fn smoke_x86_chacha_library_matches_portable() -> TestResult {
    if !caps().ssse3 {
        return TestResult::Skip("no SSSE3");
    }
    let key: [u8; 32] = core::array::from_fn(|i| (i * 11 + 1) as u8);
    let nonce: [u8; 12] = core::array::from_fn(|i| (i * 5) as u8);
    let run = |n: usize| {
        let mut ks = pattern(n, 1);
        crate::chacha20::chacha20_xor(&key, &nonce, u32::MAX - 1, &mut ks);
        let mut p = crate::poly1305::Poly1305::new(&key);
        for piece in ks.chunks(23) {
            p.update(piece);
        }
        let tag = p.finalize();
        let mut sealed = pattern(n, 4);
        let atag = crate::aead::chacha20_poly1305_seal(&key, &nonce, &ks[..n % 40], &mut sealed);
        (ks, tag, sealed, atag)
    };
    for &n in LENS {
        let fast = run(n);
        force_portable_for_test(true);
        let slow = run(n);
        force_portable_for_test(false);
        if fast != slow {
            return fail(format!("ChaCha/Poly1305 library differs at {n} bytes"));
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_chacha_library_matches_portable);

/// Poly1305 on every vector unit this CPU has (AVX two-way, AVX2
/// four-way, AVX-512 eight-way), forced onto every whole group with no
/// length threshold, against the portable 26-bit-limb code; and the
/// AVX-512 self-check the library dispatch relies on.
fn smoke_x86_poly1305_units() -> TestResult {
    use super::poly1305::{avx512_verified, supported, tag_with, PolyIsa};
    let mut any = false;
    for isa in PolyIsa::ALL {
        if !supported(isa) {
            continue;
        }
        any = true;
        for &n in LENS.iter().chain(&[32, 96, 288, 640, 4224, 8272]) {
            for kseed in [1u8, 0xff] {
                let key: [u8; 32] = core::array::from_fn(|i| {
                    if kseed == 0xff {
                        0xff
                    } else {
                        (i as u8).wrapping_mul(13).wrapping_add(kseed)
                    }
                });
                let m = if kseed == 0xff {
                    alloc::vec![0xff; n]
                } else {
                    pattern(n, kseed)
                };
                let mut p = crate::poly1305::Poly1305::new_portable(&key);
                p.update(&m);
                let want = p.finalize();
                if tag_with(Some(isa), &key, &m) != Some(want) {
                    return fail(format!("Poly1305 {isa:?} differs at {n} bytes"));
                }
            }
        }
    }
    if !any {
        return TestResult::Skip("no AVX");
    }
    if supported(PolyIsa::Avx512) {
        kt_assert!(avx512_verified());
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_poly1305_units);

/// The PCLMULQDQ / VPCLMULQDQ (`xmm`, `ymm`, `zmm`) folds of every CRC
/// (CRC-32, CRC-32C, CRC-T10DIF, both CRC64s) against the table code and
/// against `narf_lib`'s independent tables, and the CRC drivers (once the
/// generic `crc32` / `crc32c` names exist) against the generic ones.
fn smoke_x86_crc_folding() -> TestResult {
    use super::crc::{crc_table, crc_update, supported, verified, CrcIsa, CrcPoly};
    let c = caps();
    if !c.pclmul {
        return TestResult::Skip("no PCLMULQDQ");
    }
    kt_assert!(verified());
    let lib = |poly: CrcPoly, seed: u64, m: &[u8]| -> u64 {
        use narf_lib::{crc32, crc32c, crc64, crc_t10dif};
        match poly {
            CrcPoly::Ieee => crc32::crc32_le_portable(seed as u32, m).into(),
            CrcPoly::Castagnoli => crc32c::crc32c_portable(seed as u32, m).into(),
            CrcPoly::T10dif => crc_t10dif::crc_t10dif_portable(seed as u16, m).into(),
            CrcPoly::Crc64Be => crc64::crc64_be_portable(seed, m),
            CrcPoly::Crc64Nvme => !crc64::crc64_nvme_portable(!seed, m),
        }
    };
    for isa in CrcIsa::ALL {
        if !supported(isa) {
            continue;
        }
        for poly in CrcPoly::ALL {
            for &n in LENS
                .iter()
                .chain(&[80, 271, 300, 383, 513, 575, 767, 1040, 12345])
            {
                for off in [0usize, 3] {
                    let m = pattern(n + off, 0x11);
                    let m = &m[off..];
                    for seed in [0u64, !0, 0x0BAD_F00D_DEAD_BEEF] {
                        let want = crc_table(poly, seed, m);
                        if crc_update(poly, isa, seed, m) != Some(want)
                            || lib(poly, seed, m) != want
                        {
                            return fail(format!("{poly:?} {isa:?} differs at {n} bytes"));
                        }
                    }
                }
            }
        }
    }
    // CRC-32C through the library (SSE4.2, three streams) agrees too.
    for &n in LENS {
        let m = pattern(n, 0x22);
        if u64::from(narf_lib::crc32c::crc32c(!0, &m))
            != crc_table(CrcPoly::Castagnoli, 0xffff_ffff, &m)
        {
            return fail(format!("narf_lib::crc32c differs at {n} bytes"));
        }
    }
    for (name, drivers) in [
        (
            "crc32",
            &["crc32-pclmul", "crc32-vpclmul", "crc32-vpclmul-avx512"][..],
        ),
        (
            "crc32c",
            &[
                "crc32c-intel",
                "crc32c-pclmul",
                "crc32c-vpclmul",
                "crc32c-vpclmul-avx512",
            ][..],
        ),
    ] {
        for driver in drivers {
            let (true, Some(generic)) = (registered(driver), generic_of(name)) else {
                continue;
            };
            if let Err(e) = check_against_generic(driver, &generic, None) {
                return fail(e);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_crc_folding);

/// `narf_lib::crc32::crc32_le` folds with PCLMULQDQ / VPCLMULQDQ once
/// registration installed the fold (Linux `crc32_le_arch`), and equals
/// the table code with SIMD on and forced off.
fn smoke_x86_crc32_le_library_fold() -> TestResult {
    use narf_lib::crc32::{crc32_le, crc32_le_accelerated, crc32_le_portable};
    if caps().pclmul && super::crc::verified() && !crc32_le_accelerated() {
        return TestResult::Fail("crc32_le: no fold installed on a PCLMULQDQ CPU");
    }
    for forced in [false, true] {
        force_portable_for_test(forced);
        for &n in LENS {
            let m = pattern(n + 3, n as u8);
            for (seed, off) in [(0u32, 0usize), (!0, 1), (0x1234_5678, 3)] {
                let d = &m[off..off + n];
                if crc32_le(seed, d) != crc32_le_portable(seed, d) {
                    force_portable_for_test(false);
                    return fail(format!("crc32_le differs at {n} bytes (forced {forced})"));
                }
            }
        }
    }
    force_portable_for_test(false);
    if !crc32_le(!0, b"123456789") != 0xcbf4_3926 {
        return TestResult::Fail("crc32_le: CRC-32 check value");
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_crc32_le_library_fold);

/// NH on SSE2 / AVX2 against the portable NH, and the `nhpoly1305-*`
/// drivers (once the generic name exists) against the generic one.
fn smoke_x86_nh() -> TestResult {
    use super::nh::{nh, nh_portable, supported, NhIsa, NH_KEY_WORDS};
    if !caps().ssse3 {
        return TestResult::Skip("no SSE");
    }
    let key: [u32; NH_KEY_WORDS] =
        core::array::from_fn(|i| (i as u32).wrapping_mul(0x0101_0101) ^ 0xF0F0_1234);
    let msg = pattern(1024, 0x5d);
    for isa in [NhIsa::Sse2, NhIsa::Avx2] {
        if !supported(isa) {
            continue;
        }
        for len in (0..=1024).step_by(16) {
            if nh(isa, &key, &msg[..len]) != Some(nh_portable(&key, &msg[..len])) {
                return fail(format!("NH {isa:?} differs at {len} bytes"));
            }
        }
        let driver = format!(
            "nhpoly1305-{}",
            if isa == NhIsa::Sse2 { "sse2" } else { "avx2" }
        );
        if let (true, Some(generic)) = (registered(&driver), generic_of("nhpoly1305")) {
            let key = pattern(16 + 4 * NH_KEY_WORDS, 0x3b);
            if let Err(e) = check_against_generic(&driver, &generic, Some(&key)) {
                return fail(e);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_nh);

/// The BMI2/ADX X25519 ladder against the 51-bit-limb one (RFC 7748
/// vectors, edge and pseudorandom inputs), the library dispatch with
/// SIMD on and forced off, and the `curve25519-x86` kpp driver.
fn smoke_x86_curve25519() -> TestResult {
    use super::curve25519::{supported, x25519_raw as adx};
    use crate::api::{alloc_kpp, alloc_kpp_driver, run_sync, TestState};
    use crate::x25519::{x25519_raw, x25519_raw_portable};
    if !supported() {
        kt_assert!(!registered("curve25519-x86"));
        return TestResult::Skip("no BMI2/ADX");
    }
    let passed = list()
        .iter()
        .any(|r| r.info.driver == "curve25519-x86" && r.state == TestState::Passed);
    kt_assert!(passed);
    let Ok(kpp) = alloc_kpp("curve25519") else {
        return TestResult::Fail("no curve25519 kpp");
    };
    kt_assert_eq!(kpp.info().driver.as_str(), "curve25519-x86");

    let mut inputs: Vec<[u8; 32]> = Vec::new();
    let mut p = [0xffu8; 32];
    p[31] = 0x7f;
    p[0] = 0xed;
    inputs.push(p); // p
    p[0] = 0xec;
    inputs.push(p); // p - 1
    inputs.push([0xff; 32]); // 2^256 - 1 (top bit ignored)
    inputs.push([0; 32]);
    let mut one = [0u8; 32];
    one[0] = 1;
    inputs.push(one);
    for i in 0..40u8 {
        let b = pattern(32, i.wrapping_mul(7).wrapping_add(1));
        inputs.push(core::array::from_fn(|j| b[j] ^ i));
    }
    for (i, u) in inputs.iter().enumerate() {
        let b = pattern(32, 0x80 ^ i as u8);
        let k: [u8; 32] = core::array::from_fn(|j| b[j]);
        let want = x25519_raw_portable(&k, u);
        if adx(&k, u) != Some(want) || x25519_raw(&k, u) != want {
            return fail(format!("X25519 BMI2/ADX differs on input {i}"));
        }
    }

    force_portable_for_test(true);
    let forced = adx(&[9; 32], &[9; 32]);
    let lib = x25519_raw(&[9; 32], &[9; 32]);
    force_portable_for_test(false);
    kt_assert!(forced.is_none());
    kt_assert_eq!(lib, x25519_raw_portable(&[9; 32], &[9; 32]));

    // RFC 7748 §6.1 through the driver.
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0))
            .collect()
    };
    let Ok(mut d) = alloc_kpp_driver("curve25519-x86") else {
        return TestResult::Fail("curve25519-x86 missing");
    };
    d.set_secret(&hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    kt_assert_eq!(
        run_sync(d.public_key()),
        Ok(hex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        ))
    );
    kt_assert_eq!(
        run_sync(d.shared_secret(hex(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        ))),
        Ok(hex(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        ))
    );
    // A small-order peer (u = 0) gives an all-zero secret: refused.
    kt_assert!(run_sync(d.shared_secret(alloc::vec![0; 32])).is_err());
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_curve25519);
