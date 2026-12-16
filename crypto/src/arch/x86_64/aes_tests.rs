// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c (self-test and
// differential-fuzz model), arch/x86/crypto/aesni-intel_glue.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the x86 AES family (subsystem `crypto/x86`).
//!
//! Each driver: skipped when the CPU lacks its level; otherwise it must
//! be registered with its self-tests passed and must agree with the
//! generic implementation on 2000 pseudorandom requests
//! ([`crate::api::fuzz_driver`]). The library fast paths are compared
//! with the generic drivers on the same inputs.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::drivers::DRIVERS;
use super::{Isa, Level};
use crate::api::{self, TestState};

/// The fuzz iterations per driver.
const FUZZ_ITERS: usize = 2000;

fn fuzz(driver: &str, level: Level) -> TestResult {
    if Isa::new(level).is_none() {
        return TestResult::Skip("CPU lacks this level");
    }
    match api::fuzz_driver(driver, FUZZ_ITERS) {
        Ok(true) => TestResult::Pass,
        Ok(false) => TestResult::Fail("disagrees with the generic implementation"),
        Err(_) => TestResult::Fail("driver not registered"),
    }
}

macro_rules! fuzz_tests {
    ($($f:ident => $driver:literal, $level:ident;)*) => {
        $(
            fn $f() -> TestResult {
                fuzz($driver, Level::$level)
            }
            kernel_test_in!("crypto/x86", $f);
        )*
    };
}

fuzz_tests! {
    smoke_x86_fuzz_ecb_aesni => "ecb-aes-aesni", Ni;
    smoke_x86_fuzz_cbc_aesni => "cbc-aes-aesni", Ni;
    smoke_x86_fuzz_cts_aesni => "cts-cbc-aes-aesni", Ni;
    smoke_x86_fuzz_ctr_aesni => "ctr-aes-aesni", Ni;
    smoke_x86_fuzz_xctr_aesni => "xctr-aes-aesni", Ni;
    smoke_x86_fuzz_xts_aesni => "xts-aes-aesni", Ni;
    smoke_x86_fuzz_hctr2_aesni => "hctr2-aes-aesni", Ni;
    smoke_x86_fuzz_essiv_aesni => "essiv-cbc-aes-sha256-aesni", Ni;
    smoke_x86_fuzz_gcm_aesni => "generic-gcm-aesni", Ni;
    smoke_x86_fuzz_rfc4106_aesni => "rfc4106-gcm-aesni", Ni;
    smoke_x86_fuzz_rfc4543_aesni => "rfc4543-gcm-aesni", Ni;
    smoke_x86_fuzz_ccm_aesni => "ccm-aes-aesni", Ni;
    smoke_x86_fuzz_rfc4309_aesni => "rfc4309-ccm-aes-aesni", Ni;
    smoke_x86_fuzz_cmac_aesni => "cmac-aes-aesni", Ni;
    smoke_x86_fuzz_xcbc_aesni => "xcbc-aes-aesni", Ni;
    smoke_x86_fuzz_cbcmac_aesni => "cbcmac-aes-aesni", Ni;
    smoke_x86_fuzz_ghash_pclmul => "ghash-pclmulqdqni", Ni;
    smoke_x86_fuzz_polyval_pclmul => "polyval-clmulni", Ni;
    smoke_x86_fuzz_ctr_avx2 => "ctr-aes-vaes-avx2", Avx2;
    smoke_x86_fuzz_xctr_avx2 => "xctr-aes-vaes-avx2", Avx2;
    smoke_x86_fuzz_xts_avx2 => "xts-aes-vaes-avx2", Avx2;
    smoke_x86_fuzz_hctr2_avx2 => "hctr2-aes-vaes-avx2", Avx2;
    smoke_x86_fuzz_gcm_avx2 => "generic-gcm-vaes-avx2", Avx2;
    smoke_x86_fuzz_rfc4106_avx2 => "rfc4106-gcm-vaes-avx2", Avx2;
    smoke_x86_fuzz_rfc4543_avx2 => "rfc4543-gcm-vaes-avx2", Avx2;
    smoke_x86_fuzz_ghash_avx2 => "ghash-vpclmul-avx2", Avx2;
    smoke_x86_fuzz_polyval_avx2 => "polyval-vpclmul-avx2", Avx2;
    smoke_x86_fuzz_ctr_avx512 => "ctr-aes-vaes-avx512", Avx512;
    smoke_x86_fuzz_xctr_avx512 => "xctr-aes-vaes-avx512", Avx512;
    smoke_x86_fuzz_xts_avx512 => "xts-aes-vaes-avx512", Avx512;
    smoke_x86_fuzz_hctr2_avx512 => "hctr2-aes-vaes-avx512", Avx512;
    smoke_x86_fuzz_gcm_avx512 => "generic-gcm-vaes-avx512", Avx512;
    smoke_x86_fuzz_rfc4106_avx512 => "rfc4106-gcm-vaes-avx512", Avx512;
    smoke_x86_fuzz_rfc4543_avx512 => "rfc4543-gcm-vaes-avx512", Avx512;
    smoke_x86_fuzz_ghash_avx512 => "ghash-vpclmul-avx512", Avx512;
    smoke_x86_fuzz_polyval_avx512 => "polyval-vpclmul-avx512", Avx512;
}

/// Every driver of every level the CPU has is registered, passed its
/// self-tests, and the highest level serves each algorithm.
fn smoke_x86_aes_drivers_registered() -> TestResult {
    if Isa::new(Level::Ni).is_none() {
        return TestResult::Skip("no AES-NI / PCLMULQDQ");
    }
    let all = api::list();
    for &(name, driver, priority, level, _) in DRIVERS {
        if Isa::new(level).is_none() {
            continue;
        }
        let Some(r) = all.iter().find(|r| r.info.driver == driver) else {
            return TestResult::Fail("a driver for this CPU is not registered");
        };
        kt_assert_eq!(r.state, TestState::Passed);
        kt_assert_eq!(r.info.priority, priority);
        kt_assert!(r.info.name == name);
        let best = DRIVERS
            .iter()
            .filter(|e| e.0 == name && Isa::new(e.3).is_some())
            .map(|e| e.2)
            .max();
        if best == Some(priority) {
            kt_assert!(r.selected);
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_aes_drivers_registered);

/// xorshift64 for test inputs.
struct Rng(u64);

impl Rng {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0 as u8
            })
            .collect()
    }
}

/// Lengths around the kernels' group sizes and the section chunk.
const LENS: &[usize] = &[
    0,
    1,
    15,
    16,
    17,
    127,
    128,
    129,
    255,
    256,
    257,
    1000,
    4096,
    8192 + 48,
    20000,
];

/// `crate::gcm`, `crate::aes_ctr`, `crate::aes_ccm`, `crate::cmac_*`
/// and the dm-crypt XTS path against the generic drivers.
fn smoke_x86_aes_library_paths() -> TestResult {
    if Isa::new(Level::Ni).is_none() {
        return TestResult::Skip("no AES-NI / PCLMULQDQ");
    }
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    let Ok(mut gcm) = api::alloc_aead_driver("gcm-aes-generic") else {
        return TestResult::Fail("no gcm-aes-generic");
    };
    let Ok(mut ccm) = api::alloc_aead_driver("ccm-aes-generic") else {
        return TestResult::Fail("no ccm-aes-generic");
    };
    let Ok(mut ctr) = api::alloc_skcipher_driver("ctr-aes-generic") else {
        return TestResult::Fail("no ctr-aes-generic");
    };
    let Ok(mut cmac) = api::alloc_hash_driver("cmac-aes-generic") else {
        return TestResult::Fail("no cmac-aes-generic");
    };
    let Ok(mut xts) = api::alloc_skcipher_driver("xts-aes-generic") else {
        return TestResult::Fail("no xts-aes-generic");
    };
    kt_assert!(ccm.set_tag_len(8).is_ok());
    for &len in LENS {
        let data = rng.bytes(len);
        let aad = rng.bytes(len % 40);
        for klen in [16usize, 32] {
            let key = rng.bytes(klen);
            let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap_or([0; 12]);
            // GCM.
            kt_assert!(gcm.setkey(&key).is_ok());
            let Ok(want) = gcm.seal_sync(&nonce, &aad, &data) else {
                return TestResult::Fail("generic GCM seal failed");
            };
            let mut body = data.clone();
            let Ok(tag) = crate::gcm::seal(&key, &nonce, &aad, &mut body) else {
                return TestResult::Fail("gcm::seal failed");
            };
            kt_assert!(body[..] == want[..len]);
            kt_assert!(tag[..] == want[len..]);
            kt_assert!(crate::gcm::open(&key, &nonce, &aad, &mut body, &tag).is_ok());
            kt_assert!(body == data);
            // CMAC.
            kt_assert!(cmac.setkey(&key).is_ok());
            let Ok(want) = cmac.digest_sync(&data) else {
                return TestResult::Fail("generic CMAC failed");
            };
            let got = if klen == 16 {
                crate::cmac_aes128::cmac_aes128(&key[..].try_into().unwrap_or([0; 16]), &data)
            } else {
                crate::cmac_aes256::cmac_aes256(&key[..].try_into().unwrap_or([0; 32]), &data)
            };
            kt_assert!(got[..] == want[..]);
        }
        // CTR (AES-128, a counter about to carry past 64 bits).
        let key: [u8; 16] = rng.bytes(16).try_into().unwrap_or([0; 16]);
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&rng.bytes(8));
        iv[8..].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd]);
        kt_assert!(ctr.setkey(&key).is_ok());
        let Ok(want) = ctr.encrypt_sync(&iv, &data) else {
            return TestResult::Fail("generic CTR failed");
        };
        let mut got = data.clone();
        let mut counter = crate::aes_ctr::Counter::new(iv);
        crate::aes_ctr::apply_keystream(&key, &mut counter, &mut got);
        kt_assert!(got == want);
        let mut next = crate::aes_ctr::Counter::new(iv);
        for _ in 0..len.div_ceil(16) {
            next.increment();
        }
        kt_assert_eq!(counter, next);
        // CCMP (AES-128, 13-byte nonce, 8-byte tag).
        if len <= 4096 {
            let nonce: [u8; 13] = rng.bytes(13).try_into().unwrap_or([0; 13]);
            let mut ccm_iv = vec![1u8];
            ccm_iv.extend_from_slice(&nonce);
            ccm_iv.extend_from_slice(&[0, 0]);
            kt_assert!(ccm.setkey(&key).is_ok());
            let Ok(want) = ccm.seal_sync(&ccm_iv, &aad, &data) else {
                return TestResult::Fail("generic CCM seal failed");
            };
            let mut body = data.clone();
            let Ok(tag) = crate::aes_ccm::seal(&key, &nonce, &aad, &mut body) else {
                return TestResult::Fail("aes_ccm::seal failed");
            };
            kt_assert!(body[..] == want[..len]);
            kt_assert!(tag[..] == want[len..]);
            kt_assert!(crate::aes_ccm::open(&key, &nonce, &aad, &mut body, &tag).is_ok());
            kt_assert!(body == data);
        }
        // dm-crypt XTS: whole-block units from a sector past 2^32.
        if len % 16 == 0 && len > 0 {
            let keys = rng.bytes(64);
            let mut got = data.clone();
            kt_assert!(crate::aes_xts_ni::xts(
                true,
                &keys,
                0x1_0000_0001,
                512,
                &mut got
            ));
            kt_assert!(xts.setkey(&keys).is_ok());
            for (i, (g, d)) in got.chunks(512).zip(data.chunks(512)).enumerate() {
                let tweak = (0x1_0000_0001u128 + i as u128).to_le_bytes();
                let Ok(want) = xts.encrypt_sync(&tweak, d) else {
                    return TestResult::Fail("generic XTS failed");
                };
                kt_assert!(g == &want[..]);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("crypto/x86", smoke_x86_aes_library_paths);
