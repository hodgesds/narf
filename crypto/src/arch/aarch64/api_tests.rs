// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c (the full
// self-test's comparison of each driver with the generic one).
// Linux kernel credits: see LICENSES.md.

//! `crypto/arm64` API tests: each aarch64 driver registered, passed
//! its known-answer vectors, is what the registry selects (or is a
//! NEON fallback below the Crypto Extensions), and agrees with
//! the generic implementation on 2000 pseudorandom requests.
//!
//! A driver absent from `/proc/crypto` (the CPU lacks the feature, or
//! the algorithm has no vectors or generic implementation in this tree
//! yet) skips.

use narf_kernel_test::TestResult;

use crate::api::{self, CryptoError, TestState};

fn fuzz_one(driver: &'static str) -> TestResult {
    let recs = api::list();
    let Some(r) = recs.iter().find(|r| r.info.driver == driver) else {
        return TestResult::Skip("driver not registered here (CPU feature or generic absent)");
    };
    if r.state != TestState::Passed {
        return TestResult::Fail("driver failed its known-answer vectors");
    }
    let best_cpu = recs
        .iter()
        .filter(|o| o.info.name == r.info.name && o.state == TestState::Passed)
        .all(|o| o.info.priority <= r.info.priority);
    if best_cpu && !r.selected {
        return TestResult::Fail("highest-priority passing driver is not selected");
    }
    match api::fuzz_driver(driver, 2000) {
        Ok(true) => TestResult::Pass,
        Ok(false) => TestResult::Fail("driver differs from the generic implementation"),
        Err(CryptoError::NotFound) => TestResult::Skip("no generic implementation to compare with"),
        Err(_) => TestResult::Fail("fuzz_driver failed"),
    }
}

macro_rules! fuzz_tests {
    ($($name:ident => $driver:literal,)*) => {
        $(
            fn $name() -> TestResult {
                fuzz_one($driver)
            }
            narf_kernel_test::kernel_test_in!("crypto/arm64", $name);
        )*
    };
}

fuzz_tests! {
    arm64_fuzz_ecb_aes_ce => "ecb-aes-ce",
    arm64_fuzz_cbc_aes_ce => "cbc-aes-ce",
    arm64_fuzz_ctr_aes_ce => "ctr-aes-ce",
    arm64_fuzz_xctr_aes_ce => "xctr-aes-ce",
    arm64_fuzz_xts_aes_ce => "xts-aes-ce",
    arm64_fuzz_cts_cbc_aes_ce => "cts-cbc-aes-ce",
    arm64_fuzz_essiv_cbc_aes_sha256_ce => "essiv-cbc-aes-sha256-ce",
    arm64_fuzz_hctr2_aes_ce => "hctr2_base(xctr-aes-ce,polyval-ce)",
    arm64_fuzz_cmac_aes_ce => "cmac-aes-ce",
    arm64_fuzz_xcbc_aes_ce => "xcbc-aes-ce",
    arm64_fuzz_cbcmac_aes_ce => "cbcmac-aes-ce",
    arm64_fuzz_ghash_ce => "ghash-ce",
    arm64_fuzz_polyval_ce => "polyval-ce",
    arm64_fuzz_gcm_aes_ce => "gcm-aes-ce",
    arm64_fuzz_rfc4106_gcm_aes_ce => "rfc4106-gcm-aes-ce",
    arm64_fuzz_rfc4543_gcm_aes_ce => "rfc4543(gcm-aes-ce)",
    arm64_fuzz_ccm_aes_ce => "ccm-aes-ce",
    arm64_fuzz_rfc4309_ccm_aes_ce => "rfc4309(ccm-aes-ce)",
    arm64_fuzz_ecb_aes_neonbs => "ecb-aes-neonbs",
    arm64_fuzz_cbc_aes_neonbs => "cbc-aes-neonbs",
    arm64_fuzz_ctr_aes_neonbs => "ctr-aes-neonbs",
    arm64_fuzz_xts_aes_neonbs => "xts-aes-neonbs",
    arm64_fuzz_cts_cbc_aes_neon => "cts-cbc-aes-neon",
    arm64_fuzz_essiv_cbc_aes_sha256_neon => "essiv-cbc-aes-sha256-neon",
    arm64_fuzz_xctr_aes_neon => "xctr-aes-neon",
    arm64_fuzz_cmac_aes_neon => "cmac-aes-neon",
    arm64_fuzz_xcbc_aes_neon => "xcbc-aes-neon",
    arm64_fuzz_cbcmac_aes_neon => "cbcmac-aes-neon",
    arm64_fuzz_ghash_neon => "ghash-neon",
    arm64_fuzz_gcm_base_ctr_aes_neonbs => "gcm_base(ctr-aes-neonbs,ghash-lib)",
    arm64_fuzz_rfc4106_gcm_base_ctr_aes_neonbs => "rfc4106(gcm_base(ctr-aes-neonbs,ghash-lib))",
    arm64_fuzz_rfc4543_gcm_base_ctr_aes_neonbs => "rfc4543(gcm_base(ctr-aes-neonbs,ghash-lib))",
    arm64_fuzz_sha1_ce => "sha1-ce",
    arm64_fuzz_sha224_ce => "sha224-ce",
    arm64_fuzz_sha256_ce => "sha256-ce",
    arm64_fuzz_sha384_ce => "sha384-ce",
    arm64_fuzz_sha512_ce => "sha512-ce",
    arm64_fuzz_sha224_arm64 => "sha224-arm64",
    arm64_fuzz_sha256_arm64 => "sha256-arm64",
    arm64_fuzz_sha224_arm64_neon => "sha224-arm64-neon",
    arm64_fuzz_sha256_arm64_neon => "sha256-arm64-neon",
    arm64_fuzz_sha384_arm64 => "sha384-arm64",
    arm64_fuzz_sha512_arm64 => "sha512-arm64",
    arm64_fuzz_sha3_224_ce => "sha3-224-ce",
    arm64_fuzz_sha3_256_ce => "sha3-256-ce",
    arm64_fuzz_sha3_384_ce => "sha3-384-ce",
    arm64_fuzz_sha3_512_ce => "sha3-512-ce",
    arm64_fuzz_chacha20_neon => "chacha20-neon",
    arm64_fuzz_xchacha20_neon => "xchacha20-neon",
    arm64_fuzz_xchacha12_neon => "xchacha12-neon",
    arm64_fuzz_adiantum_xchacha12_ce => "adiantum(xchacha12-neon,aes-ce)",
    arm64_fuzz_adiantum_xchacha20_ce => "adiantum(xchacha20-neon,aes-ce)",
    arm64_fuzz_adiantum_xchacha12_neon => "adiantum(xchacha12-neon,aes-generic)",
    arm64_fuzz_adiantum_xchacha20_neon => "adiantum(xchacha20-neon,aes-generic)",
    arm64_fuzz_nhpoly1305_neon => "nhpoly1305-neon",
    arm64_fuzz_crc32c_arm64 => "crc32c-arm64",
    arm64_fuzz_crc32_arm64 => "crc32-arm64",
}

/// Every driver the CPU can run is in one of the tests above, and the
/// names that have vectors and a generic implementation in this tree
/// registered and passed.
fn arm64_drivers_registered() -> TestResult {
    let recs = api::list();
    for d in super::drivers::driver_names() {
        if let Some(r) = recs.iter().find(|r| r.info.driver == d) {
            if r.state != TestState::Passed {
                return TestResult::Fail("an aarch64 driver failed its vectors");
            }
        } else if api::testmgr::has_vectors(&name_of(&d)) {
            return TestResult::Fail("an aarch64 driver with vectors did not register");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_drivers_registered);

fn name_of(driver: &str) -> alloc::string::String {
    super::drivers::algorithms()
        .into_iter()
        .find(|(i, _)| i.driver == driver)
        .map(|(i, _)| i.name)
        .unwrap_or_default()
}

/// Whether `driver` is a Crypto Extensions one (`*-ce`, or a template
/// instance over one).
fn is_ce(driver: &str) -> bool {
    driver.ends_with("-ce") || driver.contains("-ce,") || driver.contains("-ce)")
}

/// The driver set of a core with NEON alone (a Cortex-A72), built from
/// [`super::drivers::algorithms_for`]: no Crypto Extensions driver, every
/// NEON fallback present, and each one passing its known-answer vectors
/// and agreeing with the generic driver (on a core with the extensions
/// the fallbacks gated on their absence are not registered, so the fuzz
/// tests above skip them). The set for this CPU must not carry those
/// fallbacks where it has the extension.
fn arm64_drivers_without_crypto_extensions() -> TestResult {
    const WANT: &[&str] = &[
        "ecb-aes-neonbs",
        "cbc-aes-neonbs",
        "ctr-aes-neonbs",
        "xts-aes-neonbs",
        "cts-cbc-aes-neon",
        "essiv-cbc-aes-sha256-neon",
        "xctr-aes-neon",
        "cmac-aes-neon",
        "xcbc-aes-neon",
        "cbcmac-aes-neon",
        "ghash-neon",
        "gcm_base(ctr-aes-neonbs,ghash-lib)",
        "rfc4106(gcm_base(ctr-aes-neonbs,ghash-lib))",
        "rfc4543(gcm_base(ctr-aes-neonbs,ghash-lib))",
        "sha224-arm64",
        "sha256-arm64",
        "sha224-arm64-neon",
        "sha256-arm64-neon",
        "sha384-arm64",
        "sha512-arm64",
    ];
    /// Gated on the absence of FEAT_PMULL (FEAT_AES for the GCM set).
    const NO_PMULL_ONLY: &[&str] = &["ghash-neon", "gcm_base("];
    let set = super::drivers::algorithms_for(super::cpu::NEON);
    for want in WANT {
        if !set.iter().any(|(i, _)| i.driver == *want) {
            return TestResult::Fail("a NEON fallback driver is missing without the extensions");
        }
    }
    if set.iter().any(|(i, _)| is_ce(&i.driver)) {
        return TestResult::Fail("a Crypto Extensions driver is in the NEON-only set");
    }
    let here = super::drivers::algorithms_for(super::cpu::all());
    if super::cpu::has(super::cpu::AES | super::cpu::PMULL)
        && here
            .iter()
            .any(|(i, _)| NO_PMULL_ONLY.iter().any(|n| i.driver.contains(n)))
    {
        return TestResult::Fail("a no-PMULL fallback is in the set of a core with PMULL");
    }
    let generic = api::generic::algorithms();
    for (info, imp) in &set {
        if !(api::testmgr::has_vectors(&info.name) || api::testmgr::has_vectors(&info.driver)) {
            continue;
        }
        if !api::testmgr::run(info, imp) {
            return TestResult::Fail("a NEON-only driver failed its known-answer vectors");
        }
        let reference = generic
            .iter()
            .find(|(g, _)| g.name == info.name && g.kind == info.kind);
        if let Some((_, r)) = reference {
            if !api::testmgr::fuzz(info, imp, r, 300) {
                return TestResult::Fail("a NEON-only driver differs from the generic one");
            }
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_drivers_without_crypto_extensions);
