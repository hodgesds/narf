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
//! ([`crate::api::fuzz_driver`]).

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
