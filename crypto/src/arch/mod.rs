// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/, arch/arm64/crypto/,
// lib/crypto/x86/, lib/crypto/arm64/ (the per-architecture glue and the
// split between crypto-API drivers and library fast paths).
// Linux kernel credits: see LICENSES.md.

//! CPU-instruction back ends.
//!
//! Each architecture module does two things:
//!
//! 1. At [`register_all`] (run once by the crypto API, after the
//!    generic set) it registers its implementations at
//!    [`crate::api::PRIORITY_CPU`] under Linux's driver names where
//!    Linux has one (`gcm-aes-aesni`, `xts-aes-vaes-avx2`, `sha256-ni`,
//!    `sha256-ce`, …). Registration runs the known-answer vectors and
//!    then the differential fuzz against the generic implementation;
//!    a path that fails either is never selected.
//! 2. It gives the plain library functions (`crate::sha3::sha3_256`,
//!    `crate::gcm`, `crate::sha256::Sha256`, …) the same fast paths,
//!    dispatched on [`crate::simd::caps`] (x86) or the probed CPU
//!    features (aarch64), as Linux's `lib/crypto` arch dispatch does.
//!
//! x86 vector code runs only inside [`crate::simd::section`] (legacy
//! SSE: AES-NI, SHA-NI, PCLMULQDQ) or [`crate::simd::section_wide`]
//! (VEX/EVEX: AVX2, VAES, VPCLMULQDQ, AVX-512): the kernel builds
//! soft-float and the register file belongs to user tasks. aarch64
//! needs no section: every exception entry saves `q0`–`q31`, `FPCR`
//! and `FPSR` before Rust runs (`frame/src/aarch64/vec.S`), and the
//! kernel target keeps FP/SIMD enabled, so NEON and the Crypto
//! Extensions are ordinary instructions there.

#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;
#[cfg(target_arch = "x86_64")]
pub(crate) mod x86_64;

pub(crate) mod pq;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod pqref;

#[cfg(feature = "kernel")]
use alloc::string::String;
#[cfg(feature = "kernel")]
use alloc::vec::Vec;

/// Register every CPU implementation this machine supports. Returns the
/// driver names that failed their self-tests (expected: none).
#[cfg(feature = "kernel")]
pub(crate) fn register_all() -> Vec<String> {
    #[allow(unused_mut)]
    let mut failed = Vec::new();
    #[cfg(target_arch = "x86_64")]
    failed.extend(x86_64::register_all());
    #[cfg(target_arch = "aarch64")]
    failed.extend(aarch64::register_all());
    // Not a crypto-API algorithm: ML-DSA's transform boundary
    // (`crate::mldsa::poly::set_accel`), installed once checked.
    if pq::install_mldsa() == Some(false) {
        failed.push(String::from("mldsa-ntt-simd"));
    }
    failed
}

/// Register one CPU implementation, recording its driver name in
/// `failed` when it does not pass. Returns whether it is now selectable.
#[cfg(feature = "kernel")]
#[allow(dead_code)]
pub(crate) fn register_cpu(
    info: crate::api::AlgInfo,
    imp: crate::api::Imp,
    failed: &mut Vec<String>,
) -> bool {
    let driver = info.driver.clone();
    match crate::api::register(info, imp) {
        Ok(()) => true,
        Err(crate::api::CryptoError::Duplicate) => false,
        Err(_) => {
            failed.push(driver);
            false
        }
    }
}
