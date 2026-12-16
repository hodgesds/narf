// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/, lib/crypto/x86/.
// Linux kernel credits: see LICENSES.md.

//! x86_64 back ends: AES-NI, VAES, PCLMULQDQ / VPCLMULQDQ, SHA-NI,
//! AVX2, AVX-512. See [`super`] for the section and registration rules.

// SHA, BLAKE2s, ChaCha20, Poly1305, NH and CRC paths (lane x86hash). Every
// module here enters SIMD sections, which exist in the kernel and in host
// unit tests only (`crate::simd::available`).
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod blake2s;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod chacha;
#[cfg(feature = "kernel")]
mod chapoly;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod crc;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod hashes;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod nh;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod poly1305;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod sha1;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod sha256;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod sha512;
#[cfg(feature = "kernel")]
mod x86_tests;

#[cfg(feature = "kernel")]
use alloc::string::String;
#[cfg(feature = "kernel")]
use alloc::vec::Vec;

/// Register the x86 implementations this CPU supports.
#[cfg(feature = "kernel")]
pub(crate) fn register_all() -> Vec<String> {
    let mut failed = Vec::new();
    register_hashes(&mut failed);
    failed
}

/// The SHA, BLAKE2s, ChaCha20, Poly1305, NH and CRC drivers.
#[cfg(feature = "kernel")]
fn register_hashes(failed: &mut Vec<String>) {
    hashes::register_hashes(failed);
    chapoly::register(failed);
    crc::api::register(failed);
    nh::api::register(failed);
}
