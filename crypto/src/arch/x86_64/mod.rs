// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/, lib/crypto/x86/.
// Linux kernel credits: see LICENSES.md.

//! x86_64 back ends: AES-NI, VAES, PCLMULQDQ / VPCLMULQDQ, SHA-NI,
//! AVX2, AVX-512. See [`super`] for the section and registration rules.

#[cfg(any(test, feature = "kernel"))]
pub(crate) mod keccak4;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mldsa_avx2;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mlkem_avx2;

#[cfg(feature = "kernel")]
use alloc::string::String;
#[cfg(feature = "kernel")]
use alloc::vec::Vec;

/// Register the x86 implementations this CPU supports.
#[cfg(feature = "kernel")]
pub(crate) fn register_all() -> Vec<String> {
    Vec::new()
}
