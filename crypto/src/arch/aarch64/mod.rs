// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/arm64/crypto/, lib/crypto/arm64/.
// Linux kernel credits: see LICENSES.md.

//! aarch64 back ends: the ARMv8 Crypto Extensions (AES, PMULL, SHA-1,
//! SHA-256, SHA-512, SHA-3) and NEON. See [`super`] for why no section
//! is needed here.

pub(crate) mod keccak2;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mldsa_neon;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mlkem_neon;

#[cfg(feature = "kernel")]
use alloc::string::String;
#[cfg(feature = "kernel")]
use alloc::vec::Vec;

/// Register the aarch64 implementations this CPU supports.
#[cfg(feature = "kernel")]
pub(crate) fn register_all() -> Vec<String> {
    Vec::new()
}
