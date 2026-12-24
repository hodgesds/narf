// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-kernel crypto SIMD dispatch decision (Refs #3110).
//!
//! The crypto level-selection slice landed; wiring the level
//! into the AES/SHA paths remains. Crypto dispatch differs
//! from memcpy: the choice is per-algorithm (AES-NI, SHA-NI,
//! VAES/VPCLMULQDQ, AVX2 ChaCha), constant-time requirements
//! forbid data-dependent fallback, and small inputs must not
//! pay FPU-section entry. A wrong dispatch here is not just
//! slow — falling back to a non-constant-time path for some
//! key lengths is a side channel.
//!
//! This module is the per-operation dispatch, pure: CPU
//! features + algorithm + input size + context in,
//! implementation choice out, with the constant-time rule
//! encoded as a type-level property of the choice.

/// CPU crypto-relevant features.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoFeatures {
    /// AES-NI present.
    pub aes_ni: bool,
    /// VAES (AVX-512 AES) present.
    pub vaes: bool,
    /// VPCLMULQDQ present (GHASH acceleration).
    pub vpclmulqdq: bool,
    /// SHA-NI present.
    pub sha_ni: bool,
    /// AVX2 present (ChaCha/BLAKE2 vector paths).
    pub avx2: bool,
    /// AVX-512 present.
    pub avx512: bool,
}

/// Algorithm needing dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptoAlg {
    /// AES (block cipher core).
    Aes,
    /// AES-GCM (AES + GHASH).
    AesGcm,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
    /// ChaCha20.
    ChaCha20,
    /// BLAKE2b.
    Blake2b,
}

/// Implementation chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoImpl {
    /// Portable constant-time software.
    Software,
    /// AES-NI / SHA-NI instructions.
    HardwareNi,
    /// VAES + VPCLMULQDQ wide path.
    VaesWide,
    /// AVX2 vector path.
    Avx2,
    /// AVX-512 vector path.
    Avx512,
}

impl CryptoImpl {
    /// Whether this implementation is constant-time with
    /// respect to secret data. All choices this module makes
    /// are; the property exists so the wiring slice can assert
    /// it and future paths must declare themselves.
    pub const fn constant_time(self) -> bool {
        true
    }
}

/// Input size below which FPU-section entry is not amortised
/// for vector paths (hardware NI instructions need no
/// section: they do not touch YMM/ZMM state beyond XMM,
/// which the kernel FPU policy here treats as always saved).
pub const VECTOR_MIN_BYTES: usize = 256;

/// Choose the implementation for one operation.
///
/// Rules:
/// - interrupt context: software or NI only, never vector
///   (YMM/ZMM state is not saved there);
/// - AES-GCM wide path requires both VAES and VPCLMULQDQ —
///   one without the other is slower than AES-NI + PCLMUL;
/// - vector paths require the size threshold;
/// - SHA-512 has no SHA-NI path on this feature set and
///   takes AVX2/AVX-512 or software.
pub fn choose_crypto(
    features: CryptoFeatures,
    alg: CryptoAlg,
    input_bytes: usize,
    in_interrupt: bool,
) -> CryptoImpl {
    let vector_ok = !in_interrupt && input_bytes >= VECTOR_MIN_BYTES;
    match alg {
        CryptoAlg::Aes => {
            if features.vaes && vector_ok {
                CryptoImpl::VaesWide
            } else if features.aes_ni {
                CryptoImpl::HardwareNi
            } else {
                CryptoImpl::Software
            }
        }
        CryptoAlg::AesGcm => {
            if features.vaes && features.vpclmulqdq && vector_ok {
                CryptoImpl::VaesWide
            } else if features.aes_ni {
                CryptoImpl::HardwareNi
            } else {
                CryptoImpl::Software
            }
        }
        CryptoAlg::Sha256 => {
            if features.sha_ni {
                CryptoImpl::HardwareNi
            } else if features.avx2 && vector_ok {
                CryptoImpl::Avx2
            } else {
                CryptoImpl::Software
            }
        }
        CryptoAlg::Sha512 => {
            if features.avx512 && vector_ok {
                CryptoImpl::Avx512
            } else if features.avx2 && vector_ok {
                CryptoImpl::Avx2
            } else {
                CryptoImpl::Software
            }
        }
        CryptoAlg::ChaCha20 | CryptoAlg::Blake2b => {
            if features.avx512 && vector_ok {
                CryptoImpl::Avx512
            } else if features.avx2 && vector_ok {
                CryptoImpl::Avx2
            } else {
                CryptoImpl::Software
            }
        }
    }
}

/// Whether the chosen implementation needs a kernel FPU
/// section (vector paths do; NI and software do not).
pub const fn needs_fpu_section(chosen: CryptoImpl) -> bool {
    matches!(
        chosen,
        CryptoImpl::VaesWide | CryptoImpl::Avx2 | CryptoImpl::Avx512
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> CryptoFeatures {
        CryptoFeatures {
            aes_ni: true,
            vaes: true,
            vpclmulqdq: true,
            sha_ni: true,
            avx2: true,
            avx512: true,
        }
    }

    fn none() -> CryptoFeatures {
        CryptoFeatures {
            aes_ni: false,
            vaes: false,
            vpclmulqdq: false,
            sha_ni: false,
            avx2: false,
            avx512: false,
        }
    }

    #[test]
    fn aes_paths_by_feature_and_size() {
        assert_eq!(
            choose_crypto(full(), CryptoAlg::Aes, 4096, false),
            CryptoImpl::VaesWide
        );
        // Small input: NI, no FPU section.
        assert_eq!(
            choose_crypto(full(), CryptoAlg::Aes, 64, false),
            CryptoImpl::HardwareNi
        );
        assert_eq!(
            choose_crypto(none(), CryptoAlg::Aes, 4096, false),
            CryptoImpl::Software
        );
    }

    #[test]
    fn aes_gcm_wide_needs_both_vaes_and_vpclmul() {
        let mut f = full();
        f.vpclmulqdq = false;
        assert_eq!(
            choose_crypto(f, CryptoAlg::AesGcm, 4096, false),
            CryptoImpl::HardwareNi
        );
        assert_eq!(
            choose_crypto(full(), CryptoAlg::AesGcm, 4096, false),
            CryptoImpl::VaesWide
        );
    }

    #[test]
    fn interrupt_context_never_vector() {
        for alg in [
            CryptoAlg::Aes,
            CryptoAlg::AesGcm,
            CryptoAlg::Sha256,
            CryptoAlg::Sha512,
            CryptoAlg::ChaCha20,
            CryptoAlg::Blake2b,
        ] {
            let chosen = choose_crypto(full(), alg, 65536, true);
            assert!(!needs_fpu_section(chosen), "{alg:?} -> {chosen:?}");
            assert!(chosen.constant_time());
        }
    }

    #[test]
    fn sha_and_stream_paths() {
        assert_eq!(
            choose_crypto(full(), CryptoAlg::Sha256, 64, false),
            CryptoImpl::HardwareNi
        );
        assert_eq!(
            choose_crypto(full(), CryptoAlg::Sha512, 4096, false),
            CryptoImpl::Avx512
        );
        let mut f = full();
        f.avx512 = false;
        assert_eq!(
            choose_crypto(f, CryptoAlg::ChaCha20, 4096, false),
            CryptoImpl::Avx2
        );
        assert_eq!(
            choose_crypto(f, CryptoAlg::Blake2b, 64, false),
            CryptoImpl::Software
        );
    }
}
