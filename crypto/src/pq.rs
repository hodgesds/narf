// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Linux kernel credits: see LICENSES.md.

//! Post-quantum algorithms behind key capabilities.
//!
//! Spec: `crypto/specification/spec.md` §9.4. NARF's PQ posture:
//! hybrid X25519 + ML-KEM for key establishment, ML-DSA for
//! signatures, SLH-DSA as the hash-based signature fallback for code
//! signing. The primitives live in [`crate::mlkem`], [`crate::x25519`],
//! [`crate::hybrid`] and [`crate::slhdsa`] and are registered in the
//! crypto API ([`crate::api`]); this module types them for the cap
//! table: each scheme is a [`KeyAlgorithm`] marker, so a key handle is a
//! `Cap<Key<MlKem768>, _>` like every other key (lib.rs, spec §3.1), and
//! the cap-gated entry points below take `Cap<Key<A>, _>` for the scheme
//! they run.
//!
//! [`HybridMode`] is both a scheme's posture ([`Kem::MODE`]) and a
//! policy ([`HybridMode::admits`]); [`PqSecure`] marks at the type level
//! the KEMs that keep their security against a quantum adversary, for
//! callers (the SecureRing handshake) that must not be handed a
//! classical-only scheme.
//!
//! FIPS-mode decision: runtime flag reported by `fips_mode()`;
//! it stays `false` because none of the NARF primitives have been
//! through the NIST validation process yet. A FIPS-enabled build flips
//! the constant and gates non-approved algorithms behind
//! `fips_allowed()`.

use alloc::vec::Vec;

use narf_capabilities::{Cap, CapKind, CapType, Grant, Read};
use zeroize::Zeroizing;

use crate::api::{self, KemTfm};
use crate::{CryptoError, Key, KeyAlg, KeyAlgorithm};

/// Map a crypto-API failure onto the cap-gated surface's error.
fn api_err(e: api::CryptoError) -> CryptoError {
    match e {
        api::CryptoError::BadKey
        | api::CryptoError::BadIv
        | api::CryptoError::BadLength
        | api::CryptoError::NoKey => CryptoError::InvalidInput,
        api::CryptoError::Auth => CryptoError::InvalidSignature,
        api::CryptoError::Entropy => CryptoError::EntropyUnavailable,
        api::CryptoError::NotFound
        | api::CryptoError::Duplicate
        | api::CryptoError::SelfTest
        | api::CryptoError::Hardware => CryptoError::BackendUnavailable,
    }
}

// ── Key establishment ────────────────────────────────────────────────

/// A key-encapsulation mechanism reachable through a `Cap<Key<Self>, _>`.
pub trait Kem: KeyAlgorithm {
    /// Crypto-API algorithm name ([`api::alloc_kem`]).
    const API_NAME: &'static str;
    /// The scheme's posture.
    const MODE: HybridMode;
    /// Identifier for FIPS gating.
    const PQ_ALG: PqAlg;
}

/// KEMs that stay secure against a quantum adversary: ML-KEM alone or
/// inside a hybrid. A handshake generic over `A: PqSecure` cannot be
/// instantiated with a classical-only scheme.
pub trait PqSecure: Kem {}

macro_rules! kem_marker {
    ($(#[$doc:meta])* $ty:ident, $alg:ident, $api:literal, $mode:ident) => {
        $(#[$doc])*
        #[derive(Copy, Clone, Debug)]
        pub struct $ty;

        impl KeyAlgorithm for $ty {
            const ALG: KeyAlg = KeyAlg::$alg;
        }

        impl Kem for $ty {
            const API_NAME: &'static str = $api;
            const MODE: HybridMode = HybridMode::$mode;
            const PQ_ALG: PqAlg = PqAlg::$alg;
        }

        impl PqSecure for $ty {}
    };
}

kem_marker!(
    /// ML-KEM-512 (FIPS 203, security category 1).
    MlKem512,
    MlKem512,
    "mlkem512",
    PqOnly
);
kem_marker!(
    /// ML-KEM-768 (FIPS 203, category 3): NARF's default PQ KEM.
    MlKem768,
    MlKem768,
    "mlkem768",
    PqOnly
);
kem_marker!(
    /// ML-KEM-1024 (FIPS 203, category 5; CNSA 2.0).
    MlKem1024,
    MlKem1024,
    "mlkem1024",
    PqOnly
);
kem_marker!(
    /// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): the TLS 1.3 hybrid
    /// key share, ML-KEM-768 first.
    X25519MlKem768,
    X25519MlKem768,
    "x25519-mlkem768",
    Hybrid
);
kem_marker!(
    /// X-Wing (draft-connolly-cfrg-xwing-kem): X25519 + ML-KEM-768 under
    /// a SHA3-256 combiner.
    XWing,
    XWing,
    "xwing",
    Hybrid
);

/// The hybrid of a classical and a PQ component, as a type: the
/// standardised combinations are [`X25519MlKem768`] (`Hybrid<X25519,
/// MlKem768>`) and, with its own combiner, [`XWing`].
pub type Hybrid<C, P> = <(C, P) as HybridOf>::Scheme;

/// Resolves [`Hybrid`] to the scheme that combines a classical and a
/// PQ component.
pub trait HybridOf {
    /// The combined KEM.
    type Scheme: PqSecure;
}

impl HybridOf for (X25519, MlKem768) {
    type Scheme = X25519MlKem768;
}

/// X25519 (RFC 7748) Diffie–Hellman: the classical half of the hybrids,
/// and on its own a classical-only key agreement (`curve25519` kpp).
#[derive(Copy, Clone, Debug)]
pub struct X25519;

impl KeyAlgorithm for X25519 {
    const ALG: KeyAlg = KeyAlg::X25519;
}

fn kem<A: Kem>() -> Result<KemTfm, CryptoError> {
    if !fips_allowed(A::PQ_ALG) {
        return Err(CryptoError::BackendUnavailable);
    }
    api::alloc_kem(A::API_NAME).map_err(api_err)
}

/// Generate a key pair for `A` from fresh entropy: `(ek, dk)`. The
/// [`Grant`] right on the key handle is the authority to mint its
/// private half.
pub fn kem_keypair<A: Kem>(
    cap: &Cap<Key<A>, Grant>,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    cap.check_live()?;
    let tfm = kem::<A>()?;
    let mut seed = Zeroizing::new(alloc::vec![0u8; tfm.sizes().map_err(api_err)?.seed]);
    crate::try_fill_random_bytes(&mut seed)?;
    tfm.keypair_from_seed(&seed).map_err(api_err)
}

/// Encapsulate to the peer's key `ek`: `(ciphertext, shared secret)`.
/// [`Read`] suffices: only public material is used.
pub fn kem_encapsulate<A: Kem>(
    cap: &Cap<Key<A>, Read>,
    ek: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    cap.check_live()?;
    kem::<A>()?.encaps(ek).map_err(api_err)
}

/// Decapsulate `ct` with the private key `dk`. ML-KEM's implicit
/// rejection makes a forged ciphertext yield an unrelated secret, not
/// an error.
pub fn kem_decapsulate<A: Kem>(
    cap: &Cap<Key<A>, Grant>,
    dk: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    cap.check_live()?;
    let mut tfm = kem::<A>()?;
    tfm.set_decaps_key(dk).map_err(api_err)?;
    tfm.decaps(ct).map_err(api_err)
}

/// X25519 shared secret of `secret` and the peer's `public` value; an
/// all-zero result (a small-order peer value) is refused.
pub fn x25519_shared(
    cap: &Cap<Key<X25519>, Grant>,
    secret: &[u8; 32],
    public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    cap.check_live()?;
    if !fips_allowed(PqAlg::X25519) {
        return Err(CryptoError::BackendUnavailable);
    }
    crate::x25519::x25519(secret, public)
        .map(Zeroizing::new)
        .ok_or(CryptoError::InvalidInput)
}

/// Post-quantum digital-signature marker. ML-DSA-65 is the NIST
/// CNSA 2.0 recommendation.
#[derive(Copy, Clone, Debug)]
pub struct MlDsa65;

impl CapType for MlDsa65 {
    const KIND: CapKind = CapKind::Key;
}

// ── SLH-DSA ──────────────────────────────────────────────────────────

/// An SLH-DSA parameter set reachable through a `Cap<Key<Self>, _>`:
/// the hash-based signature for code signing whose security must
/// survive cryptanalytic advances against lattices.
pub trait SlhDsaSet: KeyAlgorithm {
    /// Crypto-API algorithm name ([`api::alloc_sig`]).
    const API_NAME: &'static str;
}

macro_rules! slhdsa_marker {
    ($($ty:ident = $api:literal, $doc:literal;)*) => {
        $(
            #[doc = $doc]
            #[derive(Copy, Clone, Debug)]
            pub struct $ty;

            impl KeyAlgorithm for $ty {
                const ALG: KeyAlg = KeyAlg::$ty;
            }

            impl SlhDsaSet for $ty {
                const API_NAME: &'static str = $api;
            }
        )*
    };
}

slhdsa_marker! {
    SlhDsaSha2_128s = "slhdsa-sha2-128s", "SLH-DSA-SHA2-128s (FIPS 205).";
    SlhDsaShake128s = "slhdsa-shake-128s", "SLH-DSA-SHAKE-128s (FIPS 205).";
    SlhDsaSha2_128f = "slhdsa-sha2-128f", "SLH-DSA-SHA2-128f (FIPS 205).";
    SlhDsaShake128f = "slhdsa-shake-128f", "SLH-DSA-SHAKE-128f (FIPS 205).";
    SlhDsaSha2_192s = "slhdsa-sha2-192s", "SLH-DSA-SHA2-192s (FIPS 205).";
    SlhDsaShake192s = "slhdsa-shake-192s", "SLH-DSA-SHAKE-192s (FIPS 205).";
    SlhDsaSha2_192f = "slhdsa-sha2-192f", "SLH-DSA-SHA2-192f (FIPS 205).";
    SlhDsaShake192f = "slhdsa-shake-192f", "SLH-DSA-SHAKE-192f (FIPS 205).";
    SlhDsaSha2_256s = "slhdsa-sha2-256s", "SLH-DSA-SHA2-256s (FIPS 205).";
    SlhDsaShake256s = "slhdsa-shake-256s", "SLH-DSA-SHAKE-256s (FIPS 205).";
    SlhDsaSha2_256f = "slhdsa-sha2-256f", "SLH-DSA-SHA2-256f (FIPS 205).";
    SlhDsaShake256f = "slhdsa-shake-256f", "SLH-DSA-SHAKE-256f (FIPS 205).";
}

fn slhdsa<A: SlhDsaSet>() -> Result<api::SigTfm, CryptoError> {
    if !fips_allowed(PqAlg::SlhDsa) {
        return Err(CryptoError::BackendUnavailable);
    }
    api::alloc_sig(A::API_NAME).map_err(api_err)
}

/// Verify an SLH-DSA signature (pure SLH-DSA with context string `ctx`)
/// over `msg` under the public key `pk`.
pub fn slhdsa_verify<A: SlhDsaSet>(
    cap: &Cap<Key<A>, Read>,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;
    let mut tfm = slhdsa::<A>()?;
    tfm.set_pub_key(pk);
    api::run_sync(tfm.verify_ctx(msg.to_vec(), ctx, sig.to_vec()))
        .map(|_| ())
        .map_err(api_err)
}

/// Sign `msg` with the private key `sk` (the FIPS 205 `4n`-byte key, or
/// its three seeds), hedged with fresh randomness.
pub fn slhdsa_sign<A: SlhDsaSet>(
    cap: &Cap<Key<A>, Grant>,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cap.check_live()?;
    let mut tfm = slhdsa::<A>()?;
    tfm.set_priv_key(sk).map_err(api_err)?;
    // `opt_rand` is `n` bytes; the public key is `2n`.
    let n = tfm.public_key().map_or(0, |pk| pk.len() / 2);
    let mut rnd = Zeroizing::new(alloc::vec![0u8; n]);
    crate::try_fill_random_bytes(&mut rnd)?;
    api::run_sync(tfm.sign_with(msg.to_vec(), ctx, &rnd)).map_err(api_err)
}

/// Key-establishment posture: what a scheme provides ([`Kem::MODE`])
/// and what a handshake policy demands ([`HybridMode::admits`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HybridMode {
    /// Classical only — pre-PQ rollout.
    ClassicalOnly,
    /// PQ KEM only — post-PQ rollout, classical deprecated.
    PqOnly,
    /// Classical and PQ shared secrets combined (X25519MLKEM768
    /// concatenates them into the TLS key schedule's HKDF; X-Wing hashes
    /// them with SHA3-256). NIST-recommended interim posture.
    Hybrid,
}

impl HybridMode {
    /// Whether a policy of `self` accepts a scheme of posture `scheme`:
    /// `ClassicalOnly` accepts anything (it predates the PQ rollout),
    /// `Hybrid` requires a PQ component (hybrid or PQ-only), `PqOnly`
    /// accepts PQ-only schemes.
    pub const fn admits(self, scheme: HybridMode) -> bool {
        match self {
            HybridMode::ClassicalOnly => true,
            HybridMode::Hybrid => !matches!(scheme, HybridMode::ClassicalOnly),
            HybridMode::PqOnly => matches!(scheme, HybridMode::PqOnly),
        }
    }
}

/// Runtime FIPS-mode flag. Stage-4 stays `false`; a future
/// FIPS-enabled build flips this after primitives are validated.
#[inline]
pub const fn fips_mode() -> bool {
    false
}

/// Is `alg` permitted in the current FIPS posture? Stage-4 returns
/// `true` for every algorithm because `fips_mode()` is `false`; in
/// a FIPS build this gates non-validated algorithms.
#[inline]
pub const fn fips_allowed(alg: PqAlg) -> bool {
    if !fips_mode() {
        return true;
    }
    match alg {
        PqAlg::MlKem512 | PqAlg::MlKem768 | PqAlg::MlKem1024 => true,
        PqAlg::MlDsa65 => true,
        PqAlg::SlhDsa => true,
        // ML-KEM-768 first, concatenated: an approved shared secret
        // ahead of the auxiliary one (SP 800-56C r2 §2).
        PqAlg::X25519MlKem768 => true,
        // X25519 is not an approved key agreement; X-Wing's secret is
        // not derived in an approved arrangement.
        PqAlg::X25519 | PqAlg::XWing => false,
    }
}

/// Algorithm identifier for FIPS gating.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PqAlg {
    MlKem512,
    MlKem768,
    MlKem1024,
    MlDsa65,
    /// SLH-DSA (FIPS 205; standardised SPHINCS+), every parameter set.
    SlhDsa,
    X25519,
    X25519MlKem768,
    XWing,
}

impl PqAlg {
    /// The key-establishment posture of the algorithm (signatures:
    /// `PqOnly` for the PQ schemes).
    pub const fn mode(self) -> HybridMode {
        match self {
            PqAlg::X25519 => HybridMode::ClassicalOnly,
            PqAlg::X25519MlKem768 | PqAlg::XWing => HybridMode::Hybrid,
            PqAlg::MlKem512 | PqAlg::MlKem768 | PqAlg::MlKem1024 => HybridMode::PqOnly,
            PqAlg::MlDsa65 | PqAlg::SlhDsa => HybridMode::PqOnly,
        }
    }
}
