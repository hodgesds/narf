// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.3-rc4): crypto/mldsa.c, include/crypto/mldsa.h
// (the ML-DSA parameter-set names).
// Linux kernel credits: see LICENSES.md.

//! Post-quantum algorithms behind `Cap<Key<Alg>, R>`.
//!
//! Spec: `crypto/specification/spec.md` §9.4. NARF's PQ posture:
//! hybrid ECDH+ML-KEM for handshake, ML-DSA for signatures (ML-DSA-65
//! for module signatures, ML-DSA-87 for long-term identity),
//! SPHINCS+ as a hash-based signature fallback for code-signing.
//!
//! ML-DSA ([`crate::mldsa`], FIPS 204) is wired the way `lib.rs` wires
//! Ed25519: a key handle is `Key<Alg>` with a type-level algorithm,
//! and every operation takes a capability to it and checks the cap is
//! live first. A verification key is `Key<MlDsaVerify<P>>`, used with
//! `Read`; a signing key is `Key<MlDsaSign<P>>`, used with `Invoke`
//! (exercising the private key is triggering an operation, not reading
//! or handing out). `P` is the parameter set ([`MlDsa44`], [`MlDsa65`],
//! [`MlDsa87`]). As with Ed25519 today the key bytes still arrive
//! inline; the key store that moves them behind the cap into
//! `DomainId::KEYS` is the spec §3.3 work that has not landed.
//!
//! FIPS-mode decision: runtime flag reported by `fips_mode()`;
//! Stage-4 leaves it `false` because none of the NARF primitives
//! have been through the NIST validation process yet. A future
//! FIPS-enabled build flips the constant; the ML-DSA entry points
//! already consult [`fips_allowed`].

use core::marker::PhantomData;

use alloc::vec::Vec;

use narf_capabilities::{Cap, CapKind, CapType, Invoke, Read};
use zeroize::Zeroizing;

use crate::mldsa::{self, ParamSet};
use crate::{CryptoError, Key, KeyAlg, KeyAlgorithm};

/// Post-quantum key-encapsulation mechanism marker.
#[derive(Copy, Clone, Debug)]
pub struct MlKem768;

impl CapType for MlKem768 {
    const KIND: CapKind = CapKind::Key;
}

/// An ML-DSA parameter set at the type level.
pub trait MlDsaParams: 'static {
    /// The run-time parameter set.
    const SET: ParamSet;
    /// Key-algorithm tag of its verification key.
    const VERIFY_ALG: KeyAlg;
    /// Key-algorithm tag of its signing key.
    const SIGN_ALG: KeyAlg;
    /// Its identifier for FIPS gating.
    const PQ_ALG: PqAlg;
}

/// ML-DSA-44 (FIPS 204, security category 2).
#[derive(Copy, Clone, Debug)]
pub struct MlDsa44;

/// ML-DSA-65 (category 3): the module-signature default (spec §9.4)
/// and the NIST CNSA 2.0 recommendation.
#[derive(Copy, Clone, Debug)]
pub struct MlDsa65;

/// ML-DSA-87 (category 5): long-term identity keys (spec §9.4).
#[derive(Copy, Clone, Debug)]
pub struct MlDsa87;

impl MlDsaParams for MlDsa44 {
    const SET: ParamSet = ParamSet::MlDsa44;
    const VERIFY_ALG: KeyAlg = KeyAlg::MlDsa44Verify;
    const SIGN_ALG: KeyAlg = KeyAlg::MlDsa44Sign;
    const PQ_ALG: PqAlg = PqAlg::MlDsa44;
}

impl MlDsaParams for MlDsa65 {
    const SET: ParamSet = ParamSet::MlDsa65;
    const VERIFY_ALG: KeyAlg = KeyAlg::MlDsa65Verify;
    const SIGN_ALG: KeyAlg = KeyAlg::MlDsa65Sign;
    const PQ_ALG: PqAlg = PqAlg::MlDsa65;
}

impl MlDsaParams for MlDsa87 {
    const SET: ParamSet = ParamSet::MlDsa87;
    const VERIFY_ALG: KeyAlg = KeyAlg::MlDsa87Verify;
    const SIGN_ALG: KeyAlg = KeyAlg::MlDsa87Sign;
    const PQ_ALG: PqAlg = PqAlg::MlDsa87;
}

/// Type-level marker: an ML-DSA verification (public) key of set `P`.
#[derive(Debug)]
pub struct MlDsaVerify<P>(PhantomData<fn() -> P>);

impl<P: MlDsaParams> KeyAlgorithm for MlDsaVerify<P> {
    const ALG: KeyAlg = P::VERIFY_ALG;
    const PQ_SECURE: bool = true;
}

/// Type-level marker: an ML-DSA signing (private) key of set `P`.
#[derive(Debug)]
pub struct MlDsaSign<P>(PhantomData<fn() -> P>);

impl<P: MlDsaParams> KeyAlgorithm for MlDsaSign<P> {
    const ALG: KeyAlg = P::SIGN_ALG;
    const PQ_SECURE: bool = true;
}

fn gate<P: MlDsaParams>() -> Result<(), CryptoError> {
    if fips_allowed(P::PQ_ALG) {
        Ok(())
    } else {
        Err(CryptoError::BackendUnavailable)
    }
}

fn map_err(e: mldsa::Error) -> CryptoError {
    match e {
        mldsa::Error::MalformedSignature
        | mldsa::Error::InvalidSignature
        | mldsa::Error::BadPublicKey => CryptoError::InvalidSignature,
        mldsa::Error::ContextTooLong | mldsa::Error::BadPrivateKey | mldsa::Error::BadDigest => {
            CryptoError::InvalidInput
        }
    }
}

/// Verify a pure ML-DSA signature (FIPS 204 Algorithm 3) over `msg`
/// with context string `ctx` under the encoded public key.
pub fn mldsa_verify<P: MlDsaParams>(
    cap: &Cap<Key<MlDsaVerify<P>>, Read>,
    public_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;
    gate::<P>()?;
    mldsa::verify(P::SET, public_key, msg, ctx, sig).map_err(map_err)
}

/// Sign `msg` with context `ctx` (Algorithm 2), hedged with 32 fresh
/// bytes from the entropy pool. `private_key` is the 32-byte seed or
/// the expanded key. No healthy entropy source:
/// [`CryptoError::EntropyUnavailable`] (use
/// [`mldsa_sign_deterministic`] where the deterministic variant is
/// acceptable).
pub fn mldsa_sign<P: MlDsaParams>(
    cap: &Cap<Key<MlDsaSign<P>>, Invoke>,
    private_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cap.check_live()?;
    gate::<P>()?;
    let mut rnd = Zeroizing::new([0u8; mldsa::RND_LEN]);
    crate::try_fill_random_bytes(&mut rnd[..])?;
    mldsa::sign(P::SET, private_key, msg, ctx, &rnd).map_err(map_err)
}

/// Sign with the deterministic variant (`rnd = 0^32`, FIPS 204 §3.4).
pub fn mldsa_sign_deterministic<P: MlDsaParams>(
    cap: &Cap<Key<MlDsaSign<P>>, Invoke>,
    private_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cap.check_live()?;
    gate::<P>()?;
    mldsa::sign(P::SET, private_key, msg, ctx, &mldsa::DETERMINISTIC).map_err(map_err)
}

/// The encoded public key of `private_key` (seed or expanded form).
pub fn mldsa_public_key<P: MlDsaParams>(
    cap: &Cap<Key<MlDsaSign<P>>, Invoke>,
    private_key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cap.check_live()?;
    gate::<P>()?;
    mldsa::public_key(P::SET, private_key).map_err(map_err)
}

/// Generate a key (FIPS 204 Algorithm 1): a fresh 32-byte seed `ξ`
/// from the key-material entropy surface (seed-grade source behind the
/// SP 800-90B health tests; no fallback) and its public key. The seed
/// is the private key.
pub fn mldsa_generate<P: MlDsaParams>(
    cap: &Cap<Key<MlDsaSign<P>>, Invoke>,
) -> Result<(Zeroizing<[u8; mldsa::SEED_LEN]>, Vec<u8>), CryptoError> {
    cap.check_live()?;
    gate::<P>()?;
    let mut seed = Zeroizing::new([0u8; mldsa::SEED_LEN]);
    crate::try_fill_key_material(&mut seed[..])?;
    let public = mldsa::public_key(P::SET, &seed[..]).map_err(map_err)?;
    Ok((seed, public))
}

/// Hash-based signature marker for code-signing where public-key
/// posture must survive ML-DSA cryptanalytic advances.
#[derive(Copy, Clone, Debug)]
pub struct SphincsPlus;

impl CapType for SphincsPlus {
    const KIND: CapKind = CapKind::Key;
}

/// Hybrid handshake preference — run both classical ECDH(P-256 /
/// X25519) and PQ ML-KEM, combine shared secrets via HKDF.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HybridMode {
    /// Classical only — pre-PQ rollout.
    ClassicalOnly,
    /// PQ KEM only — post-PQ rollout, classical deprecated.
    PqOnly,
    /// Concatenate classical + PQ shared secrets through HKDF.
    /// NIST-recommended interim posture.
    Hybrid,
}

/// Runtime FIPS-mode flag. Stage-4 stays `false`; a future
/// FIPS-enabled build flips this after primitives are validated.
#[inline]
pub const fn fips_mode() -> bool {
    false
}

/// Is `alg` permitted in the current FIPS posture? Stage-4 returns
/// `true` for every algorithm because `fips_mode()` is `false`; in
/// a FIPS build this gates non-validated algorithms. Every algorithm
/// listed is a FIPS-approved one (ML-KEM: FIPS 203, ML-DSA: FIPS 204,
/// SLH-DSA: FIPS 205), so all stay allowed in that posture too.
#[inline]
pub const fn fips_allowed(alg: PqAlg) -> bool {
    if !fips_mode() {
        return true;
    }
    match alg {
        PqAlg::MlKem768 => true,
        PqAlg::MlDsa44 | PqAlg::MlDsa65 | PqAlg::MlDsa87 => true,
        PqAlg::SphincsPlus => true,
    }
}

/// Algorithm identifier for FIPS gating.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PqAlg {
    MlKem768,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SphincsPlus,
}
