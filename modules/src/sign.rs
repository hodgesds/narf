// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): kernel/module/signing.c,
// crypto/asymmetric_keys/public_key.c, certs/Kconfig
// (MODULE_SIG_KEY_TYPE_MLDSA_65: ML-DSA over the whole module body).
// Linux kernel credits: see LICENSES.md.

//! Module signature trailers and verification policy.
//!
//! A signed `.ko` ends with a trailer naming one or two signatures
//! over its payload (the raw ELF, or the complete compressed
//! envelope). Each signer is selected by the SHA-256 fingerprint of its
//! public key from the build-time trust stores.
//!
//! Version 1, Ed25519 (fixed 104 bytes): Ed25519 over
//! `BLAKE3(payload)`.
//!
//! ```text
//! payload | ed25519_sig[64] | ed25519_signer[32] | version=1:u16 | alg=1:u16 | "NRFM"
//! ```
//!
//! Version 2 adds the post-quantum forms (spec `crypto/` §9.4): pure
//! ML-DSA-65 (FIPS 204 Algorithm 2) over the payload itself with the
//! context string [`MODULE_MLDSA_CONTEXT`], alone or together with the
//! version 1 Ed25519 signature. `trailer_len` counts every trailer
//! byte, so the payload is `image[..len − trailer_len]`.
//!
//! ```text
//! alg 2, ML-DSA-65 (3353 bytes):
//! payload | mldsa_sig[3309] | mldsa_signer[32]
//!         | trailer_len:u32 | version=2:u16 | alg=2:u16 | "NRFM"
//! alg 3, Ed25519 + ML-DSA-65 (3449 bytes):
//! payload | ed25519_sig[64] | ed25519_signer[32] | mldsa_sig[3309] | mldsa_signer[32]
//!         | trailer_len:u32 | version=2:u16 | alg=3:u16 | "NRFM"
//! ```
//!
//! Integers are little-endian. Every signature a trailer carries must
//! verify; the [`SignaturePolicy`] then decides which kinds are
//! required (the loader accepts all three; release policy may demand
//! a post-quantum signature).

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_capabilities::{Cap, Read};
use narf_crypto::pq::{MlDsa65, MlDsaVerify};
use narf_crypto::{Ed25519Verify, Key};
use narf_lib::sync::IrqSafeSpinLock;

/// Trailing magic identifying a signed NARF module.
pub const MODULE_TRAILER_MAGIC: [u8; 4] = *b"NRFM";
/// Ed25519-only trailer version.
pub const MODULE_TRAILER_VERSION: u16 = 1;
/// Variable-length (post-quantum capable) trailer version.
pub const MODULE_TRAILER_VERSION_2: u16 = 2;
/// Ed25519-over-BLAKE3 algorithm identifier (version 1).
pub const MODULE_TRAILER_ALG_ED25519_BLAKE3: u16 = 1;
/// ML-DSA-65 algorithm identifier (version 2).
pub const MODULE_TRAILER_ALG_MLDSA65: u16 = 2;
/// Ed25519 and ML-DSA-65 dual-signature identifier (version 2).
pub const MODULE_TRAILER_ALG_ED25519_MLDSA65: u16 = 3;
/// Fixed version 1 trailer length.
pub const MODULE_TRAILER_LEN: usize = 64 + 32 + 2 + 2 + 4;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// ML-DSA-65 public-key length.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// The tail every version 2 trailer ends with:
/// `trailer_len | version | alg | magic`.
const V2_TAIL: usize = 4 + 2 + 2 + 4;
/// Version 2 trailer length with an ML-DSA-65 signature.
pub const MODULE_TRAILER_MLDSA65_LEN: usize = MLDSA65_SIGNATURE_LEN + 32 + V2_TAIL;
/// Version 2 trailer length with Ed25519 and ML-DSA-65 signatures.
pub const MODULE_TRAILER_DUAL_LEN: usize = 64 + 32 + MLDSA65_SIGNATURE_LEN + 32 + V2_TAIL;
/// The FIPS 204 context string of module ML-DSA signatures: it keeps
/// a module signature from being valid for anything else the same
/// key signs.
pub const MODULE_MLDSA_CONTEXT: &[u8] = b"narf-module-v2";

/// Verifier result. `Allow` means the module is trusted to load;
/// `Reject(reason)` aborts the load with the supplied diagnostic.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyDecision {
    Allow,
    Reject(&'static str),
}

/// Pluggable verification policy. Tests may install a deterministic policy;
/// normal boot installs [`SignatureVerifier`].
pub trait ModuleVerifier: Send + Sync {
    fn verify(&self, image: &[u8]) -> VerifyDecision;
}

/// Test-only permissive policy. Production boot never installs this policy.
#[derive(Debug, Default)]
pub struct AcceptAll;

impl ModuleVerifier for AcceptAll {
    fn verify(&self, _image: &[u8]) -> VerifyDecision {
        VerifyDecision::Allow
    }
}

/// Which signature kinds a module must carry (each one present must
/// verify regardless).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SignaturePolicy {
    /// Ed25519, ML-DSA-65 or both.
    Any,
    /// An ML-DSA-65 signature (alone or with Ed25519).
    RequirePq,
    /// Both Ed25519 and ML-DSA-65.
    RequireDual,
}

/// Production verifier: trusted signatures are required, in the shape
/// the policy demands, unless the developer/CI-only
/// `module-allow-unsigned` feature is enabled (and then only for an
/// image with no trailer at all).
#[derive(Debug)]
pub struct SignatureVerifier {
    policy: SignaturePolicy,
}

impl SignatureVerifier {
    /// A verifier enforcing `policy`.
    pub const fn new(policy: SignaturePolicy) -> Self {
        Self { policy }
    }

    /// The verifier with the build's policy
    /// (`NARF_MODULE_SIGNATURE_POLICY`: `any`, `pq` or `dual`; default
    /// `any`).
    pub const fn from_build() -> Self {
        Self::new(BUILD_SIGNATURE_POLICY)
    }

    /// The policy this verifier enforces.
    pub const fn policy(&self) -> SignaturePolicy {
        self.policy
    }
}

impl Default for SignatureVerifier {
    fn default() -> Self {
        Self::from_build()
    }
}

impl ModuleVerifier for SignatureVerifier {
    fn verify(&self, image: &[u8]) -> VerifyDecision {
        let trailer = match decode(image) {
            Ok(trailer) => trailer,
            Err(DecodeError::Missing) if cfg!(feature = "module-allow-unsigned") => {
                return VerifyDecision::Allow;
            }
            Err(DecodeError::Missing) => return VerifyDecision::Reject("module is unsigned"),
            Err(DecodeError::Malformed) => {
                return VerifyDecision::Reject("malformed module signature trailer");
            }
        };
        match self.policy {
            SignaturePolicy::Any => {}
            SignaturePolicy::RequirePq if trailer.mldsa65.is_none() => {
                return VerifyDecision::Reject("module policy requires an ML-DSA-65 signature");
            }
            SignaturePolicy::RequireDual
                if trailer.ed25519.is_none() || trailer.mldsa65.is_none() =>
            {
                return VerifyDecision::Reject(
                    "module policy requires Ed25519 and ML-DSA-65 signatures",
                );
            }
            SignaturePolicy::RequirePq | SignaturePolicy::RequireDual => {}
        }
        if let Some(ed) = &trailer.ed25519 {
            if let Err(reason) = verify_ed25519(ed, trailer.payload) {
                return VerifyDecision::Reject(reason);
            }
        }
        if let Some(pq) = &trailer.mldsa65 {
            if let Err(reason) = verify_mldsa65(pq, trailer.payload) {
                return VerifyDecision::Reject(reason);
            }
        }
        VerifyDecision::Allow
    }
}

fn verify_ed25519(sig: &Ed25519Signature, payload: &[u8]) -> Result<(), &'static str> {
    let pubkey = trusted_signer_pubkey(&sig.signer).ok_or("module signer is not trusted")?;
    let cap = verify_key_cap().ok_or("module verification key unavailable")?;
    let digest = narf_crypto::blake3_hash(payload);
    narf_crypto::ed25519_verify(&cap, &pubkey, &digest, &sig.signature)
        .map_err(|_| "module signature is invalid")
}

fn verify_mldsa65(sig: &MlDsa65Signature<'_>, payload: &[u8]) -> Result<(), &'static str> {
    let pubkey = trusted_mldsa_pubkey(&sig.signer).ok_or("module ML-DSA signer is not trusted")?;
    let cap = mldsa_key_cap().ok_or("module ML-DSA verification key unavailable")?;
    narf_crypto::pq::mldsa_verify(&cap, &pubkey, payload, MODULE_MLDSA_CONTEXT, sig.signature)
        .map_err(|_| "module ML-DSA signature is invalid")
}

/// An Ed25519 signature from a trailer.
#[derive(Debug, Clone, Copy)]
pub struct Ed25519Signature {
    /// Ed25519 over `BLAKE3(payload)`.
    pub signature: [u8; 64],
    /// SHA-256 of the signer's public key.
    pub signer: [u8; 32],
}

/// An ML-DSA-65 signature from a trailer.
#[derive(Debug, Clone, Copy)]
pub struct MlDsa65Signature<'a> {
    /// ML-DSA-65 over the payload with [`MODULE_MLDSA_CONTEXT`].
    pub signature: &'a [u8],
    /// SHA-256 of the signer's encoded public key.
    pub signer: [u8; 32],
}

/// Borrowed view of a decoded module trailer: the payload and at least
/// one signature.
#[derive(Debug)]
pub struct ModuleTrailer<'a> {
    pub payload: &'a [u8],
    pub ed25519: Option<Ed25519Signature>,
    pub mldsa65: Option<MlDsa65Signature<'a>>,
}

/// Trailer decode failure. `Missing` is the legacy/raw unsigned form;
/// `Malformed` means the image claimed the NARF format but violated it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Missing,
    Malformed,
}

fn array<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(&b[..N]);
    a
}

fn ed25519_at(b: &[u8]) -> Ed25519Signature {
    Ed25519Signature {
        signature: array(&b[..64]),
        signer: array(&b[64..96]),
    }
}

fn mldsa65_at(b: &[u8]) -> MlDsa65Signature<'_> {
    MlDsa65Signature {
        signature: &b[..MLDSA65_SIGNATURE_LEN],
        signer: array(&b[MLDSA65_SIGNATURE_LEN..MLDSA65_SIGNATURE_LEN + 32]),
    }
}

/// Decode, but do not authenticate, the trailer.
pub fn decode(image: &[u8]) -> Result<ModuleTrailer<'_>, DecodeError> {
    let n = image.len();
    if n < 4 || image[n - 4..] != MODULE_TRAILER_MAGIC {
        return Err(DecodeError::Missing);
    }
    if n < 8 {
        return Err(DecodeError::Malformed);
    }
    let version = u16::from_le_bytes([image[n - 8], image[n - 7]]);
    let algorithm = u16::from_le_bytes([image[n - 6], image[n - 5]]);
    match (version, algorithm) {
        (MODULE_TRAILER_VERSION, MODULE_TRAILER_ALG_ED25519_BLAKE3) => {
            if n < MODULE_TRAILER_LEN {
                return Err(DecodeError::Malformed);
            }
            let start = n - MODULE_TRAILER_LEN;
            Ok(ModuleTrailer {
                payload: &image[..start],
                ed25519: Some(ed25519_at(&image[start..])),
                mldsa65: None,
            })
        }
        (MODULE_TRAILER_VERSION_2, alg) => {
            let expect = match alg {
                MODULE_TRAILER_ALG_MLDSA65 => MODULE_TRAILER_MLDSA65_LEN,
                MODULE_TRAILER_ALG_ED25519_MLDSA65 => MODULE_TRAILER_DUAL_LEN,
                _ => return Err(DecodeError::Malformed),
            };
            if n < V2_TAIL {
                return Err(DecodeError::Malformed);
            }
            let len = u32::from_le_bytes(array(&image[n - V2_TAIL..])) as usize;
            if len != expect || n < len {
                return Err(DecodeError::Malformed);
            }
            let start = n - len;
            let body = &image[start..n - V2_TAIL];
            let (ed25519, pq) = if alg == MODULE_TRAILER_ALG_ED25519_MLDSA65 {
                (Some(ed25519_at(body)), &body[96..])
            } else {
                (None, body)
            };
            Ok(ModuleTrailer {
                payload: &image[..start],
                ed25519,
                mldsa65: Some(mldsa65_at(pq)),
            })
        }
        _ => Err(DecodeError::Malformed),
    }
}

static VERIFIER: IrqSafeSpinLock<Option<Box<dyn ModuleVerifier>>> = IrqSafeSpinLock::new(None);

/// Install a verifier, replacing any previous installation.
///
/// Crate-private by design: another subsystem must not be able to replace the
/// production verifier after boot and thereby mint module-loading authority.
pub(crate) fn install_verifier(verifier: Box<dyn ModuleVerifier>) {
    *VERIFIER.lock() = Some(verifier);
}

/// Verify an image. Absence of an installed policy fails closed.
pub fn verify(image: &[u8]) -> VerifyDecision {
    let g = VERIFIER.lock();
    match g.as_ref() {
        Some(verifier) => verifier.verify(image),
        None => VerifyDecision::Reject("module verifier is not initialized"),
    }
}

/// Return the bytes authenticated by a successfully completed verification.
///
/// Unsigned developer fixtures return the whole image. A structurally valid
/// trailer is stripped. A malformed trailer remains an error even if a
/// test-only custom verifier allowed it, so no caller can accidentally feed
/// signature metadata into a compressed payload.
pub(crate) fn payload_after_verify(image: &[u8]) -> Result<&[u8], &'static str> {
    match decode(image) {
        Ok(trailer) => Ok(trailer.payload),
        Err(DecodeError::Missing) => Ok(image),
        Err(DecodeError::Malformed) => Err("malformed module signature trailer"),
    }
}

#[derive(Clone, Debug)]
struct TrustedSigner {
    fingerprint: [u8; 32],
    pubkey: [u8; 32],
}

#[derive(Clone, Debug)]
struct TrustedMlDsaSigner {
    fingerprint: [u8; 32],
    pubkey: narf_lib::tcb_arena::TcbVec<u8>,
}

static TRUSTED_SIGNERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<TrustedSigner>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static TRUSTED_MLDSA_SIGNERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<TrustedMlDsaSigner>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static VERIFY_KEY_CAP: IrqSafeSpinLock<Option<Cap<Key<Ed25519Verify>, Read>>> =
    IrqSafeSpinLock::new(None);
static MLDSA_KEY_CAP: IrqSafeSpinLock<Option<Cap<Key<MlDsaVerify<MlDsa65>>, Read>>> =
    IrqSafeSpinLock::new(None);

// BUILD_TRUSTED_KEYS, BUILD_TRUSTED_MLDSA_KEYS, BUILD_SIGNATURE_POLICY.
include!(concat!(env!("OUT_DIR"), "/trusted_keys.rs"));

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hash = narf_crypto::sha256::Sha256::new();
    hash.update(bytes);
    hash.finalize()
}

/// Install public keys embedded from `NARF_MODULE_TRUSTED_KEYS` (Ed25519)
/// and `NARF_MODULE_TRUSTED_MLDSA_KEYS` (ML-DSA-65).
pub(crate) fn install_build_trusted_signers() {
    // Cache authority during the boot initcall. `Cap::bootstrap_with` must never
    // appear in the load hot path: holding these derived caps proves prior
    // grant, while `ed25519_verify` / `mldsa_verify` perform the
    // current-validity check.
    let write: Cap<Key<Ed25519Verify>, narf_capabilities::Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    *VERIFY_KEY_CAP.lock() = write.derive().ok();
    let write: Cap<Key<MlDsaVerify<MlDsa65>>, narf_capabilities::Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    *MLDSA_KEY_CAP.lock() = write.derive().ok();
    for key in BUILD_TRUSTED_KEYS {
        register_trusted_signer(sha256(key), *key);
    }
    for key in BUILD_TRUSTED_MLDSA_KEYS {
        register_trusted_mldsa_signer(sha256(key), key);
    }
}

/// Register or replace a trusted signer by SHA-256 fingerprint.
///
/// Runtime trust-root mutation is intentionally not part of the public API;
/// production roots come only from the build-time file. Kernel smokes in this
/// crate use this helper for independent public test vectors.
pub(crate) fn register_trusted_signer(fingerprint: [u8; 32], pubkey: [u8; 32]) {
    let mut signers = TRUSTED_SIGNERS.lock();
    if let Some(entry) = signers
        .iter_mut()
        .find(|entry| entry.fingerprint == fingerprint)
    {
        entry.pubkey = pubkey;
    } else {
        signers.push(TrustedSigner {
            fingerprint,
            pubkey,
        });
    }
}

/// Register or replace a trusted ML-DSA-65 signer by the SHA-256
/// fingerprint of its encoded public key. Same visibility rule as
/// [`register_trusted_signer`]. A key of the wrong length is ignored.
pub(crate) fn register_trusted_mldsa_signer(fingerprint: [u8; 32], pubkey: &[u8]) {
    if pubkey.len() != MLDSA65_PUBLIC_KEY_LEN {
        return;
    }
    // Allocate before taking the IRQ-disabling lock.
    let pubkey: narf_lib::tcb_arena::TcbVec<u8> = pubkey.iter().copied().collect();
    let mut signers = TRUSTED_MLDSA_SIGNERS.lock();
    if let Some(entry) = signers
        .iter_mut()
        .find(|entry| entry.fingerprint == fingerprint)
    {
        entry.pubkey = pubkey;
    } else {
        signers.push(TrustedMlDsaSigner {
            fingerprint,
            pubkey,
        });
    }
}

/// Number of installed module trust roots (Ed25519 and ML-DSA).
pub fn trusted_signer_count() -> usize {
    let ed25519 = TRUSTED_SIGNERS.lock().len();
    ed25519 + TRUSTED_MLDSA_SIGNERS.lock().len()
}

fn same_fingerprint(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        difference |= x ^ y;
    }
    difference == 0
}

fn trusted_signer_pubkey(fingerprint: &[u8; 32]) -> Option<[u8; 32]> {
    let signers = TRUSTED_SIGNERS.lock();
    signers
        .iter()
        .find(|signer| same_fingerprint(&signer.fingerprint, fingerprint))
        .map(|signer| signer.pubkey)
}

fn trusted_mldsa_pubkey(fingerprint: &[u8; 32]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(MLDSA65_PUBLIC_KEY_LEN);
    let signers = TRUSTED_MLDSA_SIGNERS.lock();
    let signer = signers
        .iter()
        .find(|signer| same_fingerprint(&signer.fingerprint, fingerprint))?;
    out.extend_from_slice(&signer.pubkey);
    Some(out)
}

fn verify_key_cap() -> Option<Cap<Key<Ed25519Verify>, Read>> {
    *VERIFY_KEY_CAP.lock()
}

fn mldsa_key_cap() -> Option<Cap<Key<MlDsaVerify<MlDsa65>>, Read>> {
    *MLDSA_KEY_CAP.lock()
}

#[doc(hidden)]
pub fn __reset_for_test() {
    TRUSTED_SIGNERS.lock().clear();
    TRUSTED_MLDSA_SIGNERS.lock().clear();
    *VERIFY_KEY_CAP.lock() = None;
    *MLDSA_KEY_CAP.lock() = None;
    *VERIFIER.lock() = None;
}
