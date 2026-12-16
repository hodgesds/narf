// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): kernel/module/signing.c,
// crypto/asymmetric_keys/public_key.c.
// Linux kernel credits: see LICENSES.md.

//! Post-quantum module-signature smokes (`modules/sign`): version 2
//! trailers carrying ML-DSA-65 alone or with Ed25519, the signature
//! policy, malformed trailers, and the loader path.
//!
//! The ML-DSA-65 key is the FIPS 204 key generated from the seed
//! `00 01 … 1f`; its public key and its deterministic signature over
//! `"abc"` with [`MODULE_MLDSA_CONTEXT`] are pinned by SHA3-256 digests
//! of the same values produced by OpenSSL 3.5, so the in-kernel signer
//! is cross-checked against an independent implementation. No
//! production private key is embedded.

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_crypto::mldsa::{self, ParamSet};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{modinfo_text, ElfBuilder};
use crate::sign::{
    decode, payload_after_verify, register_trusted_mldsa_signer, register_trusted_signer, verify,
    AcceptAll, DecodeError, SignaturePolicy, SignatureVerifier, VerifyDecision,
    MLDSA65_SIGNATURE_LEN, MODULE_MLDSA_CONTEXT, MODULE_TRAILER_ALG_ED25519_BLAKE3,
    MODULE_TRAILER_ALG_ED25519_MLDSA65, MODULE_TRAILER_ALG_MLDSA65, MODULE_TRAILER_DUAL_LEN,
    MODULE_TRAILER_MAGIC, MODULE_TRAILER_MLDSA65_LEN, MODULE_TRAILER_VERSION,
    MODULE_TRAILER_VERSION_2,
};

/// SHA3-256 of OpenSSL's ML-DSA-65 public key for seed `00..1f`.
const OPENSSL_PK_SHA3: [u8; 32] = [
    0x18, 0x00, 0x72, 0x50, 0x67, 0xe3, 0x88, 0xd8, 0x37, 0xd9, 0x11, 0xfe, 0x4f, 0x66, 0x10, 0x1c,
    0xc1, 0x96, 0x1b, 0x1b, 0xb7, 0x55, 0x03, 0x0d, 0xc5, 0x74, 0x27, 0x2c, 0xfb, 0x00, 0x01, 0x3f,
];
/// SHA3-256 of OpenSSL's deterministic ML-DSA-65 signature over `"abc"`
/// with context `narf-module-v2` under that key.
const OPENSSL_SIG_SHA3: [u8; 32] = [
    0xab, 0x81, 0xd2, 0x28, 0xa5, 0x30, 0x93, 0x1b, 0x46, 0x10, 0xe6, 0x69, 0x85, 0xe8, 0x18, 0xcd,
    0xab, 0x57, 0x8b, 0x0d, 0xc4, 0xe0, 0xee, 0x3c, 0xac, 0x33, 0xca, 0x5e, 0x90, 0xe0, 0x4e, 0xa0,
];

// The public Ed25519 vector of `smoke_ed25519_module_signature_and_tamper`:
// Ed25519 over BLAKE3("abc").
const ED_PUBLIC: [u8; 32] = [
    33, 82, 248, 209, 155, 121, 29, 36, 69, 50, 66, 225, 95, 46, 171, 108, 183, 207, 250, 123, 106,
    94, 211, 0, 151, 150, 14, 6, 152, 129, 219, 18,
];
const ED_FINGERPRINT: [u8; 32] = [
    48, 151, 226, 222, 226, 203, 74, 52, 181, 56, 64, 205, 183, 5, 174, 215, 16, 103, 195, 111,
    104, 219, 14, 15, 85, 156, 63, 63, 160, 67, 49, 95,
];
const ED_SIGNATURE: [u8; 64] = [
    218, 183, 132, 15, 164, 211, 68, 93, 89, 43, 166, 255, 251, 82, 232, 95, 148, 136, 165, 219,
    224, 227, 24, 245, 89, 32, 211, 5, 171, 3, 54, 144, 22, 197, 138, 230, 208, 224, 203, 63, 194,
    149, 40, 212, 190, 124, 167, 128, 84, 171, 136, 65, 229, 190, 29, 78, 226, 91, 129, 50, 133,
    165, 24, 15,
];

fn seed() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

/// The test ML-DSA-65 public key and its fingerprint.
fn mldsa_signer() -> Option<(Vec<u8>, [u8; 32])> {
    let pk = mldsa::public_key(ParamSet::MlDsa65, &seed()).ok()?;
    let mut h = narf_crypto::sha256::Sha256::new();
    h.update(&pk);
    Some((pk, h.finalize()))
}

fn mldsa_sign(payload: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    mldsa::sign(
        ParamSet::MlDsa65,
        &seed(),
        payload,
        ctx,
        &mldsa::DETERMINISTIC,
    )
    .ok()
}

fn v1_image(payload: &[u8]) -> Vec<u8> {
    let mut image = payload.to_vec();
    image.extend_from_slice(&ED_SIGNATURE);
    image.extend_from_slice(&ED_FINGERPRINT);
    image.extend_from_slice(&MODULE_TRAILER_VERSION.to_le_bytes());
    image.extend_from_slice(&MODULE_TRAILER_ALG_ED25519_BLAKE3.to_le_bytes());
    image.extend_from_slice(&MODULE_TRAILER_MAGIC);
    image
}

fn v2_image(payload: &[u8], ed25519: bool, sig: &[u8], fingerprint: &[u8; 32]) -> Vec<u8> {
    let (alg, len) = if ed25519 {
        (MODULE_TRAILER_ALG_ED25519_MLDSA65, MODULE_TRAILER_DUAL_LEN)
    } else {
        (MODULE_TRAILER_ALG_MLDSA65, MODULE_TRAILER_MLDSA65_LEN)
    };
    let mut image = payload.to_vec();
    if ed25519 {
        image.extend_from_slice(&ED_SIGNATURE);
        image.extend_from_slice(&ED_FINGERPRINT);
    }
    image.extend_from_slice(sig);
    image.extend_from_slice(fingerprint);
    image.extend_from_slice(&(len as u32).to_le_bytes());
    image.extend_from_slice(&MODULE_TRAILER_VERSION_2.to_le_bytes());
    image.extend_from_slice(&alg.to_le_bytes());
    image.extend_from_slice(&MODULE_TRAILER_MAGIC);
    image
}

/// Fresh trust stores (build roots only) and a verifier for `policy`.
fn install(policy: SignaturePolicy) {
    crate::sign::__reset_for_test();
    crate::sign::install_build_trusted_signers();
    crate::sign::install_verifier(Box::new(SignatureVerifier::new(policy)));
}

/// Restore the permissive default downstream smokes expect.
fn restore() {
    crate::sign::install_verifier(Box::new(AcceptAll));
}

fn allowed(image: &[u8]) -> bool {
    verify(image) == VerifyDecision::Allow
}

fn mldsa65_signature_body() -> Result<(), &'static str> {
    let (pk, fingerprint) = mldsa_signer().ok_or("ML-DSA-65 key generation failed")?;
    if narf_crypto::sha3::sha3_256(&pk) != OPENSSL_PK_SHA3 {
        return Err("ML-DSA-65 public key disagrees with OpenSSL");
    }
    let sig = mldsa_sign(b"abc", MODULE_MLDSA_CONTEXT).ok_or("ML-DSA-65 sign failed")?;
    if narf_crypto::sha3::sha3_256(&sig) != OPENSSL_SIG_SHA3 {
        return Err("ML-DSA-65 module signature disagrees with OpenSSL");
    }
    let mut image = v2_image(b"abc", false, &sig, &fingerprint);
    if image.len() != 3 + MODULE_TRAILER_MLDSA65_LEN {
        return Err("ML-DSA-65 trailer length");
    }

    install(SignaturePolicy::Any);
    if allowed(&image) {
        return Err("untrusted ML-DSA-65 module signer was accepted");
    }
    register_trusted_mldsa_signer(fingerprint, &pk);
    if !allowed(&image) {
        return Err("trusted ML-DSA-65 module signature was rejected");
    }
    match decode(&image) {
        Ok(t) if t.payload == b"abc" && t.ed25519.is_none() && t.mldsa65.is_some() => {}
        _ => return Err("ML-DSA-65 trailer decoded wrongly"),
    }
    if payload_after_verify(&image) != Ok(&b"abc"[..]) {
        return Err("ML-DSA-65 trailer was not stripped");
    }

    // Payload, signature and signer tampering.
    image[1] ^= 1;
    if allowed(&image) {
        return Err("tampered ML-DSA-65 payload was accepted");
    }
    image[1] ^= 1;
    image[3 + 100] ^= 0x40;
    if allowed(&image) {
        return Err("tampered ML-DSA-65 signature was accepted");
    }
    image[3 + 100] ^= 0x40;
    image[3 + sig.len()] ^= 1;
    if allowed(&image) {
        return Err("ML-DSA-65 signature under an unknown signer was accepted");
    }
    image[3 + sig.len()] ^= 1;
    if !allowed(&image) {
        return Err("restored image was rejected");
    }

    // The context string binds the signature to module loading.
    let other = mldsa_sign(b"abc", b"").ok_or("ML-DSA-65 sign failed")?;
    if allowed(&v2_image(b"abc", false, &other, &fingerprint)) {
        return Err("ML-DSA-65 signature without the module context was accepted");
    }
    // A key of the wrong length never becomes a trust root.
    register_trusted_mldsa_signer([0x77; 32], &pk[1..]);
    if allowed(&v2_image(b"abc", false, &sig, &[0x77; 32])) {
        return Err("truncated ML-DSA-65 trust root was installed");
    }
    Ok(())
}

fn smoke_mldsa65_module_signature_and_tamper() -> TestResult {
    let outcome = mldsa65_signature_body();
    restore();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!("modules/sign", smoke_mldsa65_module_signature_and_tamper);

fn dual_signature_body() -> Result<(), &'static str> {
    let (pk, fingerprint) = mldsa_signer().ok_or("ML-DSA-65 key generation failed")?;
    let sig = mldsa_sign(b"abc", MODULE_MLDSA_CONTEXT).ok_or("ML-DSA-65 sign failed")?;
    let mut image = v2_image(b"abc", true, &sig, &fingerprint);
    if image.len() != 3 + MODULE_TRAILER_DUAL_LEN {
        return Err("dual trailer length");
    }
    install(SignaturePolicy::RequireDual);
    register_trusted_mldsa_signer(fingerprint, &pk);
    // Both signatures must verify: the Ed25519 signer is not trusted yet.
    if allowed(&image) {
        return Err("dual trailer with an untrusted Ed25519 signer was accepted");
    }
    register_trusted_signer(ED_FINGERPRINT, ED_PUBLIC);
    if !allowed(&image) {
        return Err("trusted dual module signature was rejected");
    }
    match decode(&image) {
        Ok(t) if t.payload == b"abc" && t.ed25519.is_some() && t.mldsa65.is_some() => {}
        _ => return Err("dual trailer decoded wrongly"),
    }
    // Either signature broken is enough to reject.
    image[3 + 5] ^= 1;
    if allowed(&image) {
        return Err("dual trailer with a bad Ed25519 signature was accepted");
    }
    image[3 + 5] ^= 1;
    image[3 + 96 + 2000] ^= 1;
    if allowed(&image) {
        return Err("dual trailer with a bad ML-DSA-65 signature was accepted");
    }
    image[3 + 96 + 2000] ^= 1;
    image[0] ^= 1;
    if allowed(&image) {
        return Err("tampered dual-signed payload was accepted");
    }
    Ok(())
}

fn smoke_dual_module_signature() -> TestResult {
    let outcome = dual_signature_body();
    restore();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!("modules/sign", smoke_dual_module_signature);

fn policy_body() -> Result<(), &'static str> {
    let (pk, fingerprint) = mldsa_signer().ok_or("ML-DSA-65 key generation failed")?;
    let sig = mldsa_sign(b"abc", MODULE_MLDSA_CONTEXT).ok_or("ML-DSA-65 sign failed")?;
    let ed = v1_image(b"abc");
    let pq = v2_image(b"abc", false, &sig, &fingerprint);
    let dual = v2_image(b"abc", true, &sig, &fingerprint);
    // (policy, Ed25519 only, ML-DSA-65 only, dual)
    let table = [
        (SignaturePolicy::Any, true, true, true),
        (SignaturePolicy::RequirePq, false, true, true),
        (SignaturePolicy::RequireDual, false, false, true),
    ];
    for (policy, want_ed, want_pq, want_dual) in table {
        if SignatureVerifier::new(policy).policy() != policy {
            return Err("verifier policy accessor");
        }
        install(policy);
        register_trusted_signer(ED_FINGERPRINT, ED_PUBLIC);
        register_trusted_mldsa_signer(fingerprint, &pk);
        if allowed(&ed) != want_ed || allowed(&pq) != want_pq || allowed(&dual) != want_dual {
            return Err("signature policy decided wrongly");
        }
    }
    install(SignaturePolicy::RequirePq);
    match verify(&ed) {
        VerifyDecision::Reject("module policy requires an ML-DSA-65 signature") => Ok(()),
        _ => Err("Ed25519-only module under the PQ policy: wrong reason"),
    }
}

fn smoke_module_signature_policy() -> TestResult {
    let outcome = policy_body();
    restore();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!("modules/sign", smoke_module_signature_policy);

fn smoke_v2_trailer_malformed() -> TestResult {
    // Structure only: the signature bytes are never reached.
    let sig = alloc::vec![0x5au8; MLDSA65_SIGNATURE_LEN];
    let good = v2_image(b"payload", false, &sig, &[1; 32]);
    if decode(&good).map(|t| t.payload.len()).ok() != Some(7) {
        return TestResult::Fail("well-formed v2 trailer did not decode");
    }
    let n = good.len();
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // trailer_len off by one either way.
    for delta in [1u32, u32::MAX] {
        let mut image = good.clone();
        let len = (MODULE_TRAILER_MLDSA65_LEN as u32).wrapping_add(delta);
        image[n - 12..n - 8].copy_from_slice(&len.to_le_bytes());
        cases.push(image);
    }
    // Unknown algorithm, the v1 algorithm under version 2, the dual
    // algorithm with the ML-DSA-only length, an unknown version.
    for (version, alg) in [
        (MODULE_TRAILER_VERSION_2, 9u16),
        (MODULE_TRAILER_VERSION_2, MODULE_TRAILER_ALG_ED25519_BLAKE3),
        (MODULE_TRAILER_VERSION_2, MODULE_TRAILER_ALG_ED25519_MLDSA65),
        (3, MODULE_TRAILER_ALG_MLDSA65),
        (MODULE_TRAILER_VERSION, MODULE_TRAILER_ALG_MLDSA65),
    ] {
        let mut image = good.clone();
        image[n - 8..n - 6].copy_from_slice(&version.to_le_bytes());
        image[n - 6..n - 4].copy_from_slice(&alg.to_le_bytes());
        cases.push(image);
    }
    // Shorter than the trailer it declares, and shorter than the tail.
    cases.push(good[n - 12..].to_vec());
    cases.push(good[n - 9..].to_vec());
    cases.push(good[8..].to_vec());

    install(SignaturePolicy::Any);
    let mut outcome = TestResult::Pass;
    for image in &cases {
        if decode(image).err() != Some(DecodeError::Malformed) {
            outcome = TestResult::Fail("malformed v2 trailer decoded");
        } else if allowed(image) {
            outcome = TestResult::Fail("malformed v2 trailer was allowed");
        } else if payload_after_verify(image).is_ok() {
            outcome = TestResult::Fail("malformed v2 trailer yielded a payload");
        }
    }
    restore();
    outcome
}
kernel_test_in!("modules/sign", smoke_v2_trailer_malformed);

fn loader_body() -> Result<(), &'static str> {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let elf = ElfBuilder::new_native()
        .modinfo(&modinfo_text("pq_signed", abi))
        .text(&[0u8; 16])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .build();
    let (pk, fingerprint) = mldsa_signer().ok_or("ML-DSA-65 key generation failed")?;
    let sig = mldsa_sign(&elf, MODULE_MLDSA_CONTEXT).ok_or("ML-DSA-65 sign failed")?;
    let mut image = v2_image(&elf, false, &sig, &fingerprint);

    install(SignaturePolicy::RequirePq);
    register_trusted_mldsa_signer(fingerprint, &pk);
    match crate::loader::load_image(&image) {
        // SAFETY: the module never entered the registry and its init
        // never ran, so nothing references its image.
        Ok(m) => unsafe { crate::loader::release_image(&m) },
        Err(_) => return Err("loader rejected an ML-DSA-65 signed module"),
    }
    // One flipped signature bit: the loader refuses the module.
    image[elf.len() + 100] ^= 1;
    if !matches!(
        crate::loader::load_image(&image),
        Err(crate::loader::LoadError::SignatureRejected(_))
    ) {
        return Err("loader accepted a tampered ML-DSA-65 signed module");
    }
    // An Ed25519-only module under the PQ policy is refused before any
    // signature is checked.
    match crate::loader::load_image(&v1_image(&elf)) {
        Err(crate::loader::LoadError::SignatureRejected(
            "module policy requires an ML-DSA-65 signature",
        )) => Ok(()),
        _ => Err("loader accepted an Ed25519-only module under the PQ policy"),
    }
}

fn smoke_loader_accepts_mldsa65_signed_module() -> TestResult {
    let outcome = loader_body();
    restore();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!("modules/sign", smoke_loader_accepts_mldsa65_signed_module);
