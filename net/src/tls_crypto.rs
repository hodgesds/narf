// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/crypto/hash.h, include/crypto/sig.h,
// crypto/ecdsa.c, crypto/ecdsa-p1363.c, crypto/ecdsa-x962.c, crypto/hkdf.c.
// Linux kernel credits: see LICENSES.md.

//! The TLS client's hashing and signature checks on the crypto API.
//!
//! - [`SuiteHash`]: the transcript hash and HMAC of a TLS 1.3 cipher
//!   suite (SHA-256 or SHA-384, RFC 8446 §B.4), from the API's `sha256`
//!   / `sha384` / `hmac(...)`, and HKDF over them (RFC 5869), the way
//!   Linux `crypto/hkdf.c` builds HKDF on an `hmac(...)` shash. Whatever
//!   implementation the API selects (CPU instructions where the machine
//!   has them) is what the key schedule runs on.
//! - [`verify`]: signature verification for CertificateVerify (RFC 8446
//!   §4.4.3) and for certificate signatures, dispatched through
//!   [`SigAlgorithm`] to the API's signature algorithms (`alloc_sig`):
//!   `ed25519` over the whole message; `ecdsa-nist-p256` /
//!   `ecdsa-nist-p384` over the digest, the DER (X9.62) signature
//!   converted to `r ‖ s` (Linux `p1363(...)` form). A curve or scheme
//!   whose API name is not registered fails closed. RSA (PKCS #1 v1.5
//!   and PSS) stays on the in-tree verifier in `tls_x509` until the API
//!   registers RSA signature names; a new scheme is one more
//!   [`SigAlgorithm`] arm and, for TLS, one more [`TLS_SCHEMES`] row.
//!
//! Every request runs to completion where it is made (`*_sync`): the
//! client runs in task context and holds no lock across a request, so an
//! offload implementation (which the API may select, as Linux's TLS
//! software path takes any implementation) is waited for in place.

use alloc::vec::Vec;

use narf_crypto::api::{alloc_hash, alloc_sig, CryptoError};
use zeroize::Zeroizing;

use crate::tls::{
    SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384, SIG_ED25519, SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PSS_RSAE_SHA256,
};
use crate::tls_x509::{pkcs1_v15_verify_sha256, pss_verify_sha256};

/// A secret of the key schedule (zeroed on drop).
pub type Secret = Zeroizing<Vec<u8>>;

/// The hash of a cipher suite (RFC 8446 §B.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteHash {
    /// SHA-256 (`TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`).
    Sha256,
    /// SHA-384 (`TLS_AES_256_GCM_SHA384`).
    Sha384,
}

impl SuiteHash {
    /// Output length (`Hash.length`).
    pub fn digest_len(self) -> usize {
        match self {
            SuiteHash::Sha256 => 32,
            SuiteHash::Sha384 => 48,
        }
    }

    /// The API hash name.
    pub fn name(self) -> &'static str {
        match self {
            SuiteHash::Sha256 => "sha256",
            SuiteHash::Sha384 => "sha384",
        }
    }

    fn hmac_name(self) -> &'static str {
        match self {
            SuiteHash::Sha256 => "hmac(sha256)",
            SuiteHash::Sha384 => "hmac(sha384)",
        }
    }

    /// `Hash(data)`.
    pub fn digest(self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        alloc_hash(self.name())?.digest_sync(data)
    }

    /// `HMAC-Hash(key, data)`.
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Result<Secret, CryptoError> {
        let mut tfm = alloc_hash(self.hmac_name())?;
        tfm.setkey(key)?;
        tfm.digest_sync(data).map(Zeroizing::new)
    }

    /// HKDF-Extract(salt, IKM) (RFC 5869 §2.2): an absent salt is
    /// `Hash.length` zero octets.
    pub fn hkdf_extract(self, salt: Option<&[u8]>, ikm: &[u8]) -> Result<Secret, CryptoError> {
        let zeros = [0u8; 48];
        self.hmac(salt.unwrap_or(&zeros[..self.digest_len()]), ikm)
    }

    /// HKDF-Expand(PRK, info, L) (RFC 5869 §2.3), L ≤ 255·HashLen.
    pub fn hkdf_expand(self, prk: &[u8], info: &[u8], len: usize) -> Result<Secret, CryptoError> {
        if len > 255 * self.digest_len() {
            return Err(CryptoError::BadLength);
        }
        let mut tfm = alloc_hash(self.hmac_name())?;
        tfm.setkey(prk)?;
        let mut okm = Zeroizing::new(Vec::with_capacity(len + self.digest_len()));
        let mut block = Zeroizing::new(Vec::new());
        let mut input = Zeroizing::new(Vec::with_capacity(self.digest_len() + info.len() + 1));
        let mut counter = 1u8;
        while okm.len() < len {
            input.clear();
            input.extend_from_slice(&block);
            input.extend_from_slice(info);
            input.push(counter);
            block = Zeroizing::new(tfm.digest_sync(&input)?);
            okm.extend_from_slice(&block);
            counter = counter.wrapping_add(1);
        }
        okm.truncate(len);
        Ok(okm)
    }
}

// ─── Signatures ────────────────────────────────────────────────────────────

/// An elliptic curve of an ECDSA key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
}

impl Curve {
    /// Length in octets of the group order (and of a field element):
    /// the size of `r` and `s`.
    pub fn order_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }

    /// The API signature name (Linux `ecdsa-nist-p256` / `-p384`).
    fn sig_name(self) -> &'static str {
        match self {
            Curve::P256 => "ecdsa-nist-p256",
            Curve::P384 => "ecdsa-nist-p384",
        }
    }
}

/// A public key to verify with.
#[derive(Debug, Clone, Copy)]
pub enum PubKey<'a> {
    /// RSA modulus (big-endian) and public exponent.
    Rsa { n: &'a [u8], e: u32 },
    /// An uncompressed SEC1 point on `curve`.
    Ec { curve: Curve, point: &'a [u8] },
    /// An Ed25519 public key.
    Ed25519(&'a [u8]),
}

/// How a signature is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlgorithm {
    /// Ed25519 (RFC 8032) over the whole message.
    Ed25519,
    /// ECDSA with `hash`; the signature is DER `SEQUENCE { r, s }`.
    Ecdsa(SuiteHash),
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PSS with SHA-256 / MGF1-SHA-256 and `salt_len`.
    RsaPssSha256 { salt_len: usize },
}

/// Why a signature was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigError {
    /// The key does not fit the algorithm, or no implementation of the
    /// algorithm is registered.
    Unsupported,
    /// The signature is not well-formed.
    Malformed,
    /// The signature does not verify.
    Invalid,
}

/// TLS 1.3 SignatureScheme code points this client verifies (RFC 8446
/// §4.2.3): scheme, algorithm, and the curve TLS 1.3 binds to an ECDSA
/// scheme.
pub const TLS_SCHEMES: &[(u16, SigAlgorithm, Option<Curve>)] = &[
    (SIG_ED25519, SigAlgorithm::Ed25519, None),
    (
        SIG_ECDSA_SECP256R1_SHA256,
        SigAlgorithm::Ecdsa(SuiteHash::Sha256),
        Some(Curve::P256),
    ),
    (
        SIG_ECDSA_SECP384R1_SHA384,
        SigAlgorithm::Ecdsa(SuiteHash::Sha384),
        Some(Curve::P384),
    ),
    (SIG_RSA_PKCS1_SHA256, SigAlgorithm::RsaPkcs1Sha256, None),
    (
        SIG_RSA_PSS_RSAE_SHA256,
        // RFC 8446 §4.2.3: the salt is as long as the digest.
        SigAlgorithm::RsaPssSha256 { salt_len: 32 },
        None,
    ),
];

/// The algorithm of TLS SignatureScheme `scheme`, if it is one this
/// client verifies with a key of this kind.
pub fn tls_scheme(scheme: u16, key: &PubKey) -> Option<SigAlgorithm> {
    let &(_, alg, curve) = TLS_SCHEMES.iter().find(|(s, _, _)| *s == scheme)?;
    let fits = match (alg, key) {
        (SigAlgorithm::Ed25519, PubKey::Ed25519(_)) => true,
        (SigAlgorithm::Ecdsa(_), PubKey::Ec { curve: c, .. }) => curve == Some(*c),
        (SigAlgorithm::RsaPkcs1Sha256 | SigAlgorithm::RsaPssSha256 { .. }, PubKey::Rsa { .. }) => {
            true
        }
        _ => false,
    };
    fits.then_some(alg)
}

/// Whether the API can verify ECDSA on `curve` (an offered
/// SignatureScheme must be one the client can check).
pub fn curve_available(curve: Curve) -> bool {
    alloc_sig(curve.sig_name()).is_ok()
}

/// A DER INTEGER as a fixed-length big-endian value.
fn int_to_fixed(int: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut b = int;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    if b.is_empty() || b.len() > len || int.first().is_some_and(|&x| x & 0x80 != 0) {
        return None;
    }
    let mut out = alloc::vec![0u8; len - b.len()];
    out.extend_from_slice(b);
    Some(out)
}

/// One short- or long-form DER TLV of `tag`; returns (value, rest).
fn der_tlv(buf: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    if buf.len() < 2 || buf[0] != tag {
        return None;
    }
    let (len, hdr): (usize, usize) = match buf[1] {
        n @ 0..=0x7f => (usize::from(n), 2),
        0x81 if buf.len() >= 3 && buf[2] >= 0x80 => (usize::from(buf[2]), 3),
        _ => return None,
    };
    let end = hdr.checked_add(len)?;
    (end <= buf.len()).then(|| (&buf[hdr..end], &buf[end..]))
}

/// A DER ECDSA signature `SEQUENCE { INTEGER r, INTEGER s }` as
/// `r ‖ s` (IEEE P1363), each `len` octets.
pub fn ecdsa_der_to_p1363(sig: &[u8], len: usize) -> Option<Vec<u8>> {
    let (seq, rest) = der_tlv(sig, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, seq) = der_tlv(seq, 0x02)?;
    let (s, seq) = der_tlv(seq, 0x02)?;
    if !seq.is_empty() {
        return None;
    }
    let mut out = int_to_fixed(r, len)?;
    out.extend_from_slice(&int_to_fixed(s, len)?);
    Some(out)
}

/// Verify `sig` over `msg` (the signed content, unhashed) made with
/// `alg` by `key`.
pub fn verify(alg: SigAlgorithm, key: &PubKey, msg: &[u8], sig: &[u8]) -> Result<(), SigError> {
    match (alg, *key) {
        (SigAlgorithm::Ed25519, PubKey::Ed25519(pk)) => {
            let mut tfm = alloc_sig("ed25519").map_err(|_| SigError::Unsupported)?;
            if pk.len() != 32 || sig.len() != 64 {
                return Err(SigError::Malformed);
            }
            tfm.set_pub_key(pk);
            tfm.verify_sync(msg, sig).map_err(|_| SigError::Invalid)
        }
        (SigAlgorithm::Ecdsa(hash), PubKey::Ec { curve, point }) => {
            let mut tfm = alloc_sig(curve.sig_name()).map_err(|_| SigError::Unsupported)?;
            let rs = ecdsa_der_to_p1363(sig, curve.order_len()).ok_or(SigError::Malformed)?;
            let mut digest = hash.digest(msg).map_err(|_| SigError::Unsupported)?;
            // FIPS 186-5 §6.4.2: the leftmost bits of the hash, as many
            // as the order has.
            digest.truncate(curve.order_len());
            tfm.set_pub_key(point);
            tfm.verify_sync(&digest, &rs).map_err(|_| SigError::Invalid)
        }
        (SigAlgorithm::RsaPkcs1Sha256, PubKey::Rsa { n, e }) => {
            let digest = rsa_digest(msg)?;
            pkcs1_v15_verify_sha256(n, e, sig, &digest)
                .then_some(())
                .ok_or(SigError::Invalid)
        }
        (SigAlgorithm::RsaPssSha256 { salt_len }, PubKey::Rsa { n, e }) => {
            let digest = rsa_digest(msg)?;
            pss_verify_sha256(n, e, sig, &digest, salt_len)
                .then_some(())
                .ok_or(SigError::Invalid)
        }
        _ => Err(SigError::Unsupported),
    }
}

fn rsa_digest(msg: &[u8]) -> Result<[u8; 32], SigError> {
    SuiteHash::Sha256
        .digest(msg)
        .ok()
        .and_then(|d| d.try_into().ok())
        .ok_or(SigError::Unsupported)
}
