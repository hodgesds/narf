// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/crypto/hash.h, include/crypto/sig.h,
// include/crypto/akcipher.h, crypto/ecdsa.c, crypto/ecdsa-p1363.c,
// crypto/ecdsa-x962.c, crypto/rsassa-pkcs1.c, crypto/rsa.c, crypto/mldsa.c,
// crypto/hkdf.c.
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
//!   `ed25519` over the whole message; `ecdsa-nist-p256` / `-p384` /
//!   `-p521` over the digest, the DER (X9.62) signature converted to
//!   `r ‖ s` (Linux `p1363(...)` form); RSASSA-PKCS1-v1_5 as
//!   `pkcs1(rsa,sha256|sha384|sha512)` over the digest. Linux has no
//!   RSASSA-PSS algorithm, so PSS runs RSAVP1 on the API's `rsa`
//!   akcipher and checks the EMSA-PSS encoding here (MGF1 and the
//!   hashes on the API too). RSA keys are DER `RSAPublicKey`, and the
//!   API takes the modulus sizes Linux's `rsa` does (512 … 4096 bits);
//!   another size is [`SigError::Unsupported`]. Pure ML-DSA (FIPS 204,
//!   empty context) is the API's `mldsa44` / `mldsa65` / `mldsa87`
//!   (Linux's names) over the whole message, for RFC 9881 certificates
//!   and the draft-ietf-tls-mldsa SignatureSchemes. A name the API
//!   cannot find fails closed the same way. A new scheme is one more
//!   [`SigAlgorithm`] arm and, for TLS, one more [`TLS_SCHEMES`] row.
//!
//! Every request runs to completion where it is made (`*_sync`): the
//! client runs in task context and holds no lock across a request, so an
//! offload implementation (which the API may select, as Linux's TLS
//! software path takes any implementation) is waited for in place.

use alloc::vec::Vec;

use narf_crypto::api::{alloc_akcipher, alloc_hash, alloc_sig, run_sync, CryptoError};
use narf_crypto::mldsa::ParamSet;
use zeroize::Zeroizing;

use crate::tls::{
    SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384, SIG_ECDSA_SECP521R1_SHA512,
    SIG_ED25519, SIG_MLDSA44, SIG_MLDSA65, SIG_MLDSA87, SIG_RSA_PKCS1_SHA256, SIG_RSA_PKCS1_SHA384,
    SIG_RSA_PKCS1_SHA512, SIG_RSA_PSS_RSAE_SHA256, SIG_RSA_PSS_RSAE_SHA384,
    SIG_RSA_PSS_RSAE_SHA512,
};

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

/// The hash of a signature algorithm (RFC 8446 §4.2.3; X.509 signature
/// algorithms, RFC 4055 / RFC 5758).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl SigHash {
    /// Output length in octets.
    pub fn digest_len(self) -> usize {
        match self {
            SigHash::Sha256 => 32,
            SigHash::Sha384 => 48,
            SigHash::Sha512 => 64,
        }
    }

    /// The API hash name.
    pub fn name(self) -> &'static str {
        match self {
            SigHash::Sha256 => "sha256",
            SigHash::Sha384 => "sha384",
            SigHash::Sha512 => "sha512",
        }
    }

    /// The API's RSASSA-PKCS1-v1_5 signature over this hash (Linux
    /// `pkcs1(rsa,<hash>)`, `crypto/rsassa-pkcs1.c`).
    fn pkcs1_name(self) -> &'static str {
        match self {
            SigHash::Sha256 => "pkcs1(rsa,sha256)",
            SigHash::Sha384 => "pkcs1(rsa,sha384)",
            SigHash::Sha512 => "pkcs1(rsa,sha512)",
        }
    }

    /// `Hash(data)`.
    pub fn digest(self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        alloc_hash(self.name())?.digest_sync(data)
    }
}

/// An elliptic curve of an ECDSA key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
    /// NIST P-521 (secp521r1).
    P521,
}

impl Curve {
    /// Length in octets of the group order (and of a field element):
    /// the size of `r` and `s`.
    pub fn order_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    /// The API signature name (Linux `ecdsa-nist-p256` / `-p384` /
    /// `-p521`).
    fn sig_name(self) -> &'static str {
        match self {
            Curve::P256 => "ecdsa-nist-p256",
            Curve::P384 => "ecdsa-nist-p384",
            Curve::P521 => "ecdsa-nist-p521",
        }
    }
}

/// A public key to verify with.
#[derive(Debug, Clone, Copy)]
pub enum PubKey<'a> {
    /// An RSA key: DER `RSAPublicKey` (RFC 8017 A.1.1), the form the
    /// API's `rsa` takes and an X.509 `rsaEncryption` key carries.
    Rsa(&'a [u8]),
    /// An uncompressed SEC1 point on `curve`.
    Ec { curve: Curve, point: &'a [u8] },
    /// An Ed25519 public key.
    Ed25519(&'a [u8]),
    /// An ML-DSA public key (FIPS 204 `pkEncode`) of parameter set
    /// `set`.
    MlDsa { set: ParamSet, key: &'a [u8] },
}

/// How a signature is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlgorithm {
    /// Ed25519 (RFC 8032) over the whole message.
    Ed25519,
    /// ECDSA with `hash`; the signature is DER `SEQUENCE { r, s }`.
    Ecdsa(SigHash),
    /// RSASSA-PKCS1-v1_5 with `hash` (RFC 8017 §8.2).
    RsaPkcs1(SigHash),
    /// RSASSA-PSS with `hash`, MGF1 over the same hash, and `salt_len`
    /// (RFC 8017 §8.1).
    RsaPss { hash: SigHash, salt_len: usize },
    /// Pure ML-DSA (FIPS 204 Algorithm 3) of the parameter set, over the
    /// whole message with an empty context (RFC 9881 §3,
    /// draft-ietf-tls-mldsa).
    MlDsa(ParamSet),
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
/// scheme. The `rsa_pkcs1_*` rows are for signatures in certificates.
pub const TLS_SCHEMES: &[(u16, SigAlgorithm, Option<Curve>)] = &[
    (SIG_ED25519, SigAlgorithm::Ed25519, None),
    (
        SIG_ECDSA_SECP256R1_SHA256,
        SigAlgorithm::Ecdsa(SigHash::Sha256),
        Some(Curve::P256),
    ),
    (
        SIG_ECDSA_SECP384R1_SHA384,
        SigAlgorithm::Ecdsa(SigHash::Sha384),
        Some(Curve::P384),
    ),
    (
        SIG_ECDSA_SECP521R1_SHA512,
        SigAlgorithm::Ecdsa(SigHash::Sha512),
        Some(Curve::P521),
    ),
    // RFC 8446 §4.2.3: the PSS salt is as long as the digest.
    (
        SIG_RSA_PSS_RSAE_SHA256,
        SigAlgorithm::RsaPss {
            hash: SigHash::Sha256,
            salt_len: 32,
        },
        None,
    ),
    (
        SIG_RSA_PSS_RSAE_SHA384,
        SigAlgorithm::RsaPss {
            hash: SigHash::Sha384,
            salt_len: 48,
        },
        None,
    ),
    (
        SIG_RSA_PSS_RSAE_SHA512,
        SigAlgorithm::RsaPss {
            hash: SigHash::Sha512,
            salt_len: 64,
        },
        None,
    ),
    (
        SIG_RSA_PKCS1_SHA256,
        SigAlgorithm::RsaPkcs1(SigHash::Sha256),
        None,
    ),
    (
        SIG_RSA_PKCS1_SHA384,
        SigAlgorithm::RsaPkcs1(SigHash::Sha384),
        None,
    ),
    (
        SIG_RSA_PKCS1_SHA512,
        SigAlgorithm::RsaPkcs1(SigHash::Sha512),
        None,
    ),
    (SIG_MLDSA44, SigAlgorithm::MlDsa(ParamSet::MlDsa44), None),
    (SIG_MLDSA65, SigAlgorithm::MlDsa(ParamSet::MlDsa65), None),
    (SIG_MLDSA87, SigAlgorithm::MlDsa(ParamSet::MlDsa87), None),
];

/// The algorithm of TLS SignatureScheme `scheme`, if it is one this
/// client verifies with a key of this kind.
pub fn tls_scheme(scheme: u16, key: &PubKey) -> Option<SigAlgorithm> {
    let &(_, alg, curve) = TLS_SCHEMES.iter().find(|(s, _, _)| *s == scheme)?;
    let fits = match (alg, key) {
        (SigAlgorithm::Ed25519, PubKey::Ed25519(_)) => true,
        (SigAlgorithm::Ecdsa(_), PubKey::Ec { curve: c, .. }) => curve == Some(*c),
        (SigAlgorithm::RsaPkcs1(_) | SigAlgorithm::RsaPss { .. }, PubKey::Rsa(_)) => true,
        // draft-ietf-tls-mldsa: the scheme names the key's parameter set.
        (SigAlgorithm::MlDsa(ps), PubKey::MlDsa { set, .. }) => ps == *set,
        _ => false,
    };
    fits.then_some(alg)
}

/// Whether the API can verify ECDSA on `curve`.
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
            // as the order has (the API applies bits2int to what is
            // left; a SHA-512 digest is shorter than P-521's order).
            digest.truncate(curve.order_len());
            tfm.set_pub_key(point);
            tfm.verify_sync(&digest, &rs).map_err(|_| SigError::Invalid)
        }
        (SigAlgorithm::RsaPkcs1(hash), PubKey::Rsa(der)) => {
            let mut tfm = alloc_sig(hash.pkcs1_name()).map_err(|_| SigError::Unsupported)?;
            let digest = hash.digest(msg).map_err(|_| SigError::Unsupported)?;
            tfm.set_pub_key(der);
            tfm.verify_sync(&digest, sig).map_err(rsa_err)
        }
        (SigAlgorithm::RsaPss { hash, salt_len }, PubKey::Rsa(der)) => {
            rsa_pss_verify(hash, der, msg, sig, salt_len)
        }
        (SigAlgorithm::MlDsa(ps), PubKey::MlDsa { set, key }) => {
            if ps != set || key.len() != ps.public_key_len() {
                return Err(SigError::Unsupported);
            }
            let mut tfm = alloc_sig(ps.linux_name()).map_err(|_| SigError::Unsupported)?;
            if sig.len() != ps.signature_len() {
                return Err(SigError::Malformed);
            }
            tfm.set_pub_key(key);
            // `verify` is the empty context: pure ML-DSA as RFC 9881
            // and the TLS draft specify.
            tfm.verify_sync(msg, sig).map_err(|_| SigError::Invalid)
        }
        _ => Err(SigError::Unsupported),
    }
}

/// An RSA request's error: a key the API's `rsa` does not take (a
/// modulus size outside Linux's `rsa_check_key_length` set, malformed
/// DER) is unsupported; anything else — a signature of the wrong
/// length or out of range, a mismatch — does not verify.
fn rsa_err(e: CryptoError) -> SigError {
    match e {
        CryptoError::BadKey | CryptoError::NotFound => SigError::Unsupported,
        _ => SigError::Invalid,
    }
}

/// MGF1 (RFC 8017 B.2.1) over the API's `hash`.
fn mgf1(hash: SigHash, seed: &[u8], len: usize) -> Result<Vec<u8>, SigError> {
    let tfm = alloc_hash(hash.name()).map_err(|_| SigError::Unsupported)?;
    let mut out = Vec::with_capacity(len + hash.digest_len());
    let mut input = Vec::with_capacity(seed.len() + 4);
    let mut counter = 0u32;
    while out.len() < len {
        input.clear();
        input.extend_from_slice(seed);
        input.extend_from_slice(&counter.to_be_bytes());
        let block = tfm.digest_sync(&input).map_err(|_| SigError::Unsupported)?;
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(len);
    Ok(out)
}

/// RSASSA-PSS verification (RFC 8017 §8.1.2). Linux 7.3 registers no
/// PSS signature algorithm, so the encoding check (EMSA-PSS-VERIFY,
/// §9.1.2) is done here, but RSAVP1 is the API's `rsa` (an offload
/// engine when one is registered) and every hash is the API's.
fn rsa_pss_verify(
    hash: SigHash,
    der: &[u8],
    msg: &[u8],
    sig: &[u8],
    salt_len: usize,
) -> Result<(), SigError> {
    let n = narf_crypto::rsa::parse_public_der(der)
        .map_err(|_| SigError::Unsupported)?
        .n;
    let k = n.len();
    // §8.1.2 step 1: the signature is exactly k octets.
    if n.is_empty() || sig.len() != k {
        return Err(SigError::Invalid);
    }
    let mut tfm = alloc_akcipher("rsa").map_err(|_| SigError::Unsupported)?;
    tfm.set_pub_key(der);
    let mut em = run_sync(tfm.encrypt(sig.to_vec())).map_err(rsa_err)?;
    // An engine may drop leading zeros or pad (as the API's templates
    // allow for): bring the result to exactly k octets.
    if em.len() > k {
        let extra = em.len() - k;
        if em[..extra].iter().any(|&b| b != 0) {
            return Err(SigError::Invalid);
        }
        em.drain(..extra);
    } else if em.len() < k {
        em.splice(0..0, core::iter::repeat_n(0u8, k - em.len()));
    }
    let mod_bits = 8 * k - n[0].leading_zeros() as usize;
    let m_hash = hash.digest(msg).map_err(|_| SigError::Unsupported)?;
    emsa_pss_verify(hash, &m_hash, &em, mod_bits - 1, salt_len)
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2) of `em_full` (k octets, the
/// RSAVP1 output) for `m_hash` with `emBits = em_bits`.
fn emsa_pss_verify(
    hash: SigHash,
    m_hash: &[u8],
    em_full: &[u8],
    em_bits: usize,
    salt_len: usize,
) -> Result<(), SigError> {
    let h_len = hash.digest_len();
    let em_len = em_bits.div_ceil(8);
    // Step 3; the encoded message is the last em_len octets, and any
    // octet before them (emLen < k when modBits ≡ 1 mod 8) is zero.
    if em_len < h_len + salt_len + 2 || em_full.len() < em_len {
        return Err(SigError::Invalid);
    }
    let (lead, em) = em_full.split_at(em_full.len() - em_len);
    if lead.iter().any(|&b| b != 0) {
        return Err(SigError::Invalid);
    }
    // Step 4.
    if em[em_len - 1] != 0xbc {
        return Err(SigError::Invalid);
    }
    // Steps 5–6: the leftmost 8·emLen − emBits bits of maskedDB are 0.
    let db_len = em_len - h_len - 1;
    let (masked_db, rest) = em.split_at(db_len);
    let h = &rest[..h_len];
    let top_bits = 8 * em_len - em_bits;
    if top_bits > 0 && masked_db[0] >> (8 - top_bits) != 0 {
        return Err(SigError::Invalid);
    }
    // Steps 7–9: DB = maskedDB ⊕ MGF(H), its leftmost bits cleared.
    let mask = mgf1(hash, h, db_len)?;
    let mut db: Vec<u8> = masked_db.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    if top_bits > 0 {
        db[0] &= 0xff >> top_bits;
    }
    // Step 10: DB = PS (zeros) ‖ 0x01 ‖ salt.
    let sep = db_len - salt_len - 1;
    if db[..sep].iter().any(|&b| b != 0) || db[sep] != 0x01 {
        return Err(SigError::Invalid);
    }
    // Steps 11–14: H' = Hash(0x00×8 ‖ mHash ‖ salt) must equal H.
    let mut m_prime = Vec::with_capacity(8 + h_len + salt_len);
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(m_hash);
    m_prime.extend_from_slice(&db[sep + 1..]);
    let h_prime = hash.digest(&m_prime).map_err(|_| SigError::Unsupported)?;
    if h_prime[..] == h[..] {
        Ok(())
    } else {
        Err(SigError::Invalid)
    }
}
