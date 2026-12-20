// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/asymmetric_keys/x509_cert_parser.c,
// crypto/asymmetric_keys/public_key.c, include/linux/oid_registry.h,
// crypto/mldsa.c.
// Linux kernel credits: see LICENSES.md.

//! X.509 certificate parsing and chain verification (RFC 5280).
//!
//! Minimal, purpose-built for TLS 1.3 server authentication (RFC 8446
//! §4.4.2): DER parsing of the fields the chain check needs, signature
//! verification, validity windows, and hostname matching.
//!
//! Supported signature algorithms (a chain needing anything else fails
//! closed with [`X509Error::UnsupportedAlgorithm`] or a failed
//! signature check). Every check and every digest goes through the
//! crypto API ([`crate::tls_crypto::verify`]), so an offload engine
//! registered for an algorithm is used for it:
//! - RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512 (RFC 8017 §8.2,
//!   RFC 4055 §5), via the API's `pkcs1(rsa,<hash>)`, the names Linux
//!   `public_key.c` builds for an X.509 RSA signature.
//! - RSASSA-PSS (RFC 4055 §3.1) with SHA-256, SHA-384 or SHA-512 and
//!   MGF1 over the same hash, salt length from the parameters: RSAVP1
//!   on the API's `rsa`, the PSS encoding checked in
//!   [`crate::tls_crypto`] (Linux has no PSS algorithm). Parameters
//!   that are absent (the SHA-1 defaults) or name another hash are
//!   unsupported.
//! - RSA keys must have a modulus size the API's `rsa` takes (Linux
//!   `rsa_check_key_length`: 512, 1024, 1536, 2048, 3072 or 4096
//!   bits); others fail as unsupported, as on Linux.
//! - ECDSA with SHA-256, SHA-384 or SHA-512 (RFC 5758 §3.2), keys on
//!   P-256, P-384 or P-521 (RFC 5480), via the API's `ecdsa-nist-p256` /
//!   `-p384` / `-p521`.
//! - Ed25519, via the API's `ed25519`.
//! - ML-DSA-44/65/87 (RFC 9881: `id-ml-dsa-44/65/87`,
//!   2.16.840.1.101.3.4.3.17/18/19, parameters absent), keys and
//!   signatures, pure ML-DSA over the tbsCertificate with an empty
//!   context, via the API's `mldsa44` / `mldsa65` / `mldsa87` — what
//!   Linux `x509_cert_parser.c` accepts. Parameters present (even NULL)
//!   or a key of the wrong length are malformed.
//!
//! Deliberately NOT supported: DSA, MD5/SHA-1, SHA-224, SHA-3. A
//! server chain using them is rejected, not silently accepted.
//! Self-consistent fixtures cannot mask a wrong constant here: the
//! chain unit tests verify against openssl-generated certs (see
//! `net/src/tls_fixtures/`) whose signatures openssl itself validates.
//!
//! References (public-only):
//! - RFC 5280 §4.1 — certificate structure, validity, extensions.
//! - RFC 5280 §4.2.1.6 / §4.2.1.9 — basicConstraints, subjectAltName.
//! - RFC 6125 §6.4 — hostname matching (single-label wildcard).
//! - RFC 4055 §3.1, §5 — RSASSA-PSS parameters, RSA signature OIDs.
//! - RFC 5480, RFC 5758 §3.2 — EC keys and ECDSA signature OIDs.
//! - RFC 9881 §2–§4 — ML-DSA algorithm identifiers, keys, signatures.
//! - RFC 8446 §4.4.2 — the TLS Certificate message and its chain.

use alloc::vec::Vec;

use narf_crypto::mldsa::ParamSet;

use crate::tls_crypto::SigHash;

/// Errors from parsing or chain verification. `InvalidSignature`,
/// `Expired`, `NotYetValid`, `UnknownIssuer`, `NotCa` and
/// `HostnameMismatch` are the ones a TLS client surfaces as
/// `bad_certificate` / `certificate_expired` / `unknown_ca` alerts
/// (RFC 8446 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Error {
    /// Truncated input (length exceeds the remaining bytes).
    Truncated,
    /// Well-formed DER was expected but the structure did not match.
    Malformed,
    /// A signature / public-key algorithm this module does not support.
    UnsupportedAlgorithm,
    /// A signature did not verify, or the signature value is malformed.
    InvalidSignature,
    /// `now` is after the certificate's `notAfter`.
    Expired,
    /// `now` is before the certificate's `notBefore`.
    NotYetValid,
    /// No issuer for the certificate was found in the chain or store.
    UnknownIssuer,
    /// An issuer in the chain is not a CA (`basicConstraints cA` false).
    NotCa,
    /// The leaf is a CA certificate and is not itself a trusted root.
    LeafIsCa,
    /// The chain has no certificates.
    EmptyChain,
    /// The chain walk exceeded the depth bound (cross-issued loop).
    ChainTooLong,
    /// The leaf does not match the expected hostname.
    HostnameMismatch,
}

/// A parsed X.509 certificate. All slices borrow the DER input.
#[derive(Debug, Clone)]
pub struct Certificate<'a> {
    /// The whole DER encoding (used for root pinning by byte equality).
    pub raw: &'a [u8],
    /// The raw `tbsCertificate` TLV (tag + length + content) — exactly
    /// the bytes a signature covers.
    pub tbs: &'a [u8],
    /// The signature value (BIT STRING contents, unused-bits byte
    /// stripped).
    pub signature: &'a [u8],
    /// The certificate's signature algorithm.
    pub signature_alg: SigAlg,
    /// The raw issuer `Name` TLV, for chaining by DER equality.
    pub issuer: &'a [u8],
    /// The raw subject `Name` TLV, for chaining by DER equality.
    pub subject: &'a [u8],
    /// `notBefore`, Unix seconds.
    pub not_before: u64,
    /// `notAfter`, Unix seconds.
    pub not_after: u64,
    /// The subject public key.
    pub spki: Spki<'a>,
    /// `basicConstraints cA` (absent extension means "not a CA").
    pub is_ca: bool,
    /// `subjectAltName` dNSName entries (IA5 bytes).
    pub san_dns: Vec<&'a [u8]>,
    /// The subject commonName, if any (string content bytes).
    pub cn: Option<&'a [u8]>,
}

/// The subject public key of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spki<'a> {
    /// RSA: modulus and public exponent, and the DER `RSAPublicKey`
    /// they were read from (the key the crypto API's `rsa` takes).
    Rsa {
        /// Modulus, big-endian, any leading zero stripped.
        n: &'a [u8],
        /// Public exponent.
        e: u32,
        /// The `RSAPublicKey` DER (the subjectPublicKey contents).
        der: &'a [u8],
    },
    /// ECDSA P-256: the uncompressed point (`0x04 || X || Y`, 65 bytes).
    EcP256 {
        /// Uncompressed point.
        point: &'a [u8],
    },
    /// ECDSA P-384 (secp384r1): the uncompressed point (97 bytes).
    EcP384 {
        /// Uncompressed point.
        point: &'a [u8],
    },
    /// ECDSA P-521 (secp521r1): the uncompressed point (133 bytes).
    EcP521 {
        /// Uncompressed point.
        point: &'a [u8],
    },
    /// Ed25519: the 32-byte public key.
    Ed25519 {
        /// Public key.
        point: &'a [u8],
    },
    /// ML-DSA (RFC 9881): the FIPS 204 public key of `set` (1312 /
    /// 1952 / 2592 bytes).
    MlDsa {
        /// The parameter set the key's OID names.
        set: ParamSet,
        /// The public key (`pkEncode`).
        key: &'a [u8],
    },
}

/// Signature algorithms this module verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    /// `sha256WithRSAEncryption` / `sha384WithRSAEncryption` /
    /// `sha512WithRSAEncryption` (1.2.840.113549.1.1.11 / .12 / .13).
    RsaPkcs1(SigHash),
    /// `RSASSA-PSS` (1.2.840.113549.1.1.10) with SHA-256/384/512, MGF1
    /// over the same hash.
    RsaPss {
        /// The message and MGF1 hash.
        hash: SigHash,
        /// Salt length from the algorithm parameters.
        salt_len: usize,
    },
    /// `ecdsa-with-SHA256` / `-SHA384` / `-SHA512`
    /// (1.2.840.10045.4.3.2 / .3 / .4), with a key on any supported
    /// curve.
    Ecdsa(SigHash),
    /// Ed25519 (1.3.101.112).
    Ed25519,
    /// `id-ml-dsa-44` / `-65` / `-87` (2.16.840.1.101.3.4.3.17 / .18 /
    /// .19): pure ML-DSA of that parameter set.
    MlDsa(ParamSet),
    /// Anything else — rejected, never verified.
    Unsupported,
}

// ─── DER ────────────────────────────────────────────────────────────────────

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTCTIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_CONTEXT_0: u8 = 0xa0;
const TAG_CONTEXT_1: u8 = 0xa1;
const TAG_CONTEXT_2: u8 = 0xa2;
const TAG_CONTEXT_3: u8 = 0xa3;
const TAG_DNS_NAME: u8 = 0x82;

/// A cursor over DER bytes.
struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn read_byte(&mut self) -> Result<u8, X509Error> {
        if self.pos >= self.buf.len() {
            return Err(X509Error::Truncated);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_len(&mut self) -> Result<usize, X509Error> {
        let b = self.read_byte()?;
        if b & 0x80 == 0 {
            return Ok(b as usize);
        }
        let n = (b & 0x7f) as usize;
        // Indefinite length (0x80) is forbidden in DER; lengths over
        // 64 KiB cannot occur in a certificate we accept.
        if n == 0 || n > 2 {
            return Err(X509Error::Malformed);
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | self.read_byte()? as usize;
        }
        Ok(len)
    }

    /// Read one TLV, returning (tag, content). The raw TLV span is
    /// `&buf[start..self.pos]`; callers that need it (tbsCertificate,
    /// issuer/subject Name) record `pos` before the call.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), X509Error> {
        let tag = self.read_byte()?;
        let len = self.read_len()?;
        if len > self.remaining() {
            return Err(X509Error::Truncated);
        }
        let content = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, content))
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], X509Error> {
        let (t, c) = self.read_tlv()?;
        if t != tag {
            return Err(X509Error::Malformed);
        }
        Ok(c)
    }

    fn expect_sequence(&mut self) -> Result<Der<'a>, X509Error> {
        Ok(Der::new(self.expect(TAG_SEQUENCE)?))
    }

    /// Skip one TLV of any tag.
    fn skip(&mut self) -> Result<(), X509Error> {
        let _ = self.read_tlv()?;
        Ok(())
    }

    fn at_end(&self) -> bool {
        self.pos == self.buf.len()
    }
}

// OID contents (tag and length stripped) for the algorithms and
// extensions this module recognises.
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_SECP521R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// The ML-DSA parameter set an `id-ml-dsa-*` OID names.
fn mldsa_set(oid: &[u8]) -> Option<ParamSet> {
    match oid {
        OID_ML_DSA_44 => Some(ParamSet::MlDsa44),
        OID_ML_DSA_65 => Some(ParamSet::MlDsa65),
        OID_ML_DSA_87 => Some(ParamSet::MlDsa87),
        _ => None,
    }
}

/// The parameters of an AlgorithmIdentifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Params<'a> {
    /// No parameters element.
    Absent,
    /// An ASN.1 NULL.
    Null,
    /// Any other element: (tag, content).
    Other(u8, &'a [u8]),
}

impl Params<'_> {
    /// Absent or NULL: what a hash or an RSA PKCS#1 OID carries.
    fn absent_or_null(self) -> bool {
        matches!(self, Params::Absent | Params::Null)
    }
}

/// Parse an AlgorithmIdentifier SEQUENCE's content into (OID,
/// parameters). Anything after the parameters is malformed.
fn parse_alg_id(content: &[u8]) -> Result<(&[u8], Params<'_>), X509Error> {
    let mut d = Der::new(content);
    let oid = d.expect(TAG_OID)?;
    let params = if d.at_end() {
        Params::Absent
    } else {
        match d.read_tlv()? {
            (TAG_NULL, []) => Params::Null,
            (TAG_NULL, _) => return Err(X509Error::Malformed),
            (tag, c) => Params::Other(tag, c),
        }
    };
    if !d.at_end() {
        return Err(X509Error::Malformed);
    }
    Ok((oid, params))
}

/// The hash of a `HashAlgorithm` AlgorithmIdentifier TLV (SHA-256 /
/// SHA-384 / SHA-512, parameters NULL or absent, RFC 4055 §2.1).
fn hash_alg(tlv: &[u8]) -> Option<SigHash> {
    let mut d = Der::new(tlv);
    let alg = d.expect_sequence().ok()?;
    if !d.at_end() {
        return None;
    }
    let (oid, params) = parse_alg_id(alg.buf).ok()?;
    if !params.absent_or_null() {
        return None;
    }
    match oid {
        OID_SHA256 => Some(SigHash::Sha256),
        OID_SHA384 => Some(SigHash::Sha384),
        OID_SHA512 => Some(SigHash::Sha512),
        _ => None,
    }
}

/// One `[n] EXPLICIT INTEGER` of the RSASSA-PSS parameters as u32.
fn explicit_u32(content: &[u8]) -> Option<u32> {
    let mut d = Der::new(content);
    let v = int_to_u32(d.expect(TAG_INTEGER).ok()?)?;
    d.at_end().then_some(v)
}

/// The hash and salt length of RSASSA-PSS parameters (RFC 4055 §3.1):
/// `SEQUENCE { [0] hashAlgorithm, [1] maskGenAlgorithm, [2]
/// saltLength, [3] trailerField }`, each defaulted when absent. Only
/// SHA-256/384/512 with MGF1 over the same hash and the trailer 1 are
/// accepted; the defaults are SHA-1, so absent parameters (which RFC
/// 4055 forbids for a signature anyway) or a missing hash or mask
/// generation function are unsupported (`None`).
fn pss_params(params: Params<'_>) -> Option<(SigHash, usize)> {
    let Params::Other(TAG_SEQUENCE, params) = params else {
        return None;
    };
    let mut d = Der::new(params);
    let (mut hash, mut mgf_hash, mut salt_len) = (None, None, 20u32);
    let mut last = 0u8;
    while !d.at_end() {
        let (tag, content) = d.read_tlv().ok()?;
        // Fields are in order, each at most once.
        if tag <= last {
            return None;
        }
        last = tag;
        match tag {
            TAG_CONTEXT_0 => hash = Some(hash_alg(content)?),
            TAG_CONTEXT_1 => {
                // MaskGenAlgorithm: SEQUENCE { id-mgf1, HashAlgorithm }.
                let mut m = Der::new(content);
                let mut alg = m.expect_sequence().ok()?;
                if !m.at_end() || alg.expect(TAG_OID).ok()? != OID_MGF1 {
                    return None;
                }
                let start = alg.pos;
                alg.skip().ok()?;
                if !alg.at_end() {
                    return None;
                }
                mgf_hash = Some(hash_alg(&alg.buf[start..])?);
            }
            TAG_CONTEXT_2 => salt_len = explicit_u32(content)?,
            TAG_CONTEXT_3 => {
                if explicit_u32(content)? != 1 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let hash = hash?;
    (mgf_hash? == hash).then_some((hash, salt_len as usize))
}

/// A DER INTEGER's value as u32, or `None` when it does not fit / is
/// negative. A leading 0x00 (sign padding) is stripped.
fn int_to_u32(bytes: &[u8]) -> Option<u32> {
    let mut b = bytes;
    while !b.is_empty() && b[0] == 0 {
        b = &b[1..];
    }
    if b.is_empty() || b.len() > 4 {
        return None;
    }
    let mut v: u32 = 0;
    for &x in b {
        v = (v << 8) | x as u32;
    }
    Some(v)
}

/// A DER INTEGER's value as big-endian bytes with sign padding
/// stripped.
fn int_bytes(bytes: &[u8]) -> &[u8] {
    let mut b = bytes;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

/// Days from civil date (Howard Hinnant's algorithm), days since
/// 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse a UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime
/// (`YYYYMMDDHHMMSSZ`) into Unix seconds. RFC 5280 §4.1.2.5.1: UTCTime
/// years 00–49 are 20YY, 50–99 are 19YY.
fn parse_time(tag: u8, content: &[u8]) -> Result<u64, X509Error> {
    let digits = |b: u8| -> Result<u32, X509Error> {
        if !b.is_ascii_digit() {
            return Err(X509Error::Malformed);
        }
        Ok((b - b'0') as u32)
    };
    let (year, rest): (i64, &[u8]) = match tag {
        TAG_UTCTIME => {
            if content.len() != 13 || content[12] != b'Z' {
                return Err(X509Error::Malformed);
            }
            let yy = digits(content[0])? * 10 + digits(content[1])?;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy } as i64;
            (year, &content[2..12])
        }
        TAG_GENERALIZED_TIME => {
            if content.len() != 15 || content[14] != b'Z' {
                return Err(X509Error::Malformed);
            }
            let mut year: i64 = 0;
            for &b in &content[0..4] {
                year = year * 10 + digits(b)? as i64;
            }
            (year, &content[4..14])
        }
        _ => return Err(X509Error::Malformed),
    };
    let num =
        |i: usize| -> Result<u32, X509Error> { Ok(digits(rest[i])? * 10 + digits(rest[i + 1])?) };
    let month = num(0)?;
    let day = num(2)?;
    let hour = num(4)?;
    let min = num(6)?;
    let sec = num(8)?;
    if !(1..=12).contains(&month) || day == 0 || day > 31 || hour > 23 || min > 59 || sec > 60 {
        return Err(X509Error::Malformed);
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour as i64 * 3_600 + min as i64 * 60 + sec as i64;
    if secs < 0 {
        return Err(X509Error::Malformed);
    }
    Ok(secs as u64)
}

/// Parse the subjectPublicKeyInfo SEQUENCE content.
fn parse_spki(content: &[u8]) -> Result<Spki<'_>, X509Error> {
    let mut d = Der::new(content);
    let alg = d.expect_sequence()?;
    let (oid, params) = parse_alg_id(alg.buf)?;
    let key_bits = d.expect(TAG_BIT_STRING)?;
    if key_bits.is_empty() || key_bits[0] != 0 {
        return Err(X509Error::Malformed);
    }
    let key = &key_bits[1..];
    match oid {
        OID_RSA_ENCRYPTION => {
            let mut kd = Der::new(key);
            let mut seq = kd.expect_sequence()?;
            let n = int_bytes(seq.expect(TAG_INTEGER)?);
            let e = int_to_u32(seq.expect(TAG_INTEGER)?).ok_or(X509Error::Malformed)?;
            if n.is_empty() || e == 0 || !seq.at_end() || !kd.at_end() {
                return Err(X509Error::Malformed);
            }
            Ok(Spki::Rsa { n, e, der: key })
        }
        OID_EC_PUBLIC_KEY => {
            let Params::Other(TAG_OID, curve) = params else {
                return Err(X509Error::UnsupportedAlgorithm);
            };
            let len = match curve {
                OID_PRIME256V1 => 65,
                OID_SECP384R1 => 97,
                OID_SECP521R1 => 133,
                _ => return Err(X509Error::UnsupportedAlgorithm),
            };
            if key.len() != len || key[0] != 0x04 {
                return Err(X509Error::Malformed);
            }
            Ok(match len {
                65 => Spki::EcP256 { point: key },
                97 => Spki::EcP384 { point: key },
                _ => Spki::EcP521 { point: key },
            })
        }
        OID_ED25519 => {
            if key.len() != 32 {
                return Err(X509Error::Malformed);
            }
            Ok(Spki::Ed25519 { point: key })
        }
        _ => match mldsa_set(oid) {
            // RFC 9881 §4: parameters absent; the BIT STRING holds the
            // raw public key, whose length the set fixes.
            Some(set) if params == Params::Absent && key.len() == set.public_key_len() => {
                Ok(Spki::MlDsa { set, key })
            }
            Some(_) => Err(X509Error::Malformed),
            None => Err(X509Error::UnsupportedAlgorithm),
        },
    }
}

/// Parse the extensions `[3] EXPLICIT SEQUENCE OF Extension`, filling
/// in `is_ca` and `san_dns` on the certificate under construction.
fn parse_extensions<'a>(
    content: &'a [u8],
    is_ca: &mut bool,
    san_dns: &mut Vec<&'a [u8]>,
) -> Result<(), X509Error> {
    // content is the [3] value: a SEQUENCE of extensions.
    let mut d = Der::new(content);
    let mut exts = d.expect_sequence()?;
    while !exts.at_end() {
        let mut e = exts.expect_sequence()?;
        let oid = e.expect(TAG_OID)?;
        // Optional BOOLEAN critical.
        let value_tag;
        let value;
        let (t, c) = e.read_tlv()?;
        if t == TAG_BOOLEAN {
            let (t2, c2) = e.read_tlv()?;
            value_tag = t2;
            value = c2;
        } else {
            value_tag = t;
            value = c;
        }
        if value_tag != TAG_OCTET_STRING {
            return Err(X509Error::Malformed);
        }
        if oid == OID_BASIC_CONSTRAINTS {
            let mut v = Der::new(value);
            let mut b = v.expect_sequence()?;
            if !b.at_end() {
                let (t, c) = b.read_tlv()?;
                if t == TAG_BOOLEAN && !c.is_empty() && c[0] != 0 {
                    *is_ca = true;
                }
            }
        } else if oid == OID_SUBJECT_ALT_NAME {
            let mut v = Der::new(value);
            let mut n = v.expect_sequence()?;
            while !n.at_end() {
                let (t, c) = n.read_tlv()?;
                if t == TAG_DNS_NAME {
                    san_dns.push(c);
                }
            }
        }
        // All other extensions are ignored.
    }
    Ok(())
}

/// Find the commonName in a subject Name: RDNSequence is a SEQUENCE of
/// SETs of SEQUENCEs { OID, value }.
fn find_cn(name: &[u8]) -> Option<&[u8]> {
    let mut d = Der::new(name);
    let mut rdns = d.expect_sequence().ok()?;
    while !rdns.at_end() {
        let set = rdns.expect(TAG_SET).ok()?;
        let mut atvs = Der::new(set);
        while !atvs.at_end() {
            let mut a = atvs.expect_sequence().ok()?;
            let oid = a.expect(TAG_OID).ok()?;
            let (tag, value) = a.read_tlv().ok()?;
            if oid == OID_COMMON_NAME
                && (tag == TAG_UTF8_STRING || tag == TAG_PRINTABLE_STRING || tag == TAG_IA5_STRING)
            {
                return Some(value);
            }
        }
    }
    None
}

/// Parse one DER certificate.
pub fn parse_certificate(der: &[u8]) -> Result<Certificate<'_>, X509Error> {
    let mut d = Der::new(der);
    let cert = d.expect(TAG_SEQUENCE)?;
    if !d.at_end() {
        return Err(X509Error::Malformed);
    }
    let mut c = Der::new(cert);

    // tbsCertificate — record the raw TLV span: the signature covers
    // exactly these bytes.
    let tbs_start = c.pos;
    let (tbs_tag, tbs_content) = c.read_tlv()?;
    let tbs = &cert[tbs_start..c.pos];
    if tbs_tag != TAG_SEQUENCE {
        return Err(X509Error::Malformed);
    }
    let mut t = Der::new(tbs_content);

    // Optional [0] EXPLICIT version.
    if !t.at_end() {
        let save = t.pos;
        if let Ok((tag, _)) = t.read_tlv() {
            if tag != TAG_CONTEXT_0 {
                t.pos = save;
            }
        } else {
            return Err(X509Error::Malformed);
        }
    }
    t.skip()?; // serialNumber
    let sig_alg_seq = t.expect_sequence()?;
    let (sig_oid, sig_params) = parse_alg_id(sig_alg_seq.buf)?;
    let signature_alg = match sig_oid {
        OID_SHA256_WITH_RSA => SigAlg::RsaPkcs1(SigHash::Sha256),
        OID_SHA384_WITH_RSA => SigAlg::RsaPkcs1(SigHash::Sha384),
        OID_SHA512_WITH_RSA => SigAlg::RsaPkcs1(SigHash::Sha512),
        OID_RSASSA_PSS => match pss_params(sig_params) {
            Some((hash, salt_len)) => SigAlg::RsaPss { hash, salt_len },
            None => SigAlg::Unsupported,
        },
        OID_ECDSA_WITH_SHA256 => SigAlg::Ecdsa(SigHash::Sha256),
        OID_ECDSA_WITH_SHA384 => SigAlg::Ecdsa(SigHash::Sha384),
        OID_ECDSA_WITH_SHA512 => SigAlg::Ecdsa(SigHash::Sha512),
        OID_ED25519 => SigAlg::Ed25519,
        // RFC 9881 §3: parameters MUST be absent.
        _ => match mldsa_set(sig_oid) {
            Some(_) if sig_params != Params::Absent => return Err(X509Error::Malformed),
            Some(set) => SigAlg::MlDsa(set),
            None => SigAlg::Unsupported,
        },
    };
    let issuer_start = t.pos;
    let _ = t.read_tlv()?; // issuer Name
    let issuer = &tbs_content[issuer_start..t.pos];
    // Validity.
    let mut v = t.expect_sequence()?;
    let (t1_tag, t1) = v.read_tlv()?;
    let not_before = parse_time(t1_tag, t1)?;
    let (t2_tag, t2) = v.read_tlv()?;
    let not_after = parse_time(t2_tag, t2)?;
    let subject_start = t.pos;
    let _ = t.read_tlv()?; // subject Name
    let subject = &tbs_content[subject_start..t.pos];
    let spki_seq = t.expect_sequence()?;
    let spki = parse_spki(spki_seq.buf)?;

    // Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions.
    let mut is_ca = false;
    let mut san_dns: Vec<&[u8]> = Vec::new();
    while !t.at_end() {
        let (tag, content) = t.read_tlv()?;
        match tag {
            TAG_CONTEXT_3 => parse_extensions(content, &mut is_ca, &mut san_dns)?,
            TAG_CONTEXT_0 | TAG_CONTEXT_2 => {}
            _ => return Err(X509Error::Malformed),
        }
    }

    // Outer signatureAlgorithm must match the one inside tbs (RFC 5280
    // §4.1.1.2); a mismatch means the cert is malformed.
    let outer_alg = c.expect_sequence()?;
    let (outer_oid, outer_params) = parse_alg_id(outer_alg.buf)?;
    if outer_oid != sig_oid {
        return Err(X509Error::Malformed);
    }
    if matches!(signature_alg, SigAlg::MlDsa(_)) && outer_params != Params::Absent {
        return Err(X509Error::Malformed);
    }
    let sig_bits = c.expect(TAG_BIT_STRING)?;
    if sig_bits.is_empty() || sig_bits[0] != 0 {
        return Err(X509Error::Malformed);
    }
    let signature = &sig_bits[1..];

    let cn = find_cn(subject);

    Ok(Certificate {
        raw: der,
        tbs,
        signature,
        signature_alg,
        issuer,
        subject,
        not_before,
        not_after,
        spki,
        is_ca,
        san_dns,
        cn,
    })
}

// ─── Signatures ─────────────────────────────────────────────────────────────

/// Verify `subject`'s signature with `issuer`'s public key. Returns
/// `false` for unsupported algorithms, malformed signatures and key
/// mismatches alike — the caller maps all of these to
/// `bad_certificate`.
pub fn verify_cert_signature(issuer: &Certificate, subject: &Certificate) -> bool {
    use crate::tls_crypto::{verify, SigAlgorithm};
    let alg = match subject.signature_alg {
        SigAlg::RsaPkcs1(hash) => SigAlgorithm::RsaPkcs1(hash),
        SigAlg::RsaPss { hash, salt_len } => SigAlgorithm::RsaPss { hash, salt_len },
        SigAlg::Ecdsa(hash) => SigAlgorithm::Ecdsa(hash),
        SigAlg::Ed25519 => SigAlgorithm::Ed25519,
        SigAlg::MlDsa(set) => SigAlgorithm::MlDsa(set),
        SigAlg::Unsupported => return false,
    };
    verify(alg, &issuer.spki.key(), subject.tbs, subject.signature).is_ok()
}

impl Spki<'_> {
    /// The key for [`crate::tls_crypto::verify`].
    pub(crate) fn key(&self) -> crate::tls_crypto::PubKey<'_> {
        use crate::tls_crypto::{Curve, PubKey};
        match *self {
            Spki::Rsa { der, .. } => PubKey::Rsa(der),
            Spki::EcP256 { point } => PubKey::Ec {
                curve: Curve::P256,
                point,
            },
            Spki::EcP384 { point } => PubKey::Ec {
                curve: Curve::P384,
                point,
            },
            Spki::EcP521 { point } => PubKey::Ec {
                curve: Curve::P521,
                point,
            },
            Spki::Ed25519 { point } => PubKey::Ed25519(point),
            Spki::MlDsa { set, key } => PubKey::MlDsa { set, key },
        }
    }
}

// ─── Chain verification ─────────────────────────────────────────────────────

/// Check a certificate's validity window against `now` (Unix seconds).
fn check_validity(cert: &Certificate, now: u64) -> Result<(), X509Error> {
    if now < cert.not_before {
        return Err(X509Error::NotYetValid);
    }
    if now > cert.not_after {
        return Err(X509Error::Expired);
    }
    Ok(())
}

/// Case-insensitive DNS-name match; a `*.` prefix matches exactly one
/// left-hand label (RFC 6125 §6.4.3). Patterns and hosts are ASCII
/// (dNSName is IA5; IDNA hosts are out of scope).
fn dns_matches(pattern: &[u8], host: &str) -> bool {
    let host_b = host.as_bytes();
    if pattern.len() == host_b.len() && pattern.eq_ignore_ascii_case(host_b) {
        return true;
    }
    if pattern.len() > 2 && pattern[0] == b'*' && pattern[1] == b'.' {
        let suffix = &pattern[1..];
        if host_b.len() > suffix.len()
            && host_b[host_b.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            let left = &host_b[..host_b.len() - suffix.len()];
            if !left.is_empty() && !left.contains(&b'.') {
                return true;
            }
        }
    }
    false
}

/// Hostname check against the leaf: SAN dNSNames win when present;
/// otherwise the subject CN is used (RFC 6125 §6.4.4 fallback).
fn verify_hostname(leaf: &Certificate, hostname: &str) -> Result<(), X509Error> {
    if !leaf.san_dns.is_empty() {
        for san in &leaf.san_dns {
            if dns_matches(san, hostname) {
                return Ok(());
            }
        }
        return Err(X509Error::HostnameMismatch);
    }
    match leaf.cn {
        Some(cn) if dns_matches(cn, hostname) => Ok(()),
        _ => Err(X509Error::HostnameMismatch),
    }
}

/// A trust store: a set of DER root certificates, provisioned at
/// runtime. The store starts empty; callers add roots via
/// [`RootStore::add_root_der`], or provision the baked-in Mozilla
/// roots with [`ProvisionedRoots::baked`] (#1802). Fixtures build a
/// store from a baked-in test CA.
#[derive(Debug, Default)]
pub struct RootStore<'a> {
    roots: Vec<Certificate<'a>>,
}

impl<'a> RootStore<'a> {
    /// An empty store, trusting nothing.
    pub fn new() -> Self {
        Self { roots: Vec::new() }
    }

    /// Add a DER root certificate to the store. The certificate must
    /// parse; its DER bytes must outlive the store. Any parseable
    /// certificate may be pinned — the pin itself is the trust
    /// decision (this is what lets a self-signed server certificate,
    /// such as the RFC 8448 test cert with `CA:FALSE`, serve as a
    /// trust anchor). The `CA` bit is still enforced where it matters:
    /// [`RootStore::verify_chain`] rejects a parent that is not a CA,
    /// so a pinned non-CA certificate can authenticate only itself
    /// as a leaf, never as an issuer.
    pub fn add_root_der(&mut self, der: &'a [u8]) -> Result<(), X509Error> {
        let cert = parse_certificate(der)?;
        self.roots.push(cert);
        Ok(())
    }

    /// Number of roots currently pinned.
    pub fn root_count(&self) -> usize {
        self.roots.len()
    }

    /// Verify a certificate chain ending at a trusted root.
    ///
    /// `chain[0]` is the leaf; the remaining entries are intermediates
    /// in any order. Each certificate's signature must verify with its
    /// issuer's key, every issuer must be a CA, every certificate must
    /// be within its validity window at `now`, and the chain must
    /// terminate at a self-signed certificate present in the store.
    /// When `hostname` is `Some`, the leaf must match it.
    pub fn verify_chain(
        &self,
        chain: &[Certificate],
        hostname: Option<&str>,
        now_unix: u64,
    ) -> Result<(), X509Error> {
        if chain.is_empty() {
            return Err(X509Error::EmptyChain);
        }
        let leaf = &chain[0];
        // A CA certificate presented as the leaf is a misissuance —
        // unless the leaf IS a pinned root (a trust-store pin overrides
        // the shape check).
        let leaf_is_root = self.roots.iter().any(|r| r.raw == leaf.raw);
        if leaf.is_ca && !leaf_is_root {
            return Err(X509Error::LeafIsCa);
        }
        for cert in chain {
            check_validity(cert, now_unix)?;
        }
        if let Some(host) = hostname {
            verify_hostname(leaf, host)?;
        }

        let mut current = leaf;
        for _ in 0..8 {
            // A self-signed certificate terminates the chain — but
            // only at a pinned root. This is how a pinned
            // self-signed leaf authenticates (e.g. the RFC 8448
            // test cert, whose CA bit is FALSE): the pin is the
            // trust decision, and the CA bit is irrelevant because
            // the cert issues nothing — it IS the endpoint. A
            // self-signed cert that is not pinned is untrusted.
            if current.subject == current.issuer {
                if self.roots.iter().any(|r| r.raw == current.raw) {
                    if !verify_cert_signature(current, current) {
                        return Err(X509Error::InvalidSignature);
                    }
                    return Ok(());
                }
                return Err(X509Error::UnknownIssuer);
            }
            // Find the parent: any chain entry whose subject matches
            // the current issuer, else a store root.
            let parent: &Certificate = match chain.iter().find(|c| c.subject == current.issuer) {
                Some(p) => p,
                None => match self.roots.iter().find(|r| r.subject == current.issuer) {
                    Some(r) => r,
                    None => return Err(X509Error::UnknownIssuer),
                },
            };
            if !parent.is_ca {
                return Err(X509Error::NotCa);
            }
            check_validity(parent, now_unix)?;
            if !verify_cert_signature(parent, current) {
                return Err(X509Error::InvalidSignature);
            }
            current = parent;
        }
        Err(X509Error::ChainTooLong)
    }
}

/// Decode a PEM certificate bundle (the Mozilla `certdata`-style
/// store-file format, RFC 7468) into owned DER certificates (#1802).
///
/// Every `-----BEGIN CERTIFICATE-----` block must decode cleanly:
/// a malformed base64 body, a missing END line, or a bundle with no
/// certificate blocks at all fails closed with
/// [`X509Error::Malformed`] rather than silently provisioning a
/// partial trust store. Text outside blocks (comments, bag
/// attributes) is ignored, as in OpenSSL's bundle reader.
///
/// The caller owns the returned DER bytes and must keep them alive
/// for the store's lifetime, pinning each with
/// [`RootStore::add_root_der`] — the same ownership contract as a
/// single provisioned root.
pub fn decode_pem_bundle(pem: &[u8]) -> Result<Vec<Vec<u8>>, X509Error> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = find_subslice(rest, BEGIN) {
        let body = &rest[start + BEGIN.len()..];
        let Some(end) = find_subslice(body, END) else {
            return Err(X509Error::Malformed);
        };
        out.push(decode_base64(&body[..end])?);
        rest = &body[end + END.len()..];
    }
    if out.is_empty() {
        return Err(X509Error::Malformed);
    }
    Ok(out)
}

/// A provisioned production root store (#1802): the owned DER
/// certificates decoded from a PEM bundle (Mozilla roots, an
/// enterprise CA file), held for the process lifetime so callers
/// can build a borrowing [`RootStore`] per connection without
/// leaking or hand-managing DER lifetimes — the ownership
/// contract `decode_pem_bundle` left to every caller.
///
/// Construction is fail-closed and all-or-nothing: a malformed
/// bundle, or any certificate that does not parse, provisions
/// nothing. A partial trust store is worse than none: it would
/// verify some chains and mysteriously refuse others.
#[derive(Debug)]
pub struct ProvisionedRoots {
    ders: Vec<Vec<u8>>,
}

/// The baked-in Mozilla root bundle (#1802): the NSS root
/// programme as distributed by Debian/Ubuntu `ca-certificates`
/// 20260816ubuntu0.24.04.2, imported 2026-12-20. Trust roots are
/// source — committed under normal review and refreshed by
/// re-import, never fetched at runtime (there is no in-kernel
/// HTTP fetch). Three SHA-1-self-signed roots are excluded at
/// import because this module deliberately rejects SHA-1; see
/// the bundle header for provenance and the excluded names.
pub const BAKED_ROOTS_PEM: &[u8] = include_bytes!("tls_roots/mozilla-roots.pem");

impl ProvisionedRoots {
    /// Provision the baked-in Mozilla roots ([`BAKED_ROOTS_PEM`]).
    /// Same fail-closed contract as [`Self::from_pem_bundle`]: a
    /// malformed baked bundle provisions nothing, so a bad
    /// re-import is caught by the first caller (and by the
    /// `smoke_baked_roots` kernel test) rather than silently
    /// trusting a partial store. Pair with
    /// [`Self::store_at`] so roots outside their validity window
    /// at connection time are not pinned.
    pub fn baked() -> Result<Self, X509Error> {
        Self::from_pem_bundle(BAKED_ROOTS_PEM)
    }

    /// Provision from a PEM bundle. Every block must decode and
    /// parse as a certificate.
    pub fn from_pem_bundle(pem: &[u8]) -> Result<Self, X509Error> {
        let ders = decode_pem_bundle(pem)?;
        for der in &ders {
            parse_certificate(der)?;
        }
        Ok(Self { ders })
    }

    /// Provision from several PEM bundles — the store-directory
    /// shape (`/etc/ssl/certs/*.pem`, one file per root or per
    /// bundle) a production caller loading a system store
    /// actually has. Same fail-closed, all-or-nothing contract
    /// as [`Self::from_pem_bundle`]: any malformed bundle or
    /// non-certificate block provisions nothing. Identical DER
    /// roots appearing in more than one bundle are provisioned
    /// once (distro stores routinely overlap), so `root_count`
    /// is the distinct-root count. An empty bundle list is an
    /// error, not an empty store.
    pub fn from_pem_bundles(bundles: &[&[u8]]) -> Result<Self, X509Error> {
        if bundles.is_empty() {
            return Err(X509Error::Malformed);
        }
        let mut ders: Vec<Vec<u8>> = Vec::new();
        for bundle in bundles {
            for der in decode_pem_bundle(bundle)? {
                parse_certificate(&der)?;
                if !ders.contains(&der) {
                    ders.push(der);
                }
            }
        }
        Ok(Self { ders })
    }

    /// Number of provisioned roots.
    pub fn root_count(&self) -> usize {
        self.ders.len()
    }

    /// Build a [`RootStore`] borrowing this provisioned set.
    /// Infallible in practice (construction already parsed every
    /// certificate); the `Result` keeps the parse contract in one
    /// place rather than unwrapping.
    pub fn store(&self) -> Result<RootStore<'_>, X509Error> {
        let mut store = RootStore::new();
        for der in &self.ders {
            store.add_root_der(der)?;
        }
        Ok(store)
    }

    /// Build a [`RootStore`] of only the roots valid at
    /// `now_unix` (#1802). A provisioned bundle is long-lived —
    /// baked or store-directory roots outlive individual CA
    /// windows — and pinning an expired root buys nothing: chain
    /// verification rejects it, but its presence masks a bundle
    /// that has silently rotted to zero usable anchors. Filtering
    /// at store construction makes that visible: zero valid roots
    /// fails closed with [`X509Error::Expired`] instead of
    /// handing back a store that can never verify.
    pub fn store_at(&self, now_unix: u64) -> Result<RootStore<'_>, X509Error> {
        let mut store = RootStore::new();
        for der in &self.ders {
            let cert = parse_certificate(der)?;
            if check_validity(&cert, now_unix).is_ok() {
                store.add_root_der(der)?;
            }
        }
        if store.root_count() == 0 {
            return Err(X509Error::Expired);
        }
        Ok(store)
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Strict RFC 4648 base64: whitespace ignored, padding only as the
/// final one or two characters, anything else is malformed.
fn decode_base64(input: &[u8]) -> Result<Vec<u8>, X509Error> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    let mut padding = 0usize;
    for &byte in input {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            padding += 1;
            if padding > 2 {
                return Err(X509Error::Malformed);
            }
            continue;
        }
        if padding != 0 {
            return Err(X509Error::Malformed);
        }
        let Some(v) = value(byte) else {
            return Err(X509Error::Malformed);
        };
        acc = (acc << 6) | v;
        acc_bits += 6;
        if acc_bits >= 8 {
            acc_bits -= 8;
            out.push((acc >> acc_bits) as u8);
            acc &= (1u32 << acc_bits) - 1;
        }
    }
    // Leftover bits must be the zero bits padding implies: with no
    // padding the input length was a multiple of 4 (acc_bits == 0);
    // one '=' leaves 2 bits, two leave 4, and they must be zero.
    let expected = match padding {
        0 => 0,
        1 => 2,
        _ => 4,
    };
    if acc_bits != expected || (acc & ((1u32 << acc_bits) - 1)) != 0 {
        return Err(X509Error::Malformed);
    }
    if out.is_empty() {
        return Err(X509Error::Malformed);
    }
    Ok(out)
}

#[cfg(any(test, feature = "kernel-test"))]
mod pem_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_pem_bundle_decode() -> TestResult {
        // Two blocks, comment text between, wrapped base64.
        // "MAMCAQU=" is DER 30 03 02 01 05; "AQID" is 01 02 03.
        let pem = b"# comment\n-----BEGIN CERTIFICATE-----\nMAMC\nAQU=\n-----END CERTIFICATE-----\ntext\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let Ok(ders) = decode_pem_bundle(pem) else {
            return TestResult::Fail("valid bundle must decode");
        };
        if ders.len() != 2 || ders[0] != [0x30, 0x03, 0x02, 0x01, 0x05] || ders[1] != [1, 2, 3] {
            return TestResult::Fail("decoded DER mismatch");
        }
        // Fail closed: no blocks, missing END, bad base64, bad padding.
        for bad in [
            &b"no certs here"[..],
            b"-----BEGIN CERTIFICATE-----\nAQID\n",
            b"-----BEGIN CERTIFICATE-----\nAQ!D\n-----END CERTIFICATE-----",
            b"-----BEGIN CERTIFICATE-----\nA===\n-----END CERTIFICATE-----",
            b"-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----",
        ] {
            if decode_pem_bundle(bad).is_ok() {
                return TestResult::Fail("malformed bundle must fail closed");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tls-x509", smoke_pem_bundle_decode);

    fn smoke_provisioned_roots() -> TestResult {
        // The EC test CA (tls_fixtures/ca_ec.der) as a PEM bundle.
        let pem = b"-----BEGIN CERTIFICATE-----\n\
            MIIBkDCCATWgAwIBAgIUKPLiGyKLDozHgFXIRDzohIYJbBAwCgYIKoZIzj0EAwIwFTETMBEGA1UE\n\
            AwwKVGVzdCBDQSBFQzAeFw0yNjExMDgwMzQwNTdaFw00MTExMDQwMzQwNTdaMBUxEzARBgNVBAMM\n\
            ClRlc3QgQ0EgRUMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQivmfd94oBMSBdKKO0YX9n3H8S\n\
            CgvUHqVASknFDP/rsUkeh5G9YHrmUfiJWGUO3j+aEB6c33aFsL/WirlFT3x6o2MwYTAdBgNVHQ4E\n\
            FgQUafUDoa6w8MgKZIGKvoe7ig2wbTYwHwYDVR0jBBgwFoAUafUDoa6w8MgKZIGKvoe7ig2wbTYw\n\
            DwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIhAOoy2NuW\n\
            A7jRj4bKLm3RFfJuBMVXaLLyPD0IdJYB1gToAiEAo+x5OeQsdG5bL8pLZKrIe59Jn2rCjhsArCdW\n\
            JUAZLUc=\n\
            -----END CERTIFICATE-----\n";
        let Ok(roots) = ProvisionedRoots::from_pem_bundle(pem) else {
            return TestResult::Fail("valid PEM bundle must provision");
        };
        if roots.root_count() != 1 {
            return TestResult::Fail("provisioned root count drift");
        }
        match roots.store() {
            Ok(store) if store.root_count() == 1 => {}
            _ => return TestResult::Fail("provisioned store must pin the root"),
        }
        // Validity-filtered store (#1802): the test CA window is
        // 2026-11-08..2041-11-08; inside it the root pins, before
        // it the store fails closed instead of pinning a root
        // that can never verify.
        match roots.store_at(1_800_000_000) {
            Ok(store) if store.root_count() == 1 => {}
            _ => return TestResult::Fail("valid-at-now root must pin"),
        }
        if roots.store_at(0).is_ok() {
            return TestResult::Fail("no valid roots must fail closed");
        }
        // Fail closed: malformed bundle, and a decodable block
        // that is not a certificate, provision nothing.
        if ProvisionedRoots::from_pem_bundle(b"no certs").is_ok()
            || ProvisionedRoots::from_pem_bundle(
                b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
            )
            .is_ok()
        {
            return TestResult::Fail("malformed/non-certificate bundle must fail closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tls-x509", smoke_provisioned_roots);

    fn smoke_provisioned_roots_multi_bundle() -> TestResult {
        // Same EC test CA in two bundles (store-directory
        // overlap): provisioned once, not twice.
        let pem = b"-----BEGIN CERTIFICATE-----\n\
            MIIBkDCCATWgAwIBAgIUKPLiGyKLDozHgFXIRDzohIYJbBAwCgYIKoZIzj0EAwIwFTETMBEGA1UE\
            AwwKVGVzdCBDQSBFQzAeFw0yNjExMDgwMzQwNTdaFw00MTExMDQwMzQwNTdaMBUxEzARBgNVBAMM\
            ClRlc3QgQ0EgRUMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQivmfd94oBMSBdKKO0YX9n3H8S\
            CgvUHqVASknFDP/rsUkeh5G9YHrmUfiJWGUO3j+aEB6c33aFsL/WirlFT3x6o2MwYTAdBgNVHQ4E\
            FgQUafUDoa6w8MgKZIGKvoe7ig2wbTYwHwYDVR0jBBgwFoAUafUDoa6w8MgKZIGKvoe7ig2wbTYw\
            DwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIhAOoy2NuW\
            A7jRj4bKLm3RFfJuBMVXaLLyPD0IdJYB1gToAiEAo+x5OeQsdG5bL8pLZKrIe59Jn2rCjhsArCdW\
            JUAZLUc=\
            -----END CERTIFICATE-----\n";
        match ProvisionedRoots::from_pem_bundles(&[pem, pem]) {
            Ok(roots) if roots.root_count() == 1 => {}
            _ => return TestResult::Fail("overlapping bundles must dedupe"),
        }
        // Fail closed: empty list, and one bad bundle among good.
        if ProvisionedRoots::from_pem_bundles(&[]).is_ok()
            || ProvisionedRoots::from_pem_bundles(&[pem, b"no certs"]).is_ok()
        {
            return TestResult::Fail("multi-bundle provisioning must fail closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tls-x509", smoke_provisioned_roots_multi_bundle);

    fn smoke_baked_roots() -> TestResult {
        // The baked Mozilla bundle (#1802) must provision whole:
        // every block parses, is a self-issued CA, and the count
        // matches the import recorded in the bundle header (117 =
        // 121 ca-certificates roots minus 3 SHA-1-self-signed
        // exclusions and any locally injected CA). A re-import
        // updates this count deliberately, never silently.
        let Ok(roots) = ProvisionedRoots::baked() else {
            return TestResult::Fail("baked Mozilla bundle must provision");
        };
        if roots.root_count() != 117 {
            return TestResult::Fail("baked root count drift");
        }
        for der in &roots.ders {
            let Ok(cert) = parse_certificate(der) else {
                return TestResult::Fail("baked root must parse");
            };
            if !cert.is_ca || cert.subject != cert.issuer {
                return TestResult::Fail("baked root must be a self-issued CA");
            }
        }
        // At the import date (2026-12-20) essentially the whole
        // bundle is inside its validity window; a store_at that
        // pins almost nothing means the bundle has rotted.
        match roots.store_at(1_797_724_800) {
            Ok(store) if store.root_count() >= 110 => {}
            _ => return TestResult::Fail("baked roots must be valid at import date"),
        }
        // Before every root's notBefore, fail closed.
        if roots.store_at(0).is_ok() {
            return TestResult::Fail("baked store_at(0) must fail closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tls-x509", smoke_baked_roots);
}
