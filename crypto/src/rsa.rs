// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/rsa.c, crypto/rsa_helper.c,
// crypto/rsapubkey.asn1, crypto/rsaprivkey.asn1, crypto/rsa-pkcs1pad.c,
// crypto/rsassa-pkcs1.c.
// Linux kernel credits: see LICENSES.md.

//! RSA (RFC 8017): keys, the RSAEP/RSADP primitives and the PKCS #1
//! v1.5 encodings the Linux `rsa`, `pkcs1pad(rsa)` and
//! `pkcs1(rsa,<hash>)` algorithms are built from.
//!
//! - **Keys** are DER `RSAPublicKey` and `RSAPrivateKey` (RFC 8017
//!   A.1.1 / A.1.2), the shapes Linux's `rsa_helper` decodes. The
//!   parser is strict DER: definite minimal lengths, minimal
//!   non-negative INTEGERs, no trailing data, private-key version 0
//!   (two primes). [`parse_public_der`] / [`parse_private_der`] return
//!   the raw big-endian components for offload engines that program
//!   them into hardware.
//! - **Modulus sizes** follow Linux `rsa_check_key_length`: the
//!   modulus rounded up to whole 64-bit limbs must be 512, 1024, 1536,
//!   2048, 3072 or 4096 bits.
//! - **Inputs** to both primitives must satisfy `1 < x < n − 1` (SP
//!   800-56B rev. 2 §7.1, as Linux `rsa_check_payload`).
//! - **The private operation** is CRT (RFC 8017 §5.1.2 2.b) with
//!   constant-time Montgomery exponentiation ([`crate::bignum`]),
//!   optional base blinding by a caller-supplied random value, and a
//!   check of the result against the public exponent before it is
//!   released, so a fault in either half-exponentiation cannot leak a
//!   factor (Boneh–DeMillo–Lipton).
//!
//! Every private component and CRT intermediate lives in a
//! [`Zeroizing`] limb vector and is wiped on drop.

use alloc::vec;
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::bignum::{self, Limbs, Monty};

/// Errors of the RSA layer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RsaError {
    /// Malformed DER, inconsistent components, or a modulus size Linux
    /// does not accept.
    BadKey,
    /// Input outside `1 < x < n − 1`, or longer than the modulus.
    OutOfRange,
    /// Message too long for the padding, or a wrong-sized input.
    BadLength,
    /// Padding or signature encoding did not check.
    Decoding,
    /// The CRT result failed its public-exponent check.
    Fault,
}

// ── DER ───────────────────────────────────────────────────────────────

struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// The contents of the next element, which must carry `tag`.
    fn tlv(&mut self, tag: u8) -> Result<&'a [u8], RsaError> {
        let b = self.0;
        if b.len() < 2 || b[0] != tag {
            return Err(RsaError::BadKey);
        }
        let (len, hdr) = match b[1] {
            l @ 0..=0x7f => (usize::from(l), 2),
            0x81 => match b.get(2) {
                Some(&l) if l >= 0x80 => (usize::from(l), 3),
                _ => return Err(RsaError::BadKey),
            },
            0x82 => match (b.get(2), b.get(3)) {
                (Some(&h), Some(&l)) if h != 0 => (usize::from(h) << 8 | usize::from(l), 4),
                _ => return Err(RsaError::BadKey),
            },
            _ => return Err(RsaError::BadKey),
        };
        let end = hdr + len;
        if end > b.len() {
            return Err(RsaError::BadKey);
        }
        self.0 = &b[end..];
        Ok(&b[hdr..end])
    }

    /// A non-negative minimal INTEGER, without its sign byte.
    fn uint(&mut self) -> Result<&'a [u8], RsaError> {
        let v = self.tlv(0x02)?;
        match v {
            [] => Err(RsaError::BadKey),
            [first, ..] if first & 0x80 != 0 => Err(RsaError::BadKey),
            [0, second, ..] if second & 0x80 == 0 => Err(RsaError::BadKey),
            [0, rest @ ..] => Ok(rest),
            _ => Ok(v),
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

/// A minimal DER INTEGER for the big-endian magnitude `v`.
pub(crate) fn der_uint(out: &mut Vec<u8>, v: &[u8]) {
    let first = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    let v = &v[first..];
    let pad = v.first().is_none_or(|&b| b & 0x80 != 0);
    out.push(0x02);
    der_len(out, v.len() + usize::from(pad));
    if pad {
        out.push(0);
    }
    out.extend_from_slice(v);
}

/// `SEQUENCE { body }`.
pub(crate) fn der_seq(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

/// Strict DER `SEQUENCE { INTEGER × count }` with nothing after it:
/// the magnitudes, sign bytes stripped. Shared with the ECDSA X9.62
/// signature decoding.
pub(crate) fn der_uint_seq(der: &[u8], count: usize) -> Option<Vec<&[u8]>> {
    let mut outer = Der(der);
    let body = outer.tlv(0x30).ok()?;
    if !outer.is_empty() {
        return None;
    }
    let mut inner = Der(body);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(inner.uint().ok()?);
    }
    inner.is_empty().then_some(out)
}

/// The components of a DER `RSAPublicKey`, big-endian, leading zeros
/// stripped.
#[derive(Debug, Clone, Copy)]
pub struct RsaPublicParts<'a> {
    /// Modulus.
    pub n: &'a [u8],
    /// Public exponent.
    pub e: &'a [u8],
}

/// The components of a DER two-prime `RSAPrivateKey`, big-endian,
/// leading zeros stripped.
#[derive(Clone, Copy)]
pub struct RsaPrivateParts<'a> {
    /// Modulus.
    pub n: &'a [u8],
    /// Public exponent.
    pub e: &'a [u8],
    /// Private exponent.
    pub d: &'a [u8],
    /// First prime.
    pub p: &'a [u8],
    /// Second prime.
    pub q: &'a [u8],
    /// `d mod (p − 1)`.
    pub dp: &'a [u8],
    /// `d mod (q − 1)`.
    pub dq: &'a [u8],
    /// `q⁻¹ mod p`.
    pub qinv: &'a [u8],
}

impl core::fmt::Debug for RsaPrivateParts<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateParts")
            .field("n_len", &self.n.len())
            .finish_non_exhaustive()
    }
}

/// Decode a DER `RSAPublicKey ::= SEQUENCE { n, e }`.
pub fn parse_public_der(der: &[u8]) -> Result<RsaPublicParts<'_>, RsaError> {
    let v = der_uint_seq(der, 2).ok_or(RsaError::BadKey)?;
    Ok(RsaPublicParts { n: v[0], e: v[1] })
}

/// Decode a DER `RSAPrivateKey ::= SEQUENCE { version(0), n, e, d, p,
/// q, dp, dq, qinv }` (no `otherPrimeInfos`).
pub fn parse_private_der(der: &[u8]) -> Result<RsaPrivateParts<'_>, RsaError> {
    let v = der_uint_seq(der, 9).ok_or(RsaError::BadKey)?;
    if !v[0].is_empty() {
        return Err(RsaError::BadKey);
    }
    Ok(RsaPrivateParts {
        n: v[1],
        e: v[2],
        d: v[3],
        p: v[4],
        q: v[5],
        dp: v[6],
        dq: v[7],
        qinv: v[8],
    })
}

/// The modulus length `k` in bytes when `n` (big-endian, no leading
/// zeros) has a size Linux's `rsa_check_key_length` accepts.
pub fn modulus_len(n: &[u8]) -> Result<usize, RsaError> {
    let limbs = n.len().div_ceil(8);
    match limbs * 64 {
        512 | 1024 | 1536 | 2048 | 3072 | 4096 if n.first().is_some_and(|&b| b != 0) => Ok(n.len()),
        _ => Err(RsaError::BadKey),
    }
}

/// Smallest limb vector holding `be` (no leading zero limbs when `be`
/// has no leading zero bytes).
fn limbs_of(be: &[u8]) -> Limbs {
    bignum::from_be_bytes(be, be.len().div_ceil(8).max(1)).unwrap_or_else(|| bignum::zeros(1))
}

// ── Keys ──────────────────────────────────────────────────────────────

/// A parsed, validated RSA public key.
pub struct RsaPublicKey {
    n: Monty,
    e: Limbs,
    k: usize,
    n_be: Vec<u8>,
    e_be: Vec<u8>,
}

impl core::fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPublicKey")
            .field("bits", &(8 * self.k))
            .finish_non_exhaustive()
    }
}

impl RsaPublicKey {
    /// From a DER `RSAPublicKey`.
    pub fn from_der(der: &[u8]) -> Result<Self, RsaError> {
        let p = parse_public_der(der)?;
        Self::from_parts(p.n, p.e)
    }

    /// From big-endian `n` and `e` (no leading zeros): `n` odd with an
    /// accepted size, `e` odd, `3 <= e < n`.
    pub fn from_parts(n: &[u8], e: &[u8]) -> Result<Self, RsaError> {
        let k = modulus_len(n)?;
        let n_l = limbs_of(n);
        let mont = Monty::new(&n_l).ok_or(RsaError::BadKey)?;
        let e_l = bignum::from_be_bytes(e, n_l.len()).ok_or(RsaError::BadKey)?;
        let e_bits = bignum::bit_len_vartime(&e_l);
        if e_l[0] & 1 == 0 || e_bits < 2 || bignum::ct_lt(&e_l, &n_l) == 0 {
            return Err(RsaError::BadKey);
        }
        Ok(Self {
            n: mont,
            e: e_l,
            k,
            n_be: n.to_vec(),
            e_be: e.to_vec(),
        })
    }

    /// Modulus length in bytes (`k`, Linux `max_size`).
    pub fn size(&self) -> usize {
        self.k
    }

    /// Modulus, big-endian.
    pub fn n(&self) -> &[u8] {
        &self.n_be
    }

    /// Public exponent, big-endian.
    pub fn e(&self) -> &[u8] {
        &self.e_be
    }

    /// The DER `RSAPublicKey`.
    pub fn to_der(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(self.k + 16);
        der_uint(&mut body, &self.n_be);
        der_uint(&mut body, &self.e_be);
        der_seq(&body)
    }

    /// `x` as limbs when `1 < x < n − 1`.
    fn checked_input(&self, x: &[u8]) -> Result<Limbs, RsaError> {
        let nl = self.n.len();
        let v = bignum::from_be_bytes(x, nl).ok_or(RsaError::OutOfRange)?;
        let mut two = bignum::zeros(nl);
        two[0] = 2;
        let mut nm1 = Zeroizing::new(self.n.modulus().to_vec());
        bignum::sub_assign(&mut nm1, &[1]);
        if bignum::ct_lt(&v, &two) != 0 || bignum::ct_lt(&v, &nm1) == 0 {
            return Err(RsaError::OutOfRange);
        }
        Ok(v)
    }

    /// RSAEP / RSAVP1: `x^e mod n` as `k` bytes.
    pub fn public_op(&self, x: &[u8]) -> Result<Vec<u8>, RsaError> {
        let v = self.checked_input(x)?;
        let c = self.n.pow_vartime(&v, &self.e);
        Ok(bignum::to_be_bytes(&c, self.k).to_vec())
    }
}

/// A parsed, validated two-prime RSA private key.
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    p: Monty,
    q: Monty,
    q_l: Limbs,
    dp: Limbs,
    dq: Limbs,
    qinv: Limbs,
}

impl core::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("bits", &(8 * self.public.k))
            .finish_non_exhaustive()
    }
}

impl RsaPrivateKey {
    /// From a DER `RSAPrivateKey`.
    pub fn from_der(der: &[u8]) -> Result<Self, RsaError> {
        Self::from_parts(&parse_private_der(der)?)
    }

    /// From components. Checks `p·q = n`, both primes odd, `0 < dp <
    /// p`, `0 < dq < q`, `0 < qinv < p` and a nonzero `d` no longer
    /// than `n`. Consistency of the exponents is checked on every
    /// private operation (the result must verify under `e`).
    pub fn from_parts(parts: &RsaPrivateParts<'_>) -> Result<Self, RsaError> {
        let public = RsaPublicKey::from_parts(parts.n, parts.e)?;
        if parts.d.is_empty() || parts.d.len() > parts.n.len() {
            return Err(RsaError::BadKey);
        }
        let p_l = limbs_of(parts.p);
        let q_l = limbs_of(parts.q);
        let p = Monty::new(&p_l).ok_or(RsaError::BadKey)?;
        let q = Monty::new(&q_l).ok_or(RsaError::BadKey)?;
        let nl = public.n.len();
        let pq = bignum::mul(&p_l, &q_l);
        let mut n_wide = bignum::zeros(pq.len().max(nl));
        n_wide[..nl].copy_from_slice(public.n.modulus());
        let mut pq_wide = bignum::zeros(n_wide.len());
        pq_wide[..pq.len()].copy_from_slice(&pq);
        if bignum::ct_eq(&pq_wide, &n_wide) == 0 {
            return Err(RsaError::BadKey);
        }
        let below = |v: &[u8], m: &Limbs| -> Result<Limbs, RsaError> {
            let x = bignum::from_be_bytes(v, m.len()).ok_or(RsaError::BadKey)?;
            if bignum::ct_is_zero(&x) != 0 || bignum::ct_lt(&x, m) == 0 {
                return Err(RsaError::BadKey);
            }
            Ok(x)
        };
        let dp = below(parts.dp, &p_l)?;
        let dq = below(parts.dq, &q_l)?;
        let qinv = below(parts.qinv, &p_l)?;
        Ok(Self {
            public,
            p,
            q,
            q_l,
            dp,
            dq,
            qinv,
        })
    }

    /// The public half.
    pub fn public(&self) -> &RsaPublicKey {
        &self.public
    }

    /// RSADP / RSASP1: `x^d mod n` as `k` bytes, by CRT.
    ///
    /// `blind`, when given, is fresh randomness (at least `k + 8`
    /// bytes, so its residue mod `n` is near uniform): the input is
    /// multiplied by `r^e` before and the result by `r⁻¹` after, so the
    /// exponentiations never see a caller-chosen value.
    pub fn private_op(
        &self,
        x: &[u8],
        blind: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, RsaError> {
        let pubk = &self.public;
        let n = &pubk.n;
        let nl = n.len();
        let c = pubk.checked_input(x)?;
        let mut unblind = None;
        let mut cb = c.clone();
        if let Some(seed) = blind {
            let r = n.reduce(&limbs_of(seed));
            let mut two = bignum::zeros(nl);
            two[0] = 2;
            if bignum::ct_lt(&r, &two) == 0 {
                if let Some(rinv) = n.inv_vartime(&r) {
                    let re = n.pow_vartime(&r, &pubk.e);
                    cb = n.mul_mod(&c, &re);
                    unblind = Some(rinv);
                }
            }
        }
        // m1 = c^dP mod p, m2 = c^dQ mod q.
        let m1 = self
            .p
            .from_mont(&self.p.pow_mont_ct(&self.p.reduce_to_mont(&cb), &self.dp));
        let m2 = self
            .q
            .from_mont(&self.q.pow_mont_ct(&self.q.reduce_to_mont(&cb), &self.dq));
        // h = (m1 − m2)·qInv mod p; m = m2 + q·h  (< n).
        let diff = self.p.sub(&m1, &self.p.reduce(&m2));
        let h = self.p.mul_mod(&diff, &self.qinv);
        let qh = bignum::mul(&self.q_l, &h);
        let mut m = bignum::zeros(nl);
        let take = qh.len().min(nl);
        m[..take].copy_from_slice(&qh[..take]);
        bignum::add_assign(&mut m, &m2);
        if let Some(rinv) = unblind {
            m = n.mul_mod(&m, &rinv);
        }
        // Release nothing a fault could have produced.
        let check = n.pow_vartime(&m, &pubk.e);
        if bignum::ct_eq(&check, &c) == 0 {
            return Err(RsaError::Fault);
        }
        Ok(bignum::to_be_bytes(&m, pubk.k))
    }

    /// The DER `RSAPublicKey` of this key.
    pub fn public_der(&self) -> Vec<u8> {
        self.public.to_der()
    }
}

// ── PKCS #1 v1.5 encodings ────────────────────────────────────────────

/// EME-PKCS1-v1_5 (RFC 8017 §7.2.1 step 2): `00 02 PS 00 M` in `k`
/// bytes, `PS` the caller's `k − |M| − 3` nonzero random bytes.
pub fn eme_pkcs1_encode(m: &[u8], k: usize, ps: &[u8]) -> Result<Zeroizing<Vec<u8>>, RsaError> {
    if k < 11 || m.len() > k - 11 {
        return Err(RsaError::BadLength);
    }
    if ps.len() != k - m.len() - 3 || ps.contains(&0) {
        return Err(RsaError::BadLength);
    }
    let mut em = Zeroizing::new(Vec::with_capacity(k));
    em.extend_from_slice(&[0x00, 0x02]);
    em.extend_from_slice(ps);
    em.push(0);
    em.extend_from_slice(m);
    Ok(em)
}

/// EME-PKCS1-v1_5 decoding (RFC 8017 §7.2.2 step 3): the message of
/// `00 02 PS 00 M` with at least eight `PS` bytes. The scan covers the
/// whole block under masks; only the final accept / reject and the
/// message length are observable.
pub fn eme_pkcs1_decode(em: &[u8]) -> Result<Zeroizing<Vec<u8>>, RsaError> {
    let k = em.len();
    if k < 11 {
        return Err(RsaError::Decoding);
    }
    let is_zero = |b: u8| (u32::from(b).wrapping_sub(1) >> 31) & 1;
    let mut good = is_zero(em[0]) & is_zero(em[1] ^ 0x02);
    let mut found = 0u32;
    let mut sep = 0usize;
    for (i, &b) in em.iter().enumerate().skip(2) {
        let hit = is_zero(b) & (found ^ 1);
        let mask = (hit as usize).wrapping_neg();
        sep = (i & mask) | (sep & !mask);
        found |= hit;
    }
    good &= found;
    // PS of at least eight bytes: the separator at index 10 or later.
    good &= ((sep.wrapping_sub(10) >> (usize::BITS - 1)) as u32 & 1) ^ 1;
    if good == 0 {
        return Err(RsaError::Decoding);
    }
    Ok(Zeroizing::new(em[sep + 1..].to_vec()))
}

/// The DigestInfo prefix of `pkcs1(rsa,<hash>)` (RFC 8017 §9.2 note
/// 1; the set Linux `rsassa-pkcs1` accepts). `none` is the empty
/// prefix of legacy protocols (TLS 1.1, IKEv1).
pub fn digest_info_prefix(hash: &str) -> Option<&'static [u8]> {
    Some(match hash {
        "none" => &[],
        "md5" => &[
            0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
            0x05, 0x00, 0x04, 0x10,
        ],
        "sha1" => &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ],
        "rmd160" => &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x24, 0x03, 0x02, 0x01, 0x05, 0x00, 0x04,
            0x14,
        ],
        "sha224" => &[
            0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x04, 0x05, 0x00, 0x04, 0x1c,
        ],
        "sha256" => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        "sha384" => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        "sha512" => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        "sha3-256" => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x08, 0x05, 0x00, 0x04, 0x20,
        ],
        "sha3-384" => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x09, 0x05, 0x00, 0x04, 0x30,
        ],
        "sha3-512" => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x0a, 0x05, 0x00, 0x04, 0x40,
        ],
        _ => return None,
    })
}

/// EMSA-PKCS1-v1_5 (RFC 8017 §9.2): `00 01 FF… 00 ‖ prefix ‖ digest`
/// in `k` bytes. With a non-empty prefix the digest must have the
/// length the prefix declares (its last byte).
pub fn emsa_pkcs1_encode(prefix: &[u8], digest: &[u8], k: usize) -> Result<Vec<u8>, RsaError> {
    if prefix
        .last()
        .is_some_and(|&l| usize::from(l) != digest.len())
    {
        return Err(RsaError::BadLength);
    }
    let t = prefix.len() + digest.len();
    if k < 11 || t > k - 11 {
        return Err(RsaError::BadLength);
    }
    let mut em = vec![0xffu8; k];
    em[0] = 0x00;
    em[1] = 0x01;
    em[k - t - 1] = 0x00;
    em[k - t..k - digest.len()].copy_from_slice(prefix);
    em[k - digest.len()..].copy_from_slice(digest);
    Ok(em)
}

/// RSASSA-PKCS1-v1_5 signature (RFC 8017 §8.2.1).
pub fn pkcs1_sign(
    key: &RsaPrivateKey,
    prefix: &[u8],
    digest: &[u8],
    blind: Option<&[u8]>,
) -> Result<Vec<u8>, RsaError> {
    let em = emsa_pkcs1_encode(prefix, digest, key.public.k)?;
    key.private_op(&em, blind).map(|s| s.to_vec())
}

/// RSASSA-PKCS1-v1_5 verification (RFC 8017 §8.2.2) by re-encoding and
/// comparing, so no parser sees the recovered block. A signature that
/// is not `k` bytes or a digest the prefix does not declare is
/// [`RsaError::BadLength`] (Linux `-EINVAL`); a signature value out of
/// range or not matching is [`RsaError::Decoding`].
pub fn pkcs1_verify(
    key: &RsaPublicKey,
    prefix: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> Result<(), RsaError> {
    if sig.len() != key.k {
        return Err(RsaError::BadLength);
    }
    let want = emsa_pkcs1_encode(prefix, digest, key.k)?;
    let em = key.public_op(sig).map_err(|_| RsaError::Decoding)?;
    let diff = em.iter().zip(&want).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff == 0 {
        Ok(())
    } else {
        Err(RsaError::Decoding)
    }
}

#[cfg(all(test, feature = "kernel"))]
#[path = "rsa_tests.rs"]
mod host_tests;
