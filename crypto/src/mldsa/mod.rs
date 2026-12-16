// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/mldsa.c, crypto/mldsa.c,
// include/crypto/mldsa.h (Linux implements verification only; the names
// "mldsa44" / "mldsa65" / "mldsa87" and the size constants are its).
// Linux kernel credits: see LICENSES.md.

//! ML-DSA, the Module-Lattice-Based Digital Signature Standard.
//!
//! Written from NIST FIPS 204 (August 2024):
//! <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>. The
//! algorithm numbers in the comments are the standard's.
//!
//! - Parameter sets ML-DSA-44, ML-DSA-65 and ML-DSA-87 ([`ParamSet`]).
//! - Key generation from the 32-byte seed `ξ` ([`keygen`],
//!   Algorithm 6). A private key is accepted either as that seed or in
//!   the expanded `skEncode` form; the length tells them apart.
//! - Pure ML-DSA ([`sign`], [`verify`]; Algorithms 2, 3, 7, 8) with
//!   context strings of up to 255 bytes. Signing is hedged with the
//!   caller's 32-byte `rnd`; [`DETERMINISTIC`] (all zero) selects the
//!   deterministic variant.
//! - HashML-DSA ([`hash_sign`], [`hash_verify`]; Algorithms 4, 5) over
//!   the twelve pre-hash functions FIPS 204 §5.4 lists ([`PreHash`]),
//!   either hashing the message or taking the digest
//!   ([`hash_sign_digest`]).
//! - The internal interface and the external-μ form
//!   ([`sign_internal`], [`sign_mu`], [`external_mu`], …) that ACVP
//!   tests and split signers use.
//! - The FIPS 204 encodings with every range check of §7.2, and a
//!   range check `skDecode` leaves to the key's producer (`s1`, `s2`
//!   coefficients in `[−η, η]`).
//!
//! Signing is constant time with respect to the private key and the
//! per-signature secrets: the only data-dependent control flow is
//! whether a candidate signature is rejected (FIPS 204 §3.6.3
//! permits that) and the length of `SampleInBall`'s rejection loop,
//! which depends only on the commitment hash. Every check of a
//! candidate runs to the end before the single accept/reject
//! decision. Secrets (`s1`, `s2`, `t0`, `K`, `ρ''`, `y`, `z` and the
//! intermediate vectors) are wiped when they go out of scope.
//!
//! Vectors and matrices live on the heap (a `k × l` matrix of 1-KiB
//! polynomials is up to 56 KiB); no function keeps more than a few
//! polynomials on its stack. The NTT boundary for vector back ends is
//! in [`poly`].

pub(crate) mod encode;
mod params;
pub(crate) mod poly;
mod sample;

#[cfg(feature = "kernel")]
pub(crate) mod api;
#[cfg(any(test, feature = "kernel"))]
mod kat;
#[cfg(feature = "kernel")]
mod kernel_tests;
#[cfg(test)]
mod tests;

use alloc::vec;
use alloc::vec::Vec;

use zeroize::{Zeroize, Zeroizing};

pub use params::ParamSet;
pub use poly::NttOps;

use crate::sha3::Shake256;
use params::Params;
use poly::{Poly, PolyVec, D, N};

/// Key-generation seed `ξ` length.
pub const SEED_LEN: usize = 32;
/// Per-signature randomness `rnd` length.
pub const RND_LEN: usize = 32;
/// Message representative `μ` length.
pub const MU_LEN: usize = 64;
/// Public-key hash `tr` length.
pub const TR_LEN: usize = 64;
/// Longest context string (FIPS 204 Algorithm 2 step 1).
pub const MAX_CONTEXT_LEN: usize = 255;
/// `rnd` for the deterministic variant (FIPS 204 §3.4).
pub const DETERMINISTIC: [u8; RND_LEN] = [0; RND_LEN];

/// Failures.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Context string longer than 255 bytes.
    ContextTooLong,
    /// Private key neither a 32-byte seed nor a well-formed expanded
    /// key of the parameter set.
    BadPrivateKey,
    /// Public key of the wrong length.
    BadPublicKey,
    /// Pre-hash digest of the wrong length for the hash.
    BadDigest,
    /// Signature of the wrong length, with a malformed hint encoding
    /// or with `‖z‖∞ ≥ γ1 − β` (Linux `-EBADMSG`).
    MalformedSignature,
    /// Well-formed signature that does not verify (Linux
    /// `-EKEYREJECTED`).
    InvalidSignature,
}

/// A pre-hash function for HashML-DSA (FIPS 204 §5.4).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PreHash {
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA-512/224.
    Sha512_224,
    /// SHA-512/256.
    Sha512_256,
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 with 256 bits of output.
    Shake128,
    /// SHAKE256 with 512 bits of output.
    Shake256,
}

impl PreHash {
    /// Every pre-hash function.
    pub const ALL: [PreHash; 12] = [
        PreHash::Sha224,
        PreHash::Sha256,
        PreHash::Sha384,
        PreHash::Sha512,
        PreHash::Sha512_224,
        PreHash::Sha512_256,
        PreHash::Sha3_224,
        PreHash::Sha3_256,
        PreHash::Sha3_384,
        PreHash::Sha3_512,
        PreHash::Shake128,
        PreHash::Shake256,
    ];

    /// The DER encoding of the hash's OID (NIST arc
    /// 2.16.840.1.101.3.4.2.n), as Algorithm 4 prefixes it.
    pub const fn oid(self) -> [u8; 11] {
        let n = match self {
            PreHash::Sha256 => 1,
            PreHash::Sha384 => 2,
            PreHash::Sha512 => 3,
            PreHash::Sha224 => 4,
            PreHash::Sha512_224 => 5,
            PreHash::Sha512_256 => 6,
            PreHash::Sha3_224 => 7,
            PreHash::Sha3_256 => 8,
            PreHash::Sha3_384 => 9,
            PreHash::Sha3_512 => 10,
            PreHash::Shake128 => 11,
            PreHash::Shake256 => 12,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n,
        ]
    }

    /// Digest length in bytes (SHAKE128: 32, SHAKE256: 64).
    pub const fn digest_len(self) -> usize {
        match self {
            PreHash::Sha224 | PreHash::Sha512_224 | PreHash::Sha3_224 => 28,
            PreHash::Sha256 | PreHash::Sha512_256 | PreHash::Sha3_256 | PreHash::Shake128 => 32,
            PreHash::Sha384 | PreHash::Sha3_384 => 48,
            PreHash::Sha512 | PreHash::Sha3_512 | PreHash::Shake256 => 64,
        }
    }

    /// The hash's name as the Linux crypto API spells it
    /// (`"sha256"`, `"sha3-256"`, `"shake128"`).
    pub const fn name(self) -> &'static str {
        match self {
            PreHash::Sha224 => "sha224",
            PreHash::Sha256 => "sha256",
            PreHash::Sha384 => "sha384",
            PreHash::Sha512 => "sha512",
            PreHash::Sha512_224 => "sha512-224",
            PreHash::Sha512_256 => "sha512-256",
            PreHash::Sha3_224 => "sha3-224",
            PreHash::Sha3_256 => "sha3-256",
            PreHash::Sha3_384 => "sha3-384",
            PreHash::Sha3_512 => "sha3-512",
            PreHash::Shake128 => "shake128",
            PreHash::Shake256 => "shake256",
        }
    }

    /// `PH(msg)` into `out`; returns the digest length.
    pub fn digest(self, msg: &[u8], out: &mut [u8; 64]) -> usize {
        use sha2::Digest;
        let n = self.digest_len();
        match self {
            PreHash::Sha224 => out[..n].copy_from_slice(&sha2::Sha224::digest(msg)),
            PreHash::Sha256 => out[..n].copy_from_slice(&sha2::Sha256::digest(msg)),
            PreHash::Sha384 => out[..n].copy_from_slice(&sha2::Sha384::digest(msg)),
            PreHash::Sha512 => out[..n].copy_from_slice(&sha2::Sha512::digest(msg)),
            PreHash::Sha512_224 => out[..n].copy_from_slice(&sha2::Sha512_224::digest(msg)),
            PreHash::Sha512_256 => out[..n].copy_from_slice(&sha2::Sha512_256::digest(msg)),
            PreHash::Sha3_224 => out[..n].copy_from_slice(&crate::sha3::sha3_224(msg)),
            PreHash::Sha3_256 => out[..n].copy_from_slice(&crate::sha3::sha3_256(msg)),
            PreHash::Sha3_384 => out[..n].copy_from_slice(&crate::sha3::sha3_384(msg)),
            PreHash::Sha3_512 => out[..n].copy_from_slice(&crate::sha3::sha3_512(msg)),
            PreHash::Shake128 => crate::sha3::shake128(msg, &mut out[..n]),
            PreHash::Shake256 => crate::sha3::shake256(msg, &mut out[..n]),
        }
        n
    }
}

/// An ML-DSA key pair.
pub struct KeyPair {
    /// `pkEncode(ρ, t1)`.
    pub public_key: Vec<u8>,
    /// `skEncode(ρ, K, tr, s1, s2, t0)`.
    pub private_key: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

/// A decoded private key. `K` and the vectors are wiped on drop.
struct PrivateKey {
    rho: [u8; 32],
    key: [u8; 32],
    tr: [u8; 64],
    s1: PolyVec,
    s2: PolyVec,
    t0: PolyVec,
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// `H(parts…, 64)`: SHAKE256 over the concatenation, 64 bytes out.
fn h64(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Shake256::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().squeeze(&mut out);
    out
}

/// Row `i` of `Â · v` (with `Â` generated on the fly from `ρ`), times
/// `2^-32`, reduced into `(−q, q)`.
fn row_times(out: &mut Poly, rho: &[u8; 32], i: usize, v: &[Poly], a: &mut Poly, tmp: &mut Poly) {
    *out = Poly::ZERO;
    for (j, vj) in v.iter().enumerate() {
        sample::rej_ntt_poly(a, rho, j as u8, i as u8);
        poly::pointwise_montgomery(tmp, a, vj);
        poly::add_assign(out, tmp);
    }
    poly::reduce(out);
}

/// `NTT(v)` of every entry, into a fresh vector.
fn ntt_vec(v: &[Poly]) -> PolyVec {
    let mut out = PolyVec(v.to_vec());
    for p in out.iter_mut() {
        poly::ntt(p);
    }
    out
}

/// `t = NTT⁻¹(Â ∘ NTT(s1)) + s2` with coefficients in `[0, q)`.
fn compute_t(par: &Params, rho: &[u8; 32], s1: &[Poly], s2: &[Poly]) -> PolyVec {
    let s1_hat = ntt_vec(s1);
    let mut t = PolyVec::zero(par.k);
    let mut scratch = PolyVec::zero(2);
    let (a, tmp) = scratch.split_at_mut(1);
    for (i, ti) in t.iter_mut().enumerate() {
        row_times(ti, rho, i, &s1_hat, &mut a[0], &mut tmp[0]);
        poly::invntt_tomont(ti);
        poly::add_assign(ti, &s2[i]);
        poly::freeze_poly(ti);
    }
    t
}

/// `Power2Round` on every coefficient of `t`: `t` becomes `t1`, and
/// `t0` is returned.
fn split_t(t: &mut [Poly], k: usize) -> PolyVec {
    let mut t0 = PolyVec::zero(k);
    for (ti, t0i) in t.iter_mut().zip(t0.iter_mut()) {
        for (x, lo) in ti.c.iter_mut().zip(t0i.c.iter_mut()) {
            let (r1, r0) = poly::power2round(*x);
            *x = r1;
            *lo = r0;
        }
    }
    t0
}

/// Algorithm 6, `ML-DSA.KeyGen_internal(ξ)`: the decoded private key
/// and the encoded public key.
fn keygen_internal(par: &Params, xi: &[u8; 32]) -> (PrivateKey, Vec<u8>) {
    let mut seeds = Zeroizing::new([0u8; 128]);
    let mut h = Shake256::new();
    h.update(xi);
    h.update(&[par.k as u8, par.l as u8]);
    h.finalize_xof().squeeze(&mut seeds[..]);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&seeds[..32]);
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    rho_prime.copy_from_slice(&seeds[32..96]);
    let mut key = [0u8; 32];
    key.copy_from_slice(&seeds[96..128]);

    // Algorithm 33, ExpandS.
    let mut s1 = PolyVec::zero(par.l);
    let mut s2 = PolyVec::zero(par.k);
    for (r, p) in s1.iter_mut().enumerate() {
        sample::rej_bounded_poly(p, &rho_prime, r as u16, par.eta);
    }
    for (r, p) in s2.iter_mut().enumerate() {
        sample::rej_bounded_poly(p, &rho_prime, (par.l + r) as u16, par.eta);
    }
    let mut t1 = compute_t(par, &rho, &s1, &s2);
    let t0 = split_t(&mut t1, par.k);
    let mut pk = vec![0u8; par.pk_len()];
    encode::pk_encode(&mut pk, &rho, &t1);
    let tr = h64(&[&pk]);
    (
        PrivateKey {
            rho,
            key,
            tr,
            s1,
            s2,
            t0,
        },
        pk,
    )
}

/// Decode a private key given as the seed `ξ` or as `skEncode` bytes.
fn load_private(par: &Params, sk: &[u8]) -> Result<PrivateKey, Error> {
    if sk.len() == SEED_LEN {
        let mut xi = Zeroizing::new([0u8; SEED_LEN]);
        xi.copy_from_slice(sk);
        return Ok(keygen_internal(par, &xi).0);
    }
    if sk.len() != par.sk_len() {
        return Err(Error::BadPrivateKey);
    }
    let mut key = PrivateKey {
        rho: [0; 32],
        key: [0; 32],
        tr: [0; 64],
        s1: PolyVec::zero(par.l),
        s2: PolyVec::zero(par.k),
        t0: PolyVec::zero(par.k),
    };
    let PrivateKey {
        rho,
        key: k,
        tr,
        s1,
        s2,
        t0,
    } = &mut key;
    if encode::sk_decode(sk, par, (rho, k, tr), s1, s2, t0) {
        Ok(key)
    } else {
        Err(Error::BadPrivateKey)
    }
}

/// Algorithm 7, `ML-DSA.Sign_internal`, from `μ` (steps 6 onwards).
fn sign_mu_internal(par: &Params, sk: &PrivateKey, mu: &[u8; 64], rnd: &[u8; 32]) -> Vec<u8> {
    let (k, l) = (par.k, par.l);
    let s1_hat = ntt_vec(&sk.s1);
    let s2_hat = ntt_vec(&sk.s2);
    let t0_hat = ntt_vec(&sk.t0);
    // Algorithm 32, ExpandA: Â[r][s] = RejNTTPoly(ρ ‖ s ‖ r).
    let mut a_hat = PolyVec::zero(k * l);
    for r in 0..k {
        for s in 0..l {
            sample::rej_ntt_poly(&mut a_hat[r * l + s], &sk.rho, s as u8, r as u8);
        }
    }
    let rho2 = Zeroizing::new(h64(&[&sk.key, rnd, mu]));

    let mut y = PolyVec::zero(l);
    let mut z = PolyVec::zero(l);
    let mut w = PolyVec::zero(k);
    let mut wcs2 = PolyVec::zero(k);
    let mut hint = PolyVec::zero(k);
    // c, a product, and w1: on the heap with the rest.
    let mut scratch = PolyVec::zero(3);
    let [c, tmp, tmp2] = &mut scratch[..] else {
        unreachable!()
    };
    let mut ctilde = [0u8; 64];
    let ctilde = &mut ctilde[..par.ctilde_len];
    let mut packed = [0u8; 32 * 6];
    let w1_len = 32 * par.w1_bits() as usize;
    let z_bits = par.z_bits();
    let mut kappa: u16 = 0;
    loop {
        // Algorithm 34, ExpandMask; ŷ goes into `z` for now.
        for (r, (yr, zr)) in y.iter_mut().zip(z.iter_mut()).enumerate() {
            sample::expand_mask_poly(yr, &rho2, kappa.wrapping_add(r as u16), par.gamma1, z_bits);
            *zr = yr.clone();
            poly::ntt(zr);
        }
        // w = NTT⁻¹(Â ∘ ŷ), w1 = HighBits(w), c̃ = H(μ ‖ w1Encode(w1)).
        let mut h = Shake256::new();
        h.update(mu);
        for (i, wi) in w.iter_mut().enumerate() {
            poly::dot_montgomery(wi, &a_hat[i * l..(i + 1) * l], &z, tmp);
            poly::invntt_tomont(wi);
            poly::freeze_poly(wi);
            for (o, &x) in tmp2.c.iter_mut().zip(wi.c.iter()) {
                *o = poly::high_bits(x, par.gamma2);
            }
            encode::w1_encode(&mut packed[..w1_len], tmp2, par);
            h.update(&packed[..w1_len]);
        }
        h.finalize_xof().squeeze(ctilde);
        sample::sample_in_ball(c, ctilde, par.tau);
        poly::ntt(c);

        let mut reject = 0i32;
        // z = y + NTT⁻¹(ĉ ∘ ŝ1); ‖z‖∞ < γ1 − β.
        for (j, zj) in z.iter_mut().enumerate() {
            poly::pointwise_montgomery(zj, c, &s1_hat[j]);
            poly::invntt_tomont(zj);
            poly::add_assign(zj, &y[j]);
            poly::centre_poly(zj);
            reject |= poly::exceeds(zj, par.gamma1 - par.beta);
        }
        // r0 = LowBits(w − cs2), ‖r0‖∞ < γ2 − β; then the hint from
        // ct0, ‖ct0‖∞ < γ2 and at most ω ones.
        let mut ones = 0i32;
        for i in 0..k {
            poly::pointwise_montgomery(tmp, c, &s2_hat[i]);
            poly::invntt_tomont(tmp);
            let wi = &mut wcs2[i];
            *wi = w[i].clone();
            poly::sub_assign(wi, tmp);
            poly::freeze_poly(wi);
            for &x in wi.c.iter() {
                let r0 = poly::decompose(x, par.gamma2).1;
                reject |= (par.gamma2 - par.beta - 1 - poly::ct_abs(r0)) >> 31;
            }
            poly::pointwise_montgomery(tmp, c, &t0_hat[i]);
            poly::invntt_tomont(tmp);
            poly::centre_poly(tmp);
            reject |= poly::exceeds(tmp, par.gamma2);
            for n in 0..N {
                let with_ct0 = poly::freeze(wi.c[n] + tmp.c[n]);
                let bit = poly::make_hint(wi.c[n], with_ct0, par.gamma2);
                hint[i].c[n] = bit;
                ones += bit;
            }
        }
        reject |= (par.omega as i32 - ones) >> 31;
        if reject == 0 {
            break;
        }
        kappa = kappa.wrapping_add(l as u16);
    }
    let mut sig = vec![0u8; par.sig_len()];
    encode::sig_encode(&mut sig, par, ctilde, &z, &hint);
    packed.zeroize();
    sig
}

/// `μ = H(tr ‖ M', 64)` with `M'` given as consecutive parts.
fn mu_of(tr: &[u8; 64], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Shake256::new();
    h.update(tr);
    for p in parts {
        h.update(p);
    }
    let mut mu = [0u8; 64];
    h.finalize_xof().squeeze(&mut mu);
    mu
}

fn sign_parts(ps: ParamSet, sk: &[u8], parts: &[&[u8]], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let par = ps.params();
    let key = load_private(par, sk)?;
    let mu = mu_of(&key.tr, parts);
    Ok(sign_mu_internal(par, &key, &mu, rnd))
}

/// Algorithm 8, `ML-DSA.Verify_internal`, from `μ` (the caller has
/// hashed `tr ‖ M'`).
fn verify_mu_internal(par: &Params, pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> Result<(), Error> {
    if pk.len() != par.pk_len() {
        return Err(Error::BadPublicKey);
    }
    if sig.len() != par.sig_len() {
        return Err(Error::MalformedSignature);
    }
    let (k, l) = (par.k, par.l);
    let mut rho = [0u8; 32];
    let mut t1 = PolyVec::zero(k);
    encode::pk_decode(pk, &mut rho, &mut t1);
    let mut ctilde = [0u8; 64];
    let ctilde = &mut ctilde[..par.ctilde_len];
    let mut z = PolyVec::zero(l);
    let mut hint = PolyVec::zero(k);
    if !encode::sig_decode(sig, par, ctilde, &mut z, &mut hint) {
        return Err(Error::MalformedSignature);
    }
    if z.iter()
        .any(|p| poly::exceeds(p, par.gamma1 - par.beta) != 0)
    {
        return Err(Error::MalformedSignature);
    }
    let mut scratch = PolyVec::zero(4);
    let [c, acc, a, tmp] = &mut scratch[..] else {
        unreachable!()
    };
    sample::sample_in_ball(c, ctilde, par.tau);
    poly::ntt(c);
    for p in z.iter_mut() {
        poly::ntt(p);
    }
    // w'_Approx = NTT⁻¹(Â ∘ ẑ − ĉ ∘ NTT(t1 · 2^d)); w'1 = UseHint(h, ·).
    let mut h = Shake256::new();
    h.update(mu);
    let mut packed = [0u8; 32 * 6];
    let w1_len = 32 * par.w1_bits() as usize;
    for i in 0..k {
        row_times(acc, &rho, i, &z, a, tmp);
        for x in t1[i].c.iter_mut() {
            *x <<= D;
        }
        poly::ntt(&mut t1[i]);
        poly::pointwise_montgomery(tmp, c, &t1[i]);
        poly::sub_assign(acc, tmp);
        poly::reduce(acc);
        poly::invntt_tomont(acc);
        poly::freeze_poly(acc);
        for (x, &bit) in acc.c.iter_mut().zip(hint[i].c.iter()) {
            *x = poly::use_hint(bit != 0, *x, par.gamma2);
        }
        encode::w1_encode(&mut packed[..w1_len], acc, par);
        h.update(&packed[..w1_len]);
    }
    let mut check = [0u8; 64];
    let check = &mut check[..par.ctilde_len];
    h.finalize_xof().squeeze(check);
    if check == ctilde {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

fn verify_parts(ps: ParamSet, pk: &[u8], parts: &[&[u8]], sig: &[u8]) -> Result<(), Error> {
    let par = ps.params();
    if pk.len() != par.pk_len() {
        return Err(Error::BadPublicKey);
    }
    let tr = h64(&[pk]);
    let mu = mu_of(&tr, parts);
    verify_mu_internal(par, pk, &mu, sig)
}

fn check_ctx(ctx: &[u8]) -> Result<[u8; 1], Error> {
    u8::try_from(ctx.len())
        .map(|n| [n])
        .map_err(|_| Error::ContextTooLong)
}

// ── Public interface ───────────────────────────────────────────────

/// Algorithm 6 from the seed `ξ`: the encoded key pair.
pub fn keygen(ps: ParamSet, seed: &[u8; SEED_LEN]) -> KeyPair {
    let par = ps.params();
    let (key, public_key) = keygen_internal(par, seed);
    let mut private_key = Zeroizing::new(vec![0u8; par.sk_len()]);
    encode::sk_encode(
        &mut private_key,
        par,
        (&key.rho, &key.key, &key.tr),
        &key.s1,
        &key.s2,
        &key.t0,
    );
    KeyPair {
        public_key,
        private_key,
    }
}

/// The public key of `sk` (a seed or an expanded key). An expanded
/// key is checked for consistency: `t0` and `tr` must be those its
/// `ρ`, `s1` and `s2` imply.
pub fn public_key(ps: ParamSet, sk: &[u8]) -> Result<Vec<u8>, Error> {
    let par = ps.params();
    if sk.len() == SEED_LEN {
        let mut xi = Zeroizing::new([0u8; SEED_LEN]);
        xi.copy_from_slice(sk);
        return Ok(keygen_internal(par, &xi).1);
    }
    let key = load_private(par, sk)?;
    let mut t1 = compute_t(par, &key.rho, &key.s1, &key.s2);
    let t0 = split_t(&mut t1, par.k);
    let mut diff = 0i32;
    for (a, b) in t0.iter().zip(key.t0.iter()) {
        for (x, y) in a.c.iter().zip(b.c.iter()) {
            diff |= x ^ y;
        }
    }
    let mut pk = vec![0u8; par.pk_len()];
    encode::pk_encode(&mut pk, &key.rho, &t1);
    if diff != 0 || h64(&[&pk]) != key.tr {
        return Err(Error::BadPrivateKey);
    }
    Ok(pk)
}

/// Algorithm 2, `ML-DSA.Sign(sk, M, ctx)` with the caller's `rnd`
/// ([`DETERMINISTIC`] for the deterministic variant).
pub fn sign(
    ps: ParamSet,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_LEN],
) -> Result<Vec<u8>, Error> {
    let n = check_ctx(ctx)?;
    sign_parts(ps, sk, &[&[0], &n, ctx, msg], rnd)
}

/// Algorithm 3, `ML-DSA.Verify(pk, M, σ, ctx)`.
pub fn verify(ps: ParamSet, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
    let n = check_ctx(ctx)?;
    verify_parts(ps, pk, &[&[0], &n, ctx, msg], sig)
}

/// Algorithm 4, `HashML-DSA.Sign(sk, M, ctx, PH)`: hashes `msg`.
pub fn hash_sign(
    ps: ParamSet,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    ph: PreHash,
    rnd: &[u8; RND_LEN],
) -> Result<Vec<u8>, Error> {
    let mut d = [0u8; 64];
    let n = ph.digest(msg, &mut d);
    hash_sign_digest(ps, sk, &d[..n], ctx, ph, rnd)
}

/// Algorithm 4 with `PH(M)` computed by the caller.
pub fn hash_sign_digest(
    ps: ParamSet,
    sk: &[u8],
    digest: &[u8],
    ctx: &[u8],
    ph: PreHash,
    rnd: &[u8; RND_LEN],
) -> Result<Vec<u8>, Error> {
    let n = check_ctx(ctx)?;
    if digest.len() != ph.digest_len() {
        return Err(Error::BadDigest);
    }
    sign_parts(ps, sk, &[&[1], &n, ctx, &ph.oid(), digest], rnd)
}

/// Algorithm 5, `HashML-DSA.Verify(pk, M, σ, ctx, PH)`: hashes `msg`.
pub fn hash_verify(
    ps: ParamSet,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    ph: PreHash,
    sig: &[u8],
) -> Result<(), Error> {
    let mut d = [0u8; 64];
    let n = ph.digest(msg, &mut d);
    hash_verify_digest(ps, pk, &d[..n], ctx, ph, sig)
}

/// Algorithm 5 with `PH(M)` computed by the caller.
pub fn hash_verify_digest(
    ps: ParamSet,
    pk: &[u8],
    digest: &[u8],
    ctx: &[u8],
    ph: PreHash,
    sig: &[u8],
) -> Result<(), Error> {
    let n = check_ctx(ctx)?;
    if digest.len() != ph.digest_len() {
        return Err(Error::BadDigest);
    }
    verify_parts(ps, pk, &[&[1], &n, ctx, &ph.oid(), digest], sig)
}

/// Algorithm 7, `ML-DSA.Sign_internal(sk, M', rnd)`: `M'` already
/// carries the domain-separation prefix (or none, for the ACVP
/// internal interface).
pub fn sign_internal(
    ps: ParamSet,
    sk: &[u8],
    m_prime: &[u8],
    rnd: &[u8; RND_LEN],
) -> Result<Vec<u8>, Error> {
    sign_parts(ps, sk, &[m_prime], rnd)
}

/// Algorithm 8, `ML-DSA.Verify_internal(pk, M', σ)`.
pub fn verify_internal(ps: ParamSet, pk: &[u8], m_prime: &[u8], sig: &[u8]) -> Result<(), Error> {
    verify_parts(ps, pk, &[m_prime], sig)
}

/// Algorithm 7 from an externally computed `μ` (the "external μ"
/// split: a front end hashes the message, a key holder signs `μ`).
pub fn sign_mu(
    ps: ParamSet,
    sk: &[u8],
    mu: &[u8; MU_LEN],
    rnd: &[u8; RND_LEN],
) -> Result<Vec<u8>, Error> {
    let par = ps.params();
    let key = load_private(par, sk)?;
    Ok(sign_mu_internal(par, &key, mu, rnd))
}

/// Algorithm 8 from an externally computed `μ`.
pub fn verify_mu(ps: ParamSet, pk: &[u8], mu: &[u8; MU_LEN], sig: &[u8]) -> Result<(), Error> {
    verify_mu_internal(ps.params(), pk, mu, sig)
}

/// `μ` for pure ML-DSA: `H(H(pk, 64) ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64)`.
pub fn external_mu(ps: ParamSet, pk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<[u8; MU_LEN], Error> {
    let n = check_ctx(ctx)?;
    if pk.len() != ps.public_key_len() {
        return Err(Error::BadPublicKey);
    }
    let tr = h64(&[pk]);
    Ok(mu_of(&tr, &[&[0], &n, ctx, msg]))
}
