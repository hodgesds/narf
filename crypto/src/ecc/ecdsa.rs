// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/ecdsa.c, crypto/ecdh.c,
// crypto/ecc.c.
// Linux kernel credits: see LICENSES.md.

//! ECDSA (FIPS 186-5 §6.4) and ECDH (SP 800-56A rev. 3 §5.7.1.2) over
//! the generic curves.
//!
//! Encodings follow NARF's `ecdsa-nist-p256` / `ecdh-nist-p256`:
//! private keys are the `len`-byte big-endian scalar in `[1, n − 1]`,
//! ECDSA public keys the uncompressed SEC 1 point `04 ‖ X ‖ Y`, ECDH
//! public values `X ‖ Y`, signatures `r ‖ s` (IEEE P1363, `len` bytes
//! each), the ECDH shared secret the `len`-byte X coordinate.
//!
//! The digest is converted as FIPS 186-5 and Linux `ecdsa_verify` do:
//! its leftmost `nbits` bits (`bits2int`, RFC 6979 §2.3.2), reduced
//! modulo `n`. Signing (behind the crate's `ecdsa-sign` feature, as for
//! P-256) uses RFC 6979 deterministic nonces with the HMAC hash chosen
//! by digest length (20, 28, 32, 48 or 64 bytes: SHA-1, SHA-224,
//! SHA-256, SHA-384, SHA-512; any other length: SHA-512).

use alloc::vec::Vec;
use zeroize::Zeroizing;

use super::point::Point;
use super::{limbs_from_be, Curve};

/// `bits2int` (RFC 6979 §2.3.2): the leftmost `nbits` bits of `b` as
/// an integer below `2^nbits`.
fn bits2int<const N: usize>(c: &Curve<N>, b: &[u8]) -> [u64; N] {
    let take = b.len().min(c.len);
    let mut x = limbs_from_be::<N>(&b[..take]).unwrap_or([0; N]);
    if 8 * b.len() > c.nbits {
        // The prefix holds 8·len bits; drop the excess low bits.
        let shift = 8 * take - c.nbits;
        if shift > 0 {
            for j in 0..N {
                let hi = if j + 1 < N {
                    x[j + 1] << (64 - shift)
                } else {
                    0
                };
                x[j] = (x[j] >> shift) | hi;
            }
        }
    }
    x
}

/// `x mod n` for `x < 2^nbits < 2n` (one masked subtraction).
fn reduce_n<const N: usize>(c: &Curve<N>, x: &[u64; N]) -> [u64; N] {
    let lt = c.n.is_reduced(x);
    let mut d = [0u64; N];
    let mut borrow = 0u64;
    for j in 0..N {
        let (v, b1) = x[j].overflowing_sub(c.n.m[j]);
        let (v, b2) = v.overflowing_sub(borrow);
        d[j] = v;
        borrow = u64::from(b1 | b2);
    }
    super::select(x, &d, lt)
}

/// The private scalar of `sk` (`len` bytes, `1 <= d < n`), plain form.
pub fn private_scalar<const N: usize>(c: &Curve<N>, sk: &[u8]) -> Option<Zeroizing<[u64; N]>> {
    if sk.len() != c.len {
        return None;
    }
    let d = Zeroizing::new(limbs_from_be::<N>(sk)?);
    let ok = c.n.is_reduced(&d) & !c.n.is_zero(&d);
    (ok != 0).then_some(d)
}

/// `d·G` as `X ‖ Y`.
pub fn public_xy<const N: usize>(c: &Curve<N>, sk: &[u8]) -> Option<Vec<u8>> {
    let d = private_scalar(c, sk)?;
    c.encode_xy(&c.mul(&d, &c.generator()))
}

/// The ECDH shared secret: the X coordinate of `d·Q` for the peer's
/// `X ‖ Y` (validated on the curve; SP 800-56A full public-key
/// validation, the cofactor being one).
pub fn ecdh<const N: usize>(c: &Curve<N>, sk: &[u8], peer_xy: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let d = private_scalar(c, sk)?;
    let q = c.decode_xy(peer_xy)?;
    let mut z = Zeroizing::new(c.encode_xy(&c.mul(&d, &q))?);
    z.truncate(c.len);
    Some(z)
}

/// The public point of an uncompressed SEC 1 encoding `04 ‖ X ‖ Y`.
pub fn decode_public<const N: usize>(c: &Curve<N>, pk: &[u8]) -> Option<Point<N>> {
    match pk.split_first() {
        Some((0x04, xy)) => c.decode_xy(xy),
        _ => None,
    }
}

/// Verify `r ‖ s` (each `len` bytes) over `digest` under the SEC 1
/// public key `pk`.
pub fn verify<const N: usize>(c: &Curve<N>, pk: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    if sig.len() != 2 * c.len {
        return false;
    }
    let Some(q) = decode_public(c, pk) else {
        return false;
    };
    let (Some(r), Some(s)) = (
        limbs_from_be::<N>(&sig[..c.len]),
        limbs_from_be::<N>(&sig[c.len..]),
    ) else {
        return false;
    };
    let f = &c.n;
    let in_range = |v: &[u64; N]| f.is_reduced(v) & !f.is_zero(v) != 0;
    if !in_range(&r) || !in_range(&s) {
        return false;
    }
    let e = f.to_mont(&reduce_n(c, &bits2int(c, digest)));
    let w = f.invert(&f.to_mont(&s));
    let u1 = f.from_mont(&f.mul(&e, &w));
    let u2 = f.from_mont(&f.mul(&f.to_mont(&r), &w));
    let sum = c.add(&c.mul(&u1, &c.generator()), &c.mul(&u2, &q));
    let Some((x, _)) = c.to_affine(&sum) else {
        return false;
    };
    let v = reduce_n(c, &c.p.from_mont(&x));
    f.eq(&v, &r) != 0
}

#[cfg(feature = "ecdsa-sign")]
mod sign {
    use super::*;
    use crate::ecc::limbs_to_be;
    use sha2::Digest;

    /// The RFC 6979 HMAC hash for a digest of `len` bytes.
    #[derive(Clone, Copy)]
    enum Mac {
        Sha1,
        Sha224,
        Sha256,
        Sha384,
        Sha512,
    }

    impl Mac {
        fn for_digest(len: usize) -> Self {
            match len {
                20 => Mac::Sha1,
                28 => Mac::Sha224,
                32 => Mac::Sha256,
                48 => Mac::Sha384,
                _ => Mac::Sha512,
            }
        }

        fn block(self) -> usize {
            match self {
                Mac::Sha1 | Mac::Sha224 | Mac::Sha256 => 64,
                Mac::Sha384 | Mac::Sha512 => 128,
            }
        }

        fn hash(self, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
            fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
                let mut d = D::new();
                parts.iter().for_each(|p| d.update(p));
                d.finalize().to_vec()
            }
            Zeroizing::new(match self {
                Mac::Sha1 => {
                    let mut all = Zeroizing::new(Vec::new());
                    parts.iter().for_each(|p| all.extend_from_slice(p));
                    crate::pbkdf2_sha1::sha1(&all).to_vec()
                }
                Mac::Sha224 => run::<sha2::Sha224>(parts),
                Mac::Sha256 => run::<sha2::Sha256>(parts),
                Mac::Sha384 => run::<sha2::Sha384>(parts),
                Mac::Sha512 => run::<sha2::Sha512>(parts),
            })
        }

        /// HMAC with a key no longer than the block (always `hlen` here).
        fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
            let mut ipad = Zeroizing::new(alloc::vec![0x36u8; self.block()]);
            let mut opad = Zeroizing::new(alloc::vec![0x5cu8; self.block()]);
            for (i, k) in key.iter().enumerate() {
                ipad[i] ^= k;
                opad[i] ^= k;
            }
            let mut inner: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
            inner.push(&ipad);
            inner.extend_from_slice(parts);
            let ih = self.hash(&inner);
            self.hash(&[&opad, &ih])
        }
    }

    /// The RFC 6979 §3.2 nonce stream for key `x` (`len` bytes) and
    /// message digest `h`.
    struct Rfc6979<'a, const N: usize> {
        c: &'a Curve<N>,
        mac: Mac,
        k: Zeroizing<Vec<u8>>,
        v: Zeroizing<Vec<u8>>,
    }

    impl<'a, const N: usize> Rfc6979<'a, N> {
        fn new(c: &'a Curve<N>, x: &[u8], h: &[u8]) -> Self {
            let mac = Mac::for_digest(h.len());
            let hlen = mac.hash(&[]).len();
            let z = reduce_n(c, &bits2int(c, h));
            let mut h1 = Zeroizing::new(alloc::vec![0u8; c.len]);
            limbs_to_be(&z, &mut h1);
            let mut k = Zeroizing::new(alloc::vec![0u8; hlen]);
            let mut v = Zeroizing::new(alloc::vec![1u8; hlen]);
            for sep in [0u8, 1] {
                k = mac.hmac(&k, &[&v, &[sep], x, &h1]);
                v = mac.hmac(&k, &[&v]);
            }
            Self { c, mac, k, v }
        }

        /// The next candidate `k` in `[1, n − 1]`.
        fn next(&mut self) -> Zeroizing<[u64; N]> {
            loop {
                let mut t = Zeroizing::new(Vec::with_capacity(self.c.len + 64));
                while 8 * t.len() < self.c.nbits {
                    self.v = self.mac.hmac(&self.k, &[&self.v]);
                    t.extend_from_slice(&self.v);
                }
                let cand = Zeroizing::new(bits2int(self.c, &t));
                let ok = self.c.n.is_reduced(&cand) & !self.c.n.is_zero(&cand);
                if ok != 0 {
                    return cand;
                }
                self.k = self.mac.hmac(&self.k, &[&self.v, &[0u8]]);
                self.v = self.mac.hmac(&self.k, &[&self.v]);
            }
        }
    }

    /// Sign `digest` with private key `sk` (`len` bytes): `r ‖ s`.
    pub fn sign<const N: usize>(c: &Curve<N>, sk: &[u8], digest: &[u8]) -> Option<Vec<u8>> {
        let d = private_scalar(c, sk)?;
        let f = &c.n;
        let e = f.to_mont(&reduce_n(c, &bits2int(c, digest)));
        let dm = Zeroizing::new(f.to_mont(&d));
        let mut nonces = Rfc6979::new(c, sk, digest);
        // r = 0 or s = 0 has probability ~2^-380; bound the loop anyway.
        for _ in 0..64 {
            let k = nonces.next();
            let (x, _) = c.to_affine(&c.mul(&k, &c.generator()))?;
            let r = reduce_n(c, &c.p.from_mont(&x));
            if f.is_zero(&r) != 0 {
                continue;
            }
            let km = Zeroizing::new(f.to_mont(&k));
            let kinv = Zeroizing::new(f.invert(&km));
            let rd = Zeroizing::new(f.mul(&f.to_mont(&r), &dm));
            let s = f.from_mont(&f.mul(&kinv, &f.add(&e, &rd)));
            if f.is_zero(&s) != 0 {
                continue;
            }
            let mut out = alloc::vec![0u8; 2 * c.len];
            limbs_to_be(&r, &mut out[..c.len]);
            limbs_to_be(&s, &mut out[c.len..]);
            return Some(out);
        }
        None
    }
}

#[cfg(feature = "ecdsa-sign")]
pub use sign::sign;

#[cfg(test)]
#[path = "ecc_tests.rs"]
mod host_tests;
