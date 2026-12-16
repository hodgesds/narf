// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/curve25519.c,
// include/crypto/curve25519.h (the same RFC 7748 function and the same
// all-zero output rejection; the code here is written from the RFC).
// Linux kernel credits: see LICENSES.md.

//! X25519 Diffie-Hellman (RFC 7748 §5), NARF's one implementation.
//!
//! The Montgomery ladder runs on [`crate::curve25519::FieldElement`]
//! (5×51-bit limbs). The conditional swap is a limb-wise masked XOR, so
//! no branch or index depends on a scalar bit, and the scalar is clamped
//! per RFC 7748 §5 (`k[0] &= 248; k[31] &= 127; k[31] |= 64`). The ladder
//! state and the clamped scalar are wiped before returning.
//!
//! [`x25519`] rejects an all-zero result (RFC 7748 §6.1 permits the
//! check; Linux's `curve25519()` returns false on it and its users fail
//! the exchange): a zero output means the peer sent a small-order point
//! and contributed nothing. [`x25519_raw`] returns the bare function
//! value for constructions that specify no such check (X-Wing).
//!
//! References (public-only):
//! - RFC 7748 §5 (the function, `A = 486662`, `a24 = 121665`, base
//!   point `u = 9`), §5.2 (test vectors), §6.1 (Alice/Bob exchange).
//!   <https://datatracker.ietf.org/doc/html/rfc7748>

use zeroize::Zeroize;

use crate::curve25519::FieldElement;

/// Scalar, point and output length.
pub const KEY_LEN: usize = 32;

/// The X25519 base point, `u = 9` (RFC 7748 §4.1), little-endian.
pub const BASE_POINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// `a24 = (A − 2) / 4 = 121665` for Curve25519 (`A = 486662`).
const A24: FieldElement = FieldElement::from_bytes(&{
    let mut b = [0u8; 32];
    b[0] = 0x41;
    b[1] = 0xdb;
    b[2] = 0x01;
    b
});

/// Swap `a` and `b` when `swap == 1`, leave them when `swap == 0`,
/// without branching on `swap`.
fn cswap(swap: u64, a: &mut FieldElement, b: &mut FieldElement) {
    let mask = 0u64.wrapping_sub(swap & 1) as i64;
    for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
        let t = mask & (*x ^ *y);
        *x ^= t;
        *y ^= t;
    }
}

/// RFC 7748 §5 clamping (`decodeScalar25519`).
pub fn clamp(k: &mut [u8; 32]) {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

/// The X25519 function value `X25519(k, u)` with no output check.
/// The top bit of `u` is ignored (`decodeUCoordinate`). On x86_64 with
/// BMI2 and ADX it runs the 64-bit-limb ladder in
/// `arch::x86_64::curve25519`, as Linux's `curve25519_use_bmi2_adx`
/// branch does.
pub fn x25519_raw(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    if let Some(out) = crate::arch::x86_64::curve25519::x25519_raw(scalar, u) {
        return out;
    }
    x25519_raw_portable(scalar, u)
}

/// [`x25519_raw`] on the 51-bit-limb field arithmetic, on every CPU.
pub(crate) fn x25519_raw_portable(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    clamp(&mut k);

    let x1 = FieldElement::from_bytes(u);
    let mut x2 = FieldElement::ONE;
    let mut z2 = FieldElement::ZERO;
    let mut x3 = x1;
    let mut z3 = FieldElement::ONE;
    let mut swap = 0u64;

    // RFC 7748 §5 ladder, bits 254 down to 0.
    for t in (0..=254).rev() {
        let k_t = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = k_t;

        let a = x2.add(&z2);
        let aa = a.square();
        let b = x2.sub(&z2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).square();
        z3 = x1.mul(&da.sub(&cb).square());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&A24.mul(&e)));
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);

    let mut out = x2.mul(&z2.invert());
    let bytes = out.to_bytes();
    k.zeroize();
    for fe in [&mut x2, &mut z2, &mut x3, &mut z3, &mut out] {
        fe.0.zeroize();
    }
    bytes
}

/// `X25519(scalar, point)`, or `None` when the result is all zero
/// (a small-order `point`; RFC 7748 §6.1, Linux `curve25519()`).
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> Option<[u8; 32]> {
    checked(x25519_raw, scalar, point)
}

/// `raw(scalar, point)`, or `None` (the output wiped) when it is all
/// zero.
fn checked(
    raw: fn(&[u8; 32], &[u8; 32]) -> [u8; 32],
    scalar: &[u8; 32],
    point: &[u8; 32],
) -> Option<[u8; 32]> {
    let mut out = raw(scalar, point);
    // Constant-time zero test: OR every byte together.
    let acc = out.iter().fold(0u8, |a, &b| a | b);
    if subtle::ConstantTimeEq::ct_eq(&acc, &0).into() {
        out.zeroize();
        return None;
    }
    Some(out)
}

/// The public key `X25519(scalar, 9)`, or `None` for an all-zero
/// `scalar` (Linux `curve25519_generate_public()` refuses it).
pub fn x25519_public(scalar: &[u8; 32]) -> Option<[u8; 32]> {
    public_with(x25519_raw, scalar)
}

/// [`x25519_public`] over `raw`.
fn public_with(raw: fn(&[u8; 32], &[u8; 32]) -> [u8; 32], scalar: &[u8; 32]) -> Option<[u8; 32]> {
    let acc = scalar.iter().fold(0u8, |a, &b| a | b);
    if bool::from(subtle::ConstantTimeEq::ct_eq(&acc, &0)) {
        return None;
    }
    checked(raw, scalar, &BASE_POINT)
}

#[cfg(feature = "kernel")]
pub(crate) mod api {
    //! X25519 in the crypto API as kpp `curve25519` (the name Linux's
    //! former `crypto/curve25519-generic.c` registered; v7.3 keeps the
    //! function in `lib/crypto/curve25519.c`): 32-byte secret, public
    //! value and shared secret; an all-zero secret or shared secret is
    //! [`CryptoError::BadKey`].

    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use crate::api::testmgr::KppVector;
    use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, Imp, Kind, KppImpl};

    struct Curve25519;

    impl KppImpl for Curve25519 {
        fn public_key(&self, secret: &[u8]) -> CryptoFuture {
            let Ok(k) = <&[u8; 32]>::try_from(secret) else {
                return ready(Err(CryptoError::BadKey));
            };
            ready(
                // The generic driver stays on the portable ladder: it is
                // the reference for the CPU ones (`curve25519-x86`).
                super::public_with(super::x25519_raw_portable, k)
                    .map(|p| p.to_vec())
                    .ok_or(CryptoError::BadKey),
            )
        }

        fn shared_secret(&self, secret: &[u8], peer: Vec<u8>) -> CryptoFuture {
            let (Ok(k), Ok(u)) = (
                <&[u8; 32]>::try_from(secret),
                <&[u8; 32]>::try_from(peer.as_slice()),
            ) else {
                return ready(Err(CryptoError::BadKey));
            };
            ready(
                super::checked(super::x25519_raw_portable, k, u)
                    .map(|z| z.to_vec())
                    .ok_or(CryptoError::BadKey),
            )
        }
    }

    // RFC 7748 §6.1 (Alice's key pair, Bob's public key) and §5.2's
    // first function vector (no public value: the scalar is unclamped
    // input). Both were rechecked with OpenSSL 3.5 via Python
    // `cryptography`.
    static CURVE25519_KAT: &[KppVector] = &[
        KppVector {
            secret: "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            public: "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            peer: "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            shared: "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        },
        KppVector {
            secret: "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            public: "",
            peer: "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            shared: "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        },
    ];

    /// Key-agreement vectors of `curve25519`.
    pub(crate) fn kpp_kat(name: &str) -> Option<&'static [KppVector]> {
        (name == "curve25519").then_some(CURVE25519_KAT)
    }

    /// The generic `curve25519` registration.
    pub(crate) fn algorithms() -> Vec<(AlgInfo, Imp)> {
        alloc::vec![(
            AlgInfo {
                name: String::from("curve25519"),
                driver: String::from("curve25519-generic"),
                priority: crate::api::PRIORITY_GENERIC,
                kind: Kind::Kpp,
                block_size: 0,
                out_size: super::KEY_LEN,
                iv_size: 0,
                key_sizes: Vec::new(),
                offload: false,
            },
            Imp::Kpp(Arc::new(Curve25519)),
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
        }
        out
    }

    /// RFC 7748 §5.2 function vectors.
    #[test]
    fn rfc7748_function_vectors() {
        let cases = [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ];
        for (k, u, out) in cases {
            assert_eq!(x25519(&arr32(k), &arr32(u)), Some(arr32(out)));
        }
    }

    /// RFC 7748 §5.2 iterated test: 1 and 1,000 iterations.
    #[test]
    fn rfc7748_iterated() {
        let mut k = BASE_POINT;
        let mut u = BASE_POINT;
        for i in 1..=1000 {
            let r = x25519_raw(&k, &u);
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(
                    k,
                    arr32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
                );
            }
        }
        assert_eq!(
            k,
            arr32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    /// RFC 7748 §6.1 Diffie-Hellman.
    #[test]
    fn rfc7748_alice_bob() {
        let a = arr32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = arr32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let pa = arr32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let pb = arr32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let k = arr32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519_public(&a), Some(pa));
        assert_eq!(x25519_public(&b), Some(pb));
        assert_eq!(x25519(&a, &pb), Some(k));
        assert_eq!(x25519(&b, &pa), Some(k));
    }

    /// Small-order points give an all-zero result, which is refused;
    /// the top bit of `u` is ignored.
    #[test]
    fn rejects_zero_and_masks_top_bit() {
        let a = arr32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let mut one = [0u8; 32];
        one[0] = 1;
        for low in [[0u8; 32], one] {
            assert_eq!(x25519(&a, &low), None);
            assert_eq!(x25519_raw(&a, &low), [0u8; 32]);
        }
        assert_eq!(x25519_public(&[0u8; 32]), None);
        let pb = arr32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let mut high = pb;
        high[31] |= 0x80;
        assert_eq!(x25519(&a, &high), x25519(&a, &pb));
    }
}
