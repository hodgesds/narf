// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/curve25519.h (an
// ADX/BMI2 field arithmetic exists there; no code taken),
// lib/crypto/curve25519.c.
// Linux kernel credits: see LICENSES.md.

//! X25519 (RFC 7748 §5) on BMI2 + ADX: field elements as four 64-bit
//! limbs, the 256 × 256-bit product with `mulx` and two independent
//! carry chains (`adcx` on CF, `adox` on OF; Intel, "New Instructions
//! Supporting Large Integer Arithmetic on Intel Architecture
//! Processors", 2012), reduced mod `p = 2^255 - 19` by folding the high
//! half back times 38 (`2^256 ≡ 38`).
//!
//! Elements stay below 2^256 between operations and are fully reduced
//! only for output. Nothing branches on or indexes by secret data: the
//! ladder swaps with masks, carries are arithmetic, and `mulx` /
//! `adcx` / `adox` take constant time. These are general-purpose-register
//! instructions, so no SIMD section is needed.
//!
//! [`crate::x25519::x25519_raw`] uses this when the CPU has both
//! extensions; the 51-bit-limb [`crate::curve25519::FieldElement`] code
//! is the portable path.

use zeroize::Zeroize;

use crate::simd::caps;

/// A field element: four little-endian 64-bit limbs, value below 2^256.
type Fe = [u64; 4];

/// Whether this CPU has BMI2 (`mulx`) and ADX (`adcx` / `adox`).
pub(crate) fn supported() -> bool {
    let c = caps();
    c.bmi2 && c.adx
}

/// One row of the schoolbook product: `t[p0..=p5] += a[i] · b`, `a[i]`
/// already in `rdx`, `rax` zero. `$p5` is omitted for the last row, whose
/// carry out is zero (the product is below 2^512).
macro_rules! row {
    ($ai:literal, $p0:literal, $p1:literal, $p2:literal, $p3:literal, $p4:literal $(, $p5:literal)?) => {
        concat!(
            "mov rdx, qword ptr [{a} + ", $ai, "]\n",
            "xor eax, eax\n",
            "mulx r15, r14, qword ptr [{b}]\n",
            "adcx ", $p0, ", r14\n",
            "adox ", $p1, ", r15\n",
            "mulx r15, r14, qword ptr [{b} + 8]\n",
            "adcx ", $p1, ", r14\n",
            "adox ", $p2, ", r15\n",
            "mulx r15, r14, qword ptr [{b} + 16]\n",
            "adcx ", $p2, ", r14\n",
            "adox ", $p3, ", r15\n",
            "mulx r15, r14, qword ptr [{b} + 24]\n",
            "adcx ", $p3, ", r14\n",
            "adox ", $p4, ", r15\n",
            "adcx ", $p4, ", rax\n",
            $("adcx ", $p5, ", rax\n", "adox ", $p5, ", rax\n",)?
        )
    };
}

/// The 512-bit product `a · b`.
///
/// # Safety
/// The CPU has BMI2 and ADX.
unsafe fn mul_wide(a: &Fe, b: &Fe) -> [u64; 8] {
    let mut t = [0u64; 8];
    // SAFETY: BMI2 and ADX per the contract; reads 32 bytes each from
    // `a` and `b`, writes the 64 bytes of `t`. Product position k lives
    // in r8..r13 cyclically, each stored once final and then reused.
    unsafe {
        core::arch::asm!(
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "xor r12d, r12d",
            "xor r13d, r13d",
            row!("0", "r8", "r9", "r10", "r11", "r12", "r13"),
            "mov qword ptr [{t}], r8",
            "xor r8d, r8d",
            row!("8", "r9", "r10", "r11", "r12", "r13", "r8"),
            "mov qword ptr [{t} + 8], r9",
            "xor r9d, r9d",
            row!("16", "r10", "r11", "r12", "r13", "r8", "r9"),
            "mov qword ptr [{t} + 16], r10",
            row!("24", "r11", "r12", "r13", "r8", "r9"),
            "mov qword ptr [{t} + 24], r11",
            "mov qword ptr [{t} + 32], r12",
            "mov qword ptr [{t} + 40], r13",
            "mov qword ptr [{t} + 48], r8",
            "mov qword ptr [{t} + 56], r9",
            a = in(reg) a.as_ptr(),
            b = in(reg) b.as_ptr(),
            t = in(reg) t.as_mut_ptr(),
            out("rax") _, out("rdx") _,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
            out("r12") _, out("r13") _, out("r14") _, out("r15") _,
            options(nostack),
        );
    }
    t
}

/// `x + c · 38` folded until it fits 256 bits (`c` the bits above).
fn fold(mut r: Fe, c: u64) -> Fe {
    // c · 38 < 2^70 at most here, so two passes settle it: the second
    // carry is 0 or 1, and when it is 1 the low limbs are tiny.
    let mut acc = u128::from(c) * 38;
    for l in r.iter_mut() {
        acc += u128::from(*l);
        *l = acc as u64;
        acc >>= 64;
    }
    let mut acc = acc * 38;
    for l in r.iter_mut() {
        acc += u128::from(*l);
        *l = acc as u64;
        acc >>= 64;
    }
    r
}

/// `a · b mod p` (below 2^256).
fn mul(a: &Fe, b: &Fe) -> Fe {
    // SAFETY: only reached through `x25519_raw`, which checked BMI2/ADX.
    let mut t = unsafe { mul_wide(a, b) };
    let mut r = [0u64; 4];
    let mut acc = 0u128;
    let (lo, hi) = t.split_at(4);
    for ((o, &l), &h) in r.iter_mut().zip(lo).zip(hi) {
        acc += u128::from(l) + u128::from(h) * 38;
        *o = acc as u64;
        acc >>= 64;
    }
    t.zeroize();
    fold(r, acc as u64)
}

fn sqr(a: &Fe) -> Fe {
    mul(a, a)
}

/// `a + b mod p`.
fn add(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut acc = 0u128;
    for ((o, &x), &y) in r.iter_mut().zip(a).zip(b) {
        acc += u128::from(x) + u128::from(y);
        *o = acc as u64;
        acc >>= 64;
    }
    fold(r, acc as u64)
}

/// `a - b mod p`: a borrow out of 2^256 is a surplus of `2^256 ≡ 38`,
/// taken back off (twice at most).
fn sub(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    for ((o, &x), &y) in r.iter_mut().zip(a).zip(b) {
        let (d, b1) = x.overflowing_sub(y);
        let (d, b2) = d.overflowing_sub(borrow);
        *o = d;
        borrow = u64::from(b1 | b2);
    }
    for _ in 0..2 {
        let mut take = borrow * 38;
        for l in r.iter_mut() {
            let (d, b1) = l.overflowing_sub(take);
            *l = d;
            take = u64::from(b1);
        }
        borrow = take;
    }
    r
}

/// `a · 121665 mod p` (`a24`).
fn mul_a24(a: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut acc = 0u128;
    for (o, &x) in r.iter_mut().zip(a) {
        acc += u128::from(x) * 121_665;
        *o = acc as u64;
        acc >>= 64;
    }
    fold(r, acc as u64)
}

fn sqr_n(a: &Fe, n: usize) -> Fe {
    let mut r = sqr(a);
    for _ in 1..n {
        r = sqr(&r);
    }
    r
}

/// `z^(p-2)` (Fermat inversion): `z^(2^255 - 21)` by 254 squarings and
/// 11 multiplications, the chain of Bernstein, "Curve25519: new
/// Diffie-Hellman speed records" (PKC 2006).
fn invert(z: &Fe) -> Fe {
    let z2 = sqr(z);
    let z9 = mul(&sqr_n(&z2, 2), z);
    let z11 = mul(&z9, &z2);
    let z_5_0 = mul(&sqr(&z11), &z9);
    let z_10_0 = mul(&sqr_n(&z_5_0, 5), &z_5_0);
    let z_20_0 = mul(&sqr_n(&z_10_0, 10), &z_10_0);
    let z_40_0 = mul(&sqr_n(&z_20_0, 20), &z_20_0);
    let z_50_0 = mul(&sqr_n(&z_40_0, 10), &z_10_0);
    let z_100_0 = mul(&sqr_n(&z_50_0, 50), &z_50_0);
    let z_200_0 = mul(&sqr_n(&z_100_0, 100), &z_100_0);
    let z_250_0 = mul(&sqr_n(&z_200_0, 50), &z_50_0);
    mul(&sqr_n(&z_250_0, 5), &z11)
}

/// The canonical little-endian encoding (value reduced below `p`).
fn to_bytes(a: &Fe) -> [u8; 32] {
    // Below 2^256: fold bit 255 and up back as 19, leaving < 2^255 + 2^6.
    let top = a[3] >> 63;
    let mut r = *a;
    r[3] &= (1 << 63) - 1;
    let mut acc = u128::from(top) * 19;
    for l in r.iter_mut() {
        acc += u128::from(*l);
        *l = acc as u64;
        acc >>= 64;
    }
    // Subtract p when r ≥ p, i.e. when r + 19 reaches 2^255.
    let mut g = [0u64; 4];
    let mut acc = 19u128;
    for (o, &x) in g.iter_mut().zip(&r) {
        acc += u128::from(x);
        *o = acc as u64;
        acc >>= 64;
    }
    let mask = 0u64.wrapping_sub(g[3] >> 63);
    g[3] &= (1 << 63) - 1;
    let mut out = [0u8; 32];
    for ((chunk, &x), &y) in out.chunks_exact_mut(8).zip(&r).zip(&g) {
        chunk.copy_from_slice(&((x & !mask) | (y & mask)).to_le_bytes());
    }
    r.zeroize();
    g.zeroize();
    out
}

fn from_bytes(b: &[u8; 32]) -> Fe {
    let mut r: Fe = core::array::from_fn(|i| {
        let mut w = [0u8; 8];
        w.copy_from_slice(&b[8 * i..8 * i + 8]);
        u64::from_le_bytes(w)
    });
    // decodeUCoordinate: the top bit is ignored.
    r[3] &= (1 << 63) - 1;
    r
}

/// Swap `a` and `b` when `swap` is 1, with masks.
fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for (x, y) in a.iter_mut().zip(b.iter_mut()) {
        let t = mask & (*x ^ *y);
        *x ^= t;
        *y ^= t;
    }
}

/// `X25519(k, u)` with the scalar clamped (RFC 7748 §5), or None when
/// the CPU lacks BMI2 or ADX.
pub(crate) fn x25519_raw(scalar: &[u8; 32], u: &[u8; 32]) -> Option<[u8; 32]> {
    if !supported() {
        return None;
    }
    let mut k = *scalar;
    crate::x25519::clamp(&mut k);
    let x1 = from_bytes(u);
    let mut x2: Fe = [1, 0, 0, 0];
    let mut z2: Fe = [0; 4];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0];
    let mut swap = 0u64;
    for t in (0..=254).rev() {
        let k_t = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = k_t;
        let a = add(&x2, &z2);
        let aa = sqr(&a);
        let b = sub(&x2, &z2);
        let bb = sqr(&b);
        let e = sub(&aa, &bb);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);
        x3 = sqr(&add(&da, &cb));
        z3 = mul(&x1, &sqr(&sub(&da, &cb)));
        x2 = mul(&aa, &bb);
        z2 = mul(&e, &add(&aa, &mul_a24(&e)));
    }
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);
    let mut zi = invert(&z2);
    let mut r = mul(&x2, &zi);
    let out = to_bytes(&r);
    k.zeroize();
    for fe in [&mut x2, &mut z2, &mut x3, &mut z3, &mut zi, &mut r] {
        fe.zeroize();
    }
    Some(out)
}

#[cfg(feature = "kernel")]
pub(crate) mod api {
    //! kpp `curve25519` on BMI2/ADX as `curve25519-x86`, the driver name
    //! of Linux's former `arch/x86/crypto/curve25519-x86_64.c` (v7.3
    //! keeps only the library branch). Same contract as
    //! `curve25519-generic`: 32-byte values, an all-zero secret or
    //! shared secret is [`CryptoError::BadKey`].

    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use subtle::ConstantTimeEq;
    use zeroize::Zeroize;

    use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, Imp, Kind, KppImpl};
    use crate::arch::register_cpu;

    struct Curve25519Adx;

    /// Whether every byte of `b` is zero, without branching on them.
    fn all_zero(b: &[u8; 32]) -> bool {
        bool::from(b.iter().fold(0u8, |a, &x| a | x).ct_eq(&0))
    }

    /// `X25519(k, u)` on BMI2/ADX; an all-zero result is `BadKey`.
    fn exchange(k: &[u8; 32], u: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let Some(mut out) = super::x25519_raw(k, u) else {
            return Err(CryptoError::Hardware);
        };
        let r = if all_zero(&out) {
            Err(CryptoError::BadKey)
        } else {
            Ok(out.to_vec())
        };
        out.zeroize();
        r
    }

    impl KppImpl for Curve25519Adx {
        fn public_key(&self, secret: &[u8]) -> CryptoFuture {
            let Ok(k) = <&[u8; 32]>::try_from(secret) else {
                return ready(Err(CryptoError::BadKey));
            };
            if all_zero(k) {
                return ready(Err(CryptoError::BadKey));
            }
            ready(exchange(k, &crate::x25519::BASE_POINT))
        }

        fn shared_secret(&self, secret: &[u8], peer: Vec<u8>) -> CryptoFuture {
            let (Ok(k), Ok(u)) = (
                <&[u8; 32]>::try_from(secret),
                <&[u8; 32]>::try_from(peer.as_slice()),
            ) else {
                return ready(Err(CryptoError::BadKey));
            };
            ready(exchange(k, u))
        }
    }

    /// Register `curve25519-x86` when the CPU has BMI2 and ADX.
    pub(crate) fn register(failed: &mut Vec<String>) {
        if !super::supported() {
            return;
        }
        let info = AlgInfo {
            name: String::from("curve25519"),
            driver: String::from("curve25519-x86"),
            priority: crate::api::PRIORITY_CPU,
            kind: Kind::Kpp,
            block_size: 0,
            out_size: crate::x25519::KEY_LEN,
            iv_size: 0,
            key_sizes: Vec::new(),
            offload: false,
        };
        register_cpu(info, Imp::Kpp(Arc::new(Curve25519Adx)), failed);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    /// RFC 7748 §5.2, both vectors.
    #[test]
    fn rfc7748_vectors() {
        if !supported() {
            std::eprintln!("no BMI2/ADX; skipped");
            return;
        }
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
        for (k, u, want) in cases {
            assert_eq!(x25519_raw(&hex32(k), &hex32(u)), Some(hex32(want)));
        }
    }

    /// RFC 7748 §5.2 iterated: 1 and 1000 rounds.
    #[test]
    fn rfc7748_iterated() {
        if !supported() {
            return;
        }
        let mut k = crate::x25519::BASE_POINT;
        let mut u = crate::x25519::BASE_POINT;
        for i in 1..=1000 {
            let r = x25519_raw(&k, &u).unwrap();
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(
                    k,
                    hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
                );
            }
        }
        assert_eq!(
            k,
            hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    /// Agrees with the 51-bit-limb ladder, including non-canonical
    /// inputs (u ≥ p, top bit set) and edge field values.
    #[test]
    fn matches_portable() {
        if !supported() {
            return;
        }
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut special = std::vec::Vec::new();
        special.push([0xffu8; 32]);
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        special.push(p);
        p[0] = 0xec;
        special.push(p);
        special.push([0u8; 32]);
        let mut one = [0u8; 32];
        one[0] = 1;
        special.push(one);
        for i in 0..64 {
            let k: [u8; 32] = core::array::from_fn(|_| next() as u8);
            let u: [u8; 32] = if i < special.len() {
                special[i]
            } else {
                core::array::from_fn(|_| next() as u8)
            };
            assert_eq!(
                x25519_raw(&k, &u),
                Some(crate::x25519::x25519_raw_portable(&k, &u)),
                "case {i}"
            );
        }
    }
}
