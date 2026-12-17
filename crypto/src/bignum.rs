// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/mpi/mpi-pow.c,
// lib/crypto/mpi/mpih-mul.c, crypto/rsa.c.
// Linux kernel credits: see LICENSES.md.

//! Multi-precision natural numbers for RSA (Linux's MPI library has the
//! same role under `crypto/rsa.c`).
//!
//! Numbers are little-endian vectors of 64-bit limbs on the heap: an
//! RSA-4096 operand is 512 bytes and the exponentiation window table
//! sixteen of them, which do not belong on a kernel stack. Every limb
//! vector is [`Zeroizing`], so private exponents, primes and CRT
//! intermediates are wiped when they drop.
//!
//! Arithmetic modulo an odd `m` is Montgomery's ([`Monty`]): CIOS
//! multiplication with a final masked subtraction, so the instruction
//! and memory trace depends only on the operand *lengths*, never their
//! values. [`Monty::pow_ct`] is a fixed 4-bit-window exponentiation
//! that squares four times and multiplies once per exponent nibble,
//! reading the window table with a full masked scan, so a secret
//! exponent changes neither the branch pattern nor the addresses
//! touched. The `_vartime` functions branch on their inputs and are for
//! public values only (a public exponent, a fresh random blinding
//! factor).
//!
//! References: Montgomery, "Modular multiplication without trial
//! division" (Math. Comp. 44, 1985); Koç, Acar and Kaliski, "Analyzing
//! and comparing Montgomery multiplication algorithms" (IEEE Micro,
//! 1996) for CIOS; HAC §14.4 for the binary inverse.

use alloc::vec;
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// A heap limb vector, little-endian, wiped on drop.
pub type Limbs = Zeroizing<Vec<u64>>;

/// `n` zero limbs.
pub fn zeros(n: usize) -> Limbs {
    Zeroizing::new(vec![0u64; n])
}

/// The big-endian bytes `be` as exactly `nlimbs` limbs, or `None` when
/// the value needs more.
pub fn from_be_bytes(be: &[u8], nlimbs: usize) -> Option<Limbs> {
    let mut out = zeros(nlimbs);
    for (i, &byte) in be.iter().rev().enumerate() {
        let (limb, shift) = (i / 8, (i % 8) * 8);
        if limb < nlimbs {
            out[limb] |= u64::from(byte) << shift;
        } else if byte != 0 {
            return None;
        }
    }
    Some(out)
}

/// `x` as `len` big-endian bytes, high bytes dropped if it is longer
/// (callers size `len` so it never is).
pub fn to_be_bytes(x: &[u64], len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; len]);
    for (i, b) in out.iter_mut().rev().enumerate() {
        let (limb, shift) = (i / 8, (i % 8) * 8);
        if let Some(l) = x.get(limb) {
            *b = (l >> shift) as u8;
        }
    }
    out
}

/// Bit length (0 for zero). Variable time: public values only.
pub fn bit_len_vartime(x: &[u64]) -> usize {
    match x.iter().rposition(|&l| l != 0) {
        Some(i) => 64 * i + 64 - x[i].leading_zeros() as usize,
        None => 0,
    }
}

/// All-ones when `x == 0`, else zero.
#[inline]
fn mask_is_zero(x: u64) -> u64 {
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// All-ones when every limb of `x` is zero.
pub fn ct_is_zero(x: &[u64]) -> u64 {
    mask_is_zero(x.iter().fold(0, |acc, &l| acc | l))
}

/// All-ones when `a == b` (equal lengths).
pub fn ct_eq(a: &[u64], b: &[u64]) -> u64 {
    debug_assert_eq!(a.len(), b.len());
    mask_is_zero(a.iter().zip(b).fold(0, |acc, (&x, &y)| acc | (x ^ y)))
}

/// All-ones when `a < b` (equal lengths): the borrow out of `a - b`.
pub fn ct_lt(a: &[u64], b: &[u64]) -> u64 {
    debug_assert_eq!(a.len(), b.len());
    let mut borrow = 0u64;
    for (&x, &y) in a.iter().zip(b) {
        let (d, b1) = x.overflowing_sub(y);
        let (_, b2) = d.overflowing_sub(borrow);
        borrow = u64::from(b1 | b2);
    }
    borrow.wrapping_neg()
}

/// `out = mask ? a : b` limb by limb (`mask` all-ones or zero).
pub fn ct_select(out: &mut [u64], a: &[u64], b: &[u64], mask: u64) {
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        *o = (x & mask) | (y & !mask);
    }
}

/// `a += b`, `b` no longer than `a`, carry propagated through `a`;
/// returns the carry out of `a`.
pub fn add_assign(a: &mut [u64], b: &[u64]) -> u64 {
    let mut carry = 0u64;
    for (i, x) in a.iter_mut().enumerate() {
        let y = b.get(i).copied().unwrap_or(0);
        let s = u128::from(*x) + u128::from(y) + u128::from(carry);
        *x = s as u64;
        carry = (s >> 64) as u64;
    }
    carry
}

/// `a -= b`, `b` no longer than `a`, borrow propagated through `a`;
/// returns the borrow out of `a`.
pub fn sub_assign(a: &mut [u64], b: &[u64]) -> u64 {
    let mut borrow = 0u64;
    for (i, x) in a.iter_mut().enumerate() {
        let y = b.get(i).copied().unwrap_or(0);
        let (d, b1) = x.overflowing_sub(y);
        let (d, b2) = d.overflowing_sub(borrow);
        *x = d;
        borrow = u64::from(b1 | b2);
    }
    borrow
}

/// The full product `a·b` (`a.len() + b.len()` limbs).
pub fn mul(a: &[u64], b: &[u64]) -> Limbs {
    let mut out = zeros(a.len() + b.len());
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &y) in b.iter().enumerate() {
            let s = u128::from(x) * u128::from(y) + u128::from(out[i + j]) + u128::from(carry);
            out[i + j] = s as u64;
            carry = (s >> 64) as u64;
        }
        out[i + b.len()] = carry;
    }
    out
}

/// `x >>= 1` with `top` shifted into the most significant bit.
fn shr1(x: &mut [u64], top: u64) {
    let mut carry = top & 1;
    for l in x.iter_mut().rev() {
        let next = *l & 1;
        *l = (*l >> 1) | (carry << 63);
        carry = next;
    }
}

/// Arithmetic modulo an odd `m > 1` in Montgomery form (`R = 2^(64·n)`
/// for an `n`-limb modulus).
pub struct Monty {
    m: Limbs,
    /// `-m⁻¹ mod 2^64`.
    m0inv: u64,
    /// `R mod m`: one in Montgomery form.
    one: Limbs,
    /// `R² mod m`.
    r2: Limbs,
}

impl core::fmt::Debug for Monty {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Monty")
            .field("limbs", &self.m.len())
            .finish_non_exhaustive()
    }
}

impl Monty {
    /// The context for modulus `m` (its top limb nonzero), or `None`
    /// when `m` is even or `m <= 1`. The setup is constant-time in `m`'s
    /// value, so it may be a secret prime.
    pub fn new(m: &[u64]) -> Option<Self> {
        let n = m.len();
        if n == 0 || m[n - 1] == 0 || m[0] & 1 == 0 || (n == 1 && m[0] == 1) {
            return None;
        }
        // Newton's iteration doubles the correct low bits of m0⁻¹ each
        // round: 1 → 2 → … → 64 bits in six.
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
        }
        let mut ctx = Self {
            m: Zeroizing::new(m.to_vec()),
            m0inv: inv.wrapping_neg(),
            one: zeros(n),
            r2: zeros(n),
        };
        // R mod m: double 2^(bits-1) (< m) up to 2^(64n), subtracting m
        // under a mask. The bit length is the only property of m this
        // branches on (an RSA prime's length is public).
        let bits = bit_len_vartime(m);
        let mut x = zeros(n);
        x[(bits - 1) / 64] = 1 << ((bits - 1) % 64);
        let mut t = zeros(n);
        let mut double = |x: &mut Limbs| {
            let top = x[n - 1] >> 63;
            for j in (1..n).rev() {
                x[j] = (x[j] << 1) | (x[j - 1] >> 63);
            }
            x[0] <<= 1;
            t.copy_from_slice(x);
            let borrow = sub_assign(&mut t, m);
            // Keep x unless 2x reached m (a carry out, or no borrow).
            let keep_x = mask_is_zero(top) & borrow.wrapping_neg();
            for (xj, &tj) in x.iter_mut().zip(t.iter()) {
                *xj = (*xj & keep_x) | (tj & !keep_x);
            }
        };
        for _ in bits - 1..64 * n {
            double(&mut x);
        }
        ctx.one.copy_from_slice(&x);
        // R² mod m is 2^(64n) in Montgomery form: raise 2·R (two in
        // Montgomery form) to the public power 64n.
        double(&mut x);
        let mut acc = ctx.one.clone();
        let mut tmp = zeros(n);
        let mut scratch = zeros(n + 2);
        let e = 64 * n;
        for i in (0..usize::BITS - e.leading_zeros()).rev() {
            ctx.mul_into(&mut tmp, &acc, &acc, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if (e >> i) & 1 == 1 {
                ctx.mul_into(&mut tmp, &acc, &x, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        ctx.r2.copy_from_slice(&acc);
        Some(ctx)
    }

    /// Limb count of the modulus.
    pub fn len(&self) -> usize {
        self.m.len()
    }

    /// Whether the modulus is empty (never: `new` refuses that).
    pub fn is_empty(&self) -> bool {
        self.m.is_empty()
    }

    /// The modulus.
    pub fn modulus(&self) -> &[u64] {
        &self.m
    }

    /// `out = a·b·R⁻¹ mod m` (CIOS). Needs `a·b < m·R`: true when one
    /// factor is below `m` and the other below `R`. `t` is scratch of
    /// `n + 2` limbs.
    fn mul_into(&self, out: &mut [u64], a: &[u64], b: &[u64], t: &mut [u64]) {
        let n = self.m.len();
        let m = &self.m[..];
        t.iter_mut().for_each(|x| *x = 0);
        for &bi in b.iter().take(n) {
            let mut c = 0u64;
            for j in 0..n {
                let s = u128::from(a[j]) * u128::from(bi) + u128::from(t[j]) + u128::from(c);
                t[j] = s as u64;
                c = (s >> 64) as u64;
            }
            let s = u128::from(t[n]) + u128::from(c);
            t[n] = s as u64;
            t[n + 1] = (s >> 64) as u64;
            let u = t[0].wrapping_mul(self.m0inv);
            let s = u128::from(u) * u128::from(m[0]) + u128::from(t[0]);
            let mut c = (s >> 64) as u64;
            for j in 1..n {
                let s = u128::from(u) * u128::from(m[j]) + u128::from(t[j]) + u128::from(c);
                t[j - 1] = s as u64;
                c = (s >> 64) as u64;
            }
            let s = u128::from(t[n]) + u128::from(c);
            t[n - 1] = s as u64;
            t[n] = t[n + 1] + (s >> 64) as u64;
        }
        // t < 2m: subtract m unless that borrows out of the top limb.
        let mut borrow = 0u64;
        for j in 0..n {
            let (d, b1) = t[j].overflowing_sub(m[j]);
            let (d, b2) = d.overflowing_sub(borrow);
            out[j] = d;
            borrow = u64::from(b1 | b2);
        }
        let (_, under) = t[n].overflowing_sub(borrow);
        let keep_t = u64::from(under).wrapping_neg();
        for j in 0..n {
            out[j] = (t[j] & keep_t) | (out[j] & !keep_t);
        }
    }

    /// Montgomery product `a·b·R⁻¹ mod m`.
    pub fn mont_mul(&self, a: &[u64], b: &[u64]) -> Limbs {
        let n = self.m.len();
        let mut out = zeros(n);
        let mut t = zeros(n + 2);
        self.mul_into(&mut out, a, b, &mut t);
        out
    }

    /// `a·R mod m` for `a < R` (`n` limbs).
    pub fn to_mont(&self, a: &[u64]) -> Limbs {
        self.mont_mul(a, &self.r2)
    }

    /// `a·R⁻¹ mod m`: out of Montgomery form.
    pub fn from_mont(&self, a: &[u64]) -> Limbs {
        let mut one = zeros(self.m.len());
        one[0] = 1;
        self.mont_mul(a, &one)
    }

    /// `(x mod m)·R mod m` for an `x` of any length: Horner over
    /// `n`-limb chunks from the top, all in Montgomery form. Constant
    /// time in `x`'s value.
    pub fn reduce_to_mont(&self, x: &[u64]) -> Limbs {
        let n = self.m.len();
        let mut acc = zeros(n);
        let mut chunk = zeros(n);
        let chunks = x.len().div_ceil(n);
        for c in (0..chunks).rev() {
            chunk.iter_mut().for_each(|l| *l = 0);
            let lo = c * n;
            let hi = (lo + n).min(x.len());
            chunk[..hi - lo].copy_from_slice(&x[lo..hi]);
            // acc = acc·R (as a Montgomery value) + chunk.
            let shifted = self.mont_mul(&acc, &self.r2);
            let cm = self.mont_mul(&chunk, &self.r2);
            acc = self.add(&shifted, &cm);
        }
        acc
    }

    /// `x mod m` for an `x` of any length.
    pub fn reduce(&self, x: &[u64]) -> Limbs {
        self.from_mont(&self.reduce_to_mont(x))
    }

    /// `a + b mod m` for `a, b < m`.
    pub fn add(&self, a: &[u64], b: &[u64]) -> Limbs {
        let mut s = Zeroizing::new(a.to_vec());
        let carry = add_assign(&mut s, b);
        let mut d = s.clone();
        let borrow = sub_assign(&mut d, &self.m);
        // Keep the sum when it did not reach m: no carry, and a borrow.
        let keep_s = mask_is_zero(carry) & borrow.wrapping_neg();
        let mut out = zeros(self.m.len());
        ct_select(&mut out, &s, &d, keep_s);
        out
    }

    /// `a - b mod m` for `a, b < m`.
    pub fn sub(&self, a: &[u64], b: &[u64]) -> Limbs {
        let mut d = Zeroizing::new(a.to_vec());
        let borrow = sub_assign(&mut d, b);
        let mut fixed = d.clone();
        add_assign(&mut fixed, &self.m);
        let mut out = zeros(self.m.len());
        ct_select(&mut out, &fixed, &d, borrow.wrapping_neg());
        out
    }

    /// `a·b mod m` for plain (non-Montgomery) `a, b < m`.
    pub fn mul_mod(&self, a: &[u64], b: &[u64]) -> Limbs {
        self.mont_mul(&self.mont_mul(a, b), &self.r2)
    }

    /// `base^exp` in Montgomery form, `base` in Montgomery form: fixed
    /// 4-bit windows over all `64·exp.len()` exponent bits, the window
    /// entry read by a masked scan of the whole table. Constant time in
    /// both `base` and `exp`.
    pub fn pow_mont_ct(&self, base: &[u64], exp: &[u64]) -> Limbs {
        let n = self.m.len();
        let mut t = zeros(n + 2);
        let mut table = zeros(16 * n);
        table[..n].copy_from_slice(&self.one);
        table[n..2 * n].copy_from_slice(base);
        let mut tmp = zeros(n);
        for i in 2..16 {
            self.mul_into(&mut tmp, &table[(i - 1) * n..i * n], base, &mut t);
            table[i * n..(i + 1) * n].copy_from_slice(&tmp);
        }
        let mut acc = Zeroizing::new(self.one.to_vec());
        let mut sel = zeros(n);
        for &limb in exp.iter().rev() {
            for nib in (0..16).rev() {
                for _ in 0..4 {
                    self.mul_into(&mut tmp, &acc, &acc, &mut t);
                    core::mem::swap(&mut acc, &mut tmp);
                }
                let w = (limb >> (4 * nib)) & 0xf;
                sel.iter_mut().for_each(|l| *l = 0);
                for (i, entry) in table.chunks_exact(n).enumerate() {
                    let hit = mask_is_zero(w ^ i as u64);
                    for (s, &e) in sel.iter_mut().zip(entry) {
                        *s |= e & hit;
                    }
                }
                self.mul_into(&mut tmp, &acc, &sel, &mut t);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        acc
    }

    /// `base^exp mod m` for a plain `base < m`, constant time.
    pub fn pow_ct(&self, base: &[u64], exp: &[u64]) -> Limbs {
        self.from_mont(&self.pow_mont_ct(&self.to_mont(base), exp))
    }

    /// `base^exp mod m` for a plain `base < m` and a **public** `exp`
    /// (left-to-right square and multiply).
    pub fn pow_vartime(&self, base: &[u64], exp: &[u64]) -> Limbs {
        let n = self.m.len();
        let bm = self.to_mont(base);
        let mut acc = Zeroizing::new(self.one.to_vec());
        let mut tmp = zeros(n);
        let mut t = zeros(n + 2);
        let bits = bit_len_vartime(exp);
        for i in (0..bits).rev() {
            self.mul_into(&mut tmp, &acc, &acc, &mut t);
            core::mem::swap(&mut acc, &mut tmp);
            if (exp[i / 64] >> (i % 64)) & 1 == 1 {
                self.mul_into(&mut tmp, &acc, &bm, &mut t);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        self.from_mont(&acc)
    }

    /// `a⁻¹ mod m` for `0 < a < m`, or `None` when `gcd(a, m) != 1`.
    /// Binary extended Euclid (HAC 14.61 for odd moduli): **variable
    /// time**, for public or freshly random `a` only (RSA blinding).
    pub fn inv_vartime(&self, a: &[u64]) -> Option<Limbs> {
        let n = self.m.len();
        let is_one = |x: &[u64]| x[0] == 1 && x[1..].iter().all(|&l| l == 0);
        let mut u = Zeroizing::new(a.to_vec());
        let mut v = self.m.clone();
        let mut x1 = zeros(n);
        x1[0] = 1;
        let mut x2 = zeros(n);
        let halve = |x: &mut Limbs, m: &[u64]| {
            if x[0] & 1 == 1 {
                let carry = add_assign(x, m);
                shr1(x, carry);
            } else {
                shr1(x, 0);
            }
        };
        loop {
            if is_one(&u) {
                return Some(x1);
            }
            if is_one(&v) {
                return Some(x2);
            }
            if u.iter().all(|&l| l == 0) || v.iter().all(|&l| l == 0) {
                return None;
            }
            while u[0] & 1 == 0 {
                shr1(&mut u, 0);
                halve(&mut x1, &self.m);
            }
            while v[0] & 1 == 0 {
                shr1(&mut v, 0);
                halve(&mut x2, &self.m);
            }
            if ct_lt(&u, &v) == 0 {
                sub_assign(&mut u, &v);
                x1 = self.sub(&x1, &x2);
            } else {
                sub_assign(&mut v, &u);
                x2 = self.sub(&x2, &x1);
            }
        }
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;

    /// A small deterministic stream for operands.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let z = self.0;
            (z ^ (z >> 29)).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ (z >> 32)
        }
        fn limbs(&mut self, n: usize) -> Limbs {
            Zeroizing::new((0..n).map(|_| self.next()).collect())
        }
    }

    /// Reference `x mod m` by schoolbook long division on bits.
    fn slow_mod(x: &[u64], m: &[u64]) -> Vec<u64> {
        let n = m.len();
        let mut r = vec![0u64; n + 1];
        for bit in (0..64 * x.len()).rev() {
            let top = r[n] >> 63;
            for j in (1..=n).rev() {
                r[j] = (r[j] << 1) | (r[j - 1] >> 63);
            }
            r[0] = (r[0] << 1) | ((x[bit / 64] >> (bit % 64)) & 1);
            assert_eq!(top, 0);
            let mut mm = m.to_vec();
            mm.push(0);
            if ct_lt(&r, &mm) == 0 {
                sub_assign(&mut r, &mm);
            }
        }
        r.truncate(n);
        r
    }

    #[test]
    fn montgomery_matches_long_division() {
        let mut rng = Lcg(7);
        for n in [1usize, 2, 3, 5, 8, 16, 33] {
            let mut m = rng.limbs(n);
            m[0] |= 1;
            m[n - 1] |= 1 << 63 >> (n % 7);
            let ctx = Monty::new(&m).expect("odd modulus");
            for _ in 0..8 {
                let a = Zeroizing::new(slow_mod(&rng.limbs(n), &m));
                let b = Zeroizing::new(slow_mod(&rng.limbs(n), &m));
                let want = slow_mod(&mul(&a, &b), &m);
                assert_eq!(&ctx.mul_mod(&a, &b)[..], &want[..]);
                let wide = rng.limbs(3 * n + 1);
                assert_eq!(&ctx.reduce(&wide)[..], &slow_mod(&wide, &m)[..]);
                // a^5 two ways.
                let e5 = [5u64];
                let mut want5 = a.clone();
                for _ in 0..4 {
                    want5 = Zeroizing::new(slow_mod(&mul(&want5, &a), &m));
                }
                assert_eq!(&ctx.pow_vartime(&a, &e5)[..], &want5[..]);
                assert_eq!(&ctx.pow_ct(&a, &e5)[..], &want5[..]);
                // Secret-length exponent: ct and vartime agree.
                let e = rng.limbs(2);
                assert_eq!(&ctx.pow_ct(&a, &e)[..], &ctx.pow_vartime(&a, &e)[..]);
                if ct_is_zero(&a) == 0 {
                    if let Some(ai) = ctx.inv_vartime(&a) {
                        let mut one = vec![0u64; n];
                        one[0] = 1;
                        assert_eq!(&ctx.mul_mod(&a, &ai)[..], &one[..]);
                    }
                }
            }
        }
    }

    #[test]
    fn byte_round_trip_and_rejects() {
        let be = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
        let x = from_be_bytes(&be, 2).expect("fits");
        assert_eq!(x[1], 0x01);
        assert_eq!(x[0], 0x0203_0405_0607_0809);
        assert_eq!(&to_be_bytes(&x, 9)[..], &be[..]);
        assert!(from_be_bytes(&be, 1).is_none());
        assert!(from_be_bytes(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 5], 1).is_some());
        assert!(Monty::new(&[4]).is_none());
        assert!(Monty::new(&[1]).is_none());
        assert!(Monty::new(&[3, 0]).is_none());
    }

    #[test]
    fn inverse_refuses_common_factor() {
        // m = 15, a = 6: gcd 3.
        let ctx = Monty::new(&[15]).expect("odd");
        assert!(ctx.inv_vartime(&[6]).is_none());
        assert_eq!(&ctx.inv_vartime(&[7]).expect("coprime")[..], &[13]);
    }
}
