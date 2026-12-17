// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/ecc.c, crypto/ecc_curve_defs.h,
// crypto/ecdsa.c, crypto/ecdh.c.
// Linux kernel credits: see LICENSES.md.

//! NIST P-384 and P-521 (FIPS 186-5, SP 800-186 §3.2.1.4–5) over one
//! generic implementation: [`Field`] is Montgomery arithmetic modulo a
//! fixed odd prime of `N` 64-bit limbs, [`Curve`] a short-Weierstrass
//! curve with `a = −3`, [`point`] the group law and constant-time
//! scalar multiplication, [`ecdsa`] FIPS 186-5 ECDSA with RFC 6979
//! nonces and SP 800-56A ECDH. P-256 keeps its specialised
//! implementation in [`crate::p256`].
//!
//! Everything a secret touches runs in constant time: field and
//! scalar multiplication are CIOS Montgomery products ending in a
//! masked subtraction, inversion is Fermat's (`a^(m−2)` over the public
//! exponent), and the group law uses the complete formulas of Renes,
//! Costello and Batina (Eurocrypt 2016, Algorithms 4 and 6), which have
//! no exceptional cases to branch on. Curve constants are converted to
//! Montgomery form at compile time.

pub mod ecdsa;
pub mod point;

/// Arithmetic modulo the odd prime `m` (`N` limbs, little-endian), in
/// Montgomery form with `R = 2^(64·N)`.
#[derive(Debug)]
pub struct Field<const N: usize> {
    /// The modulus.
    pub m: [u64; N],
    /// `−m⁻¹ mod 2^64`.
    m0inv: u64,
    /// `R mod m` (one, in Montgomery form).
    one: [u64; N],
    /// `R² mod m`.
    r2: [u64; N],
    /// `m − 2`, Fermat's inversion exponent.
    m_minus_2: [u64; N],
}

/// `a < b` on equal-length limb arrays (compile-time use).
const fn const_lt<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    let mut i = N;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `a − b` with the borrow discarded (compile-time use).
const fn const_sub<const N: usize>(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
    let mut out = [0u64; N];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < N {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d, b2) = d.overflowing_sub(borrow);
        out[i] = d;
        borrow = (b1 | b2) as u64;
        i += 1;
    }
    out
}

/// `2x mod m` for `x < m` (compile-time use).
const fn const_double<const N: usize>(x: &[u64; N], m: &[u64; N]) -> [u64; N] {
    let mut y = [0u64; N];
    let mut carry = 0u64;
    let mut i = 0;
    while i < N {
        y[i] = (x[i] << 1) | carry;
        carry = x[i] >> 63;
        i += 1;
    }
    if carry == 1 || !const_lt(&y, m) {
        y = const_sub(&y, m);
    }
    y
}

/// `x·R mod m` for `x < m`, by doubling (compile-time use).
const fn const_to_mont<const N: usize>(x: &[u64; N], m: &[u64; N]) -> [u64; N] {
    let mut y = *x;
    let mut i = 0;
    while i < 64 * N {
        y = const_double(&y, m);
        i += 1;
    }
    y
}

/// All-ones when `x == 0`.
#[inline]
fn mask_is_zero(x: u64) -> u64 {
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

impl<const N: usize> Field<N> {
    /// The context for odd prime `m` (top limb nonzero).
    pub const fn new(m: [u64; N]) -> Self {
        let mut inv = 1u64;
        let mut i = 0;
        while i < 6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
            i += 1;
        }
        let mut x = [0u64; N];
        x[0] = 1;
        let mut one = [0u64; N];
        let mut k = 0;
        while k < 2 * 64 * N {
            x = const_double(&x, &m);
            k += 1;
            if k == 64 * N {
                one = x;
            }
        }
        let mut two = [0u64; N];
        two[0] = 2;
        Self {
            m,
            m0inv: inv.wrapping_neg(),
            one,
            r2: x,
            m_minus_2: const_sub(&m, &two),
        }
    }

    /// Montgomery form of a compile-time constant `x < m`.
    pub const fn const_mont(&self, x: &[u64; N]) -> [u64; N] {
        const_to_mont(x, &self.m)
    }

    /// One in Montgomery form.
    pub fn one(&self) -> [u64; N] {
        self.one
    }

    /// `a·b·R⁻¹ mod m` (CIOS; needs `a·b < m·R`).
    pub fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let m = &self.m;
        let mut t = [0u64; N];
        let mut tn = 0u64;
        for &bi in b.iter() {
            let mut c = 0u64;
            for j in 0..N {
                let s = u128::from(a[j]) * u128::from(bi) + u128::from(t[j]) + u128::from(c);
                t[j] = s as u64;
                c = (s >> 64) as u64;
            }
            let s = u128::from(tn) + u128::from(c);
            tn = s as u64;
            let tn1 = (s >> 64) as u64;
            let u = t[0].wrapping_mul(self.m0inv);
            let s = u128::from(u) * u128::from(m[0]) + u128::from(t[0]);
            let mut c = (s >> 64) as u64;
            for j in 1..N {
                let s = u128::from(u) * u128::from(m[j]) + u128::from(t[j]) + u128::from(c);
                t[j - 1] = s as u64;
                c = (s >> 64) as u64;
            }
            let s = u128::from(tn) + u128::from(c);
            t[N - 1] = s as u64;
            tn = tn1 + (s >> 64) as u64;
        }
        self.reduce_once(&t, tn)
    }

    /// `t + top·R − m` when that is non-negative, else `t` (for
    /// `t + top·R < 2m`).
    fn reduce_once(&self, t: &[u64; N], top: u64) -> [u64; N] {
        let mut d = [0u64; N];
        let mut borrow = 0u64;
        for j in 0..N {
            let (x, b1) = t[j].overflowing_sub(self.m[j]);
            let (x, b2) = x.overflowing_sub(borrow);
            d[j] = x;
            borrow = u64::from(b1 | b2);
        }
        let (_, under) = top.overflowing_sub(borrow);
        let keep_t = u64::from(under).wrapping_neg();
        let mut out = [0u64; N];
        for j in 0..N {
            out[j] = (t[j] & keep_t) | (d[j] & !keep_t);
        }
        out
    }

    /// `a² · R⁻¹`.
    pub fn square(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, a)
    }

    /// `a + b mod m` for `a, b < m`.
    pub fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut s = [0u64; N];
        let mut carry = 0u64;
        for j in 0..N {
            let v = u128::from(a[j]) + u128::from(b[j]) + u128::from(carry);
            s[j] = v as u64;
            carry = (v >> 64) as u64;
        }
        self.reduce_once(&s, carry)
    }

    /// `a − b mod m` for `a, b < m`.
    pub fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut d = [0u64; N];
        let mut borrow = 0u64;
        for j in 0..N {
            let (x, b1) = a[j].overflowing_sub(b[j]);
            let (x, b2) = x.overflowing_sub(borrow);
            d[j] = x;
            borrow = u64::from(b1 | b2);
        }
        let mask = borrow.wrapping_neg();
        let mut carry = 0u64;
        for (dj, &mj) in d.iter_mut().zip(&self.m) {
            let v = u128::from(*dj) + u128::from(mj & mask) + u128::from(carry);
            *dj = v as u64;
            carry = (v >> 64) as u64;
        }
        d
    }

    /// `x·R mod m` for `x < R`.
    pub fn to_mont(&self, x: &[u64; N]) -> [u64; N] {
        self.mul(x, &self.r2)
    }

    /// `x·R⁻¹ mod m`: out of Montgomery form (fully reduced).
    pub fn from_mont(&self, x: &[u64; N]) -> [u64; N] {
        let mut one = [0u64; N];
        one[0] = 1;
        self.mul(x, &one)
    }

    /// `a^e` in Montgomery form for a **public** exponent `e`; constant
    /// time in `a`.
    pub fn pow_public(&self, a: &[u64; N], e: &[u64; N]) -> [u64; N] {
        let mut acc = self.one;
        for i in (0..64 * N).rev() {
            acc = self.square(&acc);
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                acc = self.mul(&acc, a);
            }
        }
        acc
    }

    /// `a⁻¹` in Montgomery form (`a^(m−2)`; zero maps to zero).
    pub fn invert(&self, a: &[u64; N]) -> [u64; N] {
        self.pow_public(a, &self.m_minus_2)
    }

    /// All-ones when `a` is zero.
    pub fn is_zero(&self, a: &[u64; N]) -> u64 {
        mask_is_zero(a.iter().fold(0, |acc, &l| acc | l))
    }

    /// All-ones when `a == b`.
    pub fn eq(&self, a: &[u64; N], b: &[u64; N]) -> u64 {
        mask_is_zero(a.iter().zip(b).fold(0, |acc, (&x, &y)| acc | (x ^ y)))
    }

    /// `x < m` as all-ones.
    pub fn is_reduced(&self, x: &[u64; N]) -> u64 {
        let mut borrow = 0u64;
        for (&xj, &mj) in x.iter().zip(&self.m) {
            let (d, b1) = xj.overflowing_sub(mj);
            let (_, b2) = d.overflowing_sub(borrow);
            borrow = u64::from(b1 | b2);
        }
        borrow.wrapping_neg()
    }
}

/// `out = mask ? a : b`.
pub(crate) fn select<const N: usize>(a: &[u64; N], b: &[u64; N], mask: u64) -> [u64; N] {
    let mut out = [0u64; N];
    for j in 0..N {
        out[j] = (a[j] & mask) | (b[j] & !mask);
    }
    out
}

/// Big-endian bytes (at most `8·N`) as limbs; `None` when longer.
pub fn limbs_from_be<const N: usize>(be: &[u8]) -> Option<[u64; N]> {
    let mut out = [0u64; N];
    for (i, &byte) in be.iter().rev().enumerate() {
        let (limb, shift) = (i / 8, (i % 8) * 8);
        if limb < N {
            out[limb] |= u64::from(byte) << shift;
        } else if byte != 0 {
            return None;
        }
    }
    Some(out)
}

/// `x` as `len` big-endian bytes.
pub fn limbs_to_be<const N: usize>(x: &[u64; N], out: &mut [u8]) {
    let len = out.len();
    for (i, b) in out.iter_mut().enumerate() {
        let pos = len - 1 - i;
        let (limb, shift) = (pos / 8, (pos % 8) * 8);
        *b = if limb < N {
            (x[limb] >> shift) as u8
        } else {
            0
        };
    }
}

/// A short-Weierstrass prime-order curve `y² = x³ − 3x + b`.
#[derive(Debug)]
pub struct Curve<const N: usize> {
    /// Linux's name suffix: `"nist-p384"`.
    pub name: &'static str,
    /// The base field.
    pub p: Field<N>,
    /// The scalar field (the group order).
    pub n: Field<N>,
    /// `b` in Montgomery form.
    pub b: [u64; N],
    /// The generator, affine, Montgomery form.
    pub gx: [u64; N],
    /// See [`Curve::gx`].
    pub gy: [u64; N],
    /// Byte length of field elements and scalars (48, 66).
    pub len: usize,
    /// Bit length of the order (384, 521).
    pub nbits: usize,
}

impl<const N: usize> Curve<N> {
    /// A curve from its parameters (plain limbs).
    pub const fn new(
        name: &'static str,
        p: [u64; N],
        n: [u64; N],
        b: [u64; N],
        gx: [u64; N],
        gy: [u64; N],
        nbits: usize,
    ) -> Self {
        let pf = Field::new(p);
        Self {
            name,
            b: pf.const_mont(&b),
            gx: pf.const_mont(&gx),
            gy: pf.const_mont(&gy),
            p: pf,
            n: Field::new(n),
            len: nbits.div_ceil(8),
            nbits,
        }
    }
}

/// NIST P-384 (FIPS 186-5 / SP 800-186 §3.2.1.4).
pub static P384: Curve<6> = Curve::new(
    "nist-p384",
    [
        0x0000_0000_ffff_ffff,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    [
        0xecec_196a_ccc5_2973,
        0x581a_0db2_48b0_a77a,
        0xc763_4d81_f437_2ddf,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    [
        0x2a85_c8ed_d3ec_2aef,
        0xc656_398d_8a2e_d19d,
        0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112,
        0x988e_056b_e3f8_2d19,
        0xb331_2fa7_e23e_e7e4,
    ],
    [
        0x3a54_5e38_7276_0ab7,
        0x5502_f25d_bf55_296c,
        0x59f7_41e0_8254_2a38,
        0x6e1d_3b62_8ba7_9b98,
        0x8eb1_c71e_f320_ad74,
        0xaa87_ca22_be8b_0537,
    ],
    [
        0x7a43_1d7c_90ea_0e5f,
        0x0a60_b1ce_1d7e_819d,
        0xe9da_3113_b5f0_b8c0,
        0xf8f4_1dbd_289a_147c,
        0x5d9e_98bf_9292_dc29,
        0x3617_de4a_9626_2c6f,
    ],
    384,
);

/// NIST P-521 (FIPS 186-5 / SP 800-186 §3.2.1.5).
pub static P521: Curve<9> = Curve::new(
    "nist-p521",
    [
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_0000_01ff,
    ],
    [
        0xbb6f_b71e_9138_6409,
        0x3bb5_c9b8_899c_47ae,
        0x7fcc_0148_f709_a5d0,
        0x5186_8783_bf2f_966b,
        0xffff_ffff_ffff_fffa,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_0000_01ff,
    ],
    [
        0xef45_1fd4_6b50_3f00,
        0x3573_df88_3d2c_34f1,
        0x1652_c0bd_3bb1_bf07,
        0x5619_3951_ec7e_937b,
        0xb8b4_8991_8ef1_09e1,
        0xa2da_725b_99b3_15f3,
        0x929a_21a0_b685_40ee,
        0x953e_b961_8e1c_9a1f,
        0x0000_0000_0000_0051,
    ],
    [
        0xf97e_7e31_c2e5_bd66,
        0x3348_b3c1_856a_429b,
        0xfe1d_c127_a2ff_a8de,
        0xa14b_5e77_efe7_5928,
        0xf828_af60_6b4d_3dba,
        0x9c64_8139_053f_b521,
        0x9e3e_cb66_2395_b442,
        0x858e_06b7_0404_e9cd,
        0x0000_0000_0000_00c6,
    ],
    [
        0x88be_9476_9fd1_6650,
        0x353c_7086_a272_c240,
        0xc550_b901_3fad_0761,
        0x97ee_7299_5ef4_2640,
        0x17af_bd17_273e_662c,
        0x98f5_4449_579b_4468,
        0x5c8a_5fb4_2c7d_1bd9,
        0x3929_6a78_9a3b_c004,
        0x0000_0000_0000_0118,
    ],
    521,
);
