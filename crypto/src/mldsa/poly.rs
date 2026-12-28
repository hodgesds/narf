// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/mldsa.c (the same FIPS 204
// ring arithmetic, verify side only; the code here is written from the
// standard).
// Linux kernel credits: see LICENSES.md.

//! Arithmetic in `R_q = Z_q[X]/(X^256 + 1)` and its NTT image `T_q`
//! (FIPS 204 §2.3, §7.4, §7.5).
//!
//! Coefficients are `i32`. Multiplication uses Montgomery reduction
//! with `R = 2^32`; the zeta table is computed at compile time from
//! the standard's root of unity `ζ = 1753` and its bit-reversal order
//! (§7.5), so it cannot drift from the text.
//!
//! The helper names (`invntt_tomont`, `reduce32`, `caddq`, …) and the
//! Montgomery-domain transform contracts follow the conventions of the
//! CRYSTALS-Dilithium reference implementation
//! (<https://github.com/pq-crystals/dilithium>); no code was taken from
//! it.
//!
//! The three transforms a vector back end would replace are behind
//! one boundary, [`ntt`], [`invntt_tomont`] and
//! [`pointwise_montgomery`], with these contracts:
//!
//! | function | input | output |
//! | --- | --- | --- |
//! | `ntt` | every coefficient in `(−q, q)` | `NTT(a)` with coefficients in `(−q, q)` |
//! | `invntt_tomont` | `(−q, q)` | `NTT⁻¹(a) · 2^32 mod q`, in `(−q, q)` |
//! | `pointwise_montgomery` | `(−q, q)` | `a ∘ b · 2^-32 mod q`, in `(−q, q)` |
//!
//! so `invntt_tomont(pointwise_montgomery(ntt(a), ntt(b)))` is the
//! plain product `a · b` in `R_q`. An AVX2 or NEON implementation
//! installs an [`NttOps`] table with [`set_accel`]; the portable code
//! runs otherwise.
//!
//! Everything here is constant time in the coefficient values: no
//! branches, table indices or divisions depend on them.

use zeroize::Zeroize;

/// Coefficients per ring element.
pub(crate) const N: usize = 256;
/// The prime `q = 2^23 − 2^13 + 1`.
pub(crate) const Q: i32 = 8_380_417;
/// Bits dropped from `t` (FIPS 204 Table 1, `d`).
pub(crate) const D: u32 = 13;

/// `q^-1 mod 2^32`, by Newton iteration (each step doubles the
/// number of correct low bits).
const QINV: i32 = {
    let q = Q as u32;
    let mut x = q; // correct to 3 bits: q·q ≡ 1 mod 8 for odd q
    let mut i = 0;
    while i < 5 {
        x = x.wrapping_mul(2u32.wrapping_sub(q.wrapping_mul(x)));
        i += 1;
    }
    x as i32
};

const fn pow_mod(base: u64, mut exp: u64) -> u64 {
    let q = Q as u64;
    let mut b = base % q;
    let mut r = 1u64;
    while exp > 0 {
        if exp & 1 == 1 {
            r = r * b % q;
        }
        b = b * b % q;
        exp >>= 1;
    }
    r
}

/// `x` mod q, centred into `(−q/2, q/2]`.
const fn centre(x: u64) -> i32 {
    let q = Q as u64;
    let x = x % q;
    if x > q / 2 {
        x as i32 - Q
    } else {
        x as i32
    }
}

/// `2^32 mod q`: Montgomery form of 1.
const MONT: u64 = (1u64 << 32) % (Q as u64);

/// FIPS 204 §7.5: `zetas[k] = ζ^brv8(k) mod q`, here in Montgomery form
/// (times `2^32`) and centred.
const ZETAS: [i32; N] = {
    let mut z = [0i32; N];
    let mut k = 0;
    while k < N {
        let brv = (k as u8).reverse_bits() as u64;
        z[k] = centre(pow_mod(1753, brv) * MONT);
        k += 1;
    }
    z
};

/// The inverse NTT's final scale: `256^-1 · 2^64 mod q`. One factor
/// `2^32` cancels Montgomery reduction's `2^-32`; the other leaves the
/// result times `2^32` ([`invntt_tomont`]).
const INV_N_MONT2: i64 = {
    let inv256 = pow_mod(256, Q as u64 - 2);
    centre(inv256 * MONT % Q as u64 * MONT) as i64
};

/// One ring element (or `T_q` element), 256 coefficients.
#[derive(Clone)]
pub(crate) struct Poly {
    pub(crate) c: [i32; N],
}

impl core::fmt::Debug for Poly {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Poly { .. }")
    }
}

impl Poly {
    pub(crate) const ZERO: Poly = Poly { c: [0; N] };
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.c.zeroize();
    }
}

/// A heap vector of ring elements, wiped on drop (it may hold `s1`,
/// `s2`, `t0`, `y` or anything derived from them). Kept on the heap
/// so a `k × l` matrix or an 8-element vector never sits on a kernel
/// stack.
pub(crate) struct PolyVec(pub(crate) alloc::vec::Vec<Poly>);

impl core::fmt::Debug for PolyVec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PolyVec(len {})", self.0.len())
    }
}

impl PolyVec {
    pub(crate) fn zero(len: usize) -> Self {
        Self(alloc::vec![Poly::ZERO; len])
    }
}

impl core::ops::Deref for PolyVec {
    type Target = [Poly];
    fn deref(&self) -> &[Poly] {
        &self.0
    }
}

impl core::ops::DerefMut for PolyVec {
    fn deref_mut(&mut self) -> &mut [Poly] {
        &mut self.0
    }
}

impl Drop for PolyVec {
    fn drop(&mut self) {
        for p in self.0.iter_mut() {
            p.zeroize();
        }
    }
}

// ── Reductions ─────────────────────────────────────────────────────

/// Montgomery reduction: `a · 2^-32 mod q` in `(−q, q)` for
/// `|a| < 2^31 · q`.
#[inline(always)]
pub(crate) fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - i64::from(t) * i64::from(Q)) >> 32) as i32
}

/// A representative of `a mod q` in `(−q, q)` (in fact
/// `[−6283009, 6283008]`) for `|a| < 2^31 − 2^22`.
#[inline(always)]
pub(crate) fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// `a + q` when `a` is negative: maps `(−q, q)` to `[0, q)`.
#[inline(always)]
pub(crate) fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// The representative of `a mod q` in `[0, q)`.
#[inline(always)]
pub(crate) fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

/// `a mod± q` for `a` in `[0, q)`: the representative in
/// `[−(q−1)/2, (q−1)/2]`.
#[inline(always)]
pub(crate) fn centred(a: i32) -> i32 {
    a - (((((Q - 1) / 2) - a) >> 31) & Q)
}

/// `|a|` without a branch.
#[inline(always)]
pub(crate) fn ct_abs(a: i32) -> i32 {
    let m = a >> 31;
    (a ^ m) - m
}

/// All ones when `a == b`, else zero.
#[inline(always)]
pub(crate) fn ct_eq_mask(a: i32, b: i32) -> i32 {
    let d = (a ^ b) as u32;
    // `d | -d` has its top bit set exactly when `d != 0`.
    (((d | d.wrapping_neg()) >> 31) as i32).wrapping_sub(1)
}

// ── The transform boundary ─────────────────────────────────────────

/// A vector implementation of the transforms (see the module docs for
/// the contracts each function must meet).
#[derive(Debug)]
pub struct NttOps {
    /// Forward NTT (FIPS 204 Algorithm 41) in place.
    pub ntt: fn(&mut [i32; N]),
    /// Inverse NTT times `2^32` (Algorithm 42, Montgomery scaled).
    pub invntt_tomont: fn(&mut [i32; N]),
    /// `out = a ∘ b · 2^-32` (Algorithm 45, Montgomery scaled).
    pub pointwise_montgomery: fn(&mut [i32; N], &[i32; N], &[i32; N]),
}

static ACCEL: core::sync::atomic::AtomicPtr<NttOps> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Install (or with `None`, remove) a vector back end. The caller must
/// have checked it against the portable functions; the architecture
/// back end does this once when it registers.
#[cfg_attr(not(any(test, feature = "kernel")), allow(dead_code))] // crate::arch::pq installs it.
pub(crate) fn set_accel(ops: Option<&'static NttOps>) {
    let p = ops.map_or(core::ptr::null_mut(), |o| o as *const NttOps as *mut NttOps);
    ACCEL.store(p, core::sync::atomic::Ordering::Release);
}

#[inline]
fn accel() -> Option<&'static NttOps> {
    let p = ACCEL.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: only `set_accel` stores here, and it stores a pointer
    // derived from a `&'static NttOps`.
    unsafe { p.cast_const().as_ref() }
}

/// Forward NTT in place.
#[inline(never)]
pub(crate) fn ntt(a: &mut Poly) {
    match accel() {
        Some(o) => (o.ntt)(&mut a.c),
        None => ntt_portable(&mut a.c),
    }
}

/// Inverse NTT times `2^32` in place.
#[inline(never)]
pub(crate) fn invntt_tomont(a: &mut Poly) {
    match accel() {
        Some(o) => (o.invntt_tomont)(&mut a.c),
        None => invntt_tomont_portable(&mut a.c),
    }
}

/// `out = a ∘ b · 2^-32`.
#[inline]
pub(crate) fn pointwise_montgomery(out: &mut Poly, a: &Poly, b: &Poly) {
    match accel() {
        Some(o) => (o.pointwise_montgomery)(&mut out.c, &a.c, &b.c),
        None => pointwise_montgomery_portable(&mut out.c, &a.c, &b.c),
    }
}

/// FIPS 204 Algorithm 41, `NTT(w)`, with a final reduction into
/// `(−q, q)`.
pub fn ntt_portable(a: &mut [i32; N]) {
    let mut k = 0usize;
    let mut len = 128usize;
    while len > 0 {
        let mut start = 0usize;
        while start < N {
            k += 1;
            let z = i64::from(ZETAS[k]);
            for j in start..start + len {
                let t = montgomery_reduce(z * i64::from(a[j + len]));
                a[j + len] = a[j] - t;
                a[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    // Eight layers grow |a| below 9q; bring it back into (−q, q).
    for x in a.iter_mut() {
        *x = reduce32(*x);
    }
}

/// FIPS 204 Algorithm 42, `NTT⁻¹(ŵ)`, scaled by `2^32`. Inputs in
/// `(−q, q)` keep every intermediate below `256q < 2^31`.
pub fn invntt_tomont_portable(a: &mut [i32; N]) {
    let mut k = N;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            k -= 1;
            let z = -i64::from(ZETAS[k]);
            for j in start..start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = montgomery_reduce(z * i64::from(t - a[j + len]));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for x in a.iter_mut() {
        *x = montgomery_reduce(INV_N_MONT2 * i64::from(*x));
    }
}

/// FIPS 204 Algorithm 45, `MultiplyNTT`, Montgomery scaled.
pub fn pointwise_montgomery_portable(out: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in 0..N {
        out[i] = montgomery_reduce(i64::from(a[i]) * i64::from(b[i]));
    }
}

// ── Element-wise helpers ───────────────────────────────────────────

/// `a += b` (no reduction).
pub(crate) fn add_assign(a: &mut Poly, b: &Poly) {
    for (x, y) in a.c.iter_mut().zip(b.c.iter()) {
        *x += *y;
    }
}

/// `a -= b` (no reduction).
pub(crate) fn sub_assign(a: &mut Poly, b: &Poly) {
    for (x, y) in a.c.iter_mut().zip(b.c.iter()) {
        *x -= *y;
    }
}

/// Every coefficient into `(−q, q)`.
pub(crate) fn reduce(a: &mut Poly) {
    for x in a.c.iter_mut() {
        *x = reduce32(*x);
    }
}

/// Every coefficient into `[0, q)`.
pub(crate) fn freeze_poly(a: &mut Poly) {
    for x in a.c.iter_mut() {
        *x = freeze(*x);
    }
}

/// Every coefficient to `a mod± q` (from any value within
/// [`reduce32`]'s range).
pub(crate) fn centre_poly(a: &mut Poly) {
    for x in a.c.iter_mut() {
        *x = centred(freeze(*x));
    }
}

/// All ones when some `|a_i| ≥ bound` (coefficients centred), else
/// zero. Scans every coefficient.
pub(crate) fn exceeds(a: &Poly, bound: i32) -> i32 {
    let mut bad = 0i32;
    for &x in a.c.iter() {
        bad |= (bound - 1 - ct_abs(x)) >> 31;
    }
    bad
}

/// `out[i] = Σ_j row[j] ∘ v[j]`, reduced into `(−q, q)` (one row of
/// a matrix-vector product in `T_q`, Montgomery scaled).
#[inline(never)]
pub(crate) fn dot_montgomery(out: &mut Poly, row: &[Poly], v: &[Poly], tmp: &mut Poly) {
    *out = Poly::ZERO;
    for (a, b) in row.iter().zip(v.iter()) {
        pointwise_montgomery(tmp, a, b);
        add_assign(out, tmp);
    }
    reduce(out);
}

// ── Rounding (FIPS 204 §7.4) ───────────────────────────────────────

/// Algorithm 35, `Power2Round(r)` for `r` in `[0, q)`: `(r1, r0)` with
/// `r = r1·2^d + r0`, `r0` in `(−2^(d−1), 2^(d−1)]`.
#[inline(always)]
pub(crate) fn power2round(r: i32) -> (i32, i32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    (r1, r - (r1 << D))
}

/// `⌈2^48 / (2γ2)⌉`: `(x · M) >> 48 = ⌊x / (2γ2)⌋` for every
/// `x < 2^24` (the error `x/2^48` stays below the gap `1/(2γ2)`
/// between a quotient's fraction and the next integer).
const fn decompose_magic(gamma2: i32) -> u64 {
    let d = 2 * gamma2 as u64;
    (1u64 << 48).div_ceil(d)
}

const MAGIC_88: u64 = decompose_magic((Q - 1) / 88);
const MAGIC_32: u64 = decompose_magic((Q - 1) / 32);

/// Algorithm 36, `Decompose(r)` for `r` in `[0, q)`:
/// `r ≡ r1·2γ2 + r0` with `r0` in `(−γ2, γ2]`, and the wrap-around
/// case `r − r0 = q − 1` mapped to `r1 = 0, r0 = r0 − 1`. No division:
/// `r1 = ⌊(r + γ2 − 1) / (2γ2)⌋` by multiply and shift.
#[inline(always)]
pub(crate) fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    let magic = if gamma2 == (Q - 1) / 88 {
        MAGIC_88
    } else {
        MAGIC_32
    };
    let x = (r + gamma2 - 1) as u64;
    let r1 = ((x * magic) >> 48) as i32;
    let r0 = r - r1 * 2 * gamma2;
    let wrap = ct_eq_mask(r1, (Q - 1) / (2 * gamma2));
    (r1 & !wrap, r0 - (wrap & 1))
}

/// Algorithm 37, `HighBits(r)`.
#[inline(always)]
pub(crate) fn high_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).0
}

/// Algorithm 39, `MakeHint(z, r)` expressed through the two values it
/// compares: 1 when `HighBits(a) ≠ HighBits(b)` (with `a = r + z`,
/// `b = r`), both in `[0, q)`.
#[inline(always)]
pub(crate) fn make_hint(a: i32, b: i32, gamma2: i32) -> i32 {
    !ct_eq_mask(high_bits(a, gamma2), high_bits(b, gamma2)) & 1
}

/// Algorithm 40, `UseHint(h, r)` for `r` in `[0, q)`. Verification
/// only (public inputs), so branches are fine.
#[inline]
pub(crate) fn use_hint(h: bool, r: i32, gamma2: i32) -> i32 {
    let m = (Q - 1) / (2 * gamma2);
    let (r1, r0) = decompose(r, gamma2);
    if !h {
        r1
    } else if r0 > 0 {
        if r1 + 1 == m {
            0
        } else {
            r1 + 1
        }
    } else if r1 == 0 {
        m - 1
    } else {
        r1 - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mod_pm(r: i64, m: i64) -> i64 {
        let mut x = r.rem_euclid(m);
        if x > m / 2 {
            x -= m;
        }
        x
    }

    #[test]
    fn constants_match_fips_204() {
        // q·q^-1 ≡ 1 mod 2^32; ζ is a primitive 512th root of unity.
        assert_eq!((Q as u32).wrapping_mul(QINV as u32), 1);
        assert_eq!(pow_mod(1753, 512), 1);
        assert_ne!(pow_mod(1753, 256), 1);
        // zetas[1] = ζ^brv8(1) = ζ^128; Appendix B lists 4808194.
        let z1 = (i64::from(ZETAS[1]) * i64::from(pow_mod(MONT, Q as u64 - 2) as i32))
            .rem_euclid(i64::from(Q));
        assert_eq!(z1, 4_808_194);
        assert_eq!(pow_mod(256, Q as u64 - 2) * 256 % Q as u64, 1);
    }

    #[test]
    fn ntt_round_trip_and_product() {
        let mut a = Poly::ZERO;
        let mut b = Poly::ZERO;
        for i in 0..N {
            a.c[i] = ((i as i32 * 7919) % (2 * Q - 1)) - (Q - 1);
            b.c[i] = (i as i32 * 31) % 5 - 2;
        }
        let a0 = a.clone();
        let mut t = a.clone();
        ntt(&mut t);
        assert!(t.c.iter().all(|x| x.abs() < Q));
        invntt_tomont(&mut t);
        // invntt_tomont(ntt(a)) = a · 2^32.
        for i in 0..N {
            let want = (i64::from(a0.c[i]) << 32).rem_euclid(i64::from(Q));
            assert_eq!(i64::from(t.c[i]).rem_euclid(i64::from(Q)), want);
        }
        // Product in R_q against the schoolbook negacyclic product.
        let mut school = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let p = i64::from(a.c[i]) * i64::from(b.c[j]);
                if i + j < N {
                    school[i + j] += p;
                } else {
                    school[i + j - N] -= p;
                }
            }
        }
        ntt(&mut a);
        ntt(&mut b);
        let mut c = Poly::ZERO;
        pointwise_montgomery(&mut c, &a, &b);
        invntt_tomont(&mut c);
        for (&got, &want) in c.c.iter().zip(school.iter()) {
            assert_eq!(
                i64::from(got).rem_euclid(i64::from(Q)),
                want.rem_euclid(i64::from(Q))
            );
        }
    }

    #[test]
    fn reductions() {
        for a in [
            -(i32::MAX - (1 << 22)),
            -Q,
            -1,
            0,
            1,
            Q,
            2 * Q,
            i32::MAX - (1 << 22),
        ] {
            let r = reduce32(a);
            assert!(r.abs() < Q);
            assert_eq!(
                i64::from(r).rem_euclid(i64::from(Q)),
                i64::from(a).rem_euclid(i64::from(Q))
            );
            let f = freeze(a);
            assert!((0..Q).contains(&f));
        }
        for a in [0, 1, (Q - 1) / 2, (Q + 1) / 2, Q - 1] {
            assert_eq!(i64::from(centred(a)), mod_pm(i64::from(a), i64::from(Q)));
        }
        assert_eq!(ct_eq_mask(5, 5), -1);
        assert_eq!(ct_eq_mask(5, 6), 0);
        assert_eq!(ct_abs(-7), 7);
    }

    /// Algorithms 35 and 36 against their definitions, for every r.
    #[test]
    fn power2round_and_decompose_exhaustive() {
        let q = i64::from(Q);
        for r in 0..Q {
            let (r1, r0) = power2round(r);
            let want0 = mod_pm(i64::from(r), 1 << D);
            // mod± 2^d picks (−2^(d−1), 2^(d−1)]; mod_pm returns
            // [−2^(d−1), 2^(d−1)) for even moduli, so fix the edge.
            let want0 = if want0 == -(1 << (D - 1)) {
                1 << (D - 1)
            } else {
                want0
            };
            assert_eq!(i64::from(r0), want0);
            assert_eq!(i64::from(r1), (i64::from(r) - want0) >> D);
            for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
                let g = i64::from(gamma2);
                let mut want0 = mod_pm(i64::from(r), 2 * g);
                if want0 == -g {
                    want0 = g;
                }
                let (want1, want0) = if i64::from(r) - want0 == q - 1 {
                    (0, want0 - 1)
                } else {
                    ((i64::from(r) - want0) / (2 * g), want0)
                };
                let (r1, r0) = decompose(r, gamma2);
                assert_eq!(
                    (i64::from(r1), i64::from(r0)),
                    (want1, want0),
                    "r={r} γ2={gamma2}"
                );
            }
        }
    }

    #[test]
    fn use_hint_inverts_make_hint() {
        // For |z| ≤ γ2: UseHint(MakeHint(z, r), r) = HighBits(r + z).
        for gamma2 in [(Q - 1) / 88, (Q - 1) / 32] {
            let mut r = 1i32;
            for step in 0..20_000 {
                r = ((i64::from(r) * 1_103_515_245 + 12_345).rem_euclid(i64::from(Q))) as i32;
                let z = (step * 37 % (2 * gamma2 + 1)) - gamma2;
                let rz = freeze(r + z);
                let h = make_hint(rz, r, gamma2) == 1;
                assert_eq!(use_hint(h, r, gamma2), high_bits(rz, gamma2));
            }
        }
    }
}
