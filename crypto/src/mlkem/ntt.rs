// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM).
// Linux kernel credits: see LICENSES.md.

//! Arithmetic in `Z_q`, `R_q` and `T_q` for ML-KEM (FIPS 203 §4.3).
//!
//! Written from NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation
//! Mechanism Standard* (August 2024):
//! <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>.
//!
//! Coefficients are kept canonical, in `[0, q)`, as `u16`. Reduction is
//! Barrett-style multiplication and a masked conditional subtraction, so
//! no operation here branches on or indexes by a coefficient.
//!
//! The NTT-domain operations ([`ntt`], [`invntt`], [`basemul_acc`]) are
//! the only functions that touch `T_q`; a SIMD back end (AVX2, NEON)
//! replaces exactly these three and converts to and from the canonical
//! representation at their boundary. The `ζ` tables are not tabulated by
//! hand: they are computed at compile time from `ζ = 17` and `BitRev₇`
//! (FIPS 203 §4.3, Appendix A).

/// Coefficients per polynomial.
pub const N: usize = 256;
/// The ML-KEM modulus.
pub const Q: u32 = 3329;

/// A polynomial in `R_q` or `T_q`: 256 coefficients in `[0, q)`.
pub type Poly = [u16; N];

/// `x^e mod q`.
const fn pow_mod(x: u32, mut e: u32) -> u32 {
    let mut base = x % Q;
    let mut acc = 1u32;
    while e > 0 {
        if e & 1 == 1 {
            acc = acc * base % Q;
        }
        base = base * base % Q;
        e >>= 1;
    }
    acc
}

/// `BitRev₇(i)`: the 7-bit reversal of `i` (FIPS 203 §2.3).
const fn bitrev7(i: u32) -> u32 {
    let mut r = 0;
    let mut b = 0;
    while b < 7 {
        r |= ((i >> b) & 1) << (6 - b);
        b += 1;
    }
    r
}

const fn zetas() -> [u16; 128] {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, bitrev7(i as u32)) as u16;
        i += 1;
    }
    t
}

const fn gammas() -> [u16; 128] {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, 2 * bitrev7(i as u32) + 1) as u16;
        i += 1;
    }
    t
}

/// `ζ^BitRev₇(i) mod q` (Algorithms 9 and 10).
pub const ZETAS: [u16; 128] = zetas();
/// `ζ^(2·BitRev₇(i)+1) mod q` (Algorithm 11).
pub const GAMMAS: [u16; 128] = gammas();
/// `128⁻¹ mod q`, the final scaling of Algorithm 10.
const INV128: u16 = 3303;

/// `⌊2³²/q⌋`: Barrett constant for [`reduce`].
const BARRETT: u64 = (1u64 << 32) / Q as u64;

/// `x mod q` for any `x < 2³²`, without division or branches.
#[inline(always)]
pub fn reduce(x: u32) -> u16 {
    // `x·⌊2³²/q⌋ / 2³²` underestimates `x/q` by less than 2, so the
    // remainder is in `[0, 2q)`; one masked subtraction finishes.
    let quot = ((x as u64 * BARRETT) >> 32) as u32;
    csub(x - quot * Q)
}

/// `x − q` if `x ≥ q`, else `x`, for `x < 2q`, by mask.
#[inline(always)]
pub fn csub(x: u32) -> u16 {
    let t = x.wrapping_sub(Q);
    // All-ones when `t` went negative (x < q).
    let mask = 0u32.wrapping_sub(t >> 31);
    t.wrapping_add(Q & mask) as u16
}

/// `a + b mod q`.
#[inline(always)]
pub fn add(a: u16, b: u16) -> u16 {
    csub(a as u32 + b as u32)
}

/// `a − b mod q`.
#[inline(always)]
pub fn sub(a: u16, b: u16) -> u16 {
    csub(a as u32 + Q - b as u32)
}

/// `a·b mod q`.
#[inline(always)]
pub fn mul(a: u16, b: u16) -> u16 {
    reduce(a as u32 * b as u32)
}

/// `f ← f + g` in `R_q` (or `T_q`; addition is coefficient-wise in both).
pub fn poly_add(f: &mut Poly, g: &Poly) {
    for (a, b) in f.iter_mut().zip(g.iter()) {
        *a = add(*a, *b);
    }
}

/// `f ← f − g`.
pub fn poly_sub(f: &mut Poly, g: &Poly) {
    for (a, b) in f.iter_mut().zip(g.iter()) {
        *a = sub(*a, *b);
    }
}

/// `f ← g − f`.
pub fn poly_rsub(f: &mut Poly, g: &Poly) {
    for (a, b) in f.iter_mut().zip(g.iter()) {
        *a = sub(*b, *a);
    }
}

/// Algorithm 9, `NTT(f)`: `R_q → T_q`, in place.
pub fn ntt(f: &mut Poly) {
    if crate::arch::pq::mlkem_ntt(f) {
        return;
    }
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul(zeta, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// Algorithm 10, `NTT⁻¹(f̂)`: `T_q → R_q`, in place.
pub fn invntt(f: &mut Poly) {
    if crate::arch::pq::mlkem_invntt(f) {
        return;
    }
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(zeta, sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = mul(*c, INV128);
    }
}

/// `acc ← acc + f̂ ×_{T_q} ĝ`: Algorithm 11 (`MultiplyNTTs`) with its
/// Algorithm 12 (`BaseCaseMultiply`) inlined, accumulated into `acc`
/// (every caller sums products over a vector).
pub fn basemul_acc(acc: &mut Poly, f: &Poly, g: &Poly) {
    if crate::arch::pq::mlkem_basemul_acc(acc, f, g) {
        return;
    }
    for i in 0..128 {
        let (a0, a1) = (f[2 * i] as u32, f[2 * i + 1] as u32);
        let (b0, b1) = (g[2 * i] as u32, g[2 * i + 1] as u32);
        let a1b1 = reduce(a1 * b1) as u32;
        // c0 = a0·b0 + a1·b1·γ, c1 = a0·b1 + a1·b0; each sum < 2q² < 2³².
        let c0 = reduce(a0 * b0 + a1b1 * GAMMAS[i] as u32);
        let c1 = reduce(a0 * b1 + a1 * b0);
        acc[2 * i] = add(acc[2 * i], c0);
        acc[2 * i + 1] = add(acc[2 * i + 1], c1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appendix_a_tables() {
        // FIPS 203 Appendix A, first and last entries of each table.
        assert_eq!(&ZETAS[..8], &[1, 1729, 2580, 3289, 2642, 630, 1897, 848]);
        assert_eq!(&ZETAS[124..], &[2110, 2935, 885, 2154]);
        assert_eq!(&GAMMAS[..8], &[17, 3312, 2761, 568, 583, 2746, 2649, 680]);
        assert_eq!(&GAMMAS[124..], &[885, 2444, 2154, 1175]);
        assert_eq!(INV128 as u32 * 128 % Q, 1);
    }

    #[test]
    fn reduce_matches_modulo() {
        for x in (0..u32::MAX)
            .step_by(9973)
            .chain([u32::MAX, Q * Q, 2 * Q - 1, Q, Q - 1])
        {
            assert_eq!(reduce(x) as u32, x % Q, "x = {x}");
        }
        for a in 0..Q as u16 {
            assert_eq!(add(a, Q as u16 - 1) as u32, (a as u32 + Q - 1) % Q);
            assert_eq!(sub(a, 17) as u32, (a as u32 + Q - 17) % Q);
        }
    }

    /// Schoolbook multiplication in `R_q = Z_q[X]/(X²⁵⁶ + 1)`.
    fn schoolbook(f: &Poly, g: &Poly) -> Poly {
        let mut r = [0i64; 2 * N];
        for i in 0..N {
            for j in 0..N {
                r[i + j] += f[i] as i64 * g[j] as i64;
            }
        }
        let mut out = [0u16; N];
        for i in 0..N {
            out[i] = (r[i] - r[i + N]).rem_euclid(Q as i64) as u16;
        }
        out
    }

    #[test]
    fn ntt_roundtrip_and_product() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % Q as u64) as u16
        };
        let mut f = [0u16; N];
        let mut g = [0u16; N];
        f.iter_mut().for_each(|c| *c = next());
        g.iter_mut().for_each(|c| *c = next());
        let want = schoolbook(&f, &g);

        let mut fh = f;
        ntt(&mut fh);
        let mut back = fh;
        invntt(&mut back);
        assert_eq!(back, f);

        let mut gh = g;
        ntt(&mut gh);
        let mut prod = [0u16; N];
        basemul_acc(&mut prod, &fh, &gh);
        invntt(&mut prod);
        assert_eq!(prod, want);
    }
}
