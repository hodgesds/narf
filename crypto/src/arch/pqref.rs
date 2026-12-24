// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM, and only
// portable ML-DSA in lib/crypto/mldsa.c).
// Linux kernel credits: see LICENSES.md.

//! Scalar reference transforms for testing the ML-KEM and ML-DSA vector
//! back ends (`x86_64::mlkem_avx2`, `x86_64::mldsa_avx2`,
//! `aarch64::mlkem_neon`, `aarch64::mldsa_neon`).
//!
//! Written directly from FIPS 203 Algorithms 9–12 and FIPS 204
//! Algorithms 41, 42 and 45, independently of the vector code's tables,
//! and slow on purpose: plain `%` for ML-KEM, and for ML-DSA the exact
//! Montgomery arithmetic (`R = 2^32`, centred Montgomery-form ζ, final
//! `reduce32` / `256⁻¹·2^64` factor) whose outputs the vector code must
//! reproduce bit for bit. Test-only: compiled for host tests and for the
//! kernel's `crypto/pq` tests.

/// FIPS 203 (ML-KEM, `q = 3329`, `ζ = 17`), coefficients in `[0, q)`.
pub(crate) mod mlkem {
    pub(crate) const Q: u32 = 3329;

    fn pow_mod(b: u32, e: u32) -> u32 {
        (0..e).fold(1, |r, _| r * b % Q)
    }

    /// `ζ^BitRev₇(i)`.
    pub(crate) fn zeta(i: usize) -> u32 {
        pow_mod(17, u32::from((i as u8).reverse_bits() >> 1))
    }

    /// `ζ^(2·BitRev₇(i) + 1)`, the base-case modulus of pair `i`.
    pub(crate) fn gamma(i: usize) -> u32 {
        pow_mod(17, 2 * u32::from((i as u8).reverse_bits() >> 1) + 1)
    }

    /// Algorithm 9, `NTT(f)`.
    pub(crate) fn ntt(f: &mut [u16; 256]) {
        let (mut i, mut len) = (1, 128);
        while len >= 2 {
            for start in (0..256).step_by(2 * len) {
                let z = zeta(i);
                i += 1;
                for j in start..start + len {
                    let t = z * u32::from(f[j + len]) % Q;
                    f[j + len] = ((u32::from(f[j]) + Q - t) % Q) as u16;
                    f[j] = ((u32::from(f[j]) + t) % Q) as u16;
                }
            }
            len /= 2;
        }
    }

    /// Algorithm 10, `NTT⁻¹(f̂)`, with the final factor `128⁻¹ = 3303`.
    pub(crate) fn invntt(f: &mut [u16; 256]) {
        let (mut i, mut len) = (127, 2);
        while len <= 128 {
            for start in (0..256).step_by(2 * len) {
                let z = zeta(i);
                i -= 1;
                for j in start..start + len {
                    let t = u32::from(f[j]);
                    f[j] = ((t + u32::from(f[j + len])) % Q) as u16;
                    f[j + len] = (z * ((u32::from(f[j + len]) + Q - t) % Q) % Q) as u16;
                }
            }
            len *= 2;
        }
        for c in f.iter_mut() {
            *c = (u32::from(*c) * 3303 % Q) as u16;
        }
    }

    /// `acc += f̂ ×_T ĝ` (Algorithms 11 and 12).
    pub(crate) fn basemul_acc(acc: &mut [u16; 256], f: &[u16; 256], g: &[u16; 256]) {
        for i in 0..128 {
            let (a0, a1) = (u32::from(f[2 * i]), u32::from(f[2 * i + 1]));
            let (b0, b1) = (u32::from(g[2 * i]), u32::from(g[2 * i + 1]));
            let c0 = (a0 * b0 + a1 * b1 % Q * gamma(i)) % Q;
            let c1 = (a0 * b1 + a1 * b0) % Q;
            acc[2 * i] = ((u32::from(acc[2 * i]) + c0) % Q) as u16;
            acc[2 * i + 1] = ((u32::from(acc[2 * i + 1]) + c1) % Q) as u16;
        }
    }
}

/// FIPS 204 (ML-DSA, `q = 8380417`, `ζ = 1753`), Montgomery domain.
pub(crate) mod mldsa {
    pub(crate) const Q: i32 = 8_380_417;
    const Q64: i64 = Q as i64;

    fn pow_mod(b: i64, e: u32) -> i64 {
        (0..e).fold(1, |r, _| r * b % Q64)
    }

    /// `a·2^-32 mod q`, in `(−q, q)` for `|a| < q·2^31`.
    pub(crate) fn mont_reduce(a: i64) -> i32 {
        // q⁻¹ mod 2^32.
        const QINV: i32 = 58_728_449;
        let t = (a as i32).wrapping_mul(QINV);
        ((a - i64::from(t) * Q64) >> 32) as i32
    }

    /// `ζ^BitRev₈(k)·2^32 mod q`, centred.
    pub(crate) fn zeta(k: usize) -> i32 {
        let x = pow_mod(1753, u32::from((k as u8).reverse_bits())) * ((1 << 32) % Q64) % Q64;
        (if x > Q64 / 2 { x - Q64 } else { x }) as i32
    }

    /// Algorithm 41, `NTT(w)`, then `reduce32` into `(−q/2, q/2]`.
    pub(crate) fn ntt(a: &mut [i32; 256]) {
        let (mut k, mut len) = (0, 128);
        while len > 0 {
            for start in (0..256).step_by(2 * len) {
                k += 1;
                let z = i64::from(zeta(k));
                for j in start..start + len {
                    let t = mont_reduce(z * i64::from(a[j + len]));
                    a[j + len] = a[j] - t;
                    a[j] += t;
                }
            }
            len >>= 1;
        }
        for x in a.iter_mut() {
            *x -= ((*x + (1 << 22)) >> 23) * Q;
        }
    }

    /// Algorithm 42, `NTT⁻¹(ŵ)·2^32`.
    pub(crate) fn invntt_tomont(a: &mut [i32; 256]) {
        // 256⁻¹·2^64 mod q, centred.
        const F: i64 = 41_978;
        let (mut k, mut len) = (256, 1);
        while len < 256 {
            for start in (0..256).step_by(2 * len) {
                k -= 1;
                let z = -i64::from(zeta(k));
                for j in start..start + len {
                    let t = a[j];
                    a[j] = t + a[j + len];
                    a[j + len] = mont_reduce(z * i64::from(t - a[j + len]));
                }
            }
            len <<= 1;
        }
        for x in a.iter_mut() {
            *x = mont_reduce(F * i64::from(*x));
        }
    }

    /// Algorithm 45, `out = a ∘ b · 2^-32`.
    pub(crate) fn pointwise_montgomery(out: &mut [i32; 256], a: &[i32; 256], b: &[i32; 256]) {
        for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
            *o = mont_reduce(i64::from(*x) * i64::from(*y));
        }
    }
}

/// SplitMix64: deterministic test inputs.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform coefficients in `[0, 3329)`.
    pub(crate) fn mlkem_poly(&mut self) -> [u16; 256] {
        core::array::from_fn(|_| (self.next_u64() % u64::from(mlkem::Q)) as u16)
    }

    /// Uniform coefficients in `(−q, q)`, `q = 8380417`.
    pub(crate) fn mldsa_poly(&mut self) -> [i32; 256] {
        let q = mldsa::Q as u64;
        core::array::from_fn(|_| (self.next_u64() % (2 * q - 1)) as i32 - (mldsa::Q - 1))
    }

    /// The extremes first (all zero / all maximal / alternating), then
    /// `n` random polynomials.
    pub(crate) fn mlkem_inputs(&mut self, n: usize) -> alloc::vec::Vec<[u16; 256]> {
        let m = mlkem::Q as u16 - 1;
        let mut v = alloc::vec![
            [0u16; 256],
            [m; 256],
            core::array::from_fn(|i| if i % 2 == 0 { m } else { 0 }),
            core::array::from_fn(|i| (i as u16 * 13) % mlkem::Q as u16),
        ];
        v.extend((0..n).map(|_| self.mlkem_poly()));
        v
    }

    /// As [`Self::mlkem_inputs`], in `(−q, q)`.
    pub(crate) fn mldsa_inputs(&mut self, n: usize) -> alloc::vec::Vec<[i32; 256]> {
        let m = mldsa::Q - 1;
        let mut v = alloc::vec![
            [0i32; 256],
            [m; 256],
            [-m; 256],
            core::array::from_fn(|i| if i % 2 == 0 { m } else { -m }),
        ];
        v.extend((0..n).map(|_| self.mldsa_poly()));
        v
    }
}

#[cfg(feature = "kernel")]
mod kernel_tests {
    use super::{mldsa, mlkem, Rng};
    use narf_kernel_test::{kernel_test_in, TestResult};

    #[cfg(target_arch = "x86_64")]
    use crate::arch::x86_64::{mldsa_avx2 as dsa, mlkem_avx2 as kem};

    /// Run `f` with the vector unit available: `None` when this CPU has
    /// no back end or the section was refused.
    #[cfg(target_arch = "x86_64")]
    fn vector<R>(f: impl FnOnce() -> R) -> Option<R> {
        if !crate::simd::caps().avx2 {
            return None;
        }
        crate::simd::section_wide(false, f)
    }

    #[cfg(target_arch = "aarch64")]
    use crate::arch::aarch64::{mldsa_neon as dsa, mlkem_neon as kem};

    #[cfg(target_arch = "aarch64")]
    fn vector<R>(f: impl FnOnce() -> R) -> Option<R> {
        Some(f())
    }

    /// The ML-KEM vector NTT, inverse NTT and base-case product equal
    /// FIPS 203's algorithms on the extremes and 256 random inputs.
    #[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
    fn smoke_pq_mlkem_ntt_simd_matches_reference() -> TestResult {
        let mut rng = Rng(0x5eed_0101);
        for f in rng.mlkem_inputs(256) {
            let (g, acc) = (rng.mlkem_poly(), rng.mlkem_poly());
            let (mut n, mut i, mut b) = (f, f, acc);
            // SAFETY: on x86 `vector` runs the closure only inside a wide
            // section on a CPU with AVX2. aarch64: the functions are safe.
            let ran = vector(|| unsafe {
                kem::ntt(&mut n);
                kem::invntt(&mut i);
                kem::basemul_acc(&mut b, &f, &g);
            });
            if ran.is_none() {
                return TestResult::Skip("no vector ML-KEM back end on this CPU");
            }
            let (mut wn, mut wi, mut wb) = (f, f, acc);
            mlkem::ntt(&mut wn);
            mlkem::invntt(&mut wi);
            mlkem::basemul_acc(&mut wb, &f, &g);
            if n != wn {
                return TestResult::Fail("ML-KEM vector NTT differs from FIPS 203");
            }
            if i != wi {
                return TestResult::Fail("ML-KEM vector inverse NTT differs from FIPS 203");
            }
            if b != wb {
                return TestResult::Fail("ML-KEM vector basemul differs from FIPS 203");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/pq", smoke_pq_mlkem_ntt_simd_matches_reference);

    /// The ML-DSA vector NTT, inverse NTT and pointwise product equal the
    /// scalar Montgomery code bit for bit on the extremes and 256 random
    /// inputs.
    #[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
    fn smoke_pq_mldsa_ntt_simd_matches_reference() -> TestResult {
        let mut rng = Rng(0x5eed_0102);
        for a in rng.mldsa_inputs(256) {
            let b = rng.mldsa_poly();
            let (mut n, mut i, mut p) = (a, a, [0i32; 256]);
            // SAFETY: as in the ML-KEM test.
            let ran = vector(|| unsafe {
                dsa::ntt(&mut n);
                dsa::invntt_tomont(&mut i);
                dsa::pointwise_montgomery(&mut p, &a, &b);
            });
            if ran.is_none() {
                return TestResult::Skip("no vector ML-DSA back end on this CPU");
            }
            let (mut wn, mut wi, mut wp) = (a, a, [0i32; 256]);
            mldsa::ntt(&mut wn);
            mldsa::invntt_tomont(&mut wi);
            mldsa::pointwise_montgomery(&mut wp, &a, &b);
            if n != wn {
                return TestResult::Fail("ML-DSA vector NTT differs from the scalar code");
            }
            if i != wi {
                return TestResult::Fail("ML-DSA vector inverse NTT differs from the scalar code");
            }
            if p != wp {
                return TestResult::Fail("ML-DSA vector pointwise product differs");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/pq", smoke_pq_mldsa_ntt_simd_matches_reference);
}
