// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM, and only
// portable ML-DSA in lib/crypto/mldsa.c).
// Linux kernel credits: see LICENSES.md.

//! Dispatch from the ML-KEM and ML-DSA transform boundaries to the
//! vector back ends (AVX2 on x86_64, Advanced SIMD on aarch64).
//!
//! * ML-KEM: [`crate::mlkem::ntt::ntt`], [`crate::mlkem::ntt::invntt`]
//!   and [`crate::mlkem::ntt::basemul_acc`] ask [`mlkem_ntt`],
//!   [`mlkem_invntt`] and [`mlkem_basemul_acc`] first and run their
//!   portable body when those return `false`. The first call checks the
//!   vector code against the portable functions on a few inputs; a
//!   mismatch turns the vector path off for good.
//! * ML-DSA: [`install_mldsa`] checks the vector code against
//!   [`crate::mldsa::poly`]'s portable functions and installs it with
//!   `set_accel`. [`crate::arch::register_all`] calls it with the other
//!   CPU registrations.
//!
//! Either way a call falls back to the portable code whenever the vector
//! unit is not usable at that moment: no AVX2, the wide SIMD section
//! refused, or [`crate::simd::force_portable_for_test`] on. The outputs
//! are identical in every case (the back ends reproduce the portable
//! results bit for bit), so the choice never shows in a key, ciphertext
//! or signature.

#[cfg(any(test, feature = "kernel"))]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel")))]
use super::aarch64::{mldsa_neon as dsa, mlkem_neon as kem};
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
use super::x86_64::{mldsa_avx2 as dsa, mlkem_avx2 as kem};

/// Host tests only: turn the vector paths here off without
/// [`crate::simd::force_portable_for_test`], which other tests running
/// in parallel threads would see.
#[cfg(test)]
static TEST_PORTABLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Run `f`, which uses the vector back end, if that is usable now.
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
fn vector<R>(f: impl FnOnce() -> R) -> Option<R> {
    #[cfg(test)]
    if TEST_PORTABLE.load(Ordering::Relaxed) {
        return None;
    }
    if !crate::simd::caps().avx2 {
        return None;
    }
    crate::simd::section_wide(false, f)
}

#[cfg(all(target_arch = "aarch64", any(test, feature = "kernel")))]
fn vector<R>(f: impl FnOnce() -> R) -> Option<R> {
    if crate::simd::portable_forced() {
        return None;
    }
    Some(f())
}

/// Whether this CPU has a vector back end for the transforms (whether or
/// not it is forced off right now).
#[cfg(any(test, feature = "kernel"))]
fn vector_cpu() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::accel::Features::probe().avx2
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        true
    }
}

// ── ML-KEM ─────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel"))]
const UNTESTED: u8 = 0;
#[cfg(any(test, feature = "kernel"))]
const TESTING: u8 = 1;
#[cfg(any(test, feature = "kernel"))]
const GOOD: u8 = 2;
#[cfg(any(test, feature = "kernel"))]
const BAD: u8 = 3;

/// The ML-KEM vector code's self-test state.
#[cfg(any(test, feature = "kernel"))]
static KEM: AtomicU8 = AtomicU8::new(UNTESTED);

/// Whether the ML-KEM vector code has passed its self-test, running the
/// test on the first call. While it runs, every caller (the test's own
/// portable reference calls included) gets `false`.
#[cfg(any(test, feature = "kernel"))]
fn kem_ready() -> bool {
    match KEM.load(Ordering::Acquire) {
        GOOD => true,
        UNTESTED => {
            if KEM
                .compare_exchange(UNTESTED, TESTING, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return false;
            }
            let state = match kem_self_test() {
                Some(true) => GOOD,
                Some(false) => BAD,
                // The vector unit was not usable: try again next time.
                None => UNTESTED,
            };
            KEM.store(state, Ordering::Release);
            state == GOOD
        }
        _ => false,
    }
}

/// Whether the ML-KEM vector path is selected: `Some(passed)` once the
/// self-test has run, `None` before.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn mlkem_selected() -> Option<bool> {
    match KEM.load(Ordering::Acquire) {
        GOOD => Some(true),
        BAD => Some(false),
        _ => None,
    }
}

/// SplitMix64 for the self-tests' inputs.
#[cfg(any(test, feature = "kernel"))]
fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The vector ML-KEM transforms against the portable ones (reached
/// through the boundary, which answers portable while `KEM` is
/// `TESTING`) on the extremes and a few pseudorandom inputs. `None` if
/// the vector unit was not usable.
#[cfg(any(test, feature = "kernel"))]
#[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
fn kem_self_test() -> Option<bool> {
    use crate::mlkem::ntt::{self as p, Poly, Q};
    let mut seed = 0x6d6c_6b65_6d00_0001u64;
    let poly = |seed: &mut u64| -> Poly {
        core::array::from_fn(|_| (splitmix(seed) % u64::from(Q)) as u16)
    };
    let mut ok = true;
    for t in 0..6 {
        let f: Poly = match t {
            0 => [0; 256],
            1 => [Q as u16 - 1; 256],
            _ => poly(&mut seed),
        };
        let (g, acc) = (poly(&mut seed), poly(&mut seed));
        let (mut n, mut i, mut b) = (f, f, acc);
        // SAFETY: on x86 `vector` runs this only inside a wide section on
        // a CPU with AVX2. On aarch64 the functions are safe.
        vector(|| unsafe {
            kem::ntt(&mut n);
            kem::invntt(&mut i);
            kem::basemul_acc(&mut b, &f, &g);
        })?;
        let (mut wn, mut wi, mut wb) = (f, f, acc);
        p::ntt(&mut wn);
        p::invntt(&mut wi);
        p::basemul_acc(&mut wb, &f, &g);
        ok &= n == wn && i == wi && b == wb;
    }
    Some(ok)
}

/// `NTT(f)` on the vector unit; `false` if the caller must run the
/// portable code.
#[inline]
#[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
pub(crate) fn mlkem_ntt(f: &mut [u16; 256]) -> bool {
    #[cfg(any(test, feature = "kernel"))]
    {
        // SAFETY: see `kem_self_test`.
        kem_ready() && vector(|| unsafe { kem::ntt(f) }).is_some()
    }
    #[cfg(not(any(test, feature = "kernel")))]
    {
        let _ = f;
        false
    }
}

/// `NTT⁻¹(f̂)` on the vector unit; `false` if the caller must run the
/// portable code.
#[inline]
#[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
pub(crate) fn mlkem_invntt(f: &mut [u16; 256]) -> bool {
    #[cfg(any(test, feature = "kernel"))]
    {
        // SAFETY: see `kem_self_test`.
        kem_ready() && vector(|| unsafe { kem::invntt(f) }).is_some()
    }
    #[cfg(not(any(test, feature = "kernel")))]
    {
        let _ = f;
        false
    }
}

/// `acc += f̂ ×_T ĝ` on the vector unit; `false` if the caller must run
/// the portable code.
#[inline]
#[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
pub(crate) fn mlkem_basemul_acc(acc: &mut [u16; 256], f: &[u16; 256], g: &[u16; 256]) -> bool {
    #[cfg(any(test, feature = "kernel"))]
    {
        // SAFETY: see `kem_self_test`.
        kem_ready() && vector(|| unsafe { kem::basemul_acc(acc, f, g) }).is_some()
    }
    #[cfg(not(any(test, feature = "kernel")))]
    {
        let _ = (acc, f, g);
        false
    }
}

// ── ML-DSA ─────────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel"))]
#[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
mod dsa_ops {
    use super::{dsa, vector};
    use crate::mldsa::poly as p;

    pub(super) fn ntt(a: &mut [i32; 256]) {
        // SAFETY: on x86 `vector` runs this only inside a wide section on
        // a CPU with AVX2. On aarch64 the function is safe.
        let ran = vector(|| unsafe { dsa::ntt(a) });
        if ran.is_none() {
            p::ntt_portable(a);
        }
    }

    pub(super) fn invntt_tomont(a: &mut [i32; 256]) {
        // SAFETY: as in `ntt`.
        let ran = vector(|| unsafe { dsa::invntt_tomont(a) });
        if ran.is_none() {
            p::invntt_tomont_portable(a);
        }
    }

    pub(super) fn pointwise_montgomery(out: &mut [i32; 256], a: &[i32; 256], b: &[i32; 256]) {
        // SAFETY: as in `ntt`.
        let ran = vector(|| unsafe { dsa::pointwise_montgomery(out, a, b) });
        if ran.is_none() {
            p::pointwise_montgomery_portable(out, a, b);
        }
    }

    pub(super) static OPS: crate::mldsa::NttOps = crate::mldsa::NttOps {
        ntt,
        invntt_tomont,
        pointwise_montgomery,
    };
}

/// Check the ML-DSA vector transforms against the portable ones and, if
/// they agree, install them. Returns `Some(passed)`, or `None` (nothing
/// installed) when the vector unit is not usable now. Idempotent.
#[cfg(any(test, feature = "kernel"))]
#[cfg_attr(target_arch = "aarch64", allow(unused_unsafe))]
pub(crate) fn install_mldsa() -> Option<bool> {
    use crate::mldsa::poly as p;
    const Q: i32 = 8_380_417;
    let mut seed = 0x6d6c_6473_6100_0001u64;
    let poly = |seed: &mut u64, out: &mut [i32; 256]| {
        for x in out.iter_mut() {
            *x = (splitmix(seed) % (2 * Q as u64 - 1)) as i32 - (Q - 1);
        }
    };
    // The eight 1 KiB polynomials live on the heap: on the stack they put
    // this frame over the kernel's 8 KiB frame budget.
    let mut work = alloc::vec![[0i32; 256]; 8];
    let [a, b, n, i, m, wn, wi, wm] = &mut work[..] else {
        return None;
    };
    let mut ok = true;
    for t in 0..6 {
        match t {
            0 => a.fill(Q - 1),
            1 => a.fill(1 - Q),
            _ => poly(&mut seed, a),
        }
        poly(&mut seed, b);
        (*n, *i) = (*a, *a);
        m.fill(0);
        // SAFETY: as in `dsa_ops::ntt`.
        vector(|| unsafe {
            dsa::ntt(n);
            dsa::invntt_tomont(i);
            dsa::pointwise_montgomery(m, a, b);
        })?;
        (*wn, *wi) = (*a, *a);
        wm.fill(0);
        p::ntt_portable(wn);
        p::invntt_tomont_portable(wi);
        p::pointwise_montgomery_portable(wm, a, b);
        ok &= n == wn && i == wi && m == wm;
    }
    p::set_accel(if ok { Some(&dsa_ops::OPS) } else { None });
    Some(ok)
}

#[cfg(feature = "kernel")]
mod kernel_tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Every ML-KEM output of `pass`: keys, ciphertexts and shared
    /// secrets (the decapsulation of a good and of a tampered
    /// ciphertext) for each parameter set.
    fn mlkem_outputs() -> Option<Vec<Vec<u8>>> {
        use crate::mlkem::{decaps_internal, encaps_internal, keygen_internal};
        use crate::mlkem::{ML_KEM_1024, ML_KEM_512, ML_KEM_768};
        let mut seed = 0x6b65_6d5f_6964_0001u64;
        let mut out = Vec::new();
        for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
            for _ in 0..3 {
                let mut r = [0u8; 96];
                for b in r.iter_mut() {
                    *b = splitmix(&mut seed) as u8;
                }
                let (d, rest) = r.split_at(32);
                let (z, m) = rest.split_at(32);
                let (ek, dk) = keygen_internal(p, d.try_into().ok()?, z.try_into().ok()?);
                let (mut c, key) = encaps_internal(p, &ek, m.try_into().ok()?).ok()?;
                let k1 = decaps_internal(p, &dk, &c).ok()?;
                c[5] ^= 1;
                let k2 = decaps_internal(p, &dk, &c).ok()?;
                out.extend([ek, dk.to_vec(), c, key.to_vec(), k1.to_vec(), k2.to_vec()]);
            }
        }
        Some(out)
    }

    /// ML-KEM key generation, encapsulation and decapsulation give the
    /// same bytes with the vector transforms and with the portable code
    /// (`force_portable_for_test`), and the vector path is the one taken
    /// when not forced off.
    fn smoke_pq_mlkem_simd_and_portable_identical() -> TestResult {
        let Some(simd) = mlkem_outputs() else {
            return TestResult::Fail("ML-KEM failed on the vector path");
        };
        if vector_cpu() && mlkem_selected() != Some(true) {
            return TestResult::Fail("ML-KEM vector transforms not selected");
        }
        crate::simd::force_portable_for_test(true);
        let portable = mlkem_outputs();
        crate::simd::force_portable_for_test(false);
        match portable {
            None => TestResult::Fail("ML-KEM failed on the portable path"),
            Some(p) if p != simd => TestResult::Fail("ML-KEM output depends on the back end"),
            Some(_) => TestResult::Pass,
        }
    }
    kernel_test_in!("crypto/pq", smoke_pq_mlkem_simd_and_portable_identical);

    /// Every ML-DSA output: key pairs and hedged signatures for each
    /// parameter set, each signature checked.
    fn mldsa_outputs() -> Option<Vec<Vec<u8>>> {
        use crate::mldsa::{keygen, sign, verify, ParamSet};
        let mut seed = 0x6473_615f_6964_0001u64;
        let mut out = Vec::new();
        for ps in [ParamSet::MlDsa44, ParamSet::MlDsa65, ParamSet::MlDsa87] {
            let mut r = [0u8; 96];
            for b in r.iter_mut() {
                *b = splitmix(&mut seed) as u8;
            }
            let (xi, rest) = r.split_at(32);
            let (rnd, msg) = rest.split_at(32);
            let kp = keygen(ps, xi.try_into().ok()?);
            let sig = sign(ps, &kp.private_key, msg, b"pqsimd", rnd.try_into().ok()?).ok()?;
            verify(ps, &kp.public_key, msg, b"pqsimd", &sig).ok()?;
            out.extend([kp.public_key.clone(), kp.private_key.to_vec(), sig]);
        }
        Some(out)
    }

    /// ML-DSA key generation and signing give the same bytes with the
    /// vector transforms installed and with the portable code.
    fn smoke_pq_mldsa_simd_and_portable_identical() -> TestResult {
        match install_mldsa() {
            Some(false) => return TestResult::Fail("ML-DSA vector transforms failed self-test"),
            None if vector_cpu() => {
                return TestResult::Fail("ML-DSA vector transforms not installed")
            }
            _ => {}
        }
        let Some(simd) = mldsa_outputs() else {
            return TestResult::Fail("ML-DSA failed on the vector path");
        };
        crate::simd::force_portable_for_test(true);
        let portable = mldsa_outputs();
        crate::simd::force_portable_for_test(false);
        match portable {
            None => TestResult::Fail("ML-DSA failed on the portable path"),
            Some(p) if p != simd => TestResult::Fail("ML-DSA output depends on the back end"),
            Some(_) => TestResult::Pass,
        }
    }
    kernel_test_in!("crypto/pq", smoke_pq_mldsa_simd_and_portable_identical);
}

#[cfg(test)]
mod host_tests {
    use super::*;

    /// Full ML-KEM and ML-DSA runs give the same bytes with the vector
    /// transforms on and off (one test: the switch is global).
    #[test]
    fn schemes_identical_with_vector_paths_on_and_off() {
        use crate::mldsa::{keygen, sign, ParamSet};
        use crate::mlkem::{encaps_internal, keygen_internal, ML_KEM_1024, ML_KEM_512, ML_KEM_768};
        if install_mldsa() == Some(false) {
            panic!("ML-DSA vector transforms failed their self-test");
        }
        let run = || {
            let mut out = alloc::vec::Vec::new();
            for (n, p) in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024]
                .into_iter()
                .enumerate()
            {
                let (ek, dk) = keygen_internal(p, &[n as u8; 32], &[7; 32]);
                let (c, k) = encaps_internal(p, &ek, &[9; 32]).unwrap();
                out.extend([ek, dk.to_vec(), c, k.to_vec()]);
            }
            for (n, ps) in [ParamSet::MlDsa44, ParamSet::MlDsa65, ParamSet::MlDsa87]
                .into_iter()
                .enumerate()
            {
                let kp = keygen(ps, &[n as u8 + 1; 32]);
                let sig = sign(ps, &kp.private_key, b"message", b"", &[3; 32]).unwrap();
                out.extend([kp.public_key.clone(), kp.private_key.to_vec(), sig]);
            }
            out
        };
        let simd = run();
        if vector_cpu() {
            assert_eq!(
                mlkem_selected(),
                Some(true),
                "ML-KEM vector path not selected"
            );
        }
        TEST_PORTABLE.store(true, Ordering::Relaxed);
        let portable = run();
        TEST_PORTABLE.store(false, Ordering::Relaxed);
        assert!(simd == portable, "output depends on the back end");
    }
}
