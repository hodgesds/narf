// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux runs Keccak one state at a
// time: lib/crypto/sha3.c and its arm64 SHA3-extension glue
// lib/crypto/arm64/sha3.h; it has no multi-way permutation).
// Linux kernel credits: see LICENSES.md.

//! Four SHAKE sponges in lock step (FIPS 202).
//!
//! ML-KEM expands its matrix from `k²` independent SHAKE128 streams
//! (FIPS 203 Algorithm 7, `SampleNTT`) and ML-DSA its matrix and
//! secret / mask vectors from SHAKE128 and SHAKE256 streams (FIPS 204
//! `ExpandA`, `ExpandS`, `ExpandMask`). The streams are independent and
//! the same length, so four of them can run through one vectorised
//! permutation: lane `i` of the four states sits in one 256-bit vector
//! ([`State4`]), and every step mapping of FIPS 202 §3.2 is a lane-wise
//! operation on those vectors. The output of each stream is exactly the
//! output of [`crate::sha3::Shake128`] / [`crate::sha3::Shake256`] on the
//! same input.
//!
//! Back ends, chosen on CPU features and each checked against the
//! portable permutation once before first use:
//!
//! - x86_64 AVX2: the four states in `ymm` lanes
//!   (`crate::arch::x86_64::keccak4`), in a [`crate::simd::section_wide`].
//! - x86_64 AVX-512F/VL: the same layout with `VPROLQ` rotations and
//!   `VPTERNLOGQ` for θ's parity and χ.
//! - aarch64 NEON: two states per 128-bit register, the whole pair kept
//!   in `v0`–`v24` across the 24 rounds (`crate::arch::aarch64::keccak2`),
//!   run twice; with FEAT_SHA3 the rounds use `EOR3` / `RAX1` / `XAR` /
//!   `BCAX`.
//! - elsewhere, and under [`crate::simd::force_portable_for_test`], four
//!   calls of [`crate::sha3::keccak_f1600`].
//!
//! Inputs need not be the same length; equal lengths (the only case the
//! PQ schemes use) absorb through the vector permutation, unequal ones
//! absorb each sponge on its own and meet for the squeeze.

use crate::sha3::{keccak_f1600, keccak_f1600_portable, LANES};
use core::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

/// Four KECCAK-p[1600] states, interleaved lane by lane: `self.0[i][j]`
/// is lane `i` (indexed `x + 5y`, FIPS 202 §3.1.2) of state `j`, so lane
/// `i` of all four states is one 32-byte vector.
#[derive(Clone, PartialEq, Eq)]
#[repr(C, align(32))]
pub struct State4(pub [[u64; 4]; LANES]);

impl core::fmt::Debug for State4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("State4").finish_non_exhaustive()
    }
}

impl Default for State4 {
    fn default() -> Self {
        Self::new()
    }
}

impl State4 {
    /// The all-zero state.
    pub const fn new() -> Self {
        Self([[0; 4]; LANES])
    }

    /// Interleave four single states.
    pub fn from_states(a: [&[u64; LANES]; 4]) -> Self {
        let mut s = Self::new();
        for (i, lane) in s.0.iter_mut().enumerate() {
            for (j, st) in a.iter().enumerate() {
                lane[j] = st[i];
            }
        }
        s
    }

    /// State `j` on its own.
    pub fn state(&self, j: usize) -> [u64; LANES] {
        core::array::from_fn(|i| self.0[i][j])
    }

    fn set_state(&mut self, j: usize, a: &[u64; LANES]) {
        for (lane, &v) in self.0.iter_mut().zip(a.iter()) {
            lane[j] = v;
        }
    }
}

/// KECCAK-p[1600, 24] on each of the four states with
/// [`keccak_f1600_portable`]: the reference every back end is held to.
pub fn keccak_f1600_x4_portable(s: &mut State4) {
    for j in 0..4 {
        let mut a = s.state(j);
        keccak_f1600_portable(&mut a);
        s.set_state(j, &a);
        a.zeroize();
    }
}

/// KECCAK-p[1600, 24] on each of the four states, on the fastest
/// back end this CPU has.
pub fn keccak_f1600_x4(s: &mut State4) {
    run(backend(), |p| p.permute(s));
}

/// The implementations [`keccak_f1600_x4`] chooses between.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Backend {
    /// Four calls of [`keccak_f1600`].
    Scalar = 0,
    /// x86_64 AVX2, four states in `ymm` lanes.
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    Avx2 = 1,
    /// x86_64 AVX-512F/VL on `ymm`: `VPROLQ`, `VPTERNLOGQ`.
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    Avx512 = 2,
    /// aarch64 Advanced SIMD, two states per register, run twice.
    #[cfg(target_arch = "aarch64")]
    Neon = 3,
    /// aarch64 FEAT_SHA3 (`EOR3`, `RAX1`, `XAR`, `BCAX`), two states
    /// per register, run twice.
    #[cfg(target_arch = "aarch64")]
    Sha3 = 4,
}

impl Backend {
    /// Every vector back end this CPU can run, best first, whether or
    /// not it passed its self-test. Tests compare each against the
    /// portable permutation.
    #[allow(unused_mut)]
    pub(crate) fn candidates() -> impl Iterator<Item = Backend> {
        let mut v = [Backend::Scalar; 2];
        let mut n = 0;
        #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
        {
            let c = crate::simd::caps();
            if c.avx512 {
                v[n] = Backend::Avx512;
                n += 1;
            }
            if c.avx2 {
                v[n] = Backend::Avx2;
                n += 1;
            }
        }
        #[cfg(target_arch = "aarch64")]
        if !crate::simd::portable_forced() {
            if crate::arch::aarch64::keccak2::has_sha3() {
                v[n] = Backend::Sha3;
                n += 1;
            }
            v[n] = Backend::Neon;
            n += 1;
        }
        v.into_iter().take(n)
    }
}

/// Self-test results: bit `2b` set once back end `b` has been tested,
/// bit `2b + 1` if it passed.
static VERIFIED: AtomicU32 = AtomicU32::new(0);

/// Whether `b` computes the permutation correctly on this CPU, tested
/// once against [`keccak_f1600_x4_portable`].
fn verified(b: Backend) -> bool {
    let bit = 2 * b as u32;
    let v = VERIFIED.load(Ordering::Relaxed);
    if v & (1 << bit) != 0 {
        return v & (2 << bit) != 0;
    }
    let mut want = State4::new();
    let mut x = 0x0123_4567_89ab_cdefu64;
    for lane in want.0.iter_mut() {
        for w in lane.iter_mut() {
            // A 64-bit LCG (Knuth's MMIX constants): every lane differs.
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *w = x;
        }
    }
    let mut got = want.clone();
    keccak_f1600_x4_portable(&mut want);
    // Two permutations: the second runs on vector output.
    keccak_f1600_x4_portable(&mut want);
    let ran = run(b, |p| {
        p.permute(&mut got);
        p.permute(&mut got);
        p.0
    });
    let ok = ran == b && got == want;
    VERIFIED.fetch_or((1 << bit) | (u32::from(ok) << (bit + 1)), Ordering::Relaxed);
    ok
}

/// The best back end that passed its self-test.
pub(crate) fn backend() -> Backend {
    Backend::candidates()
        .find(|&b| verified(b))
        .unwrap_or(Backend::Scalar)
}

/// Permission to run one back end's permutation: made only by [`run`],
/// inside whatever SIMD section that back end needs.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Perm(Backend);

impl Perm {
    /// KECCAK-p[1600, 24] on the four states.
    pub(crate) fn permute(self, s: &mut State4) {
        match self.0 {
            Backend::Scalar => {
                for j in 0..4 {
                    let mut a = s.state(j);
                    keccak_f1600(&mut a);
                    s.set_state(j, &a);
                    a.zeroize();
                }
            }
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            // SAFETY: `run` makes a `Perm(Avx2)` only inside a wide
            // section, and only `candidates` names `Avx2`, after `caps`
            // reported AVX2.
            Backend::Avx2 => unsafe { crate::arch::x86_64::keccak4::permute_avx2(s) },
            #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
            // SAFETY: as above, with an AVX-512 section after `caps`
            // reported AVX-512F/VL/BW.
            Backend::Avx512 => unsafe { crate::arch::x86_64::keccak4::permute_avx512(s) },
            #[cfg(target_arch = "aarch64")]
            Backend::Neon => crate::arch::aarch64::keccak2::permute_x4_neon(s),
            #[cfg(target_arch = "aarch64")]
            // SAFETY: only `candidates` names `Sha3`, after the probe
            // reported FEAT_SHA3.
            Backend::Sha3 => unsafe { crate::arch::aarch64::keccak2::permute_x4_sha3(s) },
        }
    }
}

/// Run `f` with permission to use back end `b`. On x86 this enters one
/// wide SIMD section for the whole of `f`, so callers keep `f` short (a
/// few permutations). If the section cannot be entered `f` runs with the
/// scalar back end instead; `f` has not run before that.
pub(crate) fn run<R>(b: Backend, mut f: impl FnMut(Perm) -> R) -> R {
    match b {
        #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
        Backend::Avx2 | Backend::Avx512 => {
            match crate::simd::section_wide(b == Backend::Avx512, || f(Perm(b))) {
                Some(r) => r,
                None => f(Perm(Backend::Scalar)),
            }
        }
        _ => f(Perm(b)),
    }
}

/// Permutations per SIMD section when absorbing or squeezing many
/// blocks: about 10 µs with interrupts masked on x86.
const BLOCKS_PER_SECTION: usize = 8;

#[inline]
fn load64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Four KECCAK[c] sponges (FIPS 202 §4) with `pad10*1` and a domain
/// suffix, absorbed once and then squeezed in lock step.
#[derive(Clone)]
struct Keccak4 {
    s: State4,
    rate: usize,
    /// Bytes of the current output block already read; `rate` when the
    /// next read needs a permutation first.
    pos: usize,
}

impl Drop for Keccak4 {
    fn drop(&mut self) {
        self.s.0.zeroize();
    }
}

impl Keccak4 {
    /// Absorb `inputs[j]` into sponge `j` and pad; ready to squeeze.
    fn absorb_once(rate: usize, ds: u8, inputs: [&[u8]; 4]) -> Self {
        let mut s = State4::new();
        let len = inputs[0].len();
        if inputs.iter().all(|i| i.len() == len) {
            let blocks = len / rate;
            let mut done = 0;
            while done < blocks {
                let n = core::cmp::min(BLOCKS_PER_SECTION, blocks - done);
                run(backend(), |p| {
                    for k in done..done + n {
                        for (j, inp) in inputs.iter().enumerate() {
                            let blk = &inp[k * rate..(k + 1) * rate];
                            for (i, w) in blk.chunks_exact(8).enumerate() {
                                s.0[i][j] ^= load64(w);
                            }
                        }
                        p.permute(&mut s);
                    }
                });
                done += n;
            }
            let tail = blocks * rate;
            for (j, inp) in inputs.iter().enumerate() {
                for (k, &b) in inp[tail..].iter().enumerate() {
                    s.0[k / 8][j] ^= u64::from(b) << (8 * (k % 8));
                }
                let t = len - tail;
                s.0[t / 8][j] ^= u64::from(ds) << (8 * (t % 8));
                s.0[(rate - 1) / 8][j] ^= 0x80u64 << (8 * ((rate - 1) % 8));
            }
            keccak_f1600_x4(&mut s);
        } else {
            // Different lengths need different numbers of permutations:
            // run each sponge on its own up to the first output block.
            for (j, inp) in inputs.iter().enumerate() {
                let mut k = crate::sha3::Keccak::new(rate, ds);
                k.absorb(inp);
                let mut a = k.padded_state();
                s.set_state(j, &a);
                a.zeroize();
            }
        }
        Self { s, rate, pos: 0 }
    }

    /// Copy up to the rest of the current block into `out[j][at..n]`;
    /// returns the number of bytes copied to each.
    fn copy_out(&mut self, out: &mut [&mut [u8]; 4], at: usize, n: usize) -> usize {
        let take = core::cmp::min(self.rate - self.pos, n - at);
        for (j, o) in out.iter_mut().enumerate() {
            let dst = &mut o[at..at + take];
            let mut i = self.pos;
            let mut d = 0;
            // Leading bytes up to a lane boundary, whole lanes, the tail.
            while d < take && i % 8 != 0 {
                dst[d] = (self.s.0[i / 8][j] >> (8 * (i % 8))) as u8;
                i += 1;
                d += 1;
            }
            while take - d >= 8 {
                dst[d..d + 8].copy_from_slice(&self.s.0[i / 8][j].to_le_bytes());
                i += 8;
                d += 8;
            }
            while d < take {
                dst[d] = (self.s.0[i / 8][j] >> (8 * (i % 8))) as u8;
                i += 1;
                d += 1;
            }
        }
        self.pos += take;
        take
    }

    /// The next `out[0].len()` bytes of each stream.
    fn squeeze(&mut self, mut out: [&mut [u8]; 4]) {
        let n = out[0].len();
        assert!(
            out.iter().all(|o| o.len() == n),
            "Keccak4::squeeze: unequal output lengths"
        );
        let mut done = self.copy_out(&mut out, 0, n);
        while done < n {
            run(backend(), |p| {
                let mut k = 0;
                while done < n && k < BLOCKS_PER_SECTION {
                    p.permute(&mut self.s);
                    self.pos = 0;
                    done += self.copy_out(&mut out, done, n);
                    k += 1;
                }
            });
        }
    }
}

macro_rules! shake_x4 {
    ($(#[$doc:meta])* $name:ident, $one:ident, $rate:expr, $single:literal) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(Keccak4);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// Rate (block size) in bytes.
            pub const RATE: usize = $rate;

            /// Absorb `inputs[j]` into stream `j` and switch to squeezing.
            pub fn new(inputs: [&[u8]; 4]) -> Self {
                Self(Keccak4::absorb_once($rate, 0x1F, inputs))
            }

            /// The next `out[0].len()` bytes of each stream, continuing
            #[doc = concat!("where the last call stopped, as [`crate::sha3::", $single, "`]'s")]
            /// [`crate::sha3::ShakeXof::squeeze`] does. Reading whole
            /// blocks ([`Self::RATE`] bytes) at a time is fastest.
            ///
            /// # Panics
            /// If the four slices are not the same length.
            pub fn squeeze(&mut self, out: [&mut [u8]; 4]) {
                self.0.squeeze(out);
            }
        }

        /// One-shot: fill `out[j]` with the XOF output of `inputs[j]`.
        /// The outputs may differ in length.
        pub fn $one(inputs: [&[u8]; 4], out: [&mut [u8]; 4]) {
            let n = out.iter().map(|o| o.len()).max().unwrap_or(0);
            let mut x = $name::new(inputs);
            let mut outs = out;
            let mut blk = [[0u8; $rate]; 4];
            let mut at = 0;
            while at < n {
                let c = core::cmp::min($rate, n - at);
                let [b0, b1, b2, b3] = &mut blk;
                x.squeeze([&mut b0[..c], &mut b1[..c], &mut b2[..c], &mut b3[..c]]);
                for (o, b) in outs.iter_mut().zip(blk.iter()) {
                    if o.len() > at {
                        let m = core::cmp::min(c, o.len() - at);
                        o[at..at + m].copy_from_slice(&b[..m]);
                    }
                }
                at += c;
            }
            blk.zeroize();
        }
    };
}

shake_x4!(
    /// Four SHAKE128 streams (FIPS 202 §6.2) in lock step.
    Shake128x4,
    shake128x4,
    168,
    "Shake128"
);
shake_x4!(
    /// Four SHAKE256 streams (FIPS 202 §6.2) in lock step.
    Shake256x4,
    shake256x4,
    136,
    "Shake256"
);

#[cfg(feature = "kernel")]
mod kernel_tests {
    use super::*;
    use crate::sha3::{shake128, shake256};
    use alloc::vec;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// SplitMix64: deterministic test inputs.
    fn next(x: &mut u64) -> u64 {
        *x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn mismatch(b: Backend) -> &'static str {
        match b {
            Backend::Scalar => "x4 Keccak: scalar back end differs from portable",
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2 => "x4 Keccak: AVX2 differs from portable",
            #[cfg(target_arch = "x86_64")]
            Backend::Avx512 => "x4 Keccak: AVX-512 differs from portable",
            #[cfg(target_arch = "aarch64")]
            Backend::Neon => "x4 Keccak: NEON differs from portable",
            #[cfg(target_arch = "aarch64")]
            Backend::Sha3 => "x4 Keccak: FEAT_SHA3 differs from portable",
        }
    }

    /// Every vector permutation this CPU runs, on 128 pseudorandom
    /// states each, equals four portable permutations.
    fn smoke_pq_keccak_x4_backends_match_portable() -> TestResult {
        let mut seed = 0x5eed_0001u64;
        for b in Backend::candidates().chain([Backend::Scalar]) {
            for _ in 0..128 {
                let mut want = State4::new();
                for lane in want.0.iter_mut() {
                    for w in lane.iter_mut() {
                        *w = next(&mut seed);
                    }
                }
                let mut got = want.clone();
                keccak_f1600_x4_portable(&mut want);
                let ran = run(b, |p| {
                    p.permute(&mut got);
                    p.0
                });
                if ran != b {
                    return TestResult::Fail("x4 Keccak: SIMD section refused");
                }
                if got != want {
                    return TestResult::Fail(mismatch(b));
                }
            }
            if !verified(b) {
                return TestResult::Fail("x4 Keccak back end failed its self-test");
            }
        }
        let best = Backend::candidates().next().unwrap_or(Backend::Scalar);
        if backend() != best {
            return TestResult::Fail("x4 Keccak did not select the best back end");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/pq", smoke_pq_keccak_x4_backends_match_portable);

    fn run_x4(ins: &[Vec<u8>], olen: usize, wide: bool) -> Vec<Vec<u8>> {
        let mut o = vec![vec![0u8; olen]; 4];
        if let [a, b, c, d] = &mut o[..] {
            let i = [&ins[0][..], &ins[1][..], &ins[2][..], &ins[3][..]];
            if wide {
                shake256x4(i, [a, b, c, d]);
            } else {
                shake128x4(i, [a, b, c, d]);
            }
        }
        o
    }

    /// Four lock-step SHAKE128 / SHAKE256 streams equal the single
    /// streams, over input lengths either side of the rates and outputs
    /// of several blocks.
    fn smoke_pq_shake_x4_matches_single_streams() -> TestResult {
        let mut seed = 0x5eed_0002u64;
        for &len in &[0usize, 34, 66, 135, 136, 168, 169, 500] {
            let ins: Vec<Vec<u8>> = (0..4)
                .map(|_| (0..len).map(|_| next(&mut seed) as u8).collect())
                .collect();
            for &olen in &[1usize, 168, 504, 1000] {
                for wide in [false, true] {
                    let got = run_x4(&ins, olen, wide);
                    for (inp, g) in ins.iter().zip(got.iter()) {
                        let mut w = vec![0u8; olen];
                        if wide {
                            shake256(inp, &mut w);
                        } else {
                            shake128(inp, &mut w);
                        }
                        if *g != w {
                            return TestResult::Fail("x4 SHAKE stream differs from single SHAKE");
                        }
                    }
                }
            }
        }
        // Unequal input lengths take the per-sponge absorb.
        let ins: Vec<Vec<u8>> = [3usize, 34, 200, 0]
            .iter()
            .map(|&n| (0..n).map(|_| next(&mut seed) as u8).collect())
            .collect();
        let got = run_x4(&ins, 700, false);
        for (inp, g) in ins.iter().zip(got.iter()) {
            let mut w = vec![0u8; 700];
            shake128(inp, &mut w);
            if *g != w {
                return TestResult::Fail("x4 SHAKE128 differs on unequal input lengths");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/pq", smoke_pq_shake_x4_matches_single_streams);

    /// The same streams with the SIMD paths forced off.
    fn smoke_pq_shake_x4_forced_portable_identical() -> TestResult {
        let mut seed = 0x5eed_0003u64;
        let ins: Vec<Vec<u8>> = (0..4)
            .map(|_| (0..66).map(|_| next(&mut seed) as u8).collect())
            .collect();
        let simd = (run_x4(&ins, 840, false), run_x4(&ins, 680, true));
        crate::simd::force_portable_for_test(true);
        let forced = backend();
        let portable = (run_x4(&ins, 840, false), run_x4(&ins, 680, true));
        crate::simd::force_portable_for_test(false);
        if forced != Backend::Scalar {
            return TestResult::Fail("force_portable_for_test left a vector Keccak selected");
        }
        if simd != portable {
            return TestResult::Fail("x4 SHAKE output depends on the back end");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/pq", smoke_pq_shake_x4_forced_portable_identical);
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::sha3::{shake128, shake256};
    use alloc::vec;
    use alloc::vec::Vec;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // SplitMix64.
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn state(&mut self) -> State4 {
            let mut s = State4::new();
            for lane in s.0.iter_mut() {
                for w in lane.iter_mut() {
                    *w = self.next();
                }
            }
            s
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    /// Also the only host test that sets the global force-portable
    /// flag, so nothing else sees it mid-run.
    #[test]
    fn every_backend_matches_portable() {
        let mut rng = Rng(1);
        let all: Vec<Backend> = Backend::candidates().collect();
        if crate::accel::Features::probe().avx2 {
            assert!(all.contains(&Backend::Avx2));
        }
        for b in all.iter().copied().chain([Backend::Scalar]) {
            for _ in 0..200 {
                let mut want = rng.state();
                let mut got = want.clone();
                keccak_f1600_x4_portable(&mut want);
                let ran = run(b, |p| {
                    p.permute(&mut got);
                    p.0
                });
                assert_eq!(ran, b);
                assert!(got == want, "{b:?} differs from the portable permutation");
            }
            assert!(verified(b), "{b:?} failed its self-test");
        }
        assert_eq!(backend(), all.first().copied().unwrap_or(Backend::Scalar));

        let ins: Vec<Vec<u8>> = (0..4).map(|_| rng.bytes(34)).collect();
        let mut a = vec![vec![0u8; 840]; 4];
        let mut b = a.clone();
        {
            let [p, q, r, s] = &mut a[..] else {
                unreachable!()
            };
            shake128x4([&ins[0], &ins[1], &ins[2], &ins[3]], [p, q, r, s]);
        }
        crate::simd::force_portable_for_test(true);
        let forced = backend();
        {
            let [p, q, r, s] = &mut b[..] else {
                unreachable!()
            };
            shake128x4([&ins[0], &ins[1], &ins[2], &ins[3]], [p, q, r, s]);
        }
        crate::simd::force_portable_for_test(false);
        assert_eq!(forced, Backend::Scalar);
        assert_eq!(a, b);
    }

    #[test]
    fn shake_x4_matches_single_streams() {
        let mut rng = Rng(2);
        for &len in &[
            0usize, 1, 33, 34, 66, 135, 136, 137, 167, 168, 169, 400, 2000,
        ] {
            let ins: Vec<Vec<u8>> = (0..4).map(|_| rng.bytes(len)).collect();
            for &olen in &[0usize, 1, 32, 136, 168, 504, 840, 1000, 3000] {
                let mut o128 = vec![vec![0u8; olen]; 4];
                let mut o256 = vec![vec![0u8; olen]; 4];
                {
                    let [a, b, c, d] = &mut o128[..] else {
                        unreachable!()
                    };
                    shake128x4([&ins[0], &ins[1], &ins[2], &ins[3]], [a, b, c, d]);
                    let [a, b, c, d] = &mut o256[..] else {
                        unreachable!()
                    };
                    shake256x4([&ins[0], &ins[1], &ins[2], &ins[3]], [a, b, c, d]);
                }
                for j in 0..4 {
                    let mut w = vec![0u8; olen];
                    shake128(&ins[j], &mut w);
                    assert_eq!(o128[j], w, "shake128x4 len {len} out {olen} stream {j}");
                    shake256(&ins[j], &mut w);
                    assert_eq!(o256[j], w, "shake256x4 len {len} out {olen} stream {j}");
                }
            }
        }
    }

    #[test]
    fn unequal_lengths_and_incremental_squeeze() {
        let mut rng = Rng(3);
        let ins: Vec<Vec<u8>> = [0usize, 34, 168, 500]
            .iter()
            .map(|&n| rng.bytes(n))
            .collect();
        let mut x = Shake128x4::new([&ins[0], &ins[1], &ins[2], &ins[3]]);
        let mut got = vec![Vec::new(); 4];
        for &step in &[1usize, 7, 168, 3, 336, 200, 0, 1000] {
            let mut bufs = vec![vec![0u8; step]; 4];
            {
                let [a, b, c, d] = &mut bufs[..] else {
                    unreachable!()
                };
                x.squeeze([a, b, c, d]);
            }
            for j in 0..4 {
                got[j].extend_from_slice(&bufs[j]);
            }
        }
        for j in 0..4 {
            let mut w = vec![0u8; got[j].len()];
            shake128(&ins[j], &mut w);
            assert_eq!(got[j], w, "stream {j}");
        }
        // Different output lengths in the one-shot.
        let mut o = [vec![0u8; 5], vec![0u8; 200], vec![0u8; 0], vec![0u8; 777]];
        {
            let [a, b, c, d] = &mut o;
            shake256x4([&ins[3], &ins[2], &ins[1], &ins[0]], [a, b, c, d]);
        }
        for (j, k) in [3usize, 2, 1, 0].into_iter().enumerate() {
            let mut w = vec![0u8; o[j].len()];
            shake256(&ins[k], &mut w);
            assert_eq!(o[j], w, "one-shot stream {j}");
        }
    }
}
