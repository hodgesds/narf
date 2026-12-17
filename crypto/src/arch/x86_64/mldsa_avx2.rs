// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM, and only
// portable ML-DSA in lib/crypto/mldsa.c).
// Linux kernel credits: see LICENSES.md.

//! ML-DSA's NTT, inverse NTT and pointwise product with AVX2 (FIPS 204
//! Algorithms 41, 42 and 45).
//!
//! Eight 32-bit coefficients per `ymm` register, a polynomial in 32.
//! Montgomery reduction with `R = 2^32` is computed exactly as the
//! portable `montgomery_reduce(z·a)`: for a constant `z` the tables hold
//! `z` and `z·q⁻¹ mod 2^32`, and on the even dwords
//!
//! ```text
//! P = VPMULDQ(a, z)          // z·a, 64-bit
//! T = VPMULDQ(a, z·q⁻¹)      // low half is t = (z·a mod 2^32)·q⁻¹
//! P − VPMULDQ(T, q)          // z·a − t·q; its high half is the result
//! ```
//!
//! and the same on the odd dwords after `VMOVSHDUP`; `VPBLENDD` merges
//! the two halves. The butterflies, their order of additions and the
//! final `reduce32` / scaling are those of the portable code, so every
//! output is bit-identical to it, not just equal mod `q`.
//!
//! Layers with `len ≥ 8` pair whole registers. For `len = 4, 2, 1` two
//! registers `A`, `B` are rearranged so each butterfly again pairs lanes
//! of two registers (`VPERM2I128`; `VPUNPCKLQDQ`/`VPUNPCKHQDQ`;
//! `VPSLLQ`/`VPSRLQ` 32 with `VPBLENDD`); each step is its own inverse.
//! The ζ rows for those layers, with the odd lanes' values copied to
//! even positions for the second `VPMULDQ`, are laid out at compile time.
//!
//! Written from FIPS 204 and the Intel SDM's instruction descriptions;
//! the register-pair shuffles are those of `mlkem_avx2` at 32-bit
//! granularity (after Seiler, "Faster AVX2 optimized NTT multiplication
//! for Ring-LWE lattice cryptography", IACR ePrint 2018/039). No other
//! implementation was consulted; the ζ tables are computed here.
//!
//! Everything here runs inside a [`crate::simd::section_wide`] on a CPU
//! with AVX2. No branch or address depends on a coefficient.

/// The ML-DSA modulus `2^23 − 2^13 + 1`.
const Q: i64 = 8_380_417;
/// `2^32 mod q`.
const MONT: i64 = (1i64 << 32) % Q;

/// `q⁻¹ mod 2^32` by Newton iteration.
const QINV: u32 = {
    let q = Q as u32;
    let mut x = q;
    let mut i = 0;
    while i < 5 {
        x = x.wrapping_mul(2u32.wrapping_sub(q.wrapping_mul(x)));
        i += 1;
    }
    x
};

const fn pow_mod(b: i64, mut e: i64) -> i64 {
    let mut b = b % Q;
    let mut r = 1;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q;
        }
        b = b * b % Q;
        e >>= 1;
    }
    r
}

/// `x mod q` centred into `(−q/2, q/2]`.
const fn centre(x: i64) -> i32 {
    let x = x.rem_euclid(Q);
    if x > Q / 2 {
        (x - Q) as i32
    } else {
        x as i32
    }
}

/// FIPS 204 §7.5 `zetas[k] = ζ^brv₈(k)`, `ζ = 1753`, in Montgomery form
/// and centred: the portable table.
const fn zeta(k: usize) -> i32 {
    centre(pow_mod(1753, (k as u8).reverse_bits() as i64) * MONT)
}

/// The pair "Montgomery-multiply by `z`": `z` and `z·q⁻¹ mod 2^32`.
const fn mul_pair(z: i32) -> (i32, i32) {
    (z, (z as u32).wrapping_mul(QINV) as i32)
}

/// Vector constants, one 32-byte row each (offsets used by the asm).
#[repr(C, align(32))]
struct Consts {
    /// +0: `q`.
    q: [i32; 8],
    /// +32: `q⁻¹ mod 2^32`.
    qinv: [i32; 8],
    /// +64: `2^22`, `reduce32`'s rounding constant.
    half: [i32; 8],
    /// +96, +128: the inverse NTT's final factor `256⁻¹·2^64 mod q`.
    f: [i32; 8],
    fq: [i32; 8],
}

static C: Consts = {
    let f = mul_pair(centre(pow_mod(256, Q - 2) * MONT % Q * MONT));
    Consts {
        q: [Q as i32; 8],
        qinv: [QINV as i32; 8],
        half: [1 << 22; 8],
        f: [f.0; 8],
        fq: [f.1; 8],
    }
};

/// Broadcast pairs for the whole-register layers: `Z.z[k]`, `Z.zq[k]`
/// for the forward transform, their negations for the inverse.
#[repr(C, align(32))]
struct Scalars {
    z: [i32; 256],
    zq: [i32; 256],
    nz: [i32; 256],
    nzq: [i32; 256],
}

static Z: Scalars = {
    let mut s = Scalars {
        z: [0; 256],
        zq: [0; 256],
        nz: [0; 256],
        nzq: [0; 256],
    };
    let mut k = 0;
    while k < 256 {
        let (z, zq) = mul_pair(zeta(k));
        let (nz, nzq) = mul_pair(-zeta(k));
        s.z[k] = z;
        s.zq[k] = zq;
        s.nz[k] = nz;
        s.nzq[k] = nzq;
        k += 1;
    }
    s
};

/// Per register pair `m` (coefficients `16m..16m+16`), three layers of
/// four rows: `[z, z·q⁻¹, z odd→even, z·q⁻¹ odd→even]`. Forward:
/// `len = 4, 2, 1`; inverse: `len = 1, 2, 4` with `−ζ`.
#[repr(C, align(32))]
struct PairZetas([[[i32; 8]; 12]; 16]);

/// Lane `l` of the layer whose ζ indices start at `base` (32, 64, 128
/// for `len = 4, 2, 1`), `w` lanes per ζ: forward `base + (8/w)·m + l/w`,
/// inverse `2·base − 1 − (8/w)·m − l/w`.
const fn pair_zetas(inverse: bool) -> PairZetas {
    let mut t = [[[0i32; 8]; 12]; 16];
    let mut m = 0;
    while m < 16 {
        let mut k = 0;
        while k < 3 {
            let (base, w) = if inverse {
                [(128, 1), (64, 2), (32, 4)][k]
            } else {
                [(32, 4), (64, 2), (128, 1)][k]
            };
            let mut l = 0;
            while l < 8 {
                let i = if inverse {
                    2 * base - 1 - (8 / w) * m - l / w
                } else {
                    base + (8 / w) * m + l / w
                };
                let z = if inverse { -zeta(i) } else { zeta(i) };
                let (z, zq) = mul_pair(z);
                t[m][4 * k][l] = z;
                t[m][4 * k + 1][l] = zq;
                // The odd lanes' values, in the even dword below them.
                if l % 2 == 1 {
                    t[m][4 * k + 2][l - 1] = z;
                    t[m][4 * k + 3][l - 1] = zq;
                }
                l += 1;
            }
            k += 1;
        }
        m += 1;
    }
    PairZetas(t)
}

static FWD: PairZetas = pair_zetas(false);
static INV: PairZetas = pair_zetas(true);

/// `ymm{r} = montgomery_reduce(z·ymm{a})` per dword, for `z` given as
/// even-lane / odd-lane operand pairs; scratch `ymm6`–`ymm9`; `ymm15`
/// holds `q`. `r` may equal `a`.
#[rustfmt::skip]
macro_rules! mont {
    ($r:literal, $a:literal, $z:literal, $zq:literal, $zo:literal, $zqo:literal) => {
        concat!(
            "vpmuldq ymm6, ymm", $a, ", ", $z, "\n",
            "vpmuldq ymm7, ymm", $a, ", ", $zq, "\n",
            "vpmuldq ymm7, ymm7, ymm15\n",
            "vpsubq ymm6, ymm6, ymm7\n",
            "vmovshdup ymm8, ymm", $a, "\n",
            "vpmuldq ymm9, ymm8, ", $zqo, "\n",
            "vpmuldq ymm8, ymm8, ", $zo, "\n",
            "vpmuldq ymm9, ymm9, ymm15\n",
            "vpsubq ymm8, ymm8, ymm9\n",
            "vmovshdup ymm6, ymm6\n",
            "vpblendd ymm", $r, ", ymm6, ymm8, 0xAA\n",
        )
    };
}

/// Algorithm 41's butterfly: `t = mont(ζ·y)`, `y ← x − t`, `x ← x + t`.
#[rustfmt::skip]
macro_rules! ct {
    ($x:literal, $y:literal, $z:literal, $zq:literal, $zo:literal, $zqo:literal) => {
        concat!(
            mont!(10, $y, $z, $zq, $zo, $zqo),
            "vpsubd ymm", $y, ", ymm", $x, ", ymm10\n",
            "vpaddd ymm", $x, ", ymm", $x, ", ymm10\n",
        )
    };
}

/// Algorithm 42's butterfly with `−ζ`: `x ← x + y`,
/// `y ← mont(−ζ·(x − y))`.
#[rustfmt::skip]
macro_rules! gs {
    ($x:literal, $y:literal, $z:literal, $zq:literal, $zo:literal, $zqo:literal) => {
        concat!(
            "vpsubd ymm10, ymm", $x, ", ymm", $y, "\n",
            "vpaddd ymm", $x, ", ymm", $x, ", ymm", $y, "\n",
            mont!($y, 10, $z, $zq, $zo, $zqo),
        )
    };
}

/// `reduce32`: `x − ⌊(x + 2^22) / 2^23⌋·q`; `ymm14` holds `2^22`.
#[rustfmt::skip]
macro_rules! reduce32 {
    ($x:literal) => {
        concat!(
            "vpaddd ymm4, ymm", $x, ", ymm14\n",
            "vpsrad ymm4, ymm4, 23\n",
            "vpmulld ymm4, ymm4, ymm15\n",
            "vpsubd ymm", $x, ", ymm", $x, ", ymm4\n",
        )
    };
}

/// 128-bit halves (`len = 4`).
#[rustfmt::skip]
macro_rules! s4 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "vperm2i128 ymm", $x, ", ymm", $a, ", ymm", $b, ", 0x20\n",
            "vperm2i128 ymm", $y, ", ymm", $a, ", ymm", $b, ", 0x31\n",
        )
    };
}

/// 64-bit groups (`len = 2`).
#[rustfmt::skip]
macro_rules! s2 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "vpunpcklqdq ymm", $x, ", ymm", $a, ", ymm", $b, "\n",
            "vpunpckhqdq ymm", $y, ", ymm", $a, ", ymm", $b, "\n",
        )
    };
}

/// Single dwords (`len = 1`); scratch `ymm4`.
#[rustfmt::skip]
macro_rules! s1 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "vpsllq ymm4, ymm", $b, ", 32\n",
            "vpblendd ymm", $x, ", ymm", $a, ", ymm4, 0xAA\n",
            "vpsrlq ymm4, ymm", $a, ", 32\n",
            "vpblendd ymm", $y, ", ymm4, ymm", $b, ", 0xAA\n",
        )
    };
}

/// The vector registers the blocks below write, declared clobbered.
macro_rules! asm_ymm {
    ($($t:tt)*) => {
        core::arch::asm!(
            $($t)*
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm6") _, out("xmm7") _, out("xmm8") _,
            out("xmm9") _, out("xmm10") _, out("xmm12") _, out("xmm13") _,
            out("xmm14") _, out("xmm15") _,
            options(nostack),
        )
    };
}

/// `n` butterflies between the registers at `a` and `b`, advancing both,
/// with `ζ[k]` (forward) or `−ζ[k]` (inverse).
///
/// # Safety
/// AVX2 section; `a` and `b` each name `32·n` writable bytes; `n ≥ 1`.
#[inline(always)]
unsafe fn run(a: *mut u8, b: *mut u8, n: usize, k: usize, inverse: bool) {
    let (z, zq) = if inverse {
        (&raw const Z.nz[k], &raw const Z.nzq[k])
    } else {
        (&raw const Z.z[k], &raw const Z.zq[k])
    };
    macro_rules! body {
        ($($bf:tt)*) => {
            // SAFETY: the caller's contract; `z`, `zq`, `C` are readable
            // statics. The written vector registers are declared
            // clobbered; `dec` writes the flags.
            unsafe {
                asm_ymm!(
                    "vmovdqa ymm15, ymmword ptr [{c}]",
                    "vpbroadcastd ymm13, dword ptr [{z}]",
                    "vpbroadcastd ymm12, dword ptr [{zq}]",
                    "2:",
                    "vmovdqu ymm0, ymmword ptr [{a}]",
                    "vmovdqu ymm1, ymmword ptr [{b}]",
                    $($bf)*,
                    "vmovdqu ymmword ptr [{a}], ymm0",
                    "vmovdqu ymmword ptr [{b}], ymm1",
                    "add {a}, 32",
                    "add {b}, 32",
                    "dec {n}",
                    "jnz 2b",
                    a = inout(reg) a => _,
                    b = inout(reg) b => _,
                    n = inout(reg) n => _,
                    c = in(reg) &raw const C,
                    z = in(reg) z,
                    zq = in(reg) zq,
                );
            }
        };
    }
    if inverse {
        body!(gs!(0, 1, "ymm13", "ymm12", "ymm13", "ymm12"));
    } else {
        body!(ct!(0, 1, "ymm13", "ymm12", "ymm13", "ymm12"));
    }
}

/// Algorithm 41, `NTT(w)`, then `reduce32`: the portable
/// `ntt_portable`, bit for bit.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on a CPU with AVX2.
pub(crate) unsafe fn ntt(a: &mut [i32; 256]) {
    let p = a.as_mut_ptr().cast::<u8>();
    // Coefficient `c` is at byte `4c`, a register is 32 bytes; a layer
    // of length `len` has blocks of `8·len` bytes whose halves pair up.
    // SAFETY: the caller's contract; every access stays inside `a`.
    unsafe {
        for (len, base) in [(128, 1), (64, 2), (32, 4), (16, 8), (8, 16)] {
            for g in 0..128 / len {
                let x = p.add(8 * len * g);
                run(x, x.add(4 * len), len / 8, base + g, false);
            }
        }
        for (m, z) in FWD.0.iter().enumerate() {
            asm_ymm!(
                "vmovdqa ymm15, ymmword ptr [{c}]",
                "vmovdqa ymm14, ymmword ptr [{c} + 64]",
                "vmovdqu ymm0, ymmword ptr [{p}]",
                "vmovdqu ymm1, ymmword ptr [{p} + 32]",
                s4!(0, 1, 2, 3),
                ct!(2, 3, "ymmword ptr [{z}]", "ymmword ptr [{z} + 32]",
                    "ymmword ptr [{z} + 64]", "ymmword ptr [{z} + 96]"),
                s2!(2, 3, 0, 1),
                ct!(0, 1, "ymmword ptr [{z} + 128]", "ymmword ptr [{z} + 160]",
                    "ymmword ptr [{z} + 192]", "ymmword ptr [{z} + 224]"),
                s1!(0, 1, 2, 3),
                ct!(2, 3, "ymmword ptr [{z} + 256]", "ymmword ptr [{z} + 288]",
                    "ymmword ptr [{z} + 320]", "ymmword ptr [{z} + 352]"),
                s1!(2, 3, 0, 1),
                s2!(0, 1, 2, 3),
                s4!(2, 3, 0, 1),
                reduce32!(0),
                reduce32!(1),
                "vmovdqu ymmword ptr [{p}], ymm0",
                "vmovdqu ymmword ptr [{p} + 32], ymm1",
                p = in(reg) p.add(64 * m),
                z = in(reg) z.as_ptr(),
                c = in(reg) &raw const C,
            );
        }
    }
}

/// Algorithm 42, `NTT⁻¹(ŵ)·2^32`: the portable `invntt_tomont_portable`,
/// bit for bit (inputs in `(−q, q)` keep every sum below `256q`).
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on a CPU with AVX2.
pub(crate) unsafe fn invntt_tomont(a: &mut [i32; 256]) {
    let p = a.as_mut_ptr().cast::<u8>();
    // SAFETY: the caller's contract; every access stays inside `a`.
    unsafe {
        for (m, z) in INV.0.iter().enumerate() {
            asm_ymm!(
                "vmovdqa ymm15, ymmword ptr [{c}]",
                "vmovdqu ymm0, ymmword ptr [{p}]",
                "vmovdqu ymm1, ymmword ptr [{p} + 32]",
                s4!(0, 1, 2, 3),
                s2!(2, 3, 0, 1),
                s1!(0, 1, 2, 3),
                gs!(2, 3, "ymmword ptr [{z}]", "ymmword ptr [{z} + 32]",
                    "ymmword ptr [{z} + 64]", "ymmword ptr [{z} + 96]"),
                s1!(2, 3, 0, 1),
                gs!(0, 1, "ymmword ptr [{z} + 128]", "ymmword ptr [{z} + 160]",
                    "ymmword ptr [{z} + 192]", "ymmword ptr [{z} + 224]"),
                s2!(0, 1, 2, 3),
                gs!(2, 3, "ymmword ptr [{z} + 256]", "ymmword ptr [{z} + 288]",
                    "ymmword ptr [{z} + 320]", "ymmword ptr [{z} + 352]"),
                s4!(2, 3, 0, 1),
                "vmovdqu ymmword ptr [{p}], ymm0",
                "vmovdqu ymmword ptr [{p} + 32], ymm1",
                p = in(reg) p.add(64 * m),
                z = in(reg) z.as_ptr(),
                c = in(reg) &raw const C,
            );
        }
        for (len, top) in [(8, 31), (16, 15), (32, 7), (64, 3)] {
            for g in 0..128 / len {
                let x = p.add(8 * len * g);
                run(x, x.add(4 * len), len / 8, top - g, true);
            }
        }
        // Last layer (`−ζ[1]`), then the final factor.
        asm_ymm!(
            "vmovdqa ymm15, ymmword ptr [{c}]",
            "vpbroadcastd ymm13, dword ptr [{z}]",
            "vpbroadcastd ymm12, dword ptr [{zq}]",
            "2:",
            "vmovdqu ymm0, ymmword ptr [{a}]",
            "vmovdqu ymm1, ymmword ptr [{a} + 512]",
            gs!(0, 1, "ymm13", "ymm12", "ymm13", "ymm12"),
            mont!(0, 0, "ymmword ptr [{c} + 96]", "ymmword ptr [{c} + 128]",
                  "ymmword ptr [{c} + 96]", "ymmword ptr [{c} + 128]"),
            mont!(1, 1, "ymmword ptr [{c} + 96]", "ymmword ptr [{c} + 128]",
                  "ymmword ptr [{c} + 96]", "ymmword ptr [{c} + 128]"),
            "vmovdqu ymmword ptr [{a}], ymm0",
            "vmovdqu ymmword ptr [{a} + 512], ymm1",
            "add {a}, 32",
            "dec {n}",
            "jnz 2b",
            a = inout(reg) p => _,
            n = inout(reg) 16usize => _,
            c = in(reg) &raw const C,
            z = in(reg) &raw const Z.nz[1],
            zq = in(reg) &raw const Z.nzq[1],
        );
    }
}

/// Algorithm 45, `out = a ∘ b · 2^-32`: the portable
/// `pointwise_montgomery_portable`, bit for bit.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on a CPU with AVX2.
pub(crate) unsafe fn pointwise_montgomery(out: &mut [i32; 256], a: &[i32; 256], b: &[i32; 256]) {
    // SAFETY: the caller's contract; the loop reads 32 registers of `a`
    // and `b` and writes 32 of `out`. Written vector registers are
    // declared clobbered; `dec` writes the flags.
    unsafe {
        asm_ymm!(
            "vmovdqa ymm15, ymmword ptr [{c}]",
            "vmovdqa ymm14, ymmword ptr [{c} + 32]",
            "2:",
            "vmovdqu ymm0, ymmword ptr [{a}]",
            "vmovdqu ymm1, ymmword ptr [{b}]",
            // Even dwords: P = a·b, t = lo(P)·q⁻¹, P − t·q.
            "vpmuldq ymm6, ymm0, ymm1",
            "vpmuldq ymm7, ymm6, ymm14",
            "vpmuldq ymm7, ymm7, ymm15",
            "vpsubq ymm6, ymm6, ymm7",
            // Odd dwords.
            "vmovshdup ymm2, ymm0",
            "vmovshdup ymm3, ymm1",
            "vpmuldq ymm8, ymm2, ymm3",
            "vpmuldq ymm9, ymm8, ymm14",
            "vpmuldq ymm9, ymm9, ymm15",
            "vpsubq ymm8, ymm8, ymm9",
            "vmovshdup ymm6, ymm6",
            "vpblendd ymm0, ymm6, ymm8, 0xAA",
            "vmovdqu ymmword ptr [{o}], ymm0",
            "add {a}, 32",
            "add {b}, 32",
            "add {o}, 32",
            "dec {n}",
            "jnz 2b",
            a = inout(reg) a.as_ptr() => _,
            b = inout(reg) b.as_ptr() => _,
            o = inout(reg) out.as_mut_ptr() => _,
            n = inout(reg) 32usize => _,
            c = in(reg) &raw const C,
        );
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::arch::pqref::{mldsa, Rng};

    #[test]
    fn constants() {
        assert_eq!((Q as u32).wrapping_mul(QINV), 1);
        assert_eq!(QINV, 58_728_449);
        // The first entries of FIPS 204 Appendix B's table, times 2^32
        // mod q and centred, and `256⁻¹·2^64 mod q`.
        assert_eq!(zeta(1), 25_847);
        assert_eq!(zeta(2), -2_608_894);
        assert_eq!(C.f[0], 41_978);
        for k in 0..256 {
            assert_eq!(zeta(k), mldsa::zeta(k), "zeta({k})");
        }
    }

    #[test]
    fn transforms_match_reference_bit_for_bit() {
        if !crate::simd::caps().avx2 {
            return;
        }
        let mut rng = Rng(5);
        for a in rng.mldsa_inputs(300) {
            let b = rng.mldsa_poly();
            let (mut n, mut i, mut p) = (a, a, [0i32; 256]);
            // SAFETY: AVX2 checked; inside a section.
            crate::simd::section_wide(false, || unsafe {
                ntt(&mut n);
                invntt_tomont(&mut i);
                pointwise_montgomery(&mut p, &a, &b);
            });
            let (mut wn, mut wi, mut wp) = (a, a, [0i32; 256]);
            mldsa::ntt(&mut wn);
            mldsa::invntt_tomont(&mut wi);
            mldsa::pointwise_montgomery(&mut wp, &a, &b);
            assert_eq!(n, wn, "ntt");
            assert_eq!(i, wi, "invntt_tomont");
            assert_eq!(p, wp, "pointwise_montgomery");
        }
    }
}
