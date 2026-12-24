// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM).
// Linux kernel credits: see LICENSES.md.

//! ML-KEM's `T_q` arithmetic with AVX2 (FIPS 203 §4.3: Algorithms 9–12).
//!
//! Sixteen 16-bit coefficients per `ymm` register, a polynomial in 16
//! registers. Products are Montgomery multiplications with `R = 2^16`
//! (Seiler, "Faster AVX2 optimized NTT multiplication for Ring-LWE
//! lattice cryptography", IACR ePrint 2018/039, §3): for a constant `c`
//! the tables hold `c·R mod q` and its product with `q⁻¹ mod 2^16`, so
//!
//! ```text
//! t = mullo(a, c·R·q⁻¹)   h = mulhi(a, c·R)   r = h − mulhi(t, q)
//! ```
//!
//! gives `r ≡ a·c (mod q)` with `|r| ≤ q` whenever `|a·c·R mod q| < q·2^15`.
//! Coefficients are not reduced between layers: seven forward layers
//! grow canonical inputs to below `8q < 2^15`. The inverse reduces after
//! its third and sixth layers. Both end with a Barrett reduction to the
//! canonical `[0, q)` the portable code (and so the boundary) uses, which
//! makes every output bit-identical to the portable functions'.
//!
//! The layers with `len ≥ 16` pair whole registers. For `len = 8, 4, 2`
//! two registers `A`, `B` (32 coefficients) are reshuffled so that each
//! butterfly again pairs lanes of two registers:
//!
//! - `VPERM2I128` 0x20 / 0x31: `[A₀₋₇ B₀₋₇]`, `[A₈₋₁₅ B₈₋₁₅]` (`len = 8`);
//! - `VPUNPCKLQDQ` / `VPUNPCKHQDQ`: 4-coefficient groups (`len = 4`);
//! - `VPSLLQ`/`VPSRLQ` 32 with `VPBLENDD` 0xAA: pairs (`len = 2`).
//!
//! Each step is its own inverse, so the same steps run backwards undo it.
//! The ζ vectors for those layers are laid out to match at compile time.
//!
//! `basemul_acc` (Algorithms 11 and 12) keeps the coefficient pairs
//! `(a₀, a₁)` in adjacent lanes and swaps lanes with `VPSHUFB` for the
//! cross products; the `R⁻¹` its Montgomery products leave is removed by
//! one more multiplication by `R² mod q`.
//!
//! Written from FIPS 203, the paper above and the Intel SDM's
//! instruction descriptions. No other implementation was consulted; the
//! ζ and γ tables are computed here.
//!
//! Everything here runs inside a [`crate::simd::section_wide`] on a CPU
//! with AVX2. No branch or address depends on a coefficient.

/// The ML-KEM modulus.
const Q: u32 = 3329;
/// `R mod q`, `R = 2^16`.
const R_MOD_Q: u32 = (1 << 16) % Q;

const fn pow_mod(x: u32, mut e: u32) -> u32 {
    let mut b = x % Q;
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

/// `BitRev₇(i)` (FIPS 203 §2.3).
const fn bitrev7(i: usize) -> u32 {
    (i as u8).reverse_bits() as u32 >> 1
}

/// `ζ^BitRev₇(i)`, `ζ = 17` (FIPS 203 Appendix A).
const fn zeta(i: usize) -> u32 {
    pow_mod(17, bitrev7(i))
}

/// `ζ^(2·BitRev₇(i)+1)` (Algorithm 11).
const fn gamma(i: usize) -> u32 {
    pow_mod(17, 2 * bitrev7(i) + 1)
}

/// `q⁻¹ mod 2^16` by Newton iteration.
const QINV: u16 = {
    let mut x: u16 = Q as u16;
    let mut i = 0;
    while i < 4 {
        x = x.wrapping_mul(2u16.wrapping_sub((Q as u16).wrapping_mul(x)));
        i += 1;
    }
    x
};

/// The multiplier pair for "times `c`": `c·R mod q` and `c·R·q⁻¹ mod 2^16`.
const fn mont(c: u32) -> (i16, i16) {
    let m = (c % Q) * R_MOD_Q % Q;
    (m as i16, (m as u16).wrapping_mul(QINV) as i16)
}

/// Vector constants, one 32-byte row each (offsets used by the asm).
#[repr(C, align(32))]
struct Consts {
    /// +0: `q`.
    q: [i16; 16],
    /// +32: `⌈2^26 / q⌉` = 20159, the Barrett multiplier.
    v: [i16; 16],
    /// +64: `q⁻¹ mod 2^16`.
    qinv: [i16; 16],
    /// +96: `VPSHUFB` mask swapping the two words of every dword.
    swap: [u8; 32],
    /// +128, +160: "times `R`" (undoes one `R⁻¹`; the first row is
    /// `R² mod q`).
    rr: [i16; 16],
    rrq: [i16; 16],
    /// +192, +224: "times `128⁻¹`" (Algorithm 10's final scaling).
    inv: [i16; 16],
    invq: [i16; 16],
}

static C: Consts = {
    let rr = mont(R_MOD_Q);
    let inv = mont(pow_mod(128, Q - 2));
    let mut swap = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        swap[i] = ((i % 16) ^ 2) as u8;
        i += 1;
    }
    Consts {
        q: [Q as i16; 16],
        v: [(1u32 << 26).div_ceil(Q) as i16; 16],
        qinv: [QINV as i16; 16],
        swap,
        rr: [rr.0; 16],
        rrq: [rr.1; 16],
        inv: [inv.0; 16],
        invq: [inv.1; 16],
    }
};

/// Broadcast multipliers for the whole-register layers: `ZM[i]`, `ZMQ[i]`
/// is "times `ζ^BitRev₇(i)`".
#[repr(C, align(32))]
struct Scalars {
    zm: [i16; 128],
    zmq: [i16; 128],
}

static Z: Scalars = {
    let mut s = Scalars {
        zm: [0; 128],
        zmq: [0; 128],
    };
    let mut i = 0;
    while i < 128 {
        let (m, mq) = mont(zeta(i));
        s.zm[i] = m;
        s.zmq[i] = mq;
        i += 1;
    }
    s
};

/// Per register pair `m` (coefficients `32m..32m+32`), the ζ vectors of
/// the three in-pair layers, six rows: `[len8, len8·q⁻¹, len4, len4·q⁻¹,
/// len2, len2·q⁻¹]` (forward) or `[len2, …, len4, …, len8, …]` (inverse),
/// in the shuffled lane order of the module docs.
#[repr(C, align(32))]
struct PairZetas([[[i16; 16]; 6]; 8]);

/// Lane `l` of the layer whose ζ indices start at `base` (16, 32, 64 for
/// `len = 8, 4, 2`), `w` lanes per ζ: forward uses
/// `base + (16/w)·m + l/w`, inverse `2·base − 1 − (16/w)·m − l/w`.
const fn pair_zetas(inverse: bool) -> PairZetas {
    let mut t = [[[0i16; 16]; 6]; 8];
    let mut m = 0;
    while m < 8 {
        let mut k = 0;
        while k < 3 {
            // Forward rows: len 8, 4, 2; inverse rows: len 2, 4, 8.
            let (base, w) = if inverse {
                [(64, 2), (32, 4), (16, 8)][k]
            } else {
                [(16, 8), (32, 4), (64, 2)][k]
            };
            let mut l = 0;
            while l < 16 {
                let i = if inverse {
                    2 * base - 1 - (16 / w) * m - l / w
                } else {
                    base + (16 / w) * m + l / w
                };
                let (zm, zq) = mont(zeta(i));
                t[m][2 * k][l] = zm;
                t[m][2 * k + 1][l] = zq;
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

/// Per register `v` (pairs `8v..8v+8`): "times `γ`" in the even lanes,
/// zero in the odd ones; rows `[γ·R, γ·R·q⁻¹]`.
#[repr(C, align(32))]
struct Gammas([[[i16; 16]; 2]; 16]);

static GAM: Gammas = {
    let mut t = [[[0i16; 16]; 2]; 16];
    let mut v = 0;
    while v < 16 {
        let mut k = 0;
        while k < 8 {
            let (gm, gq) = mont(gamma(8 * v + k));
            t[v][0][2 * k] = gm;
            t[v][1][2 * k] = gq;
            k += 1;
        }
        v += 1;
    }
    Gammas(t)
};

/// `ymm{r} = ymm{a} · c` for the multiplier pair `$zm`, `$zq` (register
/// or memory operands); scratch `ymm{t}`; `ymm15` holds `q`.
#[rustfmt::skip]
macro_rules! fqmul {
    ($r:literal, $a:literal, $zm:literal, $zq:literal, $t:literal) => {
        concat!(
            "vpmullw ymm", $t, ", ymm", $a, ", ", $zq, "\n",
            "vpmulhw ymm", $r, ", ymm", $a, ", ", $zm, "\n",
            "vpmulhw ymm", $t, ", ymm", $t, ", ymm15\n",
            "vpsubw ymm", $r, ", ymm", $r, ", ymm", $t, "\n",
        )
    };
}

/// Cooley–Tukey butterfly (Algorithm 9): `y ← x − ζy`, `x ← x + ζy`.
/// Scratch `ymm4`, `ymm5`.
#[rustfmt::skip]
macro_rules! ct {
    ($x:literal, $y:literal, $zm:literal, $zq:literal) => {
        concat!(
            fqmul!(4, $y, $zm, $zq, 5),
            "vpsubw ymm", $y, ", ymm", $x, ", ymm4\n",
            "vpaddw ymm", $x, ", ymm", $x, ", ymm4\n",
        )
    };
}

/// Gentleman–Sande butterfly (Algorithm 10): `x ← x + y`,
/// `y ← ζ(y − x)`. Scratch `ymm4`, `ymm5`.
#[rustfmt::skip]
macro_rules! gs {
    ($x:literal, $y:literal, $zm:literal, $zq:literal) => {
        concat!(
            "vpsubw ymm4, ymm", $y, ", ymm", $x, "\n",
            "vpaddw ymm", $x, ", ymm", $x, ", ymm", $y, "\n",
            fqmul!($y, 4, $zm, $zq, 5),
        )
    };
}

/// `ymm{x} mod q` into `[0, q)` for any 16-bit `x`: Barrett with
/// `⌊x·20159 / 2^26⌋` (which is `⌊x/q⌋`, or one more for a negative
/// multiple of `q`), then one masked subtraction (`VPMINUW` picks
/// `x − q` exactly when it did not wrap). `ymm14` holds 20159, `ymm15`
/// holds `q`; scratch `ymm{t}`.
#[rustfmt::skip]
macro_rules! canon {
    ($x:literal, $t:literal) => {
        concat!(
            "vpmulhw ymm", $t, ", ymm", $x, ", ymm14\n",
            "vpsraw ymm", $t, ", ymm", $t, ", 10\n",
            "vpmullw ymm", $t, ", ymm", $t, ", ymm15\n",
            "vpsubw ymm", $x, ", ymm", $x, ", ymm", $t, "\n",
            "vpsubw ymm", $t, ", ymm", $x, ", ymm15\n",
            "vpminuw ymm", $x, ", ymm", $x, ", ymm", $t, "\n",
        )
    };
}

/// `(ymm{a}, ymm{b}) → (ymm{x}, ymm{y})`, 128-bit halves (`len = 8`).
#[rustfmt::skip]
macro_rules! s8 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "vperm2i128 ymm", $x, ", ymm", $a, ", ymm", $b, ", 0x20\n",
            "vperm2i128 ymm", $y, ", ymm", $a, ", ymm", $b, ", 0x31\n",
        )
    };
}

/// 64-bit groups (`len = 4`).
#[rustfmt::skip]
macro_rules! s4 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "vpunpcklqdq ymm", $x, ", ymm", $a, ", ymm", $b, "\n",
            "vpunpckhqdq ymm", $y, ", ymm", $a, ", ymm", $b, "\n",
        )
    };
}

/// 32-bit groups (`len = 2`); scratch `ymm4`.
#[rustfmt::skip]
macro_rules! s2 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "vpsllq ymm4, ymm", $b, ", 32\n",
            "vpblendd ymm", $x, ", ymm", $a, ", ymm4, 0xAA\n",
            "vpsrlq ymm4, ymm", $a, ", 32\n",
            "vpblendd ymm", $y, ", ymm4, ymm", $b, ", 0xAA\n",
        )
    };
}

/// `n` Cooley–Tukey (`inverse` false) or Gentleman–Sande butterflies
/// between the registers at `a` and `b`, advancing both, with "times
/// `ζ^BitRev₇(i)`".
///
/// # Safety
/// AVX2 section; `a` and `b` each name `32·n` writable bytes.
#[inline(always)]
unsafe fn run(a: *mut u8, b: *mut u8, n: usize, i: usize, inverse: bool) {
    let zm = &raw const Z.zm[i];
    let zq = &raw const Z.zmq[i];
    macro_rules! body {
        ($($bf:tt)*) => {
            // SAFETY: the caller's contract; `zm`, `zq` and `C` are
            // readable statics. ymm0–ymm5, ymm12, ymm13, ymm15 are
            // declared clobbered; `dec` writes the flags.
            unsafe {
                core::arch::asm!(
                    "vmovdqa ymm15, ymmword ptr [{c}]",
                    "vpbroadcastw ymm13, word ptr [{zm}]",
                    "vpbroadcastw ymm12, word ptr [{zq}]",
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
                    zm = in(reg) zm,
                    zq = in(reg) zq,
                    out("xmm0") _, out("xmm1") _, out("xmm4") _, out("xmm5") _,
                    out("xmm12") _, out("xmm13") _, out("xmm15") _,
                    options(nostack),
                );
            }
        };
    }
    if inverse {
        body!(gs!(0, 1, "ymm13", "ymm12"));
    } else {
        body!(ct!(0, 1, "ymm13", "ymm12"));
    }
}

/// Reduce `n` registers at `p` to `[0, q)`.
///
/// # Safety
/// AVX2 section; `p` names `32·n` writable bytes.
unsafe fn canon_run(p: *mut u8, n: usize) {
    // SAFETY: the caller's contract. ymm0, ymm4, ymm14, ymm15 are
    // declared clobbered; `dec` writes the flags.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm15, ymmword ptr [{c}]",
            "vmovdqa ymm14, ymmword ptr [{c} + 32]",
            "2:",
            "vmovdqu ymm0, ymmword ptr [{p}]",
            canon!(0, 4),
            "vmovdqu ymmword ptr [{p}], ymm0",
            "add {p}, 32",
            "dec {n}",
            "jnz 2b",
            p = inout(reg) p => _,
            n = inout(reg) n => _,
            c = in(reg) &raw const C,
            out("xmm0") _, out("xmm4") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
}

/// Forward layers `len = 8, 4, 2` on the register pair at `p` with the
/// rows `z`, then reduce to `[0, q)`.
///
/// # Safety
/// AVX2 section; `p` names 64 writable bytes.
unsafe fn fwd_pair(p: *mut u8, z: &[[i16; 16]; 6]) {
    // SAFETY: the caller's contract; `z` is six readable rows. ymm0–ymm5,
    // ymm14, ymm15 are declared clobbered.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm15, ymmword ptr [{c}]",
            "vmovdqa ymm14, ymmword ptr [{c} + 32]",
            "vmovdqu ymm0, ymmword ptr [{p}]",
            "vmovdqu ymm1, ymmword ptr [{p} + 32]",
            s8!(0, 1, 2, 3),
            ct!(2, 3, "ymmword ptr [{z}]", "ymmword ptr [{z} + 32]"),
            s4!(2, 3, 0, 1),
            ct!(0, 1, "ymmword ptr [{z} + 64]", "ymmword ptr [{z} + 96]"),
            s2!(0, 1, 2, 3),
            ct!(2, 3, "ymmword ptr [{z} + 128]", "ymmword ptr [{z} + 160]"),
            s2!(2, 3, 0, 1),
            s4!(0, 1, 2, 3),
            s8!(2, 3, 0, 1),
            canon!(0, 4),
            canon!(1, 4),
            "vmovdqu ymmword ptr [{p}], ymm0",
            "vmovdqu ymmword ptr [{p} + 32], ymm1",
            p = in(reg) p,
            z = in(reg) z.as_ptr(),
            c = in(reg) &raw const C,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm14") _, out("xmm15") _,
            options(nostack, preserves_flags),
        );
    }
}

/// Inverse layers `len = 2, 4, 8` on the register pair at `p` with the
/// rows `z`, then reduce to `[0, q)`.
///
/// # Safety
/// AVX2 section; `p` names 64 writable bytes.
unsafe fn inv_pair(p: *mut u8, z: &[[i16; 16]; 6]) {
    // SAFETY: as for `fwd_pair`.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm15, ymmword ptr [{c}]",
            "vmovdqa ymm14, ymmword ptr [{c} + 32]",
            "vmovdqu ymm0, ymmword ptr [{p}]",
            "vmovdqu ymm1, ymmword ptr [{p} + 32]",
            s8!(0, 1, 2, 3),
            s4!(2, 3, 0, 1),
            s2!(0, 1, 2, 3),
            gs!(2, 3, "ymmword ptr [{z}]", "ymmword ptr [{z} + 32]"),
            s2!(2, 3, 0, 1),
            gs!(0, 1, "ymmword ptr [{z} + 64]", "ymmword ptr [{z} + 96]"),
            s4!(0, 1, 2, 3),
            gs!(2, 3, "ymmword ptr [{z} + 128]", "ymmword ptr [{z} + 160]"),
            s8!(2, 3, 0, 1),
            canon!(0, 4),
            canon!(1, 4),
            "vmovdqu ymmword ptr [{p}], ymm0",
            "vmovdqu ymmword ptr [{p} + 32], ymm1",
            p = in(reg) p,
            z = in(reg) z.as_ptr(),
            c = in(reg) &raw const C,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm14") _, out("xmm15") _,
            options(nostack, preserves_flags),
        );
    }
}

/// Algorithm 9, `NTT(f)`, in place; canonical in, canonical out.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on a CPU with AVX2.
pub(crate) unsafe fn ntt(f: &mut [u16; 256]) {
    let p = f.as_mut_ptr().cast::<u8>();
    // Coefficient `c` is at byte `2c`; a register is 32 bytes. Each
    // pointer below stays inside `f`.
    // SAFETY: the caller's contract; every run stays inside `f`'s 512
    // bytes (the largest end is 512g + 256 + 32·n ≤ 512).
    unsafe {
        run(p, p.add(256), 8, 1, false);
        for g in 0..2 {
            run(p.add(256 * g), p.add(256 * g + 128), 4, 2 + g, false);
        }
        for g in 0..4 {
            run(p.add(128 * g), p.add(128 * g + 64), 2, 4 + g, false);
        }
        for m in 0..8 {
            run(p.add(64 * m), p.add(64 * m + 32), 1, 8 + m, false);
        }
        for (m, z) in FWD.0.iter().enumerate() {
            fwd_pair(p.add(64 * m), z);
        }
    }
}

/// Algorithm 10, `NTT⁻¹(f̂)`, in place; canonical in, canonical out.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on a CPU with AVX2.
pub(crate) unsafe fn invntt(f: &mut [u16; 256]) {
    let p = f.as_mut_ptr().cast::<u8>();
    // SAFETY: the caller's contract; as in `ntt`, every access stays
    // inside `f`.
    unsafe {
        for (m, z) in INV.0.iter().enumerate() {
            inv_pair(p.add(64 * m), z);
        }
        // Sums grow below 2q, 4q, 8q over the next three layers.
        for m in 0..8 {
            run(p.add(64 * m), p.add(64 * m + 32), 1, 15 - m, true);
        }
        for g in 0..4 {
            run(p.add(128 * g), p.add(128 * g + 64), 2, 7 - g, true);
        }
        for g in 0..2 {
            run(p.add(256 * g), p.add(256 * g + 128), 4, 3 - g, true);
        }
        canon_run(p, 16);
        // Last layer, then "times 128⁻¹" and the final reduction.
        core::arch::asm!(
            "vmovdqa ymm15, ymmword ptr [{c}]",
            "vmovdqa ymm14, ymmword ptr [{c} + 32]",
            "vpbroadcastw ymm13, word ptr [{zm}]",
            "vpbroadcastw ymm12, word ptr [{zq}]",
            "2:",
            "vmovdqu ymm0, ymmword ptr [{a}]",
            "vmovdqu ymm1, ymmword ptr [{a} + 256]",
            gs!(0, 1, "ymm13", "ymm12"),
            fqmul!(0, 0, "ymmword ptr [{c} + 192]", "ymmword ptr [{c} + 224]", 5),
            fqmul!(1, 1, "ymmword ptr [{c} + 192]", "ymmword ptr [{c} + 224]", 5),
            canon!(0, 4),
            canon!(1, 4),
            "vmovdqu ymmword ptr [{a}], ymm0",
            "vmovdqu ymmword ptr [{a} + 256], ymm1",
            "add {a}, 32",
            "dec {n}",
            "jnz 2b",
            a = inout(reg) p => _,
            n = inout(reg) 8usize => _,
            c = in(reg) &raw const C,
            zm = in(reg) &raw const Z.zm[1],
            zq = in(reg) &raw const Z.zmq[1],
            out("xmm0") _, out("xmm1") _, out("xmm4") _, out("xmm5") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
}

/// `acc ← acc + f̂ ×_{T_q} ĝ` (Algorithms 11 and 12); all canonical.
///
/// Per register (eight coefficient pairs), with `X/R` for Montgomery
/// products: `P = f·g/R` lane-wise gives `a₀b₀/R`, `a₁b₁/R`; `f·swap(g)/R`
/// gives `a₀b₁/R`, `a₁b₀/R`; `swap(P)·γ` in the even lanes adds
/// `a₁b₁γ/R`. Blending the even lanes of the first sum with the odd
/// lanes of the second and multiplying by `R²` leaves `c₀, c₁` in
/// `[−q, q]`.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on a CPU with AVX2.
pub(crate) unsafe fn basemul_acc(acc: &mut [u16; 256], f: &[u16; 256], g: &[u16; 256]) {
    // SAFETY: the caller's contract; the loop reads and writes 16
    // registers of each array and 16 two-row entries of `GAM`. ymm0–ymm5,
    // ymm13, ymm15 are declared clobbered; `dec` writes the flags.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm15, ymmword ptr [{c}]",
            "vmovdqa ymm13, ymmword ptr [{c} + 96]",
            "2:",
            "vmovdqu ymm0, ymmword ptr [{f}]",
            "vmovdqu ymm1, ymmword ptr [{g}]",
            // ymm3 = f·g/R.
            "vpmullw ymm2, ymm0, ymm1",
            "vpmullw ymm2, ymm2, ymmword ptr [{c} + 64]",
            "vpmulhw ymm3, ymm0, ymm1",
            "vpmulhw ymm2, ymm2, ymm15",
            "vpsubw ymm3, ymm3, ymm2",
            // ymm4 = f·swap(g)/R.
            "vpshufb ymm1, ymm1, ymm13",
            "vpmullw ymm2, ymm0, ymm1",
            "vpmullw ymm2, ymm2, ymmword ptr [{c} + 64]",
            "vpmulhw ymm4, ymm0, ymm1",
            "vpmulhw ymm2, ymm2, ymm15",
            "vpsubw ymm4, ymm4, ymm2",
            // Even lanes: (a₀b₀ + a₁b₁γ)/R.
            "vpshufb ymm5, ymm3, ymm13",
            fqmul!(5, 5, "ymmword ptr [{gm}]", "ymmword ptr [{gm} + 32]", 2),
            "vpaddw ymm3, ymm3, ymm5",
            // Odd lanes: (a₀b₁ + a₁b₀)/R.
            "vpshufb ymm5, ymm4, ymm13",
            "vpaddw ymm4, ymm4, ymm5",
            "vpblendw ymm3, ymm3, ymm4, 0xAA",
            fqmul!(3, 3, "ymmword ptr [{c} + 128]", "ymmword ptr [{c} + 160]", 2),
            // [−q, q] → [0, q), then acc + c mod q.
            "vpaddw ymm2, ymm3, ymm15",
            "vpminuw ymm3, ymm3, ymm2",
            "vpsubw ymm2, ymm3, ymm15",
            "vpminuw ymm3, ymm3, ymm2",
            "vpaddw ymm3, ymm3, ymmword ptr [{acc}]",
            "vpsubw ymm2, ymm3, ymm15",
            "vpminuw ymm3, ymm3, ymm2",
            "vmovdqu ymmword ptr [{acc}], ymm3",
            "add {f}, 32",
            "add {g}, 32",
            "add {acc}, 32",
            "add {gm}, 64",
            "dec {n}",
            "jnz 2b",
            f = inout(reg) f.as_ptr() => _,
            g = inout(reg) g.as_ptr() => _,
            acc = inout(reg) acc.as_mut_ptr() => _,
            gm = inout(reg) GAM.0.as_ptr() => _,
            n = inout(reg) 16usize => _,
            c = in(reg) &raw const C,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm13") _, out("xmm15") _,
            options(nostack),
        );
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::arch::pqref::{mlkem, Rng};

    fn avx2() -> bool {
        crate::simd::caps().avx2
    }

    #[test]
    fn constants() {
        assert_eq!(u32::from(QINV) * Q % (1 << 16), 1);
        assert_eq!(R_MOD_Q, 2285);
        assert_eq!(zeta(1), 1729);
        assert_eq!(gamma(0), 17);
        assert_eq!(C.v[0], 20159);
        for i in 0..128 {
            assert_eq!(
                (zeta(i), gamma(i)),
                (mlkem::zeta(i), mlkem::gamma(i)),
                "i = {i}"
            );
        }
    }

    #[test]
    fn canon_is_exact_for_every_i16() {
        if !avx2() {
            return;
        }
        let mut all: alloc::vec::Vec<i16> = (i16::MIN..=i16::MAX).collect();
        crate::simd::section_wide(false, || {
            // SAFETY: AVX2 checked; 65536 values are 4096 registers.
            unsafe { canon_run(all.as_mut_ptr().cast(), all.len() / 16) }
        });
        for (x, got) in (i16::MIN..=i16::MAX).zip(all) {
            assert_eq!(i32::from(got), i32::from(x).rem_euclid(Q as i32), "x = {x}");
        }
    }

    #[test]
    fn ntt_invntt_basemul_match_reference() {
        if !avx2() {
            return;
        }
        let mut rng = Rng(11);
        for f in rng.mlkem_inputs(300) {
            let (g, acc) = (rng.mlkem_poly(), rng.mlkem_poly());
            let (mut n, mut i, mut b) = (f, f, acc);
            // SAFETY: AVX2 checked; inside a section.
            crate::simd::section_wide(false, || unsafe {
                ntt(&mut n);
                invntt(&mut i);
                basemul_acc(&mut b, &f, &g);
            });
            let (mut wn, mut wi, mut wb) = (f, f, acc);
            mlkem::ntt(&mut wn);
            mlkem::invntt(&mut wi);
            mlkem::basemul_acc(&mut wb, &f, &g);
            assert_eq!(n, wn, "ntt");
            assert_eq!(i, wi, "invntt");
            assert_eq!(b, wb, "basemul_acc");
        }
    }
}
