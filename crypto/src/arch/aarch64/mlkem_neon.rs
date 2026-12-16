// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM).
// Linux kernel credits: see LICENSES.md.

//! ML-KEM's `T_q` arithmetic with Advanced SIMD (FIPS 203 §4.3:
//! Algorithms 9–12).
//!
//! Eight 16-bit coefficients per `v` register, a polynomial in 32.
//! Multiplication by a constant `c` is Barrett multiplication (Becker,
//! Hwang, Kannwischer, Yang, Yang, "Neon NTT: Faster Dilithium, Kyber,
//! and Saber on Cortex-A72 and Apple M1", TCHES 2022(1), §3): with
//! `c′ = round(c·2^15 / q)`,
//!
//! ```text
//! t = SQRDMULH(a, c′)        // round(a·c′ / 2^15) ≈ a·c / q
//! r = MUL(a, c) − t·q        // MLS; exact, since |r| < q < 2^15
//! ```
//!
//! for any 16-bit `a`. The forward transform leaves sums unreduced (seven
//! layers grow canonical inputs below `8q`); the inverse reduces after
//! its second and fifth layers. Both end with a Barrett reduction to the
//! canonical `[0, q)` of the portable code, so outputs are bit-identical.
//!
//! Layers with `len ≥ 8` pair whole registers. For `len = 4` and `2` two
//! registers `A`, `B` are rearranged so each butterfly again pairs lanes
//! of two registers: `ZIP1`/`ZIP2` on 64-bit elements give
//! `[A₀₋₃ B₀₋₃]`, `[A₄₋₇ B₄₋₇]`, then `TRN1`/`TRN2` on 32-bit elements
//! pair `(c₀c₁, c₂c₃)` groups. Both steps are their own inverses.
//!
//! `basemul_acc` (Algorithms 11 and 12) splits pairs `(a₀, a₁)` with
//! `UZP1`/`UZP2`, forms `a₀b₀ + a₁·(b₁γ)` and `a₀b₁ + a₁b₀` as 32-bit
//! sums (`SMULL`, `SMLAL`), Montgomery-reduces them (`R = 2^16`) and
//! multiplies the `R⁻¹` away.
//!
//! Written from FIPS 203, the paper above and the Arm ARM's instruction
//! descriptions. No other implementation was consulted; the ζ and γ
//! tables are computed here.
//!
//! NEON needs no section on aarch64 (see [`crate::arch`]); every asm
//! block declares the vector registers it writes. No branch or address
//! depends on a coefficient.

/// The ML-KEM modulus.
const Q: u32 = 3329;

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

/// `ζ^BitRev₇(i)`, `ζ = 17` (FIPS 203 Appendix A).
const fn zeta(i: usize) -> u32 {
    pow_mod(17, (i as u8).reverse_bits() as u32 >> 1)
}

/// `ζ^(2·BitRev₇(i)+1)` (Algorithm 11).
const fn gamma(i: usize) -> u32 {
    pow_mod(17, 2 * ((i as u8).reverse_bits() as u32 >> 1) + 1)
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

/// The Barrett pair for "times `c`": `c mod q` and `round(c·2^15 / q)`.
const fn bar(c: u32) -> (i16, i16) {
    let c = c % Q;
    (c as i16, ((c * (1 << 15) + Q / 2) / Q) as i16)
}

/// Vector constants, one 16-byte row each (offsets used by the asm).
#[repr(C, align(16))]
struct Consts {
    /// +0: `q`.
    q: [i16; 8],
    /// +16: `⌈2^26 / q⌉` = 20159, the Barrett reduction multiplier.
    v: [i16; 8],
    /// +32: `q⁻¹ mod 2^16`.
    qinv: [i16; 8],
    /// +48, +64: "times `R mod q`" (undoes a Montgomery `R⁻¹`).
    r: [i16; 8],
    rb: [i16; 8],
    /// +80, +96: "times `128⁻¹`" (Algorithm 10's final scaling).
    inv: [i16; 8],
    invb: [i16; 8],
}

static C: Consts = {
    let r = bar((1 << 16) % Q);
    let inv = bar(pow_mod(128, Q - 2));
    Consts {
        q: [Q as i16; 8],
        v: [(1u32 << 26).div_ceil(Q) as i16; 8],
        qinv: [QINV as i16; 8],
        r: [r.0; 8],
        rb: [r.1; 8],
        inv: [inv.0; 8],
        invb: [inv.1; 8],
    }
};

/// Broadcast pairs for the whole-register layers: "times
/// `ζ^BitRev₇(i)`" is `ZB.z[i]`, `ZB.b[i]`.
#[repr(C, align(16))]
struct Scalars {
    z: [i16; 128],
    b: [i16; 128],
}

static ZB: Scalars = {
    let mut s = Scalars {
        z: [0; 128],
        b: [0; 128],
    };
    let mut i = 0;
    while i < 128 {
        let (z, b) = bar(zeta(i));
        s.z[i] = z;
        s.b[i] = b;
        i += 1;
    }
    s
};

/// Per register pair `m` (coefficients `16m..16m+16`), the ζ rows of the
/// two in-pair layers: `[len4, len4′, len2, len2′]` forward, `[len2,
/// len2′, len4, len4′]` inverse, in the rearranged lane order.
#[repr(C, align(16))]
struct PairZetas([[[i16; 8]; 4]; 16]);

/// Lane `l` of the layer whose ζ indices start at `base` (32, 64 for
/// `len = 4, 2`), `w` lanes per ζ: forward `base + (8/w)·m + l/w`,
/// inverse `2·base − 1 − (8/w)·m − l/w`.
const fn pair_zetas(inverse: bool) -> PairZetas {
    let mut t = [[[0i16; 8]; 4]; 16];
    let mut m = 0;
    while m < 16 {
        let mut k = 0;
        while k < 2 {
            let (base, w) = if inverse {
                [(64, 2), (32, 4)][k]
            } else {
                [(32, 4), (64, 2)][k]
            };
            let mut l = 0;
            while l < 8 {
                let i = if inverse {
                    2 * base - 1 - (8 / w) * m - l / w
                } else {
                    base + (8 / w) * m + l / w
                };
                let (z, b) = bar(zeta(i));
                t[m][2 * k][l] = z;
                t[m][2 * k + 1][l] = b;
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

/// Per 16 coefficients `j` (pairs `8j..8j+8`): "times `γ`" rows.
#[repr(C, align(16))]
struct Gammas([[[i16; 8]; 2]; 16]);

static GAM: Gammas = {
    let mut t = [[[0i16; 8]; 2]; 16];
    let mut j = 0;
    while j < 16 {
        let mut k = 0;
        while k < 8 {
            let (g, b) = bar(gamma(8 * j + k));
            t[j][0][k] = g;
            t[j][1][k] = b;
            k += 1;
        }
        j += 1;
    }
    Gammas(t)
};

/// `v{r} = v{a} · c` for the Barrett pair in `v{c}`, `v{cb}`; scratch
/// `v{t}` (≠ `a`); `v31` holds `q`. `r` may equal `a`.
#[rustfmt::skip]
macro_rules! modmul {
    ($r:literal, $a:literal, $c:literal, $cb:literal, $t:literal) => {
        concat!(
            "sqrdmulh v", $t, ".8h, v", $a, ".8h, v", $cb, ".8h\n",
            "mul v", $r, ".8h, v", $a, ".8h, v", $c, ".8h\n",
            "mls v", $r, ".8h, v", $t, ".8h, v31.8h\n",
        )
    };
}

/// Cooley–Tukey butterfly (Algorithm 9): `y ← x − ζy`, `x ← x + ζy`.
/// Scratch `v28`, `v29`.
#[rustfmt::skip]
macro_rules! ct {
    ($x:literal, $y:literal, $c:literal, $cb:literal) => {
        concat!(
            modmul!(28, $y, $c, $cb, 29),
            "sub v", $y, ".8h, v", $x, ".8h, v28.8h\n",
            "add v", $x, ".8h, v", $x, ".8h, v28.8h\n",
        )
    };
}

/// Gentleman–Sande butterfly (Algorithm 10): `x ← x + y`,
/// `y ← ζ(y − x)`. Scratch `v28`, `v29`.
#[rustfmt::skip]
macro_rules! gs {
    ($x:literal, $y:literal, $c:literal, $cb:literal) => {
        concat!(
            "sub v28.8h, v", $y, ".8h, v", $x, ".8h\n",
            "add v", $x, ".8h, v", $x, ".8h, v", $y, ".8h\n",
            modmul!($y, 28, $c, $cb, 29),
        )
    };
}

/// `v{x} mod q` into `[0, q)` for any 16-bit `x`: `SQDMULH` by 20159
/// (`v30`) and a shift give `⌊x·20159 / 2^26⌋`, which is `⌊x/q⌋` or one
/// more for a negative multiple of `q`; `UMIN` with `x − q` finishes.
/// Scratch `v{t}`.
#[rustfmt::skip]
macro_rules! canon {
    ($x:literal, $t:literal) => {
        concat!(
            "sqdmulh v", $t, ".8h, v", $x, ".8h, v30.8h\n",
            "sshr v", $t, ".8h, v", $t, ".8h, #11\n",
            "mls v", $x, ".8h, v", $t, ".8h, v31.8h\n",
            "sub v", $t, ".8h, v", $x, ".8h, v31.8h\n",
            "umin v", $x, ".8h, v", $x, ".8h, v", $t, ".8h\n",
        )
    };
}

/// `(v{a}, v{b}) → (v{x}, v{y})` on 64-bit halves (`len = 4`).
#[rustfmt::skip]
macro_rules! s4 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "zip1 v", $x, ".2d, v", $a, ".2d, v", $b, ".2d\n",
            "zip2 v", $y, ".2d, v", $a, ".2d, v", $b, ".2d\n",
        )
    };
}

/// The same on 32-bit groups (`len = 2`).
#[rustfmt::skip]
macro_rules! s2 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "trn1 v", $x, ".4s, v", $a, ".4s, v", $b, ".4s\n",
            "trn2 v", $y, ".4s, v", $a, ".4s, v", $b, ".4s\n",
        )
    };
}

/// Every vector register, declared clobbered.
macro_rules! asm_all_v {
    ($($t:tt)*) => {
        core::arch::asm!(
            $($t)*
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        )
    };
}

/// `n` butterflies between the registers at `a` and `b`, advancing both:
/// Cooley–Tukey, or Gentleman–Sande when `inverse`, with "times
/// `ζ^BitRev₇(i)`".
///
/// # Safety
/// `a` and `b` each name `16·n` writable bytes; `n ≥ 1`.
#[inline(always)]
unsafe fn run(a: *mut u8, b: *mut u8, n: usize, i: usize, inverse: bool) {
    let z = &raw const ZB.z[i];
    let zb = &raw const ZB.b[i];
    macro_rules! body {
        ($($bf:tt)*) => {
            // SAFETY: the caller's contract; `z`, `zb`, `C` are readable
            // statics. Every vector register is declared clobbered and
            // `subs` writes the flags.
            unsafe {
                asm_all_v!(
                    "ldr q31, [{c}]",
                    "ld1r {{v26.8h}}, [{z}]",
                    "ld1r {{v27.8h}}, [{zb}]",
                    "2:",
                    "ldr q0, [{a}]",
                    "ldr q1, [{b}]",
                    $($bf)*,
                    "str q0, [{a}], #16",
                    "str q1, [{b}], #16",
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    a = inout(reg) a => _,
                    b = inout(reg) b => _,
                    n = inout(reg) n => _,
                    c = in(reg) &raw const C,
                    z = in(reg) z,
                    zb = in(reg) zb,
                );
            }
        };
    }
    if inverse {
        body!(gs!(0, 1, 26, 27));
    } else {
        body!(ct!(0, 1, 26, 27));
    }
}

/// Reduce `n` registers at `p` to `[0, q)`.
///
/// # Safety
/// `p` names `16·n` writable bytes; `n ≥ 1`.
unsafe fn canon_run(p: *mut u8, n: usize) {
    // SAFETY: the caller's contract; every vector register is declared
    // clobbered and `subs` writes the flags.
    unsafe {
        asm_all_v!(
            "ldr q31, [{c}]",
            "ldr q30, [{c}, #16]",
            "2:",
            "ldr q0, [{p}]",
            canon!(0, 4),
            "str q0, [{p}], #16",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            p = inout(reg) p => _,
            n = inout(reg) n => _,
            c = in(reg) &raw const C,
        );
    }
}

/// Forward layers `len = 4, 2` on the register pair at `p` with the rows
/// `z`, then reduce to `[0, q)`.
///
/// # Safety
/// `p` names 32 writable bytes.
unsafe fn fwd_pair(p: *mut u8, z: &[[i16; 8]; 4]) {
    // SAFETY: the caller's contract; `z` is four readable rows. Every
    // vector register is declared clobbered.
    unsafe {
        asm_all_v!(
            "ldr q31, [{c}]",
            "ldr q30, [{c}, #16]",
            "ldp q0, q1, [{p}]",
            "ldp q24, q25, [{z}]",
            "ldp q26, q27, [{z}, #32]",
            s4!(0, 1, 2, 3),
            ct!(2, 3, 24, 25),
            s2!(2, 3, 0, 1),
            ct!(0, 1, 26, 27),
            s2!(0, 1, 2, 3),
            s4!(2, 3, 0, 1),
            canon!(0, 4),
            canon!(1, 4),
            "stp q0, q1, [{p}]",
            p = in(reg) p,
            z = in(reg) z.as_ptr(),
            c = in(reg) &raw const C,
        );
    }
}

/// Inverse layers `len = 2, 4` on the register pair at `p` with the rows
/// `z`, then reduce to `[0, q)`.
///
/// # Safety
/// `p` names 32 writable bytes.
unsafe fn inv_pair(p: *mut u8, z: &[[i16; 8]; 4]) {
    // SAFETY: as for `fwd_pair`.
    unsafe {
        asm_all_v!(
            "ldr q31, [{c}]",
            "ldr q30, [{c}, #16]",
            "ldp q0, q1, [{p}]",
            "ldp q24, q25, [{z}]",
            "ldp q26, q27, [{z}, #32]",
            s4!(0, 1, 2, 3),
            s2!(2, 3, 0, 1),
            gs!(0, 1, 24, 25),
            s2!(0, 1, 2, 3),
            gs!(2, 3, 26, 27),
            s4!(2, 3, 0, 1),
            canon!(0, 4),
            canon!(1, 4),
            "stp q0, q1, [{p}]",
            p = in(reg) p,
            z = in(reg) z.as_ptr(),
            c = in(reg) &raw const C,
        );
    }
}

/// Algorithm 9, `NTT(f)`, in place; canonical in, canonical out.
pub(crate) fn ntt(f: &mut [u16; 256]) {
    let p = f.as_mut_ptr().cast::<u8>();
    // Coefficient `c` is at byte `2c`, a register is 16 bytes; a layer of
    // length `len` has blocks of `4·len` bytes whose halves pair up.
    // SAFETY: every run stays inside `f`'s 512 bytes.
    unsafe {
        for (len, base) in [(128, 1), (64, 2), (32, 4), (16, 8), (8, 16)] {
            for g in 0..128 / len {
                let a = p.add(4 * len * g);
                run(a, a.add(2 * len), len / 8, base + g, false);
            }
        }
        for (m, z) in FWD.0.iter().enumerate() {
            fwd_pair(p.add(32 * m), z);
        }
    }
}

/// Algorithm 10, `NTT⁻¹(f̂)`, in place; canonical in, canonical out.
pub(crate) fn invntt(f: &mut [u16; 256]) {
    let p = f.as_mut_ptr().cast::<u8>();
    // SAFETY: as in `ntt`, every access stays inside `f`.
    unsafe {
        for (m, z) in INV.0.iter().enumerate() {
            inv_pair(p.add(32 * m), z);
        }
        // Sums grow below 2q, 4q, 8q; reduce, then below 2q, 4q.
        for (len, top) in [(8, 31), (16, 15), (32, 7)] {
            for g in 0..128 / len {
                let a = p.add(4 * len * g);
                run(a, a.add(2 * len), len / 8, top - g, true);
            }
        }
        canon_run(p, 32);
        for g in 0..2 {
            let a = p.add(256 * g);
            run(a, a.add(128), 8, 3 - g, true);
        }
        // Last layer, "times 128⁻¹" and the final reduction.
        asm_all_v!(
            "ldr q31, [{c}]",
            "ldr q30, [{c}, #16]",
            "ldr q24, [{c}, #80]",
            "ldr q25, [{c}, #96]",
            "ld1r {{v26.8h}}, [{z}]",
            "ld1r {{v27.8h}}, [{zb}]",
            "2:",
            "ldr q0, [{a}]",
            "ldr q1, [{a}, #256]",
            gs!(0, 1, 26, 27),
            modmul!(0, 0, 24, 25, 4),
            modmul!(1, 1, 24, 25, 4),
            canon!(0, 4),
            canon!(1, 4),
            "str q1, [{a}, #256]",
            "str q0, [{a}], #16",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            a = inout(reg) p => _,
            n = inout(reg) 16usize => _,
            c = in(reg) &raw const C,
            z = in(reg) &raw const ZB.z[1],
            zb = in(reg) &raw const ZB.b[1],
        );
    }
}

/// `acc ← acc + f̂ ×_{T_q} ĝ` (Algorithms 11 and 12); all canonical.
pub(crate) fn basemul_acc(acc: &mut [u16; 256], f: &[u16; 256], g: &[u16; 256]) {
    // SAFETY: the loop reads 16 × 32 bytes of `f`, `g` and `GAM` and
    // reads and writes 16 × 32 bytes of `acc`. Every vector register is
    // declared clobbered and `subs` writes the flags.
    unsafe {
        asm_all_v!(
            "ldr q31, [{c}]",
            "ldr q30, [{c}, #32]",
            "ldr q29, [{c}, #48]",
            "ldr q28, [{c}, #64]",
            "2:",
            "ldp q0, q1, [{f}], #32",
            "ldp q2, q3, [{g}], #32",
            "ldp q26, q27, [{gm}], #32",
            "uzp1 v4.8h, v0.8h, v1.8h",
            "uzp2 v5.8h, v0.8h, v1.8h",
            "uzp1 v6.8h, v2.8h, v3.8h",
            "uzp2 v7.8h, v2.8h, v3.8h",
            // v8 = b₁γ in (−q, q).
            "sqrdmulh v9.8h, v7.8h, v27.8h",
            "mul v8.8h, v7.8h, v26.8h",
            "mls v8.8h, v9.8h, v31.8h",
            // c₀ = a₀b₀ + a₁·b₁γ, c₁ = a₀b₁ + a₁b₀, as 32-bit sums.
            "smull v10.4s, v4.4h, v6.4h",
            "smull2 v11.4s, v4.8h, v6.8h",
            "smlal v10.4s, v5.4h, v8.4h",
            "smlal2 v11.4s, v5.8h, v8.8h",
            "smull v12.4s, v4.4h, v7.4h",
            "smull2 v13.4s, v4.8h, v7.8h",
            "smlal v12.4s, v5.4h, v6.4h",
            "smlal2 v13.4s, v5.8h, v6.8h",
            // Montgomery: t = lo(c)·q⁻¹, (c − t·q) / 2^16 ≡ c·R⁻¹.
            "uzp1 v16.8h, v10.8h, v11.8h",
            "mul v16.8h, v16.8h, v30.8h",
            "smlsl v10.4s, v16.4h, v31.4h",
            "smlsl2 v11.4s, v16.8h, v31.8h",
            "uzp2 v14.8h, v10.8h, v11.8h",
            "uzp1 v16.8h, v12.8h, v13.8h",
            "mul v16.8h, v16.8h, v30.8h",
            "smlsl v12.4s, v16.4h, v31.4h",
            "smlsl2 v13.4s, v16.8h, v31.8h",
            "uzp2 v15.8h, v12.8h, v13.8h",
            // Times R: exact c₀, c₁ in (−q, q), then [0, q).
            "sqrdmulh v16.8h, v14.8h, v28.8h",
            "mul v14.8h, v14.8h, v29.8h",
            "mls v14.8h, v16.8h, v31.8h",
            "sqrdmulh v16.8h, v15.8h, v28.8h",
            "mul v15.8h, v15.8h, v29.8h",
            "mls v15.8h, v16.8h, v31.8h",
            "add v16.8h, v14.8h, v31.8h",
            "umin v14.8h, v14.8h, v16.8h",
            "add v16.8h, v15.8h, v31.8h",
            "umin v15.8h, v15.8h, v16.8h",
            // Re-interleave, add to acc mod q.
            "zip1 v0.8h, v14.8h, v15.8h",
            "zip2 v1.8h, v14.8h, v15.8h",
            "ldp q2, q3, [{acc}]",
            "add v0.8h, v0.8h, v2.8h",
            "sub v16.8h, v0.8h, v31.8h",
            "umin v0.8h, v0.8h, v16.8h",
            "add v1.8h, v1.8h, v3.8h",
            "sub v16.8h, v1.8h, v31.8h",
            "umin v1.8h, v1.8h, v16.8h",
            "stp q0, q1, [{acc}], #32",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            f = inout(reg) f.as_ptr() => _,
            g = inout(reg) g.as_ptr() => _,
            acc = inout(reg) acc.as_mut_ptr() => _,
            gm = inout(reg) GAM.0.as_ptr() => _,
            n = inout(reg) 16usize => _,
            c = in(reg) &raw const C,
        );
    }
}
