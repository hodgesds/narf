// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no ML-KEM, and only
// portable ML-DSA in lib/crypto/mldsa.c).
// Linux kernel credits: see LICENSES.md.

//! ML-DSA's NTT, inverse NTT and pointwise product with Advanced SIMD
//! (FIPS 204 Algorithms 41, 42 and 45).
//!
//! Four 32-bit coefficients per `v` register, a polynomial in 64.
//! Montgomery reduction (`R = 2^32`) of `z·a` uses doubling high
//! multiplies:
//!
//! ```text
//! h₁ = SQDMULH(a, z)              // ⌊z·a / 2^31⌋
//! t  = MUL(a, z·q⁻¹)              // (z·a mod 2^32)·q⁻¹ mod 2^32
//! h₂ = SQDMULH(t, q)              // ⌊t·q / 2^31⌋
//! r  = SHSUB(h₁, h₂)              // (h₁ − h₂) / 2
//! ```
//!
//! Because `z·a − t·q = r·2^32` exactly, `h₁ − h₂ = 2r` exactly, so `r` is
//! the portable `montgomery_reduce(z·a)` bit for bit (no operand is
//! `−2^31`, so `SQDMULH` never saturates). With the portable code's
//! butterflies, additions and final `reduce32` / scaling, every output is
//! identical to it.
//!
//! Layers with `len ≥ 4` pair whole registers; for `len = 2` and `1` two
//! registers are rearranged with `ZIP1`/`ZIP2` (64-bit) and `TRN1`/
//! `TRN2` (32-bit), each its own inverse, so butterflies again pair
//! lanes of two registers.
//!
//! Written from FIPS 204 and the Arm ARM's instruction descriptions.
//! Montgomery multiplication from doubling high products follows Becker,
//! Hwang, Kannwischer, Yang and Yang, "Neon NTT: Faster Dilithium, Kyber,
//! and Saber on Cortex-A72 and Apple M1", TCHES 2022(1), §3; the
//! exactness argument above is what makes it match the portable code.
//! No other implementation was consulted; the ζ tables are computed here.
//!
//! NEON needs no section on aarch64 (see [`crate::arch`]); every asm
//! block declares the vector registers it writes. No branch or address
//! depends on a coefficient.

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

/// FIPS 204 §7.5 `zetas[k]` in Montgomery form, centred.
const fn zeta(k: usize) -> i32 {
    centre(pow_mod(1753, (k as u8).reverse_bits() as i64) * MONT)
}

/// The pair "Montgomery-multiply by `z`": `z` and `z·q⁻¹ mod 2^32`.
const fn mul_pair(z: i32) -> (i32, i32) {
    (z, (z as u32).wrapping_mul(QINV) as i32)
}

/// Vector constants, one 16-byte row each (offsets used by the asm).
#[repr(C, align(16))]
struct Consts {
    /// +0: `q`.
    q: [i32; 4],
    /// +16: `q⁻¹ mod 2^32`.
    qinv: [i32; 4],
    /// +32: `2^22`, `reduce32`'s rounding constant.
    half: [i32; 4],
    /// +48, +64: the inverse NTT's final factor `256⁻¹·2^64 mod q`.
    f: [i32; 4],
    fq: [i32; 4],
}

static C: Consts = {
    let f = mul_pair(centre(pow_mod(256, Q - 2) * MONT % Q * MONT));
    Consts {
        q: [Q as i32; 4],
        qinv: [QINV as i32; 4],
        half: [1 << 22; 4],
        f: [f.0; 4],
        fq: [f.1; 4],
    }
};

/// Broadcast pairs for the whole-register layers: `ζ[k]` forward and
/// `−ζ[k]` inverse.
#[repr(C, align(16))]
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

/// Per register pair `m` (coefficients `8m..8m+8`), two layers of two
/// rows `[z, z·q⁻¹]`: forward `len = 2, 1`; inverse `len = 1, 2` with
/// `−ζ`.
#[repr(C, align(16))]
struct PairZetas([[[i32; 4]; 4]; 32]);

/// Lane `l` of the layer whose ζ indices start at `base` (64, 128 for
/// `len = 2, 1`), `w` lanes per ζ: forward `base + (4/w)·m + l/w`,
/// inverse `2·base − 1 − (4/w)·m − l/w`.
const fn pair_zetas(inverse: bool) -> PairZetas {
    let mut t = [[[0i32; 4]; 4]; 32];
    let mut m = 0;
    while m < 32 {
        let mut k = 0;
        while k < 2 {
            let (base, w) = if inverse {
                [(128, 1), (64, 2)][k]
            } else {
                [(64, 2), (128, 1)][k]
            };
            let mut l = 0;
            while l < 4 {
                let i = if inverse {
                    2 * base - 1 - (4 / w) * m - l / w
                } else {
                    base + (4 / w) * m + l / w
                };
                let (z, zq) = mul_pair(if inverse { -zeta(i) } else { zeta(i) });
                t[m][2 * k][l] = z;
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

/// `v{r} = montgomery_reduce(z·v{a})` for `z`, `z·q⁻¹` in `v{z}`,
/// `v{zq}`; scratch `v26`, `v27`; `v31` holds `q`. `r` may equal `a`.
#[rustfmt::skip]
macro_rules! mont {
    ($r:literal, $a:literal, $z:literal, $zq:literal) => {
        concat!(
            "sqdmulh v26.4s, v", $a, ".4s, v", $z, ".4s\n",
            "mul v27.4s, v", $a, ".4s, v", $zq, ".4s\n",
            "sqdmulh v27.4s, v27.4s, v31.4s\n",
            "shsub v", $r, ".4s, v26.4s, v27.4s\n",
        )
    };
}

/// Algorithm 41's butterfly: `t = mont(ζ·y)`, `y ← x − t`, `x ← x + t`.
#[rustfmt::skip]
macro_rules! ct {
    ($x:literal, $y:literal, $z:literal, $zq:literal) => {
        concat!(
            mont!(28, $y, $z, $zq),
            "sub v", $y, ".4s, v", $x, ".4s, v28.4s\n",
            "add v", $x, ".4s, v", $x, ".4s, v28.4s\n",
        )
    };
}

/// Algorithm 42's butterfly with `−ζ`: `x ← x + y`,
/// `y ← mont(−ζ·(x − y))`.
#[rustfmt::skip]
macro_rules! gs {
    ($x:literal, $y:literal, $z:literal, $zq:literal) => {
        concat!(
            "sub v28.4s, v", $x, ".4s, v", $y, ".4s\n",
            "add v", $x, ".4s, v", $x, ".4s, v", $y, ".4s\n",
            mont!($y, 28, $z, $zq),
        )
    };
}

/// `reduce32`: `x − ⌊(x + 2^22) / 2^23⌋·q`; `v30` holds `2^22`.
#[rustfmt::skip]
macro_rules! reduce32 {
    ($x:literal) => {
        concat!(
            "add v26.4s, v", $x, ".4s, v30.4s\n",
            "sshr v26.4s, v26.4s, #23\n",
            "mls v", $x, ".4s, v26.4s, v31.4s\n",
        )
    };
}

/// 64-bit halves (`len = 2`).
#[rustfmt::skip]
macro_rules! s2 {
    ($a:literal, $b:literal, $x:literal, $y:literal) => {
        concat!(
            "zip1 v", $x, ".2d, v", $a, ".2d, v", $b, ".2d\n",
            "zip2 v", $y, ".2d, v", $a, ".2d, v", $b, ".2d\n",
        )
    };
}

/// Single words (`len = 1`).
#[rustfmt::skip]
macro_rules! s1 {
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

/// `n` butterflies between the registers at `a` and `b`, advancing both,
/// with `ζ[k]` (forward) or `−ζ[k]` (inverse).
///
/// # Safety
/// `a` and `b` each name `16·n` writable bytes; `n ≥ 1`.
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
            // statics. Every vector register is declared clobbered and
            // `subs` writes the flags.
            unsafe {
                asm_all_v!(
                    "ldr q31, [{c}]",
                    "ld1r {{v24.4s}}, [{z}]",
                    "ld1r {{v25.4s}}, [{zq}]",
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
                    zq = in(reg) zq,
                );
            }
        };
    }
    if inverse {
        body!(gs!(0, 1, 24, 25));
    } else {
        body!(ct!(0, 1, 24, 25));
    }
}

/// Algorithm 41, `NTT(w)`, then `reduce32`: the portable `ntt_portable`,
/// bit for bit.
pub(crate) fn ntt(a: &mut [i32; 256]) {
    let p = a.as_mut_ptr().cast::<u8>();
    // Coefficient `c` is at byte `4c`, a register is 16 bytes; a layer of
    // length `len` has blocks of `8·len` bytes whose halves pair up.
    // SAFETY: every access stays inside `a`; every vector register is
    // declared clobbered.
    unsafe {
        for (len, base) in [(128, 1), (64, 2), (32, 4), (16, 8), (8, 16), (4, 32)] {
            for g in 0..128 / len {
                let x = p.add(8 * len * g);
                run(x, x.add(4 * len), len / 4, base + g, false);
            }
        }
        for (m, z) in FWD.0.iter().enumerate() {
            asm_all_v!(
                "ldr q31, [{c}]",
                "ldr q30, [{c}, #32]",
                "ldp q0, q1, [{p}]",
                "ldp q16, q17, [{z}]",
                "ldp q18, q19, [{z}, #32]",
                s2!(0, 1, 2, 3),
                ct!(2, 3, 16, 17),
                s1!(2, 3, 0, 1),
                ct!(0, 1, 18, 19),
                s1!(0, 1, 2, 3),
                s2!(2, 3, 0, 1),
                reduce32!(0),
                reduce32!(1),
                "stp q0, q1, [{p}]",
                p = in(reg) p.add(32 * m),
                z = in(reg) z.as_ptr(),
                c = in(reg) &raw const C,
            );
        }
    }
}

/// Algorithm 42, `NTT⁻¹(ŵ)·2^32`: the portable `invntt_tomont_portable`,
/// bit for bit.
pub(crate) fn invntt_tomont(a: &mut [i32; 256]) {
    let p = a.as_mut_ptr().cast::<u8>();
    // SAFETY: as in `ntt`.
    unsafe {
        for (m, z) in INV.0.iter().enumerate() {
            asm_all_v!(
                "ldr q31, [{c}]",
                "ldp q0, q1, [{p}]",
                "ldp q16, q17, [{z}]",
                "ldp q18, q19, [{z}, #32]",
                s2!(0, 1, 2, 3),
                s1!(2, 3, 0, 1),
                gs!(0, 1, 16, 17),
                s1!(0, 1, 2, 3),
                gs!(2, 3, 18, 19),
                s2!(2, 3, 0, 1),
                "stp q0, q1, [{p}]",
                p = in(reg) p.add(32 * m),
                z = in(reg) z.as_ptr(),
                c = in(reg) &raw const C,
            );
        }
        for (len, top) in [(4, 63), (8, 31), (16, 15), (32, 7), (64, 3)] {
            for g in 0..128 / len {
                let x = p.add(8 * len * g);
                run(x, x.add(4 * len), len / 4, top - g, true);
            }
        }
        // Last layer (`−ζ[1]`), then the final factor.
        asm_all_v!(
            "ldr q31, [{c}]",
            "ldr q22, [{c}, #48]",
            "ldr q23, [{c}, #64]",
            "ld1r {{v24.4s}}, [{z}]",
            "ld1r {{v25.4s}}, [{zq}]",
            "2:",
            "ldr q0, [{a}]",
            "ldr q1, [{a}, #512]",
            gs!(0, 1, 24, 25),
            mont!(0, 0, 22, 23),
            mont!(1, 1, 22, 23),
            "str q1, [{a}, #512]",
            "str q0, [{a}], #16",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            a = inout(reg) p => _,
            n = inout(reg) 32usize => _,
            c = in(reg) &raw const C,
            z = in(reg) &raw const Z.nz[1],
            zq = in(reg) &raw const Z.nzq[1],
        );
    }
}

/// Algorithm 45, `out = a ∘ b · 2^-32`: the portable
/// `pointwise_montgomery_portable`, bit for bit.
pub(crate) fn pointwise_montgomery(out: &mut [i32; 256], a: &[i32; 256], b: &[i32; 256]) {
    // SAFETY: the loop reads 64 registers of `a` and `b` and writes 64 of
    // `out`. Every vector register is declared clobbered; `subs` writes
    // the flags.
    unsafe {
        asm_all_v!(
            "ldr q31, [{c}]",
            "ldr q30, [{c}, #16]",
            "2:",
            "ldr q0, [{a}], #16",
            "ldr q1, [{b}], #16",
            // t = (a·b mod 2^32)·q⁻¹; r = (⌊a·b/2^31⌋ − ⌊t·q/2^31⌋) / 2.
            "sqdmulh v2.4s, v0.4s, v1.4s",
            "mul v3.4s, v0.4s, v1.4s",
            "mul v3.4s, v3.4s, v30.4s",
            "sqdmulh v3.4s, v3.4s, v31.4s",
            "shsub v0.4s, v2.4s, v3.4s",
            "str q0, [{o}], #16",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            a = inout(reg) a.as_ptr() => _,
            b = inout(reg) b.as_ptr() => _,
            o = inout(reg) out.as_mut_ptr() => _,
            n = inout(reg) 64usize => _,
            c = in(reg) &raw const C,
        );
    }
}
