// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/ghash-neon-core.S,
// lib/crypto/arm64/gf128hash.h, arch/arm64/crypto/ghash-ce-glue.c (the
// 8-bit PMULL fallback, its driver name and priority; this file is
// written from the papers below and the Arm ARM).
// Linux kernel credits: see LICENSES.md.

//! GF(2¹²⁸) multiplication for GHASH and POLYVAL on the 8-bit
//! polynomial multiply of baseline AdvSIMD (`PMULL Vd.8H, Vn.8B,
//! Vm.8B`), for cores without FEAT_PMULL's 64-bit form (the Cortex-A72
//! in the Raspberry Pi 4).
//!
//! Sources: D. Câmara, C. Gouvêa, J. López, R. Dahab, "Fast Software
//! Polynomial Multiplication on ARM Processors Using the NEON Engine",
//! CD-ARES 2013 (64×64-bit products from 8×8-bit ones); NIST SP 800-38D;
//! Arm ARM (DDI 0487) `PMULL`, `EXT`.
//!
//! **Representation.** The accumulator and key are in
//! [`super::ghash_ce`]'s form: bit `i` of the little-endian 128-bit
//! value is the coefficient of `x^i`, so this module only multiplies and
//! reduces, and the GHASH / POLYVAL conversions stay there.
//!
//! **64×64 product.** With `A = Σ aᵢ x^{8i}` and `B = Σ bⱼ x^{8j}` (bytes
//! `aᵢ`, `bⱼ`), `PMULL.8B` of `A` and `B` rotated by `r` bytes gives, in
//! 16-bit lane `k`, `aₖ·b₍ₖ₊ᵣ₎ mod 8` — the products on one diagonal of
//! the schoolbook square, each 8 bits short of (or, for the `r` lanes
//! that wrapped, 64 − 8r bits past) where it belongs. `D = A·B`
//! (`r = 0`) is in place; `L = A·B₁ ⊕ A₁·B`, `M` (`r = 2`), `N` (`r = 3`)
//! and `K = A·B₄` cover the other diagonals once each. Each of `L`, `M`,
//! `N`, `K` moves its wrapped lanes down by 64 bits (mask them off the
//! high half, XOR them into the low one) and is then rotated left by `r`
//! bytes; their XOR with `D` is the product.
//!
//! **128×128 product.** Karatsuba over the halves (three 64×64 products),
//! then reduction modulo `x^128 + x^7 + x^2 + x + 1`: with the product
//! `H·x^128 + L`, `H' = H ⊕ (H >> 127) ⊕ (H >> 126) ⊕ (H >> 121)` folds
//! the bits `H·(x^7 + x^2 + x)` pushes past `x^127`, and the result is
//! `L ⊕ H' ⊕ H'<<1 ⊕ H'<<2 ⊕ H'<<7`.
//!
//! One block per multiplication (no aggregated reduction). Every lane
//! runs the same instructions: no secret branches or memory indices.

use zeroize::Zeroize;

/// A key prepared for the 8-bit multiplier: `H₀`, `H₁` and `H₀ ⊕ H₁`
/// (the 64-bit halves of `H` in the representation above), each rotated
/// by 0..=4 bytes.
#[repr(C, align(16))]
pub(crate) struct Table([u8; 128]);

impl Drop for Table {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Table {
    /// Prepare `h` (in the representation above).
    pub(crate) fn new(h: &[u8; 16]) -> Self {
        let mut t = Table([0u8; 128]);
        let mut halves = [[0u8; 8]; 3];
        halves[0].copy_from_slice(&h[..8]);
        halves[1].copy_from_slice(&h[8..]);
        for i in 0..8 {
            halves[2][i] = halves[0][i] ^ halves[1][i];
        }
        for (j, half) in halves.iter().enumerate() {
            for r in 0..5 {
                for k in 0..8 {
                    t.0[40 * j + 8 * r + k] = half[(k + r) % 8];
                }
            }
        }
        halves.zeroize();
        t
    }
}

/// Masks of the wrapped lanes for rotations 1..=4 (low half 0, high
/// half the top `16 r` bits).
#[repr(C, align(16))]
struct Masks([u64; 8]);

static MASKS: Masks = Masks([
    0,
    0xffff_0000_0000_0000,
    0,
    0xffff_ffff_0000_0000,
    0,
    0xffff_ffff_ffff_0000,
    0,
    0xffff_ffff_ffff_ffff,
]);

/// The wrapped-lane fix of a diagonal term in `v6` for rotation `r`
/// (mask in `v$m`, `$e = 16 − r`); `v7` scratch.
macro_rules! fix {
    ($m:literal, $e:literal) => {
        concat!(
            "and v7.16b, v6.16b, v",
            $m,
            ".16b\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "ext v7.16b, v7.16b, v7.16b, #8\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "ext v6.16b, v6.16b, v6.16b, #",
            $e,
            "\n",
        )
    };
}

/// `v$d = v$a.8b × B` (64×64 → 128 bits), with `B` rotated by 0..=4
/// bytes in `v$b0`..`v$b4`. Scratch: `v3`–`v7`.
macro_rules! mul64 {
    ($d:literal, $a:literal, $b0:literal, $b1:literal, $b2:literal, $b3:literal, $b4:literal) => {
        concat!(
            "ext v3.8b, v",
            $a,
            ".8b, v",
            $a,
            ".8b, #1\n",
            "ext v4.8b, v",
            $a,
            ".8b, v",
            $a,
            ".8b, #2\n",
            "ext v5.8b, v",
            $a,
            ".8b, v",
            $a,
            ".8b, #3\n",
            // D
            "pmull v",
            $d,
            ".8h, v",
            $a,
            ".8b, v",
            $b0,
            ".8b\n",
            // L = A·B1 ⊕ A1·B
            "pmull v6.8h, v",
            $a,
            ".8b, v",
            $b1,
            ".8b\n",
            "pmull v7.8h, v3.8b, v",
            $b0,
            ".8b\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            fix!(12, 15),
            "eor v",
            $d,
            ".16b, v",
            $d,
            ".16b, v6.16b\n",
            // M = A·B2 ⊕ A2·B
            "pmull v6.8h, v",
            $a,
            ".8b, v",
            $b2,
            ".8b\n",
            "pmull v7.8h, v4.8b, v",
            $b0,
            ".8b\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            fix!(13, 14),
            "eor v",
            $d,
            ".16b, v",
            $d,
            ".16b, v6.16b\n",
            // N = A·B3 ⊕ A3·B
            "pmull v6.8h, v",
            $a,
            ".8b, v",
            $b3,
            ".8b\n",
            "pmull v7.8h, v5.8b, v",
            $b0,
            ".8b\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            fix!(14, 13),
            "eor v",
            $d,
            ".16b, v",
            $d,
            ".16b, v6.16b\n",
            // K = A·B4
            "pmull v6.8h, v",
            $a,
            ".8b, v",
            $b4,
            ".8b\n",
            fix!(15, 12),
            "eor v",
            $d,
            ".16b, v",
            $d,
            ".16b, v6.16b\n",
        )
    };
}

/// `v0 = (v0 · H) mod P` (the key table in `v16`–`v30`, zero in `v31`,
/// masks in `v12`–`v15`). Scratch: `v1`–`v10`.
macro_rules! gfmul {
    () => {
        concat!(
            "ext v1.16b, v0.16b, v0.16b, #8\n",
            "eor v2.16b, v0.16b, v1.16b\n",
            mul64!(8, 0, 16, 17, 18, 19, 20),
            mul64!(9, 1, 21, 22, 23, 24, 25),
            mul64!(10, 2, 26, 27, 28, 29, 30),
            // Karatsuba: middle = M ⊕ lo ⊕ hi, folded into lo / hi.
            "eor v10.16b, v10.16b, v8.16b\n",
            "eor v10.16b, v10.16b, v9.16b\n",
            "ext v6.16b, v31.16b, v10.16b, #8\n",
            "eor v8.16b, v8.16b, v6.16b\n",
            "ext v6.16b, v10.16b, v31.16b, #8\n",
            "eor v9.16b, v9.16b, v6.16b\n",
            // H' = H ⊕ (H >> 127) ⊕ (H >> 126) ⊕ (H >> 121).
            "ushr v6.2d, v9.2d, #63\n",
            "ushr v7.2d, v9.2d, #62\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "ushr v7.2d, v9.2d, #57\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "ext v6.16b, v6.16b, v31.16b, #8\n",
            "eor v9.16b, v9.16b, v6.16b\n",
            // L ⊕ H' ⊕ H'<<1 ⊕ H'<<2 ⊕ H'<<7 (128-bit shifts).
            "shl v6.2d, v9.2d, #1\n",
            "shl v7.2d, v9.2d, #2\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "shl v7.2d, v9.2d, #7\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "eor v6.16b, v6.16b, v9.16b\n",
            "ushr v7.2d, v9.2d, #63\n",
            "ushr v3.2d, v9.2d, #62\n",
            "eor v7.16b, v7.16b, v3.16b\n",
            "ushr v3.2d, v9.2d, #57\n",
            "eor v7.16b, v7.16b, v3.16b\n",
            "ext v7.16b, v31.16b, v7.16b, #8\n",
            "eor v6.16b, v6.16b, v7.16b\n",
            "eor v0.16b, v8.16b, v6.16b\n",
        )
    };
}

/// Load the key table and the constants.
macro_rules! prologue {
    () => {
        concat!(
            "ld1 {{v16.8b, v17.8b, v18.8b, v19.8b}}, [{tp}], #32\n",
            "ld1 {{v20.8b, v21.8b, v22.8b, v23.8b}}, [{tp}], #32\n",
            "ld1 {{v24.8b, v25.8b, v26.8b, v27.8b}}, [{tp}], #32\n",
            "ld1 {{v28.8b, v29.8b, v30.8b}}, [{tp}]\n",
            "ld1 {{v12.2d, v13.2d, v14.2d, v15.2d}}, [{mp}]\n",
            "movi v31.16b, #0\n",
        )
    };
}

/// GHASH input: bit-reverse each byte (into the representation above).
macro_rules! in_ghash {
    () => {
        "rbit v11.16b, v11.16b\n"
    };
}

/// POLYVAL input: a full 128-bit bit reversal.
macro_rules! in_polyval {
    () => {
        concat!(
            "rbit v11.16b, v11.16b\n",
            "rev64 v11.16b, v11.16b\n",
            "ext v11.16b, v11.16b, v11.16b, #8\n",
        )
    };
}

/// Fold whole 16-byte blocks of `data` into `y`: `y = (y ⊕ X)·H` per
/// block, `X` converted from GHASH (or, with `polyval`, POLYVAL) byte
/// order. `y` and `t` are in the representation above.
pub(crate) fn update(t: &Table, y: &mut [u8; 16], data: &[u8], polyval: bool) {
    let n = data.len() / 16;
    if n == 0 {
        return;
    }
    macro_rules! body {
        ($conv:ident) => {
            // SAFETY: plain NEON (always present on aarch64); `y` is 16
            // bytes, the table 128 (120 read), the masks 64; `data` holds
            // `n` blocks and is only read.
            unsafe {
                neon_asm!(
                    prologue!(),
                    "ld1 {{v0.16b}}, [{y}]",
                    "2:",
                    "ld1 {{v11.16b}}, [{p}], #16",
                    $conv!(),
                    "eor v0.16b, v0.16b, v11.16b",
                    gfmul!(),
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    "st1 {{v0.16b}}, [{y}]",
                    tp = inout(reg) t.0.as_ptr() => _,
                    mp = in(reg) MASKS.0.as_ptr(),
                    y = in(reg) y.as_mut_ptr(),
                    p = inout(reg) data.as_ptr() => _,
                    n = inout(reg) n => _,
                );
            }
        };
    }
    if polyval {
        body!(in_polyval);
    } else {
        body!(in_ghash);
    }
}
