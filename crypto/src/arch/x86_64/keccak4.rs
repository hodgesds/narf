// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no multi-way or x86
// vector Keccak; lib/crypto/sha3.c is its portable permutation).
// Linux kernel credits: see LICENSES.md.

//! KECCAK-p[1600, 24] on four states at once, one state per 64-bit lane
//! of a `ymm` register (FIPS 202 §3.3; [`crate::sha3x4::State4`] layout).
//!
//! Written from FIPS 202 §3.2. Each round reads the state from one
//! buffer and writes it to another, then the two swap:
//!
//! - θ: the five column parities `C[x]` go to `ymm0`–`ymm4`, then
//!   `D[x] = C[x−1] ⊕ rot(C[x+1], 1)` to `ymm5`–`ymm9`.
//! - ρ, π, χ, ι, one output row `y` at a time: output lane `(x, y)` is
//!   input lane `((x + 3y) mod 5, x)` (π), xored with its column's `D`
//!   and rotated by its ρ offset, into `ymm{x}`; then
//!   `A′[x, y] = B[x] ⊕ (¬B[x+1] ∧ B[x+2])` (χ, `VPANDN`), with the
//!   round constant broadcast in `ymm11` xored into lane `(0, 0)` (ι).
//!
//! AVX2 has no 64-bit rotate, so a rotation is shift-left, shift-right,
//! or. The AVX-512 variant (AVX-512F with VL, on the same `ymm`
//! registers) rotates with `VPROLQ` and folds three-input functions into
//! `VPTERNLOGQ`: `0x96` is `a ⊕ b ⊕ c` (θ's parities) and `0xD2` is
//! `a ⊕ (¬b ∧ c)` (χ).
//!
//! The row tables below (source offset, `D` register, rotation) were
//! derived from FIPS 202 Algorithm 2 and §3.2.3; the host tests compare
//! both variants against [`crate::sha3::keccak_f1600_portable`], and
//! [`crate::sha3x4`] repeats that check on the running CPU before it
//! selects either. The AVX-512 variant has not run on hardware here (no
//! AVX-512 on the development host, none in QEMU's TCG); that self-test
//! is what keeps a wrong result from being used.

use crate::sha3::{RC as RC_TABLE, ROUNDS};
use crate::sha3x4::State4;
use zeroize::Zeroize;

/// The ι constants, addressable for `VPBROADCASTQ`.
static RC: [u64; ROUNDS] = RC_TABLE;

/// θ, AVX2: `ymm{x}` = the parity of column `x`, whose five lanes sit at
/// byte offsets `o0`..`o4` of `{a}`.
#[rustfmt::skip]
macro_rules! avx2_c {
    ($x:literal, $o0:literal, $o1:literal, $o2:literal, $o3:literal, $o4:literal) => {
        concat!(
            "vmovdqu ymm", $x, ", ymmword ptr [{a} + ", $o0, "]\n",
            "vpxor ymm", $x, ", ymm", $x, ", ymmword ptr [{a} + ", $o1, "]\n",
            "vpxor ymm", $x, ", ymm", $x, ", ymmword ptr [{a} + ", $o2, "]\n",
            "vpxor ymm", $x, ", ymm", $x, ", ymmword ptr [{a} + ", $o3, "]\n",
            "vpxor ymm", $x, ", ymm", $x, ", ymmword ptr [{a} + ", $o4, "]\n",
        )
    };
}

/// θ, AVX2: `ymm{d} = ymm{p} ⊕ rot(ymm{n}, 1)`, scratch `ymm10`.
#[rustfmt::skip]
macro_rules! avx2_d {
    ($d:literal, $n:literal, $p:literal) => {
        concat!(
            "vpsllq ymm", $d, ", ymm", $n, ", 1\n",
            "vpsrlq ymm10, ymm", $n, ", 63\n",
            "vpor ymm", $d, ", ymm", $d, ", ymm10\n",
            "vpxor ymm", $d, ", ymm", $d, ", ymm", $p, "\n",
        )
    };
}

/// θ-apply, ρ, π, AVX2: `ymm{b} = rot([{a} + off] ⊕ ymm{d}, l)`, with
/// `r = 64 − l`; scratch `ymm10`.
#[rustfmt::skip]
macro_rules! avx2_b {
    ($b:literal, $d:literal, $off:literal, $l:literal, $r:literal) => {
        concat!(
            "vpxor ymm", $b, ", ymm", $d, ", ymmword ptr [{a} + ", $off, "]\n",
            "vpsllq ymm10, ymm", $b, ", ", $l, "\n",
            "vpsrlq ymm", $b, ", ymm", $b, ", ", $r, "\n",
            "vpor ymm", $b, ", ymm", $b, ", ymm10\n",
        )
    };
}

/// χ (and ι via `$iota`), AVX2: one row from `ymm0`–`ymm4` to the
/// lanes at offsets `o0`..`o4` of `{b}`; scratch `ymm10`.
#[rustfmt::skip]
macro_rules! avx2_chi {
    ($iota:literal, $o0:literal, $o1:literal, $o2:literal, $o3:literal, $o4:literal) => {
        concat!(
            "vpandn ymm10, ymm1, ymm2\n",
            "vpxor ymm10, ymm10, ymm0\n",
            $iota,
            "vmovdqu ymmword ptr [{b} + ", $o0, "], ymm10\n",
            "vpandn ymm10, ymm2, ymm3\n",
            "vpxor ymm10, ymm10, ymm1\n",
            "vmovdqu ymmword ptr [{b} + ", $o1, "], ymm10\n",
            "vpandn ymm10, ymm3, ymm4\n",
            "vpxor ymm10, ymm10, ymm2\n",
            "vmovdqu ymmword ptr [{b} + ", $o2, "], ymm10\n",
            "vpandn ymm10, ymm4, ymm0\n",
            "vpxor ymm10, ymm10, ymm3\n",
            "vmovdqu ymmword ptr [{b} + ", $o3, "], ymm10\n",
            "vpandn ymm10, ymm0, ymm1\n",
            "vpxor ymm10, ymm10, ymm4\n",
            "vmovdqu ymmword ptr [{b} + ", $o4, "], ymm10\n",
        )
    };
}

/// θ, AVX-512: as [`avx2_c`], two `VPTERNLOGQ` three-way xors.
#[rustfmt::skip]
macro_rules! avx512_c {
    ($x:literal, $o0:literal, $o1:literal, $o2:literal, $o3:literal, $o4:literal) => {
        concat!(
            "vmovdqu64 ymm", $x, ", ymmword ptr [{a} + ", $o0, "]\n",
            "vmovdqu64 ymm10, ymmword ptr [{a} + ", $o1, "]\n",
            "vpternlogq ymm", $x, ", ymm10, ymmword ptr [{a} + ", $o2, "], 0x96\n",
            "vmovdqu64 ymm10, ymmword ptr [{a} + ", $o3, "]\n",
            "vpternlogq ymm", $x, ", ymm10, ymmword ptr [{a} + ", $o4, "], 0x96\n",
        )
    };
}

/// θ, AVX-512: as [`avx2_d`] with `VPROLQ`.
#[rustfmt::skip]
macro_rules! avx512_d {
    ($d:literal, $n:literal, $p:literal) => {
        concat!(
            "vprolq ymm", $d, ", ymm", $n, ", 1\n",
            "vpxorq ymm", $d, ", ymm", $d, ", ymm", $p, "\n",
        )
    };
}

/// θ-apply, ρ, π, AVX-512: as [`avx2_b`] with `VPROLQ`.
#[rustfmt::skip]
macro_rules! avx512_b {
    ($b:literal, $d:literal, $off:literal, $l:literal, $r:literal) => {
        concat!(
            "vpxorq ymm", $b, ", ymm", $d, ", ymmword ptr [{a} + ", $off, "]\n",
            "vprolq ymm", $b, ", ymm", $b, ", ", $l, "\n",
        )
    };
}

/// χ (and ι), AVX-512: `VPTERNLOGQ` `0xD2` is `a ⊕ (¬b ∧ c)`.
#[rustfmt::skip]
macro_rules! avx512_chi {
    ($iota:literal, $o0:literal, $o1:literal, $o2:literal, $o3:literal, $o4:literal) => {
        concat!(
            "vmovdqa64 ymm10, ymm0\n",
            "vpternlogq ymm10, ymm1, ymm2, 0xD2\n",
            $iota,
            "vmovdqu64 ymmword ptr [{b} + ", $o0, "], ymm10\n",
            "vmovdqa64 ymm10, ymm1\n",
            "vpternlogq ymm10, ymm2, ymm3, 0xD2\n",
            "vmovdqu64 ymmword ptr [{b} + ", $o1, "], ymm10\n",
            "vmovdqa64 ymm10, ymm2\n",
            "vpternlogq ymm10, ymm3, ymm4, 0xD2\n",
            "vmovdqu64 ymmword ptr [{b} + ", $o2, "], ymm10\n",
            "vmovdqa64 ymm10, ymm3\n",
            "vpternlogq ymm10, ymm4, ymm0, 0xD2\n",
            "vmovdqu64 ymmword ptr [{b} + ", $o3, "], ymm10\n",
            "vmovdqa64 ymm10, ymm4\n",
            "vpternlogq ymm10, ymm0, ymm1, 0xD2\n",
            "vmovdqu64 ymmword ptr [{b} + ", $o4, "], ymm10\n",
        )
    };
}

/// One round from `{a}` to `{b}` with the given step macros. Lane
/// `(x, y)` is at byte offset `32·(x + 5y)`.
#[rustfmt::skip]
macro_rules! round {
    ($c:ident, $d:ident, $b:ident, $chi:ident) => {
        concat!(
            "vpbroadcastq ymm11, qword ptr [{rc}]\n",
            // θ.
            $c!(0, 0, 160, 320, 480, 640),
            $c!(1, 32, 192, 352, 512, 672),
            $c!(2, 64, 224, 384, 544, 704),
            $c!(3, 96, 256, 416, 576, 736),
            $c!(4, 128, 288, 448, 608, 768),
            $d!(5, 1, 4),
            $d!(6, 2, 0),
            $d!(7, 3, 1),
            $d!(8, 4, 2),
            $d!(9, 0, 3),
            // Row 0: lanes 0, 6, 12, 18, 24 (lane 0 is not rotated).
            "vpxor ymm0, ymm5, ymmword ptr [{a}]\n",
            $b!(1, 6, 192, 44, 20),
            $b!(2, 7, 384, 43, 21),
            $b!(3, 8, 576, 21, 43),
            $b!(4, 9, 768, 14, 50),
            $chi!("vpxor ymm10, ymm10, ymm11\n", 0, 32, 64, 96, 128),
            // Row 1: lanes 3, 9, 10, 16, 22.
            $b!(0, 8, 96, 28, 36),
            $b!(1, 9, 288, 20, 44),
            $b!(2, 5, 320, 3, 61),
            $b!(3, 6, 512, 45, 19),
            $b!(4, 7, 704, 61, 3),
            $chi!("", 160, 192, 224, 256, 288),
            // Row 2: lanes 1, 7, 13, 19, 20.
            $b!(0, 6, 32, 1, 63),
            $b!(1, 7, 224, 6, 58),
            $b!(2, 8, 416, 25, 39),
            $b!(3, 9, 608, 8, 56),
            $b!(4, 5, 640, 18, 46),
            $chi!("", 320, 352, 384, 416, 448),
            // Row 3: lanes 4, 5, 11, 17, 23.
            $b!(0, 9, 128, 27, 37),
            $b!(1, 5, 160, 36, 28),
            $b!(2, 6, 352, 10, 54),
            $b!(3, 7, 544, 15, 49),
            $b!(4, 8, 736, 56, 8),
            $chi!("", 480, 512, 544, 576, 608),
            // Row 4: lanes 2, 8, 14, 15, 21.
            $b!(0, 7, 64, 62, 2),
            $b!(1, 8, 256, 55, 9),
            $b!(2, 9, 448, 39, 25),
            $b!(3, 5, 480, 41, 23),
            $b!(4, 6, 672, 2, 62),
            $chi!("", 640, 672, 704, 736, 768),
        )
    };
}

/// Run the 24 rounds with `$round`, ping-ponging between `s` and a stack
/// buffer; 24 is even, so the result lands back in `s`.
macro_rules! permute {
    ($s:expr, $($round:tt)*) => {{
        let mut t = State4::new();
        // SAFETY: the caller is inside a wide section on a CPU with the
        // extensions `$round` uses. `{a}` and `{b}` each name 800
        // writable bytes (`State4`), `{rc}` the 24 round constants; the
        // loop reads 8 bytes of `RC` per round. Every vector register the
        // template writes (ymm0–ymm11) is declared clobbered by its xmm
        // alias, and `dec` writes the flags, so `preserves_flags` is not
        // claimed.
        unsafe {
            core::arch::asm!(
                "2:",
                $($round)*,
                "add {rc}, 8",
                "xchg {a}, {b}",
                "dec {n}",
                "jnz 2b",
                a = inout(reg) $s.0.as_mut_ptr() => _,
                b = inout(reg) t.0.as_mut_ptr() => _,
                rc = inout(reg) RC.as_ptr() => _,
                n = inout(reg) ROUNDS => _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                options(nostack),
            );
        }
        // The scratch holds the state one round before the output, from
        // which the input can be recomputed.
        t.0.zeroize();
    }};
}

/// KECCAK-p[1600, 24] on four states with AVX2.
///
/// # Safety
/// Inside [`crate::simd::section_wide`], on a CPU where
/// [`crate::simd::caps`] reported `avx2`.
pub(crate) unsafe fn permute_avx2(s: &mut State4) {
    permute!(s, round!(avx2_c, avx2_d, avx2_b, avx2_chi));
}

/// KECCAK-p[1600, 24] on four states with AVX-512F/VL on `ymm`
/// registers.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] entered with `avx512`, on a CPU
/// where [`crate::simd::caps`] reported `avx512`.
pub(crate) unsafe fn permute_avx512(s: &mut State4) {
    permute!(s, round!(avx512_c, avx512_d, avx512_b, avx512_chi));
}
