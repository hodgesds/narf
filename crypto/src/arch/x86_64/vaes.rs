// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/aesni-intel_glue.c
// (the VAES-AVX2 / VAES-AVX512 driver split and priorities only; the
// assembly here is written from the Intel manuals).
// Linux kernel credits: see LICENSES.md.

//! VAES counter-mode and XTS kernels, 256-bit (AVX2: two blocks per
//! `ymm`) and 512-bit (AVX-512: four blocks per `zmm`).
//!
//! Sources: Intel SDM vol. 2 (`VAESENC`, `VAESENCLAST`, `VAESDEC`,
//! `VAESDECLAST`, `VBROADCASTI128`, `VBROADCASTI32X4`, `VPCLMULQDQ`,
//! `VPSLLDQ`, `VPSRLDQ`, `VPSHUFB`, `VPADDQ`, `VPADDD`); Drucker,
//! Gueron, Krasnov, "Making AES great again: the forthcoming vectorized
//! AES instruction" (ITNG 2019) for the lane layout; IEEE 1619-2018 §5.2
//! (the XTS tweak sequence).
//!
//! Each kernel handles a whole number of groups of four registers (8
//! blocks for AVX2, 16 for AVX-512); [`super::aesni`] takes the rest
//! with the state each kernel writes back. Each kernel ends with
//! `VZEROUPPER`, so the legacy-SSE code after it pays no transition.
//! The AVX-512 kernels use `zmm0`-`zmm15` only and no mask registers:
//! the crate is not built with AVX-512 enabled, so the upper sixteen
//! registers could not be declared clobbered.
//!
//! All functions are `unsafe`: the caller is inside a wide section
//! ([`crate::simd::section_wide`]) at the matching level, on a CPU with
//! VAES and VPCLMULQDQ (and AVX-512 F/BW/VL for the 512-bit kernels).

use super::aesni::AesKey;

/// Four registers' worth of 128-bit lanes (up to sixteen), 64-byte
/// aligned. Holds the first counter or tweak of every lane.
#[repr(C, align(64))]
pub(crate) struct Lanes(pub(crate) [[u8; 16]; 16]);

impl Drop for Lanes {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

macro_rules! ctr_wide {
    (
        $name:ident, $w:literal, $bc:literal, $mov:literal, $xor:literal,
        $add:literal, $mk:literal, $step:literal,
        $o1:literal, $o2:literal, $o3:literal
    ) => {
        /// Counter-mode keystream over `n` blocks at `data` (a multiple
        /// of the group), four registers per iteration. `lanes` holds
        /// one register's lane counters (in-register images), `inc` the
        /// per-lane step; the next counter of lane 0 is written back to
        /// `ctr`. `aux` is the `PSHUFB` mask or the XCTR IV.
        ///
        /// # Safety
        /// See the module documentation; `data` is `n * 16` writable
        /// bytes.
        #[allow(clippy::too_many_arguments)]
        pub(crate) unsafe fn $name(
            key: &AesKey,
            lanes: &Lanes,
            inc: &Lanes,
            aux: &[u8; 16],
            ctr: &mut [u8; 16],
            data: *mut u8,
            n: usize,
        ) {
            // SAFETY: the caller's contract; the round keys, `lanes` and
            // `inc` are readable and aligned for these loads.
            unsafe {
                core::arch::asm!(
                    concat!($mov, " ", $w, "9, [{lanes}]"),
                    concat!($mov, " ", $w, "10, [{inc}]"),
                    concat!($bc, " ", $w, "11, [{aux}]"),
                    "test {n}, {n}",
                    "jz 3f",
                    "2:",
                    concat!($add, " ", $w, "1, ", $w, "9, ", $w, "10"),
                    concat!($add, " ", $w, "2, ", $w, "1, ", $w, "10"),
                    concat!($add, " ", $w, "3, ", $w, "2, ", $w, "10"),
                    concat!($mk, " ", $w, "0, ", $w, "9, ", $w, "11"),
                    concat!($add, " ", $w, "9, ", $w, "3, ", $w, "10"),
                    concat!($mk, " ", $w, "1, ", $w, "1, ", $w, "11"),
                    concat!($mk, " ", $w, "2, ", $w, "2, ", $w, "11"),
                    concat!($mk, " ", $w, "3, ", $w, "3, ", $w, "11"),
                    concat!($bc, " ", $w, "8, [{k}]"),
                    concat!($xor, " ", $w, "0, ", $w, "0, ", $w, "8"),
                    concat!($xor, " ", $w, "1, ", $w, "1, ", $w, "8"),
                    concat!($xor, " ", $w, "2, ", $w, "2, ", $w, "8"),
                    concat!($xor, " ", $w, "3, ", $w, "3, ", $w, "8"),
                    "lea {p}, [{k} + 16]",
                    "lea {c}, [{r} - 1]",
                    "4:",
                    concat!($bc, " ", $w, "8, [{p}]"),
                    concat!("vaesenc ", $w, "0, ", $w, "0, ", $w, "8"),
                    concat!("vaesenc ", $w, "1, ", $w, "1, ", $w, "8"),
                    concat!("vaesenc ", $w, "2, ", $w, "2, ", $w, "8"),
                    concat!("vaesenc ", $w, "3, ", $w, "3, ", $w, "8"),
                    "add {p}, 16",
                    "dec {c}",
                    "jnz 4b",
                    concat!($bc, " ", $w, "8, [{p}]"),
                    concat!("vaesenclast ", $w, "0, ", $w, "0, ", $w, "8"),
                    concat!("vaesenclast ", $w, "1, ", $w, "1, ", $w, "8"),
                    concat!("vaesenclast ", $w, "2, ", $w, "2, ", $w, "8"),
                    concat!("vaesenclast ", $w, "3, ", $w, "3, ", $w, "8"),
                    concat!($xor, " ", $w, "0, ", $w, "0, [{d}]"),
                    concat!($xor, " ", $w, "1, ", $w, "1, [{d} + ", $o1, "]"),
                    concat!($xor, " ", $w, "2, ", $w, "2, [{d} + ", $o2, "]"),
                    concat!($xor, " ", $w, "3, ", $w, "3, [{d} + ", $o3, "]"),
                    concat!($mov, " [{d}], ", $w, "0"),
                    concat!($mov, " [{d} + ", $o1, "], ", $w, "1"),
                    concat!($mov, " [{d} + ", $o2, "], ", $w, "2"),
                    concat!($mov, " [{d} + ", $o3, "], ", $w, "3"),
                    concat!("add {d}, 4 * ", $o1),
                    concat!("sub {n}, ", $step),
                    "jnz 2b",
                    "3:",
                    "vmovdqu [{ctr}], xmm9",
                    "vzeroupper",
                    k = in(reg) key.enc_ptr(),
                    r = in(reg) key.rounds,
                    lanes = in(reg) lanes.0.as_ptr(),
                    inc = in(reg) inc.0.as_ptr(),
                    aux = in(reg) aux.as_ptr(),
                    ctr = in(reg) ctr.as_mut_ptr(),
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    p = out(reg) _,
                    c = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    options(nostack),
                );
            }
        }
    };
}

ctr_wide!(
    ctr_be_avx2,
    "ymm",
    "vbroadcasti128",
    "vmovdqu",
    "vpxor",
    "vpaddq",
    "vpshufb",
    "8",
    "32",
    "64",
    "96"
);
ctr_wide!(
    ctr_inc32_avx2,
    "ymm",
    "vbroadcasti128",
    "vmovdqu",
    "vpxor",
    "vpaddd",
    "vpshufb",
    "8",
    "32",
    "64",
    "96"
);
ctr_wide!(
    ctr_xctr_avx2,
    "ymm",
    "vbroadcasti128",
    "vmovdqu",
    "vpxor",
    "vpaddq",
    "vpxor",
    "8",
    "32",
    "64",
    "96"
);
ctr_wide!(
    ctr_be_avx512,
    "zmm",
    "vbroadcasti32x4",
    "vmovdqu64",
    "vpxorq",
    "vpaddq",
    "vpshufb",
    "16",
    "64",
    "128",
    "192"
);
ctr_wide!(
    ctr_inc32_avx512,
    "zmm",
    "vbroadcasti32x4",
    "vmovdqu64",
    "vpxorq",
    "vpaddd",
    "vpshufb",
    "16",
    "64",
    "128",
    "192"
);
ctr_wide!(
    ctr_xctr_avx512,
    "zmm",
    "vbroadcasti32x4",
    "vmovdqu64",
    "vpxorq",
    "vpaddq",
    "vpxorq",
    "16",
    "64",
    "128",
    "192"
);

/// `0x87` in the low quadword: the XTS reduction (`x^128 = x^7 + x^2 +
/// x + 1`), broadcast to every lane.
static XTS_POLY: super::aesni::Align16 =
    super::aesni::Align16([0x87, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

macro_rules! xts_wide {
    (
        $name:ident, $w:literal, $bc:literal, $mov:literal, $xor:literal,
        $round:literal, $last:literal, $step:literal, $sr:literal, $sl:literal,
        $o1:literal, $o2:literal, $o3:literal
    ) => {
        /// XTS over `n` blocks at `data` (a multiple of the group), four
        /// registers per iteration. `lanes` holds the tweaks of the
        /// first group in block order; the tweak of the block after the
        /// last is written back to `tweak`. Each iteration advances
        /// every tweak by `α^group`: a byte shift left by `group / 8`
        /// and the bits shifted out, multiplied by `0x87`
        /// (`VPCLMULQDQ`), folded back into the low end.
        ///
        /// # Safety
        /// See the module documentation; `data` is `n * 16` writable
        /// bytes; `k` names `rounds + 1` aligned round keys.
        pub(crate) unsafe fn $name(
            k: *const u8,
            rounds: usize,
            lanes: &Lanes,
            tweak: &mut [u8; 16],
            data: *mut u8,
            n: usize,
        ) {
            // SAFETY: the caller's contract.
            unsafe {
                core::arch::asm!(
                    concat!($mov, " ", $w, "4, [{lanes}]"),
                    concat!($mov, " ", $w, "5, [{lanes} + ", $o1, "]"),
                    concat!($mov, " ", $w, "6, [{lanes} + ", $o2, "]"),
                    concat!($mov, " ", $w, "7, [{lanes} + ", $o3, "]"),
                    concat!($bc, " ", $w, "11, [{poly}]"),
                    "test {n}, {n}",
                    "jz 3f",
                    "2:",
                    concat!($xor, " ", $w, "0, ", $w, "4, [{d}]"),
                    concat!($xor, " ", $w, "1, ", $w, "5, [{d} + ", $o1, "]"),
                    concat!($xor, " ", $w, "2, ", $w, "6, [{d} + ", $o2, "]"),
                    concat!($xor, " ", $w, "3, ", $w, "7, [{d} + ", $o3, "]"),
                    concat!($bc, " ", $w, "8, [{k}]"),
                    concat!($xor, " ", $w, "0, ", $w, "0, ", $w, "8"),
                    concat!($xor, " ", $w, "1, ", $w, "1, ", $w, "8"),
                    concat!($xor, " ", $w, "2, ", $w, "2, ", $w, "8"),
                    concat!($xor, " ", $w, "3, ", $w, "3, ", $w, "8"),
                    "lea {p}, [{k} + 16]",
                    "lea {c}, [{r} - 1]",
                    "4:",
                    concat!($bc, " ", $w, "8, [{p}]"),
                    concat!($round, " ", $w, "0, ", $w, "0, ", $w, "8"),
                    concat!($round, " ", $w, "1, ", $w, "1, ", $w, "8"),
                    concat!($round, " ", $w, "2, ", $w, "2, ", $w, "8"),
                    concat!($round, " ", $w, "3, ", $w, "3, ", $w, "8"),
                    "add {p}, 16",
                    "dec {c}",
                    "jnz 4b",
                    concat!($bc, " ", $w, "8, [{p}]"),
                    concat!($last, " ", $w, "0, ", $w, "0, ", $w, "8"),
                    concat!($last, " ", $w, "1, ", $w, "1, ", $w, "8"),
                    concat!($last, " ", $w, "2, ", $w, "2, ", $w, "8"),
                    concat!($last, " ", $w, "3, ", $w, "3, ", $w, "8"),
                    concat!($xor, " ", $w, "0, ", $w, "0, ", $w, "4"),
                    concat!($xor, " ", $w, "1, ", $w, "1, ", $w, "5"),
                    concat!($xor, " ", $w, "2, ", $w, "2, ", $w, "6"),
                    concat!($xor, " ", $w, "3, ", $w, "3, ", $w, "7"),
                    concat!($mov, " [{d}], ", $w, "0"),
                    concat!($mov, " [{d} + ", $o1, "], ", $w, "1"),
                    concat!($mov, " [{d} + ", $o2, "], ", $w, "2"),
                    concat!($mov, " [{d} + ", $o3, "], ", $w, "3"),
                    concat!("vpsrldq ", $w, "9, ", $w, "4, ", $sr),
                    concat!("vpsrldq ", $w, "10, ", $w, "5, ", $sr),
                    concat!("vpclmulqdq ", $w, "9, ", $w, "9, ", $w, "11, 0x00"),
                    concat!("vpclmulqdq ", $w, "10, ", $w, "10, ", $w, "11, 0x00"),
                    concat!("vpslldq ", $w, "4, ", $w, "4, ", $sl),
                    concat!("vpslldq ", $w, "5, ", $w, "5, ", $sl),
                    concat!($xor, " ", $w, "4, ", $w, "4, ", $w, "9"),
                    concat!($xor, " ", $w, "5, ", $w, "5, ", $w, "10"),
                    concat!("vpsrldq ", $w, "9, ", $w, "6, ", $sr),
                    concat!("vpsrldq ", $w, "10, ", $w, "7, ", $sr),
                    concat!("vpclmulqdq ", $w, "9, ", $w, "9, ", $w, "11, 0x00"),
                    concat!("vpclmulqdq ", $w, "10, ", $w, "10, ", $w, "11, 0x00"),
                    concat!("vpslldq ", $w, "6, ", $w, "6, ", $sl),
                    concat!("vpslldq ", $w, "7, ", $w, "7, ", $sl),
                    concat!($xor, " ", $w, "6, ", $w, "6, ", $w, "9"),
                    concat!($xor, " ", $w, "7, ", $w, "7, ", $w, "10"),
                    concat!("add {d}, 4 * ", $o1),
                    concat!("sub {n}, ", $step),
                    "jnz 2b",
                    "3:",
                    "vmovdqu [{t}], xmm4",
                    "vzeroupper",
                    k = in(reg) k,
                    r = in(reg) rounds,
                    lanes = in(reg) lanes.0.as_ptr(),
                    poly = in(reg) XTS_POLY.0.as_ptr(),
                    t = in(reg) tweak.as_mut_ptr(),
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    p = out(reg) _,
                    c = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    options(nostack),
                );
            }
        }
    };
}

xts_wide!(
    xts_enc_avx2,
    "ymm",
    "vbroadcasti128",
    "vmovdqu",
    "vpxor",
    "vaesenc",
    "vaesenclast",
    "8",
    "15",
    "1",
    "32",
    "64",
    "96"
);
xts_wide!(
    xts_dec_avx2,
    "ymm",
    "vbroadcasti128",
    "vmovdqu",
    "vpxor",
    "vaesdec",
    "vaesdeclast",
    "8",
    "15",
    "1",
    "32",
    "64",
    "96"
);
xts_wide!(
    xts_enc_avx512,
    "zmm",
    "vbroadcasti32x4",
    "vmovdqu64",
    "vpxorq",
    "vaesenc",
    "vaesenclast",
    "16",
    "14",
    "2",
    "64",
    "128",
    "192"
);
xts_wide!(
    xts_dec_avx512,
    "zmm",
    "vbroadcasti32x4",
    "vmovdqu64",
    "vpxorq",
    "vaesdec",
    "vaesdeclast",
    "16",
    "14",
    "2",
    "64",
    "128",
    "192"
);
