// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/sha512.h,
// lib/crypto/x86/sha512-avx2-asm.S, lib/crypto/x86/sha512-avx-asm.S,
// lib/crypto/x86/sha512-ssse3-asm.S (which variants exist and how they are
// selected; no code taken). Linux v7.3 has no SHA512-extension path.
// Linux kernel credits: see LICENSES.md.

//! x86 SHA-384/512 back ends.
//!
//! - SSSE3, AVX, AVX2: the message schedule
//!   `W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]` (FIPS 180-4
//!   §6.4.2) two words per 128-bit lane, with the round constants added,
//!   feeding the 80 scalar rounds (the approach of Intel's "Fast SHA512
//!   Implementations on Intel Architecture Processors", Guilford, Gulley,
//!   Gopal, Yap, Wolrich; 2012). Two words never depend on each other
//!   (W[t+1] needs W[t-1], not W[t]), so a lane is two independent words;
//!   AVX2 runs two blocks' schedules at once, one per lane. The schedule is
//!   about forty percent of a portable compression.
//! - The SHA512 extension (`VSHA512RNDS2`, `VSHA512MSG1`, `VSHA512MSG2`;
//!   CPUID.(EAX=07H,ECX=1):EAX bit 0; Intel Architecture Instruction Set
//!   Extensions Programming Reference, chapter "SHA512"): the whole
//!   compression in vector registers. **Not run on hardware yet**: written
//!   from the instruction definitions, it is gated behind a known-answer
//!   check the first time it is used ([`ext_verified`]) on top of the
//!   registration self-test and fuzz, so a CPU on which it disagrees falls
//!   back to the AVX2 path.
//!
//! All vector code runs in a [`crate::simd::section`] or
//! [`crate::simd::section_wide`], at most [`CHUNK`] blocks per section; the
//! `W + K` buffers are zeroed before the section ends.

use core::sync::atomic::{AtomicU8, Ordering};

use zeroize::Zeroize;

use super::hashes::Isa;
use crate::simd::{caps, section, section_wide};

/// Blocks per section (2 KiB of input).
const CHUNK: usize = 16;

#[repr(C, align(32))]
struct Align32<T>(T);

/// `K` (FIPS 180-4 §4.2.3), two constants per 16 bytes.
static K2: Align32<[u64; 80]> = Align32(crate::sha512::K);

/// `K` with each pair repeated in both 128-bit lanes (two-block AVX2).
static K4: Align32<[u64; 160]> = {
    let mut t = [0u64; 160];
    let mut g = 0;
    while g < 40 {
        t[4 * g] = crate::sha512::K[2 * g];
        t[4 * g + 1] = crate::sha512::K[2 * g + 1];
        t[4 * g + 2] = crate::sha512::K[2 * g];
        t[4 * g + 3] = crate::sha512::K[2 * g + 1];
        g += 1;
    }
    Align32(t)
};

/// `pshufb` mask that byte-swaps each qword, in both lanes.
static BSWAP64: Align32<[u8; 32]> = Align32([
    7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12,
    11, 10, 9, 8,
]);

/// Whether this CPU can run `isa` for SHA-512. `Ni` is the SHA512
/// extension.
pub(crate) fn supported(isa: Isa) -> bool {
    let c = caps();
    match isa {
        Isa::Ssse3 => c.ssse3,
        Isa::Avx => c.avx,
        Isa::Avx2 => c.avx2,
        Isa::Ni => c.sha512,
    }
}

/// The 80 rounds of one block given `wk[t] = W[t] + K[t]`, and the
/// feed-forward (FIPS 180-4 §6.4.2 steps 2-4).
#[inline(always)]
fn rounds(state: &mut [u64; 8], wk: &[u64; 80]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for &w in wk {
        let t1 = h
            .wrapping_add(e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(w);
        let t2 = (a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

// ── Schedules ──────────────────────────────────────────────────────
//
// Registers 0-7 hold W[t-16..t] two words per lane, 8 and 9 are the
// working pair, 10 is scratch, 11 the byte-swap mask.

/// `dst = (src ror r1) ^ (src ror r2) ^ (src >> s)` on qwords, legacy
/// SSE. Destroys `src` and xmm10.
macro_rules! sigma_sse {
    ($dst:literal, $src:literal, $r1:literal, $l1:literal, $r2:literal, $l2:literal, $s:literal) => {
        concat!(
            "movdqa ",
            $dst,
            ", ",
            $src,
            "\n",
            "psrlq ",
            $dst,
            ", ",
            $r1,
            "\n",
            "movdqa xmm10, ",
            $src,
            "\n",
            "psllq xmm10, ",
            $l1,
            "\n",
            "pxor ",
            $dst,
            ", xmm10\n",
            "movdqa xmm10, ",
            $src,
            "\n",
            "psrlq xmm10, ",
            $r2,
            "\n",
            "pxor ",
            $dst,
            ", xmm10\n",
            "movdqa xmm10, ",
            $src,
            "\n",
            "psllq xmm10, ",
            $l2,
            "\n",
            "pxor ",
            $dst,
            ", xmm10\n",
            "psrlq ",
            $src,
            ", ",
            $s,
            "\n",
            "pxor ",
            $dst,
            ", ",
            $src,
            "\n",
        )
    };
}

/// One group: `x0` (W[t-16], W[t-15]) becomes W[t], W[t+1].
macro_rules! group_sse {
    ($x0:literal, $x1:literal, $x4:literal, $x5:literal, $x7:literal, $i:literal) => {
        concat!(
            "movdqa xmm8, ",
            $x1,
            "\n",
            "palignr xmm8, ",
            $x0,
            ", 8\n", // W[t-15], W[t-14]
            sigma_sse!("xmm9", "xmm8", "1", "63", "8", "56", "7"),
            "paddq ",
            $x0,
            ", xmm9\n",
            "movdqa xmm8, ",
            $x5,
            "\n",
            "palignr xmm8, ",
            $x4,
            ", 8\n", // W[t-7], W[t-6]
            "paddq ",
            $x0,
            ", xmm8\n",
            "movdqa xmm8, ",
            $x7,
            "\n",
            sigma_sse!("xmm9", "xmm8", "19", "45", "61", "3", "6"),
            "paddq ",
            $x0,
            ", xmm9\n",
            "movdqa xmm8, ",
            $x0,
            "\n",
            "paddq xmm8, [{kc} + 16*",
            $i,
            "]\n",
            "movdqu [{wk} + {o} + 16*",
            $i,
            "], xmm8\n",
        )
    };
}

/// VEX qword sigma on width `$w`, registers by number; keeps `src`.
macro_rules! sigma_vex {
    ($w:literal, $dst:literal, $src:literal, $r1:literal, $l1:literal, $r2:literal, $l2:literal, $s:literal) => {
        concat!(
            "vpsrlq ", $w, $dst, ", ", $w, $src, ", ", $r1, "\n", "vpsllq ", $w, "10, ", $w, $src,
            ", ", $l1, "\n", "vpxor ", $w, $dst, ", ", $w, $dst, ", ", $w, "10\n", "vpsrlq ", $w,
            "10, ", $w, $src, ", ", $r2, "\n", "vpxor ", $w, $dst, ", ", $w, $dst, ", ", $w,
            "10\n", "vpsllq ", $w, "10, ", $w, $src, ", ", $l2, "\n", "vpxor ", $w, $dst, ", ", $w,
            $dst, ", ", $w, "10\n", "vpsrlq ", $w, "10, ", $w, $src, ", ", $s, "\n", "vpxor ", $w,
            $dst, ", ", $w, $dst, ", ", $w, "10\n",
        )
    };
}

macro_rules! group_vex_core {
    ($w:literal, $x0:literal, $x1:literal, $x4:literal, $x5:literal, $x7:literal) => {
        concat!(
            "vpalignr ",
            $w,
            "8, ",
            $w,
            $x1,
            ", ",
            $w,
            $x0,
            ", 8\n",
            sigma_vex!($w, "9", "8", "1", "63", "8", "56", "7"),
            "vpaddq ",
            $w,
            $x0,
            ", ",
            $w,
            $x0,
            ", ",
            $w,
            "9\n",
            "vpalignr ",
            $w,
            "8, ",
            $w,
            $x5,
            ", ",
            $w,
            $x4,
            ", 8\n",
            "vpaddq ",
            $w,
            $x0,
            ", ",
            $w,
            $x0,
            ", ",
            $w,
            "8\n",
            sigma_vex!($w, "9", $x7, "19", "45", "61", "3", "6"),
            "vpaddq ",
            $w,
            $x0,
            ", ",
            $w,
            $x0,
            ", ",
            $w,
            "9\n",
        )
    };
}

macro_rules! group_avx {
    ($x0:literal, $x1:literal, $x4:literal, $x5:literal, $x7:literal, $i:literal) => {
        concat!(
            group_vex_core!("xmm", $x0, $x1, $x4, $x5, $x7),
            "vpaddq xmm8, xmm",
            $x0,
            ", [{kc} + 16*",
            $i,
            "]\n",
            "vmovdqu [{wk} + {o} + 16*",
            $i,
            "], xmm8\n",
        )
    };
}

macro_rules! group_avx2 {
    ($x0:literal, $x1:literal, $x4:literal, $x5:literal, $x7:literal, $i:literal) => {
        concat!(
            group_vex_core!("ymm", $x0, $x1, $x4, $x5, $x7),
            "vpaddq ymm8, ymm",
            $x0,
            ", [{kc} + 32*",
            $i,
            "]\n",
            "vmovdqu [{wa} + {o} + 16*",
            $i,
            "], xmm8\n",
            "vextracti128 [{wb} + {o} + 16*",
            $i,
            "], ymm8, 1\n",
        )
    };
}

/// Load one 16-byte message group of a block into register `x`, byte
/// swapped, and store its `W + K`.
macro_rules! load_sse {
    ($x:literal, $i:literal) => {
        concat!(
            "movdqu ",
            $x,
            ", [{p} + 16*",
            $i,
            "]\n",
            "pshufb ",
            $x,
            ", xmm11\n",
            "movdqa xmm8, ",
            $x,
            "\n",
            "paddq xmm8, [{k} + 16*",
            $i,
            "]\n",
            "movdqu [{wk} + 16*",
            $i,
            "], xmm8\n",
        )
    };
}

macro_rules! load_avx {
    ($x:literal, $i:literal) => {
        concat!(
            "vmovdqu xmm",
            $x,
            ", [{p} + 16*",
            $i,
            "]\n",
            "vpshufb xmm",
            $x,
            ", xmm",
            $x,
            ", xmm11\n",
            "vpaddq xmm8, xmm",
            $x,
            ", [{k} + 16*",
            $i,
            "]\n",
            "vmovdqu [{wk} + 16*",
            $i,
            "], xmm8\n",
        )
    };
}

macro_rules! load_avx2 {
    ($x:literal, $i:literal) => {
        concat!(
            "vmovdqu xmm",
            $x,
            ", [{pa} + 16*",
            $i,
            "]\n",
            "vinserti128 ymm",
            $x,
            ", ymm",
            $x,
            ", [{pb} + 16*",
            $i,
            "], 1\n",
            "vpshufb ymm",
            $x,
            ", ymm",
            $x,
            ", ymm11\n",
            "vpaddq ymm8, ymm",
            $x,
            ", [{k} + 32*",
            $i,
            "]\n",
            "vmovdqu [{wa} + 16*",
            $i,
            "], xmm8\n",
            "vextracti128 [{wb} + 16*",
            $i,
            "], ymm8, 1\n",
        )
    };
}

/// `W + K` of one block on SSSE3.
///
/// # Safety
/// Inside [`crate::simd::section`], with SSSE3 present.
unsafe fn sched_ssse3(block: &[u8; 128], wk: &mut [u64; 80]) {
    // SAFETY: in a section on an SSSE3 CPU; `block` is 128 readable bytes,
    // `wk` 640 writable bytes; K2/BSWAP64 are aligned for m128 operands.
    unsafe {
        core::arch::asm!(
            "movdqa xmm11, [{bs}]",
            load_sse!("xmm0", "0"),
            load_sse!("xmm1", "1"),
            load_sse!("xmm2", "2"),
            load_sse!("xmm3", "3"),
            load_sse!("xmm4", "4"),
            load_sse!("xmm5", "5"),
            load_sse!("xmm6", "6"),
            load_sse!("xmm7", "7"),
            "lea {kc}, [{k} + 128]",
            "mov {o:e}, 128",
            "2:",
            group_sse!("xmm0", "xmm1", "xmm4", "xmm5", "xmm7", "0"),
            group_sse!("xmm1", "xmm2", "xmm5", "xmm6", "xmm0", "1"),
            group_sse!("xmm2", "xmm3", "xmm6", "xmm7", "xmm1", "2"),
            group_sse!("xmm3", "xmm4", "xmm7", "xmm0", "xmm2", "3"),
            group_sse!("xmm4", "xmm5", "xmm0", "xmm1", "xmm3", "4"),
            group_sse!("xmm5", "xmm6", "xmm1", "xmm2", "xmm4", "5"),
            group_sse!("xmm6", "xmm7", "xmm2", "xmm3", "xmm5", "6"),
            group_sse!("xmm7", "xmm0", "xmm3", "xmm4", "xmm6", "7"),
            "add {kc}, 128",
            "add {o:e}, 128",
            "cmp {o:e}, 640",
            "jne 2b",
            bs = in(reg) BSWAP64.0.as_ptr(),
            k = in(reg) K2.0.as_ptr(),
            p = in(reg) block.as_ptr(),
            wk = in(reg) wk.as_mut_ptr(),
            kc = out(reg) _,
            o = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            options(nostack),
        );
    }
}

/// `W + K` of one block on AVX (VEX-128).
///
/// # Safety
/// Inside [`crate::simd::section_wide`], with AVX present.
unsafe fn sched_avx(block: &[u8; 128], wk: &mut [u64; 80]) {
    // SAFETY: as `sched_ssse3`, in a wide section on an AVX CPU.
    unsafe {
        core::arch::asm!(
            "vmovdqa xmm11, [{bs}]",
            load_avx!("0", "0"),
            load_avx!("1", "1"),
            load_avx!("2", "2"),
            load_avx!("3", "3"),
            load_avx!("4", "4"),
            load_avx!("5", "5"),
            load_avx!("6", "6"),
            load_avx!("7", "7"),
            "lea {kc}, [{k} + 128]",
            "mov {o:e}, 128",
            "2:",
            group_avx!("0", "1", "4", "5", "7", "0"),
            group_avx!("1", "2", "5", "6", "0", "1"),
            group_avx!("2", "3", "6", "7", "1", "2"),
            group_avx!("3", "4", "7", "0", "2", "3"),
            group_avx!("4", "5", "0", "1", "3", "4"),
            group_avx!("5", "6", "1", "2", "4", "5"),
            group_avx!("6", "7", "2", "3", "5", "6"),
            group_avx!("7", "0", "3", "4", "6", "7"),
            "add {kc}, 128",
            "add {o:e}, 128",
            "cmp {o:e}, 640",
            "jne 2b",
            bs = in(reg) BSWAP64.0.as_ptr(),
            k = in(reg) K2.0.as_ptr(),
            p = in(reg) block.as_ptr(),
            wk = in(reg) wk.as_mut_ptr(),
            kc = out(reg) _,
            o = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            options(nostack),
        );
    }
}

/// `W + K` of blocks `a` (low lanes) and `b` (high lanes) on AVX2.
///
/// # Safety
/// Inside [`crate::simd::section_wide`], with AVX2 present.
unsafe fn sched_avx2(a: &[u8; 128], b: &[u8; 128], wa: &mut [u64; 80], wb: &mut [u64; 80]) {
    // SAFETY: as `sched_ssse3`, in a wide section on an AVX2 CPU; K4 and
    // BSWAP64 are 32-byte aligned for the m256 operands.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm11, [{bs}]",
            load_avx2!("0", "0"),
            load_avx2!("1", "1"),
            load_avx2!("2", "2"),
            load_avx2!("3", "3"),
            load_avx2!("4", "4"),
            load_avx2!("5", "5"),
            load_avx2!("6", "6"),
            load_avx2!("7", "7"),
            "lea {kc}, [{k} + 256]",
            "mov {o:e}, 128",
            "2:",
            group_avx2!("0", "1", "4", "5", "7", "0"),
            group_avx2!("1", "2", "5", "6", "0", "1"),
            group_avx2!("2", "3", "6", "7", "1", "2"),
            group_avx2!("3", "4", "7", "0", "2", "3"),
            group_avx2!("4", "5", "0", "1", "3", "4"),
            group_avx2!("5", "6", "1", "2", "4", "5"),
            group_avx2!("6", "7", "2", "3", "5", "6"),
            group_avx2!("7", "0", "3", "4", "6", "7"),
            "add {kc}, 256",
            "add {o:e}, 128",
            "cmp {o:e}, 640",
            "jne 2b",
            "vzeroupper",
            bs = in(reg) BSWAP64.0.as_ptr(),
            k = in(reg) K4.0.as_ptr(),
            pa = in(reg) a.as_ptr(),
            pb = in(reg) b.as_ptr(),
            wa = in(reg) wa.as_mut_ptr(),
            wb = in(reg) wb.as_mut_ptr(),
            kc = out(reg) _,
            o = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            options(nostack),
        );
    }
}

// ── SHA512 extension ───────────────────────────────────────────────
//
// `VSHA512RNDS2 ymm1, ymm2, xmm3` runs two rounds: ymm1 holds C,D,G,H and
// ymm2 A,B,E,F (A in qword 3, F in qword 0), xmm3 the two `W + K` (round t
// in qword 0). The new A,B,E,F lands in ymm1, so the state registers swap
// roles each call. `VSHA512MSG1 ymm1, xmm2` adds σ0 of the following word
// to each of W[t-16..t-13] (W[t-12] from xmm2 qword 0); `VSHA512MSG2
// ymm1, ymm2` adds σ1 and yields W[t..t+3] given W[t-4..t-1] in ymm2.
//
// Registers: ymm2 ABEF, ymm3 CDGH, ymm4-ymm7 the message groups in flight,
// ymm8 W+K, ymm9/ymm10 the block's starting state, ymm11 the byte-swap
// mask, ymm12 scratch.

/// Four rounds on message group `m` with constants at `kc + 32*i`.
macro_rules! ext_rounds {
    ($m:literal, $i:literal) => {
        concat!(
            "vpaddq ymm8, ymm",
            $m,
            ", [{kc} + 32*",
            $i,
            "]\n",
            "vsha512rnds2 ymm3, ymm2, xmm8\n",
            "vperm2i128 ymm8, ymm8, ymm8, 0x01\n",
            "vsha512rnds2 ymm2, ymm3, xmm8\n",
        )
    };
}

/// Message group `x` (W[t-16..t-13]) becomes W[t..t+3], from `y`
/// (W[t-12..]), `z` (W[t-8..]) and `v` (W[t-4..t-1]).
macro_rules! ext_sched {
    ($x:literal, $y:literal, $z:literal, $v:literal) => {
        concat!(
            "vsha512msg1 ymm",
            $x,
            ", xmm",
            $y,
            "\n",
            "vperm2i128 ymm12, ymm",
            $z,
            ", ymm",
            $v,
            ", 0x21\n",
            "vpalignr ymm12, ymm12, ymm",
            $z,
            ", 8\n", // W[t-7..t-4]
            "vpaddq ymm",
            $x,
            ", ymm",
            $x,
            ", ymm12\n",
            "vsha512msg2 ymm",
            $x,
            ", ymm",
            $v,
            "\n",
        )
    };
}

/// SHA-512 compression of each block of `blocks` into `state` on the
/// SHA512 extension.
///
/// # Safety
/// Inside [`crate::simd::section_wide`], with the SHA512 extension and
/// AVX2 present.
unsafe fn compress_ext(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    if blocks.is_empty() {
        return;
    }
    // SAFETY: in a wide section on a CPU with SHA512 and AVX2; `state` is
    // 64 bytes, `blocks` holds `blocks.len()` 128-byte blocks, K2 and
    // BSWAP64 are 32-byte aligned.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm11, [{bs}]",
            "vmovdqu ymm0, [{h}]",       // a b c d (qword 0 first)
            "vmovdqu ymm1, [{h} + 32]",  // e f g h
            "vpermq ymm0, ymm0, 0x1B",   // d c b a
            "vpermq ymm1, ymm1, 0x1B",   // h g f e
            "vperm2i128 ymm2, ymm1, ymm0, 0x31", // f e b a = ABEF
            "vperm2i128 ymm3, ymm1, ymm0, 0x20", // h g d c = CDGH
            "2:",
            "vmovdqa ymm9, ymm2",
            "vmovdqa ymm10, ymm3",
            "vmovdqu ymm4, [{d}]",
            "vpshufb ymm4, ymm4, ymm11",
            "vmovdqu ymm5, [{d} + 32]",
            "vpshufb ymm5, ymm5, ymm11",
            "vmovdqu ymm6, [{d} + 64]",
            "vpshufb ymm6, ymm6, ymm11",
            "vmovdqu ymm7, [{d} + 96]",
            "vpshufb ymm7, ymm7, ymm11",
            "mov {kc}, {k}",
            "mov {pass:e}, 4",
            // Rounds 0-63, scheduling the group four ahead.
            "3:",
            ext_rounds!("4", "0"),
            ext_sched!("4", "5", "6", "7"),
            ext_rounds!("5", "1"),
            ext_sched!("5", "6", "7", "4"),
            ext_rounds!("6", "2"),
            ext_sched!("6", "7", "4", "5"),
            ext_rounds!("7", "3"),
            ext_sched!("7", "4", "5", "6"),
            "add {kc}, 128",
            "dec {pass:e}",
            "jnz 3b",
            // Rounds 64-79.
            ext_rounds!("4", "0"),
            ext_rounds!("5", "1"),
            ext_rounds!("6", "2"),
            ext_rounds!("7", "3"),
            "vpaddq ymm2, ymm2, ymm9",
            "vpaddq ymm3, ymm3, ymm10",
            "add {d}, 128",
            "dec {n}",
            "jnz 2b",
            "vperm2i128 ymm0, ymm3, ymm2, 0x31", // d c b a
            "vperm2i128 ymm1, ymm3, ymm2, 0x20", // h g f e
            "vpermq ymm0, ymm0, 0x1B",
            "vpermq ymm1, ymm1, 0x1B",
            "vmovdqu [{h}], ymm0",
            "vmovdqu [{h} + 32], ymm1",
            "vzeroupper",
            h = in(reg) state.as_mut_ptr(),
            d = inout(reg) blocks.as_ptr() => _,
            n = inout(reg) blocks.len() => _,
            k = in(reg) K2.0.as_ptr(),
            bs = in(reg) BSWAP64.0.as_ptr(),
            kc = out(reg) _,
            pass = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _,
            options(nostack),
        );
    }
}

/// 0: not checked, 1: the SHA512-extension path disagreed with FIPS 180-4
/// on this CPU, 2: it agreed.
static EXT_OK: AtomicU8 = AtomicU8::new(0);

/// Whether the SHA512-extension path computes SHA-512("abc") (FIPS 180-4
/// example) and a two-block message correctly on this CPU, checked once.
/// The path was written without hardware to run it on; this keeps a wrong
/// reading of the instruction definitions from ever producing a digest.
pub(crate) fn ext_verified() -> bool {
    match EXT_OK.load(Ordering::Relaxed) {
        2 => return true,
        1 => return false,
        _ => {}
    }
    if !caps().sha512 {
        return false;
    }
    let mut msg = [[0u8; 128]; 2];
    for (i, b) in msg.iter_mut().flatten().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(3);
    }
    let mut abc = [0u8; 128];
    abc[..3].copy_from_slice(b"abc");
    abc[3] = 0x80;
    abc[127] = 24;
    let mut want = [crate::sha512::H0, crate::sha512::H0];
    crate::sha512::Sha512::compress_block(&mut want[0], &abc);
    for b in &msg {
        crate::sha512::Sha512::compress_block(&mut want[1], b);
    }
    let mut got = [crate::sha512::H0, crate::sha512::H0];
    let ran = section_wide(false, || {
        // SAFETY: in a wide section; caps() reported SHA512 (with AVX2).
        unsafe {
            compress_ext(&mut got[0], &[abc]);
            compress_ext(&mut got[1], &msg);
        }
    })
    .is_some();
    let ok = ran && got == want;
    if ran {
        EXT_OK.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
    }
    ok
}

/// Compress `blocks` into `state` with `isa`, [`CHUNK`] blocks per
/// section. Returns false, with `state` untouched, when the CPU lacks
/// `isa` (for `Ni`, also when [`ext_verified`] failed); a refused section
/// falls back to the portable compression for that chunk.
pub(crate) fn blocks(isa: Isa, state: &mut [u64; 8], blocks: &[[u8; 128]]) -> bool {
    if !supported(isa) || (isa == Isa::Ni && !ext_verified()) {
        return false;
    }
    for chunk in blocks.chunks(CHUNK) {
        let done = match isa {
            // SAFETY: inside a wide section; SHA512 checked above.
            Isa::Ni => section_wide(false, || unsafe { compress_ext(state, chunk) }).is_some(),
            Isa::Ssse3 => {
                section(|| {
                    let mut wk = [0u64; 80];
                    for b in chunk {
                        // SAFETY: inside a section, and caps() reported SSSE3.
                        unsafe { sched_ssse3(b, &mut wk) };
                        rounds(state, &wk);
                    }
                    wk.zeroize();
                });
                true
            }
            Isa::Avx => section_wide(false, || {
                let mut wk = [0u64; 80];
                for b in chunk {
                    // SAFETY: inside a wide section, and caps() reported AVX.
                    unsafe { sched_avx(b, &mut wk) };
                    rounds(state, &wk);
                }
                wk.zeroize();
            })
            .is_some(),
            Isa::Avx2 => section_wide(false, || {
                let mut wa = [0u64; 80];
                let mut wb = [0u64; 80];
                let mut pairs = chunk.chunks_exact(2);
                for p in &mut pairs {
                    // SAFETY: inside a wide section, and caps() reported AVX2.
                    unsafe { sched_avx2(&p[0], &p[1], &mut wa, &mut wb) };
                    rounds(state, &wa);
                    rounds(state, &wb);
                }
                if let [last] = pairs.remainder() {
                    // SAFETY: as above; the second lane is a dummy.
                    unsafe { sched_avx2(last, last, &mut wa, &mut wb) };
                    rounds(state, &wa);
                }
                wa.zeroize();
                wb.zeroize();
            })
            .is_some(),
        };
        if !done {
            for b in chunk {
                crate::sha512::Sha512::compress_block(state, b);
            }
        }
    }
    true
}

/// The library path ([`crate::sha512::Sha512`]): the fastest variant for
/// `n` blocks, or `None` for the portable code.
pub(crate) fn best(n: usize) -> Option<Isa> {
    let c = caps();
    if c.sha512 && n >= 2 && ext_verified() {
        Some(Isa::Ni)
    } else if c.avx2 && n >= 4 {
        Some(Isa::Avx2)
    } else if c.avx && n >= 4 {
        Some(Isa::Avx)
    } else if c.ssse3 && n >= 2 {
        Some(Isa::Ssse3)
    } else {
        None
    }
}

/// Library dispatch: compress `b` on the best path, or return false for
/// the caller's portable loop.
pub(crate) fn lib_blocks(state: &mut [u64; 8], b: &[[u8; 128]]) -> bool {
    match best(b.len()) {
        Some(isa) => blocks(isa, state, b),
        None => false,
    }
}

/// One-block `W + K` for PBKDF2's two-compressions-per-iteration loop
/// (`crate::pbkdf2`), which has no second block to pair with: the SSSE3
/// or AVX schedule, already inside the caller's section.
///
/// # Safety
/// Inside [`crate::simd::section`] for [`Isa::Ssse3`], inside
/// [`crate::simd::section_wide`] for [`Isa::Avx`]; `isa` supported.
pub(crate) unsafe fn compress_one(isa: Isa, state: &mut [u64; 8], block: &[u8; 128]) {
    let mut wk = [0u64; 80];
    match isa {
        // SAFETY: the caller's contract.
        Isa::Avx => unsafe { sched_avx(block, &mut wk) },
        // SAFETY: the caller's contract.
        _ => unsafe { sched_ssse3(block, &mut wk) },
    }
    rounds(state, &wk);
    wk.zeroize();
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    fn data(seed: u64, n: usize) -> Vec<[u8; 128]> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                let mut b = [0u8; 128];
                for byte in b.iter_mut() {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    *byte = x as u8;
                }
                b
            })
            .collect()
    }

    #[test]
    fn every_isa_matches_portable() {
        for isa in [Isa::Ssse3, Isa::Avx, Isa::Avx2, Isa::Ni] {
            if !supported(isa) {
                std::eprintln!("{isa:?} not on this CPU; skipped");
                continue;
            }
            for n in [1usize, 2, 3, 7, 16, 17, 33] {
                let input = data(n as u64 * 77 + 1, n);
                let mut want = crate::sha512::H0;
                let mut got = want;
                for b in &input {
                    crate::sha512::Sha512::compress_block(&mut want, b);
                }
                assert!(blocks(isa, &mut got, &input));
                assert_eq!(got, want, "{isa:?} n={n}");
            }
        }
    }

    #[test]
    fn one_block_schedules_match_portable() {
        for isa in [Isa::Ssse3, Isa::Avx] {
            if !supported(isa) {
                continue;
            }
            let input = data(5, 3);
            let mut want = crate::sha512::H0;
            let mut got = want;
            for b in &input {
                crate::sha512::Sha512::compress_block(&mut want, b);
                // SAFETY: host test; the process owns its registers.
                unsafe { compress_one(isa, &mut got, b) };
            }
            assert_eq!(got, want, "{isa:?}");
        }
    }
}
