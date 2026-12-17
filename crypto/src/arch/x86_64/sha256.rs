// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/sha256.h,
// lib/crypto/x86/sha256-ni-asm.S, lib/crypto/x86/sha256-avx2-asm.S,
// lib/crypto/x86/sha256-avx-asm.S, lib/crypto/x86/sha256-ssse3-asm.S
// (which variants exist and how they are selected; no code taken).
// Linux kernel credits: see LICENSES.md.

//! x86 SHA-224/256 back ends: SHA-NI ([`crate::sha256::Sha256::compress_ni`])
//! and the SSSE3, AVX and AVX2 paths for CPUs without it.
//!
//! The SSSE3/AVX/AVX2 paths follow the approach of Intel's "Fast SHA-256
//! Implementations on Intel Architecture Processors" (Guilford, Gulley,
//! Gopal, Yap, Wolrich; 2012): the message schedule
//! `W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]` (FIPS 180-4 §6.2.2)
//! is computed four words per vector, with the round constants added, and
//! the 64 rounds consume `W[t] + K[t]` in scalar code. The schedule is about
//! a third of a portable compression; AVX2 computes two blocks' schedules
//! at once, one per 128-bit lane. Within a group of four words the last two
//! depend on the first two through σ1(W[t-2]), so σ1 is applied in two
//! halves.
//!
//! All vector code runs in [`crate::simd::section`] (SSSE3) or
//! [`crate::simd::section_wide`] (AVX, AVX2), at most [`CHUNK`] blocks per
//! section. The `W + K` buffers are message-derived (for HMAC, key-derived)
//! and are zeroed before each section ends.

use zeroize::Zeroize;

use super::hashes::Isa;
use crate::simd::{caps, section, section_wide};

/// Blocks per section: 2 KiB of input, a few microseconds of masked
/// interrupts.
const CHUNK: usize = 32;

#[repr(C, align(32))]
struct Align32<T>(T);

/// `K` (FIPS 180-4 §4.2.2), four constants per 16 bytes.
static K4: Align32<[u32; 64]> = Align32(crate::sha256::K);

/// `K` with each group of four repeated in both 128-bit lanes, for the
/// two-block AVX2 schedule.
static K8: Align32<[u32; 128]> = {
    let mut t = [0u32; 128];
    let mut g = 0;
    while g < 16 {
        let mut i = 0;
        while i < 4 {
            t[8 * g + i] = crate::sha256::K[4 * g + i];
            t[8 * g + 4 + i] = crate::sha256::K[4 * g + i];
            i += 1;
        }
        g += 1;
    }
    Align32(t)
};

/// `pshufb` mask that byte-swaps each dword, in both lanes: message words
/// are big-endian (FIPS 180-4 §3.1).
static BSWAP32: Align32<[u8; 32]> = Align32([
    3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15,
    14, 13, 12,
]);

/// Whether this CPU can run `isa` for SHA-256.
pub(crate) fn supported(isa: Isa) -> bool {
    let c = caps();
    match isa {
        Isa::Ssse3 => c.ssse3,
        Isa::Avx => c.avx,
        Isa::Avx2 => c.avx2,
        Isa::Ni => c.sha256,
    }
}

/// The 64 rounds of one block given `wk[t] = W[t] + K[t]`, and the
/// feed-forward (FIPS 180-4 §6.2.2 steps 2-4).
#[inline(always)]
fn rounds(state: &mut [u32; 8], wk: &[u32; 64]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for &w in wk {
        let t1 = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(w);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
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

// ── Legacy SSE (SSSE3) schedule ────────────────────────────────────
//
// xmm0-xmm3 hold W[t-16..t] in four groups, xmm4-xmm6 are scratch,
// xmm7 is the byte-swap mask.

/// `dst = (src ror r1) ^ (src ror r2) ^ (src >> s)`, the shift pairs
/// spelled out (`l = 32 - r`). Destroys `src` and xmm6.
macro_rules! sigma_sse {
    ($dst:literal, $src:literal, $r1:literal, $l1:literal, $r2:literal, $l2:literal, $s:literal) => {
        concat!(
            "movdqa ",
            $dst,
            ", ",
            $src,
            "\n",
            "psrld ",
            $dst,
            ", ",
            $r1,
            "\n",
            "movdqa xmm6, ",
            $src,
            "\n",
            "pslld xmm6, ",
            $l1,
            "\n",
            "pxor ",
            $dst,
            ", xmm6\n",
            "movdqa xmm6, ",
            $src,
            "\n",
            "psrld xmm6, ",
            $r2,
            "\n",
            "pxor ",
            $dst,
            ", xmm6\n",
            "movdqa xmm6, ",
            $src,
            "\n",
            "pslld xmm6, ",
            $l2,
            "\n",
            "pxor ",
            $dst,
            ", xmm6\n",
            "psrld ",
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

/// One schedule group: `x0` (W[t-16..t-12]) becomes W[t..t+4]; its
/// `W + K` is stored at `wk + o + 16 * i`.
macro_rules! group_sse {
    ($x0:literal, $x1:literal, $x2:literal, $x3:literal, $i:literal) => {
        concat!(
            "movdqa xmm4, ",
            $x1,
            "\n",
            "palignr xmm4, ",
            $x0,
            ", 4\n", // W[t-15..t-11]
            "movdqa xmm5, ",
            $x3,
            "\n",
            "palignr xmm5, ",
            $x2,
            ", 4\n", // W[t-7..t-3]
            "paddd ",
            $x0,
            ", xmm5\n",
            sigma_sse!("xmm5", "xmm4", "7", "25", "18", "14", "3"),
            "paddd ",
            $x0,
            ", xmm5\n",
            // σ1 of W[t-2], W[t-1] into the low half.
            "pshufd xmm4, ",
            $x3,
            ", 0xEE\n",
            sigma_sse!("xmm5", "xmm4", "17", "15", "19", "13", "10"),
            "movq xmm5, xmm5\n",
            "paddd ",
            $x0,
            ", xmm5\n",
            // σ1 of the new W[t], W[t+1] into the high half.
            "pshufd xmm4, ",
            $x0,
            ", 0x44\n",
            sigma_sse!("xmm5", "xmm4", "17", "15", "19", "13", "10"),
            "pslldq xmm5, 8\n",
            "paddd ",
            $x0,
            ", xmm5\n",
            "movdqa xmm4, ",
            $x0,
            "\n",
            "paddd xmm4, [{kc} + 16*",
            $i,
            "]\n",
            "movdqu [{wk} + {o} + 16*",
            $i,
            "], xmm4\n",
        )
    };
}

/// `W + K` of one block on SSSE3.
///
/// # Safety
/// Inside [`crate::simd::section`], with SSSE3 present.
unsafe fn sched_ssse3(block: &[u8; 64], wk: &mut [u32; 64]) {
    // SAFETY: the caller is in a section on an SSSE3 CPU; `block` is 64
    // readable bytes, `wk` 256 writable bytes, K4/BSWAP32 are aligned for
    // the m128 operands.
    unsafe {
        core::arch::asm!(
            "movdqa xmm7, [{bs}]",
            "movdqu xmm0, [{p}]",
            "pshufb xmm0, xmm7",
            "movdqu xmm1, [{p} + 16]",
            "pshufb xmm1, xmm7",
            "movdqu xmm2, [{p} + 32]",
            "pshufb xmm2, xmm7",
            "movdqu xmm3, [{p} + 48]",
            "pshufb xmm3, xmm7",
            "movdqa xmm4, xmm0",
            "paddd xmm4, [{k}]",
            "movdqu [{wk}], xmm4",
            "movdqa xmm4, xmm1",
            "paddd xmm4, [{k} + 16]",
            "movdqu [{wk} + 16], xmm4",
            "movdqa xmm4, xmm2",
            "paddd xmm4, [{k} + 32]",
            "movdqu [{wk} + 32], xmm4",
            "movdqa xmm4, xmm3",
            "paddd xmm4, [{k} + 48]",
            "movdqu [{wk} + 48], xmm4",
            "lea {kc}, [{k} + 64]",
            "mov {o:e}, 64",
            "2:",
            group_sse!("xmm0", "xmm1", "xmm2", "xmm3", "0"),
            group_sse!("xmm1", "xmm2", "xmm3", "xmm0", "1"),
            group_sse!("xmm2", "xmm3", "xmm0", "xmm1", "2"),
            group_sse!("xmm3", "xmm0", "xmm1", "xmm2", "3"),
            "add {kc}, 64",
            "add {o:e}, 64",
            "cmp {o:e}, 256",
            "jne 2b",
            bs = in(reg) BSWAP32.0.as_ptr(),
            k = in(reg) K4.0.as_ptr(),
            p = in(reg) block.as_ptr(),
            wk = in(reg) wk.as_mut_ptr(),
            kc = out(reg) _,
            o = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            options(nostack),
        );
    }
}

// ── VEX (AVX: one block in xmm; AVX2: two blocks in ymm) ───────────

/// VEX form of [`sigma_sse`] on register width `$w` (`xmm`/`ymm`);
/// leaves `src` intact. Scratch: register 6.
macro_rules! sigma_vex {
    ($w:literal, $dst:literal, $src:literal, $r1:literal, $l1:literal, $r2:literal, $l2:literal, $s:literal) => {
        concat!(
            "vpsrld ", $w, $dst, ", ", $w, $src, ", ", $r1, "\n", "vpslld ", $w, "6, ", $w, $src,
            ", ", $l1, "\n", "vpxor ", $w, $dst, ", ", $w, $dst, ", ", $w, "6\n", "vpsrld ", $w,
            "6, ", $w, $src, ", ", $r2, "\n", "vpxor ", $w, $dst, ", ", $w, $dst, ", ", $w, "6\n",
            "vpslld ", $w, "6, ", $w, $src, ", ", $l2, "\n", "vpxor ", $w, $dst, ", ", $w, $dst,
            ", ", $w, "6\n", "vpsrld ", $w, "6, ", $w, $src, ", ", $s, "\n", "vpxor ", $w, $dst,
            ", ", $w, $dst, ", ", $w, "6\n",
        )
    };
}

/// The group computation shared by AVX and AVX2 (registers by number,
/// width `$w`); `$lowhalf` keeps the low 64 bits of each lane of
/// register 5. Leaves W[t..t+4] in `x0`.
macro_rules! group_vex_core {
    ($w:literal, $x0:literal, $x1:literal, $x2:literal, $x3:literal, $lowhalf:expr) => {
        concat!(
            "vpalignr ",
            $w,
            "4, ",
            $w,
            $x1,
            ", ",
            $w,
            $x0,
            ", 4\n",
            "vpalignr ",
            $w,
            "5, ",
            $w,
            $x3,
            ", ",
            $w,
            $x2,
            ", 4\n",
            "vpaddd ",
            $w,
            $x0,
            ", ",
            $w,
            $x0,
            ", ",
            $w,
            "5\n",
            sigma_vex!($w, "5", "4", "7", "25", "18", "14", "3"),
            "vpaddd ",
            $w,
            $x0,
            ", ",
            $w,
            $x0,
            ", ",
            $w,
            "5\n",
            "vpshufd ",
            $w,
            "4, ",
            $w,
            $x3,
            ", 0xEE\n",
            sigma_vex!($w, "5", "4", "17", "15", "19", "13", "10"),
            $lowhalf,
            "vpaddd ",
            $w,
            $x0,
            ", ",
            $w,
            $x0,
            ", ",
            $w,
            "5\n",
            "vpshufd ",
            $w,
            "4, ",
            $w,
            $x0,
            ", 0x44\n",
            sigma_vex!($w, "5", "4", "17", "15", "19", "13", "10"),
            "vpslldq ",
            $w,
            "5, ",
            $w,
            "5, 8\n",
            "vpaddd ",
            $w,
            $x0,
            ", ",
            $w,
            $x0,
            ", ",
            $w,
            "5\n",
        )
    };
}

macro_rules! group_avx {
    ($x0:literal, $x1:literal, $x2:literal, $x3:literal, $i:literal) => {
        concat!(
            group_vex_core!("xmm", $x0, $x1, $x2, $x3, "vmovq xmm5, xmm5\n"),
            "vpaddd xmm4, xmm",
            $x0,
            ", [{kc} + 16*",
            $i,
            "]\n",
            "vmovdqu [{wk} + {o} + 16*",
            $i,
            "], xmm4\n",
        )
    };
}

macro_rules! group_avx2 {
    ($x0:literal, $x1:literal, $x2:literal, $x3:literal, $i:literal) => {
        concat!(
            group_vex_core!(
                "ymm",
                $x0,
                $x1,
                $x2,
                $x3,
                "vpblendd ymm5, ymm5, ymm14, 0xCC\n"
            ),
            "vpaddd ymm4, ymm",
            $x0,
            ", [{kc} + 32*",
            $i,
            "]\n",
            "vmovdqu [{wa} + {o} + 16*",
            $i,
            "], xmm4\n",
            "vextracti128 [{wb} + {o} + 16*",
            $i,
            "], ymm4, 1\n",
        )
    };
}

/// `W + K` of one block on AVX (VEX-128).
///
/// # Safety
/// Inside [`crate::simd::section_wide`], with AVX present.
unsafe fn sched_avx(block: &[u8; 64], wk: &mut [u32; 64]) {
    // SAFETY: as `sched_ssse3`, in a wide section on an AVX CPU.
    unsafe {
        core::arch::asm!(
            "vmovdqa xmm7, [{bs}]",
            "vmovdqu xmm0, [{p}]",
            "vpshufb xmm0, xmm0, xmm7",
            "vmovdqu xmm1, [{p} + 16]",
            "vpshufb xmm1, xmm1, xmm7",
            "vmovdqu xmm2, [{p} + 32]",
            "vpshufb xmm2, xmm2, xmm7",
            "vmovdqu xmm3, [{p} + 48]",
            "vpshufb xmm3, xmm3, xmm7",
            "vpaddd xmm4, xmm0, [{k}]",
            "vmovdqu [{wk}], xmm4",
            "vpaddd xmm4, xmm1, [{k} + 16]",
            "vmovdqu [{wk} + 16], xmm4",
            "vpaddd xmm4, xmm2, [{k} + 32]",
            "vmovdqu [{wk} + 32], xmm4",
            "vpaddd xmm4, xmm3, [{k} + 48]",
            "vmovdqu [{wk} + 48], xmm4",
            "lea {kc}, [{k} + 64]",
            "mov {o:e}, 64",
            "2:",
            group_avx!("0", "1", "2", "3", "0"),
            group_avx!("1", "2", "3", "0", "1"),
            group_avx!("2", "3", "0", "1", "2"),
            group_avx!("3", "0", "1", "2", "3"),
            "add {kc}, 64",
            "add {o:e}, 64",
            "cmp {o:e}, 256",
            "jne 2b",
            bs = in(reg) BSWAP32.0.as_ptr(),
            k = in(reg) K4.0.as_ptr(),
            p = in(reg) block.as_ptr(),
            wk = in(reg) wk.as_mut_ptr(),
            kc = out(reg) _,
            o = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            options(nostack),
        );
    }
}

/// `W + K` of blocks `a` and `b` on AVX2, `a` in the low lanes.
///
/// # Safety
/// Inside [`crate::simd::section_wide`], with AVX2 present.
unsafe fn sched_avx2(a: &[u8; 64], b: &[u8; 64], wa: &mut [u32; 64], wb: &mut [u32; 64]) {
    // SAFETY: as `sched_ssse3`, in a wide section on an AVX2 CPU; K8 and
    // BSWAP32 are 32-byte aligned for the m256 operands.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm7, [{bs}]",
            "vpxor ymm14, ymm14, ymm14",
            "vmovdqu xmm0, [{pa}]",
            "vinserti128 ymm0, ymm0, [{pb}], 1",
            "vpshufb ymm0, ymm0, ymm7",
            "vmovdqu xmm1, [{pa} + 16]",
            "vinserti128 ymm1, ymm1, [{pb} + 16], 1",
            "vpshufb ymm1, ymm1, ymm7",
            "vmovdqu xmm2, [{pa} + 32]",
            "vinserti128 ymm2, ymm2, [{pb} + 32], 1",
            "vpshufb ymm2, ymm2, ymm7",
            "vmovdqu xmm3, [{pa} + 48]",
            "vinserti128 ymm3, ymm3, [{pb} + 48], 1",
            "vpshufb ymm3, ymm3, ymm7",
            "vpaddd ymm4, ymm0, [{k}]",
            "vmovdqu [{wa}], xmm4",
            "vextracti128 [{wb}], ymm4, 1",
            "vpaddd ymm4, ymm1, [{k} + 32]",
            "vmovdqu [{wa} + 16], xmm4",
            "vextracti128 [{wb} + 16], ymm4, 1",
            "vpaddd ymm4, ymm2, [{k} + 64]",
            "vmovdqu [{wa} + 32], xmm4",
            "vextracti128 [{wb} + 32], ymm4, 1",
            "vpaddd ymm4, ymm3, [{k} + 96]",
            "vmovdqu [{wa} + 48], xmm4",
            "vextracti128 [{wb} + 48], ymm4, 1",
            "lea {kc}, [{k} + 128]",
            "mov {o:e}, 64",
            "2:",
            group_avx2!("0", "1", "2", "3", "0"),
            group_avx2!("1", "2", "3", "0", "1"),
            group_avx2!("2", "3", "0", "1", "2"),
            group_avx2!("3", "0", "1", "2", "3"),
            "add {kc}, 128",
            "add {o:e}, 64",
            "cmp {o:e}, 256",
            "jne 2b",
            "vzeroupper",
            bs = in(reg) BSWAP32.0.as_ptr(),
            k = in(reg) K8.0.as_ptr(),
            pa = in(reg) a.as_ptr(),
            pb = in(reg) b.as_ptr(),
            wa = in(reg) wa.as_mut_ptr(),
            wb = in(reg) wb.as_mut_ptr(),
            kc = out(reg) _,
            o = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm14") _,
            options(nostack),
        );
    }
}

/// Compress `blocks` into `state` with `isa`, [`CHUNK`] blocks per
/// section. Returns false, with `state` untouched, when the CPU lacks
/// `isa`; a section the kernel refuses falls back to the portable
/// compression for that chunk, so a true return always means every block
/// was compressed.
pub(crate) fn blocks(isa: Isa, state: &mut [u32; 8], blocks: &[[u8; 64]]) -> bool {
    if !supported(isa) {
        return false;
    }
    for chunk in blocks.chunks(CHUNK) {
        let done = match isa {
            Isa::Ni => {
                // SAFETY: inside a section, and caps() reported SHA-NI.
                section(|| unsafe { crate::sha256::Sha256::compress_ni(state, chunk) });
                true
            }
            Isa::Ssse3 => {
                section(|| {
                    let mut wk = [0u32; 64];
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
                let mut wk = [0u32; 64];
                for b in chunk {
                    // SAFETY: inside a wide section, and caps() reported AVX.
                    unsafe { sched_avx(b, &mut wk) };
                    rounds(state, &wk);
                }
                wk.zeroize();
            })
            .is_some(),
            Isa::Avx2 => section_wide(false, || {
                let mut wa = [0u32; 64];
                let mut wb = [0u32; 64];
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
                crate::sha256::Sha256::compress_portable(state, b);
            }
        }
    }
    true
}

/// The library path ([`crate::sha256::Sha256`]): the fastest variant this
/// CPU has for `n` blocks, or `None` for the portable code. SHA-NI wins
/// from one block; the schedule-only paths pay for their section from a
/// few blocks on (a wide section saves and restores the whole XSAVE
/// image).
pub(crate) fn best(n: usize) -> Option<Isa> {
    let c = caps();
    if c.sha256 {
        Some(Isa::Ni)
    } else if c.avx2 && n >= 8 {
        Some(Isa::Avx2)
    } else if c.avx && n >= 8 {
        Some(Isa::Avx)
    } else if c.ssse3 && n >= 4 {
        Some(Isa::Ssse3)
    } else {
        None
    }
}

/// Library dispatch: compress `b` on the best path, or return false for
/// the caller's portable loop.
pub(crate) fn lib_blocks(state: &mut [u32; 8], b: &[[u8; 64]]) -> bool {
    match best(b.len()) {
        Some(isa) => blocks(isa, state, b),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    fn data(seed: u64, n: usize) -> Vec<[u8; 64]> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                let mut b = [0u8; 64];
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
            for n in [1usize, 2, 3, 7, 32, 33, 65] {
                let input = data(n as u64 * 31 + 7, n);
                let mut want = [1u32, 2, 3, 4, 5, 6, 7, 8];
                let mut got = want;
                for b in &input {
                    crate::sha256::Sha256::compress_portable(&mut want, b);
                }
                assert!(blocks(isa, &mut got, &input));
                assert_eq!(got, want, "{isa:?} n={n}");
            }
        }
    }
}
