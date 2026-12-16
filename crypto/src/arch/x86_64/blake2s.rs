// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/blake2s.h,
// lib/crypto/x86/blake2s-core.S (which variants exist: SSSE3 and
// AVX-512VL; no code taken).
// Linux kernel credits: see LICENSES.md.

//! x86 BLAKE2s compression (RFC 7693 §3.2) on SSSE3 and AVX-512VL.
//!
//! The 4×4 state sits one row per `xmm` register (`a` = v0..v3, `b` =
//! v4..v7, `c` = v8..v11, `d` = v12..v15), so one vector G step runs the
//! four column G functions; rotating rows `b`, `c`, `d` by one, two and
//! three lanes (`pshufd`) lines up the diagonals for the second half of
//! the round, and the inverse rotation restores the columns. The message
//! words are gathered per round in the order the eight G calls consume
//! them ([`PERM`]) before the vector code runs. Rotations by 16 and 8 are
//! byte shuffles (`pshufb`) on SSSE3, by 12 and 7 shift pairs;
//! AVX-512VL rotates every distance with `vprord`.
//!
//! The AVX-512 path has not run on hardware yet (this machine has no
//! AVX-512): it is checked against the portable compression once before
//! first use ([`avx512_verified`]), besides the registration self-test.

use core::sync::atomic::{AtomicU8, Ordering};

use zeroize::Zeroize;

use crate::blake2::{blake2s_compress_portable, IV_S, SIGMA};
use crate::simd::{caps, section, section_wide};

/// Blocks per section (4 KiB).
const CHUNK: usize = 64;

/// Which instruction set compresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum B2sIsa {
    /// Legacy-SSE encodings up to SSSE3.
    Ssse3,
    /// AVX-512F + VL (`vprord` on `xmm`).
    Avx512,
}

#[repr(C, align(16))]
struct Align16<T>(T);

/// For each round, the message word indices in G-call order: x of G0..G3,
/// y of G0..G3, x of G4..G7, y of G4..G7 (RFC 7693 §3.1-3.2).
const PERM: [[u8; 16]; 10] = {
    let mut p = [[0u8; 16]; 10];
    let mut r = 0;
    while r < 10 {
        let mut i = 0;
        while i < 4 {
            p[r][i] = SIGMA[r][2 * i];
            p[r][4 + i] = SIGMA[r][2 * i + 1];
            p[r][8 + i] = SIGMA[r][8 + 2 * i];
            p[r][12 + i] = SIGMA[r][9 + 2 * i];
            i += 1;
        }
        r += 1;
    }
    p
};

static IV: Align16<[u32; 8]> = Align16(IV_S);

/// `pshufb` masks: rotate each dword right by 16 and by 8 bits.
static ROT16: Align16<[u8; 16]> = Align16([2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13]);
static ROT8: Align16<[u8; 16]> = Align16([1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12]);

/// Whether this CPU can run `isa`.
pub(crate) fn supported(isa: B2sIsa) -> bool {
    let c = caps();
    match isa {
        B2sIsa::Ssse3 => c.ssse3,
        B2sIsa::Avx512 => c.avx512,
    }
}

/// The message of `block` gathered for all ten rounds.
fn permute(block: &[u8; 64], mp: &mut Align16<[u32; 160]>) {
    let mut m = [0u32; 16];
    for (w, c) in m.iter_mut().zip(block.chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    for (r, row) in PERM.iter().enumerate() {
        for (i, &j) in row.iter().enumerate() {
            mp.0[16 * r + i] = m[j as usize];
        }
    }
    m.zeroize();
}

/// Half a round on SSSE3: G on the four columns (or diagonals) with the
/// message vectors at `m + 16*x` and `m + 16*y`.
macro_rules! half_ssse3 {
    ($x:literal, $y:literal) => {
        concat!(
            "paddd xmm0, [{m} + 16*",
            $x,
            "]\n",
            "paddd xmm0, xmm1\n",
            "pxor xmm3, xmm0\n",
            "pshufb xmm3, xmm6\n",
            "paddd xmm2, xmm3\n",
            "pxor xmm1, xmm2\n",
            "movdqa xmm4, xmm1\n",
            "psrld xmm1, 12\n",
            "pslld xmm4, 20\n",
            "por xmm1, xmm4\n",
            "paddd xmm0, [{m} + 16*",
            $y,
            "]\n",
            "paddd xmm0, xmm1\n",
            "pxor xmm3, xmm0\n",
            "pshufb xmm3, xmm7\n",
            "paddd xmm2, xmm3\n",
            "pxor xmm1, xmm2\n",
            "movdqa xmm4, xmm1\n",
            "psrld xmm1, 7\n",
            "pslld xmm4, 25\n",
            "por xmm1, xmm4\n",
        )
    };
}

macro_rules! half_avx512 {
    ($x:literal, $y:literal) => {
        concat!(
            "vpaddd xmm0, xmm0, [{m} + 16*",
            $x,
            "]\n",
            "vpaddd xmm0, xmm0, xmm1\n",
            "vpxor xmm3, xmm3, xmm0\n",
            "vprord xmm3, xmm3, 16\n",
            "vpaddd xmm2, xmm2, xmm3\n",
            "vpxor xmm1, xmm1, xmm2\n",
            "vprord xmm1, xmm1, 12\n",
            "vpaddd xmm0, xmm0, [{m} + 16*",
            $y,
            "]\n",
            "vpaddd xmm0, xmm0, xmm1\n",
            "vpxor xmm3, xmm3, xmm0\n",
            "vprord xmm3, xmm3, 8\n",
            "vpaddd xmm2, xmm2, xmm3\n",
            "vpxor xmm1, xmm1, xmm2\n",
            "vprord xmm1, xmm1, 7\n",
        )
    };
}

/// One block's ten rounds on SSSE3, `tf` = (t lo, t hi, f0, f1).
///
/// # Safety
/// Inside [`crate::simd::section`], with SSSE3 present.
unsafe fn block_ssse3(h: &mut [u32; 8], tf: &Align16<[u32; 4]>, mp: &Align16<[u32; 160]>) {
    // SAFETY: in a section on an SSSE3 CPU; `h` is 32 bytes, `mp` 640
    // aligned bytes, the constants 16-byte aligned.
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{h}]",
            "movdqu xmm1, [{h} + 16]",
            "movdqa xmm2, [{iv}]",
            "movdqa xmm3, [{iv} + 16]",
            "pxor xmm3, [{tf}]",
            "movdqa xmm6, [{r16}]",
            "movdqa xmm7, [{r8}]",
            "mov {n:e}, 10",
            "2:",
            half_ssse3!("0", "1"),
            "pshufd xmm1, xmm1, 0x39",
            "pshufd xmm2, xmm2, 0x4E",
            "pshufd xmm3, xmm3, 0x93",
            half_ssse3!("2", "3"),
            "pshufd xmm1, xmm1, 0x93",
            "pshufd xmm2, xmm2, 0x4E",
            "pshufd xmm3, xmm3, 0x39",
            "add {m}, 64",
            "dec {n:e}",
            "jnz 2b",
            "pxor xmm0, xmm2",
            "pxor xmm1, xmm3",
            "movdqu xmm4, [{h}]",
            "pxor xmm0, xmm4",
            "movdqu [{h}], xmm0",
            "movdqu xmm4, [{h} + 16]",
            "pxor xmm1, xmm4",
            "movdqu [{h} + 16], xmm1",
            h = in(reg) h.as_mut_ptr(),
            tf = in(reg) tf.0.as_ptr(),
            m = inout(reg) mp.0.as_ptr() => _,
            iv = in(reg) IV.0.as_ptr(),
            r16 = in(reg) ROT16.0.as_ptr(),
            r8 = in(reg) ROT8.0.as_ptr(),
            n = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm6") _, out("xmm7") _,
            options(nostack),
        );
    }
}

/// One block's ten rounds on AVX-512VL.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] with `avx512`, on an AVX-512
/// F/VL CPU.
unsafe fn block_avx512(h: &mut [u32; 8], tf: &Align16<[u32; 4]>, mp: &Align16<[u32; 160]>) {
    // SAFETY: as `block_ssse3`, in an AVX-512 section.
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm0, [{h}]",
            "vmovdqu xmm1, [{h} + 16]",
            "vmovdqa xmm2, [{iv}]",
            "vmovdqa xmm3, [{iv} + 16]",
            "vpxor xmm3, xmm3, [{tf}]",
            "mov {n:e}, 10",
            "2:",
            half_avx512!("0", "1"),
            "vpshufd xmm1, xmm1, 0x39",
            "vpshufd xmm2, xmm2, 0x4E",
            "vpshufd xmm3, xmm3, 0x93",
            half_avx512!("2", "3"),
            "vpshufd xmm1, xmm1, 0x93",
            "vpshufd xmm2, xmm2, 0x4E",
            "vpshufd xmm3, xmm3, 0x39",
            "add {m}, 64",
            "dec {n:e}",
            "jnz 2b",
            "vpxor xmm0, xmm0, xmm2",
            "vpxor xmm1, xmm1, xmm3",
            "vpxor xmm0, xmm0, [{h}]",
            "vpxor xmm1, xmm1, [{h} + 16]",
            "vmovdqu [{h}], xmm0",
            "vmovdqu [{h} + 16], xmm1",
            "vzeroupper",
            h = in(reg) h.as_mut_ptr(),
            tf = in(reg) tf.0.as_ptr(),
            m = inout(reg) mp.0.as_ptr() => _,
            iv = in(reg) IV.0.as_ptr(),
            n = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            options(nostack),
        );
    }
}

/// The blocks of one section.
fn run(isa: B2sIsa, h: &mut [u32; 8], t: &mut u64, f0: u32, blocks: &[[u8; 64]], inc: u32) {
    let mut mp = Align16([0u32; 160]);
    let mut tf = Align16([0u32; 4]);
    for b in blocks {
        *t = t.wrapping_add(u64::from(inc));
        tf.0 = [*t as u32, (*t >> 32) as u32, f0, 0];
        permute(b, &mut mp);
        match isa {
            // SAFETY: the caller entered the section `isa` needs.
            B2sIsa::Ssse3 => unsafe { block_ssse3(h, &tf, &mp) },
            // SAFETY: as above.
            B2sIsa::Avx512 => unsafe { block_avx512(h, &tf, &mp) },
        }
    }
    mp.0.zeroize();
}

/// BLAKE2s-compress `blocks` with `isa` (Linux `blake2s_compress`: `inc`
/// added to the counter before each block, finalization flag `f0`).
/// Returns false, with nothing changed, when the CPU lacks `isa`; a
/// refused section runs that chunk in portable code.
pub(crate) fn compress(
    isa: B2sIsa,
    h: &mut [u32; 8],
    t: &mut u64,
    f0: u32,
    blocks: &[[u8; 64]],
    inc: u32,
) -> bool {
    if !supported(isa) || (isa == B2sIsa::Avx512 && !avx512_verified()) {
        return false;
    }
    for chunk in blocks.chunks(CHUNK) {
        match isa {
            B2sIsa::Ssse3 => section(|| run(isa, h, t, f0, chunk, inc)),
            B2sIsa::Avx512 => {
                // `run` advances `t` per block, so it only runs if the
                // section was granted.
                if section_wide(true, || run(isa, h, t, f0, chunk, inc)).is_none() {
                    blake2s_compress_portable(h, t, f0, chunk, inc);
                }
            }
        }
    }
    true
}

/// 0: not checked, 1: the AVX-512 path disagreed with the portable code,
/// 2: it agreed.
static AVX512_OK: AtomicU8 = AtomicU8::new(0);

/// Whether the AVX-512 compression matches the portable one on this CPU
/// (one keyed-shape block, one final block), checked once.
pub(crate) fn avx512_verified() -> bool {
    match AVX512_OK.load(Ordering::Relaxed) {
        2 => return true,
        1 => return false,
        _ => {}
    }
    if !caps().avx512 {
        return false;
    }
    let mut blocks = [[0u8; 64]; 2];
    for (i, b) in blocks.iter_mut().flatten().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(1);
    }
    let (mut hw, mut tw) = (IV_S, 0u64);
    blake2s_compress_portable(&mut hw, &mut tw, 0, &blocks[..1], 64);
    blake2s_compress_portable(&mut hw, &mut tw, !0, &blocks[1..], 17);
    let (mut hg, mut tg) = (IV_S, 0u64);
    let ran = section_wide(true, || {
        run(B2sIsa::Avx512, &mut hg, &mut tg, 0, &blocks[..1], 64);
        run(B2sIsa::Avx512, &mut hg, &mut tg, !0, &blocks[1..], 17);
    })
    .is_some();
    let ok = ran && hg == hw && tg == tw;
    if ran {
        AVX512_OK.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
    }
    ok
}

/// Library dispatch ([`crate::blake2::blake2s_compress`]): AVX-512 for
/// four blocks or more (its section saves the whole AVX-512 register
/// file), else SSSE3; false for the portable code.
pub(crate) fn lib_compress(
    h: &mut [u32; 8],
    t: &mut u64,
    f0: u32,
    blocks: &[[u8; 64]],
    inc: u32,
) -> bool {
    let c = caps();
    if c.avx512 && blocks.len() >= 4 && compress(B2sIsa::Avx512, h, t, f0, blocks, inc) {
        return true;
    }
    c.ssse3 && compress(B2sIsa::Ssse3, h, t, f0, blocks, inc)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn ssse3_matches_portable() {
        if !supported(B2sIsa::Ssse3) {
            return;
        }
        let blocks: Vec<[u8; 64]> = (0..70u32)
            .map(|i| core::array::from_fn(|j| (i * 31 + j as u32 * 7) as u8))
            .collect();
        for (n, f0, inc) in [(1usize, 0u32, 64u32), (3, 0, 64), (70, 0, 64), (1, !0, 5)] {
            let (mut hw, mut tw) = ([7u32, 6, 5, 4, 3, 2, 1, 0], 0xffff_fff0u64);
            let (mut hg, mut tg) = (hw, tw);
            blake2s_compress_portable(&mut hw, &mut tw, f0, &blocks[..n], inc);
            assert!(compress(
                B2sIsa::Ssse3,
                &mut hg,
                &mut tg,
                f0,
                &blocks[..n],
                inc
            ));
            assert_eq!((hg, tg), (hw, tw), "n={n}");
        }
    }
}
