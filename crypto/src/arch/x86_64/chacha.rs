// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/chacha.h,
// lib/crypto/x86/chacha-ssse3-x86_64.S, chacha-avx2-x86_64.S,
// chacha-avx512vl-x86_64.S (which variants exist and the 4 KiB
// kernel-FPU chunking; no code taken), lib/crypto/chacha.c (HChaCha).
// Linux kernel credits: see LICENSES.md.

//! ChaCha20 / ChaCha12 keystream on SSSE3, AVX2 and AVX-512VL, and
//! HChaCha for XChaCha (Bernstein, "ChaCha, a variant of Salsa20", 2008;
//! RFC 8439 §2.3; the XChaCha draft, draft-irtf-cfrg-xchacha §2.2).
//!
//! The state is held by rows: `a` = words 0..3 (constants), `b` = 4..7,
//! `c` = 8..11 (key), `d` = 12..15 (counter, nonce). A vector quarter
//! round runs the four column quarter rounds at once; rotating `b`, `c`,
//! `d` by one, two and three lanes lines up the diagonals. SSSE3 works
//! two blocks at a time (two independent row sets); AVX2 and AVX-512VL
//! put two consecutive blocks in the two 128-bit lanes of each `ymm` row
//! and run two such sets, four blocks a call. Rotations by 16 and 8 are
//! byte shuffles on SSSE3/AVX2; AVX-512VL uses `vprold` for all four.
//!
//! The block counter is word 12, 32 bits, wrapping as the portable
//! [`crate::chacha20::chacha20_xor`] does.
//!
//! The AVX-512VL path has not run on hardware yet (no AVX-512 on this
//! machine): it is checked against the portable keystream before first
//! use ([`avx512_verified`]).

use core::sync::atomic::{AtomicU8, Ordering};

use zeroize::Zeroize;

use crate::simd::{caps, section, section_wide};

/// Bytes per SIMD section (Linux: `SZ_4K`).
const CHUNK: usize = 4096;

/// Which instruction set generates the keystream.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChaIsa {
    /// Legacy-SSE encodings up to SSSE3, two blocks a call.
    Ssse3,
    /// AVX2, four blocks a call.
    Avx2,
    /// AVX-512 F + VL (`vprold` on `ymm`), four blocks a call.
    Avx512,
}

impl ChaIsa {
    /// Every variant, slowest first.
    pub(crate) const ALL: [ChaIsa; 3] = [ChaIsa::Ssse3, ChaIsa::Avx2, ChaIsa::Avx512];

    /// Linux-style driver suffix.
    pub(crate) fn suffix(self) -> &'static str {
        match self {
            ChaIsa::Ssse3 => "ssse3",
            ChaIsa::Avx2 => "avx2",
            ChaIsa::Avx512 => "avx512vl",
        }
    }

    /// Blocks per assembly call.
    fn group(self) -> usize {
        match self {
            ChaIsa::Ssse3 => 2,
            ChaIsa::Avx2 | ChaIsa::Avx512 => 4,
        }
    }
}

/// Whether this CPU can run `isa` (AVX-512 also after its first-use check).
pub(crate) fn supported(isa: ChaIsa) -> bool {
    let c = caps();
    match isa {
        ChaIsa::Ssse3 => c.ssse3,
        ChaIsa::Avx2 => c.avx2,
        ChaIsa::Avx512 => c.avx512 && avx512_verified(),
    }
}

#[repr(C, align(32))]
struct Align32<T>(T);

/// `pshufb` masks rotating each dword left by 16 and by 8, both lanes.
static ROT16: Align32<[u8; 32]> = Align32([
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14,
    15, 12, 13,
]);
static ROT8: Align32<[u8; 32]> = Align32([
    3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15,
    12, 13, 14,
]);
/// Counter offsets: block +1 (SSSE3 second set); blocks +0/+1 and
/// +2/+3 in the two lanes (AVX2 / AVX-512VL sets).
static CTR1: Align32<[u32; 4]> = Align32([1, 0, 0, 0]);
static CTR01: Align32<[u32; 8]> = Align32([0, 0, 0, 0, 1, 0, 0, 0]);
static CTR23: Align32<[u32; 8]> = Align32([2, 0, 0, 0, 3, 0, 0, 0]);

/// The portable ChaCha permutation of `state` with `rounds` rounds (20
/// or 12), without the final addition (HChaCha's core).
fn permute(state: &[u32; 16], rounds: u32) -> [u32; 16] {
    let mut x = *state;
    macro_rules! qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
        };
    }
    for _ in 0..rounds / 2 {
        qr!(0, 4, 8, 12);
        qr!(1, 5, 9, 13);
        qr!(2, 6, 10, 14);
        qr!(3, 7, 11, 15);
        qr!(0, 5, 10, 15);
        qr!(1, 6, 11, 12);
        qr!(2, 7, 8, 13);
        qr!(3, 4, 9, 14);
    }
    x
}

/// XOR the portable keystream of `state` (`rounds` rounds) into `data`,
/// advancing the counter word by the blocks used.
pub(crate) fn xor_portable(state: &mut [u32; 16], data: &mut [u8], rounds: u32) {
    for chunk in data.chunks_mut(64) {
        let mut x = permute(state, rounds);
        for (i, w) in x.iter_mut().enumerate() {
            *w = w.wrapping_add(state[i]);
        }
        let mut ks = [0u8; 64];
        for (o, w) in ks.chunks_exact_mut(4).zip(&x) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        for (d, k) in chunk.iter_mut().zip(&ks) {
            *d ^= k;
        }
        ks.zeroize();
        x.zeroize();
        state[12] = state[12].wrapping_add(1);
    }
}

/// HChaCha (`rounds` = 20 or 12): the XChaCha subkey from a key-and-
/// nonce state, words 0..3 and 12..15 of the permutation (Linux
/// `hchacha_block`).
pub(crate) fn hchacha(state: &[u32; 16], rounds: u32) -> [u32; 8] {
    let mut x = permute(state, rounds);
    let mut out = [0u32; 8];
    out[..4].copy_from_slice(&x[..4]);
    out[4..].copy_from_slice(&x[12..]);
    x.zeroize();
    out
}

/// Two SSSE3 quarter rounds, the two row sets interleaved.
macro_rules! qr_ssse3 {
    () => {
        concat!(
            "paddd xmm0, xmm1\n paddd xmm4, xmm5\n",
            "pxor xmm3, xmm0\n pxor xmm7, xmm4\n",
            "pshufb xmm3, xmm10\n pshufb xmm7, xmm10\n",
            "paddd xmm2, xmm3\n paddd xmm6, xmm7\n",
            "pxor xmm1, xmm2\n pxor xmm5, xmm6\n",
            "movdqa xmm8, xmm1\n movdqa xmm9, xmm5\n",
            "pslld xmm8, 12\n pslld xmm9, 12\n",
            "psrld xmm1, 20\n psrld xmm5, 20\n",
            "por xmm1, xmm8\n por xmm5, xmm9\n",
            "paddd xmm0, xmm1\n paddd xmm4, xmm5\n",
            "pxor xmm3, xmm0\n pxor xmm7, xmm4\n",
            "pshufb xmm3, xmm11\n pshufb xmm7, xmm11\n",
            "paddd xmm2, xmm3\n paddd xmm6, xmm7\n",
            "pxor xmm1, xmm2\n pxor xmm5, xmm6\n",
            "movdqa xmm8, xmm1\n movdqa xmm9, xmm5\n",
            "pslld xmm8, 7\n pslld xmm9, 7\n",
            "psrld xmm1, 25\n psrld xmm5, 25\n",
            "por xmm1, xmm8\n por xmm5, xmm9\n",
        )
    };
}

/// Two blocks of keystream XORed into the 128 bytes at `p`.
///
/// # Safety
/// Inside [`crate::simd::section`] on an SSSE3 CPU; `p` is 128 writable
/// bytes; `dr` (double rounds) is at least 1.
unsafe fn blocks_ssse3(s: &[u32; 16], p: *mut u8, dr: u32) {
    // SAFETY: per the contract; all memory operands are the 64-byte
    // state, the 16/32-byte aligned constants, and the 128 bytes at `p`.
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{s}]",
            "movdqu xmm1, [{s} + 16]",
            "movdqu xmm2, [{s} + 32]",
            "movdqu xmm3, [{s} + 48]",
            "movdqa xmm4, xmm0",
            "movdqa xmm5, xmm1",
            "movdqa xmm6, xmm2",
            "movdqa xmm7, xmm3",
            "paddd xmm7, [{c1}]",
            "movdqa xmm12, xmm7",
            "movdqa xmm10, [{r16}]",
            "movdqa xmm11, [{r8}]",
            "2:",
            qr_ssse3!(),
            "pshufd xmm1, xmm1, 0x39", "pshufd xmm5, xmm5, 0x39",
            "pshufd xmm2, xmm2, 0x4E", "pshufd xmm6, xmm6, 0x4E",
            "pshufd xmm3, xmm3, 0x93", "pshufd xmm7, xmm7, 0x93",
            qr_ssse3!(),
            "pshufd xmm1, xmm1, 0x93", "pshufd xmm5, xmm5, 0x93",
            "pshufd xmm2, xmm2, 0x4E", "pshufd xmm6, xmm6, 0x4E",
            "pshufd xmm3, xmm3, 0x39", "pshufd xmm7, xmm7, 0x39",
            "dec {n:e}",
            "jnz 2b",
            "movdqu xmm8, [{s}]",
            "paddd xmm0, xmm8",
            "paddd xmm4, xmm8",
            "movdqu xmm8, [{s} + 16]",
            "paddd xmm1, xmm8",
            "paddd xmm5, xmm8",
            "movdqu xmm8, [{s} + 32]",
            "paddd xmm2, xmm8",
            "paddd xmm6, xmm8",
            "movdqu xmm8, [{s} + 48]",
            "paddd xmm3, xmm8",
            "paddd xmm7, xmm12",
            "movdqu xmm8, [{p}]", "pxor xmm8, xmm0", "movdqu [{p}], xmm8",
            "movdqu xmm8, [{p} + 16]", "pxor xmm8, xmm1", "movdqu [{p} + 16], xmm8",
            "movdqu xmm8, [{p} + 32]", "pxor xmm8, xmm2", "movdqu [{p} + 32], xmm8",
            "movdqu xmm8, [{p} + 48]", "pxor xmm8, xmm3", "movdqu [{p} + 48], xmm8",
            "movdqu xmm8, [{p} + 64]", "pxor xmm8, xmm4", "movdqu [{p} + 64], xmm8",
            "movdqu xmm8, [{p} + 80]", "pxor xmm8, xmm5", "movdqu [{p} + 80], xmm8",
            "movdqu xmm8, [{p} + 96]", "pxor xmm8, xmm6", "movdqu [{p} + 96], xmm8",
            "movdqu xmm8, [{p} + 112]", "pxor xmm8, xmm7", "movdqu [{p} + 112], xmm8",
            // No key-derived state stays in the registers.
            "pxor xmm0, xmm0", "pxor xmm1, xmm1", "pxor xmm2, xmm2", "pxor xmm3, xmm3",
            "pxor xmm4, xmm4", "pxor xmm5, xmm5", "pxor xmm6, xmm6", "pxor xmm7, xmm7",
            "pxor xmm8, xmm8", "pxor xmm9, xmm9", "pxor xmm12, xmm12",
            s = in(reg) s.as_ptr(),
            p = in(reg) p,
            c1 = in(reg) CTR1.0.as_ptr(),
            r16 = in(reg) ROT16.0.as_ptr(),
            r8 = in(reg) ROT8.0.as_ptr(),
            n = inout(reg) dr => _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _,
            options(nostack),
        );
    }
}

/// A left rotation of `ymm$r` by `$n` (AVX2: shuffles or a shift pair
/// through `ymm$t`; AVX-512VL: `vprold`).
macro_rules! rotl {
    (avx2, 16, $r:tt, $t:tt) => {
        concat!("vpshufb ymm", $r, ", ymm", $r, ", ymm10\n")
    };
    (avx2, 8, $r:tt, $t:tt) => {
        concat!("vpshufb ymm", $r, ", ymm", $r, ", ymm11\n")
    };
    (avx2, 12, $r:tt, $t:tt) => {
        concat!(
            "vpslld ymm",
            $t,
            ", ymm",
            $r,
            ", 12\n",
            "vpsrld ymm",
            $r,
            ", ymm",
            $r,
            ", 20\n",
            "vpor ymm",
            $r,
            ", ymm",
            $r,
            ", ymm",
            $t,
            "\n"
        )
    };
    (avx2, 7, $r:tt, $t:tt) => {
        concat!(
            "vpslld ymm",
            $t,
            ", ymm",
            $r,
            ", 7\n",
            "vpsrld ymm",
            $r,
            ", ymm",
            $r,
            ", 25\n",
            "vpor ymm",
            $r,
            ", ymm",
            $r,
            ", ymm",
            $t,
            "\n"
        )
    };
    (avx512, $n:tt, $r:tt, $t:tt) => {
        concat!("vprold ymm", $r, ", ymm", $r, ", ", stringify!($n), "\n")
    };
}

/// Quarter rounds on both `ymm` row sets (0-3 and 4-7).
macro_rules! qr_ymm {
    ($v:tt) => {
        concat!(
            "vpaddd ymm0, ymm0, ymm1\n vpaddd ymm4, ymm4, ymm5\n",
            "vpxor ymm3, ymm3, ymm0\n vpxor ymm7, ymm7, ymm4\n",
            rotl!($v, 16, "3", "8"),
            rotl!($v, 16, "7", "9"),
            "vpaddd ymm2, ymm2, ymm3\n vpaddd ymm6, ymm6, ymm7\n",
            "vpxor ymm1, ymm1, ymm2\n vpxor ymm5, ymm5, ymm6\n",
            rotl!($v, 12, "1", "8"),
            rotl!($v, 12, "5", "9"),
            "vpaddd ymm0, ymm0, ymm1\n vpaddd ymm4, ymm4, ymm5\n",
            "vpxor ymm3, ymm3, ymm0\n vpxor ymm7, ymm7, ymm4\n",
            rotl!($v, 8, "3", "8"),
            rotl!($v, 8, "7", "9"),
            "vpaddd ymm2, ymm2, ymm3\n vpaddd ymm6, ymm6, ymm7\n",
            "vpxor ymm1, ymm1, ymm2\n vpxor ymm5, ymm5, ymm6\n",
            rotl!($v, 7, "1", "8"),
            rotl!($v, 7, "5", "9"),
        )
    };
}

/// Store the two blocks of `ymm$a..ymm$d` XORed into `[p + $o]`.
macro_rules! out_ymm {
    ($a:tt, $b:tt, $c:tt, $d:tt, $o:tt) => {
        concat!(
            "vperm2i128 ymm8, ymm",
            $a,
            ", ymm",
            $b,
            ", 0x20\n",
            "vperm2i128 ymm9, ymm",
            $c,
            ", ymm",
            $d,
            ", 0x20\n",
            "vperm2i128 ymm14, ymm",
            $a,
            ", ymm",
            $b,
            ", 0x31\n",
            "vperm2i128 ymm15, ymm",
            $c,
            ", ymm",
            $d,
            ", 0x31\n",
            "vpxor ymm8, ymm8, [{p} + ",
            $o,
            "]\n",
            "vmovdqu [{p} + ",
            $o,
            "], ymm8\n",
            "vpxor ymm9, ymm9, [{p} + ",
            $o,
            " + 32]\n",
            "vmovdqu [{p} + ",
            $o,
            " + 32], ymm9\n",
            "vpxor ymm14, ymm14, [{p} + ",
            $o,
            " + 64]\n",
            "vmovdqu [{p} + ",
            $o,
            " + 64], ymm14\n",
            "vpxor ymm15, ymm15, [{p} + ",
            $o,
            " + 96]\n",
            "vmovdqu [{p} + ",
            $o,
            " + 96], ymm15\n",
        )
    };
}

/// The whole four-block `ymm` body for `$v` (`avx2` / `avx512`).
macro_rules! blocks_ymm_asm {
    ($v:tt, $s:expr, $p:expr, $dr:expr) => {
        core::arch::asm!(
            "vbroadcasti128 ymm0, [{s}]",
            "vbroadcasti128 ymm1, [{s} + 16]",
            "vbroadcasti128 ymm2, [{s} + 32]",
            "vbroadcasti128 ymm3, [{s} + 48]",
            "vmovdqa ymm4, ymm0",
            "vmovdqa ymm5, ymm1",
            "vmovdqa ymm6, ymm2",
            "vpaddd ymm7, ymm3, [{c23}]",
            "vpaddd ymm3, ymm3, [{c01}]",
            "vmovdqa ymm12, ymm3",
            "vmovdqa ymm13, ymm7",
            "vmovdqa ymm10, [{r16}]",
            "vmovdqa ymm11, [{r8}]",
            "2:",
            qr_ymm!($v),
            "vpshufd ymm1, ymm1, 0x39", "vpshufd ymm5, ymm5, 0x39",
            "vpshufd ymm2, ymm2, 0x4E", "vpshufd ymm6, ymm6, 0x4E",
            "vpshufd ymm3, ymm3, 0x93", "vpshufd ymm7, ymm7, 0x93",
            qr_ymm!($v),
            "vpshufd ymm1, ymm1, 0x93", "vpshufd ymm5, ymm5, 0x93",
            "vpshufd ymm2, ymm2, 0x4E", "vpshufd ymm6, ymm6, 0x4E",
            "vpshufd ymm3, ymm3, 0x39", "vpshufd ymm7, ymm7, 0x39",
            "dec {n:e}",
            "jnz 2b",
            "vbroadcasti128 ymm14, [{s}]",
            "vpaddd ymm0, ymm0, ymm14",
            "vpaddd ymm4, ymm4, ymm14",
            "vbroadcasti128 ymm14, [{s} + 16]",
            "vpaddd ymm1, ymm1, ymm14",
            "vpaddd ymm5, ymm5, ymm14",
            "vbroadcasti128 ymm14, [{s} + 32]",
            "vpaddd ymm2, ymm2, ymm14",
            "vpaddd ymm6, ymm6, ymm14",
            "vpaddd ymm3, ymm3, ymm12",
            "vpaddd ymm7, ymm7, ymm13",
            out_ymm!("0", "1", "2", "3", "0"),
            out_ymm!("4", "5", "6", "7", "128"),
            // `vzeroall` clears the key-derived rows and leaves the
            // upper halves clean.
            "vzeroall",
            s = in(reg) $s,
            p = in(reg) $p,
            c01 = in(reg) CTR01.0.as_ptr(),
            c23 = in(reg) CTR23.0.as_ptr(),
            r16 = in(reg) ROT16.0.as_ptr(),
            r8 = in(reg) ROT8.0.as_ptr(),
            n = inout(reg) $dr => _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        )
    };
}

/// Four blocks of keystream XORed into the 256 bytes at `p`, AVX2.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on an AVX2 CPU; `p` is 256
/// writable bytes; `dr` is at least 1.
unsafe fn blocks_avx2(s: &[u32; 16], p: *mut u8, dr: u32) {
    // SAFETY: per the contract.
    unsafe { blocks_ymm_asm!(avx2, s.as_ptr(), p, dr) }
}

/// As [`blocks_avx2`] with `vprold`.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] with `avx512` on an AVX-512 F/VL
/// CPU; `p` is 256 writable bytes; `dr` is at least 1.
unsafe fn blocks_avx512(s: &[u32; 16], p: *mut u8, dr: u32) {
    // SAFETY: per the contract.
    unsafe { blocks_ymm_asm!(avx512, s.as_ptr(), p, dr) }
}

/// One section's worth: whole groups in place, then the tail through a
/// zeroed buffer.
fn run(isa: ChaIsa, state: &mut [u32; 16], data: &mut [u8], rounds: u32) {
    let g = isa.group() * 64;
    let dr = rounds / 2;
    let call = |s: &[u32; 16], p: *mut u8| match isa {
        // SAFETY: `run` executes inside the section `isa` needs, and
        // `p` covers one group (see the callers below).
        ChaIsa::Ssse3 => unsafe { blocks_ssse3(s, p, dr) },
        // SAFETY: as above.
        ChaIsa::Avx2 => unsafe { blocks_avx2(s, p, dr) },
        // SAFETY: as above.
        ChaIsa::Avx512 => unsafe { blocks_avx512(s, p, dr) },
    };
    let mut groups = data.chunks_exact_mut(g);
    for grp in &mut groups {
        call(state, grp.as_mut_ptr());
        state[12] = state[12].wrapping_add(isa.group() as u32);
    }
    let tail = groups.into_remainder();
    if !tail.is_empty() {
        let mut buf = Align32([0u8; 256]);
        buf.0[..tail.len()].copy_from_slice(tail);
        call(state, buf.0.as_mut_ptr());
        tail.copy_from_slice(&buf.0[..tail.len()]);
        buf.0.zeroize();
        state[12] = state[12].wrapping_add(tail.len().div_ceil(64) as u32);
    }
}

/// XOR the ChaCha keystream (`rounds` = 20 or 12) of `state` into
/// `data` with `isa`, advancing the counter word. False, with nothing
/// changed, when the CPU lacks `isa`; a refused section runs that chunk
/// in portable code.
pub(crate) fn xor(isa: ChaIsa, state: &mut [u32; 16], data: &mut [u8], rounds: u32) -> bool {
    if !supported(isa) {
        return false;
    }
    for chunk in data.chunks_mut(CHUNK) {
        xor_chunk(isa, state, chunk, rounds);
    }
    true
}

fn xor_chunk(isa: ChaIsa, state: &mut [u32; 16], chunk: &mut [u8], rounds: u32) {
    match isa {
        ChaIsa::Ssse3 => section(|| run(isa, state, chunk, rounds)),
        ChaIsa::Avx2 | ChaIsa::Avx512 => {
            let saved = state[12];
            if section_wide(isa == ChaIsa::Avx512, || run(isa, state, chunk, rounds)).is_none() {
                state[12] = saved;
                xor_portable(state, chunk, rounds);
            }
        }
    }
}

/// 0: not checked, 1: the AVX-512VL path disagreed, 2: it agreed.
static AVX512_OK: AtomicU8 = AtomicU8::new(0);

/// Whether the AVX-512VL keystream matches the portable one on this CPU
/// (a group and a tail, across a counter wrap), checked once.
pub(crate) fn avx512_verified() -> bool {
    match AVX512_OK.load(Ordering::Relaxed) {
        2 => return true,
        1 => return false,
        _ => {}
    }
    if !caps().avx512 {
        return false;
    }
    let mut s0 = [0u32; 16];
    for (i, w) in s0.iter_mut().enumerate() {
        *w = (i as u32).wrapping_mul(0x9E37_79B9) ^ 0x5A5A_0F0F;
    }
    s0[12] = u32::MAX - 1;
    let mut want = [0x3Cu8; 300];
    let mut s = s0;
    xor_portable(&mut s, &mut want, 20);
    let mut got = [0x3Cu8; 300];
    let mut sg = s0;
    let ran = section_wide(true, || run(ChaIsa::Avx512, &mut sg, &mut got, 20)).is_some();
    if !ran {
        return false;
    }
    let ok = got == want && sg == s;
    AVX512_OK.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
    ok
}

/// The fastest variant for `len` bytes, if any beats the portable code
/// (Linux: SIMD only past one block).
pub(crate) fn best(len: usize) -> Option<ChaIsa> {
    if len <= 64 {
        return None;
    }
    let c = caps();
    if c.avx512 && len > 128 && avx512_verified() {
        Some(ChaIsa::Avx512)
    } else if c.avx2 && len > 128 {
        Some(ChaIsa::Avx2)
    } else if c.ssse3 {
        Some(ChaIsa::Ssse3)
    } else {
        None
    }
}

/// Library dispatch for [`crate::chacha20::chacha20_xor`]: false when the
/// portable code should run.
pub(crate) fn lib_xor(state: &mut [u32; 16], data: &mut [u8], rounds: u32) -> bool {
    match best(data.len()) {
        Some(isa) => xor(isa, state, data, rounds),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn every_isa_matches_portable() {
        let mut s0 = [0u32; 16];
        for (i, w) in s0.iter_mut().enumerate() {
            *w = (i as u32).wrapping_mul(0x0101_0203) ^ 0xA5A5_1234;
        }
        for isa in ChaIsa::ALL {
            if !supported(isa) {
                std::eprintln!("{isa:?} not on this CPU; skipped");
                continue;
            }
            for rounds in [20u32, 12] {
                for len in [
                    0usize, 1, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 1000, 4096, 4097,
                    9000,
                ] {
                    for ctr in [0u32, u32::MAX - 2] {
                        let msg: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
                        let (mut sw, mut sg) = (s0, s0);
                        sw[12] = ctr;
                        sg[12] = ctr;
                        let mut want = msg.clone();
                        xor_portable(&mut sw, &mut want, rounds);
                        let mut got = msg.clone();
                        assert!(xor(isa, &mut sg, &mut got, rounds));
                        assert_eq!(got, want, "{isa:?} rounds={rounds} len={len} ctr={ctr}");
                        assert_eq!(sg, sw);
                    }
                }
            }
        }
    }

    /// RFC 8439 §2.4.2 through the library dispatch.
    #[test]
    fn rfc8439_encryption_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let mut msg = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        crate::chacha20::chacha20_xor(&key, &nonce, 1, &mut msg);
        assert_eq!(
            &msg[..16],
            &[
                0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d,
                0x69, 0x81
            ]
        );
        assert_eq!(&msg[msg.len() - 2..], &[0x87, 0x4d]);
    }

    /// The HChaCha20 test vector of draft-irtf-cfrg-xchacha-03 §2.2.1.
    #[test]
    fn hchacha20_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let mut st = [0u32; 16];
        st[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        for i in 0..8 {
            st[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 0..4 {
            st[12 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
        }
        let out = hchacha(&st, 20);
        let mut b = [0u8; 32];
        for (o, w) in b.chunks_exact_mut(4).zip(&out) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        let want = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(b, want);
    }
}
