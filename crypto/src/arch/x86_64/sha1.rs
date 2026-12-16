// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/x86/sha1.h,
// lib/crypto/x86/sha1-ni-asm.S, lib/crypto/x86/sha1-avx2-asm.S,
// lib/crypto/x86/sha1-ssse3-and-avx.S (which variants exist and how they
// are selected; no code taken).
// Linux kernel credits: see LICENSES.md.

//! x86 SHA-1 back ends.
//!
//! - SHA-NI ([`compress_ni`]): `SHA1RNDS4`, `SHA1NEXTE`, `SHA1MSG1`,
//!   `SHA1MSG2` (Intel SDM vol. 2; Gulley et al., "Intel SHA Extensions",
//!   2013). Four rounds per `SHA1RNDS4`; the schedule for the group four
//!   ahead is built while the current group's rounds run.
//! - SSSE3, AVX, AVX2: the message schedule four words per vector with the
//!   round constants added, feeding the 80 scalar rounds. Words 16-31 use
//!   `W[t] = rol1(W[t-3] ^ W[t-8] ^ W[t-14] ^ W[t-16])` (FIPS 180-4
//!   §6.1.2), whose fourth lane needs the group's own first word: it is
//!   computed with a zero there and corrected by `rol2` of the first
//!   lane's input. Words 32-79 use the equivalent
//!   `W[t] = rol2(W[t-6] ^ W[t-16] ^ W[t-28] ^ W[t-32])` (Locktyukhin,
//!   "Improving the Performance of the Secure Hash Algorithm (SHA-1)",
//!   Intel 2010), which has no dependency inside a group. AVX2 runs two
//!   blocks' schedules at once, one per 128-bit lane.
//!
//! SHA-1 is broken for collision resistance; NARF keeps it for HMAC-SHA1
//! and PBKDF2-HMAC-SHA1 (WPA2), TPM 1.2 measurements and on-disk formats.

use zeroize::Zeroize;

use super::hashes::Isa;
use crate::simd::{caps, section, section_wide};

/// Blocks per section (2 KiB of input).
const CHUNK: usize = 32;

#[repr(C, align(32))]
struct Align32<T>(T);

const K: [u32; 4] = [0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6];

/// The four round constants (FIPS 180-4 §4.2.1), each repeated across a
/// 16-byte vector.
static K4: Align32<[u32; 16]> = Align32([
    K[0], K[0], K[0], K[0], K[1], K[1], K[1], K[1], K[2], K[2], K[2], K[2], K[3], K[3], K[3], K[3],
]);

/// The same, each across a 32-byte vector (two-block AVX2).
static K8: Align32<[u32; 32]> = Align32([
    K[0], K[0], K[0], K[0], K[0], K[0], K[0], K[0], K[1], K[1], K[1], K[1], K[1], K[1], K[1], K[1],
    K[2], K[2], K[2], K[2], K[2], K[2], K[2], K[2], K[3], K[3], K[3], K[3], K[3], K[3], K[3], K[3],
]);

/// `pshufb` mask that byte-swaps each dword, in both lanes.
static BSWAP32: Align32<[u8; 32]> = Align32([
    3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15,
    14, 13, 12,
]);

/// `pshufb` mask that reverses all 16 bytes: SHA-NI wants the first
/// message word, byte-swapped, in the top dword.
static BREV: Align32<[u8; 16]> = Align32([15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

/// Whether this CPU can run `isa` for SHA-1.
pub(crate) fn supported(isa: Isa) -> bool {
    let c = caps();
    match isa {
        Isa::Ssse3 => c.ssse3,
        Isa::Avx => c.avx,
        Isa::Avx2 => c.avx2,
        Isa::Ni => c.sha256,
    }
}

/// The 80 rounds given `wk[t] = W[t] + K[t / 20]`, and the feed-forward
/// (FIPS 180-4 §6.1.2).
#[inline(always)]
fn rounds(state: &mut [u32; 5], wk: &[u32; 80]) {
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    macro_rules! step {
        ($f:expr, $w:expr) => {{
            let t = a
                .rotate_left(5)
                .wrapping_add($f)
                .wrapping_add(e)
                .wrapping_add($w);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }};
    }
    for &w in &wk[..20] {
        step!((b & c) | (!b & d), w);
    }
    for &w in &wk[20..40] {
        step!(b ^ c ^ d, w);
    }
    for &w in &wk[40..60] {
        step!((b & c) | (b & d) | (c & d), w);
    }
    for &w in &wk[60..] {
        step!(b ^ c ^ d, w);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
        *s = s.wrapping_add(v);
    }
}

// ── SHA-NI ─────────────────────────────────────────────────────────
//
// xmm0 ABCD (A in the top dword), xmm1/xmm2 the E-plus-message operand of
// alternate groups, xmm3-xmm6 the message groups in flight, xmm7/xmm8 the
// block's starting ABCD/E, xmm9 the byte-reversal mask.

/// One group of four rounds. `$e` takes the E for this group (computed from
/// the A four rounds back by `SHA1NEXTE`, plus the group's message words),
/// `$save` receives the A that the group after next needs.
macro_rules! ni_group {
    (first, $e:literal, $save:literal, $m:literal, $f:literal, $tail:expr) => {
        concat!(
            "paddd ",
            $e,
            ", ",
            $m,
            "\n",
            "movdqa ",
            $save,
            ", xmm0\n",
            "sha1rnds4 xmm0, ",
            $e,
            ", ",
            $f,
            "\n",
            $tail,
        )
    };
    ($e:literal, $save:literal, $m:literal, $f:literal, $mid:expr, $tail:expr) => {
        concat!(
            "sha1nexte ",
            $e,
            ", ",
            $m,
            "\n",
            "movdqa ",
            $save,
            ", xmm0\n",
            $mid,
            "sha1rnds4 xmm0, ",
            $e,
            ", ",
            $f,
            "\n",
            $tail,
        )
    };
}

/// SHA-1 compression of each block of `blocks` into `state` on SHA-NI.
///
/// # Safety
/// Only inside [`crate::simd::section`], and only when
/// [`crate::simd::caps`] reported `sha256` (SHA-NI with SSSE3 and SSE4.1).
pub(crate) unsafe fn compress_ni(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    if blocks.is_empty() {
        return;
    }
    // Group g's words W[4g..4g+4] live in xmm(3 + g % 4). For the group
    // four ahead (g + 4): SHA1MSG1 folds in W[t-14] once its second source
    // group is loaded, PXOR adds W[t-8], SHA1MSG2 adds W[t-3] and rotates.
    // SAFETY: inside a section with SHA-NI, SSSE3 and SSE4.1 present;
    // `state` is 20 bytes, `blocks` holds `blocks.len()` 64-byte blocks,
    // BREV is 16-byte aligned.
    unsafe {
        core::arch::asm!(
            "movdqa xmm9, [{brev}]",
            "movdqu xmm0, [{h}]",
            "pshufd xmm0, xmm0, 0x1B",
            "movd xmm1, [{h} + 16]",
            "pslldq xmm1, 12",
            "2:",
            "movdqa xmm7, xmm0",
            "movdqa xmm8, xmm1",
            "movdqu xmm3, [{d}]",
            "pshufb xmm3, xmm9",
            ni_group!(first, "xmm1", "xmm2", "xmm3", "0", ""),
            "movdqu xmm4, [{d} + 16]",
            "pshufb xmm4, xmm9",
            ni_group!("xmm2", "xmm1", "xmm4", "0", "", "sha1msg1 xmm3, xmm4\n"),
            "movdqu xmm5, [{d} + 32]",
            "pshufb xmm5, xmm9",
            ni_group!("xmm1", "xmm2", "xmm5", "0", "", "sha1msg1 xmm4, xmm5\npxor xmm3, xmm5\n"),
            "movdqu xmm6, [{d} + 48]",
            "pshufb xmm6, xmm9",
            ni_group!("xmm2", "xmm1", "xmm6", "0", "sha1msg2 xmm3, xmm6\n", "sha1msg1 xmm5, xmm6\npxor xmm4, xmm6\n"),
            // Groups 4-16: the steady state.
            ni_group!("xmm1", "xmm2", "xmm3", "0", "sha1msg2 xmm4, xmm3\n", "sha1msg1 xmm6, xmm3\npxor xmm5, xmm3\n"),
            ni_group!("xmm2", "xmm1", "xmm4", "1", "sha1msg2 xmm5, xmm4\n", "sha1msg1 xmm3, xmm4\npxor xmm6, xmm4\n"),
            ni_group!("xmm1", "xmm2", "xmm5", "1", "sha1msg2 xmm6, xmm5\n", "sha1msg1 xmm4, xmm5\npxor xmm3, xmm5\n"),
            ni_group!("xmm2", "xmm1", "xmm6", "1", "sha1msg2 xmm3, xmm6\n", "sha1msg1 xmm5, xmm6\npxor xmm4, xmm6\n"),
            ni_group!("xmm1", "xmm2", "xmm3", "1", "sha1msg2 xmm4, xmm3\n", "sha1msg1 xmm6, xmm3\npxor xmm5, xmm3\n"),
            ni_group!("xmm2", "xmm1", "xmm4", "1", "sha1msg2 xmm5, xmm4\n", "sha1msg1 xmm3, xmm4\npxor xmm6, xmm4\n"),
            ni_group!("xmm1", "xmm2", "xmm5", "2", "sha1msg2 xmm6, xmm5\n", "sha1msg1 xmm4, xmm5\npxor xmm3, xmm5\n"),
            ni_group!("xmm2", "xmm1", "xmm6", "2", "sha1msg2 xmm3, xmm6\n", "sha1msg1 xmm5, xmm6\npxor xmm4, xmm6\n"),
            ni_group!("xmm1", "xmm2", "xmm3", "2", "sha1msg2 xmm4, xmm3\n", "sha1msg1 xmm6, xmm3\npxor xmm5, xmm3\n"),
            ni_group!("xmm2", "xmm1", "xmm4", "2", "sha1msg2 xmm5, xmm4\n", "sha1msg1 xmm3, xmm4\npxor xmm6, xmm4\n"),
            ni_group!("xmm1", "xmm2", "xmm5", "2", "sha1msg2 xmm6, xmm5\n", "sha1msg1 xmm4, xmm5\npxor xmm3, xmm5\n"),
            ni_group!("xmm2", "xmm1", "xmm6", "3", "sha1msg2 xmm3, xmm6\n", "sha1msg1 xmm5, xmm6\npxor xmm4, xmm6\n"),
            ni_group!("xmm1", "xmm2", "xmm3", "3", "sha1msg2 xmm4, xmm3\n", "sha1msg1 xmm6, xmm3\npxor xmm5, xmm3\n"),
            // Groups 17-19: the schedule winds down.
            ni_group!("xmm2", "xmm1", "xmm4", "3", "sha1msg2 xmm5, xmm4\n", "pxor xmm6, xmm4\n"),
            ni_group!("xmm1", "xmm2", "xmm5", "3", "sha1msg2 xmm6, xmm5\n", ""),
            ni_group!("xmm2", "xmm1", "xmm6", "3", "", ""),
            // E after 80 rounds is rol30 of the A that entered group 19
            // (now in xmm1); add the block's starting E and ABCD.
            "sha1nexte xmm1, xmm8",
            "paddd xmm0, xmm7",
            "add {d}, 64",
            "dec {n}",
            "jnz 2b",
            "pshufd xmm0, xmm0, 0x1B",
            "movdqu [{h}], xmm0",
            "pextrd [{h} + 16], xmm1, 3",
            h = in(reg) state.as_mut_ptr(),
            d = inout(reg) blocks.as_ptr() => _,
            n = inout(reg) blocks.len() => _,
            brev = in(reg) BREV.0.as_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _,
            options(nostack),
        );
    }
}

// ── Vector schedules ───────────────────────────────────────────────
//
// Registers 0-7 hold the last eight groups (group g in register g % 8),
// 8 and 9 are scratch, 10 is the byte-swap mask.

/// Load group `i` of the block into register `x` (legacy SSE).
macro_rules! load_sse {
    ($x:literal, $i:literal) => {
        concat!(
            "movdqu xmm",
            $x,
            ", [{p} + 16*",
            $i,
            "]\n",
            "pshufb xmm",
            $x,
            ", xmm10\n",
        )
    };
}

/// Groups 4-7: register `x` becomes group g from groups g-4..g-1 in
/// registers `a`, `b`, `c`, `d`.
macro_rules! early_sse {
    ($x:literal, $a:literal, $b:literal, $c:literal, $d:literal) => {
        concat!(
            "movdqa xmm8, xmm",
            $b,
            "\n",
            "palignr xmm8, xmm",
            $a,
            ", 8\n", // W[t-14..t-11]
            "pxor xmm8, xmm",
            $a,
            "\n",
            "pxor xmm8, xmm",
            $c,
            "\n",
            "movdqa xmm9, xmm",
            $d,
            "\n",
            "psrldq xmm9, 4\n", // W[t-3..t-1], 0
            "pxor xmm8, xmm9\n",
            "movdqa xmm9, xmm8\n",
            "pslld xmm9, 1\n",
            "movdqa xmm",
            $x,
            ", xmm8\n",
            "psrld xmm",
            $x,
            ", 31\n",
            "por xmm",
            $x,
            ", xmm9\n",
            // Lane 3 also needs rol1(W[t]) = rol2(lane 0's input).
            "pslldq xmm8, 12\n",
            "movdqa xmm9, xmm8\n",
            "pslld xmm9, 2\n",
            "psrld xmm8, 30\n",
            "por xmm8, xmm9\n",
            "pxor xmm",
            $x,
            ", xmm8\n",
        )
    };
}

/// Groups 8-19: register `x` (group g-8) becomes group g; `a` is g-7, `b`
/// g-4, `c` g-2, `d` g-1.
macro_rules! late_sse {
    ($x:literal, $a:literal, $b:literal, $c:literal, $d:literal) => {
        concat!(
            "movdqa xmm8, xmm",
            $d,
            "\n",
            "palignr xmm8, xmm",
            $c,
            ", 8\n", // W[t-6..t-3]
            "pxor xmm",
            $x,
            ", xmm8\n",
            "pxor xmm",
            $x,
            ", xmm",
            $a,
            "\n",
            "pxor xmm",
            $x,
            ", xmm",
            $b,
            "\n",
            "movdqa xmm8, xmm",
            $x,
            "\n",
            "pslld xmm8, 2\n",
            "psrld xmm",
            $x,
            ", 30\n",
            "por xmm",
            $x,
            ", xmm8\n",
        )
    };
}

/// Store group `g`'s `W + K` (constant `kg`) from register `x`.
macro_rules! store_sse {
    ($x:literal, $g:literal, $kg:literal) => {
        concat!(
            "movdqa xmm8, xmm",
            $x,
            "\n",
            "paddd xmm8, [{k} + 16*",
            $kg,
            "]\n",
            "movdqu [{wk} + 16*",
            $g,
            "], xmm8\n",
        )
    };
}

macro_rules! load_vex {
    ("xmm", $x:literal, $i:literal) => {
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
            ", xmm10\n",
        )
    };
    ("ymm", $x:literal, $i:literal) => {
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
            ", ymm10\n",
        )
    };
}

macro_rules! early_vex {
    ($w:tt, $x:literal, $a:literal, $b:literal, $c:literal, $d:literal) => {
        concat!(
            "vpalignr ",
            $w,
            "8, ",
            $w,
            $b,
            ", ",
            $w,
            $a,
            ", 8\n",
            "vpxor ",
            $w,
            "8, ",
            $w,
            "8, ",
            $w,
            $a,
            "\n",
            "vpxor ",
            $w,
            "8, ",
            $w,
            "8, ",
            $w,
            $c,
            "\n",
            "vpsrldq ",
            $w,
            "9, ",
            $w,
            $d,
            ", 4\n",
            "vpxor ",
            $w,
            "8, ",
            $w,
            "8, ",
            $w,
            "9\n",
            "vpslld ",
            $w,
            "9, ",
            $w,
            "8, 1\n",
            "vpsrld ",
            $w,
            $x,
            ", ",
            $w,
            "8, 31\n",
            "vpor ",
            $w,
            $x,
            ", ",
            $w,
            $x,
            ", ",
            $w,
            "9\n",
            "vpslldq ",
            $w,
            "8, ",
            $w,
            "8, 12\n",
            "vpslld ",
            $w,
            "9, ",
            $w,
            "8, 2\n",
            "vpsrld ",
            $w,
            "8, ",
            $w,
            "8, 30\n",
            "vpor ",
            $w,
            "8, ",
            $w,
            "8, ",
            $w,
            "9\n",
            "vpxor ",
            $w,
            $x,
            ", ",
            $w,
            $x,
            ", ",
            $w,
            "8\n",
        )
    };
}

macro_rules! late_vex {
    ($w:tt, $x:literal, $a:literal, $b:literal, $c:literal, $d:literal) => {
        concat!(
            "vpalignr ",
            $w,
            "8, ",
            $w,
            $d,
            ", ",
            $w,
            $c,
            ", 8\n",
            "vpxor ",
            $w,
            $x,
            ", ",
            $w,
            $x,
            ", ",
            $w,
            "8\n",
            "vpxor ",
            $w,
            $x,
            ", ",
            $w,
            $x,
            ", ",
            $w,
            $a,
            "\n",
            "vpxor ",
            $w,
            $x,
            ", ",
            $w,
            $x,
            ", ",
            $w,
            $b,
            "\n",
            "vpslld ",
            $w,
            "8, ",
            $w,
            $x,
            ", 2\n",
            "vpsrld ",
            $w,
            $x,
            ", ",
            $w,
            $x,
            ", 30\n",
            "vpor ",
            $w,
            $x,
            ", ",
            $w,
            $x,
            ", ",
            $w,
            "8\n",
        )
    };
}

macro_rules! store_vex {
    ("xmm", $x:literal, $g:literal, $kg:literal) => {
        concat!(
            "vpaddd xmm8, xmm",
            $x,
            ", [{k} + 16*",
            $kg,
            "]\n",
            "vmovdqu [{wk} + 16*",
            $g,
            "], xmm8\n",
        )
    };
    ("ymm", $x:literal, $g:literal, $kg:literal) => {
        concat!(
            "vpaddd ymm8, ymm",
            $x,
            ", [{k} + 32*",
            $kg,
            "]\n",
            "vmovdqu [{wa} + 16*",
            $g,
            "], xmm8\n",
            "vextracti128 [{wb} + 16*",
            $g,
            "], ymm8, 1\n",
        )
    };
}

/// The whole SHA-1 schedule, fully unrolled, for one flavor: `sse`, or a
/// VEX width, `"xmm"` (one block) or `"ymm"` (two blocks).
macro_rules! schedule {
    (sse) => {
        concat!(
            load_sse!("0", "0"),
            store_sse!("0", "0", "0"),
            load_sse!("1", "1"),
            store_sse!("1", "1", "0"),
            load_sse!("2", "2"),
            store_sse!("2", "2", "0"),
            load_sse!("3", "3"),
            store_sse!("3", "3", "0"),
            early_sse!("4", "0", "1", "2", "3"),
            store_sse!("4", "4", "0"),
            early_sse!("5", "1", "2", "3", "4"),
            store_sse!("5", "5", "1"),
            early_sse!("6", "2", "3", "4", "5"),
            store_sse!("6", "6", "1"),
            early_sse!("7", "3", "4", "5", "6"),
            store_sse!("7", "7", "1"),
            late_sse!("0", "1", "4", "6", "7"),
            store_sse!("0", "8", "1"),
            late_sse!("1", "2", "5", "7", "0"),
            store_sse!("1", "9", "1"),
            late_sse!("2", "3", "6", "0", "1"),
            store_sse!("2", "10", "2"),
            late_sse!("3", "4", "7", "1", "2"),
            store_sse!("3", "11", "2"),
            late_sse!("4", "5", "0", "2", "3"),
            store_sse!("4", "12", "2"),
            late_sse!("5", "6", "1", "3", "4"),
            store_sse!("5", "13", "2"),
            late_sse!("6", "7", "2", "4", "5"),
            store_sse!("6", "14", "2"),
            late_sse!("7", "0", "3", "5", "6"),
            store_sse!("7", "15", "3"),
            late_sse!("0", "1", "4", "6", "7"),
            store_sse!("0", "16", "3"),
            late_sse!("1", "2", "5", "7", "0"),
            store_sse!("1", "17", "3"),
            late_sse!("2", "3", "6", "0", "1"),
            store_sse!("2", "18", "3"),
            late_sse!("3", "4", "7", "1", "2"),
            store_sse!("3", "19", "3"),
        )
    };
    ($w:tt) => {
        concat!(
            load_vex!($w, "0", "0"),
            store_vex!($w, "0", "0", "0"),
            load_vex!($w, "1", "1"),
            store_vex!($w, "1", "1", "0"),
            load_vex!($w, "2", "2"),
            store_vex!($w, "2", "2", "0"),
            load_vex!($w, "3", "3"),
            store_vex!($w, "3", "3", "0"),
            early_vex!($w, "4", "0", "1", "2", "3"),
            store_vex!($w, "4", "4", "0"),
            early_vex!($w, "5", "1", "2", "3", "4"),
            store_vex!($w, "5", "5", "1"),
            early_vex!($w, "6", "2", "3", "4", "5"),
            store_vex!($w, "6", "6", "1"),
            early_vex!($w, "7", "3", "4", "5", "6"),
            store_vex!($w, "7", "7", "1"),
            late_vex!($w, "0", "1", "4", "6", "7"),
            store_vex!($w, "0", "8", "1"),
            late_vex!($w, "1", "2", "5", "7", "0"),
            store_vex!($w, "1", "9", "1"),
            late_vex!($w, "2", "3", "6", "0", "1"),
            store_vex!($w, "2", "10", "2"),
            late_vex!($w, "3", "4", "7", "1", "2"),
            store_vex!($w, "3", "11", "2"),
            late_vex!($w, "4", "5", "0", "2", "3"),
            store_vex!($w, "4", "12", "2"),
            late_vex!($w, "5", "6", "1", "3", "4"),
            store_vex!($w, "5", "13", "2"),
            late_vex!($w, "6", "7", "2", "4", "5"),
            store_vex!($w, "6", "14", "2"),
            late_vex!($w, "7", "0", "3", "5", "6"),
            store_vex!($w, "7", "15", "3"),
            late_vex!($w, "0", "1", "4", "6", "7"),
            store_vex!($w, "0", "16", "3"),
            late_vex!($w, "1", "2", "5", "7", "0"),
            store_vex!($w, "1", "17", "3"),
            late_vex!($w, "2", "3", "6", "0", "1"),
            store_vex!($w, "2", "18", "3"),
            late_vex!($w, "3", "4", "7", "1", "2"),
            store_vex!($w, "3", "19", "3"),
        )
    };
}

/// `W + K` of one block on SSSE3.
///
/// # Safety
/// Inside [`crate::simd::section`], with SSSE3 present.
unsafe fn sched_ssse3(block: &[u8; 64], wk: &mut [u32; 80]) {
    // SAFETY: in a section on an SSSE3 CPU; `block` is 64 readable bytes,
    // `wk` 320 writable bytes, K4/BSWAP32 aligned for m128 operands.
    unsafe {
        core::arch::asm!(
            "movdqa xmm10, [{bs}]",
            schedule!(sse),
            bs = in(reg) BSWAP32.0.as_ptr(),
            k = in(reg) K4.0.as_ptr(),
            p = in(reg) block.as_ptr(),
            wk = in(reg) wk.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _,
            options(nostack),
        );
    }
}

/// `W + K` of one block on AVX.
///
/// # Safety
/// Inside [`crate::simd::section_wide`], with AVX present.
unsafe fn sched_avx(block: &[u8; 64], wk: &mut [u32; 80]) {
    // SAFETY: as `sched_ssse3`, in a wide section on an AVX CPU.
    unsafe {
        core::arch::asm!(
            "vmovdqa xmm10, [{bs}]",
            schedule!("xmm"),
            bs = in(reg) BSWAP32.0.as_ptr(),
            k = in(reg) K4.0.as_ptr(),
            p = in(reg) block.as_ptr(),
            wk = in(reg) wk.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _,
            options(nostack),
        );
    }
}

/// `W + K` of blocks `a` (low lanes) and `b` (high lanes) on AVX2.
///
/// # Safety
/// Inside [`crate::simd::section_wide`], with AVX2 present.
unsafe fn sched_avx2(a: &[u8; 64], b: &[u8; 64], wa: &mut [u32; 80], wb: &mut [u32; 80]) {
    // SAFETY: as `sched_ssse3`, in a wide section on an AVX2 CPU; K8 and
    // BSWAP32 are 32-byte aligned for the m256 operands.
    unsafe {
        core::arch::asm!(
            "vmovdqa ymm10, [{bs}]",
            schedule!("ymm"),
            "vzeroupper",
            bs = in(reg) BSWAP32.0.as_ptr(),
            k = in(reg) K8.0.as_ptr(),
            pa = in(reg) a.as_ptr(),
            pb = in(reg) b.as_ptr(),
            wa = in(reg) wa.as_mut_ptr(),
            wb = in(reg) wb.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _,
            options(nostack),
        );
    }
}

/// Compress `blocks` into `state` with `isa`, [`CHUNK`] blocks per
/// section. Returns false, with `state` untouched, when the CPU lacks
/// `isa`; a refused section falls back to the portable compression for
/// that chunk.
pub(crate) fn blocks(isa: Isa, state: &mut [u32; 5], blocks: &[[u8; 64]]) -> bool {
    if !supported(isa) {
        return false;
    }
    for chunk in blocks.chunks(CHUNK) {
        let done = match isa {
            Isa::Ni => {
                // SAFETY: inside a section, and caps() reported SHA-NI.
                section(|| unsafe { compress_ni(state, chunk) });
                true
            }
            Isa::Ssse3 => {
                section(|| {
                    let mut wk = [0u32; 80];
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
                let mut wk = [0u32; 80];
                for b in chunk {
                    // SAFETY: inside a wide section, and caps() reported AVX.
                    unsafe { sched_avx(b, &mut wk) };
                    rounds(state, &wk);
                }
                wk.zeroize();
            })
            .is_some(),
            Isa::Avx2 => section_wide(false, || {
                let mut wa = [0u32; 80];
                let mut wb = [0u32; 80];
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
                crate::pbkdf2_sha1::Sha1::compress_block(state, b);
            }
        }
    }
    true
}

/// The library path ([`crate::pbkdf2_sha1::Sha1`]): the fastest variant
/// for `n` blocks, or `None` for the portable code.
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
pub(crate) fn lib_blocks(state: &mut [u32; 5], b: &[[u8; 64]]) -> bool {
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

    const IV: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    #[test]
    fn every_isa_matches_portable() {
        for isa in [Isa::Ssse3, Isa::Avx, Isa::Avx2, Isa::Ni] {
            if !supported(isa) {
                std::eprintln!("{isa:?} not on this CPU; skipped");
                continue;
            }
            for n in [1usize, 2, 3, 7, 32, 33, 65] {
                let input = data(n as u64 * 13 + 5, n);
                let mut want = IV;
                let mut got = IV;
                for b in &input {
                    crate::pbkdf2_sha1::Sha1::compress_block(&mut want, b);
                }
                assert!(blocks(isa, &mut got, &input));
                assert_eq!(got, want, "{isa:?} n={n}");
            }
        }
    }

    /// FIPS 180-2 Appendix A.1: SHA-1("abc"), one padded block, on
    /// SHA-NI.
    #[test]
    fn ni_abc() {
        if !supported(Isa::Ni) {
            return;
        }
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        block[3] = 0x80;
        block[63] = 24;
        let mut h = IV;
        assert!(blocks(Isa::Ni, &mut h, &[block]));
        assert_eq!(
            h,
            [0xa9993e36, 0x4706816a, 0xba3e2571, 0x7850c26c, 0x9cd0d89d]
        );
    }
}
