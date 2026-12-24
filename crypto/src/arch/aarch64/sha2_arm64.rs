// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/sha2-armv8.pl,
// lib/crypto/arm64/sha256.h, lib/crypto/arm64/sha512.h (which paths
// Linux runs without the SHA-2 extensions; this file is written from
// FIPS 180-4 and the Arm ARM, not from the CRYPTOGAMS code).
// Linux kernel credits: see LICENSES.md.

//! SHA-256 and SHA-512 for cores without the SHA-2 extensions (the
//! Cortex-A72 in the Raspberry Pi 4), as Linux's arm64 library runs
//! them: SHA-256 with its message schedule on NEON
//! ([`sha256_blocks_neon`], Linux `sha256_block_neon`), SHA-256 and
//! SHA-512 on the integer unit alone ([`sha256_blocks_scalar`],
//! [`sha512_blocks_scalar`], Linux `sha256_block_data_order` /
//! `sha512_block_data_order`).
//!
//! **Rounds** (FIPS 180-4 §6.2.2, §6.4.2) are unrolled with the working
//! variables renamed instead of moved: round `i` reads `a`..`h` rotated
//! right by `i mod 8`, adds `T1` into `d` and leaves `T1 + T2` in `h`.
//! `Σ` is one `ROR` and two `EOR`s with a rotated operand, `Ch(e, f, g)`
//! is `(e ∧ f) + (¬e ∧ g)` (the two terms share no bits), and
//! `Maj(a, b, c) = ((a ⊕ b) ∧ (b ⊕ c)) ⊕ b`.
//!
//! **Schedule.** The scalar code keeps `W` in a 16-word ring in memory
//! (`W[i]` overwrites `W[i − 16]`), so rounds 16.. repeat with a period
//! of 16 and run as a loop. The NEON code computes `W[i..i+4]` per step:
//! `σ0` over `W[i−15..i−11]` and the `W[i−16]`, `W[i−7]` terms lane-wise,
//! then `σ1` in two halves since `W[i+2]`, `W[i+3]` need the `W[i]`,
//! `W[i+1]` it has just produced; `W + K` for the whole block is stored
//! once and the rounds load one word each.
//!
//! No branch or memory index depends on the data.

use zeroize::Zeroize;

use crate::sha256::K as K256_CONST;
use crate::sha512::K as K512_CONST;

#[repr(C, align(16))]
struct Align16([u32; 64]);
static K256: Align16 = Align16(K256_CONST);

static K512: [u64; 80] = K512_CONST;

/// One SHA-256 round on the 32-bit views of `{$a}`..`{$h}`, with
/// `W[i] + K[i]` in `{t2:w}`: `d += T1`, `h = T1 + T2`.
macro_rules! r256 {
    ($a:literal, $b:literal, $c:literal, $d:literal,
     $e:literal, $f:literal, $g:literal, $h:literal) => {
        concat!(
            "add {",
            $h,
            ":w}, {",
            $h,
            ":w}, {t2:w}\n",
            "ror {t0:w}, {",
            $e,
            ":w}, #6\n",
            "eor {t0:w}, {t0:w}, {",
            $e,
            ":w}, ror #11\n",
            "eor {t0:w}, {t0:w}, {",
            $e,
            ":w}, ror #25\n",
            "add {",
            $h,
            ":w}, {",
            $h,
            ":w}, {t0:w}\n",
            "and {t0:w}, {",
            $f,
            ":w}, {",
            $e,
            ":w}\n",
            "bic {t1:w}, {",
            $g,
            ":w}, {",
            $e,
            ":w}\n",
            "add {",
            $h,
            ":w}, {",
            $h,
            ":w}, {t0:w}\n",
            "add {",
            $h,
            ":w}, {",
            $h,
            ":w}, {t1:w}\n",
            "add {",
            $d,
            ":w}, {",
            $d,
            ":w}, {",
            $h,
            ":w}\n",
            "ror {t0:w}, {",
            $a,
            ":w}, #2\n",
            "eor {t0:w}, {t0:w}, {",
            $a,
            ":w}, ror #13\n",
            "eor {t0:w}, {t0:w}, {",
            $a,
            ":w}, ror #22\n",
            "eor {t1:w}, {",
            $a,
            ":w}, {",
            $b,
            ":w}\n",
            "eor {t3:w}, {",
            $b,
            ":w}, {",
            $c,
            ":w}\n",
            "and {t1:w}, {t1:w}, {t3:w}\n",
            "eor {t1:w}, {t1:w}, {",
            $b,
            ":w}\n",
            "add {",
            $h,
            ":w}, {",
            $h,
            ":w}, {t0:w}\n",
            "add {",
            $h,
            ":w}, {",
            $h,
            ":w}, {t1:w}\n",
        )
    };
}

/// SHA-256 `W[i]` (`i < 16`) from the block into the ring at byte
/// offset `$o`, then `{t2:w} = W[i] + K[i]`.
macro_rules! w256_load {
    ($o:literal) => {
        concat!(
            "ldr {t2:w}, [{p}], #4\n",
            "rev {t2:w}, {t2:w}\n",
            "str {t2:w}, [{w}, #",
            $o,
            "]\n",
            "ldr {t3:w}, [{kp}], #4\n",
            "add {t2:w}, {t2:w}, {t3:w}\n",
        )
    };
}

/// SHA-256 `W[i] = σ1(W[i−2]) + W[i−7] + σ0(W[i−15]) + W[i−16]` (`i ≥
/// 16`), ring offsets of `W[i−15]`, `W[i−2]`, `W[i−16]` (= `W[i]`) and
/// `W[i−7]`; then `{t2:w} = W[i] + K[i]`.
macro_rules! w256_sched {
    ($o15:literal, $o2:literal, $o16:literal, $o7:literal) => {
        concat!(
            "ldr {t0:w}, [{w}, #",
            $o15,
            "]\n",
            "ldr {t1:w}, [{w}, #",
            $o2,
            "]\n",
            "ldr {t2:w}, [{w}, #",
            $o16,
            "]\n",
            "ldr {t3:w}, [{w}, #",
            $o7,
            "]\n",
            "add {t2:w}, {t2:w}, {t3:w}\n",
            "ror {t3:w}, {t0:w}, #7\n",
            "eor {t3:w}, {t3:w}, {t0:w}, ror #18\n",
            "eor {t3:w}, {t3:w}, {t0:w}, lsr #3\n",
            "add {t2:w}, {t2:w}, {t3:w}\n",
            "ror {t3:w}, {t1:w}, #17\n",
            "eor {t3:w}, {t3:w}, {t1:w}, ror #19\n",
            "eor {t3:w}, {t3:w}, {t1:w}, lsr #10\n",
            "add {t2:w}, {t2:w}, {t3:w}\n",
            "str {t2:w}, [{w}, #",
            $o16,
            "]\n",
            "ldr {t3:w}, [{kp}], #4\n",
            "add {t2:w}, {t2:w}, {t3:w}\n",
        )
    };
}

/// One SHA-512 round on `{$a}`..`{$h}` with `W[i] + K[i]` in `{t2}`.
macro_rules! r512 {
    ($a:literal, $b:literal, $c:literal, $d:literal,
     $e:literal, $f:literal, $g:literal, $h:literal) => {
        concat!(
            "add {",
            $h,
            "}, {",
            $h,
            "}, {t2}\n",
            "ror {t0}, {",
            $e,
            "}, #14\n",
            "eor {t0}, {t0}, {",
            $e,
            "}, ror #18\n",
            "eor {t0}, {t0}, {",
            $e,
            "}, ror #41\n",
            "add {",
            $h,
            "}, {",
            $h,
            "}, {t0}\n",
            "and {t0}, {",
            $f,
            "}, {",
            $e,
            "}\n",
            "bic {t1}, {",
            $g,
            "}, {",
            $e,
            "}\n",
            "add {",
            $h,
            "}, {",
            $h,
            "}, {t0}\n",
            "add {",
            $h,
            "}, {",
            $h,
            "}, {t1}\n",
            "add {",
            $d,
            "}, {",
            $d,
            "}, {",
            $h,
            "}\n",
            "ror {t0}, {",
            $a,
            "}, #28\n",
            "eor {t0}, {t0}, {",
            $a,
            "}, ror #34\n",
            "eor {t0}, {t0}, {",
            $a,
            "}, ror #39\n",
            "eor {t1}, {",
            $a,
            "}, {",
            $b,
            "}\n",
            "eor {t3}, {",
            $b,
            "}, {",
            $c,
            "}\n",
            "and {t1}, {t1}, {t3}\n",
            "eor {t1}, {t1}, {",
            $b,
            "}\n",
            "add {",
            $h,
            "}, {",
            $h,
            "}, {t0}\n",
            "add {",
            $h,
            "}, {",
            $h,
            "}, {t1}\n",
        )
    };
}

/// SHA-512 `W[i]` (`i < 16`), as [`w256_load`].
macro_rules! w512_load {
    ($o:literal) => {
        concat!(
            "ldr {t2}, [{p}], #8\n",
            "rev {t2}, {t2}\n",
            "str {t2}, [{w}, #",
            $o,
            "]\n",
            "ldr {t3}, [{kp}], #8\n",
            "add {t2}, {t2}, {t3}\n",
        )
    };
}

/// SHA-512 `W[i]` (`i ≥ 16`), as [`w256_sched`].
macro_rules! w512_sched {
    ($o15:literal, $o2:literal, $o16:literal, $o7:literal) => {
        concat!(
            "ldr {t0}, [{w}, #",
            $o15,
            "]\n",
            "ldr {t1}, [{w}, #",
            $o2,
            "]\n",
            "ldr {t2}, [{w}, #",
            $o16,
            "]\n",
            "ldr {t3}, [{w}, #",
            $o7,
            "]\n",
            "add {t2}, {t2}, {t3}\n",
            "ror {t3}, {t0}, #1\n",
            "eor {t3}, {t3}, {t0}, ror #8\n",
            "eor {t3}, {t3}, {t0}, lsr #7\n",
            "add {t2}, {t2}, {t3}\n",
            "ror {t3}, {t1}, #19\n",
            "eor {t3}, {t3}, {t1}, ror #61\n",
            "eor {t3}, {t3}, {t1}, lsr #6\n",
            "add {t2}, {t2}, {t3}\n",
            "str {t2}, [{w}, #",
            $o16,
            "]\n",
            "ldr {t3}, [{kp}], #8\n",
            "add {t2}, {t2}, {t3}\n",
        )
    };
}

/// SHA-256 `σ0` (`$s = 0`: rotations 7, 18, shift 3) or `σ1` (17, 19,
/// 10) of `v4.4s` into `v5.4s`; `v6` scratch.
macro_rules! nsigma {
    ($r1:literal, $l1:literal, $r2:literal, $l2:literal, $sh:literal) => {
        concat!(
            "ushr v5.4s, v4.4s, #",
            $r1,
            "\n",
            "sli v5.4s, v4.4s, #",
            $l1,
            "\n",
            "ushr v6.4s, v4.4s, #",
            $r2,
            "\n",
            "sli v6.4s, v4.4s, #",
            $l2,
            "\n",
            "eor v5.16b, v5.16b, v6.16b\n",
            "ushr v6.4s, v4.4s, #",
            $sh,
            "\n",
            "eor v5.16b, v5.16b, v6.16b\n",
        )
    };
}

/// `W[i..i+4]` into `v$x0` from `W[i−16..i]` in `v$x0`..`v$x3`, then
/// `W + K` stored at `{wk}` (post-incremented). Zero in `v31`.
macro_rules! nsched {
    ($x0:literal, $x1:literal, $x2:literal, $x3:literal) => {
        concat!(
            "ext v4.16b, v",
            $x0,
            ".16b, v",
            $x1,
            ".16b, #4\n",
            "ext v5.16b, v",
            $x2,
            ".16b, v",
            $x3,
            ".16b, #4\n",
            "add v",
            $x0,
            ".4s, v",
            $x0,
            ".4s, v5.4s\n",
            nsigma!(7, 25, 18, 14, 3),
            "add v",
            $x0,
            ".4s, v",
            $x0,
            ".4s, v5.4s\n",
            "ext v4.16b, v",
            $x3,
            ".16b, v31.16b, #8\n",
            nsigma!(17, 15, 19, 13, 10),
            "add v",
            $x0,
            ".4s, v",
            $x0,
            ".4s, v5.4s\n",
            "ext v4.16b, v31.16b, v",
            $x0,
            ".16b, #8\n",
            nsigma!(17, 15, 19, 13, 10),
            "add v",
            $x0,
            ".4s, v",
            $x0,
            ".4s, v5.4s\n",
            "ld1 {{v7.4s}}, [{kp}], #16\n",
            "add v7.4s, v",
            $x0,
            ".4s, v7.4s\n",
            "st1 {{v7.4s}}, [{wk}], #16\n",
        )
    };
}

/// Compress whole 64-byte blocks of `blocks` into `state`, the message
/// schedule on NEON.
pub(crate) fn sha256_blocks_neon(state: &mut [u32; 8], blocks: &[u8]) {
    let n = blocks.len() / 64;
    if n == 0 {
        return;
    }
    let mut wk = [0u32; 64];
    // SAFETY: plain NEON and integer instructions; `state` is 32 bytes,
    // `wk` 256, the constants 256; `blocks` holds `n` blocks and is only
    // read. No stack use (`wk` is a Rust local passed by pointer).
    unsafe {
        neon_asm!(
            "movi v31.16b, #0",
            "1:",
            "mov {kp}, {k}",
            "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
            "rev32 v0.16b, v0.16b",
            "rev32 v1.16b, v1.16b",
            "rev32 v2.16b, v2.16b",
            "rev32 v3.16b, v3.16b",
            "ld1 {{v4.4s, v5.4s, v6.4s, v7.4s}}, [{kp}], #64",
            "add v4.4s, v4.4s, v0.4s",
            "add v5.4s, v5.4s, v1.4s",
            "add v6.4s, v6.4s, v2.4s",
            "add v7.4s, v7.4s, v3.4s",
            "st1 {{v4.4s, v5.4s, v6.4s, v7.4s}}, [{wk}], #64",
            "mov {cnt}, #3",
            "2:",
            nsched!(0, 1, 2, 3),
            nsched!(1, 2, 3, 0),
            nsched!(2, 3, 0, 1),
            nsched!(3, 0, 1, 2),
            "subs {cnt}, {cnt}, #1",
            "b.ne 2b",
            "sub {wk}, {wk}, #256",
            "ldp {a:w}, {b:w}, [{st}]",
            "ldp {c:w}, {d:w}, [{st}, #8]",
            "ldp {e:w}, {f:w}, [{st}, #16]",
            "ldp {g:w}, {h:w}, [{st}, #24]",
            "mov {cnt}, #8",
            "3:",
            "ldr {t2:w}, [{wk}], #4",
            r256!("a", "b", "c", "d", "e", "f", "g", "h"),
            "ldr {t2:w}, [{wk}], #4",
            r256!("h", "a", "b", "c", "d", "e", "f", "g"),
            "ldr {t2:w}, [{wk}], #4",
            r256!("g", "h", "a", "b", "c", "d", "e", "f"),
            "ldr {t2:w}, [{wk}], #4",
            r256!("f", "g", "h", "a", "b", "c", "d", "e"),
            "ldr {t2:w}, [{wk}], #4",
            r256!("e", "f", "g", "h", "a", "b", "c", "d"),
            "ldr {t2:w}, [{wk}], #4",
            r256!("d", "e", "f", "g", "h", "a", "b", "c"),
            "ldr {t2:w}, [{wk}], #4",
            r256!("c", "d", "e", "f", "g", "h", "a", "b"),
            "ldr {t2:w}, [{wk}], #4",
            r256!("b", "c", "d", "e", "f", "g", "h", "a"),
            "subs {cnt}, {cnt}, #1",
            "b.ne 3b",
            "sub {wk}, {wk}, #256",
            "ldp {t0:w}, {t1:w}, [{st}]",
            "add {a:w}, {a:w}, {t0:w}",
            "add {b:w}, {b:w}, {t1:w}",
            "stp {a:w}, {b:w}, [{st}]",
            "ldp {t0:w}, {t1:w}, [{st}, #8]",
            "add {c:w}, {c:w}, {t0:w}",
            "add {d:w}, {d:w}, {t1:w}",
            "stp {c:w}, {d:w}, [{st}, #8]",
            "ldp {t0:w}, {t1:w}, [{st}, #16]",
            "add {e:w}, {e:w}, {t0:w}",
            "add {f:w}, {f:w}, {t1:w}",
            "stp {e:w}, {f:w}, [{st}, #16]",
            "ldp {t0:w}, {t1:w}, [{st}, #24]",
            "add {g:w}, {g:w}, {t0:w}",
            "add {h:w}, {h:w}, {t1:w}",
            "stp {g:w}, {h:w}, [{st}, #24]",
            "subs {n}, {n}, #1",
            "b.ne 1b",
                a = out(reg) _,
                b = out(reg) _,
                c = out(reg) _,
                d = out(reg) _,
                e = out(reg) _,
                f = out(reg) _,
                g = out(reg) _,
                h = out(reg) _,
                t0 = out(reg) _,
                t1 = out(reg) _,
                t2 = out(reg) _,
                t3 = out(reg) _,
                st = in(reg) state.as_mut_ptr(),
                k = in(reg) K256.0.as_ptr(),
                kp = out(reg) _,
                wk = inout(reg) wk.as_mut_ptr() => _,
                p = inout(reg) blocks.as_ptr() => _,
                n = inout(reg) n => _,
                cnt = out(reg) _,
        );
    }
    wk.zeroize();
}

/// Compress whole 64-byte blocks of `blocks` into `state` on the integer
/// unit alone.
pub(crate) fn sha256_blocks_scalar(state: &mut [u32; 8], blocks: &[u8]) {
    let n = blocks.len() / 64;
    if n == 0 {
        return;
    }
    let mut w = [0u32; 16];
    // SAFETY: integer instructions only; `state` is 32 bytes, `w` 64,
    // the constants 256; `blocks` holds `n` blocks and is only read.
    unsafe {
        core::arch::asm!(
            "1:",
            "mov {kp}, {k}",
            "ldp {a:w}, {b:w}, [{st}]",
            "ldp {c:w}, {d:w}, [{st}, #8]",
            "ldp {e:w}, {f:w}, [{st}, #16]",
            "ldp {g:w}, {h:w}, [{st}, #24]",
            w256_load!("0"),
            r256!("a", "b", "c", "d", "e", "f", "g", "h"),
            w256_load!("4"),
            r256!("h", "a", "b", "c", "d", "e", "f", "g"),
            w256_load!("8"),
            r256!("g", "h", "a", "b", "c", "d", "e", "f"),
            w256_load!("12"),
            r256!("f", "g", "h", "a", "b", "c", "d", "e"),
            w256_load!("16"),
            r256!("e", "f", "g", "h", "a", "b", "c", "d"),
            w256_load!("20"),
            r256!("d", "e", "f", "g", "h", "a", "b", "c"),
            w256_load!("24"),
            r256!("c", "d", "e", "f", "g", "h", "a", "b"),
            w256_load!("28"),
            r256!("b", "c", "d", "e", "f", "g", "h", "a"),
            w256_load!("32"),
            r256!("a", "b", "c", "d", "e", "f", "g", "h"),
            w256_load!("36"),
            r256!("h", "a", "b", "c", "d", "e", "f", "g"),
            w256_load!("40"),
            r256!("g", "h", "a", "b", "c", "d", "e", "f"),
            w256_load!("44"),
            r256!("f", "g", "h", "a", "b", "c", "d", "e"),
            w256_load!("48"),
            r256!("e", "f", "g", "h", "a", "b", "c", "d"),
            w256_load!("52"),
            r256!("d", "e", "f", "g", "h", "a", "b", "c"),
            w256_load!("56"),
            r256!("c", "d", "e", "f", "g", "h", "a", "b"),
            w256_load!("60"),
            r256!("b", "c", "d", "e", "f", "g", "h", "a"),
            "mov {cnt}, #3",
            "2:",
            w256_sched!("4", "56", "0", "36"),
            r256!("a", "b", "c", "d", "e", "f", "g", "h"),
            w256_sched!("8", "60", "4", "40"),
            r256!("h", "a", "b", "c", "d", "e", "f", "g"),
            w256_sched!("12", "0", "8", "44"),
            r256!("g", "h", "a", "b", "c", "d", "e", "f"),
            w256_sched!("16", "4", "12", "48"),
            r256!("f", "g", "h", "a", "b", "c", "d", "e"),
            w256_sched!("20", "8", "16", "52"),
            r256!("e", "f", "g", "h", "a", "b", "c", "d"),
            w256_sched!("24", "12", "20", "56"),
            r256!("d", "e", "f", "g", "h", "a", "b", "c"),
            w256_sched!("28", "16", "24", "60"),
            r256!("c", "d", "e", "f", "g", "h", "a", "b"),
            w256_sched!("32", "20", "28", "0"),
            r256!("b", "c", "d", "e", "f", "g", "h", "a"),
            w256_sched!("36", "24", "32", "4"),
            r256!("a", "b", "c", "d", "e", "f", "g", "h"),
            w256_sched!("40", "28", "36", "8"),
            r256!("h", "a", "b", "c", "d", "e", "f", "g"),
            w256_sched!("44", "32", "40", "12"),
            r256!("g", "h", "a", "b", "c", "d", "e", "f"),
            w256_sched!("48", "36", "44", "16"),
            r256!("f", "g", "h", "a", "b", "c", "d", "e"),
            w256_sched!("52", "40", "48", "20"),
            r256!("e", "f", "g", "h", "a", "b", "c", "d"),
            w256_sched!("56", "44", "52", "24"),
            r256!("d", "e", "f", "g", "h", "a", "b", "c"),
            w256_sched!("60", "48", "56", "28"),
            r256!("c", "d", "e", "f", "g", "h", "a", "b"),
            w256_sched!("0", "52", "60", "32"),
            r256!("b", "c", "d", "e", "f", "g", "h", "a"),
            "subs {cnt}, {cnt}, #1",
            "b.ne 2b",
            "ldp {t0:w}, {t1:w}, [{st}]",
            "add {a:w}, {a:w}, {t0:w}",
            "add {b:w}, {b:w}, {t1:w}",
            "stp {a:w}, {b:w}, [{st}]",
            "ldp {t0:w}, {t1:w}, [{st}, #8]",
            "add {c:w}, {c:w}, {t0:w}",
            "add {d:w}, {d:w}, {t1:w}",
            "stp {c:w}, {d:w}, [{st}, #8]",
            "ldp {t0:w}, {t1:w}, [{st}, #16]",
            "add {e:w}, {e:w}, {t0:w}",
            "add {f:w}, {f:w}, {t1:w}",
            "stp {e:w}, {f:w}, [{st}, #16]",
            "ldp {t0:w}, {t1:w}, [{st}, #24]",
            "add {g:w}, {g:w}, {t0:w}",
            "add {h:w}, {h:w}, {t1:w}",
            "stp {g:w}, {h:w}, [{st}, #24]",
            "subs {n}, {n}, #1",
            "b.ne 1b",
                a = out(reg) _,
                b = out(reg) _,
                c = out(reg) _,
                d = out(reg) _,
                e = out(reg) _,
                f = out(reg) _,
                g = out(reg) _,
                h = out(reg) _,
                t0 = out(reg) _,
                t1 = out(reg) _,
                t2 = out(reg) _,
                t3 = out(reg) _,
                st = in(reg) state.as_mut_ptr(),
                k = in(reg) K256.0.as_ptr(),
                kp = out(reg) _,
                w = in(reg) w.as_mut_ptr(),
                p = inout(reg) blocks.as_ptr() => _,
                n = inout(reg) n => _,
                cnt = out(reg) _,
                options(nostack),
        );
    }
    w.zeroize();
}

/// Compress whole 128-byte blocks of `blocks` into `state` on the
/// integer unit.
pub(crate) fn sha512_blocks_scalar(state: &mut [u64; 8], blocks: &[u8]) {
    let n = blocks.len() / 128;
    if n == 0 {
        return;
    }
    let mut w = [0u64; 16];
    // SAFETY: integer instructions only; `state` is 64 bytes, `w` 128,
    // the constants 640; `blocks` holds `n` blocks and is only read.
    unsafe {
        core::arch::asm!(
            "1:",
            "mov {kp}, {k}",
            "ldp {a}, {b}, [{st}]",
            "ldp {c}, {d}, [{st}, #16]",
            "ldp {e}, {f}, [{st}, #32]",
            "ldp {g}, {h}, [{st}, #48]",
            w512_load!("0"),
            r512!("a", "b", "c", "d", "e", "f", "g", "h"),
            w512_load!("8"),
            r512!("h", "a", "b", "c", "d", "e", "f", "g"),
            w512_load!("16"),
            r512!("g", "h", "a", "b", "c", "d", "e", "f"),
            w512_load!("24"),
            r512!("f", "g", "h", "a", "b", "c", "d", "e"),
            w512_load!("32"),
            r512!("e", "f", "g", "h", "a", "b", "c", "d"),
            w512_load!("40"),
            r512!("d", "e", "f", "g", "h", "a", "b", "c"),
            w512_load!("48"),
            r512!("c", "d", "e", "f", "g", "h", "a", "b"),
            w512_load!("56"),
            r512!("b", "c", "d", "e", "f", "g", "h", "a"),
            w512_load!("64"),
            r512!("a", "b", "c", "d", "e", "f", "g", "h"),
            w512_load!("72"),
            r512!("h", "a", "b", "c", "d", "e", "f", "g"),
            w512_load!("80"),
            r512!("g", "h", "a", "b", "c", "d", "e", "f"),
            w512_load!("88"),
            r512!("f", "g", "h", "a", "b", "c", "d", "e"),
            w512_load!("96"),
            r512!("e", "f", "g", "h", "a", "b", "c", "d"),
            w512_load!("104"),
            r512!("d", "e", "f", "g", "h", "a", "b", "c"),
            w512_load!("112"),
            r512!("c", "d", "e", "f", "g", "h", "a", "b"),
            w512_load!("120"),
            r512!("b", "c", "d", "e", "f", "g", "h", "a"),
            "mov {cnt}, #4",
            "2:",
            w512_sched!("8", "112", "0", "72"),
            r512!("a", "b", "c", "d", "e", "f", "g", "h"),
            w512_sched!("16", "120", "8", "80"),
            r512!("h", "a", "b", "c", "d", "e", "f", "g"),
            w512_sched!("24", "0", "16", "88"),
            r512!("g", "h", "a", "b", "c", "d", "e", "f"),
            w512_sched!("32", "8", "24", "96"),
            r512!("f", "g", "h", "a", "b", "c", "d", "e"),
            w512_sched!("40", "16", "32", "104"),
            r512!("e", "f", "g", "h", "a", "b", "c", "d"),
            w512_sched!("48", "24", "40", "112"),
            r512!("d", "e", "f", "g", "h", "a", "b", "c"),
            w512_sched!("56", "32", "48", "120"),
            r512!("c", "d", "e", "f", "g", "h", "a", "b"),
            w512_sched!("64", "40", "56", "0"),
            r512!("b", "c", "d", "e", "f", "g", "h", "a"),
            w512_sched!("72", "48", "64", "8"),
            r512!("a", "b", "c", "d", "e", "f", "g", "h"),
            w512_sched!("80", "56", "72", "16"),
            r512!("h", "a", "b", "c", "d", "e", "f", "g"),
            w512_sched!("88", "64", "80", "24"),
            r512!("g", "h", "a", "b", "c", "d", "e", "f"),
            w512_sched!("96", "72", "88", "32"),
            r512!("f", "g", "h", "a", "b", "c", "d", "e"),
            w512_sched!("104", "80", "96", "40"),
            r512!("e", "f", "g", "h", "a", "b", "c", "d"),
            w512_sched!("112", "88", "104", "48"),
            r512!("d", "e", "f", "g", "h", "a", "b", "c"),
            w512_sched!("120", "96", "112", "56"),
            r512!("c", "d", "e", "f", "g", "h", "a", "b"),
            w512_sched!("0", "104", "120", "64"),
            r512!("b", "c", "d", "e", "f", "g", "h", "a"),
            "subs {cnt}, {cnt}, #1",
            "b.ne 2b",
            "ldp {t0}, {t1}, [{st}]",
            "add {a}, {a}, {t0}",
            "add {b}, {b}, {t1}",
            "stp {a}, {b}, [{st}]",
            "ldp {t0}, {t1}, [{st}, #16]",
            "add {c}, {c}, {t0}",
            "add {d}, {d}, {t1}",
            "stp {c}, {d}, [{st}, #16]",
            "ldp {t0}, {t1}, [{st}, #32]",
            "add {e}, {e}, {t0}",
            "add {f}, {f}, {t1}",
            "stp {e}, {f}, [{st}, #32]",
            "ldp {t0}, {t1}, [{st}, #48]",
            "add {g}, {g}, {t0}",
            "add {h}, {h}, {t1}",
            "stp {g}, {h}, [{st}, #48]",
            "subs {n}, {n}, #1",
            "b.ne 1b",
                a = out(reg) _,
                b = out(reg) _,
                c = out(reg) _,
                d = out(reg) _,
                e = out(reg) _,
                f = out(reg) _,
                g = out(reg) _,
                h = out(reg) _,
                t0 = out(reg) _,
                t1 = out(reg) _,
                t2 = out(reg) _,
                t3 = out(reg) _,
                st = in(reg) state.as_mut_ptr(),
                k = in(reg) K512.as_ptr(),
                kp = out(reg) _,
                w = in(reg) w.as_mut_ptr(),
                p = inout(reg) blocks.as_ptr() => _,
                n = inout(reg) n => _,
                cnt = out(reg) _,
                options(nostack),
        );
    }
    w.zeroize();
}
