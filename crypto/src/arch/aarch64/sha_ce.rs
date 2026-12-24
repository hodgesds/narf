// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/sha1.h,
// lib/crypto/arm64/sha256.h, lib/crypto/arm64/sha512.h,
// lib/crypto/arm64/sha3.h (the library dispatch and the old `sha*-ce`
// driver names; this file is written from the Arm ARM and FIPS 180-4 /
// FIPS 202).
// Linux kernel credits: see LICENSES.md.

//! SHA-1, SHA-256, SHA-512 and Keccak-f\[1600\] on the ARMv8 Crypto
//! Extensions.
//!
//! Sources: FIPS 180-4 §6.1.2, §6.2.2, §6.4.2 (the compressions and their
//! message schedules), FIPS 202 §3.2 (θ, ρ, π, χ, ι), and the Arm ARM
//! (DDI 0487) descriptions of `SHA1C`/`SHA1P`/`SHA1M`/`SHA1H`/`SHA1SU0`/
//! `SHA1SU1`, `SHA256H`/`SHA256H2`/`SHA256SU0`/`SHA256SU1`,
//! `SHA512H`/`SHA512H2`/`SHA512SU0`/`SHA512SU1` and `EOR3`/`RAX1`/`XAR`/
//! `BCAX`.
//!
//! - SHA-1 runs four rounds per `SHA1C`/`P`/`M`; `SHA1H` of `a` before a
//!   group is the next group's `e`.
//! - SHA-256 runs four rounds per `SHA256H` + `SHA256H2` on `ABCD`/`EFGH`.
//! - SHA-512 runs two rounds per `SHA512H` + `SHA512H2` on the pairs
//!   `[a, b]`, `[c, d]`, `[e, f]`, `[g, h]`: with `W' = swap(K + W) + GH`,
//!   `SHA512H(ext(EF, GH), ext(CD, EF), W')` gives the two `T1` sums, the
//!   new `EF` is `CD + T` and `SHA512H2(CD, AB, T)` the new `AB`; the
//!   pairs then trade roles (`AB` ↔ `CD`, `EF` ↔ `GH`), which repeats
//!   every two steps.
//! - Keccak keeps lane `x + 5y` in `v{x + 5y}`: θ is two `EOR3` per
//!   column and `RAX1` for `D`, ρ∘π one `XAR` per lane walked backwards
//!   round π's 24-cycle, χ five `BCAX` per row. The rounds loop 24
//!   times over the ι constants.
//!
//! The instruction sequences were checked against FIPS models before
//! being written down here; the `crypto/arm64` kernel tests compare
//! them with the portable code.

/// SHA-1 round constants (FIPS 180-4 §4.2.1).
static K1: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];
/// SHA-256 round constants, in memory for the loads.
static K256: [u32; 64] = crate::sha256::K;
/// SHA-512 round constants.
static K512: [u64; 80] = crate::sha512::K;
/// Keccak ι constants.
static RC: [u64; 24] = crate::sha3::RC;

/// SHA-1 group `g` (four rounds) with message vector `v$m`, `$op` the
/// round function, `e` in `s$e`, the next `e` to `s$en`.
macro_rules! sha1_group {
    ($op:literal, $m:literal, $k:literal, $e:literal, $en:literal) => {
        concat!(
            "add v22.4s, v",
            $m,
            ".4s, v",
            $k,
            ".4s\n",
            "sha1h s",
            $en,
            ", s0\n",
            $op,
            " q0, s",
            $e,
            ", v22.4s\n",
        )
    };
}

/// SHA-1 schedule: the words of group `g + 4` into `v$m0`.
macro_rules! sha1_sched {
    ($m0:literal, $m1:literal, $m2:literal, $m3:literal) => {
        concat!(
            "sha1su0 v",
            $m0,
            ".4s, v",
            $m1,
            ".4s, v",
            $m2,
            ".4s\n",
            "sha1su1 v",
            $m0,
            ".4s, v",
            $m3,
            ".4s\n",
        )
    };
}

/// SHA-1 compression of whole 64-byte blocks (FEAT_SHA1 required).
pub(crate) fn sha1_blocks(state: &mut [u32; 5], blocks: &[u8]) {
    let n = blocks.len() / 64;
    if n == 0 {
        return;
    }
    // SAFETY: the dispatcher checked FEAT_SHA1; `state` is 20 bytes and
    // `blocks` holds `n` blocks, only read.
    unsafe {
        neon_asm!(
            ".arch_extension sha2",
            "ld1 {{v0.4s}}, [{st}]",
            "ldr s20, [{st}, #16]",
            "ld1r {{v16.4s}}, [{k}]",
            "add {t}, {k}, #4",
            "ld1r {{v17.4s}}, [{t}]",
            "add {t}, {k}, #8",
            "ld1r {{v18.4s}}, [{t}]",
            "add {t}, {k}, #12",
            "ld1r {{v19.4s}}, [{t}]",
            "2:",
            "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{p}], #64",
            "rev32 v4.16b, v4.16b",
            "rev32 v5.16b, v5.16b",
            "rev32 v6.16b, v6.16b",
            "rev32 v7.16b, v7.16b",
            "mov v2.16b, v0.16b",
            "mov v3.16b, v20.16b",
            sha1_group!("sha1c", 4, 16, 20, 21),
            sha1_sched!(4, 5, 6, 7),
            sha1_group!("sha1c", 5, 16, 21, 20),
            sha1_sched!(5, 6, 7, 4),
            sha1_group!("sha1c", 6, 16, 20, 21),
            sha1_sched!(6, 7, 4, 5),
            sha1_group!("sha1c", 7, 16, 21, 20),
            sha1_sched!(7, 4, 5, 6),
            sha1_group!("sha1c", 4, 16, 20, 21),
            sha1_sched!(4, 5, 6, 7),
            sha1_group!("sha1p", 5, 17, 21, 20),
            sha1_sched!(5, 6, 7, 4),
            sha1_group!("sha1p", 6, 17, 20, 21),
            sha1_sched!(6, 7, 4, 5),
            sha1_group!("sha1p", 7, 17, 21, 20),
            sha1_sched!(7, 4, 5, 6),
            sha1_group!("sha1p", 4, 17, 20, 21),
            sha1_sched!(4, 5, 6, 7),
            sha1_group!("sha1p", 5, 17, 21, 20),
            sha1_sched!(5, 6, 7, 4),
            sha1_group!("sha1m", 6, 18, 20, 21),
            sha1_sched!(6, 7, 4, 5),
            sha1_group!("sha1m", 7, 18, 21, 20),
            sha1_sched!(7, 4, 5, 6),
            sha1_group!("sha1m", 4, 18, 20, 21),
            sha1_sched!(4, 5, 6, 7),
            sha1_group!("sha1m", 5, 18, 21, 20),
            sha1_sched!(5, 6, 7, 4),
            sha1_group!("sha1m", 6, 18, 20, 21),
            sha1_sched!(6, 7, 4, 5),
            sha1_group!("sha1p", 7, 19, 21, 20),
            sha1_sched!(7, 4, 5, 6),
            sha1_group!("sha1p", 4, 19, 20, 21),
            sha1_group!("sha1p", 5, 19, 21, 20),
            sha1_group!("sha1p", 6, 19, 20, 21),
            sha1_group!("sha1p", 7, 19, 21, 20),
            "add v0.4s, v0.4s, v2.4s",
            "add v20.4s, v20.4s, v3.4s",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "st1 {{v0.4s}}, [{st}]",
            "str s20, [{st}, #16]",
            st = in(reg) state.as_mut_ptr(),
            k = in(reg) K1.as_ptr(),
            t = out(reg) _,
            p = inout(reg) blocks.as_ptr() => _,
            n = inout(reg) n => _,
        );
    }
}

/// SHA-256 group `g` (four rounds): message vector `v$m`, constants
/// `v$k`.
macro_rules! sha256_group {
    ($m:literal, $k:literal) => {
        concat!(
            "add v8.4s, v",
            $m,
            ".4s, v",
            $k,
            ".4s\n",
            "mov v9.16b, v0.16b\n",
            "sha256h q0, q1, v8.4s\n",
            "sha256h2 q1, q9, v8.4s\n",
        )
    };
}

/// SHA-256 schedule: the words of group `g + 4` into `v$m0`.
macro_rules! sha256_sched {
    ($m0:literal, $m1:literal, $m2:literal, $m3:literal) => {
        concat!(
            "sha256su0 v",
            $m0,
            ".4s, v",
            $m1,
            ".4s\n",
            "sha256su1 v",
            $m0,
            ".4s, v",
            $m2,
            ".4s, v",
            $m3,
            ".4s\n",
        )
    };
}

/// SHA-256 compression of whole 64-byte blocks (FEAT_SHA256 required).
pub(crate) fn sha256_blocks(state: &mut [u32; 8], blocks: &[u8]) {
    let n = blocks.len() / 64;
    if n == 0 {
        return;
    }
    // SAFETY: the dispatcher checked FEAT_SHA256; `state` is 32 bytes,
    // the constant table 256, and `blocks` holds `n` blocks, only read.
    unsafe {
        neon_asm!(
            ".arch_extension sha2",
            "ld1 {{v0.4s, v1.4s}}, [{st}]",
            "ld1 {{v16.4s, v17.4s, v18.4s, v19.4s}}, [{k}], #64",
            "ld1 {{v20.4s, v21.4s, v22.4s, v23.4s}}, [{k}], #64",
            "ld1 {{v24.4s, v25.4s, v26.4s, v27.4s}}, [{k}], #64",
            "ld1 {{v28.4s, v29.4s, v30.4s, v31.4s}}, [{k}]",
            "2:",
            "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{p}], #64",
            "rev32 v4.16b, v4.16b",
            "rev32 v5.16b, v5.16b",
            "rev32 v6.16b, v6.16b",
            "rev32 v7.16b, v7.16b",
            "mov v2.16b, v0.16b",
            "mov v3.16b, v1.16b",
            sha256_group!(4, 16),
            sha256_sched!(4, 5, 6, 7),
            sha256_group!(5, 17),
            sha256_sched!(5, 6, 7, 4),
            sha256_group!(6, 18),
            sha256_sched!(6, 7, 4, 5),
            sha256_group!(7, 19),
            sha256_sched!(7, 4, 5, 6),
            sha256_group!(4, 20),
            sha256_sched!(4, 5, 6, 7),
            sha256_group!(5, 21),
            sha256_sched!(5, 6, 7, 4),
            sha256_group!(6, 22),
            sha256_sched!(6, 7, 4, 5),
            sha256_group!(7, 23),
            sha256_sched!(7, 4, 5, 6),
            sha256_group!(4, 24),
            sha256_sched!(4, 5, 6, 7),
            sha256_group!(5, 25),
            sha256_sched!(5, 6, 7, 4),
            sha256_group!(6, 26),
            sha256_sched!(6, 7, 4, 5),
            sha256_group!(7, 27),
            sha256_sched!(7, 4, 5, 6),
            sha256_group!(4, 28),
            sha256_group!(5, 29),
            sha256_group!(6, 30),
            sha256_group!(7, 31),
            "add v0.4s, v0.4s, v2.4s",
            "add v1.4s, v1.4s, v3.4s",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "st1 {{v0.4s, v1.4s}}, [{st}]",
            st = in(reg) state.as_mut_ptr(),
            k = inout(reg) K256.as_ptr() => _,
            p = inout(reg) blocks.as_ptr() => _,
            n = inout(reg) n => _,
        );
    }
}

/// Two SHA-512 rounds with the pairs in `v$ab`, `v$cd`, `v$ef`, `v$gh`
/// and the message pair `v$m`; the next round constants are loaded from
/// `{k}`. Scratch: `v12`–`v14`.
///
/// `SHA512H Qd, Qn, Vm` and `SHA512H2 Qd, Qn, Vm` take the round input
/// `W` (`h + K + W` pairs, then the `SHA512H` result) in `Qd`, which
/// they overwrite, `X` in `Qn` and `Y` in `Vm` (Arm ARM pseudocode). So
/// `v12` carries `K + W + gh`, then `T1`, then the new `ab` pair, which
/// moves into the `cd` slot as the pairs rotate.
macro_rules! sha512_round {
    ($ab:literal, $cd:literal, $ef:literal, $gh:literal, $m:literal) => {
        concat!(
            "ld1 {{v12.2d}}, [{k}], #16\n",
            "add v12.2d, v12.2d, v",
            $m,
            ".2d\n",
            "ext v12.16b, v12.16b, v12.16b, #8\n",
            "add v12.2d, v12.2d, v",
            $gh,
            ".2d\n",
            "ext v13.16b, v",
            $ef,
            ".16b, v",
            $gh,
            ".16b, #8\n",
            "ext v14.16b, v",
            $cd,
            ".16b, v",
            $ef,
            ".16b, #8\n",
            "sha512h q12, q13, v14.2d\n",
            "add v",
            $gh,
            ".2d, v",
            $cd,
            ".2d, v12.2d\n",
            "sha512h2 q12, q",
            $cd,
            ", v",
            $ab,
            ".2d\n",
            "mov v",
            $cd,
            ".16b, v12.16b\n",
        )
    };
}

/// SHA-512 schedule: the next pair of words into `v$m0` (from the pairs
/// one, four, five and seven steps on). Scratch: `v15`.
macro_rules! sha512_sched {
    ($m0:literal, $m1:literal, $m4:literal, $m5:literal, $m7:literal) => {
        concat!(
            "sha512su0 v",
            $m0,
            ".2d, v",
            $m1,
            ".2d\n",
            "ext v15.16b, v",
            $m4,
            ".16b, v",
            $m5,
            ".16b, #8\n",
            "sha512su1 v",
            $m0,
            ".2d, v",
            $m7,
            ".2d, v15.2d\n",
        )
    };
}

/// Eight SHA-512 steps (sixteen rounds) over message pairs `v4`–`v11`;
/// `sched` first extends each pair by the schedule.
macro_rules! sha512_eight {
    (plain) => {
        concat!(
            sha512_round!(0, 1, 2, 3, 4),
            sha512_round!(1, 0, 3, 2, 5),
            sha512_round!(0, 1, 2, 3, 6),
            sha512_round!(1, 0, 3, 2, 7),
            sha512_round!(0, 1, 2, 3, 8),
            sha512_round!(1, 0, 3, 2, 9),
            sha512_round!(0, 1, 2, 3, 10),
            sha512_round!(1, 0, 3, 2, 11),
        )
    };
    (sched) => {
        concat!(
            sha512_sched!(4, 5, 8, 9, 11),
            sha512_round!(0, 1, 2, 3, 4),
            sha512_sched!(5, 6, 9, 10, 4),
            sha512_round!(1, 0, 3, 2, 5),
            sha512_sched!(6, 7, 10, 11, 5),
            sha512_round!(0, 1, 2, 3, 6),
            sha512_sched!(7, 8, 11, 4, 6),
            sha512_round!(1, 0, 3, 2, 7),
            sha512_sched!(8, 9, 4, 5, 7),
            sha512_round!(0, 1, 2, 3, 8),
            sha512_sched!(9, 10, 5, 6, 8),
            sha512_round!(1, 0, 3, 2, 9),
            sha512_sched!(10, 11, 6, 7, 9),
            sha512_round!(0, 1, 2, 3, 10),
            sha512_sched!(11, 4, 7, 8, 10),
            sha512_round!(1, 0, 3, 2, 11),
        )
    };
}

/// SHA-512 compression of whole 128-byte blocks (FEAT_SHA512 required).
pub(crate) fn sha512_blocks(state: &mut [u64; 8], blocks: &[u8]) {
    let n = blocks.len() / 128;
    if n == 0 {
        return;
    }
    // SAFETY: the dispatcher checked FEAT_SHA512; `state` is 64 bytes,
    // the constant table 640, and `blocks` holds `n` blocks, only read.
    unsafe {
        neon_asm!(
            ".arch_extension sha3",
            "ld1 {{v0.2d, v1.2d, v2.2d, v3.2d}}, [{st}]",
            "2:",
            "mov {k}, {kb}",
            "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{p}], #64",
            "ld1 {{v8.16b, v9.16b, v10.16b, v11.16b}}, [{p}], #64",
            "rev64 v4.16b, v4.16b",
            "rev64 v5.16b, v5.16b",
            "rev64 v6.16b, v6.16b",
            "rev64 v7.16b, v7.16b",
            "rev64 v8.16b, v8.16b",
            "rev64 v9.16b, v9.16b",
            "rev64 v10.16b, v10.16b",
            "rev64 v11.16b, v11.16b",
            "mov v16.16b, v0.16b",
            "mov v17.16b, v1.16b",
            "mov v18.16b, v2.16b",
            "mov v19.16b, v3.16b",
            sha512_eight!(plain),
            "mov {i}, #4",
            "3:",
            sha512_eight!(sched),
            "subs {i}, {i}, #1",
            "b.ne 3b",
            "add v0.2d, v0.2d, v16.2d",
            "add v1.2d, v1.2d, v17.2d",
            "add v2.2d, v2.2d, v18.2d",
            "add v3.2d, v3.2d, v19.2d",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "st1 {{v0.2d, v1.2d, v2.2d, v3.2d}}, [{st}]",
            st = in(reg) state.as_mut_ptr(),
            kb = in(reg) K512.as_ptr(),
            k = out(reg) _,
            i = out(reg) _,
            p = inout(reg) blocks.as_ptr() => _,
            n = inout(reg) n => _,
        );
    }
}

/// Keccak-f\[1600\] (FIPS 202 KECCAK-p\[1600, 24\]) on FEAT_SHA3, lanes
/// indexed `x + 5y` as in [`crate::sha3`]. Installed behind
/// `crate::sha3::keccak_f1600` only on CPUs with FEAT_SHA3.
pub(crate) fn keccak_f1600_ce(a: &mut [u64; 25]) {
    if !super::cpu::has(super::cpu::SHA3) {
        crate::sha3::keccak_f1600_portable(a);
        return;
    }
    // SAFETY: FEAT_SHA3 checked; `a` is 200 bytes; `RC` 24 constants.
    unsafe {
        neon_asm!(
            ".arch_extension sha3",
            "ldp d0, d1, [{a}]",
            "ldp d2, d3, [{a}, #16]",
            "ldp d4, d5, [{a}, #32]",
            "ldp d6, d7, [{a}, #48]",
            "ldp d8, d9, [{a}, #64]",
            "ldp d10, d11, [{a}, #80]",
            "ldp d12, d13, [{a}, #96]",
            "ldp d14, d15, [{a}, #112]",
            "ldp d16, d17, [{a}, #128]",
            "ldp d18, d19, [{a}, #144]",
            "ldp d20, d21, [{a}, #160]",
            "ldp d22, d23, [{a}, #176]",
            "ldr d24, [{a}, #192]",
            "mov {i}, #24",
            "2:",
            "eor3 v25.16b, v0.16b, v5.16b, v10.16b",
            "eor3 v25.16b, v25.16b, v15.16b, v20.16b",
            "eor3 v26.16b, v1.16b, v6.16b, v11.16b",
            "eor3 v26.16b, v26.16b, v16.16b, v21.16b",
            "eor3 v27.16b, v2.16b, v7.16b, v12.16b",
            "eor3 v27.16b, v27.16b, v17.16b, v22.16b",
            "eor3 v28.16b, v3.16b, v8.16b, v13.16b",
            "eor3 v28.16b, v28.16b, v18.16b, v23.16b",
            "eor3 v29.16b, v4.16b, v9.16b, v14.16b",
            "eor3 v29.16b, v29.16b, v19.16b, v24.16b",
            "rax1 v30.2d, v29.2d, v26.2d",
            "rax1 v31.2d, v25.2d, v27.2d",
            "rax1 v26.2d, v26.2d, v28.2d",
            "rax1 v27.2d, v27.2d, v29.2d",
            "rax1 v28.2d, v28.2d, v25.2d",
            "eor v0.16b, v0.16b, v30.16b",
            "mov v25.16b, v1.16b",
            "xar v1.2d, v6.2d, v31.2d, #20",
            "xar v6.2d, v9.2d, v28.2d, #44",
            "xar v9.2d, v22.2d, v26.2d, #3",
            "xar v22.2d, v14.2d, v28.2d, #25",
            "xar v14.2d, v20.2d, v30.2d, #46",
            "xar v20.2d, v2.2d, v26.2d, #2",
            "xar v2.2d, v12.2d, v26.2d, #21",
            "xar v12.2d, v13.2d, v27.2d, #39",
            "xar v13.2d, v19.2d, v28.2d, #56",
            "xar v19.2d, v23.2d, v27.2d, #8",
            "xar v23.2d, v15.2d, v30.2d, #23",
            "xar v15.2d, v4.2d, v28.2d, #37",
            "xar v4.2d, v24.2d, v28.2d, #50",
            "xar v24.2d, v21.2d, v31.2d, #62",
            "xar v21.2d, v8.2d, v27.2d, #9",
            "xar v8.2d, v16.2d, v31.2d, #19",
            "xar v16.2d, v5.2d, v30.2d, #28",
            "xar v5.2d, v3.2d, v27.2d, #36",
            "xar v3.2d, v18.2d, v27.2d, #43",
            "xar v18.2d, v17.2d, v26.2d, #49",
            "xar v17.2d, v11.2d, v31.2d, #54",
            "xar v11.2d, v7.2d, v26.2d, #58",
            "xar v7.2d, v10.2d, v30.2d, #61",
            "xar v10.2d, v25.2d, v31.2d, #63",
            "bcax v25.16b, v0.16b, v2.16b, v1.16b",
            "bcax v26.16b, v1.16b, v3.16b, v2.16b",
            "bcax v2.16b, v2.16b, v4.16b, v3.16b",
            "bcax v3.16b, v3.16b, v0.16b, v4.16b",
            "bcax v4.16b, v4.16b, v1.16b, v0.16b",
            "mov v0.16b, v25.16b",
            "mov v1.16b, v26.16b",
            "bcax v25.16b, v5.16b, v7.16b, v6.16b",
            "bcax v26.16b, v6.16b, v8.16b, v7.16b",
            "bcax v7.16b, v7.16b, v9.16b, v8.16b",
            "bcax v8.16b, v8.16b, v5.16b, v9.16b",
            "bcax v9.16b, v9.16b, v6.16b, v5.16b",
            "mov v5.16b, v25.16b",
            "mov v6.16b, v26.16b",
            "bcax v25.16b, v10.16b, v12.16b, v11.16b",
            "bcax v26.16b, v11.16b, v13.16b, v12.16b",
            "bcax v12.16b, v12.16b, v14.16b, v13.16b",
            "bcax v13.16b, v13.16b, v10.16b, v14.16b",
            "bcax v14.16b, v14.16b, v11.16b, v10.16b",
            "mov v10.16b, v25.16b",
            "mov v11.16b, v26.16b",
            "bcax v25.16b, v15.16b, v17.16b, v16.16b",
            "bcax v26.16b, v16.16b, v18.16b, v17.16b",
            "bcax v17.16b, v17.16b, v19.16b, v18.16b",
            "bcax v18.16b, v18.16b, v15.16b, v19.16b",
            "bcax v19.16b, v19.16b, v16.16b, v15.16b",
            "mov v15.16b, v25.16b",
            "mov v16.16b, v26.16b",
            "bcax v25.16b, v20.16b, v22.16b, v21.16b",
            "bcax v26.16b, v21.16b, v23.16b, v22.16b",
            "bcax v22.16b, v22.16b, v24.16b, v23.16b",
            "bcax v23.16b, v23.16b, v20.16b, v24.16b",
            "bcax v24.16b, v24.16b, v21.16b, v20.16b",
            "mov v20.16b, v25.16b",
            "mov v21.16b, v26.16b",
            "ld1r {{v25.2d}}, [{rc}], #8",
            "eor v0.16b, v0.16b, v25.16b",
            "subs {i}, {i}, #1",
            "b.ne 2b",
            "stp d0, d1, [{a}]",
            "stp d2, d3, [{a}, #16]",
            "stp d4, d5, [{a}, #32]",
            "stp d6, d7, [{a}, #48]",
            "stp d8, d9, [{a}, #64]",
            "stp d10, d11, [{a}, #80]",
            "stp d12, d13, [{a}, #96]",
            "stp d14, d15, [{a}, #112]",
            "stp d16, d17, [{a}, #128]",
            "stp d18, d19, [{a}, #144]",
            "stp d20, d21, [{a}, #160]",
            "stp d22, d23, [{a}, #176]",
            "str d24, [{a}, #192]",
            a = in(reg) a.as_mut_ptr(),
            rc = inout(reg) RC.as_ptr() => _,
            i = out(reg) _,
        );
    }
}
