// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/arm64/crc-t10dif.h,
// lib/crc/arm64/crc-t10dif-core.S, lib/crc/arm64/crc64.h,
// lib/crc/arm64/crc64-neon.c (which variants exist — 64-bit PMULL, the
// 8-bit PMULL fallback for CRC-T10DIF — and when each runs; this file is
// written from the Arm ARM and the fold algebra in `crc_fold`, no code
// or constants taken).
// Linux kernel credits: see LICENSES.md.

//! CRC-T10DIF and CRC64 folding on aarch64 carry-less multiplies.
//!
//! Four 128-bit lanes take 64 bytes a step, each folded 512 bits forward
//! onto the next 64 bytes; then the lanes fold into one 128 bits at a
//! time, and the remaining 16-byte blocks fold in the same way
//! (`crc_fold` has the algebra and the constants). Below 64 bytes one
//! lane starts the 16-byte loop. The last lane goes back to the caller
//! in message order, for the table code to finish with the tail.
//!
//! Two multipliers:
//!
//! - [`Mul::P64`]: `PMULL` / `PMULL2` on 64-bit elements (FEAT_PMULL,
//!   the `aes` extension), any CRC up to 64 bits.
//! - [`Mul::P8`]: base Advanced SIMD `PMULL` on 8-bit elements, for
//!   cores without FEAT_PMULL (Cortex-A72: Raspberry Pi 4). Only for
//!   16-bit CRCs: a 64 × 16-bit carry-less product is built from 8 × 8
//!   products — each 64-bit half times the low and the high byte of
//!   its constant, the 16-bit partial products split into their low
//!   and high bytes (`UZP1` / `UZP2`) and shifted into place by whole
//!   bytes (`EXT`).
//!
//! MSB-first CRCs reverse each lane's bytes (`REV64` then `EXT #8`).
//! Every vector register an asm block writes is declared clobbered; the
//! callee-saved `v8`–`v15` are not touched. aarch64 kernel code may use
//! the FP/SIMD registers anywhere (every exception entry saves them).
//! The data is public (a CRC is not a secret), so the loops branch on
//! its length freely.

use crate::crc_fold::{fold_pair, init_lane, CrcSpec, CRC64_BE, CRC64_NVME, T10DIF};

/// Which carry-less multiply folds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mul {
    /// 64 × 64-bit `PMULL` (FEAT_PMULL).
    P64,
    /// 8 × 8-bit `PMULL` (base Advanced SIMD), 16-bit CRCs only.
    P8,
}

/// Which CRC.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Which {
    /// CRC-T10DIF (MSB first, 16 bits).
    T10dif,
    /// CRC-64/ECMA-182 (MSB first): Linux `crc64_be`.
    Crc64Be,
    /// CRC-64/NVME (LSB first), raw: Linux `crc64_nvme` inverts around it.
    Crc64Nvme,
}

/// Fold constants for one CRC, 16-byte aligned for `LDR Q`.
#[repr(C, align(16))]
pub(crate) struct Fold {
    /// Offset 0: one lane 128 bits forward.
    k128: [u64; 2],
    /// Offset 16: one lane 512 bits forward.
    k512: [u64; 2],
    /// Offsets 32, 48: for [`Mul::P8`], the low and the high byte of each
    /// half of `k128`, replicated over that half's eight bytes.
    p8_128: [[u8; 16]; 2],
    /// Offsets 64, 80: the same for `k512`.
    p8_512: [[u8; 16]; 2],
}

/// `[low bytes, high bytes]` of a 16-bit constant pair, replicated per
/// 64-bit half.
const fn bytes(k: [u64; 2]) -> [[u8; 16]; 2] {
    let mut out = [[0u8; 16]; 2];
    let mut i = 0;
    while i < 16 {
        let c = k[i / 8];
        out[0][i] = c as u8;
        out[1][i] = (c >> 8) as u8;
        i += 1;
    }
    out
}

const fn consts(s: CrcSpec) -> Fold {
    let k128 = fold_pair(128, s);
    let k512 = fold_pair(512, s);
    Fold {
        k128,
        k512,
        p8_128: bytes(k128),
        p8_512: bytes(k512),
    }
}

static K_T10DIF: Fold = consts(T10DIF);
static K_CRC64_BE: Fold = consts(CRC64_BE);
static K_CRC64_NVME: Fold = consts(CRC64_NVME);

impl Which {
    fn spec(self) -> CrcSpec {
        match self {
            Which::T10dif => T10DIF,
            Which::Crc64Be => CRC64_BE,
            Which::Crc64Nvme => CRC64_NVME,
        }
    }

    fn consts(self) -> &'static Fold {
        match self {
            Which::T10dif => &K_T10DIF,
            Which::Crc64Be => &K_CRC64_BE,
            Which::Crc64Nvme => &K_CRC64_NVME,
        }
    }
}

/// A 16-byte-aligned lane.
#[repr(C, align(16))]
struct Lane([u64; 2]);

/// Reverse the bytes of `v$r` (MSB-first CRCs).
macro_rules! rev {
    (lsb, $r:literal) => {
        ""
    };
    (msb, $r:literal) => {
        concat!(
            "rev64 v",
            $r,
            ".16b, v",
            $r,
            ".16b\n",
            "ext v",
            $r,
            ".16b, v",
            $r,
            ".16b, v",
            $r,
            ".16b, #8\n",
        )
    };
}

/// `v$x` = the fold of `v$x` by the loaded constants. `P64`: constants
/// in `v17`, `v18` scratch. `P8`: low bytes in `v20`, high in `v21`,
/// `v27` zero, `v22`–`v26` scratch.
macro_rules! mul {
    (p64, $x:literal) => {
        concat!(
            "pmull v18.1q, v",
            $x,
            ".1d, v17.1d\n",
            "pmull2 v",
            $x,
            ".1q, v",
            $x,
            ".2d, v17.2d\n",
            "eor v",
            $x,
            ".16b, v",
            $x,
            ".16b, v18.16b\n",
        )
    };
    (p8, $x:literal) => {
        concat!(
            // Byte products by the constants' low (v22, v23) and high
            // (v24, v25) bytes, the two halves' products summed: 16-bit
            // terms at bit 8i (v22) and 8i + 8 (v24).
            "pmull v22.8h, v",
            $x,
            ".8b, v20.8b\n",
            "pmull2 v23.8h, v",
            $x,
            ".16b, v20.16b\n",
            "pmull v24.8h, v",
            $x,
            ".8b, v21.8b\n",
            "pmull2 v25.8h, v",
            $x,
            ".16b, v21.16b\n",
            "eor v22.16b, v22.16b, v23.16b\n",
            "eor v24.16b, v24.16b, v25.16b\n",
            // v23 = [low bytes of v22 | low bytes of v24],
            // v25 = [high bytes of v22 | high bytes of v24].
            "uzp1 v23.16b, v22.16b, v24.16b\n",
            "uzp2 v25.16b, v22.16b, v24.16b\n",
            // Byte offset 1: high(v22) ^ low(v24).
            "ext v26.16b, v23.16b, v23.16b, #8\n",
            "eor v26.8b, v26.8b, v25.8b\n",
            "ext v26.16b, v27.16b, v26.16b, #15\n",
            // Byte offset 2: high(v24).
            "ext v25.16b, v25.16b, v27.16b, #8\n",
            "ext v25.16b, v27.16b, v25.16b, #14\n",
            // Byte offset 0: low(v22).
            "mov v23.8b, v23.8b\n",
            "eor v",
            $x,
            ".16b, v23.16b, v26.16b\n",
            "eor v",
            $x,
            ".16b, v",
            $x,
            ".16b, v25.16b\n",
        )
    };
}

/// Load the constants for a fold over `$d` bits (128 or 512).
macro_rules! load_k {
    (p64, 128) => {
        "ldr q17, [{k}]\n"
    };
    (p64, 512) => {
        "ldr q17, [{k}, #16]\n"
    };
    (p8, 128) => {
        "ldr q20, [{k}, #32]\nldr q21, [{k}, #48]\n"
    };
    (p8, 512) => {
        "ldr q20, [{k}, #64]\nldr q21, [{k}, #80]\n"
    };
}

macro_rules! fold_fn {
    ($name:ident, $m:tt, $o:tt) => {
        /// Fold `data` (a multiple of 16 bytes, at least 16) from the
        /// first-lane XOR `init` down to one lane, stored to `out` as
        /// loaded.
        ///
        /// # Safety
        /// FEAT_PMULL for the 64-bit multiplier (Advanced SIMD for the
        /// 8-bit one); `data.len()` a non-zero multiple of 16.
        unsafe fn $name(k: &Fold, init: &Lane, data: &[u8], out: &mut [u8; 16]) {
            debug_assert!(!data.is_empty() && data.len() % 16 == 0);
            // SAFETY: per the contract. Reads `data.len()` bytes at
            // `data`, the constants and `init`; writes 16 bytes to `out`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension aes",
                    "movi v27.16b, #0",
                    "ldr q16, [{init}]",
                    "cmp {n}, #64",
                    "b.lo 7f",
                    "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                    rev!($o, "0"),
                    rev!($o, "1"),
                    rev!($o, "2"),
                    rev!($o, "3"),
                    "eor v0.16b, v0.16b, v16.16b",
                    "sub {n}, {n}, #64",
                    load_k!($m, 512),
                    "cmp {n}, #64",
                    "b.lo 3f",
                    "2:",
                    "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{p}], #64",
                    rev!($o, "4"),
                    rev!($o, "5"),
                    rev!($o, "6"),
                    rev!($o, "7"),
                    mul!($m, "0"),
                    "eor v0.16b, v0.16b, v4.16b",
                    mul!($m, "1"),
                    "eor v1.16b, v1.16b, v5.16b",
                    mul!($m, "2"),
                    "eor v2.16b, v2.16b, v6.16b",
                    mul!($m, "3"),
                    "eor v3.16b, v3.16b, v7.16b",
                    "sub {n}, {n}, #64",
                    "cmp {n}, #64",
                    "b.hs 2b",
                    "3:",
                    // Four lanes into one, 128 bits at a time.
                    load_k!($m, 128),
                    mul!($m, "0"),
                    "eor v1.16b, v1.16b, v0.16b",
                    mul!($m, "1"),
                    "eor v2.16b, v2.16b, v1.16b",
                    mul!($m, "2"),
                    "eor v0.16b, v3.16b, v2.16b",
                    "b 4f",
                    "7:",
                    "ld1 {{v0.16b}}, [{p}], #16",
                    rev!($o, "0"),
                    "eor v0.16b, v0.16b, v16.16b",
                    "sub {n}, {n}, #16",
                    load_k!($m, 128),
                    "4:",
                    "cbz {n}, 5f",
                    "6:",
                    "ld1 {{v4.16b}}, [{p}], #16",
                    rev!($o, "4"),
                    mul!($m, "0"),
                    "eor v0.16b, v0.16b, v4.16b",
                    "subs {n}, {n}, #16",
                    "b.ne 6b",
                    "5:",
                    "st1 {{v0.16b}}, [{o}]",
                    p = inout(reg) data.as_ptr() => _,
                    n = inout(reg) data.len() => _,
                    k = in(reg) core::ptr::from_ref(k),
                    init = in(reg) init.0.as_ptr(),
                    o = in(reg) out.as_mut_ptr(),
                    out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                    out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                    out("v16") _, out("v17") _, out("v18") _,
                    out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                    out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                    options(nostack),
                );
            }
        }
    };
}

fold_fn!(fold_p64_msb, p64, msb);
fold_fn!(fold_p64_lsb, p64, lsb);
fold_fn!(fold_p8_msb, p8, msb);

/// FEAT_PMULL, probed once.
pub(crate) fn pmull() -> bool {
    crate::crc_arm64::features().1
}

/// Fold the whole 16-byte blocks of `data` (at least one) from the raw
/// running CRC `crc` with `mul`. Returns the last lane in message order
/// and the bytes it covers: the CRC is the table code over that lane
/// from zero, then over the rest of `data`. `None`, with nothing done,
/// when `data` is shorter than 16 bytes, `mul` is [`Mul::P64`] on a CPU
/// without FEAT_PMULL, or [`Mul::P8`] for a CRC wider than 16 bits.
pub(crate) fn fold(which: Which, mul: Mul, crc: u64, data: &[u8]) -> Option<([u8; 16], usize)> {
    let s = which.spec();
    let bulk = data.len() & !15;
    if bulk == 0 || (mul == Mul::P64 && !pmull()) || (mul == Mul::P8 && s.width > 16) {
        return None;
    }
    let init = Lane(init_lane(crc, s));
    let k = which.consts();
    let mut lane = [0u8; 16];
    // SAFETY: FEAT_PMULL checked for the 64-bit multiplier; the 8-bit one
    // is base Advanced SIMD, which every aarch64 core NARF runs on has
    // (the kernel itself is built with NEON). `bulk` is a non-zero
    // multiple of 16.
    unsafe {
        match (mul, s.lsb) {
            (Mul::P64, false) => fold_p64_msb(k, &init, &data[..bulk], &mut lane),
            (Mul::P64, true) => fold_p64_lsb(k, &init, &data[..bulk], &mut lane),
            (Mul::P8, false) => fold_p8_msb(k, &init, &data[..bulk], &mut lane),
            (Mul::P8, true) => return None,
        }
    }
    if !s.lsb {
        lane.reverse();
    }
    Some((lane, bulk))
}
