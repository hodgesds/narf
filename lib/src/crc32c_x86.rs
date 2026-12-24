// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/x86/crc32.h (the
// `crc32c_x86_3way` dispatch: three interleaved `crc32q` streams for
// long buffers), lib/crc/x86/crc32c-3way.S (no code taken).
// Linux kernel credits: see LICENSES.md.

//! CRC-32C on SSE4.2 with three interleaved `crc32` streams.
//!
//! One `crc32 r64, m64` has a three-cycle latency but issues every
//! cycle, so a single dependent stream runs at a third of the
//! instruction's throughput. Splitting a stretch of `3L` bytes into
//! three `L`-byte parts and running one stream on each (the first from
//! the running state, the others from zero) keeps three in flight; the
//! parts are joined by linearity: the state after `A ‖ B ‖ C` is
//! `shift(shift(a) ^ b) ^ c`, where `shift` advances a state over `L`
//! zero bytes (Gopal et al., "Fast CRC Computation for iSCSI Polynomial
//! Using CRC32 Instruction", Intel, 2011).
//!
//! `shift` is linear in the 32-bit state, so it is eight lookups in
//! compile-time tables of each nibble's image. The tables come from
//! `k = reflect(x^(8L-33) mod P)`: in the bit-reflected domain
//! `shift(s) = crc32(0, clmul(s, k))`, evaluated here at compile time
//! with bitwise models of both. Like the single-stream path, this uses
//! general-purpose registers only and needs no SIMD section.

/// Part lengths, longest first: a 4 KiB block is one `3 × 1360`
/// stretch plus 16 bytes, 2 KiB one `3 × 680`, 1 KiB one `3 × 336`,
/// 512 bytes one `3 × 168`. Multiples of eight.
const LENS: [usize; 4] = [1360, 680, 336, 168];

/// Shortest input worth the three-way split.
pub(super) const MIN_LEN: usize = 3 * LENS[3];

/// The reflected Castagnoli polynomial.
const POLY: u32 = 0x82F6_3B78;

/// `x^n mod P` in normal bit order (`P = x^32 + 0x1EDC6F41`).
const fn xpow_mod(n: usize) -> u32 {
    let mut r: u64 = 1;
    let mut i = 0;
    while i < n {
        r <<= 1;
        if r >> 32 != 0 {
            r ^= 0x1_1EDC_6F41;
        }
        i += 1;
    }
    r as u32
}

/// Carry-less 32 × 32 product.
const fn clmul(a: u32, b: u32) -> u64 {
    let mut r = 0u64;
    let mut i = 0;
    while i < 32 {
        if (b >> i) & 1 != 0 {
            r ^= (a as u64) << i;
        }
        i += 1;
    }
    r
}

/// Bitwise model of `crc32 r64, r64`: `d` fed least-significant bit
/// first into the reflected state `s`.
const fn crc_u64(mut s: u32, d: u64) -> u32 {
    let mut i = 0;
    while i < 64 {
        let bit = (s ^ (d >> i) as u32) & 1;
        s = (s >> 1) ^ if bit != 0 { POLY } else { 0 };
        i += 1;
    }
    s
}

/// `SHIFT[i][j][v]`: nibble `v` at nibble position `j` of a state,
/// advanced over `LENS[i]` zero bytes.
const fn build_shift() -> [[[u32; 16]; 8]; 4] {
    let mut t = [[[0u32; 16]; 8]; 4];
    let mut i = 0;
    while i < LENS.len() {
        let k = xpow_mod(8 * LENS[i] - 33).reverse_bits();
        let mut j = 0;
        while j < 8 {
            let mut v = 0;
            while v < 16 {
                t[i][j][v] = crc_u64(0, clmul((v as u32) << (4 * j), k));
                v += 1;
            }
            j += 1;
        }
        i += 1;
    }
    t
}

static SHIFT: [[[u32; 16]; 8]; 4] = build_shift();

/// `s` advanced over `LENS[i]` zero bytes.
fn shift(i: usize, s: u32) -> u32 {
    let t = &SHIFT[i];
    let mut r = 0;
    for (j, row) in t.iter().enumerate() {
        r ^= row[((s >> (4 * j)) & 15) as usize];
    }
    r
}

/// Run the three-way loop over every whole `3L` stretch at the front of
/// `data`, longest `L` first. Returns the state and the bytes left for
/// the single-stream path.
///
/// # Safety
/// The CPU has SSE4.2 (CPUID.01H:ECX bit 20).
pub(super) unsafe fn three_way(seed: u32, mut data: &[u8]) -> (u32, &[u8]) {
    let mut crc = seed;
    for (i, &l) in LENS.iter().enumerate() {
        while data.len() >= 3 * l {
            let (mut a, mut b, mut c) = (u64::from(crc), 0u64, 0u64);
            // SAFETY: SSE4.2 per the contract; the loop reads `3 * l`
            // bytes from `data`, which has at least that many; `crc32`
            // uses general-purpose registers only.
            unsafe {
                core::arch::asm!(
                    "2:",
                    "crc32 {a}, qword ptr [{p}]",
                    "crc32 {b}, qword ptr [{p} + {l}]",
                    "crc32 {c}, qword ptr [{p} + {l} * 2]",
                    "add {p}, 8",
                    "dec {n}",
                    "jnz 2b",
                    a = inout(reg) a,
                    b = inout(reg) b,
                    c = inout(reg) c,
                    p = inout(reg) data.as_ptr() => _,
                    l = in(reg) l,
                    n = inout(reg) l / 8 => _,
                    options(readonly, nostack),
                );
            }
            crc = shift(i, shift(i, a as u32) ^ b as u32) ^ c as u32;
            data = &data[3 * l..];
        }
    }
    (crc, data)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::{crc32c, crc32c_portable, hw_available};
    use super::*;
    use std::vec::Vec;

    /// The tables advance a state exactly as running zero bytes does.
    #[test]
    fn shift_matches_zero_bytes() {
        for (i, &l) in LENS.iter().enumerate() {
            for s in [1u32, 0x8000_0000, 0xDEAD_BEEF, !0, 0x1234_5678] {
                assert_eq!(shift(i, s), crc32c_portable(s, &std::vec![0u8; l]));
            }
        }
    }

    #[test]
    fn three_way_matches_portable() {
        if !hw_available() {
            return;
        }
        let buf: Vec<u8> = (0..20100u32).map(|i| (i * 37 + (i >> 7)) as u8).collect();
        for len in [
            503usize, 504, 505, 1007, 1008, 2040, 2047, 4080, 4096, 4097, 8192, 9001, 19999,
        ] {
            for off in [0usize, 1, 7] {
                let d = &buf[off..off + len];
                for seed in [0u32, !0, !1] {
                    assert_eq!(
                        crc32c(seed, d),
                        crc32c_portable(seed, d),
                        "len={len} off={off}"
                    );
                }
            }
        }
    }
}

/// The three-way path against the portable one across the part-length
/// thresholds, alignments and seeds.
fn smoke_lib_crc32c_three_way() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut buf = alloc::vec![0u8; 9100];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29) ^ (i >> 9) as u8;
    }
    for len in [
        MIN_LEN - 1,
        MIN_LEN,
        MIN_LEN + 1,
        1008,
        2040,
        4080,
        4096,
        4097,
        9000,
    ] {
        for off in [0usize, 3] {
            let d = &buf[off..off + len];
            for seed in [0u32, !0, !1] {
                if super::crc32c(seed, d) != super::crc32c_portable(seed, d) {
                    return TestResult::Fail("crc32c: three-way != portable");
                }
            }
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("lib/crc32c", smoke_lib_crc32c_three_way);
