// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2008 Koninklijke Philips Electronics NV.
// Linux sources for portions of this file:
// - drivers/mtd/nand/ecc-sw-hamming.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/ecc-sw-hamming.c
//   Original author: Frans Meulenbroeks
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Software Hamming ECC for NAND: 3 ECC bytes per 256- or 512-byte
//! step, correcting one bitflip and detecting two, in the byte
//! order Linux writes to flash.
//!
//! The code bytes are the inverted parities of byte-address halves
//! (`rp0`..`rp15`, plus `rp16`/`rp17` for 512-byte steps) and of
//! bit-position halves (`cp0`..`cp5`), so an erased step (all
//! `0xff`) has the code `ff ff ff` and needs no special case. The
//! computation is `ecc_sw_hamming_calculate()`'s word-at-a-time
//! version for a little-endian CPU.

/// ECC bytes per step.
pub const ECC_BYTES: usize = 3;

/// `invparity[]`: 1 when `x` has an even number of set bits.
const fn invparity(x: u32) -> u8 {
    ((x as u8).count_ones() & 1 == 0) as u8
}

/// `addressbits[]`: the odd bits of `x` (1, 3, 5, 7) packed into
/// bits 0..3.
const fn addressbits(x: u8) -> u32 {
    (((x >> 1) & 1) | ((x >> 2) & 2) | ((x >> 3) & 4) | ((x >> 4) & 8)) as u32
}

fn fold(v: u32) -> u32 {
    let v = v ^ (v >> 16);
    (v ^ (v >> 8)) & 0xff
}

/// `ecc_sw_hamming_calculate()`: the 3 code bytes of `buf`, whose
/// length (the step size) must be 256 or 512. `sm_order` selects the
/// SmartMedia byte order (`NAND_ECC_SOFT_HAMMING_SM_ORDER`).
pub fn calculate(buf: &[u8], sm_order: bool) -> [u8; ECC_BYTES] {
    debug_assert!(buf.len() == 256 || buf.len() == 512);
    let eccsize_mult = if buf.len() == 256 { 1 } else { 2 };
    let mut words = buf
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
    let mut next = || words.next().unwrap_or(0);

    let mut par = 0u32;
    let (mut rp4, mut rp6, mut rp8, mut rp10) = (0u32, 0u32, 0u32, 0u32);
    let (mut rp12, mut rp14, mut rp16) = (0u32, 0u32, 0u32);

    for i in 0..(eccsize_mult << 2) {
        let mut cur = next();
        let mut tmppar = cur;
        rp4 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp6 ^= tmppar;
        cur = next();
        tmppar ^= cur;
        rp4 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp8 ^= tmppar;

        cur = next();
        tmppar ^= cur;
        rp4 ^= cur;
        rp6 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp6 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp4 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp10 ^= tmppar;

        cur = next();
        tmppar ^= cur;
        rp4 ^= cur;
        rp6 ^= cur;
        rp8 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp6 ^= cur;
        rp8 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp4 ^= cur;
        rp8 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp8 ^= cur;

        cur = next();
        tmppar ^= cur;
        rp4 ^= cur;
        rp6 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp6 ^= cur;
        cur = next();
        tmppar ^= cur;
        rp4 ^= cur;
        cur = next();
        tmppar ^= cur;

        par ^= tmppar;
        if i & 0x1 == 0 {
            rp12 ^= tmppar;
        }
        if i & 0x2 == 0 {
            rp14 ^= tmppar;
        }
        if eccsize_mult == 2 && i & 0x4 == 0 {
            rp16 ^= tmppar;
        }
    }

    let rp4 = fold(rp4);
    let rp6 = fold(rp6);
    let rp8 = fold(rp8);
    let rp10 = fold(rp10);
    let rp12 = fold(rp12);
    let rp14 = fold(rp14);
    let rp16 = if eccsize_mult == 2 { fold(rp16) } else { 0 };

    // Little-endian byte lanes.
    let mut rp3 = par >> 16;
    rp3 ^= rp3 >> 8;
    rp3 &= 0xff;
    let mut rp2 = par & 0xffff;
    rp2 ^= rp2 >> 8;
    rp2 &= 0xff;

    par ^= par >> 16;
    let rp1 = (par >> 8) & 0xff;
    let rp0 = par & 0xff;

    par ^= par >> 8;
    par &= 0xff;

    let rp5 = (par ^ rp4) & 0xff;
    let rp7 = (par ^ rp6) & 0xff;
    let rp9 = (par ^ rp8) & 0xff;
    let rp11 = (par ^ rp10) & 0xff;
    let rp13 = (par ^ rp12) & 0xff;
    let rp15 = (par ^ rp14) & 0xff;
    let rp17 = if eccsize_mult == 2 {
        (par ^ rp16) & 0xff
    } else {
        0
    };

    let low = (invparity(rp7) << 7)
        | (invparity(rp6) << 6)
        | (invparity(rp5) << 5)
        | (invparity(rp4) << 4)
        | (invparity(rp3) << 3)
        | (invparity(rp2) << 2)
        | (invparity(rp1) << 1)
        | invparity(rp0);
    let high = (invparity(rp15) << 7)
        | (invparity(rp14) << 6)
        | (invparity(rp13) << 5)
        | (invparity(rp12) << 4)
        | (invparity(rp11) << 3)
        | (invparity(rp10) << 2)
        | (invparity(rp9) << 1)
        | invparity(rp8);
    let cols = (invparity(par & 0xf0) << 7)
        | (invparity(par & 0x0f) << 6)
        | (invparity(par & 0xcc) << 5)
        | (invparity(par & 0x33) << 4)
        | (invparity(par & 0xaa) << 3)
        | (invparity(par & 0x55) << 2);
    let last = if eccsize_mult == 1 {
        cols | 3
    } else {
        cols | (invparity(rp17) << 1) | invparity(rp16)
    };
    if sm_order {
        [low, high, last]
    } else {
        [high, low, last]
    }
}

/// What [`correct`] did to a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correction {
    /// The codes match.
    Clean,
    /// One bitflip was corrected, in the data or in the stored code.
    Corrected,
    /// More than one bitflip: the step is uncorrectable
    /// (`-EBADMSG`).
    Uncorrectable,
}

/// `ecc_sw_hamming_correct()`: compare the code read from flash with
/// the one computed over `buf` and fix a single flipped data bit in
/// place.
pub fn correct(
    buf: &mut [u8],
    read_ecc: &[u8; ECC_BYTES],
    calc_ecc: &[u8; ECC_BYTES],
    sm_order: bool,
) -> Correction {
    let eccsize_mult = buf.len() >> 8;
    let (b0, b1) = if sm_order {
        (read_ecc[0] ^ calc_ecc[0], read_ecc[1] ^ calc_ecc[1])
    } else {
        (read_ecc[1] ^ calc_ecc[1], read_ecc[0] ^ calc_ecc[0])
    };
    let b2 = read_ecc[2] ^ calc_ecc[2];

    if b0 | b1 | b2 == 0 {
        return Correction::Clean;
    }

    // A single data bitflip flips exactly one bit of every parity
    // pair.
    let pairs = |b: u8, mask: u8| (b ^ (b >> 1)) & mask == mask;
    if pairs(b0, 0x55)
        && pairs(b1, 0x55)
        && ((eccsize_mult == 1 && pairs(b2, 0x54)) || (eccsize_mult == 2 && pairs(b2, 0x55)))
    {
        let byte_addr = if eccsize_mult == 1 {
            (addressbits(b1) << 4) + addressbits(b0)
        } else {
            (addressbits(b2 & 0x3) << 8) + (addressbits(b1) << 4) + addressbits(b0)
        };
        let bit_addr = addressbits(b2 >> 2);
        if let Some(b) = buf.get_mut(byte_addr as usize) {
            *b ^= 1 << bit_addr;
        }
        return Correction::Corrected;
    }

    // One flipped bit in the code itself: the data is good.
    if b0.count_ones() + b1.count_ones() + b2.count_ones() == 1 {
        return Correction::Corrected;
    }

    Correction::Uncorrectable
}
