// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/crc-t10dif-main.c,
// include/linux/crc-t10dif.h (the interface and its semantics),
// lib/crc/arm64/crc-t10dif.h (the arm64 dispatch: PMULL from 16 bytes,
// the 8-bit PMULL fallback past 16 bytes).
// Linux kernel credits: see LICENSES.md.

//! CRC-T10DIF: the 16-bit guard tag of T10 protection information
//! (SCSI data integrity field, NVMe 16-bit guard). Polynomial
//! `x^16 + x^15 + x^11 + x^9 + x^8 + x^7 + x^5 + x^4 + x^2 + x + 1`
//! (0x8BB7), MSB first, no reflection and no inversion: the caller
//! seeds it, `crc_t10dif(data)` seeds zero (check value 0xD0DB for
//! `"123456789"`, CRC-16/T10-DIF).
//!
//! On aarch64 it folds with `PMULL` (FEAT_PMULL, 64 × 64-bit) from
//! 16 bytes, or past 16 bytes with the base NEON 8 × 8-bit `PMULL`
//! where FEAT_PMULL is missing (Cortex-A72); see `crc_pmull_arm64`. On
//! x86 the carry-less-multiply fold needs a SIMD section, which lives
//! in `narf_crypto::crc` above this crate; here x86 uses the table.

use crate::crc_fold::{table, T10DIF};

const fn table16() -> [u16; 256] {
    let wide = table(T10DIF);
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = wide[i] as u16;
        i += 1;
    }
    t
}

/// The CRC of each byte value fed into the top byte (Linux
/// `t10_dif_crc_table`, computed here from the polynomial).
static TABLE: [u16; 256] = table16();

/// Portable `crc_t10dif_update`, one table step per byte.
pub fn crc_t10dif_portable(mut crc: u16, data: &[u8]) -> u16 {
    for &b in data {
        crc = (crc << 8) ^ TABLE[usize::from((crc >> 8) as u8 ^ b)];
    }
    crc
}

/// `crc_t10dif_update(crc, p, len)`: continue `crc` over `data`.
pub fn crc_t10dif_update(crc: u16, data: &[u8]) -> u16 {
    #[cfg(all(target_arch = "aarch64", not(test)))]
    {
        use crate::crc_pmull_arm64::{fold, pmull, Mul, Which};
        // Linux: the 64-bit PMULL from 16 bytes, else the 8-bit one past
        // 16 bytes.
        let mul = if pmull() { Mul::P64 } else { Mul::P8 };
        if data.len() > 16 || (data.len() == 16 && mul == Mul::P64) {
            if let Some((lane, bulk)) = fold(Which::T10dif, mul, u64::from(crc), data) {
                return crc_t10dif_portable(crc_t10dif_portable(0, &lane), &data[bulk..]);
            }
        }
    }
    crc_t10dif_portable(crc, data)
}

/// `crc_t10dif(p, len)`: the CRC of `data` from zero.
pub fn crc_t10dif(data: &[u8]) -> u16 {
    crc_t10dif_update(0, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_value_and_chaining() {
        assert_eq!(crc_t10dif(b"123456789"), 0xd0db);
        assert_eq!(crc_t10dif_portable(0, b"123456789"), 0xd0db);
        assert_eq!(
            crc_t10dif_update(crc_t10dif(b"1234"), b"56789"),
            crc_t10dif(b"123456789")
        );
        assert_eq!(crc_t10dif_update(0xbeef, &[]), 0xbeef);
    }
}

/// Pseudo-random test bytes (xorshift), so every length has a
/// different, non-repeating pattern.
fn test_bytes(n: usize, mut x: u32) -> alloc::vec::Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

fn smoke_lib_crc_t10dif_check_value() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // CRC-16/T10-DIF check value in Greg Cook's catalogue of
    // parametrised CRC algorithms (reveng.sourceforge.io).
    if crc_t10dif(b"123456789") != 0xd0db || crc_t10dif_portable(0, b"123456789") != 0xd0db {
        return TestResult::Fail("crc_t10dif differs from the CRC-16/T10-DIF check value");
    }
    if crc_t10dif_update(0x1234, &[]) != 0x1234 {
        return TestResult::Fail("crc_t10dif: empty input must return the seed");
    }
    // Dispatched (aarch64: PMULL fold from 16 bytes) against the table
    // over every length to 300, eight start offsets, several seeds.
    let buf = test_bytes(9000, 0x1357_9bdf);
    for seed in [0u16, 0xffff, 0x8bb7, 0x4d2e] {
        for off in 0..8usize {
            for len in (0..=300usize).chain([511, 512, 513, 1023, 1024, 1025, 4095, 4096, 8191]) {
                let d = &buf[off..off + len];
                if crc_t10dif_update(seed, d) != crc_t10dif_portable(seed, d) {
                    return TestResult::Fail("crc_t10dif: dispatched != portable");
                }
            }
        }
    }
    // Both aarch64 multipliers directly, whichever the dispatch picks:
    // the 64-bit PMULL (where FEAT_PMULL is present) and the 8-bit one.
    #[cfg(all(target_arch = "aarch64", not(test)))]
    for mul in [
        crate::crc_pmull_arm64::Mul::P64,
        crate::crc_pmull_arm64::Mul::P8,
    ] {
        use crate::crc_pmull_arm64::{fold, Which};
        for seed in [0u16, 0xffff, 0x4d2e] {
            for off in 0..4usize {
                for len in (16..=200usize).chain([1000, 4097]) {
                    let d = &buf[off..off + len];
                    let Some((lane, bulk)) = fold(Which::T10dif, mul, u64::from(seed), d) else {
                        continue;
                    };
                    let got = crc_t10dif_portable(crc_t10dif_portable(0, &lane), &d[bulk..]);
                    if got != crc_t10dif_portable(seed, d) {
                        return TestResult::Fail("crc_t10dif: a PMULL fold != portable");
                    }
                }
            }
        }
    }
    if crc_t10dif_update(crc_t10dif(&buf[..1000]), &buf[1000..3000]) != crc_t10dif(&buf[..3000]) {
        return TestResult::Fail("crc_t10dif must continue a running CRC");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("lib/crc_t10dif", smoke_lib_crc_t10dif_check_value);
