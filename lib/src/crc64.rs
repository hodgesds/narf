// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/crc64-main.c,
// include/linux/crc64.h (the interface and its semantics: `crc64_be`
// raw, `crc64_nvme` inverted on entry and exit), lib/crc/arm64/crc64.h
// (the arm64 dispatch: PMULL from 128 bytes).
// Linux kernel credits: see LICENSES.md.

//! CRC64 in Linux's two flavours.
//!
//! - [`crc64_be`]: the ECMA-182 polynomial 0x42F0E1EBA9EA3693, MSB
//!   first, no reflection and no inversion; the caller seeds it
//!   (`crc64_be(0, data)` is CRC-64/ECMA-182, check value
//!   0x6C40DF5F0B497347 for `"123456789"`). bcache uses it.
//! - [`crc64_nvme`]: the NVMe NVM Command Set polynomial
//!   0xAD93D23594C93659 (reflected 0x9A6C9329AC4BC9B5), LSB first, the
//!   state inverted on entry and on exit as Linux does, so
//!   `crc64_nvme(0, data)` is CRC-64/NVME (check value
//!   0xAE8B14860A799888) and results chain directly. It is the 64-bit
//!   guard of NVMe end-to-end protection.
//!
//! On aarch64 both fold with FEAT_PMULL from 128 bytes (Linux folds only
//! `crc64_nvme` there; the same code serves `crc64_be`). On x86 the
//! carry-less-multiply fold needs a SIMD section, which lives in
//! `narf_crypto::crc` above this crate; here x86 uses the tables.

use crate::crc_fold::{table, CRC64_BE, CRC64_NVME};

/// `crc64table`: the CRC of each byte value fed into the top byte.
static TABLE_BE: [u64; 256] = table(CRC64_BE);

/// `crc64nvmetable`: the reflected CRC of each byte value.
static TABLE_NVME: [u64; 256] = table(CRC64_NVME);

/// Shortest buffer the aarch64 PMULL fold takes (Linux: 128).
#[cfg(all(target_arch = "aarch64", not(test)))]
const PMULL_MIN: usize = 128;

/// Portable [`crc64_be`], one table step per byte.
pub fn crc64_be_portable(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc = (crc << 8) ^ TABLE_BE[usize::from((crc >> 56) as u8 ^ b)];
    }
    crc
}

/// Raw reflected CRC-64/NVME update (no inversion), one table step per
/// byte.
fn nvme_raw(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc = (crc >> 8) ^ TABLE_NVME[usize::from(crc as u8 ^ b)];
    }
    crc
}

/// Portable [`crc64_nvme`].
pub fn crc64_nvme_portable(crc: u64, data: &[u8]) -> u64 {
    !nvme_raw(!crc, data)
}

/// `crc64_be(crc, p, len)`: continue `crc` over `data`.
pub fn crc64_be(crc: u64, data: &[u8]) -> u64 {
    #[cfg(all(target_arch = "aarch64", not(test)))]
    if data.len() >= PMULL_MIN {
        use crate::crc_pmull_arm64::{fold, Mul, Which};
        if let Some((lane, bulk)) = fold(Which::Crc64Be, Mul::P64, crc, data) {
            return crc64_be_portable(crc64_be_portable(0, &lane), &data[bulk..]);
        }
    }
    crc64_be_portable(crc, data)
}

/// `crc64_nvme(crc, p, len)`: continue `crc` over `data`, Linux's
/// convention (`!raw(!crc)`): `crc64_nvme(0, data)` is CRC-64/NVME.
pub fn crc64_nvme(crc: u64, data: &[u8]) -> u64 {
    #[cfg(all(target_arch = "aarch64", not(test)))]
    if data.len() >= PMULL_MIN {
        use crate::crc_pmull_arm64::{fold, Mul, Which};
        if let Some((lane, bulk)) = fold(Which::Crc64Nvme, Mul::P64, !crc, data) {
            return !nvme_raw(nvme_raw(0, &lane), &data[bulk..]);
        }
    }
    crc64_nvme_portable(crc, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_values_and_chaining() {
        assert_eq!(crc64_be(0, b"123456789"), 0x6c40_df5f_0b49_7347);
        // CRC-64/WE: the same register seeded and finished with !0.
        assert_eq!(!crc64_be(!0, b"123456789"), 0x62ec_59e3_f1a4_f00a);
        assert_eq!(crc64_nvme(0, b"123456789"), 0xae8b_1486_0a79_9888);
        assert_eq!(
            crc64_nvme(crc64_nvme(0, b"1234"), b"56789"),
            crc64_nvme(0, b"123456789")
        );
        assert_eq!(
            crc64_be(crc64_be(0, b"12345"), b"6789"),
            crc64_be(0, b"123456789")
        );
        assert_eq!(crc64_nvme(0x1234, &[]), 0x1234);
    }
}

fn test_bytes(n: usize, mut x: u64) -> alloc::vec::Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn smoke_lib_crc64_check_values() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Check values in Greg Cook's catalogue of parametrised CRC
    // algorithms (reveng.sourceforge.io): CRC-64/ECMA-182,
    // CRC-64/WE (the ECMA-182 register seeded and finished with !0)
    // and CRC-64/NVME.
    let c = b"123456789";
    if crc64_be(0, c) != 0x6c40_df5f_0b49_7347 || crc64_be_portable(0, c) != 0x6c40_df5f_0b49_7347 {
        return TestResult::Fail("crc64_be differs from the CRC-64/ECMA-182 check value");
    }
    if !crc64_be(!0, c) != 0x62ec_59e3_f1a4_f00a {
        return TestResult::Fail("crc64_be differs from the CRC-64/WE check value");
    }
    if crc64_nvme(0, c) != 0xae8b_1486_0a79_9888
        || crc64_nvme_portable(0, c) != 0xae8b_1486_0a79_9888
    {
        return TestResult::Fail("crc64_nvme differs from the CRC-64/NVME check value");
    }
    if crc64_be(0x1234, &[]) != 0x1234 || crc64_nvme(0x1234, &[]) != 0x1234 {
        return TestResult::Fail("crc64: empty input must return the seed");
    }
    // Dispatched (aarch64: PMULL fold from 128 bytes) against the tables
    // over many lengths, offsets and seeds.
    let buf = test_bytes(9000, 0x9e37_79b9_7f4a_7c15);
    for seed in [0u64, !0, 0x0123_4567_89ab_cdef] {
        for off in 0..8usize {
            for len in (0..=300usize).chain([511, 512, 513, 1023, 1024, 1025, 4095, 4096, 8191]) {
                let d = &buf[off..off + len];
                if crc64_be(seed, d) != crc64_be_portable(seed, d) {
                    return TestResult::Fail("crc64_be: dispatched != portable");
                }
                if crc64_nvme(seed, d) != crc64_nvme_portable(seed, d) {
                    return TestResult::Fail("crc64_nvme: dispatched != portable");
                }
            }
        }
    }
    // The PMULL fold directly below the dispatch threshold too.
    #[cfg(all(target_arch = "aarch64", not(test)))]
    {
        use crate::crc_pmull_arm64::{fold, Mul, Which};
        for seed in [0u64, !0, 0x0123_4567_89ab_cdef] {
            for off in 0..4usize {
                for len in (16..=200usize).chain([1000, 4097]) {
                    let d = &buf[off..off + len];
                    if let Some((lane, bulk)) = fold(Which::Crc64Be, Mul::P64, seed, d) {
                        let got = crc64_be_portable(crc64_be_portable(0, &lane), &d[bulk..]);
                        if got != crc64_be_portable(seed, d) {
                            return TestResult::Fail("crc64_be: the PMULL fold != portable");
                        }
                    }
                    if let Some((lane, bulk)) = fold(Which::Crc64Nvme, Mul::P64, seed, d) {
                        if nvme_raw(nvme_raw(0, &lane), &d[bulk..]) != nvme_raw(seed, d) {
                            return TestResult::Fail("crc64_nvme: the PMULL fold != portable");
                        }
                    }
                }
            }
        }
    }
    if crc64_nvme(crc64_nvme(0, &buf[..1000]), &buf[1000..3000]) != crc64_nvme(0, &buf[..3000])
        || crc64_be(crc64_be(0, &buf[..1000]), &buf[1000..3000]) != crc64_be(0, &buf[..3000])
    {
        return TestResult::Fail("crc64 must continue a running CRC");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("lib/crc64", smoke_lib_crc64_check_values);
