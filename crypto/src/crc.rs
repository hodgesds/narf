// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/crc-t10dif-main.c,
// lib/crc/crc64-main.c, lib/crc/x86/crc-t10dif.h, lib/crc/x86/crc64.h
// (the library interface and its arch dispatch).
// Linux kernel credits: see LICENSES.md.

//! CRC-T10DIF and CRC64 with the CPU's carry-less multiply, Linux
//! `lib/crc` semantics.
//!
//! The portable code and the aarch64 PMULL folds live in `narf_lib`
//! (`crc_t10dif`, `crc64`), which needs no SIMD section. The x86
//! PCLMULQDQ / VPCLMULQDQ folds need one, so they live here
//! (`arch::x86_64::crc`), and these functions put the two together:
//! on x86 the fold from 64 bytes (`ymm` from 256, `zmm` from 512 where
//! Linux would use it), elsewhere and below that `narf_lib`. Linux v7.3
//! has no crypto API name for either CRC, so there are no drivers.

/// `crc_t10dif_update(crc, p, len)`: continue the CRC-T10DIF `crc`
/// (0x8BB7, MSB first, raw) over `data`.
pub fn crc_t10dif_update(crc: u16, data: &[u8]) -> u16 {
    #[cfg(target_arch = "x86_64")]
    if let Some(c) = x86(Poly::T10dif, u64::from(crc), data) {
        return c as u16;
    }
    narf_lib::crc_t10dif::crc_t10dif_update(crc, data)
}

/// `crc_t10dif(p, len)`: the CRC-T10DIF of `data` from zero (check value
/// 0xD0DB for `"123456789"`).
pub fn crc_t10dif(data: &[u8]) -> u16 {
    crc_t10dif_update(0, data)
}

/// `crc64_be(crc, p, len)`: continue the CRC-64/ECMA-182 `crc` (MSB
/// first, raw) over `data`; `crc64_be(0, ..)` is CRC-64/ECMA-182.
pub fn crc64_be(crc: u64, data: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if let Some(c) = x86(Poly::Crc64Be, crc, data) {
        return c;
    }
    narf_lib::crc64::crc64_be(crc, data)
}

/// `crc64_nvme(crc, p, len)`: continue the CRC-64/NVME `crc` over
/// `data`, inverted on entry and exit as Linux does, so `crc64_nvme(0,
/// ..)` is CRC-64/NVME (check value 0xAE8B14860A799888).
pub fn crc64_nvme(crc: u64, data: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if let Some(raw) = x86(Poly::Crc64Nvme, !crc, data) {
        return !raw;
    }
    narf_lib::crc64::crc64_nvme(crc, data)
}

#[cfg(target_arch = "x86_64")]
use crate::arch::x86_64::crc::CrcPoly as Poly;

/// The x86 fold for `data`, when one beats the table.
#[cfg(target_arch = "x86_64")]
fn x86(poly: Poly, crc: u64, data: &[u8]) -> Option<u64> {
    crate::arch::x86_64::crc::lib_update(poly, crc, data)
}

fn bytes(n: usize, mut x: u64) -> alloc::vec::Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// The library CRCs against `narf_lib`'s table code (the independent
/// reference), with the CPU paths on and forced off, across the fold
/// thresholds and 4 KiB sections, from unaligned starts.
fn smoke_crypto_crc_library_matches_portable() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_lib::{crc64, crc_t10dif};
    let c = b"123456789";
    if crc_t10dif(c) != 0xd0db
        || crc64_be(0, c) != 0x6c40_df5f_0b49_7347
        || crc64_nvme(0, c) != 0xae8b_1486_0a79_9888
    {
        return TestResult::Fail("crypto::crc: check value mismatch");
    }
    let buf = bytes(13000, 0x0123_4567_89ab_cdef);
    for forced in [false, true] {
        crate::simd::force_portable_for_test(forced);
        for off in [0usize, 1, 5, 8] {
            for len in [
                0usize, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257, 300, 511, 512, 513,
                767, 1023, 1024, 1100, 4095, 4096, 4097, 8200, 12345,
            ] {
                let d = &buf[off..off + len];
                for seed in [0u64, !0, 0x5a5a_a5a5_0ff0_f00f] {
                    let ok = crc_t10dif_update(seed as u16, d)
                        == crc_t10dif::crc_t10dif_portable(seed as u16, d)
                        && crc64_be(seed, d) == crc64::crc64_be_portable(seed, d)
                        && crc64_nvme(seed, d) == crc64::crc64_nvme_portable(seed, d);
                    if !ok {
                        crate::simd::force_portable_for_test(false);
                        return TestResult::Fail("crypto::crc differs from narf_lib's tables");
                    }
                }
            }
        }
    }
    crate::simd::force_portable_for_test(false);
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/crc", smoke_crypto_crc_library_matches_portable);
