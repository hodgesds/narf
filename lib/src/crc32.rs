// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: lib/crc/crc32-main.c::crc32_be (crc32table_be,
// CRC32_POLY_BE). Linux kernel credits: see LICENSES.md.

//! Big-endian CRC-32 (`crc32_be`).
//!
//! Polynomial 0x04C11DB7 fed most-significant bit first, with no input
//! or output reflection and no final inversion — the caller picks the
//! seed (`crc32_be(!0, ..)` is CRC-32/MPEG-2). Linux uses it for the
//! boot Devicetree check (`drivers/of/fdt.c::of_fdt_crc32`).

const CRC32_POLY_BE: u32 = 0x04c1_1db7;

const fn table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ CRC32_POLY_BE
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

/// `crc32table_be`: the CRC of each byte value in the top byte.
static TABLE: [u32; 256] = table();

/// `crc32_be(crc, p, len)`: continue `crc` over `data`.
pub fn crc32_be(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = (crc << 8) ^ TABLE[usize::from((crc >> 24) as u8 ^ b)];
    }
    crc
}

fn smoke_lib_crc32_be_check_value() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // CRC-32/MPEG-2 check value: crc32_be(~0, "123456789").
    if crc32_be(!0, b"123456789") != 0x0376_e6e7 {
        return TestResult::Fail("crc32_be differs from lib/crc32");
    }
    // Continuing over a split buffer equals one pass.
    if crc32_be(crc32_be(!0, b"1234"), b"56789") != crc32_be(!0, b"123456789")
        || crc32_be(0x1234_5678, &[]) != 0x1234_5678
    {
        return TestResult::Fail("crc32_be must continue a running CRC");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("lib/crc32", smoke_lib_crc32_be_check_value);
