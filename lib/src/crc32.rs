// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: lib/crc/crc32-main.c::crc32_be (crc32table_be,
// CRC32_POLY_BE), ::crc32_le (CRC32_POLY_LE), lib/crc/arm64/crc32.h,
// lib/crc/x86/crc32.h (hardware dispatch). Linux kernel credits: see
// LICENSES.md.

//! CRC-32: big-endian (`crc32_be`) and little-endian (`crc32_le`).
//!
//! `crc32_le` is the IEEE 802.3 polynomial reflected (0xEDB88320), fed
//! least-significant bit first with no inversion: Ethernet, zlib and
//! PNG's CRC-32 of a buffer is `!crc32_le(!0, data)` (check value
//! 0xCBF4_3926 for `"123456789"`). On aarch64 with FEAT_CRC32 it runs
//! on the `crc32x` family (`crate::crc_arm64`). On x86_64, which has no
//! instruction for this polynomial (SSE4.2 `crc32` is Castagnoli only),
//! it folds with PCLMULQDQ / VPCLMULQDQ as Linux's `crc32_le_arch` does
//! (`lib/crc/x86/crc32.h`). That needs a SIMD section, which lives in
//! `narf_crypto` above this crate, so the fold is installed from there
//! ([`install_crc32_le_fold`]) once it has matched the table code;
//! until then, and for short buffers, a table.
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

const CRC32_POLY_LE: u32 = 0xedb8_8320;

const fn table_le() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ CRC32_POLY_LE
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

/// The reflected table: the CRC of each byte value.
static TABLE_LE: [u32; 256] = table_le();

/// Portable `crc32_le`, one table step per byte.
pub fn crc32_le_portable(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = (crc >> 8) ^ TABLE_LE[usize::from(crc as u8 ^ b)];
    }
    crc
}

/// The x86_64 `crc32_le` fold installed by [`install_crc32_le_fold`], as
/// a `fn(u32, &[u8]) -> u32` address; 0 until then.
static LE_FOLD: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Buffers shorter than this take the table even with a fold installed:
/// one fold step is 64 bytes, and a section saves and restores the XMM
/// registers (Linux folds from 16 bytes, where `kernel_fpu_begin` is
/// cheaper).
const LE_FOLD_MIN: usize = 64;

/// Install the x86_64 carry-less-multiply fold behind [`crc32_le`]
/// (`narf_crypto` does, at its CPU registration, after checking it
/// against the table code). `fold(crc, data)` must be a raw reflected
/// CRC-32 update equal to [`crc32_le_portable`] for every input, and
/// callable from every context [`crc32_le`] is. Other architectures
/// ignore it.
pub fn install_crc32_le_fold(fold: fn(u32, &[u8]) -> u32) {
    if cfg!(target_arch = "x86_64") {
        LE_FOLD.store(fold as usize, core::sync::atomic::Ordering::Release);
    }
}

/// Whether [`crc32_le`] has a CPU path on this machine: FEAT_CRC32 on
/// aarch64, an installed fold on x86_64.
pub fn crc32_le_accelerated() -> bool {
    #[cfg(all(target_arch = "aarch64", not(test)))]
    if crate::crc_arm64::features().0 {
        return true;
    }
    LE_FOLD.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// `crc32_le(crc, p, len)`: continue `crc` over `data` (raw: the caller
/// picks the seed and any final inversion).
pub fn crc32_le(crc: u32, data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", not(test)))]
    {
        let (hw, pmull) = crate::crc_arm64::features();
        if hw {
            // SAFETY: FEAT_CRC32 (and FEAT_PMULL when `pmull`) probed.
            return unsafe { crate::crc_arm64::crc32_le(crc, data, pmull) };
        }
    }
    if data.len() >= LE_FOLD_MIN {
        let p = LE_FOLD.load(core::sync::atomic::Ordering::Acquire);
        if p != 0 {
            // SAFETY: only `install_crc32_le_fold` stores a non-zero
            // value, the address of a `fn(u32, &[u8]) -> u32`.
            let fold: fn(u32, &[u8]) -> u32 = unsafe { core::mem::transmute(p) };
            return fold(crc, data);
        }
    }
    crc32_le_portable(crc, data)
}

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

fn smoke_lib_crc32_le_check_value() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // CRC-32 (zlib / IEEE 802.3) check value: CRC-32/ISO-HDLC over
    // "123456789" in the CRC RevEng catalogue of parametrised CRCs.
    if !crc32_le(!0, b"123456789") != 0xcbf4_3926
        || !crc32_le_portable(!0, b"123456789") != 0xcbf4_3926
    {
        return TestResult::Fail("crc32_le differs from the CRC-32 check value");
    }
    // Dispatched (aarch64: crc32x, PMULL merge from 768 bytes; x86_64:
    // the PCLMULQDQ / VPCLMULQDQ fold narf_crypto installs, from 64
    // bytes) against the table over many lengths, offsets and seeds.
    let mut buf = [0u8; 4200];
    let mut x = 0x1234_5679u32;
    for b in buf.iter_mut() {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (x >> 24) as u8;
    }
    for seed in [0u32, !0, 0xdead_beef] {
        for off in 0..8usize {
            for len in (0..=140usize).chain([255, 256, 257, 767, 768, 769, 1536, 2305, 4097]) {
                let d = &buf[off..off + len];
                if crc32_le(seed, d) != crc32_le_portable(seed, d) {
                    return TestResult::Fail("crc32_le: dispatched != portable");
                }
            }
        }
    }
    if crc32_le(crc32_le(!0, &buf[..1000]), &buf[1000..3000]) != crc32_le(!0, &buf[..3000]) {
        return TestResult::Fail("crc32_le must continue a running CRC");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("lib/crc32", smoke_lib_crc32_le_check_value);
