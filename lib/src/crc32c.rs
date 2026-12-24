// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: lib/crc32c.c::crc32c (raw running update, caller
// supplies the seed) and arch/x86/lib/crc32c-pclmul_glue.c /
// arch/arm64/lib/crc32.S (hardware dispatch). Linux kernel credits:
// see LICENSES.md.

//! CRC-32C (Castagnoli), raw running update.
//!
//! Polynomial 0x1EDC6F41 (Castagnoli), reflected form 0x82F63B78, fed
//! least-significant bit first with no pre/post inversion: the caller
//! supplies the seed and interprets the residue, exactly Linux's
//! `crc32c(seed, data, len)`. The standard CRC-32C of a buffer is
//! `!crc32c(!0, data)` (check value for `"123456789"` is 0xE306_9283);
//! btrfs's name hash seeds `!1`, ext4 metadata checksums chain the raw
//! state, and SCTP (RFC 3309) stores the standard form.
//!
//! This is the one implementation. It replaces the three private
//! copies that used to live in the btrfs driver (slicing-by-8), the
//! ext2 driver (bitwise) and SCTP (bitwise).
//!
//! ## Dispatch
//!
//! There is no alternatives/static-call machinery in the tree; the
//! established pattern is a probed-once capability check with a
//! portable fallback (`crypto::simd::caps`, `crypto::accel::Features`).
//! [`crc32c`] follows it: the probe result is cached in an atomic and
//! every call selects the hardware or portable path.
//!
//! The hardware paths deliberately need **no SIMD guard**. The kernel
//! builds soft-float and a user task's XMM/YMM/ZMM state is live or
//! TS-armed while kernel code runs, so vector instructions may only
//! run inside `crypto::simd::section` (legacy-SSE encodings only;
//! VEX/EVEX would destroy the upper state it does not save). The
//! CRC32 instructions used here — x86 SSE4.2 `crc32` and aarch64
//! FEAT_CRC32 `crc32c*` — operate on general-purpose registers only:
//! no XMM/YMM/ZMM or NEON state, no MXCSR, no `#NM` under CR0.TS.
//! They are therefore safe in any kernel context, including early
//! boot and interrupt context, with no section and no interrupt
//! masking. On x86, buffers of 504 bytes and more run three
//! interleaved `crc32` streams joined by table-driven shifts
//! (`crc32c_x86.rs`), still general-purpose registers only.
//! PCLMULQDQ / VPCLMULQDQ folding needs a SIMD section, which lives in
//! `crypto` above this crate: the crypto API's `crc32c-pclmul` /
//! `crc32c-vpclmul` drivers fold there.
//!
//! Feature detection: x86 CPUID.01H:ECX bit 20 (SSE4.2); aarch64
//! `ID_AA64ISAR0_EL1` CRC32 field (bits 19:16) >= 1 (FEAT_CRC32).
//! The aarch64 probe reads an EL1 system register, so it is only
//! compiled for non-test builds (the kernel and modules run at EL1;
//! a host unit-test process does not) — host tests there exercise
//! the portable path, and the kernel smoke exercises whichever path
//! the booted CPU selects.

use core::sync::atomic::{AtomicU8, Ordering};

/// Three interleaved `crc32` streams for long buffers (x86 SSE4.2).
#[cfg(target_arch = "x86_64")]
#[path = "crc32c_x86.rs"]
mod x86;

/// Reflected Castagnoli polynomial (0x1EDC6F41 bit-reversed).
const POLY: u32 = 0x82F6_3B78;

/// Compile-time slicing-by-8 tables: `TABLES[k][b]` is the CRC of
/// byte `b` followed by `k` zero bytes, so eight input bytes fold in
/// with eight independent lookups instead of eight dependent ones.
const fn build_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                POLY ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut k = 1usize;
    while k < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = tables[k - 1][i];
            tables[k][i] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            i += 1;
        }
        k += 1;
    }
    tables
}

static TABLES: [[u32; 256]; 8] = build_tables();

/// Portable CRC-32C update: slicing-by-8 over whole words, one byte
/// at a time for the tail. This is the fallback on CPUs without a
/// CRC32 instruction and the reference the hardware path is checked
/// against; it is public so callers that must not dispatch (early
/// boot before the probe is meaningful, tests) can pin it.
pub fn crc32c_portable(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    let mut words = data.chunks_exact(8);
    for word in &mut words {
        let lo = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) ^ crc;
        let hi = u32::from_le_bytes([word[4], word[5], word[6], word[7]]);
        crc = TABLES[7][(lo & 0xff) as usize]
            ^ TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ TABLES[4][(lo >> 24) as usize]
            ^ TABLES[3][(hi & 0xff) as usize]
            ^ TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ TABLES[0][(hi >> 24) as usize];
    }
    for &byte in words.remainder() {
        let idx = ((crc ^ u32::from(byte)) & 0xff) as usize;
        crc = TABLES[0][idx] ^ (crc >> 8);
    }
    crc
}

/// Raw running CRC-32C update, matching Linux `crc32c(seed, data,
/// len)`: no pre/post inversion. Dispatches to the CPU's CRC32
/// instruction where present (see the module docs for why that
/// needs no SIMD guard) and to [`crc32c_portable`] otherwise. The
/// two paths are bit-identical for every seed, length and
/// alignment; the smoke below pins that.
pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
    if hw_available() {
        // SAFETY: `hw_available` probed the CRC32 instruction on this
        // CPU (CPUID SSE4.2 / FEAT_CRC32) before returning true.
        unsafe { crc32c_hw(seed, data) }
    } else {
        crc32c_portable(seed, data)
    }
}

/// 0 = not probed, 1 = no CRC32 instruction, 2 = present. The probe
/// is idempotent and the value only moves 0 -> 1|2, so racing first
/// callers can only write the same answer.
static HW: AtomicU8 = AtomicU8::new(0);

fn hw_available() -> bool {
    match HW.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let present = probe_hw();
            HW.store(if present { 2 } else { 1 }, Ordering::Relaxed);
            present
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn probe_hw() -> bool {
    // CPUID.01H:ECX bit 20 = SSE4.2, which includes `crc32`.
    // `__cpuid_count` is legal at any privilege level and saves /
    // restores rbx around the instruction.
    // SAFETY: CPUID leaf 1 exists on every x86_64 CPU.
    let ecx = unsafe { core::arch::x86_64::__cpuid_count(1, 0) }.ecx;
    ecx & (1 << 20) != 0
}

#[cfg(all(target_arch = "aarch64", not(test)))]
fn probe_hw() -> bool {
    crate::crc_arm64::features().0
}

#[cfg(not(any(target_arch = "x86_64", all(target_arch = "aarch64", not(test)))))]
fn probe_hw() -> bool {
    false
}

/// x86 SSE4.2 `crc32`: Castagnoli, GP registers only.
///
/// # Safety
/// The caller must have probed CPUID.01H:ECX bit 20 (SSE4.2).
#[cfg(target_arch = "x86_64")]
unsafe fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    // SAFETY: SSE4.2 probed by the caller, as `three_way` requires.
    let (seed, data) = unsafe { x86::three_way(seed, data) };
    let mut crc = u64::from(seed);
    let mut words = data.chunks_exact(8);
    for word in &mut words {
        let v = u64::from_le_bytes([
            word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
        ]);
        // SAFETY: SSE4.2 probed by the caller; `crc32 r64, r64`
        // touches no SIMD state.
        unsafe {
            core::arch::asm!(
                "crc32 {crc}, {v}",
                crc = inout(reg) crc,
                v = in(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
    }
    let mut crc = crc as u32;
    let mut rem = words.remainder();
    if rem.len() >= 4 {
        let v = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
        // SAFETY: as above, `crc32 r32, r32`.
        unsafe {
            core::arch::asm!(
                "crc32 {crc:e}, {v:e}",
                crc = inout(reg) crc,
                v = in(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        rem = &rem[4..];
    }
    if rem.len() >= 2 {
        let v = u16::from_le_bytes([rem[0], rem[1]]);
        // SAFETY: as above, `crc32 r32, r16`.
        unsafe {
            core::arch::asm!(
                "crc32 {crc:e}, {v:x}",
                crc = inout(reg) crc,
                v = in(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        rem = &rem[2..];
    }
    if let [last] = rem {
        let v = *last;
        // SAFETY: as above, `crc32 r32, r8`.
        unsafe {
            core::arch::asm!(
                "crc32 {crc:e}, {v}",
                crc = inout(reg) crc,
                v = in(reg_byte) v,
                options(nomem, nostack, preserves_flags),
            );
        }
    }
    crc
}

/// aarch64 FEAT_CRC32 `crc32c*` (the `c` forms are Castagnoli; the
/// plain `crc32b/h/w/x` forms are IEEE), with three interleaved streams
/// merged by `PMULL` on long buffers where FEAT_PMULL is present (see
/// [`crate::crc_arm64`]).
///
/// # Safety
/// The caller must have probed FEAT_CRC32
/// (`ID_AA64ISAR0_EL1` bits 19:16 >= 1).
#[cfg(all(target_arch = "aarch64", not(test)))]
unsafe fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    let pmull = crate::crc_arm64::features().1;
    // SAFETY: FEAT_CRC32 probed by the caller; FEAT_PMULL just checked.
    unsafe { crate::crc_arm64::crc32c(seed, data, pmull) }
}

/// No hardware path on this target; `probe_hw` never reports one,
/// so this is unreachable, but [`crc32c`] still needs the symbol.
///
/// # Safety
/// Unreachable by construction (see above).
#[cfg(not(any(target_arch = "x86_64", all(target_arch = "aarch64", not(test)))))]
unsafe fn crc32c_hw(seed: u32, data: &[u8]) -> u32 {
    crc32c_portable(seed, data)
}

fn smoke_lib_crc32c_vectors_and_dispatch() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Standard CRC-32C check values (`!crc32c(!0, data)`): the
    // "123456789" check value and the RFC 3720 (iSCSI) vectors.
    let vectors: [(&[u8], u32); 5] = [
        (b"123456789", 0xE306_9283),
        (&[0u8; 32], 0x8A91_36AA),
        (&[0xFFu8; 32], 0x62A8_AB43),
        (
            &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ],
            0x46DD_794E,
        ),
        (
            &[
                31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11,
                10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
            ],
            0x113F_DB5C,
        ),
    ];
    for (data, want) in vectors {
        if !crc32c(!0, data) != want || !crc32c_portable(!0, data) != want {
            return TestResult::Fail("crc32c: known-vector mismatch");
        }
    }
    if crc32c(0x1234_5678, &[]) != 0x1234_5678 {
        return TestResult::Fail("crc32c: empty input must return the seed");
    }
    // Dispatched vs portable over every length 0..=130, every start
    // alignment 0..16 and several seeds (including the btrfs `!1`
    // name-hash seed), plus split-buffer chaining.
    let mut buf = [0u8; 160];
    let mut i = 0usize;
    while i < buf.len() {
        buf[i] = (i as u8).wrapping_mul(37).wrapping_add(11);
        i += 1;
    }
    for seed in [0u32, !0, !1, 0x1234_5678] {
        for off in 0..16usize {
            for len in 0..=130usize {
                let data = &buf[off..off + len];
                if crc32c(seed, data) != crc32c_portable(seed, data) {
                    return TestResult::Fail("crc32c: dispatched != portable");
                }
            }
        }
        let whole = crc32c(seed, &buf[..97]);
        if crc32c(crc32c(seed, &buf[..13]), &buf[13..97]) != whole {
            return TestResult::Fail("crc32c: split chaining mismatch");
        }
    }
    // Long buffers: the aarch64 three-stream PMULL merge starts at 768
    // bytes and works in 768-byte rounds.
    let mut long = [0u8; 4100];
    let mut x = 0x9e37_79b9u32;
    for b in long.iter_mut() {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (x >> 24) as u8;
    }
    for len in [767usize, 768, 769, 1024, 1535, 1536, 1537, 2311, 3072, 4099] {
        for seed in [0u32, !0] {
            if crc32c(seed, &long[1..=len]) != crc32c_portable(seed, &long[1..=len]) {
                return TestResult::Fail("crc32c: long dispatched != portable");
            }
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("lib/crc32c", smoke_lib_crc32c_vectors_and_dispatch);
