// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/arm64/crc32.h,
// lib/crc/arm64/crc32-core.S (the dispatch and the 1 KiB threshold; this
// file is written from the Arm ARM and the CRC algebra below).
// Linux kernel credits: see LICENSES.md.

//! CRC32 (IEEE, reflected `0xEDB88320`) and CRC32C (Castagnoli,
//! reflected `0x82F63B78`) on the aarch64 CRC32 instructions, shared by
//! [`crate::crc32`] and [`crate::crc32c`].
//!
//! Short buffers run one `CRC32[C]X` per eight bytes. From 768 bytes on,
//! when FEAT_PMULL is present, three 256-byte streams run interleaved
//! (the instruction has a three-cycle latency and single-cycle issue on
//! most cores) and are merged with carry-less multiplies:
//!
//! `crc(A ‖ B ‖ C) = shift(crc_A, 512) ⊕ shift(crc_B, 256) ⊕ crc_C`
//!
//! where `crc_B`, `crc_C` start from zero and `shift(c, n)` is `c` run
//! over `n` zero bytes, i.e. `c · x^(8n) mod P`. With `c` and the
//! constant `K = x^(8n − 33) mod P` both bit-reflected, `PMULL(c, K)` is
//! the 63-bit product shifted by one, and a `CRC32[C]X` of it from zero
//! multiplies by `x^32` and reduces: `c · x^(8n)` in all.
//!
//! The CRC32 instructions use general-purpose registers only; the
//! merge's `PMULL` uses `v0`/`v1`, declared clobbered. aarch64 kernel
//! code may use the FP/SIMD registers anywhere (every exception entry
//! saves them).

/// Bytes per stream of the three-way loop.
const STREAM: usize = 256;

/// `x^k mod P` in bit-reflected form (`x^0` is bit 31), for the
/// reflected polynomial `poly`.
const fn xpow(k: usize, poly: u32) -> u32 {
    let mut v = 0x8000_0000u32;
    let mut i = 0;
    while i < k {
        v = (v >> 1) ^ if v & 1 != 0 { poly } else { 0 };
        i += 1;
    }
    v
}

const IEEE: u32 = 0xedb8_8320;
const CASTAGNOLI: u32 = 0x82f6_3b78;

/// Merge constants `x^(8·512 − 33)`, `x^(8·256 − 33)` for each polynomial.
const K_IEEE: (u32, u32) = (xpow(8 * 2 * STREAM - 33, IEEE), xpow(8 * STREAM - 33, IEEE));
const K_CASTAGNOLI: (u32, u32) = (
    xpow(8 * 2 * STREAM - 33, CASTAGNOLI),
    xpow(8 * STREAM - 33, CASTAGNOLI),
);

/// One polynomial's instructions.
macro_rules! crc_impl {
    ($name:ident, $x:literal, $w:literal, $h:literal, $b:literal, $k:expr) => {
        /// Raw running update over `data` (no inversion; Linux
        /// `crc32_le` / `crc32c` semantics).
        ///
        /// # Safety
        /// FEAT_CRC32 must be present; with `pmull`, FEAT_PMULL too.
        pub(crate) unsafe fn $name(mut crc: u32, mut data: &[u8], pmull: bool) -> u32 {
            if pmull {
                while data.len() >= 3 * STREAM {
                    let (mut a, mut b, mut c) = (crc, 0u32, 0u32);
                    // SAFETY: FEAT_CRC32 (caller); three 256-byte
                    // streams inside `data`, only read.
                    unsafe {
                        core::arch::asm!(
                            ".arch_extension crc",
                            "2:",
                            "ldr {t1}, [{pa}], #8",
                            "ldr {t2}, [{pb}], #8",
                            "ldr {t3}, [{pc}], #8",
                            concat!($x, " {a:w}, {a:w}, {t1}"),
                            concat!($x, " {b:w}, {b:w}, {t2}"),
                            concat!($x, " {c:w}, {c:w}, {t3}"),
                            "subs {n}, {n}, #1",
                            "b.ne 2b",
                            pa = inout(reg) data.as_ptr() => _,
                            pb = inout(reg) data.as_ptr().add(STREAM) => _,
                            pc = inout(reg) data.as_ptr().add(2 * STREAM) => _,
                            n = inout(reg) STREAM / 8 => _,
                            a = inout(reg) a,
                            b = inout(reg) b,
                            c = inout(reg) c,
                            t1 = out(reg) _,
                            t2 = out(reg) _,
                            t3 = out(reg) _,
                            options(nostack, readonly),
                        );
                    }
                    // SAFETY: FEAT_CRC32 and FEAT_PMULL (caller).
                    crc = unsafe { shift(a, $k.0) ^ shift(b, $k.1) } ^ c;
                    data = &data[3 * STREAM..];
                }
            }
            let mut words = data.chunks_exact(8);
            for w in &mut words {
                let v = u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
                // SAFETY: FEAT_CRC32 (caller); registers only.
                unsafe {
                    core::arch::asm!(
                        ".arch_extension crc",
                        concat!($x, " {c:w}, {c:w}, {v:x}"),
                        c = inout(reg) crc,
                        v = in(reg) v,
                        options(pure, nomem, nostack, preserves_flags),
                    );
                }
            }
            let mut rem = words.remainder();
            if rem.len() >= 4 {
                let v = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
                // SAFETY: as above.
                unsafe {
                    core::arch::asm!(
                        ".arch_extension crc",
                        concat!($w, " {c:w}, {c:w}, {v:w}"),
                        c = inout(reg) crc,
                        v = in(reg) v,
                        options(pure, nomem, nostack, preserves_flags),
                    );
                }
                rem = &rem[4..];
            }
            if rem.len() >= 2 {
                let v = u32::from(u16::from_le_bytes([rem[0], rem[1]]));
                // SAFETY: as above.
                unsafe {
                    core::arch::asm!(
                        ".arch_extension crc",
                        concat!($h, " {c:w}, {c:w}, {v:w}"),
                        c = inout(reg) crc,
                        v = in(reg) v,
                        options(pure, nomem, nostack, preserves_flags),
                    );
                }
                rem = &rem[2..];
            }
            if let [last] = rem {
                let v = u32::from(*last);
                // SAFETY: as above.
                unsafe {
                    core::arch::asm!(
                        ".arch_extension crc",
                        concat!($b, " {c:w}, {c:w}, {v:w}"),
                        c = inout(reg) crc,
                        v = in(reg) v,
                        options(pure, nomem, nostack, preserves_flags),
                    );
                }
            }
            crc
        }
    };
}

/// `c · x^(8n)` for the constant `k = x^(8n − 33)`: `PMULL` then one
/// `CRC32[C]X` from zero.
macro_rules! shift_impl {
    ($name:ident, $x:literal) => {
        /// # Safety
        /// FEAT_CRC32 and FEAT_PMULL.
        unsafe fn $name(c: u32, k: u32) -> u32 {
            let out: u32;
            // SAFETY: the caller checked both features; registers only.
            unsafe {
                core::arch::asm!(
                    ".arch_extension crc",
                    ".arch_extension aes",
                    "fmov d0, {c:x}",
                    "fmov d1, {k:x}",
                    "pmull v0.1q, v0.1d, v1.1d",
                    "fmov {p:x}, d0",
                    concat!($x, " {o:w}, wzr, {p:x}"),
                    c = in(reg) u64::from(c),
                    k = in(reg) u64::from(k),
                    p = out(reg) _,
                    o = lateout(reg) out,
                    out("v0") _,
                    out("v1") _,
                    options(pure, nomem, nostack, preserves_flags),
                );
            }
            out
        }
    };
}

mod ieee {
    use super::*;
    shift_impl!(shift, "crc32x");
    crc_impl!(update, "crc32x", "crc32w", "crc32h", "crc32b", K_IEEE);
}

mod castagnoli {
    use super::*;
    shift_impl!(shift, "crc32cx");
    crc_impl!(
        update,
        "crc32cx",
        "crc32cw",
        "crc32ch",
        "crc32cb",
        K_CASTAGNOLI
    );
}

/// CRC32 (IEEE) raw update.
///
/// # Safety
/// FEAT_CRC32; FEAT_PMULL when `pmull`.
pub(crate) unsafe fn crc32_le(crc: u32, data: &[u8], pmull: bool) -> u32 {
    // SAFETY: forwarded.
    unsafe { ieee::update(crc, data, pmull) }
}

/// CRC32C (Castagnoli) raw update.
///
/// # Safety
/// FEAT_CRC32; FEAT_PMULL when `pmull`.
pub(crate) unsafe fn crc32c(crc: u32, data: &[u8], pmull: bool) -> u32 {
    // SAFETY: forwarded.
    unsafe { castagnoli::update(crc, data, pmull) }
}

/// 0 = not probed, else 1 + bit 0 FEAT_CRC32 + bit 1 FEAT_PMULL. The
/// probe is idempotent, so racing first callers store the same value.
static FEATURES: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// (FEAT_CRC32, FEAT_PMULL), probed once from `ID_AA64ISAR0_EL1`.
pub(crate) fn features() -> (bool, bool) {
    use core::sync::atomic::Ordering;
    let mut f = FEATURES.load(Ordering::Relaxed);
    if f == 0 {
        let isar0: u64;
        // SAFETY: ID_AA64ISAR0_EL1 is readable at EL1 (the kernel and
        // loadable modules); the read has no side effects.
        unsafe {
            core::arch::asm!(
                "mrs {v}, ID_AA64ISAR0_EL1",
                v = out(reg) isar0,
                options(nomem, nostack, preserves_flags),
            );
        }
        // CRC32 field [19:16] >= 1; AES field [7:4] >= 2 is FEAT_PMULL.
        let crc = (isar0 >> 16) & 0xf >= 1;
        let pmull = (isar0 >> 4) & 0xf >= 2;
        f = 1 | u8::from(crc) << 1 | u8::from(pmull) << 2;
        FEATURES.store(f, Ordering::Relaxed);
    }
    (f & 2 != 0, f & 4 != 0)
}
