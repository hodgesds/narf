// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/of/fdt.c (of_fdt_crc32, early_init_dt_verify,
// of_fdt_raw_init). Linux kernel credits: see LICENSES.md.

//! The boot Devicetree blob's CRC, taken when the handoff first reads it.
//!
//! Linux records `of_fdt_crc32 = crc32_be(~0, blob, fdt_totalsize)` in
//! `early_init_dt_verify` and `of_fdt_raw_init` publishes
//! `/sys/firmware/fdt` only while the blob still matches, so a blob
//! something overwrote after boot is never handed to userspace as the
//! firmware's.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Physical address of the blob the CRC covers; 0 = none taken.
static PHYS: AtomicU64 = AtomicU64::new(0);
static LEN: AtomicU32 = AtomicU32::new(0);
static CRC: AtomicU32 = AtomicU32::new(0);

/// Record `crc32_be(~0, blob)` for the blob at `phys` (`blob` is the whole
/// `fdt_totalsize` bytes).
pub fn record(phys: u64, blob: &[u8]) {
    let Ok(len) = u32::try_from(blob.len()) else {
        return;
    };
    PHYS.store(0, Ordering::Release);
    CRC.store(narf_lib::crc32::crc32_be(!0, blob), Ordering::Relaxed);
    LEN.store(len, Ordering::Relaxed);
    PHYS.store(phys, Ordering::Release);
}

/// The boot-time CRC of the blob at `phys`, if one was taken for a blob of
/// `len` bytes there.
pub fn boot_crc(phys: u64, len: usize) -> Option<u32> {
    if phys == 0 || PHYS.load(Ordering::Acquire) != phys {
        return None;
    }
    (LEN.load(Ordering::Relaxed) as usize == len).then(|| CRC.load(Ordering::Relaxed))
}
