// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 SMMUv3 register layout + caps decode.
//!
//! Spec: `arch/specification/iommu-interconnect.md` §4. The backend
//! that programs the unit is `narf_io::smmuv3` (#4016); this module
//! keeps the arch-side register/caps surface.

#![cfg(target_arch = "aarch64")]

use core::ptr::{read_volatile, write_volatile};

pub const SMMU_IDR0: usize = 0x00;
pub const SMMU_IDR1: usize = 0x04;
pub const SMMU_IDR2: usize = 0x08;
pub const SMMU_IDR3: usize = 0x0C;
pub const SMMU_IDR4: usize = 0x10;
pub const SMMU_IDR5: usize = 0x14;
pub const SMMU_CR0: usize = 0x20;
pub const SMMU_CR0_ACK: usize = 0x24;
pub const SMMU_CR1: usize = 0x28;
pub const SMMU_CR2: usize = 0x2C;
pub const SMMU_GBPA: usize = 0x44;
pub const SMMU_STRTAB_BASE: usize = 0x80;
pub const SMMU_STRTAB_BASE_CFG: usize = 0x88;

pub const CR0_SMMUEN: u32 = 1 << 0;
pub const CR0_PRIQEN: u32 = 1 << 1;
pub const CR0_EVENTQEN: u32 = 1 << 2;
pub const CR0_CMDQEN: u32 = 1 << 3;
pub const CR0_ATSCHK: u32 = 1 << 4;

#[derive(Copy, Clone, Debug, Default)]
pub struct SmmuCaps {
    pub s2p: bool,
    pub s1p: bool,
    /// IDR0.TTF advertises AArch64 translation-table format.
    pub ttf_aarch64: bool,
    /// IDR0.COHACC: table/queue walks are coherent with CPU caches.
    pub cohacc: bool,
    pub gran4k: bool,
    pub gran16k: bool,
    pub gran64k: bool,
    /// IDR5.OAS class (5 = 48-bit).
    pub oas: u8,
    /// IDR1.SIDSIZE.
    pub sid_width: u8,
    /// IDR1.CMDQS: log2 of the command-queue entry count.
    pub cmdq_log2: u8,
}

unsafe fn r32(base: usize, off: usize) -> u32 {
    // SAFETY: caller-asserted MMIO mapping.
    unsafe { read_volatile((base + off) as *const u32) }
}

unsafe fn w32(base: usize, off: usize, v: u32) {
    // SAFETY: caller-asserted.
    unsafe {
        write_volatile((base + off) as *mut u32, v);
    }
}

unsafe fn w64(base: usize, off: usize, v: u64) {
    // SAFETY: caller-asserted.
    unsafe {
        write_volatile((base + off) as *mut u64, v);
    }
}

/// Decode the read-only IDR caps at `reg_base`.
///
/// # Safety
/// `reg_base` is a strong-uncacheable MMIO mapping of an SMMUv3
/// register block.
pub unsafe fn read_caps(reg_base: usize) -> SmmuCaps {
    // SAFETY: `reg_base` is a valid SMMUv3 MMIO mapping (fn contract); IDR0 is in range.
    let idr0 = unsafe { r32(reg_base, SMMU_IDR0) };
    // SAFETY: same MMIO mapping; IDR1 is a read-only register within the block.
    let idr1 = unsafe { r32(reg_base, SMMU_IDR1) };
    // SAFETY: same MMIO mapping; IDR5 is a read-only register within the block.
    let idr5 = unsafe { r32(reg_base, SMMU_IDR5) };
    decode_caps(idr0, idr1, idr5)
}

/// Pure-data decoder for tests.
pub fn decode_caps(idr0: u32, idr1: u32, idr5: u32) -> SmmuCaps {
    // IDR bits per Arm IHI 0070 / Linux arm-smmu-v3.h:
    //   IDR0[0] S2P, [1] S1P, [3:2] TTF (2 = AArch64, 3 = both),
    //   [4] COHACC; IDR1[5:0] SIDSIZE, [25:21] CMDQS;
    //   IDR5[2:0] OAS, [4] GRAN4K, [5] GRAN16K, [6] GRAN64K.
    SmmuCaps {
        s2p: idr0 & 1 != 0,
        s1p: idr0 & 2 != 0,
        ttf_aarch64: (idr0 >> 2) & 0x3 >= 2,
        cohacc: idr0 & (1 << 4) != 0,
        gran4k: idr5 & (1 << 4) != 0,
        gran16k: idr5 & (1 << 5) != 0,
        gran64k: idr5 & (1 << 6) != 0,
        oas: (idr5 & 0x7) as u8,
        sid_width: (idr1 & 0x3F) as u8,
        cmdq_log2: ((idr1 >> 21) & 0x1F) as u8,
    }
}

/// # Safety
/// `reg_base` is the engine's MMIO mapping.
pub unsafe fn read_cr0(reg_base: usize) -> u32 {
    // SAFETY: caller-asserted.
    unsafe { r32(reg_base, SMMU_CR0) }
}

/// Write `CR0` at `reg_base`.
///
/// # Safety
/// `reg_base` is the engine's MMIO mapping; enabling/disabling SMMU
/// translation here changes global DMA visibility, so the caller must
/// have programmed the stream table and queues first.
pub unsafe fn write_cr0(reg_base: usize, v: u32) {
    // SAFETY: `reg_base` is a valid SMMUv3 MMIO mapping (fn contract); CR0 is in range.
    unsafe {
        w32(reg_base, SMMU_CR0, v);
    }
}

/// Program the stream-table base address and its configuration.
///
/// # Safety
/// `reg_base` is the engine's MMIO mapping; `paddr` must point at a
/// stream table sized per `cfg`, and SMMU translation must be disabled
/// while these registers are reprogrammed.
pub unsafe fn write_strtab_base(reg_base: usize, paddr: u64, cfg: u64) {
    // SAFETY: `reg_base` is a valid SMMUv3 MMIO mapping (fn contract); both regs are in range.
    unsafe {
        w64(reg_base, SMMU_STRTAB_BASE, paddr);
        w64(reg_base, SMMU_STRTAB_BASE_CFG, cfg);
    }
}
