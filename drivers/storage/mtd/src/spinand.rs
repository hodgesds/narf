// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016-2017 Micron Technology, Inc.
// Copyright (c) 2017 Free Electrons
// Copyright (c) 2017-2018 exceet electronics GmbH
// Copyright (c) 2018 Macronix
// Copyright (c) 2018 Kontron Electronics GmbH
// Linux sources for portions of this file:
// - drivers/mtd/nand/spi/core.c, include/linux/mtd/spinand.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/core.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/spinand.h
// - drivers/mtd/nand/core.c, drivers/mtd/nand/bbt.c,
//   include/linux/mtd/nand.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/core.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/bbt.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/nand.h
// - drivers/mtd/nand/spi/otp.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/otp.c
//   Original author: Martin Kurbanov
// - drivers/mtd/nand/spi/winbond.c, macronix.c, gigadevice.c,
//   micron.c, toshiba.c (GPL-2.0)
//   (part tables, OOB layouts, ECC status decoding, init hooks, the
//   MT29F2G01ABAGD OTP operations)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/winbond.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/macronix.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/gigadevice.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/micron.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/spi/toshiba.c
//   Original authors: Peter Pan, Boris Brezillon, Frieder Schrempf,
//   Chuanhong Guo, Miquel Raynal and the SPI NAND contributors
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! SPI NAND flash (`drivers/mtd/nand/spi/core.c`).
//!
//! [`new_device`] is `spinand_probe()` over a [`SpiMem`]: reset the
//! chip, read its ID the three ways chips answer (`READID` with no
//! address, with an address byte, or with a dummy byte) and match it
//! against the Winbond, Macronix, GigaDevice, Micron and Toshiba part
//! tables, then `spinand_init_flash()`: cache each die's
//! configuration register, leave OTP mode, run the vendor set-up
//! (Winbond buffer-read mode, Micron continuous-read off), clear the
//! quad-enable bit (NARF drives one data line) and unlock every
//! block.
//!
//! Page I/O follows the SPI NAND protocol: `PAGE READ` moves a page
//! into the chip's cache, `READ FROM CACHE` streams it out, `PROGRAM
//! LOAD` fills the cache and `PROGRAM EXECUTE` writes it, with the
//! on-die ECC engine switched on or off per request in the
//! configuration register (off for [`OobMode::Raw`]) and its verdict
//! decoded from the status register, or from the vendor's extra
//! bitflip register where the part has one. Erase, the two-byte
//! bad-block marker, the lazily filled in-memory bad block table of
//! `nanddev_bbt`, multi-plane column bits and multi-die target
//! selection are as in Linux.
//!
//! Parts with OTP pages (Micron MT29F2G01ABAGD) expose them through
//! the MTD OTP hooks as `otp.c` does: the factory and user areas are
//! runs of whole pages with their OOB, read and programmed raw with
//! the configuration register's OTP bit set, and the user area is
//! locked by a `PROGRAM EXECUTE` in the vendor's lock state.
//!
//! Only the single-line (1-1-1) protocol is used, like the rest of
//! [`crate::spi_mem`]. Continuous reads, read retry and the randomizer
//! are optional in Linux and not modelled; parts that
//! need a vendor `configure_chip` hook or octal I/O (Winbond W25N0xJW
//! and W35N) are left out of the tables.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::spi_mem::{SpiMem, SpiMemOp};
use crate::{
    otp_op, EccReport, MtdError, MtdGeometry, MtdInfo, MtdOps, MtdType, OobMode, OobReadOps,
    OobWriteOps, OtpInfo, MTD_CAP_NANDFLASH, OTP_INFO_SIZE,
};

/// SPI NAND opcodes (`SPINAND_*_OP` in `spinand.h`).
pub mod op {
    /// Reset.
    pub const RESET: u8 = 0xff;
    /// Write enable.
    pub const WR_EN: u8 = 0x06;
    /// Read ID.
    pub const READID: u8 = 0x9f;
    /// Get feature (register read), one address byte.
    pub const GET_FEATURE: u8 = 0x0f;
    /// Set feature (register write), one address byte.
    pub const SET_FEATURE: u8 = 0x1f;
    /// Block erase, three-byte row address.
    pub const BLK_ERASE: u8 = 0xd8;
    /// Page read (array to cache), three-byte row address.
    pub const PAGE_READ: u8 = 0x13;
    /// Fast read from cache, column address and one dummy byte.
    pub const READ_FROM_CACHE_FAST: u8 = 0x0b;
    /// Program execute (cache to array), three-byte row address.
    pub const PROG_EXEC: u8 = 0x10;
    /// Program load: reset the cache to `0xff`, then load.
    pub const PROG_LOAD: u8 = 0x02;
    /// Random program load: load without resetting the cache.
    pub const PROG_LOAD_RANDOM: u8 = 0x84;
    /// Winbond W25M die select (one data byte).
    pub const WINBOND_SELECT_TARGET: u8 = 0xc2;
    /// Macronix and GigaDevice ECC status register read (one dummy
    /// byte, one data byte).
    pub const READ_ECCSR: u8 = 0x7c;
}

/// Block lock feature register.
pub const REG_BLOCK_LOCK: u8 = 0xa0;
/// Configuration feature register.
pub const REG_CFG: u8 = 0xb0;
/// Status feature register.
pub const REG_STATUS: u8 = 0xc0;

/// `BL_ALL_UNLOCKED`.
pub const BL_ALL_UNLOCKED: u8 = 0;

/// `CFG_OTP_ENABLE`.
pub const CFG_OTP_ENABLE: u8 = 1 << 6;
/// `CFG_ECC_ENABLE`.
pub const CFG_ECC_ENABLE: u8 = 1 << 4;
/// `CFG_QUAD_ENABLE`.
pub const CFG_QUAD_ENABLE: u8 = 1 << 0;

/// `STATUS_BUSY`.
pub const STATUS_BUSY: u8 = 1 << 0;
/// `STATUS_ERASE_FAILED`.
pub const STATUS_ERASE_FAILED: u8 = 1 << 2;
/// `STATUS_PROG_FAILED`.
pub const STATUS_PROG_FAILED: u8 = 1 << 3;
/// `STATUS_ECC_MASK`.
pub const STATUS_ECC_MASK: u8 = 0x30;
/// `STATUS_ECC_NO_BITFLIPS`.
pub const STATUS_ECC_NO_BITFLIPS: u8 = 0x00;
/// `STATUS_ECC_HAS_BITFLIPS`.
pub const STATUS_ECC_HAS_BITFLIPS: u8 = 0x10;
/// `STATUS_ECC_UNCOR_ERROR`.
pub const STATUS_ECC_UNCOR_ERROR: u8 = 0x20;
/// The vendor-defined fourth ECC status value.
const STATUS_ECC_VENDOR: u8 = 0x30;

/// `WINBOND_CFG_BUF_READ`.
const WINBOND_CFG_BUF_READ: u8 = 1 << 3;
/// `MICRON_MT29F2G01ABAGD_CFG_OTP_STATE`.
pub const MICRON_MT29F2G01ABAGD_CFG_OTP_STATE: u8 = 1 << 7;
/// `MICRON_MT29F2G01ABAGD_CFG_OTP_LOCK`.
pub const MICRON_MT29F2G01ABAGD_CFG_OTP_LOCK: u8 =
    CFG_OTP_ENABLE | MICRON_MT29F2G01ABAGD_CFG_OTP_STATE;
/// `MICRON_CFG_CR`: continuous read.
const MICRON_CFG_CR: u8 = 1 << 0;
/// `MICRON_DIE_SELECT_REG`.
const MICRON_DIE_SELECT_REG: u8 = 0xd0;
/// The Winbond and Toshiba max-bitflips feature register.
const REG_MBF: u8 = 0x30;
/// `GD5FXGQXXEXXG_REG_STATUS2`.
const GD_REG_STATUS2: u8 = 0xf0;
/// `GD5FXGQ4UXFXXG_STATUS_ECC_MASK`, also Micron's.
const STATUS_ECC_MASK3: u8 = 0x70;

/// `SPINAND_MAX_ID_LEN`.
pub const SPINAND_MAX_ID_LEN: usize = 6;

/// `SPINAND_WAITRDY_TIMEOUT_MS`, in microseconds.
const WAITRDY_TIMEOUT_US: u64 = 400_000;

/// `SPINAND_HAS_QE_BIT`: the configuration register has a quad
/// enable bit.
pub const F_HAS_QE_BIT: u32 = 1 << 0;
/// `SPINAND_HAS_CR_FEAT_BIT`: the configuration register has a
/// continuous-read bit (Micron).
pub const F_HAS_CR_FEAT_BIT: u32 = 1 << 1;
/// `SPINAND_HAS_PROG_PLANE_SELECT_BIT`: program loads carry the plane
/// in the column address.
pub const F_HAS_PROG_PLANE_SELECT_BIT: u32 = 1 << 2;
/// `SPINAND_HAS_READ_PLANE_SELECT_BIT`: cache reads carry the plane
/// in the column address.
pub const F_HAS_READ_PLANE_SELECT_BIT: u32 = 1 << 3;

/// `enum spinand_readid_method`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReadIdMethod {
    /// `READID` with no address or dummy byte.
    Opcode,
    /// `READID` with one address byte (`0`).
    OpcodeAddr,
    /// `READID` with one dummy byte.
    OpcodeDummy,
}

impl ReadIdMethod {
    /// Address and dummy bytes of the `READID` operation.
    fn addr_dummy(self) -> (u8, u8) {
        match self {
            ReadIdMethod::Opcode => (0, 0),
            ReadIdMethod::OpcodeAddr => (1, 0),
            ReadIdMethod::OpcodeDummy => (0, 1),
        }
    }
}

/// `struct nand_memory_organization`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Memorg {
    /// Bits per cell (1 for SLC).
    pub bits_per_cell: u32,
    /// Page size in bytes.
    pub pagesize: u32,
    /// OOB bytes per page.
    pub oobsize: u32,
    /// Pages per eraseblock.
    pub pages_per_eraseblock: u32,
    /// Eraseblocks per LUN.
    pub eraseblocks_per_lun: u32,
    /// Most bad eraseblocks a LUN may have.
    pub max_bad_eraseblocks_per_lun: u32,
    /// Planes per LUN.
    pub planes_per_lun: u32,
    /// LUNs per target.
    pub luns_per_target: u32,
    /// Targets (dies behind one chip select).
    pub ntargets: u32,
}

/// `NAND_MEMORG()`.
#[allow(clippy::too_many_arguments)]
const fn mo(
    bits_per_cell: u32,
    pagesize: u32,
    oobsize: u32,
    pages_per_eraseblock: u32,
    eraseblocks_per_lun: u32,
    max_bad_eraseblocks_per_lun: u32,
    planes_per_lun: u32,
    luns_per_target: u32,
    ntargets: u32,
) -> Memorg {
    Memorg {
        bits_per_cell,
        pagesize,
        oobsize,
        pages_per_eraseblock,
        eraseblocks_per_lun,
        max_bad_eraseblocks_per_lun,
        planes_per_lun,
        luns_per_target,
        ntargets,
    }
}

/// `fls()`: one plus the index of the highest set bit, `0` for `0`.
fn fls(x: u32) -> u32 {
    32 - x.leading_zeros()
}

/// One page address (`struct nand_pos`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NandPos {
    /// Target (die).
    pub target: u32,
    /// LUN in the target.
    pub lun: u32,
    /// Plane of the eraseblock.
    pub plane: u32,
    /// Eraseblock in the LUN.
    pub eraseblock: u32,
    /// Page in the eraseblock.
    pub page: u32,
}

impl Memorg {
    /// `nanddev_eraseblock_size()`.
    pub fn eraseblock_size(&self) -> u32 {
        self.pagesize * self.pages_per_eraseblock
    }

    /// `nanddev_neraseblocks()`.
    pub fn eraseblocks(&self) -> u32 {
        self.eraseblocks_per_lun * self.luns_per_target * self.ntargets
    }

    /// `nanddev_size()`.
    pub fn size(&self) -> u64 {
        self.eraseblocks() as u64 * self.eraseblock_size() as u64
    }

    /// `nanddev_offs_to_pos()` for the page holding byte `offs`.
    pub fn offs_to_pos(&self, offs: u64) -> NandPos {
        self.page_to_pos(offs / self.pagesize as u64)
    }

    /// The position of absolute page `page`.
    pub fn page_to_pos(&self, page: u64) -> NandPos {
        let ppb = self.pages_per_eraseblock as u64;
        let epl = self.eraseblocks_per_lun as u64;
        let lpt = self.luns_per_target as u64;
        let eb = (page / ppb) % epl;
        NandPos {
            page: (page % ppb) as u32,
            eraseblock: eb as u32,
            plane: (eb % self.planes_per_lun.max(1) as u64) as u32,
            lun: ((page / ppb / epl) % lpt) as u32,
            target: (page / ppb / epl / lpt) as u32,
        }
    }

    /// `nanddev_pos_to_row()`: the row address of `pos`, with the
    /// shifts `nanddev_init()` derives.
    pub fn pos_to_row(&self, pos: &NandPos) -> u32 {
        let eb_shift = fls(self.pages_per_eraseblock - 1);
        let lun_shift = fls(self.eraseblocks_per_lun - 1) + eb_shift;
        (pos.lun << lun_shift) | (pos.eraseblock << eb_shift) | pos.page
    }
}

/// `struct nand_ecc_props` of the part's on-die engine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EccReq {
    /// Bitflips corrected per step.
    pub strength: u32,
    /// Data bytes per step.
    pub step_size: u32,
}

/// One `struct mtd_oob_region`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OobRegion {
    /// Offset in the OOB area.
    pub offset: u32,
    /// Length in bytes.
    pub length: u32,
}

/// The part's `mtd_ooblayout_ops`: only the free regions matter here,
/// since the on-die engine places its own parity.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OobLayout {
    /// `w25m02gv_ooblayout`: four 16-byte sections, 6 free bytes each
    /// after the marker.
    W25m02gv,
    /// `w25n01kv_ooblayout` (same free bytes as W25N02KV).
    W25n01kv,
    /// `w25n02kv_ooblayout`: four (eight with 256 OOB bytes) sections
    /// of 14 free bytes.
    W25n02kv,
    /// `w25n08lw_ooblayout`: eight sections of 12 ECC-protected bytes.
    W25n08lw,
    /// `mx35lfxge4ab_ooblayout`: everything after the marker.
    Mx35lfxge4ab,
    /// `gd5fxgq4xa_ooblayout`: four sections, one marker byte.
    Gd5fxgq4xa,
    /// `gd5fxgqx_variant2_ooblayout`: 63 bytes after one marker byte.
    GdVariant2,
    /// `gd5fxgq4xc_oob_256_ops`: 127 bytes after one marker byte.
    Gd5fxgq4xcOob256,
    /// `micron_8_ooblayout`: the first half after the marker.
    Micron8,
    /// `micron_4_ooblayout`: one section per ECC step.
    Micron4,
    /// `tx58cxgxsxraix_ooblayout`: the first half after the marker.
    Tx58cxgxsxraix,
}

impl OobLayout {
    /// The free regions, in section order, for a part with `m` and
    /// ECC step `step`.
    pub fn free(self, m: &Memorg, step: u32) -> Vec<OobRegion> {
        let r = |offset: u32, length: u32| OobRegion { offset, length };
        let oob = m.oobsize;
        match self {
            OobLayout::W25m02gv => (0..4).map(|s| r(16 * s + 2, 6)).collect(),
            OobLayout::W25n01kv | OobLayout::W25n02kv => {
                let n = if oob == 256 { 8 } else { 4 };
                (0..n).map(|s| r(16 * s + 2, 14)).collect()
            }
            OobLayout::W25n08lw => (0..8).map(|s| r(16 * s + 4, 12)).collect(),
            OobLayout::Mx35lfxge4ab => vec![r(2, oob - 2)],
            OobLayout::Gd5fxgq4xa => (0..4)
                .map(|s| if s == 0 { r(1, 7) } else { r(16 * s, 8) })
                .collect(),
            OobLayout::GdVariant2 => vec![r(1, 63)],
            OobLayout::Gd5fxgq4xcOob256 => vec![r(1, 127)],
            OobLayout::Micron8 | OobLayout::Tx58cxgxsxraix => vec![r(2, oob / 2 - 2)],
            OobLayout::Micron4 => (0..m.pagesize / step.max(1))
                .map(|s| if s == 0 { r(2, 6) } else { r(16 * s, 8) })
                .collect(),
        }
    }
}

/// The part's `ecc_get_status` hook.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EccStatus {
    /// `spinand_check_ecc_status()`: bitflips report the strength.
    Generic,
    /// `w25n02kv_ecc_get_status()` / `tx58cxgxsxraix_ecc_get_status()`:
    /// the max-bitflips count sits in the high nibble of feature
    /// register `0x30`.
    MbfFeature,
    /// `macronix_ecc_get_status()`: the count comes from `READ ECCSR`.
    Macronix,
    /// `gd5fxgq4xa_ecc_get_status()`.
    Gd5fxgq4xa,
    /// `gd5fxgq4uexxg_ecc_get_status()`: STATUS2 refines 4 to 7.
    Gd5fxgq4uexxg,
    /// `gd5fxgq5xexxg_ecc_get_status()`: STATUS2 counts 1 to 4.
    Gd5fxgq5xexxg,
    /// `gd5fxgq4ufxxg_ecc_get_status()`: a three-bit field.
    Gd5fxgq4ufxxg,
    /// `gd5fxgm9_ecc_get_status()`: the count comes from `READ ECCSR`.
    Gd5fxgm9,
    /// `micron_8_ecc_get_status()`: a three-bit field.
    Micron8,
}

/// The part's `select_target` hook.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SelectTarget {
    /// One target.
    None,
    /// `w25m02gv_select_target()`: opcode `0xc2` with the die number.
    W25m02gv,
    /// `micron_select_target()`: die number in bit 6 of feature
    /// register `0xd0`.
    Micron,
}

/// `struct spinand_otp_layout`: `npages` OTP pages from
/// `start_page`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OtpLayout {
    /// Number of pages.
    pub npages: u32,
    /// First page.
    pub start_page: u32,
}

/// The vendor's `spinand_user_otp_ops` / `spinand_fact_otp_ops`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OtpOps {
    /// No OTP operations.
    None,
    /// `mt29f2g01abagd_{user,fact}_otp_ops`: one region per area,
    /// locked through `CFG_OTP_STATE`, all-zero lock check.
    Mt29f2g01abagd,
}

/// `user_otp` and `fact_otp` of a part.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpinandOtp {
    /// `SPINAND_USER_OTP_INFO()` layout.
    pub user: OtpLayout,
    /// `SPINAND_FACT_OTP_INFO()` layout.
    pub fact: OtpLayout,
    /// Their operations.
    pub ops: OtpOps,
}

/// A part with no OTP areas.
pub const NO_OTP: SpinandOtp = SpinandOtp {
    user: OtpLayout {
        npages: 0,
        start_page: 0,
    },
    fact: OtpLayout {
        npages: 0,
        start_page: 0,
    },
    ops: OtpOps::None,
};

/// One `struct spinand_info` entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpinandInfo {
    /// Part name.
    pub model: &'static str,
    /// How the part answers `READID`.
    pub method: ReadIdMethod,
    /// Device ID bytes after the manufacturer byte.
    pub devid: &'static [u8],
    /// Geometry.
    pub memorg: Memorg,
    /// On-die ECC.
    pub eccreq: EccReq,
    /// OOB layout.
    pub layout: OobLayout,
    /// ECC status decoding.
    pub status: EccStatus,
    /// `F_*` flags.
    pub flags: u32,
    /// Die selection.
    pub select_target: SelectTarget,
    /// Column address bytes of the single-line fast cache read (2, or
    /// 3 for the `_3A` variants GigaDevice's "F" parts use).
    pub read_addr_nbytes: u8,
    /// OTP areas.
    pub otp: SpinandOtp,
}

/// `SPINAND_INFO()` with one target, two-byte cache-read columns.
#[allow(clippy::too_many_arguments)]
const fn info(
    model: &'static str,
    method: ReadIdMethod,
    devid: &'static [u8],
    memorg: Memorg,
    strength: u32,
    layout: OobLayout,
    status: EccStatus,
    flags: u32,
) -> SpinandInfo {
    SpinandInfo {
        model,
        method,
        devid,
        memorg,
        eccreq: EccReq {
            strength,
            step_size: 512,
        },
        layout,
        status,
        flags,
        select_target: SelectTarget::None,
        read_addr_nbytes: 2,
        otp: NO_OTP,
    }
}

use EccStatus as S;
use OobLayout as L;
use ReadIdMethod::{Opcode, OpcodeAddr, OpcodeDummy};

const QE: u32 = F_HAS_QE_BIT;
const PP: u32 = F_HAS_PROG_PLANE_SELECT_BIT;
const RP: u32 = F_HAS_READ_PLANE_SELECT_BIT;
const CR: u32 = F_HAS_CR_FEAT_BIT;

/// `winbond_spinand_table`, without the parts that need
/// `configure_chip` or octal I/O.
#[rustfmt::skip]
pub static WINBOND: &[SpinandInfo] = &[
    info("W25N512GW", OpcodeDummy, &[0xba, 0x20], mo(1, 2048, 64, 64, 512, 10, 1, 1, 1), 1, L::W25m02gv, S::Generic, 0),
    info("W25N01GV", OpcodeDummy, &[0xaa, 0x21], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 1, L::W25m02gv, S::Generic, 0),
    info("W25N01GW", OpcodeDummy, &[0xba, 0x21], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 1, L::W25m02gv, S::Generic, 0),
    info("W25N01KV", OpcodeDummy, &[0xae, 0x21], mo(1, 2048, 96, 64, 1024, 20, 1, 1, 1), 4, L::W25n01kv, S::MbfFeature, 0),
    SpinandInfo {
        select_target: SelectTarget::W25m02gv,
        ..info("W25M02GV", OpcodeDummy, &[0xab, 0x21], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 2), 1, L::W25m02gv, S::Generic, 0)
    },
    info("W25N02KV", OpcodeDummy, &[0xaa, 0x22], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::W25n02kv, S::MbfFeature, 0),
    info("W25N02KW", OpcodeDummy, &[0xba, 0x22], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::W25n02kv, S::MbfFeature, 0),
    info("W25N04KV", OpcodeDummy, &[0xaa, 0x23], mo(1, 2048, 128, 64, 4096, 40, 2, 1, 1), 8, L::W25n02kv, S::MbfFeature, 0),
    info("W25N04KW", OpcodeDummy, &[0xba, 0x23], mo(1, 2048, 128, 64, 4096, 40, 1, 1, 1), 8, L::W25n02kv, S::MbfFeature, 0),
    info("W25N04LW", OpcodeDummy, &[0xb2, 0x23], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::W25n02kv, S::MbfFeature, 0),
    info("W25N08LW", OpcodeDummy, &[0xb3, 0x24], mo(1, 4096, 256, 64, 2048, 40, 1, 2, 1), 8, L::W25n08lw, S::MbfFeature, 0),
];

/// `macronix_spinand_table`.
#[rustfmt::skip]
pub static MACRONIX: &[SpinandInfo] = &[
    info("MX35LF1GE4AB", OpcodeDummy, &[0x12], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 4, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35LF2GE4AB", OpcodeDummy, &[0x22], mo(1, 2048, 64, 64, 2048, 40, 2, 1, 1), 4, L::Mx35lfxge4ab, S::Generic, QE | PP | RP),
    info("MX35LF2GE4AD", OpcodeDummy, &[0x26, 0x03], mo(1, 2048, 64, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35LF4GE4AD", OpcodeDummy, &[0x37, 0x03], mo(1, 4096, 128, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35LF1G24AD", OpcodeDummy, &[0x14, 0x03], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Generic, QE),
    info("MX35LF2G24AD", OpcodeDummy, &[0x24, 0x03], mo(1, 2048, 128, 64, 2048, 40, 2, 1, 1), 8, L::Mx35lfxge4ab, S::Generic, QE | PP),
    info("MX35LF2G24AD-Z4I8", OpcodeDummy, &[0x64, 0x03], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Generic, QE),
    info("MX35LF4G24AD", OpcodeDummy, &[0x35, 0x03], mo(1, 4096, 256, 64, 2048, 40, 2, 1, 1), 8, L::Mx35lfxge4ab, S::Generic, QE | PP),
    info("MX35LF4G24AD-Z4I8", OpcodeDummy, &[0x75, 0x03], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Generic, QE),
    info("MX31LF1GE4BC", OpcodeDummy, &[0x1e], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX31UF1GE4BC", OpcodeDummy, &[0x9e], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35LF2G14AC", OpcodeDummy, &[0x20], mo(1, 2048, 64, 64, 2048, 40, 2, 1, 1), 4, L::Mx35lfxge4ab, S::Macronix, QE | PP | RP),
    info("MX35UF4G24AD", OpcodeDummy, &[0xb5, 0x03], mo(1, 4096, 256, 64, 2048, 40, 2, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE | PP),
    info("MX35UF4G24AD-Z4I8", OpcodeDummy, &[0xf5, 0x03], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF4GE4AD", OpcodeDummy, &[0xb7, 0x03], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF2G14AC", OpcodeDummy, &[0xa0], mo(1, 2048, 64, 64, 2048, 40, 2, 1, 1), 4, L::Mx35lfxge4ab, S::Macronix, QE | PP | RP),
    info("MX35UF2G24AD", OpcodeDummy, &[0xa4, 0x03], mo(1, 2048, 128, 64, 2048, 40, 2, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE | PP),
    info("MX35UF2G24AD-Z4I8", OpcodeDummy, &[0xe4, 0x03], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF2GE4AD", OpcodeDummy, &[0xa6, 0x03], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF2GE4AC", OpcodeDummy, &[0xa2, 0x01], mo(1, 2048, 64, 64, 2048, 40, 1, 1, 1), 4, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF1G14AC", OpcodeDummy, &[0x90], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 4, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF1G24AD", OpcodeDummy, &[0x94, 0x03], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF1GE4AD", OpcodeDummy, &[0x96, 0x03], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX35UF1GE4AC", OpcodeDummy, &[0x92, 0x01], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 4, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX31LF2GE4BC", OpcodeDummy, &[0x2e], mo(1, 2048, 64, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
    info("MX3UF2GE4BC", OpcodeDummy, &[0xae], mo(1, 2048, 64, 64, 2048, 40, 1, 1, 1), 8, L::Mx35lfxge4ab, S::Macronix, QE),
];

/// A GigaDevice "F" part: the fast cache read takes a 3-byte address.
const fn gd_f(i: SpinandInfo) -> SpinandInfo {
    SpinandInfo {
        read_addr_nbytes: 3,
        ..i
    }
}

/// `gigadevice_spinand_table`.
#[rustfmt::skip]
pub static GIGADEVICE: &[SpinandInfo] = &[
    info("GD5F1GQ4xA", OpcodeAddr, &[0xf1], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 8, L::Gd5fxgq4xa, S::Gd5fxgq4xa, QE),
    info("GD5F2GQ4xA", OpcodeAddr, &[0xf2], mo(1, 2048, 64, 64, 2048, 40, 1, 1, 1), 8, L::Gd5fxgq4xa, S::Gd5fxgq4xa, QE),
    info("GD5F4GQ4xA", OpcodeAddr, &[0xf4], mo(1, 2048, 64, 64, 4096, 80, 1, 1, 1), 8, L::Gd5fxgq4xa, S::Gd5fxgq4xa, QE),
    gd_f(info("GD5F4GQ4RC", Opcode, &[0xa4, 0x68], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Gd5fxgq4xcOob256, S::Gd5fxgq4ufxxg, QE)),
    gd_f(info("GD5F4GQ4UC", Opcode, &[0xb4, 0x68], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Gd5fxgq4xcOob256, S::Gd5fxgq4ufxxg, QE)),
    info("GD5F1GQ4UExxG", OpcodeAddr, &[0xd1], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F1GQ4RExxG", OpcodeAddr, &[0xc1], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F2GQ4UExxG", OpcodeAddr, &[0xd2], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F2GQ4RExxG", OpcodeAddr, &[0xc2], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    gd_f(info("GD5F1GQ4UFxxG", Opcode, &[0xb1, 0x48], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4ufxxg, QE)),
    info("GD5F1GQ5UExxG", OpcodeDummy, &[0x51], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 4, L::GdVariant2, S::Gd5fxgq5xexxg, QE),
    info("GD5F1GQ5RExxG", OpcodeDummy, &[0x41], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 4, L::GdVariant2, S::Gd5fxgq5xexxg, QE),
    info("GD5F2GQ5UExxG", OpcodeDummy, &[0x52], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 4, L::GdVariant2, S::Gd5fxgq5xexxg, QE),
    info("GD5F2GQ5RExxG", OpcodeDummy, &[0x42], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 4, L::GdVariant2, S::Gd5fxgq5xexxg, QE),
    info("GD5F4GQ6UExxG", OpcodeDummy, &[0x55], mo(1, 2048, 128, 64, 2048, 40, 1, 2, 1), 4, L::GdVariant2, S::Gd5fxgq5xexxg, QE),
    info("GD5F4GQ6RExxG", OpcodeDummy, &[0x45], mo(1, 2048, 128, 64, 2048, 40, 1, 2, 1), 4, L::GdVariant2, S::Gd5fxgq5xexxg, QE),
    info("GD5F1GM7UExxG", OpcodeDummy, &[0x91], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F1GM7RExxG", OpcodeDummy, &[0x81], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F2GM7UExxG", OpcodeDummy, &[0x92], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F2GM7RExxG", OpcodeDummy, &[0x82], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F4GM8UExxG", OpcodeDummy, &[0x95], mo(1, 2048, 128, 64, 4096, 80, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F4GM8RExxG", OpcodeDummy, &[0x85], mo(1, 2048, 128, 64, 4096, 80, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F2GQ5xExxH", OpcodeDummy, &[0x22], mo(1, 2048, 64, 64, 2048, 40, 1, 1, 1), 4, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F1GQ5RExxH", OpcodeDummy, &[0x21], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 4, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F1GQ4RExxH", OpcodeDummy, &[0xc9], mo(1, 2048, 64, 64, 1024, 20, 1, 1, 1), 4, L::GdVariant2, S::Gd5fxgq4uexxg, QE),
    info("GD5F1GM9UExxG", OpcodeDummy, &[0x91, 0x01], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgm9, QE),
    info("GD5F1GM9RExxG", OpcodeDummy, &[0x81, 0x01], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::GdVariant2, S::Gd5fxgm9, QE),
];

/// A Micron part with two dies selected through feature `0xd0`.
const fn micron_2die(i: SpinandInfo) -> SpinandInfo {
    SpinandInfo {
        select_target: SelectTarget::Micron,
        ..i
    }
}

/// MT29F2G01ABAGD: `SPINAND_USER_OTP_INFO(12, 2, ...)` and
/// `SPINAND_FACT_OTP_INFO(2, 0, ...)`.
const fn micron_otp(i: SpinandInfo) -> SpinandInfo {
    SpinandInfo {
        otp: SpinandOtp {
            user: OtpLayout {
                npages: 12,
                start_page: 2,
            },
            fact: OtpLayout {
                npages: 2,
                start_page: 0,
            },
            ops: OtpOps::Mt29f2g01abagd,
        },
        ..i
    }
}

/// `micron_spinand_table`.
#[rustfmt::skip]
pub static MICRON: &[SpinandInfo] = &[
    micron_otp(info("MT29F2G01ABAGD", OpcodeDummy, &[0x24], mo(1, 2048, 128, 64, 2048, 40, 2, 1, 1), 8, L::Micron8, S::Micron8, 0)),
    info("MT29F2G01ABBGD", OpcodeDummy, &[0x25], mo(1, 2048, 128, 64, 2048, 40, 2, 1, 1), 8, L::Micron8, S::Micron8, 0),
    info("MT29F1G01ABAFD", OpcodeDummy, &[0x14], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Micron8, S::Micron8, 0),
    info("MT29F1G01ABAFD", OpcodeDummy, &[0x15], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Micron8, S::Micron8, 0),
    micron_2die(info("MT29F4G01ADAGD", OpcodeDummy, &[0x36], mo(1, 2048, 128, 64, 2048, 80, 2, 1, 2), 8, L::Micron8, S::Micron8, 0)),
    info("MT29F4G01ABAFD", OpcodeDummy, &[0x34], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Micron8, S::Micron8, CR),
    info("MT29F4G01ABBFD", OpcodeDummy, &[0x35], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Micron8, S::Micron8, CR),
    micron_2die(info("MT29F8G01ADAFD", OpcodeDummy, &[0x46], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 2), 8, L::Micron8, S::Micron8, CR)),
    micron_2die(info("MT29F8G01ADBFD", OpcodeDummy, &[0x47], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 2), 8, L::Micron8, S::Micron8, CR)),
    info("MT29F2G01AAAED", OpcodeDummy, &[0x9f], mo(1, 2048, 64, 64, 2048, 80, 2, 1, 1), 4, L::Micron4, S::Generic, 0),
];

/// `toshiba_spinand_table`.
#[rustfmt::skip]
pub static TOSHIBA: &[SpinandInfo] = &[
    info("TC58CVG0S3HRAIG", OpcodeDummy, &[0xc2], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, 0),
    info("TC58CVG1S3HRAIG", OpcodeDummy, &[0xcb], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, 0),
    info("TC58CVG2S0HRAIG", OpcodeDummy, &[0xcd], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, 0),
    info("TC58CYG0S3HRAIG", OpcodeDummy, &[0xb2], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, 0),
    info("TC58CYG1S3HRAIG", OpcodeDummy, &[0xbb], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, 0),
    info("TC58CYG2S0HRAIG", OpcodeDummy, &[0xbd], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, 0),
    info("TC58CVG0S3HRAIJ", OpcodeDummy, &[0xe2], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TC58CVG1S3HRAIJ", OpcodeDummy, &[0xeb], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TC58CVG2S0HRAIJ", OpcodeDummy, &[0xed], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TH58CVG3S0HRAIJ", OpcodeDummy, &[0xe4], mo(1, 4096, 256, 64, 4096, 80, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TC58CYG0S3HRAIJ", OpcodeDummy, &[0xd2], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TC58CYG1S3HRAIJ", OpcodeDummy, &[0xdb], mo(1, 2048, 128, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TC58CYG2S0HRAIJ", OpcodeDummy, &[0xdd], mo(1, 4096, 256, 64, 2048, 40, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TH58CYG3S0HRAIJ", OpcodeDummy, &[0xd4], mo(1, 4096, 256, 64, 4096, 80, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TC58NYG0S3HBAI4", OpcodeDummy, &[0xa1], mo(1, 2048, 128, 64, 1024, 20, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, 0),
    info("TH58NYG2S3HBAI4", OpcodeDummy, &[0xac], mo(1, 2048, 128, 64, 4096, 80, 1, 2, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
    info("TH58NYG3S0HBAI6", OpcodeDummy, &[0xa3], mo(1, 4096, 256, 64, 4096, 80, 1, 1, 1), 8, L::Tx58cxgxsxraix, S::MbfFeature, QE),
];

/// `struct spinand_manufacturer`.
#[derive(Debug)]
pub struct Manufacturer {
    /// JEDEC manufacturer ID (the first ID byte).
    pub id: u8,
    /// Name.
    pub name: &'static str,
    /// Part table.
    pub chips: &'static [SpinandInfo],
}

/// `SPINAND_MFR_WINBOND`.
pub const MFR_WINBOND: u8 = 0xef;
/// `SPINAND_MFR_MACRONIX`.
pub const MFR_MACRONIX: u8 = 0xc2;
/// `SPINAND_MFR_GIGADEVICE`.
pub const MFR_GIGADEVICE: u8 = 0xc8;
/// `SPINAND_MFR_MICRON`.
pub const MFR_MICRON: u8 = 0x2c;
/// `SPINAND_MFR_TOSHIBA`.
pub const MFR_TOSHIBA: u8 = 0x98;

/// `spinand_manufacturers[]`, in Linux's order.
pub static MANUFACTURERS: &[Manufacturer] = &[
    Manufacturer {
        id: MFR_GIGADEVICE,
        name: "GigaDevice",
        chips: GIGADEVICE,
    },
    Manufacturer {
        id: MFR_MACRONIX,
        name: "Macronix",
        chips: MACRONIX,
    },
    Manufacturer {
        id: MFR_MICRON,
        name: "Micron",
        chips: MICRON,
    },
    Manufacturer {
        id: MFR_TOSHIBA,
        name: "Toshiba",
        chips: TOSHIBA,
    },
    Manufacturer {
        id: MFR_WINBOND,
        name: "Winbond",
        chips: WINBOND,
    },
];

/// `spinand_manufacturer_match()` + `spinand_match_and_init()`: the
/// manufacturer and part whose ID `id` read with `method` matches.
pub fn match_id(
    id: &[u8; SPINAND_MAX_ID_LEN],
    method: ReadIdMethod,
) -> Option<(&'static Manufacturer, &'static SpinandInfo)> {
    MANUFACTURERS
        .iter()
        .filter(|m| m.id == id[0])
        .find_map(|m| {
            m.chips
                .iter()
                .find(|c| c.method == method && id[1..].starts_with(c.devid))
                .map(|c| (m, c))
        })
}

// ── Operations ──────────────────────────────────────────────────────

fn exec(mem: &mut dyn SpiMem, mut op: SpiMemOp<'_>) -> Result<(), MtdError> {
    mem.exec_op(&mut op)
}

/// `spinand_read_reg_op()`.
fn get_feature(mem: &mut dyn SpiMem, reg: u8) -> Result<u8, MtdError> {
    let mut v = [0u8; 1];
    exec(
        mem,
        SpiMemOp::cmd(op::GET_FEATURE)
            .with_addr(1, reg as u64)
            .data_in(&mut v),
    )?;
    Ok(v[0])
}

/// `spinand_write_reg_op()`.
fn set_feature(mem: &mut dyn SpiMem, reg: u8, val: u8) -> Result<(), MtdError> {
    let v = [val];
    exec(
        mem,
        SpiMemOp::cmd(op::SET_FEATURE)
            .with_addr(1, reg as u64)
            .data_out(&v),
    )
}

/// `spinand_wait()`: poll the status register until the chip is
/// idle and return the last status read.
fn wait(mem: &mut dyn SpiMem) -> Result<u8, MtdError> {
    let deadline = narf_time::Deadline::after_us(WAITRDY_TIMEOUT_US);
    loop {
        let timed_out = deadline.expired();
        let status = get_feature(mem, REG_STATUS)?;
        if status & STATUS_BUSY == 0 {
            return Ok(status);
        }
        if timed_out {
            narf_console::klog!("spi-nand: operation timed out");
            return Err(MtdError::Io);
        }
        core::hint::spin_loop();
    }
}

/// `spinand_reset_op()` and the wait after it.
fn reset(mem: &mut dyn SpiMem) -> Result<(), MtdError> {
    exec(mem, SpiMemOp::cmd(op::RESET))?;
    wait(mem).map(|_| ())
}

/// `spinand_read_id_op()`.
fn read_id(
    mem: &mut dyn SpiMem,
    method: ReadIdMethod,
    id: &mut [u8; SPINAND_MAX_ID_LEN],
) -> Result<(), MtdError> {
    let (naddr, ndummy) = method.addr_dummy();
    exec(
        mem,
        SpiMemOp::cmd(op::READID)
            .with_addr(naddr, 0)
            .with_dummy(ndummy)
            .data_in(id),
    )
}

/// `READ ECCSR` (`macronix_get_eccsr()`, `gd5fxgm9_get_eccsr()`):
/// bitflips in the last page read.
fn read_eccsr(mem: &mut dyn SpiMem) -> Result<u8, MtdError> {
    let mut v = [0u8; 1];
    exec(
        mem,
        SpiMemOp::cmd(op::READ_ECCSR).with_dummy(1).data_in(&mut v),
    )?;
    Ok(v[0] & 0x0f)
}

/// Run `n`-byte chunks of a data operation as the controller allows
/// (`spi_mem_dirmap_read()` / `_write()` splitting a transfer).
fn chunk_len(mem: &dyn SpiMem, header: usize, left: usize) -> Result<usize, MtdError> {
    let n = mem.max_data_len(header).ok_or(MtdError::Invalid)?.min(left);
    if n == 0 {
        return Err(MtdError::Invalid);
    }
    Ok(n)
}

/// What the ECC engine says about one page read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageEcc {
    /// Readable, with this many bitflips corrected (the most in any
    /// step, as far as the part can tell).
    Bitflips(u32),
    /// `-EBADMSG`: not correctable.
    Uncorrectable,
}

/// `spinand_check_ecc_status()` and the vendor `ecc_get_status` hooks.
fn ecc_status(
    mem: &mut dyn SpiMem,
    kind: EccStatus,
    strength: u32,
    status: u8,
) -> Result<PageEcc, MtdError> {
    use PageEcc::{Bitflips, Uncorrectable};
    // The vendor hooks fall back on the strength when the refined
    // count can't be read or makes no sense (WARN_ON in Linux).
    let sane = |n: u32| if n == 0 || n > strength { strength } else { n };
    let ecc = status & STATUS_ECC_MASK;
    match kind {
        EccStatus::Generic => match ecc {
            STATUS_ECC_NO_BITFLIPS => Ok(Bitflips(0)),
            // No way to know the count: report the maximum.
            STATUS_ECC_HAS_BITFLIPS => Ok(Bitflips(strength)),
            STATUS_ECC_UNCOR_ERROR => Ok(Uncorrectable),
            _ => Err(MtdError::Invalid),
        },
        EccStatus::MbfFeature => match ecc {
            STATUS_ECC_NO_BITFLIPS => Ok(Bitflips(0)),
            STATUS_ECC_UNCOR_ERROR => Ok(Uncorrectable),
            _ => Ok(Bitflips(match get_feature(mem, REG_MBF) {
                Ok(v) => sane((v >> 4) as u32),
                Err(_) => strength,
            })),
        },
        EccStatus::Macronix => match ecc {
            STATUS_ECC_NO_BITFLIPS => Ok(Bitflips(0)),
            STATUS_ECC_UNCOR_ERROR => Ok(Uncorrectable),
            STATUS_ECC_HAS_BITFLIPS => Ok(Bitflips(match read_eccsr(mem) {
                Ok(v) => sane(v as u32),
                Err(_) => strength,
            })),
            _ => Err(MtdError::Invalid),
        },
        EccStatus::Gd5fxgq4xa => match ecc {
            STATUS_ECC_NO_BITFLIPS => Ok(Bitflips(0)),
            // 1 to 7 bitflips: report the maximum.
            STATUS_ECC_HAS_BITFLIPS => Ok(Bitflips(7)),
            STATUS_ECC_VENDOR => Ok(Bitflips(8)),
            _ => Ok(Uncorrectable),
        },
        EccStatus::Gd5fxgq4uexxg => match ecc {
            STATUS_ECC_NO_BITFLIPS => Ok(Bitflips(0)),
            STATUS_ECC_HAS_BITFLIPS => {
                // Bits ECCS1, ECCS0, ECCSE1, ECCSE0: 4 to 7.
                let status2 = get_feature(mem, GD_REG_STATUS2)?;
                Ok(Bitflips(
                    ((ecc >> 2) | ((status2 & STATUS_ECC_MASK) >> 4)) as u32,
                ))
            }
            STATUS_ECC_VENDOR => Ok(Bitflips(8)),
            _ => Ok(Uncorrectable),
        },
        EccStatus::Gd5fxgq5xexxg => match ecc {
            STATUS_ECC_NO_BITFLIPS => Ok(Bitflips(0)),
            STATUS_ECC_HAS_BITFLIPS => {
                let status2 = get_feature(mem, GD_REG_STATUS2)?;
                Ok(Bitflips(((status2 & STATUS_ECC_MASK) >> 4) as u32 + 1))
            }
            STATUS_ECC_UNCOR_ERROR => Ok(Uncorrectable),
            _ => Err(MtdError::Invalid),
        },
        EccStatus::Gd5fxgq4ufxxg => match status & STATUS_ECC_MASK3 {
            0x00 => Ok(Bitflips(0)),
            0x10 => Ok(Bitflips(3)),
            0x70 => Ok(Uncorrectable),
            // (2 << 4) through (6 << 4): 4 to 8 corrected.
            v => Ok(Bitflips((v >> 4) as u32 + 2)),
        },
        EccStatus::Gd5fxgm9 => match ecc {
            STATUS_ECC_NO_BITFLIPS => Ok(Bitflips(0)),
            STATUS_ECC_HAS_BITFLIPS => Ok(Bitflips(match read_eccsr(mem) {
                Ok(v) => sane(v as u32),
                Err(_) => strength,
            })),
            STATUS_ECC_VENDOR => Ok(Bitflips(8)),
            _ => Ok(Uncorrectable),
        },
        EccStatus::Micron8 => match status & STATUS_ECC_MASK3 {
            0x00 => Ok(Bitflips(0)),
            0x20 => Ok(Uncorrectable),
            0x10 => Ok(Bitflips(3)),
            0x30 => Ok(Bitflips(6)),
            0x50 => Ok(Bitflips(8)),
            _ => Err(MtdError::Invalid),
        },
    }
}

/// The bad-block marker: two bytes at the start of the first page's
/// OOB (`spinand_isbad()` / `spinand_markbad()`).
const BBM_LEN: usize = 2;

/// One in-memory bad block table entry (`enum nand_bbt_block_status`
/// without `UNKNOWN`, which is `None`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BbtEntry {
    /// Good block.
    Good,
    /// Marked bad at run time.
    Worn,
    /// Reserved for an on-flash table.
    Reserved,
    /// Bad from the factory.
    FactoryBad,
}

struct ChipState {
    mem: Box<dyn SpiMem>,
    /// `spinand->cfg_cache`, one per target.
    cfg: Vec<u8>,
    /// `spinand->cur_target`; `u32::MAX` before the first select.
    cur_target: u32,
    /// `spinand->databuf`: one page followed by its OOB (`oobbuf`).
    buf: Vec<u8>,
    /// `nanddev_bbt`, filled on first look at each block.
    bbt: Vec<Option<BbtEntry>>,
}

/// Spin lock around the chip (the `spinand->lock` mutex), with
/// interrupts left on since programs and erases poll for
/// milliseconds.
struct ChipLock {
    busy: AtomicBool,
    state: UnsafeCell<ChipState>,
}

// SAFETY: `state` is only reached through `ChipGuard`, which `busy`
// makes exclusive, and `ChipState` is `Send`.
unsafe impl Sync for ChipLock {}

struct ChipGuard<'a>(&'a ChipLock);

impl ChipLock {
    fn lock(&self) -> ChipGuard<'_> {
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        ChipGuard(self)
    }
}

impl core::ops::Deref for ChipGuard<'_> {
    type Target = ChipState;
    fn deref(&self) -> &ChipState {
        // SAFETY: the guard holds `busy`, so no `&mut` exists.
        unsafe { &*self.0.state.get() }
    }
}

impl core::ops::DerefMut for ChipGuard<'_> {
    fn deref_mut(&mut self) -> &mut ChipState {
        // SAFETY: the guard holds `busy`, so this is the only
        // reference to `state` while it lives.
        unsafe { &mut *self.0.state.get() }
    }
}

impl Drop for ChipGuard<'_> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

impl core::fmt::Debug for ChipLock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChipLock")
            .field("busy", &self.busy.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ChipState {
    /// `spinand_select_target()`.
    fn select_target(&mut self, info: &SpinandInfo, target: u32) -> Result<(), MtdError> {
        if target >= info.memorg.ntargets {
            return Err(MtdError::Invalid);
        }
        if self.cur_target == target {
            return Ok(());
        }
        match info.select_target {
            SelectTarget::None => {}
            SelectTarget::W25m02gv => {
                let v = [target as u8];
                exec(
                    &mut *self.mem,
                    SpiMemOp::cmd(op::WINBOND_SELECT_TARGET).data_out(&v),
                )?;
            }
            SelectTarget::Micron => {
                if target > 1 {
                    return Err(MtdError::Invalid);
                }
                set_feature(&mut *self.mem, MICRON_DIE_SELECT_REG, (target as u8) << 6)?;
            }
        }
        self.cur_target = target;
        Ok(())
    }

    /// `spinand_upd_cfg()` on the current target, through the cache.
    fn upd_cfg(&mut self, mask: u8, val: u8) -> Result<(), MtdError> {
        let t = self.cur_target as usize;
        let old = self.cfg[t];
        let new = (old & !mask) | val;
        if new == old {
            return Ok(());
        }
        set_feature(&mut *self.mem, REG_CFG, new)?;
        self.cfg[t] = new;
        Ok(())
    }
}

/// A SPI NAND chip as an MTD master (`struct spinand_device`).
#[derive(Debug)]
pub struct SpiNand {
    chip: ChipLock,
    id: [u8; SPINAND_MAX_ID_LEN],
    manufacturer: &'static Manufacturer,
    info: &'static SpinandInfo,
    free: Vec<OobRegion>,
    oobavail: u32,
}

impl SpiNand {
    /// The ID bytes read at probe.
    pub fn id(&self) -> &[u8] {
        &self.id[..1 + self.info.devid.len()]
    }

    /// The manufacturer.
    pub fn manufacturer(&self) -> &'static Manufacturer {
        self.manufacturer
    }

    /// The matched part.
    pub fn info(&self) -> &'static SpinandInfo {
        self.info
    }

    /// The free OOB regions [`OobMode::Auto`] uses.
    pub fn free_regions(&self) -> &[OobRegion] {
        &self.free
    }

    /// The bad block table entry of the block at `ofs`, `None` while
    /// it has not been looked at.
    pub fn bbt_entry(&self, ofs: u64) -> Option<BbtEntry> {
        let g = self.chip.lock();
        let block = (ofs / self.memorg().eraseblock_size() as u64) as usize;
        g.bbt.get(block).copied().flatten()
    }

    fn memorg(&self) -> &Memorg {
        &self.info.memorg
    }

    /// The configuration register cache of `target`.
    pub fn cfg(&self, target: u32) -> Option<u8> {
        self.chip.lock().cfg.get(target as usize).copied()
    }

    /// Column of `pos` with the plane select bit when the part takes
    /// one for this kind of access.
    fn column(&self, pos: &NandPos, col: u32, flag: u32) -> u32 {
        if self.info.flags & flag != 0 {
            col | pos.plane << fls(self.memorg().pagesize)
        } else {
            col
        }
    }

    /// `spinand_read_page()`: load the page at `pos` into the chip's
    /// cache with the on-die engine on unless `raw`, then read the
    /// page and its OOB (just the OOB without `with_data`) into the
    /// data buffer and decode the ECC verdict.
    fn read_page(
        &self,
        st: &mut ChipState,
        pos: NandPos,
        with_data: bool,
        raw: bool,
    ) -> Result<PageEcc, MtdError> {
        let ps = self.memorg().pagesize as usize;
        st.select_target(self.info, pos.target)?;
        st.upd_cfg(CFG_ECC_ENABLE, if raw { 0 } else { CFG_ECC_ENABLE })?;
        let row = self.memorg().pos_to_row(&pos);
        exec(
            &mut *st.mem,
            SpiMemOp::cmd(op::PAGE_READ).with_addr(3, row as u64),
        )?;
        let status = wait(&mut *st.mem)?;
        // spinand_read_from_cache_op()
        let start = if with_data { 0 } else { ps };
        let naddr = self.info.read_addr_nbytes;
        let header = 1 + naddr as usize + 1;
        let mut column = self.column(&pos, start as u32, F_HAS_READ_PLANE_SELECT_BIT);
        let ChipState { mem, buf, .. } = st;
        let mut done = start;
        while done < buf.len() {
            let n = chunk_len(&**mem, header, buf.len() - done)?;
            exec(
                &mut **mem,
                SpiMemOp::cmd(op::READ_FROM_CACHE_FAST)
                    .with_addr(naddr, column as u64)
                    .with_dummy(1)
                    .data_in(&mut buf[done..done + n]),
            )?;
            done += n;
            column += n as u32;
        }
        if raw {
            return Ok(PageEcc::Bitflips(0));
        }
        ecc_status(
            &mut **mem,
            self.info.status,
            self.info.eccreq.strength,
            status,
        )
    }

    /// `spinand_write_page()`: program the data buffer (page and OOB)
    /// into `pos` with the on-die engine on unless `raw`.
    fn write_page(&self, st: &mut ChipState, pos: NandPos, raw: bool) -> Result<(), MtdError> {
        st.select_target(self.info, pos.target)?;
        st.upd_cfg(CFG_ECC_ENABLE, if raw { 0 } else { CFG_ECC_ENABLE })?;
        let ChipState { mem, buf, .. } = st;
        exec(&mut **mem, SpiMemOp::cmd(op::WR_EN))?;
        // spinand_write_to_cache_op(): the whole page and OOB from
        // column 0. The first load resets the cache; any further
        // chunk must not.
        let mut column = self.column(&pos, 0, F_HAS_PROG_PLANE_SELECT_BIT);
        let header = 1 + 2;
        let mut done = 0usize;
        while done < buf.len() {
            let n = chunk_len(&**mem, header, buf.len() - done)?;
            let opcode = if done == 0 {
                op::PROG_LOAD
            } else {
                op::PROG_LOAD_RANDOM
            };
            exec(
                &mut **mem,
                SpiMemOp::cmd(opcode)
                    .with_addr(2, column as u64)
                    .data_out(&buf[done..done + n]),
            )?;
            done += n;
            column += n as u32;
        }
        let row = self.memorg().pos_to_row(&pos);
        exec(
            &mut **mem,
            SpiMemOp::cmd(op::PROG_EXEC).with_addr(3, row as u64),
        )?;
        if wait(&mut **mem)? & STATUS_PROG_FAILED != 0 {
            return Err(MtdError::Io);
        }
        Ok(())
    }

    /// `spinand_erase()`.
    fn erase_block(&self, st: &mut ChipState, pos: NandPos) -> Result<(), MtdError> {
        st.select_target(self.info, pos.target)?;
        let mem = &mut *st.mem;
        exec(mem, SpiMemOp::cmd(op::WR_EN))?;
        let row = self.memorg().pos_to_row(&NandPos { page: 0, ..pos });
        exec(mem, SpiMemOp::cmd(op::BLK_ERASE).with_addr(3, row as u64))?;
        if wait(mem)? & STATUS_ERASE_FAILED != 0 {
            return Err(MtdError::Io);
        }
        Ok(())
    }

    // ── OTP: drivers/mtd/nand/spi/otp.c ─────────────────────────────

    /// `spinand_otp_page_size()`: a page and its OOB.
    pub fn otp_page_size(&self) -> usize {
        (self.memorg().pagesize + self.memorg().oobsize) as usize
    }

    /// `spinand_otp_size()`.
    fn otp_size(&self, layout: OtpLayout) -> u64 {
        layout.npages as u64 * self.otp_page_size() as u64
    }

    /// `spinand_user_otp_size()`.
    pub fn user_otp_size(&self) -> u64 {
        self.otp_size(self.info.otp.user)
    }

    /// `spinand_fact_otp_size()`.
    pub fn fact_otp_size(&self) -> u64 {
        self.otp_size(self.info.otp.fact)
    }

    /// `spinand_otp_check_bounds()`: the whole range must be inside
    /// the area (no clipping, unlike SPI NOR).
    fn otp_check_bounds(&self, ofs: u64, len: usize, layout: OtpLayout) -> Result<(), MtdError> {
        match ofs.checked_add(len as u64) {
            Some(end) if end <= self.otp_size(layout) => Ok(()),
            _ => Err(MtdError::Invalid),
        }
    }

    /// The OTP page `page` of the area, as `spinand_otp_rw()` builds
    /// `req.pos`: target 0, block 0.
    fn otp_pos(page: u64, layout: OtpLayout) -> NandPos {
        NandPos {
            page: (page + layout.start_page as u64) as u32,
            ..NandPos::default()
        }
    }

    /// `spinand_otp_rw()`'s frame: OTP mode on around `f`, and off
    /// again even when `f` failed.
    fn with_otp_mode<T>(
        &self,
        st: &mut ChipState,
        f: impl FnOnce(&Self, &mut ChipState) -> Result<T, MtdError>,
    ) -> Result<T, MtdError> {
        st.select_target(self.info, 0)?;
        st.upd_cfg(CFG_OTP_ENABLE, CFG_OTP_ENABLE)?;
        let res = f(self, st);
        if st.upd_cfg(CFG_OTP_ENABLE, 0).is_err() {
            narf_console::klog!("spi-nand: Can not disable OTP mode");
            return Err(MtdError::Io);
        }
        res
    }

    /// `spinand_otp_rw()` for a read: raw page reads from the area's
    /// first page on.
    fn otp_read(
        &self,
        st: &mut ChipState,
        ofs: u64,
        buf: &mut [u8],
        layout: OtpLayout,
    ) -> Result<usize, MtdError> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.otp_check_bounds(ofs, buf.len(), layout)?;
        let ops = self.otp_page_size();
        self.with_otp_mode(st, |this, st| {
            let mut page = ofs / ops as u64;
            let mut dataoffs = (ofs % ops as u64) as usize;
            let mut done = 0;
            while done < buf.len() {
                let n = (ops - dataoffs).min(buf.len() - done);
                this.read_page(st, Self::otp_pos(page, layout), true, true)?;
                buf[done..done + n].copy_from_slice(&st.buf[dataoffs..dataoffs + n]);
                done += n;
                dataoffs = 0;
                page += 1;
            }
            Ok(done)
        })
    }

    /// `spinand_otp_rw()` for a write: raw page programs, the rest of
    /// each page and its OOB left at `0xff`.
    fn otp_write(
        &self,
        st: &mut ChipState,
        ofs: u64,
        buf: &[u8],
        layout: OtpLayout,
    ) -> Result<usize, MtdError> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.otp_check_bounds(ofs, buf.len(), layout)?;
        let ops = self.otp_page_size();
        self.with_otp_mode(st, |this, st| {
            let mut page = ofs / ops as u64;
            let mut dataoffs = (ofs % ops as u64) as usize;
            let mut done = 0;
            while done < buf.len() {
                let n = (ops - dataoffs).min(buf.len() - done);
                st.buf.fill(0xff);
                st.buf[dataoffs..dataoffs + n].copy_from_slice(&buf[done..done + n]);
                this.write_page(st, Self::otp_pos(page, layout), true)?;
                done += n;
                dataoffs = 0;
                page += 1;
            }
            Ok(done)
        })
    }

    /// `mt29f2g01abagd_otp_is_locked()`: in the OTP state the first
    /// user OTP page reads as all zeros once the area is locked.
    fn mt29f2g01abagd_otp_is_locked(&self, st: &mut ChipState) -> Result<bool, MtdError> {
        let mut buf = vec![0u8; self.otp_page_size()];
        st.select_target(self.info, 0)?;
        st.upd_cfg(
            MICRON_MT29F2G01ABAGD_CFG_OTP_LOCK,
            MICRON_MT29F2G01ABAGD_CFG_OTP_STATE,
        )?;
        let res = self.otp_read(st, 0, &mut buf, self.info.otp.user);
        if st.upd_cfg(MICRON_MT29F2G01ABAGD_CFG_OTP_LOCK, 0).is_err() {
            narf_console::klog!("spi-nand: Can not disable OTP mode");
            return Err(MtdError::Io);
        }
        res?;
        Ok(buf.iter().all(|&b| b == 0))
    }

    /// `mt29f2g01abagd_otp_info()`: one region covering the area.
    fn mt29f2g01abagd_otp_info(
        &self,
        st: &mut ChipState,
        len: usize,
        user: bool,
    ) -> Result<Vec<OtpInfo>, MtdError> {
        if len < OTP_INFO_SIZE {
            return Err(MtdError::Invalid);
        }
        let locked = self.mt29f2g01abagd_otp_is_locked(st)?;
        let size = if user {
            self.user_otp_size()
        } else {
            self.fact_otp_size()
        };
        Ok(vec![OtpInfo {
            start: 0,
            length: size as u32,
            locked: u32::from(locked),
        }])
    }

    /// `mt29f2g01abagd_otp_lock()`: `PROGRAM EXECUTE` at row 0 in the
    /// OTP lock state. Linux tests the success of each step the wrong
    /// way round (`if (!ret) return ret;`) and so returns before the
    /// program; this follows the sequence the code describes.
    fn mt29f2g01abagd_otp_lock(&self, st: &mut ChipState) -> Result<(), MtdError> {
        st.select_target(self.info, 0)?;
        st.upd_cfg(
            MICRON_MT29F2G01ABAGD_CFG_OTP_LOCK,
            MICRON_MT29F2G01ABAGD_CFG_OTP_LOCK,
        )?;
        let res = (|| {
            exec(&mut *st.mem, SpiMemOp::cmd(op::WR_EN))?;
            exec(&mut *st.mem, SpiMemOp::cmd(op::PROG_EXEC).with_addr(3, 0))?;
            if wait(&mut *st.mem)? & STATUS_PROG_FAILED != 0 {
                return Err(MtdError::Io);
            }
            Ok(())
        })();
        if st.upd_cfg(MICRON_MT29F2G01ABAGD_CFG_OTP_LOCK, 0).is_err() {
            narf_console::klog!("spi-nand: Can not disable OTP mode");
            return Err(MtdError::Io);
        }
        res
    }

    fn has_otp_ops(&self) -> bool {
        self.info.otp.ops != OtpOps::None
    }

    /// `mtd_oobavail()`: OOB bytes per page a transfer in `mode` uses.
    fn oob_per_page(&self, mode: OobMode) -> usize {
        if mode == OobMode::Auto {
            self.oobavail as usize
        } else {
            self.memorg().oobsize as usize
        }
    }

    /// `mtd_ooblayout_get_databytes()`.
    fn get_databytes(&self, oob: &[u8], start: usize, out: &mut [u8]) {
        let mut skip = start;
        let mut done = 0;
        for r in &self.free {
            let (off, len) = (r.offset as usize, r.length as usize);
            if skip >= len {
                skip -= len;
                continue;
            }
            let n = (len - skip).min(out.len() - done);
            out[done..done + n].copy_from_slice(&oob[off + skip..off + skip + n]);
            done += n;
            skip = 0;
            if done == out.len() {
                break;
            }
        }
    }

    /// `mtd_ooblayout_set_databytes()`.
    fn set_databytes(&self, oob: &mut [u8], start: usize, data: &[u8]) {
        let mut skip = start;
        let mut done = 0;
        for r in &self.free {
            let (off, len) = (r.offset as usize, r.length as usize);
            if skip >= len {
                skip -= len;
                continue;
            }
            let n = (len - skip).min(data.len() - done);
            oob[off + skip..off + skip + n].copy_from_slice(&data[done..done + n]);
            done += n;
            skip = 0;
            if done == data.len() {
                break;
            }
        }
    }

    fn total_pages(&self) -> u64 {
        self.memorg().size() / self.memorg().pagesize as u64
    }

    /// `spinand_mtd_read()` → `spinand_mtd_regular_page_read()`: walk
    /// the pages with `nanddev_io_for_each_page()`, carrying on past
    /// an uncorrectable page and reporting it at the end.
    fn do_read(
        &self,
        st: &mut ChipState,
        from: u64,
        ops: &mut OobReadOps<'_>,
    ) -> Result<EccReport, MtdError> {
        let ps = self.memorg().pagesize as usize;
        let raw = ops.mode == OobMode::Raw;
        let per_page = self.oob_per_page(ops.mode);
        let data = ops.data.as_deref_mut().unwrap_or(&mut []);
        let oob = ops.oob.as_deref_mut().unwrap_or(&mut []);
        let mut page = from / ps as u64;
        let mut dataoffs = (from % ps as u64) as usize;
        let mut ooboffs = ops.ooboffs as usize;
        let (mut done, mut oobdone) = (0usize, 0usize);
        let mut report = EccReport::default();
        let mut result = Ok(());
        while done < data.len() || oobdone < oob.len() {
            let datalen = (ps - dataoffs).min(data.len() - done);
            let ooblen = per_page.saturating_sub(ooboffs).min(oob.len() - oobdone);
            if (datalen == 0 && ooblen == 0) || page >= self.total_pages() {
                result = Err(MtdError::Invalid);
                break;
            }
            let pos = self.memorg().page_to_pos(page);
            match self.read_page(st, pos, datalen != 0, raw) {
                Ok(PageEcc::Bitflips(n)) => {
                    report.corrected += n;
                    report.max_bitflips = report.max_bitflips.max(n);
                }
                Ok(PageEcc::Uncorrectable) => report.failed += 1,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
            data[done..done + datalen].copy_from_slice(&st.buf[dataoffs..dataoffs + datalen]);
            if ooblen != 0 {
                let poi = &st.buf[ps..];
                let out = &mut oob[oobdone..oobdone + ooblen];
                if ops.mode == OobMode::Auto {
                    self.get_databytes(poi, ooboffs, out);
                } else {
                    out.copy_from_slice(&poi[ooboffs..ooboffs + ooblen]);
                }
            }
            done += datalen;
            oobdone += ooblen;
            dataoffs = 0;
            ooboffs = 0;
            page += 1;
        }
        ops.retlen = done;
        ops.oobretlen = oobdone;
        result.map(|()| report)
    }

    /// `spinand_mtd_write()`: one `spinand_write_page()` per page, the
    /// unwritten parts of each page and its OOB left at `0xff`.
    fn do_write(
        &self,
        st: &mut ChipState,
        to: u64,
        ops: &mut OobWriteOps<'_>,
    ) -> Result<(), MtdError> {
        let ps = self.memorg().pagesize as usize;
        let raw = ops.mode == OobMode::Raw;
        let per_page = self.oob_per_page(ops.mode);
        let data = ops.data.unwrap_or(&[]);
        let oob = ops.oob.unwrap_or(&[]);
        let mut page = to / ps as u64;
        let mut dataoffs = (to % ps as u64) as usize;
        let mut ooboffs = ops.ooboffs as usize;
        let (mut done, mut oobdone) = (0usize, 0usize);
        let mut result = Ok(());
        while done < data.len() || oobdone < oob.len() {
            let datalen = (ps - dataoffs).min(data.len() - done);
            let ooblen = per_page.saturating_sub(ooboffs).min(oob.len() - oobdone);
            if (datalen == 0 && ooblen == 0) || page >= self.total_pages() {
                result = Err(MtdError::Invalid);
                break;
            }
            // spinand_ondie_ecc_prepare_io_req() + the copies of
            // spinand_write_to_cache_op().
            st.buf.fill(0xff);
            st.buf[dataoffs..dataoffs + datalen].copy_from_slice(&data[done..done + datalen]);
            if ooblen != 0 {
                let src = &oob[oobdone..oobdone + ooblen];
                let poi = &mut st.buf[ps..];
                if ops.mode == OobMode::Auto {
                    self.set_databytes(poi, ooboffs, src);
                } else {
                    poi[ooboffs..ooboffs + ooblen].copy_from_slice(src);
                }
            }
            let pos = self.memorg().page_to_pos(page);
            if let Err(e) = self.write_page(st, pos, raw) {
                result = Err(e);
                break;
            }
            done += datalen;
            oobdone += ooblen;
            dataoffs = 0;
            ooboffs = 0;
            page += 1;
        }
        ops.retlen = done;
        ops.oobretlen = oobdone;
        result
    }

    /// `spinand_isbad()`: read the marker in raw mode. A failed read
    /// leaves the zeroed marker, which reads as bad.
    fn read_bbm(&self, st: &mut ChipState, block: usize) -> bool {
        let ps = self.memorg().pagesize as usize;
        let ppb = self.memorg().pages_per_eraseblock as u64;
        let pos = self.memorg().page_to_pos(block as u64 * ppb);
        match self.read_page(st, pos, false, true) {
            Ok(_) => st.buf[ps..ps + BBM_LEN].iter().any(|b| *b != 0xff),
            Err(_) => true,
        }
    }

    /// `nanddev_isbad()` over the lazily filled table.
    fn isbad(&self, st: &mut ChipState, block: usize) -> bool {
        let Some(slot) = st.bbt.get(block).copied() else {
            return true;
        };
        let entry = match slot {
            Some(e) => e,
            None => {
                let e = if self.read_bbm(st, block) {
                    BbtEntry::FactoryBad
                } else {
                    BbtEntry::Good
                };
                st.bbt[block] = Some(e);
                e
            }
        };
        matches!(entry, BbtEntry::Worn | BbtEntry::FactoryBad)
    }

    fn isreserved(st: &ChipState, block: usize) -> bool {
        st.bbt.get(block).copied().flatten() == Some(BbtEntry::Reserved)
    }

    /// `nanddev_mtd_erase()`: erase each block in turn, stopping with
    /// its address at a bad or reserved block or a failed erase.
    fn erase_range(&self, st: &mut ChipState, addr: u64, len: u64) -> Result<(), MtdError> {
        let es = self.memorg().eraseblock_size() as u64;
        let first = addr / es;
        let last = (addr + len - 1) / es;
        let ppb = self.memorg().pages_per_eraseblock as u64;
        for block in first..=last {
            let fail_addr = block * es;
            let b = block as usize;
            if self.isbad(st, b) || Self::isreserved(st, b) {
                narf_console::klog!(
                    "spi-nand: attempt to erase a bad/reserved block @{:#x}",
                    fail_addr
                );
                return Err(MtdError::EraseFailed { fail_addr });
            }
            let pos = self.memorg().page_to_pos(block * ppb);
            if self.erase_block(st, pos).is_err() {
                return Err(MtdError::EraseFailed { fail_addr });
            }
        }
        Ok(())
    }

    /// `nanddev_markbad()` → `spinand_markbad()`: program a zero
    /// marker into the first page's OOB in raw mode and record the
    /// block as worn. A failed program is only reported, as in Linux.
    fn markbad(&self, st: &mut ChipState, block: usize) {
        if self.isbad(st, block) {
            return;
        }
        let ps = self.memorg().pagesize as usize;
        let ppb = self.memorg().pages_per_eraseblock as u64;
        let pos = self.memorg().page_to_pos(block as u64 * ppb);
        st.buf.fill(0xff);
        st.buf[ps..ps + BBM_LEN].fill(0);
        if self.write_page(st, pos, true).is_err() {
            narf_console::klog!(
                "spi-nand: failed to write the bad block marker of block {}",
                block
            );
        }
        st.bbt[block] = Some(BbtEntry::Worn);
    }
}

impl MtdOps for SpiNand {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let mut g = self.chip.lock();
        let mut ops = OobReadOps {
            mode: OobMode::Place,
            data: Some(buf),
            oob: None,
            ooboffs: 0,
            retlen: 0,
            oobretlen: 0,
        };
        self.do_read(&mut g, from, &mut ops)
    }

    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        let mut g = self.chip.lock();
        let mut ops = OobWriteOps {
            mode: OobMode::Place,
            data: Some(buf),
            oob: None,
            ooboffs: 0,
            retlen: 0,
            oobretlen: 0,
        };
        self.do_write(&mut g, to, &mut ops)
    }

    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        if len == 0 {
            return Ok(());
        }
        let mut g = self.chip.lock();
        self.erase_range(&mut g, addr, len)
    }

    fn read_oob(&self, from: u64, ops: &mut OobReadOps<'_>) -> Result<EccReport, MtdError> {
        let mut g = self.chip.lock();
        self.do_read(&mut g, from, ops)
    }

    fn write_oob(&self, to: u64, ops: &mut OobWriteOps<'_>) -> Result<(), MtdError> {
        let mut g = self.chip.lock();
        self.do_write(&mut g, to, ops)
    }

    fn has_bad_blocks(&self) -> bool {
        true
    }

    fn block_isbad(&self, ofs: u64) -> Result<bool, MtdError> {
        let mut g = self.chip.lock();
        let es = self.memorg().eraseblock_size() as u64;
        Ok(self.isbad(&mut g, (ofs / es) as usize))
    }

    fn block_isreserved(&self, ofs: u64) -> Result<bool, MtdError> {
        let g = self.chip.lock();
        let es = self.memorg().eraseblock_size() as u64;
        Ok(Self::isreserved(&g, (ofs / es) as usize))
    }

    fn block_markbad(&self, ofs: u64) -> Result<(), MtdError> {
        let mut g = self.chip.lock();
        let es = self.memorg().eraseblock_size() as u64;
        self.markbad(&mut g, (ofs / es) as usize);
        Ok(())
    }

    // spinand_set_mtd_otp_ops(): the hooks the vendor's ops provide,
    // when the part has an OTP area.
    fn otp_ops(&self) -> u32 {
        if !self.has_otp_ops() {
            return 0;
        }
        let mut ops = 0;
        if self.user_otp_size() != 0 {
            ops |= otp_op::USER_INFO | otp_op::USER_READ | otp_op::USER_WRITE | otp_op::USER_LOCK;
        }
        if self.fact_otp_size() != 0 {
            ops |= otp_op::FACT_INFO | otp_op::FACT_READ;
        }
        ops
    }

    fn get_fact_prot_info(&self, len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        if !self.has_otp_ops() {
            return Err(MtdError::NotSupported);
        }
        let mut g = self.chip.lock();
        self.mt29f2g01abagd_otp_info(&mut g, len, false)
    }

    fn read_fact_prot_reg(&self, from: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        if !self.has_otp_ops() {
            return Err(MtdError::NotSupported);
        }
        let mut g = self.chip.lock();
        self.otp_read(&mut g, from, buf, self.info.otp.fact)
    }

    fn get_user_prot_info(&self, len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        if !self.has_otp_ops() {
            return Err(MtdError::NotSupported);
        }
        let mut g = self.chip.lock();
        self.mt29f2g01abagd_otp_info(&mut g, len, true)
    }

    fn read_user_prot_reg(&self, from: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        if !self.has_otp_ops() {
            return Err(MtdError::NotSupported);
        }
        let mut g = self.chip.lock();
        self.otp_read(&mut g, from, buf, self.info.otp.user)
    }

    fn write_user_prot_reg(&self, to: u64, buf: &[u8]) -> Result<usize, MtdError> {
        if !self.has_otp_ops() {
            return Err(MtdError::NotSupported);
        }
        let mut g = self.chip.lock();
        self.otp_write(&mut g, to, buf, self.info.otp.user)
    }

    // spinand_mtd_user_otp_lock()
    fn lock_user_prot_reg(&self, from: u64, len: u64) -> Result<(), MtdError> {
        if !self.has_otp_ops() {
            return Err(MtdError::NotSupported);
        }
        if len == 0 {
            return Ok(());
        }
        let len = usize::try_from(len).map_err(|_| MtdError::Invalid)?;
        self.otp_check_bounds(from, len, self.info.otp.user)?;
        let mut g = self.chip.lock();
        self.mt29f2g01abagd_otp_lock(&mut g)
    }
}

/// `spinand_detect()`: reset the chip and read its ID the three ways
/// until one matches a part.
fn detect(
    mem: &mut dyn SpiMem,
) -> Result<
    (
        [u8; SPINAND_MAX_ID_LEN],
        &'static Manufacturer,
        &'static SpinandInfo,
    ),
    MtdError,
> {
    reset(mem)?;
    let mut id = [0u8; SPINAND_MAX_ID_LEN];
    for method in [Opcode, OpcodeAddr, OpcodeDummy] {
        read_id(mem, method, &mut id)?;
        if let Some((m, info)) = match_id(&id, method) {
            if info.memorg.ntargets > 1 && info.select_target == SelectTarget::None {
                return Err(MtdError::Invalid);
            }
            return Ok((id, m, info));
        }
    }
    narf_console::klog!(
        "spi-nand: unknown raw ID {:02x} {:02x} {:02x} {:02x}",
        id[0],
        id[1],
        id[2],
        id[3]
    );
    Err(MtdError::NoDevice)
}

/// `spinand_init_flash()` (with `spinand_read_cfg()`, the vendor
/// `init` hooks and `spinand_configure_chip()`), on every target.
fn init_flash(st: &mut ChipState, m: &Manufacturer, info: &SpinandInfo) -> Result<(), MtdError> {
    for t in 0..info.memorg.ntargets {
        st.select_target(info, t)?;
        st.cfg[t as usize] = get_feature(&mut *st.mem, REG_CFG)?;
    }
    for t in 0..info.memorg.ntargets {
        st.select_target(info, t)?;
        st.upd_cfg(CFG_OTP_ENABLE, 0)?;
        match m.id {
            // winbond_spinand_init(): buffer read, not continuous.
            MFR_WINBOND => st.upd_cfg(WINBOND_CFG_BUF_READ, WINBOND_CFG_BUF_READ)?,
            // micron_spinand_init(): continuous read off.
            MFR_MICRON if info.flags & F_HAS_CR_FEAT_BIT != 0 => st.upd_cfg(MICRON_CFG_CR, 0)?,
            _ => {}
        }
        // spinand_init_quad_enable(false): only 1-1-1 operations run.
        if info.flags & F_HAS_QE_BIT != 0 {
            st.upd_cfg(CFG_QUAD_ENABLE, 0)?;
        }
        // After power up, all blocks are locked.
        set_feature(&mut *st.mem, REG_BLOCK_LOCK, BL_ALL_UNLOCKED)?;
    }
    Ok(())
}

/// `spinand_probe()`: detect and set up the SPI NAND on `mem` and build
/// the MTD master called `name`. `NoDevice` when the ID matches no
/// known part. The caller registers it (and its partitions).
pub fn new_device(name: &str, mem: Box<dyn SpiMem>) -> Result<Arc<MtdInfo>, MtdError> {
    new_device_with_chip(name, mem).map(|(mtd, _)| mtd)
}

/// [`new_device`], also handing back the [`SpiNand`] behind the
/// master for callers that want the detection results or the bad
/// block table.
pub fn new_device_with_chip(
    name: &str,
    mut mem: Box<dyn SpiMem>,
) -> Result<(Arc<MtdInfo>, Arc<SpiNand>), MtdError> {
    let (id, manufacturer, info) = detect(&mut *mem)?;
    let m = info.memorg;
    let mut st = ChipState {
        mem,
        cfg: vec![0; m.ntargets as usize],
        cur_target: u32::MAX,
        buf: vec![0xff; (m.pagesize + m.oobsize) as usize],
        bbt: vec![None; m.eraseblocks() as usize],
    };
    init_flash(&mut st, manufacturer, info)?;
    let free = info.layout.free(&m, info.eccreq.step_size);
    let oobavail = free.iter().map(|r| r.length).sum();
    narf_console::klog!(
        "spi-nand: {}: {} SPI NAND {} was found ({} MiB, block size: {} KiB, page size: {}, OOB size: {})",
        name,
        manufacturer.name,
        info.model,
        m.size() >> 20,
        m.eraseblock_size() >> 10,
        m.pagesize,
        m.oobsize
    );
    let strength = info.eccreq.strength;
    let geometry = MtdGeometry {
        mtd_type: if m.bits_per_cell == 1 {
            MtdType::NandFlash
        } else {
            MtdType::MlcNandFlash
        },
        flags: MTD_CAP_NANDFLASH,
        size: m.size(),
        erasesize: m.eraseblock_size(),
        writesize: m.pagesize,
        writebufsize: m.pagesize,
        oobsize: m.oobsize,
        oobavail,
        erase_regions: Vec::new(),
        ecc_strength: strength,
        ecc_step_size: info.eccreq.step_size,
        // DIV_ROUND_UP(ecc_strength * 3, 4)
        bitflip_threshold: (strength * 3).div_ceil(4),
    };
    let nand = narf_lib::sync::shared_arc(SpiNand {
        chip: ChipLock {
            busy: AtomicBool::new(false),
            state: UnsafeCell::new(st),
        },
        id,
        manufacturer,
        info,
        free,
        oobavail,
    });
    let mtd = MtdInfo::new_master(name, geometry, nand.clone())?;
    mtd.scan_bad_blocks();
    Ok((mtd, nand))
}
