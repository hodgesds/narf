// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2000 Steven J. Hill (sjhill@realitydiluted.com)
// Copyright (C) 2002 Thomas Gleixner (tglx@kernel.org)
// Copyright © 2000-2010 David Woodhouse <dwmw2@infradead.org>
// Copyright (C) 2014 Free Electrons
// Copyright (C) 2019 Macronix
// Linux sources for portions of this file:
// - drivers/mtd/nand/raw/nand_base.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/raw/nand_base.c
// - drivers/mtd/nand/raw/nand_ids.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/raw/nand_ids.c
// - drivers/mtd/nand/raw/nand_onfi.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/raw/nand_onfi.c
// - drivers/mtd/nand/raw/nand_bbt.c (GPL-2.0-only)
//   (memory-based table only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/raw/nand_bbt.c
// - drivers/mtd/nand/raw/nand_timings.c (GPL-2.0-only)
//   (SDR mode 0 tR, tPROG, tBERS and tRST only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/raw/nand_timings.c
// - drivers/mtd/nand/ecc.c (GPL-2.0+)
//   (large-page OOB layouts)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/nand/ecc.c
// - include/linux/mtd/rawnand.h (GPL-2.0-only), include/linux/mtd/onfi.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/rawnand.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/onfi.h
//   Original authors: Steven J. Hill, Thomas Gleixner, David Woodhouse,
//   Boris Brezillon, Miquèl Raynal and the raw NAND contributors
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Raw (parallel) NAND flash (`drivers/mtd/nand/raw/nand_base.c`).
//!
//! A NAND controller driver implements [`NandController`], the
//! `->exec_op()` interface: it runs a list of [`NandInstr`] (command
//! cycles, address cycles, data in and out, wait for ready) on the
//! chip. [`new_device`] is `nand_scan()` over that controller:
//!
//! - `nand_detect()`: reset, read the ID twice and match it against
//!   the full-ID and extended-ID entries of the `nand_flash_ids[]`
//!   table, falling back to the ONFI parameter page (CRC-checked, with
//!   the bit-wise majority of the three copies as recovery) for chips
//!   the table does not size;
//! - `nand_scan_tail()`: pick the ECC engine and the OOB layout
//!   (software Hamming per [`crate::nand_hamming`], or none), work out
//!   the free OOB bytes and the bitflip threshold;
//! - `nand_memory_bbt()`: scan every block's factory bad-block
//!   marker into an in-memory bad block table;
//! - the `nand_read_oob()` / `nand_write_oob()` / `nand_erase_nand()`
//!   / `nand_block_markbad()` MTD hooks over the large-page
//!   `READ0`/`READSTART`, `SEQIN`/`PAGEPROG` and `ERASE1`/`ERASE2`
//!   sequences, with the write-protect and status checks.
//!
//! Supported: 8-bit bus, large-page chips (2 KiB pages and up), one
//! target, 2 or 3 row-address cycles, OOB in place / auto / raw mode.
//! Not ported: 16-bit bus and small-page chips, multiple targets,
//! JEDEC detection, the ONFI extended parameter page, the
//! manufacturer-specific detect and init hooks (`nand_samsung.c`,
//! `nand_micron.c`, …), subpage reads and writes, the page cache,
//! read retry, on-die and hardware ECC engines, software BCH, the
//! on-flash bad block table and second/last-page bad-block markers.
//! An OOB transfer that spans pages applies the OOB offset to the
//! first page only, which is what `mtd_check_oob_ops()` measures.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::nand_hamming::{self, Correction};
use crate::{
    EccReport, MtdError, MtdGeometry, MtdInfo, MtdOps, MtdType, OobMode, OobReadOps, OobWriteOps,
    MTD_CAP_NANDFLASH,
};

// ── Command set (include/linux/mtd/rawnand.h) ────────────────────────

/// `NAND_CMD_READ0`.
pub const NAND_CMD_READ0: u8 = 0x00;
/// `NAND_CMD_RNDOUT`: change read column.
pub const NAND_CMD_RNDOUT: u8 = 0x05;
/// `NAND_CMD_PAGEPROG`.
pub const NAND_CMD_PAGEPROG: u8 = 0x10;
/// `NAND_CMD_READSTART`.
pub const NAND_CMD_READSTART: u8 = 0x30;
/// `NAND_CMD_ERASE1`.
pub const NAND_CMD_ERASE1: u8 = 0x60;
/// `NAND_CMD_STATUS`.
pub const NAND_CMD_STATUS: u8 = 0x70;
/// `NAND_CMD_SEQIN`.
pub const NAND_CMD_SEQIN: u8 = 0x80;
/// `NAND_CMD_READID`.
pub const NAND_CMD_READID: u8 = 0x90;
/// `NAND_CMD_ERASE2`.
pub const NAND_CMD_ERASE2: u8 = 0xd0;
/// `NAND_CMD_RNDOUTSTART`.
pub const NAND_CMD_RNDOUTSTART: u8 = 0xe0;
/// `NAND_CMD_PARAM`: read the parameter page.
pub const NAND_CMD_PARAM: u8 = 0xec;
/// `NAND_CMD_RESET`.
pub const NAND_CMD_RESET: u8 = 0xff;

/// `NAND_STATUS_FAIL`: the last program or erase failed.
pub const NAND_STATUS_FAIL: u8 = 0x01;
/// `NAND_STATUS_READY`.
pub const NAND_STATUS_READY: u8 = 0x40;
/// `NAND_STATUS_WP`: set when the chip is **not** write-protected.
pub const NAND_STATUS_WP: u8 = 0x80;

/// `NAND_MAX_ID_LEN`.
pub const NAND_MAX_ID_LEN: usize = 8;

// SDR timing mode 0 limits (`onfi_sdr_timings[0]`), in microseconds.
// tPROG and tBERS default to `ONFI_DYN_TIMING_MAX` for non-ONFI chips.
const T_R_MAX_US: u32 = 200;
const T_PROG_MAX_US: u32 = 65_535;
const T_BERS_MAX_US: u32 = 65_535;
const T_RST_MAX_US: u32 = 250_000;

/// `ONFI_CRC_BASE`.
pub const ONFI_CRC_BASE: u16 = 0x4f4e;
/// Size of one ONFI parameter page (`struct nand_onfi_params`).
pub const ONFI_PARAM_PAGE_LEN: usize = 256;
/// `ONFI_PARAM_PAGES`: redundant copies read from the chip.
pub const ONFI_PARAM_PAGES: usize = 3;

// ── Controller interface ────────────────────────────────────────────

/// One instruction of a NAND operation (`struct nand_op_instr`).
#[derive(Debug)]
pub enum NandInstr<'a> {
    /// A command cycle.
    Cmd(u8),
    /// Address cycles, sent in order.
    Addr(&'a [u8]),
    /// Read data from the chip into the buffer.
    DataIn(&'a mut [u8]),
    /// Write the buffer to the chip.
    DataOut(&'a [u8]),
    /// Wait for the chip's ready/busy line (or poll its status) for at
    /// most `timeout_us` microseconds.
    WaitRdy {
        /// Longest the operation may take.
        timeout_us: u32,
    },
}

/// A raw NAND controller: `struct nand_controller_ops::exec_op()`.
/// The chip is selected for the whole operation and deselected after.
pub trait NandController: Send + core::fmt::Debug {
    /// Run `instrs` in order. A wait that times out fails with
    /// [`MtdError::Io`].
    fn exec_op(&mut self, instrs: &mut [NandInstr<'_>]) -> Result<(), MtdError>;
}

// ── ID table (nand_ids.c) ───────────────────────────────────────────

/// One `struct nand_flash_dev` entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NandFlashDev {
    /// Part name.
    pub name: &'static str,
    /// Full ID for entries matched by `id_len` bytes; for extended-ID
    /// entries only `id[1]` (the device ID) is used.
    pub id: [u8; NAND_MAX_ID_LEN],
    /// Bytes of `id` to match; 0 for entries matched by device ID.
    pub id_len: u8,
    /// Page size; 0 when it comes from the extended ID.
    pub pagesize: u32,
    /// Chip size in MiB.
    pub chipsize_mib: u32,
    /// Erase-block size; 0 when it comes from the extended ID.
    pub erasesize: u32,
    /// `NAND_BUSWIDTH_16`.
    pub bus16: bool,
    /// OOB size (full-ID entries).
    pub oobsize: u16,
    /// Required ECC strength per step (full-ID entries).
    pub ecc_strength: u16,
    /// ECC step size the strength applies to (full-ID entries).
    pub ecc_step: u16,
}

const fn full_id(
    name: &'static str,
    id: [u8; NAND_MAX_ID_LEN],
    id_len: u8,
    (pagesize, chipsize_mib, erasesize): (u32, u32, u32),
    oobsize: u16,
    ecc: (u16, u16),
) -> NandFlashDev {
    NandFlashDev {
        name,
        id,
        id_len,
        pagesize,
        chipsize_mib,
        erasesize,
        bus16: false,
        oobsize,
        ecc_strength: ecc.0,
        ecc_step: ecc.1,
    }
}

/// `EXTENDED_ID_NAND()`.
const fn ext_id(name: &'static str, dev_id: u8, chipsize_mib: u32, bus16: bool) -> NandFlashDev {
    NandFlashDev {
        name,
        id: [0, dev_id, 0, 0, 0, 0, 0, 0],
        id_len: 0,
        pagesize: 0,
        chipsize_mib,
        erasesize: 0,
        bus16,
        oobsize: 0,
        ecc_strength: 0,
        ecc_step: 0,
    }
}

const K: u32 = 1024;
const M: u32 = 1024 * 1024;

/// `nand_flash_ids[]`: the full-ID entries, then the large-page
/// extended-ID entries. The legacy small-page entries are left out,
/// since small-page chips are not supported.
pub static NAND_FLASH_IDS: &[NandFlashDev] = &[
    full_id(
        "TC58NVG0S3E 1G 3.3V 8-bit",
        [0x98, 0xd1, 0x90, 0x15, 0x76, 0x14, 0x01, 0x00],
        8,
        (2 * K, 128, 128 * K),
        64,
        (1, 512),
    ),
    full_id(
        "TC58NVG1S3H 2G 3.3V 8-bit",
        [0x98, 0xda, 0x90, 0x15, 0x76, 0, 0, 0],
        5,
        (2 * K, 256, 128 * K),
        128,
        (8, 512),
    ),
    full_id(
        "TC58NVG2S0F 4G 3.3V 8-bit",
        [0x98, 0xdc, 0x90, 0x26, 0x76, 0x15, 0x01, 0x08],
        8,
        (4 * K, 512, 256 * K),
        224,
        (4, 512),
    ),
    full_id(
        "TC58NVG2S0H 4G 3.3V 8-bit",
        [0x98, 0xdc, 0x90, 0x26, 0x76, 0x16, 0x08, 0x00],
        8,
        (4 * K, 512, 256 * K),
        256,
        (8, 512),
    ),
    full_id(
        "TC58NVG3S0F 8G 3.3V 8-bit",
        [0x98, 0xd3, 0x90, 0x26, 0x76, 0x15, 0x02, 0x08],
        8,
        (4 * K, 1024, 256 * K),
        232,
        (4, 512),
    ),
    full_id(
        "TC58NVG5D2 32G 3.3V 8-bit",
        [0x98, 0xd7, 0x94, 0x32, 0x76, 0x56, 0x09, 0x00],
        8,
        (8 * K, 4096, M),
        640,
        (40, 1024),
    ),
    full_id(
        "TC58NVG6D2 64G 3.3V 8-bit",
        [0x98, 0xde, 0x94, 0x82, 0x76, 0x56, 0x04, 0x20],
        8,
        (8 * K, 8192, 2 * M),
        640,
        (40, 1024),
    ),
    full_id(
        "SDTNQGAMA 64G 3.3V 8-bit",
        [0x45, 0xde, 0x94, 0x93, 0x76, 0x57, 0, 0],
        6,
        (16 * K, 8192, 4 * M),
        1280,
        (40, 1024),
    ),
    full_id(
        "SDTNRGAMA 64G 3.3V 8-bit",
        [0x45, 0xde, 0x94, 0x93, 0x76, 0x50, 0, 0],
        6,
        (16 * K, 8192, 4 * M),
        1280,
        (40, 1024),
    ),
    full_id(
        "H27UCG8T2ATR-BC 64G 3.3V 8-bit",
        [0xad, 0xde, 0x94, 0xda, 0x74, 0xc4, 0, 0],
        6,
        (8 * K, 8192, 2 * M),
        640,
        (40, 1024),
    ),
    full_id(
        "H27UCG8T2ETR-BC 64G 3.3V 8-bit",
        [0xad, 0xde, 0x14, 0xa7, 0x42, 0x4a, 0, 0],
        6,
        (16 * K, 8192, 4 * M),
        1664,
        (40, 1024),
    ),
    full_id(
        "TH58NVG2S3HBAI4 4G 3.3V 8-bit",
        [0x98, 0xdc, 0x91, 0x15, 0x76, 0, 0, 0],
        5,
        (2 * K, 512, 128 * K),
        128,
        (8, 512),
    ),
    full_id(
        "TH58NVG3S0HBAI4 8G 3.3V 8-bit",
        [0x98, 0xd3, 0x91, 0x26, 0x76, 0, 0, 0],
        5,
        (4 * K, 1024, 256 * K),
        256,
        (8, 512),
    ),
    // 512 Megabit
    ext_id("NAND 64MiB 1,8V 8-bit", 0xa2, 64, false),
    ext_id("NAND 64MiB 1,8V 8-bit", 0xa0, 64, false),
    ext_id("NAND 64MiB 3,3V 8-bit", 0xf2, 64, false),
    ext_id("NAND 64MiB 3,3V 8-bit", 0xd0, 64, false),
    ext_id("NAND 64MiB 3,3V 8-bit", 0xf0, 64, false),
    ext_id("NAND 64MiB 1,8V 16-bit", 0xb2, 64, true),
    ext_id("NAND 64MiB 1,8V 16-bit", 0xb0, 64, true),
    ext_id("NAND 64MiB 3,3V 16-bit", 0xc2, 64, true),
    ext_id("NAND 64MiB 3,3V 16-bit", 0xc0, 64, true),
    // 1 Gigabit
    ext_id("NAND 128MiB 1,8V 8-bit", 0xa1, 128, false),
    ext_id("NAND 128MiB 3,3V 8-bit", 0xf1, 128, false),
    ext_id("NAND 128MiB 3,3V 8-bit", 0xd1, 128, false),
    ext_id("NAND 128MiB 1,8V 16-bit", 0xb1, 128, true),
    ext_id("NAND 128MiB 3,3V 16-bit", 0xc1, 128, true),
    ext_id("NAND 128MiB 1,8V 16-bit", 0xad, 128, true),
    // 2 Gigabit
    ext_id("NAND 256MiB 1,8V 8-bit", 0xaa, 256, false),
    ext_id("NAND 256MiB 3,3V 8-bit", 0xda, 256, false),
    ext_id("NAND 256MiB 1,8V 16-bit", 0xba, 256, true),
    ext_id("NAND 256MiB 3,3V 16-bit", 0xca, 256, true),
    // 4 Gigabit
    ext_id("NAND 512MiB 1,8V 8-bit", 0xac, 512, false),
    ext_id("NAND 512MiB 3,3V 8-bit", 0xdc, 512, false),
    ext_id("NAND 512MiB 1,8V 16-bit", 0xbc, 512, true),
    ext_id("NAND 512MiB 3,3V 16-bit", 0xcc, 512, true),
    // 8 Gigabit
    ext_id("NAND 1GiB 1,8V 8-bit", 0xa3, 1024, false),
    ext_id("NAND 1GiB 3,3V 8-bit", 0xd3, 1024, false),
    ext_id("NAND 1GiB 1,8V 16-bit", 0xb3, 1024, true),
    ext_id("NAND 1GiB 3,3V 16-bit", 0xc3, 1024, true),
    // 16 Gigabit
    ext_id("NAND 2GiB 1,8V 8-bit", 0xa5, 2048, false),
    ext_id("NAND 2GiB 3,3V 8-bit", 0xd5, 2048, false),
    ext_id("NAND 2GiB 1,8V 16-bit", 0xb5, 2048, true),
    ext_id("NAND 2GiB 3,3V 16-bit", 0xc5, 2048, true),
    // 32 Gigabit
    ext_id("NAND 4GiB 1,8V 8-bit", 0xa7, 4096, false),
    ext_id("NAND 4GiB 3,3V 8-bit", 0xd7, 4096, false),
    ext_id("NAND 4GiB 1,8V 16-bit", 0xb7, 4096, true),
    ext_id("NAND 4GiB 3,3V 16-bit", 0xc7, 4096, true),
    // 64 Gigabit
    ext_id("NAND 8GiB 1,8V 8-bit", 0xae, 8192, false),
    ext_id("NAND 8GiB 3,3V 8-bit", 0xde, 8192, false),
    ext_id("NAND 8GiB 1,8V 16-bit", 0xbe, 8192, true),
    ext_id("NAND 8GiB 3,3V 16-bit", 0xce, 8192, true),
    // 128 Gigabit
    ext_id("NAND 16GiB 1,8V 8-bit", 0x1a, 16384, false),
    ext_id("NAND 16GiB 3,3V 8-bit", 0x3a, 16384, false),
    ext_id("NAND 16GiB 1,8V 16-bit", 0x2a, 16384, true),
    ext_id("NAND 16GiB 3,3V 16-bit", 0x4a, 16384, true),
    // 256 Gigabit
    ext_id("NAND 32GiB 1,8V 8-bit", 0x1c, 32768, false),
    ext_id("NAND 32GiB 3,3V 8-bit", 0x3c, 32768, false),
    ext_id("NAND 32GiB 1,8V 16-bit", 0x2c, 32768, true),
    ext_id("NAND 32GiB 3,3V 16-bit", 0x4c, 32768, true),
    // 512 Gigabit
    ext_id("NAND 64GiB 1,8V 8-bit", 0x1e, 65536, false),
    ext_id("NAND 64GiB 3,3V 8-bit", 0x3e, 65536, false),
    ext_id("NAND 64GiB 1,8V 16-bit", 0x2e, 65536, true),
    ext_id("NAND 64GiB 3,3V 16-bit", 0x4e, 65536, true),
];

/// `nand_manufacturer_descs[]`: JEDEC manufacturer ID to name.
pub static NAND_MANUFACTURERS: &[(u8, &str)] = &[
    (0x01, "AMD/Spansion"),
    (0x9b, "ATO"),
    (0x92, "Eon"),
    (0xc8, "ESMT/GigaDevice"),
    (0x04, "Fujitsu"),
    (0xad, "Hynix"),
    (0x89, "Intel"),
    (0xc2, "Macronix"),
    (0x2c, "Micron"),
    (0x8f, "National"),
    (0x07, "Renesas"),
    (0xec, "Samsung"),
    (0x45, "SanDisk"),
    (0x20, "ST Micro"),
    (0x98, "Toshiba"),
    (0xef, "Winbond"),
];

/// `nand_get_manufacturer_desc()`: the manufacturer's name.
pub fn manufacturer_name(id: u8) -> Option<&'static str> {
    NAND_MANUFACTURERS
        .iter()
        .find(|(m, _)| *m == id)
        .map(|(_, name)| *name)
}

/// `nand_id_has_period()`.
fn id_has_period(id: &[u8], period: usize) -> bool {
    (0..period).all(|i| {
        (i + period..id.len())
            .step_by(period)
            .all(|j| id[i] == id[j])
    })
}

/// `nand_id_len()`: the length of an ID string, from its wraparound
/// period or its trailing zeros; the whole array when neither shows.
pub fn id_len(id: &[u8]) -> usize {
    let Some(last_nonzero) = id.iter().rposition(|&b| b != 0) else {
        return 0;
    };
    if let Some(period) = (1..id.len()).find(|&p| id_has_period(id, p)) {
        return period;
    }
    if last_nonzero < id.len() - 1 {
        return last_nonzero + 1;
    }
    id.len()
}

// ── Memory organisation ─────────────────────────────────────────────

/// `struct nand_memory_organization`, flattened to one target.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NandMemorg {
    /// Bits per cell (1 = SLC).
    pub bits_per_cell: u32,
    /// Page (write) size in bytes.
    pub pagesize: u32,
    /// OOB bytes per page.
    pub oobsize: u32,
    /// Pages per erase block.
    pub pages_per_eraseblock: u32,
    /// Erase blocks per LUN.
    pub eraseblocks_per_lun: u32,
    /// LUNs on the target.
    pub luns_per_target: u32,
    /// `NAND_BUSWIDTH_16`.
    pub bus16: bool,
}

impl NandMemorg {
    /// Erase-block size in bytes.
    pub fn erasesize(&self) -> u32 {
        self.pagesize * self.pages_per_eraseblock
    }

    /// `nanddev_target_size()`.
    pub fn target_size(&self) -> u64 {
        self.erasesize() as u64 * self.eraseblocks_per_lun as u64 * self.luns_per_target as u64
    }
}

/// `nand_get_bits_per_cell()`: decode the cell type of ID byte 2.
pub fn bits_per_cell(cellinfo: u8) -> u32 {
    ((cellinfo & 0x0c) >> 2) as u32 + 1
}

/// `nand_decode_ext_id()`: page, OOB and erase-block sizes and bus
/// width from ID bytes 2 and 3 of an extended-ID chip.
pub fn decode_ext_id(id: &[u8; NAND_MAX_ID_LEN]) -> NandMemorg {
    let mut extid = id[3] as u32;
    let pagesize = 1024u32 << (extid & 0x03);
    extid >>= 2;
    let oobsize = (8u32 << (extid & 0x01)) * (pagesize >> 9);
    extid >>= 2;
    let erasesize = (64 * 1024u32) << (extid & 0x03);
    extid >>= 2;
    NandMemorg {
        bits_per_cell: bits_per_cell(id[2]),
        pagesize,
        oobsize,
        pages_per_eraseblock: erasesize / pagesize,
        eraseblocks_per_lun: 0,
        luns_per_target: 1,
        bus16: extid & 0x1 != 0,
    }
}

// ── ONFI (nand_onfi.c) ──────────────────────────────────────────────

/// `onfi_crc16()`.
pub fn onfi_crc16(mut crc: u16, p: &[u8]) -> u16 {
    for &b in p {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc & 0x8000 != 0 { 0x8005 } else { 0 };
        }
    }
    crc
}

/// `nand_bit_wise_majority()` over equally long buffers.
pub fn bit_wise_majority(srcs: &[&[u8]], dst: &mut [u8]) {
    for (i, d) in dst.iter_mut().enumerate() {
        let mut val = 0u8;
        for j in 0..8 {
            let cnt = srcs.iter().filter(|s| s[i] & (1 << j) != 0).count();
            if cnt > srcs.len() / 2 {
                val |= 1 << j;
            }
        }
        *d = val;
    }
}

/// What `nand_onfi_detect()` keeps from the parameter page
/// (`struct onfi_params` and the chip's ECC requirement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnfiParams {
    /// ONFI version times ten (10, 20, 21, 22 or 23).
    pub version: u32,
    /// Manufacturer string, trimmed.
    pub manufacturer: String,
    /// Model string, trimmed.
    pub model: String,
    /// Memory organisation.
    pub memorg: NandMemorg,
    /// Required ECC bits per 512 bytes; `None` when the page defers to
    /// the extended parameter page (not ported).
    pub ecc_bits: Option<u32>,
    /// Maximum page program time, µs.
    pub t_prog_us: u32,
    /// Maximum block erase time, µs.
    pub t_bers_us: u32,
    /// Maximum page read time, µs.
    pub t_r_us: u32,
    /// `ONFI_OPT_CMD_READ_CACHE`.
    pub read_cache: bool,
}

fn le16(p: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([p[off], p[off + 1]])
}

fn le32(p: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]])
}

/// `sanitize_string()`: non-printing bytes to `?`, trailing blanks off.
fn sanitize_string(raw: &[u8]) -> String {
    let raw = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
    let s: String = raw
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '?'
            }
        })
        .collect();
    String::from(s.trim_end())
}

/// `1 << (fls(x) - 1)`: round down to a power of two (0 stays 0).
fn rounddown_pow_of_two(x: u32) -> u32 {
    if x == 0 {
        0
    } else {
        1 << (31 - x.leading_zeros())
    }
}

/// Pick the parameter page out of the three copies read from the chip
/// and decode it (the parsing half of `nand_onfi_detect()`). `None`
/// when no copy, nor the bit-wise majority of them, has a valid CRC,
/// or the revision is unknown.
pub fn parse_onfi(copies: &[u8]) -> Option<OnfiParams> {
    if copies.len() < ONFI_PARAM_PAGES * ONFI_PARAM_PAGE_LEN {
        return None;
    }
    let crc_ok = |p: &[u8]| onfi_crc16(ONFI_CRC_BASE, &p[..254]) == le16(p, 254);
    let mut chosen = [0u8; ONFI_PARAM_PAGE_LEN];
    let found = (0..ONFI_PARAM_PAGES)
        .map(|i| &copies[i * ONFI_PARAM_PAGE_LEN..(i + 1) * ONFI_PARAM_PAGE_LEN])
        .find(|p| crc_ok(p));
    match found {
        Some(p) => chosen.copy_from_slice(p),
        None => {
            let srcs: [&[u8]; ONFI_PARAM_PAGES] = [
                &copies[..ONFI_PARAM_PAGE_LEN],
                &copies[ONFI_PARAM_PAGE_LEN..2 * ONFI_PARAM_PAGE_LEN],
                &copies[2 * ONFI_PARAM_PAGE_LEN..3 * ONFI_PARAM_PAGE_LEN],
            ];
            bit_wise_majority(&srcs, &mut chosen);
            if !crc_ok(&chosen) {
                return None;
            }
        }
    }
    let p = &chosen[..];
    let rev = le16(p, 4);
    let version = if rev & (1 << 5) != 0 {
        23
    } else if rev & (1 << 4) != 0 {
        22
    } else if rev & (1 << 3) != 0 {
        21
    } else if rev & (1 << 2) != 0 {
        20
    } else if rev & (1 << 1) != 0 {
        10
    } else {
        return None;
    };
    let features = le16(p, 6);
    let opt_cmd = le16(p, 8);
    let ecc_bits = p[112];
    let memorg = NandMemorg {
        bits_per_cell: p[102] as u32,
        pagesize: le32(p, 80),
        oobsize: le16(p, 84) as u32,
        pages_per_eraseblock: rounddown_pow_of_two(le32(p, 92)),
        eraseblocks_per_lun: rounddown_pow_of_two(le32(p, 96)),
        luns_per_target: p[100] as u32,
        bus16: features & 1 != 0,
    };
    Some(OnfiParams {
        version,
        manufacturer: sanitize_string(&p[32..44]),
        model: sanitize_string(&p[44..64]),
        memorg,
        ecc_bits: if ecc_bits == 0xff {
            None
        } else {
            Some(ecc_bits as u32)
        },
        t_prog_us: le16(p, 133) as u32,
        t_bers_us: le16(p, 135) as u32,
        t_r_us: le16(p, 137) as u32,
        read_cache: opt_cmd & (1 << 1) != 0,
    })
}

// ── Low-level operations (nand_base.c, exec_op flavour) ─────────────

/// Timeouts in µs: SDR mode 0, overridden by ONFI's own figures.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NandTimings {
    /// Page read (tR).
    pub t_r_us: u32,
    /// Page program (tPROG).
    pub t_prog_us: u32,
    /// Block erase (tBERS).
    pub t_bers_us: u32,
}

impl Default for NandTimings {
    fn default() -> Self {
        Self {
            t_r_us: T_R_MAX_US,
            t_prog_us: T_PROG_MAX_US,
            t_bers_us: T_BERS_MAX_US,
        }
    }
}

/// `nand_reset_op()`.
fn reset_op(c: &mut dyn NandController) -> Result<(), MtdError> {
    c.exec_op(&mut [
        NandInstr::Cmd(NAND_CMD_RESET),
        NandInstr::WaitRdy {
            timeout_us: T_RST_MAX_US,
        },
    ])
}

/// `nand_readid_op()`.
fn readid_op(c: &mut dyn NandController, addr: u8, buf: &mut [u8]) -> Result<(), MtdError> {
    c.exec_op(&mut [
        NandInstr::Cmd(NAND_CMD_READID),
        NandInstr::Addr(&[addr]),
        NandInstr::DataIn(buf),
    ])
}

/// `nand_status_op()`.
fn status_op(c: &mut dyn NandController) -> Result<u8, MtdError> {
    let mut st = [0u8];
    c.exec_op(&mut [NandInstr::Cmd(NAND_CMD_STATUS), NandInstr::DataIn(&mut st)])?;
    Ok(st[0])
}

/// `nand_read_param_page_op()` for all three copies in one data
/// transfer (the `data_only_read` path).
fn read_param_pages_op(c: &mut dyn NandController, buf: &mut [u8]) -> Result<(), MtdError> {
    c.exec_op(&mut [
        NandInstr::Cmd(NAND_CMD_PARAM),
        NandInstr::Addr(&[0]),
        NandInstr::WaitRdy {
            timeout_us: T_R_MAX_US,
        },
        NandInstr::DataIn(buf),
    ])
}

// ── Detection (nand_detect) ─────────────────────────────────────────

/// What [`probe`] found: `nand_detect()`'s result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NandProbe {
    /// ID bytes.
    pub id: [u8; NAND_MAX_ID_LEN],
    /// Meaningful ID length (`nand_id_len()`).
    pub id_len: usize,
    /// Manufacturer name, when known.
    pub manufacturer: Option<&'static str>,
    /// Model: the table entry's name or the ONFI model string.
    pub model: String,
    /// Memory organisation.
    pub memorg: NandMemorg,
    /// ONFI parameters, when detected through ONFI.
    pub onfi: Option<OnfiParams>,
    /// Required ECC (strength, step size); (0, 0) when unknown.
    pub ecc_requirement: (u32, u32),
    /// Row-address cycles (2, or 3 with `NAND_ROW_ADDR_3`).
    pub row_cycles: u8,
    /// Timeouts for this chip.
    pub timings: NandTimings,
}

/// `nand_onfi_detect()`: `Ok(None)` when the chip is not ONFI or its
/// parameter page cannot be recovered.
fn onfi_detect(c: &mut dyn NandController) -> Result<Option<OnfiParams>, MtdError> {
    let mut sig = [0u8; 4];
    if readid_op(c, 0x20, &mut sig).is_err() || &sig != b"ONFI" {
        return Ok(None);
    }
    let mut pages = vec![0u8; ONFI_PARAM_PAGES * ONFI_PARAM_PAGE_LEN];
    if read_param_pages_op(c, &mut pages).is_err() {
        return Ok(None);
    }
    Ok(parse_onfi(&pages))
}

/// `nand_detect()` against a 1-target, 8-bit, large-page chip. Fails
/// with `NoDevice` when nothing answers or nothing matches, and with
/// `NotSupported` for a chip outside what this port drives.
pub fn probe(c: &mut dyn NandController) -> Result<NandProbe, MtdError> {
    reset_op(c)?;
    let mut id = [0u8; NAND_MAX_ID_LEN];
    readid_op(c, 0, &mut id[..2])?;
    let (maf_id, dev_id) = (id[0], id[1]);
    readid_op(c, 0, &mut id)?;
    if id[0] != maf_id || id[1] != dev_id {
        return Err(MtdError::NoDevice);
    }
    let idlen = id_len(&id);
    let manufacturer = manufacturer_name(maf_id);

    let mut entry = None;
    for t in NAND_FLASH_IDS {
        if t.id_len != 0 {
            if id[..t.id_len as usize] == t.id[..t.id_len as usize] {
                entry = Some(t);
                break;
            }
        } else if t.id[1] == dev_id {
            entry = Some(t);
            break;
        }
    }

    let mut onfi = None;
    let (model, memorg, ecc_requirement) = match entry {
        Some(t) if t.id_len != 0 => {
            // find_full_id_nand()
            let pages_per_eraseblock = t.erasesize / t.pagesize;
            let memorg = NandMemorg {
                bits_per_cell: bits_per_cell(id[2]),
                pagesize: t.pagesize,
                oobsize: t.oobsize as u32,
                pages_per_eraseblock,
                eraseblocks_per_lun: ((t.chipsize_mib as u64) << 20)
                    .checked_div(t.erasesize as u64)
                    .unwrap_or(0) as u32,
                luns_per_target: 1,
                bus16: t.bus16,
            };
            (
                String::from(t.name),
                memorg,
                (t.ecc_strength as u32, t.ecc_step as u32),
            )
        }
        _ => {
            if let Some(p) = onfi_detect(c)? {
                let memorg = p.memorg;
                let req = p.ecc_bits.map_or((0, 0), |b| (b, 512));
                let model = p.model.clone();
                onfi = Some(p);
                (model, memorg, req)
            } else {
                let t = entry.ok_or(MtdError::NoDevice)?;
                // nand_manufacturer_detect() without manufacturer hooks
                let mut memorg = decode_ext_id(&id);
                memorg.bus16 |= t.bus16;
                memorg.eraseblocks_per_lun =
                    (((t.chipsize_mib as u64) << 20) / memorg.erasesize() as u64) as u32;
                (String::from(t.name), memorg, (0, 0))
            }
        }
    };

    let ok_pow2 = |x: u32| x != 0 && x.is_power_of_two();
    if memorg.bus16
        || memorg.pagesize <= 512
        || !ok_pow2(memorg.pagesize)
        || !ok_pow2(memorg.pages_per_eraseblock)
        || memorg.oobsize == 0
        || memorg.eraseblocks_per_lun == 0
        || memorg.luns_per_target == 0
    {
        return Err(MtdError::NotSupported);
    }
    // NAND_ROW_ADDR_3 when chip_shift - page_shift > 16
    let pages = memorg.target_size() / memorg.pagesize as u64;
    let row_cycles = if pages > 1 << 16 { 3 } else { 2 };
    if pages > 1 << 24 {
        return Err(MtdError::NotSupported);
    }
    let mut timings = NandTimings::default();
    if let Some(p) = &onfi {
        // onfi_fill_sdr_interface_config()
        if p.t_prog_us != 0 {
            timings.t_prog_us = p.t_prog_us;
        }
        if p.t_bers_us != 0 {
            timings.t_bers_us = p.t_bers_us;
        }
        if p.t_r_us != 0 {
            timings.t_r_us = p.t_r_us;
        }
    }
    Ok(NandProbe {
        id,
        id_len: idlen,
        manufacturer,
        model,
        memorg,
        onfi,
        ecc_requirement,
        row_cycles,
        timings,
    })
}

// ── ECC engine and OOB layout ───────────────────────────────────────

/// The ECC engine the board selects (`nand-ecc-mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EccMode {
    /// `NAND_ECC_ENGINE_TYPE_NONE`: no correction.
    None,
    /// Software Hamming (`NAND_ECC_ALGO_HAMMING`), one bit per step.
    /// The step is 256 or 512 bytes; anything else means 256 (the
    /// strongest), as in `nand_ecc_sw_hamming_init_ctx()`.
    SoftHamming {
        /// Data bytes per ECC step.
        step: u32,
    },
}

/// One `struct mtd_oob_region`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OobRegion {
    /// Offset in the OOB area.
    pub offset: u32,
    /// Length in bytes.
    pub length: u32,
}

/// The OOB layout (`mtd_ooblayout_ops`) and ECC geometry chosen by
/// `nand_scan_tail()`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EccSetup {
    /// Engine.
    pub mode: EccMode,
    /// Data bytes per step (the page size without ECC).
    pub step_size: u32,
    /// Steps per page.
    pub steps: u32,
    /// ECC bytes per step.
    pub bytes: u32,
    /// Bitflips corrected per step.
    pub strength: u32,
    /// Where the ECC bytes go (length 0 without ECC).
    pub ecc: OobRegion,
    /// Free regions for [`OobMode::Auto`], in order.
    pub free: [OobRegion; 2],
}

impl EccSetup {
    /// `mtd_ooblayout_count_freebytes()`.
    pub fn oobavail(&self) -> u32 {
        self.free.iter().map(|r| r.length).sum()
    }

    /// `nand_ecc_sw_hamming_init_ctx()` + the `nand_scan_tail()` layout
    /// choice for a large page of `writesize` with `oobsize` OOB bytes.
    pub fn new(mode: EccMode, writesize: u32, oobsize: u32) -> Result<Self, MtdError> {
        match mode {
            EccMode::None => Ok(Self {
                mode,
                step_size: writesize,
                steps: 1,
                bytes: 0,
                strength: 0,
                ecc: OobRegion::default(),
                // nand_ooblayout_free_lp() (or the Hamming layout with
                // no ECC bytes, which frees the same bytes)
                free: [
                    OobRegion {
                        offset: 2,
                        length: oobsize.saturating_sub(2),
                    },
                    OobRegion::default(),
                ],
            }),
            EccMode::SoftHamming { step } => {
                let step = if step == 256 || step == 512 {
                    step
                } else {
                    256
                };
                // nand_get_large_page_hamming_ooblayout()
                let eccoff = match oobsize {
                    64 => 40,
                    128 => 80,
                    _ => return Err(MtdError::NotSupported),
                };
                let steps = writesize / step;
                let total = steps * nand_hamming::ECC_BYTES as u32;
                if steps == 0 || eccoff + total > oobsize {
                    return Err(MtdError::NotSupported);
                }
                Ok(Self {
                    mode: EccMode::SoftHamming { step },
                    step_size: step,
                    steps,
                    bytes: nand_hamming::ECC_BYTES as u32,
                    strength: 1,
                    ecc: OobRegion {
                        offset: eccoff,
                        length: total,
                    },
                    free: [
                        OobRegion {
                            offset: 2,
                            length: eccoff - 2,
                        },
                        OobRegion {
                            offset: eccoff + total,
                            length: oobsize - eccoff - total,
                        },
                    ],
                })
            }
        }
    }

    /// `mtd_ooblayout_get_databytes()`: gather `out.len()` free bytes
    /// of `oob`, skipping the first `start` free bytes.
    pub fn get_databytes(&self, oob: &[u8], start: u32, out: &mut [u8]) {
        let mut skip = start as usize;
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

    /// `mtd_ooblayout_set_databytes()`: scatter `data` into the free
    /// bytes of `oob`, skipping the first `start` free bytes.
    pub fn set_databytes(&self, oob: &mut [u8], start: u32, data: &[u8]) {
        let mut skip = start as usize;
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
}

// ── The chip ────────────────────────────────────────────────────────

/// `BBT_BLOCK_GOOD` … `BBT_BLOCK_FACTORY_BAD`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BbtEntry {
    /// Good block.
    Good = 0,
    /// Marked bad at run time.
    Worn = 1,
    /// Reserved for an on-flash table.
    Reserved = 2,
    /// Bad from the factory.
    FactoryBad = 3,
}

/// `NAND_BBM_POS_LARGE`: the bad-block marker's OOB byte.
const BADBLOCKPOS: usize = 0;

struct ChipState {
    ctrl: Box<dyn NandController>,
    /// `chip->data_buf`: one page followed by its OOB (`oob_poi`).
    buf: Vec<u8>,
    /// ECC bytes computed for the page in `buf`.
    calc: Vec<u8>,
    /// In-memory bad block table.
    bbt: Vec<BbtEntry>,
}

/// Spin lock around the chip (`nand_get_device()`), with interrupts
/// left on since programs and erases poll for milliseconds.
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

/// A raw NAND chip as an MTD master (`struct nand_chip`).
#[derive(Debug)]
pub struct RawNand {
    chip: ChipLock,
    probe: NandProbe,
    ecc: EccSetup,
    writesize: u32,
    oobsize: u32,
    erasesize: u32,
    size: u64,
}

impl RawNand {
    /// What detection found.
    pub fn probe_info(&self) -> &NandProbe {
        &self.probe
    }

    /// The ECC and OOB layout in use.
    pub fn ecc(&self) -> &EccSetup {
        &self.ecc
    }

    /// The bad block table entry of the block at `ofs`.
    pub fn bbt_entry(&self, ofs: u64) -> Option<BbtEntry> {
        let g = self.chip.lock();
        g.bbt.get((ofs / self.erasesize as u64) as usize).copied()
    }

    fn page_of(&self, ofs: u64) -> u32 {
        (ofs / self.writesize as u64) as u32
    }

    /// Column and row address cycles for `page`, column `col`.
    fn addr(&self, page: u32, col: u32) -> ([u8; 5], usize) {
        let a = [
            col as u8,
            (col >> 8) as u8,
            page as u8,
            (page >> 8) as u8,
            (page >> 16) as u8,
        ];
        (a, 2 + self.probe.row_cycles as usize)
    }

    /// `nand_read_page_op()`: read `buf.len()` bytes of `page` from
    /// column `col`.
    fn read_page_op(
        &self,
        c: &mut dyn NandController,
        page: u32,
        col: u32,
        buf: &mut [u8],
    ) -> Result<(), MtdError> {
        let (a, n) = self.addr(page, col);
        c.exec_op(&mut [
            NandInstr::Cmd(NAND_CMD_READ0),
            NandInstr::Addr(&a[..n]),
            NandInstr::Cmd(NAND_CMD_READSTART),
            NandInstr::WaitRdy {
                timeout_us: self.probe.timings.t_r_us,
            },
            NandInstr::DataIn(buf),
        ])
    }

    /// `nand_prog_page_op()`: program `buf` into `page` from column
    /// `col`, then check the status.
    fn prog_page_op(
        &self,
        c: &mut dyn NandController,
        page: u32,
        col: u32,
        buf: &[u8],
    ) -> Result<(), MtdError> {
        let (a, n) = self.addr(page, col);
        c.exec_op(&mut [
            NandInstr::Cmd(NAND_CMD_SEQIN),
            NandInstr::Addr(&a[..n]),
            NandInstr::DataOut(buf),
            NandInstr::Cmd(NAND_CMD_PAGEPROG),
            NandInstr::WaitRdy {
                timeout_us: self.probe.timings.t_prog_us,
            },
        ])?;
        if status_op(c)? & NAND_STATUS_FAIL != 0 {
            return Err(MtdError::Io);
        }
        Ok(())
    }

    /// `nand_erase_op()`: erase block `eraseblock`, then check the
    /// status.
    fn erase_op(&self, c: &mut dyn NandController, eraseblock: u32) -> Result<(), MtdError> {
        let page = eraseblock * (self.erasesize / self.writesize);
        let row = [page as u8, (page >> 8) as u8, (page >> 16) as u8];
        c.exec_op(&mut [
            NandInstr::Cmd(NAND_CMD_ERASE1),
            NandInstr::Addr(&row[..self.probe.row_cycles as usize]),
            NandInstr::Cmd(NAND_CMD_ERASE2),
            NandInstr::WaitRdy {
                timeout_us: self.probe.timings.t_bers_us,
            },
        ])?;
        if status_op(c)? & NAND_STATUS_FAIL != 0 {
            return Err(MtdError::Io);
        }
        Ok(())
    }

    /// `nand_check_wp()`: `true` when the chip is write-protected.
    fn check_wp(c: &mut dyn NandController) -> Result<bool, MtdError> {
        Ok(status_op(c)? & NAND_STATUS_WP == 0)
    }

    /// `ecc.read_page` (`nand_read_page_raw()` or
    /// `nand_read_page_swecc()`): read `page` and its OOB into the data
    /// buffer, correcting it unless `raw`.
    fn read_page(&self, st: &mut ChipState, page: u32, raw: bool) -> Result<EccReport, MtdError> {
        let ChipState {
            ctrl, buf, calc, ..
        } = st;
        self.read_page_op(&mut **ctrl, page, 0, buf)?;
        let mut rep = EccReport::default();
        if raw || self.ecc.bytes == 0 {
            return Ok(rep);
        }
        let ws = self.writesize as usize;
        let (data, oob) = buf.split_at_mut(ws);
        let step = self.ecc.step_size as usize;
        let eb = self.ecc.bytes as usize;
        let eccoff = self.ecc.ecc.offset as usize;
        for (i, chunk) in data.chunks_exact(step).enumerate() {
            calc[i * eb..(i + 1) * eb].copy_from_slice(&nand_hamming::calculate(chunk, false));
        }
        for (i, chunk) in data.chunks_exact_mut(step).enumerate() {
            let mut code = [0u8; 3];
            code.copy_from_slice(&oob[eccoff + i * eb..eccoff + (i + 1) * eb]);
            let mut mine = [0u8; 3];
            mine.copy_from_slice(&calc[i * eb..(i + 1) * eb]);
            match nand_hamming::correct(chunk, &code, &mine, false) {
                Correction::Clean => {}
                Correction::Corrected => {
                    rep.corrected += 1;
                    rep.max_bitflips = rep.max_bitflips.max(1);
                }
                Correction::Uncorrectable => rep.failed += 1,
            }
        }
        Ok(rep)
    }

    /// `ecc.write_page` (`nand_write_page_raw()` or
    /// `nand_write_page_swecc()`) + `nand_write_page()`: program the
    /// data buffer (page and `oob_poi`) into `page`.
    fn write_page(&self, st: &mut ChipState, page: u32, raw: bool) -> Result<(), MtdError> {
        let ChipState { ctrl, buf, .. } = st;
        if !raw && self.ecc.bytes != 0 {
            let ws = self.writesize as usize;
            let (data, oob) = buf.split_at_mut(ws);
            let step = self.ecc.step_size as usize;
            let eb = self.ecc.bytes as usize;
            let eccoff = self.ecc.ecc.offset as usize;
            for (i, chunk) in data.chunks_exact(step).enumerate() {
                oob[eccoff + i * eb..eccoff + (i + 1) * eb]
                    .copy_from_slice(&nand_hamming::calculate(chunk, false));
            }
        }
        self.prog_page_op(&mut **ctrl, page, 0, buf)
    }

    /// Bytes of OOB per page a transfer in `mode` can use.
    fn oob_per_page(&self, mode: OobMode) -> u32 {
        if mode == OobMode::Auto {
            self.ecc.oobavail()
        } else {
            self.oobsize
        }
    }

    /// `nand_transfer_oob()`: copy OOB out of `oob_poi`.
    fn transfer_oob(&self, oob_poi: &[u8], mode: OobMode, ooboffs: u32, out: &mut [u8]) {
        match mode {
            OobMode::Auto => self.ecc.get_databytes(oob_poi, ooboffs, out),
            OobMode::Place | OobMode::Raw => {
                let o = ooboffs as usize;
                out.copy_from_slice(&oob_poi[o..o + out.len()]);
            }
        }
    }

    /// `nand_fill_oob()`: put user OOB into a fresh all-ones `oob_poi`.
    fn fill_oob(&self, oob_poi: &mut [u8], mode: OobMode, ooboffs: u32, src: &[u8]) {
        oob_poi.fill(0xff);
        match mode {
            OobMode::Auto => self.ecc.set_databytes(oob_poi, ooboffs, src),
            OobMode::Place | OobMode::Raw => {
                let o = ooboffs as usize;
                oob_poi[o..o + src.len()].copy_from_slice(src);
            }
        }
    }

    /// `nand_do_read_ops()`: page data with optional OOB.
    fn do_read_ops(
        &self,
        st: &mut ChipState,
        from: u64,
        ops: &mut OobReadOps<'_>,
    ) -> Result<EccReport, MtdError> {
        let ws = self.writesize as u64;
        let raw = ops.mode == OobMode::Raw;
        let per_page = self.oob_per_page(ops.mode);
        let mut total = EccReport::default();
        let mut page = self.page_of(from);
        let mut col = (from % ws) as usize;
        let mut done = 0usize;
        let mut oobdone = 0usize;
        let mut ooboffs = ops.ooboffs;
        let data = ops.data.as_deref_mut().unwrap_or(&mut []);
        let mut oob = ops.oob.as_deref_mut();
        while done < data.len() {
            let rep = match self.read_page(st, page, raw) {
                Ok(r) => r,
                Err(e) => {
                    ops.retlen = done;
                    ops.oobretlen = oobdone;
                    return Err(e);
                }
            };
            total.corrected += rep.corrected;
            total.failed += rep.failed;
            total.max_bitflips = total.max_bitflips.max(rep.max_bitflips);
            let bytes = (ws as usize - col).min(data.len() - done);
            data[done..done + bytes].copy_from_slice(&st.buf[col..col + bytes]);
            done += bytes;
            if let Some(o) = oob.as_deref_mut() {
                let toread = (o.len() - oobdone).min(per_page.saturating_sub(ooboffs) as usize);
                if toread != 0 {
                    let poi = &st.buf[ws as usize..];
                    self.transfer_oob(poi, ops.mode, ooboffs, &mut o[oobdone..oobdone + toread]);
                    oobdone += toread;
                }
                ooboffs = 0;
            }
            col = 0;
            page += 1;
        }
        ops.retlen = done;
        ops.oobretlen = oobdone;
        Ok(total)
    }

    /// `nand_do_read_oob()`: OOB only. `nand_read_oob_std()` does not
    /// correct the OOB, so nothing is reported.
    fn do_read_oob(
        &self,
        st: &mut ChipState,
        from: u64,
        ops: &mut OobReadOps<'_>,
    ) -> Result<EccReport, MtdError> {
        let ws = self.writesize as usize;
        let per_page = self.oob_per_page(ops.mode);
        let mut page = self.page_of(from);
        let mut ooboffs = ops.ooboffs;
        let mut done = 0usize;
        let oob = ops.oob.as_deref_mut().unwrap_or(&mut []);
        let last_page = self.page_of(self.size - 1);
        while done < oob.len() && page <= last_page {
            let ChipState { ctrl, buf, .. } = &mut *st;
            if let Err(e) = self.read_page_op(&mut **ctrl, page, ws as u32, &mut buf[ws..]) {
                ops.oobretlen = done;
                return Err(e);
            }
            let n = (oob.len() - done).min(per_page.saturating_sub(ooboffs) as usize);
            self.transfer_oob(&st.buf[ws..], ops.mode, ooboffs, &mut oob[done..done + n]);
            done += n;
            ooboffs = 0;
            page += 1;
        }
        ops.oobretlen = done;
        Ok(EccReport::default())
    }

    /// `nand_do_write_ops()`: whole pages with optional OOB.
    fn do_write_ops(
        &self,
        st: &mut ChipState,
        to: u64,
        ops: &mut OobWriteOps<'_>,
    ) -> Result<(), MtdError> {
        ops.retlen = 0;
        let data = ops.data.unwrap_or(&[]);
        if data.is_empty() {
            return Ok(());
        }
        let ws = self.writesize as usize;
        if to % ws as u64 != 0 || data.len() % ws != 0 {
            return Err(MtdError::Invalid);
        }
        if Self::check_wp(&mut *st.ctrl)? {
            return Err(MtdError::Io);
        }
        let oobmaxlen = self.oob_per_page(ops.mode) as usize;
        if let Some(o) = ops.oob {
            if ops.ooboffs != 0 && ops.ooboffs as usize + o.len() > oobmaxlen {
                return Err(MtdError::Invalid);
            }
        }
        let raw = ops.mode == OobMode::Raw;
        let mut page = self.page_of(to);
        let mut ooboffs = ops.ooboffs;
        let mut oobdone = 0usize;
        for chunk in data.chunks_exact(ws) {
            st.buf[..ws].copy_from_slice(chunk);
            match ops.oob {
                Some(o) => {
                    let len = (o.len() - oobdone).min(oobmaxlen - ooboffs as usize);
                    let src = &o[oobdone..oobdone + len];
                    let (_, poi) = st.buf.split_at_mut(ws);
                    self.fill_oob(poi, ops.mode, ooboffs, src);
                    oobdone += len;
                    ooboffs = 0;
                }
                None => st.buf[ws..].fill(0xff),
            }
            self.write_page(st, page, raw)?;
            ops.retlen += ws;
            page += 1;
        }
        if ops.oob.is_some() {
            ops.oobretlen = oobdone;
        }
        Ok(())
    }

    /// `nand_do_write_oob()`: OOB of one page.
    fn do_write_oob(
        &self,
        st: &mut ChipState,
        to: u64,
        mode: OobMode,
        ooboffs: u32,
        src: &[u8],
    ) -> Result<(), MtdError> {
        let len = self.oob_per_page(mode);
        if ooboffs as usize + src.len() > len as usize {
            return Err(MtdError::Invalid);
        }
        reset_op(&mut *st.ctrl)?;
        if Self::check_wp(&mut *st.ctrl)? {
            return Err(MtdError::ReadOnly);
        }
        let ws = self.writesize as usize;
        let page = self.page_of(to);
        let ChipState { ctrl, buf, .. } = st;
        self.fill_oob(&mut buf[ws..], mode, ooboffs, src);
        // nand_write_oob_std()
        self.prog_page_op(&mut **ctrl, page, ws as u32, &buf[ws..])
    }

    /// `nand_isbad_bbt()` with `allowbbt == 0`.
    fn isbad(st: &ChipState, block: usize) -> bool {
        st.bbt.get(block).is_none_or(|e| *e != BbtEntry::Good)
    }

    /// `nand_erase_nand()` with `allowbbt == 0`.
    fn erase_nand(&self, st: &mut ChipState, addr: u64, len: u64) -> Result<(), MtdError> {
        let es = self.erasesize as u64;
        if addr % es != 0 || len % es != 0 {
            return Err(MtdError::Invalid);
        }
        if Self::check_wp(&mut *st.ctrl)? {
            return Err(MtdError::Io);
        }
        let mut ofs = addr;
        while ofs < addr + len {
            let block = (ofs / es) as usize;
            if Self::isbad(st, block) {
                return Err(MtdError::Io);
            }
            if self.erase_op(&mut *st.ctrl, block as u32).is_err() {
                return Err(MtdError::EraseFailed { fail_addr: ofs });
            }
            ofs += es;
        }
        Ok(())
    }

    /// `nand_memory_bbt()` / `create_bbt()`: read the first page's OOB
    /// of every block and check the bad-block marker.
    fn scan_bbt(&self, st: &mut ChipState) -> Result<(), MtdError> {
        let ws = self.writesize as usize;
        let blocks = (self.size / self.erasesize as u64) as usize;
        let ppb = self.erasesize / self.writesize;
        let mut bbt = Vec::with_capacity(blocks);
        for b in 0..blocks {
            let ChipState { ctrl, buf, .. } = &mut *st;
            self.read_page_op(&mut **ctrl, b as u32 * ppb, ws as u32, &mut buf[ws..])?;
            bbt.push(if buf[ws + BADBLOCKPOS] != 0xff {
                BbtEntry::FactoryBad
            } else {
                BbtEntry::Good
            });
        }
        st.bbt = bbt;
        Ok(())
    }
}

impl MtdOps for RawNand {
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
        self.do_read_ops(&mut g, from, &mut ops)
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
        self.do_write_ops(&mut g, to, &mut ops)
    }

    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        let mut g = self.chip.lock();
        self.erase_nand(&mut g, addr, len)
    }

    fn read_oob(&self, from: u64, ops: &mut OobReadOps<'_>) -> Result<EccReport, MtdError> {
        let mut g = self.chip.lock();
        ops.retlen = 0;
        ops.oobretlen = 0;
        if ops.data.is_some() {
            self.do_read_ops(&mut g, from, ops)
        } else {
            self.do_read_oob(&mut g, from, ops)
        }
    }

    fn write_oob(&self, to: u64, ops: &mut OobWriteOps<'_>) -> Result<(), MtdError> {
        let mut g = self.chip.lock();
        ops.retlen = 0;
        ops.oobretlen = 0;
        if ops.data.is_some() {
            self.do_write_ops(&mut g, to, ops)
        } else {
            let src = ops.oob.unwrap_or(&[]);
            self.do_write_oob(&mut g, to, ops.mode, ops.ooboffs, src)?;
            ops.oobretlen = src.len();
            Ok(())
        }
    }

    fn has_bad_blocks(&self) -> bool {
        true
    }

    fn block_isbad(&self, ofs: u64) -> Result<bool, MtdError> {
        let g = self.chip.lock();
        Ok(Self::isbad(&g, (ofs / self.erasesize as u64) as usize))
    }

    fn block_isreserved(&self, ofs: u64) -> Result<bool, MtdError> {
        let g = self.chip.lock();
        Ok(g.bbt.get((ofs / self.erasesize as u64) as usize) == Some(&BbtEntry::Reserved))
    }

    /// `nand_block_markbad()` → `nand_block_markbad_lowlevel()`: erase
    /// the block, write the bad-block marker into its first page's
    /// OOB and mark it worn in the table. The MTD core counts it.
    fn block_markbad(&self, ofs: u64) -> Result<(), MtdError> {
        let mut g = self.chip.lock();
        let es = self.erasesize as u64;
        let block = (ofs / es) as usize;
        if Self::isbad(&g, block) {
            return Ok(());
        }
        let start = block as u64 * es;
        let _ = self.erase_nand(&mut g, start, es);
        let ret = self.do_write_oob(&mut g, start, OobMode::Place, BADBLOCKPOS as u32, &[0]);
        if let Some(e) = g.bbt.get_mut(block) {
            *e = BbtEntry::Worn;
        }
        ret
    }
}

/// `nand_scan()`: detect the chip on `ctrl`, set up `ecc`, scan the bad
/// blocks and build the MTD master called `name`. The caller registers
/// it (and its partitions).
pub fn new_device(
    name: &str,
    ctrl: Box<dyn NandController>,
    ecc: EccMode,
) -> Result<Arc<MtdInfo>, MtdError> {
    new_device_with_chip(name, ctrl, ecc).map(|(mtd, _)| mtd)
}

/// [`new_device`], also handing back the [`RawNand`] behind the
/// master for callers that want the detection results or the bad
/// block table.
pub fn new_device_with_chip(
    name: &str,
    mut ctrl: Box<dyn NandController>,
    ecc: EccMode,
) -> Result<(Arc<MtdInfo>, Arc<RawNand>), MtdError> {
    let probe = probe(&mut *ctrl)?;
    let m = probe.memorg;
    let ecc = EccSetup::new(ecc, m.pagesize, m.oobsize)?;
    let writesize = m.pagesize;
    let erasesize = m.erasesize();
    let size = m.target_size();
    narf_console::klog!(
        "nand: {}: {} {} ({} MiB, {}, erase size: {} KiB, page size: {}, OOB size: {})",
        name,
        probe.manufacturer.unwrap_or("Unknown"),
        probe.model,
        size >> 20,
        if m.bits_per_cell == 1 { "SLC" } else { "MLC" },
        erasesize >> 10,
        writesize,
        m.oobsize
    );
    let geometry = MtdGeometry {
        mtd_type: if m.bits_per_cell == 1 {
            MtdType::NandFlash
        } else {
            MtdType::MlcNandFlash
        },
        flags: MTD_CAP_NANDFLASH,
        size,
        erasesize,
        writesize,
        writebufsize: writesize,
        oobsize: m.oobsize,
        oobavail: ecc.oobavail(),
        erase_regions: Vec::new(),
        ecc_strength: ecc.strength,
        ecc_step_size: ecc.step_size,
        // DIV_ROUND_UP(ecc_strength * 3, 4)
        bitflip_threshold: (ecc.strength * 3).div_ceil(4),
    };
    let nand = narf_lib::sync::shared_arc(RawNand {
        chip: ChipLock {
            busy: AtomicBool::new(false),
            state: UnsafeCell::new(ChipState {
                ctrl,
                buf: vec![0xff; (writesize + m.oobsize) as usize],
                calc: vec![0; m.oobsize as usize],
                bbt: Vec::new(),
            }),
        },
        probe,
        ecc,
        writesize,
        oobsize: m.oobsize,
        erasesize,
        size,
    });
    {
        let mut g = nand.chip.lock();
        nand.scan_bbt(&mut g)?;
    }
    let mtd = MtdInfo::new_master(name, geometry, nand.clone())?;
    mtd.scan_bad_blocks();
    Ok((mtd, nand))
}
